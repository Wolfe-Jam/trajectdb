//! Inspect the committed JSON, Avro records and referenced Parquet files.
//! Only the dedicated compatibility control uses TrajectDB's lake reader.
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    sync::{Arc, Barrier},
    thread,
    time::Duration,
};

use arrow_array::{Int64Array, StringArray};
use bytes::Bytes;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use trajectdb::{
    DbConfig, DbError, TrajectDb,
    codec::json::{self, JsonValue as J},
    model::ids::SpanId,
    storage::{
        external_lake::{ExternalAccessPolicy, ExternalIcebergScanner, ExternalScanOptions},
        gcs_store::{GcsAuthSource, GcsHttpConfig, GcsHttpObjectStore},
        iceberg::*,
        iceberg_catalog::{decode_avro_ocf, read_iceberg_table_to_rows},
        object_store::{
            HedgeConfig, InMemoryObjectStore, LocalFsObjectStore, ObjectStore, S3HttpConfig,
            S3HttpObjectStore,
        },
    },
};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("tra272-{}", SpanId::new_random().to_hex()));
        fs::create_dir(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn metadata(bytes: &[u8]) -> J {
    json::parse(std::str::from_utf8(bytes).unwrap()).unwrap()
}
fn text<'a>(obj: &'a J, key: &str) -> &'a str {
    obj.get(key).unwrap().as_str().unwrap()
}

fn current_ids(meta: &J, root: &str, fetch: impl Fn(&str) -> Vec<u8>) -> Vec<i64> {
    assert!(text(meta, "location").starts_with(root));
    for entry in meta.get("metadata-log").unwrap().as_array().unwrap() {
        assert!(text(entry, "metadata-file").starts_with(root));
    }
    let snapshots = meta.get("snapshots").unwrap().as_array().unwrap();
    for snapshot in snapshots {
        assert!(text(snapshot, "manifest-list").starts_with(root));
    }
    let snap = snapshots.last().unwrap();
    assert_eq!(snap.get("snapshot-id"), meta.get("current-snapshot-id"));
    let list = decode_avro_ocf(&fetch(text(snap, "manifest-list")), 1 << 20).unwrap();
    let mut ids = Vec::new();
    let mut data_count = 0;
    for entry in list.records {
        let manifest = text(&entry, "manifest_path");
        assert!(manifest.starts_with(root), "{manifest}");
        let records = decode_avro_ocf(&fetch(manifest), 1 << 20).unwrap().records;
        for record in records {
            let data = record.get("data_file").unwrap();
            let path = text(data, "file_path");
            assert!(path.starts_with(root), "{path}");
            let bytes = fetch(path);
            if data.get("content") != Some(&J::Int(0)) {
                continue;
            }
            data_count += 1;
            let reader = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(bytes))
                .unwrap()
                .build()
                .unwrap();
            for batch in reader {
                let batch = batch.unwrap();
                let col = batch
                    .column(0)
                    .as_any()
                    .downcast_ref::<Int64Array>()
                    .unwrap();
                ids.extend_from_slice(col.values());
            }
        }
    }
    let summary = snap.get("summary").unwrap();
    assert_eq!(text(summary, "total-data-files"), data_count.to_string());
    assert_eq!(text(summary, "total-records"), ids.len().to_string());
    ids.sort();
    ids
}
fn local_ids(meta: &J) -> Vec<i64> {
    current_ids(meta, "file:///", |uri| {
        fs::read(uri.strip_prefix("file://").unwrap()).unwrap()
    })
}
fn check_first(meta: &J) {
    assert_eq!(meta.get("last-sequence-number"), Some(&J::Int(1)));
    let snaps = meta.get("snapshots").unwrap().as_array().unwrap();
    assert_eq!(snaps.len(), 1);
    assert!(snaps[0].get("parent-snapshot-id").is_none());
    assert_eq!(text(snaps[0].get("summary").unwrap(), "total-records"), "2");
}

#[test]
fn first_export_and_remote_reader_control() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::default());
    let rep = export_iceberg_v2_object_store(
        &store,
        "lake",
        "ev",
        &["id".into()],
        &[vec![J::Int(1)], vec![J::Int(2)]],
    )
    .unwrap();
    let meta = metadata(&store.get(&rep.metadata_path).unwrap());
    check_first(&meta);
    assert_eq!(
        current_ids(&meta, "s3://lake/", |uri| store
            .get(uri.strip_prefix("s3://").unwrap())
            .unwrap()),
        [1, 2]
    );
    let policy = ExternalAccessPolicy::fail_closed().with_default_object_store(store.clone());
    let result = ExternalIcebergScanner::new(policy)
        .scan_latest(&rep.table_location, &ExternalScanOptions::full())
        .unwrap();
    assert_eq!(result.rows, [vec![J::Int(1)], vec![J::Int(2)]]);
    let (_, rows) = read_iceberg_table_to_rows(
        &rep.table_location,
        &std::env::temp_dir(),
        Some(&store),
        None,
    )
    .unwrap();
    assert_eq!(rows.len(), 2);
}

#[test]
fn paginated_engine_exports_append_both_pages() {
    let scratch = Scratch::new();
    let table = scratch.0.join("lake");
    let db = TrajectDb::open(DbConfig::new(scratch.0.join("db"))).unwrap();
    db.query("CREATE TABLE ev (id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO ev VALUES (1),(2),(3),(4)").unwrap();
    let page = |offset| {
        db.export_iceberg_v2(
            table.to_str().unwrap(),
            "ev",
            &format!("SELECT id FROM ev ORDER BY id LIMIT 2 OFFSET {offset}"),
            false,
            None,
        )
        .unwrap()
    };
    let first = page(0);
    let v1 = metadata(&fs::read(&first.metadata_path).unwrap());
    check_first(&v1);
    assert_eq!(local_ids(&v1), [1, 2]);
    let second = page(2);
    let v2 = metadata(&fs::read(&second.metadata_path).unwrap());
    assert_eq!(second.sequence_number, 2);
    let snaps = v2.get("snapshots").unwrap().as_array().unwrap();
    assert_eq!(snaps.len(), 2);
    assert_eq!(
        snaps[1].get("parent-snapshot-id"),
        Some(&J::Int(first.snapshot_id))
    );
    let log = v2.get("metadata-log").unwrap().as_array().unwrap();
    assert_eq!(log.len(), 1);
    assert_eq!(
        text(&log[0], "metadata-file"),
        format!("file://{}", first.metadata_path)
    );
    assert_eq!(
        text(snaps[1].get("summary").unwrap(), "operation"),
        "append"
    );
    assert_eq!(local_ids(&v2), [1, 2, 3, 4]);
}

#[test]
fn object_store_appends_and_deletes_use_real_file_uris() {
    let scratch = Scratch::new();
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&scratch.0).unwrap());
    let cols = ["id".into()];
    let first = export_iceberg_v2_object_store(
        &store,
        "lake",
        "ev",
        &cols,
        &[vec![J::Int(1)], vec![J::Int(2)]],
    )
    .unwrap();
    let root = format!("file://{}/", scratch.0.display());
    assert_eq!(first.table_location, format!("{root}lake/iceberg/ev"));
    let fetch = |uri: &str| store.get(uri.strip_prefix(&root).unwrap()).unwrap();
    let second = export_iceberg_v2_object_store(
        &store,
        "lake",
        "ev",
        &cols,
        &[vec![J::Int(3)], vec![J::Int(4)]],
    )
    .unwrap();
    let v2 = metadata(&store.get(&second.metadata_path).unwrap());
    assert_eq!(current_ids(&v2, &root, fetch), [1, 2, 3, 4]);
    write_iceberg_v2_position_deletes_object_store(
        &store,
        "lake",
        "ev",
        &[IcebergPositionDelete::new(&first.data_file_path, 0)],
    )
    .unwrap();
    let last = write_iceberg_v2_equality_deletes_object_store(
        &store,
        "lake",
        "ev",
        &cols,
        &[vec![J::Int(4)]],
    )
    .unwrap();
    let meta = metadata(&store.get(&last.metadata_path).unwrap());
    assert_eq!(current_ids(&meta, &root, fetch), [1, 2, 3, 4]);
    let (_, rows) =
        read_iceberg_table_to_rows(&first.table_location, &scratch.0, None, None).unwrap();
    assert_eq!(
        rows.iter()
            .map(|r| r["id"].as_i64().unwrap())
            .collect::<Vec<_>>(),
        [2, 3]
    );
}

#[test]
fn concurrent_local_exports_cannot_acknowledge_lost_rows() {
    let scratch = Scratch::new();
    let barrier = Barrier::new(2);
    let export = |id| {
        barrier.wait();
        export_iceberg_v2_local(&scratch.0, "ev", &["id".into()], &[vec![J::Int(id)]])
    };
    let results = thread::scope(|s| {
        let a = s.spawn(|| export(1));
        let b = s.spawn(|| export(2));
        [a.join().unwrap(), b.join().unwrap()]
    });
    let mut expected = vec![];
    for (index, result) in results.iter().enumerate() {
        match result {
            Ok(_) => expected.push(index as i64 + 1),
            Err(err) => assert!(err.to_string().contains("conflict"), "{err}"),
        }
    }
    assert!(!expected.is_empty());
    let ver = fs::read_to_string(scratch.0.join("metadata/version-hint.text")).unwrap();
    let meta = metadata(
        &fs::read(
            scratch
                .0
                .join(format!("metadata/v{}.metadata.json", ver.trim())),
        )
        .unwrap(),
    );
    assert_eq!(local_ids(&meta), expected);
    assert_eq!(
        meta.get("snapshots").unwrap().as_array().unwrap().len(),
        expected.len()
    );
}

#[test]
fn corrupt_next_metadata_cannot_be_replaced_or_leak_staged_files() {
    let scratch = Scratch::new();
    let cols = ["id".into()];
    let rows = [vec![J::Int(1)]];
    let first = export_iceberg_v2_local(&scratch.0, "ev", &cols, &rows).unwrap();
    let next = scratch.0.join("metadata/v2.metadata.json");
    fs::write(&next, b"competing version").unwrap();
    let local_files = || {
        ["metadata", "data"]
            .iter()
            .map(|dir| fs::read_dir(scratch.0.join(dir)).unwrap().count())
            .sum::<usize>()
    };
    let before = local_files();
    for result in [
        export_iceberg_v2_local(&scratch.0, "ev", &cols, &rows).map(|_| ()),
        append_iceberg_v2_data_local(&scratch.0, "ev", &cols, &rows).map(|_| ()),
        write_iceberg_v2_position_deletes_local(
            &scratch.0,
            &[IcebergPositionDelete::new(&first.data_file_path, 0)],
        )
        .map(|_| ()),
        write_iceberg_v2_equality_deletes_local(&scratch.0, &cols, &rows).map(|_| ()),
    ] {
        assert_eq!(
            local_files(),
            before,
            "corrupt metadata must fail before staging"
        );
        assert!(matches!(result, Err(DbError::Corruption(_))));
        assert_eq!(fs::read(&next).unwrap(), b"competing version");
        assert_eq!(
            fs::read_to_string(scratch.0.join("metadata/version-hint.text")).unwrap(),
            "1"
        );
    }
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::default());
    let first = export_iceberg_v2_object_store(&store, "lake", "ev", &cols, &rows).unwrap();
    let next = "lake/iceberg/ev/metadata/v2.metadata.json";
    store.put(next, b"competing version").unwrap();
    let before = store.list("lake/").unwrap();
    for result in [
        export_iceberg_v2_object_store(&store, "lake", "ev", &cols, &rows).map(|_| ()),
        append_iceberg_v2_data_object_store(&store, "lake", "ev", &cols, &rows).map(|_| ()),
        write_iceberg_v2_position_deletes_object_store(
            &store,
            "lake",
            "ev",
            &[IcebergPositionDelete::new(&first.data_file_path, 0)],
        )
        .map(|_| ()),
        write_iceberg_v2_equality_deletes_object_store(&store, "lake", "ev", &cols, &rows)
            .map(|_| ()),
    ] {
        assert_eq!(store.list("lake/").unwrap(), before);
        assert!(matches!(result, Err(DbError::Corruption(_))));
        assert_eq!(store.get(next).unwrap(), b"competing version");
        assert_eq!(
            store
                .get("lake/iceberg/ev/metadata/version-hint.text")
                .unwrap(),
            b"1"
        );
    }
}

// Real HTTP store clients, with an empty bucket and a loopback write recorder.
fn capture_export(scheme: &str) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let store: Arc<dyn ObjectStore> = match scheme {
        "s3" => Arc::new(S3HttpObjectStore::new(S3HttpConfig {
            endpoint_host: "127.0.0.1".into(),
            endpoint_port: port,
            bucket: "acme-data".into(),
            region: "us-east-1".into(),
            access_key: "test".into(),
            secret_key: "test".into(),
            session_token: None,
            timeout_secs: 3,
            use_tls: false,
            tls_config: None,
        })),
        _ => Arc::new(
            GcsHttpObjectStore::new(GcsHttpConfig {
                endpoint: format!("http://127.0.0.1:{port}"),
                bucket: "acme-data".into(),
                auth: GcsAuthSource::Anonymous,
                timeout_secs: 3,
                tls_config: None,
                resumable_threshold_bytes: 32 << 20,
                resumable_chunk_bytes: 8 << 20,
                max_idle_conns: 1,
                idle_ttl_secs: 5,
                hedge: HedgeConfig::disabled(),
            })
            .unwrap(),
        ),
    };
    let server = thread::spawn(move || {
        let mut objects: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut conditional = true;
        loop {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut input = BufReader::new(&stream);
            let mut request = String::new();
            if input.read_line(&mut request).unwrap() == 0 {
                break;
            }
            let mut range = None;
            let mut size = 0;
            let mut if_absent = request.contains("ifGenerationMatch=0");
            for header in input.by_ref().lines() {
                let line = header.unwrap().to_ascii_lowercase();
                if line.is_empty() {
                    break;
                }
                if let Some(v) = line.strip_prefix("content-length:") {
                    size = v.trim().parse().unwrap();
                }
                if let Some(spec) = line.strip_prefix("range: bytes=") {
                    let (start, end) = spec.split_once('-').unwrap();
                    range = Some((
                        start.parse::<usize>().unwrap(),
                        end.parse::<usize>().unwrap(),
                    ));
                }
                if_absent |= line.starts_with("if-none-match:") && line.ends_with('*');
            }
            let mut data = vec![0; size];
            input.read_exact(&mut data).unwrap();
            let url = request.split_whitespace().nth(1).unwrap();
            let (path, query) = url.split_once('?').unwrap_or((url, ""));
            let decode_pct = |raw: &str| -> String {
                let bytes = raw.as_bytes();
                let mut out = Vec::with_capacity(bytes.len());
                let mut i = 0;
                while i < bytes.len() {
                    if bytes[i] == b'%'
                        && i + 2 < bytes.len()
                        && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
                        && let Ok(val) = u8::from_str_radix(hex, 16)
                    {
                        out.push(val);
                        i += 3;
                        continue;
                    }
                    out.push(bytes[i]);
                    i += 1;
                }
                String::from_utf8_lossy(&out).into_owned()
            };
            let is_s3_list = request.starts_with("GET ")
                && (path == "/acme-data" || path == "/acme-data/")
                && query.split('&').any(|p| p == "list-type=2");
            let is_gcs_list =
                request.starts_with("GET ") && path == "/storage/v1/b/acme-data/o";
            let mut body = Vec::new();
            let mut status = "200 OK";
            if is_s3_list || is_gcs_list {
                let prefix = query
                    .split('&')
                    .find_map(|v| v.strip_prefix("prefix="))
                    .map(&decode_pct)
                    .unwrap_or_default();
                let matching: Vec<&String> = objects
                    .keys()
                    .filter(|k| k.starts_with(&prefix))
                    .collect();
                if is_s3_list {
                    let mut xml = String::from(
                        r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><IsTruncated>false</IsTruncated>"#,
                    );
                    for k in matching {
                        let escaped = k
                            .replace('&', "&amp;")
                            .replace('<', "&lt;")
                            .replace('>', "&gt;");
                        xml.push_str("<Contents><Key>");
                        xml.push_str(&escaped);
                        xml.push_str("</Key></Contents>");
                    }
                    xml.push_str("</ListBucketResult>");
                    body = xml.into_bytes();
                } else {
                    let items: Vec<J> = matching
                        .into_iter()
                        .map(|k| {
                            let mut obj = BTreeMap::new();
                            obj.insert("name".into(), J::String(k.clone()));
                            J::Object(obj)
                        })
                        .collect();
                    let mut resp = BTreeMap::new();
                    resp.insert("items".into(), J::Array(items));
                    body = J::Object(resp).to_canonical_string().into_bytes();
                }
            } else {
                let key = if request.starts_with("POST ") {
                    assert_eq!(path, "/upload/storage/v1/b/acme-data/o");
                    decode_pct(
                        query
                            .split('&')
                            .find_map(|v| v.strip_prefix("name="))
                            .unwrap(),
                    )
                } else {
                    decode_pct(
                        path.strip_prefix("/acme-data/")
                            .or_else(|| path.strip_prefix("/storage/v1/b/acme-data/o/"))
                            .unwrap(),
                    )
                };
                if request.starts_with("PUT ") || request.starts_with("POST ") {
                    if key.ends_with(".metadata.json") {
                        conditional &= if_absent;
                    }
                    if if_absent && objects.contains_key(&key) {
                        status = "412 Precondition Failed";
                    } else {
                        objects.insert(key, data);
                    }
                } else if let Some(data) = objects.get(&key) {
                    if path.starts_with("/storage/") && !query.contains("alt=media") {
                        body = format!(
                            r#"{{"name":"{key}","size":"{}","generation":"1"}}"#,
                            data.len()
                        )
                        .into_bytes();
                    } else if let Some((start, end)) = range {
                        status = "206 Partial Content";
                        body.extend_from_slice(&data[start..=end]);
                    } else {
                        body.extend_from_slice(data);
                    }
                } else {
                    status = "404 Not Found";
                }
            }
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            if !request.starts_with("HEAD ") {
                stream.write_all(&body).unwrap();
            }
        }
        (objects, conditional)
    });
    let rep = export_iceberg_v2_object_store(
        &store,
        "lake",
        "ev",
        &["id".into()],
        &[vec![J::Int(1)], vec![J::Int(2)]],
    )
    .unwrap();
    let root = format!("{scheme}://acme-data/");
    assert_eq!(rep.table_location, format!("{root}lake/iceberg/ev"));
    let rep2 =
        export_iceberg_v2_object_store(&store, "lake", "ev", &["id".into()], &[vec![J::Int(3)]])
            .unwrap();
    let policy = ExternalAccessPolicy::fail_closed().with_default_object_store(store.clone());
    let result = ExternalIcebergScanner::new(policy)
        .scan_latest(&rep.table_location, &ExternalScanOptions::full())
        .unwrap();
    assert_eq!(result.rows.len(), 3);
    let (_, rows) = read_iceberg_table_to_rows(
        &rep.table_location,
        &std::env::temp_dir(),
        Some(&store),
        None,
    )
    .unwrap();
    assert_eq!(rows.len(), 3);
    let position = write_iceberg_v2_position_deletes_object_store(
        &store,
        "lake",
        "ev",
        &[IcebergPositionDelete::new(&rep.data_file_path, 0)],
    )
    .unwrap();
    let equality = write_iceberg_v2_equality_deletes_object_store(
        &store,
        "lake",
        "ev",
        &["id".into()],
        &[vec![J::Int(2)]],
    )
    .unwrap();
    let (_, surviving) = read_iceberg_table_to_rows(
        &rep.table_location,
        &std::env::temp_dir(),
        Some(&store),
        None,
    )
    .unwrap();
    assert_eq!(surviving.len(), 1);
    assert_eq!(surviving[0]["id"], J::Int(3));
    // An empty connection signals the recorder to stop.
    drop(TcpStream::connect(("127.0.0.1", port)).unwrap());
    let (objects, conditional) = server.join().unwrap();
    let meta = metadata(&objects[&rep.metadata_path]);
    check_first(&meta);
    let fetch = |uri: &str| objects[uri.strip_prefix(&root).unwrap()].clone();
    assert_eq!(current_ids(&meta, &root, fetch), [1, 2]);
    let second = metadata(&objects[&rep2.metadata_path]);
    assert_eq!(current_ids(&second, &root, fetch), [1, 2, 3]);
    let fourth = metadata(&objects[&equality.metadata_path]);
    // Data files remain referenced alongside both delete manifests.
    assert_eq!(current_ids(&fourth, &root, fetch), [1, 2, 3]);
    let deletion = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(
        objects[&position.delete_file_path].clone(),
    ))
    .unwrap()
    .build()
    .unwrap()
    .next()
    .unwrap()
    .unwrap();
    let path = deletion
        .column(0)
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap()
        .value(0);
    assert_eq!(path, format!("{root}{}", rep.data_file_path));
    assert!(conditional);
}

#[test]
fn s3_uris_include_bucket() {
    capture_export("s3");
}
#[test]
fn gcs_uris_include_bucket() {
    capture_export("gs");
}

#[test]
fn legacy_table_needs_explicit_mount_and_a_new_export_location() {
    use trajectdb::storage::external_lake::{ExternalScheme, ObjectStoreMount};
    let root = Scratch::new();
    let shared: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::default());
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&root.0).unwrap());
    let cols = ["id".into()];
    let page = [vec![J::Int(1)]];
    let legacy = export_iceberg_v2_object_store(&shared, "lake", "ev", &cols, &page).unwrap();
    for key in shared.list("lake/").unwrap() {
        store.put(&key, &shared.get(&key).unwrap()).unwrap();
    }
    let policy = ExternalAccessPolicy::fail_closed().mount_object_store(
        ExternalScheme::S3,
        "lake",
        ObjectStoreMount::include_bucket(store.clone()),
    );
    let table = ExternalIcebergScanner::new(policy)
        .scan_latest(&legacy.table_location, &ExternalScanOptions::full())
        .unwrap();
    assert_eq!(table.rows, page);
    let err = export_iceberg_v2_object_store(&store, "lake", "ev", &cols, &page).unwrap_err();
    assert!(err.to_string().contains("IncludeBucket"), "{err}");
    assert_eq!(
        store
            .get("lake/iceberg/ev/metadata/version-hint.text")
            .unwrap(),
        b"1"
    );
    let migrated =
        export_iceberg_v2_object_store(&store, "lake2", "ev", &cols, &table.rows).unwrap();
    assert_eq!(
        local_ids(&metadata(&store.get(&migrated.metadata_path).unwrap())),
        [1]
    );
}

#[test]
fn concurrent_object_store_exports_cannot_acknowledge_lost_rows() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::default());
    let barrier = Barrier::new(2);
    let export = |id| {
        barrier.wait();
        export_iceberg_v2_object_store(&store, "lake", "ev", &["id".into()], &[vec![J::Int(id)]])
    };
    let results = thread::scope(|scope| {
        let a = scope.spawn(|| export(1));
        let b = scope.spawn(|| export(2));
        [a.join().unwrap(), b.join().unwrap()]
    });
    let mut expected = vec![];
    for (index, result) in results.iter().enumerate() {
        match result {
            Ok(_) => expected.push(index as i64 + 1),
            Err(err) => assert!(err.to_string().contains("conflict"), "{err}"),
        }
    }
    assert!(!expected.is_empty());
    let version = String::from_utf8(
        store
            .get("lake/iceberg/ev/metadata/version-hint.text")
            .unwrap(),
    )
    .unwrap();
    let meta = metadata(
        &store
            .get(&format!(
                "lake/iceberg/ev/metadata/v{}.metadata.json",
                version.trim()
            ))
            .unwrap(),
    );
    assert_eq!(
        current_ids(&meta, "s3://lake/", |uri| store
            .get(uri.strip_prefix("s3://").unwrap())
            .unwrap()),
        expected
    );
    assert_eq!(
        meta.get("snapshots").unwrap().as_array().unwrap().len(),
        expected.len()
    );
}

#[test]
fn missing_first_hint_recovers_local_and_store_exports() {
    let dir = Scratch::new();
    let cols = ["id".into()];
    let first = export_iceberg_v2_local(&dir.0, "ev", &cols, &[vec![J::Int(1)]]).unwrap();
    let hint = dir.0.join("metadata/version-hint.text");
    fs::remove_file(&hint).unwrap();
    let next = export_iceberg_v2_local(&dir.0, "ev", &cols, &[vec![J::Int(2)]]).unwrap();
    assert_eq!(next.sequence_number, 2);
    assert_eq!(fs::read_to_string(hint).unwrap(), "2");
    let meta = metadata(&fs::read(next.metadata_path).unwrap());
    assert_eq!(local_ids(&meta), [1, 2]);
    assert_eq!(
        meta.get("snapshots").unwrap().as_array().unwrap()[1].get("parent-snapshot-id"),
        Some(&J::Int(first.snapshot_id))
    );

    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::default());
    export_iceberg_v2_object_store(&store, "lake", "ev", &cols, &[vec![J::Int(1)]]).unwrap();
    let hint = "lake/iceberg/ev/metadata/version-hint.text";
    store.delete(hint).unwrap();
    let next =
        export_iceberg_v2_object_store(&store, "lake", "ev", &cols, &[vec![J::Int(2)]]).unwrap();
    assert_eq!(next.sequence_number, 2);
    assert_eq!(store.get(hint).unwrap(), b"2");
    assert_eq!(
        current_ids(
            &metadata(&store.get(&next.metadata_path).unwrap()),
            "s3://lake/",
            |u| store.get(u.strip_prefix("s3://").unwrap()).unwrap()
        ),
        [1, 2]
    );
}

#[test]
fn stale_hint_readers_find_committed_version_without_changing_pinned_reads() {
    let dir = Scratch::new();
    let cols = ["id".into()];
    let first = export_iceberg_v2_local(&dir.0, "ev", &cols, &[vec![J::Int(1)]]).unwrap();
    for id in [2, 3] {
        append_iceberg_v2_data_local(&dir.0, "ev", &cols, &[vec![J::Int(id)]]).unwrap();
    }
    fs::write(dir.0.join("metadata/version-hint.text"), "1\n").unwrap();
    let scanner = ExternalIcebergScanner::new(ExternalAccessPolicy::with_local_root(&dir.0));
    for (target, n) in [(&first.metadata_path, 1), (&first.table_location, 3)] {
        assert_eq!(
            read_iceberg_table_to_rows(target, &dir.0, None, None)
                .unwrap()
                .1
                .len(),
            n
        );
        assert_eq!(
            scanner
                .scan_latest(target, &ExternalScanOptions::full())
                .unwrap()
                .rows
                .len(),
            n
        );
    }

    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::default());
    let first =
        export_iceberg_v2_object_store(&store, "lake", "ev", &cols, &[vec![J::Int(1)]]).unwrap();
    for id in [2, 3] {
        append_iceberg_v2_data_object_store(&store, "lake", "ev", &cols, &[vec![J::Int(id)]])
            .unwrap();
    }
    store
        .put("lake/iceberg/ev/metadata/version-hint.text", b"1\n")
        .unwrap();
    let scanner = ExternalIcebergScanner::new(
        ExternalAccessPolicy::fail_closed().with_default_object_store(store.clone()),
    );
    for (target, n) in [
        (format!("s3://{}", first.metadata_path), 1),
        (first.table_location, 3),
    ] {
        assert_eq!(
            read_iceberg_table_to_rows(&target, &dir.0, Some(&store), None)
                .unwrap()
                .1
                .len(),
            n
        );
        assert_eq!(
            scanner
                .scan_latest(&target, &ExternalScanOptions::full())
                .unwrap()
                .rows
                .len(),
            n
        );
    }
}

#[test]
fn stale_hint_local_writers_continue_after_commit_and_preserve_history() {
    let dir = Scratch::new();
    let hint = dir.0.join("metadata/version-hint.text");
    let cols = ["id".into()];
    let first = export_iceberg_v2_local(&dir.0, "ev", &cols, &[vec![J::Int(1)]]).unwrap();
    let second = export_iceberg_v2_local(&dir.0, "ev", &cols, &[vec![J::Int(2)]]).unwrap();
    let saved = fs::read(&second.metadata_path).unwrap();
    fs::write(&hint, "1\n").unwrap();
    let third = append_iceberg_v2_data_local(&dir.0, "ev", &cols, &[vec![J::Int(3)]]).unwrap();
    assert_eq!(third.sequence_number, 3);
    fs::write(&hint, "1\n").unwrap();
    let pos = write_iceberg_v2_position_deletes_local(
        &dir.0,
        &[IcebergPositionDelete::new(&first.data_file_path, 0)],
    )
    .unwrap();
    assert_eq!(pos.sequence_number, 4);
    fs::write(&hint, "1\n").unwrap();
    let eq = write_iceberg_v2_equality_deletes_local(&dir.0, &cols, &[vec![J::Int(2)]]).unwrap();
    assert_eq!(eq.sequence_number, 5);
    assert_eq!(fs::read_to_string(&hint).unwrap(), "5");
    assert_eq!(fs::read(second.metadata_path).unwrap(), saved);
    let rows = read_iceberg_table_to_rows(&first.table_location, &dir.0, None, None)
        .unwrap()
        .1;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], J::Int(3));
}

#[test]
fn copied_metadata_advances_file_version_independently_of_sequence() {
    let dir = Scratch::new();
    let cols = ["id".into()];
    let first = export_iceberg_v2_local(&dir.0, "ev", &cols, &[vec![J::Int(1)]]).unwrap();
    let copy = dir.0.join("metadata/v2.metadata.json");
    fs::copy(&first.metadata_path, &copy).unwrap();
    // A metadata-only commit need not add a new snapshot sequence.
    let next = append_iceberg_v2_data_local(&dir.0, "ev", &cols, &[vec![J::Int(2)]]).unwrap();
    assert_eq!(next.sequence_number, 2);
    assert!(next.metadata_path.ends_with("v3.metadata.json"));
    assert_eq!(
        fs::read_to_string(dir.0.join("metadata/version-hint.text")).unwrap(),
        "3"
    );
    assert_eq!(
        local_ids(&metadata(&fs::read(next.metadata_path).unwrap())),
        [1, 2]
    );
    assert_eq!(fs::read_dir(dir.0.join("data")).unwrap().count(), 2);
    assert_eq!(
        fs::read(&copy).unwrap(),
        fs::read(&first.metadata_path).unwrap()
    );
}

#[derive(Default)]
struct InterruptedStore {
    inner: InMemoryObjectStore,
    fail_hints: std::sync::atomic::AtomicBool,
    lose_metadata_reply: std::sync::atomic::AtomicBool,
    reject_metadata: std::sync::atomic::AtomicBool,
}
impl ObjectStore for InterruptedStore {
    fn put(&self, key: &str, data: &[u8]) -> trajectdb::Result<()> {
        if key.ends_with("version-hint.text")
            && self.fail_hints.load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(DbError::Storage("test: hint write failed".into()));
        }
        self.inner.put(key, data)
    }
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> trajectdb::Result<bool> {
        use std::sync::atomic::Ordering;
        if key.ends_with(".metadata.json") && self.reject_metadata.load(Ordering::Relaxed) {
            return Err(DbError::Storage("test: metadata not installed".into()));
        }
        let installed = self.inner.put_if_none_match(key, data)?;
        if installed
            && key.ends_with(".metadata.json")
            && self.lose_metadata_reply.swap(false, Ordering::Relaxed)
        {
            return Err(DbError::Storage("test: lost metadata reply".into()));
        }
        Ok(installed)
    }
    fn get(&self, k: &str) -> trajectdb::Result<Vec<u8>> {
        self.inner.get(k)
    }
    fn get_range(&self, k: &str, a: u64, b: u64) -> trajectdb::Result<Vec<u8>> {
        self.inner.get_range(k, a, b)
    }
    fn exists(&self, k: &str) -> trajectdb::Result<bool> {
        self.inner.exists(k)
    }
    fn delete(&self, k: &str) -> trajectdb::Result<()> {
        self.inner.delete(k)
    }
    fn list(&self, k: &str) -> trajectdb::Result<Vec<String>> {
        self.inner.list(k)
    }
}

#[test]
fn failed_hint_write_does_not_turn_committed_data_into_a_retry() {
    use std::sync::atomic::Ordering;
    let faults = Arc::new(InterruptedStore::default());
    let store: Arc<dyn ObjectStore> = faults.clone();
    let hint = "lake/iceberg/ev/metadata/version-hint.text";
    let cols = ["id".into()];
    faults.fail_hints.store(true, Ordering::Relaxed);
    let first =
        export_iceberg_v2_object_store(&store, "lake", "ev", &cols, &[vec![J::Int(1)]]).unwrap();
    assert!(!store.exists(hint).unwrap());
    let second =
        append_iceberg_v2_data_object_store(&store, "lake", "ev", &cols, &[vec![J::Int(2)]])
            .unwrap();
    assert_eq!(second.sequence_number, 2);
    faults.inner.put(hint, b"1\n").unwrap();
    let pos = write_iceberg_v2_position_deletes_object_store(
        &store,
        "lake",
        "ev",
        &[IcebergPositionDelete::new(&first.data_file_path, 0)],
    )
    .unwrap();
    assert_eq!(pos.sequence_number, 3);
    let eq = write_iceberg_v2_equality_deletes_object_store(
        &store,
        "lake",
        "ev",
        &cols,
        &[vec![J::Int(2)]],
    )
    .unwrap();
    assert_eq!(eq.sequence_number, 4);
    assert_eq!(store.get(hint).unwrap(), b"1\n");
    faults.fail_hints.store(false, Ordering::Relaxed);
    let last =
        export_iceberg_v2_object_store(&store, "lake", "ev", &cols, &[vec![J::Int(3)]]).unwrap();
    assert_eq!(last.sequence_number, 5);
    assert_eq!(store.get(hint).unwrap(), b"5");
    let rows = read_iceberg_table_to_rows(
        &first.table_location,
        &std::env::temp_dir(),
        Some(&store),
        None,
    )
    .unwrap()
    .1;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], J::Int(3));
}

#[test]
fn lost_metadata_reply_requires_a_matching_committed_file() {
    use std::sync::atomic::Ordering;
    let faults = Arc::new(InterruptedStore::default());
    let store: Arc<dyn ObjectStore> = faults.clone();
    let cols = ["id".into()];
    let export =
        |id| export_iceberg_v2_object_store(&store, "lake", "ev", &cols, &[vec![J::Int(id)]]);
    faults.reject_metadata.store(true, Ordering::Relaxed);
    let error = export(1).unwrap_err();
    assert!(error.to_string().contains("metadata not installed"));
    assert!(
        !store
            .exists("lake/iceberg/ev/metadata/version-hint.text")
            .unwrap()
    );
    faults.reject_metadata.store(false, Ordering::Relaxed);
    faults.lose_metadata_reply.store(true, Ordering::Relaxed);
    assert_eq!(export(2).unwrap().sequence_number, 1);
    let second = export(3).unwrap();
    assert_eq!(second.sequence_number, 2);
    assert_eq!(
        current_ids(
            &metadata(&store.get(&second.metadata_path).unwrap()),
            "s3://lake/",
            |u| store.get(u.strip_prefix("s3://").unwrap()).unwrap()
        ),
        [2, 3]
    );
}
