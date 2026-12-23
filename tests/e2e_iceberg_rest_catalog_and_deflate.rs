//! End-to-end regression suite for Apache Iceberg v2 REST Catalog & Lakehouse fixes:
//! 1. Case-sensitive tenant namespace ACL matching across all catalog routes.
//! 2. `DROP TABLE ?purgeRequested=true` deletes underlying files, and re-created tables get a
//!    fresh `table-uuid` and never read dropped data.
//! 3. `CommitTableRequest` applies schema updates, property updates, and preserves exact
//!    snapshot `summary.operation` (`overwrite`, `delete`, `replace`, `append`).
//! 4. Branch-targeted commits validate `assert-ref-snapshot-id` against the target branch and
//!    advance only that branch without moving `main`.
//! 5. `CreateTable` preserves `list`, `map`, and `struct` complex types and `partition-spec`.
//! 6. `/v1/config` prefix `trajectdb` is routed across `/v1/trajectdb/...` for standard Iceberg
//!    REST clients.
//! 7. Avro OCF `deflate` (and `snappy`) codecs work in `decode_avro_ocf`, `iceberg()`, and
//!    `FORMAT ICEBERG` external tables.
//! 8. `version-hint.text` contains a clean numeric version with no trailing newline or filename,
//!    and refs updates never reuse metadata filenames after restart.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use flate2::write::DeflateEncoder;
use flate2::Compression;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::codec::varint::{decode_i64, encode_i64};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::server::http::spawn_server;
use trajectdb::storage::iceberg::export_iceberg_v2_local;
use trajectdb::storage::iceberg_catalog::{
    decode_avro_ocf, read_iceberg_table_to_rows, IcebergRestCatalog,
};

fn local_file_uri(path: &Path) -> String {
    trajectdb::storage::iceberg::local_file_uri(path)
}

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

fn fresh_temp_dir(label: &str) -> PathBuf {
    let n = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_iceberg_r7_{label}_{}_{}_{}",
        std::process::id(),
        n,
        nanos
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    api_key: Option<&str>,
    body: &[u8],
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect test http server");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .expect("set write timeout");

    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(key) = api_key {
        req.push_str(&format!("X-API-Key: {key}\r\n"));
    }
    if !body.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).expect("write headers");
    if !body.is_empty() {
        stream.write_all(body).expect("write body");
    }
    stream.flush().expect("flush request");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read response");
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response missing CRLFCRLF");
    let head = std::str::from_utf8(&raw[..header_end]).expect("UTF-8 headers");
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .expect("parse HTTP status");
    let body_str = String::from_utf8_lossy(&raw[header_end + 4..]).into_owned();
    (status, body_str)
}

fn parse_json(body: &str) -> JsonValue {
    json::parse(body).unwrap_or_else(|e| panic!("invalid JSON ({e}): {body}"))
}

fn avro_write_bytes(b: &[u8], out: &mut Vec<u8>) {
    encode_i64(b.len() as i64, out);
    out.extend_from_slice(b);
}

fn avro_read_bytes<'a>(data: &'a [u8], pos: &mut usize) -> &'a [u8] {
    let len = decode_i64(data, pos).expect("decode avro len") as usize;
    let slice = &data[*pos..*pos + len];
    *pos += len;
    slice
}

fn reencode_avro_ocf_with_codec(raw_ocf: &[u8], target_codec: &str) -> Vec<u8> {
    assert!(raw_ocf.len() >= 20 && &raw_ocf[0..4] == b"Obj\x01");
    let mut pos = 4usize;
    let mut meta: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    loop {
        let raw_count = decode_i64(raw_ocf, &mut pos).expect("header map count");
        if raw_count == 0 {
            break;
        }
        let count = if raw_count < 0 {
            let _byte_size = decode_i64(raw_ocf, &mut pos).expect("header map byte size");
            (-raw_count) as usize
        } else {
            raw_count as usize
        };
        for _ in 0..count {
            let k = std::str::from_utf8(avro_read_bytes(raw_ocf, &mut pos))
                .expect("utf8 key")
                .to_string();
            let v = avro_read_bytes(raw_ocf, &mut pos).to_vec();
            meta.insert(k, v);
        }
    }
    let sync = &raw_ocf[pos..pos + 16];
    pos += 16;

    let mut blocks: Vec<(i64, Vec<u8>)> = Vec::new();
    while pos < raw_ocf.len() {
        let obj_count = decode_i64(raw_ocf, &mut pos).expect("block obj count");
        let block_len = decode_i64(raw_ocf, &mut pos).expect("block len") as usize;
        let payload = raw_ocf[pos..pos + block_len].to_vec();
        pos += block_len;
        assert_eq!(&raw_ocf[pos..pos + 16], sync);
        pos += 16;
        blocks.push((obj_count, payload));
    }

    meta.insert("avro.codec".into(), target_codec.as_bytes().to_vec());

    let mut out = Vec::new();
    out.extend_from_slice(b"Obj\x01");
    encode_i64(meta.len() as i64, &mut out);
    for (k, v) in &meta {
        avro_write_bytes(k.as_bytes(), &mut out);
        avro_write_bytes(v, &mut out);
    }
    encode_i64(0, &mut out);
    out.extend_from_slice(sync);

    for (obj_count, raw_block) in blocks {
        let compressed = match target_codec {
            "deflate" => {
                let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                enc.write_all(&raw_block).expect("deflate write");
                enc.finish().expect("deflate finish")
            }
            "snappy" => encode_snappy_avro_block(&raw_block),
            other => panic!("unexpected test codec {other}"),
        };
        encode_i64(obj_count, &mut out);
        encode_i64(compressed.len() as i64, &mut out);
        out.extend_from_slice(&compressed);
        out.extend_from_slice(sync);
    }
    out
}

fn encode_snappy_avro_block(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut len = raw.len() as u64;
    loop {
        let mut b = (len & 0x7f) as u8;
        len >>= 7;
        if len != 0 {
            b |= 0x80;
        }
        out.push(b);
        if len == 0 {
            break;
        }
    }
    if !raw.is_empty() {
        let n = raw.len() - 1;
        if n < 60 {
            out.push((n as u8) << 2);
        } else if n <= 0xff {
            out.push(60 << 2);
            out.push(n as u8);
        } else if n <= 0xffff {
            out.push(61 << 2);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        } else {
            out.push(63 << 2);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
        out.extend_from_slice(raw);
    }
    let mut crc: u32 = 0xffff_ffff;
    for &byte in raw {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    out.extend_from_slice(&(!crc).to_be_bytes());
    out
}

#[test]
fn test_01_namespace_acl_is_case_sensitive_across_catalog_routes() {
    let dir = fresh_temp_dir("acl_case");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["admin-key".into()];
    let db = TrajectDb::open(cfg).expect("open db");

    db.query("CREATE ROLE role_lower WRITE API_KEY 'key-acme-lower'")
        .unwrap();
    db.query("GRANT SELECT ON spans TO role_lower").unwrap();
    db.query("CREATE POLICY pol_lower ON spans FOR role_lower USING project_id = 'acme'")
        .unwrap();

    db.query("CREATE ROLE role_upper WRITE API_KEY 'key-acme-upper'")
        .unwrap();
    db.query("GRANT SELECT ON spans TO role_upper").unwrap();
    db.query("CREATE POLICY pol_upper ON spans FOR role_upper USING project_id = 'ACME'")
        .unwrap();

    assert!(IcebergRestCatalog::namespace_allowed(
        "acme",
        false,
        &["rls:project_id=acme".into()]
    ));
    assert!(
        !IcebergRestCatalog::namespace_allowed("acme", false, &["rls:project_id=ACME".into()]),
        "tenant 'ACME' must not match namespace 'acme'"
    );
    assert!(
        !IcebergRestCatalog::namespace_allowed("ACME", false, &["acme".into()]),
        "tenant 'acme' must not match namespace 'ACME'"
    );

    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server");

    // Admin creates both 'acme' and 'ACME' namespaces and a table inside 'acme'.
    assert_eq!(
        http_req(
            &srv.addr,
            "POST",
            "/v1/namespaces",
            Some("admin-key"),
            br#"{"namespace":["acme"]}"#,
        )
        .0,
        200
    );
    assert_eq!(
        http_req(
            &srv.addr,
            "POST",
            "/v1/namespaces",
            Some("admin-key"),
            br#"{"namespace":["ACME"]}"#,
        )
        .0,
        200
    );
    assert_eq!(
        http_req(
            &srv.addr,
            "POST",
            "/v1/namespaces/acme/tables",
            Some("admin-key"),
            br#"{"name":"secret_tbl","schema":{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true}]}}"#,
        )
        .0,
        200
    );

    // Tenant 'ACME' must only list 'ACME' (never 'acme').
    let (st_list, list_body) = http_req(
        &srv.addr,
        "GET",
        "/v1/namespaces",
        Some("key-acme-upper"),
        &[],
    );
    assert_eq!(st_list, 200, "{list_body}");
    let ns_list = parse_json(&list_body);
    let ns_arr = ns_list
        .get("namespaces")
        .and_then(|v| v.as_array())
        .expect("namespaces array");
    assert_eq!(ns_arr.len(), 1, "ACME must see only its own namespace: {list_body}");
    assert_eq!(
        ns_arr[0].as_array().and_then(|a| a.first()).and_then(|v| v.as_str()),
        Some("ACME")
    );

    // Tenant 'ACME' must be denied (403) reading, creating, dropping, or mutating refs in 'acme'.
    for (method, path, body) in [
        ("GET", "/v1/namespaces/acme", b"" as &[u8]),
        ("GET", "/v1/namespaces/acme/tables", b""),
        ("GET", "/v1/namespaces/acme/tables/secret_tbl", b""),
        (
            "POST",
            "/v1/namespaces/acme/tables",
            br#"{"name":"intruder","schema":{"fields":[{"id":1,"name":"x","type":"string"}]}}"#,
        ),
        ("DELETE", "/v1/namespaces/acme/tables/secret_tbl", b""),
        ("DELETE", "/v1/namespaces/acme", b""),
        (
            "POST",
            "/api/v1/iceberg/v1/namespaces/acme/tables/secret_tbl/refs",
            br#"{"ref_name":"hijack","type":"branch","snapshot_id":1}"#,
        ),
    ] {
        let (st, resp) = http_req(&srv.addr, method, path, Some("key-acme-upper"), body);
        assert_eq!(
            st, 403,
            "tenant 'ACME' must be denied on {method} {path}, got {st}: {resp}"
        );
    }

    // Tenant 'acme' can still read its own table.
    let (st_own, own_body) = http_req(
        &srv.addr,
        "GET",
        "/v1/namespaces/acme/tables/secret_tbl",
        Some("key-acme-lower"),
        &[],
    );
    assert_eq!(st_own, 200, "{own_body}");

    srv.stop();
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_02_drop_table_purge_deletes_files_and_recreate_gets_fresh_uuid() {
    let dir = fresh_temp_dir("purge_uuid");
    let custom_tbl_dir = dir.join("custom_tbl");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["admin-key".into()];
    let db = TrajectDb::open(cfg).expect("open db");
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server");

    assert_eq!(
        http_req(
            &srv.addr,
            "POST",
            "/v1/namespaces",
            Some("admin-key"),
            br#"{"namespace":["lake_ns"]}"#,
        )
        .0,
        200
    );

    let loc_uri = local_file_uri(&custom_tbl_dir);
    let create_payload = format!(
        r#"{{"name":"events","location":"{loc_uri}","schema":{{"type":"struct","fields":[{{"id":1,"name":"id","type":"long","required":true}},{{"id":2,"name":"label","type":"string","required":false}}]}}}}"#
    );
    let (st1, body1) = http_req(
        &srv.addr,
        "POST",
        "/v1/namespaces/lake_ns/tables",
        Some("admin-key"),
        create_payload.as_bytes(),
    );
    assert_eq!(st1, 200, "{body1}");
    let j1 = parse_json(&body1);
    let uuid_1 = j1
        .get("metadata")
        .and_then(|m| m.get("table-uuid"))
        .and_then(|v| v.as_str())
        .expect("uuid_1")
        .to_string();
    let meta_loc_1 = j1
        .get("metadata-location")
        .and_then(|v| v.as_str())
        .expect("meta_loc_1")
        .to_string();

    // Stage a real exported Iceberg data file, manifest, and manifest list inside the table dir.
    let stage_dir = dir.join("stage_export");
    let rep = export_iceberg_v2_local(
        &stage_dir,
        "events",
        &["id".into(), "label".into()],
        &[vec![JsonValue::Int(42), JsonValue::String("secret".into())]],
    )
    .expect("export staged files");
    let data_dir = custom_tbl_dir.join("data");
    let meta_dir = custom_tbl_dir.join("metadata");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&meta_dir).unwrap();
    let staged_data = data_dir.join("part-0001.parquet");
    let staged_manifest = meta_dir.join("m-0001.avro");
    let staged_ml = meta_dir.join("snap-101.avro");
    fs::copy(&rep.data_file_path, &staged_data).unwrap();
    fs::copy(&rep.manifest_path, &staged_manifest).unwrap();
    fs::copy(&rep.manifest_list_path, &staged_ml).unwrap();

    let commit_body = format!(
        r#"{{"requirements":[],"updates":[{{"action":"add-snapshot","snapshot":{{"snapshot-id":101,"manifest-list":"{}","summary":{{"operation":"append","added-records":"1"}}}}}},{{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":101}}]}}"#,
        local_file_uri(&staged_ml)
    );
    let (st_c, body_c) = http_req(
        &srv.addr,
        "POST",
        "/v1/namespaces/lake_ns/tables/events",
        Some("admin-key"),
        commit_body.as_bytes(),
    );
    assert_eq!(st_c, 200, "{body_c}");
    let c_meta_loc = parse_json(&body_c)
        .get("metadata-location")
        .and_then(|v| v.as_str())
        .expect("c_meta_loc")
        .to_string();
    assert!(Path::new(&c_meta_loc).exists());
    assert!(staged_data.exists());
    assert!(staged_manifest.exists());
    assert!(staged_ml.exists());

    // DROP TABLE with purgeRequested=true MUST delete all underlying data, manifests, and metadata!
    let (st_drop, drop_body) = http_req(
        &srv.addr,
        "DELETE",
        "/v1/namespaces/lake_ns/tables/events?purgeRequested=true",
        Some("admin-key"),
        &[],
    );
    assert_eq!(st_drop, 204, "{drop_body}");
    assert!(
        !staged_data.exists(),
        "purgeRequested=true must delete data files"
    );
    assert!(
        !staged_manifest.exists(),
        "purgeRequested=true must delete manifests"
    );
    assert!(
        !staged_ml.exists(),
        "purgeRequested=true must delete manifest lists"
    );
    assert!(
        !Path::new(&meta_loc_1).exists() && !Path::new(&c_meta_loc).exists(),
        "purgeRequested=true must delete metadata JSON files"
    );

    // Re-creating the table with the exact same name and location MUST yield a fresh table-uuid
    // and zero snapshots / zero dropped rows.
    let (st2, body2) = http_req(
        &srv.addr,
        "POST",
        "/v1/namespaces/lake_ns/tables",
        Some("admin-key"),
        create_payload.as_bytes(),
    );
    assert_eq!(st2, 200, "{body2}");
    let j2 = parse_json(&body2);
    let uuid_2 = j2
        .get("metadata")
        .and_then(|m| m.get("table-uuid"))
        .and_then(|v| v.as_str())
        .expect("uuid_2")
        .to_string();
    assert_ne!(
        uuid_1, uuid_2,
        "re-created table must get a fresh table-uuid"
    );
    let snaps2 = j2
        .get("metadata")
        .and_then(|m| m.get("snapshots"))
        .and_then(|v| v.as_array())
        .expect("snapshots");
    assert!(snaps2.is_empty(), "re-created table must have no snapshots");

    let (_, rows) = read_iceberg_table_to_rows(&loc_uri, &dir, None, None)
        .expect("read recreated empty table");
    assert!(
        rows.is_empty(),
        "re-created table must not read dropped data: {rows:?}"
    );

    srv.stop();
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_03_commit_applies_schema_properties_and_actual_operation() {
    let dir = fresh_temp_dir("commit_updates");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["admin-key".into()];
    let db = TrajectDb::open(cfg).expect("open db");
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server");

    assert_eq!(
        http_req(
            &srv.addr,
            "POST",
            "/v1/namespaces",
            Some("admin-key"),
            br#"{"namespace":["ops_ns"]}"#,
        )
        .0,
        200
    );
    let (st_ct, body_ct) = http_req(
        &srv.addr,
        "POST",
        "/v1/namespaces/ops_ns/tables",
        Some("admin-key"),
        br#"{"name":"metrics","schema":{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true},{"id":2,"name":"name","type":"string","required":false}]}}"#,
    );
    assert_eq!(st_ct, 200, "{body_ct}");
    let ct_json = parse_json(&body_ct);
    let table_loc = ct_json
        .get("metadata")
        .and_then(|m| m.get("location"))
        .and_then(|v| v.as_str())
        .expect("location")
        .trim_end_matches('/')
        .to_string();

    // 1. Property updates (set-properties + remove-properties) without add-snapshot.
    let (st_p1, body_p1) = http_req(
        &srv.addr,
        "POST",
        "/v1/namespaces/ops_ns/tables/metrics",
        Some("admin-key"),
        br#"{"requirements":[],"updates":[{"action":"set-properties","updates":{"owner":"mlops","retention":"30d"}}]}"#,
    );
    assert_eq!(st_p1, 200, "{body_p1}");
    let props1 = parse_json(&body_p1)
        .get("metadata")
        .and_then(|m| m.get("properties"))
        .cloned()
        .expect("properties");
    assert_eq!(
        props1.get("owner").and_then(|v| v.as_str()),
        Some("mlops")
    );
    assert_eq!(
        props1.get("retention").and_then(|v| v.as_str()),
        Some("30d")
    );

    let (st_p2, body_p2) = http_req(
        &srv.addr,
        "POST",
        "/v1/namespaces/ops_ns/tables/metrics",
        Some("admin-key"),
        br#"{"requirements":[],"updates":[{"action":"remove-properties","removals":["retention"]}]}"#,
    );
    assert_eq!(st_p2, 200, "{body_p2}");
    let props2 = parse_json(&body_p2)
        .get("metadata")
        .and_then(|m| m.get("properties"))
        .cloned()
        .expect("properties");
    assert_eq!(props2.get("retention"), None);
    assert_eq!(
        props2.get("owner").and_then(|v| v.as_str()),
        Some("mlops")
    );

    // 2. Schema evolution (add-schema + set-current-schema with schema-id: -1).
    let schema_commit = br#"{"requirements":[{"type":"assert-current-schema-id","current-schema-id":0}],"updates":[{"action":"add-schema","schema":{"type":"struct","schema-id":1,"fields":[{"id":1,"name":"id","type":"long","required":true},{"id":2,"name":"name","type":"string","required":false},{"id":3,"name":"score","type":"double","required":false}]},"last-column-id":3},{"action":"set-current-schema","schema-id":-1}]}"#;
    let (st_sc, body_sc) = http_req(
        &srv.addr,
        "POST",
        "/v1/namespaces/ops_ns/tables/metrics",
        Some("admin-key"),
        schema_commit,
    );
    assert_eq!(st_sc, 200, "{body_sc}");
    let sc_meta = parse_json(&body_sc)
        .get("metadata")
        .cloned()
        .expect("metadata");
    assert_eq!(
        sc_meta.get("current-schema-id").and_then(|v| v.as_i64()),
        Some(1)
    );
    assert_eq!(
        sc_meta.get("last-column-id").and_then(|v| v.as_i64()),
        Some(3)
    );
    let schemas = sc_meta
        .get("schemas")
        .and_then(|v| v.as_array())
        .expect("schemas");
    assert_eq!(schemas.len(), 2);
    assert_eq!(
        schemas[1]
            .get("fields")
            .and_then(|v| v.as_array())
            .map(<[JsonValue]>::len),
        Some(3)
    );

    // 3. Snapshots record exact operation ('append', 'overwrite', 'delete', 'replace') and summary.
    let mut parent: Option<i64> = None;
    for (idx, op) in ["append", "overwrite", "delete", "replace"]
        .iter()
        .enumerate()
    {
        let sid = 500 + idx as i64;
        let req_part = match parent {
            None => r#"{"type":"assert-ref-snapshot-id","ref":"main","snapshot-id":null}"#.into(),
            Some(p) => {
                format!(r#"{{"type":"assert-ref-snapshot-id","ref":"main","snapshot-id":{p}}}"#)
            }
        };
        let body = format!(
            r#"{{"requirements":[{req_part}],"updates":[{{"action":"add-snapshot","snapshot":{{"snapshot-id":{sid},"manifest-list":"{table_loc}/metadata/snap-{sid}.avro","schema-id":1,"summary":{{"operation":"{op}","deleted-data-files":"2","added-records":"7"}}}}}},{{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":{sid}}}]}}"#
        );
        let (st, resp) = http_req(
            &srv.addr,
            "POST",
            "/v1/namespaces/ops_ns/tables/metrics",
            Some("admin-key"),
            body.as_bytes(),
        );
        assert_eq!(st, 200, "op={op} failed: {resp}");
        parent = Some(sid);
    }

    let (st_ld, body_ld) = http_req(
        &srv.addr,
        "GET",
        "/v1/namespaces/ops_ns/tables/metrics",
        Some("admin-key"),
        &[],
    );
    assert_eq!(st_ld, 200, "{body_ld}");
    let loaded_snaps = parse_json(&body_ld)
        .get("metadata")
        .and_then(|m| m.get("snapshots"))
        .and_then(|v| v.as_array())
        .map(|s| s.to_vec())
        .expect("snapshots");
    assert_eq!(loaded_snaps.len(), 4);
    for (idx, expected_op) in ["append", "overwrite", "delete", "replace"]
        .iter()
        .enumerate()
    {
        let sum = loaded_snaps[idx].get("summary").expect("summary");
        assert_eq!(
            sum.get("operation").and_then(|v| v.as_str()),
            Some(*expected_op),
            "snapshot {idx} lost its operation"
        );
        assert_eq!(
            sum.get("deleted-data-files").and_then(|v| v.as_str()),
            Some("2")
        );
        assert_eq!(
            sum.get("added-records").and_then(|v| v.as_str()),
            Some("7")
        );
    }

    srv.stop();
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_04_branch_targeted_commits_check_and_advance_target_branch_only() {
    let dir = fresh_temp_dir("branch_commit");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["admin-key".into()];
    let db = TrajectDb::open(cfg).expect("open db");
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server");

    assert_eq!(
        http_req(
            &srv.addr,
            "POST",
            "/v1/namespaces",
            Some("admin-key"),
            br#"{"namespace":["branch_ns"]}"#,
        )
        .0,
        200
    );
    let (st_ct, body_ct) = http_req(
        &srv.addr,
        "POST",
        "/v1/namespaces/branch_ns/tables",
        Some("admin-key"),
        br#"{"name":"runs","schema":{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true}]}}"#,
    );
    assert_eq!(st_ct, 200, "{body_ct}");
    let table_loc = parse_json(&body_ct)
        .get("metadata")
        .and_then(|m| m.get("location"))
        .and_then(|v| v.as_str())
        .expect("location")
        .trim_end_matches('/')
        .to_string();

    // Commit snap 1001 to main.
    let c1 = format!(
        r#"{{"requirements":[{{"type":"assert-ref-snapshot-id","ref":"main","snapshot-id":null}}],"updates":[{{"action":"add-snapshot","snapshot":{{"snapshot-id":1001,"manifest-list":"{table_loc}/metadata/s1001.avro","summary":{{"operation":"append"}}}}}},{{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":1001}}]}}"#
    );
    assert_eq!(
        http_req(
            &srv.addr,
            "POST",
            "/v1/namespaces/branch_ns/tables/runs",
            Some("admin-key"),
            c1.as_bytes(),
        )
        .0,
        200
    );

    // Create branch 'dev' pointing at 1001.
    let mk_dev = br#"{"requirements":[],"updates":[{"action":"set-snapshot-ref","ref-name":"dev","type":"branch","snapshot-id":1001}]}"#;
    let (st_dev, body_dev) = http_req(
        &srv.addr,
        "POST",
        "/v1/namespaces/branch_ns/tables/runs",
        Some("admin-key"),
        mk_dev,
    );
    assert_eq!(st_dev, 200, "{body_dev}");

    // Advance 'main' to 1002 so main=1002 and dev=1001 diverge.
    let c2 = format!(
        r#"{{"requirements":[{{"type":"assert-ref-snapshot-id","ref":"main","snapshot-id":1001}}],"updates":[{{"action":"add-snapshot","snapshot":{{"snapshot-id":1002,"manifest-list":"{table_loc}/metadata/s1002.avro","summary":{{"operation":"append"}}}}}},{{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":1002}}]}}"#
    );
    assert_eq!(
        http_req(
            &srv.addr,
            "POST",
            "/v1/namespaces/branch_ns/tables/runs",
            Some("admin-key"),
            c2.as_bytes(),
        )
        .0,
        200
    );

    // Targeting 'dev' with main's snapshot (1002) MUST fail with 409!
    let bad_dev = format!(
        r#"{{"requirements":[{{"type":"assert-ref-snapshot-id","ref":"dev","snapshot-id":1002}}],"updates":[{{"action":"add-snapshot","snapshot":{{"snapshot-id":2000,"manifest-list":"{table_loc}/metadata/s2000.avro","summary":{{"operation":"append"}}}}}},{{"action":"set-snapshot-ref","ref-name":"dev","type":"branch","snapshot-id":2000}}]}}"#
    );
    let (st_bad, bad_body) = http_req(
        &srv.addr,
        "POST",
        "/v1/namespaces/branch_ns/tables/runs",
        Some("admin-key"),
        bad_dev.as_bytes(),
    );
    assert_eq!(
        st_bad, 409,
        "assert-ref-snapshot-id on 'dev' must check 'dev' (1001), not 'main' (1002): {bad_body}"
    );

    // Targeting 'dev' with dev's actual snapshot (1001) MUST succeed and leave 'main' at 1002!
    let good_dev = format!(
        r#"{{"requirements":[{{"type":"assert-ref-snapshot-id","ref":"dev","snapshot-id":1001}}],"updates":[{{"action":"add-snapshot","snapshot":{{"snapshot-id":2001,"parent-snapshot-id":1001,"manifest-list":"{table_loc}/metadata/s2001.avro","summary":{{"operation":"append"}}}}}},{{"action":"set-snapshot-ref","ref-name":"dev","type":"branch","snapshot-id":2001}}]}}"#
    );
    let (st_ok, body_ok) = http_req(
        &srv.addr,
        "POST",
        "/v1/namespaces/branch_ns/tables/runs",
        Some("admin-key"),
        good_dev.as_bytes(),
    );
    assert_eq!(st_ok, 200, "{body_ok}");
    let meta = parse_json(&body_ok)
        .get("metadata")
        .cloned()
        .expect("metadata");
    assert_eq!(
        meta.get("current-snapshot-id").and_then(|v| v.as_i64()),
        Some(1002),
        "branch commit to 'dev' must NOT move current-snapshot-id ('main')"
    );
    assert_eq!(
        meta.get("refs")
            .and_then(|r| r.get("main"))
            .and_then(|m| m.get("snapshot-id"))
            .and_then(|v| v.as_i64()),
        Some(1002),
        "branch commit to 'dev' must NOT move refs.main"
    );
    assert_eq!(
        meta.get("refs")
            .and_then(|r| r.get("dev"))
            .and_then(|d| d.get("snapshot-id"))
            .and_then(|v| v.as_i64()),
        Some(2001),
        "branch commit to 'dev' must advance refs.dev to 2001"
    );

    srv.stop();
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_05_create_table_preserves_complex_types_and_partition_spec() {
    let dir = fresh_temp_dir("complex_types");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["admin-key".into()];
    let db = TrajectDb::open(cfg).expect("open db");
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server");

    assert_eq!(
        http_req(
            &srv.addr,
            "POST",
            "/v1/namespaces",
            Some("admin-key"),
            br#"{"namespace":["types_ns"]}"#,
        )
        .0,
        200
    );

    let create_req = br#"{
        "name": "complex_tbl",
        "schema": {
            "type": "struct",
            "schema-id": 0,
            "fields": [
                {"id": 1, "name": "id", "required": true, "type": "long"},
                {"id": 2, "name": "ts", "required": true, "type": "timestamptz"},
                {
                    "id": 3,
                    "name": "tags",
                    "required": false,
                    "type": {"type": "list", "element-id": 4, "element": "string", "element-required": false}
                },
                {
                    "id": 5,
                    "name": "attrs",
                    "required": false,
                    "type": {"type": "map", "key-id": 6, "key": "string", "value-id": 7, "value": "long", "value-required": true}
                },
                {
                    "id": 8,
                    "name": "meta",
                    "required": false,
                    "type": {
                        "type": "struct",
                        "fields": [
                            {"id": 9, "name": "region", "required": true, "type": "string"},
                            {"id": 10, "name": "score", "required": false, "type": "double"}
                        ]
                    }
                }
            ]
        },
        "partition-spec": {
            "spec-id": 0,
            "fields": [
                {"source-id": 2, "field-id": 1000, "name": "ts_day", "transform": "day"}
            ]
        }
    }"#;
    let (st, body) = http_req(
        &srv.addr,
        "POST",
        "/v1/namespaces/types_ns/tables",
        Some("admin-key"),
        create_req,
    );
    assert_eq!(st, 200, "{body}");

    let (st_ld, body_ld) = http_req(
        &srv.addr,
        "GET",
        "/v1/namespaces/types_ns/tables/complex_tbl",
        Some("admin-key"),
        &[],
    );
    assert_eq!(st_ld, 200, "{body_ld}");
    let meta = parse_json(&body_ld)
        .get("metadata")
        .cloned()
        .expect("metadata");
    assert_eq!(
        meta.get("last-column-id").and_then(|v| v.as_i64()),
        Some(10)
    );
    let fields = meta
        .get("schemas")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .and_then(|s| s.get("fields"))
        .and_then(|v| v.as_array())
        .expect("schema fields");
    assert_eq!(fields.len(), 5);

    let tags_ty = fields[2].get("type").expect("tags type");
    assert_eq!(tags_ty.get("type").and_then(|v| v.as_str()), Some("list"));
    assert_eq!(tags_ty.get("element-id").and_then(|v| v.as_i64()), Some(4));
    assert_eq!(
        tags_ty.get("element").and_then(|v| v.as_str()),
        Some("string")
    );

    let attrs_ty = fields[3].get("type").expect("attrs type");
    assert_eq!(attrs_ty.get("type").and_then(|v| v.as_str()), Some("map"));
    assert_eq!(attrs_ty.get("key-id").and_then(|v| v.as_i64()), Some(6));
    assert_eq!(attrs_ty.get("value-id").and_then(|v| v.as_i64()), Some(7));
    assert_eq!(
        attrs_ty.get("value").and_then(|v| v.as_str()),
        Some("long")
    );

    let meta_ty = fields[4].get("type").expect("meta type");
    assert_eq!(meta_ty.get("type").and_then(|v| v.as_str()), Some("struct"));
    let nested = meta_ty
        .get("fields")
        .and_then(|v| v.as_array())
        .expect("nested fields");
    assert_eq!(nested.len(), 2);
    assert_eq!(
        nested[0].get("name").and_then(|v| v.as_str()),
        Some("region")
    );
    assert_eq!(
        nested[1].get("type").and_then(|v| v.as_str()),
        Some("double")
    );

    let pfields = meta
        .get("partition-specs")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .and_then(|ps| ps.get("fields"))
        .and_then(|v| v.as_array())
        .expect("partition-spec fields");
    assert_eq!(pfields.len(), 1, "partition spec must not be dropped");
    assert_eq!(pfields[0].get("source-id").and_then(|v| v.as_i64()), Some(2));
    assert_eq!(
        pfields[0].get("field-id").and_then(|v| v.as_i64()),
        Some(1000)
    );
    assert_eq!(
        pfields[0].get("name").and_then(|v| v.as_str()),
        Some("ts_day")
    );
    assert_eq!(
        pfields[0].get("transform").and_then(|v| v.as_str()),
        Some("day")
    );
    assert_eq!(
        meta.get("last-partition-id").and_then(|v| v.as_i64()),
        Some(1000)
    );

    srv.stop();
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_06_config_prefix_routes_work_end_to_end_like_standard_rest_client() {
    let dir = fresh_temp_dir("prefix_routes");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["admin-key".into()];
    let db = TrajectDb::open(cfg).expect("open db");

    db.query("CREATE ROLE role_p WRITE API_KEY 'key-tenant-p'")
        .unwrap();
    db.query("GRANT SELECT ON spans TO role_p").unwrap();
    db.query("CREATE POLICY pol_p ON spans FOR role_p USING project_id = 'tenant_p'")
        .unwrap();

    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server");

    // 1. Discover prefix from GET /v1/config (exactly as pyiceberg / Iceberg Java do).
    let (st_cfg, body_cfg) = http_req(&srv.addr, "GET", "/v1/config", Some("admin-key"), &[]);
    assert_eq!(st_cfg, 200, "{body_cfg}");
    let prefix = parse_json(&body_cfg)
        .get("overrides")
        .and_then(|o| o.get("prefix"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_default();
    let base = if prefix.is_empty() {
        "/v1".to_string()
    } else {
        format!("/v1/{prefix}")
    };

    // 2. Drive the full namespace + table lifecycle using `/v1/{prefix}/...`.
    let (st, b) = http_req(
        &srv.addr,
        "POST",
        &format!("{base}/namespaces"),
        Some("admin-key"),
        br#"{"namespace":["tenant_p"]}"#,
    );
    assert_eq!(st, 200, "POST {base}/namespaces: {b}");

    let (st, b) = http_req(
        &srv.addr,
        "GET",
        &format!("{base}/namespaces"),
        Some("key-tenant-p"),
        &[],
    );
    assert_eq!(st, 200, "GET {base}/namespaces: {b}");
    assert!(b.contains("tenant_p"), "{b}");

    let (st, b) = http_req(
        &srv.addr,
        "GET",
        &format!("{base}/namespaces/tenant_p"),
        Some("key-tenant-p"),
        &[],
    );
    assert_eq!(st, 200, "GET {base}/namespaces/tenant_p: {b}");

    let (st, b) = http_req(
        &srv.addr,
        "HEAD",
        &format!("{base}/namespaces/tenant_p"),
        Some("key-tenant-p"),
        &[],
    );
    assert!(st == 200 || st == 204, "HEAD {base}/namespaces/tenant_p: {st} {b}");

    let (st, b) = http_req(
        &srv.addr,
        "POST",
        &format!("{base}/namespaces/tenant_p/tables"),
        Some("key-tenant-p"),
        br#"{"name":"items","schema":{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true}]}}"#,
    );
    assert_eq!(st, 200, "POST {base}/namespaces/tenant_p/tables: {b}");
    let tloc = parse_json(&b)
        .get("metadata")
        .and_then(|m| m.get("location"))
        .and_then(|v| v.as_str())
        .expect("location")
        .trim_end_matches('/')
        .to_string();

    let (st, b) = http_req(
        &srv.addr,
        "GET",
        &format!("{base}/namespaces/tenant_p/tables"),
        Some("key-tenant-p"),
        &[],
    );
    assert_eq!(st, 200, "GET tables: {b}");
    assert!(b.contains("items"), "{b}");

    let (st, b) = http_req(
        &srv.addr,
        "GET",
        &format!("{base}/namespaces/tenant_p/tables/items"),
        Some("key-tenant-p"),
        &[],
    );
    assert_eq!(st, 200, "GET table: {b}");

    let (st, b) = http_req(
        &srv.addr,
        "HEAD",
        &format!("{base}/namespaces/tenant_p/tables/items"),
        Some("key-tenant-p"),
        &[],
    );
    assert!(st == 200 || st == 204, "HEAD table: {st} {b}");

    let commit_body = format!(
        r#"{{"requirements":[],"updates":[{{"action":"add-snapshot","snapshot":{{"snapshot-id":77,"manifest-list":"{tloc}/metadata/s77.avro","summary":{{"operation":"append"}}}}}},{{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":77}}]}}"#
    );
    let (st, b) = http_req(
        &srv.addr,
        "POST",
        &format!("{base}/namespaces/tenant_p/tables/items"),
        Some("key-tenant-p"),
        commit_body.as_bytes(),
    );
    assert_eq!(st, 200, "POST commit: {b}");

    // Cross-tenant access via prefixed path MUST still fail with 403!
    let (st_deny, _) = http_req(
        &srv.addr,
        "GET",
        &format!("{base}/namespaces/other_tenant/tables"),
        Some("key-tenant-p"),
        &[],
    );
    assert_eq!(st_deny, 403);

    let (st, b) = http_req(
        &srv.addr,
        "DELETE",
        &format!("{base}/namespaces/tenant_p/tables/items?purgeRequested=true"),
        Some("key-tenant-p"),
        &[],
    );
    assert_eq!(st, 204, "DELETE table: {b}");

    let (st, b) = http_req(
        &srv.addr,
        "DELETE",
        &format!("{base}/namespaces/tenant_p"),
        Some("admin-key"),
        &[],
    );
    assert_eq!(st, 204, "DELETE namespace: {b}");

    srv.stop();
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_07_avro_deflate_manifests_readable_by_iceberg_tvf_and_external_table() {
    let dir = fresh_temp_dir("avro_deflate");
    let exports_dir = dir.join("exports");
    let tbl_dir = exports_dir.join("deflate_tbl");
    fs::create_dir_all(&exports_dir).unwrap();

    let cols = vec!["id".into(), "label".into()];
    let rows = vec![
        vec![JsonValue::Int(1), JsonValue::String("alpha".into())],
        vec![JsonValue::Int(2), JsonValue::String("beta".into())],
    ];
    let rep = export_iceberg_v2_local(&tbl_dir, "deflate_tbl", &cols, &rows)
        .expect("export baseline iceberg table");

    // Re-encode BOTH manifest-list and manifest with Avro 'deflate' (RFC 1951 raw deflate, pyiceberg default).
    let ml_raw = fs::read(&rep.manifest_list_path).expect("read manifest list");
    let mf_raw = fs::read(&rep.manifest_path).expect("read manifest");

    // Also sanity-check snappy decoding directly via decode_avro_ocf.
    let ml_snappy = reencode_avro_ocf_with_codec(&ml_raw, "snappy");
    let decoded_snappy = decode_avro_ocf(&ml_snappy, 16 * 1024 * 1024)
        .expect("decode_avro_ocf must support snappy codec");
    assert_eq!(decoded_snappy.records.len(), 1);

    let ml_deflate = reencode_avro_ocf_with_codec(&ml_raw, "deflate");
    let mf_deflate = reencode_avro_ocf_with_codec(&mf_raw, "deflate");
    fs::write(&rep.manifest_list_path, &ml_deflate).expect("overwrite manifest list with deflate");
    fs::write(&rep.manifest_path, &mf_deflate).expect("overwrite manifest with deflate");

    let decoded_ml = decode_avro_ocf(&ml_deflate, 16 * 1024 * 1024)
        .expect("decode_avro_ocf must support deflate codec");
    assert_eq!(decoded_ml.records.len(), 1);

    let mut cfg = DbConfig::new(&dir).with_external_access_policy(
        trajectdb::storage::external_lake::ExternalAccessPolicy::with_local_root(&exports_dir),
    );
    cfg.copy_allowed_dir = Some(exports_dir.clone());
    let db = TrajectDb::open(cfg).expect("open db");

    // 1. SQL `iceberg('<metadata.json>')` and `iceberg('<table_dir>')` must read deflate manifests!
    let meta_uri = local_file_uri(Path::new(&rep.metadata_path));
    let tvf_res = db
        .query(&format!(
            "SELECT id, label FROM iceberg('{meta_uri}') ORDER BY id ASC"
        ))
        .expect("iceberg() TVF must read deflate manifests");
    assert_eq!(tvf_res.rows.len(), 2);
    assert_eq!(tvf_res.rows[0][0], JsonValue::Int(1));
    assert_eq!(tvf_res.rows[0][1], JsonValue::String("alpha".into()));
    assert_eq!(tvf_res.rows[1][0], JsonValue::Int(2));
    assert_eq!(tvf_res.rows[1][1], JsonValue::String("beta".into()));

    // 2. `CREATE EXTERNAL TABLE ... FORMAT ICEBERG LOCATION '...'` must read deflate manifests!
    let tbl_uri = local_file_uri(&tbl_dir);
    db.query(&format!(
        "CREATE EXTERNAL TABLE ext_deflate FORMAT ICEBERG LOCATION '{tbl_uri}'"
    ))
    .expect("create FORMAT ICEBERG external table");
    let ext_res = db
        .query("SELECT id, label FROM ext_deflate ORDER BY id ASC")
        .expect("FORMAT ICEBERG external table must read deflate manifests");
    assert_eq!(ext_res.rows.len(), 2);
    assert_eq!(ext_res.rows[0][1], JsonValue::String("alpha".into()));
    assert_eq!(ext_res.rows[1][1], JsonValue::String("beta".into()));

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_08_version_hint_numeric_without_newline_and_refs_never_reuse_filenames_across_restart() {
    let dir = fresh_temp_dir("hint_and_refs");

    // 1. Exported Iceberg v2 table writes clean numeric version-hint.text with NO trailing newline.
    let exp_dir = dir.join("exported_tbl");
    export_iceberg_v2_local(
        &exp_dir,
        "exported_tbl",
        &["id".into()],
        &[vec![JsonValue::Int(1)]],
    )
    .expect("export local iceberg");
    let exp_hint = fs::read_to_string(exp_dir.join("metadata/version-hint.text"))
        .expect("read exported version-hint.text");
    assert_eq!(
        exp_hint, "1",
        "exported version-hint.text must be exact numeric '1' without trailing newline, got {exp_hint:?}"
    );
    assert!(
        exp_dir
            .join(format!("metadata/v{exp_hint}.metadata.json"))
            .exists(),
        "DuckDB directory read invariant: metadata/v{{hint}}.metadata.json must exist verbatim"
    );

    // 2. Catalog table + snapshot + refs change + restart + second refs change.
    let db_dir = dir.join("db_data");
    let (meta_dir, ref1_meta_loc) = {
        let mut cfg = DbConfig::new(&db_dir);
        cfg.api_keys = vec!["admin-key".into()];
        let db = TrajectDb::open(cfg).expect("open db 1");
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server 1");

        assert_eq!(
            http_req(
                &srv.addr,
                "POST",
                "/v1/namespaces",
                Some("admin-key"),
                br#"{"namespace":["hint_ns"]}"#,
            )
            .0,
            200
        );
        let (st_ct, body_ct) = http_req(
            &srv.addr,
            "POST",
            "/v1/namespaces/hint_ns/tables",
            Some("admin-key"),
            br#"{"name":"t_hint","schema":{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true}]}}"#,
        );
        assert_eq!(st_ct, 200, "{body_ct}");
        let ct_json = parse_json(&body_ct);
        let tloc = ct_json
            .get("metadata")
            .and_then(|m| m.get("location"))
            .and_then(|v| v.as_str())
            .expect("location")
            .trim_end_matches('/')
            .to_string();
        let meta_loc0 = ct_json
            .get("metadata-location")
            .and_then(|v| v.as_str())
            .expect("meta_loc0")
            .to_string();
        let meta_dir = Path::new(&meta_loc0)
            .parent()
            .expect("meta_dir")
            .to_path_buf();

        let hint0 = fs::read_to_string(meta_dir.join("version-hint.text")).unwrap();
        assert_eq!(hint0, "0", "initial hint must be '0' without newline");

        // Commit snapshot 101.
        let c1 = format!(
            r#"{{"requirements":[],"updates":[{{"action":"add-snapshot","snapshot":{{"snapshot-id":101,"manifest-list":"{tloc}/metadata/s101.avro","summary":{{"operation":"append"}}}}}},{{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":101}}]}}"#
        );
        assert_eq!(
            http_req(
                &srv.addr,
                "POST",
                "/v1/namespaces/hint_ns/tables/t_hint",
                Some("admin-key"),
                c1.as_bytes(),
            )
            .0,
            200
        );
        let hint1 = fs::read_to_string(meta_dir.join("version-hint.text")).unwrap();
        assert_eq!(hint1, "1", "post-commit hint must be '1' without newline");

        // Refs change #1 via /api/v1/iceberg/v1/namespaces/{ns}/tables/{t}/refs.
        let (st_r1, body_r1) = http_req(
            &srv.addr,
            "POST",
            "/api/v1/iceberg/v1/namespaces/hint_ns/tables/t_hint/refs",
            Some("admin-key"),
            br#"{"ref_name":"dev","type":"branch","snapshot_id":101}"#,
        );
        assert_eq!(st_r1, 200, "{body_r1}");
        let ref1_meta_loc = parse_json(&body_r1)
            .get("metadata-location")
            .and_then(|v| v.as_str())
            .expect("ref1 meta loc")
            .to_string();
        let hint2 = fs::read_to_string(meta_dir.join("version-hint.text")).unwrap();
        assert!(
            hint2.chars().all(|c| c.is_ascii_digit()) && !hint2.is_empty(),
            "refs change must write a clean numeric version without newline or filename, got {hint2:?}"
        );
        assert!(
            meta_dir.join(format!("v{hint2}.metadata.json")).exists(),
            "metadata/v{hint2}.metadata.json must exist verbatim"
        );
        assert_eq!(
            Path::new(&ref1_meta_loc)
                .file_name()
                .and_then(|n| n.to_str()),
            Some(format!("v{hint2}.metadata.json").as_str())
        );

        srv.stop();
        drop(db);
        (meta_dir, ref1_meta_loc)
    };

    // 3. Reopen DB (simulating process restart) and perform another refs change!
    let ref1_bytes_before = fs::read(&ref1_meta_loc).expect("read ref1 metadata");
    {
        let mut cfg = DbConfig::new(&db_dir);
        cfg.api_keys = vec!["admin-key".into()];
        let db = TrajectDb::open(cfg).expect("reopen db");
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server 2");

        let (st_r2, body_r2) = http_req(
            &srv.addr,
            "POST",
            "/api/v1/iceberg/v1/namespaces/hint_ns/tables/t_hint/refs",
            Some("admin-key"),
            br#"{"ref_name":"release-1","type":"tag","snapshot_id":101}"#,
        );
        assert_eq!(st_r2, 200, "{body_r2}");
        let ref2_meta_loc = parse_json(&body_r2)
            .get("metadata-location")
            .and_then(|v| v.as_str())
            .expect("ref2 meta loc")
            .to_string();
        assert_ne!(
            ref1_meta_loc, ref2_meta_loc,
            "refs change after restart must not reuse earlier metadata filename"
        );
        assert_eq!(
            fs::read(&ref1_meta_loc).expect("ref1 metadata still intact"),
            ref1_bytes_before,
            "earlier metadata file must never be overwritten after restart"
        );
        let hint3 = fs::read_to_string(meta_dir.join("version-hint.text")).unwrap();
        assert!(
            hint3.chars().all(|c| c.is_ascii_digit()) && !hint3.is_empty(),
            "version-hint.text must remain pure digits without newline, got {hint3:?}"
        );
        assert!(
            meta_dir.join(format!("v{hint3}.metadata.json")).exists(),
            "metadata/v{hint3}.metadata.json must exist verbatim"
        );

        // Delete tag ref -> advances again with clean numeric hint.
        let (st_del, body_del) = http_req(
            &srv.addr,
            "DELETE",
            "/api/v1/iceberg/v1/namespaces/hint_ns/tables/t_hint/refs/release-1",
            Some("admin-key"),
            &[],
        );
        assert_eq!(st_del, 200, "{body_del}");
        let ref3_meta_loc = parse_json(&body_del)
            .get("metadata-location")
            .and_then(|v| v.as_str())
            .expect("ref3 meta loc")
            .to_string();
        assert_ne!(ref2_meta_loc, ref3_meta_loc);
        let hint4 = fs::read_to_string(meta_dir.join("version-hint.text")).unwrap();
        assert!(
            hint4.chars().all(|c| c.is_ascii_digit()) && !hint4.is_empty(),
            "post-delete version-hint.text must remain pure digits without newline, got {hint4:?}"
        );
        assert!(meta_dir.join(format!("v{hint4}.metadata.json")).exists());

        srv.stop();
        drop(db);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_09_rls_whitespace_tenant_acl_rejected() {
    assert!(!IcebergRestCatalog::namespace_allowed(
        "acme",
        false,
        &["rls:project_id=acme ".into()]
    ));
    assert!(!IcebergRestCatalog::namespace_allowed(
        "acme",
        false,
        &["rls:project_id= acme".into()]
    ));
    assert!(IcebergRestCatalog::namespace_allowed_with_case(
        "acme",
        false,
        &["ACME".into()],
        false
    ));
    assert!(!IcebergRestCatalog::namespace_allowed_with_case(
        "acme",
        false,
        &["ACME".into()],
        true
    ));

    let dir = fresh_temp_dir("rls_ws_acl");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["admin-key".into()];
    let db = TrajectDb::open(cfg).expect("open db");

    db.query("CREATE ROLE role_ws WRITE API_KEY 'key-acme-ws'")
        .unwrap();
    db.query("GRANT SELECT ON spans TO role_ws").unwrap();
    db.query("CREATE POLICY pol_ws ON spans FOR role_ws USING project_id = 'acme '")
        .unwrap();

    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server");

    assert_eq!(
        http_req(
            &srv.addr,
            "POST",
            "/v1/namespaces",
            Some("admin-key"),
            br#"{"namespace":["acme"]}"#,
        )
        .0,
        200
    );
    assert_eq!(
        http_req(
            &srv.addr,
            "POST",
            "/v1/namespaces/acme/tables",
            Some("admin-key"),
            br#"{"name":"t","schema":{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true}]}}"#,
        )
        .0,
        200
    );

    for prefix in ["/v1", "/v1/trajectdb"] {
        let (st_list, body_list) = http_req(
            &srv.addr,
            "GET",
            &format!("{prefix}/namespaces"),
            Some("key-acme-ws"),
            &[],
        );
        assert_eq!(st_list, 200, "{prefix}: {body_list}");
        let ns_arr = parse_json(&body_list)
            .get("namespaces")
            .and_then(|v| v.as_array())
            .expect("namespaces array")
            .to_vec();
        assert!(
            ns_arr.is_empty(),
            "{prefix}: whitespace tenant 'acme ' must not list 'acme': {body_list}"
        );

        for (method, suffix, body) in [
            ("GET", "/namespaces/acme/tables/t", b"" as &[u8]),
            (
                "POST",
                "/namespaces/acme/tables",
                br#"{"name":"evil","schema":{"type":"struct","fields":[{"id":1,"name":"id","type":"long"}]}}"#,
            ),
            ("DELETE", "/namespaces/acme/tables/t", b""),
        ] {
            let (st, resp) = http_req(
                &srv.addr,
                method,
                &format!("{prefix}{suffix}"),
                Some("key-acme-ws"),
                body,
            );
            assert_eq!(
                st, 403,
                "{prefix} {method} {suffix} must return 403 for 'acme ': {resp}"
            );
        }
    }

    srv.stop();
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_10_duplicate_add_sort_order_assigns_new_id() {
    let dir = fresh_temp_dir("dup_sort_order");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["admin-key".into()];
    let db = TrajectDb::open(cfg).expect("open db");
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server");

    assert_eq!(
        http_req(
            &srv.addr,
            "POST",
            "/v1/namespaces",
            Some("admin-key"),
            br#"{"namespace":["ns_sort"]}"#,
        )
        .0,
        200
    );
    let create_body = br#"{"name":"t","schema":{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true},{"id":2,"name":"name","type":"string","required":false}]},"write-order":{"order-id":1,"fields":[{"source-id":1,"transform":"identity","direction":"asc","null-order":"nulls-first"}]}}"#;
    assert_eq!(
        http_req(
            &srv.addr,
            "POST",
            "/v1/namespaces/ns_sort/tables",
            Some("admin-key"),
            create_body,
        )
        .0,
        200
    );

    let commit_body = br#"{"requirements":[],"updates":[{"action":"add-sort-order","sort-order":{"order-id":1,"fields":[{"source-id":2,"transform":"identity","direction":"desc","null-order":"nulls-last"}]}},{"action":"set-default-sort-order","sort-order-id":-1}]}"#;
    let (st, resp) = http_req(
        &srv.addr,
        "POST",
        "/v1/namespaces/ns_sort/tables/t",
        Some("admin-key"),
        commit_body,
    );
    assert_eq!(st, 200, "{resp}");
    let meta = parse_json(&resp).get("metadata").unwrap().clone();
    let default_oid = meta
        .get("default-sort-order-id")
        .and_then(|v| v.as_i64())
        .expect("default-sort-order-id");
    assert_ne!(
        default_oid, 1,
        "conflicting add-sort-order must not silently reuse old order-id 1"
    );
    let orders = meta
        .get("sort-orders")
        .and_then(|v| v.as_array())
        .expect("sort-orders");
    let old_order = orders
        .iter()
        .find(|o| o.get("order-id").and_then(|v| v.as_i64()) == Some(1))
        .expect("old order 1 preserved");
    assert_eq!(
        old_order
            .get("fields")
            .and_then(|f| f.as_array())
            .and_then(|a| a.first())
            .and_then(|f| f.get("source-id"))
            .and_then(|v| v.as_i64()),
        Some(1),
        "old order 1 must stay unchanged"
    );
    let new_order = orders
        .iter()
        .find(|o| o.get("order-id").and_then(|v| v.as_i64()) == Some(default_oid))
        .expect("new default order present");
    assert_eq!(
        new_order
            .get("fields")
            .and_then(|f| f.as_array())
            .and_then(|a| a.first())
            .and_then(|f| f.get("source-id"))
            .and_then(|v| v.as_i64()),
        Some(2)
    );
    assert_eq!(
        new_order
            .get("fields")
            .and_then(|f| f.as_array())
            .and_then(|a| a.first())
            .and_then(|f| f.get("direction"))
            .and_then(|v| v.as_str()),
        Some("desc")
    );

    srv.stop();
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_11_rollback_safe_metadata_filenames() {
    let dir = fresh_temp_dir("rollback_safe_meta");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["admin-key".into()];
    let db = TrajectDb::open(cfg).expect("open db");
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server");

    assert_eq!(
        http_req(
            &srv.addr,
            "POST",
            "/v1/namespaces",
            Some("admin-key"),
            br#"{"namespace":["rb"]}"#,
        )
        .0,
        200
    );

    let assert_no_next_collision = |label: &str, resp_body: &str| -> PathBuf {
        let j = parse_json(resp_body);
        let loc = j
            .get("metadata-location")
            .and_then(|v| v.as_str())
            .expect("metadata-location");
        let meta_dir = Path::new(loc).parent().expect("meta_dir").to_path_buf();
        let seq = j
            .get("metadata")
            .and_then(|m| m.get("last-sequence-number"))
            .and_then(|v| v.as_i64())
            .expect("last-sequence-number");
        let next_file = meta_dir.join(format!("v{}.metadata.json", seq + 1));
        assert!(
            !next_file.exists(),
            "{label}: v{}.metadata.json must not exist when last-sequence-number={seq}",
            seq + 1
        );
        meta_dir
    };

    let (st, create_resp) = http_req(
        &srv.addr,
        "POST",
        "/v1/namespaces/rb/tables",
        Some("admin-key"),
        br#"{"name":"t","schema":{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true}]}}"#,
    );
    assert_eq!(st, 200, "{create_resp}");
    let tloc = parse_json(&create_resp)
        .get("metadata")
        .and_then(|m| m.get("location"))
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();

    let c1 = format!(
        r#"{{"requirements":[],"updates":[{{"action":"add-snapshot","snapshot":{{"snapshot-id":1,"manifest-list":"{tloc}/metadata/s1.avro","summary":{{"operation":"append"}}}}}},{{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":1}}]}}"#
    );
    let (st, r1) = http_req(
        &srv.addr,
        "POST",
        "/v1/namespaces/rb/tables/t",
        Some("admin-key"),
        c1.as_bytes(),
    );
    assert_eq!(st, 200, "{r1}");
    assert_no_next_collision("append1", &r1);

    // Refs tag + delete-ref.
    let (st, r_tag) = http_req(
        &srv.addr,
        "POST",
        "/api/v1/iceberg/v1/namespaces/rb/tables/t/refs",
        Some("admin-key"),
        br#"{"ref_name":"x","type":"tag","snapshot_id":1}"#,
    );
    assert_eq!(st, 200, "{r_tag}");
    assert_no_next_collision("refs-add", &r_tag);

    let (st, r_del) = http_req(
        &srv.addr,
        "DELETE",
        "/api/v1/iceberg/v1/namespaces/rb/tables/t/refs/x",
        Some("admin-key"),
        &[],
    );
    assert_eq!(st, 200, "{r_del}");
    assert_no_next_collision("refs-del", &r_del);

    // set-properties-only commit.
    let (st, r_prop) = http_req(
        &srv.addr,
        "POST",
        "/v1/namespaces/rb/tables/t",
        Some("admin-key"),
        br#"{"requirements":[],"updates":[{"action":"set-properties","updates":{"k":"v"}}]}"#,
    );
    assert_eq!(st, 200, "{r_prop}");
    assert_no_next_collision("set-properties-only", &r_prop);

    // add-schema + set-current-schema commit (no snapshot).
    let (st, r_schema) = http_req(
        &srv.addr,
        "POST",
        "/v1/namespaces/rb/tables/t",
        Some("admin-key"),
        br#"{"requirements":[],"updates":[{"action":"add-schema","schema":{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true},{"id":2,"name":"extra","type":"string","required":false}]}},{"action":"set-current-schema","schema-id":-1}]}"#,
    );
    assert_eq!(st, 200, "{r_schema}");
    assert_no_next_collision("add-schema-only", &r_schema);

    // set-snapshot-ref-only commit.
    let (st, r_ref) = http_req(
        &srv.addr,
        "POST",
        "/v1/namespaces/rb/tables/t",
        Some("admin-key"),
        br#"{"requirements":[],"updates":[{"action":"set-snapshot-ref","ref-name":"audit","type":"tag","snapshot-id":1}]}"#,
    );
    assert_eq!(st, 200, "{r_ref}");
    assert_no_next_collision("set-snapshot-ref-only", &r_ref);

    // Explicit-location create -> 2 appends -> DELETE without purge -> re-create -> append.
    let exp_dir = dir.join("explicit_rb");
    fs::create_dir_all(&exp_dir).unwrap();
    let exp_uri = local_file_uri(&exp_dir);
    let exp_create = format!(
        r#"{{"name":"re_t","location":"{exp_uri}","schema":{{"type":"struct","fields":[{{"id":1,"name":"id","type":"long","required":true}}]}}}}"#
    );
    assert_eq!(
        http_req(
            &srv.addr,
            "POST",
            "/v1/namespaces/rb/tables",
            Some("admin-key"),
            exp_create.as_bytes(),
        )
        .0,
        200
    );
    for sid in [10, 11] {
        let c = format!(
            r#"{{"requirements":[],"updates":[{{"action":"add-snapshot","snapshot":{{"snapshot-id":{sid},"manifest-list":"{exp_uri}/metadata/s{sid}.avro","summary":{{"operation":"append"}}}}}},{{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":{sid}}}]}}"#
        );
        assert_eq!(
            http_req(
                &srv.addr,
                "POST",
                "/v1/namespaces/rb/tables/re_t",
                Some("admin-key"),
                c.as_bytes(),
            )
            .0,
            200
        );
    }
    assert_eq!(
        http_req(
            &srv.addr,
            "DELETE",
            "/v1/namespaces/rb/tables/re_t?purgeRequested=false",
            Some("admin-key"),
            &[],
        )
        .0,
        204
    );
    let (st, re_resp) = http_req(
        &srv.addr,
        "POST",
        "/v1/namespaces/rb/tables",
        Some("admin-key"),
        exp_create.as_bytes(),
    );
    assert_eq!(st, 200, "{re_resp}");
    assert_no_next_collision("re-create", &re_resp);

    let c_after = format!(
        r#"{{"requirements":[],"updates":[{{"action":"add-snapshot","snapshot":{{"snapshot-id":20,"manifest-list":"{exp_uri}/metadata/s20.avro","summary":{{"operation":"append"}}}}}},{{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":20}}]}}"#
    );
    let (st, after_resp) = http_req(
        &srv.addr,
        "POST",
        "/v1/namespaces/rb/tables/re_t",
        Some("admin-key"),
        c_after.as_bytes(),
    );
    assert_eq!(st, 200, "{after_resp}");
    let after_meta_dir = assert_no_next_collision("re-create-append", &after_resp);
    let hint = fs::read_to_string(after_meta_dir.join("version-hint.text")).unwrap();
    let walked = after_meta_dir.join(format!("v{}.metadata.json", hint.trim()));
    assert!(walked.exists(), "walked hint file must exist");
    assert_eq!(
        parse_json(&fs::read_to_string(walked).unwrap())
            .get("current-snapshot-id")
            .and_then(|v| v.as_i64()),
        Some(20)
    );

    srv.stop();
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_12_drop_purge_safety_overlap_race_remote_readonly_and_retry() {
    let dir = fresh_temp_dir("purge_safety");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["admin-key".into()];
    let db = TrajectDb::open(cfg).expect("open db");
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server");

    for ns in ["acme", "other"] {
        assert_eq!(
            http_req(
                &srv.addr,
                "POST",
                "/v1/namespaces",
                Some("admin-key"),
                format!(r#"{{"namespace":["{ns}"]}}"#).as_bytes(),
            )
            .0,
            200
        );
    }

    // (a) Shared explicit location refused with 409, A untouched.
    let shared_dir = dir.join("shared_tbl");
    fs::create_dir_all(shared_dir.join("data")).unwrap();
    let shared_data = shared_dir.join("data/part-0.parquet");
    fs::write(&shared_data, b"table-a-data").unwrap();
    let shared_uri = local_file_uri(&shared_dir);
    let create_a = format!(
        r#"{{"name":"a","location":"{shared_uri}","schema":{{"type":"struct","fields":[{{"id":1,"name":"id","type":"long","required":true}}]}}}}"#
    );
    assert_eq!(
        http_req(
            &srv.addr,
            "POST",
            "/v1/namespaces/acme/tables",
            Some("admin-key"),
            create_a.as_bytes(),
        )
        .0,
        200
    );
    let create_b = format!(
        r#"{{"name":"b","location":"{shared_uri}","schema":{{"type":"struct","fields":[{{"id":1,"name":"id","type":"long","required":true}}]}}}}"#
    );
    let (st_b, resp_b) = http_req(
        &srv.addr,
        "POST",
        "/v1/namespaces/other/tables",
        Some("admin-key"),
        create_b.as_bytes(),
    );
    assert_eq!(st_b, 409, "shared location must be refused: {resp_b}");
    assert_eq!(fs::read(&shared_data).unwrap(), b"table-a-data");

    // (c) s3:// purge returns 501 and leaves table intact.
    let s3_create = br#"{"name":"s3_t","location":"s3://bucket/s3_t","schema":{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true}]}}"#;
    assert_eq!(
        http_req(
            &srv.addr,
            "POST",
            "/v1/namespaces/acme/tables",
            Some("admin-key"),
            s3_create,
        )
        .0,
        200
    );
    let (st_s3_del, resp_s3_del) = http_req(
        &srv.addr,
        "DELETE",
        "/v1/namespaces/acme/tables/s3_t?purgeRequested=true",
        Some("admin-key"),
        &[],
    );
    assert_eq!(st_s3_del, 501, "remote purge must return 501: {resp_s3_del}");
    assert_eq!(
        http_req(
            &srv.addr,
            "GET",
            "/v1/namespaces/acme/tables/s3_t",
            Some("admin-key"),
            &[],
        )
        .0,
        200
    );

    // (b) Concurrent drop+purge racing create at the same location (200 barrier-synced races).
    let race_dir = dir.join("race_tbl");
    let race_uri = local_file_uri(&race_dir);
    let race_body = format!(
        r#"{{"name":"race_t","location":"{race_uri}","schema":{{"type":"struct","fields":[{{"id":1,"name":"id","type":"long","required":true}}]}}}}"#
    );
    for _ in 0..200 {
        let _ = http_req(
            &srv.addr,
            "POST",
            "/v1/namespaces/acme/tables",
            Some("admin-key"),
            race_body.as_bytes(),
        );
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let b_del = std::sync::Arc::clone(&barrier);
        let b_cre = std::sync::Arc::clone(&barrier);
        let addr1 = srv.addr.clone();
        let addr2 = srv.addr.clone();
        let b2 = race_body.clone();
        let t_del = std::thread::spawn(move || {
            b_del.wait();
            http_req(
                &addr1,
                "DELETE",
                "/v1/namespaces/acme/tables/race_t?purgeRequested=true",
                Some("admin-key"),
                &[],
            )
            .0
        });
        let t_cre = std::thread::spawn(move || {
            b_cre.wait();
            http_req(
                &addr2,
                "POST",
                "/v1/namespaces/acme/tables",
                Some("admin-key"),
                b2.as_bytes(),
            )
        });
        let _ = t_del.join().unwrap();
        let (st_c, body_c) = t_cre.join().unwrap();
        if st_c == 200 {
            let meta_loc = parse_json(&body_c)
                .get("metadata-location")
                .and_then(|v| v.as_str())
                .unwrap()
                .to_string();
            assert!(
                Path::new(&meta_loc).exists(),
                "re-created table metadata must survive concurrent purge: {meta_loc}"
            );
            assert_eq!(
                http_req(
                    &srv.addr,
                    "GET",
                    "/v1/namespaces/acme/tables/race_t",
                    Some("admin-key"),
                    &[],
                )
                .0,
                200
            );
        }
    }

    // (f) Nested parent-dir location refused with 409 (B3(i)).
    assert_eq!(
        http_req(
            &srv.addr,
            "POST",
            "/v1/namespaces/acme/tables",
            Some("admin-key"),
            br#"{"name":"data","schema":{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true}]}}"#,
        )
        .0,
        200
    );
    let acme_data_dir = dir.join("iceberg_catalog/acme/data");
    fs::create_dir_all(acme_data_dir.join("data")).unwrap();
    let acme_data_file = acme_data_dir.join("data/keep.parquet");
    fs::write(&acme_data_file, b"keep-me").unwrap();
    let ns_parent_uri = local_file_uri(&dir.join("iceberg_catalog/acme"));
    let create_nested = format!(
        r#"{{"name":"x","location":"{ns_parent_uri}","schema":{{"type":"struct","fields":[{{"id":1,"name":"id","type":"long","required":true}}]}}}}"#
    );
    let (st_n, resp_n) = http_req(
        &srv.addr,
        "POST",
        "/v1/namespaces/other/tables",
        Some("admin-key"),
        create_nested.as_bytes(),
    );
    assert_eq!(
        st_n, 409,
        "parent directory location overlapping acme.data must be refused: {resp_n}"
    );
    assert_eq!(fs::read(&acme_data_file).unwrap(), b"keep-me");

    // (d) Read-only parent dir local purge MUST return 500 (never 204), persist pending_purges
    // across a simulated process restart, block overlapping re-create until retried, and complete
    // cleanly on retry DELETE ?purgeRequested=true.
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut active_srv = srv;
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut active_db = db;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        unsafe extern "C" {
            fn geteuid() -> u32;
        }
        // SAFETY: `geteuid` has no preconditions and cannot fail.
        if unsafe { geteuid() } != 0 {
            let ro_dir = dir.join("ro_tbl");
            let ro_data_dir = ro_dir.join("data");
            fs::create_dir_all(&ro_data_dir).unwrap();
            let ro_file = ro_data_dir.join("stuck.parquet");
            fs::write(&ro_file, b"locked").unwrap();
            let ro_uri = local_file_uri(&ro_dir);
            let ro_body = format!(
                r#"{{"name":"ro_t","location":"{ro_uri}","schema":{{"type":"struct","fields":[{{"id":1,"name":"id","type":"long","required":true}}]}}}}"#
            );
            assert_eq!(
                http_req(
                    &active_srv.addr,
                    "POST",
                    "/v1/namespaces/acme/tables",
                    Some("admin-key"),
                    ro_body.as_bytes(),
                )
                .0,
                200
            );
            fs::set_permissions(&ro_data_dir, fs::Permissions::from_mode(0o555)).unwrap();
            let (st_ro, resp_ro) = http_req(
                &active_srv.addr,
                "DELETE",
                "/v1/namespaces/acme/tables/ro_t?purgeRequested=true",
                Some("admin-key"),
                &[],
            );
            // Restore permissions before asserting so cleanup always succeeds even on failure.
            fs::set_permissions(&ro_data_dir, fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(st_ro, 500, "incomplete purge must return 500, never 204: {resp_ro}");
            assert!(ro_file.exists(), "undeletable file must still exist after failed purge");
            let state_text =
                fs::read_to_string(dir.join("iceberg_catalog/catalog_state.json")).unwrap();
            assert!(
                state_text.contains("acme.ro_t"),
                "pending_purges must persist acme.ro_t in catalog_state.json"
            );

            // Simulate process restart while purge is pending.
            active_srv.stop();
            drop(active_db);
            let mut cfg2 = DbConfig::new(&dir);
            cfg2.api_keys = vec!["admin-key".into()];
            active_db = TrajectDb::open(cfg2).expect("reopen db after incomplete purge");
            active_srv =
                spawn_server(active_db.clone(), "127.0.0.1:0", 4).expect("respawn server");

            assert!(ro_file.exists(), "file remains until retry after restart");
            assert_eq!(
                http_req(
                    &active_srv.addr,
                    "POST",
                    "/v1/namespaces/acme/tables",
                    Some("admin-key"),
                    ro_body.as_bytes(),
                )
                .0,
                409,
                "overlapping create must be refused while pending purge exists after restart"
            );
            let (st_retry, resp_retry) = http_req(
                &active_srv.addr,
                "DELETE",
                "/v1/namespaces/acme/tables/ro_t?purgeRequested=true",
                Some("admin-key"),
                &[],
            );
            assert_eq!(st_retry, 204, "retry after restart must finish pending purge: {resp_retry}");
            assert!(!ro_file.exists(), "retry must delete remaining file");
            assert_eq!(
                http_req(
                    &active_srv.addr,
                    "POST",
                    "/v1/namespaces/acme/tables",
                    Some("admin-key"),
                    ro_body.as_bytes(),
                )
                .0,
                200,
                "re-create must succeed once pending purge is cleared"
            );
        }
    }

    // (h) Unconditional crash-between-persist-and-purge simulation (runs on all users/OSes):
    // create table with data + metadata, stop DB, move table entry from namespaces into
    // pending_purges (exact on-disk state if process crashed right after persist_state before
    // any file unlink), restart DB + server, verify overlapping create returns 409, and verify
    // retry DELETE ?purgeRequested=true returns 204 and deletes both data and metadata files.
    let crash_dir = dir.join("crash_tbl");
    fs::create_dir_all(crash_dir.join("data")).unwrap();
    let crash_data = crash_dir.join("data/part-0.parquet");
    fs::write(&crash_data, b"crash-recovery-data").unwrap();
    let crash_uri = local_file_uri(&crash_dir);
    let crash_body = format!(
        r#"{{"name":"crash_t","location":"{crash_uri}","schema":{{"type":"struct","fields":[{{"id":1,"name":"id","type":"long","required":true}}]}}}}"#
    );
    let (st_cr, resp_cr) = http_req(
        &active_srv.addr,
        "POST",
        "/v1/namespaces/acme/tables",
        Some("admin-key"),
        crash_body.as_bytes(),
    );
    assert_eq!(st_cr, 200, "{resp_cr}");
    let crash_meta_loc = parse_json(&resp_cr)
        .get("metadata-location")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();
    assert!(Path::new(&crash_meta_loc).exists());

    active_srv.stop();
    drop(active_db);
    let state_path = dir.join("iceberg_catalog/catalog_state.json");
    let mut state_val = parse_json(&fs::read_to_string(&state_path).unwrap());
    let JsonValue::Object(ref mut root_obj) = state_val else {
        panic!("catalog_state.json root must be object");
    };
    let removed_entry = match root_obj.get_mut("namespaces") {
        Some(JsonValue::Object(ns_map)) => match ns_map.get_mut("acme") {
            Some(JsonValue::Object(acme_obj)) => match acme_obj.get_mut("tables") {
                Some(JsonValue::Object(tbls)) => tbls
                    .remove("crash_t")
                    .expect("crash_t entry in catalog_state.json"),
                _ => panic!("missing acme.tables object"),
            },
            _ => panic!("missing namespaces.acme object"),
        },
        _ => panic!("missing namespaces object"),
    };
    let pp_entry = root_obj
        .entry("pending_purges".to_string())
        .or_insert_with(|| JsonValue::Object(BTreeMap::new()));
    if let JsonValue::Object(pp_obj) = pp_entry {
        pp_obj.insert("acme.crash_t".to_string(), removed_entry);
    } else {
        panic!("pending_purges must be object");
    }
    fs::write(&state_path, state_val.to_canonical_string()).unwrap();

    let mut cfg3 = DbConfig::new(&dir);
    cfg3.api_keys = vec!["admin-key".into()];
    let db3 = TrajectDb::open(cfg3).expect("reopen db after simulated crash");
    let srv3 = spawn_server(db3.clone(), "127.0.0.1:0", 4).expect("respawn server");
    assert_eq!(
        http_req(
            &srv3.addr,
            "GET",
            "/v1/namespaces/acme/tables/crash_t",
            Some("admin-key"),
            &[],
        )
        .0,
        404
    );
    assert!(crash_data.exists() && Path::new(&crash_meta_loc).exists());
    assert_eq!(
        http_req(
            &srv3.addr,
            "POST",
            "/v1/namespaces/acme/tables",
            Some("admin-key"),
            crash_body.as_bytes(),
        )
        .0,
        409,
        "overlapping create must be blocked by pending_purges after crash"
    );
    let (st_cr_retry, resp_cr_retry) = http_req(
        &srv3.addr,
        "DELETE",
        "/v1/namespaces/acme/tables/crash_t?purgeRequested=true",
        Some("admin-key"),
        &[],
    );
    assert_eq!(st_cr_retry, 204, "crash-recovery retry must succeed: {resp_cr_retry}");
    assert!(!crash_data.exists(), "crash-recovery retry must delete data file");
    assert!(
        !Path::new(&crash_meta_loc).exists(),
        "crash-recovery retry must delete metadata file"
    );

    srv3.stop();
    drop(db3);

    // (g) Synthetic overlapping v1.12.0 catalog_state.json fixture (B3(ii)): purging
    // warehouse.acme MUST preserve acme.data nested inside <cat>/warehouse/acme/data!
    let fix_dir = dir.join("upgrade_fixture");
    let wh_acme_dir = fix_dir.join("warehouse/acme");
    let nested_acme_data_dir = wh_acme_dir.join("data");
    fs::create_dir_all(nested_acme_data_dir.join("metadata")).unwrap();
    fs::create_dir_all(nested_acme_data_dir.join("data")).unwrap();
    fs::create_dir_all(wh_acme_dir.join("metadata")).unwrap();
    let nested_file = nested_acme_data_dir.join("data/important.parquet");
    fs::write(&nested_file, b"must-survive").unwrap();
    let nested_meta = nested_acme_data_dir.join("metadata/v0.metadata.json");
    fs::write(&nested_meta, b"{}").unwrap();
    let parent_meta = wh_acme_dir.join("metadata/v0.metadata.json");
    fs::write(&parent_meta, b"{}").unwrap();
    let state_json = format!(
        r#"{{
            "version": 1,
            "namespaces": {{
                "warehouse": {{
                    "properties": {{}},
                    "tables": {{
                        "acme": {{
                            "table_location": "{wh_acme_uri}",
                            "metadata_location": "{parent_meta_str}",
                            "metadata": {{"format-version": 2, "table-uuid": "u1", "location": "{wh_acme_uri}", "last-sequence-number": 0, "snapshots": [], "metadata-log": []}}
                        }}
                    }}
                }},
                "acme": {{
                    "properties": {{}},
                    "tables": {{
                        "data": {{
                            "table_location": "{nested_uri}",
                            "metadata_location": "{nested_meta_str}",
                            "metadata": {{"format-version": 2, "table-uuid": "u2", "location": "{nested_uri}", "last-sequence-number": 0, "snapshots": [], "metadata-log": []}}
                        }}
                    }}
                }}
            }}
        }}"#,
        wh_acme_uri = local_file_uri(&wh_acme_dir),
        parent_meta_str = parent_meta.to_string_lossy().replace('\\', "\\\\"),
        nested_uri = local_file_uri(&nested_acme_data_dir),
        nested_meta_str = nested_meta.to_string_lossy().replace('\\', "\\\\"),
    );
    fs::write(fix_dir.join("catalog_state.json"), state_json).unwrap();
    let cat = IcebergRestCatalog::open(&fix_dir, local_file_uri(&fix_dir)).expect("open fixture");
    let (st_p, resp_p) = cat.drop_table_with_purge("warehouse", "acme", true);
    assert_eq!(st_p, 204, "purge warehouse.acme: {resp_p}");
    assert_eq!(
        fs::read(&nested_file).unwrap(),
        b"must-survive",
        "nested live table acme.data file MUST survive purging warehouse.acme"
    );
    assert!(nested_meta.exists(), "nested live table metadata MUST survive");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_13_set_statistics_spec_action_names() {
    let dir = fresh_temp_dir("set_statistics");
    let cat = IcebergRestCatalog::open(&dir, local_file_uri(&dir)).expect("open cat");
    assert_eq!(cat.create_namespace("ns", BTreeMap::new()).0, 200);
    let schema = parse_json(
        r#"{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true}]}"#,
    );
    assert_eq!(
        cat.create_table_from_spec("ns", "t", Some(&schema), None, None, BTreeMap::new(), None)
            .0,
        200
    );
    let updates = vec![
        parse_json(
            r#"{"action":"set-statistics","statistics":{"snapshot-id":1,"statistics-path":"file:///tmp/s.puffin","file-size-in-bytes":12,"file-footer-size-in-bytes":4,"blob-metadata":[]}}"#,
        ),
        parse_json(
            r#"{"action":"set-partition-statistics","statistics":{"snapshot-id":1,"statistics-path":"file:///tmp/p.parquet","file-size-in-bytes":16}}"#,
        ),
    ];
    let (st, resp) = cat.commit_table_updates("ns", "t", &[], &updates);
    assert_eq!(st, 200, "{resp:?}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_14_as_of_timestamp_rejects_expired_and_other_branch_snapshots() {
    use trajectdb::error::DbError;
    use trajectdb::storage::iceberg_catalog::{IcebergReadTarget, resolve_snapshot_from_metadata};

    let dir = fresh_temp_dir("as_of_ts_expiry_branch");
    let cat = IcebergRestCatalog::open(&dir, local_file_uri(&dir)).expect("open cat");
    assert_eq!(cat.create_namespace("acme", BTreeMap::new()).0, 200);
    let schema = parse_json(
        r#"{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true}]}"#,
    );
    let (st_c, created) =
        cat.create_table_from_spec("acme", "hist", Some(&schema), None, None, BTreeMap::new(), None);
    assert_eq!(st_c, 200, "{created:?}");
    let tloc = created
        .get("metadata")
        .and_then(|m| m.get("location"))
        .and_then(|v| v.as_str())
        .unwrap()
        .trim_end_matches('/')
        .to_string();

    // Case (a): main history S1@1000, S2@2000, S3@3000; tag S1, then expire S2.
    for (sid, parent, ts) in [(101, None, 1000), (202, Some(101), 2000), (303, Some(202), 3000)] {
        let parent_part = parent
            .map(|p| format!(r#","parent-snapshot-id":{p}"#))
            .unwrap_or_default();
        let updates = vec![
            parse_json(&format!(
                r#"{{"action":"add-snapshot","snapshot":{{"snapshot-id":{sid}{parent_part},"timestamp-ms":{ts},"manifest-list":"{tloc}/metadata/s{sid}.avro","summary":{{"operation":"append"}}}}}}"#
            )),
            parse_json(&format!(
                r#"{{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":{sid}}}"#
            )),
        ];
        let (st, resp) = cat.commit_table_updates("acme", "hist", &[], &updates);
        assert_eq!(st, 200, "commit S{sid}: {resp:?}");
    }
    let tag_and_expire = vec![
        parse_json(
            r#"{"action":"set-snapshot-ref","ref-name":"keep_s1","type":"tag","snapshot-id":101}"#,
        ),
        parse_json(r#"{"action":"remove-snapshots","snapshot-ids":[202]}"#),
    ];
    let (st_rm, resp_rm) = cat.commit_table_updates("acme", "hist", &[], &tag_and_expire);
    assert_eq!(st_rm, 200, "tag+expire: {resp_rm:?}");
    let meta_a = resp_rm.get("metadata").unwrap().clone();

    // Timestamp 2500 falls in S2's expired window: MUST return NotFound, never older S1.
    let res_2500 = resolve_snapshot_from_metadata(&meta_a, &IcebergReadTarget::TimestampMs(2500));
    assert!(
        matches!(res_2500, Err(DbError::NotFound(_))),
        "expected NotFound for expired snapshot window at ts=2500, got: {res_2500:?}"
    );
    // Positive controls: ts=3500 resolves S3, and tag ref 'keep_s1' still resolves S1.
    assert_eq!(
        resolve_snapshot_from_metadata(&meta_a, &IcebergReadTarget::TimestampMs(3500))
            .unwrap()
            .unwrap()
            .snapshot_id,
        303
    );
    assert_eq!(
        resolve_snapshot_from_metadata(&meta_a, &IcebergReadTarget::RefName("keep_s1".into()))
            .unwrap()
            .unwrap()
            .snapshot_id,
        101
    );

    // Also test external-writer shape where snapshot-log still lists expired S2 while snapshots lacks it.
    let mut ext_meta = meta_a.clone();
    if let JsonValue::Object(ref mut obj) = ext_meta {
        obj.insert(
            "snapshot-log".into(),
            parse_json(
                r#"[{"timestamp-ms":1000,"snapshot-id":101},{"timestamp-ms":2000,"snapshot-id":202},{"timestamp-ms":3000,"snapshot-id":303}]"#,
            ),
        );
    }
    let res_ext_2500 =
        resolve_snapshot_from_metadata(&ext_meta, &IcebergReadTarget::TimestampMs(2500));
    assert!(
        matches!(res_ext_2500, Err(DbError::NotFound(_))),
        "expected NotFound when snapshot-log entry S2 is missing from snapshots, got: {res_ext_2500:?}"
    );

    // Case (b): dev branch snapshot at 2000, main's first snapshot at 5000.
    let (st_c2, created2) = cat.create_table_from_spec(
        "acme",
        "branched",
        Some(&schema),
        None,
        None,
        BTreeMap::new(),
        None,
    );
    assert_eq!(st_c2, 200, "{created2:?}");
    let tloc2 = created2
        .get("metadata")
        .and_then(|m| m.get("location"))
        .and_then(|v| v.as_str())
        .unwrap()
        .trim_end_matches('/')
        .to_string();
    let updates_b = vec![
        parse_json(&format!(
            r#"{{"action":"add-snapshot","snapshot":{{"snapshot-id":401,"timestamp-ms":2000,"manifest-list":"{tloc2}/metadata/s401.avro","summary":{{"operation":"append"}}}}}}"#
        )),
        parse_json(
            r#"{"action":"set-snapshot-ref","ref-name":"dev","type":"branch","snapshot-id":401}"#,
        ),
        parse_json(&format!(
            r#"{{"action":"add-snapshot","snapshot":{{"snapshot-id":501,"timestamp-ms":5000,"manifest-list":"{tloc2}/metadata/s501.avro","summary":{{"operation":"append"}}}}}}"#
        )),
        parse_json(
            r#"{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":501}"#,
        ),
    ];
    let (st_b, resp_b) = cat.commit_table_updates("acme", "branched", &[], &updates_b);
    assert_eq!(st_b, 200, "branch setup: {resp_b:?}");
    let meta_b = resp_b.get("metadata").unwrap().clone();

    let res_3000 = resolve_snapshot_from_metadata(&meta_b, &IcebergReadTarget::TimestampMs(3000));
    assert!(
        matches!(res_3000, Err(DbError::NotFound(_))),
        "expected NotFound at ts=3000 before main existed (must not return dev snapshot 401), got: {res_3000:?}"
    );
    // Also when snapshot-log is absent, fallback must consider only main's ancestors.
    let mut meta_b_nolog = meta_b.clone();
    if let JsonValue::Object(ref mut obj) = meta_b_nolog {
        obj.remove("snapshot-log");
    }
    let res_3000_nolog =
        resolve_snapshot_from_metadata(&meta_b_nolog, &IcebergReadTarget::TimestampMs(3000));
    assert!(
        matches!(res_3000_nolog, Err(DbError::NotFound(_))),
        "expected NotFound without snapshot-log when only dev snapshot is <= 3000, got: {res_3000_nolog:?}"
    );
    // Positive controls for case (b).
    assert_eq!(
        resolve_snapshot_from_metadata(&meta_b, &IcebergReadTarget::TimestampMs(5500))
            .unwrap()
            .unwrap()
            .snapshot_id,
        501
    );
    assert_eq!(
        resolve_snapshot_from_metadata(&meta_b, &IcebergReadTarget::RefName("dev".into()))
            .unwrap()
            .unwrap()
            .snapshot_id,
        401
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_15_staged_add_snapshot_without_set_ref_does_not_publish_to_main() {
    let dir = fresh_temp_dir("staged_add_snapshot");
    let cat = IcebergRestCatalog::open(&dir, local_file_uri(&dir)).expect("open cat");
    assert_eq!(cat.create_namespace("acme", BTreeMap::new()).0, 200);
    let schema = parse_json(
        r#"{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true}]}"#,
    );
    let (st_c, created) = cat.create_table_from_spec(
        "acme",
        "staged",
        Some(&schema),
        None,
        None,
        BTreeMap::new(),
        None,
    );
    assert_eq!(st_c, 200, "{created:?}");
    let meta0 = created.get("metadata").unwrap();
    let table_uuid = meta0.get("table-uuid").and_then(|v| v.as_str()).unwrap().to_string();
    let tloc = meta0
        .get("location")
        .and_then(|v| v.as_str())
        .unwrap()
        .trim_end_matches('/')
        .to_string();

    // Commit S1 to main.
    let (st1, _) = cat.commit_table_updates(
        "acme",
        "staged",
        &[parse_json(&format!(
            r#"{{"type":"assert-table-uuid","uuid":"{table_uuid}"}}"#
        ))],
        &[
            parse_json(&format!(
                r#"{{"action":"add-snapshot","snapshot":{{"snapshot-id":101,"timestamp-ms":1000,"manifest-list":"{tloc}/metadata/s101.avro","summary":{{"operation":"append"}}}}}}"#
            )),
            parse_json(
                r#"{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":101}"#,
            ),
        ],
    );
    assert_eq!(st1, 200);

    // Writer B commits S3 (parent S1) to main.
    let (st3, _) = cat.commit_table_updates(
        "acme",
        "staged",
        &[
            parse_json(&format!(
                r#"{{"type":"assert-table-uuid","uuid":"{table_uuid}"}}"#
            )),
            parse_json(r#"{"type":"assert-ref-snapshot-id","ref":"main","snapshot-id":101}"#),
        ],
        &[
            parse_json(&format!(
                r#"{{"action":"add-snapshot","snapshot":{{"snapshot-id":303,"parent-snapshot-id":101,"timestamp-ms":3000,"manifest-list":"{tloc}/metadata/s303.avro","summary":{{"operation":"append"}}}}}}"#
            )),
            parse_json(
                r#"{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":303}"#,
            ),
        ],
    );
    assert_eq!(st3, 200);

    // Writer A sends a staged (WAP) commit with ONLY assert-table-uuid + add-snapshot S2 (parent S1)
    // and NO set-snapshot-ref. S2 must be staged in snapshots without moving main away from S3.
    let (st2, resp2) = cat.commit_table_updates(
        "acme",
        "staged",
        &[parse_json(&format!(
            r#"{{"type":"assert-table-uuid","uuid":"{table_uuid}"}}"#
        ))],
        &[parse_json(&format!(
            r#"{{"action":"add-snapshot","snapshot":{{"snapshot-id":202,"parent-snapshot-id":101,"timestamp-ms":2000,"manifest-list":"{tloc}/metadata/s202.avro","summary":{{"operation":"append"}}}}}}"#
        ))],
    );
    assert_eq!(st2, 200, "staged add-snapshot must succeed: {resp2:?}");
    let meta_after = resp2.get("metadata").unwrap();
    let main_sid = meta_after
        .get("refs")
        .and_then(|r| r.get("main"))
        .and_then(|m| m.get("snapshot-id"))
        .and_then(|v| v.as_i64());
    let cur_sid = meta_after.get("current-snapshot-id").and_then(|v| v.as_i64());
    assert_eq!(
        main_sid,
        Some(303),
        "staged add-snapshot without set-snapshot-ref must not move refs.main off S3"
    );
    assert_eq!(
        cur_sid,
        Some(303),
        "staged add-snapshot without set-snapshot-ref must not change current-snapshot-id"
    );
    let snap_ids: Vec<i64> = meta_after
        .get("snapshots")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .filter_map(|s| s.get("snapshot-id").and_then(|v| v.as_i64()))
        .collect();
    assert!(
        snap_ids.contains(&202) && snap_ids.contains(&303),
        "staged snapshot S2 must be recorded alongside S3, got: {snap_ids:?}"
    );

    // Positive control: explicit set-snapshot-ref with matching OCC requirement publishes S2.
    let (st_pub, resp_pub) = cat.commit_table_updates(
        "acme",
        "staged",
        &[
            parse_json(&format!(
                r#"{{"type":"assert-table-uuid","uuid":"{table_uuid}"}}"#
            )),
            parse_json(r#"{"type":"assert-ref-snapshot-id","ref":"main","snapshot-id":303}"#),
        ],
        &[parse_json(
            r#"{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":202}"#,
        )],
    );
    assert_eq!(st_pub, 200, "explicit publish failed: {resp_pub:?}");
    assert_eq!(
        resp_pub
            .get("metadata")
            .and_then(|m| m.get("current-snapshot-id"))
            .and_then(|v| v.as_i64()),
        Some(202)
    );

    let _ = fs::remove_dir_all(&dir);
}
