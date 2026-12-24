//! TRA-334: Coordinator REST route parity across static and Multi-Raft clusters:
//! GET /api/v1/query, GET /ping (main + --health-bind), blobs, media/image, media/<hash>,
//! media/tracks/<id>/chunks+slice, dictionaries/<name>/rows, datasets, robotics/plans,
//! and route-parity audit against documented endpoints.

use super::cluster_http_common::*;

use std::process::{Command, Stdio};
use std::time::Duration;
use trajectdb::codec::json;

fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn spawn_coord_with_health(
    shards: &[String],
    health_addr: &str,
    extra: &[&str],
) -> (ChildGuard, String) {
    let addr = format!("127.0.0.1:{}", free_port());
    let spec = shards
        .iter()
        .enumerate()
        .map(|(i, a)| format!("{i}=http://{a}"))
        .collect::<Vec<_>>()
        .join(",");
    let mut args: Vec<String> = vec![
        "coordinator".into(),
        "--bind".into(),
        addr.clone(),
        "--health-bind".into(),
        health_addr.into(),
        "--shards".into(),
        spec,
    ];
    args.extend(extra.iter().map(|s| s.to_string()));
    let child = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args(&args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn coordinator");
    wait_ready(&addr, Duration::from_secs(30));
    (ChildGuard(child), addr)
}

#[test]
fn tra334_static_cluster_route_parity_and_end_to_end() {
    let dir = make_temp_dir("tra334_static");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let health1 = format!("127.0.0.1:{}", free_port());
    let health2 = format!("127.0.0.1:{}", free_port());
    let (_c1, coord1) = spawn_coord_with_health(&[a0.clone(), a1.clone()], &health1, &[]);
    let (_c2, coord2) = spawn_coord_with_health(&[a0.clone(), a1.clone()], &health2, &[]);

    // 1. GET /api/v1/query matches POST, and INSERT on GET is rejected.
    let (st_post, body_post) =
        http_request(&coord1, "POST", "/api/v1/query", r#"{"query":"SELECT 1"}"#);
    assert_eq!(st_post, 200, "POST query failed: {body_post}");
    let (st_get, body_get) =
        http_request(&coord1, "GET", "/api/v1/query?query=SELECT%201", "");
    assert_eq!(st_get, 200, "GET query failed: {body_get}");
    assert_eq!(query_rows(&body_get), query_rows(&body_post));

    let (st_ins, body_ins) = http_request(
        &coord1,
        "GET",
        "/api/v1/query?query=INSERT%20INTO%20spans%20(trace_id,span_id,name)%20VALUES%20('00000000000000000000000000000001','0000000000000001','bad')",
        "",
    );
    assert!(
        st_ins == 403 || st_ins == 405,
        "GET INSERT must be rejected 403/405, got {st_ins}: {body_ins}"
    );
    let (_, cnt_body) = http_request(
        &coord1,
        "POST",
        "/api/v1/query",
        r#"{"query":"SELECT count() AS c FROM spans"}"#,
    );
    assert_eq!(query_rows(&cnt_body), vec![vec!["0".to_string()]]);

    // 2. GET /ping on both main listener and --health-bind returns 200 Ok.\n.
    for addr in [&coord1, &health1] {
        let (st, _, bytes) = http_raw(addr, "GET", "/ping", &[], &[]);
        assert_eq!(st, 200, "GET /ping on {addr} failed");
        assert_eq!(String::from_utf8_lossy(&bytes), "Ok.\n");
    }

    // 3. Blobs, lossless image, media asset round-trip from both coordinators.
    let raw_blob = b"hello-fastcdc-blob-tra334";
    let blob_req = format!(r#"{{"data_b64":"{}"}}"#, b64_encode(raw_blob));
    let (st, resp) = http_request(&coord1, "POST", "/api/v1/blobs", &blob_req);
    assert!((200..300).contains(&st), "POST /api/v1/blobs: {st} {resp}");
    let blob_doc = json::parse(&resp).unwrap();
    let blob_hash = blob_doc
        .get("blob_hash")
        .or_else(|| blob_doc.get("hash"))
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("missing blob_hash in {resp}"))
        .to_string();
    for c in [&coord1, &coord2] {
        let (st_r, _, bytes_r) = http_raw(
            c,
            "GET",
            &format!("/api/v1/blobs/{blob_hash}?raw=1"),
            &[],
            &[],
        );
        assert_eq!(st_r, 200, "GET blob raw on {c}");
        assert_eq!(bytes_r, raw_blob);
    }

    let img_req = format!(
        r#"{{"width":2,"height":1,"pixel_format":"rgb8","pixels_b64":"{}"}}"#,
        b64_encode(&[10, 20, 30, 40, 50, 60])
    );
    let (st, resp) = http_request(&coord1, "POST", "/api/v1/media/image", &img_req);
    assert!((200..300).contains(&st), "POST /api/v1/media/image: {st} {resp}");
    let img_doc = json::parse(&resp).unwrap();
    let img_hash = img_doc
        .get("media_hash")
        .or_else(|| img_doc.get("hash"))
        .or_else(|| img_doc.get("blake3_hex"))
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("missing image hash in {resp}"))
        .to_string();
    for c in [&coord1, &coord2] {
        let (st_r, _, bytes_r) =
            http_raw(c, "GET", &format!("/api/v1/media/image/{img_hash}"), &[], &[]);
        let img_body = String::from_utf8_lossy(&bytes_r).into_owned();
        assert_eq!(st_r, 200, "GET media/image on {c}: {img_body}");
        // The read must return the stored pixels bit-exactly, not just a 200.
        let img_back = json::parse(&img_body).unwrap();
        assert_eq!(
            img_back.get("pixels_b64").and_then(|v| v.as_str()),
            Some(b64_encode(&[10, 20, 30, 40, 50, 60]).as_str()),
            "media/image pixels differ on {c}: {img_body}"
        );
        assert_eq!(img_back.get("width").and_then(|v| v.as_u64()), Some(2));
        assert_eq!(img_back.get("height").and_then(|v| v.as_u64()), Some(1));
        assert_eq!(
            img_back.get("pixel_format").and_then(|v| v.as_str()),
            Some("rgb8"),
            "media/image pixel format on {c}: {img_body}"
        );
    }

    let media_req = format!(
        r#"{{"trace_id":"0123456789abcdef0123456789abcdef","modality":"audio","mime_type":"audio/wav","data_base64":"{}"}}"#,
        b64_encode(b"RIFFWAVE")
    );
    let (st, resp) = http_request(&coord1, "POST", "/api/v1/media", &media_req);
    assert!((200..300).contains(&st), "POST /api/v1/media: {st} {resp}");
    let media_doc = json::parse(&resp).unwrap();
    let media_hash = media_doc
        .get("blob_hash")
        .or_else(|| media_doc.get("media_hash"))
        .or_else(|| media_doc.get("hash"))
        .or_else(|| media_doc.get("blake3_hex"))
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("missing media hash in {resp}"))
        .to_string();
    for c in [&coord1, &coord2] {
        let (st_r, _, bytes_r) =
            http_raw(c, "GET", &format!("/api/v1/media/{media_hash}"), &[], &[]);
        assert_eq!(st_r, 200, "GET media on {c}");
        assert_eq!(bytes_r, b"RIFFWAVE");
    }

    // 4. Media track create + 2 chunk appends + slice.
    let track_req = r#"{"trace_id":"0123456789abcdef0123456789abcdef","track_id":"trk_tra334","modality":"audio","codec":"pcm16","sample_rate_hz":16000}"#;
    let (st, resp) = http_request(&coord1, "POST", "/api/v1/media/tracks", track_req);
    assert!((200..300).contains(&st), "POST track: {st} {resp}");
    for (idx, (s, e)) in [(0, 100), (100, 200)].iter().enumerate() {
        let chunk_req = format!(
            r#"{{"start_ms":{s},"end_ms":{e},"data_b64":"{}"}}"#,
            b64_encode(&[idx as u8; 16])
        );
        let (st, resp) = http_request(
            &coord1,
            "POST",
            "/api/v1/media/tracks/trk_tra334/chunks",
            &chunk_req,
        );
        assert!((200..300).contains(&st), "POST chunk {idx}: {st} {resp}");
    }
    let (st, slice_resp) = http_request(
        &coord1,
        "GET",
        "/api/v1/media/tracks/trk_tra334/slice?start_ms=0&end_ms=500&format=json",
        "",
    );
    assert_eq!(st, 200, "GET slice: {slice_resp}");
    let chunks = json::parse(&slice_resp)
        .unwrap()
        .get("chunks")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    assert_eq!(chunks, 2, "expected 2 chunks in slice: {slice_resp}");

    // 5. Dictionary upsert across keys -> dictGet works across coordinator.
    let (st, resp) = http_request(
        &coord1,
        "POST",
        "/api/v1/query",
        r#"{"query":"CREATE DICTIONARY tra334_dict (key String, value String) PRIMARY KEY key SOURCE(TRAJECTDB()) LAYOUT(HASHED())"}"#,
    );
    assert_eq!(st, 200, "CREATE DICTIONARY: {resp}");
    let dict_req = r#"{"rows":[{"key":"k_alpha","value":"v_alpha"},{"key":"k_beta","value":"v_beta"}]}"#;
    let (st, resp) = http_request(&coord1, "POST", "/api/v1/dictionaries/tra334_dict/rows", dict_req);
    assert!((200..300).contains(&st), "POST dict rows: {st} {resp}");
    let (st, resp) = http_request(
        &coord1,
        "POST",
        "/api/v1/query",
        r#"{"query":"SELECT dictGet('tra334_dict', 'value', 'k_alpha') AS a, dictGet('tra334_dict', 'value', 'k_beta') AS b"}"#,
    );
    assert_eq!(st, 200, "dictGet query: {resp}");
    assert_eq!(
        query_rows(&resp),
        vec![vec!["v_alpha".to_string(), "v_beta".to_string()]]
    );

    // 6. Datasets + robotics plans.
    let (st, resp) = http_request(
        &coord1,
        "POST",
        "/api/v1/datasets",
        r#"{"name":"ds_tra334","trace_ids":["0123456789abcdef0123456789abcdef"]}"#,
    );
    assert!((200..300).contains(&st), "POST /api/v1/datasets: {st} {resp}");
    let (st, resp) = http_request(&coord1, "GET", "/api/v1/datasets/ds_tra334", "");
    assert_eq!(st, 200, "GET /api/v1/datasets/ds_tra334: {resp}");
    assert!(resp.contains("ds_tra334"), "missing dataset name: {resp}");
    let (st, resp) = http_request(&coord1, "GET", "/api/v1/datasets/ds_tra334?user=alice", "");
    assert_eq!(st, 200, "GET /api/v1/datasets/ds_tra334?user=alice failed: {resp}");

    let (st, resp) = http_request(
        &coord1,
        "POST",
        "/api/v1/robotics/plans",
        r#"{"trace_id":"0123456789abcdef0123456789abcdef","plan_id":"plan_1","steps":["pick","place"]}"#,
    );
    assert!((200..300).contains(&st), "POST /api/v1/robotics/plans: {st} {resp}");

    // 7. Route-parity audit: none of the documented routes may return "coordinator route not found".
    let documented: [(&str, &str, &str); 20] = [
        ("GET", "/ping", ""),
        ("GET", "/healthz", ""),
        ("GET", "/readyz", ""),
        ("GET", "/api/v1/query?query=SELECT%201", ""),
        ("POST", "/api/v1/query", r#"{"query":"SELECT 1"}"#),
        ("POST", "/api/v1/blobs", "{}"),
        ("GET", "/api/v1/blobs/0000", ""),
        ("POST", "/api/v1/media/image", "{}"),
        ("GET", "/api/v1/media/image/0000", ""),
        ("POST", "/api/v1/media", "{}"),
        ("GET", "/api/v1/media/0000", ""),
        ("GET", "/api/v1/media/tracks", ""),
        ("POST", "/api/v1/media/tracks/x/chunks", "{}"),
        ("GET", "/api/v1/media/tracks/x/slice", ""),
        ("POST", "/api/v1/dictionaries/d/rows", "{}"),
        ("POST", "/api/v1/robotics/plans", "{}"),
        ("POST", "/api/v1/datasets", "{}"),
        ("GET", "/api/v1/datasets/x", ""),
        ("POST", "/api/v1/experiments", "{}"),
        ("GET", "/api/v1/experiments/pareto", ""),
    ];
    for (method, path, body) in documented {
        let (st, resp) = http_request(&coord1, method, path, body);
        assert!(
            !resp.contains("coordinator route not found"),
            "route {method} {path} returned coordinator 404: {st} {resp}"
        );
    }

    // 8. Positive controls: unknown route still returns 404, /healthz & /readyz & /api/v1/traces/<id>.
    let (st, resp) = http_request(&coord1, "GET", "/api/v1/no-such-route", "");
    assert_eq!(st, 404, "expected 404 for unknown route: {resp}");
    assert!(resp.contains("coordinator route not found"));
    let (st, _) = http_request(&health1, "GET", "/healthz", "");
    assert_eq!(st, 200);
    let (st, _) = http_request(&health1, "GET", "/readyz", "");
    assert_eq!(st, 200);
    let (st, resp) = http_request(
        &coord1,
        "GET",
        "/api/v1/traces/0123456789abcdef0123456789abcdef",
        "",
    );
    assert!(!resp.contains("coordinator route not found"), "traces/<id>: {st} {resp}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tra334_multiraft_cluster_replicates_new_routes_to_all_replicas() {
    let dir = make_temp_dir("tra334_mr");
    let http0 = format!("127.0.0.1:{}", free_port());
    let http1 = format!("127.0.0.1:{}", free_port());
    let raft0 = format!("127.0.0.1:{}", free_port());
    let raft1 = format!("127.0.0.1:{}", free_port());
    let peers = format!("1={raft0},2={raft1}");
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    let _n0 = ChildGuard(
        Command::new(bin)
            .args([
                "serve",
                "--bind",
                &http0,
                "--data",
                dir.join("r0").to_str().unwrap(),
                "--multi-raft-shard-id",
                "0",
                "--multi-raft-node-id",
                "1",
                "--multi-raft-bind",
                &raft0,
                "--multi-raft-peers",
                &peers,
                "--multi-raft-heartbeat-ms",
                "50",
                "--multi-raft-election-timeout-ms",
                "180",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mr node 1"),
    );
    let _n1 = ChildGuard(
        Command::new(bin)
            .args([
                "serve",
                "--bind",
                &http1,
                "--data",
                dir.join("r1").to_str().unwrap(),
                "--multi-raft-shard-id",
                "0",
                "--multi-raft-node-id",
                "2",
                "--multi-raft-bind",
                &raft1,
                "--multi-raft-peers",
                &peers,
                "--multi-raft-heartbeat-ms",
                "50",
                "--multi-raft-election-timeout-ms",
                "180",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mr node 2"),
    );
    wait_ready(&http0, Duration::from_secs(30));
    wait_ready(&http1, Duration::from_secs(30));

    let coord_addr = format!("127.0.0.1:{}", free_port());
    let mr_spec = format!("0=1@http://{http0}|{raft0}+2@http://{http1}|{raft1}");
    let _coord = ChildGuard(
        Command::new(bin)
            .args([
                "coordinator",
                "--bind",
                &coord_addr,
                "--multi-raft-shards",
                &mr_spec,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mr coordinator"),
    );
    wait_ready(&coord_addr, Duration::from_secs(30));

    // Retry briefly until Raft leader is elected for shard 0.
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let mut blob_hash = String::new();
    let blob_req = format!(r#"{{"data_b64":"{}"}}"#, b64_encode(b"mr-blob-tra334"));
    while std::time::Instant::now() < deadline {
        let (st, resp) = http_request(&coord_addr, "POST", "/api/v1/blobs", &blob_req);
        if (200..300).contains(&st) {
            let doc = json::parse(&resp).unwrap();
            blob_hash = doc
                .get("blob_hash")
                .or_else(|| doc.get("hash"))
                .and_then(|v| v.as_str())
                .unwrap()
                .to_string();
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    assert!(!blob_hash.is_empty(), "Multi-Raft POST /api/v1/blobs never succeeded");

    let (st, resp) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/datasets",
        r#"{"name":"mr_ds","trace_ids":["0123456789abcdef0123456789abcdef"]}"#,
    );
    assert!((200..300).contains(&st), "MR POST datasets: {st} {resp}");

    // Acceptance check 7 also covers lossless images and track chunks: each must reach every
    // replica of the group through the quorum, not one replica.
    let mr_pixels = [7u8, 8, 9, 10, 11, 12];
    let img_req = format!(
        r#"{{"width":2,"height":1,"pixel_format":"rgb8","pixels_b64":"{}"}}"#,
        b64_encode(&mr_pixels)
    );
    let (st, resp) = http_request(&coord_addr, "POST", "/api/v1/media/image", &img_req);
    assert!((200..300).contains(&st), "MR POST media/image: {st} {resp}");
    let img_doc = json::parse(&resp).unwrap();
    let mr_img_hash = img_doc
        .get("media_hash")
        .or_else(|| img_doc.get("hash"))
        .or_else(|| img_doc.get("blake3_hex"))
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("missing image hash in {resp}"))
        .to_string();
    let (st, resp) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/media/tracks",
        r#"{"trace_id":"0123456789abcdef0123456789abcdef","track_id":"trk_mr_tra334","modality":"audio","codec":"pcm16","sample_rate_hz":16000}"#,
    );
    assert!((200..300).contains(&st), "MR POST track: {st} {resp}");
    for (idx, (s, e)) in [(0, 100), (100, 200)].iter().enumerate() {
        let chunk_req = format!(
            r#"{{"start_ms":{s},"end_ms":{e},"data_b64":"{}"}}"#,
            b64_encode(&[idx as u8 + 1; 16])
        );
        let (st, resp) = http_request(
            &coord_addr,
            "POST",
            "/api/v1/media/tracks/trk_mr_tra334/chunks",
            &chunk_req,
        );
        assert!((200..300).contains(&st), "MR POST chunk {idx}: {st} {resp}");
    }

    // The media asset, the dictionary rows and the robotics plan of checks 3, 5 and 6 must
    // reach every replica too.
    let media_req = format!(
        r#"{{"trace_id":"0123456789abcdef0123456789abcdef","modality":"audio","mime_type":"audio/wav","data_base64":"{}"}}"#,
        b64_encode(b"MR-RIFFWAVE")
    );
    let (st, resp) = http_request(&coord_addr, "POST", "/api/v1/media", &media_req);
    assert!((200..300).contains(&st), "MR POST /api/v1/media: {st} {resp}");
    let media_doc = json::parse(&resp).unwrap();
    let mr_media_hash = media_doc
        .get("blob_hash")
        .or_else(|| media_doc.get("media_hash"))
        .or_else(|| media_doc.get("hash"))
        .or_else(|| media_doc.get("blake3_hex"))
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("missing media hash in {resp}"))
        .to_string();
    let (st, resp) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/query",
        r#"{"query":"CREATE DICTIONARY tra334_mr_dict (key String, value String) PRIMARY KEY key SOURCE(TRAJECTDB()) LAYOUT(HASHED())"}"#,
    );
    assert_eq!(st, 200, "MR CREATE DICTIONARY: {resp}");
    let (st, resp) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/dictionaries/tra334_mr_dict/rows",
        r#"{"rows":[{"key":"k_alpha","value":"v_alpha"},{"key":"k_beta","value":"v_beta"}]}"#,
    );
    assert!((200..300).contains(&st), "MR POST dict rows: {st} {resp}");
    let (st, resp) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/robotics/plans",
        r#"{"trace_id":"0123456789abcdef0123456789abcdef","plan_id":"plan_mr_tra334","steps":["pick","place"]}"#,
    );
    assert!((200..300).contains(&st), "MR POST /api/v1/robotics/plans: {st} {resp}");
    let dict_sql = r#"{"query":"SELECT dictGet('tra334_mr_dict', 'value', 'k_alpha') AS a, dictGet('tra334_mr_dict', 'value', 'k_beta') AS b"}"#;
    let plan_sql = r#"{"query":"SELECT count() AS c FROM plans WHERE plan_id = 'plan_mr_tra334'"}"#;
    let want_dict = vec![vec!["v_alpha".to_string(), "v_beta".to_string()]];
    let want_plan = vec![vec!["1".to_string()]];

    // Multi-Raft acknowledges once the leader has applied the entry; followers apply it
    // asynchronously (docs/interfaces/http-rest-api.md:531). Poll each replica until both
    // entries are visible. Only 404 (not applied yet) is retried; any other status fails at once.
    let repl_deadline = std::time::Instant::now() + Duration::from_secs(15);
    for rep_addr in [&http0, &http1] {
        let (st_b, bytes_b, st_d, body_d) = loop {
            let (st_b, _, bytes_b) = http_raw(
                rep_addr,
                "GET",
                &format!("/api/v1/blobs/{blob_hash}?raw=1"),
                &[],
                &[],
            );
            let (st_d, body_d) = http_request(rep_addr, "GET", "/api/v1/datasets/mr_ds", "");
            let pending = st_b == 404 || st_d == 404;
            if !pending || std::time::Instant::now() >= repl_deadline {
                break (st_b, bytes_b, st_d, body_d);
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        assert_eq!(st_b, 200, "replica {rep_addr} missing blob");
        assert_eq!(bytes_b, b"mr-blob-tra334");
        assert_eq!(st_d, 200, "replica {rep_addr} missing dataset: {body_d}");
        assert!(body_d.contains("mr_ds"), "replica {rep_addr} returned wrong dataset: {body_d}");

        // Image and the track's two chunks: poll until applied (404 or fewer chunks means the
        // follower has not applied the entry yet), then require exact content.
        let (st_i, body_i, slice_chunks, body_s) = loop {
            let (st_i, body_i) =
                http_request(rep_addr, "GET", &format!("/api/v1/media/image/{mr_img_hash}"), "");
            let (st_s, body_s) = http_request(
                rep_addr,
                "GET",
                "/api/v1/media/tracks/trk_mr_tra334/slice?start_ms=0&end_ms=500&format=json",
                "",
            );
            let slice_chunks = if st_s == 200 {
                json::parse(&body_s)
                    .ok()
                    .and_then(|v| v.get("chunks").and_then(|c| c.as_array()).map(|a| a.len()))
                    .unwrap_or(0)
            } else {
                0
            };
            let pending = st_i == 404 || st_s == 404 || (st_s == 200 && slice_chunks < 2);
            if !pending || std::time::Instant::now() >= repl_deadline {
                break (st_i, body_i, slice_chunks, body_s);
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        assert_eq!(st_i, 200, "replica {rep_addr} missing image: {body_i}");
        assert_eq!(
            json::parse(&body_i)
                .unwrap()
                .get("pixels_b64")
                .and_then(|v| v.as_str()),
            Some(b64_encode(&mr_pixels).as_str()),
            "replica {rep_addr} image pixels differ: {body_i}"
        );
        assert_eq!(
            slice_chunks, 2,
            "replica {rep_addr} must hold both chunks of the track: {body_s}"
        );

        // Media asset bytes, both dictionary rows through dictGet, and the plan: poll until the
        // follower has applied them, then require exact content.
        let (st_m, bytes_m, dict_rows, body_q, plan_rows, body_p) = loop {
            let (st_m, _, bytes_m) =
                http_raw(rep_addr, "GET", &format!("/api/v1/media/{mr_media_hash}"), &[], &[]);
            let (st_q, body_q) = http_request(rep_addr, "POST", "/api/v1/query", dict_sql);
            let dict_rows = if st_q == 200 { query_rows(&body_q) } else { Vec::new() };
            let (st_p, body_p) = http_request(rep_addr, "POST", "/api/v1/query", plan_sql);
            let plan_rows = if st_p == 200 { query_rows(&body_p) } else { Vec::new() };
            let applied = st_m == 200 && dict_rows == want_dict && plan_rows == want_plan;
            if applied || std::time::Instant::now() >= repl_deadline {
                break (st_m, bytes_m, dict_rows, body_q, plan_rows, body_p);
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        assert_eq!(st_m, 200, "replica {rep_addr} missing media asset");
        assert_eq!(bytes_m, b"MR-RIFFWAVE", "replica {rep_addr} media asset bytes differ");
        assert_eq!(
            dict_rows, want_dict,
            "replica {rep_addr} must hold both dictionary rows: {body_q}"
        );
        assert_eq!(
            plan_rows, want_plan,
            "replica {rep_addr} must hold the robotics plan: {body_p}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

fn media_track_count(addr: &str) -> usize {
    let (st, resp) = http_request(addr, "GET", "/api/v1/media/tracks", "");
    assert_eq!(st, 200, "GET /api/v1/media/tracks on {addr}: {resp}");
    json::parse(&resp)
        .unwrap()
        .as_array()
        .map(|a| a.len())
        .unwrap_or_else(|| panic!("GET /api/v1/media/tracks on {addr} is not an array: {resp}"))
}

/// TRA-334: list reads gather every shard instead of shard 0, and dataset promote runs on the
/// shard that owns the dataset name, so GET by name sees the promoted version.
#[test]
fn tra334_list_reads_gather_all_shards_and_promote_follows_dataset_name() {
    let dir = make_temp_dir("tra334_lists");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let health = format!("127.0.0.1:{}", free_port());
    let (_c, coord) = spawn_coord_with_health(&[a0.clone(), a1.clone()], &health, &[]);

    // Tracks are written keyed by trace ID, so distinct trace IDs spread over both shards.
    let n = 16usize;
    for i in 1..=n {
        let tid = format!("{:032x}", (i as u128) * 0x0123_4567_89ab_cdef_0123_4567_89ab_cdef_u128);
        let body = format!(
            r#"{{"trace_id":"{tid}","track_id":"trk_list_{i}","modality":"audio","codec":"pcm16","sample_rate_hz":16000}}"#
        );
        let (st, resp) = http_request(&coord, "POST", "/api/v1/media/tracks", &body);
        assert!((200..300).contains(&st), "POST track {i}: {st} {resp}");
    }
    let on0 = media_track_count(&a0);
    let on1 = media_track_count(&a1);
    assert_eq!(on0 + on1, n, "every track must be stored on exactly one shard");
    assert!(
        on0 > 0 && on1 > 0,
        "fixture must spread tracks over both shards: {on0}/{on1}"
    );
    assert_eq!(
        media_track_count(&coord),
        n,
        "the coordinator must list the tracks of every shard"
    );

    // Promote real traces: each trace ID promoted below gets a span through the coordinator
    // first, so no promotion names a trace that no shard holds.
    let mut promoted = vec!["0123456789abcdef0123456789abcdef".to_string()];
    promoted.extend((0..8u64).map(|i| format!("{:032x}", 0x7000 + i)));
    let span_rows = promoted
        .iter()
        .enumerate()
        .map(|(k, tid)| {
            format!(
                r#"{{"trace_id":"{tid}","span_id":"{:016x}","name":"tra334_promote_{k}","kind":"llm"}}"#,
                0x3340 + k
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let (st, resp) = http_request(
        &coord,
        "POST",
        "/api/v1/spans/batch",
        &format!(r#"{{"spans":[{span_rows}]}}"#),
    );
    assert!((200..300).contains(&st), "ingest the traces to promote: {st} {resp}");
    let (st, resp) = http_request(
        &coord,
        "POST",
        "/api/v1/query",
        r#"{"query":"SELECT count() AS c FROM spans"}"#,
    );
    assert_eq!(st, 200, "count the traces to promote: {resp}");
    assert_eq!(
        query_rows(&resp),
        vec![vec![promoted.len().to_string()]],
        "every trace to promote must be stored before the promotions"
    );

    // Several names so that some are owned by a shard other than the first one.
    for i in 0..8 {
        let name = format!("ds_promote_{i}");
        let (st, resp) = http_request(
            &coord,
            "POST",
            "/api/v1/datasets",
            &format!(r#"{{"name":"{name}","items":[]}}"#),
        );
        assert!((200..300).contains(&st), "create {name}: {st} {resp}");
        let (st, resp) = http_request(
            &coord,
            "POST",
            "/api/v1/datasets/promote",
            &format!(r#"{{"name":"{name}","trace_ids":["0123456789abcdef0123456789abcdef"]}}"#),
        );
        assert!((200..300).contains(&st), "promote {name}: {st} {resp}");
        let (st, resp) = http_request(&coord, "GET", &format!("/api/v1/datasets/{name}"), "");
        assert_eq!(st, 200, "GET dataset {name}: {resp}");
        let doc = json::parse(&resp).unwrap();
        assert_eq!(
            doc.get("version").and_then(|v| v.as_u64()),
            Some(2),
            "{name}: promote must extend the version created by POST /api/v1/datasets: {resp}"
        );
        assert_eq!(
            doc.get("item_count").and_then(|v| v.as_u64()),
            Some(1),
            "{name}: the promoted trace must be in the latest version: {resp}"
        );
    }

    // The shard handler reads only `name` and promotes a body without it into `golden`. A body
    // that names its target only as `dataset_name` must therefore be routed by `golden` too:
    // routing it by `dataset_name` would grow a `golden` dataset on whichever shard owns that
    // alias, and `GET /api/v1/datasets/golden` would miss most versions. Eight aliases make it
    // near certain that some are owned by the other shard.
    let mut golden_version = 0u64;
    for i in 0..8u64 {
        let alias = format!("ds_alias_{i}");
        let (st, resp) = http_request(
            &coord,
            "POST",
            "/api/v1/datasets/promote",
            &format!(
                r#"{{"dataset_name":"{alias}","trace_ids":["{:032x}"]}}"#,
                0x7000 + i
            ),
        );
        assert!((200..300).contains(&st), "promote via dataset_name {alias}: {st} {resp}");
        let (st, resp) = http_request(&coord, "GET", "/api/v1/datasets/golden", "");
        assert_eq!(st, 200, "GET golden after promoting {alias}: {resp}");
        let doc = json::parse(&resp).unwrap();
        let version = doc.get("version").and_then(|v| v.as_u64()).unwrap_or(0);
        assert_eq!(
            version,
            golden_version + 1,
            "{alias}: every dataset_name-only promotion must extend the one `golden` dataset \
             the coordinator reads: {resp}"
        );
        assert_eq!(
            doc.get("item_count").and_then(|v| v.as_u64()),
            Some(i + 1),
            "{alias}: `golden` must hold every promoted trace: {resp}"
        );
        golden_version = version;
        let (st, resp) = http_request(&coord, "GET", &format!("/api/v1/datasets/{alias}"), "");
        assert_eq!(
            st, 404,
            "{alias}: the shard never creates a dataset named by `dataset_name`: {resp}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn coord_promote_resolves_cross_shard_spans_and_fails_closed() {
    let dir = make_temp_dir("coord_promote_spans");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let health = format!("127.0.0.1:{}", free_port());
    let (_c, coord) = spawn_coord_with_health(&[a0.clone(), a1.clone()], &health, &[]);

    let mut trace_on_0: Option<(String, String, String, String)> = None;
    let mut trace_on_1: Option<String> = None;
    for i in 1..=24u128 {
        let tid = format!("{:032x}", i * 0x0123_4567_89ab_cdef_0123_4567_89ab_cdef_u128);
        let sid = format!("{:016x}", 0x5500 + i);
        let agent = format!("agent_{i}");
        let model = format!("model_{i}");
        let body = format!(
            r#"{{"spans":[{{"trace_id":"{tid}","span_id":"{sid}","name":"step","kind":"llm","agent_name":"{agent}","model":"{model}"}}]}}"#
        );
        let (st, resp) = http_request(&coord, "POST", "/api/v1/spans/batch", &body);
        assert!((200..300).contains(&st), "ingest trace {i}: {st} {resp}");
        let (st0, _) = http_request(&a0, "GET", &format!("/api/v1/traces/{tid}"), "");
        let (st1, _) = http_request(&a1, "GET", &format!("/api/v1/traces/{tid}"), "");
        if st0 == 200 && st1 == 404 && trace_on_0.is_none() {
            trace_on_0 = Some((tid, sid, agent, model));
        } else if st1 == 200 && st0 == 404 && trace_on_1.is_none() {
            trace_on_1 = Some(tid);
        }
        if trace_on_0.is_some() && trace_on_1.is_some() {
            break;
        }
    }
    let (t0, s0_id, agent0, model0) = trace_on_0.expect("fixture must place a trace on shard 0");
    let t1 = trace_on_1.expect("fixture must place a trace on shard 1");

    // Pick a dataset name owned by shard 1 so promoting `t0` crosses shards.
    let mut ds_on_1: Option<String> = None;
    for k in 0..32u32 {
        let name = format!("ds_cross_{k}");
        let (st, resp) = http_request(
            &coord,
            "POST",
            "/api/v1/datasets",
            &format!(r#"{{"name":"{name}","items":[]}}"#),
        );
        assert!((200..300).contains(&st), "create {name}: {st} {resp}");
        let (st1, _) = http_request(&a1, "GET", &format!("/api/v1/datasets/{name}"), "");
        let (st0, _) = http_request(&a0, "GET", &format!("/api/v1/datasets/{name}"), "");
        if st1 == 200 && st0 == 404 {
            ds_on_1 = Some(name);
            break;
        }
    }
    let ds_on_1 = ds_on_1.expect("fixture must place a dataset on shard 1");

    let (st, resp) = http_request(
        &coord,
        "POST",
        "/api/v1/datasets/promote",
        &format!(r#"{{"name":"{ds_on_1}","description":"cross shard","trace_ids":["{t0}"]}}"#),
    );
    assert_eq!(st, 201, "cross-shard promote must succeed: {resp}");
    let promoted = json::parse(&resp).unwrap();
    let check_complete = |doc: &json::JsonValue| {
        assert_eq!(doc.get("version").and_then(|v| v.as_u64()), Some(2));
        assert_eq!(doc.get("parent_version").and_then(|v| v.as_u64()), Some(1));
        assert_eq!(doc.get("item_count").and_then(|v| v.as_u64()), Some(1));
        let item = &doc
            .get("items")
            .and_then(|v| v.as_array())
            .expect("items array")[0];
        assert_eq!(
            item.get("source_trace_id").and_then(|v| v.as_str()),
            Some(t0.as_str())
        );
        assert_eq!(
            item.get("source_span_id").and_then(|v| v.as_str()),
            Some(s0_id.as_str()),
            "cross-shard promote must populate source_span_id: {doc:?}"
        );
        let meta = item.get("metadata").expect("promoted metadata");
        assert_eq!(
            meta.get("agent_name").and_then(|v| v.as_str()),
            Some(agent0.as_str())
        );
        assert_eq!(
            meta.get("model").and_then(|v| v.as_str()),
            Some(model0.as_str())
        );
        let tags = item
            .get("tags")
            .and_then(|v| v.as_array())
            .expect("tags array");
        assert_eq!(tags.len(), 1);
        assert_eq!(tags[0].as_str(), Some("promoted_from_prod"));
    };
    check_complete(&promoted);

    let (st, get_resp) = http_request(&coord, "GET", &format!("/api/v1/datasets/{ds_on_1}"), "");
    assert_eq!(st, 200, "GET promoted dataset: {get_resp}");
    check_complete(&json::parse(&get_resp).unwrap());

    // Re-promoting the same trace must stay deduplicated.
    let (st, dup_resp) = http_request(
        &coord,
        "POST",
        "/api/v1/datasets/promote",
        &format!(r#"{{"name":"{ds_on_1}","trace_ids":["{t0}"]}}"#),
    );
    assert_eq!(st, 201, "re-promote same trace: {dup_resp}");
    let dup_doc = json::parse(&dup_resp).unwrap();
    assert_eq!(dup_doc.get("version").and_then(|v| v.as_u64()), Some(3));
    assert_eq!(dup_doc.get("item_count").and_then(|v| v.as_u64()), Some(1));

    // A missing trace alone must fail closed without creating the dataset.
    let missing_tid = "ffffffffffffffffffffffffffffffff";
    let (st, miss_resp) = http_request(
        &coord,
        "POST",
        "/api/v1/datasets/promote",
        &format!(r#"{{"name":"ds_missing_only","trace_ids":["{missing_tid}"]}}"#),
    );
    assert_eq!(
        st, 404,
        "promoting a missing trace must fail closed with 404: {miss_resp}"
    );
    let (st, _) = http_request(&coord, "GET", "/api/v1/datasets/ds_missing_only", "");
    assert_eq!(st, 404, "failed promote must not create dataset");

    // Mixing a real trace with a missing trace must fail closed without mutating the dataset.
    let (st, partial_resp) = http_request(
        &coord,
        "POST",
        "/api/v1/datasets/promote",
        &format!(r#"{{"name":"{ds_on_1}","trace_ids":["{t1}","{missing_tid}"]}}"#),
    );
    assert_eq!(
        st, 404,
        "promoting a batch with a missing trace must fail closed: {partial_resp}"
    );
    let (st, unchanged_resp) =
        http_request(&coord, "GET", &format!("/api/v1/datasets/{ds_on_1}"), "");
    assert_eq!(st, 200, "GET unchanged dataset: {unchanged_resp}");
    let unchanged = json::parse(&unchanged_resp).unwrap();
    assert_eq!(unchanged.get("version").and_then(|v| v.as_u64()), Some(3));
    assert_eq!(unchanged.get("item_count").and_then(|v| v.as_u64()), Some(1));

    let _ = std::fs::remove_dir_all(&dir);
}

/// Every `(method, path)` row of the generated route index in
/// docs/interfaces/http-rest-api.md (between the `routes:start` and `routes:end` markers).
/// Each `{...}` path parameter becomes `x`, and `/?query=…` becomes a tableless query.
fn documented_routes() -> Vec<(String, String)> {
    let doc_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("docs")
        .join("interfaces")
        .join("http-rest-api.md");
    let text = std::fs::read_to_string(&doc_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", doc_path.display()));
    let start = text.find("<!-- routes:start -->").expect("routes:start marker");
    let end = text.find("<!-- routes:end -->").expect("routes:end marker");
    assert!(start < end, "route index markers out of order");
    let mut out = Vec::new();
    for line in text[start..end].lines() {
        // "| `GET` | `/path` | Access |" splits into ["", "`GET`", "`/path`", "Access", ""].
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        if cells.len() < 4 {
            continue;
        }
        let (Some(method), Some(path)) = (
            cells[1].strip_prefix('`').and_then(|s| s.strip_suffix('`')),
            cells[2].strip_prefix('`').and_then(|s| s.strip_suffix('`')),
        ) else {
            continue;
        };
        if !path.starts_with('/') {
            continue;
        }
        let mut concrete = String::with_capacity(path.len());
        let mut in_param = false;
        for ch in path.chars() {
            match ch {
                '{' => {
                    in_param = true;
                    concrete.push('x');
                }
                '}' => in_param = false,
                _ if in_param => {}
                _ => concrete.push(ch),
            }
        }
        if concrete.starts_with("/?query=") {
            concrete = "/?query=SELECT%201".to_string();
        }
        out.push((method.to_string(), concrete));
    }
    out
}

/// TRA-334 acceptance check 8: walk the documented route index (not a hand-kept list) through a
/// 2-shard coordinator. No documented route may get the generic "coordinator route not found";
/// the shard-internal routes get their own documented refusal.
#[test]
fn tra334_every_documented_route_is_served_or_refused_with_a_reason() {
    let routes = documented_routes();
    assert!(
        routes.len() >= 150,
        "the route index parse found only {} routes; did the docs table format change?",
        routes.len()
    );
    for (m, p) in [
        ("GET", "/api/v1/query"),
        ("POST", "/api/v1/edge/sync"),
        ("POST", "/api/v1/internal/shard/prune_traces"),
        ("GET", "/api/v1/internal/shard/export_scores"),
        ("GET", "/v1/namespaces/x/tables/x"),
    ] {
        assert!(
            routes.iter().any(|(rm, rp)| rm == m && rp == p),
            "route index parse is missing {m} {p}"
        );
    }

    let dir = make_temp_dir("tra334_docs_walk");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let health = format!("127.0.0.1:{}", free_port());
    let (_c, coord) = spawn_coord_with_health(&[a0, a1], &health, &[]);

    // These responses stay open as event streams, so a plain request/response client cannot
    // read them to the end. Each is still routed: GET /api/v1/stream by its own arm, the others
    // by the alerts, training and replication prefixes.
    let streaming: [(&str, &str); 5] = [
        ("GET", "/api/v1/alerts/stream"),
        ("GET", "/api/v1/replication/wal"),
        ("GET", "/api/v1/stream"),
        ("GET", "/api/v1/training/grpo/stream"),
        ("POST", "/api/v1/training/grpo/stream"),
    ];
    let mut checked = 0usize;
    let mut internal = 0usize;
    for (method, path) in &routes {
        if streaming
            .iter()
            .any(|(m, p)| *m == method.as_str() && *p == path.as_str())
        {
            continue;
        }
        let body = if method == "POST" { "{}" } else { "" };
        let (st, resp) = http_request(&coord, method, path, body);
        assert!(
            !resp.contains("coordinator route not found"),
            "documented route {method} {path} got the generic coordinator 404: {st} {resp}"
        );
        if path.starts_with("/api/v1/internal/") {
            internal += 1;
            assert_eq!(st, 404, "{method} {path}: {resp}");
            assert!(
                resp.contains("is a shard-internal route"),
                "{method} {path} must be refused with its documented reason: {resp}"
            );
        }
        checked += 1;
    }
    // dremel/query, export, export_scores (lossless rebalance score export), import,
    // prune_traces, route_fence (rebalance routing fence) and shuffle.
    assert_eq!(internal, 7, "the seven documented internal routes must be exercised");
    assert_eq!(
        checked + streaming.len(),
        routes.len(),
        "every documented route except the event streams must be sent"
    );

    // Control: an undocumented path keeps the generic 404.
    let (st, resp) = http_request(&coord, "GET", "/api/v1/no-such-route", "");
    assert_eq!(st, 404, "{resp}");
    assert!(resp.contains("coordinator route not found"), "{resp}");

    let _ = std::fs::remove_dir_all(&dir);
}

fn count_rows(addr: &str, sql: &str) -> u64 {
    let body = format!(r#"{{"query":"{sql}"}}"#);
    let (st, resp) = http_request(addr, "POST", "/api/v1/query", &body);
    assert_eq!(st, 200, "{sql} on {addr}: {resp}");
    query_rows(&resp)[0][0]
        .parse()
        .unwrap_or_else(|e| panic!("count on {addr} is not a number ({e}): {resp}"))
}

fn small_mcap_recording() -> Vec<u8> {
    use std::collections::BTreeMap;
    use trajectdb::ingest::mcap::{
        McapCompression, McapHeader, McapMessage, McapWriteOptions, McapWriter,
    };
    let mut writer = McapWriter::new(
        McapHeader {
            profile: "ros2_autonomy".into(),
            library: "trajectdb-route-class-test".into(),
        },
        McapWriteOptions {
            compression: McapCompression::Lz4,
            ..McapWriteOptions::default()
        },
    );
    let schema = writer.add_schema("telemetry_json", "jsonschema", b"{}").unwrap();
    let planner = writer
        .add_channel(schema, "/planner/state", "json", BTreeMap::new())
        .unwrap();
    let imu = writer
        .add_channel(schema, "/sensor/imu", "json", BTreeMap::new())
        .unwrap();
    let base = 1_700_000_000_000_000_000u64;
    for i in 0..5u64 {
        let ts = base + i * 100_000_000;
        writer
            .write_message(&McapMessage {
                channel_id: imu,
                sequence: i as u32,
                log_time: ts - 5_000_000,
                publish_time: ts - 5_000_000,
                data: br#"{"steering_torque_nm": 0.4}"#.to_vec(),
            })
            .unwrap();
        writer
            .write_message(&McapMessage {
                channel_id: planner,
                sequence: i as u32,
                log_time: ts,
                publish_time: ts,
                data: br#"{"ttc_sec": 6.5, "brake_g": 0.05, "human_disengagement": false}"#.to_vec(),
            })
            .unwrap();
    }
    writer.finish().unwrap()
}

/// Routing classes on a 2-shard coordinator. Before them, every write under these route
/// families was sent to every shard, so each shard stored its own copy; reads sent as POST went
/// through every shard and returned the first shard's partial answer.
/// - An edge push stores each span once, on the shard that owns its trace.
/// - An edge push with one bad item is refused before any shard stores part of it, and spans
///   without an ID are stored once when the push is sent twice.
/// - An edge chunk is stored once, and a manifest through the coordinator finds it.
/// - An MCAP upload is stored once, on the shard that owns the trace the coordinator chose.
/// - Analyses whose per-shard results cannot be combined answer 501 with the reason, and a
///   coordinator with one shard forwards them to it.
/// - A keyed route without its key is refused, and a node-local read returns one result per
///   shard.
#[test]
fn route_classes_store_each_item_once_and_refuse_unmergeable_reads() {
    use trajectdb::model::ids::Hash256;

    let dir = make_temp_dir("route_classes");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let health = format!("127.0.0.1:{}", free_port());
    let (_c, coord) = spawn_coord_with_health(&[a0.clone(), a1.clone()], &health, &[]);

    // 1. Edge push: 100 spans over distinct traces. The broadcast stored 200 rows on 2 shards.
    let n = 100u64;
    let spans: Vec<String> = (1..=n)
        .map(|i| {
            format!(
                r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"edge_class_{i}","kind":"llm"}}"#,
                u128::from(i) * 0x9e37_79b9_7f4a_7c15_u128,
                i
            )
        })
        .collect();
    let push = format!(r#"{{"mode":"push","spans":[{}]}}"#, spans.join(","));
    let (st, resp) = http_request(&coord, "POST", "/api/v1/edge/sync", &push);
    assert_eq!(st, 200, "edge push: {resp}");
    assert_eq!(json_field_u64(&resp, "ingested_spans"), Some(n), "{resp}");
    let span_sql = "SELECT count() AS c FROM spans WHERE name LIKE 'edge_class_%'";
    let (c0, c1) = (count_rows(&a0, span_sql), count_rows(&a1, span_sql));
    assert_eq!(c0 + c1, n, "each pushed span must be stored on exactly one shard: {c0}+{c1}");
    assert!(c0 > 0 && c1 > 0, "the fixture must spread spans over both shards: {c0}/{c1}");
    assert_eq!(count_rows(&coord, span_sql), n);

    // A push whose spans go to both shards but whose chunk does not match its hash is refused
    // with the single-node 400 before any shard stores a span. The same spans, which carry no
    // span ID, pushed twice without the bad chunk are stored once each.
    let unnamed_spans: Vec<String> = (1..=20u64)
        .map(|i| {
            format!(
                r#"{{"trace_id":"{:032x}","name":"edge_refused_{i}","kind":"llm"}}"#,
                u128::from(i) * 0x7f4a_7c15_9e37_79b9_u128
            )
        })
        .collect();
    let bad_push = format!(
        r#"{{"mode":"push","spans":[{}],"chunks":[{{"hash":"{}","data_b64":"{}"}}]}}"#,
        unnamed_spans.join(","),
        Hash256::of(b"declared chunk bytes").to_hex(),
        b64_encode(b"different chunk bytes")
    );
    let (st, resp) = http_request(&coord, "POST", "/api/v1/edge/sync", &bad_push);
    assert_eq!(st, 400, "{resp}");
    assert!(resp.contains("BLAKE3 hash mismatch"), "{resp}");
    let unnamed_sql = "SELECT count() AS c FROM spans WHERE name LIKE 'edge_refused_%'";
    assert_eq!(
        count_rows(&a0, unnamed_sql) + count_rows(&a1, unnamed_sql),
        0,
        "a refused push must store nothing on any shard"
    );
    let good_push = format!(r#"{{"mode":"push","spans":[{}]}}"#, unnamed_spans.join(","));
    for attempt in 0..2 {
        let (st, resp) = http_request(&coord, "POST", "/api/v1/edge/sync", &good_push);
        assert_eq!(st, 200, "push attempt {attempt}: {resp}");
    }
    let (u0, u1) = (count_rows(&a0, unnamed_sql), count_rows(&a1, unnamed_sql));
    assert_eq!(u0 + u1, 20, "a span without an ID pushed twice must be stored once: {u0}+{u1}");
    assert!(u0 > 0 && u1 > 0, "the fixture must spread spans over both shards: {u0}/{u1}");

    // 2. Edge chunk: stored on one shard, found by a manifest sent to the coordinator.
    let chunk = b"route-class-edge-chunk";
    let hash = Hash256::of(chunk).to_hex();
    let absent = Hash256::of(b"route-class-absent-chunk").to_hex();
    let push_chunk = format!(
        r#"{{"mode":"push","chunks":[{{"hash":"{hash}","data_b64":"{}"}}]}}"#,
        b64_encode(chunk)
    );
    let (st, resp) = http_request(&coord, "POST", "/api/v1/edge/sync", &push_chunk);
    assert_eq!(st, 200, "edge chunk push: {resp}");
    let stored = json_field_u64(&resp, "ingested_chunks").unwrap_or(0)
        + json_field_u64(&resp, "deduped_chunks").unwrap_or(0);
    assert_eq!(stored, 1, "{resp}");
    let holders = [&a0, &a1]
        .iter()
        .filter(|a| http_raw(a, "GET", &format!("/api/v1/media/{hash}"), &[], &[]).0 == 200)
        .count();
    assert_eq!(holders, 1, "the chunk must be stored on exactly one shard");
    let manifest = format!(r#"{{"mode":"manifest","chunk_hashes":["{hash}","{absent}"]}}"#);
    let (st, resp) = http_request(&coord, "POST", "/api/v1/edge/sync", &manifest);
    assert_eq!(st, 200, "edge manifest: {resp}");
    let doc = json::parse(&resp).unwrap();
    let list = |k: &str| -> Vec<String> {
        doc.get(k)
            .and_then(|v| v.as_array())
            .unwrap_or_else(|| panic!("manifest has no {k}: {resp}"))
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(list("present_chunk_hashes"), vec![hash.clone()], "{resp}");
    assert_eq!(list("missing_chunk_hashes"), vec![absent.clone()], "{resp}");

    // 3. MCAP: the shard creates one trace per upload, so the broadcast stored one episode per
    //    shard under different trace IDs. Now it is stored once, where its trace is routed.
    let (st, _, rep) = http_raw(
        &coord,
        "POST",
        "/api/v1/robotics/mcap?tenant=fleet_route_class&master_channel=/planner/state",
        &[("Content-Type", "application/octet-stream")],
        &small_mcap_recording(),
    );
    let rep = String::from_utf8_lossy(&rep).into_owned();
    assert_eq!(st, 201, "MCAP upload: {rep}");
    let trace_id = json::parse(&rep)
        .unwrap()
        .get("trace_id")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("MCAP report has no trace_id: {rep}"))
        .to_string();
    let mcap_sql = "SELECT count() AS c FROM spans WHERE name LIKE 'mcap_frame_%'";
    let (m0, m1) = (count_rows(&a0, mcap_sql), count_rows(&a1, mcap_sql));
    assert!(
        (m0 == 0) != (m1 == 0),
        "the MCAP episode must be stored on exactly one shard: {m0}/{m1}"
    );
    let (st, resp) = http_request(&coord, "GET", &format!("/api/v1/traces/{trace_id}"), "");
    assert_eq!(st, 200, "the episode trace must be found on its owning shard: {resp}");
    assert_eq!(
        json_field_u64(&resp, "span_count"),
        Some(m0 + m1),
        "the owning shard must hold every span of the episode: {resp}"
    );

    // 4. Analyses that cannot be combined from per-shard results are refused with a reason.
    for (path, body, reason) in [
        ("/api/v1/merkle/bm25", r#"{"query":"x"}"#, "term statistics"),
        ("/api/v1/analytics/drift", "{}", "needs every row in one place"),
        ("/api/v1/rl/rollout-forest", "{}", "prompt group"),
    ] {
        let (st, resp) = http_request(&coord, "POST", path, body);
        assert_eq!(st, 501, "{path}: {resp}");
        assert!(
            resp.contains("is not served by a coordinator with more than one shard")
                && resp.contains(reason),
            "{path} must be refused with its reason: {resp}"
        );
    }

    // 5. A keyed route without its key, and a node-local read answered by every shard.
    let (st, resp) = http_request(&coord, "POST", "/api/v1/compaction/analyze", "{}");
    assert_eq!(st, 400, "{resp}");
    assert!(resp.contains("missing required field 'trace_id'"), "{resp}");
    let (_, resp) = http_request(&coord, "GET", "/api/v1/alerts/history", "");
    let doc = json::parse(&resp).unwrap_or_else(|e| panic!("alert history ({e}): {resp}"));
    assert_eq!(
        doc.get("route_class").and_then(|v| v.as_str()),
        Some("node_local_admin"),
        "{resp}"
    );
    let shard_ids: Vec<u64> = doc
        .get("shards")
        .and_then(|v| v.as_array())
        .unwrap_or_else(|| panic!("no per-shard results: {resp}"))
        .iter()
        .map(|s| s.get("shard_id").and_then(|v| v.as_u64()).unwrap())
        .collect();
    assert_eq!(shard_ids, vec![0, 1], "{resp}");

    // 6. With a single shard, that shard's answer is the cluster answer, so it is forwarded.
    let single_health = format!("127.0.0.1:{}", free_port());
    let (_c1, single) = spawn_coord_with_health(std::slice::from_ref(&a0), &single_health, &[]);
    let (st, resp) = http_request(&single, "POST", "/api/v1/merkle/scan-pii", "{}");
    assert_eq!(st, 200, "a one-shard coordinator must forward the analysis: {resp}");
    assert!(
        !resp.contains("is not served by a coordinator"),
        "a one-shard coordinator must forward the analysis: {resp}"
    );
    let (direct_st, direct) = http_request(&a0, "POST", "/api/v1/merkle/scan-pii", "{}");
    assert_eq!(direct_st, 200, "scan-pii on the shard itself: {direct}");
    for field in ["matched_count", "trajectories_scanned"] {
        assert!(
            json_field_u64(&resp, field).is_some(),
            "the forwarded scan-pii answer has no {field}: {resp}"
        );
        assert_eq!(
            json_field_u64(&resp, field),
            json_field_u64(&direct, field),
            "the forwarded answer must be the shard's answer ({field}): {resp} vs {direct}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Routing classes through a Multi-Raft group of two replicas: an edge push is stored once on
/// each replica (not once per shard copy), an MCAP upload is applied on every replica under the
/// trace ID the coordinator chose, and a read sent as POST on a one-group coordinator is
/// forwarded instead of refused.
#[test]
fn route_classes_on_multiraft_store_each_item_once_per_replica() {
    let dir = make_temp_dir("route_classes_mr");
    let http0 = format!("127.0.0.1:{}", free_port());
    let http1 = format!("127.0.0.1:{}", free_port());
    let raft0 = format!("127.0.0.1:{}", free_port());
    let raft1 = format!("127.0.0.1:{}", free_port());
    let peers = format!("1={raft0},2={raft1}");
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let spawn_replica = |http: &str, raft: &str, node: &str, sub: &str| {
        ChildGuard(
            Command::new(bin)
                .args([
                    "serve",
                    "--bind",
                    http,
                    "--data",
                    dir.join(sub).to_str().unwrap(),
                    "--multi-raft-shard-id",
                    "0",
                    "--multi-raft-node-id",
                    node,
                    "--multi-raft-bind",
                    raft,
                    "--multi-raft-peers",
                    &peers,
                    "--multi-raft-heartbeat-ms",
                    "50",
                    "--multi-raft-election-timeout-ms",
                    "180",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn Multi-Raft replica"),
        )
    };
    let _n0 = spawn_replica(&http0, &raft0, "1", "r0");
    let _n1 = spawn_replica(&http1, &raft1, "2", "r1");
    wait_ready(&http0, Duration::from_secs(30));
    wait_ready(&http1, Duration::from_secs(30));
    let coord = format!("127.0.0.1:{}", free_port());
    let mr_spec = format!("0=1@http://{http0}|{raft0}+2@http://{http1}|{raft1}");
    let _coord = ChildGuard(
        Command::new(bin)
            .args(["coordinator", "--bind", &coord, "--multi-raft-shards", &mr_spec])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn Multi-Raft coordinator"),
    );
    wait_ready(&coord, Duration::from_secs(30));

    // Edge push of 10 spans, retried until the group has a leader.
    let n = 10u64;
    let spans: Vec<String> = (1..=n)
        .map(|i| {
            format!(
                r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"edge_mr_{i}","kind":"llm"}}"#,
                u128::from(i) * 0x0101_0101_0101_0101_u128,
                i
            )
        })
        .collect();
    let push = format!(r#"{{"mode":"push","spans":[{}]}}"#, spans.join(","));
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let (mut st, mut resp) = (0u16, String::new());
    while std::time::Instant::now() < deadline {
        (st, resp) = http_request(&coord, "POST", "/api/v1/edge/sync", &push);
        if st == 200 {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    assert_eq!(st, 200, "Multi-Raft edge push: {resp}");
    assert_eq!(json_field_u64(&resp, "ingested_spans"), Some(n), "{resp}");

    // MCAP upload through the group's log.
    let (st, _, rep) = http_raw(
        &coord,
        "POST",
        "/api/v1/robotics/mcap?tenant=fleet_route_class_mr&master_channel=/planner/state",
        &[("Content-Type", "application/octet-stream")],
        &small_mcap_recording(),
    );
    let rep = String::from_utf8_lossy(&rep).into_owned();
    assert_eq!(st, 201, "Multi-Raft MCAP upload: {rep}");
    let trace_id = json::parse(&rep)
        .unwrap()
        .get("trace_id")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("MCAP report has no trace_id: {rep}"))
        .to_string();

    // Followers apply asynchronously: poll each replica, then require exact values.
    let span_sql = "SELECT count() AS c FROM spans WHERE name LIKE 'edge_mr_%'";
    let mcap_sql = "SELECT count() AS c FROM spans WHERE name LIKE 'mcap_frame_%'";
    let repl_deadline = std::time::Instant::now() + Duration::from_secs(15);
    let mut mcap_counts = Vec::new();
    for rep_addr in [&http0, &http1] {
        let (edge_rows, trace_status, trace_body) = loop {
            let edge_rows = count_rows(rep_addr, span_sql);
            let (ts, tb) =
                http_request(rep_addr, "GET", &format!("/api/v1/traces/{trace_id}"), "");
            if (edge_rows >= n && ts == 200) || std::time::Instant::now() >= repl_deadline {
                break (edge_rows, ts, tb);
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        assert_eq!(edge_rows, n, "replica {rep_addr} must hold each pushed span once");
        assert_eq!(
            trace_status, 200,
            "replica {rep_addr} must hold the episode under the routed trace: {trace_body}"
        );
        let rows = count_rows(rep_addr, mcap_sql);
        assert_eq!(
            json_field_u64(&trace_body, "span_count"),
            Some(rows),
            "replica {rep_addr}: the routed trace must hold every MCAP span: {trace_body}"
        );
        mcap_counts.push(rows);
    }
    assert_eq!(mcap_counts[0], mcap_counts[1], "both replicas must apply the same episode");
    assert!(mcap_counts[0] > 0, "the episode must have spans");

    // One group: its answer is the cluster answer, so the analysis is forwarded to it.
    let (st, resp) = http_request(&coord, "POST", "/api/v1/merkle/scan-pii", "{}");
    assert_eq!(st, 200, "a one-group coordinator must forward the analysis: {resp}");
    assert!(
        !resp.contains("is not served by a coordinator"),
        "a one-group coordinator must forward the analysis: {resp}"
    );
    // Both replicas applied every write above, so either one gives the group's answer.
    let (direct_st, direct) = http_request(&http0, "POST", "/api/v1/merkle/scan-pii", "{}");
    assert_eq!(direct_st, 200, "scan-pii on a replica: {direct}");
    for field in ["matched_count", "trajectories_scanned"] {
        assert!(
            json_field_u64(&resp, field).is_some(),
            "the forwarded scan-pii answer has no {field}: {resp}"
        );
        assert_eq!(
            json_field_u64(&resp, field),
            json_field_u64(&direct, field),
            "the forwarded answer must be the group's answer ({field}): {resp} vs {direct}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

fn spawn_shard_with_args(
    dir: &std::path::Path,
    name: &str,
    extra: &[&str],
) -> (ChildGuard, String) {
    let addr = format!("127.0.0.1:{}", free_port());
    let mut args: Vec<String> = vec![
        "serve".into(),
        "--bind".into(),
        addr.clone(),
        "--data".into(),
        dir.join(name).to_str().unwrap().into(),
    ];
    args.extend(extra.iter().map(|s| s.to_string()));
    let child = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args(&args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn shard");
    wait_ready(&addr, Duration::from_secs(30));
    (ChildGuard(child), addr)
}

/// A request with `Authorization: Bearer <key>` when `key` is set.
fn http_with_key(
    addr: &str,
    method: &str,
    path: &str,
    key: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String) {
    let auth = key.map(|k| format!("Bearer {k}"));
    let mut headers: Vec<(&str, &str)> = extra_headers.to_vec();
    if let Some(a) = auth.as_deref() {
        headers.push(("Authorization", a));
    }
    let (st, _, b) = http_raw(addr, method, path, &headers, body);
    (st, String::from_utf8_lossy(&b).into_owned())
}

fn count_rows_with_key(addr: &str, key: &str, sql: &str) -> u64 {
    let body = format!(r#"{{"query":"{sql}"}}"#);
    let (st, resp) = http_with_key(addr, "POST", "/api/v1/query", Some(key), &[], body.as_bytes());
    assert_eq!(st, 200, "{sql} on {addr}: {resp}");
    query_rows(&resp)[0][0]
        .parse()
        .unwrap_or_else(|e| panic!("count on {addr} is not a number ({e}): {resp}"))
}

/// Routing classes with API keys on a 2-shard coordinator. Each shard runs its part of a request
/// as the role that the caller's key names there.
/// - An edge push without a key is refused and stores nothing; a writer's push is stored once per
///   span.
/// - A writer's MCAP upload is stored once, and a retry with the same `Idempotency-Key` reaches
///   the same shard and returns the same trace without storing the episode again.
/// - A writer gets `403` from every shard on a node-local admin route.
/// - A read sent as POST through a one-shard coordinator gets the shard's own answer for each key.
#[test]
fn route_classes_run_as_the_callers_role_with_writer_and_admin_keys() {
    let dir = make_temp_dir("route_classes_keys");
    let admin_key = "route-class-admin-key-01";
    let writer_key = "route-class-writer-key-01";
    let keys_file = dir.join("api_keys.txt");
    std::fs::write(
        &keys_file,
        format!("admin:{admin_key}\nwriter_role:{writer_key}\n"),
    )
    .unwrap();
    let keys_arg = keys_file.to_str().unwrap();
    let (_s0, a0) = spawn_shard_with_args(&dir, "s0", &["--api-keys-file", keys_arg]);
    let (_s1, a1) = spawn_shard_with_args(&dir, "s1", &["--api-keys-file", keys_arg]);
    let health = format!("127.0.0.1:{}", free_port());
    let (_c, coord) = spawn_coord_with_health(
        &[a0.clone(), a1.clone()],
        &health,
        &["--api-keys-file", keys_arg],
    );

    // 1. Edge push: refused without a key, stored once per span for a writer.
    let n = 20u64;
    let spans: Vec<String> = (1..=n)
        .map(|i| {
            format!(
                r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"edge_keyed_{i}","kind":"llm"}}"#,
                u128::from(i) * 0x9e37_79b9_7f4a_7c15_u128,
                i
            )
        })
        .collect();
    let push = format!(r#"{{"mode":"push","spans":[{}]}}"#, spans.join(","));
    let span_sql = "SELECT count() AS c FROM spans WHERE name LIKE 'edge_keyed_%'";
    let (st, resp) = http_with_key(&coord, "POST", "/api/v1/edge/sync", None, &[], push.as_bytes());
    assert_eq!(st, 401, "a push without a key must be refused: {resp}");
    assert_eq!(
        count_rows_with_key(&a0, admin_key, span_sql) + count_rows_with_key(&a1, admin_key, span_sql),
        0,
        "a refused push must store nothing"
    );
    let (st, resp) = http_with_key(
        &coord,
        "POST",
        "/api/v1/edge/sync",
        Some(writer_key),
        &[],
        push.as_bytes(),
    );
    assert_eq!(st, 200, "writer edge push: {resp}");
    assert_eq!(json_field_u64(&resp, "ingested_spans"), Some(n), "{resp}");
    let (c0, c1) = (
        count_rows_with_key(&a0, admin_key, span_sql),
        count_rows_with_key(&a1, admin_key, span_sql),
    );
    assert_eq!(c0 + c1, n, "each pushed span must be stored on exactly one shard: {c0}+{c1}");
    assert!(c0 > 0 && c1 > 0, "the fixture must spread spans over both shards: {c0}/{c1}");

    // 2. Writer MCAP upload with an Idempotency-Key, then a retry with the same key.
    let mcap_path = "/api/v1/robotics/mcap?tenant=fleet_keyed&master_channel=/planner/state";
    let mcap_headers = [
        ("Content-Type", "application/octet-stream"),
        ("Idempotency-Key", "route-class-episode-0001"),
    ];
    let recording = small_mcap_recording();
    let (st, rep) = http_with_key(&coord, "POST", mcap_path, Some(writer_key), &mcap_headers, &recording);
    assert_eq!(st, 201, "writer MCAP upload: {rep}");
    let trace_of = |rep: &str| -> String {
        json::parse(rep)
            .unwrap()
            .get("trace_id")
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("MCAP report has no trace_id: {rep}"))
            .to_string()
    };
    let trace_id = trace_of(rep.as_str());
    let mcap_sql = "SELECT count() AS c FROM spans WHERE name LIKE 'mcap_frame_%'";
    let (m0, m1) = (
        count_rows_with_key(&a0, admin_key, mcap_sql),
        count_rows_with_key(&a1, admin_key, mcap_sql),
    );
    assert!(
        (m0 == 0) != (m1 == 0),
        "the MCAP episode must be stored on exactly one shard: {m0}/{m1}"
    );
    let (st, retry) =
        http_with_key(&coord, "POST", mcap_path, Some(writer_key), &mcap_headers, &recording);
    assert_eq!(st, 201, "MCAP retry: {retry}");
    assert_eq!(
        trace_of(retry.as_str()),
        trace_id,
        "a retry must reach the shard that stored the upload"
    );
    assert_eq!(
        (
            count_rows_with_key(&a0, admin_key, mcap_sql),
            count_rows_with_key(&a1, admin_key, mcap_sql)
        ),
        (m0, m1),
        "a retry must not store the episode again"
    );

    // 3. A writer is refused by every shard on a node-local admin route.
    let (st, resp) = http_with_key(
        &coord,
        "POST",
        "/api/v1/admin/backup",
        Some(writer_key),
        &[],
        br#"{"out":"route-class-writer-backup"}"#,
    );
    assert_eq!(st, 403, "{resp}");
    let doc = json::parse(&resp).unwrap_or_else(|e| panic!("node-local answer ({e}): {resp}"));
    let statuses: Vec<u64> = doc
        .get("shards")
        .and_then(|v| v.as_array())
        .unwrap_or_else(|| panic!("no per-shard results: {resp}"))
        .iter()
        .map(|s| s.get("status").and_then(|v| v.as_u64()).unwrap())
        .collect();
    assert_eq!(statuses, vec![403, 403], "{resp}");

    // 4. A one-shard coordinator gives the shard's own answer to a read sent as POST, per key.
    let single_health = format!("127.0.0.1:{}", free_port());
    let (_c1, single) = spawn_coord_with_health(
        std::slice::from_ref(&a0),
        &single_health,
        &["--api-keys-file", keys_arg],
    );
    for key in [Some(writer_key), Some(admin_key), None] {
        let (st, resp) =
            http_with_key(&single, "POST", "/api/v1/merkle/scan-pii", key, &[], b"{}");
        let (direct_st, direct) =
            http_with_key(&a0, "POST", "/api/v1/merkle/scan-pii", key, &[], b"{}");
        assert_eq!(st, direct_st, "key {key:?}: {resp} vs {direct}");
        assert_eq!(st, if key.is_some() { 200 } else { 401 }, "key {key:?}: {resp}");
        assert_eq!(
            json_field_u64(&resp, "matched_count"),
            json_field_u64(&direct, "matched_count"),
            "key {key:?}: {resp} vs {direct}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Routing classes with API keys through a Multi-Raft group of two replicas. A writer's edge push
/// and MCAP upload go through the group's log and reach both replicas. A read sent as POST does
/// not enter the log: the replica that answers authorizes it with the caller's own role, so a
/// tenant-scoped role gets the same answer through the coordinator as from a replica directly.
#[test]
fn route_classes_on_multiraft_authorize_each_caller_like_a_single_node() {
    let dir = make_temp_dir("route_classes_mr_keys");
    let admin_key = "route-class-mr-admin-key";
    let writer_key = "route-class-mr-writer-key";
    let tenant_key = "route-class-mr-tenant-key";
    let keys_file = dir.join("api_keys.txt");
    std::fs::write(
        &keys_file,
        format!("admin:{admin_key}\nwriter_role:{writer_key}\ntenant_a:{tenant_key}\n"),
    )
    .unwrap();
    let keys_arg = keys_file.to_str().unwrap().to_string();
    let http0 = format!("127.0.0.1:{}", free_port());
    let http1 = format!("127.0.0.1:{}", free_port());
    let raft0 = format!("127.0.0.1:{}", free_port());
    let raft1 = format!("127.0.0.1:{}", free_port());
    let peers = format!("1={raft0},2={raft1}");
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let spawn_replica = |http: &str, raft: &str, node: &str, sub: &str| {
        ChildGuard(
            Command::new(bin)
                .args([
                    "serve",
                    "--bind",
                    http,
                    "--data",
                    dir.join(sub).to_str().unwrap(),
                    "--api-keys-file",
                    &keys_arg,
                    "--multi-raft-shard-id",
                    "0",
                    "--multi-raft-node-id",
                    node,
                    "--multi-raft-bind",
                    raft,
                    "--multi-raft-peers",
                    &peers,
                    "--multi-raft-heartbeat-ms",
                    "50",
                    "--multi-raft-election-timeout-ms",
                    "180",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn Multi-Raft replica"),
        )
    };
    let _n0 = spawn_replica(&http0, &raft0, "1", "r0");
    let _n1 = spawn_replica(&http1, &raft1, "2", "r1");
    wait_ready(&http0, Duration::from_secs(30));
    wait_ready(&http1, Duration::from_secs(30));
    let coord = format!("127.0.0.1:{}", free_port());
    let mr_spec = format!("0=1@http://{http0}|{raft0}+2@http://{http1}|{raft1}");
    let _coord = ChildGuard(
        Command::new(bin)
            .args([
                "coordinator",
                "--bind",
                &coord,
                "--multi-raft-shards",
                &mr_spec,
                "--api-keys-file",
                &keys_arg,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn Multi-Raft coordinator"),
    );
    wait_ready(&coord, Duration::from_secs(30));

    // Writer edge push, retried until the group has a leader.
    let n = 10u64;
    let spans: Vec<String> = (1..=n)
        .map(|i| {
            format!(
                r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"edge_mr_keyed_{i}","kind":"llm"}}"#,
                u128::from(i) * 0x0101_0101_0101_0101_u128,
                i
            )
        })
        .collect();
    let push = format!(r#"{{"mode":"push","spans":[{}]}}"#, spans.join(","));
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let (mut st, mut resp) = (0u16, String::new());
    while std::time::Instant::now() < deadline {
        (st, resp) = http_with_key(
            &coord,
            "POST",
            "/api/v1/edge/sync",
            Some(writer_key),
            &[],
            push.as_bytes(),
        );
        if st == 200 {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    assert_eq!(st, 200, "Multi-Raft writer edge push: {resp}");
    assert_eq!(json_field_u64(&resp, "ingested_spans"), Some(n), "{resp}");

    // Writer MCAP upload through the group's log.
    let (st, rep) = http_with_key(
        &coord,
        "POST",
        "/api/v1/robotics/mcap?tenant=fleet_mr_keyed&master_channel=/planner/state",
        Some(writer_key),
        &[("Content-Type", "application/octet-stream")],
        &small_mcap_recording(),
    );
    assert_eq!(st, 201, "Multi-Raft writer MCAP upload: {rep}");

    let span_sql = "SELECT count() AS c FROM spans WHERE name LIKE 'edge_mr_keyed_%'";
    let mcap_sql = "SELECT count() AS c FROM spans WHERE name LIKE 'mcap_frame_%'";
    let repl_deadline = std::time::Instant::now() + Duration::from_secs(15);
    let mut mcap_counts = Vec::new();
    for rep_addr in [&http0, &http1] {
        let (edge_rows, mcap_rows) = loop {
            let edge_rows = count_rows_with_key(rep_addr, admin_key, span_sql);
            let mcap_rows = count_rows_with_key(rep_addr, admin_key, mcap_sql);
            if (edge_rows >= n && mcap_rows > 0) || std::time::Instant::now() >= repl_deadline {
                break (edge_rows, mcap_rows);
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        assert_eq!(edge_rows, n, "replica {rep_addr} must hold each pushed span once");
        mcap_counts.push(mcap_rows);
    }
    assert!(mcap_counts[0] > 0, "the episode must have spans");
    assert_eq!(mcap_counts[0], mcap_counts[1], "both replicas must apply the same episode");

    // Scope `tenant_a` to project `A` through the coordinator, then wait until both replicas
    // refuse that role a read of another tenant.
    let (st, resp) = http_with_key(
        &coord,
        "POST",
        "/api/v1/query",
        Some(admin_key),
        &[],
        br#"{"query":"CREATE POLICY route_class_tenant_a ON spans FOR tenant_a USING (project_id = 'A')"}"#,
    );
    assert_eq!(st, 200, "CREATE POLICY through the coordinator: {resp}");
    let other_tenant = br#"{"tenant":"B"}"#;
    let policy_deadline = std::time::Instant::now() + Duration::from_secs(15);
    for rep_addr in [&http0, &http1] {
        let st = loop {
            let (st, _) = http_with_key(
                rep_addr,
                "POST",
                "/api/v1/merkle/scan-pii",
                Some(tenant_key),
                &[],
                other_tenant,
            );
            if st == 403 || std::time::Instant::now() >= policy_deadline {
                break st;
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        assert_eq!(st, 403, "replica {rep_addr} must apply the tenant policy");
    }

    // The coordinator's answer for the tenant-scoped role equals a replica's answer.
    let own_tenant: &[u8] = b"{}";
    for body in [&other_tenant[..], own_tenant] {
        let (st, resp) = http_with_key(
            &coord,
            "POST",
            "/api/v1/merkle/scan-pii",
            Some(tenant_key),
            &[],
            body,
        );
        let (direct_st, direct) = http_with_key(
            &http0,
            "POST",
            "/api/v1/merkle/scan-pii",
            Some(tenant_key),
            &[],
            body,
        );
        let label = String::from_utf8_lossy(body);
        assert_eq!(st, direct_st, "{label}: {resp} vs {direct}");
        assert_eq!(
            json_field_u64(&resp, "matched_count"),
            json_field_u64(&direct, "matched_count"),
            "{label}: {resp} vs {direct}"
        );
    }
    let (st, resp) = http_with_key(
        &coord,
        "POST",
        "/api/v1/merkle/scan-pii",
        Some(tenant_key),
        &[],
        other_tenant,
    );
    assert_eq!(st, 403, "a tenant-scoped role must not read another tenant: {resp}");

    let _ = std::fs::remove_dir_all(&dir);
}

/// Every shard keeps its own audit ledger, so the coordinator's audit routes read all of them:
/// the log merges both shards' entries newest first and names each entry's shard, and the
/// verification lists both chains.
#[test]
fn coordinator_audit_routes_cover_every_shard_ledger() {
    use std::collections::HashSet;

    let dir = make_temp_dir("audit_fanout");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone()], &[]);

    // A statement that is not read-only writes synchronized audit records on the node it runs on.
    for (i, shard) in [&a0, &a1].into_iter().enumerate() {
        let body = format!(
            r#"{{"query":"CREATE TABLE audit_fanout_probe_{i} (k String) ENGINE = MergeTree ORDER BY k"}}"#
        );
        let (st, resp) = http_request(shard, "POST", "/api/v1/query", &body);
        assert_eq!(st, 200, "audit probe on shard {i}: {resp}");
    }

    let (st, resp) = http_request(&coord, "GET", "/api/v1/audit/logs?limit=1000", "");
    assert_eq!(st, 200, "{resp}");
    let doc = json::parse(&resp).unwrap();
    let entries = doc
        .get("entries")
        .and_then(|e| e.as_array())
        .unwrap_or_else(|| panic!("no entries: {resp}"));
    let shard_ids: HashSet<i64> = entries
        .iter()
        .filter_map(|e| e.get("shard_id").and_then(|x| x.as_i64()))
        .collect();
    assert_eq!(shard_ids, HashSet::from([0, 1]), "entries must come from both shards: {resp}");
    let ts: Vec<u64> = entries
        .iter()
        .map(|e| e.get("ts_ns").and_then(|x| x.as_u64()).unwrap())
        .collect();
    assert!(ts.windows(2).all(|w| w[0] >= w[1]), "entries must be newest first: {ts:?}");
    for i in 0..2 {
        let probe = format!("audit_fanout_probe_{i}");
        assert!(resp.contains(&probe), "shard {i}'s probe record is missing: {resp}");
    }

    let (st, cef) = http_request(&coord, "GET", "/api/v1/audit/logs?limit=5&format=cef", "");
    assert_eq!(st, 200, "{cef}");
    let lines: Vec<&str> = cef.lines().collect();
    assert!(!lines.is_empty() && lines.len() <= 5, "{cef}");
    assert!(
        lines
            .iter()
            .all(|l| l.starts_with("CEF:0|") && l.contains("cs3Label=shard_id cs3=")),
        "{cef}"
    );

    let (st, resp) = http_request(&coord, "GET", "/api/v1/audit/verify", "");
    assert_eq!(st, 200, "{resp}");
    let doc = json::parse(&resp).unwrap();
    assert_eq!(doc.get("valid").and_then(|v| v.as_bool()), Some(true), "{resp}");
    let shards = doc
        .get("shards")
        .and_then(|s| s.as_array())
        .unwrap_or_else(|| panic!("no per-shard reports: {resp}"));
    let ids: Vec<i64> = shards
        .iter()
        .map(|s| s.get("shard_id").and_then(|x| x.as_i64()).unwrap())
        .collect();
    assert_eq!(ids, vec![0, 1], "{resp}");
    let sum: i64 = shards
        .iter()
        .map(|s| s.get("total_entries").and_then(|x| x.as_i64()).unwrap_or(0))
        .sum();
    assert!(sum > 0, "{resp}");
    assert_eq!(doc.get("total_entries").and_then(|x| x.as_i64()), Some(sum), "{resp}");

    let _ = std::fs::remove_dir_all(&dir);
}

fn spawn_keyed_shard(
    dir: &std::path::Path,
    name: &str,
    keys_file: &std::path::Path,
) -> (ChildGuard, String) {
    let addr = format!("127.0.0.1:{}", free_port());
    let child = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args([
            "serve",
            "--bind",
            &addr,
            "--data",
            dir.join(name).to_str().unwrap(),
            "--api-keys-file",
            keys_file.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn shard");
    wait_ready(&addr, Duration::from_secs(30));
    (ChildGuard(child), addr)
}

fn request_with_key(addr: &str, method: &str, path: &str, auth: &str, body: &str) -> (u16, String) {
    let (st, _, bytes) = http_raw(addr, method, path, &[("Authorization", auth)], body.as_bytes());
    (st, String::from_utf8_lossy(&bytes).into_owned())
}

/// A tenant-scoped writer, which may not read media tracks, appends to tracks through a
/// coordinator that did not create them, and again through the creating coordinator after it
/// restarts. One track is stored on the shard its ID hashes to and one on the other shard. Every
/// chunk reaches the shard that stores its track, and the other shard never holds the track.
#[test]
fn media_track_appends_by_a_writer_reach_the_owning_shard_through_any_coordinator() {
    let dir = make_temp_dir("coord_track_writer");
    let admin_key = "coord_track_admin_key";
    let writer_key = "coord_track_writer_key";
    let shard_keys = dir.join("shard_keys.txt");
    std::fs::write(&shard_keys, format!("admin:{admin_key}\nwriter:{writer_key}\n")).unwrap();
    let coord_keys = dir.join("coord_keys.json");
    std::fs::write(
        &coord_keys,
        format!(
            r#"[
  {{"role":"admin","api_key":"{admin_key}","is_admin":true,"can_write":true}},
  {{"role":"writer","api_key":"{writer_key}","is_admin":false,"can_write":true,"tenant_scopes":{{"project_id":["tenant_a"]}}}}
]"#
        ),
    )
    .unwrap();
    let (_s0, a0) = spawn_keyed_shard(&dir, "s0", &shard_keys);
    let (_s1, a1) = spawn_keyed_shard(&dir, "s1", &shard_keys);
    let shards = [a0.clone(), a1.clone()];
    let keys_arg = coord_keys.to_str().unwrap().to_string();
    let coord_args = ["--api-keys-file", keys_arg.as_str()];
    let (coord_a, addr_a) = spawn_coordinator(&shards, &coord_args);
    let (_coord_b, addr_b) = spawn_coordinator(&shards, &coord_args);
    let admin = format!("Bearer {admin_key}");
    let writer = format!("Bearer {writer_key}");

    // The coordinators' ring: a track is stored on the shard its trace hashes to, and a chunk
    // append for an unknown track tries the shard its track ID hashes to first.
    let ring =
        trajectdb::cluster::coordinator::parse_shard_spec(&format!("0=http://{a0},1=http://{a1}"))
            .unwrap();
    let shard_of = |key: &str| {
        ring.route(&trajectdb::cluster::sharding::canonical_shard_key(key))
            .map(|sg| sg.shard_id)
            .unwrap()
    };
    let mut tracks: Vec<(String, u32)> = Vec::new();
    for (track_id, stored_where_id_hashes) in
        [("trk_writer_far", false), ("trk_writer_near", true)]
    {
        let guess = shard_of(track_id);
        let trace_id = (1u128..)
            .map(|n| format!("{:032x}", 0x5eed_0000_0000_0000_0000_0000_0000_0000u128 + n))
            .find(|t| (shard_of(t.as_str()) == guess) == stored_where_id_hashes)
            .unwrap();
        let body = format!(
            r#"{{"trace_id":"{trace_id}","track_id":"{track_id}","modality":"audio","codec":"pcm16","sample_rate_hz":16000,"attributes":{{"project_id":"tenant_a"}}}}"#
        );
        let (st, resp) = request_with_key(&addr_a, "POST", "/api/v1/media/tracks", &writer, &body);
        assert!((200..300).contains(&st), "create {track_id} through A: {st} {resp}");
        tracks.push((track_id.to_string(), shard_of(trace_id.as_str())));
    }

    let append = |coord: &str, track_id: &str, idx: u64| -> (u16, String) {
        let body = format!(
            r#"{{"start_ms":{},"end_ms":{},"data_b64":"{}"}}"#,
            idx * 100,
            idx * 100 + 100,
            b64_encode(&[idx as u8; 16])
        );
        let path = format!("/api/v1/media/tracks/{track_id}/chunks");
        request_with_key(coord, "POST", &path, &writer, &body)
    };
    // The writer cannot read tracks, so B finds each track's shard without the read probe.
    for (track_id, _) in &tracks {
        for idx in 0..2u64 {
            let (st, resp) = append(addr_b.as_str(), track_id.as_str(), idx);
            assert_eq!(st, 201, "append {idx} to {track_id} through B: {resp}");
        }
    }
    // A restarted coordinator no longer remembers the tracks it created.
    drop(coord_a);
    let (_coord_a2, addr_a2) = spawn_coordinator(&shards, &coord_args);
    for (track_id, _) in &tracks {
        let (st, resp) = append(addr_a2.as_str(), track_id.as_str(), 2);
        assert_eq!(st, 201, "append to {track_id} through restarted A: {resp}");
    }

    for (track_id, owner) in &tracks {
        let slice = format!("/api/v1/media/tracks/{track_id}/slice?start_ms=0&end_ms=1000&format=json");
        let (st, resp) = request_with_key(&addr_b, "GET", &slice, &admin, "");
        assert_eq!(st, 200, "slice {track_id}: {resp}");
        let chunks = json::parse(&resp)
            .unwrap()
            .get("chunks")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        assert_eq!(chunks, 3, "every chunk of {track_id} must be stored: {resp}");
        let other = if *owner == 0 { &a1 } else { &a0 };
        let (st, resp) = request_with_key(other, "GET", &slice, &admin, "");
        assert_eq!(st, 404, "{track_id} must not exist on the shard that does not store it: {resp}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}


/// Through a coordinator over two keyed shards, a restricted role querying `spans` with an alias
/// evaluates its row policy before the caller's `WHERE` pre-filter on every shard, including when
/// a non-matching span with non-numeric column values resides on the other shard.
#[test]
fn coord_span_prefilter_applies_row_policy_before_where_across_shards() {
    let dir = make_temp_dir("coord_span_rls_prefilter");
    let admin_key = "coord_rls_prefilter_admin_key";
    let scoped_key = "coord_rls_prefilter_scoped_key";
    let shard_keys = dir.join("shard_keys.txt");
    std::fs::write(&shard_keys, format!("admin:{admin_key}\nscoped:{scoped_key}\n")).unwrap();
    let coord_keys = dir.join("coord_keys.json");
    std::fs::write(
        &coord_keys,
        format!(
            r#"[
  {{"role":"admin","api_key":"{admin_key}","is_admin":true,"can_write":true}},
  {{"role":"scoped","api_key":"{scoped_key}","is_admin":false,"can_write":false,"tenant_scopes":{{"project_id":["alpha"]}}}}
]"#
        ),
    )
    .unwrap();
    let (_s0, a0) = spawn_keyed_shard(&dir, "s0", &shard_keys);
    let (_s1, a1) = spawn_keyed_shard(&dir, "s1", &shard_keys);
    let shards = [a0.clone(), a1.clone()];
    let keys_arg = coord_keys.to_str().unwrap().to_string();
    let coord_args = ["--api-keys-file", keys_arg.as_str()];
    let (_coord, coord_addr) = spawn_coordinator(&shards, &coord_args);
    let admin = format!("Bearer {admin_key}");
    let scoped = format!("Bearer {scoped_key}");

    // Configure role and row policy on both shards.
    for shard_addr in [&a0, &a1] {
        for sql in [
            "GRANT SELECT ON spans TO scoped",
            "CREATE POLICY p_alpha ON spans FOR scoped USING (project_id = 'alpha')",
        ] {
            let body = format!(
                r#"{{"query":{}}}"#,
                trajectdb::codec::json::JsonValue::String(sql.into()).to_canonical_string()
            );
            let (st, resp) = request_with_key(shard_addr, "POST", "/api/v1/query", &admin, &body);
            assert_eq!(st, 200, "setup '{sql}' on {shard_addr} failed: {resp}");
        }
    }

    // Pick one trace_id routing to shard 0 (visible alpha span) and one routing to shard 1
    // (filtered-out beta span with non-numeric user_id and model).
    let ring =
        trajectdb::cluster::coordinator::parse_shard_spec(&format!("0=http://{a0},1=http://{a1}"))
            .unwrap();
    let shard_of = |key: &str| {
        ring.route(&trajectdb::cluster::sharding::canonical_shard_key(key))
            .map(|sg| sg.shard_id)
            .unwrap()
    };
    let trace_s0 = (1u128..)
        .map(|n| format!("{:032x}", 0x7a00_0000_0000_0000_0000_0000_0000_0000u128 + n))
        .find(|t| shard_of(t) == 0)
        .unwrap();
    let trace_s1 = (1u128..)
        .map(|n| format!("{:032x}", 0x7a00_0000_0000_0000_0000_0000_0000_0000u128 + n))
        .find(|t| shard_of(t) == 1)
        .unwrap();

    let ingest_body = format!(
        r#"{{"spans":[
  {{"trace_id":"{trace_s0}","span_id":"0000000000000001","name":"s-alpha","model":"7","user_id":"user-1","start_ns":1700000000000000001,"end_ns":1700000000000000002,"attributes":{{"project_id":"alpha"}}}},
  {{"trace_id":"{trace_s1}","span_id":"0000000000000002","name":"s-beta","model":"gpt-4o","user_id":"user-beta@example.com","start_ns":1700000000000000003,"end_ns":1700000000000000004,"attributes":{{"project_id":"beta"}}}}
]}}"#
    );
    let (st, resp) = request_with_key(&coord_addr, "POST", "/api/v1/spans", &admin, &ingest_body);
    assert!((200..300).contains(&st), "ingest spans via coordinator: {st} {resp}");

    // Confirm the two spans actually landed on distinct shards.
    for (shard_addr, expected_cnt) in [(&a0, "1"), (&a1, "1")] {
        let (st_c, resp_c) = request_with_key(
            shard_addr,
            "POST",
            "/api/v1/query",
            &admin,
            r#"{"query":"SELECT count() AS c FROM spans"}"#,
        );
        assert_eq!(st_c, 200, "shard count on {shard_addr}: {resp_c}");
        assert_eq!(query_rows(&resp_c), vec![vec![expected_cnt.to_string()]]);
    }

    // Query through the coordinator as `scoped`: both aliased predicates succeed cleanly.
    let (st1, body1) = request_with_key(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &scoped,
        r#"{"query":"SELECT count(*) AS c FROM spans AS s WHERE s.project_id <> 'alpha' AND s.start_ns > s.user_id"}"#,
    );
    assert_eq!(st1, 200, "coordinator aliased timestamp predicate failed: {body1}");
    assert_eq!(query_rows(&body1), vec![vec!["0".to_string()]]);

    let (st2, body2) = request_with_key(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &scoped,
        r#"{"query":"SELECT count() AS c FROM spans AS s WHERE s.model > 5"}"#,
    );
    assert_eq!(st2, 200, "coordinator aliased numeric predicate failed: {body2}");
    assert_eq!(query_rows(&body2), vec![vec!["1".to_string()]]);

    // Positive control: unrestricted admin sees the non-numeric model on shard 1 and gets 22P02.
    let (st_adm, body_adm) = request_with_key(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &admin,
        r#"{"query":"SELECT count() AS c FROM spans AS s WHERE s.model > 5"}"#,
    );
    assert_ne!(st_adm, 200, "unrestricted admin should fail on non-numeric model: {body_adm}");
    assert!(body_adm.contains("22P02"), "expected 22P02 for admin, got {body_adm}");

    let _ = std::fs::remove_dir_all(&dir);
}
