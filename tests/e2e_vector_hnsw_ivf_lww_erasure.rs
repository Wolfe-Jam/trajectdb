//! End-to-end regression suite for HNSW/IVF vector search correctness, local IVF centroid
//! erasure on compaction, REST vector search validation, durable unbounded LWW tombstones,
//! crash-safe HNSW tombstone reconciliation, and O(k) erasure without HNSW rebuilds under
//! the engine write lock.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::{Hash256, SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::multimodal::{MediaAsset, MediaModality};
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;
use trajectdb::storage::ivf_vector::{IvfBuildConfig, IvfQuantBits, IvfVectorItem};
use trajectdb::storage::object_store::InMemoryObjectStore;
use trajectdb::storage::vector::{DistanceMetric, embed_text_sketch};
use trajectdb::storage::wal::{WalEntry, WalRecordType};
use trajectdb::{DbConfig, TrajectDb};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "{prefix}_{}_{}_{}",
            std::process::id(),
            nanos,
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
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

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        if name.to_str() == Some(".trajectdb.lock") {
            continue;
        }
        let sp = entry.path();
        let dp = dst.join(name);
        if entry.file_type().unwrap().is_dir() {
            copy_dir_recursive(&sp, &dp);
        } else if entry.file_type().unwrap().is_file() {
            fs::copy(&sp, &dp).unwrap();
        }
    }
}

fn post_json(db: &TrajectDb, path: &str, body: &str) -> (u16, String, JsonValue) {
    let mut headers = HashMap::new();
    headers.insert("content-type".into(), "application/json".into());
    let req = HttpRequest {
        method: "POST".into(),
        path: path.into(),
        query: String::new(),
        headers,
        body: body.as_bytes().to_vec(),
    };
    let resp = handle_request(db, &req);
    let text = String::from_utf8_lossy(&resp.body).into_owned();
    let parsed = json::parse(&text).unwrap_or(JsonValue::Null);
    (resp.status, text, parsed)
}

fn get_json(db: &TrajectDb, path: &str) -> (u16, String, JsonValue) {
    let req = HttpRequest {
        method: "GET".into(),
        path: path.into(),
        query: String::new(),
        headers: HashMap::new(),
        body: Vec::new(),
    };
    let resp = handle_request(db, &req);
    let text = String::from_utf8_lossy(&resp.body).into_owned();
    let parsed = json::parse(&text).unwrap_or(JsonValue::Null);
    (resp.status, text, parsed)
}

fn hit_span_ids(resp: &JsonValue) -> Vec<String> {
    resp.get("hits")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|h| h.get("span_id").and_then(|s| s.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
fn mk_span(
    tid: TraceId,
    sid: SpanId,
    user_id: &str,
    name: &str,
    embedding: Option<Vec<f32>>,
    start_ns: u64,
    version: Option<i64>,
    is_deleted: Option<i64>,
) -> Span {
    let mut attrs = BTreeMap::new();
    if let Some(v) = version {
        attrs.insert("_version".into(), JsonValue::Int(v));
    }
    if let Some(d) = is_deleted {
        attrs.insert("is_deleted".into(), JsonValue::Int(d));
    }
    Span {
        trace_id: tid,
        span_id: sid,
        user_id: user_id.into(),
        name: name.into(),
        start_ns,
        end_ns: start_ns + 100,
        embedding,
        attributes: attrs,
        ..Span::default()
    }
}

#[test]
fn hnsw_rebuild_skips_mismatched_dimension_embeddings() {
    let tmp = TempDirGuard::new("vec_dim_rebuild");
    let mut cfg = DbConfig::new(tmp.path());
    cfg.vector_dim = 4;
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).unwrap();

    let tid_ok = TraceId::new_random();
    let sid_ok = SpanId::new_random();
    let tid_other = TraceId::new_random();
    let sid_other = SpanId::new_random();
    let tid_bad = TraceId::new_random();
    let sid_bad = SpanId::new_random();

    // 8-dim vector folds modulo 4 onto `[1, 0, 0, 0]` if blindly adapted by HNSW.
    db.ingest_spans(vec![
        mk_span(
            tid_ok,
            sid_ok,
            "u1",
            "match_4d",
            Some(vec![0.0, 1.0, 0.0, 0.0]),
            1_000,
            None,
            None,
        ),
        mk_span(
            tid_other,
            sid_other,
            "u1",
            "other_4d",
            Some(vec![0.0, 0.0, 1.0, 0.0]),
            2_000,
            None,
            None,
        ),
        mk_span(
            tid_bad,
            sid_bad,
            "u1",
            "mismatch_8d",
            Some(vec![0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0]),
            3_000,
            None,
            None,
        ),
    ])
    .unwrap();
    db.flush().unwrap();

    let bad_hex = sid_bad.to_hex();
    let query_body = r#"{"vector":[1.0,0.0,0.0,0.0],"k":5}"#;

    let (st0, txt0, j0) = post_json(&db, "/api/v1/vectors/search", query_body);
    assert_eq!(st0, 200, "{txt0}");
    assert!(
        !hit_span_ids(&j0).contains(&bad_hex),
        "live ingest must not index mismatched-dim embedding: {txt0}"
    );

    db.rebuild_secondary_indexes().unwrap();
    let (st1, txt1, j1) = post_json(&db, "/api/v1/vectors/search", query_body);
    assert_eq!(st1, 200, "{txt1}");
    assert!(
        !hit_span_ids(&j1).contains(&bad_hex),
        "rebuild_secondary_indexes must not fold mismatched-dim embedding into HNSW: {txt1}"
    );

    db.vacuum().unwrap();
    let (st2, txt2, j2) = post_json(&db, "/api/v1/vectors/search", query_body);
    assert_eq!(st2, 200, "{txt2}");
    assert!(
        !hit_span_ids(&j2).contains(&bad_hex),
        "VACUUM rebuild must not fold mismatched-dim embedding into HNSW: {txt2}"
    );
}

#[test]
fn rest_vector_search_excludes_zero_norm_embeddings_in_hnsw_and_ivf() {
    let tmp = TempDirGuard::new("vec_zero_norm");
    let mut cfg = DbConfig::new(tmp.path());
    cfg.vector_dim = 4;
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).unwrap();

    let tid_zero = TraceId::new_random();
    let sid_zero = SpanId::new_random();
    let tid_anti = TraceId::new_random();
    let sid_anti = SpanId::new_random();

    db.ingest_spans(vec![
        mk_span(
            tid_zero,
            sid_zero,
            "u1",
            "zero_vec",
            Some(vec![0.0, 0.0, 0.0, 0.0]),
            1_000,
            None,
            None,
        ),
        mk_span(
            tid_anti,
            sid_anti,
            "u1",
            "antipodal_vec",
            Some(vec![-1.0, 0.0, 0.0, 0.0]),
            2_000,
            None,
            None,
        ),
    ])
    .unwrap();
    db.flush().unwrap();

    let zero_hex = sid_zero.to_hex();
    let anti_hex = sid_anti.to_hex();

    // HNSW path: zero-norm stored vector must not rank at distance 1.0 ahead of antipodal (dist 2.0).
    let (st_h, txt_h, j_h) = post_json(
        &db,
        "/api/v1/vectors/search",
        r#"{"vector":[1.0,0.0,0.0,0.0],"k":5}"#,
    );
    assert_eq!(st_h, 200, "{txt_h}");
    let h_ids = hit_span_ids(&j_h);
    assert!(!h_ids.contains(&zero_hex), "HNSW returned zero-norm vector: {txt_h}");
    assert_eq!(h_ids, vec![anti_hex.clone()], "HNSW must return antipodal vector: {txt_h}");

    // Zero-norm query vector must also return empty hits on HNSW.
    let (st_zq, txt_zq, j_zq) = post_json(
        &db,
        "/api/v1/vectors/search",
        r#"{"vector":[0.0,0.0,0.0,0.0],"k":5}"#,
    );
    assert_eq!(st_zq, 200, "{txt_zq}");
    assert!(hit_span_ids(&j_zq).is_empty(), "zero-norm query on HNSW must return empty: {txt_zq}");

    // IVF path: build local cosine IVF index with both vectors and verify zero-norm is excluded.
    let ivf_items = vec![
        IvfVectorItem {
            trace_id: tid_zero,
            span_id: sid_zero,
            tenant_id: String::new(),
            vector: vec![0.0, 0.0, 0.0, 0.0],
        },
        IvfVectorItem {
            trace_id: tid_anti,
            span_id: sid_anti,
            tenant_id: String::new(),
            vector: vec![-1.0, 0.0, 0.0, 0.0],
        },
    ];
    let ivf_cfg = IvfBuildConfig {
        dim: 4,
        metric: DistanceMetric::Cosine,
        nlist: 1,
        store_exact_f32: true,
        ..IvfBuildConfig::default()
    };
    db.build_ivf_vector_index(&ivf_items, &ivf_cfg).unwrap();

    let (st_i, txt_i, j_i) = post_json(
        &db,
        "/api/v1/vectors/search",
        r#"{"vector":[1.0,0.0,0.0,0.0],"k":5,"require_index":"ivf"}"#,
    );
    assert_eq!(st_i, 200, "{txt_i}");
    let i_ids = hit_span_ids(&j_i);
    assert!(!i_ids.contains(&zero_hex), "IVF returned zero-norm vector: {txt_i}");
    assert_eq!(i_ids, vec![anti_hex], "IVF must return antipodal vector: {txt_i}");
}

#[test]
fn local_ivf_compaction_purges_erased_user_centroid_bytes() {
    let tmp = TempDirGuard::new("ivf_centroid_erasure");
    let mut cfg = DbConfig::new(tmp.path());
    cfg.vector_dim = 16;
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).unwrap();

    // Exact IEEE-754 power-of-two unit vectors so `l2_normalize` preserves bytes bit-for-bit.
    let alice_vec = vec![
        0.5, -0.5, 0.5, -0.25, 0.25, -0.25, 0.25, 0.0,
        0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0,
    ];
    let bob_vec = vec![
        0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0,
        0.5, 0.5, -0.5, 0.25, -0.25, 0.25, -0.25, 0.0,
    ];

    let tid_a = TraceId::new_random();
    let sid_a = SpanId::new_random();
    let tid_b = TraceId::new_random();
    let sid_b = SpanId::new_random();

    db.ingest_spans(vec![
        mk_span(tid_a, sid_a, "alice", "alice_secret", Some(alice_vec.clone()), 1_000, None, None),
        mk_span(tid_b, sid_b, "bob", "bob_live", Some(bob_vec.clone()), 2_000, None, None),
    ])
    .unwrap();
    db.flush().unwrap();

    let items = vec![
        IvfVectorItem {
            trace_id: tid_a,
            span_id: sid_a,
            tenant_id: String::new(),
            vector: alice_vec.clone(),
        },
        IvfVectorItem {
            trace_id: tid_b,
            span_id: sid_b,
            tenant_id: String::new(),
            vector: bob_vec.clone(),
        },
    ];
    let ivf_cfg = IvfBuildConfig {
        dim: 16,
        metric: DistanceMetric::Cosine,
        nlist: 2,
        store_exact_f32: true,
        ..IvfBuildConfig::default()
    };
    db.build_ivf_vector_index(&items, &ivf_cfg).unwrap();

    let alice_bytes: Vec<u8> = alice_vec.iter().flat_map(|f| f.to_le_bytes()).collect();
    let tivf_path = tmp.path().join("indexes").join("vectors.tivf");
    let before_raw = fs::read(&tivf_path).unwrap();
    assert!(
        before_raw.windows(alice_bytes.len()).any(|w| w == alice_bytes.as_slice()),
        "sanity check: alice's vector should initially appear in vectors.tivf as a centroid"
    );

    db.delete_user_data("alice").unwrap();
    db.vacuum().unwrap();

    let after_raw = fs::read(&tivf_path).unwrap();
    assert!(
        !after_raw.windows(alice_bytes.len()).any(|w| w == alice_bytes.as_slice()),
        "erased user vector must not remain in local vectors.tivf centroids after DELETE USER + VACUUM"
    );

    let (st_sum, txt_sum, sum_j) = get_json(&db, "/api/v1/vectors/summary");
    assert_eq!(st_sum, 200, "{txt_sum}");
    assert_eq!(sum_j.get("masked_vectors").and_then(|v| v.as_i64()), Some(0), "{txt_sum}");
    assert_eq!(sum_j.get("needs_rebuild").and_then(|v| v.as_bool()), Some(false), "{txt_sum}");

    let q_bob = format!(
        r#"{{"vector":{},"k":5,"require_index":"ivf"}}"#,
        JsonValue::Array(bob_vec.iter().map(|&x| JsonValue::Float(x as f64)).collect())
            .to_canonical_string()
    );
    let (st_q, txt_q, j_q) = post_json(&db, "/api/v1/vectors/search", &q_bob);
    assert_eq!(st_q, 200, "{txt_q}");
    assert_eq!(hit_span_ids(&j_q), vec![sid_b.to_hex()], "{txt_q}");
}

#[test]
fn rest_vector_search_validates_k_and_nprobe() {
    let tmp = TempDirGuard::new("vec_validate_params");
    let mut cfg = DbConfig::new(tmp.path());
    cfg.vector_dim = 4;
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).unwrap();

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    db.ingest_spans(vec![mk_span(
        tid,
        sid,
        "u1",
        "v",
        Some(vec![1.0, 0.0, 0.0, 0.0]),
        1_000,
        None,
        None,
    )])
    .unwrap();
    db.flush().unwrap();

    let check_invalid = |db: &TrajectDb, label: &str| {
        let (st_ok, txt_ok, j_ok) = post_json(
            db,
            "/api/v1/vectors/search",
            r#"{"vector":[1.0,0.0,0.0,0.0],"k":1,"nprobe":0}"#,
        );
        assert_eq!(st_ok, 200, "{label}: {txt_ok}");
        assert_eq!(hit_span_ids(&j_ok).len(), 1, "{label}: {txt_ok}");

        for bad_k in [
            r#"{"vector":[1.0,0.0,0.0,0.0],"k":0}"#,
            r#"{"vector":[1.0,0.0,0.0,0.0],"k":-1}"#,
            r#"{"vector":[1.0,0.0,0.0,0.0],"k":1.5}"#,
            r#"{"vector":[1.0,0.0,0.0,0.0],"k":10001}"#,
            r#"{"vector":[1.0,0.0,0.0,0.0],"k":5000000000}"#,
            r#"{"vector":[1.0,0.0,0.0,0.0],"k":"5"}"#,
            r#"{"vector":[1.0,0.0,0.0,0.0],"k":true}"#,
        ] {
            let (st, txt, _) = post_json(db, "/api/v1/vectors/search", bad_k);
            assert_eq!(st, 400, "{label} bad k {bad_k}: got {st} {txt}");
            assert!(
                txt.contains("k"),
                "{label} error for {bad_k} should name field 'k': {txt}"
            );
        }

        for bad_nprobe in [
            r#"{"vector":[1.0,0.0,0.0,0.0],"k":1,"nprobe":-1}"#,
            r#"{"vector":[1.0,0.0,0.0,0.0],"k":1,"nprobe":1.5}"#,
            r#"{"vector":[1.0,0.0,0.0,0.0],"k":1,"nprobe":"2"}"#,
        ] {
            let (st, txt, _) = post_json(db, "/api/v1/vectors/search", bad_nprobe);
            assert_eq!(st, 400, "{label} bad nprobe {bad_nprobe}: got {st} {txt}");
            assert!(
                txt.contains("nprobe"),
                "{label} error for {bad_nprobe} should name field 'nprobe': {txt}"
            );
        }

        // Values above 65,536 are clamped rather than rejected so "probe everything" callers stay 200.
        for clamped_nprobe in [
            r#"{"vector":[1.0,0.0,0.0,0.0],"k":1,"nprobe":100000}"#,
            r#"{"vector":[1.0,0.0,0.0,0.0],"k":1,"nprobe":5000000000}"#,
        ] {
            let (st, txt, j) = post_json(db, "/api/v1/vectors/search", clamped_nprobe);
            assert_eq!(st, 200, "{label} clamped nprobe {clamped_nprobe}: got {st} {txt}");
            assert_eq!(hit_span_ids(&j).len(), 1, "{label}: {txt}");
        }
    };

    check_invalid(&db, "hnsw");

    let items = vec![IvfVectorItem {
        trace_id: tid,
        span_id: sid,
        tenant_id: String::new(),
        vector: vec![1.0, 0.0, 0.0, 0.0],
    }];
    db.build_ivf_vector_index(
        &items,
        &IvfBuildConfig {
            dim: 4,
            metric: DistanceMetric::Cosine,
            nlist: 1,
            ..IvfBuildConfig::default()
        },
    )
    .unwrap();
    check_invalid(&db, "ivf");
}

#[test]
fn lww_tombstones_survive_restart_and_exceed_100k_without_resurrection() {
    let tmp = TempDirGuard::new("lww_tombstone_durable");
    let open_db = || {
        let mut cfg = DbConfig::new(tmp.path());
        cfg.vector_dim = 4;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        TrajectDb::open(cfg).unwrap()
    };

    let tid_a = TraceId::new_random();
    let sid_a = SpanId::new_random();
    let sid_a_hex = sid_a.to_hex();

    // Part A: delete at v2, flush, restart, then send stale v1 via LWW ingest.
    {
        let db = open_db();
        db.ingest_spans_lww(vec![mk_span(
            tid_a,
            sid_a,
            "u1",
            "span_a_v1",
            Some(vec![1.0, 0.0, 0.0, 0.0]),
            1_000,
            Some(1),
            None,
        )])
        .unwrap();
        db.flush().unwrap();

        db.ingest_spans_lww(vec![mk_span(
            tid_a,
            sid_a,
            "u1",
            "span_a_del",
            None,
            2_000,
            Some(2),
            Some(1),
        )])
        .unwrap();
        db.flush().unwrap();
    }

    {
        let db = open_db();
        let applied = db
            .ingest_spans_lww(vec![mk_span(
                tid_a,
                sid_a,
                "u1",
                "span_a_stale_v1",
                Some(vec![1.0, 0.0, 0.0, 0.0]),
                1_000,
                Some(1),
                None,
            )])
            .unwrap();
        assert_eq!(applied, 0, "stale v1 must be rejected after restart");

        let sql = db
            .query(&format!("SELECT span_id FROM spans WHERE span_id = '{sid_a_hex}'"))
            .unwrap();
        assert!(
            sql.rows.is_empty(),
            "stale v1 must not reappear in SQL after restart: {:?}",
            sql.rows
        );
        let (st, txt, j) = post_json(
            &db,
            "/api/v1/vectors/search",
            r#"{"vector":[1.0,0.0,0.0,0.0],"k":5}"#,
        );
        assert_eq!(st, 200, "{txt}");
        assert!(
            !hit_span_ids(&j).contains(&sid_a_hex),
            "stale v1 must not reappear in REST vector search after restart: {txt}"
        );
    }

    // Part B: push > 100,000 later tombstones so any bounded in-memory eviction would drop key B.
    let tid_b = TraceId::new_random();
    let sid_b = SpanId::new_random();
    let sid_b_hex = sid_b.to_hex();
    {
        let db = open_db();
        db.ingest_spans_lww(vec![mk_span(
            tid_b,
            sid_b,
            "u1",
            "span_b_v1",
            Some(vec![0.0, 1.0, 0.0, 0.0]),
            3_000,
            Some(1),
            None,
        )])
        .unwrap();
        db.ingest_spans_lww(vec![mk_span(
            tid_b,
            sid_b,
            "u1",
            "span_b_del",
            None,
            4_000,
            Some(2),
            Some(1),
        )])
        .unwrap();

        let batch_size = 5_000usize;
        let total_extra = 105_000usize;
        for chunk in 0..(total_extra / batch_size) {
            let mut batch = Vec::with_capacity(batch_size);
            let base = (chunk * batch_size) as u64 + 100;
            for i in 0..batch_size {
                let n = base + i as u64;
                let mut tbytes = [0u8; 16];
                tbytes[..8].copy_from_slice(&n.to_le_bytes());
                tbytes[8..].copy_from_slice(&0x5A5A_5A5A_u64.to_le_bytes());
                let sbytes = n.to_le_bytes();
                batch.push(mk_span(
                    TraceId(tbytes),
                    SpanId(sbytes),
                    "u_bulk",
                    "tomb",
                    None,
                    10_000 + n,
                    Some(2),
                    Some(1),
                ));
            }
            db.ingest_spans_lww(batch).unwrap();
        }

        let applied = db
            .ingest_spans_lww(vec![mk_span(
                tid_b,
                sid_b,
                "u1",
                "span_b_stale_v1",
                Some(vec![0.0, 1.0, 0.0, 0.0]),
                3_000,
                Some(1),
                None,
            )])
            .unwrap();
        assert_eq!(
            applied, 0,
            "stale v1 must still be rejected after 105,000 later tombstones"
        );

        let sql = db
            .query(&format!("SELECT span_id FROM spans WHERE span_id = '{sid_b_hex}'"))
            .unwrap();
        assert!(sql.rows.is_empty(), "stale v1 resurrected in SQL after 105k tombstones");

        let (st, txt, j) = post_json(
            &db,
            "/api/v1/vectors/search",
            r#"{"vector":[0.0,1.0,0.0,0.0],"k":5}"#,
        );
        assert_eq!(st, 200, "{txt}");
        assert!(
            !hit_span_ids(&j).contains(&sid_b_hex),
            "stale v1 resurrected in REST vector search after 105k tombstones: {txt}"
        );
        db.flush().unwrap();
    }

    // Reopen once more and verify tombstones persisted in on-disk runs still block stale v1.
    {
        let db = open_db();
        let applied = db
            .ingest_spans_lww(vec![mk_span(
                tid_b,
                sid_b,
                "u1",
                "span_b_stale_v1_after_reopen",
                Some(vec![0.0, 1.0, 0.0, 0.0]),
                3_000,
                Some(1),
                None,
            )])
            .unwrap();
        assert_eq!(applied, 0, "stale v1 must stay blocked after reopen with >100k tombstones");
    }
}

#[test]
fn hnsw_search_survives_many_near_identical_deleted_and_reembedded_vectors() {
    let tmp = TempDirGuard::new("hnsw_tombstone_starve");
    let mut cfg = DbConfig::new(tmp.path());
    // dim = 16 exercises the HNSW layer-0 graph search directly (below the 32-dim RaBitQ shortlist).
    cfg.vector_dim = 16;
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).unwrap();

    // Insert 400 live background vectors pointing in distinct directions.
    let mut live_batch = Vec::with_capacity(400);
    for i in 0..400usize {
        let mut v = vec![0.0f32; 16];
        v[0] = 0.3;
        v[1 + (i % 15)] = 1.0;
        v[1 + ((i * 7) % 15)] += 0.25;
        live_batch.push(mk_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "u_live",
            "live",
            Some(v),
            1_000 + i as u64,
            Some(1),
            None,
        ));
    }
    db.ingest_spans_lww(live_batch).unwrap();

    // Insert 160 near-identical vectors right at `[1, 0, ..., 0]`, then LWW-delete 120 of them
    // and re-embed the other 40 to an orthogonal direction `[0, 0, ..., 1]`.
    let mut target_ids = Vec::with_capacity(160);
    let mut near_batch = Vec::with_capacity(160);
    for i in 0..160usize {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        target_ids.push((tid, sid));
        let mut v = vec![0.0f32; 16];
        v[0] = 1.0;
        v[1] = (i as f32) * 1e-4;
        near_batch.push(mk_span(
            tid,
            sid,
            "u_near",
            "near",
            Some(v),
            10_000 + i as u64,
            Some(1),
            None,
        ));
    }
    db.ingest_spans_lww(near_batch).unwrap();

    let mut mut_batch = Vec::with_capacity(160);
    for (i, &(tid, sid)) in target_ids.iter().enumerate() {
        if i < 120 {
            mut_batch.push(mk_span(
                tid,
                sid,
                "u_near",
                "near_del",
                None,
                20_000 + i as u64,
                Some(2),
                Some(1),
            ));
        } else {
            let mut v = vec![0.0f32; 16];
            v[15] = 1.0;
            mut_batch.push(mk_span(
                tid,
                sid,
                "u_near",
                "near_reembed",
                Some(v),
                20_000 + i as u64,
                Some(2),
                None,
            ));
        }
    }
    db.ingest_spans_lww(mut_batch).unwrap();

    let deleted_hexes: std::collections::HashSet<String> =
        target_ids[..120].iter().map(|(_, s)| s.to_hex()).collect();

    let query = r#"{"vector":[1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"k":10}"#;
    let (st, txt, j) = post_json(&db, "/api/v1/vectors/search", query);
    assert_eq!(st, 200, "{txt}");
    let hits = hit_span_ids(&j);
    assert_eq!(
        hits.len(),
        10,
        "160 deleted/re-embedded near-identical vectors must not starve live HNSW results: {txt}"
    );
    for h in &hits {
        assert!(
            !deleted_hexes.contains(h),
            "deleted span {h} must not appear in HNSW search results: {txt}"
        );
    }
}

#[test]
fn lww_deleted_spans_stay_excluded_from_hnsw_after_crash_and_graceful_restarts() {
    let live_tmp = TempDirGuard::new("hnsw_crash_live");
    let crash_tmp = TempDirGuard::new("hnsw_crash_copy");

    let open_at = |p: &Path| {
        let mut cfg = DbConfig::new(p);
        cfg.vector_dim = 4;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        TrajectDb::open(cfg).unwrap()
    };

    let tid_victim = TraceId::new_random();
    let sid_victim = SpanId::new_random();
    let victim_hex = sid_victim.to_hex();
    let tid_keep = TraceId::new_random();
    let sid_keep = SpanId::new_random();
    let keep_hex = sid_keep.to_hex();

    {
        let db = open_at(live_tmp.path());
        db.ingest_spans_lww(vec![
            mk_span(
                tid_victim,
                sid_victim,
                "u1",
                "victim",
                Some(vec![1.0, 0.0, 0.0, 0.0]),
                1_000,
                Some(1),
                None,
            ),
            mk_span(
                tid_keep,
                sid_keep,
                "u1",
                "keep",
                Some(vec![0.0, 1.0, 0.0, 0.0]),
                2_000,
                Some(1),
                None,
            ),
        ])
        .unwrap();
        // Persist `vectors.thnsw` containing both `victim` and `keep`.
        db.flush().unwrap();

        // LWW-delete `victim` (WAL synced + `.tdv` written + in-memory HNSW removed),
        // WITHOUT flushing `vectors.thnsw`.
        db.ingest_spans_lww(vec![mk_span(
            tid_victim,
            sid_victim,
            "u1",
            "victim_del",
            None,
            3_000,
            Some(2),
            Some(1),
        )])
        .unwrap();

        // Snapshot on-disk state while `db` is still alive: exact equivalent of `kill -9`.
        copy_dir_recursive(live_tmp.path(), crash_tmp.path());
    }

    // Reopen #1 after simulated `kill -9` (no VACUUM).
    {
        let db = open_at(crash_tmp.path());
        let sql = db
            .query(&format!("SELECT span_id FROM spans WHERE span_id = '{victim_hex}'"))
            .unwrap();
        assert!(sql.rows.is_empty(), "SQL must hide LWW-deleted span after crash");

        let (st, txt, j) = post_json(
            &db,
            "/api/v1/vectors/search",
            r#"{"vector":[1.0,0.0,0.0,0.0],"k":5}"#,
        );
        assert_eq!(st, 200, "{txt}");
        let hits = hit_span_ids(&j);
        assert!(
            !hits.contains(&victim_hex),
            "LWW-deleted span must not reappear in REST HNSW search after crash: {txt}"
        );
        assert!(hits.contains(&keep_hex), "surviving span must remain searchable: {txt}");

        // Graceful flush + close (still no VACUUM).
        db.flush().unwrap();
    }

    // Reopen #2 after graceful restart (still no VACUUM).
    {
        let db = open_at(crash_tmp.path());
        let (st, txt, j) = post_json(
            &db,
            "/api/v1/vectors/search",
            r#"{"vector":[1.0,0.0,0.0,0.0],"k":5}"#,
        );
        assert_eq!(st, 200, "{txt}");
        let hits = hit_span_ids(&j);
        assert!(
            !hits.contains(&victim_hex),
            "LWW-deleted span must stay excluded from REST HNSW search after graceful restart: {txt}"
        );
        assert!(hits.contains(&keep_hex), "surviving span must remain searchable: {txt}");
    }
}

#[test]
fn purge_trace_and_delete_user_do_not_rebuild_hnsw_under_write_lock() {
    let tmp = TempDirGuard::new("gdpr_no_hnsw_rebuild");
    let mut cfg = DbConfig::new(tmp.path());
    cfg.vector_dim = 64;
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).unwrap();

    let victim_trace = TraceId::new_random();
    let mut victim_trace_sids = Vec::new();
    let mut victim_user_sids = Vec::new();

    let mut batch = Vec::with_capacity(2_500);
    for i in 0..2_500usize {
        let mut v = vec![0.0f32; 64];
        v[i % 64] = 1.0;
        v[(i * 13 + 7) % 64] += 0.5;
        let (tid, uid) = if i < 40 {
            (victim_trace, "other_user")
        } else if i < 80 {
            (TraceId::new_random(), "victim_user")
        } else {
            (TraceId::new_random(), "live_user")
        };
        let sid = SpanId::new_random();
        if i < 40 {
            victim_trace_sids.push(sid.to_hex());
        } else if i < 80 {
            victim_user_sids.push(sid.to_hex());
        }
        batch.push(mk_span(
            tid,
            sid,
            uid,
            "emb_span",
            Some(v),
            1_000 + i as u64,
            None,
            None,
        ));
    }
    db.ingest_spans(batch).unwrap();
    db.flush().unwrap();
    assert_eq!(db.stats().unwrap().vector_nodes, 2_500);

    // Measure a full HNSW rebuild baseline on this exact machine and corpus.
    let t_rebuild = Instant::now();
    db.rebuild_secondary_indexes().unwrap();
    let rebuild_dur = t_rebuild.elapsed();

    // PURGE TRACE must erase the trace's vectors in O(k) without rebuilding the full HNSW graph.
    let t_purge = Instant::now();
    db.purge_trace(&victim_trace).unwrap();
    let purge_dur = t_purge.elapsed();

    assert_eq!(db.stats().unwrap().vector_nodes, 2_460);
    assert!(
        purge_dur.saturating_mul(3) < rebuild_dur,
        "PURGE TRACE took {purge_dur:?} vs full rebuild {rebuild_dur:?} (should not rebuild HNSW under write lock)"
    );

    // DELETE USER must also erase the user's vectors in O(k) without rebuilding the full HNSW graph.
    let t_del = Instant::now();
    db.delete_user_data("victim_user").unwrap();
    let del_dur = t_del.elapsed();

    assert_eq!(db.stats().unwrap().vector_nodes, 2_420);
    assert!(
        del_dur.saturating_mul(3) < rebuild_dur,
        "DELETE USER took {del_dur:?} vs full rebuild {rebuild_dur:?} (should not rebuild HNSW under write lock)"
    );

    // Verify erased spans are completely absent from REST HNSW search while live spans remain.
    let mut q = vec![0.0f32; 64];
    q[0] = 1.0;
    let q_body = format!(
        r#"{{"vector":{},"k":200}}"#,
        JsonValue::Array(q.iter().map(|&x| JsonValue::Float(x as f64)).collect())
            .to_canonical_string()
    );
    let (st, txt, j) = post_json(&db, "/api/v1/vectors/search", &q_body);
    assert_eq!(st, 200, "{txt}");
    let hits = hit_span_ids(&j);
    assert!(!hits.is_empty(), "live vectors must still be returned: {txt}");
    for gone in victim_trace_sids.iter().chain(victim_user_sids.iter()) {
        assert!(
            !hits.contains(gone),
            "erased span {gone} leaked in REST HNSW search after O(k) erasure"
        );
    }

    // Flush and reopen to verify erased spans stay absent on disk.
    db.flush().unwrap();
    drop(db);
    let mut cfg2 = DbConfig::new(tmp.path());
    cfg2.vector_dim = 64;
    cfg2.auto_sketch_embeddings = false;
    cfg2.async_secondary_indexing = false;
    let db2 = TrajectDb::open(cfg2).unwrap();
    assert_eq!(db2.stats().unwrap().vector_nodes, 2_420);
    let (st2, txt2, j2) = post_json(&db2, "/api/v1/vectors/search", &q_body);
    assert_eq!(st2, 200, "{txt2}");
    let hits2 = hit_span_ids(&j2);
    for gone in victim_trace_sids.iter().chain(victim_user_sids.iter()) {
        assert!(
            !hits2.contains(gone),
            "erased span {gone} leaked after flush + reopen"
        );
    }
}

fn wait_for_auto_flush(db: &TrajectDb) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if db.stats().map(|s| s.memtable_spans).unwrap_or(0) == 0 {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn lww_tombstone_survives_failed_checkpoint_after_flush_and_reopen() {
    let open_at = |p: &Path, flush_rows: usize| {
        let mut cfg = DbConfig::new(p);
        cfg.vector_dim = 4;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        cfg.span_memtable_flush_rows = flush_rows;
        TrajectDb::open(cfg).unwrap()
    };

    // Leg 1: Explicit `flush()` with a non-empty memtable (`K2 v1` after `K v2_del`).
    // Checkpoint must fail before committing `K2`, keeping both the WAL frames and the v2 fence.
    {
        let live_tmp = TempDirGuard::new("lww_ckpt_fail_explicit_live");
        let copy_tmp = TempDirGuard::new("lww_ckpt_fail_explicit_copy");

        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let sid_hex = sid.to_hex();
        let tid2 = TraceId::new_random();
        let sid2 = SpanId::new_random();
        let sid2_hex = sid2.to_hex();

        {
            let db = open_at(live_tmp.path(), 10_000);
            db.ingest_spans_lww(vec![mk_span(
                tid,
                sid,
                "u1",
                "v1",
                Some(vec![1.0, 0.0, 0.0, 0.0]),
                1_000,
                Some(1),
                None,
            )])
            .unwrap();
            db.flush().unwrap();

            db.ingest_spans_lww(vec![mk_span(
                tid,
                sid,
                "u1",
                "v2_del",
                None,
                2_000,
                Some(2),
                Some(1),
            )])
            .unwrap();
            // Insert a subsequent live span so the memtable is non-empty when `flush()` runs.
            db.ingest_spans_lww(vec![mk_span(
                tid2,
                sid2,
                "u2",
                "k2_v1",
                Some(vec![0.0, 1.0, 0.0, 0.0]),
                2_500,
                Some(1),
                None,
            )])
            .unwrap();

            // Force tombstone checkpoint failure by occupying `lww_tombstones` with a regular file.
            let tomb_path = live_tmp.path().join("lww_tombstones");
            let _ = fs::remove_dir_all(&tomb_path);
            fs::write(&tomb_path, b"block").unwrap();

            assert!(
                db.flush().is_err(),
                "explicit flush must fail when lww_tombstones checkpoint cannot write"
            );
            copy_dir_recursive(live_tmp.path(), copy_tmp.path());
        }

        // Remove blocker and reopen: both `K2 v1` and the `K v2` tombstone fence must survive.
        let _ = fs::remove_file(copy_tmp.path().join("lww_tombstones"));
        let db2 = open_at(copy_tmp.path(), 10_000);
        let sql_k2 = db2
            .query(&format!("SELECT span_id FROM spans WHERE span_id = '{sid2_hex}'"))
            .unwrap();
        assert_eq!(sql_k2.rows.len(), 1, "K2 v1 must survive failed tombstone checkpoint");
        let applied = db2
            .ingest_spans_lww(vec![mk_span(
                tid,
                sid,
                "u1",
                "v1_stale",
                Some(vec![1.0, 0.0, 0.0, 0.0]),
                3_000,
                Some(1),
                None,
            )])
            .unwrap();
        assert_eq!(
            applied, 0,
            "stale LWW v1 must be rejected after failed explicit checkpoint + reopen"
        );
        let sql = db2
            .query(&format!("SELECT span_id FROM spans WHERE span_id = '{sid_hex}'"))
            .unwrap();
        assert!(sql.rows.is_empty(), "SQL must return 0 rows for tombstoned span");
        let (st, txt, j) = post_json(
            &db2,
            "/api/v1/vectors/search",
            r#"{"vector":[1.0,0.0,0.0,0.0],"k":5}"#,
        );
        assert_eq!(st, 200, "{txt}");
        assert!(!hit_span_ids(&j).contains(&sid_hex), "REST search must hide K: {txt}");
    }

    // Leg 2: Background auto-flush with a non-empty memtable (`K2 v1` after `K v2_del`).
    // Here the background flusher commits `K2`'s segment (advancing `flushed_lsn` strictly past
    // `K v2_del`) while the tombstone checkpoint fails, keeping the WAL unpruned so reopen
    // replays flushed WAL frames above `tomb_persisted_lsn` and reconstructs the v2 fence.
    {
        let live_tmp = TempDirGuard::new("lww_ckpt_fail_bg_live");
        let copy_tmp = TempDirGuard::new("lww_ckpt_fail_bg_copy");

        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let sid_hex = sid.to_hex();
        let tid2 = TraceId::new_random();
        let sid2 = SpanId::new_random();
        let sid2_hex = sid2.to_hex();

        {
            let db = open_at(live_tmp.path(), 1_024);
            db.ingest_spans_lww(vec![mk_span(
                tid,
                sid,
                "u1",
                "v1",
                Some(vec![1.0, 0.0, 0.0, 0.0]),
                1_000,
                Some(1),
                None,
            )])
            .unwrap();
            db.flush().unwrap();
            let segs_after_v1 = db.stats().unwrap().columnar_segments;
            assert!(segs_after_v1 >= 1, "v1 must flush to a segment");

            db.ingest_spans_lww(vec![mk_span(
                tid,
                sid,
                "u1",
                "v2_del",
                None,
                2_000,
                Some(2),
                Some(1),
            )])
            .unwrap();
            let stats_after_v2_del = db.stats().unwrap();
            let lsn_after_v2_del = stats_after_v2_del.last_lsn;
            let segs_after_v2_del = stats_after_v2_del.columnar_segments;

            // Block tombstone checkpoint before triggering the background flush for `K2 v1`.
            let tomb_path = live_tmp.path().join("lww_tombstones");
            let _ = fs::remove_dir_all(&tomb_path);
            fs::write(&tomb_path, b"block").unwrap();

            // Background auto-flush activates at `active_len() >= 1_024`; ingest `K2 v1`
            // alongside 1,023 distinct filler spans so the off-lock background flusher runs
            // instead of the synchronous auto-flush path.
            let mut bg_batch = Vec::with_capacity(1_024);
            bg_batch.push(mk_span(
                tid2,
                sid2,
                "u2",
                "k2_v1",
                Some(vec![0.0, 1.0, 0.0, 0.0]),
                2_500,
                Some(1),
                None,
            ));
            for i in 0..1_023u64 {
                bg_batch.push(mk_span(
                    TraceId::new_random(),
                    SpanId::new_random(),
                    "u_bg",
                    "bg_filler",
                    None,
                    2_501 + i,
                    Some(1),
                    None,
                ));
            }
            db.ingest_spans_lww(bg_batch).unwrap();
            wait_for_auto_flush(&db);
            let stats_after_k2 = db.stats().unwrap();
            assert_eq!(
                stats_after_k2.memtable_spans, 0,
                "background auto-flush must drain memtable"
            );
            assert!(
                stats_after_k2.columnar_segments > segs_after_v2_del,
                "background auto-flush must commit K2 segment past v2_del LSN (before={segs_after_v2_del}, after={})",
                stats_after_k2.columnar_segments
            );
            assert!(
                stats_after_k2.flushed_lsn > lsn_after_v2_del,
                "background auto-flush must advance flushed_lsn past v2_del LSN (v2_del={lsn_after_v2_del}, flushed={})",
                stats_after_k2.flushed_lsn
            );
            assert!(
                tomb_path.is_file(),
                "tombstone checkpoint blocker file must remain intact"
            );
            copy_dir_recursive(live_tmp.path(), copy_tmp.path());
        }

        let _ = fs::remove_file(copy_tmp.path().join("lww_tombstones"));
        let db2 = open_at(copy_tmp.path(), 10_000);
        let sql_k2 = db2
            .query(&format!("SELECT span_id FROM spans WHERE span_id = '{sid2_hex}'"))
            .unwrap();
        assert_eq!(sql_k2.rows.len(), 1, "flushed K2 v1 must be readable after reopen");
        let applied = db2
            .ingest_spans_lww(vec![mk_span(
                tid,
                sid,
                "u1",
                "v1_stale",
                Some(vec![1.0, 0.0, 0.0, 0.0]),
                3_000,
                Some(1),
                None,
            )])
            .unwrap();
        assert_eq!(
            applied, 0,
            "stale LWW v1 must be rejected after bg flush past v2_del LSN with failed checkpoint + reopen"
        );
        let sql = db2
            .query(&format!("SELECT span_id FROM spans WHERE span_id = '{sid_hex}'"))
            .unwrap();
        assert!(sql.rows.is_empty(), "SQL must return 0 rows for tombstoned span");
        let (st, txt, j) = post_json(
            &db2,
            "/api/v1/vectors/search",
            r#"{"vector":[1.0,0.0,0.0,0.0],"k":5}"#,
        );
        assert_eq!(st, 200, "{txt}");
        assert!(!hit_span_ids(&j).contains(&sid_hex), "REST search must hide K: {txt}");
    }
}

#[test]
fn plain_higher_version_ingest_after_lww_delete_survives_flush_restart_and_ivf_vacuum() {
    let tmp = TempDirGuard::new("lww_plain_v3");
    let open_at = |p: &Path, flush_rows: usize| {
        let mut cfg = DbConfig::new(p);
        cfg.vector_dim = 4;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        cfg.span_memtable_flush_rows = flush_rows;
        TrajectDb::open(cfg).unwrap()
    };

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let sid_hex = sid.to_hex();
    let e1 = vec![1.0, 0.0, 0.0, 0.0];
    let e3 = vec![0.0, 0.0, 1.0, 0.0];

    {
        let db = open_at(tmp.path(), 10_000);
        db.ingest_spans_lww(vec![mk_span(
            tid,
            sid,
            "u1",
            "v1",
            Some(e1),
            1_000,
            Some(1),
            None,
        )])
        .unwrap();
        db.ingest_spans_lww(vec![mk_span(
            tid,
            sid,
            "u1",
            "v2_del",
            None,
            2_000,
            Some(2),
            Some(1),
        )])
        .unwrap();
        db.flush().unwrap();
    }

    // Reopen with inline auto-flush threshold=1 so plain v3 lands in a segment without saving indexes.
    {
        let db = open_at(tmp.path(), 1);
        db.ingest_spans(vec![mk_span(
            tid,
            sid,
            "u1",
            "v3_live",
            Some(e3.clone()),
            3_000,
            Some(3),
            None,
        )])
        .unwrap();
        wait_for_auto_flush(&db);
    }

    let db = open_at(tmp.path(), 10_000);
    let sql = db
        .query(&format!("SELECT span_id FROM spans WHERE span_id = '{sid_hex}'"))
        .unwrap();
    assert_eq!(sql.rows.len(), 1, "SQL must return live plain v3");
    let q_e3 = r#"{"vector":[0.0,0.0,1.0,0.0],"k":5}"#;
    let (st, txt, j) = post_json(&db, "/api/v1/vectors/search", q_e3);
    assert_eq!(st, 200, "{txt}");
    assert!(
        hit_span_ids(&j).contains(&sid_hex),
        "REST HNSW search must return live plain v3 after non-index flush + restart: {txt}"
    );

    // Build local IVF over v3 and run VACUUM; v3 must remain present and searchable.
    db.build_ivf_vector_index(
        &[IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            tenant_id: String::new(),
            vector: e3,
        }],
        &IvfBuildConfig {
            dim: 4,
            metric: DistanceMetric::Cosine,
            nlist: 1,
            store_exact_f32: true,
            ..IvfBuildConfig::default()
        },
    )
    .unwrap();
    db.vacuum().unwrap();
    let (st2, txt2, j2) = post_json(
        &db,
        "/api/v1/vectors/search",
        r#"{"vector":[0.0,0.0,1.0,0.0],"k":5,"require_index":"ivf"}"#,
    );
    assert_eq!(st2, 200, "{txt2}");
    assert!(
        hit_span_ids(&j2).contains(&sid_hex),
        "REST IVF search must retain live plain v3 after VACUUM: {txt2}"
    );
}

#[test]
fn object_store_primary_replays_unflushed_span_into_hnsw_and_bm25_and_keeps_lww_tombstone() {
    let live_tmp = TempDirGuard::new("osp_replay_live");
    let crash_tmp = TempDirGuard::new("osp_replay_crash");
    let store = Arc::new(InMemoryObjectStore::new());

    let open_at = |p: &Path| {
        let mut cfg = DbConfig::new(p);
        cfg.vector_dim = 4;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        cfg.object_store_primary = true;
        cfg.cold_store = Some(store.clone());
        TrajectDb::open(cfg).unwrap()
    };

    let tid_live = TraceId::new_random();
    let sid_live = SpanId::new_random();
    let live_hex = sid_live.to_hex();
    let tid_del = TraceId::new_random();
    let sid_del = SpanId::new_random();

    {
        let db = open_at(live_tmp.path());
        db.ingest_spans_lww(vec![mk_span(
            tid_del,
            sid_del,
            "u1",
            "to_delete",
            Some(vec![0.0, 1.0, 0.0, 0.0]),
            1_000,
            Some(1),
            None,
        )])
        .unwrap();
        db.ingest_spans_lww(vec![mk_span(
            tid_del,
            sid_del,
            "u1",
            "deleted_v2",
            None,
            2_000,
            Some(2),
            Some(1),
        )])
        .unwrap();
        db.flush().unwrap();

        // Leave this span unflushed (WAL only).
        let mut sp = mk_span(
            tid_live,
            sid_live,
            "u1",
            "ospuniquemarker",
            Some(vec![1.0, 0.0, 0.0, 0.0]),
            3_000,
            None,
            None,
        );
        sp.output_text = "ospuniquemarker".into();
        db.ingest_spans(vec![sp]).unwrap();
        copy_dir_recursive(live_tmp.path(), crash_tmp.path());
    }

    let db2 = open_at(crash_tmp.path());
    let (st, txt, j) = post_json(
        &db2,
        "/api/v1/vectors/search",
        r#"{"vector":[1.0,0.0,0.0,0.0],"k":5}"#,
    );
    assert_eq!(st, 200, "{txt}");
    assert_eq!(
        hit_span_ids(&j).first().map(String::as_str),
        Some(live_hex.as_str()),
        "object_store_primary WAL replay must populate HNSW: {txt}"
    );
    let ft_hits = db2.search_fulltext("ospuniquemarker", 5).unwrap();
    assert!(
        ft_hits.iter().any(|h| h.doc_ref.span_id == sid_live),
        "object_store_primary WAL replay must populate BM25"
    );
    let applied = db2
        .ingest_spans_lww(vec![mk_span(
            tid_del,
            sid_del,
            "u1",
            "stale_v1",
            Some(vec![0.0, 1.0, 0.0, 0.0]),
            4_000,
            Some(1),
            None,
        )])
        .unwrap();
    assert_eq!(
        applied, 0,
        "object_store_primary must reject stale LWW v1 across restart"
    );
}

#[test]
fn tiv2_without_tv01_compaction_reports_needs_rebuild_after_restart_cosine_and_l2() {
    for (label, metric) in [("cosine", DistanceMetric::Cosine), ("l2", DistanceMetric::L2)] {
        let tmp = TempDirGuard::new(&format!("tiv2_no_tv01_{label}"));
        let open_at = |p: &Path| {
            let mut cfg = DbConfig::new(p);
            cfg.vector_dim = 16;
            cfg.auto_sketch_embeddings = false;
            cfg.async_secondary_indexing = false;
            TrajectDb::open(cfg).unwrap()
        };

        let alice_vec: Vec<f32> = (0..16)
            .map(|i| if i == 0 { 0.8 } else { 0.05 })
            .collect();
        let bob_vec: Vec<f32> = (0..16)
            .map(|i| if i == 1 { 0.8 } else { 0.05 })
            .collect();

        {
            let db = open_at(tmp.path());
            let mut spans = Vec::new();
            let mut items = Vec::new();
            for i in 0..8usize {
                let tid_a = TraceId::new_random();
                let sid_a = SpanId::new_random();
                spans.push(mk_span(
                    tid_a,
                    sid_a,
                    "alice",
                    "a",
                    Some(alice_vec.clone()),
                    1_000 + i as u64,
                    None,
                    None,
                ));
                items.push(IvfVectorItem {
                    trace_id: tid_a,
                    span_id: sid_a,
                    tenant_id: String::new(),
                    vector: alice_vec.clone(),
                });
                let tid_b = TraceId::new_random();
                let sid_b = SpanId::new_random();
                spans.push(mk_span(
                    tid_b,
                    sid_b,
                    "bob",
                    "b",
                    Some(bob_vec.clone()),
                    2_000 + i as u64,
                    None,
                    None,
                ));
                items.push(IvfVectorItem {
                    trace_id: tid_b,
                    span_id: sid_b,
                    tenant_id: String::new(),
                    vector: bob_vec.clone(),
                });
            }
            db.ingest_spans(spans).unwrap();
            db.flush().unwrap();

            db.build_ivf_vector_index(
                &items,
                &IvfBuildConfig {
                    dim: 16,
                    metric,
                    nlist: 1,
                    store_exact_f32: false,
                    rabitq_bits: IvfQuantBits::Bits4,
                    ..IvfBuildConfig::default()
                },
            )
            .unwrap();

            db.delete_user_data("alice").unwrap();
            db.vacuum().unwrap();

            let (st, txt, j) = get_json(&db, "/api/v1/vectors/summary");
            assert_eq!(st, 200, "{label}: {txt}");
            assert_eq!(
                j.get("needs_rebuild").and_then(|v| v.as_bool()),
                Some(true),
                "{label}: TIV2 compaction without TV01 must report needs_rebuild=true: {txt}"
            );
        }

        let db2 = open_at(tmp.path());
        let (st2, txt2, j2) = get_json(&db2, "/api/v1/vectors/summary");
        assert_eq!(st2, 200, "{label} reopen: {txt2}");
        assert_eq!(
            j2.get("needs_rebuild").and_then(|v| v.as_bool()),
            Some(true),
            "{label} reopen: needs_rebuild=true must persist across restart: {txt2}"
        );
    }
}

#[test]
fn purge_trace_and_delete_user_with_ivf_attached_mask_without_sync_rebuild() {
    const TOTAL_VECS: usize = 8_000;
    const DIM: usize = 128;
    const NLIST: usize = 64;

    let tmp = TempDirGuard::new("ivf_erasure_lock");
    let mut cfg = DbConfig::new(tmp.path());
    cfg.vector_dim = DIM;
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    cfg.span_memtable_flush_rows = 1_000_000;
    let db = Arc::new(TrajectDb::open(cfg).unwrap());

    let victim_trace = TraceId::new_random();
    let mut spans = Vec::with_capacity(TOTAL_VECS);
    let mut items = Vec::with_capacity(TOTAL_VECS);
    let mut victim_sids = Vec::new();
    for i in 0..TOTAL_VECS {
        let mut v = vec![0.0f32; DIM];
        v[i % DIM] = 1.0;
        v[(i * 7 + 3) % DIM] += 0.3;
        v[(i * 13 + 11) % DIM] += 0.15;
        let (tid, uid) = if i < 100 {
            (victim_trace, "other")
        } else if i < 200 {
            (TraceId::new_random(), "victim_user")
        } else if i < 300 {
            (TraceId::new_random(), "sql_victim_user")
        } else {
            (TraceId::new_random(), "live_user")
        };
        let sid = SpanId::new_random();
        if i < 300 {
            victim_sids.push(sid.to_hex());
        }
        spans.push(mk_span(
            tid,
            sid,
            uid,
            "s",
            Some(v.clone()),
            1_000 + i as u64,
            None,
            None,
        ));
        items.push(IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            tenant_id: String::new(),
            vector: v,
        });
    }
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();
    db.build_ivf_vector_index(
        &items,
        &IvfBuildConfig {
            dim: DIM,
            metric: DistanceMetric::Cosine,
            nlist: NLIST,
            store_exact_f32: true,
            ..IvfBuildConfig::default()
        },
    )
    .unwrap();

    let t_base = Instant::now();
    let writer_ready = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let samples: Arc<std::sync::Mutex<Vec<(Duration, Duration)>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));

    let ready_w = writer_ready.clone();
    let stop_w = stop.clone();
    let samples_w = samples.clone();
    let db_w = db.clone();
    let writer = std::thread::spawn(move || {
        let mut n = 0u64;
        while !stop_w.load(Ordering::Acquire) {
            let s_start = t_base.elapsed();
            db_w.ingest_spans(vec![mk_span(
                TraceId::new_random(),
                SpanId::new_random(),
                "concurrent",
                "c",
                None,
                50_000 + n,
                None,
                None,
            )])
            .unwrap();
            let s_end = t_base.elapsed();
            samples_w.lock().unwrap().push((s_start, s_end));
            if n == 0 {
                ready_w.store(true, Ordering::Release);
            }
            n += 1;
            std::thread::sleep(Duration::from_millis(2));
        }
    });

    while !writer_ready.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(1));
    }

    let op1_start = t_base.elapsed();
    db.purge_trace(&victim_trace).unwrap();
    let op1_end = t_base.elapsed();

    let op2_start = t_base.elapsed();
    db.delete_user_data("victim_user").unwrap();
    let op2_end = t_base.elapsed();

    let op3_start = t_base.elapsed();
    db.query("DELETE FROM spans WHERE user_id = 'sql_victim_user'")
        .unwrap();
    let op3_end = t_base.elapsed();

    stop.store(true, Ordering::Release);
    writer.join().unwrap();

    let recorded = samples.lock().unwrap();
    for (label, op_start, op_end) in [
        ("PURGE TRACE", op1_start, op1_end),
        ("DELETE USER", op2_start, op2_end),
        ("SQL DELETE FROM spans", op3_start, op3_end),
    ] {
        let op_dur = op_end.saturating_sub(op_start);
        let mut op_max_wait = Duration::ZERO;
        let mut strictly_inside = 0usize;
        for &(s_start, s_end) in recorded.iter() {
            if s_end > op_start && s_start < op_end {
                let d = s_end.saturating_sub(s_start);
                if d > op_max_wait {
                    op_max_wait = d;
                }
            }
            if s_start >= op_start && s_end <= op_end {
                strictly_inside += 1;
            }
        }
        assert!(
            op_dur >= Duration::from_millis(15),
            "{label}: expected measurable IVF compaction duration (>= 15ms), got {op_dur:?}"
        );
        assert!(
            op_max_wait < Duration::from_secs(1),
            "{label}: concurrent 1-span ingest waited {op_max_wait:?} during IVF erasure (op_dur={op_dur:?})"
        );
        // Machine-speed-independent lock-freedom check: if IVF compaction ran under
        // `inner.write()`, a concurrent writer would stall for ~100% of `op_dur` and complete
        // zero ingests while the erasure was in flight.
        assert!(
            op_max_wait.saturating_mul(3) < op_dur,
            "{label}: concurrent ingest max wait {op_max_wait:?} must be < 1/3 of erasure duration {op_dur:?} (IVF compaction must run off inner.write())"
        );
        assert!(
            strictly_inside >= 3,
            "{label}: expected >= 3 concurrent 1-span ingests to complete strictly during IVF erasure ({op_dur:?}), got {strictly_inside}"
        );
    }
    drop(recorded);

    let (st_sum, txt_sum, sum_j) = get_json(&db, "/api/v1/vectors/summary");
    assert_eq!(st_sum, 200, "{txt_sum}");
    // Off-lock local IVF compaction physically removes all 300 erased vectors across PURGE TRACE,
    // DELETE USER, and SQL DELETE FROM spans without blocking concurrent ingest on the engine
    // write lock, leaving TOTAL_VECS - 300 live vectors and 0 masked immediately (before VACUUM).
    let expected_surviving = (TOTAL_VECS - 300) as i64;
    assert_eq!(
        sum_j.get("total_vectors").and_then(|v| v.as_i64()),
        Some(expected_surviving),
        "local IVF must be compacted off-lock to {expected_surviving} surviving vectors: {txt_sum}"
    );
    assert_eq!(
        sum_j.get("masked_vectors").and_then(|v| v.as_i64()),
        Some(0),
        "local IVF must have 0 masked vectors after off-lock compaction: {txt_sum}"
    );
    let mut q = [0.0f32; DIM];
    q[0] = 1.0;
    let q_body = format!(
        r#"{{"vector":{},"k":100,"require_index":"ivf"}}"#,
        JsonValue::Array(q.iter().map(|&x| JsonValue::Float(x as f64)).collect())
            .to_canonical_string()
    );
    let (st_q, txt_q, j_q) = post_json(&db, "/api/v1/vectors/search", &q_body);
    assert_eq!(st_q, 200, "{txt_q}");
    let hits = hit_span_ids(&j_q);
    for gone in &victim_sids {
        assert!(!hits.contains(gone), "erased span {gone} leaked before VACUUM");
    }
    db.vacuum().unwrap();
    let (st_sum2, txt_sum2, sum_j2) = get_json(&db, "/api/v1/vectors/summary");
    assert_eq!(st_sum2, 200, "{txt_sum2}");
    assert_eq!(sum_j2.get("masked_vectors").and_then(|v| v.as_i64()), Some(0), "{txt_sum2}");
    drop(db);
}

#[test]
fn erasure_non_index_flush_preserves_media_asset_in_bm25_and_hnsw_on_reopen() {
    let live_tmp = TempDirGuard::new("erasure_media_live");
    let copy_tmp = TempDirGuard::new("erasure_media_copy");
    let open_at = |p: &Path, flush_rows: usize| {
        let mut cfg = DbConfig::new(p);
        cfg.vector_dim = 16;
        cfg.auto_sketch_embeddings = true;
        cfg.async_secondary_indexing = false;
        cfg.span_memtable_flush_rows = flush_rows;
        TrajectDb::open(cfg).unwrap()
    };

    let t1 = TraceId::new_random();
    let s1 = SpanId::new_random();
    let t2 = TraceId::new_random();
    let token = "mediakeepuniquexyz99";

    {
        let db = open_at(live_tmp.path(), 10_000);
        db.ingest_spans(vec![
            mk_span(t1, s1, "u1", "media_owner", None, 1_000, None, None),
            mk_span(t2, SpanId::new_random(), "u2", "unrelated", None, 2_000, None, None),
        ])
        .unwrap();
        let asset = MediaAsset {
            asset_id: "asset_keep".into(),
            trace_id: t1,
            span_id: Some(s1),
            user_id: "u1".into(),
            step_index: 0,
            timestamp_ns: 1_500,
            modality: MediaModality::Screenshot,
            mime_type: "image/png".into(),
            blob_hash: Hash256::ZERO,
            byte_len: 0,
            width: Some(16),
            height: Some(16),
            duration_ms: None,
            sample_rate_hz: None,
            fps: None,
            codec: "png".into(),
            transcript: token.into(),
            caption: String::new(),
            storage_tier: "HOT".into(),
            attributes: BTreeMap::new(),
        };
        db.put_media_blob(b"bytes", asset).unwrap();
        db.flush().unwrap();
    }

    {
        let db = open_at(live_tmp.path(), 1);
        db.purge_trace(&t2).unwrap();
        // Trigger non-index inline auto-flush so stale on-disk index files are deleted.
        db.ingest_spans(vec![mk_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "u3",
            "trigger",
            None,
            3_000,
            None,
            None,
        )])
        .unwrap();
        wait_for_auto_flush(&db);
        copy_dir_recursive(live_tmp.path(), copy_tmp.path());
    }

    let db2 = open_at(copy_tmp.path(), 10_000);
    let ft_hits = db2.search_fulltext(token, 10).unwrap();
    assert!(
        ft_hits.iter().any(|h| h.doc_ref.trace_id == t1),
        "media asset on unrelated trace T1 must stay searchable in BM25 after restart"
    );
    let sketch = embed_text_sketch(&format!("screenshot image/png png {token}"), 16);
    let q_body = format!(
        r#"{{"vector":{},"k":10}}"#,
        JsonValue::Array(sketch.iter().map(|&x| JsonValue::Float(x as f64)).collect())
            .to_canonical_string()
    );
    let (st, txt, j) = post_json(&db2, "/api/v1/vectors/search", &q_body);
    assert_eq!(st, 200, "{txt}");
    assert!(
        hit_span_ids(&j).contains(&s1.to_hex()),
        "media asset sketch on unrelated trace T1 must stay searchable in HNSW after restart: {txt}"
    );
}

#[test]
fn open_catchup_and_replicated_apply_skip_rows_shadowed_by_durable_tombstone() {
    let tmp = TempDirGuard::new("catchup_tomb_shadow");
    let open_at = |p: &Path, flush_rows: usize| {
        let mut cfg = DbConfig::new(p);
        cfg.vector_dim = 4;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        cfg.span_memtable_flush_rows = flush_rows;
        TrajectDb::open(cfg).unwrap()
    };

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let sid_hex = sid.to_hex();

    {
        let db = open_at(tmp.path(), 10_000);
        db.ingest_spans_lww(vec![mk_span(
            tid,
            sid,
            "u1",
            "v1",
            Some(vec![1.0, 0.0, 0.0, 0.0]),
            1_000,
            Some(1),
            None,
        )])
        .unwrap();
        db.ingest_spans_lww(vec![mk_span(
            tid,
            sid,
            "u1",
            "v2_del",
            None,
            2_000,
            Some(2),
            Some(1),
        )])
        .unwrap();
        db.flush().unwrap();
    }

    // Stale plain ingest v1 followed by non-index inline auto-flush (`max_lsn > watermark.lsn`).
    {
        let db = open_at(tmp.path(), 1);
        db.ingest_spans(vec![mk_span(
            tid,
            sid,
            "u1",
            "v1_stale_plain",
            Some(vec![1.0, 0.0, 0.0, 0.0]),
            3_000,
            Some(1),
            None,
        )])
        .unwrap();
        wait_for_auto_flush(&db);
    }

    let db = open_at(tmp.path(), 10_000);
    let sql = db
        .query(&format!("SELECT span_id FROM spans WHERE span_id = '{sid_hex}'"))
        .unwrap();
    assert!(sql.rows.is_empty(), "SQL must hide stale v1 shadowed by v2 tombstone");
    let (st, txt, j) = post_json(
        &db,
        "/api/v1/vectors/search",
        r#"{"vector":[1.0,0.0,0.0,0.0],"k":5}"#,
    );
    assert_eq!(st, 200, "{txt}");
    assert!(
        !hit_span_ids(&j).contains(&sid_hex),
        "open catch-up must not re-index stale v1 shadowed by durable tombstone: {txt}"
    );

    // Replicated WAL apply of stale v1 must also not index it into HNSW.
    let stale_sp = mk_span(
        tid,
        sid,
        "u1",
        "v1_replicated_stale",
        Some(vec![1.0, 0.0, 0.0, 0.0]),
        4_000,
        Some(1),
        None,
    );
    let entry = WalEntry {
        lsn: 999_999,
        record_type: WalRecordType::Span,
        payload: stale_sp.encode_bin(),
    };
    db.apply_replicated_wal_entries(vec![entry]).unwrap();
    let (st2, txt2, j2) = post_json(
        &db,
        "/api/v1/vectors/search",
        r#"{"vector":[1.0,0.0,0.0,0.0],"k":5}"#,
    );
    assert_eq!(st2, 200, "{txt2}");
    assert!(
        !hit_span_ids(&j2).contains(&sid_hex),
        "replicated WAL apply must not index stale v1 shadowed by durable tombstone: {txt2}"
    );
}

#[test]
fn hnsw_rabitq_40k_dim128_recall_under_deletes_and_reembeds() {
    let tmp = TempDirGuard::new("hnsw_rabitq_40k_recall");
    let mut cfg = DbConfig::new(tmp.path());
    cfg.vector_dim = 128;
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).unwrap();

    let mut q = vec![0.0f32; 128];
    q[0] = 1.0;

    // 38,000 background vectors + 2,000 near-duplicates around q (total = 40,000 > 32,768).
    let mut bg = Vec::with_capacity(38_000);
    for i in 0..38_000usize {
        let mut v = vec![0.0f32; 128];
        v[1 + (i % 127)] = 1.0;
        v[1 + ((i * 31 + 17) % 127)] += 0.35;
        v[0] = ((i % 100) as f32) * 0.002;
        bg.push(mk_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "u_bg",
            "bg",
            Some(v),
            1_000 + i as u64,
            Some(1),
            None,
        ));
    }
    for chunk in bg.chunks(2_000) {
        db.ingest_spans_lww(chunk.to_vec()).unwrap();
    }

    let mut near_ids = Vec::with_capacity(2_000);
    let mut near_vecs = Vec::with_capacity(2_000);
    let mut near_batch = Vec::with_capacity(2_000);
    for i in 0..2_000usize {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let mut v = vec![0.0f32; 128];
        v[0] = 1.0;
        v[1 + (i % 127)] = 0.001 * (1 + (i / 127)) as f32;
        near_ids.push((tid, sid));
        near_vecs.push(v.clone());
        near_batch.push(mk_span(
            tid,
            sid,
            "u_near",
            "near",
            Some(v),
            100_000 + i as u64,
            Some(1),
            None,
        ));
    }
    db.ingest_spans_lww(near_batch).unwrap();

    // Exact cosine distance helper for oracle comparison among surviving near-duplicates.
    let cos_dist = |a: &[f32], b: &[f32]| -> f32 {
        let mut dot = 0.0f32;
        let mut na = 0.0f32;
        let mut nb = 0.0f32;
        for (&x, &y) in a.iter().zip(b.iter()) {
            dot += x * y;
            na += x * x;
            nb += y * y;
        }
        1.0 - dot / (na.sqrt() * nb.sqrt())
    };

    let q_json = JsonValue::Array(q.iter().map(|&x| JsonValue::Float(x as f64)).collect())
        .to_canonical_string();
    let mut live_flags = vec![true; 2_000];
    let mut cursor = 0usize;
    for stage in [64usize, 256usize, 1_500usize] {
        let mut muts = Vec::new();
        while cursor < stage {
            let (tid, sid) = near_ids[cursor];
            live_flags[cursor] = false;
            if cursor.is_multiple_of(2) {
                muts.push(mk_span(
                    tid,
                    sid,
                    "u_near",
                    "del",
                    None,
                    200_000 + cursor as u64,
                    Some(2),
                    Some(1),
                ));
            } else {
                let mut v = vec![0.0f32; 128];
                v[127] = 1.0;
                muts.push(mk_span(
                    tid,
                    sid,
                    "u_near",
                    "reembed",
                    Some(v),
                    200_000 + cursor as u64,
                    Some(2),
                    None,
                ));
            }
            cursor += 1;
        }
        db.ingest_spans_lww(muts).unwrap();

        let mut oracle: Vec<(f32, String)> = near_ids
            .iter()
            .zip(near_vecs.iter())
            .enumerate()
            .filter(|(i, _)| live_flags[*i])
            .map(|(_, ((_, sid), v))| (cos_dist(&q, v), sid.to_hex()))
            .collect();
        oracle.sort_by(|a, b| a.0.total_cmp(&b.0));

        let oracle_dist: std::collections::HashMap<String, f32> =
            oracle.iter().map(|(d, s)| (s.clone(), *d)).collect();
        for k in [10usize, 100usize] {
            let body = format!(r#"{{"vector":{q_json},"k":{k}}}"#);
            let (st, txt, j) = post_json(&db, "/api/v1/vectors/search", &body);
            assert_eq!(st, 200, "stage={stage} k={k}: {txt}");
            let hits = hit_span_ids(&j);
            assert_eq!(hits.len(), k, "stage={stage} k={k}: expected {k} hits: {txt}");
            let cutoff = oracle[k - 1].0 + 5e-5;
            let good = hits
                .iter()
                .filter(|sid| {
                    oracle_dist
                        .get(*sid)
                        .is_some_and(|&d| d <= cutoff)
                })
                .count();
            let recall = good as f64 / k as f64;
            assert!(
                recall >= 0.9,
                "stage={stage} k={k}: recall={recall:.3} (< 0.90), good={good}/{k}, cutoff={cutoff:.2e}"
            );
        }
    }
}

#[test]
fn tiv2_without_tv01_stale_centroids_marker_error_is_surfaced() {
    let tmp = TempDirGuard::new("tiv2_stale_marker_err");
    let open_at = |p: &Path| {
        let mut cfg = DbConfig::new(p);
        cfg.vector_dim = 16;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        TrajectDb::open(cfg).unwrap()
    };

    let alice_vec: Vec<f32> = (0..16).map(|i| if i == 0 { 0.8 } else { 0.05 }).collect();
    let bob_vec: Vec<f32> = (0..16).map(|i| if i == 1 { 0.8 } else { 0.05 }).collect();

    {
        let db = open_at(tmp.path());
        let mut spans = Vec::new();
        let mut items = Vec::new();
        for i in 0..8usize {
            let tid_a = TraceId::new_random();
            let sid_a = SpanId::new_random();
            spans.push(mk_span(
                tid_a,
                sid_a,
                "alice",
                "a",
                Some(alice_vec.clone()),
                1_000 + i as u64,
                None,
                None,
            ));
            items.push(IvfVectorItem {
                trace_id: tid_a,
                span_id: sid_a,
                tenant_id: String::new(),
                vector: alice_vec.clone(),
            });
            let tid_b = TraceId::new_random();
            let sid_b = SpanId::new_random();
            spans.push(mk_span(
                tid_b,
                sid_b,
                "bob",
                "b",
                Some(bob_vec.clone()),
                2_000 + i as u64,
                None,
                None,
            ));
            items.push(IvfVectorItem {
                trace_id: tid_b,
                span_id: sid_b,
                tenant_id: String::new(),
                vector: bob_vec.clone(),
            });
        }
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
        db.build_ivf_vector_index(
            &items,
            &IvfBuildConfig {
                dim: 16,
                metric: DistanceMetric::Cosine,
                nlist: 1,
                store_exact_f32: false,
                rabitq_bits: IvfQuantBits::Bits4,
                ..IvfBuildConfig::default()
            },
        )
        .unwrap();

        // Occupy `ivf_centroids_stale.fp` with a directory so persisting the marker fails.
        let marker_path = tmp.path().join("indexes").join("ivf_centroids_stale.fp");
        fs::create_dir_all(&marker_path).unwrap();

        let err = db.delete_user_data("alice");
        assert!(
            err.is_err(),
            "compaction must surface an error when ivf_centroids_stale.fp cannot be written"
        );

        // Remove the blocker directory and run VACUUM: marker must persist cleanly.
        fs::remove_dir_all(&marker_path).unwrap();
        db.vacuum().unwrap();
        assert_eq!(
            fs::read(&marker_path).unwrap().len(),
            32,
            "ivf_centroids_stale.fp must contain the 32-byte .tivf fingerprint"
        );
    }

    let db2 = open_at(tmp.path());
    let (st, txt, j) = get_json(&db2, "/api/v1/vectors/summary");
    assert_eq!(st, 200, "{txt}");
    assert_eq!(
        j.get("needs_rebuild").and_then(|v| v.as_bool()),
        Some(true),
        "needs_rebuild must remain true after reopening with persisted marker: {txt}"
    );
}

#[test]
fn multi_raft_level1_preserves_in_memory_lww_tombstone_fence_without_persisting() {
    use trajectdb::cluster::multi_raft::{MultiRaftCmd, ShardRaftConfig, ShardRaftGroup};
    use trajectdb::cluster::raft::{AppendEntriesReq, RaftLogEntry};

    let tmp = TempDirGuard::new("mr_lvl1_lww_fence");
    let db_dir = tmp.path().join("db");
    let raft_dir = tmp.path().join("raft");
    let mut cfg = DbConfig::new(&db_dir);
    cfg.vector_dim = 4;
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    let db = Arc::new(TrajectDb::open(cfg).unwrap());

    let group = ShardRaftGroup::open(ShardRaftConfig::new(
        0,
        1,
        "127.0.0.1:0",
        HashMap::from([(2, "127.0.0.1:1".into())]),
        raft_dir,
        Arc::clone(&db),
    ))
    .unwrap();
    assert_eq!(group.apply_level(), 1);

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let sid_hex = sid.to_hex();

    let v1 = mk_span(
        tid,
        sid,
        "u1",
        "v1",
        Some(vec![1.0, 0.0, 0.0, 0.0]),
        1_000,
        Some(1),
        None,
    );
    let v2_del = mk_span(tid, sid, "u1", "v2_del", None, 2_000, Some(2), Some(1));
    let v1_stale = mk_span(
        tid,
        sid,
        "u1",
        "v1_stale",
        Some(vec![1.0, 0.0, 0.0, 0.0]),
        3_000,
        Some(1),
        None,
    );

    // Entry 1: LWW K v1, followed by flush so the memtable is empty.
    let ae1 = AppendEntriesReq {
        term: 1,
        leader_id: 2,
        prev_log_index: 0,
        prev_log_term: 0,
        leader_commit: 1,
        entries: vec![RaftLogEntry {
            index: 1,
            term: 1,
            command: MultiRaftCmd::from_spans(1, &[v1]).to_bytes(),
        }],
    };
    assert!(group.handle_append_entries(&ae1).unwrap().success);
    assert_eq!(group.last_applied_index(), 1);
    db.flush().unwrap();

    // Entry 2: LWW delete K v2 (masks v1 via .tdv; no memtable copy with no pending cold).
    let ae2 = AppendEntriesReq {
        term: 1,
        leader_id: 2,
        prev_log_index: 1,
        prev_log_term: 1,
        leader_commit: 2,
        entries: vec![RaftLogEntry {
            index: 2,
            term: 1,
            command: MultiRaftCmd::from_spans(1, &[v2_del]).to_bytes(),
        }],
    };
    assert!(group.handle_append_entries(&ae2).unwrap().success);
    assert_eq!(group.last_applied_index(), 2);

    // Entry 3: stale LWW K v1 must be rejected by the level-1 in-memory tombstone map.
    let ae3 = AppendEntriesReq {
        term: 1,
        leader_id: 2,
        prev_log_index: 2,
        prev_log_term: 1,
        leader_commit: 3,
        entries: vec![RaftLogEntry {
            index: 3,
            term: 1,
            command: MultiRaftCmd::from_spans(1, &[v1_stale]).to_bytes(),
        }],
    };
    assert!(group.handle_append_entries(&ae3).unwrap().success);
    assert_eq!(group.last_applied_index(), 3);

    let sql = db
        .query(&format!("SELECT span_id FROM spans WHERE span_id = '{sid_hex}'"))
        .unwrap();
    assert!(
        sql.rows.is_empty(),
        "level-1 in-memory LWW fence must reject stale v1 after flush + delete"
    );
    assert!(
        db.get_trace_spans(&tid).unwrap().is_empty(),
        "get_trace_spans must not return tombstoned K at level 1"
    );
    let (st, txt, j) = post_json(
        &db,
        "/api/v1/vectors/search",
        r#"{"vector":[1.0,0.0,0.0,0.0],"k":5}"#,
    );
    assert_eq!(st, 200, "{txt}");
    assert!(!hit_span_ids(&j).contains(&sid_hex), "REST search must hide K: {txt}");

    // Rollup creation at level 1 must still honor the in-memory tombstone map.
    db.query("CREATE ROLLUP VIEW lvl1_per_min BUCKET 60s GROUP BY model METRICS COUNT")
        .unwrap();
    let r = db.query("SELECT * FROM rollup('lvl1_per_min')").unwrap();
    assert!(r.rows.is_empty(), "rollup fill must exclude tombstoned K at level 1");

    // Flushing at level 1 must never create the durable `lww_tombstones` directory.
    db.flush().unwrap();
    assert!(
        !db_dir.join("lww_tombstones").exists(),
        "level-1 replica must not persist durable lww_tombstones on disk"
    );
}

#[test]
fn multi_raft_level1_restart_does_not_diverge_from_running_replica() {
    use trajectdb::cluster::multi_raft::{MultiRaftCmd, ShardRaftConfig, ShardRaftGroup};
    use trajectdb::cluster::raft::{AppendEntriesReq, RaftLogEntry};

    let tmp = TempDirGuard::new("mr_lvl1_restart_parity");
    let open_replica = |name: &str| {
        let base = tmp.path().join(name);
        let mut cfg = DbConfig::new(base.join("db"));
        cfg.vector_dim = 4;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        let db = Arc::new(TrajectDb::open(cfg).unwrap());
        let group = ShardRaftGroup::open(ShardRaftConfig::new(
            0,
            1,
            "127.0.0.1:0",
            HashMap::from([(2, "127.0.0.1:1".into())]),
            base.join("raft"),
            Arc::clone(&db),
        ))
        .unwrap();
        assert_eq!(group.apply_level(), 1);
        (db, group)
    };

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let sid_hex = sid.to_hex();
    let v2_del = mk_span(tid, sid, "u1", "v2_del", None, 2_000, Some(2), Some(1));
    let v1_live = mk_span(
        tid,
        sid,
        "u1",
        "v1_live",
        Some(vec![1.0, 0.0, 0.0, 0.0]),
        3_000,
        Some(1),
        None,
    );

    let ae1 = AppendEntriesReq {
        term: 1,
        leader_id: 2,
        prev_log_index: 0,
        prev_log_term: 0,
        leader_commit: 1,
        entries: vec![RaftLogEntry {
            index: 1,
            term: 1,
            command: MultiRaftCmd::from_spans(1, &[v2_del]).to_bytes(),
        }],
    };

    let (db_a, group_a) = open_replica("replica_a");
    let (db_b, group_b) = open_replica("replica_b");

    assert!(group_a.handle_append_entries(&ae1).unwrap().success);
    assert!(group_b.handle_append_entries(&ae1).unwrap().success);

    // Restart replica A BEFORE flush (while WAL still retains the level-1 tombstone frame),
    // then flush both replicas. A level-1 reopen must never populate or checkpoint durable
    // `lww_tombstones` that would cause client reads to diverge from replica B.
    drop(group_a);
    drop(db_a);
    let (db_a, group_a) = open_replica("replica_a");

    db_a.flush().unwrap();
    db_b.flush().unwrap();
    assert!(
        !tmp.path().join("replica_a/db/lww_tombstones").exists(),
        "restarted level-1 replica must not create durable lww_tombstones directory"
    );
    assert!(
        !tmp.path().join("replica_b/db/lww_tombstones").exists(),
        "running level-1 replica must not create durable lww_tombstones directory"
    );

    // Now apply a plain (non-LWW-reconciled) v1 span on both replicas; neither replica filters
    // SQL or HNSW by durable tombstones at level 1, so both must return identical results
    // regardless of replica A's earlier restart.
    db_a.ingest_spans(vec![v1_live.clone()]).unwrap();
    db_b.ingest_spans(vec![v1_live]).unwrap();

    let sql_a = db_a
        .query(&format!("SELECT span_id FROM spans WHERE span_id = '{sid_hex}'"))
        .unwrap();
    let sql_b = db_b
        .query(&format!("SELECT span_id FROM spans WHERE span_id = '{sid_hex}'"))
        .unwrap();
    assert_eq!(
        sql_a.rows.len(),
        sql_b.rows.len(),
        "restarted level-1 replica SQL must match running replica (a={}, b={})",
        sql_a.rows.len(),
        sql_b.rows.len()
    );
    assert_eq!(sql_a.rows.len(), 1);

    let (st_a, txt_a, j_a) = post_json(
        &db_a,
        "/api/v1/vectors/search",
        r#"{"vector":[1.0,0.0,0.0,0.0],"k":5}"#,
    );
    let (st_b, txt_b, j_b) = post_json(
        &db_b,
        "/api/v1/vectors/search",
        r#"{"vector":[1.0,0.0,0.0,0.0],"k":5}"#,
    );
    assert_eq!(st_a, 200, "{txt_a}");
    assert_eq!(st_b, 200, "{txt_b}");
    assert_eq!(
        hit_span_ids(&j_a).contains(&sid_hex),
        hit_span_ids(&j_b).contains(&sid_hex),
        "restarted level-1 replica HNSW must match running replica (a={txt_a}, b={txt_b})"
    );
    drop(group_a);
    drop(group_b);
}

fn stamp_cmd_apply_level(
    cmd: &trajectdb::cluster::multi_raft::MultiRaftCmd,
    level: u32,
) -> Vec<u8> {
    let mut v = cmd.to_json();
    if let JsonValue::Object(ref mut m) = v {
        m.insert(
            trajectdb::cluster::apply_level::APPLY_LEVEL_LOG_KEY.into(),
            JsonValue::Int(i64::from(level)),
        );
    }
    v.to_canonical_string().into_bytes()
}

#[test]
fn lww_durable_tombstone_excludes_deleted_rows_in_aggregates_after_compaction() {
    let tmp = TempDirGuard::new("lww_tombstone_agg_parity");
    let open_db = || {
        let mut cfg = DbConfig::new(tmp.path());
        cfg.vector_dim = 4;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        TrajectDb::open(cfg).unwrap()
    };

    let tid_del = TraceId::new_random();
    let sid_del = SpanId::new_random();
    let sid_del_hex = sid_del.to_hex();
    let tid_keep = TraceId::new_random();
    let sid_keep = SpanId::new_random();
    let sid_keep_hex = sid_keep.to_hex();

    let mut sp_del = mk_span(tid_del, sid_del, "u1", "del_v1", None, 1_000, Some(1), None);
    sp_del.model = "gpt-4".into();
    sp_del.input_tokens = 100;
    let mut sp_keep = mk_span(tid_keep, sid_keep, "u1", "keep_v1", None, 2_000, Some(1), None);
    sp_keep.model = "gpt-4".into();
    sp_keep.input_tokens = 25;

    {
        let db = open_db();
        db.ingest_spans_lww(vec![sp_del.clone(), sp_keep]).unwrap();
        db.flush().unwrap();

        let sp_tomb = mk_span(tid_del, sid_del, "u1", "del_v2", None, 3_000, Some(2), Some(1));
        db.ingest_spans_lww(vec![sp_tomb]).unwrap();
        db.flush().unwrap();
        // Compact away any delete marker row so only the durable tombstone remains.
        let _ = db.query("OPTIMIZE TABLE spans FINAL");
    }

    // Reopen and insert a stale v1 row via plain ingest + flush so a live segment row for
    // `sid_del` exists with no delete-marker row anywhere in memtable or segments — only the
    // durable LWW tombstone store holds the v2 watermark.
    {
        let db = open_db();
        db.ingest_spans(vec![sp_del]).unwrap();
        db.flush().unwrap();
    }

    // Clean reopen from disk: verify SELECT and aggregate queries agree and hide `sid_del`.
    {
        let db = open_db();
        let sel = db.query("SELECT span_id FROM spans").unwrap();
        assert_eq!(sel.rows.len(), 1, "SELECT must return only surviving span: {:?}", sel.rows);
        assert_eq!(sel.rows[0][0].as_str(), Some(sid_keep_hex.as_str()));
        assert_ne!(sel.rows[0][0].as_str(), Some(sid_del_hex.as_str()));

        let agg = db
            .query("SELECT count(*), sum(input_tokens), avg(input_tokens), min(input_tokens), max(input_tokens) FROM spans")
            .unwrap();
        assert_eq!(agg.rows.len(), 1, "aggregate must return 1 row: {:?}", agg.rows);
        assert_eq!(agg.rows[0][0].as_i64(), Some(1), "COUNT(*) must exclude tombstoned row: {:?}", agg.rows);
        assert_eq!(agg.rows[0][1].as_i64(), Some(25), "SUM(input_tokens) must exclude tombstoned row: {:?}", agg.rows);
        assert_eq!(agg.rows[0][2].as_f64(), Some(25.0), "AVG(input_tokens) must exclude tombstoned row: {:?}", agg.rows);
        assert_eq!(agg.rows[0][3].as_i64(), Some(25), "MIN(input_tokens) must exclude tombstoned row: {:?}", agg.rows);
        assert_eq!(agg.rows[0][4].as_i64(), Some(25), "MAX(input_tokens) must exclude tombstoned row: {:?}", agg.rows);

        let grouped = db
            .query("SELECT model, count(*), sum(input_tokens) FROM spans GROUP BY model")
            .unwrap();
        assert_eq!(grouped.rows.len(), 1, "GROUP BY must return 1 group: {:?}", grouped.rows);
        assert_eq!(grouped.rows[0][0].as_str(), Some("gpt-4"));
        assert_eq!(grouped.rows[0][1].as_i64(), Some(1));
        assert_eq!(grouped.rows[0][2].as_i64(), Some(25));
    }
}

#[test]
fn multi_raft_live_level2_adoption_enables_durable_tombstones_without_restart() {
    use trajectdb::cluster::apply_level::{
        ApplyLevelScope, APPLY_LEVEL_MIN, LEVEL_DURABLE_LWW_TOMBSTONES,
    };
    use trajectdb::cluster::multi_raft::{MultiRaftCmd, ShardRaftConfig, ShardRaftGroup};
    use trajectdb::cluster::raft::{AppendEntriesReq, RaftLogEntry};

    let tmp = TempDirGuard::new("mr_live_lvl2_adoption");
    let db_dir = tmp.path().join("db");
    let raft_dir = tmp.path().join("raft");

    let open_db = || {
        let mut cfg = DbConfig::new(&db_dir);
        cfg.vector_dim = 4;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        Arc::new(TrajectDb::open(cfg).unwrap())
    };

    let tid = TraceId::new_random();
    let sid_legacy = SpanId::new_random();
    let sid_legacy_hex = sid_legacy.to_hex();
    let sid_lvl2 = SpanId::new_random();
    let sid_lvl2_hex = sid_lvl2.to_hex();

    let v2_legacy_del = mk_span(tid, sid_legacy, "u1", "legacy_del", None, 1_000, Some(2), Some(1));
    let v2_lvl2_del = mk_span(tid, sid_lvl2, "u1", "lvl2_del", None, 2_000, Some(2), Some(1));

    {
        let db = open_db();
        let group = ShardRaftGroup::open(ShardRaftConfig::new(
            0,
            1,
            "127.0.0.1:0",
            HashMap::from([(2, "127.0.0.1:1".into())]),
            &raft_dir,
            Arc::clone(&db),
        ))
        .unwrap();
        assert_eq!(group.apply_level(), APPLY_LEVEL_MIN);
        {
            let _l2 = ApplyLevelScope::enter(LEVEL_DURABLE_LWW_TOMBSTONES);
            assert!(
                !db.use_durable_lww_tombstones_for_test(),
                "store must start in legacy tombstone mode before level-2 adoption"
            );
        }

        // Entry 1 (level 1): LWW tombstone recorded in legacy in-memory map.
        let ae1 = AppendEntriesReq {
            term: 1,
            leader_id: 2,
            prev_log_index: 0,
            prev_log_term: 0,
            leader_commit: 1,
            entries: vec![RaftLogEntry {
                index: 1,
                term: 1,
                command: stamp_cmd_apply_level(
                    &MultiRaftCmd::from_spans(1, &[v2_legacy_del]),
                    APPLY_LEVEL_MIN,
                ),
            }],
        };
        assert!(group.handle_append_entries(&ae1).unwrap().success);
        assert_eq!(group.last_applied_index(), 1);
        assert!(
            !db_dir.join("lww_tombstones").exists(),
            "level-1 entry must not create durable tombstone directory yet"
        );

        // Entry 2: live adoption of level 2 WITHOUT restarting the replica.
        let ae2 = AppendEntriesReq {
            term: 1,
            leader_id: 2,
            prev_log_index: 1,
            prev_log_term: 1,
            leader_commit: 2,
            entries: vec![RaftLogEntry {
                index: 2,
                term: 1,
                command: stamp_cmd_apply_level(
                    &MultiRaftCmd::AdoptApplyLevel {
                        level: LEVEL_DURABLE_LWW_TOMBSTONES,
                    },
                    LEVEL_DURABLE_LWW_TOMBSTONES,
                ),
            }],
        };
        assert!(group.handle_append_entries(&ae2).unwrap().success);
        assert_eq!(group.apply_level(), LEVEL_DURABLE_LWW_TOMBSTONES);

        // Immediately without restart, durable tombstones must be active for level-2 entries.
        {
            let _l2 = ApplyLevelScope::enter(LEVEL_DURABLE_LWW_TOMBSTONES);
            assert!(
                db.use_durable_lww_tombstones_for_test(),
                "durable LWW tombstones must activate immediately on live level-2 adoption"
            );
        }

        // Entry 3 (level 2): another LWW tombstone applied directly in durable mode.
        let ae3 = AppendEntriesReq {
            term: 1,
            leader_id: 2,
            prev_log_index: 2,
            prev_log_term: 1,
            leader_commit: 3,
            entries: vec![RaftLogEntry {
                index: 3,
                term: 1,
                command: stamp_cmd_apply_level(
                    &MultiRaftCmd::from_spans(1, &[v2_lvl2_del]),
                    LEVEL_DURABLE_LWW_TOMBSTONES,
                ),
            }],
        };
        assert!(group.handle_append_entries(&ae3).unwrap().success);
        assert_eq!(group.last_applied_index(), 3);

        db.flush().unwrap();
        assert!(
            db_dir.join("lww_tombstones").exists(),
            "durable lww_tombstones directory must be persisted after live level-2 adoption"
        );
        drop(group);
    }

    // Reopen and verify the level-2 durable tombstone survives restart and rejects stale v1,
    // while the volatile level-1 in-memory tombstone was NOT seeded into durable storage.
    {
        let db = open_db();
        let stale_legacy = mk_span(
            tid,
            sid_legacy,
            "u1",
            "stale_legacy_v1",
            Some(vec![1.0, 0.0, 0.0, 0.0]),
            3_000,
            Some(1),
            None,
        );
        let stale_lvl2 = mk_span(
            tid,
            sid_lvl2,
            "u1",
            "stale_lvl2_v1",
            Some(vec![0.0, 1.0, 0.0, 0.0]),
            4_000,
            Some(1),
            None,
        );
        assert_eq!(
            db.ingest_spans_lww(vec![stale_legacy, stale_lvl2]).unwrap(),
            1,
            "only the level-2 tombstone must survive durably; level-1 volatile state must not seed durable store"
        );
        let sql = db
            .query(&format!(
                "SELECT span_id FROM spans WHERE span_id IN ('{sid_legacy_hex}', '{sid_lvl2_hex}')"
            ))
            .unwrap();
        assert_eq!(
            sql.rows.len(),
            1,
            "level-2 tombstone must hide stale v1 after restart while unseeded level-1 key converges: {:?}",
            sql.rows
        );
        assert_eq!(sql.rows[0][0].as_str(), Some(sid_legacy_hex.as_str()));
    }
}

#[test]
fn multi_raft_level2_snapshot_install_enables_durable_tombstones_without_restart() {
    use std::net::TcpListener;
    use trajectdb::cluster::apply_level::{
        ApplyLevelScope, APPLY_LEVEL_MAX, LEVEL_DURABLE_LWW_TOMBSTONES,
    };
    use trajectdb::cluster::multi_raft::{
        MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ShardRaftConfig,
    };
    use trajectdb::cluster::raft::RaftRole;

    let tmp = TempDirGuard::new("mr_lvl2_snap_install");
    let free_addr = || {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().to_string()
    };
    let addrs: Vec<(u64, String)> = (1..=3u64).map(|id| (id, free_addr())).collect();
    let peers_for = |self_id: u64| -> HashMap<u64, String> {
        addrs
            .iter()
            .filter(|&&(id, _)| id != self_id)
            .map(|(id, a)| (*id, a.clone()))
            .collect()
    };
    let spawn_node = |id: u64, addr: &str| {
        let node_dir = tmp.path().join(format!("node_{id}"));
        let db_dir = tmp.path().join(format!("db_{id}"));
        let mut ncfg = MultiRaftNodeConfig::new(id, addr, &node_dir);
        ncfg.heartbeat_ms = 35;
        ncfg.election_timeout_ms = 260;
        let node = MultiRaftClusterNode::spawn(ncfg).unwrap();
        let mut dcfg = DbConfig::new(&db_dir);
        dcfg.vector_dim = 4;
        dcfg.auto_sketch_embeddings = false;
        dcfg.async_secondary_indexing = false;
        let db = Arc::new(TrajectDb::open(dcfg).unwrap());
        let mut scfg = ShardRaftConfig::new(
            0,
            id,
            node.addr().to_string(),
            peers_for(id),
            node_dir,
            Arc::clone(&db),
        );
        scfg.heartbeat_ms = 35;
        scfg.election_timeout_ms = 260;
        node.add_shard_with_config(scfg).unwrap();
        (node, db, db_dir)
    };

    // Start all 3 nodes so the cluster adopts level 2, then take node 3 down, apply and flush a
    // level-2 LWW delete (pruning WAL so only durable `lww_tombstones` holds it), compact a
    // level-2 snapshot on the surviving quorum, and rejoin a wiped node 3 so it catches up
    // strictly via a level-2 snapshot install.
    let (n1, db1, _) = spawn_node(1, &addrs[0].1);
    let (n2, db2, _) = spawn_node(2, &addrs[1].1);
    let (n3_init, db3_init, _) = spawn_node(3, &addrs[2].1);

    let deadline = Instant::now() + Duration::from_secs(10);
    while [&n1, &n2, &n3_init].iter().any(|n| {
        n.shard_status(0)
            .map(|s| s.apply_level)
            .unwrap_or(0)
            < APPLY_LEVEL_MAX
    }) {
        assert!(Instant::now() < deadline, "timed out waiting for cluster to adopt level 2");
        std::thread::sleep(Duration::from_millis(25));
    }

    // Take node 3 offline and wipe its state so it rejoins fresh at level 1.
    n3_init.stop();
    drop(db3_init);
    fs::remove_dir_all(tmp.path().join("node_3")).expect("remove node_3 dir");
    fs::remove_dir_all(tmp.path().join("db_3")).expect("remove db_3 dir");

    let tid = TraceId::new_random();
    let sid_snap_del = SpanId::new_random();
    let sid_snap_del_hex = sid_snap_del.to_hex();
    let sid1 = SpanId::new_random();
    let sid2 = SpanId::new_random();
    let sid2_hex = sid2.to_hex();
    let commit_span = |sp: &Span| -> u64 {
        let dl = Instant::now() + Duration::from_secs(10);
        loop {
            for n in [&n1, &n2] {
                if let Ok(st) = n.shard_status(0)
                    && st.role == RaftRole::Leader
                    && let Some(g) = n.shard_group(0)
                    && let Ok(Ok((idx, term, notify))) =
                        g.propose_cmd_local(MultiRaftCmd::from_spans(st.current_term, std::slice::from_ref(sp)), None)
                    && g.wait_for_commit(idx, term, notify, Duration::from_secs(5)).is_ok()
                {
                    return idx;
                }
            }
            assert!(Instant::now() < dl, "failed to commit span on 2-node quorum");
            std::thread::sleep(Duration::from_millis(30));
        }
    };
    let wait_quorum_applied = |target: u64| {
        let dl = Instant::now() + Duration::from_secs(10);
        while [&n1, &n2].iter().any(|n| {
            n.shard_status(0)
                .map(|s| s.last_applied)
                .unwrap_or(0)
                < target
        }) {
            assert!(Instant::now() < dl, "timed out waiting for quorum apply {target}");
            std::thread::sleep(Duration::from_millis(20));
        }
    };

    // 1. Ingest live v1 for `sid_snap_del` and flush, then commit level-2 delete v2 and flush so
    //    the WAL is pruned and ONLY durable `lww_tombstones` retains `sid_snap_del -> 2`.
    let idx_v1 = commit_span(&mk_span(tid, sid_snap_del, "u1", "snap_del_v1", None, 1_000, Some(1), None));
    wait_quorum_applied(idx_v1);
    db1.flush().unwrap();
    db2.flush().unwrap();

    let idx_tomb = commit_span(&mk_span(tid, sid_snap_del, "u1", "snap_del_v2", None, 1_500, Some(2), Some(1)));
    wait_quorum_applied(idx_tomb);
    db1.flush().unwrap();
    db2.flush().unwrap();

    let idx1 = commit_span(&mk_span(tid, sid1, "u1", "before_snap", None, 2_000, Some(1), None));
    wait_quorum_applied(idx1);

    // Compact snapshot on BOTH surviving nodes and assert both actually compacted up to `idx1`.
    let snap1 = n1.force_compact_snapshot(0).expect("force_compact_snapshot n1");
    let snap2 = n2.force_compact_snapshot(0).expect("force_compact_snapshot n2");
    assert!(snap1 >= idx1, "n1 snapshot index {snap1} < {idx1}");
    assert!(snap2 >= idx1, "n2 snapshot index {snap2} < {idx1}");

    // Rejoin wiped node 3 (starts at level 1 -> catches up via level-2 snapshot without restart).
    // Wait until status, durable-tombstone activation, and checkpoint directory are all visible
    // (status exposes the adopted apply level just before `set_multi_raft_apply_level` runs).
    let (n3, db3, db3_dir) = spawn_node(3, &addrs[2].1);
    let dl2 = Instant::now() + Duration::from_secs(15);
    loop {
        let status_ready = n3
            .shard_status(0)
            .map(|s| s.apply_level >= LEVEL_DURABLE_LWW_TOMBSTONES && s.last_applied >= idx1)
            .unwrap_or(false);
        let durable_active = {
            let _l2 = ApplyLevelScope::enter(LEVEL_DURABLE_LWW_TOMBSTONES);
            db3.use_durable_lww_tombstones_for_test()
        };
        let tombstones_dir_exists = db3_dir.join("lww_tombstones").exists();
        if status_ready && durable_active && tombstones_dir_exists {
            break;
        }
        assert!(
            Instant::now() < dl2,
            "fresh follower did not finish level-2 snapshot durable tombstone activation              (status_ready={status_ready}, durable_active={durable_active},              tombstones_dir_exists={tombstones_dir_exists}, status={:?})",
            n3.shard_status(0)
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    // Commit a stale v1 for `sid_snap_del` through Raft at level 2: ALL 3 nodes (including
    // snapshot-installed node 3!) must reject it and converge with 0 rows for `sid_snap_del`.
    let idx_stale = commit_span(&mk_span(
        tid,
        sid_snap_del,
        "u1",
        "stale_v1_after_snap",
        None,
        2_500,
        Some(1),
        None,
    ));
    let dl_stale = Instant::now() + Duration::from_secs(10);
    while [&n1, &n2, &n3].iter().any(|n| {
        n.shard_status(0)
            .map(|s| s.last_applied)
            .unwrap_or(0)
            < idx_stale
    }) {
        assert!(Instant::now() < dl_stale, "cluster did not apply stale v1 entry");
        std::thread::sleep(Duration::from_millis(25));
    }
    for (idx, db) in [&db1, &db2, &db3].iter().enumerate() {
        let rows = db
            .query(&format!("SELECT span_id FROM spans WHERE span_id = '{sid_snap_del_hex}'"))
            .unwrap()
            .rows;
        assert!(
            rows.is_empty(),
            "node {} must reject stale v1 for snapshot-transferred durable tombstone {sid_snap_del_hex}: {rows:?}",
            idx + 1
        );
    }

    // Commit a post-snapshot level-2 LWW tombstone and verify follower 3 persists it without restart.
    let idx_del = commit_span(&mk_span(tid, sid2, "u1", "after_snap_del", None, 3_000, Some(2), Some(1)));
    let dl3 = Instant::now() + Duration::from_secs(10);
    while n3
        .shard_status(0)
        .map(|s| s.last_applied < idx_del)
        .unwrap_or(true)
    {
        assert!(Instant::now() < dl3, "follower 3 did not apply post-snapshot tombstone");
        std::thread::sleep(Duration::from_millis(25));
    }
    db3.flush().unwrap();
    assert_eq!(
        db3.ingest_spans_lww(vec![mk_span(tid, sid2, "u1", "stale_v1", None, 3_500, Some(1), None)])
            .unwrap(),
        0,
        "stale v1 for {sid2_hex} must be rejected by follower 3's durable tombstone store"
    );

    n3.stop();
    n2.stop();
    n1.stop();
}

#[test]
fn multi_raft_level2_adoption_converges_restarted_and_running_replicas() {
    use trajectdb::cluster::apply_level::{APPLY_LEVEL_MIN, LEVEL_DURABLE_LWW_TOMBSTONES};
    use trajectdb::cluster::multi_raft::{MultiRaftCmd, ShardRaftConfig, ShardRaftGroup};
    use trajectdb::cluster::raft::{AppendEntriesReq, RaftLogEntry};

    let tmp = TempDirGuard::new("mr_lvl2_adopt_converge");
    let open_db = |db_dir: &Path| {
        let mut cfg = DbConfig::new(db_dir);
        cfg.vector_dim = 4;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        Arc::new(TrajectDb::open(cfg).unwrap())
    };
    let open_group = |raft_dir: &Path, db: Arc<TrajectDb>| {
        ShardRaftGroup::open(ShardRaftConfig::new(
            0,
            1,
            "127.0.0.1:0",
            HashMap::from([(2, "127.0.0.1:1".into())]),
            raft_dir,
            db,
        ))
        .unwrap()
    };

    let tid = TraceId::new_random();
    let sid_k1 = SpanId::new_random();
    let sid_k1_hex = sid_k1.to_hex();
    let sid_k2 = SpanId::new_random();
    let sid_k2_hex = sid_k2.to_hex();

    let k1_v1 = mk_span(tid, sid_k1, "u1", "k1_v1", None, 1_000, Some(1), None);
    let k1_v2_del = mk_span(tid, sid_k1, "u1", "k1_del", None, 2_000, Some(2), Some(1));
    let k1_stale_v1 = mk_span(tid, sid_k1, "u1", "k1_stale_v1", None, 3_000, Some(1), None);
    let k2_v1 = mk_span(tid, sid_k2, "u1", "k2_v1", None, 4_000, Some(1), None);
    let k2_v2_del = mk_span(tid, sid_k2, "u1", "k2_del", None, 5_000, Some(2), Some(1));
    let k2_stale_v1 = mk_span(tid, sid_k2, "u1", "k2_stale_v1", None, 6_000, Some(1), None);

    let db_a_dir = tmp.path().join("replica_a/db");
    let raft_a_dir = tmp.path().join("replica_a/raft");
    let db_b_dir = tmp.path().join("replica_b/db");
    let raft_b_dir = tmp.path().join("replica_b/raft");

    let mut db_a = open_db(&db_a_dir);
    let mut group_a = open_group(&raft_a_dir, Arc::clone(&db_a));
    let db_b = open_db(&db_b_dir);
    let group_b = open_group(&raft_b_dir, Arc::clone(&db_b));
    assert_eq!(group_a.apply_level(), APPLY_LEVEL_MIN);
    assert_eq!(group_b.apply_level(), APPLY_LEVEL_MIN);

    // 1. Entry 1 (level 1): live K1 v1 -> flushed to segment on both replicas.
    let ae1 = AppendEntriesReq {
        term: 1,
        leader_id: 2,
        prev_log_index: 0,
        prev_log_term: 0,
        leader_commit: 1,
        entries: vec![RaftLogEntry {
            index: 1,
            term: 1,
            command: stamp_cmd_apply_level(
                &MultiRaftCmd::from_spans(1, std::slice::from_ref(&k1_v1)),
                APPLY_LEVEL_MIN,
            ),
        }],
    };
    assert!(group_a.handle_append_entries(&ae1).unwrap().success);
    assert!(group_b.handle_append_entries(&ae1).unwrap().success);
    db_a.flush().unwrap();
    db_b.flush().unwrap();

    // 2. Entry 2 (level 1): delete K1 v2 -> .tdv-deletes K1 v1, records K1 in legacy map,
    //    and flush prunes WAL on both replicas.
    let ae2 = AppendEntriesReq {
        term: 1,
        leader_id: 2,
        prev_log_index: 1,
        prev_log_term: 1,
        leader_commit: 2,
        entries: vec![RaftLogEntry {
            index: 2,
            term: 1,
            command: stamp_cmd_apply_level(
                &MultiRaftCmd::from_spans(1, std::slice::from_ref(&k1_v2_del)),
                APPLY_LEVEL_MIN,
            ),
        }],
    };
    assert!(group_a.handle_append_entries(&ae2).unwrap().success);
    assert!(group_b.handle_append_entries(&ae2).unwrap().success);
    db_a.flush().unwrap();
    db_b.flush().unwrap();

    // 3. Replica A restarts (drops in-memory legacy map) while replica B stays running!
    drop(group_a);
    drop(db_a);
    db_a = open_db(&db_a_dir);
    group_a = open_group(&raft_a_dir, Arc::clone(&db_a));
    assert_eq!(group_a.apply_level(), APPLY_LEVEL_MIN);

    // 4. Entry 3: shard adopts level 2 on both replicas. Durable store must NOT be seeded from
    //    B's volatile legacy map.
    let ae3 = AppendEntriesReq {
        term: 1,
        leader_id: 2,
        prev_log_index: 2,
        prev_log_term: 1,
        leader_commit: 3,
        entries: vec![RaftLogEntry {
            index: 3,
            term: 1,
            command: stamp_cmd_apply_level(
                &MultiRaftCmd::AdoptApplyLevel {
                    level: LEVEL_DURABLE_LWW_TOMBSTONES,
                },
                LEVEL_DURABLE_LWW_TOMBSTONES,
            ),
        }],
    };
    assert!(group_a.handle_append_entries(&ae3).unwrap().success);
    assert!(group_b.handle_append_entries(&ae3).unwrap().success);

    // 5. Entry 4 (level 2): stale v1 for K1 arrives on BOTH replicas -> A and B MUST converge!
    let ae4 = AppendEntriesReq {
        term: 1,
        leader_id: 2,
        prev_log_index: 3,
        prev_log_term: 1,
        leader_commit: 4,
        entries: vec![RaftLogEntry {
            index: 4,
            term: 1,
            command: stamp_cmd_apply_level(
                &MultiRaftCmd::from_spans(1, std::slice::from_ref(&k1_stale_v1)),
                LEVEL_DURABLE_LWW_TOMBSTONES,
            ),
        }],
    };
    assert!(group_a.handle_append_entries(&ae4).unwrap().success);
    assert!(group_b.handle_append_entries(&ae4).unwrap().success);
    let k1_a = db_a
        .query(&format!("SELECT span_id FROM spans WHERE span_id = '{sid_k1_hex}'"))
        .unwrap()
        .rows;
    let k1_b = db_b
        .query(&format!("SELECT span_id FROM spans WHERE span_id = '{sid_k1_hex}'"))
        .unwrap()
        .rows;
    assert_eq!(
        k1_a.len(),
        k1_b.len(),
        "restarted replica A and running replica B must converge on post-adoption stale v1 (a={k1_a:?}, b={k1_b:?})"
    );
    assert_eq!(k1_a.len(), 1);

    // 6. Entries 5 & 6 (level 2): K2 v1 flushed -> K2 delete v2 -> flushed -> replica A restarts
    //    while replica B stays running -> stale v1 for K2 arrives -> BOTH reject it durably!
    let ae5 = AppendEntriesReq {
        term: 1,
        leader_id: 2,
        prev_log_index: 4,
        prev_log_term: 1,
        leader_commit: 5,
        entries: vec![RaftLogEntry {
            index: 5,
            term: 1,
            command: stamp_cmd_apply_level(
                &MultiRaftCmd::from_spans(1, std::slice::from_ref(&k2_v1)),
                LEVEL_DURABLE_LWW_TOMBSTONES,
            ),
        }],
    };
    assert!(group_a.handle_append_entries(&ae5).unwrap().success);
    assert!(group_b.handle_append_entries(&ae5).unwrap().success);
    db_a.flush().unwrap();
    db_b.flush().unwrap();

    let ae6 = AppendEntriesReq {
        term: 1,
        leader_id: 2,
        prev_log_index: 5,
        prev_log_term: 1,
        leader_commit: 6,
        entries: vec![RaftLogEntry {
            index: 6,
            term: 1,
            command: stamp_cmd_apply_level(
                &MultiRaftCmd::from_spans(1, std::slice::from_ref(&k2_v2_del)),
                LEVEL_DURABLE_LWW_TOMBSTONES,
            ),
        }],
    };
    assert!(group_a.handle_append_entries(&ae6).unwrap().success);
    assert!(group_b.handle_append_entries(&ae6).unwrap().success);
    db_a.flush().unwrap();
    db_b.flush().unwrap();

    // Restart replica A after level-2 delete + flush.
    drop(group_a);
    drop(db_a);
    db_a = open_db(&db_a_dir);
    group_a = open_group(&raft_a_dir, Arc::clone(&db_a));
    assert_eq!(group_a.apply_level(), LEVEL_DURABLE_LWW_TOMBSTONES);

    let ae7 = AppendEntriesReq {
        term: 1,
        leader_id: 2,
        prev_log_index: 6,
        prev_log_term: 1,
        leader_commit: 7,
        entries: vec![RaftLogEntry {
            index: 7,
            term: 1,
            command: stamp_cmd_apply_level(
                &MultiRaftCmd::from_spans(1, std::slice::from_ref(&k2_stale_v1)),
                LEVEL_DURABLE_LWW_TOMBSTONES,
            ),
        }],
    };
    assert!(group_a.handle_append_entries(&ae7).unwrap().success);
    assert!(group_b.handle_append_entries(&ae7).unwrap().success);

    let k2_a = db_a
        .query(&format!("SELECT span_id FROM spans WHERE span_id = '{sid_k2_hex}'"))
        .unwrap()
        .rows;
    let k2_b = db_b
        .query(&format!("SELECT span_id FROM spans WHERE span_id = '{sid_k2_hex}'"))
        .unwrap()
        .rows;
    assert!(k2_a.is_empty(), "restarted level-2 replica A must reject stale K2 v1: {k2_a:?}");
    assert!(k2_b.is_empty(), "running level-2 replica B must reject stale K2 v1: {k2_b:?}");

    drop(group_a);
    drop(group_b);
}

#[test]
fn multi_raft_post_floor_level1_delete_does_not_leak_into_durable_store_on_restart() {
    use trajectdb::cluster::apply_level::{APPLY_LEVEL_MIN, LEVEL_DURABLE_LWW_TOMBSTONES};
    use trajectdb::cluster::multi_raft::{MultiRaftCmd, ShardRaftConfig, ShardRaftGroup};
    use trajectdb::cluster::raft::{AppendEntriesReq, RaftLogEntry};

    let tmp = TempDirGuard::new("mr_post_floor_lvl1_del");
    let open_db = |db_dir: &Path| {
        let mut cfg = DbConfig::new(db_dir);
        cfg.vector_dim = 4;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        Arc::new(TrajectDb::open(cfg).unwrap())
    };
    let open_group = |raft_dir: &Path, db: Arc<TrajectDb>| {
        ShardRaftGroup::open(ShardRaftConfig::new(
            0,
            1,
            "127.0.0.1:0",
            HashMap::from([(2, "127.0.0.1:1".into())]),
            raft_dir,
            db,
        ))
        .unwrap()
    };

    let tid = TraceId::new_random();
    let sid_lvl2 = SpanId::new_random();
    let sid_lvl2_hex = sid_lvl2.to_hex();
    let sid_late_l1 = SpanId::new_random();
    let sid_late_l1_hex = sid_late_l1.to_hex();

    let lvl2_del = mk_span(tid, sid_lvl2, "u1", "lvl2_del", None, 1_000, Some(2), Some(1));
    let late_l1_del = mk_span(tid, sid_late_l1, "u1", "late_l1_del", None, 2_000, Some(2), Some(1));
    let stale_l1_v1 = mk_span(tid, sid_late_l1, "u1", "stale_l1_v1", None, 3_000, Some(1), None);
    let stale_l2_v1 = mk_span(tid, sid_lvl2, "u1", "stale_l2_v1", None, 4_000, Some(1), None);

    let db_a_dir = tmp.path().join("replica_a/db");
    let raft_a_dir = tmp.path().join("replica_a/raft");
    let db_b_dir = tmp.path().join("replica_b/db");
    let raft_b_dir = tmp.path().join("replica_b/raft");

    let mut db_a = open_db(&db_a_dir);
    let mut group_a = open_group(&raft_a_dir, Arc::clone(&db_a));
    let db_b = open_db(&db_b_dir);
    let group_b = open_group(&raft_b_dir, Arc::clone(&db_b));

    // 1. Both replicas adopt level 2 (floor LSN checkpointed).
    let ae1 = AppendEntriesReq {
        term: 1,
        leader_id: 2,
        prev_log_index: 0,
        prev_log_term: 0,
        leader_commit: 1,
        entries: vec![RaftLogEntry {
            index: 1,
            term: 1,
            command: stamp_cmd_apply_level(
                &MultiRaftCmd::AdoptApplyLevel {
                    level: LEVEL_DURABLE_LWW_TOMBSTONES,
                },
                LEVEL_DURABLE_LWW_TOMBSTONES,
            ),
        }],
    };
    assert!(group_a.handle_append_entries(&ae1).unwrap().success);
    assert!(group_b.handle_append_entries(&ae1).unwrap().success);

    // 2. Apply a level-2 delete for `sid_lvl2` WITHOUT flushing (lives in hot memory + WAL).
    let ae2 = AppendEntriesReq {
        term: 1,
        leader_id: 2,
        prev_log_index: 1,
        prev_log_term: 1,
        leader_commit: 2,
        entries: vec![RaftLogEntry {
            index: 2,
            term: 1,
            command: stamp_cmd_apply_level(
                &MultiRaftCmd::from_spans(1, std::slice::from_ref(&lvl2_del)),
                LEVEL_DURABLE_LWW_TOMBSTONES,
            ),
        }],
    };
    assert!(group_a.handle_append_entries(&ae2).unwrap().success);
    assert!(group_b.handle_append_entries(&ae2).unwrap().success);

    // 3. Apply a level-1-stamped delete for `sid_late_l1` AFTER adoption (writes a WAL frame
    //    above the adoption floor while durable mode is already active, without flushing!).
    let ae3 = AppendEntriesReq {
        term: 1,
        leader_id: 2,
        prev_log_index: 2,
        prev_log_term: 1,
        leader_commit: 3,
        entries: vec![RaftLogEntry {
            index: 3,
            term: 1,
            command: stamp_cmd_apply_level(
                &MultiRaftCmd::from_spans(1, std::slice::from_ref(&late_l1_del)),
                APPLY_LEVEL_MIN,
            ),
        }],
    };
    assert!(group_a.handle_append_entries(&ae3).unwrap().success);
    assert!(group_b.handle_append_entries(&ae3).unwrap().success);

    // 4. Restart replica A BEFORE any flush (WAL still holds entry 3's level-1 delete frame!),
    //    while replica B stays running.
    drop(group_a);
    drop(db_a);
    db_a = open_db(&db_a_dir);
    group_a = open_group(&raft_a_dir, Arc::clone(&db_a));

    // 5. Apply level-2 stale v1 writes for BOTH `sid_late_l1` and `sid_lvl2` on A and B.
    let ae4 = AppendEntriesReq {
        term: 1,
        leader_id: 2,
        prev_log_index: 3,
        prev_log_term: 1,
        leader_commit: 4,
        entries: vec![RaftLogEntry {
            index: 4,
            term: 1,
            command: stamp_cmd_apply_level(
                &MultiRaftCmd::from_spans(1, &[stale_l1_v1, stale_l2_v1]),
                LEVEL_DURABLE_LWW_TOMBSTONES,
            ),
        }],
    };
    assert!(group_a.handle_append_entries(&ae4).unwrap().success);
    assert!(group_b.handle_append_entries(&ae4).unwrap().success);

    // Both replicas must converge identically: `sid_late_l1` accepted (level-1 WAL frame did NOT
    // leak into durable storage on restart), and `sid_lvl2` rejected (unflushed level-2 delete was
    // checkpointed cleanly when floor advanced!).
    for (label, db) in [("restarted A", &db_a), ("running B", &db_b)] {
        let rows_l1 = db
            .query(&format!("SELECT span_id FROM spans WHERE span_id = '{sid_late_l1_hex}'"))
            .unwrap()
            .rows;
        assert_eq!(
            rows_l1.len(),
            1,
            "{label} must accept level-2 stale v1 for post-floor level-1 key: {rows_l1:?}"
        );
        let rows_l2 = db
            .query(&format!("SELECT span_id FROM spans WHERE span_id = '{sid_lvl2_hex}'"))
            .unwrap()
            .rows;
        assert!(
            rows_l2.is_empty(),
            "{label} must retain durable level-2 delete for {sid_lvl2_hex}: {rows_l2:?}"
        );
    }

    drop(group_a);
    drop(group_b);
}

#[test]
fn multi_raft_level2_snapshot_transfers_purged_trace_durable_tombstones() {
    use std::net::TcpListener;
    use trajectdb::cluster::apply_level::{APPLY_LEVEL_MAX, LEVEL_DURABLE_LWW_TOMBSTONES};
    use trajectdb::cluster::multi_raft::{
        MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ShardRaftConfig,
    };
    use trajectdb::cluster::raft::RaftRole;

    let tmp = TempDirGuard::new("mr_lvl2_snap_purged_trace");
    let free_addr = || {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().to_string()
    };
    let addrs: Vec<(u64, String)> = (1..=3u64).map(|id| (id, free_addr())).collect();
    let peers_for = |self_id: u64| -> HashMap<u64, String> {
        addrs
            .iter()
            .filter(|&&(id, _)| id != self_id)
            .map(|(id, a)| (*id, a.clone()))
            .collect()
    };
    let spawn_node = |id: u64, addr: &str| {
        let node_dir = tmp.path().join(format!("node_{id}"));
        let db_dir = tmp.path().join(format!("db_{id}"));
        let mut ncfg = MultiRaftNodeConfig::new(id, addr, &node_dir);
        ncfg.heartbeat_ms = 35;
        ncfg.election_timeout_ms = 260;
        let node = MultiRaftClusterNode::spawn(ncfg).unwrap();
        let mut dcfg = DbConfig::new(&db_dir);
        dcfg.vector_dim = 4;
        dcfg.auto_sketch_embeddings = false;
        dcfg.async_secondary_indexing = false;
        let db = Arc::new(TrajectDb::open(dcfg).unwrap());
        let mut scfg = ShardRaftConfig::new(
            0,
            id,
            node.addr().to_string(),
            peers_for(id),
            node_dir,
            Arc::clone(&db),
        );
        scfg.heartbeat_ms = 35;
        scfg.election_timeout_ms = 260;
        node.add_shard_with_config(scfg).unwrap();
        (node, db)
    };

    let (mut n1, mut db1) = spawn_node(1, &addrs[0].1);
    let (n2, db2) = spawn_node(2, &addrs[1].1);
    let (n3_init, db3_init) = spawn_node(3, &addrs[2].1);

    let deadline = Instant::now() + Duration::from_secs(10);
    while [&n1, &n2, &n3_init].iter().any(|n| {
        n.shard_status(0)
            .map(|s| s.apply_level)
            .unwrap_or(0)
            < APPLY_LEVEL_MAX
    }) {
        assert!(Instant::now() < deadline, "timed out waiting for level-2 adoption");
        std::thread::sleep(Duration::from_millis(25));
    }

    // Take node 3 offline and wipe it so it later catches up strictly via snapshot.
    n3_init.stop();
    drop(db3_init);
    fs::remove_dir_all(tmp.path().join("node_3")).expect("remove node_3");
    fs::remove_dir_all(tmp.path().join("db_3")).expect("remove db_3");

    let commit_cmd = |nodes: &[&Arc<MultiRaftClusterNode>], cmd_fn: &dyn Fn(u64) -> MultiRaftCmd| -> u64 {
        let dl = Instant::now() + Duration::from_secs(10);
        loop {
            for n in nodes {
                if let Ok(st) = n.shard_status(0)
                    && st.role == RaftRole::Leader
                    && let Some(g) = n.shard_group(0)
                    && let Ok(Ok((idx, term, notify))) =
                        g.propose_cmd_local(cmd_fn(st.current_term), None)
                    && g.wait_for_commit(idx, term, notify, Duration::from_secs(5)).is_ok()
                {
                    return idx;
                }
            }
            assert!(Instant::now() < dl, "failed to commit MultiRaftCmd on quorum");
            std::thread::sleep(Duration::from_millis(30));
        }
    };
    let wait_applied = |nodes: &[&Arc<MultiRaftClusterNode>], target: u64| {
        let dl = Instant::now() + Duration::from_secs(10);
        while nodes.iter().any(|n| {
            n.shard_status(0)
                .map(|s| s.last_applied)
                .unwrap_or(0)
                < target
        }) {
            assert!(Instant::now() < dl, "timed out waiting for apply {target}");
            std::thread::sleep(Duration::from_millis(20));
        }
    };

    let tid_purged = TraceId::new_random();
    let sid_purged = SpanId::new_random();
    let sid_purged_hex = sid_purged.to_hex();
    let tid_live = TraceId::new_random();
    let sid_live = SpanId::new_random();

    // 1. Live v1 + flush -> level-2 LWW delete v2 + flush -> DeleteByFilter trace purge!
    let sp_v1 = mk_span(tid_purged, sid_purged, "u1", "p_v1", None, 1_000, Some(1), None);
    let i1 = commit_cmd(&[&n1, &n2], &|t| MultiRaftCmd::from_spans(t, std::slice::from_ref(&sp_v1)));
    wait_applied(&[&n1, &n2], i1);
    db1.flush().unwrap();
    db2.flush().unwrap();

    let sp_del = mk_span(tid_purged, sid_purged, "u1", "p_del", None, 1_500, Some(2), Some(1));
    let i2 = commit_cmd(&[&n1, &n2], &|t| MultiRaftCmd::from_spans(t, std::slice::from_ref(&sp_del)));
    wait_applied(&[&n1, &n2], i2);
    db1.flush().unwrap();
    db2.flush().unwrap();

    let i_purge = commit_cmd(&[&n1, &n2], &|t| MultiRaftCmd::DeleteByFilter {
        fencing_term: t,
        trace_id: Some(tid_purged.to_hex()),
        user_id: None,
    });
    wait_applied(&[&n1, &n2], i_purge);

    let sp_live = mk_span(tid_live, sid_live, "u1", "live_v1", None, 2_000, Some(1), None);
    let i3 = commit_cmd(&[&n1, &n2], &|t| MultiRaftCmd::from_spans(t, std::slice::from_ref(&sp_live)));
    wait_applied(&[&n1, &n2], i3);

    // 2. Restart node 1 to verify `tombstone_traces.state` persists the purged trace across restart,
    //    then compact snapshots on both surviving nodes.
    n1.stop();
    drop(db1);
    let (n1_reopened, db1_reopened) = spawn_node(1, &addrs[0].1);
    n1 = n1_reopened;
    db1 = db1_reopened;
    wait_applied(&[&n1, &n2], i3);

    let s1 = n1.force_compact_snapshot(0).expect("compact n1");
    let s2 = n2.force_compact_snapshot(0).expect("compact n2");
    assert!(s1 >= i3 && s2 >= i3, "snapshots must cover purge and live span: s1={s1}, s2={s2}, i3={i3}");

    // 3. Rejoin wiped node 3: it catches up strictly via level-2 snapshot.
    let (n3, db3) = spawn_node(3, &addrs[2].1);
    let dl2 = Instant::now() + Duration::from_secs(15);
    while n3
        .shard_status(0)
        .map(|s| s.apply_level < LEVEL_DURABLE_LWW_TOMBSTONES || s.last_applied < i3)
        .unwrap_or(true)
    {
        assert!(Instant::now() < dl2, "node 3 did not catch up via snapshot: {:?}", n3.shard_status(0));
        std::thread::sleep(Duration::from_millis(25));
    }

    // 4. Commit a stale v1 for the purged trace's span: ALL 3 replicas (including snapshot-installed
    //    node 3) must reject it identically!
    let sp_stale = mk_span(tid_purged, sid_purged, "u1", "stale_after_purge", None, 3_000, Some(1), None);
    let i_stale = commit_cmd(&[&n1, &n2, &n3], &|t| {
        MultiRaftCmd::from_spans(t, std::slice::from_ref(&sp_stale))
    });
    wait_applied(&[&n1, &n2, &n3], i_stale);

    for (idx, db) in [&db1, &db2, &db3].iter().enumerate() {
        let rows = db
            .query(&format!("SELECT span_id FROM spans WHERE span_id = '{sid_purged_hex}'"))
            .unwrap()
            .rows;
        assert!(
            rows.is_empty(),
            "node {} must reject stale v1 for purged trace's durable tombstone: {rows:?}",
            idx + 1
        );
    }

    n3.stop();
    n2.stop();
    n1.stop();
}

/// Regression: Tombstone-only trace IDs in level-2 streamed snapshots must stay out of
/// `seen_traces` / `owned_traces` so a lagging follower that still holds stale score rows for a
/// purged trace purges those stale scores on snapshot install while preserving the durable LWW
/// tombstone fence.
#[test]
fn level2_streamed_snapshot_purges_stale_scores_of_purged_trace_while_keeping_tombstone() {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use trajectdb::cluster::apply_level::{APPLY_LEVEL_MAX, LEVEL_DURABLE_LWW_TOMBSTONES};
    use trajectdb::cluster::multi_raft::{
        MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ShardRaftConfig,
    };
    use trajectdb::cluster::raft::RaftRole;
    use trajectdb::model::eval::{EvalScore, ScoreSource};

    let tmp = TempDirGuard::new("l2_snap_purged_scores");
    let pick_port = || {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind port");
        l.local_addr().unwrap().port()
    };
    let addrs: Vec<(u64, String)> = (1..=3u64)
        .map(|id| (id, format!("127.0.0.1:{}", pick_port())))
        .collect();

    let spawn_node = |node_id: u64, bind_addr: &str| {
        let raft_dir = tmp.path().join(format!("node_{node_id}"));
        let db_dir = tmp.path().join(format!("db_{node_id}"));
        let mut cfg = DbConfig::new(&db_dir);
        cfg.async_secondary_indexing = false;
        cfg.auto_sketch_embeddings = false;
        let db = Arc::new(TrajectDb::open(cfg).expect("open db"));

        let mut peers = HashMap::new();
        for &(pid, ref paddr) in &addrs {
            if pid != node_id {
                peers.insert(pid, paddr.clone());
            }
        }
        let mut ncfg = MultiRaftNodeConfig::new(node_id, bind_addr, raft_dir.clone());
        ncfg.heartbeat_ms = 25;
        ncfg.election_timeout_ms = 140;
        let node = MultiRaftClusterNode::spawn(ncfg).expect("spawn node");
        let mut scfg = ShardRaftConfig::new(
            0,
            node_id,
            bind_addr.to_string(),
            peers,
            raft_dir,
            db.clone(),
        );
        scfg.heartbeat_ms = 35;
        scfg.election_timeout_ms = 260;
        scfg.snapshot_threshold = 10_000;
        node.add_shard_with_config(scfg).expect("open shard 0");
        (node, db)
    };

    let (n1, db1) = spawn_node(1, &addrs[0].1);
    let (n2, db2) = spawn_node(2, &addrs[1].1);
    let (n3_init, db3_init) = spawn_node(3, &addrs[2].1);

    let deadline = Instant::now() + Duration::from_secs(10);
    while [&n1, &n2, &n3_init].iter().any(|n| {
        n.shard_status(0)
            .map(|s| s.apply_level)
            .unwrap_or(0)
            < APPLY_LEVEL_MAX
    }) {
        assert!(Instant::now() < deadline, "timed out waiting for level-2 adoption");
        std::thread::sleep(Duration::from_millis(25));
    }

    let commit_cmd = |nodes: &[&Arc<MultiRaftClusterNode>], cmd_fn: &dyn Fn(u64) -> MultiRaftCmd| -> u64 {
        let dl = Instant::now() + Duration::from_secs(10);
        loop {
            for n in nodes {
                if let Ok(st) = n.shard_status(0)
                    && st.role == RaftRole::Leader
                    && let Some(g) = n.shard_group(0)
                    && let Ok(Ok((idx, term, notify))) =
                        g.propose_cmd_local(cmd_fn(st.current_term), None)
                    && g.wait_for_commit(idx, term, notify, Duration::from_secs(5)).is_ok()
                {
                    return idx;
                }
            }
            assert!(Instant::now() < dl, "failed to commit MultiRaftCmd on quorum");
            std::thread::sleep(Duration::from_millis(30));
        }
    };
    let wait_applied = |nodes: &[&Arc<MultiRaftClusterNode>], target: u64| {
        let dl = Instant::now() + Duration::from_secs(10);
        while nodes.iter().any(|n| {
            n.shard_status(0)
                .map(|s| s.last_applied)
                .unwrap_or(0)
                < target
        }) {
            assert!(Instant::now() < dl, "timed out waiting for apply {target}");
            std::thread::sleep(Duration::from_millis(20));
        }
    };

    let tid_purged = TraceId::new_random();
    let tid_purged_hex = tid_purged.to_hex();
    let sid_purged = SpanId::new_random();
    let sid_purged_hex = sid_purged.to_hex();
    let tid_live = TraceId::new_random();
    let sid_live = SpanId::new_random();

    // 1. Write span v1 + eval score on all 3 nodes, then delete span v2 and compact on all 3 so
    //    node 3 has NO span rows for `tid_purged` while retaining its score row.
    let sp_v1 = mk_span(tid_purged, sid_purged, "u1", "p_v1", None, 1_000, Some(1), None);
    let i1 = commit_cmd(&[&n1, &n2, &n3_init], &|t| {
        MultiRaftCmd::from_spans(t, std::slice::from_ref(&sp_v1))
    });
    wait_applied(&[&n1, &n2, &n3_init], i1);
    let score = EvalScore {
        score_id: "sc-purged-1".into(),
        trace_id: tid_purged,
        span_id: Some(sid_purged),
        name: "faithfulness".into(),
        value_num: Some(0.9),
        value_bool: None,
        value_cat: Some("good".into()),
        source: ScoreSource::LlmJudge,
        evaluator_version: String::new(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: 1_200,
        version_ns: 1_200,
    };
    let i_sc = commit_cmd(&[&n1, &n2, &n3_init], &|t| {
        MultiRaftCmd::from_scores(t, std::slice::from_ref(&score))
    });
    wait_applied(&[&n1, &n2, &n3_init], i_sc);
    let sp_del = mk_span(tid_purged, sid_purged, "u1", "p_del", None, 1_500, Some(2), Some(1));
    let i2 = commit_cmd(&[&n1, &n2, &n3_init], &|t| {
        MultiRaftCmd::from_spans(t, std::slice::from_ref(&sp_del))
    });
    wait_applied(&[&n1, &n2, &n3_init], i2);
    for db in [&db1, &db2, &db3_init] {
        db.flush().unwrap();
        let _ = db.compact().unwrap();
    }
    assert_eq!(
        db3_init
            .query(&format!(
                "SELECT count() FROM scores WHERE trace_id = '{tid_purged_hex}'"
            ))
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1),
        "node 3 must hold the score row before going offline"
    );

    // 2. Take node 3 offline WITHOUT wiping it (keeps stale score row + zero span rows).
    n3_init.stop();
    drop(db3_init);

    // 3. On leader/n2, purge `tid_purged` (removes the score), write a live span on `tid_live`,
    //    and force compact snapshots so node 3 must catch up via streamed level-2 snapshot.
    let i_purge = commit_cmd(&[&n1, &n2], &|t| MultiRaftCmd::DeleteByFilter {
        fencing_term: t,
        trace_id: Some(tid_purged_hex.clone()),
        user_id: None,
    });
    wait_applied(&[&n1, &n2], i_purge);
    let sp_live = mk_span(tid_live, sid_live, "u1", "live_v1", None, 2_000, Some(1), None);
    let i3 = commit_cmd(&[&n1, &n2], &|t| {
        MultiRaftCmd::from_spans(t, std::slice::from_ref(&sp_live))
    });
    wait_applied(&[&n1, &n2], i3);
    let s1 = n1.force_compact_snapshot(0).expect("compact n1");
    let s2 = n2.force_compact_snapshot(0).expect("compact n2");
    assert!(s1 >= i3 && s2 >= i3);

    // 4. Restart lagging node 3: streamed snapshot install must purge node 3's stale score for
    //    `tid_purged` AND preserve `tid_purged`'s durable tombstone!
    let (n3, db3) = spawn_node(3, &addrs[2].1);
    let dl2 = Instant::now() + Duration::from_secs(15);
    while n3
        .shard_status(0)
        .map(|s| s.apply_level < LEVEL_DURABLE_LWW_TOMBSTONES || s.last_applied < i3)
        .unwrap_or(true)
    {
        assert!(Instant::now() < dl2, "node 3 did not catch up: {:?}", n3.shard_status(0));
        std::thread::sleep(Duration::from_millis(25));
    }

    for (idx, db) in [&db1, &db2, &db3].iter().enumerate() {
        let sc_cnt = db
            .query(&format!(
                "SELECT count() FROM scores WHERE trace_id = '{tid_purged_hex}'"
            ))
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(
            sc_cnt,
            0,
            "node {} must have purged stale score of purged trace after streamed snapshot",
            idx + 1
        );
    }

    // Stale v1 write for `tid_purged` must STILL be rejected on all 3 nodes.
    let sp_stale = mk_span(tid_purged, sid_purged, "u1", "stale_v1", None, 3_000, Some(1), None);
    let i_stale = commit_cmd(&[&n1, &n2, &n3], &|t| {
        MultiRaftCmd::from_spans(t, std::slice::from_ref(&sp_stale))
    });
    wait_applied(&[&n1, &n2, &n3], i_stale);
    for (idx, db) in [&db1, &db2, &db3].iter().enumerate() {
        let rows = db
            .query(&format!("SELECT span_id FROM spans WHERE span_id = '{sid_purged_hex}'"))
            .unwrap()
            .rows;
        assert!(
            rows.is_empty(),
            "node {} must keep durable tombstone fence for purged trace: {rows:?}",
            idx + 1
        );
    }

    n3.stop();
    n2.stop();
    n1.stop();
}

/// Regression: When durable mode is active and a level-1 delete writes WAL frames, the durable
/// tombstone floor LSN is checkpointed BEFORE the WAL append (so even a failure or simulated
/// crash immediately after WAL append never replays the level-1 delete into the durable store on
/// reopen). Level-1 live-only writes also advance the floor before WAL append.
#[test]
fn level1_delete_and_live_writes_advance_durable_floor_before_wal_append() {
    use trajectdb::cluster::apply_level::{ApplyLevelScope, LEVEL_DURABLE_LWW_TOMBSTONES};

    let tmp = TempDirGuard::new("l1_pre_wal_floor");
    let db_dir = tmp.path().join("db");
    let open_db = || {
        let mut cfg = DbConfig::new(&db_dir);
        cfg.async_secondary_indexing = false;
        cfg.auto_sketch_embeddings = false;
        TrajectDb::open(cfg).expect("open db")
    };

    let tid = TraceId::new_random();
    let sid_del = SpanId::new_random();
    let sid_del_hex = sid_del.to_hex();
    let sid_live = SpanId::new_random();

    {
        let db = open_db();
        assert!(db.use_durable_lww_tombstones_for_test());
        db.ingest_spans_lww(vec![mk_span(
            tid,
            sid_del,
            "u1",
            "v1",
            None,
            1_000,
            Some(1),
            None,
        )])
        .unwrap();
        db.flush().unwrap();

        {
            let _l1 = ApplyLevelScope::enter(LEVEL_DURABLE_LWW_TOMBSTONES - 1);
            let del_sp = mk_span(tid, sid_del, "u1", "l1_del", None, 1_500, Some(5), Some(1));
            let _ = db.ingest_spans_lww(vec![del_sp]);
            let live_sp = mk_span(tid, sid_live, "u1", "l1_live", None, 1_600, Some(1), None);
            db.ingest_spans_lww(vec![live_sp]).unwrap();
        }
        db.flush().unwrap();
        let _ = db.compact().unwrap();
        drop(db);
    }

    let db2 = open_db();
    let stale_after_reopen = mk_span(
        tid,
        sid_del,
        "u1",
        "v2_after_reopen",
        None,
        2_000,
        Some(2),
        None,
    );
    db2.ingest_spans_lww(vec![stale_after_reopen]).unwrap();
    let rows = db2
        .query(&format!("SELECT name FROM spans WHERE span_id = '{sid_del_hex}'"))
        .unwrap()
        .rows;
    assert_eq!(
        rows.len(),
        1,
        "level-1 delete must not enter durable level-2 store across reopen: {rows:?}"
    );
    assert_eq!(rows[0][0].as_str(), Some("v2_after_reopen"));
}

/// Regression: Upgrading an existing Multi-Raft store that already has `apply_level.state = 2`
/// (from a pre-durable-tombstone build with no `lww_tombstones/manifest.tlwt`) must NOT seed the
/// durable tombstone store from node-local retained WAL frames, so replicas with different WAL
/// retention histories converge identically.
#[test]
fn upgrade_from_level2_multiraft_without_tombstone_manifest_does_not_seed_from_wal() {
    use trajectdb::cluster::apply_level::{
        APPLY_LEVEL_STATE_FILE, LEVEL_DURABLE_LWW_TOMBSTONES, encode_apply_level_state,
    };

    let tmp = TempDirGuard::new("upgrade_mr_l2_no_manifest");
    let dir_a = tmp.path().join("replica_a");
    let dir_b = tmp.path().join("replica_b");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let sid_hex = sid.to_hex();

    for (dir, prune_wal) in [(&dir_a, false), (&dir_b, true)] {
        let mut cfg = DbConfig::new(dir);
        cfg.async_secondary_indexing = false;
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).expect("open seed db");
        db.ingest_spans_lww(vec![mk_span(tid, sid, "u1", "v1", None, 1_000, Some(1), None)])
            .unwrap();
        db.flush().unwrap();
        db.ingest_spans_lww(vec![mk_span(
            tid,
            sid,
            "u1",
            "del_v5",
            None,
            1_500,
            Some(5),
            Some(1),
        )])
        .unwrap();
        if prune_wal {
            db.flush().unwrap();
            let _ = db.compact().unwrap();
        }
        drop(db);

        let _ = fs::remove_dir_all(dir.join("lww_tombstones"));
        let shard_dir = dir.join("multi_raft").join("shard_0");
        fs::create_dir_all(&shard_dir).unwrap();
        fs::write(
            shard_dir.join(APPLY_LEVEL_STATE_FILE),
            encode_apply_level_state(LEVEL_DURABLE_LWW_TOMBSTONES),
        )
        .unwrap();
    }

    let open_upgraded = |dir: &std::path::Path| {
        let mut cfg = DbConfig::new(dir);
        cfg.async_secondary_indexing = false;
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).expect("open upgraded db");
        db.flush().unwrap();
        let _ = db.compact().unwrap();
        db
    };
    let db_a = open_upgraded(&dir_a);
    let db_b = open_upgraded(&dir_b);

    let sp_v2 = mk_span(tid, sid, "u1", "post_upgrade_v2", None, 2_000, Some(2), None);
    db_a.ingest_spans_lww(vec![sp_v2.clone()]).unwrap();
    db_b.ingest_spans_lww(vec![sp_v2]).unwrap();

    let rows_a = db_a
        .query(&format!("SELECT name FROM spans WHERE span_id = '{sid_hex}'"))
        .unwrap()
        .rows;
    let rows_b = db_b
        .query(&format!("SELECT name FROM spans WHERE span_id = '{sid_hex}'"))
        .unwrap()
        .rows;
    assert_eq!(rows_a.len(), 1, "replica A must not seed durable store from pre-upgrade WAL: {rows_a:?}");
    assert_eq!(rows_b.len(), 1, "replica B must accept v2: {rows_b:?}");
    assert_eq!(rows_a, rows_b);
}

/// Regression: Co-located Multi-Raft data dir (`<dir>/multi_raft/shard_0`) adopting apply level 2
/// on an empty WAL (`wal.last_lsn() == 0`) must immediately persist `lww_tombstones/manifest.tlwt`,
/// and any subsequent reopen with uncheckpointed level-2 tombstones in the WAL must replay them
/// into the durable store rather than mistaking the store for a pre-durable-tombstone upgrade.
#[test]
fn multiraft_level2_reopen_replays_uncheckpointed_tombstones_and_empty_wal_adoption() {
    use trajectdb::cluster::apply_level::{APPLY_LEVEL_MAX, LEVEL_DURABLE_LWW_TOMBSTONES};
    use trajectdb::cluster::multi_raft::{
        MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ShardRaftConfig,
    };
    use trajectdb::cluster::raft::RaftRole;

    let tmp = TempDirGuard::new("mr_l2_reopen_replay");
    let data_dir = tmp.path().join("colocated");
    fs::create_dir_all(&data_dir).unwrap();

    let spawn_single = || {
        let mut dcfg = DbConfig::new(&data_dir);
        dcfg.async_secondary_indexing = false;
        dcfg.auto_sketch_embeddings = false;
        let db = Arc::new(TrajectDb::open(dcfg).expect("open colocated db"));
        let mut ncfg = MultiRaftNodeConfig::new(1, "127.0.0.1:0", data_dir.clone());
        ncfg.heartbeat_ms = 25;
        ncfg.election_timeout_ms = 140;
        let node = MultiRaftClusterNode::spawn(ncfg).expect("spawn node");
        let mut scfg = ShardRaftConfig::new(
            0,
            1,
            node.addr().to_string(),
            HashMap::new(),
            data_dir.clone(),
            Arc::clone(&db),
        );
        scfg.heartbeat_ms = 25;
        scfg.election_timeout_ms = 140;
        scfg.snapshot_threshold = 10_000;
        node.add_shard_with_config(scfg).expect("add shard 0");
        (node, db)
    };

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let sid_hex = sid.to_hex();

    {
        let (node, db) = spawn_single();
        // 1. Wait for level-2 adoption while DB WAL is completely empty (`last_lsn == 0`).
        let dl = Instant::now() + Duration::from_secs(10);
        while node
            .shard_status(0)
            .map(|s| s.role != RaftRole::Leader || s.apply_level < APPLY_LEVEL_MAX)
            .unwrap_or(true)
        {
            assert!(Instant::now() < dl, "timed out waiting for empty-WAL level-2 adoption");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            data_dir
                .join("lww_tombstones")
                .join("manifest.tlwt")
                .exists(),
            "empty-WAL level-2 adoption must persist lww_tombstones/manifest.tlwt immediately"
        );

        let commit = |cmd: MultiRaftCmd| {
            let g = node.shard_group(0).unwrap();
            let (idx, term, applied) = g.propose_cmd_local(cmd, None).unwrap().unwrap();
            g.wait_for_commit(idx, term, applied, Duration::from_secs(5))
                .unwrap();
        };

        // 2. Write live v1 + flush & compact, then commit level-2 delete v2 WITHOUT flushing or
        //    checkpointing `lww_tombstones` (tombstone exists only in WAL + hot memory).
        let sp_v1 = mk_span(tid, sid, "u1", "v1", None, 1_000, Some(1), None);
        let term = node.shard_status(0).unwrap().current_term;
        commit(MultiRaftCmd::from_spans(term, std::slice::from_ref(&sp_v1)));
        db.flush().unwrap();
        let _ = db.compact().unwrap();

        let sp_del = mk_span(tid, sid, "u1", "v2_del", None, 1_500, Some(2), Some(1));
        commit(MultiRaftCmd::from_spans(term, std::slice::from_ref(&sp_del)));
        // Drop WITHOUT flushing so the v2 delete is uncheckpointed in WAL.
        node.stop();
        drop(db);
    }

    // 3. Reopen the co-located Multi-Raft data dir: open MUST see `manifest.tlwt`, replay the
    //    uncheckpointed level-2 delete from WAL into the durable store, and reject stale v1 even
    //    after flushing & compacting away the tombstone row!
    let (node2, db2) = spawn_single();
    let dl2 = Instant::now() + Duration::from_secs(10);
    while node2
        .shard_status(0)
        .map(|s| s.role != RaftRole::Leader || s.apply_level < LEVEL_DURABLE_LWW_TOMBSTONES)
        .unwrap_or(true)
    {
        assert!(Instant::now() < dl2, "reopened node failed to become level-2 leader");
        std::thread::sleep(Duration::from_millis(20));
    }
    db2.flush().unwrap();
    let _ = db2.compact().unwrap();

    let sp_stale = mk_span(tid, sid, "u1", "stale_v1", None, 2_000, Some(1), None);
    let term2 = node2.shard_status(0).unwrap().current_term;
    let g2 = node2.shard_group(0).unwrap();
    let (idx, t, app) = g2
        .propose_cmd_local(
            MultiRaftCmd::from_spans(term2, std::slice::from_ref(&sp_stale)),
            None,
        )
        .unwrap()
        .unwrap();
    g2.wait_for_commit(idx, t, app, Duration::from_secs(5))
        .unwrap();

    let rows = db2
        .query(&format!("SELECT name FROM spans WHERE span_id = '{sid_hex}'"))
        .unwrap()
        .rows;
    assert!(
        rows.is_empty(),
        "reopened co-located Multi-Raft store must replay uncheckpointed level-2 tombstone and reject stale v1: {rows:?}"
    );
    node2.stop();
}

/// Regression: `/api/v1/internal/shard/import` (`import_stored_spans`) must (a) consult existing
/// durable LWW tombstones so a stale imported row cannot resurrect a deleted key after compaction,
/// and (b) persist imported delete tombstones into the durable store so they survive compaction
/// and restart on a standalone durable store.
#[test]
fn shard_import_honors_and_persists_durable_lww_tombstones() {
    let tmp = TempDirGuard::new("shard_import_durable_lww");
    let db_dir = tmp.path().join("db");
    let open_db = || {
        let mut cfg = DbConfig::new(&db_dir);
        cfg.async_secondary_indexing = false;
        cfg.auto_sketch_embeddings = false;
        TrajectDb::open(cfg).expect("open db")
    };

    let post_import = |db: &TrajectDb, spans: &[Span]| {
        let mut root = BTreeMap::new();
        root.insert(
            "spans".into(),
            JsonValue::Array(spans.iter().map(Span::to_internal_json).collect()),
        );
        let body = JsonValue::Object(root).to_canonical_string().into_bytes();
        let req = HttpRequest {
            method: "POST".into(),
            path: "/api/v1/internal/shard/import".into(),
            query: String::new(),
            headers: HashMap::new(),
            body,
        };
        let resp = handle_request(db, &req);
        assert!(
            resp.status == 200 || resp.status == 201,
            "shard/import must succeed (got {}): {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
    };

    let tid_a = TraceId::new_random();
    let sid_a = SpanId::new_random();
    let sid_a_hex = sid_a.to_hex();
    let tid_b = TraceId::new_random();
    let sid_b = SpanId::new_random();
    let sid_b_hex = sid_b.to_hex();

    {
        let db = open_db();
        // (a) Delete key A at v2 via normal LWW ingest, flush & compact away the tombstone row,
        //     then import a stale v1 live row via `/api/v1/internal/shard/import` -> MUST NOT resurrect!
        db.ingest_spans_lww(vec![mk_span(tid_a, sid_a, "u1", "a_v1", None, 1_000, Some(1), None)])
            .unwrap();
        db.flush().unwrap();
        db.ingest_spans_lww(vec![mk_span(
            tid_a,
            sid_a,
            "u1",
            "a_del",
            None,
            1_500,
            Some(2),
            Some(1),
        )])
        .unwrap();
        db.flush().unwrap();
        let _ = db.compact().unwrap();

        let stale_import_a = mk_span(tid_a, sid_a, "u1", "a_resurrect", None, 2_000, Some(1), None);
        post_import(&db, &[stale_import_a]);
        let rows_a = db
            .query(&format!("SELECT name FROM spans WHERE span_id = '{sid_a_hex}'"))
            .unwrap()
            .rows;
        assert!(
            rows_a.is_empty(),
            "shard/import with stale v1 must not resurrect key deleted in durable store: {rows_a:?}"
        );

        // (b) Import a v3 delete for key B via `/api/v1/internal/shard/import`, flush & compact
        //     away the tombstone row, then drop & reopen -> durable fence must survive!
        let del_import_b = mk_span(
            tid_b,
            sid_b,
            "u1",
            "b_del",
            None,
            2_500,
            Some(3),
            Some(1),
        );
        post_import(&db, &[del_import_b]);
        db.flush().unwrap();
        let _ = db.compact().unwrap();
        drop(db);
    }

    let db2 = open_db();
    let stale_b = mk_span(tid_b, sid_b, "u1", "b_stale_v2", None, 3_000, Some(2), None);
    db2.ingest_spans_lww(vec![stale_b.clone()]).unwrap();
    post_import(&db2, &[stale_b]);
    let rows_b = db2
        .query(&format!("SELECT name FROM spans WHERE span_id = '{sid_b_hex}'"))
        .unwrap()
        .rows;
    assert!(
        rows_b.is_empty(),
        "imported delete must persist in durable tombstone store across compaction and restart: {rows_b:?}"
    );
}

/// Regression: `VACUUM` secondary-index rebuild must assign the same deterministic synthetic
/// `SpanId` to span-less `MediaAsset`, `ComputerAction`, and `VoiceTurn` records as live ingest
/// and `secondary_ids_for_purge_keys`, so subsequent `delete_user_data` prunes all erased
/// multimodal entries from both BM25 and HNSW (and keeps them absent across restart).
#[test]
fn vacuum_rebuild_then_user_erasure_prunes_spanless_multimodal_bm25_and_hnsw() {
    use trajectdb::multimodal::{ComputerAction, ComputerActionType, VoiceTurn};

    let tmp = TempDirGuard::new("vac_erasure_spanless_mm");
    let open_at = |p: &Path| {
        let mut cfg = DbConfig::new(p);
        cfg.vector_dim = 16;
        cfg.auto_sketch_embeddings = true;
        cfg.async_secondary_indexing = false;
        TrajectDb::open(cfg).unwrap()
    };

    let t_erase = TraceId::new_random();
    let t_keep = TraceId::new_random();
    let t_erase_hex = t_erase.to_hex();
    let t_keep_hex = t_keep.to_hex();

    let erase_media_tok = "erasedmediavacuum99";
    let erase_action_tok = "erasedactionvacuum99";
    let erase_voice_tok = "erasedvoicevacuum99";
    let keep_media_tok = "keptmediavacuum99";
    let keep_action_tok = "keptactionvacuum99";
    let keep_voice_tok = "keptvoicevacuum99";

    let mut erase_voice_emb = vec![0.0f32; 16];
    erase_voice_emb[0] = 1.0;
    let mut keep_voice_emb = vec![0.0f32; 16];
    keep_voice_emb[1] = 1.0;

    let mk_media = |id: &str, tid: TraceId, user: &str, tok: &str| MediaAsset {
        asset_id: id.into(),
        trace_id: tid,
        span_id: None,
        user_id: user.into(),
        step_index: 0,
        timestamp_ns: 1_500,
        modality: MediaModality::Screenshot,
        mime_type: "image/png".into(),
        blob_hash: Hash256::ZERO,
        byte_len: 0,
        width: Some(16),
        height: Some(16),
        duration_ms: None,
        sample_rate_hz: None,
        fps: None,
        codec: "png".into(),
        transcript: tok.into(),
        caption: String::new(),
        storage_tier: "HOT".into(),
        attributes: BTreeMap::new(),
    };
    let mk_action = |id: &str, tid: TraceId, user: &str, tok: &str| ComputerAction {
        action_id: id.into(),
        trace_id: tid,
        span_id: None,
        user_id: user.into(),
        step_index: 1,
        timestamp_ns: 1_600,
        action_type: ComputerActionType::TypeText,
        x: None,
        y: None,
        end_x: None,
        end_y: None,
        button: String::new(),
        text_input: tok.into(),
        key_combo: String::new(),
        scroll_dx: 0,
        scroll_dy: 0,
        target_selector: String::new(),
        app_name: "browser".into(),
        window_title: String::new(),
        url: String::new(),
        viewport_w: None,
        viewport_h: None,
        before_media_id: None,
        after_media_id: None,
        audio_media_id: None,
        latency_ms: 1.0,
        succeeded: true,
        attributes: BTreeMap::new(),
    };
    let mk_voice = |id: &str, tid: TraceId, user: &str, tok: &str, emb: Vec<f32>| VoiceTurn {
        turn_id: id.into(),
        trace_id: tid,
        span_id: None,
        user_id: user.into(),
        turn_index: 0,
        spoken_text: tok.into(),
        embedding: Some(emb),
        ..VoiceTurn::default()
    };

    let erase_media = mk_media("asset_erase_vac", t_erase, "u_erase", erase_media_tok);
    let keep_media = mk_media("asset_keep_vac", t_keep, "u_keep", keep_media_tok);
    let erase_action = mk_action("act_erase_vac", t_erase, "u_erase", erase_action_tok);
    let keep_action = mk_action("act_keep_vac", t_keep, "u_keep", keep_action_tok);
    let erase_voice = mk_voice(
        "vt_erase_vac",
        t_erase,
        "u_erase",
        erase_voice_tok,
        erase_voice_emb.clone(),
    );
    let keep_voice = mk_voice(
        "vt_keep_vac",
        t_keep,
        "u_keep",
        keep_voice_tok,
        keep_voice_emb.clone(),
    );

    let erase_media_sketch = embed_text_sketch(&erase_media.searchable_text(), 16);
    let keep_media_sketch = embed_text_sketch(&keep_media.searchable_text(), 16);
    let erase_action_sketch = embed_text_sketch(&erase_action.searchable_text(), 16);
    let keep_action_sketch = embed_text_sketch(&keep_action.searchable_text(), 16);

    let vec_hit_traces = |db: &TrajectDb, v: &[f32]| -> Vec<String> {
        let q_body = format!(
            r#"{{"vector":{},"k":10}}"#,
            JsonValue::Array(v.iter().map(|&x| JsonValue::Float(x as f64)).collect())
                .to_canonical_string()
        );
        let (st, txt, j) = post_json(db, "/api/v1/vectors/search", &q_body);
        assert_eq!(st, 200, "{txt}");
        j.get("hits")
            .and_then(|h| h.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|h| {
                        h.get("trace_id")
                            .and_then(|s| s.as_str())
                            .map(str::to_string)
                    })
                    .collect()
            })
            .unwrap_or_default()
    };

    let assert_erased_absent_and_kept_present = |db: &TrajectDb, phase: &str| {
        for tok in [erase_media_tok, erase_action_tok, erase_voice_tok] {
            let hits = db.search_fulltext(tok, 10).unwrap();
            assert!(
                hits.is_empty(),
                "{phase}: erased multimodal token {tok} must be absent from BM25: {hits:?}"
            );
        }
        for (label, qv) in [
            ("media_sketch", erase_media_sketch.as_slice()),
            ("action_sketch", erase_action_sketch.as_slice()),
            ("voice_emb", erase_voice_emb.as_slice()),
        ] {
            let traces = vec_hit_traces(db, qv);
            assert!(
                !traces.contains(&t_erase_hex),
                "{phase}: erased {label} trace must be absent from HNSW: {traces:?}"
            );
        }

        for tok in [keep_media_tok, keep_action_tok, keep_voice_tok] {
            let hits = db.search_fulltext(tok, 10).unwrap();
            assert!(
                hits.iter().any(|h| h.doc_ref.trace_id == t_keep),
                "{phase}: kept multimodal token {tok} must stay searchable in BM25: {hits:?}"
            );
        }
        for (label, qv) in [
            ("media_sketch", keep_media_sketch.as_slice()),
            ("action_sketch", keep_action_sketch.as_slice()),
            ("voice_emb", keep_voice_emb.as_slice()),
        ] {
            let traces = vec_hit_traces(db, qv);
            assert!(
                traces.contains(&t_keep_hex),
                "{phase}: kept {label} trace must stay searchable in HNSW: {traces:?}"
            );
        }
    };

    {
        let db = open_at(tmp.path());
        db.ingest_spans(vec![
            mk_span(t_erase, SpanId::new_random(), "u_erase", "erase_owner", None, 1_000, None, None),
            mk_span(t_keep, SpanId::new_random(), "u_keep", "keep_owner", None, 2_000, None, None),
        ])
        .unwrap();
        db.put_media_blob(b"erase_png", erase_media).unwrap();
        db.put_media_blob(b"keep_png", keep_media).unwrap();
        db.put_computer_action(erase_action).unwrap();
        db.put_computer_action(keep_action).unwrap();
        db.put_voice_turn(erase_voice).unwrap();
        db.put_voice_turn(keep_voice).unwrap();
        db.flush().unwrap();

        // Rebuild secondary indexes via VACUUM (exercises `secondary_rebuild::Sources::add_linked_text`).
        db.vacuum().unwrap();

        // Sanity check: all 3 span-less multimodal records for `u_erase` are indexed before erasure.
        for tok in [erase_media_tok, erase_action_tok, erase_voice_tok] {
            let hits = db.search_fulltext(tok, 10).unwrap();
            assert!(
                hits.iter().any(|h| h.doc_ref.trace_id == t_erase),
                "pre-erasure BM25 must find {tok} after VACUUM: {hits:?}"
            );
        }
        for (label, qv) in [
            ("media_sketch", erase_media_sketch.as_slice()),
            ("action_sketch", erase_action_sketch.as_slice()),
            ("voice_emb", erase_voice_emb.as_slice()),
        ] {
            let traces = vec_hit_traces(&db, qv);
            assert!(
                traces.contains(&t_erase_hex),
                "pre-erasure HNSW must find {label} after VACUUM: {traces:?}"
            );
        }

        // Erase `u_erase` and verify immediate BM25 + HNSW removal before restart.
        db.delete_user_data("u_erase").unwrap();
        assert_erased_absent_and_kept_present(&db, "post-erasure before restart");
    }

    // Reopen from disk without a second VACUUM: erased records must stay absent in BM25 + HNSW.
    let db2 = open_at(tmp.path());
    assert_erased_absent_and_kept_present(&db2, "after restart");
}

/// Regression: A persisted secondary index written by an earlier release (or pre-fix `VACUUM`)
/// lacks `indexes/multimodal_synth_ids.version` and may hold span-less multimodal records under
/// legacy random `SpanId`s (even when `vectors.thnsw` is empty or carries a current
/// `sketch_input.version`). `delete_user_data` must detect the missing stamp, fall back once to a
/// full secondary rebuild so legacy random-ID entries are purged from both BM25 and HNSW, and
/// write the stamp upon completion.
#[test]
fn legacy_unstamped_random_id_multimodal_index_falls_back_on_user_erasure_and_stamps() {
    use trajectdb::storage::fulltext::FullTextIndex;
    use trajectdb::storage::ivf_vector::IvfVectorIndex;
    use trajectdb::storage::vector::HnswIndex;

    for with_vectors in [false, true] {
        let tmp = TempDirGuard::new(if with_vectors {
            "legacy_mm_erasure_with_vec"
        } else {
            "legacy_mm_erasure_empty_vec"
        });
        let open_at = |p: &Path| {
            let mut cfg = DbConfig::new(p);
            cfg.vector_dim = 16;
            cfg.auto_sketch_embeddings = with_vectors;
            cfg.async_secondary_indexing = false;
            TrajectDb::open(cfg).unwrap()
        };

        let t_erase = TraceId::new_random();
        let t_keep = TraceId::new_random();
        let t_erase_hex = t_erase.to_hex();
        let t_keep_hex = t_keep.to_hex();

        let erase_tok = "legacymediarebuildtok99";
        let keep_tok = "legacykeptmediatok99";
        let legacy_only_tok = "legacyrandomidghosttok99";

        let mut legacy_vec = vec![0.0f32; 16];
        legacy_vec[0] = 1.0;

        let mk_media = |id: &str, tid: TraceId, user: &str, tok: &str| MediaAsset {
            asset_id: id.into(),
            trace_id: tid,
            span_id: None,
            user_id: user.into(),
            step_index: 0,
            timestamp_ns: 1_500,
            modality: MediaModality::Screenshot,
            mime_type: "image/png".into(),
            blob_hash: Hash256::ZERO,
            byte_len: 0,
            width: Some(16),
            height: Some(16),
            duration_ms: None,
            sample_rate_hz: None,
            fps: None,
            codec: "png".into(),
            transcript: tok.into(),
            caption: String::new(),
            storage_tier: "HOT".into(),
            attributes: BTreeMap::new(),
        };

        let keep_media = mk_media("legacy_keep", t_keep, "u_keep", keep_tok);
        let keep_sketch = embed_text_sketch(&keep_media.searchable_text(), 16);

        // 1. Seed a normal flushed DB.
        {
            let db = open_at(tmp.path());
            db.ingest_spans(vec![
                mk_span(t_erase, SpanId::new_random(), "u_erase", "erase_owner", None, 1_000, None, None),
                mk_span(t_keep, SpanId::new_random(), "u_keep", "keep_owner", None, 2_000, None, None),
            ])
            .unwrap();
            db.put_media_blob(b"erase_bytes", mk_media("legacy_erase", t_erase, "u_erase", erase_tok))
                .unwrap();
            db.put_media_blob(b"keep_bytes", keep_media).unwrap();
            db.flush().unwrap();
        }

        // 2. Inject a legacy random-SpanId multimodal entry directly into persisted `fulltext.tidx`
        //    (and `vectors.thnsw` when `with_vectors`), remove `multimodal_synth_ids.version`, and
        //    keep `sketch_input.version` matching `vectors.thnsw` so open() does NOT trigger a
        //    sketch-version rebuild.
        let idx_dir = tmp.path().join("indexes");
        let tidx_path = idx_dir.join("fulltext.tidx");
        let thnsw_path = idx_dir.join("vectors.thnsw");
        let stamp_path = idx_dir.join("multimodal_synth_ids.version");
        let sketch_stamp_path = idx_dir.join("sketch_input.version");
        assert!(
            stamp_path.exists(),
            "with_vectors={with_vectors}: flush must write multimodal_synth_ids.version"
        );

        let random_legacy_sid = SpanId::new_random();
        let mut ft = FullTextIndex::load(&tidx_path).unwrap();
        ft.append_to_document(t_erase, random_legacy_sid, &[legacy_only_tok], &[]);
        ft.save(&tidx_path).unwrap();

        if with_vectors {
            let mut hnsw = HnswIndex::load(&thnsw_path).unwrap();
            hnsw.insert(t_erase, random_legacy_sid, &legacy_vec);
            hnsw.save(&thnsw_path).unwrap();
            let fp = IvfVectorIndex::file_fingerprint(&thnsw_path).unwrap();
            fs::write(
                &sketch_stamp_path,
                format!("2 {}\n", Hash256(fp).to_hex()),
            )
            .unwrap();
        }
        fs::remove_file(&stamp_path).unwrap();

        let vec_hit_traces = |db: &TrajectDb, v: &[f32]| -> Vec<String> {
            let q_body = format!(
                r#"{{"vector":{},"k":10}}"#,
                JsonValue::Array(v.iter().map(|&x| JsonValue::Float(x as f64)).collect())
                    .to_canonical_string()
            );
            let (st, txt, j) = post_json(db, "/api/v1/vectors/search", &q_body);
            assert_eq!(st, 200, "{txt}");
            j.get("hits")
                .and_then(|h| h.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|h| {
                            h.get("trace_id")
                                .and_then(|s| s.as_str())
                                .map(str::to_string)
                        })
                        .collect()
                })
                .unwrap_or_default()
        };

        // 3. Reopen legacy-unstamped store and erase `u_erase`.
        {
            let db = open_at(tmp.path());
            if with_vectors {
                let q_body = format!(
                    r#"{{"vector":{},"k":10}}"#,
                    JsonValue::Array(
                        legacy_vec
                            .iter()
                            .map(|&x| JsonValue::Float(x as f64))
                            .collect()
                    )
                    .to_canonical_string()
                );
                let (st, txt, j) = post_json(&db, "/api/v1/vectors/search", &q_body);
                assert_eq!(st, 200, "{txt}");
                assert!(
                    hit_span_ids(&j).contains(&random_legacy_sid.to_hex()),
                    "pre-erasure HNSW must load injected legacy random-ID span {}: {txt}",
                    random_legacy_sid.to_hex()
                );
            }
            assert!(
                !FullTextIndex::load(&tidx_path)
                    .unwrap()
                    .search(legacy_only_tok, 10)
                    .is_empty(),
                "pre-erasure persisted fulltext.tidx must contain injected legacy random-ID doc"
            );

            db.delete_user_data("u_erase").unwrap();

            assert!(
                stamp_path.exists(),
                "with_vectors={with_vectors}: fallback rebuild on delete_user_data must write multimodal_synth_ids.version"
            );
            for tok in [erase_tok, legacy_only_tok] {
                let hits = db.search_fulltext(tok, 10).unwrap();
                assert!(
                    hits.is_empty(),
                    "with_vectors={with_vectors}: erased token {tok} must be absent from BM25: {hits:?}"
                );
                let disk_hits = FullTextIndex::load(&tidx_path).unwrap().search(tok, 10);
                assert!(
                    disk_hits.is_empty(),
                    "with_vectors={with_vectors}: erased token {tok} must be absent from persisted fulltext.tidx: {disk_hits:?}"
                );
            }
            if with_vectors {
                let traces = vec_hit_traces(&db, &legacy_vec);
                assert!(
                    !traces.contains(&t_erase_hex),
                    "legacy random-ID vector must be absent from HNSW after erasure: {traces:?}"
                );
                let keep_traces = vec_hit_traces(&db, &keep_sketch);
                assert!(
                    keep_traces.contains(&t_keep_hex),
                    "kept user sketch must remain searchable in HNSW: {keep_traces:?}"
                );
            }
            let keep_hits = db.search_fulltext(keep_tok, 10).unwrap();
            assert!(
                keep_hits.iter().any(|h| h.doc_ref.trace_id == t_keep),
                "with_vectors={with_vectors}: kept user media token must stay searchable in BM25: {keep_hits:?}"
            );
        }

        // 4. Reopen again: stamp persists and erased legacy entries stay absent.
        let db2 = open_at(tmp.path());
        for tok in [erase_tok, legacy_only_tok] {
            assert!(
                db2.search_fulltext(tok, 10).unwrap().is_empty(),
                "with_vectors={with_vectors}: erased token {tok} must stay absent after restart"
            );
        }
        if with_vectors {
            let traces = vec_hit_traces(&db2, &legacy_vec);
            assert!(
                !traces.contains(&t_erase_hex),
                "legacy random-ID vector must stay absent from HNSW after restart: {traces:?}"
            );
        }
        assert!(
            db2.search_fulltext(keep_tok, 10)
                .unwrap()
                .iter()
                .any(|h| h.doc_ref.trace_id == t_keep),
            "with_vectors={with_vectors}: kept user token must stay searchable after restart"
        );
    }
}

/// Regression: Span-only trace pruning (`purge_trace_spans_only` / `purge_trace_spans_batch`)
/// removes the pruned spans from BM25 and HNSW while keeping surviving `eval_lsm` `MediaAsset`,
/// `ComputerAction`, `VoiceTurn`, and `MediaTrack` chunk records searchable in both BM25 and HNSW.
#[test]
fn purge_trace_spans_only_preserves_surviving_multimodal_bm25_and_hnsw() {
    use trajectdb::multimodal::{ComputerAction, ComputerActionType, MediaTrack, VoiceTurn};

    let tmp = TempDirGuard::new("purge_spans_only_keep_mm");
    let open_at = |p: &Path| {
        let mut cfg = DbConfig::new(p);
        cfg.vector_dim = 16;
        cfg.auto_sketch_embeddings = true;
        cfg.async_secondary_indexing = false;
        TrajectDb::open(cfg).unwrap()
    };

    let tid = TraceId::new_random();
    let tid_hex = tid.to_hex();
    let sid_bare = SpanId::new_random();
    let sid_bare_hex = sid_bare.to_hex();
    let sid_linked = SpanId::new_random();

    let span_bare_tok = "purgespanbaretok99";
    let span_linked_tok = "purgespanlinkedtok99";
    let media_tok = "purgespanmediatok99";
    let action_tok = "purgespanactiontok99";
    let voice_tok = "purgespanvoicetok99";
    let chunk_tok = "purgespanchunktok99";

    let mut span_bare_emb = vec![0.0f32; 16];
    span_bare_emb[0] = 1.0;
    let mut voice_emb = vec![0.0f32; 16];
    voice_emb[1] = 1.0;
    let mut chunk_emb = vec![0.0f32; 16];
    chunk_emb[2] = 1.0;

    let media = MediaAsset {
        asset_id: "asset_spanonly_keep".into(),
        trace_id: tid,
        span_id: None,
        user_id: "u1".into(),
        step_index: 0,
        timestamp_ns: 1_500,
        modality: MediaModality::Screenshot,
        mime_type: "image/png".into(),
        blob_hash: Hash256::ZERO,
        byte_len: 0,
        width: Some(16),
        height: Some(16),
        duration_ms: None,
        sample_rate_hz: None,
        fps: None,
        codec: "png".into(),
        transcript: media_tok.into(),
        caption: String::new(),
        storage_tier: "HOT".into(),
        attributes: BTreeMap::new(),
    };
    let action = ComputerAction {
        action_id: "act_spanonly_keep".into(),
        trace_id: tid,
        span_id: Some(sid_linked),
        user_id: "u1".into(),
        step_index: 1,
        timestamp_ns: 1_600,
        action_type: ComputerActionType::TypeText,
        x: None,
        y: None,
        end_x: None,
        end_y: None,
        button: String::new(),
        text_input: action_tok.into(),
        key_combo: String::new(),
        scroll_dx: 0,
        scroll_dy: 0,
        target_selector: String::new(),
        app_name: "browser".into(),
        window_title: String::new(),
        url: String::new(),
        viewport_w: None,
        viewport_h: None,
        before_media_id: None,
        after_media_id: None,
        audio_media_id: None,
        latency_ms: 1.0,
        succeeded: true,
        attributes: BTreeMap::new(),
    };
    let voice = VoiceTurn {
        turn_id: "vt_spanonly_keep".into(),
        trace_id: tid,
        span_id: None,
        user_id: "u1".into(),
        turn_index: 0,
        spoken_text: voice_tok.into(),
        embedding: Some(voice_emb.clone()),
        ..VoiceTurn::default()
    };

    let media_sketch = embed_text_sketch(&media.searchable_text(), 16);
    let action_sketch = embed_text_sketch(&action.searchable_text(), 16);

    let vec_hits = |db: &TrajectDb, v: &[f32]| -> (Vec<String>, Vec<String>) {
        let q_body = format!(
            r#"{{"vector":{},"k":10}}"#,
            JsonValue::Array(v.iter().map(|&x| JsonValue::Float(x as f64)).collect())
                .to_canonical_string()
        );
        let (st, txt, j) = post_json(db, "/api/v1/vectors/search", &q_body);
        assert_eq!(st, 200, "{txt}");
        let traces = j
            .get("hits")
            .and_then(|h| h.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|h| h.get("trace_id").and_then(|s| s.as_str()).map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        (traces, hit_span_ids(&j))
    };

    let top1_span_id = |db: &TrajectDb, v: &[f32]| -> Option<String> {
        let q_body = format!(
            r#"{{"vector":{},"k":1}}"#,
            JsonValue::Array(v.iter().map(|&x| JsonValue::Float(x as f64)).collect())
                .to_canonical_string()
        );
        let (st, txt, j) = post_json(db, "/api/v1/vectors/search", &q_body);
        assert_eq!(st, 200, "{txt}");
        hit_span_ids(&j).into_iter().next()
    };

    let mut expected_sids: Vec<(&str, Vec<f32>, String)> = Vec::new();
    {
        let db = open_at(tmp.path());
        let mut sp_bare = mk_span(
            tid,
            sid_bare,
            "u1",
            span_bare_tok,
            Some(span_bare_emb.clone()),
            1_000,
            None,
            None,
        );
        sp_bare.output_text = span_bare_tok.into();
        let mut sp_linked = mk_span(tid, sid_linked, "u1", span_linked_tok, None, 1_100, None, None);
        sp_linked.output_text = span_linked_tok.into();
        db.ingest_spans(vec![sp_bare, sp_linked]).unwrap();
        db.put_media_blob(b"png", media).unwrap();
        db.put_computer_action(action).unwrap();
        db.put_voice_turn(voice).unwrap();
        let track = MediaTrack::from_json(
            &json::parse(&format!(
                r#"{{"track_id":"trk_spanonly","user_id":"u1","trace_id":"{}","start_ns":1700}}"#,
                tid_hex
            ))
            .unwrap(),
        )
        .unwrap();
        db.create_media_track(track).unwrap();
        db.append_media_chunk(
            "trk_spanonly",
            0,
            1_000,
            b"\x01\x02\x03\x04",
            Some(chunk_tok),
            Some(&chunk_emb),
        )
        .unwrap();
        db.flush().unwrap();

        for (label, qv) in [
            ("media_sketch", media_sketch.clone()),
            ("action_sketch", action_sketch.clone()),
            ("voice_emb", voice_emb.clone()),
            ("chunk_emb", chunk_emb.clone()),
        ] {
            let sid = top1_span_id(&db, &qv)
                .unwrap_or_else(|| panic!("pre-purge top-1 HNSW missing for {label}"));
            assert_ne!(sid, sid_bare_hex, "{label} must not collide with bare span");
            expected_sids.push((label, qv, sid));
        }

        let purged = db.purge_trace_spans_only(&tid).unwrap();
        assert_eq!(purged, 2);

        let assert_state = |db: &TrajectDb, phase: &str| {
            for span_tok in [span_bare_tok, span_linked_tok] {
                let hits = db.search_fulltext(span_tok, 10).unwrap();
                assert!(
                    hits.is_empty(),
                    "{phase}: pruned span token {span_tok} must be absent from BM25: {hits:?}"
                );
            }
            let (_, bare_sids) = vec_hits(db, &span_bare_emb);
            assert!(
                !bare_sids.contains(&sid_bare_hex),
                "{phase}: pruned bare span must be absent from HNSW: {bare_sids:?}"
            );

            for mm_tok in [media_tok, action_tok, voice_tok, chunk_tok] {
                let hits = db.search_fulltext(mm_tok, 10).unwrap();
                assert!(
                    hits.iter().any(|h| h.doc_ref.trace_id == tid),
                    "{phase}: surviving multimodal token {mm_tok} must stay searchable in BM25: {hits:?}"
                );
            }
            for (label, qv, expect_sid) in &expected_sids {
                assert_eq!(
                    top1_span_id(db, qv).as_deref(),
                    Some(expect_sid.as_str()),
                    "{phase}: surviving {label} must remain top-1 in HNSW with exact span_id {expect_sid}"
                );
            }
        };

        assert_state(&db, "immediately after purge_trace_spans_only");
        db.flush().unwrap();
    }

    let db2 = open_at(tmp.path());
    for span_tok in [span_bare_tok, span_linked_tok] {
        assert!(
            db2.search_fulltext(span_tok, 10).unwrap().is_empty(),
            "after reopen: pruned span token {span_tok} must stay absent from BM25"
        );
    }
    let (_, bare_sids) = vec_hits(&db2, &span_bare_emb);
    assert!(
        !bare_sids.contains(&sid_bare_hex),
        "after reopen: pruned bare span must stay absent from HNSW: {bare_sids:?}"
    );
    for mm_tok in [media_tok, action_tok, voice_tok, chunk_tok] {
        let hits = db2.search_fulltext(mm_tok, 10).unwrap();
        assert!(
            hits.iter().any(|h| h.doc_ref.trace_id == tid),
            "after reopen: surviving multimodal token {mm_tok} must stay searchable in BM25: {hits:?}"
        );
    }
    for (label, qv, expect_sid) in &expected_sids {
        assert_eq!(
            top1_span_id(&db2, qv).as_deref(),
            Some(expect_sid.as_str()),
            "after reopen: surviving {label} must remain top-1 in HNSW with exact span_id {expect_sid}"
        );
    }
}

/// Regression: `DELETE FROM spans WHERE ...` (both trace-filtered and ID-filtered) removes only
/// the deleted spans from BM25 and HNSW while keeping surviving span-linked and span-less
/// `eval_lsm` `MediaAsset`, `ComputerAction`, `VoiceTurn`, and `MediaTrack` chunk entries
/// searchable in both BM25 and HNSW.
#[test]
fn delete_from_spans_where_preserves_surviving_multimodal_bm25_and_hnsw() {
    use trajectdb::multimodal::{ComputerAction, ComputerActionType, MediaTrack, VoiceTurn};

    let tmp = TempDirGuard::new("del_spans_where_keep_mm");
    let open_at = |p: &Path| {
        let mut cfg = DbConfig::new(p);
        cfg.vector_dim = 16;
        cfg.auto_sketch_embeddings = true;
        cfg.async_secondary_indexing = false;
        TrajectDb::open(cfg).unwrap()
    };

    // Variant A: trace-filtered `DELETE FROM spans WHERE trace_id = ...`
    let t_trace = TraceId::new_random();
    let t_trace_hex = t_trace.to_hex();
    let s_trace_bare = SpanId::new_random();
    let s_trace_bare_hex = s_trace_bare.to_hex();
    let s_trace_linked = SpanId::new_random();

    // Variant B: ID-filtered `DELETE FROM spans WHERE user_id = ...`
    let t_id = TraceId::new_random();
    let s_id_media = SpanId::new_random();
    let s_id_voice = SpanId::new_random();
    let s_id_bare = SpanId::new_random();
    let s_id_bare_hex = s_id_bare.to_hex();

    let mut emb_t_bare = vec![0.0f32; 16];
    emb_t_bare[0] = 1.0;
    let mut emb_t_voice = vec![0.0f32; 16];
    emb_t_voice[1] = 1.0;
    let mut emb_t_chunk = vec![0.0f32; 16];
    emb_t_chunk[2] = 1.0;
    let mut emb_id_bare = vec![0.0f32; 16];
    emb_id_bare[3] = 1.0;
    let mut emb_id_voice = vec![0.0f32; 16];
    emb_id_voice[4] = 1.0;

    let mk_media = |id: &str, tid: TraceId, sid: Option<SpanId>, tok: &str| MediaAsset {
        asset_id: id.into(),
        trace_id: tid,
        span_id: sid,
        user_id: "u_keep".into(),
        step_index: 0,
        timestamp_ns: 1_500,
        modality: MediaModality::Screenshot,
        mime_type: "image/png".into(),
        blob_hash: Hash256::ZERO,
        byte_len: 0,
        width: Some(16),
        height: Some(16),
        duration_ms: None,
        sample_rate_hz: None,
        fps: None,
        codec: "png".into(),
        transcript: tok.into(),
        caption: String::new(),
        storage_tier: "HOT".into(),
        attributes: BTreeMap::new(),
    };
    let mk_action = |id: &str, tid: TraceId, sid: Option<SpanId>, tok: &str| ComputerAction {
        action_id: id.into(),
        trace_id: tid,
        span_id: sid,
        user_id: "u_keep".into(),
        step_index: 1,
        timestamp_ns: 1_600,
        action_type: ComputerActionType::TypeText,
        x: None,
        y: None,
        end_x: None,
        end_y: None,
        button: String::new(),
        text_input: tok.into(),
        key_combo: String::new(),
        scroll_dx: 0,
        scroll_dy: 0,
        target_selector: String::new(),
        app_name: "browser".into(),
        window_title: String::new(),
        url: String::new(),
        viewport_w: None,
        viewport_h: None,
        before_media_id: None,
        after_media_id: None,
        audio_media_id: None,
        latency_ms: 1.0,
        succeeded: true,
        attributes: BTreeMap::new(),
    };
    let mk_voice = |id: &str, tid: TraceId, sid: Option<SpanId>, tok: &str, emb: Vec<f32>| VoiceTurn {
        turn_id: id.into(),
        trace_id: tid,
        span_id: sid,
        user_id: "u_keep".into(),
        turn_index: 0,
        spoken_text: tok.into(),
        embedding: Some(emb),
        ..VoiceTurn::default()
    };

    let t_media = mk_media("ds_t_media", t_trace, None, "deltracemediatok99");
    let t_action = mk_action("ds_t_act", t_trace, Some(s_trace_linked), "deltraceactiontok99");
    let t_voice = mk_voice(
        "ds_t_vt",
        t_trace,
        None,
        "deltracevoicetok99",
        emb_t_voice.clone(),
    );
    let id_media = mk_media("ds_id_media", t_id, Some(s_id_media), "delidlinkedmediatok99");
    let id_action = mk_action("ds_id_act", t_id, None, "delidspanlessactiontok99");
    let id_voice = mk_voice(
        "ds_id_vt",
        t_id,
        Some(s_id_voice),
        "delidlinkedvoicetok99",
        emb_id_voice.clone(),
    );

    let t_media_sketch = embed_text_sketch(&t_media.searchable_text(), 16);
    let t_action_sketch = embed_text_sketch(&t_action.searchable_text(), 16);
    let id_media_sketch = embed_text_sketch(&id_media.searchable_text(), 16);
    let id_action_sketch = embed_text_sketch(&id_action.searchable_text(), 16);

    let vec_hits = |db: &TrajectDb, v: &[f32]| -> (Vec<String>, Vec<String>) {
        let q_body = format!(
            r#"{{"vector":{},"k":10}}"#,
            JsonValue::Array(v.iter().map(|&x| JsonValue::Float(x as f64)).collect())
                .to_canonical_string()
        );
        let (st, txt, j) = post_json(db, "/api/v1/vectors/search", &q_body);
        assert_eq!(st, 200, "{txt}");
        let traces = j
            .get("hits")
            .and_then(|h| h.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|h| h.get("trace_id").and_then(|s| s.as_str()).map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        (traces, hit_span_ids(&j))
    };

    let top1_span_id = |db: &TrajectDb, v: &[f32]| -> Option<String> {
        let q_body = format!(
            r#"{{"vector":{},"k":1}}"#,
            JsonValue::Array(v.iter().map(|&x| JsonValue::Float(x as f64)).collect())
                .to_canonical_string()
        );
        let (st, txt, j) = post_json(db, "/api/v1/vectors/search", &q_body);
        assert_eq!(st, 200, "{txt}");
        hit_span_ids(&j).into_iter().next()
    };

    let mut expected_sids: Vec<(&str, Vec<f32>, String)> = Vec::new();
    {
        let db = open_at(tmp.path());
        let mk_txt_span = |tid, sid, user: &str, tok: &str, emb: Option<Vec<f32>>, ts| {
            let mut sp = mk_span(tid, sid, user, tok, emb, ts, None, None);
            sp.output_text = tok.into();
            sp
        };
        db.ingest_spans(vec![
            mk_txt_span(t_trace, s_trace_bare, "u_trace", "deltracespanbare99", Some(emb_t_bare.clone()), 1_000),
            mk_txt_span(t_trace, s_trace_linked, "u_trace", "deltracespanlinked99", None, 1_100),
            mk_txt_span(t_id, s_id_media, "del_spans_user", "delidspanmedia99", None, 1_200),
            mk_txt_span(t_id, s_id_voice, "del_spans_user", "delidspanvoice99", None, 1_300),
            mk_txt_span(t_id, s_id_bare, "del_spans_user", "delidspanbare99", Some(emb_id_bare.clone()), 1_400),
        ])
        .unwrap();
        db.put_media_blob(b"t_png", t_media).unwrap();
        db.put_computer_action(t_action).unwrap();
        db.put_voice_turn(t_voice).unwrap();
        let track = MediaTrack::from_json(
            &json::parse(&format!(
                r#"{{"track_id":"trk_deltrace","user_id":"u_keep","trace_id":"{}","start_ns":1700}}"#,
                t_trace_hex
            ))
            .unwrap(),
        )
        .unwrap();
        db.create_media_track(track).unwrap();
        db.append_media_chunk(
            "trk_deltrace",
            0,
            1_000,
            b"\x05\x06\x07\x08",
            Some("deltracechunktok99"),
            Some(&emb_t_chunk),
        )
        .unwrap();
        db.put_media_blob(b"id_png", id_media).unwrap();
        db.put_computer_action(id_action).unwrap();
        db.put_voice_turn(id_voice).unwrap();
        db.flush().unwrap();

        for (label, qv) in [
            ("t_media_sketch", t_media_sketch.clone()),
            ("t_action_sketch", t_action_sketch.clone()),
            ("t_voice_emb", emb_t_voice.clone()),
            ("t_chunk_emb", emb_t_chunk.clone()),
            ("id_media_sketch", id_media_sketch.clone()),
            ("id_action_sketch", id_action_sketch.clone()),
            ("id_voice_emb", emb_id_voice.clone()),
        ] {
            let sid = top1_span_id(&db, &qv)
                .unwrap_or_else(|| panic!("pre-delete top-1 HNSW missing for {label}"));
            expected_sids.push((label, qv, sid));
        }

        db.query(&format!("DELETE FROM spans WHERE trace_id = '{t_trace_hex}'"))
            .unwrap();
        db.query("DELETE FROM spans WHERE user_id = 'del_spans_user'")
            .unwrap();

        let assert_state = |db: &TrajectDb, phase: &str| {
            for gone_tok in [
                "deltracespanbare99",
                "deltracespanlinked99",
                "delidspanmedia99",
                "delidspanvoice99",
                "delidspanbare99",
            ] {
                let hits = db.search_fulltext(gone_tok, 10).unwrap();
                assert!(
                    hits.is_empty(),
                    "{phase}: deleted span token {gone_tok} must be absent from BM25: {hits:?}"
                );
            }
            let (_, t_bare_sids) = vec_hits(db, &emb_t_bare);
            assert!(
                !t_bare_sids.contains(&s_trace_bare_hex),
                "{phase}: deleted trace bare span must be absent from HNSW: {t_bare_sids:?}"
            );
            let (_, id_bare_sids) = vec_hits(db, &emb_id_bare);
            assert!(
                !id_bare_sids.contains(&s_id_bare_hex),
                "{phase}: deleted id bare span must be absent from HNSW: {id_bare_sids:?}"
            );

            for (tok, expect_tid) in [
                ("deltracemediatok99", t_trace),
                ("deltraceactiontok99", t_trace),
                ("deltracevoicetok99", t_trace),
                ("deltracechunktok99", t_trace),
                ("delidlinkedmediatok99", t_id),
                ("delidspanlessactiontok99", t_id),
                ("delidlinkedvoicetok99", t_id),
            ] {
                let hits = db.search_fulltext(tok, 10).unwrap();
                assert!(
                    hits.iter().any(|h| h.doc_ref.trace_id == expect_tid),
                    "{phase}: surviving multimodal token {tok} must stay searchable in BM25: {hits:?}"
                );
            }
            for (label, qv, expect_sid) in &expected_sids {
                assert_eq!(
                    top1_span_id(db, qv).as_deref(),
                    Some(expect_sid.as_str()),
                    "{phase}: surviving {label} must remain top-1 in HNSW with exact span_id {expect_sid}"
                );
            }
        };

        assert_state(&db, "immediately after DELETE FROM spans");
        db.flush().unwrap();
    }

    let db2 = open_at(tmp.path());
    for gone_tok in [
        "deltracespanbare99",
        "deltracespanlinked99",
        "delidspanmedia99",
        "delidspanvoice99",
        "delidspanbare99",
    ] {
        assert!(
            db2.search_fulltext(gone_tok, 10).unwrap().is_empty(),
            "after reopen: deleted span token {gone_tok} must stay absent from BM25"
        );
    }
    let (_, t_bare_sids) = vec_hits(&db2, &emb_t_bare);
    assert!(!t_bare_sids.contains(&s_trace_bare_hex));
    let (_, id_bare_sids) = vec_hits(&db2, &emb_id_bare);
    assert!(!id_bare_sids.contains(&s_id_bare_hex));
    for (tok, expect_tid) in [
        ("deltracemediatok99", t_trace),
        ("deltraceactiontok99", t_trace),
        ("deltracevoicetok99", t_trace),
        ("deltracechunktok99", t_trace),
        ("delidlinkedmediatok99", t_id),
        ("delidspanlessactiontok99", t_id),
        ("delidlinkedvoicetok99", t_id),
    ] {
        let hits = db2.search_fulltext(tok, 10).unwrap();
        assert!(
            hits.iter().any(|h| h.doc_ref.trace_id == expect_tid),
            "after reopen: surviving multimodal token {tok} must stay searchable in BM25: {hits:?}"
        );
    }
    for (label, qv, expect_sid) in &expected_sids {
        assert_eq!(
            top1_span_id(&db2, qv).as_deref(),
            Some(expect_sid.as_str()),
            "after reopen: surviving {label} must remain top-1 in HNSW with exact span_id {expect_sid}"
        );
    }
}

/// Regression: In `object_store_primary = true` mode, open-time WAL replay of unflushed span-only
/// erasures (`RebalancePruneSpans` from `purge_trace_spans_only` and `SpanDelete` from
/// `DELETE FROM spans WHERE user_id = ...`) must remove the erased spans from loaded BM25/HNSW
/// indexes while re-indexing all surviving `eval_lsm` `MediaAsset`, `ComputerAction`, `VoiceTurn`,
/// and `MediaTrack` chunk records (and persisting them cleanly across a subsequent flush + reopen).
#[test]
fn object_store_primary_wal_replay_of_span_only_erasure_preserves_multimodal_bm25_and_hnsw() {
    use trajectdb::multimodal::{ComputerAction, ComputerActionType, MediaTrack, VoiceTurn};

    let live_tmp = TempDirGuard::new("osp_replay_spanonly_live");
    let crash_tmp = TempDirGuard::new("osp_replay_spanonly_crash");
    let open_osp = |p: &Path| {
        let mut cfg = DbConfig::new(p);
        cfg.object_store_primary = true;
        cfg.vector_dim = 16;
        cfg.auto_sketch_embeddings = true;
        cfg.async_secondary_indexing = false;
        TrajectDb::open(cfg).unwrap()
    };

    let t_prune = TraceId::new_random();
    let t_prune_hex = t_prune.to_hex();
    let s_prune_bare = SpanId::new_random();
    let s_prune_bare_hex = s_prune_bare.to_hex();
    let s_prune_linked = SpanId::new_random();

    let t_del = TraceId::new_random();
    let s_del_media = SpanId::new_random();
    let s_del_voice = SpanId::new_random();
    let s_del_bare = SpanId::new_random();
    let s_del_bare_hex = s_del_bare.to_hex();

    let mut emb_p_bare = vec![0.0f32; 16];
    emb_p_bare[0] = 1.0;
    let mut emb_p_voice = vec![0.0f32; 16];
    emb_p_voice[1] = 1.0;
    let mut emb_p_chunk = vec![0.0f32; 16];
    emb_p_chunk[2] = 1.0;
    let mut emb_d_bare = vec![0.0f32; 16];
    emb_d_bare[3] = 1.0;
    let mut emb_d_voice = vec![0.0f32; 16];
    emb_d_voice[4] = 1.0;

    let mk_media = |id: &str, tid: TraceId, sid: Option<SpanId>, tok: &str| MediaAsset {
        asset_id: id.into(),
        trace_id: tid,
        span_id: sid,
        user_id: "osp_keep".into(),
        step_index: 0,
        timestamp_ns: 1_500,
        modality: MediaModality::Screenshot,
        mime_type: "image/png".into(),
        blob_hash: Hash256::ZERO,
        byte_len: 0,
        width: Some(16),
        height: Some(16),
        duration_ms: None,
        sample_rate_hz: None,
        fps: None,
        codec: "png".into(),
        transcript: tok.into(),
        caption: String::new(),
        storage_tier: "HOT".into(),
        attributes: BTreeMap::new(),
    };
    let mk_action = |id: &str, tid: TraceId, sid: Option<SpanId>, tok: &str| ComputerAction {
        action_id: id.into(),
        trace_id: tid,
        span_id: sid,
        user_id: "osp_keep".into(),
        step_index: 1,
        timestamp_ns: 1_600,
        action_type: ComputerActionType::TypeText,
        x: None,
        y: None,
        end_x: None,
        end_y: None,
        button: String::new(),
        text_input: tok.into(),
        key_combo: String::new(),
        scroll_dx: 0,
        scroll_dy: 0,
        target_selector: String::new(),
        app_name: "browser".into(),
        window_title: String::new(),
        url: String::new(),
        viewport_w: None,
        viewport_h: None,
        before_media_id: None,
        after_media_id: None,
        audio_media_id: None,
        latency_ms: 1.0,
        succeeded: true,
        attributes: BTreeMap::new(),
    };
    let mk_voice = |id: &str, tid: TraceId, sid: Option<SpanId>, tok: &str, emb: Vec<f32>| VoiceTurn {
        turn_id: id.into(),
        trace_id: tid,
        span_id: sid,
        user_id: "osp_keep".into(),
        turn_index: 0,
        spoken_text: tok.into(),
        embedding: Some(emb),
        ..VoiceTurn::default()
    };

    let p_media = mk_media("osp_p_media", t_prune, None, "ospprunemediatok99");
    let p_action = mk_action("osp_p_act", t_prune, Some(s_prune_linked), "osppruneactiontok99");
    let p_voice = mk_voice("osp_p_vt", t_prune, None, "ospprunevoicetok99", emb_p_voice.clone());
    let d_media = mk_media("osp_d_media", t_del, Some(s_del_media), "ospdellinkedmediatok99");
    let d_action = mk_action("osp_d_act", t_del, None, "ospdelspanlessactiontok99");
    let d_voice = mk_voice(
        "osp_d_vt",
        t_del,
        Some(s_del_voice),
        "ospdellinkedvoicetok99",
        emb_d_voice.clone(),
    );

    let p_media_sketch = embed_text_sketch(&p_media.searchable_text(), 16);
    let p_action_sketch = embed_text_sketch(&p_action.searchable_text(), 16);
    let d_media_sketch = embed_text_sketch(&d_media.searchable_text(), 16);
    let d_action_sketch = embed_text_sketch(&d_action.searchable_text(), 16);

    let top1_span_id = |db: &TrajectDb, v: &[f32]| -> Option<String> {
        db.search_vector_raw(v, 1)
            .unwrap()
            .into_iter()
            .next()
            .map(|h| h.span_id.to_hex())
    };
    let all_hit_sids = |db: &TrajectDb, v: &[f32]| -> Vec<String> {
        db.search_vector_raw(v, 10)
            .unwrap()
            .into_iter()
            .map(|h| h.span_id.to_hex())
            .collect()
    };

    let mut expected_sids: Vec<(&str, Vec<f32>, String)> = Vec::new();
    {
        let db = open_osp(live_tmp.path());
        let mk_txt_span = |tid, sid, user: &str, tok: &str, emb: Option<Vec<f32>>, ts| {
            let mut sp = mk_span(tid, sid, user, tok, emb, ts, None, None);
            sp.output_text = tok.into();
            sp
        };
        db.ingest_spans(vec![
            mk_txt_span(t_prune, s_prune_bare, "osp_p_user", "ospprunespanbare99", Some(emb_p_bare.clone()), 1_000),
            mk_txt_span(t_prune, s_prune_linked, "osp_p_user", "ospprunespanlinked99", None, 1_100),
            mk_txt_span(t_del, s_del_media, "osp_del_user", "ospdelspanmedia99", None, 1_200),
            mk_txt_span(t_del, s_del_voice, "osp_del_user", "ospdelspanvoice99", None, 1_300),
            mk_txt_span(t_del, s_del_bare, "osp_del_user", "ospdelspanbare99", Some(emb_d_bare.clone()), 1_400),
        ])
        .unwrap();
        db.put_media_blob(b"p_png", p_media).unwrap();
        db.put_computer_action(p_action).unwrap();
        db.put_voice_turn(p_voice).unwrap();
        let track = MediaTrack::from_json(
            &json::parse(&format!(
                r#"{{"track_id":"trk_osp_prune","user_id":"osp_keep","trace_id":"{}","start_ns":1700}}"#,
                t_prune_hex
            ))
            .unwrap(),
        )
        .unwrap();
        db.create_media_track(track).unwrap();
        db.append_media_chunk(
            "trk_osp_prune",
            0,
            1_000,
            b"\x09\x0a\x0b\x0c",
            Some("ospprunechunktok99"),
            Some(&emb_p_chunk),
        )
        .unwrap();
        db.put_media_blob(b"d_png", d_media).unwrap();
        db.put_computer_action(d_action).unwrap();
        db.put_voice_turn(d_voice).unwrap();
        // Flush so persisted `fulltext.tidx` and `vectors.thnsw` contain all spans + multimodal docs.
        db.flush().unwrap();

        for (label, qv) in [
            ("p_media_sketch", p_media_sketch.clone()),
            ("p_action_sketch", p_action_sketch.clone()),
            ("p_voice_emb", emb_p_voice.clone()),
            ("p_chunk_emb", emb_p_chunk.clone()),
            ("d_media_sketch", d_media_sketch.clone()),
            ("d_action_sketch", d_action_sketch.clone()),
            ("d_voice_emb", emb_d_voice.clone()),
        ] {
            let sid = top1_span_id(&db, &qv)
                .unwrap_or_else(|| panic!("pre-erasure top-1 HNSW missing for {label}"));
            expected_sids.push((label, qv, sid));
        }

        // Run BOTH span-only erasures with NO flush afterwards so `RebalancePruneSpans` and
        // `SpanDelete` sit in the WAL above `flushed_lsn` while pre-erasure index files remain on disk.
        assert_eq!(db.purge_trace_spans_only(&t_prune).unwrap(), 2);
        db.query("DELETE FROM spans WHERE user_id = 'osp_del_user'")
            .unwrap();

        // Snapshot directory before drop (simulating crash / kill -9 without flush).
        copy_dir_recursive(live_tmp.path(), crash_tmp.path());
    }

    let assert_osp_state = |db: &TrajectDb, phase: &str| {
        for gone_tok in [
            "ospprunespanbare99",
            "ospprunespanlinked99",
            "ospdelspanmedia99",
            "ospdelspanvoice99",
            "ospdelspanbare99",
        ] {
            let hits = db.search_fulltext(gone_tok, 10).unwrap();
            assert!(
                hits.is_empty(),
                "{phase}: erased span token {gone_tok} must be absent from BM25: {hits:?}"
            );
        }
        assert!(
            !all_hit_sids(db, &emb_p_bare).contains(&s_prune_bare_hex),
            "{phase}: erased prune bare span must be absent from HNSW"
        );
        assert!(
            !all_hit_sids(db, &emb_d_bare).contains(&s_del_bare_hex),
            "{phase}: erased delete bare span must be absent from HNSW"
        );

        for (tok, expect_tid) in [
            ("ospprunemediatok99", t_prune),
            ("osppruneactiontok99", t_prune),
            ("ospprunevoicetok99", t_prune),
            ("ospprunechunktok99", t_prune),
            ("ospdellinkedmediatok99", t_del),
            ("ospdelspanlessactiontok99", t_del),
            ("ospdellinkedvoicetok99", t_del),
        ] {
            let hits = db.search_fulltext(tok, 10).unwrap();
            assert!(
                hits.iter().any(|h| h.doc_ref.trace_id == expect_tid),
                "{phase}: surviving multimodal token {tok} must stay searchable in BM25: {hits:?}"
            );
        }
        for (label, qv, expect_sid) in &expected_sids {
            assert_eq!(
                top1_span_id(db, qv).as_deref(),
                Some(expect_sid.as_str()),
                "{phase}: surviving {label} must remain top-1 in HNSW with exact span_id {expect_sid}"
            );
        }
    };

    // Reopen #1: replays `RebalancePruneSpans` + `SpanDelete` under `object_store_primary = true`.
    {
        let db2 = open_osp(crash_tmp.path());
        assert_osp_state(&db2, "after object_store_primary WAL replay");
        db2.flush().unwrap();
    }

    // Reopen #2: verifies the re-indexed surviving multimodal records persisted cleanly to disk.
    let db3 = open_osp(crash_tmp.path());
    assert_osp_state(&db3, "after flush and second reopen");
}

/// Regression: In `object_store_primary = true` mode with a local `.tivf` index (so
/// `ivf_exclusions.bin` outlives secondary-index flushes), open-time WAL replay of an unrelated
/// span erasure must NEVER merge old `ivf_exclusions.bin` trace/span exclusions into BM25/HNSW
/// removals and wipe out live spans written to a previously erased trace (including spans stored
/// in cold remote segments).
#[test]
fn object_store_primary_wal_replay_preserves_post_erasure_live_span_with_ivf_present() {
    let live_tmp = TempDirGuard::new("osp_ivf_post_erase_live");
    let crash_tmp = TempDirGuard::new("osp_ivf_post_erase_crash");
    let store = Arc::new(InMemoryObjectStore::new());

    let open_osp = |p: &Path| {
        let mut cfg = DbConfig::new(p);
        cfg.object_store_primary = true;
        cfg.cold_store = Some(store.clone());
        cfg.vector_dim = 16;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        TrajectDb::open(cfg).unwrap()
    };

    let t_reused = TraceId::new_random();
    let s_old = SpanId::new_random();
    let s_new = SpanId::new_random();
    let s_new_hex = s_new.to_hex();

    let t_bg = TraceId::new_random();
    let s_bg = SpanId::new_random();

    let t_other = TraceId::new_random();
    let s_other = SpanId::new_random();
    let s_other_hex = s_other.to_hex();

    let mut emb_old = vec![0.0f32; 16];
    emb_old[0] = 1.0;
    let mut emb_bg = vec![0.0f32; 16];
    emb_bg[1] = 1.0;
    let mut emb_new = vec![0.0f32; 16];
    emb_new[2] = 1.0;
    let mut emb_other = vec![0.0f32; 16];
    emb_other[3] = 1.0;

    let top1_span_id = |db: &TrajectDb, v: &[f32]| -> Option<String> {
        db.search_vector_raw(v, 1)
            .unwrap()
            .into_iter()
            .next()
            .map(|h| h.span_id.to_hex())
    };
    let all_hit_sids = |db: &TrajectDb, v: &[f32]| -> Vec<String> {
        db.search_vector_raw(v, 10)
            .unwrap()
            .into_iter()
            .map(|h| h.span_id.to_hex())
            .collect()
    };

    {
        let db = open_osp(live_tmp.path());
        let mk_txt = |tid, sid, user: &str, tok: &str, emb: Vec<f32>, ts| {
            let mut sp = mk_span(tid, sid, user, tok, Some(emb), ts, None, None);
            sp.output_text = tok.into();
            sp
        };
        // 1. Seed initial spans on `t_reused` and `t_bg`, flush to cold remote segments, and
        //    build a local `.tivf` so `ivf_exclusions.bin` outlives secondary-index flushes.
        db.ingest_spans(vec![
            mk_txt(t_reused, s_old, "u_old", "ospivfoldtok99", emb_old.clone(), 1_000),
            mk_txt(t_bg, s_bg, "u_bg", "ospivfbgtok99", emb_bg.clone(), 1_100),
        ])
        .unwrap();
        db.flush().unwrap();
        db.build_ivf_vector_index(
            &[
                IvfVectorItem {
                    trace_id: t_reused,
                    span_id: s_old,
                    tenant_id: String::new(),
                    vector: emb_old.clone(),
                },
                IvfVectorItem {
                    trace_id: t_bg,
                    span_id: s_bg,
                    tenant_id: String::new(),
                    vector: emb_bg.clone(),
                },
            ],
            &IvfBuildConfig {
                dim: 16,
                metric: DistanceMetric::Cosine,
                nlist: 1,
                ..IvfBuildConfig::default()
            },
        )
        .unwrap();

        // 2. Purge `t_reused` (recording `t_reused` in `ivf_exclusions.bin`), then flush secondary
        //    indexes so `fulltext.tidx`/`vectors.thnsw` reflect the purge while `ivf_exclusions.bin`
        //    remains on disk beside `vectors.tivf`.
        db.purge_trace(&t_reused).unwrap();
        db.flush().unwrap();
        assert!(
            live_tmp.path().join("ivf_exclusions.bin").exists(),
            "ivf_exclusions.bin must remain on disk while local vectors.tivf exists"
        );
        assert!(
            !live_tmp
                .path()
                .join("indexes")
                .join("osp_secondary_exclusions.bin")
                .exists(),
            "osp_secondary_exclusions.bin must be cleared unconditionally on secondary-index flush"
        );

        // 3. Ingest a NEW live span on the SAME `t_reused` trace plus an unrelated span, and flush
        //    both into cold remote segments (and into `fulltext.tidx`/`vectors.thnsw`).
        db.ingest_spans(vec![
            mk_txt(t_reused, s_new, "u_new", "ospnewlivespantok99", emb_new.clone(), 2_000),
            mk_txt(t_other, s_other, "osp_unrelated_del", "ospunrelateddeltok99", emb_other.clone(), 2_100),
        ])
        .unwrap();
        db.flush().unwrap();
        assert_eq!(
            top1_span_id(&db, &emb_new).as_deref(),
            Some(s_new_hex.as_str()),
            "pre-crash HNSW must index new live span on previously erased trace"
        );

        // 4. Run an unrelated selector-based span DELETE with NO flush and snapshot crash state.
        db.query("DELETE FROM spans WHERE user_id = 'osp_unrelated_del'")
            .unwrap();
        copy_dir_recursive(live_tmp.path(), crash_tmp.path());
    }

    let assert_preserved = |db: &TrajectDb, phase: &str| {
        assert!(
            db.search_fulltext("ospunrelateddeltok99", 10)
                .unwrap()
                .is_empty(),
            "{phase}: unrelated deleted span must be absent from BM25"
        );
        assert!(
            !all_hit_sids(db, &emb_other).contains(&s_other_hex),
            "{phase}: unrelated deleted span must be absent from HNSW"
        );
        let new_ft = db.search_fulltext("ospnewlivespantok99", 10).unwrap();
        assert!(
            new_ft.iter().any(|h| h.doc_ref.span_id == s_new),
            "{phase}: live span written to previously erased trace must stay in BM25: {new_ft:?}"
        );
        assert_eq!(
            top1_span_id(db, &emb_new).as_deref(),
            Some(s_new_hex.as_str()),
            "{phase}: live span written to previously erased trace must stay top-1 in HNSW"
        );
    };

    // 5. Reopen #1: replays unrelated `SpanDelete` under `object_store_primary = true`.
    {
        let db2 = open_osp(crash_tmp.path());
        assert_preserved(&db2, "after object_store_primary crash replay");
        db2.flush().unwrap();
    }

    // 6. Reopen #2: verifies the live span stayed persisted across flush + reopen.
    let db3 = open_osp(crash_tmp.path());
    assert_preserved(&db3, "after flush and second reopen");
}

#[test]
fn linked_turn_keeps_span_vector() {
    use trajectdb::multimodal::voice::{VoiceSpeaker, VoiceTurn};

    let tmp = TempDirGuard::new("linked_turn_keeps_span_vector");
    let mut cfg = DbConfig::new(tmp.path());
    cfg.async_secondary_indexing = false;
    cfg.vector_dim = 128;

    let rest_hits = |db: &TrajectDb, qvec: &[f32]| -> Vec<String> {
        let body = format!(
            r#"{{"vector":[{}],"k":10}}"#,
            qvec.iter().map(|v| format!("{v}")).collect::<Vec<_>>().join(",")
        );
        let resp = handle_request(
            db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/vectors/search".into(),
                query: String::new(),
                headers: std::collections::HashMap::new(),
                body: body.into_bytes(),
            },
        );
        assert_eq!(resp.status, 200, "REST vector search must succeed");
        let parsed = trajectdb::codec::json::parse(std::str::from_utf8(&resp.body).unwrap()).unwrap();
        parsed
            .get("hits")
            .and_then(|v| v.as_array())
            .unwrap()
            .iter()
            .filter_map(|h| h.get("span_id").and_then(|v| v.as_str()).map(str::to_string))
            .collect()
    };

    let t1 = TraceId::new_random();
    let s1 = SpanId::new_random();
    let s1_hex = s1.to_hex();
    let mut emb_1536 = vec![0.0f32; 1536];
    emb_1536[17] = 1.0;
    let mut emb_512 = vec![0.0f32; 512];
    emb_512[9] = 1.0;
    let mut emb_128_turn = vec![0.0f32; 128];
    emb_128_turn[23] = 1.0;

    let db = TrajectDb::open(cfg.clone()).unwrap();
    let mut sp1 = Span {
        trace_id: t1,
        span_id: s1,
        user_id: "u_linked_keep".into(),
        name: "span_1536".into(),
        output_text: "span with 1536 embedding".into(),
        embedding: Some(emb_1536.clone()),
        start_ns: 1_700_000_000_000_000_000,
        end_ns: 1_700_000_000_000_001_000,
        ..Span::default()
    };
    sp1.kind = trajectdb::model::span::SpanKind::Llm;
    db.ingest_span(sp1).unwrap();
    db.flush().unwrap();

    // Link a 512-wide voice turn to S1 (1536-wide): S1 must remain searchable by its 1536 vector.
    db.put_voice_turn(VoiceTurn {
        turn_id: "vt_512_on_1536".into(),
        session_id: "sess_keep".into(),
        trace_id: t1,
        span_id: Some(s1),
        user_id: "u_linked_keep".into(),
        speaker: VoiceSpeaker::User,
        spoken_text: "linked audio 512".into(),
        embedding: Some(emb_512.clone()),
        ..VoiceTurn::default()
    })
    .unwrap();
    assert!(
        rest_hits(&db, &emb_1536).contains(&s1_hex),
        "live: S1 (1536-wide) must remain searchable after linking 512-wide voice turn"
    );

    // Repeat after reopen without flush (covers open-time WAL replay of the linked turn).
    drop(db);
    let db = TrajectDb::open(cfg.clone()).unwrap();
    assert!(
        rest_hits(&db, &emb_1536).contains(&s1_hex),
        "WAL replay reopen (no flush): S1 (1536-wide) must remain searchable"
    );

    // Repeat after flush + reopen.
    db.flush().unwrap();
    drop(db);
    let db = TrajectDb::open(cfg.clone()).unwrap();
    assert!(
        rest_hits(&db, &emb_1536).contains(&s1_hex),
        "reopen: S1 (1536-wide) must remain searchable"
    );

    // Repeat after VACUUM.
    db.vacuum().unwrap();
    assert!(
        rest_hits(&db, &emb_1536).contains(&s1_hex),
        "VACUUM: S1 (1536-wide) must remain searchable"
    );

    // Repeat with a 128-wide turn linked to S1 (1536-wide).
    db.put_voice_turn(VoiceTurn {
        turn_id: "vt_128_on_1536".into(),
        session_id: "sess_keep".into(),
        trace_id: t1,
        span_id: Some(s1),
        user_id: "u_linked_keep".into(),
        speaker: VoiceSpeaker::Agent,
        spoken_text: "linked audio 128".into(),
        embedding: Some(emb_128_turn.clone()),
        ..VoiceTurn::default()
    })
    .unwrap();
    assert!(
        rest_hits(&db, &emb_1536).contains(&s1_hex),
        "after 128-wide turn: S1 (1536-wide) must remain searchable"
    );
    db.vacuum().unwrap();
    assert!(
        rest_hits(&db, &emb_1536).contains(&s1_hex),
        "after 128-wide turn + VACUUM: S1 (1536-wide) must remain searchable"
    );

    // With S2 128-wide + linked 512-wide turn, BOTH vectors find S2; after DELETE USER neither does.
    let t2 = TraceId::new_random();
    let s2 = SpanId::new_random();
    let s2_hex = s2.to_hex();
    let mut emb_128_s2 = vec![0.0f32; 128];
    emb_128_s2[5] = 1.0;
    let mut emb_512_s2 = vec![0.0f32; 512];
    emb_512_s2[31] = 1.0;

    let sp2 = Span {
        trace_id: t2,
        span_id: s2,
        user_id: "u_erase_both".into(),
        name: "span_128".into(),
        embedding: Some(emb_128_s2.clone()),
        start_ns: 1_700_000_000_000_010_000,
        end_ns: 1_700_000_000_000_011_000,
        ..Span::default()
    };
    db.ingest_span(sp2).unwrap();
    db.put_voice_turn(VoiceTurn {
        turn_id: "vt_512_on_128".into(),
        session_id: "sess_both".into(),
        trace_id: t2,
        span_id: Some(s2),
        user_id: "u_erase_both".into(),
        speaker: VoiceSpeaker::User,
        embedding: Some(emb_512_s2.clone()),
        ..VoiceTurn::default()
    })
    .unwrap();
    assert!(
        rest_hits(&db, &emb_128_s2).contains(&s2_hex),
        "128-wide span vector must find S2 after linking 512-wide voice turn"
    );
    assert!(
        rest_hits(&db, &emb_512_s2).contains(&s2_hex),
        "512-wide voice vector must find S2 when S2 holds primary 128-wide vector"
    );

    db.delete_user_data("u_erase_both").unwrap();
    assert!(
        !rest_hits(&db, &emb_128_s2).contains(&s2_hex),
        "DELETE USER must erase S2's 128-wide vector"
    );
    assert!(
        !rest_hits(&db, &emb_512_s2).contains(&s2_hex),
        "DELETE USER must erase S2's 512-wide linked turn vector"
    );
}

#[test]
fn resent_span_drops_old_vector() {
    use trajectdb::multimodal::voice::{VoiceSpeaker, VoiceTurn};

    let tmp = TempDirGuard::new("resent_span_drops_old_vector");
    let mut cfg = DbConfig::new(tmp.path());
    cfg.async_secondary_indexing = false;
    cfg.vector_dim = 128;

    let t = TraceId::new_random();
    let s = SpanId::new_random();
    let mut emb_128 = vec![0.0f32; 128];
    emb_128[13] = 1.0;
    let mut emb_512 = vec![0.0f32; 512];
    emb_512[29] = 1.0;

    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        let sp = Span {
            trace_id: t,
            span_id: s,
            name: "resent_span".into(),
            embedding: Some(emb_128.clone()),
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_000_000_001_000,
            ..Span::default()
        };
        db.ingest_span(sp).unwrap();
        db.put_voice_turn(VoiceTurn {
            turn_id: "vt_512_resent".into(),
            session_id: "sess_resent".into(),
            trace_id: t,
            span_id: Some(s),
            speaker: VoiceSpeaker::User,
            embedding: Some(emb_512.clone()),
            ..VoiceTurn::default()
        })
        .unwrap();
        db.flush().unwrap();
    }

    let db = TrajectDb::open(cfg).unwrap();
    let before_hits = db
        .search_vector_index(&emb_128, 10, 16, None, false)
        .unwrap()
        .unwrap()
        .hits;
    assert!(
        before_hits.iter().any(|h| h.span_id == s),
        "span's 128-wide vector must survive reopen alongside 512-wide linked turn, got {before_hits:?}"
    );
    // Send S again without an embedding: S's old 128-wide vector must be removed.
    let sp_no_emb = Span {
        trace_id: t,
        span_id: s,
        name: "resent_span_no_emb".into(),
        embedding: None,
        start_ns: 1_700_000_000_000_005_000,
        end_ns: 1_700_000_000_000_006_000,
        ..Span::default()
    };
    db.ingest_span(sp_no_emb).unwrap();

    let hits = db
        .search_vector_index(&emb_128, 10, 16, None, false)
        .unwrap()
        .unwrap()
        .hits;
    assert!(
        hits.iter().all(|h| h.span_id != s),
        "resending span without embedding must drop its old 128-wide vector, got {hits:?}"
    );
}

#[test]
fn turn_tenant_cannot_see_foreign_span() {
    use trajectdb::multimodal::voice::{VoiceSpeaker, VoiceTurn};

    let tmp = TempDirGuard::new("turn_tenant_cannot_see_foreign_span");
    let mut cfg = DbConfig::new(tmp.path());
    cfg.async_secondary_indexing = false;
    cfg.vector_dim = 128;
    let db = TrajectDb::open(cfg).unwrap();

    let t1 = TraceId::new_random();
    let s1 = SpanId::new_random();
    let mut emb_s1 = vec![0.0f32; 1536];
    emb_s1[11] = 1.0;
    let mut sp1 = Span {
        trace_id: t1,
        span_id: s1,
        name: "tenant_b_span_1".into(),
        embedding: Some(emb_s1.clone()),
        start_ns: 1_700_000_000_000_000_000,
        end_ns: 1_700_000_000_000_001_000,
        ..Span::default()
    };
    sp1.attributes
        .insert("tenant_id".into(), JsonValue::String("b".into()));
    db.ingest_span(sp1).unwrap();

    // Case 1: text-only turn tagged tenant "a" linked to tenant "b" span.
    let mut vt_text = VoiceTurn {
        turn_id: "vt_text_tenant_a".into(),
        session_id: "sess_ten".into(),
        trace_id: t1,
        span_id: Some(s1),
        speaker: VoiceSpeaker::User,
        spoken_text: "foreign tenant text turn".into(),
        embedding: None,
        ..VoiceTurn::default()
    };
    vt_text
        .attributes
        .insert("tenant_id".into(), JsonValue::String("a".into()));
    db.put_voice_turn(vt_text).unwrap();

    let hits_a = db
        .search_vector_index(&emb_s1, 10, 16, Some("a"), false)
        .unwrap()
        .unwrap()
        .hits;
    assert!(
        hits_a.is_empty(),
        "tenant a must not see tenant b span via linked text-only turn, got {hits_a:?}"
    );
    let hits_b = db
        .search_vector_index(&emb_s1, 10, 16, Some("b"), false)
        .unwrap()
        .unwrap()
        .hits;
    assert!(
        hits_b.iter().any(|h| h.span_id == s1),
        "tenant b must still see its own span, got {hits_b:?}"
    );

    // Case 2: repeat with a 512-wide turn tagged tenant "a" linked to tenant "b" span.
    let t2 = TraceId::new_random();
    let s2 = SpanId::new_random();
    let mut emb_s2 = vec![0.0f32; 1536];
    emb_s2[22] = 1.0;
    let mut emb_turn_512 = vec![0.0f32; 512];
    emb_turn_512[3] = 1.0;
    let mut sp2 = Span {
        trace_id: t2,
        span_id: s2,
        name: "tenant_b_span_2".into(),
        embedding: Some(emb_s2.clone()),
        start_ns: 1_700_000_000_000_010_000,
        end_ns: 1_700_000_000_000_011_000,
        ..Span::default()
    };
    sp2.attributes
        .insert("tenant_id".into(), JsonValue::String("b".into()));
    db.ingest_span(sp2).unwrap();

    let mut vt_512 = VoiceTurn {
        turn_id: "vt_512_tenant_a".into(),
        session_id: "sess_ten2".into(),
        trace_id: t2,
        span_id: Some(s2),
        speaker: VoiceSpeaker::User,
        spoken_text: "foreign tenant 512 turn".into(),
        embedding: Some(emb_turn_512),
        ..VoiceTurn::default()
    };
    vt_512
        .attributes
        .insert("tenant_id".into(), JsonValue::String("a".into()));
    db.put_voice_turn(vt_512).unwrap();

    let hits_a2 = db
        .search_vector_index(&emb_s2, 10, 16, Some("a"), false)
        .unwrap()
        .unwrap()
        .hits;
    assert!(
        hits_a2.is_empty(),
        "tenant a must not see tenant b span via linked 512-wide turn, got {hits_a2:?}"
    );
    let hits_b2 = db
        .search_vector_index(&emb_s2, 10, 16, Some("b"), false)
        .unwrap()
        .unwrap()
        .hits;
    assert!(
        hits_b2.iter().any(|h| h.span_id == s2),
        "tenant b must still see its own span after linking 512-wide turn, got {hits_b2:?}"
    );

    // Case 3: numeric tenant_id (42) on span S3 with linked text-only and 512-wide turns of tenant "a".
    let t3 = TraceId::new_random();
    let s3 = SpanId::new_random();
    let mut emb_s3 = vec![0.0f32; 1536];
    emb_s3[33] = 1.0;
    let mut emb_turn_512_num = vec![0.0f32; 512];
    emb_turn_512_num[7] = 1.0;
    let mut sp3 = Span {
        trace_id: t3,
        span_id: s3,
        name: "tenant_42_span".into(),
        embedding: Some(emb_s3.clone()),
        start_ns: 1_700_000_000_000_020_000,
        end_ns: 1_700_000_000_000_021_000,
        ..Span::default()
    };
    sp3.attributes
        .insert("tenant_id".into(), JsonValue::Int(42));
    db.ingest_span(sp3).unwrap();

    let mut vt_num_text = VoiceTurn {
        turn_id: "vt_text_on_num42".into(),
        session_id: "sess_num42".into(),
        trace_id: t3,
        span_id: Some(s3),
        speaker: VoiceSpeaker::User,
        spoken_text: "foreign tenant text on numeric span".into(),
        embedding: None,
        ..VoiceTurn::default()
    };
    vt_num_text
        .attributes
        .insert("tenant_id".into(), JsonValue::String("a".into()));
    db.put_voice_turn(vt_num_text).unwrap();

    let mut vt_num_512 = VoiceTurn {
        turn_id: "vt_512_on_num42".into(),
        session_id: "sess_num42".into(),
        trace_id: t3,
        span_id: Some(s3),
        speaker: VoiceSpeaker::Agent,
        spoken_text: "foreign tenant 512 on numeric span".into(),
        embedding: Some(emb_turn_512_num),
        ..VoiceTurn::default()
    };
    vt_num_512
        .attributes
        .insert("tenant_id".into(), JsonValue::String("a".into()));
    db.put_voice_turn(vt_num_512).unwrap();

    let hits_a3 = db
        .search_vector_index(&emb_s3, 10, 16, Some("a"), false)
        .unwrap()
        .unwrap()
        .hits;
    assert!(
        hits_a3.is_empty(),
        "tenant a must not see numeric tenant 42 span via linked turns, got {hits_a3:?}"
    );
    let hits_42 = db
        .search_vector_index(&emb_s3, 10, 16, Some("42"), false)
        .unwrap()
        .unwrap()
        .hits;
    assert!(
        hits_42.iter().any(|h| h.span_id == s3),
        "numeric tenant 42 must see its own span, got {hits_42:?}"
    );

    // Unlinked voice turn with numeric tenant_id 42 is searchable as "42" and hidden from "a".
    let t4 = TraceId::new_random();
    let mut emb_unlinked = vec![0.0f32; 512];
    emb_unlinked[41] = 1.0;
    let mut vt_unlinked = VoiceTurn {
        turn_id: "vt_unlinked_num42".into(),
        session_id: "sess_unlinked42".into(),
        trace_id: t4,
        span_id: None,
        speaker: VoiceSpeaker::User,
        spoken_text: "standalone turn for tenant 42".into(),
        embedding: Some(emb_unlinked.clone()),
        ..VoiceTurn::default()
    };
    vt_unlinked
        .attributes
        .insert("tenant_id".into(), JsonValue::Int(42));
    db.put_voice_turn(vt_unlinked).unwrap();

    let hits_unlinked_a = db
        .search_vector_index(&emb_unlinked, 10, 16, Some("a"), false)
        .unwrap()
        .unwrap()
        .hits;
    assert!(
        hits_unlinked_a.is_empty(),
        "tenant a must not see unlinked numeric tenant 42 voice turn, got {hits_unlinked_a:?}"
    );
    let hits_unlinked_42 = db
        .search_vector_index(&emb_unlinked, 10, 16, Some("42"), false)
        .unwrap()
        .unwrap()
        .hits;
    assert_eq!(
        hits_unlinked_42.len(),
        1,
        "tenant 42 must see its unlinked numeric tenant voice turn, got {hits_unlinked_42:?}"
    );

    // KeptExisting check: linking a 512-wide turn tagged "a" to an UNTAGGED 1536-wide span must
    // not attach tenant "a" onto the span's kept 1536-wide vector.
    let t5 = TraceId::new_random();
    let s5 = SpanId::new_random();
    let mut emb_s5 = vec![0.0f32; 1536];
    emb_s5[47] = 1.0;
    let mut emb_turn_s5 = vec![0.0f32; 512];
    emb_turn_s5[19] = 1.0;
    let sp5 = Span {
        trace_id: t5,
        span_id: s5,
        name: "untagged_span_1536".into(),
        embedding: Some(emb_s5.clone()),
        start_ns: 1_700_000_000_000_030_000,
        end_ns: 1_700_000_000_000_031_000,
        ..Span::default()
    };
    db.ingest_span(sp5).unwrap();
    let mut vt_s5 = VoiceTurn {
        turn_id: "vt_512_on_untagged".into(),
        session_id: "sess_untagged".into(),
        trace_id: t5,
        span_id: Some(s5),
        speaker: VoiceSpeaker::User,
        embedding: Some(emb_turn_s5),
        ..VoiceTurn::default()
    };
    vt_s5
        .attributes
        .insert("tenant_id".into(), JsonValue::String("a".into()));
    db.put_voice_turn(vt_s5).unwrap();
    let hits_untagged_a = db
        .search_vector_index(&emb_s5, 10, 16, Some("a"), false)
        .unwrap()
        .unwrap()
        .hits;
    assert!(
        hits_untagged_a.is_empty(),
        "KeptExisting turn must not stamp its tenant tag onto an untagged span's kept vector, got {hits_untagged_a:?}"
    );
}

#[test]
fn full_flush_persists_vector_partitions_before_main_index() {
    let live_tmp = TempDirGuard::new("vec_part_order_live");
    let copy_tmp = TempDirGuard::new("vec_part_order_copy");
    let open_at = |p: &Path, flush_rows: usize| {
        let mut cfg = DbConfig::new(p);
        cfg.vector_dim = 4;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        cfg.span_memtable_flush_rows = flush_rows;
        TrajectDb::open(cfg).unwrap()
    };

    let t_x = TraceId::new_random();
    let s_x = SpanId::new_random();
    let t_k = TraceId::new_random();
    let s_k = SpanId::new_random();

    {
        let db = open_at(live_tmp.path(), 1);
        db.ingest_spans(vec![
            mk_span(
                t_x,
                s_x,
                "alice",
                "erased_dim3",
                Some(vec![1.0, 0.0, 0.0]),
                1_000,
                None,
                None,
            ),
            mk_span(
                t_k,
                s_k,
                "bob",
                "kept_dim2",
                Some(vec![0.0, 1.0]),
                2_000,
                None,
                None,
            ),
        ])
        .unwrap();
        wait_for_auto_flush(&db);
        db.flush().unwrap();

        db.purge_trace(&t_x).unwrap();
        // Trigger non-index auto-flush after erasure so stale index files are cleared.
        db.ingest_spans(vec![mk_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "carol",
            "no_embed_trigger",
            None,
            3_000,
            None,
            None,
        )])
        .unwrap();
        wait_for_auto_flush(&db);

        let d2_blocker = live_tmp.path().join("indexes").join("vectors_d2.thnsw");
        if d2_blocker.is_file() {
            fs::remove_file(&d2_blocker).unwrap();
        }
        fs::create_dir_all(&d2_blocker).unwrap();
        assert!(
            db.flush().is_err(),
            "full flush must fail when vectors_d2.thnsw is blocked by a directory"
        );
        copy_dir_recursive(live_tmp.path(), copy_tmp.path());
    }

    fs::remove_dir_all(copy_tmp.path().join("indexes").join("vectors_d2.thnsw")).unwrap();
    let db2 = open_at(copy_tmp.path(), 10_000);

    let (st_k, txt_k, j_k) = post_json(&db2, "/api/v1/vectors/search", r#"{"vector":[0.0,1.0],"k":10}"#);
    assert_eq!(st_k, 200, "{txt_k}");
    let hits_k = hit_span_ids(&j_k);
    assert!(
        hits_k.contains(&s_k.to_hex()),
        "kept dim-2 span K must be found after interrupted full flush: {txt_k}"
    );
    assert!(
        !hits_k.contains(&s_x.to_hex()),
        "erased dim-3 span X must not appear in dim-2 search: {txt_k}"
    );

    let (st_x, txt_x, j_x) =
        post_json(&db2, "/api/v1/vectors/search", r#"{"vector":[1.0,0.0,0.0],"k":10}"#);
    assert_eq!(st_x, 200, "{txt_x}");
    let hits_x = hit_span_ids(&j_x);
    assert!(
        !hits_x.contains(&s_x.to_hex()),
        "erased dim-3 span X must never be returned after interrupted full flush: {txt_x}"
    );
}

#[test]
fn replayed_erasure_invalidates_stale_vector_index_on_auto_flush() {
    let open_at = |p: &Path, flush_rows: usize| {
        let mut cfg = DbConfig::new(p);
        cfg.vector_dim = 4;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        cfg.span_memtable_flush_rows = flush_rows;
        TrajectDb::open(cfg).unwrap()
    };

    let list_wal_files = |dir: &Path| -> Vec<String> {
        let wal_dir = dir.join("wal");
        if !wal_dir.exists() {
            return Vec::new();
        }
        let mut out: Vec<String> = fs::read_dir(&wal_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        out.sort();
        out
    };

    enum ErasureStmt {
        DeleteUser,
        PurgeTrace,
        DeleteFromSpans,
    }

    let cases: &[(&str, ErasureStmt, usize)] = &[
        ("delete_user_inline", ErasureStmt::DeleteUser, 1),
        ("purge_trace_inline", ErasureStmt::PurgeTrace, 1),
        ("delete_from_spans_inline", ErasureStmt::DeleteFromSpans, 1),
        ("delete_user_bg", ErasureStmt::DeleteUser, 1_024),
        ("purge_trace_bg", ErasureStmt::PurgeTrace, 1_024),
        ("delete_from_spans_bg", ErasureStmt::DeleteFromSpans, 1_024),
    ];

    for (label, stmt, trigger_rows) in cases {
        let live_tmp = TempDirGuard::new(&format!("vec_replay_erase_live_{label}"));
        let copy1_tmp = TempDirGuard::new(&format!("vec_replay_erase_copy1_{label}"));
        let copy2_tmp = TempDirGuard::new(&format!("vec_replay_erase_copy2_{label}"));

        let t_x = TraceId::new_random();
        let s_x = SpanId::new_random();
        let t_k = TraceId::new_random();
        let s_k = SpanId::new_random();

        // Phase 1: persist X and K, erase X, then simulate hard stop before any further flush.
        {
            let db = open_at(live_tmp.path(), 10_000);
            db.ingest_spans(vec![
                mk_span(
                    t_x,
                    s_x,
                    "alice",
                    "erased_x",
                    Some(vec![1.0, 0.0, 0.0, 0.0]),
                    1_000,
                    None,
                    None,
                ),
                mk_span(
                    t_k,
                    s_k,
                    "bob",
                    "kept_k",
                    Some(vec![0.0, 1.0, 0.0, 0.0]),
                    2_000,
                    None,
                    None,
                ),
            ])
            .unwrap();
            db.flush().unwrap();

            match stmt {
                ErasureStmt::DeleteUser => {
                    db.query("DELETE USER 'alice'").unwrap();
                }
                ErasureStmt::PurgeTrace => {
                    db.query(&format!("PURGE TRACE '{}'", t_x.to_hex())).unwrap();
                }
                ErasureStmt::DeleteFromSpans => {
                    db.query("DELETE FROM spans WHERE user_id = 'alice'").unwrap();
                }
            }
            copy_dir_recursive(live_tmp.path(), copy1_tmp.path());
        }

        let old_wal_files = list_wal_files(copy1_tmp.path());
        assert!(
            !old_wal_files.is_empty(),
            "{label}: expected WAL file(s) containing the erasure before reopen"
        );

        // Phase 2: reopen (replaying erasure from WAL), trigger auto-flush until old WAL files
        // are pruned, then simulate a second hard stop.
        {
            let db1 = open_at(copy1_tmp.path(), *trigger_rows);
            let batch: Vec<Span> = (0..*trigger_rows)
                .map(|i| {
                    mk_span(
                        TraceId::new_random(),
                        SpanId::new_random(),
                        "carol",
                        "auto_flush_trigger",
                        None,
                        3_000 + i as u64,
                        None,
                        None,
                    )
                })
                .collect();
            db1.ingest_spans(batch).unwrap();
            wait_for_auto_flush(&db1);

            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                let cur = list_wal_files(copy1_tmp.path());
                if old_wal_files.iter().all(|old| !cur.contains(old)) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            let remaining_wal = list_wal_files(copy1_tmp.path());
            for old in &old_wal_files {
                assert!(
                    !remaining_wal.contains(old),
                    "{label}: old WAL file {old} must be pruned after auto-flush (remaining: {remaining_wal:?})"
                );
            }
            copy_dir_recursive(copy1_tmp.path(), copy2_tmp.path());
        }

        // Phase 3: reopen after second hard stop; K must be searchable and X must never return.
        let db2 = open_at(copy2_tmp.path(), 10_000);

        let (st_x, txt_x, j_x) = post_json(
            &db2,
            "/api/v1/vectors/search",
            r#"{"vector":[1.0,0.0,0.0,0.0],"k":10}"#,
        );
        assert_eq!(st_x, 200, "{label}: {txt_x}");
        let hits_x = hit_span_ids(&j_x);
        assert!(
            !hits_x.contains(&s_x.to_hex()),
            "{label}: erased span X must not return in vector search after two hard stops: {txt_x}"
        );
        assert!(
            hits_x.contains(&s_k.to_hex()),
            "{label}: kept span K must remain searchable when querying X vector: {txt_x}"
        );

        let (st_k, txt_k, j_k) = post_json(
            &db2,
            "/api/v1/vectors/search",
            r#"{"vector":[0.0,1.0,0.0,0.0],"k":10}"#,
        );
        assert_eq!(st_k, 200, "{label}: {txt_k}");
        let hits_k = hit_span_ids(&j_k);
        assert!(
            hits_k.contains(&s_k.to_hex()),
            "{label}: kept span K must be found after two hard stops: {txt_k}"
        );
        assert!(
            !hits_k.contains(&s_x.to_hex()),
            "{label}: erased span X must not appear in K search after two hard stops: {txt_k}"
        );
    }
}
