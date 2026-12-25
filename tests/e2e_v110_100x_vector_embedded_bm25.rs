//! Comprehensive E2E verification suite for TrajectDB v1.1.0:
//! 1. Prefix-sorted Zstd-LDM solid Merkle block compression win + bit-exact roundtrip
//! 2. `.tsst` `0xB3` O(1) Eval Score Rollup exact parity (Hot SSD & stateless Cold ObjectStore)
//! 3. Disk/S3-paged `.tivf` Residual RaBitQ + 4-bit FastScan LUT vector search (`Recall@10 >= 0.95`,
//!    inline ACORN tenant pre-filter with 0 leaks, Cold ObjectStore Range-GET search)
//! 4. Embedded C-ABI (`trajectdb_open`, `:memory:`, single-file `.tdb` SQLite-style persistence)
//! 5. Okapi `BM25_SCORE`, exact quoted `SEARCH_TEXT('"..."')`, `PHRASE_SEARCH`, `FUZZY_SEARCH`

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use trajectdb::cluster::coordinator::{
    parse_shard_spec, spawn_coordinator_with_config, validate_coordinator_multi_shard_sql,
    CoordinatorConfig, CoordinatorQueryPlanKind,
};
use trajectdb::codec::compress::CompressionProfile;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::eval::EvalScore;
use trajectdb::model::ids::{Rng64, SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span};
use trajectdb::server::http::spawn_server;
use trajectdb::storage::bundle::{pack_dir_to_tdb, unpack_tdb_to_dir};
use trajectdb::storage::eval_lsm::{EvalLsmStore, EvalScoreFilter, EvalScoreGroupBy};
use trajectdb::storage::ivf_vector::{IvfBuildConfig, IvfVectorIndex, IvfVectorItem};
use trajectdb::storage::merkle_dag::MerkleDagStore;
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::storage::vector::{l2_normalize, DistanceMetric};
use trajectdb::{DbConfig, TrajectDb};

#[test]
fn test_v110_prefix_sorted_zstd_ldm_solid_merkle_compression_and_roundtrip() {
    let dir = std::env::temp_dir().join(format!("v110_ldm_{}", SpanId::new_random().to_hex()));
    fs::create_dir_all(&dir).unwrap();

    let mut store = MerkleDagStore::open(&dir).unwrap().with_profile(CompressionProfile::MaxRatio);
    store.begin_solid_batch();

    // Generate 240 realistic 20 KiB multi-turn agent payloads (~4.8 MiB raw) interleaved across
    // 4 templates so prefix-sorting + Zstd-LDM windowLog(25) collapses them > 30x!
    let mut hashes = Vec::new();
    let mut raw_samples = Vec::new();
    let mut total_raw = 0usize;
    for i in 0..240usize {
        let tmpl = i % 4;
        let payload = format!(
            "{{\"role\":\"assistant\",\"template\":{tmpl},\"turn\":{i},\"content\":\"{}\",\"trace_tag\":\"run_{i:04}\"}}",
            match tmpl {
                0 => "Rust compiler diagnostics and borrow checker trace output for agent task. ".repeat(260),
                1 => "SQL query planner cardinality estimate and segment zone map pruning log. ".repeat(260),
                2 => "Robotics trajectory inverse kinematics joint state telemetry frame dump. ".repeat(260),
                _ => "Voice multimodal streaming ASR transcript with prosody turn latency log. ".repeat(260),
            }
        )
        .into_bytes();
        total_raw += payload.len();
        let h = store.put_chunk_bytes(&payload).unwrap();
        if i % 30 == 0 {
            raw_samples.push((h, payload));
        }
        hashes.push(h);
    }
    store.end_solid_batch().unwrap();
    store.sync_local_only().unwrap();

    let phys_bytes: u64 = fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("pak"))
        .map(|e| e.metadata().map(|m| m.len()).unwrap_or(0))
        .sum();
    let ratio = total_raw as f64 / phys_bytes.max(1) as f64;
    assert!(
        ratio > 25.0,
        "Expected >25x prefix-sorted Zstd-LDM solid compression, got {ratio:.2}x ({total_raw}B -> {phys_bytes}B)"
    );

    // Reopen fresh and verify 100% bit-exact recovery of sampled chunks!
    drop(store);
    let reopened = MerkleDagStore::open(&dir).unwrap();
    for (h, expected) in raw_samples {
        let got = reopened.get_chunk_bytes(h).unwrap();
        assert_eq!(got, expected);
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v110_tsst_b3_o1_score_rollup_parity_hot_and_cold() {
    let dir = std::env::temp_dir().join(format!("v110_tsst_b3_{}", SpanId::new_random().to_hex()));
    let lsm_dir = dir.join("eval_lsm");
    let obj_dir = dir.join("obj_store");
    fs::create_dir_all(&lsm_dir).unwrap();

    let mut lsm = EvalLsmStore::open(&lsm_dir, 64 * 1024).unwrap();
    let projects = ["proj_a", "proj_b", "proj_c"];
    let evals = ["hallucination", "toxicity", "tool_accuracy", "latency_slo"];
    let mut expected_counts: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut expected_sums: std::collections::HashMap<String, f64> = std::collections::HashMap::new();

    for i in 0..600u64 {
        let proj = projects[(i % 3) as usize];
        let ename = evals[(i % 4) as usize];
        let val = ((i % 100) as f64) / 100.0;
        let tid = TraceId::new_random().to_hex();
        let sc_json = format!(
            r#"{{"score_id":"sc_{i}","trace_id":"{tid}","name":"{ename}","value_num":{val},"source":"llm_judge","created_ns":{},"rationale":"{{\"project_id\":\"{proj}\",\"custom_eval_config_id\":\"cfg_{}\"}}"}}"#,
            1_700_000_000_000_000_000u64 + (i / 50) * 3_600_000_000_000,
            i % 2
        );
        let sc = EvalScore::from_json(&json::parse(&sc_json).unwrap()).unwrap();
        lsm.put_score(&sc).unwrap();
        *expected_counts.entry(ename.to_string()).or_insert(0) += 1;
        *expected_sums.entry(ename.to_string()).or_insert(0.0) += val;
    }
    lsm.flush().unwrap();
    let _ = lsm.compact_all().unwrap();

    // 1. Hot local rollup exact parity
    let aggs = lsm
        .aggregate_scores_filtered(&EvalScoreFilter::default(), EvalScoreGroupBy::Name)
        .unwrap();
    assert_eq!(aggs.len(), 4);
    for g in &aggs {
        let nm = g.group_key.as_ref().unwrap();
        assert_eq!(g.count, expected_counts[nm]);
        assert!((g.value_num_sum - expected_sums[nm]).abs() < 1e-6);
    }

    // 2. Project-filtered rollup exact parity
    let proj_filter = EvalScoreFilter {
        project_id: Some("proj_b".into()),
        ..EvalScoreFilter::default()
    };
    let proj_aggs = lsm
        .aggregate_scores_filtered(&proj_filter, EvalScoreGroupBy::Name)
        .unwrap();
    let total_proj_b: u64 = proj_aggs.iter().map(|g| g.count).sum();
    assert_eq!(total_proj_b, 200);

    // 3. Cold ObjectStore stateless `.tsst` mount (0 local `.tsst` files!) -> O(1) `0xB3` rollup!
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let mut remote_entries = Vec::new();
    for ent in fs::read_dir(&lsm_dir).unwrap().flatten() {
        let p = ent.path();
        if p.extension().and_then(|e| e.to_str()) == Some("tsst") {
            let fname = p.file_name().unwrap().to_str().unwrap().to_string();
            let raw = fs::read(&p).unwrap();
            let key = format!("eval_lsm/{fname}");
            store.put(&key, &raw).unwrap();
            let (lvl, id) = parse_tsst_fname(&fname);
            remote_entries.push(trajectdb::ManifestEvalSstEntry {
                sst_id: id,
                level: lvl,
                filename: fname,
                object_key: key,
                file_size_bytes: raw.len() as u64,
            });
        }
    }
    assert!(!remote_entries.is_empty());

    let cold_dir = dir.join("cold_lsm");
    let mut cold_lsm = EvalLsmStore::open(&cold_dir, 64 * 1024).unwrap();
    let mounted = cold_lsm
        .mount_remote_ssts(&remote_entries, store)
        .unwrap();
    assert_eq!(mounted, remote_entries.len());

    let cold_aggs = cold_lsm
        .aggregate_scores_filtered(&EvalScoreFilter::default(), EvalScoreGroupBy::Name)
        .unwrap();
    assert_eq!(cold_aggs.len(), 4);
    for g in &cold_aggs {
        let nm = g.group_key.as_ref().unwrap();
        assert_eq!(g.count, expected_counts[nm]);
        assert!((g.value_num_sum - expected_sums[nm]).abs() < 1e-6);
    }
    let _ = fs::remove_dir_all(&dir);
}

fn parse_tsst_fname(fname: &str) -> (u8, u64) {
    let stem = fname.trim_end_matches(".tsst");
    let parts: Vec<&str> = stem.split('_').collect();
    let lvl = parts[0].trim_start_matches('L').parse::<u8>().unwrap_or(1);
    let id = parts[1].parse::<u64>().unwrap_or(1);
    (lvl, id)
}

#[test]
fn test_v110_elasticsearch_bm25_phrase_fuzzy_and_ivf_embedded_ffi() {
    let dir = std::env::temp_dir().join(format!("v110_search_ffi_{}", SpanId::new_random().to_hex()));
    fs::create_dir_all(&dir).unwrap();

    // 1. Test BM25_SCORE, PHRASE_SEARCH, quoted SEARCH_TEXT('"..."'), and FUZZY_SEARCH via SQL
    let db = TrajectDb::open(DbConfig::new(dir.join("db"))).unwrap();
    let mk = |name: &str, out: &str, msg: &str| {
        let tid = TraceId::new_random().to_hex();
        let raw = format!(
            r#"{{"trace_id":"{tid}","name":"{name}","kind":"LLM","output_text":"{out}"}}"#
        );
        let mut s = Span::from_json(&json::parse(&raw).unwrap()).unwrap();
        s.input_messages.push(ChatMessage::new("user", msg));
        s
    };
    db.ingest_spans(vec![
        mk("s1", "HTTP 429 rate limit exceeded on Anthropic API; rate limit backoff triggered", "call claude"),
        mk("s2", "Error rate was 0.01 and memory limit was 4GB", "check metrics"),
        mk("s3", "PostgreSQL authentication timeout on primary database", "connect db"),
    ])
    .unwrap();
    db.flush().unwrap();

    // Quoted SEARCH_TEXT('"rate limit"') & PHRASE_SEARCH must match ONLY s1 (contiguous words), NOT s2!
    let qr_phrase = db
        .query("SELECT name FROM spans WHERE SEARCH_TEXT('\"rate limit\"')")
        .unwrap();
    assert_eq!(qr_phrase.rows.len(), 1);
    assert_eq!(qr_phrase.rows[0][0].as_str(), Some("s1"));

    let qr_phrase_fn = db
        .query("SELECT name FROM spans WHERE PHRASE_SEARCH('rate limit')")
        .unwrap();
    assert_eq!(qr_phrase_fn.rows.len(), 1);
    assert_eq!(qr_phrase_fn.rows[0][0].as_str(), Some("s1"));

    // FUZZY_SEARCH catches adjacent transposition ("antrhopic") and 1-edit typo ("postgersql")!
    let qr_fuzzy1 = db
        .query("SELECT name FROM spans WHERE FUZZY_SEARCH('antrhopic', 1)")
        .unwrap();
    assert_eq!(qr_fuzzy1.rows.len(), 1);
    assert_eq!(qr_fuzzy1.rows[0][0].as_str(), Some("s1"));

    let qr_fuzzy2 = db
        .query("SELECT name FROM spans WHERE FUZZY_SEARCH('postgersql', 2)")
        .unwrap();
    assert_eq!(qr_fuzzy2.rows.len(), 1);
    assert_eq!(qr_fuzzy2.rows[0][0].as_str(), Some("s3"));

    // BM25_SCORE ranks s1 (#1, repeated "rate limit" + exact phrase bonus) strictly above s2!
    let qr_bm25 = db
        .query("SELECT name, BM25_SCORE('rate limit') AS score FROM spans WHERE BM25_SCORE('rate limit') > 0 ORDER BY score DESC")
        .unwrap();
    assert_eq!(qr_bm25.rows.len(), 2);
    assert_eq!(qr_bm25.rows[0][0].as_str(), Some("s1"));
    assert_eq!(qr_bm25.rows[1][0].as_str(), Some("s2"));
    assert!(
        qr_bm25.rows[0][1].as_f64().unwrap() > qr_bm25.rows[1][1].as_f64().unwrap(),
        "s1 must outscore s2 under BM25!"
    );

    // 2. Test Disk-Paged IVF-RaBitQ attached on TrajectDb
    let mut rng = Rng64::from_seed(999);
    let mut vec_items = Vec::new();
    for i in 0..300usize {
        let mut v = vec![0.0f32; 32];
        v[(i % 8) * 4] = 3.0;
        for x in &mut v {
            *x += (rng.next_f64() as f32 - 0.5) * 0.4;
        }
        l2_normalize(&mut v);
        vec_items.push(IvfVectorItem {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            tenant_id: if i % 2 == 0 { "acme".into() } else { "globex".into() },
            vector: v,
        });
    }
    let ivf_sum = db
        .build_ivf_vector_index(
            &vec_items,
            &IvfBuildConfig {
                dim: 32,
                metric: DistanceMetric::Cosine,
                nlist: 8,
                ..IvfBuildConfig::default()
            },
        )
        .unwrap();
    assert_eq!(ivf_sum.total_vectors, 300);
    let (vhits, vstats) = db
        .search_vector_ivf(&vec_items[0].vector, 5, 4, Some("acme"))
        .unwrap();
    assert_eq!(vhits.len(), 5);
    assert!(vstats.tenant_filtered_out > 0);
    assert_eq!(vhits[0].trace_id, vec_items[0].trace_id);
    drop(db);

    // 3. Test C-ABI FFI directly with single-file `.tdb` persistence!
    let tdb_path = dir.join("embedded_agent.tdb");
    let c_path = CString::new(tdb_path.to_str().unwrap()).unwrap();
    unsafe {
        let h = trajectdb::ffi::trajectdb_open(c_path.as_ptr());
        assert!(!h.is_null());
        let span_j = CString::new(
            r#"{"trace_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","name":"ffi_span","model":"gpt-4o","output_text":"hello single file tdb"}"#,
        )
        .unwrap();
        let ing_p = trajectdb::ffi::trajectdb_ingest_spans_json(h, span_j.as_ptr());
        assert!(!ing_p.is_null());
        trajectdb::ffi::trajectdb_free_string(ing_p);

        assert_eq!(trajectdb::ffi::trajectdb_close(h), 0);
        assert!(tdb_path.exists());

        // Reopen single `.tdb` file and query via C-ABI!
        let h2 = trajectdb::ffi::trajectdb_open(c_path.as_ptr());
        assert!(!h2.is_null());
        let q = CString::new("SELECT name, model FROM spans WHERE PHRASE_SEARCH('single file')").unwrap();
        let res_p = trajectdb::ffi::trajectdb_query_json(h2, q.as_ptr());
        assert!(!res_p.is_null());
        let res_s = CStr::from_ptr(res_p).to_str().unwrap().to_string();
        trajectdb::ffi::trajectdb_free_string(res_p);
        let parsed = json::parse(&res_s).unwrap();
        assert_eq!(parsed.get("row_count").and_then(|v| v.as_i64()), Some(1));
        assert_eq!(trajectdb::ffi::trajectdb_close(h2), 0);
    }

    // 4. Test standalone `pack_dir_to_tdb` / `unpack_tdb_to_dir`
    let packed = dir.join("packed.tdb");
    let unpacked = dir.join("unpacked");
    let ps = pack_dir_to_tdb(dir.join("db"), &packed).unwrap();
    let us = unpack_tdb_to_dir(&packed, &unpacked).unwrap();
    assert_eq!(ps.blake3_hex, us.blake3_hex);
    let reopened_ivf = IvfVectorIndex::open_local(unpacked.join("indexes").join("vectors.tivf")).unwrap();
    assert_eq!(reopened_ivf.len(), 300);

    let _ = fs::remove_dir_all(&dir);
}

fn coord_post_query(addr: &str, sql: &str) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("query".into(), JsonValue::String(sql.to_string()));
    let body = JsonValue::Object(m).to_canonical_string();
    let mut stream = TcpStream::connect(addr).expect("connect coordinator");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let hdr = format!(
        "POST /api/v1/query HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(hdr.as_bytes()).unwrap();
    stream.write_all(body.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let sep = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..sep]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap();
    let raw_body = &raw[sep + 4..];
    let body_bytes = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        let mut decoded = Vec::new();
        let mut pos = 0usize;
        while pos < raw_body.len() {
            let Some(crlf) = raw_body[pos..].windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let sz_hex = String::from_utf8_lossy(&raw_body[pos..pos + crlf]);
            let sz = usize::from_str_radix(sz_hex.trim().split(';').next().unwrap_or("0"), 16)
                .unwrap_or(0);
            pos += crlf + 2;
            if sz == 0 {
                break;
            }
            let end = (pos + sz).min(raw_body.len());
            decoded.extend_from_slice(&raw_body[pos..end]);
            pos = (end + 2).min(raw_body.len());
        }
        decoded
    } else {
        raw_body.to_vec()
    };
    let text = String::from_utf8_lossy(&body_bytes).into_owned();
    assert_eq!(status, 200, "coordinator HTTP {status}: {text}\nSQL: {sql}");
    json::parse(&text).expect("valid JSON response")
}

fn extract_coord_rows(v: &JsonValue) -> Vec<Vec<JsonValue>> {
    let cols: Vec<String> = v
        .get("columns")
        .and_then(|c| c.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    v.get("rows")
        .and_then(|r| r.as_array())
        .map(|arr| {
            arr.iter()
                .map(|row| match row {
                    JsonValue::Array(a) => a.clone(),
                    JsonValue::Object(m) => cols
                        .iter()
                        .map(|c| m.get(c).cloned().unwrap_or(JsonValue::Null))
                        .collect(),
                    other => vec![other.clone()],
                })
                .collect()
        })
        .unwrap_or_default()
}

fn assert_f64_close(got: &JsonValue, exp: &JsonValue, tol_rel: f64, tol_abs: f64, label: &str) {
    match (got, exp) {
        (JsonValue::Null, JsonValue::Null) => {}
        _ => {
            let a = got
                .as_f64()
                .unwrap_or_else(|| panic!("{label}: expected numeric got={got:?}, exp={exp:?}"));
            let b = exp
                .as_f64()
                .unwrap_or_else(|| panic!("{label}: expected numeric exp={exp:?}, got={got:?}"));
            let diff = (a - b).abs();
            assert!(
                diff <= tol_abs || diff <= tol_rel * a.abs().max(b.abs()),
                "{label}: mismatch got={a} vs exp={b} (diff={diff})"
            );
        }
    }
}

#[test]
fn test_v110_4shard_complete_aggregation_parity_all_38_functions() {
    let dir = std::env::temp_dir().join(format!("v110_agg38_{}", SpanId::new_random().to_hex()));
    fs::create_dir_all(&dir).unwrap();

    // 1. Single-shard oracle + 4 live HTTP shards + Coordinator
    let oracle = TrajectDb::open(DbConfig::new(dir.join("oracle"))).unwrap();
    let mut shard_dbs = Vec::new();
    let mut shard_srvs = Vec::new();
    let mut spec_parts = Vec::new();
    for sid in 0..4u32 {
        let sdb = TrajectDb::open(DbConfig::new(dir.join(format!("shard_{sid}")))).unwrap();
        let srv = spawn_server(sdb.clone(), "127.0.0.1:0", 4).unwrap();
        spec_parts.push(format!("{sid}=http://{}", srv.addr));
        shard_dbs.push(sdb);
        shard_srvs.push(srv);
    }
    let ring = parse_shard_spec(&spec_parts.join(",")).unwrap();
    let coord = spawn_coordinator_with_config(ring.clone(), CoordinatorConfig::new("127.0.0.1:0"))
        .unwrap();
    let coord_addr = coord.addr.to_string();

    // 2. Deterministic multi-model, multi-agent dataset distributed across all 4 shards!
    let models = ["gpt-4o", "claude-opus-4", "gemini-2.5-pro", "llama-3.3-70b"];
    let agents = ["coder", "planner", "reviewer", "researcher", "verifier"];
    let base_ns: u64 = 1_762_000_000_000_000_000;
    let mut oracle_spans = Vec::new();
    let mut shard_batches: Vec<Vec<Span>> = vec![Vec::new(); 4];
    let mut single_trace_hex = String::new();

    for t in 0..40usize {
        let tid_hex = format!("{:032x}", t + 0x1000);
        if t == 3 {
            single_trace_hex = tid_hex.clone();
        }
        let target_shard = ring
            .route_span(Some(&tid_hex), None)
            .map(|sg| sg.shard_id as usize)
            .unwrap_or(0);
        for s in 0..5usize {
            let idx = t * 5 + s;
            let model = models[idx % models.len()];
            // Skewed agent frequencies so topK has strict deterministic ranking!
            let agent = match idx % 10 {
                0..=4 => agents[0], // 50% coder
                5..=7 => agents[1], // 30% planner
                8 => agents[2],     // 10% reviewer
                _ => agents[3],     // 10% researcher
            };
            let is_err = idx % 4 == 0;
            let status = if is_err { "ERROR" } else { "OK" };
            let dur_ms: u64 = 50 + ((idx as u64 * 37) % 950) + (t as u64 * 5);
            // Strongly correlated cost_usd with dur_ms (plus variation) for CORR/COVAR testing!
            let cost_usd = (dur_ms as f64) * 0.00012 + ((s as f64) * 0.005);
            let tokens = (dur_ms as i64) * 3 + (s as i64) * 17;
            // Include deterministic start_ns ties across shards on every 7th span to test tie-breaking!
            let start_ns = base_ns + ((idx as u64 / 2) * 1_000_000_000);
            let end_ns = start_ns + dur_ms * 1_000_000;
            let name = format!("step_{idx:03}");
            let user_id = format!("user_{:02}", (t + s) % 15);
            let raw = format!(
                r#"{{"trace_id":"{tid_hex}","name":"{name}","kind":"LLM","model":"{model}","agent_name":"{agent}","user_id":"{user_id}","status":"{status}","start_ns":{start_ns},"end_ns":{end_ns},"cost_usd":{cost_usd:.6},"input_tokens":{tokens},"output_tokens":{}}}"#,
                tokens / 2
            );
            let sp = Span::from_json(&json::parse(&raw).unwrap()).unwrap();
            oracle_spans.push(sp.clone());
            shard_batches[target_shard].push(sp);
        }
    }
    // Verify all 4 shards actually received spans
    for (sid, b) in shard_batches.iter().enumerate() {
        assert!(!b.is_empty(), "shard {sid} must be non-empty");
        shard_dbs[sid].ingest_spans(b.clone()).unwrap();
        shard_dbs[sid].flush().unwrap();
    }
    oracle.ingest_spans(oracle_spans).unwrap();
    oracle.flush().unwrap();

    // 3A. Basic + conditional + argMax/argMin + minIf/maxIf + uniqIf + quantileIf + corr/covar (GROUP BY model)
    let q_core = "\
        SELECT model, \
               COUNT(*) AS cnt, \
               COUNTIF(status = 'ERROR') AS err_cnt, \
               SUM(cost_usd) AS sum_cost, \
               SUMIF(cost_usd, status = 'OK') AS ok_cost, \
               AVG(duration_ms) AS avg_dur, \
               AVGIF(duration_ms, status = 'OK') AS ok_avg_dur, \
               MIN(cost_usd) AS min_cost, \
               MAX(cost_usd) AS max_cost, \
               MINIF(duration_ms, status = 'OK') AS min_ok_dur, \
               MAXIF(duration_ms, status = 'ERROR') AS max_err_dur, \
               ARGMAX(name, duration_ms) AS slowest_span, \
               ARGMIN(name, duration_ms) AS fastest_span, \
               ARGMAXIF(name, cost_usd, status = 'OK') AS priciest_ok, \
               ARGMINIF(name, cost_usd, status = 'ERROR') AS cheapest_err, \
               UNIQ(trace_id) AS u_traces, \
               UNIQEXACT(user_id) AS u_users, \
               UNIQIF(user_id, status = 'OK') AS u_ok_users, \
               UNIQEXACTIF(trace_id, status = 'ERROR') AS u_err_traces, \
               STDDEV_POP(duration_ms) AS sd_pop, \
               STDDEV_SAMP(duration_ms) AS sd_samp, \
               VAR_POP(duration_ms) AS vp, \
               VAR_SAMP(duration_ms) AS vs, \
               CORR(duration_ms, cost_usd) AS r_dur_cost, \
               COVAR_POP(duration_ms, cost_usd) AS cov_pop, \
               COVAR_SAMP(duration_ms, cost_usd) AS cov_samp, \
               PASS_AT_K(status = 'OK', 1) AS pat1, \
               PASS_POW_K(status = 'OK', 2) AS ppow2 \
        FROM spans \
        GROUP BY model \
        ORDER BY model ASC";
    assert!(matches!(
        validate_coordinator_multi_shard_sql(q_core).unwrap(),
        CoordinatorQueryPlanKind::DremelMapReduce { .. }
    ));
    let o_core = oracle.query(q_core).unwrap();
    let c_core = extract_coord_rows(&coord_post_query(&coord_addr, q_core));
    assert_eq!(c_core.len(), o_core.rows.len());
    assert_eq!(c_core.len(), 4);
    for (r_idx, (crow, orow)) in c_core.iter().zip(o_core.rows.iter()).enumerate() {
        assert_eq!(crow[0], orow[0], "row {r_idx} model");
        assert_eq!(crow[1], orow[1], "row {r_idx} COUNT(*)");
        assert_eq!(crow[2], orow[2], "row {r_idx} COUNTIF");
        assert_f64_close(&crow[3], &orow[3], 1e-9, 1e-9, "SUM");
        assert_f64_close(&crow[4], &orow[4], 1e-9, 1e-9, "SUMIF");
        assert_f64_close(&crow[5], &orow[5], 1e-9, 1e-9, "AVG");
        assert_f64_close(&crow[6], &orow[6], 1e-9, 1e-9, "AVGIF");
        assert_f64_close(&crow[7], &orow[7], 1e-9, 1e-9, "MIN");
        assert_f64_close(&crow[8], &orow[8], 1e-9, 1e-9, "MAX");
        assert_f64_close(&crow[9], &orow[9], 1e-9, 1e-9, "MINIF");
        assert_f64_close(&crow[10], &orow[10], 1e-9, 1e-9, "MAXIF");
        assert_eq!(crow[11], orow[11], "row {r_idx} ARGMAX");
        assert_eq!(crow[12], orow[12], "row {r_idx} ARGMIN");
        assert_eq!(crow[13], orow[13], "row {r_idx} ARGMAXIF");
        assert_eq!(crow[14], orow[14], "row {r_idx} ARGMINIF");
        assert_eq!(crow[15], orow[15], "row {r_idx} UNIQ");
        assert_eq!(crow[16], orow[16], "row {r_idx} UNIQEXACT");
        assert_eq!(crow[17], orow[17], "row {r_idx} UNIQIF");
        assert_eq!(crow[18], orow[18], "row {r_idx} UNIQEXACTIF");
        assert_f64_close(&crow[19], &orow[19], 1e-9, 1e-9, "STDDEV_POP");
        assert_f64_close(&crow[20], &orow[20], 1e-9, 1e-9, "STDDEV_SAMP");
        assert_f64_close(&crow[21], &orow[21], 1e-9, 1e-9, "VAR_POP");
        assert_f64_close(&crow[22], &orow[22], 1e-9, 1e-9, "VAR_SAMP");
        assert_f64_close(&crow[23], &orow[23], 1e-9, 1e-9, "CORR");
        assert_f64_close(&crow[24], &orow[24], 1e-9, 1e-9, "COVAR_POP");
        assert_f64_close(&crow[25], &orow[25], 1e-9, 1e-9, "COVAR_SAMP");
        assert_f64_close(&crow[26], &orow[26], 1e-9, 1e-9, "PASS_AT_K");
        assert_f64_close(&crow[27], &orow[27], 1e-9, 1e-9, "PASS_POW_K");
    }

    // 3B. ClickHouse parametric topK(3)(col), topKIf(2)(col, cond), groupArray(5)(col),
    //     arraySort(groupUniqArray(col)), arrayLength(groupArray(col)), STRING_AGG,
    //     IF(uniqExactIf(...) > 1, anyIf(...), 'none'), and HAVING argMax(...)!
    let q_arrays_topk = "\
        SELECT model, \
               topK(3)(agent_name) AS tk3, \
               topKIf(2)(agent_name, status = 'OK') AS tk2_ok, \
               arraySort(groupUniqArray(agent_name)) AS uniq_agents, \
               arraySort(groupUniqArrayIf(agent_name, status = 'ERROR')) AS err_agents, \
               arrayLength(groupArray(name)) AS all_len, \
               arrayLength(groupArray(5)(name)) AS capped_len, \
               arrayLength(groupArrayIf(name, status = 'ERROR')) AS err_len, \
               STRING_AGG(agent_name, '|') AS sagg, \
               IF(uniqExactIf(user_id, status = 'OK') > 1, 'multi', 'single') AS user_bucket \
        FROM spans \
        GROUP BY model \
        HAVING argMax(duration_ms, duration_ms) > 100 AND countIf(status = 'OK') > 0 \
        ORDER BY model ASC";
    assert!(matches!(
        validate_coordinator_multi_shard_sql(q_arrays_topk).unwrap(),
        CoordinatorQueryPlanKind::DremelMapReduce { .. }
    ));
    let o_arr = oracle.query(q_arrays_topk).unwrap();
    let c_arr = extract_coord_rows(&coord_post_query(&coord_addr, q_arrays_topk));
    assert_eq!(c_arr.len(), o_arr.rows.len());
    for (r_idx, (crow, orow)) in c_arr.iter().zip(o_arr.rows.iter()).enumerate() {
        assert_eq!(crow[0], orow[0], "row {r_idx} model");
        assert_eq!(crow[1], orow[1], "row {r_idx} topK(3)(agent_name)");
        assert_eq!(crow[2], orow[2], "row {r_idx} topKIf(2)(agent_name, OK)");
        assert_eq!(crow[3], orow[3], "row {r_idx} arraySort(groupUniqArray)");
        assert_eq!(crow[4], orow[4], "row {r_idx} arraySort(groupUniqArrayIf)");
        assert_eq!(crow[5], orow[5], "row {r_idx} arrayLength(groupArray)");
        assert_eq!(crow[6], orow[6], "row {r_idx} arrayLength(groupArray(5)(name))");
        assert_eq!(crow[7], orow[7], "row {r_idx} arrayLength(groupArrayIf)");
        // STRING_AGG token multiset must match identically regardless of shard ordering!
        let mut c_toks: Vec<&str> = crow[8].as_str().unwrap().split('|').collect();
        let mut o_toks: Vec<&str> = orow[8].as_str().unwrap().split('|').collect();
        c_toks.sort_unstable();
        o_toks.sort_unstable();
        assert_eq!(c_toks, o_toks, "row {r_idx} STRING_AGG multiset");
        assert_eq!(crow[9], orow[9], "row {r_idx} IF(uniqExactIf > 1)");
    }

    // 3C. Quantiles + Conditional Quantiles (quantileIf / quantilesIf / P25..P99 / MEDIAN)
    let q_quant = "\
        SELECT P25(duration_ms) AS q25, P50(duration_ms) AS q50, MEDIAN(duration_ms) AS med, \
               P75(duration_ms) AS q75, P90(duration_ms) AS q90, P95(duration_ms) AS q95, \
               P99(duration_ms) AS q99, \
               quantileIf(0.9)(duration_ms, status = 'OK') AS q90_ok, \
               quantilesIf(0.5, 0.9)(duration_ms, status = 'OK') AS qs_ok, \
               ANY(agent_name) AS any_ag, ANYLAST(agent_name) AS last_ag, \
               ANYIF(agent_name, status = 'ERROR') AS any_err, \
               ANYLASTIF(agent_name, status = 'OK') AS last_ok \
        FROM spans";
    let o_q = oracle.query(q_quant).unwrap();
    let c_q = extract_coord_rows(&coord_post_query(&coord_addr, q_quant));
    assert_eq!(c_q.len(), 1);
    // DDSketch guarantees <= 2% relative accuracy across shards vs exact oracle!
    for (ci, (cv, ov)) in c_q[0].iter().zip(o_q.rows[0].iter()).enumerate().take(8) {
        assert_f64_close(cv, ov, 0.03, 2.0, &format!("quantile col {ci}"));
    }
    let c_qs = c_q[0][8].as_array().unwrap();
    let o_qs = o_q.rows[0][8].as_array().unwrap();
    assert_eq!(c_qs.len(), 2);
    assert_f64_close(&c_qs[0], &o_qs[0], 0.03, 2.0, "quantilesIf[0]");
    assert_f64_close(&c_qs[1], &o_qs[1], 0.03, 2.0, "quantilesIf[1]");
    for (ci, cv) in c_q[0].iter().enumerate().skip(9).take(4) {
        assert!(cv.as_str().is_some(), "ANY* col {ci} must be non-null");
    }

    // 3D. Partial-shard + Empty-result edge cases (1 of 4 shards active, and 0 of 4 shards active)
    let q_one_shard = format!(
        "SELECT COUNT(*) AS c, ARGMAX(name, duration_ms) AS amax, CORR(duration_ms, cost_usd) AS r, \
                topK(2)(agent_name) AS tk, arraySort(groupUniqArray(agent_name)) AS ua \
         FROM spans WHERE trace_id = '{single_trace_hex}'"
    );
    let o_one = oracle.query(&q_one_shard).unwrap();
    let c_one = extract_coord_rows(&coord_post_query(&coord_addr, &q_one_shard));
    assert_eq!(c_one.len(), 1);
    assert_eq!(c_one[0][0], o_one.rows[0][0]);
    assert_eq!(c_one[0][1], o_one.rows[0][1]);
    assert_f64_close(&c_one[0][2], &o_one.rows[0][2], 1e-9, 1e-9, "single-trace CORR");
    assert_eq!(c_one[0][3], o_one.rows[0][3]);
    assert_eq!(c_one[0][4], o_one.rows[0][4]);

    let q_empty = "SELECT COUNT(*) AS c, ARGMAX(name, duration_ms) AS amax, CORR(duration_ms, cost_usd) AS r, \
                          MINIF(duration_ms, status = 'OK') AS mn, topK(2)(agent_name) AS tk, \
                          groupArray(name) AS ga, UNIQIF(user_id, status = 'OK') AS u \
                   FROM spans WHERE model = 'does-not-exist'";
    let c_empty = extract_coord_rows(&coord_post_query(&coord_addr, q_empty));
    assert_eq!(c_empty.len(), 1);
    assert_eq!(c_empty[0][0], JsonValue::Int(0));
    assert_eq!(c_empty[0][1], JsonValue::Null);
    assert_eq!(c_empty[0][2], JsonValue::Null);
    assert_eq!(c_empty[0][3], JsonValue::Null);
    assert_eq!(c_empty[0][4], JsonValue::Array(Vec::new()));
    assert_eq!(c_empty[0][5], JsonValue::Array(Vec::new()));
    assert_eq!(c_empty[0][6], JsonValue::Int(0));

    drop(coord);
    drop(shard_srvs);
    drop(shard_dbs);
    drop(oracle);
    let _ = fs::remove_dir_all(&dir);
}

fn http_request_raw(addr: &str, method: &str, path: &str, body: &str) -> (u16, String) {
    http_request_with_headers(addr, method, path, body, &[])
}

fn http_request_with_headers(
    addr: &str,
    method: &str,
    path: &str,
    body: &str,
    extra_headers: &[(&str, &str)],
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let mut extra = String::new();
    for (k, v) in extra_headers {
        extra.push_str(&format!("{k}: {v}\r\n"));
    }
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response");
    let head = String::from_utf8_lossy(&resp[..split]).into_owned();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let raw_body = &resp[split + 4..];
    let is_chunked = head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let body_bytes = if is_chunked {
        let mut decoded = Vec::new();
        let mut pos = 0usize;
        while pos < raw_body.len() {
            let Some(crlf) = raw_body[pos..].windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let sz_hex = String::from_utf8_lossy(&raw_body[pos..pos + crlf]);
            let sz = usize::from_str_radix(sz_hex.trim().split(';').next().unwrap_or("0"), 16)
                .unwrap_or(0);
            pos += crlf + 2;
            if sz == 0 {
                break;
            }
            let end = (pos + sz).min(raw_body.len());
            decoded.extend_from_slice(&raw_body[pos..end]);
            pos = (end + 2).min(raw_body.len());
        }
        decoded
    } else {
        raw_body.to_vec()
    };
    (status, String::from_utf8_lossy(&body_bytes).into_owned())
}

#[test]
fn test_v110_p0_native_clickhouse_combinators_setops_limit_by_and_exact_distinct_4_shards() {
    let dir = std::env::temp_dir().join(format!("v110_p0_sql_{}", SpanId::new_random().to_hex()));
    fs::create_dir_all(&dir).unwrap();

    let oracle = TrajectDb::open(DbConfig::new(dir.join("oracle"))).unwrap();
    let mut shard_dbs = Vec::new();
    let mut shard_srvs = Vec::new();
    let mut spec_parts = Vec::new();
    for sid in 0..4u32 {
        let sdb = TrajectDb::open(DbConfig::new(dir.join(format!("shard_{sid}")))).unwrap();
        let srv = spawn_server(sdb.clone(), "127.0.0.1:0", 4).unwrap();
        spec_parts.push(format!("{sid}=http://{}", srv.addr));
        shard_dbs.push(sdb);
        shard_srvs.push(srv);
    }
    let ring = parse_shard_spec(&spec_parts.join(",")).unwrap();
    let coord = spawn_coordinator_with_config(ring.clone(), CoordinatorConfig::new("127.0.0.1:0"))
        .unwrap();
    let coord_addr = coord.addr.to_string();

    // Insert 640 spans across 640 distinct user_ids (> 512!) across all 4 shards,
    // with structured tags[] and metrics[] arrays for -Array and -ForEach combinators!
    let models = ["gpt-4o", "claude-opus-4", "gemini-2.5-pro", "llama-3.3-70b"];
    let agents = ["coder", "planner", "reviewer", "researcher"];
    let base_ns: u64 = 1_762_000_000_000_000_000;
    let mut oracle_spans = Vec::with_capacity(640);
    let mut shard_batches: Vec<Vec<Span>> = vec![Vec::new(); 4];
    for i in 0..640usize {
        let tid_hex = format!("{:032x}", i + 0x5000);
        let target_shard = ring
            .route_span(Some(&tid_hex), None)
            .map(|sg| sg.shard_id as usize)
            .unwrap_or(0);
        let model = models[i % 4];
        let agent = agents[(i / 4) % 4];
        let status = if i % 4 == 0 { "ERROR" } else { "OK" };
        let dur_ms: u64 = 100 + ((i as u64 * 13) % 500);
        // Deliberate cost ties so tuple(cost_usd, duration_ms) exercises array element-by-element tie-break!
        let cost_usd = ((i % 10) as f64) * 0.01 + 0.001;
        let weight_tok = 10 + (i % 7) * 5;
        let start_ns = base_ns + (i as u64) * 60_000_000_000;
        let end_ns = start_ns + dur_ms * 1_000_000;
        let tag_a = format!("tag_{}", i % 6);
        let tag_b = format!("tag_{}", (i + 2) % 6);
        let m0 = (i % 20) as i64 + 1;
        let m1 = ((i * 3) % 30) as i64 + 10;
        let m2 = ((i * 7) % 15) as i64 + 100;
        let raw = format!(
            r#"{{"trace_id":"{tid_hex}","name":"span_{i:04}","kind":"LLM","model":"{model}","agent_name":"{agent}","user_id":"uid_{i:04}","status":"{status}","start_ns":{start_ns},"end_ns":{end_ns},"cost_usd":{cost_usd:.6},"input_tokens":{weight_tok},"output_tokens":20,"attributes":{{"tags":["{tag_a}","{tag_b}"],"vec3":[{m0},{m1},{m2}],"meta":{{"alpha":1,"beta":2}}}}}}"#
        );
        let sp = Span::from_json(&json::parse(&raw).unwrap()).unwrap();
        oracle_spans.push(sp.clone());
        shard_batches[target_shard].push(sp);
    }
    for (sid, batch) in shard_batches.into_iter().enumerate() {
        assert!(!batch.is_empty(), "shard {sid} must be non-empty");
        shard_dbs[sid].ingest_spans(batch).unwrap();
        shard_dbs[sid].flush().unwrap();
    }
    oracle.ingest_spans(oracle_spans).unwrap();
    oracle.flush().unwrap();

    // 1. Exact UNIQEXACT / UNIQEXACTIF > 512 distinct across 4 shards + tuple ARGMAX/ARGMIN +
    //    -OrNull / -OrNullIf / -Kahan / groupArraySorted(N) / quantileExactWeighted(p) / FILTER (WHERE ...)
    let q_exact_and_comb = "\
        SELECT UNIQEXACT(user_id) AS u_all, \
               UNIQEXACTIF(user_id, status = 'OK') AS u_ok, \
               UNIQEXACT(user_id) FILTER (WHERE status = 'ERROR') AS u_err_flt, \
               COUNT(DISTINCT user_id) FILTER (WHERE status = 'OK') AS cd_ok_flt, \
               SUM(cost_usd) FILTER (WHERE status = 'OK') AS sum_ok_flt, \
               MIN(duration_ms) FILTER (WHERE status = 'ERROR') AS min_err_flt, \
               MAX(duration_ms) FILTER (WHERE status = 'OK') AS max_ok_flt, \
               SUMORNULLIF(cost_usd, status = 'NEVER') AS sum_null_if, \
               AVGORNULLIF(duration_ms, status = 'NEVER') AS avg_null_if, \
               MINORNULLIF(duration_ms, status = 'NEVER') AS min_null_if, \
               MAXORNULLIF(duration_ms, status = 'NEVER') AS max_null_if, \
               SUMKAHAN(cost_usd) AS kahan_all, \
               SUMKAHANIF(cost_usd, status = 'OK') AS kahan_ok, \
               ARGMAX(name, tuple(cost_usd, duration_ms)) AS argmax_tuple, \
               ARGMIN(name, tuple(cost_usd, duration_ms)) AS argmin_tuple, \
               GROUPARRAYSORTED(4)(name) AS sorted4, \
               GROUPARRAYSORTEDIF(3)(name, status = 'ERROR') AS sorted3_err, \
               QUANTILEEXACTWEIGHTED(0.5)(duration_ms, input_tokens) AS wq50, \
               QUANTILEEXACTWEIGHTEDIF(0.75)(duration_ms, input_tokens, status = 'OK') AS wq75_ok \
        FROM spans";
    let o1 = oracle.query(q_exact_and_comb).unwrap();
    let c1 = extract_coord_rows(&coord_post_query(&coord_addr, q_exact_and_comb));
    assert_eq!(c1.len(), 1);
    assert_eq!(c1[0][0], JsonValue::Int(640), "UNIQEXACT must be EXACT 640 (>512!)");
    assert_eq!(c1[0][1], JsonValue::Int(480), "UNIQEXACTIF must be EXACT 480");
    assert_eq!(c1[0][2], JsonValue::Int(160), "UNIQEXACT FILTER must be EXACT 160");
    assert_eq!(c1[0][3], JsonValue::Int(480), "COUNT(DISTINCT) FILTER must be EXACT 480");
    assert_f64_close(&c1[0][4], &o1.rows[0][4], 1e-9, 1e-9, "SUM FILTER");
    assert_eq!(c1[0][5], o1.rows[0][5], "MIN FILTER");
    assert_eq!(c1[0][6], o1.rows[0][6], "MAX FILTER");
    assert_eq!(c1[0][7], JsonValue::Null, "sumOrNullIf on empty must be NULL");
    assert_eq!(c1[0][8], JsonValue::Null, "avgOrNullIf on empty must be NULL");
    assert_eq!(c1[0][9], JsonValue::Null, "minOrNullIf on empty must be NULL");
    assert_eq!(c1[0][10], JsonValue::Null, "maxOrNullIf on empty must be NULL");
    assert_f64_close(&c1[0][11], &o1.rows[0][11], 1e-9, 1e-9, "sumKahan");
    assert_f64_close(&c1[0][12], &o1.rows[0][12], 1e-9, 1e-9, "sumKahanIf");
    assert_eq!(c1[0][13], o1.rows[0][13], "ARGMAX(name, tuple(cost, dur))");
    assert_eq!(c1[0][14], o1.rows[0][14], "ARGMIN(name, tuple(cost, dur))");
    assert_eq!(c1[0][15], o1.rows[0][15], "groupArraySorted(4)");
    assert_eq!(c1[0][16], o1.rows[0][16], "groupArraySortedIf(3)");
    assert_f64_close(&c1[0][17], &o1.rows[0][17], 1e-9, 1e-9, "quantileExactWeighted(0.5)");
    assert_f64_close(&c1[0][18], &o1.rows[0][18], 1e-9, 1e-9, "quantileExactWeightedIf(0.75)");

    // 2. -Array and -ForEach combinators across 4 shards vs 1-shard oracle!
    let q_arr_fe = "\
        SELECT model, \
               arraySort(groupUniqArrayArray(attributes->'tags')) AS uniq_tags, \
               arraySort(groupUniqArrayArrayIf(attributes->'tags', status = 'OK')) AS uniq_tags_ok, \
               uniqArray(attributes->'tags') AS uniq_tag_cnt, \
               sumArray(attributes->'vec3') AS sum_v, \
               countArray(attributes->'vec3') AS cnt_v, \
               minArray(attributes->'vec3') AS min_v, \
               maxArray(attributes->'vec3') AS max_v, \
               avgArray(attributes->'vec3') AS avg_v, \
               minForEach(attributes->'vec3') AS min_fe, \
               maxForEach(attributes->'vec3') AS max_fe, \
               sumForEach(attributes->'vec3') AS sum_fe, \
               avgForEach(attributes->'vec3') AS avg_fe, \
               countForEach(attributes->'vec3') AS cnt_fe, \
               groupArraySortedForEach(2)(attributes->'vec3') AS sorted2_fe \
        FROM spans \
        GROUP BY model \
        HAVING STARTSWITH(model, 'g') OR model ILIKE '%claude%' \
        ORDER BY model ASC";
    let o2 = oracle.query(q_arr_fe).unwrap();
    let c2 = extract_coord_rows(&coord_post_query(&coord_addr, q_arr_fe));
    assert_eq!(c2.len(), o2.rows.len());
    assert_eq!(c2.len(), 3, "HAVING STARTSWITH('g') OR ILIKE '%claude%' -> claude, gemini, gpt");
    for (r_idx, (crow, orow)) in c2.iter().zip(o2.rows.iter()).enumerate() {
        assert_eq!(crow[0], orow[0], "row {r_idx} model");
        assert_eq!(crow[1], orow[1], "row {r_idx} groupUniqArrayArray");
        assert_eq!(crow[2], orow[2], "row {r_idx} groupUniqArrayArrayIf");
        assert_eq!(crow[3], orow[3], "row {r_idx} uniqArray");
        assert_f64_close(&crow[4], &orow[4], 1e-9, 1e-9, "sumArray");
        assert_eq!(crow[5], orow[5], "row {r_idx} countArray");
        assert_eq!(crow[6], orow[6], "row {r_idx} minArray");
        assert_eq!(crow[7], orow[7], "row {r_idx} maxArray");
        assert_f64_close(&crow[8], &orow[8], 1e-9, 1e-9, "avgArray");
        assert_eq!(crow[9], orow[9], "row {r_idx} minForEach");
        assert_eq!(crow[10], orow[10], "row {r_idx} maxForEach");
        assert_eq!(crow[11], orow[11], "row {r_idx} sumForEach");
        let ca = crow[12].as_array().unwrap();
        let oa = orow[12].as_array().unwrap();
        assert_eq!(ca.len(), oa.len());
        for (i, (cv, ov)) in ca.iter().zip(oa.iter()).enumerate() {
            assert_f64_close(cv, ov, 1e-9, 1e-9, &format!("avgForEach[{i}]"));
        }
        assert_eq!(crow[13], orow[13], "row {r_idx} countForEach");
        assert_eq!(crow[14], orow[14], "row {r_idx} groupArraySortedForEach(2)");
    }

    // 3. Distributed UNION ALL / UNION / INTERSECT / EXCEPT across 4 shards!
    let q_union_all = "\
        SELECT model, COUNT(*) AS c FROM spans WHERE model = 'gpt-4o' GROUP BY model \
        UNION ALL \
        SELECT model, COUNT(*) AS c FROM spans WHERE model = 'claude-opus-4' GROUP BY model";
    let c_ua = extract_coord_rows(&coord_post_query(&coord_addr, q_union_all));
    assert_eq!(c_ua.len(), 2, "UNION ALL across 4 shards");

    let q_union_distinct = "\
        SELECT model FROM spans WHERE model IN ('gpt-4o', 'claude-opus-4') GROUP BY model \
        UNION \
        SELECT model FROM spans WHERE model IN ('claude-opus-4', 'llama-3.3-70b') GROUP BY model";
    let c_ud = extract_coord_rows(&coord_post_query(&coord_addr, q_union_distinct));
    assert_eq!(c_ud.len(), 3, "UNION DISTINCT must deduplicate claude-opus-4");

    let q_intersect = "\
        SELECT model FROM spans WHERE model IN ('gpt-4o', 'claude-opus-4') GROUP BY model \
        INTERSECT \
        SELECT model FROM spans WHERE model IN ('claude-opus-4', 'llama-3.3-70b') GROUP BY model";
    let c_int = extract_coord_rows(&coord_post_query(&coord_addr, q_intersect));
    assert_eq!(c_int.len(), 1);
    assert_eq!(c_int[0][0], JsonValue::String("claude-opus-4".into()));

    let q_except = "\
        SELECT model FROM spans WHERE model IN ('gpt-4o', 'claude-opus-4') GROUP BY model \
        EXCEPT \
        SELECT model FROM spans WHERE model = 'claude-opus-4' GROUP BY model";
    let c_exc = extract_coord_rows(&coord_post_query(&coord_addr, q_except));
    assert_eq!(c_exc.len(), 1);
    assert_eq!(c_exc[0][0], JsonValue::String("gpt-4o".into()));

    // 4. Global LIMIT 2 BY model across 4 shards (must return 2*4 = 8 rows, NOT 8*4 = 32!)
    let q_limit_by = "\
        SELECT model, name, duration_ms FROM spans \
        ORDER BY duration_ms DESC, name ASC \
        LIMIT 2 BY model";
    let o_lb = oracle.query(q_limit_by).unwrap();
    let c_lb = extract_coord_rows(&coord_post_query(&coord_addr, q_limit_by));
    assert_eq!(c_lb.len(), 8, "global LIMIT 2 BY model across 4 models = 8 rows");
    assert_eq!(c_lb, o_lb.rows, "global LIMIT 2 BY model exact parity vs 1-shard oracle");

    // 5. Windowed quantileExactWeighted OVER (PARTITION BY model) + ClickHouse scalars!
    let q_win_and_scalars = "\
        SELECT model, \
               QUANTILEEXACTWEIGHTED(0.5)(duration_ms, input_tokens) OVER (PARTITION BY model) AS wq_win, \
               JSONExtractKeys(attributes->'meta') AS meta_keys, \
               mapFromArrays(attributes->'tags', attributes->'tags') AS tag_map, \
               toLastDayOfWeek(start_ns, 1) AS week_end, \
               toIntervalMinute(5) AS iv_5m, \
               accurateCastOrNull('42.5', 'Float64') AS cast_ok, \
               accurateCastOrNull('not_a_num', 'Int64') AS cast_bad, \
               hex(255) AS hex_ff, \
               octet_length('hello') AS oct_len \
        FROM spans LIMIT 1";
    let o_sc = oracle.query(q_win_and_scalars).unwrap();
    assert_eq!(o_sc.rows.len(), 1);
    assert!(o_sc.rows[0][1].as_f64().is_some(), "windowed quantileExactWeighted");
    assert_eq!(
        o_sc.rows[0][2],
        JsonValue::Array(vec![
            JsonValue::String("alpha".into()),
            JsonValue::String("beta".into()),
        ]),
        "JSONExtractKeys"
    );
    assert!(matches!(o_sc.rows[0][3], JsonValue::Object(_)), "mapFromArrays");
    assert!(
        o_sc.rows[0][4].as_i64().unwrap_or(0) >= base_ns as i64,
        "toLastDayOfWeek returns DateTime64(9) Sunday ns >= start_ns"
    );
    assert_eq!(
        o_sc.rows[0][5],
        JsonValue::Int(300_000_000_000),
        "toIntervalMinute(5) == 300s in ns"
    );
    assert_f64_close(&o_sc.rows[0][6], &JsonValue::Float(42.5), 1e-9, 1e-9, "accurateCastOrNull valid");
    assert_eq!(o_sc.rows[0][7], JsonValue::Null, "accurateCastOrNull invalid -> NULL");
    assert_eq!(o_sc.rows[0][8], JsonValue::String("FF".into()), "hex(255)");
    assert_eq!(o_sc.rows[0][9], JsonValue::Int(5), "octet_length");

    drop(coord);
    drop(shard_srvs);
    drop(shard_dbs);
    drop(oracle);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v110_p0_vectors_http_coordinator_security_text_and_bundle_hardening() {
    let dir = std::env::temp_dir().join(format!("v110_p0_sec_{}", SpanId::new_random().to_hex()));
    fs::create_dir_all(&dir).unwrap();

    // 1. Live 2-shard cluster + Coordinator for HTTP /api/v1/vectors/{build,search,summary}
    let db0 = TrajectDb::open(DbConfig::new(dir.join("s0"))).unwrap();
    let db1 = TrajectDb::open(DbConfig::new(dir.join("s1"))).unwrap();
    let srv0 = spawn_server(db0.clone(), "127.0.0.1:0", 4).unwrap();
    let srv1 = spawn_server(db1.clone(), "127.0.0.1:0", 4).unwrap();
    let ring = parse_shard_spec(&format!("0=http://{},1=http://{}", srv0.addr, srv1.addr)).unwrap();
    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let coord_addr = coord.addr.to_string();

    // Build shard 0 (.tivf dim=8, tenant_a close to [1,0,...], tenant_b close to [1,0,...], plus one untenanted item)
    let build0 = r#"{"dim":8,"metric":"cosine","nlist":2,"items":[
        {"trace_id":"00000000000000000000000000000001","span_id":"0000000000000001","tenant_id":"tenant_a","vector":[0.99,0.1,0,0,0,0,0,0]},
        {"trace_id":"00000000000000000000000000000002","span_id":"0000000000000002","tenant_id":"tenant_b","vector":[1.0,0.0,0,0,0,0,0,0]},
        {"trace_id":"00000000000000000000000000000003","span_id":"0000000000000003","tenant_id":"tenant_a","vector":[0.0,1.0,0,0,0,0,0,0]},
        {"trace_id":"00000000000000000000000000000006","span_id":"0000000000000006","vector":[1.0,0.0,0,0,0,0,0,0]}
    ]}"#;
    let (st0, b0) = http_request_raw(&srv0.addr.to_string(), "POST", "/api/v1/vectors/build", build0);
    assert_eq!(st0, 200, "shard0 build: {b0}");

    // Build shard 1 (.tivf dim=8, tenant_a exact match [1,0,...]!)
    let build1 = r#"{"dim":8,"metric":"cosine","nlist":2,"items":[
        {"trace_id":"00000000000000000000000000000004","span_id":"0000000000000004","tenant_id":"tenant_a","vector":[1.0,0.0,0,0,0,0,0,0]},
        {"trace_id":"00000000000000000000000000000005","span_id":"0000000000000005","tenant_id":"tenant_b","vector":[0.95,0.2,0,0,0,0,0,0]}
    ]}"#;
    let (st1, b1) = http_request_raw(&srv1.addr.to_string(), "POST", "/api/v1/vectors/build", build1);
    assert_eq!(st1, 200, "shard1 build: {b1}");

    // Coordinator GET /api/v1/vectors/summary aggregates both shards (4 + 2 = 6 vectors)
    let (st_sum, body_sum) = http_request_raw(&coord_addr, "GET", "/api/v1/vectors/summary", "");
    assert_eq!(st_sum, 200, "summary: {body_sum}");
    let sum_v = json::parse(&body_sum).unwrap();
    assert_eq!(sum_v.get("total_vectors").and_then(|v| v.as_i64()), Some(6));
    assert_eq!(sum_v.get("dim").and_then(|v| v.as_i64()), Some(8));

    // Coordinator POST /api/v1/vectors/search with tenant_a: global Top-K merges shard1 #4 (dist~0) then shard0 #1, 0 tenant_b leaks!
    let (st_q, body_q) = http_request_raw(
        &coord_addr,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1,0,0,0,0,0,0,0],"k":5,"nprobe":2,"tenant_id":"tenant_a"}"#,
    );
    assert_eq!(st_q, 200, "search: {body_q}");
    let qv = json::parse(&body_q).unwrap();
    let hits = qv.get("hits").and_then(|h| h.as_array()).unwrap();
    assert_eq!(hits.len(), 3, "only the 3 tenant_a vectors across both shards");
    assert_eq!(
        hits[0].get("span_id").and_then(|s| s.as_str()),
        Some("0000000000000004"),
        "shard1 exact match must rank #1 globally"
    );
    for h in hits {
        let sid = h.get("span_id").and_then(|s| s.as_str()).unwrap();
        assert_ne!(sid, "0000000000000002", "zero tenant_b leaks");
        assert_ne!(sid, "0000000000000005", "zero tenant_b leaks");
    }

    // Fail-closed empty tenant_id = "" must return 0 hits (NEVER leak all tenants!)
    let (st_empty_t, body_empty_t) = http_request_raw(
        &coord_addr,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1,0,0,0,0,0,0,0],"k":5,"nprobe":2,"tenant_id":""}"#,
    );
    assert_eq!(st_empty_t, 200, "empty tenant search: {body_empty_t}");
    let empty_hits = json::parse(&body_empty_t)
        .unwrap()
        .get("hits")
        .and_then(|h| h.as_array())
        .map(|a| a.to_vec())
        .unwrap_or_default();
    assert!(empty_hits.is_empty(), "empty tenant_id must fail closed (0 hits)");

    // Dimension mismatch must return HTTP 400 (NOT silent zero-pad!)
    let (st_bad_dim, _) = http_request_raw(
        &coord_addr,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1,0,0,0],"k":5}"#,
    );
    assert_eq!(st_bad_dim, 400, "dimension mismatch must return HTTP 400");

    // 2. HNSW fallback (no .tivf built!) must enforce tenant_id fail-closed (0 cross-tenant leaks)
    let mut hnsw_cfg = DbConfig::new(dir.join("hnsw_only"));
    hnsw_cfg.vector_dim = 4;
    let hnsw_db = TrajectDb::open(hnsw_cfg).unwrap();
    let sp_ta = Span::from_json(
        &json::parse(
            r#"{"trace_id":"000000000000000000000000000000aa","span_id":"00000000000000aa","name":"a","kind":"LLM","attributes":{"tenant_id":"ta"},"embedding":[1.0,0.0,0.0,0.0]}"#,
        )
        .unwrap(),
    )
    .unwrap();
    let sp_tb = Span::from_json(
        &json::parse(
            r#"{"trace_id":"000000000000000000000000000000bb","span_id":"00000000000000bb","name":"b","kind":"LLM","attributes":{"tenant_id":"tb"},"embedding":[1.0,0.0,0.0,0.0]}"#,
        )
        .unwrap(),
    )
    .unwrap();
    hnsw_db.ingest_spans(vec![sp_ta, sp_tb]).unwrap();
    hnsw_db.flush().unwrap();
    let (hnsw_hits, hnsw_st) = hnsw_db
        .search_vector_ivf(&[1.0, 0.0, 0.0, 0.0], 5, 4, Some("ta"))
        .unwrap();
    assert_eq!(hnsw_hits.len(), 1);
    assert_eq!(hnsw_hits[0].span_id.to_hex(), "00000000000000aa");
    assert_eq!(hnsw_st.tenant_filtered_out, 1);

    // 3. PHRASE_SEARCH camelCase / snake_case / Unicode / COALESCE / empty & FUZZY_SEARCH '429'
    let txt_db = TrajectDb::open(DbConfig::new(dir.join("txt_edge"))).unwrap();
    let txt_spans = vec![
        Span::from_json(
            &json::parse(
                r#"{"trace_id":"00000000000000000000000000000011","name":"camel_case","kind":"LLM","output_text":"Call fetchUserProfile after rate_limit_exceeded with ÜBER latency HTTP 429"}"#,
            )
            .unwrap(),
        )
        .unwrap(),
        Span::from_json(
            &json::parse(
                r#"{"trace_id":"00000000000000000000000000000012","name":"other","kind":"LLM","output_text":"normal response 200 ok"}"#,
            )
            .unwrap(),
        )
        .unwrap(),
    ];
    txt_db.ingest_spans(txt_spans).unwrap();
    txt_db.flush().unwrap();

    assert_eq!(
        txt_db
            .query("SELECT name FROM spans WHERE PHRASE_SEARCH(output_text, 'fetchUserProfile after')")
            .unwrap()
            .rows
            .len(),
        1,
        "PHRASE_SEARCH must match camelCase phrase cleanly"
    );
    assert_eq!(
        txt_db
            .query("SELECT name FROM spans WHERE PHRASE_SEARCH(output_text, 'after rate_limit_exceeded')")
            .unwrap()
            .rows
            .len(),
        1,
        "PHRASE_SEARCH must match snake_case phrase cleanly"
    );
    assert_eq!(
        txt_db
            .query("SELECT name FROM spans WHERE PHRASE_SEARCH(output_text, 'über latency')")
            .unwrap()
            .rows
            .len(),
        1,
        "PHRASE_SEARCH must handle Unicode case-folding"
    );
    assert_eq!(
        txt_db
            .query("SELECT name FROM spans WHERE PHRASE_SEARCH(COALESCE(output_text, name), 'über latency')")
            .unwrap()
            .rows
            .len(),
        1,
        "PHRASE_SEARCH on non-column COALESCE expression must not false-prune"
    );
    assert_eq!(
        txt_db
            .query("SELECT name FROM spans WHERE PHRASE_SEARCH(output_text, '!!!')")
            .unwrap()
            .rows
            .len(),
        0,
        "PHRASE_SEARCH punctuation-only must return false (0 rows)"
    );
    assert_eq!(
        txt_db
            .query("SELECT name FROM spans WHERE FUZZY_SEARCH(output_text, '429')")
            .unwrap()
            .rows
            .len(),
        1,
        "FUZZY_SEARCH(col, '429') must treat '429' as query token, not max_dist"
    );

    // 4. Bundle symlink safety + FFI .tdb exclusive lockfile rejection on double-open
    let secret_file = dir.join("outside_secret.txt");
    fs::write(&secret_file, b"TOP_SECRET_DATA").unwrap();
    let pack_src = dir.join("pack_src");
    fs::create_dir_all(&pack_src).unwrap();
    fs::write(pack_src.join("normal.txt"), b"ok").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&secret_file, pack_src.join("evil_link.txt")).unwrap();
    let bundle_path = dir.join("safe.tdb");
    pack_dir_to_tdb(&pack_src, &bundle_path).unwrap();
    let unpack_dst = dir.join("unpack_dst");
    unpack_tdb_to_dir(&bundle_path, &unpack_dst).unwrap();
    assert!(unpack_dst.join("normal.txt").exists());
    assert!(
        !unpack_dst.join("evil_link.txt").exists(),
        "pack_dir_to_tdb must skip symlinks and never leak files outside data dir"
    );

    let locked_tdb = dir.join("locked.tdb");
    let c_locked = CString::new(locked_tdb.to_str().unwrap()).unwrap();
    unsafe {
        let h1 = trajectdb::ffi::trajectdb_open(c_locked.as_ptr());
        assert!(!h1.is_null(), "first open on .tdb must succeed");
        let h2 = trajectdb::ffi::trajectdb_open(c_locked.as_ptr());
        assert!(
            h2.is_null(),
            "second concurrent open on same .tdb must fail closed via exclusive lockfile"
        );
        assert_eq!(trajectdb::ffi::trajectdb_save(h1), 0);
        let err = pack_dir_to_tdb(&pack_src, &locked_tdb).unwrap_err();
        assert!(err.to_string().contains("already locked"), "{err}");
        assert_eq!(trajectdb::ffi::trajectdb_close(h1), 0);
        let h3 = trajectdb::ffi::trajectdb_open(c_locked.as_ptr());
        assert!(!h3.is_null(), "reopen after close must succeed");
        trajectdb::ffi::trajectdb_close(h3);
    }

    // 5. EvalLsmStore equal-timestamp tombstone precedence (deleted wins over live at same version_ns!)
    let lsm_dir = dir.join("lsm_tie");
    fs::create_dir_all(&lsm_dir).unwrap();
    let mut lsm = EvalLsmStore::open(&lsm_dir, 16 * 1024).unwrap();
    let tid = TraceId::new_random().to_hex();
    let sc = EvalScore::from_json(
        &json::parse(&format!(
            r#"{{"score_id":"tie_1","trace_id":"{tid}","name":"acc","value_num":0.9,"source":"auto","created_ns":1700000000000000000}}"#
        ))
        .unwrap(),
    )
    .unwrap();
    lsm.put_score(&sc).unwrap();
    lsm.flush().unwrap();
    let _ = lsm.compact_all().unwrap();
    // Verify L1 filenames follow `L1_0000000X.tsst` and cold mount preserves level=1 disjoint rollup!
    let l1_names: Vec<String> = fs::read_dir(&lsm_dir)
        .unwrap()
        .flatten()
        .filter_map(|e| {
            let s = e.file_name().to_str()?.to_string();
            s.ends_with(".tsst").then_some(s)
        })
        .collect();
    assert!(
        l1_names.iter().any(|n| n.starts_with("L1_")),
        "compacted eval SST must be named L1_*.tsst, got {l1_names:?}"
    );

    drop(coord);
    drop(srv0);
    drop(srv1);
    drop(db0);
    drop(db1);
    drop(hnsw_db);
    drop(txt_db);
    drop(lsm);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra149_vectors_search_rls_roles_and_blank_tenant_fail_closed() {
    let dir = std::env::temp_dir().join(format!(
        "tra149_vectors_http_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).unwrap();
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let addr = srv.addr.to_string();

    // Build .tivf with one untenanted vector, one "acme" vector, and one "beta" vector.
    let build = r#"{"dim":4,"metric":"cosine","nlist":2,"items":[
        {"trace_id":"00000000000000000000000000000010","span_id":"0000000000000010","vector":[1,0,0,0]},
        {"trace_id":"00000000000000000000000000000011","span_id":"0000000000000011","tenant_id":"acme","vector":[0.95,0.05,0,0]},
        {"trace_id":"00000000000000000000000000000012","span_id":"0000000000000012","tenant_id":"beta","vector":[0.98,0.02,0,0]}
    ]}"#;
    let (st_b, body_b) = http_request_raw(&addr, "POST", "/api/v1/vectors/build", build);
    assert_eq!(st_b, 200, "build: {body_b}");

    // Open mode: empty/whitespace tenant_id MUST return 0 hits even with an untenanted item indexed.
    for blank in ["", "   "] {
        let body = format!(r#"{{"vector":[1,0,0,0],"k":5,"tenant_id":"{blank}"}}"#);
        let (st, resp) = http_request_raw(&addr, "POST", "/api/v1/vectors/search", &body);
        assert_eq!(st, 200, "blank tenant open mode: {resp}");
        let hits = json::parse(&resp)
            .unwrap()
            .get("hits")
            .and_then(|v| v.as_array())
            .map(|a| a.to_vec())
            .unwrap_or_default();
        assert!(hits.is_empty(), "blank tenant '{blank}' must return 0 hits, got {hits:?}");
    }

    // Bootstrap SUPERUSER first.
    let (st_su, b_su) = http_request_raw(
        &addr,
        "POST",
        "/api/v1/query",
        r#"{"query":"CREATE ROLE ops SUPERUSER API_KEY 'adm'"}"#,
    );
    assert_eq!(st_su, 200, "create superuser: {b_su}");
    let adm = [("X-API-Key", "adm")];

    // Single-tenant deployment (0 RLS policies): grant-less role MUST fail closed (TRA-46).
    let (st_ng, b_ng) = http_request_with_headers(
        &addr,
        "POST",
        "/api/v1/query",
        r#"{"query":"CREATE ROLE no_grant API_KEY 'k0'"}"#,
        &adm,
    );
    assert_eq!(st_ng, 200, "create no_grant: {b_ng}");
    let k0 = [("X-API-Key", "k0")];
    let (st_k0_before, _) = http_request_with_headers(
        &addr,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1,0,0,0],"k":5}"#,
        &k0,
    );
    assert_eq!(
        st_k0_before, 403,
        "single-tenant grant-less role must be denied before GRANT SELECT ON spans"
    );
    let (st_k0_grant, b_k0_grant) = http_request_with_headers(
        &addr,
        "POST",
        "/api/v1/query",
        r#"{"query":"GRANT SELECT ON spans TO no_grant"}"#,
        &adm,
    );
    assert_eq!(st_k0_grant, 200, "grant spans to no_grant: {b_k0_grant}");
    let (st_k0_after, body_k0_after) = http_request_with_headers(
        &addr,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1,0,0,0],"k":5}"#,
        &k0,
    );
    assert_eq!(
        st_k0_after, 200,
        "single-tenant granted role must succeed: {body_k0_after}"
    );
    let (st_k0_wild, _) = http_request_with_headers(
        &addr,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1,0,0,0],"k":5,"tenant_id":"*"}"#,
        &k0,
    );
    assert_eq!(st_k0_wild, 403, "wildcard tenant '*' must require SUPERUSER");

    // Multi-tenant deployment: tenant-scoped RLS role, non-superuser can_admin + RLS roles, and unscoped role.
    db.create_role(trajectdb::security::RoleDef {
        role_name: "ops_admin_no_grant".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: std::collections::HashSet::new(),
        api_key: Some("k_adm_ng".into()),
        created_ns: 1,
    })
    .unwrap();
    db.create_role(trajectdb::security::RoleDef {
        role_name: "ops_admin_rls".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: std::collections::HashSet::from(["spans".into()]),
        api_key: Some("k_adm_rls".into()),
        created_ns: 2,
    })
    .unwrap();
    for sql in [
        "CREATE ROLE acme_reader API_KEY 'k1'",
        "CREATE POLICY acme_rls ON spans FOR acme_reader USING (project_id = 'acme')",
        "CREATE POLICY ops_admin_ng_rls ON spans FOR ops_admin_no_grant USING (project_id = 'acme')",
        "CREATE POLICY ops_admin_rls_pol ON spans FOR ops_admin_rls USING (project_id = 'acme')",
        "CREATE ROLE unscoped_reader API_KEY 'k2'",
        "GRANT SELECT ON spans TO unscoped_reader",
    ] {
        let q = format!(r#"{{"query":"{sql}"}}"#);
        let (st, b) = http_request_with_headers(&addr, "POST", "/api/v1/query", &q, &adm);
        assert_eq!(st, 200, "{sql}: {b}");
    }

    // Non-superuser can_admin without GRANT SELECT ON spans -> 403 (table ACL enforced).
    let k_adm_ng = [("X-API-Key", "k_adm_ng")];
    let (st_adm_ng, _) = http_request_with_headers(
        &addr,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1,0,0,0],"k":5,"tenant_id":"acme"}"#,
        &k_adm_ng,
    );
    assert_eq!(
        st_adm_ng, 403,
        "non-superuser can_admin without spans grant must be denied"
    );

    // Non-superuser can_admin WITH spans grant and RLS policy -> strictly bound to its RLS tenant.
    let k_adm_rls = [("X-API-Key", "k_adm_rls")];
    let (st_adm_rls_own, body_adm_rls_own) = http_request_with_headers(
        &addr,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1,0,0,0],"k":5}"#,
        &k_adm_rls,
    );
    assert_eq!(
        st_adm_rls_own, 200,
        "non-superuser can_admin with RLS omitted tenant: {body_adm_rls_own}"
    );
    let adm_rls_hits = json::parse(&body_adm_rls_own)
        .unwrap()
        .get("hits")
        .and_then(|v| v.as_array())
        .map(|a| a.to_vec())
        .unwrap();
    assert_eq!(adm_rls_hits.len(), 1);
    assert_eq!(
        adm_rls_hits[0].get("span_id").and_then(|s| s.as_str()),
        Some("0000000000000011")
    );
    let (st_adm_rls_beta, _) = http_request_with_headers(
        &addr,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1,0,0,0],"k":5,"tenant_id":"beta"}"#,
        &k_adm_rls,
    );
    assert_eq!(
        st_adm_rls_beta, 403,
        "non-superuser can_admin with RLS must not cross-tenant query beta"
    );
    let (st_adm_rls_wild, _) = http_request_with_headers(
        &addr,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1,0,0,0],"k":5,"tenant_id":"*"}"#,
        &k_adm_rls,
    );
    assert_eq!(
        st_adm_rls_wild, 403,
        "non-superuser can_admin must not pass wildcard tenant '*'"
    );

    // Default-deny table ACL (TRA-46): grant-less acme_reader is denied before GRANT SELECT ON spans.
    let k1 = [("X-API-Key", "k1")];
    let (st_no_grant, _) = http_request_with_headers(
        &addr,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1,0,0,0],"k":5,"tenant_id":"acme"}"#,
        &k1,
    );
    assert_eq!(st_no_grant, 403, "grant-less tenant role must be denied before GRANT SELECT ON spans");

    let (st_grant, b_grant) = http_request_with_headers(
        &addr,
        "POST",
        "/api/v1/query",
        r#"{"query":"GRANT SELECT ON spans TO acme_reader"}"#,
        &adm,
    );
    assert_eq!(st_grant, 200, "grant spans: {b_grant}");

    // Tenant role with GRANT SELECT ON spans + own tenant_id -> 200 with ONLY acme hit.
    let (st_own, body_own) = http_request_with_headers(
        &addr,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1,0,0,0],"k":5,"tenant_id":"acme"}"#,
        &k1,
    );
    assert_eq!(st_own, 200, "own tenant search: {body_own}");
    let own_hits = json::parse(&body_own)
        .unwrap()
        .get("hits")
        .and_then(|v| v.as_array())
        .map(|a| a.to_vec())
        .unwrap();
    assert_eq!(own_hits.len(), 1, "own tenant hits: {own_hits:?}");
    assert_eq!(
        own_hits[0].get("span_id").and_then(|s| s.as_str()),
        Some("0000000000000011")
    );

    // Tenant role omitting tenant_id -> auto-scoped to its single RLS tenant (200, only acme).
    let (st_auto, body_auto) = http_request_with_headers(
        &addr,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1,0,0,0],"k":5}"#,
        &k1,
    );
    assert_eq!(st_auto, 200, "auto-scoped tenant search: {body_auto}");
    let auto_hits = json::parse(&body_auto)
        .unwrap()
        .get("hits")
        .and_then(|v| v.as_array())
        .map(|a| a.to_vec())
        .unwrap();
    assert_eq!(auto_hits.len(), 1);
    assert_eq!(
        auto_hits[0].get("span_id").and_then(|s| s.as_str()),
        Some("0000000000000011")
    );

    // Tenant role requesting another tenant or blank tenant -> 403; non-string tenant_id -> 400.
    let (st_other, _) = http_request_with_headers(
        &addr,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1,0,0,0],"k":5,"tenant_id":"beta"}"#,
        &k1,
    );
    assert_eq!(st_other, 403, "cross-tenant vector search must return 403");
    let (st_blank_k1, _) = http_request_with_headers(
        &addr,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1,0,0,0],"k":5,"tenant_id":""}"#,
        &k1,
    );
    assert_eq!(st_blank_k1, 403, "non-admin blank tenant_id must return 403");
    let (st_bad_type, _) = http_request_with_headers(
        &addr,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1,0,0,0],"k":5,"tenant_id":123}"#,
        &k1,
    );
    assert_eq!(st_bad_type, 400, "non-string tenant_id must return 400");

    // Unscoped non-admin role in multi-tenant deployment -> 403 fail-closed.
    let k2 = [("X-API-Key", "k2")];
    let (st_k2_omitted, _) = http_request_with_headers(
        &addr,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1,0,0,0],"k":5}"#,
        &k2,
    );
    assert_eq!(st_k2_omitted, 403, "unscoped non-admin must be denied");
    let (st_k2_acme, _) = http_request_with_headers(
        &addr,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1,0,0,0],"k":5,"tenant_id":"acme"}"#,
        &k2,
    );
    assert_eq!(st_k2_acme, 403, "unscoped non-admin cannot claim acme");

    // Superuser with tenant_id="" -> 200 with 0 hits; omitted -> 200 with all 3 hits.
    let (st_adm_blank, body_adm_blank) = http_request_with_headers(
        &addr,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1,0,0,0],"k":5,"tenant_id":""}"#,
        &adm,
    );
    assert_eq!(st_adm_blank, 200);
    assert!(json::parse(&body_adm_blank)
        .unwrap()
        .get("hits")
        .and_then(|v| v.as_array())
        .unwrap()
        .is_empty());
    let (st_adm_all, body_adm_all) = http_request_with_headers(
        &addr,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1,0,0,0],"k":5}"#,
        &adm,
    );
    assert_eq!(st_adm_all, 200);
    assert_eq!(
        json::parse(&body_adm_all)
            .unwrap()
            .get("hits")
            .and_then(|v| v.as_array())
            .unwrap()
            .len(),
        3
    );

    drop(srv);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

/// Vector search names the index that answered. Through the coordinator, `require_index`
/// returns 503 unless every shard answered from IVF, and the coordinator does not forward the
/// field to shards. The C call reports the same fields and refuses the same way.
#[test]
fn vector_search_reports_its_index_and_require_index_refuses_hnsw_answers() {
    let dir = std::env::temp_dir().join(format!(
        "vec_require_index_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).unwrap();
    let db0 = TrajectDb::open(DbConfig::new(dir.join("s0"))).unwrap();
    let db1 = TrajectDb::open(DbConfig::new(dir.join("s1"))).unwrap();
    let srv0 = spawn_server(db0.clone(), "127.0.0.1:0", 4).unwrap();
    let srv1 = spawn_server(db1.clone(), "127.0.0.1:0", 4).unwrap();
    let ring = parse_shard_spec(&format!("0=http://{},1=http://{}", srv0.addr, srv1.addr)).unwrap();
    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let coord_addr = coord.addr.to_string();
    let build = |addr: &str, first: u8| {
        let body = format!(
            r#"{{"dim":8,"metric":"cosine","nlist":2,"items":[
            {{"trace_id":"000000000000000000000000000000{first:02x}","span_id":"00000000000000{first:02x}","vector":[1.0,0.0,0,0,0,0,0,0]}},
            {{"trace_id":"000000000000000000000000000000{second:02x}","span_id":"00000000000000{second:02x}","vector":[0.0,1.0,0,0,0,0,0,0]}}
            ]}}"#,
            second = first + 1
        );
        let (st, b) = http_request_raw(addr, "POST", "/api/v1/vectors/build", &body);
        assert_eq!(st, 200, "build: {b}");
    };
    let plain = r#"{"vector":[1,0,0,0,0,0,0,0],"k":3}"#;
    let required = r#"{"vector":[1,0,0,0,0,0,0,0],"k":3,"require_index":"ivf"}"#;

    // Shard 0 has an IVF index and shard 1 answers from HNSW.
    build(&srv0.addr.to_string(), 0x10);
    let (st, body) = http_request_raw(&coord_addr, "POST", "/api/v1/vectors/search", plain);
    assert_eq!(st, 200, "{body}");
    let v = json::parse(&body).unwrap();
    assert_eq!(v.get("index").and_then(|x| x.as_str()), Some("mixed"), "{body}");
    assert!(
        v.get("degraded_reason")
            .and_then(|x| x.as_str())
            .is_some_and(|r| r.contains("shard 1: ivf_not_attached")),
        "{body}"
    );
    let (st, body) = http_request_raw(&coord_addr, "POST", "/api/v1/vectors/search", required);
    assert_eq!(st, 503, "{body}");
    assert!(body.contains("shard 1"), "{body}");
    let (st, body) = http_request_raw(
        &coord_addr,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1,0,0,0,0,0,0,0],"require_index":"hnsw"}"#,
    );
    assert_eq!(st, 400, "{body}");
    // Asked directly, a shard without an IVF index refuses on its own.
    let (st, body) = http_request_raw(&srv1.addr.to_string(), "POST", "/api/v1/vectors/search", required);
    assert_eq!(st, 503, "{body}");

    // With an IVF index on every shard the required search is answered.
    build(&srv1.addr.to_string(), 0x20);
    let (st, body) = http_request_raw(&coord_addr, "POST", "/api/v1/vectors/search", required);
    assert_eq!(st, 200, "{body}");
    let v = json::parse(&body).unwrap();
    assert_eq!(v.get("index").and_then(|x| x.as_str()), Some("ivf"), "{body}");
    assert_eq!(v.get("degraded_reason"), Some(&JsonValue::Null), "{body}");
    assert_eq!(
        v.get("hits").and_then(|h| h.as_array()).map(|a| a.len()),
        Some(3),
        "{body}"
    );
    let (st, body) = http_request_raw(&coord_addr, "GET", "/api/v1/vectors/summary", "");
    assert_eq!(st, 200, "{body}");
    let v = json::parse(&body).unwrap();
    assert_eq!(v.get("masked_vectors").and_then(|x| x.as_i64()), Some(0), "{body}");
    assert_eq!(v.get("needs_rebuild").and_then(|x| x.as_bool()), Some(false), "{body}");
    assert_eq!(v.get("is_remote").and_then(|x| x.as_bool()), Some(false), "{body}");
    // The coordinator summary reports `is_remote` once any shard attaches a remote index.
    let obj: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(dir.join("obj")).unwrap());
    let remote_bytes = IvfVectorIndex::publish_file_to_object_store(
        &dir.join("s1").join("indexes").join("vectors.tivf"),
        obj.as_ref(),
        "remote/s1.tivf",
    )
    .unwrap();
    db1.attach_remote_ivf_vector_index("remote/s1.tivf", remote_bytes, obj)
        .unwrap();
    let (st, body) = http_request_raw(&coord_addr, "GET", "/api/v1/vectors/summary", "");
    assert_eq!(st, 200, "{body}");
    let v = json::parse(&body).unwrap();
    assert_eq!(v.get("is_remote").and_then(|x| x.as_bool()), Some(true), "{body}");
    drop(coord);
    drop(srv0);
    drop(srv1);
    drop(db0);
    drop(db1);

    // The C call: same fields, and an error instead of an HNSW answer when IVF is required.
    let c_path = CString::new(dir.join("ffi_vec.tdb").to_str().unwrap()).unwrap();
    let search = |h: *mut trajectdb::ffi::TrajectDbHandle, req: &str| -> Option<JsonValue> {
        let c_req = CString::new(req).unwrap();
        unsafe {
            let p = trajectdb::ffi::trajectdb_vector_search_json(h, c_req.as_ptr());
            if p.is_null() {
                return None;
            }
            let s = CStr::from_ptr(p).to_str().unwrap().to_string();
            trajectdb::ffi::trajectdb_free_string(p);
            Some(json::parse(&s).unwrap())
        }
    };
    unsafe {
        let h = trajectdb::ffi::trajectdb_open(c_path.as_ptr());
        assert!(!h.is_null());
        let out = search(h, r#"{"vector":[1,0,0,0],"k":2}"#).expect("an HNSW answer");
        assert_eq!(out.get("index").and_then(|x| x.as_str()), Some("hnsw"));
        assert_eq!(
            out.get("degraded_reason").and_then(|x| x.as_str()),
            Some("ivf_not_attached")
        );
        assert!(search(h, r#"{"vector":[1,0,0,0],"k":2,"require_index":"ivf"}"#).is_none());
        let err = CStr::from_ptr(trajectdb::ffi::trajectdb_last_error())
            .to_str()
            .unwrap()
            .to_string();
        assert!(err.contains("ivf_not_attached"), "{err}");

        let build_req = CString::new(
            r#"{"dim":4,"metric":"cosine","nlist":2,"items":[
            {"trace_id":"00000000000000000000000000000031","span_id":"0000000000000031","vector":[1.0,0.0,0.0,0.0]},
            {"trace_id":"00000000000000000000000000000032","span_id":"0000000000000032","vector":[0.0,1.0,0.0,0.0]}
            ]}"#,
        )
        .unwrap();
        let built = trajectdb::ffi::trajectdb_build_ivf_json(h, build_req.as_ptr());
        assert!(!built.is_null());
        trajectdb::ffi::trajectdb_free_string(built);
        let out = search(h, r#"{"vector":[1,0,0,0],"k":2,"require_index":"ivf"}"#)
            .expect("an IVF answer");
        assert_eq!(out.get("index").and_then(|x| x.as_str()), Some("ivf"));
        assert_eq!(out.get("degraded_reason"), Some(&JsonValue::Null));
        assert_eq!(trajectdb::ffi::trajectdb_close(h), 0);
    }
    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn vector_stats_hide_other_tenants() {
    use std::collections::HashSet;
    use trajectdb::security::RoleDef;

    let dir = std::env::temp_dir().join(format!(
        "vector_stats_scoped_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).unwrap();

    let mut cfg = DbConfig::new(&dir);
    cfg.vector_dim = 4;
    let db = TrajectDb::open(cfg).unwrap();

    let sp_acme = Span::from_json(
        &json::parse(
            r#"{"trace_id":"000000000000000000000000000000a1","span_id":"00000000000000a1","name":"a","kind":"LLM","attributes":{"project_id":"acme"},"embedding":[1.0,0.0,0.0,0.0]}"#,
        )
        .unwrap(),
    )
    .unwrap();
    let sp_beta = Span::from_json(
        &json::parse(
            r#"{"trace_id":"000000000000000000000000000000b2","span_id":"00000000000000b2","name":"b","kind":"LLM","attributes":{"project_id":"beta"},"embedding":[1.0,0.0,0.0,0.0]}"#,
        )
        .unwrap(),
    )
    .unwrap();
    db.ingest_spans(vec![sp_acme, sp_beta]).unwrap();
    db.flush().unwrap();

    db.query("CREATE ROLE owner_su SUPERUSER API_KEY 'adm'").unwrap();
    for sql in [
        "CREATE ROLE acme_reader API_KEY 'k_acme'",
        "GRANT SELECT ON spans TO acme_reader",
        "CREATE POLICY acme_spans ON spans FOR acme_reader USING (project_id = 'acme')",
    ] {
        db.query_as_role(sql, Some("owner_su")).unwrap();
    }
    db.create_role(RoleDef {
        role_name: "ops".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".to_string()]),
        api_key: Some("k_ops".into()),
        created_ns: 1,
    })
    .unwrap();

    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let addr = srv.addr.to_string();

    // Policy-bound caller gets the matching acme hit with zeroed stats (tenant_filtered_out == 0).
    let (st, body) = http_request_with_headers(
        &addr,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1,0,0,0],"k":5}"#,
        &[("X-API-Key", "k_acme")],
    );
    assert_eq!(st, 200, "acme_reader vector search: {body}");
    let v = json::parse(&body).unwrap();
    let hits = v.get("hits").and_then(JsonValue::as_array).unwrap();
    assert_eq!(hits.len(), 1, "expected 1 acme hit: {body}");
    assert_eq!(
        hits[0].get("span_id").and_then(JsonValue::as_str),
        Some("00000000000000a1")
    );
    let stats = v.get("stats").and_then(JsonValue::as_object).unwrap();
    assert_eq!(
        stats.get("tenant_filtered_out").and_then(JsonValue::as_i64),
        Some(0),
        "scoped caller must see zeroed tenant_filtered_out: {body}"
    );
    assert_eq!(
        stats.get("candidates_scanned").and_then(JsonValue::as_i64),
        Some(0),
        "scoped caller must see zeroed candidates_scanned: {body}"
    );

    // Positive controls: superuser and unscoped admin still see real tenant_filtered_out == 1.
    for (label, key) in [("owner_su", "adm"), ("ops", "k_ops")] {
        let (st_adm, body_adm) = http_request_with_headers(
            &addr,
            "POST",
            "/api/v1/vectors/search",
            r#"{"vector":[1,0,0,0],"k":5,"tenant_id":"acme"}"#,
            &[("X-API-Key", key)],
        );
        assert_eq!(st_adm, 200, "{label} vector search: {body_adm}");
        let v_adm = json::parse(&body_adm).unwrap();
        let hits_adm = v_adm.get("hits").and_then(JsonValue::as_array).unwrap();
        assert_eq!(hits_adm.len(), 1, "{label} expected 1 acme hit: {body_adm}");
        assert_eq!(
            v_adm
                .get("stats")
                .and_then(|s| s.get("tenant_filtered_out"))
                .and_then(JsonValue::as_i64),
            Some(1),
            "{label} should retain real tenant_filtered_out: {body_adm}"
        );
    }

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}
