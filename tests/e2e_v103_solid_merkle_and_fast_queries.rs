//! End-to-end regression tests for TrajectDB v1.0.3:
//! 1. Solid-block Zstd(3) Merkle packfiles (compression ratio, restart durability, scrubber, AEAD encryption).
//! 2. `.ctseg` V2 Zstd compression + `clean_deduped` fast paths (`COUNT(*)`, `COUNT(DISTINCT)`, `GROUP BY SUM`).
//! 3. Compact `TIX2` Zstd dictionary + partitioned FST `(exact, overflow)` + zero-hydration streaming `SEARCH_TEXT`.
//! 4. Vectorized Top-K with `start_time` + `SUM(input_tokens + output_tokens)` + zero-alloc stack-hex HLL.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_test_dir(prefix: &str) -> PathBuf {
    let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_e2e_v103_{prefix}_{}_{}",
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn make_span(name: &str) -> Span {
    let mut obj = BTreeMap::new();
    obj.insert("trace_id".into(), JsonValue::String(TraceId::new_random().to_hex()));
    obj.insert("span_id".into(), JsonValue::String(SpanId::new_random().to_hex()));
    obj.insert("name".into(), JsonValue::String(name.to_string()));
    Span::from_json(&JsonValue::Object(obj)).unwrap()
}

#[test]
fn test_v103_solid_merkle_compression_restart_scrubber_and_aead() {
    for encrypted in [false, true] {
        let dir = temp_test_dir(if encrypted { "solid_aead" } else { "solid_plain" });
        let mut cfg = DbConfig::new(&dir);
        if encrypted {
            cfg.encryption_key = Some([0x5Au8; 32]);
        }

        let mut spans = Vec::new();
        let mut expected_outputs = Vec::new();
        for i in 0..48usize {
            let mut sp = make_span(&format!("llm_step_{i}"));
            sp.kind = SpanKind::Llm;
            sp.model = "gpt-4o".into();
            sp.status = SpanStatus::Ok;
            sp.input_messages.push(ChatMessage::new(
                "system",
                "You are an autonomous reliability assistant verifying solid-block cross-span Zstd compression. ".repeat(30),
            ));
            sp.input_messages.push(ChatMessage::new(
                "user",
                format!("Analyze batch item #{i} telemetry payload: {}", "structured_json_field_value ".repeat(40)),
            ));
            let out = format!("Assistant response #{i}: {}", "detailed reasoning summary ".repeat(40));
            sp.output_text = out.clone();
            sp.attributes.insert(
                "attributes_extra".into(),
                JsonValue::String(format!(
                    r#"{{"batch":{i},"context":"{}"}}"#,
                    "shared_system_prompt_prefix_token ".repeat(120)
                )),
            );
            expected_outputs.push((sp.trace_id, out));
            spans.push(sp);
        }

        {
            let db = TrajectDb::open(cfg.clone()).unwrap();
            db.ingest_spans(spans).unwrap();
            db.flush().unwrap();

            // Verify solid-block Zstd achieves strong cross-span compression (>5x on repetitive LLM payloads)
            let stats = db.stats().unwrap();
            assert!(
                stats.merkle.total_physical_bytes > 0
                    && stats.merkle.total_logical_bytes > stats.merkle.total_physical_bytes * 5,
                "expected >5x solid-block compression, logical={} physical={}",
                stats.merkle.total_logical_bytes,
                stats.merkle.total_physical_bytes
            );

            // Verify scrubber passes cleanly over solid blocks (both plain and AEAD-encrypted)
            let scrub = db.verify_integrity().unwrap();
            assert!(
                scrub.corruptions_found.is_empty(),
                "scrubber reported errors on solid blocks (encrypted={encrypted}): {:?}",
                scrub.corruptions_found
            );
            assert!(scrub.chunks_blake3_verified > 0);
        }

        // Reopen from disk and verify 100% bit-exact payload reconstruction + scrubber!
        {
            let db = TrajectDb::open(cfg).unwrap();
            for (tid, exp_out) in &expected_outputs {
                let got = db.get_trace_spans_hydrated(tid).unwrap();
                assert_eq!(got.len(), 1);
                assert_eq!(got[0].output_text, *exp_out);
                assert_eq!(got[0].input_messages.len(), 2);
                assert!(got[0].attributes.contains_key("attributes_extra"));
            }
            let scrub = db.verify_integrity().unwrap();
            assert!(
                scrub.corruptions_found.is_empty(),
                "scrubber after restart failed (encrypted={encrypted}): {:?}",
                scrub.corruptions_found
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn test_v103_custom_table_ctseg_v2_zstd_and_direct_columnar_agg_fast_paths() {
    let dir = temp_test_dir("ctseg_v2_fast_agg");
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query(
            "CREATE TABLE obs_fast (
                id String,
                trace_id String,
                obs_type String,
                total_cost Float64,
                _version UInt64
            ) ENGINE = ReplacingMergeTree(_version) ORDER BY (id)",
        )
        .unwrap();

        let mut rows = Vec::new();
        for i in 0..300usize {
            let mut m = BTreeMap::new();
            m.insert("id".into(), JsonValue::String(format!("obs_{i:04}")));
            m.insert("trace_id".into(), JsonValue::String(format!("tr_{:03}", i % 50)));
            let ty = match i % 3 {
                0 => "GENERATION",
                1 => "SPAN",
                _ => "EVENT",
            };
            m.insert("obs_type".into(), JsonValue::String(ty.into()));
            m.insert("total_cost".into(), JsonValue::Float(1.5));
            m.insert("_version".into(), JsonValue::Int(1));
            rows.push(m);
        }
        // Add 20 higher-version LWW duplicates before OPTIMIZE
        for i in 0..20usize {
            let mut m = BTreeMap::new();
            m.insert("id".into(), JsonValue::String(format!("obs_{i:04}")));
            m.insert("trace_id".into(), JsonValue::String(format!("tr_{:03}", i % 50)));
            let ty = match i % 3 {
                0 => "GENERATION",
                1 => "SPAN",
                _ => "EVENT",
            };
            m.insert("obs_type".into(), JsonValue::String(ty.into()));
            m.insert("total_cost".into(), JsonValue::Float(2.5));
            m.insert("_version".into(), JsonValue::Int(2));
            rows.push(m);
        }
        db.insert_custom_rows("obs_fast", rows).unwrap();

        // Before OPTIMIZE: LWW must still deduplicate accurately (300 rows, cost = 280*1.5 + 20*2.5 = 470.0)
        let pre = db
            .query("SELECT COUNT(*) AS cnt, COUNT(DISTINCT trace_id) AS u, SUM(total_cost) AS c FROM obs_fast")
            .unwrap();
        assert_eq!(pre.rows[0][0], JsonValue::Int(300));
        assert_eq!(pre.rows[0][1], JsonValue::Int(50));
        assert!((pre.rows[0][2].as_f64().unwrap() - 470.0).abs() < 1e-6);

        // Run OPTIMIZE TABLE FINAL -> writes .ctseg V2 ZSTD and marks `clean_deduped = true`!
        db.query("OPTIMIZE TABLE obs_fast FINAL").unwrap();

        // Verify system.parts reports ZSTD compression codec
        let parts = db
            .query("SELECT compression_codec FROM system.parts WHERE table = 'obs_fast'")
            .unwrap();
        assert_eq!(parts.rows[0][0], JsonValue::String("ZSTD".into()));

        // O(1) COUNT(*) fast path
        let cnt = db.query("SELECT COUNT(*) AS cnt FROM obs_fast").unwrap();
        assert_eq!(cnt.rows[0][0], JsonValue::Int(300));

        // Direct columnar ungrouped COUNT + COUNT(DISTINCT) + SUM
        let agg = db
            .query("SELECT COUNT(*) AS cnt, COUNT(DISTINCT trace_id) AS u, SUM(total_cost) AS c FROM obs_fast")
            .unwrap();
        assert_eq!(agg.rows[0][0], JsonValue::Int(300));
        assert_eq!(agg.rows[0][1], JsonValue::Int(50));
        assert!((agg.rows[0][2].as_f64().unwrap() - 470.0).abs() < 1e-6);

        // Direct columnar GROUP BY + ORDER BY
        let grp = db
            .query("SELECT obs_type, COUNT(*) AS cnt, SUM(total_cost) AS cost FROM obs_fast GROUP BY obs_type ORDER BY obs_type ASC")
            .unwrap();
        assert_eq!(grp.rows.len(), 3);
        assert_eq!(grp.rows[0][0], JsonValue::String("EVENT".into()));
        assert_eq!(grp.rows[0][1], JsonValue::Int(100));
        assert_eq!(grp.rows[1][0], JsonValue::String("GENERATION".into()));
        assert_eq!(grp.rows[1][1], JsonValue::Int(100));
        assert_eq!(grp.rows[2][0], JsonValue::String("SPAN".into()));
        assert_eq!(grp.rows[2][1], JsonValue::Int(100));
    }

    // Reopen from disk -> `clean_deduped` persists in manifest.json & fast path still returns exact answers!
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let agg = db
            .query("SELECT COUNT(*) AS cnt, COUNT(DISTINCT trace_id) AS u, SUM(total_cost) AS c FROM obs_fast")
            .unwrap();
        assert_eq!(agg.rows[0][0], JsonValue::Int(300));
        assert_eq!(agg.rows[0][1], JsonValue::Int(50));
        assert!((agg.rows[0][2].as_f64().unwrap() - 470.0).abs() < 1e-6);

        // Inserting a new higher-version row MUST clear `clean_deduped` and trigger exact LWW again!
        let mut upd = BTreeMap::new();
        upd.insert("id".into(), JsonValue::String("obs_0000".into()));
        upd.insert("trace_id".into(), JsonValue::String("tr_000".into()));
        upd.insert("obs_type".into(), JsonValue::String("GENERATION".into()));
        upd.insert("total_cost".into(), JsonValue::Float(12.5));
        upd.insert("_version".into(), JsonValue::Int(3));
        db.insert_custom_rows("obs_fast", vec![upd]).unwrap();

        let post = db
            .query("SELECT COUNT(*) AS cnt, SUM(total_cost) AS c FROM obs_fast")
            .unwrap();
        assert_eq!(post.rows[0][0], JsonValue::Int(300));
        assert!((post.rows[0][1].as_f64().unwrap() - 480.0).abs() < 1e-6);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v103_partitioned_fst_streaming_search_text_and_start_time_topk() {
    let dir = temp_test_dir("fst_streaming_and_topk");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    let mut spans = Vec::new();
    // 20 large overflow spans (>80 KiB) WITHOUT the needle
    for i in 0..20usize {
        let mut sp = make_span(&format!("big_clean_{i}"));
        sp.start_ns = 1_700_000_000_000_000_000 + (i as u64) * 1_000_000;
        sp.model = "claude-3-5-sonnet".into();
        sp.input_tokens = 100;
        sp.output_tokens = 50;
        sp.attributes.insert(
            "attrs_string".into(),
            JsonValue::String("benign_padding_text ".repeat(4500)), // ~90 KiB -> FST overflow row
        );
        spans.push(sp);
    }
    // 5 normal spans WITH the needle in short text (exact FST trigram matches)
    for i in 0..5usize {
        let mut sp = make_span(&format!("exact_hit_{i}"));
        sp.start_ns = 1_700_000_000_000_000_000 + (100 + i as u64) * 1_000_000;
        sp.model = "gpt-4o".into();
        sp.input_tokens = 200;
        sp.output_tokens = 80;
        sp.output_text = format!("Upstream gateway TIMEOUT on request {i}");
        spans.push(sp);
    }
    // 2 large overflow spans (>80 KiB) WITH the needle past byte 70,000 (verifies Pass-2 overflow soundness!)
    for i in 0..2usize {
        let mut sp = make_span(&format!("overflow_hit_{i}"));
        sp.start_ns = 1_700_000_000_000_000_000 + (200 + i as u64) * 1_000_000;
        sp.model = "gpt-4o".into();
        sp.input_tokens = 300;
        sp.output_tokens = 90;
        let mut big = "benign_padding_text ".repeat(4000);
        big.push_str(" deep_buried_Timeout_marker ");
        big.push_str(&"trailing_padding ".repeat(500));
        sp.attributes.insert("attrs_string".into(), JsonValue::String(big));
        spans.push(sp);
    }

    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();

    // 1. LIMIT 5 should be satisfied cleanly by exact FST hits (zero overflow hydration needed!)
    let lim5 = db
        .query("SELECT id, trace_id, name, model FROM spans WHERE SEARCH_TEXT('timeout') LIMIT 5")
        .unwrap();
    assert_eq!(lim5.rows.len(), 5);

    // 2. LIMIT 10 must find ALL 7 hits (5 exact + 2 deeply buried overflow hits via streaming Merkle scan!)
    let lim10 = db
        .query("SELECT id, trace_id, name, model FROM spans WHERE SEARCH_TEXT('timeout') LIMIT 10")
        .unwrap();
    assert_eq!(lim10.rows.len(), 7);

    // 3. Vectorized Top-K with `start_time` projection + `ORDER BY start_time DESC LIMIT 3`
    let topk = db
        .query("SELECT id, trace_id, name, model, start_time, cost FROM spans ORDER BY start_time DESC LIMIT 3")
        .unwrap();
    assert_eq!(topk.rows.len(), 3);
    assert_eq!(topk.rows[0][2], JsonValue::String("overflow_hit_1".into()));
    assert_eq!(topk.rows[1][2], JsonValue::String("overflow_hit_0".into()));
    assert_eq!(topk.rows[2][2], JsonValue::String("exact_hit_4".into()));

    // 4. Vectorized `SUM(input_tokens + output_tokens)` + zero-alloc stack-hex `COUNT(DISTINCT trace_id)`
    let q1 = db
        .query(
            "SELECT COUNT(*) AS cnt, COUNT(DISTINCT trace_id) AS u, SUM(input_tokens + output_tokens) AS tot FROM spans",
        )
        .unwrap();
    assert_eq!(q1.rows[0][0], JsonValue::Int(27));
    assert_eq!(q1.rows[0][1], JsonValue::Int(27));
    let expected_tot = 20 * 150 + 5 * 280 + 2 * 390; // 3000 + 1400 + 780 = 5180
    assert!((q1.rows[0][2].as_f64().unwrap() - expected_tot as f64).abs() < 1e-6);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v103_zdf2_corrupted_toc_entry_is_rejected_not_served_as_wrong_bytes() {
    fn copy_dir_recursive(src: &std::path::Path, dst: &std::path::Path) {
        fs::create_dir_all(dst).unwrap();
        for entry in fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let ty = entry.file_type().unwrap();
            let dst_path = dst.join(entry.file_name());
            if ty.is_dir() {
                copy_dir_recursive(&entry.path(), &dst_path);
            } else {
                fs::copy(entry.path(), dst_path).unwrap();
            }
        }
    }

    let src_dir = temp_test_dir("zdf2_toc_src");
    let mut spans = Vec::new();
    let mut expected_outputs = Vec::new();
    for i in 0..48usize {
        let mut sp = make_span(&format!("zdf2_toc_step_{i}"));
        sp.kind = SpanKind::Llm;
        sp.model = "gpt-4o".into();
        sp.status = SpanStatus::Ok;
        sp.input_messages.push(ChatMessage::new(
            "system",
            "Shared system prompt context for seekable dictionary solid block testing. ".repeat(30),
        ));
        let out = format!(
            "Unique output #{i:03}: {}",
            "structured reasoning output payload ".repeat(120)
        );
        sp.output_text = out.clone();
        expected_outputs.push((sp.trace_id, out));
        spans.push(sp);
    }

    {
        let db = TrajectDb::open(DbConfig::new(&src_dir)).unwrap();
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
    }

    // Find the ZDF2 solid block inside chunks/pack_*.pak.
    let merkle_dir = src_dir.join("chunks");
    let mut zdf2_pack_rel: Option<(String, usize, usize, usize)> = None;
    for entry in fs::read_dir(&merkle_dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".pak") {
            continue;
        }
        let bytes = fs::read(entry.path()).unwrap();
        let mut pos = 0usize;
        while pos + 44 <= bytes.len() {
            let comp_len =
                u32::from_le_bytes(bytes[pos + 36..pos + 40].try_into().unwrap()) as usize;
            let end = pos + 44 + comp_len;
            if end > bytes.len() {
                break;
            }
            let payload = &bytes[pos + 44..end];
            if payload.len() >= 60 && &payload[0..4] == b"ZDF2" {
                let toc_rel_off =
                    u32::from_le_bytes(payload[4..8].try_into().unwrap()) as usize;
                let toc_count = u32::from_le_bytes(
                    payload[toc_rel_off..toc_rel_off + 4].try_into().unwrap(),
                ) as usize;
                if toc_count >= 10 {
                    zdf2_pack_rel = Some((name, pos + 44 + toc_rel_off, toc_count, comp_len));
                    break;
                }
            }
            pos = end;
        }
        if zdf2_pack_rel.is_some() {
            break;
        }
    }
    let (pack_name, toc_abs_off, toc_count, _) =
        zdf2_pack_rel.expect("fixture must produce a ZDF2 solid block with >= 10 TOC entries");

    // Pick a middle TOC entry corresponding to one of our span output_text chunks.
    let pack_bytes = fs::read(merkle_dir.join(&pack_name)).unwrap();
    let mut target_idx_and_span: Option<(usize, usize)> = None;
    for entry_i in 1..(toc_count - 1) {
        let off = toc_abs_off + 4 + entry_i * 40;
        let mut h = [0u8; 32];
        h.copy_from_slice(&pack_bytes[off..off + 32]);
        let inner_off = u32::from_le_bytes(pack_bytes[off + 32..off + 36].try_into().unwrap());
        let chunk_raw = u32::from_le_bytes(pack_bytes[off + 36..off + 40].try_into().unwrap());
        if inner_off < 8 || chunk_raw < 16 {
            continue;
        }
        // Match against BLAKE3(0x00 || output_text) to locate a real span output chunk.
        for (si, (_, out)) in expected_outputs.iter().enumerate() {
            let mut hasher = trajectdb::crypto::blake3::Blake3Hasher::new();
            hasher.update(&[0x00]);
            hasher.update(out.as_bytes());
            if hasher.finalize() == h {
                target_idx_and_span = Some((entry_i, si));
                break;
            }
        }
        if target_idx_and_span.is_some() {
            break;
        }
    }
    let (target_toc_idx, target_span_idx) =
        target_idx_and_span.expect("must locate a span output_text chunk in ZDF2 TOC");
    let (target_tid, ref target_expected_out) = expected_outputs[target_span_idx];
    let (control_tid, ref control_expected_out) =
        expected_outputs[(target_span_idx + 1) % expected_outputs.len()];
    let entry_abs = toc_abs_off + 4 + target_toc_idx * 40;

    // Variant 1: flip low bit of inner_off (byte +32).
    // Variant 2: flip low bit of raw_len (byte +36).
    // Variant 3: flip low bit of 32-byte hash (byte +0).
    for (variant, byte_delta) in [
        ("flip_inner_off", 32usize),
        ("flip_raw_len", 36usize),
        ("flip_hash", 0usize),
    ] {
        let test_dir = temp_test_dir(&format!("zdf2_toc_{variant}"));
        copy_dir_recursive(&src_dir, &test_dir);
        let p = test_dir.join("chunks").join(&pack_name);
        let mut data = fs::read(&p).unwrap();
        data[entry_abs + byte_delta] ^= 0x01;
        fs::write(&p, &data).unwrap();

        let db = TrajectDb::open(DbConfig::new(&test_dir)).unwrap();
        let read_res = db.get_trace_spans_hydrated(&target_tid);
        match read_res {
            Ok(got) => {
                panic!(
                    "{variant}: corrupted ZDF2 TOC entry must not succeed; got output len={} matches_expected={}",
                    got.first().map(|s| s.output_text.len()).unwrap_or(0),
                    got.first().is_some_and(|s| s.output_text == *target_expected_out)
                );
            }
            Err(e) => {
                assert!(
                    matches!(e, trajectdb::error::DbError::Corruption(_)),
                    "{variant}: expected Corruption error for corrupted ZDF2 TOC entry, got: {e:?}"
                );
            }
        }

        // Positive control: an uncorrupted chunk in the same ZDF2 block remains bit-exact readable.
        let ctrl_got = db
            .get_trace_spans_hydrated(&control_tid)
            .unwrap_or_else(|e| panic!("{variant}: healthy sibling chunk failed to read: {e:?}"));
        assert_eq!(ctrl_got.len(), 1);
        assert_eq!(
            ctrl_got[0].output_text, *control_expected_out,
            "{variant}: healthy sibling chunk content mismatch"
        );

        drop(db);
        let _ = fs::remove_dir_all(&test_dir);
    }

    let _ = fs::remove_dir_all(&src_dir);
}
