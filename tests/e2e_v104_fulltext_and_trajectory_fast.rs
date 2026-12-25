//! Petabyte Wave-2 E2E Hardening Verification:
//! - Constant folding (`AND 1000074 = 1000074`, `AND 1 = 2`, `OR 1 = 1`) across planner, SIMD scan/agg, `.ctseg`, and `scores`
//! - Fulltext FST fast-paths (`SEARCH_TEXT` with digits, `SEARCH_TEXT OR`, `positionCaseInsensitive`, `ANY_ATTR_CONTAINS`,
//!   `global_admin_cross_shard_search` `GROUP BY`), Pass-0 verified-first `kth_sort_bound` tightening,
//!   pack-locality-sorted + `Hash256`-memoized overflow verification, and zero false negatives on >64 KiB payloads
//! - `FROM traces WHERE project_id = '...' AND TRAJECTORY '...'` routing & columnar `LightTrajSpan` pushdown
//!   even when the physical ClickHouse `traces` table has rows and dashed UUIDs (`raw_id_active = true`)
//! - Columnar Top-K for `ORDER BY latency_ms DESC LIMIT 25` (`q_04219`), `trace_list_roots` (`q_01632`),
//!   shredded attributes (`q_05412`, `q_05339`, `q_01790`, `q_03381`), and `CustomTableStore::read_rows_filtered_topk`
//! - Wired `EvalLsmStore::{query_scores_filtered, aggregate_scores_filtered}` for `scores` point lookups,
//!   `GROUP BY name`, `GROUP BY toStartOfHour(created_at)`, `PASS_AT_K`, and `scores JOIN spans`!

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::storage::columnar_seg::ColumnarSegment;
use trajectdb::storage::fst_index::FstQueryScope;

fn temp_dir(tag: &str) -> PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "tdb_v104_wave2_{tag}_{}_{}",
        std::process::id(),
        ts
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn dashed_uuid(prefix: u32, idx: u64) -> String {
    format!(
        "{prefix:08x}-{:04x}-7{:03x}-8{:03x}-{idx:012x}",
        (idx >> 16) & 0xffff,
        (idx >> 4) & 0x0fff,
        idx & 0x0fff
    )
}

#[allow(clippy::too_many_arguments)]
fn make_span_with_uuid(
    project_id: &str,
    trace_uuid: &str,
    span_uuid: &str,
    parent_uuid: Option<&str>,
    kind: SpanKind,
    name: &str,
    start_ns: u64,
    dur_ms: u64,
    step_index: u32,
) -> Span {
    let mut sp = Span {
        trace_id: TraceId::parse_flexible(trace_uuid).unwrap(),
        span_id: SpanId(1u64.to_be_bytes()),
        kind,
        name: name.into(),
        start_ns,
        end_ns: start_ns + dur_ms * 1_000_000,
        step_index,
        status: SpanStatus::Ok,
        model: "gpt-4o".into(),
        provider: "openai".into(),
        agent_name: "checkout-agent".into(),
        input_tokens: 120,
        output_tokens: 45,
        cost_usd: 0.0025,
        ..Default::default()
    };
    sp.set_raw_ids(Some(trace_uuid), Some(span_uuid), parent_uuid);
    sp.attributes
        .insert("project_id".into(), JsonValue::String(project_id.into()));
    sp.attributes
        .insert("environment".into(), JsonValue::String("production".into()));
    sp.attributes.insert(
        "service_name".into(),
        JsonValue::String("checkout-agent".into()),
    );
    sp
}

#[test]
fn test_wave2_constant_folding_and_columnar_fast_paths() {
    let dir = temp_dir("const_fold_columnar");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Base timestamp: 2026-11-15T00:00:00Z in Unix nanos
    let base_ns: u64 = 1_794_700_800_000_000_000;
    let pid_elephant = "proj-elephant-001";
    let pid_small = "proj-small-002";
    let models = ["gpt-4o", "claude-3-5-sonnet", "gemini-2-5-pro"];
    let providers = ["openai", "anthropic", "vertex_ai"];
    let services = ["checkout-agent", "support-copilot", "sql-analyst-agent"];

    let mut batch = Vec::with_capacity(2_000);
    for i in 0..2_000u64 {
        let pid = if i % 2 == 0 { pid_elephant } else { pid_small };
        let trace_uuid = dashed_uuid(0x0195_1000, i / 4);
        let root_uuid = dashed_uuid(0x0195_2000, (i / 4) * 4);
        let span_uuid = dashed_uuid(0x0195_2000, i);
        let parent_uuid = if i % 4 == 0 {
            None
        } else {
            Some(root_uuid.as_str())
        };
        let dur_ms = 50 + ((i * 37) % 4_500);
        let mut sp = make_span_with_uuid(
            pid,
            &trace_uuid,
            &span_uuid,
            parent_uuid,
            if i % 4 == 1 {
                SpanKind::Tool
            } else {
                SpanKind::Llm
            },
            &format!("op_{}", i % 11),
            base_ns + i * 1_000_000_000,
            dur_ms,
            (i % 4) as u32,
        );
        sp.model = models[(i % 3) as usize].into();
        sp.provider = providers[(i % 3) as usize].into();
        sp.status_message = if i % 10 == 0 {
            "upstream_ok".into()
        } else {
            String::new()
        };
        sp.attributes.insert(
            "service_name".into(),
            JsonValue::String(services[(i % 3) as usize].into()),
        );
        sp.attributes.insert(
            "llm.temperature".into(),
            JsonValue::Float(((i % 10) as f64) * 0.1),
        );
        sp.attributes
            .insert("agent.step_index".into(), JsonValue::Float((i % 6) as f64));
        sp.attributes.insert(
            "gen_ai.system".into(),
            JsonValue::String(providers[(i % 3) as usize].into()),
        );
        sp.attributes.insert(
            "gen_ai.request.parameters".into(),
            JsonValue::String(format!("preset_{}", i % 5)),
        );
        if i % 4 == 0 {
            sp.attributes
                .insert("call.total_turns".into(), JsonValue::Float(2.0 + (i % 7) as f64));
        }
        batch.push(sp);
        if batch.len() == 500 {
            db.ingest_spans(std::mem::take(&mut batch)).unwrap();
            db.flush().unwrap();
        }
    }
    if !batch.is_empty() {
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }

    // 1. `q_04219` (`span_list_filtered_sorted`): `ORDER BY latency_ms DESC LIMIT 25` WITH `parent_span_id`, `status_message`, and `1000074 = 1000074`!
    let q_sorted_base = format!(
        "SELECT id, trace_id, parent_span_id, project_id, name, status_message, model, latency_ms, start_time \
         FROM spans \
         WHERE project_id = '{pid_elephant}' AND start_time >= '2026-11-15T00:00:00Z' \
           AND model = 'gpt-4o' \
         ORDER BY latency_ms DESC LIMIT 25"
    );
    let q_sorted_busted = format!(
        "SELECT id, trace_id, parent_span_id, project_id, name, status_message, model, latency_ms, start_time \
         FROM spans \
         WHERE project_id = '{pid_elephant}' AND start_time >= '2026-11-15T00:00:00Z' \
           AND model = 'gpt-4o' AND 1000074 = 1000074 \
         ORDER BY latency_ms DESC LIMIT 25"
    );
    let r_base = db.query(&q_sorted_base).unwrap();
    let t0 = Instant::now();
    let r_busted = db.query(&q_sorted_busted).unwrap();
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(r_base.rows.len(), 25);
    assert_eq!(r_busted.rows, r_base.rows);
    for w in r_busted.rows.windows(2) {
        assert!(
            w[0][7].as_f64().unwrap() >= w[1][7].as_f64().unwrap(),
            "ORDER BY latency_ms DESC must be monotonically non-increasing"
        );
    }
    assert!(
        elapsed_ms < 200.0,
        "columnar latency_ms Top-K should be super fast (got {elapsed_ms:.2}ms)"
    );

    // 2. `q_05412` (`attr_numeric_range`): `attributes->'llm.temperature' >= 0.1 AND <= 0.5 ORDER BY latency_ms DESC LIMIT 25` + `1000074 = 1000074`
    let r_num_base = db
        .query(&format!(
            "SELECT id, trace_id, name, model, latency_ms, total_tokens \
             FROM spans \
             WHERE project_id = '{pid_elephant}' \
               AND attributes->'llm.temperature' >= 0.1 \
               AND attributes->'llm.temperature' <= 0.5 \
               AND attributes->'agent.step_index' >= 2 \
             ORDER BY latency_ms DESC LIMIT 25"
        ))
        .unwrap();
    let r_num_busted = db
        .query(&format!(
            "SELECT id, trace_id, name, model, latency_ms, total_tokens \
             FROM spans \
             WHERE project_id = '{pid_elephant}' \
               AND attributes->'llm.temperature' >= 0.1 \
               AND attributes->'llm.temperature' <= 0.5 \
               AND attributes->'agent.step_index' >= 2 \
               AND 1000074 = 1000074 \
             ORDER BY latency_ms DESC LIMIT 25"
        ))
        .unwrap();
    assert_eq!(r_num_base.rows.len(), 25);
    assert_eq!(r_num_busted.rows, r_num_base.rows);

    // 3. `q_05339` & `q_01790` (`attributes.call.total_turns >= 2`, `attributes.gen_ai.system IN (...)`, `ORDER BY start_time DESC, id DESC LIMIT 25`)
    let r_turns = db
        .query(&format!(
            "SELECT id, trace_id, parent_span_id, name, start_time \
             FROM spans \
             WHERE project_id = '{pid_elephant}' \
               AND attributes.call.total_turns >= 4 \
               AND 1000074 = 1000074 \
             ORDER BY start_time DESC, id DESC LIMIT 25"
        ))
        .unwrap();
    assert_eq!(r_turns.rows.len(), 25);
    for row in &r_turns.rows {
        assert_eq!(row[2], JsonValue::Null, "call.total_turns is only on root spans");
    }

    let r_attr_in = db
        .query(&format!(
            "SELECT id, trace_id, parent_span_id, model, start_time \
             FROM spans \
             WHERE project_id = '{pid_elephant}' \
               AND attributes.gen_ai.system IN ('openai', 'anthropic') \
               AND 1000074 = 1000074 \
             ORDER BY start_time DESC, id DESC LIMIT 25"
        ))
        .unwrap();
    assert_eq!(r_attr_in.rows.len(), 25);

    // 4. `q_03381` (`fagi_native_property_catalog_values`): `GROUP BY attributes.gen_ai.request.parameters` + `1000074 = 1000074`
    let r_prop_vals = db
        .query(&format!(
            "SELECT attributes.gen_ai.request.parameters AS attr_value, count() AS occurrence_count \
             FROM spans \
             WHERE project_id = '{pid_elephant}' \
               AND attributes.gen_ai.request.parameters IS NOT NULL \
               AND 1000074 = 1000074 \
             GROUP BY attr_value \
             ORDER BY occurrence_count DESC, attr_value ASC \
             LIMIT 25"
        ))
        .unwrap();
    assert_eq!(r_prop_vals.rows.len(), 5);
    let total_occ: i64 = r_prop_vals
        .rows
        .iter()
        .map(|r| r[1].as_i64().unwrap())
        .sum();
    assert_eq!(total_occ, 1_000);

    // 5. `q_01632` (`trace_list_roots`): `parent_span_id IS NULL` + `service_name` AND `parent_span_id = ''`
    let r_roots = db
        .query(&format!(
            "SELECT trace_id, id AS root_span_id, name, model, status, latency_ms, cost, start_time \
             FROM spans \
             WHERE project_id = '{pid_elephant}' AND parent_span_id IS NULL \
               AND service_name = 'checkout-agent' AND 1000074 = 1000074 \
             ORDER BY start_time DESC LIMIT 50"
        ))
        .unwrap();
    assert_eq!(r_roots.rows.len(), 50);

    // Constant contradiction folding (`1 = 2`) must yield 0 rows cleanly!
    let r_contra = db
        .query(&format!(
            "SELECT id FROM spans WHERE project_id = '{pid_elephant}' AND 1 = 2 LIMIT 10"
        ))
        .unwrap();
    assert!(r_contra.rows.is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_wave2_fulltext_fst_pass0_and_overflow_fast_paths() {
    let dir = temp_dir("fulltext_fst_fast");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    let base_ns: u64 = 1_794_700_800_000_000_000;
    let pid_a = "proj-ft-elephant";
    let pid_b = "proj-ft-large";

    let mut expected_mcp: HashSet<String> = HashSet::new();
    let mut expected_or: HashSet<String> = HashSet::new();
    let mut expected_halluc: HashSet<String> = HashSet::new();
    let mut expected_cite_a = 0i64;
    let mut expected_cite_b = 0i64;
    let mut expected_attr_v9: HashSet<String> = HashSet::new();

    // Shared repetitive >270 KiB padding blob (exceeds 256 KiB budget so `core_overflow_rows` is exercised!)
    let big_pad = "multiturn_context_segment_verified_ok ".repeat(7_200); // ~273.6 KiB
    assert!(big_pad.len() > 262_144);

    let mut batch = Vec::with_capacity(500);
    for i in 0..2_000u64 {
        let pid = if i % 4 != 3 { pid_a } else { pid_b };
        let trace_uuid = dashed_uuid(0x0196_1000, i / 2);
        let span_uuid = dashed_uuid(0x0196_2000, i);
        let mut sp = make_span_with_uuid(
            pid,
            &trace_uuid,
            &span_uuid,
            None,
            SpanKind::Llm,
            &format!("ft_span_{i}"),
            base_ns + i * 1_000_000_000,
            100 + (i % 500),
            0,
        );

        let mut out_parts: Vec<&str> = vec!["standard response payload"];
        let mut in_text = if i % 25 == 0 {
            big_pad.clone()
        } else {
            format!("user prompt turn {i}")
        };

        // Digit-bearing token `tok_mcp_tool_schema_v2` (~5% of spans)
        if i % 20 == 3 {
            out_parts.push("tok_mcp_tool_schema_v2");
            if pid == pid_a {
                expected_mcp.insert(span_uuid.clone());
            }
        }
        // OR branches: `tok_vector_rerank_top5` (digit '5'!) OR `tok_guardrail_check_passed`
        if i % 37 == 5 {
            out_parts.push("tok_vector_rerank_top5");
            if pid == pid_a {
                expected_or.insert(span_uuid.clone());
            }
        }
        if i % 29 == 7 {
            out_parts.push("tok_guardrail_check_passed");
            if pid == pid_a {
                expected_or.insert(span_uuid.clone());
            }
        }
        // Rare token `tok_hallucination_flag_critical`:
        // - Normal output hit on 10 spans
        // - Tail-of-80KiB overflow input hit on `i == 1995` (MUST NOT BE MISSED — zero false negatives!)
        if i % 200 == 17 {
            out_parts.push("tok_hallucination_flag_critical");
            if pid == pid_a {
                expected_halluc.insert(span_uuid.clone());
            }
        }
        if i == 1992 {
            // `1992 % 4 == 0` -> pid_a, placed at byte ~80,000 of overflow input!
            in_text = format!("{big_pad} tail_hit tok_hallucination_flag_critical end");
            expected_halluc.insert(span_uuid.clone());
        }
        // Cross-tenant `tok_citation_verified_ok`
        if i % 25 == 11 {
            out_parts.push("tok_citation_verified_ok");
            if pid == pid_a {
                expected_cite_a += 1;
            } else {
                expected_cite_b += 1;
            }
        }
        // Attribute token `tok_attr_secret_v9`:
        // - Inline attr on 30 spans
        // - Tail-of-80KiB FastCDC offloaded attr on `i == 1988` (pid_a, MUST NOT BE MISSED!)
        if i % 60 == 12 {
            sp.attributes.insert(
                "bench.topic".into(),
                JsonValue::String("tok_attr_secret_v9".into()),
            );
            if pid == pid_a {
                expected_attr_v9.insert(span_uuid.clone());
            }
        }
        if i == 1988 {
            sp.attributes.insert(
                "attributes_extra".into(),
                JsonValue::String(format!("{big_pad} tail_attr tok_attr_secret_v9")),
            );
            expected_attr_v9.insert(span_uuid.clone());
        }

        sp.output_text = out_parts.join(" ");
        sp.input_messages = vec![ChatMessage::new("user", in_text)];

        batch.push(sp);
        if batch.len() == 500 {
            db.ingest_spans(std::mem::take(&mut batch)).unwrap();
            db.flush().unwrap();
        }
    }
    if !batch.is_empty() {
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }

    // 1. `q_01445`: `SEARCH_TEXT('tok_mcp_tool_schema_v2') ORDER BY start_time DESC, id DESC LIMIT 25`
    let t_mcp = Instant::now();
    let r_mcp = db
        .query(&format!(
            "SELECT id, trace_id, name, model, status, latency_ms, start_time \
             FROM spans \
             WHERE project_id = '{pid_a}' AND SEARCH_TEXT('tok_mcp_tool_schema_v2') \
               AND 1000074 = 1000074 \
             ORDER BY start_time DESC, id DESC LIMIT 25"
        ))
        .unwrap();
    let ms_mcp = t_mcp.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(r_mcp.rows.len(), 25.min(expected_mcp.len()));
    for row in &r_mcp.rows {
        let id = row[0].as_str().unwrap();
        assert!(expected_mcp.contains(id), "unexpected span {id}");
    }
    for w in r_mcp.rows.windows(2) {
        assert!(w[0][6].as_i64().unwrap() >= w[1][6].as_i64().unwrap());
    }

    // 2. `q_05192`: `(SEARCH_TEXT('tok_vector_rerank_top5') OR SEARCH_TEXT('tok_guardrail_check_passed'))`
    let t_or = Instant::now();
    let r_or = db
        .query(&format!(
            "SELECT id, trace_id, name, status, latency_ms, cost, start_time \
             FROM spans \
             WHERE project_id = '{pid_a}' \
               AND (SEARCH_TEXT('tok_vector_rerank_top5') OR SEARCH_TEXT('tok_guardrail_check_passed')) \
               AND 1000074 = 1000074 \
             ORDER BY start_time DESC LIMIT 25"
        ))
        .unwrap();
    let ms_or = t_or.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(r_or.rows.len(), 25.min(expected_or.len()));
    for row in &r_or.rows {
        let id = row[0].as_str().unwrap();
        assert!(expected_or.contains(id), "unexpected OR span {id}");
    }

    // 3. `q_00643`: `(positionCaseInsensitive(output, ...) > 0 OR positionCaseInsensitive(input, ...) > 0)`
    //    MUST find ALL matches including the byte-80,000 overflow input hit (`i == 1992`)!
    let t_pos = Instant::now();
    let r_pos = db
        .query(&format!(
            "SELECT id, trace_id, name, model, status, latency_ms, start_time \
             FROM spans \
             WHERE project_id = '{pid_a}' \
               AND (positionCaseInsensitive(output, 'tok_hallucination_flag_critical') > 0 \
                    OR positionCaseInsensitive(input, 'tok_hallucination_flag_critical') > 0) \
               AND 1000074 = 1000074 \
             ORDER BY start_time DESC LIMIT 50"
        ))
        .unwrap();
    let ms_pos = t_pos.elapsed().as_secs_f64() * 1000.0;
    let got_halluc: HashSet<String> = r_pos
        .rows
        .iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        got_halluc, expected_halluc,
        "positionCaseInsensitive OR must match exact set including >64KiB overflow input tail!"
    );

    // 3b. Same query ALSO projecting `output` (verifies post-hydration of winning rows!)
    let r_pos_out = db
        .query(&format!(
            "SELECT id, output \
             FROM spans \
             WHERE project_id = '{pid_a}' \
               AND (positionCaseInsensitive(output, 'tok_hallucination_flag_critical') > 0 \
                    OR positionCaseInsensitive(input, 'tok_hallucination_flag_critical') > 0) \
             ORDER BY start_time DESC LIMIT 50"
        ))
        .unwrap();
    assert_eq!(r_pos_out.rows.len(), expected_halluc.len());
    assert!(
        r_pos_out
            .rows
            .iter()
            .any(|r| r[1].as_str().unwrap_or("").contains("tok_hallucination_flag_critical")),
        "projected output must be post-hydrated for winning rows"
    );

    // 4. `q_00685`: `global_admin_cross_shard_search` `GROUP BY project_id` with `1000074 = 1000074`!
    let t_cross = Instant::now();
    let r_cross = db
        .query(
            "SELECT project_id, count() AS matching_spans, uniq(trace_id) AS matching_traces \
             FROM spans \
             WHERE SEARCH_TEXT('tok_citation_verified_ok') \
               AND start_time >= '2026-11-15T00:00:00Z' \
               AND 1000074 = 1000074 \
             GROUP BY project_id \
             ORDER BY matching_spans DESC LIMIT 25",
        )
        .unwrap();
    let ms_cross = t_cross.elapsed().as_secs_f64() * 1000.0;
    let mut got_counts: BTreeMap<String, i64> = BTreeMap::new();
    for row in &r_cross.rows {
        got_counts.insert(row[0].as_str().unwrap().to_string(), row[1].as_i64().unwrap());
    }
    assert_eq!(got_counts.get(pid_a).copied(), Some(expected_cite_a));
    assert_eq!(got_counts.get(pid_b).copied(), Some(expected_cite_b));

    // 4b. `GROUP BY project_id` with `OR` of `SEARCH_TEXT`!
    let r_cross_or = db
        .query(&format!(
            "SELECT project_id, count() AS cnt \
             FROM spans \
             WHERE project_id = '{pid_a}' \
               AND (SEARCH_TEXT('tok_vector_rerank_top5') OR SEARCH_TEXT('tok_guardrail_check_passed')) \
               AND 1000074 = 1000074 \
             GROUP BY project_id"
        ))
        .unwrap();
    assert_eq!(r_cross_or.rows.len(), 1);
    assert_eq!(r_cross_or.rows[0][1].as_i64(), Some(expected_or.len() as i64));

    // 5. `fulltext_any_attr_contains`: MUST catch both inline AND 80 KiB FastCDC attribute hits!
    let t_attr = Instant::now();
    let r_attr = db
        .query(&format!(
            "SELECT id, trace_id, name, service_name, status, start_time \
             FROM spans \
             WHERE project_id = '{pid_a}' AND ANY_ATTR_CONTAINS('tok_attr_secret_v9') \
               AND 1000074 = 1000074 \
             ORDER BY start_time DESC, id DESC LIMIT 100"
        ))
        .unwrap();
    let ms_attr = t_attr.elapsed().as_secs_f64() * 1000.0;
    let got_attr: HashSet<String> = r_attr
        .rows
        .iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        got_attr, expected_attr_v9,
        "ANY_ATTR_CONTAINS must match exact set including 80KiB FastCDC attr tail!"
    );
    eprintln!(
        "[wave2-fulltext] q_01445={ms_mcp:.2}ms q_05192_or={ms_or:.2}ms q_00643_posci={ms_pos:.2}ms q_00685_group={ms_cross:.2}ms any_attr={ms_attr:.2}ms"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_wave2_traces_trajectory_with_physical_traces_table() {
    let dir = temp_dir("traces_trajectory_fast");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // 1. Create the real ClickHouse physical `traces` table AND populate 400 rows (simulating staging's 472k rows!)
    db.query(
        "CREATE TABLE traces ( \
            id String, \
            project_id String, \
            name String, \
            session_id String, \
            error_analysis_status String, \
            created_at DateTime64(6) \
        ) ENGINE = ReplacingMergeTree ORDER BY (project_id, id)",
    )
    .unwrap();

    let pid = "proj-traj-elephant";
    for i in 0..400u64 {
        let tid = dashed_uuid(0x0197_0000, i);
        let sec = i % 60;
        let min = (i / 60) % 60;
        db.query(&format!(
            "INSERT INTO traces (id, project_id, name, session_id, error_analysis_status, created_at) \
             VALUES ('{tid}', '{pid}', 'phys_trace_{i}', 'sess_{}', 'COMPLETED', '2026-11-15 00:{min:02}:{sec:02}.000000')",
            i % 20
        ))
        .unwrap();
    }
    db.custom_tables().compact_table("traces").unwrap();

    // 2. Ingest 200 multi-span traces into `spans` (with dashed UUIDs!), 40 matching `LLM -> TOOL -> LLM`!
    let base_ns: u64 = 1_794_700_800_000_000_000;
    let mut expected_matching_tids: HashSet<String> = HashSet::new();
    let mut spans = Vec::new();
    for t in 0..200u64 {
        let trace_uuid = dashed_uuid(0x0197_5000, t);
        let is_match = t % 5 == 0; // 40 matching traces
        let kinds = if is_match {
            [SpanKind::Llm, SpanKind::Tool, SpanKind::Llm]
        } else {
            [SpanKind::Agent, SpanKind::Llm, SpanKind::Llm]
        };
        if is_match {
            expected_matching_tids.insert(trace_uuid.clone());
        }
        let root_sid = dashed_uuid(0x0197_6000, t * 4);
        for (step, &kind) in kinds.iter().enumerate() {
            let sid = dashed_uuid(0x0197_6000, t * 4 + step as u64);
            let parent = if step == 0 {
                None
            } else {
                Some(root_sid.as_str())
            };
            let mut sp = make_span_with_uuid(
                pid,
                &trace_uuid,
                &sid,
                parent,
                kind,
                if kind == SpanKind::Tool { "sql_tool" } else { "llm_step" },
                base_ns + t * 10_000_000_000 + (step as u64) * 100_000_000,
                120,
                step as u32,
            );
            sp.cost_usd = 0.01 * (t as f64 + 1.0);
            if kind == SpanKind::Tool {
                sp.tool_name = "sql_tool".into();
            }
            spans.push(sp);
        }
        if spans.len() >= 150 {
            db.ingest_spans(std::mem::take(&mut spans)).unwrap();
            db.flush().unwrap();
        }
    }
    if !spans.is_empty() {
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
    }

    // 3. Physical `traces` query (`trace_list_table`) MUST still hit physical `traces` via `read_rows_filtered_topk`!
    let r_phys = db
        .query(&format!(
            "SELECT id, name, session_id, error_analysis_status, created_at \
             FROM traces \
             WHERE project_id = '{pid}' \
               AND created_at >= '2026-11-15 00:00:00.000000' \
               AND created_at < '2026-11-15 01:00:00.000000' \
               AND 1000074 = 1000074 \
             ORDER BY created_at DESC LIMIT 25"
        ))
        .unwrap();
    assert_eq!(r_phys.rows.len(), 25);
    assert!(
        r_phys.rows[0][1]
            .as_str()
            .unwrap()
            .starts_with("phys_trace_"),
        "physical traces query must read physical traces table"
    );

    // 4. `fagi_native_trajectory_pattern`: MUST route to virtual `traces` via columnar `LightTrajSpan` +
    //    `CoreTraceIdIn`, preserving lossless dashed UUIDs and returning exact Top-25 by `cost_usd DESC`!
    let t0 = Instant::now();
    let r_traj = db
        .query(&format!(
            "SELECT trace_id, agent_name, span_count, error_count, cost_usd, duration_ms \
             FROM traces \
             WHERE project_id = '{pid}' AND TRAJECTORY 'LLM -> TOOL -> LLM' \
               AND 1000074 = 1000074 \
             ORDER BY cost_usd DESC \
             LIMIT 25"
        ))
        .unwrap();
    let traj_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(r_traj.rows.len(), 25);
    for row in &r_traj.rows {
        let tid = row[0].as_str().unwrap();
        assert!(
            tid.contains('-'),
            "dashed UUID must be preserved losslessly in virtual traces rollup, got {tid}"
        );
        assert!(
            expected_matching_tids.contains(tid),
            "trace {tid} did not match LLM -> TOOL -> LLM"
        );
        assert_eq!(row[2].as_i64(), Some(3));
        assert_eq!(row[3].as_i64(), Some(0));
    }
    for w in r_traj.rows.windows(2) {
        assert!(w[0][4].as_f64().unwrap() >= w[1][4].as_f64().unwrap());
    }
    assert!(
        traj_ms < 200.0,
        "FROM traces + TRAJECTORY should be blazing fast (got {traj_ms:.2}ms)"
    );
    let t_empty = Instant::now();
    // 5. Unmatched `TRAJECTORY` MUST short-circuit cleanly to 0 rows!
    let r_empty = db
        .query(&format!(
            "SELECT trace_id, span_count, cost_usd \
             FROM traces \
             WHERE project_id = '{pid}' AND TRAJECTORY 'RETRIEVER -> TOOL(nonexistent_xyz) -> LLM' \
             ORDER BY cost_usd DESC LIMIT 25"
        ))
        .unwrap();
    let empty_ms = t_empty.elapsed().as_secs_f64() * 1000.0;
    assert!(r_empty.rows.is_empty());
    eprintln!("[wave2-traces-traj] match_25={traj_ms:.2}ms empty_shortcircuit={empty_ms:.2}ms");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_wave2_scores_fast_eval_lsm_wiring_and_agg() {
    let dir = temp_dir("scores_fast_wiring");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    let base_ns: u64 = 1_794_700_800_000_000_000;
    let pid_a = "proj-eval-a";
    let pid_b = "proj-eval-b";
    let cfg_1 = "cfg-grounded-001";
    let cfg_2 = "cfg-faith-002";
    let target_trace_uuid = dashed_uuid(0x0198_1000, 7);

    // Ingest matching spans so `scores INNER JOIN spans` can also be verified!
    let mut join_spans = Vec::new();
    for t in 0..40u64 {
        let tid = dashed_uuid(0x0198_1000, t);
        let sid = dashed_uuid(0x0198_2000, t);
        let mut sp = make_span_with_uuid(
            pid_a,
            &tid,
            &sid,
            None,
            SpanKind::Llm,
            "eval_target",
            base_ns + t * 60_000_000_000,
            100,
            0,
        );
        sp.model = if t % 2 == 0 {
            "gpt-4o".into()
        } else {
            "claude-3-5-sonnet".into()
        };
        join_spans.push(sp);
    }
    db.ingest_spans(join_spans).unwrap();
    db.flush().unwrap();

    // Ingest 600 eval scores across 2 projects, 3 names, 2 configs, 4 hours!
    let eval_names = ["groundedness", "faithfulness", "hallucination_free"];
    let mut exp_ground_a_cnt = 0i64;
    let mut exp_ground_a_pass = 0i64;
    let mut exp_ground_a_fail = 0i64;
    let mut exp_ground_a_sum = 0.0f64;
    let mut exp_target_trace_cnt = 0usize;

    for i in 0..600u64 {
        let pid = if i % 3 != 2 { pid_a } else { pid_b };
        let cfg = if (i / 2) % 2 == 0 { cfg_1 } else { cfg_2 };
        let name = eval_names[(i % 3) as usize];
        let trace_uuid = dashed_uuid(0x0198_1000, i % 40);
        let (tid, raw_tid) = TraceId::parse_lossless(&trace_uuid);
        let pass = i % 4 != 0;
        let val = if pass { 0.85 } else { 0.20 };
        let ts = base_ns + (i % 4) * 3_600_000_000_000 + (i * 1_000_000);
        let mut sc = EvalScore {
            score_id: format!("sc_{i:06}"),
            trace_id: tid,
            span_id: None,
            name: name.into(),
            value_num: Some(val),
            value_bool: Some(pass),
            value_cat: None,
            source: ScoreSource::LlmJudge,
            evaluator_version: "v1".into(),
            rationale: format!(
                r#"{{"project_id":"{pid}","custom_eval_config_id":"{cfg}","comment":"ok_{i}"}}"#
            ),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: ts,
            version_ns: ts,
        };
        sc.set_raw_ids(raw_tid.as_deref(), None);
        if pid == pid_a && name == "groundedness" {
            exp_ground_a_cnt += 1;
            if pass {
                exp_ground_a_pass += 1;
            } else {
                exp_ground_a_fail += 1;
            }
            exp_ground_a_sum += val;
        }
        if pid == pid_a && trace_uuid == target_trace_uuid {
            exp_target_trace_cnt += 1;
        }
        db.put_score(sc).unwrap();
    }
    db.flush().unwrap();

    // 1. O(log B) `trace_id` point lookup (`ORDER BY created_at DESC LIMIT 10`) + `1000074 = 1000074`!
    let r_pt = db
        .query(&format!(
            "SELECT score_id, trace_id, name, value_num, pass \
             FROM scores \
             WHERE project_id = '{pid_a}' AND trace_id = '{target_trace_uuid}' \
               AND 1000074 = 1000074 \
             ORDER BY created_at DESC LIMIT 10"
        ))
        .unwrap();
    assert_eq!(r_pt.rows.len(), exp_target_trace_cnt.min(10));
    for row in &r_pt.rows {
        assert_eq!(row[1].as_str(), Some(target_trace_uuid.as_str()));
    }

    // 2. Zero-RowMap fast `GROUP BY name` aggregation (`eval_metrics_scores`)!
    let r_agg = db
        .query(&format!(
            "SELECT name, count() AS eval_cnt, avg(value_num) AS avg_score, \
                    countIf(pass = true) AS pass_cnt, countIf(pass = false) AS fail_cnt \
             FROM scores \
             WHERE project_id = '{pid_a}' AND name = 'groundedness' AND 1000074 = 1000074 \
             GROUP BY name ORDER BY eval_cnt DESC LIMIT 10"
        ))
        .unwrap();
    assert_eq!(r_agg.rows.len(), 1);
    assert_eq!(r_agg.rows[0][0].as_str(), Some("groundedness"));
    assert_eq!(r_agg.rows[0][1].as_i64(), Some(exp_ground_a_cnt));
    assert!(
        (r_agg.rows[0][2].as_f64().unwrap() - (exp_ground_a_sum / exp_ground_a_cnt as f64)).abs()
            < 1e-6
    );
    assert_eq!(r_agg.rows[0][3].as_i64(), Some(exp_ground_a_pass));
    assert_eq!(r_agg.rows[0][4].as_i64(), Some(exp_ground_a_fail));

    // 3. Hourly time-series fast agg (`toStartOfHour(created_at)`) with `PASS_AT_K(pass, 3)`!
    let r_ts = db
        .query(&format!(
            "SELECT toStartOfHour(created_at) AS hour, count() AS n, PASS_AT_K(pass, 3) AS p3, avg(value_num) AS avg_v \
             FROM scores \
             WHERE project_id = '{pid_a}' \
               AND created_at >= '2026-11-15T00:00:00Z' \
               AND created_at < '2026-11-15T05:00:00Z' \
               AND 1000074 = 1000074 \
             GROUP BY hour ORDER BY hour ASC"
        ))
        .unwrap();
    assert_eq!(r_ts.rows.len(), 4);
    let total_ts_n: i64 = r_ts.rows.iter().map(|r| r[1].as_i64().unwrap()).sum();
    assert_eq!(total_ts_n, 400);
    for row in &r_ts.rows {
        let p3 = row[2].as_f64().unwrap();
        assert!((0.0..=1.0).contains(&p3), "pass@3 out of range: {p3}");
    }

    // 4. Filtered `scores AS sc INNER JOIN spans AS s` (`eval_pass_at_k` pattern!)
    let r_join = db
        .query(&format!(
            "SELECT s.model AS model, count() AS eval_count, PASS_AT_K(sc.pass, 3) AS pass_at_k, avg(sc.value_num) AS avg_score \
             FROM scores AS sc \
             INNER JOIN spans AS s ON sc.trace_id = s.trace_id \
             WHERE sc.project_id = '{pid_a}' AND sc.custom_eval_config_id = '{cfg_1}' \
               AND sc.created_at >= '2026-11-15T00:00:00Z' AND sc.created_at < '2026-11-15T05:00:00Z' \
               AND 1000074 = 1000074 \
             GROUP BY s.model \
             ORDER BY eval_count DESC"
        ))
        .unwrap();
    assert_eq!(r_join.rows.len(), 2);
    let joined_cnt: i64 = r_join.rows.iter().map(|r| r[1].as_i64().unwrap()).sum();
    assert_eq!(joined_cnt, 200);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_wave2_fst_coalesced_or_words_and_prefix_soundness() {
    let dir = temp_dir("fst_or_prefix");
    let mut spans = Vec::with_capacity(64);
    for i in 0..64u64 {
        let mut sp = Span {
            trace_id: TraceId::parse_flexible(&format!("{:032x}", 100u128 + i as u128)).unwrap(),
            span_id: SpanId((1000 + i).to_be_bytes()),
            kind: SpanKind::Llm,
            name: "prefix_test".into(),
            start_ns: 1_794_700_800_000_000_000 + i * 1_000_000,
            end_ns: 1_794_700_800_050_000_000 + i * 1_000_000,
            ..Default::default()
        };
        if i == 10 {
            sp.output_text = "alpha tok_vector_rerank_top5 omega".into();
        } else if i == 25 {
            sp.output_text = "beta tok_guardrail_check_passed gamma".into();
        } else if i == 40 {
            // >256 KiB payload: leading token MUST land in `NS_CORE_WORD` AND row MUST land in `core_overflow_rows`!
            let pad = "filler_text ".repeat(24_000); // ~288 KiB > 256 KiB
            sp.output_text = format!("leading_tok_v2 {pad} tail_only_sentinel_999");
        } else {
            sp.output_text = format!("plain span {i}");
        }
        spans.push(sp);
    }

    let seg = ColumnarSegment::write(&dir, 77, 1, 64, &spans).unwrap();
    let fst = seg.fst_index().unwrap();

    // 1. Coalesced `search_exact_word_rows_any` finds exact union of both OR words in one pass!
    let (or_rows_opt, _stats) = fst
        .search_exact_word_rows_any(&[
            ("tok_vector_rerank_top5", FstQueryScope::AllText),
            ("tok_guardrail_check_passed", FstQueryScope::AllText),
        ])
        .unwrap();
    let or_rows = or_rows_opt.unwrap();
    assert_eq!(or_rows.len(), 2);

    // 2. Oversized >256 KiB span has BOTH leading word Pass-0 hit AND `core_overflow_rows` soundness!
    let (lead_opt, _) = fst
        .search_exact_word_rows("leading_tok_v2", FstQueryScope::CoreAndPayload)
        .unwrap();
    assert_eq!(
        lead_opt.unwrap().len(),
        1,
        "leading token in >256KiB field must still be indexed for Pass-0 verification"
    );
    assert_eq!(
        fst.core_overflow_rows().cardinality(),
        1,
        "oversized >256KiB span must still be recorded in core_overflow_rows for tail soundness"
    );
    let tail_cands = seg
        .fst_search_rows("tail_only_sentinel_999", FstQueryScope::CoreAndPayload)
        .unwrap()
        .unwrap();
    assert_eq!(
        tail_cands.len(),
        1,
        "tail token past 256KiB must still be returned via core_overflow_rows (0 false negatives!)"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ── Test 6: Wave-3 256 KiB Zero-Overflow Budget & Parallel `rebuild_fst_indexes` ─────────────────

#[test]
fn test_wave3_rebuild_fst_eliminates_200kib_overflow_and_fast_queries() {
    use trajectdb::storage::fst_index::{tidx_path_for_segment, SegmentFstIndex};

    let dir = temp_dir("wave3_rebuild_fst_200kib");
    let cfg = DbConfig::new(&dir);
    let db = TrajectDb::open(cfg).unwrap();

    let base_ns = 1_794_800_000_000_000_000u64;
    let total_spans = 160u64;
    // Realistic ~195 KiB per-span text payloads (below 256 KiB budget, well above legacy 64 KiB!)
    let core_pad = "assistant reasoning trace context block verified ".repeat(2_000); // ~98 KiB
    let input_pad = "system prompt tool specification schema payload ".repeat(1_900); // ~91.2 KiB
    let attr_pad = "metadata_context_entry_ok ".repeat(7_500); // ~195 KiB
    assert!(core_pad.len() + input_pad.len() > 185_000);
    assert!(core_pad.len() + input_pad.len() < 240_000);
    assert!(attr_pad.len() > 190_000 && attr_pad.len() < 240_000);

    let mut expected_tail_out: HashSet<String> = HashSet::new();
    let mut expected_posci_or: HashSet<String> = HashSet::new();
    let mut expected_attr_200k: HashSet<String> = HashSet::new();
    let mut expected_global_admin: HashSet<String> = HashSet::new();
    let mut deleted_span_uuid = String::new();

    // Flush across 2 segments (80 spans each) to exercise multi-segment parallel rebuild!
    for seg_batch in 0..2u64 {
        let mut batch = Vec::with_capacity(80);
        for j in 0..80u64 {
            let i = seg_batch * 80 + j;
            let pid = match i % 3 {
                0 => "1000074",
                1 => "2000099",
                _ => "3000123",
            };
            let trace_uuid = dashed_uuid(0x0198_1000, i / 2);
            let span_uuid = dashed_uuid(0x0198_2000, i);
            let mut sp = make_span_with_uuid(
                pid,
                &trace_uuid,
                &span_uuid,
                None,
                SpanKind::Llm,
                &format!("wave3_llm_span_{i}"),
                base_ns + i * 1_000_000_000,
                150 + (i % 400),
                0,
            );

            let mut out_text = format!("{core_pad} span_out_{i}");
            let mut in_text = format!("{input_pad} span_in_{i}");
            let mut attr_extra = format!("{attr_pad} attr_row_{i}");

            // Deleted span carrying all sentinel tokens -> MUST remain excluded after rebuild!
            if i == 15 {
                deleted_span_uuid = span_uuid.clone();
                out_text.push_str(" wave3_tail_200kib_needle wave3_global_admin_needle");
                in_text.push_str(" wave3_input_200kib_needle");
                attr_extra.push_str(" wave3_attr_200kib_needle");
            } else {
                if i % 20 == 3 {
                    out_text.push_str(" wave3_tail_200kib_needle");
                    expected_tail_out.insert(span_uuid.clone());
                    expected_posci_or.insert(span_uuid.clone());
                }
                if i % 25 == 7 {
                    in_text.push_str(" wave3_input_200kib_needle");
                    expected_posci_or.insert(span_uuid.clone());
                }
                if i % 19 == 4 {
                    attr_extra.push_str(" wave3_attr_200kib_needle");
                    expected_attr_200k.insert(span_uuid.clone());
                }
                if i % 13 == 2 {
                    out_text.push_str(" wave3_global_admin_needle");
                    expected_global_admin.insert(span_uuid.clone());
                }
            }

            sp.output_text = out_text;
            sp.input_messages = vec![ChatMessage {
                role: "user".into(),
                content: in_text,
                name: None,
                tool_call_id: None,
                parts: None,
                tool_calls: Vec::new(),
            }];
            sp.attributes
                .insert("attributes_extra".into(), JsonValue::String(attr_extra));
            batch.push(sp);
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }

    // Soft-delete 1 span (writes `.tdv` deletion vector!) to prove rebuild preserves exact row IDs!
    let del_sql = format!("DELETE FROM spans WHERE span_id = '{deleted_span_uuid}'");
    db.query(&del_sql).unwrap();

    // Simulate legacy high-overflow `.tidx` sidecars by rewriting every `.tidx` WITHOUT Merkle access
    // (causing all Merkle-offloaded 200 KiB spans to land in `core_overflow_rows` + `attr_overflow_rows`!).
    let seg_dir = dir.join("segments");
    let mut seg_files: Vec<PathBuf> = std::fs::read_dir(&seg_dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("tseg"))
        .collect();
    seg_files.sort();
    assert!(
        seg_files.len() >= 2,
        "expected >=2 flushed .tseg segments, got {}",
        seg_files.len()
    );
    drop(db);

    for seg_path in &seg_files {
        let mut raw_seg = ColumnarSegment::open(seg_path).unwrap();
        raw_seg.deletion_vec = None;
        let phys_spans = raw_seg.read_all_spans().unwrap();
        let refs: Vec<&Span> = phys_spans.iter().collect();
        let tidx_path = tidx_path_for_segment(seg_path);
        let legacy_idx =
            SegmentFstIndex::build_and_save(&tidx_path, raw_seg.zonemap.segment_id, &refs, None)
                .unwrap();
        assert_eq!(
            legacy_idx.overflow_row_count(),
            phys_spans.len() as u64,
            "simulated legacy .tidx without Merkle hydration must mark all rows overflowed"
        );
    }

    // Reopen and run parallel `rebuild_fst_indexes_with_workers`!
    let db = TrajectDb::open_path(&dir).unwrap();
    let report = db.rebuild_fst_indexes_with_workers(Some(4)).unwrap();
    eprintln!("[wave3] rebuild_fst report: {}", report.to_json_string());

    assert_eq!(report.segments_rebuilt, seg_files.len());
    assert_eq!(report.spans_indexed, total_spans);
    assert_eq!(
        report.overflow_rows_before, total_spans,
        "all 160 rows were overflowed before rebuild"
    );
    assert_eq!(
        report.overflow_rows_after, 0,
        "256 KiB / 8,192-token budget must eliminate ALL overflow_rows on ~200 KiB LLM spans!"
    );
    assert_eq!(report.core_overflow_rows_after, 0);
    assert_eq!(report.attr_overflow_rows_after, 0);
    assert!(report.tidx_total_bytes > 0);
    let rjson = report.to_json_string();
    for key in [
        "segments_rebuilt",
        "spans_indexed",
        "overflow_rows_before",
        "overflow_rows_after",
        "tidx_total_bytes",
        "elapsed_secs",
    ] {
        assert!(rjson.contains(key), "missing key '{key}' in {rjson}");
    }

    // Reopen again to confirm freshly atomically-renamed `.tidx` files persist cleanly on disk!
    drop(db);
    for seg_path in &seg_files {
        let seg = ColumnarSegment::open(seg_path).unwrap();
        let fst = seg.fst_index().expect("rebuilt .tidx must load cleanly");
        assert_eq!(fst.overflow_row_count(), 0);
    }

    let db = TrajectDb::open_path(&dir).unwrap();

    // Verify all 4 Wave-3 fulltext query patterns (including `global_admin_cross_shard_search`)!
    let t_st = Instant::now();
    let r_st = db
        .query(
            "SELECT id FROM spans \
             WHERE SEARCH_TEXT('wave3_tail_200kib_needle') \
             ORDER BY start_time DESC LIMIT 50",
        )
        .unwrap();
    let ms_st = t_st.elapsed().as_secs_f64() * 1000.0;
    let got_st: HashSet<String> = r_st
        .rows
        .iter()
        .filter_map(|r| r[0].as_str().map(str::to_string))
        .collect();
    assert_eq!(got_st, expected_tail_out, "SEARCH_TEXT tail 200 KiB mismatch");
    assert!(
        !got_st.contains(&deleted_span_uuid),
        "soft-deleted .tdv span must stay excluded after rebuild-fst!"
    );

    let t_pos = Instant::now();
    let r_pos = db
        .query(
            "SELECT id FROM spans \
             WHERE positionCaseInsensitive(input, 'wave3_input_200kib_needle') > 0 \
                OR positionCaseInsensitive(output, 'wave3_tail_200kib_needle') > 0 \
             ORDER BY start_time DESC LIMIT 50",
        )
        .unwrap();
    let ms_pos = t_pos.elapsed().as_secs_f64() * 1000.0;
    let got_pos: HashSet<String> = r_pos
        .rows
        .iter()
        .filter_map(|r| r[0].as_str().map(str::to_string))
        .collect();
    assert_eq!(
        got_pos, expected_posci_or,
        "positionCaseInsensitive OR on 200 KiB input/output mismatch"
    );

    let t_attr = Instant::now();
    let r_attr = db
        .query(
            "SELECT id FROM spans \
             WHERE ANY_ATTR_CONTAINS('wave3_attr_200kib_needle') \
             ORDER BY start_time DESC LIMIT 50",
        )
        .unwrap();
    let ms_attr = t_attr.elapsed().as_secs_f64() * 1000.0;
    let got_attr: HashSet<String> = r_attr
        .rows
        .iter()
        .filter_map(|r| r[0].as_str().map(str::to_string))
        .collect();
    assert_eq!(
        got_attr, expected_attr_200k,
        "ANY_ATTR_CONTAINS on 200 KiB attributes_extra mismatch"
    );

    let t_glob = Instant::now();
    let r_glob = db
        .query(
            "SELECT id, project_id, start_time FROM spans \
             WHERE SEARCH_TEXT('wave3_global_admin_needle') \
             ORDER BY start_time DESC LIMIT 50",
        )
        .unwrap();
    let ms_glob = t_glob.elapsed().as_secs_f64() * 1000.0;
    let got_glob: HashSet<String> = r_glob
        .rows
        .iter()
        .filter_map(|r| r[0].as_str().map(str::to_string))
        .collect();
    assert_eq!(
        got_glob, expected_global_admin,
        "global_admin_cross_shard_search mismatch"
    );

    eprintln!(
        "[wave3] 200 KiB 0-overflow query latencies: search_text={ms_st:.2}ms posci_or={ms_pos:.2}ms any_attr={ms_attr:.2}ms global_admin={ms_glob:.2}ms"
    );
    if !cfg!(debug_assertions) {
        assert!(
            ms_st < 5.0 && ms_attr < 5.0 && ms_glob < 5.0,
            "release zero-overflow Pass-0 queries must run in <5ms: st={ms_st:.2}ms attr={ms_attr:.2}ms glob={ms_glob:.2}ms"
        );
    }

    // Confirm deep integrity scrub passes after rebuild!
    db.query("VERIFY INTEGRITY").unwrap();

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(not(debug_assertions))]
#[test]
fn test_monster_trace_100k_spans_release_latency_bounds() {
    let dir = temp_dir("100k_monster_release");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    const MONSTER_SPANS: usize = 100_000;
    const MONSTER_PID: &str = "proj-monster-trace-001";
    const DECOY_PID: &str = "proj-decoy-other-999";
    let base_ns: u64 = 1_795_000_000_000_000_000;
    let monster_tid = TraceId([0xAB; 16]);
    let monster_tid_hex = monster_tid.to_hex();
    let decoy_tid = TraceId([0xCD; 16]);

    let mut batch: Vec<Span> = Vec::with_capacity(10_000);
    for i in 0..MONSTER_SPANS {
        let sid = SpanId(((i as u64) + 1).to_be_bytes());
        let parent_sid = if i == 0 {
            None
        } else if i <= 10 {
            Some(SpanId(1u64.to_be_bytes()))
        } else {
            Some(SpanId((((i - 10) as u64) + 1).to_be_bytes()))
        };
        let (kind, tool_name, model_name, span_name) = if i == 0 {
            (SpanKind::Agent, "", "", "monster_root_orchestrator")
        } else {
            match i % 10 {
                0 => (SpanKind::Agent, "", "", "sub_agent_planner"),
                1 | 2 => (SpanKind::Tool, "cargo_test", "", "coding_step"),
                3 | 4 => (SpanKind::Tool, "actuator_ctrl", "", "robotics_step"),
                5..=7 => (SpanKind::Llm, "", "claude-opus-4", "reasoning_llm"),
                8 => (SpanKind::Retriever, "", "", "context_retriever"),
                _ => (SpanKind::Tool, "lidar_fusion", "", "robotics_perception"),
            }
        };
        let status = if i % 250 == 7 {
            SpanStatus::Error
        } else {
            SpanStatus::Ok
        };
        let dur_ms = ((i % 1_000) + 1) as u64;
        let cost = 0.001 * (((i % 10) + 1) as f64);
        let start_ns = base_ns + (i as u64) * 100_000;
        let mut sp = Span {
            trace_id: monster_tid,
            span_id: sid,
            parent_span_id: parent_sid,
            kind,
            name: span_name.into(),
            start_ns,
            end_ns: start_ns + dur_ms * 1_000_000,
            step_index: i as u32,
            status,
            model: model_name.into(),
            provider: if model_name.is_empty() {
                String::new()
            } else {
                "anthropic".into()
            },
            tool_name: tool_name.into(),
            agent_name: "monster-agent".into(),
            input_tokens: if kind == SpanKind::Llm { 400 } else { 0 },
            output_tokens: if kind == SpanKind::Llm { 120 } else { 0 },
            cost_usd: cost,
            ..Default::default()
        };
        sp.attributes
            .insert("project_id".into(), JsonValue::String(MONSTER_PID.into()));
        sp.attributes
            .insert("org_id".into(), JsonValue::String("org-monster".into()));
        batch.push(sp);
        if batch.len() == 10_000 {
            db.ingest_spans(std::mem::take(&mut batch)).unwrap();
            db.flush().unwrap();
        }
    }
    if !batch.is_empty() {
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }

    let mut decoy_batch = Vec::with_capacity(200);
    for j in 0..200u64 {
        let mut sp = Span {
            trace_id: decoy_tid,
            span_id: SpanId((900_000 + j).to_be_bytes()),
            parent_span_id: if j == 0 {
                None
            } else {
                Some(SpanId(900_000u64.to_be_bytes()))
            },
            kind: SpanKind::Guardrail,
            name: "decoy_guardrail".into(),
            start_ns: base_ns + j * 10_000,
            end_ns: base_ns + j * 10_000 + 5_000_000,
            step_index: j as u32,
            status: SpanStatus::Error,
            cost_usd: 9.99,
            ..Default::default()
        };
        sp.attributes
            .insert("project_id".into(), JsonValue::String(DECOY_PID.into()));
        decoy_batch.push(sp);
    }
    db.ingest_spans(decoy_batch).unwrap();
    db.flush().unwrap();

    let t_join = Instant::now();
    let r_join = db
        .query(&format!(
            "SELECT count() AS edges              FROM spans AS c              INNER JOIN spans AS p ON c.trace_id = p.trace_id AND c.parent_span_id = p.id              WHERE c.project_id = '{MONSTER_PID}' AND c.trace_id = '{monster_tid_hex}'"
        ))
        .unwrap();
    let join_ms = t_join.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(r_join.rows.len(), 1);
    assert_eq!(
        r_join.rows[0][0].as_i64(),
        Some((MONSTER_SPANS - 1) as i64),
        "expected exact 99,999 parent-child edges in 100k monster trace"
    );
    assert!(
        join_ms < 250.0,
        "100k self-JOIN took {join_ms:.2}ms (release budget < 250ms)"
    );

    let t_traj_hit = Instant::now();
    let r_traj_hit = db
        .query(&format!(
            "SELECT trace_id, span_count              FROM traces              WHERE project_id = '{MONSTER_PID}'                AND TRAJECTORY 'AGENT >> TOOL(cargo_test){{>=3}} >> LLM'"
        ))
        .unwrap();
    let traj_hit_ms = t_traj_hit.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(r_traj_hit.rows.len(), 1);
    assert_eq!(
        r_traj_hit.rows[0][0].as_str(),
        Some(monster_tid_hex.as_str())
    );
    assert_eq!(r_traj_hit.rows[0][1].as_i64(), Some(MONSTER_SPANS as i64));

    let t_traj_miss = Instant::now();
    let r_traj_miss = db
        .query(&format!(
            "SELECT trace_id, span_count              FROM traces              WHERE project_id = '{MONSTER_PID}'                AND TRAJECTORY 'AGENT >> TOOL >> LLM >> GUARDRAIL(ERROR)'"
        ))
        .unwrap();
    let traj_miss_ms = t_traj_miss.elapsed().as_secs_f64() * 1000.0;
    assert!(
        r_traj_miss.rows.is_empty(),
        "worst-case non-matching TRAJECTORY must return 0 rows cleanly"
    );
    assert!(
        traj_hit_ms < 50.0 && traj_miss_ms < 50.0,
        "100k TRAJECTORY exceeded 50ms release budget: hit={traj_hit_ms:.2}ms miss={traj_miss_ms:.2}ms"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
