//! E2E Stress & Isolation Suite (v1.0.5):
//! 1. 100,000-Span Single Monster Trace:
//!    - Exact analytics (`count()`, `sum(cost)`, `avg(latency_ms)`, `P50/P95/P99(latency_ms)`,
//!      `COUNT_IF(status='ERROR')`, `GROUP BY observation_type`)
//!    - 5-in-100,000 rare needle attribute + `SEARCH_TEXT` + `ANY_ATTR_CONTAINS` search
//!    - `O(N)` Parent-Child Self-JOIN (`spans AS c INNER JOIN spans AS p ON c.trace_id = p.trace_id
//!      AND c.parent_span_id = p.id`) with exact edge count (`99,999`)
//!    - `O(N × steps)` `TRAJECTORY` pattern match (both matching AND worst-case non-matching
//!      `AGENT >> TOOL >> LLM >> GUARDRAIL(ERROR)`) with ZERO exponential backtracking hang
//! 2. Stack-Safe Iterative `TraceTree::build` on a 10,000-Deep Linear Chain (in-memory & via DB)
//! 3. 4-Level Multi-Tenant Hierarchy (`org_id` / `workspace_id` / `customer_id` / `project_id`)
//!    + Minute Domain Attributes (Coding, Robotics, Voice) + `SEARCH_TEXT` + `ANY_ATTR_CONTAINS`
//!      with Strict Zero-Leak Isolation Verification

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::storage::trajectory::TraceTree;

fn temp_dir(tag: &str) -> PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "tdb_v105_monster_{tag}_{}_{}",
        std::process::id(),
        ts
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_monster_trace_100k_spans_analytics_self_join_and_trajectory() {
    let dir = temp_dir("100k_monster");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    const MONSTER_SPANS: usize = 100_000;
    const MONSTER_PID: &str = "proj-monster-trace-001";
    const DECOY_PID: &str = "proj-decoy-other-999";
    let base_ns: u64 = 1_795_000_000_000_000_000;
    let monster_tid = TraceId([0xAB; 16]);
    let monster_tid_hex = monster_tid.to_hex();
    let decoy_tid = TraceId([0xCD; 16]);

    // 5 rare needles hidden inside the 100,000-span monster trace
    let needle_indices: HashSet<usize> = [1_234, 27_890, 50_001, 77_777, 99_995]
        .into_iter()
        .collect();
    let mut expected_needle_ids: HashSet<String> = HashSet::new();

    // Exact Rust ground-truth accumulators
    let mut exp_cost_sum = 0.0f64;
    let mut exp_lat_sum = 0.0f64;
    let mut exp_error_cnt = 0i64;
    let mut exp_by_kind: BTreeMap<String, (i64, f64)> = BTreeMap::new();

    let ingest_t0 = Instant::now();
    let mut batch: Vec<Span> = Vec::with_capacity(10_000);
    for i in 0..MONSTER_SPANS {
        let sid = SpanId(((i as u64) + 1).to_be_bytes());
        // 10 deep branches of depth 10,000 off root span #0 => 99,999 parent-child edges!
        let parent_sid = if i == 0 {
            None
        } else if i <= 10 {
            Some(SpanId(1u64.to_be_bytes()))
        } else {
            Some(SpanId((((i - 10) as u64) + 1).to_be_bytes()))
        };

        // Never emit Guardrail(Error) so `AGENT >> TOOL >> LLM >> GUARDRAIL(ERROR)` exercises the
        // full worst-case non-matching path across all 100,000 spans!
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

        let is_err = i % 250 == 7; // Exact 400 error spans across 100,000
        let status = if is_err {
            SpanStatus::Error
        } else {
            SpanStatus::Ok
        };
        let dur_ms = ((i % 1_000) + 1) as u64; // Exact uniform 1..=1000 ms (100 of each)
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

        if needle_indices.contains(&i) {
            sp.attributes.insert(
                "needle.code".into(),
                JsonValue::String("NEEDLE_QUANTUM_9941".into()),
            );
            sp.attributes
                .insert("needle.severity".into(), JsonValue::Int(99));
            sp.output_text = format!("diagnostics hit tok_monster_needle_omega_77 at step {i}");
            expected_needle_ids.insert(sid.to_hex());
        }

        exp_cost_sum += cost;
        exp_lat_sum += dur_ms as f64;
        if is_err {
            exp_error_cnt += 1;
        }
        let e = exp_by_kind
            .entry(kind.as_str().to_string())
            .or_insert((0, 0.0));
        e.0 += 1;
        e.1 += cost;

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

    // Also ingest a small decoy trace in a second project to prove complete tenant/trace isolation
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
            output_text: "decoy tok_monster_needle_omega_77".into(),
            ..Default::default()
        };
        sp.attributes
            .insert("project_id".into(), JsonValue::String(DECOY_PID.into()));
        sp.attributes.insert(
            "needle.code".into(),
            JsonValue::String("NEEDLE_QUANTUM_9941".into()),
        );
        decoy_batch.push(sp);
    }
    db.ingest_spans(decoy_batch).unwrap();
    db.flush().unwrap();
    let ingest_ms = ingest_t0.elapsed().as_secs_f64() * 1000.0;

    // ── 1. Exact Monster-Trace Aggregates ───────────────────────────────────────────────────────
    let t_agg = Instant::now();
    let r_agg = db
        .query(&format!(
            "SELECT count() AS cnt, sum(cost) AS total_cost, avg(latency_ms) AS avg_lat, \
                    P50(latency_ms) AS p50, P95(latency_ms) AS p95, P99(latency_ms) AS p99, \
                    COUNT_IF(status = 'ERROR') AS err_cnt \
             FROM spans \
             WHERE project_id = '{MONSTER_PID}' AND trace_id = '{monster_tid_hex}'"
        ))
        .unwrap();
    let agg_ms = t_agg.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(r_agg.rows.len(), 1);
    let row = &r_agg.rows[0];
    let got_cnt = row[0].as_i64().unwrap();
    let got_cost = row[1].as_f64().unwrap();
    let got_avg_lat = row[2].as_f64().unwrap();
    let got_p50 = row[3].as_f64().unwrap();
    let got_p95 = row[4].as_f64().unwrap();
    let got_p99 = row[5].as_f64().unwrap();
    let got_err = row[6].as_i64().unwrap();

    assert_eq!(got_cnt, MONSTER_SPANS as i64);
    assert!(
        (got_cost - exp_cost_sum).abs() < 1e-4,
        "cost mismatch: got={got_cost} exp={exp_cost_sum}"
    );
    let exp_avg_lat = exp_lat_sum / (MONSTER_SPANS as f64); // 500.5
    assert!(
        (got_avg_lat - exp_avg_lat).abs() < 1e-4,
        "avg_lat mismatch: got={got_avg_lat} exp={exp_avg_lat}"
    );
    assert!(
        (got_p50 - 500.5).abs() <= 15.0,
        "P50 out of tolerance: got={got_p50}"
    );
    assert!(
        (got_p95 - 950.5).abs() <= 20.0,
        "P95 out of tolerance: got={got_p95}"
    );
    assert!(
        (got_p99 - 990.5).abs() <= 20.0,
        "P99 out of tolerance: got={got_p99}"
    );
    assert_eq!(got_err, exp_error_cnt);

    // ── 2. Exact `GROUP BY observation_type` ────────────────────────────────────────────────────
    let t_grp = Instant::now();
    let r_grp = db
        .query(&format!(
            "SELECT observation_type, count() AS cnt, sum(cost) AS total_cost \
             FROM spans \
             WHERE project_id = '{MONSTER_PID}' AND trace_id = '{monster_tid_hex}' \
             GROUP BY observation_type \
             ORDER BY cnt DESC"
        ))
        .unwrap();
    let grp_ms = t_grp.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(r_grp.rows.len(), exp_by_kind.len());
    for gr in &r_grp.rows {
        let k = gr[0].as_str().unwrap();
        let cnt = gr[1].as_i64().unwrap();
        let cost = gr[2].as_f64().unwrap();
        let (ecnt, ecost) = exp_by_kind[k];
        assert_eq!(cnt, ecnt, "observation_type={k} count mismatch");
        assert!(
            (cost - ecost).abs() < 1e-4,
            "observation_type={k} cost mismatch: got={cost} exp={ecost}"
        );
    }

    // ── 3. Rare 5-in-100,000 Needle Search (Shredded Attr + SEARCH_TEXT + ANY_ATTR_CONTAINS) ────
    let r_needle_attr = db
        .query(&format!(
            "SELECT id FROM spans \
             WHERE project_id = '{MONSTER_PID}' AND trace_id = '{monster_tid_hex}' \
               AND attributes.needle.code = 'NEEDLE_QUANTUM_9941' \
               AND attributes.needle.severity = 99"
        ))
        .unwrap();
    let got_needle_attr: HashSet<String> = r_needle_attr
        .rows
        .iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(got_needle_attr, expected_needle_ids);

    let r_needle_ft = db
        .query(&format!(
            "SELECT id FROM spans \
             WHERE project_id = '{MONSTER_PID}' AND trace_id = '{monster_tid_hex}' \
               AND SEARCH_TEXT('tok_monster_needle_omega_77')"
        ))
        .unwrap();
    let got_needle_ft: HashSet<String> = r_needle_ft
        .rows
        .iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(got_needle_ft, expected_needle_ids);

    let r_needle_any = db
        .query(&format!(
            "SELECT id FROM spans \
             WHERE project_id = '{MONSTER_PID}' AND trace_id = '{monster_tid_hex}' \
               AND ANY_ATTR_CONTAINS('NEEDLE_QUANTUM_9941')"
        ))
        .unwrap();
    let got_needle_any: HashSet<String> = r_needle_any
        .rows
        .iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(got_needle_any, expected_needle_ids);

    // ── 4. O(N) Parent-Child Self-JOIN on 100,000-Span Monster Trace ────────────────────────────
    let t_join = Instant::now();
    let r_join = db
        .query(&format!(
            "SELECT count() AS edges \
             FROM spans AS c \
             INNER JOIN spans AS p ON c.trace_id = p.trace_id AND c.parent_span_id = p.id \
             WHERE c.project_id = '{MONSTER_PID}' AND c.trace_id = '{monster_tid_hex}'"
        ))
        .unwrap();
    let join_ms = t_join.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(r_join.rows.len(), 1);
    assert_eq!(
        r_join.rows[0][0].as_i64(),
        Some((MONSTER_SPANS - 1) as i64),
        "expected exact 99,999 parent-child edges in 100k monster trace"
    );
    #[cfg(not(debug_assertions))]
    assert!(
        join_ms < 250.0,
        "100k self-JOIN took {join_ms:.2}ms (budget < 250ms)"
    );
    #[cfg(debug_assertions)]
    assert!(
        join_ms < 10_000.0,
        "100k self-JOIN took {join_ms:.2}ms (debug safety ceiling < 10000ms)"
    );

    // ── 5. O(N × steps) TRAJECTORY Matching (Matching + Worst-Case Non-Matching!) ───────────────
    let t_traj_hit = Instant::now();
    let r_traj_hit = db
        .query(&format!(
            "SELECT trace_id, span_count \
             FROM traces \
             WHERE project_id = '{MONSTER_PID}' \
               AND TRAJECTORY 'AGENT >> TOOL(cargo_test){{>=3}} >> LLM'"
        ))
        .unwrap();
    let traj_hit_ms = t_traj_hit.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(r_traj_hit.rows.len(), 1);
    assert_eq!(r_traj_hit.rows[0][0].as_str(), Some(monster_tid_hex.as_str()));
    assert_eq!(r_traj_hit.rows[0][1].as_i64(), Some(MONSTER_SPANS as i64));

    let t_traj_miss = Instant::now();
    let r_traj_miss = db
        .query(&format!(
            "SELECT trace_id, span_count \
             FROM traces \
             WHERE project_id = '{MONSTER_PID}' \
               AND TRAJECTORY 'AGENT >> TOOL >> LLM >> GUARDRAIL(ERROR)'"
        ))
        .unwrap();
    let traj_miss_ms = t_traj_miss.elapsed().as_secs_f64() * 1000.0;
    assert!(
        r_traj_miss.rows.is_empty(),
        "worst-case non-matching TRAJECTORY must return 0 rows cleanly"
    );

    #[cfg(not(debug_assertions))]
    assert!(
        traj_hit_ms < 50.0 && traj_miss_ms < 50.0,
        "100k TRAJECTORY exceeded 50ms: hit={traj_hit_ms:.2}ms miss={traj_miss_ms:.2}ms"
    );
    #[cfg(debug_assertions)]
    assert!(
        traj_hit_ms < 10_000.0 && traj_miss_ms < 10_000.0,
        "100k TRAJECTORY exceeded debug safety ceiling 10000ms: hit={traj_hit_ms:.2}ms miss={traj_miss_ms:.2}ms"
    );

    eprintln!(
        "[v105-monster-100k] ingest={ingest_ms:.1}ms agg={agg_ms:.2}ms grp={grp_ms:.2}ms \
         self_join={join_ms:.2}ms traj_hit={traj_hit_ms:.2}ms traj_miss={traj_miss_ms:.2}ms"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_trace_tree_build_10k_deep_linear_chain_zero_stack_overflow() {
    const CHAIN_DEPTH: usize = 10_000;
    let tid = TraceId([0x77; 16]);
    let base_ns: u64 = 1_795_100_000_000_000_000;

    let mut spans = Vec::with_capacity(CHAIN_DEPTH);
    for i in 0..CHAIN_DEPTH {
        let sid = SpanId(((i as u64) + 1).to_be_bytes());
        let parent_sid = if i == 0 {
            None
        } else {
            Some(SpanId((i as u64).to_be_bytes()))
        };
        let dur_ns = if i == 7_777 { 25_000_000 } else { 500_000 };
        let mut sp = Span {
            trace_id: tid,
            span_id: sid,
            parent_span_id: parent_sid,
            kind: if i % 2 == 0 {
                SpanKind::Llm
            } else {
                SpanKind::Tool
            },
            name: format!("chain_node_{i}"),
            tool_name: if i % 2 == 1 { "step_tool".into() } else { String::new() },
            start_ns: base_ns + (i as u64) * 1_000_000,
            end_ns: base_ns + (i as u64) * 1_000_000 + dur_ns,
            step_index: i as u32,
            status: SpanStatus::Ok,
            cost_usd: 0.0005,
            ..Default::default()
        };
        sp.attributes
            .insert("project_id".into(), JsonValue::String("proj-deep-chain".into()));
        spans.push(sp);
    }

    // 1. Direct `TraceTree::build` on 10,000-deep chain
    let t0 = Instant::now();
    let tree = TraceTree::build(tid, spans.clone());
    let build_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(tree.span_count, CHAIN_DEPTH);
    assert_eq!(tree.max_depth, (CHAIN_DEPTH - 1) as u32);
    assert_eq!(tree.critical_path_ns, 25_000_000);
    assert_eq!(tree.roots.len(), 1);

    let mut cur = &tree.roots[0];
    let mut walked = 1usize;
    while let Some(next) = cur.children.first() {
        assert!(cur.on_critical_path);
        cur = next;
        walked += 1;
    }
    assert_eq!(walked, CHAIN_DEPTH);
    assert!(cur.on_critical_path);
    assert_eq!(cur.depth, (CHAIN_DEPTH - 1) as u32);

    // Clone, render_ascii, and drop MUST all succeed without stack overflow!
    let cloned = tree.clone();
    assert_eq!(cloned.span_count, CHAIN_DEPTH);
    let ascii = tree.render_ascii();
    assert!(ascii.contains("spans=10000 depth=9999"));
    drop(cloned);
    drop(tree);

    // 2. End-to-end DB ingest + `db.get_trace_tree(&tid)` on the 10,000-deep chain!
    let dir = temp_dir("10k_chain_db");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();
    let db_tree = db.get_trace_tree(&tid).unwrap();
    assert_eq!(db_tree.span_count, CHAIN_DEPTH);
    assert_eq!(db_tree.max_depth, (CHAIN_DEPTH - 1) as u32);
    assert_eq!(db_tree.critical_path_ns, 25_000_000);
    drop(db_tree);

    eprintln!("[v105-deep-chain-10k] TraceTree::build={build_ms:.2}ms (depth=9999, stack-safe)");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_four_level_multi_tenant_hierarchy_minute_attributes_zero_leak() {
    let dir = temp_dir("4level_hierarchy");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    let orgs = ["org_alpha", "org_beta"];
    let workspaces = ["ws_prod", "ws_staging"];
    let customers = ["cust_acme", "cust_globex"];
    let projects = ["proj_code", "proj_fleet"];
    let code_langs = ["rust", "python", "typescript"];

    let base_ns: u64 = 1_795_200_000_000_000_000;

    #[derive(Clone)]
    struct GroundRow {
        span_id: String,
        org_id: String,
        workspace_id: String,
        customer_id: String,
        project_id: String,
        cost: f64,
        domain: &'static str,
        code_lang: Option<&'static str>,
        code_tests_passed: Option<bool>,
        robot_safety_stop: Option<bool>,
        robot_joint_torque_nm: Option<f64>,
        voice_barge_in: Option<bool>,
        voice_ttfa_ms: Option<f64>,
        output_text: String,
        attr_needle: String,
    }

    let mut ground: Vec<GroundRow> = Vec::new();
    let mut batch: Vec<Span> = Vec::new();
    let mut global_seq: u64 = 1;

    for (oi, &org) in orgs.iter().enumerate() {
        for (wi, &ws) in workspaces.iter().enumerate() {
            for (ci, &cust) in customers.iter().enumerate() {
                for (pi, &proj_suffix) in projects.iter().enumerate() {
                    // Use both distinct project_ids AND shared suffix tokens so any missing filter
                    // across org/workspace/customer/project would immediately leak!
                    let project_id = format!("{org}__{ws}__{cust}__{proj_suffix}");
                    for local_i in 0..30usize {
                        let sid_num = global_seq;
                        global_seq += 1;
                        let tid = TraceId(((oi as u128) << 96 | (wi as u128) << 64 | (ci as u128) << 32 | (sid_num / 3) as u128).to_be_bytes());
                        let sid = SpanId(sid_num.to_be_bytes());
                        let sid_hex = sid.to_hex();
                        let cost = 0.01 * ((oi + 1) as f64)
                            + 0.005 * ((wi + 1) as f64)
                            + 0.002 * ((ci + 1) as f64)
                            + 0.001 * ((local_i % 5 + 1) as f64);

                        let domain = match local_i % 3 {
                            0 => "coding",
                            1 => "robotics",
                            _ => "voice",
                        };

                        let mut sp = Span {
                            trace_id: tid,
                            span_id: sid,
                            kind: match domain {
                                "coding" => SpanKind::Tool,
                                "robotics" => SpanKind::Agent,
                                _ => SpanKind::Llm,
                            },
                            name: format!("{domain}_op_{local_i}"),
                            start_ns: base_ns + sid_num * 1_000_000,
                            end_ns: base_ns + sid_num * 1_000_000 + ((50 + local_i * 10) as u64) * 1_000_000,
                            step_index: local_i as u32,
                            status: SpanStatus::Ok,
                            cost_usd: cost,
                            ..Default::default()
                        };

                        // 4-Level Multi-Tenant Hierarchy attributes
                        sp.attributes
                            .insert("org_id".into(), JsonValue::String(org.into()));
                        sp.attributes
                            .insert("workspace_id".into(), JsonValue::String(ws.into()));
                        sp.attributes
                            .insert("customer_id".into(), JsonValue::String(cust.into()));
                        sp.attributes
                            .insert("project_id".into(), JsonValue::String(project_id.clone()));

                        // Shared cross-tenant token + tenant-specific token so SEARCH_TEXT / ANY_ATTR_CONTAINS
                        // MUST strictly honor all 4 hierarchy filters with 0 leaked rows!
                        let shared_marker = "tok_shared_multitenant_audit_v5";
                        let attr_needle = format!("attr_tag_{domain}_{}", local_i % 4);
                        sp.attributes.insert(
                            "audit.marker".into(),
                            JsonValue::String(format!("{shared_marker} {attr_needle}")),
                        );

                        let mut code_lang = None;
                        let mut code_tests_passed = None;
                        let mut robot_safety_stop = None;
                        let mut robot_joint_torque_nm = None;
                        let mut voice_barge_in = None;
                        let mut voice_ttfa_ms = None;

                        match domain {
                            "coding" => {
                                let lang = code_langs[(local_i / 3 + oi + ci) % code_langs.len()];
                                let passed = (local_i + wi) % 2 == 0;
                                sp.attributes
                                    .insert("code.lang".into(), JsonValue::String(lang.into()));
                                sp.attributes
                                    .insert("code.tests_passed".into(), JsonValue::Bool(passed));
                                code_lang = Some(lang);
                                code_tests_passed = Some(passed);
                            }
                            "robotics" => {
                                let estop = (local_i + oi + pi) % 2 == 0;
                                let torque = 25.0 + ((local_i * 7 + ci * 13) % 75) as f64;
                                sp.attributes
                                    .insert("robot.safety_stop".into(), JsonValue::Bool(estop));
                                sp.attributes.insert(
                                    "robot.joint_torque_nm".into(),
                                    JsonValue::Float(torque),
                                );
                                robot_safety_stop = Some(estop);
                                robot_joint_torque_nm = Some(torque);
                            }
                            _ => {
                                let barge = (local_i + wi + pi) % 2 == 1;
                                let ttfa = 90.0 + ((local_i * 19 + oi * 11) % 350) as f64;
                                sp.attributes
                                    .insert("voice.barge_in".into(), JsonValue::Bool(barge));
                                sp.attributes
                                    .insert("voice.ttfa_ms".into(), JsonValue::Float(ttfa));
                                voice_barge_in = Some(barge);
                                voice_ttfa_ms = Some(ttfa);
                            }
                        }

                        let out_text = format!(
                            "{shared_marker} domain={domain} org={org} ws={ws} cust={cust} proj={proj_suffix}"
                        );
                        sp.output_text = out_text.clone();
                        sp.input_messages = vec![ChatMessage::new("user", format!("req {sid_num}"))];

                        ground.push(GroundRow {
                            span_id: sid_hex,
                            org_id: org.into(),
                            workspace_id: ws.into(),
                            customer_id: cust.into(),
                            project_id: project_id.clone(),
                            cost,
                            domain,
                            code_lang,
                            code_tests_passed,
                            robot_safety_stop,
                            robot_joint_torque_nm,
                            voice_barge_in,
                            voice_ttfa_ms,
                            output_text: out_text,
                            attr_needle,
                        });
                        batch.push(sp);
                        if batch.len() == 160 {
                            db.ingest_spans(std::mem::take(&mut batch)).unwrap();
                            db.flush().unwrap();
                        }
                    }
                }
            }
        }
    }
    if !batch.is_empty() {
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }
    assert_eq!(ground.len(), 2 * 2 * 2 * 2 * 30); // 480 spans across 16 4-level leaf tenants

    // ── 1. Verify EVERY single 4-level leaf slice: exact count, exact sum(cost), ZERO leaked rows ─
    for &org in &orgs {
        for &ws in &workspaces {
            for &cust in &customers {
                for &proj_suffix in &projects {
                    let pid = format!("{org}__{ws}__{cust}__{proj_suffix}");
                    let exp_rows: Vec<&GroundRow> = ground
                        .iter()
                        .filter(|g| {
                            g.org_id == org
                                && g.workspace_id == ws
                                && g.customer_id == cust
                                && g.project_id == pid
                        })
                        .collect();
                    let exp_ids: HashSet<&str> =
                        exp_rows.iter().map(|g| g.span_id.as_str()).collect();
                    let exp_sum: f64 = exp_rows.iter().map(|g| g.cost).sum();

                    let res_agg = db
                        .query(&format!(
                            "SELECT count(), sum(cost) FROM spans \
                             WHERE attributes.org_id = '{org}' \
                               AND attributes.workspace_id = '{ws}' \
                               AND attributes.customer_id = '{cust}' \
                               AND project_id = '{pid}'"
                        ))
                        .unwrap();
                    assert_eq!(res_agg.rows[0][0].as_i64(), Some(exp_rows.len() as i64));
                    assert!(
                        (res_agg.rows[0][1].as_f64().unwrap() - exp_sum).abs() < 1e-6,
                        "4-level cost sum drift for {pid}"
                    );

                    // Verify 0 leaked rows by checking every returned span_id
                    let res_ids = db
                        .query(&format!(
                            "SELECT id, attributes.org_id, attributes.workspace_id, \
                                    attributes.customer_id, project_id \
                             FROM spans \
                             WHERE attributes.org_id = '{org}' \
                               AND attributes.workspace_id = '{ws}' \
                               AND attributes.customer_id = '{cust}' \
                               AND project_id = '{pid}'"
                        ))
                        .unwrap();
                    assert_eq!(res_ids.rows.len(), exp_ids.len());
                    for r in &res_ids.rows {
                        let id = r[0].as_str().unwrap();
                        assert!(exp_ids.contains(id), "LEAKED span {id} into {pid}!");
                        assert_eq!(r[1].as_str(), Some(org));
                        assert_eq!(r[2].as_str(), Some(ws));
                        assert_eq!(r[3].as_str(), Some(cust));
                        assert_eq!(r[4].as_str(), Some(pid.as_str()));
                    }
                }
            }
        }
    }

    // ── 2. Verify Partial-Hierarchy Rollups (Org-level, Workspace-level, Customer-level) ────────
    // Org-only (`org_alpha`): 2 ws × 2 cust × 2 proj × 30 = 240 spans, 0 from org_beta
    let r_org = db
        .query("SELECT id, attributes.org_id FROM spans WHERE attributes.org_id = 'org_alpha'")
        .unwrap();
    assert_eq!(r_org.rows.len(), 240);
    assert!(r_org.rows.iter().all(|r| r[1].as_str() == Some("org_alpha")));

    // Org + Workspace (`org_beta`, `ws_staging`): 2 cust × 2 proj × 30 = 120 spans, 0 leaks
    let r_ws = db
        .query(
            "SELECT id, attributes.org_id, attributes.workspace_id \
             FROM spans \
             WHERE attributes.org_id = 'org_beta' AND attributes.workspace_id = 'ws_staging'",
        )
        .unwrap();
    assert_eq!(r_ws.rows.len(), 120);
    assert!(r_ws
        .rows
        .iter()
        .all(|r| r[1].as_str() == Some("org_beta") && r[2].as_str() == Some("ws_staging")));

    // Org + Workspace + Customer (`org_alpha`, `ws_prod`, `cust_globex`): 2 proj × 30 = 60 spans
    let r_cust = db
        .query(
            "SELECT id, attributes.customer_id \
             FROM spans \
             WHERE attributes.org_id = 'org_alpha' \
               AND attributes.workspace_id = 'ws_prod' \
               AND attributes.customer_id = 'cust_globex'",
        )
        .unwrap();
    assert_eq!(r_cust.rows.len(), 60);
    assert!(r_cust
        .rows
        .iter()
        .all(|r| r[1].as_str() == Some("cust_globex")));

    // ── 3. Minute Multi-Domain Attribute Filters inside 4-Level Tenant Scope ────────────────────
    // 3a. Coding domain (`attributes.code.lang = 'rust'` AND `attributes.code.tests_passed = true`)
    let target_code_pid = "org_alpha__ws_prod__cust_acme__proj_code";
    let exp_coding: HashSet<&str> = ground
        .iter()
        .filter(|g| {
            g.org_id == "org_alpha"
                && g.workspace_id == "ws_prod"
                && g.customer_id == "cust_acme"
                && g.project_id == target_code_pid
                && g.code_lang == Some("rust")
                && g.code_tests_passed == Some(true)
        })
        .map(|g| g.span_id.as_str())
        .collect();
    assert!(!exp_coding.is_empty());
    let r_coding = db
        .query(&format!(
            "SELECT id FROM spans \
             WHERE attributes.org_id = 'org_alpha' \
               AND attributes.workspace_id = 'ws_prod' \
               AND attributes.customer_id = 'cust_acme' \
               AND project_id = '{target_code_pid}' \
               AND attributes.code.lang = 'rust' \
               AND attributes.code.tests_passed = true"
        ))
        .unwrap();
    let got_coding: HashSet<&str> = r_coding
        .rows
        .iter()
        .map(|r| r[0].as_str().unwrap())
        .collect();
    assert_eq!(got_coding, exp_coding, "coding 4-level filter mismatch/leak");

    // 3b. Robotics domain (`attributes.robot.safety_stop = true` AND `attributes.robot.joint_torque_nm >= 50.0`)
    let target_robot_pid = "org_beta__ws_staging__cust_globex__proj_fleet";
    let exp_robot_rows: Vec<&GroundRow> = ground
        .iter()
        .filter(|g| {
            g.org_id == "org_beta"
                && g.workspace_id == "ws_staging"
                && g.customer_id == "cust_globex"
                && g.project_id == target_robot_pid
                && g.robot_safety_stop == Some(true)
                && g.robot_joint_torque_nm.is_some_and(|t| t >= 50.0)
        })
        .collect();
    assert!(!exp_robot_rows.is_empty());
    let exp_robot_ids: HashSet<&str> = exp_robot_rows.iter().map(|g| g.span_id.as_str()).collect();
    let exp_robot_cost: f64 = exp_robot_rows.iter().map(|g| g.cost).sum();
    let r_robot = db
        .query(&format!(
            "SELECT id, cost FROM spans \
             WHERE attributes.org_id = 'org_beta' \
               AND attributes.workspace_id = 'ws_staging' \
               AND attributes.customer_id = 'cust_globex' \
               AND project_id = '{target_robot_pid}' \
               AND attributes.robot.safety_stop = true \
               AND attributes.robot.joint_torque_nm >= 50.0"
        ))
        .unwrap();
    let got_robot_ids: HashSet<&str> = r_robot
        .rows
        .iter()
        .map(|r| r[0].as_str().unwrap())
        .collect();
    let got_robot_cost: f64 = r_robot
        .rows
        .iter()
        .map(|r| r[1].as_f64().unwrap())
        .sum();
    assert_eq!(got_robot_ids, exp_robot_ids, "robotics 4-level filter mismatch/leak");
    assert!((got_robot_cost - exp_robot_cost).abs() < 1e-6);

    // 3c. Voice domain (`attributes.voice.barge_in = true` AND `attributes.voice.ttfa_ms <= 260.0`)
    let target_voice_pid = "org_alpha__ws_staging__cust_globex__proj_fleet";
    let exp_voice_rows: Vec<&GroundRow> = ground
        .iter()
        .filter(|g| {
            g.org_id == "org_alpha"
                && g.workspace_id == "ws_staging"
                && g.customer_id == "cust_globex"
                && g.project_id == target_voice_pid
                && g.voice_barge_in == Some(true)
                && g.voice_ttfa_ms.is_some_and(|t| t <= 260.0)
        })
        .collect();
    assert!(!exp_voice_rows.is_empty());
    let exp_voice_ids: HashSet<&str> = exp_voice_rows.iter().map(|g| g.span_id.as_str()).collect();
    let exp_voice_sum: f64 = exp_voice_rows.iter().map(|g| g.cost).sum();
    let r_voice_agg = db
        .query(&format!(
            "SELECT count(), sum(cost) FROM spans \
             WHERE attributes.org_id = 'org_alpha' \
               AND attributes.workspace_id = 'ws_staging' \
               AND attributes.customer_id = 'cust_globex' \
               AND project_id = '{target_voice_pid}' \
               AND attributes.voice.barge_in = true \
               AND attributes.voice.ttfa_ms <= 260.0"
        ))
        .unwrap();
    assert_eq!(
        r_voice_agg.rows[0][0].as_i64(),
        Some(exp_voice_ids.len() as i64)
    );
    assert!((r_voice_agg.rows[0][1].as_f64().unwrap() - exp_voice_sum).abs() < 1e-6);

    let r_voice_ids = db
        .query(&format!(
            "SELECT id FROM spans \
             WHERE attributes.org_id = 'org_alpha' \
               AND attributes.workspace_id = 'ws_staging' \
               AND attributes.customer_id = 'cust_globex' \
               AND project_id = '{target_voice_pid}' \
               AND attributes.voice.barge_in = true \
               AND attributes.voice.ttfa_ms <= 260.0"
        ))
        .unwrap();
    let got_voice_ids: HashSet<&str> = r_voice_ids
        .rows
        .iter()
        .map(|r| r[0].as_str().unwrap())
        .collect();
    assert_eq!(got_voice_ids, exp_voice_ids, "voice 4-level filter mismatch/leak");

    // ── 4. `SEARCH_TEXT` + `ANY_ATTR_CONTAINS` under 4-Level Hierarchy with 0 Leaked Rows ───────
    // Every span across ALL 16 tenants has `tok_shared_multitenant_audit_v5`; filtering by 4-level
    // hierarchy MUST return ONLY the 30 spans of the requested tenant (0 of the other 450 spans)!
    let iso_pid = "org_beta__ws_prod__cust_acme__proj_code";
    let exp_iso_ids: HashSet<&str> = ground
        .iter()
        .filter(|g| {
            g.org_id == "org_beta"
                && g.workspace_id == "ws_prod"
                && g.customer_id == "cust_acme"
                && g.project_id == iso_pid
                && g.output_text.contains("tok_shared_multitenant_audit_v5")
        })
        .map(|g| g.span_id.as_str())
        .collect();
    assert_eq!(exp_iso_ids.len(), 30);

    let r_ft_iso = db
        .query(&format!(
            "SELECT id FROM spans \
             WHERE attributes.org_id = 'org_beta' \
               AND attributes.workspace_id = 'ws_prod' \
               AND attributes.customer_id = 'cust_acme' \
               AND project_id = '{iso_pid}' \
               AND SEARCH_TEXT('tok_shared_multitenant_audit_v5')"
        ))
        .unwrap();
    let got_ft_iso: HashSet<&str> = r_ft_iso
        .rows
        .iter()
        .map(|r| r[0].as_str().unwrap())
        .collect();
    assert_eq!(
        got_ft_iso, exp_iso_ids,
        "SEARCH_TEXT leaked rows across 4-level tenant boundary!"
    );

    // `ANY_ATTR_CONTAINS` for `attr_tag_robotics_1` inside 4-level tenant scope
    let exp_any_iso: HashSet<&str> = ground
        .iter()
        .filter(|g| {
            g.org_id == "org_beta"
                && g.workspace_id == "ws_prod"
                && g.customer_id == "cust_acme"
                && g.project_id == iso_pid
                && g.domain == "robotics"
                && g.attr_needle == "attr_tag_robotics_1"
        })
        .map(|g| g.span_id.as_str())
        .collect();
    assert!(!exp_any_iso.is_empty());

    let r_any_iso = db
        .query(&format!(
            "SELECT id FROM spans \
             WHERE attributes.org_id = 'org_beta' \
               AND attributes.workspace_id = 'ws_prod' \
               AND attributes.customer_id = 'cust_acme' \
               AND project_id = '{iso_pid}' \
               AND ANY_ATTR_CONTAINS('attr_tag_robotics_1')"
        ))
        .unwrap();
    let got_any_iso: HashSet<&str> = r_any_iso
        .rows
        .iter()
        .map(|r| r[0].as_str().unwrap())
        .collect();
    assert_eq!(
        got_any_iso, exp_any_iso,
        "ANY_ATTR_CONTAINS leaked rows across 4-level tenant boundary!"
    );

    // Cross-tenant impossible combination (org_alpha + project belonging to org_beta) MUST return 0!
    let r_cross_zero = db
        .query(&format!(
            "SELECT count() FROM spans \
             WHERE attributes.org_id = 'org_alpha' \
               AND project_id = '{iso_pid}' \
               AND SEARCH_TEXT('tok_shared_multitenant_audit_v5')"
        ))
        .unwrap();
    assert_eq!(
        r_cross_zero.rows[0][0].as_i64(),
        Some(0),
        "mismatched org_id + project_id MUST yield 0 rows!"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
