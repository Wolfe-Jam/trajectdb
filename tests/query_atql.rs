//! End-to-end SQL + ATQL query engine, trajectory pattern, hybrid search, eval diff, and replay tests.

use std::collections::BTreeMap;
use std::fs;
use trajectdb::codec::json::JsonValue;
use trajectdb::{
    ChatMessage, EvalScore, ScoreSource, Span, SpanId, SpanKind, SpanStatus, TraceId, TrajectDb,
};

#[test]
fn test_full_sql_and_atql_suite() {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_atql_test_{}",
        SpanId::new_random().to_hex()
    ));
    let db = TrajectDb::open_path(&dir).unwrap();

    let mut tids_a = Vec::new();
    let mut tids_b = Vec::new();

    for i in 0..10usize {
        for &(exp, model, is_b) in &[("exp_a", "gpt-4o", false), ("exp_b", "claude-4-sonnet", true)] {
            let tid = TraceId::new_random();
            if is_b {
                tids_b.push(tid);
            } else {
                tids_a.push(tid);
            }
            let root = SpanId::new_random();
            let mut attrs = BTreeMap::new();
            attrs.insert(
                "http".into(),
                JsonValue::Object(BTreeMap::from([(
                    "status_code".into(),
                    JsonValue::Int(if !is_b && i < 6 { 429 } else { 200 }),
                )])),
            );

            let mut spans = vec![
                Span {
                    trace_id: tid,
                    span_id: root,
                    agent_name: "SqlAgent".into(),
                    kind: SpanKind::Agent,
                    start_ns: 1_000 + (i as u64) * 10_000,
                    end_ns: 9_000 + (i as u64) * 10_000,
                    step_index: 0,
                    experiment_id: exp.into(),
                    dataset_item_id: format!("ds_{i}"),
                    ..Span::default()
                },
                Span {
                    trace_id: tid,
                    span_id: SpanId::new_random(),
                    parent_span_id: Some(root),
                    agent_name: "SqlAgent".into(),
                    kind: SpanKind::Llm,
                    model: model.into(),
                    start_ns: 2_000 + (i as u64) * 10_000,
                    end_ns: 4_000 + (i as u64) * 10_000,
                    input_tokens: 1000,
                    output_tokens: 200,
                    step_index: 1,
                    input_messages: vec![
                        ChatMessage::new("system", "Write accurate SQL"),
                        ChatMessage::new("user", format!("Query item {i}")),
                    ],
                    output_text: if !is_b && i < 6 {
                        "Hit HTTP 429 rate limit backoff".into()
                    } else {
                        "SELECT * FROM orders".into()
                    },
                    experiment_id: exp.into(),
                    dataset_item_id: format!("ds_{i}"),
                    attributes: attrs,
                    ..Span::default()
                },
            ];

            if !is_b && i < 4 {
                // Inject bash retry loop
                for r in 0..3u32 {
                    spans.push(Span {
                        trace_id: tid,
                        span_id: SpanId::new_random(),
                        parent_span_id: Some(root),
                        kind: SpanKind::Tool,
                        tool_name: "bash".into(),
                        status: SpanStatus::Error,
                        status_message: "HTTP 429 rate limit exceeded".into(),
                        tool_args: r#"{"cmd":"curl api"}"#.into(),
                        tool_result: "429 Too Many Requests".into(),
                        start_ns: 5_000 + (r as u64) * 500 + (i as u64) * 10_000,
                        end_ns: 5_400 + (r as u64) * 500 + (i as u64) * 10_000,
                        step_index: 2 + r,
                        experiment_id: exp.into(),
                        dataset_item_id: format!("ds_{i}"),
                        ..Span::default()
                    });
                }
            }
            db.ingest_spans(spans).unwrap();

            let pass = if is_b { i < 9 } else { i >= 6 };
            db.put_score(EvalScore {
                score_id: format!("sc_{exp}_{i}"),
                trace_id: tid,
                span_id: None,
                name: "correctness".into(),
                value_num: Some(if pass { 0.95 } else { 0.15 }),
                value_bool: Some(pass),
                value_cat: None,
                source: ScoreSource::LlmJudge,
                evaluator_version: "v1".into(),
                rationale: "checked".into(),
                experiment_id: exp.into(),
                dataset_item_id: format!("ds_{i}"),
                created_ns: 50_000,
                version_ns: 50_000,
            })
            .unwrap();
        }
    }
    db.flush().unwrap();

    // 1. SQL Group-By + P95 + Cost
    let r1 = db
        .query("SELECT model, COUNT(*) AS cnt, SUM(cost_usd) AS cost, P95(duration_ms) AS p95 FROM spans WHERE kind = 'LLM' GROUP BY model ORDER BY cnt DESC")
        .unwrap();
    assert_eq!(r1.rows.len(), 2);

    // 2. JSONPath extraction
    let r2 = db
        .query("SELECT trace_id, attributes->'http.status_code' AS code FROM spans WHERE attributes->'http.status_code' = 429")
        .unwrap();
    assert_eq!(r2.rows.len(), 6);

    // 3. Structural Trajectory Pattern
    let r3 = db
        .query("SELECT trace_id FROM traces WHERE TRAJECTORY 'TOOL(bash, ERROR) >> TOOL(bash){>=2}'")
        .unwrap();
    assert_eq!(r3.rows.len(), 4);

    // 4. BM25 Full-Text & HNSW Vector predicates inside SQL WHERE
    let r4 = db
        .query("SELECT span_id FROM spans WHERE MATCHES '429 rate limit'")
        .unwrap();
    assert!(r4.rows.len() >= 6);

    let r5 = db
        .query("SELECT trace_id FROM traces WHERE SIMILAR_TO 'rate limit exceeded' TOP 5")
        .unwrap();
    assert!(!r5.rows.is_empty());

    // 5. Eval Score Overlay Join + PASS_AT_K + PASS_POW_K
    let r6 = db
        .query("SELECT experiment_id, PASS_AT_K(pass, 1) AS p1, PASS_POW_K(pass, 3) AS p3 FROM traces GROUP BY experiment_id ORDER BY p1 DESC")
        .unwrap();
    assert_eq!(r6.rows.len(), 2);
    assert!((r6.rows[0][1].as_f64().unwrap() - 0.9).abs() < 1e-6);

    // 6. Experiment Statistical Diff
    let diff = db.diff_experiments("exp_a", "exp_b", "correctness").unwrap();
    assert_eq!(diff.paired_items, 10);
    assert!(diff.exp_b.pass_rate > diff.exp_a.pass_rate);
    assert!(diff.welch.significant_at_05);

    // 7. EXPLAIN Plan
    let exp_res = db
        .query("EXPLAIN SELECT * FROM spans WHERE model = 'gpt-4o' AND MATCHES '429'")
        .unwrap();
    assert!(exp_res.text_output.unwrap().contains("bm25=true"));

    // 8. Zero-Copy Dataset Promotion & Replay & Failure Clustering
    let prom = db
        .query("PROMOTE TO DATASET 'failed_cases' FROM TRACES WHERE error_count > 0")
        .unwrap();
    assert_eq!(prom.rows[0][2].as_i64(), Some(4));

    let rep = db
        .query(&format!("REPLAY '{}' FROM STEP 2", tids_a[0].to_hex()))
        .unwrap();
    assert_eq!(rep.rows[0][2].as_i64(), Some(2));

    let cl = db.query("CLUSTER FAILURES K 2").unwrap();
    assert!(!cl.rows.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_show_tree_deep_chain_no_stack_overflow() {
    let dir = std::env::temp_dir().join(format!(
        "tdb_show_tree_deep_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    let db = TrajectDb::open_path(&dir).unwrap();

    // Positive control: shallow 5-span chain works and serializes cleanly.
    let shallow_tid = TraceId::new_random();
    let mut prev: Option<SpanId> = None;
    let mut shallow_spans = Vec::new();
    for i in 0..5u32 {
        let sid = SpanId::new_random();
        shallow_spans.push(Span {
            trace_id: shallow_tid,
            span_id: sid,
            parent_span_id: prev,
            kind: SpanKind::Tool,
            tool_name: "step".into(),
            start_ns: 1_000 + (i as u64) * 10,
            end_ns: 1_005 + (i as u64) * 10,
            step_index: i,
            ..Span::default()
        });
        prev = Some(sid);
    }
    db.ingest_spans(shallow_spans).unwrap();
    let shallow_res = db
        .query(&format!("SHOW TREE '{}'", shallow_tid.to_hex()))
        .unwrap();
    assert_eq!(shallow_res.rows[0][1].as_i64(), Some(5));
    assert_eq!(shallow_res.rows[0][2].as_i64(), Some(4));
    assert!(shallow_res.to_json().to_canonical_string().contains("\"roots\""));

    // Trigger: 15,000-deep linear parent chain run on a 2 MiB stack thread (matching default worker stacks).
    let deep_tid = TraceId::new_random();
    let depth_n: usize = 15_000;
    let mut prev_deep: Option<SpanId> = None;
    let mut batch = Vec::with_capacity(2_000);
    for i in 0..depth_n {
        let sid = SpanId::new_random();
        batch.push(Span {
            trace_id: deep_tid,
            span_id: sid,
            parent_span_id: prev_deep,
            kind: SpanKind::Tool,
            tool_name: "s".into(),
            start_ns: 100_000 + (i as u64) * 10,
            end_ns: 100_005 + (i as u64) * 10,
            step_index: i as u32,
            ..Span::default()
        });
        prev_deep = Some(sid);
        if batch.len() == 2_000 {
            db.ingest_spans(std::mem::take(&mut batch)).unwrap();
        }
    }
    if !batch.is_empty() {
        db.ingest_spans(batch).unwrap();
    }

    let deep_tid_hex = deep_tid.to_hex();
    let db_arc = std::sync::Arc::new(db);
    let db_worker = std::sync::Arc::clone(&db_arc);
    let handle = std::thread::Builder::new()
        .name("show-tree-2mib".into())
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            let res = db_worker
                .query(&format!("SHOW TREE '{deep_tid_hex}'"))
                .unwrap();
            assert_eq!(res.rows[0][1].as_i64(), Some(depth_n as i64));
            assert_eq!(res.rows[0][2].as_i64(), Some((depth_n - 1) as i64));
            let serialized = res.to_json().to_canonical_string();
            assert!(serialized.contains("\"roots\""));
            drop(res);
        })
        .unwrap();
    handle.join().unwrap();

    drop(db_arc);
    let _ = fs::remove_dir_all(&dir);
}
