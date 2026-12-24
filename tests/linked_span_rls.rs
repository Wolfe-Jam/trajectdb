#[path = "linked_span_rls/fixtures.rs"]
mod fixtures;

use std::sync::Arc;

use fixtures::{CountingStore, Dir, autocomplete, roles, score, span};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::error::Result;
use trajectdb::model::eval::{DatasetSnapshot, Experiment};
use trajectdb::model::ids::TraceId;
use trajectdb::model::rl::RlSignal;
use trajectdb::multimodal::stream::MediaTrack;
use trajectdb::multimodal::voice::{VoiceSession, VoiceTurn};
use trajectdb::multimodal::{ComputerAction, MediaAsset};
use trajectdb::robotics::{PlanGraph, SensorFrame};
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::{StatelessS3Config, StatelessS3ServerEngine};
use trajectdb::{DbConfig, TrajectDb};

#[test]
fn linked_visibility_and_catalog_pruning() -> Result<()> {
    for (remote, versioned) in [(false, false), (false, true), (true, false), (true, true)] {
        let dir = Dir::default();
        let mut db = TrajectDb::open(DbConfig::new(dir.0.join("db")))?;
        let a = TraceId([0xab; 16]);
        let g = TraceId([2; 16]);
        let m = TraceId([3; 16]);
        let populate = |db: &TrajectDb| -> Result<()> {
            let mut first = span(a, 1, "acme");
            if versioned {
                first.attributes.insert("_version".into(), JsonValue::Int(1));
            }
            db.ingest_spans(vec![first, span(m, 2, "acme")])?;
            db.flush()?;
            db.ingest_spans(vec![span(g, 1, "globex"), span(m, 3, "globex")])?;
            db.flush()
        };
        // The replay-plan writer loads local spans. Create the checkpoints before
        // switching to committed remote segments for the stateless read cases.
        populate(&db)?;
        for trace_id in [a, g, m] {
            db.create_replay_plan(&trace_id, 0)?;
        }
        if remote {
            let cfg = StatelessS3Config::new("linked", dir.0.join("cache"));
            db.attach_stateless_s3(Arc::new(StatelessS3ServerEngine::new(
                Arc::new(InMemoryObjectStore::new()), cfg, None,
            )?));
            populate(&db)?;
        }
        let scores = vec![
            score(a, None, "a_trace"), score(a, Some(1), "a_span"),
            score(g, None, "g_trace"), score(g, Some(1), "g_span"),
            score(m, None, "m_trace"), score(m, Some(2), "m_acme"), score(m, Some(3), "m_globex"),
        ];
        for s in &scores {
            let sid = s.span_id.map(|id| id.to_hex()).unwrap_or_default();
            let row = json::parse(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","asset_id":"{name}","action_id":"{name}","turn_id":"{name}"}}"#,
                tid = s.trace_id.to_hex(), name = s.name,
            ))?;
            db.put_media_blob(s.name.as_bytes(), MediaAsset::from_json(&row)?)?;
            db.put_computer_action(ComputerAction::from_json(&row)?)?;
            db.put_voice_turn(VoiceTurn::from_json(&row)?)?;
        }
        db.put_scores(scores)?;
        for trace_id in [a, g, m] {
            db.put_rl_signal(RlSignal {
                trace_id,
                signal_id: trace_id.to_hex(),
                ..RlSignal::default()
            })?;
            let row = json::parse(&format!(r#"{{"trace_id":"{}"}}"#, trace_id.to_hex()))?;
            db.put_sensor_frame(SensorFrame::from_json(&row)?)?;
            db.put_plan(PlanGraph::from_json(&row)?)?;
            db.put_voice_session(VoiceSession::from_json(&row)?)?;
            db.create_media_track(MediaTrack::from_json(&row)?)?;
        }
        let data = json::parse(&format!(
            r#"{{"name":"sample","items":[{{"source_trace_id":"{}"}},{{"source_trace_id":"{}"}},{{"source_trace_id":"{}"}}]}}"#,
            a.to_hex(), g.to_hex(), m.to_hex(),
        ))?;
        db.put_dataset(DatasetSnapshot::from_json(&data)?)?;
        for tenant in ["acme", "globex"] {
            let data = json::parse(&format!(r#"{{"name":"{tenant}"}}"#))?;
            db.put_experiment(Experiment::from_json(&data)?)?;
        }
        roles(&db)?;
        let reader = |sql: &str| db.query_as_role(sql, Some("tenant_reader"));
        for sql in [
            "SELECT name FROM scores ORDER BY name",
            "SELECT asset_id FROM media_assets ORDER BY asset_id",
            "SELECT action_id FROM computer_actions ORDER BY action_id",
            "SELECT turn_id FROM voice_turns ORDER BY turn_id",
        ] {
            assert_eq!(db.query_as_role(sql, Some("owner_su"))?.rows.len(), 7, "{sql}");
            assert_eq!(reader(sql)?.rows, ["a_span", "a_trace", "m_acme"].map(|s| {
                vec![JsonValue::String(s.into())]
            }), "{sql}");
        }
        let point = format!("SELECT name FROM scores WHERE trace_id = '{}'", a.to_hex());
        assert_eq!(reader(&point)?.rows.len(), 2);
        for sql in [
            "SELECT trace_id FROM rl_signals",
            "SELECT trace_id FROM checkpoints",
            "SELECT trace_id FROM sensor_frames",
            "SELECT trace_id FROM plans",
            "SELECT trace_id FROM voice_sessions",
            "SELECT trace_id FROM media_tracks",
            "SELECT source_trace_id FROM dataset('sample')",
        ] {
            assert_eq!(db.query_as_role(sql, Some("owner_su"))?.rows.len(), 3, "{sql}");
            assert_eq!(reader(sql)?.rows, vec![vec![JsonValue::String(a.to_hex())]], "{sql}");
        }
        assert_eq!(
            reader("SELECT experiment_id FROM experiments")?.rows,
            vec![vec![JsonValue::String("acme".into())]]
        );
        let cat = reader("SELECT attr_key FROM attribute_catalog")?;
        if !remote && !versioned {
            // A trace spans both projects, but only the tenant's segment
            // is needed for a non-versioned catalog. Scoped replies zero scan
            // counters; verify physical pruning through query_log.
            assert_eq!(cat.segments_scanned, 0);
            assert_eq!(cat.segments_pruned, 0);
            let logged = db.recent_queries(1)?;
            assert_eq!(logged[0].segments_scanned, 1);
            assert_eq!(logged[0].segments_pruned, 1);
        }
        let own = autocomplete(&db, "ll");
        assert_eq!(own.status, 200);
        assert!(String::from_utf8_lossy(&own.body).contains("llm.model_name"));
        let other = autocomplete(&db, "globex");
        assert_eq!(other.status, 200);
        assert!(!String::from_utf8_lossy(&other.body).contains("globex_internal_key"));
        let partial = autocomplete(&db, "&table=scores&column=unfinished_col");
        assert_eq!(partial.status, 200);
        let body = json::parse(&String::from_utf8_lossy(&partial.body))?;
        for key in ["tables", "columns", "attributes"] {
            assert!(body.get(key).and_then(JsonValue::as_array).is_some_and(|v| !v.is_empty()), "{key}");
        }
        assert_eq!(body.get("values"), Some(&JsonValue::Array(Vec::new())));
        if let Some(engine) = db.stateless_s3() {
            // The winning versions carry neither the requested experiment nor
            // the old attribute. They still have to supersede the earlier rows.
            let mut removed = span(a, 1, "acme");
            removed.attributes.insert("is_deleted".into(), JsonValue::Bool(true));
            let mut moved = span(m, 2, "acme");
            for sp in [&mut removed, &mut moved] {
                sp.experiment_id = "new_run".into();
                sp.attributes.remove("llm.model_name");
                sp.attributes.insert("_version".into(), JsonValue::Int(2));
            }
            engine.ingest_sync(vec![removed, moved])?;
            assert!(reader(&point)?.rows.is_empty());
            assert!(reader("SELECT experiment_id FROM experiments")?.rows.is_empty());
            let result = reader("SELECT attr_key FROM attribute_catalog WHERE attr_key = 'llm.model_name'")?;
            assert!(result.rows.is_empty());
        }
    }
    Ok(())
}

#[test]
fn link_prefilter_matches_sql_id_semantics() -> Result<()> {
    let dir = Dir::default();
    let db = TrajectDb::open(DbConfig::new(&dir.0))?;
    let id = TraceId([0xab; 16]);
    let mut raw = span(id, 2, "acme");
    raw.set_raw_ids(Some("run-A"), Some("step-A"), None);
    let mut raw_score = score(id, None, "raw");
    raw_score.set_raw_ids(Some("run-A"), Some("step-A"));
    db.ingest_spans(vec![span(id, 1, "acme"), raw])?;
    db.put_score(raw_score)?;
    db.put_rl_signal(RlSignal { trace_id: id, signal_id: "signal".into(), ..RlSignal::default() })?;
    roles(&db)?;
    for (sql, expected) in [
        ("SELECT trace_id FROM rl_signals WHERE trace_id = 'ABABABABABABABABABABABABABABABAB'", 1),
        ("SELECT trace_id FROM rl_signals WHERE 'abababab-abab-abab-abab-abababababab' = trace_id", 1),
        ("SELECT trace_id FROM rl_signals WHERE trace_id = 'run-A'", 0),
        ("SELECT signal_id AS span_id FROM rl_signals WHERE span_id = 'signal'", 1),
        ("SELECT name FROM scores WHERE trace_id = 'run-A' AND span_id = 'step-A'", 1),
        ("SELECT name FROM scores WHERE span_id = 'step-a'", 0),
    ] {
        let control = db.query_as_role(sql, Some("owner_su"))?.rows;
        assert_eq!(control.len(), expected, "{sql}");
        assert_eq!(db.query_as_role(sql, Some("tenant_reader"))?.rows, control, "{sql}");
        assert_eq!(db.query_as_role_clickhouse_dialect(sql, Some("tenant_reader"))?.rows, control, "{sql}");
    }
    Ok(())
}

#[test]
fn single_scope_catalog_fits_a_compact_key_budget() -> Result<()> {
    for (remote, versioned) in [(false, false), (false, true), (true, false)] {
        let dir = Dir::default();
        let mut cfg = DbConfig::new(dir.0.join("db"));
        // Full keys alone would exceed either budget. All sources here are
        // complete, so resolving versions shouldn't need a second trace set.
        cfg.max_query_memory_bytes = if remote || versioned { 150 * 1024 } else { 80 * 1024 };
        let mut db = TrajectDb::open(cfg)?;
        if remote {
            let cfg = StatelessS3Config::new("compact", dir.0.join("cache"));
            db.attach_stateless_s3(Arc::new(StatelessS3ServerEngine::new(
                Arc::new(InMemoryObjectStore::new()), cfg, None,
            )?));
        }
        let mut batch: Vec<_> = (1..=1024u128)
            .map(|n| span(TraceId(n.to_be_bytes()), 1, "acme"))
            .collect();
        if versioned {
            batch[0].attributes.insert("_version".into(), JsonValue::Int(1));
        }
        // Bound each encoded frame independently of the retained key budget.
        // Both local and stateless scans charge compressed and decoded bytes.
        for chunk in batch.chunks(32) {
            db.ingest_spans(chunk.to_vec())?;
            db.flush()?;
        }
        roles(&db)?;
        let cat = db.query_as_role(
            "SELECT non_null_rows FROM attribute_catalog WHERE attr_key = 'llm.model_name'",
            Some("tenant_reader"),
        )?;
        assert_eq!(cat.rows, vec![vec![JsonValue::Int(1024)]]);
        let response = autocomplete(&db, "ll");
        assert_eq!(response.status, 200);
        assert!(String::from_utf8_lossy(&response.body).contains("llm.model_name"));
    }
    Ok(())
}

#[test]
fn broad_catalog_checks_updates_outside_the_policy_segment() -> Result<()> {
    // More IDs than the legacy row-group range filter supports. A different
    // project field can change without changing the span's LWW tenant scope.
    for remote in [false, true] {
        let dir = Dir::default();
        let mut db = TrajectDb::open(DbConfig::new(dir.0.join("db")))?;
        if remote {
            let cfg = StatelessS3Config::new("catalog", dir.0.join("cache"));
            db.attach_stateless_s3(Arc::new(StatelessS3ServerEngine::new(
                Arc::new(InMemoryObjectStore::new()), cfg, None,
            )?));
        }
        let batch: Vec<_> = (1..=4097u128)
            .map(|n| span(TraceId(n.to_be_bytes()), 1, "acme"))
            .collect();
        let mut updated = batch[0].clone();
        updated.attributes.remove("project_id");
        updated.attributes.insert("tenant_id".into(), JsonValue::String("acme".into()));
        updated.attributes.insert("org_id".into(), JsonValue::String("other".into()));
        updated.attributes.insert("_version".into(), JsonValue::Int(2));
        db.ingest_spans(batch)?;
        db.flush()?;
        db.ingest_spans(vec![updated])?;
        db.flush()?;
        db.ingest_spans(vec![span(TraceId([0xff; 16]), 1, "globex")])?;
        db.flush()?;
        roles(&db)?;
        let cat = db.query_as_role(
            "SELECT non_null_rows FROM attribute_catalog WHERE attr_key = 'llm.model_name'",
            Some("tenant_reader"),
        )?;
        assert_eq!(cat.rows, vec![vec![JsonValue::Int(4096)]]);
        assert_eq!(cat.segments_scanned, 0);
        assert_eq!(cat.segments_pruned, 0);
        let logged = db.recent_queries(1)?;
        assert_eq!(logged[0].segments_scanned, 2);
        assert_eq!(logged[0].segments_pruned, 1);
    }
    Ok(())
}

#[test]
fn only_candidate_winners_consume_the_query_budget() -> Result<()> {
    let dir = Dir::default();
    let mut cfg = DbConfig::new(&dir.0);
    cfg.max_query_memory_bytes = 8192;
    let db = TrajectDb::open(cfg)?;
    let small = TraceId([1; 16]);
    let large = TraceId([2; 16]);
    let mut batch: Vec<_> = (1..=128).map(|id| span(large, id, "acme")).collect();
    batch[0].attributes.insert("_version".into(), JsonValue::Int(1));
    batch.push(span(small, 1, "acme"));
    db.ingest_spans(batch)?;
    db.put_scores(vec![score(small, None, "small"), score(large, None, "large")])?;
    for trace_id in [small, large] {
        db.put_rl_signal(RlSignal {
            trace_id,
            signal_id: trace_id.to_hex(),
            ..RlSignal::default()
        })?;
    }
    roles(&db)?;
    let lookup = |id: TraceId| db.query_as_role(
        &format!("SELECT name FROM scores WHERE trace_id = '{}'", id.to_hex()),
        Some("tenant_reader"),
    );
    assert_eq!(lookup(small)?.rows.len(), 1);
    let sql = format!("SELECT trace_id FROM rl_signals WHERE trace_id = '{}'", small.to_hex());
    assert_eq!(db.query_as_role(&sql, Some("tenant_reader"))?.rows.len(), 1);
    assert!(lookup(TraceId([3; 16]))?.rows.is_empty());
    let err = lookup(large).expect_err("LWW key map must be budgeted");
    assert!(err.to_string().contains("max_query_memory_bytes"));
    let response = autocomplete(&db, "ll");
    assert_eq!(response.status, 429);
    assert!(String::from_utf8_lossy(&response.body).contains("max_query_memory_bytes"));

    let rpc = handle_request(&db, &HttpRequest {
        method: "POST".into(),
        path: "/mcp".into(),
        query: String::new(),
        headers: [("x-api-key".into(), "test_reader".into())].into(),
        body: br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"trajectdb_autocomplete","arguments":{"prefix":"ll"}}}"#.to_vec(),
    });
    assert_eq!(rpc.status, 200);
    let body = json::parse(&String::from_utf8_lossy(&rpc.body))?;
    let result = body.get("result").expect("MCP tool result");
    assert_eq!(result.get("isError"), Some(&JsonValue::Bool(true)));
    assert!(result.get("content").and_then(JsonValue::as_array)
        .and_then(|items| items.first()).and_then(|item| item.get("text"))
        .and_then(JsonValue::as_str).is_some_and(|s| s.contains("max_query_memory_bytes")));
    Ok(())
}

#[test]
fn broad_reads_charge_distinct_links_even_without_versions() -> Result<()> {
    let dir = Dir::default();
    let mut cfg = DbConfig::new(&dir.0);
    cfg.max_query_memory_bytes = 8192;
    let db = TrajectDb::open(cfg)?;
    let ids: Vec<_> = (1..=100).map(|b| TraceId([b; 16])).collect();
    db.ingest_spans(ids.iter().map(|&id| {
        span(id, 1, if id == ids[0] { "acme" } else { "globex" })
    }).collect())?;
    db.put_scores(ids.iter().map(|&id| score(id, None, &id.to_hex())).collect())?;
    roles(&db)?;
    let sql = "SELECT name FROM scores";
    assert_eq!(db.query_as_role(sql, Some("owner_su"))?.rows.len(), ids.len());
    let err = db.query_as_role(sql, Some("tenant_reader")).expect_err("links exceed budget");
    assert!(err.to_string().contains("max_query_memory_bytes"));
    let err = db.query_as_role("SELECT name FROM scores LIMIT 1", Some("tenant_reader"))
        .expect_err("LIMIT applies after checking all candidate links");
    assert!(err.to_string().contains("max_query_memory_bytes"));
    let sql = format!("SELECT name FROM scores WHERE trace_id = '{}'", ids[0].to_hex());
    assert_eq!(db.query_as_role(&sql, Some("tenant_reader"))?.rows.len(), 1);

    // Only one span contributes to the catalog, but the optional values query
    // exceeds the link budget. Keep the successful catalog and omit values.
    let values = "SELECT DISTINCT name AS v FROM scores LIMIT 250";
    let err = db.query_as_role(values, Some("tenant_reader")).expect_err("values exceed budget");
    assert!(err.to_string().contains("max_query_memory_bytes"));
    let response = autocomplete(&db, "&table=scores&column=name");
    assert_eq!(response.status, 200);
    let body = String::from_utf8_lossy(&response.body);
    assert!(body.contains("llm.model_name"));
    assert_eq!(json::parse(&body)?.get("values"), Some(&JsonValue::Array(Vec::new())));
    Ok(())
}

#[test]
fn stateless_lookup_does_not_open_unrelated_objects() -> Result<()> {
    let dir = Dir::default();
    let mut db = TrajectDb::open(DbConfig::new(dir.0.join("db")))?;
    let store = Arc::new(CountingStore::default());
    let cfg = StatelessS3Config::new("linked", dir.0.join("cache"));
    let engine = Arc::new(StatelessS3ServerEngine::new(store.clone(), cfg, None)?);
    engine.ingest_sync(vec![span(TraceId([1; 16]), 1, "globex")])?;
    let other = engine.list_active_segments()?.remove(0);
    let target = (2..=255).map(|b| TraceId([b; 16]))
        .find(|id| !other.may_contain_trace(id)).expect("negative Bloom probe");
    engine.ingest_sync(vec![span(target, 1, "acme")])?;
    let expected = engine.list_active_segments()?.into_iter()
        .find(|s| s.may_contain_trace(&target)).expect("target in manifest");
    db.attach_stateless_s3(engine);
    db.put_score(score(target, None, "target"))?;
    roles(&db)?;
    // The unrelated manifest entry remains live. A full pull now fails deterministically.
    store.delete(&other.object_key)?;
    let sql = format!("SELECT name FROM scores WHERE trace_id = '{}'", target.to_hex());
    assert_eq!(db.query_as_role(&sql, Some("owner_su"))?.rows.len(), 1);
    store.attach_cold_reader(&mut db, &dir)?;
    store.take_reads();
    assert_eq!(db.query_as_role(&sql, Some("tenant_reader"))?.rows.len(), 1);
    let reads = store.take_reads();
    assert_eq!(reads.len(), 1, "expected one cold segment, got {reads:?}");
    assert!(
        reads.get(&expected.object_key).is_some_and(|&n| n > 0),
        "expected a read of {}, got {reads:?}", expected.object_key
    );
    let miss = "SELECT name FROM scores WHERE trace_id = '01010101010101010101010101010101'";
    assert!(db.query_as_role(miss, Some("tenant_reader"))?.rows.is_empty());
    for table in [
        "checkpoints", "rl_signals", "sensor_frames", "plans", "media_assets",
        "computer_actions", "voice_sessions", "voice_turns", "media_tracks", "experiments",
    ] {
        let result = db.query_as_role(&format!("SELECT * FROM {table}"), Some("tenant_reader"))?;
        assert!(result.rows.is_empty(), "{table}");
        assert_eq!(result.segments_scanned, 0, "{table}");
        assert_eq!(result.segments_pruned, 0, "{table}");
        let logged = db.recent_queries(1)?;
        assert_eq!(logged[0].segments_scanned, 0, "{table}");
        assert_eq!(logged[0].segments_pruned, 0, "{table}");
    }
    assert!(store.take_reads().is_empty());
    Ok(())
}

#[test]
fn linked_reads_charge_decoding_and_release_query_scratch() -> Result<()> {
    use trajectdb::query::executor::{QueryExecutionContext, execute_statement_with_ctx};
    use trajectdb::query::parser::parse_query;

    for remote in [false, true] {
        let dir = Dir::default();
        let mut db = TrajectDb::open(DbConfig::new(dir.0.join("db")))?;
        if remote {
            let cfg = StatelessS3Config::new("frames", dir.0.join("cache"));
            db.attach_stateless_s3(Arc::new(StatelessS3ServerEngine::new(
                Arc::new(InMemoryObjectStore::new()), cfg, None,
            )?));
        }
        let id = TraceId([42; 16]);
        // A single large attribute may be stored out of line. A group of
        // small ordinary spans consistently exceeds the decoded-frame budget.
        let spans = (1..=64)
            .map(|i| {
                let mut sp = span(id, i, "acme");
                sp.name = "unit".repeat(64);
                sp
            })
            .collect();
        db.ingest_spans(spans)?;
        db.flush()?;
        db.put_score(score(id, None, "one"))?;
        roles(&db)?;
        let sql = format!("SELECT name FROM scores WHERE trace_id = '{}'", id.to_hex());
        let ctx = QueryExecutionContext::new(None, 8192, None);
        let err = execute_statement_with_ctx(&db, parse_query(&sql)?, Some("tenant_reader"), "test", &ctx)
            .expect_err("a decoded frame larger than the budget should fail");
        assert!(err.to_string().contains("max_query_memory_bytes"), "remote={remote}: {err}");
        // Every reservation made by the linked check is released on the error path.
        assert_eq!(ctx.used_bytes.load(std::sync::atomic::Ordering::Relaxed), 0, "remote={remote}");
        assert_eq!(db.query_as_role(&sql, Some("tenant_reader"))?.rows.len(), 1, "remote={remote}");
    }
    Ok(())
}

#[test]
fn cancellation_interrupts_linked_reads_between_remote_objects() -> Result<()> {
    let dir = Dir::default();
    let mut db = TrajectDb::open(DbConfig::new(dir.0.join("db")))?;
    let store = Arc::new(CountingStore::default());
    let cfg = StatelessS3Config::new("cancel", dir.0.join("cache"));
    let engine = Arc::new(StatelessS3ServerEngine::new(store.clone(), cfg, None)?);
    let tid = TraceId([7; 16]);
    for sid in 1..=4 {
        engine.ingest_sync(vec![span(tid, sid, "acme")])?;
    }
    db.attach_stateless_s3(engine);
    db.put_score(score(tid, None, "example"))?;
    roles(&db)?;
    store.attach_cold_reader(&mut db, &dir)?;
    store.take_reads();
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    *store.cancel_on_read.lock().expect("cancel hook") = Some(cancel.clone());
    let sql = "SELECT name FROM scores";
    let err = db
        .query_with_cancel(sql, Some("tenant_reader"), "linked", Some(cancel))
        .expect_err("the first segment read should cancel the query");
    assert!(err.to_string().contains("cancel"), "{err}");
    assert_eq!(store.take_reads().len(), 1);
    assert_eq!(db.query_as_role(sql, Some("tenant_reader"))?.rows.len(), 1);
    Ok(())
}

#[test]
fn null_literal_policy_never_matches_missing_or_null_project() -> Result<()> {
    let dir = Dir::default();
    let db = TrajectDb::open(DbConfig::new(&dir.0))?;
    let missing_tid = TraceId([0x11; 16]);
    let null_tid = TraceId([0x22; 16]);
    let literal_upper_tid = TraceId([0x33; 16]);
    let literal_lower_tid = TraceId([0x44; 16]);

    let mut sp_missing = span(missing_tid, 1, "acme");
    sp_missing.attributes.remove("project_id");
    sp_missing.attributes.insert("missing_only_key".into(), JsonValue::Bool(true));
    sp_missing.experiment_id = "exp_missing".into();

    let mut sp_null = span(null_tid, 1, "acme");
    sp_null.attributes.insert("project_id".into(), JsonValue::Null);
    sp_null.attributes.insert("null_only_key".into(), JsonValue::Bool(true));
    sp_null.experiment_id = "exp_null".into();

    let mut sp_upper = span(literal_upper_tid, 1, "NULL");
    sp_upper.attributes.insert("upper_only_key".into(), JsonValue::Bool(true));
    sp_upper.experiment_id = "exp_upper".into();

    let mut sp_lower = span(literal_lower_tid, 1, "null");
    sp_lower.attributes.insert("lower_only_key".into(), JsonValue::Bool(true));
    sp_lower.experiment_id = "exp_lower".into();

    db.ingest_spans(vec![sp_missing, sp_null, sp_upper, sp_lower])?;
    db.put_scores(vec![
        score(missing_tid, None, "missing_sc"),
        score(null_tid, None, "null_sc"),
        score(literal_upper_tid, None, "upper_sc"),
        score(literal_lower_tid, None, "lower_sc"),
    ])?;
    let ds = json::parse(&format!(
        r#"{{"name":"null_ds","items":[{{"source_trace_id":"{}"}},{{"source_trace_id":"{}"}},{{"source_trace_id":"{}"}},{{"source_trace_id":"{}"}}]}}"#,
        missing_tid.to_hex(),
        null_tid.to_hex(),
        literal_upper_tid.to_hex(),
        literal_lower_tid.to_hex(),
    ))?;
    db.put_dataset(DatasetSnapshot::from_json(&ds)?)?;
    for exp in ["exp_missing", "exp_null", "exp_upper", "exp_lower"] {
        let data = json::parse(&format!(r#"{{"name":"{exp}"}}"#))?;
        db.put_experiment(Experiment::from_json(&data)?)?;
    }

    db.query("CREATE ROLE owner_su SUPERUSER API_KEY 'su_key'")?;
    for sql in [
        "CREATE ROLE null_upper_reader API_KEY 'null_upper_key'",
        "GRANT SELECT ON * TO null_upper_reader",
        "CREATE POLICY p_null_upper ON spans FOR null_upper_reader USING (project_id = 'NULL')",
        "CREATE ROLE null_lower_reader API_KEY 'null_lower_key'",
        "GRANT SELECT ON * TO null_lower_reader",
        "CREATE POLICY p_null_lower ON spans FOR null_lower_reader USING (project_id = 'null')",
    ] {
        db.query_as_role(sql, Some("owner_su"))?;
    }

    for pass in ["memtable", "flushed"] {
        // Under fail-closed NULL RLS semantics (`TRA-226`), a policy value of 'NULL' or 'null'
        // denies all rows (missing, JSON null, and literal strings) identically across spans and
        // every trace-linked table, while superuser positive control sees all 4 rows.
        for role in ["null_upper_reader", "null_lower_reader"] {
            let rows = db.query_as_role("SELECT name FROM scores ORDER BY name", Some(role))?.rows;
            assert!(rows.is_empty(), "{pass} {role} scores leaked: {rows:?}");

            let ds_rows = db.query_as_role("SELECT source_trace_id FROM dataset('null_ds')", Some(role))?.rows;
            assert!(ds_rows.is_empty(), "{pass} {role} dataset leaked: {ds_rows:?}");

            let exp_rows = db.query_as_role("SELECT experiment_id FROM experiments", Some(role))?.rows;
            assert!(exp_rows.is_empty(), "{pass} {role} experiments leaked: {exp_rows:?}");

            let cat_rows = db.query_as_role("SELECT attr_key FROM attribute_catalog", Some(role))?.rows;
            assert!(cat_rows.is_empty(), "{pass} {role} attribute_catalog leaked: {cat_rows:?}");
        }
        let su_scores = db.query_as_role("SELECT count() FROM scores", Some("owner_su"))?.rows;
        assert_eq!(su_scores, vec![vec![JsonValue::Int(4)]], "{pass} owner_su positive control");
        if pass == "memtable" {
            db.flush()?;
        }
    }
    Ok(())
}

#[test]
fn snapshot_materialized_view_enforces_spans_rls() -> Result<()> {
    use std::collections::HashSet;
    use trajectdb::cluster::apply_level::{
        ApplyLevelScope, LEVEL_MV_SNAPSHOT_RLS, replicated_apply_below,
    };
    use trajectdb::error::DbError;
    use trajectdb::model::ids::now_unix_nanos;
    use trajectdb::security::RoleDef;

    let dir = Dir::default();
    let db_path = dir.0.join("db");
    {
        let db = TrajectDb::open(DbConfig::new(&db_path))?;
        let tid_a = TraceId([0x11; 16]);
        let tid_b = TraceId([0x22; 16]);

        let mut sp_a = span(tid_a, 1, "tenantA");
        sp_a.name = "span_a".into();
        sp_a.model = "gpt-4o".into();

        let mut sp_b = span(tid_b, 2, "tenantB");
        sp_b.name = "span_b".into();
        // Set `model` to match tenantA so an aliased `model AS project_id` projection would
        // evaluate to `'tenantA'` if column provenance were not verified.
        sp_b.model = "tenantA".into();

        db.ingest_spans(vec![sp_a, sp_b])?;
        db.flush()?;

        db.query("CREATE ROLE owner_su SUPERUSER API_KEY 'su_mv_key'")?;
        for sql in [
            "CREATE ROLE tenant_a API_KEY 'tenant_a_key'",
            "GRANT SELECT ON spans TO tenant_a",
            "CREATE POLICY tenant_a_mv_policy ON spans FOR tenant_a USING (project_id = 'tenantA')",
            "CREATE MATERIALIZED VIEW tenant_mv AS SELECT project_id, name FROM spans",
            "GRANT SELECT ON tenant_mv TO tenant_a",
            "CREATE MATERIALIZED VIEW hidden_mv AS SELECT name FROM spans",
            "GRANT SELECT ON hidden_mv TO tenant_a",
            "CREATE MATERIALIZED VIEW aliased_mv AS SELECT model AS project_id, name FROM spans",
            "GRANT SELECT ON aliased_mv TO tenant_a",
            "CREATE MATERIALIZED VIEW wild_mv AS SELECT * FROM spans",
            "GRANT SELECT ON wild_mv TO tenant_a",
            "CREATE MATERIALIZED VIEW grouped_mv AS SELECT project_id, count(*) AS cnt FROM spans GROUP BY project_id",
            "GRANT SELECT ON grouped_mv TO tenant_a",
            "CREATE MATERIALIZED VIEW ungrouped_mv AS SELECT count(*) AS cnt FROM spans",
            "GRANT SELECT ON ungrouped_mv TO tenant_a",
        ] {
            db.query_as_role(sql, Some("owner_su"))?;
        }

        // Also register a non-superuser role with `can_admin = true` and a `spans` policy.
        db.create_role(RoleDef {
            role_name: "tenant_a_ops".into(),
            is_superuser: false,
            can_write: false,
            can_admin: true,
            allowed_tables: HashSet::from(["*".to_string()]),
            api_key: Some("tenant_a_ops_key".into()),
            created_ns: now_unix_nanos(),
        })?;
        db.query_as_role(
            "CREATE POLICY tenant_a_ops_policy ON spans FOR tenant_a_ops USING (project_id = 'tenantA')",
            Some("owner_su"),
        )?;

        let expected_row = vec![vec![
            JsonValue::String("tenantA".into()),
            JsonValue::String("span_a".into()),
        ]];

        // Direct `spans` read returns only tenantA.
        let direct = db
            .query_as_role(
                "SELECT project_id, name FROM spans ORDER BY name",
                Some("tenant_a"),
            )?
            .rows;
        assert_eq!(direct, expected_row);

        // Snapshot MV before and after REFRESH returns only tenantA.
        for phase in ["before_refresh", "after_refresh"] {
            if phase == "after_refresh" {
                db.query_as_role("REFRESH MATERIALIZED VIEW tenant_mv", Some("owner_su"))?;
                db.query_as_role("REFRESH MATERIALIZED VIEW wild_mv", Some("owner_su"))?;
                db.query_as_role("REFRESH MATERIALIZED VIEW grouped_mv", Some("owner_su"))?;
            }
            for role in ["tenant_a", "tenant_a_ops"] {
                let mv_rows = db
                    .query_as_role(
                        "SELECT project_id, name FROM tenant_mv ORDER BY name",
                        Some(role),
                    )?
                    .rows;
                assert_eq!(mv_rows, expected_row, "{phase} {role} tenant_mv");

                let wild_rows = db
                    .query_as_role(
                        "SELECT project_id, name FROM wild_mv ORDER BY name",
                        Some(role),
                    )?
                    .rows;
                assert_eq!(wild_rows, expected_row, "{phase} {role} wild_mv");

                let grouped_rows = db
                    .query_as_role(
                        "SELECT project_id, cnt FROM grouped_mv ORDER BY project_id",
                        Some(role),
                    )?
                    .rows;
                assert_eq!(
                    grouped_rows,
                    vec![vec![JsonValue::String("tenantA".into()), JsonValue::Int(1)]],
                    "{phase} {role} grouped_mv"
                );

                for denied_view in ["hidden_mv", "aliased_mv", "ungrouped_mv"] {
                    let err = db
                        .query_as_role(&format!("SELECT * FROM {denied_view}"), Some(role))
                        .expect_err("view without direct RLS column must be denied");
                    assert!(
                        matches!(err, DbError::PermissionDenied(_)),
                        "{phase} {role} {denied_view}: expected PermissionDenied, got {err:?}"
                    );
                }
            }
        }

        // Superuser sees both tenants.
        let su_rows = db
            .query_as_role(
                "SELECT project_id, name FROM tenant_mv ORDER BY name",
                Some("owner_su"),
            )?
            .rows;
        assert_eq!(su_rows.len(), 2);

        // Verify level-1 replicated apply parity vs level-2 enforcement with real MV reads:
        // level 1 preserves the earlier permissive behavior, while level 2 fails closed.
        {
            let _lvl1 = ApplyLevelScope::enter(1);
            assert!(replicated_apply_below(LEVEL_MV_SNAPSHOT_RLS));
            let lvl1_rows = db
                .query_as_role("SELECT * FROM hidden_mv", Some("tenant_a"))?
                .rows;
            assert_eq!(
                lvl1_rows.len(),
                2,
                "level 1 replicated apply must preserve legacy un-filtered snapshot MV reads"
            );
        }
        {
            let _lvl2 = ApplyLevelScope::enter(2);
            assert!(!replicated_apply_below(LEVEL_MV_SNAPSHOT_RLS));
            let err = db
                .query_as_role("SELECT * FROM hidden_mv", Some("tenant_a"))
                .expect_err("level 2 must enforce snapshot MV RLS");
            assert!(matches!(err, DbError::PermissionDenied(_)));
        }
    }

    // Reopen database and confirm policy enforcement persists across restart.
    let db = TrajectDb::open(DbConfig::new(&db_path))?;
    let reopened = db
        .query_as_role(
            "SELECT project_id, name FROM tenant_mv ORDER BY name",
            Some("tenant_a"),
        )?
        .rows;
    assert_eq!(
        reopened,
        vec![vec![
            JsonValue::String("tenantA".into()),
            JsonValue::String("span_a".into()),
        ]]
    );
    let err_reopen = db
        .query_as_role("SELECT * FROM hidden_mv", Some("tenant_a"))
        .expect_err("hidden_mv must remain denied after reopen");
    assert!(matches!(err_reopen, DbError::PermissionDenied(_)));
    let err_alias_reopen = db
        .query_as_role("SELECT * FROM aliased_mv", Some("tenant_a"))
        .expect_err("aliased_mv must remain denied after reopen");
    assert!(matches!(err_alias_reopen, DbError::PermissionDenied(_)));

    Ok(())
}

#[test]
fn incremental_materialized_view_enforces_spans_and_scores_rls() -> Result<()> {
    use std::collections::HashSet;
    use trajectdb::error::DbError;
    use trajectdb::model::ids::now_unix_nanos;
    use trajectdb::security::RoleDef;

    let dir = Dir::default();
    let db_path = dir.0.join("db");
    {
        let db = TrajectDb::open(DbConfig::new(&db_path))?;
        let tid_a = TraceId([0x31; 16]);
        let tid_b = TraceId([0x32; 16]);

        let mut sp_a = span(tid_a, 1, "tenantA");
        sp_a.name = "span_a".into();
        sp_a.model = "gpt-4o".into();

        let mut sp_b = span(tid_b, 2, "tenantB");
        sp_b.name = "span_b".into();
        sp_b.model = "tenantA".into();

        db.ingest_spans(vec![sp_a, sp_b])?;
        db.put_scores(vec![
            score(tid_a, Some(1), "score_a"),
            score(tid_b, Some(2), "score_b"),
        ])?;
        db.flush()?;

        db.query("CREATE ROLE owner_su SUPERUSER API_KEY 'su_inc_key'")?;
        for sql in [
            "CREATE ROLE tenant_a API_KEY 'tenant_a_inc_key'",
            "GRANT SELECT ON spans TO tenant_a",
            "GRANT SELECT ON scores TO tenant_a",
            "CREATE POLICY tenant_a_inc_policy ON spans FOR tenant_a USING (project_id = 'tenantA')",
            "CREATE MATERIALIZED VIEW span_agg TO span_agg_target POPULATE AS SELECT project_id, countState() AS cnt FROM spans GROUP BY project_id",
            "GRANT SELECT ON span_agg TO tenant_a",
            "GRANT SELECT ON span_agg_target TO tenant_a",
            "CREATE MATERIALIZED VIEW span_no_rls TO span_no_rls_target POPULATE AS SELECT name, countState() AS cnt FROM spans GROUP BY name",
            "GRANT SELECT ON span_no_rls TO tenant_a",
            "GRANT SELECT ON span_no_rls_target TO tenant_a",
            "CREATE MATERIALIZED VIEW span_alias_mv TO span_alias_target POPULATE AS SELECT model AS project_id, countState() AS cnt FROM spans GROUP BY project_id",
            "GRANT SELECT ON span_alias_mv TO tenant_a",
            "GRANT SELECT ON span_alias_target TO tenant_a",
            "CREATE MATERIALIZED VIEW score_agg TO score_agg_target POPULATE AS SELECT name, countState() AS cnt FROM scores GROUP BY name",
            "GRANT SELECT ON score_agg TO tenant_a",
            "GRANT SELECT ON score_agg_target TO tenant_a",
        ] {
            db.query_as_role(sql, Some("owner_su"))?;
        }

        // Non-superuser role with `can_admin = true` and a `spans` policy must still have RLS
        // enforced on incremental MVs.
        db.create_role(RoleDef {
            role_name: "tenant_a_admin".into(),
            is_superuser: false,
            can_write: false,
            can_admin: true,
            allowed_tables: HashSet::from(["*".to_string()]),
            api_key: Some("tenant_a_admin_key".into()),
            created_ns: now_unix_nanos(),
        })?;
        db.query_as_role(
            "CREATE POLICY tenant_a_admin_policy ON spans FOR tenant_a_admin USING (project_id = 'tenantA')",
            Some("owner_su"),
        )?;

        let expected = vec![vec![JsonValue::String("tenantA".into()), JsonValue::Int(1)]];
        for role in ["tenant_a", "tenant_a_admin"] {
            for relation in ["span_agg", "span_agg_target"] {
                let rows = db
                    .query_as_role(
                        &format!(
                            "SELECT project_id, countMerge(cnt) AS total FROM {relation} GROUP BY project_id ORDER BY project_id"
                        ),
                        Some(role),
                    )?
                    .rows;
                assert_eq!(rows, expected, "{role} querying {relation}");
            }

            for denied in [
                "span_no_rls",
                "span_no_rls_target",
                "span_alias_mv",
                "span_alias_target",
                "score_agg",
                "score_agg_target",
            ] {
                let err = db
                    .query_as_role(&format!("SELECT * FROM {denied}"), Some(role))
                    .expect_err("incremental MV without direct RLS key must be denied");
                assert!(
                    matches!(err, DbError::PermissionDenied(_)),
                    "{role} querying {denied}: expected PermissionDenied, got {err:?}"
                );
            }
        }

        // Superuser sees both tenants.
        let su_rows = db
            .query_as_role(
                "SELECT project_id, countMerge(cnt) AS total FROM span_agg_target GROUP BY project_id ORDER BY project_id",
                Some("owner_su"),
            )?
            .rows;
        assert_eq!(
            su_rows,
            vec![
                vec![JsonValue::String("tenantA".into()), JsonValue::Int(1)],
                vec![JsonValue::String("tenantB".into()), JsonValue::Int(1)],
            ]
        );
        db.flush()?;
    }

    // Reopen database and verify both MV name and TO target table preserve identical isolation.
    let db = TrajectDb::open(DbConfig::new(&db_path))?;
    let expected = vec![vec![JsonValue::String("tenantA".into()), JsonValue::Int(1)]];
    for relation in ["span_agg", "span_agg_target"] {
        let rows = db
            .query_as_role(
                &format!(
                    "SELECT project_id, countMerge(cnt) AS total FROM {relation} GROUP BY project_id ORDER BY project_id"
                ),
                Some("tenant_a"),
            )?
            .rows;
        assert_eq!(rows, expected, "after reopen querying {relation}");
    }
    for denied in ["span_no_rls", "span_no_rls_target", "span_alias_mv", "score_agg"] {
        let err = db
            .query_as_role(&format!("SELECT * FROM {denied}"), Some("tenant_a"))
            .expect_err("denied incremental MV must stay denied after reopen");
        assert!(matches!(err, DbError::PermissionDenied(_)));
    }

    Ok(())
}

#[test]
fn tenant_owner_can_read_own_aggregated_snapshot_mv_while_other_tenants_fail_closed() -> Result<()>
{
    use trajectdb::error::DbError;
    use trajectdb::model::ids::SpanId;
    use trajectdb::model::span::Span;

    let tmp = Dir::default();
    let db = TrajectDb::open(DbConfig::new(tmp.0.join("db")))?;
    db.query("CREATE ROLE tenant_a API_KEY 'ta_own_snap_key'")?;
    db.query("CREATE ROLE tenant_b API_KEY 'tb_own_snap_key'")?;
    db.query("GRANT WRITE ON * TO tenant_a")?;
    db.query("GRANT SELECT ON spans TO tenant_a")?;
    db.query("GRANT SELECT ON spans TO tenant_b")?;
    db.query("CREATE POLICY pol_a ON spans FOR tenant_a USING (project_id = 'tenantA')")?;
    db.query("CREATE POLICY pol_b ON spans FOR tenant_b USING (project_id = 'tenantB')")?;

    let mut sp_a = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "a1".into(),
        model: "gpt-4o".into(),
        ..Span::default()
    };
    sp_a.attributes
        .insert("project_id".into(), JsonValue::String("tenantA".into()));
    let mut sp_b = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "b1".into(),
        model: "gpt-4o".into(),
        ..Span::default()
    };
    sp_b.attributes
        .insert("project_id".into(), JsonValue::String("tenantB".into()));
    db.ingest_spans(vec![sp_a, sp_b])?;

    // Non-admin tenant creates an aggregated snapshot MV omitting `project_id`.
    // Its stored rows are already filtered by tenant_a's RLS at CREATE/REFRESH time,
    // so tenant_a (the owner) must continue to read it back cleanly.
    db.query_as_role(
        "CREATE MATERIALIZED VIEW my_models AS SELECT model, count(*) AS cnt FROM spans GROUP BY model",
        Some("tenant_a"),
    )?;
    let own_rows = db
        .query_as_role("SELECT model, cnt FROM my_models", Some("tenant_a"))?
        .rows;
    assert_eq!(
        own_rows,
        vec![vec![JsonValue::String("gpt-4o".into()), JsonValue::Int(1)]]
    );

    // Refresh by admin preserves owner DEFINER RLS and owner readability.
    db.query("REFRESH MATERIALIZED VIEW my_models")?;
    let after_refresh = db
        .query_as_role("SELECT model, cnt FROM my_models", Some("tenant_a"))?
        .rows;
    assert_eq!(
        after_refresh,
        vec![vec![JsonValue::String("gpt-4o".into()), JsonValue::Int(1)]]
    );

    // Another tenant granted access still always enforces RLS on an aggregated snapshot MV.
    db.query("GRANT SELECT ON my_models TO tenant_b")?;
    let err_b = db
        .query_as_role("SELECT model, cnt FROM my_models", Some("tenant_b"))
        .expect_err("non-owner tenant_b must be denied reading aggregated snapshot MV");
    assert!(matches!(err_b, DbError::PermissionDenied(_)), "got {err_b:?}");

    // A non-superuser role with `can_admin = true` and a `spans` policy also retains ownership
    // and readability of its own already-RLS-filtered aggregated snapshot MV, while another
    // tenant granted SELECT still fails closed.
    db.create_role(trajectdb::security::RoleDef {
        role_name: "tenant_a_admin".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: std::collections::HashSet::from(["*".to_string()]),
        api_key: Some("ta_admin_own_snap_key".into()),
        created_ns: trajectdb::model::ids::now_unix_nanos(),
    })?;
    db.query("CREATE POLICY pol_a_admin ON spans FOR tenant_a_admin USING (project_id = 'tenantA')")?;
    db.query_as_role(
        "CREATE MATERIALIZED VIEW my_admin_models AS SELECT model, count(*) AS cnt FROM spans GROUP BY model",
        Some("tenant_a_admin"),
    )?;
    let admin_own_rows = db
        .query_as_role("SELECT model, cnt FROM my_admin_models", Some("tenant_a_admin"))?
        .rows;
    assert_eq!(
        admin_own_rows,
        vec![vec![JsonValue::String("gpt-4o".into()), JsonValue::Int(1)]]
    );
    db.query("GRANT SELECT ON my_admin_models TO tenant_b")?;
    let err_b_admin = db
        .query_as_role("SELECT model, cnt FROM my_admin_models", Some("tenant_b"))
        .expect_err("non-owner tenant_b must be denied reading tenant_a_admin aggregated snapshot MV");
    assert!(matches!(err_b_admin, DbError::PermissionDenied(_)), "got {err_b_admin:?}");

    Ok(())
}


#[test]
fn replies_hide_scan_counters() -> Result<()> {
    use std::collections::{HashMap, HashSet};
    use trajectdb::model::ids::now_unix_nanos;
    use trajectdb::security::RoleDef;

    let dir = Dir::default();
    let db = TrajectDb::open(DbConfig::new(dir.0.join("db")))?;

    let acme_tid = TraceId([0xa1; 16]);
    let globex_tid = TraceId([0xb2; 16]);
    let absent_tid = TraceId([0xcc; 16]);

    let mut sp_acme = span(acme_tid, 1, "acme");
    sp_acme.user_id = "acme@acme.test".into();
    sp_acme.cost_usd = 1.0;
    sp_acme.output_text = "acme output".into();

    let mut sp_globex = span(globex_tid, 2, "globex");
    sp_globex.user_id = "alice@globex.com".into();
    sp_globex.cost_usd = 9.0;
    sp_globex.output_text = "zebra quartz".into();

    db.ingest_spans(vec![sp_acme, sp_globex])?;
    db.flush()?;
    db.put_scores(vec![score(globex_tid, None, "globex_score")])?;

    roles(&db)?;
    for sql in [
        "CREATE ROLE plain_reader API_KEY 'test_plain_reader'",
        "GRANT SELECT ON * TO plain_reader",
        "CREATE ROLE scores_only API_KEY 'test_scores_only'",
        "GRANT SELECT ON scores TO scores_only",
    ] {
        db.query_as_role(sql, Some("owner_su"))?;
    }
    db.create_role(RoleDef {
        role_name: "ops".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".to_string()]),
        api_key: Some("test_ops".into()),
        created_ns: now_unix_nanos(),
    })?;

    let post_query = |api_key: &str, sql: &str| -> Result<JsonValue> {
        let mut body = std::collections::BTreeMap::new();
        body.insert("query".into(), JsonValue::String(sql.into()));
        let resp = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/query".into(),
                query: String::new(),
                headers: HashMap::from([("x-api-key".into(), api_key.into())]),
                body: JsonValue::Object(body).to_canonical_string().into_bytes(),
            },
        );
        assert_eq!(
            resp.status,
            200,
            "query failed for key={api_key} sql={sql}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        json::parse(&String::from_utf8_lossy(&resp.body))
    };

    let json_counter = |v: &JsonValue, key: &str| -> i64 {
        v.get(key)
            .and_then(JsonValue::as_i64)
            .unwrap_or_else(|| panic!("missing integer field {key} in {v:?}"))
    };

    let first_count = |v: &JsonValue| -> i64 {
        v.get("rows")
            .and_then(JsonValue::as_array)
            .and_then(|rows| rows.first())
            .and_then(JsonValue::as_object)
            .and_then(|obj| obj.values().next())
            .and_then(JsonValue::as_i64)
            .unwrap_or_else(|| panic!("missing count cell in {v:?}"))
    };

    let user_present = "SELECT count(*) FROM spans WHERE user_id = 'alice@globex.com'";
    let user_absent = "SELECT count(*) FROM spans WHERE user_id = 'nobody@x.test'";
    let cost_below = "SELECT count(*) FROM spans WHERE cost_usd > 8";
    let cost_above = "SELECT count(*) FROM spans WHERE cost_usd > 10";
    let text_present = "SELECT count(*) FROM spans WHERE output_text LIKE '%zebra quartz%'";
    let text_absent = "SELECT count(*) FROM spans WHERE output_text LIKE '%never stored%'";

    // Scoped tenant_reader sees 0/0 in replies (first run and cached repeat), while query_log keeps real counts.
    for (label, sql_a, sql_b) in [
        ("user_id", user_present, user_absent),
        ("cost_usd", cost_below, cost_above),
        ("output_text", text_present, text_absent),
    ] {
        let r_a = post_query("test_reader", sql_a)?;
        assert_eq!(first_count(&r_a), 0, "{label} present row count");
        assert_eq!(json_counter(&r_a, "segments_scanned"), 0, "{label} present scanned");
        assert_eq!(json_counter(&r_a, "segments_pruned"), 0, "{label} present pruned");
        let log_a = db.recent_queries(1)?;
        assert_eq!(log_a[0].segments_scanned, 1, "{label} present query_log scanned");

        let r_a_repeat = post_query("test_reader", sql_a)?;
        assert_eq!(json_counter(&r_a_repeat, "segments_scanned"), 0, "{label} present repeat scanned");
        assert_eq!(json_counter(&r_a_repeat, "segments_pruned"), 0, "{label} present repeat pruned");

        let r_b = post_query("test_reader", sql_b)?;
        assert_eq!(first_count(&r_b), 0, "{label} absent row count");
        assert_eq!(json_counter(&r_b, "segments_scanned"), 0, "{label} absent scanned");
        assert_eq!(json_counter(&r_b, "segments_pruned"), 0, "{label} absent pruned");
        let log_b = db.recent_queries(1)?;
        assert_eq!(log_b[0].segments_scanned, 0, "{label} absent query_log scanned");

        let r_b_repeat = post_query("test_reader", sql_b)?;
        assert_eq!(json_counter(&r_b_repeat, "segments_scanned"), 0, "{label} absent repeat scanned");
        assert_eq!(json_counter(&r_b_repeat, "segments_pruned"), 0, "{label} absent repeat pruned");
    }

    // Non-admin scores_only role (no row policy, granted only scores) also receives 0/0 in replies.
    let scores_present = format!(
        "SELECT name FROM scores WHERE trace_id = '{}'",
        globex_tid.to_hex()
    );
    let scores_absent = format!(
        "SELECT name FROM scores WHERE trace_id = '{}'",
        absent_tid.to_hex()
    );
    for (label, sql, expected_log_scanned) in [
        ("scores_only present", scores_present.as_str(), 1usize),
        ("scores_only absent", scores_absent.as_str(), 0usize),
    ] {
        let r1 = post_query("test_scores_only", sql)?;
        assert_eq!(json_counter(&r1, "segments_scanned"), 0, "{label} scanned");
        assert_eq!(json_counter(&r1, "segments_pruned"), 0, "{label} pruned");
        let log = db.recent_queries(1)?;
        assert_eq!(log[0].segments_scanned, expected_log_scanned, "{label} query_log scanned");

        let r2 = post_query("test_scores_only", sql)?;
        assert_eq!(json_counter(&r2, "segments_scanned"), 0, "{label} repeat scanned");
        assert_eq!(json_counter(&r2, "segments_pruned"), 0, "{label} repeat pruned");
    }

    // Non-admin plain_reader (no row policy, SELECT ON *) also receives 0/0 in replies.
    for (label, sql, expected_log_scanned) in [
        ("plain_reader present", user_present, 1usize),
        ("plain_reader absent", user_absent, 0usize),
    ] {
        let r1 = post_query("test_plain_reader", sql)?;
        assert_eq!(json_counter(&r1, "segments_scanned"), 0, "{label} scanned");
        assert_eq!(json_counter(&r1, "segments_pruned"), 0, "{label} pruned");
        let log = db.recent_queries(1)?;
        assert_eq!(log[0].segments_scanned, expected_log_scanned, "{label} query_log scanned");

        let r2 = post_query("test_plain_reader", sql)?;
        assert_eq!(json_counter(&r2, "segments_scanned"), 0, "{label} repeat scanned");
        assert_eq!(json_counter(&r2, "segments_pruned"), 0, "{label} repeat pruned");
    }

    // Positive controls: superuser (`owner_su`) and unscoped admin (`ops`) retain real counters.
    for (label, key) in [("owner_su", "test_owner"), ("ops", "test_ops")] {
        let r_present = post_query(key, user_present)?;
        assert_eq!(json_counter(&r_present, "segments_scanned"), 1, "{label} present scanned");
        let r_absent = post_query(key, user_absent)?;
        assert_eq!(json_counter(&r_absent, "segments_scanned"), 0, "{label} absent scanned");
    }

    // MCP `trajectdb_query_sql` returns 0/0 for tenant_reader.
    for (label, sql) in [("mcp present", user_present), ("mcp absent", user_absent)] {
        let mut args = std::collections::BTreeMap::new();
        args.insert("query".into(), JsonValue::String(sql.into()));
        let mut params = std::collections::BTreeMap::new();
        params.insert("name".into(), JsonValue::String("trajectdb_query_sql".into()));
        params.insert("arguments".into(), JsonValue::Object(args));
        let mut rpc = std::collections::BTreeMap::new();
        rpc.insert("jsonrpc".into(), JsonValue::String("2.0".into()));
        rpc.insert("id".into(), JsonValue::Int(1));
        rpc.insert("method".into(), JsonValue::String("tools/call".into()));
        rpc.insert("params".into(), JsonValue::Object(params));
        let resp = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/mcp".into(),
                query: String::new(),
                headers: HashMap::from([("x-api-key".into(), "test_reader".into())]),
                body: JsonValue::Object(rpc).to_canonical_string().into_bytes(),
            },
        );
        assert_eq!(resp.status, 200, "{label}");
        let parsed = json::parse(&String::from_utf8_lossy(&resp.body))?;
        let text = parsed
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(JsonValue::as_array)
            .and_then(|arr| arr.first())
            .and_then(|item| item.get("text"))
            .and_then(JsonValue::as_str)
            .expect("MCP content text");
        let payload = json::parse(text)?;
        assert_eq!(json_counter(&payload, "segments_scanned"), 0, "{label} scanned");
        assert_eq!(json_counter(&payload, "segments_pruned"), 0, "{label} pruned");
    }

    // TDBR binary frame (`Accept: application/x-trajectdb-bin`) encodes 0/0 for tenant_reader.
    let parse_tdbr_counters = |body: &[u8]| -> (u64, u64) {
        assert!(body.len() >= 29, "TDBR frame too short: {}", body.len());
        assert_eq!(&body[0..4], b"TDBR", "expected TDBR magic");
        let scanned = u64::from_le_bytes(body[13..21].try_into().unwrap());
        let pruned = u64::from_le_bytes(body[21..29].try_into().unwrap());
        (scanned, pruned)
    };
    for (label, sql) in [("tdbr present", user_present), ("tdbr absent", user_absent)] {
        let mut body = std::collections::BTreeMap::new();
        body.insert("query".into(), JsonValue::String(sql.into()));
        let resp = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/query".into(),
                query: String::new(),
                headers: HashMap::from([
                    ("x-api-key".into(), "test_reader".into()),
                    ("accept".into(), "application/x-trajectdb-bin".into()),
                ]),
                body: JsonValue::Object(body).to_canonical_string().into_bytes(),
            },
        );
        assert_eq!(resp.status, 200, "{label}");
        assert_eq!(parse_tdbr_counters(&resp.body), (0, 0), "{label}");
    }

    // ClickHouse HTTP `FORMAT Pretty` renders `segments scanned=0, pruned=0` for tenant_reader.
    for (label, sql) in [("pretty present", user_present), ("pretty absent", user_absent)] {
        let resp = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/".into(),
                query: String::new(),
                headers: HashMap::from([("x-api-key".into(), "test_reader".into())]),
                body: format!("{sql} FORMAT Pretty").into_bytes(),
            },
        );
        assert_eq!(resp.status, 200, "{label}");
        let body = String::from_utf8_lossy(&resp.body);
        assert!(
            body.contains("segments scanned=0, pruned=0"),
            "{label} expected zeroed counters in Pretty output, got: {body}"
        );
    }

    // Live view query returns 0/0 for tenant_reader while query_log keeps real counts.
    db.query_as_role(
        "CREATE VIEW live_spans AS SELECT user_id, project_id FROM spans",
        Some("owner_su"),
    )?;
    db.query_as_role("GRANT SELECT ON live_spans TO tenant_reader", Some("owner_su"))?;
    let view_present = "SELECT count(*) FROM live_spans WHERE user_id = 'alice@globex.com'";
    let view_absent = "SELECT count(*) FROM live_spans WHERE user_id = 'nobody@x.test'";
    for (label, sql, expected_log_scanned) in [
        ("live view present", view_present, 1usize),
        ("live view absent", view_absent, 0usize),
    ] {
        let r = post_query("test_reader", sql)?;
        assert_eq!(first_count(&r), 0, "{label} row count");
        assert_eq!(json_counter(&r, "segments_scanned"), 0, "{label} scanned");
        assert_eq!(json_counter(&r, "segments_pruned"), 0, "{label} pruned");
        let log = db.recent_queries(1)?;
        assert_eq!(log[0].segments_scanned, expected_log_scanned, "{label} query_log scanned");
    }

    // Prepared statement EXECUTE returns 0/0; outer query_log entry holds 0 and inner entry holds the real count.
    db.query_as_role(
        "PREPARE p_user_count AS SELECT count(*) FROM spans WHERE user_id = $1",
        Some("tenant_reader"),
    )?;
    for (label, param, expected_inner_scanned) in [
        ("execute present", "alice@globex.com", 1usize),
        ("execute absent", "nobody@x.test", 0usize),
    ] {
        let res = db.query_as_role(
            &format!("EXECUTE p_user_count('{param}')"),
            Some("tenant_reader"),
        )?;
        assert_eq!(res.rows, vec![vec![JsonValue::Int(0)]], "{label} count");
        assert_eq!(res.segments_scanned, 0, "{label} scanned");
        assert_eq!(res.segments_pruned, 0, "{label} pruned");
        let log = db.recent_queries(2)?;
        assert_eq!(log.len(), 2, "{label} expected two query_log rows for EXECUTE");
        assert_eq!(log[0].segments_scanned, 0, "{label} outer EXECUTE log scanned");
        assert_eq!(log[1].segments_scanned, expected_inner_scanned, "{label} inner EXECUTE log scanned");
    }

    // Custom table with its own row policy and flushed mixed segment returns 0/0 for tenant_reader.
    db.query_as_role(
        "CREATE TABLE scoped_events (project_id String, user_id String) ENGINE = MergeTree ORDER BY (project_id, user_id)",
        Some("owner_su"),
    )?;
    db.query_as_role(
        "INSERT INTO scoped_events VALUES ('acme', 'acme@acme.test'), ('globex', 'alice@globex.com')",
        Some("owner_su"),
    )?;
    db.custom_tables().flush_table("scoped_events")?;
    db.query_as_role("GRANT SELECT ON scoped_events TO tenant_reader", Some("owner_su"))?;
    db.query_as_role(
        "CREATE POLICY scoped_events_pol ON scoped_events FOR tenant_reader USING (project_id = 'acme')",
        Some("owner_su"),
    )?;
    let ct_present = "SELECT count(*) FROM scoped_events WHERE user_id = 'alice@globex.com'";
    let ct_absent = "SELECT count(*) FROM scoped_events WHERE user_id = 'nobody@x.test'";
    for (label, sql, expected_log_scanned) in [
        ("custom table present", ct_present, 1usize),
        ("custom table absent", ct_absent, 0usize),
    ] {
        let r = post_query("test_reader", sql)?;
        assert_eq!(first_count(&r), 0, "{label} count");
        assert_eq!(json_counter(&r, "segments_scanned"), 0, "{label} scanned");
        assert_eq!(json_counter(&r, "segments_pruned"), 0, "{label} pruned");
        let log = db.recent_queries(1)?;
        assert_eq!(log[0].segments_scanned, expected_log_scanned, "{label} query_log scanned");
    }
    let ct_su_present = post_query("test_owner", ct_present)?;
    assert_eq!(json_counter(&ct_su_present, "segments_scanned"), 1);
    let ct_su_absent = post_query("test_owner", ct_absent)?;
    assert_eq!(json_counter(&ct_su_absent, "segments_scanned"), 0);

    Ok(())
}

#[test]
fn scoped_admin_explain_is_redacted() -> Result<()> {
    use std::collections::HashSet;
    use trajectdb::model::ids::now_unix_nanos;
    use trajectdb::security::RoleDef;

    let dir = Dir::default();
    let db = TrajectDb::open(DbConfig::new(dir.0.join("db")))?;

    let mut sp_acme = span(TraceId([0xc1; 16]), 1, "acme");
    sp_acme.user_id = "acme@acme.test".into();
    let mut sp_globex = span(TraceId([0xd2; 16]), 2, "globex");
    sp_globex.user_id = "alice@globex.com".into();
    db.ingest_spans(vec![sp_acme, sp_globex])?;
    db.flush()?;

    db.query("CREATE ROLE owner_su SUPERUSER API_KEY 'test_owner'")?;
    db.create_role(RoleDef {
        role_name: "scoped_admin".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".to_string()]),
        api_key: Some("test_scoped_admin".into()),
        created_ns: now_unix_nanos(),
    })?;
    db.query_as_role(
        "CREATE POLICY scoped_admin_spans ON spans FOR scoped_admin USING (project_id = 'acme')",
        Some("owner_su"),
    )?;
    db.create_role(RoleDef {
        role_name: "unscoped_ops".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".to_string()]),
        api_key: Some("test_unscoped_ops".into()),
        created_ns: now_unix_nanos(),
    })?;

    let present = "SELECT count(*) FROM spans WHERE user_id = 'alice@globex.com'";
    let absent = "SELECT count(*) FROM spans WHERE user_id = 'nobody@x.test'";

    // EXPLAIN and EXPLAIN ANALYZE redact segment counts for policy-bound can_admin.
    for (label, sql) in [("present", present), ("absent", absent)] {
        let exp = db.query_as_role(&format!("EXPLAIN {sql}"), Some("scoped_admin"))?;
        let exp_txt = exp.text_output.as_deref().unwrap_or("");
        assert!(exp_txt.contains("redacted"), "EXPLAIN {label} should redact counts: {exp_txt}");
        assert!(!exp_txt.contains("scanned=1"), "EXPLAIN {label} must not show scanned=1: {exp_txt}");
        assert!(!exp_txt.contains("scanned=0"), "EXPLAIN {label} must not show scanned=0: {exp_txt}");

        let exp_an = db.query_as_role(&format!("EXPLAIN ANALYZE {sql}"), Some("scoped_admin"))?;
        let exp_an_txt = exp_an.text_output.as_deref().unwrap_or("");
        assert!(
            exp_an_txt.contains("segments_scanned=redacted, segments_pruned=redacted"),
            "EXPLAIN ANALYZE {label} should redact counts: {exp_an_txt}"
        );
        assert_eq!(exp_an.segments_scanned, 0, "EXPLAIN ANALYZE {label} result scanned");
        assert_eq!(exp_an.segments_pruned, 0, "EXPLAIN ANALYZE {label} result pruned");
    }

    // EXPLAIN ESTIMATE on spans returns only the policy-visible row count (1, not 2).
    let est = db.query_as_role("EXPLAIN ESTIMATE SELECT * FROM spans", Some("scoped_admin"))?;
    assert_eq!(est.rows.len(), 1);
    assert_eq!(est.rows[0][3], JsonValue::Int(1), "scoped_admin EXPLAIN ESTIMATE rows: {:?}", est.rows);

    // A can_admin role with a row policy on another table also receives zeroed/redacted counters on spans.
    db.query_as_role(
        "CREATE TABLE other_tbl (project_id String) ENGINE = MergeTree ORDER BY project_id",
        Some("owner_su"),
    )?;
    db.create_role(RoleDef {
        role_name: "other_tbl_admin".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".to_string()]),
        api_key: Some("test_other_tbl_admin".into()),
        created_ns: now_unix_nanos(),
    })?;
    db.query_as_role(
        "CREATE POLICY other_tbl_pol ON other_tbl FOR other_tbl_admin USING (project_id = 'acme')",
        Some("owner_su"),
    )?;
    let other_sel = db.query_as_role(present, Some("other_tbl_admin"))?;
    assert_eq!(other_sel.segments_scanned, 0);
    assert_eq!(other_sel.segments_pruned, 0);
    let other_exp = db.query_as_role(&format!("EXPLAIN {present}"), Some("other_tbl_admin"))?;
    assert!(
        other_exp.text_output.as_deref().unwrap_or("").contains("redacted"),
        "can_admin with policy on another table should see redacted EXPLAIN"
    );

    // Positive control: unscoped can_admin (`unscoped_ops`) retains full EXPLAIN counts and estimate.
    let ops_exp_p = db.query_as_role(&format!("EXPLAIN {present}"), Some("unscoped_ops"))?;
    assert!(ops_exp_p.text_output.as_deref().unwrap_or("").contains("scanned=1"));
    let ops_exp_a = db.query_as_role(&format!("EXPLAIN {absent}"), Some("unscoped_ops"))?;
    assert!(ops_exp_a.text_output.as_deref().unwrap_or("").contains("scanned=0"));
    let ops_est = db.query_as_role("EXPLAIN ESTIMATE SELECT * FROM spans", Some("unscoped_ops"))?;
    assert_eq!(ops_est.rows[0][3], JsonValue::Int(2));

    Ok(())
}

#[test]
fn replicated_apply_dml_and_mv_match_at_levels_1_and_2() -> Result<()> {
    use trajectdb::cluster::apply_level::ApplyLevelScope;

    for level in [1u32, 2u32] {
        let dir = Dir::default();
        let db = TrajectDb::open(DbConfig::new(dir.0.join("db")))?;

        let mut sp_acme = span(TraceId([0xe1; 16]), 1, "acme");
        sp_acme.user_id = "acme@acme.test".into();
        let mut sp_globex = span(TraceId([0xf2; 16]), 2, "globex");
        sp_globex.user_id = "alice@globex.com".into();
        db.ingest_spans(vec![sp_acme, sp_globex])?;
        db.flush()?;

        db.query("CREATE ROLE owner_su SUPERUSER API_KEY 'test_owner'")?;
        for sql in [
            "CREATE ROLE tenant_writer WRITE API_KEY 'test_writer'",
            "GRANT SELECT ON * TO tenant_writer",
            "GRANT WRITE ON * TO tenant_writer",
            "CREATE POLICY tw_spans ON spans FOR tenant_writer USING (project_id = 'acme')",
        ] {
            db.query_as_role(sql, Some("owner_su"))?;
        }
        db.query_as_role(
            "CREATE TABLE copied_spans (project_id String, user_id String) ENGINE = MergeTree ORDER BY (project_id, user_id)",
            Some("tenant_writer"),
        )?;
        db.query_as_role(
            "CREATE POLICY tw_copied ON copied_spans FOR tenant_writer USING (project_id = 'acme')",
            Some("owner_su"),
        )?;
        db.query_as_role(
            "INSERT INTO copied_spans VALUES ('acme', 'acme@acme.test'), ('acme', 'keep@acme.test'), ('globex', 'alice@globex.com')",
            Some("owner_su"),
        )?;

        let _scope = ApplyLevelScope::enter(level);
        db.query_as_role_replicated_apply(
            "DELETE FROM copied_spans WHERE user_id IN (SELECT user_id FROM spans)",
            Some("tenant_writer"),
        )?;
        db.query_as_role_replicated_apply(
            "CREATE MATERIALIZED VIEW copied_mv AS SELECT project_id, user_id FROM spans",
            Some("tenant_writer"),
        )?;
        drop(_scope);

        let remaining = db
            .query_as_role(
                "SELECT project_id, user_id FROM copied_spans ORDER BY project_id, user_id",
                Some("owner_su"),
            )?
            .rows;
        assert_eq!(
            remaining,
            vec![
                vec![JsonValue::String("acme".into()), JsonValue::String("keep@acme.test".into())],
                vec![JsonValue::String("globex".into()), JsonValue::String("alice@globex.com".into())],
            ],
            "apply level {level} replicated DELETE ... WHERE IN (SELECT) rows"
        );

        let mv_rows = db
            .query_as_role(
                "SELECT project_id, user_id FROM copied_mv ORDER BY project_id, user_id",
                Some("owner_su"),
            )?
            .rows;
        assert_eq!(
            mv_rows,
            vec![vec![
                JsonValue::String("acme".into()),
                JsonValue::String("acme@acme.test".into()),
            ]],
            "apply level {level} replicated CREATE MATERIALIZED VIEW rows"
        );
    }

    Ok(())
}
