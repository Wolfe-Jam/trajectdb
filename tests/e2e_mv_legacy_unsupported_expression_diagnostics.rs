//! End-to-end tests verifying that legacy materialized views persisted by earlier releases
//! containing expressions the per-row evaluator cannot compute (such as `WHERE input_tokens % 2 != 0`
//! or unsupported expressions in `GROUP BY` / `if(...)`) are detected at open, flagged in
//! `SHOW VIEWS`, `SHOW TABLES`, and `system.tables`, and return a clear rebuild error on read.

use std::fs;
use std::path::PathBuf;

use trajectdb::cluster::apply_level::ApplyLevelScope;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::materialized_views::{
    MaterializedViewCatalog, MaterializedViewDef, MvAggregateFunc, MvAggregateSpec, MvFilter,
    MvGroupKey, MvSourceTable, eval_mv_expr_on_span,
};

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_mv_legacy_unsupported_{}_{}",
        tag,
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn sample_span(model: &str, input_tokens: u64) -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "llm".into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        model: model.into(),
        input_tokens,
        start_ns: 1_700_000_000_000_000_000,
        end_ns: 1_700_000_001_000_000_000,
        ..Default::default()
    }
}

#[test]
fn e2e_legacy_stored_mv_with_unsupported_filter_reported_on_open_show_system_and_read() {
    let dir = make_temp_dir("legacy_mv_diag");

    // 1. Simulate a store written by an earlier release containing:
    //    - `mv_legacy_mod`: `WHERE input_tokens % 2 != 0` (per-row evaluator cannot evaluate `%`),
    //    - `mv_legacy_if`: `GROUP BY if(input_tokens % 2 != 0, 'odd', 'even')`,
    //    - `mv_valid`: ordinary supported MV as positive control.
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open initial db");
        db.ingest_spans(vec![sample_span("gpt-4", 10), sample_span("gpt-4", 11)])
            .expect("ingest initial spans");
        db.query(
            "CREATE MATERIALIZED VIEW mv_valid ENGINE = AggregatingMergeTree ORDER BY model POPULATE AS \
             SELECT model, countState() AS cnt FROM spans GROUP BY model",
        )
        .expect("create valid mv");
        db.flush().expect("flush initial db");
    }

    // Inject the two pre-upgrade legacy MV definitions directly into `<dir>/mv_catalog.json`
    // via `MaterializedViewCatalog::create_mv` (producing the exact on-disk catalog written by
    // earlier releases before creation-time validation).
    {
        let cat = MaterializedViewCatalog::open(&dir).expect("open catalog");
        let legacy_filter_mv = MaterializedViewDef::new(
            "mv_legacy_mod",
            MvSourceTable::Spans,
            None,
            vec![MvGroupKey::Column("model".into())],
            Some(MvFilter::NotEquals {
                field: "input_tokens % 2".into(),
                value: "0".into(),
            }),
            vec![MvAggregateSpec {
                alias: "cnt".into(),
                func: MvAggregateFunc::Count,
                expr: "*".into(),
                condition: None,
            }],
        );
        cat.create_mv(legacy_filter_mv, false)
            .expect("persist legacy filter mv");

        let legacy_if_mv = MaterializedViewDef::new(
            "mv_legacy_if",
            MvSourceTable::Spans,
            None,
            vec![MvGroupKey::Expr {
                expr: "if(input_tokens % 2 != 0, 'odd', 'even')".into(),
                alias: "parity".into(),
            }],
            None,
            vec![MvAggregateSpec {
                alias: "cnt".into(),
                func: MvAggregateFunc::Count,
                expr: "*".into(),
                condition: None,
            }],
        );
        cat.create_mv(legacy_if_mv, false)
            .expect("persist legacy if mv");
        cat.flush().expect("flush catalog");
    }

    // 2. Reopen after upgrade and verify diagnostics across SHOW, system.tables, and SELECT.
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("reopen upgraded db");

    // SHOW VIEWS must mark both legacy views as unsupported / rebuild required, and NOT mark mv_valid.
    let show_views = db.query("SHOW VIEWS").expect("SHOW VIEWS");
    let find_view_row = |name: &str| {
        show_views
            .rows
            .iter()
            .find(|r| r.first().and_then(|v| v.as_str()) == Some(name))
            .cloned()
            .unwrap_or_else(|| panic!("missing {name} in SHOW VIEWS: {:?}", show_views.rows))
    };
    let legacy_mod_view_row = find_view_row("mv_legacy_mod");
    let legacy_if_view_row = find_view_row("mv_legacy_if");
    let valid_view_row = find_view_row("mv_valid");
    assert!(
        legacy_mod_view_row[3]
            .as_str()
            .unwrap_or("")
            .to_ascii_uppercase()
            .contains("REBUILD"),
        "SHOW VIEWS must flag mv_legacy_mod as needing rebuild, got {:?}",
        legacy_mod_view_row
    );
    assert!(
        legacy_if_view_row[3]
            .as_str()
            .unwrap_or("")
            .to_ascii_uppercase()
            .contains("REBUILD"),
        "SHOW VIEWS must flag mv_legacy_if as needing rebuild, got {:?}",
        legacy_if_view_row
    );
    assert!(
        !valid_view_row[3]
            .as_str()
            .unwrap_or("")
            .to_ascii_uppercase()
            .contains("REBUILD"),
        "positive control: valid MV must NOT be flagged in SHOW VIEWS, got {:?}",
        valid_view_row
    );

    // SHOW TABLES must also flag mv_legacy_mod.
    let show_tables = db.query("SHOW TABLES").expect("SHOW TABLES");
    let legacy_tbl_row = show_tables
        .rows
        .iter()
        .find(|r| r.first().and_then(|v| v.as_str()) == Some("mv_legacy_mod"))
        .expect("mv_legacy_mod in SHOW TABLES");
    assert!(
        legacy_tbl_row[2]
            .as_str()
            .unwrap_or("")
            .to_ascii_uppercase()
            .contains("REBUILD"),
        "SHOW TABLES must flag mv_legacy_mod as needing rebuild, got {:?}",
        legacy_tbl_row
    );

    // system.tables must surface the diagnostic in `comment` for both legacy views, and leave mv_valid clean.
    let sys = db
        .query("SELECT name, comment FROM system.tables WHERE engine = 'MaterializedView' ORDER BY name ASC")
        .expect("query system.tables");
    let find_sys_comment = |name: &str| -> String {
        sys.rows
            .iter()
            .find(|r| r[0].as_str() == Some(name))
            .and_then(|r| r[1].as_str())
            .unwrap_or("")
            .to_string()
    };
    assert!(
        find_sys_comment("mv_legacy_mod")
            .to_ascii_uppercase()
            .contains("REBUILD"),
        "system.tables comment must flag mv_legacy_mod, got {:?}",
        sys.rows
    );
    assert!(
        find_sys_comment("mv_legacy_if")
            .to_ascii_uppercase()
            .contains("REBUILD"),
        "system.tables comment must flag mv_legacy_if, got {:?}",
        sys.rows
    );
    assert!(
        find_sys_comment("mv_valid").is_empty(),
        "positive control: valid MV must have clean system.tables comment, got {:?}",
        find_sys_comment("mv_valid")
    );

    // Reading a legacy unsupported view must return a clear error rather than silent wrong rows!
    let read_mod = db.query("SELECT model, countMerge(cnt) FROM mv_legacy_mod GROUP BY model");
    assert!(
        read_mod.is_err(),
        "reading legacy unsupported view mv_legacy_mod must fail with a clear error, got {read_mod:?}"
    );
    let err_msg = read_mod.unwrap_err().to_string();
    assert!(
        err_msg.to_ascii_lowercase().contains("rebuild")
            || err_msg.to_ascii_lowercase().contains("unsupported"),
        "error message must tell user the view is unsupported / must be rebuilt, got: {err_msg}"
    );
    assert!(
        db.query("SELECT parity, countMerge(cnt) FROM mv_legacy_if GROUP BY parity")
            .is_err(),
        "reading legacy unsupported view mv_legacy_if must fail with a clear error"
    );

    // Public transparent span-rewrite helpers must ALSO exclude legacy unsupported MVs
    // (including `mv_legacy_if` which has no WHERE filter), while keeping `mv_valid` eligible.
    let cands = db
        .mv_catalog()
        .list_span_rewrite_candidates()
        .expect("list span rewrite candidates");
    assert!(
        !cands.iter().any(|c| c.def.name == "mv_legacy_if" || c.def.name == "mv_legacy_mod"),
        "legacy unsupported MVs must be excluded from list_span_rewrite_candidates, got {:?}",
        cands.iter().map(|c| &c.def.name).collect::<Vec<_>>()
    );
    assert!(
        cands.iter().any(|c| c.def.name == "mv_valid"),
        "positive control: mv_valid must remain a span rewrite candidate"
    );
    assert!(
        db.mv_catalog()
            .query_span_rewrite_candidate_and_rows("mv_legacy_if", 2, None, true)
            .expect("query_span_rewrite_candidate_and_rows")
            .is_none(),
        "query_span_rewrite_candidate_and_rows must exclude legacy unsupported MV mv_legacy_if"
    );

    // At apply level < 3, unsupported MVs stay eligible for transparent query rewrite and
    // `if(n % 2 != 0, ...)` / `if(n % 2 IS NULL, ...)` preserve v1.13.2 first-branch evaluation.
    {
        let _l2 = ApplyLevelScope::enter(2);
        let l2_defs = db.mv_catalog().list_span_rewrite_defs();
        assert!(
            l2_defs.iter().any(|d| d.name == "mv_legacy_if"),
            "apply level 2 list_span_rewrite_defs must include mv_legacy_if for v1.13.2 parity"
        );
        let l2_cands = db
            .mv_catalog()
            .list_span_rewrite_candidates()
            .expect("l2 list span rewrite candidates");
        assert!(
            l2_cands.iter().any(|c| c.def.name == "mv_legacy_if"),
            "apply level 2 list_span_rewrite_candidates must include mv_legacy_if"
        );
        assert!(
            db.mv_catalog()
                .query_span_rewrite_candidate_and_rows("mv_legacy_if", 0, None, true)
                .expect("l2 query_span_rewrite_candidate_and_rows")
                .is_some(),
            "apply level 2 query_span_rewrite_candidate_and_rows must include mv_legacy_if"
        );

        let sp = sample_span("gpt-4", 10);
        assert_eq!(
            eval_mv_expr_on_span("if(input_tokens % 2 != 0, 1, 0)", &sp),
            Some(JsonValue::Int(1)),
            "apply level 2 must take first branch for `!=` when LHS cannot be computed (v1.13.2 parity)"
        );
        assert_eq!(
            eval_mv_expr_on_span("if(input_tokens % 2 IS NULL, 1, 0)", &sp),
            Some(JsonValue::Int(1)),
            "apply level 2 must take first branch for `IS NULL` when LHS cannot be computed (v1.13.2 parity)"
        );
    }
    // Positive control at apply level 3: unsupported MVs are excluded from query rewrite again.
    {
        let _l3 = ApplyLevelScope::enter(3);
        let l3_defs = db.mv_catalog().list_span_rewrite_defs();
        assert!(
            !l3_defs.iter().any(|d| d.name == "mv_legacy_if"),
            "apply level 3 list_span_rewrite_defs must exclude mv_legacy_if"
        );
    }

    // Positive control: valid MV still queries cleanly and accurately.
    let valid_res = db
        .query("SELECT model, countMerge(cnt) FROM mv_valid GROUP BY model")
        .expect("valid MV query must succeed");
    assert_eq!(
        valid_res.rows,
        vec![vec![JsonValue::String("gpt-4".into()), JsonValue::Int(2)]]
    );

    // Rebuilding the legacy view with a valid condition clears the error and makes it readable.
    db.query(
        "CREATE OR REPLACE MATERIALIZED VIEW mv_legacy_mod ENGINE = AggregatingMergeTree ORDER BY model POPULATE AS \
         SELECT model, countState() AS cnt FROM spans WHERE input_tokens > 10 GROUP BY model",
    )
    .expect("rebuild mv_legacy_mod");
    let rebuilt = db
        .query("SELECT model, countMerge(cnt) FROM mv_legacy_mod GROUP BY model")
        .expect("rebuilt mv_legacy_mod must read cleanly");
    assert_eq!(
        rebuilt.rows,
        vec![vec![JsonValue::String("gpt-4".into()), JsonValue::Int(1)]]
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
