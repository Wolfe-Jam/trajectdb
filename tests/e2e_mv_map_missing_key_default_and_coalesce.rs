//! End-to-end tests for incremental Materialized View Map-column missing-key defaults and
//! `coalesce` / `if` handling over missing attribute/Map keys.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::materialized_views::eval_mv_expr_on_span;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_mv_map_default_{}_{}",
        tag,
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn e2e_mv_map_missing_key_matches_base_query_for_string_and_int64() {
    let dir = make_temp_dir("map_missing_default");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

    // 1. Map(String, String): missing key must group under "" (empty string), matching base query.
    db.query("CREATE TABLE ev_str (id Int64, metadata Map(String, String)) ENGINE = MergeTree ORDER BY id")
        .expect("create ev_str");
    db.query(
        "CREATE MATERIALIZED VIEW mv_str ENGINE = AggregatingMergeTree ORDER BY r AS \
         SELECT metadata['key'] AS r, countState() AS c FROM ev_str GROUP BY r",
    )
    .expect("create mv_str");
    db.query(
        "CREATE MATERIALIZED VIEW mv_str_flt ENGINE = AggregatingMergeTree ORDER BY r AS \
         SELECT metadata['key'] AS r, countState() AS c FROM ev_str WHERE metadata['key'] = '' GROUP BY r",
    )
    .expect("create mv_str_flt");

    db.query(r#"INSERT INTO ev_str VALUES (1, '{"key":"eu"}'), (2, '{}')"#)
        .expect("insert ev_str");

    let base_str = db
        .query("SELECT metadata['key'] AS r, count() AS c FROM ev_str GROUP BY r ORDER BY r ASC")
        .expect("base_str");
    let mv_str = db
        .query("SELECT r, countMerge(c) AS c FROM mv_str GROUP BY r ORDER BY r ASC")
        .expect("mv_str");
    assert_eq!(
        mv_str.rows, base_str.rows,
        "Map(String, String) MV must group missing key under empty string identically to base query"
    );
    assert_eq!(
        mv_str.rows,
        vec![
            vec![JsonValue::String(String::new()), JsonValue::Int(1)],
            vec![JsonValue::String("eu".into()), JsonValue::Int(1)],
        ]
    );

    let mv_str_flt = db
        .query("SELECT r, countMerge(c) AS c FROM mv_str_flt GROUP BY r")
        .expect("mv_str_flt");
    assert_eq!(
        mv_str_flt.rows,
        vec![vec![JsonValue::String(String::new()), JsonValue::Int(1)]],
        "MV filter metadata['key'] = '' must match rows without 'key'"
    );

    // 2. Map(String, Int64): missing key must group under 0, matching base query.
    db.query("CREATE TABLE ev_int (id Int64, metadata Map(String, Int64)) ENGINE = MergeTree ORDER BY id")
        .expect("create ev_int");
    db.query(
        "CREATE MATERIALIZED VIEW mv_int ENGINE = AggregatingMergeTree ORDER BY r AS \
         SELECT metadata['key'] AS r, countState() AS c FROM ev_int GROUP BY r",
    )
    .expect("create mv_int");
    db.query(r#"INSERT INTO ev_int VALUES (1, '{"key":42}'), (2, '{}')"#)
        .expect("insert ev_int");

    let base_int = db
        .query("SELECT metadata['key'] AS r, count() AS c FROM ev_int GROUP BY r ORDER BY r ASC")
        .expect("base_int");
    let mv_int = db
        .query("SELECT r, countMerge(c) AS c FROM mv_int GROUP BY r ORDER BY r ASC")
        .expect("mv_int");
    assert_eq!(
        mv_int.rows, base_int.rows,
        "Map(String, Int64) MV must group missing key under 0 identically to base query"
    );
    assert_eq!(
        mv_int.rows,
        vec![
            vec![JsonValue::Int(0), JsonValue::Int(1)],
            vec![JsonValue::Int(42), JsonValue::Int(1)],
        ]
    );

    // 3. Positive control: POPULATE on pre-existing rows also matches base query.
    db.query(
        "CREATE MATERIALIZED VIEW mv_str_pop ENGINE = AggregatingMergeTree ORDER BY r POPULATE AS \
         SELECT metadata['key'] AS r, countState() AS c FROM ev_str GROUP BY r",
    )
    .expect("create mv_str_pop");
    let mv_str_pop = db
        .query("SELECT r, countMerge(c) AS c FROM mv_str_pop GROUP BY r ORDER BY r ASC")
        .expect("mv_str_pop");
    assert_eq!(mv_str_pop.rows, base_str.rows);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_mv_coalesce_and_if_treat_missing_map_key_as_missing_not_unsupported() {
    let dir = make_temp_dir("mv_coalesce_if");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

    // 1. Direct per-row evaluator check on Span without and with the attribute key.
    let mut sp_missing = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "no-key".into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        start_ns: 1_700_000_000_000_000_000,
        end_ns: 1_700_000_001_000_000_000,
        ..Default::default()
    };
    let mut sp_present = sp_missing.clone();
    sp_present.span_id = SpanId::new_random();
    sp_present.name = "with-key".into();
    let mut attrs = BTreeMap::new();
    attrs.insert("region".into(), JsonValue::String("eu".into()));
    sp_present.attributes = attrs;

    assert_eq!(
        eval_mv_expr_on_span("coalesce(attributes['region'], 'none')", &sp_missing),
        Some(JsonValue::String("none".into())),
        "coalesce(attributes['region'], 'none') on missing key must fall through to 'none'"
    );
    assert_eq!(
        eval_mv_expr_on_span("coalesce(attributes['region'], 'none')", &sp_present),
        Some(JsonValue::String("eu".into())),
        "coalesce(attributes['region'], 'none') on present key must return 'eu'"
    );
    assert_eq!(
        eval_mv_expr_on_span(
            "if(attributes['region'] IS NOT NULL, attributes['region'], 'fallback')",
            &sp_missing
        ),
        Some(JsonValue::String("fallback".into())),
        "if(attributes['region'] IS NOT NULL, ...) on missing key must take else branch"
    );
    assert_eq!(
        eval_mv_expr_on_span(
            "if(attributes['region'] = 'eu', 'europe', 'other')",
            &sp_missing
        ),
        Some(JsonValue::String("other".into())),
        "if(attributes['region'] = 'eu', ...) on missing key must take else branch"
    );
    assert_eq!(
        eval_mv_expr_on_span(
            "if(attributes['region'] = 'eu', 'europe', 'other')",
            &sp_present
        ),
        Some(JsonValue::String("europe".into()))
    );

    // 2. Full SQL CREATE MATERIALIZED VIEW with coalesce(attributes['region'], 'none') and if(...).
    db.query(
        "CREATE MATERIALIZED VIEW mv_span_coal ENGINE = AggregatingMergeTree ORDER BY r AS \
         SELECT coalesce(attributes['region'], 'none') AS r, countState() AS c FROM spans GROUP BY r",
    )
    .expect("create mv_span_coal");
    db.query(
        "CREATE MATERIALIZED VIEW mv_span_if ENGINE = AggregatingMergeTree ORDER BY r AS \
         SELECT if(attributes['region'] = 'eu', 'europe', 'other') AS r, countState() AS c FROM spans GROUP BY r",
    )
    .expect("create mv_span_if");

    sp_missing.span_id = SpanId::new_random();
    db.ingest_spans(vec![sp_missing, sp_present])
        .expect("ingest spans");

    let mv_coal = db
        .query("SELECT r, countMerge(c) AS c FROM mv_span_coal GROUP BY r ORDER BY r ASC")
        .expect("query mv_span_coal");
    let base_coal = db
        .query("SELECT coalesce(attributes['region'], 'none') AS r, count() AS c FROM spans GROUP BY r ORDER BY r ASC")
        .expect("query base_coal");
    assert_eq!(
        mv_coal.rows, base_coal.rows,
        "MV coalesce(attributes['region'], 'none') must match base query"
    );
    assert_eq!(
        mv_coal.rows,
        vec![
            vec![JsonValue::String("eu".into()), JsonValue::Int(1)],
            vec![JsonValue::String("none".into()), JsonValue::Int(1)],
        ]
    );

    let mv_if = db
        .query("SELECT r, countMerge(c) AS c FROM mv_span_if GROUP BY r ORDER BY r ASC")
        .expect("query mv_span_if");
    assert_eq!(
        mv_if.rows,
        vec![
            vec![JsonValue::String("europe".into()), JsonValue::Int(1)],
            vec![JsonValue::String("other".into()), JsonValue::Int(1)],
        ]
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
