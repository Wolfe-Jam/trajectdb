use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("{prefix}_{}", SpanId::new_random().to_hex()));
        let _ = fs::create_dir_all(&p);
        Self(p)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_span(idx: u64, model: &str, team: &str, start_ns: u64) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("team".into(), JsonValue::String(team.into()));
    let mut tb = [0u8; 16];
    tb[0..8].copy_from_slice(&(idx + 1).to_be_bytes());
    let mut sb = [0u8; 8];
    sb.copy_from_slice(&(idx + 1).to_be_bytes());
    Span {
        trace_id: TraceId(tb),
        span_id: SpanId(sb),
        name: "llm".into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        model: model.into(),
        start_ns,
        end_ns: start_ns + 50_000_000,
        cost_usd: 1.0,
        attributes: attrs,
        ..Default::default()
    }
}

#[test]
fn tra276_rejects_unsupported_clauses_qualifiers_and_functions_at_create() {
    let dir = TempDirGuard::new("tdb_tra276");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    db.query("CREATE TABLE model_owner (model String, team String, tier String) ENGINE = MergeTree ORDER BY model")
        .expect("create model_owner");
    db.query("INSERT INTO model_owner VALUES ('gpt-4o', 'search', 'paid')")
        .expect("insert model_owner");

    // 1. JOIN body (live and POPULATE) MUST error naming JOIN and not appear in SHOW VIEWS.
    let err_join = db
        .query(
            "CREATE MATERIALIZED VIEW mv_team TO mv_team_t \
             AS SELECT o.team AS team, countState() AS c \
             FROM spans AS s JOIN model_owner AS o ON s.model = o.model GROUP BY team",
        )
        .expect_err("JOIN in incremental MV must fail");
    assert!(
        err_join.to_string().to_ascii_uppercase().contains("JOIN"),
        "error should name JOIN, got: {err_join}"
    );
    let err_join_pop = db
        .query(
            "CREATE MATERIALIZED VIEW mv_team_p TO mv_team_pt POPULATE \
             AS SELECT o.team AS team, countState() AS c \
             FROM spans AS s JOIN model_owner AS o ON s.model = o.model GROUP BY team",
        )
        .expect_err("JOIN POPULATE in incremental MV must fail");
    assert!(err_join_pop.to_string().to_ascii_uppercase().contains("JOIN"));
    assert!(db.mv_catalog().get_mv("mv_team").unwrap().is_none());

    // 2. WHERE o.tier = 'paid' JOIN variant MUST error naming JOIN and create nothing.
    let err_paid = db
        .query(
            "CREATE MATERIALIZED VIEW mv_paid TO mv_paid_t \
             AS SELECT o.team AS team, countState() AS c \
             FROM spans AS s JOIN model_owner AS o ON s.model = o.model \
             WHERE o.tier = 'paid' GROUP BY team",
        )
        .expect_err("JOIN with WHERE on the joined table must fail");
    assert!(
        err_paid.to_string().to_ascii_uppercase().contains("JOIN"),
        "error should name JOIN, got: {err_paid}"
    );
    assert!(db.mv_catalog().get_mv("mv_paid").unwrap().is_none());
    assert!(db.mv_catalog().get_mv("mv_team_p").unwrap().is_none());

    // 3. HAVING, DISTINCT, ARRAY JOIN MUST error naming the clause.
    let err_having = db
        .query(
            "CREATE MATERIALIZED VIEW mv_hav TO mv_hav_t \
             AS SELECT model, countState() AS c FROM spans GROUP BY model HAVING count() > 5",
        )
        .expect_err("HAVING must fail");
    assert!(
        err_having.to_string().to_ascii_uppercase().contains("HAVING"),
        "got: {err_having}"
    );

    let err_distinct = db
        .query(
            "CREATE MATERIALIZED VIEW mv_dist TO mv_dist_t \
             AS SELECT DISTINCT model, countState() AS c FROM spans GROUP BY model",
        )
        .expect_err("DISTINCT must fail");
    assert!(
        err_distinct.to_string().to_ascii_uppercase().contains("DISTINCT"),
        "got: {err_distinct}"
    );

    let err_aj = db
        .query(
            "CREATE MATERIALIZED VIEW mv_aj TO mv_aj_t \
             AS SELECT model, countState() AS c FROM spans ARRAY JOIN tags AS t GROUP BY model",
        )
        .expect_err("ARRAY JOIN must fail");
    assert!(
        err_aj.to_string().to_ascii_uppercase().contains("ARRAY JOIN"),
        "got: {err_aj}"
    );

    // 4. Unsupported GROUP BY functions MUST error naming the function.
    for func in [
        "toStartOfFiveMinutes",
        "toDate",
        "toStartOfWeek",
        "toStartOfMonth",
    ] {
        let sql = format!(
            "CREATE MATERIALIZED VIEW mv_fn_{func} TO mv_fn_{func}_t \
             AS SELECT {func}(start_time) AS b, countState() AS c FROM spans GROUP BY b"
        );
        let err = db
            .query(&sql)
            .expect_err(&format!("unsupported function {func} must fail at CREATE"));
        assert!(
            err.to_string()
                .to_ascii_lowercase()
                .contains(&func.to_ascii_lowercase()),
            "error should name {func}, got: {err}"
        );
    }

    // 5. Foreign qualifier MUST be rejected.
    let err_qual = db
        .query(
            "CREATE MATERIALIZED VIEW mv_bad_q TO mv_bad_q_t \
             AS SELECT x.team AS team, countState() AS c FROM spans GROUP BY team",
        )
        .expect_err("foreign qualifier x.team must fail");
    let err_qual_s = err_qual.to_string();
    assert!(
        err_qual_s.contains("qualifier 'x'") && err_qual_s.contains("x.team"),
        "error should name qualifier 'x' and column x.team, got: {err_qual}"
    );
    assert!(db.mv_catalog().get_mv("mv_bad_q").unwrap().is_none());

    // 6. Positive controls:
    // 6a. Valid toStartOfHour + model MV matches base SELECT.
    db.query(
        "CREATE MATERIALIZED VIEW mv_ok TO mv_ok_t \
         AS SELECT toStartOfHour(start_time) AS h, model, countState() AS c \
         FROM spans GROUP BY h, model",
    )
    .expect("valid toStartOfHour MV must create");

    // 6b. Docs example shape (toStartOfInterval + coalesce + quantileTDigestState) still creates.
    db.query(
        "CREATE MATERIALIZED VIEW IF NOT EXISTS mv_hourly_spend TO mv_target_hourly \
         AS SELECT project_id, toStartOfInterval(start_ns, INTERVAL 1 HOUR) AS hr, model, \
         countState() AS cnt, sumState(coalesce(cost_usd, 0.0)) AS spend, \
         quantileTDigestState(0.95)(duration_ms) AS p95 \
         FROM spans GROUP BY project_id, hr, model",
    )
    .expect("docs example MV must create");

    // 6c. Bare span attribute name (`team`) still creates and groups by that attribute.
    db.query(
        "CREATE MATERIALIZED VIEW mv_attr_team TO mv_attr_team_t \
         AS SELECT team, countState() AS c FROM spans GROUP BY team",
    )
    .expect("bare attribute MV must create");

    let base_ns = 1_765_533_600_000_000_000u64; // 2025-12-12 10:00:00 UTC
    db.ingest_spans(vec![
        make_span(1, "gpt-4o", "search", base_ns + 60_000_000_000),
        make_span(2, "gpt-4o", "search", base_ns + 120_000_000_000),
        make_span(3, "claude", "infra", base_ns + 3_700_000_000_000),
    ])
    .expect("ingest spans");

    let mv_ok = db
        .query("SELECT h, model, countMerge(c) FROM mv_ok_t GROUP BY h, model ORDER BY h, model")
        .expect("query mv_ok_t");
    let base_ok = db
        .query(
            "SELECT toStartOfHour(start_time) AS h, model, count() \
             FROM spans GROUP BY h, model ORDER BY h, model",
        )
        .expect("query base spans");
    assert_eq!(mv_ok.rows.len(), base_ok.rows.len());
    assert_eq!(mv_ok.rows.len(), 2);
    // Hour buckets: spans 1-2 fall in the 10:00 hour, span 3 (10:00 + 3700 s) in the 11:00 hour.
    let expected_h = [base_ns as i64, (base_ns + 3_600_000_000_000) as i64];
    for ((mr, br), want_h) in mv_ok.rows.iter().zip(base_ok.rows.iter()).zip(expected_h) {
        assert_eq!(mr[0].as_i64(), Some(want_h), "MV hour bucket, got {:?}", mv_ok.rows);
        assert_eq!(br[0].as_i64(), Some(want_h), "base hour bucket, got {:?}", base_ok.rows);
        assert_eq!(mr[1], br[1]);
        assert_eq!(mr[2], br[2]);
    }

    let mv_team = db
        .query("SELECT team, countMerge(c) FROM mv_attr_team_t GROUP BY team ORDER BY team")
        .expect("query mv_attr_team_t");
    assert_eq!(mv_team.rows.len(), 2);
    assert_eq!(mv_team.rows[0][0], JsonValue::String("infra".into()));
    assert_eq!(mv_team.rows[0][1], JsonValue::Int(1));
    assert_eq!(mv_team.rows[1][0], JsonValue::String("search".into()));
    assert_eq!(mv_team.rows[1][1], JsonValue::Int(2));
}

/// Group keys and aggregate arguments that pass the function-name check but that the per-row
/// view evaluator cannot compute used to put every row into one NULL group. CREATE must now
/// refuse them and create nothing; computable keys must still match the base SELECT.
#[test]
fn tra276_rejects_group_keys_and_aggregate_args_the_view_cannot_compute() {
    let dir = TempDirGuard::new("tdb_tra276_eval");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    let rejected = [
        (
            "mv_isnull",
            "SELECT isNull(model) AS b, countState() AS c FROM spans GROUP BY b",
            "isnull",
        ),
        (
            "mv_cmp",
            "SELECT cost_usd > 1 AS b, countState() AS c FROM spans GROUP BY b",
            "cost_usd > 1",
        ),
        (
            "mv_cast",
            "SELECT CAST(status AS String) AS b, countState() AS c FROM spans GROUP BY b",
            "cast",
        ),
        (
            "mv_ornull",
            "SELECT toInt64OrNull(model) AS b, countState() AS c FROM spans GROUP BY b",
            "toint64ornull",
        ),
        (
            "mv_nested_attr",
            "SELECT coalesce(attributes['a']['b'], 'none') AS b, countState() AS c FROM spans GROUP BY b",
            "arrayelement",
        ),
        (
            "mv_arrow_json_path",
            "SELECT coalesce(attributes->'a'->'b', 'none') AS b, countState() AS c FROM spans GROUP BY b",
            "attributes",
        ),
        (
            "mv_bad_if_neq_attr",
            "SELECT if(attributes['region'] != 'eu', 'other', 'europe') AS b, countState() AS c FROM spans GROUP BY b",
            "!=",
        ),
        (
            "mv_if_and",
            "SELECT if(cost_usd > 1 AND model = 'gpt-4o', 'a', 'b') AS b, countState() AS c \
             FROM spans GROUP BY b",
            " and ",
        ),
        (
            "mv_if_str_cmp",
            "SELECT if(model > 'm', 'a', 'b') AS b, countState() AS c FROM spans GROUP BY b",
            "numeric literal",
        ),
        (
            "mv_if_col_cmp",
            "SELECT if(input_tokens > output_tokens, 'a', 'b') AS b, countState() AS c \
             FROM spans GROUP BY b",
            "numeric literal",
        ),
        (
            "mv_gb_isnull",
            "SELECT countState() AS c FROM spans GROUP BY isNull(model)",
            "isnull",
        ),
        (
            "mv_agg_isnotnull",
            "SELECT model, sumState(isNotNull(model)) AS c FROM spans GROUP BY model",
            "isnotnull",
        ),
        (
            "mv_agg_mod",
            "SELECT model, sumState(cost_usd % 2) AS c FROM spans GROUP BY model",
            "%",
        ),
        (
            "mv_gb_foreign_q",
            "SELECT team, countState() AS c FROM spans GROUP BY x.team",
            "qualifier 'x'",
        ),
    ];
    for (name, body, needle) in rejected {
        let sql = format!("CREATE MATERIALIZED VIEW {name} TO {name}_t AS {body}");
        let err = db
            .query(&sql)
            .expect_err(&format!("{name}: CREATE must fail for: {body}"));
        assert!(
            err.to_string().to_ascii_lowercase().contains(needle),
            "{name}: error should name `{needle}`, got: {err}"
        );
        assert!(
            db.mv_catalog().get_mv(name).unwrap().is_none(),
            "{name}: a refused view must not be created"
        );
    }

    // Positive control: single-level bracket subscript inside `coalesce` is computed per row.
    db.query(
        "CREATE MATERIALIZED VIEW mv_coalesce_attr TO mv_coalesce_attr_t \
         AS SELECT coalesce(attributes['team'], 'none') AS b, countState() AS c \
         FROM spans GROUP BY b",
    )
    .expect("single-level attributes['team'] inside coalesce() must create");
    // Positive control: an `if` on one comparison and `+ - * /` arithmetic are computed per row.
    db.query(
        "CREATE MATERIALIZED VIEW mv_if TO mv_if_t \
         AS SELECT if(cost_usd > 1, 'big', 'small') AS b, countState() AS c, \
         sumState(cost_usd * 2) AS s FROM spans GROUP BY b",
    )
    .expect("computable if() key and arithmetic argument must create");
    // Positive control: a constant-array ARRAY JOIN counts every span once per array value.
    db.query(
        "CREATE MATERIALIZED VIEW mv_aj_const TO mv_aj_const_t \
         AS SELECT k, countState() AS c FROM spans ARRAY JOIN ['a', 'b'] AS k GROUP BY k",
    )
    .expect("constant ARRAY JOIN MV must create");

    let base_ns = 1_765_533_600_000_000_000u64; // 2025-12-12 10:00:00 UTC
    let mut spans = vec![
        make_span(11, "gpt-4o", "search", base_ns + 60_000_000_000),
        make_span(12, "gpt-4o", "search", base_ns + 120_000_000_000),
        make_span(13, "claude", "infra", base_ns + 180_000_000_000),
    ];
    for (span, cost) in spans.iter_mut().zip([2.5, 0.5, 3.0]) {
        span.cost_usd = cost;
    }
    db.ingest_spans(spans).expect("ingest spans");

    let mv_if = db
        .query("SELECT b, countMerge(c), sumMerge(s) FROM mv_if_t GROUP BY b ORDER BY b")
        .expect("query mv_if_t");
    let base_if = db
        .query(
            "SELECT if(cost_usd > 1, 'big', 'small') AS b, count(), sum(cost_usd * 2) \
             FROM spans GROUP BY b ORDER BY b",
        )
        .expect("query base if()");
    assert_eq!(mv_if.rows.len(), 2, "got {:?}", mv_if.rows);
    assert_eq!(mv_if.rows.len(), base_if.rows.len(), "base {:?}", base_if.rows);
    assert_eq!(mv_if.rows[0][0], JsonValue::String("big".into()));
    assert_eq!(mv_if.rows[0][1], JsonValue::Int(2));
    assert_eq!(mv_if.rows[1][0], JsonValue::String("small".into()));
    assert_eq!(mv_if.rows[1][1], JsonValue::Int(1));
    for (mr, br) in mv_if.rows.iter().zip(base_if.rows.iter()) {
        assert_eq!(mr[0], br[0]);
        assert_eq!(mr[1], br[1]);
        let (ms, bs) = (mr[2].as_f64().expect("MV sum"), br[2].as_f64().expect("base sum"));
        assert!((ms - bs).abs() < 1e-9, "sum mismatch: MV {ms} vs base {bs}");
    }
    assert!((mv_if.rows[0][2].as_f64().unwrap() - 11.0).abs() < 1e-9);
    assert!((mv_if.rows[1][2].as_f64().unwrap() - 1.0).abs() < 1e-9);

    let span_count = db
        .query("SELECT count() FROM spans")
        .expect("count spans")
        .rows[0][0]
        .as_i64();
    assert_eq!(span_count, Some(3));
    let mv_aj = db
        .query("SELECT k, countMerge(c) FROM mv_aj_const_t GROUP BY k ORDER BY k")
        .expect("query mv_aj_const_t");
    assert_eq!(
        mv_aj.rows,
        vec![
            vec![JsonValue::String("a".into()), JsonValue::Int(3)],
            vec![JsonValue::String("b".into()), JsonValue::Int(3)],
        ],
        "each span counts once per constant ARRAY JOIN value"
    );
    // The view must also match its own body run as a plain SELECT over the base table.
    let base_aj = db
        .query("SELECT k, count() FROM spans ARRAY JOIN ['a', 'b'] AS k GROUP BY k ORDER BY k")
        .expect("query base constant ARRAY JOIN");
    assert_eq!(
        mv_aj.rows, base_aj.rows,
        "constant ARRAY JOIN view must equal its base SELECT"
    );
}

/// `migrate up` runs its statements the way replicated apply does, so it must check every
/// incremental view body before any statement of any pending migration runs: a refused view
/// leaves no table, view or record behind, also when the same file creates its source table.
#[test]
fn migrations_dir_refuses_view_bodies_the_query_path_refuses() {
    let dir = TempDirGuard::new("tdb_mv_migrate_dir");
    let db = TrajectDb::open(DbConfig::new(dir.0.join("db"))).expect("open db");
    let mig_dir = dir.0.join("migrations");
    fs::create_dir_all(&mig_dir).unwrap();
    let table_exists = |name: &str| {
        db.custom_tables()
            .list_tables()
            .unwrap()
            .iter()
            .any(|t| t.name.eq_ignore_ascii_case(name))
    };

    let bodies = [
        ("SELECT isNull(model) AS b, countState() AS c FROM mig_src GROUP BY b", "isnull"),
        ("SELECT countState() AS c FROM mig_src GROUP BY isNull(model)", "isnull"),
        ("SELECT model, sumState(isNotNull(model)) AS c FROM mig_src GROUP BY model", "isnotnull"),
        ("SELECT cost > 1 AS b, countState() AS c FROM mig_src GROUP BY b", "cost > 1"),
    ];
    for (body, needle) in bodies {
        // Parity: the query path refuses the same body.
        let query_err = db
            .query(&format!("CREATE MATERIALIZED VIEW q_mv TO q_mv_t AS {body}"))
            .expect_err("the query path must refuse this body");
        assert!(
            query_err.to_string().to_ascii_lowercase().contains(needle),
            "query path: {query_err}"
        );

        // An earlier migration file, the source table and the view are all pending together.
        fs::write(
            mig_dir.join("0001_source.sql"),
            "CREATE TABLE mig_other (id Int64) ENGINE = MergeTree ORDER BY id;\n",
        )
        .unwrap();
        fs::write(
            mig_dir.join("0002_view.sql"),
            format!(
                "CREATE TABLE mig_src (model String, cost Float64) ENGINE = MergeTree ORDER BY model;\n\
                 CREATE MATERIALIZED VIEW mig_mv TO mig_mv_t AS {body};\n"
            ),
        )
        .unwrap();
        let err = match db.apply_migrations_dir(&mig_dir, None) {
            Ok(applied) => panic!("{body}: migrate must fail, but applied {}", applied.len()),
            Err(e) => e.to_string(),
        };
        assert!(err.to_ascii_lowercase().contains(needle), "{body}: {err}");
        assert!(err.contains("statement 2/2"), "{body}: {err}");
        assert!(!table_exists("mig_other"), "{body}: an earlier migration must not run");
        assert!(!table_exists("mig_src"), "{body}: an earlier statement must not run");
        assert!(db.mv_catalog().get_mv("mig_mv").unwrap().is_none(), "{body}");
        assert!(
            db.migrations().list_applied().unwrap().is_empty(),
            "{body}: nothing may be recorded"
        );
    }

    // Positive control: a view the evaluator can compute applies with its source table.
    fs::write(
        mig_dir.join("0002_view.sql"),
        "CREATE TABLE mig_src (model String, cost Float64) ENGINE = MergeTree ORDER BY model;\n\
         CREATE MATERIALIZED VIEW mig_mv TO mig_mv_t AS \
         SELECT model, countState() AS c FROM mig_src GROUP BY model;\n",
    )
    .unwrap();
    let applied = db
        .apply_migrations_dir(&mig_dir, None)
        .expect("a computable view migration must apply");
    assert_eq!(applied.len(), 2);
    assert!(table_exists("mig_other"));
    assert!(table_exists("mig_src"));
    assert!(db.mv_catalog().get_mv("mig_mv").unwrap().is_some());
}

/// Every view body that the query path refuses for its group keys, aggregate arguments or
/// qualifiers is refused the same way when it arrives in a migrations directory: before the
/// statement ahead of it runs, with no view, table or record left behind.
#[test]
fn migrations_dir_refuses_every_view_body_the_query_path_refuses() {
    let dir = TempDirGuard::new("tdb_mv_migrate_parity");
    let db = TrajectDb::open(DbConfig::new(dir.0.join("db"))).expect("open db");
    let mig_dir = dir.0.join("migrations");
    fs::create_dir_all(&mig_dir).unwrap();
    let table_exists = |name: &str| {
        db.custom_tables()
            .list_tables()
            .unwrap()
            .iter()
            .any(|t| t.name.eq_ignore_ascii_case(name))
    };

    let refused = [
        (
            "mv_isnull",
            "SELECT isNull(model) AS b, countState() AS c FROM spans GROUP BY b",
            "isnull",
        ),
        (
            "mv_cmp",
            "SELECT cost_usd > 1 AS b, countState() AS c FROM spans GROUP BY b",
            "cost_usd > 1",
        ),
        (
            "mv_cast",
            "SELECT CAST(status AS String) AS b, countState() AS c FROM spans GROUP BY b",
            "cast",
        ),
        (
            "mv_ornull",
            "SELECT toInt64OrNull(model) AS b, countState() AS c FROM spans GROUP BY b",
            "toint64ornull",
        ),
        (
            "mv_nested_attr",
            "SELECT coalesce(attributes['a']['b'], 'none') AS b, countState() AS c FROM spans GROUP BY b",
            "arrayelement",
        ),
        (
            "mv_arrow_json_path",
            "SELECT coalesce(attributes->'a'->'b', 'none') AS b, countState() AS c FROM spans GROUP BY b",
            "attributes",
        ),
        (
            "mv_bad_if_neq_attr",
            "SELECT if(attributes['region'] != 'eu', 'other', 'europe') AS b, countState() AS c FROM spans GROUP BY b",
            "!=",
        ),
        (
            "mv_if_and",
            "SELECT if(cost_usd > 1 AND model = 'gpt-4o', 'a', 'b') AS b, countState() AS c \
             FROM spans GROUP BY b",
            " and ",
        ),
        (
            "mv_if_str_cmp",
            "SELECT if(model > 'm', 'a', 'b') AS b, countState() AS c FROM spans GROUP BY b",
            "numeric literal",
        ),
        (
            "mv_if_col_cmp",
            "SELECT if(input_tokens > output_tokens, 'a', 'b') AS b, countState() AS c \
             FROM spans GROUP BY b",
            "numeric literal",
        ),
        (
            "mv_gb_isnull",
            "SELECT countState() AS c FROM spans GROUP BY isNull(model)",
            "isnull",
        ),
        (
            "mv_agg_isnotnull",
            "SELECT model, sumState(isNotNull(model)) AS c FROM spans GROUP BY model",
            "isnotnull",
        ),
        (
            "mv_agg_mod",
            "SELECT model, sumState(cost_usd % 2) AS c FROM spans GROUP BY model",
            "%",
        ),
        (
            "mv_gb_foreign_q",
            "SELECT team, countState() AS c FROM spans GROUP BY x.team",
            "qualifier 'x'",
        ),
    ];
    for (name, body, needle) in refused {
        let query_err = db
            .query(&format!("CREATE MATERIALIZED VIEW {name} TO {name}_t AS {body}"))
            .expect_err("the query path must refuse this body");
        assert!(
            query_err.to_string().to_ascii_lowercase().contains(needle),
            "{name}: query path: {query_err}"
        );

        fs::write(
            mig_dir.join("0001_view.sql"),
            format!(
                "CREATE TABLE parity_marker (id Int64) ENGINE = MergeTree ORDER BY id;\n\
                 CREATE MATERIALIZED VIEW {name} TO {name}_t AS {body};\n"
            ),
        )
        .unwrap();
        let err = match db.apply_migrations_dir(&mig_dir, None) {
            Ok(applied) => panic!("{name}: migrate must fail, but applied {}", applied.len()),
            Err(e) => e.to_string(),
        };
        assert!(err.to_ascii_lowercase().contains(needle), "{name}: {err}");
        assert!(err.contains("statement 2/2"), "{name}: {err}");
        assert!(
            !table_exists("parity_marker"),
            "{name}: the statement ahead of the view must not run"
        );
        assert!(db.mv_catalog().get_mv(name).unwrap().is_none(), "{name}");
        assert!(
            db.migrations().list_applied().unwrap().is_empty(),
            "{name}: nothing may be recorded"
        );
    }
}

#[test]
fn custom_table_mv_rename_column_guard() {
    use trajectdb::error::DbError;

    let dir = TempDirGuard::new("tdb_mv_rename_guard");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    db.query(
        "CREATE TABLE events (category String, value Float64, extra String) \
         ENGINE = MergeTree ORDER BY category",
    )
    .expect("create events");
    db.query(
        "CREATE TABLE events_agg_target (category String, total AggregateFunction(sum, Float64)) \
         ENGINE = AggregatingMergeTree ORDER BY category",
    )
    .expect("create target");
    db.query("INSERT INTO events VALUES ('x', 1.0, 'a')")
        .expect("insert initial row");
    db.query(
        "CREATE MATERIALIZED VIEW events_agg TO events_agg_target POPULATE AS \
         SELECT category, sumState(value) AS total FROM events GROUP BY category",
    )
    .expect("create incremental mv");

    let before = db
        .query("SELECT category, sumMerge(total) AS total FROM events_agg_target GROUP BY category ORDER BY category")
        .expect("query initial mv");
    assert_eq!(before.rows.len(), 1);
    assert_eq!(before.rows[0][0], JsonValue::String("x".into()));
    assert!((before.rows[0][1].as_f64().unwrap() - 1.0).abs() < 1e-9);

    // Renaming a referenced group-key column must fail with InvalidArgument naming the MV.
    let err_key = db
        .query("ALTER TABLE events RENAME COLUMN category TO category2")
        .expect_err("renaming referenced group key column must fail");
    assert!(
        matches!(err_key, DbError::InvalidArgument(_)),
        "expected InvalidArgument, got {err_key:?}"
    );
    let err_key_msg = err_key.to_string();
    assert!(
        err_key_msg.contains("events_agg") && err_key_msg.contains("category"),
        "error must name the dependent MV and column, got: {err_key_msg}"
    );

    // Renaming a referenced aggregate-argument column must also fail naming the MV.
    let err_agg = db
        .query("ALTER TABLE events RENAME COLUMN value TO value2")
        .expect_err("renaming referenced aggregate argument column must fail");
    assert!(
        matches!(err_agg, DbError::InvalidArgument(_)),
        "expected InvalidArgument, got {err_agg:?}"
    );
    assert!(
        err_agg.to_string().contains("events_agg"),
        "error must name events_agg, got: {err_agg}"
    );

    // Subsequent inserts still feed the MV accurately with no NULL group keys.
    db.query("INSERT INTO events VALUES ('y', 2.5, 'b')")
        .expect("insert second row");
    let after_insert = db
        .query("SELECT category, sumMerge(total) AS total FROM events_agg_target GROUP BY category ORDER BY category")
        .expect("query mv after insert");
    assert_eq!(after_insert.rows.len(), 2);
    assert_eq!(after_insert.rows[0][0], JsonValue::String("x".into()));
    assert!((after_insert.rows[0][1].as_f64().unwrap() - 1.0).abs() < 1e-9);
    assert_eq!(after_insert.rows[1][0], JsonValue::String("y".into()));
    assert!((after_insert.rows[1][1].as_f64().unwrap() - 2.5).abs() < 1e-9);

    // Renaming an unreferenced column succeeds cleanly.
    db.query("ALTER TABLE events RENAME COLUMN extra TO extra2")
        .expect("renaming unreferenced column must succeed");
    db.query("INSERT INTO events VALUES ('x', 3.0, 'c')")
        .expect("insert after unreferenced rename");
    let after_unreferenced = db
        .query("SELECT category, sumMerge(total) AS total FROM events_agg_target GROUP BY category ORDER BY category")
        .expect("query mv after unreferenced rename");
    assert_eq!(after_unreferenced.rows.len(), 2);
    assert_eq!(after_unreferenced.rows[0][0], JsonValue::String("x".into()));
    assert!((after_unreferenced.rows[0][1].as_f64().unwrap() - 4.0).abs() < 1e-9);
    assert_eq!(after_unreferenced.rows[1][0], JsonValue::String("y".into()));
    assert!((after_unreferenced.rows[1][1].as_f64().unwrap() - 2.5).abs() < 1e-9);

    // IF EXISTS on a missing column stays a clean no-op; without IF EXISTS returns NotFound.
    db.query("ALTER TABLE events RENAME COLUMN IF EXISTS nonexistent TO other")
        .expect("IF EXISTS missing column should be a no-op");
    let err_missing = db
        .query("ALTER TABLE events RENAME COLUMN nonexistent TO other")
        .expect_err("missing column without IF EXISTS must fail");
    assert!(
        matches!(err_missing, DbError::NotFound(_)),
        "expected NotFound, got {err_missing:?}"
    );

    // After dropping the dependent MV, renaming the column succeeds cleanly.
    db.query("DROP MATERIALIZED VIEW events_agg")
        .expect("drop events_agg");
    db.query("ALTER TABLE events RENAME COLUMN category TO category2")
        .expect("rename after dropping dependent MV must succeed");
}

#[test]
fn custom_table_mv_rename_column_guard_apply_level_parity() {
    use trajectdb::cluster::apply_level::{
        ApplyLevelScope, LEVEL_MV_RENAME_COLUMN_GUARD, replicated_apply_below,
    };
    use trajectdb::error::DbError;

    let dir = TempDirGuard::new("tdb_mv_rename_level");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    db.query(
        "CREATE TABLE events_lvl (category String, value Float64) \
         ENGINE = MergeTree ORDER BY category",
    )
    .expect("create events_lvl");
    db.query(
        "CREATE MATERIALIZED VIEW events_lvl_agg TO events_lvl_target POPULATE AS \
         SELECT category, sumState(value) AS total FROM events_lvl GROUP BY category",
    )
    .expect("create mv");

    // Level 2 enforces the dependency guard.
    {
        let _lvl2 = ApplyLevelScope::enter(2);
        assert!(!replicated_apply_below(LEVEL_MV_RENAME_COLUMN_GUARD));
        let err = db
            .query("ALTER TABLE events_lvl RENAME COLUMN category TO category2")
            .expect_err("level 2 must reject renaming referenced column");
        assert!(matches!(err, DbError::InvalidArgument(_)));
    }

    // Level 1 preserves pre-guard replicated apply behavior.
    {
        let _lvl1 = ApplyLevelScope::enter(1);
        assert!(replicated_apply_below(LEVEL_MV_RENAME_COLUMN_GUARD));
        db.query("ALTER TABLE events_lvl RENAME COLUMN category TO category2")
            .expect("level 1 must preserve legacy rename behavior");
    }
}

#[test]
fn custom_table_mv_rename_column_guard_handles_case_only_and_temporal_column_names() {
    use trajectdb::error::DbError;

    let dir = TempDirGuard::new("tdb_mv_rename_case_and_day");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    // 1. Case-only rename (`category` -> `Category`) must be rejected while an MV reads `category`.
    db.query(
        "CREATE TABLE ev_case (category String, value Float64) \
         ENGINE = MergeTree ORDER BY category",
    )
    .unwrap();
    db.query(
        "CREATE MATERIALIZED VIEW ev_case_mv TO ev_case_target POPULATE AS \
         SELECT category, sumState(value) AS total FROM ev_case GROUP BY category",
    )
    .unwrap();
    let err_case = db
        .query("ALTER TABLE ev_case RENAME COLUMN category TO Category")
        .expect_err("case-only rename of MV-referenced column must fail");
    assert!(
        matches!(err_case, DbError::InvalidArgument(_)),
        "expected InvalidArgument, got {err_case:?}"
    );
    // `IF EXISTS` with mismatched case (`Category` when column is `category`) remains a v1.12.0 no-op.
    db.query("ALTER TABLE ev_case RENAME COLUMN IF EXISTS Category TO c2")
        .expect("IF EXISTS with mismatched case must remain a no-op");

    // 2. Real column named `day` (a temporal keyword in INTERVAL expressions) must still be guarded.
    db.query(
        "CREATE TABLE ev_day (day String, value Float64) \
         ENGINE = MergeTree ORDER BY day",
    )
    .unwrap();
    db.query(
        "CREATE MATERIALIZED VIEW ev_day_mv TO ev_day_target POPULATE AS \
         SELECT day, sumState(value) AS total FROM ev_day GROUP BY day",
    )
    .unwrap();
    let err_day = db
        .query("ALTER TABLE ev_day RENAME COLUMN day TO day2")
        .expect_err("renaming column named `day` referenced by an MV must fail");
    assert!(
        matches!(err_day, DbError::InvalidArgument(_)),
        "expected InvalidArgument for `day` column rename, got {err_day:?}"
    );
    assert!(err_day.to_string().contains("ev_day_mv"), "{err_day}");

    // 3. Migration runner must enforce the same RENAME COLUMN guard (always validate under
    //    `in_replicated_apply()`).
    let mig_dir = dir.0.join("migs_rename_guard");
    fs::create_dir_all(&mig_dir).unwrap();
    fs::write(
        mig_dir.join("0001_rename_referenced.sql"),
        "ALTER TABLE ev_case RENAME COLUMN category TO category_mig;\n",
    )
    .unwrap();
    let err_mig = db
        .apply_migrations_dir(&mig_dir, None)
        .expect_err("migration renaming MV-referenced column must fail");
    assert!(
        err_mig.to_string().contains("ev_case_mv"),
        "expected MV name in migration error, got {err_mig}"
    );
    assert!(
        db.migrations().list_applied().unwrap().is_empty(),
        "failed migration must not be recorded"
    );

    // 4. Digit-leading column names (`1col`) and columns literally named `interval` referenced in
    //    aliased group keys, aggregate expressions, or WHERE filters must be blocked from rename,
    //    while `toStartOfInterval(ts, INTERVAL 5 MINUTE)` must NOT false-positive on an unrelated
    //    `interval` column.
    db.query(
        "CREATE TABLE ev_edge_cols (`1col` Int64, `interval` Int64, ts DateTime, unused_iv Int64) \
         ENGINE = MergeTree ORDER BY ts",
    )
    .unwrap();
    db.query(
        "CREATE MATERIALIZED VIEW ev_1col_mv TO ev_1col_target POPULATE AS \
         SELECT `1col` AS k, sumState(toInt64(`1col`)) AS total FROM ev_edge_cols GROUP BY k",
    )
    .unwrap();
    let err_1col = db
        .query("ALTER TABLE ev_edge_cols RENAME COLUMN `1col` TO col_one")
        .expect_err("renaming digit-leading column `1col` referenced by an MV must fail");
    assert!(
        matches!(err_1col, DbError::InvalidArgument(_)) && err_1col.to_string().contains("ev_1col_mv"),
        "unexpected error for `1col` rename: {err_1col:?}"
    );

    db.query(
        "CREATE MATERIALIZED VIEW ev_iv_mv TO ev_iv_target POPULATE AS \
         SELECT toStartOfInterval(ts, INTERVAL 5 MINUTE) AS bkt, sumState(toInt64(`interval`)) AS total \
         FROM ev_edge_cols WHERE `interval` > 0 GROUP BY bkt",
    )
    .unwrap();
    let err_iv = db
        .query("ALTER TABLE ev_edge_cols RENAME COLUMN `interval` TO interval2")
        .expect_err("renaming column named `interval` referenced by an MV must fail");
    assert!(
        matches!(err_iv, DbError::InvalidArgument(_)) && err_iv.to_string().contains("ev_iv_mv"),
        "unexpected error for `interval` rename: {err_iv:?}"
    );

    // Drop `ev_iv_mv` and create an MV that ONLY uses SQL `INTERVAL 5 MINUTE` (not the `interval` column):
    // renaming `interval` must then succeed (proving `INTERVAL 5 MINUTE` does not false-positive).
    db.query("DROP VIEW ev_iv_mv").unwrap();
    db.query(
        "CREATE MATERIALIZED VIEW ev_bkt_only_mv TO ev_bkt_only_target POPULATE AS \
         SELECT toStartOfInterval(ts, INTERVAL 5 MINUTE) AS bkt, countState() AS cnt \
         FROM ev_edge_cols GROUP BY bkt",
    )
    .unwrap();
    db.query("ALTER TABLE ev_edge_cols RENAME COLUMN `interval` TO interval_renamed")
        .expect("renaming unreferenced `interval` column when MV only uses INTERVAL 5 MINUTE must succeed");

    // 5. Columns literally named `or`, `not`, `is`, and `and` inside MV functions and conditions
    //    must be guarded when referenced, while SQL `AND` / `IS NOT NULL` syntax must NOT
    //    false-positive on unreferenced columns with those names.
    db.query(
        "CREATE TABLE ev_kw_cols (`and` Int64, `or` String, `not` Float64, `is` Nullable(Int64), a Int64, b Int64) \
         ENGINE = MergeTree ORDER BY a",
    )
    .unwrap();
    db.query("INSERT INTO ev_kw_cols VALUES (9, 'k1', 2.5, NULL, 1, 2)")
        .unwrap();
    db.query(
        "CREATE MATERIALIZED VIEW ev_kw_mv TO ev_kw_target POPULATE AS \
         SELECT toString(`or`) AS k, \
                sumState(toFloat64(`not`)) AS total, \
                sumState(if(`is` IS NULL, 1, 0)) AS nulls \
         FROM ev_kw_cols WHERE a = 1 AND b = 2 GROUP BY k",
    )
    .unwrap();
    for (col_sql, new_name) in [("`or`", "or2"), ("`not`", "not2"), ("`is`", "is2")] {
        let err = db
            .query(&format!(
                "ALTER TABLE ev_kw_cols RENAME COLUMN {col_sql} TO {new_name}"
            ))
            .expect_err(&format!(
                "renaming MV-referenced keyword column {col_sql} must fail"
            ));
        assert!(
            matches!(err, DbError::InvalidArgument(_)) && err.to_string().contains("ev_kw_mv"),
            "unexpected error for {col_sql} rename: {err:?}"
        );
    }
    // Negative control: `WHERE a = 1 AND b = 2` uses SQL `AND`, NOT the unrelated column `and`.
    db.query("ALTER TABLE ev_kw_cols RENAME COLUMN `and` TO and_renamed")
        .expect("renaming unreferenced `and` column must not be blocked by WHERE ... AND ...");

    // Negative control: `if(b IS NOT NULL, 1, 0)` uses SQL `IS NOT NULL`, NOT columns `is` / `not`.
    db.query(
        "CREATE TABLE ev_kw_neg (`is` Int64, `not` Int64, a Int64, b Nullable(Int64)) \
         ENGINE = MergeTree ORDER BY a",
    )
    .unwrap();
    db.query(
        "CREATE MATERIALIZED VIEW ev_kw_neg_mv TO ev_kw_neg_target POPULATE AS \
         SELECT a, sumState(if(b IS NOT NULL, 1, 0)) AS present FROM ev_kw_neg GROUP BY a",
    )
    .unwrap();
    db.query("ALTER TABLE ev_kw_neg RENAME COLUMN `is` TO is_renamed")
        .expect("renaming unreferenced `is` column must not be blocked by IS NOT NULL");
    db.query("ALTER TABLE ev_kw_neg RENAME COLUMN `not` TO not_renamed")
        .expect("renaming unreferenced `not` column must not be blocked by IS NOT NULL");
}

#[test]
fn incremental_mv_rejects_unevaluable_where_and_if_conditions() {
    let dir = TempDirGuard::new("tdb_mv_where_if_validation");
    let db = TrajectDb::open(DbConfig::new(dir.0.clone())).expect("open db");

    let mut spans = Vec::new();
    for i in 1..=10u64 {
        let mut s = make_span(i, "gpt-4", "core", 1_700_000_000_000_000_000 + i);
        s.input_tokens = i;
        s.cost_usd = i as f64;
        s.provider = "openai".to_string();
        s.step_index = i as u32;
        s.attributes.insert(
            "http_status".to_string(),
            JsonValue::String(if i > 5 { "503" } else { "200" }.into()),
        );
        s.attributes
            .insert("score".to_string(), JsonValue::String("0.9".into()));
        spans.push(s);
    }
    db.ingest_spans(spans).expect("ingest spans");

    // Positive controls: evaluable WHERE and -If conditions succeed and match base SELECT.
    db.query(
        "CREATE MATERIALIZED VIEW mv_ok_where TO mv_ok_where_t POPULATE AS \
         SELECT model, countState() AS c, countIfState(input_tokens > 7) AS hi \
         FROM spans WHERE input_tokens > 5 GROUP BY model",
    )
    .expect("evaluable WHERE and countIfState must succeed");
    let ok_rows = db
        .query("SELECT model, countMerge(c), countMerge(hi) FROM mv_ok_where_t GROUP BY model")
        .expect("query mv_ok_where_t")
        .rows;
    assert_eq!(
        ok_rows,
        vec![vec![
            JsonValue::String("gpt-4".into()),
            JsonValue::Int(5),
            JsonValue::Int(3),
        ]]
    );

    // Every unevaluable WHERE or -If condition must be rejected at CREATE time.
    let bad_views = [
        (
            "mv_bad_mod_eq",
            "SELECT model, countState() AS c FROM spans WHERE input_tokens % 2 = 0 GROUP BY model",
        ),
        (
            "mv_bad_mod_neq",
            "SELECT model, countState() AS c FROM spans WHERE input_tokens % 2 != 0 GROUP BY model",
        ),
        (
            "mv_bad_toint64ornull",
            "SELECT model, countState() AS c FROM spans WHERE toInt64OrNull(http_status) >= 500 GROUP BY model",
        ),
        (
            "mv_bad_cast",
            "SELECT model, countState() AS c FROM spans WHERE CAST(input_tokens AS Int64) > 5 GROUP BY model",
        ),
        (
            "mv_bad_if_like",
            "SELECT model, countState() AS c FROM spans WHERE if(model LIKE 'gpt%', 1, 0) = 1 GROUP BY model",
        ),
        (
            "mv_bad_concat",
            "SELECT model, countState() AS c FROM spans WHERE model || provider = 'gpt-4openai' GROUP BY model",
        ),
        (
            "mv_bad_countif_mod",
            "SELECT model, countIfState(input_tokens % 2 = 0) AS c FROM spans GROUP BY model",
        ),
        (
            "mv_bad_sumif_mod",
            "SELECT model, sumIfState(input_tokens, input_tokens % 2 = 0) AS s FROM spans GROUP BY model",
        ),
        (
            "mv_bad_countif_toint64ornull",
            "SELECT model, countIfState(toInt64OrNull(http_status) >= 500) AS c FROM spans GROUP BY model",
        ),
        (
            "mv_bad_nested_attr_fn",
            "SELECT model, countState() AS c FROM spans WHERE toFloat64OrZero(attributes['score']) > 0.5 GROUP BY model",
        ),
        (
            "mv_bad_or_zero_lt_attr",
            "SELECT model, countState() AS c FROM spans WHERE toFloat64OrZero(attributes['score']) < 0.5 GROUP BY model",
        ),
        (
            "mv_bad_nested_attr_deep",
            "SELECT model, countState() AS c FROM spans WHERE toFloat64OrZero(attributes['a']['b']) > 0.5 GROUP BY model",
        ),
        (
            "mv_bad_arrow_json_path",
            "SELECT model, countState() AS c FROM spans WHERE toFloat64OrZero(attributes->'a'->'b') > 0.5 GROUP BY model",
        ),
        (
            "mv_bad_if_neq_attr_where",
            "SELECT if(attributes['region'] != 'eu', 'other', 'europe') AS r, countState() AS c FROM spans GROUP BY r",
        ),
        (
            "mv_bad_where_coalesce_attr_neq",
            "SELECT model, countState() AS c FROM spans WHERE coalesce(attributes['region'], attributes['geo']) != 'eu' GROUP BY model",
        ),
        (
            "mv_bad_where_not_tofloat64_attr_gt",
            "SELECT model, countState() AS c FROM spans WHERE NOT (toFloat64(attributes['score']) > 0.5) GROUP BY model",
        ),
        (
            "mv_bad_countif_tostring_attr_neq",
            "SELECT model, countIfState(toString(attributes['region']) != 'eu') AS c FROM spans GROUP BY model",
        ),
        (
            "mv_bad_cast_attr",
            "SELECT model, countState() AS c FROM spans WHERE CAST(http_status AS Int64) >= 500 GROUP BY model",
        ),
        (
            "mv_bad_step_mod",
            "SELECT model, countState() AS c FROM spans WHERE step_index % 10 = 0 GROUP BY model",
        ),
    ];

    for (name, body) in bad_views {
        let sql = format!("CREATE MATERIALIZED VIEW {name} TO {name}_t POPULATE AS {body}");
        let err = match db.query(&sql) {
            Ok(ok) => panic!("{name} must be rejected at CREATE time, got Ok({ok:?}) for: {sql}"),
            Err(err) => err,
        };
        let msg = err.to_string().to_lowercase();
        assert!(
            msg.contains("unsupported") || msg.contains("cannot compute"),
            "{name} must fail with an unsupported MV expression error, got: {err}"
        );
    }

    // Verify direct SQL query semantics for the three rejected filter forms on spans missing the
    // attribute keys (SQL three-valued NULL evaluates all three to 0 matches, whereas a per-row
    // MV filter would over-count absent keys), plus a positive-control equality filter over
    // `coalesce(attributes['region'], 'none') = 'eu'` that MV and direct SQL agree on.
    assert!(
        db.query("SELECT model, count() AS c FROM spans WHERE coalesce(attributes['region'], attributes['geo']) != 'eu' GROUP BY model")
            .expect("direct coalesce != query")
            .rows
            .is_empty(),
        "direct SQL query over spans without region/geo must match 0 rows"
    );
    assert!(
        db.query("SELECT model, count() AS c FROM spans WHERE NOT (toFloat64(attributes['score']) > 0.5) GROUP BY model")
            .expect("direct NOT(toFloat64 >) query")
            .rows
            .is_empty(),
        "direct SQL query over spans without score must match 0 rows"
    );
    assert_eq!(
        db.query("SELECT sum(cnt) FROM (SELECT model, countIf(toString(attributes['region']) != 'eu') AS cnt FROM spans GROUP BY model) s")
            .expect("direct countIf(toString !=) query")
            .rows,
        vec![vec![JsonValue::Int(0)]],
        "direct SQL countIf(toString(attributes['region']) != 'eu') over spans without region must be 0"
    );

    let mut sp_eu = make_span(98, "gpt-4", "core", 1_700_000_000_000_000_098);
    sp_eu.input_tokens = 4;
    sp_eu
        .attributes
        .insert("region".into(), JsonValue::String("eu".into()));
    db.ingest_spans(vec![sp_eu]).expect("ingest eu span");

    db.query(
        "CREATE MATERIALIZED VIEW mv_ok_where_coalesce_eq TO mv_ok_where_coalesce_eq_t POPULATE AS \
         SELECT model, countState() AS c FROM spans \
         WHERE coalesce(attributes['region'], 'none') = 'eu' GROUP BY model",
    )
    .expect("positive control: WHERE coalesce(attributes['region'], 'none') = 'eu' must succeed");
    let mv_eq_rows = db
        .query("SELECT model, countMerge(c) AS c FROM mv_ok_where_coalesce_eq_t GROUP BY model")
        .expect("query mv_ok_where_coalesce_eq_t")
        .rows;
    let direct_eq_rows = db
        .query("SELECT model, count() AS c FROM spans WHERE coalesce(attributes['region'], 'none') = 'eu' GROUP BY model")
        .expect("query direct coalesce = eu")
        .rows;
    assert_eq!(mv_eq_rows, direct_eq_rows);
    assert_eq!(
        mv_eq_rows,
        vec![vec![JsonValue::String("gpt-4".into()), JsonValue::Int(1)]]
    );

    // Positive control: span attributes whose keys contain spaces or brackets must still
    // resolve cleanly at POPULATE and live ingest time.
    let mut sp_attr = make_span(99, "gpt-4", "core", 1_700_000_000_000_000_099);
    sp_attr.input_tokens = 5;
    sp_attr.provider = "openai".to_string();
    sp_attr
        .attributes
        .insert("user name".into(), JsonValue::String("ann".into()));
    sp_attr
        .attributes
        .insert("gen_ai.prompt[0]".into(), JsonValue::String("hi".into()));
    db.ingest_spans(vec![sp_attr])
        .expect("ingest special-key span");

    db.query(
        "CREATE MATERIALIZED VIEW mv_ok_attr_space TO mv_ok_attr_space_t POPULATE AS \
         SELECT model, countState() AS c FROM spans \
         WHERE attributes['user name'] = 'ann' AND attributes['gen_ai.prompt[0]'] = 'hi' \
         GROUP BY model",
    )
    .expect("MV over attributes with spaces/brackets must succeed");
    let special_rows = db
        .query("SELECT model, countMerge(c) AS c FROM mv_ok_attr_space_t GROUP BY model")
        .expect("query mv_ok_attr_space_t");
    assert_eq!(
        special_rows.rows,
        vec![vec![JsonValue::String("gpt-4".into()), JsonValue::Int(1)]]
    );
}

#[test]
fn incremental_mv_custom_table_array_element_map_columns_and_aliases() {
    let dir = TempDirGuard::new("tdb_mv_custom_map_array_elem");
    let db = TrajectDb::open(DbConfig::new(dir.0.clone())).expect("open db");

    db.query(
        "CREATE TABLE ev_maps (\
            id Int64, \
            region String, \
            team String, \
            metadata Map(String, String), \
            resource_attrs Map(String, String), \
            attr Map(String, String), \
            attrs_num Map(String, String), \
            labels Map(String, String)\
         ) ENGINE = MergeTree ORDER BY id",
    )
    .expect("create ev_maps");

    db.query(
        "CREATE MATERIALIZED VIEW mv_meta TO mv_meta_t AS \
         SELECT metadata['region'] AS r, countState() AS c FROM ev_maps GROUP BY r",
    )
    .expect("create mv_meta");
    db.query(
        "CREATE MATERIALIZED VIEW mv_res_attrs TO mv_res_attrs_t AS \
         SELECT resource_attrs['region'] AS r, countState() AS c FROM ev_maps GROUP BY r",
    )
    .expect("create mv_res_attrs");
    db.query(
        "CREATE MATERIALIZED VIEW mv_attr TO mv_attr_t AS \
         SELECT attr['region'] AS r, countState() AS c FROM ev_maps GROUP BY r",
    )
    .expect("create mv_attr");
    db.query(
        "CREATE MATERIALIZED VIEW mv_attrs_num TO mv_attrs_num_t AS \
         SELECT attrs_num['region'] AS r, countState() AS c FROM ev_maps GROUP BY r",
    )
    .expect("create mv_attrs_num");
    db.query(
        "CREATE MATERIALIZED VIEW mv_alias_labels TO mv_alias_labels_t AS \
         SELECT e.labels['team'] AS t, countState() AS c FROM ev_maps AS e GROUP BY t",
    )
    .expect("create mv_alias_labels");
    db.query(
        "CREATE MATERIALIZED VIEW mv_alias_meta_where TO mv_alias_meta_where_t AS \
         SELECT e.metadata['region'] AS r, countState() AS c \
         FROM ev_maps AS e WHERE e.metadata['region'] = 'eu' GROUP BY r",
    )
    .expect("create mv_alias_meta_where");

    db.query(
        "INSERT INTO ev_maps VALUES \
         (1, 'top_wrong', 'top_wrong', map('region', 'eu'), map('region', 'eu'), map('region', 'eu'), map('region', 'eu'), map('team', 'core')), \
         (2, 'top_wrong', 'top_wrong', map('region', 'us'), map('region', 'us'), map('region', 'us'), map('region', 'us'), map('team', 'ml')), \
         (3, 'top_wrong', 'top_wrong', map('region', 'eu'), map('region', 'eu'), map('region', 'eu'), map('region', 'eu'), map('team', 'core'))",
    )
    .expect("insert ev_maps");

    let expected_regions = vec![
        vec![JsonValue::String("eu".into()), JsonValue::Int(2)],
        vec![JsonValue::String("us".into()), JsonValue::Int(1)],
    ];
    for target in ["mv_meta_t", "mv_res_attrs_t", "mv_attr_t", "mv_attrs_num_t"] {
        let got = db
            .query(&format!(
                "SELECT r, countMerge(c) FROM {target} GROUP BY r ORDER BY r"
            ))
            .expect("query region MV")
            .rows;
        assert_eq!(got, expected_regions, "{target} must read its Map column, not top-level region");
    }

    let got_labels = db
        .query("SELECT t, countMerge(c) FROM mv_alias_labels_t GROUP BY t ORDER BY t")
        .expect("query mv_alias_labels_t")
        .rows;
    assert_eq!(
        got_labels,
        vec![
            vec![JsonValue::String("core".into()), JsonValue::Int(2)],
            vec![JsonValue::String("ml".into()), JsonValue::Int(1)],
        ],
        "alias-qualified e.labels['team'] must read labels Map, not top-level team"
    );

    let got_where = db
        .query("SELECT r, countMerge(c) FROM mv_alias_meta_where_t GROUP BY r ORDER BY r")
        .expect("query mv_alias_meta_where_t")
        .rows;
    assert_eq!(
        got_where,
        vec![vec![JsonValue::String("eu".into()), JsonValue::Int(2)]],
        "alias-qualified WHERE e.metadata['region'] = 'eu' must filter on metadata Map"
    );

    // Positive control: POPULATE over existing custom rows matches live ingest.
    db.query(
        "CREATE MATERIALIZED VIEW mv_meta_pop TO mv_meta_pop_t POPULATE AS \
         SELECT e.metadata['region'] AS r, countState() AS c FROM ev_maps AS e GROUP BY r",
    )
    .expect("create mv_meta_pop");
    let got_pop = db
        .query("SELECT r, countMerge(c) FROM mv_meta_pop_t GROUP BY r ORDER BY r")
        .expect("query mv_meta_pop_t")
        .rows;
    assert_eq!(got_pop, expected_regions, "POPULATE must match live ingest");

    // Positive control: spans MV using arrayElement(metadata, 'env') keeps reading span attributes.
    let mut sp = make_span(10, "gpt-4", "core", 1_700_000_000_000_000_010);
    sp.input_tokens = 10;
    sp.cost_usd = 1.0;
    sp.attributes
        .insert("env".to_string(), JsonValue::String("prod".into()));
    db.query(
        "CREATE MATERIALIZED VIEW mv_span_meta TO mv_span_meta_t AS \
         SELECT arrayElement(metadata, 'env') AS env, countState() AS c FROM spans GROUP BY env",
    )
    .expect("create mv_span_meta");
    db.ingest_spans(vec![sp]).expect("ingest span");
    let got_span = db
        .query("SELECT env, countMerge(c) FROM mv_span_meta_t GROUP BY env ORDER BY env")
        .expect("query mv_span_meta_t")
        .rows;
    assert_eq!(
        got_span,
        vec![vec![JsonValue::String("prod".into()), JsonValue::Int(1)]],
        "span MV must keep reading span attributes"
    );
}
