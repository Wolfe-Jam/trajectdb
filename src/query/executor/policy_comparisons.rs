//! Synthetic predicate tests. These use no database, accounts or transport.
use super::*;
use crate::query::parser::parse_query;
use crate::storage::attr_store::{DecodedAttrColRepr, DecodedAttrColumn};

fn policy(col: &str, text: &str) -> RlsPolicy {
    RlsPolicy {
        policy_name: "sample".into(),
        table_name: "spans".into(),
        role_name: "sample".into(),
        filter_column: col.into(),
        filter_value: text.into(),
        created_ns: 0,
    }
}

fn selector(sql: &str) -> SelectStmt {
    let Statement::Select(stmt) = parse_query(sql).unwrap() else {
        panic!("expected SELECT");
    };
    stmt
}

#[test]
fn tra226_policy_text_uses_canonical_integer_spelling() {
    let col = DecodedAttrColumn {
        repr: DecodedAttrColRepr::Ints {
            row_ids: vec![0, 1, 2],
            vals: vec![-12, 0, 12],
        },
    };
    for (text, bits) in [
        ("-12", 1),
        ("0", 2),
        ("12", 4),
        ("012", 0),
        ("+12", 0),
        ("-0", 0),
    ] {
        let mut mask = [0];
        col.eval_str_cmp_mask(text, true, 3, &mut mask);
        assert_eq!(mask[0], bits, "{text}");
    }
}

#[test]
fn tra226_entity_aggregate_uses_text_and_query_uses_numeric_coercion() {
    let values = [
        JsonValue::String("012".into()),
        JsonValue::String("12".into()),
        JsonValue::Int(12),
        JsonValue::Float(12.0),
    ];
    let samples: Vec<_> = values
        .into_iter()
        .map(|value| {
            let mut span = Span {
                trace_id: TraceId([1; 16]),
                user_id: "sample".into(),
                conversation_id: "sample".into(),
                start_ns: 1_700_000_000_000_000_000,
                end_ns: 1_700_000_000_000_001_000,
                ..Span::default()
            };
            span.attributes.insert("project_id".into(), value);
            Arc::new(span)
        })
        .collect();
    let ctx = EvalContext::default();
    let qctx = QueryExecutionContext::default();
    let policies = [policy("project_id", "012")];
    for table in ["traces", "users", "conversations"] {
        let stmt = selector(&format!("SELECT span_count FROM {table}"));
        let plan = build_select_plan(&stmt, &[], true, true);
        let result = try_vectorized_entity_rollup(
            &stmt,
            &[],
            &samples,
            None,
            &policies,
            &[],
            table,
            &ctx,
            &plan,
            Instant::now(),
            &qctx,
            None,
            false,
        )
        .unwrap()
        .expect("entity aggregation plan");
        assert_eq!(result.rows, [vec![JsonValue::Int(1)]], "{table}");
    }
    for column in ["project_id", "attributes.project_id"] {
        let query = selector(&format!("SELECT 1 FROM spans WHERE {column} = '012'"));
        let matched = |context| {
            let pred = compile_vec_pred(
                query.where_clause.as_ref().unwrap(),
                &mut Vec::new(),
                context,
            )
            .expect("compiled attribute comparison");
            samples
                .iter()
                .map(|sp| eval_vec_pred_span(&pred, sp))
                .collect::<Vec<_>>()
        };
        assert_eq!(matched(None), [true, false, false, false], "{column}");
        assert_eq!(matched(Some(&ctx)), [true, false, true, true], "{column}");
    }
}

#[test]
fn tra226_predicate_order_skips_user_terms_until_visible() {
    let user = selector("SELECT 1 FROM spans WHERE name > 10")
        .where_clause
        .unwrap();
    let policies = [policy("environment", "sample"), policy("model", "example")];
    let mut attrs = Vec::new();
    let injected = policy_first_where(&policies, Some(user.clone()), &mut attrs).unwrap();
    assert_eq!(attrs, ["environment"]);

    for prefilter in [true, false] {
        let mut row = RowMap::from([
            ("environment".into(), JsonValue::Null),
            ("model".into(), JsonValue::String("example".into())),
            ("name".into(), JsonValue::String("label".into())),
        ]);
        let ctx = EvalContext::default();
        let matches = |row: &RowMap| {
            if prefilter {
                visible_and_matches(row, &policies, &[&user], &ctx)
            } else {
                eval_bool(&injected, row, &ctx)
            }
        };
        assert!(!matches(&row));
        assert!(ctx.take_eval_error().is_none());
        row.insert("environment".into(), JsonValue::String("sample".into()));
        row.insert("model".into(), JsonValue::String("unselected".into()));
        assert!(!matches(&row));
        assert!(ctx.take_eval_error().is_none());

        // The same conversion must still report the numeric SQL error for
        // rows that pass the mandatory predicate.
        row.insert("model".into(), JsonValue::String("example".into()));
        assert!(!matches(&row));
        assert!(ctx.take_eval_error().unwrap().to_string().contains("22P02"));
        row.insert("name".into(), JsonValue::String("11".into()));
        assert!(matches(&row));
        assert!(ctx.take_eval_error().is_none());
    }
}

#[test]
fn tra226_policy_text_matches_row_spelling_in_typed_columns() {
    for repr in [
        DecodedAttrColRepr::Floats {
            row_ids: vec![0, 1],
            vals: vec![12.0, 0.5],
        },
        DecodedAttrColRepr::Map(HashMap::from([
            (0, JsonValue::Int(12)),
            (1, JsonValue::String("012".into())),
            (2, JsonValue::Float(12.0)),
        ])),
        DecodedAttrColRepr::DirectStr {
            row_ids: vec![0, 1, 2],
            vals: vec!["12".into(), "012".into(), "12.0".into()],
        },
    ] {
        let col = DecodedAttrColumn { repr };
        for expected in ["12", "012", "12.0", "0.5"] {
            let mut mask = [0];
            col.eval_str_cmp_mask(expected, true, 3, &mut mask);
            for i in 0..3 {
                let reference = col.get_row(i).is_some_and(|v| format_cell(&v) == expected);
                assert_eq!(mask[0] & (1 << i) != 0, reference, "{expected} row {i}");
            }
        }
    }
}

#[test]
fn tra226_policy_attribute_defers_comparison_until_hydrated() {
    let mut span = Span::default();
    let policies = [policy("version", "012")];
    span.attributes
        .insert("version".into(), JsonValue::String("012".into()));
    assert!(!deferred_policy_value(&span, &policies, &[]));
    span.attributes.insert(
        "version".into(),
        JsonValue::String(format!("{}sample", crate::engine::ATTR_CDC_STR_PREFIX)),
    );
    assert!(deferred_policy_value(&span, &policies, &[]));
    let mut ext = BuiltinColumnExtension::new("release_name", CustomColType::String);
    ext.attr_key = "version".into();
    let alias = [policy("release_name", "012")];
    assert!(deferred_policy_value(&span, &alias, &[ext]));
}

#[test]
fn tra226_null_policy_values_fail_closed_for_missing_and_explicit_null() {
    let policies = [policy("project_id", "NULL")];
    let missing = RowMap::from([("model".into(), JsonValue::String("m".into()))]);
    let explicit_null = RowMap::from([("project_id".into(), JsonValue::Null)]);
    let text_null = RowMap::from([(
        "project_id".into(),
        JsonValue::String("NULL".into()),
    )]);

    assert!(!row_satisfies_rls(&missing, &policies));
    assert!(!row_satisfies_rls(&explicit_null, &policies));
    assert!(!row_satisfies_rls(&text_null, &policies));
    assert!(!rls_value_matches(&JsonValue::String("tenant".into()), "NULL"));
    assert!(rls_value_matches(&JsonValue::String("tenant".into()), "tenant"));
}


#[test]
fn span_prefilter_keeps_covers_every_policy_and_lww_rule() {
    let pred_model = selector("SELECT 1 FROM spans WHERE model > 5")
        .where_clause
        .unwrap();

    let mk_span = |model: &str, attrs: &[(&str, &str)]| -> (Span, RowMap) {
        let mut sp = Span {
            trace_id: TraceId([1; 16]),
            span_id: SpanId([1; 8]),
            model: model.into(),
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_000_000_001_000,
            ..Span::default()
        };
        for &(k, v) in attrs {
            sp.attributes.insert(k.into(), JsonValue::String(v.into()));
        }
        let row = span_to_row_with_exts(&sp, &[]);
        (sp, row)
    };

    // Rule 1: empty policy list evaluates pred directly on ctx (records errors on ctx).
    {
        let (sp, row) = mk_span("gpt-4o", &[("project_id", "beta")]);
        let ctx = EvalContext::default();
        let mut probe = None;
        assert!(!span_prefilter_keeps(&sp, &row, &pred_model, &[], &[], false, &ctx, &mut probe));
        assert!(ctx.take_eval_error().unwrap().to_string().contains("22P02"));
        assert!(probe.is_none());
    }

    // Rule 2: pre-existing ctx eval error returns false immediately without running pred.
    {
        let (sp, row) = mk_span("9", &[("project_id", "alpha")]);
        let ctx = EvalContext::default();
        ctx.record_eval_error(DbError::InvalidArgument("prior error".into()));
        let policies = [policy("project_id", "alpha")];
        let mut probe = None;
        assert!(!span_prefilter_keeps(&sp, &row, &pred_model, &policies, &[], false, &ctx, &mut probe));
        assert!(probe.is_none());
        assert_eq!(ctx.take_eval_error().unwrap().to_string(), "Invalid argument: prior error");
    }

    // Rule 4: readable policy false returns false without evaluating pred or allocating probe.
    {
        let (sp, row) = mk_span("gpt-4o", &[("project_id", "beta")]);
        let ctx = EvalContext::default();
        let policies = [policy("project_id", "alpha")];
        let mut probe = None;
        assert!(!span_prefilter_keeps(&sp, &row, &pred_model, &policies, &[], false, &ctx, &mut probe));
        assert!(ctx.take_eval_error().is_none());
        assert!(probe.is_none());
    }

    // Rule 6: readable policy true and !lww_active evaluates on real ctx (no probe needed).
    {
        let (sp_ok, row_ok) = mk_span("7", &[("project_id", "alpha")]);
        let (sp_bad, row_bad) = mk_span("gpt-4o", &[("project_id", "alpha")]);
        let ctx = EvalContext::default();
        let policies = [policy("project_id", "alpha")];
        let mut probe = None;
        assert!(span_prefilter_keeps(&sp_ok, &row_ok, &pred_model, &policies, &[], false, &ctx, &mut probe));
        assert!(ctx.take_eval_error().is_none());
        assert!(probe.is_none());
        assert!(!span_prefilter_keeps(&sp_bad, &row_bad, &pred_model, &policies, &[], false, &ctx, &mut probe));
        assert!(ctx.take_eval_error().unwrap().to_string().contains("22P02"));
        assert!(probe.is_none());
    }

    // Rule 3 + Rule 5a: unread via deferred_policy_value (exact key and extension attr_key).
    {
        let cdc_ref = format!("{}deadbeef", crate::engine::ATTR_CDC_STR_PREFIX);
        let (sp_bad, row_bad) = mk_span("gpt-4o", &[("cohort", &cdc_ref)]);
        let (sp_false, row_false) = mk_span("3", &[("cohort", &cdc_ref)]);
        let ctx = EvalContext::default();
        let policies = [policy("cohort", "alpha")];
        let mut probe = None;
        // Probe error is discarded and span is kept for post-hydration RLS check.
        assert!(span_prefilter_keeps(&sp_bad, &row_bad, &pred_model, &policies, &[], false, &ctx, &mut probe));
        assert!(ctx.take_eval_error().is_none());
        assert!(probe.is_some());
        assert!(!probe.as_ref().unwrap().has_prefilter_probe_error());
        // Non-error false returns false on the reused probe.
        assert!(!span_prefilter_keeps(&sp_false, &row_false, &pred_model, &policies, &[], false, &ctx, &mut probe));
        assert!(ctx.take_eval_error().is_none());

        // Extension alias pointing to deferred attr_key.
        let mut ext = BuiltinColumnExtension::new("release_cohort", CustomColType::String);
        ext.attr_key = "cohort".into();
        let ext_pol = [policy("release_cohort", "alpha")];
        let row_ext = span_to_row_with_exts(&sp_bad, std::slice::from_ref(&ext));
        assert!(span_prefilter_keeps(&sp_bad, &row_ext, &pred_model, &ext_pol, &[ext], false, &ctx, &mut probe));
        assert!(ctx.take_eval_error().is_none());
    }

    // Rule 3 + Rule 5b: unread via core payload column (`output_text`).
    {
        let (sp, row) = mk_span("gpt-4o", &[("project_id", "alpha")]);
        let ctx = EvalContext::default();
        let policies = [policy("output_text", "expected-output")];
        let mut probe = None;
        assert!(span_prefilter_keeps(&sp, &row, &pred_model, &policies, &[], false, &ctx, &mut probe));
        assert!(ctx.take_eval_error().is_none());
        assert!(probe.is_some());
    }

    // Rule 3 + Rule 5c: unread via case-different CDC attribute key (`COHORT` vs `cohort`).
    {
        let cdc_ref = format!("{}cafebabe", crate::engine::ATTR_CDC_JSON_PREFIX);
        let (sp, row) = mk_span("gpt-4o", &[("cohort", &cdc_ref)]);
        let ctx = EvalContext::default();
        let policies = [policy("COHORT", "alpha")];
        let mut probe = None;
        assert!(span_prefilter_keeps(&sp, &row, &pred_model, &policies, &[], false, &ctx, &mut probe));
        assert!(ctx.take_eval_error().is_none());
        assert!(probe.is_some());
    }

    // Rule 4 + Rule 5d: lww_active isolates readable-visible rows in probe while skipping readable-hidden rows.
    {
        let (sp_vis_bad, row_vis_bad) = mk_span("gpt-4o", &[("tenant_id", "a")]);
        let (sp_vis_low, row_vis_low) = mk_span("3", &[("tenant_id", "a")]);
        let (sp_hid_bad, row_hid_bad) = mk_span("gpt-4o", &[("tenant_id", "b")]);
        let ctx = EvalContext::default();
        let policies = [policy("tenant_id", "a")];
        let mut probe = None;
        // Hidden row with readable policy returns false without creating probe.
        assert!(!span_prefilter_keeps(&sp_hid_bad, &row_hid_bad, &pred_model, &policies, &[], true, &ctx, &mut probe));
        assert!(ctx.take_eval_error().is_none());
        assert!(probe.is_none());
        // Visible v1 with non-numeric model keeps via probe without tainting ctx.
        assert!(span_prefilter_keeps(&sp_vis_bad, &row_vis_bad, &pred_model, &policies, &[], true, &ctx, &mut probe));
        assert!(ctx.take_eval_error().is_none());
        assert!(probe.is_some());
        assert!(!probe.as_ref().unwrap().has_prefilter_probe_error());
        // Visible row failing predicate cleanly returns false.
        assert!(!span_prefilter_keeps(&sp_vis_low, &row_vis_low, &pred_model, &policies, &[], true, &ctx, &mut probe));
        assert!(ctx.take_eval_error().is_none());
    }
}
