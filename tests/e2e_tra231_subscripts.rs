//! ClickHouse typed subscript defaults and the nullable span attributes exception.
use std::collections::BTreeMap;
use trajectdb::codec::json::JsonValue::{self, Bool, Float, Int, Null};
use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

fn with_db(test: impl FnOnce(&TrajectDb)) {
    let dir = std::env::temp_dir().join(format!("subscripts-{}", SpanId::new_random().to_hex()));
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    test(&db);
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

/// Like [`with_db`], with the result cache off so a query repeated after a flush runs again.
fn with_uncached_db(test: impl FnOnce(&TrajectDb)) {
    let dir = std::env::temp_dir().join(format!("subscripts-{}", SpanId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    test(&db);
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

fn rows(db: &TrajectDb, sql: &str) -> Vec<Vec<JsonValue>> {
    db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}")).rows
}

fn string(s: &str) -> JsonValue {
    JsonValue::String(s.to_owned())
}

#[test]
fn tra231_computed_subscripts_follow_element_types() {
    with_db(|db| {
        assert_eq!(
            rows(
                db,
                "SELECT map('a','1')['b'],[10,20,30][5],[10,20,30][-5],['x','y'][3]"
            ),
            vec![vec![string(""), Int(0), Int(0), string("")]]
        );
        assert_eq!(
            rows(
                db,
                "SELECT [10,20,30][2], [10,20,30][-1], [1,NULL][5], [false][0], [1,2.5][7], [1,2][NULL], map('a',NULL)['missing']"
            ),
            vec![vec![
                Int(20),
                Int(30),
                Null,
                Bool(false),
                Float(0.),
                Null,
                Null
            ]]
        );
        assert_eq!(
            rows(
                db,
                "SELECT arrayElement(CAST([] AS Array(Int64)),5), CAST(map() AS Map(String, String))['k'], mapFromArrays(['a'],[10])['b']"
            ),
            vec![vec![Int(0), string(""), Int(0)]]
        );
    });
}

#[test]
fn tra231_empty_typed_collections_before_and_after_flush() {
    with_db(|db| {
        db.query("CREATE TABLE billing (id UInt64, meta Map(String,String), m Map(String, Int64), n Map(String, Nullable(String)), a Array(Bool), s Array(String), nums Array(Float64), nullable_arr Array(Nullable(Int64)), nested Array(Array(Int64)), objs Array(Map(String,String))) ENGINE = MergeTree ORDER BY id").unwrap();
        db.query("INSERT INTO billing VALUES (1,map('tier','enterprise'),map('k',12),map('k','v'),[true],['str'],[0.5],[1],[[1]],[map('k','v')]),(2,map(),map(),map(),[],[],[],[],[[]],[map()])").unwrap();
        for flush in [false, true] {
            if flush {
                db.custom_tables().flush_table("billing").unwrap();
            }
            for filter in [
                "meta['tier'] != 'enterprise'",
                "meta['tier'] = ''",
                "meta['tier'] NOT IN ('enterprise')",
                "meta['tier'] = 'enterprise'",
                "m['k'] = 0",
                "n['k'] IS NULL",
                "a[1] = false",
            ] {
                let sql = format!("SELECT count() FROM billing WHERE {filter}");
                assert_eq!(rows(db, &sql), vec![vec![Int(1)]], "{sql} flushed={flush}");
            }
            assert_eq!(
                rows(
                    db,
                    "SELECT meta['tier'] AS tier, count() AS c FROM billing GROUP BY tier ORDER BY tier"
                ),
                vec![vec![string(""), Int(1)], vec![string("enterprise"), Int(1)]]
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT mapContains(meta,'tier') FROM billing ORDER BY id"
                ),
                vec![vec![Bool(true)], vec![Bool(false)]]
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT b.m['k'], b.n['k'], b.a[1], b.s[-1], b.nums[10], b.nullable_arr[1], b.nested[3], b.objs[4], b.nested[1][5], b.objs[1]['missing'] FROM billing AS b WHERE b.id=2"
                ),
                vec![vec![
                    Int(0),
                    Null,
                    Bool(false),
                    string(""),
                    Float(0.),
                    Null,
                    JsonValue::Array(vec![]),
                    JsonValue::Object(BTreeMap::new()),
                    Int(0),
                    string(""),
                ]]
            );
            assert_eq!(
                rows(db, "SELECT count() FROM billing WHERE NULL != 'a'"),
                vec![vec![Int(0)]]
            );
        }
        // Verify UPDATE and DELETE predicates also resolve declared map defaults.
        db.query("CREATE TABLE billing_dml (id UInt64, tag String, meta Map(String, String)) ENGINE = MergeTree ORDER BY id").unwrap();
        db.query("INSERT INTO billing_dml VALUES (1, 'keep', map('tier', 'enterprise')), (2, 'old', map())").unwrap();
        db.query("UPDATE billing_dml SET tag = 'defaulted' WHERE meta['tier'] != 'enterprise'").unwrap();
        assert_eq!(
            rows(db, "SELECT id, tag FROM billing_dml ORDER BY id"),
            vec![
                vec![Int(1), string("keep")],
                vec![Int(2), string("defaulted")],
            ]
        );
        db.query("DELETE FROM billing_dml WHERE meta['tier'] = ''").unwrap();
        assert_eq!(
            rows(db, "SELECT id FROM billing_dml ORDER BY id"),
            vec![vec![Int(1)]]
        );
    });
}

#[test]
fn tra231_span_attributes_are_explicitly_nullable() {
    with_db(|db| {
        for table in ["spans", "traces"] {
            let description = rows(db, &format!("DESCRIBE TABLE {table}"));
            let attrs = description
                .iter()
                .find(|r| r[0].as_str() == Some("attributes"))
                .unwrap();
            assert_eq!(attrs[1], string("Map(String, Nullable(String))"));
        }
        db.ingest_span(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "test".into(),
            start_ns: 1700000000000000000,
            end_ns: 1700000000000000001,
            ..Span::default()
        })
        .unwrap();
        for flush in [false, true] {
            if flush {
                db.flush().unwrap();
            }
            assert_eq!(
                rows(
                    db,
                    "SELECT attributes['absent_key'],attrs_string['absent_key'],attrs_number['absent_key'],attrs_bool['absent_key'] FROM spans"
                ),
                vec![vec![Null, Null, Null, Null]]
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT count() FROM spans WHERE attributes['absent_key'] IS NULL"
                ),
                vec![vec![Int(1)]]
            );
        }
    });
}

#[test]
fn tra231_derived_table_cte_and_view_preserve_declared_subscript_types() {
    with_uncached_db(|db| {
        db.query("CREATE TABLE billing (id UInt64, meta Map(String,String), n Map(String, Nullable(String))) ENGINE = MergeTree ORDER BY id").unwrap();
        db.query("INSERT INTO billing VALUES (1, map('tier','enterprise'), map('k','v')), (2, map(), map('other','nonnull'))").unwrap();
        db.query("CREATE VIEW v_billing AS SELECT * FROM billing").unwrap();

        // Each query runs before and after the table is flushed.
        for flush in [false, true] {
            if flush {
                db.custom_tables().flush_table("billing").unwrap();
            }
            for sql in [
                "SELECT count() FROM (SELECT * FROM billing) WHERE meta['tier'] = ''",
                "WITH b AS (SELECT * FROM billing) SELECT count() FROM b WHERE meta['tier'] = ''",
                "SELECT count() FROM v_billing WHERE meta['tier'] = ''",
                "SELECT count() FROM (SELECT * FROM billing LIMIT 10) WHERE meta['tier'] = ''",
            ] {
                assert_eq!(rows(db, sql), vec![vec![Int(1)]], "{sql} flushed={flush}");
            }

            // Map(String, Nullable(String)) missing key MUST return NULL (not '') even when the
            // row contains other non-null values in the same map, through derived table, CTE,
            // and view.
            for sql in [
                "SELECT n['missing'] FROM (SELECT * FROM billing) WHERE id = 2",
                "WITH b AS (SELECT * FROM billing) SELECT n['missing'] FROM b WHERE id = 2",
                "SELECT n['missing'] FROM v_billing WHERE id = 2",
            ] {
                assert_eq!(rows(db, sql), vec![vec![Null]], "{sql} flushed={flush}");
            }
        }
    });
}

/// The right side of a JOIN keeps its declared subscript types when it is a derived table, a
/// CTE or a view, and in RIGHT and FULL joins to a custom table. `accounts` has no `meta` or
/// `n` column, so the bare-name fallback cannot supply the type from the left side.
#[test]
fn tra231_join_right_side_preserves_declared_subscript_types() {
    with_uncached_db(|db| {
        db.query("CREATE TABLE billing (id UInt64, meta Map(String,String), n Map(String, Nullable(String))) ENGINE = MergeTree ORDER BY id").unwrap();
        db.query("INSERT INTO billing VALUES (1, map('tier','enterprise'), map('k','v')), (2, map(), map('other','nonnull'))").unwrap();
        db.query("CREATE TABLE accounts (id UInt64, label String) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO accounts VALUES (1, 'one'), (2, 'two')").unwrap();
        db.query("CREATE VIEW v_billing AS SELECT * FROM billing").unwrap();

        // (WITH clause, right side) pairs.
        let right_sides = [
            ("", "JOIN (SELECT * FROM billing) AS b ON a.id = b.id"),
            ("", "LEFT JOIN (SELECT * FROM billing) AS b ON a.id = b.id"),
            ("WITH bc AS (SELECT * FROM billing) ", "JOIN bc AS b ON a.id = b.id"),
            ("", "JOIN v_billing AS b ON a.id = b.id"),
            ("", "RIGHT JOIN billing AS b ON a.id = b.id"),
            ("", "FULL OUTER JOIN billing AS b ON a.id = b.id"),
        ];
        for flush in [false, true] {
            if flush {
                db.custom_tables().flush_table("billing").unwrap();
                db.custom_tables().flush_table("accounts").unwrap();
            }
            for (with, join) in right_sides {
                let sql = format!(
                    "{with}SELECT b.id, b.meta['tier'], b.n['missing'] FROM accounts AS a {join} ORDER BY b.id"
                );
                assert_eq!(
                    rows(db, &sql),
                    vec![
                        vec![Int(1), string("enterprise"), Null],
                        vec![Int(2), string(""), Null],
                    ],
                    "{sql} flushed={flush}"
                );
                let sql = format!(
                    "{with}SELECT count() FROM accounts AS a {join} WHERE b.meta['tier'] = ''"
                );
                assert_eq!(rows(db, &sql), vec![vec![Int(1)]], "{sql} flushed={flush}");
            }
        }
    });
}

/// Column names the parser also reads as the span `attributes` map.
const SPAN_MAP_NAMES: [&str; 5] = [
    "attributes",
    "attributes_extra",
    "attrs_string",
    "attrs_number",
    "attrs_bool",
];

/// Create `ms_<name>` with a `Map(String, String)` column and `mi_<name>` with a
/// `Map(String, Int64)` column named `name`. Unless `name` is `attributes`, both tables also
/// have an `attributes` column with other values for the same keys, so a subscript that reads
/// that column instead of its own gives a different result.
fn create_span_named_map_tables(db: &TrajectDb, name: &str) -> (String, String) {
    let other_col = if name == "attributes" {
        ""
    } else {
        ", attributes Map(String, String)"
    };
    let other = |value: &str| {
        if name == "attributes" {
            String::new()
        } else {
            format!(", {value}")
        }
    };
    let ms = format!("ms_{name}");
    let mi = format!("mi_{name}");
    db.query(&format!(
        "CREATE TABLE {ms} (id UInt64, tag String, {name} Map(String, String){other_col}) ENGINE = MergeTree ORDER BY id"
    ))
    .unwrap();
    db.query(&format!(
        "INSERT INTO {ms} VALUES (1, 'keep', map('tier', 'gold'){}), (2, 'keep', map('other', 'x'){})",
        other("map('tier', 'other')"),
        other("map('tier', 'other')")
    ))
    .unwrap();
    db.query(&format!(
        "CREATE TABLE {mi} (id UInt64, tag String, {name} Map(String, Int64){other_col}) ENGINE = MergeTree ORDER BY id"
    ))
    .unwrap();
    db.query(&format!(
        "INSERT INTO {mi} VALUES (1, 'keep', map('n', 5){}), (2, 'keep', map('m', 1){})",
        other("map('n', '9')"),
        other("map('n', '9')")
    ))
    .unwrap();
    (ms, mi)
}

/// A custom `Map` column named like a span attribute map reads its own values through a
/// subscript, and a missing key returns the declared value type's default (`''` or `0`), as for
/// any other `Map` column. This holds for `!=`, `NOT IN`, `= ''` and `GROUP BY`, through a
/// derived table, a CTE, a view and a qualified `JOIN` side, before and after a flush.
#[test]
fn span_named_custom_maps_read_their_own_column_with_declared_defaults() {
    with_uncached_db(|db| {
        db.query("CREATE TABLE accounts (id UInt64, label String) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO accounts VALUES (1, 'one'), (2, 'two')").unwrap();
        for name in SPAN_MAP_NAMES {
            let (ms, mi) = create_span_named_map_tables(db, name);
            db.query(&format!("CREATE VIEW v_{ms} AS SELECT * FROM {ms}")).unwrap();
            db.query(&format!("CREATE VIEW v_{mi} AS SELECT * FROM {mi}")).unwrap();
            for flush in [false, true] {
                if flush {
                    db.custom_tables().flush_table(&ms).unwrap();
                    db.custom_tables().flush_table(&mi).unwrap();
                }
                let sql = format!("SELECT id, {name}['tier'] FROM {ms} ORDER BY id");
                assert_eq!(
                    rows(db, &sql),
                    vec![vec![Int(1), string("gold")], vec![Int(2), string("")]],
                    "{sql} flushed={flush}"
                );
                // `mapContains` reads the column it names, as on any other `Map` column. The
                // sibling `attributes` column holds `tier` on both rows.
                for sql in [
                    format!("SELECT id, mapContains({name}, 'tier') FROM {ms} ORDER BY id"),
                    format!(
                        "SELECT id, mapContains({name}, 'tier') FROM (SELECT * FROM {ms}) ORDER BY id"
                    ),
                    format!(
                        "WITH b AS (SELECT * FROM {ms}) SELECT id, mapContains({name}, 'tier') FROM b ORDER BY id"
                    ),
                    format!("SELECT id, mapContains({name}, 'tier') FROM v_{ms} ORDER BY id"),
                    format!(
                        "SELECT b.id, mapContains(b.{name}, 'tier') FROM accounts AS a JOIN {ms} AS b ON a.id = b.id ORDER BY b.id"
                    ),
                ] {
                    assert_eq!(
                        rows(db, &sql),
                        vec![vec![Int(1), Bool(true)], vec![Int(2), Bool(false)]],
                        "{sql} flushed={flush}"
                    );
                }
                for sql in [
                    format!("SELECT count() FROM {ms} WHERE mapContains({name}, 'tier')"),
                    format!("SELECT count() FROM {ms} WHERE NOT mapContains({name}, 'tier')"),
                ] {
                    assert_eq!(rows(db, &sql), vec![vec![Int(1)]], "{sql} flushed={flush}");
                }
                // The subscript is not `mapContains`: a missing key reads '', which is not NULL.
                let sql = format!("SELECT count() FROM {ms} WHERE {name}['tier'] IS NOT NULL");
                assert_eq!(rows(db, &sql), vec![vec![Int(2)]], "{sql} flushed={flush}");
                // `mapKeys` and `mapValues` read the column they name too.
                let sql =
                    format!("SELECT id, mapKeys({name}), mapValues({name}) FROM {ms} ORDER BY id");
                assert_eq!(
                    rows(db, &sql),
                    vec![
                        vec![
                            Int(1),
                            JsonValue::Array(vec![string("tier")]),
                            JsonValue::Array(vec![string("gold")])
                        ],
                        vec![
                            Int(2),
                            JsonValue::Array(vec![string("other")]),
                            JsonValue::Array(vec![string("x")])
                        ],
                    ],
                    "{sql} flushed={flush}"
                );
                for filter in [
                    format!("{name}['tier'] != 'gold'"),
                    format!("{name}['tier'] NOT IN ('gold')"),
                    format!("{name}['tier'] = ''"),
                ] {
                    for sql in [
                        format!("SELECT count() FROM {ms} WHERE {filter}"),
                        format!("SELECT count() FROM (SELECT * FROM {ms}) WHERE {filter}"),
                        format!("WITH b AS (SELECT * FROM {ms}) SELECT count() FROM b WHERE {filter}"),
                        format!("SELECT count() FROM v_{ms} WHERE {filter}"),
                    ] {
                        assert_eq!(rows(db, &sql), vec![vec![Int(1)]], "{sql} flushed={flush}");
                    }
                }
                let sql = format!(
                    "SELECT {name}['tier'] AS tier, count() AS c FROM {ms} GROUP BY tier ORDER BY tier"
                );
                assert_eq!(
                    rows(db, &sql),
                    vec![vec![string(""), Int(1)], vec![string("gold"), Int(1)]],
                    "{sql} flushed={flush}"
                );
                let sql = format!(
                    "SELECT b.id, b.{name}['tier'] FROM accounts AS a JOIN {ms} AS b ON a.id = b.id ORDER BY b.id"
                );
                assert_eq!(
                    rows(db, &sql),
                    vec![vec![Int(1), string("gold")], vec![Int(2), string("")]],
                    "{sql} flushed={flush}"
                );
                let sql = format!("SELECT id, {name}['n'] FROM {mi} ORDER BY id");
                assert_eq!(
                    rows(db, &sql),
                    vec![vec![Int(1), Int(5)], vec![Int(2), Int(0)]],
                    "{sql} flushed={flush}"
                );
                let sql = format!("SELECT count() FROM {mi} WHERE {name}['n'] = 0");
                assert_eq!(rows(db, &sql), vec![vec![Int(1)]], "{sql} flushed={flush}");

                // The full matrix for both value types: filters and GROUP BY through the table,
                // a derived table, a CTE and a view, and a JOIN whose right side is the table, a
                // derived table, a CTE or a view.
                for (table, key, present, default, lit_present, lit_default) in [
                    (&ms, "tier", string("gold"), string(""), "'gold'", "''"),
                    (&mi, "n", Int(5), Int(0), "5", "0"),
                ] {
                    for filter in [
                        format!("{name}['{key}'] != {lit_present}"),
                        format!("{name}['{key}'] NOT IN ({lit_present})"),
                        format!("{name}['{key}'] = {lit_default}"),
                    ] {
                        for sql in [
                            format!("SELECT count() FROM {table} WHERE {filter}"),
                            format!("SELECT count() FROM (SELECT * FROM {table}) WHERE {filter}"),
                            format!(
                                "WITH b AS (SELECT * FROM {table}) SELECT count() FROM b WHERE {filter}"
                            ),
                            format!("SELECT count() FROM v_{table} WHERE {filter}"),
                        ] {
                            assert_eq!(rows(db, &sql), vec![vec![Int(1)]], "{sql} flushed={flush}");
                        }
                    }
                    for source in [
                        table.to_string(),
                        format!("(SELECT * FROM {table})"),
                        format!("v_{table}"),
                    ] {
                        let sql = format!(
                            "SELECT {name}['{key}'] AS v, count() AS c FROM {source} GROUP BY v ORDER BY v"
                        );
                        assert_eq!(
                            rows(db, &sql),
                            vec![
                                vec![default.clone(), Int(1)],
                                vec![present.clone(), Int(1)]
                            ],
                            "{sql} flushed={flush}"
                        );
                    }
                    for (with, join) in [
                        (String::new(), format!("JOIN {table} AS b ON a.id = b.id")),
                        (
                            String::new(),
                            format!("JOIN (SELECT * FROM {table}) AS b ON a.id = b.id"),
                        ),
                        (
                            format!("WITH bc AS (SELECT * FROM {table}) "),
                            "JOIN bc AS b ON a.id = b.id".to_string(),
                        ),
                        (String::new(), format!("JOIN v_{table} AS b ON a.id = b.id")),
                    ] {
                        let sql = format!(
                            "{with}SELECT b.id, b.{name}['{key}'] FROM accounts AS a {join} ORDER BY b.id"
                        );
                        assert_eq!(
                            rows(db, &sql),
                            vec![
                                vec![Int(1), present.clone()],
                                vec![Int(2), default.clone()]
                            ],
                            "{sql} flushed={flush}"
                        );
                    }
                }
            }
        }
    });
}

/// `mapContains` with a key that is not a string literal, here a column, on a custom `Map`
/// column named like a span attribute map reads that column too: in a projection, a filter, a
/// derived table, a qualified `JOIN` side and an `UPDATE` predicate, before and after a flush.
/// Unless the column is `attributes`, the table also has an `attributes` column that holds the
/// key on both rows, so a call that reads it instead gives a different result.
#[test]
fn span_named_custom_maps_bind_map_contains_with_a_column_key() {
    with_uncached_db(|db| {
        db.query("CREATE TABLE accounts (id UInt64, label String) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO accounts VALUES (1, 'one'), (2, 'two')").unwrap();
        for name in SPAN_MAP_NAMES {
            let (other_col, other) = if name == "attributes" {
                ("", "")
            } else {
                (", attributes Map(String, String)", ", map('tier', 'other')")
            };
            let t = format!("mk_{name}");
            db.query(&format!(
                "CREATE TABLE {t} (id UInt64, k String, tag String, {name} Map(String, String){other_col}) ENGINE = MergeTree ORDER BY id"
            ))
            .unwrap();
            db.query(&format!(
                "INSERT INTO {t} VALUES (1, 'tier', 'keep', map('tier', 'gold'){other}), (2, 'tier', 'keep', map('other', 'x'){other})"
            ))
            .unwrap();
            for flush in [false, true] {
                if flush {
                    db.custom_tables().flush_table(&t).unwrap();
                }
                for sql in [
                    format!("SELECT id, mapContains({name}, k) FROM {t} ORDER BY id"),
                    format!(
                        "SELECT id, mapContains({name}, k) FROM (SELECT * FROM {t}) ORDER BY id"
                    ),
                    format!(
                        "SELECT b.id, mapContains(b.{name}, b.k) FROM accounts AS a JOIN {t} AS b ON a.id = b.id ORDER BY b.id"
                    ),
                ] {
                    assert_eq!(
                        rows(db, &sql),
                        vec![vec![Int(1), Bool(true)], vec![Int(2), Bool(false)]],
                        "{sql} flushed={flush}"
                    );
                }
                let sql = format!("SELECT id FROM {t} WHERE mapContains({name}, k)");
                assert_eq!(rows(db, &sql), vec![vec![Int(1)]], "{sql} flushed={flush}");
                let sql = format!("SELECT id FROM {t} WHERE NOT mapContains({name}, k)");
                assert_eq!(rows(db, &sql), vec![vec![Int(2)]], "{sql} flushed={flush}");
            }
            db.query(&format!("UPDATE {t} SET tag = 'missing' WHERE NOT mapContains({name}, k)"))
                .unwrap();
            assert_eq!(
                rows(db, &format!("SELECT id, tag FROM {t} ORDER BY id")),
                vec![vec![Int(1), string("keep")], vec![Int(2), string("missing")]],
                "{name}: UPDATE"
            );
        }
    });
}

/// A bound `mapContains`, `mapKeys` or `mapValues` call on a custom `Map` column named like a
/// span attribute map gets the same default column label as the same call on any other `Map`
/// column, not the executor's internal function name.
#[test]
fn span_named_custom_map_functions_keep_their_public_labels() {
    with_db(|db| {
        db.query(
            "CREATE TABLE lbl (id UInt64, k String, attrs_string Map(String, String), plain Map(String, String)) ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        db.query("INSERT INTO lbl VALUES (1, 'tier', map('tier', 'gold'), map('tier', 'gold'))")
            .unwrap();
        let columns = |sql: &str| {
            db.query(sql)
                .unwrap_or_else(|e| panic!("{sql}: {e}"))
                .columns
        };
        for call in [
            "mapContains({m}, 'tier')",
            "mapContains({m}, k)",
            "mapKeys({m})",
            "mapValues({m})",
        ] {
            let labels = |m: &str| columns(&format!("SELECT {} FROM lbl", call.replace("{m}", m)));
            let bound = labels("attrs_string");
            let plain: Vec<String> = labels("plain")
                .iter()
                .map(|c| c.replace("plain", "attrs_string"))
                .collect();
            assert_eq!(bound, plain, "{call}");
            assert!(!bound.iter().any(|c| c.contains("_COLUMN")), "{call}: {bound:?}");
        }
    });
}

/// `UPDATE`, `DELETE`, `ALTER TABLE ... UPDATE` and `ALTER TABLE ... DELETE` predicates on a
/// custom `Map` column named like a span attribute map read that column, with the declared
/// default for a missing key. Each statement runs on unflushed rows and, in a second store, on
/// rows flushed to segments first.
#[test]
fn span_named_custom_maps_bind_in_update_and_delete_predicates() {
    for flush in [false, true] {
        with_uncached_db(|db| span_named_dml_predicates_bind(db, flush));
    }
}

fn span_named_dml_predicates_bind(db: &TrajectDb, flush: bool) {
    {
        for name in SPAN_MAP_NAMES {
            let (ms, mi) = create_span_named_map_tables(db, name);
            if flush {
                db.custom_tables().flush_table(&ms).unwrap();
                db.custom_tables().flush_table(&mi).unwrap();
            }
            db.query(&format!(
                "UPDATE {ms} SET tag = 'defaulted' WHERE {name}['tier'] = ''"
            ))
            .unwrap();
            assert_eq!(
                rows(db, &format!("SELECT id, tag FROM {ms} ORDER BY id")),
                vec![vec![Int(1), string("keep")], vec![Int(2), string("defaulted")]],
                "{name} flushed={flush}: UPDATE"
            );
            db.query(&format!("DELETE FROM {ms} WHERE {name}['tier'] != 'gold'"))
                .unwrap();
            assert_eq!(
                rows(db, &format!("SELECT id FROM {ms} ORDER BY id")),
                vec![vec![Int(1)]],
                "{name} flushed={flush}: DELETE"
            );
            db.query(&format!(
                "ALTER TABLE {mi} UPDATE tag = 'zero' WHERE {name}['n'] = 0"
            ))
            .unwrap();
            assert_eq!(
                rows(db, &format!("SELECT id, tag FROM {mi} ORDER BY id")),
                vec![vec![Int(1), string("keep")], vec![Int(2), string("zero")]],
                "{name} flushed={flush}: ALTER TABLE ... UPDATE"
            );
            db.query(&format!("ALTER TABLE {mi} DELETE WHERE {name}['n'] = 5"))
                .unwrap();
            assert_eq!(
                rows(db, &format!("SELECT id FROM {mi} ORDER BY id")),
                vec![vec![Int(2)]],
                "{name} flushed={flush}: ALTER TABLE ... DELETE"
            );
        }
    }
}

/// `ALTER TABLE ... UPDATE` and `ALTER TABLE ... DELETE` predicates on ordinary `Map` columns
/// (not named like a span attribute map) also return the declared value type's default for a
/// missing key, before and after a flush.
#[test]
fn ordinary_map_alter_predicates_use_declared_defaults() {
    for flush in [false, true] {
        with_uncached_db(|db| {
            db.query("CREATE TABLE billing_alter (id UInt64, tag String, meta Map(String, String), m Map(String, Int64)) ENGINE = MergeTree ORDER BY id").unwrap();
            db.query("INSERT INTO billing_alter VALUES (1, 'keep', map('k', 'v'), map('n', 5)), (2, 'keep', map(), map()), (3, 'keep', map('k', 'w'), map('n', 7))").unwrap();
            if flush {
                db.custom_tables().flush_table("billing_alter").unwrap();
            }
            db.query("ALTER TABLE billing_alter UPDATE tag = 'zero' WHERE m['n'] = 0")
                .unwrap();
            assert_eq!(
                rows(db, "SELECT id, tag FROM billing_alter ORDER BY id"),
                vec![
                    vec![Int(1), string("keep")],
                    vec![Int(2), string("zero")],
                    vec![Int(3), string("keep")],
                ],
                "flushed={flush}: ALTER TABLE ... UPDATE"
            );
            db.query("ALTER TABLE billing_alter DELETE WHERE meta['k'] = ''")
                .unwrap();
            assert_eq!(
                rows(db, "SELECT id FROM billing_alter ORDER BY id"),
                vec![vec![Int(1)], vec![Int(3)]],
                "flushed={flush}: ALTER TABLE ... DELETE"
            );
        });
    }
}

/// Statements run as schema migrations apply the way a replicated log entry does, so there a
/// subscript on a span-named custom `Map` column keeps the span lookup and reads the table's
/// `attributes` column. The same `UPDATE` sent as a query reads the column it names. This pins
/// the exception listed in the `Map` section of docs/reference/data-types.md.
#[test]
fn span_named_subscripts_in_migrations_keep_the_span_lookup() {
    with_uncached_db(|db| {
        let (ms, _) = create_span_named_map_tables(db, "attrs_string");
        let update =
            format!("UPDATE {ms} SET tag = 'changed' WHERE attrs_string['tier'] = 'other'");
        db.query(&update).unwrap();
        assert_eq!(
            rows(db, &format!("SELECT id, tag FROM {ms} ORDER BY id")),
            vec![vec![Int(1), string("keep")], vec![Int(2), string("keep")]],
            "a query reads attrs_string, where no row has tier = 'other'"
        );
        let mig_dir = std::env::temp_dir().join(format!(
            "subscripts-migrations-{}",
            SpanId::new_random().to_hex()
        ));
        std::fs::create_dir_all(&mig_dir).unwrap();
        std::fs::write(mig_dir.join("0001_update.sql"), format!("{update};\n")).unwrap();
        db.apply_migrations_dir(&mig_dir, None).unwrap();
        assert_eq!(
            rows(db, &format!("SELECT id, tag FROM {ms} ORDER BY id")),
            vec![vec![Int(1), string("changed")], vec![Int(2), string("changed")]],
            "a migration reads the attributes column, where every row has tier = 'other'"
        );
        let _ = std::fs::remove_dir_all(mig_dir);
    });
}

/// The span tables keep the span attribute lookup next to a custom table: an unqualified
/// subscript in a `spans` query still returns `NULL` for a missing key.
#[test]
fn span_named_subscripts_on_spans_stay_nullable_next_to_custom_maps() {
    with_uncached_db(|db| {
        db.query(
            "CREATE TABLE ms_spans_neighbour (id UInt64, attrs_string Map(String, String)) ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        db.query("INSERT INTO ms_spans_neighbour VALUES (1, map('k', 'v'))").unwrap();
        db.ingest_span(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "test".into(),
            start_ns: 1700000000000000000,
            end_ns: 1700000000000000001,
            attributes: BTreeMap::from([("present_key".to_string(), string("v"))]),
            ..Span::default()
        })
        .unwrap();
        for flush in [false, true] {
            if flush {
                db.flush().unwrap();
            }
            // `mapContains` on `spans` stays the span attribute lookup.
            for (key, want) in [("absent_key", 0), ("present_key", 1)] {
                let sql =
                    format!("SELECT count() FROM spans WHERE mapContains(attrs_string, '{key}')");
                assert_eq!(rows(db, &sql), vec![vec![Int(want)]], "{sql} flushed={flush}");
            }
            assert_eq!(
                rows(
                    db,
                    "SELECT attributes['absent_key'], attrs_string['absent_key'] FROM spans"
                ),
                vec![vec![Null, Null]],
                "flushed={flush}"
            );
            assert_eq!(
                rows(db, "SELECT count() FROM spans WHERE attrs_string['absent_key'] IS NULL"),
                vec![vec![Int(1)]],
                "flushed={flush}"
            );
        }
    });
}

#[test]
fn derived_table_json_path_and_dotted_column_merge_parity() {
    with_uncached_db(|db| {
        db.query("CREATE TABLE ev_json_merge (id Int64, payload JSON) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query(
            r#"INSERT INTO ev_json_merge VALUES (1, '{"name":"outer","user":{"name":"ann"}}')"#,
        )
        .unwrap();

        // Case 1: JSON path over a derived column that is itself a JSON extract expression.
        let q1 = "SELECT u->'name' FROM (SELECT payload->'user' AS u FROM ev_json_merge) s";
        let q1_lim =
            "SELECT u->'name' FROM (SELECT payload->'user' AS u FROM ev_json_merge LIMIT 100) s";
        assert_eq!(rows(db, q1_lim), vec![vec![string("ann")]], "positive control q1");
        assert_eq!(rows(db, q1), vec![vec![string("ann")]], "q1 must match unmerged subquery");

        // Case 2: derived alias shadows physical column name.
        let q2 =
            "SELECT payload->'name' FROM (SELECT payload->'user' AS payload FROM ev_json_merge) s";
        let q2_lim = "SELECT payload->'name' FROM (SELECT payload->'user' AS payload FROM ev_json_merge LIMIT 100) s";
        assert_eq!(rows(db, q2_lim), vec![vec![string("ann")]], "positive control q2");
        assert_eq!(
            rows(db, q2),
            vec![vec![string("ann")]],
            "q2 must read inner payload->'user', not physical outer payload"
        );

        // Case 3: dotted access on renamed derived column.
        let q3 = "SELECT p.name FROM (SELECT payload AS p FROM ev_json_merge) s";
        let q3_lim = "SELECT p.name FROM (SELECT payload AS p FROM ev_json_merge LIMIT 100) s";
        assert_eq!(rows(db, q3_lim), vec![vec![string("outer")]], "positive control q3");
        assert_eq!(rows(db, q3), vec![vec![string("outer")]], "q3 dotted access must rewrite");

        // Case 4: outer WHERE and non-column expression (if()) on derived JSON column.
        let q4 = "SELECT u->'name' FROM (SELECT payload->'user' AS u FROM ev_json_merge) s WHERE u->'name' = 'ann'";
        assert_eq!(rows(db, q4), vec![vec![string("ann")]], "WHERE on derived JSON path");

        let q5 = "SELECT u->'name' FROM (SELECT if(id = 1, payload->'user', payload) AS u FROM ev_json_merge) s";
        assert_eq!(rows(db, q5), vec![vec![string("ann")]], "JSON path over if() derived column");

        // Case 5: plain column rename with -> keeps working (positive control for normal merge).
        let q_plain = "SELECT p->'name' FROM (SELECT payload AS p FROM ev_json_merge) s";
        assert_eq!(rows(db, q_plain), vec![vec![string("outer")]], "plain column rename ->");

        // Sibling: spans.attributes through a derived table.
        db.ingest_span(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "json-derived".into(),
            start_ns: 1700000000000000000,
            end_ns: 1700000000000000001,
            attributes: BTreeMap::from([(
                "user".to_string(),
                JsonValue::Object(BTreeMap::from([("name".to_string(), string("ann"))])),
            )]),
            ..Span::default()
        })
        .unwrap();
        let q_span = "SELECT u->'name' FROM (SELECT attributes->'user' AS u FROM spans) s";
        assert_eq!(rows(db, q_span), vec![vec![string("ann")]], "spans derived JSON path");
    });
}

#[test]
fn custom_table_where_on_select_alias_with_default_extra_columns() {
    with_uncached_db(|db| {
        db.query("CREATE TABLE people_alias (first String, last String) ENGINE = MergeTree ORDER BY first")
            .unwrap();
        db.query("INSERT INTO people_alias VALUES ('Ann', 'Lee'), ('Bob', 'Ray')")
            .unwrap();

        // Positive control table with allow_extra_columns = 0.
        db.query(
            "CREATE TABLE people_strict (first String, last String) ENGINE = MergeTree ORDER BY first SETTINGS allow_extra_columns = 0",
        )
        .unwrap();
        db.query("INSERT INTO people_strict VALUES ('Ann', 'Lee'), ('Bob', 'Ray')")
            .unwrap();

        for flush in [false, true] {
            if flush {
                db.custom_tables().flush_table("people_alias").unwrap();
                db.custom_tables().flush_table("people_strict").unwrap();
            }

            // Positive controls: '=' on default table and LIKE on strict table.
            assert_eq!(
                rows(
                    db,
                    "SELECT concat(first, ' ', last) AS full_name FROM people_alias WHERE full_name = 'Ann Lee'"
                ),
                vec![vec![string("Ann Lee")]],
                "positive control '=' flushed={flush}"
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT concat(first, ' ', last) AS full_name FROM people_strict WHERE full_name LIKE 'Ann%'"
                ),
                vec![vec![string("Ann Lee")]],
                "positive control strict LIKE flushed={flush}"
            );

            // Operators that must not push an undeclared SELECT alias as an extra column.
            for (label, sql, want) in [
                (
                    "LIKE",
                    "SELECT concat(first, ' ', last) AS full_name FROM people_alias WHERE full_name LIKE 'Ann%'",
                    vec![vec![string("Ann Lee")]],
                ),
                (
                    "ILIKE",
                    "SELECT concat(first, ' ', last) AS full_name FROM people_alias WHERE full_name ILIKE 'ann%'",
                    vec![vec![string("Ann Lee")]],
                ),
                (
                    "NOT LIKE",
                    "SELECT concat(first, ' ', last) AS full_name FROM people_alias WHERE full_name NOT LIKE 'Bob%'",
                    vec![vec![string("Ann Lee")]],
                ),
                (
                    "IS NOT NULL",
                    "SELECT concat(first, ' ', last) AS full_name FROM people_alias WHERE full_name IS NOT NULL ORDER BY full_name",
                    vec![vec![string("Ann Lee")], vec![string("Bob Ray")]],
                ),
                (
                    "NOT IN",
                    "SELECT concat(first, ' ', last) AS full_name FROM people_alias WHERE full_name NOT IN ('Bob Ray')",
                    vec![vec![string("Ann Lee")]],
                ),
                (
                    "startsWith",
                    "SELECT concat(first, ' ', last) AS full_name FROM people_alias WHERE startsWith(full_name, 'Ann')",
                    vec![vec![string("Ann Lee")]],
                ),
                (
                    "position(lower(...))",
                    "SELECT concat(first, ' ', last) AS full_name FROM people_alias WHERE position(lower(full_name), 'ann') > 0",
                    vec![vec![string("Ann Lee")]],
                ),
                (
                    "GROUP BY with alias WHERE LIKE",
                    "SELECT concat(first, ' ', last) AS full_name, count() FROM people_alias WHERE full_name LIKE 'Ann%' GROUP BY full_name",
                    vec![vec![string("Ann Lee"), Int(1)]],
                ),
                (
                    "declared col AND alias LIKE",
                    "SELECT concat(first, ' ', last) AS full_name FROM people_alias WHERE first = 'Ann' AND full_name LIKE 'Ann%'",
                    vec![vec![string("Ann Lee")]],
                ),
            ] {
                assert_eq!(
                    rows(db, sql),
                    want,
                    "SELECT alias WHERE ({label}) failed on default table flushed={flush}"
                );
            }
        }
    });
}
