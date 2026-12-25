//! TRA-226: an RLS policy value of NULL (any case) must never match a span
//! whose attribute is missing, JSON null, or literal `"null"`, on any read path
//! (fast path, vectorized aggregation, entity rollup, row path, or linked tables).
//! It also checks ordering for a restricted role: the RLS filter runs before the
//! user predicate, so a hidden row whose value cannot be compared never errors
//! (span scan, custom and user table DML, and a registered lake table).

use std::collections::BTreeMap;
use std::path::PathBuf;
use trajectdb::codec::arrow_parquet::write_zstd_parquet_file;
use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::storage::external_lake::{ExternalAccessPolicy, ExternalTableFormat};
use trajectdb::{DbConfig, EvalScore, ScoreSource, Span, SpanId, TraceId, TrajectDb};

struct Temp(PathBuf);
impl Temp {
    fn new(tag: &str) -> Self {
        Self(std::env::temp_dir().join(format!(
            "tra226-null-{tag}-{}",
            SpanId::new_random().to_hex()
        )))
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn span(n: u8, project: Option<JsonValue>) -> Span {
    let start_ns = 1_700_000_000_000_000_000 + u64::from(n);
    let mut s = Span {
        trace_id: TraceId([n; 16]),
        span_id: SpanId([n; 8]),
        start_ns,
        end_ns: start_ns + 1,
        name: format!("span-{n}"),
        user_id: format!("user-{n}"),
        ..Default::default()
    };
    if let Some(v) = project {
        s.attributes.insert("project_id".into(), v);
    }
    s
}

fn score(n: u8) -> EvalScore {
    EvalScore {
        score_id: format!("score-{n}"),
        trace_id: TraceId([n; 16]),
        span_id: None,
        name: "quality".into(),
        value_num: Some(0.5),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::Heuristic,
        evaluator_version: String::new(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: u64::from(n),
        version_ns: u64::from(n),
    }
}

fn count(db: &TrajectDb, sql: &str, role: Option<&str>) -> JsonValue {
    db.query_as_role(sql, role).unwrap().rows[0][0].clone()
}

#[test]
fn null_policy_value_never_matches_missing_or_null_attributes() {
    for literal in ["NULL", "null", "Null"] {
        let dir = Temp::new(literal);
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.query("CREATE ROLE nullrole").unwrap();
        db.query("GRANT SELECT ON spans TO nullrole").unwrap();
        db.query("GRANT SELECT ON scores TO nullrole").unwrap();
        db.query("GRANT SELECT ON users TO nullrole").unwrap();
        db.query(&format!(
            "CREATE POLICY null_pol ON spans FOR nullrole USING (project_id = '{literal}')"
        ))
        .unwrap();

        // Missing attribute, JSON null, literal "null" text, and a real value.
        db.ingest_spans(vec![
            span(1, None),
            span(2, Some(JsonValue::Null)),
            span(3, Some(JsonValue::String("null".into()))),
            span(4, Some(JsonValue::String("alpha".into()))),
        ])
        .unwrap();
        for n in 1..=4 {
            db.put_score(score(n)).unwrap();
        }

        let check = |db: &TrajectDb, stage: &str| {
            assert_eq!(
                count(db, "SELECT count() FROM spans", Some("nullrole")),
                JsonValue::Int(0),
                "{literal} {stage}: count() over spans"
            );
            assert!(
                db.query_as_role("SELECT * FROM spans", Some("nullrole"))
                    .unwrap()
                    .rows
                    .is_empty(),
                "{literal} {stage}: SELECT * over spans"
            );
            assert_eq!(
                count(db, "SELECT count() FROM users", Some("nullrole")),
                JsonValue::Int(0),
                "{literal} {stage}: vectorized users rollup"
            );
            assert_eq!(
                count(db, "SELECT count() FROM scores", Some("nullrole")),
                JsonValue::Int(0),
                "{literal} {stage}: linked scores"
            );
            // Positive control: unscoped reader sees all 4 spans.
            assert_eq!(count(db, "SELECT count() FROM spans", None), JsonValue::Int(4));
        };
        check(&db, "memtable");
        db.flush().unwrap();
        check(&db, "after flush");
    }
}

#[test]
fn hidden_non_numeric_value_does_not_error_for_restricted_role() {
    let dir = Temp::new("ordering");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query("CREATE ROLE scoped").unwrap();
    db.query("GRANT SELECT ON spans TO scoped").unwrap();
    db.query("CREATE POLICY scoped_pol ON spans FOR scoped USING (project_id = 'alpha')")
        .unwrap();

    let mut a = span(1, Some(JsonValue::String("alpha".into())));
    a.model = "7".into();
    let mut b = span(2, Some(JsonValue::String("beta".into())));
    b.model = "gpt-4o".into();
    db.ingest_spans(vec![a, b]).unwrap();

    let check = |db: &TrajectDb, stage: &str| {
        assert_eq!(
            count(db, "SELECT count() FROM spans WHERE model > 5", Some("scoped")),
            JsonValue::Int(1),
            "{stage}: restricted count() must skip the hidden non-numeric row"
        );
        assert_eq!(
            db.query_as_role("SELECT name FROM spans WHERE model > 5", Some("scoped"))
                .unwrap()
                .rows
                .len(),
            1,
            "{stage}: restricted SELECT must skip the hidden non-numeric row"
        );
        // Control: the same predicate errors when the non-numeric row is visible.
        let err = db
            .query_as_role("SELECT count() FROM spans WHERE model > 5", None)
            .expect_err("visible non-numeric model compared to a number must error");
        assert!(
            err.to_string().contains("22P02"),
            "{stage}: expected 22P02, got {err}"
        );
    };
    check(&db, "memtable");
    db.flush().unwrap();
    check(&db, "after flush");
}

fn text(v: &str) -> JsonValue {
    JsonValue::String(v.into())
}

fn restricted_role(name: &str, can_write: bool, tables: &[&str]) -> RoleDef {
    RoleDef {
        role_name: name.into(),
        is_superuser: false,
        can_write,
        can_admin: false,
        allowed_tables: tables.iter().map(|t| (*t).to_string()).collect(),
        api_key: None,
        created_ns: now_unix_nanos(),
    }
}

fn first_column(db: &TrajectDb, sql: &str) -> Vec<JsonValue> {
    db.query(sql)
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
        .rows
        .into_iter()
        .map(|row| row[0].clone())
        .collect()
}

fn affected_as(db: &TrajectDb, sql: &str, role: &str) -> JsonValue {
    db.query_as_role(sql, Some(role))
        .unwrap_or_else(|e| panic!("{sql} as {role}: {e}"))
        .rows[0][1]
        .clone()
}

#[test]
fn hidden_non_numeric_value_does_not_error_for_restricted_custom_and_user_table_dml() {
    let dir = Temp::new("dml");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.create_role(restricted_role("dml_scoped", true, &["*"]))
        .unwrap();
    // UPDATE and DELETE on a custom table require the caller to own it.
    db.query_as_role(
        "CREATE TABLE custom_labels (id String, tenant String, label String, note String) \
         ENGINE = MergeTree ORDER BY id",
        Some("dml_scoped"),
    )
    .unwrap();
    db.query("CREATE TABLE user_labels (id TEXT, tenant TEXT, label TEXT, note TEXT)")
        .unwrap();

    for (table, deleted_above_two) in [("custom_labels", 1), ("user_labels", 2)] {
        db.query(&format!(
            "INSERT INTO {table} VALUES ('a1', 'acme', '7', 'n'), ('a2', 'acme', '3', 'n'), \
             ('b1', 'beta', 'abc', 'n')"
        ))
        .unwrap();
        db.query(&format!(
            "CREATE POLICY {table}_pol ON {table} FOR dml_scoped USING (tenant = 'acme')"
        ))
        .unwrap();

        // b1 is hidden from the role and its label cannot be compared with a number.
        assert_eq!(
            affected_as(
                &db,
                &format!("UPDATE {table} SET note = 'hit' WHERE label > 5"),
                "dml_scoped"
            ),
            JsonValue::Int(1),
            "{table}: restricted UPDATE"
        );
        assert_eq!(
            first_column(&db, &format!("SELECT id FROM {table} WHERE note = 'hit'")),
            [text("a1")],
            "{table}"
        );
        if table == "custom_labels" {
            assert_eq!(
                affected_as(
                    &db,
                    &format!("ALTER TABLE {table} DELETE WHERE label > 5"),
                    "dml_scoped"
                ),
                JsonValue::Int(1),
                "{table}: restricted ALTER TABLE DELETE"
            );
            assert_eq!(
                first_column(&db, &format!("SELECT id FROM {table} ORDER BY id")),
                [text("a2"), text("b1")],
                "{table}"
            );
        }
        assert_eq!(
            affected_as(
                &db,
                &format!("DELETE FROM {table} WHERE label > 2"),
                "dml_scoped"
            ),
            JsonValue::Int(deleted_above_two),
            "{table}: restricted DELETE"
        );
        assert_eq!(
            first_column(&db, &format!("SELECT id FROM {table} ORDER BY id")),
            [text("b1")],
            "{table}: the hidden row must survive"
        );

        // Control: the same predicate errors when the non-numeric row is visible.
        let err = db
            .query(&format!("DELETE FROM {table} WHERE label > 5"))
            .expect_err("visible non-numeric label compared to a number must error");
        assert!(
            err.to_string().contains("22P02"),
            "{table}: expected 22P02, got {err}"
        );
    }
}

#[test]
fn hidden_non_numeric_lake_value_does_not_error_for_restricted_role() {
    let dir = Temp::new("lake");
    let lake_root = dir.0.join("lake");
    let db_dir = dir.0.join("db");
    std::fs::create_dir_all(&lake_root).unwrap();
    std::fs::create_dir_all(&db_dir).unwrap();
    let pq_path = lake_root.join("labels.parquet");
    write_zstd_parquet_file(
        &pq_path,
        &["tenant_id".to_string(), "label".to_string()],
        &[
            vec![text("acme"), text("7")],
            vec![text("beta"), text("abc")],
        ],
    )
    .unwrap();

    let cfg = DbConfig::new(&db_dir)
        .with_external_access_policy(ExternalAccessPolicy::with_local_root(&lake_root));
    let db = TrajectDb::open(cfg).unwrap();
    db.register_external_lake_table(
        "acme",
        "lake_labels",
        ExternalTableFormat::Parquet,
        &format!("file://{}", pq_path.display()),
        false,
        BTreeMap::new(),
    )
    .unwrap();
    db.create_role(restricted_role("lake_scoped", false, &["lake_labels"]))
        .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "lake_pol".into(),
        table_name: "lake_labels".into(),
        role_name: "lake_scoped".into(),
        filter_column: "tenant_id".into(),
        filter_value: "acme".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    // The policy column is selected so the loaded rows carry it for the RLS filter.
    let sql = "SELECT tenant_id, label FROM lake_labels WHERE label > 5";
    let res = db
        .query_as_role(sql, Some("lake_scoped"))
        .unwrap_or_else(|e| panic!("restricted lake query must skip the hidden row: {e}"));
    assert_eq!(res.rows, vec![vec![text("acme"), text("7")]]);

    // Control: an unrestricted caller sees the non-numeric row, and the same predicate errors.
    let err = db
        .query(sql)
        .expect_err("visible non-numeric label compared to a number must error");
    assert!(
        err.to_string().contains("22P02"),
        "expected 22P02, got {err}"
    );
}

/// Write `rows` as a Parquet file with a `tenant_id` text column and an `amount`
/// `Decimal(10, 2)` column; each amount is given in hundredths (1000 is 10.00).
fn write_decimal_parquet(path: &std::path::Path, rows: &[(&str, i128)]) {
    use arrow_array::builder::Decimal128Builder;
    use arrow_array::{RecordBatch, StringArray};
    use arrow_schema::{DataType, Field, Schema};
    use std::sync::Arc;

    let schema = Arc::new(Schema::new(vec![
        Field::new("tenant_id", DataType::Utf8, false),
        Field::new("amount", DataType::Decimal128(10, 2), false),
    ]));
    let tenants = StringArray::from_iter_values(rows.iter().map(|(t, _)| *t));
    let mut amounts = Decimal128Builder::with_capacity(rows.len())
        .with_data_type(DataType::Decimal128(10, 2));
    for (_, hundredths) in rows {
        amounts.append_value(*hundredths);
    }
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![Arc::new(tenants), Arc::new(amounts.finish())],
    )
    .expect("build batch");
    let file = std::fs::File::create(path).expect("create parquet");
    let mut writer =
        parquet::arrow::ArrowWriter::try_new(file, schema, None).expect("parquet writer");
    writer.write(&batch).expect("write batch");
    writer.close().expect("close writer");
}

fn cell_text(v: &JsonValue) -> String {
    match v {
        JsonValue::String(s) => s.clone(),
        JsonValue::Int(i) => i.to_string(),
        other => panic!("unexpected cell {other:?}"),
    }
}

/// A restricted role compares a quoted bound with a lake `Decimal` column as a number, exactly as
/// an unrestricted caller does, not as text (as text, '10.00' >= '5' is false). An invalid bound
/// fails with 22P02 for every caller, also when the role can see no row of the table.
#[test]
fn restricted_lake_reader_compares_decimal_bounds_as_numbers() {
    let dir = Temp::new("lake-decimal");
    let lake_root = dir.0.join("lake");
    let db_dir = dir.0.join("db");
    std::fs::create_dir_all(&lake_root).unwrap();
    std::fs::create_dir_all(&db_dir).unwrap();
    let amounts_path = lake_root.join("amounts.parquet");
    write_decimal_parquet(
        &amounts_path,
        &[("acme", 1000), ("acme", 500), ("acme", 499), ("beta", 2000)],
    );
    // No row of this table is visible to the restricted role.
    let hidden_path = lake_root.join("hidden_amounts.parquet");
    write_decimal_parquet(&hidden_path, &[("beta", 2000), ("beta", 100)]);

    let cfg = DbConfig::new(&db_dir)
        .with_external_access_policy(ExternalAccessPolicy::with_local_root(&lake_root));
    let db = TrajectDb::open(cfg).unwrap();
    let tables = [
        ("lake_amounts", &amounts_path),
        ("lake_hidden_amounts", &hidden_path),
    ];
    for (table, path) in tables {
        db.register_external_lake_table(
            "acme",
            table,
            ExternalTableFormat::Parquet,
            &format!("file://{}", path.display()),
            false,
            BTreeMap::new(),
        )
        .unwrap();
    }
    db.create_role(restricted_role(
        "amount_scoped",
        false,
        &["lake_amounts", "lake_hidden_amounts"],
    ))
    .unwrap();
    for (table, _) in tables {
        db.create_policy(RlsPolicy {
            policy_name: format!("{table}_pol"),
            table_name: table.into(),
            role_name: "amount_scoped".into(),
            filter_column: "tenant_id".into(),
            filter_value: "acme".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    }

    let rows = |table: &str, bound: &str, role: Option<&str>| -> Vec<String> {
        let sql = format!("SELECT tenant_id, amount FROM {table} WHERE amount >= {bound}");
        let mut out: Vec<String> = db
            .query_as_role(&sql, role)
            .unwrap_or_else(|e| panic!("{sql} as {role:?}: {e}"))
            .rows
            .iter()
            .map(|row| format!("{}:{}", cell_text(&row[0]), cell_text(&row[1])))
            .collect();
        out.sort();
        out
    };
    for bound in ["'5'", "'5.00'", "'4.995'", "5"] {
        assert_eq!(
            rows("lake_amounts", bound, Some("amount_scoped")),
            ["acme:10.00", "acme:5.00"],
            "restricted role, amount >= {bound}"
        );
        assert_eq!(
            rows("lake_amounts", bound, None),
            ["acme:10.00", "acme:5.00", "beta:20.00"],
            "unrestricted caller, amount >= {bound}"
        );
        assert!(
            rows("lake_hidden_amounts", bound, Some("amount_scoped")).is_empty(),
            "no row of lake_hidden_amounts is visible to the role"
        );
    }

    for table in ["lake_amounts", "lake_hidden_amounts"] {
        let sql = format!("SELECT tenant_id, amount FROM {table} WHERE amount >= 'abc'");
        for role in [None, Some("amount_scoped")] {
            let err = db
                .query_as_role(&sql, role)
                .expect_err("an invalid bound for a Decimal column must fail");
            assert!(
                err.to_string().contains("22P02"),
                "{table} as {role:?}: expected 22P02, got {err}"
            );
        }
    }
}

/// Write `rows` of `(tenant_id, seq, amount in hundredths)` as a Parquet file with at most
/// `rows_per_group` rows in each row group, so row-group statistics can prune.
fn write_grouped_parquet(
    path: &std::path::Path,
    rows: &[(&str, i64, i128)],
    rows_per_group: usize,
) {
    use arrow_array::builder::Decimal128Builder;
    use arrow_array::{ArrayRef, Int64Array, RecordBatch, StringArray};
    use arrow_schema::{DataType, Field, Schema};
    use parquet::file::properties::WriterProperties;
    use std::sync::Arc;

    let schema = Arc::new(Schema::new(vec![
        Field::new("tenant_id", DataType::Utf8, false),
        Field::new("seq", DataType::Int64, false),
        Field::new("amount", DataType::Decimal128(10, 2), false),
    ]));
    let tenants = StringArray::from_iter_values(rows.iter().map(|(t, _, _)| *t));
    let seqs = Int64Array::from_iter_values(rows.iter().map(|(_, s, _)| *s));
    let mut amounts = Decimal128Builder::with_capacity(rows.len())
        .with_data_type(DataType::Decimal128(10, 2));
    for (_, _, hundredths) in rows {
        amounts.append_value(*hundredths);
    }
    let columns: Vec<ArrayRef> = vec![
        Arc::new(tenants),
        Arc::new(seqs),
        Arc::new(amounts.finish()),
    ];
    let batch = RecordBatch::try_new(schema.clone(), columns).expect("build batch");
    let props = WriterProperties::builder()
        .set_max_row_group_row_count(Some(rows_per_group))
        .build();
    let file = std::fs::File::create(path).expect("create parquet");
    let mut writer =
        parquet::arrow::ArrowWriter::try_new(file, schema, Some(props)).expect("parquet writer");
    writer.write(&batch).expect("write batch");
    writer.close().expect("close writer");
}

/// A scan with a row policy pushes the caller's predicate into the scan and prunes row groups
/// exactly as the same scan without a policy does. Row-group statistics prune the `Int64` bound.
/// They are not used for `Decimal` columns for any caller, so the quoted `Decimal` bound checks
/// only that both callers prune the same number of row groups and get exact results.
#[test]
fn restricted_lake_scan_prunes_row_groups_like_an_unrestricted_scan() {
    use trajectdb::storage::external_lake::ExternalPredicate;

    let dir = Temp::new("lake-pruning");
    let lake_root = dir.0.join("lake");
    let db_dir = dir.0.join("db");
    std::fs::create_dir_all(&lake_root).unwrap();
    std::fs::create_dir_all(&db_dir).unwrap();
    let path = lake_root.join("grouped_amounts.parquet");
    // Three row groups: seq 1-2, 3-4 and 5-6.
    write_grouped_parquet(
        &path,
        &[
            ("acme", 1, 100),
            ("beta", 2, 200),
            ("acme", 3, 500),
            ("acme", 4, 1000),
            ("beta", 5, 2000),
            ("acme", 6, 1500),
        ],
        2,
    );
    let cfg = DbConfig::new(&db_dir)
        .with_external_access_policy(ExternalAccessPolicy::with_local_root(&lake_root));
    let db = TrajectDb::open(cfg).unwrap();
    db.register_external_lake_table(
        "acme",
        "lake_grouped",
        ExternalTableFormat::Parquet,
        &format!("file://{}", path.display()),
        false,
        BTreeMap::new(),
    )
    .unwrap();

    let policy = vec![("tenant_id".to_string(), "acme".to_string())];
    let scan = |pred: &ExternalPredicate, row_policy: &[(String, String)]| {
        let res = db
            .scan_registered_external_table_with_row_policy(
                "lake_grouped",
                "default",
                true,
                None,
                None,
                Some(pred),
                row_policy,
                None,
            )
            .unwrap_or_else(|e| panic!("{pred:?} with policy {row_policy:?}: {e}"));
        let mut rows: Vec<String> = res
            .rows
            .iter()
            .map(|row| format!("{}:{}", cell_text(&row[0]), cell_text(&row[2])))
            .collect();
        rows.sort();
        (rows, res.stats)
    };

    let by_seq = ExternalPredicate::ge("seq", JsonValue::Int(5));
    let (all_rows, all_stats) = scan(&by_seq, &[]);
    let (restricted_rows, restricted_stats) = scan(&by_seq, &policy);
    assert_eq!(all_rows, ["acme:15.00", "beta:20.00"]);
    assert_eq!(restricted_rows, ["acme:15.00"]);
    assert_eq!(all_stats.row_groups_total, 3);
    assert_eq!(all_stats.row_groups_pruned, 2, "{all_stats:?}");
    assert_eq!(restricted_stats.row_groups_total, all_stats.row_groups_total);
    assert_eq!(
        restricted_stats.row_groups_pruned, all_stats.row_groups_pruned,
        "a row policy must not stop row-group pruning: {restricted_stats:?}"
    );

    let by_amount = ExternalPredicate::ge("amount", JsonValue::String("15".into()));
    let (all_rows, all_stats) = scan(&by_amount, &[]);
    let (restricted_rows, restricted_stats) = scan(&by_amount, &policy);
    assert_eq!(all_rows, ["acme:15.00", "beta:20.00"]);
    assert_eq!(restricted_rows, ["acme:15.00"]);
    assert_eq!(restricted_stats.row_groups_total, all_stats.row_groups_total);
    assert_eq!(
        restricted_stats.row_groups_pruned, all_stats.row_groups_pruned,
        "{restricted_stats:?} vs {all_stats:?}"
    );
}

/// POST `body` to the ClickHouse HTTP endpoint at `target` with a bearer key. Returns the status
/// and the body.
fn http_post(addr: &str, target: &str, key: &str, body: &str) -> (u16, String) {
    use std::io::{Read, Write};

    let mut s = std::net::TcpStream::connect(addr).expect("connect http");
    s.set_read_timeout(Some(std::time::Duration::from_secs(30))).unwrap();
    let req = format!(
        "POST {target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nAuthorization: Bearer {key}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, rest) = text.split_once("\r\n\r\n").expect("HTTP response head");
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .expect("HTTP status");
    (status, rest.to_string())
}

fn pg_write(s: &mut std::net::TcpStream, tag: u8, payload: &[u8]) {
    use std::io::Write;

    s.write_all(&[tag]).unwrap();
    s.write_all(&((payload.len() + 4) as u32).to_be_bytes()).unwrap();
    s.write_all(payload).unwrap();
}

fn pg_read(s: &mut std::net::TcpStream) -> (u8, Vec<u8>) {
    use std::io::Read;

    let mut hdr = [0u8; 5];
    s.read_exact(&mut hdr).expect("read PGwire message header");
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    let mut body = vec![0u8; len.saturating_sub(4)];
    s.read_exact(&mut body).expect("read PGwire message body");
    (hdr[0], body)
}

/// Open a PGwire session as `user`, answering a cleartext password request with `password`.
fn pg_login(addr: &str, user: &str, password: &str) -> std::net::TcpStream {
    use std::io::Write;

    let mut s = std::net::TcpStream::connect(addr).expect("connect pgwire");
    s.set_read_timeout(Some(std::time::Duration::from_secs(30))).unwrap();
    let mut startup = 196_608u32.to_be_bytes().to_vec();
    startup.extend_from_slice(format!("user\0{user}\0database\0trajectdb\0\0").as_bytes());
    s.write_all(&((startup.len() + 4) as u32).to_be_bytes()).unwrap();
    s.write_all(&startup).unwrap();
    loop {
        match pg_read(&mut s) {
            (b'R', body) if body.get(..4) == Some(&3u32.to_be_bytes()[..]) => {
                pg_write(&mut s, b'p', format!("{password}\0").as_bytes());
            }
            (b'E', body) => panic!("PGwire login failed: {}", String::from_utf8_lossy(&body)),
            (b'Z', _) => return s,
            _ => {}
        }
    }
}

/// Run `sql` with one text-format parameter of type `oid` through the extended query protocol.
/// Returns the rows, each as its text cells joined with `:` and sorted, or the error's SQLSTATE.
fn pg_query_with_param(
    s: &mut std::net::TcpStream,
    sql: &str,
    oid: u32,
    value: &str,
) -> Result<Vec<String>, String> {
    let mut parse = vec![0u8];
    parse.extend_from_slice(sql.as_bytes());
    parse.push(0);
    parse.extend_from_slice(&1u16.to_be_bytes());
    parse.extend_from_slice(&oid.to_be_bytes());
    pg_write(s, b'P', &parse);
    // Unnamed portal and statement, one text parameter, text results.
    let mut bind = vec![0u8, 0u8];
    bind.extend_from_slice(&1u16.to_be_bytes());
    bind.extend_from_slice(&0i16.to_be_bytes());
    bind.extend_from_slice(&1u16.to_be_bytes());
    bind.extend_from_slice(&(value.len() as i32).to_be_bytes());
    bind.extend_from_slice(value.as_bytes());
    bind.extend_from_slice(&0u16.to_be_bytes());
    pg_write(s, b'B', &bind);
    let mut execute = vec![0u8];
    execute.extend_from_slice(&0u32.to_be_bytes());
    pg_write(s, b'E', &execute);
    pg_write(s, b'S', &[]);

    let mut rows = Vec::new();
    let mut error = None;
    loop {
        let (tag, body) = pg_read(s);
        match tag {
            b'D' => {
                let n = u16::from_be_bytes([body[0], body[1]]) as usize;
                let mut pos = 2;
                let mut cells = Vec::with_capacity(n);
                for _ in 0..n {
                    let len = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                    pos += 4;
                    if len < 0 {
                        cells.push("NULL".to_string());
                    } else {
                        let end = pos + len as usize;
                        cells.push(String::from_utf8_lossy(&body[pos..end]).to_string());
                        pos = end;
                    }
                }
                rows.push(cells.join(":"));
            }
            b'E' => {
                error = Some(
                    body.split(|&b| b == 0)
                        .find_map(|field| field.strip_prefix(b"C"))
                        .map(|code| String::from_utf8_lossy(code).to_string())
                        .unwrap_or_default(),
                );
            }
            b'Z' => break,
            _ => {}
        }
    }
    match error {
        Some(code) => Err(code),
        None => {
            rows.sort();
            Ok(rows)
        }
    }
}

/// The parameter forms reach the lake scan the same way as a quoted bound in the SQL text: an
/// HTTP `%(min)s` parameter and PGwire parameters typed as numeric (OID 1700), text (25) or
/// unspecified (0) compare exactly with a `Decimal` column for a restricted role, and an invalid
/// bound fails with 22P02.
#[test]
fn restricted_lake_reader_decimal_bounds_from_http_and_pgwire_parameters() {
    use trajectdb::server::http::{HttpServerConfig, spawn_server_with_config};
    use trajectdb::server::pgwire::{PgAuthMode, PgWireConfig, spawn_pgwire_server_with_config};

    let dir = Temp::new("lake-decimal-params");
    let lake_root = dir.0.join("lake");
    let db_dir = dir.0.join("db");
    std::fs::create_dir_all(&lake_root).unwrap();
    std::fs::create_dir_all(&db_dir).unwrap();
    let amounts_path = lake_root.join("amounts.parquet");
    write_decimal_parquet(
        &amounts_path,
        &[("acme", 1000), ("acme", 500), ("acme", 499), ("beta", 2000)],
    );

    let mut cfg = DbConfig::new(&db_dir)
        .with_external_access_policy(ExternalAccessPolicy::with_local_root(&lake_root));
    const READER_KEY: &str = "lake-amount-reader-key";
    cfg.api_keys = vec!["lake-admin-key".into()];
    let db = TrajectDb::open(cfg).unwrap();
    db.register_external_lake_table(
        "acme",
        "lake_amounts",
        ExternalTableFormat::Parquet,
        &format!("file://{}", amounts_path.display()),
        false,
        BTreeMap::new(),
    )
    .unwrap();
    let mut role = restricted_role("amount_reader", false, &["lake_amounts"]);
    role.api_key = Some(READER_KEY.into());
    db.create_role(role).unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "lake_amounts_reader_pol".into(),
        table_name: "lake_amounts".into(),
        role_name: "amount_reader".into(),
        filter_column: "tenant_id".into(),
        filter_value: "acme".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let sql = "SELECT tenant_id, amount FROM lake_amounts WHERE amount >= %(min)s FORMAT TabSeparated";
    let (status, body) = http_post(&http.addr, "/?param_min=5", READER_KEY, sql);
    assert_eq!(status, 200, "{body}");
    let mut lines: Vec<String> = body
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| l.replace('\t', ":"))
        .collect();
    lines.sort();
    assert_eq!(lines, ["acme:10.00", "acme:5.00"], "HTTP %(min)s = '5'");
    let (status, body) = http_post(&http.addr, "/?param_min=abc", READER_KEY, sql);
    assert_ne!(status, 200, "{body}");
    assert!(body.contains("22P02"), "HTTP %(min)s = 'abc': {body}");
    http.stop();

    let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
    pg_cfg.auth_mode = PgAuthMode::Cleartext;
    let pg = spawn_pgwire_server_with_config(db.clone(), pg_cfg).unwrap();
    let mut session = pg_login(&pg.addr, "amount_reader", READER_KEY);
    let sql = "SELECT tenant_id, amount FROM lake_amounts WHERE amount >= $1";
    for oid in [1700, 25, 0] {
        assert_eq!(
            pg_query_with_param(&mut session, sql, oid, "5"),
            Ok(vec!["acme:10.00".to_string(), "acme:5.00".to_string()]),
            "PGwire parameter '5' as OID {oid}"
        );
        assert_eq!(
            pg_query_with_param(&mut session, sql, oid, "abc"),
            Err("22P02".to_string()),
            "PGwire parameter 'abc' as OID {oid}"
        );
    }
    drop(session);
    pg.stop();
}

/// A policy whose comparison is NULL for a row hides that row, as in PostgreSQL: an unquoted
/// `NULL` value hides every row, and a row without the policy column is never visible.
#[test]
fn policy_that_evaluates_to_null_hides_the_row() {
    let dir = Temp::new("null-expr");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query("CREATE ROLE unquoted_null").unwrap();
    db.query("GRANT SELECT ON spans TO unquoted_null").unwrap();
    db.query("CREATE POLICY unquoted_null_pol ON spans FOR unquoted_null USING (project_id = NULL)")
        .unwrap();
    db.query("CREATE ROLE alpha_reader").unwrap();
    db.query("GRANT SELECT ON spans TO alpha_reader").unwrap();
    db.query("CREATE POLICY alpha_pol ON spans FOR alpha_reader USING (project_id = 'alpha')")
        .unwrap();

    db.ingest_spans(vec![
        span(1, Some(text("alpha"))),
        span(2, None),
        span(3, Some(JsonValue::Null)),
        span(4, Some(text("beta"))),
    ])
    .unwrap();

    let check = |db: &TrajectDb, stage: &str| {
        assert_eq!(
            count(db, "SELECT count() FROM spans", Some("unquoted_null")),
            JsonValue::Int(0),
            "{stage}: an unquoted NULL policy value hides every row"
        );
        assert!(
            db.query_as_role("SELECT name FROM spans", Some("unquoted_null"))
                .unwrap()
                .rows
                .is_empty(),
            "{stage}: SELECT under an unquoted NULL policy value"
        );
        assert_eq!(
            count(db, "SELECT count() FROM spans", Some("alpha_reader")),
            JsonValue::Int(1),
            "{stage}: rows without the policy column or with a NULL value stay hidden"
        );
        let names = db
            .query_as_role("SELECT name FROM spans", Some("alpha_reader"))
            .unwrap()
            .rows;
        assert_eq!(names, vec![vec![text("span-1")]], "{stage}");
        // Callers without a policy are unaffected.
        assert_eq!(count(db, "SELECT count() FROM spans", None), JsonValue::Int(4));
    };
    check(&db, "memtable");
    db.flush().unwrap();
    check(&db, "after flush");
}


fn rich_span(
    n: u8,
    trace_byte: u8,
    project_id: &str,
    tenant_id: &str,
    environment: &str,
    model: &str,
    user_id: &str,
) -> Span {
    let start_ns = 1_700_000_000_000_000_000 + u64::from(n);
    let mut sp = Span {
        trace_id: TraceId([trace_byte; 16]),
        span_id: SpanId([n; 8]),
        start_ns,
        end_ns: start_ns + 1,
        name: format!("span-{n}"),
        model: model.into(),
        user_id: user_id.into(),
        ..Default::default()
    };
    sp.attributes
        .insert("project_id".into(), text(project_id));
    sp.attributes.insert("tenant_id".into(), text(tenant_id));
    sp.attributes
        .insert("environment".into(), text(environment));
    sp
}

#[test]
fn row_policy_runs_before_span_prefilter_aliased() {
    let dir = Temp::new("prefilter-aliased");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.create_role(restricted_role("scoped", false, &["spans"]))
        .unwrap();
    db.query("CREATE POLICY p_proj ON spans FOR scoped USING (project_id = 'alpha')")
        .unwrap();

    let s1 = rich_span(1, 1, "alpha", "a", "prod", "7", "user-1");
    let s2 = rich_span(2, 2, "beta", "b", "dev", "gpt-4o", "user-beta@example.com");
    db.ingest_spans(vec![s1, s2]).unwrap();

    let check = |db: &TrajectDb, stage: &str| {
        assert_eq!(
            count(
                db,
                "SELECT count(*) FROM spans AS s WHERE s.project_id <> 'alpha' AND s.start_ns > s.user_id",
                Some("scoped"),
            ),
            JsonValue::Int(0),
            "{stage}: aliased timestamp vs non-numeric user_id on filtered-out span"
        );
        assert_eq!(
            count(
                db,
                "SELECT count() FROM spans AS s WHERE s.model > 5",
                Some("scoped"),
            ),
            JsonValue::Int(1),
            "{stage}: aliased numeric model filter skips filtered-out span"
        );
        let err_unrestricted = db
            .query_as_role("SELECT count() FROM spans AS s WHERE s.model > 5", None)
            .expect_err("unrestricted aliased comparison against non-numeric model must error");
        assert!(
            err_unrestricted.to_string().contains("22P02"),
            "{stage}: expected 22P02 for unrestricted caller, got {err_unrestricted}"
        );
    };

    check(&db, "memtable");
    db.flush().unwrap();
    check(&db, "after flush");
}

#[test]
fn row_policy_runs_before_span_prefilter_unaliased_attributes_and_range() {
    let dir = Temp::new("prefilter-unaliased-attr");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    db.create_role(restricted_role("tenant_scoped", false, &["spans"]))
        .unwrap();
    db.query("CREATE POLICY p_ten ON spans FOR tenant_scoped USING (tenant_id = 'a')")
        .unwrap();

    db.create_role(restricted_role("env_scoped", false, &["spans"]))
        .unwrap();
    db.query("CREATE POLICY p_env ON spans FOR env_scoped USING (environment = 'prod')")
        .unwrap();

    let s1 = rich_span(1, 1, "alpha", "a", "prod", "7", "user-1");
    let s2 = rich_span(2, 2, "beta", "b", "dev", "gpt-4o", "user-beta@example.com");
    db.ingest_spans(vec![s1, s2]).unwrap();

    let check = |db: &TrajectDb, stage: &str| {
        let ten_rows = db
            .query_as_role("SELECT name FROM spans WHERE model > 5", Some("tenant_scoped"))
            .unwrap_or_else(|e| panic!("{stage}: tenant_id policy SELECT failed: {e}"))
            .rows;
        assert_eq!(ten_rows, vec![vec![text("span-1")]], "{stage}: tenant_id policy");

        let env_rows = db
            .query_as_role("SELECT name FROM spans WHERE model > 5", Some("env_scoped"))
            .unwrap_or_else(|e| panic!("{stage}: environment policy SELECT failed: {e}"))
            .rows;
        assert_eq!(env_rows, vec![vec![text("span-1")]], "{stage}: environment policy");

        assert_eq!(
            count(
                db,
                "SELECT count() FROM spans WHERE length(range(0, if(model LIKE 'gpt%', 100000000000, 1))) > 5",
                Some("env_scoped"),
            ),
            JsonValue::Int(0),
            "{stage}: environment policy range() must not evaluate filtered-out span"
        );
    };

    check(&db, "memtable");
    db.flush().unwrap();
    check(&db, "after flush");
}

#[test]
fn row_policy_runs_before_span_prefilter_spilled_attribute() {
    let dir = Temp::new("prefilter-spilled-cohort");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let cohort_a = "a".repeat(3000);
    let cohort_b = "b".repeat(3000);
    db.create_role(restricted_role("cohort_scoped", false, &["spans"]))
        .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "p_cohort".into(),
        table_name: "spans".into(),
        role_name: "cohort_scoped".into(),
        filter_column: "cohort".into(),
        filter_value: cohort_a.clone(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_role(restricted_role("cohort_upper", false, &["spans"]))
        .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "p_cohort_upper".into(),
        table_name: "spans".into(),
        role_name: "cohort_upper".into(),
        filter_column: "COHORT".into(),
        filter_value: cohort_a.clone(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    let mut s1 = rich_span(1, 1, "alpha", "a", "prod", "7", "user-1");
    s1.attributes.insert("cohort".into(), text(&cohort_a));
    let mut s2 = rich_span(2, 2, "beta", "b", "dev", "gpt-4o", "user-beta@example.com");
    s2.attributes.insert("cohort".into(), text(&cohort_b));
    db.ingest_spans(vec![s1, s2]).unwrap();

    let check_cohort = |db: &TrajectDb, stage: &str| {
        for role in ["cohort_scoped", "cohort_upper"] {
            assert_eq!(
                count(
                    db,
                    "SELECT count() FROM spans AS s WHERE s.model > 5",
                    Some(role),
                ),
                JsonValue::Int(1),
                "{stage} ({role}): spilled cohort aliased count"
            );
            assert_eq!(
                count(
                    db,
                    "SELECT count() FROM spans AS s WHERE length(range(0, if(s.model LIKE 'gpt%', 100000000000, 1))) > 5",
                    Some(role),
                ),
                JsonValue::Int(0),
                "{stage} ({role}): spilled cohort range()"
            );
        }
    };
    check_cohort(&db, "memtable");
    db.flush().unwrap();
    check_cohort(&db, "after flush");

    // Positive control: once a visible row has non-numeric model, 22P02 still fires.
    let mut s3 = rich_span(3, 3, "alpha", "a", "prod", "gpt-4o", "user-3");
    s3.attributes.insert("cohort".into(), text(&cohort_a));
    db.ingest_spans(vec![s3]).unwrap();
    db.flush().unwrap();
    let err_vis = db
        .query_as_role(
            "SELECT count() FROM spans AS s WHERE s.model > 5",
            Some("cohort_scoped"),
        )
        .expect_err("visible non-numeric model under spilled cohort policy must error");
    assert!(
        err_vis.to_string().contains("22P02"),
        "expected 22P02 on visible spilled-cohort row, got {err_vis}"
    );
}

#[test]
fn row_policy_runs_before_span_prefilter_versioned_spans() {
    let dir = Temp::new("prefilter-lww-versions");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.create_role(restricted_role("lww_scoped", false, &["spans"]))
        .unwrap();
    db.query("CREATE POLICY p_lww ON spans FOR lww_scoped USING (tenant_id = 'a')")
        .unwrap();

    let make_ver = |trace_byte: u8, span_byte: u8, ver: i64, tenant: &str, model: &str| {
        let mut sp = rich_span(span_byte, trace_byte, "p", tenant, "prod", model, "u");
        sp.attributes.insert("_version".into(), JsonValue::Int(ver));
        sp
    };

    // Case 4a: v1 (visible tenant a, model gpt-4o) superseded by v2 (filtered-out tenant b, model 7).
    // Case 4b: v1 (visible tenant a, model 7) superseded by v2 (filtered-out tenant b, model 8).
    db.ingest_spans(vec![
        make_ver(10, 10, 1, "a", "gpt-4o"),
        make_ver(10, 10, 2, "b", "7"),
        make_ver(11, 11, 1, "a", "7"),
        make_ver(11, 11, 2, "b", "8"),
    ])
    .unwrap();

    let check_lww = |db: &TrajectDb, stage: &str| {
        assert_eq!(
            count(
                db,
                "SELECT count() FROM spans AS s WHERE s.model > 5",
                Some("lww_scoped"),
            ),
            JsonValue::Int(0),
            "{stage}: superseded v1 rows must neither error nor reappear"
        );
    };
    check_lww(&db, "memtable");
    db.flush().unwrap();
    check_lww(&db, "after flush");

    // Positive control: v2 visible with model gpt-4o superseding v1 filtered-out still raises 22P02.
    db.ingest_spans(vec![
        make_ver(12, 12, 1, "b", "7"),
        make_ver(12, 12, 2, "a", "gpt-4o"),
    ])
    .unwrap();
    db.flush().unwrap();
    let err_vis = db
        .query_as_role(
            "SELECT count() FROM spans AS s WHERE s.model > 5",
            Some("lww_scoped"),
        )
        .expect_err("visible winning version with non-numeric model must still error");
    assert!(
        err_vis.to_string().contains("22P02"),
        "expected 22P02 on visible winning LWW row, got {err_vis}"
    );
}

#[test]
fn row_policy_runs_before_span_prefilter_wires_and_join() {
    use trajectdb::server::pgwire::{PgAuthMode, PgWireConfig, spawn_pgwire_server_with_config};
    use trajectdb::server::http::{HttpServerConfig, spawn_server_with_config};

    let dir = Temp::new("prefilter-wires-join");
    let mut cfg = DbConfig::new(&dir.0);
    const SCOPED_KEY: &str = "prefilter-wires-key";
    cfg.api_keys = vec!["prefilter-wires-admin-key".into()];
    let db = TrajectDb::open(cfg).unwrap();

    let mut scoped = restricted_role("scoped", false, &["spans"]);
    scoped.api_key = Some(SCOPED_KEY.into());
    db.create_role(scoped).unwrap();
    db.query("CREATE POLICY p_proj ON spans FOR scoped USING (project_id = 'alpha')")
        .unwrap();

    db.create_role(restricted_role("tenant_scoped", false, &["spans"]))
        .unwrap();
    db.query("CREATE POLICY p_ten ON spans FOR tenant_scoped USING (tenant_id = 'a')")
        .unwrap();

    // Both spans share the same trace_id so the self-join pairs them.
    let s1 = rich_span(1, 1, "alpha", "a", "prod", "7", "user-1");
    let s2 = rich_span(2, 1, "beta", "b", "dev", "gpt-4o", "user-beta@example.com");
    db.ingest_spans(vec![s1, s2]).unwrap();

    let check_join = |db: &TrajectDb, stage: &str| {
        assert_eq!(
            count(
                db,
                "SELECT count(*) FROM spans a JOIN spans b ON a.trace_id = b.trace_id WHERE b.model > 5",
                Some("tenant_scoped"),
            ),
            JsonValue::Int(1),
            "{stage}: self-join on shared trace_id under tenant_id policy"
        );
    };
    check_join(&db, "memtable");
    db.flush().unwrap();
    check_join(&db, "after flush");

    let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let (st, body) = http_post(
        &http.addr,
        "/",
        SCOPED_KEY,
        "SELECT count(*) FROM spans AS s WHERE s.project_id <> 'alpha' AND s.start_ns > s.user_id FORMAT TabSeparated",
    );
    assert_eq!(st, 200, "CH HTTP aliased predicate: {body}");
    assert_eq!(body.trim(), "0", "CH HTTP aliased predicate body");

    let (st_rest, body_rest) = http_post(
        &http.addr,
        "/api/v1/query",
        SCOPED_KEY,
        r#"{"query":"SELECT count(*) FROM spans AS s WHERE s.project_id <> 'alpha' AND s.start_ns > s.user_id"}"#,
    );
    assert_eq!(st_rest, 200, "REST HTTP aliased predicate: {body_rest}");
    let rest_doc = trajectdb::codec::json::parse(&body_rest)
        .unwrap_or_else(|e| panic!("invalid REST JSON ({e}): {body_rest}"));
    let rest_rows = rest_doc
        .get("rows")
        .and_then(JsonValue::as_array)
        .unwrap_or_else(|| panic!("missing rows in REST JSON: {body_rest}"));
    assert_eq!(rest_rows.len(), 1, "REST HTTP expected 1 row: {body_rest}");
    assert_eq!(
        rest_rows[0].get("COUNT(*)"),
        Some(&JsonValue::Int(0)),
        "REST HTTP aliased predicate exact count: {body_rest}"
    );
    http.stop();

    let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
    pg_cfg.auth_mode = PgAuthMode::Cleartext;
    let pg = spawn_pgwire_server_with_config(db.clone(), pg_cfg).unwrap();
    let mut session = pg_login(&pg.addr, "scoped", SCOPED_KEY);
    for oid in [20, 25, 0] {
        assert_eq!(
            pg_query_with_param(
                &mut session,
                "SELECT count() FROM spans AS s WHERE s.model > $1",
                oid,
                "5",
            ),
            Ok(vec!["1".to_string()]),
            "PGwire aliased s.model > $1 with OID {oid}"
        );
    }
    drop(session);
    pg.stop();
}


#[test]
fn row_policy_prefilter_probe_preserves_fulltext_and_trajectory_hits_under_lww_and_spilled_policy() {
    // 1. LWW `_version`-ed spans (`lww_active == true`) with MATCHES and compound OR predicates.
    {
        let dir = Temp::new("prefilter-probe-lww-matches");
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.create_role(restricted_role("lww_ft", false, &["spans"]))
            .unwrap();
        db.query("CREATE POLICY p_lww_ft ON spans FOR lww_ft USING (tenant_id = 'a')")
            .unwrap();

        let make_ver = |trace_byte: u8, span_byte: u8, ver: i64, tenant: &str, model: &str, out: &str| {
            let mut sp = rich_span(span_byte, trace_byte, "p", tenant, "prod", model, "u");
            sp.kind = trajectdb::model::span::SpanKind::Llm;
            sp.output_text = out.into();
            sp.attributes.insert("_version".into(), JsonValue::Int(ver));
            sp
        };

        // Visible winning spans (one matching `'needle'`, one not matching `'needle'`), plus a
        // superseded v1 and a filtered-out tenant-b span whose non-numeric model must not error.
        db.ingest_spans(vec![
            make_ver(21, 21, 1, "a", "3", "needle payload visible"),
            make_ver(24, 24, 1, "a", "4", "other payload visible"),
            make_ver(22, 22, 1, "a", "gpt-4o", "needle old version"),
            make_ver(22, 22, 2, "b", "7", "needle superseded by tenant b"),
            make_ver(23, 23, 1, "b", "gpt-4o", "needle filtered out"),
        ])
        .unwrap();

        let check = |db: &TrajectDb, stage: &str| {
            let su_match = count(
                db,
                "SELECT count() FROM spans AS s WHERE attributes.tenant_id = 'a' AND MATCHES 'needle'",
                None,
            );
            let su_not_match = count(
                db,
                "SELECT count() FROM spans AS s WHERE attributes.tenant_id = 'a' AND NOT MATCHES 'needle'",
                None,
            );
            assert_eq!(su_match, JsonValue::Int(1), "{stage}: superuser MATCHES");
            assert_eq!(su_not_match, JsonValue::Int(1), "{stage}: superuser NOT MATCHES");
            assert_eq!(
                count(
                    db,
                    "SELECT count() FROM spans AS s WHERE MATCHES 'needle'",
                    Some("lww_ft"),
                ),
                su_match,
                "{stage}: LWW + RLS + MATCHES must match superuser"
            );
            assert_eq!(
                count(
                    db,
                    "SELECT count() FROM spans AS s WHERE NOT MATCHES 'needle'",
                    Some("lww_ft"),
                ),
                su_not_match,
                "{stage}: LWW + RLS + NOT MATCHES must match superuser"
            );
            assert_eq!(
                count(
                    db,
                    "SELECT count() FROM spans AS s WHERE MATCHES 'needle' OR s.model > 5",
                    Some("lww_ft"),
                ),
                JsonValue::Int(1),
                "{stage}: LWW + RLS + MATCHES OR numeric comparison must keep visible match without error"
            );
            assert_eq!(
                count(
                    db,
                    "SELECT count() FROM spans AS s WHERE TRAJECTORY 'LLM(span-21)'",
                    Some("lww_ft"),
                ),
                JsonValue::Int(1),
                "{stage}: LWW + RLS + TRAJECTORY must preserve visible matching span"
            );
        };
        check(&db, "memtable");
        db.flush().unwrap();
        check(&db, "after flush");
    }

    // 2. Spilled 3 KB policy attribute (`cohort`) AND payload policy column (`output_text`)
    //    (`policy_unread == true`) with MATCHES and compound OR predicates.
    {
        let dir = Temp::new("prefilter-probe-unread-matches");
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let cohort_a = "a".repeat(3000);
        let cohort_b = "b".repeat(3000);

        db.create_role(restricted_role("cohort_ft", false, &["spans"]))
            .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "p_cohort_ft".into(),
            table_name: "spans".into(),
            role_name: "cohort_ft".into(),
            filter_column: "cohort".into(),
            filter_value: cohort_a.clone(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();

        db.create_role(restricted_role("output_ft", false, &["spans"]))
            .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "p_output_ft".into(),
            table_name: "spans".into(),
            role_name: "output_ft".into(),
            filter_column: "output_text".into(),
            filter_value: "needle visible output".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();

        let mut s1 = rich_span(31, 31, "alpha", "a", "prod", "3", "u1");
        s1.kind = trajectdb::model::span::SpanKind::Llm;
        s1.output_text = "needle visible output".into();
        s1.attributes.insert("cohort".into(), text(&cohort_a));

        let mut s1_other = rich_span(33, 33, "alpha", "a", "prod", "4", "u3");
        s1_other.output_text = "plain visible output".into();
        s1_other.attributes.insert("cohort".into(), text(&cohort_a));

        let mut s2 = rich_span(32, 32, "beta", "b", "dev", "gpt-4o", "u2");
        s2.output_text = "needle other output".into();
        s2.attributes.insert("cohort".into(), text(&cohort_b));

        db.ingest_spans(vec![s1, s1_other, s2]).unwrap();

        let su_cohort_pred = format!("attributes.cohort = '{cohort_a}'");
        let check = |db: &TrajectDb, stage: &str| {
            for (role, su_pred, exp_match, exp_not_match) in [
                ("cohort_ft", su_cohort_pred.as_str(), 1, 1),
                ("output_ft", "s.output_text = 'needle visible output'", 1, 0),
            ] {
                let su_match = count(
                    db,
                    &format!("SELECT count() FROM spans AS s WHERE {su_pred} AND MATCHES 'needle'"),
                    None,
                );
                let su_not_match = count(
                    db,
                    &format!("SELECT count() FROM spans AS s WHERE {su_pred} AND NOT MATCHES 'needle'"),
                    None,
                );
                assert_eq!(su_match, JsonValue::Int(exp_match), "{stage} ({role}): superuser MATCHES");
                assert_eq!(su_not_match, JsonValue::Int(exp_not_match), "{stage} ({role}): superuser NOT MATCHES");
                assert_eq!(
                    count(
                        db,
                        "SELECT count() FROM spans AS s WHERE MATCHES 'needle'",
                        Some(role),
                    ),
                    su_match,
                    "{stage} ({role}): unread policy + MATCHES must match superuser"
                );
                assert_eq!(
                    count(
                        db,
                        "SELECT count() FROM spans AS s WHERE NOT MATCHES 'needle'",
                        Some(role),
                    ),
                    su_not_match,
                    "{stage} ({role}): unread policy + NOT MATCHES must match superuser"
                );
                assert_eq!(
                    count(
                        db,
                        "SELECT count() FROM spans AS s WHERE MATCHES 'needle' OR s.model > 5",
                        Some(role),
                    ),
                    JsonValue::Int(1),
                    "{stage} ({role}): unread policy + MATCHES OR numeric comparison must keep visible match without error"
                );
                assert_eq!(
                    count(
                        db,
                        "SELECT count() FROM spans AS s WHERE TRAJECTORY 'LLM(span-31)'",
                        Some(role),
                    ),
                    JsonValue::Int(1),
                    "{stage} ({role}): unread policy + TRAJECTORY must return visible matching span"
                );
            }
        };
        check(&db, "memtable");
        db.flush().unwrap();
        check(&db, "after flush");
    }
}
