//! Function inventory over vendored SQL corpora (`tests/fixtures/function_inventory/*.sql`).
//!
//! Every function a corpus statement calls must be known to the executor's statement validator
//! or appear in the unsupported list in `docs/MIGRATION_CLICKHOUSE.md`, and no listed name may be
//! known to the executor, so the list stays accurate in both directions. Names come from the
//! parsed statement tree (CTEs, subqueries, joins, set operations, aggregates and window
//! calls), not from text matching. The ClickBench and JSONBench corpora also run on small
//! fixtures, and values computed independently from the fixture rows are checked for a subset
//! of the queries. Mutation tests show that the inventory check fails, naming the corpus file
//! and line, when any function the corpora call is unknown, and that the documentation check
//! fails when a known name is listed as unsupported.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use trajectdb::codec::json::JsonValue;
use trajectdb::query::ast::{Expr, SelectItem, SelectStmt, Statement, TableRef};
use trajectdb::query::executor::sql_function_kind;
use trajectdb::query::parser::parse_query;
use trajectdb::storage::custom_tables::CustomRow;
use trajectdb::{DbConfig, QueryResult, SpanId, TrajectDb};

const FIXTURE_DIR: &str = "tests/fixtures/function_inventory";
const UNSUPPORTED_MARKER: &str = "<!-- function-inventory: unsupported -->";

struct Corpus {
    /// File stem, for example `clickbench`.
    name: String,
    /// Repository-relative path used in failure messages.
    display: String,
    header: BTreeMap<String, String>,
    /// `(1-based line number, statement)`.
    statements: Vec<(usize, String)>,
}

fn repo_path(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)
}

/// Every `*.sql` corpus in the fixture directory, in file-name order. Lines starting with `--`
/// are `key: value` header lines; every other non-empty line is one statement.
fn load_corpora() -> Vec<Corpus> {
    let dir = repo_path(FIXTURE_DIR);
    let mut paths: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()))
        .map(|entry| entry.expect("fixture directory entry").path())
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("sql"))
        .collect();
    paths.sort();
    assert!(!paths.is_empty(), "no *.sql corpora in {FIXTURE_DIR}");
    paths
        .into_iter()
        .map(|path| {
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
            let file_name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let name = path
                .file_stem()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let mut header = BTreeMap::new();
            let mut statements = Vec::new();
            for (idx, line) in text.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some(rest) = trimmed.strip_prefix("--") {
                    if let Some((key, value)) = rest.split_once(':') {
                        header.insert(key.trim().to_string(), value.trim().to_string());
                    }
                    continue;
                }
                statements.push((idx + 1, trimmed.to_string()));
            }
            Corpus {
                name,
                display: format!("{FIXTURE_DIR}/{file_name}"),
                header,
                statements,
            }
        })
        .collect()
}

/// Names in the fenced list that follows [`UNSUPPORTED_MARKER`] in
/// `docs/MIGRATION_CLICKHOUSE.md`, spelled as the documentation spells them.
fn documented_unsupported_functions() -> Vec<String> {
    let path = repo_path("docs/MIGRATION_CLICKHOUSE.md");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    let lines: Vec<&str> = text.lines().collect();
    let start = lines
        .iter()
        .position(|l| l.trim() == UNSUPPORTED_MARKER)
        .unwrap_or_else(|| panic!("docs/MIGRATION_CLICKHOUSE.md lacks the {UNSUPPORTED_MARKER} list"));
    assert_eq!(
        lines.get(start + 1).map(|l| l.trim()),
        Some("<!-- illustrative -->"),
        "the unsupported-function list must be a tagged example"
    );
    assert_eq!(
        lines.get(start + 2).map(|l| l.trim()),
        Some("```text"),
        "the unsupported-function list must be a ```text block"
    );
    let mut names = Vec::new();
    for line in &lines[start + 3..] {
        let name = line.trim();
        if name == "```" {
            return names;
        }
        if !name.is_empty() {
            names.push(name.to_string());
        }
    }
    panic!("the unsupported-function list in docs/MIGRATION_CLICKHOUSE.md is not terminated");
}

/// Collects `(function name, is a window call)` for every call in `stmt`. Returns the reason
/// when the statement kind is not walked.
fn walk_statement(stmt: &Statement, out: &mut Vec<(String, bool)>) -> Result<(), &'static str> {
    match stmt {
        Statement::Select(sel) => walk_select(sel, out),
        Statement::SetOp {
            left,
            right,
            order_by,
            ..
        } => {
            walk_statement(left, out)?;
            walk_statement(right, out)?;
            for ob in order_by {
                if let Some(e) = &ob.expr {
                    walk_expr(e, out);
                }
            }
        }
        Statement::Explain(inner)
        | Statement::ExplainAnalyze(inner)
        | Statement::ExplainEstimate(inner) => walk_statement(inner, out)?,
        _ => return Err("only SELECT, set operations and EXPLAIN are walked"),
    }
    Ok(())
}

fn walk_table(table: &TableRef, out: &mut Vec<(String, bool)>) {
    if let TableRef::Subquery(sub) = table {
        walk_select(sub, out);
    }
}

fn walk_select(sel: &SelectStmt, out: &mut Vec<(String, bool)>) {
    for cte in &sel.ctes {
        walk_select(&cte.query, out);
    }
    walk_table(&sel.from, out);
    for join in &sel.joins {
        walk_table(&join.table, out);
        if let Some(on) = &join.on {
            walk_expr(on, out);
        }
    }
    for aj in &sel.array_joins {
        walk_expr(&aj.expr, out);
    }
    for item in &sel.projections {
        if let SelectItem::Expr { expr, .. } = item {
            walk_expr(expr, out);
        }
    }
    if let Some(w) = &sel.where_clause {
        walk_expr(w, out);
    }
    for g in &sel.group_by_exprs {
        walk_expr(g, out);
    }
    if let Some(h) = &sel.having {
        walk_expr(h, out);
    }
    for ob in &sel.order_by {
        if let Some(e) = &ob.expr {
            walk_expr(e, out);
        }
    }
    if let Some((_, by)) = &sel.limit_by {
        for e in by {
            walk_expr(e, out);
        }
    }
    for (_, right) in &sel.set_ops {
        walk_select(right, out);
    }
}

/// No wildcard arm: a new expression kind must be added here before this test compiles.
fn walk_expr(expr: &Expr, out: &mut Vec<(String, bool)>) {
    match expr {
        Expr::Function { name, args } => {
            out.push((name.clone(), false));
            for a in args {
                walk_expr(a, out);
            }
        }
        Expr::Window {
            func,
            args,
            partition_by_exprs,
            order_by,
            ..
        } => {
            out.push((func.clone(), true));
            for a in args {
                walk_expr(a, out);
            }
            for p in partition_by_exprs {
                walk_expr(p, out);
            }
            for ob in order_by {
                if let Some(e) = &ob.expr {
                    walk_expr(e, out);
                }
            }
        }
        Expr::Lambda { body, .. } => walk_expr(body, out),
        Expr::CountDistinct(inner) | Expr::UnaryNeg(inner) | Expr::Not(inner) => {
            walk_expr(inner, out)
        }
        Expr::Cast { expr: inner, .. }
        | Expr::InList { expr: inner, .. }
        | Expr::NotInList { expr: inner, .. }
        | Expr::IsNull { expr: inner, .. } => walk_expr(inner, out),
        Expr::InSubquery { expr: inner, subquery }
        | Expr::NotInSubquery { expr: inner, subquery } => {
            walk_expr(inner, out);
            walk_select(subquery, out);
        }
        Expr::Exists(sub) | Expr::ScalarSubquery(sub) => walk_select(sub, out),
        Expr::Binary { left, right, .. } => {
            walk_expr(left, out);
            walk_expr(right, out);
        }
        Expr::Between {
            expr: inner,
            low,
            high,
            ..
        } => {
            walk_expr(inner, out);
            walk_expr(low, out);
            walk_expr(high, out);
        }
        Expr::Case {
            operand,
            branches,
            else_expr,
        } => {
            if let Some(op) = operand {
                walk_expr(op, out);
            }
            for (cond, value) in branches {
                walk_expr(cond, out);
                walk_expr(value, out);
            }
            if let Some(e) = else_expr {
                walk_expr(e, out);
            }
        }
        Expr::Literal(_)
        | Expr::Ordinal(_)
        | Expr::Column(_)
        | Expr::JsonExtract { .. }
        | Expr::Matches(_)
        | Expr::SimilarTo { .. }
        | Expr::Trajectory(_)
        | Expr::QualifiedTrajectory(_) => {}
    }
}

/// `upstream-commit` value of a corpus copied from an in-repo source whose upstream commit was
/// not recorded. `scripts/refresh_function_inventory.py --write` replaces it with the commit.
const UNPINNED_COMMIT: &str = "not recorded; scripts/refresh_function_inventory.py --write pins one";

/// Each corpus names its source, the in-repo copy it was taken from and its upstream commit (a
/// full 40-hex commit, or the explicit unpinned marker), and holds one terminated statement per
/// line.
#[test]
fn function_inventory_corpora_record_their_source() {
    for corpus in load_corpora() {
        let display = &corpus.display;
        for key in ["corpus", "source-url", "vendored-from", "upstream-commit"] {
            let value = corpus.header.get(key).map(String::as_str).unwrap_or("");
            assert!(!value.is_empty(), "{display}: header line `-- {key}:` is missing or empty");
        }
        let commit = corpus.header["upstream-commit"].as_str();
        let pinned = commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit());
        assert!(
            pinned || commit == UNPINNED_COMMIT,
            "{display}: `-- upstream-commit:` must be a 40-hex commit or `{UNPINNED_COMMIT}`, got `{commit}`"
        );
        assert_eq!(
            corpus.header.get("corpus"),
            Some(&corpus.name),
            "{display}: `-- corpus:` must name the file"
        );
        assert!(
            corpus
                .header
                .get("source-url")
                .is_some_and(|u| u.starts_with("https://")),
            "{display}: `-- source-url:` must be an https URL"
        );
        assert!(!corpus.statements.is_empty(), "{display}: no statements");
        for (line, sql) in &corpus.statements {
            assert!(sql.ends_with(';'), "{display}:{line}: a statement must end with `;`");
        }
    }
}

/// How a function name is classified: `Some(kind)` when the executor knows it, as
/// [`sql_function_kind`] answers. The mutation test passes a classifier with one name removed.
type Classifier<'a> = &'a dyn Fn(&str, bool) -> Option<&'static str>;

/// `(name, class)` mapped to the corpora that call it.
type Inventory = BTreeMap<(String, &'static str), BTreeSet<String>>;

/// Names on the documented unsupported list that `classify` knows, each with the message the
/// inventory test fails with.
fn documented_names_known_to(unsupported: &[String], classify: Classifier<'_>) -> Vec<String> {
    unsupported
        .iter()
        .filter(|name| {
            let upper = name.to_ascii_uppercase();
            classify(&upper, false).is_some() || classify(&upper, true).is_some()
        })
        .map(|name| {
            format!(
                "docs/MIGRATION_CLICKHOUSE.md lists `{name}` as unsupported, but the executor \
                 knows it; remove it from the list"
            )
        })
        .collect()
}

/// Classifies every call in `corpora`. Returns the inventory and one failure, naming the
/// function, the corpus file and the line, for each call that `classify` does not know and the
/// unsupported list does not name.
fn classify_corpus_calls(
    corpora: &[Corpus],
    unsupported_upper: &BTreeSet<String>,
    classify: Classifier<'_>,
) -> (Inventory, Vec<String>) {
    let mut inventory = Inventory::new();
    let mut failures: Vec<String> = Vec::new();
    for corpus in corpora {
        let display = &corpus.display;
        for (line, sql) in &corpus.statements {
            let stmt = parse_query(sql)
                .unwrap_or_else(|e| panic!("{display}:{line}: parse error: {e}\n{sql}"));
            let mut calls = Vec::new();
            if let Err(reason) = walk_statement(&stmt, &mut calls) {
                panic!("{display}:{line}: {reason}\n{sql}");
            }
            for (name, window) in calls {
                let class = match classify(&name, window) {
                    Some(kind) => kind,
                    None if unsupported_upper.contains(&name) => "listed unsupported",
                    None => {
                        let what = if window { "window function" } else { "function" };
                        failures.push(format!(
                            "{display}:{line}: {what} {name} is unknown to the executor and not \
                             listed as unsupported in docs/MIGRATION_CLICKHOUSE.md"
                        ));
                        "unknown"
                    }
                };
                inventory
                    .entry((name, class))
                    .or_default()
                    .insert(corpus.name.clone());
            }
        }
    }
    (inventory, failures)
}

/// Every function a corpus calls is known to the executor or documented as unsupported, and
/// every documented unsupported name is unknown to the executor. The inventory is printed.
#[test]
fn function_inventory_corpora_use_only_known_or_documented_functions() {
    let unsupported = documented_unsupported_functions();
    assert!(!unsupported.is_empty(), "the unsupported-function list is empty");
    let known_listed = documented_names_known_to(&unsupported, &sql_function_kind);
    assert!(known_listed.is_empty(), "{}", known_listed.join("\n"));
    let unsupported_upper: BTreeSet<String> =
        unsupported.iter().map(|n| n.to_ascii_uppercase()).collect();

    let (inventory, failures) =
        classify_corpus_calls(&load_corpora(), &unsupported_upper, &sql_function_kind);

    println!("function inventory: {} distinct names", inventory.len());
    for ((name, class), corpora) in &inventory {
        let used_by = corpora.iter().cloned().collect::<Vec<_>>().join(", ");
        println!("  {name}: {class} ({used_by})");
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    // The walk reaches projections and aggregates in both benchmark corpora.
    let names: BTreeSet<&str> = inventory.keys().map(|(n, _)| n.as_str()).collect();
    for expected in ["COUNT", "SUM", "AVG", "UNIQEXACT", "FROMUNIXTIMESTAMP64MICRO"] {
        assert!(
            names.contains(expected),
            "{expected} missing from the inventory: {names:?}"
        );
    }
}

/// Mutation check of the inventory test. For each known function the corpora call, a
/// classifier that no longer knows that one name makes the check fail at every corpus line that
/// calls it, naming the function, the corpus file and the line.
#[test]
fn function_inventory_fails_when_a_called_function_is_unknown() {
    let corpora = load_corpora();
    let unsupported_upper: BTreeSet<String> = documented_unsupported_functions()
        .iter()
        .map(|n| n.to_ascii_uppercase())
        .collect();
    let (inventory, failures) =
        classify_corpus_calls(&corpora, &unsupported_upper, &sql_function_kind);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    let known: BTreeSet<(String, bool)> = inventory
        .keys()
        .filter(|(_, class)| *class != "listed unsupported")
        .map(|(name, class)| (name.clone(), *class == "window"))
        .collect();
    assert!(!known.is_empty(), "the corpora call no known function");
    for (removed, removed_window) in &known {
        let mutated = |name: &str, window: bool| {
            if name == removed.as_str() && window == *removed_window {
                None
            } else {
                sql_function_kind(name, window)
            }
        };
        let (_, failures) = classify_corpus_calls(&corpora, &unsupported_upper, &mutated);
        let what = if *removed_window { "window function" } else { "function" };
        let mut expected = Vec::new();
        for corpus in &corpora {
            for (line, sql) in &corpus.statements {
                let mut calls = Vec::new();
                walk_statement(&parse_query(sql).unwrap(), &mut calls).unwrap();
                if calls
                    .iter()
                    .any(|(name, window)| name == removed && window == removed_window)
                {
                    expected.push(format!("{}:{line}: {what} {removed} ", corpus.display));
                }
            }
        }
        assert!(!expected.is_empty(), "{removed}: no corpus line calls it");
        for prefix in &expected {
            assert!(
                failures.iter().any(|f| f.starts_with(prefix.as_str())),
                "without {removed} the check must fail at `{prefix}`: {failures:?}"
            );
        }
        for failure in &failures {
            assert!(
                expected.iter().any(|prefix| failure.starts_with(prefix.as_str())),
                "without {removed} only its calls may fail: {failure}"
            );
        }
    }
}

/// Mutation check of the documentation check: a name the executor knows, added to the
/// unsupported list, is reported with the spelling the documentation uses.
#[test]
fn function_inventory_rejects_a_known_name_on_the_unsupported_list() {
    let listed = documented_unsupported_functions();
    assert!(documented_names_known_to(&listed, &sql_function_kind).is_empty());
    for name in ["count", "uniqExact", "fromUnixTimestamp64Micro"] {
        let mut mutated = listed.clone();
        mutated.push(name.to_string());
        let errors = documented_names_known_to(&mutated, &sql_function_kind);
        assert_eq!(errors.len(), 1, "{name}: {errors:?}");
        assert!(errors[0].contains(&format!("`{name}`")), "{name}: {errors:?}");
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_function_inventory_{tag}_{}_{}",
            std::process::id(),
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The ClickBench `hits` columns the 43 queries read, with the ClickBench DDL types.
const HITS_DDL: &str = "CREATE TABLE hits (WatchID BIGINT NOT NULL, Title TEXT NOT NULL, \
     EventTime TIMESTAMP NOT NULL, EventDate DATE NOT NULL, CounterID INTEGER NOT NULL, \
     ClientIP INTEGER NOT NULL, RegionID INTEGER NOT NULL, UserID BIGINT NOT NULL, \
     URL TEXT NOT NULL, Referer TEXT NOT NULL, IsRefresh SMALLINT NOT NULL, \
     ResolutionWidth SMALLINT NOT NULL, MobilePhone SMALLINT NOT NULL, \
     MobilePhoneModel TEXT NOT NULL, TraficSourceID SMALLINT NOT NULL, \
     SearchEngineID SMALLINT NOT NULL, SearchPhrase TEXT NOT NULL, AdvEngineID SMALLINT NOT NULL, \
     WindowClientWidth SMALLINT NOT NULL, WindowClientHeight SMALLINT NOT NULL, \
     IsLink SMALLINT NOT NULL, IsDownload SMALLINT NOT NULL, DontCountHits SMALLINT NOT NULL, \
     RefererHash BIGINT NOT NULL, URLHash BIGINT NOT NULL, \
     PRIMARY KEY (CounterID, EventDate, UserID, EventTime, WatchID))";

/// The `UserID` ClickBench Q19 looks up.
const Q19_USER_ID: i64 = 435_090_932_899_640_449;
const HITS_ROWS: i64 = 1_000;

/// Deterministic `hits` row `i`: values cover the filters of every query (`CounterID = 62`,
/// July 2013 dates, Google URLs and referers, the Q40 and Q41 hashes, Int64 ids above 2^53).
fn hit_row(i: i64) -> CustomRow {
    let int = JsonValue::Int;
    let text = JsonValue::String;
    let day = 1 + i % 31;
    let mut r: CustomRow = BTreeMap::new();
    r.insert("WatchID".into(), int(9_300_000_000_000_000 + i));
    let title = if i % 7 == 0 {
        format!("Google page {}", i % 5)
    } else {
        format!("Page {}", i % 13)
    };
    r.insert("Title".into(), text(title));
    r.insert(
        "EventTime".into(),
        text(format!(
            "2013-07-{day:02} {:02}:{:02}:{:02}",
            i % 24,
            (i * 7) % 60,
            (i * 13) % 60
        )),
    );
    r.insert("EventDate".into(), text(format!("2013-07-{day:02}")));
    r.insert("CounterID".into(), int(if i % 3 == 0 { 62 } else { 100 + i % 5 }));
    r.insert("ClientIP".into(), int(1_000 + i % 50));
    r.insert("RegionID".into(), int(200 + i % 17));
    let user_id = if i % 100 == 0 {
        Q19_USER_ID
    } else {
        9_007_199_254_740_993 + (i % 37) * 2
    };
    r.insert("UserID".into(), int(user_id));
    let url = match i % 4 {
        0 => format!("https://www.google.com/search?q={}", i % 9),
        1 => String::new(),
        _ => format!("https://example.org/p/{}", i % 23),
    };
    r.insert("URL".into(), text(url));
    let referer = match i % 3 {
        0 => format!("https://www.google.com/url?q={}", i % 11),
        1 => String::new(),
        _ => format!("http://news.example.net/a/{}", i % 7),
    };
    r.insert("Referer".into(), text(referer));
    r.insert("IsRefresh".into(), int(i64::from(i % 5 == 0)));
    r.insert("ResolutionWidth".into(), int((i * 37) % 2_000));
    r.insert("MobilePhone".into(), int(i % 6));
    let model = if i % 4 == 0 {
        String::new()
    } else {
        format!("model-{}", i % 5)
    };
    r.insert("MobilePhoneModel".into(), text(model));
    r.insert("TraficSourceID".into(), int([-1, 0, 6][(i % 3) as usize]));
    r.insert("SearchEngineID".into(), int(i % 4));
    let phrase = if i % 3 == 0 {
        String::new()
    } else {
        format!("phrase {}", i % 19)
    };
    r.insert("SearchPhrase".into(), text(phrase));
    r.insert("AdvEngineID".into(), int(if i % 8 == 0 { i % 5 } else { 0 }));
    r.insert("WindowClientWidth".into(), int(800 + (i % 5) * 100));
    r.insert("WindowClientHeight".into(), int(600 + (i % 3) * 100));
    r.insert("IsLink".into(), int(i64::from(i % 9 == 0)));
    r.insert("IsDownload".into(), int(0));
    r.insert("DontCountHits".into(), int(i64::from(i % 10 == 0)));
    let referer_hash = if i % 50 == 0 {
        3_594_120_000_172_545_465
    } else {
        i * 1_000_003
    };
    r.insert("RefererHash".into(), int(referer_hash));
    let url_hash = if i % 40 == 0 {
        2_868_770_270_353_813_622
    } else {
        i * 7_919
    };
    r.insert("URLHash".into(), int(url_hash));
    r
}

/// Deterministic Bluesky events: commits over four collections (every fifth a delete) and an
/// identity event every twelfth line, spread over about four hours.
fn bluesky_lines() -> Vec<String> {
    const BASE_US: i64 = 1_732_197_600_000_000;
    const COLLECTIONS: [&str; 4] = [
        "app.bsky.feed.post",
        "app.bsky.feed.like",
        "app.bsky.feed.repost",
        "app.bsky.graph.follow",
    ];
    (0..240i64)
        .map(|i| {
            let did = format!("did:plc:u{}", i % 17);
            let time_us = BASE_US + i * 60_000_017;
            if i % 12 == 11 {
                return format!(
                    r#"{{"did":"{did}","time_us":{time_us},"kind":"identity","identity":{{"did":"{did}","handle":"h.bsky.social","seq":1}}}}"#
                );
            }
            let op = if i % 5 == 4 { "delete" } else { "create" };
            let col = COLLECTIONS[(i % 4) as usize];
            format!(
                r#"{{"did":"{did}","time_us":{time_us},"kind":"commit","commit":{{"rev":"rev1","operation":"{op}","collection":"{col}","rkey":"rk1","record":{{"$type":"{col}"}}}}}}"#
            )
        })
        .collect()
}

fn int_at(res: &QueryResult, query: &str, row: usize, col: usize) -> i64 {
    res.rows
        .get(row)
        .and_then(|r| r.get(col))
        .and_then(JsonValue::as_i64)
        .unwrap_or_else(|| panic!("{query}: no integer at row {row}, column {col}: {:?}", res.rows))
}

fn float_at(res: &QueryResult, query: &str, row: usize, col: usize) -> f64 {
    res.rows
        .get(row)
        .and_then(|r| r.get(col))
        .and_then(JsonValue::as_f64)
        .unwrap_or_else(|| panic!("{query}: no number at row {row}, column {col}: {:?}", res.rows))
}

/// Sum of the integer column `col` over every result row.
fn column_sum(res: &QueryResult, query: &str, col: usize) -> i64 {
    (0..res.rows.len()).map(|row| int_at(res, query, row, col)).sum()
}

/// The integer column `col` of every result row, in result order.
fn column_values(res: &QueryResult, query: &str, col: usize) -> Vec<i64> {
    (0..res.rows.len()).map(|row| int_at(res, query, row, col)).collect()
}

/// The `limit` largest group sizes of `keys`, largest first: the count column of
/// `GROUP BY key ORDER BY count DESC LIMIT limit`, whatever order tied groups take.
fn top_counts<K: Ord>(keys: impl IntoIterator<Item = K>, limit: usize) -> Vec<i64> {
    let mut counts: BTreeMap<K, i64> = BTreeMap::new();
    for key in keys {
        *counts.entry(key).or_default() += 1;
    }
    let mut sizes: Vec<i64> = counts.into_values().collect();
    sizes.sort_unstable_by(|a, b| b.cmp(a));
    sizes.truncate(limit);
    sizes
}

fn find_corpus<'a>(corpora: &'a [Corpus], name: &str) -> &'a Corpus {
    corpora
        .iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("{FIXTURE_DIR}/{name}.sql is missing"))
}

/// Runs every statement of `corpus` on `db`. Returns the results in statement order, and adds a
/// failure per statement that errors (the results then hold only the successful statements).
fn run_corpus(db: &TrajectDb, corpus: &Corpus, failures: &mut Vec<String>) -> Vec<QueryResult> {
    let display = &corpus.display;
    let mut results = Vec::with_capacity(corpus.statements.len());
    for (line, sql) in &corpus.statements {
        match db.query(sql) {
            Ok(res) => results.push(res),
            Err(e) => failures.push(format!("{display}:{line}: {e}\n  {sql}")),
        }
    }
    results
}

/// Every ClickBench and JSONBench statement runs on a fixture (part flushed to a segment, part
/// in the memtable) without an error, and the queries whose result follows directly from the
/// fixture rows return those values.
#[test]
fn function_inventory_benchmark_corpora_run_on_fixtures() {
    let dir = TempDir::new("run");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    db.query(HITS_DDL).unwrap();
    let rows: Vec<CustomRow> = (0..HITS_ROWS).map(hit_row).collect();
    let (flushed, in_memtable) = rows.split_at(600);
    db.custom_tables().insert_rows("hits", flushed.to_vec()).unwrap();
    db.custom_tables().flush_table("hits").unwrap();
    db.custom_tables()
        .insert_rows("hits", in_memtable.to_vec())
        .unwrap();

    db.query("CREATE TABLE bluesky (data JSON) ENGINE = MergeTree")
        .unwrap();
    let lines = bluesky_lines();
    for half in lines.chunks(lines.len() / 2) {
        let slices: Vec<&[u8]> = half.iter().map(String::as_bytes).collect();
        db.ingest_ndjson_json_column_no_wal("bluesky", "data", &slices)
            .unwrap();
    }

    let corpora = load_corpora();
    let clickbench = find_corpus(&corpora, "clickbench");
    let jsonbench = find_corpus(&corpora, "jsonbench");
    assert_eq!(clickbench.statements.len(), 43, "ClickBench has 43 queries (Q00-Q42)");
    assert_eq!(jsonbench.statements.len(), 5, "JSONBench has 5 queries (Q1-Q5)");

    let mut failures = Vec::new();
    let cb = run_corpus(&db, clickbench, &mut failures);
    let jb = run_corpus(&db, jsonbench, &mut failures);
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    // ClickBench values computed from the fixture rows. Result row and column positions follow
    // the select lists in clickbench.sql.
    let ints = |name: &str| -> Vec<i64> {
        rows.iter()
            .map(|r| r[name].as_i64().expect("integer fixture value"))
            .collect()
    };
    let adv = ints("AdvEngineID");
    let widths = ints("ResolutionWidth");
    let users = ints("UserID");
    let width_sum: i64 = widths.iter().sum();

    assert_eq!(int_at(&cb[0], "Q00", 0, 0), HITS_ROWS, "Q00 COUNT(*)");
    let adv_nonzero = adv.iter().filter(|&&a| a != 0).count() as i64;
    assert_eq!(int_at(&cb[1], "Q01", 0, 0), adv_nonzero, "Q01");
    assert_eq!(int_at(&cb[2], "Q02", 0, 0), adv.iter().sum::<i64>(), "Q02 SUM(AdvEngineID)");
    assert_eq!(int_at(&cb[2], "Q02", 0, 1), HITS_ROWS, "Q02 COUNT(*)");
    let avg_width = width_sum as f64 / HITS_ROWS as f64;
    let got_avg = float_at(&cb[2], "Q02", 0, 2);
    assert!(
        (got_avg - avg_width).abs() <= 1e-9 * avg_width.abs().max(1.0),
        "Q02 AVG(ResolutionWidth): got {got_avg}, want {avg_width}"
    );
    let distinct_users = users.iter().collect::<BTreeSet<_>>().len() as i64;
    assert_eq!(int_at(&cb[4], "Q04", 0, 0), distinct_users, "Q04 COUNT(DISTINCT UserID)");
    let q19_rows = users.iter().filter(|&&u| u == Q19_USER_ID).count();
    assert_eq!(cb[19].rows.len(), q19_rows, "Q19 row count");
    for row in 0..q19_rows {
        assert_eq!(int_at(&cb[19], "Q19", row, 0), Q19_USER_ID, "Q19 UserID above 2^53");
    }
    let google_urls = rows
        .iter()
        .filter(|r| r["URL"].as_str().is_some_and(|s| s.contains("google")))
        .count() as i64;
    assert_eq!(int_at(&cb[20], "Q20", 0, 0), google_urls, "Q20 URL LIKE '%google%'");
    let q29 = &cb[29];
    let q29_row = q29.rows.first().expect("Q29 returns one row");
    assert_eq!(q29_row.len(), 90, "Q29 has 90 sums");
    for (k, cell) in q29_row.iter().enumerate() {
        let want = width_sum + k as i64 * HITS_ROWS;
        assert_eq!(cell.as_i64(), Some(want), "Q29 SUM(ResolutionWidth + {k})");
    }

    // More ClickBench values. A `GROUP BY ... ORDER BY count DESC LIMIT n` result is checked by
    // its count column, which tie order cannot change, and by values that follow from each row.
    let texts = |name: &str| -> Vec<String> {
        rows.iter()
            .map(|r| r[name].as_str().expect("text fixture value").to_string())
            .collect()
    };
    let phrases = texts("SearchPhrase");
    let urls = texts("URL");
    let regions = ints("RegionID");
    let client_ips = ints("ClientIP");
    let counters = ints("CounterID");
    let refresh = ints("IsRefresh");
    let dont_count = ints("DontCountHits");

    let distinct_phrases = phrases.iter().collect::<BTreeSet<_>>().len() as i64;
    assert_eq!(int_at(&cb[5], "Q05", 0, 0), distinct_phrases, "Q05 COUNT(DISTINCT SearchPhrase)");

    let adv_groups = adv.iter().filter(|&&a| a != 0).collect::<BTreeSet<_>>().len();
    assert_eq!(cb[7].rows.len(), adv_groups, "Q07 one row per nonzero AdvEngineID");
    assert_eq!(
        column_values(&cb[7], "Q07", 1),
        top_counts(adv.iter().filter(|&&a| a != 0), adv_groups),
        "Q07 COUNT(*) per AdvEngineID"
    );

    let mut region_users: BTreeMap<i64, BTreeSet<i64>> = BTreeMap::new();
    for (region, user) in regions.iter().zip(&users) {
        region_users.entry(*region).or_default().insert(*user);
    }
    let mut region_distinct: Vec<i64> = region_users.values().map(|s| s.len() as i64).collect();
    region_distinct.sort_unstable_by(|a, b| b.cmp(a));
    region_distinct.truncate(10);
    assert_eq!(
        column_values(&cb[8], "Q08", 1),
        region_distinct,
        "Q08 COUNT(DISTINCT UserID) per RegionID"
    );

    assert_eq!(
        column_values(&cb[12], "Q12", 1),
        top_counts(phrases.iter().filter(|p| !p.is_empty()), 10),
        "Q12 COUNT(*) per SearchPhrase"
    );
    assert_eq!(
        column_values(&cb[15], "Q15", 1),
        top_counts(users.iter(), 10),
        "Q15 COUNT(*) per UserID"
    );

    // Q21: rows with a Google URL and a search phrase, grouped by phrase, with MIN(URL).
    let q21_rows: Vec<(&String, &String)> = phrases
        .iter()
        .zip(&urls)
        .filter(|(p, u)| !p.is_empty() && u.contains("google"))
        .collect();
    assert_eq!(
        column_values(&cb[21], "Q21", 2),
        top_counts(q21_rows.iter().map(|(p, _)| *p), 10),
        "Q21 COUNT(*) per SearchPhrase"
    );
    for row in &cb[21].rows {
        let phrase = row
            .first()
            .and_then(JsonValue::as_str)
            .unwrap_or_else(|| panic!("Q21: no SearchPhrase in {row:?}"));
        let want = q21_rows
            .iter()
            .filter(|(p, _)| p.as_str() == phrase)
            .map(|(_, u)| u.as_str())
            .min();
        assert_eq!(row.get(1).and_then(JsonValue::as_str), want, "Q21 MIN(URL) for {phrase}");
    }

    assert_eq!(
        column_values(&cb[33], "Q33", 1),
        top_counts(urls.iter(), 10),
        "Q33 COUNT(*) per URL"
    );

    // Q35: `ClientIP - k` in every row.
    assert_eq!(
        column_values(&cb[35], "Q35", 4),
        top_counts(client_ips.iter(), 10),
        "Q35 COUNT(*) per ClientIP"
    );
    for row in 0..cb[35].rows.len() {
        let ip = int_at(&cb[35], "Q35", row, 0);
        for (col, k) in [(1usize, 1i64), (2, 2), (3, 3)] {
            assert_eq!(int_at(&cb[35], "Q35", row, col), ip - k, "Q35 ClientIP - {k}");
        }
    }

    // Q36: CounterID 62 in July 2013 (every fixture date), counted, not refreshed, URL set.
    let q36_urls = (0..rows.len())
        .filter(|&i| counters[i] == 62 && dont_count[i] == 0 && refresh[i] == 0)
        .filter(|&i| !urls[i].is_empty())
        .map(|i| &urls[i]);
    assert_eq!(
        column_values(&cb[36], "Q36", 1),
        top_counts(q36_urls, 10),
        "Q36 PageViews per URL"
    );

    // JSONBench: Q1 groups every event (identity events form the NULL group), Q2 every created
    // commit.
    let created_commits = lines
        .iter()
        .filter(|l| l.contains(r#""kind":"commit""#) && l.contains(r#""operation":"create""#))
        .count() as i64;
    assert_eq!(column_sum(&jb[0], "JSONBench Q1", 1), lines.len() as i64, "JSONBench Q1");
    assert_eq!(column_sum(&jb[1], "JSONBench Q2", 1), created_commits, "JSONBench Q2");
    assert!(!jb[2].rows.is_empty(), "JSONBench Q3 returned no rows");
    for (q, res) in [("JSONBench Q4", &jb[3]), ("JSONBench Q5", &jb[4])] {
        assert!(
            (1..=3).contains(&res.rows.len()),
            "{q}: expected 1 to 3 rows, got {:?}",
            res.rows
        );
    }
}
