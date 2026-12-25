//! Recursive-descent parser for ANSI SQL + ATQL Agent, RL, Memory, Robotics & Admin Commands
//! with strict recursion-depth protection.

use crate::error::{DbError, Result};
use crate::query::ast::*;
use crate::query::lexer::{tokenize_query, tokenize_query_with_dialect_with_double_quotes, SqlDialect, Token};
use crate::storage::custom_tables::ColumnEncryption;
use crate::storage::relations::ColumnDef;

const MAX_PARSE_DEPTH: usize = 64;
const MAX_BINARY_CHAIN_DEPTH: usize = 128;
const MAX_BOOLEAN_TERMS: usize = 128;

pub fn parse_query(sql: &str) -> Result<Statement> {
    parse_query_with_dialect(sql, SqlDialect::Standard)
}

pub fn parse_query_with_dialect(sql: &str, dialect: SqlDialect) -> Result<Statement> {
    parse_query_in_database(sql, dialect, None)
}

pub(crate) fn parse_query_in_database(
    sql: &str,
    dialect: SqlDialect,
    database: Option<&str>,
) -> Result<Statement> {
    parse_query_inner(sql, true, dialect, database.filter(|d| !d.is_empty() && !d.eq_ignore_ascii_case("default")))
}

fn parse_query_inner(
    sql: &str,
    allow_view_ddl: bool,
    dialect: SqlDialect,
    create_database: Option<&str>,
) -> Result<Statement> {
    let trimmed = sql.trim().trim_end_matches(';').trim();
    if allow_view_ddl {
        let upper = trimmed.to_ascii_uppercase();
        // Intercept `PREPARE <name> AS <sql_template>` preserving `$1`, `$2` placeholders verbatim!
        if upper.starts_with("PREPARE ")
            && let Some(as_pos) = upper.find(" AS ")
        {
            let header = trimmed[..as_pos].trim();
            let sql_template = trimmed[as_pos + 4..].trim().to_string();
            let parts: Vec<&str> = header.split_whitespace().collect();
            if parts.len() == 2
                && parts[0].eq_ignore_ascii_case("PREPARE")
                && !sql_template.is_empty()
            {
                let name = if crate::query::lexer::backtick_quoted_ident_enabled() {
                    parts[1].trim_matches('\'').trim_matches('"').trim_matches('`')
                } else {
                    parts[1].trim_matches('\'').trim_matches('"')
                }
                .to_string();
                return Ok(Statement::PrepareStmt { name, sql_template });
            }
        }
        // Intercept legacy `CREATE MATERIALIZED VIEW <name> AS <query_sql>` before tokenizing to preserve
        // exact SQL text, EXCEPT when ClickHouse DDL clauses (`OR REPLACE`, `IF NOT EXISTS`, `TO`,
        // `ENGINE`, `ORDER BY`) or `*State` combinators are used (those route to `CreateClickHouseMv`).
        if upper.starts_with("CREATE ")
            && upper.contains("MATERIALIZED VIEW ")
            && let Some(as_pos) = upper.find(" AS ")
        {
            let header = trimmed[..as_pos].trim();
            let query_sql = trimmed[as_pos + 4..].trim().to_string();
            let parts: Vec<&str> = header.split_whitespace().collect();
            if parts.len() == 4
                && parts[0].eq_ignore_ascii_case("CREATE")
                && parts[1].eq_ignore_ascii_case("MATERIALIZED")
                && parts[2].eq_ignore_ascii_case("VIEW")
                && !query_sql.is_empty()
            {
                let name = if crate::query::lexer::backtick_quoted_ident_enabled() {
                    parts[3].trim_matches('\'').trim_matches('"').trim_matches('`')
                } else {
                    parts[3].trim_matches('\'').trim_matches('"')
                }
                .to_string();
                // Validate the inner SQL parses cleanly (forbidding nested CREATE VIEW DDL!).
                let inner_stmt = parse_query_inner(&query_sql, false, dialect, None)?;
                if !matches!(&inner_stmt, Statement::Select(_) | Statement::SetOp { .. }) {
                    return Err(DbError::QueryParse(
                        "CREATE MATERIALIZED VIEW body must be a SELECT or UNION query".into(),
                    ));
                }
                let uses_state_combinator = matches!(&inner_stmt, Statement::Select(sel) if select_uses_mv_state_combinators(sel));
                if !uses_state_combinator {
                    return Ok(Statement::CreateMaterializedView { name, query_sql });
                }
            }
        }

        // Intercept standard & ClickHouse `CREATE [OR REPLACE] VIEW [IF NOT EXISTS] <name> [ON CLUSTER ...] AS <select>`
        // preserving exact raw SQL text after `AS` for live view evaluation!
        if let Some(view_res) = try_parse_create_view(trimmed, dialect) {
            return view_res;
        }
    } else if eat_header_kw(trimmed, "CREATE").is_some() {
        return Err(DbError::QueryParse(
            "nested CREATE DDL is not allowed inside a view body".into(),
        ));
    }

    let (tokens, double_quoted_positions) =
        tokenize_query_with_dialect_with_double_quotes(sql, dialect)?;
    let mut p = Parser {
        create_database,
        tokens,
        double_quoted_positions,
        pos: 0,
        depth: 0,
        expr_nodes: 0,
        in_where_or_on: false,
    };
    let stmt = p.parse_statement()?;
    if matches!(p.peek(), Token::Semicolon) {
        p.advance();
    }
    if !matches!(p.peek(), Token::Eof) {
        return Err(DbError::QueryParse(format!(
            "unexpected trailing token: {:?}",
            p.peek()
        )));
    }
    Ok(stmt)
}

/// Skip leading whitespace and SQL comments (`-- ...` and `/* ... */`) and return the remaining slice.
fn skip_ws_and_comments(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("--") {
            match rest.find('\n') {
                Some(idx) => s = &rest[idx + 1..],
                None => return "",
            }
        } else if let Some(rest) = s.strip_prefix("/*") {
            match rest.find("*/") {
                Some(idx) => s = &rest[idx + 2..],
                None => return "",
            }
        } else {
            return s;
        }
    }
}

/// Consume a single SQL keyword/word (case-insensitive) if present at the start of `s` (after comments/ws).
fn eat_header_kw<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let s = skip_ws_and_comments(s);
    let prefix = s.get(..kw.len())?;
    if !prefix.eq_ignore_ascii_case(kw) {
        return None;
    }
    let after = &s[kw.len()..];
    if let Some(ch) = after.chars().next()
        && (ch.is_ascii_alphanumeric() || ch == '_')
    {
        return None;
    }
    Some(after)
}

/// Consume a possibly-quoted identifier or single-quoted string token from the header.
fn eat_header_ident(s: &str) -> Option<(String, &str)> {
    let s = skip_ws_and_comments(s);
    let first = s.chars().next()?;
    if first == '\'' || first == '"' || first == '`' {
        let quote = first;
        let mut chars = s[quote.len_utf8()..].char_indices();
        let mut val = String::new();
        while let Some((idx, ch)) = chars.next() {
            if ch == '\\' && quote != '`' {
                if let Some((_, esc)) = chars.next() {
                    val.push(esc);
                }
                continue;
            }
            if ch == quote {
                let rest = &s[quote.len_utf8() + idx + ch.len_utf8()..];
                if rest.starts_with(quote) {
                    val.push(quote);
                    let _ = chars.next();
                    continue;
                }
                return Some((val, rest));
            }
            val.push(ch);
        }
        return None;
    }
    let end = s
        .char_indices()
        .find(|(_, c)| !(c.is_ascii_alphanumeric() || *c == '_' || *c == '$'))
        .map(|(i, _)| i)
        .unwrap_or(s.len());
    if end == 0 {
        return None;
    }
    Some((s[..end].to_string(), &s[end..]))
}

/// Parse `CREATE [OR REPLACE] VIEW [IF NOT EXISTS] [db.]<name> [ON CLUSTER ...] [(c1, c2, ...)] [COMMENT '...'] AS <select>`.
fn try_parse_create_view(sql: &str, dialect: SqlDialect) -> Option<Result<Statement>> {
    let mut rest = eat_header_kw(sql, "CREATE")?;
    let or_replace = if let Some(r1) = eat_header_kw(rest, "OR") {
        let r2 = eat_header_kw(r1, "REPLACE")?;
        rest = r2;
        true
    } else {
        false
    };
    // Must be plain `VIEW` (not `MATERIALIZED VIEW`).
    rest = eat_header_kw(rest, "VIEW")?;
    let if_not_exists = if let Some(r1) = eat_header_kw(rest, "IF") {
        let r2 = match eat_header_kw(r1, "NOT") {
            Some(r) => r,
            None => return Some(Err(DbError::QueryParse("expected NOT after IF in CREATE VIEW".into()))),
        };
        let r3 = match eat_header_kw(r2, "EXISTS") {
            Some(r) => r,
            None => return Some(Err(DbError::QueryParse("expected EXISTS after IF NOT in CREATE VIEW".into()))),
        };
        rest = r3;
        true
    } else {
        false
    };

    let (first_ident, after_first) = match eat_header_ident(rest) {
        Some(v) => v,
        None => return Some(Err(DbError::QueryParse("expected view name in CREATE VIEW".into()))),
    };
    let after_first_ws = skip_ws_and_comments(after_first);
    let (name, after_name) = if let Some(after_dot) = after_first_ws.strip_prefix('.') {
        match eat_header_ident(after_dot) {
            Some((tbl, r)) => (format!("{first_ident}.{tbl}"), r),
            None => return Some(Err(DbError::QueryParse("expected view name after '.' in CREATE VIEW".into()))),
        }
    } else {
        (first_ident, after_first)
    };
    rest = after_name;

    // Optional ClickHouse `ON CLUSTER <name>`, ANSI column list `(c1, c2, ...)`, and `COMMENT '...'` before `AS`.
    let mut columns: Vec<String> = Vec::new();
    loop {
        if let Some(r1) = eat_header_kw(rest, "ON")
            && let Some(r2) = eat_header_kw(r1, "CLUSTER")
        {
            match eat_header_ident(r2) {
                Some((_, r3)) => {
                    rest = r3;
                    continue;
                }
                None => {
                    return Some(Err(DbError::QueryParse(
                        "expected cluster name after ON CLUSTER in CREATE VIEW".into(),
                    )));
                }
            }
        }
        if let Some(r1) = eat_header_kw(rest, "COMMENT") {
            match eat_header_ident(r1) {
                Some((_, r2)) => {
                    rest = r2;
                    continue;
                }
                None => {
                    return Some(Err(DbError::QueryParse(
                        "expected comment string after COMMENT in CREATE VIEW".into(),
                    )));
                }
            }
        }
        if columns.is_empty()
            && let Some(after_lparen) = skip_ws_and_comments(rest).strip_prefix('(')
        {
            let mut cur = skip_ws_and_comments(after_lparen);
            if cur.starts_with(')') {
                return Some(Err(DbError::QueryParse(
                    "CREATE VIEW column list cannot be empty".into(),
                )));
            }
            loop {
                let (col, after_col) = match eat_header_ident(cur) {
                    Some(v) => v,
                    None => {
                        return Some(Err(DbError::QueryParse(
                            "expected column name in CREATE VIEW (...) column list".into(),
                        )));
                    }
                };
                columns.push(col);
                cur = skip_ws_and_comments(after_col);
                if let Some(after_comma) = cur.strip_prefix(',') {
                    cur = skip_ws_and_comments(after_comma);
                    continue;
                }
                if let Some(after_rparen) = cur.strip_prefix(')') {
                    rest = after_rparen;
                    break;
                }
                return Some(Err(DbError::QueryParse(
                    "expected ',' or ')' in CREATE VIEW column list".into(),
                )));
            }
            continue;
        }
        break;
    }

    let after_as = match eat_header_kw(rest, "AS") {
        Some(r) => r,
        None => {
            return Some(Err(DbError::QueryParse(
                "expected AS <SELECT ...> in CREATE VIEW".into(),
            )));
        }
    };
    let query_sql = skip_ws_and_comments(after_as)
        .trim_end_matches(';')
        .trim()
        .to_string();
    if query_sql.is_empty() {
        return Some(Err(DbError::QueryParse(
            "empty SELECT body in CREATE VIEW".into(),
        )));
    }
    match parse_query_inner(&query_sql, false, dialect, None) {
        Ok(Statement::Select(_)) | Ok(Statement::SetOp { .. }) => Some(Ok(Statement::CreateView {
            name,
            or_replace,
            if_not_exists,
            columns,
            query_sql,
        })),
        Ok(_) => Some(Err(DbError::QueryParse(
            "CREATE VIEW body must be a SELECT or UNION query".into(),
        ))),
        Err(e) => Some(Err(e)),
    }
}

const MAX_EXPR_NODES: usize = 2_048;

struct Parser<'a> {
    // Non-default CREATE must retain the custom schema, even without an ENGINE clause.
    create_database: Option<&'a str>,
    tokens: Vec<Token>,
    /// Sorted indices of `Token::StringLit` tokens lexed from SQL double-quoted identifiers.
    double_quoted_positions: Vec<usize>,
    pos: usize,
    depth: usize,
    expr_nodes: usize,
    in_where_or_on: bool,
}

impl Parser<'_> {
    fn parse_expr_in_where_or_on(&mut self) -> Result<Expr> {
        let prev = self.in_where_or_on;
        self.in_where_or_on = true;
        let res = self.parse_expr();
        self.in_where_or_on = prev;
        res
    }
    fn bump_expr_node(&mut self) -> Result<()> {
        self.expr_nodes += 1;
        if self.expr_nodes > MAX_EXPR_NODES {
            return Err(DbError::QueryParse(
                "query expression complexity limit exceeded (max 2048 AST nodes)".into(),
            ));
        }
        Ok(())
    }
    fn enter_depth(&mut self) -> Result<()> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err(DbError::QueryParse("query nesting depth exceeded".into()));
        }
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn peek(&self) -> &Token {
        self.tokens.get(self.pos).unwrap_or(&Token::Eof)
    }

    fn peek_at(&self, offset: usize) -> &Token {
        self.tokens.get(self.pos + offset).unwrap_or(&Token::Eof)
    }

    /// PGwire Bind emits negative numeric params as (-n); the lexer folds the sign into the literal.
    fn eat_open_paren_of_bound_numeric(&mut self) -> bool {
        if matches!(self.peek(), Token::LParen)
            && matches!(self.peek_at(1), Token::IntLit(_) | Token::FloatLit(_))
            && matches!(self.peek_at(2), Token::RParen)
        {
            self.advance();
            true
        } else {
            false
        }
    }

    fn advance(&mut self) -> Token {
        let t = self.peek().clone();
        if self.pos < self.tokens.len() {
            self.pos += 1;
        }
        t
    }

    fn peek_kw(&self, kw: &str) -> bool {
        matches!(self.peek(), Token::Ident(s) if s.eq_ignore_ascii_case(kw))
    }

    fn peek_kw_at(&self, offset: usize, kw: &str) -> bool {
        matches!(self.peek_at(offset), Token::Ident(s) if s.eq_ignore_ascii_case(kw))
    }

    fn skip_optional_on_cluster(&mut self) -> Result<()> {
        if self.peek_kw("ON") && self.peek_kw_at(1, "CLUSTER") {
            self.advance();
            self.advance();
            let _ = self.expect_str_or_ident()?;
        }
        Ok(())
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if self.peek_kw(kw) {
            self.advance();
            true
        } else {
            false
        }
    }

    fn expect_kw(&mut self, kw: &str) -> Result<()> {
        if self.eat_kw(kw) {
            Ok(())
        } else {
            Err(DbError::QueryParse(format!(
                "expected keyword '{kw}', found {:?}",
                self.peek()
            )))
        }
    }

    fn expect_ident_only(&mut self) -> Result<String> {
        let is_double_quoted = self.double_quoted_positions.binary_search(&self.pos).is_ok();
        match self.advance() {
            Token::Ident(s) | Token::QuotedIdent(s) => Ok(s),
            Token::StringLit(s) if is_double_quoted => Ok(s),
            other => Err(DbError::QueryParse(format!(
                "expected identifier, found {other:?}"
            ))),
        }
    }

    fn expect_str_or_ident(&mut self) -> Result<String> {
        match self.advance() {
            Token::StringLit(s) | Token::Ident(s) | Token::QuotedIdent(s) => Ok(s),
            other => Err(DbError::QueryParse(format!(
                "expected string or identifier, found {other:?}"
            ))),
        }
    }

    fn expect_f64(&mut self) -> Result<f64> {
        match self.advance() {
            Token::FloatLit(f) => Ok(f),
            Token::IntLit(i) => Ok(i as f64),
            other => Err(DbError::QueryParse(format!("expected number, found {other:?}"))),
        }
    }

    /// [`Self::expect_f64`] for a value after `=`, which also accepts a PGwire-bound `(-n)`.
    fn expect_f64_bound(&mut self) -> Result<f64> {
        let paren = self.eat_open_paren_of_bound_numeric();
        let v = self.expect_f64()?;
        if paren {
            self.advance();
        }
        Ok(v)
    }

    fn expect_u64(&mut self, label: &str) -> Result<u64> {
        if matches!(self.peek(), Token::Minus) {
            return Err(DbError::InvalidArgument(format!(
                "{label} must be a non-negative integer"
            )));
        }
        match self.advance() {
            Token::IntLit(i) if i >= 0 => Ok(i as u64),
            Token::StringLit(s) => s.trim().parse::<u64>().map_err(|_| {
                DbError::QueryParse(format!("expected unsigned integer for {label}, found '{s}'"))
            }),
            other => Err(DbError::QueryParse(format!(
                "expected unsigned integer for {label}, found {other:?}"
            ))),
        }
    }

    fn expect_i64(&mut self, label: &str) -> Result<i64> {
        let paren = self.eat_open_paren_of_bound_numeric();
        let v = self.expect_i64_bare(label)?;
        if paren {
            self.advance();
        }
        Ok(v)
    }

    fn expect_i64_bare(&mut self, label: &str) -> Result<i64> {
        let neg = if matches!(self.peek(), Token::Minus) {
            self.advance();
            true
        } else {
            false
        };
        match self.advance() {
            Token::IntLit(i) => {
                if neg {
                    i.checked_neg().ok_or_else(|| {
                        DbError::InvalidArgument(format!("{label} integer overflow"))
                    })
                } else {
                    Ok(i)
                }
            }
            Token::StringLit(s) if !neg => s.trim().parse::<i64>().map_err(|_| {
                DbError::QueryParse(format!("expected integer for {label}, found '{s}'"))
            }),
            other => Err(DbError::QueryParse(format!(
                "expected integer for {label}, found {other:?}"
            ))),
        }
    }

    fn parse_optional_time_travel(
        &mut self,
    ) -> Result<Option<crate::storage::iceberg_catalog::IcebergReadTarget>> {
        if !(self.peek_kw("AS") && self.peek_kw_at(1, "OF")) {
            return Ok(None);
        }
        self.advance(); // AS
        self.advance(); // OF
        if self.eat_kw("SNAPSHOT") {
            let snap_id = self.expect_i64("AS OF SNAPSHOT")?;
            if snap_id <= 0 {
                return Err(DbError::InvalidArgument(format!(
                    "AS OF SNAPSHOT id must be > 0, got {snap_id}"
                )));
            }
            return Ok(Some(
                crate::storage::iceberg_catalog::IcebergReadTarget::SnapshotId(snap_id),
            ));
        }
        if self.eat_kw("VERSION") {
            let ref_name = self.expect_str_or_ident()?;
            crate::storage::iceberg_catalog::validate_iceberg_ref_name(&ref_name)?;
            return Ok(Some(
                crate::storage::iceberg_catalog::IcebergReadTarget::RefName(ref_name),
            ));
        }
        if self.eat_kw("TIMESTAMP") {
            let ts_ms = self.expect_i64("AS OF TIMESTAMP")?;
            return Ok(Some(
                crate::storage::iceberg_catalog::IcebergReadTarget::TimestampMs(ts_ms),
            ));
        }
        Err(DbError::QueryParse(
            "expected SNAPSHOT, VERSION, or TIMESTAMP after AS OF".into(),
        ))
    }

    fn parse_optional_branch_clause(&mut self) -> Result<(Option<crate::storage::iceberg_catalog::IcebergReadTarget>, Option<String>)> {
        if self.peek_kw("AS") && self.peek_kw_at(1, "OF") && self.peek_kw_at(2, "BRANCH") {
            self.advance(); // AS
            self.advance(); // OF
            self.advance(); // BRANCH
            let b = self.expect_str_or_ident()?;
            crate::storage::branching::validate_branch_name(&b)?;
            return Ok((None, Some(b)));
        }
        if self.peek_kw("BRANCH")
            && matches!(self.peek_at(1), Token::StringLit(_) | Token::Ident(_) | Token::QuotedIdent(_))
        {
            self.advance(); // BRANCH
            let b = self.expect_str_or_ident()?;
            crate::storage::branching::validate_branch_name(&b)?;
            return Ok((None, Some(b)));
        }
        Ok((self.parse_optional_time_travel()?, None))
    }

    fn expect_bounded_usize(&mut self, label: &str, min: usize, max: usize) -> Result<usize> {
        let neg = if matches!(self.peek(), Token::Minus) {
            self.advance();
            true
        } else {
            false
        };
        match self.advance() {
            Token::IntLit(i) => {
                if neg || i < (min as i64) || i > (max as i64) {
                    return Err(DbError::InvalidArgument(format!(
                        "{label} must be an integer in {min}..={max}"
                    )));
                }
                Ok(i as usize)
            }
            other => Err(DbError::QueryParse(format!(
                "expected integer for {label}, found {other:?}"
            ))),
        }
    }

    fn expect_finite_f64(&mut self, label: &str, allow_negative: bool) -> Result<f64> {
        let paren = self.eat_open_paren_of_bound_numeric();
        let v = self.expect_finite_f64_bare(label, allow_negative)?;
        if paren {
            self.advance();
        }
        Ok(v)
    }

    fn expect_finite_f64_bare(&mut self, label: &str, allow_negative: bool) -> Result<f64> {
        let neg = if matches!(self.peek(), Token::Minus) {
            self.advance();
            true
        } else {
            false
        };
        let raw = match self.advance() {
            Token::FloatLit(f) => f,
            Token::IntLit(i) => i as f64,
            other => {
                return Err(DbError::QueryParse(format!(
                    "expected number for {label}, found {other:?}"
                )));
            }
        };
        let val = if neg { -raw } else { raw };
        if !val.is_finite() {
            return Err(DbError::InvalidArgument(format!("{label} must be finite")));
        }
        if !allow_negative && val < 0.0 {
            return Err(DbError::InvalidArgument(format!(
                "{label} must be >= 0.0, got {val}"
            )));
        }
        Ok(val)
    }

    fn expect_scalar_value_string(&mut self) -> Result<String> {
        let paren = self.eat_open_paren_of_bound_numeric();
        let v = self.expect_scalar_value_string_bare()?;
        if paren {
            self.advance();
        }
        Ok(v)
    }

    fn expect_scalar_value_string_bare(&mut self) -> Result<String> {
        if matches!(self.peek(), Token::Minus) {
            self.advance();
            return match self.advance() {
                Token::IntLit(i) => Ok(format!("-{i}")),
                Token::FloatLit(f) => Ok(format!("-{f}")),
                other => Err(DbError::QueryParse(format!(
                    "expected numeric literal after '-', found {other:?}"
                ))),
            };
        }
        match self.advance() {
            Token::StringLit(s) | Token::QuotedIdent(s) => Ok(s),
            Token::Ident(s) => {
                if s.eq_ignore_ascii_case("true") {
                    Ok("true".into())
                } else if s.eq_ignore_ascii_case("false") {
                    Ok("false".into())
                } else {
                    Ok(s)
                }
            }
            Token::IntLit(i) => Ok(i.to_string()),
            Token::FloatLit(f) => Ok(f.to_string()),
            other => Err(DbError::QueryParse(format!(
                "expected literal value, found {other:?}"
            ))),
        }
    }

    fn parse_optional_nulls_order(&mut self) -> Result<Option<bool>> {
        if self.eat_kw("NULLS") {
            if self.eat_kw("FIRST") {
                Ok(Some(true))
            } else if self.eat_kw("LAST") {
                Ok(Some(false))
            } else {
                Err(DbError::QueryParse(
                    "expected FIRST or LAST after NULLS in ORDER BY".into(),
                ))
            }
        } else {
            Ok(None)
        }
    }

    fn parse_order_by_list(&mut self) -> Result<Vec<OrderByItem>> {
        self.parse_order_by_list_with_ordinals(true)
    }

    fn parse_order_by_list_with_ordinals(
        &mut self,
        allow_ordinals: bool,
    ) -> Result<Vec<OrderByItem>> {
        let mut order_by = Vec::new();
        loop {
            let is_direct_pos_int =
                allow_ordinals && matches!(self.peek(), Token::IntLit(i) if *i >= 1);
            let parsed = self.parse_expr()?;
            let expr = if is_direct_pos_int
                && let Expr::Literal(Literal::Int(ord)) = parsed
                && ord >= 1
            {
                Expr::Ordinal(ord as usize)
            } else {
                parsed
            };
            let column = expr_to_group_label(&expr);
            let desc = if self.eat_kw("DESC") {
                true
            } else {
                let _ = self.eat_kw("ASC");
                false
            };
            let nulls_first = self.parse_optional_nulls_order()?;
            order_by.push(OrderByItem {
                column,
                desc,
                expr: Some(expr),
                nulls_first,
            });
            if matches!(self.peek(), Token::Comma) {
                self.advance();
            } else {
                break;
            }
        }
        Ok(order_by)
    }

    fn parse_single_order_by_item(&mut self) -> Result<OrderByItem> {
        let expr = self.parse_expr()?;
        let desc = if self.eat_kw("DESC") {
            true
        } else {
            let _ = self.eat_kw("ASC");
            false
        };
        let nulls_first = self.parse_optional_nulls_order()?;
        let column = expr_display_name(&expr);
        Ok(OrderByItem {
            column,
            desc,
            expr: Some(expr),
            nulls_first,
        })
    }

    /// Consume optional PostgreSQL / ANSI SQL transaction mode clauses:
    /// `ISOLATION LEVEL (READ UNCOMMITTED | READ COMMITTED | REPEATABLE READ | SERIALIZABLE)`,
    /// `READ ONLY | READ WRITE`, and `[NOT] DEFERRABLE`, separated by spaces or commas.
    /// Returns `true` when `READ ONLY` is active.
    fn parse_optional_tx_modes(&mut self) -> Result<bool> {
        let mut need_mode = false;
        let mut read_only = false;
        loop {
            if self.eat_kw("ISOLATION") {
                self.expect_kw("LEVEL")?;
                if self.eat_kw("READ") {
                    if !self.eat_kw("UNCOMMITTED") && !self.eat_kw("COMMITTED") {
                        return Err(DbError::QueryParse(
                            "expected UNCOMMITTED or COMMITTED after ISOLATION LEVEL READ".into(),
                        ));
                    }
                } else if self.eat_kw("REPEATABLE") {
                    self.expect_kw("READ")?;
                } else if self.eat_kw("SERIALIZABLE") {
                    // Valid ANSI/PG isolation level.
                } else {
                    return Err(DbError::QueryParse(format!(
                        "unsupported transaction isolation level: {:?}",
                        self.peek()
                    )));
                }
                need_mode = false;
            } else if self.eat_kw("READ") {
                if self.eat_kw("ONLY") {
                    read_only = true;
                } else if self.eat_kw("WRITE") {
                    read_only = false;
                } else {
                    return Err(DbError::QueryParse(
                        "expected ONLY or WRITE after READ in transaction mode".into(),
                    ));
                }
                need_mode = false;
            } else if self.eat_kw("NOT") {
                self.expect_kw("DEFERRABLE")?;
                need_mode = false;
            } else if self.eat_kw("DEFERRABLE") {
                need_mode = false;
            } else {
                if need_mode {
                    return Err(DbError::QueryParse(format!(
                        "expected transaction mode after ',', found {:?}",
                        self.peek()
                    )));
                }
                break;
            }
            if matches!(self.peek(), Token::Comma) {
                self.advance();
                need_mode = true;
            }
        }
        Ok(read_only)
    }

    fn parse_optional_and_chain(&mut self) -> Result<bool> {
        if self.eat_kw("AND") {
            let no_chain = self.eat_kw("NO");
            self.expect_kw("CHAIN")?;
            return Ok(!no_chain);
        }
        Ok(false)
    }

    fn parse_statement(&mut self) -> Result<Statement> {
        self.enter_depth()?;
        let res = self.parse_statement_inner();
        self.leave_depth();
        res
    }

    fn parse_statement_inner(&mut self) -> Result<Statement> {
        if self.eat_kw("EXPLAIN") {
            if self.eat_kw("ESTIMATE") {
                let inner = self.parse_statement()?;
                return Ok(Statement::ExplainEstimate(Box::new(inner)));
            }
            let analyze = self.eat_kw("ANALYZE");
            if !analyze {
                // Accept optional ClickHouse EXPLAIN mode keywords (PLAN / PIPELINE / SYNTAX / AST)
                let _ = self.eat_kw("PLAN")
                    || self.eat_kw("PIPELINE")
                    || self.eat_kw("SYNTAX")
                    || self.eat_kw("AST");
            }
            let inner = self.parse_statement()?;
            return Ok(if analyze {
                Statement::ExplainAnalyze(Box::new(inner))
            } else {
                Statement::Explain(Box::new(inner))
            });
        }
        if matches!(self.peek(), Token::LParen) {
            return self.parse_query_stmt_body();
        }
        if self.eat_kw("WITH") {
            let ctes = self.parse_ctes()?;
            let left = if matches!(self.peek(), Token::LParen) {
                self.advance();
                let mut inner = self.parse_query_stmt_body()?;
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "expected ')' closing parenthesized SELECT after WITH".into(),
                    ));
                }
                attach_ctes_to_stmt(&mut inner, ctes);
                inner
            } else {
                self.expect_kw("SELECT")?;
                let mut sel = self.parse_select_core()?;
                sel.ctes = ctes;
                if !self.peek_is_set_op() {
                    self.parse_select_trailing(&mut sel)?;
                }
                Statement::Select(*sel)
            };
            return self.parse_optional_set_ops(left);
        }
        if self.eat_kw("SELECT") {
            let mut sel = self.parse_select_core()?;
            if !self.peek_is_set_op() {
                self.parse_select_trailing(&mut sel)?;
            }
            return self.parse_optional_set_ops(Statement::Select(*sel));
        }
        if self.eat_kw("BEGIN") {
            let _ = self.eat_kw("TRANSACTION") || self.eat_kw("WORK");
            let read_only = self.parse_optional_tx_modes()?;
            return Ok(Statement::BeginTx { read_only });
        }
        if self.eat_kw("START") {
            self.expect_kw("TRANSACTION")?;
            let read_only = self.parse_optional_tx_modes()?;
            return Ok(Statement::BeginTx { read_only });
        }
        if self.eat_kw("COMMIT") || self.eat_kw("END") {
            let _ = self.eat_kw("TRANSACTION") || self.eat_kw("WORK");
            let and_chain = self.parse_optional_and_chain()?;
            return Ok(Statement::CommitTx { and_chain });
        }
        if self.eat_kw("SAVEPOINT") {
            let name = self.expect_str_or_ident()?;
            return Ok(Statement::Savepoint { name });
        }
        if self.eat_kw("RELEASE") {
            let _ = self.eat_kw("SAVEPOINT");
            let name = self.expect_str_or_ident()?;
            return Ok(Statement::ReleaseSavepoint { name });
        }
        if self.eat_kw("ROLLBACK") {
            let _ = self.eat_kw("TRANSACTION") || self.eat_kw("WORK");
            if self.eat_kw("TO") {
                let _ = self.eat_kw("SAVEPOINT");
                let name = self.expect_str_or_ident()?;
                return Ok(Statement::RollbackToSavepoint { name });
            }
            let and_chain = self.parse_optional_and_chain()?;
            return Ok(Statement::RollbackTx { and_chain });
        }
        if self.eat_kw("ABORT") {
            let _ = self.eat_kw("TRANSACTION") || self.eat_kw("WORK");
            let and_chain = self.parse_optional_and_chain()?;
            return Ok(Statement::RollbackTx { and_chain });
        }
        if self.eat_kw("CREATE") {
            return self.parse_create_stmt();
        }
        if self.eat_kw("ALTER") {
            return self.parse_alter_table_stmt();
        }
        if self.eat_kw("RENAME") {
            if !self.eat_kw("TABLE") && !self.eat_kw("TABLES") {
                return Err(DbError::QueryParse(
                    "expected TABLE after RENAME".into(),
                ));
            }
            let (old_database, old_name) = self.parse_db_and_table_ident()?;
            self.expect_kw("TO")?;
            let (new_database, new_name) = self.parse_db_and_table_ident()?;
            self.skip_optional_on_cluster()?;
            return Ok(Statement::RenameTable { old_database, old_name, new_database, new_name });
        }
        if self.eat_kw("TRUNCATE") {
            let _ = self.eat_kw("TABLE");
            let if_exists = self.parse_if_exists()?;
            let (database, name) = self.parse_db_and_table_ident()?;
            self.skip_optional_on_cluster()?;
            return Ok(Statement::TruncateTable { database, name, if_exists });
        }
        if self.eat_kw("SYSTEM") {
            return self.parse_system_stmt();
        }
        if self.eat_kw("OPTIMIZE") {
            self.expect_kw("TABLE")?;
            let (database, table) = self.parse_db_and_table_ident()?;
            self.skip_optional_on_cluster()?;
            if self.eat_kw("PARTITION") {
                let _ = self.parse_expr()?;
            }
            let mut final_modifier = false;
            let mut deduplicate = false;
            let mut cleanup = false;
            loop {
                if self.eat_kw("FINAL") {
                    final_modifier = true;
                } else if self.eat_kw("DEDUPLICATE") {
                    deduplicate = true;
                    if self.eat_kw("BY") {
                        let _ = self.parse_key_list()?;
                    }
                } else if self.eat_kw("CLEANUP") {
                    cleanup = true;
                } else {
                    break;
                }
            }
            if self.eat_kw("SETTINGS") {
                self.parse_clickhouse_settings()?;
            }
            return Ok(Statement::OptimizeTable {
                database,
                table,
                final_modifier,
                deduplicate,
                cleanup,
            });
        }
        if self.eat_kw("CHECK") {
            self.expect_kw("TABLE")?;
            let (database, table) = self.parse_db_and_table_ident()?;
            self.skip_optional_on_cluster()?;
            if self.eat_kw("SETTINGS") {
                self.parse_clickhouse_settings()?;
            }
            return Ok(Statement::CheckTable { database, table });
        }
        if self.eat_kw("USE") {
            let name = self.expect_str_or_ident()?;
            return Ok(Statement::UseDatabase { name });
        }
        if self.eat_kw("KILL") {
            self.expect_kw("QUERY")?;
            self.skip_optional_on_cluster()?;
            let query_id = if self.eat_kw("WHERE") {
                let _lhs = self.expect_str_or_ident()?;
                if !matches!(self.advance(), Token::Eq) {
                    return Err(DbError::QueryParse(
                        "expected '=' in KILL QUERY WHERE query_id = '...'".into(),
                    ));
                }
                self.expect_str_or_ident()?
            } else {
                self.expect_str_or_ident()?
            };
            let sync = if self.eat_kw("SYNC") {
                true
            } else {
                let _ = self.eat_kw("ASYNC") || self.eat_kw("TEST");
                false
            };
            return Ok(Statement::KillQuery { query_id, sync });
        }
        if self.eat_kw("RELOAD") {
            if self.eat_kw("DICTIONARIES") {
                return Ok(Statement::SystemCmd(SystemCommand::ReloadDictionaries));
            }
            self.expect_kw("DICTIONARY")?;
            let name = self.parse_qualified_table_ident()?;
            return Ok(Statement::ReloadDictionary { name });
        }
        if self.eat_kw("INSERT") {
            self.expect_kw("INTO")?;
            let (database, table) = self.parse_db_and_table_ident()?;
            let mut branch: Option<String> = None;
            if self.eat_kw("BRANCH") {
                let b = self.expect_str_or_ident()?;
                crate::storage::branching::validate_branch_name(&b)?;
                branch = Some(b);
            }
            let mut columns = Vec::new();
            if matches!(self.peek(), Token::LParen) {
                self.advance();
                loop {
                    columns.push(self.expect_str_or_ident()?);
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse("expected ')' after INSERT columns".into()));
                }
            }
            self.expect_kw("VALUES")?;
            let mut values = Vec::new();
            loop {
                if !matches!(self.advance(), Token::LParen) {
                    return Err(DbError::QueryParse("expected '(' in VALUES tuple".into()));
                }
                let mut tuple = Vec::new();
                loop {
                    tuple.push(self.parse_expr()?);
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse("expected ')' closing VALUES tuple".into()));
                }
                values.push(tuple);
                if matches!(self.peek(), Token::Comma) {
                    self.advance();
                } else {
                    break;
                }
            }
            if branch.is_none() && self.eat_kw("BRANCH") {
                let b = self.expect_str_or_ident()?;
                crate::storage::branching::validate_branch_name(&b)?;
                branch = Some(b);
            }
            return Ok(Statement::InsertInto {
                database,
                table,
                columns,
                values,
                branch,
            });
        }
        if self.eat_kw("UPDATE") {
            if self.peek_kw("TRAINING") && self.peek_kw_at(1, "PRIORITY") {
                self.advance(); // TRAINING
                self.advance(); // PRIORITY
                let sample_id = self.expect_str_or_ident()?;
                if !matches!(self.advance(), Token::Eq) {
                    return Err(DbError::QueryParse(
                        "expected '=' in UPDATE TRAINING PRIORITY '<sample_id>' = <priority>"
                            .into(),
                    ));
                }
                let priority = self.expect_finite_f64("priority", false)?;
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::UpdateTrainingPriority {
                    sample_id,
                    priority,
                    tenant,
                });
            }
            let (database, table) = self.parse_db_and_table_ident()?;
            self.expect_kw("SET")?;
            let mut assignments = Vec::new();
            loop {
                let col = self.expect_str_or_ident()?;
                if !matches!(self.advance(), Token::Eq) {
                    return Err(DbError::QueryParse("expected '=' in UPDATE SET".into()));
                }
                let val = self.parse_expr()?;
                assignments.push((col, val));
                if matches!(self.peek(), Token::Comma) {
                    self.advance();
                } else {
                    break;
                }
            }
            let where_clause = if self.eat_kw("WHERE") {
                Some(self.parse_expr_in_where_or_on()?)
            } else {
                None
            };
            return Ok(Statement::UpdateTable {
                database,
                table,
                assignments,
                where_clause,
            });
        }
        if self.eat_kw("GRANT") {
            let mut can_write = false;
            loop {
                if self.eat_kw("ALL") {
                    let _ = self.eat_kw("PRIVILEGES");
                    can_write = true;
                } else if self.eat_kw("WRITE")
                    || self.eat_kw("INSERT")
                    || self.eat_kw("UPDATE")
                    || self.eat_kw("DELETE")
                {
                    can_write = true;
                } else if self.eat_kw("SELECT") || self.eat_kw("READ") {
                    // read-only privilege
                } else {
                    break;
                }
                if matches!(self.peek(), Token::Comma) {
                    self.advance();
                } else {
                    break;
                }
            }
            self.expect_kw("ON")?;
            let table = if matches!(self.peek(), Token::Star) {
                self.advance();
                "*".to_string()
            } else if self.eat_kw("ALL") {
                let _ = self.eat_kw("TABLES");
                "*".to_string()
            } else {
                self.parse_qualified_table_ident()?
            };
            self.expect_kw("TO")?;
            let role_name = self.expect_str_or_ident()?;
            return Ok(Statement::GrantRole {
                role_name,
                table,
                can_write,
            });
        }
        if self.eat_kw("REVOKE") {
            let mut revoke_write = false;
            let mut revoke_read = false;
            loop {
                if self.eat_kw("ALL") {
                    let _ = self.eat_kw("PRIVILEGES");
                    revoke_write = true;
                    revoke_read = true;
                } else if self.eat_kw("WRITE")
                    || self.eat_kw("INSERT")
                    || self.eat_kw("UPDATE")
                    || self.eat_kw("DELETE")
                {
                    revoke_write = true;
                } else if self.eat_kw("SELECT") || self.eat_kw("READ") {
                    revoke_read = true;
                } else {
                    break;
                }
                if matches!(self.peek(), Token::Comma) {
                    self.advance();
                } else {
                    break;
                }
            }
            if !revoke_read && !revoke_write {
                return Err(DbError::QueryParse(
                    "REVOKE requires a privilege (SELECT, INSERT, WRITE, or ALL)".into(),
                ));
            }
            self.expect_kw("ON")?;
            let table = if matches!(self.peek(), Token::Star) {
                self.advance();
                "*".to_string()
            } else if self.eat_kw("ALL") {
                let _ = self.eat_kw("TABLES");
                "*".to_string()
            } else {
                self.parse_qualified_table_ident()?
            };
            self.expect_kw("FROM")?;
            let role_name = self.expect_str_or_ident()?;
            return Ok(Statement::RevokeRole {
                role_name,
                table,
                revoke_read,
                revoke_write,
            });
        }
        if self.eat_kw("SET") {
            if self.eat_kw("GEO") {
                self.expect_kw("RESIDENCY")?;
                self.expect_kw("POLICY")?;
                let tenant_id = self.expect_str_or_ident()?;
                self.expect_kw("REGION")?;
                let home_region = self.expect_str_or_ident()?;
                let mut replica_regions: Vec<String> = Vec::new();
                let mut strict_pinned = true;
                loop {
                    if self.eat_kw("REPLICAS") || self.eat_kw("REPLICA") {
                        strict_pinned = false;
                        let raw = self.expect_str_or_ident()?;
                        for part in raw.split(',') {
                            let p = part.trim();
                            if !p.is_empty() {
                                replica_regions.push(p.to_string());
                            }
                        }
                        while matches!(self.peek(), Token::Comma) {
                            self.advance();
                            let more = self.expect_str_or_ident()?;
                            for part in more.split(',') {
                                let p = part.trim();
                                if !p.is_empty() {
                                    replica_regions.push(p.to_string());
                                }
                            }
                        }
                    } else if self.eat_kw("ALLOWED") {
                        let raw = self.expect_str_or_ident()?;
                        for part in raw.split(',') {
                            let p = part.trim();
                            if !p.is_empty() {
                                replica_regions.push(p.to_string());
                            }
                        }
                    } else if self.eat_kw("MODE") {
                        let m = self.expect_str_or_ident()?.to_ascii_lowercase();
                        match m.as_str() {
                            "strict" | "strict_pinned" | "pinned" => strict_pinned = true,
                            "active_active" | "active_active_replicated" | "replicated" => {
                                strict_pinned = false;
                            }
                            other => {
                                return Err(DbError::QueryParse(format!(
                                    "unknown GEO RESIDENCY MODE '{other}' (expected STRICT or ACTIVE_ACTIVE)"
                                )));
                            }
                        }
                    } else {
                        break;
                    }
                }
                return Ok(Statement::SetGeoResidencyPolicy {
                    tenant_id,
                    home_region,
                    replica_regions,
                    strict_pinned,
                });
            }
            self.expect_kw("ROLE")?;
            let role_name = if self.eat_kw("NONE") {
                None
            } else {
                Some(self.expect_str_or_ident()?)
            };
            return Ok(Statement::SetRole { role_name });
        }
        if self.eat_kw("RESET") {
            self.expect_kw("ROLE")?;
            return Ok(Statement::SetRole { role_name: None });
        }
        if self.eat_kw("EXECUTE") {
            let name = self.expect_str_or_ident()?;
            let mut params = Vec::new();
            if matches!(self.peek(), Token::LParen) {
                self.advance();
                if !matches!(self.peek(), Token::RParen) {
                    loop {
                        let paren = self.eat_open_paren_of_bound_numeric();
                        let p = match self.advance() {
                            Token::StringLit(s) | Token::QuotedIdent(s) => s,
                            Token::IntLit(i) => i.to_string(),
                            Token::FloatLit(f) => f.to_string(),
                            Token::Ident(s) => s,
                            other => {
                                return Err(DbError::QueryParse(format!(
                                    "unexpected EXECUTE param {other:?}"
                                )))
                            }
                        };
                        if paren {
                            self.advance();
                        }
                        params.push(p);
                        if matches!(self.peek(), Token::Comma) {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                }
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse("expected ')' in EXECUTE".into()));
                }
            }
            return Ok(Statement::ExecutePrepared { name, params });
        }
        if self.eat_kw("DEALLOCATE") {
            let name = self.expect_str_or_ident()?;
            return Ok(Statement::DeallocatePrepared { name });
        }
        if self.eat_kw("COPY") {
            let table = self.parse_qualified_table_ident()?;
            let is_to = if self.eat_kw("TO") {
                true
            } else {
                self.expect_kw("FROM")?;
                false
            };
            let path = self.expect_str_or_ident()?;
            let mut format = "CSV".to_string();
            if matches!(self.peek(), Token::LParen) {
                self.advance();
                let _ = self.eat_kw("FORMAT");
                format = self.expect_str_or_ident()?;
                if matches!(self.peek(), Token::RParen) {
                    self.advance();
                }
            } else if self.eat_kw("FORMAT") {
                format = self.expect_str_or_ident()?;
            }
            return Ok(if is_to {
                Statement::CopyTo {
                    table,
                    path,
                    format,
                }
            } else {
                Statement::CopyFrom {
                    table,
                    path,
                    format,
                }
            });
        }
        if self.eat_kw("NOTIFY") {
            let channel = self.expect_str_or_ident()?;
            let payload = if matches!(self.peek(), Token::Comma) {
                self.advance();
                self.expect_str_or_ident()?
            } else if matches!(self.peek(), Token::StringLit(_)) {
                self.expect_str_or_ident()?
            } else {
                String::new()
            };
            return Ok(Statement::Notify { channel, payload });
        }
        if self.eat_kw("LISTEN") {
            let channel = self.expect_str_or_ident()?;
            let limit = if self.eat_kw("LIMIT") {
                match self.advance() {
                    Token::IntLit(i) if i > 0 => i.min(1000) as usize,
                    _ => 50,
                }
            } else {
                50
            };
            return Ok(Statement::Listen { channel, limit });
        }
        if self.eat_kw("SHOW") {
            if self.eat_kw("CREATE") {
                let kind = if self.eat_kw("DICTIONARY") {
                    ShowCreateKind::Dictionary
                } else if self.eat_kw("MATERIALIZED") {
                    self.expect_kw("VIEW")?;
                    ShowCreateKind::View
                } else if self.eat_kw("VIEW") {
                    ShowCreateKind::View
                } else {
                    let _ = self.eat_kw("TABLE");
                    ShowCreateKind::Table
                };
                let (database, name) = self.parse_db_and_table_ident()?;
                return Ok(Statement::ShowCreate { kind, database, name });
            }
            if self.eat_kw("DATABASES") {
                if self.eat_kw("LIKE") {
                    let _ = self.expect_str_or_ident()?;
                }
                return Ok(Statement::ShowDatabases);
            }
            if self.eat_kw("PROCESSES") || self.eat_kw("PROCESSLIST") {
                return Ok(Statement::ShowProcesses);
            }
            if self.eat_kw("LINEAGE") {
                return Ok(Statement::ShowLineage);
            }
            if self.eat_kw("TIMELINE") {
                let trace_id = self.expect_str_or_ident()?;
                return Ok(Statement::ShowTimeline { trace_id });
            }
            if self.eat_kw("TABLES") {
                if self.eat_kw("FROM") || self.eat_kw("IN") {
                    let _ = self.expect_str_or_ident()?;
                }
                if self.eat_kw("LIKE") {
                    let _ = self.expect_str_or_ident()?;
                }
                return Ok(Statement::ShowTables);
            }
            if self.eat_kw("VIEWS") {
                return Ok(Statement::ShowViews);
            }
            if self.eat_kw("DICTIONARIES") {
                return Ok(Statement::ShowDictionaries);
            }
            if self.eat_kw("TIERS") {
                return Ok(Statement::ShowTiers);
            }
            if self.eat_kw("QUERIES") {
                let limit = if self.eat_kw("LIMIT") {
                    match self.advance() {
                        Token::IntLit(i) if i > 0 => i.min(256) as usize,
                        _ => 25,
                    }
                } else {
                    25
                };
                return Ok(Statement::ShowQueries { limit });
            }
            if self.eat_kw("INDEXES") {
                return Ok(Statement::ShowIndexes);
            }
            if self.eat_kw("ROLES") {
                return Ok(Statement::ShowRoles);
            }
            if self.eat_kw("POLICIES") {
                return Ok(Statement::ShowPolicies);
            }
            if self.eat_kw("TRIGGERS") {
                return Ok(Statement::ShowTriggers);
            }
            if self.eat_kw("ENCRYPTION") {
                if self.eat_kw("KEYS") {
                    return Ok(Statement::ShowEncryptionKeys);
                }
                self.expect_kw("STATUS")?;
                return Ok(Statement::ShowEncryptionStatus);
            }
            if self.eat_kw("EXTERNAL") {
                self.expect_kw("TABLES")?;
                return Ok(Statement::ShowExternalTables);
            }
            if self.eat_kw("ROLLUP") {
                self.expect_kw("VIEWS")?;
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::ShowRollupViews { tenant });
            }
            if self.eat_kw("STREAM") {
                self.expect_kw("SOURCES")?;
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::ShowStreamSources { tenant });
            }
            if self.eat_kw("CDC") {
                self.expect_kw("SINKS")?;
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::ShowCdcSinks { tenant });
            }
            if self.eat_kw("GEO") {
                self.expect_kw("RESIDENCY")?;
                self.expect_kw("POLICIES")?;
                return Ok(Statement::ShowGeoResidencyPolicies);
            }
            if self.eat_kw("REPLICATION") {
                self.expect_kw("STATUS")?;
                return Ok(Statement::ShowReplicationStatus);
            }
            if self.eat_kw("ATTESTATION") {
                self.expect_kw("PUBLIC")?;
                self.expect_kw("KEY")?;
                return Ok(Statement::ShowAttestationPublicKey);
            }
            if self.eat_kw("TRAINING") {
                self.expect_kw("STREAM")?;
                self.expect_kw("STATS")?;
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::ShowTrainingStreamStats { tenant });
            }
            if self.eat_kw("BRANCHES") {
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::ShowBranches { tenant });
            }
            if self.eat_kw("CONTINUOUS") {
                self.expect_kw("ALERTS")?;
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::ShowContinuousAlerts { tenant });
            }
            if self.eat_kw("ALERT") {
                self.expect_kw("HISTORY")?;
                let mut limit = 100usize;
                let mut tenant = None;
                loop {
                    if self.eat_kw("LIMIT") {
                        limit = self.expect_bounded_usize("LIMIT", 1, 10_000)?;
                    } else if self.eat_kw("TENANT") {
                        tenant = Some(self.expect_str_or_ident()?);
                    } else {
                        break;
                    }
                }
                return Ok(Statement::ShowAlertHistory { limit, tenant });
            }
            self.expect_kw("TREE")?;
            let trace_id = self.expect_str_or_ident()?;
            return Ok(Statement::ShowTree { trace_id });
        }
        if self.eat_kw("DESCRIBE") || self.eat_kw("DESC") {
            let _ = self.eat_kw("TABLE");
            let (database, table) = self.parse_db_and_table_ident()?;
            return Ok(Statement::DescribeTable { database, table });
        }
        if self.eat_kw("REFRESH") {
            self.expect_kw("MATERIALIZED")?;
            self.expect_kw("VIEW")?;
            let name = self.parse_qualified_table_ident()?;
            return Ok(Statement::RefreshMaterializedView { name });
        }
        if self.eat_kw("DROP") {
            if self.eat_kw("EXTERNAL") {
                self.expect_kw("TABLE")?;
                let if_exists = self.parse_if_exists()?;
                let name = self.parse_qualified_table_ident()?;
                self.skip_optional_on_cluster()?;
                return Ok(Statement::DropExternalTable { name, if_exists });
            }
            if self.eat_kw("DATABASE") {
                let if_exists = self.parse_if_exists()?;
                let name = self.expect_str_or_ident()?;
                self.skip_optional_on_cluster()?;
                return Ok(Statement::DropDatabase { name, if_exists });
            }
            if self.eat_kw("TABLE") {
                let if_exists = self.parse_if_exists()?;
                let (database, name) = self.parse_db_and_table_ident()?;
                self.skip_optional_on_cluster()?;
                return Ok(Statement::DropTable { database, name, if_exists });
            }
            if self.eat_kw("DICTIONARY") {
                let if_exists = self.parse_if_exists()?;
                let name = self.parse_qualified_table_ident()?;
                self.skip_optional_on_cluster()?;
                return Ok(Statement::DropDictionary { name, if_exists });
            }
            if self.eat_kw("INDEX") {
                let index_name = self.expect_str_or_ident()?;
                return Ok(Statement::DropIndex { index_name });
            }
            if self.eat_kw("ROLE") {
                let role_name = self.expect_str_or_ident()?;
                return Ok(Statement::DropRole { role_name });
            }
            if self.eat_kw("POLICY") {
                let policy_name = self.expect_str_or_ident()?;
                return Ok(Statement::DropPolicy { policy_name });
            }
            if self.eat_kw("TRIGGER") {
                let trigger_name = self.expect_str_or_ident()?;
                return Ok(Statement::DropTrigger { trigger_name });
            }
            if self.eat_kw("ENCRYPTION") {
                self.expect_kw("KEY")?;
                let if_exists = self.parse_if_exists()?;
                let name = self.expect_str_or_ident()?;
                return Ok(Statement::ShredEncryptionKey { name, if_exists });
            }
            if self.eat_kw("BRANCH") {
                let if_exists = self.parse_if_exists()?;
                let name = self.expect_str_or_ident()?;
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::DropBranch {
                    name,
                    if_exists,
                    tenant,
                });
            }
            if self.eat_kw("CONTINUOUS") {
                self.expect_kw("ALERT")?;
                let if_exists = self.parse_if_exists()?;
                let name = self.expect_str_or_ident()?;
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::DropContinuousAlert {
                    name,
                    if_exists,
                    tenant,
                });
            }
            if self.eat_kw("ROLLUP") {
                self.expect_kw("VIEW")?;
                let if_exists = self.parse_if_exists()?;
                let name = self.parse_qualified_table_ident()?;
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::DropRollupView {
                    name,
                    if_exists,
                    tenant,
                });
            }
            if self.eat_kw("GEO") {
                self.expect_kw("RESIDENCY")?;
                self.expect_kw("POLICY")?;
                let if_exists = self.parse_if_exists()?;
                let tenant_id = self.expect_str_or_ident()?;
                return Ok(Statement::DropGeoResidencyPolicy {
                    tenant_id,
                    if_exists,
                });
            }
            let _ = self.eat_kw("MATERIALIZED");
            self.expect_kw("VIEW")?;
            let if_exists = self.parse_if_exists()?;
            let name = self.parse_qualified_table_ident()?;
            self.skip_optional_on_cluster()?;
            return Ok(Statement::DropMaterializedView { name, if_exists });
        }
        if self.eat_kw("ROTATE") {
            self.expect_kw("ENCRYPTION")?;
            self.expect_kw("KEY")?;
            let name = self.expect_str_or_ident()?;
            let secret = if self.eat_kw("FROM") {
                self.expect_kw("SECRET")?;
                Some(self.expect_str_or_ident()?)
            } else {
                None
            };
            return Ok(Statement::RotateEncryptionKey { name, secret });
        }
        if self.eat_kw("SHRED") {
            self.expect_kw("ENCRYPTION")?;
            self.expect_kw("KEY")?;
            let if_exists = self.parse_if_exists()?;
            let name = self.expect_str_or_ident()?;
            return Ok(Statement::ShredEncryptionKey { name, if_exists });
        }
        if self.eat_kw("ARCHIVE") {
            let _ = self.eat_kw("TO");
            self.expect_kw("TAPE")?;
            let tape_path = self.expect_str_or_ident()?;
            let mut before_ns = None;
            let mut offload = false;
            loop {
                if self.eat_kw("BEFORE") {
                    if let Token::IntLit(i) = self.advance()
                        && i >= 0 {
                            before_ns = Some(i as u64);
                        }
                } else if self.eat_kw("OFFLOAD") {
                    offload = true;
                } else {
                    break;
                }
            }
            return Ok(Statement::ArchiveToTape {
                tape_path,
                before_ns,
                offload,
            });
        }
        if self.eat_kw("RESTORE") {
            if self.eat_kw("PITR") {
                let source_dir = self.expect_str_or_ident()?;
                self.expect_kw("TO")?;
                let target_dir = self.expect_str_or_ident()?;
                self.expect_kw("LSN")?;
                let target_lsn = match self.advance() {
                    Token::IntLit(i) if i >= 0 => i as u64,
                    other => {
                        return Err(DbError::QueryParse(format!(
                            "expected integer LSN, found {other:?}"
                        )))
                    }
                };
                let base_backup = if self.eat_kw("BASE") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::RestorePitr {
                    source_dir,
                    target_dir,
                    target_lsn,
                    base_backup,
                });
            }
            let _ = self.eat_kw("FROM");
            self.expect_kw("TAPE")?;
            let tape_path = self.expect_str_or_ident()?;
            return Ok(Statement::RestoreFromTape { tape_path });
        }
        if self.eat_kw("APPLY") {
            self.expect_kw("RETENTION")?;
            return Ok(Statement::ApplyRetention);
        }
        if self.eat_kw("BACKUP") {
            let _ = self.eat_kw("TO");
            let dir = self.expect_str_or_ident()?;
            return Ok(Statement::BackupTo { dir });
        }
        if self.eat_kw("DELETE") {
            if self.eat_kw("FROM") {
                let (database, table) = self.parse_db_and_table_ident()?;
                let where_clause = if self.eat_kw("WHERE") {
                    Some(self.parse_expr_in_where_or_on()?)
                } else {
                    None
                };
                return Ok(Statement::DeleteFrom {
                    database,
                    table,
                    where_clause,
                });
            }
            self.expect_kw("USER")?;
            let user_id = self.expect_str_or_ident()?;
            return Ok(Statement::DeleteUser { user_id });
        }
        if self.eat_kw("PURGE") {
            self.expect_kw("TRACE")?;
            let trace_id = self.expect_str_or_ident()?;
            return Ok(Statement::PurgeTrace { trace_id });
        }
        if self.eat_kw("VACUUM") {
            if self.eat_kw("TABLE") {
                let (database, table) = self.parse_db_and_table_ident()?;
                return Ok(Statement::VacuumTable { database, table });
            }
            if !matches!(self.peek(), Token::Eof | Token::Semicolon) {
                let (database, table) = self.parse_db_and_table_ident()?;
                return Ok(Statement::VacuumTable { database, table });
            }
            return Ok(Statement::Vacuum);
        }
        if self.eat_kw("ANALYZE") {
            if self.eat_kw("COHORT_RETENTION") {
                self.expect_kw("FROM")?;
                let (table, table_raw_name) = self.parse_table_ref_with_raw()?;
                if !matches!(self.advance(), Token::LParen) {
                    return Err(DbError::QueryParse(
                        "expected '(' after table name in ANALYZE COHORT_RETENTION".into(),
                    ));
                }
                let entity_expr = self.parse_expr()?;
                if !matches!(self.advance(), Token::Comma) {
                    return Err(DbError::QueryParse(
                        "expected ',' between entity_col and bucket_col in ANALYZE COHORT_RETENTION"
                            .into(),
                    ));
                }
                let bucket_expr = self.parse_expr()?;
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "expected ')' closing column list in ANALYZE COHORT_RETENTION".into(),
                    ));
                }
                let where_clause = if self.eat_kw("WHERE") {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                return Ok(Statement::AnalyzeCohortRetention {
                    table,
                    table_raw_name,
                    entity_expr,
                    bucket_expr,
                    where_clause,
                });
            }
            if self.eat_kw("DRIFT") {
                self.expect_kw("FROM")?;
                let (table, table_raw_name) = self.parse_table_ref_with_raw()?;
                if !matches!(self.advance(), Token::LParen) {
                    return Err(DbError::QueryParse(
                        "expected '(' after table name in ANALYZE DRIFT".into(),
                    ));
                }
                let val_expr = self.parse_expr()?;
                if !matches!(self.advance(), Token::Comma) {
                    return Err(DbError::QueryParse(
                        "expected ',' after value column in ANALYZE DRIFT".into(),
                    ));
                }
                let split_eq = self.parse_expr()?;
                let (split_expr, baseline_value) = match split_eq {
                    Expr::Binary {
                        left,
                        op: BinOp::Eq,
                        right,
                    } => (*left, extract_drift_literal_value(*right)?),
                    _ => {
                        return Err(DbError::QueryParse(
                            "expected `split_col = '<base>' VS '<curr>'` in ANALYZE DRIFT".into(),
                        ));
                    }
                };
                self.expect_kw("VS")?;
                let current_value = self.expect_scalar_value_string()?;
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "expected ')' closing arguments in ANALYZE DRIFT".into(),
                    ));
                }
                let mut bins = 20usize;
                let mut where_clause = None;
                loop {
                    if self.eat_kw("BINS") {
                        let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                        bins = self.expect_bounded_usize("BINS", 1, 4096)?;
                    } else if self.eat_kw("WHERE") {
                        if where_clause.is_some() {
                            return Err(DbError::QueryParse(
                                "duplicate WHERE clause in ANALYZE DRIFT".into(),
                            ));
                        }
                        where_clause = Some(self.parse_expr()?);
                    } else {
                        break;
                    }
                }
                return Ok(Statement::AnalyzeDrift {
                    table,
                    table_raw_name,
                    val_expr,
                    split_expr,
                    baseline_value,
                    current_value,
                    bins,
                    where_clause,
                });
            }
            if self.eat_kw("CORRELATION") {
                self.expect_kw("FROM")?;
                let (table, table_raw_name) = self.parse_table_ref_with_raw()?;
                if !matches!(self.advance(), Token::LParen) {
                    return Err(DbError::QueryParse(
                        "expected '(' after table name in ANALYZE CORRELATION".into(),
                    ));
                }
                let mut columns: Vec<(String, Expr)> = Vec::new();
                if matches!(self.peek(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "ANALYZE CORRELATION requires at least 2 columns".into(),
                    ));
                }
                loop {
                    let expr = self.parse_expr()?;
                    let name = expr_display_name(&expr);
                    columns.push((name, expr));
                    if columns.len() > 32 {
                        return Err(DbError::InvalidArgument(
                            "ANALYZE CORRELATION supports at most 32 columns".into(),
                        ));
                    }
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "expected ')' closing column list in ANALYZE CORRELATION".into(),
                    ));
                }
                if columns.len() < 2 {
                    return Err(DbError::InvalidArgument(
                        "ANALYZE CORRELATION requires at least 2 columns".into(),
                    ));
                }
                let where_clause = if self.eat_kw("WHERE") {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                return Ok(Statement::AnalyzeCorrelation {
                    table,
                    table_raw_name,
                    columns,
                    where_clause,
                });
            }
            if self.eat_kw("KV_CACHE") {
                let where_clause = if self.eat_kw("WHERE") {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                let limit = if self.eat_kw("LIMIT") {
                    if let Token::IntLit(i) = self.advance() {
                        Some(i.clamp(1, 10_000) as usize)
                    } else {
                        None
                    }
                } else {
                    None
                };
                return Ok(Statement::AnalyzeKvCache {
                    where_clause,
                    limit,
                });
            }
            if self.eat_kw("CACHE") {
                let trace_id = self.expect_str_or_ident()?;
                return Ok(Statement::AnalyzeCache { trace_id });
            }
            if self.eat_kw("COMPACTION") {
                let trace_id = self.expect_str_or_ident()?;
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::AnalyzeCompaction { trace_id, tenant });
            }
            if self.eat_kw("VOICE") {
                let target_id = self.expect_str_or_ident()?;
                return Ok(Statement::AnalyzeVoice { target_id });
            }
            let _ = self.eat_kw("TABLE");
            let (database, table_name) =
                if crate::cluster::apply_level::legacy_analyze_table_scoped_role_active() {
                    self.parse_db_and_table_ident()?
                } else {
                    self.parse_db_and_table_ident_strict()?
                };
            return Ok(Statement::AnalyzeTable { database, table_name });
        }
        if self.eat_kw("DETECT") {
            if self.eat_kw("CHANGEPOINTS") {
                self.expect_kw("FROM")?;
                let (table, table_raw_name) = self.parse_table_ref_with_raw()?;
                if !matches!(self.advance(), Token::LParen) {
                    return Err(DbError::QueryParse(
                        "expected '(' after table name in DETECT CHANGEPOINTS".into(),
                    ));
                }
                let val_expr = self.parse_expr()?;
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "expected ')' closing column in DETECT CHANGEPOINTS".into(),
                    ));
                }
                let mut order_by: Option<OrderByItem> = None;
                let mut drift_k: f64 = 0.5;
                let mut threshold_h: f64 = 5.0;
                let mut mad_window: Option<usize> = None;
                let mut mad_z: Option<f64> = None;
                let mut where_clause: Option<Expr> = None;
                let mut limit: Option<usize> = None;
                loop {
                    if self.eat_kw("ORDER") {
                        self.expect_kw("BY")?;
                        order_by = Some(self.parse_single_order_by_item()?);
                    } else if self.eat_kw("DRIFT") {
                        let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                        drift_k = self.expect_finite_f64("DRIFT", false)?;
                    } else if self.eat_kw("THRESHOLD") {
                        let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                        let h = self.expect_finite_f64("THRESHOLD", false)?;
                        if h <= 0.0 {
                            return Err(DbError::InvalidArgument(
                                "THRESHOLD must be finite and > 0".into(),
                            ));
                        }
                        threshold_h = h;
                    } else if self.eat_kw("MAD_WINDOW") {
                        let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                        mad_window = Some(self.expect_bounded_usize("MAD_WINDOW", 1, 100_000)?);
                    } else if self.eat_kw("MAD_Z") {
                        let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                        let z = self.expect_finite_f64("MAD_Z", false)?;
                        if z <= 0.0 {
                            return Err(DbError::InvalidArgument(
                                "MAD_Z must be finite and > 0".into(),
                            ));
                        }
                        mad_z = Some(z);
                    } else if self.eat_kw("WHERE") {
                        if where_clause.is_some() {
                            return Err(DbError::QueryParse(
                                "duplicate WHERE clause in DETECT CHANGEPOINTS".into(),
                            ));
                        }
                        where_clause = Some(self.parse_expr()?);
                    } else if self.eat_kw("LIMIT") {
                        limit = Some(self.expect_bounded_usize("LIMIT", 1, 10_000)?);
                    } else {
                        break;
                    }
                }
                return Ok(Statement::DetectChangepoints {
                    table,
                    table_raw_name,
                    val_expr,
                    order_by,
                    drift_k,
                    threshold_h,
                    mad_window,
                    mad_z,
                    where_clause,
                    limit,
                });
            }
            self.expect_kw("AGENT_LOOPS")?;
            let where_clause = if self.eat_kw("WHERE") {
                Some(self.parse_expr()?)
            } else {
                None
            };
            let limit = if self.eat_kw("LIMIT") {
                if let Token::IntLit(i) = self.advance() {
                    i.clamp(1, 10_000) as usize
                } else {
                    100
                }
            } else {
                100
            };
            return Ok(Statement::DetectAgentLoops {
                where_clause,
                limit,
            });
        }
        if self.eat_kw("SCAN") {
            if self.eat_kw("MERKLE_PII") {
                let mut tenant: Option<String> = None;
                let mut limit: Option<usize> = None;
                loop {
                    if self.eat_kw("TENANT") {
                        let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                        let t = self.expect_str_or_ident()?;
                        let trimmed = t.trim().to_string();
                        if trimmed.is_empty() || trimmed.len() > 256 {
                            return Err(DbError::InvalidArgument(
                                "TENANT must be 1..=256 bytes".into(),
                            ));
                        }
                        tenant = Some(trimmed);
                    } else if self.eat_kw("LIMIT") {
                        limit = Some(self.expect_bounded_usize("LIMIT", 1, 10_000)?);
                    } else {
                        break;
                    }
                }
                return Ok(Statement::ScanMerklePii { tenant, limit });
            }
            if self.eat_kw("MERKLE_PATTERNS") {
                if !matches!(self.advance(), Token::LParen) {
                    return Err(DbError::QueryParse(
                        "expected '(' starting pattern list in SCAN MERKLE_PATTERNS".into(),
                    ));
                }
                let mut patterns: Vec<String> = Vec::new();
                if matches!(self.peek(), Token::RParen) {
                    return Err(DbError::InvalidArgument(
                        "SCAN MERKLE_PATTERNS requires between 1 and 64 patterns".into(),
                    ));
                }
                loop {
                    let pat = self.expect_str_or_ident()?;
                    if pat.is_empty() || pat.len() > 4096 {
                        return Err(DbError::InvalidArgument(
                            "each SCAN MERKLE_PATTERNS pattern must be 1..=4096 bytes".into(),
                        ));
                    }
                    patterns.push(pat);
                    if patterns.len() > 64 {
                        return Err(DbError::InvalidArgument(
                            "SCAN MERKLE_PATTERNS supports at most 64 patterns".into(),
                        ));
                    }
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "expected ')' closing pattern list in SCAN MERKLE_PATTERNS".into(),
                    ));
                }
                let mut case_insensitive = false;
                let mut tenant: Option<String> = None;
                let mut limit: Option<usize> = None;
                loop {
                    if self.eat_kw("CASE_INSENSITIVE") {
                        case_insensitive = true;
                    } else if self.eat_kw("TENANT") {
                        let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                        let t = self.expect_str_or_ident()?;
                        let trimmed = t.trim().to_string();
                        if trimmed.is_empty() || trimmed.len() > 256 {
                            return Err(DbError::InvalidArgument(
                                "TENANT must be 1..=256 bytes".into(),
                            ));
                        }
                        tenant = Some(trimmed);
                    } else if self.eat_kw("LIMIT") {
                        limit = Some(self.expect_bounded_usize("LIMIT", 1, 10_000)?);
                    } else {
                        break;
                    }
                }
                return Ok(Statement::ScanMerklePatterns {
                    patterns,
                    case_insensitive,
                    tenant,
                    limit,
                });
            }
            return Err(DbError::QueryParse(
                "expected MERKLE_PII or MERKLE_PATTERNS after SCAN".into(),
            ));
        }
        if self.eat_kw("SEARCH") {
            self.expect_kw("MERKLE_BM25")?;
            let query = self.expect_str_or_ident()?;
            if query.trim().is_empty() || query.len() > 65_536 {
                return Err(DbError::InvalidArgument(
                    "SEARCH MERKLE_BM25 query must be non-empty and <= 65536 bytes".into(),
                ));
            }
            let mut tenant: Option<String> = None;
            let mut limit = 20usize;
            loop {
                if self.eat_kw("TENANT") {
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    let t = self.expect_str_or_ident()?;
                    let trimmed = t.trim().to_string();
                    if trimmed.is_empty() || trimmed.len() > 256 {
                        return Err(DbError::InvalidArgument(
                            "TENANT must be 1..=256 bytes".into(),
                        ));
                    }
                    tenant = Some(trimmed);
                } else if self.eat_kw("LIMIT") {
                    limit = self.expect_bounded_usize("LIMIT", 1, 10_000)?;
                } else {
                    break;
                }
            }
            return Ok(Statement::SearchMerkleBm25 {
                query,
                tenant,
                limit,
            });
        }
        if self.eat_kw("DISCOVER") {
            self.expect_kw("CAUSAL_FORKS")?;
            let mut min_support: u64 = 5;
            let mut min_lift: f64 = 0.0;
            let mut min_chi2: f64 = 0.0;
            let mut tenant: Option<String> = None;
            let mut limit: usize = 20;
            loop {
                if self.eat_kw("MIN_SUPPORT") {
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    min_support =
                        self.expect_bounded_usize("MIN_SUPPORT", 1, 10_000_000)? as u64;
                } else if self.eat_kw("MIN_LIFT") {
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    min_lift = self.expect_finite_f64("MIN_LIFT", true)?;
                } else if self.eat_kw("MIN_CHI2") {
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    min_chi2 = self.expect_finite_f64("MIN_CHI2", false)?;
                } else if self.eat_kw("TENANT") {
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    let t = self.expect_str_or_ident()?;
                    let trimmed = t.trim().to_string();
                    if trimmed.is_empty() || trimmed.len() > 256 {
                        return Err(DbError::InvalidArgument(
                            "TENANT must be 1..=256 bytes".into(),
                        ));
                    }
                    tenant = Some(trimmed);
                } else if self.eat_kw("LIMIT") {
                    limit = self.expect_bounded_usize("LIMIT", 1, 10_000)?;
                } else {
                    break;
                }
            }
            return Ok(Statement::DiscoverCausalForks {
                min_support,
                min_lift,
                min_chi2,
                tenant,
                limit,
            });
        }
        if self.eat_kw("SIMULATE") {
            self.expect_kw("KV_ROUTING")?;
            let mut replicas: usize = 8;
            let mut input_usd_per_1m: f64 = 3.0;
            let mut cached_input_usd_per_1m: f64 = 0.30;
            let mut strip_dynamic_root_prefix = true;
            let mut max_context_turns: Option<u32> = None;
            let mut tenant: Option<String> = None;
            loop {
                if self.eat_kw("REPLICAS") {
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    replicas = self.expect_bounded_usize("REPLICAS", 1, 1024)?;
                } else if self.eat_kw("INPUT_USD") {
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    input_usd_per_1m = self.expect_finite_f64("INPUT_USD", false)?;
                } else if self.eat_kw("CACHED_USD") {
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    cached_input_usd_per_1m = self.expect_finite_f64("CACHED_USD", false)?;
                } else if self.eat_kw("MAX_TURNS") {
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    max_context_turns =
                        Some(self.expect_bounded_usize("MAX_TURNS", 1, 250_000)? as u32);
                } else if self.eat_kw("NO_STRIP_DYNAMIC") {
                    strip_dynamic_root_prefix = false;
                } else if self.eat_kw("TENANT") {
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    let t = self.expect_str_or_ident()?;
                    let trimmed = t.trim().to_string();
                    if trimmed.is_empty() || trimmed.len() > 256 {
                        return Err(DbError::InvalidArgument(
                            "TENANT must be 1..=256 bytes".into(),
                        ));
                    }
                    tenant = Some(trimmed);
                } else {
                    break;
                }
            }
            return Ok(Statement::SimulateKvRouting {
                replicas,
                input_usd_per_1m,
                cached_input_usd_per_1m,
                strip_dynamic_root_prefix,
                max_context_turns,
                tenant,
            });
        }
        if self.eat_kw("SYNC") {
            let _ = self.eat_kw("MULTIMODAL");
            let trace_id = self.expect_str_or_ident()?;
            let mut start_ms = None;
            let mut end_ms = None;
            if self.eat_kw("FROM")
                && let Token::IntLit(v) = self.advance()
                && v >= 0
            {
                start_ms = Some(v as u64);
            }
            if self.eat_kw("TO")
                && let Token::IntLit(v) = self.advance()
                && v >= 0
            {
                end_ms = Some(v as u64);
            }
            return Ok(Statement::SyncMultimodal {
                trace_id,
                start_ms,
                end_ms,
            });
        }
        if self.eat_kw("MINE") {
            if self.eat_kw("DPO") {
                let _ = self.eat_kw("PAIRS");
                let min_margin = if self.eat_kw("MIN_MARGIN") {
                    self.expect_f64()?
                } else {
                    0.2
                };
                return Ok(Statement::MineDpo { min_margin });
            }
            if self.eat_kw("GRPO") {
                let _ = self.eat_kw("GROUPS");
                let min_std = if self.eat_kw("MIN_STD") {
                    self.expect_f64()?
                } else {
                    0.01
                };
                return Ok(Statement::MineGrpo { min_std });
            }
            if self.eat_kw("SCENARIOS") || self.eat_kw("SCENARIO") {
                let mut ttc_below = None;
                let mut disengagement = false;
                let mut hard_brake_g = None;
                let mut pre_ms = 5_000u64;
                let mut post_ms = 5_000u64;
                let mut limit = None;
                let mut tenant = None;
                loop {
                    if self.eat_kw("TTC_BELOW") {
                        ttc_below = Some(self.expect_finite_f64("TTC_BELOW", false)?);
                    } else if self.eat_kw("DISENGAGEMENT") {
                        disengagement = true;
                    } else if self.eat_kw("HARD_BRAKE_G") {
                        hard_brake_g = Some(self.expect_finite_f64("HARD_BRAKE_G", false)?);
                    } else if self.eat_kw("PRE_MS") {
                        pre_ms = self.expect_bounded_usize("PRE_MS", 0, 3_600_000)? as u64;
                    } else if self.eat_kw("POST_MS") {
                        post_ms = self.expect_bounded_usize("POST_MS", 0, 3_600_000)? as u64;
                    } else if self.eat_kw("LIMIT") {
                        limit = Some(self.expect_bounded_usize("LIMIT", 1, 10_000)?);
                    } else if self.eat_kw("TENANT") {
                        tenant = Some(self.expect_str_or_ident()?);
                    } else {
                        break;
                    }
                }
                return Ok(Statement::MineScenarios {
                    ttc_below,
                    disengagement,
                    hard_brake_g,
                    pre_ms,
                    post_ms,
                    limit,
                    tenant,
                });
            }
            return Err(DbError::QueryParse(
                "expected DPO, GRPO, or SCENARIOS after MINE".into(),
            ));
        }
        if self.eat_kw("REHYDRATE") {
            self.expect_kw("TRAJECTORY")?;
            let trace_id = self.expect_str_or_ident()?;
            let mut mode = crate::query::compaction::RehydrateMode::FullLossless;
            let mut tenant = None;
            loop {
                if self.eat_kw("EXACT_LLM") || self.eat_kw("EXACT_LLM_VIEW") {
                    mode = crate::query::compaction::RehydrateMode::ExactLlmView;
                } else if self.eat_kw("FULL_LOSSLESS") {
                    mode = crate::query::compaction::RehydrateMode::FullLossless;
                } else if self.eat_kw("AT") {
                    let _ = self.eat_kw("TURN");
                    let n = self.expect_bounded_usize("AT TURN", 0, 1_000_000)?;
                    mode = crate::query::compaction::RehydrateMode::AtTurn(n);
                } else if self.eat_kw("TENANT") {
                    tenant = Some(self.expect_str_or_ident()?);
                } else {
                    break;
                }
            }
            return Ok(Statement::RehydrateTrajectory {
                trace_id,
                mode,
                tenant,
            });
        }
        if self.eat_kw("SLICE") {
            self.expect_kw("VIDEO")?;
            let target = self.expect_str_or_ident()?;
            self.expect_kw("FROM")?;
            let start_ns = self.expect_u64("SLICE VIDEO FROM start_ns")?;
            self.expect_kw("TO")?;
            let end_ns = self.expect_u64("SLICE VIDEO TO end_ns")?;
            let mut format = "MP4".to_string();
            let mut tenant = None;
            loop {
                if self.eat_kw("FORMAT") {
                    format = self.expect_str_or_ident()?;
                } else if self.eat_kw("TENANT") {
                    tenant = Some(self.expect_str_or_ident()?);
                } else {
                    break;
                }
            }
            return Ok(Statement::SliceVideo {
                target,
                start_ns,
                end_ns,
                format,
                tenant,
            });
        }
        if self.eat_kw("PROVE") {
            if self.eat_kw("TRACE") {
                let trace_id = self.expect_str_or_ident()?;
                let tenant = if self.eat_kw("FOR") {
                    self.expect_kw("TENANT")?;
                    Some(self.expect_str_or_ident()?)
                } else if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::ProveTrace { trace_id, tenant });
            }
            if self.eat_kw("ERASURE") {
                let key_name = self.expect_str_or_ident()?;
                return Ok(Statement::ProveErasure { key_name });
            }
            return Err(DbError::QueryParse(
                "expected TRACE or ERASURE after PROVE".into(),
            ));
        }
        if self.eat_kw("MERGE") {
            self.expect_kw("BRANCH")?;
            let source = self.expect_str_or_ident()?;
            self.expect_kw("INTO")?;
            let target = self.expect_str_or_ident()?;
            let mut policy = crate::storage::branching::MergeConflictPolicy::FailOnConflict;
            let mut tenant = None;
            loop {
                if self.eat_kw("WITH") {
                    let _ = self.eat_kw("CONFLICT");
                    let pol_raw = self.expect_str_or_ident()?;
                    policy = match pol_raw.trim().to_ascii_uppercase().as_str() {
                        "FAIL" | "FAIL_ON_CONFLICT" | "ABORT" => {
                            crate::storage::branching::MergeConflictPolicy::FailOnConflict
                        }
                        "SOURCE_WINS" | "SOURCE" => {
                            crate::storage::branching::MergeConflictPolicy::SourceWins
                        }
                        "TARGET_WINS" | "TARGET" => {
                            crate::storage::branching::MergeConflictPolicy::TargetWins
                        }
                        other => {
                            return Err(DbError::QueryParse(format!(
                                "invalid MERGE BRANCH conflict policy '{other}' (expected FAIL, SOURCE_WINS, or TARGET_WINS)"
                            )))
                        }
                    };
                } else if self.eat_kw("CONFLICT") {
                    let pol_raw = self.expect_str_or_ident()?;
                    policy = match pol_raw.trim().to_ascii_uppercase().as_str() {
                        "FAIL" | "FAIL_ON_CONFLICT" | "ABORT" => {
                            crate::storage::branching::MergeConflictPolicy::FailOnConflict
                        }
                        "SOURCE_WINS" | "SOURCE" => {
                            crate::storage::branching::MergeConflictPolicy::SourceWins
                        }
                        "TARGET_WINS" | "TARGET" => {
                            crate::storage::branching::MergeConflictPolicy::TargetWins
                        }
                        other => {
                            return Err(DbError::QueryParse(format!(
                                "invalid MERGE BRANCH conflict policy '{other}' (expected FAIL, SOURCE_WINS, or TARGET_WINS)"
                            )))
                        }
                    };
                } else if self.eat_kw("TENANT") {
                    tenant = Some(self.expect_str_or_ident()?);
                } else {
                    break;
                }
            }
            return Ok(Statement::MergeBranch {
                source,
                target,
                policy,
                tenant,
            });
        }
        if self.eat_kw("RECALL") {
            let _ = self.eat_kw("MEMORY");
            let query = self.expect_str_or_ident()?;
            let mut user_id = None;
            let mut as_of_ns = None;
            let mut limit = 10usize;
            loop {
                if self.eat_kw("USER") {
                    user_id = Some(self.expect_str_or_ident()?);
                } else if self.eat_kw("AS") {
                    let _ = self.eat_kw("OF");
                    if let Token::IntLit(ts) = self.advance()
                        && ts >= 0 {
                            as_of_ns = Some(ts as u64);
                        }
                } else if self.eat_kw("LIMIT") {
                    if let Token::IntLit(i) = self.advance() {
                        limit = i.clamp(1, 1000) as usize;
                    }
                } else {
                    break;
                }
            }
            return Ok(Statement::RecallMemory {
                query,
                user_id,
                as_of_ns,
                limit,
            });
        }
        if self.eat_kw("EXPORT") {
            self.expect_kw("LEROBOT")?;
            let episode_id = self.expect_str_or_ident()?;
            return Ok(Statement::ExportLeRobot { episode_id });
        }
        if self.eat_kw("VERIFY") {
            if self.eat_kw("COMPLIANCE") {
                return Ok(Statement::VerifyCompliance);
            }
            if self.eat_kw("PROOF") {
                let proof_json = self.expect_str_or_ident()?;
                return Ok(Statement::VerifyProof { proof_json });
            }
            let _ = self.eat_kw("INTEGRITY");
            return Ok(Statement::VerifyIntegrity);
        }
        if self.eat_kw("DIFF") {
            if self.eat_kw("EXPERIMENTS") || self.eat_kw("EXPERIMENT") {
                let exp_a = self.expect_str_or_ident()?;
                self.expect_kw("VS")?;
                let exp_b = self.expect_str_or_ident()?;
                let metric = if self.eat_kw("METRIC") {
                    self.expect_str_or_ident()?
                } else {
                    "correctness".to_string()
                };
                return Ok(Statement::DiffExperiments {
                    exp_a,
                    exp_b,
                    metric,
                });
            }
            let is_plural = self.eat_kw("TRAJECTORIES");
            if is_plural || self.eat_kw("TRAJECTORY") {
                if self.eat_kw("FAILURE_CLUSTER") || self.eat_kw("FAILURE_CLUSTERS") {
                    let where_clause = if self.eat_kw("WHERE") {
                        Some(self.parse_expr()?)
                    } else {
                        None
                    };
                    let limit = if self.eat_kw("LIMIT") {
                        if let Token::IntLit(i) = self.advance() {
                            i.clamp(1, 1000) as usize
                        } else {
                            20
                        }
                    } else {
                        20
                    };
                    return Ok(Statement::DiffTrajectoryFailureCluster {
                        where_clause,
                        limit,
                    });
                }
                let trace_a = self.expect_str_or_ident()?;
                if !self.eat_kw("VS") && !self.eat_kw("AND") {
                    return Err(DbError::QueryParse(
                        "expected VS or AND between trace IDs in DIFF TRAJECTORY".into(),
                    ));
                }
                let trace_b = self.expect_str_or_ident()?;
                return Ok(Statement::DiffTrajectories {
                    trace_a,
                    trace_b,
                    lcs_mode: is_plural,
                });
            }
            if self.eat_kw("BRANCH") || self.eat_kw("BRANCHES") {
                let base = self.expect_str_or_ident()?;
                let _ = self.eat_kw("VS") || self.eat_kw("AND") || self.eat_kw("TO");
                let target = self.expect_str_or_ident()?;
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::DiffBranch {
                    base,
                    target,
                    tenant,
                });
            }
            return Err(DbError::QueryParse(
                "expected EXPERIMENTS, TRAJECTORIES, or BRANCH after DIFF".into(),
            ));
        }
        if self.eat_kw("PROMOTE") {
            let _ = self.eat_kw("TO");
            self.expect_kw("DATASET")?;
            let dataset_name = self.expect_str_or_ident()?;
            let _ = self.eat_kw("FROM");
            let _ = self.eat_kw("TRACES");
            let where_clause = if self.eat_kw("WHERE") {
                Some(self.parse_expr()?)
            } else {
                None
            };
            return Ok(Statement::PromoteDataset {
                dataset_name,
                where_clause,
            });
        }
        if self.eat_kw("REPLAY") {
            let trace_id = self.expect_str_or_ident()?;
            let _ = self.eat_kw("FROM");
            let _ = self.eat_kw("STEP");
            let from_step = match self.advance() {
                Token::IntLit(i) if i >= 0 && i <= u32::MAX as i64 => i as u32,
                other => {
                    return Err(DbError::QueryParse(format!(
                        "expected valid step integer, found {other:?}"
                    )))
                }
            };
            return Ok(Statement::Replay {
                trace_id,
                from_step,
            });
        }
        if self.eat_kw("CLUSTER") {
            let entity = if self.eat_kw("FAILURES") {
                "failures".to_string()
            } else if self.eat_kw("SPANS") {
                "spans".to_string()
            } else if self.eat_kw("TRACES") {
                "traces".to_string()
            } else if self.eat_kw("USERS") {
                "users".to_string()
            } else if self.eat_kw("SESSIONS") || self.eat_kw("CONVERSATIONS") {
                "sessions".to_string()
            } else {
                return Err(DbError::QueryParse(
                    "expected FAILURES, SPANS, TRACES, USERS, or SESSIONS after CLUSTER".into(),
                ));
            };
            let mut k = 4usize;
            let mut experiment = None;
            let mut where_clause = None;
            loop {
                if self.eat_kw("K") {
                    if matches!(self.peek(), Token::Eq) {
                        self.advance();
                    }
                    if let Token::IntLit(i) = self.advance() {
                        k = i.clamp(1, 100) as usize;
                    }
                } else if self.eat_kw("EXPERIMENT") {
                    if matches!(self.peek(), Token::Eq) {
                        self.advance();
                    }
                    experiment = Some(self.expect_str_or_ident()?);
                } else if self.eat_kw("WHERE") {
                    where_clause = Some(self.parse_expr()?);
                    break;
                } else {
                    break;
                }
            }
            return Ok(Statement::ClusterFailures {
                k,
                experiment,
                entity,
                where_clause,
            });
        }
        if self.eat_kw("HYBRID") {
            self.expect_kw("SEARCH")?;
            let query = self.expect_str_or_ident()?;
            let limit = if self.eat_kw("LIMIT") {
                match self.advance() {
                    Token::IntLit(i) if i > 0 => i.min(1000) as usize,
                    _ => 10,
                }
            } else {
                10
            };
            return Ok(Statement::HybridSearch { query, limit });
        }
        if self.eat_kw("STATS") {
            return Ok(Statement::Stats);
        }
        if self.eat_kw("FLUSH") {
            return Ok(Statement::Flush);
        }
        if self.eat_kw("COMPACT") {
            return Ok(Statement::Compact);
        }

        Err(DbError::QueryParse(format!(
            "unrecognized statement starting with {:?}",
            self.peek()
        )))
    }

    fn peek_is_set_op(&self) -> bool {
        self.peek_kw("UNION") || self.peek_kw("INTERSECT") || self.peek_kw("EXCEPT")
    }

    fn parse_select(&mut self) -> Result<SelectStmt> {
        let mut sel = self.parse_select_core()?;
        self.parse_select_trailing(&mut sel)?;
        if self.eat_kw("SETTINGS") {
            self.parse_clickhouse_settings()?;
        }
        Ok(*sel)
    }

    fn parse_select_core(&mut self) -> Result<Box<SelectStmt>> {
        let distinct = self.eat_kw("DISTINCT");
        let mut projections = Vec::new();
        loop {
            if matches!(self.peek(), Token::Star) {
                self.advance();
                if self.eat_kw("EXCEPT") {
                    let excluded = self.parse_except_col_list()?;
                    let mut args = Vec::with_capacity(1 + excluded.len());
                    args.push(Expr::Column("*".into()));
                    for c in excluded {
                        args.push(Expr::Literal(Literal::Str(c)));
                    }
                    projections.push(SelectItem::Expr {
                        expr: Expr::Function {
                            name: "__WILDCARD_EXCEPT__".into(),
                            args,
                        },
                        alias: None,
                    });
                } else {
                    projections.push(SelectItem::Wildcard);
                }
            } else if let Token::Ident(tbl) | Token::QuotedIdent(tbl) = self.peek().clone()
                && matches!(self.peek_at(1), Token::Dot)
                && matches!(self.peek_at(2), Token::Star)
            {
                self.advance(); // tbl
                self.advance(); // .
                self.advance(); // *
                let qualified_star = format!("{tbl}.*");
                if self.eat_kw("EXCEPT") {
                    let excluded = self.parse_except_col_list()?;
                    let mut args = Vec::with_capacity(1 + excluded.len());
                    args.push(Expr::Column(qualified_star));
                    for c in excluded {
                        args.push(Expr::Literal(Literal::Str(c)));
                    }
                    projections.push(SelectItem::Expr {
                        expr: Expr::Function {
                            name: "__WILDCARD_EXCEPT__".into(),
                            args,
                        },
                        alias: None,
                    });
                } else {
                    projections.push(SelectItem::Expr {
                        expr: Expr::Column(qualified_star),
                        alias: None,
                    });
                }
            } else {
                if let Token::Ident(s) = self.peek()
                    && matches!(
                        s.to_ascii_uppercase().as_str(),
                        "FROM"
                            | "PREWHERE"
                            | "WHERE"
                            | "GROUP"
                            | "HAVING"
                            | "ORDER"
                            | "LIMIT"
                            | "OFFSET"
                            | "SETTINGS"
                            | "UNION"
                            | "INTERSECT"
                            | "EXCEPT"
                    )
                {
                    return Err(DbError::QueryParse(format!(
                        "expected expression in SELECT projection list, found keyword '{s}'"
                    )));
                }
                let expr = self.parse_expr()?;
                let alias = if self.eat_kw("AS") || matches!(self.peek(), Token::QuotedIdent(_)) {
                    Some(self.expect_str_or_ident()?)
                } else if let Token::Ident(s) = self.peek() {
                    if !is_clause_keyword(s) {
                        Some(self.expect_str_or_ident()?)
                    } else {
                        None
                    }
                } else {
                    None
                };
                projections.push(SelectItem::Expr { expr, alias });
            }
            if matches!(self.peek(), Token::Comma) {
                self.advance();
            } else {
                break;
            }
        }

        let has_from = self.eat_kw("FROM");
        let (
            from,
            from_raw_name,
            final_modifier,
            from_alias,
            from_column_aliases,
            time_travel,
            branch,
        ) = if has_from {
            let (tbl, raw) = self.parse_table_ref_with_raw()?;
            let mut is_final = self.eat_kw("FINAL");
            let (mut time_travel, mut branch) = self.parse_optional_branch_clause()?;
            let alias = self.parse_optional_alias()?;
            let col_aliases = if alias.is_some() {
                self.parse_optional_column_aliases()?
            } else {
                Vec::new()
            };
            if time_travel.is_none() && branch.is_none() {
                let (tt, br) = self.parse_optional_branch_clause()?;
                time_travel = tt;
                branch = br;
            } else if branch.is_none()
                && self.peek_kw("BRANCH")
                && matches!(self.peek_at(1), Token::StringLit(_) | Token::Ident(_) | Token::QuotedIdent(_))
            {
                self.advance();
                let b = self.expect_str_or_ident()?;
                crate::storage::branching::validate_branch_name(&b)?;
                branch = Some(b);
            }
            if self.eat_kw("FINAL") {
                is_final = true;
            }
            (tbl, raw, is_final, alias, col_aliases, time_travel, branch)
        } else {
            (
                TableRef::MaterializedView("__dual__".into()),
                None,
                false,
                None,
                Vec::new(),
                None,
                None,
            )
        };

        let sample = if self.eat_kw("SAMPLE") {
            Some(self.expect_f64()?)
        } else {
            None
        };

        let mut joins = Vec::new();
        let mut array_joins = Vec::new();
        loop {
            // ANSI SQL comma joins (`FROM a, b, c`, freely mixable with explicit `JOIN` clauses).
            if has_from && matches!(self.peek(), Token::Comma) {
                self.advance();
                let (jtable, jraw) = self.parse_table_ref_with_raw()?;
                let mut jfinal = self.eat_kw("FINAL");
                let mut jtime_travel = self.parse_optional_time_travel()?;
                let jalias = self.parse_optional_alias()?;
                let jcolumn_aliases = if jalias.is_some() {
                    self.parse_optional_column_aliases()?
                } else {
                    Vec::new()
                };
                if jtime_travel.is_none() {
                    jtime_travel = self.parse_optional_time_travel()?;
                }
                if self.eat_kw("FINAL") {
                    jfinal = true;
                }
                    joins.push(JoinClause {
                    kind: JoinKind::Cross,
                    any_strictness: false,
                    table: jtable,
                    table_raw_name: jraw,
                    final_modifier: jfinal,
                    alias: jalias,
                    column_aliases: jcolumn_aliases,
                    time_travel: jtime_travel,
                    on: None,
                    using_cols: Vec::new(),
                });
                continue;
            }
            if self.peek_kw("LEFT") && self.peek_kw_at(1, "ARRAY") && self.peek_kw_at(2, "JOIN") {
                self.advance();
                self.advance();
                self.advance();
                loop {
                    let expr = self.parse_expr()?;
                    let alias = self.parse_optional_alias()?;
                    array_joins.push(ArrayJoinClause {
                        expr,
                        alias,
                        left: true,
                    });
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                continue;
            }
            if self.peek_kw("INNER") && self.peek_kw_at(1, "ARRAY") && self.peek_kw_at(2, "JOIN") {
                self.advance();
                self.advance();
                self.advance();
                loop {
                    let expr = self.parse_expr()?;
                    let alias = self.parse_optional_alias()?;
                    array_joins.push(ArrayJoinClause {
                        expr,
                        alias,
                        left: false,
                    });
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                continue;
            }
            if self.peek_kw("ARRAY") && self.peek_kw_at(1, "JOIN") {
                self.advance();
                self.advance();
                loop {
                    let expr = self.parse_expr()?;
                    let alias = self.parse_optional_alias()?;
                    array_joins.push(ArrayJoinClause {
                        expr,
                        alias,
                        left: false,
                    });
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                continue;
            }
            let saved_join_pos = self.pos;
            let _ = self.eat_kw("GLOBAL");
            #[derive(Clone, Copy, PartialEq, Eq)]
            enum JoinStrictness {
                Any,
                All,
                Semi,
                Anti,
                Asof,
            }
            let eat_strictness = |p: &mut Self| -> Option<JoinStrictness> {
                if p.eat_kw("ANY") {
                    Some(JoinStrictness::Any)
                } else if p.eat_kw("ALL") {
                    Some(JoinStrictness::All)
                } else if p.eat_kw("SEMI") {
                    Some(JoinStrictness::Semi)
                } else if p.eat_kw("ANTI") {
                    Some(JoinStrictness::Anti)
                } else if p.eat_kw("ASOF") {
                    Some(JoinStrictness::Asof)
                } else {
                    None
                }
            };
            let pre_strictness = eat_strictness(self);
            let mut any_strictness = false;
            let kind = if self.eat_kw("INNER") {
                let strictness = pre_strictness.or_else(|| eat_strictness(self));
                self.expect_kw("JOIN")?;
                match strictness {
                    None | Some(JoinStrictness::All) => Some(JoinKind::Inner),
                    Some(JoinStrictness::Any) => {
                        any_strictness = true;
                        Some(JoinKind::Inner)
                    }
                    Some(JoinStrictness::Asof) => Some(JoinKind::Asof),
                    Some(JoinStrictness::Semi | JoinStrictness::Anti) => {
                        return Err(DbError::QueryParse(
                            "SEMI/ANTI modifier is only supported with LEFT or RIGHT JOIN".into(),
                        ));
                    }
                }
            } else if self.eat_kw("LEFT") {
                let _ = self.eat_kw("OUTER");
                let strictness = pre_strictness.or_else(|| eat_strictness(self));
                self.expect_kw("JOIN")?;
                match strictness {
                    None | Some(JoinStrictness::All) => Some(JoinKind::Left),
                    Some(JoinStrictness::Any) => {
                        any_strictness = true;
                        Some(JoinKind::Left)
                    }
                    Some(JoinStrictness::Semi) => Some(JoinKind::LeftSemi),
                    Some(JoinStrictness::Anti) => Some(JoinKind::LeftAnti),
                    Some(JoinStrictness::Asof) => Some(JoinKind::AsofLeft),
                }
            } else if self.eat_kw("RIGHT") {
                let _ = self.eat_kw("OUTER");
                let strictness = pre_strictness.or_else(|| eat_strictness(self));
                self.expect_kw("JOIN")?;
                match strictness {
                    None | Some(JoinStrictness::All) => Some(JoinKind::Right),
                    Some(JoinStrictness::Any) => {
                        any_strictness = true;
                        Some(JoinKind::Right)
                    }
                    Some(JoinStrictness::Semi) => Some(JoinKind::RightSemi),
                    Some(JoinStrictness::Anti) => Some(JoinKind::RightAnti),
                    Some(JoinStrictness::Asof) => {
                        return Err(DbError::QueryParse(
                            "ASOF RIGHT JOIN is not supported (use ASOF JOIN or ASOF LEFT JOIN)"
                                .into(),
                        ));
                    }
                }
            } else if self.eat_kw("FULL") {
                let _ = self.eat_kw("OUTER");
                let strictness = pre_strictness.or_else(|| eat_strictness(self));
                self.expect_kw("JOIN")?;
                match strictness {
                    None | Some(JoinStrictness::All) => Some(JoinKind::Full),
                    Some(JoinStrictness::Any | JoinStrictness::Asof) => {
                        return Err(DbError::QueryParse("ANY/ASOF FULL JOIN is not supported".into()));
                    }
                    Some(JoinStrictness::Semi | JoinStrictness::Anti) => {
                        return Err(DbError::QueryParse(
                            "SEMI/ANTI modifier is only supported with LEFT or RIGHT JOIN".into(),
                        ));
                    }
                }
            } else if self.eat_kw("CROSS") {
                if let Some(JoinStrictness::Any | JoinStrictness::Asof) = pre_strictness {
                    return Err(DbError::QueryParse("ANY/ASOF CROSS JOIN is not supported".into()));
                }
                if let Some(JoinStrictness::Semi | JoinStrictness::Anti) = pre_strictness {
                    return Err(DbError::QueryParse(
                        "SEMI/ANTI modifier is only supported with LEFT or RIGHT JOIN".into(),
                    ));
                }
                self.expect_kw("JOIN")?;
                Some(JoinKind::Cross)
            } else if self.eat_kw("JOIN") {
                match pre_strictness {
                    None | Some(JoinStrictness::All) => Some(JoinKind::Inner),
                    Some(JoinStrictness::Any) => {
                        any_strictness = true;
                        Some(JoinKind::Inner)
                    }
                    Some(JoinStrictness::Semi) => Some(JoinKind::LeftSemi),
                    Some(JoinStrictness::Anti) => Some(JoinKind::LeftAnti),
                    Some(JoinStrictness::Asof) => Some(JoinKind::Asof),
                }
            } else {
                self.pos = saved_join_pos;
                None
            };
            let Some(jk) = kind else { break };
            let (jtable, jraw) = self.parse_table_ref_with_raw()?;
            let mut jfinal = self.eat_kw("FINAL");
            let mut jtime_travel = self.parse_optional_time_travel()?;
            let jalias = self.parse_optional_alias()?;
            let jcolumn_aliases = if jalias.is_some() {
                self.parse_optional_column_aliases()?
            } else {
                Vec::new()
            };
            if jtime_travel.is_none() {
                jtime_travel = self.parse_optional_time_travel()?;
            }
            if self.eat_kw("FINAL") {
                jfinal = true;
            }
            let (on, using_cols) = if self.eat_kw("ON") {
                (Some(self.parse_expr_in_where_or_on()?), Vec::new())
            } else if self.eat_kw("USING") {
                if !matches!(self.advance(), Token::LParen) {
                    return Err(DbError::QueryParse(
                        "expected '(' after JOIN ... USING".into(),
                    ));
                }
                let mut cols = Vec::new();
                if !matches!(self.peek(), Token::RParen) {
                    loop {
                        cols.push(self.expect_str_or_ident()?);
                        if matches!(self.peek(), Token::Comma) {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                }
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "expected ')' closing JOIN ... USING(...)".into(),
                    ));
                }
                if cols.is_empty() {
                    return Err(DbError::QueryParse(
                        "JOIN ... USING(...) requires at least one column".into(),
                    ));
                }
                (None, cols)
            } else {
                (None, Vec::new())
            };
            if matches!(jk, JoinKind::Asof | JoinKind::AsofLeft) {
                fn has_ineq(e: &Expr) -> bool {
                    match e {
                        Expr::Binary {
                            op: BinOp::Ge | BinOp::Gt | BinOp::Le | BinOp::Lt,
                            ..
                        } => true,
                        Expr::Binary {
                            op: BinOp::And,
                            left,
                            right,
                        } => has_ineq(left) || has_ineq(right),
                        _ => false,
                    }
                }
                if !on.as_ref().is_some_and(has_ineq) {
                    return Err(DbError::QueryParse(
                        "ASOF JOIN requires an inequality predicate (<=, <, >=, >) in ON clause"
                            .into(),
                    ));
                }
            }
            joins.push(JoinClause {
                kind: jk,
                any_strictness,
                table: jtable,
                table_raw_name: jraw,
                final_modifier: jfinal,
                alias: jalias,
                column_aliases: jcolumn_aliases,
                time_travel: jtime_travel,
                on,
                using_cols,
            });
        }

        let prewhere_clause = if self.eat_kw("PREWHERE") {
            Some(self.parse_expr()?)
        } else {
            None
        };

        let raw_where = if self.eat_kw("WHERE") {
            Some(self.parse_expr_in_where_or_on()?)
        } else {
            None
        };

        let where_clause = match (prewhere_clause, raw_where) {
            (Some(pw), Some(w)) => Some(Expr::Binary {
                left: Box::new(pw),
                op: BinOp::And,
                right: Box::new(w),
            }),
            (Some(pw), None) => Some(pw),
            (None, Some(w)) => Some(w),
            (None, None) => None,
        };

        let mut group_by = Vec::new();
        let mut group_by_exprs = Vec::new();
        let mut with_rollup = false;
        if self.eat_kw("GROUP") {
            self.expect_kw("BY")?;
            loop {
                let is_direct_pos_int = matches!(self.peek(), Token::IntLit(i) if *i >= 1);
                let parsed = self.parse_expr()?;
                let expr = if is_direct_pos_int
                    && let Expr::Literal(Literal::Int(ord)) = parsed
                    && ord >= 1
                {
                    Expr::Ordinal(ord as usize)
                } else {
                    parsed
                };
                group_by.push(expr_to_group_label(&expr));
                group_by_exprs.push(expr);
                if matches!(self.peek(), Token::Comma) {
                    self.advance();
                } else {
                    break;
                }
            }
            if self.eat_kw("WITH") && self.eat_kw("ROLLUP") {
                with_rollup = true;
            }
        }

        let having = if self.eat_kw("HAVING") {
            Some(self.parse_expr()?)
        } else {
            None
        };

        Ok(Box::new(SelectStmt {
            ctes: Vec::new(),
            distinct,
            projections,
            from,
            from_raw_name,
            final_modifier,
            from_alias,
            from_column_aliases,
            time_travel,
            branch,
            joins,
            array_joins,
            sample,
            where_clause,
            group_by,
            group_by_exprs,
            with_rollup,
            having,
            order_by: Vec::new(),
            limit_by: None,
            limit: None,
            offset: 0,
            set_ops: Vec::new(),
        }))
    }

    #[allow(clippy::type_complexity)]
    fn parse_trailing_order_limit_offset(
        &mut self,
    ) -> Result<(
        Vec<OrderByItem>,
        Option<(usize, Vec<Expr>)>,
        Option<usize>,
        usize,
    )> {
        let order_by = if self.eat_kw("ORDER") {
            self.expect_kw("BY")?;
            self.parse_order_by_list()?
        } else {
            Vec::new()
        };

        let mut limit_by: Option<(usize, Vec<Expr>)> = None;
        let mut limit: Option<usize> = None;
        let mut offset: usize = 0;

        if self.eat_kw("LIMIT") {
            let first = match self.advance() {
                Token::IntLit(i) if i >= 0 => i as usize,
                other => return Err(DbError::QueryParse(format!("invalid LIMIT {other:?}"))),
            };
            if self.eat_kw("BY") {
                let mut by_exprs = Vec::new();
                loop {
                    let is_direct_pos_int = matches!(self.peek(), Token::IntLit(i) if *i >= 1);
                    let parsed = self.parse_expr()?;
                    let expr = if is_direct_pos_int
                        && let Expr::Literal(Literal::Int(ord)) = parsed
                        && ord >= 1
                    {
                        Expr::Ordinal(ord as usize)
                    } else {
                        parsed
                    };
                    by_exprs.push(expr);
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                limit_by = Some((first, by_exprs));
                if self.eat_kw("LIMIT") {
                    let l1 = match self.advance() {
                        Token::IntLit(i) if i >= 0 => i as usize,
                        other => {
                            return Err(DbError::QueryParse(format!("invalid LIMIT {other:?}")))
                        }
                    };
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                        let l2 = match self.advance() {
                            Token::IntLit(i) if i >= 0 => i as usize,
                            other => {
                                return Err(DbError::QueryParse(format!(
                                    "invalid LIMIT count {other:?}"
                                )))
                            }
                        };
                        offset = l1;
                        limit = Some(l2);
                    } else {
                        limit = Some(l1);
                    }
                }
            } else if matches!(self.peek(), Token::Comma) {
                self.advance();
                let count = match self.advance() {
                    Token::IntLit(i) if i >= 0 => i as usize,
                    other => {
                        return Err(DbError::QueryParse(format!(
                            "invalid LIMIT count {other:?}"
                        )))
                    }
                };
                offset = first;
                limit = Some(count);
            } else {
                limit = Some(first);
            }
        }

        if self.eat_kw("OFFSET") {
            offset = match self.advance() {
                Token::IntLit(i) if i >= 0 => i as usize,
                other => return Err(DbError::QueryParse(format!("invalid OFFSET {other:?}"))),
            };
            // Also accept PostgreSQL `OFFSET <n> LIMIT <m>` ordering when LIMIT follows OFFSET.
            if limit.is_none() && self.eat_kw("LIMIT") {
                let count = match self.advance() {
                    Token::IntLit(i) if i >= 0 => i as usize,
                    other => return Err(DbError::QueryParse(format!("invalid LIMIT {other:?}"))),
                };
                limit = Some(count);
            }
        }

        Ok((order_by, limit_by, limit, offset))
    }

    fn parse_select_trailing(&mut self, sel: &mut SelectStmt) -> Result<()> {
        let (order_by, limit_by, limit, offset) = self.parse_trailing_order_limit_offset()?;
        sel.order_by = order_by;
        sel.limit_by = limit_by;
        sel.limit = limit;
        sel.offset = offset;
        Ok(())
    }

    /// Parse `EXCEPT (col1, col2, ...)` or `EXCEPT col1` following `*` or `alias.*`.
    fn parse_except_col_list(&mut self) -> Result<Vec<String>> {
        let mut cols = Vec::new();
        if matches!(self.peek(), Token::LParen) {
            self.advance();
            if !matches!(self.peek(), Token::RParen) {
                loop {
                    cols.push(self.expect_str_or_ident()?);
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
            }
            if !matches!(self.advance(), Token::RParen) {
                return Err(DbError::QueryParse(
                    "expected ')' closing EXCEPT column list".into(),
                ));
            }
        } else {
            cols.push(self.expect_str_or_ident()?);
        }
        Ok(cols)
    }

    /// Parse a nested SELECT statement that may have its own `WITH` CTEs and trailing
    /// `UNION [ALL | DISTINCT] / INTERSECT / EXCEPT` branches (used inside subqueries/CTEs/IN).
    fn parse_select_with_ctes_and_set_ops(&mut self) -> Result<Box<SelectStmt>> {
        const MAX_SET_OPS: usize = 32;
        self.enter_depth()?;
        let prev_in_where_or_on = self.in_where_or_on;
        self.in_where_or_on = false;
        let res = (|| -> Result<Box<SelectStmt>> {
            let ctes = if self.eat_kw("WITH") {
                self.parse_ctes()?
            } else {
                Vec::new()
            };
            let mut base = if matches!(self.peek(), Token::LParen) {
                self.advance();
                let inner = self.parse_select_with_ctes_and_set_ops()?;
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "expected ')' closing parenthesized SELECT".into(),
                    ));
                }
                inner
            } else {
                self.expect_kw("SELECT")?;
                let mut sel = self.parse_select_core()?;
                if !self.peek_is_set_op() {
                    self.parse_select_trailing(&mut sel)?;
                }
                sel
            };
            if !ctes.is_empty() {
                if base.ctes.is_empty() {
                    base.ctes = ctes;
                } else {
                    let mut combined = ctes;
                    combined.extend(base.ctes);
                    base.ctes = combined;
                }
            }
            let mut chained_ops: Vec<(SetOpKind, Box<SelectStmt>)> = Vec::new();
            let mut set_ops_count = 0usize;
            loop {
                let op = if self.eat_kw("UNION") {
                    if self.eat_kw("ALL") {
                        Some(SetOpKind::UnionAll)
                    } else {
                        let _ = self.eat_kw("DISTINCT");
                        Some(SetOpKind::Union)
                    }
                } else if self.eat_kw("INTERSECT") {
                    let _ = self.eat_kw("DISTINCT");
                    Some(SetOpKind::Intersect)
                } else if self.eat_kw("EXCEPT") {
                    let _ = self.eat_kw("DISTINCT");
                    Some(SetOpKind::Except)
                } else {
                    None
                };
                let Some(op) = op else { break };
                set_ops_count += 1;
                if set_ops_count > MAX_SET_OPS {
                    return Err(DbError::QueryParse(
                        "excessive chained UNION/INTERSECT/EXCEPT set operations (max 32)".into(),
                    ));
                }
                let right = if matches!(self.peek(), Token::LParen) {
                    self.advance();
                    let inner = self.parse_select_with_ctes_and_set_ops()?;
                    if !matches!(self.advance(), Token::RParen) {
                        return Err(DbError::QueryParse(
                            "expected ')' closing parenthesized set-op branch".into(),
                        ));
                    }
                    inner
                } else {
                    self.expect_kw("SELECT")?;
                    self.parse_select_core()?
                };
                chained_ops.push((op, right));
            }
            if !chained_ops.is_empty() {
                base = Self::fold_set_ops_with_precedence(base, chained_ops, |mut l, op, r| {
                    l.set_ops.push((op, *r));
                    l
                });
            }
            if self.peek_kw("ORDER") || self.peek_kw("LIMIT") || self.peek_kw("OFFSET") {
                let (trailing_order_by, trailing_limit_by, trailing_limit, trailing_offset) =
                    self.parse_trailing_order_limit_offset()?;
                if base.set_ops.is_empty()
                    && base.order_by.is_empty()
                    && base.limit_by.is_none()
                    && base.limit.is_none()
                    && base.offset == 0
                {
                    base.order_by = trailing_order_by;
                    base.limit_by = trailing_limit_by;
                    base.limit = trailing_limit;
                    base.offset = trailing_offset;
                } else {
                    let hoisted_ctes = std::mem::take(&mut base.ctes);
                    base = Box::new(SelectStmt {
                        ctes: hoisted_ctes,
                        distinct: false,
                        projections: vec![SelectItem::Wildcard],
                        from: TableRef::Subquery(base),
                        from_raw_name: None,
                        final_modifier: false,
                        from_alias: None,
                        from_column_aliases: Vec::new(),
                        time_travel: None,
                        branch: None,
                        joins: Vec::new(),
                        array_joins: Vec::new(),
                        sample: None,
                        where_clause: None,
                        group_by: Vec::new(),
                        group_by_exprs: Vec::new(),
                        with_rollup: false,
                        having: None,
                        order_by: trailing_order_by,
                        limit_by: trailing_limit_by,
                        limit: trailing_limit,
                        offset: trailing_offset,
                        set_ops: Vec::new(),
                    });
                }
            }
            if self.eat_kw("SETTINGS") {
                self.parse_clickhouse_settings()?;
            }
            Ok(base)
        })();
        self.in_where_or_on = prev_in_where_or_on;
        self.leave_depth();
        res
    }

    fn parse_clickhouse_settings(&mut self) -> Result<()> {
        let _ = self.parse_clickhouse_settings_map()?;
        Ok(())
    }

    fn parse_clickhouse_settings_map(&mut self) -> Result<Vec<(String, String)>> {
        let mut out = Vec::new();
        loop {
            let key = self.expect_str_or_ident()?;
            if !matches!(self.advance(), Token::Eq) {
                return Err(DbError::QueryParse("expected '=' in SETTINGS clause".into()));
            }
            let paren = self.eat_open_paren_of_bound_numeric();
            let neg = if matches!(self.peek(), Token::Minus) {
                self.advance();
                true
            } else {
                if matches!(self.peek(), Token::Plus) {
                    self.advance();
                }
                false
            };
            let val = match self.advance() {
                Token::IntLit(i) => {
                    if neg {
                        (-i).to_string()
                    } else {
                        i.to_string()
                    }
                }
                Token::FloatLit(f) => {
                    if neg {
                        (-f).to_string()
                    } else {
                        f.to_string()
                    }
                }
                Token::StringLit(s) | Token::Ident(s) | Token::QuotedIdent(s) => s,
                other => {
                    return Err(DbError::QueryParse(format!(
                        "invalid value in SETTINGS clause: {other:?}"
                    )))
                }
            };
            if paren {
                self.advance();
            }
            out.push((key, val));
            if matches!(self.peek(), Token::Comma) && matches!(self.peek_at(2), Token::Eq) {
                self.advance();
            } else {
                break;
            }
        }
        Ok(out)
    }

    fn parse_optional_alias(&mut self) -> Result<Option<String>> {
        if self.eat_kw("AS") {
            return Ok(Some(self.expect_str_or_ident()?));
        }
        if self.peek_kw("ARRAY") && self.peek_kw_at(1, "JOIN") {
            return Ok(None);
        }
        if (self.peek_kw("ANY")
            || self.peek_kw("ALL")
            || self.peek_kw("SEMI")
            || self.peek_kw("ANTI")
            || self.peek_kw("ASOF")
            || self.peek_kw("GLOBAL"))
            && (self.peek_kw_at(1, "JOIN")
                || self.peek_kw_at(1, "LEFT")
                || self.peek_kw_at(1, "RIGHT")
                || self.peek_kw_at(1, "INNER")
                || self.peek_kw_at(1, "FULL")
                || self.peek_kw_at(1, "CROSS")
                || self.peek_kw_at(1, "ANY")
                || self.peek_kw_at(1, "ALL")
                || self.peek_kw_at(1, "SEMI")
                || self.peek_kw_at(1, "ANTI")
                || self.peek_kw_at(1, "ASOF"))
        {
            return Ok(None);
        }
        if self.peek_kw("BRANCH")
            && matches!(self.peek_at(1), Token::StringLit(_) | Token::Ident(_) | Token::QuotedIdent(_))
        {
            return Ok(None);
        }
        if matches!(self.peek(), Token::QuotedIdent(_)) {
            return Ok(Some(self.expect_str_or_ident()?));
        }
        if let Token::Ident(s) = self.peek()
            && !is_clause_keyword(s) {
                return Ok(Some(self.expect_str_or_ident()?));
            }
        Ok(None)
    }

    /// Parse optional ANSI derived-table / table-alias column list `(col1, col2, ...)`
    /// immediately following a table alias (e.g. `AS c_orders (c_custkey, c_count)`).
    /// Only consumes when lookahead confirms a parenthesized, non-empty comma-separated
    /// list of identifiers (never consuming `(SELECT ...)` or arbitrary expressions).
    fn parse_optional_column_aliases(&mut self) -> Result<Vec<String>> {
        if !matches!(self.peek(), Token::LParen) {
            return Ok(Vec::new());
        }
        let mut off = 1usize;
        loop {
            match self.peek_at(off) {
                Token::Ident(s) => {
                    if off == 1
                        && (s.eq_ignore_ascii_case("SELECT") || s.eq_ignore_ascii_case("WITH"))
                    {
                        return Ok(Vec::new());
                    }
                    off += 1;
                }
                Token::StringLit(_) | Token::QuotedIdent(_) => {
                    off += 1;
                }
                _ => return Ok(Vec::new()),
            }
            match self.peek_at(off) {
                Token::Comma => {
                    off += 1;
                }
                Token::RParen => {
                    break;
                }
                _ => return Ok(Vec::new()),
            }
        }
        self.advance(); // consume '('
        let mut cols = Vec::new();
        loop {
            cols.push(self.expect_str_or_ident()?);
            if matches!(self.peek(), Token::Comma) {
                self.advance();
            } else {
                break;
            }
        }
        if !matches!(self.advance(), Token::RParen) {
            return Err(DbError::QueryParse(
                "expected ')' closing derived-table column alias list".into(),
            ));
        }
        Ok(cols)
    }

    fn parse_ctes(&mut self) -> Result<Vec<CteDef>> {
        let mut ctes = Vec::new();
        loop {
            let name = self.expect_str_or_ident()?;
            self.expect_kw("AS")?;
            if !matches!(self.advance(), Token::LParen) {
                return Err(DbError::QueryParse("expected '(' after CTE AS".into()));
            }
            let query = *self.parse_select_with_ctes_and_set_ops()?;
            if !matches!(self.advance(), Token::RParen) {
                return Err(DbError::QueryParse("expected ')' closing CTE".into()));
            }
            ctes.push(CteDef { name, query });
            if matches!(self.peek(), Token::Comma) {
                self.advance();
            } else {
                break;
            }
        }
        Ok(ctes)
    }

    fn parse_query_stmt_body(&mut self) -> Result<Statement> {
        self.enter_depth()?;
        let res = (|| -> Result<Statement> {
            if matches!(self.peek(), Token::LParen) {
                self.advance();
                let inner = self.parse_query_stmt_body()?;
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "expected ')' closing parenthesized SELECT".into(),
                    ));
                }
                return self.parse_optional_set_ops(inner);
            }
            if self.eat_kw("WITH") {
                let ctes = self.parse_ctes()?;
                let left = if matches!(self.peek(), Token::LParen) {
                    self.advance();
                    let mut inner = self.parse_query_stmt_body()?;
                    if !matches!(self.advance(), Token::RParen) {
                        return Err(DbError::QueryParse(
                            "expected ')' closing parenthesized SELECT after WITH".into(),
                        ));
                    }
                    attach_ctes_to_stmt(&mut inner, ctes);
                    inner
                } else {
                    self.expect_kw("SELECT")?;
                    let mut sel = self.parse_select_core()?;
                    sel.ctes = ctes;
                    if !self.peek_is_set_op() {
                        self.parse_select_trailing(&mut sel)?;
                    }
                    Statement::Select(*sel)
                };
                return self.parse_optional_set_ops(left);
            }
            self.expect_kw("SELECT")?;
            let mut sel = self.parse_select_core()?;
            if !self.peek_is_set_op() {
                self.parse_select_trailing(&mut sel)?;
            }
            self.parse_optional_set_ops(Statement::Select(*sel))
        })();
        self.leave_depth();
        res
    }

    /// Fold a flat sequence of `(op, rhs)` set operations with SQL-standard precedence:
    /// `INTERSECT` binds tighter than `UNION` / `UNION ALL` / `EXCEPT`, and operators at
    /// the same precedence level associate left-to-right.
    fn fold_set_ops_with_precedence<T>(
        first: T,
        ops: Vec<(SetOpKind, T)>,
        combine: impl Fn(T, SetOpKind, T) -> T,
    ) -> T {
        let mut terms: Vec<(Option<SetOpKind>, T)> = Vec::with_capacity(ops.len() + 1);
        let mut cur_op: Option<SetOpKind> = None;
        let mut cur_val = first;
        for (op, rhs) in ops {
            if op == SetOpKind::Intersect {
                cur_val = combine(cur_val, SetOpKind::Intersect, rhs);
            } else {
                terms.push((cur_op, cur_val));
                cur_op = Some(op);
                cur_val = rhs;
            }
        }
        terms.push((cur_op, cur_val));
        let mut it = terms.into_iter();
        let (_, mut acc) = it.next().expect("non-empty set-op terms");
        for (op_opt, rhs) in it {
            acc = combine(acc, op_opt.expect("operator for subsequent term"), rhs);
        }
        acc
    }

    fn parse_optional_set_ops(&mut self, mut left: Statement) -> Result<Statement> {
        const MAX_SET_OPS: usize = 32;
        let mut chained_ops: Vec<(SetOpKind, Box<Statement>)> = Vec::new();
        let mut set_ops = 0usize;
        loop {
            let op = if self.eat_kw("UNION") {
                if self.eat_kw("ALL") {
                    Some(SetOpKind::UnionAll)
                } else {
                    let _ = self.eat_kw("DISTINCT");
                    Some(SetOpKind::Union)
                }
            } else if self.eat_kw("INTERSECT") {
                let _ = self.eat_kw("DISTINCT");
                Some(SetOpKind::Intersect)
            } else if self.eat_kw("EXCEPT") {
                let _ = self.eat_kw("DISTINCT");
                Some(SetOpKind::Except)
            } else {
                None
            };
            let Some(op) = op else { break };
            set_ops += 1;
            if set_ops > MAX_SET_OPS {
                return Err(DbError::QueryParse(
                    "excessive chained UNION/INTERSECT/EXCEPT set operations (max 32)".into(),
                ));
            }
            self.enter_depth()?;
            let right_res = if matches!(self.peek(), Token::LParen) {
                self.advance();
                self.parse_query_stmt_body().and_then(|st| {
                    if !matches!(self.advance(), Token::RParen) {
                        Err(DbError::QueryParse(
                            "expected ')' closing parenthesized set-op branch".into(),
                        ))
                    } else {
                        Ok(Box::new(st))
                    }
                })
            } else {
                self.expect_kw("SELECT")
                    .and_then(|()| self.parse_select_core())
                    .map(|sel| Box::new(Statement::Select(*sel)))
            };
            self.leave_depth();
            let right = right_res?;
            chained_ops.push((op, right));
        }
        if !chained_ops.is_empty() {
            left = *Self::fold_set_ops_with_precedence(Box::new(left), chained_ops, |l, op, r| {
                Box::new(Statement::SetOp {
                    left: l,
                    op,
                    right: r,
                    order_by: Vec::new(),
                    limit: None,
                    offset: 0,
                })
            });
        }
        if self.peek_kw("ORDER") || self.peek_kw("LIMIT") || self.peek_kw("OFFSET") {
            let (trailing_order_by, trailing_limit_by, trailing_limit, trailing_offset) =
                self.parse_trailing_order_limit_offset()?;
            if trailing_limit_by.is_some() {
                return Err(DbError::QueryParse(
                    "LIMIT ... BY is not supported on top-level UNION/INTERSECT/EXCEPT".into(),
                ));
            }
            match &mut left {
                Statement::SetOp {
                    order_by,
                    limit,
                    offset,
                    ..
                } => {
                    *order_by = trailing_order_by;
                    *limit = trailing_limit;
                    *offset = trailing_offset;
                }
                Statement::Select(sel) => {
                    if sel.order_by.is_empty() && sel.limit.is_none() && sel.offset == 0 {
                        sel.order_by = trailing_order_by;
                        sel.limit = trailing_limit;
                        sel.offset = trailing_offset;
                    } else {
                        let inner = std::mem::replace(
                            sel,
                            SelectStmt {
                                ctes: Vec::new(),
                                distinct: false,
                                projections: vec![SelectItem::Wildcard],
                                from: TableRef::MaterializedView("__dual__".into()),
                                from_raw_name: None,
                                final_modifier: false,
                                from_alias: None,
                                from_column_aliases: Vec::new(),
                                time_travel: None,
                                branch: None,
                                joins: Vec::new(),
                                array_joins: Vec::new(),
                                sample: None,
                                where_clause: None,
                                group_by: Vec::new(),
                                group_by_exprs: Vec::new(),
                                with_rollup: false,
                                having: None,
                                order_by: trailing_order_by,
                                limit_by: None,
                                limit: trailing_limit,
                                offset: trailing_offset,
                                set_ops: Vec::new(),
                            },
                        );
                        sel.from = TableRef::Subquery(Box::new(inner));
                    }
                }
                _ => {}
            }
        }
        if self.eat_kw("SETTINGS") {
            self.parse_clickhouse_settings()?;
        }
        Ok(left)
    }

    fn parse_if_not_exists(&mut self) -> Result<bool> {
        if self.eat_kw("IF") {
            self.expect_kw("NOT")?;
            self.expect_kw("EXISTS")?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn parse_if_exists(&mut self) -> Result<bool> {
        if self.eat_kw("IF") {
            self.expect_kw("EXISTS")?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Keep the optional database in the AST's table name until catalog binding.
    /// In particular, explicit `default.t` is distinct from a session-relative `t`.
    fn parse_qualified_table_ident(&mut self) -> Result<String> {
        let (database, table) = self.parse_db_and_table_ident()?;
        Ok(match database {
            Some(db) => format!("{db}.{table}"),
            None => table,
        })
    }

    fn parse_db_and_table_ident_strict(&mut self) -> Result<(Option<String>, String)> {
        let first = self.expect_ident_only()?;
        if first.is_empty() || first.contains('.') {
            return Err(DbError::QueryParse("expected table or database.table".into()));
        }
        if matches!(self.peek(), Token::Dot) {
            self.advance();
            let table = self.expect_ident_only()?;
            if table.is_empty() || table.contains('.') {
                return Err(DbError::QueryParse("expected database.table".into()));
            }
            Ok((Some(first), table))
        } else {
            Ok((None, first))
        }
    }

    fn parse_db_and_table_ident(&mut self) -> Result<(Option<String>, String)> {
        let first = self.expect_str_or_ident()?;
        if first.is_empty() || first.contains('.') {
            return Err(DbError::QueryParse("expected table or database.table".into()));
        }
        if matches!(self.peek(), Token::Dot) {
            self.advance();
            let table = self.expect_str_or_ident()?;
            if table.is_empty() || table.contains('.') {
                return Err(DbError::QueryParse("expected database.table".into()));
            }
            Ok((Some(first), table))
        } else {
            Ok((None, first))
        }
    }

    fn parse_system_stmt(&mut self) -> Result<Statement> {
        if self.eat_kw("FLUSH") {
            let _ = self.eat_kw("LOGS");
            return Ok(Statement::SystemCmd(SystemCommand::FlushLogs));
        }
        if self.eat_kw("STOP") {
            self.expect_kw("MERGES")?;
            let table = if !matches!(self.peek(), Token::Eof | Token::Semicolon) {
                Some(self.parse_qualified_table_ident()?)
            } else {
                None
            };
            return Ok(Statement::SystemCmd(SystemCommand::StopMerges { table }));
        }
        if self.eat_kw("START") {
            self.expect_kw("MERGES")?;
            let table = if !matches!(self.peek(), Token::Eof | Token::Semicolon) {
                Some(self.parse_qualified_table_ident()?)
            } else {
                None
            };
            return Ok(Statement::SystemCmd(SystemCommand::StartMerges { table }));
        }
        if self.eat_kw("RELOAD") {
            if self.eat_kw("DICTIONARIES") {
                return Ok(Statement::SystemCmd(SystemCommand::ReloadDictionaries));
            }
            self.expect_kw("DICTIONARY")?;
            let name = self.parse_qualified_table_ident()?;
            return Ok(Statement::ReloadDictionary { name });
        }
        if self.eat_kw("COMPACT") {
            let table = if !matches!(self.peek(), Token::Eof | Token::Semicolon) {
                Some(self.parse_qualified_table_ident()?)
            } else {
                None
            };
            return Ok(Statement::SystemCmd(SystemCommand::Compact { table }));
        }
        if self.eat_kw("DROP") {
            let _ = self.eat_kw("MARK")
                || self.eat_kw("UNCOMPRESSED")
                || self.eat_kw("QUERY")
                || self.eat_kw("COMPILED")
                || self.eat_kw("EXPRESSION");
            self.expect_kw("CACHE")?;
            return Ok(Statement::SystemCmd(SystemCommand::DropMarkCache));
        }
        if self.eat_kw("SYNC") {
            self.expect_kw("REPLICA")?;
            let table = if !matches!(self.peek(), Token::Eof | Token::Semicolon) {
                Some(self.parse_qualified_table_ident()?)
            } else {
                None
            };
            return Ok(Statement::SystemCmd(SystemCommand::SyncReplica { table }));
        }
        Err(DbError::QueryParse(format!(
            "unsupported SYSTEM command near {:?}",
            self.peek()
        )))
    }

    /// Capture the tokens inside a balanced `(...)` block as a formatted SQL fragment (without outer parens).
    fn capture_balanced_parens_text(&mut self) -> Result<String> {
        const MAX_PAREN_DEPTH: usize = 64;
        if !matches!(self.advance(), Token::LParen) {
            return Err(DbError::QueryParse("expected '('".into()));
        }
        let mut depth = 1usize;
        let mut toks = Vec::new();
        while depth > 0 {
            let tok = self.advance();
            match tok {
                Token::LParen => {
                    depth += 1;
                    if depth > MAX_PAREN_DEPTH {
                        return Err(DbError::QueryParse(
                            "excessive parenthesis nesting in DDL clause (max 64)".into(),
                        ));
                    }
                    toks.push(tok);
                }
                Token::RParen => {
                    depth -= 1;
                    if depth > 0 {
                        toks.push(tok);
                    }
                }
                Token::Eof => {
                    return Err(DbError::QueryParse("unterminated '(' in DDL clause".into()));
                }
                other => toks.push(other),
            }
        }
        Ok(tokens_to_sql_fragment(&toks))
    }

    /// Parse a table-level `TTL ...` clause (supporting multiple comma-separated rules with
    /// `DELETE`, `TO VOLUME '...'`, `TO DISK '...'`, `RECOMPRESS CODEC(...)`, `WHERE ...`).
    fn parse_table_ttl_clause(&mut self) -> Result<String> {
        let mut toks = Vec::new();
        let mut depth = 0usize;
        while !matches!(self.peek(), Token::Eof | Token::Semicolon) {
            if depth == 0 {
                if matches!(self.peek(), Token::RParen) {
                    break;
                }
                // Inside comma-separated `ALTER TABLE ... MODIFY TTL <expr>, <next_action>`:
                // stop before `,` when the next token begins another ALTER TABLE action!
                if matches!(self.peek(), Token::Comma)
                    && let Token::Ident(next_kw) = self.peek_at(1)
                    && (matches!(
                        next_kw.to_ascii_uppercase().as_str(),
                        "ADD"
                            | "DROP"
                            | "MODIFY"
                            | "REMOVE"
                            | "RENAME"
                            | "CLEAR"
                            | "MATERIALIZE"
                            | "UPDATE"
                    ) || (next_kw.eq_ignore_ascii_case("DELETE")
                        && self.peek_kw_at(2, "WHERE")))
                {
                    break;
                }
                if let Token::Ident(s) = self.peek()
                    && matches!(
                        s.to_ascii_uppercase().as_str(),
                        "SETTINGS"
                            | "COMMENT"
                            | "ENGINE"
                            | "ORDER"
                            | "PRIMARY"
                            | "PARTITION"
                            | "SAMPLE"
                            | "AS"
                            | "POPULATE"
                    )
                {
                    break;
                }
            }
            let tok = self.advance();
            match tok {
                Token::LParen => depth += 1,
                Token::RParen => depth = depth.saturating_sub(1),
                _ => {}
            }
            toks.push(tok);
        }
        if toks.is_empty() {
            return Err(DbError::QueryParse("expected expression after TTL".into()));
        }
        Ok(tokens_to_sql_fragment(&toks))
    }

    /// Parse a column-level `TTL ...` modifier inside `CREATE TABLE (...)` or `ALTER TABLE`.
    fn parse_column_ttl_clause(&mut self) -> Result<String> {
        let mut toks = Vec::new();
        let mut depth = 0usize;
        while !matches!(self.peek(), Token::Eof | Token::Semicolon) {
            if depth == 0 {
                if matches!(self.peek(), Token::Comma | Token::RParen) {
                    break;
                }
                if let Token::Ident(s) = self.peek()
                    && matches!(
                        s.to_ascii_uppercase().as_str(),
                        "CODEC"
                            | "COMMENT"
                            | "FIRST"
                            | "AFTER"
                            | "SETTINGS"
                            | "DEFAULT"
                            | "MATERIALIZED"
                            | "ALIAS"
                    )
                {
                    break;
                }
            }
            let tok = self.advance();
            match tok {
                Token::LParen => depth += 1,
                Token::RParen => depth = depth.saturating_sub(1),
                _ => {}
            }
            toks.push(tok);
        }
        if toks.is_empty() {
            return Err(DbError::QueryParse(
                "expected TTL expression after column TTL".into(),
            ));
        }
        if depth > 0 {
            return Err(DbError::QueryParse(
                "unterminated '(' in column TTL clause".into(),
            ));
        }
        Ok(tokens_to_sql_fragment(&toks))
    }

    /// Parse a ClickHouse skipping index spec: `<name> <expr> TYPE <type>[([args])] [GRANULARITY <n>]`.
    fn parse_clickhouse_index_spec(&mut self) -> Result<ClickHouseIndexSpec> {
        let name = self.expect_str_or_ident()?;
        let mut expr_toks = Vec::new();
        let mut depth = 0usize;
        while !matches!(self.peek(), Token::Eof | Token::Semicolon) {
            if depth == 0 && self.peek_kw("TYPE") {
                break;
            }
            if depth == 0 && matches!(self.peek(), Token::Comma | Token::RParen) {
                return Err(DbError::QueryParse(format!(
                    "expected TYPE in INDEX '{name}' definition"
                )));
            }
            let tok = self.advance();
            match tok {
                Token::LParen => depth += 1,
                Token::RParen => depth = depth.saturating_sub(1),
                _ => {}
            }
            expr_toks.push(tok);
        }
        if expr_toks.is_empty() {
            return Err(DbError::QueryParse(format!(
                "expected expression in INDEX '{name}' definition before TYPE"
            )));
        }
        if depth > 0 {
            return Err(DbError::QueryParse(format!(
                "unterminated '(' in INDEX '{name}' expression"
            )));
        }
        self.expect_kw("TYPE")?;
        let index_type = self.parse_clickhouse_type()?;
        let granularity = if self.eat_kw("GRANULARITY") {
            match self.advance() {
                Token::IntLit(i) if i >= 0 => i as u32,
                other => {
                    return Err(DbError::QueryParse(format!(
                        "expected integer GRANULARITY, found {other:?}"
                    )))
                }
            }
        } else {
            1
        };
        Ok(ClickHouseIndexSpec {
            name,
            expr: tokens_to_sql_fragment(&expr_toks),
            index_type,
            granularity,
        })
    }

    /// Check whether the current `INDEX` token starts a table-level `INDEX <name> <expr> TYPE ...`
    /// definition inside `CREATE TABLE (...)` (as opposed to a column named `index`).
    fn looks_like_inline_table_index(&self) -> bool {
        if !self.peek_kw("INDEX") {
            return false;
        }
        let mut i = 1usize;
        let mut depth = 0usize;
        while let Some(tok) = self.tokens.get(self.pos + i) {
            match tok {
                Token::LParen => depth += 1,
                Token::RParen => {
                    if depth == 0 {
                        return false;
                    }
                    depth -= 1;
                }
                Token::Comma if depth == 0 => return false,
                Token::Ident(s) if depth == 0 && i >= 2 && s.eq_ignore_ascii_case("TYPE") => {
                    return true;
                }
                Token::Eof => return false,
                _ => {}
            }
            i += 1;
        }
        false
    }

    /// Check whether the current `PROJECTION` token starts a table-level `PROJECTION <name> (...)`.
    fn looks_like_inline_table_projection(&self) -> bool {
        self.peek_kw("PROJECTION")
            && matches!(
                self.peek_at(1),
                Token::Ident(_) | Token::QuotedIdent(_) | Token::StringLit(_)
            )
            && matches!(self.peek_at(2), Token::LParen)
    }

    /// Parse `PARTITION BY <expr>` tokens cleanly into a SQL expression string.
    fn parse_partition_by_sql(&mut self) -> Result<String> {
        let mut toks = Vec::new();
        let mut depth = 0usize;
        while !matches!(self.peek(), Token::Eof | Token::Semicolon) {
            if depth == 0 {
                if matches!(self.peek(), Token::RParen) {
                    break;
                }
                if let Token::Ident(s) = self.peek()
                    && matches!(
                        s.to_ascii_uppercase().as_str(),
                        "ORDER"
                            | "PRIMARY"
                            | "SAMPLE"
                            | "TTL"
                            | "SETTINGS"
                            | "COMMENT"
                            | "ENGINE"
                            | "AS"
                            | "POPULATE"
                    )
                {
                    break;
                }
            }
            let tok = self.advance();
            match tok {
                Token::LParen => depth += 1,
                Token::RParen => depth = depth.saturating_sub(1),
                _ => {}
            }
            toks.push(tok);
        }
        Ok(tokens_to_sql_fragment(&toks))
    }

    /// Parse a ClickHouse type expression such as `String`, `Nullable(UUID)`, `DateTime64(6, 'UTC')`,
    /// `LowCardinality(String)`, `Map(String, String)`, `Array(Float64)`, `JSON`, `Object('json')`,
    /// `Dynamic`, `Variant(String, Int64)`, `INT`, `TEXT`.
    fn parse_clickhouse_type(&mut self) -> Result<String> {
        const MAX_TYPE_DEPTH: usize = 32;
        let mut out = self.expect_str_or_ident()?;
        // Support schema-qualified PostgreSQL type names such as `pg_catalog.int4` or `pg_catalog.regclass`.
        if !crate::cluster::apply_level::legacy_pg_array_cast_and_quantified_active()
            && out.eq_ignore_ascii_case("pg_catalog")
            && matches!(self.peek(), Token::Dot)
        {
            self.advance();
            out = self.expect_str_or_ident()?;
        }
        if matches!(self.peek(), Token::LParen) {
            self.advance();
            out.push('(');
            let mut depth = 1usize;
            while depth > 0 {
                let needs_space = !out.ends_with('(')
                    && !out.ends_with(' ')
                    && !out.ends_with('.')
                    && !out.ends_with('-');
                match self.advance() {
                    Token::LParen => {
                        depth += 1;
                        if depth > MAX_TYPE_DEPTH {
                            return Err(DbError::QueryParse(
                                "excessive nesting depth in ClickHouse column type (max 32)".into(),
                            ));
                        }
                        out.push('(');
                    }
                    Token::RParen => {
                        depth -= 1;
                        out.push(')');
                    }
                    Token::Comma => out.push_str(", "),
                    Token::Dot => out.push('.'),
                    Token::Ident(s) | Token::QuotedIdent(s) => {
                        if needs_space {
                            out.push(' ');
                        }
                        out.push_str(&s);
                    }
                    Token::StringLit(s) => {
                        if needs_space {
                            out.push(' ');
                        }
                        out.push('\'');
                        out.push_str(&s);
                        out.push('\'');
                    }
                    Token::IntLit(i) => {
                        if needs_space {
                            out.push(' ');
                        }
                        out.push_str(&i.to_string());
                    }
                    Token::UintLit(u) => {
                        if needs_space {
                            out.push(' ');
                        }
                        out.push_str(&u.to_string());
                    }
                    Token::FloatLit(f) => {
                        if needs_space {
                            out.push(' ');
                        }
                        out.push_str(&f.to_string());
                    }
                    Token::Eq => out.push_str(" = "),
                    Token::Minus => out.push('-'),
                    Token::Eof => {
                        return Err(DbError::QueryParse(
                            "unterminated '(' in ClickHouse column type".into(),
                        ));
                    }
                    other => {
                        return Err(DbError::QueryParse(format!(
                            "unexpected token {other:?} inside column type"
                        )));
                    }
                }
            }
        }
        Ok(out)
    }

    /// Parse a SQL / ClickHouse column or cast type expression.
    /// Besides what [`Self::parse_clickhouse_type`] reads, accept standard multi-word PostgreSQL
    /// type names: `double precision`, `character varying[(n)]`, and
    /// `timestamp|time [(p)] with|without time zone`. Each comes back in a spelling that
    /// `CustomColType::parse_ch_type` reads (`time` stays unsupported there, as in its one-word
    /// form). Shared by `CREATE TABLE`, `ALTER TABLE`, `CREATE DICTIONARY`, `CAST`, and `::`.
    fn parse_sql_column_type(&mut self) -> Result<String> {
        let ty = self.parse_clickhouse_type()?;
        let upper = ty.to_ascii_uppercase();
        let base = upper.split('(').next().unwrap_or("").trim_end().to_string();
        let precision = upper
            .strip_prefix(base.as_str())
            .filter(|rest| rest.starts_with('('))
            .map(str::to_string);
        let mut resolved = match base.as_str() {
            "DOUBLE" if precision.is_none() && self.peek_kw("PRECISION") => {
                self.advance();
                "DOUBLE PRECISION".into()
            }
            "CHARACTER" if precision.is_none() && self.peek_kw("VARYING") => {
                self.advance();
                if matches!(self.peek(), Token::LParen) {
                    self.advance();
                    let n = match self.advance() {
                        Token::IntLit(n) if n > 0 => n,
                        other => {
                            return Err(DbError::QueryParse(format!(
                                "expected a positive length in CHARACTER VARYING(n), found {other:?}"
                            )));
                        }
                    };
                    if !matches!(self.advance(), Token::RParen) {
                        return Err(DbError::QueryParse(
                            "expected ')' after CHARACTER VARYING length".into(),
                        ));
                    }
                    format!("VARCHAR({n})")
                } else {
                    "CHARACTER VARYING".into()
                }
            }
            "TIMESTAMP" | "TIME"
                if (self.peek_kw("WITH") || self.peek_kw("WITHOUT"))
                    && self.peek_kw_at(1, "TIME")
                    && self.peek_kw_at(2, "ZONE") =>
            {
                let with_zone = self.peek_kw("WITH");
                self.advance();
                self.advance();
                self.advance();
                let zone = if with_zone { "WITH TIME ZONE" } else { "WITHOUT TIME ZONE" };
                match (base.as_str(), precision) {
                    // `parse_ch_type` reads `TIMESTAMP(p)` and `DateTime64(p)`, not a precision
                    // followed by a zone clause; both map to the same DateTime64(p) column type.
                    ("TIMESTAMP", Some(p)) if with_zone => format!("DATETIME64{p}"),
                    ("TIMESTAMP", Some(p)) => format!("TIMESTAMP{p}"),
                    (_, Some(p)) => format!("{base}{p} {zone}"),
                    (_, None) => format!("{base} {zone}"),
                }
            }
            _ => ty,
        };
        // Consume PostgreSQL array suffixes `[]` or `ARRAY` (never consuming `ARRAY JOIN`!)
        // at level 2+ (level-1 replicated apply preserves the earlier refusal).
        if !crate::cluster::apply_level::legacy_pg_array_cast_and_quantified_active() {
            let mut arr_depth = 0usize;
            loop {
                if matches!(self.peek(), Token::LBracket)
                    && matches!(self.peek_at(1), Token::RBracket)
                {
                    arr_depth += 1;
                    if arr_depth > 8 {
                        return Err(DbError::QueryParse(
                            "excessive array type nesting depth (max 8)".into(),
                        ));
                    }
                    self.advance();
                    self.advance();
                    resolved = format!("Array({resolved})");
                } else if self.peek_kw("ARRAY") && !self.peek_kw_at(1, "JOIN") {
                    arr_depth += 1;
                    if arr_depth > 8 {
                        return Err(DbError::QueryParse(
                            "excessive array type nesting depth (max 8)".into(),
                        ));
                    }
                    self.advance();
                    resolved = format!("Array({resolved})");
                } else {
                    break;
                }
            }
        }
        Ok(resolved)
    }

    /// Target type of `expr::type` and `CAST(expr AS type)`.
    /// At apply level >= `LEVEL_CAST_TARGET_WIDENING` (and outside replicated apply), also accepts
    /// optional `schema.` prefixes (stripping `pg_catalog.`) and trailing `[]` array suffixes.
    fn parse_cast_target_type(&mut self) -> Result<String> {
        let allow_widened = !crate::cluster::apply_level::replicated_apply_below(
            crate::cluster::apply_level::LEVEL_CAST_TARGET_WIDENING,
        );
        let mut schema_prefix: Option<String> = None;
        if allow_widened
            && let Token::Ident(schema) = self.peek().clone()
            && matches!(self.peek_at(1), Token::Dot)
        {
            self.advance();
            self.advance();
            if !schema.eq_ignore_ascii_case("pg_catalog") {
                schema_prefix = Some(schema);
            }
        }
        let mut resolved = self.parse_sql_column_type()?;
        if let Some(schema) = schema_prefix {
            resolved = format!("{schema}.{resolved}");
        }
        if allow_widened {
            while matches!(self.peek(), Token::LBracket)
                && matches!(self.peek_at(1), Token::RBracket)
            {
                self.advance();
                self.advance();
                resolved = format!("Array({resolved})");
            }
        }
        Ok(resolved)
    }

    /// Column type for DDL (`CREATE`/`ALTER`/`DICTIONARY`): below `LEVEL_ORDER_BY_WINDOW_EVAL`
    /// on replicated apply, restrict to the earlier single-token grammar so older followers never
    /// diverge on multi-word SQL type spellings.
    fn parse_ddl_column_type(&mut self) -> Result<String> {
        if crate::cluster::apply_level::replicated_apply_below(
            crate::cluster::apply_level::LEVEL_ORDER_BY_WINDOW_EVAL,
        ) {
            self.parse_clickhouse_type()
        } else {
            self.parse_sql_column_type()
        }
    }

    /// Skip a balanced parenthesized block `(...)`.
    fn skip_balanced_parens(&mut self) -> Result<()> {
        if !matches!(self.advance(), Token::LParen) {
            return Err(DbError::QueryParse("expected '('".into()));
        }
        let mut depth = 1usize;
        while depth > 0 {
            match self.advance() {
                Token::LParen => depth += 1,
                Token::RParen => depth -= 1,
                Token::Eof => {
                    return Err(DbError::QueryParse("unterminated '(' in DDL clause".into()));
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Parse `ORDER BY (k1, k2)` or `ORDER BY k1` or `ORDER BY tuple()`.
    fn parse_key_list(&mut self) -> Result<Vec<String>> {
        let mut keys = Vec::new();
        if matches!(self.peek(), Token::LParen) {
            self.advance();
            if !matches!(self.peek(), Token::RParen) {
                loop {
                    let expr = self.parse_expr()?;
                    let lbl = expr_to_group_label(&expr);
                    if !lbl.is_empty() && !lbl.eq_ignore_ascii_case("tuple()") {
                        keys.push(lbl);
                    }
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
            }
            if !matches!(self.advance(), Token::RParen) {
                return Err(DbError::QueryParse("expected ')' closing key list".into()));
            }
        } else if self.eat_kw("TUPLE") {
            if matches!(self.peek(), Token::LParen) {
                self.skip_balanced_parens()?;
            }
        } else {
            loop {
                let k = self.expect_str_or_ident()?;
                keys.push(k);
                if matches!(self.peek(), Token::Comma) {
                    self.advance();
                } else {
                    break;
                }
            }
        }
        Ok(keys)
    }

    fn parse_create_stmt(&mut self) -> Result<Statement> {
        let or_replace = if self.eat_kw("OR") {
            self.expect_kw("REPLACE")?;
            true
        } else {
            false
        };

        if self.eat_kw("EXTERNAL") {
            self.expect_kw("TABLE")?;
            let if_not_exists = self.parse_if_not_exists()? || or_replace;
            let name = self.parse_qualified_table_ident()?;
            self.skip_optional_on_cluster()?;
            if matches!(self.peek(), Token::LParen) {
                self.skip_balanced_parens()?;
            }
            if self.eat_kw("FORMAT") {
                let engine = self.expect_str_or_ident()?;
                self.expect_kw("LOCATION")?;
                let location = self.expect_str_or_ident()?;
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::CreateExternalTable {
                    name,
                    if_not_exists,
                    engine,
                    location,
                    is_format_syntax: true,
                    tenant,
                });
            }
            self.expect_kw("ENGINE")?;
            if matches!(self.peek(), Token::Eq) {
                self.advance();
            }
            let engine = self.expect_str_or_ident()?;
            let location = if matches!(self.peek(), Token::LParen) {
                self.advance();
                let loc = self.expect_str_or_ident()?;
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "expected ')' after EXTERNAL TABLE ENGINE location".into(),
                    ));
                }
                loc
            } else if self.eat_kw("LOCATION") {
                self.expect_str_or_ident()?
            } else {
                return Err(DbError::QueryParse(
                    "expected FORMAT PARQUET|ICEBERG LOCATION '<uri>' or ENGINE = Parquet('<uri>') / Iceberg('<uri>')".into(),
                ));
            };
            return Ok(Statement::CreateExternalTable {
                name,
                if_not_exists,
                engine,
                location,
                is_format_syntax: false,
                tenant: None,
            });
        }

        if self.eat_kw("ROLLUP") {
            self.expect_kw("VIEW")?;
            let if_not_exists = self.parse_if_not_exists()? || or_replace;
            let name = self.parse_qualified_table_ident()?;
            return self.parse_create_rollup_view_body(name, if_not_exists);
        }

        if self.eat_kw("DATABASE") {
            let if_not_exists = self.parse_if_not_exists()?;
            let name = self.expect_str_or_ident()?;
            self.skip_optional_on_cluster()?;
            loop {
                if self.eat_kw("ENGINE") {
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    let _ = self.expect_str_or_ident()?;
                    if matches!(self.peek(), Token::LParen) {
                        self.skip_balanced_parens()?;
                    }
                } else if self.eat_kw("COMMENT") {
                    let _ = self.expect_str_or_ident()?;
                } else if self.eat_kw("SETTINGS") {
                    self.parse_clickhouse_settings()?;
                } else {
                    break;
                }
            }
            return Ok(Statement::CreateDatabase {
                name,
                if_not_exists,
            });
        }

        if self.eat_kw("MATERIALIZED") {
            self.expect_kw("VIEW")?;
            let if_not_exists = self.parse_if_not_exists()?;
            let name = self.parse_qualified_table_ident()?;
            self.skip_optional_on_cluster()?;
            let mut target_table: Option<String> = None;
            let mut order_by: Vec<String> = Vec::new();
            let mut populate = false;

            loop {
                if self.eat_kw("TO") {
                    target_table = Some(self.parse_qualified_table_ident()?);
                } else if self.eat_kw("ENGINE") {
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    let _engine_name = self.expect_str_or_ident()?;
                    if matches!(self.peek(), Token::LParen) {
                        self.skip_balanced_parens()?;
                    }
                } else if self.eat_kw("ORDER") {
                    self.expect_kw("BY")?;
                    order_by = self.parse_key_list()?;
                } else if self.eat_kw("PRIMARY") {
                    self.expect_kw("KEY")?;
                    let pk = self.parse_key_list()?;
                    if order_by.is_empty() {
                        order_by = pk;
                    }
                } else if self.eat_kw("PARTITION") {
                    self.expect_kw("BY")?;
                    let _ = self.parse_partition_by_sql()?;
                } else if self.eat_kw("TTL") {
                    let _ = self.parse_table_ttl_clause()?;
                } else if self.eat_kw("POPULATE") {
                    populate = true;
                } else if self.eat_kw("SETTINGS") {
                    self.parse_clickhouse_settings()?;
                } else if self.eat_kw("COMMENT") {
                    let _ = self.expect_str_or_ident()?;
                } else {
                    break;
                }
            }

            self.expect_kw("AS")?;
            self.expect_kw("SELECT")?;
            let select = self.parse_select()?;
            return Ok(Statement::CreateClickHouseMv {
                name,
                or_replace,
                if_not_exists,
                target_table,
                order_by,
                populate,
                select: Box::new(select),
            });
        }

        if self.eat_kw("DICTIONARY") {
            let if_not_exists = self.parse_if_not_exists()?;
            let name = self.parse_qualified_table_ident()?;
            self.skip_optional_on_cluster()?;
            if !matches!(self.advance(), Token::LParen) {
                return Err(DbError::QueryParse(
                    "expected '(' in CREATE DICTIONARY".into(),
                ));
            }
            let mut columns = Vec::new();
            while !matches!(self.peek(), Token::RParen | Token::Eof) {
                let col_name = self.expect_str_or_ident()?;
                let ch_type = self.parse_ddl_column_type()?;
                let mut default_expr = None;
                let mut comment = None;
                loop {
                    if self.eat_kw("DEFAULT") {
                        default_expr = Some(self.parse_expr()?);
                    } else if self.eat_kw("HIERARCHICAL")
                        || self.eat_kw("INJECTIVE")
                        || self.eat_kw("IS_OBJECT_ID")
                        || self.eat_kw("NOT") && self.eat_kw("NULL")
                    {
                        // Accepted attribute modifiers.
                    } else if self.eat_kw("EXPRESSION") {
                        let _ = self.parse_expr()?;
                    } else if self.eat_kw("COMMENT") {
                        comment = Some(self.expect_str_or_ident()?);
                    } else {
                        break;
                    }
                }
                columns.push(ClickHouseColSpec {
                    name: col_name,
                    ch_type,
                    default_expr,
                    materialized_expr: None,
                    alias_expr: None,
                    codec: None,
                    comment,
                    ttl: None,
                    encryption: None,
                });
                if matches!(self.peek(), Token::Comma) {
                    self.advance();
                } else {
                    break;
                }
            }
            if !matches!(self.advance(), Token::RParen) {
                return Err(DbError::QueryParse(
                    "expected ')' closing CREATE DICTIONARY column list".into(),
                ));
            }

            let mut primary_keys: Vec<String> = Vec::new();
            let mut source = ClickHouseDictSourceSpec::Inline;
            let mut layout: Option<String> = None;
            let mut lifetime_secs: u64 = 60;

            loop {
                if self.eat_kw("PRIMARY") {
                    self.expect_kw("KEY")?;
                    primary_keys = self.parse_key_list()?;
                } else if self.eat_kw("SOURCE") {
                    source = self.parse_dict_source_clause()?;
                } else if self.eat_kw("LAYOUT") {
                    layout = Some(self.parse_dict_layout_clause()?);
                } else if self.eat_kw("LIFETIME") {
                    lifetime_secs = self.parse_dict_lifetime_clause()?;
                } else if self.eat_kw("SETTINGS") {
                    if matches!(self.peek(), Token::LParen) {
                        self.skip_balanced_parens()?;
                    } else {
                        self.parse_clickhouse_settings()?;
                    }
                } else if self.eat_kw("COMMENT") {
                    let _ = self.expect_str_or_ident()?;
                } else {
                    break;
                }
            }

            if primary_keys.is_empty()
                && let Some(first_col) = columns.first()
            {
                primary_keys.push(first_col.name.clone());
            }
            let effective_layout = layout.unwrap_or_else(|| {
                if primary_keys.len() > 1 {
                    "COMPLEX_KEY_HASHED".into()
                } else {
                    "HASHED".into()
                }
            });

            return Ok(Statement::CreateDictionary {
                name,
                or_replace,
                if_not_exists,
                columns,
                primary_keys,
                source,
                layout: effective_layout,
                lifetime_secs,
            });
        }

        if self.eat_kw("TABLE") {
            let if_not_exists = self.parse_if_not_exists()?;
            let (database, name) = self.parse_db_and_table_ident()?;
            self.skip_optional_on_cluster()?;
            if !matches!(self.advance(), Token::LParen) {
                return Err(DbError::QueryParse("expected '(' in CREATE TABLE".into()));
            }
            let mut legacy_cols = Vec::new();
            let mut ch_cols = Vec::new();
            let mut indexes: Vec<ClickHouseIndexSpec> = Vec::new();
            let mut projections: Vec<ClickHouseProjectionSpec> = Vec::new();
            let mut inline_primary_key: Vec<String> = Vec::new();
            let mut any_ch_col_feature = false;

            while !matches!(self.peek(), Token::RParen | Token::Eof) {
                // Inline table-level `INDEX <name> <expr> TYPE <type> [GRANULARITY <n>]`
                if self.looks_like_inline_table_index() {
                    self.advance(); // INDEX
                    any_ch_col_feature = true;
                    indexes.push(self.parse_clickhouse_index_spec()?);
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    }
                    continue;
                }
                // Inline table-level `PROJECTION <name> (SELECT ...)`
                if self.looks_like_inline_table_projection() {
                    self.advance(); // PROJECTION
                    any_ch_col_feature = true;
                    let proj_name = self.expect_str_or_ident()?;
                    let proj_query = self.capture_balanced_parens_text()?;
                    projections.push(ClickHouseProjectionSpec {
                        name: proj_name,
                        query: proj_query,
                    });
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    }
                    continue;
                }
                // Inline table-level `PRIMARY KEY (...)`
                if self.peek_kw("PRIMARY") && self.peek_kw_at(1, "KEY") {
                    self.advance(); // PRIMARY
                    self.advance(); // KEY
                    let pk_cols = self.parse_key_list()?;
                    if !pk_cols.is_empty() {
                        inline_primary_key = pk_cols;
                    }
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    }
                    continue;
                }
                // Inline table-level `CONSTRAINT [<name>] PRIMARY KEY (...) | CHECK (...) | ...`
                if self.eat_kw("CONSTRAINT") {
                    let saved_pos = self.pos;
                    if !self.peek_kw("PRIMARY") && !self.peek_kw("CHECK") && !self.peek_kw("UNIQUE")
                    {
                        let _ = self.expect_str_or_ident();
                    }
                    if self.peek_kw("PRIMARY") && self.peek_kw_at(1, "KEY") {
                        self.advance(); // PRIMARY
                        self.advance(); // KEY
                        let pk_cols = self.parse_key_list()?;
                        if !pk_cols.is_empty() {
                            inline_primary_key = pk_cols;
                        }
                        if matches!(self.peek(), Token::Comma) {
                            self.advance();
                        }
                        continue;
                    }
                    self.pos = saved_pos;
                    let mut depth = 0usize;
                    while !matches!(self.peek(), Token::Eof) {
                        if depth == 0 && matches!(self.peek(), Token::Comma | Token::RParen) {
                            break;
                        }
                        match self.advance() {
                            Token::LParen => depth += 1,
                            Token::RParen => depth = depth.saturating_sub(1),
                            _ => {}
                        }
                    }
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    }
                    continue;
                }
                let col_name = self.expect_str_or_ident()?;
                let raw_type = self.parse_ddl_column_type()?;
                let mut primary_key = false;
                let mut not_null = false;
                let mut default_expr: Option<Expr> = None;
                let mut materialized_expr: Option<Expr> = None;
                let mut alias_expr: Option<Expr> = None;
                let mut codec: Option<String> = None;
                let mut comment: Option<String> = None;
                let mut col_ttl: Option<String> = None;
                let mut encryption: Option<ColumnEncryption> = None;

                if is_clickhouse_specific_type(&raw_type) {
                    any_ch_col_feature = true;
                }
                loop {
                    if self.eat_kw("PRIMARY") {
                        self.expect_kw("KEY")?;
                        primary_key = true;
                        not_null = true;
                    } else if self.eat_kw("NOT") {
                        self.expect_kw("NULL")?;
                        not_null = true;
                    } else if self.eat_kw("NULL") {
                        // Nullable modifier
                    } else if self.eat_kw("DEFAULT") {
                        any_ch_col_feature = true;
                        default_expr = Some(self.parse_expr()?);
                    } else if self.eat_kw("MATERIALIZED") {
                        any_ch_col_feature = true;
                        materialized_expr = Some(self.parse_expr()?);
                    } else if self.eat_kw("ALIAS") {
                        any_ch_col_feature = true;
                        alias_expr = Some(self.parse_expr()?);
                    } else if self.eat_kw("EPHEMERAL") {
                        any_ch_col_feature = true;
                        if !matches!(self.peek(), Token::Comma | Token::RParen | Token::Eof)
                            && !self.peek_kw("CODEC")
                            && !self.peek_kw("COMMENT")
                            && !self.peek_kw("TTL")
                            && !self.peek_kw("ENCRYPTED")
                        {
                            let _ = self.parse_expr()?;
                        }
                    } else if self.eat_kw("CODEC") {
                        any_ch_col_feature = true;
                        if matches!(self.peek(), Token::LParen) {
                            codec = Some(self.capture_balanced_parens_text()?);
                        }
                    } else if self.eat_kw("TTL") {
                        any_ch_col_feature = true;
                        col_ttl = Some(self.parse_column_ttl_clause()?);
                    } else if self.eat_kw("ENCRYPTED") {
                        any_ch_col_feature = true;
                        if self.eat_kw("WITH") {
                            self.expect_kw("KEY")?;
                            let key_name = self.expect_str_or_ident()?;
                            encryption = Some(ColumnEncryption::NamedKey(key_name));
                        } else {
                            encryption = Some(ColumnEncryption::DatabaseKey);
                        }
                    } else if self.eat_kw("COMMENT") {
                        any_ch_col_feature = true;
                        comment = Some(self.expect_str_or_ident()?);
                    } else {
                        break;
                    }
                }

                legacy_cols.push(ColumnDef {
                    name: col_name.clone(),
                    col_type: raw_type.to_ascii_uppercase(),
                    primary_key,
                    not_null,
                });
                ch_cols.push(ClickHouseColSpec {
                    name: col_name,
                    ch_type: raw_type,
                    default_expr,
                    materialized_expr,
                    alias_expr,
                    codec,
                    comment,
                    ttl: col_ttl,
                    encryption,
                });
                if matches!(self.peek(), Token::Comma) {
                    self.advance();
                } else {
                    break;
                }
            }
            if !matches!(self.advance(), Token::RParen) {
                return Err(DbError::QueryParse("expected ')' closing CREATE TABLE".into()));
            }

            let mut engine: Option<ClickHouseTableEngineSpec> = None;
            let mut partition_by: Option<String> = None;
            let mut primary_key: Vec<String> = Vec::new();
            let mut order_by: Vec<String> = Vec::new();
            let mut ttl: Option<String> = None;
            let mut settings: Vec<(String, String)> = Vec::new();
            let mut comment: Option<String> = None;
            let mut allow_extra_columns: Option<bool> = None;
            let mut has_ch_table_clause = false;

            loop {
                if self.eat_kw("ENGINE") {
                    has_ch_table_clause = true;
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    let eng_name = self.expect_str_or_ident()?;
                    let mut eng_args: Vec<String> = Vec::new();
                    if matches!(self.peek(), Token::LParen) {
                        self.advance();
                        if !matches!(self.peek(), Token::RParen) {
                            loop {
                                if matches!(self.peek(), Token::LParen) {
                                    // Tuple argument e.g. `SummingMergeTree((a, b))`
                                    let inner = self.capture_balanced_parens_text()?;
                                    for part in inner.split(',') {
                                        let p = part.trim().trim_matches('\'').trim_matches('"');
                                        let p = if crate::query::lexer::backtick_quoted_ident_enabled() {
                                            p.trim_matches('`')
                                        } else {
                                            p
                                        };
                                        if !p.is_empty() {
                                            eng_args.push(p.to_string());
                                        }
                                    }
                                } else {
                                    eng_args.push(self.expect_str_or_ident()?);
                                }
                                if matches!(self.peek(), Token::Comma) {
                                    self.advance();
                                } else {
                                    break;
                                }
                            }
                        }
                        if !matches!(self.advance(), Token::RParen) {
                            return Err(DbError::QueryParse(
                                "expected ')' closing ENGINE(...)".into(),
                            ));
                        }
                    }
                    let eng_low = eng_name.to_ascii_lowercase();
                    // Replicated*MergeTree engines take (zk_path, replica_name, ...) as their first 2 args.
                    let param_offset = if eng_low.starts_with("replicated") { 2 } else { 0 };
                    engine = Some(if eng_low.contains("replacingmergetree") {
                        ClickHouseTableEngineSpec::ReplacingMergeTree {
                            version_col: eng_args.get(param_offset).cloned(),
                            is_deleted_col: eng_args.get(param_offset + 1).cloned(),
                        }
                    } else if eng_low.contains("aggregatingmergetree") {
                        ClickHouseTableEngineSpec::AggregatingMergeTree
                    } else if eng_low.contains("summingmergetree") {
                        let cols = if eng_args.len() > param_offset {
                            eng_args[param_offset..].to_vec()
                        } else {
                            Vec::new()
                        };
                        ClickHouseTableEngineSpec::SummingMergeTree { cols }
                    } else if eng_low.contains("versionedcollapsingmergetree") {
                        let sign_col = eng_args
                            .get(param_offset)
                            .cloned()
                            .unwrap_or_else(|| "sign".into());
                        let version_col = eng_args
                            .get(param_offset + 1)
                            .cloned()
                            .unwrap_or_else(|| "version".into());
                        ClickHouseTableEngineSpec::VersionedCollapsingMergeTree {
                            sign_col,
                            version_col,
                        }
                    } else if eng_low.contains("collapsingmergetree") {
                        let sign_col = eng_args
                            .get(param_offset)
                            .cloned()
                            .unwrap_or_else(|| "sign".into());
                        ClickHouseTableEngineSpec::CollapsingMergeTree { sign_col }
                    } else {
                        ClickHouseTableEngineSpec::MergeTree
                    });
                } else if self.eat_kw("ORDER") {
                    has_ch_table_clause = true;
                    self.expect_kw("BY")?;
                    order_by = self.parse_key_list()?;
                } else if self.eat_kw("PRIMARY") {
                    has_ch_table_clause = true;
                    self.expect_kw("KEY")?;
                    primary_key = self.parse_key_list()?;
                } else if self.eat_kw("PARTITION") {
                    has_ch_table_clause = true;
                    self.expect_kw("BY")?;
                    let pb = self.parse_partition_by_sql()?;
                    if !pb.is_empty() {
                        partition_by = Some(pb);
                    }
                } else if self.eat_kw("SAMPLE") {
                    has_ch_table_clause = true;
                    self.expect_kw("BY")?;
                    let _ = self.parse_expr()?;
                } else if self.eat_kw("TTL") {
                    has_ch_table_clause = true;
                    ttl = Some(self.parse_table_ttl_clause()?);
                } else if self.eat_kw("SETTINGS") {
                    has_ch_table_clause = true;
                    for (k, v) in self.parse_clickhouse_settings_map()? {
                        if k.eq_ignore_ascii_case("allow_extra_columns") {
                            let v_low = v.trim().to_ascii_lowercase();
                            allow_extra_columns =
                                Some(matches!(v_low.as_str(), "1" | "true" | "yes" | "on"));
                        }
                        settings.push((k, v));
                    }
                } else if self.eat_kw("COMMENT") {
                    has_ch_table_clause = true;
                    comment = Some(self.expect_str_or_ident()?);
                } else {
                    break;
                }
            }

            if !inline_primary_key.is_empty() {
                for pk in &inline_primary_key {
                    for col in &mut legacy_cols {
                        if col.name.eq_ignore_ascii_case(pk) {
                            col.primary_key = true;
                            col.not_null = true;
                        }
                    }
                }
                if primary_key.is_empty() {
                    primary_key = inline_primary_key;
                }
            }

            if order_by.is_empty() && !primary_key.is_empty() {
                order_by = primary_key.clone();
            }

            let database = database.or_else(|| self.create_database.map(str::to_owned));
            if has_ch_table_clause || if_not_exists || any_ch_col_feature || database.is_some() {
                return Ok(Statement::CreateCustomTable {
                    database,
                    name,
                    if_not_exists,
                    columns: ch_cols,
                    engine: engine.unwrap_or(ClickHouseTableEngineSpec::MergeTree),
                    partition_by,
                    primary_key,
                    order_by,
                    ttl,
                    settings,
                    comment,
                    indexes,
                    projections,
                    allow_extra_columns,
                });
            }
            return Ok(Statement::CreateTable {
                name,
                columns: legacy_cols,
            });
        }
        if self.eat_kw("INDEX") {
            let index_name = self.expect_str_or_ident()?;
            self.expect_kw("ON")?;
            let table_name = self.parse_qualified_table_ident()?;
            if !matches!(self.advance(), Token::LParen) {
                return Err(DbError::QueryParse("expected '(' in CREATE INDEX".into()));
            }
            let column_name = self.expect_str_or_ident()?;
            if !matches!(self.advance(), Token::RParen) {
                return Err(DbError::QueryParse("expected ')' in CREATE INDEX".into()));
            }
            let index_kind = if self.eat_kw("USING") {
                self.expect_str_or_ident()?.to_ascii_uppercase()
            } else {
                "HASH".into()
            };
            return Ok(Statement::CreateIndex {
                index_name,
                table_name,
                column_name,
                index_kind,
            });
        }
        if self.eat_kw("ROLE") {
            let role_name = self.expect_str_or_ident()?;
            let mut is_superuser = false;
            let mut can_write = false;
            let mut api_key = None;
            loop {
                if self.eat_kw("SUPERUSER") {
                    is_superuser = true;
                    can_write = true;
                } else if self.eat_kw("WRITE") {
                    can_write = true;
                } else if self.eat_kw("API_KEY") {
                    api_key = Some(self.expect_str_or_ident()?);
                } else {
                    break;
                }
            }
            return Ok(Statement::CreateRole {
                role_name,
                is_superuser,
                can_write,
                api_key,
            });
        }
        if self.eat_kw("POLICY") {
            let policy_name = self.expect_str_or_ident()?;
            self.expect_kw("ON")?;
            let table_name = self.parse_qualified_table_ident()?;
            self.expect_kw("FOR")?;
            let role_name = self.expect_str_or_ident()?;
            self.expect_kw("USING")?;
            let wrapped = matches!(self.peek(), Token::LParen);
            if wrapped {
                self.advance();
            }
            let filter_column = self.expect_str_or_ident()?;
            if !matches!(self.advance(), Token::Eq) {
                return Err(DbError::QueryParse("expected '=' in CREATE POLICY USING".into()));
            }
            let filter_value = self.expect_str_or_ident()?;
            if wrapped && matches!(self.peek(), Token::RParen) {
                self.advance();
            }
            return Ok(Statement::CreatePolicy {
                policy_name,
                table_name,
                role_name,
                filter_column,
                filter_value,
            });
        }
        if self.eat_kw("ENCRYPTION") {
            self.expect_kw("KEY")?;
            let name = self.expect_str_or_ident()?;
            let mut cipher = None;
            let mut secret = None;
            loop {
                if cipher.is_none() && self.eat_kw("USING") {
                    self.expect_kw("CIPHER")?;
                    cipher = Some(self.expect_str_or_ident()?);
                } else if secret.is_none() && self.eat_kw("FROM") {
                    self.expect_kw("SECRET")?;
                    secret = Some(self.expect_str_or_ident()?);
                } else {
                    break;
                }
            }
            return Ok(Statement::CreateEncryptionKey {
                name,
                cipher,
                secret,
            });
        }
        if self.eat_kw("BRANCH") {
            let name = self.expect_str_or_ident()?;
            let mut parent = None;
            let mut description = String::new();
            let mut tenant = None;
            loop {
                if self.eat_kw("FROM") {
                    parent = Some(self.expect_str_or_ident()?);
                } else if self.eat_kw("DESCRIPTION") {
                    description = self.expect_str_or_ident()?;
                    if description.len() > 4096 {
                        return Err(DbError::QueryParse(
                            "CREATE BRANCH DESCRIPTION exceeds maximum length of 4096 bytes".into(),
                        ));
                    }
                } else if self.eat_kw("TENANT") {
                    tenant = Some(self.expect_str_or_ident()?);
                } else {
                    break;
                }
            }
            return Ok(Statement::CreateBranch {
                name,
                parent,
                description,
                tenant,
            });
        }
        if self.eat_kw("CONTINUOUS") {
            self.expect_kw("ALERT")?;
            let if_not_exists = self.parse_if_not_exists()?;
            let name = self.expect_str_or_ident()?;
            self.expect_kw("ON")?;
            let metric = self.expect_str_or_ident()?;
            self.expect_kw("CONDITION")?;
            let condition_type = self.expect_str_or_ident()?;
            let mut threshold = 0.0f64;
            let mut has_threshold = false;
            let mut severity = None;
            let mut cooldown_ms = None;
            let mut webhook_url = None;
            let mut tenant = None;
            loop {
                if !has_threshold && self.eat_kw("THRESHOLD") {
                    threshold = self.expect_finite_f64("THRESHOLD", true)?;
                    has_threshold = true;
                } else if severity.is_none() && self.eat_kw("SEVERITY") {
                    severity = Some(self.expect_str_or_ident()?);
                } else if cooldown_ms.is_none() && self.eat_kw("COOLDOWN_MS") {
                    cooldown_ms =
                        Some(self.expect_bounded_usize("COOLDOWN_MS", 0, 86_400_000)? as u64);
                } else if webhook_url.is_none() && self.eat_kw("WEBHOOK") {
                    webhook_url = Some(self.expect_str_or_ident()?);
                } else if tenant.is_none() && self.eat_kw("TENANT") {
                    tenant = Some(self.expect_str_or_ident()?);
                } else {
                    break;
                }
            }
            return Ok(Statement::CreateContinuousAlert {
                name,
                metric,
                condition_type,
                threshold,
                severity,
                cooldown_ms,
                webhook_url,
                tenant,
                if_not_exists,
            });
        }
        if self.eat_kw("TRIGGER") {
            let trigger_name = self.expect_str_or_ident()?;
            self.expect_kw("ON")?;
            let table_name = self.parse_qualified_table_ident()?;
            self.expect_kw("WHEN")?;
            let field_name = self.expect_str_or_ident()?;
            if !matches!(self.advance(), Token::Eq) {
                return Err(DbError::QueryParse("expected '=' in CREATE TRIGGER WHEN".into()));
            }
            let expected_value = self.expect_str_or_ident()?;
            self.expect_kw("NOTIFY")?;
            let notify_channel = self.expect_str_or_ident()?;
            return Ok(Statement::CreateTrigger {
                trigger_name,
                table_name,
                field_name,
                expected_value,
                notify_channel,
            });
        }
        Err(DbError::QueryParse(format!(
            "unsupported CREATE statement near {:?}",
            self.peek()
        )))
    }

    fn parse_dotted_ident(&mut self) -> Result<String> {
        let mut s = self.expect_str_or_ident()?;
        while matches!(self.peek(), Token::Dot) {
            self.advance();
            let part = self.expect_str_or_ident()?;
            s.push('.');
            s.push_str(&part);
        }
        Ok(s)
    }

    fn parse_rollup_bucket_ns(&mut self) -> Result<u64> {
        fn unit_multiplier(unit: &str) -> Option<u64> {
            match unit.trim().to_ascii_lowercase().as_str() {
                "ns" | "nanosecond" | "nanoseconds" => Some(1),
                "us" | "microsecond" | "microseconds" => Some(1_000),
                "ms" | "millisecond" | "milliseconds" => Some(1_000_000),
                "s" | "sec" | "secs" | "second" | "seconds" => Some(1_000_000_000),
                "m" | "min" | "mins" | "minute" | "minutes" => Some(60_000_000_000),
                "h" | "hr" | "hrs" | "hour" | "hours" => Some(3_600_000_000_000),
                "d" | "day" | "days" => Some(86_400_000_000_000),
                _ => None,
            }
        }
        match self.advance() {
            Token::IntLit(n) => {
                if n <= 0 {
                    return Err(DbError::InvalidArgument(
                        "CREATE ROLLUP VIEW BUCKET duration must be > 0".into(),
                    ));
                }
                let mult = if let Token::Ident(u) = self.peek()
                    && let Some(m) = unit_multiplier(u)
                {
                    self.advance();
                    m
                } else {
                    1_000_000_000
                };
                (n as u64)
                    .checked_mul(mult)
                    .ok_or_else(|| DbError::InvalidArgument("BUCKET duration overflows u64".into()))
            }
            Token::StringLit(s) => {
                let trimmed = s.trim();
                let split = trimmed
                    .find(|c: char| !c.is_ascii_digit())
                    .unwrap_or(trimmed.len());
                let (num_str, unit_str) = trimmed.split_at(split);
                let n: u64 = num_str.parse().map_err(|_| {
                    DbError::QueryParse(format!("invalid BUCKET duration '{trimmed}'"))
                })?;
                if n == 0 {
                    return Err(DbError::InvalidArgument(
                        "CREATE ROLLUP VIEW BUCKET duration must be > 0".into(),
                    ));
                }
                let mult = if unit_str.trim().is_empty() {
                    1_000_000_000
                } else {
                    unit_multiplier(unit_str).ok_or_else(|| {
                        DbError::QueryParse(format!(
                            "unknown BUCKET duration unit '{}' in '{trimmed}'",
                            unit_str.trim()
                        ))
                    })?
                };
                n.checked_mul(mult)
                    .ok_or_else(|| DbError::InvalidArgument("BUCKET duration overflows u64".into()))
            }
            other => Err(DbError::QueryParse(format!(
                "expected duration after BUCKET (e.g. 60s, 5m, 1h), found {other:?}"
            ))),
        }
    }

    fn parse_rollup_metric_spec(
        &mut self,
    ) -> Result<crate::streaming::incremental_mv::RollupMetricSpec> {
        use crate::streaming::incremental_mv::RollupMetricSpec;
        let func = self.expect_str_or_ident()?.to_ascii_uppercase();
        let mut spec = match func.as_str() {
            "COUNT" => {
                if matches!(self.peek(), Token::LParen) {
                    self.advance();
                    if matches!(self.peek(), Token::Star) {
                        self.advance();
                        if !matches!(self.advance(), Token::RParen) {
                            return Err(DbError::QueryParse(
                                "expected ')' after COUNT(*)".into(),
                            ));
                        }
                        RollupMetricSpec::count()
                    } else if self.eat_kw("DISTINCT") {
                        let field = self.parse_dotted_ident()?;
                        if !matches!(self.advance(), Token::RParen) {
                            return Err(DbError::QueryParse(
                                "expected ')' after COUNT(DISTINCT <field>)".into(),
                            ));
                        }
                        RollupMetricSpec::uniq_hll(field)
                    } else {
                        let _ = self.advance();
                        if !matches!(self.advance(), Token::RParen) {
                            return Err(DbError::QueryParse(
                                "expected ')' after COUNT(...)".into(),
                            ));
                        }
                        RollupMetricSpec::count()
                    }
                } else {
                    RollupMetricSpec::count()
                }
            }
            "SUM" | "MIN" | "MAX" | "AVG" | "HLL" | "UNIQ" | "COUNT_DISTINCT" => {
                if !matches!(self.advance(), Token::LParen) {
                    return Err(DbError::QueryParse(format!(
                        "expected '(' after {func} in ROLLUP VIEW METRICS"
                    )));
                }
                let field = self.parse_dotted_ident()?;
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(format!(
                        "expected ')' after {func}({field})"
                    )));
                }
                match func.as_str() {
                    "SUM" => RollupMetricSpec::sum(field),
                    "MIN" => RollupMetricSpec::min(field),
                    "MAX" => RollupMetricSpec::max(field),
                    "AVG" => RollupMetricSpec::avg(field),
                    _ => RollupMetricSpec::uniq_hll(field),
                }
            }
            "DDSKETCH" | "QUANTILE" | "QUANTILES" => {
                if !matches!(self.advance(), Token::LParen) {
                    return Err(DbError::QueryParse(format!(
                        "expected '(' after {func} in ROLLUP VIEW METRICS"
                    )));
                }
                let field = self.parse_dotted_ident()?;
                let alpha = if matches!(self.peek(), Token::Comma) {
                    self.advance();
                    let a = self.expect_finite_f64("DDSKETCH alpha", false)?;
                    if !(0.0001..0.5).contains(&a) {
                        return Err(DbError::InvalidArgument(format!(
                            "DDSKETCH alpha must be in (0.0001, 0.5), got {a}"
                        )));
                    }
                    a
                } else {
                    0.005
                };
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(format!(
                        "expected ')' after {func}({field})"
                    )));
                }
                let alias = format!("quantiles_{field}");
                RollupMetricSpec::QuantileDDSketch {
                    field,
                    alias,
                    alpha,
                }
            }
            other => {
                return Err(DbError::QueryParse(format!(
                    "unsupported ROLLUP VIEW metric '{other}' (expected COUNT, SUM, MIN, MAX, AVG, DDSKETCH, HLL)"
                )));
            }
        };
        if self.eat_kw("AS") {
            let custom_alias = self.expect_str_or_ident()?;
            match &mut spec {
                RollupMetricSpec::Count { alias }
                | RollupMetricSpec::Sum { alias, .. }
                | RollupMetricSpec::Min { alias, .. }
                | RollupMetricSpec::Max { alias, .. }
                | RollupMetricSpec::Avg { alias, .. }
                | RollupMetricSpec::QuantileDDSketch { alias, .. }
                | RollupMetricSpec::UniqHll { alias, .. } => *alias = custom_alias,
            }
        }
        Ok(spec)
    }

    fn parse_rollup_where_filters(
        &mut self,
    ) -> Result<Vec<crate::streaming::incremental_mv::RollupFilter>> {
        use crate::streaming::incremental_mv::RollupFilter;
        let mut filters = Vec::new();
        loop {
            let field = self.parse_dotted_ident()?;
            let flt = if self.eat_kw("IN") {
                if !matches!(self.advance(), Token::LParen) {
                    return Err(DbError::QueryParse(
                        "expected '(' after IN in ROLLUP VIEW WHERE".into(),
                    ));
                }
                let mut values = Vec::new();
                while !matches!(self.peek(), Token::RParen | Token::Eof) {
                    values.push(self.expect_str_or_ident()?);
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "expected ')' after IN (...) in ROLLUP VIEW WHERE".into(),
                    ));
                }
                RollupFilter::In { field, values }
            } else {
                match self.peek() {
                    Token::Eq => {
                        self.advance();
                        let val = self.expect_str_or_ident()?;
                        RollupFilter::Eq { field, value: val }
                    }
                    Token::Neq => {
                        self.advance();
                        let val = self.expect_str_or_ident()?;
                        RollupFilter::NotEq { field, value: val }
                    }
                    Token::Gt => {
                        self.advance();
                        let v = self.expect_finite_f64("WHERE > value", true)?;
                        RollupFilter::Gt { field, value: v }
                    }
                    Token::Ge => {
                        self.advance();
                        let v = self.expect_finite_f64("WHERE >= value", true)?;
                        RollupFilter::Gte { field, value: v }
                    }
                    Token::Lt => {
                        self.advance();
                        let v = self.expect_finite_f64("WHERE < value", true)?;
                        RollupFilter::Lt { field, value: v }
                    }
                    Token::Le => {
                        self.advance();
                        let v = self.expect_finite_f64("WHERE <= value", true)?;
                        RollupFilter::Lte { field, value: v }
                    }
                    other => {
                        return Err(DbError::QueryParse(format!(
                            "expected comparison operator in ROLLUP VIEW WHERE, found {other:?}"
                        )));
                    }
                }
            };
            filters.push(flt);
            if !self.eat_kw("AND") {
                break;
            }
        }
        Ok(filters)
    }

    fn parse_create_rollup_view_body(
        &mut self,
        name: String,
        if_not_exists: bool,
    ) -> Result<Statement> {
        let mut tenant: Option<String> = None;
        let mut time_bucket_ns: Option<u64> = None;
        let mut group_by_fields: Vec<String> = Vec::new();
        let mut where_filters = Vec::new();
        let mut metrics = Vec::new();
        let mut max_groups_per_view: Option<usize> = None;

        loop {
            if self.eat_kw("BUCKET") {
                time_bucket_ns = Some(self.parse_rollup_bucket_ns()?);
            } else if self.eat_kw("GROUP") {
                self.expect_kw("BY")?;
                loop {
                    group_by_fields.push(self.parse_dotted_ident()?);
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
            } else if self.eat_kw("WHERE") {
                where_filters.extend(self.parse_rollup_where_filters()?);
            } else if self.eat_kw("METRICS") || self.eat_kw("METRIC") {
                loop {
                    metrics.push(self.parse_rollup_metric_spec()?);
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
            } else if self.eat_kw("TENANT") {
                tenant = Some(self.expect_str_or_ident()?);
            } else if self.eat_kw("MAX_GROUPS") {
                max_groups_per_view =
                    Some(self.expect_bounded_usize("MAX_GROUPS", 1, 10_000_000)?);
            } else {
                break;
            }
        }

        let bucket_ns = time_bucket_ns.ok_or_else(|| {
            DbError::QueryParse(
                "CREATE ROLLUP VIEW requires BUCKET <duration> (e.g. BUCKET 60s)".into(),
            )
        })?;
        if metrics.is_empty() {
            return Err(DbError::QueryParse(
                "CREATE ROLLUP VIEW requires METRICS <spec, ...> (e.g. METRICS COUNT, SUM(cost_usd))"
                    .into(),
            ));
        }

        Ok(Statement::CreateRollupView {
            name,
            if_not_exists,
            tenant,
            time_bucket_ns: bucket_ns,
            group_by_fields,
            where_filters,
            metrics,
            max_groups_per_view,
        })
    }

    fn parse_alter_table_stmt(&mut self) -> Result<Statement> {
        const MAX_ALTER_ACTIONS: usize = 256;
        const MAX_COL_MODIFIERS: usize = 32;
        const MAX_UPDATE_ASSIGNMENTS: usize = 256;
        self.enter_depth()?;
        let res = (|| -> Result<Statement> {
        self.expect_kw("TABLE")?;
        let (database, table) = self.parse_db_and_table_ident()?;
        self.skip_optional_on_cluster()?;
        let mut actions = Vec::new();
        loop {
            if actions.len() >= MAX_ALTER_ACTIONS {
                return Err(DbError::QueryParse(
                    "excessive ALTER TABLE actions in single statement (max 256)".into(),
                ));
            }
            let action = if self.eat_kw("ADD") {
                if self.eat_kw("INDEX") {
                    let if_not_exists = self.parse_if_not_exists()?;
                    let index = self.parse_clickhouse_index_spec()?;
                    if self.eat_kw("FIRST") {
                        // optional positioning
                    } else if self.eat_kw("AFTER") {
                        let _ = self.expect_str_or_ident()?;
                    }
                    AlterTableAction::AddIndex {
                        if_not_exists,
                        index,
                    }
                } else if self.eat_kw("PROJECTION") {
                    let if_not_exists = self.parse_if_not_exists()?;
                    let proj_name = self.expect_str_or_ident()?;
                    let proj_query = self.capture_balanced_parens_text()?;
                    AlterTableAction::AddProjection {
                        if_not_exists,
                        projection: ClickHouseProjectionSpec {
                            name: proj_name,
                            query: proj_query,
                        },
                    }
                } else {
                    let _ = self.eat_kw("COLUMN");
                    let if_not_exists = self.parse_if_not_exists()?;
                    let col_name = self.expect_str_or_ident()?;
                    let ch_type = self.parse_ddl_column_type()?;
                    let mut primary_key = false;
                    let mut not_null = false;
                    let mut default_expr: Option<Expr> = None;
                    let mut materialized_expr: Option<Expr> = None;
                    let mut alias_expr: Option<Expr> = None;
                    let mut codec: Option<String> = None;
                    let mut comment: Option<String> = None;
                    let mut col_ttl: Option<String> = None;
                    let mut encryption: Option<ColumnEncryption> = None;
                    let mut position = AlterColumnPosition::End;
                    let mut mod_count = 0usize;
                    loop {
                        if mod_count >= MAX_COL_MODIFIERS {
                            return Err(DbError::QueryParse(
                                "excessive column modifiers in ALTER TABLE ADD COLUMN (max 32)"
                                    .into(),
                            ));
                        }
                        if self.eat_kw("PRIMARY") {
                            self.expect_kw("KEY")?;
                            primary_key = true;
                            not_null = true;
                        } else if self.eat_kw("NOT") {
                            self.expect_kw("NULL")?;
                            not_null = true;
                        } else if self.eat_kw("NULL") {
                            // Nullable modifier
                        } else if self.eat_kw("DEFAULT") {
                            default_expr = Some(self.parse_expr()?);
                        } else if self.eat_kw("MATERIALIZED") {
                            materialized_expr = Some(self.parse_expr()?);
                        } else if self.eat_kw("ALIAS") {
                            alias_expr = Some(self.parse_expr()?);
                        } else if self.eat_kw("EPHEMERAL") {
                            if !matches!(self.peek(), Token::Comma | Token::Semicolon | Token::Eof)
                                && !self.peek_kw("CODEC")
                                && !self.peek_kw("COMMENT")
                                && !self.peek_kw("TTL")
                                && !self.peek_kw("ENCRYPTED")
                                && !self.peek_kw("FIRST")
                                && !self.peek_kw("AFTER")
                            {
                                let _ = self.parse_expr()?;
                            }
                        } else if self.eat_kw("CODEC") {
                            if !matches!(self.peek(), Token::LParen) {
                                return Err(DbError::QueryParse(
                                    "expected '(' after CODEC in ALTER TABLE ADD COLUMN".into(),
                                ));
                            }
                            codec = Some(self.capture_balanced_parens_text()?);
                        } else if self.eat_kw("TTL") {
                            col_ttl = Some(self.parse_column_ttl_clause()?);
                        } else if self.eat_kw("ENCRYPTED") {
                            if self.eat_kw("WITH") {
                                self.expect_kw("KEY")?;
                                let key_name = self.expect_str_or_ident()?;
                                encryption = Some(ColumnEncryption::NamedKey(key_name));
                            } else {
                                encryption = Some(ColumnEncryption::DatabaseKey);
                            }
                        } else if self.eat_kw("COMMENT") {
                            comment = Some(self.expect_str_or_ident()?);
                        } else if self.eat_kw("FIRST") {
                            position = AlterColumnPosition::First;
                        } else if self.eat_kw("AFTER") {
                            let after_col = self.expect_str_or_ident()?;
                            position = AlterColumnPosition::After(after_col);
                        } else {
                            break;
                        }
                        mod_count += 1;
                    }
                    AlterTableAction::AddColumn {
                        if_not_exists,
                        column: ClickHouseColSpec {
                            name: col_name,
                            ch_type,
                            default_expr,
                            materialized_expr,
                            alias_expr,
                            codec,
                            comment,
                            ttl: col_ttl,
                            encryption,
                        },
                        primary_key,
                        not_null,
                        position,
                    }
                }
            } else if self.eat_kw("DROP") {
                if self.eat_kw("INDEX") {
                    let if_exists = self.parse_if_exists()?;
                    let name = self.expect_str_or_ident()?;
                    AlterTableAction::DropIndex { if_exists, name }
                } else if self.eat_kw("PROJECTION") {
                    let if_exists = self.parse_if_exists()?;
                    let name = self.expect_str_or_ident()?;
                    AlterTableAction::DropProjection { if_exists, name }
                } else {
                    let _ = self.eat_kw("COLUMN");
                    let if_exists = self.parse_if_exists()?;
                    let name = self.expect_str_or_ident()?;
                    AlterTableAction::DropColumn { if_exists, name }
                }
            } else if self.eat_kw("MATERIALIZE") {
                if self.eat_kw("INDEX") {
                    let if_exists = self.parse_if_exists()?;
                    let name = self.expect_str_or_ident()?;
                    let partition = if self.eat_kw("IN") {
                        self.expect_kw("PARTITION")?;
                        Some(expr_to_group_label(&self.parse_expr()?))
                    } else {
                        None
                    };
                    AlterTableAction::MaterializeIndex {
                        if_exists,
                        name,
                        partition,
                    }
                } else if self.eat_kw("PROJECTION") {
                    let if_exists = self.parse_if_exists()?;
                    let name = self.expect_str_or_ident()?;
                    let partition = if self.eat_kw("IN") {
                        self.expect_kw("PARTITION")?;
                        Some(expr_to_group_label(&self.parse_expr()?))
                    } else {
                        None
                    };
                    AlterTableAction::MaterializeProjection {
                        if_exists,
                        name,
                        partition,
                    }
                } else if self.eat_kw("TTL") {
                    if self.eat_kw("IN") {
                        self.expect_kw("PARTITION")?;
                        let _ = self.parse_expr()?;
                    }
                    AlterTableAction::ModifySetting {
                        settings: Vec::new(),
                    }
                } else {
                    return Err(DbError::QueryParse(format!(
                        "expected INDEX, PROJECTION, or TTL after MATERIALIZE, found {:?}",
                        self.peek()
                    )));
                }
            } else if self.eat_kw("MODIFY") {
                if self.eat_kw("TTL") {
                    let ttl = self.parse_table_ttl_clause()?;
                    if ttl.trim().is_empty() {
                        return Err(DbError::QueryParse(
                            "expected TTL expression after MODIFY TTL".into(),
                        ));
                    }
                    AlterTableAction::ModifyTtl { ttl }
                } else if self.eat_kw("SETTING") || self.eat_kw("SETTINGS") {
                    let settings = self.parse_clickhouse_settings_map()?;
                    AlterTableAction::ModifySetting { settings }
                } else if self.eat_kw("COMMENT") {
                    let comment = self.expect_str_or_ident()?;
                    AlterTableAction::ModifyComment { comment }
                } else {
                    let _ = self.eat_kw("COLUMN");
                    let if_exists = self.parse_if_exists()?;
                    let name = self.expect_str_or_ident()?;
                    let ch_type = self.parse_ddl_column_type()?;
                    let mut default_expr: Option<Expr> = None;
                    let mut materialized_expr: Option<Expr> = None;
                    let mut alias_expr: Option<Expr> = None;
                    let mut codec: Option<String> = None;
                    let mut comment: Option<String> = None;
                    let mut col_ttl: Option<String> = None;
                    let mut mod_count = 0usize;
                    loop {
                        if mod_count >= MAX_COL_MODIFIERS {
                            return Err(DbError::QueryParse(
                                "excessive column modifiers in ALTER TABLE MODIFY COLUMN (max 32)"
                                    .into(),
                            ));
                        }
                        if self.eat_kw("NOT") {
                            self.expect_kw("NULL")?;
                        } else if self.eat_kw("NULL") {
                            // Accepted
                        } else if self.eat_kw("DEFAULT") {
                            default_expr = Some(self.parse_expr()?);
                        } else if self.eat_kw("MATERIALIZED") {
                            materialized_expr = Some(self.parse_expr()?);
                        } else if self.eat_kw("ALIAS") {
                            alias_expr = Some(self.parse_expr()?);
                        } else if self.eat_kw("CODEC") {
                            if !matches!(self.peek(), Token::LParen) {
                                return Err(DbError::QueryParse(
                                    "expected '(' after CODEC in ALTER TABLE MODIFY COLUMN".into(),
                                ));
                            }
                            codec = Some(self.capture_balanced_parens_text()?);
                        } else if self.eat_kw("TTL") {
                            col_ttl = Some(self.parse_column_ttl_clause()?);
                        } else if self.eat_kw("COMMENT") {
                            comment = Some(self.expect_str_or_ident()?);
                        } else if self.eat_kw("REMOVE") {
                            let _ = self.expect_str_or_ident()?;
                        } else if self.eat_kw("FIRST") {
                            // Accepted
                        } else if self.eat_kw("AFTER") {
                            let _ = self.expect_str_or_ident()?;
                        } else {
                            break;
                        }
                        mod_count += 1;
                    }
                    AlterTableAction::ModifyColumn {
                        if_exists,
                        name,
                        ch_type,
                        default_expr,
                        materialized_expr,
                        alias_expr,
                        codec,
                        comment,
                        ttl: col_ttl,
                    }
                }
            } else if self.eat_kw("REMOVE") {
                self.expect_kw("TTL")?;
                AlterTableAction::RemoveTtl
            } else if self.eat_kw("RENAME") {
                let _ = self.eat_kw("COLUMN");
                let if_exists = self.parse_if_exists()?;
                let old_name = self.expect_str_or_ident()?;
                self.expect_kw("TO")?;
                let new_name = self.expect_str_or_ident()?;
                AlterTableAction::RenameColumn {
                    if_exists,
                    old_name,
                    new_name,
                }
            } else if self.eat_kw("CLEAR") {
                if self.eat_kw("INDEX") {
                    let if_exists = self.parse_if_exists()?;
                    let name = self.expect_str_or_ident()?;
                    let partition = if self.eat_kw("IN") {
                        self.expect_kw("PARTITION")?;
                        Some(expr_to_group_label(&self.parse_expr()?))
                    } else {
                        None
                    };
                    AlterTableAction::ClearIndex {
                        if_exists,
                        name,
                        partition,
                    }
                } else if self.eat_kw("PROJECTION") {
                    let if_exists = self.parse_if_exists()?;
                    let name = self.expect_str_or_ident()?;
                    let partition = if self.eat_kw("IN") {
                        self.expect_kw("PARTITION")?;
                        Some(expr_to_group_label(&self.parse_expr()?))
                    } else {
                        None
                    };
                    AlterTableAction::ClearProjection {
                        if_exists,
                        name,
                        partition,
                    }
                } else {
                    let _ = self.eat_kw("COLUMN");
                    let if_exists = self.parse_if_exists()?;
                    let name = self.expect_str_or_ident()?;
                    if self.eat_kw("IN") {
                        self.expect_kw("PARTITION")?;
                        let _ = self.parse_expr()?;
                    }
                    AlterTableAction::ClearColumn { if_exists, name }
                }
            } else if self.eat_kw("UPDATE") {
                let mut assignments = Vec::new();
                loop {
                    if assignments.len() >= MAX_UPDATE_ASSIGNMENTS {
                        return Err(DbError::QueryParse(
                            "excessive assignments in ALTER TABLE UPDATE (max 256)".into(),
                        ));
                    }
                    let col = self.expect_str_or_ident()?;
                    if !matches!(self.advance(), Token::Eq) {
                        return Err(DbError::QueryParse(
                            "expected '=' in ALTER TABLE UPDATE".into(),
                        ));
                    }
                    let val = self.parse_expr()?;
                    assignments.push((col, val));
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                self.expect_kw("WHERE")?;
                let where_clause = self.parse_expr()?;
                AlterTableAction::Update {
                    assignments,
                    where_clause,
                }
            } else if self.eat_kw("DELETE") {
                self.expect_kw("WHERE")?;
                let where_clause = self.parse_expr()?;
                AlterTableAction::DeleteWhere { where_clause }
            } else {
                return Err(DbError::QueryParse(format!(
                    "unsupported ALTER TABLE action near {:?}",
                    self.peek()
                )));
            };
            actions.push(action);
            if matches!(self.peek(), Token::Comma) {
                self.advance();
            } else {
                break;
            }
        }
        if self.eat_kw("SETTINGS") {
            self.parse_clickhouse_settings()?;
        }
        Ok(Statement::AlterTable { database, table, actions })
        })();
        self.leave_depth();
        res
    }

    fn parse_window_frame_bound(&mut self) -> Result<WindowFrameBound> {
        if self.eat_kw("UNBOUNDED") {
            if self.eat_kw("PRECEDING") {
                Ok(WindowFrameBound::UnboundedPreceding)
            } else if self.eat_kw("FOLLOWING") {
                Ok(WindowFrameBound::UnboundedFollowing)
            } else {
                Err(DbError::QueryParse(
                    "expected PRECEDING or FOLLOWING after UNBOUNDED in window frame".into(),
                ))
            }
        } else if self.eat_kw("CURRENT") {
            self.expect_kw("ROW")?;
            Ok(WindowFrameBound::CurrentRow)
        } else {
            let n = match self.advance() {
                Token::IntLit(i) if i >= 0 => i as u64,
                other => {
                    return Err(DbError::QueryParse(format!(
                        "expected non-negative integer offset in window frame bound, found {other:?}"
                    )));
                }
            };
            if self.eat_kw("PRECEDING") {
                Ok(WindowFrameBound::Preceding(n))
            } else if self.eat_kw("FOLLOWING") {
                Ok(WindowFrameBound::Following(n))
            } else {
                Err(DbError::QueryParse(
                    "expected PRECEDING or FOLLOWING after offset in window frame".into(),
                ))
            }
        }
    }

    fn parse_optional_window_frame(&mut self) -> Result<Option<WindowFrame>> {
        let units = if self.eat_kw("ROWS") {
            WindowFrameUnits::Rows
        } else if self.eat_kw("RANGE") {
            WindowFrameUnits::Range
        } else {
            return Ok(None);
        };
        let (start, end) = if self.eat_kw("BETWEEN") {
            let start = self.parse_window_frame_bound()?;
            self.expect_kw("AND")?;
            let end = self.parse_window_frame_bound()?;
            if matches!(start, WindowFrameBound::UnboundedFollowing) {
                return Err(DbError::QueryParse(
                    "window frame start cannot be UNBOUNDED FOLLOWING".into(),
                ));
            }
            if matches!(end, WindowFrameBound::UnboundedPreceding) {
                return Err(DbError::QueryParse(
                    "window frame end cannot be UNBOUNDED PRECEDING".into(),
                ));
            }
            (start, end)
        } else {
            let start = self.parse_window_frame_bound()?;
            if matches!(
                start,
                WindowFrameBound::Following(_) | WindowFrameBound::UnboundedFollowing
            ) {
                return Err(DbError::QueryParse(
                    "window frame start cannot be FOLLOWING without BETWEEN".into(),
                ));
            }
            (start, WindowFrameBound::CurrentRow)
        };
        Ok(Some(WindowFrame { units, start, end }))
    }

    fn parse_dict_source_clause(&mut self) -> Result<ClickHouseDictSourceSpec> {
        if !matches!(self.advance(), Token::LParen) {
            return Err(DbError::QueryParse("expected '(' after SOURCE".into()));
        }
        let mut depth = 1usize;
        let mut tokens_inside = Vec::new();
        while depth > 0 {
            let tok = self.advance();
            match tok {
                Token::LParen => {
                    depth += 1;
                    tokens_inside.push(tok);
                }
                Token::RParen => {
                    depth -= 1;
                    if depth > 0 {
                        tokens_inside.push(tok);
                    }
                }
                Token::Eof => {
                    return Err(DbError::QueryParse("unterminated SOURCE(...)".into()));
                }
                other => tokens_inside.push(other),
            }
        }
        // CLICKHOUSE sources can specify DB separately, before or after TABLE.
        let source_db = tokens_inside.iter().enumerate().find_map(|(i, token)| {
            if !matches!(token, Token::Ident(kw) if kw.eq_ignore_ascii_case("DB")) {
                return None;
            }
            let mut j = i + 1;
            if matches!(tokens_inside.get(j), Some(Token::LParen | Token::Eq)) {
                j += 1;
            }
            match tokens_inside.get(j) {
                Some(Token::StringLit(db) | Token::Ident(db) | Token::QuotedIdent(db)) => {
                    Some(db.as_str())
                }
                _ => None,
            }
        });
        // Inspect tokens for TABLE <name> or PATH <file_path>
        for i in 0..tokens_inside.len() {
            if let Token::Ident(ref kw) = tokens_inside[i] {
                if kw.eq_ignore_ascii_case("TABLE") {
                    let mut j = i + 1;
                    if matches!(tokens_inside.get(j), Some(Token::LParen | Token::Eq)) {
                        j += 1;
                    }
                    if let Some(Token::StringLit(t) | Token::Ident(t) | Token::QuotedIdent(t)) =
                        tokens_inside.get(j)
                    {
                        let table = if matches!(tokens_inside.get(j + 1), Some(Token::Dot))
                            && let Some(
                                Token::StringLit(name)
                                | Token::Ident(name)
                                | Token::QuotedIdent(name),
                            ) = tokens_inside.get(j + 2)
                        {
                            format!("{t}.{name}")
                        } else if let Some(db) = source_db {
                            format!("{db}.{t}")
                        } else {
                            t.clone()
                        };
                        return Ok(ClickHouseDictSourceSpec::Table(table));
                    }
                } else if kw.eq_ignore_ascii_case("PATH") || kw.eq_ignore_ascii_case("JSONFILE") {
                    let mut j = i + 1;
                    if matches!(tokens_inside.get(j), Some(Token::LParen | Token::Eq)) {
                        j += 1;
                    }
                    if let Some(Token::StringLit(p) | Token::Ident(p) | Token::QuotedIdent(p)) =
                        tokens_inside.get(j)
                    {
                        return Ok(ClickHouseDictSourceSpec::JsonFile(p.clone()));
                    }
                }
            }
        }
        Ok(ClickHouseDictSourceSpec::Inline)
    }

    fn parse_dict_layout_clause(&mut self) -> Result<String> {
        if !matches!(self.advance(), Token::LParen) {
            return Err(DbError::QueryParse("expected '(' after LAYOUT".into()));
        }
        let layout_name = self.expect_str_or_ident()?.to_ascii_uppercase();
        if matches!(self.peek(), Token::LParen) {
            self.skip_balanced_parens()?;
        }
        if !matches!(self.advance(), Token::RParen) {
            return Err(DbError::QueryParse("expected ')' closing LAYOUT(...)".into()));
        }
        Ok(layout_name)
    }

    fn parse_dict_lifetime_clause(&mut self) -> Result<u64> {
        if !matches!(self.advance(), Token::LParen) {
            return Err(DbError::QueryParse("expected '(' after LIFETIME".into()));
        }
        let mut min_val: Option<u64> = None;
        let mut max_val: Option<u64> = None;
        let mut bare_val: Option<u64> = None;
        let mut last_int: Option<u64> = None;
        let mut pending_kind: Option<u8> = None; // 1 = MIN, 2 = MAX
        let mut depth = 1usize;
        while depth > 0 {
            match self.advance() {
                Token::LParen => depth += 1,
                Token::RParen => depth -= 1,
                Token::Ident(ref kw) if kw.eq_ignore_ascii_case("MIN") => {
                    pending_kind = Some(1);
                }
                Token::Ident(ref kw) if kw.eq_ignore_ascii_case("MAX") => {
                    pending_kind = Some(2);
                }
                Token::IntLit(i) if i >= 0 => {
                    let v = i as u64;
                    last_int = Some(v);
                    match pending_kind.take() {
                        Some(1) => min_val = Some(v),
                        Some(2) => max_val = Some(v),
                        _ => bare_val = Some(v),
                    }
                }
                Token::Eof => {
                    return Err(DbError::QueryParse("unterminated LIFETIME(...)".into()));
                }
                _ => {}
            }
        }
        let secs = if crate::cluster::apply_level::dict_replicated_apply_below(
            crate::cluster::apply_level::LEVEL_DICTIONARY_LOOKUP_ERRORS,
        ) {
            // Level-1 apply keeps the earlier behavior of taking the last integer literal.
            last_int.unwrap_or(60)
        } else {
            match (min_val, max_val, bare_val) {
                (_, Some(0), _) => 0,
                (Some(a), Some(b), _) => if a > 0 { a.min(b) } else { b },
                (Some(a), None, _) => a,
                (None, Some(b), _) => b,
                (None, None, Some(n)) => n,
                (None, None, None) => 60,
            }
        };
        Ok(secs)
    }

    fn parse_table_ref_with_raw(&mut self) -> Result<(TableRef, Option<String>)> {
        if matches!(self.peek(), Token::LParen) {
            self.advance();
            let sub = self.parse_select_with_ctes_and_set_ops()?;
            if !matches!(self.advance(), Token::RParen) {
                return Err(DbError::QueryParse("expected ')' closing subquery table".into()));
            }
            return Ok((TableRef::Subquery(sub), None));
        }
        let mut name = self.parse_qualified_table_ident()?;
        // BI clients may include the advertised catalog before the schema. Keep
        // all three parts until binding; never discard an arbitrary database.
        if matches!(self.peek(), Token::Dot) && name.eq_ignore_ascii_case("trajectdb.public") {
            self.advance();
            let table = self.expect_str_or_ident()?;
            if table.is_empty() || table.contains('.') {
                return Err(DbError::QueryParse("expected trajectdb.public.table".into()));
            }
            name.push('.');
            name.push_str(&table);
        }
        if let Some((db_pfx, tbl)) = name.split_once('.')
            && db_pfx.eq_ignore_ascii_case("system")
        {
            let sys_tbl = tbl.to_ascii_lowercase();
            let raw_sys = format!("system.{sys_tbl}");
            return Ok((TableRef::MaterializedView(raw_sys.clone()), Some(raw_sys)));
        }
        let bare_name = name
            .rsplit_once('.')
            .map(|(_, tbl)| tbl.to_string())
            .unwrap_or_else(|| name.clone());
        // Classify aliases by their bare name, but retain the full reference for binding
        // before the planner can choose a built-in, join or custom-table fast path.
        let raw_opt = Some(name);
        let tref = match bare_name.to_ascii_lowercase().as_str() {
            "spans" | "observations" | "tracer_observation_span" | "tracer_observation_span_v2" => {
                TableRef::Spans
            }
            "traces" | "tracer_trace" => TableRef::Traces,
            "conversations" | "sessions" | "trace_sessions" => TableRef::Conversations,
            "users" | "end_users" => TableRef::Users,
            "scores"
            | "eval_results"
            | "annotations"
            | "tracer_eval_logger"
            | "tracer_eval_logger_v2"
            | "model_hub_score" => TableRef::Scores,
            "datasets" => TableRef::Datasets,
            "dataset" => {
                if !matches!(self.peek(), Token::LParen) {
                    return Ok((TableRef::Datasets, raw_opt));
                }
                self.advance();
                let ds_name = self.expect_str_or_ident()?;
                let version = if matches!(self.peek(), Token::Comma) {
                    self.advance();
                    match self.advance() {
                        Token::IntLit(v) if v > 0 && v <= u32::MAX as i64 => Some(v as u32),
                        _ => None,
                    }
                } else {
                    None
                };
                if matches!(self.peek(), Token::RParen) {
                    self.advance();
                }
                return Ok((
                    TableRef::DatasetNamed {
                        name: ds_name,
                        version,
                    },
                    None,
                ));
            }
            "experiments" | "dataset_runs" => TableRef::Experiments,
            "experiment" => {
                if !matches!(self.peek(), Token::LParen) {
                    return Ok((TableRef::Experiments, raw_opt));
                }
                self.advance();
                let id = self.expect_str_or_ident()?;
                if matches!(self.peek(), Token::RParen) {
                    self.advance();
                }
                return Ok((TableRef::ExperimentNamed { id }, None));
            }
            "checkpoints" => TableRef::Checkpoints,
            "prompt_cache_stats" => TableRef::PromptCacheStats,
            "rollout_forest" => {
                let mut prompt_group = None;
                let mut project_id = None;
                let mut gamma = None;
                let mut gae_lambda = None;
                let mut method = None;
                let mut hydrate_top_k = None;
                if matches!(self.peek(), Token::LParen) {
                    self.advance();
                    while !matches!(self.peek(), Token::RParen | Token::Eof) {
                        let key = self.expect_str_or_ident()?.to_ascii_lowercase();
                        if !matches!(self.peek(), Token::Eq) {
                            return Err(DbError::QueryParse(format!(
                                "expected '=' after ROLLOUT_FOREST parameter '{key}'"
                            )));
                        }
                        self.advance();
                        match key.as_str() {
                            "prompt_group" | "group" | "group_id" => {
                                prompt_group = Some(self.expect_str_or_ident()?);
                            }
                            "project_id" | "project" => {
                                project_id = Some(self.expect_str_or_ident()?);
                            }
                            "gamma" => {
                                gamma = Some(self.expect_f64_bound()?);
                            }
                            "gae_lambda" | "lambda" => {
                                gae_lambda = Some(self.expect_f64_bound()?);
                            }
                            "method" => {
                                method = Some(self.expect_str_or_ident()?);
                            }
                            "hydrate_top_k" | "hydrate" => match self.advance() {
                                Token::IntLit(i) if i >= 0 => {
                                    hydrate_top_k = Some((i as usize).min(256));
                                }
                                other => {
                                    return Err(DbError::QueryParse(format!(
                                        "expected non-negative integer for hydrate_top_k, found {other:?}"
                                    )));
                                }
                            },
                            other => {
                                return Err(DbError::QueryParse(format!(
                                    "unknown ROLLOUT_FOREST parameter '{other}'"
                                )));
                            }
                        }
                        if matches!(self.peek(), Token::Comma) {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                    if !matches!(self.advance(), Token::RParen) {
                        return Err(DbError::QueryParse(
                            "expected ')' closing ROLLOUT_FOREST(...)".into(),
                        ));
                    }
                }
                TableRef::RolloutForest {
                    prompt_group,
                    project_id,
                    gamma,
                    gae_lambda,
                    method,
                    hydrate_top_k,
                }
            }
            "memories" => TableRef::Memories,
            "generations" => TableRef::Generations,
            "rl_signals" => TableRef::RlSignals,
            "sensor_frames" => TableRef::SensorFrames,
            "plans" => TableRef::Plans,
            "media_assets" | "media" => TableRef::MediaAssets,
            "computer_actions" | "computer_use" => TableRef::ComputerActions,
            "voice_sessions" | "calls" => TableRef::VoiceSessions,
            "voice_turns" => TableRef::VoiceTurns,
            "media_tracks" | "streams" => TableRef::MediaTracks,
            "storage_tiers" | "tiers" => TableRef::StorageTiers,
            "query_log" | "system.query_log" => TableRef::QueryLog,
            "table_stats" | "pg_stats" => TableRef::TableStats,
            "attribute_catalog" | "observed_attribute_keys" | "property_definition_catalog" => {
                TableRef::AttributeCatalog
            }
            "parquet" if matches!(self.peek(), Token::LParen) => {
                self.advance();
                let uri = self.expect_str_or_ident()?;
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "expected ')' closing parquet('<uri>') table function".into(),
                    ));
                }
                return Ok((TableRef::ExternalParquet { uri }, None));
            }
            "iceberg" if matches!(self.peek(), Token::LParen) => {
                self.advance();
                let uri = self.expect_str_or_ident()?;
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "expected ')' closing iceberg('<uri>') table function".into(),
                    ));
                }
                return Ok((TableRef::ExternalIceberg { uri }, None));
            }
            "rollup" if matches!(self.peek(), Token::LParen) => {
                self.advance();
                let view_name = self.expect_str_or_ident()?;
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "expected ')' closing rollup('<name>') table function".into(),
                    ));
                }
                return Ok((TableRef::RollupView { name: view_name }, None));
            }
            _ => TableRef::MaterializedView(bare_name),
        };
        Ok((tref, raw_opt))
    }

    fn parse_expr(&mut self) -> Result<Expr> {
        self.enter_depth()?;
        let r = self.parse_or();
        self.leave_depth();
        r
    }

    fn parse_or(&mut self) -> Result<Expr> {
        self.parse_boolean_chain("OR", BinOp::Or, Self::parse_and)
    }

    fn parse_and(&mut self) -> Result<Expr> {
        self.parse_boolean_chain("AND", BinOp::And, Self::parse_not)
    }

    /// Parse one flat run of `AND` or `OR` operands into a balanced tree.
    ///
    /// The run adds logarithmic tree depth, so its width is bounded separately
    /// from parser recursion. Every operator is still charged to the AST node
    /// budget. Only `parse_expr` reaches this, one depth level in, so the
    /// former depth-plus-chain check never accepted more than 128 operands.
    fn parse_boolean_chain(
        &mut self,
        keyword: &str,
        op: BinOp,
        operand: fn(&mut Self) -> Result<Expr>,
    ) -> Result<Expr> {
        let first = operand(self)?;
        if !self.eat_kw(keyword) {
            return Ok(first);
        }
        let mut terms = vec![first];
        loop {
            if terms.len() >= MAX_BOOLEAN_TERMS {
                return Err(DbError::QueryParse(format!(
                    "too many {keyword} operands (max {MAX_BOOLEAN_TERMS})"
                )));
            }
            self.bump_expr_node()?;
            terms.push(operand(self)?);
            if !self.eat_kw(keyword) {
                break;
            }
        }
        combine_predicates(op, terms)
            .ok_or_else(|| DbError::QueryParse(format!("empty {keyword} expression")))
    }

    fn parse_not(&mut self) -> Result<Expr> {
        if self.eat_kw("NOT") {
            self.enter_depth()?;
            let inner = self.parse_not();
            self.leave_depth();
            return Ok(Expr::Not(Box::new(inner?)));
        }
        self.parse_comparison()
    }

    fn parse_like_escape_expr(&mut self) -> Result<Expr> {
        let esc = self.parse_additive()?;
        if let Expr::Literal(Literal::Str(ref s)) = esc
            && s.chars().count() > 1
        {
            return Err(DbError::InvalidArgument(
                "LIKE ESCAPE string must be empty or a single character".into(),
            ));
        }
        Ok(esc)
    }

    fn parse_comparison(&mut self) -> Result<Expr> {
        if self.eat_kw("MATCHES") {
            let q = self.expect_str_or_ident()?;
            return Ok(Expr::Matches(q));
        }
        if self.eat_kw("SIMILAR_TO") {
            let text = self.expect_str_or_ident()?;
            let top_k = if self.eat_kw("TOP") {
                match self.advance() {
                    Token::IntLit(i) if i > 0 => i.min(10_000) as usize,
                    _ => 20,
                }
            } else {
                20
            };
            return Ok(Expr::SimilarTo { text, top_k });
        }
        if self.eat_kw("TRAJECTORY") {
            let pat = self.expect_str_or_ident()?;
            return Ok(Expr::Trajectory(pat));
        }
        if matches!(
            self.tokens.get(self.pos),
            Some(Token::Ident(_) | Token::QuotedIdent(_))
        )
            && matches!(self.tokens.get(self.pos + 1), Some(Token::Dot))
            && matches!(
                self.tokens.get(self.pos + 2),
                Some(Token::Ident(kw)) if kw.eq_ignore_ascii_case("TRAJECTORY")
            )
            && matches!(self.tokens.get(self.pos + 3), Some(Token::StringLit(_)))
        {
            let alias = match self.advance() {
                Token::Ident(s) | Token::QuotedIdent(s) => s,
                _ => unreachable!(),
            };
            self.advance(); // '.'
            self.advance(); // 'TRAJECTORY'
            let pattern = self.expect_str_or_ident()?;
            return Ok(Expr::QualifiedTrajectory(Box::new((alias, pattern))));
        }

        if self.eat_kw("EXISTS") {
            if !matches!(self.advance(), Token::LParen) {
                return Err(DbError::QueryParse("expected '(' after EXISTS".into()));
            }
            let sub = self.parse_select_with_ctes_and_set_ops()?;
            if !matches!(self.advance(), Token::RParen) {
                return Err(DbError::QueryParse("expected ')' closing EXISTS".into()));
            }
            return Ok(Expr::Exists(sub));
        }
        let left = self.parse_additive()?;

        if self.eat_kw("IS") {
            let negated = self.eat_kw("NOT");
            if self.eat_kw("NULL") || self.eat_kw("UNKNOWN") {
                return Ok(Expr::IsNull {
                    expr: Box::new(left),
                    negated,
                });
            }
            if self.eat_kw("DISTINCT") {
                self.expect_kw("FROM")?;
                let right = self.parse_additive()?;
                return Ok(Expr::Function {
                    name: if negated {
                        "IS_NOT_DISTINCT_FROM".into()
                    } else {
                        "IS_DISTINCT_FROM".into()
                    },
                    args: vec![left, right],
                });
            }
            if self.eat_kw("TRUE") {
                return Ok(Expr::Function {
                    name: if negated {
                        "IS_DISTINCT_FROM".into()
                    } else {
                        "IS_NOT_DISTINCT_FROM".into()
                    },
                    args: vec![left, Expr::Literal(Literal::Bool(true))],
                });
            }
            if self.eat_kw("FALSE") {
                return Ok(Expr::Function {
                    name: if negated {
                        "IS_DISTINCT_FROM".into()
                    } else {
                        "IS_NOT_DISTINCT_FROM".into()
                    },
                    args: vec![left, Expr::Literal(Literal::Bool(false))],
                });
            }
            return Err(DbError::QueryParse(
                "expected NULL, DISTINCT FROM, TRUE, FALSE, or UNKNOWN after IS [NOT]".into(),
            ));
        }
        // ClickHouse `GLOBAL [NOT] IN (...)`
        let has_global = self.eat_kw("GLOBAL");
        if self.eat_kw("IN") {
            return self.parse_in_rhs(left, false);
        }
        if has_global {
            if self.eat_kw("NOT") && self.eat_kw("IN") {
                return self.parse_in_rhs(left, true);
            }
            return Err(DbError::QueryParse(
                "expected IN or NOT IN after GLOBAL".into(),
            ));
        }
        if self.eat_kw("BETWEEN") {
            let low = self.parse_additive()?;
            self.expect_kw("AND")?;
            let high = self.parse_additive()?;
            return Ok(Expr::Between {
                expr: Box::new(left),
                low: Box::new(low),
                high: Box::new(high),
                negated: false,
            });
        }
        if self.eat_kw("NOT") {
            if self.eat_kw("BETWEEN") {
                let low = self.parse_additive()?;
                self.expect_kw("AND")?;
                let high = self.parse_additive()?;
                return Ok(Expr::Between {
                    expr: Box::new(left),
                    low: Box::new(low),
                    high: Box::new(high),
                    negated: true,
                });
            }
            let _ = self.eat_kw("GLOBAL");
            if self.eat_kw("IN") {
                return self.parse_in_rhs(left, true);
            }
            if self.eat_kw("LIKE") {
                let right = self.parse_additive()?;
                if self.eat_kw("ESCAPE") {
                    let esc = self.parse_like_escape_expr()?;
                    return Ok(Expr::Function {
                        name: "__NOT_LIKE_ESCAPE__".into(),
                        args: vec![left, right, esc],
                    });
                }
                return Ok(Expr::Binary {
                    left: Box::new(left),
                    op: BinOp::NotLike,
                    right: Box::new(right),
                });
            }
            if self.eat_kw("ILIKE") {
                let right = self.parse_additive()?;
                if self.eat_kw("ESCAPE") {
                    let esc = self.parse_like_escape_expr()?;
                    return Ok(Expr::Function {
                        name: "__NOT_ILIKE_ESCAPE__".into(),
                        args: vec![left, right, esc],
                    });
                }
                return Ok(Expr::Binary {
                    left: Box::new(left),
                    op: BinOp::NotILike,
                    right: Box::new(right),
                });
            }
            if self.eat_kw("REGEXP") || self.eat_kw("RLIKE") {
                let right = self.parse_additive()?;
                return Ok(Expr::Binary {
                    left: Box::new(left),
                    op: BinOp::NotRegex,
                    right: Box::new(right),
                });
            }
            return Err(DbError::QueryParse(
                "expected BETWEEN, IN, LIKE, ILIKE, or REGEXP after NOT".into(),
            ));
        }
        if self.eat_kw("LIKE") {
            if let Some(qexpr) = self.try_parse_quantified_rhs(left.clone(), BinOp::Like, "LIKE")? {
                return Ok(qexpr);
            }
            let right = self.parse_additive()?;
            if self.eat_kw("ESCAPE") {
                let esc = self.parse_like_escape_expr()?;
                return Ok(Expr::Function {
                    name: "__LIKE_ESCAPE__".into(),
                    args: vec![left, right, esc],
                });
            }
            return Ok(Expr::Binary {
                left: Box::new(left),
                op: BinOp::Like,
                right: Box::new(right),
            });
        }
        if self.eat_kw("ILIKE") {
            if let Some(qexpr) =
                self.try_parse_quantified_rhs(left.clone(), BinOp::ILike, "ILIKE")?
            {
                return Ok(qexpr);
            }
            let right = self.parse_additive()?;
            if self.eat_kw("ESCAPE") {
                let esc = self.parse_like_escape_expr()?;
                return Ok(Expr::Function {
                    name: "__ILIKE_ESCAPE__".into(),
                    args: vec![left, right, esc],
                });
            }
            return Ok(Expr::Binary {
                left: Box::new(left),
                op: BinOp::ILike,
                right: Box::new(right),
            });
        }
        if self.eat_kw("REGEXP") || self.eat_kw("RLIKE") {
            let right = self.parse_additive()?;
            return Ok(Expr::Binary {
                left: Box::new(left),
                op: BinOp::Regex,
                right: Box::new(right),
            });
        }

        // PostgreSQL `OPERATOR(pg_catalog.~)` / `OPERATOR(pg_catalog.=)` syntax used by `psql \d`.
        if !crate::cluster::apply_level::legacy_pg_array_cast_and_quantified_active()
            && self.peek_kw("OPERATOR")
            && matches!(self.peek_at(1), Token::LParen)
        {
            self.bump_expr_node()?;
            self.advance(); // OPERATOR
            self.advance(); // (
            if self.peek_kw("pg_catalog") && matches!(self.peek_at(1), Token::Dot) {
                self.advance();
                self.advance();
            }
            let op = match self.peek() {
                Token::Eq => Some(BinOp::Eq),
                Token::Neq => Some(BinOp::Neq),
                Token::Lt => Some(BinOp::Lt),
                Token::Le => Some(BinOp::Le),
                Token::Gt => Some(BinOp::Gt),
                Token::Ge => Some(BinOp::Ge),
                Token::Regex => Some(BinOp::Regex),
                Token::IRegex => Some(BinOp::IRegex),
                Token::NotRegex => Some(BinOp::NotRegex),
                Token::NotIRegex => Some(BinOp::NotIRegex),
                _ => None,
            };
            if let Some(op) = op {
                self.advance();
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "expected ')' closing OPERATOR(...)".into(),
                    ));
                }
                let right = self.parse_additive()?;
                return Ok(Expr::Binary {
                    left: Box::new(left),
                    op,
                    right: Box::new(right),
                });
            }
            return Err(DbError::QueryParse(
                "unsupported operator inside OPERATOR(...)".into(),
            ));
        }

        let op = match self.peek() {
            Token::Eq => Some(BinOp::Eq),
            Token::Neq => Some(BinOp::Neq),
            Token::Lt => Some(BinOp::Lt),
            Token::Le => Some(BinOp::Le),
            Token::Gt => Some(BinOp::Gt),
            Token::Ge => Some(BinOp::Ge),
            Token::Regex => Some(BinOp::Regex),
            Token::IRegex => Some(BinOp::IRegex),
            Token::NotRegex => Some(BinOp::NotRegex),
            Token::NotIRegex => Some(BinOp::NotIRegex),
            _ => None,
        };
        if let Some(op) = op {
            self.advance();
            let op_tag = match op {
                BinOp::Eq => "=",
                BinOp::Neq => "<>",
                BinOp::Lt => "<",
                BinOp::Le => "<=",
                BinOp::Gt => ">",
                BinOp::Ge => ">=",
                BinOp::Regex => "~",
                BinOp::IRegex => "~*",
                BinOp::NotRegex => "!~",
                BinOp::NotIRegex => "!~*",
                _ => "=",
            };
            if let Some(qexpr) = self.try_parse_quantified_rhs(left.clone(), op, op_tag)? {
                return Ok(qexpr);
            }
            let right = self.parse_additive()?;
            return Ok(Expr::Binary {
                left: Box::new(left),
                op,
                right: Box::new(right),
            });
        }

        Ok(left)
    }

    fn try_parse_quantified_rhs(
        &mut self,
        left: Expr,
        op: BinOp,
        op_tag: &str,
    ) -> Result<Option<Expr>> {
        if crate::cluster::apply_level::legacy_pg_array_cast_and_quantified_active() {
            return Ok(None);
        }
        let (fn_name, is_any_kw) = if self.peek_kw("ANY") && matches!(self.peek_at(1), Token::LParen)
        {
            ("__QUANTIFIED_ANY__", true)
        } else if self.peek_kw("SOME") && matches!(self.peek_at(1), Token::LParen) {
            ("__QUANTIFIED_ANY__", false)
        } else if self.peek_kw("ALL") && matches!(self.peek_at(1), Token::LParen) {
            ("__QUANTIFIED_ALL__", false)
        } else {
            return Ok(None);
        };
        self.advance(); // ANY / SOME / ALL
        self.advance(); // '('
        let mut call_args = Vec::new();
        if !matches!(self.peek(), Token::RParen) {
            call_args.push(self.parse_expr()?);
            while matches!(self.peek(), Token::Comma) {
                self.advance();
                call_args.push(self.parse_expr()?);
            }
        }
        if !matches!(self.advance(), Token::RParen) {
            return Err(DbError::QueryParse(
                "expected ')' closing ANY/SOME/ALL comparison".into(),
            ));
        }
        // Disambiguate ClickHouse's `any(expr)` aggregate (e.g. `SELECT any(hay) ~ any(pat) FROM t`
        // or `HAVING max(v) > any(v)`) from PostgreSQL's quantified array comparison
        // (`col = ANY($1)` / `ANY(ARRAY[...])`) in a single pass with ZERO backtracking:
        // when `ANY(...)` is not a quantified operand, construct the normal `ANY(...)` function
        // call AST directly and finish postfix/multiplicative/additive tails in O(1) work.
        let treat_as_any_func = if is_any_kw && call_args.len() != 1 {
            true
        } else if is_any_kw && !self.in_where_or_on {
            let is_pg_quantified_operand = match &call_args[0] {
                Expr::Cast { target_type, .. } => {
                    let up = target_type.trim().to_ascii_uppercase();
                    up.starts_with("ARRAY(") || up.ends_with("[]")
                }
                Expr::Column(c) => {
                    c.starts_with('$') || c.starts_with("__tdb_pg_param_")
                }
                Expr::Function { name, .. } => matches!(
                    name.to_ascii_uppercase().as_str(),
                    "ARRAY"
                        | "ARRAY_AGG"
                        | "GROUPARRAY"
                        | "CURRENT_SCHEMAS"
                        | "STRING_TO_ARRAY"
                        | "SPLITBYCHAR"
                        | "SPLITBYSTRING"
                        | "TOKENS"
                ),
                _ => false,
            };
            !is_pg_quantified_operand
        } else {
            false
        };
        if treat_as_any_func {
            let call = Expr::Function {
                name: "ANY".into(),
                args: call_args,
            };
            let rhs = self.finish_postfix(call)?;
            let rhs = self.finish_multiplicative(rhs)?;
            let rhs = self.finish_additive(rhs)?;
            if matches!(op, BinOp::Like | BinOp::ILike) && self.eat_kw("ESCAPE") {
                let esc = self.parse_like_escape_expr()?;
                return Ok(Some(Expr::Function {
                    name: if matches!(op, BinOp::Like) {
                        "__LIKE_ESCAPE__".into()
                    } else {
                        "__ILIKE_ESCAPE__".into()
                    },
                    args: vec![left, rhs, esc],
                }));
            }
            return Ok(Some(Expr::Binary {
                left: Box::new(left),
                op,
                right: Box::new(rhs),
            }));
        }
        if call_args.len() != 1 {
            return Err(DbError::QueryParse(
                "expected single argument in ANY/SOME/ALL comparison".into(),
            ));
        }
        let right = call_args.into_iter().next().unwrap();
        Ok(Some(Expr::Function {
            name: fn_name.into(),
            args: vec![Expr::Literal(Literal::Str(op_tag.to_string())), left, right],
        }))
    }

    fn parse_in_rhs(&mut self, left: Expr, negated: bool) -> Result<Expr> {
        // ClickHouse also allows `x IN ['a', 'b']` (array literal) alongside `x IN (...)`!
        // Parse bracketed list with identical SQL 3VL NULL & case-sensitive semantics as `IN (...)`.
        let is_bracket = matches!(self.peek(), Token::LBracket);
        if is_bracket {
            self.advance();
            if matches!(self.peek(), Token::RBracket) {
                self.advance();
                return Ok(if negated {
                    Expr::NotInList {
                        expr: Box::new(left),
                        list: Vec::new(),
                    }
                } else {
                    Expr::InList {
                        expr: Box::new(left),
                        list: Vec::new(),
                    }
                });
            }
            let mut exprs = Vec::new();
            loop {
                exprs.push(self.parse_expr()?);
                if matches!(self.peek(), Token::Comma) {
                    self.advance();
                } else {
                    break;
                }
            }
            if !matches!(self.advance(), Token::RBracket) {
                return Err(DbError::QueryParse("expected ']' closing IN list".into()));
            }
            if exprs.iter().all(|e| matches!(e, Expr::Literal(_))) {
                let list = exprs
                    .into_iter()
                    .map(|e| match e {
                        Expr::Literal(l) => l,
                        _ => unreachable!(),
                    })
                    .collect();
                return Ok(if negated {
                    Expr::NotInList {
                        expr: Box::new(left),
                        list,
                    }
                } else {
                    Expr::InList {
                        expr: Box::new(left),
                        list,
                    }
                });
            }
            let mut args = Vec::with_capacity(1 + exprs.len());
            args.push(left);
            args.extend(exprs);
            return Ok(Expr::Function {
                name: if negated {
                    "__NOT_IN_EXPR_LIST__".into()
                } else {
                    "__IN_EXPR_LIST__".into()
                },
                args,
            });
        }
        if !matches!(self.advance(), Token::LParen) {
            return Err(DbError::QueryParse(if negated {
                "expected '(' after NOT IN".into()
            } else {
                "expected '(' after IN".into()
            }));
        }
        if self.peek_kw("SELECT") || self.peek_kw("WITH") {
            let sub = self.parse_select_with_ctes_and_set_ops()?;
            if !matches!(self.advance(), Token::RParen) {
                return Err(DbError::QueryParse(
                    "expected ')' closing IN subquery".into(),
                ));
            }
            return Ok(if negated {
                Expr::NotInSubquery {
                    expr: Box::new(left),
                    subquery: sub,
                }
            } else {
                Expr::InSubquery {
                    expr: Box::new(left),
                    subquery: sub,
                }
            });
        }
        if matches!(self.peek(), Token::RParen) {
            self.advance();
            return Ok(if negated {
                Expr::NotInList {
                    expr: Box::new(left),
                    list: Vec::new(),
                }
            } else {
                Expr::InList {
                    expr: Box::new(left),
                    list: Vec::new(),
                }
            });
        }
        let mut exprs = Vec::new();
        loop {
            exprs.push(self.parse_expr()?);
            if matches!(self.peek(), Token::Comma) {
                self.advance();
            } else {
                break;
            }
        }
        if !matches!(self.advance(), Token::RParen) {
            return Err(DbError::QueryParse("expected ')' closing IN list".into()));
        }
        if exprs.iter().all(|e| matches!(e, Expr::Literal(_))) {
            let list = exprs
                .into_iter()
                .map(|e| match e {
                    Expr::Literal(l) => l,
                    _ => unreachable!(),
                })
                .collect();
            return Ok(if negated {
                Expr::NotInList {
                    expr: Box::new(left),
                    list,
                }
            } else {
                Expr::InList {
                    expr: Box::new(left),
                    list,
                }
            });
        }
        let mut args = Vec::with_capacity(1 + exprs.len());
        args.push(left);
        args.extend(exprs);
        Ok(Expr::Function {
            name: if negated {
                "__NOT_IN_EXPR_LIST__".into()
            } else {
                "__IN_EXPR_LIST__".into()
            },
            args,
        })
    }

    fn parse_additive(&mut self) -> Result<Expr> {
        let left = self.parse_multiplicative()?;
        self.finish_additive(left)
    }

    fn finish_additive(&mut self, mut left: Expr) -> Result<Expr> {
        let mut chain_len = 0usize;
        loop {
            let op = match self.peek() {
                Token::Plus => Some(BinOp::Add),
                Token::Minus => Some(BinOp::Sub),
                Token::Concat => Some(BinOp::Concat),
                _ => None,
            };
            let Some(op) = op else { break };
            chain_len += 1;
            if self.depth + chain_len > MAX_BINARY_CHAIN_DEPTH {
                return Err(DbError::QueryParse(format!(
                    "query expression nesting depth exceeded (max {MAX_BINARY_CHAIN_DEPTH})"
                )));
            }
            self.bump_expr_node()?;
            self.advance();
            let right = self.parse_multiplicative()?;
            left = Expr::Binary {
                left: Box::new(left),
                op,
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_multiplicative(&mut self) -> Result<Expr> {
        let left = self.parse_unary()?;
        self.finish_multiplicative(left)
    }

    fn finish_multiplicative(&mut self, mut left: Expr) -> Result<Expr> {
        let mut chain_len = 0usize;
        loop {
            let op = match self.peek() {
                Token::Star => Some(BinOp::Mul),
                Token::Slash => Some(BinOp::Div),
                Token::Percent => Some(BinOp::Mod),
                _ => None,
            };
            let Some(op) = op else { break };
            chain_len += 1;
            if self.depth + chain_len > MAX_BINARY_CHAIN_DEPTH {
                return Err(DbError::QueryParse(format!(
                    "query expression nesting depth exceeded (max {MAX_BINARY_CHAIN_DEPTH})"
                )));
            }
            self.bump_expr_node()?;
            self.advance();
            let right = self.parse_unary()?;
            left = Expr::Binary {
                left: Box::new(left),
                op,
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr> {
        if matches!(self.peek(), Token::Minus) {
            self.advance();
            self.enter_depth()?;
            let inner = self.parse_unary();
            self.leave_depth();
            return Ok(Expr::UnaryNeg(Box::new(inner?)));
        }
        if matches!(self.peek(), Token::Plus)
            && crate::cluster::apply_level::non_finite_float_semantics_enabled()
        {
            self.advance();
            self.enter_depth()?;
            let inner = self.parse_unary();
            self.leave_depth();
            return inner;
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> Result<Expr> {
        let expr = self.parse_primary()?;
        self.finish_postfix(expr)
    }

    fn finish_postfix(&mut self, mut expr: Expr) -> Result<Expr> {
        loop {
            // Tuple 1-based positional access: `expr.1`, `argMax(tuple(x), _version).1`, `s.9.1`
            if matches!(self.peek(), Token::Dot) && matches!(self.peek_at(1), Token::IntLit(_)) {
                self.advance(); // .
                let idx = match self.advance() {
                    Token::IntLit(i) if i >= 1 => i,
                    other => {
                        return Err(DbError::QueryParse(format!(
                            "tuple element index must be a positive integer >= 1, got {other:?}"
                        )));
                    }
                };
                self.bump_expr_node()?;
                expr = Expr::Function {
                    name: "TUPLEELEMENT".into(),
                    args: vec![expr, Expr::Literal(Literal::Int(idx))],
                };
            } else if matches!(self.peek(), Token::LBracket) {
                self.advance(); // [
                let idx_expr = self.parse_expr()?;
                if !matches!(self.advance(), Token::RBracket) {
                    return Err(DbError::QueryParse(
                        "expected ']' closing subscript".into(),
                    ));
                }
                self.bump_expr_node()?;
                if let (Expr::Column(col), Expr::Literal(Literal::Str(key))) = (&expr, &idx_expr)
                    && is_attr_map_column(col)
                {
                    // Keep the written column name: a custom table may have its own `Map`
                    // column of that name, which the executor then reads instead.
                    let written = col.rsplit('.').next().unwrap_or(col).to_string();
                    expr = Expr::JsonExtract {
                        column: normalize_map_column(col),
                        path: key.clone(),
                        source_column: SubscriptSource(Some(written), SubscriptForm::Subscript),
                    };
                } else {
                    expr = Expr::Function {
                        name: "ARRAYELEMENT".into(),
                        args: vec![expr, idx_expr],
                    };
                }
            } else if matches!(self.peek(), Token::DoubleColon) {
                self.advance(); // ::
                let target_type = self.parse_cast_target_type()?.to_ascii_uppercase();
                self.bump_expr_node()?;
                expr = Expr::Cast {
                    expr: Box::new(expr),
                    target_type,
                };
            } else if !crate::cluster::apply_level::legacy_pg_array_cast_and_quantified_active()
                && self.peek_kw("COLLATE")
                && match self.peek_at(1) {
                    Token::StringLit(_) | Token::QuotedIdent(_) => true,
                    Token::Ident(next_kw) => !matches!(
                        next_kw.to_ascii_uppercase().as_str(),
                        "FROM"
                            | "WHERE"
                            | "GROUP"
                            | "ORDER"
                            | "HAVING"
                            | "LIMIT"
                            | "OFFSET"
                            | "UNION"
                            | "INTERSECT"
                            | "EXCEPT"
                            | "INTO"
                            | "AS"
                            | "ON"
                            | "JOIN"
                            | "INNER"
                            | "LEFT"
                            | "RIGHT"
                            | "FULL"
                            | "CROSS"
                            | "SET"
                            | "VALUES"
                            | "FORMAT"
                            | "SETTINGS"
                            | "WINDOW"
                            | "QUALIFY"
                            | "PREWHERE"
                            | "FETCH"
                            | "FOR"
                            | "END"
                            | "THEN"
                            | "ELSE"
                            | "WHEN"
                            | "AND"
                            | "OR"
                            | "ASC"
                            | "DESC"
                            | "NULLS"
                    ),
                    _ => false,
                }
            {
                self.advance(); // COLLATE
                // Ignore PostgreSQL collation qualifiers such as `COLLATE "C"` or
                // `COLLATE pg_catalog."default"` so catalog reflection queries parse cleanly.
                self.advance();
                if matches!(self.peek(), Token::Dot) {
                    self.advance();
                    if matches!(
                        self.peek(),
                        Token::Ident(_) | Token::QuotedIdent(_) | Token::StringLit(_)
                    ) {
                        self.advance();
                    }
                }
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<Expr> {
        match self.peek().clone() {
            Token::LParen => {
                self.advance();
                if self.peek_kw("SELECT") || self.peek_kw("WITH") {
                    let sub = self.parse_select_with_ctes_and_set_ops()?;
                    if !matches!(self.advance(), Token::RParen) {
                        return Err(DbError::QueryParse(
                            "expected ')' closing scalar subquery".into(),
                        ));
                    }
                    return Ok(Expr::ScalarSubquery(sub));
                }
                let first = self.parse_expr()?;
                if matches!(self.peek(), Token::Comma) {
                    let mut items = vec![first];
                    while matches!(self.peek(), Token::Comma) {
                        self.advance();
                        items.push(self.parse_expr()?);
                    }
                    if !matches!(self.advance(), Token::RParen) {
                        return Err(DbError::QueryParse("expected ')' closing tuple".into()));
                    }
                    return Ok(Expr::Function {
                        name: "TUPLE".into(),
                        args: items,
                    });
                }
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse("expected ')'".into()));
                }
                Ok(first)
            }
            Token::LBracket => {
                self.advance();
                let mut items = Vec::new();
                if !matches!(self.peek(), Token::RBracket) {
                    loop {
                        items.push(self.parse_expr()?);
                        if matches!(self.peek(), Token::Comma) {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                }
                if !matches!(self.advance(), Token::RBracket) {
                    return Err(DbError::QueryParse("expected ']' closing array literal".into()));
                }
                Ok(Expr::Function {
                    name: "ARRAY".into(),
                    args: items,
                })
            }
            Token::IntLit(i) => {
                self.advance();
                Ok(Expr::Literal(Literal::Int(i)))
            }
            Token::UintLit(u) => {
                self.advance();
                Ok(Expr::Literal(Literal::UInt(u)))
            }
            Token::FloatLit(f) => {
                self.advance();
                Ok(Expr::Literal(Literal::Float(f)))
            }
            Token::StringLit(s) => {
                self.advance();
                Ok(Expr::Literal(Literal::Str(s)))
            }
            Token::QuotedIdent(name) if !matches!(self.peek_at(1), Token::LParen) => {
                self.advance();
                self.finish_column_or_json_path(name)
            }
            Token::Ident(mut name) | Token::QuotedIdent(mut name) => {
                self.advance();
                // Support PostgreSQL schema-qualified catalog function calls like
                // `pg_catalog.pg_get_expr(...)`, `pg_catalog.format_type(...)`, etc.
                if !crate::cluster::apply_level::legacy_pg_array_cast_and_quantified_active()
                    && name.eq_ignore_ascii_case("pg_catalog")
                    && matches!(self.peek(), Token::Dot)
                    && matches!(self.peek_at(1), Token::Ident(_))
                    && matches!(self.peek_at(2), Token::LParen)
                {
                    self.advance(); // '.'
                    if let Token::Ident(fn_name) = self.advance() {
                        name = fn_name;
                    }
                }
                if name.eq_ignore_ascii_case("TRUE") {
                    return Ok(Expr::Literal(Literal::Bool(true)));
                }
                if name.eq_ignore_ascii_case("FALSE") {
                    return Ok(Expr::Literal(Literal::Bool(false)));
                }
                if name.eq_ignore_ascii_case("NULL") {
                    return Ok(Expr::Literal(Literal::Null));
                }
                if name.eq_ignore_ascii_case("CASE") {
                    let operand = if !self.peek_kw("WHEN") {
                        Some(Box::new(self.parse_expr()?))
                    } else {
                        None
                    };
                    let mut branches = Vec::new();
                    while self.eat_kw("WHEN") {
                        let cond = self.parse_expr()?;
                        self.expect_kw("THEN")?;
                        let val = self.parse_expr()?;
                        branches.push((cond, val));
                    }
                    if branches.is_empty() {
                        return Err(DbError::QueryParse(
                            "expected at least one WHEN clause in CASE expression".into(),
                        ));
                    }
                    let else_expr = if self.eat_kw("ELSE") {
                        Some(Box::new(self.parse_expr()?))
                    } else {
                        None
                    };
                    self.expect_kw("END")?;
                    return Ok(Expr::Case {
                        operand,
                        branches,
                        else_expr,
                    });
                }
                if name.eq_ignore_ascii_case("ARRAY") && matches!(self.peek(), Token::LBracket) {
                    self.advance();
                    let mut items = Vec::new();
                    if !matches!(self.peek(), Token::RBracket) {
                        loop {
                            items.push(self.parse_expr()?);
                            if matches!(self.peek(), Token::Comma) {
                                self.advance();
                            } else {
                                break;
                            }
                        }
                    }
                    if !matches!(self.advance(), Token::RBracket) {
                        return Err(DbError::QueryParse(
                            "expected ']' closing ARRAY[...] literal".into(),
                        ));
                    }
                    return Ok(Expr::Function {
                        name: "ARRAY".into(),
                        args: items,
                    });
                }
                if name.eq_ignore_ascii_case("CAST") && matches!(self.peek(), Token::LParen) {
                    self.advance();
                    let inner = self.parse_expr()?;
                    let target_type = if self.eat_kw("AS") {
                        self.parse_cast_target_type()?.to_ascii_uppercase()
                    } else if matches!(self.peek(), Token::Comma) {
                        self.advance();
                        match self.peek().clone() {
                            Token::StringLit(s) => {
                                self.advance();
                                s.trim().to_ascii_uppercase()
                            }
                            _ => self.parse_cast_target_type()?.to_ascii_uppercase(),
                        }
                    } else {
                        return Err(DbError::QueryParse(
                            "expected AS or ',' in CAST(...)".into(),
                        ));
                    };
                    if !matches!(self.advance(), Token::RParen) {
                        return Err(DbError::QueryParse("expected ')' in CAST".into()));
                    }
                    return Ok(Expr::Cast {
                        expr: Box::new(inner),
                        target_type,
                    });
                }
                if (name.eq_ignore_ascii_case("DATE") || name.eq_ignore_ascii_case("TIMESTAMP"))
                    && let Token::StringLit(s) = self.peek().clone()
                {
                    self.advance();
                    let fn_name = if name.eq_ignore_ascii_case("DATE") {
                        "DATE_LIT"
                    } else {
                        "TIMESTAMP_LIT"
                    };
                    return Ok(Expr::Function {
                        name: fn_name.into(),
                        args: vec![Expr::Literal(Literal::Str(s))],
                    });
                }
                if name.eq_ignore_ascii_case("INTERVAL")
                    && matches!(
                        self.peek(),
                        Token::IntLit(_) | Token::FloatLit(_) | Token::StringLit(_)
                    )
                {
                    let n_expr = match self.advance() {
                        Token::IntLit(i) => Expr::Literal(Literal::Int(i)),
                        Token::FloatLit(f) => Expr::Literal(Literal::Float(f)),
                        Token::StringLit(s) => {
                            if let Ok(i) = s.trim().parse::<i64>() {
                                Expr::Literal(Literal::Int(i))
                            } else if let Ok(f) = s.trim().parse::<f64>() {
                                Expr::Literal(Literal::Float(f))
                            } else {
                                Expr::Literal(Literal::Str(s))
                            }
                        }
                        _ => unreachable!(),
                    };
                    let unit = self.expect_str_or_ident()?.to_ascii_uppercase();
                    // ANSI SQL optional leading-field precision, e.g. `INTERVAL '90' DAY (3)` (TPC-H Q01).
                    if matches!(self.peek(), Token::LParen)
                        && matches!(self.peek_at(1), Token::IntLit(p) if *p >= 0)
                        && matches!(self.peek_at(2), Token::RParen)
                    {
                        self.advance();
                        self.advance();
                        self.advance();
                    }
                    return Ok(Expr::Function {
                        name: "INTERVAL".into(),
                        args: vec![n_expr, Expr::Literal(Literal::Str(unit))],
                    });
                }
                if matches!(self.peek(), Token::LParen) {
                    self.advance();
                    // SQL-standard `EXTRACT(<unit> FROM <expr>)` while preserving ClickHouse 2-arg
                    // regex `extract(haystack, pattern)` when the token after the first arg is `,`.
                    if name.eq_ignore_ascii_case("EXTRACT")
                        && matches!(self.peek(), Token::Ident(_) | Token::StringLit(_))
                        && self.peek_kw_at(1, "FROM")
                    {
                        let unit = match self.advance() {
                            Token::Ident(u) | Token::StringLit(u) => u.to_ascii_uppercase(),
                            _ => unreachable!(),
                        };
                        self.expect_kw("FROM")?;
                        let target = self.parse_expr()?;
                        if !matches!(self.advance(), Token::RParen) {
                            return Err(DbError::QueryParse(
                                "expected ')' closing EXTRACT(... FROM ...)".into(),
                            ));
                        }
                        return Ok(Expr::Function {
                            name: "EXTRACT_PART".into(),
                            args: vec![Expr::Literal(Literal::Str(unit)), target],
                        });
                    }
                    // SQL-standard `POSITION(<needle> IN <haystack>)` -> swapped to ClickHouse
                    // `POSITION(<haystack>, <needle>)` while preserving ClickHouse 2-arg `position(haystack, needle)`.
                    if name.eq_ignore_ascii_case("POSITION") {
                        let saved_pos = self.pos;
                        let saved_nodes = self.expr_nodes;
                        if let Ok(needle) = self.parse_additive()
                            && self.eat_kw("IN")
                        {
                            let haystack = self.parse_expr()?;
                            if !matches!(self.advance(), Token::RParen) {
                                return Err(DbError::QueryParse(
                                    "expected ')' closing POSITION(... IN ...)".into(),
                                ));
                            }
                            return Ok(Expr::Function {
                                name: "POSITION".into(),
                                args: vec![haystack, needle],
                            });
                        }
                        self.pos = saved_pos;
                        self.expr_nodes = saved_nodes;
                    }
                    // ANSI SQL `SUBSTRING(<expr> FROM <start> [FOR <len>])` / `SUBSTR(...)`
                    // while preserving comma-separated `SUBSTRING(expr, start [, len])` calls.
                    if name.eq_ignore_ascii_case("SUBSTRING")
                        || name.eq_ignore_ascii_case("SUBSTR")
                    {
                        let saved_pos = self.pos;
                        let saved_nodes = self.expr_nodes;
                        if let Ok(target) = self.parse_expr()
                            && self.eat_kw("FROM")
                        {
                            let start_expr = self.parse_expr()?;
                            let mut args = vec![target, start_expr];
                            if self.eat_kw("FOR") {
                                args.push(self.parse_expr()?);
                            }
                            if !matches!(self.advance(), Token::RParen) {
                                return Err(DbError::QueryParse(
                                    "expected ')' closing SUBSTRING(... FROM ...)".into(),
                                ));
                            }
                            return Ok(Expr::Function {
                                name: "SUBSTRING".into(),
                                args,
                            });
                        }
                        self.pos = saved_pos;
                        self.expr_nodes = saved_nodes;
                    }
                    let func_upper_init = name.to_ascii_uppercase();
                    if matches!(
                        func_upper_init.as_str(),
                        "COUNT"
                            | "SUM"
                            | "AVG"
                            | "MIN"
                            | "MAX"
                            | "GROUP_CONCAT"
                            | "STRING_AGG"
                            | "ARRAY_AGG"
                            | "GROUPARRAY"
                            | "GROUP_ARRAY"
                    ) && self.eat_kw("DISTINCT")
                    {
                        let mut dist_args = Vec::new();
                        if !matches!(self.peek(), Token::RParen) {
                            loop {
                                dist_args.push(self.parse_expr()?);
                                if matches!(self.peek(), Token::Comma) {
                                    self.advance();
                                } else {
                                    break;
                                }
                            }
                        }
                        if !matches!(self.advance(), Token::RParen) {
                            return Err(DbError::QueryParse(format!(
                                "expected ')' in {func_upper_init}(DISTINCT ...)"
                            )));
                        }
                        let filter_cond = if self.eat_kw("FILTER") {
                            if !matches!(self.advance(), Token::LParen) {
                                return Err(DbError::QueryParse(
                                    "expected '(' after FILTER".into(),
                                ));
                            }
                            self.expect_kw("WHERE")?;
                            let cond = self.parse_expr()?;
                            if !matches!(self.advance(), Token::RParen) {
                                return Err(DbError::QueryParse(
                                    "expected ')' closing FILTER".into(),
                                ));
                            }
                            Some(cond)
                        } else {
                            None
                        };
                        match func_upper_init.as_str() {
                            "COUNT" => {
                                if dist_args.len() != 1 {
                                    return Err(DbError::QueryParse(
                                        "COUNT(DISTINCT ...) expects exactly 1 argument".into(),
                                    ));
                                }
                                let inner = dist_args.pop().unwrap();
                                if let Some(cond) = filter_cond {
                                    return Ok(Expr::Function {
                                        name: "UNIQEXACTIF".into(),
                                        args: vec![inner, cond],
                                    });
                                }
                                return Ok(Expr::CountDistinct(Box::new(inner)));
                            }
                            "SUM" => {
                                if dist_args.len() != 1 {
                                    return Err(DbError::QueryParse(
                                        "SUM(DISTINCT ...) expects exactly 1 argument".into(),
                                    ));
                                }
                                if let Some(cond) = filter_cond {
                                    dist_args.push(cond);
                                    return Ok(Expr::Function {
                                        name: "SUM_DISTINCT_IF".into(),
                                        args: dist_args,
                                    });
                                }
                                return Ok(Expr::Function {
                                    name: "SUM_DISTINCT".into(),
                                    args: dist_args,
                                });
                            }
                            "AVG" => {
                                if dist_args.len() != 1 {
                                    return Err(DbError::QueryParse(
                                        "AVG(DISTINCT ...) expects exactly 1 argument".into(),
                                    ));
                                }
                                if let Some(cond) = filter_cond {
                                    dist_args.push(cond);
                                    return Ok(Expr::Function {
                                        name: "AVG_DISTINCT_IF".into(),
                                        args: dist_args,
                                    });
                                }
                                return Ok(Expr::Function {
                                    name: "AVG_DISTINCT".into(),
                                    args: dist_args,
                                });
                            }
                            "MIN" => {
                                if dist_args.len() != 1 {
                                    return Err(DbError::QueryParse(
                                        "MIN(DISTINCT ...) expects exactly 1 argument".into(),
                                    ));
                                }
                                if let Some(cond) = filter_cond {
                                    dist_args.push(cond);
                                    return Ok(Expr::Function {
                                        name: "MINIF".into(),
                                        args: dist_args,
                                    });
                                }
                                return Ok(Expr::Function {
                                    name: "MIN".into(),
                                    args: dist_args,
                                });
                            }
                            "MAX" => {
                                if dist_args.len() != 1 {
                                    return Err(DbError::QueryParse(
                                        "MAX(DISTINCT ...) expects exactly 1 argument".into(),
                                    ));
                                }
                                if let Some(cond) = filter_cond {
                                    dist_args.push(cond);
                                    return Ok(Expr::Function {
                                        name: "MAXIF".into(),
                                        args: dist_args,
                                    });
                                }
                                return Ok(Expr::Function {
                                    name: "MAX".into(),
                                    args: dist_args,
                                });
                            }
                            "ARRAY_AGG" | "GROUPARRAY" | "GROUP_ARRAY" => {
                                if dist_args.len() != 1 {
                                    return Err(DbError::QueryParse(format!(
                                        "{func_upper_init}(DISTINCT ...) expects exactly 1 argument"
                                    )));
                                }
                                if let Some(cond) = filter_cond {
                                    dist_args.push(cond);
                                    return Ok(Expr::Function {
                                        name: "GROUPUNIQARRAYIF".into(),
                                        args: dist_args,
                                    });
                                }
                                return Ok(Expr::Function {
                                    name: "GROUPUNIQARRAY".into(),
                                    args: dist_args,
                                });
                            }
                            "GROUP_CONCAT" | "STRING_AGG" => {
                                if dist_args.is_empty() || dist_args.len() > 2 {
                                    return Err(DbError::QueryParse(format!(
                                        "{func_upper_init}(DISTINCT ...) expects 1 or 2 arguments"
                                    )));
                                }
                                if filter_cond.is_some() {
                                    return Err(DbError::QueryParse(format!(
                                        "FILTER (WHERE ...) is not supported for '{func_upper_init}(DISTINCT ...)'"
                                    )));
                                }
                                return Ok(Expr::Function {
                                    name: "STRING_AGG_DISTINCT".into(),
                                    args: dist_args,
                                });
                            }
                            _ => unreachable!(),
                        }
                    }
                    let is_higher_order = matches!(
                        name.to_ascii_uppercase().as_str(),
                        "ARRAYMAP"
                            | "ARRAYEXISTS"
                            | "ARRAYALL"
                            | "ARRAYFILTER"
                            | "ARRAYFIRST"
                            | "ARRAYFIRSTINDEX"
                            | "ARRAYLAST"
                            | "ARRAYLASTINDEX"
                            | "ARRAYCOUNT"
                            | "ARRAYSUM"
                            | "ARRAYMIN"
                            | "ARRAYMAX"
                            | "ARRAYAVG"
                            | "ARRAYSORT"
                            | "ARRAYREVERSESORT"
                            | "ARRAYSPLIT"
                            | "ARRAYFOLD"
                            | "MAPFILTER"
                    );
                    let mut args = Vec::new();
                    if !matches!(self.peek(), Token::RParen) {
                        loop {
                            if matches!(self.peek(), Token::Star) {
                                self.advance();
                                args.push(Expr::Column("*".into()));
                            } else if is_higher_order
                                && let Some(lam) = self.try_parse_lambda()?
                            {
                                args.push(lam);
                            } else {
                                args.push(self.parse_expr()?);
                            }
                            if matches!(self.peek(), Token::Comma) {
                                self.advance();
                            } else {
                                break;
                            }
                        }
                    }
                    if !matches!(self.advance(), Token::RParen) {
                        return Err(DbError::QueryParse("expected ')' in function call".into()));
                    }
                    let mut func_upper = name.to_ascii_uppercase();
                    // ClickHouse parametric aggregate syntax:
                    // `quantile(0.95)(duration_ms)`, `quantileExactWeightedIf(0.5)(val, weight, cond)`,
                    // `quantilesTDigestState(0.5, 0.95, 0.99)(duration_ms)`, etc.
                    // Mutates `(func_upper, args)` in place so trailing `FILTER (WHERE ...)` and
                    // `OVER (PARTITION BY ...)` compose cleanly on parametric aggregates too!
                    if is_parametric_quantile_func(&func_upper)
                        && !args.is_empty()
                        && matches!(self.peek(), Token::LParen)
                    {
                        self.advance();
                        let mut val_args = Vec::new();
                        if !matches!(self.peek(), Token::RParen) {
                            loop {
                                val_args.push(self.parse_expr()?);
                                if matches!(self.peek(), Token::Comma) {
                                    self.advance();
                                } else {
                                    break;
                                }
                            }
                        }
                        if !matches!(self.advance(), Token::RParen) {
                            return Err(DbError::QueryParse(
                                "expected ')' in parametric quantile(...)(...)".into(),
                            ));
                        }
                        let is_plain_single = matches!(
                            func_upper.as_str(),
                            "QUANTILE" | "QUANTILESTDIGEST" | "QUANTILETDIGEST"
                        ) && args.len() == 1
                            && val_args.len() == 1;
                        args.extend(val_args);
                        if is_plain_single {
                            func_upper = "QUANTILE".into();
                        }
                    }
                    // ClickHouse parametric aggregate syntax for `topK(k)(expr)`, `topKIf(k)(expr, cond)`,
                    // `groupArray(max_size)(expr)`, `groupArraySorted(max_size)(expr)`,
                    // `groupArraySortedForEach(max_size)(expr)`, `groupUniqArray(max_size)(expr)`, and `*If` variants.
                    if matches!(
                        func_upper.as_str(),
                        "TOPK"
                            | "TOP_K"
                            | "TOPKIF"
                            | "TOP_K_IF"
                            | "GROUPARRAY"
                            | "GROUP_ARRAY"
                            | "GROUPARRAYIF"
                            | "GROUP_ARRAY_IF"
                            | "GROUPARRAYSORTED"
                            | "GROUP_ARRAY_SORTED"
                            | "GROUPARRAYSORTEDIF"
                            | "GROUP_ARRAY_SORTED_IF"
                            | "GROUPARRAYSORTEDFOREACH"
                            | "GROUP_ARRAY_SORTED_FOR_EACH"
                            | "GROUPUNIQARRAY"
                            | "GROUP_UNIQ_ARRAY"
                            | "GROUPUNIQARRAYIF"
                            | "GROUP_UNIQ_ARRAY_IF"
                    ) && !args.is_empty()
                        && matches!(self.peek(), Token::LParen)
                    {
                        self.advance();
                        let mut val_args = Vec::new();
                        if !matches!(self.peek(), Token::RParen) {
                            loop {
                                val_args.push(self.parse_expr()?);
                                if matches!(self.peek(), Token::Comma) {
                                    self.advance();
                                } else {
                                    break;
                                }
                            }
                        }
                        if !matches!(self.advance(), Token::RParen) {
                            return Err(DbError::QueryParse(
                                "expected ')' in parametric aggregate(...)(...)".into(),
                            ));
                        }
                        val_args.extend(args);
                        args = val_args;
                    }
                    // PostgreSQL ordered-set aggregate syntax:
                    // - `PERCENTILE_CONT(p) WITHIN GROUP (ORDER BY col [ASC|DESC])` -> interpolating `QUANTILE`
                    // - `PERCENTILE_DISC(p) WITHIN GROUP (ORDER BY col [ASC|DESC])` -> exact discrete
                    //   `PERCENTILE_DISC_ASC` / `PERCENTILE_DISC_DESC` (never inverted via `1 - p`, never interpolated, `TRA-57`)
                    if matches!(func_upper.as_str(), "PERCENTILE_CONT" | "PERCENTILE_DISC")
                        && args.len() == 1
                        && self.eat_kw("WITHIN")
                    {
                        self.expect_kw("GROUP")?;
                        if !matches!(self.advance(), Token::LParen) {
                            return Err(DbError::QueryParse(
                                "expected '(' after WITHIN GROUP".into(),
                            ));
                        }
                        self.expect_kw("ORDER")?;
                        self.expect_kw("BY")?;
                        let mut val_expr = self.parse_expr()?;
                        let is_desc = if self.eat_kw("DESC") {
                            true
                        } else {
                            let _ = self.eat_kw("ASC");
                            false
                        };
                        let _ = self.parse_optional_nulls_order()?;
                        if !matches!(self.advance(), Token::RParen) {
                            return Err(DbError::QueryParse(
                                "expected ')' closing WITHIN GROUP".into(),
                            ));
                        }
                        let mut q_expr = args.pop().unwrap();
                        if func_upper == "PERCENTILE_DISC" {
                            if self.eat_kw("FILTER") {
                                if !matches!(self.advance(), Token::LParen) {
                                    return Err(DbError::QueryParse(
                                        "expected '(' after FILTER".into(),
                                    ));
                                }
                                self.expect_kw("WHERE")?;
                                let cond = self.parse_expr()?;
                                if !matches!(self.advance(), Token::RParen) {
                                    return Err(DbError::QueryParse(
                                        "expected ')' closing FILTER".into(),
                                    ));
                                }
                                val_expr = Expr::Case {
                                    operand: None,
                                    branches: vec![(cond, val_expr)],
                                    else_expr: Some(Box::new(Expr::Literal(Literal::Null))),
                                };
                            }
                            return Ok(Expr::Function {
                                name: if is_desc {
                                    "PERCENTILE_DISC_DESC"
                                } else {
                                    "PERCENTILE_DISC_ASC"
                                }
                                .into(),
                                args: vec![q_expr, val_expr],
                            });
                        }
                        if is_desc {
                            q_expr = match q_expr {
                                Expr::Literal(Literal::Float(q)) => {
                                    Expr::Literal(Literal::Float((1.0 - q).clamp(0.0, 1.0)))
                                }
                                Expr::Literal(Literal::Int(q)) => {
                                    Expr::Literal(Literal::Float((1.0 - q as f64).clamp(0.0, 1.0)))
                                }
                                other => Expr::Binary {
                                    left: Box::new(Expr::Literal(Literal::Float(1.0))),
                                    op: BinOp::Sub,
                                    right: Box::new(other),
                                },
                            };
                        }
                        return Ok(Expr::Function {
                            name: "QUANTILE".into(),
                            args: vec![q_expr, val_expr],
                        });
                    }
                    // SQL-standard `<agg>(...) FILTER (WHERE cond)` generalized across ALL aggregates!
                    if self.eat_kw("FILTER") {
                        if !matches!(self.advance(), Token::LParen) {
                            return Err(DbError::QueryParse("expected '(' after FILTER".into()));
                        }
                        self.expect_kw("WHERE")?;
                        let cond = self.parse_expr()?;
                        if !matches!(self.advance(), Token::RParen) {
                            return Err(DbError::QueryParse("expected ')' closing FILTER".into()));
                        }
                        match func_upper.as_str() {
                            "COUNT" => {
                                let is_star = args.is_empty()
                                    || matches!(args.first(), Some(Expr::Column(c)) if c == "*");
                                let effective_cond = if is_star {
                                    cond
                                } else if args.len() == 1 {
                                    let col_expr = args.pop().unwrap();
                                    Expr::Binary {
                                        left: Box::new(cond),
                                        op: BinOp::And,
                                        right: Box::new(Expr::IsNull {
                                            expr: Box::new(col_expr),
                                            negated: true,
                                        }),
                                    }
                                } else {
                                    return Err(DbError::QueryParse(
                                        "COUNT(...) FILTER (WHERE ...) expects at most 1 argument"
                                            .into(),
                                    ));
                                };
                                func_upper = "COUNT_IF".into();
                                args = vec![effective_cond];
                            }
                            "SUM" if args.len() == 1 => {
                                func_upper = "SUM_IF".into();
                                args.push(cond);
                            }
                            "SUMORNULL" if args.len() == 1 => {
                                func_upper = "SUMORNULLIF".into();
                                args.push(cond);
                            }
                            "SUMKAHAN" if args.len() == 1 => {
                                func_upper = "SUMKAHANIF".into();
                                args.push(cond);
                            }
                            "AVG" | "AVGORNULL" if args.len() == 1 => {
                                func_upper = "AVG_IF".into();
                                args.push(cond);
                            }
                            "MIN" | "MINORNULL" if args.len() == 1 => {
                                func_upper = "MINIF".into();
                                args.push(cond);
                            }
                            "MAX" | "MAXORNULL" if args.len() == 1 => {
                                func_upper = "MAXIF".into();
                                args.push(cond);
                            }
                            "ANY" | "ANYHEAVY" if args.len() == 1 => {
                                func_upper = "ANYIF".into();
                                args.push(cond);
                            }
                            "ANYLAST" | "ANY_LAST" if args.len() == 1 => {
                                func_upper = "ANYLASTIF".into();
                                args.push(cond);
                            }
                            "UNIQ" | "UNIQCOMBINED" | "UNIQCOMBINED64" | "UNIQHLL12"
                                if args.len() == 1 =>
                            {
                                func_upper = "UNIQIF".into();
                                args.push(cond);
                            }
                            "UNIQEXACT" | "UNIQ_EXACT" if args.len() == 1 => {
                                func_upper = "UNIQEXACTIF".into();
                                args.push(cond);
                            }
                            "ARGMAX" | "ARG_MAX" if args.len() == 2 => {
                                func_upper = "ARGMAXIF".into();
                                args.push(cond);
                            }
                            "ARGMIN" | "ARG_MIN" if args.len() == 2 => {
                                func_upper = "ARGMINIF".into();
                                args.push(cond);
                            }
                            "GROUPARRAY" | "GROUP_ARRAY" | "ARRAY_AGG" if !args.is_empty() => {
                                func_upper = "GROUPARRAYIF".into();
                                args.insert(1, cond);
                            }
                            "GROUPUNIQARRAY" | "GROUP_UNIQ_ARRAY" if !args.is_empty() => {
                                func_upper = "GROUPUNIQARRAYIF".into();
                                args.insert(1, cond);
                            }
                            "GROUPARRAYSORTED" | "GROUP_ARRAY_SORTED" if !args.is_empty() => {
                                func_upper = "GROUPARRAYSORTEDIF".into();
                                args.insert(1, cond);
                            }
                            "GROUPUNIQARRAYARRAY" if args.len() == 1 => {
                                func_upper = "GROUPUNIQARRAYARRAYIF".into();
                                args.push(cond);
                            }
                            "GROUPARRAYARRAY" if args.len() == 1 => {
                                func_upper = "GROUPARRAYARRAYIF".into();
                                args.push(cond);
                            }
                            "TOPK" | "TOP_K" if !args.is_empty() => {
                                func_upper = "TOPKIF".into();
                                args.insert(1, cond);
                            }
                            "QUANTILE" | "QUANTILETDIGEST" if args.len() == 2 => {
                                func_upper = "QUANTILEIF".into();
                                args.push(cond);
                            }
                            "QUANTILEEXACT" if args.len() == 2 => {
                                func_upper = "QUANTILEEXACTIF".into();
                                args.push(cond);
                            }
                            "QUANTILES" | "QUANTILESTDIGEST" if args.len() >= 2 => {
                                func_upper = "QUANTILESIF".into();
                                args.push(cond);
                            }
                            "QUANTILESEXACT" if args.len() >= 2 => {
                                func_upper = "QUANTILESEXACTIF".into();
                                args.push(cond);
                            }
                            "QUANTILEEXACTWEIGHTED" if args.len() == 3 => {
                                func_upper = "QUANTILEEXACTWEIGHTEDIF".into();
                                args.push(cond);
                            }
                            _ => {
                                return Err(DbError::QueryParse(format!(
                                    "FILTER (WHERE ...) is not supported for '{func_upper}'"
                                )));
                            }
                        }
                    }
                    // Check for Postgres/ClickHouse Window Function
                    // `OVER ([PARTITION BY ...] [ORDER BY ...] [ROWS|RANGE ...])`!
                    if self.eat_kw("OVER") {
                        if !matches!(self.advance(), Token::LParen) {
                            return Err(DbError::QueryParse("expected '(' after OVER".into()));
                        }
                        let mut partition_by = Vec::new();
                        let mut partition_by_exprs = Vec::new();
                        if self.eat_kw("PARTITION") {
                            self.expect_kw("BY")?;
                            loop {
                                let pexpr = self.parse_expr()?;
                                partition_by.push(expr_to_group_label(&pexpr));
                                partition_by_exprs.push(pexpr);
                                if matches!(self.peek(), Token::Comma) {
                                    self.advance();
                                } else {
                                    break;
                                }
                            }
                        }
                        let order_by = if self.eat_kw("ORDER") {
                            self.expect_kw("BY")?;
                            self.parse_order_by_list_with_ordinals(false)?
                        } else {
                            Vec::new()
                        };
                        let frame = self.parse_optional_window_frame()?.map(Box::new);
                        if !matches!(self.advance(), Token::RParen) {
                            return Err(DbError::QueryParse("expected ')' closing OVER(...)".into()));
                        }
                        return Ok(Expr::Window {
                            func: func_upper,
                            args,
                            partition_by,
                            partition_by_exprs,
                            order_by,
                            frame,
                        });
                    }
                    // ClickHouse `multiIf(c1, v1, c2, v2, ..., else_v)` -> SQL `CASE WHEN ... ELSE ... END`
                    if func_upper == "MULTIIF" {
                        if args.len() < 3 || args.len() % 2 == 0 {
                            return Err(DbError::QueryParse(
                                "multiIf expects an odd number of arguments >= 3 (cond1, val1, ..., else_val)"
                                    .into(),
                            ));
                        }
                        let else_expr = Some(Box::new(args.pop().unwrap()));
                        let mut branches = Vec::with_capacity(args.len() / 2);
                        let mut iter = args.into_iter();
                        while let (Some(cond), Some(val)) = (iter.next(), iter.next()) {
                            branches.push((cond, val));
                        }
                        return Ok(Expr::Case {
                            operand: None,
                            branches,
                            else_expr,
                        });
                    }
                    // ClickHouse `mapContains(attrs_string|attrs_number|attrs_bool|attributes, 'key')` -> `attributes->'key' IS NOT NULL`
                    if func_upper == "MAPCONTAINS"
                        && args.len() == 2
                        && let (Expr::Column(col), Expr::Literal(Literal::Str(key))) =
                            (&args[0], &args[1])
                        && is_attr_map_column(col)
                    {
                        // Keep the written column name, marked as the `mapContains` form: a
                        // custom table may have its own `Map` column of that name.
                        let written = col.rsplit('.').next().unwrap_or(col).to_string();
                        return Ok(Expr::IsNull {
                            expr: Box::new(Expr::JsonExtract {
                                column: normalize_map_column(col),
                                path: key.clone(),
                                source_column: SubscriptSource(
                                    Some(written),
                                    SubscriptForm::MapContains,
                                ),
                            }),
                            negated: true,
                        });
                    }
                    return Ok(Expr::Function {
                        name: func_upper,
                        args,
                    });
                }
                self.finish_column_or_json_path(name)
            }
            other => Err(DbError::QueryParse(format!(
                "unexpected token in expression: {other:?}"
            ))),
        }
    }

    fn finish_column_or_json_path(&mut self, mut full_name: String) -> Result<Expr> {
        while matches!(self.peek(), Token::Dot) {
            // Tuple positional access `ident.1`, `ident.2` (1-based, not inside a dotted JSON path
            // like `payload.items.0.name`) is handled in `parse_postfix`.
            if let Token::IntLit(i) = self.peek_at(1)
                && *i >= 1
                && !full_name.contains('.')
                && !(matches!(self.peek_at(2), Token::Dot)
                    && matches!(
                        self.peek_at(3),
                        Token::Ident(_) | Token::QuotedIdent(_)
                    ))
            {
                break;
            }
            // ClickHouse 25.x typed JSON path access: `col.path.sub.:Type`
            if matches!(self.peek_at(1), Token::Colon) {
                self.advance(); // .
                self.advance(); // :
                let target_type = self.parse_clickhouse_type()?.to_ascii_uppercase();
                let parts: Vec<&str> = full_name.split('.').collect();
                let (col_name, json_path) = if parts.len() >= 3
                    && !is_json_container_col(parts[0])
                    && is_json_container_col(parts[1])
                {
                    (
                        format!("{}.{}", parts[0], parts[1]),
                        parts[2..].join("."),
                    )
                } else if parts.len() >= 2 {
                    (parts[0].to_string(), parts[1..].join("."))
                } else {
                    return Ok(Expr::Cast {
                        expr: Box::new(Expr::Column(full_name)),
                        target_type,
                    });
                };
                let col_resolved = if col_name
                    .rsplit('.')
                    .next()
                    .unwrap_or(&col_name)
                    .eq_ignore_ascii_case("attributes_extra")
                {
                    col_name
                } else {
                    normalize_map_column(&col_name)
                };
                let extracted = Expr::JsonExtract {
                    column: col_resolved,
                    path: json_path,
                    source_column: SubscriptSource::default(),
                };
                return Ok(Expr::Cast {
                    expr: Box::new(extracted),
                    target_type,
                });
            }
            self.advance();
            let next = match self.peek() {
                Token::IntLit(i) => {
                    let s = i.to_string();
                    self.advance();
                    s
                }
                _ => self.expect_str_or_ident()?,
            };
            full_name.push('.');
            full_name.push_str(&next);
        }
        if matches!(self.peek(), Token::Arrow) {
            self.advance();
            let mut path = self.expect_str_or_ident()?;
            while matches!(self.peek(), Token::Arrow) {
                self.advance();
                let seg = match self.peek() {
                    Token::IntLit(i) => {
                        let s = i.to_string();
                        self.advance();
                        s
                    }
                    _ => self.expect_str_or_ident()?,
                };
                path.push('.');
                path.push_str(&seg);
            }
            return Ok(Expr::JsonExtract {
                column: normalize_map_column(&full_name),
                path,
                source_column: SubscriptSource::default(),
            });
        }
        Ok(Expr::Column(full_name))
    }

    fn try_parse_lambda(&mut self) -> Result<Option<Expr>> {
        // Single-parameter lambda: `x -> expr` or `` `x` -> expr ``
        if let Token::Ident(param) | Token::QuotedIdent(param) = self.peek().clone()
            && matches!(self.peek_at(1), Token::Arrow)
        {
            self.advance(); // param
            self.advance(); // ->
            let body = self.parse_expr()?;
            return Ok(Some(Expr::Lambda {
                params: vec![param],
                body: Box::new(body),
            }));
        }
        // Multi-parameter lambda: `(x, y) -> expr`
        if matches!(self.peek(), Token::LParen) {
            let saved = self.pos;
            self.advance(); // (
            let mut params = Vec::new();
            let mut ok = true;
            if !matches!(self.peek(), Token::RParen) {
                loop {
                    if let Token::Ident(p) | Token::QuotedIdent(p) = self.peek().clone() {
                        self.advance();
                        params.push(p);
                    } else {
                        ok = false;
                        break;
                    }
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
            }
            if ok && matches!(self.peek(), Token::RParen) && matches!(self.peek_at(1), Token::Arrow) {
                self.advance(); // )
                self.advance(); // ->
                let body = self.parse_expr()?;
                return Ok(Some(Expr::Lambda {
                    params,
                    body: Box::new(body),
                }));
            }
            self.pos = saved;
        }
        Ok(None)
    }
}

pub(crate) fn is_clause_keyword(s: &str) -> bool {
    matches!(
        s.to_ascii_uppercase().as_str(),
        "FROM"
            | "FINAL"
            | "PREWHERE"
            | "WHERE"
            | "GROUP"
            | "HAVING"
            | "ORDER"
            | "LIMIT"
            | "OFFSET"
            | "SETTINGS"
            | "BY"
            | "AND"
            | "OR"
            | "WHEN"
            | "THEN"
            | "ELSE"
            | "END"
            | "JOIN"
            | "INNER"
            | "LEFT"
            | "RIGHT"
            | "FULL"
            | "CROSS"
            | "OUTER"
            | "ON"
            | "USING"
            | "UNION"
            | "INTERSECT"
            | "EXCEPT"
            | "SAMPLE"
            | "WITH"
            | "SET"
            | "INTO"
            | "VALUES"
            | "OVER"
    )
}

fn is_json_container_col(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "attributes_extra" | "resource_attrs" | "metadata" | "attributes" | "span_attributes_raw"
    )
}

fn is_attr_map_column(full_name: &str) -> bool {
    let base = full_name.rsplit('.').next().unwrap_or(full_name);
    matches!(
        base.to_ascii_lowercase().as_str(),
        "attrs_string" | "attrs_number" | "attrs_bool" | "attributes" | "attributes_extra"
    )
}

fn normalize_map_column(full_name: &str) -> String {
    if let Some((prefix, col)) = full_name.rsplit_once('.') {
        if is_attr_map_column(col) {
            return format!("{prefix}.attributes");
        }
    } else if is_attr_map_column(full_name) {
        return "attributes".to_string();
    }
    full_name.to_string()
}

/// The `GROUP BY` / `ORDER BY` label the parser stores next to `expr`.
pub(crate) fn expr_to_group_label(expr: &Expr) -> String {
    match expr {
        Expr::Column(c) => c.clone(),
        Expr::Ordinal(ord) => ord.to_string(),
        Expr::JsonExtract { column, path, .. } => format!("{column}->{path}"),
        Expr::Literal(Literal::Int(i)) => i.to_string(),
        Expr::Literal(Literal::Str(s)) => s.clone(),
        Expr::Function { name, args } => {
            let rendered: Vec<String> = args.iter().map(expr_to_group_label).collect();
            format!("{}({})", name.to_ascii_lowercase(), rendered.join(", "))
        }
        Expr::CountDistinct(inner) => format!("count_distinct({})", expr_to_group_label(inner)),
        other => format!("{other:?}"),
    }
}

fn tokens_to_sql_fragment(tokens: &[Token]) -> String {
    let mut out = String::new();
    let mut prev: Option<&Token> = None;
    for tok in tokens {
        let needs_space = !matches!(
            (prev, tok),
            (None, _)
                | (_, Token::Comma | Token::RParen | Token::RBracket | Token::Dot | Token::Semicolon)
                | (Some(Token::LParen | Token::LBracket | Token::Dot), _)
                | (Some(Token::Ident(_) | Token::QuotedIdent(_)), Token::LParen | Token::LBracket)
        );
        if needs_space {
            out.push(' ');
        }
        match tok {
            Token::Ident(s) => out.push_str(s),
            Token::QuotedIdent(s) => {
                out.push('`');
                out.push_str(&s.replace('`', "``"));
                out.push('`');
            }
            Token::StringLit(s) => {
                out.push('\'');
                out.push_str(&s.replace('\'', "''"));
                out.push('\'');
            }
            Token::IntLit(i) => out.push_str(&i.to_string()),
            Token::UintLit(u) => out.push_str(&u.to_string()),
            Token::FloatLit(f) => out.push_str(&f.to_string()),
            Token::Comma => out.push(','),
            Token::Dot => out.push('.'),
            Token::Star => out.push('*'),
            Token::Plus => out.push('+'),
            Token::Minus => out.push('-'),
            Token::Slash => out.push('/'),
            Token::Percent => out.push('%'),
            Token::Concat => out.push_str("||"),
            Token::LParen => out.push('('),
            Token::RParen => out.push(')'),
            Token::LBracket => out.push('['),
            Token::RBracket => out.push(']'),
            Token::Eq => out.push('='),
            Token::Neq => out.push_str("!="),
            Token::Lt => out.push('<'),
            Token::Le => out.push_str("<="),
            Token::Gt => out.push('>'),
            Token::Ge => out.push_str(">="),
            Token::Regex => out.push('~'),
            Token::IRegex => out.push_str("~*"),
            Token::NotRegex => out.push_str("!~"),
            Token::NotIRegex => out.push_str("!~*"),
            Token::Arrow => out.push_str("->"),
            Token::Colon => out.push(':'),
            Token::DoubleColon => out.push_str("::"),
            Token::Semicolon => out.push(';'),
            Token::Eof => {}
        }
        prev = Some(tok);
    }
    out
}

fn is_clickhouse_specific_type(raw_type: &str) -> bool {
    let low = raw_type.trim().to_ascii_lowercase();
    low.starts_with("nullable(")
        || low.starts_with("lowcardinality(")
        || low.starts_with("aggregatefunction(")
        || low.starts_with("simpleaggregatefunction(")
        || low.starts_with("datetime64")
        || low.starts_with("datetime")
        || low.starts_with("map(")
        || low.starts_with("array(")
        || low.starts_with("tuple(")
        || low.starts_with("vector(")
        || low.starts_with("fixedstring(")
        || low.starts_with("enum")
        || low.starts_with("decimal")
        || low.starts_with("json(")
        || low.starts_with("object(")
        || low.starts_with("dynamic(")
        || low.starts_with("variant(")
        || matches!(
            low.as_str(),
            "string"
                | "uuid"
                | "date"
                | "date32"
                | "ipv4"
                | "ipv6"
                | "json"
                | "jsonb"
                | "dynamic"
                | "int8"
                | "int16"
                | "int32"
                | "int64"
                | "int128"
                | "uint8"
                | "uint16"
                | "uint32"
                | "uint64"
                | "uint128"
                | "float32"
                | "float64"
        )
}

fn is_parametric_quantile_func(func_upper: &str) -> bool {
    matches!(
        func_upper,
        "QUANTILE"
            | "QUANTILES"
            | "QUANTILEEXACT"
            | "QUANTILESEXACT"
            | "QUANTILESTDIGEST"
            | "QUANTILETDIGEST"
            | "QUANTILEIF"
            | "QUANTILESIF"
            | "QUANTILEEXACTIF"
            | "QUANTILESEXACTIF"
            | "QUANTILEEXACTWEIGHTED"
            | "QUANTILEEXACTWEIGHTEDIF"
            | "QUANTILESEXACTWEIGHTED"
            | "QUANTILESEXACTWEIGHTEDIF"
            | "QUANTILETDIGESTIF"
            | "QUANTILESTDIGESTIF"
            | "QUANTILESTATE"
            | "QUANTILESSTATE"
            | "QUANTILEEXACTSTATE"
            | "QUANTILESEXACTSTATE"
            | "QUANTILETDIGESTSTATE"
            | "QUANTILESTDIGESTSTATE"
            | "QUANTILEIFSTATE"
            | "QUANTILESTATEIF"
            | "QUANTILESSTATEIF"
            | "QUANTILEEXACTSTATEIF"
            | "QUANTILETDIGESTIFSTATE"
            | "QUANTILETDIGESTSTATEIF"
            | "QUANTILESTDIGESTIFSTATE"
            | "QUANTILESTDIGESTSTATEIF"
            | "QUANTILEMERGE"
            | "QUANTILESMERGE"
            | "QUANTILEEXACTMERGE"
            | "QUANTILESEXACTMERGE"
            | "QUANTILETDIGESTMERGE"
            | "QUANTILESTDIGESTMERGE"
            | "QUANTILEMERGEIF"
            | "QUANTILEIFMERGE"
            | "QUANTILEEXACTIFMERGE"
            | "QUANTILESTDIGESTMERGEIF"
    )
}

fn expr_uses_mv_state_combinator(expr: &Expr) -> bool {
    match expr {
        Expr::Function { name, args } => {
            let up = name.to_ascii_uppercase();
            let is_state = matches!(
                up.as_str(),
                "COUNTSTATE"
                    | "COUNTIFSTATE"
                    | "COUNTSTATEIF"
                    | "SUMSTATE"
                    | "SUMIFSTATE"
                    | "SUMSTATEIF"
                    | "AVGSTATE"
                    | "AVGIFSTATE"
                    | "AVGSTATEIF"
                    | "MINSTATE"
                    | "MINIFSTATE"
                    | "MINSTATEIF"
                    | "MAXSTATE"
                    | "MAXIFSTATE"
                    | "MAXSTATEIF"
                    | "UNIQSTATE"
                    | "UNIQEXACTSTATE"
                    | "UNIQIFSTATE"
                    | "UNIQSTATEIF"
                    | "UNIQEXACTIFSTATE"
                    | "UNIQEXACTSTATEIF"
                    | "QUANTILESTATE"
                    | "QUANTILESSTATE"
                    | "QUANTILEEXACTSTATE"
                    | "QUANTILETDIGESTSTATE"
                    | "QUANTILESTDIGESTSTATE"
                    | "QUANTILEIFSTATE"
                    | "QUANTILESTATEIF"
                    | "QUANTILESSTATEIF"
                    | "QUANTILEEXACTSTATEIF"
                    | "QUANTILETDIGESTIFSTATE"
                    | "QUANTILETDIGESTSTATEIF"
                    | "QUANTILESTDIGESTIFSTATE"
                    | "QUANTILESTDIGESTSTATEIF"
                    | "ARGMAXSTATE"
                    | "ARGMAXIFSTATE"
                    | "ARGMAXSTATEIF"
                    | "ARGMINSTATE"
                    | "ARGMINIFSTATE"
                    | "ARGMINSTATEIF"
            );
            is_state || args.iter().any(expr_uses_mv_state_combinator)
        }
        Expr::Binary { left, right, .. } => {
            expr_uses_mv_state_combinator(left) || expr_uses_mv_state_combinator(right)
        }
        Expr::Not(e)
        | Expr::UnaryNeg(e)
        | Expr::Cast { expr: e, .. }
        | Expr::IsNull { expr: e, .. }
        | Expr::CountDistinct(e) => expr_uses_mv_state_combinator(e),
        Expr::Case {
            operand,
            branches,
            else_expr,
        } => {
            operand
                .as_deref()
                .is_some_and(expr_uses_mv_state_combinator)
                || branches
                    .iter()
                    .any(|(c, v)| expr_uses_mv_state_combinator(c) || expr_uses_mv_state_combinator(v))
                || else_expr
                    .as_deref()
                    .is_some_and(expr_uses_mv_state_combinator)
        }
        _ => false,
    }
}

fn attach_ctes_to_stmt(stmt: &mut Statement, ctes: Vec<CteDef>) {
    if ctes.is_empty() {
        return;
    }
    match stmt {
        Statement::Select(sel) => {
            if sel.ctes.is_empty() {
                sel.ctes = ctes;
            } else {
                let mut combined = ctes;
                combined.extend(std::mem::take(&mut sel.ctes));
                sel.ctes = combined;
            }
        }
        Statement::SetOp { left, .. } => {
            attach_ctes_to_stmt(left, ctes);
        }
        _ => {}
    }
}

fn select_uses_mv_state_combinators(stmt: &SelectStmt) -> bool {
    stmt.projections.iter().any(|p| match p {
        SelectItem::Expr { expr, .. } => expr_uses_mv_state_combinator(expr),
        _ => false,
    })
}

fn extract_drift_literal_value(expr: Expr) -> Result<String> {
    match expr {
        Expr::Literal(Literal::Str(s)) => Ok(s),
        Expr::Literal(Literal::Int(i)) => Ok(i.to_string()),
        Expr::Literal(Literal::Float(f)) => Ok(f.to_string()),
        Expr::Literal(Literal::Bool(b)) => Ok(if b { "true".into() } else { "false".into() }),
        Expr::Column(s) => Ok(s),
        Expr::UnaryNeg(inner) => match *inner {
            Expr::Literal(Literal::Int(i)) => Ok(format!("-{i}")),
            Expr::Literal(Literal::Float(f)) => Ok(format!("-{f}")),
            _ => Err(DbError::QueryParse(
                "expected scalar literal for baseline value in ANALYZE DRIFT".into(),
            )),
        },
        _ => Err(DbError::QueryParse(
            "expected scalar literal for baseline value in ANALYZE DRIFT".into(),
        )),
    }
}

pub(crate) fn expr_display_name(expr: &Expr) -> String {
    match expr {
        Expr::Column(c) => c.clone(),
        Expr::JsonExtract { column, path, .. } => format!("{column}->'{path}'"),
        Expr::Function { name, .. } => name.to_ascii_lowercase(),
        Expr::Cast { expr, target_type } => format!("CAST({} AS {target_type})", expr_display_name(expr)),
        other => format!("{other:?}"),
    }
}

/// Strictly parse a single table reference string (rejecting any trailing tokens) for HTTP/MCP handlers.
pub(crate) fn parse_table_ref_str(raw: &str) -> Result<(TableRef, Option<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(DbError::InvalidArgument(
            "table name must be non-empty and <= 256 bytes".into(),
        ));
    }
    let tokens = tokenize_query(trimmed)?;
    let mut p = Parser {
        create_database: None,
        tokens,
        double_quoted_positions: Vec::new(),
        pos: 0,
        depth: 0,
        expr_nodes: 0,
        in_where_or_on: false,
    };
    let res = p.parse_table_ref_with_raw()?;
    if !matches!(p.peek(), Token::Eof) {
        return Err(DbError::QueryParse(format!(
            "unexpected trailing token in table reference: {:?}",
            p.peek()
        )));
    }
    Ok(res)
}

/// Strictly parse a single SQL expression string (rejecting any trailing tokens) for HTTP/MCP handlers.
pub(crate) fn parse_expr_str(raw: &str) -> Result<Expr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 8192 {
        return Err(DbError::InvalidArgument(
            "expression must be non-empty and <= 8192 bytes".into(),
        ));
    }
    let tokens = tokenize_query(trimmed)?;
    let mut p = Parser {
        create_database: None,
        tokens,
        double_quoted_positions: Vec::new(),
        pos: 0,
        depth: 0,
        expr_nodes: 0,
        in_where_or_on: false,
    };
    let expr = p.parse_expr()?;
    if !matches!(p.peek(), Token::Eof) {
        return Err(DbError::QueryParse(format!(
            "unexpected trailing token in expression: {:?}",
            p.peek()
        )));
    }
    Ok(expr)
}

/// Strictly parse a single `ORDER BY` item (`col [ASC|DESC]`) for HTTP/MCP handlers.
pub(crate) fn parse_order_by_item_str(raw: &str) -> Result<OrderByItem> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err(DbError::InvalidArgument(
            "order_by must be non-empty and <= 1024 bytes".into(),
        ));
    }
    let tokens = tokenize_query(trimmed)?;
    let mut p = Parser {
        create_database: None,
        tokens,
        double_quoted_positions: Vec::new(),
        pos: 0,
        depth: 0,
        expr_nodes: 0,
        in_where_or_on: false,
    };
    let item = p.parse_single_order_by_item()?;
    if !matches!(p.peek(), Token::Eof) {
        return Err(DbError::QueryParse(format!(
            "unexpected trailing token in order_by: {:?}",
            p.peek()
        )));
    }
    Ok(item)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tra225_multi_word_cast_types_parse_and_evaluate() {
        use crate::codec::json::JsonValue;
        use crate::query::executor::eval_cast_value;
        let ts = JsonValue::String("2023-11-14T00:00:00Z".into());
        let ts_ns = JsonValue::Int(1_699_920_000_000_000_000);
        for (sql, want, input, evaluated) in [
            ("SELECT x::timestamp with time zone FROM t", "TIMESTAMP WITH TIME ZONE", &ts, Some(&ts_ns)),
            ("SELECT x::TIMESTAMP WITHOUT TIME ZONE FROM t", "TIMESTAMP WITHOUT TIME ZONE", &ts, Some(&ts_ns)),
            ("SELECT CAST(x AS timestamp(3) with time zone) FROM t", "DATETIME64(3)", &ts, Some(&ts_ns)),
            ("SELECT CAST(x AS timestamp(3) without time zone) FROM t", "TIMESTAMP(3)", &ts, Some(&ts_ns)),
            ("SELECT x::double precision FROM t", "DOUBLE PRECISION", &JsonValue::String("0.5".into()), Some(&JsonValue::Float(0.5))),
            ("SELECT x::character varying FROM t", "CHARACTER VARYING", &JsonValue::Int(7), Some(&JsonValue::String("7".into()))),
            ("SELECT CAST(x AS character varying(16)) FROM t", "VARCHAR(16)", &JsonValue::Int(7), Some(&JsonValue::String("7".into()))),
            // `time` has no column type, in either spelling: it parses, and the cast reports it.
            ("SELECT x::time with time zone FROM t", "TIME WITH TIME ZONE", &ts, None),
            ("SELECT x::Int64 FROM t", "INT64", &JsonValue::String("7".into()), Some(&JsonValue::Int(7))),
        ] {
            let Statement::Select(sel) = parse_query(sql).unwrap() else {
                panic!("expected Select: {sql}");
            };
            let Some(SelectItem::Expr { expr: Expr::Cast { target_type, .. }, .. }) =
                sel.projections.first()
            else {
                panic!("expected a cast projection: {sql}");
            };
            assert_eq!(target_type, want, "{sql}");
            let got = eval_cast_value(input.clone(), target_type);
            match evaluated {
                Some(v) => assert_eq!(got.ok().as_ref(), Some(v), "{sql}"),
                None => assert!(got.is_err(), "{sql}"),
            }
        }
        // A `WITH` that does not start `WITH TIME ZONE` is not part of the type.
        let Statement::Select(sel) =
            parse_query("SELECT count() FROM t GROUP BY x::timestamp WITH ROLLUP").unwrap()
        else {
            panic!("expected Select");
        };
        assert!(sel.with_rollup);
    }

    #[test]
    fn parse_comma_joins_and_mixed_explicit_joins() {
        let stmt = parse_query("SELECT * FROM a, b, c WHERE a.id = b.id AND b.id = c.id").unwrap();
        let Statement::Select(sel) = stmt else {
            panic!("expected Select");
        };
        assert_eq!(sel.from, TableRef::MaterializedView("a".into()));
        assert_eq!(sel.joins.len(), 2);
        assert_eq!(sel.joins[0].kind, JoinKind::Cross);
        assert_eq!(sel.joins[0].table, TableRef::MaterializedView("b".into()));
        assert!(sel.joins[0].on.is_none());
        assert!(sel.joins[0].using_cols.is_empty());
        assert_eq!(sel.joins[1].kind, JoinKind::Cross);
        assert_eq!(sel.joins[1].table, TableRef::MaterializedView("c".into()));

        // Mix comma join with explicit LEFT OUTER JOIN and trailing comma join
        let mixed = parse_query(
            "SELECT * FROM a, b LEFT OUTER JOIN c ON b.id = c.id, (SELECT x FROM d) AS sub (k)",
        )
        .unwrap();
        let Statement::Select(sel) = mixed else {
            panic!("expected Select");
        };
        assert_eq!(sel.from, TableRef::MaterializedView("a".into()));
        assert_eq!(sel.joins.len(), 3);
        assert_eq!(sel.joins[0].kind, JoinKind::Cross);
        assert_eq!(sel.joins[0].table, TableRef::MaterializedView("b".into()));
        assert_eq!(sel.joins[1].kind, JoinKind::Left);
        assert_eq!(sel.joins[1].table, TableRef::MaterializedView("c".into()));
        assert!(sel.joins[1].on.is_some());
        assert_eq!(sel.joins[2].kind, JoinKind::Cross);
        assert!(matches!(sel.joins[2].table, TableRef::Subquery(_)));
        assert_eq!(sel.joins[2].alias.as_deref(), Some("sub"));
        assert_eq!(sel.joins[2].column_aliases, vec!["k".to_string()]);
    }

    #[test]
    fn parse_typed_date_timestamp_literals_and_interval_precision() {
        let stmt = parse_query(
            "SELECT l_returnflag FROM lineitem \
             WHERE l_shipdate <= DATE '1998-12-01' - INTERVAL '90' DAY (3)",
        )
        .unwrap();
        let Statement::Select(sel) = stmt else {
            panic!("expected Select");
        };
        let Some(Expr::Binary {
            op: BinOp::Le,
            right,
            ..
        }) = sel.where_clause
        else {
            panic!("expected <= comparison");
        };
        assert_eq!(
            *right,
            Expr::Binary {
                left: Box::new(Expr::Function {
                    name: "DATE_LIT".into(),
                    args: vec![Expr::Literal(Literal::Str("1998-12-01".into()))],
                }),
                op: BinOp::Sub,
                right: Box::new(Expr::Function {
                    name: "INTERVAL".into(),
                    args: vec![
                        Expr::Literal(Literal::Int(90)),
                        Expr::Literal(Literal::Str("DAY".into())),
                    ],
                }),
            }
        );

        // TIMESTAMP literal
        let ts_expr = parse_expr_str("timestamp '2026-01-02 03:04:05'").unwrap();
        assert_eq!(
            ts_expr,
            Expr::Function {
                name: "TIMESTAMP_LIT".into(),
                args: vec![Expr::Literal(Literal::Str("2026-01-02 03:04:05".into()))],
            }
        );

        // DATE(...) function call and bare column name `date` must remain untouched!
        let fn_expr = parse_expr_str("DATE('2024-01-01')").unwrap();
        assert_eq!(
            fn_expr,
            Expr::Function {
                name: "DATE".into(),
                args: vec![Expr::Literal(Literal::Str("2024-01-01".into()))],
            }
        );
        let col_expr = parse_expr_str("date").unwrap();
        assert_eq!(col_expr, Expr::Column("date".into()));

        // Parenthesized expression after interval + operator is unaffected
        let paren_expr = parse_expr_str("(DATE '1994-01-01' + INTERVAL '1' YEAR)").unwrap();
        assert!(matches!(
            paren_expr,
            Expr::Binary {
                op: BinOp::Add,
                ..
            }
        ));
    }

    #[test]
    fn parse_ansi_substring_from_for_and_comma_form() {
        let e1 = parse_expr_str("SUBSTRING(c_phone FROM 1 FOR 2)").unwrap();
        assert_eq!(
            e1,
            Expr::Function {
                name: "SUBSTRING".into(),
                args: vec![
                    Expr::Column("c_phone".into()),
                    Expr::Literal(Literal::Int(1)),
                    Expr::Literal(Literal::Int(2)),
                ],
            }
        );

        let e2 = parse_expr_str("substr(c_phone from 3)").unwrap();
        assert_eq!(
            e2,
            Expr::Function {
                name: "SUBSTRING".into(),
                args: vec![
                    Expr::Column("c_phone".into()),
                    Expr::Literal(Literal::Int(3)),
                ],
            }
        );

        // Comma-separated form must fall through unchanged.
        let e3 = parse_expr_str("SUBSTRING(c_phone, 1, 2)").unwrap();
        assert_eq!(
            e3,
            Expr::Function {
                name: "SUBSTRING".into(),
                args: vec![
                    Expr::Column("c_phone".into()),
                    Expr::Literal(Literal::Int(1)),
                    Expr::Literal(Literal::Int(2)),
                ],
            }
        );
    }

    #[test]
    fn parse_create_view_with_column_list() {
        let stmt = parse_query(
            "CREATE VIEW revenue0 (supplier_no, total_revenue) AS \
             SELECT l_suppkey, sum(l_extendedprice * (1 - l_discount)) \
             FROM lineitem \
             WHERE l_shipdate >= date '1996-01-01' \
               AND l_shipdate < date '1996-01-01' + interval '3' month \
             GROUP BY l_suppkey",
        )
        .unwrap();
        let Statement::CreateView {
            name,
            or_replace,
            if_not_exists,
            columns,
            query_sql,
        } = stmt
        else {
            panic!("expected CreateView");
        };
        assert_eq!(name, "revenue0");
        assert!(!or_replace);
        assert!(!if_not_exists);
        assert_eq!(
            columns,
            vec!["supplier_no".to_string(), "total_revenue".to_string()]
        );
        assert!(query_sql.starts_with("SELECT l_suppkey"));

        // Plain CREATE VIEW without column list still works with empty `columns`
        let plain = parse_query("CREATE OR REPLACE VIEW IF NOT EXISTS db.v1 ON CLUSTER c1 (a, b) AS SELECT 1, 2")
            .unwrap();
        let Statement::CreateView {
            name,
            or_replace,
            if_not_exists,
            columns,
            ..
        } = plain
        else {
            panic!("expected CreateView");
        };
        assert_eq!(name, "db.v1");
        assert!(or_replace);
        assert!(if_not_exists);
        assert_eq!(columns, vec!["a".to_string(), "b".to_string()]);

        // Empty column list must fail cleanly
        assert!(parse_query("CREATE VIEW bad_v () AS SELECT 1").is_err());
    }

    #[test]
    fn parse_derived_table_column_aliases_and_using_safety() {
        let stmt = parse_query(
            "SELECT c_count, count(*) AS custdist \
             FROM ( \
                 SELECT c_custkey, count(o_orderkey) \
                 FROM customer LEFT OUTER JOIN orders ON c_custkey = o_custkey \
                   AND o_comment NOT LIKE '%special%requests%' \
                 GROUP BY c_custkey \
             ) AS c_orders (c_custkey, c_count) \
             GROUP BY c_count \
             ORDER BY custdist DESC, c_count DESC",
        )
        .unwrap();
        let Statement::Select(sel) = stmt else {
            panic!("expected Select");
        };
        assert!(matches!(sel.from, TableRef::Subquery(_)));
        assert_eq!(sel.from_alias.as_deref(), Some("c_orders"));
        assert_eq!(
            sel.from_column_aliases,
            vec!["c_custkey".to_string(), "c_count".to_string()]
        );

        // JOIN ... USING (...) must remain unaffected
        let using_stmt = parse_query("SELECT * FROM a JOIN b AS b1 USING (id, tenant_id)").unwrap();
        let Statement::Select(usel) = using_stmt else {
            panic!("expected Select");
        };
        assert_eq!(usel.joins.len(), 1);
        assert_eq!(usel.joins[0].alias.as_deref(), Some("b1"));
        assert!(usel.joins[0].column_aliases.is_empty());
        assert_eq!(
            usel.joins[0].using_cols,
            vec!["id".to_string(), "tenant_id".to_string()]
        );
    }

    #[test]
    fn parse_all_22_official_tpch_queries() {
        let tpch_queries: &[(&str, &str)] = &[
            (
                "Q01",
                "SELECT l_returnflag, l_linestatus, sum(l_quantity) AS sum_qty, \
                 sum(l_extendedprice) AS sum_base_price, \
                 sum(l_extendedprice * (1 - l_discount)) AS sum_disc_price, \
                 sum(l_extendedprice * (1 - l_discount) * (1 + l_tax)) AS sum_charge, \
                 avg(l_quantity) AS avg_qty, avg(l_extendedprice) AS avg_price, \
                 avg(l_discount) AS avg_disc, count(*) AS count_order \
                 FROM lineitem \
                 WHERE l_shipdate <= date '1998-12-01' - interval '90' day (3) \
                 GROUP BY l_returnflag, l_linestatus \
                 ORDER BY l_returnflag, l_linestatus",
            ),
            (
                "Q02",
                "SELECT s_acctbal, s_name, n_name, p_partkey, p_mfgr, s_address, s_phone, s_comment \
                 FROM part, supplier, partsupp, nation, region \
                 WHERE p_partkey = ps_partkey AND s_suppkey = ps_suppkey AND p_size = 15 \
                   AND p_type LIKE '%BRASS' AND s_nationkey = n_nationkey \
                   AND n_regionkey = r_regionkey AND r_name = 'EUROPE' \
                   AND ps_supplycost = ( \
                       SELECT min(ps_supplycost) \
                       FROM partsupp, supplier, nation, region \
                       WHERE p_partkey = ps_partkey AND s_suppkey = ps_suppkey \
                         AND s_nationkey = n_nationkey AND n_regionkey = r_regionkey \
                         AND r_name = 'EUROPE' \
                   ) \
                 ORDER BY s_acctbal DESC, n_name, s_name, p_partkey LIMIT 100",
            ),
            (
                "Q03",
                "SELECT l_orderkey, sum(l_extendedprice * (1 - l_discount)) AS revenue, \
                 o_orderdate, o_shippriority \
                 FROM customer, orders, lineitem \
                 WHERE c_mktsegment = 'BUILDING' AND c_custkey = o_custkey \
                   AND l_orderkey = o_orderkey AND o_orderdate < date '1995-03-15' \
                   AND l_shipdate > date '1995-03-15' \
                 GROUP BY l_orderkey, o_orderdate, o_shippriority \
                 ORDER BY revenue DESC, o_orderdate LIMIT 10",
            ),
            (
                "Q04",
                "SELECT o_orderpriority, count(*) AS order_count \
                 FROM orders \
                 WHERE o_orderdate >= date '1993-07-01' \
                   AND o_orderdate < date '1993-07-01' + interval '3' month \
                   AND EXISTS ( \
                       SELECT * FROM lineitem \
                       WHERE l_orderkey = o_orderkey AND l_commitdate < l_receiptdate \
                   ) \
                 GROUP BY o_orderpriority ORDER BY o_orderpriority",
            ),
            (
                "Q05",
                "SELECT n_name, sum(l_extendedprice * (1 - l_discount)) AS revenue \
                 FROM customer, orders, lineitem, supplier, nation, region \
                 WHERE c_custkey = o_custkey AND l_orderkey = o_orderkey \
                   AND l_suppkey = s_suppkey AND c_nationkey = s_nationkey \
                   AND s_nationkey = n_nationkey AND n_regionkey = r_regionkey \
                   AND r_name = 'ASIA' AND o_orderdate >= date '1994-01-01' \
                   AND o_orderdate < date '1994-01-01' + interval '1' year \
                 GROUP BY n_name ORDER BY revenue DESC",
            ),
            (
                "Q06",
                "SELECT sum(l_extendedprice * l_discount) AS revenue \
                 FROM lineitem \
                 WHERE l_shipdate >= date '1994-01-01' \
                   AND l_shipdate < date '1994-01-01' + interval '1' year \
                   AND l_discount BETWEEN 0.06 - 0.01 AND 0.06 + 0.01 \
                   AND l_quantity < 24",
            ),
            (
                "Q07",
                "SELECT supp_nation, cust_nation, l_year, sum(volume) AS revenue \
                 FROM ( \
                     SELECT n1.n_name AS supp_nation, n2.n_name AS cust_nation, \
                            extract(year FROM l_shipdate) AS l_year, \
                            l_extendedprice * (1 - l_discount) AS volume \
                     FROM supplier, lineitem, orders, customer, nation n1, nation n2 \
                     WHERE s_suppkey = l_suppkey AND o_orderkey = l_orderkey \
                       AND c_custkey = o_custkey AND s_nationkey = n1.n_nationkey \
                       AND c_nationkey = n2.n_nationkey \
                       AND ((n1.n_name = 'FRANCE' AND n2.n_name = 'GERMANY') \
                            OR (n1.n_name = 'GERMANY' AND n2.n_name = 'FRANCE')) \
                       AND l_shipdate BETWEEN date '1995-01-01' AND date '1996-12-31' \
                 ) AS shipping \
                 GROUP BY supp_nation, cust_nation, l_year \
                 ORDER BY supp_nation, cust_nation, l_year",
            ),
            (
                "Q08",
                "SELECT o_year, \
                 sum(CASE WHEN nation = 'BRAZIL' THEN volume ELSE 0 END) / sum(volume) AS mkt_share \
                 FROM ( \
                     SELECT extract(year FROM o_orderdate) AS o_year, \
                            l_extendedprice * (1 - l_discount) AS volume, \
                            n2.n_name AS nation \
                     FROM part, supplier, lineitem, orders, customer, nation n1, nation n2, region \
                     WHERE p_partkey = l_partkey AND s_suppkey = l_suppkey \
                       AND l_orderkey = o_orderkey AND o_custkey = c_custkey \
                       AND c_nationkey = n1.n_nationkey AND n1.n_regionkey = r_regionkey \
                       AND r_name = 'AMERICA' AND s_nationkey = n2.n_nationkey \
                       AND o_orderdate BETWEEN date '1995-01-01' AND date '1996-12-31' \
                       AND p_type = 'ECONOMY ANODIZED STEEL' \
                 ) AS all_nations \
                 GROUP BY o_year ORDER BY o_year",
            ),
            (
                "Q09",
                "SELECT nation, o_year, sum(amount) AS sum_profit \
                 FROM ( \
                     SELECT n_name AS nation, extract(year FROM o_orderdate) AS o_year, \
                            l_extendedprice * (1 - l_discount) - ps_supplycost * l_quantity AS amount \
                     FROM part, supplier, lineitem, partsupp, orders, nation \
                     WHERE s_suppkey = l_suppkey AND ps_suppkey = l_suppkey \
                       AND ps_partkey = l_partkey AND p_partkey = l_partkey \
                       AND o_orderkey = l_orderkey AND s_nationkey = n_nationkey \
                       AND p_name LIKE '%green%' \
                 ) AS profit \
                 GROUP BY nation, o_year ORDER BY nation, o_year DESC",
            ),
            (
                "Q10",
                "SELECT c_custkey, c_name, sum(l_extendedprice * (1 - l_discount)) AS revenue, \
                 c_acctbal, n_name, c_address, c_phone, c_comment \
                 FROM customer, orders, lineitem, nation \
                 WHERE c_custkey = o_custkey AND l_orderkey = o_orderkey \
                   AND o_orderdate >= date '1993-10-01' \
                   AND o_orderdate < date '1993-10-01' + interval '3' month \
                   AND l_returnflag = 'R' AND c_nationkey = n_nationkey \
                 GROUP BY c_custkey, c_name, c_acctbal, c_phone, n_name, c_address, c_comment \
                 ORDER BY revenue DESC LIMIT 20",
            ),
            (
                "Q11",
                "SELECT ps_partkey, sum(ps_supplycost * ps_availqty) AS value \
                 FROM partsupp, supplier, nation \
                 WHERE ps_suppkey = s_suppkey AND s_nationkey = n_nationkey \
                   AND n_name = 'GERMANY' \
                 GROUP BY ps_partkey \
                 HAVING sum(ps_supplycost * ps_availqty) > ( \
                     SELECT sum(ps_supplycost * ps_availqty) * 0.0001 \
                     FROM partsupp, supplier, nation \
                     WHERE ps_suppkey = s_suppkey AND s_nationkey = n_nationkey \
                       AND n_name = 'GERMANY' \
                 ) \
                 ORDER BY value DESC",
            ),
            (
                "Q12",
                "SELECT l_shipmode, \
                 sum(CASE WHEN o_orderpriority = '1-URGENT' OR o_orderpriority = '2-HIGH' THEN 1 ELSE 0 END) AS high_line_count, \
                 sum(CASE WHEN o_orderpriority <> '1-URGENT' AND o_orderpriority <> '2-HIGH' THEN 1 ELSE 0 END) AS low_line_count \
                 FROM orders, lineitem \
                 WHERE o_orderkey = l_orderkey AND l_shipmode IN ('MAIL', 'SHIP') \
                   AND l_commitdate < l_receiptdate AND l_shipdate < l_commitdate \
                   AND l_receiptdate >= date '1994-01-01' \
                   AND l_receiptdate < date '1994-01-01' + interval '1' year \
                 GROUP BY l_shipmode ORDER BY l_shipmode",
            ),
            (
                "Q13",
                "SELECT c_count, count(*) AS custdist \
                 FROM ( \
                     SELECT c_custkey, count(o_orderkey) \
                     FROM customer LEFT OUTER JOIN orders ON c_custkey = o_custkey \
                       AND o_comment NOT LIKE '%special%requests%' \
                     GROUP BY c_custkey \
                 ) AS c_orders (c_custkey, c_count) \
                 GROUP BY c_count ORDER BY custdist DESC, c_count DESC",
            ),
            (
                "Q14",
                "SELECT 100.00 * sum(CASE WHEN p_type LIKE 'PROMO%' \
                 THEN l_extendedprice * (1 - l_discount) ELSE 0 END) \
                 / sum(l_extendedprice * (1 - l_discount)) AS promo_revenue \
                 FROM lineitem, part \
                 WHERE l_partkey = p_partkey \
                   AND l_shipdate >= date '1995-09-01' \
                   AND l_shipdate < date '1995-09-01' + interval '1' month",
            ),
            (
                "Q15_create_view",
                "CREATE VIEW revenue0 (supplier_no, total_revenue) AS \
                 SELECT l_suppkey, sum(l_extendedprice * (1 - l_discount)) \
                 FROM lineitem \
                 WHERE l_shipdate >= date '1996-01-01' \
                   AND l_shipdate < date '1996-01-01' + interval '3' month \
                 GROUP BY l_suppkey",
            ),
            (
                "Q15_select",
                "SELECT s_suppkey, s_name, s_address, s_phone, total_revenue \
                 FROM supplier, revenue0 \
                 WHERE s_suppkey = supplier_no \
                   AND total_revenue = (SELECT max(total_revenue) FROM revenue0) \
                 ORDER BY s_suppkey",
            ),
            ("Q15_drop_view", "DROP VIEW revenue0"),
            (
                "Q16",
                "SELECT p_brand, p_type, p_size, count(DISTINCT ps_suppkey) AS supplier_cnt \
                 FROM partsupp, part \
                 WHERE p_partkey = ps_partkey AND p_brand <> 'Brand#45' \
                   AND p_type NOT LIKE 'MEDIUM POLISHED%' \
                   AND p_size IN (49, 14, 23, 45, 19, 3, 36, 9) \
                   AND ps_suppkey NOT IN ( \
                       SELECT s_suppkey FROM supplier WHERE s_comment LIKE '%Customer%Complaints%' \
                   ) \
                 GROUP BY p_brand, p_type, p_size \
                 ORDER BY supplier_cnt DESC, p_brand, p_type, p_size",
            ),
            (
                "Q17",
                "SELECT sum(l_extendedprice) / 7.0 AS avg_yearly \
                 FROM lineitem, part \
                 WHERE p_partkey = l_partkey AND p_brand = 'Brand#23' \
                   AND p_container = 'MED BOX' \
                   AND l_quantity < (SELECT 0.2 * avg(l_quantity) FROM lineitem WHERE l_partkey = p_partkey)",
            ),
            (
                "Q18",
                "SELECT c_name, c_custkey, o_orderkey, o_orderdate, o_totalprice, sum(l_quantity) \
                 FROM customer, orders, lineitem \
                 WHERE o_orderkey IN ( \
                     SELECT l_orderkey FROM lineitem GROUP BY l_orderkey HAVING sum(l_quantity) > 300 \
                 ) AND c_custkey = o_custkey AND o_orderkey = l_orderkey \
                 GROUP BY c_name, c_custkey, o_orderkey, o_orderdate, o_totalprice \
                 ORDER BY o_totalprice DESC, o_orderdate LIMIT 100",
            ),
            (
                "Q19",
                "SELECT sum(l_extendedprice * (1 - l_discount)) AS revenue \
                 FROM lineitem, part \
                 WHERE (p_partkey = l_partkey AND p_brand = 'Brand#12' \
                        AND p_container IN ('SM CASE', 'SM BOX', 'SM PACK', 'SM PKG') \
                        AND l_quantity >= 1 AND l_quantity <= 1 + 10 \
                        AND p_size BETWEEN 1 AND 5 \
                        AND l_shipmode IN ('AIR', 'AIR REG') \
                        AND l_shipinstruct = 'DELIVER IN PERSON') \
                    OR (p_partkey = l_partkey AND p_brand = 'Brand#23' \
                        AND p_container IN ('MED BAG', 'MED BOX', 'MED PKG', 'MED PACK') \
                        AND l_quantity >= 10 AND l_quantity <= 10 + 10 \
                        AND p_size BETWEEN 1 AND 10 \
                        AND l_shipmode IN ('AIR', 'AIR REG') \
                        AND l_shipinstruct = 'DELIVER IN PERSON') \
                    OR (p_partkey = l_partkey AND p_brand = 'Brand#34' \
                        AND p_container IN ('LG CASE', 'LG BOX', 'LG PACK', 'LG PKG') \
                        AND l_quantity >= 20 AND l_quantity <= 20 + 10 \
                        AND p_size BETWEEN 1 AND 15 \
                        AND l_shipmode IN ('AIR', 'AIR REG') \
                        AND l_shipinstruct = 'DELIVER IN PERSON')",
            ),
            (
                "Q20",
                "SELECT s_name, s_address \
                 FROM supplier, nation \
                 WHERE s_suppkey IN ( \
                     SELECT ps_suppkey FROM partsupp \
                     WHERE ps_partkey IN (SELECT p_partkey FROM part WHERE p_name LIKE 'forest%') \
                       AND ps_availqty > ( \
                           SELECT 0.5 * sum(l_quantity) FROM lineitem \
                           WHERE l_partkey = ps_partkey AND l_suppkey = ps_suppkey \
                             AND l_shipdate >= date '1994-01-01' \
                             AND l_shipdate < date '1994-01-01' + interval '1' year \
                       ) \
                 ) AND s_nationkey = n_nationkey AND n_name = 'CANADA' \
                 ORDER BY s_name",
            ),
            (
                "Q21",
                "SELECT s_name, count(*) AS numwait \
                 FROM supplier, lineitem l1, orders, nation \
                 WHERE s_suppkey = l1.l_suppkey AND o_orderkey = l1.l_orderkey \
                   AND o_orderstatus = 'F' AND l1.l_receiptdate > l1.l_commitdate \
                   AND EXISTS ( \
                       SELECT * FROM lineitem l2 \
                       WHERE l2.l_orderkey = l1.l_orderkey AND l2.l_suppkey <> l1.l_suppkey \
                   ) \
                   AND NOT EXISTS ( \
                       SELECT * FROM lineitem l3 \
                       WHERE l3.l_orderkey = l1.l_orderkey AND l3.l_suppkey <> l1.l_suppkey \
                         AND l3.l_receiptdate > l3.l_commitdate \
                   ) \
                   AND s_nationkey = n_nationkey AND n_name = 'SAUDI ARABIA' \
                 GROUP BY s_name ORDER BY numwait DESC, s_name LIMIT 100",
            ),
            (
                "Q22",
                "SELECT cntrycode, count(*) AS numcust, sum(c_acctbal) AS totacctbal \
                 FROM ( \
                     SELECT substring(c_phone FROM 1 FOR 2) AS cntrycode, c_acctbal \
                     FROM customer \
                     WHERE substring(c_phone FROM 1 FOR 2) IN ('13', '31', '23', '29', '30', '18', '17') \
                       AND c_acctbal > ( \
                           SELECT avg(c_acctbal) FROM customer \
                           WHERE c_acctbal > 0.00 \
                             AND substring(c_phone FROM 1 FOR 2) IN ('13', '31', '23', '29', '30', '18', '17') \
                       ) \
                       AND NOT EXISTS (SELECT * FROM orders WHERE o_custkey = c_custkey) \
                 ) AS custsale \
                 GROUP BY cntrycode ORDER BY cntrycode",
            ),
        ];

        for (label, sql) in tpch_queries {
            parse_query(sql).unwrap_or_else(|e| panic!("TPC-H {label} failed to parse: {e}"));
        }
    }

    #[test]
    fn quoted_keyword_identifiers_parse_across_all_clauses() {
        // Covers all 35 `is_clause_keyword` entries plus common SQL reserved keywords.
        let keywords = [
            // All 35 `is_clause_keyword` entries:
            "from",
            "final",
            "prewhere",
            "where",
            "group",
            "having",
            "order",
            "limit",
            "offset",
            "settings",
            "by",
            "and",
            "or",
            "when",
            "then",
            "else",
            "end",
            "join",
            "inner",
            "left",
            "right",
            "full",
            "cross",
            "outer",
            "on",
            "using",
            "union",
            "intersect",
            "except",
            "sample",
            "with",
            "set",
            "into",
            "values",
            "over",
            // Additional reserved / special-form keywords:
            "select",
            "as",
            "table",
            "index",
            "key",
            "default",
            "null",
            "true",
            "false",
            "not",
            "in",
            "is",
            "case",
            "distinct",
            "desc",
            "asc",
            "primary",
            "constraint",
        ];

        // Double quotes remain string literals (v1.12.0 contract).
        let Statement::Select(dq_sel) = parse_query("SELECT \"order\" FROM t").unwrap() else {
            panic!("expected Select for double-quoted literal");
        };
        assert!(matches!(
            &dq_sel.projections[0],
            SelectItem::Expr {
                expr: Expr::Literal(Literal::Str(s)),
                alias: None,
            } if s == "order"
        ));

        let quote = '`';
        let q = |kw: &str| format!("{quote}{kw}{quote}");
        for kw in keywords {
            let col = q(kw);
            let sql = format!(
                "SELECT {col}, t.{col}, {t}.{col}, {col} - 1 AS {col} \
                 FROM t AS {t} \
                 WHERE {col} = 1 \
                 GROUP BY {col} \
                 HAVING COUNT({col}) >= 1 \
                 ORDER BY {col} DESC \
                 LIMIT 1 BY {col} \
                 LIMIT 5",
                t = q("select"),
            );
            let stmt = parse_query(&sql)
                .unwrap_or_else(|e| panic!("failed for {quote}{kw}{quote}: {e}\nSQL: {sql}"));
            let Statement::Select(sel) = stmt else {
                panic!("expected Select for {col}");
            };
            assert_eq!(sel.projections.len(), 4, "projections for {col}");
            match &sel.projections[0] {
                SelectItem::Expr {
                    expr: Expr::Column(c),
                    alias: None,
                } => assert_eq!(c, kw, "quoted {col} must parse as Column, not literal/keyword"),
                other => panic!("expected Column({kw}) for {col}, got {other:?}"),
            }
            match &sel.projections[1] {
                SelectItem::Expr {
                    expr: Expr::Column(c),
                    alias: None,
                } => assert_eq!(c, &format!("t.{kw}")),
                other => panic!("expected Column(t.{kw}), got {other:?}"),
            }
            match &sel.projections[2] {
                SelectItem::Expr {
                    expr: Expr::Column(c),
                    alias: None,
                } => assert_eq!(c, &format!("select.{kw}")),
                other => panic!("expected Column(select.{kw}), got {other:?}"),
            }
            assert_eq!(sel.group_by, vec![kw.to_string()]);
            assert_eq!(sel.order_by.len(), 1);
            assert_eq!(sel.order_by[0].column, kw);
            assert!(sel.order_by[0].desc);

            // Implicit quoted keyword aliases (without AS) for column and table positions.
            let alias_sql = format!("SELECT 1 {col} FROM t {col}");
            let Statement::Select(alias_sel) = parse_query(&alias_sql)
                .unwrap_or_else(|e| panic!("implicit alias failed for {col}: {e}\nSQL: {alias_sql}"))
            else {
                panic!("expected Select for {alias_sql}");
            };
            assert!(matches!(
                &alias_sel.projections[0],
                SelectItem::Expr {
                    alias: Some(a),
                    ..
                } if a == kw
            ));
            assert_eq!(alias_sel.from_alias.as_deref(), Some(kw));
        }

        // Implicit quoted keyword aliases (without AS) and qualified wildcards
        let sql_alias = format!(
            "SELECT 1 {o}, t.* FROM t {g}",
            o = q("order"),
            g = q("group")
        );
        let Statement::Select(sel) = parse_query(&sql_alias).unwrap() else {
            panic!("expected Select");
        };
        assert!(matches!(
            &sel.projections[0],
            SelectItem::Expr {
                alias: Some(a),
                ..
            } if a == "order"
        ));
        assert_eq!(sel.from_alias.as_deref(), Some("group"));

        let sql_qstar = format!("SELECT {o}.* FROM t AS {o}", o = q("order"));
        parse_query(&sql_qstar).unwrap();

        // DDL & DML: CREATE TABLE, INSERT, UPDATE, ALTER TABLE
        let ddl = format!(
            "CREATE TABLE {tbl} ({o} Int64, {g} String, {f} Int64, {idx} Int64, {pri} String, {con} String) \
             ENGINE = MergeTree ORDER BY ({o}, {g})",
            tbl = q("select"),
            o = q("order"),
            g = q("group"),
            f = q("from"),
            idx = q("index"),
            pri = q("primary"),
            con = q("constraint"),
        );
        parse_query(&ddl).unwrap_or_else(|e| panic!("DDL failed for {quote}: {e}"));

        let ins = format!(
            "INSERT INTO {tbl} ({o}, {g}, {f}) VALUES (1, 'a', 10)",
            tbl = q("select"),
            o = q("order"),
            g = q("group"),
            f = q("from"),
        );
        parse_query(&ins).unwrap_or_else(|e| panic!("INSERT failed for {quote}: {e}"));

        let upd = format!(
            "UPDATE {tbl} SET {o} = 2, {g} = 'b' WHERE {f} = 10",
            tbl = q("select"),
            o = q("order"),
            g = q("group"),
            f = q("from"),
        );
        parse_query(&upd).unwrap_or_else(|e| panic!("UPDATE failed for {quote}: {e}"));

        let alt = format!(
            "ALTER TABLE {tbl} ADD COLUMN {h} Int64, RENAME COLUMN {h} TO {l}, UPDATE {o} = 3 WHERE {g} = 'b', DROP COLUMN {l}",
            tbl = q("select"),
            h = q("having"),
            l = q("limit"),
            o = q("order"),
            g = q("group"),
        );
        parse_query(&alt).unwrap_or_else(|e| panic!("ALTER failed for {quote}: {e}"));

        // Unquoted clause keyword in SELECT projection list must still be rejected.
        assert!(parse_query("SELECT from FROM t").is_err());
        assert!(parse_query("SELECT order FROM t").is_err());
    }

    #[test]
    fn backtick_parser_semantics_follow_apply_level() {
        use crate::cluster::apply_level::{ApplyLevelScope, LEVEL_BACKTICK_QUOTED_IDENT};

        fn assert_dev_semantics() {
            let Statement::Select(sel) = parse_query(
                "SELECT `true`, `false`, `null`, `case` WHEN 1 = 1 THEN 1 END, \
                 `array`[1, 2], `date` '2024-01-01', `timestamp` '2024-01-01 00:00:00', \
                 `interval` 5 DAY FROM t",
            )
            .unwrap() else {
                panic!("expected Select");
            };
            assert!(matches!(
                &sel.projections[0],
                SelectItem::Expr {
                    expr: Expr::Literal(Literal::Bool(true)),
                    ..
                }
            ));
            assert!(matches!(
                &sel.projections[1],
                SelectItem::Expr {
                    expr: Expr::Literal(Literal::Bool(false)),
                    ..
                }
            ));
            assert!(matches!(
                &sel.projections[2],
                SelectItem::Expr {
                    expr: Expr::Literal(Literal::Null),
                    ..
                }
            ));
            assert!(matches!(
                &sel.projections[3],
                SelectItem::Expr {
                    expr: Expr::Case { .. },
                    ..
                }
            ));
            assert!(matches!(
                &sel.projections[4],
                SelectItem::Expr {
                    expr: Expr::Function { name, .. },
                    ..
                } if name == "ARRAY"
            ));
            assert!(matches!(
                &sel.projections[5],
                SelectItem::Expr {
                    expr: Expr::Function { name, .. },
                    ..
                } if name == "DATE_LIT"
            ));
            assert!(matches!(
                &sel.projections[6],
                SelectItem::Expr {
                    expr: Expr::Function { name, .. },
                    ..
                } if name == "TIMESTAMP_LIT"
            ));
            assert!(matches!(
                &sel.projections[7],
                SelectItem::Expr {
                    expr: Expr::Function { name, .. },
                    ..
                } if name == "INTERVAL"
            ));

            let sel_err = parse_query("SELECT `order` FROM t").unwrap_err().to_string();
            assert!(
                sel_err.contains("found keyword 'order'"),
                "expected projection keyword error at level 1/unstamped, got: {sel_err}"
            );
            let view_err = parse_query("CREATE VIEW v AS SELECT `group` FROM t")
                .unwrap_err()
                .to_string();
            assert!(
                view_err.contains("found keyword 'group'"),
                "expected view projection keyword error at level 1/unstamped, got: {view_err}"
            );

            let Statement::CreateMaterializedView { name, .. } =
                parse_query("CREATE MATERIALIZED VIEW `mv` AS SELECT 1 FROM t").unwrap()
            else {
                panic!("expected CreateMaterializedView");
            };
            assert_eq!(name, "`mv`");

            let Statement::PrepareStmt { name, .. } =
                parse_query("PREPARE `p` AS SELECT 1").unwrap()
            else {
                panic!("expected PrepareStmt");
            };
            assert_eq!(name, "`p`");

            let Statement::CreateCustomTable {
                engine: ClickHouseTableEngineSpec::SummingMergeTree { cols },
                ..
            } = parse_query(
                "CREATE TABLE t (a Int64) ENGINE = SummingMergeTree((`a`)) ORDER BY a",
            )
            .unwrap()
            else {
                panic!("expected CreateCustomTable SummingMergeTree");
            };
            // The lexer strips backticks on both dev (Ident) and level 2 (QuotedIdent).
            assert_eq!(cols, vec!["a".to_string()]);
        }

        fn assert_level2_semantics() {
            let Statement::Select(sel) = parse_query(
                "SELECT `true`, `false`, `null`, `case`, `array`, `date`, `timestamp`, `interval` FROM t",
            )
            .unwrap() else {
                panic!("expected Select");
            };
            for (idx, kw) in [
                "true",
                "false",
                "null",
                "case",
                "array",
                "date",
                "timestamp",
                "interval",
            ]
            .into_iter()
            .enumerate()
            {
                assert!(matches!(
                    &sel.projections[idx],
                    SelectItem::Expr {
                        expr: Expr::Column(c),
                        alias: None,
                    } if c == kw
                ));
            }

            assert!(parse_query("SELECT `order` FROM t").is_ok());
            assert!(parse_query("CREATE VIEW v AS SELECT `group` FROM t").is_ok());

            let Statement::CreateMaterializedView { name, .. } =
                parse_query("CREATE MATERIALIZED VIEW `mv` AS SELECT 1 FROM t").unwrap()
            else {
                panic!("expected CreateMaterializedView");
            };
            assert_eq!(name, "mv");

            let Statement::PrepareStmt { name, .. } =
                parse_query("PREPARE `p` AS SELECT 1").unwrap()
            else {
                panic!("expected PrepareStmt");
            };
            assert_eq!(name, "p");

            let Statement::CreateCustomTable {
                engine: ClickHouseTableEngineSpec::SummingMergeTree { cols },
                ..
            } = parse_query(
                "CREATE TABLE t (a Int64) ENGINE = SummingMergeTree((`a`)) ORDER BY a",
            )
            .unwrap()
            else {
                panic!("expected CreateCustomTable SummingMergeTree");
            };
            assert_eq!(cols, vec!["a".to_string()]);
        }

        // Outside Multi-Raft: level 2 semantics.
        assert_level2_semantics();

        // Inside Multi-Raft: unstamped and level 1 match dev; level 2 uses QuotedIdent.
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 1, || {
            assert_dev_semantics();
            {
                let _lvl1 = ApplyLevelScope::enter(LEVEL_BACKTICK_QUOTED_IDENT - 1);
                assert_dev_semantics();
            }
            {
                let _lvl2 = ApplyLevelScope::enter(LEVEL_BACKTICK_QUOTED_IDENT);
                assert_level2_semantics();
            }
            assert_dev_semantics();
        });

        assert_level2_semantics();
    }
}

#[cfg(test)]
mod p1_parser_depth_tests {
    use super::*;

    #[test]
    fn p1_3_deep_additive_and_boolean_chains_rejected_gracefully_without_stack_overflow() {
        let deep_add = format!("SELECT {}", vec!["1"; 1500].join(" + "));
        let err_add = parse_query(&deep_add).unwrap_err();
        assert!(
            matches!(err_add, DbError::QueryParse(_)),
            "expected QueryParse for 1500-deep addition chain, got: {err_add:?}"
        );

        let deep_and = format!("SELECT 1 WHERE {}", vec!["true"; 1500].join(" AND "));
        let err_and = parse_query(&deep_and).unwrap_err();
        assert!(
            matches!(err_and, DbError::QueryParse(_)),
            "expected QueryParse for 1500-deep AND chain, got: {err_and:?}"
        );

        let deep_or = format!("SELECT 1 WHERE {}", vec!["false"; 1500].join(" OR "));
        let err_or = parse_query(&deep_or).unwrap_err();
        assert!(
            matches!(err_or, DbError::QueryParse(_)),
            "expected QueryParse for 1500-deep OR chain, got: {err_or:?}"
        );

        let deep_mul = format!("SELECT {}", vec!["2"; 1500].join(" * "));
        let err_mul = parse_query(&deep_mul).unwrap_err();
        assert!(
            matches!(err_mul, DbError::QueryParse(_)),
            "expected QueryParse for 1500-deep multiplication chain, got: {err_mul:?}"
        );

        // Normal depth chains (e.g. 32 terms) still parse cleanly
        let ok_add = format!("SELECT {}", vec!["1"; 32].join(" + "));
        assert!(parse_query(&ok_add).is_ok());
    }
}

#[cfg(test)]
mod branch_clause_quoted_name_tests {
    use super::*;

    fn branch_of(sql: &str) -> Option<String> {
        match parse_query(sql).unwrap_or_else(|e| panic!("{sql}: {e:?}")) {
            Statement::Select(sel) => sel.branch,
            other => panic!("{sql}: expected SELECT, got {other:?}"),
        }
    }

    /// A backtick-quoted branch name lexes as `Token::QuotedIdent` outside level-1 replicated
    /// apply; `BRANCH` must still be read as the branch clause, not as a table alias.
    #[test]
    fn backtick_quoted_branch_name_is_a_branch_clause() {
        assert_eq!(branch_of("SELECT * FROM spans BRANCH `feature`").as_deref(), Some("feature"));
        assert_eq!(branch_of("SELECT * FROM spans BRANCH 'feature'").as_deref(), Some("feature"));
        assert_eq!(branch_of("SELECT * FROM spans BRANCH feature").as_deref(), Some("feature"));
        assert_eq!(branch_of("SELECT * FROM spans").as_deref(), None);
    }
}
