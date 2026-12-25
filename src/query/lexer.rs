//! Lexer for SQL + ATQL (Agent Trajectory Query Language).

use std::cell::Cell;

use crate::error::{DbError, Result};

#[derive(Debug, Clone, PartialEq)]
pub enum Token {
    Ident(String),
    QuotedIdent(String),
    StringLit(String),
    IntLit(i64),
    UintLit(u64),
    FloatLit(f64),
    // Symbols & operators
    Comma,
    Dot,
    Star,
    Plus,
    Minus,
    Slash,
    Percent,
    Concat, // ||
    LParen,
    RParen,
    LBracket,
    RBracket,
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
    Regex,     // ~
    IRegex,    // ~*
    NotRegex,  // !~
    NotIRegex, // !~*
    Arrow,       // -> or ->>
    Colon,       // :
    DoubleColon, // ::
    Semicolon,
    Eof,
}

/// SQL string-literal & `LIKE` dialect mode (`TRA-21`).
///
/// - [`SqlDialect::Standard`]: PostgreSQL / ANSI SQL `standard_conforming_strings = on`
///   (backslash is an ordinary literal character inside plain `'...'`; only `''` escapes `'`,
///   while explicit `E'...'` decodes backslash escapes).
/// - [`SqlDialect::ClickHouse`]: ClickHouse SQL single-quoted `'...'` literals decode ClickHouse
///   backslash escapes (`\\`, `\'`, `\"`, `\n`, `\t`, `\r`, `\0`, `\b`, `\f`, `\a`, `\v`, `\e`,
///   `\xHH`) in addition to `''` doubling. As in ClickHouse, a backslash before `/`, `=`, a
///   backtick or an ASCII control character (bytes `0x00`..`0x1F`) is dropped, `\N` decodes to an
///   empty string, and every other `\c` pair (e.g. `\.`, `\_`, `\%`) is kept as literal `\c`. A
///   `\x` not followed by two hex digits is a syntax error. Note: because TrajectDB strings are
///   UTF-8, `\x80`–`\xFF` map to Unicode scalar values `U+0080`..`U+00FF` rather than raw
///   non-UTF-8 bytes (differing from ClickHouse's byte-oriented
///   `ReadHelpers::readQuotedStringInto` for high bytes). While a replicated log entry is applied
///   (and under `LegacyClickHouseEscapes`), the earlier rules apply instead: the backslash is
///   kept before `/`, `=`, a backtick, a control character and `N`, and a `\x` without two hex
///   digits stays as typed, so committed entries decode the same way on every version (`TRA-21`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SqlDialect {
    #[default]
    Standard,
    ClickHouse,
}

thread_local! {
    static LEGACY_CLICKHOUSE_ESCAPES: Cell<bool> = const { Cell::new(false) };
    /// Worker-side copy of whether backtick-quoted SQL text must keep the earlier
    /// `Token::Ident` reading (and skip backtick header trimming) while a scoped worker pool
    /// executes a task on behalf of a replicated-apply caller below
    /// [`crate::cluster::apply_level::LEVEL_BACKTICK_QUOTED_IDENT`].
    static BACKTICK_QUOTED_IDENT_LEGACY_WORKER: Cell<bool> = const { Cell::new(false) };
}

/// Scope guard: while it lives, this thread lexes ClickHouse string literals with the escape
/// rules that replicas use while applying a replicated log entry (see
/// [`SqlDialect::ClickHouse`]). The Multi-Raft leader uses it to refuse a write whose literals
/// would decode differently there.
pub(crate) struct LegacyClickHouseEscapes {
    prev: bool,
}

impl LegacyClickHouseEscapes {
    pub(crate) fn enter() -> Self {
        Self {
            prev: LEGACY_CLICKHOUSE_ESCAPES.replace(true),
        }
    }
}

impl Drop for LegacyClickHouseEscapes {
    fn drop(&mut self) {
        LEGACY_CLICKHOUSE_ESCAPES.set(self.prev);
    }
}

/// `true` when ClickHouse literals are lexed with the earlier escape rules: under
/// [`LegacyClickHouseEscapes`], or while this thread applies a replicated entry (Raft apply
/// determinism: an entry an older version committed decodes the same way on every replica).
fn legacy_clickhouse_escapes() -> bool {
    LEGACY_CLICKHOUSE_ESCAPES.get()
        || crate::engine::in_replicated_apply()
        || crate::cluster::multi_raft::current_raft_apply_entry().is_some()
}

/// `true` when backtick-quoted SQL text should lex as [`Token::QuotedIdent`] (and header
/// trimming strips backticks on `PREPARE`, `CREATE MATERIALIZED VIEW` and tuple `ENGINE(...)`
/// arguments). Outside Multi-Raft apply and at apply level
/// [`crate::cluster::apply_level::LEVEL_BACKTICK_QUOTED_IDENT`] or higher, this returns `true`.
/// Below that level during Multi-Raft apply (unstamped or level 1), on a scoped pool worker
/// acting for such a caller, or during migration replay, it returns `false` so committed entries
/// keep the earlier [`Token::Ident`] reading.
pub(crate) fn backtick_quoted_ident_enabled() -> bool {
    !BACKTICK_QUOTED_IDENT_LEGACY_WORKER.get()
        && !crate::cluster::apply_level::replicated_apply_below(
            crate::cluster::apply_level::LEVEL_BACKTICK_QUOTED_IDENT,
        )
}

/// Run `f` with this thread's worker-forwarded legacy-backtick flag set to `legacy`, restoring
/// the previous value afterwards (including on unwind).
pub(crate) fn with_backtick_quoted_ident_legacy<R>(legacy: bool, f: impl FnOnce() -> R) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            BACKTICK_QUOTED_IDENT_LEGACY_WORKER.set(self.0);
        }
    }
    let _restore = Restore(BACKTICK_QUOTED_IDENT_LEGACY_WORKER.replace(legacy));
    f()
}

/// Scan a ClickHouse quoted literal starting at byte offset `start` (`sql.as_bytes()[start] == quote`)
/// using the exact same rules as [`tokenize_query_with_dialect`] under [`SqlDialect::ClickHouse`]:
/// for single quotes `'...'`, both `\` escapes and `''` doubling are honored; for `"` and `` ` ``,
/// doubled quotes escape. Returns `(next_byte_offset, closed)`.
pub fn scan_clickhouse_quoted_literal(sql: &str, start: usize, quote: u8) -> (usize, bool) {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = start.saturating_add(1);
    while i < len {
        if quote == b'\'' && bytes[i] == b'\\' {
            i += 1;
            if i < len {
                let ch = sql[i..].chars().next().unwrap();
                i += ch.len_utf8();
            }
        } else if bytes[i] == quote {
            if bytes.get(i + 1) == Some(&quote) {
                i += 2;
            } else {
                i += 1;
                return (i, true);
            }
        } else {
            let ch = sql[i..].chars().next().unwrap();
            i += ch.len_utf8();
        }
    }
    (i, false)
}

pub fn tokenize_query(input: &str) -> Result<Vec<Token>> {
    tokenize_query_with_dialect(input, SqlDialect::Standard)
}

pub fn tokenize_query_with_dialect(input: &str, dialect: SqlDialect) -> Result<Vec<Token>> {
    tokenize_query_with_dialect_with_double_quotes(input, dialect).map(|(tokens, _)| tokens)
}

pub(crate) fn tokenize_query_with_dialect_with_double_quotes(
    input: &str,
    dialect: SqlDialect,
) -> Result<(Vec<Token>, Vec<usize>)> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut tokens = Vec::new();
    let mut double_quoted_positions = Vec::new();
    // Earlier ClickHouse escape rules while a replicated entry is applied (`TRA-21`).
    let legacy_ch = dialect == SqlDialect::ClickHouse && legacy_clickhouse_escapes();

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment --
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment /* ... */
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < len {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(DbError::QueryParse("unterminated block comment".into()));
            }
            continue;
        }
        match b {
            b',' => {
                tokens.push(Token::Comma);
                i += 1;
            }
            b'.' => {
                tokens.push(Token::Dot);
                i += 1;
            }
            b'*' => {
                tokens.push(Token::Star);
                i += 1;
            }
            b'+' => {
                tokens.push(Token::Plus);
                i += 1;
            }
            b'/' => {
                tokens.push(Token::Slash);
                i += 1;
            }
            b'%' => {
                tokens.push(Token::Percent);
                i += 1;
            }
            b'|' if i + 1 < len && bytes[i + 1] == b'|' => {
                tokens.push(Token::Concat);
                i += 2;
            }
            b'(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            b'[' => {
                tokens.push(Token::LBracket);
                i += 1;
            }
            b']' => {
                tokens.push(Token::RBracket);
                i += 1;
            }
            b';' => {
                tokens.push(Token::Semicolon);
                i += 1;
            }
            b':' if i + 1 < len && bytes[i + 1] == b':' => {
                tokens.push(Token::DoubleColon);
                i += 2;
            }
            b':' => {
                tokens.push(Token::Colon);
                i += 1;
            }
            b'=' => {
                tokens.push(Token::Eq);
                i += 1;
            }
            b'!' if i + 1 < len && bytes[i + 1] == b'=' => {
                tokens.push(Token::Neq);
                i += 2;
            }
            b'!' if i + 2 < len && bytes[i + 1] == b'~' && bytes[i + 2] == b'*' => {
                tokens.push(Token::NotIRegex);
                i += 3;
            }
            b'!' if i + 1 < len && bytes[i + 1] == b'~' => {
                tokens.push(Token::NotRegex);
                i += 2;
            }
            b'~' if i + 1 < len && bytes[i + 1] == b'*' => {
                tokens.push(Token::IRegex);
                i += 2;
            }
            b'~' => {
                tokens.push(Token::Regex);
                i += 1;
            }
            b'<' => {
                if i + 1 < len && bytes[i + 1] == b'=' {
                    tokens.push(Token::Le);
                    i += 2;
                } else if i + 1 < len && bytes[i + 1] == b'>' {
                    tokens.push(Token::Neq);
                    i += 2;
                } else {
                    tokens.push(Token::Lt);
                    i += 1;
                }
            }
            b'>' => {
                if i + 1 < len && bytes[i + 1] == b'=' {
                    tokens.push(Token::Ge);
                    i += 2;
                } else {
                    tokens.push(Token::Gt);
                    i += 1;
                }
            }
            b'-' if i + 2 < len && bytes[i + 1] == b'>' && bytes[i + 2] == b'>' => {
                tokens.push(Token::Arrow);
                i += 3;
            }
            b'-' if i + 1 < len && bytes[i + 1] == b'>' => {
                tokens.push(Token::Arrow);
                i += 2;
            }
            b'-' => {
                let prev_is_val = matches!(
                    tokens.last(),
                    Some(
                        Token::Ident(_)
                            | Token::QuotedIdent(_)
                            | Token::IntLit(_)
                            | Token::UintLit(_)
                            | Token::FloatLit(_)
                            | Token::StringLit(_)
                            | Token::RParen
                            | Token::RBracket
                    )
                );
                if !prev_is_val && i + 1 < len && bytes[i + 1].is_ascii_digit() {
                    let start = i;
                    i += 1;
                    let mut is_float = false;
                    let mut has_dot = false;
                    let mut has_exp = false;
                    while i < len {
                        if bytes[i].is_ascii_digit() {
                            i += 1;
                        } else if bytes[i] == b'.'
                            && !has_dot
                            && !has_exp
                            && i + 1 < len
                            && bytes[i + 1].is_ascii_digit()
                        {
                            has_dot = true;
                            is_float = true;
                            i += 1;
                        } else if (bytes[i] == b'e' || bytes[i] == b'E')
                            && !has_exp
                            && ((i + 1 < len && bytes[i + 1].is_ascii_digit())
                                || (i + 2 < len
                                    && (bytes[i + 1] == b'+' || bytes[i + 1] == b'-')
                                    && bytes[i + 2].is_ascii_digit()))
                        {
                            has_exp = true;
                            is_float = true;
                            i += 1;
                            if i < len && (bytes[i] == b'+' || bytes[i] == b'-') {
                                i += 1;
                            }
                        } else {
                            break;
                        }
                    }
                    let num = &input[start..i];
                    if is_float {
                        let f = num
                            .parse::<f64>()
                            .map_err(|_| DbError::QueryParse(format!("invalid float '{num}'")))?;
                        tokens.push(Token::FloatLit(f));
                    } else {
                        let iv = num
                            .parse::<i64>()
                            .map_err(|_| DbError::QueryParse(format!("invalid integer '{num}'")))?;
                        tokens.push(Token::IntLit(iv));
                    }
                } else {
                    tokens.push(Token::Minus);
                    i += 1;
                }
            }
            // PostgreSQL E'...' / e'...' escape string literals (only these interpret backslash escapes!)
            b'E' | b'e' if i + 1 < len && bytes[i + 1] == b'\'' => {
                i += 2;
                let mut s = String::new();
                let mut closed = false;
                while i < len {
                    if bytes[i] == b'\\' && i + 1 < len {
                        i += 1;
                        match bytes[i] {
                            b'n' => {
                                s.push('\n');
                                i += 1;
                            }
                            b't' => {
                                s.push('\t');
                                i += 1;
                            }
                            b'r' => {
                                s.push('\r');
                                i += 1;
                            }
                            _ => {
                                let ch = input[i..].chars().next().unwrap();
                                s.push(ch);
                                i += ch.len_utf8();
                            }
                        }
                    } else if bytes[i] == b'\'' {
                        if i + 1 < len && bytes[i + 1] == b'\'' {
                            s.push('\'');
                            i += 2;
                        } else {
                            i += 1;
                            closed = true;
                            break;
                        }
                    } else {
                        let ch = input[i..].chars().next().unwrap();
                        s.push(ch);
                        i += ch.len_utf8();
                    }
                }
                if !closed {
                    return Err(DbError::QueryParse(
                        "unterminated escape string literal".into(),
                    ));
                }
                tokens.push(Token::StringLit(s));
            }
            // Single-quoted and double-quoted string literals:
            // - Under `SqlDialect::ClickHouse`, single-quoted `'...'` literals interpret ClickHouse
            //   backslash escapes (`\\`, `\'`, `\"`, `\n`, `\t`, `\r`, `\0`, `\b`, `\f`, `\a`,
            //   `\v`, `\e`, `\xHH`) plus `''` doubling, drop the backslash before `/`, `=`, a
            //   backtick or an ASCII control character, read `\N` as an empty string, refuse a
            //   `\x` without two hex digits, and keep any other `\c` verbatim (`\.`, `\_`, `\%`).
            //   Note: `\x80`–`\xFF` decode to Unicode scalars `U+0080`..`U+00FF` in UTF-8
            //   strings rather than raw non-UTF-8 bytes. Replicated apply keeps the earlier rules
            //   (`legacy_ch`, see `SqlDialect::ClickHouse`) (`TRA-21`).
            // - Under `SqlDialect::Standard` (PGwire, REST, default), `standard_conforming_strings = on`:
            //   backslash is an ordinary literal character and only doubled quotes (`''`/`""`) escape.
            b'\'' | b'"' => {
                let quote = b;
                let ch_bs = quote == b'\'' && dialect == SqlDialect::ClickHouse;
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < len {
                    if ch_bs && bytes[i] == b'\\' {
                        if i + 1 >= len {
                            return Err(DbError::QueryParse("unterminated string literal".into()));
                        }
                        i += 1;
                        match bytes[i] {
                            b'\\' => {
                                s.push('\\');
                                i += 1;
                            }
                            b'\'' => {
                                s.push('\'');
                                i += 1;
                            }
                            b'"' => {
                                s.push('"');
                                i += 1;
                            }
                            b'n' => {
                                s.push('\n');
                                i += 1;
                            }
                            b't' => {
                                s.push('\t');
                                i += 1;
                            }
                            b'r' => {
                                s.push('\r');
                                i += 1;
                            }
                            b'0' => {
                                s.push('\0');
                                i += 1;
                            }
                            b'b' => {
                                s.push('\x08');
                                i += 1;
                            }
                            b'f' => {
                                s.push('\x0C');
                                i += 1;
                            }
                            b'a' => {
                                s.push('\x07');
                                i += 1;
                            }
                            b'v' => {
                                s.push('\x0B');
                                i += 1;
                            }
                            b'e' => {
                                s.push('\x1B');
                                i += 1;
                            }
                            b'x' if i + 2 < len
                                && bytes[i + 1].is_ascii_hexdigit()
                                && bytes[i + 2].is_ascii_hexdigit() =>
                            {
                                let hi = (bytes[i + 1] as char).to_digit(16).unwrap();
                                let lo = (bytes[i + 2] as char).to_digit(16).unwrap();
                                s.push(((hi << 4) | lo) as u8 as char);
                                i += 3;
                            }
                            // ClickHouse reads the two bytes after `\x` as hex digits, so
                            // `'\x4'` (the closing quote taken as a digit) is a syntax error
                            // there. Any `\x` without two hex digits is refused.
                            b'x' if !legacy_ch => {
                                return Err(DbError::QueryParse(
                                    "invalid \\x escape in string literal: expected two hex digits"
                                        .into(),
                                ));
                            }
                            // ClickHouse reads `\N` (the text form of NULL) as an empty string.
                            b'N' if !legacy_ch => {
                                i += 1;
                            }
                            // ClickHouse drops the backslash before `/`, `=`, a backtick and an
                            // ASCII control character (bytes 0x00..=0x1F, e.g. a raw TAB).
                            c @ (b'/' | b'=' | b'`' | 0x00..=0x1F) if !legacy_ch => {
                                s.push(c as char);
                                i += 1;
                            }
                            _ => {
                                // ClickHouse preserves unknown `\c` verbatim (e.g. `\.`, `\_`, `\%`).
                                s.push('\\');
                                let ch = input[i..].chars().next().unwrap();
                                s.push(ch);
                                i += ch.len_utf8();
                            }
                        }
                    } else if bytes[i] == quote {
                        if i + 1 < len && bytes[i + 1] == quote {
                            s.push(quote as char);
                            i += 2;
                        } else {
                            i += 1;
                            closed = true;
                            break;
                        }
                    } else {
                        let ch = input[i..].chars().next().unwrap();
                        s.push(ch);
                        i += ch.len_utf8();
                    }
                }
                if !closed {
                    return Err(DbError::QueryParse("unterminated string literal".into()));
                }
                if quote == b'"' {
                    double_quoted_positions.push(tokens.len());
                }
                tokens.push(Token::StringLit(s));
            }
            // ClickHouse backtick-quoted identifiers (`col_name`). Doubled backticks escape.
            // Double-quoted strings remain `Token::StringLit` to preserve the v1.12.0 SQL string
            // contract. Backtick-quoted text emits `Token::QuotedIdent` outside Multi-Raft apply
            // and at `LEVEL_BACKTICK_QUOTED_IDENT` (2)+; below that level during Multi-Raft apply
            // (including scoped worker pool tasks acting for the apply thread) and migration
            // replay, it emits plain `Token::Ident` so committed entries keep earlier replay
            // semantics. Stored views/MVs are re-parsed outside apply, so stored v1.12.0 view
            // bodies containing backticked keywords such as `true`, `null`, or `case` are read as
            // column identifiers outside apply.
            b'`' => {
                let quote = b;
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < len {
                    if bytes[i] == quote {
                        if i + 1 < len && bytes[i + 1] == quote {
                            s.push(quote as char);
                            i += 2;
                        } else {
                            i += 1;
                            closed = true;
                            break;
                        }
                    } else {
                        let ch = input[i..].chars().next().unwrap();
                        s.push(ch);
                        i += ch.len_utf8();
                    }
                }
                if !closed {
                    return Err(DbError::QueryParse(
                        "unterminated backtick identifier".into(),
                    ));
                }
                if backtick_quoted_ident_enabled() {
                    tokens.push(Token::QuotedIdent(s));
                } else {
                    tokens.push(Token::Ident(s));
                }
            }
            b'0'..=b'9' => {
                let start = i;
                let mut is_float = false;
                while i < len {
                    if bytes[i].is_ascii_digit() {
                        i += 1;
                    } else if bytes[i] == b'.'
                        && !is_float
                        && i + 1 < len
                        && bytes[i + 1].is_ascii_digit()
                    {
                        is_float = true;
                        i += 1;
                    } else if (bytes[i] == b'e' || bytes[i] == b'E')
                        && ((i + 1 < len && bytes[i + 1].is_ascii_digit())
                            || (i + 2 < len
                                && (bytes[i + 1] == b'+' || bytes[i + 1] == b'-')
                                && bytes[i + 2].is_ascii_digit()))
                    {
                        is_float = true;
                        i += 1;
                        if i < len && (bytes[i] == b'+' || bytes[i] == b'-') {
                            i += 1;
                        }
                    } else {
                        break;
                    }
                }
                let num = &input[start..i];
                if is_float {
                    let f = num
                        .parse::<f64>()
                        .map_err(|_| DbError::QueryParse(format!("invalid float '{num}'")))?;
                    tokens.push(Token::FloatLit(f));
                } else {
                    if let Ok(iv) = num.parse::<i64>() {
                        tokens.push(Token::IntLit(iv));
                    } else {
                        #[cfg(feature = "full")]
                        let allow_uint =
                            !crate::cluster::apply_level::legacy_uint64_literals_and_json_active();
                        #[cfg(not(feature = "full"))]
                        let allow_uint = true;
                        if allow_uint && let Ok(uv) = num.parse::<u64>() {
                            tokens.push(Token::UintLit(uv));
                        } else {
                            return Err(DbError::QueryParse(format!("invalid integer '{num}'")));
                        }
                    }
                }
            }
            c if c.is_ascii_alphabetic()
                || c == b'_'
                || (c == b'$' && matches!(tokens.last(), Some(Token::Dot))) =>
            {
                let start = i;
                i += 1;
                while i < len
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
                {
                    i += 1;
                }
                tokens.push(Token::Ident(input[start..i].to_string()));
            }
            other => {
                return Err(DbError::QueryParse(format!(
                    "unexpected character '{}' at offset {i}",
                    other as char
                )));
            }
        }
    }
    tokens.push(Token::Eof);
    Ok((tokens, double_quoted_positions))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first token of `sql` lexed as ClickHouse SQL, which must be a string literal.
    fn ch_literal(sql: &str) -> Result<String> {
        let tokens = tokenize_query_with_dialect(sql, SqlDialect::ClickHouse)?;
        match tokens.into_iter().next() {
            Some(Token::StringLit(s)) => Ok(s),
            other => panic!("`{sql}`: expected a string literal, got {other:?}"),
        }
    }

    /// TRA-21: the escapes a real ClickHouse 24.8 server decodes unlike a kept `\c` pair: `\/`,
    /// `\=` and backslash-backtick give the bare character, a backslash before TAB (or any other
    /// ASCII control character) gives that character, `\N` gives an empty string, and a `\x`
    /// without two hex digits is a syntax error. Every other pair keeps its backslash.
    #[test]
    fn tra21_clickhouse_escapes_decode_like_clickhouse() {
        for (sql, want) in [
            (r"'\/'", "/"),
            (r"'\='", "="),
            ("'\\`'", "`"),
            ("'\\\t'", "\t"),
            ("'a\\\u{1}b'", "a\u{1}b"),
            (r"'\N'", ""),
            (r"'a\Nb'", "ab"),
            (r"'\_'", r"\_"),
            (r"'\%'", r"\%"),
            (r"'\.'", r"\."),
            (r"'\1'", r"\1"),
            (r"'\n'", "\n"),
            (r"'\x41'", "A"),
            (r"'it\'s'", "it's"),
        ] {
            assert_eq!(ch_literal(sql).unwrap(), want, "`{sql}`");
        }
        for sql in [r"'\x4'", r"'\x'", r"'\xZZ'", r"'\x4g'"] {
            let err = ch_literal(sql).expect_err(sql);
            assert!(err.to_string().contains("\\x escape"), "`{sql}`: {err}");
        }
    }

    /// TRA-21 control: Standard SQL keeps every backslash in a plain literal.
    #[test]
    fn tra21_standard_literals_keep_every_backslash() {
        for sql in [r"'\/'", r"'\N'", "'\\`'", "'\\\t'", r"'\x4'"] {
            let tokens = tokenize_query(sql).unwrap();
            assert_eq!(
                tokens[0],
                Token::StringLit(sql[1..sql.len() - 1].to_string()),
                "`{sql}`"
            );
        }
    }

    /// TRA-21: while a replicated log entry is applied, and under `LegacyClickHouseEscapes`, the
    /// earlier rules hold, so an entry an older version committed decodes the same way on every
    /// replica. Dropping the guard restores the current rules.
    #[test]
    fn tra21_replicated_apply_keeps_the_earlier_clickhouse_rules() {
        let earlier = [
            (r"'\/'", r"\/"),
            (r"'\='", r"\="),
            ("'\\`'", "\\`"),
            ("'\\\t'", "\\\t"),
            (r"'\N'", r"\N"),
            (r"'\x4'", r"\x4"),
            (r"'\x41'", "A"),
            (r"'\_'", r"\_"),
        ];
        {
            let _legacy = LegacyClickHouseEscapes::enter();
            for (sql, want) in earlier {
                assert_eq!(ch_literal(sql).unwrap(), want, "legacy guard: `{sql}`");
            }
        }
        {
            let _apply = crate::engine::ReplicatedApplyGuard::enter(0);
            for (sql, want) in earlier {
                assert_eq!(ch_literal(sql).unwrap(), want, "replicated apply: `{sql}`");
            }
        }
        assert_eq!(ch_literal(r"'\/'").unwrap(), "/");
        assert!(ch_literal(r"'\x4'").is_err());
    }

    #[test]
    fn quoted_identifiers_produce_quoted_ident_tokens() {
        let bt = tokenize_query("SELECT `order`, `group`, `a``b` - 1 FROM t").unwrap();
        assert_eq!(bt[0], Token::Ident("SELECT".into()));
        assert_eq!(bt[1], Token::QuotedIdent("order".into()));
        assert_eq!(bt[2], Token::Comma);
        assert_eq!(bt[3], Token::QuotedIdent("group".into()));
        assert_eq!(bt[4], Token::Comma);
        assert_eq!(bt[5], Token::QuotedIdent("a`b".into()));
        assert_eq!(bt[6], Token::Minus);
        assert_eq!(bt[7], Token::IntLit(1));

        let dq = tokenize_query("SELECT \"order\", \"a\"\"b\", 'lit' FROM t").unwrap();
        assert_eq!(dq[0], Token::Ident("SELECT".into()));
        assert_eq!(dq[1], Token::StringLit("order".into()));
        assert_eq!(dq[2], Token::Comma);
        assert_eq!(dq[3], Token::StringLit("a\"b".into()));
        assert_eq!(dq[4], Token::Comma);
        assert_eq!(dq[5], Token::StringLit("lit".into()));
    }

    #[test]
    fn backtick_quoted_ident_follows_apply_level() {
        use crate::cluster::apply_level::{ApplyLevelScope, LEVEL_BACKTICK_QUOTED_IDENT};

        let tok = |sql: &str| tokenize_query(sql).unwrap()[0].clone();
        // Outside Multi-Raft: backticks emit QuotedIdent.
        assert_eq!(tok("`order`"), Token::QuotedIdent("order".into()));
        assert_eq!(tok("`true`"), Token::QuotedIdent("true".into()));

        // Under ReplicatedApplyGuard (migration replay): plain Ident.
        {
            let _apply = crate::engine::ReplicatedApplyGuard::enter(0);
            assert_eq!(tok("`order`"), Token::Ident("order".into()));
            assert_eq!(tok("`true`"), Token::Ident("true".into()));
        }

        // Inside Multi-Raft: unstamped and level 1 emit plain Ident; level 2 emits QuotedIdent.
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 1, || {
            assert_eq!(tok("`order`"), Token::Ident("order".into()));
            assert_eq!(tok("`true`"), Token::Ident("true".into()));
            {
                let _lvl1 = ApplyLevelScope::enter(LEVEL_BACKTICK_QUOTED_IDENT - 1);
                assert_eq!(tok("`order`"), Token::Ident("order".into()));
                assert_eq!(tok("`true`"), Token::Ident("true".into()));
            }
            {
                let _lvl2 = ApplyLevelScope::enter(LEVEL_BACKTICK_QUOTED_IDENT);
                assert_eq!(tok("`order`"), Token::QuotedIdent("order".into()));
                assert_eq!(tok("`true`"), Token::QuotedIdent("true".into()));
            }
            assert_eq!(tok("`order`"), Token::Ident("order".into()));
        });
        assert_eq!(tok("`order`"), Token::QuotedIdent("order".into()));

        // Worker-forwarded flag keeps the earlier Ident reading without forwarding the full apply
        // context, and restores cleanly afterwards.
        with_backtick_quoted_ident_legacy(true, || {
            assert!(!crate::cluster::apply_level::replicated_apply_below(
                LEVEL_BACKTICK_QUOTED_IDENT
            ));
            assert_eq!(tok("`order`"), Token::Ident("order".into()));
            assert_eq!(tok("`true`"), Token::Ident("true".into()));
        });
        assert_eq!(tok("`order`"), Token::QuotedIdent("order".into()));
    }
}
