//! Output-format names and encoders shared by the single-node ClickHouse HTTP handler and the
//! cluster coordinator's ClickHouse HTTP front door.
//!
//! Every path that picks an output format must resolve the requested name through
//! [`canonical_clickhouse_format_name`]; a name outside the supported list is rejected with
//! ClickHouse error 73 (`UNKNOWN_FORMAT`) instead of being silently written as TabSeparated.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::codec::json::JsonValue;
use crate::server::http::HttpResponse;

/// Row-count threshold above which ClickHouse HTTP responses switch from buffered encoding to
/// bounded-chunk `Transfer-Encoding: chunked` streaming.
pub(crate) const CH_HTTP_STREAM_ROW_THRESHOLD: usize = 1024;

/// Byte-size threshold above which ClickHouse HTTP responses switch to chunked streaming even
/// when the row count is small (e.g. a few multi-megabyte text rows).
pub(crate) const CH_HTTP_STREAM_BYTE_THRESHOLD: usize = 256 * 1024;

/// Rows emitted per HTTP chunk for text/JSON formats.
const CH_HTTP_TEXT_CHUNK_ROWS: usize = 256;

/// Rows emitted per binary ClickHouse `FORMAT Native` block chunk.
const CH_HTTP_NATIVE_CHUNK_ROWS: usize = 1024;

/// Decide whether a result set should stream in bounded HTTP chunks rather than allocating a
/// single monolithic encoded response buffer.
pub(crate) fn should_stream_rows(rows: &[Vec<JsonValue>]) -> bool {
    // A replicated log entry keeps the buffered reply, so apply never reads a streamed body.
    if crate::query::executor::QueryExecutionContext::scan_budget_exempt() {
        return false;
    }
    if rows.len() > CH_HTTP_STREAM_ROW_THRESHOLD {
        return true;
    }
    let mut approx_bytes = 0usize;
    for r in rows {
        for cell in r {
            approx_bytes = approx_bytes
                .saturating_add(crate::query::spill::estimate_json_bytes(cell));
            if approx_bytes > CH_HTTP_STREAM_BYTE_THRESHOLD {
                return true;
            }
        }
    }
    false
}

/// Strip internal raw-ID attributes before public serialization.
pub(crate) fn sanitize_public_cell(v: &JsonValue) -> std::borrow::Cow<'_, JsonValue> {
    if let JsonValue::Object(map) = v
        && map
            .keys()
            .any(|k| crate::model::ids::is_internal_raw_id_attr(k))
    {
        let cleaned: BTreeMap<String, JsonValue> = map
            .iter()
            .filter(|(k, _)| !crate::model::ids::is_internal_raw_id_attr(k))
            .map(|(k, val)| (k.clone(), val.clone()))
            .collect();
        return std::borrow::Cow::Owned(JsonValue::Object(cleaned));
    }
    std::borrow::Cow::Borrowed(v)
}

/// ClickHouse `UNKNOWN_FORMAT` exception code.
pub(crate) const CH_ERR_UNKNOWN_FORMAT: i32 = 73;
/// ClickHouse `READONLY` exception code.
pub(crate) const CH_ERR_READONLY: i32 = crate::server::clickhouse_tcp::CH_ERR_READONLY;

/// Resolve a user supplied format name (case-insensitive) to its canonical spelling.
/// Returns `None` for any name that is not supported, so callers must reject it.
pub(crate) fn canonical_clickhouse_format_name(fmt: &str) -> Option<&'static str> {
    Some(match fmt.trim().to_ascii_uppercase().as_str() {
        "TABSEPARATED" | "TSV" => "TabSeparated",
        "NATIVE" => "Native",
        "JSON" => "JSON",
        "JSONCOMPACT" => "JSONCompact",
        "JSONEACHROW" | "NDJSON" => "JSONEachRow",
        "JSONSTRINGSEACHROW" => "JSONStringsEachRow",
        "JSONEACHROWWITHNAMESANDTYPES" => "JSONEachRowWithNamesAndTypes",
        "JSONCOMPACTEACHROW" => "JSONCompactEachRow",
        "JSONCOMPACTEACHROWWITHNAMES" => "JSONCompactEachRowWithNames",
        "JSONCOMPACTEACHROWWITHNAMESANDTYPES" => "JSONCompactEachRowWithNamesAndTypes",
        "CSV" => "CSV",
        "CSVWITHNAMES" => "CSVWithNames",
        "TABSEPARATEDWITHNAMES" | "TSVWITHNAMES" => "TabSeparatedWithNames",
        "TABSEPARATEDWITHNAMESANDTYPES" | "TSVWITHNAMESANDTYPES" => {
            "TabSeparatedWithNamesAndTypes"
        }
        "PRETTY" => "Pretty",
        _ => return None,
    })
}

/// ClickHouse style `UNKNOWN_FORMAT` message naming the requested format.
pub(crate) fn unknown_format_message(requested: &str) -> String {
    format!(
        "Code: {CH_ERR_UNKNOWN_FORMAT}. DB::Exception: Unknown format {}. (UNKNOWN_FORMAT)",
        requested.trim()
    )
}

/// `YYYY-MM-DD` for an integer cell in a column declared `Date` / `Date32`, as ClickHouse prints it.
fn date_text(v: &JsonValue, col_type: Option<&str>) -> Option<String> {
    col_type.and_then(|t| crate::server::clickhouse_tcp::ch_date_text_cell(v, t))
}

/// Escape a string inside a ClickHouse single-quoted literal (`'...'`) for composite text formats.
fn write_ch_quoted_str(s: &str, out: &mut String) {
    out.push('\'');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            '\x08' => out.push_str("\\b"),
            '\x0C' => out.push_str("\\f"),
            other => out.push(other),
        }
    }
    out.push('\'');
}

/// Strip `Nullable(...)` / `LowCardinality(...)` outer wrappers from a ClickHouse type name.
fn unwrap_ch_type_wrapper(mut ty: &str) -> &str {
    loop {
        let t = ty.trim();
        if let Some(inner) = t
            .strip_prefix("Nullable(")
            .or_else(|| t.strip_prefix("LowCardinality("))
            .and_then(|rest| rest.strip_suffix(')'))
        {
            ty = inner;
        } else {
            return t;
        }
    }
}

/// Split `Array(T)` -> `Some(T)`.
fn split_ch_array_elem_type(col_type: Option<&str>) -> Option<&str> {
    let t = unwrap_ch_type_wrapper(col_type?);
    let inner = t.strip_prefix("Array(")?.strip_suffix(')')?;
    Some(inner.trim())
}

/// Split `Map(K, V)` -> `Some((K, V))`, respecting nested parentheses.
fn split_ch_map_kv_types(col_type: Option<&str>) -> Option<(&str, &str)> {
    let t = unwrap_ch_type_wrapper(col_type?);
    let inner = t.strip_prefix("Map(")?.strip_suffix(')')?;
    let mut depth = 0usize;
    for (idx, b) in inner.bytes().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                return Some((inner[..idx].trim(), inner[idx + 1..].trim()));
            }
            _ => {}
        }
    }
    None
}

/// Split `Tuple(T1, T2, ...)` or `Tuple(name1 T1, name2 T2, ...)` -> `Some(vec![T1, T2, ...])`,
/// respecting nested parentheses and quoted field names.
fn split_ch_tuple_elem_types(col_type: Option<&str>) -> Option<Vec<&str>> {
    let t = unwrap_ch_type_wrapper(col_type?);
    let inner = t.strip_prefix("Tuple(")?.strip_suffix(')')?;
    if inner.trim().is_empty() {
        return Some(Vec::new());
    }
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut start = 0usize;
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_single = false;
            }
        } else if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else if in_backtick {
            if b == b'`' {
                in_backtick = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'`' => in_backtick = true,
                b'(' => depth += 1,
                b')' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => {
                    parts.push(strip_ch_tuple_field_name(inner[start..i].trim()));
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    parts.push(strip_ch_tuple_field_name(inner[start..].trim()));
    Some(parts)
}

/// Strip an optional named-tuple field prefix (`field_name Type`, `` `field name` Type ``, or
/// `"field name" Type`), leaving the ClickHouse element type intact.
fn strip_ch_tuple_field_name(spec: &str) -> &str {
    let s = spec.trim();
    if let Some(rest) = s.strip_prefix('`')
        && let Some(end) = rest.find('`')
    {
        let tail = rest[end + 1..].trim();
        if !tail.is_empty() {
            return tail;
        }
    }
    if let Some(rest) = s.strip_prefix('"')
        && let Some(end) = rest.find('"')
    {
        let tail = rest[end + 1..].trim();
        if !tail.is_empty() {
            return tail;
        }
    }
    // Unquoted named tuple element: `<ident> <Type>` where `<ident>` has no '(' before whitespace.
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    if i > 0 && i < bytes.len() && bytes[i].is_ascii_whitespace() {
        let tail = s[i..].trim();
        if !tail.is_empty() {
            return tail;
        }
    }
    s
}

fn is_ch_int_key_type(key_type: Option<&str>) -> bool {
    let Some(t) = key_type.map(unwrap_ch_type_wrapper) else {
        return false;
    };
    matches!(
        t,
        "Int8" | "Int16" | "Int32" | "Int64" | "Int128" | "Int256"
            | "UInt8" | "UInt16" | "UInt32" | "UInt64" | "UInt128" | "UInt256"
    )
}

/// Returns `true` when `col_type` declares a ClickHouse composite column (`Array(...)`,
/// `Map(...)`, or `Tuple(...)`, after unwrapping `Nullable`/`LowCardinality`) whose text-format
/// representation uses ClickHouse single-quoted composite syntax (`['a','b']`, `{'k':'v'}`).
/// Non-composite types (`String`, `Nullable(String)`, `JSON`, `Object('json')`, `Dynamic`, or
/// unknown) retain JSON text syntax.
pub(crate) fn is_composite_col_type(col_type: Option<&str>) -> bool {
    let Some(t) = col_type.map(unwrap_ch_type_wrapper) else {
        return false;
    };
    t.starts_with("Array(") || t.starts_with("Map(") || t.starts_with("Tuple(")
}

/// Returns `true` when `col_type` declares a ClickHouse string element/value type (`String` or
/// `FixedString(...)`, after unwrapping `Nullable`/`LowCardinality`).
fn is_ch_string_type(col_type: Option<&str>) -> bool {
    let Some(t) = col_type.map(unwrap_ch_type_wrapper) else {
        return false;
    };
    t == "String" || t.starts_with("FixedString(")
}

/// Returns `true` when `col_type` declares a ClickHouse `JSON` / `Object('json')` / `Dynamic`
/// column whose text-format representation must remain JSON (`{"a":1}`) rather than ClickHouse
/// single-quoted `Map` / `Array` syntax (`{'a':1}`).
fn is_json_col_type(col_type: Option<&str>) -> bool {
    let Some(t) = col_type.map(unwrap_ch_type_wrapper) else {
        return false;
    };
    let upper = t.to_ascii_uppercase();
    upper == "JSON"
        || upper == "OBJECT('JSON')"
        || upper.starts_with("JSON(")
        || upper == "DYNAMIC"
}

/// Render a composite value (`Array` or `Map`) or nested element in ClickHouse text syntax
/// (`['a','b']`, `{'k':'v'}`), with ClickHouse single-quote escaping for nested strings.
fn write_ch_text_element(v: &JsonValue, col_type: Option<&str>, out: &mut String) {
    if is_json_col_type(col_type) && matches!(v, JsonValue::Array(_) | JsonValue::Object(_)) {
        write_ch_quoted_str(&v.to_canonical_string(), out);
        return;
    }
    if is_ch_string_type(col_type) {
        match v {
            JsonValue::Null => out.push_str("NULL"),
            JsonValue::String(s) => write_ch_quoted_str(s, out),
            other => write_ch_quoted_str(&other.to_canonical_string(), out),
        }
        return;
    }
    match v {
        JsonValue::Null => out.push_str("NULL"),
        JsonValue::String(s) => write_ch_quoted_str(s, out),
        JsonValue::Int(i) => {
            if let Some(date) = date_text(v, col_type) {
                write_ch_quoted_str(&date, out);
            } else {
                out.push_str(&i.to_string());
            }
        }
        JsonValue::UInt(u) => out.push_str(&u.to_string()),
        JsonValue::Float(f) => out.push_str(&crate::codec::json::format_f64_shortest(*f)),
        JsonValue::Bool(b) => {
            if col_type.is_some_and(|t| unwrap_ch_type_wrapper(t).eq_ignore_ascii_case("UInt8")) {
                out.push(if *b { '1' } else { '0' });
            } else {
                out.push_str(if *b { "true" } else { "false" });
            }
        }
        JsonValue::Array(items) => {
            if let Some(tuple_tys) = split_ch_tuple_elem_types(col_type) {
                out.push('(');
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    write_ch_text_element(item, tuple_tys.get(idx).copied(), out);
                }
                out.push(')');
            } else {
                let elem_ty = split_ch_array_elem_type(col_type);
                out.push('[');
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    write_ch_text_element(item, elem_ty, out);
                }
                out.push(']');
            }
        }
        JsonValue::Object(map) => {
            let kv_ty = split_ch_map_kv_types(col_type);
            let key_is_int = is_ch_int_key_type(kv_ty.map(|(k, _)| k));
            let val_ty = kv_ty.map(|(_, val)| val);
            out.push('{');
            for (idx, (k, val)) in map.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                if key_is_int && (k.parse::<i128>().is_ok() || k.parse::<u128>().is_ok()) {
                    out.push_str(k);
                } else {
                    write_ch_quoted_str(k, out);
                }
                out.push(':');
                write_ch_text_element(val, val_ty, out);
            }
            out.push('}');
        }
    }
}

/// Format an `Array` or `Map` cell in ClickHouse text syntax (`['a','b']`, `{'k':'v'}`) when
/// `col_type` is a composite ClickHouse type (`Array(...)`, `Map(...)`, `Tuple(...)`). Columns
/// declared `String`, `Nullable(String)`, `JSON`, `Object('json')`, or `Dynamic` keep JSON text.
pub(crate) fn format_clickhouse_composite_text(v: &JsonValue, col_type: Option<&str>) -> String {
    if !is_composite_col_type(col_type) {
        return v.to_canonical_string();
    }
    let mut out = String::new();
    write_ch_text_element(v, col_type, &mut out);
    out
}

/// RFC 4180 CSV field escaping for ClickHouse HTTP `CSV` / `CSVWithNames`, rendering `Array`
/// and `Map` values in ClickHouse text syntax instead of JSON syntax.
pub(crate) fn escape_clickhouse_csv_cell(v: &JsonValue, col_type: Option<&str>) -> String {
    if let JsonValue::String(x) = v {
        return format!("\"{}\"", x.replace('"', "\"\""));
    }
    let s = match v {
        JsonValue::Null => String::new(),
        JsonValue::Bool(b) => {
            if col_type.is_some_and(|t| unwrap_ch_type_wrapper(t).eq_ignore_ascii_case("UInt8")) {
                if *b { "1".into() } else { "0".into() }
            } else {
                b.to_string()
            }
        }
        JsonValue::Int(i) => date_text(v, col_type).unwrap_or_else(|| i.to_string()),
        JsonValue::UInt(u) => u.to_string(),
        JsonValue::Float(f) => crate::codec::json::format_f64_shortest(*f),
        JsonValue::String(_) => unreachable!(),
        JsonValue::Array(_) | JsonValue::Object(_) => format_clickhouse_composite_text(v, col_type),
    };
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// One `JSONStringsEachRow` cell: every non-null value is rendered as a JSON string.
pub(crate) fn json_strings_cell(v: &JsonValue, col_type: Option<&str>) -> JsonValue {
    match v {
        JsonValue::Null => JsonValue::Null,
        JsonValue::String(s) => JsonValue::String(s.clone()),
        JsonValue::Int(i) => {
            JsonValue::String(date_text(v, col_type).unwrap_or_else(|| i.to_string()))
        }
        JsonValue::UInt(u) => JsonValue::String(u.to_string()),
        JsonValue::Float(f) => JsonValue::String(crate::codec::json::format_f64_shortest(*f)),
        JsonValue::Bool(b) => {
            if col_type.is_some_and(|t| {
                t.eq_ignore_ascii_case("UInt8") || t.eq_ignore_ascii_case("Nullable(UInt8)")
            }) {
                JsonValue::String(if *b { "1" } else { "0" }.into())
            } else {
                JsonValue::String(b.to_string())
            }
        }
        JsonValue::Array(_) | JsonValue::Object(_) => {
            JsonValue::String(format_clickhouse_composite_text(v, col_type))
        }
    }
}

/// One NDJSON line (including trailing `\n`) for `JSONStringsEachRow`.
pub(crate) fn json_strings_row_line(cols: &[String], row: &[JsonValue], types: &[String]) -> String {
    let mut rm = BTreeMap::new();
    for (idx, (c, v)) in cols.iter().zip(row.iter()).enumerate() {
        rm.insert(
            c.clone(),
            json_strings_cell(v, types.get(idx).map(String::as_str)),
        );
    }
    let mut line = JsonValue::Object(rm).to_canonical_string();
    line.push('\n');
    line
}

fn escape_tsv(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\0' => out.push_str("\\0"),
            other => out.push(other),
        }
    }
    out
}

/// Unwrap `Nullable(...)` and `LowCardinality(...)` wrappers around a ClickHouse type name.
fn unwrap_ch_nullable_lc(mut ty: &str) -> &str {
    for _ in 0..16 {
        let trimmed = ty.trim();
        if let Some(inner) = trimmed
            .strip_prefix("Nullable(")
            .or_else(|| trimmed.strip_prefix("nullable("))
            .and_then(|s| s.strip_suffix(')'))
        {
            ty = inner;
            continue;
        }
        if let Some(inner) = trimmed
            .strip_prefix("LowCardinality(")
            .or_else(|| trimmed.strip_prefix("lowcardinality("))
            .and_then(|s| s.strip_suffix(')'))
        {
            ty = inner;
            continue;
        }
        return trimmed;
    }
    ty.trim()
}

/// Returns true when the unwrapped ClickHouse type is a 64-bit (or wider) integer type
/// subject to `output_format_json_quote_64bit_integers`.
pub(crate) fn is_ch_64bit_int_type(col_type: &str) -> bool {
    matches!(
        unwrap_ch_nullable_lc(col_type).to_ascii_lowercase().as_str(),
        "int64" | "uint64" | "int128" | "uint128" | "int256" | "uint256"
    )
}

/// Apply ClickHouse `output_format_json_quote_64bit_integers` to a JSON cell value.
pub(crate) fn quote_64bit_json_value(
    v: JsonValue,
    col_type: Option<&str>,
    quote_64bit: bool,
) -> JsonValue {
    if !quote_64bit {
        return v;
    }
    let Some(ty) = col_type else {
        return v;
    };
    let unwrapped = unwrap_ch_nullable_lc(ty);
    if is_ch_64bit_int_type(unwrapped) {
        return match v {
            JsonValue::Int(i) => JsonValue::String(i.to_string()),
            other => other,
        };
    }
    if let Some(elem_ty) = unwrapped
        .strip_prefix("Array(")
        .or_else(|| unwrapped.strip_prefix("array("))
        .and_then(|s| s.strip_suffix(')'))
        && let JsonValue::Array(arr) = v
    {
        return JsonValue::Array(
            arr.into_iter()
                .map(|elem| quote_64bit_json_value(elem, Some(elem_ty), true))
                .collect(),
        );
    }
    v
}

/// Parse a ClickHouse boolean setting value (`0`/`false`/`no` vs `1`/`true`/`yes`).
fn parse_ch_bool_setting(raw: &str) -> Option<bool> {
    let trimmed = raw.trim().trim_matches('\'');
    if trimmed == "0"
        || trimmed.eq_ignore_ascii_case("false")
        || trimmed.eq_ignore_ascii_case("no")
    {
        Some(false)
    } else if trimmed == "1"
        || trimmed.eq_ignore_ascii_case("true")
        || trimmed.eq_ignore_ascii_case("yes")
    {
        Some(true)
    } else {
        None
    }
}

/// Resolve ClickHouse `output_format_json_quote_64bit_integers` from URL query parameters and
/// inline `SETTINGS`. Defaults to `true` (`1`) to match ClickHouse and preserve 64-bit precision
/// for IEEE-754 clients.
pub(crate) fn resolve_output_format_json_quote_64bit_integers(
    query: &str,
    inline_settings: &[ClickHouseSetAssignment],
) -> bool {
    let mut quote = true;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && url_decode_query_component(k)
                .eq_ignore_ascii_case("output_format_json_quote_64bit_integers")
            && let Some(parsed) = parse_ch_bool_setting(&url_decode_query_component(v))
        {
            quote = parsed;
        }
    }
    for assign in inline_settings {
        if assign
            .key
            .eq_ignore_ascii_case("output_format_json_quote_64bit_integers")
            && let Some(parsed) = parse_ch_bool_setting(&assign.value)
        {
            quote = parsed;
        }
    }
    quote
}

/// Resolve ClickHouse `format_csv_null_representation` from URL query parameters and inline
/// `SETTINGS`. Defaults to `\N` to match ClickHouse CSV output.
pub(crate) fn resolve_format_csv_null_representation(
    query: &str,
    inline_settings: &[ClickHouseSetAssignment],
) -> String {
    let mut null_repr = "\\N".to_string();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && url_decode_query_component(k).eq_ignore_ascii_case("format_csv_null_representation")
        {
            null_repr = url_decode_query_component(v);
        }
    }
    for assign in inline_settings {
        if assign
            .key
            .eq_ignore_ascii_case("format_csv_null_representation")
        {
            let v = assign.value.trim();
            let stripped = v
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
                .unwrap_or(v);
            null_repr = stripped.to_string();
        }
    }
    null_repr
}

fn typed_cell(v: &JsonValue, col_type: Option<&str>, quote_64bit: bool) -> JsonValue {
    if let Some(date) = date_text(v, col_type) {
        return JsonValue::String(date);
    }
    if let Some(dt) =
        col_type.and_then(|t| crate::server::clickhouse_tcp::ch_datetime_json_text_cell(v, t))
    {
        return JsonValue::String(dt);
    }
    if let JsonValue::Bool(b) = v
        && col_type.is_some_and(|t| {
            t.eq_ignore_ascii_case("UInt8") || t.eq_ignore_ascii_case("Nullable(UInt8)")
        })
    {
        return JsonValue::Int(i64::from(*b));
    }
    quote_64bit_json_value(sanitize_public_cell(v).into_owned(), col_type, quote_64bit)
}

fn tsv_row(row: &[JsonValue], types: &[String]) -> String {
    let cells: Vec<String> = row
        .iter()
        .enumerate()
        .map(|(idx, v)| match v {
            JsonValue::Null => "\\N".into(),
            JsonValue::String(s) => escape_tsv(s),
            JsonValue::Int(i) => match date_text(v, types.get(idx).map(String::as_str)) {
                Some(date) => escape_tsv(&date),
                None => i.to_string(),
            },
            JsonValue::UInt(u) => u.to_string(),
            JsonValue::Float(f) => crate::codec::json::format_f64_shortest(*f),
            JsonValue::Bool(b) => {
                if types.get(idx).is_some_and(|t| {
                    t.eq_ignore_ascii_case("UInt8") || t.eq_ignore_ascii_case("Nullable(UInt8)")
                }) {
                    if *b { "1".into() } else { "0".into() }
                } else {
                    b.to_string()
                }
            }
            JsonValue::Array(_) | JsonValue::Object(_) => {
                let sanitized = sanitize_public_cell(v);
                let col_ty = types.get(idx).map(String::as_str);
                if is_composite_col_type(col_ty) {
                    format_clickhouse_composite_text(&sanitized, col_ty)
                } else {
                    escape_tsv(&sanitized.to_tsv_string())
                }
            }
        })
        .collect();
    let mut line = cells.join("\t");
    line.push('\n');
    line
}

fn csv_row(row: &[JsonValue], types: &[String], csv_null_repr: &str) -> String {
    let mut line = row
        .iter()
        .enumerate()
        .map(|(idx, v)| {
            let col_ty = types.get(idx).map(String::as_str);
            let cell = typed_cell(v, col_ty, false);
            if matches!(cell, JsonValue::Null) {
                crate::security::escape_clickhouse_csv_cell(&cell, csv_null_repr)
            } else {
                escape_clickhouse_csv_cell(&cell, col_ty)
            }
        })
        .collect::<Vec<_>>()
        .join(",");
    line.push('\n');
    line
}

fn header_prefix_for_format(canon: &str, columns: &[String], types: &[String]) -> String {
    let mut out = String::new();
    let json_arr = |items: &[String]| -> String {
        let mut s = JsonValue::Array(items.iter().cloned().map(JsonValue::String).collect())
            .to_canonical_string();
        s.push('\n');
        s
    };
    match canon {
        "TabSeparatedWithNames" if !columns.is_empty() => {
            out.push_str(
                &columns
                    .iter()
                    .map(|c| escape_tsv(c))
                    .collect::<Vec<_>>()
                    .join("\t"),
            );
            out.push('\n');
        }
        "TabSeparatedWithNamesAndTypes" if !columns.is_empty() => {
            out.push_str(
                &columns
                    .iter()
                    .map(|c| escape_tsv(c))
                    .collect::<Vec<_>>()
                    .join("\t"),
            );
            out.push('\n');
            out.push_str(
                &types
                    .iter()
                    .map(|t| escape_tsv(t))
                    .collect::<Vec<_>>()
                    .join("\t"),
            );
            out.push('\n');
        }
        "CSVWithNames" => {
            out.push_str(
                &columns
                    .iter()
                    .map(|c| crate::security::escape_csv_cell(&JsonValue::String(c.clone())))
                    .collect::<Vec<_>>()
                    .join(","),
            );
            out.push('\n');
        }
        "JSONEachRowWithNamesAndTypes" | "JSONCompactEachRowWithNamesAndTypes"
            if !columns.is_empty() =>
        {
            out.push_str(&json_arr(columns));
            out.push_str(&json_arr(types));
        }
        "JSONCompactEachRowWithNames" if !columns.is_empty() => {
            out.push_str(&json_arr(columns));
        }
        _ => {}
    }
    out
}

/// Negotiated ClickHouse HTTP `FORMAT Native` wire revision and optional frame compression.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct HttpNativeWire {
    pub(crate) rev: u64,
    pub(crate) compression: Option<String>,
}

impl HttpNativeWire {
    /// Parse `client_protocol_version`, `compress`, `network_compression_method`, and
    /// `compression` from a raw query string using exact-case first-value-wins lookup.
    pub(crate) fn from_query(query: &str) -> Self {
        let rev = crate::server::routes::parse_query_param(query, "client_protocol_version")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let compress = crate::server::routes::parse_query_param(query, "compress")
            .is_some_and(|v| v.trim() == "1" || v.trim().eq_ignore_ascii_case("true"));
        let compression = if compress {
            Some(
                crate::server::routes::parse_query_param(query, "network_compression_method")
                    .or_else(|| crate::server::routes::parse_query_param(query, "compression"))
                    .unwrap_or_else(|| "lz4".into()),
            )
        } else {
            None
        };
        Self { rev, compression }
    }
}

/// Stream positional rows in bounded HTTP chunks (`Transfer-Encoding: chunked`) for all
/// row-oriented ClickHouse HTTP formats and multi-block `Native`. Never builds a monolithic
/// response buffer. Returns `None` for formats handled specially by the caller (`JSON`,
/// `JSONCompact`, `Pretty`, or unknown).
///
/// Uses default `Native` wire settings (`rev = 0`, uncompressed); callers must not use this
/// helper for negotiated `FORMAT Native` requests.
#[allow(dead_code)]
pub(crate) fn stream_positional_rows(
    canon: &'static str,
    columns: Vec<String>,
    rows: Vec<Vec<JsonValue>>,
    types: Vec<String>,
) -> Option<HttpResponse> {
    stream_positional_rows_with_options(
        canon,
        columns,
        rows,
        types,
        true,
        "\\N",
        HttpNativeWire::default(),
    )
}

/// Stream positional rows in bounded HTTP chunks (`Transfer-Encoding: chunked`) with explicit
/// ClickHouse JSON/CSV formatting options and `Native` wire settings.
pub(crate) fn stream_positional_rows_with_options(
    canon: &'static str,
    columns: Vec<String>,
    rows: Vec<Vec<JsonValue>>,
    types: Vec<String>,
    quote_64bit_ints: bool,
    csv_null_repr: &str,
    native_wire: HttpNativeWire,
) -> Option<HttpResponse> {
    if canon == "Native" {
        // Resolve wire column types once so every emitted Native block carries the exact same
        // schema header, then stream in bounded 1024-row blocks without duplicating row buffers.
        let mut rows = rows;
        for r in &mut rows {
            for v in r.iter_mut() {
                if let JsonValue::Object(map) = v
                    && map
                        .keys()
                        .any(|k| crate::model::ids::is_internal_raw_id_attr(k))
                {
                    map.retain(|k, _| !crate::model::ids::is_internal_raw_id_attr(k));
                }
            }
        }
        let col_specs = crate::server::clickhouse_tcp::resolve_http_native_col_specs(
            &columns,
            &rows,
            &types,
        );
        let mut iter = rows.into_iter();
        let mut emitted_any = false;
        let encode_chunk = move |chunk_rows: &[Vec<JsonValue>]| -> crate::error::Result<Vec<u8>> {
            let raw = crate::server::clickhouse_tcp::try_encode_http_native_chunk(
                &col_specs,
                chunk_rows,
                native_wire.rev,
            )
            .map_err(|e| crate::error::DbError::InvalidArgument(e.to_string()))?;
            if let Some(method) = native_wire.compression.as_deref() {
                Ok(
                    crate::server::clickhouse_tcp::encode_http_native_compressed_frames(
                        &raw, method,
                    ),
                )
            } else {
                Ok(raw)
            }
        };
        let stream = std::iter::from_fn(move || {
            let mut batch: Vec<Vec<JsonValue>> = Vec::with_capacity(CH_HTTP_NATIVE_CHUNK_ROWS);
            for r in iter.by_ref() {
                batch.push(r);
                if batch.len() >= CH_HTTP_NATIVE_CHUNK_ROWS {
                    break;
                }
            }
            if batch.is_empty() {
                if !emitted_any {
                    emitted_any = true;
                    return Some(encode_chunk(&[]));
                }
                return None;
            }
            emitted_any = true;
            Some(encode_chunk(&batch))
        });
        return Some(HttpResponse::chunked(
            200,
            "application/octet-stream",
            Box::new(stream),
        ));
    }

    let content_type = match canon {
        "TabSeparated" | "TabSeparatedWithNames" | "TabSeparatedWithNamesAndTypes" => {
            "text/tab-separated-values; charset=utf-8"
        }
        "CSV" | "CSVWithNames" => "text/csv; charset=utf-8",
        "JSONEachRow"
        | "JSONStringsEachRow"
        | "JSONEachRowWithNamesAndTypes"
        | "JSONCompactEachRow"
        | "JSONCompactEachRowWithNames"
        | "JSONCompactEachRowWithNamesAndTypes" => "application/x-ndjson; charset=utf-8",
        _ => return None,
    };

    let mut header = header_prefix_for_format(canon, &columns, &types);
    let mut rows_iter = rows.into_iter();
    let csv_null_owned = csv_null_repr.to_string();
    let stream = std::iter::from_fn(move || {
        let mut buf = if !header.is_empty() {
            std::mem::take(&mut header)
        } else {
            String::new()
        };
        let mut n = 0usize;
        for r in rows_iter.by_ref() {
            match canon {
                "TabSeparated" | "TabSeparatedWithNames" | "TabSeparatedWithNamesAndTypes" => {
                    buf.push_str(&tsv_row(&r, &types));
                }
                "CSV" | "CSVWithNames" => {
                    buf.push_str(&csv_row(&r, &types, &csv_null_owned));
                }
                "JSONEachRow" | "JSONEachRowWithNamesAndTypes" => {
                    let mut rm = BTreeMap::new();
                    for (idx, (c, v)) in columns.iter().zip(r).enumerate() {
                        rm.insert(
                            c.clone(),
                            typed_cell(&v, types.get(idx).map(String::as_str), quote_64bit_ints),
                        );
                    }
                    buf.push_str(&JsonValue::Object(rm).to_canonical_string());
                    buf.push('\n');
                }
                "JSONStringsEachRow" => {
                    let sanitized: Vec<JsonValue> = r
                        .iter()
                        .map(|v| sanitize_public_cell(v).into_owned())
                        .collect();
                    buf.push_str(&json_strings_row_line(&columns, &sanitized, &types));
                }
                "JSONCompactEachRow"
                | "JSONCompactEachRowWithNames"
                | "JSONCompactEachRowWithNamesAndTypes" => {
                    let arr = JsonValue::Array(
                        r.iter()
                            .enumerate()
                            .map(|(idx, v)| {
                                typed_cell(v, types.get(idx).map(String::as_str), quote_64bit_ints)
                            })
                            .collect(),
                    );
                    buf.push_str(&arr.to_canonical_string());
                    buf.push('\n');
                }
                _ => {}
            }
            n += 1;
            if n >= CH_HTTP_TEXT_CHUNK_ROWS {
                break;
            }
        }
        if buf.is_empty() {
            None
        } else {
            Some(Ok(buf.into_bytes()))
        }
    });
    Some(HttpResponse::chunked(200, content_type, Box::new(stream)))
}

/// Encode a merged (positional-row) result in one of the formats the cluster coordinator does not
/// render itself. Returns `(content_type, body)`, or `None` when `canon` is not handled here.
#[allow(dead_code)]
pub(crate) fn encode_positional_rows(
    canon: &str,
    columns: &[String],
    rows: &[Vec<JsonValue>],
    types: &[String],
) -> Option<(&'static str, Vec<u8>)> {
    encode_positional_rows_with_options_and_native_rev(canon, columns, rows, types, true, 0)
}

/// Encode a merged (positional-row) result with explicit ClickHouse JSON formatting options.
#[allow(dead_code)]
pub(crate) fn encode_positional_rows_with_options(
    canon: &str,
    columns: &[String],
    rows: &[Vec<JsonValue>],
    types: &[String],
    quote_64bit_ints: bool,
) -> Option<(&'static str, Vec<u8>)> {
    encode_positional_rows_with_options_and_native_rev(
        canon,
        columns,
        rows,
        types,
        quote_64bit_ints,
        0,
    )
}

#[allow(dead_code)]
pub(crate) fn encode_positional_rows_with_native_rev(
    canon: &str,
    columns: &[String],
    rows: &[Vec<JsonValue>],
    types: &[String],
    native_rev: u64,
) -> Option<(&'static str, Vec<u8>)> {
    encode_positional_rows_with_options_and_native_rev(
        canon,
        columns,
        rows,
        types,
        true,
        native_rev,
    )
}

/// Encode a merged (positional-row) result with explicit ClickHouse JSON formatting options and
/// ClickHouse Native protocol revision.
pub(crate) fn encode_positional_rows_with_options_and_native_rev(
    canon: &str,
    columns: &[String],
    rows: &[Vec<JsonValue>],
    types: &[String],
    quote_64bit_ints: bool,
    native_rev: u64,
) -> Option<(&'static str, Vec<u8>)> {
    let tsv_ct = "text/tab-separated-values; charset=utf-8";
    let ndjson_ct = "application/x-ndjson; charset=utf-8";
    let names_line = |sep: &str| -> String {
        let mut s = columns
            .iter()
            .map(|c| escape_tsv(c))
            .collect::<Vec<_>>()
            .join(sep);
        s.push('\n');
        s
    };
    let types_line = |sep: &str| -> String {
        let mut s = types
            .iter()
            .map(|t| escape_tsv(t))
            .collect::<Vec<_>>()
            .join(sep);
        s.push('\n');
        s
    };
    let json_arr = |items: &[String]| -> String {
        let mut s = JsonValue::Array(items.iter().cloned().map(JsonValue::String).collect())
            .to_canonical_string();
        s.push('\n');
        s
    };
    match canon {
        "TabSeparated" | "TabSeparatedWithNames" | "TabSeparatedWithNamesAndTypes" => {
            let mut out = String::new();
            if !columns.is_empty() && canon != "TabSeparated" {
                out.push_str(&names_line("\t"));
                if canon == "TabSeparatedWithNamesAndTypes" {
                    out.push_str(&types_line("\t"));
                }
            }
            for r in rows {
                out.push_str(&tsv_row(r, types));
            }
            Some((tsv_ct, out.into_bytes()))
        }
        "JSONStringsEachRow" => {
            let mut out = String::new();
            for r in rows {
                out.push_str(&json_strings_row_line(columns, r, types));
            }
            Some((ndjson_ct, out.into_bytes()))
        }
        "JSONEachRowWithNamesAndTypes" => {
            let mut out = String::new();
            if !columns.is_empty() {
                out.push_str(&json_arr(columns));
                out.push_str(&json_arr(types));
            }
            for r in rows {
                let mut rm = BTreeMap::new();
                for (idx, (c, v)) in columns.iter().zip(r.iter()).enumerate() {
                    rm.insert(
                        c.clone(),
                        typed_cell(v, types.get(idx).map(String::as_str), quote_64bit_ints),
                    );
                }
                out.push_str(&JsonValue::Object(rm).to_canonical_string());
                out.push('\n');
            }
            Some((ndjson_ct, out.into_bytes()))
        }
        "JSONCompactEachRow"
        | "JSONCompactEachRowWithNames"
        | "JSONCompactEachRowWithNamesAndTypes" => {
            let mut out = String::new();
            if !columns.is_empty() && canon != "JSONCompactEachRow" {
                out.push_str(&json_arr(columns));
                if canon == "JSONCompactEachRowWithNamesAndTypes" {
                    out.push_str(&json_arr(types));
                }
            }
            for r in rows {
                let arr = JsonValue::Array(
                    r.iter()
                        .enumerate()
                        .map(|(idx, v)| {
                            typed_cell(v, types.get(idx).map(String::as_str), quote_64bit_ints)
                        })
                        .collect(),
                );
                out.push_str(&arr.to_canonical_string());
                out.push('\n');
            }
            Some((ndjson_ct, out.into_bytes()))
        }
        "Pretty" => {
            let res = crate::query::executor::QueryResult {
                columns: columns.to_vec(),
                rows: rows.to_vec(),
                elapsed_ms: 0.0,
                segments_scanned: 0,
                segments_pruned: 0,
                text_output: None,
                extra_json: None,
            };
            Some((
                "text/plain; charset=utf-8",
                res.render_ascii().into_bytes(),
            ))
        }
        "Native" => Some((
            "application/octet-stream",
            crate::server::clickhouse_tcp::encode_http_native_block_rows_with_hints_and_rev(
                columns, rows, types, native_rev,
            ),
        )),
        _ => None,
    }
}

/// ClickHouse `readonly` setting levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ClickHouseReadOnlyMode {
    /// `readonly=0` (or unset): reads, writes, DDL, and setting changes are allowed.
    #[default]
    Off,
    /// `readonly=1` (or `X-TrajectDB-Read-Only: 1`): only read queries are allowed; writes, DDL,
    /// and all setting changes (`SET`, inline `SETTINGS`) are refused with code 164 (`READONLY`).
    Strict,
    /// `readonly=2` (or `readonly >= 2`): read queries and non-`readonly` setting changes are
    /// allowed; writes, DDL, and modifying `readonly` are refused with code 164 (`READONLY`).
    AllowSettings,
}

impl ClickHouseReadOnlyMode {
    pub(crate) fn is_active(self) -> bool {
        !matches!(self, Self::Off)
    }

    pub(crate) fn strictest(self, other: Self) -> Self {
        match (self, other) {
            (Self::Strict, _) | (_, Self::Strict) => Self::Strict,
            (Self::AllowSettings, _) | (_, Self::AllowSettings) => Self::AllowSettings,
            (Self::Off, Self::Off) => Self::Off,
        }
    }

    pub(crate) fn as_header_value(self) -> Option<&'static str> {
        match self {
            Self::Off => None,
            Self::Strict => Some("1"),
            Self::AllowSettings => Some("2"),
        }
    }

    pub(crate) fn parse_value(raw: &str) -> std::result::Result<Self, String> {
        let s = raw.trim();
        if s == "0" || s.eq_ignore_ascii_case("false") || s.eq_ignore_ascii_case("no") {
            return Ok(Self::Off);
        }
        if s == "1" || s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("yes") {
            return Ok(Self::Strict);
        }
        if let Ok(n) = s.parse::<u64>()
            && n >= 2
        {
            return Ok(Self::AllowSettings);
        }
        Err(format!(
            "Invalid readonly setting value '{s}' (expected 0, 1, or 2)"
        ))
    }
}

/// Parsed read-only state extracted from an HTTP request's headers and URL query parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct ClickHouseRequestReadOnly {
    pub mode: ClickHouseReadOnlyMode,
    pub explicit_readonly_setting: bool,
    pub explicit_zero: bool,
    pub explicit_strict: bool,
    pub explicit_allow_settings: bool,
}

fn url_decode_query_component(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
                    && let Ok(val) = u8::from_str_radix(hex, 16)
                {
                    out.push(val);
                    i += 3;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn record_explicit_readonly(state: &mut ClickHouseRequestReadOnly, mode: ClickHouseReadOnlyMode) {
    state.mode = state.mode.strictest(mode);
    state.explicit_readonly_setting = true;
    match mode {
        ClickHouseReadOnlyMode::Off => state.explicit_zero = true,
        ClickHouseReadOnlyMode::Strict => state.explicit_strict = true,
        ClickHouseReadOnlyMode::AllowSettings => state.explicit_allow_settings = true,
    }
}

/// Parse `X-TrajectDB-Read-Only`, `X-ClickHouse-Readonly`, and ClickHouse URL `?readonly=...`
/// parameters. Multiple `readonly` parameters combine via `strictest` so parameter pollution can
/// never downgrade a read-only request.
pub(crate) fn parse_request_clickhouse_readonly(
    req: &crate::server::http::HttpRequest,
) -> std::result::Result<ClickHouseRequestReadOnly, String> {
    let mut state = ClickHouseRequestReadOnly::default();
    if req.headers.get("x-trajectdb-read-only").is_some_and(|v| {
        let s = v.trim();
        s == "1" || s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("yes")
    }) {
        state.mode = ClickHouseReadOnlyMode::Strict;
    }
    if let Some(raw) = req.headers.get("x-clickhouse-readonly") {
        let m = ClickHouseReadOnlyMode::parse_value(raw)?;
        record_explicit_readonly(&mut state, m);
    }
    if matches!(req.path.as_str(), "/" | "/api/v1/query") && !req.query.is_empty() {
        for pair in req.query.split('&') {
            if pair.is_empty() {
                continue;
            }
            if let Some((k, v)) = pair.split_once('=') {
                if url_decode_query_component(k).eq_ignore_ascii_case("readonly") {
                    let decoded_v = url_decode_query_component(v);
                    let m = ClickHouseReadOnlyMode::parse_value(&decoded_v)?;
                    record_explicit_readonly(&mut state, m);
                }
            } else if url_decode_query_component(pair).eq_ignore_ascii_case("readonly") {
                record_explicit_readonly(&mut state, ClickHouseReadOnlyMode::Strict);
            }
        }
    }
    Ok(state)
}

/// Fail-closed read-only mode for `req` (malformed `readonly` values default to `Strict`).
pub(crate) fn request_clickhouse_readonly_mode(
    req: &crate::server::http::HttpRequest,
) -> ClickHouseReadOnlyMode {
    parse_request_clickhouse_readonly(req)
        .map(|r| r.mode)
        .unwrap_or(ClickHouseReadOnlyMode::Strict)
}

/// Fail-closed read-only mode for forwarded coordinator headers.
pub(crate) fn fwd_hdrs_clickhouse_readonly_mode(
    fwd_hdrs: &[(String, String)],
) -> ClickHouseReadOnlyMode {
    let mut mode = ClickHouseReadOnlyMode::Off;
    for (k, v) in fwd_hdrs {
        if k.eq_ignore_ascii_case("x-trajectdb-read-only") {
            let s = v.trim();
            if s == "1" || s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("yes") {
                mode = mode.strictest(ClickHouseReadOnlyMode::Strict);
            }
        } else if k.eq_ignore_ascii_case("x-clickhouse-readonly") {
            let m = ClickHouseReadOnlyMode::parse_value(v)
                .unwrap_or(ClickHouseReadOnlyMode::Strict);
            mode = mode.strictest(m);
        }
    }
    mode
}

/// Resolve the effective `readonly` mode combining the request settings with any persisted
/// ClickHouse HTTP session `readonly` mode, rejecting any attempt to modify or downgrade `readonly`.
pub(crate) fn resolve_effective_readonly(
    req_ro: ClickHouseRequestReadOnly,
    session_ro: ClickHouseReadOnlyMode,
) -> std::result::Result<ClickHouseReadOnlyMode, &'static str> {
    if req_ro.mode.is_active() && req_ro.explicit_zero {
        return Err("Cannot modify 'readonly' setting in read-only mode (READONLY)");
    }
    if session_ro.is_active() && req_ro.explicit_readonly_setting {
        match session_ro {
            ClickHouseReadOnlyMode::Strict
                if req_ro.explicit_zero || req_ro.explicit_allow_settings =>
            {
                return Err("Cannot modify 'readonly' setting in read-only mode (READONLY)");
            }
            ClickHouseReadOnlyMode::AllowSettings
                if req_ro.explicit_zero || req_ro.explicit_strict =>
            {
                return Err("Cannot modify 'readonly' setting in read-only mode (READONLY)");
            }
            _ => {}
        }
    }
    Ok(session_ro.strictest(req_ro.mode))
}

const MAX_CH_HTTP_SESSIONS: usize = 4096;
const CH_HTTP_SESSION_TTL: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Copy)]
struct ClickHouseHttpSessionEntry {
    readonly: ClickHouseReadOnlyMode,
    last_used: Instant,
}

/// Bounded in-memory ClickHouse HTTP session `readonly` registry (scoped per node / coordinator).
#[derive(Debug, Default)]
pub(crate) struct ClickHouseHttpSessionStore {
    sessions: Mutex<HashMap<String, ClickHouseHttpSessionEntry>>,
}

impl ClickHouseHttpSessionStore {
    pub(crate) fn get_readonly(&self, key: &str) -> ClickHouseReadOnlyMode {
        let Ok(mut map) = self.sessions.lock() else {
            return ClickHouseReadOnlyMode::Off;
        };
        let now = Instant::now();
        if let Some(entry) = map.get_mut(key) {
            if now.duration_since(entry.last_used) <= CH_HTTP_SESSION_TTL {
                entry.last_used = now;
                return entry.readonly;
            }
            map.remove(key);
        }
        ClickHouseReadOnlyMode::Off
    }

    pub(crate) fn record_readonly(&self, key: &str, mode: ClickHouseReadOnlyMode) {
        if !mode.is_active() {
            return;
        }
        let Ok(mut map) = self.sessions.lock() else {
            return;
        };
        let now = Instant::now();
        if let Some(entry) = map.get_mut(key) {
            if now.duration_since(entry.last_used) <= CH_HTTP_SESSION_TTL {
                entry.readonly = entry.readonly.strictest(mode);
            } else {
                entry.readonly = mode;
            }
            entry.last_used = now;
            return;
        }
        if map.len() >= MAX_CH_HTTP_SESSIONS {
            map.retain(|_, v| now.duration_since(v.last_used) <= CH_HTTP_SESSION_TTL);
        }
        if map.len() >= MAX_CH_HTTP_SESSIONS
            && let Some(oldest_k) = map
                .iter()
                .min_by_key(|(_, v)| v.last_used)
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_k);
        }
        map.insert(
            key.to_string(),
            ClickHouseHttpSessionEntry {
                readonly: mode,
                last_used: now,
            },
        );
    }
}

/// Build an actor-scoped ClickHouse HTTP session key when `?session_id=...` is present.
pub(crate) fn resolve_clickhouse_session_key(
    req: &crate::server::http::HttpRequest,
    actor: &str,
) -> Option<String> {
    let raw = crate::server::routes::parse_query_param(&req.query, "session_id")?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return None;
    }
    Some(format!("{actor}\0{trimmed}"))
}

/// One `key = value` pair from a ClickHouse `SET ...` statement or trailing `SETTINGS ...` clause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClickHouseSetAssignment {
    pub key: String,
    pub value: String,
}

/// Classification of a ClickHouse HTTP/TCP `SET ...` statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ParsedClickHouseSet {
    /// Statement does not begin with `SET`.
    NotSet,
    /// TrajectDB-specific `SET ROLE ...` or `SET GEO RESIDENCY POLICY ...`.
    TrajectDbSet,
    /// ClickHouse session setting assignment `SET k1 = v1 [, k2 = v2 ...]`.
    Settings(Vec<ClickHouseSetAssignment>),
    /// Begins with `SET` but is malformed or contains multiple statements.
    MalformedOrMulti,
}

fn skip_ws_and_comments(bytes: &[u8], mut i: usize) -> usize {
    let len = bytes.len();
    while i < len {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
        } else if i + 1 < len && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
        } else if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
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
                return len;
            }
        } else {
            break;
        }
    }
    i
}

/// Returns `true` when `sql` contains an unquoted semicolon followed by any non-comment token.
pub(crate) fn has_multiple_sql_statements(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_backtick {
            if b == b'`' {
                in_backtick = false;
            }
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return false;
            }
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'`' => in_backtick = true,
            b';' => {
                let next = skip_ws_and_comments(bytes, i + 1);
                if next < bytes.len() {
                    return true;
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn parse_set_ident(bytes: &[u8], i: usize) -> Option<(String, bool, usize)> {
    let first = *bytes.get(i)?;
    if first == b'`' || first == b'"' {
        let mut j = i + 1;
        while j < bytes.len() && bytes[j] != first {
            if bytes[j] < 0x20 {
                return None;
            }
            j += 1;
        }
        if j >= bytes.len() || j == i + 1 {
            return None;
        }
        let s = std::str::from_utf8(&bytes[i + 1..j]).ok()?;
        if !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        Some((s.to_string(), true, j + 1))
    } else if first.is_ascii_alphabetic() || first == b'_' {
        let mut j = i + 1;
        while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
            j += 1;
        }
        let s = std::str::from_utf8(&bytes[i..j]).ok()?;
        Some((s.to_string(), false, j))
    } else {
        None
    }
}

fn parse_set_value(bytes: &[u8], i: usize) -> Option<(String, usize)> {
    let first = *bytes.get(i)?;
    if first == b'\'' || first == b'"' {
        let mut j = i + 1;
        let mut out = Vec::new();
        while j < bytes.len() {
            if bytes[j] == b'\\' && j + 1 < bytes.len() {
                out.push(bytes[j + 1]);
                j += 2;
                continue;
            }
            if bytes[j] == first {
                if bytes.get(j + 1) == Some(&first) {
                    out.push(first);
                    j += 2;
                    continue;
                }
                return Some((String::from_utf8_lossy(&out).into_owned(), j + 1));
            }
            out.push(bytes[j]);
            j += 1;
        }
        None
    } else {
        let mut j = i;
        while j < bytes.len()
            && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b'.' | b'-' | b'+'))
        {
            j += 1;
        }
        if j == i {
            return None;
        }
        let s = std::str::from_utf8(&bytes[i..j]).ok()?;
        Some((s.to_string(), j))
    }
}

/// Parse a ClickHouse `SET k = v [, ...]` statement, distinguishing TrajectDB's `SET ROLE` and
/// `SET GEO RESIDENCY POLICY` statements as well as malformed or multi-statement inputs.
pub(crate) fn parse_clickhouse_set_statement(sql: &str) -> ParsedClickHouseSet {
    let bytes = sql.as_bytes();
    let i = skip_ws_and_comments(bytes, 0);
    let Some((first_kw, is_quoted, after_kw)) = parse_set_ident(bytes, i) else {
        return ParsedClickHouseSet::NotSet;
    };
    if is_quoted || !first_kw.eq_ignore_ascii_case("SET") {
        return ParsedClickHouseSet::NotSet;
    }
    if has_multiple_sql_statements(sql) {
        return ParsedClickHouseSet::MalformedOrMulti;
    }
    let mut pos = skip_ws_and_comments(bytes, after_kw);
    if pos >= bytes.len() {
        return ParsedClickHouseSet::MalformedOrMulti;
    }
    if let Some((second_kw, sec_quoted, _)) = parse_set_ident(bytes, pos)
        && !sec_quoted
        && (second_kw.eq_ignore_ascii_case("ROLE") || second_kw.eq_ignore_ascii_case("GEO"))
    {
        return ParsedClickHouseSet::TrajectDbSet;
    }
    let mut assignments = Vec::new();
    loop {
        pos = skip_ws_and_comments(bytes, pos);
        let Some((key, _, after_key)) = parse_set_ident(bytes, pos) else {
            return ParsedClickHouseSet::MalformedOrMulti;
        };
        pos = skip_ws_and_comments(bytes, after_key);
        if bytes.get(pos) != Some(&b'=') {
            return ParsedClickHouseSet::MalformedOrMulti;
        }
        pos = skip_ws_and_comments(bytes, pos + 1);
        let Some((value, after_val)) = parse_set_value(bytes, pos) else {
            return ParsedClickHouseSet::MalformedOrMulti;
        };
        assignments.push(ClickHouseSetAssignment { key, value });
        pos = skip_ws_and_comments(bytes, after_val);
        if pos >= bytes.len() {
            break;
        }
        if bytes[pos] == b',' {
            pos += 1;
            continue;
        }
        if bytes[pos] == b';' {
            pos = skip_ws_and_comments(bytes, pos + 1);
            if pos >= bytes.len() {
                break;
            }
        }
        return ParsedClickHouseSet::MalformedOrMulti;
    }
    if assignments.is_empty() {
        ParsedClickHouseSet::MalformedOrMulti
    } else {
        ParsedClickHouseSet::Settings(assignments)
    }
}

/// Validate a trailing SQL `SETTINGS k=v, ...` clause against `base_mode` and return the updated
/// effective `readonly` mode.
pub(crate) fn apply_inline_settings_readonly(
    base_mode: ClickHouseReadOnlyMode,
    settings: &[ClickHouseSetAssignment],
) -> std::result::Result<ClickHouseReadOnlyMode, (u16, i32, String)> {
    let mut effective = base_mode;
    for item in settings {
        let is_readonly = item.key.eq_ignore_ascii_case("readonly");
        if is_readonly {
            let parsed = ClickHouseReadOnlyMode::parse_value(&item.value).map_err(|msg| {
                (400u16, crate::server::clickhouse_tcp::CH_ERR_BAD_ARGUMENTS, msg)
            })?;
            match base_mode {
                ClickHouseReadOnlyMode::Strict => {
                    if parsed != ClickHouseReadOnlyMode::Strict {
                        return Err((
                            403,
                            CH_ERR_READONLY,
                            "Cannot modify 'readonly' setting in read-only mode (READONLY)".into(),
                        ));
                    }
                }
                ClickHouseReadOnlyMode::AllowSettings => {
                    return Err((
                        403,
                        CH_ERR_READONLY,
                        "Cannot modify 'readonly' setting in read-only mode (READONLY)".into(),
                    ));
                }
                ClickHouseReadOnlyMode::Off => {
                    effective = effective.strictest(parsed);
                }
            }
        } else if base_mode == ClickHouseReadOnlyMode::Strict {
            return Err((
                403,
                CH_ERR_READONLY,
                format!(
                    "Cannot modify '{}' setting in read-only mode (READONLY)",
                    item.key
                ),
            ));
        }
    }
    Ok(effective)
}

/// Strict read-only AST predicate for ClickHouse `readonly=1` / `readonly=2`: permits read queries
/// while excluding transaction control, `SET ROLE`, `USE`, and `LISTEN`.
pub(crate) fn is_clickhouse_readonly_allowed_stmt(stmt: &crate::query::ast::Statement) -> bool {
    use crate::query::ast::Statement;
    match stmt {
        Statement::BeginTx { .. }
        | Statement::CommitTx { .. }
        | Statement::RollbackTx { .. }
        | Statement::Savepoint { .. }
        | Statement::ReleaseSavepoint { .. }
        | Statement::RollbackToSavepoint { .. }
        | Statement::SetRole { .. }
        | Statement::UseDatabase { .. }
        | Statement::Listen { .. } => false,
        Statement::SetOp { left, right, .. } => {
            is_clickhouse_readonly_allowed_stmt(left) && is_clickhouse_readonly_allowed_stmt(right)
        }
        Statement::Explain(inner)
        | Statement::ExplainAnalyze(inner)
        | Statement::ExplainEstimate(inner) => is_clickhouse_readonly_allowed_stmt(inner),
        other => crate::query::executor::is_read_only_sql_stmt(other),
    }
}

fn is_readonly_leading_keyword(upper: &str) -> bool {
    matches!(
        upper,
        "SELECT"
            | "SHOW"
            | "DESCRIBE"
            | "DESC"
            | "EXISTS"
            | "CHECK"
            | "VERIFY"
            | "PROVE"
            | "STATS"
            | "ANALYZE"
            | "DIFF"
            | "SCAN"
            | "SEARCH"
            | "DISCOVER"
            | "SIMULATE"
            | "DETECT"
            | "HYBRID"
            | "MINE"
            | "RECALL"
            | "CLUSTER"
    )
}

fn unquoted_sql_contains_mutating_kw(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_backtick {
            if b == b'`' {
                in_backtick = false;
            }
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        match b {
            b'\'' => {
                in_single = true;
                i += 1;
            }
            b'"' => {
                in_double = true;
                i += 1;
            }
            b'`' => {
                in_backtick = true;
                i += 1;
            }
            _ if b.is_ascii_alphabetic() || b == b'_' => {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = sql[start..i].to_ascii_uppercase();
                if matches!(
                    word.as_str(),
                    "INSERT"
                        | "DELETE"
                        | "UPDATE"
                        | "DROP"
                        | "CREATE"
                        | "ALTER"
                        | "TRUNCATE"
                        | "RENAME"
                        | "REPLACE"
                        | "MERGE"
                        | "GRANT"
                        | "REVOKE"
                        | "OPTIMIZE"
                        | "DETACH"
                        | "ATTACH"
                        | "SYSTEM"
                        | "COPY"
                        | "BACKUP"
                        | "RESTORE"
                        | "SHRED"
                        | "PURGE"
                        | "VACUUM"
                        | "SET"
                        | "RESET"
                        | "KILL"
                        | "EXCHANGE"
                        | "MOVE"
                ) {
                    return true;
                }
            }
            _ => {
                i += 1;
            }
        }
    }
    false
}

/// Fail-closed ClickHouse read-only SQL check for `readonly=1` and `readonly=2` (called after
/// ClickHouse `SET` handling and after stripping trailing `FORMAT` / `SETTINGS`).
pub(crate) fn check_clickhouse_readonly_sql(sql: &str) -> std::result::Result<(), &'static str> {
    if has_multiple_sql_statements(sql) {
        return Err("Cannot execute multi-statement query in read-only mode (READONLY)");
    }
    match crate::query::parser::parse_query_with_dialect(
        sql,
        crate::query::lexer::SqlDialect::ClickHouse,
    ) {
        Ok(stmt) => {
            if is_clickhouse_readonly_allowed_stmt(&stmt) {
                Ok(())
            } else {
                Err("Cannot execute write or DDL query in read-only mode (READONLY)")
            }
        }
        Err(_) => {
            let bytes = sql.as_bytes();
            let mut pos = skip_ws_and_comments(bytes, 0);
            let Some((first_kw, is_quoted, mut next)) = parse_set_ident(bytes, pos) else {
                return Err("Cannot execute query in read-only mode (READONLY)");
            };
            if is_quoted {
                return Err("Cannot execute query in read-only mode (READONLY)");
            }
            let mut upper = first_kw.to_ascii_uppercase();
            if upper == "EXPLAIN" {
                loop {
                    pos = skip_ws_and_comments(bytes, next);
                    let Some((kw, q, after)) = parse_set_ident(bytes, pos) else {
                        return Err("Cannot execute write or DDL query in read-only mode (READONLY)");
                    };
                    if q {
                        return Err("Cannot execute write or DDL query in read-only mode (READONLY)");
                    }
                    let u = kw.to_ascii_uppercase();
                    if matches!(u.as_str(), "ANALYZE" | "ESTIMATE" | "PLAN" | "PIPELINE" | "SYNTAX" | "AST") {
                        next = after;
                        continue;
                    }
                    upper = u;
                    break;
                }
            }
            if upper == "WITH" {
                if unquoted_sql_contains_mutating_kw(&sql[pos..]) {
                    return Err("Cannot execute write or DDL query in read-only mode (READONLY)");
                }
                return Ok(());
            }
            if is_readonly_leading_keyword(&upper) {
                Ok(())
            } else {
                Err("Cannot execute write or DDL query in read-only mode (READONLY)")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Text and JSON formats print an integer cell under a declared `Date` type as a calendar date;
    // a `DateTime64(9)` cell stays the integer and a NULL stays NULL.
    #[test]
    fn positional_text_formats_print_declared_date_as_calendar_date() {
        const DAY_NS: i64 = 86_400_000_000_000;
        let columns = ["d".to_string(), "h".to_string(), "n".to_string()];
        let types = [
            "Date".to_string(),
            "DateTime64(9)".to_string(),
            "Nullable(Date)".to_string(),
        ];
        let rows = [vec![
            JsonValue::Int(20_044 * DAY_NS),
            JsonValue::Int(20_044 * DAY_NS + 3_600_000_000_000),
            JsonValue::Null,
        ]];
        let body = |canon: &str| -> String {
            let (_, bytes) = encode_positional_rows(canon, &columns, &rows, &types).unwrap();
            String::from_utf8(bytes).unwrap()
        };

        assert_eq!(body("TabSeparated"), "2024-11-17\t1731805200000000000\t\\N\n");
        assert_eq!(
            body("TabSeparatedWithNamesAndTypes"),
            "d\th\tn\nDate\tDateTime64(9)\tNullable(Date)\n2024-11-17\t1731805200000000000\t\\N\n"
        );

        let compact = crate::codec::json::parse(body("JSONCompactEachRow").trim_end()).unwrap();
        let cells = compact.as_array().unwrap();
        assert_eq!(cells[0].as_str(), Some("2024-11-17"));
        assert_eq!(cells[1].as_i64(), Some(1_731_805_200_000_000_000));
        assert!(matches!(cells[2], JsonValue::Null));

        let strings = crate::codec::json::parse(body("JSONStringsEachRow").trim_end()).unwrap();
        assert_eq!(strings.get("d").and_then(|v| v.as_str()), Some("2024-11-17"));
        assert_eq!(strings.get("h").and_then(|v| v.as_str()), Some("1731805200000000000"));

        let typed = body("JSONEachRowWithNamesAndTypes");
        let data_line = typed.lines().nth(2).unwrap();
        let row = crate::codec::json::parse(data_line).unwrap();
        assert_eq!(row.get("d").and_then(|v| v.as_str()), Some("2024-11-17"));
        assert_eq!(row.get("h").and_then(|v| v.as_i64()), Some(1_731_805_200_000_000_000));
    }

    #[test]
    fn http_native_wire_from_query_uses_exact_case_first_value() {
        assert_eq!(HttpNativeWire::from_query(""), HttpNativeWire::default());

        // First value wins for revision, compress flag, and compression method.
        assert_eq!(
            HttpNativeWire::from_query(
                "client_protocol_version=54460&client_protocol_version=54405&compress=1&compress=0&network_compression_method=zstd&network_compression_method=lz4"
            ),
            HttpNativeWire {
                rev: 54460,
                compression: Some("zstd".into()),
            }
        );
        assert_eq!(
            HttpNativeWire::from_query("compress=0&compress=1"),
            HttpNativeWire {
                rev: 0,
                compression: None,
            }
        );

        // Parameter names are case-sensitive (`Compress=1` is ignored).
        assert_eq!(
            HttpNativeWire::from_query("Compress=1&Client_Protocol_Version=54460"),
            HttpNativeWire {
                rev: 0,
                compression: None,
            }
        );

        // `compress=TRUE` enables compression with default lz4; `compression` is fallback.
        assert_eq!(
            HttpNativeWire::from_query("compress=TRUE"),
            HttpNativeWire {
                rev: 0,
                compression: Some("lz4".into()),
            }
        );
        assert_eq!(
            HttpNativeWire::from_query("compress=TRUE&compression=zstd"),
            HttpNativeWire {
                rev: 0,
                compression: Some("zstd".into()),
            }
        );
        assert_eq!(
            HttpNativeWire::from_query(
                "compress=1&compression=lz4&network_compression_method=zstd"
            ),
            HttpNativeWire {
                rev: 0,
                compression: Some("zstd".into()),
            }
        );

        // Bad or negative revision parses as 0.
        assert_eq!(
            HttpNativeWire::from_query("client_protocol_version=notanumber&compress=1"),
            HttpNativeWire {
                rev: 0,
                compression: Some("lz4".into()),
            }
        );
        assert_eq!(
            HttpNativeWire::from_query("client_protocol_version=-5"),
            HttpNativeWire {
                rev: 0,
                compression: None,
            }
        );
    }
}
