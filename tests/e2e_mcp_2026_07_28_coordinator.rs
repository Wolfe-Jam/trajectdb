//! MCP protocol revision 2026-07-28 on the coordinator `POST /mcp`, dual-era: same rules as the
//! node dispatcher (`e2e_mcp_2026_07_28.rs`). Requests that declare no version keep the legacy
//! behaviour; requests that declare a modern version are validated and served statelessly.

use super::cluster_http_common::*;

use trajectdb::codec::json::{self, JsonValue};

const V: &str = "2026-07-28";

fn mcp(addr: &str, headers: &[(&str, &str)], body: &str) -> (u16, JsonValue) {
    let (st, _, b) = http_raw(addr, "POST", "/mcp", headers, body.as_bytes());
    let text = String::from_utf8_lossy(&b).into_owned();
    (st, json::parse(&text).unwrap_or(JsonValue::String(text)))
}

fn modern_body(method: &str, version: &str, extra: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":7,"method":"{method}","params":{{{extra}"_meta":{{"io.modelcontextprotocol/protocolVersion":"{version}","io.modelcontextprotocol/clientInfo":{{"name":"t","version":"1"}},"io.modelcontextprotocol/clientCapabilities":{{}}}}}}}}"#
    )
}

fn err_code(v: &JsonValue) -> Option<i64> {
    v.get("error")?.get("code")?.as_i64()
}

fn result(v: &JsonValue) -> &JsonValue {
    v.get("result")
        .unwrap_or_else(|| panic!("missing result: {v:?}"))
}

fn assert_modern_result(v: &JsonValue) {
    let r = result(v);
    assert_eq!(
        r.get("resultType").and_then(|x| x.as_str()),
        Some("complete"),
        "{v:?}"
    );
    let info = r
        .get("_meta")
        .and_then(|m| m.get("io.modelcontextprotocol/serverInfo"))
        .unwrap_or_else(|| panic!("missing serverInfo: {v:?}"));
    assert_eq!(info.get("name").and_then(|x| x.as_str()), Some("trajectdb"));
}

#[test]
fn mcp_2026_coordinator_dual_era() {
    let dir = make_temp_dir("mcp2026coord");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_c, coord) = spawn_coordinator(&[a0, a1], &[]);

    let (st, resp) = http_request(
        &coord,
        "POST",
        "/api/v1/spans/batch",
        r#"[{"trace_id":"00000000000000000000000000002000","span_id":"0000000000000001","name":"s0","model":"gpt-5"}]"#,
    );
    assert!((200..300).contains(&st), "ingest spans: {st} {resp}");

    // Legacy: unchanged.
    let (st, v) = mcp(
        &coord,
        &[],
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    );
    assert_eq!(st, 200);
    assert_eq!(
        result(&v).get("protocolVersion").and_then(|x| x.as_str()),
        Some("2024-11-05")
    );
    let (st, legacy_list) = mcp(
        &coord,
        &[],
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
    );
    assert_eq!(st, 200);
    assert!(result(&legacy_list).get("resultType").is_none());
    let (st, v) = mcp(
        &coord,
        &[],
        r#"{"jsonrpc":"2.0","id":3,"method":"nope","params":{}}"#,
    );
    assert_eq!((st, err_code(&v)), (200, Some(-32601)));

    // Modern: server/discover.
    let (st, v) = mcp(
        &coord,
        &[
            ("MCP-Protocol-Version", V),
            ("Mcp-Method", "server/discover"),
        ],
        &modern_body("server/discover", V, ""),
    );
    assert_eq!(st, 200, "{v:?}");
    assert_modern_result(&v);
    assert_eq!(
        result(&v).get("cacheScope").and_then(|x| x.as_str()),
        Some("public")
    );

    // Modern: tools/list matches the legacy list, plus cache fields.
    let (st, v) = mcp(
        &coord,
        &[("MCP-Protocol-Version", V), ("Mcp-Method", "tools/list")],
        &modern_body("tools/list", V, ""),
    );
    assert_eq!(st, 200, "{v:?}");
    assert_modern_result(&v);
    assert!(result(&v).get("ttlMs").and_then(|x| x.as_i64()).is_some());
    assert_eq!(result(&v).get("tools"), result(&legacy_list).get("tools"));

    // Modern: tools/call through scatter-gather.
    let call = modern_body(
        "tools/call",
        V,
        r#""name":"trajectdb_query_sql","arguments":{"query":"SELECT model, COUNT(*) AS n FROM spans GROUP BY model ORDER BY model"},"#,
    );
    let (st, v) = mcp(
        &coord,
        &[
            ("MCP-Protocol-Version", V),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "trajectdb_query_sql"),
        ],
        &call,
    );
    assert_eq!(st, 200, "{v:?}");
    assert_modern_result(&v);
    assert_eq!(
        result(&v).get("isError").and_then(|x| x.as_bool()),
        Some(false),
        "{v:?}"
    );

    // Modern: validation errors.
    let (st, v) = mcp(
        &coord,
        &[("Mcp-Method", "tools/list")],
        &modern_body("tools/list", V, ""),
    );
    assert_eq!((st, err_code(&v)), (400, Some(-32020)), "{v:?}");
    let (st, v) = mcp(
        &coord,
        &[
            ("MCP-Protocol-Version", "1900-01-01"),
            ("Mcp-Method", "tools/list"),
        ],
        &modern_body("tools/list", "1900-01-01", ""),
    );
    assert_eq!((st, err_code(&v)), (400, Some(-32022)), "{v:?}");
    let (st, v) = mcp(
        &coord,
        &[
            ("MCP-Protocol-Version", V),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "trajectdb_autocomplete"),
        ],
        &call,
    );
    assert_eq!((st, err_code(&v)), (400, Some(-32020)), "{v:?}");
    let (st, v) = mcp(
        &coord,
        &[("MCP-Protocol-Version", V), ("Mcp-Method", "initialize")],
        &modern_body("initialize", V, ""),
    );
    assert_eq!((st, err_code(&v)), (404, Some(-32601)), "{v:?}");
}
