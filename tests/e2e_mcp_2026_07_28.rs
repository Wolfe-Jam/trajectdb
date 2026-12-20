//! MCP protocol revision 2026-07-28 on `POST /mcp` (node dispatcher), dual-era:
//! requests that declare a modern version are validated and served statelessly; requests that
//! declare none (today's SDKs, docs and tests) keep the legacy behaviour unchanged.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::server::http::{ServerHandle, spawn_server};
use trajectdb::{DbConfig, TrajectDb};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);
const KEY: &str = "key_mcp_2026";
const V: &str = "2026-07-28";

fn start() -> (ServerHandle, PathBuf) {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_mcp_2026_{}_{seq}_{}",
        std::process::id(),
        now_unix_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec![KEY.into()];
    let db = TrajectDb::open(cfg).unwrap();
    (spawn_server(db, "127.0.0.1:0", 2).unwrap(), dir)
}

fn post_mcp(addr: &str, headers: &[(&str, &str)], body: &str) -> (u16, JsonValue) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("header terminator");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    let body_bytes = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        let mut out = Vec::new();
        let mut rest = &raw[split + 4..];
        while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
            let sz = usize::from_str_radix(std::str::from_utf8(&rest[..pos]).unwrap().trim(), 16)
                .unwrap_or(0);
            rest = &rest[pos + 2..];
            if sz == 0 {
                break;
            }
            out.extend_from_slice(&rest[..sz]);
            rest = &rest[sz + 2..];
        }
        out
    } else {
        raw[split + 4..].to_vec()
    };
    let text = String::from_utf8_lossy(&body_bytes).to_string();
    let parsed = json::parse(&text).unwrap_or(JsonValue::String(text));
    (status, parsed)
}

fn bearer() -> String {
    format!("Bearer {KEY}")
}

/// Body with modern `_meta`. `extra` is spliced into `params` (e.g. `"name":"x",`).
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
fn test_mcp_2026_01_legacy_requests_unchanged() {
    let (srv, dir) = start();
    let auth = bearer();
    let h = [("Authorization", auth.as_str())];

    let (st, v) = post_mcp(
        &srv.addr,
        &h,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    );
    assert_eq!(st, 200);
    assert_eq!(
        result(&v).get("protocolVersion").and_then(|x| x.as_str()),
        Some("2024-11-05")
    );

    let (st, v) = post_mcp(
        &srv.addr,
        &h,
        r#"{"jsonrpc":"2.0","id":2,"method":"ping","params":{}}"#,
    );
    assert_eq!(st, 200);
    assert!(v.get("result").is_some());

    let (st, v) = post_mcp(
        &srv.addr,
        &h,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}"#,
    );
    assert_eq!(st, 200);
    let r = result(&v);
    assert!(
        r.get("resultType").is_none(),
        "legacy result must not change: {v:?}"
    );
    assert!(r.get("ttlMs").is_none());

    // A legacy client (2025-06-18+) echoes its negotiated legacy version: still legacy.
    let h2 = [
        ("Authorization", auth.as_str()),
        ("MCP-Protocol-Version", "2024-11-05"),
    ];
    let (st, v) = post_mcp(
        &srv.addr,
        &h2,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/list","params":{}}"#,
    );
    assert_eq!(st, 200);
    assert!(result(&v).get("resultType").is_none());

    // Legacy unknown method keeps HTTP 200 + -32601.
    let (st, v) = post_mcp(
        &srv.addr,
        &h,
        r#"{"jsonrpc":"2.0","id":5,"method":"nope","params":{}}"#,
    );
    assert_eq!(st, 200);
    assert_eq!(err_code(&v), Some(-32601));

    srv.stop();
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn test_mcp_2026_02_discover_list_and_call() {
    let (srv, dir) = start();
    let auth = bearer();

    let h = [
        ("Authorization", auth.as_str()),
        ("MCP-Protocol-Version", V),
        ("Mcp-Method", "server/discover"),
    ];
    let (st, v) = post_mcp(&srv.addr, &h, &modern_body("server/discover", V, ""));
    assert_eq!(st, 200, "{v:?}");
    assert_modern_result(&v);
    let r = result(&v);
    let versions: Vec<&str> = r
        .get("supportedVersions")
        .and_then(|x| x.as_array())
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    assert_eq!(versions, vec![V]);
    assert!(r.get("capabilities").and_then(|c| c.get("tools")).is_some());
    assert!(
        r.get("ttlMs")
            .and_then(|x| x.as_i64())
            .is_some_and(|t| t > 0)
    );
    assert_eq!(r.get("cacheScope").and_then(|x| x.as_str()), Some("public"));

    // tools/list: modern fields added, same tools in the same order as the legacy path.
    let h = [
        ("Authorization", auth.as_str()),
        ("MCP-Protocol-Version", V),
        ("Mcp-Method", "tools/list"),
    ];
    let (st, modern) = post_mcp(&srv.addr, &h, &modern_body("tools/list", V, ""));
    assert_eq!(st, 200, "{modern:?}");
    assert_modern_result(&modern);
    assert_eq!(
        result(&modern).get("cacheScope").and_then(|x| x.as_str()),
        Some("public")
    );
    let (_, legacy) = post_mcp(
        &srv.addr,
        &[("Authorization", auth.as_str())],
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
    );
    let names = |v: &JsonValue| -> Vec<String> {
        result(v)
            .get("tools")
            .and_then(|t| t.as_array())
            .unwrap()
            .iter()
            .filter_map(|t| t.get("name").and_then(|n| n.as_str()).map(String::from))
            .collect()
    };
    assert!(!names(&modern).is_empty());
    assert_eq!(
        names(&modern),
        names(&legacy),
        "tools/list order must be deterministic"
    );

    // tools/call, plain and Base64-sentinel Mcp-Name.
    for mcp_name in [
        "trajectdb_query_sql",
        "=?base64?dHJhamVjdGRiX3F1ZXJ5X3NxbA==?=",
    ] {
        let h = [
            ("Authorization", auth.as_str()),
            ("MCP-Protocol-Version", V),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", mcp_name),
        ];
        let body = modern_body(
            "tools/call",
            V,
            r#""name":"trajectdb_query_sql","arguments":{"query":"SELECT 1"},"#,
        );
        let (st, v) = post_mcp(&srv.addr, &h, &body);
        assert_eq!(st, 200, "{v:?}");
        assert_modern_result(&v);
        assert_eq!(
            result(&v).get("isError").and_then(|x| x.as_bool()),
            Some(false),
            "{v:?}"
        );
    }

    srv.stop();
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn test_mcp_2026_03_header_validation_and_versions() {
    let (srv, dir) = start();
    let auth = bearer();
    let a = auth.as_str();
    let list = modern_body("tools/list", V, "");

    // Missing MCP-Protocol-Version with modern _meta -> 400 HeaderMismatch.
    let (st, v) = post_mcp(
        &srv.addr,
        &[("Authorization", a), ("Mcp-Method", "tools/list")],
        &list,
    );
    assert_eq!((st, err_code(&v)), (400, Some(-32020)), "{v:?}");

    // Header and _meta disagree -> 400 HeaderMismatch.
    let body = modern_body("tools/list", "2099-01-01", "");
    let (st, v) = post_mcp(
        &srv.addr,
        &[
            ("Authorization", a),
            ("MCP-Protocol-Version", V),
            ("Mcp-Method", "tools/list"),
        ],
        &body,
    );
    assert_eq!((st, err_code(&v)), (400, Some(-32020)), "{v:?}");

    // Modern header but no _meta version -> 400 HeaderMismatch.
    let (st, v) = post_mcp(
        &srv.addr,
        &[
            ("Authorization", a),
            ("MCP-Protocol-Version", V),
            ("Mcp-Method", "tools/list"),
        ],
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
    );
    assert_eq!((st, err_code(&v)), (400, Some(-32020)), "{v:?}");

    // Consistent but unsupported version -> 400 UnsupportedProtocolVersion with data.
    let body = modern_body("tools/list", "1900-01-01", "");
    let (st, v) = post_mcp(
        &srv.addr,
        &[
            ("Authorization", a),
            ("MCP-Protocol-Version", "1900-01-01"),
            ("Mcp-Method", "tools/list"),
        ],
        &body,
    );
    assert_eq!((st, err_code(&v)), (400, Some(-32022)), "{v:?}");
    let data = v.get("error").and_then(|e| e.get("data")).unwrap();
    assert_eq!(
        data.get("requested").and_then(|x| x.as_str()),
        Some("1900-01-01")
    );
    assert_eq!(
        data.get("supported")
            .and_then(|x| x.as_array())
            .map(|a| a.len()),
        Some(1)
    );

    // Missing / mismatched Mcp-Method -> 400 HeaderMismatch.
    let (st, v) = post_mcp(
        &srv.addr,
        &[("Authorization", a), ("MCP-Protocol-Version", V)],
        &list,
    );
    assert_eq!((st, err_code(&v)), (400, Some(-32020)), "{v:?}");
    let (st, v) = post_mcp(
        &srv.addr,
        &[
            ("Authorization", a),
            ("MCP-Protocol-Version", V),
            ("Mcp-Method", "tools/call"),
        ],
        &list,
    );
    assert_eq!((st, err_code(&v)), (400, Some(-32020)), "{v:?}");

    // tools/call: missing, mismatched and malformed Mcp-Name -> 400 HeaderMismatch.
    let call = modern_body(
        "tools/call",
        V,
        r#""name":"trajectdb_query_sql","arguments":{"query":"SELECT 1"},"#,
    );
    for name in [None, Some("trajectdb_autocomplete"), Some("=?base64?***?=")] {
        let mut h = vec![
            ("Authorization", a),
            ("MCP-Protocol-Version", V),
            ("Mcp-Method", "tools/call"),
        ];
        if let Some(n) = name {
            h.push(("Mcp-Name", n));
        }
        let (st, v) = post_mcp(&srv.addr, &h, &call);
        assert_eq!(
            (st, err_code(&v)),
            (400, Some(-32020)),
            "Mcp-Name {name:?}: {v:?}"
        );
    }

    // Unknown and removed methods on the modern path -> 404 + -32601.
    for m in ["nope/method", "initialize", "ping"] {
        let (st, v) = post_mcp(
            &srv.addr,
            &[
                ("Authorization", a),
                ("MCP-Protocol-Version", V),
                ("Mcp-Method", m),
            ],
            &modern_body(m, V, ""),
        );
        assert_eq!((st, err_code(&v)), (404, Some(-32601)), "{m}: {v:?}");
    }

    // Fail-closed: authentication runs before any version handling.
    let (st, _) = post_mcp(
        &srv.addr,
        &[("MCP-Protocol-Version", V), ("Mcp-Method", "tools/list")],
        &list,
    );
    assert_eq!(st, 401);

    srv.stop();
    let _ = fs::remove_dir_all(dir);
}
