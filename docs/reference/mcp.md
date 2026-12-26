# Model Context Protocol

The standalone [JSON-RPC dispatcher](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs) and the [coordinator](https://github.com/future-agi/trajectdb/blob/main/src/cluster/coordinator.rs) accept JSON at `POST /mcp`. They serve MCP protocol revision `2026-07-28` statelessly and keep the `2024-11-05` handshake for clients that declare no version; see [protocol versions](#protocol-versions). Use an HTTP host that accepts ordinary JSON responses. A host that requires SSE or stdio needs an adapter.

On a distributed cluster, the coordinator's `POST /mcp` endpoint advertises and executes the 5 cluster-routed tools (`trajectdb_query_sql`, `trajectdb_recall_memory`, `trajectdb_store_memory`, `trajectdb_mcp_tool_analytics`, and `trajectdb_mine_rl`), enforcing the same authentication, role, and tenant isolation checks as single-node shards.

## Configure a client

Set the local URL to `http://127.0.0.1:4318/mcp`, method to `POST`, `Content-Type` to `application/json` and `Authorization` to `Bearer` followed by the API key. For remote hosts use HTTPS and verify the certificate. Use [authentication](../getting-started/quickstart.md#enable-authentication) even on loopback. These examples assume a key in `TRAJECTDB_API_KEY`.

<!-- test -->
```bash
curl -fsS http://127.0.0.1:4318/mcp \
  -H 'Content-Type: application/json' \
  -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' \
  | python3 -c 'import json,sys; print([tool["name"] for tool in json.load(sys.stdin)["result"]["tools"]])'
```

A client that declares no protocol version, like the example above, uses the `2024-11-05` handshake: call `initialize` to inspect capabilities and send `notifications/initialized` to acknowledge initialization. Use `tools/list` for discovery and `tools/call` for invocation. See the [Python and curl host examples](../interfaces/http-rest-api.md#host-setup) or the [TypeScript client](../getting-started/sdks-and-ingestion.md#typescript-sdk).

## Protocol versions {#protocol-versions}

The dispatcher chooses the revision per request, after authentication:

| Request | Served as |
|---|---|
| `params._meta["io.modelcontextprotocol/protocolVersion"]` present, or an `MCP-Protocol-Version` header with a non-legacy value | `2026-07-28`, stateless |
| No version, or an `MCP-Protocol-Version` header of `2024-11-05`, `2025-03-26`, `2025-06-18` or `2025-11-25` | `2024-11-05` handshake, unchanged |

A `2026-07-28` request carries the version in `_meta` and sends three headers: `MCP-Protocol-Version` equal to the `_meta` version, `Mcp-Method` equal to the JSON-RPC `method`, and, for `tools/call`, `Mcp-Name` equal to `params.name`. `Mcp-Name` may use the `=?base64?…?=` form. On this path:

- `server/discover` returns `supportedVersions`, `capabilities` and server identity.
- `tools/list`, `tools/call` and `server/discover` results carry `resultType: "complete"` and `io.modelcontextprotocol/serverInfo` in result `_meta`. `tools/list` and `server/discover` also carry `ttlMs` and `cacheScope: "public"`; the tool manifest is the same for every role.
- A missing header, or one that disagrees with the body, returns HTTP 400 with `HeaderMismatch` (`-32020`). A version other than `2026-07-28` returns HTTP 400 with `UnsupportedProtocolVersion` (`-32022`) and `data.supported` / `data.requested`.
- `initialize`, `ping`, `notifications/initialized` and other unknown methods return HTTP 404 with `-32601`.

<!-- illustrative -->
```bash
curl -fsS http://127.0.0.1:4318/mcp \
  -H 'Content-Type: application/json' \
  -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  -H 'MCP-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: server/discover' \
  -d '{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}'
```

## Keys held by agents

Give each agent a distinct [read-only role](../interfaces/http-rest-api.md#roles-and-endpoint-enforcement) such as `ro_reports`. Grant table access and tenant scope deliberately. Keep keys in the host's secret store, outside prompts, transcripts and logs. Require operator review for actions with side effects.

Discovery returns the tool manifest. A listed tool may still reject a call. The dispatcher authenticates first, then uses tool-specific permissions independently of the REST route list. In particular, `trajectdb_query_sql` can execute writes allowed by the caller's SQL grants.

## Tool catalogue

The [generator](https://github.com/future-agi/trajectdb/blob/main/scripts/generate_interface_docs.py) reads `tools/list` from the local binary, checks it against the router, and adds reviewed permissions. An asterisk after an argument marks it as required by the manifest. Some actions require additional values at execution time. Read the live `inputSchema.properties` for types and descriptions.

<!-- tools:start -->

| Tool | Effect | Required access | Arguments |
| --- | --- | --- | --- |
| `trajectdb_query_sql` | Read/write | SQL grants for the statement | `query*` |
| `trajectdb_recall_memory` | Read | Admin | `as_of_ns`, `limit`, `query*`, `user_id` |
| `trajectdb_store_memory` | Write | Write | `agent_name`, `confidence`, `content*`, `salience`, `supersedes`, `tier`, `user_id` |
| `trajectdb_mcp_tool_analytics` | Read | Read | `limit`, `min_calls` |
| `trajectdb_mine_rl` | Read | Admin | `min_margin`, `min_std`, `mode` |
| `trajectdb_autocomplete` | Read | Read | `column`, `limit`, `mode`, `prefix`, `table` |
| `discover_causal_forks` | Read | Read | `min_chi2`, `min_failure_lift`, `min_support`, `tenant`, `top_k` |
| `scan_merkle_pii` | Read | Read | `limit`, `tenant` |
| `search_merkle_bm25` | Read | Read | `query*`, `tenant`, `top_k` |
| `simulate_kv_routing` | Read | Read | `cached_input_usd_per_1m`, `input_usd_per_1m`, `max_context_turns`, `replicas`, `strip_dynamic_root_prefix`, `tenant` |
| `analyze_drift` | Read | Read | `baseline*`, `bins`, `current*`, `split_col*`, `table*`, `value_col*`, `where` |
| `detect_changepoints` | Read | Read | `drift_k`, `limit`, `mad_window`, `mad_z`, `order_by`, `table*`, `threshold_h`, `value_col*`, `where` |
| `rehydrate_trajectory` | Read | Read | `mode`, `tenant_id`, `trace_id*`, `turn` |
| `analyze_compaction` | Read | Read | `tenant_id`, `trace_id*` |
| `mine_scenarios` | Read | Read | `disengagement`, `hard_brake_g`, `limit`, `match_mode`, `post_window_ms`, `pre_window_ms`, `steering_torque_spike`, `tenant_id`, `ttc_below`, `voice_barge_in_latency_above_ms` |
| `prove_trace` | Read | Read | `tenant_id`, `trace_id*` |
| `prove_erasure` | Read | Superuser | `key_name*` |
| `manage_branch` | Read/write | Read list/diff/spans, Write create/write_spans/merge, Admin drop | `action*`, `base`, `description`, `if_exists`, `name`, `parent`, `policy`, `source`, `spans`, `target`, `tenant_id`, `trace_id` |
| `manage_continuous_alert` | Read/write | Read list/history, Admin create/drop, Superuser for global changes | `action*`, `condition`, `cooldown_ms`, `dedup_window_secs`, `if_exists`, `if_not_exists`, `limit`, `metric`, `name`, `severity`, `since_seq`, `tenant_id`, `threshold`, `webhook_url` |
| `get_attestation_public_key` | Read | Read | — |
| `slice_video` | Read | Read | `end_ns*`, `format`, `start_ns*`, `tenant_id`, `track_or_rig*` |
| `query_spatial_4d` | Read | Read | `lat`, `limit`, `lon`, `max_xyz`, `min_xyz`, `radius_m`, `t_end_ns`, `t_start_ns`, `tenant_id` |
| `training_stream_stats` | Read | Read | `tenant_id` |
| `update_training_priorities` | Write | Write | `priorities`, `sample_ids`, `tenant_id`, `updates` |
| `verify_compliance` | Read | Superuser | — |
| `manage_rollup_view` | Read/write | Read list/query, Write create/drop | `action*`, `bucket_secs`, `end_ns`, `group_by`, `if_exists`, `if_not_exists`, `max_groups`, `metrics`, `name`, `start_ns`, `tenant_id`, `time_bucket_ns`, `where_filters` |
| `query_external_lake` | Read | Read registered tables, Superuser for URIs | `as_of_timestamp_ms`, `format`, `limit`, `location`, `projection`, `ref_name`, `snapshot_id`, `table_name`, `tenant_id`, `time_travel` |
| `manage_geo_residency` | Read/write | Superuser | `action*`, `allowed_regions`, `compliance_tags`, `home_region`, `if_exists`, `mode`, `replica_regions`, `require_tls`, `tenant_id` |
| `list_streaming_pipelines` | Read | Superuser | `tenant_id` |

<!-- tools:end -->

## Limits

Check [JSON-RPC errors](error-codes.md#mcp) and `result.isError` even on HTTP success. Retries with the same `Idempotency-Key` are limited to [one process and a bounded time window](../interfaces/http-rest-api.md#replay-limits). Inspect the result of a write before retrying after a timeout. Alert `seq_id` values used by `manage_continuous_alert` (`action="history"`, `since_seq`) are backed by a durable high-water mark (`alerts/.alert_seq_hwm`) and continue strictly above pre-restart IDs after clean or unclean restarts.

## Not supported

There is no GET event stream or native stdio transport. A sequence of tool calls does not establish a SQL transaction.
