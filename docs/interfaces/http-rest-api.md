# HTTP, REST, ClickHouse HTTP & MCP API Reference

TrajectDB's primary HTTP/1.1 + HTTPS/mTLS server (default bind `127.0.0.1:4318`) unifies five interfaces on a single port:

1. **ClickHouse-compatible HTTP SQL interface** (`GET`/`POST /`) for drop-in ClickHouse clients, `INSERT ... FORMAT JSONEachRow`, and parameterized queries.
2. **OpenTelemetry OTLP/HTTP trace ingest** (`POST /v1/traces`) supporting both JSON and binary Protobuf.
3. **Domain REST API** (`/api/v1/*`) for spans, SQL/ATQL queries, Parquet/Arrow export, eval scores, annotations, datasets, experiments, RL mining, cognitive memory, multimodal media/blobs, voice, robotics, CDC polling, security, and administration.
4. **Native Model Context Protocol (MCP) JSON-RPC 2.0 server** (`POST /mcp`) for direct AI agent tool integration.
5. **Embedded Observatory Web Console** (`GET /`, `/ui`) and **health/Prometheus probes** (`/ping`, `/healthz`, `/readyz`, `/metrics`).

See [the route index](#route-index) for methods and required access. Examples use Bash and a local server with a write key in `TRAJECTDB_API_KEY`.

> **Warning**
> On a fresh instance without keys or OIDC, anonymous clients have **superuser** access, including writes and DDL. [Enable authentication](../getting-started/quickstart.md#enable-authentication) even on loopback. Browser origin checks cannot authenticate a client. The [current listener](https://github.com/future-agi/trajectdb/blob/main/src/server/http.rs) restricts origins by default. Allow only trusted origins, especially when upgrading from versions that used wildcard CORS in local mode.

## HTTP Transport Architecture & Guarantees {#http-transport}

| Feature | Behavior |
| :--- | :--- |
| **Keep-Alive** | Persistent HTTP/1.1 connections up to `1,000` requests/connection and `30s` idle timeout (`Keep-Alive: timeout=30, max=1000`). The server and coordinator park idle sessions between requests so other clients can use the workers. On a standalone node (`serve` and `reader`), parked idle sessions and accepted connections that have not sent a request yet share one cap, `--http-max-connections`: by default RAM / 64 KiB, clamped to 64–65,536, then capped at 3/4 of the open-file limit (192 at a limit of 256). RAM here is the host memory, or a quarter of the container's cgroup memory limit when that is lower. The coordinator's idle pool holds `workers × 64` sessions, clamped to 1,024–4,096. A session that finds its pool full after a response is still parked, and the pool closes another connection to stay within its cap: the oldest accepted connection that has not sent any request bytes, else the oldest session idle for at least 1 s, else the session just parked. `trajectdb_http_admission_evicted_total` counts the first two cases. `--http-max-pending-per-ip` (default `0`, no cap) limits how many accepted connections from one IP may wait for their first request bytes; a connection over it gets `503` and is counted in `trajectdb_http_admission_per_ip_refused_total`. Leave it at `0` behind a load balancer, NAT or ingress, where many clients share a few addresses. The per-IP cap applies on Unix only: on other targets the flag is accepted, the server logs a warning at startup, and no per-IP cap applies. |
| **Timeouts & Body Limits** | `10s` header deadline; `8 KiB` (`8,192` bytes) max request line (`414 URI Too Long` with `Connection: close`; send large SQL queries in a `POST` body); throughput-based body deadline (about `128 KiB/s`, max `300s`); `96 MiB` max wire body / strict `64 MiB` cumulative decompressed cap (`413 Payload Too Large`); supports `Expect: 100-continue`. The [HTTP reader](https://github.com/future-agi/trajectdb/blob/main/src/server/http.rs) allows 10 s for headers. A known body length gets 15 s plus 1 s per full 128 KiB, capped at 300 s. Chunked requests get 60 s. See [request limits](#limits). |
| **Transparent HTTP Compression** | Request `Content-Encoding: gzip \| deflate \| zstd` (authenticated, and rate-limited when `--rate-limit-rps` is set, before decompression; `window_log_max(23)` ZSTD cap, `<= 2` layers, `64 MiB` cumulative cap) and response `Accept-Encoding: gzip \| zstd` (`flate2` with `zlib-rs` for gzip and the `zstd` crate, compressing both eligible buffered bodies and streamed SQL chunked responses while skipping SSE, Parquet, Arrow IPC, and already-compressed payloads). The server buffers each upload before decoding. See [request decoding](#request-decoding) and [response buffering](#response-buffering) for limits and compression settings. |
| **Request-Smuggling Defense** | Rejects conflicting `Content-Length` + `Transfer-Encoding` or differing duplicate `Content-Length` headers (`400 Bad Request`). |
| **Streaming Chunked Responses** | `Transfer-Encoding: chunked` for `JSONEachRow`/`NDJSON` and `JSONStringsEachRow` (always, in 256-row chunks), large ClickHouse HTTP (`TabSeparated*`, `CSV*`, `JSON*`, multi-block `Native`) and REST `/api/v1/query` results above 1,024 rows or 256 KiB, Zstd Parquet v2, and Arrow IPC streams. For SQL results, execution checks `--max-query-memory-mb` incrementally before [output encoding and delivery](#response-buffering). CDC returns a single buffered batch. |
| **Admission Overflow** | A connection waits in a bounded worker queue until a worker is free. A connection that cannot be admitted goes to a dedicated TLS-aware reject pool, which returns a clean `503 Service Unavailable` + `Retry-After: 1` instead of a raw `ECONNRESET`. On a standalone node (`serve` and `reader`), a connection enters the queue once its request bytes arrive (on Unix; on other targets, when it is accepted). The queue holds `--http-max-queue` requests, new and keep-alive alike: by default RAM / 128 KiB, clamped to 4,096–32,768, with RAM as in the keep-alive row, then capped at 3/4 of the open-file limit, at the serving share of the descriptor budget described below and at RAM / 16 KiB (each queued request holds a socket, with its share of that budget, and a 16 KiB read buffer). Below a limit of about 1,280 descriptors the serving share is the lower bound: 720 at a limit of 1,024 and 180 at 256. The depth only bounds descriptors and memory; how long a request may wait is set by the queue deadlines below. The node answers `503` to a request that finds the queue full, to a new connection over `--http-max-connections`, and to a new connection that has waited 2 s in the queue. Its reject pool takes up to 256 connections at a time; beyond that a connection is closed without a response. On both a standalone node and the coordinator, each accepted connection also holds a share of a process-wide descriptor budget until its socket closes, whether it is waiting for its first bytes, parked between requests, queued, being served or getting a `503`. The budget is the soft open-file limit minus a reserve of a quarter of the limit, between 32 and 256 descriptors, kept for files, the WAL and outgoing connections. On a standalone node the gRPC, PostgreSQL wire and ClickHouse native TCP listeners share the same budget, and on the coordinator its PostgreSQL wire listener does (a session over the serving share gets SQLSTATE `53300`). A connection accepted over the budget's serving share gets the `503`. When the small share kept for those `503`s is used up too, the listener stops accepting and new clients wait in the kernel backlog. `/metrics` reports `trajectdb_process_fd_budget`, `trajectdb_process_fd_in_use` and `trajectdb_http_accept_paused_total`, which counts each time a listener stops accepting, once per pause however long it lasts. The health-probe listener does not take from the budget. On the coordinator, the queue holds `max(workers × 8, 256)` new connections. A new connection gets the `503` once it has waited 2 s, or at once when the queue is full, and the coordinator's reject pool takes up to 64 connections at a time. On both, a keep-alive request waiting in the queue has a deadline only when the previous request on its connection carried `X-TrajectDB-Overload-Aware: 1`: it then gets the `503` once it has waited 2 s, or 250 ms while the queue has not emptied for 1 s (queue sojourn time, as in CoDel, RFC 8289). Other keep-alive requests wait with no deadline, so routers that treat every `503` as a failure keep their previous behaviour. Every admission `503` carries `X-TrajectDB-Overloaded: admission` and `Connection: close`: the node refused the request before running it because it is busy. Its JSON body has the `error` message, `"reason": "overloaded"` and `"retry_after_ms": 1000`. A coordinator reply that passes on a shard's admission `503` body, alone or inside a split write's reply, gets `Retry-After` from that hint; the coordinator does not forward `X-TrajectDB-Overloaded` itself. The coordinator sends `X-TrajectDB-Overload-Aware: 1` on its shard requests. It never ejects a replica for a `503` marked `X-TrajectDB-Overloaded`, retries a read once on another replica while overload retries stay within about 10% of reads, and returns other overload `503`s to the client. The coordinator queues keep-alive requests with no limit. A standalone node's `/metrics` reports `trajectdb_http_admission_queue_depth`, `trajectdb_http_admission_tracked_connections`, `trajectdb_http_admission_rejected_total` and `trajectdb_http_admission_dropped_total`, summed over the HTTP listeners in the process. On a standalone node, an HTTP query that finds no free concurrency permit waits up to 45 s for one, then returns `503` with `Retry-After: 1`. It returns that `503` without waiting when HTTP workers holding or waiting for permits already number half the worker pool (rounded down), or when the query's lane already has as many waiters as its permit limit (`TRAJECTDB_MAX_HEAVY_CONCURRENT_QUERIES` for heavy scans, `TRAJECTDB_MAX_CONCURRENT_QUERIES` for other queries). Lane waiters include PostgreSQL wire and ClickHouse TCP queries in the same process. Those two protocols serve each connection on its own thread, so their queries are not refused at the lane limit: they wait up to the full 45 s. `TRAJECTDB_MAX_WAITING_QUERIES` caps the queries waiting for a permit over every protocol (default `0`, no cap); an HTTP query over it gets the same `503`. |
| **Dedicated Health Port** | Optional `--health-bind` serves plaintext `/health`, `/healthz`, `/ping`, `/readyz`, and `/metrics` isolated from the mTLS query worker pool. On Unix the listener holds up to 1,024 connections at once, at most 64 per client address (512 for a loopback address). A connection must send its first byte within 750 ms and its complete request line and headers within 1.5 s of being accepted; the deadline does not restart for each header line. A new connection from an address at its cap replaces that address's oldest connection that has sent nothing, and is closed if there is none. At the total cap it replaces the oldest connection that has sent nothing (on `serve`, the oldest of the address holding the most connections), and is closed if there is none. `/metrics` scrapes run on two separate worker threads, so a slow scrape does not delay `/healthz` or `/readyz`. Other targets keep the same deadlines with a worker pool and lower per-address caps; see [Windows](../operations/windows.md). The `raft` and `compactor` `--health-bind` listeners serve each connection on its own thread with the same deadlines, at most 256 connections at once (64 per address, 128 for loopback), and give a `POST /propose` body until 5 s after accept. Raft answers `503` to a proposal while 16 others are in progress. |
| **Browser clients** | The server checks `Origin` and loopback `Host` and restricts cross-site requests. For a reverse proxy, set `--cors-allowed-origins` to the external origin and `--allowed-hosts` to trusted forwarded hosts if required. Only explicitly allowed origins receive a CORS echo. `OPTIONS` preflight returns `204 No Content`. On a standalone node and on the coordinator, a request with `Origin` and a method other than `GET`, `HEAD` or `OPTIONS` also needs a non-simple `Content-Type` or a custom header, even from an allowed origin. See [browser writes](#browser-writes). |
| **Query-string decoding** | Standalone nodes and the coordinator form-decode query-string parameter names and values once: `%XX` becomes that byte and a raw `+` becomes a space. Send a literal `+`, for example in a base64 trace ID or a `param_*` value, as `%2B`. |

### Browser writes {#browser-writes}

A standalone node or coordinator answers `403` to a request that carries `Origin`, uses a method other than `GET`, `HEAD` or `OPTIONS`, and has neither a non-simple `Content-Type` nor a custom header. `text/plain`, `application/x-www-form-urlencoded`, `multipart/form-data` and a missing `Content-Type` count as simple; any other `Content-Type`, such as `application/json`, passes. A non-empty `X-Requested-With`, `X-TrajectDB-CSRF`, `X-CSRF-Token`, `Authorization`, `X-API-Key`, `X-ClickHouse-User`, `X-ClickHouse-Key`, `X-ClickHouse-Format`, `X-TrajectDB-Target-Shard` or `Idempotency-Key` header also passes. The rule applies to the server's own origin and to origins in `--cors-allowed-origins` alike. The one exception is a same-origin `POST /` with no query string whose body parses as a read-only SQL statement: a same-origin `text/plain` `SELECT` on `POST /` passes this check, while a `text/plain` `CREATE TABLE` gets `403`. A request with one of these methods and `Sec-Fetch-Mode: no-cors` gets `403` with or without `Origin`. The built-in console sends `application/json` on every `POST`. Clients that send no `Origin`, such as curl and the SDKs, are not affected by this rule. A browser always sets `Origin` and a page script cannot change it, so the `Origin` check alone stops cross-site requests; this rule is defense in depth on top of it, in the style of Django's CSRF check. The coordinator applies the same rule before authentication and before it decodes or forwards the body. A standalone node also applies it before it decodes the body, so on both the read-only exception sees the body as sent: a compressed body (for example `Content-Encoding: gzip`) never qualifies, and such a request needs a non-simple `Content-Type` or a custom header.

### Request decoding

A [standalone node](https://github.com/future-agi/trajectdb/blob/main/src/server/http.rs) and the [coordinator](https://github.com/future-agi/trajectdb/blob/main/src/cluster/coordinator.rs) check credentials before they decode a request body, whether or not a rate limit is set. On a standalone node, and on a coordinator configured with API keys, a request with missing or wrong credentials gets `401` and its body is never decompressed. A coordinator with OIDC configured and no API keys — whether OIDC was loaded at startup, applied later through `POST /api/v1/security/oidc`, or synchronized from a peer coordinator — verifies the JWT with its own OIDC verifier before decoding the body, and refuses a missing, invalid or non-JWT credential with `401` (or `403` for an unscoped non-admin token) without decoding it (see [coordinator routing](#coordinator-routing)). If a coordinator that started without OIDC fails to save or apply a shard-accepted update, it still refuses requests without credentials with `401` before decoding while allowing a corrective `POST /api/v1/security/oidc` to reach the shards. The public `GET` probe routes (`/health`, `/healthz`, `/readyz`, `/ping` and `/metrics`) do not read a body, so the standalone node and the coordinator drop any body sent to them without decoding it. A standalone node does the same for its public UI routes (`/`, `/ui`, `/index.html` and `/favicon.ico`), and an OIDC-only coordinator does the same for any `GET` to those paths. When `--rate-limit-rps` is set on a standalone node, the limiter also runs before decompression. Only `GET` and `HEAD` requests to `/health`, `/healthz` and `/readyz` skip it. The coordinator has no rate limiter.

At most two content encodings share the [decompression budget](#limits). The Zstd decoder also limits its window to 8 MiB (`window_log_max(23)`). A file can exceed this window even when its decoded size fits the request budget.

### Response buffering

[Standalone nodes](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs) enforce `--max-query-memory-mb` (default `256` MiB) incrementally while scanning custom tables, materialized views, user tables, and spans, as well as while projecting, deduplicating (`DISTINCT`), and combining (`UNION`/`INTERSECT`/`EXCEPT`) query results so an over-budget export fails early with HTTP `429` (on `/api/v1/query`, `/api/v1/export/parquet`, and `/api/v1/flight/query`) or ClickHouse exception code `241` (`X-ClickHouse-Exception-Code: 241` on `/`) before materializing the full result set. Because materialized row-map, projection, and payload bytes are now charged incrementally under `--max-query-memory-mb`, large unpaged exports and full-table scans that exceed the default 256 MiB budget (for example, roughly 335,000 rows of a 3-column custom table with a ~70-byte string column at ~800 bytes per materialized row, ~186,000 rows of a 10-column short-string table at ~1,440 bytes per row, ~1.5 million rows of a 3-column integer table at ~175 bytes per row, or fewer for wider rows and large span payloads), as well as reads under small configured budgets whose projected output exceeds the budget, are refused instead of growing memory unboundedly. For non-RLS custom tables and built-in tables with pushdown, page large exports with a stable key (`WHERE id > ... ORDER BY id LIMIT ...`) or raise `--max-query-memory-mb` (`TRAJECTDB_MAX_QUERY_MEMORY_MB`). Materialized-view sources, user-table sources, and RLS-scoped custom-table scans materialize and charge all visible leaf rows before `WHERE` and `LIMIT` run (because `LIMIT`/`Top-K` pushdown is disabled on those paths) — except on custom tables with `allow_extra_columns` enabled (the default) for `FROM` column-aliased queries (pre-rename rows are charged before post-rename RLS filtering) or `spans`-table RLS policies referencing undeclared extra columns (including on join right sides, which filter after scan), and on uncompacted merge-semantics (`ReplacingMergeTree` / `FINAL`) custom tables whenever an RLS policy cannot be pushed as an unaliased non-`NULL` `String`-typed `ORDER BY` key equality (including non-`String` keys, non-`ORDER BY` columns, `'NULL'`-valued policies, or aliased scans), which charge pre-dedup candidate rows during the scan and release excess bytes after post-dedup RLS filtering — so keyset paging does not reduce their leaf scan charge; raise `--max-query-memory-mb` (`TRAJECTDB_MAX_QUERY_MEMORY_MB`) when querying materialized views, user tables, or RLS-scoped custom tables whose scanned row set exceeds the budget. When a result fits in the query budget, `JSONEachRow`, `NDJSON`, and `JSONStringsEachRow` always stream in 256-row `Transfer-Encoding: chunked` chunks (except keyed writes buffered for idempotency replay); other ClickHouse HTTP formats (`TabSeparated*`, `CSV*`, `JSON*`, and multi-block `Native` in 1,024-row blocks) and REST `/api/v1/query` switch to chunked streaming once a result exceeds 1,024 rows or 256 KiB of estimated row bytes (replicated Multi-Raft apply keeps buffered replies). Streamed ClickHouse HTTP responses report `result_bytes: "0"` in `X-ClickHouse-Summary` because the response body is not buffered before headers are sent. The [coordinator](https://github.com/future-agi/trajectdb/blob/main/src/cluster/coordinator.rs) bounds scatter-gather fan-in with `--max-fanin-mb` and uses the same chunked streaming for `JSONEachRow`, large `CSV*`, `TabSeparated*`, `JSON*EachRow*`, and default `Native` responses; the coordinator buffers negotiated `Native` responses (`client_protocol_version` or `compress=1`). Use a stable key to page large results and limit server memory use.

For [Arrow IPC and Parquet exports](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs), the standalone server collects rows under `--max-query-memory-mb` before encoding. For `/api/v1/flight/rl` the node collects the mined rows first. The coordinator collects merged query rows or, for simple Arrow scans and RL exports, buffers the shard responses before combining their batches.

The [export writer](https://github.com/future-agi/trajectdb/blob/main/src/codec/arrow_parquet.rs) queues encoded bytes. An Arrow batch or Parquet row group can span multiple HTTP chunks.

On a standalone node, [HTTP response compression](https://github.com/future-agi/trajectdb/blob/main/src/server/http.rs) negotiates `gzip` or `zstd` via `Accept-Encoding`. Eligible buffered bodies of at least 512 bytes are compressed before sending; eligible chunked SQL streams (`text/*` excluding `text/event-stream`, `application/json`, `application/x-ndjson`, and `application/octet-stream`) compress incrementally per chunk with sync-flush so memory stays bounded to one chunk. The compressor skips event streams, Arrow IPC, Parquet, and already encoded bodies. Parquet's internal Zstd compression is independent of HTTP content encoding.

For ClickHouse HTTP on a standalone node, `?enable_http_compression=1` selects gzip if `Accept-Encoding` is absent. Set `?enable_http_compression=0` to turn response compression off even if the client advertises it. The [build configuration](https://github.com/future-agi/trajectdb/blob/main/Cargo.toml) uses `flate2` with `zlib-rs` for gzip and the `zstd` crate for Zstd.

### Limits

| Request | Limit | Enforcement |
| --- | --- | --- |
| HTTP request line (method + target URI + version) | 8 KiB (`8,192` bytes) | The [HTTP reader](https://github.com/future-agi/trajectdb/blob/main/src/server/http.rs) returns HTTP `414 URI Too Long` with `Connection: close` when the request line exceeds `8,192` bytes. Send large SQL statements in the `POST` body rather than `?query=`. |
| HTTP request body | 96 MiB on the wire, 64 MiB cumulative decompression budget for encoded bodies | The [HTTP reader](https://github.com/future-agi/trajectdb/blob/main/src/server/http.rs) returns HTTP 413 when `Content-Length` or cumulative chunk data exceeds 96 MiB. It checks a declared length before sending `100 Continue`. Decompression and endpoint limits can reject smaller uploads. |
| `/api/v1/spans` and `/api/v1/spans/batch` | 10,000 spans per request | [JSON span ingestion](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs). OTLP has [separate limits](../OTLP_COMPATIBILITY.md#transport). |
| `/api/v1/blobs` | 32 MiB decoded upload, 64 MiB read | [FastCDC handler](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs) |
| `/api/v1/media/image` | 16 × 1,024 × 1,024 pixels and 32 MiB decoded pixels | [Image handler](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs) |
| Media track chunks | 32 MiB decoded upload | [Chunk handler](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs). |
| `/api/v1/media` | 32 MiB decoded per upload, 45 MiB for the base64 field, 64 MiB per raw read | [Media handler](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs). The request body also has a transport limit. |
| Writes in a Multi-Raft cluster (`--multi-raft-shards`) | 8 MiB per encoded Raft command | Each write is replicated as one Raft command. A command whose encoded `AppendEntries` size exceeds the [8 MiB cap](https://github.com/future-agi/trajectdb/blob/main/src/cluster/raft.rs) is rejected before it enters the log with `exceeds AppendEntries RPC cap ...; split the write into smaller batches`. Request bodies forwarded to replicas are base64-encoded inside the command, so this applies well below the body and upload limits above. Split large uploads and batches. |

## Authentication, RBAC & Tenant Isolation {#authentication-rbac-tenant-isolation}

All `/api/*`, `/v1/*`, `/mcp`, and ClickHouse SQL (`POST /`, `GET /?query=...`) endpoints enforce fail-closed authentication whenever API keys or OIDC are configured. Probe endpoints (`/ping`, `/health`, `/healthz`, `/readyz`, `/metrics`) and the static UI (`GET /`, `/ui`) remain open for Kubernetes probes and browser loads. **Restrict `/metrics` at ingress.** It reports database-wide counts, including users, conversations and spans across tenants. Scrape via `--health-bind` on a private network. This adds a plaintext listener and leaves the route on the main listener. See [routing](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs) and [metrics](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs).

### Credential Extraction Precedence

TrajectDB extracts credentials from HTTP headers in the following exact order:

| Priority | Header | Format | Notes |
| :--- | :--- | :--- | :--- |
| 1 | `X-API-Key` | `<api_key>` | Recommended for REST & OTLP clients. |
| 2 | `X-ClickHouse-Key` | `<api_key>` | Standard ClickHouse HTTP client header. |
| 3 | `Authorization` (Bearer) | `Bearer <api_key_or_oidc_jwt>` | Supports both static RBAC API keys and OIDC SSO JWTs. |
| 4 | `Authorization` (Basic) | `Basic base64(user:pass)` | Uses `pass` if non-empty, else `user` (for ClickHouse & BI HTTP connectors). |
| 5 | `X-ClickHouse-User` | `<api_key>` | Fallback when ClickHouse clients pass the key as the username. |
| 6 | ClickHouse SQL query string | `password` then `user` | Prefer headers to keep credentials out of URLs and proxy logs. |

### Role & Endpoint Enforcement Matrix {#roles-and-endpoint-enforcement}

<!-- illustrative -->
```mermaid
flowchart LR
    Req["HTTP Request"] --> Auth{"Valid API Key<br/>or OIDC JWT?"}
    Auth -- No --> E401["401 Unauthorized"]
    Auth -- Role Store Down --> E503["503 Service Unavailable<br/>(Fail-Closed)"]
    Auth -- Yes --> Route{"Route Class"}
    Route -- "/api/v1/admin/*<br/>/api/v1/audit/*<br/>/api/v1/security/*<br/>/api/v1/replication/wal" --> AdminCheck{"is_admin?<br/>(most /security/* routes:<br/>is_superuser?)"}
    AdminCheck -- No --> E403A["403 Forbidden +<br/>Audit Deny"]
    AdminCheck -- Yes --> Exec["Execute Handler"]
    Route -- "Mutating Ingest POSTs<br/>(/v1/traces, /api/v1/spans, ...)" --> WriteCheck{"can_write +<br/>Tenant RLS Scope?"}
    WriteCheck -- No --> E403W["403 Forbidden"]
    WriteCheck -- Yes --> Exec
    Route -- "SQL / Parquet / Arrow /<br/>Autocomplete / Annotations /<br/>Media GET" --> RLS["Execute with Role RBAC<br/>& Row-Level Security"]
```

The [route index](#route-index) is the authoritative per-route access list.

- **Admin/Superuser roles** (`admin`, `superuser`, `root`): Full access including `/api/v1/admin/*`, `/api/v1/audit/*`, `/api/v1/security/*`, `/api/v1/replication/wal`, and `/api/v1/internal/shard/*`.
- **Write roles** (e.g., `ingestor`): Permitted on ingest `POST` routes (with tenant RLS write-scope enforcement) and RLS-scoped SQL/export routes.
- **Read-only roles** (`analyst`, `reader`, `readonly`, `viewer`, `auditor`, `ro_*`, `read_*`, `*_readonly`): Permitted on RLS-enforced SQL, Parquet/Arrow export, autocomplete, clustering, annotation reads, and tenant-ACL media reads; rejected with `403` on all write routes.
- **SIEM Audit Logging:** All authenticated API-key requests (except `/api/v1/audit/*` so verification stays read-only), SQL queries (with sensitive literals redacted), media reads/denials, and `403` denials are appended to the hash-chained audit ledger. See [Enterprise Security](../operations/enterprise-security.md).

The CLI reads `--api-keys-file` first, then `TRAJECTDB_API_KEYS`. It splits `role:key` on the **first colon**. On a writable standalone server the [loader](https://github.com/future-agi/trajectdb/blob/main/src/bin/trajectdb.rs) and [role registration](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) apply these rules.

- The first **bare** key becomes `admin` even when named entries precede it. Later bare keys become `user_1`, `user_2` and so on, with write access on first creation. Removing the first bare entry promotes the next one to `admin`. Prefer explicit names when [editing a CLI role configuration](../sql/statements-ddl.md#role-lifecycle-and-upgrades).
- `admin`, `superuser` and `root` create superusers. Other admin grants need not include superuser privileges.
- `analyst`, `reader`, `readonly`, `viewer`, `auditor`, names starting with `ro_` or `read_`, and names ending in `_readonly` default to read-only on first creation. Names are case-insensitive.
- Other names default to write access on first creation. Existing CLI roles keep their stored write flag and table grants on restart, including explicit SQL grants on read-only names. Review `SHOW ROLES` before assigning a role to a client. Table permissions, row policies, tenant scope and endpoint-specific permissions still apply.

## Rate Limiting & Idempotency {#rate-limiting-and-idempotency}

### Token-Bucket Rate Limiting (`--rate-limit-rps`)

When `--rate-limit-rps <N>` is configured, TrajectDB enforces a per-principal token bucket (`rate = N req/s`, `burst = max(2*N, 4)`, capped at `16,384` buckets):

- Valid API keys are keyed by a BLAKE3 hash of the key (`key:<hash>`).
- Unauthenticated or invalid-key traffic falls back to client IP (`ip:<peer_ip>`) so header rotation cannot bypass limits.
- The limiter reads the credential in the same order as authentication (see Credential Extraction Precedence above): `X-API-Key`, `X-ClickHouse-Key`, Bearer, Basic, `X-ClickHouse-User`, then `password`/`user` in the ClickHouse SQL query string. A configured static or role API key gets a bucket keyed by a hash of the key, so the same key shares one bucket in every form. A verified OIDC JWT gets a bucket keyed by its issuer and subject (`iss`, `sub`), so refreshed tokens for the same user share one bucket. Requests without a credential, or with one that does not verify, use the shared client-IP bucket.
- This [HTTP limiter](https://github.com/future-agi/trajectdb/blob/main/src/server/http.rs) does not throttle PGwire, native ClickHouse TCP or gRPC.
- `GET` and `HEAD` health probes (`/health`, `/healthz`, `/readyz`) are exempt. Other methods on those paths are limited.
- Exceeding the bucket returns **`429 Too Many Requests`** with a **`Retry-After: <secs>`** header.

### Server-Side `Idempotency-Key` Deduplication

All SDK-retried mutating `POST` endpoints (`/v1/traces`, `/api/v1/spans`, `/api/v1/spans/batch`, `/api/v1/scores`, `/api/v1/annotations`, `/api/v1/memories`, `/api/v1/blobs`, `/api/v1/media`, `/api/v1/media/image`, `/api/v1/computer-use`, `/api/v1/voice/sessions`, `/api/v1/voice/turns`, `/api/v1/media/tracks*`, `/api/v1/dictionaries/<name>/rows`, `/api/v1/robotics/frames`, `/api/v1/robotics/plans`, `/api/v1/robotics/mcap`, `/api/v1/robotics/video/ingest`, `/api/v1/robotics/spatial/ingest`, `/api/v1/robotics/flight-recorder/policy`, `/api/v1/training/per/priorities`, `/api/v1/training/dlpack/export`, `/api/v1/rl/generations`, `/api/v1/rl/signals`, `/api/v1/datasets`, `/api/v1/datasets/promote`, `/api/v1/experiments`, `/api/v1/replay/<trace_id>/<step>`, `/api/v1/edge/sync`, `/api/v1/compaction/record`, `/api/v1/branches`, `/api/v1/branches/merge`, `/api/v1/branches/drop`, `/api/v1/alerts`, `/api/v1/alerts/drop`, `/api/v1/streaming/rollups`, `/api/v1/streaming/sources`, `/api/v1/streaming/cdc-sinks`, `/api/v1/cluster/geo/policies`, `/api/v1/lake/external-tables`, `/api/v1/iceberg/v1/namespaces/<ns>/tables/<table>/refs`, `/api/v1/vectors/build`, `/api/v1/admin/flush`, `/api/v1/admin/compact`, `/api/v1/admin/vacuum`, `/api/v1/admin/scrub`), mutating SQL on `POST /api/v1/query` and ClickHouse `POST /`, and `POST /mcp` honor the `Idempotency-Key` header (1–256 chars):

- **First request:** Executes normally; any `2xx` non-streaming response is cached under `(role, method, path, key)`.
- **Duplicate retry after completion:** Replays the exact original status, `Content-Type`, and body without re-applying the write (on standalone HTTP servers with header **`X-Idempotency-Replayed: true`**; on Multi-Raft deployments, while the same shard leader term holds the in-memory receipt — see [Replay limits](#replay-limits) below).
- **Concurrent duplicate while in flight:** Returns **`409 Conflict`** with **`Retry-After: 1`**. The official Python, TypeScript, and Go SDKs retry `409` responses that carry `Retry-After` using the same `Idempotency-Key`, and raise `AmbiguousWriteError` (with the key attached) if retries are exhausted.

Send a unique `Idempotency-Key` of 1–256 bytes for each logical write. Reuse it only when retrying the same request. Both standalone servers and Multi-Raft shard leaders (within the current term) check keys for write statements on `POST /api/v1/query` and ClickHouse `POST /`, including `INSERT … FORMAT JSONEachRow` and `FORMAT Native`. Read-only SQL bypasses the write cache. Supported ingest and control-plane write routes include `POST /v1/traces`, `/api/v1/spans/batch`, `/api/v1/scores`, `/api/v1/annotations`, `/api/v1/memories`, `/api/v1/datasets/promote`, `/api/v1/replay/<trace_id>/<step>`, `/api/v1/vectors/build`, and media uploads. MCP also uses the cache.

#### Replay limits

[Receipts](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) are **in-memory only**, **process-local (not replicated)**, and use FIFO eviction. Keep retries on the same node. For native span requests, consider `?dedup_span_id=1` when span IDs are unique.

- The server reserves the key in the scope of the role and endpoint. Concurrent retries within the `60 s` pending window receive `409 Conflict` and `Retry-After: 1` while the reservation exists.
- A completed, non-streaming 2xx response can be replayed with its original status, content type and body plus `X-Idempotency-Replayed: true` (on standalone HTTP servers). When the server reserves a key for a SQL write on ClickHouse `POST /`, it buffers `JSONEachRow` and `JSONStringsEachRow` output instead of streaming it, so that reply can be replayed too. Failed requests release the reservation.
- Each process holds at most **`16,384` in-memory entries** with a **`600 s` TTL** for completed receipts. Receipts are **not persisted to disk and not replicated across nodes**: a process restart, failover to another replica or shard leader, FIFO eviction, or expiration of the `60 s` pending reservation clears the receipt and allows a subsequent retry with the same `Idempotency-Key` to execute again (potentially creating duplicates).
- **Multi-Raft deployments:** The shard leader's proposer path maintains a term-scoped in-memory HTTP receipt cache (`16,384` entries, `600 s` completed TTL, `60 s` pending window) across allowlisted mutating `POST` routes proposed through the HTTP write path, mutating SQL writes, and `POST /mcp`, returning the original status and body with `idempotency_replayed: true` on the shard-leader RPC receipt before appending a duplicate Raft entry (and returning `409 Conflict` with `Retry-After: 1` for concurrent in-flight duplicates). Direct Multi-Raft span (`/v1/traces`, `/api/v1/spans`) and score (`/api/v1/scores`) batch proposals bypass the HTTP proposer receipt cache and deduplicate by LWW instead. The HTTP coordinator forwards the original status and body without re-applying the write, though it does not currently emit `X-Idempotency-Replayed`. During replicated state-machine apply at apply level 1 (before apply level 2 is adopted), replicas retain legacy `db.idempotency` checks matching earlier releases; at apply level 2, replicas bypass their local `db.idempotency` cache so follower restarts cannot cause replica divergence. A shard-leader failover or leader restart clears the leader's term-scoped HTTP receipt cache, so retries across a leader change can execute again. A custom-table reset (`TRUNCATE`/`DROP`/`RENAME`) invalidates earlier insert receipts for that table.
- For durable retry safety across restarts or failovers, use stable record IDs and reconcile the destination before replaying ambiguous writes (`AmbiguousWriteError`). A plain `MergeTree` accepts duplicate rows. Direct Multi-Raft custom inserts have the separate receipt policy below.

<!-- test -->
```bash
curl -fsS -X POST http://127.0.0.1:4318/api/v1/spans/batch \
  -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: batch-9f8e7d6c-001" \
  -d '{"spans":[{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","name":"chat","kind":"LLM","model":"claude-4-sonnet","input_tokens":800,"output_tokens":160}]}'
```

#### Direct Multi-Raft custom inserts

When the coordinator sends a typed custom-table insert to Raft, it derives a
separate operation ID for each shard from the role, qualified table and
`Idempotency-Key`. This covers JSONEachRow and constant SQL VALUES inserts
on that route. Each replica stores the ID and original count with the rows
in the table WAL. The receipt survives a flush, restart or Raft snapshot.
During a rolling upgrade, a snapshot sent by a leader that predates receipt
transfer carries no receipts, so a follower that installs it can apply a
later retry of an earlier request again. Upgrade every replica before
relying on retries across a snapshot install.
When every targeted shard has already applied the request, a retry returns the
first count and `X-Idempotency-Replayed: true`. A retry that finishes a
partial write skips committed shards, writes the missing rows, and returns
success without the replay header.
An overlapping request at the same coordinator receives `409` and
`Retry-After: 1`.

Use the same payload and routing on a retry. Each replica keeps the most
recent 16,384 receipts per table and evicts the oldest first, in the same
order on every replica. A retry of an evicted request inserts again. An unkeyed
request uses one generated ID for its internal transport retries. Sending
the same data in a second unkeyed request inserts it again. Requests
forwarded to the shard HTTP handler retain that handler's replay behavior.

---

## ClickHouse-Compatible HTTP Interface (`GET` / `POST /`)

TrajectDB implements the ClickHouse HTTP protocol at `/` (with ClickHouse single-quoted backslash-escape decoding and ClickHouse `LIKE`/`ILIKE` `\` escaping) so existing ClickHouse HTTP SDKs (`clickhouse-connect`, `@clickhouse/client`, `curl`, Grafana ClickHouse plugin) work with standard ClickHouse query syntax, without rewriting queries. String-literal escapes decode as in ClickHouse (a backslash before `/`, `=`, a backtick or an ASCII control character is dropped, `\N` is an empty string, and other unknown pairs such as `\_` keep the backslash), except that `\x80`–`\xFF` decodes to Unicode `U+0080`..`U+00FF` (two UTF-8 bytes, not one raw byte), a `\x` not followed by two hexadecimal digits is always a syntax error (ClickHouse reads `'\xZZ'` as one unspecified byte), and a Multi-Raft shard leader refuses a replicated write whose literals use `\/`, `\=`, a backslash before a backtick or a control character, `\N`, or such a `\x`, because replicas apply the log with the earlier rules.

### Query Parameters & Headers

| Parameter / Header | Location | Description |
| :--- | :--- | :--- |
| `query` | Query string or POST body | SQL statement. If both `?query=` and POST body are present, they are concatenated with a space (or the POST body supplies NDJSON rows for `INSERT ... FORMAT JSONEachRow`). |
| `default_format` / `X-ClickHouse-Format` | Query param / Header | Default output format when no trailing `FORMAT <fmt>` clause is in the SQL. Defaults to `TabSeparated`. |
| `client_protocol_version` | Query string | ClickHouse wire protocol revision for `FORMAT Native` responses (`BlockInfo` from `51903`; per-column custom-serialization flag byte from `54454`). Missing or invalid values default to `0`. |
| `compress` | Query string | Set to `1` or `true` to wrap `FORMAT Native` blocks in ClickHouse compressed frames (`CityHash128` + LZ4/ZSTD). |
| `network_compression_method` / `compression` | Query string | Compression codec for `compress=1` `FORMAT Native` frames (`lz4` default, or `zstd`). `network_compression_method` takes precedence over `compression`. |
| `param_<name>` | Query string | Safe typed query parameter values substituted into ClickHouse `{name:Type}` and `%(name)s` placeholders. Missing parameters return `400` with `Code: 456. DB::Exception: ...`. |
| `database` / `X-ClickHouse-Database` | Query param / Header | Database for `currentDatabase()` and unqualified reads, writes and DDL. In a non-default database, use `default.spans` (including JSONEachRow and Native inserts) and qualify default views and dictionaries. See [table resolution](../sql/statements-ddl.md). |
| `user`, `password` | Query string | ClickHouse HTTP query-string auth parameters (redacted from audit/query logs). |
| `X-ClickHouse-User`, `X-ClickHouse-Key` | Header | Standard ClickHouse HTTP authentication headers. |
| `X-ClickHouse-Query-Id`, `X-ClickHouse-Summary`, `X-ClickHouse-Timezone`, `X-ClickHouse-Format`, `X-ClickHouse-Server-Display-Name`, `X-ClickHouse-Exception-Code` | Response headers | Emitted on ClickHouse HTTP responses for `clickhouse-connect`, `@clickhouse/client`, and `dbt-clickhouse` compatibility. |
| `X-TrajectDB-Read-Preference` | Header | Optional Coordinator routing hint (`readers` \| `primary`; cannot weaken operator-enforced `readers_only`, which routes read-only `/api/v1/query`, `/api/v1/arrow/query`, `/api/v1/flight/query`, and client key-routed REST reads strictly to stateless readers; under `readers_only`, mounted-shard application `400`/`404` responses pass through after satisfying any Multi-Raft staleness bound, while unserved shards, stale replies, and unreachable readers fail closed with `503`). |
| `X-TrajectDB-Max-Staleness` | Header | Optional Coordinator bound, in whole milliseconds, on how stale a Multi-Raft reader reply may be (enforced on both `2xx` replies and mounted-shard `400`/`404` pass-through replies under `readers_only`). It can only tighten the coordinator's `--reader-max-staleness-ms`: `0` keeps that bound, and a value that is not a whole number is answered with `400`. See bounded staleness in [production deployment](../operations/production-deployment.md). |
| `X-TrajectDB-Checkpoint-Age-Ms` | Response header | Sent by a stateless reader serving a Multi-Raft writer's checkpoint: the milliseconds, by the reader's clock, since the time up to which that writer had applied every entry its group had committed. Absent when the writer recorded no time. |
| `X-TrajectDB-Sql-Dialect` | Header | Optional SQL string/LIKE dialect override on `/api/v1/query` (`standard` default \| `clickhouse`; forwarded internally by the Coordinator for ClickHouse HTTP/TCP shard queries). |
| `Idempotency-Key` | Header | Deduplicates `INSERT INTO <table> FORMAT JSONEachRow` / `FORMAT Native` batches. |

### Supported Output & Ingest Formats

`Native` works for both `SELECT` and `INSERT`; `JSONEachRow` is the text ingest format. The two tables below list the ingest payloads and the `SELECT` output formats.

### INSERT payloads over HTTP

| `INSERT … FORMAT` | Payload |
| --- | --- |
| `JSONEachRow` | One JSON object per line. Send the SQL header as `?query=` and the file as the POST body. |
| `Native` | Binary Native blocks on a standalone node. |

These are the two [standalone upload formats](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs). Inline SQL `VALUES` is a separate statement form. The [coordinator](https://github.com/future-agi/trajectdb/blob/main/src/cluster/coordinator.rs) routes JSONEachRow uploads.

### SELECT output formats

On a single node or coordinator, an unknown SELECT output format returns HTTP 400 with `X-ClickHouse-Exception-Code: 73` (`UNKNOWN_FORMAT`). A trailing `FORMAT` clause takes precedence over `default_format` and then `X-ClickHouse-Format`. Successful queries report their encoding in `X-ClickHouse-Format`.

| Format Name | `Content-Type` | Delivery | Behavior |
| :--- | :--- | :--- | :--- |
| `Native` | `application/octet-stream` | Chunked above 1,024 rows / 256 KiB (1,024 rows/block; coordinator buffers negotiated `Native`) | Binary ClickHouse Native block format (`clickhouse-connect` high-throughput default, bounded cell budget; supports `client_protocol_version` and `compress=1`). |
| `TabSeparated` (default), `TabSeparatedWithNames`, `TabSeparatedWithNamesAndTypes` and their `TSV` aliases | `text/tab-separated-values; charset=utf-8` | Buffered | Standard ClickHouse TSV escaping (`\N` for `NULL`, `\t`, `\n`, `\\`), optionally with name + ClickHouse type header rows. |
| `JSON` | `application/json; charset=utf-8` | Buffered | `{"meta":[{"name":...,"type":...}],"data":[{...}],"rows":N,"statistics":{"elapsed":...,"rows_read":N,"bytes_read":0}}` |
| `JSONCompact` | `application/json; charset=utf-8` | Buffered | Same envelope as `JSON`, with `data` rows encoded as positional arrays `[...]`. |
| `JSONEachRow` / `NDJSON` / `JSONStringsEachRow` | `application/x-ndjson; charset=utf-8` | Chunked (256 rows/chunk) | Newline-delimited JSON objects serialized from [materialized rows](#response-buffering) (all-string values in `JSONStringsEachRow`). |
| `JSONEachRowWithNamesAndTypes` | `application/x-ndjson; charset=utf-8` | Buffered | Name and type arrays followed by object rows. |
| `JSONCompactEachRow` / `JSONCompactEachRowWithNames` / `JSONCompactEachRowWithNamesAndTypes` | `application/x-ndjson; charset=utf-8` | Buffered | Compact positional-array NDJSON rows with optional header & type metadata lines. |
| `CSV` | `text/csv; charset=utf-8` | Buffered | RFC 4180 escaped CSV rows (no header line). |
| `CSVWithNames` | `text/csv; charset=utf-8` | Buffered | RFC 4180 CSV with column-name header row. |
| `Pretty` | `text/plain; charset=utf-8` | Buffered | Aligned ASCII box table. |

### ClickHouse HTTP Examples

<!-- test -->
```bash
# 1. Parameterized SELECT returning ClickHouse JSON envelope
curl -fsS -G "http://127.0.0.1:4318/" \
  -H "X-ClickHouse-Key: $TRAJECTDB_API_KEY" \
  --data-urlencode "query=SELECT model, count() AS calls, sum(cost_usd) AS cost FROM spans WHERE model = {m:String} GROUP BY model FORMAT JSON" \
  --data-urlencode "param_m=claude-4-sonnet"

# 2. Upload a buffered JSONEachRow batch to spans
curl -fsS -X POST "http://127.0.0.1:4318/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow" \
  -H "X-ClickHouse-Key: $TRAJECTDB_API_KEY" \
  -H "Idempotency-Key: ch-ins-001" \
  --data-binary $'{"trace_id":"0123456789abcdef0123456789abcdef","span_id":"0123456789abcdef","name":"llm.call","kind":"LLM","model":"gpt-5","input_tokens":500,"output_tokens":120}\n'
# Response: 200 OK  Body: "OK 1\n"
```

> **Automatic LWW & Alias Routing:** `INSERT INTO <table> FORMAT JSONEachRow` accepts `spans` (and compatibility aliases `observations`, `tracer_observation_span`, `tracer_observation_span_v2`), `scores`/`annotations`, any `CREATE TABLE` custom table, and any registered dictionary. If rows include `_version`, `_peerdb_version`, `is_deleted`, or `_peerdb_is_deleted`, TrajectDB automatically routes them through LWW upsert/tombstone ingestion. Errors return ClickHouse-format text (`Code: 60` unknown table, `Code: 27` invalid JSON, `Code: 62` syntax/parse error, `Code: 456` missing param, `Code: 497` access denied).

### Score identity and LWW upserts

`POST /api/v1/scores` upserts eval scores into the mutable Eval LSM overlay (single object, array, or `{"scores":[...]}`). `score_id` precedence is `score_id`/`id` > `idempotency_key`/`dedup_key` (tenant-scoped) > hash of `(tenant, trace, span, name, evaluator/version stamp)` > random ID. Resending with a new `_version`/`updated_at` and no `score_id`/`idempotency_key` creates a new score; to update or delete (`is_deleted`), resend the same `score_id` or `idempotency_key`. Returns `201 {"upserted":N}` (rows received, not replaced/removed). See [Score Identity & LWW Rules](../reference/built-in-tables.md#score-identity-lww-upsert-delete-rules).

---

## Route index

This [generated index](https://github.com/future-agi/trajectdb/blob/main/scripts/generate_interface_docs.py) covers the standalone [router](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs). Read means an authenticated role. Write requires `can_write`. Admin and Superuser are separate checks. Tenant and table permissions apply in addition to route access. SQL GET is read-only. `{id}` stands for a path parameter such as a name, hash, trace ID or tenant.

<!-- routes:start -->

| Method | Path | Required access |
| --- | --- | --- |
| `GET` | `/` | Open UI |
| `POST` | `/` | SQL grants |
| `GET` | `/?query=…` | SQL grants |
| `POST` | `/api/v1/admin/backup` | Superuser, or Admin without row-level security policies |
| `POST` | `/api/v1/admin/compact` | Superuser, or Admin without row-level security policies |
| `GET` | `/api/v1/admin/doctor` | Superuser, or Admin without row-level security policies |
| `POST` | `/api/v1/admin/flush` | Superuser, or Admin without row-level security policies |
| `GET` | `/api/v1/admin/migrations` | Superuser, or Admin without row-level security policies |
| `POST` | `/api/v1/admin/migrations/record` | Superuser, or Admin without row-level security policies |
| `POST` | `/api/v1/admin/migrations/rollback` | Superuser, or Admin without row-level security policies |
| `GET` | `/api/v1/admin/queries` | Superuser, or Admin without row-level security policies |
| `POST` | `/api/v1/admin/retention` | Superuser, or Admin without row-level security policies |
| `GET` | `/api/v1/admin/retention/policy` | Superuser, or Admin without row-level security policies |
| `POST` | `/api/v1/admin/retention/policy` | Superuser, or Admin without row-level security policies |
| `GET` | `/api/v1/admin/scrub` | Superuser, or Admin without row-level security policies |
| `POST` | `/api/v1/admin/scrub` | Superuser, or Admin without row-level security policies |
| `GET` | `/api/v1/admin/tiers` | Superuser, or Admin without row-level security policies |
| `POST` | `/api/v1/admin/vacuum` | Superuser, or Admin without row-level security policies |
| `GET` | `/api/v1/alerts` | Read |
| `POST` | `/api/v1/alerts` | Admin |
| `POST` | `/api/v1/alerts/drop` | Admin |
| `GET` | `/api/v1/alerts/history` | Read |
| `GET` | `/api/v1/alerts/stream` | Read |
| `DELETE` | `/api/v1/alerts/{name}` | Admin |
| `GET` | `/api/v1/analytics/agent-loops` | Read |
| `POST` | `/api/v1/analytics/changepoints` | Read |
| `POST` | `/api/v1/analytics/cohort-retention` | Read |
| `POST` | `/api/v1/analytics/correlation` | Read |
| `POST` | `/api/v1/analytics/drift` | Read |
| `GET` | `/api/v1/analytics/kv-cache` | Read |
| `GET` | `/api/v1/annotations` | Read |
| `POST` | `/api/v1/annotations` | Write |
| `POST` | `/api/v1/arrow/query` | Admin |
| `POST` | `/api/v1/arrow/rl` | Admin |
| `GET` | `/api/v1/attributes/values` | Read |
| `GET` | `/api/v1/audit/logs` | Superuser, or Admin without row-level security policies |
| `GET` | `/api/v1/audit/verify` | Superuser, or Admin without row-level security policies |
| `GET` | `/api/v1/autocomplete` | Read |
| `POST` | `/api/v1/blobs` | Write |
| `GET` | `/api/v1/blobs/{id}` | Read |
| `GET` | `/api/v1/branches` | Read |
| `POST` | `/api/v1/branches` | Write |
| `POST` | `/api/v1/branches/diff` | Read |
| `POST` | `/api/v1/branches/drop` | Admin |
| `POST` | `/api/v1/branches/merge` | Write |
| `GET` | `/api/v1/branches/{id}/spans` | Read |
| `POST` | `/api/v1/branches/{id}/spans` | Write |
| `GET` | `/api/v1/branches/{id}/traces/{id}` | Read |
| `DELETE` | `/api/v1/branches/{name}` | Admin |
| `POST` | `/api/v1/cluster` | Read |
| `GET` | `/api/v1/cluster/geo/policies` | Superuser |
| `POST` | `/api/v1/cluster/geo/policies` | Superuser |
| `DELETE` | `/api/v1/cluster/geo/policies/{id}` | Superuser |
| `GET` | `/api/v1/cluster/geo/status` | Superuser |
| `POST` | `/api/v1/compaction/analyze` | Read |
| `POST` | `/api/v1/compaction/record` | Write |
| `POST` | `/api/v1/compaction/rehydrate` | Read |
| `POST` | `/api/v1/computer-use` | Write |
| `POST` | `/api/v1/contamination/check` | Admin |
| `POST` | `/api/v1/datasets` | Admin |
| `POST` | `/api/v1/datasets/promote` | Admin |
| `GET` | `/api/v1/datasets/{id}` | Admin |
| `POST` | `/api/v1/dictionaries/{id}/rows` | Write |
| `POST` | `/api/v1/edge/sync` | Write |
| `POST` | `/api/v1/experiments` | Admin |
| `POST` | `/api/v1/experiments/diff` | Admin |
| `GET` | `/api/v1/experiments/pareto` | Admin |
| `POST` | `/api/v1/export/parquet` | Read |
| `POST` | `/api/v1/failures/cluster` | Read |
| `POST` | `/api/v1/flight/query` | Read |
| `POST` | `/api/v1/flight/rl` | Admin |
| `POST` | `/api/v1/iceberg/export` | Admin |
| `GET` | `/api/v1/iceberg/schedules` | Admin |
| `POST` | `/api/v1/iceberg/schedules` | Admin |
| `DELETE` | `/api/v1/iceberg/schedules/{id}` | Admin |
| `DELETE` | `/api/v1/iceberg/v1/namespaces/{namespace}/tables/{table}/refs` | Write |
| `POST` | `/api/v1/iceberg/v1/namespaces/{namespace}/tables/{table}/refs` | Write |
| `DELETE` | `/api/v1/iceberg/v1/namespaces/{namespace}/tables/{table}/refs/{name}` | Write |
| `POST` | `/api/v1/internal/dremel/query` | Read |
| `GET` | `/api/v1/internal/shard/export` | Superuser, or Admin without row-level security policies |
| `GET` | `/api/v1/internal/shard/export_scores` | Superuser, or Admin without row-level security policies |
| `POST` | `/api/v1/internal/shard/import` | Superuser, or Admin without row-level security policies |
| `POST` | `/api/v1/internal/shard/prune_traces` | Superuser, or Admin without row-level security policies |
| `POST` | `/api/v1/internal/shard/route_fence` | Admin |
| `POST` | `/api/v1/internal/shuffle` | Read |
| `GET` | `/api/v1/lake/external-tables` | Read |
| `POST` | `/api/v1/lake/external-tables` | Superuser |
| `DELETE` | `/api/v1/lake/external-tables/{id}` | Superuser |
| `POST` | `/api/v1/lake/query` | Read registered tables, Superuser for URIs |
| `POST` | `/api/v1/media` | Write |
| `POST` | `/api/v1/media/image` | Write |
| `GET` | `/api/v1/media/image/{id}` | Read |
| `GET` | `/api/v1/media/tracks` | Admin |
| `POST` | `/api/v1/media/tracks` | Write |
| `POST` | `/api/v1/media/tracks/{id}/chunks` | Write |
| `GET` | `/api/v1/media/tracks/{id}/slice` | Admin |
| `GET` | `/api/v1/media/{id}` | Read |
| `POST` | `/api/v1/memories` | Write |
| `POST` | `/api/v1/memories/recall` | Admin |
| `POST` | `/api/v1/merkle/bm25` | Read |
| `POST` | `/api/v1/merkle/causal-forks` | Read |
| `POST` | `/api/v1/merkle/scan-patterns` | Read |
| `POST` | `/api/v1/merkle/scan-pii` | Read |
| `POST` | `/api/v1/merkle/simulate-kv` | Read |
| `GET` | `/api/v1/multimodal/sync/{id}` | Admin |
| `GET` | `/api/v1/query` | SQL grants |
| `POST` | `/api/v1/query` | SQL grants |
| `POST` | `/api/v1/replay/{id}/{step}` | Admin |
| `GET` | `/api/v1/replication/wal` | Superuser, or Admin without row-level security policies |
| `POST` | `/api/v1/rl/generations` | Admin |
| `GET` | `/api/v1/rl/lineage` | Admin |
| `POST` | `/api/v1/rl/mine/dpo` | Admin |
| `POST` | `/api/v1/rl/mine/grpo` | Admin |
| `POST` | `/api/v1/rl/rollout-forest` | Read |
| `POST` | `/api/v1/rl/signals` | Write |
| `GET` | `/api/v1/robotics/episodes/{id}/lerobot` | Admin |
| `GET` | `/api/v1/robotics/flight-recorder/policies` | Admin |
| `POST` | `/api/v1/robotics/flight-recorder/policy` | Superuser |
| `POST` | `/api/v1/robotics/frames` | Write |
| `POST` | `/api/v1/robotics/mcap` | Write |
| `POST` | `/api/v1/robotics/plans` | Write |
| `POST` | `/api/v1/robotics/scenarios/mine` | Read |
| `POST` | `/api/v1/robotics/spatial/ingest` | Write |
| `POST` | `/api/v1/robotics/spatial/query` | Read |
| `POST` | `/api/v1/robotics/video/ingest` | Write |
| `POST` | `/api/v1/robotics/video/slice` | Read |
| `POST` | `/api/v1/scores` | Write |
| `POST` | `/api/v1/search/hybrid` | Admin |
| `GET` | `/api/v1/security/attestation-key` | Read |
| `GET` | `/api/v1/security/compliance-report` | Superuser |
| `POST` | `/api/v1/security/compliance-report/verify` | Superuser |
| `POST` | `/api/v1/security/kms/rotate` | Superuser |
| `GET` | `/api/v1/security/oidc` | Superuser |
| `POST` | `/api/v1/security/oidc` | Superuser |
| `POST` | `/api/v1/security/prove/erasure` | Superuser |
| `POST` | `/api/v1/security/prove/trace` | Read |
| `POST` | `/api/v1/security/verify-proof` | Read |
| `POST` | `/api/v1/spans` | Write |
| `POST` | `/api/v1/spans/batch` | Write |
| `GET` | `/api/v1/stats` | Admin |
| `GET` | `/api/v1/stream` | Superuser, or Admin without row-level security policies |
| `GET` | `/api/v1/streaming/cdc-sinks` | Superuser |
| `POST` | `/api/v1/streaming/cdc-sinks` | Superuser |
| `GET` | `/api/v1/streaming/cdc-sinks/stats` | Superuser |
| `DELETE` | `/api/v1/streaming/cdc-sinks/{id}` | Superuser |
| `POST` | `/api/v1/streaming/cdc-sinks/{id}/replay-dlq` | Superuser |
| `GET` | `/api/v1/streaming/rollups` | Read |
| `POST` | `/api/v1/streaming/rollups` | Write |
| `DELETE` | `/api/v1/streaming/rollups/{id}` | Write |
| `GET` | `/api/v1/streaming/rollups/{id}/query` | Read |
| `GET` | `/api/v1/streaming/sources` | Superuser |
| `POST` | `/api/v1/streaming/sources` | Superuser |
| `DELETE` | `/api/v1/streaming/sources/{id}` | Superuser |
| `GET` | `/api/v1/system/capabilities` | Admin |
| `DELETE` | `/api/v1/traces/{id}` | Write |
| `GET` | `/api/v1/traces/{id}` | Admin |
| `GET` | `/api/v1/traces/{id}/cache` | Admin |
| `GET` | `/api/v1/traces/{id}/spans` | Admin |
| `GET` | `/api/v1/traces/{id}/timeline` | Admin |
| `GET` | `/api/v1/traces/{id}/tree` | Admin |
| `POST` | `/api/v1/training/dlpack/export` | Admin |
| `GET` | `/api/v1/training/grpo/stream` | Read |
| `POST` | `/api/v1/training/grpo/stream` | Read |
| `POST` | `/api/v1/training/per/priorities` | Write |
| `POST` | `/api/v1/training/per/sample` | Read |
| `GET` | `/api/v1/training/stream/stats` | Read |
| `POST` | `/api/v1/vectors/build` | Admin |
| `POST` | `/api/v1/vectors/search` | Read |
| `GET` | `/api/v1/vectors/summary` | Admin |
| `GET` | `/api/v1/voice/analyze/{id}` | Admin |
| `GET` | `/api/v1/voice/sessions` | Admin |
| `POST` | `/api/v1/voice/sessions` | Write |
| `GET` | `/api/v1/voice/turns` | Admin |
| `POST` | `/api/v1/voice/turns` | Write |
| `GET` | `/health` | Open |
| `GET` | `/healthz` | Open |
| `GET` | `/index.html` | Open |
| `POST` | `/mcp` | Per tool |
| `GET` | `/metrics` | Open |
| `GET` | `/ping` | Open |
| `GET` | `/readyz` | Open |
| `GET` | `/ui` | Open |
| `GET` | `/v1/config` | Read |
| `GET` | `/v1/namespaces` | Read |
| `POST` | `/v1/namespaces` | Write |
| `DELETE` | `/v1/namespaces/{namespace}` | Write |
| `GET` | `/v1/namespaces/{namespace}` | Read |
| `HEAD` | `/v1/namespaces/{namespace}` | Read |
| `GET` | `/v1/namespaces/{namespace}/tables` | Read |
| `POST` | `/v1/namespaces/{namespace}/tables` | Write |
| `DELETE` | `/v1/namespaces/{namespace}/tables/{table}` | Write |
| `GET` | `/v1/namespaces/{namespace}/tables/{table}` | Read |
| `HEAD` | `/v1/namespaces/{namespace}/tables/{table}` | Read |
| `POST` | `/v1/namespaces/{namespace}/tables/{table}` | Write |
| `POST` | `/v1/traces` | Write |
| `GET` | `/v1/trajectdb/namespaces` | Read |
| `POST` | `/v1/trajectdb/namespaces` | Write |
| `DELETE` | `/v1/trajectdb/namespaces/{namespace}` | Write |
| `GET` | `/v1/trajectdb/namespaces/{namespace}` | Read |
| `HEAD` | `/v1/trajectdb/namespaces/{namespace}` | Read |
| `GET` | `/v1/trajectdb/namespaces/{namespace}/tables` | Read |
| `POST` | `/v1/trajectdb/namespaces/{namespace}/tables` | Write |
| `DELETE` | `/v1/trajectdb/namespaces/{namespace}/tables/{table}` | Write |
| `GET` | `/v1/trajectdb/namespaces/{namespace}/tables/{table}` | Read |
| `HEAD` | `/v1/trajectdb/namespaces/{namespace}/tables/{table}` | Read |
| `POST` | `/v1/trajectdb/namespaces/{namespace}/tables/{table}` | Write |

<!-- routes:end -->

## Complete REST API Reference {#request-and-response-notes}

The Auth / Role column summarizes the [route index](#route-index), which is generated from the router and is authoritative. `can_write` means a role with write access; tenant RLS and table permissions apply in addition. The idempotency column indicates whether a write uses [process-local receipts](#replay-limits).

### 1. Ingest Endpoints {#ingestion}

| Method | Path | Auth / Role | Idemp | Description |
| :--- | :--- | :--- | :---: | :--- |
| `POST` | `/v1/traces` | `can_write` + RLS | Yes | OpenTelemetry OTLP/HTTP trace ingest. Accepts `application/json` or `application/x-protobuf` (`application/octet-stream`). Rejects unsupported `Content-Encoding` with `415`. OTLP/HTTP replies use the request encoding. JSON requests receive JSON, including `{"partialSuccess":{},"acceptedSpans":N}` on standalone success. For `application/x-protobuf` or `application/octet-stream` requests, a successful `200` response is an `application/x-protobuf` `ExportTraceServiceResponse`, empty on full success. A coordinator answers a mixed outcome with `200` and the rejected count and message, in `partialSuccess` for JSON or `partial_success` for Protobuf. See [OTLP acknowledgements and retries](../OTLP_COMPATIBILITY.md#acknowledgements-and-retries). |
| `POST` | `/api/v1/spans` | `can_write` + RLS | Yes | Ingest single span object, array of spans, or `{"spans":[...]}`. Optional `?dedup_span_id=1` enables last-write-wins deduplication by `(tenant_scope, trace_id, span_id)`: higher `_version` wins, `is_deleted=1` beats a live row at equal `_version`, and an identical retry at equal `_version` with matching timestamps is a no-op. On standalone nodes and on Multi-Raft shards that have adopted apply level 2 (`APPLY_LEVEL_MAX = 2`), a later live write at equal `_version` with a changed payload replaces the earlier row (note that an omitted-start retry through a coordinator receives a fresh coordinator-pinned `start_ns` and therefore applies deterministically as a replacement once level 2 is active). For live spans, internal cost provenance (`CAE1`/`CEV2`/`COM2` — `AutoEstimated`/`OmittedLevel2` for auto-priceable spans written with omitted `cost_usd == 0.0`, and `ExplicitLevel2` for all other live spans including explicit-cost and non-auto-priceable spans) is recorded at apply level 2 (and on standalone writes), never at level 1, so earlier-build and upgraded replicas store identical unflagged rows during a rolling upgrade and agree once level 2 is adopted; below apply level 2, byte-identical explicit-cost retries (including costs equal to `estimate_cost_usd_v1` or `v1.12.0` `estimate_cost_usd_v1120`) proceed without returning `503`. At apply level 2, legacy unflagged rows whose `cost_usd` is `0.0` or matches either deterministic pre-level-2 estimator (`estimate_cost_usd_v1` or `v1.12.0` `estimate_cost_usd_v1120`) are classified as omitted across replicas regardless of node-local `auto_cost_estimation`, and level-2 omitted-cost view seen records persist a 64-bit input hash covering `model` and all token counters — plus, on any `cost_usd`-reading MV (whether in `WHERE`, `GROUP BY`, aggregate conditions, or aggregate expressions), the raw typed values of all non-cost columns and attributes statically referenced anywhere in the view definition (including inside `if()`, `multiIf()`, and `CASE` cost bands, with a conservative all-attributes fallback for dynamic attribute lookups), and on `cost_usd`-filtered rollups, the time bucket, dimensions, non-cost filters, and non-cost/HLL metric inputs — so restart WAL replays and stateless Append re-feeds of identical omitted-cost spans remain strict no-ops while equal-`_version` rewrites of pricing inputs or fields statically referenced by any `cost_usd`-reading view retract identically; explicit `cost_usd` changes (such as `10.0` to `25.0` or omitted `0.0` to an explicit cost), identical omitted-cost retries, and identical explicit-cost retries produce identical storage decisions, Append view deduplication, MV `has_retraction`, and HLL rollup readability across replicas on both unfiltered views (including threshold/conditional aggregates) and `cost_usd`-filtered (`WHERE` clauses detected via a static recursive AST walk including inside `if()`, `coalesce()`, and `CASE`, as well as tenant-/RLS-scoped views) (note: byte-identical explicit-cost retries stay strict no-ops for all post-level-2 explicit rows and for all pre-level-2 explicit rows whose cost does not equal `estimate_cost_usd_v1` or `estimate_cost_usd_v1120`, while a pre-level-2 unflagged row whose cost bit-equals either pre-level-2 estimate is promoted once to `ExplicitLevel2` on the first level-2 explicit write of that value and stays a strict no-op on subsequent retries; any non-identical level-2 equal-`_version` replacement of a pre-level-2 `Legacy` row, including unrelated-field updates, deterministically retracts cost-reading views across all replicas while promoting the seen record to level-2 provenance, whereas a level-2 equal-`_version` replacement of a post-level-2 omitted-cost row retracts cost-reading views identically across replicas when pricing inputs (`model` or token counters, including zeroed-token rewrites) or any field referenced by the view changes, or when an explicit `cost_usd` is supplied, and is a strict no-op on both `auto_on` and `auto_off` replicas when only fields unreferenced by both pricing and the view change with omitted cost; subsequent non-cost replacements of `ExplicitLevel2` rows leave cost-reading views clean; raw `cost_usd` aggregate totals and higher-`_version` updates on cost-reading views still reflect each replica's `--auto-cost-estimation` setting); an equal-`_version` resend that omits `cost_usd` (`0.0`) after a stored explicit `cost_usd` replaces with the locally estimated cost (or `0.0` when `auto_cost_estimation` is off) on standalone nodes, keeps the stored explicit `cost_usd` on Multi-Raft LWW paths (levels 1 and 2) so replicas do not depend on node-local pricing, and appends to both storage and incremental views on non-LWW Multi-Raft append paths (`POST /api/v1/spans` without `?dedup_span_id=1`). While a Multi-Raft shard is still below apply level 2 (for example during a rolling upgrade or while `TRAJECTDB_RAFT_PRESERVE_DOWNGRADE=1` is set), the leader checks every live row (versioned or unversioned) of LWW-routed writes (`IngestSpanBatch` — including direct Multi-Raft REST, OTLP, and ClickHouse HTTP span writes through the coordinator — as well as `ApplyLocalHttpWrite` requests for `?dedup_span_id=1`, `POST /api/v1/edge/sync` push, and ClickHouse HTTP `INSERT INTO spans` batches where any row carries `_version`, `_peerdb_version`, `is_deleted`, or `_peerdb_is_deleted`): if any live row collides with an existing or unapplied live row at the same `(SpanLwwKey, _version)` with a changed payload, the leader refuses the whole command before appending it to the Raft log (so brand-new rows in that same command are refused with it) with a retryable `503` (`mixed_version_gate`) naming the conflicting `(trace_id, span_id, _version)` rows. Brand-new-only batches, identical retries (including rows sent without a start time and when multiple identical copies are stored at `max_ver`), higher-`_version` updates, tombstones, and non-LWW `ApplyLocalHttpWrite` requests (plain REST without `?dedup_span_id=1` and ClickHouse HTTP `INSERT INTO spans` without LWW columns) proceed normally. A superuser can add `lww_scope=<column>=<value>[;...]` (URL-encoded) to stamp the spans with a last-write-wins scope; other callers get `403` (see [superuser writes with an explicit scope](../architecture/consistency.md#superuser-lww-scope)). `POST /v1/traces` accepts the same parameter. A non-null `embedding` must be a non-empty array of JSON numbers that remain finite as `f32`. An invalid component returns `400` with its zero-based index. The same validation applies to media chunks and voice turns. |
| `POST` | `/api/v1/spans/batch` | `can_write` + RLS | Yes | Alias for `/api/v1/spans` optimized for batch SDK ingestion. |
| `POST` | `/api/v1/dictionaries/<name>/rows` | `can_write` + RLS | Yes | Upsert rows into a dictionary (accepts JSON array, `{"rows":[...]}`, single object, or NDJSON). |
| `POST` | `/api/v1/voice/sessions` | `can_write` | Yes | Ingest a real-time voice session record. |
| `POST` | `/api/v1/voice/turns` | `can_write` | Yes | Ingest a voice turn (STT/LLM/TTS latency, barge-in, transcript). |
| `POST` | `/api/v1/computer-use` | `can_write` | Yes | Ingest a GUI / computer-use action event (coordinates, screenshot blob hash, action type). |
| `POST` | `/api/v1/robotics/frames` | `can_write` | Yes | Ingest a high-frequency embodied robotics `SensorFrame` (joints, EE pose, VLA latency, modal blob refs). |
| `POST` | `/api/v1/robotics/plans` | `can_write` | Yes | Ingest a hierarchical agent `PlanGraph`. |

### 2. Query, Search, Export & Streaming Endpoints {#query-search-and-export}

| Method | Path | Auth / Role | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/query` | Any valid role (RLS, SQL grants) | Execute SQL/ATQL query. Body: `{"query":"SELECT ..."}` (also accepts `"sql"` or raw SQL body). Returns a [query result object](#query-result) with a `rows` array of objects keyed by column name. |
| `GET` | `/api/v1/query?query=...` | Any valid role (RLS, SQL grants) | Execute read-only SQL/ATQL via URL query parameter (`query` or `sql`). |
| `POST` | `/api/v1/export/parquet` | Any valid role (RLS) | Read-only `SELECT` exported as chunked Zstd Parquet v2 (`application/vnd.apache.parquet`). Pass `?format=v1` for buffered Parquet v1: on a standalone node it buffers the encoded file and applies a [250,000-row limit](https://github.com/future-agi/trajectdb/blob/main/src/codec/arrow_parquet.rs). The coordinator uses v2. |
| `POST` | `/api/v1/flight/query` (alias `/api/v1/arrow/query`) | Any valid role (RLS); the `/api/v1/arrow/query` alias requires **Admin** | Read-only `SELECT` delivered as chunked Apache Arrow IPC (`application/vnd.apache.arrow.stream`). See [response buffering](#response-buffering). |
| `POST` | `/api/v1/flight/rl` (alias `/api/v1/arrow/rl`) | Admin | Return mined `GRPO` or `DPO` RL trajectories as chunked Arrow IPC with optional `min_policy_version`, `exclude_eval_dataset`, `contamination_threshold`, and `canaries`. See [response buffering](#response-buffering). |
| `POST` | `/api/v1/iceberg/export` | Admin | Export a query result to an Apache Iceberg v2 table directory or object-store prefix (`{"query":...,"table_name":...,"path":...}` or `"object_store":true,"prefix":...`): create a table or append to an existing one. See [Iceberg exports](#iceberg-exports). |
| `GET` | `/api/v1/traces/<id>` | Admin | Fetch lossless trace metadata and hydrated spans (`{"trace_id":...,"span_count":N,"spans":[...]}`). |
| `GET` | `/api/v1/traces/<id>/spans` | Admin | Fetch the raw hydrated span array for `<id>`. An unknown trace returns `404`. |
| `GET` | `/api/v1/traces/<id>/tree` | Admin | Fetch hierarchical parent-child span tree for `<id>`. |
| `GET` | `/api/v1/traces/<id>/cache` | Admin | Run Merkle-DAG prompt-cache prefix reuse and cache-bust diagnosis for `<id>`. A trace without prompts has zero turns. An unknown trace returns `404`. |
| `GET` | `/api/v1/traces/<id>/timeline` | Admin | Fetch unified multimodal timeline events for `<id>`, including media or actions recorded before any spans. An empty timeline returns `404`. |
| `POST` | `/api/v1/replay/<trace_id>/<step>` | Admin | Build a forkable agent replay checkpoint starting from `<step>`. |
| `GET` | `/api/v1/autocomplete` | Any valid role (RLS) | Schema- and tenant-aware autocomplete (`?prefix=&table=&column=&mode=&limit=20`). Returns matching `tables`, `columns`, `attributes`, `values` and `terms`. Catalog failures return an HTTP error. See [autocomplete limits](../guides/vector-and-hybrid-search.md#discovery). |
| `GET` | `/api/v1/attributes/values` | Any valid role (RLS) | Distinct observed values for a shredded attribute key (RLS-enforced). |
| `POST` | `/api/v1/search/hybrid` | Admin | Lexical BM25 full-text search combined with a hash-sketch vector of the query text (no language model). See the [search limits](../guides/vector-and-hybrid-search.md#limits). |
| `POST` | `/api/v1/cluster` | Any valid role (RLS) | General semantic entity clustering (RLS-safe). |
| `POST` | `/api/v1/failures/cluster` | Any valid role (RLS) | Cluster failing traces/spans into root-cause failure modes (RLS-safe). |
| `GET` | `/api/v1/stream` | Superuser, or Admin without row-level security policies | CDC Server-Sent Events poll (`?channel=...&since_seq=0&limit=...`): [returns one buffered batch](#polling-cdc) as SSE or JSON per request. |

#### Polling CDC

`GET /api/v1/stream?since_seq=<id>&limit=100` returns one buffered batch, then ends the response. The [handler](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs) defaults `since_seq` to 0 and the limit to 100, and accepts an optional `channel` filter (`*` matches every channel). With `format=json` it returns a JSON array. Otherwise it returns Server-Sent Events. Each event has `seq_id`, `timestamp_ns`, `channel` and `payload`. SSE sends it as `id: <seq_id>`, `event: <channel>` and the event JSON in `data:`. The [poller](https://github.com/future-agi/trajectdb/blob/main/src/streaming/mod.rs) clamps the limit to 1–1,000. Pass the last processed `seq_id` as `since_seq` on the next request. That boundary is exclusive. A served page returns `200` with `X-TrajectDB-Stream-Head-Seq`. A cursor that cannot be served without loss returns `410`. See [resuming a CDC poll](#resuming-a-cdc-poll) for both cases. The server ignores `Last-Event-ID`, so automatic EventSource reconnects do not advance the cursor.

### 3. Evaluations, Annotations, Datasets, Experiments & RL Endpoints {#evaluations-annotations-datasets-experiments-and-reinforcement-learning}

| Method | Path | Auth / Role | Idemp | Description |
| :--- | :--- | :--- | :---: | :--- |
| `POST` | `/api/v1/scores` | `can_write` + RLS | Yes | Upsert eval scores into the mutable Eval LSM overlay (single object, array, or `{"scores":[...]}`). Returns `201 {"upserted":N}` counting input rows. See [score identity and how to update or delete a grade](../reference/built-in-tables.md#score-identity). |
| `POST` | `/api/v1/annotations` | `can_write` + RLS | Yes | Create human/automated trace or span annotation (`trace_id`, optional `span_id`, `name`, `label`, `score`, `comment`, `annotator`). Returns `201`. |
| `GET` | `/api/v1/annotations` | Any valid role (RLS) | — | List annotations filtered by `?trace_id=&annotator=&limit=100` (max `2000`). |
| `POST` | `/api/v1/datasets` | Admin | — | Create or version a dataset snapshot: an immutable snapshot from the submitted items. Omit `version` for version 1 or the highest version plus one, with the previous highest as `parent_version`. Explicit versions must be unused positive 32-bit unsigned integers. An existing version or automatic version overflow returns HTTP 409 regardless of `created_ns`. With `--multi-raft-shards`, during a rolling upgrade a dataset write committed by a leader that predates these rules replays on every replica with the old rules: an omitted `version` means 1, no existing-version check runs, and the write replaces a stored snapshot of the same name and version unless that snapshot has a later `created_ns`. |
| `GET` | `/api/v1/datasets/<name>` | Admin | — | Retrieve latest (or `?version=N`) dataset snapshot. |
| `POST` | `/api/v1/datasets/promote` | Admin | — | Zero-copy promote traces into a versioned dataset. Pass `trace_ids` (non-empty strings; an empty array `[]` creates an empty version) and/or a read-only selector (`filter`, `where`, or `query`) evaluated under the caller's role and row-level security policies (`name` defaults to `"golden"` when omitted). Returns `400` on `{}` or invalid/non-read-only selectors across single-node, coordinator, and Multi-Raft ingress, and `404` when a selector matches no traces. Selectors work on single-node servers and through a coordinator (fan-out across shards); direct writes to a replicated Multi-Raft shard require explicit `trace_ids` or SQL `PROMOTE TO DATASET`. |
| `POST` | `/api/v1/contamination/check` | Admin | — | Check a dataset for benchmark contamination (`{"dataset":...,"threshold":0.4,"canaries":[...]}`). |
| `POST` | `/api/v1/experiments` | Admin | — | Register an evaluation experiment run. |
| `POST` | `/api/v1/experiments/diff` | Admin | — | Statistical experiment diff (Welch's t-test, McNemar, 95% bootstrap CI). |
| `GET` | `/api/v1/experiments/pareto` | Admin | — | Compute cost/latency/quality Pareto frontier across experiments. |
| `POST` | `/api/v1/rl/generations` | Admin | — | Register a policy generation for recursive self-improvement lineage. |
| `POST` | `/api/v1/rl/signals` | `can_write` | Yes | Ingest RL reward/verifier/logprob training signals. |
| `GET` | `/api/v1/rl/lineage` | Admin | — | Retrieve policy generation lineage graph. |
| `POST` | `/api/v1/rl/mine/dpo` | Admin | — | Mine DPO preference pairs from trajectory rollouts. |
| `POST` | `/api/v1/rl/mine/grpo` | Admin | — | Mine GRPO rollout groups from trajectory rollouts. |
| `POST` | `/api/v1/rl/rollout-forest` | Any valid role | — | Score the Merkle rollout forest for a prompt group; returns the same rows as SQL `ROLLOUT_FOREST`. Each trace's reward is attached at its final context head, or at each leaf head when the trace's heads do not nest. |
| `POST` | `/api/v1/vectors/build` | Admin | — | Build and persist a disk/object-store-paged `.tivf` (SIGMOD 2024 Residual RaBitQ + 4-bit FastScan LUT + SQ8 + lossless `TV01` exact rerank) vector index with inline ACORN tenant tags (`dim`, `metric`, `nlist`, `store_exact_f32`, `items`). |
| `POST` | `/api/v1/vectors/search` | Any valid role (RLS) | — | Execute disk/S3-paged `.tivf` ANN search with fail-closed RLS tenant enforcement and adaptive ACORN `nprobe` expansion. Read; table and tenant permissions apply. Submit a numeric `vector` and optionally integer `k` (`1..=10000`, default `10`), non-negative integer `nprobe` (default `0` for automatic; values above `65536` are clamped to `65536` and then to `nlist`) and a string `tenant_id`; invalid `k`, negative or non-integer `nprobe`, non-finite `vector` elements, or any non-string `tenant_id` return HTTP 400. Without `tenant_id`, a superuser (including the open-mode anonymous principal) searches all vectors. A caller limited to RLS tenant scopes can search only those tenants (HTTP 403 otherwise) and may omit `tenant_id` only when it has exactly one scope; `*` requires a superuser. An empty or whitespace-only `tenant_id` never matches untenanted vectors. With an IVF index attached, a query matching the IVF width uses IVF (merged with persisted live delta updates); a query of another width routes to the matching per-dimension HNSW partition if one holds explicit span embeddings of that width (unless `require_index` is `"ivf"`), and otherwise returns HTTP 400. Without IVF, HNSW routes explicit span embeddings by exact dimension via per-dimension partitions (up to `65,536` dimensions and `64` distinct non-default explicit dimensions per store; queries for skipped or oversized widths return HTTP 400) and uses the primary 128-d graph for 128-d explicit embeddings and automatic text sketches. The response fields `index` and `index_used` both name the index that answered: `ivf`, or `hnsw` when no IVF index is attached (or when answering a different dimension or falling back past the 50,000-entry IVF delta cap). `degraded_reason` says why the answer did not come from an IVF index in good condition (`ivf_not_attached`, `ivf_remote_detached_after_exclusions` or `ivf_dropped_after_corruption` with `hnsw`; `ivf_needs_rebuild` with `ivf` or HNSW fallback), or is `null`. Set `require_index` to `"ivf"` to get HTTP 503 instead of an HNSW answer; any other value returns HTTP 400. In `--stateless-s3` mode without an attached IVF index, this endpoint always returns HTTP 503 (`ivf_not_attached`) even without `require_index` (after RBAC/RLS/tenant 403 checks); attach an IVF index via `POST /api/v1/vectors/build` (built from caller-supplied items; must be rebuilt or re-attached after a restart) or use SQL `COSINE_DISTANCE` for exact scans. The coordinator merges shard results. Its `index` is `mixed` when shards answered from different indexes (a shard on a build without the field counts as `not_reported`). Its `index_used` is `mixed` when shards named different indexes, and otherwise `unknown` when a shard named none (a shard on an earlier release, which may have answered from either index). Its `degraded_reason` lists each shard's reason, and with `require_index` it returns HTTP 503 unless every shard answered from IVF. See [index-specific behavior](../guides/vector-and-hybrid-search.md#vector-http). |
| `GET` | `/api/v1/vectors/summary` | Admin | — | Return `.tivf` index footprint & compression summary (`dim`, `total_vectors`, `nlist`, `ram_bytes`, `raw_f32_bytes`, `rabitq_bytes`, `file_bytes`, `has_exact_tv01`, `is_remote`, `masked_vectors`, `needs_rebuild`), aggregated across shards when queried on a Coordinator, which sums `masked_vectors`, sets `needs_rebuild` and `is_remote` when any shard does, adds `active_shards`, and omits `nlist` and `has_exact_tv01`. `masked_vectors` estimates the vector ids that deletes and updates masked in the attached index. On a local index, deletes, purges, retention expiry and `VACUUM` check the masks against the file and unmask the ids it does not hold. `needs_rebuild` is `true` once the masked ids exceed 20% of `total_vectors` on a local index, and always `false` on a remote index, whose masks are not checked against the file. |

Experiment diff and Pareto read the scores tagged with experiments. Score files in object storage that were uploaded before experiment metadata was recorded, and every score file in object storage of a store with encryption at rest, carry no experiment metadata, and compaction does not rewrite files already in object storage. These reads therefore read each such file while holding the engine read lock, and score writes wait meanwhile. The read stops with the `max_query_ms` deadline error (30 s by default) between files and every 1,024 entries.

### 4. Cognitive Memory, Multimodal Media/Blobs, Voice & Robotics Endpoints {#memory-media-voice-and-robotics}

**Edge chunk retention:** `POST /api/v1/edge/sync` stores pushed chunks independently of spans and memories, including those sent in the same request. The chunks can hold the same conversation text. A push can attribute its chunks to one user with an optional top-level `user_id` string; without it, the chunks are attributed to the caller's `user_id` scope when the caller has one. The user is never taken from the pushed spans or memories. In a push with chunks, blob recipes or Merkle nodes, a `user_id` that is not a string returns `400`, and a caller scoped to one `user_id` that names another user gets `403`; through a coordinator with Multi-Raft shards, both are refused before the push is replicated. Client-supplied `derived_chunks` is rejected with `400`; multi-chunk recipe and Merkle node metadata entries are derived strictly internally after verifying the underlying chunks and node hashes. `DELETE USER` with that `user_id` erases the attributed chunks and derived metadata, unless another user's push, a standalone upload or a remaining row still references the same bytes, and `VACUUM` reclaims them. Chunks from a push attributed to no user, and chunks pushed before this release, are standalone uploads: `DELETE USER`, `PURGE TRACE` and `VACUUM` keep them, so authorized callers, including admins, can still fetch them with `GET /api/v1/media/<blake3_hex>`. `PURGE TRACE` does not remove pushed chunks that no remaining row references, and the read grants recorded for pushed chunks are not revoked. On Multi-Raft shards, a push with attributed chunks fails with a retryable `ERR_RESOURCE_EXHAUSTED` error while a replica runs an earlier release during a rolling upgrade. See *Edge sync and user erasure* in [`VACUUM`](../sql/statements-maintenance.md) and *Apply semantics levels (`semantics_level` key)* in [upgrades](../operations/upgrades.md).

**Raw image owners:** `POST /api/v1/media/image` accepts optional `user_id`, `trace_id` and `span_id` strings and a non-negative integer `timestamp_ns`. An upload with a `user_id` or `trace_id` is recorded as a media asset of that user and trace, so `DELETE USER` and `PURGE TRACE` erase it unless another media asset, a standalone upload or a remaining row references the same bytes. A caller scoped to one `user_id` always uploads as that user, even without the field, and an upload that names another user returns `403`. Naming a `user_id` or `trace_id` also needs write access to `media_assets` in addition to `blobs`; without it the upload returns `403`. A `user_id` or `trace_id` that is not a string, an invalid `trace_id` and, in an upload with an owner, an invalid `span_id` or a `timestamp_ns` that is not a non-negative integer return `400`. An upload with neither a user nor a trace is a standalone upload that no erasure removes. On Multi-Raft shards, an upload with an owner fails with a retryable `ERR_RESOURCE_EXHAUSTED` error while a replica runs an earlier release during a rolling upgrade. See *Raw images and user erasure* in [`VACUUM`](../sql/statements-maintenance.md) and *Apply semantics levels (`semantics_level` key)* in [upgrades](../operations/upgrades.md).

| Method | Path | Auth / Role | Idemp | Description |
| :--- | :--- | :--- | :---: | :--- |
| `POST` | `/api/v1/memories` | `can_write` | Yes | Store or supersede a bi-temporal cognitive memory record. |
| `POST` | `/api/v1/memories/recall` | Admin | — | Semantic + knowledge-graph + valid-time memory recall. |
| `POST` | `/api/v1/blobs` | `can_write` | Yes | Store a FastCDC content-addressed lossless blob (up to 32 MiB decoded). Returns BLAKE3 hex hash. A blob uploaded here is a standalone upload: `DELETE USER`, `PURGE TRACE` and `VACUUM` do not remove it, and authorized callers, including admins, can still fetch it by hash. Do not upload user content here in a database that must erase every copy by user or trace. |
| `GET` | `/api/v1/blobs/<blake3_hex>` | Any valid role + tenant ACL | — | Retrieve FastCDC blob metadata or raw bytes (`?raw=1`). |
| `POST` | `/api/v1/media` | `can_write` | Yes | Store a content-addressed multimodal `MediaAsset`. The [upload limit](#limits) applies to UTF-8 bytes in `data_text` or decoded bytes in `data_base64`. |
| `GET` | `/api/v1/media/<blake3_hex>` | Any valid role + tenant ACL | — | Stream raw binary media bytes, up to 64 MiB (`application/octet-stream`), including live track chunks, keyframes and standalone blobs. Denied requests are audited and return `403` regardless of existence. Authorized reads of erased content return `404`, including for admins. |
| `POST` | `/api/v1/media/image` | `can_write`; `media_assets` write access when the body names a `user_id` or `trace_id` | Yes | Store a bit-exact lossless raw image (`gray8`, `gray16`, `rgb8`, `rgba8`, max `16M` pixels, see [limits](#limits)). Optional `user_id`, `trace_id`, `span_id` and `timestamp_ns` record the image as an erasable media asset; see [raw image owners](#memory-media-voice-and-robotics). |
| `GET` | `/api/v1/media/image/<blake3_hex>` | Any valid role + tenant ACL | — | Retrieve bit-exact lossless raw image. |
| `POST` | `/api/v1/media/tracks` | `can_write` | Yes | Create a chunked time-indexed media track (audio/video) or update its metadata. The server manages chunk lists, keyframe state and counters, and an update keeps them. A non-empty `chunks` list or a keyframe field returns `403`, and client counter values are ignored. If the track is created or its ownership metadata changes during the update, refresh the metadata and retry after `409`. See [track metadata](../guides/robotics-and-multimodal.md#media-track-metadata). |
| `GET` | `/api/v1/media/tracks` | Admin | — | List media tracks. |
| `POST` | `/api/v1/media/tracks/<track_id>/chunks` | `can_write` | Yes | Append a time-indexed chunk to `<track_id>`. |
| `GET` | `/api/v1/media/tracks/<track_id>/slice` | Admin | — | Slice a track by `?start_ms=0&end_ms=5000&format=wav\|json`. Percent-encode the track ID once. Chunks play in timestamp order. The 64 MiB limit counts base64 expansion for JSON, or decoded PCM plus a WAV header. Narrow the interval after HTTP 413. See [quiet PCM16](../guides/robotics-and-multimodal.md#quiet-pcm16-recordings) for sample preservation. |
| `GET` | `/api/v1/voice/sessions` | Admin | — | List voice sessions. |
| `GET` | `/api/v1/voice/turns` | Admin | — | List voice turns filtered by `?trace_id=` or `?session_id=`. |
| `GET` | `/api/v1/voice/analyze/<id>` | Admin | — | Analyze turn-taking, latency breakdown, and barge-in metrics for a voice session/trace. |
| `GET` | `/api/v1/multimodal/sync/<trace_id>` | Admin | — | Retrieve time-synchronized multimodal window (`?start_ms=&end_ms=`). |
| `GET` | `/api/v1/robotics/episodes/<episode_id>/lerobot` | Admin | — | Export an embodied robotics episode as a LeRobot-compatible JSON bundle. |

### 5. Admin, Migrations, Security, Audit, Replication & Health Endpoints {#administration-security-and-health}

| Method | Path | Auth / Role | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/ping` | Open | ClickHouse-style liveness check returning `200` `Ok.\n`. |
| `GET` | `/health`, `/healthz` | Open | Liveness probe returning `200 {"status":"ok","engine":"trajectdb"}`. |
| `GET` | `/readyz` | Open | Readiness probe returning `200 {"status":"ready","engine":"trajectdb"}`. Returns `503` + `Retry-After: 5` during graceful drain, and `503` while Multi-Raft apply is halted or the audit ledger is degraded (`not ready: audit ledger degraded: ...`). Returns `503` + `Retry-After: 10` with `not ready: writes refused: REASON` while the node refuses writes. `REASON` is `wal_sync_failed` after a failed local WAL write or fsync, `read_only_latched` after a failed tape restore or key rotation (both until restart), or `manifest_corrupt` while stateless ingest cannot load the object-store manifest. The probe returns only the reason; the detailed error is in the server log and in the authenticated write's error body. A writer whose database key ring is vault-only (named column keys, no master key) stays ready, and its `200` body adds `"span_ingest":"disabled"` and a `span_ingest_reason`: it refuses span ingest and every other write to the main write-ahead log until a master key is configured. Such a write answers `403` with that reason in its error message, and SQLSTATE `55000` on PGwire; this `403` means a master key must be configured, not that the caller lacks a privilege. A Multi-Raft leader with such a ring refuses span batches and the span ingest endpoints the same way before logging them; span rows written through SQL are not refused before logging. |
| `GET` | `/metrics` | Open | Prometheus exposition metrics (`text/plain; version=0.0.4`). The counts are cross-tenant. |
| `GET` | `/`, `/ui`, `/index.html` | Open | Embedded single-page TrajectDB Observatory Web Console. |
| `GET` | `/api/v1/stats` | Admin | Detailed storage, Merkle-DAG, Eval LSM, and index statistics JSON. |
| `GET` | `/api/v1/system/capabilities` | Admin | Runtime hardware/kernel capabilities (`hw_crc32c`, `simd_isa`, `mmap_zero_copy`, `io_uring_available`, `direct_io_supported`, `so_reuseport`, `tcp_quickack`, group commit stats). |
| `GET` | `/api/v1/admin/doctor` | Superuser, or Admin without row-level security policies | Comprehensive node health, storage, table parts, `CHECK TABLE`, applied migrations, auth/KMS, and disk diagnostic report. |
| `GET` | `/api/v1/admin/migrations` | Superuser, or Admin without row-level security policies | List applied schema migrations (`version`, `checksum`, `applied_at`, `statements`). |
| `POST` | `/api/v1/admin/migrations/record` | Superuser, or Admin without row-level security policies | Execute/record a validated migration batch over HTTP (used by `trajectdb migrate up --url`). Statements run in autocommit. If a statement fails, the node tries to drop the tables, views, materialized views and dictionaries that the batch created on it and records nothing; other statements that already ran, such as `INSERT`, `ALTER`, `DELETE`, `DROP`, `RENAME` or `CREATE OR REPLACE`, stay applied. Through the coordinator, a shard where the batch succeeded is rolled back only when the batch holds nothing but `CREATE` statements without `OR REPLACE` and read-only statements; otherwise that shard keeps the batch's effects and its record. With Multi-Raft the coordinator answers `503` while the replicas of a shard report different server versions ([upgrades](../operations/upgrades.md)). A single-action `ALTER TABLE ... ADD COLUMN` or `ALTER TABLE ... RENAME COLUMN` on a custom table, and an unqualified `RENAME TABLE`, are also undone, with `DROP COLUMN IF EXISTS` or the reverse rename, except when a Multi-Raft replica applies the migration (see [schema migrations](../operations/schema-migrations.md)). Other statements are irreversible unless the migration supplies `down` statements: an optional `down` array with one SQL string per statement, in statement order, where an empty string means none. When a statement fails, the node runs the `down` statements of the statements that completed, together with the drops for the objects they created, in reverse order, and reports them in `created_inverses` and `rolled_back_inverses`. A statement with a `down` statement counts as reversible, so through a coordinator without Multi-Raft a shard where the batch succeeded is also rolled back with them. A `down` field whose length differs from the statements, or whose entries do not parse, is answered `400` before any statement runs. Multi-Raft shards and coordinators answer `400` to a migration with `down` statements in this release. |
| `POST` | `/api/v1/admin/flush` | Superuser, or Admin without row-level security policies | Synchronously flush memtable, WAL, Merkle-DAG, Eval LSM, and S3 manifests (`200 {"status":"flushed"}`). |
| `POST` | `/api/v1/admin/compact` | Superuser, or Admin without row-level security policies | Trigger compaction (`200 {"status":"compacted","segments_compacted":N,"eval_ssts_compacted":M}`). With a body `{"table":"<custom table>"}` naming a table other than `spans`, it compacts that custom table instead and returns `200 {"status":"compacted","table":"<name>","ttl_skipped":<bool>,"details":"<report>"}`, where `details` is a text summary of the compaction counts. This form keeps `ReplacingMergeTree` delete rows. On a running Multi-Raft replica it acts on that node only and applies no TTL (`ttl_skipped` is `true` when the table has a TTL); on other nodes it applies TTL at the node's clock. See [Table Engines](../reference/table-engines.md). |
| `POST` | `/api/v1/admin/backup` | Superuser, or Admin without row-level security policies | Send `{"out":"snap-01"}` to an authenticated storage node with an admin credential. Verify the returned `backup_dir` on the server or a shared mount. See [server-side paths](../operations/backup-restore-pitr.md). |
| `POST` / `GET` | `/api/v1/admin/scrub` | Superuser, or Admin without row-level security policies | Run deep CRC32C + BLAKE3 bit-rot integrity verification: local segments, chunks, Eval SSTs and indexes, plus remote metadata in object-store-primary mode. In stateless mode verify the active manifest and full referenced segments and index sidecars (CRC32C and configured AEAD). |
| `POST` | `/api/v1/admin/vacuum` | Superuser, or Admin without row-level security policies | Compact segments, reclaim deletion vectors (`.tdv`), and run orphan GC. |
| `POST` | `/api/v1/admin/retention` | Superuser, or Admin without row-level security policies | Trigger retention / cold-tiering lifecycle policy evaluation. |
| `GET` | `/api/v1/admin/tiers` | Superuser, or Admin without row-level security policies | List cold/archive tiering segment records. |
| `GET` | `/api/v1/admin/queries` | Superuser, or Admin without row-level security policies | Return the 50 most recent recorded SQL queries. |
| `GET` | `/api/v1/audit/logs` | Superuser, or Admin without row-level security policies | Query recent matching entries from the HMAC-SHA256 hash-chained SIEM [audit ledger](../operations/enterprise-security.md#audit-export-pages), which detects edits made without its MAC key. The page does not verify ledger integrity. |
| `GET` | `/api/v1/audit/verify` | Superuser, or Admin without row-level security policies | Cryptographically verify the SIEM audit hash chain (read-only) for a local ledger snapshot and checkpoint. Inspect [`valid` and `append_failures_total`](../operations/enterprise-security.md#audit-verification) even on HTTP 200. |
| `GET` / `POST` | `/api/v1/security/oidc` | Superuser | Inspect or hot-update the OIDC SSO JWT verifier configuration: inspect the redacted configuration and source, replace the complete saved override or POST `{"reset_to_startup":true}` alone. A coordinator without `--state-dir` or `--raft-dir` refuses the POST with `400` and changes no shard. See [persistence and precedence](../operations/enterprise-security.md#live-oidc-configuration). |
| `POST` | `/api/v1/security/kms/rotate` | Superuser | Rotate envelope data encryption keys (DEKs) via the configured KMS provider. |
| `GET` | `/api/v1/security/attestation-key` | Any valid role | Retrieve the public `ML-DSA-65 + Ed25519` attestation verifying keys (zero server secrets) for offline verification of compliance reports and proofs. A missing `tee_attestation` means no quote is attached. Its presence does not establish verification. |
| `GET` | `/api/v1/security/compliance-report` | Superuser | Generate a signed Post-Quantum `ComplianceEvidenceBundle` (11-engine Crypto POST + cipher inventory + SIEM chain verification). The [hardware field](../operations/enterprise-security.md#hardware-attestation) is false. The HTTP report does not verify hardware quotes. |
| `POST` | `/api/v1/security/compliance-report/verify` | Superuser | Re-check a stored `ComplianceEvidenceBundle` (or saved GET envelope): signature, then whether its audit tip is entry `audit_entries_count` of this node's verified ledger. Returns `signature_valid`, `audit_chain_valid`, `valid`. |
| `POST` | `/api/v1/security/prove/{trace,erasure}` | Any valid role (`trace`) / Superuser (`erasure`) | Generate an offline-verifiable `ML-DSA-65 + Ed25519` inclusion proof or local named-key retirement receipt. Pre-shred backups retain the sealed key. The receipt cannot verify backup expiry or removal of externally held `FROM SECRET` inputs. |
| `POST` | `/api/v1/security/verify-proof` | Any valid role | Verify a serialized trace or erasure proof payload. |
| `GET` / `POST` | `/api/v1/streaming/rollups` | Read (list/query) / `can_write` (create/delete) | List, create, query (`/api/v1/streaming/rollups/<name>/query`), or delete incremental rollup views (`COUNT`/`SUM`/`MIN`/`MAX`/`AVG`/`DDSketch`/`HLL++`). Ingest updates them per span; the snapshot save rewrites the whole state, once every 64 matching batches and on flush in local mode, and on each matching plain ingest batch in stateless S3 mode. See [streaming rollup views](../sql/statements-ddl.md#streaming-rollup-views) for group limits, retention and persistence. |
| `GET` / `POST` | `/api/v1/streaming/sources` | Superuser | List, register, pause, or remove native Kafka/Redpanda and NATS JetStream ingest sources and inspect their [delivery status](#stream-source-delivery). On a multi-shard coordinator (or with `--multi-raft-shards` at any shard count), `POST` returns `501` except pausing with `"enabled": false` on non-Multi-Raft shards; `GET` gathers every shard's entries tagged with `shard_id`. Without `--multi-raft-shards`, `DELETE` visits every shard even after an error; with `--multi-raft-shards`, `DELETE` stops at the first shard error, so always pass `?if_exists=true` when deleting a source that may not exist on every shard. |
| `GET` / `POST` | `/api/v1/streaming/cdc-sinks` | Superuser | List, register, inspect stats (`/api/v1/streaming/cdc-sinks/stats`), replay DLQ (`POST /api/v1/streaming/cdc-sinks/<id>/replay-dlq`, polling the per-sink lock in 10 ms slices with shutdown cancellation and a `max_query_ms` budget clamped to 1 s..=60 s, default 60 s: across Webhook, Kafka, and NATS sinks, each attempt enforces the remaining overall wall-clock deadline across TCP connect, TLS handshake, auth/handshake, writes, and reads, and polls shutdown cancellation before/after connect, between retries/entries, and in 50 ms I/O slices during TLS handshake, writes, and reads; unattempted DLQ entries stay intact on disk), or remove SSRF-hardened outbound CDC sinks (Webhook + DLQ, Kafka, NATS). On standalone `serve` and `quickstart` nodes (not `--multi-raft-shards` replicas), committed spans across local WAL and stateless S3 append/LWW/dedup/stream-source ingest are enqueued post-commit into per-sink bounded in-memory outboxes (65,536 records per sink; overflow evictions increment `outbox_dropped_records` and are not placed in the DLQ). Each enabled sink runs on its own independent worker thread and serialization lock so a slow or unreachable target never stalls healthy sinks or another sink's DLQ replay, delivering `batch_size` envelopes off-lock (waking immediately on commit, or within 200 ms) with bounded retries, durable DLQ persistence (capped at 10,000 shared entries and 48 MiB serialized payload so `cdc_sinks.tcdc` stays strictly below the 64 MiB state-file limit; oldest DLQ entries evicted above either cap are counted in `dlq_evicted_entries` and `dlq_evicted_records`), and automatic periodic DLQ retry (2 s–15 s backoff) after downstream recovery. Graceful shutdown cancels in-flight HTTP DLQ replays, stops ingest listeners first, and persists remaining queued outbox records to the durable DLQ (subject to the DLQ entry/byte caps) for post-restart replay; an abrupt process crash (`SIGKILL`) can lose undelivered in-memory outbox records. |
| `GET` / `POST` | `/api/v1/cluster/geo/{policies,status}` | Superuser | Manage tenant geo-residency policies (`DELETE /api/v1/cluster/geo/policies/<tenant>`). Use `GET /api/v1/cluster/geo/status` to inspect counters and, with [WAN span replication](../operations/enterprise-security.md#configure-wan-span-replication) enabled, cross-region peer queues and RPO lag. |
| `GET` / `POST` | `/api/v1/lake/{external-tables,query}` | Read (list, registered-table queries) / Superuser (register, drop, raw URIs) | Register, list, drop, and query Zero-ETL external Parquet and Apache Iceberg v2 lakehouse tables with partition/row-group pruning. Use `POST /api/v1/lake/query` for reads. |
| `GET` | `/api/v1/replication/wal` | Superuser, or Admin without row-level security policies | Async WAL shipping stream (`?from_lsn=0`) for follower nodes. |
| `GET` / `POST` | `/api/v1/internal/shard/{export,export_scores,import,prune_traces}` | Superuser, or Admin without row-level security policies | Internal live shard rebalancing endpoints used by the Coordinator. None of these routes are filtered by row-level security; `export_scores` returns every live score in its lossless replication form. |
| `POST` | `/api/v1/internal/shard/route_fence` | Admin | Raise the shard's [routing fence](../operations/scale-out.md#rebalance) to `{"min_route_epoch": E, "wait_ms": W}`. Requests stamped with an older `x-trajectdb-topology-epoch`, other than known reads, are then refused with HTTP 409 and error class `stale_route`. Returns `min_route_epoch` and `drained`. Not supported on Multi-Raft replicas or on stateless or read-only stores (HTTP 501). |
| `POST` | `/api/v1/internal/shuffle` | Any valid role (RLS) | Internal distributed Arrow IPC shuffle endpoint (`table_scan`, `entity_accumulators`, `trace_entity_lookup`). |
| `POST` | `/api/v1/internal/dremel/query` | Cluster peer (`--raft-peer-token`) or loopback/mTLS Admin, with caller RLS | Internal read-only Coordinator-to-Shard Dremel leaf SQL endpoint used for cross-shard `*Merge` partial state reduction (`__MV_STATE_MERGE__`). Multi-host clusters must configure `--raft-peer-token` (`TRAJECTDB_RAFT_PEER_TOKEN`) on coordinators, shards, and readers; without a token, non-admin callers and unauthenticated non-loopback peers are refused with HTTP 403. Refused on external coordinator listeners. |

### Coordinator epoch fence {#coordinator-epoch-fence}

On a coordinator in Multi-Raft mode, `POST /api/v1/admin/epoch-fence` (admin) commits an `epoch_fence` on each targeted shard. A fence advances a shard's term by exactly one, matching Raft's meaning of a term as an election counter: the shard leader proposes one past its base term, which is the highest of its Raft term and the terms its fencing guards have observed. Every replica raises its term to that value when the fence applies, and a leader from an earlier term can no longer write.

| Body key | Meaning |
| --- | --- |
| `advance` | The JSON integer `1`. Fences each targeted shard one past its own base term. |
| `new_term` | Instead of `advance`: a JSON integer in `1..=MAX_RAFT_TERM`. The fence commits only on a shard whose base term is exactly `new_term - 1`; any other shard answers `409` with its base term in the message. |
| `expected_base_term` | Optional with `advance`: the fence commits only where the base term equals it, otherwise `409`. |
| `shard_id` | Optional JSON integer in `0..=4294967295`. Without it, every shard in the ring is fenced. |

A string, a float, `advance` other than `1`, both `advance` and `new_term`, or neither gets `400` before any shard is contacted. Each shard is fenced on its own: the reply lists every shard in `results` (`shard_id`, `status`, `outcome`, and `receipt` or `error`) and its `receipts` holds the committed fences. `outcome` is `committed`, `not_committed`, or `unknown`. The HTTP status is `200` with `"status":"fenced"` when every shard committed; otherwise it is the first failing shard's status, with `"status":"unknown"` when any shard's outcome is unknown, and otherwise `"status":"partial"` or `"failed"`.

Each call advances a shard by at most one term. The shard leader computes the new term on every attempt, so the coordinator follows leader redirects and moves on from replicas it cannot connect to, but never resends a fence after an attempt whose outcome is unknown (a connection lost after the request was sent, or a leader that stepped down before commit): the fence may already be in the log and may still commit. That shard is reported with `"outcome":"unknown"` and status `504`. Read `GET /raft/group/<id>/status` on the shard's replicas to see whether its term moved before you fence it again. Fencing again with `expected_base_term` makes the retry safe: a shard whose base term has moved answers `409` with its base term in the message.

A shard leader running an earlier release ignores `advance` and `expected_base_term`, so it refuses the request as a stale fence or commits a fence that leaves the term unchanged. It never moves the term by more than one.

---

### Coordinator routing

Both coordinator listeners answer `GET /ping` without credentials. A coordinator accepts read-only `GET /api/v1/query` through the `query` or `sql` parameter. Use `POST` for mutations.

The coordinator's HTTP listener checks the caller's credential before it decodes a compressed request body (`Content-Encoding`), so a refused request costs no decompression:

* With coordinator API keys configured (`--api-keys-file`), every request except the probes must carry one of those keys, as `X-Api-Key`, `X-ClickHouse-Key`, `Authorization: Bearer`, a Basic password or the `password` query parameter. Anything else, an OIDC JWT included, gets `401`. OIDC users of such a coordinator connect through its PGwire or ClickHouse TCP listener, or directly to a shard.
* With OIDC configured (at startup, via `POST /api/v1/security/oidc`, or via peer coordinator synchronization) and no coordinator API keys, the credential is read from the same places a shard reads it. A JWT is verified by the coordinator's OIDC verifier (signature, `exp`, `iss`, `aud`), the same one its PGwire and ClickHouse TCP listeners use, so a settings change through `POST /api/v1/security/oidc` applies to all three immediately without a restart. With `--oidc-jwks-uri`, tokens with unknown `kid`s trigger at most one JWKS refresh per 30 seconds on the coordinator. The same 30 seconds is the coordinator's wait before it retries a failed JWKS fetch, and it applies to all three listeners. Keys already fetched keep verifying during an IdP outage. If the startup fetch fails, the coordinator has none of the IdP's keys and refuses every JWT signed with them until a retry succeeds, up to 30 seconds after the IdP is reachable again. A token signed with a newly rotated key can also be refused for up to 30 seconds, because tokens with unknown `kid`s may have used the one refresh allowed in that window. A token that fails gets `401`. A valid token with no tenant scope and no role in `admin_roles` gets `403`, as on a shard. Any other credential, such as an API key known only to the shards, a Basic password or a bare `X-ClickHouse-User`, gets `401`, because the coordinator has no key to check it against. A request with no credential gets `401`, except the probes and the static UI `GET` routes, whose bodies are dropped undecoded.
* The coordinator still forwards the credential, and each shard verifies it again.
* The coordinator's own admin routes (`/api/v1/cluster/rebalance`, `/api/v1/cluster/rebalance/abort` and the `/api/v1/admin/*` routes it serves, such as `delete-by-filter` and `epoch-fence`) need an admin API key. On a coordinator with OIDC and no API keys they need a JWT that the coordinator verifies, whose role is in `admin_roles` and which carries no tenant scope. A missing or invalid credential gets `401`; a verified JWT without an admin role, or with a tenant scope, gets `403`. A coordinator with neither API keys nor OIDC is open (local development only).

The coordinator sends a query to a single shard only when one shard's answer is the cluster answer: a tableless `SELECT` (`SELECT 1`), a `system.*` table, `SHOW` and `DESCRIBE` statements over catalog or configuration, per-node `SHOW PROCESSES`, `SHOW QUERIES`, `SHOW REPLICATION STATUS` and `SHOW ATTESTATION PUBLIC KEY`, and SQL reads over reference sources held in full on every shard (`experiments`, `generations`, `parquet()`, `iceberg()`, registered lake external tables, and configured `--broadcast-dimension-tables`). `SHOW TREE '<trace_id>'` runs on the shard that owns the trace. A tableless or `system.*` `SELECT` whose subquery or JOIN reads a sharded table, such as `SELECT (SELECT count() FROM spans)`, a `system.*` `SELECT` with a CTE, and `SHOW TIMELINE`, `SHOW LINEAGE` and `SHOW TRAINING STREAM STATS` are refused with `400` on a multi-shard coordinator. Run those on a shard node.

* Trace and user IDs determine placement for keyed ingest. Coordinator blob and image uploads without a key use a hash of the request. Content reads search the shard groups using the caller's permissions and return the first authorized hit.
* Track creation follows trace placement. Appends look up the track by ID, checking write permission on the shard before submitting the chunk to its group. Slices use the same ID lookup. Keep track IDs unique across traces. A coordinator remembers the shard of up to 65,536 recently used tracks and evicts the least recently used one when full. For a track it does not know, a chunk body that carries the track's `trace_id` goes to the shard that owns that trace; otherwise the coordinator reads the track from the shards with the caller's credentials. If no shard shows the track to the caller (a tenant-scoped role may not read tracks) and there is more than one HTTP shard, the coordinator sends the append with an empty body and without the `Idempotency-Key` to one shard after another, the shard the track ID hashes to first, until it finds the shard that stores the track. A shard checks the track and the caller's write permission before it reads the body, so a shard without the track answers `404`, a refused caller gets `401` or `403`, and the shard that stores the track answers `400` for the empty body; none of them stores a chunk. The chunk itself is then sent once, to the shard that stores the track. A shard that cannot be reached, or that answers with another error such as `503`, does not stop the search; its error is returned only when no shard is found to store the track. With `--multi-raft-shards` and more than one shard group, the coordinator does not send such an append to any group and answers `404`, because a group without the track would commit it and its followers would stop applying at the missing track; send the chunk with the track's `trace_id`, or through the coordinator that created the track.
* Dictionary upserts target each shard because `dictGet` runs locally. A partial write reports committed and failed shards. Dataset writes use their name as the key; experiment and policy generation writes are broadcast to every shard. Dataset reads can retrieve a specific version.
* With `--multi-raft-shards`, each of these writes goes through its target group's quorum. Acknowledgement does not imply that all followers have applied the entry yet.
* With `--multi-raft-shards`, every replica runs replicated SQL itself. A replicated write that calls `now()`, `now64()`, `today()`, `yesterday()`, `current_timestamp`, `current_date`, `generateUUIDv4()`, `uuid()`, `rand()`, `random()` or `uptime()` is refused with `400` before it enters the log, because each replica would compute its own value. This covers `DELETE`, `UPDATE`, `ALTER TABLE ... UPDATE` or `DELETE`, `INSERT ... VALUES`, `PROMOTE DATASET ... WHERE`, a materialized view created with `POPULATE`, and a column `DEFAULT` of these functions that is evaluated once when the DDL runs, such as `DEFAULT today()`. In `INSERT`, `UPDATE` and `ALTER TABLE ... UPDATE`, the leader first replaces `now()`, `now('TZ')`, `now64(...)` and `generateUUIDv4()` with literal values, so those calls are accepted and every replica stores the same value; the other functions are refused. Compute the value once on the client and pass it as a literal. The coordinator also replaces those calls once in an `UPDATE` or `ALTER TABLE ... UPDATE` that it sends to every shard, so all shards store the same value. Dynamic column defaults such as `DEFAULT now64(6, 'UTC')` and `DEFAULT generateUUIDv4()` stay supported: when a `FORMAT JSONEachRow` insert, or an `INSERT ... VALUES` whose values are all literals or the calls `now()`, `now('TZ')`, `now64(...)`, `generateUUIDv4()` and `toUnixTimestamp64Nano/Micro/Milli` of `now()` or `now64(...)`, omits such a column, the leader fills it in once before replication. An `INSERT ... VALUES` with any other expression, such as `concat(...)` or `now() - INTERVAL 1 HOUR`, is replicated as SQL, so if it omits a column with a dynamic default it is refused with `400` naming that column; list the column with a value. For a broadcast dimension table, the coordinator fills omitted defaults once before it sends the rows to every shard, and refuses the insert if it cannot read the table's `DEFAULT` expressions.

Routes without a cluster-wide implementation are forwarded rather than refused. The web console, the local CDC stream, hybrid search, contamination checks, vector builds, security reports, experiment and RL analysis, and admin tier, query and scrub status go to the first shard, so they see that shard's data only. Every shard keeps its own audit ledger, so `GET /api/v1/audit/logs` reads every shard and merges the entries newest first up to `limit`, each tagged with its `shard_id` (in CEF output, the `cs3` extension labelled `shard_id`), and `GET /api/v1/audit/verify` returns each shard's report under `shards`, with `valid` true only when every shard's chain verifies and with `total_entries` and `append_failures_total` summed. A shard that cannot be read fails the log request, and makes the verification answer `valid: false` with HTTP `502`. Dataset promotion goes to the shard that owns the dataset named by the body's `name` string, or `golden` when `name` is absent or not a string; the shard reads no other field, so a body that names its target only as `dataset_name` is promoted into `golden`. Replay goes to the shard that owns the trace ID. Voice-session, voice-turn and media-track lists are gathered from every shard. Voice analysis and robotics episode export return the first shard answer that succeeds.

#### Routing classes {#coordinator-routing-classes}

Each documented route under `/api/v1/streaming`, `/api/v1/cluster/geo`, `/api/v1/lake`, `/api/v1/alerts`, `/api/v1/analytics`, `/api/v1/branches`, `/api/v1/compaction`, `/api/v1/edge`, `/api/v1/iceberg`, `/api/v1/merkle`, `/api/v1/replication`, `/api/v1/robotics` and `/api/v1/training`, plus `/api/v1/rl/rollout-forest`, `/api/v1/admin/backup`, `/api/v1/admin/migrations/rollback` and the Iceberg REST catalog under `/v1/config`, `/v1/namespaces` and `/v1/trajectdb/namespaces`, has a declared routing class. The [registry](https://github.com/future-agi/trajectdb/blob/main/src/cluster/route_classes.rs) is checked against this route index. Robotics frame and plan ingest, robotics episode export and the migration history routes keep the handlers described above. Another path under these prefixes returns `404` `coordinator route not found`.

* **Keyed.** The shard that owns the key serves the request, and a write is stored on that shard only. Compaction records, analyses and rehydration use the body's `trace_id` (a record may carry it as `edge.trace_id`), and a request without it returns `400`. Robotics video ingest uses `rig_id`, or `track_id` when there is no rig, so the cameras of a rig share a shard. For `POST /api/v1/robotics/mcap` the coordinator chooses the episode's trace ID, sends the upload to the shard that owns it and passes it in the `trace_id` query parameter, replacing one the client sent. With an `Idempotency-Key` the ID is derived from the key and a caller name that holds no secret: the role and tenant scopes of the coordinator's API key policy for the credential a shard authenticates, or else, on a coordinator started with OIDC settings, the issuer and subject of the JWT bearer token when no `X-API-Key` or `X-ClickHouse-Key` is sent with it, or the anonymous caller for a request without a credential. A retry, including one with a refreshed token or a new key for the same role, then reaches the same shard. When the coordinator cannot name the caller (an API key that only the shards know), or without an `Idempotency-Key`, the ID is random, and a retry of an upload whose first attempt was stored can store it again. During a live rebalance the coordinator uses only an ID that stays on its shard, because the upload is not copied to the new shard: a random ID is drawn again, and an upload whose derived ID would move answers `503` with `Retry-After`; retry it with the same `Idempotency-Key`. A shard outside a Multi-Raft group answers `409` if a trace with that ID already holds spans. A shard from an earlier release ignores the parameter and stores the upload once under a trace ID of its own, which may belong to another shard; the answer then includes `placement_warning`.
* **Split by key.** An `/api/v1/edge/sync` push sends each span to the shard that owns its trace, each memory to the shard that owns its `user_id` (`default` when absent) and each chunk to the shard that owns its content hash. The body (`32 MiB`) and per-kind item limits apply to the whole request, and each resolved blob is bounded by the `256 MiB` edge snapshot limit. Before any shard is contacted, the coordinator makes the checks a single node makes on the body: chunk hashes, encodings, size caps and BLAKE3 digests, Merkle node hashes and rejection of client-supplied `derived_chunks` (when blob resolution is active), and span and memory parsing. A push that fails them gets the single-node `400` or `413` and nothing is stored. A span without `span_id` (or `id`) gets an ID derived from its routing key, its original JSON and its position among identical spans of the request, so a retried push stores a span that has a `trace_id` once. When every plain shard advertises `X-TrajectDB-Edge-Sync-Resolution: 1` on `/health`, or every Multi-Raft shard group reports apply level `2` or higher, the coordinator verifies all blob and Merkle references across shards before splitting, places the unique referenced chunks, multi-chunk recipes, and Merkle nodes onto every shard whose spans or memories reference them for independent shard-side verification and direct Merkle-DAG/blob interning (preserving compact span/memory references so large or shared-prefix batches do not expand over the `32 MiB` shard body cap), and splits oversized chunk/metadata/item batches to stay within the `32 MiB` shard body and chunk-batch caps. If any shard or leader is unreachable when a push uses blob or Merkle fields, the coordinator returns a retryable `503`. For rolling upgrades across the `v1.12.0` boundary, upgrading the coordinator first and then upgrading shards (Order B) works across all cluster topologies: while any plain shard still runs `v1.12.0` (or any Multi-Raft group is below apply level `2`), the coordinator stays in `v1.12.0` compatibility mode (refusing blob-only memories atomically with `400`, storing chunks, and stripping `blobs`, `merkle_nodes`, `derived_chunks`, and span blob references so mixed `v1.12.0` and upgraded shards accept both single-page and multi-page pushes without `400` or partial commits). Upgrading shards ahead of the coordinator (Order A) is supported on Raft-control-plane clusters (upgraded shards detect `v1.12.0` coordinators via `x-trajectdb-topology-epoch` without `X-TrajectDB-Edge-Sync-Resolution: 1` and stay in `v1.12.0` compatibility mode until the coordinator is upgraded) and on `--multi-raft-shards` clusters only while every shard group stays at apply level `1` (set `TRAJECTDB_RAFT_PRESERVE_DOWNGRADE=1` on shard nodes until the coordinator is upgraded, or upgrade the coordinator before any Multi-Raft group adopts level `2` unless the coordinator has a Raft control plane). Static `--shards` deployments without a Raft control plane must upgrade the coordinator first (Order B). Once every shard and coordinator supports resolution, cross-shard resolution activates automatically. During a live rebalance, spans that move to the new shard are sent there too. The answer sums the shard counts. Permissions are checked by each shard. If a shard refuses its part, for example because the caller's role may not write chunks or memories, the answer has that shard's status, `ok: false`, `partial_commit`, `committed_shards` and `error`, and the other shards keep their parts. Equal-version repair of earlier empty-payload edge spans preserves all existing non-empty fields, attributes, tags, and events without raising `_version`.
* **Scatter and merge.** An `/api/v1/edge/sync` manifest asks every shard and reports a chunk as present when any shard holds it; with `--multi-raft-shards` client manifest requests still go through each group's log for rolling-upgrade compatibility with earlier replicas (upgraded Multi-Raft replicas refuse direct `edge/sync` push requests with `503` while permitting read-only `mode: "manifest"` probes directly over HTTP). A robotics video slice asks the shard that owns its `track_or_rig` value first, then the other shards, and returns the first successful answer, since keyed ingest stores each track or rig on one shard. A track that an earlier release copied to every shard and that was ingested again since is read from the owning shard when the slice names the key it was ingested by.
* **Node-local.** `GET /api/v1/alerts/history`, `GET /api/v1/streaming/cdc-sinks/stats`, `GET /api/v1/cluster/geo/status`, `GET /api/v1/training/stream/stats`, `POST /api/v1/admin/backup`, `POST /api/v1/iceberg/export` and `POST /api/v1/training/dlpack/export` run on each shard, one shard at a time in shard-ID order. The answer is `{"route_class":"node_local_admin","shards":[{"shard_id":…,"status":…,"body":…}],"shards_ok":…,"total_shards":…}`. Its status is the first shard's when every shard succeeds, otherwise the first failing shard's. A node-local read never enters a Raft log. With `--multi-raft-shards`, replicas refuse direct writes, so a node-local write goes through each group's log and runs on every replica of the group. An Iceberg export runs its query over each shard's own rows, so an aggregate in it is computed per shard.
* **Reference.** Data that every shard holds in full: streaming rollup and CDC sink definitions, pausing an existing stream source (`POST /api/v1/streaming/sources` with `"enabled": false` on non-Multi-Raft clusters), geo-residency policies, lake external tables and lake queries, alert rules, branch definitions (each shard keeps a branch over the rows it holds), the Iceberg catalog and table refs, robotics spatial entries and flight-recorder policies, training priorities and samples, and migration rollback. A write is sent to every shard in shard-ID order, through each shard group's quorum with `--multi-raft-shards`. When every shard succeeds, the first shard's reply is returned. Otherwise the first failing shard's error is returned, and the shards before it keep what they applied. A read goes to the first shard. For Iceberg REST catalog writes, the coordinator sends one `table-uuid` across all shards on `POST /v1/[trajectdb/]namespaces/{ns}/tables` (derived deterministically when `Idempotency-Key` is supplied); non-Raft shards and Multi-Raft shards at apply level 2 or higher adopt that UUID. In a Multi-Raft cluster still at apply level 1 (mixed-version rolling upgrade), replicated writes applied through the log on prefixed `/v1/trajectdb/namespaces/*` routes return `404` and replicated table creates ignore the coordinator `table-uuid` header in favor of the earlier release's location-derived UUID until the cluster advances to apply level 2 (reads, including `GET` and `HEAD`, never enter the Raft log and are served directly by upgraded replicas).
* **Per-shard catalog.** `GET /api/v1/streaming/sources` and `DELETE /api/v1/streaming/sources/<id>` operate on each shard's own source catalog. A one-shard coordinator forwards `GET` directly to that shard; a multi-shard coordinator reads every shard, adds `shard_id` to each entry, sums `count`, passes through a shard's non-2xx reply, and returns `502` naming the shard if any shard cannot be reached. Without `--multi-raft-shards`, `DELETE` visits every shard (including rebalance dual-write targets and pending-prune sources) even after an error, returning the first failure (`502` on transport error or any status other than `2xx` and `404`), `200` with `dropped: true` if any shard dropped the source, or `404` when every shard answered `404`. With `--multi-raft-shards`, `DELETE` broadcasts in shard-ID order and stops at the first shard error; always pass `?if_exists=true` when deleting a source that may not exist on every shard.
* **Refused.** A route whose per-shard results or side effects cannot be combined into the single-node answer returns `501` with the reason and `"route_class":"refused"` on a coordinator with more than one shard: the analytics routes (change points, cohort retention, correlation, drift, KV-cache and agent loops), the Merkle analyses (`bm25`, `causal-forks`, `scan-patterns`, `scan-pii` and `simulate-kv`), `/api/v1/rl/rollout-forest`, branch diffs, scenario mining, streaming rollup queries, the node-local alert, WAL and GRPO streams, and `POST /api/v1/streaming/sources` (except `"enabled": false` on non-Multi-Raft clusters). A coordinator with one shard forwards those reads to it, and forwards `POST /api/v1/streaming/sources` to it unless a shard is being added (`409` during manual rebalance, or `503` during `--auto-split-target` automatic split). With `--multi-raft-shards`, every `POST /api/v1/streaming/sources` (including `"enabled": false`) returns `501` at any shard count. Run refused reads on a shard node or use SQL through `/api/v1/query`; for sharded stream ingestion, send messages through the coordinator's ingest API (for example `/v1/traces`).

Reads in these classes, including reads sent as `POST`, never enter a Multi-Raft log. With `--multi-raft-shards` a read goes to the group's known leader first, then to its other replicas. The read makes no read-index or lease check, so it can miss acknowledged writes: during a leader change, or while the leader cannot be reached, a follower can answer and may not have applied the latest writes. The shard that answers a read authorizes it with its own role rules, the same rules as on a single node. With `X-TrajectDB-Read-Only: 1`, a single node and a coordinator both answer `403` to every request other than `GET`, `HEAD`, `OPTIONS` and the SQL and export `POST` routes (`POST /`, `/api/v1/query`, `/api/v1/export/parquet`, `/api/v1/flight/query` and `/api/v1/arrow/query`), so a read sent as `POST` in these classes is refused under that header as well; run it through SQL instead.

Use a node directly for local reads and node-specific maintenance. The shard-internal routes under `/api/v1/internal/` (rebalance export, import and trace pruning, and the distributed shuffle) are called by the coordinator itself. Sent to a coordinator, they return `404` with a message that names them as shard-internal; send them to a shard node's own listener. Coordinator diagnostics, migrations, flush and compact retain their dedicated handlers. An unknown route returns `404` `coordinator route not found`.


### Resuming a CDC poll

Each node keeps the latest **2,048 notifications across all channels** in memory. Triggers persist, but the notification history does not. All channels share one sequence, so the IDs on one channel skip the IDs used by other channels.

IDs do not restart at 1 when the database reopens. A writable node keeps a high-water mark in `.cdc_seq_hwm` in its data directory:

* Before it issues an ID above the reserved range, the node durably writes `open:<ceiling>`, reserving the next 1,024 IDs.
* A clean close writes `clean:<last ID>`, and the next open continues at the following ID.
* After an unclean stop (`kill -9`, OOM, power loss), the next open starts above the reserved ceiling. IDs between the last issued ID and the ceiling are skipped, not reused.
* A mark that exists but cannot be read or parsed, or holds an implausibly large value, restarts IDs at the current Unix time in microseconds, above any earlier ID.
* If the `open:<ceiling>` reservation cannot be written, the node logs an error and keeps publishing. IDs issued while that write fails can be issued again after a crash.

The server checks `since_seq` against the whole ID space **before** it applies the channel filter. There are three outcomes:

* **Served** (`200`): the page holds the matching events after `since_seq`. `X-TrajectDB-Stream-Head-Seq` is the node's current head ID, read together with the page. When the page holds fewer events than the clamped limit, including an empty page, every matching event up to that ID is in the page, so you may set `since_seq` to the header value. After a full page, use the last `seq_id`. Advancing this way keeps the cursor of a quiet channel current, so traffic on other channels causes a gap only when more than 2,048 events arrive between two polls.
* **Gap** (`410`, code `ERR_STREAM_CURSOR_GAP`, header `X-TrajectDB-Stream-Gap: true`): IDs after `since_seq` are no longer held, because the ring dropped them or they were issued before the node reopened. Events on your channel may be missing. `dropped_count` is the number of IDs between `since_seq` and the oldest ID the node can still serve, across all channels. After an unclean stop or a malformed mark it includes IDs that were never issued.
* **Reset** (`410`, code `ERR_STREAM_CURSOR_RESET`, header `X-TrajectDB-Stream-Reset: true`): `since_seq` is above the node's current head, for example a cursor saved against another node or data directory.

Both `410` answers carry `X-TrajectDB-Stream-Head-Seq` and a JSON object with `error`, `code`, `since_seq` and `head_seq`. A gap always adds `X-TrajectDB-Stream-Oldest-Seq` and `oldest_seq`. A reset adds them only when the ring holds an event. With `format=json` the body is that object. In SSE format the body is one `event: error` whose `data:` is the same object. Neither answer returns events. To accept the loss and continue, reconcile any missing data from the underlying records, then poll with `since_seq` set to `oldest_seq - 1` after a gap or to `head_seq` after a reset.

After a reopen the ring is empty and the gap check starts at the reopened mark. A cursor below the mark gets a gap, including `since_seq=0` whenever the mark is above 0. After a clean close the mark equals the last issued ID, so a cursor saved at that ID continues with no signal. Once the ring has dropped events, `since_seq=0` also gets a gap instead of the retained events.

SQL `LISTEN <channel> [LIMIT n]` returns the rows `seq_id`, `timestamp_ns`, `channel` and `payload` for the oldest retained events on the channel, 50 by default and at most 1,000. It always reads from the start of the ring and returns no cursor metadata.

### Iceberg exports

`POST /api/v1/iceberg/export` accepts a read-only query. Use `{"query":"SELECT id FROM ev ORDER BY id LIMIT 1000","table_name":"events","path":"/srv/exports/events"}` for a local table. For a configured object store, replace `path` with `"object_store":true,"prefix":"lake"`. With bucket `acme-data`, the table location is `s3://acme-data/lake/iceberg/events` or `gs://acme-data/lake/iceberg/events`.

Exports to an existing table now append a snapshot. Older versions replaced the visible data on each export. Page a stable query with a deterministic order and disjoint ranges. Submitting the same page twice adds duplicate rows. A concurrent writer can receive HTTP 409 if another writer commits the version first. Check the current snapshot before retrying. Files staged by a losing writer may remain unreferenced.

A numbered metadata file commits a snapshot. TrajectDB follows consecutive metadata versions beyond a stale `version-hint.text` and discovers the first export even if the hint was never written. The next successful write updates the hint when possible. A hint update failure alone does not fail the export. A read of an explicit metadata file stays pinned to that version. If a response is lost or a directory sync fails, inspect the latest snapshot before resubmitting a page.

An existing table must have a current snapshot and manifest list. For an empty table created by another engine without a snapshot, export to a fresh directory or initialize the table in that engine first. The first result determines column names, order, types and Parquet field IDs. All-null columns default to strings. Later pages must fit that schema. Integer inputs can populate doubles, and non-string inputs in string columns use JSON text. Use a new directory or prefix when changing the schema.

Tables exported with older bucket-less URIs require migration before further writes. For an old URI such as `s3://lake/iceberg/events`, mount the real store under the logical S3 bucket `lake` using `ExternalAccessPolicy::mount_object_store` with `ObjectStoreMount::include_bucket`. Read the table through that mount and export the desired rows to a fresh prefix. This copies the selected rows without copying snapshot history.


### Local Parquet and Iceberg queries {#local-parquet-and-iceberg-queries}

Lake reads are refused until the process that runs the SQL authorizes them. `serve`, `reader` and `quickstart` accept the settings below, and so do `query`, `shell` and `migrate` in local mode. With `--url` those three commands refuse lake flags, so configure the server instead. Without any setting, every local path and every bucket is refused. A registration for an unmounted bucket fails before the table is recorded. See [external tables](../sql/statements-ddl.md#external-tables) for registration and query syntax.

| Setting | Environment | Effect |
| --- | --- | --- |
| `--lake-local-root DIR` | `TRAJECTDB_LAKE_LOCAL_ROOTS` | Allows reads below an existing directory. A relative path in SQL is tried under each root in turn. A path with a `..` segment, a symlink at or below the root, or a target outside the root is refused. |
| `--lake-mount s3://BUCKET[=ENDPOINT]` or `--lake-mount gs://BUCKET[=ENDPOINT]` | `TRAJECTDB_LAKE_MOUNTS` | Authorizes one bucket. `=file:///DIR` serves the bucket from a local directory with the same path checks as a root. |

Both flags can be repeated. When a flag is absent, its variable supplies a comma-separated list. A flag replaces that list; it does not add to it.

An S3 mount without an endpoint uses `TRAJECTDB_S3_ENDPOINT`, `AWS_ENDPOINT_URL` or `S3_ENDPOINT_URL`, otherwise `https://s3.REGION.amazonaws.com`. An explicit endpoint is `http(s)://HOST[:PORT]` with no path or user name, optionally followed by `?region=REGION`. Without that, the signing region is `AWS_REGION` or `AWS_DEFAULT_REGION`, and `us-east-1` if neither is set. Requests use path-style addressing. Credentials come only from `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and the optional `AWS_SESSION_TOKEN`. The `--s3-*-env` names, `--s3-creds-file` and web identity apply to `--object-store` only.

A GCS mount without an endpoint uses `TRAJECTDB_GCS_ENDPOINT` or `STORAGE_EMULATOR_HOST`, otherwise `https://storage.googleapis.com`. It authenticates with `GCS_ACCESS_TOKEN` or `TRAJECTDB_GCS_ACCESS_TOKEN`, then the instance metadata server, then the `gcloud` CLI when `GCS_USE_GCLOUD_AUTH=1`, then GCS HMAC keys.

Plain `http://` endpoints work only on `localhost`, `127.0.0.1` or `::1`. S3 mounts speak TLS 1.3 only. An HTTPS endpoint is verified against the first host CA bundle found among `/etc/ssl/certs/ca-certificates.crt`, `/etc/ssl/cert.pem`, `/etc/pki/tls/certs/ca-bundle.crt` and `/opt/homebrew/etc/ca-certificates/cert.pem`. To trust a private CA instead, set `TRAJECTDB_S3_CA_CERT` for S3 mounts or `TRAJECTDB_GCS_CA_CERT` for GCS mounts to a PEM file. `serve` and `reader` also accept `--s3-ca-cert` and `--gcs-ca-cert`, which apply to `--object-store` as well. The file replaces the host bundle. Startup fails if an HTTPS mount finds no bundle or cannot read the file.

Embedded applications pass an [`ExternalAccessPolicy`](https://github.com/future-agi/trajectdb/blob/main/src/storage/external_lake.rs) to `DbConfig::with_external_access_policy` or `TrajectDb::set_external_access_policy`.

With an authorized root directory or mount configured, a superuser can register and query a table by name. Raw locations require a superuser. Registered queries respect the caller's tenant scope. MCP `query_external_lake` uses the same arguments and policy as `POST /api/v1/lake/query`.

<!-- illustrative -->
```bash
curl -fsS http://127.0.0.1:4318/api/v1/lake/external-tables \
  -H 'Content-Type: application/json' \
  -d '{"name":"lake_evals","format":"parquet","location":"evals.parquet"}'
curl -fsS http://127.0.0.1:4318/api/v1/lake/query \
  -H 'Content-Type: application/json' -d '{"table_name":"lake_evals","limit":3}'
```

### Stream source delivery

`DELETE /api/v1/streaming/sources/<id>` removes the source and its local checkpoints, including skipped-message counts.

`trajectdb serve` and `trajectdb quickstart` poll enabled sources. HTTP registration
returns `201` after the server stores the definition. This does not confirm a broker
connection. On a sharded cluster without `--multi-raft-shards`, a coordinator with more
than one shard refuses `POST /api/v1/streaming/sources` with `501` because each shard
would run its own consumer; send messages through the coordinator's ingest API (for
example `/v1/traces`) instead. A one-shard coordinator forwards `POST /api/v1/streaming/sources`
to its shard unless a shard is being added (`409` during manual
`POST /api/v1/cluster/rebalance`, or `503` during `--auto-split-target` automatic split).
Delete enabled stream sources before adding a shard to a cluster (see
[shard scale-out](../operations/scale-out.md#ring)).

On a sharded cluster without `--multi-raft-shards` that already has sources registered
on its shards, inspect every shard's sources with `GET /api/v1/streaming/sources` through
the coordinator (each entry carries `shard_id`; use REST rather than SQL `SHOW STREAM SOURCES`,
which reads only one shard). Deleting with `DELETE /api/v1/streaming/sources/<id>`
through the coordinator is the reliable way to stop existing consumers across shards
(it visits every shard even if an earlier shard returns `404`; use `?if_exists=true`
against earlier coordinators). Pausing with `"enabled": false` stops at the first shard
error, and a paused source cannot be restarted through the coordinator.

With `--multi-raft-shards`, the coordinator refuses every `POST /api/v1/streaming/sources`
(including `"enabled": false`) with `501` at any shard count, Multi-Raft shard leaders reject
replicated registration proposals before consensus, and Multi-Raft replicas refuse direct
HTTP registration with `503` and disable local consumers. When deleting a source on a
`--multi-raft-shards` cluster, always pass `?if_exists=true` if the source may not exist
on every shard, because Multi-Raft `DELETE` stops at the first shard error. For loopback or private brokers,
set `--allow-private-stream-brokers` on each startup. Registration rejects disallowed literal
addresses with `403`. The consumer checks hostnames at connection time. Link-local and cloud
metadata addresses remain blocked.

Kafka connects to `brokers[0]` for partition fetches and discovers the consumer-group
coordinator via `FindCoordinator` (API key `10`), routing `OffsetFetch` (API key `9`) and
`OffsetCommit` (API key `8`, v2) to the discovered coordinator (or falling back to `brokers[0]`
when the broker-advertised coordinator address is unreachable, such as behind a TCP proxy or
port-forward). Transient coordinator errors (`COORDINATOR_LOAD_IN_PROGRESS` = `14`,
`COORDINATOR_NOT_AVAILABLE` = `15`, `NOT_COORDINATOR` = `16`) trigger bounded retries and
coordinator refresh. Omitted `partitions` defaults to `[0]`. Specify every partition you want
to read, for example `[0, 1, 2]`. For JetStream, provision a durable pull consumer with
explicit acknowledgements.

Read `GET /api/v1/streaming/sources` to distinguish a stalled source from a
source that skipped malformed messages.

| Field | Meaning |
| --- | --- |
| `stalled` | A poll failed, for example during connection, ingestion, checkpoint staging, or broker acknowledgement. The status clears only after a successful poll. For Kafka, the client discovers the group coordinator via `FindCoordinator` (API key `10`) and retries transient coordinator errors (`14`/`15`/`16`) with coordinator refresh (falling back to `brokers[0]` if the advertised coordinator host is unreachable); if `OffsetCommit` still fails after retries, `stalled` stays `true` and offsets do not advance. |
| `skipped_count` | Persisted count of messages skipped for permanent decoding errors across the source. A multi-span message counts once. |
| `last_error` | A current poll failure, otherwise the most recent persisted decode error, or `null`. |
| `partition_status` | Per-partition status with the same fields, plus `partition`, `next_offset` and `last_skipped_offset` when available. JetStream uses partition 0 and one-based stream sequences. |

For JSON, OTLP JSON, OTLP protobuf and auto-detected payloads, a decoding failure
discards the whole malformed message. The consumer records the error class and
position without saving the original payload. It ingests the other messages,
then commits Kafka offsets via `OffsetCommit` v2 to the discovered group
coordinator (or `brokers[0]` when the advertised coordinator is unreachable;
for JetStream it sends `+TERM` for malformed messages and `+ACK` for valid ones).
If `OffsetCommit` fails after bounded coordinator discovery/refresh retries,
`stalled` stays `true` and neither the broker offset nor the local checkpoint
(`next_offset`, `skipped_count`, `last_skipped_offset`) advances. Preserve a
broker-side copy if you need to recover bad input.

The consumer waits for local WAL fsync or synchronous S3 publication, including
when ordinary requests use `--stateless-s3-durability async`. It writes and syncs
the staged checkpoint before acknowledging the broker, then publishes that file.
An ingest, staging, or broker-acknowledgement failure (including a Kafka
`OffsetCommit` error such as `NOT_COORDINATOR`) leaves the staged checkpoint
unpublished and local offsets unchanged. Valid spans from the batch were already
ingested before the commit attempt, so delivery is at least once; retries use
deterministic span IDs. A crash between broker acknowledgement and local file
publication can leave local status behind the broker.

Re-registering an existing `source_id` preserves local checkpoints, registration
generation, and deterministic ID scope when only consumer identity changes
(`consumer_group` for Kafka, `consumer` for NATS JetStream). Changing the target
(`brokers`, `topic`, `addr`, `stream`, `subject_filter`, or source type) resets
local checkpoints and advances the registration generation so new messages derive
distinct IDs.

Compressed Kafka RecordBatch v2 payloads are stream-decoded record by record,
bounded to `16 MiB` per returned record and `128 MiB` of decompression work per
fetch (with a `100,000`-record return cap per fetch). A single record above
`16 MiB`, a compressed zero-record batch exceeding `128 MiB`, or a single batch
whose decompressed prefix before emitting the next record exceeds `128 MiB`
returns `PayloadTooLarge` and stalls that partition (`stalled: true`).

NATS JetStream sources detect stream delete/recreate via `STREAM.INFO`
(`created`, `first_seq`, `last_seq`) and broker timestamps, resetting the local
checkpoint and advancing `stream_epoch`. Legacy checkpoints written without
`stream_created` are re-validated against `STREAM.INFO` on first use; if
`STREAM.INFO` is unavailable or the broker clock lags local `updated_ns` and the
recreated stream has already grown past the old sequence, the recreate cannot be
distinguished from a redelivery. Kafka deterministic IDs currently use
`stream_epoch = 0` and do not automatically detect topic delete/recreate
(re-register with a changed target or `DELETE` and re-register to advance the
registration generation). Registration generations and stream epochs are also
stored in a companion `stream_generations.tsof` file so they survive a rollback
round trip to v1.12.0.

### Continuous alert dedup {#continuous-alert-dedup}

Continuous alert rules (`POST /api/v1/alerts`, the MCP `manage_continuous_alert` tool, or
`CREATE CONTINUOUS ALERT`) evaluate each span version once per metric value.

**Alert history and `seq_id` resumption across restarts:**
Alert rules persist on disk, while the bounded alert history ring is kept in memory. Alert `seq_id` values do **not** restart at `1` when the database reopens: a writable node maintains a durable high-water mark in `alerts/.alert_seq_hwm` inside its data directory. Before issuing an alert `seq_id` above the reserved range, it durably writes `open:<ceiling>` (reserving the next 1,024 IDs); a clean stop writes `clean:<last_id>` so the next start continues at `<last_id> + 1`, while an unclean stop (`kill -9` / power loss) resumes strictly above `<ceiling>` without reusing pre-crash IDs (a malformed or unreadable mark starts at the current Unix time in microseconds). Consumers resuming `GET /api/v1/alerts/history?since_seq=`, `GET /api/v1/alerts/stream` (with `since_seq` or `Last-Event-ID`), or MCP `manage_continuous_alert` `action=history` with their last `seq_id` therefore receive every alert fired after a restart.

For every
span it evaluates, identified by tenant, `trace_id` and `span_id`, the node keeps one dedup
record: the newest `_version` evaluated, the latest event time, and one fingerprint per
metric that a rule reads. Rules on the same metric share that fingerprint. While that record
is kept, a retry of the same version, an older version, or a newer version whose metric value
is unchanged does not fire again and does not advance `consecutive_breaches`. A newer version with a changed
value is evaluated once. Tombstones (`is_deleted`) are never evaluated.

Alert routing and dedup key spans by tenant using the following order:

- **Policy-scoped and stamped spans** (written by a role with row-level security policies on `*`, `spans`, `observations`, or `tracer_observation_span`, or by a superuser with `lww_scope`): the server derives the tenant strictly from the `__trajectdb_rls_scope` stamp (and for live/WAN writes by roles with an empty-column policy such as `'' = 'Y'`, which is omitted from `__trajectdb_rls_scope` to keep persisted LWW keys unchanged, as well as policy-scoped branch overlay writes merged after a restart, from the writer's full span policy set carried internally on replication and on-disk branch-catalog JSON) using the same column precedence as alert readers: `tenant_id` > `project_id` > `org_id` > `workspace_id` > `customer_id` > `user_id` > configured OIDC `tenant_rls_column` > sole custom column. Client-supplied unbound attributes are ignored. Historical stored-row imports (shard rebalance backfill, default `/api/v1/internal/shard/import` excluding live dual-write `?new_span_batch=1`, and Multi-Raft snapshot install) restore already-ingested rows without re-evaluating live continuous alerts. If a span's enforced policy set binds only multiple unrelated custom columns with no recognized tenant column, alert evaluation is skipped for that span rather than falling back to client attributes or the raw stamp. Correspondingly, continuous alert SQL (`CREATE`/`SHOW`/`DROP CONTINUOUS ALERT`, `SHOW ALERT HISTORY`), HTTP, and MCP endpoints evaluate the same span policy table set (`*`, `spans`, `observations`, `tracer_observation_span`) and refuse non-superuser roles (including `can_admin` roles) whose combined span policies bind multiple unrelated custom columns with no recognized tenant column; non-alert endpoints keep their existing `*`/`spans` scoping. Because dedup records are keyed by tenant, spans written under a single `customer_id`, `user_id`, configured OIDC, or sole custom-column policy without `tenant_id`, `project_id`, `org_id`, or `workspace_id` move from `default` to that policy value after upgrading and can alert once again on their next version; uncheckpointed WAL dedup replay sees only the persisted stamp and attributes.
- **Unstamped spans** (writes by a superuser without `lww_scope` or by a role without span policies): the alert tenant is the first non-empty attribute in the order `tenant_id` > `project_id` > `org_id` > `workspace_id`, falling back to `default`. (Rollup views, CDC records, and unstamped LWW keys use `project_id` > `tenant_id` > `org_id` > `workspace_id`; see [Consistency and isolation](../architecture/consistency.md#identity) and [Enterprise security](../operations/enterprise-security.md).)

Records are not cleared to bound memory. A checkpoint moves in-memory records to run files
under `alerts/lww_dedup/` in the data directory, encrypted when TDE is on; enabling TDE
rewrites the runs written before it encrypted at once. Checkpoints run in the background each
time one of the 64 record shards gains another 65,536 records (except during Multi-Raft
replicated apply), on `FLUSH`, and before every flush prunes the WAL, including flushes during
replicated apply. In local and object-store primary mode a span batch evaluates its alerts
before a flush can take its WAL records, so that checkpoint holds the record of every span the
flush prunes. On open, spans still in the WAL are recorded
again without firing, except for rules that scan text for PII. When a retention run applies
an expiry (`expire_after_secs`), records whose event time is before that expiry are
reclaimed the next time a checkpoint fully merges their runs. A failed checkpoint or an
unreadable run is logged and never blocks ingest; the affected spans can alert again. In
stateless S3 mode the records stay on the pod and are not part of the catalog bundle, so a
replacement pod starts without them, and each pod keeps its own records.

`dedup_window_secs` limits how long a rule treats such a repeat as already evaluated. It
defaults to `0`, which sets no limit, and is accepted by `POST /api/v1/alerts` and
`manage_continuous_alert`; `CREATE CONTINUOUS ALERT` has no clause for it. The window is
measured in event time, which for an ingested span is its end time (its start time when it
has none), not in arrival time. With a window, a repeat whose event time is more than that
many seconds past the newest event time in the span's record is evaluated again. While the
span's record is kept, a newer version with the same times is still skipped, however late it
arrives, and an older version is always skipped. When every rule sets a window, checkpoints
also reclaim records whose event time is more than the longest window before the newest event
time the node has seen since it started, capped at the node's clock; a checkpoint taken during
Multi-Raft replicated apply skips this cutoff, which reads the clock, and a later checkpoint
applies it. This bounds the records kept. Once a record is reclaimed, by this cutoff or by a
retention expiry, any version of that span is evaluated again, including an older one.

### Trace and media errors

The trace, spans, tree and cache routes return `404` when no spans exist for that ID. The timeline route returns `404` when no matching timeline events exist across any modality. A zero trace ID returns `400`. On these routes and the media chunk append and slice routes, engine failures include a stable `code` and `retryable` flag. Storage, I/O, corruption and lock failures return `500` with `ERR_STORAGE`, `ERR_IO`, `ERR_CORRUPTION` and `ERR_INTERNAL_LOCK` respectively. A write refused because the node is latched read-only (after a failed WAL fsync, tape restore or key rotation) returns `503` with `ERR_UNAVAILABLE`, `retryable: true` and the `reason`, `retry_after_ms` and `ambiguous` fields.

## Native MCP JSON-RPC 2.0 Server (`POST /mcp`) {#mcp-over-http}

TrajectDB exposes a built-in Model Context Protocol server over HTTP JSON-RPC 2.0 at `POST /mcp`, enforcing per-tool RBAC, Row-Level Security, and `Idempotency-Key` deduplication. It serves protocol revision `2026-07-28` to requests that declare it and the `2024-11-05` handshake to requests that declare no version; see [protocol versions](../reference/mcp.md#protocol-versions).

Use HTTP POST with `Content-Type: application/json` and an authorization header. The `initialize` handshake advertises protocol version `2024-11-05`; `server/discover` advertises `2026-07-28`. It does not provide an SSE endpoint, stdio transport or a persistent event channel. The [dispatcher](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs) authenticates the caller, then handles MCP before the REST allow-list. Grants depend on the tool, action and underlying SQL. A client that only supports legacy HTTP+SSE needs a compatible bridge.

### Host setup

| Client | Connection |
| --- | --- |
| curl | POST the JSON-RPC body directly to `http://127.0.0.1:4318/mcp`. |
| Python | Use the same URL with `urllib.request` as below. |
| Node | Use [the TypeScript client](../getting-started/sdks-and-ingestion.md) with the server base URL and call `mcpCall`. |
| Other MCP hosts | Select HTTP POST, configure `/mcp` and supply the key from the host's secret store. Verify support for JSON replies without SSE. |

<!-- test -->
```python
import json
import os
from urllib.request import Request, urlopen

def rpc(method, params):
    data = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    req = Request("http://127.0.0.1:4318/mcp", data.encode(), headers={
        "Content-Type": "application/json",
        "Authorization": "Bearer " + os.environ["TRAJECTDB_API_KEY"],
    })
    with urlopen(req, timeout=10) as response:
        return json.load(response)["result"]

print(rpc("initialize", {"protocolVersion": "2024-11-05",
                         "clientInfo": {"name": "demo", "version": "1"}, "capabilities": {}}))
print([tool["name"] for tool in rpc("tools/list", {})["tools"]])
```

### Supported JSON-RPC Methods

| Method | Description |
| :--- | :--- |
| `initialize` | Returns `protocolVersion`, `serverInfo` (`name: "trajectdb"`), and `capabilities.tools`. Requests that declare no version only. |
| `notifications/initialized` | Client initialization acknowledgement (`202 {"ok":true}`). Requests that declare no version only. |
| `ping` | Health ping returning `{}`. Requests that declare no version only. |
| `server/discover` | `2026-07-28` requests only. Returns `supportedVersions`, `capabilities`, server identity, `ttlMs` and `cacheScope`. |
| `tools/list` | Returns the full JSON Schema manifest (tool names and input schemas) for every built-in tool. Discovery does not grant execution rights. |
| `tools/call` | Executes one of the built-in tools under the authenticated caller's RBAC/RLS context. Takes `params.name` and `params.arguments`. Check `result.isError` even after HTTP 200. |

### Built-in MCP tools

For `trajectdb_autocomplete`, a failed role-scope lookup or catalog query sets `result.isError` to true on an HTTP 200 tool response. Read `result.content[0].text` for the error. An optional distinct-value lookup can fail independently and leave `values` empty.

The names and required arguments come from `tools/list`. The [MCP catalogue](../reference/mcp.md) also lists optional arguments. The [generator](https://github.com/future-agi/trajectdb/blob/main/scripts/generate_interface_docs.py) adds reviewed [handler privileges](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs). A tool can impose extra conditions for individual actions.

<!-- tools:start -->

| Tool | Effect | Required access | Required arguments |
| --- | --- | --- | --- |
| `trajectdb_query_sql` | Read/write | SQL grants for the statement | `query` |
| `trajectdb_recall_memory` | Read | Admin | `query` |
| `trajectdb_store_memory` | Write | Write | `content` |
| `trajectdb_mcp_tool_analytics` | Read | Read | — |
| `trajectdb_mine_rl` | Read | Admin | — |
| `trajectdb_autocomplete` | Read | Read | — |
| `discover_causal_forks` | Read | Read | — |
| `scan_merkle_pii` | Read | Read | — |
| `search_merkle_bm25` | Read | Read | `query` |
| `simulate_kv_routing` | Read | Read | — |
| `analyze_drift` | Read | Read | `table`, `value_col`, `split_col`, `baseline`, `current` |
| `detect_changepoints` | Read | Read | `table`, `value_col` |
| `rehydrate_trajectory` | Read | Read | `trace_id` |
| `analyze_compaction` | Read | Read | `trace_id` |
| `mine_scenarios` | Read | Read | — |
| `prove_trace` | Read | Read | `trace_id` |
| `prove_erasure` | Read | Superuser | `key_name` |
| `manage_branch` | Read/write | Read list/diff/spans, Write create/write_spans/merge, Admin drop | `action` |
| `manage_continuous_alert` | Read/write | Read list/history, Admin create/drop, Superuser for global changes | `action` |
| `get_attestation_public_key` | Read | Read | — |
| `slice_video` | Read | Read | `track_or_rig`, `start_ns`, `end_ns` |
| `query_spatial_4d` | Read | Read | — |
| `training_stream_stats` | Read | Read | — |
| `update_training_priorities` | Write | Write | — |
| `verify_compliance` | Read | Superuser | — |
| `manage_rollup_view` | Read/write | Read list/query, Write create/drop | `action` |
| `query_external_lake` | Read | Read registered tables, Superuser for URIs | — |
| `manage_geo_residency` | Read/write | Superuser | `action` |
| `list_streaming_pipelines` | Read | Superuser | — |

<!-- tools:end -->

Key arguments and purpose of the core tools (the generated table above governs access):

| Tool Name | Key Arguments | Purpose |
| :--- | :--- | :--- |
| `trajectdb_query_sql` | `query` (required) | Run SQL/ATQL analytics over spans, traces, conversations, users, voice, robotics, or custom tables. |
| `trajectdb_autocomplete` | `prefix`, `table`, `column`, `mode`, `limit` | Discover live tables, columns, shredded `attribute_catalog` keys, distinct filter values, and FST search terms before writing SQL. |
| `trajectdb_mcp_tool_analytics` | `min_calls` (default `1`), `limit` (default `25`) | Aggregate MCP/tool call counts, average latency, and total cost across trajectories. |
| `trajectdb_store_memory` | `content` (required), `tier`, `user_id`, `agent_name`, `confidence`, `salience`, `supersedes` | Store or supersede a bi-temporal cognitive memory record. |
| `trajectdb_recall_memory` | `query` (required), `user_id`, `as_of_ns`, `limit` | Semantic + knowledge-graph + valid-time memory recall. |
| `trajectdb_mine_rl` | `mode` (`dpo`\|`grpo`), `min_margin` (`0.2`), `min_std` (`0.01`) | Mine verifiable DPO preference pairs or GRPO rollout groups. |
| `verify_compliance` | *(none)* | Execute the 11-engine Crypto POST & return a signed Post-Quantum `ComplianceEvidenceBundle`. |
| `manage_rollup_view` | `action` (required), `name`, `group_by`, `metrics` | Create, list, query, or drop incremental streaming rollup views. Each snapshot save rewrites the whole rollup state; see [persistence](../sql/statements-ddl.md#streaming-rollup-views). |
| `query_external_lake` | `format` (`parquet`\|`iceberg`), `table_name` or `location`, `projection`, `limit` | Query Zero-ETL external Parquet / Apache Iceberg v2 lakes with pruning & projection. |
| `manage_geo_residency` | `action` (required), `tenant_id`, `allowed_regions`, `mode` | Manage fail-closed tenant geo-residency policies and inspect WAN replication RPO. |
| `list_streaming_pipelines` | *(none required)* | Inspect active Kafka/NATS ingest sources, incremental rollup MVs, and outbound CDC sinks. |

### MCP errors

| JSON-RPC code | Meaning | Client action |
| --- | --- | --- |
| `-32700` | Invalid UTF-8 or JSON | Correct the body. |
| `-32601` | Unknown method or tool | Refresh the manifest and check spelling. |
| `-32003` | Write on a read-only replica | Choose a writable node after checking the operation. |
| `-32020` | `HeaderMismatch`: a `2026-07-28` request is missing `MCP-Protocol-Version`, `Mcp-Method` or `Mcp-Name`, or one disagrees with the body | Send the headers with values equal to the body. |
| `-32022` | `UnsupportedProtocolVersion`: the declared version is not `2026-07-28` | Retry with a version from `error.data.supported`. |

JSON-RPC errors use `error.code` and `error.message` inside HTTP 200 responses, except on the `2026-07-28` path: `-32020` and `-32022` use HTTP 400, and an unknown method uses HTTP 404 with `-32601`. Tool failures may instead use `result.isError` and `result.content`. HTTP-level errors, including authentication failures, can precede JSON-RPC dispatch.

### MCP JSON-RPC Example

<!-- test -->
```bash
curl -fsS -X POST http://127.0.0.1:4318/mcp \
  -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {
      "name": "trajectdb_query_sql",
      "arguments": {
        "query": "SELECT model, COUNT(*) AS calls, SUM(cost_usd) AS cost FROM spans GROUP BY model LIMIT 5"
      }
    }
  }'
```

---

## Payload Examples & HTTP Status Codes

### Example: SQL Query (`POST /api/v1/query`) {#query-result}

<!-- illustrative -->
```bash
curl -X POST http://127.0.0.1:4318/api/v1/query \
  -H "X-API-Key: $TRAJECTDB_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"query":"SELECT model, COUNT(*) AS calls, P95(duration_ms) AS p95_ms FROM spans WHERE kind = '\''LLM'\'' GROUP BY model"}'
```

A minimal request and its response envelope:

<!-- test -->
```bash
curl -fsS http://127.0.0.1:4318/api/v1/query \
  -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"query":"SELECT 1 AS n"}'
```

Example response with illustrative timing. See [QueryResult::to_json](https://github.com/future-agi/trajectdb/blob/main/src/query/executor.rs).

<!-- illustrative -->
```json
{
  "columns": ["n"],
  "rows": [{"n": 1}],
  "row_count": 1,
  "elapsed_ms": 0.04,
  "segments_scanned": 0,
  "segments_pruned": 0
}
```

`columns` gives projection order. Each `rows` entry is an object that maps names to values, unless a column name repeats (see below). `row_count` counts returned rows. `elapsed_ms` measures execution time. `segments_scanned` and `segments_pruned` are scan counters; only superusers and admin roles without row policies receive non-zero values, while all other roles receive `0`. Depending on the statement, optional `text` and `detail` provide a rendered string and additional JSON.

When a column name repeats, for example `SELECT a.id, b.id FROM a JOIN b ON a.k = b.k`, every entry in `rows` is an array of values in the exact order of `columns` instead of an object, so no value is lost. Clients that read rows by name must accept this array form, or use distinct aliases.

### Example: Streaming Zstd Parquet v2 & Arrow IPC Export {#export-to-parquet-and-arrow-ipc}

<!-- test -->
```bash
# Download query result directly as Zstd-compressed Parquet v2
curl -fsS -X POST http://127.0.0.1:4318/api/v1/export/parquet \
  -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"query":"SELECT trace_id, model, input_tokens, output_tokens, cost_usd FROM spans"}' \
  --output spans.parquet

# Download the Arrow IPC result. Open it with pyarrow.ipc.open_stream.
curl -fsS http://127.0.0.1:4318/api/v1/flight/query \
  -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"query":"SELECT model, COUNT(*) AS n FROM spans GROUP BY model"}' \
  --output spans.arrow
```

Read the Arrow IPC result directly into Python PyArrow:

<!-- illustrative -->
```bash
python3 - <<'PY'
import io, os, urllib.request, pyarrow.ipc as ipc
req = urllib.request.Request(
    "http://127.0.0.1:4318/api/v1/flight/query",
    data=b'{"query":"SELECT model, COUNT(*) AS n FROM spans GROUP BY model"}',
    headers={"Content-Type": "application/json",
             "Authorization": "Bearer " + os.environ["TRAJECTDB_API_KEY"]},
)
with urllib.request.urlopen(req) as resp:
    table = ipc.open_stream(io.BytesIO(resp.read())).read_all()
print(table.to_pandas())
PY
```

### Error body

See [error codes and retry decisions](../reference/error-codes.md) across protocols.

[REST errors](https://github.com/future-agi/trajectdb/blob/main/src/server/http.rs) usually contain a JSON object such as `{"error":"missing 'query' SQL field"}`. The [Parquet and Arrow handlers](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs) map most query/export failures to HTTP 400. Check the message before retrying. ClickHouse HTTP uses `Code: <number>. DB::Exception: …` text and `X-ClickHouse-Exception-Code`. MCP has its own [error envelope](#mcp-errors).

### HTTP Status Code Reference

| Status | Reason | Meaning & Client Action |
| :--- | :--- | :--- |
| `200` | OK | Query, ingest, export, or admin operation succeeded. |
| `201` | Created | Resource created (e.g., `POST /api/v1/scores`, `POST /api/v1/annotations`). |
| `202` | Accepted | MCP `notifications/initialized` accepted. |
| `204` | No Content | CORS `OPTIONS` preflight response. |
| `400` | Bad Request | Malformed JSON/UTF-8, SQL syntax error, unknown table, missing required field, or HTTP smuggling violation. Also a request this node's configuration can never serve, such as `POST /api/v1/security/oidc` on a coordinator without `--state-dir` or `--raft-dir`. Do not retry unchanged. |
| `401` | Unauthorized | Missing or invalid API key / OIDC JWT. |
| `403` | Forbidden | Valid credentials, but caller role lacks write, admin, table, media ACL, or tenant RLS permission. |
| `404` | Not Found | Unknown route, trace ID, dataset, media hash, or episode ID. |
| `408` | Request Timeout | Client exceeded header (`10s`) or body upload throughput deadline. On Unix, a connection that sends no request bytes within `10s` is closed without a response. |
| `409` | Conflict | Another request with the same `Idempotency-Key` is currently in flight (`Retry-After: 1`). |
| `410` | Gone | `GET /api/v1/stream` cannot serve `since_seq` without loss (`ERR_STREAM_CURSOR_GAP` or `ERR_STREAM_CURSOR_RESET`). See [resuming a CDC poll](#resuming-a-cdc-poll). |
| `413` | Payload Too Large | Exceeded a [request, decoding or endpoint limit](#limits) or export size limit. Split into smaller batches. |
| `415` | Unsupported Media Type | Unsupported `Content-Encoding` on `/v1/traces`. |
| `429` | Too Many Requests | Per-key or per-IP token bucket exhausted or engine resource exhausted. Honor `Retry-After` with exponential backoff. |
| `500` | Internal Server Error | Unexpected storage or I/O failure. Also `audit record could not be written; request refused (SQLSTATE 58030)` when the audit ledger needs an operator and will not recover by itself, and `audit intent unavailable, mutation not started` when a mutation was admitted but its audit intent could not be written, whatever the cause. Neither request ran. Inspect node logs and `trajectdb doctor`. |
| `501` | Not Implemented | A coordinator with more than one shard refuses a read whose per-shard results cannot be combined into the single-node answer; the body names the route and the reason. See [routing classes](#coordinator-routing-classes). Run it on a shard node or use SQL. |
| `503` | Service Unavailable | Transient storage/IO/lock failure (or coordinator shard `5xx`) on OTLP `/v1/traces` before durable commit (`Retry-After: 1`; exporters should retry). On a coordinator, `Retry-After` is the largest retry hint a failed shard gave, rounded up to whole seconds, when one gave a hint. |
| `503` | Service Unavailable | `query concurrency limit reached`. Honor `Retry-After: 1` and reduce parallelism. |
| `503` | Service Unavailable | `audit record could not be written; request refused (SQLSTATE 58030)` after an I/O error on the audit ledger, under the default `--audit-on-failure fail-operation`. The request did not run. Honor `Retry-After: 5`; `/readyz` returns 503 until the ledger recovers. See [audit write failures](../operations/enterprise-security.md#audit-on-failure). |
| `503` | Service Unavailable | `/readyz` during startup or drain, while Multi-Raft apply is halted, or while the audit ledger is degraded (`not ready: audit ledger degraded: ...`); admission queue full or a 2 s admission wait for a worker (`admission queue full` / `admission queue timeout`, `Retry-After: 1`; on `serve` and `reader` the queue holds `--http-max-queue` ready requests and `--http-max-connections` caps open connections); or fail-closed RBAC role store unavailable. Retry with backoff. |
| `504` | Gateway Timeout | Query exceeded `--max-query-ms` timeout. Optimize query or add partition/time filters. |

---

## Not supported

CDC polling has no automatic resume. Retry receipts do not survive restarts. Use [gRPC](pgwire-and-flight-sql.md) for Flight SQL, as the HTTP endpoint returns Arrow IPC only.

## See Also

- [TrajectDB CLI Reference](cli-reference.md)
- [ClickHouse Native TCP Protocol (`:9000`)](clickhouse-native-tcp.md)
- [PostgreSQL Wire Protocol, Arrow Flight SQL & OTLP gRPC](pgwire-and-flight-sql.md)
- [OTLP Compatibility Guide](../OTLP_COMPATIBILITY.md)
- [Enterprise Security & RBAC](../operations/enterprise-security.md)
- [Troubleshooting](../operations/troubleshooting.md)
