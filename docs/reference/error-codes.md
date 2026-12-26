# Error codes and retries

Read the protocol status and response body together. For transient failures, honor `Retry-After` if present and use bounded exponential backoff with jitter. After a timeout or disconnect, verify whether a write took effect before resending it. [Idempotency receipts](../interfaces/http-rest-api.md#replay-limits) expire and stay on the process that handled the first request.

## REST and OTLP over HTTP

Most [REST failures](https://github.com/future-agi/trajectdb/blob/main/src/server/http.rs) have a body such as `{"error":"missing 'query' SQL field"}`. The [handler](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs) can override the [database status mapping](https://github.com/future-agi/trajectdb/blob/main/src/error.rs), particularly for exports and OTLP.

| HTTP status | Meaning | Retry decision |
| --- | --- | --- |
| 400, 404, 405, 415 | Bad input, missing resource, method or encoding mismatch | Fix the request first. Arrow and Parquet map many execution failures to 400. |
| 401, 403 | Missing credentials or denied access | Check authentication, role, tenant and table scope. Correct the cause before retrying. A `403` whose message says span ingest and other writes to the main write-ahead log are disabled because the database key ring is vault-only is not about credentials: configure a master key, then retry. |
| 408, 504 | Request or execution timeout | Narrow the query or split the upload. Reconcile writes. |
| 409 | A matching idempotency reservation can be pending | Wait and retry the same request and key on the same node. |
| 413 | A [size limit](../interfaces/http-rest-api.md#limits) was exceeded | Reduce the batch size. |
| 429, 503 | Throttling, busy query workers, draining or unavailable service | Back off and reduce concurrency. A persistent failure needs operator attention. |
| 499 | Cancelled query (client disconnect or `KILL QUERY`) | Confirm the caller still needs the result before resubmitting. |
| 500 | Internal failure | Inspect the message and server logs before retrying. |
| 502 | Upstream error | Retry transient upstream failures after checking the operation. |

[OTLP/HTTP](../OTLP_COMPATIBILITY.md#transport) rejects a batch that violates tenant policy. Correct the batch before resending.

## ClickHouse HTTP and native TCP

[ClickHouse HTTP](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs) can include `X-ClickHouse-Exception-Code` and a text response beginning with `Code:`. [Native TCP](https://github.com/future-agi/trajectdb/blob/main/src/server/clickhouse_tcp.rs) returns a `Server::Exception` packet.

| Exception | Meaning | Retry decision |
| --- | --- | --- |
| 36, 60, 62, 456 | Invalid argument, unknown table, syntax error or missing parameter | Correct the SQL, database or bindings first. |
| 73 | Unknown HTTP output format | Choose a [supported encoding](../interfaces/http-rest-api.md#select-output-formats). |
| 102, 271 | Unexpected packet, bad framing or corrupt data | Check the driver and input. Inspect repeated corruption before resuming. |
| 159, 241 | Timeout, memory or size limit | Reduce work or split the data. |
| 164 | Read-only mode (`readonly=1` or `readonly=2`) refused a write, DDL, or disallowed `SET` | Send only read queries or remove the `readonly` restriction on an authorized write connection. |
| 202 | Too many simultaneous queries | Reduce concurrency and retry with backoff. |
| 243 | Not enough disk space on the server (ClickHouse HTTP status 507) | Free space on the named volume, then retry. The same write fails again until then. |
| 394 | Cancelled query | Confirm the caller still needs the result before resubmitting. |
| 497, 516 | Access or authentication failure | Correct credentials or grants first. |
| 1002 | The server cannot serve the statement now (ClickHouse HTTP 503 with `Retry-After`), a write whose outcome is unknown (HTTP 500), or, over HTTP, another unclassified server error | For 503 retry after `Retry-After`, or on another node. For an outcome-unknown write, check whether it took effect before resending a non-idempotent write. Otherwise inspect the message and server logs. |

## PostgreSQL SQLSTATE

The [PGwire handler](https://github.com/future-agi/trajectdb/blob/main/src/server/pgwire.rs) returns SQLSTATE strings. Read the accompanying message, especially for generic execution failures.

| SQLSTATE | Meaning | Retry decision |
| --- | --- | --- |
| `08P01`, `0A000` | Protocol violation or unsupported feature | Fix the driver request or use a supported operation. |
| `22P02`, `42000` | Invalid text representation or general SQL failure | Correct the input or statement. |
| `25006` | Read-only replica or transaction | Choose a writable target or transaction for an authorized write. |
| `25P02` | Transaction is in a failed state | Roll back before retrying a corrected transaction. |
| `28P01`, `42501` | Bad password or insufficient privilege | Check [login mode](../interfaces/pgwire-and-flight-sql.md#credentials-by-subcommand) and grants. |
| `40003` | Statement completion unknown: a write that may already have been applied, for example a Multi-Raft write whose earlier attempt may have committed | Check whether the write took effect before resending a non-idempotent write. |
| `42804` | A value of the wrong type for an `Array`, `Tuple` or `Map` column | Correct the value. The same statement fails again until then. |
| `53100` | Disk full or disk quota exhausted | Free space on the named volume, then retry. The same write fails again until then. |
| `53200` | Memory budget or deadline | Reduce query scope or revisit the budget. |
| `55000` | The write needs a master key: the database key ring is vault-only, so span ingest and other writes to the main write-ahead log are disabled | Configure a master key, for example with a TDE upgrade, then retry. The same write fails until then. |
| `57014`, `57P01` | Cancellation or shutdown | Honor cancellation. For shutdown reconnect with backoff, checking pending writes. |
| `57P03` | This node cannot serve the statement now, for example a `SIMILAR_TO` ranking that cannot read a candidate's stored text (instead of returning fewer rows), or a node that is not accepting writes until it recovers | Retry after a delay, or on another node. REST returns 503 with `Retry-After` for the same condition. |
| `58030` | A read or write did not complete: a local I/O error, or an object store or peer that kept failing after the server's own retries | Inspect the message and server logs before retrying, as for REST 500. An object store or peer failure (REST 502) can be retried with backoff once the store is reachable. A local I/O error needs operator attention first. |
| `XX000` | Internal error | Do not retry. Report the message and server logs. |
| `XX001` | Stored data failed an integrity check. The server log names the affected span for a `SIMILAR_TO` ranking | Do not retry. Inspect the server log and restore the affected data from a backup or replica. |

## gRPC

The [gRPC mapper](https://github.com/future-agi/trajectdb/blob/main/src/server/grpc.rs) uses INVALID_ARGUMENT for otherwise unclassified database errors. See [the status table](../interfaces/pgwire-and-flight-sql.md#grpc-status-code-reference).

| Status | Retry decision |
| --- | --- |
| 0 OK | For OTLP inspect `partial_success`. Avoid replay of accepted spans. |
| 1 CANCELLED | Respect cancellation. |
| 3 INVALID_ARGUMENT, 5 NOT_FOUND, 12 UNIMPLEMENTED | Verify the payload, target and method before retrying. |
| 4 DEADLINE_EXCEEDED | Reduce work and check whether the operation finished. |
| 7 PERMISSION_DENIED, 16 UNAUTHENTICATED | Fix grants or metadata first. |
| 8 RESOURCE_EXHAUSTED | Reduce the batch or query. Back off for temporary contention. |
| 10 ABORTED | Replan against a fresh snapshot and retry the logical operation if safe. |
| 13 INTERNAL | Inspect the diagnostic and logs before retrying. |
| 14 UNAVAILABLE | Reconnect with backoff for temporary failures. |

## MCP

The [JSON-RPC handler](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs) returns many errors inside HTTP 200. Check `error` first and then `result.isError`. On the [`2026-07-28` path](mcp.md#protocol-versions), `-32020` and `-32022` use HTTP 400 and an unknown method uses HTTP 404.

| JSON-RPC result | Retry decision |
| --- | --- |
| `-32700` | Fix JSON or UTF-8 encoding. |
| `-32601` | Check the method and refresh [tools/list](mcp.md#tool-catalogue). |
| `-32003` | A write targets a read-only replica. Check the destination and intended operation. |
| `-32020` | `HeaderMismatch`. Send `MCP-Protocol-Version`, `Mcp-Method` and, for `tools/call`, `Mcp-Name` with values equal to the body. |
| `-32022` | `UnsupportedProtocolVersion`. Retry with a version from `error.data.supported`. |
| `result.isError` true | Read `result.content` and resolve the tool-specific cause. Retry only transient, safe operations. |

## Limits

This table covers common client-visible outcomes. Different endpoints may map the same internal error to different codes.

## Not supported

There is no universal retry flag across the wire protocols. A successful HTTP transport status does not establish MCP tool success.
