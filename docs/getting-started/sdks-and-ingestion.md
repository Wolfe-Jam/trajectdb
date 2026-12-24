# SDKs & Ingestion Pipelines

TrajectDB ships **zero-dependency** SDKs for **Python**, **TypeScript/Node.js**, and **Go** — plus native wire compatibility for **OpenTelemetry (OTLP)**, **OpenInference**, **ClickHouse HTTP**, **LiveKit voice agents**, **LeRobot v3 robotics**, and **Multimodal Blobs**.

Every SDK automatically provides:

- Persistent HTTP/1.1 Keep-Alive connection pooling
- TLS 1.3 custom CA & mTLS client-certificate support
- `Authorization: Bearer <api_key>` authentication
- Automatic exponential backoff + jitter retries (default `3` retries, `200 ms` base, `10 s` cap) honoring both delta-seconds and RFC 7231 HTTP-date `Retry-After` headers on `429`/`502`/`503`/`504`, plus `409 Conflict` with `Retry-After` for in-flight `Idempotency-Key` conflicts
- Per-request `Idempotency-Key` headers on server-deduplicated mutating `POST` writes, raising a distinct `AmbiguousWriteError` (with the `idempotency_key` attached) if retries are exhausted on an in-flight `409` or after a post-send transport failure whose outcome is unknown
- Separate `dropped_spans` (queue full / closed) and `failed_spans` (export error) counters, `on_drop` / `on_export_error` callbacks, forwarded `max_queue_size`, and bounded `BatchSpanProcessor` shutdown/close

The [Python](https://github.com/future-agi/trajectdb/blob/main/sdk/python/trajectdb.py), [TypeScript](https://github.com/future-agi/trajectdb/blob/main/sdk/typescript/trajectdb.ts) and [Go](https://github.com/future-agi/trajectdb/blob/main/sdk/go/trajectdb.go) sources implement these features. Server-side [retry receipts](../interfaces/http-rest-api.md#replay-limits) are stored **in memory only** (`16,384` entries, `600 s` completed-receipt TTL, `60 s` pending-write window) and are **process-local / not replicated** (hosted by the standalone server on single-node deployments, and term-scoped on the shard leader's proposer path in Multi-Raft clusters): a process restart, shard-leader failover, or cache eviction clears receipts, so any later retry with the same key can execute again. Reconcile `AmbiguousWriteError` outcomes or use stable record IDs before replaying across restarts or failovers.

Run examples from a fresh repository checkout with [authentication enabled](quickstart.md#enable-authentication). Set `TRAJECTDB_API_KEY` to an ingestion key. Commands labeled Admin use a **separate** `TRAJECTDB_ADMIN_KEY`. All plaintext examples use loopback. Use TLS for remote connections.

## Flushing

`batch_processor.flush()` drains the Python client's local queue. The SDK server-flush methods send `POST /api/v1/admin/flush`, which requires **Admin** and returns HTTP 403 for ingestion keys. Normal writers can query acknowledged records without issuing a server flush.

---

## 1. Python SDK (Python 3.9+, Zero Dependencies) {#python-sdk}

Source: `sdk/python/trajectdb.py` (installable from `sdk/python/` via `pip install -e sdk/python` in a virtual environment).

For the source checkout, run `export PYTHONPATH="$PWD/sdk/python"` before the Python examples. Alternatively, install `python3 -m pip install -e sdk/python` in a virtual environment.

`span()` takes an `attributes` mapping. In the example, `attributes->'user_id'` reads the nested value. To populate the built-in columns instead, assign `root["user_id"]` and `root["conversation_id"]` inside the context or send top-level fields in `ingest_spans`. `input_messages` is copied when the `with` block starts. To record later messages, assign `root["input_messages"]` inside the block.

<!-- test -->
```python
import os
import time
from trajectdb import TrajectClient, new_trace_id, new_span_id

with TrajectClient(
    base_url="http://127.0.0.1:4318",
    api_key=os.environ["TRAJECTDB_API_KEY"],
    batch_export=True,     # Async BatchSpanProcessor background exporter
    batch_size=256,
    batch_flush_secs=2.0,
) as client:
    # 1. Context-managed tracing (propagates trace_id / parent_span_id / step via contextvars)
    with client.span(
        "resolve_customer_issue",
        agent_name="billing-agent",
        kind="AGENT",
        attributes={"user_id": "user_8821", "conversation_id": "conv_501"},
    ) as root:
        with client.span(
            "llm_reasoning",
            kind="LLM",
            model="claude-sonnet-4",
            attributes={"project_id": "acme_prod", "customer.tier": "enterprise_vip"},
        ):
            pass

    # 2. High-throughput batch ingestion (up to 10,000 spans / HTTP request)
    tid = new_trace_id()
    now = time.time_ns()
    client.ingest_spans([
        {
            "trace_id": tid,
            "span_id": new_span_id(),
            "project_id": "acme_prod",
            "user_id": "user_8821",
            "name": "tool_sql_lookup",
            "kind": "TOOL",
            "tool_name": "postgres_query",
            "start_ns": now,
            "end_ns": now + 45_000_000,
            "status": "OK",
            "attributes": {"rows_returned": 18, "cache_hit": True},
        }
    ])

    # 3. Flush background exporter & query via SQL, Arrow IPC, or Zstd Parquet v2
    if client.batch_processor:
        client.batch_processor.flush()

    res = client.query(
        "SELECT kind, COUNT(*) AS n, P95(duration_ms) AS p95_ms "
        "FROM spans GROUP BY kind ORDER BY n DESC"
    )
    print(res["rows"])

    # PyArrow stream reader (requires optional `pyarrow`)
    # reader = client.query_arrow("SELECT trace_id, model, cost_usd FROM spans LIMIT 1000")

    # Direct Zstd Parquet v2 export to disk
    client.export_parquet(
        "SELECT trace_id, name, duration_ms, cost_usd FROM spans",
        out_path="trajectdb_export.parquet",
    )
```

---

## 2. TypeScript / Node.js 20+ SDK (Zero Dependencies) {#typescript-sdk}

Source: `sdk/typescript/trajectdb.ts`.

To run the source example, save it as `client.mts` at the repository root and run `node --experimental-strip-types client.mts`. Use [Node.js 22.6 or newer](https://nodejs.org/en/blog/release/v22.6.0) for this command. The [package manifest](https://github.com/future-agi/trajectdb/blob/main/sdk/typescript/package.json) supports older runtimes through the compiled JavaScript in `sdk/typescript/dist/`.

To use the package from your own project instead, run `npm install <checkout>/sdk/typescript` there, where `<checkout>` is the path to this repository (see [Release artifacts and SDKs](access.md#typescript-and-nodejs)), then use `from "@future-agi/trajectdb"` for the import. The example below imports the local source directly.

<!-- test -->
```typescript
import { TrajectClient, newTraceId, newSpanId } from "./sdk/typescript/trajectdb.ts";

const client = new TrajectClient({
  baseUrl: "http://127.0.0.1:4318",
  apiKey: process.env.TRAJECTDB_API_KEY,
  timeoutMs: 30_000,
  maxRetries: 3,
});

const traceId = newTraceId();

// Batch ingest spans with arbitrary nested customer attributes
await client.ingestSpans([
  {
    trace_id: traceId,
    span_id: newSpanId(),
    user_id: "user_ts_101",
    session_id: "sess_900",
    agent_name: "code-reviewer",
    name: "review_pr_diff",
    kind: "LLM",
    model: "gpt-4.1",
    status: "OK",
    input_tokens: 4200,
    output_tokens: 610,
    cost_usd: 0.0185,
    attributes: {
      project_id: "eng_platform",
      "repo.name": "trajectdb",
      "pr.files_changed": 12,
    },
  },
]);

// Run analytical SQL
const result = await client.query(
  "SELECT model, COUNT(*) AS calls, SUM(cost_usd) AS spend FROM spans GROUP BY model"
);
console.log(result.rows);

// Stream Arrow IPC bytes or write Zstd Parquet v2 directly
const arrowBuf = await client.queryArrowIpc("SELECT trace_id, model, cost_usd FROM spans");
await client.exportParquet("SELECT trace_id, model, cost_usd FROM spans", "spans.parquet");

// Invoke built-in MCP tools directly
const mcpStats = await client.mcpCall("trajectdb_mcp_tool_analytics", { min_calls: 1, limit: 10 });
const resultFlags = mcpStats.result as { isError?: boolean } | undefined;
if (mcpStats.error || resultFlags?.isError) throw new Error(JSON.stringify(mcpStats));
console.log(mcpStats);

client.close();
```

**64-bit integers and nanosecond timestamps:** `TrajectClient` decodes all JSON and SSE responses through `parseJsonLossless` and encodes request bodies through `stringifyJsonLossless`. Integers outside JavaScript's IEEE-754 safe range (`±9,007,199,254,740,991`) — including nanosecond timestamps, `UInt64` counters, and 64-bit snapshot/sequence IDs — are returned as exact `bigint` values across `query()`, `openEmbedded()`, and all typed read helpers (`querySpatial4d`, `queryRollupView`, `queryExternalLake`, `sliceVideo`, `alertHistory`, `streamAlerts`, `mcpCall`, etc.). `openEmbedded().query()` preserves positional array rows matching the CLI `--format json` output. Pass `bigint` or decimal integer strings for exact 64-bit precision on fields such as `start_ns`/`end_ns`, `t_start_ns`/`t_end_ns`, `frame_timestamps_ns`, and `snapshot_id`; finite JS `number` values remain accepted for compatibility with earlier releases, though values outside `±9,007,199,254,740,991` lose precision in IEEE-754 before serialization (only non-finite numbers and non-integer strings throw `RangeError`).

---

## 3. Go SDK (Zero Dependencies) {#go-sdk}

Source: `sdk/go/trajectdb.go`.

Use [Go 1.22 or newer](https://github.com/future-agi/trajectdb/blob/main/sdk/go/go.mod). Save the source below as `client.go` at the repository root. In a fresh checkout without a root Go module, run the following commands to resolve the local SDK. Run `go run client.go` after setup.

<!-- test -->
```bash
go mod init example.org/trajectdb-client
go mod edit -require=github.com/future-agi/trajectdb/sdk/go@v0.0.0
go mod edit -replace=github.com/future-agi/trajectdb/sdk/go=./sdk/go
```

<!-- test -->
```go
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	tdb "github.com/future-agi/trajectdb/sdk/go"
)

func main() {
	client, err := tdb.NewClient(tdb.ClientConfig{
		BaseURL:    "http://127.0.0.1:4318",
		APIKey:     os.Getenv("TRAJECTDB_API_KEY"),
		Timeout:    30 * time.Second,
		MaxRetries: 3,
	})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	ctx := context.Background()
	now := time.Now().UnixNano()
	traceID := tdb.NewTraceID()

	_, err = client.IngestSpans(ctx, []map[string]any{
		{
			"trace_id":      traceID,
			"span_id":       tdb.NewSpanID(),
			"agent_name":    "go-orchestrator",
			"name":          "call_search_tool",
			"kind":          "TOOL",
			"tool_name":     "vector_lookup",
			"start_ns":      now,
			"end_ns":        now + int64(24*time.Millisecond),
			"status":        "OK",
			"input_tokens":  350,
			"output_tokens": 90,
			"attributes": map[string]any{
				"project_id": "search_prod",
				"region":     "us-west-2",
			},
		},
	})
	if err != nil {
		log.Fatal(err)
	}

	qr, err := client.Query(ctx, "SELECT agent_name, COUNT(*) AS n, P95(duration_ms) AS p95 FROM spans GROUP BY agent_name")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("rows=%d elapsed=%.2fms data=%v\n", qr.RowCount, qr.Elapsed, qr.Rows)
}
```

**64-bit integers and retry opt-out:** The Go SDK decodes JSON responses with `json.Decoder.UseNumber()`, so numeric values inside `QueryResponse.Rows` and `map[string]any` helper responses arrive as `json.Number` (preserving exact 64-bit `Int64`/`UInt64` and nanosecond timestamps via `.Int64()` / `strconv.ParseUint(..., 10, 64)` instead of rounding through `float64`). Leaving `MaxRetries: 0` uses the default of `3` retries; set `DisableRetries: true` (or `MaxRetries: -1`) to disable automatic retries explicitly.

---

## 4. OpenTelemetry & OpenInference (`gen_ai.*`, `mcp.*`, `fi.*`)

TrajectDB implements native **OTLP/gRPC** (`:4317`, zero-dependency HTTP/2 + HPACK + Protobuf) and **OTLP/HTTP** (`:4318/v1/traces`, JSON and Protobuf) with automatic semantic promotion.

Enable the gRPC listener explicitly with `--grpc-bind 127.0.0.1:4317` on `trajectdb serve`. HTTP `/v1/traces` is available on the main listener. Install `opentelemetry-sdk` and `opentelemetry-exporter-otlp-proto-grpc` in the Python environment. Use a write key.

<!-- illustrative -->
```python
import os
import grpc
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor

provider = TracerProvider(resource=Resource.create({
    "service.name": "research-agent",
    "project_id": "frontier_lab",
}))
provider.add_span_processor(
    BatchSpanProcessor(OTLPSpanExporter(
        endpoint="127.0.0.1:4317",
        insecure=True,
        headers={"authorization": "Bearer " + os.environ["TRAJECTDB_API_KEY"]},
        compression=grpc.Compression.Gzip,
    ))
)
trace.set_tracer_provider(provider)
tracer = trace.get_tracer("research-agent")

with tracer.start_as_current_span("synthesize_answer") as span:
    span.set_attribute("gen_ai.operation.name", "chat")
    span.set_attribute("gen_ai.provider.name", "anthropic")
    span.set_attribute("gen_ai.request.model", "claude-sonnet-4")
    span.set_attribute("gen_ai.usage.input_tokens", 2400)
    span.set_attribute("gen_ai.usage.cache_read.input_tokens", 1900)
    span.set_attribute("gen_ai.usage.output_tokens", 510)
    span.set_attribute("fi.span.kind", "LLM")
    span.set_attribute("user.id", "researcher_07")

provider.shutdown()
```

All `gen_ai.*`, `mcp.*`, `fi.*`, `llm.*`, `tool.*`, `lerobot.*`, and custom customer attributes are automatically promoted or shredded into typed `SA02` subcolumns. See [OTLP Compatibility](../OTLP_COMPATIBILITY.md) for the complete mapping table.

---

## 5. ClickHouse Native TCP (`:9000`), `clickhouse-client` & HTTP (`:4318`) Drop-In Migration {#clickhouse-clients}

Existing pipelines using **`clickhouse_driver`** (Native TCP `:9000` with LZ4+CityHash128 & TLS 1.3), **`clickhouse-client`**, **`clickhouse-connect`**, Vector, FluentBit, or custom HTTP writers can point directly at TrajectDB.

Start `serve` with `--clickhouse-tcp-port 9000` for native clients. Install `clickhouse-driver[lz4]` for this Python example. TCP bulk inserts end the query at `VALUES` or `FORMAT <name>` (for example `FORMAT JSONEachRow` or `FORMAT CSV`) and send the rows as binary blocks; `clickhouse-client` converts an input file to blocks itself.

<!-- illustrative -->
```python
import os
from clickhouse_driver import Client

client = Client(host="127.0.0.1", port=9000, user="ingestor",
                password=os.environ["TRAJECTDB_API_KEY"], compression="lz4")
client.execute(
    "INSERT INTO spans (trace_id, span_id, name, model) VALUES",
    [("550e8400e29b41d4a716446655440000", "01a23456789abcde", "chat", "demo")],
)
print(client.execute("SELECT model, COUNT(*) FROM spans GROUP BY model"))
client.disconnect()
```

For HTTP, upload `JSONEachRow` or standalone `Native`. The other [output formats](../interfaces/http-rest-api.md#select-output-formats) are for queries.

<!-- test -->
```bash
printf '%s\n' '{"trace_id":"10000000000000000000000000000001","span_id":"1234567890abcdef","name":"http_upload"}' > spans_export.ndjson
curl -fsS -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  "http://127.0.0.1:4318/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow" \
  --data-binary @spans_export.ndjson
curl -fsS -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  "http://127.0.0.1:4318/?default_format=JSONEachRow" \
  --data-binary "SELECT model, count() AS calls FROM spans GROUP BY model"
```

The same paths work with the official CLI, the `observations` compatibility alias and ClickHouse-style analytics:

<!-- illustrative -->
```bash
# Official ClickHouse CLI against TrajectDB Native TCP (:9000)
clickhouse-client --host 127.0.0.1 --port 9000 \
  --query "SELECT database, name, engine FROM system.tables ORDER BY name"

# Stream JSONEachRow over ClickHouse HTTP (:4318) into spans / observations / scores / custom tables
cat spans_export.ndjson | curl -s \
  -H 'Authorization: Bearer <api-key>' \
  "http://127.0.0.1:4318/?query=INSERT%20INTO%20observations%20FORMAT%20JSONEachRow" \
  --data-binary @-

# Execute ClickHouse-style analytics with JSON / JSONCompact (true typed 0-row meta) / JSONEachRow / CSV / TSV
curl -s -X POST "http://127.0.0.1:4318/?default_format=JSONEachRow" \
  -H 'Authorization: Bearer <api-key>' \
  --data-binary "SELECT toStartOfInterval(start_ns, INTERVAL 1 HOUR) AS hr, model, uniq(user_id) AS dau, countIf(status = 'ERROR') AS errs FROM observations GROUP BY hr, model ORDER BY hr DESC LIMIT 20"
```

See the [ClickHouse Native TCP Guide](../interfaces/clickhouse-native-tcp.md), [HTTP & REST API Reference](../interfaces/http-rest-api.md), and [ClickHouse Migration Guide](../MIGRATION_CLICKHOUSE.md) for TLS 1.3, incremental MVs, dictionaries, `ReplacingMergeTree` custom tables, and dual-write cutover steps.

---

## 5b. Zero-Server Embedded Mode ("SQLite / DuckDB for AI Agents" — `.tdb` & `:memory:`) {#embedded-mode}

Run TrajectDB alongside your Python, Node/TypeScript, or C/C++ code with **zero server daemon** using portable BLAKE3-verified Zstd-LDM `.tdb` single files or `:memory:` ephemeral databases.

Python and C/C++ use the native library in-process. Node/TypeScript runs the matching `trajectdb` CLI locally (on `PATH` or set `TRAJECTDB_BIN`). Neither requires a server.

Only one handle can open a `.tdb` file at a time, even for queries. A second open or a standalone `trajectdb pack` to that file fails while the handle is open. `save()` publishes a snapshot without releasing the lock. A successful `close()` packs the final snapshot and releases it. If publishing unsaved Node data fails, the error identifies the retained working directory. The handle keeps its lock so you can fix the underlying error and retry `close()`.

The lock lives on a sidecar file next to the bundle (for example, `.agent_runs.tdb.lock`), which stays in place. Leave this file in place. On Linux and macOS the handle holds `flock` on it. On Windows the native library holds `LockFileEx` on the same sidecar, and Node on Windows keeps a `trajectdb embedded-session` child process that holds it and releases it and exits on `close()` or when the Node process exits. The OS releases the lock when the last descriptor or handle closes, including on process exit or a crash. Both native and matching Node clients stage a sibling `.<stem>.tdb.work.ready-v1.<16 hex digits>` workspace next to the bundle so acknowledged writes are recovered and repacked on the next open after a crash, even without an explicit `save()`. Preserve any unverified legacy workspace for [separate inspection](embedded.md#choose-a-storage-path). Older native clients, and builds for targets that are neither Unix nor Windows, use an exclusive marker file instead, which can remain after a crash. Upgrade the CLI and SDKs together and close older handles before switching versions.

Workspace recovery follows fixed rules. Before an open unpacks the bundle, it removes this release's private staging directories (`.<stem>.tdb.tmp.session-v1.<16 hex digits>`), which hold incomplete extractions or retired snapshots. If more than one `.<stem>.tdb.work.*` directory exists, the open fails and lists all of them. A single empty one is removed when the bundle exists. A single `.<stem>.tdb.work.ready-v1.<16 hex digits>` workspace is replayed, packed into the bundle and removed. Any other single workspace, such as `.<stem>.tdb.work.<pid>.<seq>` from an older native release, is not recovered: every open fails with `unverified .tdb workspace` and names the directory, because it can hold a partial unpack as well as unsaved writes. The bundle and the directory are left unchanged. Move the directory out of the bundle's folder and inspect it separately, then reopen. `trajectdb embedded-recover` [reports, adopts after verification, or sets aside](embedded.md#choose-a-storage-path) such a directory without deleting it.

Python embedding uses a native shared library via ctypes. Installing the Python module alone does not provide that library. Build the [library target](https://github.com/future-agi/trajectdb/blob/main/Cargo.toml) and point [the loader](https://github.com/future-agi/trajectdb/blob/main/sdk/python/trajectdb.py) to it. This Linux example assumes the default Cargo target directory. Use `libtrajectdb.dylib` on macOS.

<!-- illustrative -->
```bash
cargo build --locked --release --lib
export TRAJECTDB_LIB_PATH="$PWD/target/release/libtrajectdb.so"
export PYTHONPATH="$PWD/sdk/python"
```

<!-- illustrative -->
```python
import trajectdb

# Single portable .tdb file (or ":memory:" for ephemeral local agent runs)
with trajectdb.open("./agent_runs.tdb") as db:
    db.ingest_spans([
        {"trace_id": "0" * 31 + "1", "span_id": "0" * 15 + "1", "name": "plan_step", "kind": "LLM",
         "model": "claude-opus-4", "cost_usd": 0.012, "output_text": "fetchUserProfile HTTP 429"}
    ])
    rows = db.query(
        "SELECT model, COUNT(*) AS n, SUMKAHAN(cost_usd) AS cost "
        "FROM spans WHERE PHRASE_SEARCH(output_text, 'fetchUserProfile') GROUP BY model"
    )
    # Optional embedded .tivf RaBitQ vector index with zero-leak ACORN tenant isolation
    db.build_ivf_index([
        {"trace_id": "0" * 31 + "1", "span_id": "0" * 15 + "1", "tenant_id": "acme", "vector": [0.9, 0.1, 0.0, 0.0]}
    ], dim=4)
    hits = db.vector_search([1.0, 0.0, 0.0, 0.0], k=5, tenant_id="acme")
    db.save()  # Atomic BLAKE3-verified Zstd-LDM .tdb bundle write
```

The Node wrapper starts the CLI as a subprocess. Put `trajectdb` on `PATH` or set `TRAJECTDB_BIN` to the binary path. Use the same local source command as in [TypeScript SDK](#typescript-sdk).

<!-- test -->
```typescript
import { openEmbedded } from "./sdk/typescript/trajectdb.ts";

const db = openEmbedded("./node_runs.tdb"); // or ":memory:"
db.ingestSpans([
  { trace_id: "000000000000000000000000000000a1", span_id: "0011223344556677", name: "tool_step", kind: "TOOL", model: "gpt-4o", cost_usd: 0.004 }
]);
const res = db.query("SELECT model, COUNT(*) AS n FROM spans GROUP BY model");
db.close(); // Packs .tdb atomically
```

For C, C++, Go (cgo), or Rust FFI embedding, link against `libtrajectdb.{so,dylib,dll}` with [`include/trajectdb.h`](https://github.com/future-agi/trajectdb/blob/main/include/trajectdb.h) (`trajectdb_open`, `trajectdb_ingest_spans_json`, `trajectdb_query_json`, `trajectdb_build_ivf_json`, `trajectdb_vector_search_json`, `trajectdb_save`, `trajectdb_close`).

---

## 6. LiveKit Voice Agents (`voice_sessions` & `voice_turns`)

Capture full real-time conversational voice waterfalls (`VAD/EOU → STT → LLM TTFT → TTS TTFB → Voice-to-Voice`), barge-in events, unspoken-tail truncation, word timestamps, and WebRTC QoS:

<!-- test -->
```bash
# 1. Register the LiveKit room / voice session
curl -fsS -X POST http://127.0.0.1:4318/api/v1/voice/sessions \
  -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{
    "session_id": "lk_room_9941",
    "trace_id": "11112222333344445555666677778888",
    "user_id": "caller_319",
    "transport": "livekit",
    "direction": "interactive",
    "pipeline_arch": "CASCADED",
    "codec": "opus",
    "sample_rate_hz": 16000,
    "stt_provider": "deepgram-nova-3",
    "llm_model": "gpt-4.1-mini",
    "tts_provider": "cartesia-sonic",
    "packet_loss_pct": 0.4,
    "jitter_ms": 11.2,
    "rtt_ms": 48.0,
    "mos_score": 4.35
  }'

# 2. Log each conversational turn with latency waterfall & barge-in metrics
curl -fsS -X POST http://127.0.0.1:4318/api/v1/voice/turns \
  -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{
    "turn_id": "turn_001",
    "session_id": "lk_room_9941",
    "trace_id": "11112222333344445555666677778888",
    "user_id": "caller_319",
    "turn_index": 1,
    "speaker": "AGENT",
    "vad_eou_ms": 185.0,
    "stt_latency_ms": 112.0,
    "llm_ttft_ms": 210.0,
    "tts_ttfb_ms": 94.0,
    "v2v_latency_ms": 601.0,
    "interrupted": true,
    "false_interruption": false,
    "overlap_ms": 140,
    "unspoken_tail_chars": 88,
    "spoken_text": "Sure, I can cancel that order right away—",
    "generated_text": "Sure, I can cancel that order right away—would you like a refund to your original card?",
    "words": [
      {"word": "Sure,", "start_ms": 0, "end_ms": 240, "confidence": 0.99},
      {"word": "cancel", "start_ms": 420, "end_ms": 710, "confidence": 0.98}
    ]
  }'
```

---

## 7. LeRobot v3 Robotics Frames (`sensor_frames` + Columnar `spans`)

Ingest structured 7-DoF kinematics and VLA action chunks into the native `sensor_frames` table (for `EXPORT LEROBOT`) and/or batch-ingest high-frequency telemetry into columnar `spans`:

<!-- test -->
```bash
curl -fsS -X POST http://127.0.0.1:4318/api/v1/robotics/frames \
  -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{
    "frame_id": "droid_ep42_0001",
    "embodiment_id": "franka_panda_droid",
    "episode_id": "droid_ep_42",
    "trace_id": "99887766554433221100ffeeddccbbaa",
    "step_index": 1,
    "control_hz": 15.0,
    "joint_positions": [0.12, -0.45, 0.03, -2.11, 0.08, 1.67, 0.78],
    "joint_velocities": [0.01, -0.02, 0.0, 0.04, 0.0, -0.01, 0.0],
    "ee_pose": [0.42, -0.11, 0.31, 0.0, 1.0, 0.0, 0.0],
    "action_chunk": [0.43, -0.10, 0.30, 0.0, 1.0, 0.0, 0.0, 0.0],
    "task_instruction": "Place the red mug on the windowsill",
    "vla_latency_ms": 28.4,
    "safety_interlock_triggered": false,
    "battery_pct": 94.5,
    "thermal_c": 39.2,
    "reward": 0.0,
    "is_terminal": false,
    "attributes": {"building": "PennPAL lab", "gripper_pos": 0.02}
  }'
```

Export the complete episode in LeRobot v3 / RLDS JSON bundle format. **Admin only:** retrieve the bundle with a separate admin key.

<!-- test -->
```bash
curl -fsS -H "Authorization: Bearer $TRAJECTDB_ADMIN_KEY" http://127.0.0.1:4318/api/v1/robotics/episodes/droid_ep_42/lerobot
```

See [Robotics, Voice & Multimodal Agents](../guides/robotics-and-multimodal.md) for full LeRobot v3 + DROID patterns.

---

## 8. Multimodal Blobs, Lossless Raw Images & Computer-Use Actions

TrajectDB provides **three complementary multimodal APIs** — all RBAC-enforced, `Idempotency-Key`-deduped (process-local retry receipts), and backed by the BLAKE3 Merkle-DAG + adaptive lossless compression engine (`TRAJECTDB_COMPRESSION_PROFILE=fast|balanced|max_ratio`; `balanced` and `max_ratio` can use C `libzstd` through `zstd-sys`):

### A. FastCDC Deduplicated Blobs (`POST /api/v1/blobs` & `GET /api/v1/blobs/{hash}[?raw=1]`)

Store arbitrary binary files (PDFs, PNG/JPEG images, audio clips, LiDAR point clouds, checkpoints up to **32 MiB** decoded upload / **64 MiB** read cap; see [FastCDC upload and read limits](../interfaces/http-rest-api.md#limits)). TrajectDB splits files into shift-invariant **`FM01` FastCDC chunks** (`4 KiB`–`64 KiB`), skips pointless re-compression on already-compressed media via magic-byte passthrough, and deduplicates shared chunks across trajectories:

<!-- test -->
```bash
printf 'example document\n' > document.txt
BLOB_B64=$(base64 < document.txt | tr -d '\n')
HASH=$(curl -fsS http://127.0.0.1:4318/api/v1/blobs \
  -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  -H 'Content-Type: application/json' \
  -d "{\"data_b64\": \"$BLOB_B64\"}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["blob_hash"])')
curl -fsS -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  "http://127.0.0.1:4318/api/v1/blobs/$HASH?raw=1" -o restored.txt
cmp document.txt restored.txt
```

The same flow for a binary document, with an illustrative response:

<!-- illustrative -->
```bash
BLOB_B64=$(base64 < document.pdf | tr -d '\n')
curl -s -X POST http://127.0.0.1:4318/api/v1/blobs \
  -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: blob-upload-001' \
  -d "{\"data_b64\": \"${BLOB_B64}\"}"
# -> {"blob_hash":"...","chunk_count":8,"compression_ratio":1.0,"deduped_chunks":0,"media_format":"pdf","raw_bytes":131072,"stored_bytes":131072}

# Download JSON (default) or raw binary bytes (?raw=1)
curl -s -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  "http://127.0.0.1:4318/api/v1/blobs/<blob_hash>?raw=1" -o restored.pdf
```

### B. Bit-Exact Lossless Raw Images & Temporal Frame Deltas (`POST /api/v1/media/image`)

Store raw camera frames, `gray16` depth maps, or browser screenshots (`gray8` | `gray16` | `rgb8` | `rgba8`, up to `16 MP` / `32 MiB`) using **`TI01` (`YCoCg-R` for color, per-row PNG predictors and profile-dependent compression)** and optional **`FD01`/`TD01` temporal deltas** (passing `prev_frame_hash`, max chain depth `32`):

<!-- test -->
```bash
HASH=$(curl -fsS http://127.0.0.1:4318/api/v1/media/image \
  -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"width":1,"height":1,"pixel_format":"rgba8","pixels_b64":"/wAA/w=="}' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["media_hash"])')
curl -fsS -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  "http://127.0.0.1:4318/api/v1/media/image/$HASH" \
  | python3 -c 'import json,sys; assert json.load(sys.stdin)["pixels_b64"] == "/wAA/w=="'
```

For a real camera frame or screenshot, upload the raw pixel buffer:

<!-- illustrative -->
```bash
PIXELS_B64=$(base64 < frame_256x256.rgba | tr -d '\n')
curl -s -X POST http://127.0.0.1:4318/api/v1/media/image \
  -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: img-frame-001' \
  -d "{
    \"width\": 256,
    \"height\": 256,
    \"pixel_format\": \"rgba8\",
    \"pixels_b64\": \"${PIXELS_B64}\"
  }"

# Retrieve bit-exact reconstructed pixels (resolves FD01 delta chains automatically)
curl -s -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  "http://127.0.0.1:4318/api/v1/media/image/<media_hash>"
```

Uploading the 256×256 synthetic RGBA8 UI keyframe from `deploy/benchmarks/bench_lossless_codecs.py` against a fresh `balanced` server returns:

<!-- illustrative -->
```bash
# Partial response with the compression ratio rounded to two decimals
# -> {"codec":"ti01_lz4_fast","compression_ratio":11.16,"is_delta":false,"media_hash":"...","raw_bytes":262144,"stored_bytes":23496}
```

### C. Trace-Linked Media Assets (`POST /api/v1/media`) & Computer-Use Actions

Link screenshots or audio clips directly to a `trace_id` with full-text/HNSW searchable `transcript` metadata, and log GUI actions:

<!-- test -->
```bash
B64='iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII='
curl -fsS -X POST http://127.0.0.1:4318/api/v1/media \
  -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  -H 'Content-Type: application/json' \
  -d "{
    \"trace_id\": \"aabbccddeeff00112233445566778899\",
    \"modality\": \"SCREENSHOT\",
    \"mime_type\": \"image/png\",
    \"transcript\": \"Checkout button disabled due to expired coupon\",
    \"data_base64\": \"${B64}\"
  }"

# Log a computer-use UI action linked to the trace
curl -fsS -X POST http://127.0.0.1:4318/api/v1/computer-use \
  -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{
    "trace_id": "aabbccddeeff00112233445566778899",
    "step_index": 4,
    "action_type": "click",
    "x": 640,
    "y": 412,
    "target_element": "button#submit-order"
  }'

# Admin only. Inspect server statistics.
curl -fsS -H "Authorization: Bearer $TRAJECTDB_ADMIN_KEY" http://127.0.0.1:4318/api/v1/stats
```

In Python, `client.upload_media(...)` and `client.download_media(blob_hash)` handle Base64 encoding and binary retrieval automatically. All `/api/v1/blobs`, `/api/v1/media/image`, and `/api/v1/media` endpoints enforce **tenant-scoped ACLs (`media_acl.json`)** — preserving global FastCDC deduplication while blocking cross-tenant reads or delta chains with HTTP `403`. See [Universal Lossless Compression](../architecture/lossless-compression.md) and [Enterprise Security & Cryptography](../operations/enterprise-security.md).

---

## 9. Apache Arrow Flight SQL (`:4317` gRPC) & HTTP Arrow IPC {#arrow-flight-sql-and-http-arrow-ipc}

TrajectDB's native zero-dependency HTTP/2 gRPC listener (`--grpc-bind :4317`, `src/server/grpc.rs`) implements the standard **Apache Arrow Flight SQL** protocol alongside OTLP/gRPC and `grpc.health.v1.Health/Check`:

- **Standard `google.protobuf.Any`-Wrapped Flight SQL Commands:**
  - `CommandStatementQuery` (SQL execution returning HMAC-SHA256 role-bound `TFS1` opaque tickets)
  - `CommandGetCatalogs`, `CommandGetDbSchemas`, `CommandGetTables` (with `LIKE` filtering + optional IPC `table_schema`, fail-closed RBAC table scoping), `CommandGetTableTypes`, and `CommandGetSqlInfo` (spec-compliant `DenseUnion`)
- **Arrow IPC Streaming:** `DoGet` streams native `FlightData` (`data_header` + `data_body`) RecordBatches readable directly by **PyArrow (`pyarrow.flight`)**, **ADBC Flight SQL drivers**, **DuckDB**, **Polars**, **Spark**, and **JDBC/BI tools**.

Enable gRPC with `--grpc-bind 127.0.0.1:4317` for [Flight SQL](../interfaces/pgwire-and-flight-sql.md). The [server](https://github.com/future-agi/trajectdb/blob/main/src/server/grpc.rs) materializes SQL results. DoGet limits are 500,000 rows and 64 MiB of encoded response data. Partitions slice the result.

The Python SDK's `query_arrow` uses **HTTP** `/api/v1/flight/query`. It buffers the response and returns a PyArrow stream reader when PyArrow is installed, or IPC bytes otherwise. Install PyArrow before the next example.

<!-- illustrative -->
```python
import os
from trajectdb import TrajectClient

with TrajectClient("http://127.0.0.1:4318", api_key=os.environ["TRAJECTDB_API_KEY"]) as client:
    reader = client.query_arrow("SELECT model, COUNT(*) AS calls FROM spans GROUP BY model")
    print(reader.read_all().to_pylist())
```

---

## 10. BI Tools, PGwire Catalogs & Grafana Provisioning (`deploy/grafana/`)

Connect **Grafana**, **Apache Superset**, **JetBrains DataGrip**, **DBeaver**, or **Tableau** directly to TrajectDB's **PostgreSQL Wire v3.0** endpoint (`--pg-bind 127.0.0.1:5432`) with TLS 1.3 + RFC 7677 `SCRAM-SHA-256` authentication and RBAC-filtered `pg_catalog` / `information_schema` table discovery.

When writing TrajectDB SQL, use backticks for quoted identifiers. Double quotes may denote strings. Check generated BI queries.

Drop TrajectDB's ready-to-use Grafana provisioning files straight into `/etc/grafana/provisioning/`:

- **Datasource Provisioning:** `deploy/grafana/provisioning/datasources/trajectdb-pgwire.yaml` (auto-configures both `TrajectDB PGwire` on `:5432` and `TrajectDB Prometheus` on `:9090`)
- **Dashboard Provisioning:** `deploy/grafana/provisioning/dashboards/trajectdb.yaml`
- **20-Panel Production Dashboard:** `deploy/grafana/trajectdb-overview-dashboard.json` (live SQL panels over `spans`, `traces` and `scores` + Prometheus `/metrics` storage, cache, WAL, and bit-rot scrub panels)

<!-- test pg -->
```bash
# Local SCRAM example using the role configured for this key
PGPASSWORD="$TRAJECTDB_API_KEY" psql -X -v ON_ERROR_STOP=1 "host=127.0.0.1 port=5432 dbname=trajectdb user=ingestor sslmode=disable" \
  -c "SELECT table_schema, table_name FROM information_schema.tables ORDER BY table_name;"
```

## Limits

Check [HTTP limits](../interfaces/http-rest-api.md#limits) before batching spans and uploading media. Keep the server-side query result small enough to materialize.

## Not supported

Ordinary write keys cannot flush the server. Python embedding requires a native library, and the Node embedded wrapper requires a CLI executable.
