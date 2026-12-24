# DML Statements & Ingestion (INSERT, UPDATE, DELETE)

TrajectDB supports SQL `INSERT`, `UPDATE`, and `DELETE` across custom `.ctseg` tables, built-in AI telemetry tables (`spans`, `scores`), and dictionaries, alongside high-throughput ClickHouse `FORMAT JSONEachRow`, ClickHouse Native TCP binary `INSERT`, HTTP batch ingest, and OpenTelemetry OTLP ingestion. Every write path enforces RBAC `can_write` privileges, tenant Row-Level Security (RLS) policies and automatic incremental Materialized View updates. A persistent local writer adds CRC32C WAL durability; see [durability](../architecture/durability.md) for `--stateless-s3` sync and async modes.

Run the examples in order on a fresh local server. The examples use custom tables for analytics and separate [relational tables](statements-ddl.md#two-table-kinds) for `COPY FROM` and session transactions.

---

## `INSERT INTO ... VALUES`

Insert one or more rows into user-defined `.ctseg` custom tables, inline dictionaries, or relational tables using standard SQL syntax.

### Syntax

<!-- illustrative -->
```text
INSERT INTO [ <db>. ]<table_name> [ ( col1, col2, ... ) ]
VALUES
    ( expr1, expr2, ... ),
    ( expr1, expr2, ... );
```

SQL inserts require `VALUES`. **`INSERT ... SELECT` is unsupported.** To backfill a table, retrieve the projected rows over ClickHouse HTTP and send them back as `JSONEachRow`. Validate the result before discarding the source.

- When the column list is omitted, values map positionally to the table's declared columns (or primary keys followed by attributes for dictionaries).
- Omitted columns receive their declared `DEFAULT` literal or dynamic expression (`now64(6)`, `generateUUIDv4()`).
- Values are automatically coerced to the target column's ClickHouse type (`Int8..128`, `UInt8..128`, `Float32/64`, `Decimal`, `Bool`, `DateTime64`, `UUID`, `JSON`, `Dynamic`, `Array`, `Map`, etc.). Review [custom-table coercion](../reference/data-types.md) before loading data. The row loader can accept text outside a declared enum or IP type.
- Every inserted row is validated against active tenant RLS policies before being persisted; cross-tenant writes are rejected with `403 PermissionDenied`.

### Examples

<!-- test -->
```sql
CREATE TABLE dml_runs (
    run_id UUID, project_id String, trace_id String,
    status Enum8('pending'=1, 'passed'=2, 'failed'=3) DEFAULT 'pending',
    score Float64, payload JSON, reviewer String DEFAULT 'auto',
    _version UInt64 DEFAULT 1, is_deleted UInt8 DEFAULT 0
) ENGINE = ReplacingMergeTree(_version, is_deleted) ORDER BY (project_id, run_id);
CREATE DICTIONARY dml_pricing (
    model String, tier String, input_per_1m Float64, output_per_1m Float64
) PRIMARY KEY model SOURCE(INLINE()) LAYOUT(HASHED()) LIFETIME(0);
-- Insert rows into a custom ReplacingMergeTree table
INSERT INTO dml_runs (run_id, project_id, trace_id, status, score, payload, _version, is_deleted)
VALUES
    ('550e8400-e29b-41d4-a716-446655440000', 'acme_prod', '4bf92f3577b34da6a3ce929d0e0e4736', 'passed', 0.96, '{"tier":"enterprise"}', 1, 0),
    (generateUUIDv4(), 'acme_prod', '8a12cc9011ab4ef09c21000011223344', 'failed', 0.22, '{"tier":"starter"}', 1, 0);

-- Upsert entries into an inline ClickHouse dictionary
INSERT INTO dml_pricing (model, tier, input_per_1m, output_per_1m)
VALUES
    ('claude-sonnet-4', 'flagship', 3.0, 15.0),
    ('gpt-4o-mini', 'fast', 0.15, 0.60);
```

---

## `INSERT INTO ... FORMAT JSONEachRow` (ClickHouse HTTP Streaming)

For high-throughput ingestion from ClickHouse clients, log shippers, and collector pipelines, `POST /` accepts ClickHouse's streaming `INSERT INTO <table> FORMAT JSONEachRow` protocol in three equivalent layouts:

1. `?query=INSERT+INTO+<table>+FORMAT+JSONEachRow` with newline-delimited JSON (NDJSON) in the HTTP body.
2. Multi-line HTTP body where line 1 is `INSERT INTO <table> FORMAT JSONEachRow` and subsequent lines are JSON objects.
3. Single-line inline body: `INSERT INTO <table> FORMAT JSONEachRow {"col": "val"}`.

### Supported Targets

| Target Table / Aliases | Backing Store | Special Behaviors |
| :--- | :--- | :--- |
| `spans`, `observations`, `tracer_observation_span`, `tracer_observation_span_v2` | `.tseg` columnar + `.tidx` FST + Merkle-DAG | Applies online `BuiltinColumnExtension`s, enforces tenant RLS, detects LWW metadata (`_version`, `_peerdb_version`, `is_deleted`, `_peerdb_is_deleted`), and triggers incremental MVs. |
| `scores`, `annotations`, `eval_results`, `tracer_eval_logger`, `tracer_eval_logger_v2`, `model_hub_score` | Mutable LWW `EvalLsmStore` (`.tsst`) | Applies online `BuiltinColumnExtension`s and updates score MVs. Uses the same `score_id` / `idempotency_key` identity rules across HTTP and Native TCP (cluster mode differs for rows with no id or key) (resend the same `score_id` or `idempotency_key` to update or delete; see [Score Identity & LWW Rules](../reference/built-in-tables.md#score-identity-lww-upsert-delete-rules)). |
| Any user-defined custom table | `.ctseg` disk-paged columnar store | Preserves undeclared JSON keys in `__extra` when `SETTINGS allow_extra_columns = 1`; triggers custom-table MVs. |
| Any user-defined dictionary | In-memory dictionary store | Upserts dictionary rows atomically with tenant isolation checks. |

### Example

<!-- illustrative -->
```text
curl -X POST "http://127.0.0.1:4318/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow" \
  -H "Authorization: Bearer <writer-key>" \
  -H "Idempotency-Key: batch-2026-01-15-0001" \
  --data-binary $'{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","project_id":"acme_prod","kind":"LLM","model":"claude-sonnet-4","input_tokens":840,"output_tokens":210,"cost_usd":0.00567,"duration_ms":1120.5,"status":"OK"}\n{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"11a067aa0ba902c8","parent_span_id":"00f067aa0ba902b7","project_id":"acme_prod","kind":"TOOL","tool_name":"sql_query","duration_ms":42.1,"status":"OK"}'
```

Response: `200 OK` with body `OK 2`. Malformed JSON lines return HTTP `400` with ClickHouse error `Code: 27. DB::Exception: JSONEachRow line N: ...`; unknown tables return `Code: 60`.

### JSONEachRow backfill

Create the destination and expose only the needed columns. This example expects a new `dml_export` table and a disposable local server. It uses a temporary file to avoid forwarding a partial response after a failed download.

<!-- test -->
```sql
CREATE TABLE dml_export (trace_id String, score Float64)
ENGINE = MergeTree() ORDER BY trace_id;
```

<!-- test -->
```bash
set -e
url="${TDB_URL:-http://127.0.0.1:4318}"
rows=$(mktemp)
trap 'rm -- "$rows"' EXIT
curl -fsSG "$url/" --data-urlencode 'query=SELECT trace_id, score FROM dml_runs FINAL FORMAT JSONEachRow' -o "$rows"
curl -fsS "$url/?query=INSERT%20INTO%20dml_export%20FORMAT%20JSONEachRow" --data-binary "@$rows"
```

<!-- test -->
```sql
-- expect [{"exported":2,"highest":0.96}]
SELECT count(*) AS exported, max(score) AS highest FROM dml_export;
```

The two sample rows give `exported = 2` and `highest = 0.96`. A failed request can leave a partial write. Check the destination before retrying.

## ClickHouse Native TCP Binary `INSERT` (`:9000`) {#native-inserts}

When `--clickhouse-tcp-port 9000` is enabled, standard ClickHouse drivers (`clickhouse-driver` for Python, `clickhouse-go`, `clickhouse-client`) stream columnar binary `Data` blocks with LZ4 (`0x82`) compression and CityHash128 checksums directly over TCP. Enable the Native TCP listener explicitly to use a ClickHouse driver. Send a column list and values matching the declared wire types.

<!-- illustrative -->
```text
from clickhouse_driver import Client

client = Client(host="127.0.0.1", port=9000, user="acme_writer", password="<writer-key>")

# Binary columnar INSERT into built-in `spans` (including online extension columns)
client.execute(
    "INSERT INTO spans (trace_id, span_id, project_id, model, duration_ms, cost_usd, prompt_version) VALUES",
    [
        ("4bf92f3577b34da6a3ce929d0e0e4736", "aa11bb22cc33dd44", "acme_prod", "claude-sonnet-4", 890.0, 0.0042, "v3"),
    ],
)

# Binary columnar INSERT into a custom `.ctseg` table with JSON/Dynamic columns
client.execute(
    "INSERT INTO customer_eval_runs (run_id, project_id, trace_id, status, score, payload) VALUES",
    [
        ("550e8400-e29b-41d4-a716-446655440000", "acme_prod", "4bf92f3577b34da6a3ce929d0e0e4736", "passed", 0.98, '{"judge":"llm-v2"}'),
    ],
)
```

See [ClickHouse Native TCP (:9000)](../interfaces/clickhouse-native-tcp.md) for TLS 1.3, authentication, and wire-type mapping details.

---

## HTTP Batch & OpenTelemetry OTLP Ingestion

For native REST collectors and OpenTelemetry SDKs (Python, TypeScript, Go, Java, Rust), TrajectDB exposes zero-overhead JSON and OTLP ingest endpoints on port `:4318` (and gRPC OTLP on `:4317`, configured separately with `--grpc-bind`):

| Endpoint | Method | Payload | Notes |
| :--- | :--- | :--- | :--- |
| **`/api/v1/spans/batch`** | `POST` | JSON array of spans or `{"spans": [...]}` | High-throughput batch span ingestion with Merkle-DAG prompt deduplication and MV fan-out. |
| **`/api/v1/spans`** | `POST` | Single span JSON object | Low-latency single-span write. |
| **`/v1/traces`** | `POST` | Standard OpenTelemetry OTLP/HTTP JSON or Protobuf (`ExportTraceServiceRequest`) | Maps `gen_ai.*`, `openinference.*`, `traceloop.*`, and custom span attributes automatically into core columns + `SA02` shredded subcolumns. |
| **`/api/v1/scores`** / **`/api/v1/annotations`** | `POST` | Score/annotation JSON object or batch | Writes to mutable LWW `EvalLsmStore` Overlay. Resend the same `score_id` or `idempotency_key` to update or delete; a new `_version`/`updated_at` without an ID creates a new score (see [Score Identity & LWW Rules](../reference/built-in-tables.md#score-identity-lww-upsert-delete-rules)). |
| **`/api/v1/dictionaries/<name>/rows`** | `POST` | JSON array, `{"rows": [...]}`, single object, or NDJSON | Direct HTTP upsert into an in-memory dictionary. |

<!-- test -->
```bash
# HTTP batch span ingest with Idempotency-Key
curl -fsS "${TDB_URL:-http://127.0.0.1:4318}/api/v1/spans/batch" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: span-batch-98765" \
  -d '{
    "spans": [
      {
        "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
        "span_id": "00f067aa0ba902b7",
        "project_id": "acme_prod",
        "kind": "LLM",
        "model": "claude-sonnet-4",
        "input_tokens": 1200,
        "output_tokens": 350,
        "cost_usd": 0.00885,
        "duration_ms": 1450.0,
        "status": "OK",
        "attributes": {"tenant.region": "us-west", "prompt.name": "support_triage"}
      }
    ]
  }'
```

See [HTTP REST API](../interfaces/http-rest-api.md) for complete payload schemas and response codes.

---

## `UPDATE` & `ALTER TABLE ... UPDATE`

Modify existing rows in custom `.ctseg` tables (or relational tables) using either PostgreSQL `UPDATE ... SET` syntax or ClickHouse `ALTER TABLE ... UPDATE` mutation syntax. On a persistent local writer, both paths execute atomically with CRC32C WAL durability (in `--stateless-s3` mode, custom tables persist through a catalog bundle upload; see [durability](../architecture/durability.md)), enforce `owner_role` / `tenant_scope` ownership, and verify that updated rows continue to satisfy all active tenant RLS policies.

Use `UPDATE ... SET ... WHERE` for custom or relational tables. The alternative `ALTER TABLE ... UPDATE ... WHERE` targets custom tables. Consider the memory required to materialize active rows for a full-table rewrite.

### Syntax

<!-- illustrative -->
```text
-- PostgreSQL syntax
UPDATE [ <db>. ]<table_name>
SET col1 = expr1 [, col2 = expr2 ...]
[ WHERE <bool_expr> ];

-- ClickHouse mutation syntax (may be chained with other ALTER TABLE actions)
ALTER TABLE [ <db>. ]<table_name> [ ON CLUSTER <cluster> ]
UPDATE col1 = expr1 [, col2 = expr2 ...]
WHERE <bool_expr>;
```

### Examples

<!-- test -->
```sql
-- ClickHouse-style conditional mutation
ALTER TABLE dml_runs
UPDATE status = 'passed', score = LEAST(score + 0.05, 1.0)
WHERE project_id = 'acme_prod' AND score >= 0.90;

-- PostgreSQL-style UPDATE
UPDATE dml_runs
SET reviewer = 'human_qa', status = 'passed'
WHERE run_id = '550e8400-e29b-41d4-a716-446655440000';
```

!!! warning "RLS Write Protection"
    If an `UPDATE` modifies a tenant-scoped column (e.g., `project_id`) to a value outside the caller's Row-Level Security policy, the entire statement is rejected with `PermissionDenied` before any rows are mutated.

### Repairing Legacy Duplicate Primary Keys (Relational Tables)

Relational tables created before primary-key type normalization may contain duplicate rows whose primary keys normalize to the same value (for example, `1`, `1.0`, and `'1'` in an `INT PRIMARY KEY` column). Non-key `UPDATE` statements on those tables continue to succeed, while `UPDATE` statements that change another row's primary key to an occupied key are rejected.

To deduplicate an existing table and keep the earliest row (`MIN(_rowid)`) per normalized primary key, run:

<!-- illustrative -->
```text
DELETE FROM t
WHERE _rowid NOT IN (
    SELECT MIN(_rowid) FROM t GROUP BY CAST(id AS INT)
);
UPDATE t SET id = CAST(id AS INT);
```

Replace `t`, `id`, and `INT` with the target table name, primary-key column, and declared primary-key type.

---

## `DELETE FROM` & `ALTER TABLE ... DELETE WHERE`

Delete rows conditionally from built-in `spans`, custom `.ctseg` tables, or relational tables.

For a conditional deletion, use `DELETE FROM table WHERE predicate`. Omitting the predicate can remove every row. The alternative `ALTER TABLE ... DELETE WHERE` targets custom tables and spans.

### Syntax

<!-- illustrative -->
```text
-- SQL DELETE (supports spans, custom tables, and relational tables)
DELETE FROM <table_name> [ WHERE <bool_expr> ];

-- ClickHouse mutation syntax (supports custom tables and spans)
ALTER TABLE [ <db>. ]<table_name> [ ON CLUSTER <cluster> ]
DELETE WHERE <bool_expr>;
```

### Engine-Specific Delete Semantics

| Target | Storage Mechanism | Physical Reclamation |
| :--- | :--- | :--- |
| **`spans`** | Writes compact Roaring+Run `.tdv` deletion vector sidecars without rewriting local `.tseg` files; fully deleted unpinned segments are dropped immediately. Stateless S3 replaces segments through individual manifest commits. Finding rows holds the engine write lock and scans segments (see Cost and blocking below). | Local rows are reclaimed on `COMPACT`, `OPTIMIZE TABLE spans`, `VACUUM`, S3 publish, or cold tiering. Retired stateless objects follow the orphan GC grace period. |
| **Custom `.ctseg` tables** | Crash-safe WAL-durable mutation across memtable and `.ctseg` segments *(note: full-table `UPDATE`/`DELETE` currently materializes active rows in memory)*. | Physical bytes reclaimed on `OPTIMIZE TABLE <table> [FINAL]`. |
| **GDPR / Compliance helpers** | `DELETE USER '<user_id>';` and `PURGE TRACE '<trace_id>';` | Marks spans via `.tdv` and tombstones linked Eval LSM records, including future-dated versions. Compaction reclaims superseded local entries. It also queues the erased Merkle payload hashes; `VACUUM` repacks local Merkle packs and reports the outcome in `merkle_reclaim` (see [maintenance](statements-maintenance.md)). These statements do not erase standalone uploads: blobs uploaded to `POST /api/v1/blobs`, images uploaded to `POST /api/v1/media/image` with no `user_id` or `trace_id` by a caller not scoped to one user, edge-sync chunks not attributed to a user, and images and chunks uploaded before owner tracking was added. Authorized callers, including admins, can still fetch them by hash after `VACUUM`. `PURGE TRACE` does not remove edge-sync chunks; `DELETE USER` erases only the chunks attributed to that user. |

`lsm_records_purged` counts matching live memories, media assets, computer actions, voice sessions, voice turns and media tracks removed by the statement. A track and its chunks count once. `PURGE TRACE` also removes and counts scores for the trace. Repeating the same purge without intervening writes returns zero for this count.

**Cost and blocking.** `DELETE FROM spans`, `ALTER TABLE spans DELETE WHERE`, `DELETE USER` and `PURGE TRACE` hold the memtable flush gate and the engine's exclusive write lock until they return, so ingest, flushes and queries on that instance wait. A bare `user_id = '...'` or `trace_id = '...'` predicate without row-level security reads that column from every segment its zone map does not rule out. Any other predicate, or any row-level security policy, decodes every live row of every mounted segment. On large stores, run deletes in a maintenance window.

Each tombstone uses the later of the purge time and the next version of that key. At the maximum version the tombstone wins the tie. Multi-Raft logs the leader's purge time for filter, SQL and HTTP commands; older commands without a timestamp use the key's successor alone. A purge does not prohibit new writes.

If the Eval LSM manifest references detached remote SSTs, attach the object store before running either purge, pruning trace scores during rebalancing, or issuing an unversioned score delete. These operations return a storage error rather than guessing which versions to remove. Startup replay does not require the remote SSTs to be mounted.

Purge WAL records include the targeted keys and tombstone versions (V3). Upgrade downstream WAL readers and restore hosts before writers: an upgraded follower also writes V3 when applying an older leader's purge in log order. On startup, existing V2 records use only the logged purge time, and V1 records retain their original replay-time fallback. Neither legacy format identifies individual keys, so reissue historical purges if future-dated records may have survived. Undecodable legacy targets are skipped as before; an invalid V3 key list stops recovery or replication rather than silently omitting an erasure.

`DELETE USER` removes scores attached to the erased `(trace_id, span_id)` pairs. It removes a score without a `span_id` only when every live span in that trace belongs to the user. On a mixed-user trace, the trace-level score and other users' span scores remain. Each removed score counts toward `lsm_records_purged`. `PURGE TRACE` removes all scores on the specified trace. `DELETE FROM spans` alone does not cascade to scores.

Mount cold segments and remote Eval SSTs before running `DELETE USER`. In `--stateless-s3` mode, `DELETE USER` refuses to proceed if the local score store could contain linked scores. Quiesce other writers and verify both the manifest and the score snapshot separately.

When they remove spans, these helpers, `DELETE FROM spans`, and `ALTER TABLE spans DELETE WHERE` rebuild span-sourced incremental materialized views and rollup views before returning. The rebuild replaces saved aggregates and seen-span history from the surviving rows. This includes spans that predate view creation even without `POPULATE`, but excludes aggregates whose raw spans have already expired. Snapshot views and views over other tables are not refreshed.

Plan for a full scan while writes are paused on the deleting instance. The rebuild resolves span versions first, then streams surviving rows in source order. Local reads use segment row groups and a memtable snapshot. Stateless reads use one segment at a time. Above 524,288 input rows the rebuild partitions keys and row positions in `.spill` under the data or stateless cache directory, with encryption when database encryption is active. Allow temporary disk space for these records and memory for the row masks, view groups and serialized catalog. More than 4,096 partitions or 1,048,576 distinct keys in a partition exceeds the rebuild budget. The local rebuild reads only the offloaded attributes that a view or its tenant scope uses. Stateless deletion commits fully retired segments together and partial replacements separately. Concurrent appends can commit after the deletion snapshot. A failure during segment replacement can leave a partial delete; retry the statement. See [maintenance](statements-maintenance.md) for recovery, upgrade and multi-pod precautions.

**WAL records and failed span deletes.** Outside `--stateless-s3` mode, `DELETE FROM spans` and `ALTER TABLE spans DELETE WHERE` first write the delete to the main WAL as one or more `SpanDelete` records and sync them, before writing the IVF exclusion journal, deletion vectors or cold segment replacements. Startup recovery, WAL-shipping followers and `RESTORE PITR` replay these records (see [backup and restore](../operations/backup-restore-pitr.md)). An error after that sync does not roll the statement back: startup recovery, followers and point-in-time restores can still apply the logged delete. A large predicate delete is logged as several records, and an error while writing them can leave only part of the statement logged. Check the affected rows and replica state before retrying. The WAL and `wal_archive/` keep the original span rows until their segments are pruned.

The stateless writer rewrites matching manifest segments. A user purge stops before modifying span segments if the local score store could contain linked scores.

Local `DELETE FROM spans` and `ALTER TABLE spans DELETE WHERE` record span-only selectors in the main WAL before committing deletion vectors or cold replacements. A simple `user_id` or `trace_id` equality without row-level security stores that selector, and an unfiltered delete without a policy stores an all-rows selector. Other predicates and policy-scoped deletes identify each matching row by its packed trace and span IDs plus a digest of the stored row, so a row with the same IDs in another tenant survives replay. Large deletes span several consecutive LSNs of up to 8,192 rows each. A [PITR](../operations/backup-restore-pitr.md) target between those records, or an error after the WAL sync, can leave a partial delete. Startup replay and followers refuse these records while cold segments are detached, so attach the cold store first.

Upgrade WAL readers and followers before writers. This release reads legacy packed-ID `SpanDelete` records and writes the tagged selectors under the same record type (34). Earlier readers skip those selectors and miss the deletion. Re-seed followers whose older replication path normalized row identities before applying new predicate deletes. PITR cannot reconstruct historical deletes that were never logged.

**Release note — integer user IDs on spans:** Earlier `DELETE USER` runs removed no spans whose integer user ID was retained only in OTLP attributes, even if the command reported success. After upgrading, repeat affected erasures using the exact decimal ID (for example, `DELETE USER '12345'`) and verify the result.

For spans with an empty `user_id`, the command now checks retained integer user aliases such as `enduser.id` and `user.id` when no string alias was supplied. A string alias (including an explicit empty string) takes precedence over integers, and a populated column remains authoritative. This does not backfill earlier rollups or change `DELETE FROM spans WHERE user_id = ...`. Native IDs discarded without a retained attribute cannot be recovered this way. Older segments without the new identity index may require additional reads during erasure, including reads from attached cold storage.

**Traceloop associations.** New OTLP spans can take `user_id` from `traceloop.association.properties.user_id` when standard aliases supply no ID. Existing spans keep their stored columns. If only this association identified the user, earlier `DELETE USER` runs missed those spans. The integer recovery rule above covers standard aliases only. Review the retained association attributes and arrange a separate purge for affected historical rows. See [OTLP mapping](../OTLP_COMPATIBILITY.md#attribute-mapping-table).

**Release note — numeric user IDs under span PII redaction:** With `--pii-redact`, earlier builds applied card-number detection to `user_id`, so a numeric user ID of 13 to 19 digits that passes the Luhn check was stored as `[REDACTED_CARD]`. `user_id` and its OTLP aliases now keep such IDs (see [span PII redaction](../operations/production-deployment.md#span-redaction)). Spans stored earlier keep `[REDACTED_CARD]`. `DELETE USER '<id>'` does not match them, and `DELETE USER '[REDACTED_CARD]'` matches the collapsed spans of every affected user. The integer recovery rule above does not reach them, because their `user_id` is not empty. Redaction leaves OTLP integer attributes unchanged, so an ID sent as an integer is still in its attribute. Review those attributes and arrange a separate purge for affected historical rows. During a rolling upgrade, a node that still runs an earlier build keeps collapsing these IDs; see the [compatibility matrix](../operations/production-deployment.md#compatibility-matrix).

**Email user IDs under span PII redaction.** With `--pii-redact`, a `user_id` that is an email address is stored as `[REDACTED_EMAIL]`, the same value for every such user. `DELETE USER '<address>'` then matches none of that user's spans, and a row-level security policy that compares `user_id` with an address matches none of their rows. Check the `DELETE USER` result instead of assuming the erasure succeeded. When redaction is on, send an opaque user ID that is not an email address. See [span PII redaction](../operations/production-deployment.md#span-redaction).

**Release note — tenant scope:** OTLP integer aliases such as `project.id`, `fi.project.id`, `org.id` and `workspace.id` now populate missing canonical keys as decimal strings. This can change the tenant part of the Last-Writer-Wins key. A new upsert may therefore coexist with a pre-upgrade span with the same trace and span IDs. For writers subject to row-level security, a promoted value that conflicts with the enforced tenant is rejected rather than filled in from the policy.

### Examples

<!-- test -->
```sql
-- Delete matching spans
DELETE FROM spans
WHERE project_id = 'legacy_sandbox'
  AND start_ns < 1740000000000000000;

-- ClickHouse mutation delete on spans or custom tables
ALTER TABLE dml_runs
DELETE WHERE status = 'failed' AND score < 0.1;

-- GDPR user erasure and trace purge
DELETE USER 'user_gdpr_request_99';
PURGE TRACE '4bf92f3577b34da6a3ce929d0e0e4736';
```

---

## Last-Writer-Wins (LWW) Upserts & Tombstones

TrajectDB natively implements ClickHouse `ReplacingMergeTree` and CDC (PeerDB / Debezium) Last-Writer-Wins upsert and soft-delete semantics on both **`spans`** and **`ReplacingMergeTree` custom tables**.

### Reserved LWW Columns / Attributes

| Column / Attribute | Type | Meaning |
| :--- | :--- | :--- |
| `_version` / `_peerdb_version` | `UInt64` / `Int64` | Monotonic version stamp. When two rows share the same key (`(trace_id, span_id)` on `spans`, or `ORDER BY` key on custom tables), the higher version wins; ties break deterministically by write sequence (`write_seq`). |
| `is_deleted` / `_peerdb_is_deleted` | `UInt8` / `Bool` | Tombstone flag (`1` / `true` hides the winning row on read and retracts reversible contributions from incremental span MVs). |

<!-- test -->
```sql
-- Upsert a newer version of an evaluation run (replaces _version = 1 on FINAL)
INSERT INTO dml_runs (run_id, project_id, trace_id, status, score, _version, is_deleted)
VALUES ('550e8400-e29b-41d4-a716-446655440000', 'acme_prod', '4bf92f3577b34da6a3ce929d0e0e4736', 'passed', 0.99, 2, 0);

-- Soft-delete the same row with a higher-version tombstone
INSERT INTO dml_runs (run_id, project_id, trace_id, status, score, _version, is_deleted)
VALUES ('550e8400-e29b-41d4-a716-446655440000', 'acme_prod', '4bf92f3577b34da6a3ce929d0e0e4736', 'failed', 0.0, 3, 1);

-- Read deduplicated live rows (tombstoned rows are excluded automatically)
SELECT run_id, status, score FROM dml_runs FINAL WHERE project_id = 'acme_prod';
```

!!! note "Automatic LWW Detection on `spans`"
    When rows inserted via `INSERT INTO spans FORMAT JSONEachRow` carry `_version`, `_peerdb_version`, `is_deleted`, or `_peerdb_is_deleted`, TrajectDB automatically routes them through `ingest_spans_lww`, ensuring duplicate retries never double-count. Tombstones use incremental seen-key retraction for reversible MV aggregates (`count`, `sum`, `avg`); they do not trigger an erasure rebuild, recompute extrema or sketches, or retract rollup buckets.

    For spans, a missing or null native field falls back to its PeerDB alias. A non-null native field takes precedence even when malformed. Versions accept nonnegative integers, trimmed unsigned integer strings and nonnegative finite floats, which are truncated toward zero. An invalid version counts as zero. Delete flags accept `true`, nonzero finite numbers and the trimmed, case-insensitive strings `true`, `1`, `yes` and `t`. At equal versions, a tombstone wins over a live row. SQL reads, view updates, view rebuilds and compaction apply the same rules.

---

## `Idempotency-Key` Deduplication

All mutating HTTP write endpoints — including `POST /` (`INSERT ... FORMAT JSONEachRow`), `POST /v1/traces`, `POST /api/v1/spans`, `POST /api/v1/spans/batch`, `POST /api/v1/scores`, `POST /api/v1/annotations`, `POST /api/v1/memories`, `POST /api/v1/blobs`, `POST /api/v1/media*`, `POST /api/v1/dictionaries/<name>/rows`, and `POST /mcp` — support server-side **`Idempotency-Key`** deduplication (up to 256 bytes, scoped per `(role, endpoint, key)`):

- **First request**: Executes the write, caches the HTTP response, and returns its normal `2xx` status.
- **Concurrent duplicate in flight**: Returns `409 Conflict` with `Retry-After: 1`.
- **Completed retry**: Replays the exact cached status and body without re-inserting data, adding response header `X-Idempotency-Replayed: true`.

See the [server receipt cache](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) for scope, lifetime and capacity. Send a unique `Idempotency-Key` of 1–256 bytes for each logical write. Reuse it only when retrying the same request. A standalone server checks keys for write statements on `POST /api/v1/query` and ClickHouse `POST /`, including `INSERT … FORMAT JSONEachRow` and `FORMAT Native`. Read-only SQL bypasses the write cache.

- The server reserves the key in the scope of the role and endpoint. Concurrent retries within the 60 s pending window receive `409 Conflict` and `Retry-After: 1` while the reservation exists.
- A completed, non-streaming 2xx response can be replayed with its original status, content type and body plus `X-Idempotency-Replayed: true`. When the server reserves a key for a SQL write on ClickHouse `POST /`, it buffers `JSONEachRow` and `JSONStringsEachRow` output instead of streaming it, so that reply can be replayed too. Failed requests release the reservation.
- Each process holds up to 16,384 entries. The completed receipt TTL is 600 s. Eviction, a restart, a different replica, or expiration of a pending reservation can allow a write to execute again. A custom-table reset invalidates earlier insert receipts.
- For durable retry safety, use stable record IDs and reconcile the destination before replaying ambiguous writes. A plain `MergeTree` accepts duplicate rows.

---

## Bulk `COPY TO` / `COPY FROM`

Export queryable tables or import legacy session relational tables in `CSV`, `JSONL`, or `TSV` format (admin-gated, restricted to the server's configured `copy_allowed_dir`):

- **`COPY <table> TO ...`** executes `SELECT * FROM <table>` and exports rows from built-in tables, `.ctseg` custom tables, or legacy session relational tables.
- **`COPY <table> FROM ...`** imports **only into legacy session relational tables** (it does **not** import into `.ctseg` custom tables or built-in `spans`/`scores`). For bulk imports into `.ctseg` custom tables (such as `dml_runs`), use **`INSERT INTO <table> FORMAT JSONEachRow`** over HTTP (`POST /`), or **`INSERT INTO <table> VALUES ...` / `FORMAT Native`** over **ClickHouse Native TCP (`:9000`)**.

<!-- illustrative -->
```text
-- Export any table (including .ctseg custom tables) to CSV/JSONL/TSV
COPY customer_eval_runs TO '/mnt/exports/eval_runs.csv' (FORMAT CSV);

-- Import into a relational or custom `.ctseg` table
COPY eval_rubrics FROM '/mnt/imports/eval_rubrics.jsonl' FORMAT JSONL;
```

Absolute paths such as these must sit inside the configured `copy_allowed_dir`. Relative paths resolve under the configured directory or the data directory's `exports` subdirectory by default. This round trip uses two legacy tables.

<!-- test -->
```sql
CREATE TABLE rubric_source (id INT PRIMARY KEY, label TEXT);
CREATE TABLE rubric_copy (id INT PRIMARY KEY, label TEXT);
INSERT INTO rubric_source VALUES (1, 'faithfulness');
COPY rubric_source TO 'rubrics.jsonl' FORMAT JSONL;
COPY rubric_copy FROM 'rubrics.jsonl' FORMAT JSONL;
-- expect [{"id":1,"label":"faithfulness"}]
SELECT * FROM rubric_copy;
```

---

## Transactions & Materialized View Auto-Triggering

### Explicit Session Transactions (Relational Tables)

TrajectDB supports copy-on-write snapshot transactions with savepoints and atomic WAL commit for session relational tables:

<!-- illustrative -->
```text
BEGIN TRANSACTION;
INSERT INTO eval_rubrics (rubric_id, name, weight) VALUES ('r1', 'faithfulness', 0.5);
SAVEPOINT sp1;
UPDATE eval_rubrics SET weight = 0.9 WHERE rubric_id = 'r1';
ROLLBACK TO SAVEPOINT sp1;
COMMIT;
```

Use a stateful session. Stateless HTTP rejects transaction commands with `SQLSTATE 0A000`. SQL `INSERT INTO` built-in `spans` and `scores` tables (and their aliases) is staged inside explicit transactions (`COMMIT` persists once, `ROLLBACK` and `ROLLBACK TO SAVEPOINT` discard staged rows, gated at apply level 2 on Multi-Raft); writes to custom `.ctseg` tables, dictionaries, and non-insert mutations on built-ins (`DELETE`, `UPDATE`, `ALTER`) remain outside relational transactions and fail closed with `SQLSTATE 0A000`. This local CLI example uses a fresh embedded directory for a transaction and a savepoint.

<!-- test -->
```bash
txdir=$(mktemp -d "${TMPDIR:-/tmp}/tdb-transaction.XXXXXXXX")
trajectdb query --data-dir "$txdir" "
CREATE TABLE eval_rubrics (rubric_id TEXT PRIMARY KEY, name TEXT, weight REAL);
BEGIN TRANSACTION;
INSERT INTO eval_rubrics (rubric_id, name, weight) VALUES ('r1', 'faithfulness', 0.5);
SAVEPOINT sp1;
UPDATE eval_rubrics SET weight = 0.9 WHERE rubric_id = 'r1';
ROLLBACK TO SAVEPOINT sp1;
COMMIT;
SELECT weight FROM eval_rubrics;"
```

### Automatic Incremental Materialized View Fan-Out

Whenever rows are committed to `spans`, `scores`, or a custom `.ctseg` table (via SQL `INSERT`, HTTP `FORMAT JSONEachRow`, Native TCP `:9000`, `/api/v1/spans/batch`, or OTLP `/v1/traces`), every attached incremental `AggregatingMergeTree` Materialized View is updated synchronously inside the ingest pipeline:

- Most batches append only the groups they touch to `<data_dir>/mv_states/<mv_name>.wal`. Every 64th batch that updates a view, and any batch that leaves 65,536 span identities buffered, instead runs a checkpoint inside that ingest: it rewrites all of the view's groups to `<mv_name>.bin` and writes the buffered span identities as a new seen-span run, merging older runs as described in [Materialized View WAL Checkpointing & Catch-Up](../operations/maintenance-and-compaction.md#6-materialized-view-wal-checkpointing-catch-up).
- Duplicate span retries are suppressed via per-MV LWW key/version tracking; higher-version updates and tombstones retract previous reversible contributions (`count`, `sum`, `avg`).

---

## Limits

A replayed write can create duplicates after cache expiry or process restart. Check destination rows and stable IDs.

## Not supported

- `INSERT ... SELECT` is unavailable. Use `COPY TO`/`COPY FROM` or the `JSONEachRow` backfill above.
- **Cross-shard DML subqueries:** On a multi-shard coordinator, `DELETE`, `UPDATE`, `ALTER TABLE ... DELETE`, and `ALTER TABLE ... UPDATE` statements (including when wrapped in `EXPLAIN ANALYZE` or `PREPARE`) whose `WHERE` or `SET` clauses contain a subquery reading sharded rows are refused with HTTP `400` before contacting any shard, because each shard would evaluate the subquery against only its local rows. Run the subquery first and pass its result as literal values instead. The one exception preserved on multi-shard coordinators (when no shard rebalance is in flight) is `WHERE trace_id IN (SELECT [DISTINCT] trace_id FROM spans|scores [WHERE ...])` (alone or combined with `AND`/`OR`) against bare `spans` in the `default` database, where `spans` and `scores` are co-located by `trace_id`; `NOT IN` and subqueries with `GROUP BY`, `HAVING`, `JOIN`, or `LIMIT` are still refused.

## See Also

- [DDL Statements (CREATE/ALTER/DROP)](statements-ddl.md)
- [Maintenance & Administration Statements](statements-maintenance.md)
- [HTTP REST API Reference](../interfaces/http-rest-api.md)
- [ClickHouse Native TCP (:9000)](../interfaces/clickhouse-native-tcp.md)
- [Table Engines Reference](../reference/table-engines.md)
