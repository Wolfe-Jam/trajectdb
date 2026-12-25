# Built-In Tables Reference

TrajectDB ships with purpose-built, deeply indexed built-in tables for LLM/AI agent observability, evaluations, cognitive memory, voice AI, robotics, and schema discovery — **all** freely joinable with any user-defined custom table (`CREATE TABLE ...`) and **extensible online** via `ALTER TABLE spans|scores ADD/RENAME/MODIFY/CLEAR/DROP COLUMN`. Only `spans` and `scores` take schema extensions. Other tables can be derived views or require specific ingest routes.

---

## Built-In Table Catalog & ClickHouse Drop-In Aliases

| Canonical Table | Storage Engine | Built-In Drop-In Aliases | Primary Purpose |
| :--- | :--- | :--- | :--- |
| **`spans`** | `NATIVE_COLUMNAR` (`.tseg` + `SA02` + `TIX2` FST + `.tdv`) | `observations`, `tracer_observation_span`, `tracer_observation_span_v2` | Individual LLM, Tool, MCP, Agent, Retriever, Guardrail & Robotics spans |
| **`traces`** | `NATIVE_ROLLUP` | `tracer_trace` | Trace trees with critical path, depth, anomaly detection & joined eval scores |
| **`scores`** | `NATIVE_LSM` (`.tsst`) | `eval_results`, `tracer_eval_logger`, `tracer_eval_logger_v2`, `model_hub_score` | Mutable late-arriving evaluation scores & automated grades (LWW) |
| **`annotations`** | `NATIVE_LSM` (`.tsst`) | Shares LSM overlay with `scores` | Human & automated annotations linked to traces/spans |
| **`conversations`** | `NATIVE_ROLLUP` | `sessions`, `trace_sessions` | Multi-turn conversation/session cost, token, latency & quality rollups |
| **`users`** | `NATIVE_ROLLUP` | `end_users` | Per-user spend, conversation count, trace count, pass rate & avg score |
| **`experiments`** | `NATIVE_LSM` | `dataset_runs` | Registered evaluation experiments, dataset versions & model baselines |
| **`attribute_catalog`** | `NATIVE_SHREDDED` | `observed_attribute_keys`, `property_definition_catalog` | Live catalog of all shredded `SA02` span attribute keys & min/max stats |
| **`trajectories`** | — (not a table; derived from `spans`/`traces` via `DIFF TRAJECTORY` and the Merkle DAG) | Queried via `traces`/`spans` + ATQL trajectory operators | Multi-step prefix-deduplicated agent trajectories & RLVR/DPO rollouts |
| **`memories`** | `NATIVE_LSM` | — | Cognitive agent memory tiers (working, episodic, semantic, procedural, world-model, skill) |
| **`voice_sessions`** / **`voice_turns`** | `NATIVE_VOICE` | — | LiveKit & WebRTC voice latency waterfalls (`VAD→STT→LLM→TTS→V2V`) & barge-in |
| **`sensor_frames`** | `NATIVE_LSM` | — | LeRobot v3 / DROID multi-DoF joint kinematics, VLA latency & reward streams |

`SHOW TABLES` reports these upper-case kinds. `trajectories` is not a separate table. `system.tables.engine` reports `spans`, `traces`, `scores`, `users`, `conversations`, `experiments` and `attribute_catalog` as `NativeColumnar`, `NativeRollup`, `NativeLSM` and `NativeShredded`.

!!! note "Built-In `CREATE TABLE IF NOT EXISTS` Migration Compatibility"
    Running an existing ClickHouse migration containing `CREATE TABLE IF NOT EXISTS spans (...)` or `CREATE TABLE IF NOT EXISTS scores (...)` succeeds idempotently and automatically registers any non-core extra columns as persisted `BuiltinColumnExtension`s. Running `CREATE TABLE spans (...)` *without* `IF NOT EXISTS` is rejected to protect the built-in table.

---

## 1. `spans`

The primary columnar telemetry table. Backed by immutable `.tseg` segments, `SA02` typed attribute shredding (supporting 2,000+ distinct attribute keys per tenant with min/max zone maps), `TIX2` Unicode case-folded FST full-text index (`SEARCH_TEXT`), `.tdv` Roaring deletion vectors, and tenant-isolated `SpanLwwKey` LWW deduplication.

### Columns (`DESCRIBE spans`)

`DESCRIBE spans` returns these 60 columns in this order, with their types, followed by any extension columns added with `ALTER TABLE spans ADD COLUMN`. The same list applies to the `observations` alias.

Some fields come from attributes and aliases. For example, `prompt_version` appears in the query catalog but is outside the set of protected core names. For a strict list see the generated [protected extension names](#protected-extension-names) below. `project_id`, `org_id`, `workspace_id`, `service_name`, `environment`, `prompt_name`, `prompt_version`, `trace_name`, `ttft_ms`, `guardrail_triggered`, `guardrail_policy`, `cache_hit` and `fallback_used` are read from the span's attributes and are `NULL` when the span does not set them; `embedding` is `NULL` when the span has no embedding.

`system.columns` and `SHOW CREATE TABLE` use a separate, shorter catalog, and some of its types differ from `DESCRIBE` (for example, it reports `cache_read_tokens` as `UInt64` and `events` as `Array(JSON)`). This page follows `DESCRIBE`.

| Column | Type | Description |
| :--- | :--- | :--- |
| `trace_id` | `String` | Trace identifier (canonical 32-char OTel hex OR lossless arbitrary string/UUID/ULID) |
| `span_id` | `String` | Span identifier (canonical 16-char OTel hex OR lossless arbitrary string/UUID/ULID) |
| `parent_span_id` | `Nullable(String)` | Parent span ID (`NULL` for root spans) |
| `user_id` | `String` | End-user identifier |
| `session_id` | `String` | Session identifier |
| `conversation_id` | `String` | Multi-turn conversation identifier |
| `project_id` | `String` | Multi-tenant project / primary tenant isolation scope |
| `org_id` | `String` | Organization identifier |
| `workspace_id` | `String` | Workspace identifier |
| `environment` | `String` | Deployment environment (e.g. `prod`, `staging`, `eval`) |
| `prompt_name` | `String` | Prompt template name |
| `prompt_version` | `String` | Prompt template version (from telemetry attributes or an extension) |
| `trace_name` | `String` | Root trace display name |
| `agent_name` | `String` | Agent identifier (e.g. `coding-agent`, `support-router`) |
| `name` | `String` | Span operation display name (e.g. `classify_ticket`, `run_pytest`) |
| `kind` | `LowCardinality(String)` | `AGENT`, `LLM`, `TOOL`, `MCP`, `RETRIEVER`, `EMBEDDING`, `GUARDRAIL`, `EVALUATOR`, `CHAIN`, `HANDOFF`, `CHECKPOINT`, `CUSTOM` |
| `provider` | `LowCardinality(String)` | Model provider (`anthropic`, `openai`, `google`, `bedrock`, `vllm`, ...) |
| `model` | `LowCardinality(String)` | Model identifier (`claude-sonnet-4`, `gpt-4.1`, `gemini-2.5-pro`, ...) |
| `tool_name` | `String` | Invoked tool name (`bash`, `sql_query`, `stripe_invoices`, ...) |
| `status` | `LowCardinality(String)` | `UNSET`, `OK`, or `ERROR` |
| `start_time` | `DateTime64(9)` | Span start timestamp (nanosecond precision) |
| `end_time` | `DateTime64(9)` | Span end timestamp (nanosecond precision) |
| `start_ns` | `Int64` | Unix epoch start timestamp in nanoseconds |
| `end_ns` | `Int64` | Unix epoch end timestamp in nanoseconds |
| `duration_ns` | `UInt64` | Computed span duration (`end_ns - start_ns`) |
| `duration_ms` | `Float64` | Computed span duration in milliseconds |
| `ttft_ms` | `Float64` | Time-to-first-token latency in milliseconds |
| `input_tokens` | `UInt64` | Input/prompt token count (total prompt tokens, including cache reads and writes) |
| `output_tokens` | `UInt64` | Output/completion token count |
| `total_tokens` | `UInt64` | Total tokens (`input_tokens + output_tokens`) |
| `cost_usd` | `Float64` | Span cost in USD, supplied by the caller or [estimated at ingest](../OTLP_COMPATIBILITY.md#span-cost-estimation) |
| `attributes` | `Map(String, Nullable(String))` | Arbitrary key-value attributes (shredded into `SA02`; query via `attributes->'key'`) |
| `agent_version` | `String` | Version/git SHA of the agent binary or graph |
| `generation_id` | `String` | Generation/candidate identifier for multi-sample rollouts |
| `rollout_group_id` | `String` | RLVR / GRPO rollout group identifier |
| `embodiment_id` | `String` | Physical robot / simulator embodiment identifier |
| `operation_name` | `String` | OpenTelemetry `gen_ai.operation.name` (`chat`, `execute_tool`, ...) |
| `service_name` | `String` | Service name from the span's `service_name` attribute |
| `status_message` | `String` | Error or status detail message |
| `finish_reason` | `String` | Model stop reason (`stop`, `tool_calls`, `length`, `content_filter`) |
| `cache_read_tokens` | `Int64` | Prompt-cache hit tokens |
| `cache_write_tokens` | `Int64` | Prompt-cache write tokens |
| `reasoning_tokens` | `Int64` | Chain-of-thought / reasoning tokens |
| `context_depth` | `UInt64` | Depth of the span's message prefix in the Merkle DAG (see `trajectories` below) |
| `step_index` | `UInt64` | Zero-based step ordinal within the agent trajectory |
| `mcp_method` | `String` | Model Context Protocol RPC method (`tools/call`, `resources/read`, ...) |
| `mcp_resource_uri` | `String` | Model Context Protocol resource URI |
| `tags` | `Array(String)` | Span tags |
| `events` | `Array(String)` | Span events; each element is one event object |
| `input_text` | `String` | Prompt text projected from the input messages (see [message parts](../OTLP_COMPATIBILITY.md#genai-message-parts)) |
| `output_text` | `String` | Full model completion text (indexed by `TIX2` FST for `SEARCH_TEXT`) |
| `tool_args` | `String` | Serialized tool invocation arguments (indexed by `TIX2` FST) |
| `tool_result` | `String` | Serialized tool output payload (indexed by `TIX2` FST) |
| `experiment_id` | `String` | Linked evaluation experiment ID |
| `dataset_item_id` | `String` | Linked benchmark/dataset item ID |
| `guardrail_triggered` | `Bool` | Promoted guardrail trigger flag (if set in `attributes`) |
| `guardrail_policy` | `String` | Triggered guardrail policy name |
| `cache_hit` | `Bool` | Semantic or prompt cache hit indicator |
| `fallback_used` | `Bool` | Model fallback routing indicator |
| `embedding` | `Array(Float32)` | Span embedding vector |

---

## 2. `traces`

Virtual trace-level rollup reconstructed from `spans` + `scores` with automatic DAG tree construction, critical-path calculation, and anomaly detection.

| Column | Type | Description |
| :--- | :--- | :--- |
| `trace_id` | `String` | Lossless trace identifier |
| `name` | `String` | Root span name |
| `user_id` | `String` | End-user identifier |
| `conversation_id` | `String` | Conversation identifier (falls back to `session_id`) |
| `session_id` | `String` | Session alias for `conversation_id` |
| `agent_name` | `String` | Primary agent name |
| `model` | `String` | Primary LLM model |
| `experiment_id` | `String` | Linked experiment identifier |
| `generation_id` | `String` | Linked generation identifier |
| `dataset_item_id` | `String` | Linked dataset item identifier |
| `start_ns` | `Int64` | Earliest `start_ns` across spans in the trace |
| `end_ns` | `Int64` | Latest `end_ns` across spans in the trace |
| `span_count` | `UInt64` | Total spans in the trace tree |
| `max_depth` | `UInt64` | Maximum parent-child nesting depth |
| `duration_ms` | `Float64` | End-to-end wall-clock duration in milliseconds |
| `critical_path_ms` | `Float64` | Longest serial dependency path through the span DAG |
| `input_tokens` | `UInt64` | Sum of `input_tokens` across trace spans |
| `output_tokens` | `UInt64` | Sum of `output_tokens` across trace spans |
| `cache_read_tokens` | `UInt64` | Sum of `cache_read_tokens` across trace spans |
| `total_tokens` | `UInt64` | `input_tokens + output_tokens` |
| `cost_usd` | `Float64` | Total USD cost across all spans in the trace |
| `error_count` | `UInt64` | Count of spans with `status = 'ERROR'` |
| `status` | `LowCardinality(String)` | `'ERROR'` if `error_count > 0`, otherwise `'OK'` |
| `anomalies` | `String` | Comma-separated detected trace anomalies (e.g. tool loops, orphaned spans, latency spikes) |
| `attributes` | `Map(String, String)` | Merged public attributes across trace spans |
| `scores.<name>` | `Float64` | Dynamically projected numeric score columns from Eval LSM |
| `scores.<name>_pass` | `Bool` | Dynamically projected pass/fail flags from Eval LSM |

---

## 3. `scores` & `annotations` {#score-identity}

Backed by the mutable **Eval LSM (`.tsst`)** so late-arriving LLM-as-a-judge grades, RLVR verifiers, and human annotations can be appended or updated hours or days after a trace finishes without rewriting immutable `.tseg` span segments. Tenant-isolated via `EvalScoreLwwKey(tenant_scope, trace_id, span_id, raw_span_id, name, score_id)`.

Under a row policy on `spans` or `*`, trace-level scores require every live span of the trace to be visible. A span-level score requires a visible matching span. Filter by `trace_id` when looking up one trace. If no candidate links remain, the visibility check takes no span snapshot and records zero segments scanned and pruned in `query_log` (query replies report non-zero scan counters only to superusers and admin roles without row policies).

`LIMIT` applies **after** visibility checks. An unfiltered `SELECT name FROM scores LIMIT 50` can therefore check scores across the entire store, even if the caller sees only a few. The query reserves 96 bytes per distinct `(trace_id, span_id)` link, 48 per distinct trace and one per candidate row, plus winner keys when resolving versions. At one score per trace, about 1.85 million scores alone can exhaust the default 256 MiB `max_query_memory_bytes` budget.

Span reads during the check use the same budget. While the [linked-table reader](https://github.com/future-agi/trajectdb/blob/main/src/query/executor/linked_rls.rs) decodes a row group, its compressed frame, its decompressed size and each decoded span count against `max_query_memory_bytes`, so one large row group can exceed a small budget even for a single trace. The reader releases each frame and span reservation before moving to the next.

| Column | Type | Description |
| :--- | :--- | :--- |
| `score_id` | `String` | Unique score/annotation identifier |
| `trace_id` | `String` | Target trace ID |
| `span_id` | `Nullable(String)` | Target span ID (`NULL` for trace-level scores) |
| `name` | `String` | Metric/rubric name (e.g. `faithfulness`, `correctness`, `hallucination`, `human_review`) |
| `value_num` | `Float64` | Numeric score value (e.g. `0.0..=1.0` or `1..=5`) |
| `value_bool` | `Bool` | Boolean pass/fail grade |
| `value_cat` | `String` | Categorical label (e.g. `'good'`, `'unsafe'`, `'hallucinated'`) |
| `pass` | `Bool` | Effective boolean pass verdict |
| `source` | `LowCardinality(String)` | `HUMAN`, `LLM_JUDGE`, `PROGRAMMATIC`, `RLVR`, `GUARDRAIL`, `API` |
| `experiment_id` | `String` | Linked evaluation experiment ID |
| `dataset_item_id` | `String` | Linked dataset item ID |
| `evaluator_version` | `String` | Version of the evaluator that produced the result |
| `rationale` | `String` | Judge explanation, reviewer comment, or structured justification |
| `created_ns` | `Int64` | Creation timestamp in Unix nanoseconds |

### Score Identity & LWW Upsert / Delete Rules

Every score write path — REST `POST /api/v1/scores`, ClickHouse HTTP `INSERT INTO scores` (and aliases `eval_results`, `annotations`, `tracer_eval_logger`, `tracer_eval_logger_v2`, `model_hub_score`), and ClickHouse Native TCP `INSERT` on a single node derive `score_id` in this order (cluster mode differs; see below):

1. Explicit `score_id` or `id` (used as given).
2. `idempotency_key` or `dedup_key` (deterministically hashed with the tenant scope).
3. Deterministic hash of `(tenant_scope, trace_id, span_id, name, version_tag)` when an evaluator version and/or version stamp (`version_ns`, `_version`, `_peerdb_version`, or `updated_at`) is present. The evaluator version is the first non-empty of `evaluator_version`, `custom_eval_config_id`, `config_id`, `annotator_id`, `annotator` or `version`.
4. Random `sc_<hex>` ID when none of the above is provided.

Important consequences:

- Sending a new `_version`, `_peerdb_version`, `version_ns`, or `updated_at` **without** `score_id`/`id` or `idempotency_key`/`dedup_key` hashes the new version into a **new** `score_id`, creating an additional score row instead of replacing the earlier one (and an ID-less `is_deleted: 1` tombstones that newly derived ID without removing earlier rows).
- To update (re-grade) or delete (`is_deleted: 1`) an existing score, always resend the **same `score_id`** (or the **same `idempotency_key`**).
- The `POST /api/v1/scores` response `201 {"upserted":N}` reports the number of rows received in the request, not the number of existing scores replaced or removed.

**Cluster mode.** A coordinator assigns `score_id` before routing each row, with three differences: after `idempotency_key`/`dedup_key`, a request `Idempotency-Key` header combined with the row's position in the request is used; `created_ns` and `created_at` also count as version stamps; and there is no random fallback, so a row with none of these is hashed on `(tenant_scope, trace_id, span_id, name, evaluator_version)`, with the evaluator version defaulting to `v1`. Two id-less, unversioned scores for the same trace, span and name are therefore two rows on a single node but one row through a coordinator.

---

## 4. `conversations` (Alias: `sessions`, `trace_sessions`)

Multi-turn session-level rollup automatically grouping traces by `conversation_id` / `session_id`:

| Column | Type | Description |
| :--- | :--- | :--- |
| `conversation_id` | `String` | Unique conversation identifier |
| `session_id` | `String` | Alias for `conversation_id` |
| `user_id` | `String` | Associated end-user ID |
| `start_ns` | `Int64` | Earliest span timestamp in the conversation |
| `end_ns` | `Int64` | Latest span timestamp in the conversation |
| `trace_count` | `UInt64` | Number of turns/traces in the conversation |
| `span_count` | `UInt64` | Total spans across all turns |
| `duration_ms` | `Float64` | Total wall-clock span of the conversation (`(end_ns - start_ns) / 1e6`) |
| `total_tokens` | `UInt64` | Sum of input + output tokens across all turns |
| `cost_usd` | `Float64` | Total USD cost across all turns |
| `avg_score` | `Nullable(Float64)` | Mean numeric evaluation score across traces in the conversation |

---

## 5. `users` (Alias: `end_users`)

Per-user rollup for unit-economics, abuse detection, and customer-facing analytics. `DESCRIBE users` (and `DESCRIBE end_users`) returns these 16 columns in this order:

| Column | Type | Description |
| :--- | :--- | :--- |
| `user_id` | `String` | End-user identifier |
| `conversation_count` | `UInt64` | Distinct conversations for this user (falls back to `session_id`, then `trace_id`) |
| `trace_count` | `UInt64` | Distinct traces for this user |
| `span_count` | `UInt64` | Total spans executed for this user |
| `total_cost_usd` | `Float64` | Cumulative USD spend for this user |
| `pass_rate` | `Float64` | Fraction (`0.0..=1.0`) of pass/fail scores that passed; `NULL` when the user has none |
| `avg_score` | `Float64` | Mean numeric evaluation score for this user; `NULL` when the user has none |
| `session_count` | `UInt64` | Same value as `conversation_count` |
| `first_seen_ns` | `Int64` | Earliest span start for this user (Unix nanoseconds) |
| `last_seen_ns` | `Int64` | Latest span end for this user (Unix nanoseconds) |
| `active_days` | `UInt64` | Distinct UTC days with at least one span start |
| `total_tokens` | `UInt64` | Sum of `total_tokens` across this user's spans |
| `cost_usd` | `Float64` | Same value as `total_cost_usd` |
| `error_count` | `UInt64` | Spans with `status = 'ERROR'` |
| `score_count` | `UInt64` | Numeric evaluation scores on this user's traces |
| `attributes` | `Map(String, Nullable(String))` | Attributes merged across this user's spans |

---

## 6. `experiments` (Alias: `dataset_runs`)

Tracks offline and online evaluation runs comparing prompts, models, and agent versions:

| Column | Type | Description |
| :--- | :--- | :--- |
| `experiment_id` | `String` | Unique experiment identifier |
| `name` | `String` | Human-readable experiment name |
| `dataset_name` | `String` | Evaluation dataset name |
| `dataset_version` | `UInt64` | Immutable dataset version ordinal |
| `agent_name` | `String` | Evaluated agent name |
| `agent_version` | `String` | Evaluated agent/commit version |
| `model` | `LowCardinality(String)` | Model under evaluation |

---

## 7. `attribute_catalog`

Live metadata catalog of every shredded attribute key observed across `.tseg` `SA02` subcolumns — ideal for powering filter builders and UI autocomplete:

| Column | Type | Description |
| :--- | :--- | :--- |
| `attr_key` | `String` | Flattened attribute key (e.g. `customer.tier`, `gen_ai.system`, `routing.confidence`) |
| `value_type` | `LowCardinality(String)` | Observed shredded type (`STRING`, `FLOAT64`, `INT64`, `BOOL`) |
| `segment_count` | `UInt64` | Number of `.tseg` segments containing this attribute |
| `non_null_rows` | `UInt64` | Total spans carrying a non-null value for this key |
| `min_num` | `Float64` | Global minimum numeric value (for numeric attributes) |
| `max_num` | `Float64` | Global maximum numeric value (for numeric attributes) |

Local queries without span policies read `SA02` metadata for shredded columns and scan shared-tail buckets (decoding stored tail values per segment) for overflow and mixed-type keys once segments are reconciled and free of soft deletions; in-memory tombstone watermarks retained for late-arrival rejection do not keep unscoped reads off this path. While unreconciled LWW updates or versioned memtable rows exist before compaction, unscoped local queries resolve live versions with bounded-memory radix-partitioned LWW deduplication (splitting hash partitions on demand to stay within `max_query_memory_bytes`), excluding superseded versions and tombstones. With span RLS, the catalog computes statistics from visible spans, including local memtable rows. Project and organization policies can skip unrelated segments; a segment containing multiple tenants still requires row checks. Stateless manifests do not include project membership, so discovery checks every active remote segment header. Version resolution can consult trace indexes in other segments for updates or deletions, then replay discovery if a candidate was superseded.

**Catalog memory.** Deduplication counts against `max_query_memory_bytes` (default 256 MiB). Unscoped local versioned reads partition keys on demand so per-partition deduplication stays within half of the remaining query memory budget. For policy-scoped and stateless reads on a 64-bit server with canonical span IDs in one tenant scope, the approximate reservations are:

| Read path | Reservation |
| :--- | :--- |
| Local under span RLS, no version resolution | 64 bytes per distinct visible span key |
| Versioned local under span RLS or any stateless read under span RLS | 128 bytes per distinct visible candidate key plus 2 bytes per candidate row, including duplicates |
| Additional check for hidden updates or deletions | 48 bytes per distinct candidate trace when not all sources were fully visible |

Other tenant scopes and noncanonical span IDs use full keys, including their strings. Attribute names, statistics and segment bookkeeping also consume budget. The row group being decoded also counts while in use: its compressed frame, its decompressed size and the current span. For example, two million distinct versioned candidates on separate traces can exceed 256 MiB when a second check is needed. SQL returns a budget error rather than partial counts. Autocomplete builds the catalog **before** filtering suggestions, so reducing `prefix` matches or `limit` cannot prevent this error. The HTTP endpoint returns 429 for a query budget error and 504 for an execution deadline error; the MCP tool sets `result.isError` to `true`.

---

## 8. `trajectories` & `memories`

### `trajectories` (Multi-Step Agent Rollouts)

TrajectDB models agent trajectories as ordered trace trees linked to content-addressed Merkle-DAG message prefixes (`context_dag_head`, `context_depth`), evaluation outcomes (`scores`), and RLVR reward signals (`rl_signals`). Query trajectories via `spans`/`traces`, compare runs with ATQL `DIFF TRAJECTORY '<trace_a>' VS '<trace_b>'`, or export DPO/GRPO datasets. See [ATQL & AI Trajectory Queries](../sql/atql-and-ai-queries.md).

For multipart prompts, the [message parts projection](../OTLP_COMPATIBILITY.md#genai-message-parts) determines the visible text. Non-text parts are part of the hashed message, so they can change `context_dag_head` without changing that text.

### `memories` (Cognitive Agent Memory)

| Column | Type | Description |
| :--- | :--- | :--- |
| `memory_id` | `String` | Unique memory record ID |
| `tier` | `LowCardinality(String)` | `WORKING`, `EPISODIC`, `SEMANTIC`, `PROCEDURAL`, `WORLD_MODEL`, or `SKILL` |
| `user_id` | `String` | Owner user ID |
| `agent_name` | `String` | Owning agent name |
| `conversation_id` | `String` | Originating conversation ID |
| `confidence` | `Float64` | Confidence weight (`0.0..=1.0`) |
| `salience` | `Float64` | Retrieval salience score (`0.0..=1.0`) |
| `valid_from_ns` | `Int64` | Bi-temporal validity start timestamp (ns) |
| `active` | `Bool` | Whether the memory is currently active (not superseded/decayed) |
| `content` | `String` | Memory text content |

---

## 9. Online Schema Extensions on `spans` & `scores` (`ALTER TABLE`)

Unlike rigid observability stores where adding a custom first-class column requires re-indexing or migrating to a separate table, TrajectDB supports **zero-rewrite online `ALTER TABLE`** directly on `spans` and `scores` (persisted atomically in `builtin_schema_extensions.json`, replicated via Multi-Raft `ExecuteDdl`, and synced to Stateless S3). The next statements change the schema. Run them only against a temporary server.

<!-- test -->
```sql
-- 1. Add strongly-typed first-class columns to built-in spans and scores
ALTER TABLE spans
    ADD COLUMN IF NOT EXISTS customer_region LowCardinality(String) DEFAULT 'us-east-1',
    ADD COLUMN IF NOT EXISTS billing_cost_cents Int64 DEFAULT 0,
    ADD COLUMN IF NOT EXISTS metadata_json JSON;

ALTER TABLE scores
    ADD COLUMN IF NOT EXISTS reviewer_team LowCardinality(String) DEFAULT 'qa-core';

-- 2. Rename a column in O(1) — preserves stable attr_key so historical spans stay readable
ALTER TABLE spans RENAME COLUMN customer_region TO region;

-- 3. Widen/change column type or default (lazy coercion on read)
ALTER TABLE spans MODIFY COLUMN billing_cost_cents Float64 DEFAULT 0.0;

-- 4. Clear historical values written before this CLEAR (advances spans write-order clear epoch)
ALTER TABLE spans CLEAR COLUMN metadata_json;

-- 5. Remove an extension column (core built-in columns are protected from DROP/RENAME)
ALTER TABLE spans DROP COLUMN IF EXISTS metadata_json;

-- 6. Verify live schema (also dynamically reflected over ClickHouse Native TCP :9000 INSERT)
DESCRIBE spans;
```

!!! info "Core Column Protection"
    Core built-in columns (`trace_id`, `span_id`, `start_ns`, `cost_usd`, etc.) cannot be dropped or renamed, guaranteeing SDK, OTLP, and rollup compatibility. Extension columns enforce RBAC (WRITE on the target table) and are automatically captured in atomic BLAKE3 `BACKUP`/`RESTORE`.

### Protected extension names

Generated from `is_core_builtin_column` in `src/engine.rs`. These are the names checked for conflicts when altering extensions. The separate catalog for `system.columns` and `SHOW CREATE TABLE` can omit protected names such as `scores.evaluator_version`. The query catalog can also contain aliases and attributes outside the extension registry; check a known record when selecting attribute-backed fields.

<!-- generated-sql -->

| Table | Names protected from extension DDL |
| --- | --- |
| `spans` | `trace_id`, `span_id`, `parent_span_id`, `session_id`, `conversation_id`, `user_id`, `agent_name`, `agent_version`, `generation_id`, `rollout_group_id`, `embodiment_id`, `name`, `operation_name`, `kind`, `provider`, `model`, `start_ns`, `end_ns`, `start_time`, `end_time`, `duration_ns`, `duration_ms`, `ttft_ms`, `status`, `status_message`, `finish_reason`, `input_tokens`, `output_tokens`, `total_tokens`, `cache_read_tokens`, `cache_write_tokens`, `reasoning_tokens`, `cost_usd`, `step_index`, `tool_name`, `mcp_method`, `mcp_resource_uri`, `context_depth`, `output_text`, `tool_args`, `tool_result`, `experiment_id`, `dataset_item_id`, `tags`, `attributes`, `events` |
| `scores` | `score_id`, `trace_id`, `span_id`, `name`, `value_num`, `value_bool`, `value_cat`, `pass`, `source`, `experiment_id`, `dataset_item_id`, `rationale`, `created_ns`, `evaluator_version`, `attributes`, `metadata` |

<!-- /generated-sql -->

---

## Related Documentation

- [Data Types Reference](data-types.md) — All 28+ SQL & ClickHouse types
- [Table Engines & Storage](table-engines.md) — Custom `.ctseg` tables, MergeTree engines & LWW semantics
- [System Tables Reference](system-tables.md) — Introspect all built-in and custom tables via `system.*`
- [OTLP & OpenInference Compatibility](../OTLP_COMPATIBILITY.md) — Automatic `gen_ai.*`, `mcp.*`, and `fi.*` attribute promotion
