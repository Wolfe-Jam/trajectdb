# Replacing ClickHouse, External PeerDB Containers & Vector DBs with TrajectDB

TrajectDB is **purpose-built and deeply optimized for LLM/AI agent trajectories, conversations, evaluations, embeddings, multimodal/voice telemetry, and robotics** — AND gives you **ClickHouse-style table creation, disk-paged `.ctseg` V2 custom tables (bounded write memtables & lazy segment reads), zero-rewrite online `ALTER TABLE` schema evolution (across both custom tables and built-in `spans`/`scores`), and semi-structured `JSON`/`Dynamic` flexibility**. You never have to choose between an AI-native trajectory engine and general-purpose ClickHouse agility: replace ClickHouse analytics/observability + standalone PeerDB/Debezium/Temporal CDC containers + Vector DB + Search Cluster + `trajectory_items` + media blob workers with a **single Rust binary** (the default `full` build has 13 direct dependencies, including `ring`, and pulls in `zstd-sys` transitively, links dynamically against `glibc` in `Dockerfile`, and is checked in CI with `cargo audit` / `cargo deny` (see [Limits](#limits)); only `--no-default-features --features edge` is a zero-dependency pure-Rust build) backed by S3/GCS/MinIO object storage and consuming from existing Kafka/NATS brokers, featuring **fuzz-hardened Native ClickHouse TCP (`:9000`) & HTTP (`:4318`) protocol parity**, **Incremental `AggregatingMergeTree` MVs**, **ClickHouse Dictionaries**, **native PostgreSQL logical replication (`trajectdb pg-mirror`, in the 1.12.0 release)**, **Lossless Arbitrary-String IDs**, and a **resumable SQLite-checkpointed migrator & `--shadow-diff` parity engine**.

Use an isolated copy of your source to rehearse the migration. The [Python migrator](https://github.com/future-agi/trajectdb/blob/main/deploy/migration/clickhouse_to_trajectdb.py) reads ClickHouse over HTTP, transforms spans and scores, and sends other rows to matching custom tables. It does not create those tables, mirror live changes or switch your application.

> **Check retention before loading data.** Custom-table TTL deletes matching rows during explicit compaction. Strip TTL tiering and rollup rules before replaying DDL, because current builds reject TTL rules that use TO VOLUME, TO DISK, RECOMPRESS or GROUP BY. Older builds can treat the first TTL interval as an unconditional delete, ignore the TTL DELETE WHERE condition and approximate months and years.

## Plan the migration

1. [Create tables first and map the source](operations/clickhouse-source-schema.md). Keep stable IDs, version columns and tenant keys. Confirm the source engine supports `FINAL`.
2. Test your clients and replay representative reads in staging. Include errors, duplicate IDs, empty sets, nulls, time boundaries and large partitions.
3. [Rehearse the cutoff backfill and resume](operations/production-cutover-runbook.md). Run the [aggregate parity spot-check](operations/clickhouse-verification.md) on an isolated copy **before dual-write**. Compare the full projected data by day.
4. Start dual-write, backfill through the cutoff plus overlap, reconcile late arrivals and compare shadow reads. Use the [cutover and rollback runbook](operations/production-cutover-runbook.md) for the read switch.
5. [Tune after migration](operations/clickhouse-tuning.md) with the same data and query mix.

---

## 1. Architectural Boundary: What TrajectDB Replaces vs. What Stays External

| Layer | Replace with TrajectDB? | Why |
| :--- | :--- | :--- |
| **ClickHouse Observability & Custom Analytics Cluster** (`spans`, `observations`, `tracer_observation_span_v2`, `traces`, `trace_sessions`, `end_users`, Rollup MVs, Dictionaries, arbitrary logging/dataset/metadata/companion `MergeTree` & `ReplacingMergeTree` tables) | **YES (with documented caveats)** | Replaced by `.tseg` columnar segments (16 bit-exact lossless codecs, 11 Split-Block Bloom/trigram skip indexes, `.tidx` `TIX2` Unicode FST inverted index, O(1) `.tdv` Roaring Deletion Vectors), `SA02`/`TB64` shredded attributes, **disk-paged `.ctseg` V2 custom tables** (automatic `BP128`/`Delta-BP128`/`ALP`/`FDBP`+Zstd/`ZDF3` codecs, CRC32C, min/max zone maps, `ORDER BY` sort-on-compact, bounded write memtables & lazy segment reads), **zero-rewrite online `ALTER TABLE` schema evolution** on both custom tables and built-in `spans`/`scores`, **semi-structured `JSON`/`Dynamic` + extra-column promotion**, **Native ClickHouse TCP (`:9000`) + HTTP (`:4318`)**, **Incremental `AggregatingMergeTree` MVs**, and **ClickHouse Dictionaries**. *Caveats:* SQL `ASOF [LEFT] JOIN` is supported. Custom-table `TTL` delete rules delete rows during explicit compaction, and `TTL` tiering and rollup rules are rejected (see [Test retention before compaction](operations/clickhouse-tuning.md#test-retention-before-compaction)); custom-table `CODEC(...)`, `ADD/MATERIALIZE INDEX`, and `ADD/MATERIALIZE PROJECTION` query rewrites remain metadata-only DDL; full-table `UPDATE`/`DELETE` and `ReplacingMergeTree` compaction currently materialize active rows in memory. |
| **Trajectory / Multi-Turn Prompt Dedup** (`028_trajectory_items.sql` + `input_item_hashes`) | **YES — Superior** | Native BLAKE3 **Merkle-DAG** deduplicates multi-turn conversation prefixes (savings grow with repeated prefixes) backed by 64-partition `DiskHashIndex` + 64 MiB `.tpak` S3 packfiles AND provides automated `ANALYZE CACHE` prompt-cache-bust diagnostics. |
| **External PeerDB / Debezium / Temporal CDC Stack** (`ReplacingMergeTree FINAL`, `_peerdb_version`, `_peerdb_is_deleted`) | **YES — Replaced by Direct Writes + Native `trajectdb pg-mirror` (1.12.0 release)** | **Two honest paths:** (1) **Telemetry, spans, eval scores, annotations, and RL signals** write **directly** to TrajectDB (zero Postgres write + CDC round-trip). (2) **Postgres-owned OLTP tables** that still need relational joins/FKs in Postgres (e.g., datasets, cells, org/project metadata, billing/usage ledgers) **stay in PostgreSQL as source of truth** and mirror into TrajectDB `ReplacingMergeTree` `.ctseg` tables via the built-in **`trajectdb pg-mirror`** logical replication (`pgoutput`) daemon *(in the 1.12.0 release; check `trajectdb pg-mirror --help` on your binary)* — zero PeerDB, Debezium, Temporal, or Kafka Connect containers, drop-in `_peerdb_version`/`_peerdb_is_deleted` or native columns, transactional `EXPORT_SNAPSHOT`, unchanged-TOAST hydration, online `ALTER TABLE ADD COLUMN`, and optional static-KMS `PGCD01` checkpoints. See [Section 4D](#native-postgresql-cdc) for exact supported/unsupported caveats. |
| **Observed Attribute Catalog** (CH catalog tables for UI filter pickers) | **YES — Zero Extra Tables** | `SELECT * FROM attribute_catalog` (aliases: `observed_attribute_keys`, `property_definition_catalog`) and `GET /api/v1/autocomplete` read `SA02` zonemaps directly with strict RBAC/RLS isolation. |
| **Vector DB & Full-Text Search** (`cluster_centroids`, `error_embeddings`, Tantivy/Elasticsearch) | **YES — Native for Telemetry & Agent Search** | Native **`.tidx` (`TIX2`) Unicode Case-Folded Row-ID-aligned FST inverted index** + **RaBitQ++ / SQ8 HNSW (`.thnsw` v3 / `TIV2`)** + SQL-native **`RRF(BM25_SCORE, COSINE_DISTANCE)`** hybrid search + `CLUSTER FAILURES/SPANS/TRACES/USERS/SESSIONS` (replaces separate search/vector sidecars for AI telemetry, evals, and RAG). |
| **Voice / Multimodal / Robotics / RL Storage** | **YES — Superior** | First-class `voice_sessions`, `voice_turns`, `media_tracks`, `POST /api/v1/blobs` (`FM01` FastCDC), `POST /api/v1/media/image` (`TI01`/`FD01`), `sensor_frames`, `MINE DPO`/`GRPO`, `EXPORT LEROBOT`, Arrow Flight SQL & Apache Iceberg v2. |
| **Object Storage (S3/GCS/MinIO) & Message Brokers (Kafka/NATS)** | **NO — Keep & Integrate** | TrajectDB runs **backed by** S3/GCS/MinIO for cold/stateless storage and **consumes from** existing Kafka/NATS brokers via built-in consumers — it does not replace object storage itself or act as a Kafka broker. |
| **SaaS Auth, Billing & UI Chrome** (Users, Orgs, SAML2, Marketplace Billing, Saved Dashboards) | **NO — Keep in Postgres** | Keep transactional OLTP SaaS auth/billing metadata in your existing relational Postgres DB — while storing any analytical logs, billing rollups, eval datasets, RAG metadata, or AI trajectories freely in TrajectDB. |

---

## 2. Native ClickHouse TCP Protocol (`:9000`)

TrajectDB ships a **built-in Rust ClickHouse Native TCP protocol server** (`src/server/clickhouse_tcp.rs`) enabled via **`--clickhouse-tcp-port 9000`** (`TRAJECTDB_CLICKHOUSE_TCP_PORT=9000`) on both **standalone `trajectdb serve` nodes** and **Distributed `trajectdb coordinator` nodes**:

- **Drop-In Driver & CLI Compatibility:** Negotiates ClickHouse wire protocol revisions **`54405..=54460`** (`min(client_rev, 54460)`; a client revision below `54405` gets an exception and the connection closes), supporting Python **`clickhouse_driver`** (`Client(host=..., port=9000)`), **`clickhouse-client`**, and native binary Go/C++/Rust ClickHouse clients for both `SELECT` and binary block `INSERT INTO ... VALUES`. Negotiation alone does not establish driver compatibility, so test your exact driver version.
- **Rust CityHash128 + LZ4 & ZSTD Compressed Framing:** Implements ClickHouse's native compressed block frame `[16B CityHash128][1B method=0x82/0x90][4B compressed_size][4B uncompressed_size][payload]` directly in Rust without ClickHouse C++ FFI (pure-Rust CityHash128 + LZ4; optional ZSTD `0x90` framing uses `zstd-sys` and TLS 1.3 uses `rustls`/`ring` in the default `full` build).
- **Dynamic Schema Evolution & Full 28+ Type Wire Round-Trips:** Reflects online `ALTER TABLE` changes immediately across custom tables and built-in `spans`/`scores` extension columns (`INSERT INTO spans (trace_id, span_id, name, my_added_col) VALUES ...` routes transparently to `ext.attr_key` with type coercion), supports all 28+ `CustomColType` variants (`Vector(N)` as `Array(Float32)`, `SimpleAggregateFunction`, `JSON`/`Dynamic`/`Variant`/`Object`, `Tuple(...)`, `Array(...)`, `Map(...)`, pre-1970 `Date32`, `Decimal` non-finite clamping), and preserves complex wire types cleanly on non-empty TCP `SELECT`s.
- **Native TLS 1.3 (`:9440` / `:9000`):** When `--tls-cert` and `--tls-key` are configured on `trajectdb serve` or `trajectdb coordinator`, every accepted ClickHouse Native TCP connection is wrapped in `rustls` TLS 1.3 with bounded handshake deadlines (compatible with `clickhouse_driver` `secure=True` and `clickhouse-client --secure`).
- **Distributed Coordinator TCP Mode:** Running `trajectdb coordinator --clickhouse-tcp-port 9000` routes ClickHouse Native TCP queries, `INSERT`s, and schema-evolution DDL broadcasts seamlessly across the shard ring / Multi-Raft quorum (hardened with **Raft §9.6 Pre-Vote** and **§4.2.3 Leader Lease**) via `ClickHouseTcpHandler`.
- **Live Per-Query Re-Authorization, Identifier Validation & Anti-Spoof Guard:** Re-verifies caller credentials and RBAC/RLS permissions on **every query** (so revoked API keys, dropped roles, and policy updates take effect immediately on long-lived TCP connections — returning ClickHouse exception `Code: 497` on denial and rejecting `Client::Data` blocks before draining if the caller lacks `can_write`). Strictly validates target table & column identifiers (`is_valid_sql_ident`) before `DESCRIBE`/`INSERT`, enforces up-front RBAC write/table/owner checks & dictionary row tenant RLS, and closes both top-level and JSON-stringified (`metadata`/`resource_attrs`/`attributes_extra`) `__trajectdb_raw_*` smuggling. API keys are never leaked to audit logs.
- **Fuzz-Hardened Wire Decoders & DoS Caps (5,500+ Adversarial Frames Verified):**
  - Verified against a **5,500+ frame deterministic adversarial binary fuzzing suite** (truncated frames, overflowing varints, deep nested types, corrupted LZ4/CityHash128 headers, huge Array/Map offsets, random packet types, and connect/reset storms) with **0 panics, 0 OOMs, 0 hangs, and 0 leaked connection slots**.
  - Enforces **incremental bounded reads** (`read_exact_incremental` — zero upfront multi-MB heap allocations on truncated packets), `MAX_TYPE_NESTING_DEPTH = 16`, `MAX_ELEMENTS_PER_BLOCK = 1_000_000`, `DEFAULT_MAX_BLOCK_ROWS = 1_000_000`, `DEFAULT_MAX_BLOCK_COLUMNS = 4096`, `MAX_COLUMN_NAME_BYTES = 256`, `MAX_COLUMN_TYPE_BYTES = 4096`, `MAX_FIXED_STRING_BYTES = 65_536`, `MAX_QUERY_DECODED_BYTES = 64 MiB`, `DEFAULT_MAX_PACKET_BYTES = 64 MiB`, RAII connection-slot guard (`DEFAULT_MAX_CONNECTIONS = 256`), and up-front rejection of client-supplied `__trajectdb_raw_*` columns.

### Connecting with Python `clickhouse_driver` & `clickhouse-client`

<!-- illustrative -->
```bash
# Start TrajectDB with Native ClickHouse TCP on :9000 (add --tls-cert/--tls-key for TLS 1.3)
trajectdb serve \
  --data ./data \
  --bind 127.0.0.1:4318 \
  --clickhouse-tcp-port 9000 \
  --api-keys-file ./api-keys
```

The Python example uses LZ4 compression, which needs the driver's `lz4` extra: install `clickhouse-driver[lz4]`, not plain `clickhouse-driver`. The [native TCP guide](interfaces/clickhouse-native-tcp.md#python-driver) shows the install command.

<!-- illustrative -->
```python
from clickhouse_driver import Client

client = Client(
    host="127.0.0.1",
    port=9000,
    user="acme_writer",
    password="tdb_acme_rw_secret",
    compression="lz4",      # Rust CityHash128 + LZ4 (0x82)
    # secure=True,          # Enable when server runs with --tls-cert/--tls-key
)

# Binary block INSERT into spans / observations or user-defined custom tables
client.execute(
    "INSERT INTO observations (trace_id, span_id, name, model, duration_ms, cost_usd) VALUES",
    [("550e8400-e29b-41d4-a716-446655440000", "01J9Z4K8M2P5Q7R9S1T3V5W7X9", "chat", "gpt-4.1", 312.5, 0.0042)],
)

# Native TCP analytical query
rows = client.execute(
    "SELECT model, COUNT(*), uniqExact(trace_id), SUM(cost_usd) "
    "FROM observations WHERE model = %(m)s GROUP BY model",
    {"m": "gpt-4.1"},
)
print(rows)
```

<!-- illustrative -->
```bash
# Interactive or batch query via official clickhouse-client
clickhouse-client --host 127.0.0.1 --port 9000 \
  --user acme_reader --password "$TRAJECTDB_API_KEY" \
  --query "SELECT toStartOfInterval(start_ns, INTERVAL 5 MINUTE) AS bucket, COUNT(*) FROM spans GROUP BY bucket ORDER BY bucket DESC LIMIT 10"
```

> **API key file.** `--api-keys-file` takes one `role:key` per line, for example `reader:` followed by a generated key. Send the key in the ClickHouse password field. With a nonempty password, the username is ignored for authorization. An empty password falls back to using the username as the key. The role comes from the server file. Explicitly name each role because the first unnamed key grants admin access.

### Local client test

The [server CLI](interfaces/cli-reference.md) uses `127.0.0.1:4318` for HTTP by default. Enable the optional native listener with `--clickhouse-tcp-port`. The [TCP handshake](https://github.com/future-agi/trajectdb/blob/main/src/server/clickhouse_tcp.rs) negotiates `min(client_revision, 54460)`.

For a local test, run this from an empty directory in Bash. Keep the shell open. Use a separate migration key with the required write permissions for backfills. This example starts a disposable server with a read-only key.

<!-- illustrative -->
```bash
umask 077
export TRAJECTDB_API_KEY="$(openssl rand -hex 32)"
printf 'reader:%s\n' "$TRAJECTDB_API_KEY" > ./demo-keys
trajectdb serve --data ./demo-data --bind 127.0.0.1:4318 \
  --clickhouse-tcp-port 9000 --api-keys-file ./demo-keys &
demo_pid=$!
```

Wait for startup. With `clickhouse-driver[lz4]` installed in the current Python environment (see above), run this in the same shell.

<!-- illustrative -->
```bash
python3 - <<'PY'
import os
from clickhouse_driver import Client
client = Client(host="127.0.0.1", port=9000, user="default",
                password=os.environ["TRAJECTDB_API_KEY"])
print(client.execute("SELECT count(*) FROM spans"))
PY
kill "$demo_pid"
```

Use TLS off the local host. See the [native TCP guide](interfaces/clickhouse-native-tcp.md) and [HTTP API](interfaces/http-rest-api.md).

---

## 3. First-Class ClickHouse SQL Dialect Compatibility

Existing ClickHouse queries that use the syntax and functions below run verbatim against TrajectDB over Native TCP (`:9000`) or HTTP (`:4318`) without rewriting SQL syntax (`src/query/parser.rs`, `src/query/executor.rs`). Most familiar syntax parses, but functions absent from the executor fail at execution, so replay your real queries in staging as described below.

| ClickHouse Feature | TrajectDB Implementation |
| :--- | :--- |
| **Table Aliases** | `spans` (`observations`, `tracer_observation_span`, `tracer_observation_span_v2`), `traces` (`tracer_trace`), `conversations` (`sessions`, `trace_sessions`), `users` (`end_users`), `scores` (`eval_results`, `annotations`, `tracer_eval_logger`, `tracer_eval_logger_v2`, `model_hub_score`), `experiments` (`dataset_runs`), `attribute_catalog` (`observed_attribute_keys`, `property_definition_catalog`) |
| **Clauses & Syntax** | `FINAL` (before/after table alias on `FROM` & `JOIN`), `PREWHERE <expr>`, `[LEFT] ARRAY JOIN <expr> [AS <alias>]`, post-aggregate `arrayJoin(groupArray(...))`, `SELECT * EXCEPT (...)` / `alias.* EXCEPT (...)`, `ANY`/`ALL`/`SEMI`/`ANTI`/`ASOF [LEFT]` JOIN modifiers (`GLOBAL` accepted for dialect compatibility), `GLOBAL [NOT] IN` (incl. multi-column tuple `IN`), lexicographical tuple keyset comparisons `(a, b) < (c, d)`, `expr::Type` & 2-arg `CAST(expr, 'Type')`, typed JSON paths (`col.path.sub.:Type`), postfix `.1`/`.2` tuple access & `[expr]` indexing, `EXPLAIN ESTIMATE`, `UNION DISTINCT`, nested CTEs/set ops in derived subqueries, `LIMIT <n> BY <exprs>`, `LIMIT <offset>, <count>`, trailing `SETTINGS k = v`, `SELECT <expr>` without `FROM` (`__dual__`), backtick identifiers, `[...]` array literals, single & multi-parameter lambdas (`x -> ...`, `(x, y) -> ...`) |
| **Map, Array, Tuple & Lambda Functions** | `attrs_string['k']`, `attrs_number['k']`, `attrs_bool['k']`, `attributes['k']`, `map`, `mapContains`, `mapKeys`, `mapValues`, `mapFilter`, `indexHint`, `arrayJoin`, `arrayMap`, `arrayFilter`, `arrayExists`, `arrayAll`, `arrayFirst`, `arrayFirstIndex`, `arrayLast`, `arrayLastIndex`, `arrayCount`, `arrayElement`, `arrayConcat`, `arrayDistinct`, `arrayCompact`, `arrayFlatten`, `arraySlice`, `arrayPushBack`, `arrayPushFront`, `arrayZip`, `arrayEnumerate`, `range`, `indexOf`/`indexOfAssumeSorted`, `countEqual`, `arrayStringConcat`, `arraySum`/`Min`/`Max`/`Avg`, `arraySort`/`arrayReverseSort`, `arraySplit`, `arrayFold`, `tuple`, `tupleElement`, `tupleConcat`, `length`/`lengthUTF8` on strings/arrays/maps, `splitByChar`, `splitByString`, `empty`/`isEmpty`, `notEmpty`/`isNotEmpty` |
| **Strings, Regex, Conditionals, Safe Casts, Math & Hashing** | `if`, `multiIf`, `ifNull`, `isNull`, `isNotNull`, `toNullable`, `assumeNotNull`, `identity`, `toUUID`/`OrNull`/`OrZero`, `toString`, `toInt64`/`32`/`16`/`8`, `toUInt64`/`32`/`16`/`8`, `toFloat64`/`32`, `toDecimal32`/`64`/`128`, **`toInt32OrZero`**, **`toInt32OrNull`**, **`toInt64OrZero`**, **`toInt64OrNull`**, **`toUInt32OrZero`**, **`toUInt64OrZero`**, **`toFloat64OrZero`**, **`toFloat64OrNull`**, **`cityHash64`**, **`sipHash64`** (pure-Rust SipHash-2-4), **`generateUUIDv4`**, `intDiv`/`intDivOrZero`, `isNaN`/`isFinite`/`isInfinite`/`ifNotFinite`, `lowerUTF8`, `upperUTF8`, `substringUTF8`, `positionCaseInsensitiveUTF8`, `multiSearchAny*`, `replaceOne`/`replaceAll`, `extract`/`extractAll`/`countMatches`, `countSubstrings*`, `notLike`/`notILike`, `trimBoth`/`Left`/`Right`, `startsWith`, `endsWith`, `currentDatabase`, `hostName` |
| **Aggregates, `*State`/`*Merge`, Combinators & Windows** | `any`, `anyLast`, `anyIf`, `anyLastIf`, `minIf`/`maxIf`/`minOrNull`/`maxOrNull`, `uniqExact`/`uniqExactIf`, `uniq`/`uniqIf`, **`groupArray`/`groupArrayIf`**, **`groupUniqArray`/`groupUniqArrayIf`**, `argMax`/`argMin`/`argMaxIf`/`argMinIf` (and `argMin`/`argMax OVER (PARTITION BY ...)`), `countIf`, `sumIf`, `avgIf`, `stddevPop`/`stddevSamp`/`varPop`/`varSamp`, `quantile[s][Exact\|TDigest][If]`, **`*Merge`**, **`*IfMerge`**, **`*MergeIf`** (`countIfMerge`, `countMergeIf`, `sumIfMerge`, `sumMergeIf`, `avgIfMerge`, `minIfMerge`, `maxIfMerge`, `uniqIfMerge`, `uniqExactIfMerge`, `argMinIfMerge`, `argMaxIfMerge`, `quantile[s]*Merge`), plus **inline subquery `*State` -> outer `*Merge`** |
| **Dates, Intervals, JSON & Vectors** | **`toStartOfInterval(ts, INTERVAL N UNIT)`**, **`formatDateTime`**, **`parseDateTimeBestEffort[OrNull]`**, **`parseDateTime64BestEffort[OrNull]`**, **`fromUnixTimestamp`**, **`fromUnixTimestamp64Nano`/`Micro`/`Milli`**, **`now64`**, **`toDateTime64`**, **`toDateTime`**, `dateDiff`, `toUnixTimestamp64Micro`/`Milli`/`Nano`, `toUnixTimestamp`, `toStartOfSecond/Minute/FiveMinutes/TenMinutes/FifteenMinutes/Hour/Day/Week/Month`, `toMonday`, `toRelativeDayNum`, `toYYYYMM`, `toYYYYMMDD`, `today`, `yesterday`, `addDays`/`subtractDays` (`Weeks`/`Hours`/`Minutes`/`Seconds`/`Milliseconds`/`Microseconds`), `JSONHas`, `JSONLength`, `JSONType`, `JSONExtract*`, **`simpleJSONExtractString`/`Raw`/`Int`/`Float`/`Bool`**, **`simpleJSONHas`**, **`toJSONString`**, `cosineDistance` |
| **Dictionaries** | `dictHas`, `dictGet`, **`dictGetOrNull`**, `dictGetOrDefault`, `dictGetString`/`OrDefault`, `dictGetInt64`/`OrDefault`, `dictGetInt32`, `dictGetUInt64`/`OrDefault`, `dictGetUInt32`/`8`, `dictGetFloat64`/`OrDefault`, `dictGetFloat32`, `dictGetUUID`, `dictGetDateTime` |
| **Online Schema Evolution, Mutations & Semi-Structured Types** | Multi-action `ALTER TABLE <t> ADD/DROP/MODIFY/RENAME/CLEAR COLUMN` (on BOTH custom tables AND built-in `spans`/`scores`), `ALTER TABLE <t> UPDATE ... WHERE`, `ALTER TABLE <t> DELETE WHERE`, Postgres `UPDATE <t> SET ... WHERE`, `RENAME TABLE`, `TRUNCATE TABLE`, `JSON`/`Object('json')`/`Dynamic`/`Variant(...)`, `SETTINGS allow_extra_columns = 1`, dot-path nested JSON (`payload.items.0.name`), and automatic promotion of extra columns via `ALTER TABLE ADD COLUMN` |
| **Strict Unknown-Function Guard, Parser Caps & Live Gate G Parity** | Any unrecognized SQL function fails fast with a hard error (`unknown SQL function <name>`) rather than silently evaluating to `NULL`. `ALTER TABLE` parsing enforces strict depth/action caps (`MAX_ALTER_ACTIONS = 256`, `MAX_COL_MODIFIERS = 32`, `MAX_TYPE_DEPTH = 32`, `MAX_PAREN_DEPTH = 64`). `FORMAT JSON` and `FORMAT JSONCompact` infer true ClickHouse column types in `meta` — including `spans`/`scores` extension columns and `JSON`/`Dynamic` custom columns — **even on 0-row results**. Verified live across all 10 production query-builder domains (spans, traces, sessions, users, dashboards, evals, voice calls, agent graphs, property catalog, trajectory hydration) over Native TCP `:9000` (uncompressed & LZ4) in **Gate G**. |

### Replay queries in staging

From ClickHouse `system.query_log`, select successful read-only statements across the reporting period, group by normalized query shape and preserve representative bindings and result types. Remove credentials and sensitive literals. Exclude DDL, writes and external table functions. Replay against the staging data through the same driver and role used by the application. Compare values, nulls, types, errors, row ordering and latency before cutover.

### Unsupported and version-dependent SQL

- Treat `toTimeZone` as unsupported (`date_part` also has [documented alternatives](reference/unsupported-sql.md)). Normalize timestamps to UTC before migration and handle display zones in the application. `toYear`, `toMonth`, `toDayOfWeek`, `toStartOfYear`, `dateAdd`, `log2`, `exp`, and `toTypeName` are implemented in the executor, and a multi-shard coordinator also applies them to merged aggregates (see [post-aggregate expressions](sql/functions-aggregate.md#post-aggregate-expressions-arrayjoin-expansion)); retest queries against your target binary and verify UTC and calendar semantics.
- On built-in `spans` and `traces`, `attributes['k']`, `attrs_string['k']`, `attrs_number['k']` and `attrs_bool['k']` return `NULL` for a missing key, where ClickHouse returns the map's default value (`''` for a `String` map). `DESCRIBE` reports the `attributes` column as `Map(String, Nullable(String))`. Wrap the subscript in `ifNull(..., '')` where a query relies on the ClickHouse default.
- A custom table with its own `Map` column named `attributes`, `attributes_extra`, `attrs_string`, `attrs_number` or `attrs_bool` reads that column in direct queries, unless the query also reads a built-in table and the subscript is unqualified. Some paths still read the table's `attributes` column: replicated or Multi-Raft apply, schema migrations, `TTL ... DELETE WHERE`, the `->` operator, materialized views, and subscripts in a distributed join that shuffles rows between shards. A subscript that a coordinator evaluates reads the table's own column but returns `NULL` for a missing key. See the `Map(K, V)` section of [data types](reference/data-types.md). Rename such columns when you create the TrajectDB schema.
- A parsed `CODEC`, skip index or projection declaration does not guarantee the corresponding ClickHouse physical optimization. Review [table engines](reference/table-engines.md) and the [SQL reference](guides/sql-reference.md).
- On the ClickHouse HTTP (`POST /`) and native TCP ports, single-quoted strings decode backslash escapes as ClickHouse does: `\\`, `\'`, `\"`, `\n`, `\t`, `\r`, `\0`, `\b`, `\f`, `\a`, `\v`, `\e` and `\xHH` decode, a backslash before `/`, `=`, a backtick or an ASCII control character (bytes `0x00`-`0x1F`, such as TAB) is dropped, `\N` is an empty string, and any other backslash pair (`\_`, `\%`, `\.`) keeps its backslash. These cases differ from ClickHouse:
    - A `\xHH` escape with `HH` from `80` to `FF` decodes to the Unicode character `U+0080`..`U+00FF`, stored as two UTF-8 bytes, where ClickHouse stores one raw byte. `length()` and `hex()` of such strings differ from ClickHouse.
    - A `\x` not followed by two hexadecimal digits is a syntax error. ClickHouse also rejects it when the closing quote is one of the next two characters (`'\x4'`), but otherwise reads those two characters as one unspecified byte (`'\xZZ'`).
    - On a Multi-Raft shard, the leader refuses a replicated write (ClickHouse HTTP, or `/api/v1/query` with `X-TrajectDB-Sql-Dialect: clickhouse`) whose string literals use `\/`, `\=`, a backslash before a backtick or a control character, `\N`, or a `\x` without two hexadecimal digits. Replicas apply the log with the earlier rules, which kept those backslashes and kept such a `\x` as typed. Write the decoded character instead (`'/'` for `'\/'`, `''` for `'\N'`).
    - Upgrading: a view or materialized view created with ClickHouse-dialect SQL (the ClickHouse ports, or `X-TrajectDB-Sql-Dialect: clickhouse`) keeps its SQL text, which is parsed again whenever its stored query runs (each read of a view, each refresh of a materialized view): with the current rules, except while a Multi-Raft replica applies a replicated write, which parses it with the earlier rules. In views created before these rules, literals that use `\/`, `\=`, a backslash before a backtick or a control character, or `\N` now decode as ClickHouse decodes them, so such a view can return different values than before the upgrade, and a `\x` without two hexadecimal digits makes the view fail to parse. Recreate such views with the decoded characters written out.

The functions below are ClickHouse functions the executor does not provide; a statement that calls one fails with `unknown SQL function`. The function-inventory test (`tests/function_inventory.rs`) reads this list. It fails when a name on the list becomes known to the executor, and when a corpus under `tests/fixtures/function_inventory/` (currently the ClickBench and JSONBench queries) calls a function that is neither known nor listed here.

<!-- function-inventory: unsupported -->
<!-- illustrative -->
```text
toTimeZone
date_part
```

---

## 4. Incremental `AggregatingMergeTree` MVs, Dictionaries & Generic `ReplacingMergeTree` Tables

### A. Incremental `AggregatingMergeTree` Materialized Views (`src/storage/materialized_views.rs`)

Build real-time ClickHouse rollup pipelines without full-table refreshes:

- **`O(batch)` Incremental `.wal` Persistence:** Appends CRC32C-verified delta frames (`TMVW`) to `<data_dir>/mv_states/<mv_name>.wal` touching **only groups modified by the current batch**, checkpointing atomic `.bin` (`TMVS`) snapshots every `64` batches (or on `FLUSH`).
- **`POPULATE`, Nested Expressions & `*Merge` Combinators:** Supports `CREATE MATERIALIZED VIEW ... TO <target> [POPULATE] AS SELECT ...` with nested ClickHouse expressions (`toInt64`, `toFloat64`, `toUInt64`, `toString`, `coalesce`, `ifNull`, `if`, `toStartOfMinute`/`Hour`/`Day`, `toStartOfInterval`, arithmetic) and queries via `countMerge`, `sumMerge`, `avgMerge`, `minMerge`, `maxMerge`, `uniqMerge`, `uniqExactMerge`, `quantile*Merge`, `argMaxMerge`, and `argMinMerge`.
- **Idempotent LWW Retraction & Multi-Tenant Isolation:** Tracks ingested spans by `SpanLwwKey` + `lww_version` so retries never double-count and higher-version LWW updates or tombstones retract prior reversible contributions. Enforces `owner_role` / `tenant_scope` ownership and blocks shadowing reserved built-in table names.

<!-- illustrative -->
```sql
CREATE TABLE hourly_model_rollups (
    project_id String,
    hour DateTime64(9),
    model LowCardinality(String),
    span_cnt AggregateFunction(count),
    cost_sum AggregateFunction(sum, Float64),
    p95_ms AggregateFunction(quantileTDigest(0.95), Float64),
    uniq_traces AggregateFunction(uniq, String)
) ENGINE = AggregatingMergeTree()
ORDER BY (project_id, hour, model);

CREATE MATERIALIZED VIEW mv_hourly_model_rollups TO hourly_model_rollups POPULATE AS
SELECT
    project_id,
    toStartOfHour(start_ns) AS hour,
    model,
    countState() AS span_cnt,
    sumState(coalesce(cost_usd, 0.0)) AS cost_sum,
    quantileTDigestState(0.95)(duration_ms) AS p95_ms,
    uniqState(trace_id) AS uniq_traces
FROM spans
GROUP BY project_id, hour, model;

-- Query merged rollups at sub-millisecond speed
SELECT
    hour,
    model,
    countMerge(span_cnt) AS spans,
    sumMerge(cost_sum) AS total_cost,
    quantileTDigestMerge(0.95)(p95_ms) AS p95_latency_ms,
    uniqMerge(uniq_traces) AS distinct_traces
FROM hourly_model_rollups
GROUP BY hour, model
ORDER BY hour DESC;
```

### B. ClickHouse In-Memory Dictionaries (`src/storage/dictionaries.rs`)

Enrich telemetry queries in `O(1)` RAM with `CREATE DICTIONARY`, `dictGet*`, `dictGetOrDefault`, `dictHas`, `RELOAD DICTIONARY`, and `DROP DICTIONARY`:

- **Layouts & Sources:** `FLAT`, `HASHED`, and `COMPLEX_KEY_HASHED` backed by ClickHouse/TrajectDB tables or admin-approved `FILE` (`JsonFile`) sources.
- **Security & Multi-Tenancy:**
  - Enforces per-dictionary ownership (`owner_role` / `tenant_scope`) and **per-row tenant RLS filtering** on `dictGet*` / `dictHas` / table reloads.
  - **`FILE` Sources Strictly Admin-Only & Allowlisted:** Non-admin callers are denied (`PermissionDenied`); configure `trajectdb serve --dictionary-allowed-file-dirs` (or `TRAJECTDB_DICTIONARY_ALLOWED_FILE_DIRS`) to enable `FILE` sources on standalone (non-Multi-Raft) servers (`trajectdb serve` refuses `--dictionary-allowed-file-dirs` when Multi-Raft is enabled because local file paths are node-local); paths are canonicalized against configured `allowed_file_dirs`, non-regular files (devices/FIFOs) are rejected, and file reads are bounded to **`MAX_DICT_FILE_BYTES = 32 MiB`** via `Read::take(limit + 1)` **outside** the store write lock.
- **`LIFETIME` Auto-Refresh:** Tracks `last_loaded_epoch_secs` and automatically reloads expired dictionaries on lookup.

<!-- illustrative -->
```sql
CREATE DICTIONARY model_pricing_dict (
    model String,
    tier String DEFAULT 'standard',
    input_cpm Float64 DEFAULT 0.0
)
PRIMARY KEY model
SOURCE(CLICKHOUSE(TABLE 'model_pricing_table'))
LIFETIME(MIN 60 MAX 300)
LAYOUT(HASHED());

SELECT
    model,
    dictGetStringOrDefault('model_pricing_dict', 'tier', model, 'unknown') AS tier,
    COUNT(*) AS calls
FROM spans
WHERE dictHas('model_pricing_dict', model) = 1
GROUP BY model, tier;
```

### C. Disk-Paged `.ctseg` V2 Custom Tables, Zero-Rewrite Schema Evolution & Semi-Structured `JSON`/`Dynamic` (`src/storage/custom_tables.rs`, `src/engine.rs`)

Migrate ClickHouse companion tables, PeerDB CDC targets, application logs, RAG chunk catalogs, and arbitrary analytics tables directly into TrajectDB — with **bounded write memtables, lazy segment reads**, and **zero-rewrite online schema evolution**:

- **Disk-Paged Columnar `.ctseg` V2 Storage:** Bounded write memtable (`65,536` rows / `1,024` WAL frames / `32 MiB` WAL default) flushes atomically to immutable `.ctseg` V2 segments (`CTSG` v2, backwards-compatible with v1 reads) using automatic columnar codecs (`BP128`/`Delta-BP128`, `ALP`, lex-sorted `FDBP`+Zstd, tiled Zstd / `ZDF3`), hardware CRC32C, optional per-tile `TAE2` AEAD encryption, `ORDER BY` sort-on-compact, a stable `col_id` directory, per-column/per-tile min/max zone-map pruning (`scan_rows_filtered`), and crash-safe WAL reset (`flushed_through_seq`), plus transparent backward migration for legacy `.snap` + `.wal` files. *(Memory note: full-table `UPDATE`/`DELETE` mutations and `ReplacingMergeTree` compaction currently materialize active rows in memory. Metadata-only DDL note: `CODEC(...)`, `ADD/MATERIALIZE INDEX`, and `ADD/MATERIALIZE PROJECTION` are persisted in `catalog.json` / `SHOW CREATE TABLE` for migration compatibility, without projection query rewrites. Recognized time `PARTITION BY` expressions split rows into time partitions on flush and compaction; other expressions remain metadata. Custom-table `TTL ... DELETE` rules are enforced during explicit compaction — see [Table Engines](reference/table-engines.md).)*
- **Engines & Types:** `MergeTree`, `ReplacingMergeTree(version, is_deleted)`, `ReplicatedReplacingMergeTree(...)`, and `AggregatingMergeTree` with `AggregateFunction(...)` / `SimpleAggregateFunction(...)`, semi-structured `JSON` / `Object('json')` / `Dynamic` / `Variant(...)`, `SETTINGS allow_extra_columns = 1`, dot-path nested JSON queries (`payload.items.0.name`), and type-coerced LWW `FINAL` deduplication.
- **`ReplacingMergeTree` delete rows (CDC targets):** As in ClickHouse, `OPTIMIZE TABLE ... FINAL`, `VACUUM [TABLE]` and `SYSTEM COMPACT` keep the winning delete row of each key, whether the delete column is the engine's `is_deleted` argument or an `is_deleted` / `_peerdb_is_deleted` column. A lower-version row that a CDC source delivers after the delete therefore stays hidden. Kept delete rows stay on disk only: a `SELECT` from a `ReplacingMergeTree` resolves versions with or without `FINAL`, so it never returns delete rows, unlike ClickHouse, where a `SELECT` without `FINAL` can. Earlier releases dropped delete rows on every explicit compaction. `OPTIMIZE TABLE ... FINAL CLEANUP` drops them and needs the table setting `allow_experimental_replacing_merge_with_cleanup = 1`; after it, a lower-version row inserted later for a deleted key is visible again, as ClickHouse documents. See [Table Engines](reference/table-engines.md).
- **Zero-Rewrite Online Schema Evolution & Mutations (Custom + Built-In `spans`/`scores`):** Multi-action `ALTER TABLE <t> ADD/DROP/MODIFY/RENAME/CLEAR COLUMN`, `ALTER TABLE <t> UPDATE ... WHERE`, `ALTER TABLE <t> DELETE WHERE`, Postgres `UPDATE <t> SET ... WHERE`, `RENAME TABLE`, and `TRUNCATE TABLE` work seamlessly across custom tables — and `ALTER TABLE spans|scores ADD/DROP/MODIFY/RENAME/CLEAR COLUMN` extends built-in telemetry tables with first-class typed columns (`BuiltinColumnExtension`) across SQL, REST, ClickHouse HTTP, and Native TCP `:9000`.
- **Cluster DDL Broadcast, Multi-Raft & Stateless S3 Sync:** Distributed Coordinator broadcasts all schema-evolution and table-mutation statements across shards (`MultiRaftCmd::ExecuteDdl`), and Stateless S3 syncs `builtin_schema_extensions.json` + recursive `catalog_bundle.json` automatically. Enforces `owner_role`/`tenant_scope` RBAC and protects reserved built-in table names.

<!-- illustrative -->
```sql
-- Create a disk-backed ReplacingMergeTree companion table with JSON + extra columns
CREATE TABLE billing_events (
    event_id String,
    trace_id String,
    payload JSON,
    _version UInt64 DEFAULT 1
) ENGINE = ReplacingMergeTree(_version)
ORDER BY (trace_id, event_id)
SETTINGS allow_extra_columns = 1;

-- Evolve schemas online with zero historical .ctseg rewrites (and promote preserved extra fields)
ALTER TABLE billing_events
    ADD COLUMN IF NOT EXISTS region String DEFAULT 'us-east' AFTER trace_id,
    RENAME COLUMN region TO aws_region;

ALTER TABLE billing_events UPDATE aws_region = 'eu-west' WHERE event_id = 'ev_1';
ALTER TABLE spans ADD COLUMN IF NOT EXISTS prompt_version String DEFAULT 'v1';

-- Query nested JSON dot-paths & join custom tables freely with spans/traces/scores
SELECT s.trace_id, s.prompt_version, b.aws_region, b.payload.items.0.name AS item_name
FROM spans s
JOIN billing_events FINAL b ON s.trace_id = b.trace_id;
```

### D. Native PostgreSQL CDC (`trajectdb pg-mirror`) {#native-postgresql-cdc}

> **Version Availability:** `trajectdb pg-mirror` is part of the 1.12.0 release ([changelog](releases/index.md)). A package built before the mirror was added can report the same version, so check `trajectdb pg-mirror --help` on the installed binary, and see the [CLI Reference](interfaces/cli-reference.md#pg-mirror) for the complete flag table and [Mirror PostgreSQL](guides/postgresql-cdc.md) for setup, replication keys, slot recovery, schema changes and parity checks.

| Area | Supported | Unsupported / Operational Caveat |
| :--- | :--- | :--- |
| **Table Keys & Replica Identity** | Tables with a `PRIMARY KEY` or unique `REPLICA IDENTITY USING INDEX` (including PK-changing `UPDATE`s with automatic tombstone emission). An explicit replica identity index sets the mirror key when a table also has a primary key. | Keyless tables, `REPLICA IDENTITY FULL` without a PK, and TOASTed primary-key columns are **unsupported**. |
| **Schema Evolution** | Live `ALTER TABLE ADD COLUMN` (without `DEFAULT` backfill), `DROP COLUMN` and non-key `RENAME COLUMN`. Adding a dropped name back re-creates the destination column empty. `varchar` to `text` or to a longer `varchar` is recorded in place. Other type changes that keep the destination type, such as `int4` to `int8` or a `numeric` precision or scale change, copy the table again from a fresh snapshot. Tables added to the publication later are [copied automatically](guides/postgresql-cdc.md#late-tables). | A changed key or a change to a different destination type (such as `text` to `integer`) stops replication. For a destination shared with another `--table-route-override` source, restarting an interrupted late-table copy, or a type change that needs a new copy, stops the mirror instead and the destination must be rebuilt. `DROP`/`RENAME TABLE` and PK DDL changes require manual migration or re-bootstrap. See the [mirror limits](guides/postgresql-cdc.md#limits). |
| **Logical Replication Protocol** | `pgoutput` v1 by default (`--pgoutput-proto-version` accepts 1–4) with atomic `EXPORT_SNAPSHOT` + Two-Phase Flush-Before-ACK + unchanged-TOAST hydration. | `pgoutput` streaming (`--pgoutput-streaming`, protocol v2+) and prepared transactions (`--pgoutput-two-phase`, protocol v3+) are off by default. Large uncommitted TXs spill to disk above `--tx-spill-threshold-mb` (bounded by `--max-tx-spill-mb`); with spill disabled they are bounded by `--max-tx-buffer-mb` / `--max-tx-buffer-ops`. |
| **Initial Snapshot** | Single consistent `REPEATABLE READ READ ONLY` transaction (`SET TRANSACTION SNAPSHOT`) via `COPY ... TO STDOUT`. | Runs serially on one PostgreSQL connection by default (`--snapshot-parallelism 1`); monitor PG `xmin` horizon and WAL retention when bootstrapping large tables. |
| **Type Mapping** | `BOOL` → `Bool`; `INT2`/`INT4`/`INT8`/`OID` → `Int64`; `FLOAT4`/`FLOAT8` → `Float64`; `NUMERIC`, `UUID`, `DATE`/`TIMESTAMP`/`TIMESTAMPTZ`, `JSON`/`JSONB`, `BYTEA`, text/enums, and PG arrays → `String` (`Nullable(...)` when nullable). | `NUMERIC`, `UUID`, date/timestamp, `JSON`/`JSONB`, `BYTEA`, and **PostgreSQL arrays** are stored verbatim as `String` — specifically, PG arrays are stored as raw PostgreSQL `{...}` literals, **not** JSON arrays. |
| **PostgreSQL TLS (`PgTlsMode`)** | `disable`, `prefer`, `require`, `verify-ca`, `verify-full` via `rustls` (TLS 1.2 + 1.3 STARTTLS). | `require`, `verify-ca`, and `verify-full` all enforce strict WebPKI CA + hostname verification (`verify-full`); pass `--pg-ca-cert` for RDS/Cloud SQL/self-signed CAs. PG client-cert mTLS is **not** supported. |
| **Naming & Identifiers** | ASCII `[a-zA-Z_][a-zA-Z0-9_]{0,62}` identifiers (slots `[a-z0-9_]{1,63}`); `--target-prefix` to namespace target tables. | Colliding reserved TrajectDB built-in names (`users`, `spans`, `traces`, `scores`, etc.) **require** `--target-prefix`; non-ASCII or quoted special-character identifiers are rejected. |
| **Partitioned Tables** | Partitioned tables via a pre-created PostgreSQL 13+ publication `WITH (publish_via_partition_root = true)`. | Do not rely on `--auto-create-publication` for partitioned tables. |
| **Checkpoint KMS & Auth** | Optional local static KMS keyring (`--kms-key-file` / `--kms-key-env`, off by default); `--api-key-file` for Coordinator Bearer auth. | External Vault/AWS/GCP KMS providers are not yet wired into `pg-mirror`. `--api-key-file` expects a **single raw Bearer key** (not a multi-line server `api-keys` file). `pg-mirror` does not use `--drain-secs`. |
| **Parity Check (`--verify-parity`)** | One-shot live `COUNT(*)` comparison against TrajectDB `FINAL` counts; `--verify-parity-deep` also compares digests and keys. | Non-atomic, point-in-time check (best run on quiesced or low-churn tables). Count parity misses changed values; deep parity holds the compared rows in memory. |

These [CLI settings](https://github.com/future-agi/trajectdb/blob/main/src/bin/trajectdb.rs) differ from [library defaults](https://github.com/future-agi/trajectdb/blob/main/src/streaming/pg_cdc.rs):

| Feature | CLI | Rust API |
| --- | --- | --- |
| Protocol and snapshot | `--pgoutput-proto-version 1`, `--snapshot-parallelism 1` | Same defaults |
| Streaming and two-phase commit | `--pgoutput-streaming` and `--pgoutput-two-phase` off | `pgoutput_streaming` and `pgoutput_two_phase` false |
| Transaction spill | `--tx-spill-threshold-mb 32` MiB, `--max-tx-spill-mb 4096` MiB | `tx_spill_threshold_bytes = None`, 4 GiB ceiling if enabled |
| Spill disabled | `--tx-spill-threshold-mb 0` imposes `--max-tx-buffer-ops 250000` and `--max-tx-buffer-mb 64` MiB | Same operation and approximate byte caps |
| Logical heartbeat and hard abort | `--heartbeat-interval-secs` and `--max-slot-lag-hard-abort-mb` off | `heartbeat_interval` and `max_slot_lag_hard_abort_bytes` unset |

A keyless table with `REPLICA IDENTITY FULL` is rejected. A `RENAME COLUMN` on a non-key column is applied to the destination in place. Renaming a key column, a possible rename that cannot be verified against PostgreSQL `pg_attribute`, or a rename while an open transaction has spilled rows for that table to disk (or has spilled so many rows that their tables are no longer tracked) stops replication with an explicit error naming the table. A column name reused after a drop is dropped and added again on the destination, without its earlier values, when the mirror detects the reuse. A reintroduced table can require a fresh bootstrap. A missing prepared transaction buffer stops replication. Preserve the checkpoint and follow the [recovery steps](guides/postgresql-cdc.md).

---

## 5. Lossless Arbitrary-String `span_id` & `trace_id` Preservation

Many ClickHouse and FutureAGI pipelines store **dashed UUIDs** (`550e8400-e29b-41d4-a716-446655440000`), **ULIDs** (`01J9Z4K8M2P5Q7R9S1T3V5W7X9`), or arbitrary string **`ObservationSpan.id`** values rather than 16/32-char lowercase hex OTel IDs:

- **100% Lossless Round-Trips Across All Ingest & Query Paths:** TrajectDB preserves arbitrary-string `trace_id`, `span_id`, and `parent_span_id` losslessly across ClickHouse Native TCP, ClickHouse HTTP, native JSON, and OTLP ingestion (`TraceId::parse_lossless` / `SpanId::parse_lossless`) while still indexing compact 128-bit/64-bit hashes for `O(1)` Bloom & tree lookups.
- **Zero Overhead for Canonical OTel Hex:** Internal `__trajectdb_raw_trace_id`, `__trajectdb_raw_span_id`, and `__trajectdb_raw_parent_span_id` markers are attached **only** when the incoming ID string is non-canonical — canonical lowercase hex OTel IDs incur **0 extra bytes**.
- **Reserved Internal-Attribute Enforcement & Cross-Tenant `SpanLwwKey`:** Any client-supplied internal `__trajectdb_raw_*` or `__trajectdb_rls_scope` attributes or ClickHouse TCP columns are stripped/rejected up front. For stamped rows (written through a role with span RLS policies or by a superuser with `lww_scope`), LWW deduplication and tombstones are keyed by `SpanLwwKey(lww_tenant_scope, trace_id, span_id, raw_span_id)` using the server-stamped RLS scope so two tenants using the same span ID cannot overwrite or delete each other's rows. Legacy unstamped rows fall back to attribute scope (`project_id` > `tenant_id` > `org_id` > `workspace_id`, or empty) and are not backfilled; two unstamped rows with identical IDs and attribute scope share one key (for example during `OPTIMIZE TABLE spans FINAL`). See [consistency and isolation](architecture/consistency.md#identity).

---

## 6. ClickHouse HTTP Protocol & `fi-collector` Parity

TrajectDB's ClickHouse HTTP interface (`GET /` and `POST /` on `:4318` — supported on both **single nodes** AND the **Distributed Coordinator**) provides drop-in driver compatibility (`clickhouse-connect`, `clickhouse-client`, Go/JS/Python ClickHouse HTTP clients, and FutureAGI `fi-collector`):

- **Safe Parameterized Queries (`?param_<name>=<val>`):** Supports ClickHouse `{name:Type}` and Python `%(name)s` placeholders with typed validation and SQL-injection-safe escaping outside string literals.
- **Output Formats & True Typed JSON `meta` (Even on 0 Rows):** `FORMAT JSON` and `FORMAT JSONCompact` emit real ClickHouse `meta` column types (`Int64`, `UInt64`, `Float64`, `Bool`, `DateTime64(9)`, `LowCardinality(String)`, `String`, `Array(Float64)`, etc.) **even when a query returns 0 rows**; `FORMAT TabSeparated` (`TSV`) applies proper ClickHouse escaping (`\\`, `\t`, `\n`, `\r`, `\0`); also supports `JSONEachRow`, `CSV`, `CSVWithNames`, and `Pretty`.
- **ClickHouse Authentication Headers:** Supports **HTTP Basic Auth** (`Authorization: Basic <base64(user:key)>` or `key:`), **`X-ClickHouse-User` / `X-ClickHouse-Key`**, and standard `Authorization: Bearer <key>`, enforcing tenant write-scope RLS (`validate_span_write_scope`) on `INSERT`.
- **Coordinator `POST /` `INSERT` Routing:** `POST /?query=INSERT INTO <table> FORMAT JSONEachRow` sent to the Distributed Coordinator routes automatically across shards (supporting built-in tables AND user-defined custom tables, via Multi-Raft quorum when attached, or `/api/v1/spans/batch` & `/api/v1/scores` with forwarded auth headers and rebalance dual-write support; returns HTTP `400 Code: 60` on unknown tables).
- **Faithful `fi-collector` Schema Mapping (`src/model/span.rs`, `src/model/eval.rs`):**
  - Pure-Rust timestamp parser (`ISO-8601`, ClickHouse `DateTime64`, epoch `s`/`ms`/`us`/`ns`) so `start_time`/`end_time` never fall back to `now()`.
  - Maps `id`, `parent_id`, `end_user_id`, `trace_session_id`, `input` (-> `input_messages` + `attributes["input"]`), `output`, `prompt_tokens`, `completion_tokens`, `cost`, `observation_type`, `latency_ms`, merges `attrs_string`/`attrs_number`/`attrs_bool`/`attributes_extra`/`resource_attrs`/`metadata`, and preserves `_version`, `is_deleted`, and lossless raw `id`/`trace_id`/`parent_id`.
  - Maps `tracer_eval_logger_v2` / `model_hub_score` (`custom_eval_config_id`, `output_float`, `output_bool`, `output_str`, `reason`/`notes`, `annotator_id`, and nil-UUID session-level evals -> deterministic `TraceId(BLAKE3("session:" || session_id)[..16])`).

<!-- illustrative -->
```bash
# Parameterized ClickHouse HTTP query with JSONCompact & X-ClickHouse-Key auth
curl -s -G "http://127.0.0.1:4318/" \
  -H "X-ClickHouse-User: acme_reader" \
  -H "X-ClickHouse-Key: $TRAJECTDB_API_KEY" \
  --data-urlencode "query=SELECT model, COUNT(*) AS n, SUM(cost_usd) AS spend FROM observations WHERE project_id = {proj:String} GROUP BY model FORMAT JSONCompact" \
  --data-urlencode "param_proj=acme_prod"

# Stream JSONEachRow directly into spans / observations / scores / custom tables
curl -s -X POST "http://127.0.0.1:4318/?query=INSERT%20INTO%20observations%20FORMAT%20JSONEachRow" \
  -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  --data-binary @spans.ndjson
```

---

## 7. Resumable Checkpointed ClickHouse → TrajectDB Migrator & `--shadow-diff`

TrajectDB ships a **zero-dependency Python 3 stdlib migration and parity verification engine** at `deploy/migration/clickhouse_to_trajectdb.py`. Create the target custom tables first; the migrator does not create them, mirror live changes or switch your application. For a cutoff backfill with overlap, follow the [cutover runbook](operations/production-cutover-runbook.md).

- **Durable SQLite WAL Checkpoint Journal (`--checkpoint-db`):** Uses **`FINAL`**, **keyset pagination**, and **exact-nanosecond timestamps** to track partition and batch progress locally so interrupted migrations resume cleanly (`--resume`) without re-fetching completed partitions or duplicating spans (ingests via `/api/v1/spans/batch?dedup_span_id=1` and `/api/v1/scores` with deterministic `Idempotency-Key`s, LWW `_version`/`_peerdb_version`, and `is_deleted`/`_peerdb_is_deleted` tombstones; human annotations and human `scores` rows also load through `/api/v1/scores` with `source: "HUMAN"` so source `score_id`, `created_ns`, `version_ns`, and `project_id` are preserved, using `/api/v1/annotations` with a 32-zero `trace_id`, `annotation_id`, and `created_ns` only for live human rows whose `trace_id` is `NULL`, empty, or all zeros without a `session_id`, where `project_id` is omitted, boolean-only values are sent as `"true"`/`"false"` labels, and the rows are reported in `zero_trace_annotations`; live non-human rows without a trace or session, value-less zero-trace ratings, and rows conflicting with a live target record are left out in `left_out_live` with `"status": "incomplete"` and exit code `2`, while deleted rows not live in the target are counted in `left_out_deleted`). Score and annotation checkpoints use `chmig2:` keys; `--resume` refuses an unfinished legacy `chmig:` batch containing human rows and warns (reporting `legacy_batches`) when completed legacy score/annotation batches exist.
- **ClickHouse Query Guardrails:** Enforces `readonly=1` plus `SETTINGS max_execution_time=<N>, max_bytes_to_read=<B>` on every ClickHouse query (defaults 60 s and 500,000,000 bytes). These are per-query caps. Concurrent scans, `FINAL` and retries still load the source, so run against a read-only replica and size `--max-bytes-per-query` above the largest partition as described in [rehearse on a replica](operations/production-cutover-runbook.md#rehearse-on-a-replica).
- **Paired `--shadow-diff` Parity Verification:** Compares ClickHouse vs. TrajectDB on total row counts, error counts, distinct traces, per-model counts/cost/tokens (within `--float-tolerance`), sample span point lookups (`--sample-size`), and scores counts — exiting **`0` when the compared counts, aggregates and sampled spans match** and **`2` on observed drift** (with optional `--output-json` report).

The migrator reads `CLICKHOUSE_USER`, `CLICKHOUSE_PASSWORD` and `TRAJECTDB_API_KEY` from the environment, so export them once from your secret manager instead of passing secrets as arguments. `--ch-password-file` and `--tdb-api-key-file` accept owner-readable files instead. Repeat the same connection flags, tables and batch size in every step, as the [cutover runbook](operations/production-cutover-runbook.md) does.

<!-- illustrative -->
```bash
umask 077
export CLICKHOUSE_USER="${CLICKHOUSE_USER:?set the read-only source user}"
export CLICKHOUSE_PASSWORD="${CLICKHOUSE_PASSWORD:?set the source password}"
export TRAJECTDB_API_KEY="${TRAJECTDB_API_KEY:?set a migration key}"

# 1. Backfill historical spans & scores from a read-only replica (4 parallel partition workers)
python3 deploy/migration/clickhouse_to_trajectdb.py \
  --ch-url http://clickhouse.internal:8123 \
  --ch-database default \
  --ch-user "$CLICKHOUSE_USER" \
  --tdb-url https://trajectdb.internal:4318 \
  --tables spans,scores \
  --batch-size 2000 \
  --workers 4 \
  --checkpoint-db ./migration_checkpoint.sqlite

# 2. Resume after any interruption with the same source, tables and batch size (skips completed partitions)
python3 deploy/migration/clickhouse_to_trajectdb.py \
  --ch-url http://clickhouse.internal:8123 \
  --ch-database default \
  --ch-user "$CLICKHOUSE_USER" \
  --tdb-url https://trajectdb.internal:4318 \
  --tables spans,scores \
  --batch-size 2000 \
  --workers 4 \
  --checkpoint-db ./migration_checkpoint.sqlite \
  --resume

# 3. Run the aggregate parity spot-check before production cutover (exit 0 = compared checks match, exit 2 = drift)
python3 deploy/migration/clickhouse_to_trajectdb.py \
  --ch-url http://clickhouse.internal:8123 \
  --ch-database default \
  --ch-user "$CLICKHOUSE_USER" \
  --tdb-url https://trajectdb.internal:4318 \
  --tables spans,scores \
  --shadow-diff \
  --sample-size 25 \
  --output-json ./shadow_diff_report.json
```

---

## 8. Synthetic Local `1× → 10× → 100×` Load Test

[`dryrun_prod_clickhouse_10x_100x.py`](https://github.com/future-agi/trajectdb/blob/main/deploy/benchmarks/dryrun_prod_clickhouse_10x_100x.py) is a synthetic load test, not a replay of your data. It generates 50,000, 500,000 and 5,000,000 spans and queries them on a local release binary, so build from source first (`cargo build --locked --release`). An optional read-only sample only contributes up to six `attrs_string` entries to each generated span. Export the sample with hard caps (3 s wall time, 50 MB read):

<!-- illustrative -->
```bash
clickhouse-client --query="SELECT * FROM spans LIMIT 1000 FORMAT JSONEachRow \
  SETTINGS max_execution_time=3, max_bytes_to_read=50000000" > prod_sample.jsonl

python3 deploy/benchmarks/dryrun_prod_clickhouse_10x_100x.py \
  --prod-sample-jsonl prod_sample.jsonl --scales 1x,10x,100x
```

---

## 9. Related Guides & Production Playbooks

- [Schema Migrations Playbook](operations/schema-migrations.md) — Run existing ClickHouse `.sql` migration directories directly with `trajectdb migrate` and `system.migrations`
- [Sandbox & Shadow Validation](operations/sandbox-and-shadow-validation.md) — Automated **7-gate** local sandbox ([`deploy/sandbox/run_full_sandbox_validation.py`](https://github.com/future-agi/trajectdb/blob/main/deploy/sandbox/run_full_sandbox_validation.py), Gates A–G including live Gate G production query-builder parity over Native TCP `:9000`) and isolated Kubernetes staging ([`deploy/k8s-sandbox/`](https://github.com/future-agi/trajectdb/tree/main/deploy/k8s-sandbox))
- [ClickHouse Native TCP Guide](interfaces/clickhouse-native-tcp.md) — Wire protocol details, TLS 1.3, LZ4+CityHash128, and `CH_ERR_*` codes
- [Data Types Reference](reference/data-types.md) & [Table Engines & Storage](reference/table-engines.md) — All 28+ SQL types and MergeTree engines
- [Source schema and mapping](operations/clickhouse-source-schema.md), [cutover and rollback](operations/production-cutover-runbook.md), [verification beyond counts](operations/clickhouse-verification.md) and [tuning after migration](operations/clickhouse-tuning.md)

## Limits

The default `full` build has [13 direct dependencies](https://github.com/future-agi/trajectdb/blob/main/Cargo.toml), including `ring` (used for TLS and PBKDF2). [The lockfile](https://github.com/future-agi/trajectdb/blob/main/Cargo.lock) includes `zstd-sys` as a transitive dependency. CI runs `cargo audit` and `cargo deny` against the root `Cargo.lock` ([`deny.toml`](https://github.com/future-agi/trajectdb/blob/main/deny.toml) ignores `RUSTSEC-2026-0543` for `chrono`); unshipped dev tooling under `fuzz/` is excluded from that scan.

## Not supported

The migrator cannot translate arbitrary schemas, replay a query log automatically or guarantee complete equality with `--shadow-diff`. Use the [verification checklist](operations/clickhouse-verification.md) to decide whether to switch reads.
