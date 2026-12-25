# Changelog

All notable changes to TrajectDB are documented in this file.

## [Unreleased]

### Added

- **Rule-based retention (`RetentionPolicy.rules`):** Added `RetentionRule` and public `RetentionPolicy.rules` field so trace-scoped overrides apply consistently across entire traces.

### Changed

- **Python SDK `span()` snapshots `input_messages` at entry:** `TrajectClient.span()` copies `input_messages` when the `with` block starts in both sync and batch modes, so mutating or appending to the caller's list inside or after the block does not alter the recorded prompt; store the model answer in `sp["output_text"]` and assign `sp["input_messages"] = ...` inside the block to replace the prompt. `BatchSpanProcessor.enqueue()` also synchronizes queueing with `close()`/`shutdown()` so spans ending during close are accounted for as exported, failed, or dropped.
- **`GET /api/v1/traces/{id}` (`tree`, `spans`, `replay`) RLS:** Non-superuser requests on main or named branches now evaluate caller row-level security policies instead of returning unfiltered spans.
- **Bounded Iceberg refresh deduplication (`ICEBERG_SEEN_CACHE_CAP`):** Compaction respects plain `FROM spans` incremental schedule watermarks so flushed segments are never merged back across a pruned watermark, and unprunable incremental schedules fail closed (`ResourceExhausted`) at 65,536 tracked fingerprints instead of evicting FIFO.

- **Timed object-store publication enabled by default (`1,000 ms`):** `trajectdb serve --object-store-primary` now defaults `--object-store-publish-interval-ms` / `TRAJECTDB_OBJECT_STORE_PUBLISH_INTERVAL_MS` to `1000` (previously `0` / off). Helm exposes the same setting via `objectStore.publishIntervalMs` (default `1000`). Set `0` to restore size-triggered/manual flush cadence. Because each timed flush checkpoints and rotates a local WAL segment into `wal_archive/`, writes at or above once per second reach the default `4,096`-segment archive cap after roughly `68` minutes (vs. hours to days previously); object-store-primary flushes write no `pitr_base/`, so `RESTORE PITR` fails closed after pruning and WAL-shipping followers that fall behind must re-seed from a snapshot.

## [1.12.0] - 2026-12-14 — Hello world

Hello world. TrajectDB is now open source under the Apache License 2.0 at
[github.com/future-agi/trajectdb](https://github.com/future-agi/trajectdb).

TrajectDB is a Rust database for AI agent trajectories, evaluations, embeddings,
voice and multimodal telemetry, robotics data and arbitrary disk-backed tables.
It runs as a single binary, as a distributed cluster on object storage, or embedded
in an application.

### What is in this release

- **Columnar storage, search and vectors:** columnar span segments with bit-exact
  lossless codecs, BM25 full-text search, JSON attribute shredding, IVF/RaBitQ vector
  search and SQL-native hybrid search (`RRF(BM25_SCORE(...), COSINE_DISTANCE(...))`).
- **Compute-storage separation and distributed serving:** stateless S3/GCS-primary
  compute, read replicas, a coordinator with Multi-Raft shards and WAN geo-replication.
- **Ecosystem wire compatibility:** ClickHouse HTTP and native TCP (`:9000`), PostgreSQL
  wire protocol (`:5432`), OTLP gRPC and HTTP, Arrow Flight SQL, MCP JSON-RPC, a native
  PostgreSQL CDC mirror (`pg-mirror`) and the browser-based TrajectDB Studio.
- **AI trajectories:** the `TRAJECTORY` pattern operator, incremental rollup and
  materialized views, evaluation scores, rollout forests and training-data export.
- **Security and compliance:** TLS and mTLS, API-key, OIDC and row-level security,
  transparent data encryption with KMS integration, crypto-shredding for GDPR erasure,
  signed compliance reports and a tamper-evident audit log.
- **Edge and embedded:** TrajectDB Edge, the embedded `.tdb` file format, a WebAssembly
  build, and SDKs for Python, TypeScript, Go, C/C++, ROS 2, Swift and Kotlin.

### Notable changes before the public release

- Branch span overlays are keyed by trace and span ID. `branches/catalog.json` moves
  to version 2, which older binaries refuse to open; a bare span-ID tombstone that
  matches spans in two traces now fails with an error that asks for the trace.
- `CREATE MATERIALIZED VIEW` (incremental) rejects group keys and aggregate arguments
  the view cannot compute per row. Recreate existing views built with `JOIN`, `HAVING`,
  `DISTINCT` or such keys.
- Weekly `toStartOfInterval` buckets start on Monday. Drop and recreate (`POPULATE`)
  incremental views keyed by `INTERVAL n WEEK`, and drop new weekly views before
  downgrading.
- With `--pii-redact`, `user_id` and its OTLP aliases no longer card-redact numeric IDs
  that pass the Luhn check. Spans stored earlier keep `[REDACTED_CARD]`.
- OTLP spans with `gen_ai.operation.name=embeddings` are stored as `EMBEDDING`.
  Spans stored earlier keep their kind.
- Score materialized views see a rationale without its internal metadata suffix, and
  a score write that carries a project also retires the unscoped row for that score.
- On the ClickHouse HTTP and native TCP ports, a `\xHH` escape with `HH` from `80` to
  `FF` in a single-quoted string decodes to the character U+0080..U+00FF.

See [upgrades](docs/operations/upgrades.md) before upgrading an existing deployment, and
the [documentation](https://future-agi.github.io/trajectdb/) for everything else.
