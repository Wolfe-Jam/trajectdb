# Production Deployment & Operations

This guide covers deploying and operating TrajectDB — **purpose-built for LLM/AI agent trajectories, evals, embeddings & robotics, and flexible like ClickHouse for arbitrary disk-paged tables and online schema evolution** — across **single-node NVMe servers**, **stateless S3 pods (`--stateless-s3`; spans in object storage, other records in local scratch)**, **fuzz-hardened Native ClickHouse TCP (`:9000`) + TLS 1.3**, **multi-shard Multi-Raft quorum clusters**, and **Kubernetes (Helm)** backed by **S3/GCS/MinIO object storage** — plus **unified atomic BLAKE3 `BACKUP`/`RESTORE`**, **Grafana observability**, a [local `SIGKILL` restart harness](#testing-local-recovery), and **rolling upgrades** (zero-downtime only with replicated Multi-Raft shards).

> For OIDC RS256-2048+/HS256 SSO, an indexed BLAKE3 auth cache (the first sign-in of a new OIDC tenant scope takes the database write lock once) & live ClickHouse TCP per-query re-auth, Cross-Tenant `SpanLwwKey` isolation, AWS/GCP/Vault Cloud KMS envelope encryption & live rotation, Tenant-Scoped Media/Blob ACLs, and HMAC-SHA256 hash-chained SIEM audit logs, see [Enterprise Security & Cryptography](enterprise-security.md).

The [default Helm chart](https://github.com/future-agi/trajectdb/blob/main/deploy/helm/trajectdb/values.yaml) runs a single pod per data shard. Each restart makes that shard unavailable and can interrupt the whole Service. Plan a maintenance window or provision replicated shards with `multiRaft.enabled=true` and `multiRaft.replicasPerShard >= 3`. See [rolling upgrades and rollback](#rolling-upgrades-and-rollback) before changing images.

## Choose the deployment

| Deployment | Data and routing | Before accepting writes |
| --- | --- | --- |
| Single server | `serve` uses a persistent data directory for WAL and local data. | Configure TLS and authentication, choose encryption before initial ingestion and arrange off-host backups. |
| Object-store primary | `--object-store-primary` stores segments and manifests remotely. The local directory still carries WAL and identity. | Give each node a stable node ID, dedicated volume and unique object prefix. Protect both sides in the [recovery plan](backup-restore-pitr.md). |
| Stateless S3 | `--stateless-s3` uses remote manifests and local scratch. Async durability can acknowledge buffered data before persistence. | Test sync writes and restart against your actual storage backend. A local directory copy cannot protect the remote dataset. |
| Distributed cluster | The coordinator routes requests to data shards. Raft for topology and Multi-Raft for data use separate processes and identities. | See [Kubernetes prerequisites, cloud overlays and scale-out](kubernetes.md). Rehearse failure and recovery before production traffic. |

Clients send OTLP/HTTP to `POST /v1/traces` on the coordinator, for example `https://trajectdb.trajectdb.svc.cluster.local:4318` for release and namespace `trajectdb`. The coordinator has no gRPC listener. OTLP/gRPC requires a storage node with `serve --grpc-bind`. Bypassing the coordinator can bypass routing and direct writes may be rejected in a replicated deployment. Use the HTTP exporter for cluster ingestion.

---

## 1. Single-Node NVMe Production Tuning (with ClickHouse Native TCP `:9000`)

Launch a hardened storage node with TLS 1.3 (covering HTTPS, OTLP/gRPC, PGwire, and ClickHouse Native TCP `:9000`), RBAC API keys, AES-256-GCM KMS encryption, dedicated health/metrics listener, and bounded query guardrails:

<!-- illustrative -->
```bash
./target/release/trajectdb serve \
  --data /var/lib/trajectdb \
  --node-id trajectdb-nvme-01 \
  --bind 0.0.0.0:4318 \
  --grpc-bind 0.0.0.0:4317 \
  --pg-bind 0.0.0.0:5432 \
  --clickhouse-tcp-port 9000 \
  --health-bind 127.0.0.1:8081 \
  --workers 16 \
  --pg-max-conns 256 \
  --tls-cert /etc/trajectdb/tls/server.crt \
  --tls-key /etc/trajectdb/tls/server.key \
  --api-keys-file /etc/trajectdb/secrets/api-keys \
  --kms-key-file /etc/trajectdb/secrets/kms-keys \
  --block-cache-mb 4096 \
  --max-query-ms 30000 \
  --max-query-memory-mb 1024 \
  --rate-limit-rps 2000 \
  --drain-secs 10 \
  --scrub-interval-secs 3600 \
  --pii-redact
```

Use a writable volume for `/var/lib/trajectdb`. Provision a PEM chain and matching key for the advertised DNS name, a restricted `api-keys` file with one `role:secret` per line and a [storage key](key-management.md). Both TLS and authentication are required for non-loopback data listeners. Keep plaintext health probes private.

### Core CLI Flags & Environment Variables (`trajectdb serve`)

Each flag below can be provided via CLI or its corresponding `TRAJECTDB_*` environment variable (unknown flags are strictly rejected at startup). The [CLI reference](../interfaces/cli-reference.md) and [configuration reference](../reference/configuration.md) list every flag, default and environment mapping per command:

| CLI Flag | Environment Variable | Purpose |
| :--- | :--- | :--- |
| `--data DIR` | `TRAJECTDB_DATA_DIR` | Local NVMe data directory (`wal/`, `wal_archive/`, segments, Merkle packs; scratch/cache only in `--stateless-s3` mode) |
| `--node-id ID` | `TRAJECTDB_NODE_ID` | Stable node identity reported in metrics & logs |
| `--bind ADDR` | `TRAJECTDB_BIND` | Primary HTTP/1.1 + OTLP/HTTP + ClickHouse HTTP + MCP bind address |
| `--grpc-bind ADDR` | `TRAJECTDB_GRPC_BIND` | Native HTTP/2 OTLP/gRPC + Arrow Flight + `grpc.health.v1` bind (`:4317`) |
| `--pg-bind ADDR` | `TRAJECTDB_PG_BIND` | PostgreSQL Wire v3.0 bind (`:5432`) |
| `--clickhouse-tcp-port PORT` | `TRAJECTDB_CLICKHOUSE_TCP_PORT` | ClickHouse Native TCP protocol port (TrajectDB's own Rust protocol code; TLS uses `rustls` with `ring` and ZSTD blocks use C `libzstd` in the default `full` build) (`0` = disabled; e.g. `9000` or `9440`). Automatically wrapped in TLS 1.3 when `--tls-cert`/`--tls-key` are configured. Also supported on `trajectdb coordinator`. |
| `--health-bind ADDR` | `TRAJECTDB_HEALTH_BIND` | Plaintext probe/metrics listener (`/healthz`, `/readyz`, `/metrics`) even when `--bind` enforces mTLS |
| `--workers N` | `TRAJECTDB_WORKERS` | Bounded HTTP worker pool size (default `16` on shards, `32` on coordinator) |
| `--tls-cert` / `--tls-key` / `--tls-client-ca` | `TRAJECTDB_TLS_CERT` / `KEY` / `CLIENT_CA` | TLS 1.3 server cert/key (applies to HTTP, gRPC, PGwire, and ClickHouse Native TCP) and optional client mTLS CA |
| `--api-keys-file PATH` | `TRAJECTDB_API_KEYS_FILE` / `TRAJECTDB_API_KEYS` | One `role:secret` (or raw secret) per line; fail-closed required for non-loopback binds |
| `--kms-key-file PATH` | `TRAJECTDB_KMS_KEY_FILE` / `TRAJECTDB_KMS_KEYS` | Static AES-256-GCM (`TAE2`) KMS `KeyRing` spec |
| `--kms-provider P` | `TRAJECTDB_KMS_PROVIDER` | Cloud KMS envelope provider (`local` \| `vault` \| `aws` \| `gcp`), paired with `--kms-key-id`, `--kms-endpoint`, `--kms-cache-ttl-secs` |
| `--oidc-issuer URL` | `TRAJECTDB_OIDC_ISSUER` | Pure-Rust OIDC/JWT SSO issuer (paired with `--oidc-audience`, `--oidc-jwks-file` or live `--oidc-jwks-uri` TTL/unknown-`kid` auto-refresh, `--oidc-allowed-algs`, `--oidc-role-claim`, `--oidc-tenant-claim`, `--oidc-tenant-column`) |
| `--audit-log-path PATH` | `TRAJECTDB_AUDIT_LOG_PATH` | HMAC-SHA256 hash-chained SIEM audit JSONL path (default `<data_dir>/audit/siem_audit.jsonl`); see the [ledger's limits](enterprise-security.md#siem-log-growth-and-archival) |
| `--block-cache-mb N` | `TRAJECTDB_BLOCK_CACHE_MB` | `LruBlockCache` RAM budget for S3/disk block ranges |
| `--max-query-ms N` | `TRAJECTDB_MAX_QUERY_MS` | Per-query wall-clock timeout guardrail |
| `--max-query-memory-mb N` | `TRAJECTDB_MAX_QUERY_MEMORY_MB` | Per-query memory ceiling guardrail |
| `--rate-limit-rps N` | `TRAJECTDB_RATE_LIMIT_RPS` | Token-bucket HTTP ingress rate limit |
| `--scrub-interval-secs N` | `TRAJECTDB_SCRUB_INTERVAL_SECS` | Background CRC32C + BLAKE3 bit-rot scrubber interval |
| `--wal-fsync-every N` | `TRAJECTDB_WAL_FSYNC_EVERY` | WAL fsync cadence: **`1` = always (durable default)**, `0` = buffered, `N` = every `N` commits |
| `--compression-profile P` | `TRAJECTDB_COMPRESSION_PROFILE` | Lossless compression profile (`fast` \| `balanced` \| `max_ratio`; default `balanced`) |
| `--pii-redact` | `TRAJECTDB_PII_REDACT` | Enable automatic PII redaction on ingest and in SQL previews (see [span PII redaction](#span-redaction)) |
| `--object-store URI` | `TRAJECTDB_OBJECT_STORE` | S3/MinIO/local object store URI (e.g. `s3://bucket/prefix`) |
| `--object-store-primary` | `TRAJECTDB_OBJECT_STORE_PRIMARY` | Object-store-first mode (NVMe cache, zero-copy S3 mount): segments and manifests live in the object store, while the local `--data` directory still carries WAL and node identity |
| `--stateless-s3` | `TRAJECTDB_STATELESS_S3` | **Stateless S3 Server Mode:** writes spans to object-store micro-segments with incremental delta manifests + compaction, inline TraceId Bloom pruning, S3-persisted state objects (`kms_envelopes.json`, `rbac_state.json`, `scores_state.json`, `catalog_bundle.json`, `builtin_schema_extensions.json`), and S3 tombstones. No span `.wal`/`.tseg` files are written to `--data`. The WAL and evaluation store use a per-process scratch directory, so memories, sensor frames, plans and voice turns are lost on restart. |
| `--stateless-s3-durability MODE` | `TRAJECTDB_STATELESS_DURABILITY` | Stateless S3 durability mode: **`sync`** (default — awaits durable S3 PUT + optimistic CAS manifest commit before ACK) or **`async`** (bounded RAM buffer + background timer flush via `TRAJECTDB_STATELESS_FLUSH_INTERVAL_MS`). |
| `--stateless-s3-snapshot-every N` | `TRAJECTDB_STATELESS_SNAPSHOT_EVERY` | Full manifest checkpoint cadence in stateless S3 mode (default: **`64`**; intermediate commits write compact incremental delta manifests). |
| `--multi-raft-shard-id N` | `TRAJECTDB_MULTI_RAFT_SHARD_ID` | Data shard ID hosted on this Multi-Raft replica (auto-derived from `POD_NAME` ordinal in K8s) |
| `--multi-raft-node-id N` | `TRAJECTDB_MULTI_RAFT_NODE_ID` | Replica node ID (`>= 1`) within the Multi-Raft shard group |
| `--multi-raft-bind ADDR` | `TRAJECTDB_MULTI_RAFT_BIND` | Multiplexed Multi-Raft TCP/TLS bind address (default port `7200` in Helm). Peers authenticate with mutual TLS (`--tls-client-ca`, `mtls`), over TLS with the shared peer token (`--raft-peer-token` / `TRAJECTDB_RAFT_PEER_TOKEN`, `tls_token`), or over plaintext with the shared peer token on loopback / `--allow-insecure-bind` (`token`; no per-node identity binding in token modes). A non-loopback bind with neither client CA nor peer token is refused unless `--allow-insecure-bind` is passed. See [Multi-Raft peer authentication](enterprise-security.md#multi-raft-peer-authentication) |
| `--multi-raft-peers SPEC` | `TRAJECTDB_MULTI_RAFT_PEERS` | Peer addresses `1=h1:7200,2=h2:7200,3=h3:7200` (plus `--multi-raft-{ca,client-cert,client-key,sni,heartbeat-ms,election-timeout-ms}`) |

### Span PII redaction {#span-redaction}

Pass `--pii-redact` or set `TRAJECTDB_PII_REDACT=1` to redact emails, API keys, SSNs and Luhn-valid card numbers in ingested spans. [Redaction](https://github.com/future-agi/trajectdb/blob/main/src/model/pii.rs) covers the `name`, `operation_name`, `status_message`, `finish_reason`, `tool_name`, `mcp_method`, `mcp_resource_uri`, `output_text`, `tool_args` and `tool_result` columns, message roles, names, contents and parts, tool-call names and arguments, tags, every string value nested in attributes, and event names and attribute values. Attribute keys, trace and span IDs, internal raw-ID attributes, the server-stamped row-level security scope attribute and all-digit `_version` or `_peerdb_version` strings are kept as received. Emails, API keys, SSNs and Luhn-valid card numbers of 13 to 19 digits are replaced with `[REDACTED_EMAIL]`, `[REDACTED_API_KEY]`, `[REDACTED_SSN]` and `[REDACTED_CARD]`.

Identifier fields keep single-token ungrouped numeric IDs (such as 19-digit snowflake user IDs or `4111111111111111`), two-part timestamp/date-sequence IDs (such as `1765555200000-4`, `1765555200-0004`, or `20261222-123451`), and date-prefixed IDs (such as `2026-12-22-1234568`) intact so `DELETE USER` and identifier joins still match them, while redacting card numbers whenever the value contains whitespace (free text) or uses multi-group card formatting (at least three digit groups with 3 to 6 digits in every non-final group, such as `4111-1111-1111-1111` or `3782-822463-10005`). Emails, API keys and SSNs in these fields are always redacted. The identifier fields are the columns in the table below, tool-call IDs in input messages (a message's `tool_call_id`, the `id` of each of its tool calls and the `id` of its `tool_call` and `tool_call_response` parts), and string span attributes under any key in the table. Each column's keys are its own name and every OTLP attribute that fills that column. Arrays and objects under those keys, and all span event attributes, still get full card-number detection.

| Column | Span attribute keys |
| --- | --- |
| `user_id` | `user_id`, `enduser.id`, `user.id`, `fi.user.id`, `langfuse.user.id`, `trajectdb.user_id`, `voice.caller_id`, `livekit.participant.identity`, `rtc.participant_id`, `botx.operator_id`, `traceloop.association.properties.user_id` |
| `session_id` | `session_id`, `session.id`, `fi.session.id`, `langfuse.session.id`, `mcp.session.id`, `mcp.session_id`, `gen_ai.conversation.id`, `voice.session_id`, `livekit.room.sid`, `rtc.room_id`, `call.id`, `botx.session_id`, `traceloop.association.properties.session_id` |
| `conversation_id` | `conversation_id`, `gen_ai.conversation.id`, `fi.session.id`, `langfuse.session.id`, `voice.conversation_id`, `voice.session_id`, `call.id`, `livekit.room.name`, `session.id` |
| `generation_id` | `generation_id`, `trajectdb.generation_id`, `rl.generation_id`, `botx.policy.version`, `robot.policy.version`, `policy.generation_id` |
| `rollout_group_id` | `rollout_group_id`, `trajectdb.rollout_group_id`, `rl.group_id`, `botx.episode_id`, `lerobot.episode_id`, `robot.episode_id`, `eval.task_id` |
| `embodiment_id` | `embodiment_id`, `trajectdb.embodiment_id`, `botx.embodiment_id`, `botx.robot_id`, `robot.embodiment_id`, `robot.id`, `robot.serial`, `lerobot.robot_type`, `device.id`, `device.serial` |
| `experiment_id` | `experiment_id`, `trajectdb.experiment_id`, `eval.experiment_id` |
| `dataset_item_id` | `dataset_item_id`, `trajectdb.dataset_item_id`, `eval.dataset_item_id` |
| `agent_name` | `agent_name`, `gen_ai.agent.name`, `agent.name`, `voice.agent.name`, `botx.agent_name`, `robot.agent_name`, `service.name` |
| `agent_version` | `agent_version`, `gen_ai.agent.version`, `voice.agent.version`, `botx.firmware.version`, `service.version` |
| `model` | `model`, `gen_ai.request.model`, `gen_ai.response.model`, `llm.model_name`, `voice.model`, `voice.asr.model`, `voice.tts.model`, `botx.policy.model`, `robot.policy.model` |
| `provider` | `provider`, `gen_ai.provider.name`, `gen_ai.system`, `llm.provider`, `voice.provider`, `voice.asr.provider`, `voice.tts.provider`, `botx.vendor` |

OTLP fills some of these columns from attributes that can hold free text, such as `service.name`, `service.version`, `livekit.room.name`, `device.serial`, `robot.serial` and `lerobot.robot_type`. A card number in such a value is redacted, in the attribute and in any column filled from it, when the value contains whitespace (for example `dispute 4111 1111 1111 1111`) or when the card number uses multi-group card formatting (at least three digit groups with 3 to 6 digits in every non-final group, for example `4111-1111-1111-1111` or `3782-822463-10005`). Ungrouped single-token numeric values (such as `4111111111111111` or `1765555200000000002`), two-part `<timestamp>-<seq>` / `<YYYYMMDD>-<seq>` IDs (such as `1765555200000-4` or `20261222-123451`), and date-prefixed IDs (such as `2026-12-22-1234568`) are stored unredacted. Spans stored by an earlier build keep such values as originally stored.

Check these effects before enabling redaction:

- A `user_id` that is an email address is stored as `[REDACTED_EMAIL]`, the same value for every such user. `DELETE USER` with the original address then matches none of that user's spans, and a row-level security policy on `user_id` compares its value with the stored, redacted one.
- A `user_id` that contains whitespace and a Luhn-valid number of 13 to 19 digits has that number stored as `[REDACTED_CARD]`. `DELETE USER` with the original value then matches none of that user's spans, and different users can share the stored value.
- The tenant attributes `project_id`, `tenant_id`, `org_id` and `workspace_id` are redacted like other attributes, card numbers included. Geo-residency checks see the values as received, but the last-write-wins scope of a row without a server-stamped scope is read after redaction. Spans with the same trace and span IDs under different email-, card- or SSN-shaped tenant values can then be deduplicated as one row.
- A tenant value that redaction rewrites, such as a card- or SSN-shaped ID, becomes a marker that is not a valid tenant ID. The local write succeeds, but the span is left out of WAN geo-replication without an error.

Spans that the server ingests and queues for WAN geo-replication are redacted the same way before they enter the outbound queue.

With `multiRaft.enabled=true`, a shard redacts span ingest batches before it appends them to its Raft log. A write that a shard replicates as a whole HTTP request is stored in the Raft log as received, with the body base64-encoded, and is redacted only when each replica applies it. This covers keyed writes, OIDC-authenticated SQL and OTLP requests, trace deletes, migrations, and rebalance imports and prunes. It also covers the coordinator's span writes when the caller may not propose directly to the quorum: native span batches (including the `dedup_span_id=1` batches sent to a rebalancing target), OTLP requests and ClickHouse `INSERT INTO spans` requests. A caller may propose directly only if its API key matches a coordinator role policy, it authenticates as a coordinator admin, or the coordinator has no authentication configured and the request carries no credential. OIDC callers and callers with a plain API key therefore take the whole-request route. The Raft log on such a shard can hold unredacted request bodies. When a [storage key](key-management.md) (`--kms-key-file`) is configured and `TRAJECTDB_RAFT_PRESERVE_DOWNGRADE` is not set, `trajectdb serve` passes the key ring to Multi-Raft so new Raft entries, snapshots, snapshot stream chunks, `owned_traces.state`, and `owned_keys.state` are AEAD-encrypted at rest (and legacy plaintext shard directories are migrated on startup; see [downgrade and rollback](upgrades.md#rollback)). When no storage key is configured, or when `TRAJECTDB_RAFT_PRESERVE_DOWNGRADE=1` is set on a shard before any migration starts, the shard keeps its Raft log, snapshots, snapshot stream chunks, `owned_traces.state`, and `owned_keys.state` in plaintext (including new writes and compactions) without writing `raft_tde.marker` until the setting is removed and the node restarts; it does not reverse an already started or completed migration. While those files remain plaintext, restrict access to the shard's data volume, encrypt the volume itself, and apply the same retention and access rules to it as to backups.

**Upgrading from a build that card-redacted identifiers.** A build that applied card-number detection to `user_id`, or to any attribute key in the table, stored a Luhn-valid ID there as `[REDACTED_CARD]`. Those spans keep `[REDACTED_CARD]` after an upgrade. Where `user_id` was collapsed, `DELETE USER '<id>'` does not match the span, and `DELETE USER '[REDACTED_CARD]'` matches the spans of every user whose ID was collapsed. Each node with redaction enabled also redacts span writes again, with its own build, when it applies them from a Multi-Raft log (span batches and replicated HTTP requests) or from WAL shipping. A replica therefore keeps the ID only if it runs a build with this behaviour and, for writes redacted before replication (Multi-Raft span batches and WAL-shipped spans), so does the node that redacted them. During a rolling upgrade, replicas of one span can store different values. See the [compatibility matrix](#compatibility-matrix). The same applies in reverse to identifier values that contain whitespace or separator-grouped card numbers: a node on this build card-redacts them when it ingests or applies a write, and a node on an earlier build can keep them unredacted, so until every node is upgraded replicas can differ and an earlier-build replica can hold the raw card number.

**SQL previews.** `--pii-redact` also filters the SQL text that the server records: the `resource` of `sql.query` and `mutation.intent` events in the [SIEM audit ledger](enterprise-security.md), the `sql` and `query` columns of `system.query_log`, and the `query` column of `SHOW PROCESSES` and `system.processes`. The server replaces credential literals, applies the PII filter to the whole statement, and then cuts the preview to 256 characters, so an address that crosses the cut is masked rather than left partly visible. In these previews an email address is masked inside `LIKE` and `ILIKE` patterns, including next to `%` and `_` wildcards, when the domain is a partial pattern such as `'alice.smith@%'`, and when its separators are escaped. Luhn-valid numbers of 13 to 19 digits, including some nanosecond timestamps, appear as `[REDACTED_CARD]`. ClickHouse `INSERT ... FORMAT Native` and `FORMAT JSONEachRow` requests are recorded by table and format only, without row data. SQL execution, query cache keys and returned values still use the original statement.

### Stateless S3 Server Mode (`--stateless-s3`)

`--stateless-s3` runs `trajectdb serve` against S3/GCS/MinIO without a persistent volume. Spans and the state objects listed below persist remotely; everything else lives in local scratch space:

- **No Span `.wal` / `.tseg` Files in `--data`:** Ingested spans build `.tseg` + `.tidx` (`TIX2`) micro-segments in object storage. The WAL and evaluation store use a per-process scratch directory. A pod can be rescheduled onto a clean ephemeral container (`emptyDir`) without losing spans acknowledged in the default `sync` mode; records held only in scratch are lost (see below).
- **`Sync` Durability by Default (`--stateless-s3-durability sync`):** Never false-ACKs an ingest batch before the S3 object PUT and optimistic `If-None-Match: *` CAS manifest commit succeed. Switch to `--stateless-s3-durability async` for higher batching throughput with a lightweight background timer flush (`TRAJECTDB_STATELESS_FLUSH_INTERVAL_MS`) and bounded `max_retry_bytes` backpressure (HTTP `429`). Async mode can acknowledge buffered data before it is persisted.
- **Incremental Delta Manifests & Compaction (`--stateless-s3-snapshot-every 64`):** Writes compact delta manifests (`format: "delta"`, referencing `base_version`) between periodic full checkpoints (default every `64` commits), so readers only fetch newly appended deltas and compaction reclaims micro-segments cleanly while retaining winning tombstones on partial compactions.
- **Multi-Pod Compaction and the Queued Manifest Format:** In the legacy manifest format, which every prefix uses until it is switched, a compaction commit that lands late on one pod and an orphan GC pass on another pod can lose the rows of that compaction (see the stateless orphan GC item under *Safe Deferred Retired & Orphan Garbage Collection* in [Maintenance and compaction](maintenance-and-compaction.md)). Keep NTP synchronized and configure the same `gcGraceSecs` on every writer and `VACUUM` pod. After every pod that reads or writes the prefix runs this release, run `trajectdb gc --finalize-stateless-manifest` to switch the prefix to the queued format, which closes that window for compaction. The switch is one way, and delete and erasure rewrites keep the legacy windows after it.
- **Inline TraceId Bloom Pruning:** Every segment entry in the stateless manifest embeds a compact inline TraceId Bloom filter so point trace queries skip non-matching S3 segments in `O(1)` RAM without S3 GETs.
- **Complete S3 State & Tombstone Persistence (`<prefix>/stateless_state/`):** Persists and restores control-plane, schema-evolution, and mutable state automatically in S3:
  - `kms_envelopes.json` (Cloud KMS wrapped DEK envelopes)
  - `rbac_state.json` (roles, grants, RLS policies)
  - `scores_state.json` (eval scores & human annotations)
  - `builtin_schema_extensions.json` (online `ALTER TABLE spans|scores` typed `BuiltinColumnExtension` definitions)
  - `catalog_bundle.json` (recursive bundle of disk-backed `custom_tables/<table>/*.ctseg` & `catalog.json`, incremental `mv_states/` & `mv_catalog.json`, and ClickHouse `dictionaries/`)
  - S3-persisted LWW tombstones (`has_tombstones` / `has_lww` manifest flags ensuring deletes survive pod restarts and out-of-order segments)
- **Keyed tables outside that state:** Memories, plans, sensor frames and voice turns are not restored after a restart in this mode. See the [durability contract](../architecture/durability.md) and test sync writes plus a restart against your actual storage backend before production.
- **Online shard rebalance:** Adding a shard via online rebalance (`POST /api/v1/cluster/rebalance` or `--auto-split-target`) is unsupported for `--stateless-s3` shards; stateless shards refuse rebalance span export and prune requests with HTTP `400` because spans are stored in the object store rather than local segments.

<!-- illustrative -->
```bash
# Stateless S3 server with ClickHouse Native TCP :9000. Spans go to object storage; the WAL and
# evaluation store use per-process scratch space that is lost on restart.
trajectdb serve \
  --data /tmp/trajectdb-ephemeral-cache \
  --bind 0.0.0.0:4318 \
  --clickhouse-tcp-port 9000 \
  --stateless-s3 \
  --stateless-s3-durability sync \
  --stateless-s3-snapshot-every 64 \
  --object-store s3://trajectdb-prod-bucket/prod-shard-0 \
  --s3-region us-east-1 \
  --tls-cert /etc/trajectdb/tls/server.crt \
  --tls-key /etc/trajectdb/tls/server.key \
  --api-keys-file /etc/trajectdb/secrets/api-keys
```

### Linux Kernel & NVMe Tuning Notes

- TrajectDB automatically uses **SSE4.2 / ARMv8 hardware CRC32C**, zero-copy `mmap` with `madvise`, `fallocate` / `F_NOCACHE`, `SO_REUSEPORT` / `TCP_QUICKACK`, and Linux `io_uring` when available (`src/storage/kernel_io.rs`).
- Raise process file-descriptor limits (`ulimit -n 65536`) and mount local NVMe with `noatime`.

## Docker and single-container platforms

Both [the source image](https://github.com/future-agi/trajectdb/blob/main/Dockerfile) and [the prebuilt runtime](https://github.com/future-agi/trajectdb/blob/main/deploy/Dockerfile.prebuilt) default to `0.0.0.0:4318` inside the container, so a bare `docker run` exits at the non-loopback security guard unless TLS + authentication or `--allow-insecure-bind` are supplied. For any networked server supply TLS and authentication before exposing the service.

For this example set `TDB_IMAGE` to the verified image, `TDB_MOUNTS` to the absolute path containing the four files above and `TDB_S3_URI` to a dedicated `s3://bucket/prefix`. Make mounted files readable by container UID 10001. Provide `AWS_REGION` and S3 credentials via the platform's secret manager. Docker forwards the environment variables by name. Supply `AWS_SESSION_TOKEN` for temporary credentials. Keep the volume and prefix paired across restarts. This example publishes only to host loopback. Route production traffic through an approved private endpoint with a matching certificate.

<!-- illustrative -->
```bash
docker run --rm -p 127.0.0.1:4318:4318 \
  -v trajectdb_data:/data -v "${TDB_MOUNTS:?}:/run/tdb:ro" \
  -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN -e AWS_REGION \
  "${TDB_IMAGE:?}" serve --data /data --node-id shard-0 \
  --bind 0.0.0.0:4318 --tls-cert /run/tdb/server.crt --tls-key /run/tdb/server.key \
  --api-keys-file /run/tdb/api-keys --kms-key-file /run/tdb/kms-keys \
  --object-store "${TDB_S3_URI:?}" --object-store-primary
```

The default health check uses `http://127.0.0.1:8081/healthz` inside the container. If changing the port, set both `TRAJECTDB_HEALTH_BIND` and `TRAJECTDB_HEALTH_URL`. An explicit `--health-bind` overrides the listener setting.

The image setting also applies to `raft`. Without TLS, `raft` serves its unauthenticated `/topology` and `POST /propose` routes on the health listener only when that listener is on loopback or `--allow-insecure-bind` is set. Otherwise the listener answers `/healthz`, `/readyz` and `/metrics` only. A plaintext `--topology-bind` on a non-loopback address is refused without `--allow-insecure-bind`.

## Local Compose

Use the [generator](https://github.com/future-agi/trajectdb/blob/main/scripts/generate_compose_secrets.sh) once per new set of volumes. It requires Bash and OpenSSL with `req -addext`. The [Compose stack](https://github.com/future-agi/trajectdb/blob/main/docker-compose.yml) shares a development CA and server leaf and publishes only the coordinator on host loopback. Do not use this material in production.

The host must be able to pull the two MinIO images in the Compose file, `minio/minio:RELEASE.2025-02-07T23-21-09Z` and `minio/mc:RELEASE.2025-02-04T04-57-56Z`. On a clean Ubuntu 24.04 host in December 2026, Docker Hub refused anonymous pulls of both (`pull access denied`), so the stack did not start and has not been verified end to end since. The `pull` line below checks this first. If it is refused, export `MINIO_IMAGE` (a MinIO server image that also contains `mc`, which the health check runs) and `MINIO_MC_IMAGE` (an image with `/bin/sh` and `mc`) with references your registry serves, preferably pinned by digest.

<!-- illustrative -->
```bash
./scripts/generate_compose_secrets.sh
docker compose --env-file deploy/local-secrets/compose.env pull minio minio-init
docker compose --env-file deploy/local-secrets/compose.env up --build
```

On restart run only the `docker compose ... up` command. Keep `deploy/local-secrets` private (`0755` directory with `0444` mounted secret files for container UID 10001 and `0400` on `.ca.key` and `compose.env`). The generator creates PEM `ca.crt`, `server.crt`, `server.key`, `client.crt`, `client.key`, a single `admin:secret` line in `api-keys` and a hex `kms-keys` file. The server SANs cover `localhost`, `127.0.0.1`, `trajectdb-coordinator` and `trajectdb-shard-0` through `trajectdb-shard-2`. Keep MinIO credentials from `compose.env`, the CA signing key and all data encryption keys out of source control. Rotate the short-lived certificates separately from storage keys.

---

## 2. Distributed Cluster: 3+ Shards, Coordinator (with ClickHouse TCP `:9000`) & 3-Node mTLS Raft

<!-- illustrative -->
```mermaid
flowchart TB
    Ingress["Clients / Load Balancer\nHTTPS (:4318) | ClickHouse Native TCP+TLS (:9000)\nPGwire (:5432)"] --> Coord["Stateless Coordinators (2..20 HPA)\nSingle-Shard trace_id Routing | Cluster DDL Broadcast\n32-Worker Dremel V2 Fan-Out | Arrow IPC Gather/Merge"]
    Coord <-->|Dedicated Raft Client mTLS CA| Raft["3-Node mTLS Raft Control Plane\nAuthoritative Consistent Hash Ring\nPer-Pod Leaf Certs + SAN Verification"]
    Coord <-->|Dedicated Shard Mesh mTLS CA| S0["Shard 0\nNVMe + Multi-Raft (Streaming Snap v2) OR --stateless-s3"]
    Coord <-->|Dedicated Shard Mesh mTLS CA| S1["Shard 1\nNVMe + Multi-Raft (Streaming Snap v2) OR --stateless-s3"]
    Coord <-->|Dedicated Shard Mesh mTLS CA| S2["Shard 2\nNVMe + Multi-Raft (Streaming Snap v2) OR --stateless-s3"]
    S0 --> S3["S3 / MinIO Bucket\nIf-None-Match CAS Delta Manifests + stateless_state/"]
    S1 --> S3
    S2 --> S3
    Comp["Stateless Compactors (2+)\nK-Way Merge + Deferred GC"] <--> S3
```

### Starting the 3-Node Raft Control Plane

<!-- illustrative -->
```bash
trajectdb raft \
  --id 1 \
  --bind 0.0.0.0:7000 \
  --peers 1=raft-0:7000,2=raft-1:7000,3=raft-2:7000 \
  --data /var/lib/trajectdb-raft \
  --health-bind 0.0.0.0:8081 \
  --tls-cert /run/raft-tls/raft-0.crt \
  --tls-key /run/raft-tls/raft-0.key \
  --tls-client-ca /run/raft-tls/ca.crt \
  --peer-ca /run/raft-tls/ca.crt \
  --peer-client-cert /run/raft-tls/raft-0.crt \
  --peer-client-key /run/raft-tls/raft-0.key
```

### Starting the Distributed Coordinator (Static Shards or Multi-Raft Quorum + ClickHouse TCP `:9000`)

<!-- illustrative -->
```bash
trajectdb coordinator \
  --bind 0.0.0.0:4318 \
  --clickhouse-tcp-port 9000 \
  --health-bind 0.0.0.0:8081 \
  --workers 32 \
  --max-fanin-mb 64 \
  --shard-connect-timeout-ms 1500 \
  --multi-raft-shards "0=1@https://shard-0:4318|shard-0:7200+2@https://shard-1:4318|shard-1:7200+3@https://shard-2:4318|shard-2:7200" \
  --tls-cert /run/public-tls/tls.crt \
  --tls-key /run/public-tls/tls.key \
  --shard-ca /run/mesh-tls/ca.crt \
  --shard-client-cert /run/mesh-tls/client.crt \
  --shard-client-key /run/mesh-tls/client.key \
  --api-keys-file /run/auth/api-keys
```

> Pass `--clickhouse-tcp-port 9000` on `trajectdb coordinator` to serve `clickhouse_driver` and `clickhouse-client` connections cluster-wide (with automatic TLS 1.3 wrapping whenever `--tls-cert`/`--tls-key` are configured). Pass `--multi-raft-shards` (or `TRAJECTDB_MULTI_RAFT_SHARDS`) to attach `ShardLeaderRouter` automatic quorum commit & leader failover directly on the Coordinator, or `--shards` + `--raft-endpoints` for single-replica shards with an external 3-node topology Raft control plane.

### Online Shard Scaling (`3 → 4+` Shards)

The 4-phase RCU rebalancer adds a new shard while the cluster keeps accepting writes. With a Raft control plane (`--raft-endpoints` or `--raft-id`) and sibling coordinators, the coordinator raises a shard routing fence (`POST /api/v1/internal/shard/route_fence`) both at dual-write activation (before backfill) and at cutover (before the final delta and prune), and shards enforce `x-trajectdb-topology-epoch` so stale sibling writes are refused by the shard with HTTP 409 `stale_route` and `Retry-After: 1`. On a `stale_route` refusal, span batches (`POST /api/v1/spans` and `/api/v1/spans/batch`) automatically resync topology and retry once (including dual-write copies when dual-write is active). Single-key writes (for example `POST /api/v1/annotations` or `POST /api/v1/memories`) resync topology and automatically retry once only when no dual-write is active; when dual-write is active, the coordinator returns HTTP 409 `stale_route` to the client rather than automatically retrying with dual-write. Other refused writes such as score writes and SQL writes also return HTTP 409 to the client without auto-retry. OTLP exports (`POST /v1/traces`) have no stale-route retry: a partial refusal across shards returns HTTP 200 with `partialSuccess.rejectedSpans` (and a refused dual-write copy is logged as a shadow error without failing the HTTP 200 response), so route OTLP exports through the coordinator that runs the rebalance or pause sibling OTLP writes until `COMMITTED`. A fixed sibling wait (`TRAJECTDB_REBALANCE_CUTOVER_FENCE_MS`, default 600 ms) remains as the fallback for shards without fence support and for coordinators on earlier releases that do not send `x-trajectdb-topology-epoch`. Until the rebalance reports `COMMITTED`, for mixed-version upgrades or routes that do not auto-retry (including single-key writes during dual-write, score writes, SQL writes, and OTLP exports), send writes through the coordinator that runs the rebalance or pause writes through the other coordinators rather than retrying non-idempotent writes on HTTP 409 (a dual-write copy or partial shard commit can already have succeeded before a 409, so retrying an annotation without a client-supplied `annotation_id` or a broadcast-dimension SQL write can apply the write twice). Without the Raft control plane, the coordinator keeps rebalance state in `--state-dir` and refuses a rebalance without persistent storage. Online shard rebalance is not supported for `--stateless-s3` shards (stateless shards refuse rebalance export and prune requests with HTTP `400`). See [shard scale-out](scale-out.md) for the phases, the checks, the supported topologies, and recovery steps if an earlier coordinator left a migration in `PRUNING`.

<!-- illustrative -->
```bash
curl -s -X POST https://trajectdb-coord:4318/api/v1/cluster/rebalance \
  -H 'Authorization: Bearer <admin-api-key>' \
  -H 'Content-Type: application/json' \
  -d '{
    "shard_id": 3,
    "endpoints": ["https://trajectdb-shard-3:4318"],
    "prune_source": true
  }'
```

Check `GET /api/v1/cluster/rebalance/status` after a timeout or failed request. A migration in `PRUNING` has already cut over. Keep the new shard available while the coordinator retries the final transfer, flush and source cleanup. During this phase, query through the coordinator. A direct sum of local shard counts can include copies awaiting removal. With `prune_source: false`, source copies remain after commit.

---

## 3. Kubernetes Deployment (Helm Chart)

The production Helm chart lives at `deploy/helm/trajectdb/`. Its pods use security contexts compatible with the Kubernetes Pod Security `restricted` profile; the chart does not label namespaces, so label yours as in [production prerequisites](kubernetes.md#production-prerequisites). The chart also ships isolated TLS certificate authorities, PodDisruptionBudgets, NetworkPolicies, a Coordinator HPA (`2–20` replicas) and a Prometheus `ServiceMonitor`.

Follow the [Helm guide](kubernetes.md) for EKS, GKE, AKS, on-premises storage or [local development](kubernetes.md#local-kubernetes). Production uses separate public, shard-mesh and Raft trust domains. Set up [key management](key-management.md), [retained backups](backup-restore-pitr.md), [monitoring and alerting](monitoring-and-alerts.md) and [maintenance](maintenance-and-compaction.md) first.

### AWS EKS (IRSA) Install Example (with `multiRaft`, `statelessS3`, and `clickhouseTcp` Options)

<!-- illustrative -->
```bash
helm upgrade --install trajectdb ./deploy/helm/trajectdb \
  --namespace trajectdb --create-namespace \
  --set shards.replicas=6 \
  --set shards.storageClassName=gp3-nvme \
  --set shards.storageSize=200Gi \
  --set engine.walFsyncEvery=1 \
  --set multiRaft.enabled=true \
  --set multiRaft.port=7200 \
  --set multiRaft.replicasPerShard=3 \
  --set statelessS3.enabled=false \
  --set statelessS3.durability=sync \
  --set statelessS3.snapshotEvery=64 \
  --set clickhouseTcp.enabled=true \
  --set clickhouseTcp.port=9000 \
  --set coordinator.replicas=2 \
  --set coordinator.hpa.enabled=true \
  --set coordinator.hpa.maxReplicas=20 \
  --set compactor.enabled=true \
  --set compactor.replicas=2 \
  --set raft.enabled=true \
  --set raft.replicas=3 \
  --set objectStore.primary=true \
  --set objectStore.uri=s3://trajectdb-petabyte-prod \
  --set objectStore.region=us-east-1 \
  --set objectStore.useIrsa=true \
  --set serviceAccount.annotations."eks\.amazonaws\.com/role-arn"=arn:aws:iam::123456789012:role/trajectdb-s3-role \
  --set serviceMonitor.enabled=true
```

> Set `--set statelessS3.enabled=true --set statelessS3.durability=sync --set statelessS3.snapshotEvery=64` to run stateless S3-direct micro-segment shards (`--stateless-s3`; spans go to object storage, while the WAL and evaluation store use per-process scratch that is lost on restart), `--set clickhouseTcp.enabled=true --set clickhouseTcp.port=9000` to expose Native ClickHouse TCP (`:9000`), or `--set multiRaft.enabled=true` for 3-replica per-shard Multi-Raft quorum over mesh mTLS on port `7200`.

### Key Helm Secret Separation (`deploy/helm/trajectdb/values.yaml`)

| Secret Key | Purpose | Security Boundary |
| :--- | :--- | :--- |
| `tls.existingSecret` (`trajectdb-public-tls`) | Public Coordinator HTTPS & ClickHouse Native TCP TLS certificate | External client ingress |
| `meshTls.existingSecret` (`trajectdb-mesh-tls`) | Internal Coordinator ↔ Shard mTLS CA & certs | Private shard mesh only |
| `raft.tls.existingSecret` (`trajectdb-raft-tls`) | Raft peer CA + per-pod leaf certs (`<pod>.crt`/`.key`) with exact DNS SAN verification | Raft peer voting & replication |
| `raft.tls.clientSecret` (`trajectdb-raft-client-tls`) | Read-only coordinator client cert for `/topology:7001` | Coordinators cannot forge Raft peer votes |
| `auth.existingSecret` (`trajectdb-auth`) | API keys file | RBAC authentication |
| `kms.existingSecret` (`trajectdb-kms`) | AES-256-GCM `KeyRing` JSON | At-rest envelope encryption |
| `objectStore.caSecret` (unset) | Optional `ca.crt` for a private object-store CA, mounted where pods read the bucket | Object-store TLS trust |
| `objectStore.publishIntervalMs` (`1000`) | Timed publication interval in ms (`0` disables; sets `TRAJECTDB_OBJECT_STORE_PUBLISH_INTERVAL_MS`) | Quiet writers reach readers within ~1 s; each flush rotates WAL archive |

Verify your values strictly before rollout:

<!-- illustrative -->
```bash
helm lint ./deploy/helm/trajectdb --strict -f my-prod-values.yaml
```

For Grafana set `pgwire.enabled=true`. Use the coordinator Service, for example `trajectdb.trajectdb.svc.cluster.local:5432`, with an analyst role and `verify-full` against the public CA. The [datasource example](https://github.com/future-agi/trajectdb/blob/main/deploy/grafana/provisioning/datasources/trajectdb-pgwire.yaml) assumes the default port. Direct shard connections need separate mesh access and can show only part of the dataset.

### Multi-Raft reader rollout and recovery {#multi-raft-reader-rollout-and-recovery}

Use object-store primary manifests for cold readers. Each writer publishes its Raft checkpoint (logical shard ID and applied index) in its object-store manifest, and readers select replicas by that checkpoint. The separate `statelessS3` micro-segments carry no such checkpoint. With `readers.enabled=true` and `multiRaft.enabled=true`, the [chart](https://github.com/future-agi/trajectdb/blob/main/deploy/helm/trajectdb/templates/_helpers.tpl) assigns the same logical shard IDs to the coordinator and readers. For six pods and three replicas per shard, pods 0–2 belong to shard 0 and pods 3–5 belong to shard 1.

For a manual reader, set `--object-store-prefixes` or `TRAJECTDB_OBJECT_STORE_PREFIXES` to `0=pod-0,0=pod-1,0=pod-2,1=pod-3,1=pod-4,1=pod-5` using the actual writer prefixes. Use a unique prefix per replica and repeat its group ID. If one entry has a numeric ID, supply one for every entry. Independent shards still accept plain prefixes numbered from zero by position.

Compaction and GC need the complete list of plain physical prefixes. Never pass a grouped list to the maintenance commands.

1. Set `readers.readRoutingPolicy=writers_only` during migration. The chart default is `prefer_readers`. Upgrade the writers and maintenance binaries before enabling reader routing. Keep older compactors stopped while upgrading because they can discard checkpoints.
2. Wait until every replica has applied the committed log: in `GET /raft/status`, each group shows `last_applied` equal to `commit_index`. Then send `POST /api/v1/admin/flush` to each writer directly. Flush idle groups too. A coordinator flush can reach only one replica per group.
3. Upgrade readers and coordinators. Wait for reader refresh. Query each logical ID on a reader with `X-TrajectDB-Target-Shard`. Check that `X-TrajectDB-Served-Shard` names the requested group and that `X-TrajectDB-Raft-Index` is present. A Multi-Raft coordinator discards a reader reply that lacks either header.
4. Start one canary coordinator with `--read-routing-policy prefer_readers`. Run the same query twice using `X-TrajectDB-Read-Preference: primary` and then `X-TrajectDB-Read-Preference: readers`. Compare all trace and span ID pairs over a stable window. On that coordinator, `trajectdb_reader_routed_queries_total` counts each shard request a reader answers. Confirm that it rises during the reader queries and that `trajectdb_reader_fallback_total` stays flat (see [coordinator metrics](monitoring-and-alerts.md)). Under the default 10,000 ms staleness bound (below), a reply older than the bound also falls back; if the fallback count rises, compare it with `trajectdb_reader_stale_replies_total` and the publish interval before rolling out. Then roll out `prefer_readers` or `readers_only` to the other coordinators.

Each reader chooses the matching replica with the highest published applied index it has mounted. `X-TrajectDB-Raft-Index` reports that checkpoint. Index zero is valid, but a coordinator never serves an index-zero reply under a staleness bound (below). Neither the index nor a successful readiness probe guarantees freshness.

**Bounded staleness.** A writer records in each checkpoint it publishes the time up to which it had applied every entry its Raft group had committed (the manifest key `raft_checkpoint_ns`, a decimal string of Unix nanoseconds, which earlier releases ignore). A follower records the time it received, from its current-term leader, a commit index that it has since applied. A leader records the time of an apply pass that ended with its commit index applied, only after it has applied the no-op of its own term and while it has heard from a quorum within the election timeout. A replica that falls behind its leader, loses contact with it or loses its quorum records no newer time, so the age it publishes keeps growing. The time can understate the staleness by the transit time of the leader's message. A reader serving that checkpoint adds `X-TrajectDB-Checkpoint-Age-Ms`, the time since then by the reader's clock, so the value includes any clock difference between the writer and reader hosts. A writer that has not applied a commit index received from a current leader since it started, or that runs an earlier release, records no time, and the reader then sends no age. `--reader-max-staleness-ms N` (`TRAJECTDB_READER_MAX_STALENESS_MS`) bounds how stale a Multi-Raft reader reply may be. `trajectdb coordinator` uses 10,000 ms when the option is not given, and `0` leaves replies unbounded, as earlier releases did. A request can tighten the bound with `X-TrajectDB-Max-Staleness: N` (milliseconds; 0 keeps the coordinator's bound), but never loosen or remove it, and a value that is not a whole number is answered with 400. Under a bound the coordinator serves a reader reply when its age is within the bound, or, when the age is larger or missing, when its Raft index has reached the shard leader's commit index, read through the shard's Raft status no longer than half the bound earlier. So an idle shard whose writer published nothing new still reads from its readers. To read that commit index, the coordinator asks the replica it last knew as leader first and probes every replica only when that replica no longer leads or does not answer; a lookup that finds no leader is also remembered for half the bound, and one query per shard looks the index up at a time while the others wait for its result. A reply at Raft index 0 is never served under a bound, whatever its age: its writer had applied no entry when it published the checkpoint. When neither condition holds, or the index is 0, the coordinator discards the reply, counts it in `trajectdb_reader_stale_replies_total`, tries the next reader, then falls back to the writer under `prefer_readers` (counted in `trajectdb_reader_fallback_total`) or answers 503 under `readers_only`. The `trajectdb_reader_checkpoint_age_seconds` histogram records the age of every Multi-Raft reader reply that carries one, with `outcome="served"` or `outcome="discarded"`, also when no bound is set, so it can guide the choice of bound. A served reply can be older than the bound only when its index had reached the leader's commit index. The bound applies only to Multi-Raft shards; readers of independent shards publish no checkpoint. A writer publishes only on flush or at `--object-store-publish-interval-ms`, so choose a bound longer than that interval plus the reader's `--manifest-poll-ms`, or most busy-shard replies fall back to the writer.

Writes can remain invisible until flush and refresh. Route distributed reads through the coordinator. Direct reader PostgreSQL and ClickHouse TCP listeners use one startup mount and do not follow replica selection.

An unconfigured shard ID returns HTTP 404, and so does a configured group with no eligible publication. A query without a target header on a reader serving several groups returns 400.

A newer manifest that removes the checkpoint, changes the group or lowers the index takes that mount out of selection until a valid successor arrives. If a group has no eligible publication, `prefer_readers` can fall back to its writer. `readers_only` returns 503 for a query requiring that group, including when the caller asks for primary reads.

A tagged prefix requires the same logical group and a nondecreasing applied index for subsequent writer publications. Before a rollback or grouping change, switch to `writers_only`. For an accidental reassignment restore the original mapping and compatible binaries, catch up and flush again.

**Checkpoint fields.** A writer records its checkpoint in its object-store manifest under two required keys: `raft_shard_id`, a JSON number, and `raft_applied_index`, a decimal string so that large indexes stay exact. A manifest carries both keys or neither. A checkpoint can also carry a third, optional key, `raft_checkpoint_ns`, the freshness time described under **Bounded staleness** above. It is advisory: a missing or unreadable value means the time is unknown and never fails decoding, it is ignored without the two required keys, and two checkpoints with the same shard and index are equal whatever their times. Decoding a manifest that carries only one of them, or a value that is not a valid shard ID or index, fails with a corruption error, and a reader takes an already mounted prefix out of selection as described above. Compaction and the garbage collection of retired segments copy the checkpoint of the manifest they replace without changing it.

**Tags are one-way.** The first writer publication that carries a checkpoint tags the prefix. After that, a writer refuses to publish a manifest without a checkpoint, with another group or with a lower applied index, and no command removes or changes a tag. A writer cannot re-tag a prefix. To serve its data under another group, or to start its applied index again, use [a separate deployment and fresh storage](kubernetes.md#scale-out-without-changing-the-live-ring).

**Group ownership on a storage node.** On a storage node that runs Multi-Raft, the database belongs to one group: the first that opens, installs a snapshot or applies entries on it. Another group that tries to use the same database is refused before it changes anything: opening that group fails, a snapshot install for it is refused, and an apply pass for it applies no entry and records no result for any entry, so its applied index stays where it was and the pass is retried. The replica never records an outcome that the other replicas of that group would not record, which keeps the replicas' data identical.

For intentional changes or incompatible downgrades use [a separate deployment and fresh storage](kubernetes.md#scale-out-without-changing-the-live-ring). Preserve the old data and verify the new writer results before enabling reader traffic.

---

## 4. S3 / MinIO Object-Store Tiering, Stateless Compaction & GC

Multipart uploads whose create response is lost can remain incomplete even though TrajectDB cannot identify their upload IDs. Configure an S3 bucket lifecycle rule with `AbortIncompleteMultipartUpload` as defence in depth; for example, abort incomplete uploads after 7 days. Choose the retention period to allow for the longest expected upload and recovery window.

Run stateless background compactors against your shard prefixes so shards never pause writes for heavy merges:

<!-- illustrative -->
```bash
# Continuous stateless K-way compactor
trajectdb compactor \
  --object-store s3://trajectdb-petabyte-prod \
  --object-store-prefix cluster-v3/shard-0 \
  --s3-region us-east-1 \
  --scratch-dir /tmp/compactor-scratch \
  --kms-key-file /run/kms/kms-keys \
  --interval-secs 30 \
  --gc-grace-secs 3600 \
  --keep-manifests 32 \
  --health-bind 0.0.0.0:8081

# Deferred Epoch Garbage Collection (safe to run via K8s CronJob; default "15 * * * *")
trajectdb gc \
  --object-store s3://trajectdb-petabyte-prod \
  --object-store-prefix cluster-v3/shard-0 \
  --gc-grace-secs 3600 \
  --keep-manifests 32
```

For MinIO / Ceph RGW / GCS S3-compatible endpoints, pass `--s3-endpoint https://minio.internal:9000` (and `--s3-ca-cert /path/to/ca.crt` for private CAs).

---

## 5. AES-256-GCM Envelope Encryption (`TAE2`) & Live KMS Key Rotation

TrajectDB encrypts WAL records, `.tseg` columnar segments, `.tidx` sidecars (`TIXE`), and Merkle chunks using **NIST SP 800-38D AES-256-GCM** with **HKDF-SHA256** domain-separated DEKs and OS CSPRNG 96-bit nonces (`src/crypto/aead.rs`). In `--stateless-s3` mode, Cloud KMS wrapped envelopes persist automatically to `<prefix>/stateless_state/kms_envelopes.json`. Choose encryption before initial ingestion.

Wire envelope: `[b"TAE2"][kid: 4B LE][nonce: 12B][ciphertext + 16B GCM auth tag]`.

### Key rotation

Mount a JSON `KeyRing` spec at `--kms-key-file` (or `TRAJECTDB_KMS_KEYS`), and generate each key with `openssl rand -hex 32`. Rotate a static KeyRing in two stages. First, distribute a ring that holds both keys with `active_kid` still on the old ID, and roll every consumer (shards, readers, coordinator spill, compactors, GC and maintenance jobs). Then change `active_kid` to the new ID and roll the writers, then the remaining consumers. Remove the old key only when no live or recoverable state still needs it, including backups and retained object versions. Follow [Rotate a static ring in two stages](key-management.md#rotate-a-static-ring-in-two-stages) for the verification steps. A rolling restart avoids downtime only with replicated Multi-Raft shards (`multiRaft.enabled=true`, `multiRaft.replicasPerShard >= 3`); with the default single pod per shard, plan a maintenance window (see [rolling upgrades and rollback](#rolling-upgrades-and-rollback)).

---

## 6. Point-in-Time Recovery (PITR), Unified Atomic BLAKE3 Backups & Tape Archival

- **Unified Atomic BLAKE3 `BACKUP` / `RESTORE` (`src/storage/backup.rs`, `src/engine.rs`):**
  - `BACKUP TO '<dir>'` (`TrajectDb::backup_to`) flushes the span memtable/WAL/indexes, all disk-backed custom tables (`custom_tables.flush_all()`), and incremental MVs (`mv_catalog.flush()`) first so every store is captured in a **single consistent snapshot** of one local storage root. The destination must be a new or empty directory writable by the server.
  - Recursively snapshots and manifests per-file **BLAKE3 checksums** across the entire storage root: WAL, `.tseg`/`.tdv`/`.tidx`, Merkle `chunks/`, `.thnsw` vectors, `eval_lsm`, RBAC/KMS `envelopes.json`, disk-backed `custom_tables/` (`.ctseg`/`.wal`/`catalog.json`), incremental `mv_states/` & `mv_catalog.json`, `dictionaries/`, and `builtin_schema_extensions.json`.
  - `verify_backup` checks every file's BLAKE3 digest, byte size, and `files_count`. `restore_backup` holds the target's lock, verifies the backup, copies it into a private staging directory under the target and checks each staged copy against the manifest before it moves any previous file. It then syncs the staged tree and publishes a durable move intent, moves the previous top-level entries aside, installs the staged entries and removes the retired ones. The target directory itself is never renamed. Files absent from the backup, such as tables, MVs or dictionaries dropped after it, do not survive the restore. A restore interrupted after the intent is published resumes on the next writable open or restore; see [Pre-Mutation Verification & Stale-File Cleanup Guarantees](backup-restore-pitr.md#pre-mutation-verification-stale-file-cleanup-guarantees).
- **Continuous WAL Archiving:** Flushed WAL files automatically rotate into `<data_dir>/wal_archive/`. Monitor `trajectdb_wal_last_lsn` to record recovery checkpoints. Archive retention is bounded by `TRAJECTDB_WAL_ARCHIVE_MAX_BYTES` and `TRAJECTDB_WAL_ARCHIVE_MAX_SEGMENTS`, and recovery fails once needed history is pruned.
- **Deterministic PITR Restore:** Replay `<source_dir>/wal_archive/` + `wal/` from the beginning up to an exact `target_lsn` into a clean target directory (new or empty, and not a mount point). This requires complete local WAL history, and custom MergeTree tables keep separate logs that need a full backup (see [maintenance statements](../sql/statements-maintenance.md) for target path rules). To reach targets older than the local archive, add `BASE '<backup>'` to start from a retained backup and keep the WAL segments written after it ([PITR from a retained backup](backup-restore-pitr.md#pitr-from-a-retained-backup)):
  <!-- illustrative -->
  ```sql
  RESTORE PITR '/var/lib/trajectdb' TO '/var/lib/trajectdb_pitr_recovery' LSN 128500;
  ```
- **Hot Unified Snapshots & Cold WORM Tape (`.ttape`):**
  <!-- illustrative -->
  ```sql
  BACKUP TO '/mnt/snapshots/trajectdb_2026_12_01';
  ARCHIVE TO TAPE '/mnt/worm/2026_q3.ttape' BEFORE 1759276800000000000 OFFLOAD;
  RESTORE FROM TAPE '/mnt/worm/2026_q3.ttape';
  ```
- **Bit-Rot Scrubbing:** Run `POST /api/v1/admin/scrub` on a live node (and configure `--scrub-interval-secs 3600`) to verify every `.tseg` CRC32C and Merkle BLAKE3 hash. Offline `trajectdb scrub --data /var/lib/trajectdb` takes the directory's exclusive lock, so run it only on a stopped node. For a directory encrypted with a static KeyRing, add `--kms-key-file PATH` or `--kms-key-env VAR`.

See [backup, restore and PITR](backup-restore-pitr.md) for retention, object-store primary and stateless storage.

---

## 7. Prometheus Metrics Reference (`GET /metrics`)

Key metrics exported natively in Prometheus exposition format (`src/engine.rs`):

| Metric | Type | Alerting / Operational Meaning |
| :--- | :--- | :--- |
| `trajectdb_spans_total` / `trajectdb_traces_total` / `trajectdb_users_total` | `gauge` | Stored entity counts |
| `trajectdb_columnar_segments` / `trajectdb_columnar_disk_bytes` | `gauge` | Segment count & `.tseg` footprint (alert if segment count climbs rapidly -> check compactor) |
| `trajectdb_merkle_dedup_ratio` | `gauge` | Multi-turn context deduplication ratio |
| `trajectdb_ingests_total` / `trajectdb_queries_total` | `counter` | Ingest and query request rates |
| `trajectdb_group_commit_batches_total` / `trajectdb_group_commit_writers_coalesced_total` | `counter` | WAL group-commit efficiency (`writers / batches`) |
| `trajectdb_column_cache_hits_total` / `misses_total` / `bytes` | `counter`/`gauge` | 256 MiB CLOCK-LRU decoded-column pool hit rate |
| `trajectdb_wal_last_lsn` | `gauge` | Latest main WAL sequence number (for PITR); can include unsynced records unless `--wal-fsync-every` is `1` |
| `trajectdb_wal_errors_total` / `trajectdb_flush_errors_total` / `trajectdb_s3_errors_total` | `counter` | **Page immediately if `> 0`** |
| `trajectdb_scrub_corrupted_objects` | `gauge` | **Page immediately if `> 0`** (on-disk bit-rot detected) |
| `trajectdb_kernel_hw_crc32c` / `trajectdb_kernel_io_uring_available` / `trajectdb_kernel_mmap_active_segments` | `gauge` | Hardware acceleration & kernel I/O status |
| `trajectdb_raft_peer_term_refused_total` | `counter` | Peer Raft terms refused as above the [term admission ceiling](enterprise-security.md#raft-term-admission), labelled `shard` (the Raft group; 0 for the control-plane and coordinator Raft) and `field` (the refused term, for example `AppendEntries.term`, `RequestVote.term` or `AppendEntries.entry.epoch_fence.new_term`). Until the first refusal it is exported as one unlabelled series at 0. Stays at 0 in a healthy cluster; a rise means a misbehaving or misconfigured peer, or a follower that is catching up after being pushed ahead of its group. A leader refusing a fence it was asked to propose (for example an absolute `new_term` above its ceiling) is not counted here; the caller gets HTTP 400. |
| `trajectdb_multi_raft_fence_over_window_total` | `counter` | Committed `epoch_fence` entries applied more than `1e9` above their entry term. Only an older build, or a misbehaving peer acting as leader, proposes such a fence; it applies unchanged. |
| `trajectdb_multi_raft_roleless_without_assertion_total` | `counter` | Role-less Multi-Raft proposals (superuser DDL, deletes, fences) a shard leader accepted without an `admin_assertion`. Expected only while older coordinators run; see [role-less proposals](enterprise-security.md#raft-issued-by). |

Multi-Raft term admission: each replica refuses a peer term above `max(current_term + 1000, anchor_term + 1e9 + 1e6 * uptime_seconds)`, where `anchor_term` is the term it loaded at startup. Honest terms grow by one per election and one per admin epoch fence, so an honest gap is admitted at once. A follower pushed more than `1e9` ahead of its group is admitted again after `(gap - 1e9) / 1e6` seconds of the receiver's uptime with no operator action, and every restart re-anchors. `GET /raft/group/<id>/status` reports `term_ceiling` and `admission_anchor_term`. See [Raft term admission](enterprise-security.md#raft-term-admission).

---

## 8. Grafana & Prometheus Observability (`deploy/grafana/`)

TrajectDB ships production-ready Grafana provisioning and a **20-panel overview dashboard**:

- `deploy/grafana/provisioning/datasources/trajectdb-pgwire.yaml` — connects Grafana to TrajectDB PGwire (`:5432`, TLS 1.3 + SCRAM-SHA-256) and Prometheus (`/metrics`)
- `deploy/grafana/provisioning/dashboards/trajectdb.yaml` — auto-loads the dashboard directory
- `deploy/grafana/trajectdb-overview-dashboard.json` — 20 live panels covering ingest throughput, token & spend rollups, P50/P95/P99 latency distributions, eval pass rates, `.tseg` segment/compression health, CLOCK-LRU cache hit rate, WAL group-commit coalescing, and bit-rot scrubber health

Mount `deploy/grafana/provisioning` into `/etc/grafana/provisioning` (or load via Kubernetes ConfigMaps) and set `TRAJECTDB_PGWIRE_ADDR`, `TRAJECTDB_PG_USER`, and `TRAJECTDB_PG_PASSWORD`.

---

## 9. Testing local recovery {#testing-local-recovery}

The [restart harness](https://github.com/future-agi/trajectdb/blob/main/deploy/chaos/chaos_soak_runner.py) runs concurrent JSON writers, eight rotating SQL queries, flushes and compactions while it sends `SIGKILL` to unreplicated shards and restarts them. It compares acknowledged IDs in a SQLite ledger with rows recovered from local WAL and segments, runs `VERIFY INTEGRITY` on every shard and checks aggregate RSS against `--max-rss-mb`. A `PASS` covers missing IDs, integrity and memory only. Check the report for transient errors and extra rows as well as missing IDs. This exercise cannot establish availability or replicated consistency.

For a 60-second local run, start from the repository root with the release binary built and Python 3.10 or newer installed.

<!-- illustrative -->
```bash
python3 deploy/chaos/chaos_soak_runner.py \
  --binary target/release/trajectdb \
  --duration-secs 60 --shards 3 --kill-interval-secs 12 \
  --report /tmp/trajectdb_chaos_60s.json
```

The optional [72-hour Kubernetes Job](https://github.com/future-agi/trajectdb/blob/main/deploy/chaos/k8s-72h-soak-job.yaml) requires a separate test image. Build and publish your own image with `/usr/local/bin/trajectdb`, Python 3.10 or newer, Bash and the AWS CLI. Replace the example image reference, configure storage and the service account, and create the runner ConfigMap as described in the manifest. CI neither publishes this image nor runs this Job. Check the final Job log and confirm the report upload separately.

<!-- illustrative -->
```bash
kubectl -n trajectdb create configmap trajectdb-chaos-runner \
  --from-file=chaos_soak_runner.py=deploy/chaos/chaos_soak_runner.py
kubectl apply -f deploy/chaos/k8s-72h-soak-job.yaml
```

---

## 10. Rolling Upgrades, Rollback & On-Disk Compatibility {#rolling-upgrades-and-rollback}

Older binaries are not guaranteed to read files written by newer builds, so check the compatibility matrix before any rollback. Current builds read the older on-disk formats below:

- `.tseg` segments open identically with or without `.tdv` Roaring deletion sidecars or `.tidx` FST sidecars; current builds write **`TIX2`** Unicode case-folded `.tidx` sidecars (and KMS-sealed `TIXE` envelopes wrapping `TIX1`/`TIX2`) while transparently reading legacy `TIX1` segments (falling back cleanly to scan for non-ASCII needles on `TIX1`).
- Custom tables flush bounded memtables (`65,536` rows default) to disk-paged **`.ctseg` (`CTSG` v2, v1 read-compatible, CRC32C)** columnar segments with `manifest.json` + `flushed_through_seq` WAL reset while transparently reading and migrating legacy `.snap` v1/v2 + `.wal` files on open. Built-in `spans`/`scores` extensions persist cleanly in `builtin_schema_extensions.json`, and incremental MVs read `TMVS` checkpoints alongside `TMVW` incremental `.wal` files (versions in the matrix below).
- `.thnsw` v3 (`THN3` + `TV01`) transparently loads legacy `THNS` v1/v2 vector files.
- Merkle `.pak` files transparently read both legacy LZ4 chunks and `TC01` / `FM01` / `TI01` / `FD01` frames, and `MerkleDagStore` reads both 64 MiB `.tpak` S3 packs and legacy `.blk`/`.dag` objects while `VERIFY INTEGRITY` validates all formats cleanly.
- Multi-Raft followers accept both legacy monolithic snapshots and **Streaming Multi-Raft Snapshots v2** (chunks of about 1–2 MiB, each at most 96 MiB raw; the MV catalog and dictionaries travel as parts of about 1 MiB to followers that advertise `snapshot_stream_v3`, and as one chunk each to followers that have replied with `snapshot_format_v3` but without `snapshot_stream_v3` (a follower not yet heard from receives no snapshot until a reply reports its capabilities); a follower on a build below Multi-Raft protocol version 3 answers HTTP 405 to `install_snapshot_v2` and receives no snapshot until it is upgraded; memory use is not constant), and apply replicated schema-evolution DDL (`MultiRaftCmd::ExecuteDdl`) idempotently during crash recovery and follower catch-up.
- Upgrade shards one replica at a time (rolling StatefulSet update), then coordinators, then stateless compactors. This keeps serving only with replicated Multi-Raft shards, as described below.

With `multiRaft.enabled=false`, each [shard ID maps to one endpoint](https://github.com/future-agi/trajectdb/blob/main/deploy/helm/trajectdb/templates/_helpers.tpl). The separate Raft control plane does not replicate shard data. During a restart, a [coordinator](https://github.com/future-agi/trajectdb/blob/main/src/cluster/coordinator.rs) can eject the only endpoint and fail [its readiness probe](https://github.com/future-agi/trajectdb/blob/main/deploy/helm/trajectdb/templates/coordinator.yaml). Kubernetes can then remove all coordinators from the Service. A graceful drain or a disruption budget cannot preserve availability here.

To keep a second endpoint, use `multiRaft.enabled=true` and at least two replicas per shard. A pair loses its write majority if either pod stops. Use **at least three healthy replicas per group** for maintenance, distributed across failure domains. [The coordinator template](https://github.com/future-agi/trajectdb/blob/main/deploy/helm/trajectdb/templates/coordinator.yaml) groups consecutive pod ordinals. Make `shards.replicas` (total pods) a multiple of `multiRaft.replicasPerShard` so the last group is complete. Leader changes can still interrupt requests. Check OTLP partial rejections even on successful HTTP responses.

Kubernetes rejects changes to `podManagementPolicy` on an existing StatefulSet. Before `helm upgrade`, read the live shard value with `kubectl -n <namespace> get statefulset <release>-shard -o jsonpath='{.spec.podManagementPolicy}'` and pass it as `--set shards.podManagementPolicy=<value>`. The chart default is `Parallel`.

### Compatibility matrix

| Component | This reader accepts | Upgrade and downgrade constraint |
| --- | --- | --- |
| [Text indexes](https://github.com/future-agi/trajectdb/blob/main/src/storage/fst_index.rs) | TIX1 and TIX2, with keys required for TIXE | Older readers may miss TIX2 support. |
| [Vector graphs](https://github.com/future-agi/trajectdb/blob/main/src/storage/vector.rs) | Legacy THNS and THN3 | The reader enforces a 256 MiB single-block `lz4::decompress` load cap (reached around ~160,000 1536-dimensional vectors). On a writable local node, once an encrypted `.thnsw` file authenticates under the active KMS key, an oversized graph triggers an automatic startup rebuild (the same as without a key) and `VERIFY INTEGRITY` treats a CRC-valid graph above 256 MiB as non-corruption. `/readyz` returns `503` while the rebuild runs during startup, and the startup rebuild stops scanning older segments once it reaches both in-memory caps (`250,000` full-text documents and `25,000` primary vector nodes). Read-only and `object_store_primary` nodes never rebuild at startup and still refuse to open an oversized encrypted `.thnsw` file (naming the file in the error). Format is unchanged, but rolling back to `v1.13.2` with a KMS key still refuses to start when `indexes/vectors.thnsw` or `indexes/vectors_d*.thnsw` exceeds 256 MiB until the server is stopped and those `.thnsw` files are deleted (and deleted again before each restart on `v1.13.2` while a graph stays above 256 MiB). |
| [Materialized views](https://github.com/future-agi/trajectdb/blob/main/src/storage/materialized_views.rs) | `TMVS` v1–v3 checkpoints, `TMVW` v1 JSON deltas and interim `MWD2` frames from pre-release builds. Writes `TMVS` v2 checkpoints and `TMVW` v1 JSON deltas, converting interim files on writable open. | Pre-release readers only understand v1/v2 checkpoints and JSON deltas. Before testing that reader on a copy, pause writers and run `VACUUM` on the current build to checkpoint the MV catalog and state, then verify the counts. Older binaries ignore on-disk seen-span indexes and score membership, so keep them read-only and avoid replaying updates on them. Future checkpoint or WAL header versions stop this reader without quarantining the files. |
| [WAL](https://github.com/future-agi/trajectdb/blob/main/src/storage/wal.rs), catalog, manifests and snapshots | Test the exact source and candidate builds with the actual keys and data formats. | Treat cross-release writes and downgrades as unverified. |
| [GenAI message parts](https://github.com/future-agi/trajectdb/blob/main/src/model/span.rs) | `parts` arrays in span `input_messages` and OTLP `gen_ai.input.messages`. Parts are included in each message's hashed bytes, so they change the `context_dag_head`. | A build without `parts` support drops them when it replays a replicated HTTP write. That replica then stores empty text for parts-only messages and a different `context_dag_head` from the other replicas for the same entry. Multi-Raft span batches are covered by the [`span_parts_v1` feature](upgrades.md#replicated-entry-features): until a shard group activates it, the leader appends span batches without `parts`, which such a build applies to the same messages and head, and a build without the feature stops applying at the activation entry. Coordinators, readers and compactors on such a build can omit `parts` as well. The rebalance verification digest of a span covers its `parts`, so source and target shards on different builds can report different digests for the same span. The Multi-Raft mixed-version gate checks command names only and does not detect `parts` in replicated HTTP writes. Upgrade every shard replica, coordinator, reader and compactor before clients send [messages with `parts`](../OTLP_COMPATIBILITY.md#genai-message-parts) and before a rebalance moves them. Messages without `parts` keep the same bytes, heads and digests. Do not roll a replica back to such a build while it can still apply or replay those entries, or at all once its shard group has activated `span_parts_v1`. |
| [Span PII redaction](https://github.com/future-agi/trajectdb/blob/main/src/model/pii.rs) | With `--pii-redact`, keeps ungrouped numeric IDs and date-prefixed IDs that pass the Luhn check in `user_id` and the other [identifier fields](#span-redaction), while card-redacting identifier values that contain whitespace or separator-grouped card numbers. | A build that card-redacts these fields stores such an ID as `[REDACTED_CARD]` when it ingests a span, applies a Multi-Raft span batch, replays a replicated HTTP write or applies WAL-shipped spans. Replicas of one span can then store different values in these fields. Spans already stored that way keep `[REDACTED_CARD]` after an upgrade. An earlier build stores identifier values that contain whitespace or separator-grouped card numbers without card redaction. Upgrade every replica and WAL follower before relying on numeric IDs in these fields, for example for `DELETE USER`. Do not roll a node back to such a build while it can still ingest or apply spans. |
| [Span cost estimation](https://github.com/future-agi/trajectdb/blob/main/src/model/pricing.rs) | Preserves a supplied nonzero `cost_usd` and estimates a missing or zero cost from the model and token counts (see [span cost estimation](../OTLP_COMPATIBILITY.md#span-cost-estimation)). | Each replica estimates the cost when it applies a Multi-Raft span batch or replays a replicated HTTP write, so builds with different pricing rules store different `cost_usd` values for the same entry. Pause writes that rely on automatic estimates, and wait for every voter's `last_applied` to reach its leader's `commit_index` in `GET /raft/status` before upgrading the first replica. Hold those writes until all replicas run the same version, and apply the same drain before a rollback that crosses a pricing change. `PROVE TRACE` and shard digests include `cost_usd`, so postpone dual-write rebalancing while pricing rules differ. Reconcile any rows written during the transition before comparing proofs or digests. |

1. Record the old image digests, chart revision, values, topology, keys and recovery point. Rehearse restoration in isolation. Test both RPC directions, replay and new writes with the exact mixed versions on a staging copy. Without that evidence, allow no version skew. Buffer ingestion, stop writers and background jobs and upgrade offline.
2. For a rehearsed rolling change, pause compaction and GC. Stage image changes by component and use StatefulSet partitions to admit a single pod change per step. A chart-wide image change can update several workloads together. Keep both Raft quorums healthy. Start with a follower, wait for log catch-up and verify leadership before proceeding. Then update coordinators and readers in batches that preserve capacity and resume background jobs last.
3. At each step compare Service endpoints, write errors, rejected spans and read-back of known trace IDs with the pre-change baseline. Stop on regression. Preserve any newly accepted writes for reconciliation.
4. To roll back, pause ingestion and isolate the affected processes. Reapply the previous chart, values and digest only if the old binary can read all new state. Otherwise restore the matched pre-upgrade storage and keys into a separate environment, reconcile later writes from the upstream buffer and verify reads and counts before switching traffic. A Helm rollback alone cannot undo disk or object-store changes.
5. With `multiRaft.enabled=true`, roll coordinators back before shards when the rollback crosses a new Multi-Raft log command. Do not start a shard rollback while committed entries of the newer command are unapplied on any replica. In `GET /raft/status` on every shard, each group must show `last_applied` equal to `commit_index` and `apply_error_count` 0.

---

## 11. Operational Runbooks

### Runbook A: Hard Crash (`SIGKILL` / Node Reboot) {#runbook-a-restart-after-a-crash}

1. Restart the shard process against the same `--data` directory (or spin up a fresh container in `--stateless-s3` mode against the same `--object-store` prefix). Preserve the failed volume and logs first. Restore the original node identity, storage keys, object-store prefix and data directory, or follow [isolated recovery](backup-restore-pitr.md) if the volume is missing.
2. TrajectDB automatically replays intact WAL frames (truncating any torn trailing frame cleanly), remounts `.tseg` + `.ctseg` segments + `builtin_schema_extensions.json` + S3 manifests (or restores `stateless_state/` + delta manifests in `--stateless-s3` mode), and skips already-flushed custom-table WAL frames via `flushed_through_seq` with **0 lost or duplicated acknowledged writes** under the durable default `--wal-fsync-every 1`. Wait for replay and inspect startup errors.
3. Verify `GET /readyz` returns HTTP `200` and `trajectdb_wal_errors_total == 0`. On a shard, `GET /readyz` returning `200 {"status":"ready"}` means startup finished, the process is not draining, Multi-Raft apply is not halted in any shard group on the node and the audit ledger is healthy. A `503` with `not ready: Multi-Raft state-machine apply halted` means a committed entry could not be applied, for example one written by a newer build. The message ends with each halted shard and either the error code of the entry it stopped on, for example `(shard 0: ERR_STORAGE)`, or `snapshot_install_pending`, the same values as `trajectdb_multi_raft_apply_halted{shard,reason}`. `snapshot_install_pending` also appears briefly during a normal snapshot install while local state is replaced; if it persists after a crash or install error, leave the node running so the leader repairs it automatically with a covering snapshot and never delete `install_pending.state` manually (doing so would allow log replay over half-installed state). Read `last_apply_error` in `GET /raft/status` before restoring traffic. A coordinator also checks shard health and any required control-plane lease.
4. Compare `trajectdb_wal_errors_total`, `trajectdb_flush_errors_total` and `trajectdb_s3_errors_total` before and after test traffic. Check restarts for counter resets. Run authenticated online `doctor` and `POST /api/v1/admin/scrub` against the storage node.
5. Read a known pre-crash trace. Submit a uniquely identified synthetic span via the normal ingestion route, inspect the OTLP partial-success fields and read the trace back. Confirm replica catch-up before restoring traffic.

### Runbook B: `trajectdb_scrub_corrupted_objects > 0` (Bit-Rot Alert) or Quorum Loss

1. Inspect `GET /api/v1/admin/scrub` to identify the corrupted segment path. Run offline `trajectdb scrub --data ...` only on a stopped copy. For a directory encrypted with a static KeyRing, add `--kms-key-file PATH` or `--kms-key-env VAR`.
2. If running `--object-store-primary` or `--stateless-s3`, evict the local cached `.tseg` file and restart the shard to re-hydrate cleanly from S3.
3. For local-only NVMe nodes, restore from the latest `BACKUP TO` snapshot + `RESTORE PITR` up to the last clean LSN.

Stop writes to affected storage and preserve evidence. Check key availability before declaring corruption. Use [troubleshooting and reseeding](troubleshooting.md#46-multi-raft-quorum-loss-split-brain-recovery). Do not run offline `scrub`, `backup` or `doctor` against a running directory. Offline `backup` and `doctor` take no KeyRing, so do not run them against an encrypted directory. For a previously affected replica with an invalid high Raft term, preserve the complete volume, isolate the replica and check the remaining quorum before replacement. Deleting only the Raft metadata can leave application state inconsistent.

### Runbook C: Coordinator Returning HTTP `413` on High-Cardinality Queries

1. HTTP `413` indicates a scatter-gather query exceeded `--max-fanin-mb` (default `64 MiB`).
2. Add a tighter time range, tenant predicate, or `LIMIT`, or increase `--max-fanin-mb` on coordinator replicas if memory headroom allows. Verify memory headroom before increasing the limit.

### Runbook D: Rising `trajectdb_columnar_segments` (Compaction Lag)

1. Check `trajectdb compactor` pod health and S3 IAM permissions (`s3:PutObject` with `If-None-Match` conditional writes). Also check flush errors, compactor logs, key availability and scratch space, and confirm compactors and GC use the same prefixes and retention settings as writers.
2. Scale `compactor.replicas` up horizontally or trigger an immediate local compaction with `POST /api/v1/admin/compact`. See [maintenance](maintenance-and-compaction.md).
