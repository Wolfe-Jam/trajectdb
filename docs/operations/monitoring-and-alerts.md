# Monitoring, Metrics & Production Alerting

TrajectDB exposes native Prometheus exposition metrics (`text/plain; version=0.0.4`) on `/metrics`, lightweight liveness/readiness probes on `/healthz`, `/readyz`, and `/ping`, optional storage-node gRPC health checking (`grpc.health.v1`) on `:4317`, and a pre-built Grafana dashboard (`deploy/grafana/trajectdb-overview-dashboard.json`) combining live PGwire SQL telemetry with Prometheus engine health.

> For incident response runbooks triggered by the alerts below, see [Troubleshooting](troubleshooting.md). For Kubernetes deployment and Helm values, see [Production Deployment](production-deployment.md).

---

## 1. Observability Architecture

<!-- illustrative -->
```mermaid
flowchart LR
    subgraph Cluster["TrajectDB Production Cluster"]
        Shard["Storage Shards\n:8081/metrics, /healthz, /readyz"]
        Coord["Coordinators\n:8081/metrics, /healthz, /readyz\noptional PGwire :5432"]
        Raft["Raft Control Plane\n:8081/healthz, /readyz"]
        Comp["Stateless Compactor\n:8081/metrics, /healthz, /readyz"]
    end

    SM["Prometheus / ServiceMonitor\nScrape :8081/metrics (15s)"] --> AM["Alertmanager\nPagerDuty / Slack / Opsgenie"]
    Shard --> SM
    Coord --> SM
    SM --> Graf["Grafana Overview Dashboard\n(Prometheus + PGwire SQL)"]
    Coord --> Graf
```

!!! tip "Dedicated Plaintext Probe Port (`--health-bind 0.0.0.0:8081`)"
    Always configure `--health-bind 0.0.0.0:8081` in Kubernetes so kubelet probes (`/healthz`, `/readyz`) and Prometheus `ServiceMonitor` scrapes (`/metrics`) work reliably even when the main ingress port (`--bind :4318`) enforces strict TLS 1.3 + client mTLS or RBAC API-key authentication. Never expose `:8081` outside your cluster network.

---

## 2. Selected Prometheus `/metrics` Catalog

### 2.1 Storage Node & Engine Metrics (`src/engine.rs`)

Every `trajectdb serve` instance exports the following metrics at `GET /metrics`, among others. Inspect `GET /metrics` for the exact set emitted by your binary.

#### Telemetry, Eval & Multimodal Inventory Gauges

| Metric Name | Type | Description |
| :--- | :--- | :--- |
| `trajectdb_spans_total` | `gauge` | Total stored AI agent spans across memtable and segments |
| `trajectdb_traces_total` | `gauge` | Total distinct traces tracked |
| `trajectdb_users_total` | `gauge` | Total distinct users tracked |
| `trajectdb_conversations_total` | `gauge` | Total distinct conversations/sessions tracked |
| `trajectdb_eval_scores_total` | `gauge` | Total evaluation scores stored in `eval_lsm` |
| `trajectdb_memories_total` | `gauge` | Total bi-temporal agent memories stored |
| `trajectdb_sensor_frames_total` | `gauge` | Total robotics/telemetry sensor frames stored |
| `trajectdb_media_assets_total` | `gauge` | Total multimodal media assets indexed |
| `trajectdb_computer_actions_total` | `gauge` | Total computer-use action events stored |
| `trajectdb_materialized_views_total` | `gauge` | Active persisted Materialized Views |

#### Storage, Tiering & Compression Gauges

| Metric Name | Type | Description |
| :--- | :--- | :--- |
| `trajectdb_columnar_segments` | `gauge` | Active `.tseg` columnar segment count (alert if unbounded bloat occurs) |
| `trajectdb_columnar_disk_bytes` | `gauge` | Total bytes on disk across active `.tseg` columnar segments |
| `trajectdb_merkle_dedup_ratio` | `gauge` | Merkle-DAG content-addressed prompt/prefix deduplication savings multiplier (e.g., `4.2500`) |
| `trajectdb_tape_segments_total` | `gauge` | Segments archived to sequential WORM `.ttape` containers |

#### Throughput, WAL Group Commit & Query Counters

| Metric Name | Type | Description |
| :--- | :--- | :--- |
| `trajectdb_ingests_total` | `counter` | Cumulative span ingest operations (`rate(...[5m])` = ingests/sec) |
| `trajectdb_queries_total` | `counter` | Cumulative SQL/ATQL queries executed (`rate(...[5m])` = QPS) |
| `trajectdb_query_cache_hits_total` | `counter` | Cumulative query result cache hits |
| `trajectdb_query_cache_enabled` | `gauge` | `1` when the SQL query result cache is on, `0` when `--disable-query-cache` (or a zero cache capacity) turned it off |
| `trajectdb_build_info` | `gauge` | Always `1`. Labels `version` (package version) and `git_sha` (source revision: the commit of the git checkout the binary was built from, or `TRAJECTDB_GIT_SHA` when the build environment sets it to a full 40-character commit id; any other value is ignored; `unknown` for a build without either, such as a container build that excludes `.git`). The coordinator exports the same gauge. |
| `trajectdb_wal_last_lsn` | `gauge` | Latest main WAL Log Sequence Number (record for PITR targets). With `--wal-fsync-every` other than `1` it can include records not yet synced. Before relying on PITR, check that the WAL is retained from LSN 1 (or from `pitr_base` after pruning) and that `chunks/` still holds the payloads. |
| `trajectdb_group_commit_batches_total` | `counter` | Cumulative leader-follower WAL group-commit batches flushed |
| `trajectdb_group_commit_writers_coalesced_total` | `counter` | Cumulative concurrent writers coalesced into group-commit batches (divide rate by `batches_total` for fan-in ratio) |

#### Durability, S3 & Bit-Rot Error Indicators

| Metric Name | Type | Description |
| :--- | :--- | :--- |
| `trajectdb_wal_errors_total` | `counter` | Cumulative local WAL write/fsync errors and pre-WAL Merkle storage or I/O failures (including during LWW tombstone flushes; **must remain `0`**) |
| `trajectdb_flush_errors_total` | `counter` | Cumulative segment flush errors (**must remain `0`**) |
| `trajectdb_s3_errors_total` | `counter` | Cumulative object-store write errors. An object-store-primary flush counts a failed Merkle pack, eval SST or segment upload, a failed segment manifest commit, and a custom-table manifest commit that still conflicts after 16 attempts; other custom-table publish errors in that flush are not counted. A stateless-S3 shard counts each failed segment write from span ingest and flush, compaction run by the shard, and DELETE/erasure rewrites (a failed local segment encode, segment PUT or manifest CAS commit), and each failed state-object PUT. On both paths, a manifest read or object existence check that fails inside a counted upload or commit attempt counts as that failed attempt. Nothing else is counted: stateless custom-table publishes, state-object and orphan-GC deletes, best-effort manifest hint writes, and read, list and GET errors outside counted attempts stay out of this counter. |
| `trajectdb_scrub_corrupted_objects` | `gauge` | Corrupted objects detected by last CRC32C/BLAKE3 integrity scrub (**page immediately if `> 0`**) |
| `trajectdb_stateless_rollup_checkpoint_skipped_total` | `counter` | Stateless-S3 rollup checkpoints that failed, for example while in-flight span writes held off the segment list. The published segment list did not advance, so a replacement pod feeds more segments at open. |
| `trajectdb_stateless_rollup_batches_unpublished` | `gauge` | Stateless-S3 ingest batches that updated a rollup view since this process last published a rollup checkpoint |
| `trajectdb_stateless_rollup_other_writer` | `gauge` | `1` when another process added span segments under this stateless-S3 prefix, so rollup checkpoints list no new segments and each batch publishes the rollup snapshot again (**alert if `1`**: run one writer pod per prefix) |
| `trajectdb_rollup_wal_retained_bytes` | `gauge` | Local mode: live write-ahead log bytes kept while rollup views hold batches that are not in a saved rollup snapshot; `0` otherwise |
| `trajectdb_rollup_wal_bound_releases_total` | `counter` | Times the bound `TRAJECTDB_ROLLUP_WAL_RETENTION_MAX_BYTES` marked every rollup view for rebuild so the write-ahead log could be pruned without a saved rollup snapshot |
| `trajectdb_rollup_views_rebuilding` | `gauge` | Rollup views whose reads fail until they are rebuilt from stored spans (**alert if `> 0` for long**: check the log for the failed rebuild) |
| `trajectdb_rollup_save_failures_total` | `counter` | Rollup snapshot saves that failed since the database was opened (**alert on increase**: rollup totals are kept in memory and the write-ahead log, which the bound above limits) |
| `trajectdb_legacy_restore_dirs` | `gauge` | Directories named `.trajectdb_restore_old_<pid>_<ns>` or `.trajectdb_restore_staging_<pid>_<ns>` next to the data directory, left by the restore of an older release. Counted at each scrape; `0` on a node with no local data directory (stateless S3 mode, and read-only replicas that read from an object store or cold store). They are kept until an operator removes them with `trajectdb restore --discard-legacy`; `trajectdb doctor` lists them with sizes. |
| `trajectdb_ingest_latched` | `gauge` | `1` while this node refuses writes: after a failed local WAL write or fsync or a read-only latch (until restart), or while stateless ingest cannot load a corrupt object-store manifest (until a later commit loads it, or until a background reload started by a `/readyz` probe, at most once every 10 s, loads it). `/readyz` returns `503` at the same time (**page immediately if `1`**; the chart's `TrajectDbIngestLatched` alert) |
| `trajectdb_stateless_manifest_faults_total` | `counter` | Stateless-S3 commits that found the object-store manifest undecodable. Each returns a retryable `503` / OTLP `UNAVAILABLE` with a 30 s retry delay |
| `trajectdb_legacy_plaintext_keys` | `gauge` | Plaintext attestation key files (`kms/attestation.key`, unsealed `kms/attestation_pq.key`) left by an earlier build without a KeyRing. Enabling TDE seals them; see [attestation keys without a KeyRing](enterprise-security.md). |
| `trajectdb_oidc_reload_failures_total` | `counter` | Reloads of the saved OIDC settings record on a read-only replica that failed (unreadable, undecryptable or invalid record, or a record that went missing) and kept the settings in force. Alert when it rises: the reader keeps trusting the previous keys. See [readers and coordinators](enterprise-security.md#live-oidc-configuration). |
| `trajectdb_oidc_last_reload_timestamp_seconds` | `gauge` | Unix time of the last check of the saved OIDC settings record that finished without an error; `0` on a writable node and before a reader's first poll. |
| `trajectdb_multi_raft_apply_halted{shard,reason}` | `gauge` | `1` for each Multi-Raft shard group on this node whose apply is halted; `reason` is the error code of the entry it stopped on (for example `ERR_STORAGE`) or `snapshot_install_pending` while a snapshot install is writing local state or waiting to recover after an interrupted install. A normal snapshot install shows `snapshot_install_pending` briefly until it commits; a replica left with `install_pending.state` after a crash or error repairs itself automatically once the leader streams a covering snapshot. Never delete `install_pending.state` manually. No sample while apply runs. See [failure and recovery](../architecture/failure-model.md#recovery). |
| `trajectdb_vector_index_fallback_total` | `counter` | IVF vector searches (`POST /api/v1/vectors/search`, `search_vector_ivf`) that the in-memory HNSW index answered because no `.tivf` index was attached. Those responses report `index_used: "hnsw"`. See [vector search endpoint](../guides/vector-and-hybrid-search.md#vector-http). |
| `trajectdb_ivf_delta_vectors` | `gauge` | Updated spans whose current vector IVF searches score exactly from the HNSW index, because the attached `.tivf` index holds an older vector, until the next `.tivf` build. At most 50,000; further updates stay out of IVF results until that build. |

#### Kernel I/O & Column Block Cache Metrics

| Metric Name | Type | Description |
| :--- | :--- | :--- |
| `trajectdb_kernel_hw_crc32c` | `gauge` | `1` if hardware-accelerated CRC32C (`SSE4.2` / `ARMv8`) is active, `0` otherwise |
| `trajectdb_kernel_mmap_active_segments` | `gauge` | Count of currently memory-mapped zero-copy `.tseg` segments |
| `trajectdb_kernel_mmap_read_hits_total` | `counter` | Cumulative zero-copy mmap segment reads |
| `trajectdb_kernel_io_uring_available` | `gauge` | `1` if Linux `io_uring` async kernel I/O is available, `0` otherwise |
| `trajectdb_column_cache_hits_total` | `counter` | Cumulative in-memory column block cache hits |
| `trajectdb_column_cache_misses_total` | `counter` | Cumulative in-memory column block cache misses |
| `trajectdb_column_cache_bytes` | `gauge` | Current RAM bytes occupied by the column block cache |
| `trajectdb_multi_raft_span_parts_legacy_batches_total` | `counter` | Span batches that a Multi-Raft shard leader in this process appended without their input messages' GenAI `parts`, because the shard group had not yet activated `span_parts_v1`. It rises during a rolling upgrade and stops rising once each shard group has activated the feature. See [replicated-entry features](upgrades.md#replicated-entry-features). |

#### IVF Vector Index Gauges

| Metric Name | Type | Description |
| :--- | :--- | :--- |
| `trajectdb_ivf_index_attached` | `gauge` | `1` while an IVF vector index (`.tivf`) is attached, `0` when none is attached. On a local or primary node, `POST /api/v1/vectors/search` answers from the in-memory HNSW index while `0`. On a `--stateless-s3` node, `POST /api/v1/vectors/search` returns HTTP 503 (`ivf_not_attached`) while `0` (after RBAC/RLS/tenant 403 checks) instead of falling back to HNSW; attach an index with `POST /api/v1/vectors/build` (rebuilt from caller-supplied items after restart) or re-attach a `.tivf` object. A drop to `0` after deletes on a node that attached a remote `.tivf` means the index was detached. Build a new index with `POST /api/v1/vectors/build`, or attach an object built after the deletes. Do not attach the detached object again: it still holds the deleted vectors and can serve them. |
| `trajectdb_ivf_index_remote` | `gauge` | `1` when the attached IVF index is a remote object-store file |
| `trajectdb_ivf_masked_vectors` | `gauge` | Vector ids masked in the attached IVF index by deletes and updates. An estimate that does not count whole-trace masks. On a local index, deletes, purges, retention expiry and `VACUUM` check the masks against the file and unmask the ids it does not hold, so only masks added since the last check can count ids the index never held. On a remote index the masks are never checked. |
| `trajectdb_ivf_needs_rebuild` | `gauge` | `1` when masked vectors exceed the rebuild threshold (20% of the index by default) on a local index; rebuild the index to drop them. Always `0` for a remote index, whose masks are not checked against the file. |

### 2.2 Coordinator & Distributed Cluster Metrics (`src/cluster/coordinator.rs`)

Every `trajectdb coordinator` instance exports the following cluster-routing and rebalancing metrics at `GET /metrics`, among others:

| Metric Name | Type | Description |
| :--- | :--- | :--- |
| `trajectdb_coordinator_shards` | `gauge` | Active shard count in the consistent-hash topology ring |
| `trajectdb_coordinator_ejected_endpoints` | `gauge` | Shard endpoints currently ejected by the health circuit breaker (**page if `> 0`**) |
| `trajectdb_coordinator_routed_writes_total` | `counter` | Cumulative write requests routed to owning shard leaders |
| `trajectdb_coordinator_scatter_queries_total` | `counter` | Cumulative scatter-gather analytical queries fanned out across shards |
| `trajectdb_coordinator_query_cache_hits_total` | `counter` | Cumulative coordinator query result cache hits |
| `trajectdb_coordinator_query_cache_enabled` | `gauge` | `1` when the coordinator query result cache is configured on (`--coord-query-cache`), `0` when it is off |
| `trajectdb_coordinator_replica_failovers_total` | `counter` | Cumulative automatic read/write failovers to healthy replica endpoints |
| `trajectdb_coordinator_pooled_reuses_total` | `counter` | Cumulative persistent HTTP/mTLS connection pool reuses to shards |
| `trajectdb_coordinator_rebalance_active` | `gauge` | `1` while a live shard rebalance (`Preparing`, `Backfilling`, `Verifying`, `Pruning`) is in progress, `0` when idle |
| `trajectdb_coordinator_rebalance_spans_migrated_total` | `counter` | Cumulative spans migrated across shards during online rebalancing |

The coordinator also exports `trajectdb_component_ready{role="coordinator"}`, the reader-pool series (`trajectdb_reader_pool_size`, `trajectdb_reader_routed_queries_total`, `trajectdb_reader_fallback_total`, `trajectdb_reader_stale_replies_total` for reader replies discarded under `--reader-max-staleness-ms`, and the `trajectdb_reader_checkpoint_age_seconds` histogram of the checkpoint ages Multi-Raft readers report, labelled `outcome="served"` or `outcome="discarded"`), the `trajectdb_query_duration_seconds` histogram and `trajectdb_rebalancer_*` series. Inspect `GET /metrics` for the exact set emitted by your binary.

### 2.3 Staging Shadow-Diff Metrics (`deploy/k8s-sandbox/shadow-diff-cronjob.yaml`)

When running ClickHouse-to-TrajectDB shadow parity checks, the sandbox `CronJob` emits **5 parity gauges** labeled with `namespace="trajectdb-sandbox"`:

| Metric Name | Type | Description |
| :--- | :--- | :--- |
| `trajectdb_sandbox_shadow_diff_pass` | `gauge` | `1` if latest shadow-diff passed with zero mismatches, `0` otherwise |
| `trajectdb_sandbox_shadow_diff_checks_total` | `gauge` | Total parity checks executed in the latest run |
| `trajectdb_sandbox_shadow_diff_passed_total` | `gauge` | Parity checks passed in the latest run |
| `trajectdb_sandbox_shadow_diff_mismatches_total` | `gauge` | Parity mismatches detected (**blocks production cutover if `> 0`**) |
| `trajectdb_sandbox_shadow_diff_last_run_timestamp_seconds` | `gauge` | Unix epoch seconds of the most recent completed shadow-diff run |

---

## 3. Grafana Overview Dashboard (`deploy/grafana/`)

TrajectDB ships a ready-to-import Grafana dashboard at `deploy/grafana/trajectdb-overview-dashboard.json` (refresh `15s`, default window `6h`) backed by two datasources:

- `trajectdb-pgwire` (PostgreSQL datasource pointed at TrajectDB PGwire `:5432`: set `pgwire.enabled=true` and use the coordinator Service, e.g. `trajectdb.trajectdb.svc.cluster.local:5432`, with the analyst role, its credential and a trusted public CA)
- `trajectdb-prometheus` (Prometheus datasource scraping `:8081/metrics`)

### Dashboard Panel Breakdown (16 Built-In Panels + 4 Recommended Production SLO Panels)

The Grafana PostgreSQL datasource expands `$__unixEpochNanoFilter(column)` into inclusive lower and upper bounds in Unix nanoseconds. Span and trace panels use the start time. Score panels use the evaluation creation time. Panel 11 groups range-bound `spans` by `user_id`. Panels 17 to 20 are not in the shipped JSON; add them yourself.

| Row | Panel ID | Title | Datasource | Query / Metric Summary |
| :--- | :---: | :--- | :--- | :--- |
| **Row 1: Executive KPIs** | `1` | Total Spans | PGwire SQL | `SELECT COUNT(*) AS total_spans FROM spans WHERE $__unixEpochNanoFilter(start_ns)` |
| | `2` | Total Traces | PGwire SQL | `SELECT COUNT(*) AS total_traces FROM traces WHERE $__unixEpochNanoFilter(start_ns)` |
| | `3` | Total Token Burn | PGwire SQL | `SELECT SUM(input_tokens) + SUM(output_tokens) AS total_tokens FROM spans WHERE $__unixEpochNanoFilter(start_ns)` |
| | `4` | Total LLM Cost (USD) | PGwire SQL | `SELECT SUM(cost_usd) AS total_cost_usd FROM spans WHERE $__unixEpochNanoFilter(start_ns)` (`yellow >= $100`, `red >= $1000`) |
| | `5` | Span Error Rate (%) | PGwire SQL | `100.0 * COUNT_IF(status = 'ERROR') / COUNT(*) FROM spans WHERE $__unixEpochNanoFilter(start_ns)` (`yellow >= 2%`, `red >= 5%`) |
| | `6` | Eval Pass Rate (%) | PGwire SQL | `100.0 * COUNT_IF(value_bool = true) / COUNT(*) FROM scores WHERE $__unixEpochNanoFilter(created_ns)` (`red < 80%`, `green >= 92%`) |
| **Row 2: Throughput & Latency** | `7` | Span Throughput & Errors / Min | PGwire SQL | `DATE_TRUNC('minute', start_ns)` span & error bar timeseries with `WHERE $__unixEpochNanoFilter(start_ns)` |
| | `8` | Span Latency Percentiles (ms) | PGwire SQL | `P50(duration_ms)`, `P95(duration_ms)`, `P99(duration_ms)` per minute with `WHERE $__unixEpochNanoFilter(start_ns)` |
| **Row 3: Cost, Models & Users** | `9` | Token Burn, Cost & Latency by Model | PGwire SQL | `WHERE $__unixEpochNanoFilter(start_ns) GROUP BY model ORDER BY cost_usd DESC` |
| | `10` | Top Failing Models & Agents | PGwire SQL | `WHERE $__unixEpochNanoFilter(start_ns) AND status = 'ERROR' GROUP BY model, agent_name LIMIT 20` |
| | `11` | Top Users by Cost Burn & Span Volume | PGwire SQL | `SELECT user_id, COUNT(DISTINCT trace_id) AS trace_count, COUNT(*) AS span_count, SUM(cost_usd) AS total_cost_usd FROM spans WHERE user_id IS NOT NULL AND user_id != '' AND $__unixEpochNanoFilter(start_ns) GROUP BY user_id ORDER BY total_cost_usd DESC LIMIT 20` |
| | `12` | Evaluation Quality by Scorer | PGwire SQL | `WHERE $__unixEpochNanoFilter(created_ns) GROUP BY name` avg score & pass rate across `scores` |
| | `13` | Slowest & Highest-Impact Traces | PGwire SQL | `SELECT ... FROM traces WHERE $__unixEpochNanoFilter(start_ns) ORDER BY duration_ms DESC LIMIT 25` |
| **Row 4: Storage & Cluster Health** | `14` | Engine Ingest & Query Throughput | Prometheus | `rate(trajectdb_ingests_total[5m])`, `rate(trajectdb_queries_total[5m])`, `rate(trajectdb_query_cache_hits_total[5m])` |
| | `15` | Merkle Dedup, Segments & Group Commit | Prometheus | `avg(trajectdb_merkle_dedup_ratio)`, `sum(trajectdb_columnar_segments)`, WAL group-commit fan-in ratio |
| | `16` | Durability, Scrubber & Circuit Breaker | Prometheus | `trajectdb_scrub_corrupted_objects`, `increase(trajectdb_wal_errors_total[5m]) + flush_errors`, `trajectdb_s3_errors_total`, `trajectdb_coordinator_ejected_endpoints` |
| **Recommended SLO Extensions** | `17` | Column Cache Hit Ratio (%) | Prometheus | `100 * rate(trajectdb_column_cache_hits_total[5m]) / (rate(trajectdb_column_cache_hits_total[5m]) + rate(trajectdb_column_cache_misses_total[5m]))` |
| | `18` | Container RSS & Disk Watermark | cAdvisor / K8s | `container_memory_working_set_bytes` summed by pod & `kubelet_volume_stats_available_bytes / kubelet_volume_stats_capacity_bytes` (selectors in [section 4](#capacity-alerts)) |
| | `19` | Query Engine P99 Latency (ms) | PGwire SQL | `SELECT P99(elapsed_ms) AS query_p99_ms FROM system.query_log` |
| | `20` | Multi-Raft / Coordinator Failovers | Prometheus | `rate(trajectdb_coordinator_replica_failovers_total[5m])` & `sum(trajectdb_component_ready{role="raft"})` |

---

## 4. Production Prometheus Alerting Rules

The Helm chart ships a `PrometheusRule` (for `kube-prometheus-stack`) with durability, availability, compaction, cache, query-governor, sharding, backup and CDC alerts. It has no latency, memory or disk-capacity rule; for memory and disk, see [capacity alerts](#capacity-alerts) and the [additional rules](#additional-rules) below. Install the Prometheus Operator CRDs and set `monitoring.prometheusRule.enabled=true`. Enable `serviceMonitor.enabled` and configure the Operator's selectors to pick up both resources. The [chart template](https://github.com/future-agi/trajectdb/blob/main/deploy/helm/trajectdb/templates/prometheusrule.yaml) owns the alert names, expressions and durations. Set `monitoring.prometheusRule.runbookBaseUrl` if you host the runbooks elsewhere. To run the rules without the Operator, render them and convert the `spec.groups` list into a standalone `alerts.yml`:

<!-- illustrative -->
```bash
helm template trajectdb deploy/helm/trajectdb -n trajectdb \
  --set monitoring.prometheusRule.enabled=true,serviceMonitor.enabled=true \
  --show-only templates/prometheusrule.yaml
```

### SLO Threshold Summary

Thresholds in `monitoring.prometheusRule.thresholds` default to `shardSkewRatio: 1.8`, `columnCacheMinHitRatio: 0.70` and `compactorStallSecs: 900`.

| Alert Name | Severity | Threshold | Window (`for`) | Runbook Link |
| :--- | :---: | :--- | :---: | :--- |
| `TrajectDbBitRotCorruptionDetected` | `critical` | `trajectdb_scrub_corrupted_objects > 0` | `0m` (immediate) | [Bit-rot recovery](alerts/bit-rot-recovery.md) |
| `TrajectDbWalOrFlushErrors` | `critical` | `increase(trajectdb_wal_errors_total[5m]) > 0` or `increase(trajectdb_flush_errors_total[5m]) > 0` | `1m` | [WAL or flush errors](alerts/wal-flush-errors.md) |
| `TrajectDbIngestLatched` | `critical` | `trajectdb_ingest_latched == 1` | `0m` (immediate) | [WAL or flush errors](alerts/wal-flush-errors.md) |
| `TrajectDbObjectStoreErrors` | `critical` | `increase(trajectdb_s3_errors_total[5m]) > 0` | `2m` | [Object-store errors](alerts/object-store-errors.md) |
| `TrajectDbShardEndpointsEjected` | `critical` | `sum(trajectdb_coordinator_ejected_endpoints) > 0` | `1m` | [Shard endpoint ejected](alerts/shard-endpoint-ejected.md) |
| `TrajectDbRaftQuorumDegraded` | `critical` | Fewer ready Raft pods (`trajectdb_component_ready{role="raft"}`) than a majority of `raft.replicas`, `2` of the default `3`. Rendered only with `raft.enabled=true` | `1m` | [Raft quorum degraded](alerts/raft-quorum-degraded.md) |
| `TrajectDbComponentNotReady` | `critical` | `trajectdb_component_ready == 0` for any role except `pg_mirror` | `2m` | [Component not ready](alerts/component-not-ready.md) |
| `TrajectDbBackupVerifyJobFailed` | `critical` | `kube_job_status_failed > 0` for a `<release>-backup-verify-*` Job | `5m` | [Backup verification failed](alerts/backup-verify-failed.md) |
| `TrajectDbPgMirrorNotReady` | `critical` | Snapshot complete and `trajectdb_pg_mirror_ready == 0` | `2m` | [PostgreSQL mirror not ready](alerts/pg-mirror-not-ready.md) |
| `TrajectDbPgMirrorWalLagHigh` | `critical` | `trajectdb_pg_mirror_lag_alert_active == 1` | `5m` | [PostgreSQL mirror WAL lag](alerts/pg-mirror-wal-lag.md) |
| `TrajectDbCompactorCycleErrors` | `warning` | `increase(trajectdb_compactor_cycle_errors_total[5m]) > 0` | `2m` | [Compactor errors](alerts/compactor-errors.md) |
| `TrajectDbCompactorStalled` | `warning` | No error-free compactor cycle for `compactorStallSecs` since the worker started or last succeeded | `5m` | [Compactor errors](alerts/compactor-errors.md) |
| `TrajectDbShardSkewHigh` | `warning` | Max/mean shard `trajectdb_spans_total` or `trajectdb_columnar_disk_bytes` above `shardSkewRatio` | `10m` | [Shard skew](alerts/shard-skew-rebalance.md) |
| `TrajectDbColumnCacheHitRatioLow` | `warning` | Column cache hit ratio below `columnCacheMinHitRatio` while the cache serves reads | `10m` | [Cache hit ratio](alerts/cache-hit-ratio.md) |
| `TrajectDbQueryGovernorRejections` | `warning` | `increase(trajectdb_query_governor_rejected_total[5m]) > 0` | `5m` | [Query governor rejections](alerts/query-governor-rejections.md) |
| `TrajectDbRebalancerSplitsAborted` | `warning` | `increase(trajectdb_rebalancer_splits_aborted_total[15m]) > 0` | `1m` | [Rebalancer split aborted](alerts/rebalancer-split-aborted.md) |

The Raft readiness rule is rendered only with `raft.enabled=true`. It takes the highest `trajectdb_component_ready{role="raft"}` value for each `<release>-raft-<i>` pod, so duplicate scrapes count once, sums them and fires when the total is below `floor(raft.replicas / 2) + 1`. A pod without a series counts as not ready, so the rule also fires when **all Raft targets disappear**, while `TrajectDbComponentNotReady` stays silent. Missing scrapes can look like quorum loss. Confirm discovery and inspect the peers before acting. A readiness count alone cannot establish consensus. The backup alert checks a [temporary integrity drill](backup-restore-pitr.md#kubernetes). Monitor retained copies independently.

### Capacity alerts

For additional capacity alerts use pod names, since container names vary by component. For release and namespace `trajectdb`, start with these cAdvisor and kubelet selectors. Replace the release prefix and namespace for other installations. Validate target labels and configure thresholds from measured headroom.

<!-- illustrative -->
```promql
sum by (pod) (container_memory_working_set_bytes{namespace="trajectdb",pod=~"trajectdb-(coordinator|shard|readers|raft|compactor)-.*",container!="",container!="POD"})
```

<!-- illustrative -->
```promql
kubelet_volume_stats_available_bytes{namespace="trajectdb",persistentvolumeclaim=~"(data-trajectdb-shard|raft-data-trajectdb-raft)-[0-9]+"}
/
kubelet_volume_stats_capacity_bytes{namespace="trajectdb",persistentvolumeclaim=~"(data-trajectdb-shard|raft-data-trajectdb-raft)-[0-9]+"}
```

### Additional rules (not shipped by the chart) {#additional-rules}

Save the following `PrometheusRule` (for `kube-prometheus-stack`) or standalone `alerts.yml` next to the chart's rules to add memory, disk, segment-count, failover, ingest and shadow-diff alerts. The rules use the pod and PVC selectors above for release and namespace `trajectdb`. Each ratio drops series with a zero denominator before dividing, so a container without a memory limit never fires. The thresholds are starting points; tune them from measured headroom. `TrajectDbShadowDiffMismatch` needs the [shadow-diff `CronJob`](https://github.com/future-agi/trajectdb/blob/main/deploy/k8s-sandbox/shadow-diff-cronjob.yaml) to push its gauges to a Pushgateway (`PROMETHEUS_PUSHGATEWAY_URL`) that Prometheus scrapes.

| Alert Name | Severity | Threshold | Window (`for`) | Runbook Link |
| :--- | :---: | :--- | :---: | :--- |
| `TrajectDbDiskWatermarkCritical` | `critical` | PVC free space `< 15%` | `5m` | [Disk Playbook](troubleshooting.md#42-disk-full-wal-growth-segment-bloat) |
| `TrajectDbDiskWatermarkWarning` | `warning` | PVC free space `< 25%` | `10m` | [Disk Playbook](troubleshooting.md#42-disk-full-wal-growth-segment-bloat) |
| `TrajectDbHighMemoryRss` | `warning` | Pod working-set RSS `> 85%` of limit | `10m` | [OOM Playbook](troubleshooting.md#41-oom-kills-high-memory-rss) |
| `TrajectDbSegmentBloatHigh` | `warning` | `trajectdb_columnar_segments > 500` | `15m` | [Compaction Guide](maintenance-and-compaction.md#2-compaction-lifecycle-tseg-and-ctseg) |
| `TrajectDbReplicaFailoverSpike` | `warning` | `increase(replica_failovers_total[5m]) > 5` | `2m` | [Quorum Playbook](troubleshooting.md#46-multi-raft-quorum-loss-split-brain-recovery) |
| `TrajectDbIngestStalled` | `warning` | `rate(trajectdb_ingests_total[10m]) == 0` (when active) | `10m` | [Troubleshooting](troubleshooting.md) |
| `TrajectDbShadowDiffMismatch` | `warning` | `trajectdb_sandbox_shadow_diff_mismatches_total > 0` | `0m` | [Sandbox Validation](sandbox-and-shadow-validation.md) |

<!-- illustrative -->
```yaml
apiVersion: monitoring.coreos.com/v1
kind: PrometheusRule
metadata:
  name: trajectdb-production-alerts
  namespace: monitoring
  labels:
    release: kube-prometheus-stack
spec:
  groups:
    - name: trajectdb.cluster_and_quorum
      interval: 15s
      rules:
        - alert: TrajectDbReplicaFailoverSpike
          expr: sum by (namespace) (increase(trajectdb_coordinator_replica_failovers_total{namespace="trajectdb"}[5m])) > 5
          for: 2m
          labels:
            severity: warning
          annotations:
            summary: "Frequent shard replica failovers in {{ $labels.namespace }}"
            description: "{{ $value }} replica failovers recorded in 5m. Investigate shard pod restarts, mTLS expiry, or network flaps."

    - name: trajectdb.capacity_and_performance
      interval: 30s
      rules:
        - alert: TrajectDbHighMemoryRss
          expr: >
            sum by (namespace, pod, container) (container_memory_working_set_bytes{namespace="trajectdb",pod=~"trajectdb-(coordinator|shard|readers|raft|compactor)-.*",container!="",container!="POD"})
            / sum by (namespace, pod, container) (container_spec_memory_limit_bytes{namespace="trajectdb",pod=~"trajectdb-(coordinator|shard|readers|raft|compactor)-.*",container!="",container!="POD"} > 0)
            > 0.85
          for: 10m
          labels:
            severity: warning
          annotations:
            summary: "TrajectDB pod {{ $labels.pod }} RSS above 85% of container limit"
            description: "Consider reducing --block-cache-mb or --max-query-memory-mb, or run SYSTEM DROP MARK CACHE."

        - alert: TrajectDbDiskWatermarkWarning
          expr: >
            kubelet_volume_stats_available_bytes{namespace="trajectdb",persistentvolumeclaim=~"(data-trajectdb-shard|raft-data-trajectdb-raft)-[0-9]+"}
            / (kubelet_volume_stats_capacity_bytes{namespace="trajectdb",persistentvolumeclaim=~"(data-trajectdb-shard|raft-data-trajectdb-raft)-[0-9]+"} > 0)
            < 0.25
          for: 10m
          labels:
            severity: warning
          annotations:
            summary: "PVC {{ $labels.persistentvolumeclaim }} free disk below 25%"
            description: "Run OPTIMIZE TABLE spans (without FINAL) / VACUUM, evaluate retention tiers, or expand PVC capacity."

        - alert: TrajectDbDiskWatermarkCritical
          expr: >
            kubelet_volume_stats_available_bytes{namespace="trajectdb",persistentvolumeclaim=~"(data-trajectdb-shard|raft-data-trajectdb-raft)-[0-9]+"}
            / (kubelet_volume_stats_capacity_bytes{namespace="trajectdb",persistentvolumeclaim=~"(data-trajectdb-shard|raft-data-trajectdb-raft)-[0-9]+"} > 0)
            < 0.15
          for: 5m
          labels:
            severity: critical
          annotations:
            summary: "PVC {{ $labels.persistentvolumeclaim }} free disk below 15%"
            description: "Immediate action required to prevent WAL write failures. Expand volume or offload cold segments to S3."

        - alert: TrajectDbSegmentBloatHigh
          expr: max by (namespace, pod) (trajectdb_columnar_segments{namespace="trajectdb"}) > 500
          for: 15m
          labels:
            severity: warning
          annotations:
            summary: "High uncompacted segment count ({{ $value }}) on {{ $labels.pod }}"
            description: "Verify merges are not paused (SYSTEM START MERGES) and check compactor worker health."

        - alert: TrajectDbIngestStalled
          expr: >
            sum by (namespace) (rate(trajectdb_ingests_total{namespace="trajectdb"}[10m])) == 0
            and sum by (namespace) (trajectdb_spans_total{namespace="trajectdb"}) > 0
          for: 10m
          labels:
            severity: warning
          annotations:
            summary: "Zero span ingests recorded for 10m in {{ $labels.namespace }}"
            description: "Verify upstream OTLP/ClickHouse writers, API keys, and rate limits (--rate-limit-rps)."

        - alert: TrajectDbShadowDiffMismatch
          expr: trajectdb_sandbox_shadow_diff_mismatches_total > 0
          for: 0m
          labels:
            severity: warning
          annotations:
            summary: "ClickHouse vs TrajectDB shadow-diff detected {{ $value }} mismatch(es)"
            description: "Inspect the shadow-diff CronJob logs before proceeding with production cutover."
```

### Monitoring Query P99 Latency & Materialized View Row Counts via SQL

In addition to Prometheus counters, query `system.query_log`, `system.processes` and `system.tables` from Grafana or a lightweight exporter to track exact query P99 latency and MV row-count growth. `system.tables` has no refresh-time or lag column, so it cannot show how far a materialized view is behind. With authentication enabled, `system.query_log` (`query_log`, `SHOW QUERIES`) and `system.processes` (`SHOW PROCESSES`, `KILL QUERY`) are not filtered by row-level security and require a superuser or an unscoped admin role (an explicit `GRANT SELECT ON query_log` remains honored for `SELECT`, `EXPLAIN`, and `SHOW QUERIES`).

<!-- illustrative -->
```sql
-- Query P99 execution latency & cache hit rate over recent queries
SELECT
    COUNT(*) AS total_queries,
    ROUND(P50(elapsed_ms), 2) AS p50_ms,
    ROUND(P95(elapsed_ms), 2) AS p95_ms,
    ROUND(P99(elapsed_ms), 2) AS p99_ms,
    ROUND(100.0 * COUNT_IF(cache_hit = true) / COUNT(*), 2) AS cache_hit_pct
FROM system.query_log;

-- Check active long-running queries exceeding 10 seconds (`elapsed` is in seconds)
SELECT query_id, elapsed, query
FROM system.processes
WHERE elapsed > 10
ORDER BY elapsed DESC;

-- List materialized views and rollup targets with their row counts (track growth between polls)
SELECT name, engine, total_rows
FROM system.tables
WHERE engine LIKE '%Materialized%' OR engine = 'AggregatingMergeTree';
```

### Reader query rate

The engine exports `trajectdb_queries_total`. The optional reader HPA expects a derived Pods metric named `trajectdb_queries_per_second`. Configure the following Prometheus Adapter rule in its Helm values. Check that Prometheus attaches `namespace` and `pod` to reader counters and avoids duplicate scrapes.

<!-- illustrative -->
```yaml
rules:
  custom:
    - seriesQuery: 'trajectdb_queries_total{namespace!="",pod!=""}'
      resources:
        overrides:
          namespace: {resource: namespace}
          pod: {resource: pod}
      name:
        matches: "^trajectdb_queries_total$"
        as: trajectdb_queries_per_second
      metricsQuery: 'sum(rate(<<.Series>>{<<.LabelMatchers>>}[1m])) by (<<.GroupBy>>)'
```

Verify the per-pod rate under load using `custom.metrics.k8s.io` before setting `readers.hpa.customQpsMetric.enabled=true`. Enable readers and the reader HPA as well. Tune `targetAverageValue` to observed capacity.

---

## 5. Kubernetes Health Probes & Prometheus `ServiceMonitor`

### Probe Endpoints

| Endpoint | Port | Auth Required? | Storage-node response | Recommended Probe |
| :--- | :---: | :---: | :--- | :--- |
| `GET /healthz` (alias `/health`) | `8081` (`--health-bind`) | No | `200 {"status":"ok"}` | `livenessProbe` and `startupProbe` |
| `GET /readyz` | `8081` (`--health-bind`) | No | `200 {"status":"ready"}`, or `503` during startup, drain, a halted Multi-Raft apply or a degraded audit ledger | `readinessProbe` |
| `GET /ping` | `4318` | No | `200 Ok.\n` | ClickHouse HTTP load-balancer health check |
| `GET /metrics` | `8081` (`--health-bind`) | No | `200 text/plain; version=0.0.4` (`503` until the database is open) | Prometheus `ServiceMonitor` |
| `grpc.health.v1/Check` | `4317` (`--grpc-bind`, when set) | TLS if enabled | `SERVING` | gRPC / Envoy load-balancer health check |

On the main HTTP port (`:4318`), `/healthz` also answers, with `{"status":"ok","engine":"trajectdb"}`.

The coordinator, Raft and compactor health listeners add a `role` field to these bodies, for example `{"status":"ok","role":"coordinator"}`. The Raft and compactor `/readyz` body also carries an `info` field. Probes check only the status code.

### Probe semantics

[The storage health listener](https://github.com/future-agi/trajectdb/blob/main/src/server/http.rs) serves plaintext HTTP on the chart's internal health port. Scrape the coordinator via `<release>-health:8081`. Keep this port private.

| Endpoint | Storage-node response | Interpretation |
| --- | --- | --- |
| `GET /healthz` | `200 {"status":"ok"}` | The probe listener responds, even during startup. |
| `GET /readyz` | `200 {"status":"ready"}` | Startup finished, the process is not draining, and the audit ledger accepts appends. Startup, drain, a halted Multi-Raft apply or a degraded audit ledger return 503. |
| `GET /metrics` | Prometheus text once initialized | Check WAL, flush, object-store and scrub errors. |

The audit ledger becomes degraded when an audit append fails or when opening the ledger finds a problem. While the fault lasts, `/readyz` returns 503 with `not ready: audit ledger degraded: <reason>`, and mutations that must record an audit intent first, such as SQL writes and DDL, RBAC, KMS, GDPR erasure, trace purge, geo-residency and OIDC settings changes, fail with `audit intent unavailable, mutation not started`. Under the default `--audit-on-failure fail-operation`, a request authenticated with an API key or OIDC JWT is usually refused earlier, at its `auth.success` record, as described in [audit write failures](enterprise-security.md#audit-on-failure). An I/O error such as `ENOSPC` or `EMFILE` makes the fault transient, and the reason starts with `transient audit I/O failure`. `serve` retries recovery in the background about every 2 seconds; other commands have no such timer. Each audited append also retries recovery first. A recovery attempt re-reads and verifies the whole committed ledger against its checkpoint, removes any partial record after the committed end and writes a new checkpoint. Both background recovery (`AuditLogger::try_recover_transient`) and audited appends hold the audit ledger mutex during full-prefix verification, which can take many seconds on a ledger of hundreds of megabytes. During that time `/readyz` and audited requests wait for the lock instead of answering at once. A readiness probe that times out counts as a failure, so the node still receives no routed traffic. `/healthz` does not acquire the audit ledger mutex itself, but on Unix the `:8081` health probe listener runs `/healthz` and `/readyz` on the same single-threaded reactor loop, so a `/readyz` blocked on that mutex stalls subsequent `/healthz` probes on `:8081` until verification finishes (the main HTTP listener on `:4318` serves `/healthz` without acquiring the mutex). Once an attempt succeeds, the fault clears and `/readyz` returns 200 without a restart. Other faults are not cleared automatically: a changed ledger length, a checkpoint changed outside the process, a committed record that fails verification, an append failure that is not an I/O error, or a problem found when the ledger was opened.

Coordinator readiness also checks the control-plane lease where applicable and whether a shard has lost all healthy endpoints. After a restart, check errors and perform an end-to-end ingest and query as described in [Runbook A](production-deployment.md#runbook-a-restart-after-a-crash). See [shard probes and shutdown hooks](https://github.com/future-agi/trajectdb/blob/main/deploy/helm/trajectdb/templates/shards.yaml) for actual periods and mounted identities.

A reader that mounts several prefixes labels each mount's engine series on `:8081/metrics` with `shard="<id>"`, the ID that `X-TrajectDB-Target-Shard` uses. When one logical shard has several replica mounts (a repeated `ID=PREFIX` in `--object-store-prefixes`), every replica is exported with an extra `replica="<n>"` label, its position among that shard's mounts, and `trajectdb_reader_replica_selected` marks the replica that serves reads. Process-wide families appear once. A reader with a single mount keeps unlabelled series.

An untargeted `GET /metrics` on the reader's main listener returns the same per-mount series. With `X-TrajectDB-Target-Shard`, the main listener returns only the replica that serves that shard. The untargeted output keeps every mount, including a lagging replica or one whose latest manifest was rejected. The `replica` label counts from zero. Compare `trajectdb_reader_refresh_errors_total` across the `shard` and `replica` labels to find the mount whose manifest refresh fails. Do not add row counts across replicas, because each replica holds the same data.

`trajectdb_reader_mounted_shards` counts configured logical shards, not replica mounts. The reader's `:8081/readyz` body lists `shard_manifest_epochs` in ascending shard ID order. Each value is the manifest epoch of the replica serving that shard, or 0 when no eligible publication is mounted. The probe still returns 200 in that case, so readiness alone does not show that every group is available. It returns 503 with `"status":"not_ready"` and a `reason` that names the shard while any mounted shard has a degraded audit ledger or has kept failing to reload saved OIDC settings; see [audit write failures](enterprise-security.md#audit-on-failure). `trajectdb_audit_append_failures_total` and `trajectdb_oidc_settings_reload_failures_total` are per-mount series on `:8081/metrics`. On the coordinator, compare `trajectdb_reader_routed_queries_total` and `trajectdb_reader_fallback_total` with [the rollout checks](production-deployment.md#multi-raft-reader-rollout-and-recovery).

The compactor's `/readyz` returns 503 when a prefix's worker exited, failed 3 cycles in a row, or finished no error-free cycle within the stall window. The window defaults to 10 daemon intervals and at least 600 seconds; `TRAJECTDB_COMPACTOR_STALL_SECS` overrides it. Its `/metrics` adds per-prefix error, cycle, consecutive-failure, stall, last-success and start series. See [compactor errors](alerts/compactor-errors.md).

### Production Probe & Graceful Shutdown Configuration (`deploy/helm/trajectdb/templates/shards.yaml`)

Rendered for release and namespace `trajectdb` with `tls.enabled` and `auth.enabled`. The TLS and API-key flags are omitted when those values are off, and per-pod certificate files replace `tls.crt` / `tls.key` when the chart issues per-pod mesh certificates. `shards.startupProbe` overrides the startup probe period and failure threshold.

<!-- illustrative -->
```yaml
startupProbe:
  httpGet:
    path: /healthz
    port: 8081
  periodSeconds: 5
  failureThreshold: 60
readinessProbe:
  httpGet:
    path: /readyz
    port: 8081
  initialDelaySeconds: 3
  periodSeconds: 5
livenessProbe:
  httpGet:
    path: /healthz
    port: 8081
  initialDelaySeconds: 5
  periodSeconds: 10
lifecycle:
  preStop:
    exec:
      command:
        - /bin/sh
        - -c
        - >-
          sleep 5 &&
          exec /usr/local/bin/trajectdb flush
          --url https://${POD_NAME}.trajectdb-shards.trajectdb.svc.cluster.local:4318/api/v1/admin/flush
          --ca-cert /etc/trajectdb/mesh-tls/ca.crt
          --client-cert /etc/trajectdb/mesh-tls/tls.crt
          --client-key /etc/trajectdb/mesh-tls/tls.key
          --api-key-file /etc/trajectdb/auth/api-keys
          --timeout-secs 45
```

### Enabling the Helm `ServiceMonitor`

Set `serviceMonitor.enabled: true` in your Helm values so Prometheus Operator automatically discovers every shard and coordinator pod:

<!-- illustrative -->
```yaml
serviceMonitor:
  enabled: true
  interval: "15s"
  additionalLabels:
    release: kube-prometheus-stack
```

---

## Related Documentation

- [Troubleshooting](troubleshooting.md) — Step-by-step incident playbooks for every alert listed above
- [System Tables](../reference/system-tables.md) — Column schemas for `system.metrics`, `system.query_log`, `system.processes`, and `system.parts`
- [Maintenance & Compaction](maintenance-and-compaction.md) — Scrubber intervals, compaction schedules, and cache management
- [Production Deployment](production-deployment.md) — Helm chart tuning and resource sizing
