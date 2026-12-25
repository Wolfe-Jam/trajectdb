# Cutover and rollback

Use this runbook after [mapping your source](clickhouse-source-schema.md). Agree on acceptable delay, query latency and error rates, a rollback owner and a period for keeping ClickHouse current. Preserve a source snapshot, a tested destination backup and a durable record of writes that need retry.

## Rehearse on a replica

Use a read-only replica or snapshot. Check the largest partition, plus any full-table verification scans. Size `--max-bytes-per-query` above the largest expected read within the replica's budget. If the source cannot accommodate this, split staging tables or reduce scope. The [migrator defaults](https://github.com/future-agi/trajectdb/blob/main/deploy/migration/clickhouse_to_trajectdb.py) are 500,000,000 bytes per query, 60 seconds for `--max-execution-time` and 4 workers. These are per-query limits. Concurrent scans, `FINAL` and retries still consume CPU, I/O and memory. Monitor replication lag and stop if it rises.

> The source client authenticates with `X-ClickHouse-User` and `X-ClickHouse-Key` only. Validate the password-protected source in staging before scheduling a migration.

Use an isolated ClickHouse database with the mapped `spans` and `scores` tables and an empty, authenticated TrajectDB target. The example uses local HTTP endpoints. Use HTTPS for remote services. In Bash, run from the repository root and keep the same session throughout. Set the source username and provide the secrets through your environment or secret manager. The client also accepts `--ch-password-file` and `--tdb-api-key-file` pointing to separate owner-readable files with raw values.

<!-- illustrative -->
```bash
umask 077
export CLICKHOUSE_USER="${CLICKHOUSE_USER:?set the read-only source user}"
export CLICKHOUSE_PASSWORD="${CLICKHOUSE_PASSWORD:?set the source password}"
export TRAJECTDB_API_KEY="${TRAJECTDB_API_KEY:?set a migration key}"
export CUTOFF_TS=2026-01-02T00:00:00Z
export OVERLAP_SECS=60
export MIGRATION_DIR="$(mktemp -d)"
```

## Cutoff backfill

The [cutoff calculation](https://github.com/future-agi/trajectdb/blob/main/deploy/migration/clickhouse_to_trajectdb.py) adds `--overlap-secs` to `--cutoff-ts`. The upper bound is inclusive, in UTC at microsecond precision. In this example, the effective cutoff is `2026-01-02 00:01:00 UTC`. Change both inputs to match your test window before the first run.

<!-- illustrative -->
```bash
python3 deploy/migration/clickhouse_to_trajectdb.py \
  --ch-url http://127.0.0.1:8123 --ch-database default --ch-user "$CLICKHOUSE_USER" \
  --tdb-url http://127.0.0.1:4318 --tables spans,scores \
  --cutoff-ts "$CUTOFF_TS" --overlap-secs "$OVERLAP_SECS" \
  --checkpoint-db "$MIGRATION_DIR/backfill.sqlite"
```

After an interruption, keep the same source snapshot, target, tables, batch size, timestamp columns and effective cutoff. The SQLite journal tracks completed partitions and batches. `--resume` rejects a changed source database or effective cutoff, and refuses an unfinished legacy (`chmig:`) batch that contains human score/annotation rows (while warning and reporting `legacy_batches` for completed legacy score/annotation batches). It cannot prove that the target is unchanged. Investigate a lost acknowledgement before retrying because the destination's idempotency receipts can expire or disappear on restart. If an earlier migrator version already wrote human annotations under generated `ann_` IDs, either reload into an empty target, or delete those `ann_` rows one by one with `POST /api/v1/scores` carrying the stored `score_id`, `trace_id`, `span_id`, `name`, `is_deleted: true`, and no `project_id` (SQL `DELETE FROM scores` is not supported; filter by import time as well because live `/api/v1/annotations` writes also generate `ann_` IDs) and then re-run the `scores` and `annotations` tables **with a new `--checkpoint-db`** (do not use `--resume`, which skips completed batches or repeats the refusal, and do not re-run without `--resume` against the shared checkpoint DB, which clears `spans` progress too). Rows with an all-zero `trace_id` cannot be deleted via `/api/v1/scores` and require reloading into an empty target. Likewise, scores or annotations loaded by an earlier migrator that preferred `updated_at` over `_version` for `version_ns` require reloading into an empty target because their stored versions are larger than subsequent `_version` edits.

<!-- illustrative -->
```bash
python3 deploy/migration/clickhouse_to_trajectdb.py \
  --ch-url http://127.0.0.1:8123 --ch-database default --ch-user "$CLICKHOUSE_USER" \
  --tdb-url http://127.0.0.1:4318 --tables spans,scores \
  --cutoff-ts "$CUTOFF_TS" --overlap-secs "$OVERLAP_SECS" \
  --checkpoint-db "$MIGRATION_DIR/backfill.sqlite" --resume
```

### Scores and annotations without a trace or session

Scores or annotations whose `trace_id` and `session_id` are both `NULL`, empty, or all zeros cannot be written to `POST /api/v1/scores`:

- Deleted rows that are not live in TrajectDB are skipped and counted in `left_out_deleted` (exit `0`). This check matches by source `score_id` and cannot see legacy human ratings that an earlier migrator stored under generated `ann_` IDs.
- Live non-human scores without a trace or session, zero-trace human ratings with no value, deleted rows whose `score_id` is still live in TrajectDB, and rows whose `score_id` is already live under the all-zero trace are left out and counted in `left_out_live`; the run finishes with `"status": "incomplete"` and exit code `2` (including on subsequent `--resume` runs).
- Live human ratings without a trace or session are sent via `POST /api/v1/annotations` with an all-zero `trace_id` (`00000000000000000000000000000000`), logged, and counted in `zero_trace_annotations`. Boolean-only ratings are sent as `"true"`/`"false"` labels. Those ratings lose their `project_id`, require a migration API key without row-level security policies on `spans`, `traces`, or `scores`, and can only be removed by reloading into an empty target (they cannot be deleted via `/api/v1/scores`).

Run this query on your ClickHouse staging copy and repair affected rows **before the first load** (repeat for `annotations FINAL`, and adapt `session_id` / `_peerdb_is_deleted` if your schema uses `trace_session_id` or lacks those columns):

<!-- illustrative -->
```sql
SELECT id, trace_id, session_id, source, is_deleted
FROM scores FINAL
WHERE match(replaceAll(trimBoth(coalesce(toString(trace_id), '')), '-', ''), '^0*$')
  AND match(replaceAll(trimBoth(coalesce(toString(session_id), '')), '-', ''), '^0*$');
```

After a load has already run, only left-out machine scores may be repaired in the staging copy (backfilling `trace_id` or `session_id`) and re-run with a **new `--checkpoint-db`** (`--resume` skips finished batches, and omitting `--resume` against the shared checkpoint DB clears progress for other tables). If a human rating was already loaded under the all-zero trace (even if later given a trace or deleted in ClickHouse), reload into an empty target; re-running after repairing a human rating leaves it out in `left_out_live` (exit `2`) rather than writing a duplicate copy under the real trace. If an earlier migrator stopped on a row without a trace or session and left an unfinished legacy (`chmig:`) batch where `--resume` is refused, clean up any previously written `ann_` human ratings first (or reload into an empty target), repair the rows in the staging copy, and re-run the `scores` and `annotations` tables with a new `--checkpoint-db`.

## Aggregate parity spot-check

On the rehearsal copy, run this **before dual-write** and follow [verification beyond counts](clickhouse-verification.md). A passing spot-check is insufficient to authorize the switch.

<!-- illustrative -->
```bash
python3 deploy/migration/clickhouse_to_trajectdb.py \
  --ch-url http://127.0.0.1:8123 --ch-database default --ch-user "$CLICKHOUSE_USER" \
  --tdb-url http://127.0.0.1:4318 --tables spans,scores \
  --cutoff-ts "$CUTOFF_TS" --overlap-secs "$OVERLAP_SECS" \
  --checkpoint-db "$MIGRATION_DIR/backfill.sqlite" \
  --shadow-diff --output-json "$MIGRATION_DIR/spot-check.json"
```

## Dual-write and live backfill

1. Keep ClickHouse authoritative. Start sending the same writes, updates and deletes to both stores **before** the live cutoff. Record failures on either side for replay. Confirm stable event IDs, tenant scope and a deterministic version order on both paths. For human ratings and annotations, dual writers must send writes to `POST /api/v1/scores` (`source: "HUMAN"`) with the exact same `score_id`, `trace_id`, `span_id`, `name`, and `project_id` as the backfill — do not dual-write them to `/api/v1/annotations`, which omits `project_id` from the key and leaves duplicates when source rows carry a project.
2. Choose a new UTC cutoff after the dual writer is healthy. Pick an overlap covering measured delay. Wait for the replica to catch up through the end of that window. Use a fresh checkpoint and a dedicated live destination, then repeat the cutoff backfill with the live connection settings.
3. Reconcile overlapping rows by key and version. Replay or reconcile late arrivals separately, including old event times written after the snapshot. A plain `MergeTree` can retain duplicates from overlap. Do not resume a completed partition to catch late writes.

## Validate storage and endpoints before boot

- [Bulk conversion](https://github.com/future-agi/trajectdb/blob/main/src/storage/bulk_convert.rs) produces `<base>/shard_<i>` and a cutoff manifest. [Helm](https://github.com/future-agi/trajectdb/blob/main/deploy/helm/trajectdb/templates/_helpers.tpl) uses `<objectStore.prefixRoot>/<release>-shard-<ordinal>`. Setting a bucket or changing only the prefix root does not align these layouts.
- Record a mapping from logical source shard to destination data, including every manifest and referenced object. The chart's `shards.replicas` counts pods, which can exceed the number of logical shards. An offline export is not a Multi-Raft group snapshot. Do not rename object trees or clone one member's consensus metadata to seed peers.
- Prefer replay through a new coordinator with a matching schema. If using converted data directly, provide a validated import or layout adapter and demonstrate correct reads after restart on an isolated copy. Stop cutover if there is no verified path for a data family.
- For release and namespace `trajectdb`, the HTTPS address is `https://trajectdb.trajectdb.svc.cluster.local:4318`. Use the public CA and a dedicated API key. Native TCP needs `clickhouseTcp.enabled=true` and a TLS-capable client. The plaintext health port is port `8081` (`health`) on the `trajectdb` Service. Its readiness does not establish data parity.

## Shadow reads and read switch

Serve users from ClickHouse while replaying selected read requests against TrajectDB. Compare normalized results over matching visibility windows. Track mismatches, missing events, dual-write failures, queue age, errors and latency per tenant. Investigate every unexplained difference, including any that disappear after retries.

When the [daily checks](clickhouse-verification.md) and service objectives pass, switch a small read cohort first. Expand only after checking each cohort. Keep writing to both stores during the rollback window. Halt expansion on a mismatch or unexpected error or latency increase.

## Phase 3 shadow metrics

The application must export the comparison counters at the configured metrics endpoint. The TrajectDB coordinator and shards do not publish them. The application must publish `shadow_diff_count`, including a zero series when comparisons agree, and `shadow_queries_executed_total` for completed comparisons. Keep the same reporting replicas throughout the soak. The monitor sums labeled series by exact metric name.

<!-- illustrative -->
```bash
python3 benchmarks/prod_10k_suite/cutover_pipeline.py phase3-shadow \
  --monitor-metrics-url "${SHADOW_METRICS_URL:?set a trusted metrics endpoint}" \
  --soak-hours 24 \
  --poll-interval-secs 60 \
  --max-allowed-diffs 0 \
  --max-allowed-errors 0 \
  --out-dir ./cutover_artifacts
```

Inspect `phase3_shadow_gate_report.json` for the highest execution count seen (`shadow_queries_executed_total`), the series matched on the final poll (`matched_diff_series`, `matched_exec_series`) and per-poll totals for the last 100 polls (`samples`). The monitor exits `0` when the required counters pass, `2` for an observed threshold violation, or `3` when any poll has no `shadow_diff_count` or `shadow_queries_executed_total` series, the execution count stays zero, or it does not grow over the soak. A failed scrape (non-200 response or connection error) stops the monitor with exit `1` before it writes the report. Any non-zero exit blocks promotion. A single `--check-once` scrape requires a positive execution count but cannot establish growth. Omitting `--monitor-metrics-url` only generates configuration.

Check shadow error rate, dual-write lag and read latency separately. The monitor checks errors only when the application exports an error counter such as `shadow_error_count`.

## Phase 4 rollback history

Keep a persistent `--out-dir` for this deployment across all stages. The CLI cannot observe out-of-band changes.

Once dual-write stops, ClickHouse misses new writes. Switching reads back would hide those records. Freeze or capture new writes, restore ClickHouse write access, backfill the gap and verify parity up to a common cutoff before changing routing. Restarting dual-write alone does not repair the gap.

The CLI checks `phase4_cutover_trajectdb-only.json` before planning or executing rollback. An `EXECUTE` record blocks both by default, including an interrupted attempt, because the plan precedes the Kubernetes update. A preview writes `phase4_cutover_<stage>.dry-run.json` instead, so it never replaces an `EXECUTE` record. Legacy `DRY_RUN` records do not block rollback. A record the CLI cannot read, or one without a `DRY_RUN` or `EXECUTE` mode, blocks rollback even with `--allow-post-trajectdb-only-rollback`. Inspect and repair it first. The CLI accepts that flag only with `--stage rollback`, rejects abbreviations of it and records it in the rollback plan.

## Rollback

Stop expanding read traffic. Verify that ClickHouse has all acknowledged writes through the intended rollback point. If it has gaps, pause affected writes or buffer them, replay missing records from the durable log and recheck the affected keys before restoring reads. Route reads back to ClickHouse and verify the change using application metrics and representative queries. Preserve the target, checkpoints and reports for investigation. Keep dual-write only if it remains safe.

## Decommission

After the rollback window, confirm that restored backups are queryable and that all retry queues are empty. Agree on a final write position, compare through that position and archive the source and reports under the applicable retention policy. Disable ClickHouse writes only after approval. From then on, returning to ClickHouse requires replaying newer writes.

## Benchmark cutover helper stages

The [benchmark cutover helper](https://github.com/future-agi/trajectdb/blob/main/benchmarks/prod_10k_suite/cutover_pipeline.py) has one subcommand per phase. `phase1-export`, `phase2-convert` and `phase4-cutover` default to a dry run: they write their plan under `--out-dir` and change nothing else until you pass `--execute`. `phase3-shadow` has no `--execute`; it only writes files under `--out-dir` and, if asked, reads a metrics endpoint.

- `phase1-export` exports each table up to `--cutoff-ts` from a backup snapshot or a read-only replica (`--source-mode backup-snapshot` or `readonly-replica`). Every export query runs with the ClickHouse settings `readonly = 1`, `max_threads` from `--max-threads` (default 4) and `max_network_bandwidth` from `--max-bandwidth-mbps` (default 150). A live export needs both `--execute` and `--i-understand-prod-readonly`. Never point it at a server that takes production writes.
- `phase2-convert` runs `trajectdb bulk-convert` with the same cutoff into the `--gcs-out` prefix. It then fails unless the conversion report lists every shard with an integrity pass and the cutoff manifest names the expected shard count. With `--local-shards-dir`, it also runs `trajectdb scrub` on each local shard copy.
- `phase3-shadow` writes the environment patch that turns on dual-write and shadow reads in the application. You apply the patch. With `--monitor-metrics-url`, it also runs the soak monitor described under Phase 3 shadow metrics.
- `phase4-cutover --stage` moves reads to TrajectDB in steps: `5pct`, `25pct`, `100pct`, then `trajectdb-only`. Dual-write stays on through `100pct`; `trajectdb-only` turns it off. Hold each stage until errors and latency have been compared with ClickHouse. `--stage rollback` clears TrajectDB read routing and keeps dual-write on, as described under Phase 4 rollback history.

## Limits

A cutoff is an event-time filter, not a cross-database snapshot. The [benchmark cutover helper](https://github.com/future-agi/trajectdb/blob/main/benchmarks/prod_10k_suite/cutover_pipeline.py) patches the application Deployment named by `--k8s-deployment`; its default is a placeholder. Its routing and environment settings are application-specific. Preserve the original persistent `--out-dir`. After Phase 4 reaches `trajectdb-only`, ClickHouse misses new writes. Backfill and verify that interval before routing reads back. After an executed `trajectdb-only` stage, rollback requires `--allow-post-trajectdb-only-rollback`. The flag only overrides the refusal. It does not repair missing data.

## Not supported

The migrator does not implement dual-write, traffic routing, automatic rollback or decommissioning. Arrange those controls in your application before starting.
