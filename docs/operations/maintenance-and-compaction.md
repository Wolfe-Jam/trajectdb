# Maintenance, Compaction & Integrity Verification

TrajectDB is engineered as a low-maintenance columnar and LSM storage engine with background compaction, Roaring `.tdv` deletion vectors (deletes avoid rewriting local `.tseg` files but scan segments under the engine write lock; see section 3), hardware-accelerated CRC32C/BLAKE3 bit-rot scrubbing, incremental Materialized View WAL checkpointing, and automated Hot-to-Cold storage tiering. This manual covers every maintenance subsystem, SQL command, CLI tool, and production cron schedule.

> For exact SQL grammar of `OPTIMIZE`, `VACUUM`, `CHECK TABLE`, and `SYSTEM` commands, see [Maintenance SQL Statements](../sql/statements-maintenance.md). For alert thresholds tied to compaction and scrubbing, see [Monitoring & Alerts](monitoring-and-alerts.md).

---

## 1. Storage & Maintenance Lifecycle Overview

<!-- illustrative -->
```mermaid
flowchart TB
    Ingest["Live Writes\n(HTTP / OTLP / ClickHouse TCP / PGwire)"] --> WAL["CRC32C + TAE2 WAL\nwal/ -> wal_archive/"]
    Ingest --> Mem["MemTable\n(spans / scores / custom_tables)"]
    Mem -- "Flush" --> Hot["Hot Segments\nsegments/*.tseg + .tidx\ncustom_tables/*/*.ctseg\neval_lsm/*.tsst"]
    Delete["SQL DELETE / GDPR Purge"] --> TDV["Roaring .tdv Sidecar\n(TDV1: Array / Bitmap / Run)"]
    TDV -. "Mask live rows on read" .-> Hot
    Hot -- "OPTIMIZE TABLE / VACUUM" --> Compact["Compacted Segments\nLWW Dedup + Tombstone Purge\n+ Dropped Column Reclamation"]
    Compact -- "Tier Policy (7d/30d/180d/365d)" --> Tier["Warm -> Cold S3 -> .ttape WORM\n(TIER_MANIFEST.json)"]
    Hot -- "Stateless S3 Compactor" --> S3GC["Deferred Retired & Orphan GC\n(If-None-Match CAS + Grace Period)"]
    Hot --> Scrub["Background Scrubber & CHECK TABLE\n(CRC32C + BLAKE3-256 Verification)"]
    Scrub --> Metric["Prometheus:\ntrajectdb_scrub_corrupted_objects"]
```

---

## 2. Compaction Lifecycle (`.tseg` and `.ctseg`)

TrajectDB stores immutable columnar data in two primary segment formats, both protected by hardware-accelerated CRC32C checksums and optional AES-256-GCM (`TAE2`) KMS envelope encryption:

| Store | Segment Extension | What Compaction Does | Trigger |
| :--- | :--- | :--- | :--- |
| **Built-In `spans`** | `segments/*.tseg` (+ `.tidx`, `.tdv`) | Merges fragmented `.tseg` files into larger sorted segments, resolves `SpanLwwKey` duplicates, physically removes `.tdv`-deleted rows, compacts `eval_lsm/*.tsst` tombstones, and updates `MANIFEST` atomically. While read-time LWW dedup is on, `FINAL` runs a blocking full reconcile instead: an operator command, issued directly on one node at a time (see [Read-Time LWW Dedup and the Full Reconcile](#read-time-lww-dedup-and-the-full-reconcile)) | `OPTIMIZE TABLE spans` (routine), `VACUUM`, `SYSTEM COMPACT`, `POST /api/v1/admin/compact`, `trajectdb compact` |
| **Custom Tables** | `custom_tables/<table>/*.ctseg` | Merges all `.ctseg` parts + active memtable into a single deduplicated, schema-materialized `.ctseg`; resolves `ReplacingMergeTree` LWW `_version`/`is_deleted` tombstones; physically reclaims dropped columns and re-encodes modified column types | `OPTIMIZE TABLE <table> [FINAL]`, `trajectdb compact --table <table>` |
| **Stateless S3 Spans** | `<prefix>/stateless_segments/*.tseg` | Merges up to `MAX_COMPACT_INPUT_SEGMENTS = 256` micro-segments in RAM into compacted `.tseg` + `.tidx` objects, retains compact winning tombstones across uncompacted buckets, and commits a new manifest via S3 `If-None-Match: *` CAS | `trajectdb compactor` daemon or `VACUUM` in `--stateless-s3` mode |

### Running `OPTIMIZE TABLE` and `VACUUM`

<!-- illustrative -->
```sql
-- Routine: compact built-in spans and flush incremental MV checkpoints
-- (on a cluster, send it through the Coordinator to compact every shard and replica)
OPTIMIZE TABLE spans;

-- Operator only, not routine: while read-time LWW dedup is on this runs the full LWW
-- reconcile instead (rewrites EVERY hot segment and blocks the node while it runs). Needs
-- admin credentials; issue it directly on one node at a time. See the next section.
OPTIMIZE TABLE spans FINAL;

-- Compact a custom ReplacingMergeTree table: deduplicate keys (keeping the winning delete
-- row of each key, as ClickHouse does), and physically reclaim bytes from previously
-- dropped columns. `OPTIMIZE TABLE ... FINAL CLEANUP` also drops delete rows; it needs
-- the table setting allow_experimental_replacing_merge_with_cleanup = 1.
OPTIMIZE TABLE trace_sessions FINAL;

-- Full Postgres-style VACUUM: flush memtables, compact all .tseg & .tsst files,
-- physically reclaim .tdv deletion vectors, rebuild secondary indexes (fulltext.tidx /
-- vectors.thnsw), and run grace-period S3 orphan GC (`>= 60s` min, default `3600s`) in stateless S3 mode
VACUUM;

-- Table-scoped VACUUM
VACUUM TABLE trace_sessions;
```

<a id="read-time-lww-dedup-and-the-full-reconcile-v181"></a>

### Read-Time LWW Dedup and the Full Reconcile

Spans that carry LWW keys (`_version`, `_peerdb_version`, `is_deleted`, `_peerdb_is_deleted`, for example rows from a CDC pipeline) can have several versions of one span on disk at once. While that may be the case, every span read runs **read-time LWW dedup**, which keeps only the winning version and hides tombstones. This is always correct, but it costs extra decoding on every query.

The state is recorded by two marker files in the data directory:

| Marker | Meaning |
| :--- | :--- |
| `lww_unreconciled` | Read-time dedup is **on**. It always wins when both files exist; an open that finds it does not re-derive anything. |
| `lww_reconciled` (alone) | Read-time dedup is **off**: the last full reconcile left exactly one version per key. Exception: an open that mounts segments this marker does not describe (cold segments mounted from the configured cold store, or a shared object-store manifest) re-derives the flag (see below). |
| Neither | Derived at the next open from the segments, and the answer is written back. |

**The open-time derive** runs only when `lww_unreconciled` is absent, and then only when `lww_reconciled` is absent too or the open mounted segments it does not describe. It never runs on a restart that finds `lww_unreconciled` (dedup simply stays on), and it does not run on a plain restart that finds `lww_reconciled` alone. It switches dedup on when any **mounted** segment may hold LWW rows, checked per segment in two steps:

1. **Zonemap prefilter:** the segment's attribute trigram bloom is checked for the LWW key names. A "no" settles it (no LWW rows). The bloom also indexes attribute values and is missing on segments with interned attribute blobs, so it can only say "maybe".
2. **Shredded-key check:** for a "maybe", the key-level directory of the segment's shredded attributes is checked for an LWW key. When the directory cannot answer, a cached read of the shredded LWW key columns decides. A read error counts as "may hold". A mounted cold segment is not read (no object-store I/O at open): if it passes the prefilter, it counts as "may hold".

Dedup is switched off only by a compaction pass that provably reconciled the whole store: every segment merged in one pass, both memtables empty, and no cold segment (pending or mounted).

!!! note "Stores with cold (object-store) segments"
    - **Cold store configured:** the open mounts the cold segments listed in the MANIFEST. `lww_reconciled` does not describe them, so (when `lww_unreconciled` is absent) the open re-derives the flag. A mounted cold segment that passes the zonemap prefilter switches dedup on. The cost of that check grows with the number of cold segments, but it does no object-store I/O.
    - **No cold store configured:** the cold segments stay **pending**: listed in the MANIFEST but not mounted, so no query can read them and they cannot surface a superseded version. They do not count toward the open-time derive. A tiered store whose mounted segments hold no LWW rows therefore records (or keeps) `lww_reconciled`, not `lww_unreconciled`. When the cold store is attached later, at a later open or at runtime, dedup is switched on before any query can read the mounted segments if any segment, local or newly mounted, or the memtable may hold LWW rows. A newer LWW version written locally while the cold segment was pending must hide the older copy in it, even when that copy carries no LWW attributes.
    - **While any cold segment exists, pending or mounted,** no compaction can switch dedup off, and compaction keeps the winning tombstones, because a cold segment may hold versions written before newer local ones. That includes `OPTIMIZE TABLE spans FINAL`, which **cannot** clear dedup while any cold segment exists. The cost is that a tiered store holding LWW rows in cold segments keeps read-time dedup on.

#### Upgrade impact

On a store that already holds LWW rows, an upgraded node switches dedup on at its first open, and it stays on until a full reconcile. On a store with cold segments, dedup stays on for as long as those segments exist once it is on; mounted cold segments that may hold LWW rows switch it on (see the note above). The routine paths (`OPTIMIZE TABLE spans` without `FINAL`, `VACUUM`, `SYSTEM COMPACT`, `POST /api/v1/admin/compact`, `trajectdb compact --url ...`) merge only segments under **131,072 rows and 96 MiB**. Their own output is written in 131,072-row chunks, so on any store larger than about 131k rows they can never cover every segment, and **dedup stays on**. Results are still correct; only queries are slower.

#### Running the full reconcile online: `OPTIMIZE TABLE spans FINAL`

When read-time dedup is on, `OPTIMIZE TABLE spans FINAL` (also `observations`, `traces`, `tracer_observation_span[_v2]`) runs a full reconcile. In one pass it rewrites **every** local hot segment, oversized ones included, using the tenant-partitioned pass of `trajectdb compact --tenant-partition`, then switches dedup off if the pass proves the store reconciled. When dedup is already off, or the reconcile has to skip the full rewrite (see below), the statement runs the ordinary compaction instead. The statement's result columns are the same in both cases. Check the outcome by looking for `lww_unreconciled` in the data directory.

It runs **only when an operator issues it directly on a node**. Opening a node, `compact()`/`VACUUM`, `SYSTEM COMPACT`, the admin compact endpoint, the background compactors and Multi-Raft log apply or replay never trigger it.

**Operator credentials only.** Like every `OPTIMIZE TABLE` statement, it needs admin credentials: an admin or superuser role, or the node's admin API key. A tenant or write-only role gets a `permission denied` error. Tenants can reach storage nodes directly on single-node deployments, so never run it, or let it be run, with tenant credentials.

!!! warning "Blocks the node for the whole pass"
    The pass holds the memtable flush gate **and** the engine write lock from start to finish. Ingest, flushes and queries on that node all queue behind it until it ends. Run it in a maintenance window, one node at a time.

!!! note "Clusters (Coordinator and Multi-Raft)"
    - **Through the Coordinator, it is refused.** The Coordinator answers `OPTIMIZE TABLE <span table> FINAL` with HTTP 400 ("issue it directly on each node, one node at a time") and sends nothing to the shards. `OPTIMIZE TABLE spans` without `FINAL` through the Coordinator still compacts every shard, and with Multi-Raft every replica, with the ordinary compaction.
    - **Migrations never run it.** Migration statements, whether sent to `POST /api/v1/admin/migrations/record` (which the Coordinator sends to every replica) or applied from migration files, run like replicated log apply on every node: `OPTIMIZE TABLE <span table> FINAL` there runs the ordinary compaction, also when it is wrapped (for example `EXPLAIN ANALYZE`, or `EXECUTE` of a prepared statement). As an early, clearer error, the Coordinator also answers a migration body that plainly contains it with HTTP 400; the node-side rule is what guarantees it. A migration that needs dropped column bytes reclaimed at once should leave that to the operator procedure below.
    - **Operator procedure:** with an admin or ops credential, connect to each storage node's own endpoint (HTTP `/api/v1/query`, ClickHouse HTTP/TCP, or `trajectdb` CLI with `--url` set to that node) and issue `OPTIMIZE TABLE spans FINAL` as a plain statement, not inside a migration, one node at a time. Before starting the next node, confirm the previous one finished and check its `lww_unreconciled` marker.
    - **To run the full reconcile on a cluster,** send `OPTIMIZE TABLE spans FINAL` to each storage node's own HTTP/SQL endpoint, one node at a time: wait for one node to finish (and check its `lww_unreconciled`) before starting the next. On a Multi-Raft shard this means each replica in turn.
    - **Replicated log apply never runs it.** If an `OPTIMIZE ... FINAL` on a span table reaches a replica through the Multi-Raft log (for example an entry proposed by an earlier version), every replica applies it as the ordinary compaction, also on follower catch-up and restart replay. So the full reconcile never runs on every replica at once through the log. Log apply can still halt on a failure that would stop any write, such as a full disk; that risk is not specific to this statement.
    - The Coordinator checks the table name only: it also refuses `OPTIMIZE TABLE traces FINAL` when `traces` is a custom table on the nodes. Issue that one per node as well.

**Resources:**

- **Disk:** free space of about the size of the hot `segments/*.tseg` data, because the new segments are written before the old ones are unlinked. Do not use it to recover a node that is out of disk; use `OPTIMIZE TABLE spans` (without `FINAL`) for that.
- **Memory:** each project group is merged in memory, so peak RAM grows with the row count of the largest single project, not with a fixed batch size.

**Time estimate:** the pass decodes and re-encodes every live hot row and builds new `.tidx` sidecars. No committed benchmark measures its throughput. Time a run on a staging copy of your data directory before scheduling production nodes.

Set the client's (and any proxy's) request timeout above the duration of that staging run. If the client gives up early, the pass still runs to completion on the node.

**If the segment pass fails** (for example the disk fills up while the new segments are written), it stops, removes the new segments it already wrote, leaves read-time dedup on (`lww_unreconciled` stays) and returns the error to the client. Nothing retries it automatically. Fix the cause, then issue the statement again.

**When the flag stays on after the statement:** the reconcile cannot prove a full reconcile, so dedup stays on, when:

- the store has a cold segment (pending or mounted from an object store);
- the node runs in object-store-primary or stateless S3 mode;
- merges are paused (`SYSTEM STOP MERGES`);
- one tenant scope's rows land in more than one project group of the pass.

In the first two cases the statement skips the full rewrite and runs only the ordinary compaction, which still merges small segments. While merges are paused, the statement merges nothing at all: the full rewrite is skipped and the ordinary compaction does nothing either. In the last case the full pass has already rewritten every local hot segment, so no ordinary compaction follows; dedup stays on and reads stay correct.

#### Offline alternative

The same pass can be run offline against a stopped, unencrypted node's data directory (single node, or a parent directory holding `shard_*` subdirectories):

<!-- illustrative -->
```bash
trajectdb compact --data-dir /var/lib/trajectdb --tenant-partition --target-rows 262144 --workers 4
```

It clears dedup under the same conditions as the online statement.

#### Rolling back across the LWW marker change

`v1.8.0` does not maintain the LWW markers, so rows it writes are not reflected in them. Before starting a `v1.8.1` (or later) node again on a data directory that a `v1.8.0` node has written to, stop the node and **delete `lww_reconciled`**. Leave `lww_unreconciled` in place if it exists. The next open then derives the flag from the segments again instead of trusting a stale "reconciled" record:

<!-- illustrative -->
```bash
rm -f /var/lib/trajectdb/lww_reconciled
```

### HTTP Admin & CLI Compaction Endpoints

<!-- illustrative -->
```bash
# Trigger live flush + compaction over HTTP (admin role required when auth enabled)
curl -sS -X POST https://trajectdb:4318/api/v1/admin/flush \
  -H "Authorization: Bearer ${TRAJECTDB_API_KEY}"

curl -sS -X POST https://trajectdb:4318/api/v1/admin/compact \
  -H "Authorization: Bearer ${TRAJECTDB_API_KEY}"

curl -sS -X POST https://trajectdb:4318/api/v1/admin/vacuum \
  -H "Authorization: Bearer ${TRAJECTDB_API_KEY}"

# Online CLI compaction (entire node or a single table)
trajectdb compact --url https://trajectdb:4318
trajectdb compact --url https://trajectdb:4318 --table trace_sessions

# Offline CLI compaction on a stopped local NVMe data directory
trajectdb compact --data /var/lib/trajectdb

# Tenant-partitioned compaction (packs heavy tenants into pure segments with 8,192-row GranuleMark pruning)
trajectdb compact --data /var/lib/trajectdb --tenant-partition --target-rows 250000 --workers 4

# Standalone eval-score SST compaction (upgrades L1 .tsst files to 0xB4 SCOL columnar layout with dashed-UUID support)
trajectdb compact --data /var/lib/trajectdb --table scores
```

The CLI reads the admin key from `TRAJECTDB_API_KEY` (or a file given with `--api-key-file`), so it does not appear in the process list or shell history. If `TRAJECTDB_API_KEYS_FILE` is set, it takes precedence over `TRAJECTDB_API_KEY`, and the CLI sends that file's admin entry, or its first entry when it has none. The offline commands open the directory without a KeyRing, so use them on stopped, unencrypted directories. Allow time and capacity for a merge before starting the next node.

### Online Background `AutoTenantCompactor`, Persistent NVMe Cache Ring & Shard Growth

TrajectDB supports **zero-downtime background tenant-partitioned compaction** and a **restart-resilient local NVMe object-store cache**:

- **Online `AutoTenantCompactor` (`--auto-tenant-compaction` / `TRAJECTDB_AUTO_TENANT_COMPACTION=1`):** Runs continuously in a low-priority background worker completely off the write/read mutexes, detecting fragmented multi-tenant `.tseg` segments and non-`0xB4 SCOL` eval SSTs, repacking them off-lock with global cross-group LWW reconciliation, validating `.tdv` deletion vectors optimistically before atomic `MANIFEST` swap, and shutting down cleanly via `Weak` references before releasing `.trajectdb.lock`.
- **Persistent NVMe Disk Cache + Consistent-Hash Cache Ring (`--nvme-cache-dir /var/cache/trajectdb --nvme-cache-mb 8192`):** Stores immutable object-store byte ranges in `TNC1` CRC32C-checksummed (and optionally KMS AEAD encrypted) files managed by S3-FIFO eviction and atomic rename. Because the cache survives full stateless pod restarts and OS page-cache drops (`drop_caches`), stateless object-store clusters achieve Hot-SSD-class latency (`20.1 ms` Cold P50 / `3,161.8 QPS` on `10.34M` spans with only `540 MiB` cached and `0` local `.tseg` files), paired with BLAKE3 rendezvous-hashing (`CacheRingRouter`) and adaptive P95 hedged Range-GETs (`HedgeTracker`).
- **Shard growth (`SkewDetector` + `ShardSplitController`).** The rebalancer module provides per-shard span/disk/QPS skew detection and an epoch-fenced split controller with BLAKE3 digest verification and a KMS-encrypted `TRBL01` journal. By default the server never splits a shard by itself; the optional span-only split below is the one exception. Shard moves otherwise use the manual coordinator rebalance described in [shard scale-out](scale-out.md). Review [the scale-out procedure](kubernetes.md#scale-out-without-changing-the-live-ring) before changing any placement. The Helm chart in `deploy/helm/trajectdb/` ships `PodDisruptionBudget`, `HorizontalPodAutoscaler` and `PrometheusRule` manifests and an optional verify-only backup drill (`backupVerify`) `CronJob`. The drill takes a backup, verifies it and deletes it, so it keeps no backup. Maintain a separate [retention job](backup-restore-pitr.md#kubernetes).
- **Optional span shard split.** A standalone span-only cluster can let the coordinator add one empty spare shard by itself, as described below.

#### Redistribute spans onto an empty spare {#redistribute-spans-onto-an-empty-spare}

By default the coordinator starts a migration only when an operator calls `POST /api/v1/cluster/rebalance` (see [scale-out](scale-out.md#rebalance)). For a standalone span-only cluster, provision a separate empty shard as the spare. Start the coordinator with an explicit, dedicated state directory and the spare URL.

<!-- illustrative -->
```bash
trajectdb coordinator --bind 127.0.0.1:8080 \
  --shards 0=http://127.0.0.1:8100,1=http://127.0.0.1:8101,2=http://127.0.0.1:8102 \
  --state-dir ./split-state --auto-split-target http://127.0.0.1:8103 \
  --auto-split-max-spans 50000000
```

At each health probe interval the coordinator reads span counts and columnar disk bytes from every shard's `/api/v1/stats`. `SkewDetector` applies its size, ratio and cooldown thresholds. `--auto-split-max-spans` replaces the span capacity threshold. The first recommendation adds the spare to the ring with the next ID after the highest existing ID. The split controller copies the spans that move, verifies BLAKE3 digests, switches the ring and prunes the source copies. The coordinator adds one spare per configuration and stops evaluating once the spare is in the ring. `POST /api/v1/cluster/rebalance` shares the migration lock and accepts only this spare with pruning enabled; any other request returns 409. Use `GET /api/v1/cluster/rebalance/status` for progress and `GET /api/v1/cluster/topology` to verify the resulting ring.

Run one coordinator and one writer per shard, without readers, Raft, Multi-Raft or other direct writers. The coordinator refuses to start otherwise. Use a fresh, empty shard as the spare and a dedicated state directory without manual rebalance state; `active_migration.json` or `retained_exclusions.json` in it also refuse startup. The controller migrates spans only. A shard that reports scores or materialized views blocks the split, and `--stateless-s3` shards are not supported as either source shards or the `--auto-split-target` spare: stateless shards refuse rebalance span export with HTTP `400`, and after an aborted split any copied spans remain in a stateless spare's bucket and must be removed manually. Always use an empty shard as the target, because after a refusal the coordinator deletes all spans and scores on it. Avoid custom tables in this mode. Route all operations through the coordinator.

While a split runs, `/readyz` and HTTP data requests return 503, data requests with `Retry-After: 1`. ClickHouse TCP and PGwire statements fail with a retryable error. Probes, `GET /api/v1/cluster/topology`, `POST /api/v1/cluster/rebalance` and `GET /api/v1/cluster/rebalance/status` stay available. Plan capacity for this pause.

Restart with the same seed shards, spare and state directory. The coordinator recovers the `shard-split.trbl` journal (`TRBL01`) before it binds any listener. If a shard is unreachable during recovery, the coordinator starts with traffic paused and retries at each probe interval. Keep this directory across restarts. A start with that directory but without `--auto-split-target`, or with different seed shards or spare, is refused. Configuring a KMS key also encrypts the journal. The optional `--auto-split-rate` caps copied spans per second. The environment equivalents are `TRAJECTDB_AUTO_SPLIT_TARGET`, `TRAJECTDB_AUTO_SPLIT_MAX_SPANS` and `TRAJECTDB_AUTO_SPLIT_RATE`. Authenticated deployments need a coordinator admin key, from `--api-keys-file` or `TRAJECTDB_API_KEYS`, that every shard accepts. Use HTTPS and the shard TLS flags for remote endpoints.

### Inspecting Active Parts (`system.parts`)

Monitor segment fragmentation before and after compaction via `system.parts` (see [System Tables](../reference/system-tables.md)):

<!-- illustrative -->
```sql
SELECT
    table,
    COUNT(*) AS active_parts,
    SUM(rows) AS total_rows,
    ROUND(SUM(bytes_on_disk) / 1048576.0, 2) AS disk_mib,
    MAX(schema_version) AS latest_schema_ver
FROM system.parts
WHERE active = true
GROUP BY table
ORDER BY active_parts DESC;
```

---

## 3. `.tdv` Roaring Bitmap Deletion Vector Garbage Collection

Deletes (`DELETE FROM spans WHERE ...`, `ALTER TABLE ... DELETE WHERE ...`, and GDPR right-to-be-forgotten purges) never rewrite immutable local `.tseg` files on the hot path. Instead, TrajectDB writes an Iceberg-v3-style Roaring Deletion Vector sidecar `<segment_path>.tdv` (`TDV1` format):

A delete is not constant-time. `DELETE FROM spans`, `ALTER TABLE spans DELETE WHERE`, `DELETE USER` and `PURGE TRACE` hold the memtable flush gate and the engine write lock for the whole statement, so ingest, flushes and queries on that node wait until it returns. To find rows, a bare `user_id = '...'` or `trace_id = '...'` predicate with no row-level security policy reads that ID column from every segment its zone map does not rule out. Any other `WHERE` clause, or any row-level security policy, decodes every live row of every mounted segment. Cold segments with matching rows are rewritten. Schedule large deletes like the full reconcile pass.

### Adaptive Roaring Container Layout

| Container Kind | Internal Representation | Cardinality / Switch Threshold | Typical Workload |
| :--- | :--- | :--- | :--- |
| `ArrayContainer` | Sorted `Vec<u16>` | `<= 4,096` deleted rows per 65,536-row chunk | Sparse GDPR or single-span deletes |
| `BitmapContainer` | `[u64; 1024]` (8 KiB dense bitset) | `> 4,096` deleted rows or `> 2,048` runs | Scattered bulk deletes |
| `RunContainer` | Sorted `(start, len_minus_1)` runs | `<= 2,048` contiguous runs (4 bytes per 65,536-row run) | Contiguous time-range TTL purges |

### `.tdv` Lifecycle & Reclamation Rules

1. **Atomic Sidecar Persistence:** `.tdv` files are written via temp file + `sync_data()` + atomic `rename()`, guarded by a trailing `CRC32C` checksum and a hard `560 MiB` (`MAX_TDV_FILE_BYTES`) zip-bomb cap.
2. **100%-Deleted Segment Retirement:** If a delete or GDPR purge marks every row in an unpinned `.tseg` segment as deleted, TrajectDB retires the segment with zero rewrite overhead. Existing readers delay unlink of its `.tseg`, `.tidx` and `.tdv`; a branch pin can keep the segment in place with a deletion vector.
3. **Physical Reclamation:** Partial `.tdv` tombstones are physically stripped and rewritten into compact live-only `.tseg` segments during:
   - `VACUUM` and `OPTIMIZE TABLE spans [FINAL]` / `db.compact()`
   - Pre-offload Phase 0 of `APPLY RETENTION`, before moving eligible segments to Cold S3 or a `.ttape` archive, so GDPR/TTL-deleted rows do not resurrect in cold object storage. It skips pinned tape candidates.
   - `ARCHIVE TO TAPE` reclaims selected segments locally, even without `OFFLOAD`. Partially deleted segments get new IDs; segments outside `BEFORE` are not rewritten. If a selected segment still has deletions (for example, a branch pins it), the command fails before writing the tape. See [tape restore and erasure history](backup-restore-pitr.md#5-sequential-worm-ttape-cold-archives).

Local Merkle reclamation in `VACUUM` reclaims both explicitly purged payloads (`chunks/purge.pending`) and superseded LWW span versions (tracked in the sibling journal `lww_reclaim.pending` next to `chunks/`, so earlier builds ignore it on rollback) once compaction has resolved them, while keeping every base frame needed to decode a surviving image, including chains of deltas. An erased frame kept only as such a base stays unreadable. Older packs can contain deltas in compressed blocks. Vacuum may need to decompress those blocks to check references even when it copies the block unchanged.

For routine LWW reclamation (outside explicit GDPR erasures), `VACUUM` preserves any superseded span payload still referenced by retained `wal/`, `wal_archive/` (bounded by `TRAJECTDB_WAL_ARCHIVE_MAX_SEGMENTS`, default `4,096` segments, and `TRAJECTDB_WAL_ARCHIVE_MAX_BYTES`, default `512 MiB`), `pitr_base/`, local `backups/`, `media_acl.json`, or pre-upgrade unreferenced legacy uploads (`legacy_uploads.refs` — chunks with no span, eval row, compaction edge, WAL/archive, `pitr_base/`, local backup, tape inventory, `media_acl.json`, `standalone.refs`, edge-owner, or `dag_nodes.log` reference at upgrade time; pre-upgrade superseded payloads referenced by retained WAL/`pitr_base`/local backups or unreachable `dag_nodes.log` records are automatically queued into `lww_reclaim.pending`, while pre-upgrade superseded output blobs whose WAL already rotated before upgrade remain safely pinned in `legacy_uploads.refs` because they cannot be distinguished from independent orphan uploads) so point-in-time recovery (`RESTORE PITR`), lagging WAL-pull followers, and independent uploads remain intact. At default archive limits, superseded LWW payloads stay retained until `512 MiB` or `4,096` segments of later WAL exist and `pitr_base/` rotates past them; lower `TRAJECTDB_WAL_ARCHIVE_MAX_SEGMENTS` or `TRAJECTDB_WAL_ARCHIVE_MAX_BYTES` to bound that retention window. Superseded LWW candidates remain recorded in `lww_reclaim.pending` while pinned by the WAL/PITR retention window and are physically reclaimed by a subsequent `VACUUM` once WAL archive / `pitr_base/` rotation advances past them. External `RESTORE PITR ... BASE` merges missing chunks from the base backup only when `lww_reclaim.repacked` is present, the source has no `chunks/purge.pending`, the fixed-size `lww_reclaim.epoch` passes cross-platform `lww_reclaim.seal` validation on Unix and Windows, `lww_reclaim.erased` passes CRC validation, and either the backup shares the same `lww_reclaim.epoch` (excluding hashes recorded in `lww_reclaim.erased`, so unrelated LWW-reclaimed chunks and content-shared or re-created payloads stay recoverable after explicit erasures within the 131,072-entry journal cap) or predates this release with `chunks/repacked` absent on both sides (and `backup/chunks/purge.pending` absent). Earlier tape archives taken before a purge-free LWW sweep merge missing chunks and DAG nodes back on this release while no GDPR purge is pending, `chunks/repacked` is absent, and `lww_reclaim.repacked` is present. Explicit `DELETE USER` / `PURGE TRACE` erasures still sweep and redact erased payloads regardless of WAL archive retention, incomplete legacy migration, or unreadable local backups. `merkle_reclaim` reports `reclaimed_local` when a new `chunks/` generation is published, `not_needed` when no candidate is eligible for reclamation, `paused` when merges are paused, or a deferral state (`deferred_detached`, `deferred_branch`, `deferred_remote`, `deferred_tape`, `deferred_changed`, `deferred_busy`) when active branches, detached cold segments, remote Merkle packs, missing tape inventories, incomplete legacy migration or unreadable local retention snapshots, concurrent metadata changes, or active readers prevent safe swapping.

Independent uploads are tracked in `chunks/standalone.refs`. After an interrupted append, a writer validates earlier records and truncates a short final record or a final record with a failed checksum. A read-only open ignores the same tail without changing the file. A damaged last pin is indistinguishable from an interrupted append. If you suspect media damage, verify the latest independent uploads against a backup before vacuuming. An invalid earlier record or a damaged purge journal stops open.

Segment reclamation alone does not remove content-addressed bytes. After a user or trace purge, run plain [`VACUUM`](../sql/statements-maintenance.md) with merges running and check `merkle_reclaim` before creating a new backup or tape archive. A paused or deferred sweep leaves local payloads on disk. Existing archives and shared remote Merkle packs need separate retention procedures.

Media grants use a `media_acl.json` checkpoint and an append-only `media_acl.grants.<epoch>` journal. Keep both together; older binaries cannot replay the journal. Uploads sync a grant delta outside the database write lock. Revocation checkpoints the remaining grants and switches to a fresh journal. The map grows with each distinct asset grant and directly granted hash; direct grants have no parent row for a purge to remove. Replay checkpoint tombstones in the Eval LSM are retained through compaction indefinitely, so an older WAL record cannot bring a checkpoint back.

---

## 4. Integrity Verification: `CHECK TABLE` & Deep Bit-Rot Scrubber

TrajectDB provides two complementary integrity verification mechanisms: **table-level `CHECK TABLE`** for fast part inspection and **node-wide deep bit-rot scrubbing** (`scrubber.rs`) that re-hashes every chunk end-to-end.

### Table-Level `CHECK TABLE`

`CHECK TABLE <name>` verifies CRC32C checksums on every active part, `.wal`, and `manifest.json` for `spans` or any custom table, returning one row per checked part (`part_name`, `is_passed`, `rows`, `bytes`, `message`):

<!-- illustrative -->
```sql
CHECK TABLE spans;
CHECK TABLE trace_sessions;
```

Via the CLI:

<!-- illustrative -->
```bash
trajectdb check-table \
  --url https://trajectdb:4318 \
  --table trace_sessions
```

### Deep Storage Integrity Scrubber (`scrubber.rs`)

`scrub_directory_with_keyring` (invoked via `VERIFY INTEGRITY`, `POST /api/v1/admin/scrub`, `trajectdb scrub`, or the background scrubber daemon) verifies **every** on-disk and S3-primary artifact, decrypting with the active rotatable KMS `KeyRing` when encryption is enabled. A live node uses its existing keys; pass `--kms-key-file` or `--kms-key-env` to the offline `trajectdb scrub` command for an encrypted, stopped directory. Checks depend on the storage mode and include the following artifacts.

| Storage Artifact | Verification Performed |
| :--- | :--- |
| `segments/*.tseg` | Magic header + full-file CRC32C + optional KMS `KeyRing` AEAD decryption |
| `chunks/*.pak` | Per-chunk CRC32C + AEAD decrypt + TC01/LZ4 decompress + **full BLAKE3-256 content re-hash** (`0x00` raw, `0x02` FastCDC `FM01` reassembled blobs, `0x03` lossless `TI01`/`FD01` image delta chains up to depth 32) |
| `chunks/dag_nodes.log` | Per-record 109-byte framing and CRC32C check |
| `eval_lsm/*.tsst` | `TSST` magic header + full-SSTable trailing CRC32C |
| `indexes/fulltext.tidx`, `indexes/vectors.thnsw` | Full index deserialization and checksum verification |
| Remote S3-Primary Segments | Lock-free manifest resolution + remote `.tseg` footer verification |

**`.tseg` checks during queries.** The segment writer stores a CRC32C for each section in a `section_crcs` directory, which carries its own checksum. Opening such a segment checks its zonemap against that directory, and reading a whole section checks its CRC32C before decrypting or decoding it. Segments written before `section_crcs` existed carry only the whole-file CRC32C in the trailer. TrajectDB checks that CRC on the first data read from such a segment after each open, by streaming the whole file; for a cold segment this downloads the whole object. A mismatch fails that read, and every later data read of the segment, with a `Corruption` error. Until that first data read, the decoded zonemap of an older unencrypted segment is not verified. Span `SELECT` scans, zonemap-only `COUNT`/`MIN`/`MAX` answers, SQL vector and hybrid top-k queries, trace lookups by ID, attribute autocomplete and the tenant checks on score and annotation writes run the whole-file check before they use that zonemap. Outside stateless S3 mode, `DELETE USER`, SQL span `DELETE` and `PURGE TRACE` run it on every legacy segment before they log anything, so a damaged segment fails the statement with a `Corruption` error. When the database opens, replaying a logged `DELETE USER`, span delete or trace purge runs it first, so a damaged segment fails the open with an error that names the file (see [failure and recovery](../architecture/failure-model.md#recovery)). Other zonemap uses, including write-ahead-log entries applied by a replicating follower or a point-in-time restore, statements applied from a Multi-Raft log and stateless S3 reads, can still use it, so a damaged zonemap that still decodes can skip the segment's rows there without an error. Encrypted segments are also authenticated by AES-256-GCM as each section is decrypted, including the zonemap at open. After upgrading a data directory that holds older unencrypted segments, run `CHECK TABLE spans` or `POST /api/v1/admin/scrub` once; both run the whole-file check on local segment files. An older cold-tier object gets its whole-file check on its first data read. Segments that compaction rewrites are written with `section_crcs`.

**Scrubs and Merkle reclaim.** A local integrity check flushes first, then holds the current Merkle generation through the local file scan and the encrypted index checks. This covers `VERIFY INTEGRITY`, `POST /api/v1/admin/scrub`, the background scrubber and the integrity check inside `VERIFY COMPLIANCE`. The guard is released before the S3-primary and stateless S3 remote checks. `VACUUM` can prepare a Merkle repack during a scan. If it cannot publish after bounded retries, it leaves the purge journal in place and reports `merkle_reclaim = deferred_busy`. Run `VACUUM` again after the scrub finishes. `RESTORE FROM TAPE` waits for running local scans before it replaces pack files.

### Configuring the Background Scrubber

Enable continuous background scrubbing on every storage node via `--scrub-interval-secs` (`TRAJECTDB_SCRUB_INTERVAL_SECS`, default `3600` in the CLI and in [Helm values](https://github.com/future-agi/trajectdb/blob/main/deploy/helm/trajectdb/values.yaml); minimum enforced floor `5s`; `0` disables it):

<!-- illustrative -->
```bash
trajectdb serve \
  --data /var/lib/trajectdb \
  --scrub-interval-secs 3600 \
  ...
```

Every completed scrub updates the Prometheus gauge `trajectdb_scrub_corrupted_objects`. If any bit-rot is detected, the scrubber logs `[trajectdb-scrubber] CRITICAL` to stderr and sets `trajectdb_scrub_corrupted_objects > 0` to fire PagerDuty alerts immediately (see [Monitoring & Alerts](monitoring-and-alerts.md) and [Troubleshooting](troubleshooting.md#43-crc32c-blake3-corruption-detected)).

On-demand scrub via CLI or HTTP:

<!-- illustrative -->
```bash
# Online node-wide scrub
curl -sS -X POST https://trajectdb:4318/api/v1/admin/scrub \
  -H "Authorization: Bearer ${TRAJECTDB_API_KEY}" | jq .

# Offline scrub against a STOPPED node's data directory (it takes the exclusive lock; for a
# directory encrypted with a static KeyRing add --kms-key-file PATH or --kms-key-env VAR)
trajectdb scrub --data /var/lib/trajectdb
```

---

## 5. Stateless S3 Compaction, Orphan GC & Cold Tiering

### Distributed Stateless Compactor (`trajectdb compactor`)

In object-store-primary (`--object-store-primary`) or stateless S3 (`--stateless-s3`) clusters, dedicated stateless compactor pods merge micro-segments without blocking ingest pods:

<!-- illustrative -->
```bash
trajectdb compactor \
  --object-store s3://trajectdb-petabyte-prod \
  --object-store-prefix cluster-v3/shard-0 \
  --worker-id compactor-0 \
  --scratch-dir /var/tmp/trajectdb-compactor \
  --kms-key-file /etc/trajectdb/kms/kms-keys \
  --health-bind 0.0.0.0:8081
```

`trajectdb compactor` and `trajectdb gc` maintain each prefix resolved from `--object-store-prefix`, `--object-store-prefixes`, their environment variables or the object-store URI. `serve --stateless-s3` takes its stateless prefix from `TRAJECTDB_STATELESS_PREFIX` first when that variable is set. Give compactor and gc pods the same variable: they then maintain that prefix as well, without dropping the other resolved prefixes. A value that names only the bucket root (`/`) is rejected.

#### Atomic CAS & Commit-Nonce Safety

Every manifest commit (`{prefix}/manifests/v{epoch:016}.json` or `{prefix}/stateless_manifests/v{ver:010}.json`) uses S3 conditional `PUT If-None-Match: *` with a random `commit_nonce`. If a network timeout or `412 Precondition Failed` leaves commit status ambiguous, the compactor reads back the manifest and checks `commit_nonce` so a lost HTTP response **never** causes a compactor to delete its own newly committed segment.

#### Safe Deferred Retired & Orphan Garbage Collection

1. **Retired Segment Tombstone Queue (`compactor.rs`):** Compaction never deletes replaced input segments immediately. It appends them to `retired_segments` with `retired_at_ns`, and `gc_retired_segments(grace_period_ns)` (default `gcGraceSecs: 3600` in Helm) waits for the grace period to elapse, deletes the retired `.tseg` and `.tidx` objects first, and commits tombstone removal via CAS only for confirmed deletions (retaining entries whose deletion failed for retry and returning an error).
2. **Stateless Orphan Segment GC (`stateless_ingest.rs`):** `gc_orphan_segments` enforces a strict **snapshot-after-list barrier**:
   - Lists all keys under `<prefix>/stateless_segments/` first and records `now_secs`.
   - Reads the latest resolved manifest **and every manifest in the active `last_full_version..=latest_version` delta chain** *after* listing, guaranteeing concurrent commits landing during the list call are protected.
   - Reads store `last_modified_secs` (S3 `Last-Modified` via `HEAD`, GCS `updated` metadata, local FS `mtime`) and falls back to embedded UTC key timestamps, allowing legacy un-timestamped orphans to be reclaimed safely after expiry. Enforces a non-zero minimum grace period (`MIN_STATELESS_GC_GRACE_SECS = 60`, default `3600s`, unified via Helm `engine.gcGraceSecs` / `TRAJECTDB_GC_GRACE_SECS` / `--gc-grace-secs`, with optional override `TRAJECTDB_STATELESS_GC_GRACE_SECS`), and deletes an unreferenced `.tseg`/`.tidx` **only if** its age is `>= effective_grace_secs`. A failed `HEAD`/`stat` skips that object for the pass instead of falling back to the key timestamp. Writers check object existence and commit age (under a fixed 30 s commit deadline, half the 60 s grace floor) both before and immediately after CAS commit, and after the commit also measure the age in object-store time alone, as described in item 3; this applies to every segment commit, including span flushes and delete and erasure rewrites, in either manifest format; if a stalled CAS exceeds the deadline, its segment was reclaimed, or the post-commit existence check itself errors, the writer commits a compensating Full snapshot retiring that segment and returns an error without ACKing. For a compaction in the legacy manifest format (the format of every prefix until it is switched as described in item 3), that snapshot also restores the retired inputs, except in two cases where the writer writes nothing and only returns the error: while the committed compaction output (its `.tseg` and `.tidx`) still exists, the compaction stays committed and its inputs stay retired; and when the output is gone and a retired input is gone too, nothing is restored. Before each CAS attempt of that rollback, the writer re-checks that every restored input still exists and writes nothing if one is gone. In the legacy format two windows are not covered: a GC that deletes an input during the rollback's final manifest PUT, and a GC pass on another pod that read the manifest before a late compaction commit landed. That pass treats the compaction output as an orphan. If the output was already older than that pod's grace period (at least 60 s) when the pass started, the pass can delete the output after the writer has decided to keep the commit; the inputs are already retired, so those rows are lost. In the legacy format, keep NTP synchronized across pods and configure the same `gcGraceSecs` on all writer and VACUUM pods.
3. **Stateless retired-segment queue (queued manifest format):** `trajectdb gc --finalize-stateless-manifest` switches each stateless prefix that has a manifest to a format that releases before it cannot read. The switch is one way. Run it only after every pod that reads or writes the prefix (writers, readers, compactors and `gc` jobs) runs a release that reads the format; a pod on an older release then fails to read the prefix instead of writing a manifest without the queue or deleting queued segments. After the switch:
   - A compaction lists the inputs it retires in a `retired_segments` queue in the same CAS manifest commit, with the retiring manifest version, the writer's time and the output that replaced them. Every Full manifest carries the queue forward, and each manifest records the largest `gcGraceSecs` of the writers that committed (`gc_grace_secs`). Delete and erasure rewrites do not queue their inputs, which hold the deleted rows; GC reclaims those by object age as before. Rewrites also keep the legacy rollback rule: a rewrite commit that fails its post-commit check while its output still exists stays committed. Both windows described in item 2 therefore still apply to delete and erasure rewrites after the switch, and writer pods need NTP synchronized for them as in the legacy format. The `gcGraceSecs` advice there is covered for them: GC uses the larger of its own grace and the one the manifest records for every orphan as well. A queue entry does not keep its segment's TraceId Bloom filter, which every Full manifest would otherwise repeat for each queued segment, so a segment that GC restores from the queue is read for every single-trace lookup instead of being skipped by its filter.
   - Orphan GC keeps every queued `.tseg` and `.tidx` until the grace period has passed since the segment was retired. The grace is the larger of the pod's own setting and the one the manifest records. The retirement time is the later of the writer's clock and the object store's `Last-Modified` time of the retiring manifest object. The pass takes the current time as the earlier of its own clock and the `Last-Modified` time of a probe object it writes at `<prefix>/stateless_gc/clock`, so neither a fast pod clock nor differing grace settings shorten the grace.
   - GC deletes an expired queued segment only after a CAS manifest commit has removed it from the queue. When the compaction output that replaced it is still listed but missing from the object store, GC instead puts the queued inputs back into the manifest at the output's position, provided all of their objects exist; otherwise it keeps them queued, deletes nothing of them and logs an error.
   - A compaction whose post-commit check fails is rolled back even while its output still exists: the inputs are restored and the output is queued, so readers that loaded the compaction manifest can still read it during the grace period. Before each rollback CAS attempt the writer checks that every input is still listed or queued and still exists. If GC has already removed an input from the queue, which it does only after checking that the output is listed and present, the compaction stays committed; the writer logs this as a warning, not as a failed rollback, and the compaction call still returns an error.
   - Ordering every queue change through the manifest CAS closes the first legacy window above. A late compaction commit is rolled back instead of kept, which closes the second: the writer's 30 s commit deadline is shorter than any grace (at least 60 s). The writer measures a commit's age three ways and treats the commit as late when any of them reaches 30 s: with its monotonic clock from the end of the output upload, with its own clock against the output's `Last-Modified` time, and in object-store time alone, as the `Last-Modified` time of the manifest object its commit wrote minus that of the output. The last does not depend on the writer's clock. A GC pass that read the manifest before the commit took its current time no later than the store's clock at that read, so it saw the output no older than that store-time age plus the commit's own duration, which the monotonic age bounds; both stay under 30 s, so their sum stays under the 60 s minimum grace. A writer whose clock runs behind the object store's clock therefore no longer lets a late commit through, and compaction in the queued format does not need NTP on writer pods. The store-time age needs both `Last-Modified` times; on a store that does not report them, only the other two ages apply, and writer pods then need NTP synchronized. If a writer stops after a late compaction commit whose output a pre-commit GC pass then deletes, the rows of that output are unavailable until the inputs' grace period has passed and GC restores them. As with Delta Lake and Apache Iceberg retention, a query that still reads from a manifest loaded more than the grace period earlier can find a retired segment deleted.

### Automated Hot / Warm / Cold / `.ttape` Storage Tiering (`tiering.rs`)

`TierManager` persists segment placement and lifecycle rules atomically in `<data_dir>/TIER_MANIFEST.json`. Default `RetentionPolicy` thresholds:

| Tier | Default Age Threshold | Storage Medium | Operational Characteristics |
| :--- | :--- | :--- | :--- |
| `HOT` | `0 – 7 days` | Local NVMe `.tseg` + `.tidx` | Lowest latency, mmap zero-copy reads, active compaction |
| `WARM` | `7 – 30 days` | Local NVMe compacted segments | Read-optimized dense segments |
| `COLD` | `30 – 180 days` | S3 / GCS / MinIO Object Store | On-demand coalesced range-GET reads via `LruBlockCache` |
| `ARCHIVE_TAPE` | `180 – 365 days` | Sequential WORM `.ttape` (`TTAP`) | LZ4-compressed container with per-entry CRC32C + BLAKE3 + full-tape CRC32C |
| `EXPIRED` | `> 365 days` | Purged | Segment unlinked (`keep_eval_scores_forever: true` by default) |

Inspect and trigger tiering policies via HTTP:

<!-- illustrative -->
```bash
# View current segment tier placement (Hot / Warm / Cold / ArchiveTape)
curl -sS https://trajectdb:4318/api/v1/admin/tiers \
  -H "Authorization: Bearer ${TRAJECTDB_API_KEY}" | jq .

# Inspect or update rule-based retention policy (supports per-trace `rules` such as flagged=true)
curl -sS https://trajectdb:4318/api/v1/admin/retention/policy \
  -H "Authorization: Bearer ${TRAJECTDB_API_KEY}" | jq .

# Evaluate retention policy and execute tier transitions / TTL expiration
curl -sS -X POST https://trajectdb:4318/api/v1/admin/retention \
  -H "Authorization: Bearer ${TRAJECTDB_API_KEY}" | jq .

# Register or inspect scheduled incremental Apache Iceberg v2 lakehouse refreshes
curl -sS https://trajectdb:4318/api/v1/iceberg/schedules \
  -H "Authorization: Bearer ${TRAJECTDB_API_KEY}" | jq .
```

!!! warning "Corrupt `TIER_MANIFEST.json` Fails Closed"
    If `TIER_MANIFEST.json` fails JSON parsing on startup, TrajectDB refuses to silently reset to the default 365-day policy (which could prematurely expire data) and returns `ERR_CORRUPTION`. Restore `TIER_MANIFEST.json` from backup before restarting.

---

## 6. Materialized View WAL Checkpointing & Catch-Up

Incremental `AggregatingMergeTree` Materialized Views (`CREATE MATERIALIZED VIEW ... TO <target>`) write only the groups a batch touches on most ingests. A periodic checkpoint rewrites every group of the view and writes the span identities buffered since the previous checkpoint; its cost is described below:

- **Incremental Delta WAL:** Each ingested batch appends a compact CRC32C-verified delta frame (`TMVW` magic) to `<data_dir>/mv_states/<mv_name>.wal` touching only modified aggregate groups.
- **Periodic Atomic Checkpoints:** Every `DEFAULT_MV_CHECKPOINT_EVERY = 64` batches (or on `flush()` / `OPTIMIZE TABLE` / `BACKUP TO`), TrajectDB writes a full atomic `<mv_name>.bin` (`TMVS` magic) snapshot via temp file + `fsync` + `rename` and truncates the `.wal`.
- **Crash Catch-Up:** On restart, `MvCatalog` loads `<mv_name>.bin` and deterministically replays any trailing CRC32C-valid frames from `<mv_name>.wal`, truncating torn tails safely.
- **Idempotent LWW Retraction:** Each MV tracks every seen `SpanLwwKey` version in a hot in-memory buffer (`SEEN_MEM_SPILL_THRESHOLD = 65,536`; reaching it forces a checkpoint) backed by a list of immutable, sorted, Bloom-indexed, CRC32C-verified on-disk runs (one `<mv_name>.seen.<seq>.sst` file per run) with zero silent eviction, so duplicate retries never double-count and higher-version updates or tombstones retract prior reversible aggregate contributions regardless of key count (a writable open rebuilds span views from surviving spans for invalidated legacy span checkpoints, including those at the old 200k eviction cap).
- **Lost Seen History:** A span view can lose part of its persisted state: a missing or corrupt plaintext seen run, a corrupt plaintext `<mv_name>.bin` checkpoint, a plaintext `<mv_name>.wal` with a bad header or a frame that fails to apply (a torn tail is still truncated), or a `.wal` without its checkpoint. It can then no longer retract a value it counted, so it refuses direct queries on its name and its `TO` target, skips further span ingest, and refuses an in-place `populate_mv_from_spans` backfill until `CREATE OR REPLACE MATERIALIZED VIEW ... POPULATE` rebuilds it from the surviving source rows. The refusal is persisted and survives a reopen. Encrypted file failures still stop the open. Ordinary coverage invalidation after retention still only disables query rewriting and keeps the direct historical aggregate.
- **Seen History Transfer:** `MaterializedViewCatalog::export_state_bytes`, which Multi-Raft snapshots use, also exports each span view's identity history (`seen_chunks`) from its seen runs and memory, and each score view's per-score last-write-wins history in the same form, and `import_state_bytes` writes it back as a seen run, so a transferred view still retracts values counted before the transfer, including a re-graded or deleted score. Export and import memory grows with that history, roughly 70 to 200 bytes per identity depending on its tenant, group key and aggregates. A Multi-Raft snapshot carries the view catalog as a definitions chunk and parts of about 1 MiB (`MaterializedViewCatalog::export_state_parts`) to a follower that advertises `snapshot_stream_v3` in its Raft replies, so its size has no per-chunk limit there. A follower that has replied with `snapshot_format_v3` but without `snapshot_stream_v3` receives the whole view catalog in one chunk and refuses one above 96 MiB uncompressed, which span views together reach at roughly half a million to a million identities; score view identities count toward the same chunk. The leader then logs that the follower must be upgraded and offers the snapshot again every 60 seconds. A follower on a build below Multi-Raft protocol version 3 answers HTTP 405 to `install_snapshot_v2` and receives no snapshot until it is upgraded. A bundle from an older exporter has no identity history: a span view with groups from such a bundle imports, then refuses direct reads and ingest until the same rebuild. A score view from such a bundle imports its groups as before, without that history, so a later re-grade or delete of a score counted before the transfer is not retracted from it until `CREATE OR REPLACE MATERIALIZED VIEW ... POPULATE` rebuilds it.
- **Seen-Identity Checkpoint Cost:** Each checkpoint writes the identities buffered since the previous one as a new sorted run. Seven runs of one level merge with the new delta into one run of the next level, so each identity is rewritten `O(log N)` times over the view's life. The first run is kept as is, except that enabling encryption at rest rewrites every run once. A checkpoint whose number is one more than a power of eight (the 9th, 65th, 513th, and so on) merges every other run, so its cost grows with the view's whole seen-span history: with 1,000-span batches, at about 576k, 4.16M and 32.8M spans. That merge runs inside the span ingest that triggers it, while it holds the view I/O lock and the shared memtable flush gate, so other span ingest and memtable flushes on the node wait until it finishes.
- **Seen-Identity Memory:** Each run keeps its Bloom filter (10 bits per identity) and its block index (the first and last key of every 256-identity block) in RAM, so a view's resident seen-store memory grows with its whole seen-span history, about 1.25 bytes per identity plus the index keys.
- **Bounded Sketch Memory:** `UniqState` stores exact sets up to `UNIQ_EXACT_CAP = 4,096` before spilling to a 1024-register (~1 KiB) HyperLogLog sketch; `QuantileState` caps centroids at `256` (~4 KiB per group).

<!-- illustrative -->
```sql
-- Manually refresh a snapshot materialized view (always executes under the view's owner_role for RLS safety)
REFRESH MATERIALIZED VIEW daily_model_cost_mv;

-- Flush all pending MV WAL deltas into atomic .bin checkpoints
SYSTEM FLUSH LOGS;
```

---

## 7. Dictionary `LIFETIME` Auto-Refresh & Reload

ClickHouse-compatible in-memory dictionaries (`LAYOUT(FLAT())`, `LAYOUT(HASHED())`, `LAYOUT(COMPLEX_KEY_HASHED())`) persist definitions atomically in `<data_dir>/dictionaries/<name>.json` with single-file corrupt quarantine on startup so one bad dictionary file never blocks node boot.

- **Automatic `LIFETIME` Refresh:** Dictionaries configured with `LIFETIME(MIN n MAX m)` track `last_loaded_epoch_secs` and automatically reload from their backing source table (`CLICKHOUSE(...)` / local table) or allowlisted `FILE` source (bounded at `MAX_DICT_FILE_BYTES = 32 MiB`, read outside the write lock) when the TTL expires.
- **Manual Reload (Single or All):**

<!-- illustrative -->
```sql
-- Reload a single dictionary immediately
RELOAD DICTIONARY trace_dict;

-- Reload all dictionaries across the node (broadcast to all shards via Coordinator)
SYSTEM RELOAD DICTIONARIES;

-- Inspect dictionary load status, element count, and refresh timestamp
SELECT name, status, layout, element_count, last_successful_update_time
FROM system.dictionaries
ORDER BY name;
```

---

## 8. Runtime `SYSTEM` Controls & `trajectdb doctor`

### Runtime `SYSTEM` Statements

| Statement | Scope | Operational Use Case |
| :--- | :--- | :--- |
| `SYSTEM STOP MERGES` | Node / Cluster | Pause background compaction during incident triage, high-priority benchmark capture, or emergency disk-space stabilization |
| `SYSTEM START MERGES` | Node / Cluster | Resume normal background compaction after maintenance |
| `SYSTEM COMPACT` | Node / Cluster | Trigger an immediate compaction pass across `spans` and `eval_lsm` |
| `SYSTEM DROP MARK CACHE` | Node | Evict in-memory column/mark caches (`trajectdb_column_cache_bytes`) to reclaim RSS or run cold-cache latency tests |
| `SYSTEM RELOAD DICTIONARIES` | Node / Cluster | Force immediate reload of all in-memory dictionaries |
| `SYSTEM FLUSH LOGS` | Node | Flush buffered `system.query_log`, WAL buffers, and MV checkpoints to disk |
| `SYSTEM SYNC REPLICA` | Node / Shard | Synchronize Multi-Raft follower state or refresh Stateless S3 manifest cache |

### Comprehensive Health Diagnostics (`trajectdb doctor`)

`trajectdb doctor` executes an end-to-end operational diagnostic pass returning version, uptime, table/part counts, `CHECK TABLE` pass/fail across `spans` and every custom table, applied migration count, RBAC/KMS configuration status, and disk usage:

<!-- illustrative -->
```bash
# Run against a live node or Coordinator
trajectdb doctor --url https://trajectdb:4318

# Run offline against a stopped, unencrypted local data directory
trajectdb doctor --data-dir /var/lib/trajectdb

# Equivalent Admin HTTP endpoint
curl -sS https://trajectdb:4318/api/v1/admin/doctor \
  -H "Authorization: Bearer ${TRAJECTDB_API_KEY}" | jq .
```

---

## 9. Production Maintenance Cron Schedule

Use the following baseline schedule for production NVMe and hybrid S3 clusters (adjusting cadences for high-write ingestion tiers):

| Cadence | Cron | Command / Endpoint | Purpose |
| :--- | :--- | :--- | :--- |
| **Every 15 min** | `*/15 * * * *` | `trajectdb doctor --url ...` | Automated health, part count, and migration verification |
| **Hourly (:15)** | `15 * * * *` | `trajectdb gc` (Helm `compactor.gcCronSchedule`) | Delete retired/orphaned S3 segments older than `gcGraceSecs` (3600s) |
| **Hourly (:30)** | `30 * * * *` | Built-in `--scrub-interval-secs 3600` | Continuous CRC32C + BLAKE3 bit-rot detection (`trajectdb_scrub_corrupted_objects`) |
| **Every 6 hours** | `0 */6 * * *` | `trajectdb compact --url ...` | Keep `.tseg` / `.ctseg` part counts bounded and reclaim `.tdv` deletions |
| **Daily (02:00 UTC)** | `0 2 * * *` | `trajectdb backup` + `verify-backup` | Automated BLAKE3-verified snapshot; add a separate off-site copy and restore check (see [Backup, Restore & PITR](backup-restore-pitr.md)) |
| **Daily (03:00 UTC)** | `0 3 * * *` | `POST /api/v1/admin/retention` | Evaluate Hot -> Warm -> Cold -> `.ttape` -> Expire tier transitions |
| **Hourly (:45) or built-in `--iceberg-refresh-interval-secs`** | `45 * * * *` | `POST /api/v1/iceberg/schedules` | Incrementally append newly arrived spans as Apache Iceberg v2 snapshots |
| **Weekly (Sun 04:00 UTC)** | `0 4 * * 0` | `trajectdb check-table` across all tables + `VACUUM` | Full part-by-part CRC32C audit and secondary index compaction |

### Example Kubernetes Maintenance CronJob

<!-- illustrative -->
```yaml
apiVersion: batch/v1
kind: CronJob
metadata:
  name: trajectdb-nightly-maintenance
  namespace: trajectdb
spec:
  schedule: "0 3 * * *"
  concurrencyPolicy: Forbid
  jobTemplate:
    spec:
      backoffLimit: 1
      activeDeadlineSeconds: 1800
      template:
        spec:
          restartPolicy: Never
          containers:
            - name: maintenance
              image: ghcr.io/future-agi/trajectdb:latest
              env:
                - name: TRAJECTDB_URL
                  value: "https://trajectdb-coordinator.trajectdb.svc.cluster.local:4318"
                - name: TRAJECTDB_API_KEY
                  valueFrom:
                    secretKeyRef:
                      name: trajectdb-auth
                      key: admin-api-key
                - name: SSL_CERT_FILE
                  value: "/etc/trajectdb/public-tls/ca.crt"
              command: ["/bin/sh", "-eu", "-c"]
              args:
                - |
                  # The CLI reads TRAJECTDB_API_KEY from the Secret-backed environment above.
                  trajectdb doctor --url "${TRAJECTDB_URL}"
                  trajectdb compact --url "${TRAJECTDB_URL}"
                  # Run check-table against each storage node, not the Coordinator (see below).
              volumeMounts:
                - name: public-tls
                  mountPath: /etc/trajectdb/public-tls
                  readOnly: true
          volumes:
            - name: public-tls
              secret:
                secretName: trajectdb-public-tls
```

For per-node storage checks such as `trajectdb check-table --table spans`, target each storage pod through the mesh using a dedicated client Secret. Mount a CA, client certificate, key and restricted admin credential, and allow the Job through NetworkPolicy. The nightly Job above leaves `check-table` out because a Coordinator with more than one shard answers `CHECK TABLE` with HTTP 400: it is not one of the statements the Coordinator broadcasts, and scatter-gather accepts only read-only queries. Use [the backup drill](backup-restore-pitr.md#kubernetes) as a reference for shared mounts and repeatable verification. Keep the retention Job separate.

---

## Related Documentation

- [Maintenance SQL Statements](../sql/statements-maintenance.md) — Complete SQL syntax for `OPTIMIZE`, `VACUUM`, `CHECK TABLE`, and `SYSTEM`
- [Backup, Restore & PITR](backup-restore-pitr.md) — Consistent snapshots, `.ttape` archives, and WAL Point-in-Time Recovery
- [Monitoring & Alerts](monitoring-and-alerts.md) — Prometheus metrics for segments, scrubber corruption, and cache hit ratios
- [Troubleshooting](troubleshooting.md) — Diagnosing segment bloat, disk-full conditions, and CRC32C/BLAKE3 corruption
