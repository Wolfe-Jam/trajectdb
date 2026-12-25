# Schema Migrations & Online Evolution

TrajectDB provides a built-in, checksum-verified SQL schema migration engine (`MigrationStore` + `trajectdb migrate`) alongside zero-rewrite online `ALTER TABLE` schema evolution for both custom disk-backed `.ctseg` tables and built-in telemetry tables (`spans`, `scores`). Existing ClickHouse `.sql` migration directories can be replayed, but some statements need rewrites first: `INSERT ... SELECT` and `DROP`, `DETACH` or `ATTACH PARTITION` are not supported, and `SAMPLE BY` and named `CONSTRAINT ... CHECK` or `CONSTRAINT ... UNIQUE` clauses are discarded. Review [Unsupported and ignored SQL](../reference/unsupported-sql.md) before replaying a directory.

> For full DDL syntax and column modifiers, see [DDL Statements](../sql/statements-ddl.md). For CLI flags and global environment variables, see [CLI Reference](../interfaces/cli-reference.md).

---

## 1. Migration Architecture & Lifecycle

Every applied migration is persisted atomically in `<data_dir>/schema_migrations.json` (and synchronized to `<prefix>/stateless_state/schema_migrations.json` in `--stateless-s3` deployments). Every file is hashed with **BLAKE3-256** prior to execution and re-verified on every subsequent `plan`, `up`, and `validate` run.

<!-- illustrative -->
```mermaid
flowchart LR
    Dir["Migration Directory\n001_init.sql .. 028_*.sql"] --> Discover["discover_migrations()\nLexicographic Sort +\nFull-Stem Version Key +\nBLAKE3-256 Digest"]
    Discover --> Plan["MigrationStore::plan()\nCompare vs schema_migrations.json"]
    Plan --> DriftCheck{"Checksum Drift\nDetected?"}
    DriftCheck -- "Yes (Fail-Closed)" --> Abort["Abort Non-Zero\nReport Expected vs Actual BLAKE3"]
    DriftCheck -- "No" --> Split["split_sql_statements()\nComment & Quote Aware Splitter"]
    Split --> Exec["Execute via query_as_role()\n(Custom Tables, Built-in Extensions,\nMVs, Dictionaries, Indexes, TTLs)"]
    Exec --> Persist["Atomic Write schema_migrations.json\n+ Sync S3 / Multi-Raft Broadcast"]
    Persist --> SysTable["Queryable via system.migrations"]
```

### Operational Guarantees

| Property | Behavior |
| :--- | :--- |
| **Idempotent Re-Runs** | Already-applied migrations whose BLAKE3 checksum matches are skipped automatically; re-running `trajectdb migrate up` is a safe no-op. |
| **Fail-Closed Drift Guard** | Modifying a previously applied `.sql` file causes `migrate validate`, `migrate plan`, and `migrate up` to fail before executing any pending migration. |
| **Atomic Metadata Persistence** | `schema_migrations.json` is written via temporary file + `sync_data()` + atomic `rename()`, preventing partial state on `SIGKILL` or power loss. |
| **Backup & Restore Inclusion** | `schema_migrations.json` and `databases.json` are automatically snapshotted and BLAKE3-verified by `BACKUP TO` and `trajectdb backup` (see [Backup, Restore & PITR](backup-restore-pitr.md)). Check the copy with `trajectdb verify-backup`, and in `--stateless-s3` deployments separately protect the remote state. |
| **RBAC Enforcement** | Online migrations (`--url`) authenticate via API key or OIDC JWT and require an admin or schema-authorized role; every DDL change is logged in the HMAC-SHA256 hash-chained SIEM audit log, which detects edits made without its MAC key (see the [ledger's limits](enterprise-security.md#siem-log-growth-and-archival)). |

---

## 2. Migration File Naming, Ordering & Checksums

`discover_migrations(dir)` scans forward `*.sql` files in the target directory while ignoring rollback `*.down.sql` files (case-insensitive):

1. **Naming Convention:** Use zero-padded numeric prefixes followed by a descriptive snake_case name, e.g. `001_create_databases.sql`, `002_spans_v2.sql`, `028_trajectory_items.sql`.
2. **Duplicate Prefix Handling:** Many real-world ClickHouse repositories accumulate parallel PRs that share a numeric prefix (for example, `021_dashboard_attr_rollup.sql` and `021_session_and_user_projections.sql`). TrajectDB uses the **full filename stem** (e.g., `021_dashboard_attr_rollup` and `021_session_and_user_projections`) as the unique `version` key and orders files lexicographically, so duplicate numeric prefixes never collide or silently overwrite each other.
3. **BLAKE3-256 Digest:** Each file's exact UTF-8 contents are hashed into a 64-character lowercase hex BLAKE3 digest stored alongside `version`, `name`, `applied_at_ns`, `execution_ms`, `statements_count`, and `status`.
4. **Multi-Statement Splitting (`split_sql_statements`):** Single migration files may contain any number of semicolon-delimited statements. The splitter handles:
   - Single-line `-- ...` comments
   - Multi-line `/* ... */` block comments
   - Single-quoted `'...'`, double-quoted `"..."`, and backtick-quoted `` `...` `` literals including escaped quotes (`\'`, `''`)
   - Empty or comment-only trailing fragments (automatically stripped so they do not fail execution)

!!! tip "Keep Migrations Deterministic and Immutable"
    Never edit a migration file after it has been applied to staging or production. Always create a new forward migration (e.g., `029_add_billing_tier_column.sql`) for schema adjustments, index additions, or TTL updates.

---

## 3. Running Migrations (`trajectdb migrate`)

The `trajectdb migrate` subcommand supports two execution modes:

- **Online mode (`--url`):** Connects to a running TrajectDB node or Coordinator over HTTP(S). Preferred for zero-downtime live clusters, Multi-Raft shards, and `--stateless-s3` deployments.
- **Offline mode (`--data-dir`):** Opens the local NVMe data directory directly without a running server. Ideal for cold bootstrap, container init-containers, or air-gapped maintenance windows. Use a stopped, unencrypted local directory only; for a live node or encrypted storage use the authenticated online interface.

### Subcommand Reference

| Subcommand | Purpose | Exit Code on Pending | Exit Code on Drift |
| :--- | :--- | :---: | :---: |
| `trajectdb migrate plan` | Dry-run diff showing applied, pending, missing, and drifted migrations without executing SQL | `0` | Non-zero |
| `trajectdb migrate up` | Validates that all applied files exist with matching checksums, then executes all pending migrations in order | `0` (after applying) | Non-zero (aborts) |
| `trajectdb migrate status` | Prints full migration state table (applied count, pending count, drift count, and missing files; `missing` is included in `--json`) | `0` | `0` (prints drift) |
| `trajectdb migrate validate` | Verifies every applied migration on disk matches its recorded BLAKE3 checksum | `0` | Non-zero |

### Online Mode Examples (Live Server / Cluster)

Supply the raw `TRAJECTDB_API_KEY` (the key only, without a `role:` prefix) via a secret manager. The CLI reads the admin key from `TRAJECTDB_API_KEY` (or a file given with `--api-key-file`), so it does not appear in the process list or shell history. If `TRAJECTDB_API_KEYS_FILE` is set, it takes precedence over `TRAJECTDB_API_KEY`, and the CLI sends that file's admin entry, or its first entry when it has none.

<!-- illustrative -->
```bash
# 1. Inspect pending migrations and check for checksum drift (read-only dry run)
trajectdb migrate plan \
  --dir ./migrations \
  --url https://trajectdb.internal:4318

# 2. Apply all pending migrations in lexicographic order
trajectdb migrate up \
  --dir ./migrations \
  --url https://trajectdb.internal:4318

# 3. Verify applied status and checksum integrity
trajectdb migrate status \
  --dir ./migrations \
  --url https://trajectdb.internal:4318

trajectdb migrate validate \
  --dir ./migrations \
  --url https://trajectdb.internal:4318
```

### Offline Mode Examples (Init Container / Cold Bootstrap)

<!-- illustrative -->
```bash
# Plan and apply directly against a stopped local data directory
trajectdb migrate plan --dir ./migrations --data-dir /var/lib/trajectdb
trajectdb migrate up   --dir ./migrations --data-dir /var/lib/trajectdb
trajectdb migrate validate --dir ./migrations --data-dir /var/lib/trajectdb
```

### Admin HTTP Endpoints

Automation tools can also inspect and record migration state over the authenticated Admin REST API (see [HTTP REST API](../interfaces/http-rest-api.md)):

<!-- illustrative -->
```bash
# List all applied migration records as JSON
curl -sS https://trajectdb.internal:4318/api/v1/admin/migrations \
  -H "Authorization: Bearer ${TRAJECTDB_API_KEY}" | jq .
```

---

## 4. Inspecting `system.migrations`

TrajectDB exposes all applied migrations through the `system.migrations` virtual system table (queryable over HTTP SQL, ClickHouse Native TCP `:9000`, PGwire `:5432`, and `trajectdb query` / `trajectdb shell`). See [System Tables](../reference/system-tables.md) for all `system.*` tables.

### Schema of `system.migrations`

| Column | Type | Description |
| :--- | :--- | :--- |
| `version` | `String` | Unique migration key (full filename stem, e.g., `021_dashboard_attr_rollup`) |
| `name` | `String` | Human-readable migration filename or descriptive name |
| `checksum` | `String` | 64-char hex BLAKE3-256 digest of the migration SQL file at apply time |
| `applied_at_ns` | `UInt64` | UTC Unix nanosecond timestamp when execution finished |
| `execution_ms` | `UInt64` | Total wall-clock execution duration in milliseconds |
| `statements_count` | `UInt64` | Number of parsed SQL statements executed in this migration |
| `status` | `String` | Recorded migration status (e.g., `applied`) |

### Operational Queries

<!-- illustrative -->
```sql
-- View complete migration history in application order
SELECT
    version,
    status,
    statements_count,
    execution_ms,
    checksum
FROM system.migrations
ORDER BY version ASC;

-- Verify total applied count and slowest migrations
SELECT
    COUNT(*) AS total_migrations,
    SUM(statements_count) AS total_statements,
    MAX(execution_ms) AS max_migration_ms
FROM system.migrations;

-- Cross-check applied migrations against registered tables and dictionaries
SELECT name, engine, total_rows FROM system.tables ORDER BY name;
SELECT name, status, element_count FROM system.dictionaries ORDER BY name;
```

---

## 5. Drift Detection & Remediation Runbook

Checksum drift occurs when a migration file already recorded in `schema_migrations.json` is edited on disk (including whitespace, comments, or DDL tweaks).

### Detecting Drift

<!-- illustrative -->
```bash
trajectdb migrate validate --dir ./migrations --url https://trajectdb.internal:4318
```

When drift is detected, TrajectDB exits non-zero and prints each `MigrationDrift` record:

<!-- illustrative -->
```text
DRIFT DETECTED:
  version:           014_add_session_tags
  expected_checksum: 9b41e0c7f2...a18d
  actual_checksum:   3e7c22b910...ff04
```

### Incident Remediation Procedure

1. **Stop the deployment pipeline** immediately — never bypass drift blindly in production.
2. **Inspect the Git diff** on the drifted file (`git log -p -n 3 -- migrations/014_add_session_tags.sql`).
3. **Choose the appropriate recovery path:**
   - **Case A — Accidental modification in a PR (95% of incidents):**
     Revert the edited file to the exact commit that ran in production, and move the new DDL change into a brand-new numbered migration file (e.g., `029_fix_session_tags_codec.sql`). Re-run `trajectdb migrate validate` (must exit `0`) and then `trajectdb migrate up`.
   - **Case B — Intentional whitespace/formatting normalization after verifying zero semantic diff:**
     Confirm via `SHOW CREATE TABLE <name>` that the live schema already matches the intended state. Never hand-edit `schema_migrations.json` while a server is running; if an emergency reconciliation is required offline:
     1. Take a verified BLAKE3 backup first (`trajectdb backup --data-dir /var/lib/trajectdb --out /backups/pre-reconcile` on the stopped node). For a live or encrypted node take a [verified recovery point](backup-restore-pitr.md) through the online path and preserve any remote object versions.
     2. Restore the original bytes of the migration file in Git whenever possible (strongly preferred over editing state).
     3. Verify with `trajectdb migrate validate` and `trajectdb doctor`.

!!! warning "Never Delete Applied Migration Files"
    Removing an already-applied file from `./migrations` leaves an orphaned record in `schema_migrations.json` and breaks reproducible staging/sandbox replays. Keep the entire migration history in version control.

---

## 6. Zero-Downtime Online Schema Evolution (`ALTER TABLE`)

TrajectDB supports **zero-rewrite online schema evolution** on both custom disk-backed `.ctseg` tables and built-in telemetry tables (`spans`, `scores`). Existing immutable segments are **never rewritten** during `ALTER TABLE`; historical segments project defaults, type coercions, or renames dynamically on read, and subsequent compactions (`OPTIMIZE TABLE ... FINAL`) physically materialize the latest schema version.

### Custom Tables (`.ctseg` Catalog Evolution)

All `ALTER TABLE` mutations acquire the table metadata lock briefly, increment `schema_version`, persist `custom_tables/catalog.json` atomically, and take effect immediately across HTTP, ClickHouse Native TCP (`:9000`), and PGwire (`:5432`):

<!-- illustrative -->
```sql
CREATE TABLE IF NOT EXISTS trace_sessions (
    session_id String,
    legacy_org String,
    deprecated_debug_blob String,
    created_at DateTime64(9)
) ENGINE = MergeTree() ORDER BY session_id;

-- Comma-separated multi-action schema evolution in a single atomic DDL statement
ALTER TABLE trace_sessions
    ADD COLUMN IF NOT EXISTS billing_tier LowCardinality(String) DEFAULT 'standard' CODEC(ZSTD(1)) COMMENT 'Customer plan tier',
    ADD COLUMN IF NOT EXISTS latency_budget_ms UInt32 DEFAULT 5000,
    MODIFY COLUMN latency_budget_ms UInt64,
    RENAME COLUMN legacy_org TO organization_id,
    ADD INDEX IF NOT EXISTS idx_billing_tier billing_tier TYPE bloom_filter(0.01) GRANULARITY 4,
    ADD PROJECTION IF NOT EXISTS proj_by_org (SELECT organization_id, count() GROUP BY organization_id),
    MODIFY TTL created_at + INTERVAL 180 DAY,
    MODIFY SETTING index_granularity = 8192;

-- Remove obsolete columns or metadata cleanly
ALTER TABLE trace_sessions
    CLEAR COLUMN deprecated_debug_blob,
    DROP COLUMN IF EXISTS deprecated_debug_blob,
    DROP INDEX IF EXISTS idx_old_tag,
    REMOVE TTL;
```

### Built-In Tables (`spans` and `scores` Schema Extensions)

Built-in tables (`spans`, `scores`) support online `ALTER TABLE` extensions persisted in `<data_dir>/builtin_schema_extensions.json` (and `<prefix>/stateless_state/builtin_schema_extensions.json` in Stateless S3 mode). See [Built-In Tables](../reference/built-in-tables.md) for core column definitions.

<!-- illustrative -->
```sql
-- Add typed extension columns to built-in spans without rewriting historical .tseg files
ALTER TABLE spans
    ADD COLUMN IF NOT EXISTS customer_tier LowCardinality(String) DEFAULT 'free',
    ADD COLUMN IF NOT EXISTS eval_pipeline_version UInt16 DEFAULT 1;

-- Evolve extension columns safely over time
ALTER TABLE spans RENAME COLUMN customer_tier TO account_tier;
ALTER TABLE spans MODIFY COLUMN eval_pipeline_version UInt32;
ALTER TABLE spans CLEAR COLUMN eval_pipeline_version;
ALTER TABLE spans DROP COLUMN IF EXISTS eval_pipeline_version;
```

| Operation | Physical Rewrite on `ALTER`? | Historical Rows Behavior | Physical Reclamation |
| :--- | :---: | :--- | :--- |
| `ADD COLUMN ... DEFAULT expr` | No (`O(1)` metadata) | Evaluates default / `NULL` on read | Materialized on next `OPTIMIZE TABLE` |
| `RENAME COLUMN old TO new` | No (`O(1)` metadata) | Remapped transparently on read | Materialized on next `OPTIMIZE TABLE` |
| `MODIFY COLUMN col NewType` | No (`O(1)` metadata) | Coerced on read to `NewType` | Re-encoded on next `OPTIMIZE TABLE` |
| `CLEAR COLUMN col` | No (`O(1)` metadata) | Resets to type default on read | Reclaimed on next `OPTIMIZE TABLE` |
| `DROP COLUMN col` | No (`O(1)` metadata) | Hidden immediately on read | Bytes physically freed on `OPTIMIZE TABLE ... FINAL` issued directly. Inside a migration, `OPTIMIZE ... FINAL` on `spans` runs the ordinary compaction, which frees them only in the segments it rewrites (see [Maintenance & Compaction](maintenance-and-compaction.md)) |
| `ADD / DROP INDEX \| PROJECTION` | No (`O(1)` metadata) | Registered in catalog; use `MATERIALIZE` to backfill | Applied during compaction |

---

## 7. ClickHouse Migration Directory Compatibility

TrajectDB accepts much of the DDL found in production ClickHouse `.sql` migration directories, but a directory does not always run as written. Before replaying one, rewrite `INSERT ... SELECT` backfills (use [JSONEachRow](../sql/statements-dml.md)) and `DROP`, `DETACH` or `ATTACH PARTITION` statements, which are not supported. `SAMPLE BY` and named `CONSTRAINT ... CHECK` or `CONSTRAINT ... UNIQUE` clauses parse but are discarded, so the constraints are neither stored nor enforced. In queries, double-quoted expressions are strings, so use bare names or backticks for columns. See [migration behavior](../sql/statements-ddl.md#migration-behavior), [Unsupported and ignored SQL](../reference/unsupported-sql.md) and the [ClickHouse Migration Guide](../MIGRATION_CLICKHOUSE.md). The following are accepted:

- **`ON CLUSTER` Clauses:** Accepted cleanly on `CREATE TABLE`, `ALTER TABLE`, `DROP TABLE`, `CREATE MATERIALIZED VIEW`, `CREATE DICTIONARY`, and `CREATE DATABASE`.
- **`Replicated*` Engines:** `ReplicatedMergeTree`, `ReplicatedReplacingMergeTree`, `ReplicatedAggregatingMergeTree`, `ReplicatedSummingMergeTree`, `ReplicatedCollapsingMergeTree`, and `ReplicatedVersionedCollapsingMergeTree` map seamlessly onto TrajectDB's native table engines (see [Table Engines](../reference/table-engines.md)).
- **Built-In Table `IF NOT EXISTS` Idempotency:** If an existing ClickHouse migration contains `CREATE TABLE IF NOT EXISTS spans (...)` or `CREATE TABLE IF NOT EXISTS scores (...)`, TrajectDB succeeds idempotently **and automatically registers any extra non-core columns as typed `BuiltinColumnExtension`s** (while still rejecting bare `CREATE TABLE spans` without `IF NOT EXISTS` to prevent accidental shadowing).
- **ClickHouse DDL Clauses:** Parses column `DEFAULT`, `MATERIALIZED`, `ALIAS`, `CODEC(...)`, `TTL`, `COMMENT`, inline `INDEX ... TYPE ... GRANULARITY`, inline `PROJECTION ... (SELECT ...)`, `CONSTRAINT`, `PARTITION BY`, `PRIMARY KEY`, `ORDER BY`, `SETTINGS`, `CREATE DICTIONARY ... CLICKHOUSE(...) LAYOUT(...) LIFETIME(...)`, and `CREATE MATERIALIZED VIEW ... TO <target>` with `*State` / `*IfState` combinators. Parsing does not mean a clause takes effect: column `CODEC` and column `TTL` are metadata only on custom tables, and `CHECK` and `UNIQUE` constraints are discarded.
- **Database-Qualified Names:** Handles `db.table` references across `CREATE DATABASE`, `USE <db>`, `SHOW DATABASES`, and `SELECT`, while preserving `system.*` virtual tables. Use `db.table` in migrations to target that database explicitly. Custom table names must be unique across databases, even with `CREATE TABLE IF NOT EXISTS`. A `DROP TABLE IF EXISTS` or `TRUNCATE TABLE IF EXISTS` for a different database leaves the table untouched.

Verify any migrated table's reconstructed runnable DDL at any time:

<!-- illustrative -->
```sql
CREATE TABLE IF NOT EXISTS trace_sessions (session_id String, organization_id String) ENGINE = MergeTree() ORDER BY session_id;
CREATE OR REPLACE DICTIONARY trace_dict (session_id String, organization_id String DEFAULT '')
PRIMARY KEY session_id
SOURCE(CLICKHOUSE(TABLE 'trace_sessions'))
LIFETIME(MIN 60 MAX 300)
LAYOUT(HASHED());
SHOW CREATE TABLE trace_sessions;
SHOW CREATE DICTIONARY trace_dict;
DROP DICTIONARY IF EXISTS trace_dict;
DROP TABLE IF EXISTS trace_sessions;
```

---

## 8. CI/CD Pipeline Integration

Integrate `trajectdb migrate` into pull-request validation and production deployment pipelines so every migration is syntax-checked, drift-verified, and snapshotted before execution.

Validate and plan against staging, then require a [verified pre-migration recovery point](backup-restore-pitr.md) before applying an approved change. Use a runner with the matching binary, a checked-out migration directory and credentials injected as secrets.

<!-- illustrative -->
```yaml
# .github/workflows/db-migrations.yml
name: TrajectDB Schema Migrations

on:
  pull_request:
    paths: ["migrations/**"]
  push:
    branches: ["main"]
    paths: ["migrations/**"]

jobs:
  validate-and-plan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Validate Applied Checksums & Plan Pending Migrations
        env:
          TRAJECTDB_API_KEY: ${{ secrets.TRAJECTDB_STAGING_ADMIN_KEY }}
        run: |
          trajectdb migrate validate \
            --dir ./migrations \
            --url "${{ vars.TRAJECTDB_STAGING_URL }}"
          trajectdb migrate plan \
            --dir ./migrations \
            --url "${{ vars.TRAJECTDB_STAGING_URL }}"

  apply-production:
    needs: validate-and-plan
    if: github.ref == 'refs/heads/main' && github.event_name == 'push'
    environment: production
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Pre-Migration BLAKE3 Backup & Apply
        env:
          TRAJECTDB_API_KEY: ${{ secrets.TRAJECTDB_PROD_ADMIN_KEY }}
        run: |
          STAMP=$(date -u +%Y%m%dT%H%M%SZ)
          # Online backups take a plain name and are written on the server
          # under <data_dir>/backups/<name>; verify them where they are mounted.
          trajectdb backup \
            --url "${{ vars.TRAJECTDB_PROD_URL }}" \
            --out "pre-migrate-${STAMP}"

          trajectdb migrate up \
            --dir ./migrations \
            --url "${{ vars.TRAJECTDB_PROD_URL }}"

          trajectdb doctor --url "${{ vars.TRAJECTDB_PROD_URL }}"
```

The production snapshot must be verified **where it is mounted**. A remote `backup --url` writes on the server. Running `verify-backup` on an unrelated CI runner cannot verify those files.

Review the plan, apply through the coordinator and validate histories afterward. Check each storage node's online diagnostics and application read-back before continuing.

---

## 9. Cluster Propagation (Stateless S3 & Multi-Raft)

### Stateless S3 Mode (`--stateless-s3`)

When `trajectdb migrate up --url <pod-or-lb>` executes against a Stateless S3 deployment:

1. Each pending migration statement executes against the engine, updating `custom_tables`, `mv_catalog`, `dictionaries`, `builtin_schema_extensions`, and `databases`.
2. `MigrationStore` atomically writes `schema_migrations.json` and immediately syncs `<prefix>/stateless_state/schema_migrations.json`, `databases.json`, `builtin_schema_extensions.json`, and `catalog_bundle.json` to object storage.
3. Sibling stateless reader/writer pods pick up updated catalog and migration state on their manifest poll interval (default `250 ms`), requiring zero pod restarts or local persistent volumes.

### Multi-Raft & Coordinator Clusters

When targeting a **Coordinator** endpoint (`trajectdb migrate up --url https://trajectdb-coordinator:4318`):

1. The Coordinator broadcasts schema-mutating DDL (`CREATE/DROP DATABASE`, `CREATE/ALTER/DROP TABLE`, `CREATE/DROP MATERIALIZED VIEW`, `CREATE/DROP DICTIONARY`) across all configured shard groups.
2. Within each shard's 3-replica Multi-Raft group, DDL mutations commit through the Raft leader and replicate to quorum followers before returning success.
3. Run `trajectdb migrate status --url <coordinator>` and `SELECT COUNT(*) FROM system.migrations` after completion to confirm uniform schema version across the cluster.

When `--url` points to a coordinator, the CLI compares the migration files with the history from every shard and replica reported by that coordinator. For a Multi-Raft shard, the coordinator also reads every replica registered with `--multi-raft-shards`, even when `--shards` lists a single read endpoint. Its `GET /api/v1/admin/migrations` response reports `shards_checked` and `replicas_checked`, and the CLI rejects a response whose counts do not match the histories it contains. Upgrade the coordinator to check all endpoints in a replica set. Older coordinators may report only one history per shard.

- `migrate status --dir ./migrations --url <coordinator>` lists the versions missing from particular replicas. In JSON, `missing_on` and `drifted_on` map versions to shard and replica labels such as `shard 0 replica 1 (http://10.0.0.2:4318)`. Replica indices start at zero in configured endpoint order, followed by registered Multi-Raft replicas that the shard spec does not list. A shard read through one endpoint is labelled `shard 1`. `missing` lists applied versions whose files are absent from the migration directory.
- `migrate plan` and `migrate validate` exit non-zero if histories disagree. Files that are pending everywhere are safe to plan.
- `status`, `plan`, `validate` and `up` exit non-zero when the coordinator cannot read a replica's history, naming that replica. The coordinator also sets `drift_detected` for that shard, because the replica cannot be shown to match.
- `migrate up` stops before issuing DDL on a checksum mismatch or missing applied file. For a partially applied version with matching checksums, the coordinator broadcasts the migration again. Nodes that already recorded the same checksum skip it. A node that previously stopped between executing a statement and recording the migration may require manual repair. Use idempotent statements where possible.
- Do not run `trajectdb migrate up` once a newly added shard already holds moved rows from a rebalance, because replaying earlier migration files that contain delete or destructive statements removes or hides moved rows written after those migrations originally ran. Instead, send each missing migration file in order to `POST /api/v1/admin/migrations/record` on the coordinator with `version`, `name`, `checksum` (from `GET /api/v1/admin/migrations`), and `statements` omitting any delete or destructive statements (or `[]`).
- Each node runs a migration's statements in order, in autocommit mode. When a statement fails, the node rolls back an open explicit transaction, tries to drop every table, view, materialized view and dictionary that this run created, and does not record the migration. Other statements that completed before the failure stay applied, including `INSERT`, `ALTER`, `UPDATE`, `DELETE` and `DROP`, except the column and table renames and added columns described in the next item and the statements whose `down` statement runs (below). The node records the statements that stand in a node-local file, `schema_migration_progress.json` in its data directory, which is not copied to object storage. It writes the file after each statement that finishes while no explicit transaction is open and before the run has completed any statement that a failure undoes: one that created a new table, view, materialized view or dictionary, one with an automatic inverse (next item) or one with a `down` statement (below). The record therefore also holds when the process stops between statements. When a statement fails, the record ends at the first statement of the run that the failure undoes, or at the statement that opened an explicit transaction the failure rolled back, a failed `COMMIT` included. A retry of the same version on that node skips the recorded statements and starts after them, so a backfill such as `INSERT INTO t (id, label) VALUES (1, 'a'), (2, 'b')` is not inserted a second time and an `ALTER TABLE` that stayed applied is not run again. A migration applied from a local migrations directory (`trajectdb migrate up` without `--url`) drops nothing when a statement fails, so there every statement that finished outside an open explicit transaction is recorded, in the same file. If one of the recorded statements is sent with different text, the node refuses the migration with HTTP 409 and names the statement. To make the next run of that version start at statement 1 on that node, send `POST /api/v1/admin/migrations/rollback` with the body `{"version": "<version>", "clear_progress": true}` to that node's own address, not to a coordinator: it clears only that node's progress for the version, and runs no inverse statement and removes no applied record. With the node stopped, deleting its `schema_migration_progress.json` has the same effect for every unrecorded version. A rollback without `clear_progress`, such as the coordinator's compensation, leaves the progress in place. If `schema_migration_progress.json` cannot be parsed, the node refuses to open and the error names the file; deleting it lets the next run of each unrecorded version start at statement 1. A retry still runs these statements again: the first statement of the run that the failure undoes and every statement after it, even those that changed only existing objects (in `CREATE TABLE new_t ...; INSERT INTO existing_u ...;` followed by a failing statement, the `INSERT` runs again, and in `ALTER TABLE t ADD COLUMN c String; INSERT INTO t ...;` on a custom table `t` followed by a failing statement, the column is dropped and the `INSERT` runs again); statements inside an explicit transaction that the failure rolled back; the last statement that finished before the process stopped, when it stopped before recording it; every statement on a stateless pod that restarted; and every statement on a Multi-Raft shard, where each statement is applied from the Raft log and resume progress waits for a cluster-version gate. In those cases keep backfills in a separate migration from DDL that can fail, or make them safe to repeat.
- Without a `down` statement (below), a node also undoes three schema changes when a later statement of the same migration fails. `ALTER TABLE t ADD COLUMN c` of a column that `t` did not have is undone with `ALTER TABLE t DROP COLUMN IF EXISTS c`, which also drops the values written to `c`. `ALTER TABLE t RENAME COLUMN a TO b` without `IF EXISTS`, where `t` had `a` and no `b`, and an unqualified `RENAME TABLE a TO b` to a name no table used, are undone with the reverse rename. Column names are compared without regard to case, so `ADD COLUMN IF NOT EXISTS` over an existing column gets no inverse. This covers custom tables and `ALTER` statements with one action; every other `ALTER` stays irreversible. The node lists these inverses in `created_inverses`, and a migration of only such statements reports `has_irreversible: false`. When the coordinator compensates other nodes (next item), it still treats every `ALTER` and `RENAME TABLE` as irreversible, so those nodes keep their records. Multi-Raft replicas do not derive these inverses in this release.
- When any node fails, the coordinator compensates the others. A node that applied the migration and whose only changes were new tables, views, materialized views or dictionaries has those objects dropped and its record removed. A node whose run changed anything else keeps its record. A node that already recorded the version before the run is not rolled back. A view or legacy materialized view (`CREATE MATERIALIZED VIEW ... AS` without `ENGINE`) that a migration creates under a name a ClickHouse materialized view (`CREATE MATERIALIZED VIEW ... ENGINE`) already uses is never dropped by a failure or a rollback, because `DROP VIEW` and `DROP MATERIALIZED VIEW` would drop the ClickHouse view of that name first; such a statement also counts as a change a rollback cannot undo. On a Multi-Raft shard this holds for a database-qualified name only (for example `default.v`); for an unqualified name a shard keeps the earlier behaviour, so every replica applies the log the same way until a cluster-version gate can change it on all replicas at once.
- Over HTTP (`POST /api/v1/admin/migrations/record`), a migration can supply its own inverses in a `down` array: one SQL string per statement, in statement order, with an empty string for a statement that has none, for example `"statements": ["INSERT INTO t VALUES (7)"], "down": ["ALTER TABLE t DELETE WHERE id = 7"]`. When a statement fails, the node runs the `down` statements of the completed statements and the drops of the objects they created, in reverse order. A `down` statement is not run for a statement that changed nothing on that node, such as `CREATE TABLE IF NOT EXISTS` over an existing table or a read. A statement with a `down` statement counts as reversible, so the coordinator compensation above also runs them on nodes where the migration succeeded. The `migrate` CLI does not send `down`. Multi-Raft shards and coordinators refuse a migration with `down` statements with `400` in this release, because replicas would not run them.
- With Multi-Raft, a migration statement or rollback inverse that fails the same way on every replica, such as one that calls an unknown function, is recorded as the result of its log entry on every replica, at every apply level in this release. Each replica drops the objects the migration created as described above, the caller gets the statement's error, and the shard keeps applying later entries. A failure caused by the replica itself, such as an I/O, storage, decode or lock error, a locked key ring, a read-only replica, or an object the replica could not drop, still halts apply at that entry on that replica (`/readyz` returns 503 and `trajectdb_multi_raft_apply_halted` is 1). A replica whose result differs from the leader's is reported (`trajectdb_multi_raft_apply_results_mismatch_total` and `apply_results_mismatch_peers` in the leader's `GET /raft/status`, see [failure model](../architecture/failure-model.md)) but not repaired automatically. A replica on an earlier release halts at such an entry until it is upgraded; see [upgrades](upgrades.md#order). The coordinator answers `503` before any shard applies the migration while the replicas of a shard report different server versions. See [upgrades](upgrades.md#order).
- Multi-Raft acknowledges quorum commits by shard. After a coordinator write, the CLI checks that every reported replica recorded the expected checksum before sending the next migration. It waits up to 5 seconds and never resends the migration on its own. If a replica is unreachable or still behind, inspect its status and rerun `up` after it recovers.
- Without Multi-Raft, the coordinator sends the migration to every endpoint of every shard separately, and each node runs it under its own build's rules. The broadcast is not atomic, and nodes on different releases can apply the same migration differently, for example when one release rejects a statement that another stores. Run `up` only after every node runs the same release. See *Migrations on shards without Multi-Raft* in [upgrades](upgrades.md#order).
- On a multi-shard coordinator, `POST /api/v1/admin/migrations/record` (checking forward statements, `down` statements, and `PREPARE` templates) and `POST /api/v1/admin/migrations/rollback` (`inverse_sqls`) refuse with HTTP `400` any `DELETE`, `UPDATE`, or `ALTER TABLE ... DELETE/UPDATE` containing a subquery over sharded rows (except when every replica endpoint already records that migration version, preserving idempotent retries). To apply a pending migration file blocked during `migrate up`, run the subquery first to obtain its literal values, then `POST /api/v1/admin/migrations/record` with the same `version`, `name`, and `checksum`, and `statements` rewritten to pass those literals directly.

How failed-migration rollback on one node compares with two common migration tools:

| Statement | TrajectDB, no `down` | Liquibase automatic rollback | Flyway |
| --- | --- | --- | --- |
| `CREATE TABLE`, `CREATE VIEW`, materialized view, dictionary | Dropped | Supported for `createTable` | No automatic inverse; undo migrations (`U` scripts) are written by hand |
| `ALTER TABLE ... ADD COLUMN` | Dropped (custom tables, one action) | Supported for `addColumn` | Written by hand |
| `RENAME TABLE`, `ALTER TABLE ... RENAME COLUMN` | Renamed back (custom tables, one action) | Supported for `renameTable` and `renameColumn` | Written by hand |
| `INSERT`, `UPDATE`, `DELETE`, other SQL | Stays applied unless a `down` statement is given | Needs a user-written rollback | Written by hand |

---

## Related Documentation

- [DDL Statements](../sql/statements-ddl.md) — Complete `CREATE`, `ALTER`, `DROP`, and `SHOW CREATE` syntax
- [Maintenance & Compaction](maintenance-and-compaction.md) — Physically reclaiming dropped columns and materializing schema versions with `OPTIMIZE TABLE FINAL`
- [Backup, Restore & PITR](backup-restore-pitr.md) — Pre-migration atomic BLAKE3 snapshots and WAL Point-in-Time Recovery
- Sandbox & Shadow Validation ([`deploy/sandbox/run_full_sandbox_validation.py`](https://github.com/future-agi/trajectdb/blob/main/deploy/sandbox/run_full_sandbox_validation.py) and [`deploy/k8s-sandbox/`](https://github.com/future-agi/trajectdb/tree/main/deploy/k8s-sandbox)) — Testing all migrations in an isolated local or Kubernetes sandbox before production rollout
- [Production Deployment](production-deployment.md) — Multi-Raft and Stateless S3 cluster topology configuration
