#!/usr/bin/env python3
"""Generate reference pages from TrajectDB's Rust dispatch, parser and limits."""
import argparse
from functools import cache
from math import prod
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
REPO = "https://github.com/future-agi/trajectdb/blob/main/src/"


@cache
def source(name):
    return (ROOT / f"src/{name}.rs").read_text()


def location(name, match):
    line = source(name).count("\n", 0, match.start()) + 1
    return f"[{name}.rs:{line}]({REPO}{name}.rs#L{line})"


COMMANDS = {
    "serve": "Open a storage node and start protocol listeners.",
    "reader": "Mount object-store prefixes for read-only queries.",
    "coordinator": "Route requests to shards and merge results.",
    "raft": "Start a control-plane peer.",
    "compactor": "Compact remote segments once or on a schedule.",
    "pg-mirror": "Consume a PostgreSQL logical replication slot.",
    "gc": "Reclaim unreferenced objects after the grace period.",
    "healthcheck": "Probe a URL and check its response status.",
    "flush": "Ask the remote node to flush buffered data.",
    "migrate": "Plan, validate, inspect status or apply migrations with `up`.",
    "backup": "Snapshot local state. In remote mode the server owns the output path.",
    "restore": "Install a verified snapshot in a stopped database directory.",
    "verify-backup": "Check a local backup against its manifest.",
    "verify-compliance": "Verify online or saved evidence with a trusted public key.",
    "audit-upgrade": "Verify a legacy v1 audit archive and initialize a checkpointed ledger offline.",
    "doctor": "Inspect local state or query the remote diagnostic endpoint.",
    "check-table": "Check a table’s stored parts.",
    "roles": "Preview the startup role changes of a key list on a stopped data directory with `check`.",
    "shell": "Start an interactive SQL session.",
    "query": "Run one SQL statement or a file.",
    "ingest": "Read a local spans or OTLP file.",
    "bulk-convert": "Build shards from input files, with optional companion data.",
    "demo": "Seed a development dataset.",
    "quickstart": "Run a loopback demo, optionally with seed data.",
    "bench": "Run local developer benchmarks.",
    "stats": "Read statistics for a local database.",
    "compact": "Compact storage locally or request remote compaction.",
    "rebuild-fst": "Rebuild text index sidecars on flushed segments.",
    "pack": "Archive a stopped directory into a .tdb file.",
    "unpack": "Expand a .tdb file into a separate directory.",
    "embedded-recover": "Inspect, adopt after verification, or set aside a workspace that opening a .tdb file refuses.",
    "scrub": "Check local storage integrity.",
}

# Defaults with a common interpretation across the relevant command parsers.
DEFAULTS = {
    "nvme-cache-gb": "Unset (MiB options apply)", "rate-limit-rps": "Off",
    "pg-max-conns": "256 connections", "drain-secs": "2 s",
    "clickhouse-tcp-port": "0 (off)", "kms-cache-ttl-secs": "300 s",
    "block-cache-mb": "64 MiB", "block-cache-bytes": "67,108,864 bytes",
    "max-query-ms": "30,000 ms", "max-query-memory-mb": "256 MiB",
    "wal-fsync-every": "1 (sync each append or group)", "scrub-interval-secs": "3,600 s",
    "manifest-poll-ms": "500 ms", "nvme-cache-mb": "4,096 MiB if enabled",
    "nvme-cache-max-mb": "Alias of --nvme-cache-mb", "object-store-prefix": "trajectdb",
    "object-store-publish-interval-ms": "1,000 ms (0 disables)",
    "multi-raft-heartbeat-ms": "40 ms", "multi-raft-election-timeout-ms": "300 ms",
    "max-fanin-mb": "64 MiB", "shard-connect-timeout-ms": "1,500 ms",
    "pg-port": "5432", "pg-tls-mode": "prefer", "pg-db": "postgres", "pg-user": "postgres", "compat-columns": "peerdb",
    "max-tx-buffer-mb": "64 MiB", "max-tx-buffer-ops": "250,000 operations",
    "tx-spill-threshold-mb": "32 MiB", "max-tx-spill-mb": "4,096 MiB",
    "flush-max-rows": "4,096 rows", "flush-interval-ms": "250 ms",
    "status-interval-secs": "10 s", "max-slot-lag-mb": "4,096 MiB",
    "pgoutput-proto-version": "1", "kms-key-id": "trajectdb-master",
    "audit-on-failure": "fail-operation",
    "auto-split-max-spans": "50,000,000 spans when enabled",
    "wan-max-retained-bytes": "1,073,741,824 bytes per peer (0 = no cap)",
    "http-max-queue": "RAM / 128 KiB, clamped to 4,096–32,768, at most 3/4 of the open-file limit, the serving share of the connection descriptor budget and RAM / 16 KiB (RAM is host memory, or a quarter of a lower cgroup memory limit)",
    "http-max-connections": "RAM / 64 KiB, clamped to 64–65,536, at most 3/4 of the open-file limit (RAM is host memory, or a quarter of a lower cgroup memory limit)",
    "http-max-pending-per-ip": "0 (no cap). Applies on Unix only; other targets accept it and apply no cap",
}
OVERRIDES = {
    "raft": {"id": "POD_NAME ordinal + 1, otherwise required"},
    "pg-mirror": {"metrics-bind": "Off. Falls back to --health-bind",
                  "health-bind": "Alias for --metrics-bind", "snapshot-parallelism": "1 worker", "error-policy": "fail-closed",
                  "dlq-table": "_trajectdb_cdc_dlq with dead-letter policy",
                  "checkpoint": "./pg_mirror_&lt;slot&gt;.pgcd",
                  "max-copy-row-mb": "64 MiB (maximum 128 MiB, 64 MiB with --target-url or --snapshot-parallelism above 1)"},
    "serve": {"gc-grace-secs": "3,600 s (minimum 60 s)",
              "pii-redact": "Off. Filters [span fields and SQL previews](../operations/production-deployment.md#span-redaction).",
              "copy-allowed-dir": "`backups/`, `exports/` and `dlpack/` under the data directory",
              "dictionary-allowed-file-dirs": "Unset (standalone servers only; refused with Multi-Raft; new FILE dictionary creation disabled when unset)",
              "stateless-s3-max-cas-retries": "32 attempts", "stateless-s3-durability": "sync",
              "stateless-s3-snapshot-every": "64 commits",
              "exit-on-storage-fault": "On for Multi-Raft replicas, otherwise off. `TRAJECTDB_EXIT_ON_STORAGE_FAULT=0` turns it off",
              "workers": "16", "bind": "127.0.0.1:4318", "data": "./trajectdb_data",
              "node-id": "POD_NAME, HOSTNAME, then node-0. With --object-store-primary, the first start saves it to object_store_node_id under --data and reuses it",
              "compression-profile": "balanced",
              "iceberg-refresh-interval-secs": "Unset (scheduled refresh off)",
              "iceberg-refresh-target": "Unset",
              "iceberg-refresh-table": "spans",
              "iceberg-refresh-query": "SELECT * FROM spans",
              "iceberg-refresh-object-store": "false"},
    "reader": {"workers": "16", "bind": "127.0.0.1:4318", "data": "Temporary directory",
               "node-id": "POD_NAME, HOSTNAME, then reader-0"},
    "roles": {"node-id": "POD_NAME, HOSTNAME, then node-0. With --object-store-primary, an ID saved to object_store_node_id under --data is read, never written"},
    "coordinator": {"workers": "32", "bind": "0.0.0.0:4318 (bind guard applies)",
                    "reader-max-staleness-ms": "10,000 ms (0 is unbounded)"},
    "demo": {"data": "./trajectdb_data"},
    "quickstart": {"bind": "127.0.0.1:4318", "pg-bind": "127.0.0.1:5432",
                   "data": "./trajectdb_quickstart"},
}


# These values come directly from the Rust parser. A changed expression must
# be reviewed instead of silently degrading an operational default to Unset.
LITERAL_DEFAULTS = {
    "raft": {"bind": " (non-loopback, requires mutual TLS by default)", "data": ""},
    "compactor": {"interval-secs": " s", "gc-grace-secs": " s", "keep-manifests": " manifests",
                  "max-segments": " segments", "max-rows": " rows", "worker-id": ""},
    "gc": {"gc-grace-secs": " s", "keep-manifests": " manifests"},
    "healthcheck": {"url": "", "timeout-secs": " s"},
    "flush": {"url": "", "timeout-secs": " s"},
    "serve": {"multi-raft-sni": ""},
    "coordinator": {"multi-raft-sni": ""},
    "query": {"format": " (also json, tsv, csv)"},
}


def literal_default(body, flag):
    match = re.search(
        rf'\.val(?:_or_env)?\(\s*"--{re.escape(flag)}"[^;]*?'
        r'(?:\.unwrap_or\(([\d_]+)\)|\.unwrap_or_else\(\|\|\s*(?:PathBuf::from\()?"([^"]+)")',
        body)
    if not match:
        raise ValueError(f"Review the Rust default for --{flag}")
    return f"{int(match[1]):,}" if match[1] else match[2]


def parser_defaults(name, body, values):
    result = {}
    for flag, suffix in LITERAL_DEFAULTS.get(name, {}).items():
        if "--" + flag not in values:
            raise ValueError(f"Missing {name} --{flag} in parser")
        result[flag] = literal_default(body, flag) + suffix
    if name == "compactor":
        result["worker-id"] = "POD_NAME, HOSTNAME, then " + result["worker-id"]
        if 'env::temp_dir().join(format!("trajectdb_compactor_{worker_id}"))' not in body:
            raise ValueError("Review default compactor scratch path")
        result["scratch-dir"] = "OS temporary directory / `trajectdb_compactor_{worker_id}`"
    elif name == "coordinator":
        result["multi-raft-sni"] += " (after --raft-sni and its environment fallback)"
    elif name == "bench":
        counts = {}
        for m in re.finditer(
            r'flag_val\(args,\s*"--(\w+)"\)[\s\S]{0,80}?unwrap_or\(([\d_]+)\)|count\("--(\w+)",\s*([\d_]+)\)',
            body,
        ):
            k = m.group(1) or m.group(3)
            v = m.group(2) or m.group(4)
            counts[k] = v
        for flag in ("traces", "turns"):
            result[flag] = str(int(counts[flag]))
    for flag in ("s3-access-key-env", "s3-secret-key-env", "s3-session-token-env"):
        if "--" + flag in values:
            result[flag] = "Variable name `" + literal_default(source("bin/trajectdb"), flag) + "`"
    return result


def repeated_values(code):
    """Collect literal multi-value reads. Fail if Rust switches to dynamic flag names."""
    calls = re.findall(r'\.\s*vals\s*\(([^)]*)\)', code)
    names = set()
    for arg in calls:
        value = re.fullmatch(r'\s*"(--[\w-]+)"\s*,?\s*', arg)
        if not value:
            raise ValueError(f"Cannot classify repeated CLI argument {arg!r}")
        names.add(value[1])
    return names


def preparsed_values(prefix):
    """bulk-convert collects repeatable options before calling ParsedArgs::parse."""
    return set(re.findall(r'\btok\s*==\s*"(--[\w-]+)"', prefix))


def command_specs():
    code = source("bin/trajectdb")
    functions = dict(re.findall(r"^fn (\w+)\(.*?\n(.*?)^\}", code, re.M | re.S))
    functions["from_parsed"] = code.split("impl CliHttpOpts {", 1)[1].split("\n}", 1)[0]
    cors_helper = functions["parse_cors_allow_origins"]
    cors_env = re.findall(r'"(TRAJECTDB_CORS_ALLOW_ORIGINS?)"', cors_helper)
    if not cors_env:
        raise ValueError("Update the repeatable CORS mappings")
    for names, function in re.findall(r'^ +("[^\n]+?") => (cmd_\w+)\(', functions["main"], re.M):
        name, *aliases = re.findall(r'"([^"]+)"', names)
        # Internal SDK helpers for embedded bundle/session lock protocols.
        if function in {"cmd_embedded_bundle", "cmd_embedded_session"}:
            continue
        body = functions[function]
        if name in {"pack", "unpack", "embedded-recover"}:
            yield name, aliases, [], [], {}, body
            continue
        if name == "demo":
            yield name, aliases, ["--data"], [], {"--data": "TRAJECTDB_DATA_DIR"}, body
            continue
        if name == "bench":
            yield name, aliases, ["--traces", "--turns"], [], {}, body
            continue
        parsed = re.search(r"ParsedArgs::parse\([^,]+,\s*&\[([^\]]*)\],\s*&\[([^\]]*)\]", body)
        if not parsed:
            raise ValueError(f"{name}: cannot extract parser")
        values, switches = (re.findall(r'"(-[\w-]+)"', group) for group in parsed.groups())
        values += sorted(preparsed_values(body[:parsed.start()]))
        if 'a == "--help"' in body[:parsed.start()]:
            switches += ["--help", "-h"]
        # Resolve helper calls for shared TLS, storage, and client configuration.
        used = body
        for helper in re.findall(r"\b(\w+)\(\s*&parsed\b", body):
            used += "\n" + functions.get(helper, "")
        if "CliHttpOpts::from_parsed" in body:
            used += functions["resolve_cli_api_key"]
        environments = dict(re.findall(
            r'(?:val|bool)_or_env\(\s*"([^"]+)",\s*"([A-Z_0-9]+)"', used))
        if "parse_cors_allow_origins(&parsed)" in body:
            for flag in repeated_values(cors_helper):
                environments[flag] = ", ".join(cors_env)
        if name == "serve":
            if 'env::var("TRAJECTDB_GC_GRACE_SECS")' not in body:
                raise ValueError("Review stateless GC grace precedence")
            environments["--gc-grace-secs"] += ", TRAJECTDB_GC_GRACE_SECS"
        # WAN configuration declares its flag/environment pairs in a table.
        if "parsed.val_or_env(flag, var)" in used:
            environments.update(re.findall(
                r'\("(--wan-[\w-]+)",\s*"(TRAJECTDB_WAN_[A-Z_0-9]+)"\)', used))
        # The coordinator's positive-integer closure forwards its arguments to val_or_env.
        if "parsed.val_or_env(flag, variable)" in body:
            environments.update(re.findall(r'positive\(\s*"(--[\w-]+)",\s*"([A-Z_0-9]+)"', body))
        # Lake flags fall back to comma-separated variables in lake_policy, which a command
        # reaches directly or through open_local_sql.
        if "--lake-local-root" in values:
            if "lake_policy(" not in used:
                raise ValueError(f"{name}: review how the lake flags reach lake_policy")
            lake_env = re.findall(
                r'settings\(parsed\.vals\("(--lake-[\w-]+)"\),\s*"([A-Z_0-9]+)"\)',
                functions["lake_policy"])
            if len(lake_env) != 2:
                raise ValueError("Review the lake access environment mappings")
            environments.update(lake_env)
        for flag in values + switches:
            suffix = flag.lstrip("-").upper().replace("-", "_")
            if suffix == "DATA":
                suffix = "DATA_DIR"
            if f'env::var("TRAJECTDB_{suffix}")' in used:
                environments.setdefault(flag, f"TRAJECTDB_{suffix}")
        yield name, aliases, values, switches, environments, body


def cli_and_config(binary):
    cli = ["""# Command-line reference

This page describes the development build. Check `trajectdb --version` and `trajectdb --help` on the installed binary. A package with a matching version string can have a different command set. The Unix-only `embedded-open`, `embedded-pack`, and `embedded-retire` actions are internal SDK helpers. The [dispatcher](https://github.com/future-agi/trajectdb/blob/main/src/bin/trajectdb.rs) also accepts `help` and `version`. Follow each command link for the parser’s flag table.

The `trajectdb` single binary serves every runtime role — standalone storage node, stateless read-only replica (`reader`), distributed query coordinator, Raft control-plane peer, stateless S3 compactor, PostgreSQL logical CDC mirror (`pg-mirror`), object-store garbage collector — as well as all operational, schema-migration, backup/restore, health diagnostic, and interactive SQL/ATQL commands.

Every daemon flag enforces strict parsing (unknown flags fail fast with exit code `1`), and most support environment-variable overrides (`TRAJECTDB_*`) for clean Kubernetes, Docker, and systemd deployments.

## Commands {#commands}

| Command | Alias | Purpose |
| --- | --- | --- |"""]
    config = ["""# Configuration

Use `--flag value` or `--flag=value` for value options. Enable a switch with `--flag` or an equals form such as `--flag=true`, `--flag=1` or `--flag=yes`. The parser accepts these true values case-insensitively. Other equals values do not set the switch and do not cancel a previous flag or a true environment setting.

For directly mapped values, an explicit option generally takes precedence over a nonempty environment variable. On `serve` the GC grace setting checks `--gc-grace-secs`, `TRAJECTDB_STATELESS_GC_GRACE_SECS` and `TRAJECTDB_GC_GRACE_SECS` in that order. The [stateless minimum](https://github.com/future-agi/trajectdb/blob/main/src/storage/stateless_ingest.rs) is 60 seconds.

The [CLI parser](https://github.com/future-agi/trajectdb/blob/main/src/bin/trajectdb.rs) registers the options below. The environment column records direct lookups. A dash indicates no direct mapping found. **Unset** means no value supplied to the parser. A command may require a value or derive it later from the selected backend. `-mb` size options use MiB, `-ms` milliseconds and `-secs` seconds.

## Credential inputs {#credentials}

`--s3-access-key-env`, `--s3-secret-key-env` and `--s3-session-token-env` take environment **variable names**. The [object-store setup](https://github.com/future-agi/trajectdb/blob/main/src/bin/trajectdb.rs) reads `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN` respectively by default. Have the deployment environment provide the values. Keep secrets out of process arguments.

For client commands using `resolve_cli_api_key`, `--api-key-file` accepts a raw key or a file with `role:key` lines. The first `admin`, `superuser` or `root` entry wins, otherwise the first non-comment entry wins. `flush` uses the same selection rule. Supply a dedicated single-key file to limit access.

`pg-mirror` reads one raw key from `--api-key-file`. It does not parse a server role list. Check [authentication and TLS](../getting-started/authentication.md) for the separate server configuration.

## Worker limits {#workers}

| Listener | Effective count from `--workers` |
| --- | --- |
| [HTTP on serve and reader](https://github.com/future-agi/trajectdb/blob/main/src/server/http.rs) | Clamped to 2–256 |
| [gRPC on serve](https://github.com/future-agi/trajectdb/blob/main/src/server/grpc.rs) | Clamped to 2–128 |
| [Coordinator HTTP](https://github.com/future-agi/trajectdb/blob/main/src/cluster/coordinator.rs) | Clamped to 4–256 |

## Path and size options {#paths}

`--copy-allowed-dir` overrides the storage server's default copy roots (`backups/`, `exports/` and `dlpack/` under the data directory) with one directory. It does not grant lake reads. See [backup and restore](../operations/backup-restore-pitr.md).

| Default root | Operations |
| --- | --- |
| `backups/` | [Backups, tape archives and PITR](../operations/backup-restore-pitr.md) |
| `exports/` | `COPY` exports and local `iceberg` / external files read or written under the allowed root ([`ENGINE =` external tables](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs)) |
| `dlpack/` | [DLPack ring exports](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs). Non-superuser administrators write under a tenant subdirectory. |

For NVMe capacity, `--nvme-cache-gb` and then `TRAJECTDB_NVME_CACHE_GB` are checked before the MiB options. Use only one unit. Positive fractional GiB values are accepted.

## Server and embedded settings {#embedded}

| Setting | `serve` | Embedded `DbConfig::new` |
| --- | --- | --- |
| WAL sync | `--wal-fsync-every 1`, each append or group | `EveryN(64)`, measured in [WAL records](https://github.com/future-agi/trajectdb/blob/main/src/storage/wal.rs) |
| Query timeout | `--max-query-ms 30000` | 30 s |
| Query memory | `--max-query-memory-mb 256` | 256 MiB |
| Block cache | `--block-cache-mb 64` | 64 MiB |
| HTTP | `--bind 127.0.0.1:4318` | No listener |

### Embedded fields

The following [constructor expressions](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) apply before caller overrides.

| Field | Initial value |
| --- | --- |"""]
    constructor = source("engine").split("impl DbConfig {", 1)[1].split("\n        }\n", 1)[0]
    for field, value in re.findall(r"^ {12}(\w+): (.*?)(?:,| \{)$", constructor, re.M):
        if field == "auto_tenant_compaction":
            value = "disabled"
        config.append(f"| `{field}` | `{value}` |")
    names = set()
    multi_values = repeated_values(source("bin/trajectdb"))
    registered_values = set()
    for name, aliases, values, switches, environments, body in command_specs():
        names.add(name)
        alias = ", ".join(f"`{a}`" for a in aliases) or "—"
        cli.append(f"| [`{name}`](../reference/configuration.md#{name}) | {alias} | {COMMANDS[name]} |")
        config.append(f"\n## `{name}` {{#{name}}}\n")
        if not values and not switches:
            config.append("`" + re.search(r"usage: ([^\"]+)", body)[1] + "`")
            continue
        registered_values.update(values)
        defaults = parser_defaults(name, body, values)
        repeatable = multi_values | preparsed_values(body.split("ParsedArgs::parse(", 1)[0])
        config.extend(["| Flag | Kind | Environment | Default or omission |", "| --- | --- | --- | --- |"])
        for flag in sorted(set(values + switches)):
            key = flag.lstrip("-")
            switch = flag in switches
            fallback = DEFAULTS.get(key, "Off" if switch else "Unset")
            default = defaults.get(key, OVERRIDES.get(name, {}).get(key, fallback))
            if key == "timeout-secs" and (m := re.search(r"CliHttpOpts::from_parsed\(&parsed, (\d+)", body)):
                default = m[1] + " s"
            env = ", ".join(f"`{var}`" for var in environments[flag].split(", ")) if flag in environments else "—"
            kind = "switch" if switch else "value"
            if flag in repeatable and not switch:
                kind = "repeatable"
            config.append(f"| `{flag}` | {kind} | {env} | {default} |")
    if missing := multi_values - registered_values:
        raise ValueError(f"Unregistered repeatable CLI flags: {sorted(missing)}")
    if names != set(COMMANDS):
        raise ValueError(f"command catalogue mismatch: {names ^ set(COMMANDS)}")
    if binary:
        output = subprocess.run([binary, "--help"], check=True, capture_output=True, text=True)
        advertised = set(re.findall(r"^trajectdb ([a-z][\w-]+)", output.stdout, re.M))
        if not advertised or advertised - names:
            raise ValueError(f"unexpected command help: {advertised - names}")
    cli.append("""
## Command Tree {#command-tree}

<!-- illustrative -->
```text
trajectdb
├── --version | -V | version              Print binary version
├── --help | -h | help                    Print top-level usage summary
│
├── Server & Cluster Daemons
│   ├── serve                             Run a TrajectDB storage node (HTTP/OTLP, ClickHouse TCP, PGwire, gRPC, Multi-Raft)
│   ├── reader                            Run a stateless read-only replica tailing CatalogV3 & remote .ctseg manifests from S3/GCS
│   ├── coordinator                       Run a stateless distributed scatter-gather, read/write split & DDL broadcast coordinator
│   ├── raft                              Run a Raft control-plane consensus & /topology catalog node
│   ├── compactor                         Run a stateless object-store background compactor daemon (or --once)
│   ├── pg-mirror                         Run native PostgreSQL logical replication (pgoutput) CDC mirror
│   └── gc                                Run deferred object-store garbage collection & manifest pruning (KMS-aware)
│
├── Schema Migrations & Backup / Restore
│   ├── migrate
│   │   ├── plan                          Preview pending SQL migrations and verify checksums (dry run)
│   │   ├── up                            Apply pending SQL migrations in deterministic order
│   │   ├── status                        List applied and pending migrations with statement counts and BLAKE3 checksums
│   │   └── validate                      Verify all applied migrations match files on disk (fails non-zero on drift)
│   ├── backup                            Create a unified atomic BLAKE3-verified snapshot (local or remote)
│   ├── verify-backup                     Recursively verify every file's BLAKE3 checksum in a backup directory
│   └── restore                           Atomically verify and restore a backup snapshot into a target data directory
│
├── Querying, Ingestion & Diagnostics
│   ├── query                             Execute a single SQL/ATQL statement (local --data-dir or remote --url)
│   ├── shell | repl                      Interactive SQL/ATQL REPL (local --data-dir or remote --url)
│   ├── ingest                            Bulk-ingest JSONL spans or OTLP JSON files into a local data directory
│   ├── doctor                            Run comprehensive health, storage, migration, auth & integrity diagnostics
│   ├── check-table                       Run CRC32C/BLAKE3 part integrity verification on a table
│   ├── compact                           Flush and compact columnar .tseg / .ctseg segments & eval SSTs
│   ├── scrub | verify                    Deep CRC32C + BLAKE3 bit-rot integrity scrub of a local data directory
│   ├── stats                             Print engine, Merkle-DAG deduplication, and index statistics
│   ├── healthcheck                       Native HTTP/HTTPS/mTLS liveness/readiness probe (no curl/bash needed)
│   └── flush                             Trigger remote HTTP/HTTPS/mTLS admin memtable & WAL flush
│
└── Local Evaluation & Benchmarking
    ├── quickstart                        1-command local demo server + Web Console (/ui) + PGwire + seeded AI traces
    ├── demo                              Seed a realistic multi-agent, RL, memory & robotics dataset and run queries
    └── bench                             Run ingest, Merkle-DAG dedup, 2,000-attr shredded, search & recovery benchmarks
```

The [command table](#commands) also lists `audit-upgrade`, `verify-compliance`, `roles`, `bulk-convert`, `rebuild-fst`, `pack`, `unpack` and `embedded-recover`.

## Global Conventions, Argument Parsing & Exit Codes {#conventions}

### Argument Syntax & Precedence

1. **Flag forms:** Both `--flag value` and `--flag=value` are accepted. Boolean flags accept `--flag` or `--flag=true|1|yes`.
2. **Unknown flag rejection:** Passing an unrecognized `--flag` or `-x` flag terminates immediately with exit code `1` to prevent silent misconfiguration in production manifests.
3. **Precedence order:** Explicit CLI flag > `TRAJECTDB_*` environment variable > cloud/Kubernetes fallback (`POD_NAME`, `HOSTNAME`, `AWS_*`, `VAULT_*`) > compiled default.
4. **Fail-closed network security:** `serve`, `reader` and `coordinator` refuse to bind any non-loopback interface (anything other than `127.0.0.1`, `localhost`, or `::1`) unless **both** TLS (`--tls-cert` + `--tls-key`) **and** authentication (`--api-keys-file` / `TRAJECTDB_API_KEYS` or OIDC) are configured. Pass `--allow-insecure-bind` strictly for isolated local development.
5. **Graceful POSIX shutdown:** Server daemons (`serve`, `reader`, `coordinator`) trap `SIGINT` (2) and `SIGTERM` (15), flip `/readyz` and gRPC `Health/Check` to unhealthy/draining, wait `--drain-secs`, close protocol listeners, join worker threads, and flush the memtable, WAL, Merkle-DAG, Eval LSM, and S3 manifests before exiting `0`. (`raft`, `compactor` and `trajectdb pg-mirror` also trap `SIGINT`/`SIGTERM` for their own clean stop, a flush-and-checkpoint shutdown in the case of `pg-mirror`, but do **not** accept `--drain-secs`.)

### Standard Exit Codes

| Exit Code | Meaning | Typical Causes |
| :--- | :--- | :--- |
| `0` | Success | Command completed cleanly, healthcheck returned HTTP `2xx`, validation passed, or daemon received `SIGTERM`/`SIGINT` and drained cleanly. |
| `1` | Error / Failure | Unknown or malformed CLI flag, missing required option, fail-closed TLS/auth violation, SQL syntax or execution error, migration checksum drift (`migrate validate`), backup checksum mismatch (`verify-backup`), corrupted table part (`check-table`), non-`2xx` HTTP response (`healthcheck` / `flush`), or a WAL write or fsync failure under `serve --exit-on-storage-fault`. Local `scrub` prints its report and can still return `0`. |

## Start a node {#serve}

Follow the [quickstart](../getting-started/quickstart.md) for a loopback server. For remote traffic, configure [TLS and authentication](../getting-started/authentication.md). `serve` defaults to a 30 s query deadline, 256 MiB per query and a 64 MiB block cache. The deadline includes parsing and lock waits. A committed write can still return success after the deadline. See [configuration](../reference/configuration.md#embedded) for units and embedded settings. Both `compactor` and `gc` process stateless manifests and run grace-period orphan cleanup on the selected prefixes.

## Reader {#reader}

A reader needs an object store and the writer prefixes to mount: `--object-store-prefixes` or `TRAJECTDB_OBJECT_STORE_PREFIXES` (the flag wins), or `--object-store-prefix` for a single shard. A plain comma-separated list `P0,P1,...` numbers shards by list position. For [Multi-Raft shards](../operations/production-deployment.md#multi-raft-reader-rollout-and-recovery), give each prefix its logical shard ID as `ID=PREFIX,...` and repeat the ID for every replica prefix, as in `--object-store-prefixes 0=pod-0,0=pod-1,1=pod-2,1=pod-3`. If any entry starts with a numeric `ID=`, every entry must use that form and no prefix may repeat. For `X-TrajectDB-Target-Shard: ID` the reader serves the replica whose published Raft checkpoint names that shard, highest applied index first, and returns 404 if it does not mount the ID or no replica has published a checkpoint for it. In either form, a prefix that a Multi-Raft writer has tagged serves only its own group ID. With `multiRaft.enabled`, the Helm chart renders the `ID=PREFIX` form, grouping each `multiRaft.replicasPerShard` consecutive pods under one ID.

See the [reader flag table](../reference/configuration.md#reader). Set `--nvme-cache-dir` to a writable local cache and `--nvme-cache-mb 16384` for a 16 GiB budget. An explicit block cache budget is divided across physical mounts, one per listed prefix. `--manifest-poll-ms` controls polling frequency. Cold reads can lag until a writer flushes and the reader refreshes.

For `serve` and `reader`, choose a durable `--audit-log-path` or retain the default ledger under `--data`. A `reader` with neither option keeps its ledger in a temporary directory. It refuses to start that way when it binds a non-loopback address or has authentication configured, unless `--audit-ephemeral` accepts losing audit history on restart; on loopback without authentication it starts with a warning. `--audit-on-failure` sets what an authenticated HTTP request does when its `auth.success` record cannot be written: `fail-operation` (the default) refuses it with HTTP 503 while the failure is an I/O error the ledger recovers from, or HTTP 500 once the ledger needs an operator, `continue` serves it and counts the failure, and `shutdown` stops the process. The [archival procedure](../operations/enterprise-security.md#siem-log-growth-and-archival) covers retention, checkpoints and verification. The CLI has no automatic audit rotation command.

## Verify compliance {#verify-compliance}

For offline verification, use `trajectdb verify-compliance --bundle evidence.json --public-key attestation_pk.json`. Pass `--bundle -` for standard input. The input may be a raw bundle or the saved HTTP report, up to 16 MiB.

The online command `trajectdb verify-compliance --url http://127.0.0.1:4318 --public-key ./attestation_pk.json` fetches the report and verifies it using a previously trusted public key. For remote use select HTTPS, provide the CA and pass a protected `--api-key-file`. Fetching the key from the same server does not establish its identity independently.

Offline `--bundle` verification does not read the audit ledger. Add `--url` to `--bundle` to also ask that node whether the bundle's recorded audit tip is still entry `audit_entries_count` of its verified ledger (`POST /api/v1/security/compliance-report/verify`, superuser key). `TRAJECTDB_URL` alone does not turn this check on. A signature the node does not accept and a missing audit tip fail with separate errors. With `--json` the node's answer is added as `ledger_check`. That output is a report, not `--bundle` input: verification rejects it as an unexpected unsigned field, so keep the original bundle or saved HTTP report to verify again. See [audit evidence checks](../operations/enterprise-security.md#audit-evidence-checks) for what the answer does and does not show.

The public key verifies the evidence signature. Neither `--fetch-attestation-key` nor offline verification checks a hardware quote. The default report leaves `tee_attestation_verified` false, even when a quote is attached. See [hardware attestation scope](../operations/enterprise-security.md#hardware-attestation) for the Rust library API.

## Query and interactive shell {#query}

`query` accepts a SQL argument or `-f` with a SQL file. `--format` defaults to `table` and also accepts `json`, `tsv` and `csv`. Use `shell` for a session. End SQL with a semicolon and enter each meta-command on a line of its own with an empty input buffer.

| Command | Action |
| --- | --- |
| `:help`, `\\?` | List available commands. |
| `\\dt`, `\\d table_name`, `\\l` | List tables, describe a table or list databases. |
| `:stats` | Display storage statistics. |
| `\\q`, `:q`, `:quit`, `exit`, `quit` | End the session. |

<!-- illustrative -->
```bash
# Offline query against a local data directory
trajectdb query --data ./trajectdb_data "SELECT model, COUNT(*), SUM(cost_usd) FROM spans GROUP BY model"

# Online query against a live server with output formatting or SQL file input
trajectdb query --url http://127.0.0.1:4318 --api-key-file "$API_KEY_FILE" --format json \\
  "SELECT table, count() AS parts, sum(rows) AS rows FROM system.parts GROUP BY table"

trajectdb query --url http://127.0.0.1:4318 --format csv -f reports/daily_cost.sql
```

| Flag | Type | Default | Environment Variable | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--data`, `--data-dir` | Path | `./trajectdb_data` | `TRAJECTDB_DATA_DIR` | Local data directory (offline mode). |
| `--url` | URL | — | `TRAJECTDB_URL` | Live TrajectDB HTTP/HTTPS URL (online mode). |
| `--api-key` | String | — | `TRAJECTDB_API_KEY` | API key sent as `Authorization: Bearer` in `--url` mode. `--api-key-file` reads it from a protected file and keeps it out of process arguments. |
| `--format` | Enum | `table` | — | Output format: `table`, `json`, `tsv`, `csv`. |
| `-f`, `--file` | Path | — | — | Read SQL statements from a file instead of a positional argument. |

`shell` (alias `repl`) opens an interactive SQL/ATQL terminal against a local directory (`--data`) or a live server (`--url`).

<!-- illustrative -->
```bash
# Local embedded REPL
trajectdb shell --data ./trajectdb_data

# Remote server REPL
trajectdb shell --url http://127.0.0.1:4318 --api-key-file "$API_KEY_FILE"
```

## PostgreSQL mirror {#pg-mirror}

[pg-mirror](../guides/postgresql-cdc.md) is part of the 1.12.0 release. A package built before it was added can report the same version, so check `trajectdb pg-mirror --help` on your build for `--heartbeat-interval-secs`, `--max-slot-lag-hard-abort-mb` and `--allow-rebootstrap-on-missing-checkpoint`. Logical heartbeat emission, hard lag abort and missing-checkpoint rebootstrap are off by default.

PostgreSQL 15–17 is the targeted source range. The defaults are `pgoutput` v1 and one snapshot worker. Protocols 2–4 and parallel initial snapshots are optional. Keyless `REPLICA IDENTITY FULL` tables are unsupported. `DROP COLUMN` drops the destination column and records the name as retired in the checkpoint. Adding that name back drops and re-adds the destination column empty.

To [rebuild the mirror](../guides/postgresql-cdc.md#rebuild-with-a-replacement-slot) while preserving the original slot as a fallback, stop the existing consumer and start `pg-mirror` with an unused `--slot NEW_SLOT`, a fresh `--checkpoint` path and a clean destination (new `--data`, `--target-prefix` or `--target-database`), then drop the old slot in PostgreSQL only after verification. When `--slot` exists without a checkpoint, `pg-mirror` fails closed by default; `--allow-rebootstrap-on-missing-checkpoint` (`TRAJECTDB_PG_ALLOW_REBOOTSTRAP_ON_MISSING_CHECKPOINT`) explicitly truncates mirrored destination tables, drops and recreates the existing slot, and runs a fresh snapshot. To rebuild into the same destination without dropping the old slot, keep `--slot OLD_SLOT`, add `--rebootstrap NEW_SLOT` (command line only) and use a fresh `--checkpoint` path (the default path follows `NEW_SLOT`): `pg-mirror` creates the unused slot first, then truncates the resolved mirrored destination tables and runs a fresh snapshot. The old slot stays in PostgreSQL and keeps retaining WAL until you drop it. A `NEW_SLOT` that already exists without a checkpoint fails closed, and `--rebootstrap` cannot be combined with `--allow-rebootstrap-on-missing-checkpoint`. Resume with `--slot NEW_SLOT` and the new checkpoint.

`pg-mirror` accepts a static key ring for encrypted checkpoints. External key providers are unavailable on this command. `--flush-interval-ms` has a 10 ms minimum. `--status-interval-secs` has a one-second minimum.

A full volume or an exhausted disk quota while `pg-mirror` writes a spill file or its checkpoint stops it with exit code `1` and an error naming the file, instead of reconnecting. Under an orchestrator the restart backoff is the retry. See [large transactions](../guides/postgresql-cdc.md#large-transactions).

Use `--metrics-bind` for the separate HTTP monitor serving `/metrics`, `/readyz`, `/health`, `/healthz` and `/status`. The alias `--health-bind` applies only when neither the metrics flag nor its environment setting supplies an address. Keep this listener private.

Choose a separate checkpoint per slot. Checkpoint encryption is optional and periodic remote backups can lag the local checkpoint. Restarting an incomplete late-table backfill truncates that destination. When the destination is shared with another `--table-route-override` source, the restart stops the mirror with an error naming the table instead, and the destination must be rebuilt. Exceeding a [transaction limit](../reference/limits.md) with no remaining spill capacity stops the mirror, and the slot continues to retain WAL. A snapshot or late-table backfill row over the [COPY row limit](../reference/limits.md) also stops the mirror with an error naming the table. The limit is 64 MiB of COPY wire text by default. With a local `--data` sink, `--max-copy-row-mb` raises it to at most 128 MiB; with `--target-url` the HTTP sink's 64 MiB request limit applies and larger values are refused. A limit above 64 MiB needs `--snapshot-parallelism 1`: a snapshot worker holds its current row about six times in memory while it decodes and stores it, so plan for about six times the limit per worker. The local sink writes a large row on its own, and that write holds at most 128 MiB after JSON encoding, which can double text full of quotes or backslashes, so the encoded size is the effective ceiling. Hex-encoded `bytea` takes about two wire bytes per stored byte, and changes streamed from the WAL keep the 64 MiB message limit. After such a stop the mirror writes a halt marker, the checkpoint path with `.halt` appended (also copied to the object store when one is set), and later starts refuse until a run with `--clear-halt`, so a supervisor restart does not truncate the destinations and copy them again. A stop during the initial copy also drops the slot so it does not retain WAL. Without an object store the partly copied destinations are truncated first; with one, the slot is dropped only after the marker is stored there. A stop during a late-table backfill keeps the slot, which retains WAL until the mirror resumes. The stopped mirror serves no `/status`, so check the WAL a kept slot retains in PostgreSQL, for example `SELECT slot_name, pg_size_pretty(pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn)) FROM pg_replication_slots`. Fix or delete the row, leave the table out of `--tables` or raise the limit, then pass `--clear-halt` once and keep it out of supervisor arguments. Check lag, resolve the error and verify destination data before switching readers.

`pg-mirror` streams PostgreSQL OLTP tables into TrajectDB `ReplacingMergeTree` `.ctseg` tables using a built-in Rust PostgreSQL v3.0 wire & `pgoutput` logical replication client (TLS via `rustls`/`ring` in the default `full` binary) — keeping PostgreSQL as OLTP source of truth while eliminating standalone PeerDB, Debezium, Temporal, or Kafka Connect containers.

**Production durability guarantees:**

- **Atomic Point-in-Time Snapshot + Zero-Gap WAL Handoff:** Creates the logical replication slot with `EXPORT_SNAPSHOT`, copies tables inside a `REPEATABLE READ READ ONLY` transaction pinned via `SET TRANSACTION SNAPSHOT` (serially by default; `--snapshot-parallelism` adds CTID-range workers pinned to the same snapshot), and resumes `START_REPLICATION` from the exact `consistent_point` LSN. If a process crashes mid-snapshot (the checkpoint records an incomplete snapshot), restart drops the stale slot, truncates partially snapshotted targets, and re-snapshots under one fresh `EXPORT_SNAPSHOT`.
- **Two-Phase Flush-Before-ACK:** Never sends `StandbyStatusUpdate(flush_lsn)` to PostgreSQL until rows are durably acknowledged by TrajectDB AND the atomic `0600` `PGCD01` checkpoint (optionally encrypted at rest when `--kms-key-file` / `--kms-key-env` is set) has fsynced. With `--object-store`, a throttled remote copy of the checkpoint is written after the local fsync and can lag it. Intra-transaction duplicate PK ops are coalesced per segment and stamped with unshifted `commit_end_lsn` (valid up to `8.0` Exabytes of WAL).
- **TOAST, PK Changes, Schema Evolution & Security:** Hydrates `'u'` unchanged TOAST columns (including same-TX and PK-changing updates, failing closed instead of clobbering to `NULL`), emits tombstones on PK mutation, propagates `ADD COLUMN`, `DROP COLUMN` and non-key `RENAME COLUMN` live, preserves `NUMERIC` losslessly as exact decimal strings, enforces `SCRAM-SHA-256` server-signature verification, TLS 1.2+ STARTTLS, SSRF checks, and exposes `/metrics`, `/readyz`, `/health`, `/healthz`, and `/status` on `--metrics-bind`.

**Supported vs. unsupported matrix and operational caveats:**

- **Primary Keys & Replica Identity:** Requires a `PRIMARY KEY` or unique `REPLICA IDENTITY USING INDEX` on every mirrored table. An explicit replica identity index sets the mirror key when a table also has a primary key. Keyless tables, `REPLICA IDENTITY FULL` without a PK, and TOASTed primary-key columns are **unsupported**.
- **Schema Evolution:** Online `ADD COLUMN`, `DROP COLUMN` and non-key `RENAME COLUMN` are applied automatically. `ADD COLUMN` does not backfill historical `DEFAULT` values. `DROP COLUMN` drops the destination column and retires the name in the checkpoint; adding a retired name back, or a back-to-back drop and re-add of the same name, re-creates the destination column empty. `varchar` to `text` or to a longer `varchar` is recorded without touching the destination. Any other type or type-modifier change that keeps the destination type, such as `int4` to `int8` or a `numeric` precision or scale change, truncates the destination table and copies it again from a fresh snapshot; on a destination shared through `--table-route-override` it stops the mirror instead. A changed key or a change to a different destination type stops replication, as do the other cases in [Limits](../guides/postgresql-cdc.md#limits). `DROP TABLE`, `RENAME TABLE` and primary-key DDL changes are **not** automated and require manual migration or a [rebuild](../guides/postgresql-cdc.md#rebuild-with-a-replacement-slot). Tables added to the publication later are [backfilled automatically](../guides/postgresql-cdc.md#late-tables).
- **Logical Replication Protocol:** Uses `pgoutput` v1 by default. `--pgoutput-proto-version` selects 2–4, and `--pgoutput-streaming` (v2+) and `--pgoutput-two-phase` (v3+) are optional. Uncommitted transactions are buffered in memory and spill to disk above `--tx-spill-threshold-mb`, up to `--max-tx-spill-mb`. With spill disabled (`--tx-spill-threshold-mb 0`), `--max-tx-buffer-mb` / `--max-tx-buffer-ops` are hard caps.
- **Initial Snapshot:** Initial `COPY ... TO STDOUT` runs serially over a single PostgreSQL connection inside one `REPEATABLE READ` snapshot transaction unless `--snapshot-parallelism` is raised — monitor PostgreSQL `xmin` horizon and WAL retention when bootstrapping large tables.
- **Exact PostgreSQL → TrajectDB Type Mapping:**
  - `BOOL` → `Bool`
  - `INT2` / `INT4` / `INT8` / `OID` → `Int64`
  - `FLOAT4` / `FLOAT8` → `Float64`
  - `NUMERIC`, `UUID`, `DATE` / `TIMESTAMP` / `TIMESTAMPTZ`, `JSON` / `JSONB`, `BYTEA`, text/enums/domains, and PostgreSQL arrays → `String` (wrapped in `Nullable(...)` when nullable). **Note:** PostgreSQL arrays are stored verbatim as raw PostgreSQL `{...}` array literals, **not** converted to JSON arrays.
- **PostgreSQL TLS & Auth Caveats:** `require`, `verify-ca`, and `verify-full` (and `prefer` when it upgrades to TLS) all enforce strict WebPKI CA + hostname verification (`verify-full`) via `rustls`; pass `--pg-ca-cert` for AWS RDS, GCP Cloud SQL, or self-signed CAs. PostgreSQL client-cert mTLS is **not** supported.
- **Reserved Table Names & Identifiers:** Built-in TrajectDB table names (`spans`, `traces`, `scores`, `annotations`, `users`, `conversations`, `experiments`, `attribute_catalog`, `observations`, `tracer_observation_span`, among others) require `--target-prefix` (e.g., `--target-prefix pg_`). Identifiers must match ASCII `[a-zA-Z_][a-zA-Z0-9_]{0,62}` (slot names `[a-z0-9_]{1,63}`).
- **KMS Scope:** Static KMS keyrings (`--kms-key-file` / `--kms-key-env`) are optional and off by default; external Vault/AWS/GCP KMS providers are not yet wired into `pg-mirror`.
- **Partitioned Tables:** Require a PostgreSQL 13+ publication created `WITH (publish_via_partition_root = true)`. Pre-create it, or pass `--publish-via-partition-root` with `--auto-create-publication`.
- **`--verify-parity` Scope:** Non-atomic, row-count-only point-in-time check; best run on quiesced or low-churn tables.

## Local and remote maintenance {#maintenance}

Use `--data-dir` for a stopped local directory and `--url` for a remote server where supported. Online `backup --url` requires authentication and an admin key. Pass a fresh name such as `--out snap-01`. The default location is `<data_dir>/backups/snap-01` on the server. A server configured with `--copy-allowed-dir` resolves the name under that directory instead. Use the reported `backup_dir` when verifying on the server. Offline `backup --data-dir` accepts a local destination path. Follow [backup and restore](../operations/backup-restore-pitr.md) before changing live data. See [schema migrations](../operations/schema-migrations.md) for the migration sequence.

The local `scrub` command checks local files only. For stateless objects, use online `VERIFY INTEGRITY` or the node's admin scrub endpoint. Set `--scrub-interval-secs 0` to disable background checks.

For an encrypted remote catalog, supply `gc` with the matching `--kms-key-file` or `--kms-key-env`. The [catalog reader](https://github.com/future-agi/trajectdb/blob/main/src/storage/compactor.rs) needs those keys to read `CATV3` roots before pruning `CATL3` leaves. Keep a verified backup and review [maintenance](../operations/maintenance-and-compaction.md) before running garbage collection.

### `trajectdb migrate {plan | up | status | validate}`

Manages deterministic, BLAKE3-checksummed SQL schema migrations from a directory of `.sql` files (fully compatible with existing ClickHouse migration directories). Works in **offline mode** (`--data-dir`) or **online mode** (`--url` against a running node or coordinator). See [Schema Migrations](../operations/schema-migrations.md) for full lifecycle rules.

<!-- illustrative -->
```bash
trajectdb migrate <plan|up|status|validate> \\
  --dir <migrations_dir> \\
  [--url <http-url> | --data-dir <dir>] \\
  [--api-key <key>]
```

| Subcommand | Behavior | Exit Code on Issue |
| :--- | :--- | :--- |
| `migrate plan` | Discovers `.sql` files in `--dir`, compares against applied `schema_migrations.json` / `system.migrations`, verifies checksums of applied migrations, and prints pending files without executing DDL. | `1` on checksum drift, a missing applied file, shard or replica histories that differ, a replica whose history cannot be read, or an unreadable directory. |
| `migrate up` | Verifies existing applied checksums, splits each pending `.sql` file into statements, executes them in deterministic lexical order, records each migration's BLAKE3 checksum + timestamp, and syncs to Stateless S3 if enabled. Through a coordinator, waits until every shard and replica records each migration before sending the next. Idempotent when re-run. | `1` on checksum drift, a missing applied file, any failed DDL statement, or a replica that has not recorded the migration. |
| `migrate status` | Displays a formatted table of every migration (version/stem, status `APPLIED` / `PENDING` / `DRIFTED` / `MISSING` / `PARTIAL`, statement count, execution time, BLAKE3 checksum prefix). `--json` also reports applied timestamps and the `missing_on` / `drifted_on` replica maps. | `1` on connection/storage error, including a replica whose history cannot be read. |
| `migrate validate` | Verifies that every previously applied migration still exists in `--dir` with an identical BLAKE3 checksum. Ideal as a CI/CD deployment gate. | `1` immediately if any applied migration file was modified or removed, or the cluster histories differ. |

| Flag | Type | Default | Environment Variable | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--dir` | Path | Required | — | Directory containing ordered `.sql` migration files (e.g., `001_init.sql`, `002_spans.sql`). |
| `--url` | URL | — | `TRAJECTDB_URL` | Online target TrajectDB HTTP/HTTPS base URL (mutually exclusive with `--data-dir`). |
| `--data-dir`, `--data` | Path | `./trajectdb_data` | `TRAJECTDB_DATA_DIR` | Offline local data directory (used when `--url` is omitted). |
| `--api-key` | String | — | `TRAJECTDB_API_KEY` | Admin API key for online `--url` execution. `--api-key-file` reads it from a protected file instead. |

### `trajectdb backup`, `verify-backup`, and `restore`

Unified atomic BLAKE3 backup and restore covering `spans` (`.tseg`, `.tidx`, `.tdv`, WAL), Merkle-DAG `chunks/`, HNSW `.thnsw`, `eval_lsm`, RBAC/KMS `envelopes.json`, `custom_tables/*/*.ctseg`, `mv_catalog.json`, `mv_states/`, `dictionaries/`, `builtin_schema_extensions.json`, `schema_migrations.json`, and `databases.json`. See [Backup, Restore & PITR](../operations/backup-restore-pitr.md).

<!-- illustrative -->
```bash
# Create an atomic BLAKE3-checksummed backup (offline, or on a live server under <data_dir>/backups/)
trajectdb backup --data-dir /var/lib/trajectdb --out /backups/snap-2026-06-01
trajectdb backup --url https://db.internal:4318 --out snap-2026-06-01 --api-key-file "$ADMIN_KEY_FILE"

# Recursively verify every file's BLAKE3 hash against the backup manifest
trajectdb verify-backup --backup /backups/snap-2026-06-01

# Verify then atomically restore into a clean (or existing) target data directory
trajectdb restore --backup /backups/snap-2026-06-01 --data-dir /var/lib/trajectdb-restored
```

| Subcommand | Required Flags | Optional Flags | Notes |
| :--- | :--- | :--- | :--- |
| `backup` | `--out <dst>` and (`--data-dir <src>` or `--url <http-url>`) | `--api-key <key>`, `--api-key-file <path>` | Flushes memtables, custom tables, and MV states before snapshotting and writing the BLAKE3 manifest. With `--url`, `--out` must be a plain name; the server writes it under `<data_dir>/backups/` (or its `--copy-allowed-dir`). |
| `verify-backup` | `--backup <dir>` | — | Re-hashes every file listed in the manifest and fails with exit code `1` on any missing, resized, or bit-flipped file. |
| `restore` | `--backup <src> --data-dir <dst>` | — | Performs full pre-mutation BLAKE3 verification before modifying `<dst>` (a stopped data directory), writes atomically, and removes stale files/directories from `<dst>`. |
| `restore --discard-legacy` | `--data-dir <dir> --discard-legacy <legacy-dir>` | — | Removes one `.trajectdb_restore_old_<pid>_<ns>` or `.trajectdb_restore_staging_<pid>_<ns>` directory left next to `<dir>` by an older release's restore. Refuses another name, a symbolic link, `<dir>` itself, a directory that contains `<dir>` after symbolic links are resolved, a directory in another parent, a missing `<dir>`, and a directory whose lock is held (on Unix a `flock`; on Windows, its `.trajectdb.lock` open in another process). Startup, `restore` and `doctor` list these directories with this command. |

### `trajectdb doctor`

Runs a comprehensive diagnostic health check against a live server (`GET /api/v1/admin/doctor`) or a local data directory (`--data-dir`), reporting binary version, storage stats, table & part counts, `CHECK TABLE` pass/fail across `spans` and every custom table, applied migration count, auth/KMS configuration status, and disk usage. Exits `1` if any integrity check fails.

<!-- illustrative -->
```bash
trajectdb doctor --url https://db.internal:4318 --api-key-file "$ADMIN_KEY_FILE"
trajectdb doctor --data-dir /var/lib/trajectdb
```

### `trajectdb compact`, `check-table`, `scrub`, `stats`, and `ingest`

| Command | Usage | Description |
| :--- | :--- | :--- |
| `compact` | `trajectdb compact [--data DIR] [--table NAME] [--tenant-partition] [--target-rows N] [--workers W]` or `trajectdb compact --url URL [--table NAME] [--api-key KEY]` | Flushes memtables and compacts local `.tseg`/`.ctseg` segments and eval `.tsst` files (`OPTIMIZE TABLE`). Pass `--tenant-partition` (with optional `--target-rows` / `--workers`) for tenant-pure segment packing with 8,192-row `GranuleMark` pruning, or `--table scores` to upgrade L1 score SSTs to `0xB4 SCOL` columnar layout. |
| `check-table` | `trajectdb check-table --url URL --table NAME [--api-key KEY]` or `trajectdb check-table --data-dir DIR --table NAME` | Runs `CHECK TABLE <name>` to validate CRC32C/BLAKE3 checksums on every part and exits non-zero if any part fails. |
| `scrub` (alias `verify`) | `trajectdb scrub [--data DIR]` | Opens the local directory and executes a deep CRC32C + BLAKE3 bit-rot integrity scrub (`VERIFY INTEGRITY`). |
| `stats` | `trajectdb stats [--data DIR]` | Prints storage footprint, row counts, Merkle-DAG deduplication ratio, and index stats. |
| `ingest` | `trajectdb ingest [--data DIR] --file PATH` | Bulk-ingests an OTLP JSON export (auto-detected via `resourceSpans`) or newline-delimited JSONL spans file into a local directory and flushes. |

## Shutdown and Kubernetes probes {#shutdown}

On Unix, `SIGINT` and `SIGTERM` start shutdown. [`serve`](https://github.com/future-agi/trajectdb/blob/main/src/bin/trajectdb.rs) starts draining enabled listeners, waits `--drain-secs` and stops listeners and background work before the final database flush. During drain, `/readyz` reports 503 and gRPC health reports that the service is unavailable. Allow additional time for WAL, content, evaluation and configured object-store I/O.

`reader` and `coordinator` also drain before stopping their listeners. `raft`, `compactor` and `pg-mirror` have their own stop procedures and do not accept `--drain-secs`.

The [shard chart](https://github.com/future-agi/trajectdb/blob/main/deploy/helm/trajectdb/templates/shards.yaml) probes `/readyz` and `/healthz` on the health listener. Its `preStop` hook calls `flush` on the storage listener. For a manual equivalent, supply the shard’s HTTPS base URL, CA, client certificate and key paths, and a protected admin key file.

<!-- illustrative -->
```bash
trajectdb flush --url "$SHARD_URL/api/v1/admin/flush" --ca-cert "$CA_FILE" \\
  --client-cert "$CLIENT_CERT" --client-key "$CLIENT_KEY" \\
  --api-key-file "$ADMIN_KEY_FILE" --timeout-secs 45
```

A flush does not replace an off-node backup. See [production deployment](../operations/production-deployment.md) and the [security model](../operations/security-model.md).

### `trajectdb healthcheck` & `trajectdb flush`

Purpose-built standalone-binary HTTP/HTTPS/mTLS utilities designed for minimal container images where `curl`, `wget`, and `bash` are absent.

| Command | Flags | Defaults | Environment Variables |
| :--- | :--- | :--- | :--- |
| `healthcheck` | `--url`, `--ca-cert`, `--client-cert`, `--client-key`, `--timeout-secs` | `--url http://127.0.0.1:8081/healthz`, `--timeout-secs 3` | `TRAJECTDB_HEALTH_URL` |
| `flush` | `--url`, `--ca-cert`, `--client-cert`, `--client-key`, `--api-key-file`, `--timeout-secs` | `--url http://127.0.0.1:4318/api/v1/admin/flush`, `--timeout-secs 30` | `TRAJECTDB_FLUSH_URL`, `TRAJECTDB_API_KEYS_FILE`, `TRAJECTDB_API_KEY` |

> When `--api-key-file` is passed to `flush`, TrajectDB automatically selects the first `admin`/`superuser`/`root` key (or falls back to the first key in the file) and sends it as `Authorization: Bearer <key>`.

## `trajectdb quickstart`, `demo`, and `bench` {#local-evaluation}

- **`trajectdb quickstart [--data DIR] [--bind ADDR] [--pg-bind ADDR] [--no-seed]`**: Loopback-only 1-command local server (defaults: `./trajectdb_quickstart`, `127.0.0.1:4318`, `127.0.0.1:5432`) that seeds an empty database with realistic multi-turn LLM/MCP traces, 35+ typed shredded attributes, eval scores, and a cognitive memory, then serves the Web Console (`/ui`), OTLP, ClickHouse HTTP, MCP, and PGwire. Respects `TRAJECTDB_NO_SEED=1`.
- **`trajectdb demo [--data DIR] [--allow-existing]`**: Seeds 40 multi-turn coding agent traces across two experiments, RL signals, policy lineage, bi-temporal cognitive memories, robotics frames, and plan graphs into an empty directory (pass `--allow-existing` for a non-empty one), then runs and prints 14 analytical, ATQL, statistical diff, cache analysis, DPO mining, and integrity queries.
- **`trajectdb bench [--traces N] [--turns M]`**: Runs an ephemeral benchmark (defaults: `--traces 200`, `--turns 20`) measuring hot-path WAL+DAG ingest throughput, Merkle-DAG deduplication ratio, Eval LSM upsert speed, vectorized SQL GROUP BY, 2,000-attribute shredded columnar query speed, BM25 + HNSW search, BLAKE3 scrub, and cold reopen recovery.

## Native Edge ownership {#edge}

Native persistent opens, including encrypted opens, reserve both the snapshot and WAL
until the handle closes. A competing persistent open from the CLI or an SDK fails
immediately with `already open`. When a WAL exists, even `stats`, `query`,
`sync-manifest` and `export-ndjson` open the database for recovery. Close the owner
first. Flushing or checkpointing does not release ownership. A Rust clone is detached
from the file. After its original owner writes or checkpoints, the stale clone
rejects writes and checkpoints.

The OS releases the locks on process exit, including after a crash. The empty
`.tedge.lock` and `.tedge.wal.lock` files remain. A standalone snapshot save,
including creation or ingestion without a WAL, also leaves a `<destination>.lock`
file after the write lock is released. These files are reused. Their presence does
not mean the database is open. Do not delete them while a handle or save is active.
Persistent opens and standalone saves fail if the filesystem does not support the
required exclusive locks.

Build the edge CLI and libraries for local storage, encrypted snapshots and peer sync.

### Persistent Edge capacity and capture {#persistent-edge-capacity-and-capture}

An Edge file has a **256 MiB uncompressed snapshot limit** and **32 MiB WAL record limit** (up to 256 MiB plus 1 KiB WAL size). Telemetry writes check capacity before appending, so a write may return `edge store full` before the file reaches its nominal limit. Existing records stay in place. Export and rotate to a fresh path when the store fills. Checkpointing frees WAL space while retaining snapshot records.

Applying a peer sync page writes one WAL record for each Merkle node it adds, including nodes whose spans arrive on a later page, so a later turn that extends a synced conversation still replays after a crash. Readers from before this record type refuse such a WAL instead of skipping it. Before downgrading, open the file with the current binary and run a checkpoint.

The native C and C++ open calls use a 4 MiB initial checkpoint interval when the threshold argument is zero. With automatic checkpoints enabled, the interval grows to at least one quarter of the estimated snapshot size once the estimate reaches 4 MiB. A zero interval set later via `configure_wal` disables automatic checkpoints. Use `wal_sync` or flush the WAL to request disk sync. Acknowledgment with buffered writes alone does not guarantee power-loss durability.

## Production CLI Recipes {#recipes}

### 1. Hardened Single-Node Production Server (All Protocols + TLS + RBAC + S3)

<!-- illustrative -->
```bash
export AWS_ACCESS_KEY_ID="..."
export AWS_SECRET_ACCESS_KEY="..."

trajectdb serve \\
  --data /var/lib/trajectdb \\
  --node-id trajectdb-prod-0 \\
  --bind 0.0.0.0:4318 \\
  --health-bind 0.0.0.0:8081 \\
  --clickhouse-tcp-port 9440 \\
  --pg-bind 0.0.0.0:5432 \\
  --grpc-bind 0.0.0.0:4317 \\
  --workers 32 \\
  --tls-cert /etc/trajectdb/tls/server.crt \\
  --tls-key /etc/trajectdb/tls/server.key \\
  --api-keys-file /etc/trajectdb/secrets/api_keys.txt \\
  --audit-log-path /var/log/trajectdb/audit.jsonl \\
  --object-store s3://my-org-telemetry/prod \\
  --s3-region us-east-1 \\
  --block-cache-mb 4096 \\
  --max-query-ms 30000 \\
  --max-query-memory-mb 2048 \\
  --rate-limit-rps 5000 \\
  --drain-secs 15
```

### 2. Stateless S3 Node (No Persistent Volume) + Separate Compactor

<!-- illustrative -->
```bash
# Stateless ingest/query pod (pods on one prefix share one manifest; see below)
trajectdb serve \\
  --bind 0.0.0.0:4318 \\
  --health-bind 0.0.0.0:8081 \\
  --clickhouse-tcp-port 9440 \\
  --tls-cert /etc/tls/tls.crt --tls-key /etc/tls/tls.key \\
  --api-keys-file /etc/secrets/api_keys.txt \\
  --stateless-s3 \\
  --stateless-s3-durability sync \\
  --stateless-s3-snapshot-every 64 \\
  --object-store s3://my-org-telemetry/stateless-prod

# Background stateless compactor worker
trajectdb compactor \\
  --object-store s3://my-org-telemetry/stateless-prod \\
  --interval-secs 30 \\
  --gc-grace-secs 3600 \\
  --keep-manifests 32 \\
  --health-bind 0.0.0.0:8081
```

The stateless pod still uses local scratch space for its temporary WAL and evaluation store. See [durability](../architecture/durability.md).

Adding pods on one prefix adds query capacity, not commit throughput. Every commit on a prefix creates the next manifest version, and only one writer can create each version. Sync writers in one pod share a commit, but pods on the same prefix race for each version. A writer that loses retries up to `--stateless-s3-max-cas-retries` attempts (32 by default), then the request fails with a storage error. For write-heavy loads, batch spans, use `--stateless-s3-durability async`, or give writers separate prefixes. See section 4.7 of [troubleshooting](../operations/troubleshooting.md).

### 3. CI/CD Schema Migration & Disaster Recovery Pipeline

<!-- illustrative -->
```bash
# 1. Fail CI if an already-applied migration file was mutated
trajectdb migrate validate --dir ./migrations --url https://db.internal:4318 --api-key-file "$ADMIN_KEY_FILE"

# 2. Preview pending DDL changes
trajectdb migrate plan --dir ./migrations --url https://db.internal:4318 --api-key-file "$ADMIN_KEY_FILE"

# 3. Apply pending migrations idempotently
trajectdb migrate up --dir ./migrations --url https://db.internal:4318 --api-key-file "$ADMIN_KEY_FILE"

# 4. Take an atomic BLAKE3 snapshot on the server, verify it there, and run doctor diagnostics
trajectdb backup --url https://db.internal:4318 --out pre-release --api-key-file "$ADMIN_KEY_FILE"
trajectdb verify-backup --backup /var/lib/trajectdb/backups/pre-release  # on the server, using the printed backup_dir
trajectdb doctor --url https://db.internal:4318 --api-key-file "$ADMIN_KEY_FILE"
```

### 4. Kubernetes Distroless Probes & `preStop` Hook

<!-- illustrative -->
```yaml
livenessProbe:
  exec:
    command: ["trajectdb", "healthcheck", "--url", "http://127.0.0.1:8081/healthz"]
readinessProbe:
  exec:
    command: ["trajectdb", "healthcheck", "--url", "http://127.0.0.1:8081/readyz"]
lifecycle:
  preStop:
    exec:
      command:
        - trajectdb
        - flush
        - --url
        - https://127.0.0.1:4318/api/v1/admin/flush
        - --ca-cert
        - /etc/tls/ca.crt
        - --api-key-file
        - /etc/secrets/api_keys.txt
```

### 5. Compliance Verification & Geo/Spill CLI Flags

<!-- illustrative -->
```bash
# Run offline verification of a Post-Quantum signed ComplianceEvidenceBundle (11-engine POST + ML-DSA-65 + Ed25519)
trajectdb verify-compliance --bundle ./compliance_bundle.json --public-key ./attestation_pk.json

# Start a shard with startup fail-closed 11-engine Crypto POST and regional geo-residency identity
trajectdb serve --data ./data --region-id eu-west-1 --run-crypto-post

# Start a loopback coordinator with a bounded spill budget (KMS-encrypted when a keyring is set) and cost-based broadcast join threshold
trajectdb coordinator --bind 127.0.0.1:4318 --shards http://shard0:4318,http://shard1:4318 \\
  --coordinator-memory-limit-mb 256 --broadcast-join-threshold-mb 32
```

### 6. TrajectDB Edge CLI (`trajectdb-edge`, Zero Dependencies, `.tedge.wal` & Merkle Sync)

Build the ultra-compact edge binary (Browser WASM, plus native CLI & Swift 6 / Android JNI / C++20 / ROS 2 SDKs) for mobile, Raspberry Pi, robotics, and local-AI apps with crash-safe `.tedge.wal` micro-WAL durability (`EDGE_VERSION=2`), XChaCha20-Poly1305 encryption, and bidirectional BLAKE3 Prolly-Tree delta sync (`POST /api/v1/edge/sync`):

<!-- illustrative -->
```bash
# Build minimal zero-dependency CLI + C-ABI / WASM libraries (or use scripts/build_edge_targets.sh)
cargo build --locked --profile edge --no-default-features --features edge --lib --bin trajectdb-edge
rustup target add wasm32-unknown-unknown
cargo build --locked --profile edge --target wasm32-unknown-unknown --no-default-features --features edge --lib
mkdir -p "$HOME/.local/bin"
install -m 0755 "${CARGO_TARGET_DIR:-target}/edge/trajectdb-edge" "$HOME/.local/bin/trajectdb-edge"
export PATH="$HOME/.local/bin:$PATH"

# Edge CLI subcommands (atomic `.tedge` snapshots + append-only `.tedge.wal` micro-WAL)
trajectdb-edge open --wal ./agent.tedge
# ./spans.ndjson is your own span NDJSON: one span object per line with model and latency_ms
trajectdb-edge ingest-ndjson --wal ./agent.tedge ./spans.ndjson
trajectdb-edge checkpoint ./agent.tedge
trajectdb-edge query ./agent.tedge "SELECT model, COUNT(*), AVG(latency_ms) FROM spans GROUP BY model"
trajectdb-edge sync-manifest ./agent.tedge
trajectdb-edge export-ndjson ./agent.tedge ./sync_spans.ndjson
trajectdb-edge stats ./agent.tedge
trajectdb-edge benchmark 50 1000 128
```

## Limits

| Exit status | Interpretation |
| --- | --- |
| `0` | The command returned successfully. For probes and flush requests the HTTP response was in the success range. |
| `1` | The command returned an error, for example an unknown flag, a refused bind, a failed SQL query, migration drift during validation, a backup verification failure or a non-success probe response. |

Inspect the output as well. In particular, local `scrub` can print an unhealthy report and return zero. `check-table` reports an error if its checked parts fail. Positional archive commands require two paths.

See also the [HTTP API](http-rest-api.md), [ClickHouse TCP](clickhouse-native-tcp.md) and [PGwire and Flight SQL](pgwire-and-flight-sql.md) references.

## Not supported

Offline evidence verification requires a trusted public key. The `reader` command does not accept writes.""")
    config.append("""
## Engine environment settings {#engine-environment}

| Variable | Effect when set |
| --- | --- |
| `TRAJECTDB_SPILL_MEMORY_MB` | Positive MiB threshold for supported spill paths. [`effective_spill_threshold_bytes`](https://github.com/future-agi/trajectdb/blob/main/src/query/executor.rs) prefers an explicit threshold, then this variable, then half the active query budget with a 16 KiB floor. |
| `TRAJECTDB_DISABLE_HEDGE` | Use `1` to disable speculative range requests. |
| `TRAJECTDB_HEDGE_MIN_MS`, `TRAJECTDB_HEDGE_MAX_MS` | [`HedgeConfig::from_env`](https://github.com/future-agi/trajectdb/blob/main/src/storage/object_store.rs) defaults to 180 and 1,500 ms. The minimum is at least 1 ms and the maximum cannot fall below it. |
| `TRAJECTDB_HEDGE_MAX_RATIO_PCT` | Default 15 percent concurrent hedge budget, capped at 100 percent. |
| `TRAJECTDB_DISABLE_IO_URING` | Set to `1` to disable [Linux io_uring](https://github.com/future-agi/trajectdb/blob/main/src/storage/io_uring_io.rs). |
| `TRAJECTDB_RAFT_PRESERVE_DOWNGRADE` | Set to `1` or `true` on every shard node to keep Multi-Raft leaders from activating [replicated-entry features](../operations/upgrades.md#replicated-entry-features) or adopting higher [Multi-Raft apply levels](../operations/upgrades.md#order), so shard groups stay at apply level 1 and keep writing entries that the previous release applies the same way, and to keep legacy plaintext or fresh empty Multi-Raft shard directories without `raft_tde.marker` or `raft_tde_migrating.marker` running with plaintext Raft state files (`raft_log.bin`, `raft_snapshot.bin`, snapshot stream chunks, `owned_traces.state`, and `owned_keys.state`) even when `--kms-key-file` is set, until the setting is removed and the node restarts. Also keeps custom-table flushes, compactions, and publishes in canonical `v1.12.0`-compatible V1 encoding without Compact V2 dictionary blocks, `INT64_BP128` pow10 scale flags, tiled string `0x08` flags, or `CTS1` directory trailers. It does not undo an activation, an adoption, or an already started or completed Raft encryption migration. |

## Other environment inputs {#environment}

`TRAJECTDB_API_KEYS` appends server key entries. `TRAJECTDB_API_KEY` supplies a client key on supported commands. The names below also occur in the CLI implementation, including shared helpers and provider-specific lookups. Their presence alone does not enable a provider.
""")
    for key in sorted(set(re.findall(r'env::var\("([A-Z][A-Z0-9_]+)"', source("bin/trajectdb").split("#[cfg(test)]\nmod tests")[0]))):
        config.append(f"- `{key}`")
    return "\n".join(cli), "\n".join(config)

# File, Rust constant or field, human label, unit, consequence at the limit.
LIMITS = [
    ("storage/columnar_seg", "ROW_GROUP_ROWS", "Span row group", "rows", "Start a new group when the row or raw-byte threshold is reached."),
    ("storage/columnar_seg", "ROW_GROUP_MAX_RAW_BYTES", "Row group raw data", "MiB", "An oversized row can occupy its own group."),
    ("storage/columnar_seg", "GRANULE_ROWS", "Sparse mark stride", "rows", "Each mark summarizes a granule."),
    ("storage/attr_store", "TAIL_BUCKETS_V2", "Attribute overflow", "buckets", "Additional paths share hashed buckets."),
    ("storage/stateless_ingest", "DEFAULT_MAX_RETRY_BYTES", "Stateless retry budget", "MiB", "Backpressure can reject writes when the buffer fills."),
    ("storage/stateless_ingest", "flush_interval_ms", "Stateless async flush interval", "ms", "Trigger a flush of buffered spans. Outages can delay publication."),
    ("engine", "MAX_SECONDARY_FIELD_BYTES", "In-memory index text per field", "KiB", "Index a bounded text prefix."),
    ("engine", "MAX_SECONDARY_TEXT_BYTES_PER_SPAN", "In-memory index text per span", "KiB", "Limit text passed to the hot indexes."),
    ("storage/attr_store", "MAX_ATTR_KEYS_PER_SPAN", "Flattened keys per span", "keys", "Further keys are omitted from the shredded index."),
    ("storage/attr_store", "DEFAULT_MAX_DYNAMIC_PATHS", "Dynamic paths", "paths", "Additional paths go to overflow storage."),
    ("storage/attr_store", "MAX_ATTR_NESTING_DEPTH", "Object nesting", "levels", "A deeper object is stored as a canonical string."),
    ("server/http", "MAX_BODY_BYTES", "HTTP body on wire", "MiB", "Oversized request rejected."),
    ("server/http", "MAX_DECOMPRESSED_HTTP_BODY_BYTES", "HTTP decoded body", "MiB", "Decompression stops at the limit."),
    ("server/routes", "MAX_INGEST_BATCH_SPANS", "JSON ingest request", "spans", "Split the batch before retry."),
    ("ingest/otlp", "MAX_OTLP_SPANS_PER_REQUEST", "OTLP decoder", "spans", "The decoder rejects an oversized request."),
    ("server/routes", "MAX_HTTP_BLOB_DECODED_BYTES", "HTTP blob upload", "MiB", "Decoded upload rejected."),
    ("server/routes", "MAX_HTTP_IMAGE_PIXELS", "HTTP image", "pixels", "Resize before upload."),
    ("server/grpc", "MAX_GRPC_MSG_BYTES", "gRPC message", "MiB", "Message rejected."),
    ("server/grpc", "MAX_GRPC_DECOMPRESSED_BYTES", "gRPC decoded data", "MiB", "Reduce the uncompressed batch."),
    ("server/grpc", "MAX_FLIGHT_RESULT_ROWS", "Flight result", "rows", "Limit or partition the query."),
    ("server/grpc", "MAX_FLIGHT_MESSAGE_BYTES", "Flight response", "MiB", "Select fewer columns or rows."),
    ("server/grpc", "MAX_FLIGHT_INGEST_ROWS", "Flight DoPut", "rows", "Split input batches."),
    ("server/grpc", "MAX_FLIGHT_INGEST_BYTES", "Flight DoPut", "MiB", "Reduce the batch size."),
    ("engine", "max_entries", "Idempotency-Key cache", "entries", "Old entries can be evicted during subsequent checks."),
    ("engine", "ttl", "Completed response retention", "s", "A later retry can execute again. Restart clears the cache."),
    ("engine", "MAX_INMEM_FULLTEXT_DOCS", "Hot full-text index", "documents", "An incomplete index can require a scan."),
    ("engine", "MAX_AUTO_SKETCH_HNSW_NODES", "Automatic sketch index", "nodes", "Automatic indexing stops. Explicit vectors have separate behavior."),
    ("engine", "MAX_EXPLICIT_PARTITION_DIMS", "Explicit HNSW dimension partitions", "dimensions", "Distinct non-default explicit vector dimensions indexed in HNSW; REST searches for skipped dimensions return HTTP 400."),
    ("engine", "MAX_EXPLICIT_VECTOR_DIM", "Explicit HNSW vector width", "dimensions", "Maximum explicit vector width indexed in HNSW partitions; wider REST queries return HTTP 400."),
    ("storage/materialized_views", "SEEN_MEM_SPILL_THRESHOLD", "Materialized view seen spans", "entries", "Spill to sorted storage, not a fixed deduplication window."),
    ("storage/iceberg", "ICEBERG_SEEN_CACHE_CAP", "Iceberg refresh seen fingerprints", "entries", "Fails incremental ticks cleanly before export once 65,536 unpruned entries are reached (~64 B RAM / 16 B disk per row); narrow the query or use a plain FROM spans incremental query so flushed entries prune below the WAL watermark."),
    ("engine", "max_query_ms", "Query deadline", "ms", "Cooperative cancellation at a deadline check."),
    ("engine", "max_query_memory_bytes", "Query memory budget", "MiB", "Accounted operators can fail. This is not an RSS cap."),
    ("cluster/coordinator", "max_fanin_bytes", "Coordinator fan-in", "MiB", "Reduce the gathered result or review --max-fanin-mb."),
    ("cluster/coordinator", "coordinator_memory_limit_bytes", "Coordinator query memory budget", "MiB", "Distributed aggregate merge, shuffle, and spill operators charge working memory against --coordinator-memory-limit-mb. Array and string aggregates (groupArray, groupArray(N), groupUniqArray, groupArraySorted, string_agg) honour any explicit N up to this budget and fail with HTTP 429 instead of truncating when exceeded."),
    ("storage/wal", "DEFAULT_WAL_ARCHIVE_MAX_SEGMENTS", "WAL archive count", "segments", "The oldest history is pruned."),
    ("storage/wal", "DEFAULT_WAL_ARCHIVE_MAX_BYTES", "WAL archive size", "MiB", "Byte pressure also prunes history."),
    ("storage/relations", "MAX_TX_STAGED_BYTES", "Transaction staged data", "MiB", "Staged writes in a single open transaction exceeding the budget fail with ResourceExhausted (SQLSTATE 53200 over PGwire). Override with TRAJECTDB_MAX_TX_STAGED_BYTES."),
    ("storage/relations", "MAX_PROCESS_TX_STAGED_BYTES", "Process-wide staged transaction data", "MiB", "Total staged writes across concurrent open transactions exceeding the budget fail with ResourceExhausted until active transactions commit, roll back, or expire. Override with TRAJECTDB_MAX_PROCESS_TX_STAGED_BYTES."),
    ("storage/relations", "MAX_TX_SAVEPOINTS", "Transaction savepoints", "savepoints", "Active unreleased savepoints per open transaction; further SAVEPOINT commands fail until released or rolled back. Override with TRAJECTDB_MAX_TX_SAVEPOINTS."),
    ("streaming/pg_cdc", "max_tx_buffer_bytes", "pg-mirror without spill", "MiB", "Buffered transaction exceeding the budget fails."),
    ("streaming/pg_cdc", "max_tx_buffer_ops", "pg-mirror buffer", "operations", "Spill if enabled, otherwise fail."),
    ("bin/trajectdb", "cfg.tx_spill_threshold_bytes", "pg-mirror CLI spill threshold", "MiB", "Begin disk spill. Set --tx-spill-threshold-mb 0 to disable."),
    ("streaming/pg_cdc", "max_tx_spill_bytes", "pg-mirror transaction spill", "MiB", "Stop the transaction before exceeding the disk ceiling."),
    ("streaming/pg_cdc", "MAX_PG_COPY_LINE_BYTES", "pg-mirror COPY row", "MiB", "A snapshot or backfill row over the limit stops the mirror with an error naming the table and writes a halt marker, so restarts refuse until --clear-halt. --max-copy-row-mb raises the limit to at most 128 MiB of wire text with a local sink and one snapshot worker. Each worker holds about six times the limit in memory (limit x workers x 6). The local sink stores at most 128 MiB of JSON-encoded row, which is the effective ceiling. Hex-encoded bytea counts about twice its size."),
]


def limits():
    lines = ["""# Limits

These defaults apply to this checkout. Each layer checks its own budget. A transport can reject input before it reaches an ingest or query handler. Check [configuration](configuration.md) for overrides.

| Resource | Value | Behavior | Source |
| --- | ---: | --- | --- |"""]
    for file, symbol, label, unit, consequence in LIMITS:
        prefix = r"const " + symbol + r": \w+ =" if symbol.isupper() else re.escape(symbol) + r"(?: =|:)"
        pattern = r"\b" + prefix + r" (?:Some\(|std::time::Duration::from_secs\()?([\d_* ]+)\)?[,;]"
        match = re.search(pattern, source(file))
        if not match:
            raise ValueError(f"{file}: cannot find numeric expression for {symbol}")
        value = prod(int(n) for n in match[1].split("*"))
        if unit in {"MiB", "KiB"}:
            scale = 1024 ** (2 if unit == "MiB" else 1)
            if value % scale:
                raise ValueError(f"{symbol}: no longer a multiple of {unit}")
            value //= scale
        lines.append(f"| {label} | {value:,} {unit} | {consequence} | {location(file, match)} |")
    lines.append("""
## Retention and retries {#retention}

`TRAJECTDB_WAL_ARCHIVE_MAX_SEGMENTS` and `TRAJECTDB_WAL_ARCHIVE_MAX_BYTES` bound local retention. See [backup and restore](../operations/backup-restore-pitr.md) before relying on point-in-time recovery. A local idempotency cache is neither durable nor shared by all nodes. Use stable record identifiers and verify ambiguous writes before retrying.

## Time ranges {#time-ranges}

Span `start_ns` and `end_ns` are unsigned 64-bit Unix nanoseconds, matching the OTLP `fixed64` fields `start_time_unix_nano` and `end_time_unix_nano`. A span cannot start before 1970-01-01 UTC, so `DATE_TRUNC`, `toStartOf*` and `EXTRACT` over span times only see 1970 and later. Native span ingest rejects a negative or pre-1970 time with HTTP 400 and stores no span from that request. A native `start_ns` of 0 and an OTLP start time of 0 mean unset, and the server uses the ingest time; a native `start_time`, `timestamp` or `start_time_unix_nano` of 0 is rejected with HTTP 400. Custom-table `Int64` and `DateTime64` columns can hold times before 1970, and `DATE_TRUNC` and `EXTRACT` over them are tested from 1900 through 2100.

## Exact quantiles {#exact-quantiles}

On vectorized `spans` queries, `quantileExact`, `quantilesExact`, `p25` to `p99`, `median` and `PERCENTILE_DISC` keep every value of a group in memory, charged to the query memory budget. Each value is 8 bytes, and a buffer that grows by doubling is charged for its capacity. With the default 256 MiB budget, one ungrouped exact quantile holds at most 33,554,432 values, and only when nothing else in the query has reserved memory. Where the buffer grows by doubling, the step after 16,777,216 values needs the whole budget, so the practical limit there is 16,777,216 values. A larger input fails with a resource-exhausted error. See [aggregate function limits](../sql/functions-aggregate.md#limits).

## Custom-table query memory budget {#custom-table-query-memory}

Custom-table `FINAL` and `GROUP BY` queries account working memory against `--max-query-memory-mb` (`TRAJECTDB_MAX_QUERY_MEMORY_MB`, default 256 MiB). Queries over roughly 1.0–1.15M input rows with 3 `Int64` columns (or fewer for wider rows), including `GROUP BY` without `FINAL` on tables holding delete rows, return HTTP `429` at the default 256 MiB budget where 1.12.0 answered. Custom-table `FINAL` and `GROUP BY` do not spill to disk under `TRAJECTDB_SPILL_MEMORY_MB` or `query_spill_threshold_bytes`; raise `--max-query-memory-mb` (or `TRAJECTDB_MAX_QUERY_MEMORY_MB`) when those queries must complete. The budget accounts estimated working memory and does not cap process RSS: measured peak RSS at refusal under the 256 MiB budget was roughly 1.1–1.3 GB (about 4–5× the accounted budget).""")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, help="cross-check live --help output")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    cli, config = cli_and_config(args.binary)
    stale = []
    for path, text in [("interfaces/cli-reference.md", cli), ("reference/configuration.md", config),
                       ("reference/limits.md", limits())]:
        page = ROOT / "docs" / path
        content = "<!-- Generated by scripts/generate_cli_docs.py -->\n\n" + text + "\n"
        if args.check:
            if not page.is_file() or page.read_text() != content:
                stale.append(path)
        else:
            page.write_text(content)
    if stale:
        raise SystemExit("Run scripts/generate_cli_docs.py to update " + ", ".join(stale))


if __name__ == "__main__":
    main()
