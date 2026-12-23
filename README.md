<div align="center">

<img src="docs/assets/hero-banner.png" alt="TrajectDB — Single-binary Rust database powered by ATQL (Agent Trajectory Query Language)" width="100%" />

<br/>

**English** · [简体中文](i18n/README.zh-CN.md) · [日本語](i18n/README.ja.md) · [한국어](i18n/README.ko.md) · [Español](i18n/README.es.md) · [Français](i18n/README.fr.md) · [Deutsch](i18n/README.de.md) · [Português](i18n/README.pt-BR.md) · [हिन्दी](i18n/README.hi.md)

<br/>

[![Downloads](https://img.shields.io/github/downloads/future-agi/trajectdb/total?style=flat&label=Downloads&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/releases)
[![GitHub Stars](https://img.shields.io/github/stars/future-agi/trajectdb?style=flat&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/stargazers)
[![Release](https://img.shields.io/github/v/release/future-agi/trajectdb?style=flat&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/releases/latest)
[![CI](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml/badge.svg)](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/docs-future--agi.github.io%2Ftrajectdb-4F7BFF.svg?style=flat&labelColor=0C0F19)](https://future-agi.github.io/trajectdb/)
[![License](https://img.shields.io/badge/license-Apache--2.0-8FB0FF.svg?style=flat&labelColor=0C0F19)](LICENSE)

<a href=".github/workflows/ci.yml"><img src="docs/assets/metrics/tests.svg" alt="Rust source test attribute count" /></a>

<br/>

**TrajectDB — the single-binary Rust database powered by ATQL (*Agent Trajectory Query Language*).**

Standard ANSI PostgreSQL & ClickHouse SQL natively extended with trajectory pattern matching (`TRAJECTORY`), execution forensics (`SHOW TREE`, `SHOW TIMELINE`, `DIFF TRAJECTORIES`, `REPLAY`, `ANALYZE CACHE`), hybrid BM25 + vector `RRF(...)`, and zero-ETL Parquet/Iceberg joins — running embedded, in the browser (`< 215 KiB` WASM), as one node, or on S3/GCS.

<br/>

[**ATQL in 20 Seconds**](#atql-in-20-seconds) · [**Install**](#install) · [**Why One Binary**](#why-trajectdb) · [**Quickstart**](#quickstart) · [**Benchmarks**](#benchmarks) · [**TrajectDB Studio**](docs/guides/trajectdb-studio.md) · [**WASM Playground**](https://future-agi.github.io/trajectdb/playground/) · [**Docs**](https://future-agi.github.io/trajectdb/)

</div>

---

## ATQL: Agent Trajectory Query Language

### ATQL in 20 Seconds

Query multi-step agent trajectories, inspect call trees, pinpoint prompt-cache busts, fuse BM25 + vector search, join live spans with external Parquet/Iceberg tables, and enforce compliance — all in one SQL dialect ([full ATQL reference](docs/sql/atql-and-ai-queries.md)):

<!-- illustrative -->
```sql
-- 1. Trajectory pattern matching + zero-ETL join with external Parquet / Apache Iceberg v2
-- Start serve with --lake-local-root /data/lake (or --lake-mount for S3/GCS)
SELECT s.trace_id, s.model, e.score
FROM spans AS s
JOIN parquet('/data/lake/evals/') AS e ON s.trace_id = e.trace_id
WHERE s.TRAJECTORY 'AGENT -> TOOL(ERROR) >> LLM' AND e.score >= 0.85
LIMIT 20;

-- 2. Trace forensics, Merkle-DAG prompt-cache diagnostics & deterministic replay
SHOW TREE '4bf92f3577b34da6a3ce929d0e0e4736';
ANALYZE CACHE '4bf92f3577b34da6a3ce929d0e0e4736';
REPLAY '4bf92f3577b34da6a3ce929d0e0e4736' FROM STEP 3;

-- 3. Hybrid BM25 + Vector search (Reciprocal Rank Fusion)
SELECT trace_id, name, RRF(BM25_SCORE('gateway timeout'), COSINE_DISTANCE(embedding, [0.12, 0.88, 0.05]), 60) AS score
FROM spans
WHERE project_id = 'prod_agent'
ORDER BY score DESC
LIMIT 10;

-- 4. Incremental streaming rollup view, strict geo-residency & offline compliance proof
CREATE ROLLUP VIEW hourly_model_stats
  BUCKET 1h GROUP BY model
  METRICS COUNT(*), SUM(cost_usd), DDSKETCH(duration_ms), HLL(trace_id);
SELECT * FROM rollup('hourly_model_stats');
SET GEO RESIDENCY POLICY 'eu_enterprise' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE STRICT;
VERIFY COMPLIANCE;
```

| ATQL Capability | Syntax | What It Does |
| :--- | :--- | :--- |
| **Trajectory Matching** | `WHERE TRAJECTORY 'AGENT -> TOOL(ERROR) >> LLM'` | Structural step matching (`->`, `>>`, `{>=k}`) across multi-turn agent runs ([ATQL guide](docs/sql/atql-and-ai-queries.md)). |
| **Trace Forensics & Replay** | `SHOW TREE` · `SHOW TIMELINE` · `DIFF TRAJECTORIES` · `REPLAY ... FROM STEP n` | Call trees, multimodal timelines, LCS trajectory diffs, deterministic cassette replay, and CoW `BRANCH` overlays. |
| **Prompt-Cache Diagnostics** | `ANALYZE CACHE '<trace_id>'` · `prompt_cache_stats` | Merkle-DAG prefix deduplication and exact turn-by-turn detection of prompt-cache busts. |
| **Hybrid Search** | `RRF(BM25_SCORE(...), COSINE_DISTANCE(...))` · `SEARCH_TEXT` · `SIMILAR_TO` | Tenant-isolated `.ctidx` full-text and `.tivf` RaBitQ vector retrieval directly inside SQL. |
| **Lakehouse, Rollups & Governance** | `JOIN parquet()` / `iceberg()` · `CREATE ROLLUP VIEW` · `VERIFY COMPLIANCE` | Zero-ETL Parquet/Iceberg v2 joins, streaming DDSketch/HLL++ rollups, RLVR `MINE DPO PAIRS`, geo-residency, and PQ proofs. |

---

## Install

<!-- illustrative -->
```bash
# Prebuilt binary (Linux amd64/arm64, macOS arm64 — verifies SHA-256)
curl -fsSL https://raw.githubusercontent.com/future-agi/trajectdb/main/scripts/install.sh | bash

# Homebrew
brew install future-agi/tap/trajectdb

# Docker (multi-arch amd64/arm64 — local loopback demo; enable TLS + API keys for shared hosts)
docker run --rm -p 127.0.0.1:4318:4318 -p 127.0.0.1:5432:5432 -p 127.0.0.1:9000:9000 \
  -v trajectdb_data:/data ghcr.io/future-agi/trajectdb:latest serve --data /data \
  --bind 0.0.0.0:4318 --pg-bind 0.0.0.0:5432 --clickhouse-tcp-port 9000 --allow-insecure-bind

# Browser IDE (TrajectDB Studio — Python 3 stdlib, no Node/npm)
TRAJECTDB_URL=http://127.0.0.1:4318 ./studio/install.sh --launch
```

**SDKs & Platforms:** `pip install trajectdb` · `npm install @future-agi/trajectdb` · `npm install @future-agi/trajectdb-edge` · `go get github.com/future-agi/trajectdb/sdk/go@v1.13.2` · [Windows, Cargo, Helm & Offline Releases](docs/getting-started/installation.md) · [Release Artifacts](docs/getting-started/access.md)

---

## Why TrajectDB?

AI applications and agent platforms usually glue together six separate systems: an OLAP cluster for spans, an inverted-index cluster for log search, a vector database for embeddings, a PostgreSQL CDC pipeline, raw object-storage dumps, and Spark/Iceberg ETL jobs for training data.

TrajectDB unifies those workloads behind ATQL in one Rust binary on top of S3, GCS, or MinIO — while keeping PostgreSQL as your OLTP source of truth via native `pg-mirror` logical replication.

<div align="center">
<img src="docs/assets/why-trajectdb-architecture.png" alt="Six separate systems vs one TrajectDB binary" width="100%" />
</div>

| Capability | What Ships in One Binary |
| :--- | :--- |
| **ATQL & AI Trajectories** | Native `TRAJECTORY` pattern matching, `SHOW TREE`/`SHOW TIMELINE`/`REPLAY`, Merkle-DAG prefix dedup (`ANALYZE CACHE`), CoW branches, multimodal video/audio/LiDAR, and `DLPack` / `TDBDL1` RLVR feeders. |
| **Columnar OLAP & JSON** | Disk-backed `.ctseg` tables, online `ALTER TABLE`, `ASOF JOIN`, `TTL` eviction, recursive JSON shredding, and SIMD bit-exact codecs (`BP128`, `ALP`, `ZDF3`, `FSST`). |
| **Full-Text & Vector Search** | `.ctidx` inverted full-text search, `.tivf` IVF/RaBitQ vector index, and SQL hybrid `RRF(BM25_SCORE, COSINE_DISTANCE)` with tenant isolation. |
| **Compute-Storage Separation** | Stateless `trajectdb reader` replicas on S3/GCS with NVMe cache rings, Multi-Raft shards, cross-region WAN replication, and strict geo-residency policies. |
| **Wire Parity & Lakehouse** | ClickHouse HTTP & Native TCP (`:9000`), PostgreSQL wire (`:5432`), OTLP gRPC & Arrow Flight SQL (`:4317`), Kafka/NATS consumers, `pg-mirror` CDC, MCP JSON-RPC, and Iceberg v2 / Parquet joins. |
| **Edge, WASM & Enterprise Security** | Zero-dep pure-Rust `--no-default-features --features edge` build (`< 215 KiB` gzip WASM), embedded `.tdb`, Swift/Kotlin/C++/ROS 2 SDKs, PQ TLS 1.3 (`ML-KEM-768`), KMS/HSM, TDE, and offline `VERIFY COMPLIANCE`. |

<div align="center">
<img src="docs/assets/trace-waterfall-demo.gif" alt="TrajectDB Trace Explorer, ATQL Trajectory SQL and Stateless Object Storage Demo" width="96%" />
</div>

---

## Quickstart

### Run & Verify Locally (Executed in CI)

Build from source (`cargo build --locked --release --bin trajectdb`) and run on loopback. **Without authentication configured, any local caller has administrator access** — enable [authentication](docs/getting-started/quickstart.md#enable-authentication) before exposing any port.

<!-- test -->
```bash
work="$(mktemp -d)"
trajectdb serve --data "$work/data" --bind 127.0.0.1:4318 \
  --grpc-bind 127.0.0.1:4317 --pg-bind 127.0.0.1:5432 \
  --clickhouse-tcp-port 9000 --wal-fsync-every 1 >"$work/server.log" 2>&1 &
pid=$!
curl --retry 20 --retry-connrefused --retry-delay 1 -fsS http://127.0.0.1:4318/readyz
kill -0 "$pid"
trajectdb query --url http://127.0.0.1:4318 "SELECT count(*) AS spans FROM spans"
```

Create a streaming rollup view and a geo-residency policy on the running server:

<!-- test -->
```bash
trajectdb query --url http://127.0.0.1:4318 \
  "CREATE ROLLUP VIEW hourly_model_stats BUCKET 1h GROUP BY model METRICS COUNT(*), SUM(cost_usd), DDSKETCH(duration_ms), HLL(trace_id)"
trajectdb query --url http://127.0.0.1:4318 "SELECT * FROM rollup('hourly_model_stats')"
trajectdb query --url http://127.0.0.1:4318 \
  "SET GEO RESIDENCY POLICY 'eu_enterprise' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE STRICT"
trajectdb query --url http://127.0.0.1:4318 "SHOW GEO RESIDENCY POLICIES"
trajectdb query --url http://127.0.0.1:4318 "DROP GEO RESIDENCY POLICY 'eu_enterprise'"
```

Verify a signed compliance bundle, stop the local node, and run an offline BLAKE3 backup + verification:

<!-- test -->
```bash
curl -fsS http://127.0.0.1:4318/api/v1/security/attestation-key -o "$work/attestation_pk.json"
trajectdb verify-compliance --url http://127.0.0.1:4318 --public-key "$work/attestation_pk.json" > "$work/verification.txt"
grep "^Signature Verified:" "$work/verification.txt"
kill "$pid"
wait "$pid" || true
unset pid
trajectdb backup --data-dir "$work/data" --out "$work/backup"
trajectdb verify-backup --backup "$work/backup"
```

**Wire Protocols:** `:4318` HTTP / ATQL / MCP · `:5432` PostgreSQL wire (`psql`, BI tools) · `:9000` ClickHouse Native TCP (`clickhouse-driver`) · `:4317` OTLP gRPC & Arrow Flight SQL. Try ATQL in your browser in the [Live WASM Playground](https://future-agi.github.io/trajectdb/playground/).

---

## Benchmarks

<div align="center">
<img src="docs/assets/benchmark-comparison.png" alt="TrajectDB benchmark comparison across storage footprint, latency, and cloud cost" width="100%" />
</div>

### Single-Node ARM64 Suite Summary (`c4a-standard-16`, `query_cache = OFF`)

| Benchmark | Scale | TrajectDB Result | Comparator & Notes |
| :--- | ---: | :--- | :--- |
| **[SearchBench 1B](benchmarks/searchbench/gcp_1b_gcs_v3_c4a_standard_16.json)** ([scorecard](benchmarks/searchbench/SCORECARD_1B_GCP_V3_FINAL.md)) | `1B` logs | **`68.24 ms` cold / `40.34 ms` hot** geomean (`57` shared queries) | Cold excludes `344.3 ms` median metadata mount; published AWS Datadog BYOC `515.2 ms` / `344.4 ms`; `NO_ORACLE` |
| **[ClickBench 100M](benchmarks/clickbench/gcp_100m_c4a_standard_16.json)** | `100M` rows | **`4.206 s` hot** · `43.43 s` cold sum | Faster on `34 / 43` hot and `36 / 43` cold vs same-VM DuckDB 2.0.1 (`parity UNVERIFIED`) |
| **[JSONBench 100M](benchmarks/jsonbench/gcp_100m_c4a_standard_16.json)** | `100M` JSON docs | **`0.716 s` hot** · **`5.25 s` cold** sum | Faster than both same-VM DuckDB 2.0.1 setups on `5 / 5` queries hot and cold |
| **[TPC-H SF10 (derived)](benchmarks/tpch/runs/2026-12-15-c4a/README.md)** | `86.6M` rows (`22Q`) | **`~0.80 s` hot** · **`~15.65 s` cold** · `2.01 GiB` | `21 / 22` hot and `21 / 22` cold wins vs same-VM DuckDB 2.0.1 (3 repeats, all `22` match); `16 / 22` hot and `7` to `8` of `22` cold under the fair protocol; not comparable to published TPC-H results ([deviations](docs/benchmarks/tpch.md#deviations)) |
| **[VectorDBBench Cohere 1M](benchmarks/ann/SCORECARD_COHERE_1M_GCP.md)** | `1,000,000 × 768d` | **`9,738 QPS @ 0.958 Recall@10`** | Embedded `.tivf` index throughput (TrajectDB-only; SQL path not used) |

### Verified Same-VM Results (`GCP n2d-standard-32`, artifact-checked by CI)

| Workload and artifact | Comparator | Cache drop | Result check | TrajectDB (latency · storage · load) | Comparator (latency · storage · load) |
| --- | --- | --- | --- | --- | --- |
| [ClickBench 100M (43Q)](benchmarks/clickbench/gcp_100m_n2d_standard_32.json) | DuckDB 2.0.1 (same VM) | Yes (OS caches dropped) | **43 / 43 PASS** vs DuckDB (`34` exact, `8` tie-break, `1` unordered `LIMIT`) | 55,285.713 ms / 6,063.107 ms cold/hot sum · 10,772,371,913 bytes · load not captured (`null`) | 84,404.384 ms / 11,576.59 ms cold/hot sum · 19,433,271,296 bytes · 79.759 s load |
| [TPC-H SF10 (22Q)](benchmarks/tpch/gcp_sf10_n2d_standard_32.json) | DuckDB 2.0.1 (same VM) | Not recorded in artifact | **22 / 22 PASS** vs DuckDB (`max_rel_err <= 3.4e-15`) | 19,003.719 ms / 1,121.663 ms cold/hot sum · 2,158,235,238 bytes · load not captured (`null`) | 26,901.61 ms / 1,772.796 ms cold/hot sum · 2,810,195,968 bytes · 19.241 s load |
| [Multi-Agent 1M Hot SSD (24Q)](benchmarks/prod_200x_suite/gcp_1m_hot_n2d_standard_32.json) | ClickHouse (same VM) | **No** (`caches_dropped: []`, warm OS cache) | **24 / 24 PASS** vs ground truth (tolerance-checked) | 7.14 ms 1st-run / 2.88 ms warm P50 · 3.315 GB (`0.83x`) · 153.648 s load (offline `bulk-convert`) | 12.96 ms 1st-run / 13.44 ms warm P50 · 0.117 GB (`23.65x`) · 12.212 s load (`spans_hot`) |
| [64-Client Soak](benchmarks/soak/gcp_soak_64_n2d_standard_32.json) / [Cluster](benchmarks/cluster/gcp_multinode_n2d_standard_32.json) | Standalone runs | N/A | `0` errors, exact | 643.4 QPS soak / 3,532.3 QPS cluster | Soak: `query_cache: false` (no hit count); Cluster: `coord_query_cache_hits_delta: 0` (coordinator only) |

> Full methodology, honest trade-offs (including cases where DuckDB loads faster or ClickHouse stores less on compact synthetic payloads), object-storage TCO, and reproduction scripts: **[Benchmark Results](docs/benchmarks/results-summary.md)** · **[Methodology](docs/benchmarks/methodology.md)** · **[Multi-Agent Scale vs ClickHouse](docs/benchmarks/multi-agent-scale-vs-clickhouse.md)**.

---

## Documentation

Browse the full manual at **[future-agi.github.io/trajectdb](https://future-agi.github.io/trajectdb/)** or directly under `docs/`:

| Area | Key Guides & References |
| :--- | :--- |
| **ATQL & SQL** | [ATQL & AI Queries](docs/sql/atql-and-ai-queries.md) · [ATQL Quick Reference](docs/ATQL_REFERENCE.md) · [SQL Reference](docs/guides/sql-reference.md) · [DDL](docs/sql/statements-ddl.md) · [Table Engines](docs/reference/table-engines.md) · [Data Types](docs/reference/data-types.md) · [`system.*` Tables](docs/reference/system-tables.md) |
| **Getting Started** | [Installation](docs/getting-started/installation.md) · [Quickstart](docs/getting-started/quickstart.md) · [Core Concepts](docs/getting-started/concepts.md) · [SDKs & Ingestion](docs/getting-started/sdks-and-ingestion.md) · [WASM Playground](docs/playground.md) |
| **Protocols & Tools** | [CLI Reference](docs/interfaces/cli-reference.md) · [HTTP, REST & MCP](docs/interfaces/http-rest-api.md) · [ClickHouse TCP](docs/interfaces/clickhouse-native-tcp.md) · [PGwire & Flight SQL](docs/interfaces/pgwire-and-flight-sql.md) · [TrajectDB Studio](docs/guides/trajectdb-studio.md) |
| **Operations & Security** | [Production Deployment](docs/operations/production-deployment.md) · [PostgreSQL CDC](docs/guides/postgresql-cdc.md) · [ClickHouse Migration](docs/MIGRATION_CLICKHOUSE.md) · [Backup & PITR](docs/operations/backup-restore-pitr.md) · [Enterprise Security](docs/operations/enterprise-security.md) |
| **Architecture & Edge** | [Engine Internals](docs/architecture/engine-internals.md) · [Lossless Compression](docs/architecture/lossless-compression.md) · [Edge & Mobile SDKs](docs/getting-started/access.md) · [Developer Cheatsheet](docs/guides/developer-cheatsheet.md) |

---

## Contributing & License

Pull requests, issue reports, and benchmark reproductions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and the [CI workflow](.github/workflows/ci.yml) for quality gates (`cargo audit`, `cargo deny`, Clippy, integration/protocol E2E, Helm & Docker checks).

Licensed under the **Apache License 2.0** — see [LICENSE](LICENSE) and [CHANGELOG.md](CHANGELOG.md).
