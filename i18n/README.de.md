<div align="center">

<img src="../docs/assets/hero-banner.png" alt="TrajectDB — Single-Binary-Datenbank in Rust, angetrieben von ATQL (Agent Trajectory Query Language)" width="100%" />

<br/>

[English](../README.md) · [简体中文](./README.zh-CN.md) · [日本語](./README.ja.md) · [한국어](./README.ko.md) · [Español](./README.es.md) · [Français](./README.fr.md) · **Deutsch** · [Português](./README.pt-BR.md) · [हिन्दी](./README.hi.md)

<br/>

[![Downloads](https://img.shields.io/github/downloads/future-agi/trajectdb/total?style=flat&label=Downloads&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/releases)
[![GitHub Stars](https://img.shields.io/github/stars/future-agi/trajectdb?style=flat&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/stargazers)
[![Release](https://img.shields.io/github/v/release/future-agi/trajectdb?style=flat&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/releases/latest)
[![CI](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml/badge.svg)](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/docs-future--agi.github.io%2Ftrajectdb-4F7BFF.svg?style=flat&labelColor=0C0F19)](https://future-agi.github.io/trajectdb/)
[![License](https://img.shields.io/badge/license-Apache--2.0-8FB0FF.svg?style=flat&labelColor=0C0F19)](../LICENSE)

<a href="../.github/workflows/ci.yml"><img src="../docs/assets/metrics/tests.svg" alt="Anzahl der Test-Attribute im Rust-Quellcode" /></a>

<br/>

**TrajectDB — die Single-Binary-Datenbank in Rust, angetrieben von ATQL (*Agent Trajectory Query Language*).**

Standard-ANSI-PostgreSQL- & ClickHouse-SQL, nativ erweitert um Trajektorien-Pattern-Matching (`TRAJECTORY`), Ausführungsforensik (`SHOW TREE`, `SHOW TIMELINE`, `DIFF TRAJECTORIES`, `REPLAY`, `ANALYZE CACHE`), hybride BM25- + Vektorsuche `RRF(...)` und Zero-ETL-Parquet/Iceberg-JOINs — lauffähig eingebettet, im Browser (`< 215 KiB` WASM), als Einzelknoten oder auf S3/GCS.

<br/>

[**ATQL in 20 Sekunden**](#atql-in-20-seconds) · [**Installation**](#install) · [**Warum ein einzelnes Binary**](#why-trajectdb) · [**Schnellstart**](#quickstart) · [**Benchmarks**](#benchmarks) · [**TrajectDB Studio**](../docs/guides/trajectdb-studio.md) · [**WASM-Playground**](https://future-agi.github.io/trajectdb/playground/) · [**Dokumentation**](https://future-agi.github.io/trajectdb/)

</div>

---

## ATQL: Agent Trajectory Query Language

<a id="atql-in-20-seconds"></a>
### ATQL in 20 Sekunden

Fragen Sie mehrstufige Agenten-Trajektorien ab, inspizieren Sie Aufrufbäume, lokalisieren Sie Prompt-Cache-Invalidierungen, kombinieren Sie BM25- und Vektorsuche, verknüpfen Sie Live-Spans mit externen Parquet-/Iceberg-Tabellen und setzen Sie Compliance durch — alles in einem einzigen SQL-Dialekt ([vollständige ATQL-Referenz](../docs/sql/atql-and-ai-queries.md)):

<!-- illustrative -->
```sql
-- 1. Trajektorien-Pattern-Matching + Zero-ETL-JOIN mit externen Parquet- / Apache-Iceberg-v2-Daten
-- serve mit --lake-local-root /data/lake starten (oder --lake-mount für S3/GCS)
SELECT s.trace_id, s.model, e.score
FROM spans AS s
JOIN parquet('/data/lake/evals/') AS e ON s.trace_id = e.trace_id
WHERE s.TRAJECTORY 'AGENT -> TOOL(ERROR) >> LLM' AND e.score >= 0.85
LIMIT 20;

-- 2. Trace-Forensik, Merkle-DAG-Prompt-Cache-Diagnose & deterministisches Replay
SHOW TREE '4bf92f3577b34da6a3ce929d0e0e4736';
ANALYZE CACHE '4bf92f3577b34da6a3ce929d0e0e4736';
REPLAY '4bf92f3577b34da6a3ce929d0e0e4736' FROM STEP 3;

-- 3. Hybride BM25- + Vektorsuche (Reciprocal Rank Fusion)
SELECT trace_id, name, RRF(BM25_SCORE('gateway timeout'), COSINE_DISTANCE(embedding, [0.12, 0.88, 0.05]), 60) AS score
FROM spans
WHERE project_id = 'prod_agent'
ORDER BY score DESC
LIMIT 10;

-- 4. Inkrementelle Streaming-Rollup-View, strikte Geo-Residency & Offline-Compliance-Nachweis
CREATE ROLLUP VIEW hourly_model_stats
  BUCKET 1h GROUP BY model
  METRICS COUNT(*), SUM(cost_usd), DDSKETCH(duration_ms), HLL(trace_id);
SELECT * FROM rollup('hourly_model_stats');
SET GEO RESIDENCY POLICY 'eu_enterprise' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE STRICT;
VERIFY COMPLIANCE;
```

| ATQL-Funktion | Syntax | Beschreibung |
| :--- | :--- | :--- |
| **Trajektorien-Matching** | `WHERE TRAJECTORY 'AGENT -> TOOL(ERROR) >> LLM'` | Strukturelles Schritt-Matching (`->`, `>>`, `{>=k}`) über mehrstufige Agentenläufe hinweg ([ATQL-Leitfaden](../docs/sql/atql-and-ai-queries.md)). |
| **Trace-Forensik & Replay** | `SHOW TREE` · `SHOW TIMELINE` · `DIFF TRAJECTORIES` · `REPLAY ... FROM STEP n` | Aufrufbäume, multimodale Timelines, LCS-Trajektorien-Diffs, deterministisches Kassetten-Replay und CoW-`BRANCH`-Overlays. |
| **Prompt-Cache-Diagnose** | `ANALYZE CACHE '<trace_id>'` · `prompt_cache_stats` | Merkle-DAG-Präfix-Deduplizierung und präzise Turn-für-Turn-Erkennung von Prompt-Cache-Invalidierungen. |
| **Hybride Suche** | `RRF(BM25_SCORE(...), COSINE_DISTANCE(...))` · `SEARCH_TEXT` · `SIMILAR_TO` | Mandantenisolierte `.ctidx`-Volltextsuche und `.tivf`-RaBitQ-Vektorsuche direkt in SQL. |
| **Lakehouse, Rollups & Governance** | `JOIN parquet()` / `iceberg()` · `CREATE ROLLUP VIEW` · `VERIFY COMPLIANCE` | Zero-ETL-Parquet-/Iceberg-v2-JOINs, Streaming-DDSketch/HLL++-Rollups, RLVR `MINE DPO PAIRS`, Geo-Residency und Post-Quanten-Nachweise. |

---

<a id="install"></a>
## Installation

<!-- illustrative -->
```bash
# Vorkompiliertes Binary (Linux amd64/arm64, macOS arm64 — prüft SHA-256)
curl -fsSL https://raw.githubusercontent.com/future-agi/trajectdb/main/scripts/install.sh | bash

# Homebrew
brew install future-agi/tap/trajectdb

# Docker (Multi-Arch amd64/arm64 — lokale Loopback-Demo; auf geteilten Hosts TLS + API-Keys aktivieren)
docker run --rm -p 127.0.0.1:4318:4318 -p 127.0.0.1:5432:5432 -p 127.0.0.1:9000:9000 \
  -v trajectdb_data:/data ghcr.io/future-agi/trajectdb:latest serve --data /data \
  --bind 0.0.0.0:4318 --pg-bind 0.0.0.0:5432 --clickhouse-tcp-port 9000 --allow-insecure-bind

# Browser-IDE (TrajectDB Studio — reine Python-3-Standardbibliothek, kein Node/npm)
TRAJECTDB_URL=http://127.0.0.1:4318 ./studio/install.sh --launch
```

**SDKs & Plattformen:** `pip install trajectdb` · `npm install @future-agi/trajectdb` · `npm install @future-agi/trajectdb-edge` · `go get github.com/future-agi/trajectdb/sdk/go@v1.13.2` · [Windows, Cargo, Helm & Offline-Releases](../docs/getting-started/installation.md) · [Release-Artefakte](../docs/getting-started/access.md)

---

<a id="why-trajectdb"></a>
## Warum TrajectDB?

KI-Anwendungen und Agenten-Plattformen verbinden typischerweise sechs separate Systeme: ein OLAP-Cluster für Spans, ein Cluster mit invertiertem Index für Log-Suche, eine Vektordatenbank für Embeddings, eine PostgreSQL-CDC-Pipeline, rohe Object-Storage-Dumps und Spark/Iceberg-ETL-Jobs für Trainingsdaten.

TrajectDB vereint diese Workloads hinter ATQL in einer einzigen Rust-Binärdatei auf S3, GCS oder MinIO — während PostgreSQL über native logische Replikation (`pg-mirror`) Ihre OLTP-Single-Source-of-Truth bleibt.

<div align="center">
<img src="../docs/assets/why-trajectdb-architecture.png" alt="Sechs separate Systeme vs. eine einzige TrajectDB-Binärdatei" width="100%" />
</div>

| Funktion | In einer einzigen Binärdatei enthalten |
| :--- | :--- |
| **ATQL & KI-Trajektorien** | Natives `TRAJECTORY`-Pattern-Matching, `SHOW TREE`/`SHOW TIMELINE`/`REPLAY`, Merkle-DAG-Präfix-Deduplizierung (`ANALYZE CACHE`), CoW-Branches, multimodale Daten (Video/Audio/LiDAR) und `DLPack`- / `TDBDL1`-RLVR-Feeder. |
| **Spaltenorientiertes OLAP & JSON** | Festplattengestützte `.ctseg`-Tabellen, Online-`ALTER TABLE`, `ASOF JOIN`, `TTL`-Eviction, rekursives JSON-Shredding und bitgenaue SIMD-Codecs (`BP128`, `ALP`, `ZDF3`, `FSST`). |
| **Volltext- & Vektorsuche** | Invertierter Volltextindex `.ctidx`, IVF/RaBitQ-Vektorindex `.tivf` und hybride SQL-Suche `RRF(BM25_SCORE, COSINE_DISTANCE)` mit Mandantentrennung. |
| **Trennung von Compute & Storage** | Zustandslose `trajectdb reader`-Replikate auf S3/GCS mit NVMe-Cache-Ringen, Multi-Raft-Shards, regionsübergreifender WAN-Replikation und strikten Geo-Residency-Richtlinien. |
| **Protokollparität & Lakehouse** | ClickHouse HTTP & Native TCP (`:9000`), PostgreSQL-Wire-Protokoll (`:5432`), OTLP gRPC & Arrow Flight SQL (`:4317`), Kafka/NATS-Consumer, `pg-mirror`-CDC, MCP JSON-RPC sowie Iceberg-v2-/Parquet-JOINs. |
| **Edge, WASM & Enterprise-Sicherheit** | Abhängigkeitsfreier Pure-Rust-Build `--no-default-features --features edge` (`< 215 KiB` gzip-WASM), eingebettetes `.tdb`, Swift-/Kotlin-/C++-/ROS-2-SDKs, Post-Quanten-TLS 1.3 (`ML-KEM-768`), KMS/HSM, TDE und Offline-`VERIFY COMPLIANCE`. |

<div align="center">
<img src="../docs/assets/trace-waterfall-demo.gif" alt="TrajectDB-Demo: Trace Explorer, ATQL Trajectory SQL und zustandsloser Object Storage" width="96%" />
</div>

---

<a id="quickstart"></a>
## Schnellstart

### Lokal starten & verifizieren (in CI ausgeführt)

Aus dem Quellcode bauen (`cargo build --locked --release --bin trajectdb`) und auf Loopback starten. **Ohne konfigurierte Authentifizierung besitzt jeder lokale Client Administratorrechte** — aktivieren Sie die [Authentifizierung](../docs/getting-started/quickstart.md#enable-authentication), bevor Sie einen Port nach außen freigeben.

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

Streaming-Rollup-View und Geo-Residency-Richtlinie auf dem laufenden Server anlegen:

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

Signiertes Compliance-Bundle prüfen, den lokalen Knoten stoppen und ein Offline-BLAKE3-Backup samt Verifizierung ausführen:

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

**Netzwerkprotokolle:** `:4318` HTTP / ATQL / MCP · `:5432` PostgreSQL-Wire (`psql`, BI-Tools) · `:9000` ClickHouse Native TCP (`clickhouse-driver`) · `:4317` OTLP gRPC & Arrow Flight SQL. Testen Sie ATQL direkt im Browser im [Live WASM-Playground](https://future-agi.github.io/trajectdb/playground/).

---

<a id="benchmarks"></a>
## Benchmarks

<div align="center">
<img src="../docs/assets/benchmark-comparison.png" alt="TrajectDB-Benchmark-Vergleich über Speicherbedarf, Latenz und Cloud-Kosten" width="100%" />
</div>

### Single-Node-ARM64-Suite im Überblick (`c4a-standard-16`, `query_cache = OFF`)

| Benchmark | Datenumfang | TrajectDB-Ergebnis | Vergleichssystem & Hinweise |
| :--- | ---: | :--- | :--- |
| **[SearchBench 1B](../benchmarks/searchbench/gcp_1b_gcs_v3_c4a_standard_16.json)** ([Scorecard](../benchmarks/searchbench/SCORECARD_1B_GCP_V3_FINAL.md)) | `1B` Logs | **`68.24 ms` kalt / `40.34 ms` warm** geom. Mittel (`57` gemeinsame Queries) | Kaltwert ohne `344.3 ms` Median-Metadaten-Mount; publiziertes AWS Datadog BYOC `515.2 ms` / `344.4 ms`; `NO_ORACLE` |
| **[ClickBench 100M](../benchmarks/clickbench/gcp_100m_c4a_standard_16.json)** | `100M` Zeilen | **`4.206 s` warm** · `43.43 s` Kalt-Summe | Schneller bei `34 / 43` warmen und `36 / 43` kalten Queries gegenüber DuckDB 2.0.1 auf derselben VM (`parity UNVERIFIED`) |
| **[JSONBench 100M](../benchmarks/jsonbench/gcp_100m_c4a_standard_16.json)** | `100M` JSON-Docs | **`0.716 s` warm** · **`5.25 s` kalt** Summe | Schneller als beide DuckDB-2.0.1-Setups auf derselben VM bei `5 / 5` Queries (warm und kalt) |
| **[TPC-H SF10 (abgeleitet)](../benchmarks/tpch/runs/2026-12-15-c4a/README.md)** | `86.6M` Zeilen (`22Q`) | **`~0.80 s` warm** · **`~15.65 s` kalt** · `2.01 GiB` | `21 / 22` Siege warm und `21 / 22` kalt gegenüber DuckDB 2.0.1 auf derselben VM (3 Durchläufe, alle `22` identisch); `16 / 22` warm und `7` bis `8` von `22` kalt unter dem fairen Protokoll; nicht vergleichbar mit publizierten TPC-H-Ergebnissen ([Abweichungen](../docs/benchmarks/tpch.md#deviations)) |
| **[VectorDBBench Cohere 1M](../benchmarks/ann/SCORECARD_COHERE_1M_GCP.md)** | `1,000,000 × 768d` | **`9,738 QPS @ 0.958 Recall@10`** | Durchsatz des eingebetteten `.tivf`-Index (nur TrajectDB; SQL-Pfad nicht verwendet) |

### Verifizierte Same-VM-Ergebnisse (`GCP n2d-standard-32`, per CI gegen Artefakte geprüft)

| Workload und Artefakt | Vergleichssystem | Cache-Drop | Ergebnisprüfung | TrajectDB (Latenz · Speicher · Laden) | Vergleichssystem (Latenz · Speicher · Laden) |
| --- | --- | --- | --- | --- | --- |
| [ClickBench 100M (43Q)](../benchmarks/clickbench/gcp_100m_n2d_standard_32.json) | DuckDB 2.0.1 (gleiche VM) | Ja (OS-Caches geleert) | **43 / 43 PASS** vs. DuckDB (`34` exakt, `8` Tie-Break, `1` unsortiertes `LIMIT`) | 55,285.713 ms / 6,063.107 ms Kalt-/Warm-Summe · 10,772,371,913 bytes · Ladezeit nicht erfasst (`null`) | 84,404.384 ms / 11,576.59 ms Kalt-/Warm-Summe · 19,433,271,296 bytes · 79.759 s Laden |
| [TPC-H SF10 (22Q)](../benchmarks/tpch/gcp_sf10_n2d_standard_32.json) | DuckDB 2.0.1 (gleiche VM) | Im Artefakt nicht dokumentiert | **22 / 22 PASS** vs. DuckDB (`max_rel_err <= 3.4e-15`) | 19,003.719 ms / 1,121.663 ms Kalt-/Warm-Summe · 2,158,235,238 bytes · Ladezeit nicht erfasst (`null`) | 26,901.61 ms / 1,772.796 ms Kalt-/Warm-Summe · 2,810,195,968 bytes · 19.241 s Laden |
| [Multi-Agent 1M Hot SSD (24Q)](../benchmarks/prod_200x_suite/gcp_1m_hot_n2d_standard_32.json) | ClickHouse (gleiche VM) | **Nein** (`caches_dropped: []`, warmer OS-Cache) | **24 / 24 PASS** vs. Ground Truth (mit Toleranz geprüft) | 7.14 ms 1. Lauf / 2.88 ms Warm-P50 · 3.315 GB (`0.83x`) · 153.648 s Laden (Offline-`bulk-convert`) | 12.96 ms 1. Lauf / 13.44 ms Warm-P50 · 0.117 GB (`23.65x`) · 12.212 s Laden (`spans_hot`) |
| [64-Client Soak](../benchmarks/soak/gcp_soak_64_n2d_standard_32.json) / [Cluster](../benchmarks/cluster/gcp_multinode_n2d_standard_32.json) | Eigenständige Läufe | k. A. | `0` Fehler, exakt | 643.4 QPS Soak / 3,532.3 QPS Cluster | Soak: `query_cache: false` (kein Hit-Zähler); Cluster: `coord_query_cache_hits_delta: 0` (nur Coordinator) |

> Vollständige Methodik, offene Trade-offs (einschließlich der Fälle, in denen DuckDB schneller lädt oder ClickHouse kompakte synthetische Payloads platzsparender speichert), Object-Storage-TCO und Reproduktionsskripte: **[Benchmark-Ergebnisse](../docs/benchmarks/results-summary.md)** · **[Methodik](../docs/benchmarks/methodology.md)** · **[Multi-Agent-Skalierung vs. ClickHouse](../docs/benchmarks/multi-agent-scale-vs-clickhouse.md)**.

---

## Dokumentation

Das vollständige Handbuch finden Sie unter **[future-agi.github.io/trajectdb](https://future-agi.github.io/trajectdb/)** oder direkt unter `docs/`:

| Bereich | Zentrale Leitfäden & Referenzen |
| :--- | :--- |
| **ATQL & SQL** | [ATQL & KI-Abfragen](../docs/sql/atql-and-ai-queries.md) · [ATQL-Kurzreferenz](../docs/ATQL_REFERENCE.md) · [SQL-Referenz](../docs/guides/sql-reference.md) · [DDL](../docs/sql/statements-ddl.md) · [Tabellen-Engines](../docs/reference/table-engines.md) · [Datentypen](../docs/reference/data-types.md) · [`system.*`-Tabellen](../docs/reference/system-tables.md) |
| **Erste Schritte** | [Installation](../docs/getting-started/installation.md) · [Schnellstart](../docs/getting-started/quickstart.md) · [Kernkonzepte](../docs/getting-started/concepts.md) · [SDKs & Ingest](../docs/getting-started/sdks-and-ingestion.md) · [WASM-Playground](../docs/playground.md) |
| **Protokolle & Werkzeuge** | [CLI-Referenz](../docs/interfaces/cli-reference.md) · [HTTP, REST & MCP](../docs/interfaces/http-rest-api.md) · [ClickHouse TCP](../docs/interfaces/clickhouse-native-tcp.md) · [PGwire & Flight SQL](../docs/interfaces/pgwire-and-flight-sql.md) · [TrajectDB Studio](../docs/guides/trajectdb-studio.md) |
| **Betrieb & Sicherheit** | [Produktionsbetrieb](../docs/operations/production-deployment.md) · [PostgreSQL-CDC](../docs/guides/postgresql-cdc.md) · [ClickHouse-Migration](../docs/MIGRATION_CLICKHOUSE.md) · [Backup & PITR](../docs/operations/backup-restore-pitr.md) · [Enterprise-Sicherheit](../docs/operations/enterprise-security.md) |
| **Architektur & Edge** | [Engine-Interna](../docs/architecture/engine-internals.md) · [Verlustfreie Kompression](../docs/architecture/lossless-compression.md) · [Edge- & Mobile-SDKs](../docs/getting-started/access.md) · [Entwickler-Cheatsheet](../docs/guides/developer-cheatsheet.md) |

---

## Mitwirken & Lizenz

Pull Requests, Fehlerberichte und Benchmark-Reproduktionen sind willkommen — siehe [CONTRIBUTING.md](../CONTRIBUTING.md), [SECURITY.md](../SECURITY.md) sowie den [CI-Workflow](../.github/workflows/ci.yml) für alle Qualitäts-Gates (`cargo audit`, `cargo deny`, Clippy, Integrations-/Protokoll-E2E-Tests, Helm- & Docker-Prüfungen).

Lizenziert unter der **Apache License 2.0** — siehe [LICENSE](../LICENSE) und [CHANGELOG.md](../CHANGELOG.md).
