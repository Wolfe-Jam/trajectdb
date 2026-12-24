<div align="center">

<img src="../docs/assets/hero-banner.png" alt="TrajectDB — Base de datos Rust en un solo binario impulsada por ATQL (Agent Trajectory Query Language)" width="100%" />

<br/>

[English](../README.md) · [简体中文](./README.zh-CN.md) · [日本語](./README.ja.md) · [한국어](./README.ko.md) · **Español** · [Français](./README.fr.md) · [Deutsch](./README.de.md) · [Português](./README.pt-BR.md) · [हिन्दी](./README.hi.md)

<br/>

[![Downloads](https://img.shields.io/github/downloads/future-agi/trajectdb/total?style=flat&label=Downloads&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/releases)
[![GitHub Stars](https://img.shields.io/github/stars/future-agi/trajectdb?style=flat&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/stargazers)
[![Release](https://img.shields.io/github/v/release/future-agi/trajectdb?style=flat&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/releases/latest)
[![CI](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml/badge.svg)](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/docs-future--agi.github.io%2Ftrajectdb-4F7BFF.svg?style=flat&labelColor=0C0F19)](https://future-agi.github.io/trajectdb/)
[![License](https://img.shields.io/badge/license-Apache--2.0-8FB0FF.svg?style=flat&labelColor=0C0F19)](../LICENSE)

<a href="../.github/workflows/ci.yml"><img src="../docs/assets/metrics/tests.svg" alt="Recuento de atributos de prueba en el código fuente Rust" /></a>

<br/>

**TrajectDB — la base de datos Rust en un solo binario impulsada por ATQL (*Agent Trajectory Query Language*).**

SQL estándar ANSI de PostgreSQL y ClickHouse extendido de forma nativa con coincidencia de patrones de trayectorias (`TRAJECTORY`), análisis forense de ejecución (`SHOW TREE`, `SHOW TIMELINE`, `DIFF TRAJECTORIES`, `REPLAY`, `ANALYZE CACHE`), búsqueda híbrida BM25 + vectorial `RRF(...)` y joins sin ETL sobre Parquet/Iceberg — ejecutándose embebida, en el navegador (`< 215 KiB` WASM), en un solo nodo o sobre S3/GCS.

<br/>

[**ATQL en 20 segundos**](#atql-in-20-seconds) · [**Instalación**](#install) · [**Por qué un solo binario**](#why-trajectdb) · [**Inicio rápido**](#quickstart) · [**Benchmarks**](#benchmarks) · [**TrajectDB Studio**](../docs/guides/trajectdb-studio.md) · [**Playground WASM**](https://future-agi.github.io/trajectdb/playground/) · [**Documentación**](https://future-agi.github.io/trajectdb/)

</div>

---

## ATQL: Agent Trajectory Query Language

<a id="atql-in-20-seconds"></a>
### ATQL en 20 segundos

Consulta trayectorias de agentes de múltiples pasos, inspecciona árboles de llamadas, detecta invalidaciones de caché de prompts, combina búsqueda BM25 + vectorial, une spans en vivo con tablas externas Parquet/Iceberg y verifica el cumplimiento normativo — todo en un único dialecto SQL ([referencia completa de ATQL](../docs/sql/atql-and-ai-queries.md)):

<!-- illustrative -->
```sql
-- 1. Coincidencia de patrones de trayectorias + JOIN sin ETL con Parquet / Apache Iceberg v2 externos
-- Inicia serve con --lake-local-root /data/lake (o --lake-mount para S3/GCS)
SELECT s.trace_id, s.model, e.score
FROM spans AS s
JOIN parquet('/data/lake/evals/') AS e ON s.trace_id = e.trace_id
WHERE s.TRAJECTORY 'AGENT -> TOOL(ERROR) >> LLM' AND e.score >= 0.85
LIMIT 20;

-- 2. Análisis forense de trazas, diagnóstico de caché de prompts Merkle-DAG y reproducción determinista
SHOW TREE '4bf92f3577b34da6a3ce929d0e0e4736';
ANALYZE CACHE '4bf92f3577b34da6a3ce929d0e0e4736';
REPLAY '4bf92f3577b34da6a3ce929d0e0e4736' FROM STEP 3;

-- 3. Búsqueda híbrida BM25 + Vector (Reciprocal Rank Fusion)
SELECT trace_id, name, RRF(BM25_SCORE('gateway timeout'), COSINE_DISTANCE(embedding, [0.12, 0.88, 0.05]), 60) AS score
FROM spans
WHERE project_id = 'prod_agent'
ORDER BY score DESC
LIMIT 10;

-- 4. Vista rollup incremental en streaming, residencia geográfica estricta y prueba de cumplimiento sin conexión
CREATE ROLLUP VIEW hourly_model_stats
  BUCKET 1h GROUP BY model
  METRICS COUNT(*), SUM(cost_usd), DDSKETCH(duration_ms), HLL(trace_id);
SELECT * FROM rollup('hourly_model_stats');
SET GEO RESIDENCY POLICY 'eu_enterprise' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE STRICT;
VERIFY COMPLIANCE;
```

| Capacidad de ATQL | Sintaxis | Qué hace |
| :--- | :--- | :--- |
| **Coincidencia de trayectorias** | `WHERE TRAJECTORY 'AGENT -> TOOL(ERROR) >> LLM'` | Coincidencia estructural de pasos (`->`, `>>`, `{>=k}`) a través de ejecuciones de agentes multiturno ([guía de ATQL](../docs/sql/atql-and-ai-queries.md)). |
| **Análisis forense y reproducción** | `SHOW TREE` · `SHOW TIMELINE` · `DIFF TRAJECTORIES` · `REPLAY ... FROM STEP n` | Árboles de llamadas, líneas de tiempo multimodales, diferencias LCS entre trayectorias, reproducción determinista por casete y superposiciones CoW `BRANCH`. |
| **Diagnóstico de caché de prompts** | `ANALYZE CACHE '<trace_id>'` · `prompt_cache_stats` | Deduplicación de prefijos Merkle-DAG y detección exacta turno por turno de invalidaciones de caché de prompts. |
| **Búsqueda híbrida** | `RRF(BM25_SCORE(...), COSINE_DISTANCE(...))` · `SEARCH_TEXT` · `SIMILAR_TO` | Recuperación de texto completo `.ctidx` y vectorial RaBitQ `.tivf` con aislamiento por tenant directamente dentro de SQL. |
| **Lakehouse, rollups y gobernanza** | `JOIN parquet()` / `iceberg()` · `CREATE ROLLUP VIEW` · `VERIFY COMPLIANCE` | Joins sin ETL sobre Parquet/Iceberg v2, rollups en streaming DDSketch/HLL++, RLVR `MINE DPO PAIRS`, residencia geográfica y pruebas poscuánticas (PQ). |

---

<a id="install"></a>
## Instalación

<!-- illustrative -->
```bash
# Binario precompilado (Linux amd64/arm64, macOS arm64 — verifica SHA-256)
curl -fsSL https://raw.githubusercontent.com/future-agi/trajectdb/main/scripts/install.sh | bash

# Homebrew
brew install future-agi/tap/trajectdb

# Docker (multi-arch amd64/arm64 — demo local en loopback; habilita TLS + claves API en hosts compartidos)
docker run --rm -p 127.0.0.1:4318:4318 -p 127.0.0.1:5432:5432 -p 127.0.0.1:9000:9000 \
  -v trajectdb_data:/data ghcr.io/future-agi/trajectdb:latest serve --data /data \
  --bind 0.0.0.0:4318 --pg-bind 0.0.0.0:5432 --clickhouse-tcp-port 9000 --allow-insecure-bind

# IDE en el navegador (TrajectDB Studio — librería estándar de Python 3, sin Node/npm)
TRAJECTDB_URL=http://127.0.0.1:4318 ./studio/install.sh --launch
```

**SDKs y plataformas:** `pip install trajectdb` · `npm install @future-agi/trajectdb` · `npm install @future-agi/trajectdb-edge` · `go get github.com/future-agi/trajectdb/sdk/go@v1.13.2` · [Windows, Cargo, Helm y lanzamientos offline](../docs/getting-started/installation.md) · [Artefactos de lanzamiento](../docs/getting-started/access.md)

---

<a id="why-trajectdb"></a>
## ¿Por qué TrajectDB?

Las aplicaciones de IA y plataformas de agentes suelen ensamblar seis sistemas independientes: un clúster OLAP para spans, un clúster de índice invertido para búsqueda de logs, una base de datos vectorial para embeddings, un pipeline CDC de PostgreSQL, volcados en almacenamiento de objetos y trabajos ETL de Spark/Iceberg para datos de entrenamiento.

TrajectDB unifica todas esas cargas bajo ATQL en un único binario Rust sobre S3, GCS o MinIO — manteniendo a PostgreSQL como tu fuente de verdad OLTP mediante replicación lógica nativa con `pg-mirror`.

<div align="center">
<img src="../docs/assets/why-trajectdb-architecture.png" alt="Seis sistemas independientes frente a un único binario de TrajectDB" width="100%" />
</div>

| Capacidad | Qué incluye un solo binario |
| :--- | :--- |
| **ATQL y trayectorias de IA** | Coincidencia nativa de patrones `TRAJECTORY`, `SHOW TREE`/`SHOW TIMELINE`/`REPLAY`, deduplicación de prefijos Merkle-DAG (`ANALYZE CACHE`), ramas CoW, multimodalidad vídeo/audio/LiDAR y alimentadores RLVR `DLPack` / `TDBDL1`. |
| **OLAP columnar y JSON** | Tablas `.ctseg` respaldadas en disco, `ALTER TABLE` en línea, `ASOF JOIN`, expiración por `TTL`, descomposición recursiva de JSON (shredding) y códecs SIMD exactos a nivel de bit (`BP128`, `ALP`, `ZDF3`, `FSST`). |
| **Búsqueda de texto completo y vectorial** | Búsqueda de texto completo con índice invertido `.ctidx`, índice vectorial IVF/RaBitQ `.tivf` y búsqueda híbrida en SQL `RRF(BM25_SCORE, COSINE_DISTANCE)` con aislamiento por tenant. |
| **Separación de cómputo y almacenamiento** | Réplicas `trajectdb reader` sin estado sobre S3/GCS con anillos de caché NVMe, shards Multi-Raft, replicación WAN entre regiones y políticas estrictas de residencia geográfica. |
| **Compatibilidad de protocolos y Lakehouse** | ClickHouse HTTP y Native TCP (`:9000`), protocolo de red de PostgreSQL (`:5432`), OTLP gRPC y Arrow Flight SQL (`:4317`), consumidores Kafka/NATS, CDC `pg-mirror`, MCP JSON-RPC y joins con Iceberg v2 / Parquet. |
| **Edge, WASM y seguridad empresarial** | Compilación Rust pura sin dependencias `--no-default-features --features edge` (`< 215 KiB` WASM gzip), `.tdb` embebido, SDKs Swift/Kotlin/C++/ROS 2, PQ TLS 1.3 (`ML-KEM-768`), KMS/HSM, TDE y `VERIFY COMPLIANCE` sin conexión. |

<div align="center">
<img src="../docs/assets/trace-waterfall-demo.gif" alt="Demo de TrajectDB Trace Explorer, ATQL Trajectory SQL y almacenamiento de objetos sin estado" width="96%" />
</div>

---

<a id="quickstart"></a>
## Inicio rápido

### Ejecutar y verificar localmente (probado en CI)

Compila desde el código fuente (`cargo build --locked --release --bin trajectdb`) y ejecuta en loopback. **Sin autenticación configurada, cualquier cliente local tiene permisos de administrador** — habilita la [autenticación](../docs/getting-started/quickstart.md#enable-authentication) antes de exponer cualquier puerto.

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

Crea una vista rollup en streaming y una política de residencia geográfica en el servidor activo:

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

Verifica un paquete de cumplimiento firmado, detén el nodo local y ejecuta un respaldo BLAKE3 sin conexión junto con su verificación:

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

**Protocolos de red:** `:4318` HTTP / ATQL / MCP · `:5432` protocolo de red de PostgreSQL (`psql`, herramientas de BI) · `:9000` ClickHouse Native TCP (`clickhouse-driver`) · `:4317` OTLP gRPC y Arrow Flight SQL. Prueba ATQL en tu navegador en el [Playground WASM en vivo](https://future-agi.github.io/trajectdb/playground/).

---

<a id="benchmarks"></a>
## Benchmarks

<div align="center">
<img src="../docs/assets/benchmark-comparison.png" alt="Comparativa de benchmarks de TrajectDB en almacenamiento, latencia y coste en la nube" width="100%" />
</div>

### Resumen de la suite ARM64 en un solo nodo (`c4a-standard-16`, `query_cache = OFF`)

| Benchmark | Escala | Resultado de TrajectDB | Comparador y notas |
| :--- | ---: | :--- | :--- |
| **[SearchBench 1B](../benchmarks/searchbench/gcp_1b_gcs_v3_c4a_standard_16.json)** ([scorecard](../benchmarks/searchbench/SCORECARD_1B_GCP_V3_FINAL.md)) | `1B` logs | **`68.24 ms` frío / `40.34 ms` caliente** media geométrica (`57` consultas compartidas) | En frío excluye la mediana de `344.3 ms` del montaje de metadatos; AWS Datadog BYOC publicado `515.2 ms` / `344.4 ms`; `NO_ORACLE` |
| **[ClickBench 100M](../benchmarks/clickbench/gcp_100m_c4a_standard_16.json)** | `100M` filas | **`4.206 s` caliente** · `43.43 s` suma en frío | Más rápido en `34 / 43` en caliente y `36 / 43` en frío frente a DuckDB 2.0.1 en la misma VM (`parity UNVERIFIED`) |
| **[JSONBench 100M](../benchmarks/jsonbench/gcp_100m_c4a_standard_16.json)** | `100M` docs JSON | **`0.716 s` caliente** · **`5.25 s` frío** suma | Más rápido que ambas configuraciones de DuckDB 2.0.1 en la misma VM en `5 / 5` consultas tanto en frío como en caliente |
| **[TPC-H SF10 (derivado)](../benchmarks/tpch/runs/2026-12-15-c4a/README.md)** | `86.6M` filas (`22Q`) | **`~0.80 s` caliente** · **`~15.65 s` frío** · `2.01 GiB` | Gana en `21 / 22` en caliente y `21 / 22` en frío frente a DuckDB 2.0.1 en la misma VM (3 repeticiones, las `22` coinciden); `16 / 22` en caliente y de `7` a `8` de `22` en frío bajo el protocolo equitativo; no comparable con resultados TPC-H publicados ([desviaciones](../docs/benchmarks/tpch.md#deviations)) |
| **[VectorDBBench Cohere 1M](../benchmarks/ann/SCORECARD_COHERE_1M_GCP.md)** | `1,000,000 × 768d` | **`9,738 QPS @ 0.958 Recall@10`** | Rendimiento del índice `.tivf` embebido (solo TrajectDB; no usa la ruta SQL) |

### Resultados verificados en la misma VM (`GCP n2d-standard-32`, artefactos validados por CI)

| Carga de trabajo y artefacto | Comparador | Limpieza de caché | Verificación de resultados | TrajectDB (latencia · almacenamiento · carga) | Comparador (latencia · almacenamiento · carga) |
| --- | --- | --- | --- | --- | --- |
| [ClickBench 100M (43Q)](../benchmarks/clickbench/gcp_100m_n2d_standard_32.json) | DuckDB 2.0.1 (misma VM) | Sí (cachés del SO vaciadas) | **43 / 43 PASS** frente a DuckDB (`34` exactas, `8` desempate, `1` `LIMIT` sin orden) | 55,285.713 ms / 6,063.107 ms suma frío/caliente · 10,772,371,913 bytes · carga no capturada (`null`) | 84,404.384 ms / 11,576.59 ms suma frío/caliente · 19,433,271,296 bytes · 79.759 s carga |
| [TPC-H SF10 (22Q)](../benchmarks/tpch/gcp_sf10_n2d_standard_32.json) | DuckDB 2.0.1 (misma VM) | No registrado en el artefacto | **22 / 22 PASS** frente a DuckDB (`max_rel_err <= 3.4e-15`) | 19,003.719 ms / 1,121.663 ms suma frío/caliente · 2,158,235,238 bytes · carga no capturada (`null`) | 26,901.61 ms / 1,772.796 ms suma frío/caliente · 2,810,195,968 bytes · 19.241 s carga |
| [Multi-Agent 1M Hot SSD (24Q)](../benchmarks/prod_200x_suite/gcp_1m_hot_n2d_standard_32.json) | ClickHouse (misma VM) | **No** (`caches_dropped: []`, caché caliente del SO) | **24 / 24 PASS** frente a referencia (verificado con tolerancia) | 7.14 ms 1.ª ejecución / 2.88 ms P50 caliente · 3.315 GB (`0.83x`) · 153.648 s carga (`bulk-convert` offline) | 12.96 ms 1.ª ejecución / 13.44 ms P50 caliente · 0.117 GB (`23.65x`) · 12.212 s carga (`spans_hot`) |
| [64-Client Soak](../benchmarks/soak/gcp_soak_64_n2d_standard_32.json) / [Cluster](../benchmarks/cluster/gcp_multinode_n2d_standard_32.json) | Ejecuciones independientes | N/A | `0` errores, exacto | 643.4 QPS soak / 3,532.3 QPS clúster | Soak: `query_cache: false` (sin conteo de aciertos); Clúster: `coord_query_cache_hits_delta: 0` (solo coordinador) |

> Metodología completa, compromisos técnicos transparentes (incluidos los casos en que DuckDB carga más rápido o ClickHouse ocupa menos espacio con cargas sintéticas compactas), TCO en almacenamiento de objetos y scripts de reproducción: **[Resultados de benchmarks](../docs/benchmarks/results-summary.md)** · **[Metodología](../docs/benchmarks/methodology.md)** · **[Escala Multi-Agent frente a ClickHouse](../docs/benchmarks/multi-agent-scale-vs-clickhouse.md)**.

---

## Documentación

Consulta el manual completo en **[future-agi.github.io/trajectdb](https://future-agi.github.io/trajectdb/)** o directamente en `docs/`:

| Área | Guías y referencias clave |
| :--- | :--- |
| **ATQL y SQL** | [ATQL y consultas de IA](../docs/sql/atql-and-ai-queries.md) · [Referencia rápida de ATQL](../docs/ATQL_REFERENCE.md) · [Referencia SQL](../docs/guides/sql-reference.md) · [DDL](../docs/sql/statements-ddl.md) · [Motores de tabla](../docs/reference/table-engines.md) · [Tipos de datos](../docs/reference/data-types.md) · [Tablas `system.*`](../docs/reference/system-tables.md) |
| **Primeros pasos** | [Instalación](../docs/getting-started/installation.md) · [Inicio rápido](../docs/getting-started/quickstart.md) · [Conceptos básicos](../docs/getting-started/concepts.md) · [SDKs e ingesta](../docs/getting-started/sdks-and-ingestion.md) · [Playground WASM](../docs/playground.md) |
| **Protocolos y herramientas** | [Referencia CLI](../docs/interfaces/cli-reference.md) · [HTTP, REST y MCP](../docs/interfaces/http-rest-api.md) · [ClickHouse TCP](../docs/interfaces/clickhouse-native-tcp.md) · [PGwire y Flight SQL](../docs/interfaces/pgwire-and-flight-sql.md) · [TrajectDB Studio](../docs/guides/trajectdb-studio.md) |
| **Operaciones y seguridad** | [Despliegue en producción](../docs/operations/production-deployment.md) · [CDC de PostgreSQL](../docs/guides/postgresql-cdc.md) · [Migración desde ClickHouse](../docs/MIGRATION_CLICKHOUSE.md) · [Backup y PITR](../docs/operations/backup-restore-pitr.md) · [Seguridad empresarial](../docs/operations/enterprise-security.md) |
| **Arquitectura y Edge** | [Arquitectura interna del motor](../docs/architecture/engine-internals.md) · [Compresión sin pérdida](../docs/architecture/lossless-compression.md) · [SDKs Edge y móviles](../docs/getting-started/access.md) · [Guía rápida para desarrolladores](../docs/guides/developer-cheatsheet.md) |

---

## Contribuciones y licencia

Los pull requests, reportes de incidencias y reproducciones de benchmarks son bienvenidos — consulta [CONTRIBUTING.md](../CONTRIBUTING.md), [SECURITY.md](../SECURITY.md) y el [flujo de CI](../.github/workflows/ci.yml) para ver las puertas de calidad (`cargo audit`, `cargo deny`, Clippy, pruebas E2E de integración/protocolo y comprobaciones de Helm y Docker).

Publicado bajo la **Apache License 2.0** — consulta [LICENSE](../LICENSE) y [CHANGELOG.md](../CHANGELOG.md).
