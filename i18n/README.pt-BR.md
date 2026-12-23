<div align="center">

<img src="../docs/assets/hero-banner.png" alt="TrajectDB — Banco de dados em Rust em um único binário para trajetórias de agentes de IA, busca, vetores e OLAP" width="100%" />

<br/>

[English](../README.md) · [简体中文](./README.zh-CN.md) · [日本語](./README.ja.md) · [한국어](./README.ko.md) · [Español](./README.es.md) · [Français](./README.fr.md) · [Deutsch](./README.de.md) · **Português** · [हिन्दी](./README.hi.md)

<br/>

[![Downloads](https://img.shields.io/github/downloads/future-agi/trajectdb/total?style=flat&label=Downloads&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/releases)
[![GitHub Stars](https://img.shields.io/github/stars/future-agi/trajectdb?style=flat&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/stargazers)
[![Release](https://img.shields.io/github/v/release/future-agi/trajectdb?style=flat&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/releases/latest)
[![CI](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml/badge.svg)](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/docs-future--agi.github.io%2Ftrajectdb-4F7BFF.svg?style=flat&labelColor=0C0F19)](https://future-agi.github.io/trajectdb/)
[![License](https://img.shields.io/badge/license-Apache--2.0-8FB0FF.svg?style=flat&labelColor=0C0F19)](../LICENSE)

<a href="../.github/workflows/ci.yml"><img src="../docs/assets/metrics/tests.svg" alt="Contagem de atributos de teste no código-fonte Rust" /></a>

<br/>

**Um banco de dados em Rust em um único binário para trajetórias de agentes de IA, busca full-text, vetores e análise colunar.**

Roda embutido na sua aplicação, como um único nó servidor ou como um cluster distribuído apoiado em S3/GCS — falando ClickHouse TCP, protocolo wire do PostgreSQL, OTLP, Arrow Flight SQL e Apache Iceberg v2 de forma nativa.

<br/>

[**Instalação**](#install) · [**Início Rápido**](#quickstart) · [**Por que Um Único Binário**](#why-trajectdb) · [**Benchmarks**](#benchmarks) · [**TrajectDB Studio**](../docs/guides/trajectdb-studio.md) · [**Playground WASM**](https://future-agi.github.io/trajectdb/playground/) · [**Documentação**](https://future-agi.github.io/trajectdb/)

</div>

---

<a id="install"></a>
## Instalação

<!-- illustrative -->
```bash
# Binário pré-compilado (Linux amd64/arm64, macOS arm64 — verifica SHA-256)
curl -fsSL https://raw.githubusercontent.com/future-agi/trajectdb/main/scripts/install.sh | bash

# Homebrew
brew install future-agi/tap/trajectdb

# Docker (multi-arch amd64/arm64 — demo local em loopback; habilite TLS + chaves de API em hosts compartilhados)
docker run --rm -p 127.0.0.1:4318:4318 -p 127.0.0.1:5432:5432 -p 127.0.0.1:9000:9000 \
  -v trajectdb_data:/data ghcr.io/future-agi/trajectdb:latest serve --data /data \
  --bind 0.0.0.0:4318 --pg-bind 0.0.0.0:5432 --clickhouse-tcp-port 9000 --allow-insecure-bind

# IDE no navegador (TrajectDB Studio — biblioteca padrão do Python 3, sem Node/npm)
TRAJECTDB_URL=http://127.0.0.1:4318 ./studio/install.sh --launch
```

**SDKs e Plataformas:** `pip install trajectdb` · `npm install @future-agi/trajectdb` · `npm install @future-agi/trajectdb-edge` · `go get github.com/future-agi/trajectdb/sdk/go@v1.13.0` · [Windows, Cargo, Helm e Releases Offline](../docs/getting-started/installation.md) · [Artefatos de Release](../docs/getting-started/access.md)

---

<a id="why-trajectdb"></a>
## Por que o TrajectDB?

Aplicações de IA e plataformas de agentes normalmente precisam costurar seis sistemas distintos: um cluster OLAP para spans, um cluster de índice invertido para busca em logs, um banco vetorial para embeddings, um pipeline CDC de PostgreSQL, dumps brutos em object storage e jobs ETL em Spark/Iceberg para dados de treinamento.

O TrajectDB consolida essas cargas de trabalho analíticas, de busca, vetores, trajetórias e espelhamento CDC em um único binário Rust sobre S3, GCS ou MinIO — mantendo o PostgreSQL como sua fonte da verdade OLTP por meio da replicação lógica nativa do `pg-mirror`.

<div align="center">
<img src="../docs/assets/why-trajectdb-architecture.png" alt="Seis sistemas separados versus um único binário TrajectDB" width="100%" />
</div>

| Capacidade | O que Vem em Um Único Binário |
| :--- | :--- |
| **OLAP Colunar e JSON** | Tabelas `.ctseg` em disco, `ALTER TABLE` online, `ASOF JOIN`, remoção por `TTL`, fragmentação recursiva de JSON e codecs SIMD exatos em bits (`BP128`, `ALP`, `ZDF3`, `FSST`). |
| **Busca Full-Text e Vetorial** | Busca full-text invertida `.ctidx`, índice vetorial IVF/RaBitQ `.tivf` e busca híbrida em SQL `RRF(BM25_SCORE, COSINE_DISTANCE)` com isolamento por tenant. |
| **Trajetórias de IA e RLVR** | Deduplicação de prefixos via Merkle-DAG, correspondência nativa de padrões SQL `TRAJECTORY`, branches CoW, linhagem de compactação de contexto, mídia multimodal (vídeo/áudio/LiDAR) e alimentadores `DLPack` / `TDBDL1`. |
| **Separação Computação-Armazenamento** | Réplicas stateless `trajectdb reader` sobre S3/GCS com anéis de cache NVMe, shards Multi-Raft, replicação WAN entre regiões e políticas estritas de residência geográfica. |
| **Compatibilidade de Protocolos e Lakehouse** | ClickHouse HTTP e Native TCP (`:9000`), protocolo wire do PostgreSQL (`:5432`), OTLP gRPC e Arrow Flight SQL (`:4317`), consumidores Kafka/NATS, CDC `pg-mirror`, MCP JSON-RPC e joins com Iceberg v2 / Parquet. |
| **Edge, WASM e Segurança Corporativa** | Build Rust puro sem dependências `--no-default-features --features edge` (`< 215 KiB` WASM gzip), `.tdb` embutido, SDKs Swift/Kotlin/C++/ROS 2, TLS 1.3 pós-quântico (`ML-KEM-768`), KMS/HSM, TDE e `VERIFY COMPLIANCE` offline. |

<div align="center">
<img src="../docs/assets/trace-waterfall-demo.gif" alt="Demonstração do TrajectDB Trace Explorer, Trajectory SQL e Object Storage Stateless" width="96%" />
</div>

---

<a id="quickstart"></a>
## Início Rápido

### SQL em 20 Segundos

O TrajectDB oferece SQL padrão junto com correspondência de padrões de trajetória, busca híbrida, joins zero-ETL com Parquet/Iceberg, visões de rollup incrementais e controles de conformidade:

<!-- illustrative -->
```sql
-- Busca híbrida BM25 + Vetorial (Reciprocal Rank Fusion)
SELECT trace_id, name, RRF(BM25_SCORE('gateway timeout'), COSINE_DISTANCE(embedding, [0.12, 0.88, 0.05]), 60) AS score
FROM spans
WHERE project_id = 'prod_agent'
ORDER BY score DESC
LIMIT 10;

-- JOIN zero-ETL entre spans em tempo real e Parquet / Apache Iceberg v2 externos
-- Inicie o serve com --lake-local-root /data/lake (ou --lake-mount para S3/GCS)
SELECT s.trace_id, s.model, e.score
FROM spans AS s
JOIN parquet('/data/lake/evals/') AS e ON s.trace_id = e.trace_id
WHERE s.TRAJECTORY 'AGENT -> TOOL(ERROR) >> LLM' AND e.score >= 0.85
LIMIT 20;

-- Visão de rollup incremental em streaming (quantis DDSketch + traces distintos HLL++)
CREATE ROLLUP VIEW hourly_model_stats
  BUCKET 1h GROUP BY model
  METRICS COUNT(*), SUM(cost_usd), DDSKETCH(duration_ms), HLL(trace_id);
SELECT * FROM rollup('hourly_model_stats');

-- Política estrita de residência geográfica e verificação de conformidade offline
SET GEO RESIDENCY POLICY 'eu_enterprise' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE STRICT;
VERIFY COMPLIANCE;
```

### Executar e Verificar Localmente (Executado no CI)

Compile a partir do código-fonte (`cargo build --locked --release --bin trajectdb`) e execute em loopback. **Sem autenticação configurada, qualquer cliente local tem acesso de administrador** — habilite a [autenticação](../docs/getting-started/quickstart.md#enable-authentication) antes de expor qualquer porta.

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

Crie uma visão de rollup em streaming e uma política de residência geográfica no servidor em execução:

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

Verifique um pacote assinado de conformidade, encerre o nó local e execute um backup BLAKE3 offline + verificação:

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

**Protocolos Wire:** `:4318` HTTP / SQL / MCP · `:5432` PostgreSQL wire (`psql`, ferramentas de BI) · `:9000` ClickHouse Native TCP (`clickhouse-driver`) · `:4317` OTLP gRPC e Arrow Flight SQL. Teste o motor sem backend direto no navegador no [Playground WASM Ao Vivo](https://future-agi.github.io/trajectdb/playground/).

---

<a id="benchmarks"></a>
## Benchmarks

<div align="center">
<img src="../docs/assets/benchmark-comparison.png" alt="Comparação de benchmarks do TrajectDB em volume de armazenamento, latência e custo em nuvem" width="100%" />
</div>

### Resumo da Suíte Single-Node ARM64 (`c4a-standard-16`, `query_cache = OFF`)

| Benchmark | Escala | Resultado TrajectDB | Comparador e Notas |
| :--- | ---: | :--- | :--- |
| **[SearchBench 1B](../benchmarks/searchbench/gcp_1b_gcs_v3_c4a_standard_16.json)** ([scorecard](../benchmarks/searchbench/SCORECARD_1B_GCP_V3_FINAL.md)) | `1B` logs | **`68.24 ms` frio / `40.34 ms` quente** (média geométrica em `57` consultas compartilhadas) | Frio exclui `344.3 ms` de montagem mediana de metadados; AWS Datadog BYOC publicado `515.2 ms` / `344.4 ms`; `NO_ORACLE` |
| **[ClickBench 100M](../benchmarks/clickbench/gcp_100m_c4a_standard_16.json)** | `100M` linhas | **`4.206 s` quente** · `43.43 s` soma a frio | Mais rápido em `34 / 43` a quente e `36 / 43` a frio vs DuckDB 2.0.1 na mesma VM (`parity UNVERIFIED`) |
| **[JSONBench 100M](../benchmarks/jsonbench/gcp_100m_c4a_standard_16.json)** | `100M` docs JSON | **`0.716 s` quente** · **`5.25 s` soma a frio** | Mais rápido que ambas as configurações do DuckDB 2.0.1 na mesma VM em `5 / 5` consultas a quente e a frio |
| **[TPC-H SF10 (derivado)](../benchmarks/tpch/runs/2026-12-15-c4a/README.md)** | `86.6M` linhas (`22Q`) | **`~0.80 s` quente** · **`~15.65 s` frio** · `2.01 GiB` | `21 / 22` vitórias a quente e `21 / 22` a frio vs DuckDB 2.0.1 na mesma VM (3 repetições, todas as `22` conferem); `16 / 22` a quente e `7` a `8` de `22` a frio sob o protocolo justo; não comparável a resultados TPC-H publicados ([desvios](../docs/benchmarks/tpch.md#deviations)) |
| **[VectorDBBench Cohere 1M](../benchmarks/ann/SCORECARD_COHERE_1M_GCP.md)** | `1,000,000 × 768d` | **`9,738 QPS @ 0.958 Recall@10`** | Vazão do índice `.tivf` embutido (apenas TrajectDB; caminho SQL não utilizado) |

### Resultados Verificados na Mesma VM (`GCP n2d-standard-32`, artefatos verificados no CI)

| Carga de trabalho e artefato | Comparador | Limpeza de cache | Verificação de resultados | TrajectDB (latência · armazenamento · carga) | Comparador (latência · armazenamento · carga) |
| --- | --- | --- | --- | --- | --- |
| [ClickBench 100M (43Q)](../benchmarks/clickbench/gcp_100m_n2d_standard_32.json) | DuckDB 2.0.1 (mesma VM) | Sim (caches do SO limpos) | **43 / 43 PASS** vs DuckDB (`34` exatas, `8` desempate, `1` `LIMIT` sem ordenação) | 55,285.713 ms / 6,063.107 ms soma frio/quente · 10,772,371,913 bytes · carga não capturada (`null`) | 84,404.384 ms / 11,576.59 ms soma frio/quente · 19,433,271,296 bytes · 79.759 s carga |
| [TPC-H SF10 (22Q)](../benchmarks/tpch/gcp_sf10_n2d_standard_32.json) | DuckDB 2.0.1 (mesma VM) | Não registrada no artefato | **22 / 22 PASS** vs DuckDB (`max_rel_err <= 3.4e-15`) | 19,003.719 ms / 1,121.663 ms soma frio/quente · 2,158,235,238 bytes · carga não capturada (`null`) | 26,901.61 ms / 1,772.796 ms soma frio/quente · 2,810,195,968 bytes · 19.241 s carga |
| [Multi-Agent 1M Hot SSD (24Q)](../benchmarks/prod_200x_suite/gcp_1m_hot_n2d_standard_32.json) | ClickHouse (mesma VM) | **Não** (`caches_dropped: []`, cache do SO aquecido) | **24 / 24 PASS** vs referência (verificado com tolerância) | 7.14 ms 1ª exec. / 2.88 ms P50 aquecido · 3.315 GB (`0.83x`) · 153.648 s carga (`bulk-convert` offline) | 12.96 ms 1ª exec. / 13.44 ms P50 aquecido · 0.117 GB (`23.65x`) · 12.212 s carga (`spans_hot`) |
| [Soak 64 Clientes](../benchmarks/soak/gcp_soak_64_n2d_standard_32.json) / [Cluster](../benchmarks/cluster/gcp_multinode_n2d_standard_32.json) | Execuções independentes | N/A | `0` erros, exato | 643.4 QPS soak / 3,532.3 QPS cluster | Soak: `query_cache: false` (sem contagem de hits); Cluster: `coord_query_cache_hits_delta: 0` (apenas coordenador) |

> Metodologia completa, trade-offs transparentes (incluindo cenários em que o DuckDB carrega mais rápido ou o ClickHouse ocupa menos espaço em payloads sintéticos compactos), TCO em object storage e scripts de reprodução: **[Resultados de Benchmarks](../docs/benchmarks/results-summary.md)** · **[Metodologia](../docs/benchmarks/methodology.md)** · **[Escala Multi-Agente vs ClickHouse](../docs/benchmarks/multi-agent-scale-vs-clickhouse.md)**.

---

## Documentação

Navegue pelo manual completo em **[future-agi.github.io/trajectdb](https://future-agi.github.io/trajectdb/)** ou diretamente em `docs/`:

| Área | Guias e Referências Principais |
| :--- | :--- |
| **Primeiros Passos** | [Instalação](../docs/getting-started/installation.md) · [Início Rápido](../docs/getting-started/quickstart.md) · [Conceitos Fundamentais](../docs/getting-started/concepts.md) · [SDKs e Ingestão](../docs/getting-started/sdks-and-ingestion.md) · [Playground WASM](../docs/playground.md) |
| **SQL e Modelo de Dados** | [Referência SQL](../docs/guides/sql-reference.md) · [DDL](../docs/sql/statements-ddl.md) · [ATQL e Consultas de IA](../docs/sql/atql-and-ai-queries.md) · [Motores de Tabela](../docs/reference/table-engines.md) · [Tipos de Dados](../docs/reference/data-types.md) · [Tabelas `system.*`](../docs/reference/system-tables.md) |
| **Protocolos e Ferramentas** | [Referência CLI](../docs/interfaces/cli-reference.md) · [HTTP, REST e MCP](../docs/interfaces/http-rest-api.md) · [ClickHouse TCP](../docs/interfaces/clickhouse-native-tcp.md) · [PGwire e Flight SQL](../docs/interfaces/pgwire-and-flight-sql.md) · [TrajectDB Studio](../docs/guides/trajectdb-studio.md) |
| **Operações e Segurança** | [Implantação em Produção](../docs/operations/production-deployment.md) · [CDC de PostgreSQL](../docs/guides/postgresql-cdc.md) · [Migração do ClickHouse](../docs/MIGRATION_CLICKHOUSE.md) · [Backup e PITR](../docs/operations/backup-restore-pitr.md) · [Segurança Corporativa](../docs/operations/enterprise-security.md) |
| **Arquitetura e Edge** | [Arquitetura Interna do Motor](../docs/architecture/engine-internals.md) · [Compressão Sem Perdas](../docs/architecture/lossless-compression.md) · [SDKs Edge e Mobile](../docs/getting-started/access.md) · [Guia Rápido para Desenvolvedores](../docs/guides/developer-cheatsheet.md) |

---

## Contribuição e Licença

Pull requests, relatos de issues e reproduções de benchmarks são bem-vindos — consulte [CONTRIBUTING.md](../CONTRIBUTING.md), [SECURITY.md](../SECURITY.md) e o [workflow de CI](../.github/workflows/ci.yml) para conhecer os critérios de qualidade (`cargo audit`, `cargo deny`, Clippy, testes E2E de integração/protocolos e verificações de Helm e Docker).

Licenciado sob a **Apache License 2.0** — consulte [LICENSE](../LICENSE) e [CHANGELOG.md](../CHANGELOG.md).
