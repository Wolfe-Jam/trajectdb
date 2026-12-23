<div align="center">

<img src="../docs/assets/hero-banner.png" alt="TrajectDB — 由 ATQL（Agent 轨迹查询语言）驱动的单二进制 Rust 数据库" width="100%" />

<br/>

[English](../README.md) · **简体中文** · [日本語](./README.ja.md) · [한국어](./README.ko.md) · [Español](./README.es.md) · [Français](./README.fr.md) · [Deutsch](./README.de.md) · [Português](./README.pt-BR.md) · [हिन्दी](./README.hi.md)

<br/>

[![Downloads](https://img.shields.io/github/downloads/future-agi/trajectdb/total?style=flat&label=Downloads&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/releases)
[![GitHub Stars](https://img.shields.io/github/stars/future-agi/trajectdb?style=flat&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/stargazers)
[![Release](https://img.shields.io/github/v/release/future-agi/trajectdb?style=flat&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/releases/latest)
[![CI](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml/badge.svg)](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/docs-future--agi.github.io%2Ftrajectdb-4F7BFF.svg?style=flat&labelColor=0C0F19)](https://future-agi.github.io/trajectdb/)
[![License](https://img.shields.io/badge/license-Apache--2.0-8FB0FF.svg?style=flat&labelColor=0C0F19)](../LICENSE)

<a href="../.github/workflows/ci.yml"><img src="../docs/assets/metrics/tests.svg" alt="Rust 源码测试属性计数" /></a>

<br/>

**TrajectDB — 由 ATQL（*Agent 轨迹查询语言*）驱动的单二进制 Rust 数据库。**

在标准 ANSI PostgreSQL 与 ClickHouse SQL 之上原生扩展轨迹模式匹配（`TRAJECTORY`）、执行取证（`SHOW TREE`、`SHOW TIMELINE`、`DIFF TRAJECTORIES`、`REPLAY`、`ANALYZE CACHE`）、BM25 + 向量混合检索 `RRF(...)` 与零 ETL 的 Parquet/Iceberg 联邦关联 — 既可嵌入式运行、在浏览器中运行（`< 215 KiB` WASM），也可单节点部署或直接运行于 S3/GCS 之上。

<br/>

[**20 秒体验 ATQL**](#atql-in-20-seconds) · [**安装**](#install) · [**为什么选择单二进制**](#why-trajectdb) · [**快速上手**](#quickstart) · [**性能基准**](#benchmarks) · [**TrajectDB Studio**](../docs/guides/trajectdb-studio.md) · [**WASM 在线体验**](https://future-agi.github.io/trajectdb/playground/) · [**文档**](https://future-agi.github.io/trajectdb/)

</div>

---

## ATQL：Agent 轨迹查询语言

<a id="atql-in-20-seconds"></a>
### 20 秒体验 ATQL

在同一门 SQL 方言中即可完成多步 Agent 轨迹查询、调用树审查、Prompt 缓存失效定位、BM25 + 向量混合检索、实时 Span 与外部 Parquet/Iceberg 表的联邦关联以及合规管控（详见[完整 ATQL 参考](../docs/sql/atql-and-ai-queries.md)）：

<!-- illustrative -->
```sql
-- 1. 轨迹模式匹配 + 外部 Parquet / Apache Iceberg v2 零 ETL 关联查询
-- 启动 serve 时指定 --lake-local-root /data/lake（或针对 S3/GCS 使用 --lake-mount）
SELECT s.trace_id, s.model, e.score
FROM spans AS s
JOIN parquet('/data/lake/evals/') AS e ON s.trace_id = e.trace_id
WHERE s.TRAJECTORY 'AGENT -> TOOL(ERROR) >> LLM' AND e.score >= 0.85
LIMIT 20;

-- 2. Trace 取证、Merkle-DAG Prompt 缓存诊断与确定性回放
SHOW TREE '4bf92f3577b34da6a3ce929d0e0e4736';
ANALYZE CACHE '4bf92f3577b34da6a3ce929d0e0e4736';
REPLAY '4bf92f3577b34da6a3ce929d0e0e4736' FROM STEP 3;

-- 3. BM25 + 向量混合检索（倒数排名融合 RRF）
SELECT trace_id, name, RRF(BM25_SCORE('gateway timeout'), COSINE_DISTANCE(embedding, [0.12, 0.88, 0.05]), 60) AS score
FROM spans
WHERE project_id = 'prod_agent'
ORDER BY score DESC
LIMIT 10;

-- 4. 增量流式汇总视图、严格地域驻留策略与离线合规证明
CREATE ROLLUP VIEW hourly_model_stats
  BUCKET 1h GROUP BY model
  METRICS COUNT(*), SUM(cost_usd), DDSKETCH(duration_ms), HLL(trace_id);
SELECT * FROM rollup('hourly_model_stats');
SET GEO RESIDENCY POLICY 'eu_enterprise' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE STRICT;
VERIFY COMPLIANCE;
```

| ATQL 能力 | 语法 | 核心作用 |
| :--- | :--- | :--- |
| **轨迹模式匹配** | `WHERE TRAJECTORY 'AGENT -> TOOL(ERROR) >> LLM'` | 跨多轮 Agent 执行过程进行结构化步骤匹配（`->`、`>>`、`{>=k}`）（详见 [ATQL 指南](../docs/sql/atql-and-ai-queries.md)）。 |
| **Trace 取证与回放** | `SHOW TREE` · `SHOW TIMELINE` · `DIFF TRAJECTORIES` · `REPLAY ... FROM STEP n` | 调用树展示、多模态时间线、LCS 轨迹差异比对、确定性录制回放（cassette replay）以及写时复制（CoW）`BRANCH` 叠加层。 |
| **Prompt 缓存诊断** | `ANALYZE CACHE '<trace_id>'` · `prompt_cache_stats` | Merkle-DAG 前缀去重，并逐轮精准定位 Prompt 缓存失效原因。 |
| **混合检索** | `RRF(BM25_SCORE(...), COSINE_DISTANCE(...))` · `SEARCH_TEXT` · `SIMILAR_TO` | 直接在 SQL 内完成具备租户隔离的 `.ctidx` 全文检索与 `.tivf` RaBitQ 向量检索。 |
| **湖仓一体、汇总视图与合规治理** | `JOIN parquet()` / `iceberg()` · `CREATE ROLLUP VIEW` · `VERIFY COMPLIANCE` | 零 ETL 的 Parquet/Iceberg v2 关联查询、流式 DDSketch/HLL++ 汇总视图、RLVR `MINE DPO PAIRS`、数据地域驻留策略与后量子（PQ）合规证明。 |

---

<a id="install"></a>
## 安装

<!-- illustrative -->
```bash
# 预编译二进制（Linux amd64/arm64、macOS arm64 — 自动校验 SHA-256）
curl -fsSL https://raw.githubusercontent.com/future-agi/trajectdb/main/scripts/install.sh | bash

# Homebrew
brew install future-agi/tap/trajectdb

# Docker（多架构 amd64/arm64 — 本地回环演示；在共享主机上请启用 TLS 与 API 密钥）
docker run --rm -p 127.0.0.1:4318:4318 -p 127.0.0.1:5432:5432 -p 127.0.0.1:9000:9000 \
  -v trajectdb_data:/data ghcr.io/future-agi/trajectdb:latest serve --data /data \
  --bind 0.0.0.0:4318 --pg-bind 0.0.0.0:5432 --clickhouse-tcp-port 9000 --allow-insecure-bind

# 浏览器 IDE（TrajectDB Studio — 基于 Python 3 标准库，无需 Node/npm）
TRAJECTDB_URL=http://127.0.0.1:4318 ./studio/install.sh --launch
```

**SDK 与多平台支持：** `pip install trajectdb` · `npm install @future-agi/trajectdb` · `npm install @future-agi/trajectdb-edge` · `go get github.com/future-agi/trajectdb/sdk/go@v1.13.2` · [Windows、Cargo、Helm 与离线发行版](../docs/getting-started/installation.md) · [发行版产物](../docs/getting-started/access.md)

---

<a id="why-trajectdb"></a>
## 为什么选择 TrajectDB？

构建 AI 应用与 Agent 平台时，工程团队往往不得不拼凑六套独立系统：存 Span 的 OLAP 集群、搜日志的倒排索引集群、存 Embedding 的向量数据库、PostgreSQL CDC 管道、原始对象存储落盘，以及面向训练数据的 Spark/Iceberg ETL 作业。

TrajectDB 通过 ATQL 将上述负载统一收敛进单个 Rust 二进制中，直接运行在 S3、GCS 或 MinIO 之上；同时借助原生 `pg-mirror` 逻辑复制继续以 PostgreSQL 作为您的 OLTP 单一事实来源。

<div align="center">
<img src="../docs/assets/why-trajectdb-architecture.png" alt="六套独立系统对比单个 TrajectDB 二进制" width="100%" />
</div>

| 能力模块 | 单二进制开箱即得 |
| :--- | :--- |
| **ATQL 与 AI 轨迹** | 原生 `TRAJECTORY` 模式匹配、`SHOW TREE`/`SHOW TIMELINE`/`REPLAY`、Merkle-DAG 前缀去重（`ANALYZE CACHE`）、写时复制（CoW）分支、视频/音频/LiDAR 多模态数据，以及 `DLPack` / `TDBDL1` RLVR 训练数据加载器。 |
| **列式 OLAP 与 JSON** | 磁盘持久化 `.ctseg` 表、在线 `ALTER TABLE`、`ASOF JOIN`、`TTL` 自动淘汰、递归 JSON 拆解（JSON shredding），以及 SIMD 比特级精确编解码（`BP128`、`ALP`、`ZDF3`、`FSST`）。 |
| **全文与向量检索** | `.ctidx` 倒排全文索引、`.tivf` IVF/RaBitQ 向量索引，以及带租户隔离的 SQL 混合检索 `RRF(BM25_SCORE, COSINE_DISTANCE)`。 |
| **存算分离** | 基于 S3/GCS 且配备 NVMe 缓存环的无状态 `trajectdb reader` 副本、Multi-Raft 分片、跨区域 WAN 复制，以及严格的数据地域驻留策略。 |
| **协议兼容与湖仓一体** | ClickHouse HTTP 与原生 TCP（`:9000`）、PostgreSQL 线协议（`:5432`）、OTLP gRPC 与 Arrow Flight SQL（`:4317`）、Kafka/NATS 消费者、`pg-mirror` CDC、MCP JSON-RPC，以及 Iceberg v2 / Parquet 联邦关联。 |
| **边缘、WASM 与企业级安全** | 零依赖纯 Rust `--no-default-features --features edge` 构建（gzip 压缩 WASM `< 215 KiB`）、嵌入式 `.tdb`、Swift/Kotlin/C++/ROS 2 SDK、后量子 TLS 1.3（`ML-KEM-768`）、KMS/HSM、TDE 与离线 `VERIFY COMPLIANCE`。 |

<div align="center">
<img src="../docs/assets/trace-waterfall-demo.gif" alt="TrajectDB Trace Explorer、ATQL 轨迹 SQL 与无状态对象存储演示" width="96%" />
</div>

---

<a id="quickstart"></a>
## 快速上手

### 本地运行与验证（CI 实际执行）

从源码编译（`cargo build --locked --release --bin trajectdb`）并在本地回环地址启动。**未配置身份认证时，任意本地调用方均拥有管理员权限** — 对外暴露端口前请务必启用[身份认证](../docs/getting-started/quickstart.md#enable-authentication)。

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

在运行中的节点上创建流式汇总视图与地域驻留策略：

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

校验签名合规包，停止本地节点，并执行离线 BLAKE3 备份与完整性校验：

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

**线协议端口：** `:4318` HTTP / ATQL / MCP · `:5432` PostgreSQL 线协议（`psql`、BI 工具）· `:9000` ClickHouse 原生 TCP（`clickhouse-driver`）· `:4317` OTLP gRPC 与 Arrow Flight SQL。您也可以在[在线 WASM Playground](https://future-agi.github.io/trajectdb/playground/)中直接于浏览器体验 ATQL。

---

<a id="benchmarks"></a>
## 性能基准

<div align="center">
<img src="../docs/assets/benchmark-comparison.png" alt="TrajectDB 在存储占用、查询延迟与云成本维度的基准测试对比" width="100%" />
</div>

### 单节点 ARM64 基准套件汇总（`c4a-standard-16`，`query_cache = OFF`）

| 基准测试 | 数据规模 | TrajectDB 结果 | 对比基线与说明 |
| :--- | ---: | :--- | :--- |
| **[SearchBench 1B](../benchmarks/searchbench/gcp_1b_gcs_v3_c4a_standard_16.json)** ([评分卡](../benchmarks/searchbench/SCORECARD_1B_GCP_V3_FINAL.md)) | `1B` 条日志 | **冷查询 `68.24 ms` / 热查询 `40.34 ms`** 几何均值（`57` 条共享查询） | 冷查询不含 `344.3 ms` 中位元数据挂载耗时；公开的 AWS Datadog BYOC 数据为 `515.2 ms` / `344.4 ms`；`NO_ORACLE` |
| **[ClickBench 100M](../benchmarks/clickbench/gcp_100m_c4a_standard_16.json)** | `100M` 行 | **热查询总计 `4.206 s`** · 冷查询总计 `43.43 s` | 对比同机 DuckDB 2.0.1，热查询 `34 / 43` 项更快，冷查询 `36 / 43` 项更快（`parity UNVERIFIED`） |
| **[JSONBench 100M](../benchmarks/jsonbench/gcp_100m_c4a_standard_16.json)** | `100M` 份 JSON 文档 | **热查询总计 `0.716 s`** · **冷查询总计 `5.25 s`** | 在全部 `5 / 5` 条冷热查询上均快于同机两种 DuckDB 2.0.1 配置 |
| **[TPC-H SF10（衍生基准）](../benchmarks/tpch/runs/2026-12-15-c4a/README.md)** | `86.6M` 行（`22Q`） | **热查询 `~0.80 s`** · **冷查询 `~15.65 s`** · `2.01 GiB` | 对比同机 DuckDB 2.0.1（重复 3 轮，全部 `22` 项结果一致），热查询 `21 / 22` 胜出、冷查询 `21 / 22` 胜出；公平协议下为热查询 `16 / 22`、冷查询 `7` 至 `8 / 22`；不可直接与官方公布的 TPC-H 结果对比（详见[差异说明](../docs/benchmarks/tpch.md#deviations)） |
| **[VectorDBBench Cohere 1M](../benchmarks/ann/SCORECARD_COHERE_1M_GCP.md)** | `1,000,000 × 768d` | **`9,738 QPS @ 0.958 Recall@10`** | 嵌入式 `.tivf` 索引吞吐（仅测 TrajectDB；未经过 SQL 路径） |

### 同机复现验证结果（`GCP n2d-standard-32`，由 CI 校验产物）

| 负载与产物 | 对比引擎 | 清理缓存 | 结果校验 | TrajectDB（延迟 · 存储 · 导入） | 对比引擎（延迟 · 存储 · 导入） |
| --- | --- | --- | --- | --- | --- |
| [ClickBench 100M (43Q)](../benchmarks/clickbench/gcp_100m_n2d_standard_32.json) | DuckDB 2.0.1（同机） | 是（已清空 OS 缓存） | 对比 DuckDB **43 / 43 PASS**（`34` 精确一致、`8` 同分排序差异、`1` 无序 `LIMIT`） | 冷/热总计 55,285.713 ms / 6,063.107 ms · 10,772,371,913 bytes · 未记录导入耗时（`null`） | 冷/热总计 84,404.384 ms / 11,576.59 ms · 19,433,271,296 bytes · 导入 79.759 s |
| [TPC-H SF10 (22Q)](../benchmarks/tpch/gcp_sf10_n2d_standard_32.json) | DuckDB 2.0.1（同机） | 产物未记录 | 对比 DuckDB **22 / 22 PASS**（`max_rel_err <= 3.4e-15`） | 冷/热总计 19,003.719 ms / 1,121.663 ms · 2,158,235,238 bytes · 未记录导入耗时（`null`） | 冷/热总计 26,901.61 ms / 1,772.796 ms · 2,810,195,968 bytes · 导入 19.241 s |
| [Multi-Agent 1M Hot SSD (24Q)](../benchmarks/prod_200x_suite/gcp_1m_hot_n2d_standard_32.json) | ClickHouse（同机） | **否**（`caches_dropped: []`，OS 缓存预热态） | 对比基准真值 **24 / 24 PASS**（容差校验通过） | 首轮 7.14 ms / 预热 P50 2.88 ms · 3.315 GB（`0.83x`）· 导入 153.648 s（离线 `bulk-convert`） | 首轮 12.96 ms / 预热 P50 13.44 ms · 0.117 GB（`23.65x`）· 导入 12.212 s（`spans_hot`） |
| [64 客户端长稳压测](../benchmarks/soak/gcp_soak_64_n2d_standard_32.json) / [多节点集群](../benchmarks/cluster/gcp_multinode_n2d_standard_32.json) | 独立压测 | N/A | `0` 错误，结果精确 | 长稳压测 643.4 QPS / 集群 3,532.3 QPS | 长稳压测：`query_cache: false`（无命中计数）；集群：`coord_query_cache_hits_delta: 0`（仅协调节点） |

> 完整评测方法论、客观取舍（包括 DuckDB 导入更快或 ClickHouse 在紧凑合成负载下体积更小的场景）、对象存储 TCO 测算及复现脚本，请查阅：**[基准测试结果总览](../docs/benchmarks/results-summary.md)** · **[评测方法论](../docs/benchmarks/methodology.md)** · **[多 Agent 规模化对比 ClickHouse](../docs/benchmarks/multi-agent-scale-vs-clickhouse.md)**。

---

## 文档导航

访问完整在线手册 **[future-agi.github.io/trajectdb](https://future-agi.github.io/trajectdb/)**，或直接查阅仓库中的 `docs/` 目录：

| 主题领域 | 核心指南与参考 |
| :--- | :--- |
| **ATQL 与 SQL** | [ATQL 与 AI 查询](../docs/sql/atql-and-ai-queries.md) · [ATQL 速查参考](../docs/ATQL_REFERENCE.md) · [SQL 参考](../docs/guides/sql-reference.md) · [DDL 语句](../docs/sql/statements-ddl.md) · [表引擎](../docs/reference/table-engines.md) · [数据类型](../docs/reference/data-types.md) · [`system.*` 系统表](../docs/reference/system-tables.md) |
| **入门指南** | [安装指南](../docs/getting-started/installation.md) · [快速上手](../docs/getting-started/quickstart.md) · [核心概念](../docs/getting-started/concepts.md) · [SDK 与数据写入](../docs/getting-started/sdks-and-ingestion.md) · [WASM Playground](../docs/playground.md) |
| **协议与工具** | [CLI 参考](../docs/interfaces/cli-reference.md) · [HTTP、REST 与 MCP](../docs/interfaces/http-rest-api.md) · [ClickHouse TCP](../docs/interfaces/clickhouse-native-tcp.md) · [PGwire 与 Flight SQL](../docs/interfaces/pgwire-and-flight-sql.md) · [TrajectDB Studio](../docs/guides/trajectdb-studio.md) |
| **运维与安全** | [生产环境部署](../docs/operations/production-deployment.md) · [PostgreSQL CDC](../docs/guides/postgresql-cdc.md) · [从 ClickHouse 迁移](../docs/MIGRATION_CLICKHOUSE.md) · [备份与时间点恢复（PITR）](../docs/operations/backup-restore-pitr.md) · [企业级安全](../docs/operations/enterprise-security.md) |
| **架构与边缘计算** | [引擎内部原理](../docs/architecture/engine-internals.md) · [无损压缩](../docs/architecture/lossless-compression.md) · [边缘与移动端 SDK](../docs/getting-started/access.md) · [开发者速查手册](../docs/guides/developer-cheatsheet.md) |

---

## 参与贡献与许可证

欢迎提交 Pull Request、Issue 反馈与基准测试复现结果 — 质量门禁（`cargo audit`、`cargo deny`、Clippy、集成与协议 E2E 测试、Helm 与 Docker 检查）详见 [CONTRIBUTING.md](../CONTRIBUTING.md)、[SECURITY.md](../SECURITY.md) 与 [CI 工作流](../.github/workflows/ci.yml)。

本项目采用 **Apache License 2.0** 许可证开源 — 详见 [LICENSE](../LICENSE) 与 [CHANGELOG.md](../CHANGELOG.md)。
