<div align="center">

<img src="../docs/assets/hero-banner.png" alt="TrajectDB — ATQL(Agent Trajectory Query Language) 기반 단일 바이너리 Rust 데이터베이스" width="100%" />

<br/>

[English](../README.md) · [简体中文](./README.zh-CN.md) · [日本語](./README.ja.md) · **한국어** · [Español](./README.es.md) · [Français](./README.fr.md) · [Deutsch](./README.de.md) · [Português](./README.pt-BR.md) · [हिन्दी](./README.hi.md)

<br/>

[![Downloads](https://img.shields.io/github/downloads/future-agi/trajectdb/total?style=flat&label=Downloads&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/releases)
[![GitHub Stars](https://img.shields.io/github/stars/future-agi/trajectdb?style=flat&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/stargazers)
[![Release](https://img.shields.io/github/v/release/future-agi/trajectdb?style=flat&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/releases/latest)
[![CI](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml/badge.svg)](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/docs-future--agi.github.io%2Ftrajectdb-4F7BFF.svg?style=flat&labelColor=0C0F19)](https://future-agi.github.io/trajectdb/)
[![License](https://img.shields.io/badge/license-Apache--2.0-8FB0FF.svg?style=flat&labelColor=0C0F19)](../LICENSE)

<a href="../.github/workflows/ci.yml"><img src="../docs/assets/metrics/tests.svg" alt="Rust 소스 테스트 애트리뷰트 수" /></a>

<br/>

**TrajectDB — ATQL(*Agent Trajectory Query Language*) 기반의 단일 바이너리 Rust 데이터베이스.**

표준 ANSI PostgreSQL 및 ClickHouse SQL에 트래젝토리 패턴 매칭(`TRAJECTORY`), 실행 포렌식(`SHOW TREE`, `SHOW TIMELINE`, `DIFF TRAJECTORIES`, `REPLAY`, `ANALYZE CACHE`), 하이브리드 BM25 + 벡터 `RRF(...)`, 무(無)-ETL Parquet/Iceberg 조인을 네이티브로 확장했습니다 — 앱 내 임베디드, 브라우저(`< 215 KiB` WASM), 단일 노드, 또는 S3/GCS 환경 어디서나 실행됩니다.

<br/>

[**20초 만에 보는 ATQL**](#atql-in-20-seconds) · [**설치**](#install) · [**단일 바이너리인 이유**](#why-trajectdb) · [**빠른 시작**](#quickstart) · [**벤치마크**](#benchmarks) · [**TrajectDB Studio**](../docs/guides/trajectdb-studio.md) · [**WASM 플레이그라운드**](https://future-agi.github.io/trajectdb/playground/) · [**문서**](https://future-agi.github.io/trajectdb/)

</div>

---

## ATQL: Agent Trajectory Query Language

<a id="atql-in-20-seconds"></a>
### 20초 만에 보는 ATQL

멀티스텝 에이전트 트래젝토리 질의, 호출 트리 분석, 프롬프트 캐시 무효화 지점 추적, BM25 + 벡터 하이브리드 검색 융합, 실시간 스팬과 외부 Parquet/Iceberg 테이블 조인, 컴플라이언스 검증까지 단 하나의 SQL 방언으로 처리합니다([전체 ATQL 레퍼런스](../docs/sql/atql-and-ai-queries.md)):

<!-- illustrative -->
```sql
-- 1. 트래젝토리 패턴 매칭 + 외부 Parquet / Apache Iceberg v2 무-ETL 조인
-- serve 실행 시 --lake-local-root /data/lake (또는 S3/GCS용 --lake-mount) 지정
SELECT s.trace_id, s.model, e.score
FROM spans AS s
JOIN parquet('/data/lake/evals/') AS e ON s.trace_id = e.trace_id
WHERE s.TRAJECTORY 'AGENT -> TOOL(ERROR) >> LLM' AND e.score >= 0.85
LIMIT 20;

-- 2. 트레이스 포렌식, Merkle-DAG 프롬프트 캐시 진단 및 결정론적 리플레이
SHOW TREE '4bf92f3577b34da6a3ce929d0e0e4736';
ANALYZE CACHE '4bf92f3577b34da6a3ce929d0e0e4736';
REPLAY '4bf92f3577b34da6a3ce929d0e0e4736' FROM STEP 3;

-- 3. 하이브리드 BM25 + 벡터 검색 (Reciprocal Rank Fusion)
SELECT trace_id, name, RRF(BM25_SCORE('gateway timeout'), COSINE_DISTANCE(embedding, [0.12, 0.88, 0.05]), 60) AS score
FROM spans
WHERE project_id = 'prod_agent'
ORDER BY score DESC
LIMIT 10;

-- 4. 증분 스트리밍 롤업 뷰, 엄격한 데이터 주권(geo-residency) 및 오프라인 컴플라이언스 증명
CREATE ROLLUP VIEW hourly_model_stats
  BUCKET 1h GROUP BY model
  METRICS COUNT(*), SUM(cost_usd), DDSKETCH(duration_ms), HLL(trace_id);
SELECT * FROM rollup('hourly_model_stats');
SET GEO RESIDENCY POLICY 'eu_enterprise' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE STRICT;
VERIFY COMPLIANCE;
```

| ATQL 기능 | 구문 | 수행 역할 |
| :--- | :--- | :--- |
| **트래젝토리 매칭** | `WHERE TRAJECTORY 'AGENT -> TOOL(ERROR) >> LLM'` | 멀티턴 에이전트 실행 전반에 걸친 구조적 단계 매칭(`->`, `>>`, `{>=k}`) ([ATQL 가이드](../docs/sql/atql-and-ai-queries.md)). |
| **트레이스 포렌식 및 리플레이** | `SHOW TREE` · `SHOW TIMELINE` · `DIFF TRAJECTORIES` · `REPLAY ... FROM STEP n` | 호출 트리, 멀티모달 타임라인, LCS 트래젝토리 비교(diff), 결정론적 카세트 리플레이, CoW `BRANCH` 오버레이. |
| **프롬프트 캐시 진단** | `ANALYZE CACHE '<trace_id>'` · `prompt_cache_stats` | Merkle-DAG 접두사 중복 제거 및 턴 단위 프롬프트 캐시 무효화(bust) 정밀 탐지. |
| **하이브리드 검색** | `RRF(BM25_SCORE(...), COSINE_DISTANCE(...))` · `SEARCH_TEXT` · `SIMILAR_TO` | SQL 내부에서 직접 실행되는 테넌트 격리 `.ctidx` 전문 검색 및 `.tivf` RaBitQ 벡터 검색. |
| **레이크하우스, 롤업 및 거버넌스** | `JOIN parquet()` / `iceberg()` · `CREATE ROLLUP VIEW` · `VERIFY COMPLIANCE` | 무-ETL Parquet/Iceberg v2 조인, 스트리밍 DDSketch/HLL++ 롤업, RLVR `MINE DPO PAIRS`, 데이터 주권(geo-residency) 및 양자내성(PQ) 증명. |

---

<a id="install"></a>
## 설치

<!-- illustrative -->
```bash
# 사전 빌드 바이너리 (Linux amd64/arm64, macOS arm64 — SHA-256 검증 포함)
curl -fsSL https://raw.githubusercontent.com/future-agi/trajectdb/main/scripts/install.sh | bash

# Homebrew
brew install future-agi/tap/trajectdb

# Docker (멀티 아키텍처 amd64/arm64 — 로컬 루프백 데모; 공유 호스트에서는 TLS + API 키 활성화 권장)
docker run --rm -p 127.0.0.1:4318:4318 -p 127.0.0.1:5432:5432 -p 127.0.0.1:9000:9000 \
  -v trajectdb_data:/data ghcr.io/future-agi/trajectdb:latest serve --data /data \
  --bind 0.0.0.0:4318 --pg-bind 0.0.0.0:5432 --clickhouse-tcp-port 9000 --allow-insecure-bind

# 브라우저 IDE (TrajectDB Studio — Python 3 표준 라이브러리 사용, Node/npm 불필요)
TRAJECTDB_URL=http://127.0.0.1:4318 ./studio/install.sh --launch
```

**SDK 및 플랫폼:** `pip install trajectdb` · `npm install @future-agi/trajectdb` · `npm install @future-agi/trajectdb-edge` · `go get github.com/future-agi/trajectdb/sdk/go@v1.13.2` · [Windows, Cargo, Helm 및 오프라인 릴리스](../docs/getting-started/installation.md) · [릴리스 아티팩트](../docs/getting-started/access.md)

---

<a id="why-trajectdb"></a>
## 왜 TrajectDB인가?

AI 애플리케이션과 에이전트 플랫폼은 보통 여섯 개의 개별 시스템을 엮어 운영합니다: 스팬(span)을 위한 OLAP 클러스터, 로그 검색용 역색인 클러스터, 임베딩용 벡터 데이터베이스, PostgreSQL CDC 파이프라인, 원시 오브젝트 스토리지 덤프, 그리고 학습 데이터를 만들기 위한 Spark/Iceberg ETL 잡입니다.

TrajectDB는 이러한 워크로드를 S3, GCS 또는 MinIO 위에서 동작하는 단 하나의 Rust 바이너리와 ATQL 뒤로 통합합니다 — 동시에 네이티브 `pg-mirror` 논리적 복제(logical replication)를 통해 PostgreSQL을 OLTP 단일 진실 공급원(source of truth)으로 그대로 유지합니다.

<div align="center">
<img src="../docs/assets/why-trajectdb-architecture.png" alt="여섯 개의 개별 시스템과 단일 TrajectDB 바이너리 비교" width="100%" />
</div>

| 기능 영역 | 단일 바이너리에 포함된 구성 |
| :--- | :--- |
| **ATQL 및 AI 트래젝토리** | 네이티브 `TRAJECTORY` 패턴 매칭, `SHOW TREE`/`SHOW TIMELINE`/`REPLAY`, Merkle-DAG 접두사 중복 제거(`ANALYZE CACHE`), CoW 브랜치, 멀티모달 비디오/오디오/LiDAR, `DLPack` / `TDBDL1` RLVR 피더. |
| **컬럼형 OLAP 및 JSON** | 디스크 기반 `.ctseg` 테이블, 온라인 `ALTER TABLE`, `ASOF JOIN`, `TTL` 만료 삭제, 재귀 JSON 분해(shredding), SIMD 비트 정확 무손실 코덱(`BP128`, `ALP`, `ZDF3`, `FSST`). |
| **전문 및 벡터 검색** | `.ctidx` 역색인 전문 검색, `.tivf` IVF/RaBitQ 벡터 인덱스, 테넌트 격리가 적용된 SQL 하이브리드 검색 `RRF(BM25_SCORE, COSINE_DISTANCE)`. |
| **컴퓨팅-스토리지 분리** | NVMe 캐시 링을 갖춘 S3/GCS 기반 무상태 `trajectdb reader` 레플리카, Multi-Raft 샤드, 리전 간 WAN 복제, 엄격한 데이터 주권(geo-residency) 정책. |
| **프로토콜 호환 및 레이크하우스** | ClickHouse HTTP 및 Native TCP(`:9000`), PostgreSQL 와이어(`:5432`), OTLP gRPC 및 Arrow Flight SQL(`:4317`), Kafka/NATS 컨슈머, `pg-mirror` CDC, MCP JSON-RPC, Iceberg v2 / Parquet 조인. |
| **엣지, WASM 및 엔터프라이즈 보안** | 외부 의존성 없는 순수 Rust `--no-default-features --features edge` 빌드(`< 215 KiB` gzip WASM), 임베디드 `.tdb`, Swift/Kotlin/C++/ROS 2 SDK, PQ TLS 1.3(`ML-KEM-768`), KMS/HSM, TDE, 오프라인 `VERIFY COMPLIANCE`. |

<div align="center">
<img src="../docs/assets/trace-waterfall-demo.gif" alt="TrajectDB Trace Explorer, ATQL Trajectory SQL 및 무상태 오브젝트 스토리지 데모" width="96%" />
</div>

---

<a id="quickstart"></a>
## 빠른 시작

### 로컬 실행 및 검증 (CI에서 실제 실행)

소스에서 빌드(`cargo build --locked --release --bin trajectdb`)한 뒤 루프백에서 실행합니다. **인증을 구성하지 않으면 모든 로컬 호출자가 관리자 권한을 갖습니다** — 포트를 외부에 노출하기 전에 반드시 [인증 설정](../docs/getting-started/quickstart.md#enable-authentication)을 활성화하세요.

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

실행 중인 서버에 스트리밍 롤업 뷰와 데이터 주권 정책을 생성합니다:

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

서명된 컴플라이언스 번들을 검증하고, 로컬 노드를 종료한 뒤, 오프라인 BLAKE3 백업 및 무결성 검증을 수행합니다:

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

**와이어 프로토콜:** `:4318` HTTP / ATQL / MCP · `:5432` PostgreSQL 와이어(`psql`, BI 도구) · `:9000` ClickHouse Native TCP(`clickhouse-driver`) · `:4317` OTLP gRPC 및 Arrow Flight SQL. 브라우저에서 바로 ATQL을 실행해 보려면 [라이브 WASM 플레이그라운드](https://future-agi.github.io/trajectdb/playground/)를 이용해 보세요.

---

<a id="benchmarks"></a>
## 벤치마크

<div align="center">
<img src="../docs/assets/benchmark-comparison.png" alt="스토리지 사용량, 지연 시간, 클라우드 비용 전반의 TrajectDB 벤치마크 비교" width="100%" />
</div>

### 단일 노드 ARM64 스위트 요약 (`c4a-standard-16`, `query_cache = OFF`)

| 벤치마크 | 규모 | TrajectDB 결과 | 비교 대상 및 비고 |
| :--- | ---: | :--- | :--- |
| **[SearchBench 1B](../benchmarks/searchbench/gcp_1b_gcs_v3_c4a_standard_16.json)** ([스코어카드](../benchmarks/searchbench/SCORECARD_1B_GCP_V3_FINAL.md)) | `1B` 로그 | **`68.24 ms` 콜드 / `40.34 ms` 핫** 기하평균 (공통 `57`개 쿼리) | 콜드 수치에서 메타데이터 마운트 중앙값 `344.3 ms` 제외; 공개 AWS Datadog BYOC `515.2 ms` / `344.4 ms`; `NO_ORACLE` |
| **[ClickBench 100M](../benchmarks/clickbench/gcp_100m_c4a_standard_16.json)** | `100M` 행 | **`4.206 s` 핫** · `43.43 s` 콜드 합계 | 동일 VM DuckDB 2.0.1 대비 핫 `34 / 43`, 콜드 `36 / 43` 쿼리 우위 (`parity UNVERIFIED`) |
| **[JSONBench 100M](../benchmarks/jsonbench/gcp_100m_c4a_standard_16.json)** | `100M` JSON 문서 | **`0.716 s` 핫** · **`5.25 s` 콜드** 합계 | 동일 VM DuckDB 2.0.1의 두 구성 모두 대비 핫·콜드 `5 / 5` 전 쿼리 우위 |
| **[TPC-H SF10 (파생)](../benchmarks/tpch/runs/2026-12-15-c4a/README.md)** | `86.6M` 행 (`22Q`) | **`~0.80 s` 핫** · **`~15.65 s` 콜드** · `2.01 GiB` | 동일 VM DuckDB 2.0.1 대비 핫 `21 / 22`, 콜드 `21 / 22` 우위 (3회 반복, `22`개 모두 결과 일치); 공정 프로토콜 기준 핫 `16 / 22`, 콜드 `22`개 중 `7`~`8`개 우위; 공식 TPC-H 결과와 직접 비교 불가 ([차이점](../docs/benchmarks/tpch.md#deviations)) |
| **[VectorDBBench Cohere 1M](../benchmarks/ann/SCORECARD_COHERE_1M_GCP.md)** | `1,000,000 × 768d` | **`9,738 QPS @ 0.958 Recall@10`** | 임베디드 `.tivf` 인덱스 처리량 (TrajectDB 단독 측정; SQL 경로 미사용) |

### 동일 VM 검증 결과 (`GCP n2d-standard-32`, CI 아티팩트 검증 완료)

| 워크로드 및 아티팩트 | 비교 대상 | 캐시 드롭 | 결과 검증 | TrajectDB (지연 시간 · 스토리지 · 적재) | 비교 대상 (지연 시간 · 스토리지 · 적재) |
| --- | --- | --- | --- | --- | --- |
| [ClickBench 100M (43Q)](../benchmarks/clickbench/gcp_100m_n2d_standard_32.json) | DuckDB 2.0.1 (동일 VM) | 예 (OS 캐시 드롭) | DuckDB 대비 **43 / 43 PASS** (정확 일치 `34`, 동률 타이브레이크 `8`, 비정렬 `LIMIT` `1`) | 55,285.713 ms / 6,063.107 ms 콜드/핫 합계 · 10,772,371,913 bytes · 적재 시간 미기록 (`null`) | 84,404.384 ms / 11,576.59 ms 콜드/핫 합계 · 19,433,271,296 bytes · 79.759 s 적재 |
| [TPC-H SF10 (22Q)](../benchmarks/tpch/gcp_sf10_n2d_standard_32.json) | DuckDB 2.0.1 (동일 VM) | 아티팩트에 미기록 | DuckDB 대비 **22 / 22 PASS** (`max_rel_err <= 3.4e-15`) | 19,003.719 ms / 1,121.663 ms 콜드/핫 합계 · 2,158,235,238 bytes · 적재 시간 미기록 (`null`) | 26,901.61 ms / 1,772.796 ms 콜드/핫 합계 · 2,810,195,968 bytes · 19.241 s 적재 |
| [Multi-Agent 1M Hot SSD (24Q)](../benchmarks/prod_200x_suite/gcp_1m_hot_n2d_standard_32.json) | ClickHouse (동일 VM) | **아니요** (`caches_dropped: []`, 웜 OS 캐시) | 기준 정답 대비 **24 / 24 PASS** (허용 오차 검증) | 7.14 ms 1차 실행 / 2.88 ms 웜 P50 · 3.315 GB (`0.83x`) · 153.648 s 적재 (오프라인 `bulk-convert`) | 12.96 ms 1차 실행 / 13.44 ms 웜 P50 · 0.117 GB (`23.65x`) · 12.212 s 적재 (`spans_hot`) |
| [64-Client Soak](../benchmarks/soak/gcp_soak_64_n2d_standard_32.json) / [Cluster](../benchmarks/cluster/gcp_multinode_n2d_standard_32.json) | 단독 실행 | 해당 없음 | 오류 `0`건, 정확 일치 | Soak 643.4 QPS / Cluster 3,532.3 QPS | Soak: `query_cache: false` (히트 수 미집계); Cluster: `coord_query_cache_hits_delta: 0` (코디네이터 기준) |

> 전체 측정 방법론, 정직한 트레이드오프(DuckDB의 적재 속도가 더 빠르거나, 압축률이 높은 합성 페이로드에서 ClickHouse가 스토리지를 덜 사용하는 경우 포함), 오브젝트 스토리지 TCO, 재현 스크립트: **[벤치마크 결과 요약](../docs/benchmarks/results-summary.md)** · **[측정 방법론](../docs/benchmarks/methodology.md)** · **[Multi-Agent 스케일 vs ClickHouse](../docs/benchmarks/multi-agent-scale-vs-clickhouse.md)**.

---

## 문서

전체 매뉴얼은 **[future-agi.github.io/trajectdb](https://future-agi.github.io/trajectdb/)** 또는 저장소의 `docs/` 디렉터리에서 확인할 수 있습니다:

| 영역 | 주요 가이드 및 레퍼런스 |
| :--- | :--- |
| **ATQL 및 SQL** | [ATQL 및 AI 쿼리](../docs/sql/atql-and-ai-queries.md) · [ATQL 빠른 레퍼런스](../docs/ATQL_REFERENCE.md) · [SQL 레퍼런스](../docs/guides/sql-reference.md) · [DDL](../docs/sql/statements-ddl.md) · [테이블 엔진](../docs/reference/table-engines.md) · [데이터 타입](../docs/reference/data-types.md) · [`system.*` 테이블](../docs/reference/system-tables.md) |
| **시작하기** | [설치](../docs/getting-started/installation.md) · [빠른 시작](../docs/getting-started/quickstart.md) · [핵심 개념](../docs/getting-started/concepts.md) · [SDK 및 데이터 수집](../docs/getting-started/sdks-and-ingestion.md) · [WASM 플레이그라운드](../docs/playground.md) |
| **프로토콜 및 도구** | [CLI 레퍼런스](../docs/interfaces/cli-reference.md) · [HTTP, REST 및 MCP](../docs/interfaces/http-rest-api.md) · [ClickHouse TCP](../docs/interfaces/clickhouse-native-tcp.md) · [PGwire 및 Flight SQL](../docs/interfaces/pgwire-and-flight-sql.md) · [TrajectDB Studio](../docs/guides/trajectdb-studio.md) |
| **운영 및 보안** | [프로덕션 배포](../docs/operations/production-deployment.md) · [PostgreSQL CDC](../docs/guides/postgresql-cdc.md) · [ClickHouse 마이그레이션](../docs/MIGRATION_CLICKHOUSE.md) · [백업 및 PITR](../docs/operations/backup-restore-pitr.md) · [엔터프라이즈 보안](../docs/operations/enterprise-security.md) |
| **아키텍처 및 엣지** | [엔진 내부 구조](../docs/architecture/engine-internals.md) · [무손실 압축](../docs/architecture/lossless-compression.md) · [엣지 및 모바일 SDK](../docs/getting-started/access.md) · [개발자 치트시트](../docs/guides/developer-cheatsheet.md) |

---

## 기여 및 라이선스

Pull Request, 이슈 제보, 벤치마크 재현 결과 모두 환영합니다. 품질 게이트(`cargo audit`, `cargo deny`, Clippy, 통합/프로토콜 E2E, Helm 및 Docker 검증)는 [CONTRIBUTING.md](../CONTRIBUTING.md), [SECURITY.md](../SECURITY.md), [CI 워크플로](../.github/workflows/ci.yml)를 참고하세요.

**Apache License 2.0** 하에 배포됩니다 — [LICENSE](../LICENSE) 및 [CHANGELOG.md](../CHANGELOG.md)를 확인하세요.
