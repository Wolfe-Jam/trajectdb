<div align="center">

<img src="../docs/assets/hero-banner.png" alt="TrajectDB — ATQL (Agent Trajectory Query Language) द्वारा संचालित सिंगल-बाइनरी Rust डेटाबेस" width="100%" />

<br/>

[English](../README.md) · [简体中文](./README.zh-CN.md) · [日本語](./README.ja.md) · [한국어](./README.ko.md) · [Español](./README.es.md) · [Français](./README.fr.md) · [Deutsch](./README.de.md) · [Português](./README.pt-BR.md) · **हिन्दी**

<br/>

[![Downloads](https://img.shields.io/github/downloads/future-agi/trajectdb/total?style=flat&label=Downloads&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/releases)
[![GitHub Stars](https://img.shields.io/github/stars/future-agi/trajectdb?style=flat&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/stargazers)
[![Release](https://img.shields.io/github/v/release/future-agi/trajectdb?style=flat&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/releases/latest)
[![CI](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml/badge.svg)](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/docs-future--agi.github.io%2Ftrajectdb-4F7BFF.svg?style=flat&labelColor=0C0F19)](https://future-agi.github.io/trajectdb/)
[![License](https://img.shields.io/badge/license-Apache--2.0-8FB0FF.svg?style=flat&labelColor=0C0F19)](../LICENSE)

<a href="../.github/workflows/ci.yml"><img src="../docs/assets/metrics/tests.svg" alt="Rust सोर्स टेस्ट एट्रिब्यूट की संख्या" /></a>

<br/>

**TrajectDB — ATQL (*Agent Trajectory Query Language*) द्वारा संचालित सिंगल-बाइनरी Rust डेटाबेस।**

स्टैंडर्ड ANSI PostgreSQL और ClickHouse SQL, जिसे नेटिव रूप से ट्रेजेक्टरी पैटर्न मैचिंग (`TRAJECTORY`), एक्ज़ीक्यूशन फ़ॉरेंसिक्स (`SHOW TREE`, `SHOW TIMELINE`, `DIFF TRAJECTORIES`, `REPLAY`, `ANALYZE CACHE`), हाइब्रिड BM25 + वेक्टर `RRF(...)` और ज़ीरो-ETL Parquet/Iceberg जॉइन्स के साथ विस्तारित किया गया है — यह एम्बेडेड, ब्राउज़र में (`< 215 KiB` WASM), एकल नोड के रूप में या S3/GCS पर चलता है।

<br/>

[**20 सेकंड में ATQL**](#atql-in-20-seconds) · [**इंस्टॉल**](#install) · [**एक ही बाइनरी क्यों**](#why-trajectdb) · [**क्विकस्टार्ट**](#quickstart) · [**बेंचमार्क**](#benchmarks) · [**TrajectDB Studio**](../docs/guides/trajectdb-studio.md) · [**WASM प्लेग्राउंड**](https://future-agi.github.io/trajectdb/playground/) · [**डॉक्यूमेंटेशन**](https://future-agi.github.io/trajectdb/)

</div>

---

## ATQL: Agent Trajectory Query Language

<a id="atql-in-20-seconds"></a>
### 20 सेकंड में ATQL

मल्टी-स्टेप एजेंट ट्रेजेक्टरीज़ क्वेरी करें, कॉल ट्री की जाँच करें, प्रॉम्प्ट-कैश बस्ट का सटीक पता लगाएँ, BM25 + वेक्टर सर्च को जोड़ें, लाइव spans को बाहरी Parquet/Iceberg टेबल्स के साथ जॉइन करें और कम्प्लायंस लागू करें — सब कुछ एक ही SQL डायलेक्ट में ([पूर्ण ATQL संदर्भ](../docs/sql/atql-and-ai-queries.md)):

<!-- illustrative -->
```sql
-- 1. ट्रेजेक्टरी पैटर्न मैचिंग + बाहरी Parquet / Apache Iceberg v2 के साथ ज़ीरो-ETL JOIN
-- serve को --lake-local-root /data/lake (या S3/GCS के लिए --lake-mount) के साथ शुरू करें
SELECT s.trace_id, s.model, e.score
FROM spans AS s
JOIN parquet('/data/lake/evals/') AS e ON s.trace_id = e.trace_id
WHERE s.TRAJECTORY 'AGENT -> TOOL(ERROR) >> LLM' AND e.score >= 0.85
LIMIT 20;

-- 2. ट्रेस फ़ॉरेंसिक्स, Merkle-DAG प्रॉम्प्ट-कैश डायग्नोस्टिक्स और डिटरमिनिस्टिक रीप्ले
SHOW TREE '4bf92f3577b34da6a3ce929d0e0e4736';
ANALYZE CACHE '4bf92f3577b34da6a3ce929d0e0e4736';
REPLAY '4bf92f3577b34da6a3ce929d0e0e4736' FROM STEP 3;

-- 3. हाइब्रिड BM25 + वेक्टर सर्च (Reciprocal Rank Fusion)
SELECT trace_id, name, RRF(BM25_SCORE('gateway timeout'), COSINE_DISTANCE(embedding, [0.12, 0.88, 0.05]), 60) AS score
FROM spans
WHERE project_id = 'prod_agent'
ORDER BY score DESC
LIMIT 10;

-- 4. इंक्रीमेंटल स्ट्रीमिंग रोलअप व्यू, सख़्त जियो-रेज़िडेंसी और ऑफ़लाइन कम्प्लायंस प्रमाण
CREATE ROLLUP VIEW hourly_model_stats
  BUCKET 1h GROUP BY model
  METRICS COUNT(*), SUM(cost_usd), DDSKETCH(duration_ms), HLL(trace_id);
SELECT * FROM rollup('hourly_model_stats');
SET GEO RESIDENCY POLICY 'eu_enterprise' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE STRICT;
VERIFY COMPLIANCE;
```

| ATQL क्षमता | सिंटैक्स | यह क्या करता है |
| :--- | :--- | :--- |
| **ट्रेजेक्टरी मैचिंग** | `WHERE TRAJECTORY 'AGENT -> TOOL(ERROR) >> LLM'` | मल्टी-टर्न एजेंट रन में संरचनात्मक चरण मैचिंग (`->`, `>>`, `{>=k}`) ([ATQL गाइड](../docs/sql/atql-and-ai-queries.md))। |
| **ट्रेस फ़ॉरेंसिक्स और रीप्ले** | `SHOW TREE` · `SHOW TIMELINE` · `DIFF TRAJECTORIES` · `REPLAY ... FROM STEP n` | कॉल ट्री, मल्टीमोडल टाइमलाइन, LCS ट्रेजेक्टरी डिफ़, डिटरमिनिस्टिक कैसेट रीप्ले और CoW `BRANCH` ओवरलेज़। |
| **प्रॉम्प्ट-कैश डायग्नोस्टिक्स** | `ANALYZE CACHE '<trace_id>'` · `prompt_cache_stats` | Merkle-DAG प्रीफ़िक्स डीडुप्लीकेशन और प्रॉम्प्ट-कैश बस्ट की सटीक टर्न-बाय-टर्न पहचान। |
| **हाइब्रिड सर्च** | `RRF(BM25_SCORE(...), COSINE_DISTANCE(...))` · `SEARCH_TEXT` · `SIMILAR_TO` | सीधे SQL के अंदर टेनेंट-आइसोलेटेड `.ctidx` फ़ुल-टेक्स्ट और `.tivf` RaBitQ वेक्टर रिट्रीवल। |
| **लेकहाउस, रोलअप्स और गवर्नेंस** | `JOIN parquet()` / `iceberg()` · `CREATE ROLLUP VIEW` · `VERIFY COMPLIANCE` | ज़ीरो-ETL Parquet/Iceberg v2 जॉइन्स, स्ट्रीमिंग DDSketch/HLL++ रोलअप्स, RLVR `MINE DPO PAIRS`, जियो-रेज़िडेंसी और PQ प्रमाण। |

---

<a id="install"></a>
## इंस्टॉल

<!-- illustrative -->
```bash
# प्री-बिल्ट बाइनरी (Linux amd64/arm64, macOS arm64 — SHA-256 सत्यापित करता है)
curl -fsSL https://raw.githubusercontent.com/future-agi/trajectdb/main/scripts/install.sh | bash

# Homebrew
brew install future-agi/tap/trajectdb

# Docker (multi-arch amd64/arm64 — लोकल loopback डेमो; साझा होस्ट के लिए TLS + API कीज़ सक्षम करें)
docker run --rm -p 127.0.0.1:4318:4318 -p 127.0.0.1:5432:5432 -p 127.0.0.1:9000:9000 \
  -v trajectdb_data:/data ghcr.io/future-agi/trajectdb:latest serve --data /data \
  --bind 0.0.0.0:4318 --pg-bind 0.0.0.0:5432 --clickhouse-tcp-port 9000 --allow-insecure-bind

# ब्राउज़र IDE (TrajectDB Studio — Python 3 stdlib, Node/npm की ज़रूरत नहीं)
TRAJECTDB_URL=http://127.0.0.1:4318 ./studio/install.sh --launch
```

**SDKs और प्लेटफ़ॉर्म:** `pip install trajectdb` · `npm install @future-agi/trajectdb` · `npm install @future-agi/trajectdb-edge` · `go get github.com/future-agi/trajectdb/sdk/go@v1.13.2` · [Windows, Cargo, Helm और ऑफ़लाइन रिलीज़](../docs/getting-started/installation.md) · [रिलीज़ आर्टिफ़ैक्ट्स](../docs/getting-started/access.md)

---

<a id="why-trajectdb"></a>
## TrajectDB क्यों?

AI एप्लिकेशन और एजेंट प्लेटफ़ॉर्म को आम तौर पर छह अलग-अलग सिस्टम जोड़कर चलाना पड़ता है: spans के लिए OLAP क्लस्टर, लॉग सर्च के लिए इनवर्टेड-इंडेक्स क्लस्टर, एम्बेडिंग्स के लिए वेक्टर डेटाबेस, PostgreSQL CDC पाइपलाइन, रॉ ऑब्जेक्ट-स्टोरेज डंप्स, और ट्रेनिंग डेटा के लिए Spark/Iceberg ETL जॉब्स।

TrajectDB इन सभी वर्कलोड को S3, GCS या MinIO के ऊपर एक ही Rust बाइनरी में ATQL के तहत एकीकृत करता है — और नेटिव `pg-mirror` लॉजिकल रेप्लिकेशन के ज़रिए PostgreSQL को आपका OLTP सोर्स ऑफ़ ट्रुथ बनाए रखता है।

<div align="center">
<img src="../docs/assets/why-trajectdb-architecture.png" alt="छह अलग सिस्टम बनाम एक TrajectDB बाइनरी" width="100%" />
</div>

| क्षमता | एक ही बाइनरी में क्या मिलता है |
| :--- | :--- |
| **ATQL और AI ट्रेजेक्टरीज़** | नेटिव `TRAJECTORY` पैटर्न मैचिंग, `SHOW TREE`/`SHOW TIMELINE`/`REPLAY`, Merkle-DAG प्रीफ़िक्स डीडुप्लीकेशन (`ANALYZE CACHE`), CoW ब्रांचेज़, मल्टीमोडल वीडियो/ऑडियो/LiDAR, और `DLPack` / `TDBDL1` RLVR फ़ीडर्स। |
| **कॉलमनर OLAP और JSON** | डिस्क-बैक्ड `.ctseg` टेबल्स, ऑनलाइन `ALTER TABLE`, `ASOF JOIN`, `TTL` एविक्शन, रिकर्सिव JSON श्रेडिंग और SIMD बिट-एग्ज़ैक्ट कोडेक्स (`BP128`, `ALP`, `ZDF3`, `FSST`)। |
| **फ़ुल-टेक्स्ट और वेक्टर सर्च** | `.ctidx` इनवर्टेड फ़ुल-टेक्स्ट सर्च, `.tivf` IVF/RaBitQ वेक्टर इंडेक्स, और टेनेंट आइसोलेशन के साथ SQL हाइब्रिड `RRF(BM25_SCORE, COSINE_DISTANCE)`। |
| **कंप्यूट-स्टोरेज सेपरेशन** | NVMe कैश रिंग्स के साथ S3/GCS पर स्टेटलेस `trajectdb reader` रेप्लिकाज़, Multi-Raft शार्ड्स, क्रॉस-रीजन WAN रेप्लिकेशन और सख़्त जियो-रेज़िडेंसी नीतियाँ। |
| **वायर पैरिटी और लेकहाउस** | ClickHouse HTTP और Native TCP (`:9000`), PostgreSQL wire (`:5432`), OTLP gRPC और Arrow Flight SQL (`:4317`), Kafka/NATS कंज्यूमर्स, `pg-mirror` CDC, MCP JSON-RPC, और Iceberg v2 / Parquet जॉइन्स। |
| **एज, WASM और एंटरप्राइज़ सुरक्षा** | ज़ीरो-डिपेंडेंसी प्योर-Rust `--no-default-features --features edge` बिल्ड (`< 215 KiB` gzip WASM), एम्बेडेड `.tdb`, Swift/Kotlin/C++/ROS 2 SDKs, PQ TLS 1.3 (`ML-KEM-768`), KMS/HSM, TDE और ऑफ़लाइन `VERIFY COMPLIANCE`। |

<div align="center">
<img src="../docs/assets/trace-waterfall-demo.gif" alt="TrajectDB Trace Explorer, ATQL Trajectory SQL और स्टेटलेस ऑब्जेक्ट स्टोरेज डेमो" width="96%" />
</div>

---

<a id="quickstart"></a>
## क्विकस्टार्ट

### लोकल रूप से चलाएँ और सत्यापित करें (CI में निष्पादित)

सोर्स से बिल्ड करें (`cargo build --locked --release --bin trajectdb`) और loopback पर चलाएँ। **ऑथेंटिकेशन कॉन्फ़िगर किए बिना किसी भी लोकल कॉलर को एडमिनिस्ट्रेटर एक्सेस मिलता है** — कोई भी पोर्ट एक्सपोज़ करने से पहले [ऑथेंटिकेशन](../docs/getting-started/quickstart.md#enable-authentication) सक्षम करें।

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

चलते हुए सर्वर पर एक स्ट्रीमिंग रोलअप व्यू और एक जियो-रेज़िडेंसी नीति बनाएँ:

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

एक साइन्ड कम्प्लायंस बंडल सत्यापित करें, लोकल नोड बंद करें, और ऑफ़लाइन BLAKE3 बैकअप + सत्यापन चलाएँ:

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

**वायर प्रोटोकॉल:** `:4318` HTTP / ATQL / MCP · `:5432` PostgreSQL wire (`psql`, BI टूल्स) · `:9000` ClickHouse Native TCP (`clickhouse-driver`) · `:4317` OTLP gRPC और Arrow Flight SQL। सीधे अपने ब्राउज़र में ATQL आज़माएँ: [लाइव WASM प्लेग्राउंड](https://future-agi.github.io/trajectdb/playground/)।

---

<a id="benchmarks"></a>
## बेंचमार्क

<div align="center">
<img src="../docs/assets/benchmark-comparison.png" alt="स्टोरेज फ़ुटप्रिंट, लेटेंसी और क्लाउड लागत के आधार पर TrajectDB बेंचमार्क तुलना" width="100%" />
</div>

### सिंगल-नोड ARM64 सूट सारांश (`c4a-standard-16`, `query_cache = OFF`)

| बेंचमार्क | स्केल | TrajectDB परिणाम | तुलना और टिप्पणियाँ |
| :--- | ---: | :--- | :--- |
| **[SearchBench 1B](../benchmarks/searchbench/gcp_1b_gcs_v3_c4a_standard_16.json)** ([स्कोरकार्ड](../benchmarks/searchbench/SCORECARD_1B_GCP_V3_FINAL.md)) | `1B` लॉग्स | **`68.24 ms` कोल्ड / `40.34 ms` हॉट** जियोमीन (`57` साझा क्वेरीज़) | कोल्ड में `344.3 ms` मीडियन मेटाडेटा माउंट शामिल नहीं; प्रकाशित AWS Datadog BYOC `515.2 ms` / `344.4 ms`; `NO_ORACLE` |
| **[ClickBench 100M](../benchmarks/clickbench/gcp_100m_c4a_standard_16.json)** | `100M` पंक्तियाँ | **`4.206 s` हॉट** · `43.43 s` कोल्ड योग | समान VM पर DuckDB 2.0.1 की तुलना में `34 / 43` हॉट और `36 / 43` कोल्ड पर तेज़ (`parity UNVERIFIED`) |
| **[JSONBench 100M](../benchmarks/jsonbench/gcp_100m_c4a_standard_16.json)** | `100M` JSON डॉक्स | **`0.716 s` हॉट** · **`5.25 s` कोल्ड** योग | समान VM पर दोनों DuckDB 2.0.1 सेटअप से हॉट और कोल्ड दोनों में `5 / 5` क्वेरीज़ पर तेज़ |
| **[TPC-H SF10 (व्युत्पन्न)](../benchmarks/tpch/runs/2026-12-15-c4a/README.md)** | `86.6M` पंक्तियाँ (`22Q`) | **`~0.80 s` हॉट** · **`~15.65 s` कोल्ड** · `2.01 GiB` | समान VM पर DuckDB 2.0.1 के मुकाबले `21 / 22` हॉट और `21 / 22` कोल्ड जीत (3 दोहराव, सभी `22` मेल खाते हैं); फेयर प्रोटोकॉल के तहत `16 / 22` हॉट और `22` में से `7` से `8` कोल्ड; प्रकाशित TPC-H परिणामों से तुलनीय नहीं ([विचलन](../docs/benchmarks/tpch.md#deviations)) |
| **[VectorDBBench Cohere 1M](../benchmarks/ann/SCORECARD_COHERE_1M_GCP.md)** | `1,000,000 × 768d` | **`9,738 QPS @ 0.958 Recall@10`** | एम्बेडेड `.tivf` इंडेक्स थ्रूपुट (केवल TrajectDB; SQL पाथ का उपयोग नहीं) |

### समान VM पर सत्यापित परिणाम (`GCP n2d-standard-32`, CI द्वारा आर्टिफ़ैक्ट-सत्यापित)

| वर्कलोड और आर्टिफ़ैक्ट | तुलनात्मक इंजन | कैश ड्रॉप | परिणाम जाँच | TrajectDB (लेटेंसी · स्टोरेज · लोड) | तुलनात्मक इंजन (लेटेंसी · स्टोरेज · लोड) |
| --- | --- | --- | --- | --- | --- |
| [ClickBench 100M (43Q)](../benchmarks/clickbench/gcp_100m_n2d_standard_32.json) | DuckDB 2.0.1 (समान VM) | हाँ (OS कैश ड्रॉप किए गए) | **43 / 43 PASS** vs DuckDB (`34` सटीक, `8` टाई-ब्रेक, `1` अनऑर्डर्ड `LIMIT`) | 55,285.713 ms / 6,063.107 ms कोल्ड/हॉट योग · 10,772,371,913 bytes · लोड कैप्चर नहीं (`null`) | 84,404.384 ms / 11,576.59 ms कोल्ड/हॉट योग · 19,433,271,296 bytes · 79.759 s लोड |
| [TPC-H SF10 (22Q)](../benchmarks/tpch/gcp_sf10_n2d_standard_32.json) | DuckDB 2.0.1 (समान VM) | आर्टिफ़ैक्ट में दर्ज नहीं | **22 / 22 PASS** vs DuckDB (`max_rel_err <= 3.4e-15`) | 19,003.719 ms / 1,121.663 ms कोल्ड/हॉट योग · 2,158,235,238 bytes · लोड कैप्चर नहीं (`null`) | 26,901.61 ms / 1,772.796 ms कोल्ड/हॉट योग · 2,810,195,968 bytes · 19.241 s लोड |
| [Multi-Agent 1M Hot SSD (24Q)](../benchmarks/prod_200x_suite/gcp_1m_hot_n2d_standard_32.json) | ClickHouse (समान VM) | **नहीं** (`caches_dropped: []`, वार्म OS कैश) | **24 / 24 PASS** vs ग्राउंड ट्रुथ (टॉलरेंस-सत्यापित) | 7.14 ms 1st-run / 2.88 ms वार्म P50 · 3.315 GB (`0.83x`) · 153.648 s लोड (ऑफ़लाइन `bulk-convert`) | 12.96 ms 1st-run / 13.44 ms वार्म P50 · 0.117 GB (`23.65x`) · 12.212 s लोड (`spans_hot`) |
| [64-क्लाइंट सोक](../benchmarks/soak/gcp_soak_64_n2d_standard_32.json) / [क्लस्टर](../benchmarks/cluster/gcp_multinode_n2d_standard_32.json) | स्वतंत्र रन | लागू नहीं | `0` त्रुटियाँ, सटीक | 643.4 QPS सोक / 3,532.3 QPS क्लस्टर | सोक: `query_cache: false` (कोई हिट काउंट नहीं); क्लस्टर: `coord_query_cache_hits_delta: 0` (केवल कोऑर्डिनेटर) |

> संपूर्ण कार्यप्रणाली, पारदर्शी ट्रेड-ऑफ़्स (वे मामले भी शामिल हैं जहाँ DuckDB तेज़ लोड करता है या कॉम्पैक्ट सिंथेटिक पेलोड पर ClickHouse कम जगह लेता है), ऑब्जेक्ट-स्टोरेज TCO और रीप्रोडक्शन स्क्रिप्ट्स: **[बेंचमार्क परिणाम](../docs/benchmarks/results-summary.md)** · **[कार्यप्रणाली](../docs/benchmarks/methodology.md)** · **[मल्टी-एजेंट स्केल बनाम ClickHouse](../docs/benchmarks/multi-agent-scale-vs-clickhouse.md)**।

---

## डॉक्यूमेंटेशन

पूरा मैनुअल **[future-agi.github.io/trajectdb](https://future-agi.github.io/trajectdb/)** पर या सीधे `docs/` फ़ोल्डर में पढ़ें:

| क्षेत्र | प्रमुख गाइड और संदर्भ |
| :--- | :--- |
| **ATQL और SQL** | [ATQL और AI क्वेरीज़](../docs/sql/atql-and-ai-queries.md) · [ATQL त्वरित संदर्भ](../docs/ATQL_REFERENCE.md) · [SQL संदर्भ](../docs/guides/sql-reference.md) · [DDL](../docs/sql/statements-ddl.md) · [टेबल इंजन](../docs/reference/table-engines.md) · [डेटा टाइप्स](../docs/reference/data-types.md) · [`system.*` टेबल्स](../docs/reference/system-tables.md) |
| **शुरुआत करें** | [इंस्टॉलेशन](../docs/getting-started/installation.md) · [क्विकस्टार्ट](../docs/getting-started/quickstart.md) · [मुख्य अवधारणाएँ](../docs/getting-started/concepts.md) · [SDKs और इंजेशन](../docs/getting-started/sdks-and-ingestion.md) · [WASM प्लेग्राउंड](../docs/playground.md) |
| **प्रोटोकॉल और टूल्स** | [CLI संदर्भ](../docs/interfaces/cli-reference.md) · [HTTP, REST और MCP](../docs/interfaces/http-rest-api.md) · [ClickHouse TCP](../docs/interfaces/clickhouse-native-tcp.md) · [PGwire और Flight SQL](../docs/interfaces/pgwire-and-flight-sql.md) · [TrajectDB Studio](../docs/guides/trajectdb-studio.md) |
| **ऑपरेशंस और सुरक्षा** | [प्रोडक्शन डिप्लॉयमेंट](../docs/operations/production-deployment.md) · [PostgreSQL CDC](../docs/guides/postgresql-cdc.md) · [ClickHouse माइग्रेशन](../docs/MIGRATION_CLICKHOUSE.md) · [बैकअप और PITR](../docs/operations/backup-restore-pitr.md) · [एंटरप्राइज़ सुरक्षा](../docs/operations/enterprise-security.md) |
| **आर्किटेक्चर और एज** | [इंजन इंटरनल्स](../docs/architecture/engine-internals.md) · [लॉसलेस कम्प्रेशन](../docs/architecture/lossless-compression.md) · [एज और मोबाइल SDKs](../docs/getting-started/access.md) · [डेवलपर चीटशीट](../docs/guides/developer-cheatsheet.md) |

---

## योगदान और लाइसेंस

पुल रिक्वेस्ट, इश्यू रिपोर्ट और बेंचमार्क रीप्रोडक्शन का स्वागत है — क्वालिटी गेट्स (`cargo audit`, `cargo deny`, Clippy, इंटीग्रेशन/प्रोटोकॉल E2E, Helm और Docker चेक) के लिए [CONTRIBUTING.md](../CONTRIBUTING.md), [SECURITY.md](../SECURITY.md) और [CI वर्कफ़्लो](../.github/workflows/ci.yml) देखें।

**Apache License 2.0** के तहत लाइसेंस प्राप्त — [LICENSE](../LICENSE) और [CHANGELOG.md](../CHANGELOG.md) देखें।
