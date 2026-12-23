<div align="center">

<img src="../docs/assets/hero-banner.png" alt="TrajectDB — ATQL（Agent Trajectory Query Language）搭載のシングルバイナリ Rust データベース" width="100%" />

<br/>

[English](../README.md) · [简体中文](./README.zh-CN.md) · **日本語** · [한국어](./README.ko.md) · [Español](./README.es.md) · [Français](./README.fr.md) · [Deutsch](./README.de.md) · [Português](./README.pt-BR.md) · [हिन्दी](./README.hi.md)

<br/>

[![Downloads](https://img.shields.io/github/downloads/future-agi/trajectdb/total?style=flat&label=Downloads&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/releases)
[![GitHub Stars](https://img.shields.io/github/stars/future-agi/trajectdb?style=flat&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/stargazers)
[![Release](https://img.shields.io/github/v/release/future-agi/trajectdb?style=flat&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/releases/latest)
[![CI](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml/badge.svg)](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/docs-future--agi.github.io%2Ftrajectdb-4F7BFF.svg?style=flat&labelColor=0C0F19)](https://future-agi.github.io/trajectdb/)
[![License](https://img.shields.io/badge/license-Apache--2.0-8FB0FF.svg?style=flat&labelColor=0C0F19)](../LICENSE)

<a href="../.github/workflows/ci.yml"><img src="../docs/assets/metrics/tests.svg" alt="Rust ソースコードのテスト属性数" /></a>

<br/>

**TrajectDB — ATQL（*Agent Trajectory Query Language*）搭載のシングルバイナリ Rust データベース。**

標準の ANSI PostgreSQL および ClickHouse SQL をネイティブに拡張し、トラジェクトリ・パターンマッチング（`TRAJECTORY`）、実行フォレンジック（`SHOW TREE`、`SHOW TIMELINE`、`DIFF TRAJECTORIES`、`REPLAY`、`ANALYZE CACHE`）、BM25 + ベクトルのハイブリッド検索 `RRF(...)`、ゼロ ETL の Parquet/Iceberg 結合を統合。組み込み実行、ブラウザ内実行（`< 215 KiB` WASM）、単一ノード、あるいは S3/GCS 上で動作します。

<br/>

[**20 秒で体験する ATQL**](#atql-in-20-seconds) · [**インストール**](#install) · [**シングルバイナリを選ぶ理由**](#why-trajectdb) · [**クイックスタート**](#quickstart) · [**ベンチマーク**](#benchmarks) · [**TrajectDB Studio**](../docs/guides/trajectdb-studio.md) · [**WASM プレイグラウンド**](https://future-agi.github.io/trajectdb/playground/) · [**ドキュメント**](https://future-agi.github.io/trajectdb/)

</div>

---

## ATQL：Agent Trajectory Query Language

<a id="atql-in-20-seconds"></a>
### 20 秒で体験する ATQL

マルチステップのエージェント・トラジェクトリ検索、コールツリーの検査、プロンプトキャッシュ失効箇所の特定、BM25 + ベクトル検索の融合、ライブスパンと外部 Parquet/Iceberg テーブルの結合、コンプライアンス制御までをすべて単一の SQL 方言で実行できます（[ATQL リファレンス全文](../docs/sql/atql-and-ai-queries.md)）：

<!-- illustrative -->
```sql
-- 1. トラジェクトリ・パターンマッチング + 外部 Parquet / Apache Iceberg v2 とのゼロ ETL 結合
-- serve 起動時に --lake-local-root /data/lake（S3/GCS の場合は --lake-mount）を指定
SELECT s.trace_id, s.model, e.score
FROM spans AS s
JOIN parquet('/data/lake/evals/') AS e ON s.trace_id = e.trace_id
WHERE s.TRAJECTORY 'AGENT -> TOOL(ERROR) >> LLM' AND e.score >= 0.85
LIMIT 20;

-- 2. トレース・フォレンジック、Merkle-DAG プロンプトキャッシュ診断、決定論的リプレイ
SHOW TREE '4bf92f3577b34da6a3ce929d0e0e4736';
ANALYZE CACHE '4bf92f3577b34da6a3ce929d0e0e4736';
REPLAY '4bf92f3577b34da6a3ce929d0e0e4736' FROM STEP 3;

-- 3. BM25 + ベクトルハイブリッド検索（Reciprocal Rank Fusion）
SELECT trace_id, name, RRF(BM25_SCORE('gateway timeout'), COSINE_DISTANCE(embedding, [0.12, 0.88, 0.05]), 60) AS score
FROM spans
WHERE project_id = 'prod_agent'
ORDER BY score DESC
LIMIT 10;

-- 4. インクリメンタルなストリーミング・ロールアップビュー、厳格なデータレジデンシー、オフライン・コンプライアンス証明
CREATE ROLLUP VIEW hourly_model_stats
  BUCKET 1h GROUP BY model
  METRICS COUNT(*), SUM(cost_usd), DDSKETCH(duration_ms), HLL(trace_id);
SELECT * FROM rollup('hourly_model_stats');
SET GEO RESIDENCY POLICY 'eu_enterprise' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE STRICT;
VERIFY COMPLIANCE;
```

| ATQL 機能 | 構文 | できること |
| :--- | :--- | :--- |
| **トラジェクトリ・マッチング** | `WHERE TRAJECTORY 'AGENT -> TOOL(ERROR) >> LLM'` | マルチターンのエージェント実行を横断した構造的ステップ照合（`->`、`>>`、`{>=k}`）（[ATQL ガイド](../docs/sql/atql-and-ai-queries.md)）。 |
| **トレース・フォレンジック & リプレイ** | `SHOW TREE` · `SHOW TIMELINE` · `DIFF TRAJECTORIES` · `REPLAY ... FROM STEP n` | コールツリー、マルチモーダル・タイムライン、LCS トラジェクトリ差分、決定論的なカセットリプレイ、および CoW `BRANCH` オーバーレイ。 |
| **プロンプトキャッシュ診断** | `ANALYZE CACHE '<trace_id>'` · `prompt_cache_stats` | Merkle-DAG プレフィックス重複排除と、ターン単位での正確なプロンプトキャッシュ失効検出。 |
| **ハイブリッド検索** | `RRF(BM25_SCORE(...), COSINE_DISTANCE(...))` · `SEARCH_TEXT` · `SIMILAR_TO` | テナント分離を備えた `.ctidx` 全文検索と `.tivf` RaBitQ ベクトル検索を SQL 内で直接実行。 |
| **レイクハウス・ロールアップ & ガバナンス** | `JOIN parquet()` / `iceberg()` · `CREATE ROLLUP VIEW` · `VERIFY COMPLIANCE` | ゼロ ETL の Parquet/Iceberg v2 結合、ストリーミング DDSketch/HLL++ ロールアップ、RLVR `MINE DPO PAIRS`、データレジデンシー、および耐量子（PQ）証明。 |

---

<a id="install"></a>
## インストール

<!-- illustrative -->
```bash
# ビルド済みバイナリ（Linux amd64/arm64、macOS arm64 — SHA-256 を自動検証）
curl -fsSL https://raw.githubusercontent.com/future-agi/trajectdb/main/scripts/install.sh | bash

# Homebrew
brew install future-agi/tap/trajectdb

# Docker（マルチアーキテクチャ amd64/arm64 — ローカルループバック検証用。共有ホストでは TLS と API キーを有効化してください）
docker run --rm -p 127.0.0.1:4318:4318 -p 127.0.0.1:5432:5432 -p 127.0.0.1:9000:9000 \
  -v trajectdb_data:/data ghcr.io/future-agi/trajectdb:latest serve --data /data \
  --bind 0.0.0.0:4318 --pg-bind 0.0.0.0:5432 --clickhouse-tcp-port 9000 --allow-insecure-bind

# ブラウザ IDE（TrajectDB Studio — Python 3 標準ライブラリのみ、Node/npm 不要）
TRAJECTDB_URL=http://127.0.0.1:4318 ./studio/install.sh --launch
```

**SDK & プラットフォーム:** `pip install trajectdb` · `npm install @future-agi/trajectdb` · `npm install @future-agi/trajectdb-edge` · `go get github.com/future-agi/trajectdb/sdk/go@v1.13.2` · [Windows・Cargo・Helm・オフラインリリース](../docs/getting-started/installation.md) · [リリース成果物](../docs/getting-started/access.md)

---

<a id="why-trajectdb"></a>
## なぜ TrajectDB か？

AI アプリケーションやエージェント基盤では、通常 6 つの別々のシステムをつなぎ合わせる必要があります。スパン用の OLAP クラスター、ログ検索用の転置インデックスクラスター、埋め込み用のベクトルデータベース、PostgreSQL CDC パイプライン、オブジェクトストレージへの生データダンプ、そして学習データ生成用の Spark/Iceberg ETL ジョブです。

TrajectDB は、これらすべてのワークロードを ATQL の下に統合し、S3、GCS、または MinIO 上で動作する 1 つの Rust バイナリとして提供します。同時に、ネイティブの `pg-mirror` ロジカルレプリケーションによって PostgreSQL を OLTP の信頼できる情報源（Source of Truth）としてそのまま維持できます。

<div align="center">
<img src="../docs/assets/why-trajectdb-architecture.png" alt="6 つの独立システム vs 単一の TrajectDB バイナリ" width="100%" />
</div>

| 機能領域 | 1 つのバイナリに標準搭載 |
| :--- | :--- |
| **ATQL & AI トラジェクトリ** | ネイティブ `TRAJECTORY` パターンマッチング、`SHOW TREE`/`SHOW TIMELINE`/`REPLAY`、Merkle-DAG プレフィックス重複排除（`ANALYZE CACHE`）、CoW ブランチ、動画・音声・LiDAR のマルチモーダル対応、および `DLPack` / `TDBDL1` RLVR フィーダー。 |
| **カラムナ OLAP & JSON** | ディスク永続化 `.ctseg` テーブル、オンライン `ALTER TABLE`、`ASOF JOIN`、`TTL` による自動削除、再帰的 JSON シュレッディング、および SIMD ビット完全可逆コーデック（`BP128`、`ALP`、`ZDF3`、`FSST`）。 |
| **全文検索 & ベクトル検索** | `.ctidx` 転置インデックスによる全文検索、`.tivf` IVF/RaBitQ ベクトルインデックス、およびテナント分離を備えた SQL ハイブリッド検索 `RRF(BM25_SCORE, COSINE_DISTANCE)`。 |
| **コンピュート・ストレージ分離** | S3/GCS 上で NVMe キャッシュリングを備えたステートレスな `trajectdb reader` レプリカ、Multi-Raft シャード、リージョン間 WAN レプリケーション、厳格なデータレジデンシーポリシー。 |
| **プロトコル互換 & レイクハウス** | ClickHouse HTTP およびネイティブ TCP（`:9000`）、PostgreSQL ワイヤプロトコル（`:5432`）、OTLP gRPC および Arrow Flight SQL（`:4317`）、Kafka/NATS コンシューマー、`pg-mirror` CDC、MCP JSON-RPC、Iceberg v2 / Parquet 結合。 |
| **エッジ・WASM & エンタープライズセキュリティ** | 依存関係ゼロのピュア Rust `--no-default-features --features edge` ビルド（gzip 圧縮 WASM `< 215 KiB`）、組み込み `.tdb`、Swift/Kotlin/C++/ROS 2 SDK、耐量子 TLS 1.3（`ML-KEM-768`）、KMS/HSM、TDE、オフライン `VERIFY COMPLIANCE`。 |

<div align="center">
<img src="../docs/assets/trace-waterfall-demo.gif" alt="TrajectDB Trace Explorer、ATQL トラジェクトリ SQL、ステートレスオブジェクトストレージのデモ" width="96%" />
</div>

---

<a id="quickstart"></a>
## クイックスタート

### ローカルでの起動と検証（CI で実行済み）

ソースからビルド（`cargo build --locked --release --bin trajectdb`）してループバックアドレス上で起動します。**認証を設定していない状態では、ローカルのすべての呼び出し元に管理者権限が付与されます** — ポートを外部公開する前に必ず[認証を有効化](../docs/getting-started/quickstart.md#enable-authentication)してください。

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

稼働中のサーバーに対してストリーミング・ロールアップビューとデータレジデンシーポリシーを作成します。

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

署名済みコンプライアンスバンドルを検証し、ローカルノードを停止したうえで、オフラインの BLAKE3 バックアップと整合性検証を実行します。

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

**ワイヤプロトコル:** `:4318` HTTP / ATQL / MCP · `:5432` PostgreSQL ワイヤプロトコル（`psql`、BI ツール）· `:9000` ClickHouse ネイティブ TCP（`clickhouse-driver`）· `:4317` OTLP gRPC & Arrow Flight SQL。ブラウザから直接 ATQL を試せる [Live WASM プレイグラウンド](https://future-agi.github.io/trajectdb/playground/) もご利用いただけます。

---

<a id="benchmarks"></a>
## ベンチマーク

<div align="center">
<img src="../docs/assets/benchmark-comparison.png" alt="ストレージ容量、レイテンシ、クラウドコストにおける TrajectDB のベンチマーク比較" width="100%" />
</div>

### シングルノード ARM64 スイート概要（`c4a-standard-16`、`query_cache = OFF`）

| ベンチマーク | 規模 | TrajectDB 結果 | 比較対象・注記 |
| :--- | ---: | :--- | :--- |
| **[SearchBench 1B](../benchmarks/searchbench/gcp_1b_gcs_v3_c4a_standard_16.json)** ([スコアカード](../benchmarks/searchbench/SCORECARD_1B_GCP_V3_FINAL.md)) | `1B` ログ | **コールド `68.24 ms` / ホット `40.34 ms`** 幾何平均（共通 `57` クエリ） | コールドにはメタデータマウント中央値 `344.3 ms` を含まない。公開値 AWS Datadog BYOC は `515.2 ms` / `344.4 ms`、`NO_ORACLE` |
| **[ClickBench 100M](../benchmarks/clickbench/gcp_100m_c4a_standard_16.json)** | `100M` 行 | **ホット合計 `4.206 s`** · コールド合計 `43.43 s` | 同一 VM の DuckDB 2.0.1 比でホット `34 / 43`、コールド `36 / 43` クエリが高速（`parity UNVERIFIED`） |
| **[JSONBench 100M](../benchmarks/jsonbench/gcp_100m_c4a_standard_16.json)** | `100M` JSON ドキュメント | **ホット合計 `0.716 s`** · **コールド合計 `5.25 s`** | 同一 VM の DuckDB 2.0.1 両構成比でホット・コールドとも全 `5 / 5` クエリが高速 |
| **[TPC-H SF10（派生版）](../benchmarks/tpch/runs/2026-12-15-c4a/README.md)** | `86.6M` 行（`22Q`） | **ホット `~0.80 s`** · **コールド `~15.65 s`** · `2.01 GiB` | 同一 VM の DuckDB 2.0.1 比（3 回反復、全 `22` クエリ結果一致）でホット `21 / 22`・コールド `21 / 22` 勝。公平プロトコル下ではホット `16 / 22`、コールド `7`〜`8 / 22`。公式公開の TPC-H 結果とは比較不可（[差異の詳細](../docs/benchmarks/tpch.md#deviations)） |
| **[VectorDBBench Cohere 1M](../benchmarks/ann/SCORECARD_COHERE_1M_GCP.md)** | `1,000,000 × 768d` | **`9,738 QPS @ 0.958 Recall@10`** | 組み込み `.tivf` インデックスのスループット（TrajectDB 単体計測、SQL 経路は未使用） |

### 同一 VM 検証済み結果（`GCP n2d-standard-32`、CI による成果物チェック済み）

| ワークロードと成果物 | 比較対象 | キャッシュ破棄 | 結果検証 | TrajectDB（レイテンシ · ストレージ · ロード） | 比較対象（レイテンシ · ストレージ · ロード） |
| --- | --- | --- | --- | --- | --- |
| [ClickBench 100M (43Q)](../benchmarks/clickbench/gcp_100m_n2d_standard_32.json) | DuckDB 2.0.1（同一 VM） | あり（OS キャッシュ破棄） | DuckDB 比 **43 / 43 PASS**（完全一致 `34`、同値タイブレーク `8`、順序指定なし `LIMIT` `1`） | コールド/ホット合計 55,285.713 ms / 6,063.107 ms · 10,772,371,913 bytes · ロード未計測（`null`） | コールド/ホット合計 84,404.384 ms / 11,576.59 ms · 19,433,271,296 bytes · ロード 79.759 s |
| [TPC-H SF10 (22Q)](../benchmarks/tpch/gcp_sf10_n2d_standard_32.json) | DuckDB 2.0.1（同一 VM） | 成果物に記録なし | DuckDB 比 **22 / 22 PASS**（`max_rel_err <= 3.4e-15`） | コールド/ホット合計 19,003.719 ms / 1,121.663 ms · 2,158,235,238 bytes · ロード未計測（`null`） | コールド/ホット合計 26,901.61 ms / 1,772.796 ms · 2,810,195,968 bytes · ロード 19.241 s |
| [Multi-Agent 1M Hot SSD (24Q)](../benchmarks/prod_200x_suite/gcp_1m_hot_n2d_standard_32.json) | ClickHouse（同一 VM） | **なし**（`caches_dropped: []`、ウォーム OS キャッシュ） | 正解データ比 **24 / 24 PASS**（許容誤差チェック通過） | 初回 7.14 ms / ウォーム P50 2.88 ms · 3.315 GB（`0.83x`）· ロード 153.648 s（オフライン `bulk-convert`） | 初回 12.96 ms / ウォーム P50 13.44 ms · 0.117 GB（`23.65x`）· ロード 12.212 s（`spans_hot`） |
| [64 クライアント連続負荷](../benchmarks/soak/gcp_soak_64_n2d_standard_32.json) / [クラスター](../benchmarks/cluster/gcp_multinode_n2d_standard_32.json) | 単独実行 | N/A | エラー `0` 件、結果一致 | 連続負荷 643.4 QPS / クラスター 3,532.3 QPS | 連続負荷：`query_cache: false`（ヒット数未計測）、クラスター：`coord_query_cache_hits_delta: 0`（コーディネーターのみ） |

> 計測手法の詳細、率直なトレードオフ（DuckDB の方がロードが速いケースや、コンパクトな合成データでは ClickHouse の方が容量を抑えられるケースを含む）、オブジェクトストレージの TCO、再現スクリプトについては **[ベンチマーク結果まとめ](../docs/benchmarks/results-summary.md)** · **[計測手法](../docs/benchmarks/methodology.md)** · **[マルチエージェント規模での ClickHouse 比較](../docs/benchmarks/multi-agent-scale-vs-clickhouse.md)** をご覧ください。

---

## ドキュメント

完全なマニュアルは **[future-agi.github.io/trajectdb](https://future-agi.github.io/trajectdb/)** またはリポジトリ内の `docs/` から参照できます。

| カテゴリ | 主要ガイド & リファレンス |
| :--- | :--- |
| **ATQL & SQL** | [ATQL & AI クエリ](../docs/sql/atql-and-ai-queries.md) · [ATQL クイックリファレンス](../docs/ATQL_REFERENCE.md) · [SQL リファレンス](../docs/guides/sql-reference.md) · [DDL](../docs/sql/statements-ddl.md) · [テーブルエンジン](../docs/reference/table-engines.md) · [データ型](../docs/reference/data-types.md) · [`system.*` テーブル](../docs/reference/system-tables.md) |
| **はじめに** | [インストール](../docs/getting-started/installation.md) · [クイックスタート](../docs/getting-started/quickstart.md) · [基本コンセプト](../docs/getting-started/concepts.md) · [SDK & データ取り込み](../docs/getting-started/sdks-and-ingestion.md) · [WASM プレイグラウンド](../docs/playground.md) |
| **プロトコル & ツール** | [CLI リファレンス](../docs/interfaces/cli-reference.md) · [HTTP・REST & MCP](../docs/interfaces/http-rest-api.md) · [ClickHouse TCP](../docs/interfaces/clickhouse-native-tcp.md) · [PGwire & Flight SQL](../docs/interfaces/pgwire-and-flight-sql.md) · [TrajectDB Studio](../docs/guides/trajectdb-studio.md) |
| **運用 & セキュリティ** | [本番環境デプロイ](../docs/operations/production-deployment.md) · [PostgreSQL CDC](../docs/guides/postgresql-cdc.md) · [ClickHouse からの移行](../docs/MIGRATION_CLICKHOUSE.md) · [バックアップ & PITR](../docs/operations/backup-restore-pitr.md) · [エンタープライズセキュリティ](../docs/operations/enterprise-security.md) |
| **アーキテクチャ & エッジ** | [エンジン内部構造](../docs/architecture/engine-internals.md) · [可逆圧縮](../docs/architecture/lossless-compression.md) · [エッジ & モバイル SDK](../docs/getting-started/access.md) · [開発者チートシート](../docs/guides/developer-cheatsheet.md) |

---

## コントリビューションとライセンス

Pull Request、Issue 報告、ベンチマークの再現検証を歓迎します。品質ゲート（`cargo audit`、`cargo deny`、Clippy、統合・プロトコル E2E、Helm & Docker チェック）については [CONTRIBUTING.md](../CONTRIBUTING.md)、[SECURITY.md](../SECURITY.md)、[CI ワークフロー](../.github/workflows/ci.yml) を参照してください。

**Apache License 2.0** の下でライセンスされています — 詳細は [LICENSE](../LICENSE) および [CHANGELOG.md](../CHANGELOG.md) をご覧ください。
