<div align="center">

<img src="../docs/assets/hero-banner.png" alt="TrajectDB — Base de données Rust en un seul binaire propulsée par ATQL (Agent Trajectory Query Language)" width="100%" />

<br/>

[English](../README.md) · [简体中文](./README.zh-CN.md) · [日本語](./README.ja.md) · [한국어](./README.ko.md) · [Español](./README.es.md) · **Français** · [Deutsch](./README.de.md) · [Português](./README.pt-BR.md) · [हिन्दी](./README.hi.md)

<br/>

[![Downloads](https://img.shields.io/github/downloads/future-agi/trajectdb/total?style=flat&label=Downloads&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/releases)
[![GitHub Stars](https://img.shields.io/github/stars/future-agi/trajectdb?style=flat&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/stargazers)
[![Release](https://img.shields.io/github/v/release/future-agi/trajectdb?style=flat&color=4F7BFF&labelColor=0C0F19)](https://github.com/future-agi/trajectdb/releases/latest)
[![CI](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml/badge.svg)](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/docs-future--agi.github.io%2Ftrajectdb-4F7BFF.svg?style=flat&labelColor=0C0F19)](https://future-agi.github.io/trajectdb/)
[![License](https://img.shields.io/badge/license-Apache--2.0-8FB0FF.svg?style=flat&labelColor=0C0F19)](../LICENSE)

<a href="../.github/workflows/ci.yml"><img src="../docs/assets/metrics/tests.svg" alt="Nombre d'attributs de test dans les sources Rust" /></a>

<br/>

**TrajectDB — la base de données Rust en un seul binaire propulsée par ATQL (*Agent Trajectory Query Language*).**

SQL ANSI PostgreSQL et ClickHouse standard enrichi nativement par le filtrage de motifs de trajectoires (`TRAJECTORY`), l'analyse forensique d'exécution (`SHOW TREE`, `SHOW TIMELINE`, `DIFF TRAJECTORIES`, `REPLAY`, `ANALYZE CACHE`), la recherche hybride BM25 + vecteurs `RRF(...)` et les jointures zéro-ETL Parquet/Iceberg — en mode embarqué, dans le navigateur (`< 215 KiB` WASM), en nœud autonome ou sur S3/GCS.

<br/>

[**ATQL en 20 secondes**](#atql-in-20-seconds) · [**Installation**](#install) · [**Pourquoi un seul binaire**](#why-trajectdb) · [**Démarrage rapide**](#quickstart) · [**Benchmarks**](#benchmarks) · [**TrajectDB Studio**](../docs/guides/trajectdb-studio.md) · [**Playground WASM**](https://future-agi.github.io/trajectdb/playground/) · [**Documentation**](https://future-agi.github.io/trajectdb/)

</div>

---

## ATQL : Agent Trajectory Query Language

<a id="atql-in-20-seconds"></a>
### ATQL en 20 secondes

Interrogez des trajectoires d'agents multi-étapes, inspectez les arbres d'appels, identifiez les invalidations du cache de prompts, fusionnez recherche BM25 et vectorielle, joignez des spans en direct avec des tables externes Parquet/Iceberg et appliquez vos règles de conformité — le tout dans un seul dialecte SQL ([référence complète d'ATQL](../docs/sql/atql-and-ai-queries.md)) :

<!-- illustrative -->
```sql
-- 1. Filtrage de motifs de trajectoires + JOIN zéro-ETL avec des données externes Parquet / Apache Iceberg v2
-- Lancez serve avec --lake-local-root /data/lake (ou --lake-mount pour S3/GCS)
SELECT s.trace_id, s.model, e.score
FROM spans AS s
JOIN parquet('/data/lake/evals/') AS e ON s.trace_id = e.trace_id
WHERE s.TRAJECTORY 'AGENT -> TOOL(ERROR) >> LLM' AND e.score >= 0.85
LIMIT 20;

-- 2. Analyse forensique de traces, diagnostic du cache de prompts par Merkle-DAG et rejeu déterministe
SHOW TREE '4bf92f3577b34da6a3ce929d0e0e4736';
ANALYZE CACHE '4bf92f3577b34da6a3ce929d0e0e4736';
REPLAY '4bf92f3577b34da6a3ce929d0e0e4736' FROM STEP 3;

-- 3. Recherche hybride BM25 + vecteurs (Reciprocal Rank Fusion)
SELECT trace_id, name, RRF(BM25_SCORE('gateway timeout'), COSINE_DISTANCE(embedding, [0.12, 0.88, 0.05]), 60) AS score
FROM spans
WHERE project_id = 'prod_agent'
ORDER BY score DESC
LIMIT 10;

-- 4. Vue de rollup incrémentale en flux, géo-résidence stricte et preuve de conformité hors ligne
CREATE ROLLUP VIEW hourly_model_stats
  BUCKET 1h GROUP BY model
  METRICS COUNT(*), SUM(cost_usd), DDSKETCH(duration_ms), HLL(trace_id);
SELECT * FROM rollup('hourly_model_stats');
SET GEO RESIDENCY POLICY 'eu_enterprise' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE STRICT;
VERIFY COMPLIANCE;
```

| Capacité ATQL | Syntaxe | Ce qu'elle permet |
| :--- | :--- | :--- |
| **Filtrage de trajectoires** | `WHERE TRAJECTORY 'AGENT -> TOOL(ERROR) >> LLM'` | Filtrage structurel d'étapes (`->`, `>>`, `{>=k}`) sur des exécutions d'agents multi-tours ([guide ATQL](../docs/sql/atql-and-ai-queries.md)). |
| **Forensique de traces et rejeu** | `SHOW TREE` · `SHOW TIMELINE` · `DIFF TRAJECTORIES` · `REPLAY ... FROM STEP n` | Arbres d'appels, chronologies multimodales, diffs de trajectoires par LCS, rejeu déterministe sur cassette et surcouches `BRANCH` CoW. |
| **Diagnostic du cache de prompts** | `ANALYZE CACHE '<trace_id>'` · `prompt_cache_stats` | Déduplication de préfixes par Merkle-DAG et détection exacte tour par tour des invalidations du cache de prompts. |
| **Recherche hybride** | `RRF(BM25_SCORE(...), COSINE_DISTANCE(...))` · `SEARCH_TEXT` · `SIMILAR_TO` | Recherche plein texte `.ctidx` et vectorielle `.tivf` RaBitQ isolées par tenant, directement en SQL. |
| **Lakehouse, rollups et gouvernance** | `JOIN parquet()` / `iceberg()` · `CREATE ROLLUP VIEW` · `VERIFY COMPLIANCE` | Jointures zéro-ETL Parquet/Iceberg v2, rollups en flux DDSketch/HLL++, RLVR `MINE DPO PAIRS`, géo-résidence et preuves post-quantiques. |

---

<a id="install"></a>
## Installation

<!-- illustrative -->
```bash
# Binaire précompilé (Linux amd64/arm64, macOS arm64 — vérifie le SHA-256)
curl -fsSL https://raw.githubusercontent.com/future-agi/trajectdb/main/scripts/install.sh | bash

# Homebrew
brew install future-agi/tap/trajectdb

# Docker (multi-arch amd64/arm64 — démo locale sur loopback ; activez TLS + clés API sur un hôte partagé)
docker run --rm -p 127.0.0.1:4318:4318 -p 127.0.0.1:5432:5432 -p 127.0.0.1:9000:9000 \
  -v trajectdb_data:/data ghcr.io/future-agi/trajectdb:latest serve --data /data \
  --bind 0.0.0.0:4318 --pg-bind 0.0.0.0:5432 --clickhouse-tcp-port 9000 --allow-insecure-bind

# IDE navigateur (TrajectDB Studio — stdlib Python 3 uniquement, sans Node ni npm)
TRAJECTDB_URL=http://127.0.0.1:4318 ./studio/install.sh --launch
```

**SDK et plateformes :** `pip install trajectdb` · `npm install @future-agi/trajectdb` · `npm install @future-agi/trajectdb-edge` · `go get github.com/future-agi/trajectdb/sdk/go@v1.13.2` · [Windows, Cargo, Helm et releases hors ligne](../docs/getting-started/installation.md) · [Artéfacts de release](../docs/getting-started/access.md)

---

<a id="why-trajectdb"></a>
## Pourquoi TrajectDB ?

Les applications IA et plateformes d'agents assemblent généralement six systèmes distincts : un cluster OLAP pour les spans, un cluster à index inversé pour la recherche de logs, une base vectorielle pour les embeddings, un pipeline CDC PostgreSQL, des exports bruts en stockage objet et des jobs ETL Spark/Iceberg pour les données d'entraînement.

TrajectDB unifie ces charges derrière ATQL dans un seul binaire Rust au-dessus de S3, GCS ou MinIO — tout en conservant PostgreSQL comme source de vérité OLTP grâce à la réplication logique native `pg-mirror`.

<div align="center">
<img src="../docs/assets/why-trajectdb-architecture.png" alt="Six systèmes distincts contre un seul binaire TrajectDB" width="100%" />
</div>

| Capacité | Inclus dans un seul binaire |
| :--- | :--- |
| **ATQL et trajectoires IA** | Filtrage natif de motifs `TRAJECTORY`, `SHOW TREE`/`SHOW TIMELINE`/`REPLAY`, déduplication de préfixes par Merkle-DAG (`ANALYZE CACHE`), branches CoW, données multimodales vidéo/audio/LiDAR et chargeurs RLVR `DLPack` / `TDBDL1`. |
| **OLAP en colonnes et JSON** | Tables `.ctseg` sur disque, `ALTER TABLE` à chaud, `ASOF JOIN`, éviction `TTL`, décomposition JSON récursive et codecs SIMD bit-exacts (`BP128`, `ALP`, `ZDF3`, `FSST`). |
| **Recherche plein texte et vectorielle** | Index inversé `.ctidx`, index vectoriel IVF/RaBitQ `.tivf` et recherche hybride SQL `RRF(BM25_SCORE, COSINE_DISTANCE)` avec isolation par tenant. |
| **Séparation calcul-stockage** | Réplicas sans état `trajectdb reader` sur S3/GCS avec anneaux de cache NVMe, shards Multi-Raft, réplication WAN inter-régions et politiques strictes de géo-résidence. |
| **Parité protocolaire et Lakehouse** | ClickHouse HTTP et Native TCP (`:9000`), protocole filaire PostgreSQL (`:5432`), OTLP gRPC et Arrow Flight SQL (`:4317`), consommateurs Kafka/NATS, CDC `pg-mirror`, MCP JSON-RPC et jointures Iceberg v2 / Parquet. |
| **Edge, WASM et sécurité entreprise** | Compilation pure Rust sans dépendance `--no-default-features --features edge` (`< 215 KiB` WASM gzip), format embarqué `.tdb`, SDK Swift/Kotlin/C++/ROS 2, TLS 1.3 post-quantique (`ML-KEM-768`), KMS/HSM, TDE et `VERIFY COMPLIANCE` hors ligne. |

<div align="center">
<img src="../docs/assets/trace-waterfall-demo.gif" alt="Démo de TrajectDB : explorateur de traces, ATQL Trajectory SQL et stockage objet sans état" width="96%" />
</div>

---

<a id="quickstart"></a>
## Démarrage rapide

### Exécuter et vérifier localement (exécuté en CI)

Compilez depuis les sources (`cargo build --locked --release --bin trajectdb`) et lancez le serveur sur l'interface loopback. **Sans authentification configurée, tout appelant local dispose des droits administrateur** — activez [l'authentification](../docs/getting-started/quickstart.md#enable-authentication) avant d'exposer un port.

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

Créez une vue de rollup en flux et une politique de géo-résidence sur le serveur en cours d'exécution :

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

Vérifiez un bundle de conformité signé, arrêtez le nœud local et exécutez une sauvegarde BLAKE3 hors ligne avec vérification :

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

**Protocoles réseau :** `:4318` HTTP / ATQL / MCP · `:5432` protocole filaire PostgreSQL (`psql`, outils de BI) · `:9000` ClickHouse Native TCP (`clickhouse-driver`) · `:4317` OTLP gRPC et Arrow Flight SQL. Essayez ATQL directement dans votre navigateur via le [Playground WASM en direct](https://future-agi.github.io/trajectdb/playground/).

---

<a id="benchmarks"></a>
## Benchmarks

<div align="center">
<img src="../docs/assets/benchmark-comparison.png" alt="Comparatif des benchmarks TrajectDB : empreinte de stockage, latence et coût cloud" width="100%" />
</div>

### Synthèse de la suite mono-nœud ARM64 (`c4a-standard-16`, `query_cache = OFF`)

| Benchmark | Échelle | Résultat TrajectDB | Comparateur et remarques |
| :--- | ---: | :--- | :--- |
| **[SearchBench 1B](../benchmarks/searchbench/gcp_1b_gcs_v3_c4a_standard_16.json)** ([scorecard](../benchmarks/searchbench/SCORECARD_1B_GCP_V3_FINAL.md)) | `1B` logs | **`68.24 ms` froid / `40.34 ms` chaud** moyenne géom. (`57` requêtes communes) | Le froid exclut `344.3 ms` de montage médian des métadonnées ; AWS Datadog BYOC publié : `515.2 ms` / `344.4 ms` ; `NO_ORACLE` |
| **[ClickBench 100M](../benchmarks/clickbench/gcp_100m_c4a_standard_16.json)** | `100M` lignes | **`4.206 s` chaud** · `43.43 s` somme à froid | Plus rapide sur `34 / 43` requêtes à chaud et `36 / 43` à froid face à DuckDB 2.0.1 sur la même VM (`parity UNVERIFIED`) |
| **[JSONBench 100M](../benchmarks/jsonbench/gcp_100m_c4a_standard_16.json)** | `100M` docs JSON | **`0.716 s` chaud** · **`5.25 s` froid** somme | Plus rapide que les deux configurations DuckDB 2.0.1 sur la même VM sur `5 / 5` requêtes à chaud et à froid |
| **[TPC-H SF10 (dérivé)](../benchmarks/tpch/runs/2026-12-15-c4a/README.md)** | `86.6M` lignes (`22Q`) | **`~0.80 s` chaud** · **`~15.65 s` froid** · `2.01 GiB` | `21 / 22` victoires à chaud et `21 / 22` à froid face à DuckDB 2.0.1 sur la même VM (3 répétitions, les `22` résultats concordent) ; `16 / 22` à chaud et `7` à `8` sur `22` à froid sous le protocole équitable ; non comparable aux résultats TPC-H publiés ([écarts](../docs/benchmarks/tpch.md#deviations)) |
| **[VectorDBBench Cohere 1M](../benchmarks/ann/SCORECARD_COHERE_1M_GCP.md)** | `1,000,000 × 768d` | **`9,738 QPS @ 0.958 Recall@10`** | Débit de l'index `.tivf` embarqué (TrajectDB uniquement ; chemin SQL non utilisé) |

### Résultats vérifiés sur même VM (`GCP n2d-standard-32`, artéfacts contrôlés en CI)

| Charge de travail et artéfact | Comparateur | Purge du cache | Vérification des résultats | TrajectDB (latence · stockage · chargement) | Comparateur (latence · stockage · chargement) |
| --- | --- | --- | --- | --- | --- |
| [ClickBench 100M (43Q)](../benchmarks/clickbench/gcp_100m_n2d_standard_32.json) | DuckDB 2.0.1 (même VM) | Oui (caches OS purgés) | **43 / 43 PASS** vs DuckDB (`34` exactes, `8` départages, `1` `LIMIT` non ordonné) | 55,285.713 ms / 6,063.107 ms somme froid/chaud · 10,772,371,913 bytes · chargement non mesuré (`null`) | 84,404.384 ms / 11,576.59 ms somme froid/chaud · 19,433,271,296 bytes · chargement 79.759 s |
| [TPC-H SF10 (22Q)](../benchmarks/tpch/gcp_sf10_n2d_standard_32.json) | DuckDB 2.0.1 (même VM) | Non consignée dans l'artéfact | **22 / 22 PASS** vs DuckDB (`max_rel_err <= 3.4e-15`) | 19,003.719 ms / 1,121.663 ms somme froid/chaud · 2,158,235,238 bytes · chargement non mesuré (`null`) | 26,901.61 ms / 1,772.796 ms somme froid/chaud · 2,810,195,968 bytes · chargement 19.241 s |
| [Multi-Agent 1M Hot SSD (24Q)](../benchmarks/prod_200x_suite/gcp_1m_hot_n2d_standard_32.json) | ClickHouse (même VM) | **Non** (`caches_dropped: []`, cache OS chaud) | **24 / 24 PASS** vs vérité terrain (vérifié avec tolérance) | 7.14 ms 1er run / 2.88 ms P50 chaud · 3.315 GB (`0.83x`) · chargement 153.648 s (`bulk-convert` hors ligne) | 12.96 ms 1er run / 13.44 ms P50 chaud · 0.117 GB (`23.65x`) · chargement 12.212 s (`spans_hot`) |
| [64-Client Soak](../benchmarks/soak/gcp_soak_64_n2d_standard_32.json) / [Cluster](../benchmarks/cluster/gcp_multinode_n2d_standard_32.json) | Exécutions autonomes | N/A | `0` erreur, exact | 643.4 QPS soak / 3,532.3 QPS cluster | Soak : `query_cache: false` (sans compteur de hits) ; Cluster : `coord_query_cache_hits_delta: 0` (coordinateur uniquement) |

> Méthodologie complète, compromis transparents (notamment les cas où DuckDB charge plus vite ou ClickHouse stocke moins sur des charges synthétiques compactes), TCO du stockage objet et scripts de reproduction : **[Résultats de benchmarks](../docs/benchmarks/results-summary.md)** · **[Méthodologie](../docs/benchmarks/methodology.md)** · **[Passage à l'échelle Multi-Agent vs ClickHouse](../docs/benchmarks/multi-agent-scale-vs-clickhouse.md)**.

---

## Documentation

Parcourez le manuel complet sur **[future-agi.github.io/trajectdb](https://future-agi.github.io/trajectdb/)** ou directement dans `docs/` :

| Domaine | Guides et références clés |
| :--- | :--- |
| **ATQL et SQL** | [ATQL et requêtes IA](../docs/sql/atql-and-ai-queries.md) · [Aide-mémoire ATQL](../docs/ATQL_REFERENCE.md) · [Référence SQL](../docs/guides/sql-reference.md) · [DDL](../docs/sql/statements-ddl.md) · [Moteurs de tables](../docs/reference/table-engines.md) · [Types de données](../docs/reference/data-types.md) · [Tables `system.*`](../docs/reference/system-tables.md) |
| **Premiers pas** | [Installation](../docs/getting-started/installation.md) · [Démarrage rapide](../docs/getting-started/quickstart.md) · [Concepts clés](../docs/getting-started/concepts.md) · [SDK et ingestion](../docs/getting-started/sdks-and-ingestion.md) · [Playground WASM](../docs/playground.md) |
| **Protocoles et outils** | [Référence CLI](../docs/interfaces/cli-reference.md) · [HTTP, REST et MCP](../docs/interfaces/http-rest-api.md) · [ClickHouse TCP](../docs/interfaces/clickhouse-native-tcp.md) · [PGwire et Flight SQL](../docs/interfaces/pgwire-and-flight-sql.md) · [TrajectDB Studio](../docs/guides/trajectdb-studio.md) |
| **Exploitation et sécurité** | [Déploiement en production](../docs/operations/production-deployment.md) · [CDC PostgreSQL](../docs/guides/postgresql-cdc.md) · [Migration depuis ClickHouse](../docs/MIGRATION_CLICKHOUSE.md) · [Sauvegarde et PITR](../docs/operations/backup-restore-pitr.md) · [Sécurité entreprise](../docs/operations/enterprise-security.md) |
| **Architecture et Edge** | [Architecture interne du moteur](../docs/architecture/engine-internals.md) · [Compression sans perte](../docs/architecture/lossless-compression.md) · [SDK Edge et mobiles](../docs/getting-started/access.md) · [Aide-mémoire développeur](../docs/guides/developer-cheatsheet.md) |

---

## Contribuer et licence

Les pull requests, signalements d'anomalies et reproductions de benchmarks sont les bienvenus — consultez [CONTRIBUTING.md](../CONTRIBUTING.md), [SECURITY.md](../SECURITY.md) et le [workflow CI](../.github/workflows/ci.yml) pour les portes qualité (`cargo audit`, `cargo deny`, Clippy, tests E2E d'intégration/protocoles, vérifications Helm et Docker).

Distribué sous licence **Apache License 2.0** — voir [LICENSE](../LICENSE) et [CHANGELOG.md](../CHANGELOG.md).
