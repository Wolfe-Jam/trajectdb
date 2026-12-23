"""Unit tests for the benchmark table, README and ClickHouse multiplier checks in check_docs_site.py
(TRA-178, TRA-412), for its significance-tested verdict-claim check and result provenance schema
check, and for the README slogan, soak claim and reproduce block checks (TRA-2, TRA-137, TRA-110)
and the neutral-voice exclamation check on documentation pages (TRA-177), and the check that no
page or tool description calls rollup views O(1) (TRA-279).

They need only the standard library and the committed benchmark artifacts. The tables below are
copies of pages as published at 8391143878dd, 4da7aedb6bca, 4be763b166c1 and b04a2744; each check
must report them. tests/tra178_412_bench_table_checks.rs runs this file under cargo nextest.
"""

import copy
import json
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest import mock

import check_docs_site as site

ROOT = Path(__file__).resolve().parents[1]
README = Path("README.md")
SUMMARY = site.RESULTS_SUMMARY
CLICKBENCH = "benchmarks/clickbench/gcp_100m_n2d_standard_32.json"
MULTI_AGENT = "benchmarks/prod_200x_suite/gcp_1m_hot_n2d_standard_32.json"

# README.md:157-163 at 4da7aedb6bca. The Multi-Agent row has no label of its own; the header
# calls its columns cold, while the artifact records `caches_dropped: []` for both engines.
README_4DA7AED = """\
All rows below ran on one `GCP n2d-standard-32` host (32 vCPU AMD EPYC 7B13, 125 GiB RAM, Local SSD) with SQL result caching disabled (`query_cache_hits = 0`) and Linux OS page caches dropped before cold trials. See [benchmark results](docs/benchmarks/results-summary.md) and [methodology](docs/benchmarks/methodology.md) for full details and reproduction commands.

| Workload and artifact | Comparator (same VM) | Exact parity | TrajectDB cold / hot | Comparator cold / hot |
| --- | --- | --- | --- | --- |
| [ClickBench 100M (43Q)](benchmarks/clickbench/gcp_100m_n2d_standard_32.json) | DuckDB 2.0.1 | **43 / 43 PASS** | 55.29 s / 6.06 s sum (10.03 GiB) | 84.40 s / 11.58 s sum (18.10 GiB) |
| [TPC-H SF10 (22Q)](benchmarks/tpch/gcp_sf10_n2d_standard_32.json) | DuckDB 2.0.1 | **22 / 22 PASS** | 19.00 s / 1.12 s sum (2.01 GiB) | 26.90 s / 1.77 s sum (2.62 GiB) |
| [Multi-Agent 1M Hot SSD (24Q)](benchmarks/prod_200x_suite/gcp_1m_hot_n2d_standard_32.json) | ClickHouse 26.12 | **24 / 24 PASS** | 7.14 ms / 2.88 ms P50 | 12.96 ms / 13.44 ms P50 |
| [64-Client Soak](benchmarks/soak/gcp_soak_64_n2d_standard_32.json) / [Cluster](benchmarks/cluster/gcp_multinode_n2d_standard_32.json) | Standalone operational runs | `0` errors, exact | 643.4 QPS soak / 3,532.3 QPS cluster | Uncached (`0` cache hits) |
"""

# docs/benchmarks/results-summary.md:5-13 at 4da7aedb6bca, with the same header problem.
SUMMARY_4DA7AED = """\
All runs below executed on the same Linux virtual machine (`GCP n2d-standard-32`, 32 vCPUs AMD EPYC 7B13, 125 GiB RAM, Local SSD) with SQL result caching disabled (`query_cache_hits = 0`) and Linux OS page caches dropped (`echo 3 > /proc/sys/vm/drop_caches`) before cold trials. Every figure links to its committed JSON artifact.

| Suite and artifact | Scale and comparator | Result cache | Exact parity | TrajectDB cold / hot | Comparator cold / hot | Storage (TrajectDB vs comparator) |
| --- | --- | --- | --- | --- | --- | --- |
| **[ClickBench](https://github.com/future-agi/trajectdb/blob/main/benchmarks/clickbench/gcp_100m_n2d_standard_32.json)** | 99,997,497 rows (43 queries) vs same-VM DuckDB 2.0.1 | Off (`0` hits) | **43 / 43 PASS** (`34` exact, `8` tie-break, `1` unordered limit) | 55.286 s sum / 6.063 s sum (507.5 / 36.4 ms geomean) | 84.404 s sum / 11.577 s sum (848.8 / 63.5 ms geomean) | 10.03 GiB vs 18.10 GiB |
| **[TPC-H SF10](https://github.com/future-agi/trajectdb/blob/main/benchmarks/tpch/gcp_sf10_n2d_standard_32.json)** | SF10 (~86.6M rows, 22 queries; Q11 `FRACTION = 1e-5`) vs same-VM DuckDB 2.0.1 | Off (`0` hits) | **22 / 22 PASS** (`max_rel_err <= 3.41e-15`) | 19.004 s sum / 1.122 s sum (644.0 / 36.7 ms geomean) | 26.902 s sum / 1.773 s sum (924.5 / 68.8 ms geomean) | 2.01 GiB vs 2.62 GiB |
| **[Multi-Agent 1M Hot SSD](https://github.com/future-agi/trajectdb/blob/main/benchmarks/prod_200x_suite/gcp_1m_hot_n2d_standard_32.json)** | 1,000,000 spans + 200,000 scores (4 shards, 24 queries, `--compact-payloads`) vs same-VM ClickHouse 26.12 | Off (`0` hits, nonce bypass) | **24 / 24 PASS** (both engines) | 7.14 ms / 2.88 ms P50 (22.14 / 7.23 ms P95) | 12.96 ms / 13.44 ms P50 (64.48 / 39.79 ms P95) | 3.315 GB vs 0.117 GB (`system.parts` `active = 1`) |
| **[64-Client Soak](https://github.com/future-agi/trajectdb/blob/main/benchmarks/soak/gcp_soak_64_n2d_standard_32.json)** | 64 concurrent readers + 2 writers + live compactor (15.1 s, 480k final event rows) | Off | `exact_consistency_verified = true`, `0` errors | 643.4 QPS (`9,745` queries), 34.69 ms P50 / 519.93 ms P99 | Standalone operational soak | 24 live compactions |
| **[Multi-Process Cluster](https://github.com/future-agi/trajectdb/blob/main/benchmarks/cluster/gcp_multinode_n2d_standard_32.json)** | 2 shards + coordinator, 32 clients, 50,000 spans (15.0 s) | Off (`0` coord hits) | Exact scatter-gather (`50,000` spans), `0` errors | 3,532.3 scatter-gather QPS (`53,025` queries), 8.83 ms P50 / 13.59 ms P99 | Standalone cluster soak | 2 local shards |
"""

# The ClickBench rows of README.md:162-164 and results-summary.md:7-9 at 4be763b166c1, with
# rounded and unit-converted figures.
README_ROUNDED = """\
| Workload and artifact | Comparator | Cache drop | Result check | TrajectDB (latency · storage · load/ingest) | Comparator (latency · storage · load/ingest) |
| --- | --- | --- | --- | --- | --- |
| [ClickBench 100M (43Q)](benchmarks/clickbench/gcp_100m_n2d_standard_32.json) | DuckDB 2.0.1 (same VM) | Yes (OS caches dropped) | **43 / 43 PASS** vs DuckDB: `34` exact; `8` tie-break and `1` unordered-`LIMIT` matches where the SQL leaves row order open | 55.29 s / 6.06 s cold/hot sum · 10.03 GiB · load not captured (`null`) | 84.40 s / 11.58 s cold/hot sum · 18.10 GiB · 79.76 s load |
"""
SUMMARY_ROUNDED = """\
| Suite and artifact | Scale and comparator | Cache policy | Result check | TrajectDB latency | Comparator latency | Storage and load/ingest (TrajectDB vs comparator) |
| --- | --- | --- | --- | --- | --- | --- |
| **[ClickBench](https://github.com/future-agi/trajectdb/blob/main/benchmarks/clickbench/gcp_100m_n2d_standard_32.json)** | 99,997,497 rows (43 queries) vs same-VM DuckDB 2.0.1 | TrajectDB result cache off (`0` TrajectDB hits; DuckDB hit count not recorded); **OS caches dropped** before cold trials | **43 / 43 PASS** vs DuckDB: `34` exact; `8` tie-break and `1` unordered-`LIMIT` matches where the SQL leaves row order open | Cold 55.286 s / hot 6.063 s sum (507.5 / 36.4 ms geomean) | Cold 84.404 s / hot 11.577 s sum (848.8 / 63.5 ms geomean) | 10.03 GiB vs 18.10 GiB · load not captured (`null`) vs 79.76 s |
"""


# README.md:68-75 at 8391143878dd (TRA-2): "Undefeated" on the SearchBench and JSONBench rows and
# "#1" on the ClickBench row. The intro names the owner's "Grand Slam" section on a line that is
# not in README_KEPT_LINES, so the name is reported there.
README_8391143 = """\
Every result below was run live on identical **16-vCPU ARM64 GCP `c4a-standard-16`** hardware with `enable_query_cache = false`, per-query OS cache drops (`drop_caches = 3`) for Cold runs, and exact parity verification. Full scorecards & honest trade-offs: **[Grand Slam Scorecards](docs/benchmarks/grand-slam-scorecards.md)**.

| Benchmark Suite | Scale | **TrajectDB Verified Result** | Reference (Same VM) | Result |
| :--- | ---: | :--- | :--- | :--- |
| **[SearchBench 1B](benchmarks/searchbench/SCORECARD_1B_GCP_V3_FINAL.md)** | `1,000,000,000` logs | **`.ctidx` + SIMD + FST inverted search** | Datadog Husky | **`57 / 57` Wins (Undefeated)** |
| **[ClickBench 100M](benchmarks/clickbench/SCORECARD_100M_GCP.md)** | `100,000,000` web rows | **`4.206 s` Hot Sum** · `43.43 s` Cold | ClickHouse / DuckDB | **#1 Single-Node ARM64** |
| **[Official TPC-H SF10](benchmarks/tpch/SCORECARD_SF10_GCP.md)** | `86,586,082` rows (`22Q`) | **`0.727 s` Hot (`23.07 ms` geo)** · **`16.11 s` Cold** · **`2.01 GiB`** | DuckDB 2.0.1 (`1.340 s` Hot / `22.41 s` Cold / `2.82 GiB`) | **`22/22` Hot Wins (`1.84×`) · `21/22` Cold (`1.39×`)** |
| **[JSONBench 100M](benchmarks/jsonbench/SCORECARD_100M_GCP.md)** | `100,000,000` Bluesky JSON | **`0.716 s` Hot** · **`5.25 s` Cold** (`.ctseg` shredding) | ClickHouse / DuckDB | **`5 / 5` Wins (Undefeated)** |
"""

# README.md:77 at 8391143878dd (TRA-137): the c4a soak row.
README_SOAK_8391143 = """\
| **64-Client Live Mixed Soak** | `64` readers + `2` writers + compactor | **`18,235` queries (`893.0 QPS`)** | `query_cache = OFF` | **`0` Errors · Exact Bit-Parity** |
"""

# docs/benchmarks/results-summary.md:12 at 20102a3df564 (TRA-137): the soak row quoted the flag
# with no word that the artifact records no code revision.
SUMMARY_SOAK_20102A3 = """\
| **[64-Client Soak](https://github.com/future-agi/trajectdb/blob/main/benchmarks/soak/gcp_soak_64_n2d_standard_32.json)** | 64 concurrent readers + 2 writers + live compactor (15.147 s, 480,000 final event rows) | Result cache off (`query_cache: false`; no hit count recorded) | `exact_consistency_verified = true`, `0` errors | 643.4 QPS (`9,745` queries), 34.69 ms P50 / 519.931 ms P99 | Standalone operational soak | 24 live compactions |
"""

# docs/benchmarks/grand-slam-scorecards.md at b04a2744: the n2d soak row (:18), its correctness
# line (:64) and the reproduce block (:76-81), which builds tpch_bench but runs only the soak.
GRAND_SLAM_B04A274 = """\
| **64-Client Live Concurrent Soak** (`n2d-standard-32`) | **64 readers + 2 writers + live compactor** | **9,745 uncached queries (`643.4 QPS`) + 280k rows + 3,850 128-d spans + 24 live compactions** | `query_cache = OFF`, exact consistency | **`0` Errors · Exact Consistency Verified** |
- **Correctness:** **`0` errors**, **monotonic row visibility verified**, and **exact final consistency verified** (`480,000` final rows and bit-exact `SUM(val)` with zero dropped or duplicated rows during live compaction).
- **Reproduce locally or on GCP** (the section 3 soak ran for about `15 s` on `n2d-standard-32`; results depend on hardware):
  <!-- illustrative -->
  ```bash
  RUSTFLAGS="-C target-cpu=native" cargo build --locked --release --example tpch_bench --example concurrent_soak_bench
  ./target/release/examples/concurrent_soak_bench --clients 64 --duration-secs 15 --init-rows 200000 --init-spans 4000
  ```
"""


def walk_slogans(page, text):
    # Walk a page as check_page does: skip fenced examples, then drop inline code and link targets.
    # On the README, a line named in README_KEPT_LINES may use the owner's "Grand Slam" name.
    errors, fence = [], None
    for lineno, line in enumerate(text.splitlines(), 1):
        if fence:
            if line.strip() == fence:
                fence = None
            continue
        if opening := site.FENCE.match(line):
            fence = opening[1]
            continue
        prose = re.sub(r"`[^`]*`|\]\([^)]+\)", "", line)
        errors.extend(site.slogan_errors(page, f"{page}:{lineno}", prose, site.readme_kept(line)))
    return errors


def header_error(page, header_line, row_line):
    return (f"{page}:{header_line}: {MULTI_AGENT} records no cache drop, but the header of the "
            f"table holding it (row {row_line}) labels a column cold")


def setUpModule():
    # The checks read pages and artifacts by repository-relative path.
    os.chdir(ROOT)


class CacheDropLabelTests(unittest.TestCase):
    def test_artifact_records_no_cache_drop(self):
        self.assertTrue(site.records_no_cache_drop(MULTI_AGENT))
        self.assertFalse(site.records_no_cache_drop(CLICKBENCH))

    def test_4da7aed_readme_header_is_reported(self):
        errors = list(site.cache_drop_label_errors(README, README_4DA7AED))
        self.assertEqual(errors, [header_error(README, 3, 7)])

    def test_4da7aed_results_summary_header_is_reported(self):
        errors = list(site.cache_drop_label_errors(SUMMARY, SUMMARY_4DA7AED))
        self.assertEqual(errors, [header_error(SUMMARY, 3, 7)])

    def test_cold_header_without_a_no_drop_row_passes(self):
        table = "\n".join(line for line in README_4DA7AED.splitlines() if MULTI_AGENT not in line)
        self.assertEqual(list(site.cache_drop_label_errors(README, table)), [])

    def test_row_label_is_reported_in_any_case(self):
        table = (
            "| Workload and artifact | Cache drop | Latency |\n"
            "| --- | --- | --- |\n"
            f"| [Multi-Agent 1M Hot SSD (24Q)]({MULTI_AGENT}) | yes | 7.14 ms / 2.88 ms P50 |\n"
        )
        self.assertEqual(
            list(site.cache_drop_label_errors(README, table)),
            [f"README.md:3: {MULTI_AGENT} records no cache drop; do not label the row cold or Yes"],
        )

    def test_current_pages_pass(self):
        for page in (README, SUMMARY):
            self.assertIn(MULTI_AGENT, page.read_text(), f"{page} no longer links the Multi-Agent artifact")
        self.assertEqual(list(site.check_cache_drop_labels()), [])


class SameVmFigureTests(unittest.TestCase):
    def test_rounded_readme_row_is_reported(self):
        errors = list(site.check_same_vm_benchmarks({README: README_ROUNDED}))
        for missing in ("TrajectDB missing '55,285.713 ms / 6,063.107 ms cold/hot sum'",
                        "TrajectDB missing '10,772,371,913 bytes'",
                        "comparator missing '84,404.384 ms / 11,576.59 ms cold/hot sum'",
                        "comparator missing '19,433,271,296 bytes'",
                        "comparator missing '79.759 s load'"):
            self.assertIn(f"README.md:3: {CLICKBENCH} {missing}", errors)

    def test_rounded_results_summary_row_is_reported(self):
        errors = list(site.check_same_vm_benchmarks({SUMMARY: SUMMARY_ROUNDED}))
        for figure in ("55285.713", "6063.107", "10772371913", "84404.384", "11576.59",
                       "19433271296", "79.759"):
            self.assertIn(f"{SUMMARY}:3: {CLICKBENCH} figure {figure} is not quoted as the artifact records it",
                          errors)

    def test_current_pages_pass(self):
        self.assertEqual(list(site.check_same_vm_benchmarks()), [])


MULTIPLIER_ERROR = "state what the ClickHouse multiplier measures and link its artifact"


class ClickHouseMultiplierTests(unittest.TestCase):
    def test_bare_multiplier_is_reported(self):
        for prose in ("TrajectDB is 10x faster than ClickHouse.",
                      "**138.6× faster cold P95 than ClickHouse**",
                      "about 2.5 X Faster Than clickhouse on A1"):
            with self.subTest(prose=prose):
                self.assertEqual(list(site.bare_multiplier_errors("page.md:4", prose)),
                                 [f"page.md:4: {MULTIPLIER_ERROR}"])

    def test_scoped_figures_pass(self):
        for prose in ("a 1.94× per-query cold median speedup over ClickHouse across all 24 queries",
                      "lower first-run latency than ClickHouse on 18 of 24 queries",
                      "ClickHouse answered 10x more queries"):
            with self.subTest(prose=prose):
                self.assertEqual(list(site.bare_multiplier_errors("page.md:4", prose)), [])

    def test_docs_and_readme_prose_is_reported_but_not_code(self):
        # Inline code and tagged examples may quote the phrase. The README follows the same rule
        # outside the lines named in README_KEPT_LINES.
        text = ("TrajectDB is 10x faster than ClickHouse.\n"
                "Do not write `10x faster than ClickHouse`.\n"
                "<!-- illustrative -->\n"
                "```text\n"
                "10x faster than ClickHouse\n"
                "```\n")
        page = Path("docs/page.md")
        with tempfile.TemporaryDirectory() as tmp:
            os.chdir(tmp)
            try:
                page.parent.mkdir()
                page.write_text(text)
                README.write_text(text)
                page_errors = list(site.check_page(page))
                readme_errors = list(site.check_page(README))
            finally:
                os.chdir(ROOT)
        self.assertEqual(page_errors, [f"{page}:1: {MULTIPLIER_ERROR}"])
        self.assertEqual(readme_errors, [f"{README}:1: {MULTIPLIER_ERROR}"])

    def test_readme_section1_benchmark_methodology_disclosures(self):
        text = README.read_text()
        if any(marker in text for marker in ("26.12.1.1499", "138.7×", "207.2×")):
            for required in (
                "untagged pre-release/master server build",
                "2.01×",
                "3.45×",
                "30.04×",
                "1.84×",
                "2.31×",
                "6.92×",
                "`A2`",
                "`C4`",
                "`A5`",
                "`A6`",
            ):
                self.assertIn(required, text)
        else:
            self.assertNotIn("26.12.1.1499", text)

    def test_current_docs_pages_pass(self):
        # Walk every page as check_page does: skip fenced examples, inline code and link targets.
        for page in sorted(Path("docs").rglob("*.md")):
            fence = None
            for lineno, line in enumerate(page.read_text().splitlines(), 1):
                if fence:
                    if line.strip() == fence:
                        fence = None
                    continue
                if opening := site.FENCE.match(line):
                    fence = opening[1]
                    continue
                prose = re.sub(r"`[^`]*`|\]\([^)]+\)", "", line)
                self.assertEqual(list(site.bare_multiplier_errors(f"{page}:{lineno}", prose)), [])


TPCH = "benchmarks/tpch/gcp_sf10_n2d_standard_32.json"
FAST = [10, 10.1, 9.9, 10, 10.2, 10.1, 9.8]
SLOW = [20, 20.2, 19.8, 20.1, 19.9, 20, 20.3]
WIN = {"id": "Q01", "parity_ok": True, "trajectdb_ms": FAST, "comparator_ms": SLOW}
LOSS = {"id": "Q02", "parity_ok": True, "trajectdb_ms": SLOW, "comparator_ms": FAST}
# 1% apart with little noise: inside the 5% floor, so a tie (the plan's 1.01x case).
TIE = {"id": "Q03", "parity_ok": True,
       "trajectdb_ms": [100, 100.2, 99.8, 100.1, 99.9, 100, 100.1],
       "comparator_ms": [101, 101.2, 100.8, 101.1, 100.9, 101, 101.1]}
# Under 5% apart, but the noise is far larger than 5%: unstable, to be re-run.
UNSTABLE = {"id": "Q04", "parity_ok": True,
            "trajectdb_ms": [50, 150, 60, 140, 100, 55, 145],
            "comparator_ms": [102, 52, 148, 58, 142, 98, 104]}
PARITY_FAIL = {**WIN, "id": "Q05", "parity_ok": False}
# Four tight tries per engine with a steady 8% TrajectDB loss. comb(8, 4) = 70 permutations, so
# the smallest p-value is 2/70 > 1%: the loss can never be significant, and it must not be a tie.
STEADY_LOSS_FOUR_TRIES = {"id": "Q06", "parity_ok": True,
                          "trajectdb_ms": [108, 108.5, 107.8, 108.2],
                          "comparator_ms": [100, 100.3, 99.8, 100.1]}


def counts(*queries, phase="hot"):
    return site.significance_counts({"significance": {phase: {"config": "SF10", "queries": list(queries)}}})


def phases(**by_phase):
    return site.significance_counts({"significance": {
        phase: {"config": "SF10", "queries": list(queries)} for phase, queries in by_phase.items()}})


def row(claim):
    return f"| [TPC-H SF10 (22Q)]({TPCH}) | DuckDB 2.0.1 (same VM) | {claim} |\n"


class SignificanceVerdictTests(unittest.TestCase):
    def test_clear_win_and_loss(self):
        self.assertEqual(site.significance_verdict(FAST, SLOW), "win")
        self.assertEqual(site.significance_verdict(SLOW, FAST), "loss")

    def test_small_difference_with_low_noise_is_a_tie(self):
        self.assertEqual(site.significance_verdict(TIE["trajectdb_ms"], TIE["comparator_ms"]), "tie")
        # The 0.994x case: under 1% the other way is a tie too, not a loss.
        self.assertEqual(site.significance_verdict([100.6, 100.5, 100.7, 100.6, 100.4, 100.6, 100.5],
                                                   [100, 100.1, 99.9, 100, 100.2, 99.9, 100]), "tie")

    def test_noisy_query_is_unstable(self):
        self.assertEqual(site.significance_verdict(UNSTABLE["trajectdb_ms"], UNSTABLE["comparator_ms"]), "unstable")

    def test_three_tries_cannot_show_significance(self):
        # 20 permutations give at best p = 0.1: a 2x gap on three tries each is unstable.
        self.assertEqual(site.significance_verdict([10, 10.1, 9.9], [20, 20.2, 19.8]), "unstable")
        self.assertEqual(site.significance_verdict([10], [20, 20.1]), "unstable")

    def test_sampled_permutations_are_deterministic(self):
        ours = [10 + i / 100 for i in range(12)]
        theirs = [20 + i / 100 for i in range(12)]
        self.assertEqual(site.significance_verdict(ours, theirs), "win")
        self.assertEqual(site.significance_verdict(ours, theirs), site.significance_verdict(ours, theirs))

    def test_steady_loss_on_four_tries_is_unstable_not_a_tie(self):
        verdict = site.significance_verdict(STEADY_LOSS_FOUR_TRIES["trajectdb_ms"],
                                            STEADY_LOSS_FOUR_TRIES["comparator_ms"])
        self.assertNotEqual(verdict, "tie")
        self.assertEqual(verdict, "unstable")
        # The same loss with enough tries is a significant loss.
        self.assertEqual(site.significance_verdict([108, 108.5, 107.8, 108.2, 108.1, 107.9, 108.3],
                                                   [100, 100.3, 99.8, 100.1, 100.2, 99.9, 100]), "loss")
        # The noise threshold sits at the significance level, not below it.
        self.assertEqual(site.NOISE_QUANTILE, 1 - site.SIGNIFICANCE_ALPHA)


class VerdictClaimTests(unittest.TestCase):
    def errors(self, claim, artifact_counts):
        return list(site.verdict_claim_errors(README, row(claim), {TPCH: artifact_counts}))

    def test_undefeated_and_first_place_allow_ties(self):
        result = counts(WIN, WIN, TIE)
        self.assertEqual(self.errors("**Undefeated**", result), [])
        self.assertEqual(self.errors("**#1 Single-Node ARM64**", result), [])

    def test_undefeated_fails_on_a_significant_loss(self):
        errors = self.errors("**Undefeated**", counts(WIN, TIE, LOSS))
        self.assertEqual(len(errors), 1)
        self.assertIn("1 significant losses", errors[0])

    def test_undefeated_fails_on_an_unstable_query(self):
        errors = self.errors("**`22/22` Wins (Undefeated)**", counts(WIN, UNSTABLE))
        self.assertTrue(any("1 unstable" in e for e in errors), errors)

    def test_undefeated_fails_on_a_parity_failure(self):
        errors = self.errors("Undefeated", counts(WIN, PARITY_FAIL))
        self.assertTrue(any("1 parity failures" in e for e in errors), errors)

    def test_n_of_n_wins_needs_n_significant_wins(self):
        result = counts(WIN, WIN, TIE)
        errors = self.errors("**`3/3` Hot Wins**", result)
        self.assertEqual(errors, [f"README.md:1: '3/3` Hot Wins' does not match the hot results in {TPCH}: "
                                  "2 significant wins of 3 queries"])
        self.assertEqual(self.errors("**`2 / 3` Hot Wins**", result), [])

    def test_undefeated_fails_on_a_steady_loss_measured_with_four_tries(self):
        result = counts(WIN, STEADY_LOSS_FOUR_TRIES)
        self.assertEqual(result["hot"]["tie"], 0)
        errors = self.errors("**Undefeated**", result)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("1 unstable", errors[0])

    def test_phase_claims_are_checked_against_their_own_phase(self):
        # Hot: 2 wins of 2. Cold: 1 win of 2. The cold claim may not pass on hot data.
        result = phases(hot=[WIN, WIN], cold=[WIN, TIE])
        self.assertEqual(self.errors("**`2/2` hot wins** · **`1/2` cold wins**", result), [])
        errors = self.errors("**`2/2` hot wins** · **`2/2` cold wins**", result)
        self.assertEqual(errors, [f"README.md:1: '2/2` cold wins' does not match the cold results in {TPCH}: "
                                  "1 significant wins of 2 queries"])
        # A phase the artifact did not record cannot back a claim.
        errors = self.errors("**`2/2` cold wins**", counts(WIN, WIN))
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("needs cold significance results", errors[0])

    def test_claims_without_a_phase_must_hold_in_every_phase(self):
        result = phases(hot=[WIN, WIN], cold=[WIN, LOSS])
        errors = self.errors("**`2/2` Wins**", result)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("the cold results", errors[0])
        errors = self.errors("**Undefeated**", result)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("the cold results", errors[0])
        self.assertIn("1 significant losses", errors[0])
        self.assertEqual(self.errors("**Undefeated** · **#1**", phases(hot=[WIN, TIE], cold=[WIN, WIN])), [])

    def test_counts_without_wins_and_first_place_before_punctuation_are_claims(self):
        # The plan's TPC-H row form ("20/22 hot and 21/22 cold") names no 'wins' but is a claim.
        errors = self.errors("**20/22 hot and 21/22 cold** vs DuckDB", None)
        self.assertEqual(len(errors), 2, errors)
        self.assertTrue(all("needs significance results" in e for e in errors), errors)
        for text in ("#1, single node", "ranked #1.", "#1: fastest", "#1; ahead"):
            with self.subTest(text=text):
                self.assertEqual(len(self.errors(text, None)), 1)

    def test_counts_that_are_not_win_claims_pass(self):
        # Wording for a registered row whose artifact has no significance block yet.
        self.assertEqual(self.errors("TrajectDB shorter time on 20 of 22 queries hot and 21 of 22 cold "
                                     "(not significance-tested)", None), [])

    def test_claim_without_significance_results_fails(self):
        errors = self.errors("**`22/22` Hot Wins** · Undefeated", None)
        self.assertEqual(len(errors), 2)
        self.assertTrue(all("needs significance results" in e for e in errors), errors)

    def test_parity_counts_and_unregistered_rows_are_not_claims(self):
        self.assertEqual(self.errors("**22 / 22 PASS**", None), [])
        unregistered = "| [SearchBench](benchmarks/searchbench/x.md) | Datadog | **`57 / 57` Wins (Undefeated)** |\n"
        self.assertEqual(list(site.verdict_claim_errors(README, unregistered, {TPCH: None})), [])

    def test_current_pages_pass(self):
        self.assertEqual(list(site.check_verdict_claims()), [])


SHA = "0123456789abcdef" * 4
VALID_RESULT = {
    "provenance": {
        "schema": "bench_result_v2",
        "generated_at_utc": "2026-12-16T10:00:00Z",
        "git_sha": "0123456789abcdef0123456789abcdef01234567",
        "git_dirty": False,
        "build_profile": "release",
        "binaries": [{"role": "trajectdb_server", "name": "trajectdb", "sha256": SHA}],
        "argv": {"bench": ["tpch_bench", "--sf", "10"]},
        "host": {"cpu_model": "AMD EPYC 7B13", "nproc": 32, "mem_total_kib": 131072000,
                 "kernel": "6.8.0", "machine_type": "n2d-standard-32", "zone": None},
        "comparators": [{"name": "duckdb", "version": "2.0.1", "settings": {"threads": "32"}}],
        "protocol": {"trajectdb": {"restart_before_cold": True, "os_cache_drop": True, "internal_caches_cleared": []}},
        "result_cache_hits": {"trajectdb": {"queries": 0}},
        "datasets": [{"name": "lineitem.parquet", "sha256": SHA}],
    },
    "significance": {"hot": {"config": "SF10", "queries": [WIN]}},
}


class ResultProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.schema = json.loads(site.BENCH_RESULT_SCHEMA.read_text())

    def errors(self, data):
        return list(site.schema_errors(data, self.schema))

    def test_valid_result_passes(self):
        self.assertEqual(self.errors(VALID_RESULT), [])

    def test_missing_or_bad_fields_fail(self):
        def broken(change):
            data = copy.deepcopy(VALID_RESULT)
            change(data["provenance"])
            return self.errors(data)

        self.assertIn("$.provenance: missing git_sha", broken(lambda p: p.pop("git_sha")))
        self.assertTrue(broken(lambda p: p.update(git_dirty=True)))
        self.assertIn("$.provenance.binaries: needs at least 1 items", broken(lambda p: p.update(binaries=[])))
        self.assertTrue(broken(lambda p: p["binaries"][0].update(sha256="not-a-hash")))
        self.assertIn("$.provenance.host.nproc: below 1", broken(lambda p: p["host"].update(nproc=0)))
        self.assertIn("$.provenance.host.machine_type: expected string",
                      broken(lambda p: p["host"].update(machine_type=None)))
        self.assertTrue(broken(lambda p: p["result_cache_hits"]["trajectdb"].update(queries=-1)))
        self.assertTrue(broken(lambda p: p["protocol"]["trajectdb"].pop("restart_before_cold")))
        # A page-cache drop the harness could not establish is recorded as null and refused.
        self.assertIn("$.provenance.protocol.trajectdb.os_cache_drop: expected boolean",
                      broken(lambda p: p["protocol"]["trajectdb"].update(os_cache_drop=None)))
        # A target whose result-cache counters were never read has no entries, and is refused.
        self.assertIn("$.provenance.result_cache_hits.trajectdb: needs at least 1 entries",
                      broken(lambda p: p["result_cache_hits"].update(trajectdb={})))
        self.assertEqual(self.errors({"summary": {}}), ["$: missing provenance"])

    def test_significance_is_keyed_by_phase_with_five_tries_per_engine(self):
        data = copy.deepcopy(VALID_RESULT)
        data["significance"] = {"config": "SF10", "queries": [WIN]}
        errors = self.errors(data)
        self.assertIn("$.significance: unexpected config", errors)
        self.assertIn("$.significance: unexpected queries", errors)
        data = copy.deepcopy(VALID_RESULT)
        data["significance"] = {"cold": {"config": "SF10", "queries": [STEADY_LOSS_FOUR_TRIES]}}
        errors = self.errors(data)
        self.assertIn("$.significance.cold.queries[0].trajectdb_ms: needs at least 5 items", errors)
        self.assertIn("$.significance.cold.queries[0].comparator_ms: needs at least 5 items", errors)
        data["significance"] = {}
        self.assertIn("$.significance: needs at least 1 entries", self.errors(data))

    def test_refused_200x_session_fails_the_gate(self):
        data = copy.deepcopy(VALID_RESULT)
        data["schema_version"] = site.REPORT_200X_SCHEMA_VERSION
        data["public_report_blockers"] = ["cold run without a process restart and page-cache drop "
                                          "before every query: traject_cold"]
        self.assertIn("$.public_report_blockers: has more than 0 items", self.errors(data))
        data["public_report_blockers"] = []
        self.assertEqual(self.errors(data), [])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "benchmarks/schema").mkdir(parents=True)
            (root / "benchmarks/schema/bench_result_v2.json").write_text(site.BENCH_RESULT_SCHEMA.read_text())
            run = root / "benchmarks/prod_200x_suite/results/20261216/n2d-standard-32"
            run.mkdir(parents=True)
            refused = dict(data, public_report_blockers=["targets ran on different hosts"])
            (run / "report_200x.json").write_text(json.dumps(refused))
            unchecked = {k: v for k, v in data.items() if k != "public_report_blockers"}
            (run / "report_200x_unchecked.json").write_text(json.dumps(unchecked))
            # Any result under the 200x suite needs the field, whatever its schema_version says.
            (run / "report_plain.json").write_text(json.dumps(VALID_RESULT))
            os.chdir(root)
            try:
                errors = list(site.check_bench_results_provenance())
            finally:
                os.chdir(ROOT)
        prefix = "benchmarks/prod_200x_suite/results/20261216/n2d-standard-32"
        self.assertEqual(errors, [
            f"{prefix}/report_200x.json: $.public_report_blockers: has more than 0 items",
            f"{prefix}/report_200x_unchecked.json: $: missing public_report_blockers "
            "(the 200x harness's publication checks)",
            f"{prefix}/report_plain.json: $: missing public_report_blockers "
            "(the 200x harness's publication checks)",
        ])

    def test_misplaced_result_files_are_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "benchmarks/schema").mkdir(parents=True)
            (root / "benchmarks/schema/bench_result_v2.json").write_text(site.BENCH_RESULT_SCHEMA.read_text())
            results = root / "benchmarks/prod_200x_suite/results"
            (results / "2026-12-16").mkdir(parents=True)
            (results / "2026-12-16/x.json").write_text(json.dumps({"summary": {}}))
            (results / "20261216/n2d-standard-32/deeper").mkdir(parents=True)
            (results / "20261216/n2d-standard-32/deeper/report_200x.json").write_text(json.dumps(VALID_RESULT))
            (results / "20261216/n2d-standard-32/target_ch_hot.json").write_text(json.dumps({"target": "ch_hot"}))
            (results / "20261216/n2d-standard-32/bulk.json").write_text(json.dumps({"compressed_bytes": 1}))
            (results / "20261216/n2d-standard-32/report_200x.json").write_text(
                json.dumps(dict(VALID_RESULT, public_report_blockers=[])))
            os.chdir(root)
            try:
                errors = list(site.check_bench_results_provenance())
            finally:
                os.chdir(ROOT)
        reported = sorted(e.split(":", 1)[0] for e in errors)
        self.assertEqual(reported, [
            "benchmarks/prod_200x_suite/results/2026-12-16/x.json",
            "benchmarks/prod_200x_suite/results/20261216/n2d-standard-32/deeper/report_200x.json",
            "benchmarks/prod_200x_suite/results/20261216/n2d-standard-32/target_ch_hot.json",
        ])
        self.assertTrue(all("not a result file" in e for e in errors), errors)

    def test_result_files_are_found_and_checked(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "benchmarks/schema").mkdir(parents=True)
            (root / "benchmarks/schema/bench_result_v2.json").write_text(site.BENCH_RESULT_SCHEMA.read_text())
            day = root / "benchmarks/tpch/results/20261216"
            (day / "n2d-standard-32").mkdir(parents=True)
            (day / "c4a-standard-16.json").write_text(json.dumps({"summary": {}}))
            (day / "n2d-standard-32/report_200x.json").write_text(json.dumps(VALID_RESULT))
            (day / "n2d-standard-32/clickhouse_load_stats.json").write_text(json.dumps({"tables": {}}))
            (root / "benchmarks/tpch/gcp_sf10_old.json").write_text(json.dumps({"summary": {}}))
            os.chdir(root)
            try:
                errors = list(site.check_bench_results_provenance())
            finally:
                os.chdir(ROOT)
        self.assertEqual(errors, ["benchmarks/tpch/results/20261216/c4a-standard-16.json: $: missing provenance"])

    def test_current_results_carry_provenance(self):
        self.assertEqual(list(site.check_bench_results_provenance()), [])

    def test_200x_harness_writes_every_required_provenance_key(self):
        harness = (ROOT / "benchmarks/prod_200x_suite/bench_200x_vs_clickhouse.py").read_text()
        block = harness.split("def run_provenance", 1)[1].split("\ndef ", 1)[0]
        for key in self.schema["properties"]["provenance"]["required"]:
            self.assertIn(f'"{key}":', block, f"run_provenance does not write {key}")

    def history_errors(self, files, readme=None):
        """check_bench_results_provenance in a scratch tree holding `files` (path -> JSON value) and,
        when given, README.md."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "benchmarks/schema").mkdir(parents=True)
            (root / "benchmarks/schema/bench_result_v2.json").write_text(site.BENCH_RESULT_SCHEMA.read_text())
            for rel, value in files.items():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(json.dumps(value))
            if readme is not None:
                (root / "README.md").write_text(readme)
            os.chdir(root)
            try:
                return list(site.check_bench_results_provenance())
            finally:
                os.chdir(ROOT)

    def test_history_run_listed_as_not_evidence_passes_without_provenance(self):
        old = "benchmarks/tpch/results/history/20261211/c4a-standard-16.json"
        index = {"20261211/c4a-standard-16.json": "not evidence: Q11 ran at the SF1 fraction and returned 0 rows"}
        self.assertEqual(self.history_errors({
            old: {"summary": {}},
            "benchmarks/tpch/results/history/index.json": index,
        }), [])
        # The same file in a dated results directory is a result, and needs provenance.
        self.assertEqual(
            self.history_errors({"benchmarks/tpch/results/20261211/c4a-standard-16.json": {"summary": {}}}),
            ["benchmarks/tpch/results/20261211/c4a-standard-16.json: $: missing provenance"],
        )

    def test_history_runs_need_a_not_evidence_entry(self):
        errors = self.history_errors({
            "benchmarks/tpch/results/history/20261211/c4a-standard-16.json": {"summary": {}},
            "benchmarks/tpch/results/history/index.json": {
                "20261211/c4a-standard-16.json": "old run",
                "20261210/gone.json": "not evidence: never committed",
            },
            "benchmarks/prod_200x_suite/results/history/20261203/report_200x_v2.json": {"targets": {}},
            "benchmarks/prod_200x_suite/results/history/undated.json": {"targets": {}},
            "benchmarks/cluster/results/history/index.json": ["not", "a", "map"],
        })
        expected = (
            "benchmarks/tpch/results/history/index.json: 20261211/c4a-standard-16.json: give the reason as "
            '"not evidence: <defect>"',
            "benchmarks/tpch/results/history/index.json: 20261210/gone.json is not a history file of this suite",
            "benchmarks/prod_200x_suite/results/history/20261203/report_200x_v2.json: a run kept as history must "
            "be listed in benchmarks/prod_200x_suite/results/history/index.json",
            "benchmarks/prod_200x_suite/results/history/undated.json: not a result file",
            "benchmarks/cluster/results/history/index.json: map each",
        )
        for message in expected:
            self.assertTrue(any(e.startswith(message) for e in errors), (message, errors))
        self.assertEqual(len(errors), len(expected), errors)

    def test_history_backs_no_table_row_or_registered_artifact(self):
        old = "benchmarks/tpch/results/history/20261211/c4a-standard-16.json"
        files = {
            old: {"summary": {}},
            "benchmarks/tpch/results/history/index.json": {
                "20261211/c4a-standard-16.json": "not evidence: Q11 ran at the SF1 fraction and returned 0 rows"},
        }
        readme = (
            f"The earlier run is kept as [history]({old}).\n\n"
            "| Workload and artifact | Comparator | Result |\n"
            "| --- | --- | --- |\n"
            f"| [TPC-H SF10]({old}) | DuckDB 2.0.1 | 20/22 hot |\n"
        )
        self.assertEqual(self.history_errors(files, readme), [
            f"README.md:5: a table row links {old}, a run kept as history; history backs no published figure",
        ])
        registered = dict(site.SAME_VM_CLAIMS)
        site.SAME_VM_CLAIMS[old] = site._tpch_sides
        try:
            errors = self.history_errors(files)
        finally:
            site.SAME_VM_CLAIMS.clear()
            site.SAME_VM_CLAIMS.update(registered)
        self.assertEqual(errors, [f"SAME_VM_CLAIMS: {old} is a run kept as history and backs no published figure"])


class TpchFairUseTests(unittest.TestCase):
    PAGE = Path("benchmarks/tpch/SCORECARD.md")
    COMPLIANT = (
        "# SF10 Scorecard Derived from TPC-H\n\n"
        "These results are derived from the TPC-H benchmark and are not comparable to published\n"
        "TPC-H results. See [deviations](../../docs/benchmarks/tpch.md#deviations).\n"
    )

    def test_official_labels_are_reported(self):
        # Wording that the pages, the c4a artifact and the runner used before this check.
        for line in (
            "# TrajectDB — Live Official TPC-H SF10 Scorecard (`c4a-standard-16`)",
            "Full official **22-query TPC-H** (`Q01`–`Q22`) live benchmark at **Scale Factor 10**",
            '  "benchmark": "Official TPC-H SF10 (22 Queries, 60M lineitem / 86.6M total rows)",',
            "//! 2. **Official 22-Query TPC-H Benchmark Runner (`Q01`–`Q22`)**:",
            "//!    - Registers all 8 official TPC-H tables (`region`, `nation`,",
        ):
            errors = list(site.tpch_fair_use_errors(Path("examples/tpch_bench.rs"), line))
            self.assertEqual(len(errors), 1, line)

    def test_derived_labels_and_other_official_names_pass(self):
        for line in (
            "Derived from TPC-H SF10 (22 Queries, 60M lineitem / 86.6M total rows)",
            '"generator": "DuckDB official tpch extension dbgen(sf=10)",',
            "/// parameters (matching DuckDB's official `tpch_queries()` verbatim on Q01-Q14 & Q16-Q22, and",
            "Official ClickBench defines `length()` as UTF-8 byte length.",
        ):
            self.assertEqual(list(site.tpch_fair_use_errors(Path("x.rs"), line)), [], line)

    def test_page_needs_the_statement_and_the_deviation_link(self):
        bare = "# SF10 Scorecard Derived from TPC-H\n\n0.766 s hot sum vs DuckDB 2.0.1.\n"
        self.assertEqual(
            list(site.tpch_fair_use_errors(self.PAGE, bare)),
            [
                f"{self.PAGE}: TPC-H figures must say they are not comparable to published TPC-H results",
                f"{self.PAGE}: link the TPC-H deviation list (tpch.md#deviations)",
            ],
        )
        self.assertEqual(list(site.tpch_fair_use_errors(self.PAGE, self.COMPLIANT)), [])

    def test_tpch_page_must_keep_the_deviation_anchor(self):
        page = Path("docs/benchmarks/tpch.md")
        self.assertEqual(
            list(site.tpch_fair_use_errors(page, self.COMPLIANT)),
            [f"{page}: keep the TPC-H deviation list under a {{#deviations}} heading"],
        )
        anchored = self.COMPLIANT + "\n## Deviations from the TPC-H specification {#deviations}\n"
        self.assertEqual(list(site.tpch_fair_use_errors(page, anchored)), [])

    def test_runner_change_flags_the_deviation_list(self):
        source = 'col("l_extendedprice", Decimal),\ncol("l_shipdate", Str),\n'
        self.assertEqual(
            list(site.tpch_deviation_marker_errors(source)),
            ["examples/tpch_bench.rs: no longer loads TPC-H decimals as f64; update tpch.md#deviations"],
        )

    def test_tpch_runners_are_checked(self):
        for runner in ("benchmarks/tpch/run_interleaved.py", "benchmarks/tpch/run_tpch.py"):
            self.assertIn(Path(runner), site.TPCH_LABELLED_FILES)

    def test_result_labels_need_the_derived_prefix(self):
        artifact = Path("benchmarks/tpch/a.json")
        runner = Path("benchmarks/tpch/r.py")
        # The n2d artifact's label before this check, a label naming no suite, and a runner label.
        for path, line in (
            (artifact, '  "benchmark": "TPC-H SF10.0 (22 Queries)",'),
            (artifact, '  "benchmark": "SF10.0 (22 Queries)",'),
            (runner, '            "benchmark": f"TPC-H SF{scale_factor} ({len(queries)} Queries)",'),
        ):
            self.assertEqual(
                list(site.tpch_result_label_errors(path, line)),
                [f'{path}:1: start the "benchmark" label with "Derived from TPC-H"'],
                line,
            )
        for path, line in (
            (artifact, '  "benchmark": "Derived from TPC-H SF10.0 (22 Queries)",'),
            (runner, '"benchmark": f"Derived from TPC-H SF{scale_factor} ({len(queries)} Queries), engines interleaved",'),
            (runner, '"benchmark": "ClickBench 100M",'),
        ):
            self.assertEqual(list(site.tpch_result_label_errors(path, line)), [], line)

    def test_tpch_page_keeps_the_github_anchor(self):
        heading = "## Deviations from the TPC-H specification {#deviations}\n"
        anchor = '<a id="deviations"></a>\n\n'
        for source in (heading, anchor + "Another paragraph.\n\n" + heading, anchor):
            self.assertEqual(len(list(site.tpch_github_anchor_errors(source))), 1, source)
        self.assertEqual(list(site.tpch_github_anchor_errors(anchor + heading)), [])

    def test_current_files_pass(self):
        self.assertEqual(list(site.check_tpch_fair_use()), [])


TPCH_N2D = "benchmarks/tpch/gcp_sf10_n2d_standard_32.json"
TPCH_C4A = "benchmarks/tpch/gcp_sf10_c4a_standard_16.json"
CLICKBENCH_C4A = "benchmarks/clickbench/gcp_100m_c4a_standard_16.json"
JSONBENCH_C4A = "benchmarks/jsonbench/gcp_100m_c4a_standard_16.json"
SEARCHBENCH_C4A = "benchmarks/searchbench/gcp_1b_gcs_v3_c4a_standard_16.json"

# The README TPC-H row at 50259dedd3e4 (README.md:75), with its scorecard link pointed at the
# JSON artifact of the same c4a-standard-16 run. The artifact records 20 hot and 20 cold wins for
# the co-partitioned layout (11 hot and 19 cold without co-partitioning), not 22 and 21.
README_C4A_OVERCLAIM = (
    f"| **[Official TPC-H SF10]({TPCH_C4A})** | `86,586,082` rows (`22Q`) | **`0.727 s` Hot "
    "(`23.07 ms` geo)** · **`16.11 s` Cold** · **`2.01 GiB`** | DuckDB 2.0.1 (`1.340 s` Hot / "
    "`22.41 s` Cold / `2.82 GiB`) | **`22/22` Hot Wins (`1.84×`) · `21/22` Cold (`1.39×`)** |\n"
)

# Lines of the README at 50259dedd3e4 that the documentation style rules report.
README_BASE_STYLE_LINES = (
    "| **[SearchBench 1B](benchmarks/searchbench/SCORECARD_1B_GCP_V3_FINAL.md)** | `1,000,000,000` logs "
    "| **`.ctidx` + SIMD + FST inverted search** | Datadog Husky | **`57 / 57` Wins (Undefeated)** |",
    "| **[ClickBench 100M](benchmarks/clickbench/SCORECARD_100M_GCP.md)** | `100,000,000` web rows | "
    "**`4.206 s` Hot Sum** · `43.43 s` Cold | ClickHouse / DuckDB | **#1 Single-Node ARM64** |",
    "### 0. Grand Slam 5-Benchmark Sweep (16-vCPU ARM64 `c4a-standard-16`, `query_cache = OFF`)",
    "### 1. Head-to-Head: TrajectDB `v1.4.0` vs ClickHouse `26.12.1.1499` (`10.34M` Spans / "
    "`345.98 GB` Raw JSON, 32 vCPUs)",
    "### 2. `v1.12.0` / `v1.11.0` SQL Hot-Path, Compression, Distributed Spill, Streaming & "
    "Lakehouse Proofs (Live 32-vCPU AMD EPYC)",
    # README.md:23, :69 and :76, and the first two cells of README.md:55.
    "[**60-Second Quickstart**](#60-second-quickstart) • [**TrajectDB Studio (Browser IDE)**]"
    "(docs/guides/trajectdb-studio.md) • [**Live WASM Playground**]"
    "(https://future-agi.github.io/trajectdb/playground/) • [**5-Benchmark Grand Slam**]"
    "(#0-grand-slam-5-benchmark-sweep-16-vcpu-arm64-c4a-standard-16) • [**PostgreSQL CDC V2**]"
    "(docs/guides/postgresql-cdc.md) • [**Developer Cookbook**](docs/guides/developer-cheatsheet.md) "
    "• [**Docs Portal**](https://future-agi.github.io/trajectdb/)",
    "Every result below was run live on identical **16-vCPU ARM64 GCP `c4a-standard-16`** hardware "
    "with `enable_query_cache = false`, per-query OS cache drops (`drop_caches = 3`) for Cold runs, "
    "and exact parity verification. Full scorecards & honest trade-offs: **[Grand Slam Scorecards]"
    "(docs/benchmarks/grand-slam-scorecards.md)**.",
    "| **[JSONBench 100M](benchmarks/jsonbench/SCORECARD_100M_GCP.md)** | `100,000,000` Bluesky JSON | "
    "**`0.716 s` Hot** · **`5.25 s` Cold** (`.ctseg` shredding) | ClickHouse / DuckDB | "
    "**`5 / 5` Wins (Undefeated)** |",
    "| **Columnar Speed, Search, JSON, Vector & 10B-Span Catalog** | **5-Benchmark Grand Slam on "
    "identical `c4a-standard-16` (`query_cache=OFF`):** SearchBench 1B (`57/57` vs Datadog Husky), "
    "ClickBench 100M (`4.206 s`), TPC-H SF10 (`22/22` Hot vs DuckDB 2.0.1 at `0.727 s`, `21/22` Cold), "
    "JSONBench 100M (`5/5` at `0.716 s`), Cohere 1M (`9,738 QPS @ 0.958 R@10`) |",
)

# Lines of the README at 50259dedd3e4 with a count of won queries that links no JSON artifact:
# README.md:75, which links only its scorecard, the last cell of README.md:109, and README.md:125,
# whose count only "Beats" marks.
README_BASE_UNLINKED_WIN_LINES = (
    "| **[Official TPC-H SF10](benchmarks/tpch/SCORECARD_SF10_GCP.md)** | `86,586,082` rows (`22Q`) | "
    "**`0.727 s` Hot (`23.07 ms` geo)** · **`16.11 s` Cold** · **`2.01 GiB`** | DuckDB 2.0.1 "
    "(`1.340 s` Hot / `22.41 s` Cold / `2.82 GiB`) | **`22/22` Hot Wins (`1.84×`) · `21/22` Cold "
    "(`1.39×`)** |",
    "| **`v1.12.0` TPC-H `SF 1.0` (8-Query Subset)** | **`1.29×–3.42×` faster cold on ALL `8/8` "
    "queries vs TrajectDB `v1.11.0` (`15.47 -> 8.03 ms`)** |",
    "| **TPC-H `SF 0.2` & `SF 1.0` (`v1.12.0`)** | `8`-query TPC-H subset (`6` multi-table joins incl. "
    "6-way `Q05` + `Q01`/`Q06` scans, `100%` parity) | Beats DuckDB `2.0.1` cold on **`6/8` `SF 0.2` "
    "queries** (6-way `Q05` `5.55` vs `8.07 ms`); **`SF 1.0` (`600k` lineitems):** `Q01 = 9.62 ms`, "
    "`Q06 = 2.99 ms`, `Q10 = 11.38 ms`, **6-way `Q05 = 6.76 ms`**, Cold Mean **`8.03 ms`** (`1.93×` "
    "faster than TrajectDB `v1.11.0`), Warm **`0.43–0.57 ms`** |",
)
UNLINKED_ERROR = "link the committed JSON artifact under benchmarks/ that this win count comes from"

# Base lines whose rewrite landed with the owner-reviewed README of PR #215: README.md:69, :75 and
# :125 at 50259dedd3e4. README_KEPT_LINES may only name lines of the current README
# (readme_kept_line_errors), so their phrases left the list. Every other base line still names a
# line of that README which breaks a rule, and stays kept.
README_BASE_REWRITTEN_IN_215 = (
    next(line for line in README_BASE_STYLE_LINES if line.startswith("Every result below was run live")),
    next(line for line in README_BASE_UNLINKED_WIN_LINES if "[Official TPC-H SF10]" in line),
    next(line for line in README_BASE_UNLINKED_WIN_LINES if "Beats DuckDB `2.0.1` cold" in line),
)


def assert_kept_until_rewritten(test, line):
    # All historical base lines have been rewritten out of README.md, so README_KEPT_LINES is empty.
    test.assertNotIn(line, README.read_text())
    test.assertFalse(site.readme_kept(line))


def no_win_counts_error(where, *artifacts):
    return (f"{where}: no linked artifact ({', '.join(artifacts)}) gives win counts to check this "
            "count against; link the committed JSON artifact under benchmarks/ that it comes from")


# A proposed SearchBench row that linked the SearchBench JSON artifact for its counts. That
# artifact holds no comparator times, so its counts cannot be checked against it.
SEARCHBENCH_UNCHECKED_COUNTS = (
    f"| **[SearchBench 1B]({SEARCHBENCH_C4A})** ([scorecard](benchmarks/searchbench/SCORECARD_1B_GCP_V3_FINAL.md)) "
    "| `1,000,000,000` logs "
    "| **`.ctidx` + SIMD + FST inverted search** | Published Datadog Husky results (AWS `m8gd.4xlarge`) "
    "| **Shorter on `57 / 57` shared queries** (full overlap `68 / 77` cold, `72 / 77` hot) |"
)

# README replacement lines written for the owner's review of the README at 50259dedd3e4, before
# PR #215; the README.md line numbers below are those of that base. Each count is the artifact's
# own, and each line with a count links the JSON artifact it comes from, so the tests use them as
# lines that pass every README rule. They are not the current proposals: PR #215 reworded the
# README, and its TPC-H row (README_215_TPCH_ROW) cites the run of 15 December, so the TPC-H row,
# the trade-offs line and the README.md:55 cell below, which give the earlier c4a run's `0.766 s`
# figures and link TPCH_C4A, describe a run the README no longer leads with.
PROPOSED_README_LINES = (
    "### 0. Five-benchmark sweep (16-vCPU ARM64 `c4a-standard-16`, `query_cache = OFF`)",
    # README.md:73. The SearchBench artifact holds no Datadog times, so the row states the
    # shared-query geomeans it records (`geomean_ms`) instead of a count of won queries.
    f"| **[SearchBench 1B]({SEARCHBENCH_C4A})** ([scorecard](benchmarks/searchbench/SCORECARD_1B_GCP_V3_FINAL.md)) "
    "| `1,000,000,000` logs "
    "| **`.ctidx` + SIMD + FST inverted search** | Published Datadog BYOC `0.1.36` results (AWS "
    "`m8gd.4xlarge`, S3) | **`68.24 ms` cold / `40.34 ms` hot geomean on the `57` shared queries** "
    "(cold excludes the per-query metadata mount; published Datadog BYOC `515.2 ms` / `344.4 ms`) |",
    f"| **[ClickBench 100M]({CLICKBENCH_C4A})** | `100,000,000` web rows | **`4.206 s` Hot Sum** · "
    "`43.43 s` Cold | DuckDB 2.0.1 (same VM) | **Faster on `34 / 43` hot · `36 / 43` cold** "
    "(parity `UNVERIFIED`) |",
    # Base README.md:75 and its trade-offs line, for the earlier c4a run. PR #215 replaced the row
    # with README_215_TPCH_ROW and moved these figures to README.md:85 (README_215_EARLIER_RUNS).
    f"| **[Official TPC-H SF10]({TPCH_C4A})** ([scorecard](benchmarks/tpch/SCORECARD_SF10_GCP.md)) | "
    "`86,586,082` rows (`22Q`) | **`0.766 s` Hot (`25.37 ms` geo)** · **`16.08 s` Cold** · "
    "**`2.01 GiB`** | DuckDB 2.0.1 (same VM; `1.340 s` Hot / `22.41 s` Cold / `2.82 GiB`) | "
    "**Faster on `20/22` hot (slower on Q11, Q16) · `20/22` cold (slower on Q16, Q22)** |",
    "> *Trade-offs:* DuckDB 2.0.1 loaded SF10 Parquet faster (`13.711 s` vs TrajectDB `20.669 s` in "
    "`balanced` compression mode), and DuckDB was faster on `Q11` hot (`10.382` vs `19.551 ms`), "
    "`Q16` hot and cold (`52.565` vs `58.4 ms`; `70.192` vs `80.154 ms`) and `Q22` cold (`109.552` "
    f"vs `120.94 ms`), per the [TPC-H artifact]({TPCH_C4A}).",
    "### 1. Head-to-head with ClickHouse on `10.34M` spans (`345.98 GB` raw JSON, 32 vCPUs, "
    "historical run)",
    "### 2. SQL hot-path, compression, distributed spill, streaming and lakehouse measurements "
    "(32-vCPU AMD EPYC, historical runs)",
    f"TPC-H SF10 on one `n2d-standard-32` VM vs DuckDB 2.0.1 ([artifact]({TPCH_N2D})): faster on "
    "20 of 22 queries hot (best of 2 runs; slower on Q07 and Q09) and on 21 of 22 queries on the "
    "first run (OS cache state not recorded; slower on Q22 by 0.965 ms).",
    # README.md:23; the anchor on README.md:66 keeps its id, so existing links still resolve.
    "[**60-Second Quickstart**](#60-second-quickstart) • [**TrajectDB Studio (Browser IDE)**]"
    "(docs/guides/trajectdb-studio.md) • [**Live WASM Playground**]"
    "(https://future-agi.github.io/trajectdb/playground/) • [**Five-benchmark sweep**]"
    "(#0-grand-slam-5-benchmark-sweep-16-vcpu-arm64-c4a-standard-16) • [**PostgreSQL CDC V2**]"
    "(docs/guides/postgresql-cdc.md) • [**Developer Cookbook**](docs/guides/developer-cheatsheet.md) "
    "• [**Docs Portal**](https://future-agi.github.io/trajectdb/)",
    # The first two cells of README.md:55; the third cell is unchanged.
    "| **Columnar Speed, Search, JSON, Vector & 10B-Span Catalog** | **Five benchmarks on one "
    "`c4a-standard-16` VM (`query_cache=OFF`), with per-query results in the [benchmark table]"
    "(#0-grand-slam-5-benchmark-sweep-16-vcpu-arm64-c4a-standard-16):** SearchBench 1B, ClickBench "
    "100M (`4.206 s` hot sum), TPC-H SF10 (`0.766 s` hot sum), JSONBench 100M (`0.716 s` hot sum), "
    "Cohere 1M (`9,738 QPS @ 0.958 R@10`) |",
    # README.md:69.
    "Every result below was run live on identical **16-vCPU ARM64 GCP `c4a-standard-16`** hardware "
    "with `enable_query_cache = false`, per-query OS cache drops (`drop_caches = 3`) for Cold runs, "
    "and parity checks where each artifact records them (the ClickBench parity of this sweep is "
    "`UNVERIFIED`). Full scorecards and trade-offs: **[Benchmark scorecards]"
    "(docs/benchmarks/grand-slam-scorecards.md)**.",
    # README.md:76. TrajectDB was faster than both DuckDB setups on every query, hot and cold.
    f"| **[JSONBench 100M]({JSONBENCH_C4A})** ([scorecard](benchmarks/jsonbench/SCORECARD_100M_GCP.md)) "
    "| `100,000,000` Bluesky JSON | **`0.716 s` Hot** · **`5.25 s` Cold** (`.ctseg` shredding) | "
    "DuckDB 2.0.1 (same VM; shredded `STRUCT` and native JSON) | **Faster than both DuckDB setups on "
    "`5 / 5` queries hot and cold** |",
    # The first and last cells of README.md:109; the middle cells are unchanged.
    "| **`v1.12.0` TPC-H `SF 1.0` (8-Query Subset)** | **`1.29×–3.42×` shorter cold time per query "
    "than TrajectDB `v1.11.0` (cold mean `15.47 -> 8.03 ms`)** |",
    # README.md:125. No artifact of the SF 0.2 run is committed, so the row states its one quoted
    # query time instead of a count of won queries.
    "| **TPC-H `SF 0.2` & `SF 1.0` (`v1.12.0`)** | `8`-query TPC-H subset (`6` multi-table joins incl. "
    "6-way `Q05` + `Q01`/`Q06` scans, `100%` parity) | Cold 6-way `Q05` at `SF 0.2`: `5.55 ms` vs "
    "DuckDB `2.0.1` `8.07 ms` (historical run with no committed per-query artifact); **`SF 1.0` "
    "(`600k` lineitems):** `Q01 = 9.62 ms`, `Q06 = 2.99 ms`, `Q10 = 11.38 ms`, **6-way `Q05 = 6.76 "
    "ms`**, Cold Mean **`8.03 ms`** (`1.93×` faster than TrajectDB `v1.11.0`), Warm "
    "**`0.43–0.57 ms`** |",
    # README.md:78. The figures are kept. No report of this run is committed under benchmarks/,
    # and the committed n2d-standard-32 soak artifact is a different run.
    "| **64-client mixed soak** | `64` readers + `2` writers + compactor | **`18,235` queries with "
    "the result cache off (`893 QPS`) + `368k` rows + `34` live compactions** | "
    "`query_cache = OFF` | **`0` errors · exact parity** (historical run with no committed run "
    "report; the committed `n2d-standard-32` soak run is in the same-VM table below) |",
    # README.md:79. The section heading says `query_cache = OFF`, but this run used the default
    # coordinator query cache, so the row says so next to its QPS figure.
    "| **3-VM GCP cluster** | `3 × c4a-standard-8` (`24` vCPUs, VPC TCP) | **`116,233 spans/s` "
    "ingest (`wal-fsync=1`) · `78,680 QPS` with the coordinator query cache on (`2.36M` queries, "
    "P99 `1.11 ms`)** | Coordinator + 2 remote shard VMs | **`0` errors · cross-VM exact parity** "
    "(historical run with no committed run report) |",
)


def computed_wins(artifact, side):
    # Per-query wins and losses of one TrajectDB layout against DuckDB, from `queries[]`.
    data = json.loads(Path(artifact).read_text())
    hot, cold = [], []
    for query in data["queries"]:
        ours, theirs = query[side], query["duckdb_2_0_1"]
        hot.append((query["id"], ours["hot_min_ms"] < theirs["hot_min_ms"]))
        cold.append((query["id"], ours["cold_ms"] < theirs["cold_ms"]))
    return hot, cold


class WinCountTests(unittest.TestCase):
    def test_summary_fields_equal_the_per_query_counts(self):
        for artifact, side, hot_losses, cold_losses in (
                (TPCH_N2D, "trajectdb", ["Q07", "Q09"], ["Q22"]),
                (TPCH_C4A, "trajectdb_copart_p64", ["Q11", "Q16"], ["Q16", "Q22"])):
            with self.subTest(artifact=artifact):
                hot, cold = computed_wins(artifact, side)
                summary = json.loads(Path(artifact).read_text())["summary"][side]
                self.assertEqual(sum(won for _, won in hot), summary["hot_wins_vs_duckdb"])
                self.assertEqual(sum(won for _, won in cold), summary["cold_wins_vs_duckdb"])
                self.assertEqual([qid for qid, won in hot if not won], hot_losses)
                self.assertEqual([qid for qid, won in cold if not won], cold_losses)
        hot, cold = computed_wins(TPCH_C4A, "trajectdb_non_copart")
        self.assertEqual((sum(won for _, won in hot), sum(won for _, won in cold)), (11, 19))

    def test_recorded_win_counts(self):
        self.assertEqual(site.recorded_win_counts(TPCH_N2D),
                         ({"hot": {20}, "cold": {21}}, frozenset({22})))
        self.assertEqual(site.recorded_win_counts(TPCH_C4A),
                         ({"hot": {20, 11}, "cold": {20, 19}}, frozenset({22})))
        self.assertIsNone(site.recorded_win_counts(MULTI_AGENT))
        self.assertTrue(site.records_cache_drop(TPCH_C4A))
        self.assertTrue(site.records_cache_drop(CLICKBENCH))
        self.assertFalse(site.records_cache_drop(TPCH_N2D))

    def test_counts_come_from_per_query_times_when_no_summary_records_them(self):
        # JSONBench records per-query times for TrajectDB and two DuckDB setups but no count. A win
        # needs a shorter time than both setups: 5 of 5 queries, hot and cold.
        self.assertEqual(site.recorded_win_counts(JSONBENCH_C4A),
                         ({"hot": {5}, "cold": {5}}, frozenset({5})))
        self.assertTrue(site.records_cache_drop(JSONBENCH_C4A))
        # The SearchBench artifact holds no comparator times, so it gives no count.
        self.assertIsNone(site.recorded_win_counts(SEARCHBENCH_C4A))
        query = {"id": "Q1", "trajectdb": {"cold_ms": 5.0, "hot_min_ms": 1.0},
                 "first": {"cold_ms": 9.0, "hot_min_ms": 2.0},
                 "second": {"cold_ms": 4.0, "hot_min_ms": 3.0},
                 "speedup_vs_first": {"cold": 1.8, "hot_min": 2.0}}
        self.assertEqual(site.per_query_win_counts([query]), {"hot": {1}, "cold": {0}})
        self.assertIsNone(site.per_query_win_counts([{"trajectdb": query["trajectdb"]}]))
        self.assertIsNone(site.per_query_win_counts([]))

    def test_wrong_count_on_a_jsonbench_line_is_reported(self):
        line = next(line for line in PROPOSED_README_LINES if JSONBENCH_C4A in line)
        self.assertEqual(list(site.win_count_claim_errors(README, line)), [])
        wrong = line.replace("`5 / 5` queries", "`4 / 5` queries")
        self.assertNotEqual(wrong, line)
        self.assertEqual(list(site.win_count_claim_errors(README, wrong)), [
            f"README.md:1: 4 / 5 hot and cold is not a win count recorded in {JSONBENCH_C4A}",
        ])

    def test_beats_marks_a_win_count(self):
        # README.md:125 at 50259dedd3e4 marks its count only with "Beats".
        self.assertEqual(
            list(site.win_claims("Beats DuckDB `2.0.1` cold on **`6/8` `SF 0.2` queries**")),
            [(6, 8, ())])

    def test_the_strictest_recorded_count_is_the_one_a_page_may_cite(self):
        # benchmarks/tpch/check_tpch_parity.py writes all three hot counts. The interval count
        # replaces the best-setup count, which replaces the first-setup count; a null interval
        # count (too few hot runs) leaves the best-setup count.
        block = {"queries_total": 22, "hot_wins_vs_duckdb": 22, "hot_wins_vs_duckdb_best_setup": 21,
                 "hot_wins_vs_duckdb_best_setup_ci95": 20, "cold_wins_vs_duckdb": 22,
                 "cold_wins_vs_duckdb_best_setup": 21}
        with tempfile.TemporaryDirectory() as tmp:
            strict = Path(tmp) / "with_interval.json"
            strict.write_text(json.dumps({"summary": {"trajectdb": block}}))
            self.assertEqual(site.recorded_win_counts(str(strict)),
                             ({"hot": {20}, "cold": {21}}, frozenset({22})))
            loose = Path(tmp) / "without_interval.json"
            loose.write_text(json.dumps({"summary": {"trajectdb": {
                **block, "hot_wins_vs_duckdb_best_setup_ci95": None}}}))
            self.assertEqual(site.recorded_win_counts(str(loose)),
                             ({"hot": {21}, "cold": {21}}, frozenset({22})))

    def test_pass_counts_and_decimal_figures_are_not_win_counts(self):
        line = ("| **22 / 22 PASS** vs DuckDB | Cold 19,003.719 ms / hot 1,121.663 ms sum "
                "(643.98 / 36.693 ms geomean) | Checks passed for 21 / 22 within tolerance |")
        self.assertEqual(list(site.win_claims(line)), [])

    def test_kinds_are_read_from_the_text_after_each_count(self):
        self.assertEqual(
            list(site.win_claims("**`22/22` Hot Wins (`1.84×`) · `21/22` Cold (`1.39×`)**")),
            [(22, 22, ("hot",)), (21, 22, ("cold",))])
        self.assertEqual(
            list(site.win_claims("faster on 20 of 22 queries hot (best of 2 runs) and on 21 of 22 "
                                 "queries on the first run (OS cache state not recorded)")),
            [(20, 22, ("hot",)), (21, 22, ("first-run",))])
        self.assertEqual(list(site.win_claims("lower latency on 21 of 22 queries")), [(21, 22, ())])

    def test_overclaimed_c4a_row_is_reported(self):
        errors = list(site.win_count_claim_errors(README, README_C4A_OVERCLAIM))
        self.assertEqual(errors, [
            f"README.md:1: 22 / 22 hot is not a win count recorded in {TPCH_C4A}",
            f"README.md:1: 21 / 22 cold is not a win count recorded in {TPCH_C4A}",
        ])

    def test_n2d_overclaims_and_unbacked_cold_label_are_reported(self):
        text = (f"Faster on 22 of 22 queries hot ([artifact]({TPCH_N2D})).\n"
                f"[TPC-H]({TPCH_N2D}): 20 / 21 hot.\n"
                f"[TPC-H]({TPCH_N2D}): 21 / 22 cold.\n"
                f"[TPC-H]({TPCH_N2D}): 21 / 22 first-run.\n"
                "```text\n"
                f"[TPC-H]({TPCH_N2D}): 22 / 22 hot\n"
                "```\n")
        self.assertEqual(list(site.win_count_claim_errors(README, text)), [
            f"README.md:1: 22 / 22 hot is not a win count recorded in {TPCH_N2D}",
            f"README.md:2: 20 / 21 hot is not a win count recorded in {TPCH_N2D}",
            f"README.md:3: {TPCH_N2D} does not record an OS cache drop, so call 21 / 22 a "
            "first-run count, not cold",
        ])

    def test_proposed_readme_lines_pass(self):
        for line in PROPOSED_README_LINES:
            with self.subTest(line=line):
                self.assertEqual(list(site.win_count_claim_errors(README, line)), [])
                prose = re.sub(r"`[^`]*`|\]\([^)]+\)", "", line)
                self.assertIsNone(site.SLOGANS.search(prose))
                self.assertIsNone(site.HEADING.match(line))
                self.assertEqual(list(site.bare_multiplier_errors("README.md:1", prose)), [])
                # A proposed line needs no exception: it passes every README rule by itself.
                self.assertFalse(site.readme_kept(line))
                self.assertEqual(list(site.readme_line_errors("README.md:1", line)), [])

    def test_base_readme_lines_fail_the_documentation_style_rules(self):
        # These lines are why README_KEPT_LINES names them until their rewrite is reviewed.
        for line in README_BASE_STYLE_LINES:
            with self.subTest(line=line):
                prose = re.sub(r"`[^`]*`|\]\([^)]+\)", "", line)
                self.assertTrue(site.SLOGANS.search(prose) or site.HEADING.match(line))
                assert_kept_until_rewritten(self, line)

    def test_current_pages_pass(self):
        pages = [README, *sorted(Path("docs").rglob("*.md"))]
        self.assertEqual(list(site.check_win_count_claims(pages)), [])


class ReadmeRuleTests(unittest.TestCase):
    def test_unlinked_win_counts_are_reported(self):
        for line in README_BASE_UNLINKED_WIN_LINES:
            with self.subTest(line=line):
                self.assertEqual(list(site.unlinked_win_count_errors("README.md:7", line)),
                                 [f"README.md:7: {UNLINKED_ERROR}"])
                assert_kept_until_rewritten(self, line)
        missing = "Faster on 3 of 4 queries ([artifact](benchmarks/tpch/no_such_run.json))."
        self.assertEqual(list(site.unlinked_win_count_errors("README.md:7", missing)),
                         [f"README.md:7: {UNLINKED_ERROR}"])

    def test_counts_beside_an_artifact_without_win_counts_are_reported(self):
        # A link to a committed artifact backs a count only when the artifact gives win counts.
        self.assertEqual(
            list(site.unlinked_win_count_errors("README.md:7", SEARCHBENCH_UNCHECKED_COUNTS)),
            [no_win_counts_error("README.md:7", SEARCHBENCH_C4A)])
        line = f"Lower first-run latency on 18 of 24 queries ([artifact]({MULTI_AGENT}))."
        self.assertEqual(list(site.unlinked_win_count_errors("README.md:7", line)),
                         [no_win_counts_error("README.md:7", MULTI_AGENT)])
        # Beside an artifact that gives counts, win_count_claim_errors checks the count against it.
        both = f"Faster on 20 of 22 queries hot ([artifact]({TPCH_C4A}), [run]({MULTI_AGENT}))."
        self.assertEqual(list(site.unlinked_win_count_errors("README.md:7", both)), [])

    def test_linked_win_counts_and_pass_counts_are_not_reported(self):
        for line in (README_C4A_OVERCLAIM,
                     f"| [TPC-H SF10 (22Q)]({TPCH_N2D}) | **22 / 22 PASS** vs DuckDB |",
                     "| **Browser & Node WASM** | `12/12` E2E gates |"):
            with self.subTest(line=line):
                self.assertEqual(list(site.unlinked_win_count_errors("README.md:7", line)), [])

    def test_readme_follows_the_rules_outside_kept_lines(self):
        text = ("### 0. Grand Slam 5-Benchmark Sweep (16-vCPU ARM64)\n"
                "A grand slam result.\n"
                "### Notes for v1.12.0\n"
                "Faster on 3 of 4 queries.\n"
                f"Faster on 20 of 22 queries hot ([artifact]({TPCH_C4A})).\n")
        with mock.patch.object(site, "README_KEPT_LINES", ("### 0. Grand Slam 5-Benchmark Sweep",)):
            with tempfile.TemporaryDirectory() as tmp:
                os.chdir(tmp)
                try:
                    README.write_text(text)
                    # The linked artifact must exist where check_page looks for it.
                    Path(TPCH_C4A).parent.mkdir(parents=True)
                    Path(TPCH_C4A).write_text((ROOT / TPCH_C4A).read_text())
                    errors = list(site.check_page(README))
                finally:
                    os.chdir(ROOT)
        self.assertEqual(errors, [
            "README.md:2: review promotional language",
            "README.md:3: move version history to release notes",
            f"README.md:4: {UNLINKED_ERROR}",
        ])

    def test_kept_phrases_that_are_gone_or_no_longer_needed_are_reported(self):
        with mock.patch.object(site, "README_KEPT_LINES", ("Grand Slam row", "Clean row")):
            self.assertEqual(list(site.readme_kept_line_errors("| Grand Slam row |\n| Clean row |\n")), [
                "README.md:2: the line with kept phrase 'Clean row' follows the rules; "
                "remove the phrase from README_KEPT_LINES",
            ])
            self.assertEqual(list(site.readme_kept_line_errors("| Grand Slam row |\n")), [
                "README.md: no line contains kept phrase 'Clean row'; remove it from README_KEPT_LINES",
            ])

    def test_current_readme_keeps_only_lines_that_break_a_rule(self):
        self.assertEqual(list(site.readme_kept_line_errors(README.read_text())), [])

    def test_current_readme_follows_the_rules_outside_kept_lines(self):
        # Walk the README as check_page does, skipping fenced examples and kept lines.
        errors = []
        fence = None
        for lineno, line in enumerate(README.read_text().splitlines(), 1):
            if fence:
                if line.strip() == fence:
                    fence = None
                continue
            if opening := site.FENCE.match(line):
                fence = opening[1]
                continue
            if not site.readme_kept(line):
                errors.extend(site.readme_line_errors(f"README.md:{lineno}", line))
        self.assertEqual(errors, [])


# The TPC-H run of 15 December: three repeats of the documented protocol and two fair-protocol
# runs (benchmarks/tpch/check_tpch_parity.py --fair-protocol), described by the run's README.
TPCH_RUN = "benchmarks/tpch/runs/2026-12-15-c4a"
TPCH_RUN_ARTIFACTS = (
    f"{TPCH_RUN}/documented-protocol/parity_rep1.json",
    f"{TPCH_RUN}/documented-protocol/parity_rep2.json",
    f"{TPCH_RUN}/documented-protocol/parity_rep3.json",
    f"{TPCH_RUN}/fair-protocol-1-warmup/fair.json",
    f"{TPCH_RUN}/fair-protocol-2-warmups/fair.json",
)
FAIR_ONE_WARMUP, FAIR_TWO_WARMUPS = TPCH_RUN_ARTIFACTS[3:]
RUN_NAMES = ", ".join(TPCH_RUN_ARTIFACTS)

# Lines of the owner-reviewed README of PR #215. README.md:75, the TPC-H row, links the run's README.
README_215_TPCH_ROW = (
    "| **[TPC-H SF10 (derived, not TPC-audited)](benchmarks/tpch/runs/2026-12-15-c4a/README.md)** "
    "(15 December, documented protocol, 3 repeats) | `86,586,082` rows (`22Q`) | **about `0.80 s` Hot** "
    "(`0.802`–`0.809 s`) · **about `15.65 s` Cold** · **`2.01 GiB`** | DuckDB 2.0.1 *(same VM: about "
    "`1.48 s` Hot / `22.34 s` Cold / `2.61 GiB`)* | **`21/22` Hot · `21/22` Cold wins in every repeat; "
    "all 22 results match** *(DuckDB faster on `Q15` Hot and `Q22` Cold)* |"
)
# README.md:83. Its second sentence gives the fair-protocol counts and links the run's README.
README_215_TRADE_OFFS = (
    "> *Honest trade-offs:* In the 15 December TPC-H run, DuckDB 2.0.1 is faster on `Q15` Hot (`35.2` "
    "vs `41.4 ms` in repeat 1) and on `Q22` Cold (TrajectDB speed ratio `0.86×` to `0.93×`) in every "
    "repeat; the storage sizes in the row are the `disk_bytes` of [`parity_rep1.json`]"
    "(benchmarks/tpch/runs/2026-12-15-c4a/documented-protocol/parity_rep1.json). Under the [fair "
    "protocol](benchmarks/tpch/runs/2026-12-15-c4a/README.md) in the same folder (10 cold and 10 hot "
    "samples per query, each in a fresh process, compared against the faster of two DuckDB copies, one "
    "of them sorted like TrajectDB's data), TrajectDB wins `16` of 22 Hot and `7` to `8` of 22 Cold, "
    "and loses `5` Hot and `14` Cold."
)
# README.md:85. Its first sentence links the JSON artifact of one earlier run; its third gives the
# counts of a second earlier run, whose only record is the linked console excerpt.
README_215_EARLIER_RUNS = (
    "> *Earlier `c4a-standard-16` runs (Q11 used the SF1 `FRACTION` at SF10 and returned 0 rows on both "
    "engines):* The [committed artifact](benchmarks/tpch/gcp_sf10_c4a_standard_16.json) "
    "([scorecard](benchmarks/tpch/SCORECARD_SF10_GCP.md)) records TrajectDB `0.766 s` Hot (`25.37 ms` "
    "geomean) / `16.075 s` Cold / `2.01 GiB` against DuckDB `1.340 s` / `22.41 s` / `2.82 GiB`: "
    "`20/22` Hot (`1.75×`) and `20/22` Cold (`1.39×`). In that run DuckDB loaded SF10 Parquet faster "
    "(`13.71 s` vs TrajectDB `20.67 s` in `balanced` compression mode, because TrajectDB runs full "
    "multi-codec `.ctseg` + PGM encoding on ingest, which gave `28.7%` smaller storage) and led `Q11` "
    "Hot (`10.38` vs `19.55 ms`), `Q16` Cold and Hot (`70.19` vs `80.15 ms`, `52.56` vs `58.40 ms`) "
    "and `Q22` Cold by `11.39 ms` (`109.55` vs `120.94 ms`), while TrajectDB won `Q22` Hot (`30.21` "
    "vs `30.49 ms`). A second run in `europe-west3-a` ([console excerpt]"
    "(benchmarks/raw/agy/console/tpch_sf10_c4a_run2_and_soak.txt)) recorded TrajectDB `0.727 s` Hot "
    "(`23.07 ms` geomean) / `16.106 s` Cold after a `21.69 s` load, against that run's DuckDB "
    "`1.796 s` Hot / `22.26 s` Cold: TrajectDB was faster Hot on `22/22` queries (`2.47×` on the sums) "
    "and Cold on `21/22` (`1.38×`), slower on `Q22` Cold (`122.36` vs `113.25 ms`) and faster on `Q22` "
    "Hot (`29.93` vs `36.54 ms`). In that run `Q15` returned 1 row in TrajectDB and 0 rows in DuckDB, "
    "DuckDB's times include converting each result row in Python, and the JSON reports were not copied "
    "off the VM, so these console lines are its only record."
)
# README.md:129. Only "Beats" marks the count, and an aside stands between them; the line links the
# raw text report of the run, not a JSON artifact.
README_215_TPCH_SUBSETS = (
    "| **TPC-H subsets at harness `sf=0.2` & `sf=1.0` (SF0.02 & SF0.1 row counts)** | `8`-query TPC-H "
    "subset (`6` multi-table joins incl. 6-way `Q05` + `Q01`/`Q06` scans; `8/8` PASS vs DuckDB at "
    "harness `sf=0.2` in [tpch_sf02.txt](benchmarks/raw/agy/v170_bench/tpch_sf02.txt); the v1.12.0 "
    "`sf=1.0` report ran no reference engine) | Beats DuckDB (v1.7.0-era run, version not recorded) "
    "cold on **`6/8`** harness `sf=0.2` queries (6-way `Q05` `5.55` vs `8.07 ms`; "
    "[tpch_sf02.txt](benchmarks/raw/agy/v170_bench/tpch_sf02.txt)); **harness `sf=1.0` (`599,998` "
    "lineitems, `v1.12.0`):** `Q01 = 9.62 ms`, `Q06 = 2.99 ms`, `Q10 = 11.38 ms`, **6-way "
    "`Q05 = 6.76 ms`**, Cold Mean **`8.03 ms`** (`1.93×` faster than TrajectDB `v1.11.0`, "
    "[v1.11.0 log](benchmarks/raw/agy/v111_bench/linux_32vcpu_v111_r3.log)), Warm **`0.43–0.57 ms`** "
    "(hit counts not recorded) |"
)
# docs/benchmarks/grand-slam-scorecards.md:60. The counts over the 21 valid queries are those of the
# page's c4a run; the n2d artifact linked two sentences later is another run.
SCORECARDS_Q11_NOTE = (
    "Q11 in this run used `FRACTION = 0.0001`, the SF1 value, at SF10 and returned 0 rows, so its row "
    "does not time the specified query. Without Q11, TrajectDB was faster on 20 of the 21 valid queries "
    "hot (slower on Q16) and on 19 of 21 cold (slower on Q16 and Q22); the counts, sums and geometric "
    "means in the table include Q11. These counts come from one run per engine and are not "
    "significance-tested: Q22 hot (`1.01x`) and Q18 cold (`1.06x`) differ by a few percent. The "
    f"[`n2d-standard-32` artifact]({site.REPO}blob/main/{TPCH_N2D}) ran Q11 with "
    "`FRACTION = 0.0001 / SF` (`8,685` rows). New runs classify each query as described in "
    "[Decide wins, ties and losses](tpch.md#verdicts)."
)


def fair_report(cold, hot, **changes):
    # A fair-protocol report in the shape check_tpch_parity.py --fair-protocol writes, with one
    # query per verdict pair and every OS cache drop recorded.
    queries = [{"id": f"Q{index:02}", "cold": {"verdict": c}, "hot": {"verdict": h}}
               for index, (c, h) in enumerate(zip(cold, hot), 1)]
    report = {
        "protocol": "fair_v1",
        "completed": True,
        "config": {"cold_samples": 10, "engines": ["trajectdb", "duckdb_dbgen_order", "duckdb_clustered"],
                   "os_cache_drops_succeeded": 1 + 10 * 3 * len(queries)},
        "summary": {temp: {"queries": len(queries), "wins": verdicts.count("WIN")}
                    for temp, verdicts in (("cold", cold), ("hot", hot))},
        "queries": queries,
    }
    report.update(changes)
    return report


class RunArtifactTests(unittest.TestCase):
    def test_committed_run_reports_give_their_counts(self):
        # The run README's tables: 21 / 22 hot and cold in each documented repeat; cold 7 / 14 / 1
        # and hot 16 / 5 / 1 (win / loss / inconclusive) with one hot warm-up, cold 8 / 14 / 0 and
        # hot 16 / 5 / 1 with two.
        self.assertEqual(list(TPCH_RUN_ARTIFACTS), sorted(TPCH_RUN_ARTIFACTS))
        for report in TPCH_RUN_ARTIFACTS[:3]:
            self.assertEqual(site.recorded_win_counts(report), ({"hot": {21}, "cold": {21}}, frozenset({22})))
        self.assertEqual(site.recorded_win_counts(FAIR_ONE_WARMUP),
                         ({"hot": {16}, "cold": {7}}, frozenset({22})))
        self.assertEqual(site.recorded_win_counts(FAIR_TWO_WARMUPS),
                         ({"hot": {16}, "cold": {8}}, frozenset({22})))
        for report in TPCH_RUN_ARTIFACTS:
            self.assertTrue(site.records_cache_drop(report))

    def test_fair_counts_come_from_the_query_verdicts(self):
        cold, hot = ["WIN", "LOSS", "INCONCLUSIVE"], ["WIN", "WIN", "LOSS"]
        disagreeing = fair_report(cold, hot)
        disagreeing["summary"]["hot"]["wins"] = 3
        short_of_drops = fair_report(cold, hot)
        # A complete run of 3 queries records 1 + 10 * 3 * 3 = 91 drops; 90 is one cold sample short.
        short_of_drops["config"]["os_cache_drops_succeeded"] = 10 * 3 * 3
        reports = {"complete": fair_report(cold, hot), "incomplete": fair_report(cold, hot, completed=False),
                   "disagreeing": disagreeing, "short_of_drops": short_of_drops}
        with tempfile.TemporaryDirectory() as tmp:
            paths = {}
            for name, report in reports.items():
                paths[name] = str(Path(tmp) / f"fair_{name}.json")
                Path(paths[name]).write_text(json.dumps(report))
            self.assertEqual(site.recorded_win_counts(paths["complete"]),
                             ({"hot": {2}, "cold": {1}}, frozenset({3})))
            self.assertTrue(site.records_cache_drop(paths["complete"]))
            # A run that did not complete, or whose summary contradicts its verdicts, backs no count.
            self.assertIsNone(site.recorded_win_counts(paths["incomplete"]))
            self.assertIsNone(site.recorded_win_counts(paths["disagreeing"]))
            # One cold sample without a recorded drop is enough to refuse the word "cold".
            self.assertFalse(site.records_cache_drop(paths["short_of_drops"]))

    def test_run_readme_link_stands_for_the_json_of_its_run(self):
        for target in (f"{TPCH_RUN}/README.md", f"{site.REPO}blob/main/{TPCH_RUN}/README.md"):
            with self.subTest(target=target):
                self.assertEqual(site.linked_artifacts(f"[run]({target})"), list(TPCH_RUN_ARTIFACTS))
        # The run README also links the artifact of an earlier run; following its links would let
        # that run's counts back this one's.
        self.assertIn("../../gcp_sf10_c4a_standard_16.json", Path(TPCH_RUN, "README.md").read_text())
        self.assertNotIn(TPCH_C4A, site.linked_artifacts(f"[run]({TPCH_RUN}/README.md)"))
        # Only the README of a run directory is followed, not other READMEs, scorecards or files.
        for line in ("[raw reports](benchmarks/raw/agy/README.md)",
                     "[scorecard](benchmarks/tpch/SCORECARD_SF10_GCP.md)",
                     f"[environment]({TPCH_RUN}/environment.txt)"):
            with self.subTest(line=line):
                self.assertEqual(site.linked_artifacts(line), [])

    def test_readme_215_tpch_row_is_backed_by_its_run(self):
        self.assertEqual(list(site.readme_line_errors("README.md:1", README_215_TPCH_ROW)), [])
        self.assertEqual(list(site.win_count_claim_errors(README, README_215_TPCH_ROW)), [])
        wrong = README_215_TPCH_ROW.replace("`21/22` Hot ·", "`22/22` Hot ·")
        self.assertNotEqual(wrong, README_215_TPCH_ROW)
        self.assertEqual(list(site.win_count_claim_errors(README, wrong)),
                         [f"README.md:1: 22 / 22 hot is not a win count recorded in {RUN_NAMES}"])

    def test_readme_215_fair_protocol_counts_are_backed_by_its_run(self):
        # "7 to 8 of 22 Cold" is two counts, and "loses 5 Hot" names the column of the losses.
        self.assertEqual(list(site.win_claims(README_215_TRADE_OFFS)),
                         [(16, 22, ("hot",)), (7, 22, ("cold",)), (8, 22, ("cold",))])
        self.assertEqual(list(site.win_claims("TrajectDB wins 8 of 22 cold, and loses 5 hot")),
                         [(8, 22, ("cold",))])
        self.assertEqual(list(site.readme_line_errors("README.md:1", README_215_TRADE_OFFS)), [])
        self.assertEqual(list(site.win_count_claim_errors(README, README_215_TRADE_OFFS)), [])
        for old, new, error in (("`16` of 22 Hot", "`17` of 22 Hot", "17 / 22 hot"),
                                ("`7` to `8` of 22", "`6` to `8` of 22", "6 / 22 cold")):
            with self.subTest(new=new):
                wrong = README_215_TRADE_OFFS.replace(old, new)
                self.assertNotEqual(wrong, README_215_TRADE_OFFS)
                self.assertEqual(list(site.win_count_claim_errors(README, wrong)),
                                 [f"README.md:1: {error} is not a win count recorded in {RUN_NAMES}"])

    def test_counts_belong_to_their_own_sentence(self):
        self.assertEqual(site.SENTENCE_BREAK.split("DuckDB 2.0.1 ran 0.80 s. It won."),
                         ["DuckDB 2.0.1 ran 0.80 s.", "It won."])
        # "vs.", "e.g." and "i.e." end no sentence, so a count keeps the link that follows them.
        for abbreviation in ("vs.", "e.g.", "i.e."):
            line = f"Faster on 20 of 22 queries hot {abbreviation} DuckDB 2.0.1 ([artifact]({TPCH_N2D}))."
            with self.subTest(abbreviation=abbreviation):
                self.assertEqual(site.SENTENCE_BREAK.split(f"{line} It won."), [line, "It won."])
                self.assertEqual(list(site.sentence_win_claims(line)), [(20, 22, ("hot",), [TPCH_N2D])])
                self.assertEqual(list(site.unlinked_win_count_errors("README.md:7", line)), [])
                self.assertEqual(list(site.win_count_claim_errors(README, line)), [])
        # README.md:85: the first earlier run's counts are checked against its artifact. The second
        # run's 22 / 22 comes from a console excerpt, so it is a count without a JSON artifact (a
        # kept line), not a wrong count of the first run.
        self.assertEqual(list(site.win_count_claim_errors(README, README_215_EARLIER_RUNS)), [])
        self.assertEqual(list(site.unlinked_win_count_errors("README.md:7", README_215_EARLIER_RUNS)),
                         [f"README.md:7: {UNLINKED_ERROR}"])
        self.assertNotIn(README_215_EARLIER_RUNS, README.read_text())
        wrong = README_215_EARLIER_RUNS.replace("`20/22` Cold (`1.39×`)", "`21/22` Cold (`1.39×`)")
        self.assertNotEqual(wrong, README_215_EARLIER_RUNS)
        self.assertEqual(list(site.win_count_claim_errors(README, wrong)),
                         [f"README.md:1: 21 / 22 cold is not a win count recorded in {TPCH_C4A}"])
        # grand-slam-scorecards.md:60: the valid-query counts are not checked against the n2d
        # artifact of another sentence, but the same count beside that link is.
        page = Path("docs/benchmarks/grand-slam-scorecards.md")
        self.assertEqual(list(site.win_count_claim_errors(page, SCORECARDS_Q11_NOTE)), [])
        beside = f"Without Q11, TrajectDB was faster on 19 of 21 cold ([artifact]({TPCH_N2D}))."
        self.assertEqual(list(site.win_count_claim_errors(page, beside)),
                         [f"{page}:1: 19 / 21 cold is not a win count recorded in {TPCH_N2D}"])

    def test_count_after_an_aside_is_seen_and_kept(self):
        # README.md:129: an aside stands between "Beats" and the count, and the "8/8 PASS" count of
        # the previous cell is a pass count. The 6 / 8 links no JSON artifact, so the line is kept
        # until its rewrite is reviewed.
        self.assertEqual(list(site.win_claims(README_215_TPCH_SUBSETS)), [(6, 8, ())])
        self.assertEqual(list(site.unlinked_win_count_errors("README.md:7", README_215_TPCH_SUBSETS)),
                         [f"README.md:7: {UNLINKED_ERROR}"])
        self.assertEqual(list(site.win_count_claim_errors(README, README_215_TPCH_SUBSETS)), [])
        self.assertNotIn(README_215_TPCH_SUBSETS, README.read_text())
        # The win word must be in the same table cell as the count.
        self.assertEqual(list(site.win_claims("| Beats DuckDB | Results (all matched) on 6/8 runs |")), [])


# The navigation tree and redirect checks. A small nav in the shape mkdocs.yml yields, and the
# same tree in the docs/nav-tree.txt form.
NAV = [
    {"Home": "README.md"},
    {"Get started": [
        {"Install": "getting-started/installation.md"},
        {"Connect a client": "getting-started/connect.md"},
    ]},
    {"Operations": [
        {"Deploy": [{"Overview": "operations/production-deployment.md"}]},
    ]},
]
NAV_TREE_TEXT = """\
# Agreed site navigation
Home: README.md
Get started
  Install: getting-started/installation.md
  Connect a client: getting-started/connect.md

Operations
  Deploy
    Overview: operations/production-deployment.md
"""


class NavTreeTests(unittest.TestCase):
    def test_nav_in_tree_form(self):
        self.assertEqual(list(site.nav_tree_lines(NAV)), [
            "Home: README.md",
            "Get started",
            "  Install: getting-started/installation.md",
            "  Connect a client: getting-started/connect.md",
            "Operations",
            "  Deploy",
            "    Overview: operations/production-deployment.md",
        ])

    def test_matching_nav_passes(self):
        self.assertEqual(list(site.nav_tree_errors(NAV, NAV_TREE_TEXT)), [])

    def test_extra_page_is_reported(self):
        # A second quickstart page next to the one the tree lists.
        started = [*NAV[1]["Get started"], {"Protocols without an SDK": "ZERO_SDK_QUICKSTART.md"}]
        nav = [NAV[0], {"Get started": started}, NAV[2]]
        self.assertEqual(list(site.nav_tree_errors(nav, NAV_TREE_TEXT)), [
            "mkdocs.yml: nav entry 5 is '  Protocols without an SDK: ZERO_SDK_QUICKSTART.md', "
            f"but {site.NAV_TREE} lists 'Operations' (indentation marks the section)",
        ])

    def test_page_in_another_section_is_reported(self):
        nav = [NAV[0], {"Get started": [NAV[1]["Get started"][0]]},
               {"Connect a client": "getting-started/connect.md"}, NAV[2]]
        self.assertEqual(list(site.nav_tree_errors(nav, NAV_TREE_TEXT)), [
            "mkdocs.yml: nav entry 4 is 'Connect a client: getting-started/connect.md', "
            f"but {site.NAV_TREE} lists '  Connect a client: getting-started/connect.md' "
            "(indentation marks the section)",
        ])

    def test_missing_entries_are_reported(self):
        self.assertEqual(list(site.nav_tree_errors(NAV[:2], NAV_TREE_TEXT)), [
            f"mkdocs.yml: the nav has 4 entries, but {site.NAV_TREE} lists 7",
        ])

    def test_agreed_tree_is_committed_and_not_published(self):
        # check() compares the nav only when the tree file exists, so removing the file would
        # turn the comparison off. The file is a check input, not a site page.
        self.assertTrue(site.NAV_TREE.is_file())
        tree = site.NAV_TREE.read_text()
        entries = [line for line in tree.splitlines()
                   if line.strip() and not line.lstrip().startswith("#")]
        self.assertIn("Home: README.md", entries)
        self.assertNotRegex(tree, r"\b[A-Z]{2,}-\d+\b")
        config = Path("mkdocs.yml").read_text()
        exclude = re.search(r"^exclude_docs: \|\n((?:  .*\n)+)", config, re.M)
        self.assertIsNotNone(exclude)
        self.assertIn("nav-tree.txt", exclude[1].split())


class RedirectTests(unittest.TestCase):
    NAV_PAGES = {"README.md", "getting-started/connect.md"}

    def test_redirect_for_a_moved_page_passes(self):
        redirects = {
            "ZERO_SDK_QUICKSTART.md": "getting-started/connect.md",
            "old-quickstart.md": "getting-started/connect.md#protocols",
            "retired.md": "https://example.org/retired",
        }
        self.assertEqual(list(site.redirect_errors(redirects, self.NAV_PAGES, self.NAV_PAGES)), [])

    def test_redirect_from_a_page_that_still_exists_is_reported(self):
        redirects = {"getting-started/connect.md": "README.md"}
        self.assertEqual(list(site.redirect_errors(redirects, self.NAV_PAGES, self.NAV_PAGES)), [
            "mkdocs.yml: redirect source getting-started/connect.md is still a page; "
            "remove the page or the redirect",
        ])

    def test_redirect_to_a_page_outside_the_nav_is_reported(self):
        redirects = {"ZERO_SDK_QUICKSTART.md": "ops/production-cutover-runbook.md"}
        self.assertEqual(list(site.redirect_errors(redirects, self.NAV_PAGES, self.NAV_PAGES)), [
            "mkdocs.yml: redirect ZERO_SDK_QUICKSTART.md -> ops/production-cutover-runbook.md "
            "points to a page that is not in the nav",
        ])


SLOGAN_ERROR = "review promotional language"


class ReadmeSloganTests(unittest.TestCase):
    # TRA-2: the README was exempt from the slogan check, so "Undefeated" and "#1" passed CI.
    # Lines 5, 6 and 8 of the fixture are kept lines (README_KEPT_LINES), so their slogans are
    # reported there too. Line 1 is not a kept line, so its "Grand Slam" is reported.
    def test_8391143_readme_slogans_are_reported(self):
        self.assertEqual(walk_slogans(README, README_8391143),
                         [f"README.md:{line}: {SLOGAN_ERROR}" for line in (1, 5, 6, 8)])

    def test_check_page_reports_readme_slogans(self):
        # Through check_page itself, so an exemption there cannot hide the cells. The fixture's
        # relative links do not resolve in the temporary directory, so check_page reports them
        # as missing targets and never imports Markdown; only the slogan errors are compared.
        with tempfile.TemporaryDirectory() as tmp:
            os.chdir(tmp)
            try:
                README.write_text(README_8391143)
                errors = list(site.check_page(README))
            finally:
                os.chdir(ROOT)
        self.assertEqual([error for error in errors if error.endswith(SLOGAN_ERROR)],
                         [f"README.md:{line}: {SLOGAN_ERROR}" for line in (1, 5, 6, 8)])

    def test_grand_slam_name_is_allowed_on_kept_readme_lines_only(self):
        page = Path("docs/page.md")
        with mock.patch.object(
            site,
            "README_KEPT_LINES",
            ("### 0. Grand Slam 5-Benchmark Sweep", "[**5-Benchmark Grand Slam**]"),
        ):
            self.assertEqual(walk_slogans(page, README_8391143),
                             [f"{page}:{line}: {SLOGAN_ERROR}" for line in (1, 5, 6, 8)])
            kept = "### 0. Grand Slam 5-Benchmark Sweep (16-vCPU ARM64)\n"
            self.assertTrue(site.readme_kept(kept))
            # Allowed on a kept README line, and reported on a documentation page.
            self.assertEqual(walk_slogans(README, kept), [])
            self.assertEqual(walk_slogans(page, kept), [f"{page}:1: {SLOGAN_ERROR}"])
            # Other slogans on a kept line are still reported.
            self.assertEqual(walk_slogans(README, "### 0. Grand Slam 5-Benchmark Sweep, #1 overall\n"),
                             [f"README.md:1: {SLOGAN_ERROR}"])
            # A README line that is not kept may not use the name.
            for line in ("## 0. Grand Slam 5-Benchmark Sweep\n", "A new Grand Slam row.\n"):
                with self.subTest(line=line):
                    self.assertFalse(site.readme_kept(line))
                    self.assertEqual(walk_slogans(README, line), [f"README.md:1: {SLOGAN_ERROR}"])
            # Only the section name is allowed, not "grand slam" as a word in a sentence, on a kept
            # line or any other.
            for line in ("[**5-Benchmark Grand Slam**] was a grand slam\n", "A grand slam result.\n"):
                with self.subTest(line=line):
                    self.assertEqual(walk_slogans(README, line), [f"README.md:1: {SLOGAN_ERROR}"])
            self.assertTrue(site.readme_kept("[**5-Benchmark Grand Slam**] was a grand slam"))

    def test_current_readme_passes(self):
        text = README.read_text()
        self.assertEqual(site.README_KEPT_LINES, ())
        self.assertNotIn("Grand Slam", text)
        self.assertEqual(walk_slogans(README, text), [])


def report_200x(label, note, shard_count=None, storage_label=None):
    # The label and note fields of a 200x harness report, as check_shard_labels reads them.
    hot = {"target": "traject_hot", "label": label}
    if shard_count is not None:
        hot["traject_shard_count"] = shard_count
    return {
        "targets": {"traject_hot": hot, "ch_hot": {"target": "ch_hot", "label": "ClickHouse Hot SSD"}},
        "tco": {
            "measured_storage": {
                "traject_hot": {"target": "traject_hot", "label": storage_label or label},
                "ch_hot": {"target": "ch_hot", "label": "ClickHouse Hot SSD"},
            },
            "linear_scaling_curve": [
                {"scale": "20x (Distributed)", "notes": "4-shard distributed cluster + GCS publish"},
                {"scale": "200x (This Run)", "notes": note},
            ],
        },
    }


class ShardLabelTests(unittest.TestCase):
    # TRA-2: gcp_1m_hot_n2d_standard_32.json at 20102a3df564 labelled its TrajectDB target
    # "8-Shard" and its 200x note "8-shard", while the run recorded no shard count.
    TAIL = "Multi-Agent + 20 Monster Traces (250k spans/trace) vs ClickHouse Hot & Cold"

    def errors(self, data):
        return list(site.shard_label_errors("r.json", data))

    def test_unmeasured_shard_count_is_reported(self):
        errors = self.errors(report_200x("TrajectDB Hot SSD (8-Shard)", f"8-shard {self.TAIL}"))
        self.assertEqual(len(errors), 3, errors)
        self.assertTrue(errors[0].startswith("r.json: targets.traject_hot.label names 8-Shard"), errors)
        self.assertTrue(errors[1].startswith("r.json: tco.measured_storage.traject_hot.label names 8-Shard"),
                        errors)
        self.assertIn("scaling-curve note names 8-shard", errors[2])

    def test_bare_labels_and_note_pass(self):
        # The "20x (Distributed)" reference row keeps its own shard count; only the run's row is read.
        self.assertEqual(self.errors(report_200x("TrajectDB Hot SSD", self.TAIL)), [])

    def test_measured_count_passes_and_a_different_one_is_reported(self):
        self.assertEqual(self.errors(report_200x("TrajectDB Hot SSD (4-Shard)", f"4-shard {self.TAIL}", 4)), [])
        errors = self.errors(report_200x("TrajectDB Hot SSD (4-Shard)", f"4-shard {self.TAIL}", 4,
                                         storage_label="TrajectDB Hot SSD (8-Shard)"))
        self.assertEqual(errors, ["r.json: tco.measured_storage.traject_hot.label names 8-Shard, but "
                                  "targets.traject_hot.traject_shard_count is 4"])

    def test_committed_reports_pass(self):
        self.assertIn(Path(MULTI_AGENT), sorted(site.PROD_200X_SUITE.rglob("*.json")))
        self.assertEqual(list(site.check_shard_labels()), [])


class SoakClaimTests(unittest.TestCase):
    # TRA-137: the soak artifact records no code revision, and earlier soak versions accepted the
    # final SUM(val) within a tolerance and checked concurrent reads for shape only.
    def test_published_soak_claims_are_reported(self):
        self.assertEqual(len(list(site.soak_claim_errors(README, README_SOAK_8391143))), 1)
        errors = list(site.soak_claim_errors(site.GRAND_SLAM, GRAND_SLAM_B04A274))
        self.assertEqual([error.split(": ", 1)[0] for error in errors],
                         [f"{site.GRAND_SLAM}:1", f"{site.GRAND_SLAM}:2"])

    def test_exact_final_consistency_alone_is_reported(self):
        # grand-slam-scorecards.md:64 at b04a2744 also said "exact final consistency verified";
        # the phrase must be reported without the bit-exact or visibility wording beside it.
        text = "- **Correctness:** `0` errors and exact final consistency verified.\n"
        errors = list(site.soak_claim_errors(site.GRAND_SLAM, text))
        self.assertEqual([error.split(": ", 1)[0] for error in errors], [f"{site.GRAND_SLAM}:1"])

    def test_artifact_wording_passes(self):
        text = ("| Soak | `0` errors | the artifact records `exact_consistency_verified: true` "
                "but no code revision |\n")
        self.assertEqual(list(site.soak_claim_errors(site.GRAND_SLAM, text)), [])

    def test_flag_without_revision_caveat_is_reported(self):
        # results-summary.md:12 at 20102a3df564 quoted the flag with no caveat; the 5-benchmark
        # page carried the caveat on both of its lines.
        errors = list(site.soak_claim_errors(SUMMARY, SUMMARY_SOAK_20102A3))
        self.assertEqual([error.split(": ", 1)[0] for error in errors], [f"{SUMMARY}:1"])
        self.assertIn("no code revision", errors[0])

    def test_soak_artifact_records_no_code_revision(self):
        # When a run that records its code revision is committed, revisit SOAK_OVERCLAIM.
        artifact = Path("benchmarks/soak/gcp_soak_64_n2d_standard_32.json").read_text()
        self.assertIn('"exact_consistency_verified": true', artifact)
        # Key names only (snake_case or kebab-case segments), so keys such as `shards` or values
        # such as `digits` do not trip it.
        self.assertNotRegex(
            artifact,
            r'(?i)"(?:[a-z0-9]+[_-])*(?:git|sha\d*|commit|revision)(?:[_-][a-z0-9]+)*"\s*:',
            "the soak artifact now records a code revision: revisit SOAK_OVERCLAIM and "
            "grand-slam-scorecards.md :18 and :64",
        )


class ReproduceBlockTests(unittest.TestCase):
    # TRA-110: the 5-benchmark page built tpch_bench, ran only the soak and had no TPC-H link.
    # The build-and-run rule applies to the README and every docs/benchmarks page; the TPC-H
    # link is required on the 5-benchmark page only.
    def test_b04a274_block_is_reported(self):
        self.assertEqual(
            list(site.reproduce_block_errors(site.GRAND_SLAM, GRAND_SLAM_B04A274)),
            [f"{site.GRAND_SLAM}:5: builds --example tpch_bench but never runs it",
             f"{site.GRAND_SLAM}: link tpch.md#reproduction for the TPC-H SF10 runner and "
             "parity checker"],
        )

    def test_block_that_runs_what_it_builds_passes(self):
        text = ("See [TPC-H reproduction](tpch.md#reproduction).\n"
                "```bash\n"
                "cargo build --locked --release --example tpch_bench --example concurrent_soak_bench\n"
                "./target/release/examples/concurrent_soak_bench --clients 64\n"
                "cargo run --locked --release --example tpch_bench -- --sf 1\n"
                "```\n")
        self.assertEqual(list(site.reproduce_block_errors(site.GRAND_SLAM, text)), [])

    def test_build_only_block_on_another_page_is_reported(self):
        # Through check_benchmark_page_claims, so a walk limited to the 5-benchmark page fails.
        other = Path("docs/benchmarks/other.md")
        with tempfile.TemporaryDirectory() as tmp:
            os.chdir(tmp)
            try:
                other.parent.mkdir(parents=True)
                README.write_text("No examples here.\n")
                site.GRAND_SLAM.write_text("See [TPC-H reproduction](tpch.md#reproduction).\n")
                other.write_text("```bash\n"
                                 "cargo build --locked --release --example tpch_bench\n"
                                 "```\n")
                errors = list(site.check_benchmark_page_claims())
            finally:
                os.chdir(ROOT)
        self.assertEqual(errors, [f"{other}:1: builds --example tpch_bench but never runs it"])

    def test_current_pages_pass(self):
        self.assertEqual(list(site.check_benchmark_page_claims()), [])


class ExclamationTests(unittest.TestCase):
    # TRA-177: exclamation marks remained in documentation prose and example comments, for
    # example docs/DEPLOY_ANY_CLOUD.md:16 and docs/SEARCH_AND_INDEXING.md:77 at fd5f00cc.
    PAGE = Path("docs/page.md")

    def errors(self, text):
        return list(site.exclamation_page_errors(self.PAGE, text))

    def test_exclamations_are_reported(self):
        for text, line in (
            ("TrajectDB range-GETs only the matching bytes!\n", 1),
            ("Writes pause safely (zero split-brain!).\n", 1),
            ("| Staging | Never production! |\n", 1),
            ("## 1. Zero-SDK Adoption (Nothing to Install!)\n", 1),
            ("<!-- illustrative -->\n```bash\n# Launch the demo!\ntrajectdb quickstart\n```\n", 3),
            ("<!-- illustrative -->\n```sql\n-- Replaces 8 catalog tables!\nSHOW TABLES;\n```\n", 3),
            ("<!-- illustrative -->\n```python\nimport os\n# Preserved losslessly!\n```\n", 4),
        ):
            with self.subTest(text=text):
                self.assertEqual(self.errors(text), [f"{self.PAGE}:{line}: {site.EXCLAMATION_ERROR}"])

    def test_code_and_allowed_forms_pass(self):
        for text in (
            "Rows where a != b are kept; see `a != b`.\n",
            "![Architecture diagram](assets/diagram.png)\n",
            "<!-- test -->\n",
            '!!! note "Clusters"\n    Body text.\n',
            "Record the server PID with `pid=$!`.\n",
            "Even **Connected!** leaves credentials unchecked.\n",
            "See [the guide](guide.md#why-not!).\n",
            "<!-- test -->\n```bash\n#!/usr/bin/env bash\ntrajectdb serve &\npid=$!\n```\n",
            "<!-- illustrative -->\n```bash\ncurl -fsS \\\n  --data-binary 'hello!'\n```\n",
            "<!-- illustrative -->\n```rust\n// Rust code uses ! for macros\nprintln!(\"x\");\n```\n",
            "<!-- illustrative -->\n```c\nif (!db) { return 1; }\n```\n",
        ):
            with self.subTest(text=text):
                self.assertEqual(self.errors(text), [])

    def test_check_page_reports_documentation_pages_only(self):
        # Through check_page: a documentation page is reported; the owner-maintained README and
        # an excluded page, which check_page reads for links only, are not.
        text = "Nothing to install!\n"
        with tempfile.TemporaryDirectory() as tmp:
            os.chdir(tmp)
            try:
                self.PAGE.parent.mkdir()
                self.PAGE.write_text(text)
                README.write_text(text)
                page_errors = list(site.check_page(self.PAGE))
                readme_errors = list(site.check_page(README))
                excluded_errors = list(site.check_page(self.PAGE, links_only=True))
            finally:
                os.chdir(ROOT)
        self.assertEqual(page_errors, [f"{self.PAGE}:1: {site.EXCLAMATION_ERROR}"])
        self.assertEqual(readme_errors, [])
        self.assertEqual(excluded_errors, [])

    def test_extra_pages_report_deploy_readmes_only(self):
        # Through extra_page_errors, which check() applies to pages outside the site: a deploy
        # README is reported, as deploy/k8s-sandbox/README.md:53 was at fe0d600d; an excluded
        # docs page is still read for links only.
        text = ("<!-- illustrative -->\n```bash\n"
                "# Option B: AWS EKS staging cluster (verify context is NOT production!)\n"
                "kubectl config current-context\n```\n")
        deploy = Path("deploy/k8s-sandbox/README.md")
        excluded = Path("docs/ops/page.md")
        with tempfile.TemporaryDirectory() as tmp:
            os.chdir(tmp)
            try:
                for page in (deploy, excluded):
                    page.parent.mkdir(parents=True)
                    page.write_text(text)
                deploy_errors = list(site.extra_page_errors(deploy))
                excluded_errors = list(site.extra_page_errors(excluded))
            finally:
                os.chdir(ROOT)
        self.assertEqual(deploy_errors, [f"{deploy}:3: {site.EXCLAMATION_ERROR}"])
        self.assertEqual(excluded_errors, [])

    def test_current_deploy_readmes_pass(self):
        readmes = sorted(Path("deploy").rglob("README.md"))
        self.assertIn(Path("deploy/k8s-sandbox/README.md"), readmes)
        for readme in readmes:
            with self.subTest(readme=str(readme)):
                self.assertEqual(list(site.extra_page_errors(readme)), [])

    def test_current_docs_pages_pass(self):
        # Every published page: docs/ without ops/ and overrides/, which mkdocs.yml excludes and
        # check_page reads for links only.
        pages = [page for page in sorted(Path("docs").rglob("*.md"))
                 if page.parts[1] not in ("ops", "overrides")]
        self.assertGreater(len(pages), 50)
        for page in pages:
            with self.subTest(page=str(page)):
                self.assertEqual(list(site.exclamation_page_errors(page, page.read_text())), [])


class RollupO1ClaimTests(unittest.TestCase):
    # TRA-279: a rollup save rewrites the whole rollup state, so rollup views are not O(1).
    def test_published_wordings_are_reported(self):
        # docs/sql/statements-ddl.md:346 and src/server/routes.rs:11514 before TRA-279.
        ddl = Path("docs/sql/statements-ddl.md")
        text = ("& O(1) Incremental Rollup Views (`src/streaming/incremental_mv.rs`):**\n"
                "Dedicated O(1) `ROLLUP VIEW`s (`CREATE ROLLUP VIEW`, `SHOW ROLLUP VIEWS`)\n")
        errors = list(site.rollup_o1_errors(ddl, text))
        self.assertEqual([error.split(": ", 1)[0] for error in errors], [f"{ddl}:1", f"{ddl}:2"])
        routes = Path("src/server/routes.rs")
        text = '"Manage true O(1) incremental rollup materialized views (action: list)",\n'
        self.assertEqual(len(list(site.rollup_o1_errors(routes, text))), 1)

    def test_other_o1_wording_passes(self):
        text = ("Dedicated incremental `ROLLUP VIEW`s maintain totals on every ingest.\n"
                "Dictionaries provide $O(1)$ key-value enrichment inside `SELECT` queries.\n")
        self.assertEqual(list(site.rollup_o1_errors(Path("docs/x.md"), text)), [])

    def test_current_sources_pass(self):
        self.assertEqual(list(site.check_rollup_o1_claims()), [])


if __name__ == "__main__":
    unittest.main()
