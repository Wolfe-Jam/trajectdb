#!/usr/bin/env python3
"""Check site coverage and source references that MkDocs cannot validate."""
from collections import Counter
from functools import cache
import itertools
import json
import math
from pathlib import Path
import random
import re
import sys
from urllib.parse import unquote, urlsplit

if __package__:
    from .generate_cli_docs import command_specs
    from .metric_badges import render_test_badge
else:
    from generate_cli_docs import command_specs
    from metric_badges import render_test_badge

# Markdown and MkDocs are imported where they are used, so scripts/test_check_docs_site.py can
# import the benchmark table checks on a runner that has only the standard library.

REPO = "https://github.com/future-agi/trajectdb/"
# Match the target itself to cover inline Markdown, link definitions, autolinks
# and HTML anchors, including optional titles and angle-bracket destinations.
REPO_TARGET = re.compile(re.escape(REPO) + r"""(?:blob|tree)/[^\s<>"'`)\]]+""")
SNIPPET = re.compile(r'^\s*--8<--\s+"([^"]+)"\s*$', re.M)
SLOGANS = re.compile(
    r"\b(alien|lightyears?|undisputed|world.s best|grand slam|undefeated|"
    r"world-first|fastest|unbeatable|crushes|moat|fortune-50|revolutionary)\b"
    r"|(?:^|[\s*(|])#1(?:[\s*)|]|$)", re.I)
# The README lines named in README_KEPT_LINES keep the owner's "Grand Slam" section name, spelled
# as the name, until their rewrite is reviewed. Every other slogan on those lines, including
# "Undefeated" and "#1" (TRA-2) and "grand slam" used as a word in a sentence, is reported, and
# any other README line may not use "Grand Slam" at all.
README_OWNER_NAMES = re.compile(r"\bGrand Slam\b")
# "Nx faster than ClickHouse" does not say what the ratio measures: a median across queries, one
# query, or a P95 set by rare needle queries. Pages state that scope and link the artifact instead.
BARE_MULTIPLIER = re.compile(
    r"\b\d+(?:\.\d+)?\s*[x×]\s+faster(?:\s+cold(?:\s+p95)?)?\s+than\s+clickhouse\b", re.I)
HEADING = re.compile(r"^#{1,6} .*\bv?1\.\d+(?:\.\d+)?\b", re.I)
FENCE = re.compile(r"^\s*(`{3,}|~{3,})")
TAG = re.compile(r"^<!-- (test(?: pg)?|illustrative) -->$")
CLI_FLAG = re.compile(r"(?<![\w-])--[a-z][a-z0-9-]*")
# postgresql-cdc.md names these only to say pg-mirror has no such flag.
PG_MIRROR_ABSENT = {"--pg-password"}
BENCH_ARTIFACT = re.compile(r"\]\((?:" + re.escape(REPO) + r"blob/main/)?(benchmarks/[^)\s]+\.json)\)")
# A link to the README of a run directory, benchmarks/<suite>/runs/<run>/README.md. The README
# describes one run, and the JSON files committed under its directory are that run's per-query
# records, so the link stands for them (linked_artifacts). Other READMEs and scorecards are not
# followed: they can link artifacts of other runs.
RUN_README = re.compile(
    r"\]\((?:" + re.escape(REPO) + r"blob/main/)?(benchmarks/[^/)\s]+/runs/[^/)\s]+)/README\.md\)")
README = Path("README.md")
# README lines kept in their current wording until their proposed rewrite is reviewed, each
# named by a phrase it contains. Every other README line follows the documentation style rules,
# and a count of won queries on it must link, in its own sentence, the JSON artifact it comes
# from. check() reports a phrase that no README line contains, or whose lines no longer break a
# rule, so this list only shrinks. It is empty once the rewrite lands.
#
# The base is the owner-reviewed README of PR #215, in which every figure names its run, its
# reference and its raw report. That README keeps the wording of each line below until a
# reviewed rewrite; the line numbers are those of PR #215.
README_KEPT_LINES = ()


def pages(items):
    for item in items:
        if isinstance(item, dict):
            yield from pages(item.values())
        elif isinstance(item, list):
            yield from pages(item)
        else:
            yield item


def bare_multiplier_errors(where, prose):
    if BARE_MULTIPLIER.search(prose):
        yield f"{where}: state what the ClickHouse multiplier measures and link its artifact"


def prose_of(line):
    # Inline code and link targets are not prose.
    return re.sub(r"`[^`]*`|\]\([^)]+\)", "", line)


def slogan_errors(path, where, prose, kept=False):
    # TRA-2: the slogan rule applies to every README line. `kept` says the line is named in
    # README_KEPT_LINES; only there is the owner's "Grand Slam" section name (README_OWNER_NAMES)
    # allowed.
    if path == README and kept:
        prose = README_OWNER_NAMES.sub("", prose)
    if SLOGANS.search(prose):
        yield f"{where}: review promotional language"


def format_errors(path, where, line, prose):
    # The multiplier and version-heading rules for one line outside a fenced example.
    yield from bare_multiplier_errors(where, prose)
    if "benchmarks" not in path.parts and "releases" not in path.parts and HEADING.match(line):
        yield f"{where}: move version history to release notes"


def style_errors(path, where, line):
    # The documentation style rules for one line outside a fenced example. The slogan rule here
    # allows no name, so a README line using the owner's "Grand Slam" name still counts as one
    # its proposed rewrite has to change (readme_kept_line_errors).
    prose = prose_of(line)
    if SLOGANS.search(prose):
        yield f"{where}: review promotional language"
    yield from format_errors(path, where, line, prose)


# TRA-177: documentation prose and example comments use a neutral voice. An exclamation mark is
# allowed only in `!=`, an image link `![`, an HTML comment `<!--`, an admonition marker `!!!` at
# the start of a line and the quoted Studio UI string "Connected!".
EXCLAMATION_ALLOWED = re.compile(r"!=|!\[|<!--|^\s*!!!|Connected!")
EXCLAMATION_ERROR = "write in a neutral voice without exclamation marks"
# Fenced example languages whose comment lines are prose, and their comment marker. A `--` in a
# shell example starts a flag, not a comment, and other languages use `!` as code.
COMMENT_FENCES = {"bash": "#", "sh": "#", "shell": "#", "python": "#", "py": "#", "sql": "--"}


def exclamation_errors(where, text):
    if "!" in EXCLAMATION_ALLOWED.sub("", prose_of(text)):
        yield f"{where}: {EXCLAMATION_ERROR}"


def fence_language(opening):
    # The first word after the fence characters, also in the `{.lang}` form.
    match = re.match(r"\s*(?:`{3,}|~{3,})\s*\{?\s*\.?([\w+-]*)", opening)
    return match[1].lower() if match else ""


def fence_comment(language, line):
    # The text of a comment line in a fenced example of `language`, or None. A `#!` shebang is
    # not a comment.
    marker = COMMENT_FENCES.get(language)
    text = line.strip()
    if marker and text.startswith(marker) and not text.startswith("#!"):
        return text
    return None


def exclamation_page_errors(path, source):
    # Walk a page as check_page does: prose lines outside fenced examples, and comment lines
    # inside bash, shell, Python and SQL examples.
    fence, language = None, ""
    for lineno, line in enumerate(source.splitlines(), 1):
        where = f"{path}:{lineno}"
        if fence:
            if line.strip() == fence:
                fence = None
            elif comment := fence_comment(language, line):
                yield from exclamation_errors(where, comment)
            continue
        if opening := FENCE.match(line):
            fence, language = opening[1], fence_language(line)
            continue
        yield from exclamation_errors(where, line)


def unlinked_win_count_errors(where, line):
    # A README count of won queries must link, in its own sentence, a committed JSON artifact
    # under benchmarks/ (directly, or through the README of its run directory: linked_artifacts),
    # the per-query record the count comes from, and at least one linked artifact must give win
    # counts (recorded_win_counts), so that win_count_claim_errors can require the count to equal
    # one of them. A link to an artifact without win counts or per-query times does not back it,
    # and neither does a link in another sentence of the line, which can name another run.
    unlinked, uncounted = False, None
    for _, _, _, artifacts in sentence_win_claims(line):
        committed = [artifact for artifact in artifacts if Path(artifact).is_file()]
        if not committed:
            unlinked = True
        elif uncounted is None and not any(recorded_win_counts(artifact) for artifact in committed):
            uncounted = committed
    if unlinked:
        yield f"{where}: link the committed JSON artifact under benchmarks/ that this win count comes from"
    elif uncounted:
        yield (f"{where}: no linked artifact ({', '.join(uncounted)}) gives win counts to check this "
               "count against; link the committed JSON artifact under benchmarks/ that it comes from")


def readme_line_errors(where, line):
    # The rules for one README line outside a fenced example.
    yield from style_errors(README, where, line)
    yield from unlinked_win_count_errors(where, line)


def readme_kept(line):
    return any(phrase in line for phrase in README_KEPT_LINES)


def readme_kept_line_errors(source):
    # Each phrase in README_KEPT_LINES must still name a README line that breaks a rule.
    lines = source.splitlines()
    for phrase in README_KEPT_LINES:
        held = [(lineno, line) for lineno, line in enumerate(lines, 1) if phrase in line]
        if not held:
            yield f"{README}: no line contains kept phrase {phrase!r}; remove it from README_KEPT_LINES"
        elif not any(next(readme_line_errors(f"{README}:{n}", line), None) for n, line in held):
            yield (f"{README}:{held[0][0]}: the line with kept phrase {phrase!r} follows the rules; "
                   "remove the phrase from README_KEPT_LINES")


@cache
def line_count(path):
    with path.open("rb") as file:
        return sum(1 for _ in file)


def check_configuration_tables(source):
    # A three-cell delimiter under a four-cell header silently becomes prose.
    # Check both rendering and the number of options, including repeated names.
    import markdown

    html = markdown.markdown(source, extensions=["tables", "attr_list", "fenced_code"])
    headers = len(re.findall(r"^\| Flag \|", source, re.M))
    flags = len(re.findall(r"^\| `-[\w-]+` \|", source, re.M))
    if not headers or html.count("<th>Flag</th>") != headers:
        yield "configuration.md: one or more CLI option tables did not render"
    if not flags or len(re.findall(r"<td><code>-[\w-]+</code></td>", html)) != flags:
        yield "configuration.md: CLI option cells missing from rendered tables"


def check_repo_links(path, line, where):
    for match in REPO_TARGET.finditer(line):
        target = match[0]
        link = urlsplit(target[len(REPO):])
        parts = link.path.split("/", 2)
        if len(parts) != 3:
            yield f"{where}: incomplete repository target {target}"
            continue
        _, revision, relative = parts
        dest = Path(unquote(relative))
        if revision == "main" and not dest.exists():
            yield f"{where}: missing repository target {target}"
        if not link.fragment.startswith("L"):
            continue
        # A historical revision need not be present in a shallow clone.
        # Check its fragment syntax and order, but only bound current sources.
        span = re.fullmatch(r"L([1-9]\d*)(?:-L([1-9]\d*))?", link.fragment)
        if not span or int(span[1]) > int(span[2] or span[1]):
            yield f"{where}: invalid source line range {target}"
        elif revision == "main":
            if path != Path("docs/reference/limits.md"):
                yield f"{where}: link to the file or pin a revision instead of using a main-branch line number"
            if dest.is_file() and int(span[2] or span[1]) > line_count(dest):
                yield f"{where}: invalid source line range {target}"


def check_page(path, *, links_only=False):
    source = path.read_text()
    if path == Path("docs/reference/configuration.md"):
        yield from check_configuration_tables(source)
    previous = ""
    fence = None
    for lineno, line in enumerate(source.splitlines(), 1):
        where = f"{path}:{lineno}"
        if fence:
            if line.strip() == fence:
                fence = None
            continue
        if opening := FENCE.match(line):
            if not links_only and not TAG.fullmatch(previous):
                yield f"{where}: untagged example"
            fence = opening[1]
            continue
        previous = line.strip()
        yield from check_repo_links(path, line, where)
        if links_only:
            continue
        # The style rules apply to every page, the README included. On the README the slogan
        # rule (TRA-2) applies to every line, kept or not; only lines named in README_KEPT_LINES
        # may use the owner's "Grand Slam" section name. Those lines keep their current wording
        # until their rewrite is reviewed, so the other README rules skip them.
        if path != README:
            yield from style_errors(path, where, line)
        else:
            prose = prose_of(line)
            kept = readme_kept(line)
            yield from slogan_errors(path, where, prose, kept)
            if not kept:
                yield from format_errors(path, where, line, prose)
                yield from unlinked_win_count_errors(where, line)
        for target in re.findall(r"\]\(([^) ]+)\)", line):
            if path == Path("README.md") and not urlsplit(target).scheme:
                link = urlsplit(target)
                dest = Path(unquote(link.path)) if link.path else path
                if not dest.exists():
                    yield f"{where}: missing README target {target}"
                elif link.fragment and dest.is_file():
                    import markdown

                    html = markdown.markdown(dest.read_text(), extensions=["toc", "attr_list", "fenced_code"])
                    if f'id="{link.fragment}"' not in html:
                        yield f"{where}: missing README anchor {target}"
    if fence and not links_only:
        yield f"{path}: unterminated example"
    # TRA-177: neutral voice on documentation pages. The README is maintained by its owner, so
    # this rule skips it.
    if not links_only and path != README:
        yield from exclamation_page_errors(path, source)


def extra_page_errors(path):
    # A page outside the site (an excluded page, a snippet source or a deploy README) gets the
    # link checks only, without treating its code as tests. TRA-177: deploy READMEs are
    # instructions a reader follows, so the neutral-voice rule applies to them as well, for
    # example deploy/k8s-sandbox/README.md:53 and :57 ("NOT production!") at fe0d600d.
    yield from check_page(path, links_only=True)
    if path.parts[0] == "deploy":
        yield from exclamation_page_errors(path, path.read_text())


RESULTS_SUMMARY = Path("docs/benchmarks/results-summary.md")


def figure_tokens(text):
    # Number tokens as check_artifact_backed_figures reads them: link targets are ignored and
    # thousands separators dropped.
    text = re.sub(r"\]\([^)]*\)", "]", text)
    return FIGURE.findall(re.sub(r"(?<=\d),(?=\d{3}(?!\d))", "", text))


# Each figure exactly as its artifact records it, in the artifact's own unit. Only thousands
# separators are added; nothing is rounded or converted.
def sums_bytes_and_load(sums, stats):
    secs = stats["load_secs"]
    return [f"{sums['cold_sum_ms']:,} ms / {sums['hot_min_sum_ms']:,} ms cold/hot sum",
            f"{stats['disk_bytes']:,} bytes",
            "load not captured (`null`)" if secs is None else f"{secs} s load"]


# ingest_elapsed_secs times an offline bulk-convert or a bulk INSERT, not an ingest
# endpoint, so the README must call it a load time.
def p50_stored_and_load(target, stats):
    latency = target["summary_latency"]
    return [f"{latency['cold_p50_ms']} ms 1st-run / {latency['warm_p50_ms']} ms warm P50",
            f"{stats['stored_gb']} GB (`{stats['compression_ratio']}x`)",
            f"{stats['ingest_elapsed_secs']} s load"]


def _clickbench_sides(data):
    duckdb = data["summary"]["duckdb_2_0_1_same_vm"]
    return sums_bytes_and_load(data["summary"], data), sums_bytes_and_load(duckdb, duckdb)


def _tpch_sides(data):
    summary = data["summary"]
    return tuple(sums_bytes_and_load(summary[side], summary[side]) for side in ("trajectdb", "duckdb_2_0_1_same_vm"))


def _multi_agent_sides(data):
    storage = data["tco"]["measured_storage"]
    return tuple(p50_stored_and_load(data["targets"][side], storage[side]) for side in ("traject_hot", "ch_hot"))


# The registry of published same-VM rows: artifact -> the TrajectDB and comparator strings its row
# must quote. A row that links a registered artifact is checked against it here, and any win
# count or verdict word in that row against the artifact's significance results
# (check_verdict_claims). Adding a figure to the checked set is one entry here.
SAME_VM_CLAIMS = {
    "benchmarks/clickbench/gcp_100m_n2d_standard_32.json": _clickbench_sides,
    "benchmarks/tpch/gcp_sf10_n2d_standard_32.json": _tpch_sides,
    "benchmarks/prod_200x_suite/gcp_1m_hot_n2d_standard_32.json": _multi_agent_sides,
}


def same_vm_expectations():
    return {artifact: tuple(sides(json.loads(Path(artifact).read_text())))
            for artifact, sides in SAME_VM_CLAIMS.items()}


def check_same_vm_benchmarks(texts=None):
    # Same-VM rows must quote latency, storage and load figures exactly as their artifacts
    # record them. README cells must hold each expected string; a results-summary row must
    # hold each expected number. `texts` maps a page path to its text (for tests).
    expected = same_vm_expectations()
    if texts is None:
        texts = {page: page.read_text() for page in (Path("README.md"), RESULTS_SUMMARY)}
    for page, source in texts.items():
        seen = set()
        for lineno, line in enumerate(source.splitlines(), 1):
            cells = line.split("|")
            if not line.startswith("|") or len(cells) < 7:
                continue
            for artifact in BENCH_ARTIFACT.findall(cells[1]):
                if artifact not in expected:
                    continue
                seen.add(artifact)
                trajectdb, comparator = expected[artifact]
                if page != RESULTS_SUMMARY:
                    for side, cell, strings in (("TrajectDB", cells[5], trajectdb),
                                                ("comparator", cells[6], comparator)):
                        for text in strings:
                            if text not in cell:
                                yield f"{page}:{lineno}: {artifact} {side} missing '{text}'"
                    continue
                row = set(figure_tokens(line))
                wanted = {figure for text in trajectdb + comparator for figure in figure_tokens(text)}
                for figure in sorted(wanted - row):
                    yield f"{page}:{lineno}: {artifact} figure {figure} is not quoted as the artifact records it"
        for artifact in sorted(expected.keys() - seen):
            yield f"{page}: no same-VM table row links {artifact}"


# Win counts and verdict words are checked against results computed here from the raw per-try
# times an artifact records in its `significance` block, one entry per phase (see
# benchmarks/schema/bench_result_v2.json):
#   {"hot": {"config": "...", "queries": [{"id": "Q01", "parity_ok": true,
#                                          "trajectdb_ms": [...], "comparator_ms": [...]}, ...]},
#    "cold": {...}}
# A claim that names a phase ("20/22 hot", "21/22 cold wins") is checked against that phase only;
# "Undefeated", "#1" and a win count that names no phase must hold in every phase recorded.
VERDICT_CLAIM = re.compile(
    r"(?i)\bundefeated\b|(?:^|[\s*(|`])#1(?=[\s*)|`.,:;]|$)"
    r"|\b(\d+)\s*/\s*(\d+)`?\**\s+(?:(hot|cold)\b(?:\s+wins?\b)?|wins?\b)")
SIGNIFICANCE_PHASES = ("hot", "cold")
SIGNIFICANCE_ALPHA = 0.01
SIGNIFICANCE_FLOOR = 0.05
# The noise threshold is taken at the same level as the significance test (the 99th percentile),
# so the two rules cannot disagree about a difference of 5% or more.
NOISE_QUANTILE = 1 - SIGNIFICANCE_ALPHA
EXACT_PERMUTATION_LIMIT = 20_000
RANDOM_PERMUTATIONS = 20_000


def significance_verdict(ours, theirs):
    """'win', 'loss', 'tie' or 'unstable' for one query from raw per-try times (lower is better).

    The effect is the log of the comparator/TrajectDB geometric-mean time ratio. As in the
    decision rule of ClickHouse's performance CI, a difference counts only when a randomization
    (permutation) test finds it at the 1% level and it is at least 5%. A difference of 5% or more
    that the test does not find at the 1% level is unstable, never a tie: too few tries or too
    much noise to tell, so the query must be re-run. A smaller difference is a tie, unless the
    99th percentile of the randomization distribution itself exceeds 5%: then the noise is too
    large to tell, and the query is unstable as well. With fewer than 5 tries per engine no
    permutation p-value can reach 1%, so a real difference of 5% or more is always unstable.
    Permutations are enumerated when there are at most 20,000 and otherwise drawn with a fixed
    seed, so a verdict never changes between runs of this check."""
    samples = list(ours) + list(theirs)
    if (len(ours) < 2 or len(theirs) < 2
            or not all(isinstance(x, (int, float)) and not isinstance(x, bool) and x > 0 for x in samples)):
        return "unstable"
    logs = [math.log(x) for x in samples]
    n_ours, n = len(ours), len(logs)
    total = sum(logs)

    def effect(ours_sum):
        return (total - ours_sum) / (n - n_ours) - ours_sum / n_ours

    observed = effect(sum(logs[:n_ours]))
    if math.comb(n, n_ours) <= EXACT_PERMUTATION_LIMIT:
        groups = itertools.combinations(range(n), n_ours)
    else:
        rng = random.Random(0)
        groups = (rng.sample(range(n), n_ours) for _ in range(RANDOM_PERMUTATIONS))
    spread = sorted(abs(effect(sum(logs[i] for i in group))) for group in groups)
    p_value = sum(1 for e in spread if e >= abs(observed) - 1e-12) / len(spread)
    floor = math.log1p(SIGNIFICANCE_FLOOR)
    if p_value <= SIGNIFICANCE_ALPHA and abs(observed) >= floor:
        return "win" if observed > 0 else "loss"
    if abs(observed) >= floor:
        return "unstable"
    noise = spread[min(len(spread) - 1, int(NOISE_QUANTILE * len(spread)))]
    return "unstable" if noise > floor else "tie"


def _phase_counts(block):
    counts = Counter()
    for query in block["queries"]:
        if not isinstance(query, dict) or query.get("parity_ok") is not True:
            counts["parity_failure"] += 1
        else:
            counts[significance_verdict(query.get("trajectdb_ms") or [], query.get("comparator_ms") or [])] += 1
    counts["total"] = len(block["queries"])
    return counts


def significance_counts(data):
    """Per phase ('hot', 'cold'), query counts per verdict (plus 'parity_failure' and 'total')
    from an artifact's `significance` block, or None when the artifact has no usable block."""
    block = data.get("significance") if isinstance(data, dict) else None
    if not isinstance(block, dict):
        return None
    phases = {}
    for phase in SIGNIFICANCE_PHASES:
        entry = block.get(phase)
        if isinstance(entry, dict) and isinstance(entry.get("queries"), list) and entry["queries"]:
            phases[phase] = _phase_counts(entry)
    return phases or None


def verdict_claim_errors(page, source, counts_by_artifact):
    """'Undefeated', '#1' and 'N/M wins' in a table row that links an artifact in
    `counts_by_artifact` must match that artifact's significance results. 'Undefeated' and '#1'
    need at least one query and no significant loss, no unstable query and no parity failure;
    ties are allowed, since a tie is not a defeat. 'N/M wins' needs exactly N significant wins
    among M queries; a tie is never counted as a win. A claim that names a phase ('hot' or
    'cold') is checked against that phase's results; any other claim must hold in every phase
    the artifact records."""
    for lineno, line in enumerate(source.splitlines(), 1):
        if not line.startswith("|"):
            continue
        artifacts = [a for a in BENCH_ARTIFACT.findall(line) if a in counts_by_artifact]
        if not artifacts:
            continue
        prose = re.sub(r"\]\([^)]*\)", "]", line)
        for match in VERDICT_CLAIM.finditer(prose):
            claim = match.group(0).strip(" *(|`")
            named = match.group(3).lower() if match.group(3) else None
            for artifact in artifacts:
                by_phase = counts_by_artifact[artifact]
                where = f"{page}:{lineno}: {claim!r}"
                if by_phase is None:
                    yield f"{where} needs significance results (raw per-try times) in {artifact}"
                    continue
                if named is not None and named not in by_phase:
                    yield f"{where} needs {named} significance results (raw per-try times) in {artifact}"
                    continue
                for phase in [named] if named else sorted(by_phase):
                    counts = by_phase[phase]
                    if match.group(1) is not None:
                        if (int(match.group(1)), int(match.group(2))) != (counts["win"], counts["total"]):
                            yield (f"{where} does not match the {phase} results in {artifact}: "
                                   f"{counts['win']} significant wins of {counts['total']} queries")
                    elif not counts["total"] or counts["loss"] or counts["unstable"] or counts["parity_failure"]:
                        yield (f"{where} does not match the {phase} results in {artifact}: "
                               f"{counts['loss']} significant losses, {counts['unstable']} unstable, "
                               f"{counts['parity_failure']} parity failures")


def check_verdict_claims(texts=None):
    # First stage: rows that link an artifact in SAME_VM_CLAIMS. Win counts and verdict words in
    # rows that link no registered artifact are not checked yet; each such row is either backed
    # by a registered artifact or withdrawn first, and then this check covers it.
    counts = {artifact: significance_counts(json.loads(Path(artifact).read_text())) for artifact in SAME_VM_CLAIMS}
    if texts is None:
        texts = {page: page.read_text() for page in (Path("README.md"), RESULTS_SUMMARY)}
    for page, source in texts.items():
        yield from verdict_claim_errors(page, source, counts)


BENCH_RESULT_SCHEMA = Path("benchmarks/schema/bench_result_v2.json")
# Committed result files, ClickBench layout: benchmarks/<suite>/results/<YYYYMMDD>/<machine>.json,
# or the report*.json of a benchmarks/<suite>/results/<YYYYMMDD>/<machine>/ directory whose other
# files are the run's inputs (load stats, inventories).
RESULT_FILE = re.compile(r"benchmarks/[^/]+/results/\d{8}/(?:[^/]+\.json|[^/]+/report[^/]*\.json)")
# The JSON inputs a run directory may hold next to its report. Any other JSON file under results/
# is reported, so a misplaced result cannot bypass the schema check.
RESULT_INPUT_FILE = re.compile(
    r"benchmarks/[^/]+/results/\d{8}/[^/]+/(?:clickhouse_load_stats|bulk|traject_bulk_report)\.json")
# Report format of benchmarks/prod_200x_suite/bench_200x_vs_clickhouse.py. Such a report, and any
# result file under benchmarks/prod_200x_suite/, must record the harness's publication checks
# (`public_report_blockers`), and the schema requires the list to be empty: a session the harness
# refuses to publish is not committed as a result.
REPORT_200X_SCHEMA_VERSION = "200x_report_v1"
JSON_TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}
# Older runs kept for the record: benchmarks/<suite>/results/history/<YYYYMMDD>/<name>.json. They
# predate the provenance envelope or have a known defect, so they are not checked against the
# schema, and they back no published figure. Each stays byte for byte as it was written and is
# listed in its suite's results/history/index.json, which maps "<YYYYMMDD>/<name>.json" to the
# reason it is not evidence ("not evidence: <defect>"). No benchmark table row and no registered
# same-VM artifact may point into history.
HISTORY_FILE = re.compile(r"benchmarks/[^/]+/results/history/\d{8}/[^/]+\.json")
HISTORY_INDEX = re.compile(r"benchmarks/[^/]+/results/history/index\.json")
HISTORY_REASON = re.compile(r"not evidence: \S")
HISTORY_ROW_LINK = re.compile(r"\]\(([^)\s]*results/history/[^)\s]*)\)")


def history_link_errors(page, source):
    for lineno, line in enumerate(source.splitlines(), 1):
        if line.startswith("|"):
            for target in HISTORY_ROW_LINK.findall(line):
                yield (f"{page}:{lineno}: a table row links {target}, a run kept as history; "
                       "history backs no published figure")


def bench_history_errors(history, indexes):
    """Errors of the history files and index files found under benchmarks/, of the registered
    same-VM artifacts, and of table rows on the README and the pages under docs/ and benchmarks/
    that link a history file."""
    listed = set()
    for index in indexes:
        try:
            entries = json.loads(Path(index).read_text())
        except ValueError as exc:
            yield f"{index}: not JSON ({exc})"
            continue
        if not isinstance(entries, dict):
            yield f"{index}: map each <YYYYMMDD>/<name>.json kept as history to the reason it is not evidence"
            continue
        for name, reason in entries.items():
            path = Path(index).parent / name
            if not HISTORY_FILE.fullmatch(path.as_posix()) or not path.is_file():
                yield f"{index}: {name} is not a history file of this suite (<YYYYMMDD>/<name>.json)"
            if not isinstance(reason, str) or not HISTORY_REASON.match(reason):
                yield f'{index}: {name}: give the reason as "not evidence: <defect>"'
            listed.add(path.as_posix())
    for path in history:
        if Path(path).as_posix() not in listed:
            yield (f"{path}: a run kept as history must be listed in {Path(path).parent.parent / 'index.json'} "
                   'with the reason it is not evidence ("not evidence: <defect>")')
    for artifact in SAME_VM_CLAIMS:
        if "/results/history/" in artifact:
            yield f"SAME_VM_CLAIMS: {artifact} is a run kept as history and backs no published figure"
    pages = [Path("README.md"), *sorted(Path("docs").rglob("*.md")), *sorted(Path("benchmarks").rglob("*.md"))]
    for page in pages:
        if page.is_file():
            yield from history_link_errors(page, page.read_text())


def schema_errors(value, schema, where="$"):
    """Errors of `value` against the JSON Schema subset the result schema uses: type, enum,
    required, properties, additionalProperties, items, minItems, maxItems, minProperties,
    minLength, pattern and minimum."""
    types = schema.get("type")
    if types is not None:
        types = [types] if isinstance(types, str) else types

        def is_type(name):
            if name == "integer":
                return isinstance(value, int) and not isinstance(value, bool)
            if name == "number":
                return isinstance(value, (int, float)) and not isinstance(value, bool)
            return isinstance(value, JSON_TYPES[name])

        if not any(is_type(name) for name in types):
            yield f"{where}: expected {' or '.join(types)}"
            return
    if "enum" in schema and value not in schema["enum"]:
        yield f"{where}: expected one of {schema['enum']}"
    if isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                yield f"{where}: missing {key}"
        if len(value) < schema.get("minProperties", 0):
            yield f"{where}: needs at least {schema['minProperties']} entries"
        properties = schema.get("properties", {})
        extra = schema.get("additionalProperties", True)
        for key, item in value.items():
            if key in properties:
                yield from schema_errors(item, properties[key], f"{where}.{key}")
            elif extra is False:
                yield f"{where}: unexpected {key}"
            elif isinstance(extra, dict):
                yield from schema_errors(item, extra, f"{where}.{key}")
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            yield f"{where}: needs at least {schema['minItems']} items"
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            yield f"{where}: has more than {schema['maxItems']} items"
        if isinstance(schema.get("items"), dict):
            for index, item in enumerate(value):
                yield from schema_errors(item, schema["items"], f"{where}[{index}]")
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            yield f"{where}: shorter than {schema['minLength']}"
        if "pattern" in schema and not re.search(schema["pattern"], value):
            yield f"{where}: does not match {schema['pattern']}"
    if (isinstance(value, (int, float)) and not isinstance(value, bool)
            and "minimum" in schema and value < schema["minimum"]):
        yield f"{where}: below {schema['minimum']}"


def check_bench_results_provenance(paths=None):
    # Every committed result file must carry the provenance envelope, so its run can be
    # reproduced from the recorded commit, binaries, argv and host. Older artifacts outside
    # results/ keep their own format and are not checked here.
    schema = json.loads(BENCH_RESULT_SCHEMA.read_text())
    if paths is None:
        paths, history, indexes = [], [], []
        for p in sorted(Path("benchmarks").glob("*/results/**/*.json")):
            if RESULT_FILE.fullmatch(p.as_posix()):
                paths.append(p)
            elif HISTORY_FILE.fullmatch(p.as_posix()):
                history.append(p)
            elif HISTORY_INDEX.fullmatch(p.as_posix()):
                indexes.append(p)
            elif not RESULT_INPUT_FILE.fullmatch(p.as_posix()):
                yield (f"{p}: not a result file (results/<YYYYMMDD>/<machine>.json or the report*.json of "
                       "results/<YYYYMMDD>/<machine>/), a run kept as history (results/history/<YYYYMMDD>/"
                       "<name>.json) or a known run input; move it so the schema check covers it")
        yield from bench_history_errors(history, indexes)
    for path in paths:
        try:
            data = json.loads(Path(path).read_text())
        except ValueError as exc:
            yield f"{path}: not JSON ({exc})"
            continue
        for error in schema_errors(data, schema):
            yield f"{path}: {error}"
        is_200x = (Path(path).as_posix().startswith("benchmarks/prod_200x_suite/")
                   or (isinstance(data, dict) and data.get("schema_version") == REPORT_200X_SCHEMA_VERSION))
        if is_200x and isinstance(data, dict) and "public_report_blockers" not in data:
            yield f"{path}: $: missing public_report_blockers (the 200x harness's publication checks)"


def check_pg_mirror_flags():
    spec = next(s for s in command_specs() if s[0] == "pg-mirror")
    known = set(spec[2]) | set(spec[3])
    reference = Path("docs/interfaces/cli-reference.md").read_text()
    heading = "## PostgreSQL mirror {#pg-mirror}"
    if heading not in reference:
        yield "docs/interfaces/cli-reference.md: missing the pg-mirror section"
        return
    section = reference.split(heading, 1)[1].split("\n## ", 1)[0]
    guide = Path("docs/guides/postgresql-cdc.md").read_text()
    for where, text in (("docs/interfaces/cli-reference.md#pg-mirror", section),
                        ("docs/guides/postgresql-cdc.md", guide)):
        for flag in sorted(set(CLI_FLAG.findall(text)) - known - PG_MIRROR_ABSENT):
            yield f"{where}: {flag} is not a pg-mirror flag"
    for flag in sorted(PG_MIRROR_ABSENT & known):
        yield f"docs/guides/postgresql-cdc.md: says pg-mirror has no {flag}, but the parser accepts it"


@cache
def records_no_cache_drop(artifact):
    # True when the artifact's targets record `caches_dropped` and every list is empty.
    if not Path(artifact).is_file():
        return False
    data = json.loads(Path(artifact).read_text())
    targets = data.get("targets") if isinstance(data, dict) else None
    if not isinstance(targets, dict):
        return False
    drops = [t["caches_dropped"] for t in targets.values()
             if isinstance(t, dict) and "caches_dropped" in t]
    return bool(drops) and all(d == [] for d in drops)


def cache_drop_label_errors(page, source):
    # A table row whose artifact records no cache drop must not label its figures cold, in its
    # own cells or in the header of its table, and must not answer Yes for a cache drop.
    header = None
    for lineno, line in enumerate(source.splitlines(), 1):
        if not line.startswith("|"):
            header = None
            continue
        if header is None:
            header = (lineno, line)
        for artifact in BENCH_ARTIFACT.findall(line):
            if not records_no_cache_drop(artifact):
                continue
            if re.search(r"(?i)\b(?:cold|yes)\b", line):
                yield f"{page}:{lineno}: {artifact} records no cache drop; do not label the row cold or Yes"
            if header[0] != lineno and re.search(r"(?i)\bcold\b", header[1]):
                yield (f"{page}:{header[0]}: {artifact} records no cache drop, but the header of the "
                       f"table holding it (row {lineno}) labels a column cold")


def check_cache_drop_labels():
    for page in (Path("README.md"), RESULTS_SUMMARY):
        yield from cache_drop_label_errors(page, page.read_text())


# A count of queries such as "20 / 22" or "21 of 22". Digits next to a decimal point or a
# thousands separator belong to another figure, so "643.98 / 36.693 ms" is not a count.
WIN_CLAIM = re.compile(r"(?<![\w.,])(\d+)(?:\s*/\s*|\s+of\s+)(\d+)(?![\w,]|\.\d)")
HOT_WORD = re.compile(r"(?i)\bhot\b")
COLD_WORD = re.compile(r"(?i)\bcold\b")
FIRST_RUN_WORD = re.compile(r"(?i)\b(?:first|1st)[- ]run\b")
WIN_WORD = re.compile(r"(?i)\b(?:wins?|won|beats?|faster|shorter|lower)\b")
PASS_WORD = re.compile(r"(?i)\bpass")
# A word that starts a clause about losses. A "hot" or "cold" after it names the column of the
# losses, not of the count before it: in "wins 7 to 8 of 22 Cold, and loses 5 Hot" the 8 is cold.
LOSS_WORD = re.compile(r"(?i)\b(?:loses?|lost|losses|slower)\b")
# The low end of a range of counts, "7 to " before "8 of 22": a count of its own.
RANGE_LOW = re.compile(r"(?<![\w.,])(\d+)\s+to\s+$")
# A parenthesized group with no group inside it. win_claims removes these, innermost first, from
# the text of a table cell before a count, so that a win word before an aside still marks the
# count: "Beats DuckDB (v1.7.0-era run, version not recorded) cold on 6/8".
BALANCED_GROUP = re.compile(r"\([^()]*\)")
# A sentence ends at ".", "!" or "?" followed by whitespace and a capital letter, which may come
# after Markdown emphasis, a code span or a link opener. A decimal point ("2.0.1", "0.80 s") or a
# file name in a link target is not followed by whitespace, so it ends no sentence. Nor do the
# abbreviations "vs.", "e.g." and "i.e.", so "20/22 hot vs. DuckDB ([artifact](x.json))" keeps its link.
SENTENCE_BREAK = re.compile(r"(?<!\bvs\.)(?<!\be\.g\.)(?<!\bi\.e\.)(?<=[.!?])\s+(?=[*_`\[(]*[A-Z])")
TIME_FIELDS = ("cold_ms", "hot_min_ms")
# The fair protocol of benchmarks/tpch/check_tpch_parity.py (--fair-protocol) writes reports with
# this "protocol" value and this verdict for a query TrajectDB won.
FAIR_PROTOCOL = "fair_v1"
FAIR_WIN = "WIN"


def per_query_win_counts(queries):
    # Hot and cold wins counted from per-query times, as {"hot": set, "cold": set}, or None when
    # the list does not hold them. Each entry needs a `trajectdb` block and at least one
    # comparator block, each with numeric `cold_ms` and `hot_min_ms`. A win needs a shorter time
    # than every comparator block of the entry, so it holds against the fastest comparator setup.
    hot = cold = 0
    for query in queries:
        if not isinstance(query, dict):
            return None
        timed = {name: block for name, block in query.items() if isinstance(block, dict)
                 and all(type(block.get(field)) in (int, float) for field in TIME_FIELDS)}
        ours = timed.pop("trajectdb", None)
        if ours is None or not timed:
            return None
        hot += ours["hot_min_ms"] < min(block["hot_min_ms"] for block in timed.values())
        cold += ours["cold_ms"] < min(block["cold_ms"] for block in timed.values())
    return {"hot": {hot}, "cold": {cold}} if queries else None


def fair_win_counts(data):
    # The win counts of a fair-protocol report (check_tpch_parity.py --fair-protocol, "protocol":
    # "fair_v1"), as recorded_win_counts returns them, or None. Each entry of `queries` holds a
    # `cold` and a `hot` block whose `verdict` is WIN when the whole 95% bootstrap interval of the
    # ratio of medians, against the faster DuckDB copy, lies above 1. The count of a temperature is
    # the number of WIN verdicts; summary.<cold|hot> records it as `wins` out of `queries`. A
    # report whose summary disagrees with its own verdicts, or of a run that did not complete,
    # gives no counts. Totals are the length of `queries` and the summary's `queries`.
    queries, summary = data.get("queries"), data.get("summary")
    if (data.get("completed") is not True or not isinstance(queries, list) or not queries
            or not isinstance(summary, dict)):
        return None
    counts = {"hot": set(), "cold": set()}
    totals = {len(queries)}
    for kind, found in counts.items():
        blocks = [query.get(kind) if isinstance(query, dict) else None for query in queries]
        if not all(isinstance(block, dict) for block in blocks):
            continue
        wins = sum(1 for block in blocks if block.get("verdict") == FAIR_WIN)
        recorded = summary.get(kind)
        if (not isinstance(recorded, dict) or type(recorded.get("wins")) is not int
                or recorded["wins"] != wins or recorded.get("queries") != len(blocks)):
            return None
        found.add(wins)
        totals.add(recorded["queries"])
    if not counts["hot"] and not counts["cold"]:
        return None
    return counts, frozenset(totals)


def fair_cold_samples_follow_a_drop(data):
    # True when a fair-protocol report records an OS page-cache drop before every cold sample.
    # The protocol drops the cache before each cold sample of each engine and stops the run when a
    # drop fails (require_cache_drop in check_tpch_parity.py); config.os_cache_drops_succeeded
    # counts the drops that succeeded, plus one made before loading. A complete run therefore
    # records 1 + samples × engines × queries drops (661 for 10 samples, 3 engines and 22 queries),
    # and one fewer means a cold sample ran without a drop.
    config, queries = data.get("config"), data.get("queries")
    if not isinstance(config, dict) or not isinstance(queries, list) or not queries:
        return False
    samples, engines, drops = (config.get(key) for key in ("cold_samples", "engines", "os_cache_drops_succeeded"))
    if type(samples) is not int or samples <= 0 or type(drops) is not int:
        return False
    if not isinstance(engines, list) or not engines:
        return False
    return drops >= 1 + samples * len(engines) * len(queries)


@cache
def recorded_win_counts(artifact):
    # The win counts a JSON artifact gives, as ({"hot": set, "cold": set}, query totals), or None
    # when it gives none. A summary block may hold `<hot|cold>_wins_vs_<comparator>` fields; a
    # `..._best_setup` field (wins against the faster of two comparator setups) replaces the other
    # counts of its block, and a `..._best_setup_ci95` field (best-setup hot wins whose 95%
    # interval of the median-time ratio also lies below 1) replaces both. When no summary block
    # holds a count, the counts come from the per-query times of the `queries` list
    # (per_query_win_counts). Totals are the `queries_total` and `queries_run` fields and the
    # length of the `queries` list. A fair-protocol report gives the counts of its verdicts
    # (fair_win_counts).
    path = Path(artifact)
    if path.suffix != ".json" or not path.is_file():
        return None
    data = json.loads(path.read_text())
    if not isinstance(data, dict):
        return None
    if data.get("protocol") == FAIR_PROTOCOL:
        return fair_win_counts(data)
    counts = {"hot": set(), "cold": set()}
    totals = set()

    def walk(node):
        if not isinstance(node, dict):
            return
        for kind, found in counts.items():
            keys = [key for key, value in node.items()
                    if re.fullmatch(rf"{kind}_wins_vs_\w+", key) and type(value) is int]
            strict = [key for key in keys if key.endswith("_best_setup_ci95")]
            best = [key for key in keys if key.endswith("_best_setup")]
            found.update(node[key] for key in (strict or best or keys))
        totals.update(node[key] for key in ("queries_total", "queries_run") if type(node.get(key)) is int)
        for value in node.values():
            walk(value)

    walk(data.get("summary"))
    queries = data.get("queries") if isinstance(data.get("queries"), list) else None
    if not counts["hot"] and not counts["cold"]:
        computed = per_query_win_counts(queries) if queries is not None else None
        if computed is None:
            return None
        counts.update(computed)
    if queries is not None:
        totals.add(len(queries))
    return counts, frozenset(totals)


@cache
def records_cache_drop(artifact):
    # True when the artifact records that OS page caches were dropped before cold trials.
    data = json.loads(Path(artifact).read_text())
    if isinstance(data, dict) and data.get("protocol") == FAIR_PROTOCOL:
        return fair_cold_samples_follow_a_drop(data)
    config = data.get("config") if isinstance(data, dict) else None
    if isinstance(config, dict) and config.get("drop_os_caches") is True:
        return True
    protocol = data.get("protocol") if isinstance(data, dict) else None
    return isinstance(protocol, dict) and "drop_caches" in str(protocol.get("query_cache_drop", ""))


def win_claims(line):
    # Yield (count, total, kinds) for each count of won queries in one line of Markdown. `kinds`
    # holds "hot", "cold" and "first-run" as named by the text after the count, up to the next
    # count, table cell, "(", ";" or loss word (LOSS_WORD). It is empty when only a win word
    # ("wins", "faster", ...) marks the count. A win word before the count is read up to the
    # previous count, table cell, "(" or ";", and also with the balanced "(...)" groups of the
    # cell removed first (BALANCED_GROUP), so an aside between the win word and the count does
    # not hide it. The low end of a range ("7 to 8 of 22") is yielded as a count too, before the
    # high end. Pass counts such as "22 / 22 PASS" and "passed for 21 / 22" are skipped.
    prose = re.sub(r"\]\([^)]*\)", "]", line).replace("`", "").replace("*", "")
    matches = list(WIN_CLAIM.finditer(prose))
    for index, match in enumerate(matches):
        start = matches[index - 1].end() if index else 0
        end = matches[index + 1].start() if index + 1 < len(matches) else len(prose)
        before = re.split(r"[|;(]", prose[max(start, match.start() - 40):match.start()])[-1]
        outside = prose[start:match.start()].rsplit("|", 1)[-1]
        while (bare := BALANCED_GROUP.sub("", outside)) != outside:
            outside = bare
        outside = re.split(r"[;(]", outside[-40:])[-1]
        after = re.split(r"[|;(]", prose[match.end():min(end, match.end() + 60)])[0]
        after = LOSS_WORD.split(after, maxsplit=1)[0]
        if PASS_WORD.search(before) or PASS_WORD.search(after):
            continue
        kinds = tuple(kind for kind, word in (("hot", HOT_WORD), ("cold", COLD_WORD),
                                              ("first-run", FIRST_RUN_WORD)) if word.search(after))
        if kinds or WIN_WORD.search(before) or WIN_WORD.search(outside) or WIN_WORD.search(after):
            if low := RANGE_LOW.search(prose, start, match.start()):
                yield int(low[1]), int(match[2]), kinds
            yield int(match[1]), int(match[2]), kinds


def linked_artifacts(text):
    # The JSON artifacts under benchmarks/ that a piece of Markdown links, sorted: each linked
    # JSON file and, for a linked run README (RUN_README), every JSON file committed under its run
    # directory. Paths use "/" on every platform.
    found = set(BENCH_ARTIFACT.findall(text))
    for run in RUN_README.findall(text):
        found.update(path.as_posix() for path in Path(run).rglob("*.json"))
    return sorted(found)


def sentence_win_claims(line):
    # Yield (count, total, kinds, artifacts) for each count of won queries in one line, where
    # `artifacts` are the JSON artifacts that the sentence holding the count links
    # (linked_artifacts). A count belongs to its own sentence: another sentence of the same line
    # can link the record of another run, as README.md:85 of PR #215 links the JSON artifact of
    # one earlier run and the console excerpt of a second.
    for sentence in SENTENCE_BREAK.split(line):
        artifacts = linked_artifacts(sentence)
        for count, total, kinds in win_claims(sentence):
            yield count, total, kinds, artifacts


def claim_fits(count, total, kinds, counts, totals):
    if totals and total not in totals:
        return False
    if not kinds:
        return count in counts["hot"] | counts["cold"]
    return all(count in counts["cold" if kind == "first-run" else kind] for kind in kinds)


def win_count_claim_errors(page, source):
    # A count of won queries in a sentence that links a JSON artifact giving win counts (recorded,
    # or counted from its per-query times or verdicts), directly or through the README of its run
    # directory, must equal one of those counts for the column the text names, out of the
    # artifact's query total (sentence_win_claims). A
    # first-run count is the artifact's cold column; the word "cold" also needs an artifact that
    # records an OS cache drop. Fenced examples are skipped.
    fence = None
    for lineno, line in enumerate(source.splitlines(), 1):
        if fence:
            if line.strip() == fence:
                fence = None
            continue
        if opening := FENCE.match(line):
            fence = opening[1]
            continue
        for count, total, kinds, artifacts in sentence_win_claims(line):
            linked = [(artifact, found) for artifact in artifacts if (found := recorded_win_counts(artifact))]
            if not linked:
                continue
            fitting = [artifact for artifact, (counts, totals) in linked
                       if claim_fits(count, total, kinds, counts, totals)]
            if not fitting:
                label = " and ".join(kinds) or "wins"
                names = ", ".join(artifact for artifact, _ in linked)
                yield f"{page}:{lineno}: {count} / {total} {label} is not a win count recorded in {names}"
            elif "cold" in kinds and not any(records_cache_drop(artifact) for artifact in fitting):
                yield (f"{page}:{lineno}: {', '.join(fitting)} does not record an OS cache drop, so "
                       f"call {count} / {total} a first-run count, not cold")


def check_win_count_claims(pages):
    for page in sorted(pages):
        yield from win_count_claim_errors(page, page.read_text())


# Pages on which every figure must appear as a number token in a linked artifact under
# benchmarks/ (thousands separators ignored). This checks presence, not the key it came from.
ARTIFACT_BACKED_PAGES = (Path("docs/benchmarks/multi-agent-scale-vs-clickhouse.md"),)
# A figure starts a token, so P50, n2d, A1 and names such as gcp_1m are not figures.
FIGURE = re.compile(r"(?<![\w.])\d+(?:\.\d+)?")


def check_artifact_backed_figures():
    # A figure that no committed artifact contains is removed, not kept without a source.
    for page in ARTIFACT_BACKED_PAGES:
        source = page.read_text()
        artifacts = sorted(set(BENCH_ARTIFACT.findall(source)))
        if not artifacts:
            yield f"{page}: links no committed benchmark artifact"
        known = set()
        for artifact in artifacts:
            if not Path(artifact).is_file():
                yield f"{page}: linked artifact {artifact} is not committed"
                continue
            known.update(re.findall(r"\d+(?:\.\d+)?", Path(artifact).read_text()))
        fence = None
        for lineno, line in enumerate(source.splitlines(), 1):
            if fence:
                if line.strip() == fence:
                    fence = None
                continue
            if opening := FENCE.match(line):
                fence = opening[1]
                continue
            # Ignore link targets and ordered-list numbers, then drop thousands separators.
            prose = re.sub(r"\]\([^)]*\)", "]", line)
            prose = re.sub(r"^\s*\d+\.\s", "", prose)
            prose = re.sub(r"(?<=\d),(?=\d{3}(?!\d))", "", prose)
            for figure in FIGURE.findall(prose):
                if figure not in known:
                    yield f"{page}:{lineno}: {figure} is not in a linked artifact under benchmarks/"


# TRA-2: the 200x harness once hard-coded "8-Shard" target labels and an "8-shard" scaling-curve
# note while the run recorded no shard count. A shard count in a target or measured-storage label
# must equal `targets.<target>.traject_shard_count`, the coordinator's count recorded for that
# target, and one in the note of the "200x (This Run)" scaling-curve row must equal that of
# `traject_hot`. The projected and reference rows of the curve are not measured runs.
PROD_200X_SUITE = Path("benchmarks/prod_200x_suite")
SHARD_TAG = re.compile(r"(?i)(\d+)-shard")
THIS_RUN_SCALE = "200x (This Run)"


def shard_label_errors(path, data):
    if not isinstance(data, dict):
        return
    targets = data.get("targets") if isinstance(data.get("targets"), dict) else {}
    tco = data.get("tco") if isinstance(data.get("tco"), dict) else {}
    storage = tco.get("measured_storage") if isinstance(tco.get("measured_storage"), dict) else {}

    def recorded(name):
        target = targets.get(name)
        count = target.get("traject_shard_count") if isinstance(target, dict) else None
        return count if type(count) is int else None

    for where, entries in (("targets", targets), ("tco.measured_storage", storage)):
        for name, entry in sorted(entries.items()):
            label = entry.get("label") if isinstance(entry, dict) else None
            for tag in SHARD_TAG.finditer(label if isinstance(label, str) else ""):
                if int(tag[1]) != recorded(name):
                    yield (f"{path}: {where}.{name}.label names {tag[0]}, but "
                           f"targets.{name}.traject_shard_count is {recorded(name)}")
    curve = tco.get("linear_scaling_curve")
    for row in curve if isinstance(curve, list) else []:
        if not isinstance(row, dict) or row.get("scale") != THIS_RUN_SCALE:
            continue
        note = row.get("notes")
        for tag in SHARD_TAG.finditer(note if isinstance(note, str) else ""):
            if int(tag[1]) != recorded("traject_hot"):
                yield (f"{path}: the {THIS_RUN_SCALE!r} scaling-curve note names {tag[0]}, but "
                       f"targets.traject_hot.traject_shard_count is {recorded('traject_hot')}")


def check_shard_labels(paths=None):
    for path in sorted(PROD_200X_SUITE.rglob("*.json")) if paths is None else paths:
        yield from shard_label_errors(path, json.loads(Path(path).read_text()))


# TPC fair use: results of runs that do not follow the TPC-H specification are labelled as
# derived from TPC-H, never "official", and say that they are not comparable to published TPC-H
# results, with a link to the deviation list. The README keeps the owner's wording until the
# owner edits it, so it is not in these lists.
TPCH_PAGES = (
    Path("docs/benchmarks/tpch.md"),
    Path("docs/benchmarks/grand-slam-scorecards.md"),
    RESULTS_SUMMARY,
    Path("benchmarks/tpch/SCORECARD_SF10_GCP.md"),
)
TPCH_LABELLED_FILES = TPCH_PAGES + (
    Path("benchmarks/tpch/gcp_sf10_c4a_standard_16.json"),
    Path("benchmarks/tpch/gcp_sf10_n2d_standard_32.json"),
    Path("benchmarks/tpch/check_tpch_parity.py"),
    Path("benchmarks/tpch/run_interleaved.py"),
    Path("benchmarks/tpch/run_tpch.py"),
    Path("examples/tpch_bench.rs"),
)
OFFICIAL_TPCH = re.compile(r"(?i)\bofficial(?:[\s*`(]+[\w-]+){0,2}[\s*`(]+tpc-h\b")
TPCH_NOT_COMPARABLE = "not comparable to published TPC-H results"
TPCH_DEVIATIONS = "tpch.md#deviations"
# A "benchmark" label that a runner writes or a TPC-H artifact stores starts with this prefix.
TPCH_RESULT_LABEL = re.compile(r'"benchmark":\s*f?"([^"]*)"')
TPCH_DERIVED_PREFIX = "Derived from TPC-H"
# GitHub ignores the {#deviations} attribute, so links to the list read on GitHub need this anchor.
TPCH_GITHUB_ANCHOR = '<a id="deviations"></a>'
# The deviation list says tpch_bench loads decimals as f64 and dates as strings.
TPCH_DEVIATION_MARKERS = (
    ('col("l_extendedprice", Float64)', "TPC-H decimals as f64"),
    ('col("l_shipdate", Str)', "TPC-H dates as strings"),
)


def tpch_fair_use_errors(path, source):
    for lineno, line in enumerate(source.splitlines(), 1):
        if OFFICIAL_TPCH.search(line):
            yield f"{path}:{lineno}: these results are derived from TPC-H, not official TPC-H results"
    if path.suffix != ".md":
        return
    if TPCH_NOT_COMPARABLE not in " ".join(source.split()):
        yield f"{path}: TPC-H figures must say they are {TPCH_NOT_COMPARABLE}"
    if path.name == "tpch.md":
        if "{#deviations}" not in source:
            yield f"{path}: keep the TPC-H deviation list under a {{#deviations}} heading"
    elif TPCH_DEVIATIONS not in source:
        yield f"{path}: link the TPC-H deviation list ({TPCH_DEVIATIONS})"


def tpch_result_label_errors(path, source):
    # Every label in a TPC-H artifact, and every runner label that names TPC-H, starts with
    # "Derived from TPC-H"; banning "official" alone would let a bare "TPC-H SF10" label through.
    for lineno, line in enumerate(source.splitlines(), 1):
        for label in TPCH_RESULT_LABEL.findall(line):
            names_tpch = path.suffix == ".json" or re.search(r"(?i)\btpc-?h\b", label)
            if names_tpch and not label.startswith(TPCH_DERIVED_PREFIX):
                yield f'{path}:{lineno}: start the "benchmark" label with "{TPCH_DERIVED_PREFIX}"'


def tpch_github_anchor_errors(source):
    # The anchor must be the last non-blank line before the {#deviations} heading.
    lines = [line.strip() for line in source.splitlines() if line.strip()]
    for i, line in enumerate(lines):
        heading = line.startswith("#") and line.endswith("{#deviations}")
        if heading and i and lines[i - 1] == TPCH_GITHUB_ANCHOR:
            return
    yield (f"docs/benchmarks/tpch.md: put {TPCH_GITHUB_ANCHOR} on the line before the "
           "{#deviations} heading, so links read on GitHub reach the deviation list")


def tpch_deviation_marker_errors(bench_source):
    for marker, deviation in TPCH_DEVIATION_MARKERS:
        if marker not in bench_source:
            yield f"examples/tpch_bench.rs: no longer loads {deviation}; update {TPCH_DEVIATIONS}"


def check_tpch_fair_use():
    for path in TPCH_LABELLED_FILES:
        source = path.read_text()
        yield from tpch_fair_use_errors(path, source)
        yield from tpch_result_label_errors(path, source)
    yield from tpch_github_anchor_errors(Path("docs/benchmarks/tpch.md").read_text())
    yield from tpch_deviation_marker_errors(Path("examples/tpch_bench.rs").read_text())


# The agreed site navigation, one entry per line in nav order. A section is its title; a page is
# "Title: path". Each level of nesting adds two spaces of indentation. Blank lines and lines
# starting with "#" are ignored. check() compares the mkdocs.yml nav with it when it exists.
NAV_TREE = Path("docs/nav-tree.txt")


def nav_tree_lines(items, depth=0):
    # The mkdocs.yml nav in the docs/nav-tree.txt form.
    indent = "  " * depth
    for item in items:
        if isinstance(item, dict):
            for title, value in item.items():
                if isinstance(value, list):
                    yield f"{indent}{title}"
                    yield from nav_tree_lines(value, depth + 1)
                else:
                    yield f"{indent}{title}: {value}"
        else:
            yield f"{indent}{item}"


def nav_tree_errors(nav, tree_text):
    # Report the first nav entry that departs from the agreed tree, and a difference in length.
    wanted = [line.rstrip() for line in tree_text.splitlines()
              if line.strip() and not line.lstrip().startswith("#")]
    actual = list(nav_tree_lines(nav))
    for index, (want, got) in enumerate(zip(wanted, actual), 1):
        if want != got:
            yield (f"mkdocs.yml: nav entry {index} is '{got}', but {NAV_TREE} lists '{want}' "
                   "(indentation marks the section)")
            return
    if len(actual) != len(wanted):
        yield f"mkdocs.yml: the nav has {len(actual)} entries, but {NAV_TREE} lists {len(wanted)}"


def redirect_errors(redirect_maps, nav_pages, doc_pages):
    # A redirect replaces a page that moved: its source is no longer a site page, and its target
    # is a page in the nav. External targets are not checked.
    for source, target in sorted(redirect_maps.items()):
        if source in doc_pages:
            yield f"mkdocs.yml: redirect source {source} is still a page; remove the page or the redirect"
        if urlsplit(target).scheme:
            continue
        page = target.split("#", 1)[0]
        if page not in nav_pages:
            yield f"mkdocs.yml: redirect {source} -> {target} points to a page that is not in the nav"


GRAND_SLAM = Path("docs/benchmarks/grand-slam-scorecards.md")
# TRA-137: the soak artifact under benchmarks/soak/ records no code revision, and earlier soak
# versions accepted the final SUM(val) within a floating-point tolerance and checked concurrent
# reads for shape only. No benchmark page may describe its result as bit-exact, as bit parity
# or as verified per-row visibility.
SOAK_OVERCLAIM = re.compile(
    r"bit[- ]parity|bit-exact\W+sum|monotonic row visibility"
    r"|exact(?:\s+final)?\s+consistency\s+verified", re.I)
# A line that quotes the artifact's flag must also say, on that line, that the artifact records
# no code revision, so the flag is not read as a result of the current checks.
SOAK_FLAG = "exact_consistency_verified"
SOAK_FLAG_CAVEAT = "no code revision"
BUILT_EXAMPLE = re.compile(r"--example\s+([\w-]+)")


def split_fences(source):
    # Returns (prose lines, fenced blocks): (line number, line) outside fences, and
    # (opening line number, block text) for each fenced block.
    prose, blocks, body, fence, start = [], [], [], None, 0
    for lineno, line in enumerate(source.splitlines(), 1):
        if fence:
            if line.strip() == fence:
                blocks.append((start, "\n".join(body)))
                body, fence = [], None
            else:
                body.append(line)
            continue
        if opening := FENCE.match(line):
            fence, start = opening[1], lineno
            continue
        prose.append((lineno, line))
    return prose, blocks


def soak_claim_errors(page, source):
    for lineno, line in split_fences(source)[0]:
        if SOAK_OVERCLAIM.search(line):
            yield (f"{page}:{lineno}: the soak artifact records no code revision; quote what it "
                   "records instead of a bit-exact or per-row visibility claim")
        elif SOAK_FLAG in line and SOAK_FLAG_CAVEAT not in line:
            yield (f"{page}:{lineno}: {SOAK_FLAG} is quoted without saying that the soak "
                   f"artifact records {SOAK_FLAG_CAVEAT}")


def reproduce_block_errors(page, source):
    # TRA-110: on every page, a reproduce block runs every example it builds. The 5-benchmark
    # page also points the TPC-H SF10 run at the documented runner and parity checker.
    for lineno, block in split_fences(source)[1]:
        for name in sorted(set(BUILT_EXAMPLE.findall(block))):
            word = re.escape(name) + r"(?![\w-])"
            ran = re.compile(r"target/release/examples/" + word
                             + r"|cargo run\b[^\n]*--example\s+" + word)
            if not ran.search(block):
                yield f"{page}:{lineno}: builds --example {name} but never runs it"
    if page == GRAND_SLAM and "tpch.md#reproduction" not in source:
        yield f"{page}: link tpch.md#reproduction for the TPC-H SF10 runner and parity checker"


def check_benchmark_page_claims():
    for page in (Path("README.md"), *sorted(Path("docs/benchmarks").rglob("*.md"))):
        source = page.read_text()
        yield from soak_claim_errors(page, source)
        yield from reproduce_block_errors(page, source)


# TRA-279: rollup views are incremental, but a save rewrites the whole rollup state, so their cost
# is not O(1). No docs page and no server tool description may call them O(1). The README keeps
# the owner's wording until the owner edits it, so it is not checked here.
ROLLUP_O1 = re.compile(r"(?i)O\(1\).{0,40}rollup|rollup.{0,40}O\(1\)")
ROLLUP_O1_SOURCES = (Path("src/server/routes.rs"),)


def rollup_o1_errors(path, source):
    for lineno, line in enumerate(source.splitlines(), 1):
        if ROLLUP_O1.search(line):
            yield (f"{path}:{lineno}: rollup views are incremental, not O(1); "
                   "see docs/sql/statements-ddl.md#streaming-rollup-views")


def check_rollup_o1_claims():
    for path in (*sorted(Path("docs").rglob("*.md")), *ROLLUP_O1_SOURCES):
        yield from rollup_o1_errors(path, path.read_text())


def check():
    from mkdocs.config import load_config
    from mkdocs.structure.files import get_files

    config = load_config(config_file="mkdocs.yml")
    nav = Counter(pages(config.nav))
    expected = {file.src_uri for file in get_files(config).documentation_pages()}
    for path in sorted(expected - nav.keys()):
        yield f"docs/{path}: missing from nav and exclude_docs"
    for path, count in nav.items():
        if count != 1 or path not in expected:
            yield f"docs/{path}: duplicate or missing navigation target"
    redirects = config.plugins.get("redirects")
    redirect_maps = (redirects.config.get("redirect_maps") or {}) if redirects is not None else {}
    yield from redirect_errors(redirect_maps, nav.keys(), expected)
    if NAV_TREE.is_file():
        yield from nav_tree_errors(config.nav, NAV_TREE.read_text())
    site_pages = {Path("README.md"), *(Path("docs") / p for p in expected)}
    for file in sorted(site_pages):
        yield from check_page(file)
    yield from readme_kept_line_errors(README.read_text())
    yield from check_same_vm_benchmarks()
    yield from check_verdict_claims()
    yield from check_bench_results_provenance()
    # Apply link checks to the sources behind published includes as well as
    # excluded pages and deploy READMEs, without treating their code as tests. Deploy READMEs
    # also get the neutral-voice rule (extra_page_errors).
    extra =set(Path("docs").rglob("*.md")) | set(Path("deploy").rglob("README.md"))
    for page in site_pages:
        extra.update(Path(item) for item in SNIPPET.findall(page.read_text()))
    for file in sorted(extra - site_pages):
        if file.is_file():
            yield from extra_page_errors(file)
        else:
            yield f"{file}: missing snippet source"
    if Path("docs/assets/metrics/tests.svg").read_text() != render_test_badge():
        yield "tests.svg: regenerate source count with python3 scripts/metric_badges.py"
    yield from check_pg_mirror_flags()
    yield from check_cache_drop_labels()
    yield from check_win_count_claims(site_pages)
    yield from check_artifact_backed_figures()
    yield from check_shard_labels()
    yield from check_tpch_fair_use()
    yield from check_benchmark_page_claims()
    yield from check_rollup_o1_claims()
    chart = Path("deploy/helm/trajectdb/templates/prometheusrule.yaml").read_text()
    slugs = set(re.findall(r'runbook_url: "\{\{ \$runbook \}\}/([\w-]+)/?"', chart))
    if not slugs:
        yield "chart: no alert URLs found"
    for slug in sorted(slugs):
        if f"operations/alerts/{slug}.md" not in nav:
            yield f"chart: missing runbook {slug}"


if __name__ == "__main__":
    errors = list(check())
    for error in errors:
        print(error, file=sys.stderr)
    raise SystemExit(bool(errors))
