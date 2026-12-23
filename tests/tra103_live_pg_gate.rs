//! TRA-103: live-PostgreSQL tests may skip on a developer host, but never silently in CI.
//!
//! Tests that spawn a throwaway PostgreSQL server print a skip line and return when the
//! server binaries are missing. The CI full-suite step installs a PostgreSQL server and sets
//! `TDB_REQUIRE_LIVE_PG=1`, and every skip path must panic when that variable is set. These
//! tests pin both halves, so a new live-PG test without the gate, or a CI edit that drops the
//! variable, fails here instead of turning those tests back into silent passes.

use std::fs;
use std::path::PathBuf;

// Built with `concat!` so this file never matches its own scan.
const GATE_VAR: &str = concat!("TDB_REQUIRE_", "LIVE_PG");
const SKIP_MARK: &str = concat!("SKIP", "PING");
const LIVE_PG_MARKER: &str = concat!("(\"init", "db\")");
const THIS_FILE: &str = "tra103_live_pg_gate.rs";
/// How far above a skip line its per-site gate may sit.
const GATE_LOOKBACK_LINES: usize = 8;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Every `tests/*.rs` file that looks up the PostgreSQL `initdb` binary, as `(name, text)`.
fn live_pg_test_files() -> Vec<(String, String)> {
    let mut paths: Vec<PathBuf> = fs::read_dir(repo_root().join("tests"))
        .expect("read tests/")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("rs"))
        .collect();
    paths.sort();
    let mut out = Vec::new();
    for path in paths {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        if name == THIS_FILE {
            continue;
        }
        let text = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        if text.contains(LIVE_PG_MARKER) {
            out.push((name, text));
        }
    }
    out
}

/// The `tests/e2e_cdc_live_tra*.rs` pattern: `try_spawn` returns `None` from exactly one
/// place, the missing-binaries branch, and that branch panics first when the gate is set.
/// The function must not use `?`, which would add an ungated `None` path.
fn try_spawn_gates_its_only_none(text: &str) -> bool {
    if !text.contains("fn require_live_pg()") || !text.contains(GATE_VAR) {
        return false;
    }
    let Some(start) = text.find("fn try_spawn(") else {
        return false;
    };
    // `try_spawn` is an associated fn indented by four spaces; its closing brace is the
    // first line that is exactly four spaces and `}`.
    let Some(len) = text[start..].find("\n    }\n") else {
        return false;
    };
    let body = &text[start..start + len];
    let (Some(gate), Some(ret)) = (body.find("if require_live_pg() {"), body.find("return None"))
    else {
        return false;
    };
    gate < ret
        && body.matches("return None").count() == 1
        && !body.contains(")?")
        && !body.contains("?;")
}

#[test]
fn every_live_pg_skip_panics_when_the_ci_gate_is_set() {
    let files = live_pg_test_files();
    assert!(
        files.len() >= 10,
        "expected at least 10 live-PG test files under tests/, found {}",
        files.len()
    );
    let mut checked = 0usize;
    let mut ungated = Vec::new();
    for (name, text) in &files {
        let helper_gated = try_spawn_gates_its_only_none(text);
        let lines: Vec<&str> = text.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            if line.trim_start().starts_with("//") || !line.contains(SKIP_MARK) {
                continue;
            }
            checked += 1;
            let window = &lines[idx.saturating_sub(GATE_LOOKBACK_LINES)..idx];
            let site_gated = window.iter().any(|l| l.contains(GATE_VAR))
                && window.iter().any(|l| l.contains("panic!("));
            if helper_gated || site_gated {
                continue;
            }
            ungated.push(format!("tests/{name}:{}", idx + 1));
        }
    }
    assert!(
        checked >= 15,
        "expected at least 15 live-PG skip sites, found {checked}; the scan may be broken"
    );
    assert!(
        ungated.is_empty(),
        "live-PG skip sites that still return ok when {GATE_VAR}=1 is set (add the gate so they \
         panic instead): {ungated:?}"
    );
}

/// The reusable workflow that holds the full-suite step. ci.yml, release.yml and
/// publish-private.yml all call it, so the checks below cover tag and publish runs too.
const GATE_WORKFLOW: &str = ".github/workflows/rust-gate.yml";
const GATE_CALL: &str = "uses: ./.github/workflows/rust-gate.yml";

fn read_repo_file(rel: &str) -> String {
    let path = repo_root().join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

#[test]
fn ci_full_suite_step_sets_live_pg_gate_and_installs_postgres_server() {
    let ci_path = repo_root().join(GATE_WORKFLOW);
    let ci = fs::read_to_string(&ci_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", ci_path.display()));
    let lines: Vec<&str> = ci.lines().collect();
    let run_idx = lines
        .iter()
        .position(|l| {
            let t = l.trim_start();
            t.starts_with("run: cargo nextest run")
                || (t.starts_with("run: cargo test") && t.contains("--all-targets"))
        })
        .expect("rust-gate.yml must run the full Rust test suite");
    let step_start = lines[..run_idx]
        .iter()
        .rposition(|l| l.trim_start().starts_with("- "))
        .expect("the full-suite run line must belong to a workflow step");
    let wanted = format!("{GATE_VAR}: \"1\"");
    assert!(
        lines[step_start..run_idx].iter().any(|l| l.trim() == wanted),
        "the rust-gate.yml step running `{}` must set `{wanted}` in its env so live-PG tests fail \
         instead of skipping",
        lines[run_idx].trim()
    );
    assert!(
        ci.contains("postgresql-17") && ci.contains("PG_BIN_DIR="),
        "rust-gate.yml must install a PostgreSQL server and export PG_BIN_DIR for the live-PG tests"
    );
}

/// Every workflow that gates a merge, a tag or a publish runs the same reusable Rust gate, so a
/// release cannot run a weaker test environment than a pull request.
#[test]
fn ci_release_and_publish_workflows_all_call_the_rust_gate() {
    let gate = read_repo_file(GATE_WORKFLOW);
    let trigger = gate
        .lines()
        .skip_while(|l| l.trim_end() != "on:")
        .nth(1)
        .unwrap_or_default();
    assert_eq!(
        trigger.trim(),
        "workflow_call:",
        "rust-gate.yml must be a reusable workflow triggered only by workflow_call"
    );
    assert!(
        !gate.lines().any(|l| l.starts_with("concurrency:")),
        "rust-gate.yml must not set its own concurrency group; the caller's group applies"
    );
    assert!(
        gate.lines().any(|l| l.trim_start().starts_with("timeout-minutes:")),
        "rust-gate.yml must bound its job with timeout-minutes"
    );
    for step in [
        "run: cargo clippy --locked --all-targets -- -D warnings",
        "run: cargo test --locked --doc",
        "run: cargo build --locked --release",
        "sudo fallocate -l 8G /mnt/tdb-swapfile",
    ] {
        assert!(
            gate.lines().any(|l| l.trim() == step),
            "rust-gate.yml must keep `{step}`"
        );
    }
    assert!(
        gate.lines()
            .any(|l| matches!(l.trim(), "CARGO_BUILD_JOBS: \"2\"" | "CARGO_BUILD_JOBS: \"4\"")),
        "rust-gate.yml must bound parallelism with CARGO_BUILD_JOBS set to \"2\" or \"4\""
    );

    for caller in [
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
        ".github/workflows/publish-private.yml",
    ] {
        let text = read_repo_file(caller);
        assert!(
            text.lines().any(|l| l.trim() == GATE_CALL),
            "{caller} must run the Rust gate with `{GATE_CALL}`"
        );
        assert!(
            !text.lines().any(|l| {
                let t = l.trim_start();
                (t.starts_with("run: cargo nextest run") || t.starts_with("run: cargo test"))
                    && (t.contains("--all-targets") || t.contains("--profile ci"))
            }),
            "{caller} must not keep its own copy of the full-suite step; call rust-gate.yml"
        );
    }

    // The release jobs that publish artifacts wait for the gate.
    let release = read_repo_file(".github/workflows/release.yml");
    for job in ["build-binaries", "build-edge-wasm"] {
        let header = format!("  {job}:");
        let needs = release
            .lines()
            .skip_while(|l| l.trim_end() != header)
            .find(|l| l.trim_start().starts_with("needs:"))
            .unwrap_or_else(|| panic!("release.yml job {job} must list needs"));
        assert!(
            needs.contains("ci-gate") && needs.contains("edge-feature-tests"),
            "release.yml job {job} must need both ci-gate and edge-feature-tests: {}",
            needs.trim()
        );
    }

    // CI runs the same edge-feature library tests as release.yml, and its required check waits
    // for them, so a tag cannot fail on a test that pull requests never ran.
    const EDGE_TESTS: &str = "run: cargo test --locked --lib --no-default-features --features edge";
    assert!(
        release.lines().any(|l| l.trim() == EDGE_TESTS),
        "release.yml edge-feature-tests must run `{EDGE_TESTS}`"
    );
    let ci = read_repo_file(".github/workflows/ci.yml");
    let is_job_header =
        |l: &str| l.starts_with("  ") && !l.starts_with("   ") && l.trim_end().ends_with(':');
    let edge_job: Vec<&str> = ci
        .lines()
        .skip_while(|l| l.trim_end() != "  edge-feature-tests:")
        .skip(1)
        .take_while(|&l| !is_job_header(l))
        .collect();
    assert!(
        edge_job.iter().any(|l| l.trim() == EDGE_TESTS),
        "ci.yml must have an edge-feature-tests job that runs `{EDGE_TESTS}`"
    );
    let required = ci
        .lines()
        .skip_while(|l| l.trim_end() != "  ci-required:")
        .find(|l| l.trim_start().starts_with("needs:"))
        .expect("ci.yml ci-required must list needs");
    assert!(
        required.contains("edge-feature-tests"),
        "ci.yml ci-required must need edge-feature-tests: {}",
        required.trim()
    );

    let publish = read_repo_file(".github/workflows/publish-private.yml");
    for job in ["publish-private-python", "publish-private-npm"] {
        let header = format!("  {job}:");
        let needs = publish
            .lines()
            .skip_while(|l| l.trim_end() != header)
            .find(|l| l.trim_start().starts_with("needs:"))
            .unwrap_or_else(|| panic!("publish-private.yml job {job} must list needs"));
        assert!(
            needs.contains("ci-gate"),
            "publish-private.yml job {job} must need ci-gate: {}",
            needs.trim()
        );
    }
}

/// The full-suite step turns every remaining skip into a failure, keeps pyarrow on the pinned
/// venv, and the JUnit scan runs on its report.
#[test]
fn rust_gate_sets_strict_skip_switches_and_scans_the_junit_report() {
    let gate = read_repo_file(GATE_WORKFLOW);
    let lines: Vec<&str> = gate.lines().collect();
    let run_idx = lines
        .iter()
        .position(|l| l.trim_start().starts_with("run: cargo nextest run"))
        .expect("rust-gate.yml must run the full Rust test suite with cargo nextest");
    assert!(
        lines[run_idx].contains("--profile ci"),
        "the full-suite step must use the nextest ci profile, which writes the JUnit report: {}",
        lines[run_idx].trim()
    );
    let step_start = lines[..run_idx]
        .iter()
        .rposition(|l| l.trim_start().starts_with("- "))
        .expect("the full-suite run line must belong to a workflow step");
    let env = &lines[step_start..run_idx];
    for wanted in [
        "TDB_STRICT_SKIPS: \"1\"",
        "TRA23_REQUIRE_PYARROW: \"1\"",
        "TDB_REQUIRE_DUCKDB: \"1\"",
    ] {
        assert!(
            env.iter().any(|l| l.trim() == wanted),
            "the full-suite step must set `{wanted}`"
        );
    }
    assert!(
        env.iter().any(|l| {
            let t = l.trim();
            t.starts_with("TRA23_PYTHON:") && t.ends_with("/tdb-test-venv/bin/python3")
        }),
        "the full-suite step must point TRA23_PYTHON at the pinned venv's python3"
    );
    // The documentation test runs the TypeScript and Go interface examples, and under
    // TDB_STRICT_SKIPS fails without Node.js 22.6+ and Go, so both are set up before the suite.
    for (action, version) in [
        ("uses: actions/setup-node@", "node-version: \"22\""),
        ("uses: actions/setup-go@", "go-version: \"1.24\""),
    ] {
        let idx = lines
            .iter()
            .position(|l| l.trim_start().trim_start_matches("- ").starts_with(action))
            .unwrap_or_else(|| panic!("rust-gate.yml must run `{action}` before the full suite"));
        assert!(
            idx < step_start,
            "rust-gate.yml must run `{action}` before the full suite"
        );
        assert!(
            lines[idx + 1..step_start.min(idx + 4)]
                .iter()
                .any(|l| l.trim() == version),
            "rust-gate.yml `{action}` must set `{version}`"
        );
    }
    let scan_idx = lines
        .iter()
        .position(|l| {
            l.contains("scripts/ci/check_no_silent_skips.py")
                && l.contains("target/nextest/ci/junit.xml")
        })
        .expect("rust-gate.yml must run scripts/ci/check_no_silent_skips.py on the JUnit report");
    assert!(scan_idx > run_idx, "the JUnit scan must run after the full suite");
    assert!(
        lines.iter().any(|l| {
            l.contains("scripts/ci/check_no_silent_skips.py")
                && l.contains("shard-junits/*/junit.xml")
                && l.contains("--min-testcases 6000")
        }),
        "rust-gate.yml must aggregate and verify all shard JUnit reports with --min-testcases 6000"
    );

    // Every `[[test]]` binary declared in Cargo.toml plus `--lib`, `--bins`, and `--examples`
    // must be covered by `test-shards` so sharding can never silently drop a target.
    let cargo_toml = read_repo_file("Cargo.toml");
    let cargo_lines: Vec<&str> = cargo_toml.lines().collect();
    let mut test_bins: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < cargo_lines.len() {
        if cargo_lines[i].trim() == "[[test]]" {
            let mut j = i + 1;
            while j < cargo_lines.len() && !cargo_lines[j].trim_start().starts_with('[') {
                if let Some(rest) = cargo_lines[j].trim().strip_prefix("name")
                    && let Some(val) = rest.trim_start().strip_prefix('=')
                {
                    let name = val.trim().trim_matches('"').to_string();
                    if !name.is_empty() {
                        test_bins.push(name);
                    }
                    break;
                }
                j += 1;
            }
            i = j;
        } else {
            i += 1;
        }
    }
    assert!(
        test_bins.len() >= 10,
        "expected at least 10 [[test]] targets in Cargo.toml, found {}",
        test_bins.len()
    );
    let is_job_header =
        |l: &str| l.starts_with("  ") && !l.starts_with("   ") && l.trim_end().ends_with(':');
    let shard_job: Vec<&str> = lines
        .iter()
        .copied()
        .skip_while(|l| l.trim_end() != "  test-shards:")
        .skip(1)
        .take_while(|l| !is_job_header(l))
        .collect();
    let shard_args: String = shard_job
        .iter()
        .filter_map(|l| l.trim().strip_prefix("args:"))
        .collect::<Vec<_>>()
        .join(" ");
    let tokens: Vec<&str> = shard_args.split_whitespace().collect();
    for required_flag in ["--lib", "--bins", "--examples"] {
        assert!(
            tokens.contains(&required_flag),
            "rust-gate.yml test-shards must cover `{required_flag}`: {shard_args}"
        );
    }
    let covered_tests: std::collections::BTreeSet<&str> = tokens
        .windows(2)
        .filter_map(|w| (w[0] == "--test").then_some(w[1]))
        .collect();
    let missing_tests: Vec<String> = test_bins
        .into_iter()
        .filter(|name| !covered_tests.contains(name.as_str()))
        .collect();
    assert!(
        missing_tests.is_empty(),
        "rust-gate.yml test-shards is missing Cargo.toml [[test]] target(s): {missing_tests:?}"
    );

    let nextest = read_repo_file(".config/nextest.toml");
    assert!(
        nextest.contains("[profile.ci.junit]")
            && nextest.contains("path = \"junit.xml\"")
            && nextest.contains("store-success-output = true"),
        ".config/nextest.toml must give the ci profile a JUnit report that keeps the output of \
         passing tests"
    );

    let req = read_repo_file("tests/python/requirements-ci.txt");
    assert!(
        req.lines().any(|l| l.trim().starts_with("pyarrow==")),
        "tests/python/requirements-ci.txt must pin pyarrow for the Flight SQL transaction test"
    );
}

/// The real-DuckDB parity tests in `examples/clickbench_100m.rs` return early when `python3`
/// cannot import duckdb, unless `TDB_REQUIRE_DUCKDB=1` is set. CI must install the pinned DuckDB
/// into a venv that goes first on PATH before the full suite, and set the variable on that step.
#[test]
fn ci_full_suite_step_requires_real_duckdb_from_the_pinned_venv() {
    let root = repo_root();
    let ci_path = root.join(GATE_WORKFLOW);
    let ci = fs::read_to_string(&ci_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", ci_path.display()));
    let lines: Vec<&str> = ci.lines().collect();
    let run_idx = lines
        .iter()
        .position(|l| l.trim_start().starts_with("run: cargo nextest run"))
        .expect("rust-gate.yml must run the full Rust test suite with cargo nextest");
    let step_start = lines[..run_idx]
        .iter()
        .rposition(|l| l.trim_start().starts_with("- "))
        .expect("the full-suite run line must belong to a workflow step");
    let wanted = "TDB_REQUIRE_DUCKDB: \"1\"";
    assert!(
        lines[step_start..run_idx].iter().any(|l| l.trim() == wanted),
        "the rust-gate.yml step running `{}` must set `{wanted}` so the real-DuckDB tests fail \
         instead of returning early",
        lines[run_idx].trim()
    );

    let install_idx = lines
        .iter()
        .position(|l| l.contains("pip install") && l.contains("-r tests/python/requirements-ci.txt"))
        .expect("rust-gate.yml must pip-install tests/python/requirements-ci.txt");
    assert!(
        lines[install_idx].contains("tdb-test-venv/bin/python"),
        "install tests/python/requirements-ci.txt with the venv's python, never the runner's \
         system Python: {}",
        lines[install_idx].trim()
    );
    let path_idx = lines
        .iter()
        .position(|l| l.contains("tdb-test-venv/bin") && l.contains("GITHUB_PATH"))
        .expect("rust-gate.yml must put the test venv's bin directory on PATH");
    assert!(
        install_idx < step_start && path_idx < step_start,
        "the pinned venv must be installed and put on PATH before the full-suite step"
    );

    let req_path = root.join("tests/python/requirements-ci.txt");
    let req = fs::read_to_string(&req_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", req_path.display()));
    let pins: Vec<&str> = req
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("--"))
        .collect();
    assert!(
        pins.iter().any(|l| l.split_whitespace().next() == Some("duckdb==2.0.1")),
        "tests/python/requirements-ci.txt must pin duckdb==2.0.1, the version the committed \
         benchmark artifacts record"
    );
    let unpinned: Vec<&&str> = pins.iter().filter(|l| !l.contains("==")).collect();
    assert!(
        unpinned.is_empty(),
        "tests/python/requirements-ci.txt must pin exact versions: {unpinned:?}"
    );

    // Hash-pinned install: pip must refuse any file whose sha256 the requirements file does not
    // list, and must never fall back to building from source.
    for flag in ["--require-hashes", "--only-binary=:all:"] {
        assert!(
            lines[install_idx].contains(flag),
            "install tests/python/requirements-ci.txt with {flag}: {}",
            lines[install_idx].trim()
        );
    }

    // Join backslash continuations so each pin and its --hash options form one entry.
    let mut entries: Vec<String> = Vec::new();
    let mut current = String::new();
    for line in req.lines() {
        let t = line.trim();
        if current.is_empty() && (t.is_empty() || t.starts_with('#')) {
            continue;
        }
        let (body, continues) = match t.strip_suffix('\\') {
            Some(body) => (body.trim_end(), true),
            None => (t, false),
        };
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(body);
        if !continues {
            entries.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        entries.push(current);
    }
    let requirements: Vec<&String> = entries.iter().filter(|e| !e.starts_with("--")).collect();
    assert!(
        requirements.len() >= 3,
        "tests/python/requirements-ci.txt must pin duckdb, pyarrow and PyYAML: {requirements:?}"
    );
    for entry in &requirements {
        let names: Vec<&str> = entry
            .split_whitespace()
            .filter(|tok| !tok.starts_with("--"))
            .collect();
        assert_eq!(
            names.len(),
            1,
            "each entry in tests/python/requirements-ci.txt must be one `name==version` pin \
             followed by its --hash options: {entry}"
        );
        let hashes: Vec<&str> = entry
            .split_whitespace()
            .filter_map(|tok| tok.strip_prefix("--hash=sha256:"))
            .collect();
        assert!(
            !hashes.is_empty(),
            "every pin in tests/python/requirements-ci.txt needs a `--hash=sha256:` entry: {entry}"
        );
        for hash in hashes {
            assert!(
                hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                "malformed sha256 `{hash}` in tests/python/requirements-ci.txt: {entry}"
            );
        }
    }
}

/// The Flight SQL snapshot client runs on the hash-pinned venv: protobuf is pinned next to
/// pyarrow, the full-suite step points `TRAJECTDB_TEST_PYTHON` at the venv's python3, the test
/// prefers that interpreter over uv, and no gate step resolves protobuf through an unpinned uv
/// environment.
#[test]
fn flight_snapshot_client_uses_the_pinned_venv_for_pyarrow_and_protobuf() {
    let req = read_repo_file("tests/python/requirements-ci.txt");
    let pinned: Vec<&str> = req
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("--"))
        .filter_map(|l| l.split_whitespace().next())
        .filter_map(|pin| pin.split_once("==").map(|(name, _)| name))
        .collect();
    for name in ["duckdb", "protobuf", "pyarrow", "PyYAML"] {
        assert!(
            pinned.contains(&name),
            "tests/python/requirements-ci.txt must pin {name}: {pinned:?}"
        );
    }

    let gate = read_repo_file(GATE_WORKFLOW);
    let lines: Vec<&str> = gate.lines().collect();
    let run_idx = lines
        .iter()
        .position(|l| l.trim_start().starts_with("run: cargo nextest run"))
        .expect("rust-gate.yml must run the full Rust test suite with cargo nextest");
    let step_start = lines[..run_idx]
        .iter()
        .rposition(|l| l.trim_start().starts_with("- "))
        .expect("the full-suite run line must belong to a workflow step");
    assert!(
        lines[step_start..run_idx].iter().any(|l| {
            let t = l.trim();
            t.starts_with("TRAJECTDB_TEST_PYTHON:") && t.ends_with("/tdb-test-venv/bin/python3")
        }),
        "the full-suite step must point TRAJECTDB_TEST_PYTHON at the pinned venv's python3"
    );
    let unpinned_uv: Vec<&str> = lines
        .iter()
        .map(|l| l.trim())
        .filter(|l| l.contains("uv run") && l.contains("--with protobuf"))
        .collect();
    assert!(
        unpinned_uv.is_empty(),
        "rust-gate.yml must take protobuf from the pinned venv, not an unpinned uv environment: \
         {unpinned_uv:?}"
    );

    let source = read_repo_file("tests/e2e_tra269_flight_snapshots.rs");
    let env_read = source
        .find("env::var(\"TRAJECTDB_TEST_PYTHON\")")
        .expect("tests/e2e_tra269_flight_snapshots.rs must read TRAJECTDB_TEST_PYTHON");
    if let Some(uv_probe) = source.find("Command::new(\"uv\")") {
        assert!(
            env_read < uv_probe,
            "tests/e2e_tra269_flight_snapshots.rs must use TRAJECTDB_TEST_PYTHON before its uv \
             fallback"
        );
    }
}
