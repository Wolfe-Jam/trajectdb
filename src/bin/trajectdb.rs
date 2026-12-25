//! TrajectDB Production CLI — Storage Node (`serve`), Stateless Cold Reader (`reader`),
//! Distributed Coordinator (`coordinator`), Raft Control Plane (`raft`),
//! Stateless S3 Compactor (`compactor`), Deferred S3 GC (`gc`), Native Probes (`healthcheck`, `flush`),
//! Interactive SQL/ATQL Shell, Demo & Benchmarks.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::coordinator::{
    parse_api_keys_file_for_coordinator, parse_shard_spec, spawn_coordinator_with_config,
    CoordinatorConfig, ReadRoutingPolicy,
};
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftNodeConfig, ShardLeaderRouter, ShardReplicaEndpoint,
};
use trajectdb::cluster::raft_net::{NetworkedRaftNode, RaftNetConfig};
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::base64::hex_encode;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::aead::KeyRing;
use trajectdb::crypto::proofs::HybridPqVerifyingKey;
use trajectdb::crypto::tls::{MaybeTlsStream, TlsClientConfig, TlsServerConfig};
use trajectdb::engine::{AuthenticatedPrincipal, HttpAuthFailure};
use trajectdb::memory::{MemoryEdge, MemoryRecord, MemoryTier};
use trajectdb::model::eval::{EvalScore, Experiment, ScoreSource};
use trajectdb::model::ids::{now_unix_nanos, Hash256, SpanId, TraceId};
use trajectdb::model::rl::{PolicyGeneration, RlSignal};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::query::executor::QueryResult;
use trajectdb::robotics::{PlanGraph, PlanStep, SensorFrame};
use trajectdb::security::compliance::{verify_compliance_bundle_strict, ComplianceEvidenceBundle};
use trajectdb::security::{
    AwsKmsProvider, GcpKmsProvider, JwkKey, KmsProvider, LocalKmsProvider, OidcConfig,
    OidcVerifier, VaultTransitKmsProvider,
};
use trajectdb::server::clickhouse_tcp::{
    spawn_clickhouse_tcp_server_with_config, spawn_clickhouse_tcp_server_with_handler, ChType,
    ClickHouseTcpConfig, ClickHouseTcpHandler,
};
use trajectdb::server::http::{
    reader_replica, spawn_reader_with_config,
    spawn_server_with_config, EarlyHealthProbeHandle, HttpServerConfig, ReaderGroup, ReaderGroups,
};
use trajectdb::server::pgwire::{spawn_pgwire_server_with_config, PgAuthMode, PgWireConfig};
use trajectdb::storage::bulk_convert::{
    bulk_convert, discover_export_files, publish_existing_shards, BulkConvertConfig,
    CompanionTableInput,
};
use trajectdb::storage::compactor::{ManifestCatalog, StatelessCompactor};
use trajectdb::storage::external_lake::ExternalAccessPolicy;
use trajectdb::storage::gcs_store::{
    parse_gcs_uri, GcsAuthSource, GcsHttpConfig, GcsHttpObjectStore,
};
use trajectdb::storage::object_store::{
    LocalFsObjectStore, ObjectStore, S3CredentialSource, S3HttpConfig, S3HttpObjectStore,
};
use trajectdb::storage::stateless_ingest::{StatelessDurability, StatelessS3Config};
use trajectdb::storage::wal::SyncMode;
use trajectdb::{DbConfig, DbError, Result, TrajectDb};

// ── POSIX SIGTERM / SIGINT Graceful Shutdown Signal Handler (Zero External Crates) ───────────────

static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_posix_signal(_sig: i32) {
    SIGNAL_STOP.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
unsafe extern "C" {
    fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
}

fn install_signal_handlers() {
    SIGNAL_STOP.store(false, Ordering::SeqCst);
    #[cfg(unix)]
    unsafe {
        // SIGINT = 2, SIGTERM = 15 on POSIX (Linux & macOS)
        signal(2, handle_posix_signal);
        signal(15, handle_posix_signal);
    }
}

/// Commands that run network listeners and so raise the soft open-file limit at startup.
const SERVER_COMMANDS: [&str; 4] = ["serve", "reader", "coordinator", "quickstart"];

/// Raise the soft open-file limit to `min(hard limit, 65536)` before a server command starts its
/// listeners, which size their connection limits from it. The program owns this process-wide
/// limit, so it is raised here and never inside the library. Returns the soft limit for a server
/// command, `None` for any other command.
fn raise_open_file_limit_for_server_command(command: &str) -> Option<usize> {
    SERVER_COMMANDS
        .contains(&command)
        .then(trajectdb::server::http::raise_open_file_limit)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        return;
    }
    if let Some(usage) = generic_command_help(&args[1], &args[2..]) {
        let _ = writeln_stdout_pipe_safe(&usage);
        return;
    }
    raise_open_file_limit_for_server_command(&args[1]);

    let res = match args[1].as_str() {
        "-V" | "--version" | "version" => {
            println!("trajectdb {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "serve" => cmd_serve(&args[2..]),
        "reader" => cmd_reader(&args[2..]),
        "coordinator" => cmd_coordinator(&args[2..]),
        "raft" => cmd_raft(&args[2..]),
        "compactor" => cmd_compactor(&args[2..]),
        "pg-mirror" | "pg_mirror" => cmd_pg_mirror(&args[2..]),
        "gc" => cmd_gc(&args[2..]),
        "healthcheck" => cmd_healthcheck(&args[2..]),
        "flush" => cmd_flush(&args[2..]),
        "migrate" => cmd_migrate(&args[2..]),
        "backup" => cmd_backup(&args[2..]),
        "restore" => cmd_restore(&args[2..]),
        "verify-backup" => cmd_verify_backup(&args[2..]),
        "audit-upgrade" => cmd_audit_upgrade(&args[2..]),
        "verify-compliance" | "verify_compliance" => cmd_verify_compliance(&args[2..]),
        "doctor" => cmd_doctor(&args[2..]),
        "check-table" => cmd_check_table(&args[2..]),
        "roles" => cmd_roles(&args[2..]),
        "shell" | "repl" => cmd_shell(&args[2..]),
        "query" => cmd_query(&args[2..]),
        "ingest" => cmd_ingest(&args[2..]),
        "bulk-convert" | "bulk_convert" => cmd_bulk_convert(&args[2..]),
        "demo" => cmd_demo(&args[2..]),
        "quickstart" => cmd_quickstart(&args[2..]),
        "bench" => cmd_bench(&args[2..]),
        "stats" => cmd_stats(&args[2..]),
        "compact" => cmd_compact(&args[2..]),
        "rebuild-fst" | "rebuild_fst" => cmd_rebuild_fst(&args[2..]),
        "pack" => cmd_pack(&args[2..]),
        "unpack" => cmd_unpack(&args[2..]),
        "embedded-recover" => cmd_embedded_recover(&args[2..]),
        #[cfg(unix)]
        "embedded-open" | "embedded-pack" | "embedded-retire" => cmd_embedded_bundle(&args[1..]),
        "embedded-session" => cmd_embedded_session(&args[2..]),
        "scrub" | "verify" => cmd_scrub(&args[2..]),
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        other => {
            eprintln!("Unknown command: {other}");
            print_usage();
            std::process::exit(1);
        }
    };

    if let Err(e) = res {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

fn print_usage() {
    let _ = writeln_stdout_pipe_safe(&usage_text());
}

/// Commands whose own parsers have no `-h`/`--help` handling, mapped to their `usage_text` entry.
const GENERIC_HELP_COMMANDS: &[(&str, &str)] = &[
    ("raft", "raft"),
    ("compactor", "compactor"),
    ("gc", "gc"),
    ("healthcheck", "healthcheck"),
    ("flush", "flush"),
    ("ingest", "ingest"),
    ("quickstart", "quickstart"),
    ("stats", "stats"),
    ("pack", "pack"),
    ("unpack", "unpack"),
    ("embedded-recover", "embedded-recover"),
    ("scrub", "scrub"),
    ("verify", "scrub"),
];

/// Usage for `trajectdb <command> -h|--help` on commands without their own help handling, so the
/// request never reaches a parser that would reject it or start a daemon, probe or write.
fn generic_command_help(command: &str, rest: &[String]) -> Option<String> {
    let (_, entry) = GENERIC_HELP_COMMANDS.iter().find(|(name, _)| *name == command)?;
    if !rest.iter().any(|a| a == "-h" || a == "--help") {
        return None;
    }
    command_usage(entry)
}

/// The `usage_text` block for `command`: its `trajectdb <command>` line plus continuation lines.
fn command_usage(command: &str) -> Option<String> {
    let text = usage_text();
    let mut block: Vec<String> = Vec::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        let starts_entry = words.next() == Some("trajectdb");
        if !block.is_empty() {
            if starts_entry {
                break;
            }
            block.push(format!("    {line}"));
        } else if starts_entry && words.next() == Some(command) {
            block.push(format!("  {line}"));
        }
    }
    if block.is_empty() {
        return None;
    }
    Some(format!("USAGE:\n{}", block.join("\n")))
}

fn usage_text() -> String {
    format!(
        "TrajectDB v{} — Specialized Petabyte-Scale AI Agent Telemetry, Voice, Robotics & RL Database\n\n\
         USAGE:\n\
           trajectdb --version\n\
           trajectdb serve       [--data DIR] [--node-id ID] [--bind ADDR] [--health-bind ADDR]\n\
                                 [--pg-bind ADDR] [--pg-max-conns N] [--workers N] [--http-max-queue N] [--http-max-connections N] [--http-max-pending-per-ip N]\n\
                                 [--tls-cert PEM --tls-key PEM [--tls-client-ca PEM]]\n\
                                 [--api-keys-file PATH] [--kms-key-file PATH | --kms-key-env VAR]\n\
                                 [--kms-provider local|vault|aws|gcp --kms-key-id ID [--kms-endpoint URL]]\n\
                                 [--oidc-issuer URL --oidc-audience AUD [--oidc-jwks-file PATH | --oidc-jwks-uri URL]]\n\
                                 [--audit-log-path PATH] [--audit-on-failure fail-operation|continue|shutdown] [--copy-allowed-dir DIR] [--dictionary-allowed-file-dirs DIRS]\n\
                                 [--object-store URI | --object-store-dir DIR] [--object-store-primary] [--object-store-prefix P]\n\
                                 [--stateless-s3 [--stateless-s3-durability sync|async] [--stateless-s3-snapshot-every N] [--gc-grace-secs N]]\n\
                                 [--clickhouse-tcp-port PORT] [--wal-fsync-every N]\n\
                                 [--multi-raft-shard-id N --multi-raft-node-id N --multi-raft-bind ADDR --multi-raft-peers SPEC]\n\
                                 [--s3-endpoint URL] [--s3-bucket B] [--s3-region R] [--s3-ca-cert PEM]\n\
                                 [--block-cache-mb N] [--max-query-ms N] [--max-query-memory-mb N]\n\
                                 [--region-id REGION] [--wan-bind ADDR] [--wan-peers REGION=ADDR,...] [--wan-hmac-secret-file PATH] [--wan-tls-client-ca PEM] [--wan-allowed-peers SPEC] [--run-crypto-post]\n\
                                 [--rate-limit-rps N] [--drain-secs N] [--pii-redact] [--allow-insecure-bind]\n\
           trajectdb reader      --object-store URI [--object-store-prefix P] [--bind ADDR] [--health-bind ADDR]\n\
                                 [--nvme-cache-dir DIR] [--nvme-cache-mb N | --nvme-cache-max-mb N | --nvme-cache-gb N] [--block-cache-mb N]\n\
                                 [--manifest-poll-ms N | --sync-interval-secs N] [--workers N] [--http-max-queue N] [--http-max-connections N] [--http-max-pending-per-ip N]\n\
                                 [--clickhouse-tcp-port PORT] [--pg-bind ADDR] [--pg-max-conns N]\n\
                                 [--tls-cert PEM --tls-key PEM [--tls-client-ca PEM]]\n\
                                 [--api-keys-file PATH] [--kms-key-file PATH | --kms-key-env VAR]\n\
                                 [--oidc-issuer URL --oidc-audience AUD [--oidc-jwks-file PATH | --oidc-jwks-uri URL]]\n\
                                 [--cors-allowed-origins CSV] [--allowed-hosts CSV]\n\
                                 [--drain-secs N] [--allow-insecure-bind]\n\
           trajectdb coordinator [--bind ADDR] [--health-bind ADDR] [--shards SPEC] [--multi-raft-shards SPEC] [--workers N]\n\
                                 [--reader-endpoints SPEC] [--readers-headless-dns HOST:PORT]\n\
                                 [--read-routing-policy writers|prefer-readers|readers-only]\n\
                                 [--reader-max-staleness-ms N]\n\
                                [--coord-query-cache|--no-coord-query-cache]\n\
                                [--coordinator-replicas N]\n\
                                 [--broadcast-dimension-tables CSV] [--clickhouse-tcp-port PORT] [--pg-bind ADDR]\n\
                                 [--tls-cert PEM --tls-key PEM [--tls-client-ca PEM]]\n\
                                 [--shard-ca PEM [--shard-client-cert PEM --shard-client-key PEM]]\n\
                                 [--api-keys-file PATH] [--kms-key-file PATH | --kms-key-env VAR]\n\
                                 [--oidc-issuer URL --oidc-audience AUD [--oidc-jwks-file PATH | --oidc-jwks-uri URL]]\n\
                                 [--raft-id N --raft-bind ADDR --raft-peers SPEC --raft-dir DIR]\n\
                                 [--coordinator-memory-limit-mb N] [--broadcast-join-threshold-mb N]\n\
                                 [--drain-secs N] [--allow-insecure-bind]\n\
           trajectdb raft        --id N --bind ADDR --peers SPEC --data DIR [--health-bind ADDR]\n\
                                 [--tls-cert PEM --tls-key PEM [--tls-client-ca PEM]]\n\
                                 [--peer-ca PEM [--peer-client-cert PEM --peer-client-key PEM]]\n\
           trajectdb compactor   --object-store URI [--worker-id ID] [--object-store-prefix P]\n\
                                 [--scratch-dir DIR] [--kms-key-file PATH | --kms-key-env VAR]\n\
                                 [--interval-secs N] [--gc-grace-secs N] [--keep-manifests N]\n\
                                 [--max-segments N] [--max-rows N] [--health-bind ADDR] [--once]\n\
           trajectdb pg-mirror   [--pg-dsn URI | --pg-host H --pg-port P --pg-db DB --pg-user U]\n\
                                 --slot NAME --publication NAME [--tables CSV]\n\
                                 [--target-url URL | --data DIR] [--compat-columns peerdb|native]\n\
                                 [--checkpoint PATH] [--metrics-bind ADDR] [--verify-parity]\n\
           trajectdb gc          --object-store URI [--object-store-prefix P] [--kms-key-file PATH] [--gc-grace-secs N] [--keep-manifests N] [--finalize-stateless-manifest]\n\
           trajectdb healthcheck --url URL [--ca-cert PEM] [--client-cert PEM --client-key PEM] [--timeout-secs N]\n\
           trajectdb flush       --url URL [--ca-cert PEM] [--client-cert PEM --client-key PEM] [--api-key-file PATH] [--timeout-secs N]\n\
           trajectdb migrate     <plan|up|status|validate> --dir DIR [--url URL | --data-dir DIR] [--api-key KEY]\n\
           trajectdb backup      (--data-dir SRC --out LOCAL_DST | --url URL --out NAME --api-key-file PATH)\n\
           trajectdb restore     --backup SRC --data-dir DST\n\
           trajectdb verify-backup --backup DIR\n\
           trajectdb audit-upgrade --legacy FILE --output FILE --expected-count N --expected-head HASH\n\
           trajectdb verify-compliance (--bundle FILE [--url URL] | --url URL) [--public-key FILE|JSON]\n\
                                 [--api-key KEY] [--fetch-attestation-key] [--json]\n\
           trajectdb doctor      [--url URL | --data-dir DIR] [--api-key KEY] [--json]\n\
           trajectdb shell       [--url URL | --data-dir DIR] [--api-key KEY]\n\
                                 Interactive SQL + ATQL REPL (supports \\dt, \\d <table>, \\q)\n\
           trajectdb query       [--url URL | --data-dir DIR] [--api-key KEY] [--format table|json|tsv|csv]\n\
                                 [\"<SQL>\" | -f FILE]\n\
           trajectdb compact     [--url URL | --data-dir DIR] [--table NAME] [--api-key KEY]\n\
           trajectdb rebuild-fst --data DIR [--workers N] [--kms-key-file PATH | --kms-key-env VAR] [--json]\n\
           trajectdb check-table [--url URL | --data-dir DIR] --table NAME [--api-key KEY]\n\
           trajectdb roles       check --data DIR [--api-keys-file PATH] [--kms-key-file PATH | --kms-key-env VAR]\n\
                                 Preview the startup role changes of a key list on a stopped data directory\n\
           trajectdb ingest      [--data DIR] --file F   Ingest JSONL spans or OTLP JSON file\n\
           trajectdb bulk-convert [--input-dir DIR | --spans FILE ...] [--companion TBL=FILE ...]\n\
                                 [--shards N] [--cutoff-ts ISO8601|UNIX_NS]\n\
                                 [--out-dir DIR] [--gcs-out gs://bucket/prefix | --object-store URI]\n\
                                 [--workers N] [--compression-profile fast|balanced|max_ratio]\n\
                                 [--report-out FILE] [--no-embeddings] [--no-verify]\n\
           trajectdb demo        [--data DIR] [--allow-existing]  Seed multi-agent demo data\n\
           trajectdb quickstart  [--data DIR] [--bind ADDR] [--pg-bind ADDR] [--cors-allowed-origins CSV] [--allowed-hosts CSV] [--no-seed]\n\
                                 [--lake-local-root DIR] [--lake-mount BUCKET[=URI]]\n\
                                 1-command local demo server + Web UI (/ui) + PGwire + sample AI data\n\
           trajectdb bench       [--traces N] [--turns M] Run storage, 2000-attr & query benchmarks\n\
           trajectdb stats       [--data DIR]            Print storage, Merkle-DAG & index stats\n\
           trajectdb pack        <SRC_DATA_DIR> <OUT_FILE.tdb>  Archive a stopped directory into a .tdb file\n\
           trajectdb unpack      <IN_FILE.tdb> <DST_DATA_DIR>   Expand a .tdb file into a separate directory\n\
           trajectdb embedded-recover <FILE.tdb> (--inspect | --adopt DIR | --discard DIR)\n\
                                 Inspect, adopt after verification, or set aside a workspace an open refuses\n\
           trajectdb scrub       [--data DIR]            Deep CRC32C + BLAKE3 bit-rot integrity scrub",
        env!("CARGO_PKG_VERSION")
    )
}

// ── Strict CLI Argument Parser (Rejects Unknown Flags + Supports TRAJECTDB_* Env Vars) ───────────

struct ParsedArgs {
    values: HashMap<String, String>,
    multi_values: HashMap<String, Vec<String>>,
    bools: HashSet<String>,
    positionals: Vec<String>,
}

impl ParsedArgs {
    fn parse(args: &[String], value_flags: &[&str], bool_flags: &[&str]) -> Result<Self> {
        let vset: HashSet<&str> = value_flags.iter().copied().collect();
        let bset: HashSet<&str> = bool_flags.iter().copied().collect();
        let mut values = HashMap::new();
        let mut multi_values: HashMap<String, Vec<String>> = HashMap::new();
        let mut bools = HashSet::new();
        let mut positionals = Vec::new();

        let mut i = 0usize;
        while i < args.len() {
            let tok = &args[i];
            if tok == "--" {
                positionals.extend(args[i + 1..].iter().cloned());
                break;
            }
            if tok.starts_with("--") {
                if let Some((k, v)) = tok.split_once('=') {
                    if vset.contains(k) {
                        values.insert(k.to_string(), v.to_string());
                        multi_values
                            .entry(k.to_string())
                            .or_default()
                            .push(v.to_string());
                        i += 1;
                        continue;
                    }
                    if bset.contains(k) {
                        if matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes") {
                            bools.insert(k.to_string());
                        }
                        i += 1;
                        continue;
                    }
                    return Err(DbError::InvalidArgument(format!("unknown flag: {k}")));
                }
                if vset.contains(tok.as_str()) {
                    if i + 1 >= args.len() {
                        return Err(DbError::InvalidArgument(format!(
                            "flag {tok} requires a value"
                        )));
                    }
                    values.insert(tok.clone(), args[i + 1].clone());
                    multi_values
                        .entry(tok.clone())
                        .or_default()
                        .push(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                if bset.contains(tok.as_str()) {
                    bools.insert(tok.clone());
                    i += 1;
                    continue;
                }
                return Err(DbError::InvalidArgument(format!("unknown flag: {tok}")));
            } else if tok.starts_with('-') && tok.len() > 1 {
                if vset.contains(tok.as_str()) {
                    if i + 1 >= args.len() {
                        return Err(DbError::InvalidArgument(format!(
                            "flag {tok} requires a value"
                        )));
                    }
                    values.insert(tok.clone(), args[i + 1].clone());
                    multi_values
                        .entry(tok.clone())
                        .or_default()
                        .push(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                if bset.contains(tok.as_str()) {
                    bools.insert(tok.clone());
                    i += 1;
                    continue;
                }
                return Err(DbError::InvalidArgument(format!("unknown flag: {tok}")));
            } else {
                positionals.push(tok.clone());
                i += 1;
            }
        }
        Ok(Self {
            values,
            multi_values,
            bools,
            positionals,
        })
    }

    fn val(&self, flag: &str) -> Option<String> {
        self.values.get(flag).cloned()
    }

    fn vals(&self, flag: &str) -> Vec<String> {
        self.multi_values.get(flag).cloned().unwrap_or_default()
    }

    fn val_or_env(&self, flag: &str, env_var: &str) -> Option<String> {
        self.values
            .get(flag)
            .cloned()
            .or_else(|| env::var(env_var).ok().filter(|s| !s.trim().is_empty()))
    }

    fn bool_or_env(&self, flag: &str, env_var: &str) -> bool {
        if self.bools.contains(flag) {
            return true;
        }
        env::var(env_var)
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    }
}

fn parse_cors_allow_origins(parsed: &ParsedArgs) -> Result<Vec<String>> {
    let mut raw_entries = parsed.vals("--cors-allow-origin");
    raw_entries.extend(parsed.vals("--cors-allow-origins"));
    if raw_entries.is_empty() {
        for env_key in ["TRAJECTDB_CORS_ALLOW_ORIGINS", "TRAJECTDB_CORS_ALLOW_ORIGIN"] {
            if let Ok(val) = env::var(env_key)
                && !val.trim().is_empty()
            {
                raw_entries.push(val);
            }
        }
    }
    let mut validated = Vec::new();
    for raw in raw_entries {
        for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let clean = trajectdb::server::http::validate_explicit_cors_origin(part)
                .map_err(DbError::InvalidArgument)?;
            if !validated.contains(&clean) {
                validated.push(clean);
            }
        }
    }
    Ok(validated)
}

fn parse_dictionary_allowed_file_dirs(parsed: &ParsedArgs) -> Result<Vec<PathBuf>> {
    let mut raw_entries = parsed.vals("--dictionary-allowed-file-dirs");
    if raw_entries.is_empty()
        && let Ok(val) = env::var("TRAJECTDB_DICTIONARY_ALLOWED_FILE_DIRS")
        && !val.trim().is_empty()
    {
        raw_entries.push(val);
    }
    let mut dirs = Vec::new();
    for raw in raw_entries {
        for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let p = PathBuf::from(part);
            if !p.is_dir() {
                return Err(DbError::InvalidArgument(format!(
                    "--dictionary-allowed-file-dirs requires an existing directory, got '{part}'"
                )));
            }
            let canon = fs::canonicalize(&p).unwrap_or(p);
            if !dirs.contains(&canon) {
                dirs.push(canon);
            }
        }
    }
    Ok(dirs)
}

/// Only the process that reads the data may grant access. Do not inherit
/// cold-store credentials or settings as authorization to query external data.
/// The S3 and GCS CA files are the one shared input: they only choose which HTTPS
/// endpoints a mount trusts and grant no access.
fn lake_policy(parsed: &ParsedArgs) -> Result<ExternalAccessPolicy> {
    fn settings(flags: Vec<String>, var: &str) -> Vec<String> {
        if !flags.is_empty() {
            return flags;
        }
        env::var(var)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(|v| v.split(',').map(|s| s.trim().to_owned()).collect())
            .unwrap_or_default()
    }
    let mut policy = ExternalAccessPolicy::fail_closed();
    for root in settings(parsed.vals("--lake-local-root"), "TRAJECTDB_LAKE_LOCAL_ROOTS") {
        if root.is_empty() || !Path::new(&root).is_dir() {
            return Err(DbError::InvalidArgument(format!(
                "--lake-local-root requires an existing directory, got '{root}'"
            )));
        }
        policy = policy.allow_local_root(fs::canonicalize(root)?);
    }
    let s3_ca = parsed.val_or_env("--s3-ca-cert", "TRAJECTDB_S3_CA_CERT");
    let gcs_ca = parsed.val_or_env("--gcs-ca-cert", "TRAJECTDB_GCS_CA_CERT");
    for mount in settings(parsed.vals("--lake-mount"), "TRAJECTDB_LAKE_MOUNTS") {
        // `mount_cli_spec` keeps only host and port from an S3 (s3://, s3a://, s3n://) mount's
        // http(s) endpoint, so a path there is refused instead of silently dropped; only gs://
        // keeps an endpoint path. Credentials in an endpoint are refused for every scheme.
        if let Some((source, target)) = mount.split_once('=') {
            let keeps_path = source.trim().to_ascii_lowercase().starts_with("gs://");
            let target = target.trim();
            if let Some(rest) = target
                .strip_prefix("https://")
                .or_else(|| target.strip_prefix("http://"))
            {
                let authority = rest
                    .split_once('?')
                    .map_or(rest, |(head, _)| head)
                    .trim_end_matches('/');
                if authority.is_empty()
                    || authority.contains('@')
                    || (!keeps_path && authority.contains('/'))
                {
                    return Err(DbError::InvalidArgument(format!(
                        "--lake-mount endpoint '{target}' must not include credentials, and an S3 endpoint must be http(s)://host[:port] with no path"
                    )));
                }
            }
        }
        let ca = if mount.trim_start().to_ascii_lowercase().starts_with("gs://") {
            gcs_ca.as_deref()
        } else {
            s3_ca.as_deref()
        };
        policy = policy.mount_cli_spec_with_ca(&mount, ca.map(Path::new))?;
    }
    Ok(policy)
}

fn open_local_sql(parsed: &ParsedArgs, data_dir: &Path) -> Result<TrajectDb> {
    let mut cfg = DbConfig::new(data_dir).with_external_access_policy(lake_policy(parsed)?);
    cfg.wal_sync_mode = trajectdb::storage::wal::SyncMode::Always;
    let db = TrajectDb::open(cfg)?;
    // Statements run here (including migration files) on one node only. On a Multi-Raft
    // replica's directory, custom-table compaction therefore merges and sorts segments without
    // applying TTL or dropping delete rows, so this node keeps the rows its peers keep.
    if data_dir_is_multi_raft_member(data_dir) {
        db.custom_tables().set_multi_raft_member(true);
        db.dictionaries().set_multi_raft_member(true);
    }
    Ok(db)
}

/// `true` when `data_dir` holds a Multi-Raft replica's consensus groups
/// (`<data_dir>/multi_raft/shard_<id>/`, written by `serve` on every group member).
fn data_dir_is_multi_raft_member(data_dir: &Path) -> bool {
    data_dir.join("multi_raft").is_dir()
}

/// Compact one custom table from an offline CLI command. On a Multi-Raft replica's directory
/// the compaction is layout-only: TTL and delete-row cleanup are applied only through the Raft
/// log, so this node does not remove rows the other replicas keep.
fn compact_custom_table_offline(
    db: &TrajectDb,
    table: &str,
    multi_raft_member: bool,
) -> Result<trajectdb::storage::custom_tables::CustomTableCompactionReport> {
    if multi_raft_member {
        db.custom_tables().compact_table_with(
            table,
            trajectdb::storage::custom_tables::CompactionOptions::layout_only(),
        )
    } else {
        db.custom_tables().compact_table(table)
    }
}

fn is_loopback_bind(addr: &str) -> bool {
    let host = if let Some(rest) = addr.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(addr)
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

fn load_api_keys(parsed: &ParsedArgs) -> Result<Vec<(Option<String>, String)>> {
    let mut raw_lines = Vec::new();
    if let Some(path) = parsed.val_or_env("--api-keys-file", "TRAJECTDB_API_KEYS_FILE") {
        let content = fs::read_to_string(&path).map_err(|e| {
            DbError::InvalidArgument(format!("failed reading --api-keys-file '{path}': {e}"))
        })?;
        for line in content.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                raw_lines.push(trimmed.to_string());
            }
        }
    }
    if let Some(env_keys) = env::var("TRAJECTDB_API_KEYS")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        for part in env_keys.split([',', '\n']) {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                raw_lines.push(trimmed.to_string());
            }
        }
    }
    let mut out = Vec::new();
    for entry in raw_lines {
        if let Some((role, key)) = entry.split_once(':')
            && !role.trim().is_empty()
            && !key.trim().is_empty()
        {
            out.push((Some(role.trim().to_string()), key.trim().to_string()));
        } else {
            out.push((None, entry));
        }
    }
    Ok(out)
}

fn load_keyring(parsed: &ParsedArgs) -> Result<Option<KeyRing>> {
    if let Some(path) = parsed.val_or_env("--kms-key-file", "TRAJECTDB_KMS_KEY_FILE") {
        return Ok(Some(KeyRing::from_file(&path)?));
    }
    if let Some(env_name) = parsed.val("--kms-key-env") {
        let spec = env::var(&env_name).map_err(|_| {
            DbError::InvalidArgument(format!(
                "--kms-key-env specified environment variable '{env_name}', which is not set"
            ))
        })?;
        if spec.trim().is_empty() {
            return Err(DbError::InvalidArgument(format!(
                "--kms-key-env environment variable '{env_name}' is empty"
            )));
        }
        return Ok(Some(KeyRing::parse_spec(&spec)?));
    }
    for env_name in ["TRAJECTDB_KMS_KEYS", "TRAJECTDB_KMS_KEY_HEX"] {
        if let Ok(spec) = env::var(env_name)
            && !spec.trim().is_empty()
        {
            return Ok(Some(KeyRing::parse_spec(&spec)?));
        }
    }
    Ok(None)
}

fn load_oidc_config(parsed: &ParsedArgs) -> Result<Option<OidcConfig>> {
    let issuer = parsed.val_or_env("--oidc-issuer", "TRAJECTDB_OIDC_ISSUER");
    let audience = parsed.val_or_env("--oidc-audience", "TRAJECTDB_OIDC_AUDIENCE");
    let jwks_json = parsed.val_or_env("--oidc-jwks-json", "TRAJECTDB_OIDC_JWKS_JSON");
    let jwks_file = parsed.val_or_env("--oidc-jwks-file", "TRAJECTDB_OIDC_JWKS_FILE");
    let jwks_uri = parsed.val_or_env("--oidc-jwks-uri", "TRAJECTDB_OIDC_JWKS_URI");
    let hs256_secret = parsed.val_or_env("--oidc-hs256-secret", "TRAJECTDB_OIDC_HS256_SECRET");

    if issuer.is_none()
        && audience.is_none()
        && jwks_json.is_none()
        && jwks_file.is_none()
        && jwks_uri.is_none()
        && hs256_secret.is_none()
    {
        return Ok(None);
    }
    let iss = issuer.ok_or_else(|| {
        DbError::InvalidArgument(
            "OIDC configuration requires --oidc-issuer / TRAJECTDB_OIDC_ISSUER".into(),
        )
    })?;
    let aud = audience.ok_or_else(|| {
        DbError::InvalidArgument(
            "OIDC configuration requires --oidc-audience / TRAJECTDB_OIDC_AUDIENCE".into(),
        )
    })?;
    let mut cfg = OidcConfig::new(iss, aud);
    if let Some(raw_jwks) = jwks_json {
        cfg.jwks.extend(JwkKey::parse_jwks_json(&raw_jwks)?);
    }
    if let Some(path) = jwks_file {
        let text = fs::read_to_string(&path).map_err(|e| {
            DbError::InvalidArgument(format!("failed reading --oidc-jwks-file '{path}': {e}"))
        })?;
        cfg.jwks.extend(JwkKey::parse_jwks_json(&text)?);
    }
    if let Some(uri) = jwks_uri {
        cfg.jwks_uri = Some(uri);
    }
    if let Some(sec) = hs256_secret {
        cfg.hs256_secret = Some(sec);
    }
    if let Some(algs) = parsed.val_or_env("--oidc-allowed-algs", "TRAJECTDB_OIDC_ALLOWED_ALGS") {
        cfg.allowed_algs = algs
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Some(rc) = parsed.val_or_env("--oidc-role-claim", "TRAJECTDB_OIDC_ROLE_CLAIM") {
        cfg.role_claim = rc;
    }
    if let Some(tc) = parsed.val_or_env("--oidc-tenant-claim", "TRAJECTDB_OIDC_TENANT_CLAIM") {
        cfg.tenant_claim = tc;
    }
    if let Some(col) = parsed.val_or_env("--oidc-tenant-column", "TRAJECTDB_OIDC_TENANT_COLUMN") {
        cfg.tenant_rls_column = col;
    }
    if let Some(ar) = parsed.val_or_env("--oidc-admin-roles", "TRAJECTDB_OIDC_ADMIN_ROLES") {
        cfg.admin_roles = ar
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Some(wr) = parsed.val_or_env("--oidc-write-roles", "TRAJECTDB_OIDC_WRITE_ROLES") {
        cfg.write_roles = wr
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Some(skew) = parsed
        .val_or_env("--oidc-clock-skew-secs", "TRAJECTDB_OIDC_CLOCK_SKEW_SECS")
        .and_then(|s| s.parse::<u64>().ok())
    {
        cfg.clock_skew_secs = skew;
    }
    cfg.validate()?;
    Ok(Some(cfg))
}

fn oidc_allow_loopback_jwks(parsed: &ParsedArgs) -> bool {
    parsed.bool_or_env(
        "--oidc-allow-loopback-jwks",
        "TRAJECTDB_OIDC_ALLOW_LOOPBACK_JWKS",
    )
}

fn resolve_ch_tcp_bind(bind: &str, clickhouse_tcp_port: u16) -> Option<String> {
    if clickhouse_tcp_port == 0 {
        return None;
    }
    let host_part = if let Some(rest) = bind.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            format!("[{}]", &rest[..end])
        } else {
            "127.0.0.1".to_string()
        }
    } else {
        bind.rsplit_once(':')
            .map(|(h, _)| h.to_string())
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "127.0.0.1".to_string())
    };
    Some(format!("{host_part}:{clickhouse_tcp_port}"))
}

fn register_cli_api_key_roles(
    db: &TrajectDb,
    api_keys: &[(Option<String>, String)],
) -> Result<()> {
    db.sync_cli_api_key_roles(api_keys)
}

/// `--audit-on-failure` / `TRAJECTDB_AUDIT_ON_FAILURE`: what an authenticated HTTP request does
/// when its `auth.success` audit record cannot be written. Default: fail-operation (HTTP 503 on
/// an I/O error the ledger recovers from, 500 once the ledger needs an operator).
fn audit_failure_policy(
    parsed: &ParsedArgs,
) -> Result<trajectdb::security::enterprise::AuditFailurePolicy> {
    match parsed.val_or_env("--audit-on-failure", "TRAJECTDB_AUDIT_ON_FAILURE") {
        Some(value) => trajectdb::security::enterprise::AuditFailurePolicy::parse(&value),
        None => Ok(trajectdb::security::enterprise::AuditFailurePolicy::FailOperation),
    }
}

/// Retry a degraded audit ledger in the background so `/readyz` turns ready again once storage
/// recovers, even while load balancers send the node no traffic.
fn spawn_audit_recovery_probe(
    dbs: Vec<Arc<TrajectDb>>,
    shutdown: Arc<AtomicBool>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        while !shutdown.load(Ordering::Acquire) {
            for db in &dbs {
                if db.audit_logger().is_transient_degraded() {
                    match db.audit_logger().try_recover_transient() {
                        Ok(true) => eprintln!(
                            "[trajectdb] audit ledger recovered from transient I/O failure; ready"
                        ),
                        Ok(false) => {}
                        Err(e) => {
                            eprintln!("[trajectdb] background audit recovery still degraded: {e}")
                        }
                    }
                }
            }
            for _ in 0..20 {
                if shutdown.load(Ordering::Acquire) {
                    return;
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
    })
}

/// Parse `--reader-endpoints` / `TRAJECTDB_READER_ENDPOINTS`:
/// - Flat global pool: `http://r0:4318,http://r1:4318` -> `(pool, [])`
/// - Per-shard lists:  `0=http://r0a:4318+http://r0b:4318,1=http://r1a:4318` -> `([], by_shard)`
fn parse_reader_endpoints_spec(spec: &str) -> Result<(Vec<String>, Vec<Vec<String>>)> {
    fn validate_reader_url(raw: &str) -> Result<String> {
        let cleaned = raw.trim().trim_end_matches('/').to_string();
        let low = cleaned.to_ascii_lowercase();
        let rest = if let Some(r) = low.strip_prefix("https://") {
            r
        } else if let Some(r) = low.strip_prefix("http://") {
            r
        } else {
            return Err(DbError::InvalidArgument(format!(
                "invalid reader endpoint URL '{raw}' (must start with http:// or https://)"
            )));
        };
        if rest.is_empty() {
            return Err(DbError::InvalidArgument(format!(
                "empty host in reader endpoint URL '{raw}'"
            )));
        }
        Ok(cleaned)
    }

    let entries: Vec<&str> = spec
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if entries.is_empty() {
        return Err(DbError::InvalidArgument(
            "--reader-endpoints specified no valid reader URLs".into(),
        ));
    }
    let has_shard_mapping = entries.iter().any(|e| {
        if let Some((lhs, _)) = e.split_once('=') {
            !lhs.contains("://")
        } else {
            false
        }
    });
    if !has_shard_mapping {
        let mut pool = Vec::with_capacity(entries.len());
        for raw in entries {
            pool.push(validate_reader_url(raw)?);
        }
        return Ok((pool, Vec::new()));
    }

    let mut per_shard: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    for entry in entries {
        let (sid_raw, urls_raw) = entry.split_once('=').ok_or_else(|| {
            DbError::InvalidArgument(format!(
                "invalid shard-scoped --reader-endpoints entry '{entry}' (expected '<shard_id>=<url>[+<url>...]' or flat '<url>,<url>')"
            ))
        })?;
        let sid = sid_raw.trim().parse::<usize>().map_err(|_| {
            DbError::InvalidArgument(format!(
                "invalid shard_id '{sid_raw}' in --reader-endpoints"
            ))
        })?;
        let mut urls = Vec::new();
        for u in urls_raw.split('+') {
            let trimmed = u.trim();
            if trimmed.is_empty() {
                continue;
            }
            urls.push(validate_reader_url(trimmed)?);
        }
        if urls.is_empty() {
            return Err(DbError::InvalidArgument(format!(
                "shard {sid} in --reader-endpoints has no URLs"
            )));
        }
        per_shard.entry(sid).or_default().extend(urls);
    }
    let max_sid = per_shard.keys().copied().max().unwrap_or(0);
    let mut by_shard = vec![Vec::new(); max_sid + 1];
    for (sid, urls) in per_shard {
        by_shard[sid] = urls;
    }
    Ok((Vec::new(), by_shard))
}

fn load_kms_provider(parsed: &ParsedArgs) -> Result<Option<(Arc<dyn KmsProvider>, String)>> {
    let Some(provider_kind) = parsed.val_or_env("--kms-provider", "TRAJECTDB_KMS_PROVIDER") else {
        return Ok(None);
    };
    let key_id = parsed
        .val_or_env("--kms-key-id", "TRAJECTDB_KMS_KEY_ID")
        .unwrap_or_else(|| "trajectdb-master".into());
    let kms_tls = load_client_tls_from_flags(
        parsed.val_or_env("--kms-ca-cert", "TRAJECTDB_KMS_CA_CERT"),
        parsed.val_or_env("--kms-client-cert", "TRAJECTDB_KMS_CLIENT_CERT"),
        parsed.val_or_env("--kms-client-key", "TRAJECTDB_KMS_CLIENT_KEY"),
    )?;
    let provider: Arc<dyn KmsProvider> = match provider_kind.trim().to_ascii_lowercase().as_str() {
        "local" => {
            let secret = parsed
                .val_or_env("--kms-local-secret", "TRAJECTDB_KMS_LOCAL_SECRET")
                .ok_or_else(|| {
                    DbError::InvalidArgument(
                        "local KMS provider requires TRAJECTDB_KMS_LOCAL_SECRET".into(),
                    )
                })?;
            Arc::new(LocalKmsProvider::from_secret(&secret))
        }
        "vault" | "vault_transit" => {
            let addr = parsed
                .val_or_env("--kms-endpoint", "TRAJECTDB_KMS_ENDPOINT")
                .or_else(|| env::var("TRAJECTDB_KMS_VAULT_ADDR").ok())
                .or_else(|| env::var("VAULT_ADDR").ok())
                .ok_or_else(|| {
                    DbError::InvalidArgument(
                        "Vault KMS requires --kms-endpoint / TRAJECTDB_KMS_VAULT_ADDR / VAULT_ADDR"
                            .into(),
                    )
                })?;
            let token = env::var("TRAJECTDB_KMS_VAULT_TOKEN")
                .or_else(|_| env::var("VAULT_TOKEN"))
                .map_err(|_| {
                    DbError::InvalidArgument(
                        "Vault KMS requires TRAJECTDB_KMS_VAULT_TOKEN or VAULT_TOKEN".into(),
                    )
                })?;
            let mount = env::var("TRAJECTDB_KMS_VAULT_MOUNT").unwrap_or_else(|_| "transit".into());
            let ns = env::var("TRAJECTDB_KMS_VAULT_NAMESPACE")
                .or_else(|_| env::var("VAULT_NAMESPACE"))
                .ok();
            Arc::new(
                VaultTransitKmsProvider::new(&addr, token)?
                    .with_mount(mount)
                    .with_namespace(ns)
                    .with_tls(kms_tls),
            )
        }
        "aws" | "aws_kms" => {
            let region = env::var("TRAJECTDB_KMS_AWS_REGION")
                .or_else(|_| env::var("AWS_REGION"))
                .unwrap_or_else(|_| "us-east-1".into());
            let ak = env::var("TRAJECTDB_KMS_AWS_ACCESS_KEY")
                .or_else(|_| env::var("AWS_ACCESS_KEY_ID"))
                .map_err(|_| {
                    DbError::InvalidArgument(
                        "AWS KMS requires TRAJECTDB_KMS_AWS_ACCESS_KEY or AWS_ACCESS_KEY_ID".into(),
                    )
                })?;
            let sk = env::var("TRAJECTDB_KMS_AWS_SECRET_KEY")
                .or_else(|_| env::var("AWS_SECRET_ACCESS_KEY"))
                .map_err(|_| {
                    DbError::InvalidArgument(
                        "AWS KMS requires TRAJECTDB_KMS_AWS_SECRET_KEY or AWS_SECRET_ACCESS_KEY"
                            .into(),
                    )
                })?;
            let st = env::var("TRAJECTDB_KMS_AWS_SESSION_TOKEN")
                .or_else(|_| env::var("AWS_SESSION_TOKEN"))
                .ok();
            let ep = parsed
                .val_or_env("--kms-endpoint", "TRAJECTDB_KMS_ENDPOINT")
                .unwrap_or_else(|| format!("https://kms.{region}.amazonaws.com"));
            Arc::new(
                AwsKmsProvider::with_endpoint(&ep, region, ak, sk)?
                    .with_session_token(st)
                    .with_tls(kms_tls),
            )
        }
        "gcp" | "gcp_kms" => {
            let tok = env::var("TRAJECTDB_KMS_GCP_TOKEN").map_err(|_| {
                DbError::InvalidArgument("GCP KMS requires TRAJECTDB_KMS_GCP_TOKEN".into())
            })?;
            let ep = parsed
                .val_or_env("--kms-endpoint", "TRAJECTDB_KMS_ENDPOINT")
                .unwrap_or_else(|| "https://cloudkms.googleapis.com".into());
            Arc::new(GcpKmsProvider::with_endpoint(&ep, tok)?.with_tls(kms_tls))
        }
        other => {
            return Err(DbError::InvalidArgument(format!(
                "unsupported --kms-provider '{other}' (expected local, vault, aws, or gcp)"
            )));
        }
    };
    Ok(Some((provider, key_id)))
}

fn load_wan_hmac_secret(parsed: &ParsedArgs) -> Result<Option<String>> {
    if parsed.val("--wan-hmac-secret-file").is_some() && parsed.val("--wan-hmac-secret").is_some() {
        return Err(DbError::InvalidArgument(
            "specify only one of --wan-hmac-secret-file or --wan-hmac-secret".into(),
        ));
    }
    // The secret file is read first below, so an environment secret file would
    // otherwise silently replace an explicit --wan-hmac-secret flag.
    if parsed.val("--wan-hmac-secret").is_some()
        && env::var("TRAJECTDB_WAN_HMAC_SECRET_FILE").is_ok_and(|s| !s.trim().is_empty())
    {
        return Err(DbError::InvalidArgument(
            "specify only one of --wan-hmac-secret or TRAJECTDB_WAN_HMAC_SECRET_FILE; unset the environment variable to use the flag".into(),
        ));
    }
    if let Some(path) =
        parsed.val_or_env("--wan-hmac-secret-file", "TRAJECTDB_WAN_HMAC_SECRET_FILE")
    {
        let content = fs::read_to_string(&path).map_err(|e| {
            DbError::InvalidArgument(format!(
                "cannot read --wan-hmac-secret-file '{path}': {e}"
            ))
        })?;
        let trimmed = content.trim().to_string();
        if trimmed.is_empty() {
            return Err(DbError::InvalidArgument(format!(
                "--wan-hmac-secret-file '{path}' is empty"
            )));
        }
        return Ok(Some(trimmed));
    }
    if let Some(raw) = parsed.val_or_env("--wan-hmac-secret", "TRAJECTDB_WAN_HMAC_SECRET") {
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            return Err(DbError::InvalidArgument(
                "--wan-hmac-secret / TRAJECTDB_WAN_HMAC_SECRET must not be empty".into(),
            ));
        }
        return Ok(Some(trimmed));
    }
    Ok(None)
}

fn load_server_tls(parsed: &ParsedArgs) -> Result<Option<TlsServerConfig>> {
    let cert = parsed.val_or_env("--tls-cert", "TRAJECTDB_TLS_CERT");
    let key = parsed.val_or_env("--tls-key", "TRAJECTDB_TLS_KEY");
    let ca = parsed.val_or_env("--tls-client-ca", "TRAJECTDB_TLS_CLIENT_CA");
    match (cert, key) {
        (Some(c), Some(k)) => Ok(Some(TlsServerConfig::from_pem_files(
            c,
            k,
            ca.as_deref().map(Path::new),
        )?)),
        (None, None) => Ok(None),
        _ => Err(DbError::InvalidArgument(
            "both --tls-cert and --tls-key must be specified together".into(),
        )),
    }
}

fn load_client_tls_from_flags(
    ca_path: Option<String>,
    cert_path: Option<String>,
    key_path: Option<String>,
) -> Result<Option<TlsClientConfig>> {
    if ca_path.is_none() && cert_path.is_none() && key_path.is_none() {
        return Ok(None);
    }
    Ok(Some(TlsClientConfig::from_pem_files(
        ca_path.as_deref().map(Path::new),
        cert_path.as_deref().map(Path::new),
        key_path.as_deref().map(Path::new),
    )?))
}

/// Reject AWS regional S3 endpoints whose embedded region conflicts with the signing region.
fn validate_s3_endpoint_region(endpoint_host: &str, signing_region: &str) -> Result<()> {
    let host_lower = endpoint_host.trim().to_ascii_lowercase();
    let aws_suffix = [".amazonaws.com", ".amazonaws.com.cn"]
        .iter()
        .find(|sfx| host_lower.ends_with(*sfx));
    let Some(sfx) = aws_suffix else {
        return Ok(());
    };
    let prefix = host_lower.strip_suffix(sfx).unwrap_or("");
    let labels: Vec<&str> = prefix.split('.').filter(|s| !s.is_empty()).collect();
    // Match `s3.<region>`, `s3-fips.<region>`, `s3.dualstack.<region>`, `<bucket>.s3.<region>`, etc.
    let mut endpoint_region: Option<&str> = None;
    for (i, label) in labels.iter().enumerate() {
        if *label == "s3" || *label == "s3-fips" {
            let mut next_idx = i + 1;
            if labels.get(next_idx) == Some(&"dualstack") {
                next_idx += 1;
            }
            if let Some(&cand) = labels.get(next_idx)
                && !cand.is_empty()
                && cand != "accelerate"
            {
                endpoint_region = Some(cand);
            }
            break;
        }
    }
    if let Some(ep_region) = endpoint_region
        && !ep_region.eq_ignore_ascii_case(signing_region.trim())
    {
        return Err(DbError::InvalidArgument(format!(
            "S3 endpoint host '{endpoint_host}' targets AWS region '{ep_region}', \
             which conflicts with configured S3 signing region '{signing_region}'; \
             set --s3-region / TRAJECTDB_S3_REGION to '{ep_region}' or clear --s3-endpoint / TRAJECTDB_S3_ENDPOINT"
        )));
    }
    Ok(())
}

/// Build an `ObjectStore` (`LocalFsObjectStore` for `file://` or `--object-store-dir`,
/// `GcsHttpObjectStore` for `gs://`, or `S3HttpObjectStore` for `s3://` / `--s3-*`).
/// Returns `(store, default_prefix)`.
fn build_object_store(parsed: &ParsedArgs) -> Result<Option<(Arc<dyn ObjectStore>, String)>> {
    let local_dir = parsed.val_or_env("--object-store-dir", "TRAJECTDB_OBJECT_STORE_DIR");
    let uri = parsed
        .val_or_env("--object-store", "TRAJECTDB_OBJECT_STORE")
        .or_else(|| parsed.val("--gcs-out"));
    let s3_bucket_flag = parsed.val_or_env("--s3-bucket", "TRAJECTDB_S3_BUCKET");
    let s3_endpoint_flag = parsed.val_or_env("--s3-endpoint", "TRAJECTDB_S3_ENDPOINT");

    if local_dir.is_none() && uri.is_none() && s3_bucket_flag.is_none() && s3_endpoint_flag.is_none()
    {
        return Ok(None);
    }

    if let Some(ref dir) = local_dir {
        let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(dir)?);
        let prefix = parsed
            .val_or_env("--object-store-prefix", "TRAJECTDB_OBJECT_STORE_PREFIX")
            .unwrap_or_else(|| "trajectdb".into());
        return Ok(Some((store, prefix)));
    }

    if let Some(ref u) = uri
        && let Some(local_path) = u.strip_prefix("file://")
    {
        let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(local_path)?);
        let prefix = parsed
            .val_or_env("--object-store-prefix", "TRAJECTDB_OBJECT_STORE_PREFIX")
            .unwrap_or_else(|| "trajectdb".into());
        return Ok(Some((store, prefix)));
    }

    if let Some(ref u) = uri
        && u.trim().starts_with("gs://")
    {
        let parsed_gcs = parse_gcs_uri(u)?;
        let mut gcs_cfg = GcsHttpConfig::new(parsed_gcs.bucket);
        if let Some(ep) = parsed.val_or_env("--gcs-endpoint", "TRAJECTDB_GCS_ENDPOINT") {
            gcs_cfg = gcs_cfg.with_endpoint(ep);
        }
        if let Some(ca) = parsed
            .val_or_env("--gcs-ca-cert", "TRAJECTDB_GCS_CA_CERT")
            .or_else(|| parsed.val_or_env("--s3-ca-cert", "TRAJECTDB_S3_CA_CERT"))
        {
            gcs_cfg = gcs_cfg.with_ca_cert_path(Some(Path::new(&ca)))?;
        }
        if let Some(tok) = parsed.val("--gcs-access-token")
            && !tok.trim().is_empty()
        {
            gcs_cfg = gcs_cfg.with_auth(GcsAuthSource::BearerToken(tok));
        } else if parsed.bool_or_env("--gcs-use-gcloud-auth", "GCS_USE_GCLOUD_AUTH")
            && let GcsAuthSource::Auto {
                explicit_token,
                metadata_endpoint,
                hmac_fallback,
                ..
            } = gcs_cfg.auth
        {
            gcs_cfg.auth = GcsAuthSource::Auto {
                explicit_token,
                metadata_endpoint,
                allow_gcloud_fallback: true,
                hmac_fallback,
            };
        }
        let store: Arc<dyn ObjectStore> = Arc::new(GcsHttpObjectStore::new(gcs_cfg)?);
        let prefix = parsed
            .val_or_env("--object-store-prefix", "TRAJECTDB_OBJECT_STORE_PREFIX")
            .or(parsed_gcs.prefix)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "trajectdb".into());
        return Ok(Some((store, prefix)));
    }

    // Parse `s3://bucket/optional/prefix`
    let (uri_bucket, uri_prefix) = if let Some(ref u) = uri {
        let rest = u.strip_prefix("s3://").ok_or_else(|| {
            DbError::InvalidArgument(format!(
                "unsupported --object-store URI '{u}' (expected gs://bucket/prefix, s3://bucket/prefix, or file:///path)"
            ))
        })?;
        match rest.split_once('/') {
            Some((b, p)) => (Some(b.to_string()), Some(p.trim_matches('/').to_string())),
            None => (Some(rest.to_string()), None),
        }
    } else {
        (None, None)
    };

    let bucket = s3_bucket_flag.or(uri_bucket).ok_or_else(|| {
        DbError::InvalidArgument("S3 object store requires --s3-bucket or s3://<bucket>".into())
    })?;
    let region = parsed
        .val_or_env("--s3-region", "TRAJECTDB_S3_REGION")
        .or_else(|| env::var("AWS_REGION").ok())
        .unwrap_or_else(|| "us-east-1".into());
    let endpoint_raw = s3_endpoint_flag
        .unwrap_or_else(|| format!("https://s3.{region}.amazonaws.com"));
    let (use_tls, host_port) = if let Some(r) = endpoint_raw.strip_prefix("https://") {
        (true, r.trim_end_matches('/'))
    } else if let Some(r) = endpoint_raw.strip_prefix("http://") {
        (false, r.trim_end_matches('/'))
    } else {
        (true, endpoint_raw.trim_end_matches('/'))
    };
    let (endpoint_host, endpoint_port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>().map_err(|_| {
                DbError::InvalidArgument(format!("invalid S3 endpoint port in '{endpoint_raw}'"))
            })?,
        ),
        None => (host_port.to_string(), if use_tls { 443 } else { 80 }),
    };
    validate_s3_endpoint_region(&endpoint_host, &region)?;

    let ak_var = parsed
        .val("--s3-access-key-env")
        .unwrap_or_else(|| "AWS_ACCESS_KEY_ID".into());
    let sk_var = parsed
        .val("--s3-secret-key-env")
        .unwrap_or_else(|| "AWS_SECRET_ACCESS_KEY".into());
    let st_var = parsed
        .val("--s3-session-token-env")
        .unwrap_or_else(|| "AWS_SESSION_TOKEN".into());
    let access_key = env::var(&ak_var).unwrap_or_default();
    let secret_key = env::var(&sk_var).unwrap_or_default();
    let session_token = env::var(&st_var)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let s3_ca = parsed.val_or_env("--s3-ca-cert", "TRAJECTDB_S3_CA_CERT");
    let tls_config = if use_tls {
        Some(TlsClientConfig::from_pem_files(
            s3_ca.as_deref().map(Path::new),
            None,
            None,
        )?)
    } else {
        None
    };

    let mut s3 = S3HttpObjectStore::new(S3HttpConfig {
        endpoint_host,
        endpoint_port,
        bucket,
        region: region.clone(),
        access_key,
        secret_key,
        session_token,
        timeout_secs: S3HttpConfig::timeout_secs_from_env(),
        use_tls,
        tls_config,
    });
    if let Some(creds_file) = parsed.val_or_env("--s3-creds-file", "TRAJECTDB_S3_CREDS_FILE") {
        s3 = s3.with_credential_source(S3CredentialSource::RotatingFile(PathBuf::from(creds_file)));
    } else if let (Ok(tok_file), Ok(role_arn)) = (
        env::var("AWS_WEB_IDENTITY_TOKEN_FILE"),
        env::var("AWS_ROLE_ARN"),
    ) && !tok_file.trim().is_empty()
        && !role_arn.trim().is_empty()
    {
        let sts_host = env::var("TRAJECTDB_STS_HOST")
            .unwrap_or_else(|_| format!("sts.{region}.amazonaws.com"));
        s3 = s3.with_credential_source(S3CredentialSource::AwsWebIdentity {
            token_file: PathBuf::from(tok_file.trim()),
            role_arn: role_arn.trim().to_string(),
            role_session_name: env::var("POD_NAME").unwrap_or_else(|_| "trajectdb".into()),
            sts_host,
            sts_port: 443,
            use_tls: true,
        });
    }
    let prefix = parsed
        .val_or_env("--object-store-prefix", "TRAJECTDB_OBJECT_STORE_PREFIX")
        .or(uri_prefix)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "trajectdb".into());
    Ok(Some((Arc::new(s3), prefix)))
}

/// Resolve one or more per-shard object-store prefixes with strict CLI > env precedence:
/// 1. CLI `--object-store-prefixes`
/// 2. CLI `--object-store-prefix` (`default_prefix`)
/// 3. `TRAJECTDB_OBJECT_STORE_PREFIXES`
/// 4. `TRAJECTDB_OBJECT_STORE_PREFIX`, URI prefix, or compiled default (`default_prefix`).
fn resolve_object_store_prefixes(
    parsed: &ParsedArgs,
    default_prefix: String,
) -> Result<Vec<String>> {
    resolve_object_store_prefixes_with_env(
        parsed,
        default_prefix,
        env::var("TRAJECTDB_OBJECT_STORE_PREFIXES").ok().as_deref(),
    )
}

fn resolve_object_store_prefixes_with_env(
    parsed: &ParsedArgs,
    default_prefix: String,
    env_prefixes: Option<&str>,
) -> Result<Vec<String>> {
    let cli_single = parsed.val("--object-store-prefix").is_some();
    let cli_multi = parsed.val("--object-store-prefixes");
    if cli_single && cli_multi.is_some() {
        return Err(DbError::InvalidArgument(
            "pass either --object-store-prefix or --object-store-prefixes, not both".into(),
        ));
    }
    let parse_list = |raw: &str| -> Vec<String> {
        let mut out = Vec::new();
        for part in raw.split(',') {
            let p = part.trim().trim_matches('/').to_string();
            if !p.is_empty() && !out.contains(&p) {
                out.push(p);
            }
        }
        out
    };
    if let Some(raw) = cli_multi {
        let out = parse_list(&raw);
        if out.is_empty() {
            return Err(DbError::InvalidArgument(
                "--object-store-prefixes must list at least one non-empty prefix".into(),
            ));
        }
        return Ok(out);
    }
    if cli_single {
        return Ok(vec![default_prefix]);
    }
    if let Some(raw) = env_prefixes {
        let out = parse_list(raw);
        if !out.is_empty() {
            return Ok(out);
        }
    }
    Ok(vec![default_prefix])
}

/// `serve --stateless-s3` places its stateless namespace under `TRAJECTDB_STATELESS_PREFIX`
/// when that variable is set, ahead of every object-store prefix source. `compactor` and `gc`
/// must reach the same namespace, so the variable adds a maintained prefix. It never replaces
/// a prefix that was already maintained.
fn with_stateless_env_prefix(prefixes: Vec<String>) -> Result<Vec<String>> {
    with_stateless_prefix(prefixes, env::var("TRAJECTDB_STATELESS_PREFIX").ok().as_deref())
}

fn with_stateless_prefix(mut prefixes: Vec<String>, stateless: Option<&str>) -> Result<Vec<String>> {
    // serve treats an unset or blank variable as absent.
    let Some(raw) = stateless.filter(|v| !v.trim().is_empty()) else {
        return Ok(prefixes);
    };
    // Stateless keys trim only '/' from the prefix, so compare and store the same form.
    let clean = raw.trim_matches('/');
    if clean.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "TRAJECTDB_STATELESS_PREFIX='{raw}' names the bucket root, which compactor and gc cannot maintain; set a non-empty prefix"
        )));
    }
    if !prefixes.iter().any(|p| p.trim_matches('/') == clean) {
        prefixes.push(clean.to_string());
    }
    Ok(prefixes)
}

/// Only readers interpret logical IDs. Maintenance commands always use physical prefixes.
fn reader_mounts(parsed: &ParsedArgs, default_prefix: String) -> Result<Vec<(Option<usize>, String)>> {
    if parsed.val("--object-store-prefix").is_some() && parsed.val("--object-store-prefixes").is_some() {
        return Err(DbError::InvalidArgument(
            "pass either --object-store-prefix or --object-store-prefixes, not both".into(),
        ));
    }
    if parsed.val("--object-store-prefix").is_none()
        && let Some(raw) = parsed.val_or_env("--object-store-prefixes", "TRAJECTDB_OBJECT_STORE_PREFIXES")
        && raw.split(',').any(|part| part.split_once('=').is_some_and(|(id, _)| {
            id.trim().bytes().all(|b| b.is_ascii_digit())
        }))
    {
        let mut seen = HashSet::new();
        let mut mounts = Vec::new();
        for part in raw.split(',') {
            let invalid = || DbError::InvalidArgument(format!(
                "invalid reader mount '{part}': expected ID=PREFIX for every replica"
            ));
            let (id, prefix) = part.split_once('=').ok_or_else(invalid)?;
            let id = id.trim().parse::<u32>().map_err(|_| invalid())?;
            let prefix = prefix.trim().trim_matches('/');
            if prefix.is_empty() || !seen.insert(prefix) {
                return Err(invalid());
            }
            mounts.push((Some(id as usize), prefix.to_owned()));
        }
        return Ok(mounts);
    }
    Ok(resolve_object_store_prefixes(parsed, default_prefix)?
        .into_iter()
        .map(|prefix| (None, prefix))
        .collect())
}

fn derive_pod_ordinal() -> Option<u64> {
    env::var("POD_NAME")
        .ok()
        .and_then(|p| p.rsplit_once('-').and_then(|(_, n)| n.parse::<u64>().ok()))
}

fn is_loopback_endpoint_url(url: &str) -> bool {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = rest.split('/').next().unwrap_or(rest);
    is_loopback_bind(authority)
}

const DEFAULT_OBJECT_STORE_PUBLISH_INTERVAL_MS: u64 = 1_000;

fn parse_object_store_publish_interval_ms(raw: Option<&str>) -> Result<u64> {
    match raw {
        Some(raw) => raw.trim().parse::<u64>().map_err(|_| {
            DbError::InvalidArgument(format!(
                "invalid --object-store-publish-interval-ms '{raw}' (expected milliseconds, 0 disables)"
            ))
        }),
        None => Ok(DEFAULT_OBJECT_STORE_PUBLISH_INTERVAL_MS),
    }
}

/// Parse `--multi-raft-shards` / `TRAJECTDB_MULTI_RAFT_SHARDS` specification:
/// `0=1@http://s0a:4318|127.0.0.1:7100+2@http://s0b:4318|127.0.0.1:7101,1=...`
fn parse_multi_raft_shards_spec(spec: &str) -> Result<HashMap<u32, Vec<ShardReplicaEndpoint>>> {
    let mut out: HashMap<u32, Vec<ShardReplicaEndpoint>> = HashMap::new();
    for shard_part in spec.split(',') {
        let sp = shard_part.trim();
        if sp.is_empty() {
            continue;
        }
        let (sid_raw, reps_raw) = sp.split_once('=').ok_or_else(|| {
            DbError::InvalidArgument(format!(
                "invalid --multi-raft-shards entry '{sp}' (expected '<shard_id>=<node_id>@<http_url>|<raft_addr>+...')"
            ))
        })?;
        let shard_id = sid_raw.trim().parse::<u32>().map_err(|_| {
            DbError::InvalidArgument(format!(
                "invalid shard_id '{sid_raw}' in --multi-raft-shards"
            ))
        })?;
        if out.contains_key(&shard_id) {
            return Err(DbError::InvalidArgument(format!(
                "duplicate shard_id {shard_id} in --multi-raft-shards"
            )));
        }
        let mut replicas = Vec::new();
        let mut seen_nodes = HashSet::new();
        for rep_part in reps_raw.split('+') {
            let rp = rep_part.trim();
            if rp.is_empty() {
                continue;
            }
            let (nid_raw, addrs_raw) = rp.split_once('@').ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "invalid replica '{rp}' for shard {shard_id} (expected '<node_id>@<http_url>|<raft_addr>')"
                ))
            })?;
            let node_id = nid_raw.trim().parse::<u64>().map_err(|_| {
                DbError::InvalidArgument(format!(
                    "invalid replica node_id '{nid_raw}' for shard {shard_id}"
                ))
            })?;
            if node_id == 0 {
                return Err(DbError::InvalidArgument(format!(
                    "replica node_id must be >= 1 for shard {shard_id}"
                )));
            }
            if !seen_nodes.insert(node_id) {
                return Err(DbError::InvalidArgument(format!(
                    "duplicate replica node_id {node_id} for shard {shard_id}"
                )));
            }
            let (http_raw, raft_raw) = addrs_raw.split_once('|').ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "invalid replica endpoints '{addrs_raw}' for shard {shard_id} node {node_id} (expected '<http_url>|<raft_addr>')"
                ))
            })?;
            let http_addr = http_raw.trim().trim_end_matches('/').to_string();
            let http_lower = http_addr.to_ascii_lowercase();
            let http_rest = if let Some(r) = http_lower.strip_prefix("https://") {
                r
            } else if let Some(r) = http_lower.strip_prefix("http://") {
                r
            } else {
                return Err(DbError::InvalidArgument(format!(
                    "invalid replica HTTP URL '{http_addr}' for shard {shard_id} node {node_id} (must start with http:// or https://)"
                )));
            };
            if http_rest.is_empty() {
                return Err(DbError::InvalidArgument(format!(
                    "empty host in replica HTTP URL '{http_addr}' for shard {shard_id} node {node_id}"
                )));
            }
            let raft_clean = raft_raw
                .trim()
                .strip_prefix("https://")
                .or_else(|| raft_raw.trim().strip_prefix("http://"))
                .unwrap_or(raft_raw.trim())
                .trim_end_matches('/');
            let Some((rhost, rport)) = raft_clean.rsplit_once(':') else {
                return Err(DbError::InvalidArgument(format!(
                    "invalid replica raft_addr '{raft_raw}' for shard {shard_id} node {node_id} (expected host:port)"
                )));
            };
            if rhost.trim().is_empty() || rport.trim().parse::<u16>().is_err() {
                return Err(DbError::InvalidArgument(format!(
                    "invalid replica raft_addr '{raft_raw}' for shard {shard_id} node {node_id} (expected host:port)"
                )));
            }
            replicas.push(ShardReplicaEndpoint::new(
                node_id,
                shard_id,
                http_addr,
                raft_clean.to_string(),
            ));
        }
        if replicas.is_empty() {
            return Err(DbError::InvalidArgument(format!(
                "shard {shard_id} in --multi-raft-shards has no replicas"
            )));
        }
        out.insert(shard_id, replicas);
    }
    if out.is_empty() {
        return Err(DbError::InvalidArgument(
            "--multi-raft-shards specified no valid shards".into(),
        ));
    }
    Ok(out)
}

fn print_serve_usage() {
    println!(
        "TrajectDB v{} — Storage Node (`serve`)\n\n\
         USAGE:\n\
           trajectdb serve [OPTIONS]\n\n\
         OPTIONS:\n\
           --data DIR                           Local data directory (env: TRAJECTDB_DATA_DIR)\n\
           --lake-local-root DIR                Allow Parquet/Iceberg reads under DIR (repeatable, TRAJECTDB_LAKE_LOCAL_ROOTS)\n\
           --lake-mount BUCKET[=URI]            Mount s3://B or gs://B at its provider, an http(s):// endpoint or a file:/// directory (repeatable, TRAJECTDB_LAKE_MOUNTS)\n\
           --node-id ID                         Node identifier (env: TRAJECTDB_NODE_ID / POD_NAME)\n\
           --bind HOST:PORT                     HTTP/OTLP/ClickHouse bind address (env: TRAJECTDB_BIND)\n\
           --health-bind HOST:PORT              Plaintext /healthz,/readyz,/metrics probe bind\n\
           --pg-bind HOST:PORT                  PostgreSQL Wire Protocol v3.0 bind address\n\
           --grpc-bind HOST:PORT                Native HTTP/2 gRPC OTLP/Flight bind address\n\
           --clickhouse-tcp-port PORT           ClickHouse Native TCP protocol port, 0=disabled (env: TRAJECTDB_CLICKHOUSE_TCP_PORT)\n\
           --workers N                          HTTP/gRPC worker pool size (env: TRAJECTDB_WORKERS)\n--http-max-queue N                   Ready HTTP requests queued for workers before 503; default RAM/128 KiB clamped to 4096..32768, at most 3/4 of the open-file limit, the descriptor budget's serving share and RAM/16 KiB (env: TRAJECTDB_HTTP_MAX_QUEUE)\n--http-max-connections N             Open HTTP connections (new + idle keep-alive) before 503; default RAM/64 KiB clamped to 64..65536, at most 3/4 of the open-file limit (env: TRAJECTDB_HTTP_MAX_CONNECTIONS)\n--http-max-pending-per-ip N          Connections from one IP waiting for their first request bytes before 503; default 0 (no cap) (env: TRAJECTDB_HTTP_MAX_PENDING_PER_IP)\n\
           --wal-fsync-every N                  WAL fsync cadence: 1=always (default), 0=buffered, N=every N (env: TRAJECTDB_WAL_FSYNC_EVERY)\n\
           --compression-profile PROFILE        Segment compression profile: fast | balanced (default) | max_ratio (env: TRAJECTDB_COMPRESSION_PROFILE)\n\
           --stateless-s3                       Write spans to object-store micro-segments; the WAL and evaluation store use a fresh per-process scratch directory, so memories, sensor frames, plans and voice turns are lost on restart (env: TRAJECTDB_STATELESS_S3)\n\
           --stateless-s3-durability sync|async Stateless S3 durability mode (default: sync, env: TRAJECTDB_STATELESS_DURABILITY)\n\
           --stateless-s3-max-cas-retries N     CAS attempt limit (default: 32, env: TRAJECTDB_STATELESS_MAX_CAS_RETRIES)\n\
           --stateless-s3-snapshot-every N      Full manifest snapshot cadence (default: 64, env: TRAJECTDB_STATELESS_SNAPSHOT_EVERY)\n\
           --gc-grace-secs N                    Orphan GC grace window in seconds for stateless S3 mode (default: 3600, min: 60, env: TRAJECTDB_GC_GRACE_SECS / TRAJECTDB_STATELESS_GC_GRACE_SECS)\n\
           --object-store URI                   Object store URI (gs://bucket/prefix, s3://bucket/prefix, or file:///path)\n\
           --gcs-endpoint URL                   Optional custom GCS API endpoint override (env: TRAJECTDB_GCS_ENDPOINT)\n\
           --gcs-ca-cert PEM                    Optional custom root CA PEM for GCS HTTPS (env: TRAJECTDB_GCS_CA_CERT)\n\
           --object-store-dir DIR               Local filesystem object store directory (env: TRAJECTDB_OBJECT_STORE_DIR)\n\
           --object-store-primary               Object-store-first manifest boot & CAS flush\n\
           --object-store-publish-interval-ms MS  With --object-store-primary, flush pending spans and scores for readers every MS ms; each publishing flush archives a WAL segment (default: 1000, 0 = off, env: TRAJECTDB_OBJECT_STORE_PUBLISH_INTERVAL_MS)\n\
           --block-cache-mb N                   RAM LRU block cache budget in MiB for remote reads (env: TRAJECTDB_BLOCK_CACHE_MB)\n\
           --nvme-cache-dir DIR                 Local NVMe disk block cache directory for remote object reads (env: TRAJECTDB_NVME_CACHE_DIR)\n\
           --nvme-cache-mb N                    Local NVMe disk cache capacity in MiB (default: 4096, alias: --nvme-cache-max-mb, env: TRAJECTDB_NVME_CACHE_MB)\n\
           --nvme-cache-gb N                    Local NVMe disk cache capacity in GiB (env: TRAJECTDB_NVME_CACHE_GB)\n\
           --auto-tenant-compaction             Enable online background tenant-partitioned compaction & 0xB4 SCOL upgrade (env: TRAJECTDB_AUTO_TENANT_COMPACTION)\n\
           --allow-private-stream-brokers       Allow Kafka/NATS stream sources on RFC1918/loopback brokers at runtime (non-persisted; link-local/cloud metadata endpoints remain permanently blocked; env: TRAJECTDB_ALLOW_PRIVATE_STREAM_BROKERS)\n\
           --object-store-prefix PREFIX         Object store prefix (env: TRAJECTDB_OBJECT_STORE_PREFIX)\n\
           --multi-raft-shard-id U32            Multi-Raft data shard ID hosted on this node (env: TRAJECTDB_MULTI_RAFT_SHARD_ID)\n\
           --multi-raft-node-id U64             Multi-Raft replica node ID >= 1 (env: TRAJECTDB_MULTI_RAFT_NODE_ID)\n\
           --multi-raft-bind HOST:PORT          Multi-Raft multiplexed TCP/TLS bind address; peers authenticate with mTLS (--tls-client-ca) or the shared --raft-peer-token (env: TRAJECTDB_MULTI_RAFT_BIND)\n\
           --multi-raft-peers SPEC              Multi-Raft peers '1=h1:7200,2=h2:7200,...' (env: TRAJECTDB_MULTI_RAFT_PEERS)\n\
           --multi-raft-ca PEM                  Optional CA PEM for outbound Multi-Raft peer mTLS\n\
           --multi-raft-client-cert PEM         Optional client cert PEM for outbound Multi-Raft peer mTLS\n\
           --multi-raft-client-key PEM          Optional client key PEM for outbound Multi-Raft peer mTLS\n\
           --multi-raft-sni NAME                TLS SNI override for IP-addressed Multi-Raft peers\n\
           --raft-peer-token TOKEN              Shared secret for Multi-Raft peer RPC auth (env: TRAJECTDB_RAFT_PEER_TOKEN)\n\
           --multi-raft-allowed-peers CSV       Explicit allowed mTLS peer identities (CSV of <id>=<san_or_cn> or <san_or_cn>; env: TRAJECTDB_RAFT_ALLOWED_PEERS)\n\
           --tls-cert PEM --tls-key PEM         Server TLS 1.3 certificate & private key\n\
           --tls-client-ca PEM                  Optional client CA for mutual TLS (mTLS)\n\
           --api-keys-file PATH                 RBAC API keys file (env: TRAJECTDB_API_KEYS_FILE)\n\
           --oidc-issuer URL                    OIDC JWT issuer (env: TRAJECTDB_OIDC_ISSUER)\n\
           --oidc-audience AUD                  OIDC JWT audience (env: TRAJECTDB_OIDC_AUDIENCE)\n\
           --oidc-jwks-file PATH                Static OIDC JWKS JSON file (env: TRAJECTDB_OIDC_JWKS_FILE)\n\
           --oidc-jwks-uri URL                  Live OIDC JWKS URI with TTL & unknown-kid auto-refresh (env: TRAJECTDB_OIDC_JWKS_URI)\n\
           --region-id REGION                   Local geographic cloud/datacenter region ID (env: TRAJECTDB_REGION_ID)\n\
           --wan-bind HOST:PORT                 Cross-region WAN replication TWAN01 TCP/mTLS bind (requires --region-id; non-loopback requires HMAC or dedicated WAN mTLS via --wan-tls-client-ca; env: TRAJECTDB_WAN_BIND)\n\
           --wan-peers SPEC                     Comma-separated WAN peers: REGION=HOST:PORT,... (requires --wan-bind and --region-id; env: TRAJECTDB_WAN_PEERS)\n\
           --wan-hmac-secret-file PATH          File containing shared HMAC-SHA256 secret for TWAN01 frames (preferred over --wan-hmac-secret; env: TRAJECTDB_WAN_HMAC_SECRET_FILE)\n\
           --wan-hmac-secret SECRET             Shared HMAC-SHA256 secret for TWAN01 frames (env: TRAJECTDB_WAN_HMAC_SECRET; prefer --wan-hmac-secret-file or env to avoid argv exposure)\n\
           --wan-tls-client-ca PEM              Dedicated client CA PEM for WAN peer mTLS (separate from HTTP --tls-client-ca). Each inbound frame's source_region must match a SAN on the peer client cert: DNS <region> or wan.<region>, or the --wan-allowed-peers entry (env: TRAJECTDB_WAN_TLS_CLIENT_CA)\n\
           --wan-tls-cert PEM                   Optional dedicated TLS certificate PEM for WAN replication (defaults to --tls-cert). When --wan-tls-client-ca or --tls-client-ca is set, outbound WAN connections present it as the client cert, so it must carry the SAN peers expect for this region (env: TRAJECTDB_WAN_TLS_CERT)\n\
           --wan-tls-key PEM                    Optional dedicated TLS private key PEM for WAN replication (defaults to --tls-key; env: TRAJECTDB_WAN_TLS_KEY)\n\
           --wan-allowed-peers SPEC             Comma-separated REGION=SAN allowlist binding each WAN source_region to an exact client cert SAN. Replaces the default <region>/wan.<region> rule; frames from regions not listed are refused (use with --wan-tls-client-ca; env: TRAJECTDB_WAN_ALLOWED_PEERS)\n\
           --wan-tls-server-name NAME           Optional TLS SNI for outbound WAN mTLS connections (default: localhost; env: TRAJECTDB_WAN_TLS_SERVER_NAME)\n\
           --wan-poll-ms N                      Background WAN replicator poll interval in ms (default: 100, env: TRAJECTDB_WAN_POLL_MS)\n\
           --wan-max-retained-bytes N           Outbound WAN log bytes kept for one peer; a peer further behind is marked needs_resync and must be rebuilt from a full copy (default: 1073741824, 0 = no cap; env: TRAJECTDB_WAN_MAX_RETAINED_BYTES)\n\
           --copy-allowed-dir DIR               Server root for backup/tape/PITR (default: <data_dir>/backups), COPY/Iceberg (default: <data_dir>/exports) and DLPack rings (default: <data_dir>/dlpack; e.g. /dev/shm for shared-memory rings). Overrides TRAJECTDB_COPY_ALLOWED_DIR on this start.\n\
           --dictionary-allowed-file-dirs DIRS  Allowlist directories for admin FILE(...) dictionaries on standalone (non-Multi-Raft) servers (repeatable or comma-separated; unset disables new FILE dictionary creation; refused when Multi-Raft is enabled because file paths are node-local; env: TRAJECTDB_DICTIONARY_ALLOWED_FILE_DIRS)\n\
           --cors-allow-origin ORIGIN           Explicit CORS allowlist origin(s) (repeatable or comma-separated, '*' forbidden; env: TRAJECTDB_CORS_ALLOW_ORIGINS)\n\
           --compaction-index-max-mb N          Total compaction edge index memory budget in MiB (no limit by default; a total alone gives each tenant a quarter; env: TRAJECTDB_COMPACTION_INDEX_MAX_MB)\n\
           --compaction-index-per-tenant-max-mb N  Per-tenant compaction edge index memory budget in MiB (no limit by default; defaults to a quarter of --compaction-index-max-mb when only the total is set; env: TRAJECTDB_COMPACTION_INDEX_PER_TENANT_MAX_MB)\n\
           --run-crypto-post                    Run FIPS 140-3 style 11-engine Crypto POST on startup (env: TRAJECTDB_RUN_CRYPTO_POST)\n\
           --disable-query-cache                Disable the SQL query result cache (env: TRAJECTDB_DISABLE_QUERY_CACHE)\n\
           --iceberg-refresh-interval-secs N    Scheduled Iceberg v2 incremental refresh interval in seconds (env: TRAJECTDB_ICEBERG_REFRESH_INTERVAL_SECS)\n\
           --iceberg-refresh-target DIR|PREFIX  Local export directory (under --copy-allowed-dir / <data_dir>/exports) or ObjectStore prefix for scheduled Iceberg refresh (env: TRAJECTDB_ICEBERG_REFRESH_TARGET)\n\
           --iceberg-refresh-table NAME         Iceberg table name for scheduled refresh (default: spans; env: TRAJECTDB_ICEBERG_REFRESH_TABLE)\n\
           --iceberg-refresh-query SQL          Read-only SELECT query for scheduled Iceberg refresh (default: SELECT * FROM spans; env: TRAJECTDB_ICEBERG_REFRESH_QUERY)\n\
           --iceberg-refresh-object-store       Export scheduled Iceberg refresh snapshots to the attached ObjectStore instead of local disk (env: TRAJECTDB_ICEBERG_REFRESH_OBJECT_STORE)\n\
           --cors-allowed-origins CSV           Comma-separated explicit cross-origin browser origins (env: TRAJECTDB_CORS_ALLOWED_ORIGINS)\n\
           --allowed-hosts CSV                  Comma-separated extra allowed Host headers (env: TRAJECTDB_ALLOWED_HOSTS)\n\
           --drain-secs N                       Graceful shutdown drain period in seconds\n\
           --exit-on-storage-fault              After a WAL write or fsync failure, drain and exit with status 1 so the node restarts and WAL recovery runs (default: on with Multi-Raft, off otherwise; env: TRAJECTDB_EXIT_ON_STORAGE_FAULT, 0 turns it off)\n\
           --allow-insecure-bind                Allow non-loopback plaintext bind (local dev only)\n",
        env!("CARGO_PKG_VERSION")
    );
}

fn print_reader_usage() {
    println!(
        "TrajectDB v{} — Stateless Cold-Storage Read Replica (`reader`)\n\n\
         USAGE:\n\
           trajectdb reader [OPTIONS]\n\n\
         OPTIONS:\n\
           --lake-local-root DIR                Allow Parquet/Iceberg reads under DIR (repeatable, TRAJECTDB_LAKE_LOCAL_ROOTS)\n\
           --lake-mount BUCKET[=URI]            Mount s3://B or gs://B at its provider, an http(s):// endpoint or a file:/// directory (repeatable, TRAJECTDB_LAKE_MOUNTS)\n\
           --node-id ID                         Reader pod/node identifier (env: TRAJECTDB_NODE_ID / POD_NAME)\n\
           --raft-peer-token TOKEN              Shared secret for internal coordinator-to-reader auth (env: TRAJECTDB_RAFT_PEER_TOKEN)\n\
           --bind HOST:PORT                     HTTP/ClickHouse read bind address (env: TRAJECTDB_BIND)\n\
           --health-bind HOST:PORT              Plaintext /healthz,/readyz,/metrics probe bind (env: TRAJECTDB_HEALTH_BIND)\n\
           --clickhouse-tcp-port PORT           ClickHouse Native TCP protocol port, 0=disabled (env: TRAJECTDB_CLICKHOUSE_TCP_PORT)\n\
           --pg-bind HOST:PORT                  PostgreSQL Wire Protocol v3.0 bind address (env: TRAJECTDB_PG_BIND)\n\
           --pg-max-conns N                     Maximum concurrent PGwire sessions (env: TRAJECTDB_PG_MAX_CONNS)\n\
           --pg-require-password                Always require PGwire password challenge (env: TRAJECTDB_PG_REQUIRE_PASSWORD)\n\
           --workers N                          HTTP query worker pool size (env: TRAJECTDB_WORKERS)\n--http-max-queue N                   Ready HTTP requests queued for workers before 503; default RAM/128 KiB clamped to 4096..32768, at most 3/4 of the open-file limit, the descriptor budget's serving share and RAM/16 KiB (env: TRAJECTDB_HTTP_MAX_QUEUE)\n--http-max-connections N             Open HTTP connections (new + idle keep-alive) before 503; default RAM/64 KiB clamped to 64..65536, at most 3/4 of the open-file limit (env: TRAJECTDB_HTTP_MAX_CONNECTIONS)\n--http-max-pending-per-ip N          Connections from one IP waiting for their first request bytes before 503; default 0 (no cap) (env: TRAJECTDB_HTTP_MAX_PENDING_PER_IP)\n\
           --object-store URI                   Object store URI (gs://bucket/prefix, s3://bucket/prefix, or file:///path) (env: TRAJECTDB_OBJECT_STORE)\n\
           --object-store-dir DIR               Local filesystem object store directory (env: TRAJECTDB_OBJECT_STORE_DIR)\n\
           --object-store-prefix PREFIX         Object store prefix (env: TRAJECTDB_OBJECT_STORE_PREFIX)\n\
           --object-store-prefixes LIST         P0,P1,... or ID=PREFIX,... (repeat ID for Raft replicas; env: TRAJECTDB_OBJECT_STORE_PREFIXES)\n\
           --stateless-s3                       Read stateless-S3 manifests (auto-detected when classic manifests are absent; env: TRAJECTDB_STATELESS_S3)\n\
           --s3-endpoint URL                    Custom S3 endpoint URL (env: TRAJECTDB_S3_ENDPOINT)\n\
           --s3-bucket BUCKET                   S3 bucket name (env: TRAJECTDB_S3_BUCKET)\n\
           --s3-region REGION                   S3 region (env: TRAJECTDB_S3_REGION)\n\
           --s3-ca-cert PEM                     Optional custom root CA PEM for S3 HTTPS (env: TRAJECTDB_S3_CA_CERT)\n\
           --gcs-endpoint URL                   Optional custom GCS API endpoint override (env: TRAJECTDB_GCS_ENDPOINT)\n\
           --gcs-ca-cert PEM                    Optional custom root CA PEM for GCS HTTPS (env: TRAJECTDB_GCS_CA_CERT)\n\
           --nvme-cache-dir DIR                 Local NVMe disk block cache directory (env: TRAJECTDB_NVME_CACHE_DIR)\n\
           --nvme-cache-mb N                    Local NVMe disk cache capacity in MiB (env: TRAJECTDB_NVME_CACHE_MB)\n\
           --nvme-cache-max-mb N                Alias for --nvme-cache-mb (Helm default, env: TRAJECTDB_NVME_CACHE_MAX_MB)\n\
           --nvme-cache-gb N                    Local NVMe disk cache capacity in GiB (env: TRAJECTDB_NVME_CACHE_GB)\n\
           --block-cache-mb N                   RAM LRU block cache budget in MiB (env: TRAJECTDB_BLOCK_CACHE_MB)\n\
           --manifest-poll-ms N                 Background manifest/CatalogV3 tail interval in ms (default: 500, env: TRAJECTDB_MANIFEST_POLL_MS)\n\
           --sync-interval-secs N               Background manifest sync interval in seconds (Helm alias, env: TRAJECTDB_SYNC_INTERVAL_SECS)\n\
           --tls-cert PEM --tls-key PEM         Server TLS 1.3 certificate & private key\n\
           --tls-client-ca PEM                  Optional client CA for mutual TLS (mTLS)\n\
           --api-keys-file PATH                 RBAC API keys file (env: TRAJECTDB_API_KEYS_FILE)\n\
           --kms-key-file PATH                  KMS KeyRing file for decrypting remote segments & NVMe cache (env: TRAJECTDB_KMS_KEY_FILE)\n\
           --kms-key-env VAR                    Env var containing KMS KeyRing spec/hex\n\
           --kms-provider local|vault|aws|gcp   External KMS provider (env: TRAJECTDB_KMS_PROVIDER)\n\
           --oidc-issuer URL                    OIDC JWT issuer (env: TRAJECTDB_OIDC_ISSUER)\n\
           --oidc-audience AUD                  OIDC JWT audience (env: TRAJECTDB_OIDC_AUDIENCE)\n\
           --oidc-jwks-file PATH                Static OIDC JWKS JSON file (env: TRAJECTDB_OIDC_JWKS_FILE)\n\
           --oidc-jwks-uri URL                  Live OIDC JWKS URI with TTL & unknown-kid auto-refresh (env: TRAJECTDB_OIDC_JWKS_URI)\n\
           --max-query-ms N                     Per-query deadline in milliseconds (env: TRAJECTDB_MAX_QUERY_MS)\n\
           --max-query-memory-mb N              Per-query memory budget in MiB (env: TRAJECTDB_MAX_QUERY_MEMORY_MB)\n\
           --compaction-index-max-mb N          Total compaction edge index memory budget in MiB (no limit by default; a total alone gives each tenant a quarter; env: TRAJECTDB_COMPACTION_INDEX_MAX_MB)\n\
           --compaction-index-per-tenant-max-mb N  Per-tenant compaction edge index memory budget in MiB (no limit by default; defaults to a quarter of --compaction-index-max-mb when only the total is set; env: TRAJECTDB_COMPACTION_INDEX_PER_TENANT_MAX_MB)\n\
           --rate-limit-rps N                   Per-key/peer rate limit in req/sec (env: TRAJECTDB_RATE_LIMIT_RPS)\n\
           --cors-allow-origin ORIGIN           Explicit CORS allowlist origin(s) (repeatable or comma-separated, '*' forbidden; env: TRAJECTDB_CORS_ALLOW_ORIGINS)\n\
           --cors-allowed-origins CSV           Comma-separated explicit cross-origin browser origins (env: TRAJECTDB_CORS_ALLOWED_ORIGINS)\n\
           --allowed-hosts CSV                  Comma-separated extra allowed Host headers (env: TRAJECTDB_ALLOWED_HOSTS)\n\
           --drain-secs N                       Graceful shutdown drain period in seconds (env: TRAJECTDB_DRAIN_SECS)\n\
           --disable-query-cache                Disable the SQL query result cache (env: TRAJECTDB_DISABLE_QUERY_CACHE)\n\
           --data DIR                           Scratch and audit ledger directory (ledgers under DIR/audit, or DIR/shard_<i>/audit with several prefixes)\n\
           --audit-log-path PATH                One audit ledger file for every mounted shard (env: TRAJECTDB_AUDIT_LOG_PATH)\n\
           --audit-ephemeral                    Accept an audit ledger in a temporary directory, lost on restart (env: TRAJECTDB_AUDIT_EPHEMERAL)\n\
           --audit-on-failure MODE              fail-operation (default: HTTP 503 on an I/O error, 500 once the ledger needs an operator), continue or shutdown when an auth.success record cannot be written (env: TRAJECTDB_AUDIT_ON_FAILURE)\n\
           --allow-insecure-bind                Allow non-loopback plaintext bind (local dev only)\n",
        env!("CARGO_PKG_VERSION")
    );
}

fn print_coordinator_usage() {
    println!(
        "TrajectDB v{} — Distributed Cluster Coordinator (`coordinator`)\n\n\
         USAGE:\n\
           trajectdb coordinator [OPTIONS]\n\n\
         OPTIONS:\n\
           --bind HOST:PORT                     Coordinator HTTP/HTTPS bind address (env: TRAJECTDB_BIND)\n\
           --clickhouse-tcp-port PORT           ClickHouse Native TCP listener port (0=disabled, env: TRAJECTDB_CLICKHOUSE_TCP_PORT)\n\
           --pg-bind HOST:PORT                  PostgreSQL Wire Protocol v3.0 bind address (env: TRAJECTDB_PG_BIND)\n\
           --pg-max-conns N                     Maximum concurrent PGwire sessions (env: TRAJECTDB_PG_MAX_CONNS)\n\
           --pg-require-password                Always require PGwire password challenge (env: TRAJECTDB_PG_REQUIRE_PASSWORD)\n\
           --health-bind HOST:PORT              Plaintext /healthz,/readyz,/metrics probe bind\n\
           --shards SPEC                        Static shard ring '0=http://s0:4318,1=http://s1:4318' (env: TRAJECTDB_SHARDS)\n\
           --multi-raft-shards SPEC             Per-shard Multi-Raft replica spec '0=1@http://s0a:4318|127.0.0.1:7100+2@...,1=...' (env: TRAJECTDB_MULTI_RAFT_SHARDS)\n\
           --multi-raft-sni NAME                TLS SNI override for IP-addressed Multi-Raft shard peers (env: TRAJECTDB_MULTI_RAFT_SNI)\n\
           --raft-peer-token TOKEN              Shared secret for Multi-Raft shard peer RPC auth (env: TRAJECTDB_RAFT_PEER_TOKEN)\n\
           --reader-endpoints SPEC              Stateless reader URLs 'http://r0:4318,http://r1:4318' or '0=http://r0:4318,...' (env: TRAJECTDB_READER_ENDPOINTS)\n\
           --readers-headless-dns HOST:PORT     K8s headless Service DNS for dynamic reader discovery (env: TRAJECTDB_READERS_HEADLESS_DNS)\n\
           --read-routing-policy MODE           Read routing policy: writers|prefer-readers|readers-only (env: TRAJECTDB_READ_ROUTING_POLICY)\n\
           --reader-max-staleness-ms N          Bound on Multi-Raft reader reply staleness in ms (default 10000; 0 is unbounded) (env: TRAJECTDB_READER_MAX_STALENESS_MS)\n\
          --coord-query-cache                 Enable process-local coordinator query cache (default: off; single-coordinator only; env: TRAJECTDB_COORD_QUERY_CACHE)\n\
          --no-coord-query-cache               Explicitly disable process-local coordinator query cache\n\
          --coordinator-replicas N             Number of coordinator replicas in this deployment (env: TRAJECTDB_COORDINATOR_REPLICAS; refuses live rebalance if >1 without Raft)\n\
           --broadcast-dimension-tables CSV     Dimension tables broadcast-replicated to all shards (env: TRAJECTDB_BROADCAST_DIMENSION_TABLES)\n\
           --health-probe-interval-ms N         Interval between background /readyz probes of shards & readers in ms (env: TRAJECTDB_HEALTH_PROBE_INTERVAL_MS)\n\
           --workers N                          Worker thread count (env: TRAJECTDB_WORKERS)\n\
           --tls-cert PEM --tls-key PEM         Public Coordinator TLS 1.3 cert & key\n\
           --tls-client-ca PEM                  Optional external client mTLS CA\n\
           --shard-ca PEM                       Shard mesh CA PEM (enables mTLS client & Multi-Raft TLS)\n\
           --shard-client-cert PEM              Shard mesh client certificate PEM\n\
           --shard-client-key PEM               Shard mesh client key PEM\n\
           --api-keys-file PATH                 Coordinator API keys file (env: TRAJECTDB_API_KEYS_FILE)\n\
           --oidc-issuer URL                    OIDC JWT issuer (env: TRAJECTDB_OIDC_ISSUER)\n\
           --oidc-audience AUD                  OIDC JWT audience (env: TRAJECTDB_OIDC_AUDIENCE)\n\
           --oidc-jwks-file PATH                Static OIDC JWKS JSON file (env: TRAJECTDB_OIDC_JWKS_FILE)\n\
           --oidc-jwks-uri URL                  Live OIDC JWKS URI with TTL & unknown-kid auto-refresh (env: TRAJECTDB_OIDC_JWKS_URI)\n\
           --kms-key-file PATH                  KMS KeyRing file for AEAD-encrypted coordinator spill (env: TRAJECTDB_KMS_KEY_FILE)\n\
           --kms-key-env VAR                    Env var containing KMS KeyRing spec/hex (default envs: TRAJECTDB_KMS_KEYS, TRAJECTDB_KMS_KEY_HEX)\n\
           --raft-endpoints URLS                Control-plane Raft /topology URLs (env: TRAJECTDB_RAFT_ENDPOINTS)\n\
           --raft-id N --raft-bind ADDR         Embedded Raft control-plane node ID & bind address\n\
           --raft-peers SPEC --raft-dir DIR     Embedded Raft peers & persistence directory\n\
           --auto-split-target URL              Empty standalone spare shard for opt-in span splitting (requires explicit --state-dir, env: TRAJECTDB_AUTO_SPLIT_TARGET)\n\
           --auto-split-max-spans N             Span count per shard that triggers the split (default: 50000000, env: TRAJECTDB_AUTO_SPLIT_MAX_SPANS)\n\
           --auto-split-rate N                  Limit split backfill to N spans/s (default: unthrottled, env: TRAJECTDB_AUTO_SPLIT_RATE)\n\
           --state-dir DIR                      Persistent directory for standalone rebalance state (env: TRAJECTDB_STATE_DIR)\n\
           --allow-ephemeral-oidc               Accept POST /api/v1/security/oidc without --state-dir/--raft-dir on a coordinator started without --oidc-*/TRAJECTDB_OIDC_* settings; the change is kept in memory only (tests; env: TRAJECTDB_ALLOW_EPHEMERAL_OIDC). A coordinator started with OIDC settings still refuses it with 400\n\
           --coordinator-memory-limit-mb N     Coordinator shuffle/spill RAM budget in MiB (default: 256, env: TRAJECTDB_COORDINATOR_MEMORY_LIMIT_MB)\n\
           --broadcast-join-threshold-mb N      Max relation size in MiB eligible for BroadcastJoin (default: 16, env: TRAJECTDB_BROADCAST_JOIN_THRESHOLD_MB)\n\
           --drain-secs N                       Graceful drain timeout in seconds\n\
           --cors-allowed-origins CSV           Comma-separated explicit cross-origin browser origins (env: TRAJECTDB_CORS_ALLOWED_ORIGINS)\n\
           --allowed-hosts CSV                  Comma-separated extra allowed Host headers (env: TRAJECTDB_ALLOWED_HOSTS)\n\
           --allow-insecure-bind                Allow non-loopback plaintext bind (local dev only)\n",
        env!("CARGO_PKG_VERSION")
    );
}

fn resolve_serve_multi_raft_peers_and_shared_db(
    mr_peers_raw: Option<&str>,
    mr_shards_raw: Option<&str>,
    mr_shard_id: u32,
    mr_node_id: u64,
) -> Result<(HashMap<u64, String>, bool)> {
    // `trajectdb serve` attaches exactly one shard group to its database, so shared-DB mode must
    // stay `false` even when a node ID is reused across shard specs (node IDs are unique per shard
    // only). When `--multi-raft-peers` is supplied explicitly, do not parse `--multi-raft-shards`.
    let peers = if let Some(spec) = mr_peers_raw {
        parse_raft_peers(spec, mr_node_id)?
    } else if let Some(shards_spec_mr) = mr_shards_raw {
        let map = parse_multi_raft_shards_spec(shards_spec_mr)?;
        let mut peers = HashMap::new();
        if let Some(reps) = map.get(&mr_shard_id) {
            for ep in reps {
                if ep.node_id != mr_node_id {
                    peers.insert(ep.node_id, ep.raft_addr.clone());
                }
            }
        }
        peers
    } else {
        HashMap::new()
    };
    Ok((peers, false))
}

fn parse_raft_peers(spec: &str, self_id: u64) -> Result<HashMap<u64, String>> {
    let mut peers = HashMap::new();
    for part in spec.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let (id_s, addr) = p.split_once('=').ok_or_else(|| {
            DbError::InvalidArgument(format!(
                "invalid Raft peer '{p}' (expected format '1=host:port,2=host:port')"
            ))
        })?;
        let id = id_s.trim().parse::<u64>().map_err(|_| {
            DbError::InvalidArgument(format!("invalid Raft node id '{id_s}'"))
        })?;
        if id != self_id {
            peers.insert(id, addr.trim().to_string());
        }
    }
    Ok(peers)
}

/// Read a minimal HTTP/1.1 request `(method, path, body)` from any `Read` stream (plaintext or TLS),
/// bounded to 64 KiB headers and 1 MiB body, for Raft `/topology` & `POST /propose` listeners (`TRA-66`).
fn read_simple_http_request<R: io::Read>(stream: &mut R) -> Option<(String, String, Vec<u8>)> {
    read_simple_http_request_with(stream, |_, _| true)
}

/// Which part of a request [`read_simple_http_request_with`] is about to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequestReadPhase {
    /// Nothing has arrived yet.
    FirstByte,
    /// Some of the request line or headers have arrived.
    Headers,
    /// The headers are complete and the body is still short.
    Body,
}

/// [`read_simple_http_request`] that calls `before_read` before every read. The hook can set a
/// socket deadline for the phase; returning `false` abandons the request.
fn read_simple_http_request_with<R: io::Read>(
    stream: &mut R,
    mut before_read: impl FnMut(&mut R, RequestReadPhase) -> bool,
) -> Option<(String, String, Vec<u8>)> {
    let mut raw = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() >= 64 * 1024 {
            return None;
        }
        let phase = if raw.is_empty() {
            RequestReadPhase::FirstByte
        } else {
            RequestReadPhase::Headers
        };
        if !before_read(stream, phase) {
            return None;
        }
        let n = match stream.read(&mut tmp) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        if n == 0 {
            if raw.is_empty() {
                return None;
            }
            break raw.len();
        }
        raw.extend_from_slice(&tmp[..n]);
    };
    let head_str = std::str::from_utf8(&raw[..header_end]).ok()?;
    let mut lines = head_str.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut content_len: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse::<usize>().ok()?;
        }
    }
    if content_len > 1024 * 1024 {
        return None;
    }
    let mut body = raw[header_end..].to_vec();
    body.truncate(content_len);
    while body.len() < content_len {
        if !before_read(stream, RequestReadPhase::Body) {
            return None;
        }
        let want = (content_len - body.len()).min(tmp.len());
        match stream.read(&mut tmp[..want]) {
            Ok(0) => return None,
            Ok(n) => body.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    Some((method, path, body))
}

/// Spawn a minimal plaintext `/healthz`, `/readyz`, optional `/topology`, and optional `POST /propose` HTTP listener for Raft or Compactor pods.
#[allow(clippy::type_complexity)]
type HealthCallback = Arc<dyn Fn() -> std::result::Result<String, String> + Send + Sync>;
type ProposeCallback = Arc<dyn Fn(&[u8]) -> (u16, String) + Send + Sync>;
type MetricsCallback = Arc<dyn Fn() -> String + Send + Sync>;

fn spawn_simple_health_server(
    bind: &str,
    role: &'static str,
    ready_fn: HealthCallback,
    topology_fn: Option<HealthCallback>,
    propose_fn: Option<ProposeCallback>,
    shutdown: Arc<AtomicBool>,
) -> Result<thread::JoinHandle<()>> {
    spawn_simple_health_server_with_metrics(
        bind,
        role,
        ready_fn,
        topology_fn,
        propose_fn,
        None,
        shutdown,
    )
}

fn spawn_simple_health_server_with_metrics(
    bind: &str,
    role: &'static str,
    ready_fn: HealthCallback,
    topology_fn: Option<HealthCallback>,
    propose_fn: Option<ProposeCallback>,
    extra_metrics_fn: Option<MetricsCallback>,
    shutdown: Arc<AtomicBool>,
) -> Result<thread::JoinHandle<()>> {
    let listener = TcpListener::bind(bind).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("cannot bind --health-bind {bind} for {role}: {e}"),
        )
    })?;
    spawn_simple_health_listener(
        listener,
        SimpleHealthHandlers {
            role,
            ready_fn,
            topology_fn,
            propose_fn,
            extra_metrics_fn,
        },
        shutdown,
    )
}

/// Connections a raft or compactor `--health-bind` listener holds at once (`TRA-111`).
const SIMPLE_HEALTH_MAX_CONNS: usize = 256;
/// Connections one non-loopback peer address may hold on that listener.
const SIMPLE_HEALTH_MAX_CONNS_PER_IP: usize = 64;
/// Connections a loopback address may hold, so local clients cannot take every slot.
const SIMPLE_HEALTH_MAX_CONNS_LOOPBACK: usize = 128;
/// `POST /propose` requests handled at once. Each can wait up to 10 s for a Raft commit.
const SIMPLE_HEALTH_MAX_PROPOSALS: usize = 16;
/// Deadlines measured from accept, never restarted per read: the first byte, the complete
/// request line and headers, and the whole request including a `/propose` body.
const SIMPLE_HEALTH_FIRST_BYTE_TIMEOUT: Duration = Duration::from_millis(750);
const SIMPLE_HEALTH_HEADER_TIMEOUT: Duration = Duration::from_millis(1500);
const SIMPLE_HEALTH_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Callbacks behind a raft or compactor probe listener.
struct SimpleHealthHandlers {
    role: &'static str,
    ready_fn: HealthCallback,
    topology_fn: Option<HealthCallback>,
    propose_fn: Option<ProposeCallback>,
    extra_metrics_fn: Option<MetricsCallback>,
}

/// One open probe connection, as the accept loop sees it.
struct SimpleProbeEntry {
    ip: std::net::IpAddr,
    accepted_at: Instant,
    /// Set once the client has sent a byte; only silent connections are evicted.
    got_bytes: Arc<AtomicBool>,
    /// A handle on the same socket, used to shut down an evicted connection.
    handle: TcpStream,
}

#[derive(Default)]
struct SimpleProbeState {
    next_id: u64,
    conns: HashMap<u64, SimpleProbeEntry>,
    per_ip: HashMap<std::net::IpAddr, usize>,
}

impl SimpleProbeState {
    fn remove(&mut self, id: u64) -> Option<SimpleProbeEntry> {
        let entry = self.conns.remove(&id)?;
        if let Some(count) = self.per_ip.get_mut(&entry.ip) {
            if *count <= 1 {
                self.per_ip.remove(&entry.ip);
            } else {
                *count -= 1;
            }
        }
        Some(entry)
    }

    /// The oldest connection that has sent nothing, from `ip` or from any address.
    fn oldest_silent(&self, ip: Option<std::net::IpAddr>) -> Option<u64> {
        self.conns
            .iter()
            .filter(|(_, e)| {
                ip.is_none_or(|ip| e.ip == ip) && !e.got_bytes.load(Ordering::Acquire)
            })
            .min_by_key(|(_, e)| e.accepted_at)
            .map(|(id, _)| *id)
    }

    /// Free a slot by closing a silent connection; its handler thread sees end of stream.
    fn evict_oldest_silent(&mut self, ip: Option<std::net::IpAddr>) -> bool {
        let Some(id) = self.oldest_silent(ip) else {
            return false;
        };
        if let Some(entry) = self.remove(id) {
            let _ = entry.handle.shutdown(std::net::Shutdown::Both);
        }
        true
    }
}

/// Open probe connections of one listener, capped per address and in total.
#[derive(Default)]
struct SimpleProbeRegistry {
    state: std::sync::Mutex<SimpleProbeState>,
}

/// A counted probe connection. Dropping it frees the slot unless it was evicted.
struct SimpleProbeSlot {
    registry: Arc<SimpleProbeRegistry>,
    id: u64,
    got_bytes: Arc<AtomicBool>,
}

impl Drop for SimpleProbeSlot {
    fn drop(&mut self) {
        if let Ok(mut state) = self.registry.state.lock() {
            let _ = state.remove(self.id);
        }
    }
}

impl SimpleProbeRegistry {
    /// Count a newly accepted connection, or return `None` to close it. At a cap, a silent
    /// connection is closed to make room: one from the same address at the per-address cap, any
    /// at the total cap. As in the `serve` probe reactor, a client can only evict its own idle
    /// sockets at the per-address cap.
    fn admit(
        self: &Arc<Self>,
        ip: std::net::IpAddr,
        stream: &TcpStream,
        accepted_at: Instant,
    ) -> Option<SimpleProbeSlot> {
        let handle = stream.try_clone().ok()?;
        let mut state = self.state.lock().ok()?;
        let ip_cap = if ip.is_loopback() {
            SIMPLE_HEALTH_MAX_CONNS_LOOPBACK
        } else {
            SIMPLE_HEALTH_MAX_CONNS_PER_IP
        };
        if state.per_ip.get(&ip).copied().unwrap_or(0) >= ip_cap
            && !state.evict_oldest_silent(Some(ip))
        {
            return None;
        }
        if state.conns.len() >= SIMPLE_HEALTH_MAX_CONNS && !state.evict_oldest_silent(None) {
            return None;
        }
        let id = state.next_id;
        state.next_id = state.next_id.wrapping_add(1);
        let got_bytes = Arc::new(AtomicBool::new(false));
        state.conns.insert(
            id,
            SimpleProbeEntry {
                ip,
                accepted_at,
                got_bytes: got_bytes.clone(),
                handle,
            },
        );
        *state.per_ip.entry(ip).or_insert(0) += 1;
        drop(state);
        Some(SimpleProbeSlot {
            registry: self.clone(),
            id,
            got_bytes,
        })
    }
}

/// Holds one of the `SIMPLE_HEALTH_MAX_PROPOSALS` proposal slots until dropped.
struct ProposalSlot<'a>(&'a AtomicUsize);

impl Drop for ProposalSlot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_proposal_slot(in_flight: &AtomicUsize) -> Option<ProposalSlot<'_>> {
    let mut current = in_flight.load(Ordering::Acquire);
    loop {
        if current >= SIMPLE_HEALTH_MAX_PROPOSALS {
            return None;
        }
        match in_flight.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return Some(ProposalSlot(in_flight)),
            Err(actual) => current = actual,
        }
    }
}

/// Set the socket read timeout to what is left of the phase's deadline from accept. `false`
/// once that deadline has passed.
fn simple_probe_read_deadline(
    stream: &mut TcpStream,
    accepted_at: Instant,
    phase: RequestReadPhase,
) -> bool {
    let limit = match phase {
        RequestReadPhase::FirstByte => SIMPLE_HEALTH_FIRST_BYTE_TIMEOUT,
        RequestReadPhase::Headers => SIMPLE_HEALTH_HEADER_TIMEOUT,
        RequestReadPhase::Body => SIMPLE_HEALTH_REQUEST_TIMEOUT,
    };
    let left = (accepted_at + limit).saturating_duration_since(Instant::now());
    !left.is_zero() && stream.set_read_timeout(Some(left)).is_ok()
}

/// Build the full HTTP response for one raft or compactor probe request.
fn simple_health_response(
    h: &SimpleHealthHandlers,
    req_method: &str,
    req_path: &str,
    req_body: &[u8],
    proposals: &AtomicUsize,
) -> String {
    let role = h.role;
    let path_only = req_path.split('?').next().unwrap_or(req_path);
    let (code, text, ct, body) = if req_method == "POST" && path_only == "/propose" {
        if let Some(ref pf) = h.propose_fn {
            if let Some(_slot) = try_acquire_proposal_slot(proposals) {
                let (c, b) = pf(req_body);
                let reason = match c {
                    200 => "OK",
                    400 => "Bad Request",
                    503 => "Service Unavailable",
                    _ => "Error",
                };
                (c, reason, "application/json", b)
            } else {
                (
                    503,
                    "Service Unavailable",
                    "application/json",
                    r#"{"error":"too many concurrent proposals"}"#.into(),
                )
            }
        } else {
            (
                404,
                "Not Found",
                "application/json",
                r#"{"error":"propose not supported"}"#.into(),
            )
        }
    } else if path_only == "/topology" {
        if let Some(ref tf) = h.topology_fn {
            match tf() {
                Ok(json_body) => (200, "OK", "application/json", json_body),
                Err(err) => (
                    503,
                    "Service Unavailable",
                    "application/json",
                    format!(r#"{{"error":"{err}"}}"#),
                ),
            }
        } else {
            (
                404,
                "Not Found",
                "application/json",
                r#"{"error":"topology not supported"}"#.into(),
            )
        }
    } else if path_only == "/readyz" {
        match (h.ready_fn)() {
            Ok(info) => (
                200,
                "OK",
                "application/json",
                format!(r#"{{"status":"ready","role":"{role}","info":{info}}}"#),
            ),
            Err(err) => (
                503,
                "Service Unavailable",
                "application/json",
                format!(r#"{{"status":"not_ready","role":"{role}","error":"{err}"}}"#),
            ),
        }
    } else if path_only == "/health" || path_only == "/healthz" {
        (
            200,
            "OK",
            "application/json",
            format!(r#"{{"status":"ok","role":"{role}"}}"#),
        )
    } else if path_only == "/metrics" {
        let ready_val = if (h.ready_fn)().is_ok() { 1 } else { 0 };
        let mut prom = format!(
            "# HELP trajectdb_component_ready Whether TrajectDB {role} component is ready \
             (1=ready, 0=not_ready)\n\
             # TYPE trajectdb_component_ready gauge\n\
             trajectdb_component_ready{{role=\"{role}\"}} {ready_val}\n"
        );
        if let Some(ref mf) = h.extra_metrics_fn {
            prom.push_str(&mf());
        }
        (200, "OK", "text/plain; version=0.0.4", prom)
    } else {
        (
            404,
            "Not Found",
            "application/json",
            format!(r#"{{"error":"not found","path":"{path_only}"}}"#),
        )
    };
    format!(
        "HTTP/1.1 {code} {text}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    )
}

/// A probe socket reader that marks the connection as having sent data as soon as any read
/// returns bytes (`TRA-111`). A request that arrives whole in the first read is then never
/// taken for a silent connection and evicted while it is being answered.
struct MarkOnRead<'a> {
    stream: &'a mut TcpStream,
    got_bytes: &'a AtomicBool,
}

impl Read for MarkOnRead<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.stream.read(buf)?;
        if n > 0 {
            self.got_bytes.store(true, Ordering::Release);
        }
        Ok(n)
    }
}

/// Read one request on its own thread, with deadlines from accept, and answer it.
fn serve_simple_health_conn(
    mut stream: TcpStream,
    slot: SimpleProbeSlot,
    accepted_at: Instant,
    h: &SimpleHealthHandlers,
    proposals: &AtomicUsize,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let mut reader = MarkOnRead {
        stream: &mut stream,
        got_bytes: &slot.got_bytes,
    };
    let request = read_simple_http_request_with(&mut reader, |r, phase| {
        simple_probe_read_deadline(r.stream, accepted_at, phase)
    });
    let Some((req_method, req_path, req_body)) = request else {
        return;
    };
    // The request is complete; the connection is no longer an eviction candidate.
    slot.got_bytes.store(true, Ordering::Release);
    let resp = simple_health_response(h, &req_method, &req_path, &req_body, proposals);
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
    drop(slot);
}

/// Accept probe connections on `listener` until `shutdown` is set (`TRA-111`). The accept loop
/// never reads from a connection: each one is served on its own thread, so a client that sends
/// slowly or not at all, a slow `/metrics` scrape or a `/propose` waiting for a Raft commit
/// never delays another probe. Every connection has one first-byte and one header deadline
/// from accept, and connections over the caps are closed instead of queued.
fn spawn_simple_health_listener(
    listener: TcpListener,
    handlers: SimpleHealthHandlers,
    shutdown: Arc<AtomicBool>,
) -> Result<thread::JoinHandle<()>> {
    listener.set_nonblocking(true)?;
    let role = handlers.role;
    let handlers = Arc::new(handlers);
    let registry = Arc::new(SimpleProbeRegistry::default());
    let proposals = Arc::new(AtomicUsize::new(0));
    let j = thread::Builder::new()
        .name(format!("trajectdb-{role}-health"))
        .spawn(move || {
            while !shutdown.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, peer)) => {
                        let accepted_at = Instant::now();
                        let Some(slot) = registry.admit(peer.ip(), &stream, accepted_at) else {
                            drop(stream);
                            continue;
                        };
                        let h = handlers.clone();
                        let p = proposals.clone();
                        // If the thread cannot start, the closure drops the stream and the slot.
                        let _ = thread::Builder::new()
                            .name(format!("trajectdb-{role}-probe"))
                            .spawn(move || {
                                serve_simple_health_conn(stream, slot, accepted_at, &h, &p);
                            });
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => thread::sleep(Duration::from_millis(20)),
                }
            }
        })?;
    Ok(j)
}

/// Dedicated concurrent mTLS/HTTPS `/topology` server for Raft control-plane nodes so shard ring
/// updates are NEVER served over plaintext HTTP when TLS is active, and slow/idle sockets never
/// stall healthy Coordinators (bounded 16-worker pool + 128-slot queue + 1s handshake deadline).
#[allow(clippy::type_complexity)]
fn spawn_tls_topology_server(
    bind: &str,
    tls_srv: TlsServerConfig,
    topology_fn: Arc<dyn Fn() -> std::result::Result<String, String> + Send + Sync>,
    propose_fn: Arc<dyn Fn(&[u8]) -> (u16, String) + Send + Sync>,
    shutdown: Arc<AtomicBool>,
) -> Result<thread::JoinHandle<()>> {
    let listener = TcpListener::bind(bind).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("cannot bind --topology-bind {bind} for raft TLS topology: {e}"),
        )
    })?;
    listener.set_nonblocking(true)?;
    let (tx, rx) = std::sync::mpsc::sync_channel::<std::net::TcpStream>(128);
    let rx = Arc::new(std::sync::Mutex::new(rx));
    let mut workers = Vec::with_capacity(16);
    for wi in 0..16 {
        let rx_w = rx.clone();
        let tls_w = tls_srv.clone();
        let topo_w = topology_fn.clone();
        let prop_w = propose_fn.clone();
        workers.push(
            thread::Builder::new()
                .name(format!("trajectdb-raft-topo-{wi}"))
                .spawn(move || loop {
                    let s = {
                        let Ok(g) = rx_w.lock() else {
                            break;
                        };
                        match g.recv() {
                            Ok(s) => s,
                            Err(_) => break,
                        }
                    };
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                    let deadline = std::time::Instant::now() + Duration::from_millis(1000);
                    let Ok(mut stream) = tls_w.accept_with_deadline(s, deadline) else {
                        continue;
                    };
                    let Some((req_method, req_path, req_body)) =
                        read_simple_http_request(&mut stream)
                    else {
                        continue;
                    };
                    let path_only = req_path.split('?').next().unwrap_or(&req_path);
                    let (code, text, body) = if req_method == "POST" && path_only == "/propose" {
                        let (c, b) = prop_w(&req_body);
                        let reason = match c {
                            200 => "OK",
                            400 => "Bad Request",
                            503 => "Service Unavailable",
                            _ => "Error",
                        };
                        (c, reason, b)
                    } else if path_only == "/topology" {
                        match topo_w() {
                            Ok(json_body) => (200, "OK", json_body),
                            Err(err) => (
                                503,
                                "Service Unavailable",
                                format!(r#"{{"error":"{err}"}}"#),
                            ),
                        }
                    } else {
                        (
                            404,
                            "Not Found",
                            format!(r#"{{"error":"not found","path":"{path_only}"}}"#),
                        )
                    };
                    let resp = format!(
                        "HTTP/1.1 {code} {text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                })?,
        );
    }
    let j = thread::Builder::new()
        .name("trajectdb-raft-topology-tls".into())
        .spawn(move || {
            while !shutdown.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((s, _)) => {
                        let _ = tx.try_send(s);
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => thread::sleep(Duration::from_millis(20)),
                }
            }
            drop(tx);
            for w in workers {
                let _ = w.join();
            }
        })?;
    Ok(j)
}

/// Dedicated plaintext `/healthz`, `/readyz`, and `/metrics` listener for `trajectdb reader`
/// emitting `trajectdb_component_ready{role="reader"}` alongside engine Prometheus metrics and
/// flipping `/readyz -> 503 Service Unavailable` immediately upon graceful drain or while starting,
/// and while any mounted shard has a degraded audit ledger or failing OIDC settings reloads.
fn spawn_reader_health_server(
    bind: &str,
    groups_slot: Arc<std::sync::OnceLock<(Arc<ReaderGroups>, Vec<usize>)>>,
    draining: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
) -> Result<(String, thread::JoinHandle<()>)> {
    let listener = TcpListener::bind(bind).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("cannot bind --health-bind {bind} for reader: {e}"),
        )
    })?;
    let local_addr = listener.local_addr()?.to_string();
    listener.set_nonblocking(true)?;
    let j = thread::Builder::new()
        .name("trajectdb-reader-health".into())
        .spawn(move || {
            let handler = Arc::new(move |req: &trajectdb::server::http::HttpRequest| {
                let path_only = req.path.as_str();
                let is_draining = draining.load(Ordering::Acquire);
                if path_only == "/health" || path_only == "/healthz" || path_only == "/ping" {
                    trajectdb::server::http::HttpResponse::json(
                        200,
                        r#"{"status":"ok","role":"reader"}"#.to_string(),
                    )
                } else if path_only == "/readyz" || path_only == "/ready" {
                    if is_draining {
                        trajectdb::server::http::HttpResponse::json(
                            503,
                            r#"{"status":"draining","role":"reader"}"#.to_string(),
                        )
                        .with_header("Retry-After", "5")
                    } else if let Some(reason) = groups_slot.get().and_then(|(groups, ids)| {
                        trajectdb::server::http::reader_groups_not_ready_reason(groups, ids)
                    }) {
                        // A degraded audit ledger or OIDC settings that keep failing to reload
                        // on any mounted shard take the whole reader out of service.
                        trajectdb::server::http::HttpResponse::json(
                            503,
                            format!(
                                r#"{{"status":"not_ready","role":"reader","reason":{}}}"#,
                                JsonValue::String(reason).to_canonical_string()
                            ),
                        )
                    } else if let Some((groups, ids)) = groups_slot.get() {
                        let mounted_shards = ids.len();
                        let shard_epochs: Vec<String> = ids
                            .iter()
                            .map(|id| {
                                reader_replica(*id, &groups[id])
                                    .map_or(0, TrajectDb::reader_manifest_epoch)
                                    .to_string()
                            })
                            .collect();
                        let epoch = shard_epochs.first().map_or("0", String::as_str);
                        trajectdb::server::http::HttpResponse::json(
                            200,
                            format!(
                                r#"{{"status":"ready","role":"reader","manifest_epoch":{epoch},"mounted_shards":{mounted_shards},"shard_manifest_epochs":[{}]}}"#,
                                shard_epochs.join(",")
                            ),
                        )
                    } else {
                        trajectdb::server::http::HttpResponse::json(
                            503,
                            r#"{"status":"starting","role":"reader"}"#.to_string(),
                        )
                        .with_header("Retry-After", "5")
                    }
                } else if path_only == "/metrics" {
                    if let Some((groups, ids)) = groups_slot.get() {
                        let prom = trajectdb::server::http::render_reader_groups_prometheus_metrics(
                            groups,
                            ids,
                            is_draining,
                        );
                        trajectdb::server::http::HttpResponse::bytes(
                            200,
                            "text/plain; version=0.0.4; charset=utf-8",
                            prom.into_bytes(),
                        )
                    } else {
                        trajectdb::server::http::HttpResponse::json(
                            503,
                            r#"{"status":"starting","role":"reader"}"#.to_string(),
                        )
                        .with_header("Retry-After", "2")
                    }
                } else {
                    trajectdb::server::http::HttpResponse::json(
                        404,
                        format!(r#"{{"error":"not found","path":"{path_only}"}}"#),
                    )
                }
            });
            trajectdb::server::http::run_custom_health_probe_listener(listener, shutdown, handler);
        })?;
    Ok((local_addr, j))
}

/// Minimum interval between forced JWKS refreshes on the coordinator's OIDC verifier.
const COORDINATOR_JWKS_FORCE_REFRESH_COOLDOWN_SECS: u64 = 30;

/// Build the coordinator's OIDC verifier, shared by its HTTP, PGwire and ClickHouse TCP
/// listeners. The HTTP listener verifies every JWT before decoding the request body, so a flood
/// of tokens with unknown `kid`s reaches this verifier directly: it allows at most one forced
/// JWKS refresh per 30 seconds (refreshes are already single-flight). The verifier also waits this
/// long before retrying a failed TTL or startup fetch, so after a JWKS outage, or for a newly
/// rotated key, the coordinator can refuse JWTs for up to 30 seconds. It does not fetch the JWKS;
/// `build_coordinator_oidc_verifier` does that at startup.
fn new_coordinator_oidc_verifier(
    oc: Option<OidcConfig>,
    allow_loopback_jwks: bool,
) -> Arc<OidcVerifier> {
    let v = OidcVerifier::new(oc).with_allow_loopback_jwks(allow_loopback_jwks);
    v.set_jwks_force_refresh_cooldown_secs(COORDINATOR_JWKS_FORCE_REFRESH_COOLDOWN_SECS);
    Arc::new(v)
}

/// The coordinator's Multi-Raft reader staleness bound in milliseconds from the raw
/// `--reader-max-staleness-ms` value: [`DEFAULT_READER_MAX_STALENESS_MS`] when it is not given,
/// and 0 (unbounded) only when asked for.
///
/// [`DEFAULT_READER_MAX_STALENESS_MS`]: trajectdb::cluster::coordinator::DEFAULT_READER_MAX_STALENESS_MS
fn coordinator_reader_max_staleness_ms(raw: Option<String>) -> Result<u64> {
    let Some(raw) = raw else {
        return Ok(trajectdb::cluster::coordinator::DEFAULT_READER_MAX_STALENESS_MS);
    };
    raw.trim().parse::<u64>().map_err(|_| {
        DbError::InvalidArgument(format!(
            "invalid --reader-max-staleness-ms '{raw}' (expected milliseconds, 0 = unbounded)"
        ))
    })
}

/// The coordinator's own OIDC verifier, used by its HTTP, ClickHouse Native TCP and PGwire
/// listeners, with the forced-refresh cooldown of `new_coordinator_oidc_verifier` and the
/// startup JWKS fetch. It exists whether or not `cfg` holds a configuration, so settings applied
/// later through `POST /api/v1/security/oidc` reach those listeners on a coordinator that started
/// without OIDC, and keep the same cooldown.
fn build_coordinator_oidc_verifier(
    cfg: Option<OidcConfig>,
    allow_loopback_jwks: bool,
) -> Arc<OidcVerifier> {
    let has_uri = cfg
        .as_ref()
        .and_then(|c| c.jwks_uri.as_deref())
        .is_some_and(|u| !u.trim().is_empty());
    let verifier = new_coordinator_oidc_verifier(cfg, allow_loopback_jwks);
    if has_uri {
        let _ = verifier.refresh_jwks_from_uri();
    }
    verifier
}

/// Hook that applies OIDC settings every shard accepted to the coordinator's own `verifier`,
/// saving them under `directory` when one is given (`None` restores `startup`). Installed on
/// every coordinator, including one started without OIDC.
fn coordinator_oidc_apply_hook(
    verifier: Arc<OidcVerifier>,
    directory: Option<PathBuf>,
    startup: Option<OidcConfig>,
    ring: Option<KeyRing>,
    has_raft_control_plane: bool,
) -> trajectdb::cluster::coordinator::CoordinatorOidcApply {
    Arc::new(move |next: Option<OidcConfig>| {
        let applied = TrajectDb::apply_coordinator_oidc_settings(
            directory.as_deref(),
            &verifier,
            startup.as_ref(),
            next,
            ring.as_ref(),
        );
        // Warn only about a change that actually applied in memory only.
        if applied.is_ok() && directory.is_none() && !has_raft_control_plane {
            eprintln!(
                "[trajectdb-coord] warning: OIDC settings posted through this coordinator apply to its HTTP, ClickHouse TCP and PGwire listeners in memory only; pass --state-dir / TRAJECTDB_STATE_DIR (or --raft-dir / --raft-endpoints) to keep them across a restart"
            );
        }
        applied
    })
}

/// Wrapper around Coordinator's `CoordinatorClickHouseHandler` that validates OIDC JWTs (with live
/// `jwks_uri` TTL & unknown-`kid` auto-refresh), binds verified bearer tokens to each authenticated
/// principal for shard forwarding with `exp` enforcement, and preserves API-key forwarding. On a
/// coordinator that started without OIDC settings, while the verifier holds no configuration, it
/// hands authentication to the plain handler unchanged.
struct OidcAwareClickHouseHandler {
    inner: Arc<trajectdb::cluster::coordinator::CoordinatorClickHouseHandler>,
    oidc: Arc<OidcVerifier>,
    /// Whether the coordinator held OIDC settings when it started.
    started_with_oidc: bool,
}

impl OidcAwareClickHouseHandler {
    /// `started_with_oidc` is whether the verifier held OIDC settings when the coordinator
    /// started, captured before its HTTP listener could accept a settings POST. Reading the
    /// verifier here instead would let a reset that lands before the wrapper is built turn a
    /// coordinator that started with OIDC into one that defers to the wrapped handler.
    fn new(
        inner: Arc<trajectdb::cluster::coordinator::CoordinatorClickHouseHandler>,
        oidc: Arc<OidcVerifier>,
        started_with_oidc: bool,
    ) -> Self {
        Self {
            inner,
            oidc,
            started_with_oidc,
        }
    }
}

impl ClickHouseTcpHandler for OidcAwareClickHouseHandler {
    fn authenticate(
        &self,
        supplied_key: Option<&str>,
    ) -> std::result::Result<AuthenticatedPrincipal, HttpAuthFailure> {
        // A coordinator always installs this wrapper so a later POST /api/v1/security/oidc can
        // configure it. A coordinator that started without OIDC settings behaves exactly like
        // the wrapped handler while its verifier holds none. One that started with OIDC
        // settings keeps requiring a credential whatever the verifier holds.
        if !self.started_with_oidc && !self.oidc.is_configured() {
            return self.inner.authenticate(supplied_key);
        }
        let trimmed = supplied_key.map(str::trim).filter(|s| !s.is_empty());
        if let Some(tok) = trimmed
            && OidcVerifier::looks_like_jwt(tok)
        {
            let claims = self
                .oidc
                .verify_jwt(tok)
                .map_err(|e| HttpAuthFailure::Unauthorized(format!("OIDC JWT rejected: {e}")))?;
            if !claims.is_admin && claims.tenant_id.is_none() {
                return Err(HttpAuthFailure::Forbidden(format!(
                    "forbidden: OIDC role '{}' is not allowlisted in admin_roles and token carries no tenant scope",
                    claims.role
                )));
            }
            let actor = format!("oidc:{}", claims.sub);
            let tenant_scopes = claims
                .tenant_id
                .as_ref()
                .map(|t| vec![format!("rls:{}={t}", claims.tenant_rls_column)])
                .unwrap_or_default();
            return Ok(AuthenticatedPrincipal {
                actor,
                resolved_role: if claims.is_admin && claims.tenant_id.is_none() {
                    None
                } else {
                    Some(claims.role)
                },
                is_admin: claims.is_admin && claims.tenant_id.is_none(),
                is_superuser: claims.is_admin && claims.tenant_id.is_none(),
                can_write: claims.can_write || (claims.is_admin && claims.tenant_id.is_none()),
                unscoped_single_tenant: false,
                tenant_scopes,
                auth_method: "oidc_jwt",
                forwarding_credential: Some(self.inner.verified_bearer_credential(tok, claims.exp)),
            });
        }
        if trimmed.is_none() {
            return Err(HttpAuthFailure::Unauthorized(
                "OIDC JWT or API key required".into(),
            ));
        }
        self.inner.authenticate(supplied_key)
    }

    fn execute_query(
        &self,
        sql: &str,
        principal: &AuthenticatedPrincipal,
    ) -> Result<QueryResult> {
        self.inner.execute_query(sql, principal)
    }

    fn execute_query_in_database(
        &self,
        sql: &str,
        principal: &AuthenticatedPrincipal,
        session_id: &str,
        database: &str,
    ) -> Result<QueryResult> {
        self.inner.execute_query_in_database(sql, principal, session_id, database)
    }

    fn execute_query_in_database_cancellable(
        &self,
        sql: &str,
        principal: &AuthenticatedPrincipal,
        session_id: &str,
        database: &str,
        cancel: Arc<AtomicBool>,
    ) -> Result<QueryResult> {
        self.inner.execute_query_in_database_cancellable(
            sql, principal, session_id, database, cancel,
        )
    }

    fn column_types_hint(&self, res: &QueryResult, sql_hint: Option<&str>) -> Vec<String> {
        self.inner.column_types_hint(res, sql_hint)
    }

    fn column_types_hint_in_database(
        &self,
        res: &QueryResult,
        sql_hint: Option<&str>,
        principal: &AuthenticatedPrincipal,
        database: &str,
    ) -> Vec<String> {
        self.inner
            .column_types_hint_in_database(res, sql_hint, principal, database)
    }

    fn describe_insert_target(
        &self,
        table: &str,
        requested_cols: &[String],
        principal: &AuthenticatedPrincipal,
    ) -> Result<Vec<(String, ChType)>> {
        self.inner
            .describe_insert_target(table, requested_cols, principal)
    }

    fn execute_insert(
        &self,
        table: &str,
        rows: Vec<JsonValue>,
        principal: &AuthenticatedPrincipal,
    ) -> Result<usize> {
        self.inner.execute_insert(table, rows, principal)
    }
}

/// Default global concurrent PGwire frame allocation budget (64 MiB) across all coordinator sessions.
const COORD_PGWIRE_MAX_CONCURRENT_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// RAII reservation guard for coordinator PGwire frame allocations.
struct PgFrameMemoryGuard {
    budget: Arc<AtomicUsize>,
    reserved: usize,
}

impl PgFrameMemoryGuard {
    fn try_acquire(budget: &Arc<AtomicUsize>, bytes: usize, max_bytes: usize) -> Option<Self> {
        if bytes > max_bytes {
            return None;
        }
        let mut cur = budget.load(Ordering::Acquire);
        loop {
            let next = cur.checked_add(bytes)?;
            if next > max_bytes {
                return None;
            }
            match budget.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Self {
                        budget: Arc::clone(budget),
                        reserved: bytes,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for PgFrameMemoryGuard {
    fn drop(&mut self) {
        self.budget.fetch_sub(self.reserved, Ordering::Release);
    }
}

fn pg_read_exact_poll(
    stream: &mut MaybeTlsStream,
    buf: &mut [u8],
    stop_a: &AtomicBool,
    stop_b: Option<&AtomicBool>,
    deadline: Instant,
) -> io::Result<()> {
    let mut offset = 0usize;
    while offset < buf.len() {
        if stop_a.load(Ordering::Acquire) || stop_b.is_some_and(|b| b.load(Ordering::Acquire)) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "coordinator PGwire shutting down or draining",
            ));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "coordinator PGwire read timed out",
            ));
        }
        match stream.read(&mut buf[offset..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF",
                ));
            }
            Ok(n) => offset += n,
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Lightweight PostgreSQL Wire Protocol v3.0 TCP listener for `trajectdb coordinator --pg-bind`
/// backed by the Coordinator's distributed SQL handler (`ClickHouseTcpHandler`), supporting TLS
/// `SSLRequest`, API-key/OIDC authentication, SimpleQuery execution, and zero-drop `begin_drain()`.
struct CoordinatorPgWireHandle {
    addr: String,
    draining: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    accept_stopped: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
    join: Option<thread::JoinHandle<()>>,
}

impl CoordinatorPgWireHandle {
    fn begin_drain(&self) {
        self.draining.store(true, Ordering::SeqCst);
        // [RT2-P1-14] Never fall back silently to 127.0.0.1:5432 if `self.addr` is unparseable!
        if let Ok(sock_addr) = self.addr.parse::<std::net::SocketAddr>() {
            let _ = TcpStream::connect_timeout(&sock_addr, Duration::from_millis(100));
        }
        let deadline = Instant::now() + Duration::from_millis(100);
        while !self.accept_stopped.load(Ordering::Acquire) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(2));
        }
    }

    fn stop(mut self) {
        self.draining.store(true, Ordering::SeqCst);
        self.shutdown.store(true, Ordering::SeqCst);
        if let Ok(sock_addr) = self.addr.parse::<std::net::SocketAddr>() {
            let _ = TcpStream::connect_timeout(&sock_addr, Duration::from_millis(100));
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while self.active_conns.load(Ordering::Acquire) > 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
    }
}

fn pg_write_msg(w: &mut MaybeTlsStream, tag: u8, payload: &[u8]) -> io::Result<()> {
    let len = (payload.len() + 4) as u32;
    w.write_all(&[tag])?;
    w.write_all(&len.to_be_bytes())?;
    w.write_all(payload)?;
    Ok(())
}

fn pg_write_error(w: &mut MaybeTlsStream, code: &str, msg: &str) -> io::Result<()> {
    let mut p = Vec::with_capacity(msg.len() + 32);
    p.push(b'S');
    p.extend_from_slice(b"ERROR\0");
    p.push(b'C');
    p.extend_from_slice(code.as_bytes());
    p.push(0);
    p.push(b'M');
    p.extend_from_slice(msg.as_bytes());
    p.push(0);
    p.push(0);
    pg_write_msg(w, b'E', &p)
}

fn pg_write_error_and_close(w: &mut MaybeTlsStream, code: &str, msg: &str) {
    let _ = pg_write_error(w, code, msg);
    let _ = w.flush();
    // Send TCP FIN before dropping so peers reliably receive the PG ErrorResponse instead of RST
    // when unread payload bytes remain in the kernel receive buffer.
    if let MaybeTlsStream::Plain(tcp) = w {
        let _ = tcp.shutdown(std::net::Shutdown::Write);
        let _ = tcp.set_read_timeout(Some(Duration::from_millis(20)));
        let mut scratch = [0u8; 1024];
        let mut drained = 0usize;
        while drained < 8192 {
            match tcp.read(&mut scratch) {
                Ok(0) | Err(_) => break,
                Ok(n) => drained += n,
            }
        }
    }
}

fn pg_write_param_status(w: &mut MaybeTlsStream, k: &str, v: &str) -> io::Result<()> {
    let mut p = Vec::with_capacity(k.len() + v.len() + 2);
    p.extend_from_slice(k.as_bytes());
    p.push(0);
    p.extend_from_slice(v.as_bytes());
    p.push(0);
    pg_write_msg(w, b'S', &p)
}

fn pg_format_cell(v: &JsonValue) -> Option<String> {
    match v {
        JsonValue::Null => None,
        JsonValue::Bool(b) => Some(if *b { "t".into() } else { "f".into() }),
        JsonValue::Int(i) => Some(i.to_string()),
        JsonValue::Float(f) => Some(format!("{f}")),
        JsonValue::String(s) => Some(s.clone()),
        other => Some(other.to_canonical_string()),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_coordinator_pg_session(
    raw_stream: TcpStream,
    handler: Arc<dyn ClickHouseTcpHandler>,
    tls: Option<TlsServerConfig>,
    require_password: bool,
    draining: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    frame_mem_bytes: Arc<AtomicUsize>,
    max_frame_mem_bytes: usize,
) {
    let _ = raw_stream.set_nonblocking(false);
    // Use short read timeout so startup and idle loops promptly observe `shutdown`/`draining`.
    let _ = raw_stream.set_read_timeout(Some(Duration::from_millis(200)));
    let _ = raw_stream.set_write_timeout(Some(Duration::from_secs(30)));
    let mut stream = MaybeTlsStream::Plain(raw_stream);

    // Handle at most one optional SSLRequest before StartupMessage (`[RT2-P1-14]`)
    let mut startup_params: HashMap<String, String> = HashMap::new();
    let mut startup_gucs: Vec<(String, String)> = Vec::new();
    let mut negotiated_tls = false;
    let mut ssl_requests_seen = 0u8;
    let startup_deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if shutdown.load(Ordering::Acquire) || draining.load(Ordering::Acquire) {
            return;
        }
        let mut hdr = [0u8; 8];
        if pg_read_exact_poll(
            &mut stream,
            &mut hdr,
            &shutdown,
            Some(&draining),
            startup_deadline,
        )
        .is_err()
        {
            return;
        }
        let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let code = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        if code == 80877103 && len == 8 {
            if ssl_requests_seen >= 1 || negotiated_tls {
                let _ = pg_write_error(
                    &mut stream,
                    "08P01",
                    "duplicate SSLRequest rejected by coordinator PGwire",
                );
                let _ = stream.flush();
                return;
            }
            ssl_requests_seen += 1;
            if let Some(ref tls_cfg) = tls {
                if stream.write_all(b"S").is_err() || stream.flush().is_err() {
                    return;
                }
                let MaybeTlsStream::Plain(tcp) = stream else {
                    return;
                };
                let deadline = Instant::now() + Duration::from_secs(5);
                let Ok(tls_stream) = tls_cfg.accept_with_deadline(tcp, deadline) else {
                    return;
                };
                stream = tls_stream;
                let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                negotiated_tls = true;
                continue;
            } else {
                if stream.write_all(b"N").is_err() || stream.flush().is_err() {
                    return;
                }
                continue;
            }
        }
        if code == 80877102 {
            // CancelRequest: close cleanly
            return;
        }
        if code != 196608 || !(8..=65536).contains(&len) {
            let _ = pg_write_error(&mut stream, "0A000", "unsupported PostgreSQL startup protocol");
            let _ = stream.flush();
            return;
        }
        if tls.is_some() && !negotiated_tls {
            let _ = pg_write_error(&mut stream, "28000", "TLS required by coordinator PGwire");
            let _ = stream.flush();
            return;
        }
        let body_len = len - 8;
        let Some(_startup_guard) =
            PgFrameMemoryGuard::try_acquire(&frame_mem_bytes, body_len, max_frame_mem_bytes)
        else {
            pg_write_error_and_close(
                &mut stream,
                "53200",
                "coordinator PGwire frame memory budget exceeded",
            );
            return;
        };
        let mut body = vec![0u8; body_len];
        if pg_read_exact_poll(
            &mut stream,
            &mut body,
            &shutdown,
            Some(&draining),
            startup_deadline,
        )
        .is_err()
        {
            return;
        }
        let parts: Vec<&[u8]> = body.split(|&b| b == 0).collect();
        let mut idx = 0usize;
        while idx + 1 < parts.len() && !parts[idx].is_empty() {
            let k = String::from_utf8_lossy(parts[idx]).to_string();
            let v = String::from_utf8_lossy(parts[idx + 1]).to_string();
            startup_gucs.push((k.clone(), v.clone()));
            startup_params.insert(k, v);
            idx += 2;
        }
        break;
    }

    let user = startup_params.get("user").cloned();
    let initial_auth = if require_password {
        None
    } else {
        handler.authenticate(None).ok()
    };
    let principal = match initial_auth {
        Some(p) => p,
        None => {
            // Request cleartext password (API key or OIDC JWT) when --pg-require-password is set
            // or unauthenticated startup auth failed.
            if pg_write_msg(&mut stream, b'R', &3u32.to_be_bytes()).is_err()
                || stream.flush().is_err()
            {
                return;
            }
            let auth_deadline = Instant::now() + Duration::from_secs(30);
            let mut tag = [0u8; 1];
            let mut len_buf = [0u8; 4];
            if pg_read_exact_poll(
                &mut stream,
                &mut tag,
                &shutdown,
                Some(&draining),
                auth_deadline,
            )
            .is_err()
                || tag[0] != b'p'
                || pg_read_exact_poll(
                    &mut stream,
                    &mut len_buf,
                    &shutdown,
                    Some(&draining),
                    auth_deadline,
                )
                .is_err()
            {
                return;
            }
            let plen = u32::from_be_bytes(len_buf) as usize;
            if !(4..=65536).contains(&plen) {
                return;
            }
            let pw_len = plen - 4;
            let Some(_pw_guard) =
                PgFrameMemoryGuard::try_acquire(&frame_mem_bytes, pw_len, max_frame_mem_bytes)
            else {
                pg_write_error_and_close(
                    &mut stream,
                    "53200",
                    "coordinator PGwire frame memory budget exceeded",
                );
                return;
            };
            let mut pbuf = vec![0u8; pw_len];
            if pg_read_exact_poll(
                &mut stream,
                &mut pbuf,
                &shutdown,
                Some(&draining),
                auth_deadline,
            )
            .is_err()
            {
                return;
            }
            let pw = String::from_utf8_lossy(&pbuf)
                .trim_end_matches('\0')
                .to_string();
            if require_password && pw.is_empty() {
                let _ = pg_write_error(&mut stream, "28P01", "password authentication required");
                let _ = stream.flush();
                return;
            }
            let candidate = if !pw.is_empty() {
                Some(pw.as_str())
            } else {
                user.as_deref()
            };
            match handler.authenticate(candidate) {
                Ok(p) => p,
                Err(_) => {
                    let _ = pg_write_error(&mut stream, "28P01", "authentication failed");
                    let _ = stream.flush();
                    return;
                }
            }
        }
    };

    if let Err(msg) = trajectdb::server::pgwire::validate_pg_startup_client_encoding(&startup_gucs)
    {
        let _ = pg_write_error(&mut stream, "22023", msg);
        let _ = stream.flush();
        return;
    }
    if let Err(msg) = trajectdb::server::pgwire::validate_pg_startup_no_role_change(&startup_gucs) {
        let _ = pg_write_error(&mut stream, "0A000", msg);
        let _ = stream.flush();
        return;
    }

    if pg_write_msg(&mut stream, b'R', &0u32.to_be_bytes()).is_err()
        || pg_write_param_status(&mut stream, "server_version", "16.0 (TrajectDB Coordinator)").is_err()
        || pg_write_param_status(&mut stream, "client_encoding", "UTF8").is_err()
        || pg_write_param_status(&mut stream, "TimeZone", "UTC").is_err()
        || pg_write_param_status(&mut stream, "standard_conforming_strings", "on").is_err()
        || pg_write_msg(&mut stream, b'K', &[0, 0, 0, 1, 0, 0, 0, 1]).is_err()
        || pg_write_msg(&mut stream, b'Z', b"I").is_err()
        || stream.flush().is_err()
    {
        return;
    }

    // Once a role or session-authorization change is refused on this coordinator PGwire
    // connection, lock the session fail-closed so subsequent statements on the same connection
    // never execute under the original login credentials.
    let mut session_role_locked = false;

    // Once `draining` is set, allow any in-flight query to complete cleanly and stop accepting
    // any subsequent queries (`[RT2-P1-14]`).
    while !shutdown.load(Ordering::Acquire) && !draining.load(Ordering::Acquire) {
        let frame_deadline = Instant::now() + Duration::from_secs(30);
        let mut tag = [0u8; 1];
        if pg_read_exact_poll(
            &mut stream,
            &mut tag,
            &shutdown,
            Some(&draining),
            frame_deadline,
        )
        .is_err()
        {
            break;
        }
        if shutdown.load(Ordering::Acquire) || draining.load(Ordering::Acquire) {
            if tag[0] == b'Q' {
                let _ = pg_write_error(
                    &mut stream,
                    "57P01",
                    "coordinator PGwire is draining; reconnect to another endpoint",
                );
                let _ = stream.flush();
            }
            break;
        }
        let mut len_buf = [0u8; 4];
        if pg_read_exact_poll(
            &mut stream,
            &mut len_buf,
            &shutdown,
            Some(&draining),
            frame_deadline,
        )
        .is_err()
        {
            break;
        }
        let mlen = u32::from_be_bytes(len_buf) as usize;
        if !(4..=16 * 1024 * 1024).contains(&mlen) {
            pg_write_error_and_close(
                &mut stream,
                "08P01",
                "coordinator PGwire message length out of bounds",
            );
            break;
        }
        let payload_len = mlen - 4;
        let Some(_frame_guard) =
            PgFrameMemoryGuard::try_acquire(&frame_mem_bytes, payload_len, max_frame_mem_bytes)
        else {
            pg_write_error_and_close(
                &mut stream,
                "53200",
                "coordinator PGwire frame memory budget exceeded",
            );
            break;
        };
        let mut payload = vec![0u8; payload_len];
        if pg_read_exact_poll(
            &mut stream,
            &mut payload,
            &shutdown,
            Some(&draining),
            frame_deadline,
        )
        .is_err()
        {
            break;
        }
        match tag[0] {
            b'X' => break,
            b'Q' => {
                if draining.load(Ordering::Acquire) || shutdown.load(Ordering::Acquire) {
                    let _ = pg_write_error(
                        &mut stream,
                        "57P01",
                        "coordinator PGwire is draining; reconnect to another endpoint",
                    );
                    let _ = stream.flush();
                    break;
                }
                let sql = String::from_utf8_lossy(&payload)
                    .trim_end_matches('\0')
                    .trim()
                    .to_string();
                if sql.is_empty() {
                    let _ = pg_write_msg(&mut stream, b'I', &[]);
                } else {
                    let setting =
                        trajectdb::server::pgwire::classify_coordinator_driver_setting(&sql);
                    if session_role_locked {
                        match setting {
                            Some(
                                trajectdb::server::pgwire::CoordinatorDriverSettingOutcome::Refuse {
                                    code,
                                    message,
                                    ..
                                },
                            ) => {
                                let _ = pg_write_error(&mut stream, code, message);
                            }
                            _ => {
                                let _ = pg_write_error(
                                    &mut stream,
                                    "42501",
                                    "session cannot execute statements after an unsupported role or authorization change; reconnect with a credential bound to the target role",
                                );
                            }
                        }
                    } else if let Some(outcome) = setting {
                        match outcome {
                            trajectdb::server::pgwire::CoordinatorDriverSettingOutcome::Acknowledge => {
                                let _ = pg_write_msg(&mut stream, b'C', b"SET\0");
                            }
                            trajectdb::server::pgwire::CoordinatorDriverSettingOutcome::Refuse {
                                code,
                                message,
                                lock_session,
                            } => {
                                if lock_session {
                                    session_role_locked = true;
                                }
                                let _ = pg_write_error(&mut stream, code, message);
                            }
                        }
                    } else {
                        match handler.execute_query(&sql, &principal) {
                            Ok(res) => {
                                let mut rd = Vec::new();
                                rd.extend_from_slice(&(res.columns.len() as u16).to_be_bytes());
                                for col in &res.columns {
                                    rd.extend_from_slice(col.as_bytes());
                                    rd.push(0);
                                    rd.extend_from_slice(&0u32.to_be_bytes()); // table oid
                                    rd.extend_from_slice(&0u16.to_be_bytes()); // attr num
                                    rd.extend_from_slice(&25u32.to_be_bytes()); // TEXT OID
                                    rd.extend_from_slice(&(-1i16).to_be_bytes()); // typlen
                                    rd.extend_from_slice(&(-1i32).to_be_bytes()); // typmod
                                    rd.extend_from_slice(&0u16.to_be_bytes()); // text format
                                }
                                if pg_write_msg(&mut stream, b'T', &rd).is_err() {
                                    break;
                                }
                                for row in &res.rows {
                                    let mut dr = Vec::new();
                                    dr.extend_from_slice(&(row.len() as u16).to_be_bytes());
                                    for cell in row {
                                        match pg_format_cell(cell) {
                                            None => dr.extend_from_slice(&(-1i32).to_be_bytes()),
                                            Some(s) => {
                                                dr.extend_from_slice(
                                                    &(s.len() as i32).to_be_bytes(),
                                                );
                                                dr.extend_from_slice(s.as_bytes());
                                            }
                                        }
                                    }
                                    if pg_write_msg(&mut stream, b'D', &dr).is_err() {
                                        return;
                                    }
                                }
                                let cmd_tag = format!("SELECT {}\0", res.rows.len());
                                if pg_write_msg(&mut stream, b'C', cmd_tag.as_bytes()).is_err() {
                                    break;
                                }
                            }
                            Err(e) => {
                                let code = trajectdb::server::pgwire::pg_sqlstate(&e, false);
                                let _ = pg_write_error(&mut stream, code, &e.to_string());
                            }
                        }
                    }
                }
                if pg_write_msg(&mut stream, b'Z', b"I").is_err() || stream.flush().is_err() {
                    break;
                }
            }
            _ => {
                let _ = pg_write_error(
                    &mut stream,
                    "0A000",
                    "coordinator PGwire currently supports SimpleQuery ('Q') and Terminate ('X')",
                );
                if pg_write_msg(&mut stream, b'Z', b"I").is_err() || stream.flush().is_err() {
                    break;
                }
            }
        }
    }
}

fn spawn_coordinator_pgwire_server(
    bind: &str,
    handler: Arc<dyn ClickHouseTcpHandler>,
    tls: Option<TlsServerConfig>,
    max_conns: usize,
    require_password: bool,
) -> Result<CoordinatorPgWireHandle> {
    spawn_coordinator_pgwire_server_with_budget(
        bind,
        handler,
        tls,
        max_conns,
        require_password,
        COORD_PGWIRE_MAX_CONCURRENT_FRAME_BYTES,
    )
}

fn spawn_coordinator_pgwire_server_with_budget(
    bind: &str,
    handler: Arc<dyn ClickHouseTcpHandler>,
    tls: Option<TlsServerConfig>,
    max_conns: usize,
    require_password: bool,
    max_frame_mem_bytes: usize,
) -> Result<CoordinatorPgWireHandle> {
    spawn_coordinator_pgwire_server_with_fd_budget(
        bind,
        handler,
        tls,
        max_conns,
        require_password,
        max_frame_mem_bytes,
        trajectdb::server::global_fd_budget(),
    )
}

/// The coordinator's PGwire listener with its sessions counted in `fd_budget`, the process-wide
/// descriptor budget the coordinator's HTTP listener also uses. Each session holds a share until
/// its socket closes. Over the serving share a new client is answered SQLSTATE `53300` and
/// closed; with the reject share used up as well, the listener stops accepting and new clients
/// wait in the kernel backlog. This keeps a PGwire flood from using up the descriptors the
/// coordinator needs for its shard connections.
#[allow(clippy::too_many_arguments)]
fn spawn_coordinator_pgwire_server_with_fd_budget(
    bind: &str,
    handler: Arc<dyn ClickHouseTcpHandler>,
    tls: Option<TlsServerConfig>,
    max_conns: usize,
    require_password: bool,
    max_frame_mem_bytes: usize,
    fd_budget: &'static trajectdb::server::FdBudget,
) -> Result<CoordinatorPgWireHandle> {
    let listener = TcpListener::bind(bind).map_err(|e| {
        let hint = if e.kind() == io::ErrorKind::AddrInUse {
            " (is PostgreSQL or another service already listening on this port? Override with --pg-bind)"
        } else {
            ""
        };
        io::Error::new(
            e.kind(),
            format!("cannot bind --pg-bind {bind} for coordinator: {e}{hint}"),
        )
    })?;
    let addr = listener.local_addr()?.to_string();
    listener.set_nonblocking(true)?;
    let draining = Arc::new(AtomicBool::new(false));
    let shutdown = Arc::new(AtomicBool::new(false));
    let accept_stopped = Arc::new(AtomicBool::new(false));
    let active_conns = Arc::new(AtomicUsize::new(0));
    let frame_mem_bytes = Arc::new(AtomicUsize::new(0));
    let d_bg = draining.clone();
    let s_bg = shutdown.clone();
    let a_bg = accept_stopped.clone();
    let c_bg = active_conns.clone();
    let m_bg = frame_mem_bytes.clone();
    let cap = max_conns.max(1);
    let join = thread::Builder::new()
        .name("trajectdb-coord-pgwire".into())
        .spawn(move || {
            // Whether the last poll found the descriptor budget used up; a pause is counted once.
            let mut fd_paused = false;
            while !s_bg.load(Ordering::Acquire) && !d_bg.load(Ordering::Acquire) {
                // Take the next session's descriptor share before accepting it: a serving share,
                // else a reject share to answer it 53300, else leave it in the kernel backlog.
                let fd_permit = match fd_budget.try_acquire() {
                    Some(permit) => Ok(permit),
                    None => match fd_budget.try_acquire_reject() {
                        Some(permit) => Err(permit),
                        None => {
                            if !fd_paused {
                                fd_paused = true;
                                fd_budget.note_accept_paused();
                            }
                            thread::sleep(Duration::from_millis(15));
                            continue;
                        }
                    },
                };
                fd_paused = false;
                match listener.accept() {
                    Ok((stream, _)) => {
                        if d_bg.load(Ordering::Acquire) || s_bg.load(Ordering::Acquire) {
                            drop(stream);
                            break;
                        }
                        let fd_permit = match fd_permit {
                            Ok(permit) => permit,
                            Err(_reject_share) => {
                                // Over the serving share: answer and close. The share is given
                                // back after the socket closes.
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                                let mut plain = MaybeTlsStream::Plain(stream);
                                let _ = pg_write_error(&mut plain, "53300", "too many connections");
                                let _ = plain.flush();
                                continue;
                            }
                        };
                        if c_bg.load(Ordering::Acquire) >= cap {
                            drop(stream);
                            continue;
                        }
                        let h_w = handler.clone();
                        let tls_w = tls.clone();
                        let dr_w = d_bg.clone();
                        let sh_w = s_bg.clone();
                        let cc = c_bg.clone();
                        let mem_w = m_bg.clone();
                        cc.fetch_add(1, Ordering::AcqRel);
                        let spawned = thread::Builder::new()
                            .name("trajectdb-coord-pgwire-sess".into())
                            .spawn(move || {
                                // Held until the session returns and its socket is closed.
                                let _fd_permit = fd_permit;
                                handle_coordinator_pg_session(
                                    stream,
                                    h_w,
                                    tls_w,
                                    require_password,
                                    dr_w,
                                    sh_w,
                                    mem_w,
                                    max_frame_mem_bytes,
                                );
                                cc.fetch_sub(1, Ordering::AcqRel);
                            });
                        if spawned.is_err() {
                            c_bg.fetch_sub(1, Ordering::AcqRel);
                        }
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        // Hold no share while idle.
                        drop(fd_permit);
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => {
                        drop(fd_permit);
                        thread::sleep(Duration::from_millis(15));
                    }
                }
            }
            a_bg.store(true, Ordering::Release);
        })?;
    Ok(CoordinatorPgWireHandle {
        addr,
        draining,
        shutdown,
        accept_stopped,
        active_conns,
        join: Some(join),
    })
}

/// Strictly parse a guardrail value: plain non-negative decimal digits (a leading `+` is accepted
/// for v1.12.0 compatibility; negative signs, unit suffixes, decimals, slashes and typos are
/// rejected so a mistyped limit never silently disables the guardrail).
fn parse_guardrail_uint<T: std::str::FromStr>(
    raw: &str,
    flag: &str,
    unit: &str,
) -> Result<T> {
    let t = raw.trim();
    let digits = t.strip_prefix('+').unwrap_or(t);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DbError::InvalidArgument(format!(
            "invalid {flag} '{raw}' (expected a non-negative whole number of {unit}, optional leading '+', no units)"
        )));
    }
    t.parse::<T>().map_err(|_| {
        DbError::InvalidArgument(format!("invalid {flag} '{raw}' (value out of range)"))
    })
}

/// Parse NVMe disk cache capacity from `--nvme-cache-gb` / `TRAJECTDB_NVME_CACHE_GB`,
/// `--nvme-cache-mb` / `--nvme-cache-max-mb` / `TRAJECTDB_NVME_CACHE_MB` / `TRAJECTDB_NVME_CACHE_MAX_MB`.
/// Supports integer or fractional GiB values for `--nvme-cache-gb` (e.g. `16`, `0.5`).
fn parse_nvme_cache_max_bytes(parsed: &ParsedArgs) -> Result<Option<u64>> {
    if let Some(gb_raw) = parsed
        .val("--nvme-cache-gb")
        .or_else(|| env::var("TRAJECTDB_NVME_CACHE_GB").ok().filter(|s| !s.trim().is_empty()))
    {
        let trimmed = gb_raw.trim();
        if let Ok(gb_int) = trimmed.parse::<u64>() {
            if gb_int == 0 {
                return Err(DbError::InvalidArgument(
                    "--nvme-cache-gb must be greater than 0".into(),
                ));
            }
            return Ok(Some(gb_int.saturating_mul(1024 * 1024 * 1024)));
        }
        if let Ok(gb_f) = trimmed.parse::<f64>()
            && gb_f.is_finite()
            && gb_f > 0.0
        {
            let bytes = (gb_f * (1024.0 * 1024.0 * 1024.0)).round();
            if bytes >= 1.0 && bytes <= u64::MAX as f64 {
                return Ok(Some(bytes as u64));
            }
        }
        return Err(DbError::InvalidArgument(format!(
            "invalid --nvme-cache-gb value '{gb_raw}' (expected positive GiB number)"
        )));
    }
    if let Some(mb_raw) = parsed
        .val("--nvme-cache-mb")
        .or_else(|| parsed.val("--nvme-cache-max-mb"))
        .or_else(|| env::var("TRAJECTDB_NVME_CACHE_MB").ok().filter(|s| !s.trim().is_empty()))
        .or_else(|| {
            env::var("TRAJECTDB_NVME_CACHE_MAX_MB")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
    {
        let nvme_mb = mb_raw.trim().parse::<u64>().map_err(|_| {
            DbError::InvalidArgument(format!(
                "invalid --nvme-cache-mb value '{mb_raw}' (expected positive MiB integer)"
            ))
        })?;
        return Ok(Some(nvme_mb.saturating_mul(1024 * 1024)));
    }
    Ok(None)
}

fn cmd_serve(args: &[String]) -> Result<()> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_serve_usage();
        return Ok(());
    }
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--data",
            "--lake-local-root",
            "--lake-mount",
            "--data-dir",
            "--node-id",
            "--bind",
            "--health-bind",
            "--pg-bind",
            "--grpc-bind",
            "--clickhouse-tcp-port",
            "--pg-max-conns",
            "--workers", "--http-max-queue", "--http-max-connections", "--http-max-pending-per-ip",
            "--tls-cert",
            "--tls-key",
            "--tls-client-ca",
            "--api-keys-file",
            "--kms-key-file",
            "--kms-key-env",
            "--kms-provider",
            "--kms-key-id",
            "--kms-endpoint",
            "--kms-local-secret",
            "--kms-ca-cert",
            "--kms-client-cert",
            "--kms-client-key",
            "--kms-cache-ttl-secs",
            "--oidc-issuer",
            "--oidc-audience",
            "--oidc-jwks-json",
            "--oidc-jwks-file",
            "--oidc-jwks-uri",
            "--oidc-hs256-secret",
            "--oidc-allowed-algs",
            "--oidc-role-claim",
            "--oidc-tenant-claim",
            "--oidc-tenant-column",
            "--oidc-admin-roles",
            "--oidc-write-roles",
            "--oidc-clock-skew-secs",
            "--audit-log-path",
            "--audit-on-failure",
            "--object-store",
            "--object-store-dir",
            "--object-store-prefix",
            "--object-store-publish-interval-ms",
            "--stateless-s3-durability",
            "--stateless-s3-max-cas-retries",
            "--stateless-s3-snapshot-every",
            "--gc-grace-secs",
            "--s3-endpoint",
            "--s3-bucket",
            "--s3-region",
            "--s3-access-key-env",
            "--s3-secret-key-env",
            "--s3-session-token-env",
            "--s3-creds-file",
            "--s3-ca-cert",
            "--gcs-endpoint",
            "--gcs-ca-cert",
            "--gcs-access-token",
            "--block-cache-mb",
            "--block-cache-bytes",
            "--nvme-cache-dir",
            "--nvme-cache-mb",
            "--nvme-cache-max-mb",
            "--nvme-cache-gb",
            "--max-query-ms",
            "--max-query-memory-mb",
            "--compaction-index-max-mb",
            "--compaction-index-per-tenant-max-mb",
            "--rate-limit-rps",
            "--cors-allow-origin",
            "--cors-allow-origins",
            "--drain-secs",
            "--scrub-interval-secs",
            "--compression-profile",
            "--wal-fsync-every",
            "--multi-raft-shard-id",
            "--multi-raft-node-id",
            "--multi-raft-bind",
            "--multi-raft-peers",
            "--multi-raft-shards",
            "--multi-raft-replicas-per-shard",
            "--multi-raft-ca",
            "--multi-raft-client-cert",
            "--multi-raft-client-key",
            "--multi-raft-sni",
            "--multi-raft-heartbeat-ms",
            "--multi-raft-election-timeout-ms",
            "--raft-peer-token",
            "--multi-raft-allowed-peers",
            "--cors-allowed-origins",
            "--allowed-hosts",
            "--region-id",
            "--wan-bind",
            "--wan-peers",
            "--wan-hmac-secret",
            "--wan-hmac-secret-file",
            "--wan-tls-client-ca",
            "--wan-tls-cert",
            "--wan-tls-key",
            "--wan-allowed-peers",
            "--wan-tls-server-name",
            "--wan-poll-ms",
            "--wan-max-retained-bytes",
            "--copy-allowed-dir",
            "--dictionary-allowed-file-dirs",
            "--iceberg-refresh-interval-secs",
            "--iceberg-refresh-target",
            "--iceberg-refresh-table",
            "--iceberg-refresh-query",
        ],
        &[
            "--pii-redact",
            "--object-store-primary",
            "--stateless-s3",
            "--gcs-use-gcloud-auth",
            "--allow-insecure-bind",
            "--auto-tenant-compaction",
            "--run-crypto-post",
            "--oidc-allow-loopback-jwks",
            "--allow-private-stream-brokers",
            "--disable-query-cache",
            "--iceberg-refresh-object-store",
            "--exit-on-storage-fault",
        ],
    )?;
    if !parsed.positionals.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "unexpected positional arguments to 'serve': {:?}",
            parsed.positionals
        )));
    }
    let cors_allow_origins = parse_cors_allow_origins(&parsed)?;

    let data_dir = parsed
        .val("--data")
        .or_else(|| parsed.val("--data-dir"))
        .or_else(|| env::var("TRAJECTDB_DATA_DIR").ok().filter(|s| !s.trim().is_empty()))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./trajectdb_data"));
    let bind = parsed
        .val_or_env("--bind", "TRAJECTDB_BIND")
        .unwrap_or_else(|| "127.0.0.1:4318".into());
    let health_bind = parsed.val_or_env("--health-bind", "TRAJECTDB_HEALTH_BIND");
    let pg_bind = parsed.val_or_env("--pg-bind", "TRAJECTDB_PG_BIND");
    let grpc_bind = parsed.val_or_env("--grpc-bind", "TRAJECTDB_GRPC_BIND");
    let clickhouse_tcp_port: u16 =
        match parsed.val_or_env("--clickhouse-tcp-port", "TRAJECTDB_CLICKHOUSE_TCP_PORT") {
            Some(raw) => raw.trim().parse::<u16>().map_err(|_| {
                DbError::InvalidArgument(format!(
                    "invalid --clickhouse-tcp-port '{raw}' (expected 0=disabled or 1..=65535)"
                ))
            })?,
            None => 0,
        };
    let ch_tcp_bind = resolve_ch_tcp_bind(&bind, clickhouse_tcp_port);
    let workers = parsed
        .val_or_env("--workers", "TRAJECTDB_WORKERS")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(16);
    let pg_max_conns = parsed
        .val_or_env("--pg-max-conns", "TRAJECTDB_PG_MAX_CONNS")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(256);
    let drain_secs = parsed
        .val_or_env("--drain-secs", "TRAJECTDB_DRAIN_SECS")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(2);
    let allow_insecure = parsed.bool_or_env("--allow-insecure-bind", "TRAJECTDB_ALLOW_INSECURE_BIND");
    let stateless_s3 = parsed.bool_or_env("--stateless-s3", "TRAJECTDB_STATELESS_S3");

    // Multi-Raft per-shard data-replication flags / env vars
    let mr_shard_id_raw = parsed.val_or_env("--multi-raft-shard-id", "TRAJECTDB_MULTI_RAFT_SHARD_ID");
    let mr_node_id_raw = parsed.val_or_env("--multi-raft-node-id", "TRAJECTDB_MULTI_RAFT_NODE_ID");
    let mr_bind_opt = parsed.val_or_env("--multi-raft-bind", "TRAJECTDB_MULTI_RAFT_BIND");
    let mr_peers_raw = parsed.val_or_env("--multi-raft-peers", "TRAJECTDB_MULTI_RAFT_PEERS");
    let mr_shards_raw = parsed.val_or_env("--multi-raft-shards", "TRAJECTDB_MULTI_RAFT_SHARDS");
    let multi_raft_enabled = mr_shard_id_raw.is_some()
        || mr_node_id_raw.is_some()
        || mr_bind_opt.is_some()
        || mr_peers_raw.is_some();
    if stateless_s3 && multi_raft_enabled {
        return Err(DbError::InvalidArgument(
            "--stateless-s3 cannot be combined with Multi-Raft (--multi-raft-*): Multi-Raft replicas require durable local storage".into(),
        ));
    }
    let exit_on_storage_fault = resolve_exit_on_storage_fault(
        parsed.bools.contains("--exit-on-storage-fault"),
        env::var("TRAJECTDB_EXIT_ON_STORAGE_FAULT").ok().as_deref(),
        multi_raft_enabled,
    )?;

    let tls = load_server_tls(&parsed)?;
    let has_client_ca = parsed
        .val_or_env("--tls-client-ca", "TRAJECTDB_TLS_CLIENT_CA")
        .is_some();
    let mr_peer_token = match parsed.val_or_env("--raft-peer-token", "TRAJECTDB_RAFT_PEER_TOKEN") {
        Some(raw) => {
            if raw.contains('\r') || raw.contains('\n') {
                return Err(DbError::InvalidArgument(
                    "invalid --raft-peer-token / TRAJECTDB_RAFT_PEER_TOKEN: CR/LF control characters are forbidden".into(),
                ));
            }
            let trimmed = raw.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        }
        None => None,
    };
    let mr_allowed_peers: Vec<String> = parsed
        .val_or_env("--multi-raft-allowed-peers", "TRAJECTDB_RAFT_ALLOWED_PEERS")
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let api_keys = load_api_keys(&parsed)?;
    let keyring = load_keyring(&parsed)?;
    let oidc_cfg = load_oidc_config(&parsed)?;
    let kms_cfg = load_kms_provider(&parsed)?;

    let wan_bind = parsed.val_or_env("--wan-bind", "TRAJECTDB_WAN_BIND");
    let wan_hmac_raw = load_wan_hmac_secret(&parsed)?;
    let wan_tls_client_ca =
        parsed.val_or_env("--wan-tls-client-ca", "TRAJECTDB_WAN_TLS_CLIENT_CA");
    let wan_tls_cert = parsed
        .val_or_env("--wan-tls-cert", "TRAJECTDB_WAN_TLS_CERT")
        .or_else(|| parsed.val_or_env("--tls-cert", "TRAJECTDB_TLS_CERT"));
    let wan_tls_key = parsed
        .val_or_env("--wan-tls-key", "TRAJECTDB_WAN_TLS_KEY")
        .or_else(|| parsed.val_or_env("--tls-key", "TRAJECTDB_TLS_KEY"));
    let wan_allowed_peers_raw =
        parsed.val_or_env("--wan-allowed-peers", "TRAJECTDB_WAN_ALLOWED_PEERS");
    let mut wan_allowed_peers = std::collections::BTreeMap::new();
    if let Some(ref spec) = wan_allowed_peers_raw {
        for raw_entry in spec.split(',') {
            let entry = raw_entry.trim();
            if entry.is_empty() {
                continue;
            }
            let (reg_s, san_s) = entry.split_once('=').ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "invalid --wan-allowed-peers entry '{entry}' (expected REGION=SAN)"
                ))
            })?;
            let reg = trajectdb::cluster::geo_replication::RegionId::new(reg_s.trim())?;
            let san = san_s.trim();
            if san.is_empty() || san.contains('*') {
                return Err(DbError::InvalidArgument(format!(
                    "invalid SAN '{san}' in --wan-allowed-peers for region '{}' (must be non-empty and non-wildcard)",
                    reg.as_str()
                )));
            }
            wan_allowed_peers.insert(reg.as_str().to_string(), san.to_string());
        }
    }
    let wan_server_tls = match (&wan_tls_cert, &wan_tls_key, &wan_tls_client_ca) {
        (Some(c), Some(k), ca) => Some(TlsServerConfig::from_pem_files(
            c,
            k,
            ca.as_deref().map(Path::new),
        )?),
        (None, None, None) => None,
        (_, _, Some(_)) => {
            return Err(DbError::InvalidArgument(
                "--wan-tls-client-ca requires --wan-tls-cert/--wan-tls-key (or --tls-cert/--tls-key)"
                    .into(),
            ));
        }
        _ => {
            return Err(DbError::InvalidArgument(
                "both --wan-tls-cert and --wan-tls-key must be specified together".into(),
            ));
        }
    };

    // Fail-closed security check on non-loopback binds (Audit A findings #2, #3, #10)!
    let non_loopback_http = !is_loopback_bind(&bind);
    let non_loopback_pg = pg_bind.as_deref().is_some_and(|p| !is_loopback_bind(p));
    let non_loopback_grpc = grpc_bind.as_deref().is_some_and(|g| !is_loopback_bind(g));
    let non_loopback_ch_tcp = ch_tcp_bind.as_deref().is_some_and(|c| !is_loopback_bind(c));
    let non_loopback_mr = mr_bind_opt.as_deref().is_some_and(|m| !is_loopback_bind(m));
    let non_loopback_wan = wan_bind.as_deref().is_some_and(|w| !is_loopback_bind(w));
    if (non_loopback_http
        || non_loopback_pg
        || non_loopback_grpc
        || non_loopback_ch_tcp
        || non_loopback_mr)
        && (tls.is_none() || (api_keys.is_empty() && oidc_cfg.is_none()))
        && !allow_insecure
    {
        return Err(DbError::InvalidArgument(
            "refusing to bind non-loopback address without BOTH TLS (--tls-cert/--tls-key) AND auth (--api-keys-file / TRAJECTDB_API_KEYS or TRAJECTDB_OIDC_*); pass --allow-insecure-bind only for isolated local dev".into(),
        ));
    }
    // Fail-closed peer authentication check on non-loopback `--multi-raft-bind`:
    // HTTP API keys and OIDC do NOT authenticate the Multi-Raft listener; require either
    // mutual TLS (`--tls-cert`, `--tls-key`, AND `--tls-client-ca`) or an explicit peer token
    // (`--raft-peer-token` / `TRAJECTDB_RAFT_PEER_TOKEN`) unless `--allow-insecure-bind` is passed.
    let mr_has_mtls = tls.is_some() && has_client_ca;
    if non_loopback_mr && !mr_has_mtls && mr_peer_token.is_none() && !allow_insecure {
        return Err(DbError::InvalidArgument(
            "serve refusing non-loopback --multi-raft-bind without peer authentication: configure mutual TLS (--tls-cert, --tls-key, AND --tls-client-ca) or a peer credential (--raft-peer-token / TRAJECTDB_RAFT_PEER_TOKEN); API keys/OIDC do not authenticate Multi-Raft RPCs; pass --allow-insecure-bind only for isolated local dev".into(),
        ));
    }
    // Fail-closed peer authentication check on non-loopback `--wan-bind`:
    // HTTP API keys, OIDC, and the shared HTTP/PG/gRPC `--tls-client-ca` do NOT authenticate
    // WAN TWAN01 frames; require either HMAC authentication (`--wan-hmac-secret-file` /
    // `TRAJECTDB_WAN_HMAC_SECRET` / `--wan-hmac-secret`) or dedicated WAN mutual TLS
    // (`--wan-tls-client-ca` with `--wan-tls-cert`/`--wan-tls-key` or `--tls-cert`/`--tls-key`)
    // unless `--allow-insecure-bind`.
    let wan_has_mtls = wan_server_tls
        .as_ref()
        .is_some_and(|t| t.require_client_auth);
    if non_loopback_wan && !wan_has_mtls && wan_hmac_raw.is_none() && !allow_insecure {
        return Err(DbError::InvalidArgument(
            "serve refusing non-loopback --wan-bind without dedicated WAN peer authentication: configure HMAC (--wan-hmac-secret-file / TRAJECTDB_WAN_HMAC_SECRET / --wan-hmac-secret) or dedicated WAN mutual TLS (--wan-tls-client-ca with --wan-tls-cert/--wan-tls-key or --tls-cert/--tls-key, optionally --wan-allowed-peers REGION=SAN); shared HTTP --tls-client-ca and API keys/OIDC do not authenticate WAN replication; pass --allow-insecure-bind only for isolated local dev".into(),
        ));
    }

    // Validate Multi-Raft configuration before opening storage so misconfigs fail fast!
    let multi_raft_setup = if multi_raft_enabled {
        let mr_bind = mr_bind_opt.ok_or_else(|| {
            DbError::InvalidArgument(
                "multi-raft requires --multi-raft-bind <host:port> (or TRAJECTDB_MULTI_RAFT_BIND)"
                    .into(),
            )
        })?;
        let mr_node_id = match mr_node_id_raw {
            Some(ref s) => {
                let id = s.trim().parse::<u64>().map_err(|_| {
                    DbError::InvalidArgument(format!("invalid --multi-raft-node-id '{s}'"))
                })?;
                if id == 0 {
                    return Err(DbError::InvalidArgument(
                        "--multi-raft-node-id must be >= 1".into(),
                    ));
                }
                id
            }
            None => derive_pod_ordinal().map(|ord| ord + 1).ok_or_else(|| {
                DbError::InvalidArgument(
                    "multi-raft requires --multi-raft-node-id <u64> (or POD_NAME ordinal)".into(),
                )
            })?,
        };
        let mr_shard_id = match mr_shard_id_raw {
            Some(ref s) => s.trim().parse::<u32>().map_err(|_| {
                DbError::InvalidArgument(format!("invalid --multi-raft-shard-id '{s}'"))
            })?,
            None => {
                let rps = parsed
                    .val_or_env(
                        "--multi-raft-replicas-per-shard",
                        "TRAJECTDB_MULTI_RAFT_REPLICAS_PER_SHARD",
                    )
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .filter(|&v| v > 0);
                match (derive_pod_ordinal(), rps) {
                    (Some(ord), Some(r)) => (ord / r) as u32,
                    _ => 0,
                }
            }
        };
        let (mr_peers, mr_shared_db) = resolve_serve_multi_raft_peers_and_shared_db(
            mr_peers_raw.as_deref(),
            mr_shards_raw.as_deref(),
            mr_shard_id,
            mr_node_id,
        )?;
        let explicit_mr_cli_tls = load_client_tls_from_flags(
            parsed.val_or_env("--multi-raft-ca", "TRAJECTDB_MULTI_RAFT_CA"),
            parsed.val_or_env(
                "--multi-raft-client-cert",
                "TRAJECTDB_MULTI_RAFT_CLIENT_CERT",
            ),
            parsed.val_or_env("--multi-raft-client-key", "TRAJECTDB_MULTI_RAFT_CLIENT_KEY"),
        )?;
        let mr_cli_tls = if explicit_mr_cli_tls.is_some() {
            explicit_mr_cli_tls
        } else if tls.is_some() {
            // Fall back to the node's mesh mTLS client cert/key/CA when server mTLS is active
            let ca = parsed.val_or_env("--tls-client-ca", "TRAJECTDB_TLS_CLIENT_CA");
            let cert = parsed.val_or_env("--tls-cert", "TRAJECTDB_TLS_CERT");
            let key = parsed.val_or_env("--tls-key", "TRAJECTDB_TLS_KEY");
            if ca.is_some() {
                load_client_tls_from_flags(ca, cert, key)?
            } else {
                None
            }
        } else {
            None
        };
        let mr_sni = parsed
            .val_or_env("--multi-raft-sni", "TRAJECTDB_MULTI_RAFT_SNI")
            .unwrap_or_else(|| "localhost".into());
        let mr_heartbeat_ms = parsed
            .val_or_env("--multi-raft-heartbeat-ms", "TRAJECTDB_MULTI_RAFT_HEARTBEAT_MS")
            .and_then(|s| s.trim().parse::<u64>().ok());
        let mr_election_timeout_ms = parsed
            .val_or_env(
                "--multi-raft-election-timeout-ms",
                "TRAJECTDB_MULTI_RAFT_ELECTION_TIMEOUT_MS",
            )
            .and_then(|s| s.trim().parse::<u64>().ok());
        Some((
            mr_shard_id,
            mr_node_id,
            mr_bind,
            mr_peers,
            mr_shared_db,
            mr_cli_tls,
            mr_sni,
            mr_heartbeat_ms,
            mr_election_timeout_ms,
        ))
    } else {
        None
    };

    let region_id_raw = parsed
        .val_or_env("--region-id", "TRAJECTDB_REGION_ID")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let wan_peers_raw = parsed.val_or_env("--wan-peers", "TRAJECTDB_WAN_PEERS");
    let wan_tls_sni = parsed.val_or_env("--wan-tls-server-name", "TRAJECTDB_WAN_TLS_SERVER_NAME");
    let wan_poll_ms: u64 = parsed
        .val_or_env("--wan-poll-ms", "TRAJECTDB_WAN_POLL_MS")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(100)
        .max(10);
    let wan_max_retained_bytes: u64 =
        match parsed.val_or_env("--wan-max-retained-bytes", "TRAJECTDB_WAN_MAX_RETAINED_BYTES") {
            Some(raw) => raw.trim().parse::<u64>().map_err(|_| {
                DbError::InvalidArgument(format!(
                    "invalid --wan-max-retained-bytes '{raw}' (expected a byte count, 0 for no cap)"
                ))
            })?,
            None => trajectdb::cluster::geo_replication::DEFAULT_WAN_MAX_RETAINED_BYTES,
        };
    let wan_peer_specs: Vec<(trajectdb::cluster::geo_replication::RegionId, String)> =
        if let Some(ref raw) = wan_peers_raw {
            let mut out = Vec::new();
            for item in raw.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                let Some((reg_str, addr)) = item.split_once('=') else {
                    return Err(DbError::InvalidArgument(format!(
                        "invalid --wan-peers entry '{item}' (expected REGION=HOST:PORT)"
                    )));
                };
                let rid = trajectdb::cluster::geo_replication::RegionId::new(reg_str.trim())?;
                let addr_trim = addr.trim();
                if addr_trim.is_empty() {
                    return Err(DbError::InvalidArgument(format!(
                        "empty endpoint in --wan-peers entry '{item}'"
                    )));
                }
                out.push((rid, addr_trim.to_string()));
            }
            out
        } else {
            Vec::new()
        };
    if (wan_bind.is_some() || !wan_peer_specs.is_empty()) && region_id_raw.is_none() {
        return Err(DbError::InvalidArgument(
            "--wan-bind / --wan-peers require --region-id (or TRAJECTDB_REGION_ID)".into(),
        ));
    }
    // The WAN mesh, and with it every peer sender, starts only under `--wan-bind`. Refuse peers
    // without it instead of accepting them and replicating nothing (`TRA-85`).
    if !wan_peer_specs.is_empty() && wan_bind.is_none() {
        return Err(DbError::InvalidArgument(
            "--wan-peers requires --wan-bind (or TRAJECTDB_WAN_BIND); without it no WAN replication starts and the peers would be ignored".into(),
        ));
    }

    let wal_fsync_every: u64 =
        match parsed.val_or_env("--wal-fsync-every", "TRAJECTDB_WAL_FSYNC_EVERY") {
            Some(raw) => raw.trim().parse::<u64>().map_err(|_| {
                DbError::InvalidArgument(format!(
                    "invalid --wal-fsync-every '{raw}' (expected 0=buffered, 1=always, or N)"
                ))
            })?,
            None => 1,
        };

    let explicit_id = parsed.val_or_env("--node-id", "TRAJECTDB_NODE_ID");
    if explicit_id.as_ref().is_some_and(|id| id.trim().is_empty()) {
        return Err(DbError::InvalidArgument("--node-id must not be empty".into()));
    }
    let mut cfg = DbConfig::new(&data_dir).with_external_access_policy(lake_policy(&parsed)?);
    cfg.persist_default_node_id = explicit_id.is_none();
    cfg.node_id = explicit_id
        .or_else(|| env::var("POD_NAME").ok().filter(|s| !s.trim().is_empty()))
        .or_else(|| env::var("HOSTNAME").ok().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| "node-0".into());

    cfg.wal_sync_mode = match wal_fsync_every {
        0 => SyncMode::Buffered,
        1 => SyncMode::Always,
        n => SyncMode::EveryN(n),
    };
    cfg.enable_pii_redaction = parsed.bool_or_env("--pii-redact", "TRAJECTDB_PII_REDACT");
    cfg.pq_tls_enabled = tls.is_some();
    cfg.key_ring = keyring;
    cfg.oidc_config = oidc_cfg;
    if let Some((provider, key_id)) = kms_cfg {
        cfg.kms_provider = Some(provider);
        cfg.kms_key_id = Some(key_id);
    }
    if let Some(ttl) = parsed
        .val_or_env("--kms-cache-ttl-secs", "TRAJECTDB_KMS_CACHE_TTL_SECS")
        .and_then(|s| s.parse::<u64>().ok())
    {
        cfg.kms_cache_ttl_secs = ttl.max(1);
    }
    if let Some(audit_p) = parsed.val_or_env("--audit-log-path", "TRAJECTDB_AUDIT_LOG_PATH") {
        cfg.audit_log_path = Some(PathBuf::from(audit_p));
    }
    let audit_on_failure = audit_failure_policy(&parsed)?;
    // Only the first unnamed bare key (`idx == 0`, mapped to superuser role `admin`) is recorded
    // in `cfg.cli_bare_admin_keys` for PGwire superuser-alias SCRAM authentication while the
    // `admin` role remains active. Keeping it out of static `cfg.api_keys` ensures runtime
    // `DROP ROLE admin` revokes the credential immediately across every protocol.
    cfg.cli_bare_admin_keys = api_keys
        .iter()
        .filter(|(role_opt, _)| role_opt.is_none())
        .take(1)
        .map(|(_, k)| k.clone())
        .collect();
    // Fail-closed authentication: whenever `--api-keys-file` / `TRAJECTDB_API_KEYS` (even if
    // empty/comment-only) or OIDC auth is configured, NEVER fall back to anonymous admin!
    let has_explicit_api_keys_cfg = parsed
        .val_or_env("--api-keys-file", "TRAJECTDB_API_KEYS_FILE")
        .is_some()
        || env::var("TRAJECTDB_API_KEYS").is_ok();
    cfg.auth_required =
        has_explicit_api_keys_cfg || !api_keys.is_empty() || cfg.oidc_config.is_some();

    if let Some(mb) = parsed
        .val_or_env("--block-cache-mb", "TRAJECTDB_BLOCK_CACHE_MB")
        .and_then(|s| s.parse::<usize>().ok())
    {
        cfg.block_cache_bytes = mb.saturating_mul(1024 * 1024);
    }
    if let Some(bytes) = parsed
        .val_or_env("--block-cache-bytes", "TRAJECTDB_BLOCK_CACHE_BYTES")
        .and_then(|s| s.parse::<usize>().ok())
    {
        cfg.block_cache_bytes = bytes;
    }
    if let Some(nvme_dir) = parsed.val_or_env("--nvme-cache-dir", "TRAJECTDB_NVME_CACHE_DIR")
        && !nvme_dir.trim().is_empty()
    {
        cfg.nvme_cache_dir = Some(PathBuf::from(nvme_dir));
    }
    if let Some(nvme_bytes) = parse_nvme_cache_max_bytes(&parsed)? {
        cfg.nvme_cache_max_bytes = nvme_bytes;
    }
    if parsed.bool_or_env("--auto-tenant-compaction", "TRAJECTDB_AUTO_TENANT_COMPACTION") {
        cfg.auto_tenant_compaction.enabled = true;
    }
    if let Some(raw) = parsed.val_or_env("--max-query-ms", "TRAJECTDB_MAX_QUERY_MS") {
        let ms = parse_guardrail_uint::<u64>(&raw, "--max-query-ms", "milliseconds")?;
        cfg.max_query_ms = Some(ms);
    }
    if let Some(raw) = parsed.val_or_env("--max-query-memory-mb", "TRAJECTDB_MAX_QUERY_MEMORY_MB")
    {
        let mb = parse_guardrail_uint::<usize>(&raw, "--max-query-memory-mb", "megabytes")?;
        cfg.max_query_memory_bytes = mb.saturating_mul(1024 * 1024);
    }
    if let Some(raw) = parsed.val_or_env(
        "--compaction-index-max-mb",
        "TRAJECTDB_COMPACTION_INDEX_MAX_MB",
    ) {
        let mb = parse_guardrail_uint::<usize>(&raw, "--compaction-index-max-mb", "megabytes")?;
        cfg.compaction_index_max_bytes = Some(mb.saturating_mul(1024 * 1024));
    }
    if let Some(raw) = parsed.val_or_env(
        "--compaction-index-per-tenant-max-mb",
        "TRAJECTDB_COMPACTION_INDEX_PER_TENANT_MAX_MB",
    ) {
        let mb = parse_guardrail_uint::<usize>(
            &raw,
            "--compaction-index-per-tenant-max-mb",
            "megabytes",
        )?;
        cfg.compaction_index_per_tenant_max_bytes = Some(mb.saturating_mul(1024 * 1024));
    }
    let rate_limit_rps = match parsed.val_or_env("--rate-limit-rps", "TRAJECTDB_RATE_LIMIT_RPS") {
        Some(raw) => {
            Some(parse_guardrail_uint::<u64>(&raw, "--rate-limit-rps", "requests per second")?)
                .filter(|&r| r > 0)
        }
        None => None,
    };
    if let Some(profile_str) =
        parsed.val_or_env("--compression-profile", "TRAJECTDB_COMPRESSION_PROFILE")
    {
        cfg.compression_profile = DbConfig::parse_compression_profile(&profile_str)?;
    }
    if let Some(region_raw) = parsed.val_or_env("--region-id", "TRAJECTDB_REGION_ID") {
        let trimmed = region_raw.trim();
        if !trimmed.is_empty() {
            let valid = trajectdb::cluster::geo_replication::RegionId::new(trimmed)?;
            cfg = cfg.with_region_id(valid.as_str().to_string());
        }
    }
    if let Some(copy_dir) = parsed.val_or_env("--copy-allowed-dir", "TRAJECTDB_COPY_ALLOWED_DIR") {
        let trimmed = copy_dir.trim();
        if !trimmed.is_empty() {
            cfg.copy_allowed_dir = Some(PathBuf::from(trimmed));
        }
    }
    let dict_file_dirs_configured = {
        let vals = parsed.vals("--dictionary-allowed-file-dirs");
        if !vals.is_empty() {
            vals.iter()
                .flat_map(|s| s.split(','))
                .any(|p| !p.trim().is_empty())
        } else {
            env::var("TRAJECTDB_DICTIONARY_ALLOWED_FILE_DIRS")
                .ok()
                .is_some_and(|v| v.split(',').any(|p| !p.trim().is_empty()))
        }
    };
    if dict_file_dirs_configured
        && (multi_raft_enabled || data_dir_is_multi_raft_member(&data_dir))
    {
        return Err(DbError::InvalidArgument(
            "--dictionary-allowed-file-dirs (and TRAJECTDB_DICTIONARY_ALLOWED_FILE_DIRS) is only supported on standalone (non-Multi-Raft) servers because FILE dictionary paths are node-local"
                .into(),
        ));
    }
    cfg.dictionary_allowed_file_dirs = parse_dictionary_allowed_file_dirs(&parsed)?;
    if parsed.bool_or_env("--run-crypto-post", "TRAJECTDB_RUN_CRYPTO_POST") {
        cfg = cfg.with_run_crypto_post_on_open(true);
    }
    if parsed.bool_or_env("--disable-query-cache", "TRAJECTDB_DISABLE_QUERY_CACHE") {
        cfg.enable_query_cache = false;
    }
    if let Some(secs_raw) = parsed.val_or_env(
        "--iceberg-refresh-interval-secs",
        "TRAJECTDB_ICEBERG_REFRESH_INTERVAL_SECS",
    ) {
        let secs = secs_raw.trim().parse::<u64>().ok().filter(|&s| s > 0).ok_or_else(|| {
            DbError::InvalidArgument(format!(
                "invalid --iceberg-refresh-interval-secs '{secs_raw}' (expected positive integer)"
            ))
        })?;
        cfg.iceberg_refresh_interval_secs = Some(secs);
    }
    if let Some(target_raw) = parsed.val_or_env(
        "--iceberg-refresh-target",
        "TRAJECTDB_ICEBERG_REFRESH_TARGET",
    ) {
        let trimmed = target_raw.trim();
        if !trimmed.is_empty() {
            cfg.iceberg_refresh_target = Some(trimmed.to_string());
        }
    }
    if let Some(table_raw) = parsed.val_or_env(
        "--iceberg-refresh-table",
        "TRAJECTDB_ICEBERG_REFRESH_TABLE",
    ) {
        let trimmed = table_raw.trim();
        if !trimmed.is_empty() {
            cfg.iceberg_refresh_table = trimmed.to_string();
        }
    }
    if let Some(query_raw) = parsed.val_or_env(
        "--iceberg-refresh-query",
        "TRAJECTDB_ICEBERG_REFRESH_QUERY",
    ) {
        let trimmed = query_raw.trim();
        if !trimmed.is_empty() {
            cfg.iceberg_refresh_query = trimmed.to_string();
        }
    }
    if parsed.bool_or_env(
        "--iceberg-refresh-object-store",
        "TRAJECTDB_ICEBERG_REFRESH_OBJECT_STORE",
    ) {
        cfg.iceberg_refresh_object_store = true;
    }

    let object_store_opt = build_object_store(&parsed)?;
    let stateless_s3_cfg = if stateless_s3 {
        let (store, default_prefix) = object_store_opt.ok_or_else(|| {
            DbError::InvalidArgument(
                "--stateless-s3 requires an object store (--object-store-dir, --object-store gs://... or s3://... or file:///..., or --s3-bucket)"
                    .into(),
            )
        })?;
        let mut s3_cfg = StatelessS3Config::from_env();
        if let Some(dur_raw) =
            parsed.val_or_env("--stateless-s3-durability", "TRAJECTDB_STATELESS_DURABILITY")
        {
            s3_cfg.durability = StatelessDurability::parse_env(&dur_raw).ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "invalid --stateless-s3-durability '{dur_raw}' (expected 'sync' or 'async')"
                ))
            })?;
        }
        if let Some(raw) = parsed.val_or_env(
            "--stateless-s3-max-cas-retries", "TRAJECTDB_STATELESS_MAX_CAS_RETRIES",
        ) {
            s3_cfg.max_cas_retries = raw.trim().parse::<usize>().ok().filter(|&n| n > 0)
                .ok_or_else(|| DbError::InvalidArgument(
                    "--stateless-s3-max-cas-retries requires a positive integer".into(),
                ))?;
        }
        if let Some(snap_raw) = parsed.val_or_env(
            "--stateless-s3-snapshot-every",
            "TRAJECTDB_STATELESS_SNAPSHOT_EVERY",
        ) {
            let n = snap_raw.trim().parse::<usize>().map_err(|_| {
                DbError::InvalidArgument(format!(
                    "invalid --stateless-s3-snapshot-every '{snap_raw}' (expected positive integer)"
                ))
            })?;
            if n == 0 {
                return Err(DbError::InvalidArgument(
                    "--stateless-s3-snapshot-every must be >= 1".into(),
                ));
            }
            s3_cfg.snapshot_every = n;
        }
        if let Some(grace_raw) = parsed
            .val_or_env("--gc-grace-secs", "TRAJECTDB_STATELESS_GC_GRACE_SECS")
            .or_else(|| env::var("TRAJECTDB_GC_GRACE_SECS").ok().filter(|v| !v.trim().is_empty()))
        {
            let secs = grace_raw.trim().parse::<u64>().map_err(|_| {
                DbError::InvalidArgument(format!(
                    "invalid --gc-grace-secs '{grace_raw}' (expected non-negative integer seconds)"
                ))
            })?;
            s3_cfg = s3_cfg.with_gc_grace_secs(secs);
        }
        if env::var("TRAJECTDB_STATELESS_PREFIX")
            .ok()
            .is_none_or(|v| v.trim().is_empty())
        {
            s3_cfg.prefix = default_prefix;
        }
        cfg.object_store_prefix = s3_cfg.prefix.clone();
        cfg.object_store_primary = false;
        cfg = cfg.with_stateless_s3(store, s3_cfg.clone());
        Some(s3_cfg)
    } else {
        if let Some((store, prefix)) = object_store_opt {
            cfg.cold_store = Some(store);
            cfg.object_store_prefix = prefix;
            cfg.object_store_primary =
                parsed.bool_or_env("--object-store-primary", "TRAJECTDB_OBJECT_STORE_PRIMARY");
        }
        None
    };
    let s3_primary_active = cfg.object_store_primary;
    // With --object-store-primary, readers only see what a flush has published. Timed
    // publication is on by default (1000 ms) so quiet writers reach read replicas without a
    // manual flush; pass 0 to disable. Each publishing flush rotates a WAL segment into the archive.
    let publish_interval_ms = parse_object_store_publish_interval_ms(
        parsed
            .val_or_env(
                "--object-store-publish-interval-ms",
                "TRAJECTDB_OBJECT_STORE_PUBLISH_INTERVAL_MS",
            )
            .as_deref(),
    )?;

    // Install SIGTERM/SIGINT handlers BEFORE `TrajectDb::open` so shutdown during WAL replay is caught cleanly!
    install_signal_handlers();

    // Bind `--health-bind` BEFORE `TrajectDb::open` so `/healthz` returns 200 and `/readyz`
    // returns 503 during slow WAL replay or S3 manifest/segment mounting.
    let early_health = match health_bind {
        Some(ref hb) => Some(EarlyHealthProbeHandle::spawn(hb)?),
        None => None,
    };

    let canonical_mv_non_finite_on_open = if let Some((mr_shard_id, ..)) = &multi_raft_setup {
        match trajectdb::cluster::multi_raft::shard_requires_canonical_mv_non_finite_on_open(
            &data_dir,
            *mr_shard_id,
        ) {
            Ok(flag) => flag,
            Err(e) => {
                if let Some(ref pre) = early_health {
                    pre.stop();
                }
                return Err(e);
            }
        }
    } else {
        false
    };

    let db = match TrajectDb::open_with_canonical_mv_non_finite(
        cfg,
        canonical_mv_non_finite_on_open,
    ) {
        Ok(db) => db,
        Err(e) => {
            if let Some(ref pre) = early_health {
                pre.stop();
            }
            return Err(e);
        }
    };
    db.audit_logger().set_failure_policy(audit_on_failure);
    if oidc_allow_loopback_jwks(&parsed) {
        db.oidc_verifier().set_allow_loopback_jwks(true);
    }
    let allow_private_stream_brokers = parsed.bools.contains("--allow-private-stream-brokers")
        || matches!(
            std::env::var("TRAJECTDB_ALLOW_PRIVATE_STREAM_BROKERS")
                .ok()
                .as_deref(),
            Some("1" | "true" | "TRUE" | "yes" | "YES")
        );
    if allow_private_stream_brokers {
        db.set_allow_private_stream_brokers(true);
    }
    if db
        .oidc_verifier()
        .config_snapshot()
        .is_some_and(|cfg| cfg.jwks_uri.as_deref().is_some_and(|u| !u.trim().is_empty()))
    {
        let _ = db.oidc_verifier().refresh_jwks_from_uri();
    }

    // Register least-privilege RBAC & SCRAM-SHA-256 roles for all configured API keys.
    register_cli_api_key_roles(&db, &api_keys)?;

    let scrub_interval_secs = parsed
        .val_or_env("--scrub-interval-secs", "TRAJECTDB_SCRUB_INTERVAL_SECS")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(3600);
    // Enforce fail-closed external-write guard BEFORE spawning stream consumers or HTTP/OTLP/PG/
    // gRPC/CH-TCP listeners whenever this node participates in a Multi-Raft shard group (`TRA-4`/`TRA-15`).
    if multi_raft_setup.is_some() {
        db.set_multi_raft_replica_guard(true);
    }

    let scrub_shutdown = Arc::new(AtomicBool::new(false));
    let scrub_handle = if scrub_interval_secs > 0 {
        Some(db.spawn_background_scrubber(
            Duration::from_secs(scrub_interval_secs),
            scrub_shutdown.clone(),
        ))
    } else {
        None
    };
    let stream_consumer_handle = if multi_raft_setup.is_none() {
        Some(db.spawn_stream_consumers(scrub_shutdown.clone()))
    } else {
        None
    };
    let cdc_shutdown = Arc::new(AtomicBool::new(false));
    let cdc_sink_handle = if multi_raft_setup.is_none() {
        Some(db.spawn_cdc_sink_worker(cdc_shutdown.clone()))
    } else {
        None
    };

    let mut http_cfg = http_admission_overrides(&parsed, HttpServerConfig::new(&bind))?;
    http_cfg.health_bind_addr = if early_health.is_some() {
        None
    } else {
        health_bind
    };
    http_cfg.prebound_health = early_health.clone();
    http_cfg.workers = workers;
    http_cfg.tls = tls.clone();
    http_cfg.internal_peer_token = mr_peer_token.clone();
    http_cfg.cors_allow_origins = cors_allow_origins;
    http_cfg.rate_limit_rps = rate_limit_rps;
    http_cfg.allowed_origins = parsed
        .val_or_env("--cors-allowed-origins", "TRAJECTDB_CORS_ALLOWED_ORIGINS")
        .map(|s| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
        .unwrap_or_default();
    http_cfg.allowed_hosts = parsed
        .val_or_env("--allowed-hosts", "TRAJECTDB_ALLOWED_HOSTS")
        .map(|s| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
        .unwrap_or_default();

    let http_handle = spawn_server_with_config(db.clone(), http_cfg)?;
    let scheme = if tls.is_some() { "https" } else { "http" };
    println!(
        "TrajectDB v{} node '{}' listening on {scheme}://{} (workers={workers}, tls={}, auth={}, s3_primary={}, stateless_s3={}, wal_fsync_every={wal_fsync_every})",
        env!("CARGO_PKG_VERSION"),
        db.storage_node_id()?,
        http_handle.addr,
        tls.is_some(),
        !api_keys.is_empty(),
        s3_primary_active,
        stateless_s3
    );
    if let Some(ref s3_cfg) = stateless_s3_cfg {
        println!(
            "  Stateless S3 mode enabled (prefix='{}', durability={}, snapshot_every={}, max_cas_retries={}, max_batch_spans={}, flush_interval_ms={}, max_cache_mb={})",
            s3_cfg.prefix,
            s3_cfg.durability.as_str(),
            s3_cfg.snapshot_every,
            s3_cfg.max_cas_retries,
            s3_cfg.max_batch_spans,
            s3_cfg.flush_interval_ms,
            s3_cfg.max_cache_bytes / (1024 * 1024)
        );
    }
    if let Some(ref ha) = http_handle.health_addr {
        println!("  Health/Metrics probe port: http://{ha}/readyz");
    }

    let multi_raft_node = if let Some((
        mr_shard_id,
        mr_node_id,
        mr_bind,
        mr_peers,
        mr_shared_db,
        mr_cli_tls,
        mr_sni,
        mr_hb_ms,
        mr_et_ms,
    )) = multi_raft_setup
    {
        let peer_count = mr_peers.len();
        let mut mcfg = MultiRaftNodeConfig::new(mr_node_id, &mr_bind, &data_dir)
            .with_shared_db(mr_shared_db);
        if let Some(kr) = db.active_key_ring() {
            mcfg = mcfg
                .with_key_ring(kr)
                .with_legacy_plaintext_raft_migration(true);
        }
        mcfg.tls_server = tls.clone();
        mcfg.tls_client = mr_cli_tls;
        mcfg.tls_server_name = mr_sni;
        if let Some(ref tok) = mr_peer_token {
            mcfg = mcfg.with_peer_auth_token(tok.clone());
        }
        if !mr_allowed_peers.is_empty() {
            mcfg = mcfg.with_allowed_peer_identities(mr_allowed_peers.clone());
        }
        if let Some(hb) = mr_hb_ms {
            mcfg.heartbeat_ms = hb;
        }
        if let Some(et) = mr_et_ms {
            mcfg.election_timeout_ms = et;
        }
        // Printed before the listener starts, so the warning is on stderr by the time the
        // listener answers.
        let peer_auth = trajectdb::cluster::multi_raft::multi_raft_peer_auth_mode(
            mcfg.tls_server.as_ref(),
            mcfg.peer_auth_token.as_deref(),
        );
        match peer_auth {
            "none" => eprintln!(
                "[trajectdb] warning: Multi-Raft listener {mr_bind} has no peer authentication (peer_auth=none): any client that reaches it can act as a replica and change this shard's data; configure mutual TLS (--tls-client-ca) or --raft-peer-token"
            ),
            "token" | "tls_token" => eprintln!(
                "[trajectdb] warning: Multi-Raft listener {mr_bind} authenticates peers with the shared peer token (peer_auth={peer_auth}): every token holder is every peer and a cluster superuser at the consensus layer; use mutual TLS (--tls-client-ca) to bind each peer to one node id"
            ),
            _ => {}
        }
        let node = MultiRaftClusterNode::spawn(mcfg)?;
        node.add_shard(mr_shard_id, mr_peers, Arc::new(db.clone()), None)?;
        println!(
            "  Multi-Raft quorum group shard={mr_shard_id} node_id={mr_node_id} listening on {} (peers={peer_count}, tls={}, peer_auth={peer_auth})",
            node.addr(),
            tls.is_some()
        );
        Some(node)
    } else {
        None
    };

    let wan_mesh_handle = if let Some(ref wbind) = wan_bind {
        use trajectdb::cluster::geo_replication::{
            GeoResidencyRegistry, RegionId, WanAuthConfig, WanCompression, WanReplicationMesh,
            WanStreamConfig,
        };
        let local_reg = RegionId::new(
            region_id_raw
                .as_deref()
                .ok_or_else(|| DbError::InvalidArgument("--wan-bind requires --region-id".into()))?,
        )?;
        let hmac_key: Option<[u8; 32]> = wan_hmac_raw.as_deref().map(|s| {
            let b = s.as_bytes();
            if b.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(b);
                arr
            } else {
                let mut h = trajectdb::crypto::blake3::Blake3Hasher::new();
                h.update(b"trajectdb-wan-hmac-v1\0");
                h.update(b);
                h.finalize()
            }
        });
        let wan_client_tls = if wan_server_tls.is_some() || wan_tls_client_ca.is_some() {
            let ca = wan_tls_client_ca
                .clone()
                .or_else(|| parsed.val_or_env("--tls-client-ca", "TRAJECTDB_TLS_CLIENT_CA"));
            if ca.is_some() {
                load_client_tls_from_flags(ca, wan_tls_cert.clone(), wan_tls_key.clone())?
            } else {
                None
            }
        } else {
            None
        };
        let srv_auth = WanAuthConfig {
            hmac_secret: hmac_key,
            require_hmac: hmac_key.is_some(),
            tls_server: wan_server_tls.clone(),
            tls_client: None,
            tls_server_name: None,
            io_timeout: Duration::from_secs(5),
            verify_peer_region_identity: wan_has_mtls,
            allowed_peer_identities: wan_allowed_peers.clone(),
        };
        let cli_auth = WanAuthConfig {
            hmac_secret: hmac_key,
            require_hmac: hmac_key.is_some(),
            tls_server: None,
            tls_client: wan_client_tls,
            tls_server_name: wan_tls_sni.clone().or_else(|| {
                if wan_server_tls.is_some() {
                    Some("localhost".to_string())
                } else {
                    None
                }
            }),
            io_timeout: Duration::from_secs(5),
            verify_peer_region_identity: false,
            allowed_peer_identities: std::collections::BTreeMap::new(),
        };
        let ckpt_path = Path::new(&data_dir)
            .join("cluster")
            .join("wan_checkpoint.twnc");
        let outbound_dir = Path::new(&data_dir).join("cluster").join("wan_outbound");
        let mut scfg = WanStreamConfig::new(local_reg.clone())
            .with_compression(WanCompression::Zstd)
            .with_checkpoint(ckpt_path, None)
            .with_outbound_log_dir(outbound_dir)
            .with_max_retained_bytes(wan_max_retained_bytes);
        if let Some(k) = hmac_key {
            scfg = scfg.with_hmac_secret(k, true);
        }
        let reg = Arc::new(GeoResidencyRegistry::new());
        let mesh = Arc::new(WanReplicationMesh::start(
            wbind,
            Arc::new(db.clone()),
            reg,
            scfg,
            srv_auth,
        )?);
        for (peer_reg, peer_addr) in &wan_peer_specs {
            if peer_reg != &local_reg {
                mesh.add_peer(peer_reg.clone(), peer_addr.clone(), cli_auth.clone())?;
            }
        }
        db.attach_wan_mesh(Arc::clone(&mesh))?;
        let repl_handle = mesh.spawn_background_replicator(Duration::from_millis(wan_poll_ms))?;
        println!(
            "  Cross-Region WAN Replication (TWAN01) region={} listening on {} (peers={}, tls={}, hmac={})",
            local_reg,
            mesh.local_addr()?,
            wan_peer_specs.len(),
            tls.is_some(),
            hmac_key.is_some()
        );
        Some((mesh, repl_handle))
    } else {
        None
    };

    let pg_handle = if let Some(ref paddr) = pg_bind {
        let mut pg_cfg = PgWireConfig::new(paddr);
        pg_cfg.max_connections = pg_max_conns;
        pg_cfg.tls = tls.clone();
        pg_cfg.require_tls = tls.is_some();
        pg_cfg.auth_mode = PgAuthMode::ScramSha256;
        let h = spawn_pgwire_server_with_config(db.clone(), pg_cfg)?;
        println!(
            "  PostgreSQL Wire Protocol v3.0 listening on {} (tls={}, auth=SCRAM-SHA-256, max_conns={pg_max_conns})",
            h.addr,
            tls.is_some()
        );
        Some(h)
    } else {
        None
    };

    let grpc_handle = if let Some(ref gaddr) = grpc_bind {
        let mut gcfg = trajectdb::server::grpc::GrpcServerConfig::new(gaddr);
        gcfg.workers = workers;
        gcfg.tls = tls.clone();
        let gh = trajectdb::server::grpc::spawn_grpc_server(db.clone(), gcfg)?;
        println!(
            "  Native HTTP/2 gRPC (OTLP :4317 + Arrow Flight + Health) listening on {} (tls={}, auth={})",
            gh.addr,
            tls.is_some(),
            !api_keys.is_empty()
        );
        Some(gh)
    } else {
        None
    };

    let ch_tcp_handle = if let Some(ref ch_addr) = ch_tcp_bind {
        let ch_cfg = ClickHouseTcpConfig::new(ch_addr)
            .with_tls_config(tls.as_ref().map(|t| Arc::clone(&t.inner)));
        let ch = spawn_clickhouse_tcp_server_with_config(db.clone(), ch_cfg)?;
        println!(
            "  ClickHouse Native TCP protocol listening on {} (tls={})",
            ch.addr(),
            tls.is_some()
        );
        Some(ch)
    } else {
        None
    };

    // Keep sync micro-segments under control even without an external
    // maintenance worker. Allow management commands to pause merges.
    let stateless_maintenance = stateless_s3.then(|| {
        let db = db.clone();
        let shutdown = scrub_shutdown.clone();
        thread::spawn(move || {
            while !shutdown.load(Ordering::Acquire) {
                if let Err(error) = db.compact_stateless_if_needed(512) {
                    eprintln!("[trajectdb] stateless compaction failed: {error}");
                }
                for _ in 0..300 {
                    if shutdown.load(Ordering::Acquire) { return; }
                    thread::sleep(Duration::from_millis(100));
                }
            }
        })
    });

    // Timed publication for object-store readers. It stops when draining starts; the final
    // shutdown flush below publishes anything written after that.
    let object_store_publisher = (s3_primary_active && publish_interval_ms > 0).then(|| {
        db.spawn_object_store_publisher(
            Duration::from_millis(publish_interval_ms),
            scrub_shutdown.clone(),
        )
    });

    // Background transient-audit-I/O recovery timer: if an audit append fails transiently
    // (e.g. ENOSPC/EMFILE), `/readyz` returns 503 and K8s stops routing traffic to the pod.
    // Probing periodically in the background verifies the committed prefix and clears the
    // degraded flag automatically once storage recovers without requiring a manual restart.
    let audit_recovery_handle = {
        let db = db.clone();
        let shutdown = scrub_shutdown.clone();
        thread::spawn(move || {
            while !shutdown.load(Ordering::Acquire) {
                if db.audit_logger().is_transient_degraded() {
                    match db.audit_logger().try_recover_transient() {
                        Ok(true) => {
                            eprintln!(
                                "[trajectdb] audit ledger recovered from transient I/O failure; pod ready"
                            );
                        }
                        Ok(false) => {}
                        Err(e) => {
                            eprintln!(
                                "[trajectdb] background audit recovery still degraded: {e}"
                            );
                        }
                    }
                }
                for _ in 0..20 {
                    if shutdown.load(Ordering::Acquire) {
                        return;
                    }
                    thread::sleep(Duration::from_millis(100));
                }
            }
        })
    };

    // Wait cleanly for SIGTERM or SIGINT. With `--exit-on-storage-fault`, a failed WAL write or
    // fsync also ends the wait: the node drains, skips the final flush and exits with status 1,
    // so the orchestrator restarts it and WAL recovery decides what was durable. A corrupt
    // object-store manifest or a read-only latch never exits; they keep `/readyz` at 503.
    let mut wal_fault_exit = false;
    while !SIGNAL_STOP.load(Ordering::Acquire) {
        if exit_on_storage_fault && db.wal_sync_fault_latched() {
            wal_fault_exit = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }

    if wal_fault_exit {
        eprintln!(
            "[trajectdb] ERROR: WAL write or fsync failed; draining ({drain_secs}s), then exiting with status 1 so the node restarts and WAL recovery runs (--exit-on-storage-fault)"
        );
    } else {
        eprintln!("[trajectdb] signal received — entering graceful drain ({drain_secs}s)...");
    }
    scrub_shutdown.store(true, Ordering::Release);
    db.cancel_cdc_dlq_replays();
    http_handle.begin_drain();
    if let Some(ref ch) = ch_tcp_handle {
        ch.begin_drain();
    }
    if let Some(ref pg) = pg_handle {
        pg.begin_drain();
    }
    if let Some(ref gh) = grpc_handle {
        gh.begin_drain();
    }
    if drain_secs > 0 {
        thread::sleep(Duration::from_secs(drain_secs));
    }
    // After the drain window, cancel any still-running statements (`COPY`, `OPTIMIZE`, long
    // queries) so they roll back cleanly, deliver a definitive error to clients, and release
    // locks promptly before the final shutdown flush.
    db.begin_shutdown();
    if let Some(ch) = ch_tcp_handle {
        ch.stop();
    }
    if let Some(pg) = pg_handle {
        pg.stop();
    }
    if let Some(gh) = grpc_handle {
        gh.stop();
    }
    if let Some((mesh, mut repl)) = wan_mesh_handle {
        repl.stop();
        mesh.shutdown();
    }
    if let Some(mr) = multi_raft_node {
        mr.stop();
    }
    http_handle.stop();
    if let Some(sh) = scrub_handle {
        let _ = sh.join();
    }
    if let Some(handle) = stateless_maintenance {
        let _ = handle.join();
    }
    if let Some(handle) = object_store_publisher {
        let _ = handle.join();
    }
    if let Some(sh) = stream_consumer_handle {
        let _ = sh.join();
    }
    let _ = audit_recovery_handle.join();
    if wal_fault_exit {
        // No final flush: the WAL refuses writes, and recovery after the restart replays only
        // what reached the disk. Do not block exit(1) on outbound CDC network sockets.
        cdc_shutdown.store(true, Ordering::Release);
        db.notify_cdc_sink_worker();
        eprintln!("[trajectdb] exiting with status 1 after a WAL storage fault");
        std::process::exit(1);
    }
    // Listeners and stream consumers have stopped, so no new spans can be enqueued; signal
    // the CDC workers to finish promptly and persist any remaining queued records to DLQ.
    cdc_shutdown.store(true, Ordering::Release);
    db.notify_cdc_sink_worker();
    if let Some(ch) = cdc_sink_handle {
        let _ = ch.join();
    }
    eprintln!("[trajectdb] flushing memtable, Merkle-DAG, Eval LSM, WAL fsync & S3 sync...");
    flush_then_checkpoint_audit(
        || db.flush().and_then(|()| db.custom_tables().flush_all()),
        db.audit_logger(),
    )?;
    eprintln!("[trajectdb] shutdown complete.");
    Ok(())
}

/// Whether `serve` exits after a failed WAL write or fsync. `--exit-on-storage-fault` turns
/// it on. Otherwise `TRAJECTDB_EXIT_ON_STORAGE_FAULT` decides (`1`, `true` or `yes` for on;
/// `0`, `false` or `no` for off). Without either, it is on only for a Multi-Raft replica,
/// where the other replicas keep serving while this one restarts. A single node stays up,
/// not ready for writes, so it keeps serving reads until it is restarted.
fn resolve_exit_on_storage_fault(
    flag: bool,
    env_value: Option<&str>,
    multi_raft_enabled: bool,
) -> Result<bool> {
    if flag {
        return Ok(true);
    }
    match env_value.map(|v| v.trim().to_ascii_lowercase()) {
        None => Ok(multi_raft_enabled),
        Some(v) if v.is_empty() => Ok(multi_raft_enabled),
        Some(v) => match v.as_str() {
            "1" | "true" | "yes" => Ok(true),
            "0" | "false" | "no" => Ok(false),
            _ => Err(DbError::InvalidArgument(format!(
                "invalid TRAJECTDB_EXIT_ON_STORAGE_FAULT '{v}' (expected 1, true, yes, 0, false or no)"
            ))),
        },
    }
}

/// Run the shutdown storage flush, then anchor buffered audit records. The audit checkpoint runs
/// even when the flush fails, so a flush error cannot leave the buffered read tail outside the
/// checkpoint. The flush result is returned after the checkpoint attempt.
fn flush_then_checkpoint_audit(
    flush: impl FnOnce() -> Result<()>,
    audit: &trajectdb::security::AuditLogger,
) -> Result<()> {
    let flushed = flush();
    if let Err(e) = audit.flush_checkpoint() {
        eprintln!("[trajectdb] warning: audit shutdown checkpoint failed: {e}");
    }
    flushed
}

fn detect_reader_stateless_s3(
    store: &Arc<dyn trajectdb::storage::object_store::ObjectStore>,
    shard_prefix: &str,
    keyring: Option<&trajectdb::crypto::aead::KeyRing>,
    explicit_stateless_s3: bool,
) -> bool {
    if explicit_stateless_s3 {
        return true;
    }
    let classic_cat = trajectdb::storage::compactor::ManifestCatalog::new(
        Arc::clone(store),
        shard_prefix,
    )
    .with_key_ring(keyring.cloned());
    if classic_cat.load_latest().ok().flatten().is_some() {
        return false;
    }
    let clean_p = shard_prefix.trim_matches('/');
    let current_key = if clean_p.is_empty() {
        "stateless_manifests/CURRENT".to_string()
    } else {
        format!("{clean_p}/stateless_manifests/CURRENT")
    };
    let v1_key = trajectdb::storage::stateless_ingest::stateless_manifest_key(shard_prefix, 1);
    if store.exists(&current_key).unwrap_or(false) || store.exists(&v1_key).unwrap_or(false) {
        return true;
    }
    let stateless_dir = if clean_p.is_empty() {
        "stateless_manifests/".to_string()
    } else {
        format!("{clean_p}/stateless_manifests/")
    };
    store
        .list(&stateless_dir)
        .map(|keys| !keys.is_empty())
        .unwrap_or(false)
}

fn cmd_reader(args: &[String]) -> Result<()> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_reader_usage();
        return Ok(());
    }
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--data",
            "--lake-local-root",
            "--lake-mount",
            "--data-dir",
            "--node-id",
            "--bind",
            "--health-bind",
            "--pg-bind",
            "--pg-max-conns",
            "--clickhouse-tcp-port",
            "--workers", "--http-max-queue", "--http-max-connections", "--http-max-pending-per-ip",
            "--object-store",
            "--object-store-dir",
            "--object-store-prefix",
            "--object-store-prefixes",
            "--s3-endpoint",
            "--s3-bucket",
            "--s3-region",
            "--s3-access-key-env",
            "--s3-secret-key-env",
            "--s3-session-token-env",
            "--s3-creds-file",
            "--s3-ca-cert",
            "--gcs-endpoint",
            "--gcs-ca-cert",
            "--gcs-access-token",
            "--nvme-cache-dir",
            "--nvme-cache-mb",
            "--nvme-cache-max-mb",
            "--nvme-cache-gb",
            "--block-cache-mb",
            "--block-cache-bytes",
            "--manifest-poll-ms",
            "--sync-interval-secs",
            "--raft-peer-token",
            "--max-query-ms",
            "--max-query-memory-mb",
            "--compaction-index-max-mb",
            "--compaction-index-per-tenant-max-mb",
            "--rate-limit-rps",
            "--cors-allow-origin",
            "--cors-allow-origins",
            "--drain-secs",
            "--tls-cert",
            "--tls-key",
            "--tls-client-ca",
            "--api-keys-file",
            "--kms-key-file",
            "--kms-key-env",
            "--kms-provider",
            "--kms-key-id",
            "--kms-endpoint",
            "--kms-local-secret",
            "--kms-ca-cert",
            "--kms-client-cert",
            "--kms-client-key",
            "--kms-cache-ttl-secs",
            "--oidc-issuer",
            "--oidc-audience",
            "--oidc-jwks-json",
            "--oidc-jwks-file",
            "--oidc-jwks-uri",
            "--oidc-hs256-secret",
            "--oidc-allowed-algs",
            "--oidc-role-claim",
            "--oidc-tenant-claim",
            "--oidc-tenant-column",
            "--oidc-admin-roles",
            "--oidc-write-roles",
            "--oidc-clock-skew-secs",
            "--audit-log-path",
            "--audit-on-failure",
            "--cors-allowed-origins",
            "--allowed-hosts",
            "--region-id",
        ],
        &[
            "--allow-insecure-bind",
            "--gcs-use-gcloud-auth",
            "--oidc-allow-loopback-jwks",
            "--run-crypto-post",
            "--object-store-primary",
            "--stateless-s3",
            "--disable-query-cache",
            "--audit-ephemeral",
        ],
    )?;
    if !parsed.positionals.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "unexpected positional arguments to 'reader': {:?}",
            parsed.positionals
        )));
    }
    let cors_allow_origins = parse_cors_allow_origins(&parsed)?;

    let bind = parsed
        .val_or_env("--bind", "TRAJECTDB_BIND")
        .unwrap_or_else(|| "127.0.0.1:4318".into());
    let health_bind = parsed.val_or_env("--health-bind", "TRAJECTDB_HEALTH_BIND");
    let pg_bind = parsed.val_or_env("--pg-bind", "TRAJECTDB_PG_BIND");
    let clickhouse_tcp_port: u16 =
        match parsed.val_or_env("--clickhouse-tcp-port", "TRAJECTDB_CLICKHOUSE_TCP_PORT") {
            Some(raw) => raw.trim().parse::<u16>().map_err(|_| {
                DbError::InvalidArgument(format!(
                    "invalid --clickhouse-tcp-port '{raw}' (expected 0=disabled or 1..=65535)"
                ))
            })?,
            None => 0,
        };
    let ch_tcp_bind = resolve_ch_tcp_bind(&bind, clickhouse_tcp_port);
    let workers = parsed
        .val_or_env("--workers", "TRAJECTDB_WORKERS")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(16);
    let pg_max_conns = parsed
        .val_or_env("--pg-max-conns", "TRAJECTDB_PG_MAX_CONNS")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(256);
    let drain_secs = parsed
        .val_or_env("--drain-secs", "TRAJECTDB_DRAIN_SECS")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(2);
    let allow_insecure = parsed.bool_or_env("--allow-insecure-bind", "TRAJECTDB_ALLOW_INSECURE_BIND");

    let manifest_poll_ms: u64 = if let Some(raw) = parsed.val("--manifest-poll-ms") {
        let ms = raw.trim().parse::<u64>().map_err(|_| {
            DbError::InvalidArgument(format!("invalid --manifest-poll-ms '{raw}'"))
        })?;
        if ms == 0 {
            return Err(DbError::InvalidArgument(
                "--manifest-poll-ms must be >= 1".into(),
            ));
        }
        ms
    } else if let Some(raw) = parsed.val("--sync-interval-secs") {
        let secs = raw.trim().parse::<u64>().map_err(|_| {
            DbError::InvalidArgument(format!("invalid --sync-interval-secs '{raw}'"))
        })?;
        if secs == 0 {
            return Err(DbError::InvalidArgument(
                "--sync-interval-secs must be >= 1".into(),
            ));
        }
        secs.saturating_mul(1000)
    } else if let Ok(raw) = env::var("TRAJECTDB_MANIFEST_POLL_MS")
        && !raw.trim().is_empty()
    {
        raw.trim().parse::<u64>().map_err(|_| {
            DbError::InvalidArgument(format!("invalid TRAJECTDB_MANIFEST_POLL_MS '{raw}'"))
        })?
        .max(10)
    } else if let Ok(raw) = env::var("TRAJECTDB_SYNC_INTERVAL_SECS")
        && !raw.trim().is_empty()
    {
        raw.trim()
            .parse::<u64>()
            .map_err(|_| {
                DbError::InvalidArgument(format!("invalid TRAJECTDB_SYNC_INTERVAL_SECS '{raw}'"))
            })?
            .max(1)
            .saturating_mul(1000)
    } else {
        500
    };

    let tls = load_server_tls(&parsed)?;
    let api_keys = load_api_keys(&parsed)?;
    let keyring = load_keyring(&parsed)?;
    let oidc_cfg = load_oidc_config(&parsed)?;
    let kms_cfg = load_kms_provider(&parsed)?;

    // Fail-closed security check on non-loopback binds (identical to `serve`!)
    let non_loopback_http = !is_loopback_bind(&bind);
    let non_loopback_pg = pg_bind.as_deref().is_some_and(|p| !is_loopback_bind(p));
    let non_loopback_ch_tcp = ch_tcp_bind.as_deref().is_some_and(|c| !is_loopback_bind(c));
    if (non_loopback_http || non_loopback_pg || non_loopback_ch_tcp)
        && (tls.is_none() || (api_keys.is_empty() && oidc_cfg.is_none()))
        && !allow_insecure
    {
        return Err(DbError::InvalidArgument(
            "reader refusing to bind non-loopback address without BOTH TLS (--tls-cert/--tls-key) AND auth (--api-keys-file / TRAJECTDB_API_KEYS or TRAJECTDB_OIDC_*); pass --allow-insecure-bind only for isolated local dev".into(),
        ));
    }

    let (store, default_prefix) = build_object_store(&parsed)?.ok_or_else(|| {
        DbError::InvalidArgument(
            "reader requires an object store (--object-store gs://...|s3://...|file:///..., --object-store-dir DIR, or --s3-bucket)"
                .into(),
        )
    })?;
    let prefixes = reader_mounts(&parsed, default_prefix)?;
    let primary_prefix = &prefixes[0].1;

    let node_id = parsed
        .val_or_env("--node-id", "TRAJECTDB_NODE_ID")
        .or_else(|| env::var("POD_NAME").ok().filter(|s| !s.trim().is_empty()))
        .or_else(|| env::var("HOSTNAME").ok().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| "reader-0".into());

    let scratch_data_dir = parsed
        .val("--data")
        .or_else(|| parsed.val("--data-dir"))
        .map(PathBuf::from)
        .unwrap_or_else(|| env::temp_dir().join(format!("trajectdb_reader_{node_id}")));

    let kms_cache_ttl_secs = parsed
        .val_or_env("--kms-cache-ttl-secs", "TRAJECTDB_KMS_CACHE_TTL_SECS")
        .and_then(|s| s.parse::<u64>().ok())
        .map(|ttl| ttl.max(1));
    let audit_log_path = parsed
        .val_or_env("--audit-log-path", "TRAJECTDB_AUDIT_LOG_PATH")
        .map(PathBuf::from);
    let audit_on_failure = audit_failure_policy(&parsed)?;
    let block_cache_bytes_override = parsed
        .val_or_env("--block-cache-bytes", "TRAJECTDB_BLOCK_CACHE_BYTES")
        .and_then(|s| s.parse::<usize>().ok())
        .or_else(|| {
            parsed
                .val_or_env("--block-cache-mb", "TRAJECTDB_BLOCK_CACHE_MB")
                .and_then(|s| s.parse::<usize>().ok())
                .map(|mb| mb.saturating_mul(1024 * 1024))
        });
    let nvme_cache_dir = parsed
        .val_or_env("--nvme-cache-dir", "TRAJECTDB_NVME_CACHE_DIR")
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let nvme_cache_max_bytes = parse_nvme_cache_max_bytes(&parsed)?;
    let max_query_ms = match parsed.val_or_env("--max-query-ms", "TRAJECTDB_MAX_QUERY_MS") {
        Some(raw) => Some(parse_guardrail_uint::<u64>(&raw, "--max-query-ms", "milliseconds")?),
        None => None,
    };
    let max_query_memory_bytes =
        match parsed.val_or_env("--max-query-memory-mb", "TRAJECTDB_MAX_QUERY_MEMORY_MB") {
            Some(raw) => {
                let mb = parse_guardrail_uint::<usize>(&raw, "--max-query-memory-mb", "megabytes")?;
                Some(mb.saturating_mul(1024 * 1024))
            }
            None => None,
        };
    let compaction_index_max_bytes = match parsed.val_or_env(
        "--compaction-index-max-mb",
        "TRAJECTDB_COMPACTION_INDEX_MAX_MB",
    ) {
        Some(raw) => {
            let mb = parse_guardrail_uint::<usize>(&raw, "--compaction-index-max-mb", "megabytes")?;
            Some(mb.saturating_mul(1024 * 1024))
        }
        None => None,
    };
    let compaction_index_per_tenant_max_bytes = match parsed.val_or_env(
        "--compaction-index-per-tenant-max-mb",
        "TRAJECTDB_COMPACTION_INDEX_PER_TENANT_MAX_MB",
    ) {
        Some(raw) => {
            let mb = parse_guardrail_uint::<usize>(
                &raw,
                "--compaction-index-per-tenant-max-mb",
                "megabytes",
            )?;
            Some(mb.saturating_mul(1024 * 1024))
        }
        None => None,
    };
    let rate_limit_rps = match parsed.val_or_env("--rate-limit-rps", "TRAJECTDB_RATE_LIMIT_RPS") {
        Some(raw) => {
            Some(parse_guardrail_uint::<u64>(&raw, "--rate-limit-rps", "requests per second")?)
                .filter(|&r| r > 0)
        }
        None => None,
    };
    let region_id = if let Some(region_raw) = parsed.val_or_env("--region-id", "TRAJECTDB_REGION_ID")
    {
        let trimmed = region_raw.trim();
        if !trimmed.is_empty() {
            let valid = trajectdb::cluster::geo_replication::RegionId::new(trimmed)?;
            Some(valid.as_str().to_string())
        } else {
            None
        }
    } else {
        None
    };
    let run_crypto_post = parsed.bool_or_env("--run-crypto-post", "TRAJECTDB_RUN_CRYPTO_POST");
    let explicit_stateless_s3 = parsed.bool_or_env("--stateless-s3", "TRAJECTDB_STATELESS_S3");
    let disable_query_cache =
        parsed.bool_or_env("--disable-query-cache", "TRAJECTDB_DISABLE_QUERY_CACHE");
    let allow_loopback_jwks = oidc_allow_loopback_jwks(&parsed);
    let has_nvme = nvme_cache_dir.is_some();

    // Without --data or --audit-log-path the audit ledger lives in a temporary directory and is
    // lost with it. Refuse that on a production-shaped reader (non-loopback bind or any
    // authentication, whatever the TLS setting) unless the operator accepts it explicitly.
    let audit_ephemeral = parsed.bool_or_env("--audit-ephemeral", "TRAJECTDB_AUDIT_EPHEMERAL");
    let explicit_data_dir = parsed.val("--data").is_some() || parsed.val("--data-dir").is_some();
    if !explicit_data_dir && audit_log_path.is_none() {
        let auth_configured = !api_keys.is_empty()
            || oidc_cfg.is_some()
            || parsed
                .val_or_env("--api-keys-file", "TRAJECTDB_API_KEYS_FILE")
                .is_some()
            || env::var("TRAJECTDB_API_KEYS").is_ok();
        let production_shape =
            non_loopback_http || non_loopback_pg || non_loopback_ch_tcp || auth_configured;
        if production_shape && !audit_ephemeral {
            return Err(DbError::InvalidArgument(format!(
                "reader has no durable audit location: pass --data DIR (ledger under DIR/audit, or DIR/shard_<i>/audit with several prefixes) or --audit-log-path FILE, or --audit-ephemeral to accept losing audit history on restart (the ledger would otherwise live under the temporary directory '{}')",
                scratch_data_dir.display()
            )));
        }
        eprintln!(
            "WARN: reader audit ledger is under the temporary directory '{}' and is lost when that directory is removed; pass --data DIR or --audit-log-path FILE to keep audit history across restarts",
            scratch_data_dir.display()
        );
    }

    install_signal_handlers();

    let reader_draining = Arc::new(AtomicBool::new(false));
    let health_shutdown = Arc::new(AtomicBool::new(false));
    let health_groups: Arc<std::sync::OnceLock<(Arc<ReaderGroups>, Vec<usize>)>> =
        Arc::new(std::sync::OnceLock::new());
    // Bind `--health-bind` BEFORE opening/mounting prefixes so `/healthz` answers 200 and
    // `/readyz` answers 503 during slow S3 manifest/segment mounting.
    let health_server = if let Some(ref hb) = health_bind {
        Some(spawn_reader_health_server(
            hb,
            Arc::clone(&health_groups),
            reader_draining.clone(),
            health_shutdown.clone(),
        )?)
    } else {
        None
    };

    let shard_count = prefixes.len().max(1);
    let mut groups = ReaderGroups::with_capacity(shard_count);
    let tailer_shutdown = Arc::new(AtomicBool::new(false));
    let mut tailer_handles: Vec<thread::JoinHandle<()>> = Vec::with_capacity(shard_count);

    let has_explicit_api_keys_cfg = parsed
        .val_or_env("--api-keys-file", "TRAJECTDB_API_KEYS_FILE")
        .is_some()
        || env::var("TRAJECTDB_API_KEYS").is_ok();
    let lake = lake_policy(&parsed)?;

    // Build all shard configs first, then open/mount prefixes in parallel (up to 8 workers).
    let mut open_tasks: Vec<(usize, Option<usize>, DbConfig)> = Vec::with_capacity(prefixes.len());
    // Physical indexes isolate scratch/cache paths; only configured logical IDs route reads.
    for (shard_idx, (shard_id, shard_prefix)) in prefixes.iter().enumerate() {
        let shard_scratch = if shard_count == 1 {
            scratch_data_dir.clone()
        } else {
            scratch_data_dir.join(format!("shard_{shard_idx}"))
        };
        let mut cfg = DbConfig::new(&shard_scratch)
            .with_external_access_policy(lake.clone())
            .with_read_only(true)
            .with_manifest_poll_interval_ms(manifest_poll_ms);
        cfg.node_id = if shard_count == 1 {
            node_id.clone()
        } else {
            format!("{node_id}-shard-{shard_idx}")
        };
        let use_stateless_s3 = detect_reader_stateless_s3(
            &store,
            shard_prefix,
            keyring.as_ref(),
            explicit_stateless_s3,
        );
        if use_stateless_s3 {
            let s3_cfg = trajectdb::storage::stateless_ingest::StatelessS3Config::new(
                shard_prefix.clone(),
                shard_scratch.join("stateless_cache"),
            )
            .with_manifest_poll_ttl_ms(manifest_poll_ms);
            cfg.cold_store = Some(Arc::clone(&store));
            cfg.object_store_primary = false;
            cfg.object_store_prefix = shard_prefix.clone();
            cfg = cfg.with_stateless_s3(Arc::clone(&store), s3_cfg);
        } else {
            cfg.cold_store = Some(Arc::clone(&store));
            cfg.object_store_primary = true;
            cfg.object_store_prefix = shard_prefix.clone();
        }
        cfg.pq_tls_enabled = tls.is_some();
        cfg.key_ring = keyring.clone();
        cfg.oidc_config = oidc_cfg.clone();
        if let Some((ref provider, ref key_id)) = kms_cfg {
            cfg.kms_provider = Some(Arc::clone(provider));
            cfg.kms_key_id = Some(key_id.clone());
        }
        if let Some(ttl) = kms_cache_ttl_secs {
            cfg.kms_cache_ttl_secs = ttl;
        }
        if let Some(ref audit_p) = audit_log_path {
            cfg.audit_log_path = Some(audit_p.clone());
        }
        cfg.cli_bare_admin_keys = api_keys
            .iter()
            .filter(|(role_opt, _)| role_opt.is_none())
            .take(1)
            .map(|(_, k)| k.clone())
            .collect();
        cfg.auth_required =
            has_explicit_api_keys_cfg || !api_keys.is_empty() || cfg.oidc_config.is_some();
        if disable_query_cache {
            cfg.enable_query_cache = false;
        }
        if let Some(bytes) = block_cache_bytes_override {
            cfg.block_cache_bytes = (bytes / shard_count).max(1024 * 1024);
        }
        if let Some(ref nvme_dir) = nvme_cache_dir {
            cfg.nvme_cache_dir = Some(if shard_count == 1 {
                nvme_dir.clone()
            } else {
                nvme_dir.join(format!("shard_{shard_idx}"))
            });
        }
        if let Some(nvme_bytes) = nvme_cache_max_bytes {
            cfg.nvme_cache_max_bytes = (nvme_bytes / shard_count as u64).max(1024 * 1024);
        }
        if let Some(ms) = max_query_ms {
            cfg.max_query_ms = Some(ms);
        }
        if let Some(bytes) = max_query_memory_bytes {
            cfg.max_query_memory_bytes = bytes;
        }
        if let Some(bytes) = compaction_index_max_bytes {
            cfg.compaction_index_max_bytes = Some(bytes);
        }
        if let Some(bytes) = compaction_index_per_tenant_max_bytes {
            cfg.compaction_index_per_tenant_max_bytes = Some(bytes);
        }
        if let Some(ref reg) = region_id {
            cfg = cfg.with_region_id(reg.clone());
        }
        if run_crypto_post {
            cfg = cfg.with_run_crypto_post_on_open(true);
        }
        open_tasks.push((shard_idx, *shard_id, cfg));
    }

    let opened_results: Vec<(usize, Option<usize>, Result<Arc<TrajectDb>>)> = {
        let workers = open_tasks.len().clamp(1, 8);
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let results_mu = std::sync::Mutex::new(Vec::with_capacity(open_tasks.len()));
        thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| loop {
                    let i = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some((shard_idx, shard_id, cfg)) = open_tasks.get(i).cloned() else {
                        break;
                    };
                    let res = (|| -> Result<Arc<TrajectDb>> {
                        let shard_db = Arc::new(TrajectDb::open(cfg)?);
                        shard_db.audit_logger().set_failure_policy(audit_on_failure);
                        if allow_loopback_jwks {
                            shard_db.oidc_verifier().set_allow_loopback_jwks(true);
                        }
                        if shard_db
                            .oidc_verifier()
                            .config_snapshot()
                            .is_some_and(|cfg| {
                                cfg.jwks_uri.as_deref().is_some_and(|u| !u.trim().is_empty())
                            })
                        {
                            let _ = shard_db.oidc_verifier().refresh_jwks_from_uri();
                        }
                        register_cli_api_key_roles(&shard_db, &api_keys)?;
                        Ok(shard_db)
                    })();
                    if let Ok(mut g) = results_mu.lock() {
                        g.push((shard_idx, shard_id, res));
                    }
                });
            }
        });
        let mut out = results_mu.into_inner().unwrap_or_default();
        out.sort_by_key(|(idx, _, _)| *idx);
        out
    };

    for (shard_idx, shard_id, res) in opened_results {
        let shard_db = match res {
            Ok(db) => db,
            Err(e) => {
                tailer_shutdown.store(true, Ordering::SeqCst);
                for h in tailer_handles {
                    let _ = h.join();
                }
                health_shutdown.store(true, Ordering::SeqCst);
                if let Some((_, j)) = health_server {
                    let _ = j.join();
                }
                return Err(e);
            }
        };

        // Zero-stall 2-phase live manifest + CatalogV3 + remote `.tseg`/`.ctseg` tailer per shard
        tailer_handles.push(shard_db.spawn_manifest_tailer(
            Duration::from_millis(manifest_poll_ms.max(10)),
            tailer_shutdown.clone(),
        ));
        groups.entry(shard_id.unwrap_or(shard_idx))
            .or_insert_with(|| ReaderGroup {
                replicas: Vec::new(),
                require_checkpoint: shard_id.is_some(),
            })
            .replicas.push(shard_db);
    }
    tailer_handles.push(spawn_audit_recovery_probe(
        groups
            .values()
            .flat_map(|g| g.replicas.iter().cloned())
            .collect(),
        tailer_shutdown.clone(),
    ));

    let first_id = prefixes[0].0.unwrap_or(0);
    let mounts = &groups[&first_id];
    let db = reader_replica(first_id, mounts).unwrap_or(mounts.replicas[0].as_ref()).clone();
    let mounted_shard_count = groups.len();
    let groups = Arc::new(groups);

    let mut http_cfg = http_admission_overrides(&parsed, HttpServerConfig::new(&bind))?;
    http_cfg.health_bind_addr = None;
    http_cfg.workers = workers;
    http_cfg.tls = tls.clone();
    http_cfg.internal_peer_token =
        match parsed.val_or_env("--raft-peer-token", "TRAJECTDB_RAFT_PEER_TOKEN") {
            Some(raw) => {
                if raw.contains('\r') || raw.contains('\n') {
                    return Err(DbError::InvalidArgument(
                        "invalid --raft-peer-token / TRAJECTDB_RAFT_PEER_TOKEN: CR/LF control characters are forbidden".into(),
                    ));
                }
                let trimmed = raw.trim().to_string();
                if trimmed.is_empty() { None } else { Some(trimmed) }
            }
            None => None,
        };
    http_cfg.cors_allow_origins = cors_allow_origins;
    http_cfg.rate_limit_rps = rate_limit_rps;
    http_cfg.allowed_origins = parsed
        .val_or_env("--cors-allowed-origins", "TRAJECTDB_CORS_ALLOWED_ORIGINS")
        .map(|s| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
        .unwrap_or_default();
    http_cfg.allowed_hosts = parsed
        .val_or_env("--allowed-hosts", "TRAJECTDB_ALLOWED_HOSTS")
        .map(|s| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
        .unwrap_or_default();
    // Even a singleton mount must reject unknown target IDs.
    let http_handle = match spawn_reader_with_config(db.clone(), http_cfg, Arc::clone(&groups)) {
        Ok(h) => h,
        Err(e) => {
            tailer_shutdown.store(true, Ordering::SeqCst);
            for h in tailer_handles {
                let _ = h.join();
            }
            health_shutdown.store(true, Ordering::SeqCst);
            if let Some((_, j)) = health_server {
                let _ = j.join();
            }
            return Err(e);
        }
    };

    let mut sorted_ids: Vec<_> = groups.keys().copied().collect();
    sorted_ids.sort_unstable();
    let _ = health_groups.set((Arc::clone(&groups), sorted_ids));

    let scheme = if tls.is_some() { "https" } else { "http" };
    println!(
        "TrajectDB v{} stateless reader '{}' listening on {scheme}://{} (prefix='{primary_prefix}', prefixes={prefixes:?}, mounted_shards={mounted_shard_count}, poll_ms={manifest_poll_ms}, nvme_cache={has_nvme}, workers={workers}, tls={}, auth={})",
        env!("CARGO_PKG_VERSION"),
        node_id,
        http_handle.addr,
        tls.is_some(),
        !api_keys.is_empty() || db.has_oidc_configured()
    );
    if let Some((ref ha, _)) = health_server {
        println!("  Health/Metrics probe port: http://{ha}/readyz");
    }

    let pg_handle = if let Some(ref paddr) = pg_bind {
        let mut pg_cfg = PgWireConfig::new(paddr);
        pg_cfg.max_connections = pg_max_conns;
        pg_cfg.tls = tls.clone();
        pg_cfg.require_tls = tls.is_some();
        pg_cfg.auth_mode = PgAuthMode::ScramSha256;
        let h = spawn_pgwire_server_with_config(db.clone(), pg_cfg)?;
        println!(
            "  PostgreSQL Wire Protocol v3.0 listening on {} (tls={}, auth=SCRAM-SHA-256, max_conns={pg_max_conns})",
            h.addr,
            tls.is_some()
        );
        Some(h)
    } else {
        None
    };

    let ch_tcp_handle = if let Some(ref ch_addr) = ch_tcp_bind {
        let ch_cfg = ClickHouseTcpConfig::new(ch_addr)
            .with_tls_config(tls.as_ref().map(|t| Arc::clone(&t.inner)));
        let ch = spawn_clickhouse_tcp_server_with_config(db.clone(), ch_cfg)?;
        println!(
            "  ClickHouse Native TCP protocol listening on {} (tls={})",
            ch.addr(),
            tls.is_some()
        );
        Some(ch)
    } else {
        None
    };

    while !SIGNAL_STOP.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(50));
    }

    eprintln!("[trajectdb-reader] signal received — entering graceful drain ({drain_secs}s)...");
    reader_draining.store(true, Ordering::SeqCst);
    http_handle.begin_drain();
    if let Some(ref ch) = ch_tcp_handle {
        ch.begin_drain();
    }
    if let Some(ref pg) = pg_handle {
        pg.begin_drain();
    }
    if drain_secs > 0 {
        thread::sleep(Duration::from_secs(drain_secs));
    }
    for replica in groups.values().flat_map(|group| &group.replicas) {
        replica.begin_shutdown();
    }
    if let Some(ch) = ch_tcp_handle {
        ch.stop();
    }
    if let Some(pg) = pg_handle {
        pg.stop();
    }
    http_handle.stop();
    health_shutdown.store(true, Ordering::Release);
    if let Some((_, hj)) = health_server {
        let _ = hj.join();
    }
    tailer_shutdown.store(true, Ordering::Release);
    for th in tailer_handles {
        let _ = th.join();
    }
    // Process exit does not guarantee that each ledger's `Drop` runs.
    for replica in groups.values().flat_map(|group| &group.replicas) {
        if let Err(err) = replica.audit_logger().flush_checkpoint() {
            eprintln!("[trajectdb-reader] audit checkpoint at shutdown failed: {err}");
        }
    }
    drop(groups);
    eprintln!("[trajectdb-reader] shutdown complete.");
    Ok(())
}

fn cmd_coordinator(args: &[String]) -> Result<()> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_coordinator_usage();
        return Ok(());
    }
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--bind",
            "--clickhouse-tcp-port",
            "--pg-bind",
            "--pg-max-conns",
            "--health-bind",
            "--shards",
            "--multi-raft-shards",
            "--multi-raft-sni",
            "--reader-endpoints",
            "--readers-headless-dns",
            "--read-routing-policy",
            "--reader-max-staleness-ms",
            "--coordinator-replicas",
            "--auto-split-target",
            "--auto-split-max-spans",
            "--auto-split-rate",
            "--broadcast-dimension-tables",
            "--health-probe-interval-ms",
            "--workers",
            "--tls-cert",
            "--tls-key",
            "--tls-client-ca",
            "--shard-ca",
            "--shard-client-cert",
            "--shard-client-key",
            "--raft-ca",
            "--raft-client-cert",
            "--raft-client-key",
            "--raft-tls-cert",
            "--raft-tls-key",
            "--raft-tls-client-ca",
            "--raft-peer-identities",
            "--api-keys-file",
            "--oidc-issuer",
            "--oidc-audience",
            "--oidc-jwks-json",
            "--oidc-jwks-file",
            "--oidc-jwks-uri",
            "--oidc-hs256-secret",
            "--oidc-allowed-algs",
            "--oidc-role-claim",
            "--oidc-tenant-claim",
            "--oidc-tenant-column",
            "--oidc-admin-roles",
            "--oidc-write-roles",
            "--oidc-clock-skew-secs",
            "--kms-key-file",
            "--kms-key-env",
            "--raft-id",
            "--raft-bind",
            "--raft-peers",
            "--raft-endpoints",
            "--raft-dir",
            "--state-dir",
            "--raft-sni",
            "--raft-peer-token",
            "--max-fanin-mb",
            "--shard-connect-timeout-ms",
            "--coordinator-memory-limit-mb",
            "--broadcast-join-threshold-mb",
            "--drain-secs",
            "--cors-allowed-origins",
            "--allowed-hosts",
        ],
        &[
            "--allow-insecure-bind",
            "--allow-ephemeral-oidc",
            "--oidc-allow-loopback-jwks",
            "--pg-require-password",
            "--coord-query-cache",
            "--no-coord-query-cache",
        ],
    )?;
    if !parsed.positionals.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "unexpected positional arguments to 'coordinator': {:?}",
            parsed.positionals
        )));
    }

    let bind = parsed
        .val_or_env("--bind", "TRAJECTDB_BIND")
        .unwrap_or_else(|| "0.0.0.0:4318".into());
    let clickhouse_tcp_port: u16 =
        match parsed.val_or_env("--clickhouse-tcp-port", "TRAJECTDB_CLICKHOUSE_TCP_PORT") {
            Some(raw) => raw.trim().parse::<u16>().map_err(|_| {
                DbError::InvalidArgument(format!(
                    "invalid --clickhouse-tcp-port '{raw}' (expected 0=disabled or 1..=65535)"
                ))
            })?,
            None => 0,
        };
    let ch_tcp_bind = resolve_ch_tcp_bind(&bind, clickhouse_tcp_port);
    let pg_bind = parsed.val_or_env("--pg-bind", "TRAJECTDB_PG_BIND");
    let pg_max_conns = parsed
        .val_or_env("--pg-max-conns", "TRAJECTDB_PG_MAX_CONNS")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(256);
    let pg_require_password = parsed
        .bool_or_env("--pg-require-password", "TRAJECTDB_PG_REQUIRE_PASSWORD");
    let health_bind = parsed.val_or_env("--health-bind", "TRAJECTDB_HEALTH_BIND");
    let workers = parsed
        .val_or_env("--workers", "TRAJECTDB_WORKERS")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(32);
    let drain_secs = parsed
        .val_or_env("--drain-secs", "TRAJECTDB_DRAIN_SECS")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(2);
    let allow_insecure = parsed.bool_or_env("--allow-insecure-bind", "TRAJECTDB_ALLOW_INSECURE_BIND");

    let server_tls = load_server_tls(&parsed)?;
    let shard_tls = load_client_tls_from_flags(
        parsed.val_or_env("--shard-ca", "TRAJECTDB_SHARD_CA"),
        parsed.val_or_env("--shard-client-cert", "TRAJECTDB_SHARD_CLIENT_CERT"),
        parsed.val_or_env("--shard-client-key", "TRAJECTDB_SHARD_CLIENT_KEY"),
    )?;
    let raft_tls = load_client_tls_from_flags(
        parsed.val_or_env("--raft-ca", "TRAJECTDB_RAFT_CA"),
        parsed.val_or_env("--raft-client-cert", "TRAJECTDB_RAFT_CLIENT_CERT"),
        parsed.val_or_env("--raft-client-key", "TRAJECTDB_RAFT_CLIENT_KEY"),
    )?;
    let api_keys_file = parsed.val_or_env("--api-keys-file", "TRAJECTDB_API_KEYS_FILE");
    let env_api_keys = env::var("TRAJECTDB_API_KEYS")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut cfg = CoordinatorConfig::new(&bind);
    if let Some(ref path) = api_keys_file {
        cfg = cfg.with_api_keys_file(path)?;
    }
    if let Some(ref raw_env) = env_api_keys {
        let trimmed = raw_env.trim();
        let normalized = if trimmed.starts_with('[') || trimmed.starts_with('{') {
            trimmed.to_string()
        } else {
            trimmed
                .split(['\n', ','])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join("\n")
        };
        let mut combined = cfg.api_key_policies.clone();
        combined.extend(parse_api_keys_file_for_coordinator(&normalized)?);
        if cfg.default_admin_api_key.is_none() {
            cfg.default_admin_api_key =
                trajectdb::cluster::coordinator::extract_first_admin_api_key(&normalized);
        }
        cfg = cfg.with_api_key_policies(combined);
    }

    let startup_oidc = load_oidc_config(&parsed)?;
    let had_startup_oidc = startup_oidc.is_some();
    let coordinator_ring = load_keyring(&parsed)?;
    let explicit_state_dir = parsed
        .val_or_env("--state-dir", "TRAJECTDB_STATE_DIR")
        .or_else(|| parsed.val_or_env("--raft-dir", "TRAJECTDB_RAFT_DIR"))
        .map(PathBuf::from);
    let oidc_cfg = if let Some(dir) = &explicit_state_dir {
        TrajectDb::coordinator_oidc_settings(dir, startup_oidc.clone(), coordinator_ring.as_ref())?
    } else {
        startup_oidc.clone()
    };
    // The verifier always exists, unconfigured when no OIDC settings are known yet, so the
    // settings hook below exists too and a POST /api/v1/security/oidc through this coordinator
    // reaches its ClickHouse TCP and PGwire listeners even when it started without OIDC. It
    // carries the coordinator's forced JWKS refresh cooldown either way, because the HTTP
    // listener verifies JWTs with it before decoding a body.
    let oidc_verifier =
        build_coordinator_oidc_verifier(oidc_cfg, oidc_allow_loopback_jwks(&parsed));
    // Startup checks use the settings in force at start; an unconfigured verifier is not auth.
    // Captured before the HTTP listener can accept a settings POST.
    let oidc_configured_at_start = oidc_verifier.is_configured();

    let non_loopback_ch_tcp = ch_tcp_bind.as_deref().is_some_and(|c| !is_loopback_bind(c));
    let non_loopback_pg = pg_bind.as_deref().is_some_and(|p| !is_loopback_bind(p));
    if (!is_loopback_bind(&bind) || non_loopback_ch_tcp || non_loopback_pg)
        && (server_tls.is_none() || (cfg.api_key_hashes.is_empty() && !oidc_configured_at_start))
        && !allow_insecure
    {
        return Err(DbError::InvalidArgument(
            "coordinator refusing non-loopback bind without BOTH TLS (--tls-cert/--tls-key) AND auth (--api-keys-file / TRAJECTDB_OIDC_*); pass --allow-insecure-bind for isolated local dev".into(),
        ));
    }

    let shards_spec = parsed.val_or_env("--shards", "TRAJECTDB_SHARDS");
    let multi_raft_shards_spec =
        parsed.val_or_env("--multi-raft-shards", "TRAJECTDB_MULTI_RAFT_SHARDS");
    let multi_raft_shards = if let Some(ref spec) = multi_raft_shards_spec {
        let mr_map = parse_multi_raft_shards_spec(spec)?;
        if !allow_insecure {
            let has_plaintext_http = mr_map.values().flatten().any(|ep| {
                !ep.http_addr.to_ascii_lowercase().starts_with("https://")
            });
            let has_non_loopback_http = mr_map
                .values()
                .flatten()
                .any(|ep| !is_loopback_endpoint_url(&ep.http_addr));
            let has_non_loopback_raft = mr_map
                .values()
                .flatten()
                .any(|ep| !is_loopback_bind(&ep.raft_addr));
            if (server_tls.is_some() || shard_tls.is_some()) && has_plaintext_http {
                return Err(DbError::InvalidArgument(
                    "TLS coordinator refusing plaintext http:// shard URLs in --multi-raft-shards; use https:// shards or pass --allow-insecure-bind".into(),
                ));
            }
            if shard_tls.is_none() && (has_non_loopback_http || has_non_loopback_raft) {
                return Err(DbError::InvalidArgument(
                    "coordinator refusing unencrypted non-loopback --multi-raft-shards endpoints without TLS (--shard-ca); use https:// + --shard-ca or pass --allow-insecure-bind".into(),
                ));
            }
        }
        Some(mr_map)
    } else {
        None
    };

    let raft_id_opt = parsed
        .val_or_env("--raft-id", "TRAJECTDB_RAFT_ID")
        .and_then(|s| s.parse::<u64>().ok());
    let raft_peers_spec = parsed.val_or_env("--raft-peers", "TRAJECTDB_RAFT_PEERS");
    let raft_endpoints: Vec<String> = parsed
        .val_or_env("--raft-endpoints", "TRAJECTDB_RAFT_ENDPOINTS")
        .map(|s| {
            s.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if (server_tls.is_some() || shard_tls.is_some())
        && !allow_insecure
        && raft_endpoints
            .iter()
            .any(|ep| !ep.to_ascii_lowercase().starts_with("https://"))
    {
        return Err(DbError::InvalidArgument(
            "TLS coordinator refusing plaintext http:// --raft-endpoints; use https:// mTLS Raft topology endpoints or pass --allow-insecure-bind".into(),
        ));
    }

    let ring = if let Some(ref mr_map) = multi_raft_shards {
        if let Some(ref cli_shards_spec) = parsed.val("--shards") {
            let parsed_ring = parse_shard_spec(cli_shards_spec)?;
            if (server_tls.is_some() || shard_tls.is_some()) && !allow_insecure {
                let has_plaintext = parsed_ring.all_shards().iter().any(|sg| {
                    sg.endpoints
                        .iter()
                        .any(|ep| !ep.to_ascii_lowercase().starts_with("https://"))
                });
                if has_plaintext {
                    return Err(DbError::InvalidArgument(
                        "TLS coordinator refusing plaintext http:// shard URLs; use https:// shards or pass --allow-insecure-bind".into(),
                    ));
                }
            }
            parsed_ring
        } else {
            let mut r = ConsistentHashRing::new(128);
            let ordered: BTreeMap<u32, &Vec<ShardReplicaEndpoint>> =
                mr_map.iter().map(|(&sid, reps)| (sid, reps)).collect();
            for (sid, reps) in ordered {
                let http_eps: Vec<String> = reps.iter().map(|ep| ep.http_addr.clone()).collect();
                r.add_shard(sid, http_eps);
            }
            r
        }
    } else if let Some(ref spec) = shards_spec {
        let parsed_ring = parse_shard_spec(spec)?;
        if (server_tls.is_some() || shard_tls.is_some()) && !allow_insecure {
            let has_plaintext = parsed_ring.all_shards().iter().any(|sg| {
                sg.endpoints
                    .iter()
                    .any(|ep| !ep.to_ascii_lowercase().starts_with("https://"))
            });
            if has_plaintext {
                return Err(DbError::InvalidArgument(
                    "TLS coordinator refusing plaintext http:// shard URLs; use https:// shards or pass --allow-insecure-bind".into(),
                ));
            }
        }
        parsed_ring
    } else if raft_id_opt.is_some() || !raft_endpoints.is_empty() {
        ConsistentHashRing::new(128)
    } else {
        return Err(DbError::InvalidArgument(
            "coordinator requires --shards <SPEC>, --multi-raft-shards <SPEC>, --raft-endpoints <URLS>, or --raft-id + --raft-peers".into(),
        ));
    };

    // Only join Raft as an embedded voting peer when --raft-id is explicitly set;
    // stateless HPA coordinators use --raft-endpoints to poll the Raft StatefulSet's /topology!
    let raft_node = if let Some(rid) = raft_id_opt {
        let rpeers = raft_peers_spec.as_deref().unwrap_or("");
        let rbind = parsed
            .val_or_env("--raft-bind", "TRAJECTDB_RAFT_BIND")
            .unwrap_or_else(|| "0.0.0.0:7000".into());
        // Embedded Raft MUST use mutual TLS (with an explicit client CA) — NEVER reuse a public
        // coordinator TLS config that accepts unauthenticated clients without a client CA!
        let raft_tls_srv = match (
            parsed.val_or_env("--raft-tls-cert", "TRAJECTDB_RAFT_TLS_CERT"),
            parsed.val_or_env("--raft-tls-key", "TRAJECTDB_RAFT_TLS_KEY"),
            parsed.val_or_env("--raft-tls-client-ca", "TRAJECTDB_RAFT_TLS_CLIENT_CA"),
        ) {
            (Some(c), Some(k), Some(ca)) => {
                Some(TlsServerConfig::from_pem_files(&c, &k, Some(Path::new(&ca)))?)
            }
            (None, None, None) => {
                // Only fall back to coordinator's TLS config if `--tls-client-ca` is ALSO set!
                if parsed
                    .val_or_env("--tls-client-ca", "TRAJECTDB_TLS_CLIENT_CA")
                    .is_some()
                {
                    server_tls.clone()
                } else {
                    None
                }
            }
            _ => {
                return Err(DbError::InvalidArgument(
                    "embedded Raft mTLS requires all three of --raft-tls-cert, --raft-tls-key, and --raft-tls-client-ca".into(),
                ));
            }
        };
        if (!is_loopback_bind(&rbind) || server_tls.is_some())
            && raft_tls_srv.is_none()
            && !allow_insecure
        {
            return Err(DbError::InvalidArgument(
                "coordinator embedded Raft refusing unauthenticated port: configure dedicated Raft mTLS (--raft-tls-cert, --raft-tls-key, --raft-tls-client-ca) or pass --allow-insecure-bind for isolated dev".into(),
            ));
        }
        let peers = parse_raft_peers(rpeers, rid)?;
        let mut rcfg = RaftNetConfig::new(rid, rbind, peers);
        rcfg.persist_dir = parsed
            .val_or_env("--raft-dir", "TRAJECTDB_RAFT_DIR")
            .map(PathBuf::from);
        if raft_tls_srv.is_some() {
            rcfg.verify_peer_identity = true;
        }
        if let Some(pid_spec) =
            parsed.val_or_env("--raft-peer-identities", "TRAJECTDB_RAFT_PEER_IDENTITIES")
        {
            for part in pid_spec.split(',') {
                let p = part.trim();
                if let Some((id_s, san)) = p.split_once('=')
                    && let Ok(pid) = id_s.trim().parse::<u64>()
                    && !san.trim().is_empty()
                {
                    rcfg.peer_cert_identities.insert(pid, san.trim().to_string());
                }
            }
        }
        rcfg.tls_server = raft_tls_srv;
        rcfg.tls_client = raft_tls.clone().or_else(|| shard_tls.clone());
        if let Some(sni) = parsed.val_or_env("--raft-sni", "TRAJECTDB_RAFT_SNI") {
            rcfg.tls_server_name = sni;
        }
        Some(NetworkedRaftNode::spawn(rcfg)?)
    } else {
        None
    };

    let multi_raft_shard_count = multi_raft_shards.as_ref().map(|m| m.len()).unwrap_or(0);
    cfg.health_bind_addr = health_bind;
    cfg.workers = workers;
    cfg.server_tls = server_tls.clone();
    cfg.raft_client_tls = raft_tls;
    cfg.control_plane = raft_node.clone();
    cfg.raft_http_endpoints = raft_endpoints;
    // The same start-time fact the ClickHouse TCP and PGwire wrappers get below: HTTP admission
    // keeps requiring a credential after a reset until restart (`CoordinatorState::oidc_active`).
    cfg.oidc_enabled = oidc_configured_at_start;
    // The HTTP listener verifies JWTs before decoding a body with the same Arc as the PGwire and
    // ClickHouse TCP listeners, so the settings hook below updates all three.
    cfg.oidc_verifier = Some(Arc::clone(&oidc_verifier));
    // A POST through this coordinator also updates the verifier used by its own HTTP,
    // ClickHouse TCP and PGwire listeners, saved under the explicit state directory that
    // `coordinator_oidc_settings` reads at the next start and replicated via the Raft control
    // plane when one is attached. The hook is installed even when the coordinator started
    // without OIDC, so OIDC configured later reaches all listeners too.
    let has_raft_control_plane =
        cfg.control_plane.is_some() || !cfg.raft_http_endpoints.is_empty();
    cfg.oidc_startup_config = startup_oidc.clone();
    cfg.oidc_settings_key_ring = coordinator_ring.clone();
    cfg.oidc_settings_sync_dir = explicit_state_dir.clone();
    cfg.oidc_settings_apply = Some(coordinator_oidc_apply_hook(
        Arc::clone(&oidc_verifier),
        explicit_state_dir.clone(),
        startup_oidc,
        coordinator_ring.clone(),
        has_raft_control_plane,
    ));
    // Without a place to save them (explicit --state-dir/--raft-dir or a Raft control plane),
    // settings posted here would last only until a restart, while every shard keeps them.
    // Refuse such a POST before any shard is changed, unless the operator opts in to
    // memory-only settings (tests and throwaway clusters).
    let oidc_settings_durable = explicit_state_dir.is_some() || has_raft_control_plane;
    cfg.refuse_memory_only_oidc_settings = !oidc_settings_durable
        && !parsed.bool_or_env("--allow-ephemeral-oidc", "TRAJECTDB_ALLOW_EPHEMERAL_OIDC");
    // A coordinator started with --oidc-* settings but without --state-dir or --raft-dir cannot
    // save a posted OIDC change, and a restart would bring back those startup settings
    // (including a rotated-out key) on its own ClickHouse TCP and PGwire listeners. Such a
    // coordinator refuses the POST before any shard changes, and --allow-ephemeral-oidc does
    // not lift this refusal. A coordinator started without OIDC settings has no startup key to
    // bring back, so this refusal does not apply to it. The temp fallback directory below is
    // not used for OIDC settings.
    cfg.oidc_settings_memory_only = !oidc_settings_durable && had_startup_oidc;
    cfg.state_dir_is_temp_fallback = explicit_state_dir.is_none()
        && cfg.control_plane.is_none()
        && cfg.raft_http_endpoints.is_empty();
    // TRA-66: deployments whose temp directory is not persistent (the Helm chart's `/tmp`
    // emptyDir) set this so live rebalance is refused unless an explicit --state-dir is given.
    cfg.rebalance_requires_explicit_state_dir = env::var("TRAJECTDB_REBALANCE_REQUIRE_STATE_DIR")
        .ok()
        .is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        });
    // An explicit --state-dir / TRAJECTDB_STATE_DIR (or --raft-dir) is used as given, and a
    // coordinator with a Raft control plane (--raft-id / --raft-endpoints) recovers rebalance
    // state from the Raft catalog, so neither gets an implicit directory. A standalone one keeps
    // its journal under the OS temp dir, scoped by the bind address AND a hash of the seed ring
    // (--shards / --multi-raft-shards), so an independent cluster that later reuses this port
    // starts with its own journal instead of recovering this cluster's cut-over ring (TRA-66).
    // A legacy journal in the bind-only directory is reused only when its sources match.
    cfg.state_dir = explicit_state_dir;
    if cfg.state_dir_is_temp_fallback {
        let fallback = trajectdb::cluster::coordinator::standalone_migration_dir(&bind, &ring)?;
        eprintln!(
            "[trajectdb-coord] note: --state-dir / TRAJECTDB_STATE_DIR not set in standalone mode; persisting rebalance state to {} (pass an explicit persistent --state-dir in production)",
            fallback.display()
        );
        cfg.state_dir = Some(fallback);
    }
    let coord_peer_token =
        match parsed.val_or_env("--raft-peer-token", "TRAJECTDB_RAFT_PEER_TOKEN") {
            Some(raw) => {
                if raw.contains('\r') || raw.contains('\n') {
                    return Err(DbError::InvalidArgument(
                        "invalid --raft-peer-token / TRAJECTDB_RAFT_PEER_TOKEN: CR/LF control characters are forbidden".into(),
                    ));
                }
                let trimmed = raw.trim().to_string();
                if trimmed.is_empty() { None } else { Some(trimmed) }
            }
            None => None,
        };
    cfg.internal_peer_token = coord_peer_token.clone();
    if let Some(mr_map) = multi_raft_shards {
        let mr_sni = parsed
            .val_or_env("--multi-raft-sni", "TRAJECTDB_MULTI_RAFT_SNI")
            .or_else(|| parsed.val_or_env("--raft-sni", "TRAJECTDB_RAFT_SNI"))
            .unwrap_or_else(|| "localhost".into());
        let mut router = ShardLeaderRouter::with_replicas(mr_map, shard_tls.clone(), mr_sni);
        if let Some(tok) = coord_peer_token {
            router = router.with_peer_auth_token(Some(tok));
        }
        cfg = cfg.with_multi_raft_router(Arc::new(router));
    }
    if let Some(tls) = shard_tls {
        cfg = cfg.with_mtls_client(tls);
    }
    if let Some(mb) = parsed
        .val("--max-fanin-mb")
        .and_then(|s| s.parse::<usize>().ok())
    {
        cfg.max_fanin_bytes = mb.saturating_mul(1024 * 1024);
    }
    if let Some(ms) = parsed
        .val("--shard-connect-timeout-ms")
        .and_then(|s| s.parse::<u64>().ok())
    {
        cfg.shard_connect_timeout_ms = ms;
    }
    if let Some(raw_ms) =
        parsed.val_or_env("--health-probe-interval-ms", "TRAJECTDB_HEALTH_PROBE_INTERVAL_MS")
    {
        let ms = raw_ms.trim().parse::<u64>().map_err(|_| {
            DbError::InvalidArgument(format!(
                "invalid --health-probe-interval-ms '{raw_ms}' (expected positive integer ms)"
            ))
        })?;
        if ms == 0 {
            return Err(DbError::InvalidArgument(
                "--health-probe-interval-ms must be >= 1".into(),
            ));
        }
        cfg.health_probe_interval_ms = ms;
    }
    // Track 2 Compute-Storage Separation: stateless cold reader pools, headless DNS discovery,
    // read-routing policy, and broadcast dimension tables!
    if let Some(spec) =
        parsed.val_or_env("--reader-endpoints", "TRAJECTDB_READER_ENDPOINTS")
    {
        let (pool, per_shard) = parse_reader_endpoints_spec(&spec)?;
        if (server_tls.is_some() || cfg.mtls_client.is_some()) && !allow_insecure {
            let has_plaintext = pool
                .iter()
                .chain(per_shard.iter().flatten())
                .any(|ep| !ep.to_ascii_lowercase().starts_with("https://"));
            if has_plaintext {
                return Err(DbError::InvalidArgument(
                    "TLS coordinator refusing plaintext http:// URLs in --reader-endpoints; use https:// readers or pass --allow-insecure-bind".into(),
                ));
            }
        }
        if !pool.is_empty() {
            cfg = cfg.with_reader_pool(pool);
        }
        if !per_shard.is_empty() {
            cfg = cfg.with_reader_endpoints(per_shard);
        }
    }
    if let Some(dns) =
        parsed.val_or_env("--readers-headless-dns", "TRAJECTDB_READERS_HEADLESS_DNS")
    {
        cfg = cfg.with_readers_headless_dns(dns);
    }
    // Apply explicit --read-routing-policy AFTER reader pool/endpoints/headless-dns so an
    // explicit policy always takes precedence over the automatic PreferReaders upgrade!
    if let Some(raw_policy) =
        parsed.val_or_env("--read-routing-policy", "TRAJECTDB_READ_ROUTING_POLICY")
    {
        let policy = ReadRoutingPolicy::parse(&raw_policy)?;
        cfg = cfg.with_read_routing_policy(policy);
    }
    let raw_reader_bound =
        parsed.val_or_env("--reader-max-staleness-ms", "TRAJECTDB_READER_MAX_STALENESS_MS");
    cfg = cfg.with_reader_max_staleness_ms(coordinator_reader_max_staleness_ms(raw_reader_bound)?);
    if let Some(raw_reps) =
        parsed.val_or_env("--coordinator-replicas", "TRAJECTDB_COORDINATOR_REPLICAS")
    {
        let trimmed = raw_reps.trim();
        let n = trimmed.parse::<usize>().map_err(|_| {
            DbError::InvalidArgument(format!(
                "invalid --coordinator-replicas value '{trimmed}': expected a positive integer"
            ))
        })?;
        if n == 0 {
            return Err(DbError::InvalidArgument(
                "invalid --coordinator-replicas value '0': expected a positive integer >= 1".into(),
            ));
        }
        cfg.coordinator_replicas = n;
    }
    if parsed.bools.contains("--no-coord-query-cache") {
        cfg = cfg.with_query_cache(false);
    } else if parsed.bools.contains("--coord-query-cache") {
        cfg = cfg.with_query_cache(true);
    } else if let Ok(raw_qc) = std::env::var("TRAJECTDB_COORD_QUERY_CACHE") {
        let on = matches!(
            raw_qc.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        );
        cfg = cfg.with_query_cache(on);
    }
    if let Some(raw_dims) = parsed.val_or_env(
        "--broadcast-dimension-tables",
        "TRAJECTDB_BROADCAST_DIMENSION_TABLES",
    ) {
        let tables: Vec<String> = raw_dims
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        if !tables.is_empty() {
            cfg = cfg.with_broadcast_dimension_tables(tables);
        }
    }
    if let Some(raw_origins) =
        parsed.val_or_env("--cors-allowed-origins", "TRAJECTDB_CORS_ALLOWED_ORIGINS")
    {
        cfg.allowed_origins = raw_origins
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
    }
    if let Some(raw_hosts) = parsed.val_or_env("--allowed-hosts", "TRAJECTDB_ALLOWED_HOSTS") {
        cfg.allowed_hosts = raw_hosts
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
    }
    let read_policy_str = cfg.read_routing_policy.as_str();
    let reader_pool_len = cfg.reader_pool.len()
        + cfg.reader_endpoints.iter().map(Vec::len).sum::<usize>();
    let has_readers_dns = cfg.readers_headless_dns.is_some();
    let broadcast_dims_len = cfg.broadcast_dimension_tables.len();
    if let Some(raw_mb) = parsed.val_or_env(
        "--coordinator-memory-limit-mb",
        "TRAJECTDB_COORDINATOR_MEMORY_LIMIT_MB",
    ) {
        let mb = raw_mb.trim().parse::<usize>().map_err(|_| {
            DbError::InvalidArgument(format!(
                "invalid --coordinator-memory-limit-mb '{raw_mb}' (expected positive integer MiB)"
            ))
        })?;
        if mb == 0 {
            return Err(DbError::InvalidArgument(
                "--coordinator-memory-limit-mb must be >= 1".into(),
            ));
        }
        cfg = cfg.with_coordinator_memory_limit_bytes(mb.saturating_mul(1024 * 1024));
    }
    if let Some(raw_mb) = parsed.val_or_env(
        "--broadcast-join-threshold-mb",
        "TRAJECTDB_BROADCAST_JOIN_THRESHOLD_MB",
    ) {
        let mb = raw_mb.trim().parse::<usize>().map_err(|_| {
            DbError::InvalidArgument(format!(
                "invalid --broadcast-join-threshold-mb '{raw_mb}' (expected non-negative integer MiB)"
            ))
        })?;
        cfg = cfg.with_broadcast_join_threshold_bytes(mb.saturating_mul(1024 * 1024));
    }
    // Wire KMS spill encryption KeyRing into CoordinatorConfig (`[RT2-P0-2]`)!
    if let Some(spill_kr) = coordinator_ring {
        cfg = cfg.with_spill_key_ring(spill_kr);
    }
    let spill_tde_enabled = cfg.spill_key_ring.is_some();
    // TRA-27: opt-in automatic span split onto one empty spare shard. Its journal is recovered
    // here, before any listener binds, so the coordinator never serves a ring it has moved past.
    let spare = parsed.val_or_env("--auto-split-target", "TRAJECTDB_AUTO_SPLIT_TARGET");
    if spare.is_some() && parsed.val_or_env("--state-dir", "TRAJECTDB_STATE_DIR").is_none() {
        return Err(DbError::InvalidArgument(
            "--auto-split-target requires an explicit --state-dir".into(),
        ));
    }
    let positive = |flag: &str, variable: &str| -> Result<Option<u64>> {
        parsed.val_or_env(flag, variable)
            .map(|raw| {
                raw.trim()
                    .parse::<u64>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| {
                        DbError::InvalidArgument(format!("{flag} requires a positive integer"))
                    })
            })
            .transpose()
    };
    let (cfg, ring) = cfg.configure_automatic_split(
        ring,
        spare.as_deref(),
        positive("--auto-split-max-spans", "TRAJECTDB_AUTO_SPLIT_MAX_SPANS")?,
        positive("--auto-split-rate", "TRAJECTDB_AUTO_SPLIT_RATE")?,
    )?;

    install_signal_handlers();
    let count = ring.shard_count();
    let handle = spawn_coordinator_with_config(ring, cfg)?;
    let scheme = if server_tls.is_some() { "https" } else { "http" };
    println!(
        "TrajectDB v{} Distributed Coordinator listening on {scheme}://{} ({count} initial shards, multi_raft_shards={multi_raft_shard_count}, readers={reader_pool_len}, readers_dns={has_readers_dns}, read_policy={read_policy_str}, broadcast_dims={broadcast_dims_len}, oidc={}, workers={workers}, raft={}, spill_tde={spill_tde_enabled})",
        env!("CARGO_PKG_VERSION"),
        handle.addr,
        oidc_configured_at_start,
        raft_node.is_some()
    );
    if let Some(ref ha) = handle.health_addr {
        println!("  Health/Metrics probe port: http://{ha}/readyz");
    }
    // Always wrapped: on a coordinator that started without OIDC settings the wrapper hands
    // every call to the plain handler while the verifier is unconfigured, and OIDC configured
    // later through the API applies without a restart. One that started with OIDC settings
    // keeps requiring a credential.
    let coord_sql_handler: Arc<dyn ClickHouseTcpHandler> = {
        let (concrete, _) = handle.clickhouse_tcp_handler_with_cancel();
        Arc::new(OidcAwareClickHouseHandler::new(
            concrete,
            Arc::clone(&oidc_verifier),
            oidc_configured_at_start,
        ))
    };
    let ch_tcp_handle = if let Some(ref ch_addr) = ch_tcp_bind {
        let ch_cfg = ClickHouseTcpConfig::new(ch_addr)
            .with_tls_config(server_tls.as_ref().map(|t| Arc::clone(&t.inner)));
        let ch = spawn_clickhouse_tcp_server_with_handler(Arc::clone(&coord_sql_handler), ch_cfg)?;
        println!(
            "  ClickHouse Native TCP protocol listening on {} (tls={})",
            ch.addr(),
            server_tls.is_some()
        );
        Some(ch)
    } else {
        None
    };
    let pg_sql_handler: Arc<dyn ClickHouseTcpHandler> = {
        let (concrete, _) = handle.pgwire_sql_handler_with_cancel();
        Arc::new(OidcAwareClickHouseHandler::new(
            concrete,
            Arc::clone(&oidc_verifier),
            oidc_configured_at_start,
        ))
    };
    let pg_handle = if let Some(ref paddr) = pg_bind {
        let pg = spawn_coordinator_pgwire_server(
            paddr,
            Arc::clone(&pg_sql_handler),
            server_tls.clone(),
            pg_max_conns,
            pg_require_password,
        )?;
        println!(
            "  PostgreSQL Wire Protocol v3.0 listening on {} (tls={}, require_password={pg_require_password}, max_conns={pg_max_conns})",
            pg.addr,
            server_tls.is_some()
        );
        Some(pg)
    } else {
        None
    };

    while !SIGNAL_STOP.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(50));
    }

    eprintln!("[trajectdb-coord] signal received — draining ({drain_secs}s)...");
    handle.begin_drain();
    if let Some(ref ch) = ch_tcp_handle {
        ch.begin_drain();
    }
    if let Some(ref pg) = pg_handle {
        pg.begin_drain();
    }
    if drain_secs > 0 {
        thread::sleep(Duration::from_secs(drain_secs));
    }
    if let Some(ch) = ch_tcp_handle {
        ch.stop();
    }
    if let Some(pg) = pg_handle {
        pg.stop();
    }
    handle.stop();
    if let Some(rn) = raft_node {
        rn.stop();
    }
    eprintln!("[trajectdb-coord] shutdown complete.");
    Ok(())
}

fn cmd_raft(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--id",
            "--bind",
            "--peers",
            "--data",
            "--health-bind",
            "--topology-bind",
            "--tls-cert",
            "--tls-key",
            "--tls-client-ca",
            "--peer-ca",
            "--peer-client-cert",
            "--peer-client-key",
            "--tls-sni",
            "--peer-identities",
        ],
        &["--allow-insecure-bind", "--verify-peer-identity"],
    )?;
    if !parsed.positionals.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "unexpected positional arguments to 'raft': {:?}",
            parsed.positionals
        )));
    }
    let id = parsed
        .val_or_env("--id", "TRAJECTDB_RAFT_ID")
        .and_then(|s| s.parse::<u64>().ok())
        .or_else(|| {
            // Auto-derive ordinal from K8s StatefulSet POD_NAME (e.g. `trajectdb-raft-0` -> id 1)
            env::var("POD_NAME")
                .ok()
                .and_then(|p| p.rsplit_once('-').and_then(|(_, n)| n.parse::<u64>().ok()))
                .map(|ord| ord + 1)
        })
        .ok_or_else(|| {
            DbError::InvalidArgument("raft requires --id <u64> (or POD_NAME ordinal)".into())
        })?;
    let bind = parsed
        .val_or_env("--bind", "TRAJECTDB_RAFT_BIND")
        .unwrap_or_else(|| "0.0.0.0:7000".into());
    let peers_spec = parsed
        .val_or_env("--peers", "TRAJECTDB_RAFT_PEERS")
        .unwrap_or_default();
    let data_dir = parsed
        .val_or_env("--data", "TRAJECTDB_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./trajectdb_raft"));
    let allow_insecure = parsed.bool_or_env("--allow-insecure-bind", "TRAJECTDB_ALLOW_INSECURE_BIND");

    let tls_srv = load_server_tls(&parsed)?;
    let tls_cli = load_client_tls_from_flags(
        parsed.val_or_env("--peer-ca", "TRAJECTDB_PEER_CA"),
        parsed.val_or_env("--peer-client-cert", "TRAJECTDB_PEER_CLIENT_CERT"),
        parsed.val_or_env("--peer-client-key", "TRAJECTDB_PEER_CLIENT_KEY"),
    )?;
    let has_client_ca = parsed
        .val_or_env("--tls-client-ca", "TRAJECTDB_TLS_CLIENT_CA")
        .is_some();
    if !is_loopback_bind(&bind) && (tls_srv.is_none() || !has_client_ca) && !allow_insecure {
        return Err(DbError::InvalidArgument(
            "raft refusing non-loopback bind without mutual TLS (--tls-cert, --tls-key, AND --tls-client-ca); pass --allow-insecure-bind for isolated dev".into(),
        ));
    }
    // TRA-371: the plaintext `/topology` + `POST /propose` listeners carry no authentication, so
    // they follow the same loopback rule as `--bind`. `--topology-bind` exists only to serve them,
    // so a non-loopback plaintext topology bind is refused outright.
    let topology_bind = parsed.val_or_env("--topology-bind", "TRAJECTDB_TOPOLOGY_BIND");
    if let Some(ref tb) = topology_bind
        && tls_srv.is_none()
        && !is_loopback_bind(tb)
        && !allow_insecure
    {
        return Err(DbError::InvalidArgument(format!(
            "raft refusing plaintext non-loopback --topology-bind {tb}: /topology and /propose are unauthenticated without TLS (--tls-cert, --tls-key); pass --allow-insecure-bind for isolated dev"
        )));
    }

    let peers = parse_raft_peers(&peers_spec, id)?;
    let mut cfg = RaftNetConfig::new(id, &bind, peers);
    cfg.persist_dir = Some(data_dir);
    cfg.tls_server = tls_srv.clone();
    cfg.tls_client = tls_cli;
    if let Some(sni) = parsed.val_or_env("--tls-sni", "TRAJECTDB_RAFT_SNI") {
        cfg.tls_server_name = sni;
    }
    cfg.verify_peer_identity =
        parsed.bool_or_env("--verify-peer-identity", "TRAJECTDB_RAFT_VERIFY_PEER_IDENTITY");
    if let Some(pid_spec) = parsed.val_or_env("--peer-identities", "TRAJECTDB_RAFT_PEER_IDENTITIES")
    {
        for part in pid_spec.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            if let Some((id_s, san)) = p.split_once('=')
                && let Ok(pid) = id_s.trim().parse::<u64>()
                && !san.trim().is_empty()
            {
                cfg.peer_cert_identities.insert(pid, san.trim().to_string());
            }
        }
    }

    install_signal_handlers();
    let node = NetworkedRaftNode::spawn(cfg)?;
    let health_shutdown = Arc::new(AtomicBool::new(false));
    let n_topo_shared = node.clone();
    let topology_fn: Arc<dyn Fn() -> std::result::Result<String, String> + Send + Sync> =
        Arc::new(move || {
            let cat = n_topo_shared
                .catalog_quorum_checked()
                .map_err(|e| e.to_string())?;
            let mut shards_map = BTreeMap::new();
            for (sid, eps) in &cat.shards {
                shards_map.insert(
                    sid.to_string(),
                    JsonValue::Array(eps.iter().cloned().map(JsonValue::String).collect()),
                );
            }
            let mut root = BTreeMap::new();
            root.insert("epoch".into(), JsonValue::Int(cat.epoch as i64));
            root.insert("shards".into(), JsonValue::Object(shards_map));
            if !cat.metadata.is_empty() {
                let mut meta_map = BTreeMap::new();
                for (k, v) in &cat.metadata {
                    meta_map.insert(k.clone(), JsonValue::String(v.clone()));
                }
                root.insert("metadata".into(), JsonValue::Object(meta_map));
            }
            Ok(JsonValue::Object(root).to_canonical_string())
        });
    let n_prop_shared = node.clone();
    type ProposeFn = dyn Fn(&[u8]) -> (u16, String) + Send + Sync;
    let propose_fn: Arc<ProposeFn> = Arc::new(move |body| {
        let cmd = match trajectdb::cluster::raft_net::ClusterCatalogCommand::from_bytes(body) {
            Ok(c) => c,
            Err(e) => return (400, format!(r#"{{"error":"invalid catalog command: {e}"}}"#)),
        };
        match n_prop_shared.propose_and_wait(&cmd, Duration::from_secs(10)) {
            Ok(_) => {
                let reply = trajectdb::cluster::raft_net::ClusterCatalogStateMachine::proposal_json(
                    n_prop_shared.catalog_epoch(),
                );
                (200, reply.to_canonical_string())
            }
            Err(e) => (503, format!(r#"{{"error":"{e}"}}"#)),
        }
    });
    let health_join = if let Some(hb) = parsed.val_or_env("--health-bind", "TRAJECTDB_HEALTH_BIND") {
        let n_ready = node.clone();
        // NEVER expose `/topology` or `/propose` over plaintext HTTP when TLS is active!
        // TRA-371: without TLS they carry no authentication, and the container images set
        // `TRAJECTDB_HEALTH_BIND=0.0.0.0:8081` for every subcommand. Serve them on the probe
        // listener only for a loopback health bind or with an explicit `--allow-insecure-bind`;
        // otherwise the listener answers `/healthz`, `/readyz` and `/metrics` only.
        let serve_plain_control = tls_srv.is_none() && (is_loopback_bind(&hb) || allow_insecure);
        if tls_srv.is_none() && !serve_plain_control {
            eprintln!(
                "raft: not serving /topology or /propose on plaintext non-loopback --health-bind {hb} (no TLS, no --allow-insecure-bind); probes only"
            );
        }
        let plain_topo = if serve_plain_control {
            Some(topology_fn.clone())
        } else {
            None
        };
        let plain_prop = if serve_plain_control {
            Some(propose_fn.clone())
        } else {
            None
        };
        Some(spawn_simple_health_server(
            &hb,
            "raft",
            Arc::new(move || {
                if n_ready.has_fresh_quorum() {
                    let st = n_ready.status().map_err(|e| e.to_string())?;
                    Ok(st.health_json().to_canonical_string())
                } else {
                    Err("raft node has no fresh quorum lease".into())
                }
            }),
            plain_topo,
            plain_prop,
            health_shutdown.clone(),
        )?)
    } else {
        None
    };
    let topo_join = if let Some(tb) = topology_bind {
        if let Some(ref srv_tls) = tls_srv {
            Some(spawn_tls_topology_server(
                &tb,
                srv_tls.clone(),
                topology_fn.clone(),
                propose_fn.clone(),
                health_shutdown.clone(),
            )?)
        } else {
            Some(spawn_simple_health_server(
                &tb,
                "raft-topology",
                Arc::new(|| Ok(r#"{"status":"ok"}"#.into())),
                Some(topology_fn.clone()),
                Some(propose_fn.clone()),
                health_shutdown.clone(),
            )?)
        }
    } else {
        None
    };

    println!(
        "TrajectDB v{} Raft Control-Plane node {id} listening on {bind} (mtls={})",
        env!("CARGO_PKG_VERSION"),
        tls_srv.is_some()
    );

    while !SIGNAL_STOP.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(100));
    }
    health_shutdown.store(true, Ordering::Release);
    if let Some(j) = health_join {
        let _ = j.join();
    }
    if let Some(j) = topo_join {
        let _ = j.join();
    }
    node.stop();
    eprintln!("[trajectdb-raft] node {id} stopped cleanly.");
    Ok(())
}

fn cmd_compactor(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--worker-id",
            "--object-store",
            "--object-store-dir",
            "--object-store-prefix",
            "--object-store-prefixes",
            "--s3-endpoint",
            "--s3-bucket",
            "--s3-region",
            "--s3-access-key-env",
            "--s3-secret-key-env",
            "--s3-session-token-env",
            "--s3-creds-file",
            "--s3-ca-cert",
            "--gcs-endpoint",
            "--gcs-ca-cert",
            "--gcs-access-token",
            "--scratch-dir",
            "--kms-key-file",
            "--kms-key-env",
            "--interval-secs",
            "--gc-grace-secs",
            "--keep-manifests",
            "--max-segments",
            "--max-rows",
            "--health-bind",
        ],
        &["--once", "--gcs-use-gcloud-auth"],
    )?;
    if !parsed.positionals.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "unexpected positional arguments to 'compactor': {:?}",
            parsed.positionals
        )));
    }
    let (store, default_prefix) = build_object_store(&parsed)?.ok_or_else(|| {
        DbError::InvalidArgument(
            "compactor requires --object-store (gs://..., s3://..., or file:///...) or --s3-bucket"
                .into(),
        )
    })?;
    let prefixes =
        with_stateless_env_prefix(resolve_object_store_prefixes(&parsed, default_prefix)?)?;
    let worker_id = parsed
        .val_or_env("--worker-id", "TRAJECTDB_WORKER_ID")
        .or_else(|| env::var("POD_NAME").ok().filter(|s| !s.trim().is_empty()))
        .or_else(|| env::var("HOSTNAME").ok().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| "compactor-0".into());
    let scratch_dir = parsed
        .val_or_env("--scratch-dir", "TRAJECTDB_SCRATCH_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| env::temp_dir().join(format!("trajectdb_compactor_{worker_id}")));
    fs::create_dir_all(&scratch_dir)?;

    let keyring = load_keyring(&parsed)?;
    let interval_secs = parsed
        .val_or_env("--interval-secs", "TRAJECTDB_COMPACT_INTERVAL_SECS")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(30);
    let gc_grace_secs = parsed
        .val_or_env("--gc-grace-secs", "TRAJECTDB_GC_GRACE_SECS")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(3600);
    let keep_manifests = parsed
        .val_or_env("--keep-manifests", "TRAJECTDB_KEEP_MANIFESTS")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(32);
    let max_segments = parsed
        .val("--max-segments")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(16);
    let max_rows = parsed
        .val("--max-rows")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(250_000);

    let mut compactors = Vec::with_capacity(prefixes.len());
    for (idx, pfx) in prefixes.iter().enumerate() {
        let pfx_scratch = scratch_dir.join(format!("p_{idx}"));
        fs::create_dir_all(&pfx_scratch)?;
        let c = StatelessCompactor::new_with_keyring(
            format!("{worker_id}-{idx}"),
            store.clone(),
            pfx.clone(),
            pfx_scratch,
            keyring.clone(),
        )?;
        compactors.push((pfx.clone(), c));
    }

    if parsed.bools.contains("--once") {
        let gc_grace_ns = gc_grace_secs.saturating_mul(1_000_000_000);
        let mut first_err: Option<DbError> = None;
        for (pfx, compactor) in &compactors {
            let mut record_err = |step: &str, e: DbError| {
                eprintln!("Compactor '{worker_id}' prefix='{pfx}' {step} error: {e}");
                if first_err.is_none() {
                    first_err = Some(e);
                }
            };
            let (merged, rows, orphans) = match compactor.maintain_stateless_ingest(gc_grace_secs) {
                Ok(v) => v,
                Err(e) => {
                    record_err("stateless_maintain", e);
                    (0, 0, 0)
                }
            };
            let rep = match compactor.compact_once(max_segments, max_rows) {
                Ok(r) => Some(r),
                Err(e) => {
                    record_err("compact", e);
                    None
                }
            };
            let deleted_count = match compactor.gc_retired_segments(gc_grace_ns) {
                Ok(d) => d.len(),
                Err(e) => {
                    record_err("gc_retired_segments", e);
                    0
                }
            };
            let pruned = match compactor.catalog().prune_manifests(keep_manifests, gc_grace_ns) {
                Ok(p) => p,
                Err(e) => {
                    record_err("prune_manifests", e);
                    0
                }
            };
            let (new_epoch, input_segments, compacted_rows) = rep
                .map(|r| (r.new_epoch, r.input_segments, r.compacted_rows))
                .unwrap_or((None, 0, 0));
            println!(
                "Compactor '{worker_id}' prefix='{pfx}' cycle complete: epoch={new_epoch:?}, merged_segments={}, rows={}, gc_deleted={}, manifests_pruned={pruned}",
                input_segments + merged,
                compacted_rows + rows,
                deleted_count + orphans,
            );
        }
        return match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        };
    }

    // A prefix with no error-free cycle inside this window reports not ready, which catches a
    // worker stuck inside an object-store call (it records no error, so the failure count
    // never rises). An invalid override is rejected rather than silently ignored.
    let stall_after_secs = match env::var("TRAJECTDB_COMPACTOR_STALL_SECS") {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|&secs| secs > 0)
            .ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "TRAJECTDB_COMPACTOR_STALL_SECS must be a positive number of seconds, got '{raw}'"
                ))
            })?,
        _ => trajectdb::storage::compactor::default_compactor_stall_secs(interval_secs.max(1)),
    };

    install_signal_handlers();
    let mut daemons = Vec::with_capacity(compactors.len());
    let mut prefix_healths = Vec::with_capacity(compactors.len());
    for (_, compactor) in compactors {
        let (handle, health) = Arc::new(compactor).spawn_daemon_with_health(
            Duration::from_secs(interval_secs.max(1)),
            gc_grace_secs.saturating_mul(1_000_000_000),
            keep_manifests,
            max_segments,
            max_rows,
        );
        daemons.push(handle);
        prefix_healths.push(health);
    }
    let prefix_healths = Arc::new(prefix_healths);

    let health_shutdown = Arc::new(AtomicBool::new(false));
    let health_join = if let Some(hb) = parsed.val_or_env("--health-bind", "TRAJECTDB_HEALTH_BIND") {
        let ph_ready = Arc::clone(&prefix_healths);
        let ready_fn: Arc<dyn Fn() -> std::result::Result<String, String> + Send + Sync> =
            Arc::new(move || {
                trajectdb::storage::compactor::compactor_readiness(
                    ph_ready.as_slice(),
                    stall_after_secs,
                    trajectdb::storage::compactor::compactor_now_unix_secs(),
                )
            });
        let ph_metrics = Arc::clone(&prefix_healths);
        let metrics_fn: Arc<dyn Fn() -> String + Send + Sync> = Arc::new(move || {
            let now_secs = trajectdb::storage::compactor::compactor_now_unix_secs();
            let mut out = String::new();
            out.push_str(
                "# HELP trajectdb_compactor_cycle_errors_total Cumulative compactor daemon errors by prefix and step\n\
                 # TYPE trajectdb_compactor_cycle_errors_total counter\n",
            );
            for h in ph_metrics.iter() {
                let esc = h.prefix.replace('\\', "\\\\").replace('"', "\\\"");
                out.push_str(&format!(
                    "trajectdb_compactor_cycle_errors_total{{prefix=\"{esc}\",step=\"compact\"}} {}\n\
                     trajectdb_compactor_cycle_errors_total{{prefix=\"{esc}\",step=\"gc\"}} {}\n\
                     trajectdb_compactor_cycle_errors_total{{prefix=\"{esc}\",step=\"prune\"}} {}\n\
                     trajectdb_compactor_cycle_errors_total{{prefix=\"{esc}\",step=\"stateless_maintain\"}} {}\n",
                    h.compact_errors_total.load(Ordering::Relaxed),
                    h.gc_errors_total.load(Ordering::Relaxed),
                    h.prune_errors_total.load(Ordering::Relaxed),
                    h.stateless_maintain_errors_total.load(Ordering::Relaxed),
                ));
            }
            out.push_str(
                "# HELP trajectdb_compactor_last_success_timestamp_seconds Unix timestamp of last clean compactor cycle per prefix\n\
                 # TYPE trajectdb_compactor_last_success_timestamp_seconds gauge\n",
            );
            for h in ph_metrics.iter() {
                let esc = h.prefix.replace('\\', "\\\\").replace('"', "\\\"");
                out.push_str(&format!(
                    "trajectdb_compactor_last_success_timestamp_seconds{{prefix=\"{esc}\"}} {}\n",
                    h.last_success_unix_secs.load(Ordering::Acquire),
                ));
            }
            out.push_str(
                "# HELP trajectdb_compactor_started_timestamp_seconds Unix timestamp when the compactor worker for a prefix started\n\
                 # TYPE trajectdb_compactor_started_timestamp_seconds gauge\n",
            );
            for h in ph_metrics.iter() {
                let esc = h.prefix.replace('\\', "\\\\").replace('"', "\\\"");
                out.push_str(&format!(
                    "trajectdb_compactor_started_timestamp_seconds{{prefix=\"{esc}\"}} {}\n",
                    h.started_unix_secs.load(Ordering::Acquire),
                ));
            }
            out.push_str(
                "# HELP trajectdb_compactor_cycles_total Compactor daemon cycles finished per prefix, with or without errors\n\
                 # TYPE trajectdb_compactor_cycles_total counter\n",
            );
            for h in ph_metrics.iter() {
                let esc = h.prefix.replace('\\', "\\\\").replace('"', "\\\"");
                out.push_str(&format!(
                    "trajectdb_compactor_cycles_total{{prefix=\"{esc}\"}} {}\n",
                    h.cycles_total.load(Ordering::Acquire),
                ));
            }
            out.push_str(
                "# HELP trajectdb_compactor_consecutive_failures Consecutive compactor cycles with a failed step per prefix\n\
                 # TYPE trajectdb_compactor_consecutive_failures gauge\n",
            );
            for h in ph_metrics.iter() {
                let esc = h.prefix.replace('\\', "\\\\").replace('"', "\\\"");
                out.push_str(&format!(
                    "trajectdb_compactor_consecutive_failures{{prefix=\"{esc}\"}} {}\n",
                    h.consecutive_failures.load(Ordering::Acquire),
                ));
            }
            out.push_str(
                "# HELP trajectdb_compactor_stalled Whether a prefix finished no error-free cycle within the stall window (1=stalled)\n\
                 # TYPE trajectdb_compactor_stalled gauge\n",
            );
            for h in ph_metrics.iter() {
                let esc = h.prefix.replace('\\', "\\\\").replace('"', "\\\"");
                out.push_str(&format!(
                    "trajectdb_compactor_stalled{{prefix=\"{esc}\"}} {}\n",
                    u8::from(h.is_stalled(stall_after_secs, now_secs)),
                ));
            }
            out
        });
        Some(spawn_simple_health_server_with_metrics(
            &hb,
            "compactor",
            ready_fn,
            None,
            None,
            Some(metrics_fn),
            health_shutdown.clone(),
        )?)
    } else {
        None
    };
    println!(
        "TrajectDB v{} Stateless Compactor '{worker_id}' running (prefixes={:?}, interval={interval_secs}s, gc_grace={gc_grace_secs}s, keep_manifests={keep_manifests})",
        env!("CARGO_PKG_VERSION"),
        prefixes
    );

    while !SIGNAL_STOP.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(100));
    }
    health_shutdown.store(true, Ordering::Release);
    if let Some(j) = health_join {
        let _ = j.join();
    }
    for d in &daemons {
        d.stop();
    }
    for d in daemons {
        d.join();
    }
    eprintln!("[trajectdb-compactor] '{worker_id}' stopped cleanly.");
    Ok(())
}

fn cmd_gc(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--object-store",
            "--object-store-dir",
            "--object-store-prefix",
            "--object-store-prefixes",
            "--s3-endpoint",
            "--s3-bucket",
            "--s3-region",
            "--s3-access-key-env",
            "--s3-secret-key-env",
            "--s3-session-token-env",
            "--s3-creds-file",
            "--s3-ca-cert",
            "--gcs-endpoint",
            "--gcs-ca-cert",
            "--gcs-access-token",
            "--kms-key-file",
            "--kms-key-env",
            "--gc-grace-secs",
            "--keep-manifests",
        ],
        &["--gcs-use-gcloud-auth", "--finalize-stateless-manifest"],
    )?;
    if !parsed.positionals.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "unexpected positional arguments to 'gc': {:?}",
            parsed.positionals
        )));
    }
    let (store, default_prefix) = build_object_store(&parsed)?.ok_or_else(|| {
        DbError::InvalidArgument(
            "gc requires --object-store (gs://..., s3://..., or file:///...) or --s3-bucket".into(),
        )
    })?;
    let prefixes =
        with_stateless_env_prefix(resolve_object_store_prefixes(&parsed, default_prefix)?)?;
    // [RT2-P1-16] Wire KMS KeyRing into both StatelessCompactor and ManifestCatalog so GC can
    // decrypt KMS-encrypted CATV3 roots and reclaim obsolete CATL3 leaves!
    let keyring = load_keyring(&parsed)?;
    let gc_grace_secs = parsed
        .val_or_env("--gc-grace-secs", "TRAJECTDB_GC_GRACE_SECS")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(3600);
    let keep_manifests = parsed
        .val_or_env("--keep-manifests", "TRAJECTDB_KEEP_MANIFESTS")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(32);
    // One-way switch of each stateless manifest to the format with the retired-segment queue.
    // Releases that predate the format cannot read the prefix afterwards.
    let finalize_stateless = parsed.bools.contains("--finalize-stateless-manifest");

    let gc_grace_ns = gc_grace_secs.saturating_mul(1_000_000_000);
    let mut total_deleted = 0usize;
    let mut total_pruned = 0usize;
    let mut first_err: Option<DbError> = None;
    for (idx, prefix) in prefixes.iter().enumerate() {
        let mut record_err = |step: &str, e: DbError| {
            eprintln!("TrajectDB GC prefix='{prefix}' {step} error: {e}");
            if first_err.is_none() {
                first_err = Some(e);
            }
        };
        let scratch = env::temp_dir().join(format!("trajectdb_gc_scratch_{idx}"));
        let compactor = match StatelessCompactor::new_with_keyring(
            format!("gc-job-{idx}"),
            store.clone(),
            prefix.clone(),
            scratch,
            keyring.clone(),
        ) {
            Ok(c) => c,
            Err(e) => {
                record_err("init", e);
                continue;
            }
        };
        if finalize_stateless {
            match compactor.finalize_stateless_manifest(gc_grace_secs) {
                Ok(Some(version)) => {
                    println!(
                        "TrajectDB GC prefix='{prefix}': stateless manifest uses the retired-segment queue format from v{version}"
                    );
                }
                Ok(None) => {}
                Err(e) => record_err("finalize_stateless_manifest", e),
            }
        }
        let (merged, _, orphans) = match compactor.maintain_stateless_ingest(gc_grace_secs) {
            Ok(v) => v,
            Err(e) => {
                record_err("maintain_stateless_ingest", e);
                (0, 0, 0)
            }
        };
        let deleted_count = match compactor.gc_retired_segments(gc_grace_ns) {
            Ok(deleted) => deleted.len(),
            Err(e) => {
                record_err("gc_retired_segments", e);
                0
            }
        };
        let catalog = ManifestCatalog::new(store.clone(), prefix.clone())
            .with_key_ring(keyring.clone());
        let pruned = match catalog.prune_manifests(keep_manifests, gc_grace_ns) {
            Ok(p) => p,
            Err(e) => {
                record_err("prune_manifests", e);
                0
            }
        };
        total_deleted += deleted_count + orphans;
        total_pruned += pruned;
        println!(
            "TrajectDB GC prefix='{prefix}': retired_segments_deleted={}, old_manifests_pruned={}, stateless_merged_segments={merged}, stateless_orphans_deleted={orphans}",
            deleted_count + orphans,
            pruned
        );
    }
    println!(
        "TrajectDB GC complete ({} prefixes): retired_segments_deleted={total_deleted}, old_manifests_pruned={total_pruned}",
        prefixes.len()
    );
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Native HTTP/HTTPS request helper for `healthcheck` and `flush` (eliminates bash `/dev/tcp`!).
#[allow(clippy::too_many_arguments)]
fn cli_http_request(
    url: &str,
    method: &str,
    body: &[u8],
    ca_cert: Option<String>,
    client_cert: Option<String>,
    client_key: Option<String>,
    api_key: Option<String>,
    timeout_secs: u64,
) -> Result<(u16, String)> {
    let (use_tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(DbError::InvalidArgument(format!(
            "URL must start with http:// or https://, got '{url}'"
        )));
    };
    let (host_port, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (rest, "/".into()),
    };
    let resolve_addr = if host_port.starts_with('[') {
        if host_port.contains("]:") {
            host_port.to_string()
        } else {
            format!("{host_port}:{}", if use_tls { 443 } else { 80 })
        }
    } else if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:{}", if use_tls { 443 } else { 80 })
    };
    let timeout = Duration::from_secs(timeout_secs.max(1));
    let addrs: Vec<_> = resolve_addr
        .to_socket_addrs()
        .map_err(|e| DbError::Http(format!("resolve '{resolve_addr}': {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(DbError::Http(format!(
            "no addresses resolved for '{host_port}'"
        )));
    }
    let mut tcp_opt = None;
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                tcp_opt = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let tcp = tcp_opt.ok_or_else(|| {
        DbError::Io(last_err.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::TimedOut, "connect_timeout failed")
        }))
    })?;
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));
    let mut stream = if use_tls {
        let tls = TlsClientConfig::from_pem_files(
            ca_cert.as_deref().map(Path::new),
            client_cert.as_deref().map(Path::new),
            client_key.as_deref().map(Path::new),
        )?;
        let sni = if let Some(rest_v6) = host_port.strip_prefix('[') {
            rest_v6.split(']').next().unwrap_or("localhost")
        } else {
            host_port.rsplit_once(':').map(|(h, _)| h).unwrap_or(host_port)
        };
        tls.connect(sni, tcp)?
    } else {
        MaybeTlsStream::Plain(tcp)
    };
    let clean_api_key = match api_key {
        Some(k) => {
            let trimmed = k.trim().to_string();
            if trimmed.contains('\r') || trimmed.contains('\n') {
                return Err(DbError::InvalidArgument(
                    "API key must not contain CR/LF newline characters".into(),
                ));
            }
            if trimmed.is_empty() { None } else { Some(trimmed) }
        }
        None => None,
    };
    let auth_hdr = clean_api_key
        .as_ref()
        .map(|k| format!("Authorization: Bearer {k}\r\n"))
        .unwrap_or_default();
    let ct_hdr = if body.is_empty() {
        ""
    } else {
        "Content-Type: application/json\r\n"
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\n{auth_hdr}{ct_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes()).map_err(|e| {
        DbError::Http(redact_secret(
            &format!("HTTP write error to {}: {e}", redact_url_credentials(url)),
            clean_api_key.as_deref(),
        ))
    })?;
    if !body.is_empty() {
        stream.write_all(body).map_err(|e| {
            DbError::Http(redact_secret(
                &format!("HTTP body write error to {}: {e}", redact_url_credentials(url)),
                clean_api_key.as_deref(),
            ))
        })?;
    }
    stream.flush().map_err(|e| {
        DbError::Http(redact_secret(
            &format!("HTTP flush error to {}: {e}", redact_url_credentials(url)),
            clean_api_key.as_deref(),
        ))
    })?;
    let mut raw = Vec::new();
    let read_res = stream.read_to_end(&mut raw);
    if raw.is_empty()
        && let Err(e) = read_res
    {
        return Err(DbError::Http(redact_secret(
            &format!("HTTP read error from {}: {e}", redact_url_credentials(url)),
            clean_api_key.as_deref(),
        )));
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| {
            let detail = read_res
                .err()
                .map(|e| format!(" ({e})"))
                .unwrap_or_default();
            DbError::Http(redact_secret(
                &format!("malformed HTTP response from {}{detail}", redact_url_credentials(url)),
                clean_api_key.as_deref(),
            ))
        })?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| DbError::Http("missing HTTP status code".into()))?;
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().ok();
            }
        }
    }
    let raw_body = &raw[split + 4..];
    let body_bytes = if is_chunked {
        decode_http_chunked_body(raw_body)?
    } else {
        if let Some(expected) = content_length
            && raw_body.len() < expected
        {
            return Err(DbError::Http(format!(
                "truncated HTTP response body (received {} of {expected} bytes)",
                raw_body.len()
            )));
        }
        raw_body.to_vec()
    };
    let body_str = String::from_utf8_lossy(&body_bytes).to_string();
    Ok((status, body_str))
}

fn cmd_healthcheck(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--url",
            "--ca-cert",
            "--client-cert",
            "--client-key",
            "--timeout-secs",
        ],
        &[],
    )?;
    let url = parsed
        .val_or_env("--url", "TRAJECTDB_HEALTH_URL")
        .unwrap_or_else(|| "http://127.0.0.1:8081/healthz".into());
    let timeout = parsed
        .val("--timeout-secs")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(3);
    let (status, body) = cli_http_request(
        &url,
        "GET",
        &[],
        parsed.val("--ca-cert"),
        parsed.val("--client-cert"),
        parsed.val("--client-key"),
        None,
        timeout,
    )?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(DbError::Http(format!(
            "healthcheck {url} failed with HTTP {status}: {body}"
        )))
    }
}

fn cmd_flush(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--url",
            "--ca-cert",
            "--client-cert",
            "--client-key",
            "--api-key-file",
            "--timeout-secs",
        ],
        &[],
    )?;
    let url = parsed
        .val_or_env("--url", "TRAJECTDB_FLUSH_URL")
        .unwrap_or_else(|| "http://127.0.0.1:4318/api/v1/admin/flush".into());
    let timeout = parsed
        .val("--timeout-secs")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(30);
    let api_key = if let Some(path) = parsed.val_or_env("--api-key-file", "TRAJECTDB_API_KEYS_FILE") {
        let content = fs::read_to_string(&path)?;
        let entries: Vec<(Option<&str>, &str)> = content
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| match l.split_once(':') {
                Some((r, k)) => (Some(r.trim()), k.trim()),
                None => (None, l),
            })
            .collect();
        entries
            .iter()
            .find(|(r, _)| {
                r.is_some_and(|name| {
                    matches!(
                        name.to_ascii_lowercase().as_str(),
                        "admin" | "superuser" | "root"
                    )
                })
            })
            .or_else(|| entries.first())
            .map(|(_, k)| (*k).to_string())
    } else {
        env::var("TRAJECTDB_API_KEY").ok()
    };
    let (status, body) = cli_http_request(
        &url,
        "POST",
        b"{}",
        parsed.val("--ca-cert"),
        parsed.val("--client-cert"),
        parsed.val("--client-key"),
        api_key,
        timeout,
    )?;
    if (200..300).contains(&status) {
        println!("Flushed cleanly (HTTP {status}): {body}");
        Ok(())
    } else {
        Err(DbError::Http(format!(
            "flush {url} failed with HTTP {status}: {body}"
        )))
    }
}

struct CliHttpOpts {
    ca_cert: Option<String>,
    client_cert: Option<String>,
    client_key: Option<String>,
    api_key: Option<String>,
    timeout_secs: u64,
}

impl CliHttpOpts {
    fn from_parsed(parsed: &ParsedArgs, default_timeout: u64) -> Result<Self> {
        let timeout_secs = parsed
            .val("--timeout-secs")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(default_timeout);
        let api_key = resolve_cli_api_key(parsed)?;
        Ok(Self {
            ca_cert: parsed.val("--ca-cert"),
            client_cert: parsed.val("--client-cert"),
            client_key: parsed.val("--client-key"),
            api_key,
            timeout_secs,
        })
    }

    fn request(&self, base_url: &str, path: &str, method: &str, body: &[u8]) -> Result<(u16, String)> {
        let full = join_http_url(base_url, path);
        let (status, resp_body) = cli_http_request(
            &full,
            method,
            body,
            self.ca_cert.clone(),
            self.client_cert.clone(),
            self.client_key.clone(),
            self.api_key.clone(),
            self.timeout_secs,
        )?;
        let safe_body = if (200..300).contains(&status) {
            resp_body
        } else {
            redact_secret(&resp_body, self.api_key.as_deref())
        };
        Ok((status, safe_body))
    }
}

fn join_http_url(base: &str, path: &str) -> String {
    let b = base.trim().trim_end_matches('/');
    let p = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    format!("{b}{p}")
}

fn resolve_cli_api_key(parsed: &ParsedArgs) -> Result<Option<String>> {
    if let Some(k) = parsed.val("--api-key") {
        let t = k.trim().to_string();
        if !t.is_empty() {
            return Ok(Some(t));
        }
    }
    if let Some(path) = parsed.val_or_env("--api-key-file", "TRAJECTDB_API_KEYS_FILE") {
        let content = fs::read_to_string(&path)?;
        let entries: Vec<(Option<&str>, &str)> = content
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| match l.split_once(':') {
                Some((r, k)) => (Some(r.trim()), k.trim()),
                None => (None, l),
            })
            .collect();
        let chosen = entries
            .iter()
            .find(|(r, _)| {
                r.is_some_and(|name| {
                    matches!(
                        name.to_ascii_lowercase().as_str(),
                        "admin" | "superuser" | "root"
                    )
                })
            })
            .or_else(|| entries.first())
            .map(|(_, k)| (*k).to_string());
        if chosen.is_some() {
            return Ok(chosen);
        }
    }
    Ok(env::var("TRAJECTDB_API_KEY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty()))
}

fn resolve_cli_data_dir(parsed: &ParsedArgs) -> Option<PathBuf> {
    parsed
        .val("--data-dir")
        .or_else(|| parsed.val("--data"))
        .map(PathBuf::from)
}

fn resolve_cli_target_url_or_dir(parsed: &ParsedArgs) -> Result<(Option<String>, PathBuf)> {
    let explicit_url = parsed.val("--url");
    let explicit_dir = resolve_cli_data_dir(parsed);
    if explicit_url.is_some() && explicit_dir.is_some() {
        return Err(DbError::InvalidArgument(
            "specify either --url OR --data-dir/--data, not both".into(),
        ));
    }
    if let Some(d) = explicit_dir {
        return Ok((None, d));
    }
    let url = explicit_url.or_else(|| {
        env::var("TRAJECTDB_URL").ok().map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
    });
    if let Some(url) = url {
        if !parsed.vals("--lake-local-root").is_empty() || !parsed.vals("--lake-mount").is_empty() {
            return Err(DbError::InvalidArgument(
                "set lake options on the server when using --url".into(),
            ));
        }
        return Ok((Some(url), PathBuf::new()));
    }
    let dir = env::var("TRAJECTDB_DATA_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./trajectdb_data"));
    Ok((None, dir))
}

fn redact_secret(msg: &str, secret: Option<&str>) -> String {
    if let Some(k) = secret.map(str::trim).filter(|s| !s.is_empty())
        && msg.contains(k)
    {
        return msg.replace(k, "[REDACTED]");
    }
    msg.to_string()
}

fn redact_url_credentials(url: &str) -> String {
    if let Some(scheme_end) = url.find("://") {
        let rest = &url[scheme_end + 3..];
        let auth_end = rest.find('/').unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            return format!(
                "{}://[REDACTED]@{}",
                &url[..scheme_end],
                &rest[at_pos + 1..]
            );
        }
    }
    url.to_string()
}

fn decode_http_chunked_body(raw: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(DbError::Http("truncated chunked HTTP response".into()));
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_crlf])
            .map_err(|_| DbError::Http("invalid UTF-8 in chunk size".into()))?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| DbError::Http(format!("invalid HTTP chunk size '{hex_part}'")))?;
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > raw.len() {
            return Err(DbError::Http(
                "truncated chunked HTTP payload before chunk end".into(),
            ));
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if raw.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

fn extract_complete_shell_statements(buf: &mut String) -> Vec<String> {
    let bytes = buf.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut last_semi_end: Option<usize> = None;

    while i < len {
        let b = bytes[i];
        // Line comment `-- ... \n`
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment `/* ... */`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < len {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                // Still inside unclosed block comment
                break;
            }
            continue;
        }
        // Quoted strings / identifiers: `'...'`, `"..."`, `` `...` ``
        if b == b'\'' || b == b'"' || b == b'`' {
            let quote = b;
            i += 1;
            let mut closed = false;
            while i < len {
                let c = bytes[i];
                if c == b'\\' && quote != b'`' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if c == quote {
                    if i + 1 < len && bytes[i + 1] == quote {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                // Still inside unclosed quoted literal
                break;
            }
            continue;
        }
        if b == b';' {
            last_semi_end = Some(i + 1);
        }
        i += 1;
    }

    let Some(cut) = last_semi_end else {
        return Vec::new();
    };
    let ready = buf[..cut].to_string();
    let remainder = buf[cut..].to_string();
    *buf = if remainder.trim().is_empty() {
        String::new()
    } else {
        remainder
    };
    trajectdb::storage::migrations::split_sql_statements(&ready)
}
struct CliTableResult {
    columns: Vec<String>,
    rows: Vec<Vec<JsonValue>>,
    text_output: Option<String>,
}

fn execute_remote_sql(
    base_url: &str,
    http: &CliHttpOpts,
    sql: &str,
) -> Result<CliTableResult> {
    let mut payload = BTreeMap::new();
    payload.insert("query".into(), JsonValue::String(sql.to_string()));
    let body_bytes = JsonValue::Object(payload)
        .to_canonical_string()
        .into_bytes();
    let (status, body) = http.request(base_url, "/api/v1/query", "POST", &body_bytes)?;
    if !(200..300).contains(&status) {
        let msg = json::parse(&body)
            .ok()
            .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(String::from))
            .unwrap_or(body);
        let safe_msg = redact_secret(&msg, http.api_key.as_deref());
        return Err(DbError::Http(format!("HTTP {status}: {safe_msg}")));
    }
    let parsed = json::parse(&body)?;
    let columns: Vec<String> = parsed
        .get("columns")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let has_dup_cols = columns.len() > 1
        && columns
            .iter()
            .enumerate()
            .any(|(i, c)| columns[i + 1..].contains(c));
    let mut rows: Vec<Vec<JsonValue>> = Vec::new();
    if let Some(arr) = parsed.get("rows").and_then(|v| v.as_array()) {
        rows.reserve(arr.len());
        for r in arr {
            match r {
                JsonValue::Array(vals) => rows.push(vals.clone()),
                JsonValue::Object(map) => {
                    if has_dup_cols {
                        return Err(DbError::Http(
                            "server returned object rows for duplicate column names; positional rows required".into(),
                        ));
                    }
                    rows.push(
                        columns
                            .iter()
                            .map(|c| map.get(c).cloned().unwrap_or(JsonValue::Null))
                            .collect(),
                    );
                }
                other => rows.push(vec![other.clone()]),
            }
        }
    }
    let text_output = parsed
        .get("text_output")
        .and_then(|v| v.as_str())
        .map(String::from);
    Ok(CliTableResult {
        columns,
        rows,
        text_output,
    })
}

fn json_cell_to_plain_string(v: &JsonValue) -> String {
    match v {
        JsonValue::Null => "NULL".to_string(),
        JsonValue::Bool(b) => b.to_string(),
        JsonValue::Int(i) => i.to_string(),
        JsonValue::Float(f) => {
            if (f.fract()).abs() < 1e-12 && f.abs() < 1e15 {
                format!("{f:.1}")
            } else {
                format!("{f}")
            }
        }
        JsonValue::String(s) => s.clone(),
        other => other.to_canonical_string(),
    }
}

fn render_ascii_table(columns: &[String], rows: &[Vec<JsonValue>]) -> String {
    if columns.is_empty() {
        return "OK\n".to_string();
    }
    let mut widths: Vec<usize> = columns.iter().map(|c| c.chars().count()).collect();
    let str_rows: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            columns
                .iter()
                .enumerate()
                .map(|(i, _)| {
                    let s = r
                        .get(i)
                        .map(json_cell_to_plain_string)
                        .unwrap_or_default();
                    let char_len = s.chars().count();
                    if char_len > widths[i] {
                        widths[i] = char_len.min(96);
                    }
                    s
                })
                .collect()
        })
        .collect();
    let mut out = String::new();
    let sep: String = widths
        .iter()
        .map(|w| "-".repeat(*w + 2))
        .collect::<Vec<_>>()
        .join("+");
    let border = format!("+{sep}+\n");
    out.push_str(&border);
    out.push('|');
    for (c, w) in columns.iter().zip(widths.iter()) {
        out.push_str(&format!(" {:width$} |", c, width = *w));
    }
    out.push('\n');
    out.push_str(&border);
    for r in &str_rows {
        out.push('|');
        for (cell, w) in r.iter().zip(widths.iter()) {
            let disp: String = if cell.chars().count() > 96 {
                format!("{}...", cell.chars().take(93).collect::<String>())
            } else {
                cell.clone()
            };
            out.push_str(&format!(" {:width$} |", disp, width = *w));
        }
        out.push('\n');
    }
    out.push_str(&border);
    out.push_str(&format!("({} row(s))\n", rows.len()));
    out
}

fn escape_csv_field(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn render_formatted_result(res: &CliTableResult, format: &str) -> Result<String> {
    if res.columns.is_empty()
        && let Some(ref txt) = res.text_output
    {
        if format.eq_ignore_ascii_case("json") {
            let mut m = BTreeMap::new();
            m.insert("text_output".into(), JsonValue::String(txt.clone()));
            return Ok(format!("{}\n", JsonValue::Object(m).to_canonical_string()));
        }
        return Ok(format!("{txt}\n"));
    }
    match format.trim().to_ascii_lowercase().as_str() {
        "table" | "ascii" | "pretty" => Ok(render_ascii_table(&res.columns, &res.rows)),
        "json" => {
            let mut m = BTreeMap::new();
            m.insert(
                "columns".into(),
                JsonValue::Array(res.columns.iter().cloned().map(JsonValue::String).collect()),
            );
            m.insert("row_count".into(), JsonValue::Int(res.rows.len() as i64));
            m.insert(
                "rows".into(),
                JsonValue::Array(
                    res.rows
                        .iter()
                        .map(|r| JsonValue::Array(r.clone()))
                        .collect(),
                ),
            );
            Ok(format!("{}\n", JsonValue::Object(m).to_canonical_string()))
        }
        "tsv" | "tabseparated" => {
            let mut out = String::new();
            if !res.columns.is_empty() {
                out.push_str(&res.columns.join("\t"));
                out.push('\n');
            }
            for r in &res.rows {
                let cells: Vec<String> = r
                    .iter()
                    .map(|v| {
                        json_cell_to_plain_string(v)
                            .replace('\t', " ")
                            .replace('\n', "\\n")
                    })
                    .collect();
                out.push_str(&cells.join("\t"));
                out.push('\n');
            }
            Ok(out)
        }
        "csv" => {
            let mut out = String::new();
            if !res.columns.is_empty() {
                let hdr: Vec<String> = res.columns.iter().map(|c| escape_csv_field(c)).collect();
                out.push_str(&hdr.join(","));
                out.push('\n');
            }
            for r in &res.rows {
                let cells: Vec<String> = r
                    .iter()
                    .map(|v| escape_csv_field(&json_cell_to_plain_string(v)))
                    .collect();
                out.push_str(&cells.join(","));
                out.push('\n');
            }
            Ok(out)
        }
        other => Err(DbError::InvalidArgument(format!(
            "unsupported --format '{other}' (expected table, json, tsv, or csv)"
        ))),
    }
}

/// One history source behind a `--url` target: a single node, or one shard (or one replica of a
/// shard) behind a coordinator.
struct RemoteMigrationSource {
    label: String,
    records: Vec<trajectdb::storage::migrations::MigrationRecord>,
}

/// Migration history reported by `GET /api/v1/admin/migrations`. A single node only fills
/// `records`; a coordinator also reports every shard (`per_shard`) so the CLI never mistakes the
/// lowest shard's history for the whole cluster's.
struct RemoteMigrations {
    records: Vec<trajectdb::storage::migrations::MigrationRecord>,
    sources: Vec<RemoteMigrationSource>,
    drift_detected: bool,
    drifted_shards: Vec<String>,
}

/// An applied version that at least one shard / replica does not have.
struct PartialMigration {
    version: String,
    missing_on: Vec<String>,
}

/// A migration plan plus the cluster-wide view that a single `MigrationPlan` cannot carry.
struct MigrationView {
    plan: trajectdb::storage::migrations::MigrationPlan,
    partial: Vec<PartialMigration>,
    /// Drifted versions mapped to the shards / replicas whose recorded checksum differs from the
    /// file. Empty for a single node.
    drifted_on: BTreeMap<String, Vec<String>>,
    /// Files to (re-)send: pending versions plus versions that some shard lacks, in file order.
    to_apply: Vec<trajectdb::storage::migrations::DiscoveredMigration>,
    /// Set when the coordinator reports divergence that is not explained by `partial` / `drifted`.
    cluster_issue: Option<String>,
}

impl MigrationView {
    fn single(plan: trajectdb::storage::migrations::MigrationPlan) -> Self {
        let to_apply = plan.pending.clone();
        Self {
            plan,
            partial: Vec::new(),
            drifted_on: BTreeMap::new(),
            to_apply,
            cluster_issue: None,
        }
    }

    fn partial_summary(&self) -> String {
        self.partial
            .iter()
            .map(|p| format!("{} (missing on {})", p.version, p.missing_on.join(", ")))
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// `version`, plus the shards / replicas it drifted on when a coordinator reported them.
    fn drift_target(&self, version: &str) -> String {
        match self.drifted_on.get(version) {
            Some(labels) if !labels.is_empty() => {
                format!("{version} (drifted on {})", labels.join(", "))
            }
            _ => version.to_string(),
        }
    }

    /// `missing_on` / `drifted_on` for `--json` output: version -> shard / replica labels.
    fn targets_json(&self) -> [(&'static str, JsonValue); 2] {
        fn labels_json(labels: &[String]) -> JsonValue {
            JsonValue::Array(labels.iter().cloned().map(JsonValue::String).collect())
        }
        [
            (
                "missing_on",
                JsonValue::Object(
                    self.partial
                        .iter()
                        .map(|p| (p.version.clone(), labels_json(&p.missing_on)))
                        .collect(),
                ),
            ),
            (
                "drifted_on",
                JsonValue::Object(
                    self.drifted_on
                        .iter()
                        .map(|(version, labels)| (version.clone(), labels_json(labels)))
                        .collect(),
                ),
            ),
        ]
    }

    /// Err when the cluster's histories disagree with each other (used by plan / validate).
    fn ensure_cluster_consistent(&self) -> Result<()> {
        if !self.partial.is_empty() {
            return Err(DbError::Corruption(format!(
                "migration history differs across the cluster ({} version(s) not on every shard): {}; \
                 run `trajectdb migrate up` against the coordinator to apply them everywhere",
                self.partial.len(),
                self.partial_summary()
            )));
        }
        if let Some(ref issue) = self.cluster_issue {
            return Err(DbError::Corruption(issue.clone()));
        }
        Ok(())
    }
}

fn partial_migrations_to_json(partial: &[PartialMigration]) -> JsonValue {
    JsonValue::Array(
        partial
            .iter()
            .map(|p| {
                let mut pm = BTreeMap::new();
                pm.insert("version".into(), JsonValue::String(p.version.clone()));
                pm.insert(
                    "missing_on".into(),
                    JsonValue::Array(
                        p.missing_on
                            .iter()
                            .map(|s| JsonValue::String(s.clone()))
                            .collect(),
                    ),
                );
                JsonValue::Object(pm)
            })
            .collect(),
    )
}

/// Parse one `GET /api/v1/admin/migrations` history. A payload without a `migrations` array, or
/// whose `count` disagrees with it, is an error so a truncated history never reads as empty.
fn parse_migration_history(
    payload: &JsonValue,
) -> Result<Vec<trajectdb::storage::migrations::MigrationRecord>> {
    let rows = payload
        .get("migrations")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            DbError::Corruption("migration history response has no 'migrations' array".into())
        })?;
    if let Some(count) = payload.get("count").and_then(|v| v.as_u64())
        && count != rows.len() as u64
    {
        return Err(DbError::Corruption(format!(
            "migration history response reports count {count} but lists {} record(s)",
            rows.len()
        )));
    }
    rows.iter()
        .map(trajectdb::storage::migrations::MigrationRecord::from_json)
        .collect()
}

/// The history one coordinator entry (a shard, or one replica of it) returned. An entry that
/// is not `ok` or carries no payload is an error: an unread replica must never count as converged.
fn coordinator_entry_history(
    entry: &JsonValue,
    label: &str,
) -> Result<Vec<trajectdb::storage::migrations::MigrationRecord>> {
    match entry.get("payload") {
        Some(payload) if entry.get("ok").and_then(|v| v.as_bool()) == Some(true) => {
            parse_migration_history(payload)
                .map_err(|e| DbError::Corruption(format!("{label}: {e}")))
        }
        _ => Err(DbError::Corruption(format!(
            "migration history unavailable from {label}: {}",
            entry
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("no history returned")
        ))),
    }
}

fn fetch_remote_migrations(base_url: &str, http: &CliHttpOpts) -> Result<RemoteMigrations> {
    let (status, body) = http.request(base_url, "/api/v1/admin/migrations", "GET", &[])?;
    if !(200..300).contains(&status) {
        return Err(DbError::Http(format!(
            "GET /api/v1/admin/migrations failed with HTTP {status}: {body}"
        )));
    }
    let parsed = json::parse(&body)?;
    let records = parse_migration_history(&parsed)?;
    let mut sources = Vec::new();
    if let Some(per_shard) = parsed.get("per_shard") {
        let shards = per_shard
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or_else(|| {
                DbError::Corruption("coordinator migration response lists no shards".into())
            })?;
        let mut seen = HashSet::new();
        for shard in shards {
            let sid = shard
                .get("shard_id")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| {
                    DbError::Corruption(
                        "coordinator migration response has a shard without shard_id".into(),
                    )
                })?;
            if !seen.insert(sid) {
                return Err(DbError::Corruption(format!(
                    "coordinator migration response lists shard {sid} twice"
                )));
            }
            match shard.get("replicas") {
                // Replica indices follow the coordinator's endpoint order for the shard.
                Some(replicas) => {
                    let replicas = replicas
                        .as_array()
                        .filter(|a| !a.is_empty())
                        .ok_or_else(|| {
                            DbError::Corruption(format!(
                                "coordinator migration response has no replicas for shard {sid}"
                            ))
                        })?;
                    for (idx, rep) in replicas.iter().enumerate() {
                        let ep = rep.get("endpoint").and_then(|v| v.as_str()).unwrap_or("?");
                        let label = format!("shard {sid} replica {idx} ({ep})");
                        let records = coordinator_entry_history(rep, &label)?;
                        sources.push(RemoteMigrationSource { label, records });
                    }
                }
                // A single-endpoint shard (or an older coordinator) reports on the shard entry.
                None => {
                    let label = format!("shard {sid}");
                    let records = coordinator_entry_history(shard, &label)?;
                    sources.push(RemoteMigrationSource { label, records });
                }
            }
        }
        // Older coordinators omit `replicas_checked`; compare whichever counts are reported.
        for (key, returned) in [
            ("shards_checked", shards.len()),
            ("replicas_checked", sources.len()),
        ] {
            if let Some(reported) = parsed.get(key).and_then(|v| v.as_u64())
                && reported != returned as u64
            {
                return Err(DbError::Corruption(format!(
                    "incomplete coordinator migration response: {key} is {reported} but {returned} histories were returned"
                )));
            }
        }
    } else if parsed.get("drift_detected").is_some() || parsed.get("shards_checked").is_some() {
        return Err(DbError::Corruption(
            "coordinator migration response has no per-shard histories".into(),
        ));
    }
    let drift_detected = parsed
        .get("drift_detected")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let drifted_shards = parsed
        .get("drifted_shards")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_i64())
                .map(|n| n.to_string())
                .collect()
        })
        .unwrap_or_default();
    Ok(RemoteMigrations {
        records,
        sources,
        drift_detected,
        drifted_shards,
    })
}

/// Plan `dir` against every history source behind `--url`. A version is pending when no source
/// has it, partial when some (but not all) sources lack it, and drifted when any source's
/// recorded checksum differs from the file.
fn plan_against_remote(dir: &Path, remote: RemoteMigrations) -> Result<MigrationView> {
    if remote.sources.is_empty() {
        return Ok(MigrationView::single(plan_against_records(
            dir,
            remote.records,
        )?));
    }
    let mut merged: BTreeMap<String, trajectdb::storage::migrations::MigrationRecord> =
        BTreeMap::new();
    let mut checksum_conflicts: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for src in &remote.sources {
        for rec in &src.records {
            match merged.get(&rec.version) {
                Some(prev) if prev.checksum != rec.checksum => {
                    checksum_conflicts.insert(rec.version.clone());
                }
                Some(_) => {}
                None => {
                    merged.insert(rec.version.clone(), rec.clone());
                }
            }
        }
    }
    // Keep the coordinator's (numerically sorted) top-level order for display.
    let mut applied: Vec<trajectdb::storage::migrations::MigrationRecord> = Vec::new();
    for rec in &remote.records {
        if let Some(m) = merged.remove(&rec.version) {
            applied.push(m);
        }
    }
    applied.extend(merged.into_values());
    let mut plan = plan_against_records(dir, applied)?;
    // Any source whose checksum differs from the file is drift, even if the first one matched.
    // Record every such shard / replica so operators know which nodes to inspect.
    let discovered = trajectdb::storage::migrations::discover_migrations(dir)?;
    let mut drifted_on: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for mig in &discovered {
        let conflicts: Vec<_> = remote
            .sources
            .iter()
            .filter_map(|src| {
                src.records
                    .iter()
                    .find(|r| r.version == mig.version && r.checksum != mig.checksum)
                    .map(|rec| (src.label.clone(), rec))
            })
            .collect();
        let Some((_, first)) = conflicts.first() else {
            continue;
        };
        if !plan.drifted.iter().any(|d| d.version == mig.version) {
            plan.drifted
                .push(trajectdb::storage::migrations::MigrationDrift {
                    version: mig.version.clone(),
                    name: mig.name.clone(),
                    expected_checksum: first.checksum.clone(),
                    actual_checksum: mig.checksum.clone(),
                });
        }
        drifted_on.insert(
            mig.version.clone(),
            conflicts.into_iter().map(|(label, _)| label).collect(),
        );
    }
    let mut partial = Vec::new();
    for rec in &plan.applied {
        let missing_on: Vec<String> = remote
            .sources
            .iter()
            .filter(|src| !src.records.iter().any(|r| r.version == rec.version))
            .map(|src| src.label.clone())
            .collect();
        if !missing_on.is_empty() {
            partial.push(PartialMigration {
                version: rec.version.clone(),
                missing_on,
            });
        }
    }
    let to_apply = discovered
        .into_iter()
        .filter(|m| {
            plan.pending.iter().any(|p| p.version == m.version)
                || partial.iter().any(|p| p.version == m.version)
        })
        .collect();
    let cluster_issue = if !checksum_conflicts.is_empty() {
        Some(format!(
            "migration history differs across the cluster: shards disagree on the checksum of {}",
            checksum_conflicts.into_iter().collect::<Vec<_>>().join(", ")
        ))
    } else if remote.drift_detected && partial.is_empty() && plan.drifted.is_empty() {
        Some(format!(
            "coordinator reports migration history drift across shards (drifted shard(s): {})",
            if remote.drifted_shards.is_empty() {
                "unknown".to_string()
            } else {
                remote.drifted_shards.join(", ")
            }
        ))
    } else {
        None
    };
    Ok(MigrationView {
        plan,
        partial,
        drifted_on,
        to_apply,
        cluster_issue,
    })
}

/// How long `migrate up` waits for every replica behind a coordinator to record a migration.
const MIGRATION_DELIVERY_WAIT: Duration = Duration::from_secs(5);

/// A coordinator's 2xx means each shard committed the migration (a Multi-Raft quorum), not that
/// every replica has applied it. Before the next, possibly dependent, migration is sent, poll the
/// coordinator's per-replica histories until every shard / replica records `version` with
/// `checksum`. A timeout is an error, and the migration is never sent again from here.
fn verify_migration_delivery(
    url: &str,
    http: &CliHttpOpts,
    version: &str,
    checksum: &str,
) -> Result<()> {
    let deadline = Instant::now() + MIGRATION_DELIVERY_WAIT;
    loop {
        let remote = fetch_remote_migrations(url, http)?;
        if remote.sources.is_empty() {
            return Err(DbError::Corruption(
                "coordinator migration response no longer lists per-shard histories".into(),
            ));
        }
        let mut missing = Vec::new();
        for src in &remote.sources {
            match src.records.iter().find(|r| r.version == version) {
                None => missing.push(src.label.as_str()),
                Some(r) if r.checksum != checksum => {
                    return Err(DbError::Corruption(format!(
                        "migration {version} was recorded with a different checksum on {}",
                        src.label
                    )));
                }
                Some(_) => {}
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(DbError::Storage(format!(
                "migration {version} was committed but is still missing on {}; inspect those \
                 replicas and rerun `trajectdb migrate up` after they recover",
                missing.join(", ")
            )));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn load_migration_view(
    dir: &Path,
    url_opt: &Option<String>,
    data_dir: &Path,
    http: &CliHttpOpts,
) -> Result<MigrationView> {
    if let Some(url) = url_opt {
        plan_against_remote(dir, fetch_remote_migrations(url, http)?)
    } else {
        let _lock = trajectdb::storage::backup::DataDirLock::acquire(data_dir)?;
        let store = trajectdb::storage::migrations::MigrationStore::open(data_dir)?;
        Ok(MigrationView::single(store.plan(dir)?))
    }
}

fn plan_against_records(
    dir: &Path,
    applied: Vec<trajectdb::storage::migrations::MigrationRecord>,
) -> Result<trajectdb::storage::migrations::MigrationPlan> {
    trajectdb::storage::migrations::plan_migrations_from_records(dir, applied)
}

fn short_checksum(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn print_migrate_help() {
    println!(
        "USAGE:\n\
           trajectdb migrate <plan|up|status|validate> --dir <DIR> [--url <URL> | --data-dir <DIR>]\n\
                             [--api-key <KEY>] [--api-key-file <PATH>] [--ca-cert <PEM>]\n\
                             [--client-cert <PEM> --client-key <PEM>] [--timeout-secs <N>] [--json]\n\n\
         [--lake-local-root DIR] [--lake-mount BUCKET[=URI]] (local only)\n\
         SUBCOMMANDS:\n\
           plan      Dry-run: show applied, pending, drifted, and missing migrations (exits non-zero on drift or missing files)\n\
           up        Validate checksums and apply all pending .sql migrations in order\n\
           status    Display status table for every discovered and applied migration\n\
           validate  Verify all applied migration files exist and match their BLAKE3 checksums (exits non-zero on drift or missing files)"
    );
}

fn cmd_migrate(args: &[String]) -> Result<()> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_migrate_help();
        return Ok(());
    }
    let sub = args[0].as_str();
    let parsed = ParsedArgs::parse(
        &args[1..],
        &[
            "--dir",
            "--url",
            "--lake-local-root",
            "--lake-mount",
            "--data-dir",
            "--data",
            "--api-key",
            "--api-key-file",
            "--ca-cert",
            "--client-cert",
            "--client-key",
            "--timeout-secs",
        ],
        &["--json", "--help", "-h"],
    )?;
    if parsed.bools.contains("--help") || parsed.bools.contains("-h") {
        print_migrate_help();
        return Ok(());
    }
    let dir_str = parsed
        .val("--dir")
        .or_else(|| parsed.positionals.first().cloned())
        .ok_or_else(|| DbError::InvalidArgument("migrate requires --dir <migrations-dir>".into()))?;
    let dir = PathBuf::from(&dir_str);
    let (url_opt, data_dir) = resolve_cli_target_url_or_dir(&parsed)?;
    let http = CliHttpOpts::from_parsed(&parsed, 120)?;
    let as_json = parsed.bools.contains("--json");

    match sub {
        "plan" => {
            let view = load_migration_view(&dir, &url_opt, &data_dir, &http)?;
            let plan = &view.plan;
            if as_json {
                let mut m = BTreeMap::new();
                m.insert(
                    "applied".into(),
                    JsonValue::Array(plan.applied.iter().map(|r| r.to_json()).collect()),
                );
                m.insert(
                    "pending".into(),
                    JsonValue::Array(plan.pending.iter().map(|p| p.to_json()).collect()),
                );
                m.insert(
                    "drifted".into(),
                    JsonValue::Array(plan.drifted.iter().map(|d| d.to_json()).collect()),
                );
                m.insert(
                    "missing".into(),
                    JsonValue::Array(plan.missing.iter().map(|r| r.to_json()).collect()),
                );
                if !view.partial.is_empty() {
                    m.insert("partial".into(), partial_migrations_to_json(&view.partial));
                }
                for (key, value) in view.targets_json() {
                    m.insert(key.into(), value);
                }
                println!("{}", JsonValue::Object(m).to_canonical_string());
            } else {
                println!(
                    "Migration Plan (dir: {}): applied={}, pending={}, drifted={}, missing={}",
                    dir.display(),
                    plan.applied.len(),
                    plan.pending.len(),
                    plan.drifted.len(),
                    plan.missing.len()
                );
                if !plan.pending.is_empty() {
                    println!("Pending migrations:");
                    for p in &plan.pending {
                        let stmts =
                            trajectdb::storage::migrations::split_sql_statements_checked(&p.sql)
                                .map_err(|e| {
                                    DbError::QueryParse(format!(
                                        "migration '{}' parse failed: {e}",
                                        p.version
                                    ))
                                })?;
                        println!(
                            "  [PENDING] {} ({} statement(s), blake3:{}..)",
                            p.version,
                            stmts.len(),
                            short_checksum(&p.checksum, 12)
                        );
                    }
                }
                if !plan.drifted.is_empty() {
                    println!("DRIFTED migrations:");
                    for d in &plan.drifted {
                        println!(
                            "  [DRIFT]   {} expected={}.. actual={}..",
                            view.drift_target(&d.version),
                            short_checksum(&d.expected_checksum, 12),
                            short_checksum(&d.actual_checksum, 12)
                        );
                    }
                }
                if !plan.missing.is_empty() {
                    println!("MISSING applied migrations (file not found in --dir):");
                    for r in &plan.missing {
                        println!(
                            "  [MISSING] {} (blake3:{}..)",
                            r.version,
                            short_checksum(&r.checksum, 12)
                        );
                    }
                }
                if !view.partial.is_empty() {
                    println!("PARTIAL migrations (missing on some shards):");
                    for p in &view.partial {
                        println!(
                            "  [PARTIAL] {} missing on {}",
                            p.version,
                            p.missing_on.join(", ")
                        );
                    }
                }
            }
            view.ensure_cluster_consistent()?;
            if !plan.drifted.is_empty() || !plan.missing.is_empty() {
                let mut msg = format!(
                    "migration plan detected drift ({} drifted, {} missing)",
                    plan.drifted.len(),
                    plan.missing.len()
                );
                if !view.drifted_on.is_empty() {
                    let targets: Vec<String> = plan
                        .drifted
                        .iter()
                        .map(|d| view.drift_target(&d.version))
                        .collect();
                    msg.push_str(&format!(": {}", targets.join("; ")));
                }
                return Err(DbError::Corruption(msg));
            }
            Ok(())
        }
        "status" => {
            let view = load_migration_view(&dir, &url_opt, &data_dir, &http)?;
            let plan = &view.plan;
            if as_json {
                let mut m = BTreeMap::new();
                m.insert("applied_count".into(), JsonValue::Int(plan.applied.len() as i64));
                m.insert("pending_count".into(), JsonValue::Int(plan.pending.len() as i64));
                m.insert("drifted_count".into(), JsonValue::Int(plan.drifted.len() as i64));
                m.insert("missing_count".into(), JsonValue::Int(plan.missing.len() as i64));
                m.insert(
                    "applied".into(),
                    JsonValue::Array(plan.applied.iter().map(|r| r.to_json()).collect()),
                );
                m.insert(
                    "pending".into(),
                    JsonValue::Array(plan.pending.iter().map(|p| p.to_json()).collect()),
                );
                m.insert(
                    "drifted".into(),
                    JsonValue::Array(plan.drifted.iter().map(|d| d.to_json()).collect()),
                );
                m.insert(
                    "missing".into(),
                    JsonValue::Array(plan.missing.iter().map(|r| r.to_json()).collect()),
                );
                if !view.partial.is_empty() {
                    m.insert("partial".into(), partial_migrations_to_json(&view.partial));
                }
                for (key, value) in view.targets_json() {
                    m.insert(key.into(), value);
                }
                println!("{}", JsonValue::Object(m).to_canonical_string());
            } else {
                let drifted_set: HashSet<&str> =
                    plan.drifted.iter().map(|d| d.version.as_str()).collect();
                let missing_set: HashSet<&str> =
                    plan.missing.iter().map(|r| r.version.as_str()).collect();
                let partial_map: BTreeMap<&str, &PartialMigration> = view
                    .partial
                    .iter()
                    .map(|p| (p.version.as_str(), p))
                    .collect();
                let mut rows = Vec::new();
                for r in &plan.applied {
                    let st = if drifted_set.contains(r.version.as_str()) {
                        match view.drifted_on.get(&r.version) {
                            Some(labels) => format!("DRIFTED (on {})", labels.join(", ")),
                            None => "DRIFTED".to_string(),
                        }
                    } else if missing_set.contains(r.version.as_str()) {
                        "MISSING".to_string()
                    } else if let Some(p) = partial_map.get(r.version.as_str()) {
                        format!("PARTIAL (missing on {})", p.missing_on.join(", "))
                    } else {
                        "APPLIED".to_string()
                    };
                    rows.push(vec![
                        JsonValue::String(r.version.clone()),
                        JsonValue::String(st),
                        JsonValue::Int(r.statements_count as i64),
                        JsonValue::Int(r.execution_ms as i64),
                        JsonValue::String(short_checksum(&r.checksum, 12)),
                    ]);
                }
                for p in &plan.pending {
                    let stmts =
                        trajectdb::storage::migrations::split_sql_statements_checked(&p.sql)
                            .map_err(|e| {
                                DbError::QueryParse(format!(
                                    "migration '{}' parse failed: {e}",
                                    p.version
                                ))
                            })?;
                    rows.push(vec![
                        JsonValue::String(p.version.clone()),
                        JsonValue::String("PENDING".to_string()),
                        JsonValue::Int(stmts.len() as i64),
                        JsonValue::Int(0),
                        JsonValue::String(short_checksum(&p.checksum, 12)),
                    ]);
                }
                let cols = vec![
                    "version".to_string(),
                    "status".to_string(),
                    "statements".to_string(),
                    "execution_ms".to_string(),
                    "checksum".to_string(),
                ];
                print!("{}", render_ascii_table(&cols, &rows));
                // Table cells are truncated, so list every shard / replica in full as well.
                for p in &view.partial {
                    println!("{} missing on {}", p.version, p.missing_on.join(", "));
                }
                for (version, labels) in &view.drifted_on {
                    println!("{version} checksum drift on {}", labels.join(", "));
                }
                if let Some(ref issue) = view.cluster_issue {
                    eprintln!("WARNING: {issue}");
                }
            }
            Ok(())
        }
        "validate" => {
            let view = load_migration_view(&dir, &url_opt, &data_dir, &http)?;
            let plan = &view.plan;
            if !plan.drifted.is_empty() || !plan.missing.is_empty() {
                let mut parts = Vec::new();
                if !plan.drifted.is_empty() {
                    let msgs: Vec<String> = plan
                        .drifted
                        .iter()
                        .map(|d| {
                            format!(
                                "{}: expected {} != actual {}",
                                view.drift_target(&d.version),
                                short_checksum(&d.expected_checksum, 16),
                                short_checksum(&d.actual_checksum, 16)
                            )
                        })
                        .collect();
                    parts.push(format!("{} drifted: {}", plan.drifted.len(), msgs.join("; ")));
                }
                if !plan.missing.is_empty() {
                    let msgs: Vec<&str> =
                        plan.missing.iter().map(|r| r.version.as_str()).collect();
                    parts.push(format!("{} missing: {}", plan.missing.len(), msgs.join(", ")));
                }
                return Err(DbError::Corruption(format!(
                    "migration validation FAILED ({})",
                    parts.join("; ")
                )));
            }
            view.ensure_cluster_consistent()?;
            let verified = plan
                .applied
                .len()
                .saturating_sub(plan.drifted.len() + plan.missing.len());
            println!(
                "VALID: {verified} applied migration(s) verified cleanly (0 drifted, {} pending).",
                plan.pending.len()
            );
            Ok(())
        }
        "up" => {
            if let Some(ref url) = url_opt {
                let remote = fetch_remote_migrations(url, &http)?;
                // Only a coordinator reports per-shard / per-replica histories to verify against.
                let coordinator = !remote.sources.is_empty();
                let view = plan_against_remote(&dir, remote)?;
                let plan = &view.plan;
                if !plan.drifted.is_empty() {
                    return Err(DbError::Corruption(format!(
                        "refusing to apply migrations: {} applied file(s) drifted ({})",
                        plan.drifted.len(),
                        plan.drifted
                            .iter()
                            .map(|d| view.drift_target(&d.version))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )));
                }
                if !plan.missing.is_empty() {
                    return Err(DbError::Corruption(format!(
                        "refusing to apply migrations: {} applied migration file(s) missing ({})",
                        plan.missing.len(),
                        plan.missing
                            .iter()
                            .map(|r| r.version.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )));
                }
                if let Some(ref issue) = view.cluster_issue {
                    return Err(DbError::Corruption(issue.clone()));
                }
                let unrepairable: Vec<String> = view
                    .partial
                    .iter()
                    .filter(|p| !view.to_apply.iter().any(|m| m.version == p.version))
                    .map(|p| format!("{} (missing on {})", p.version, p.missing_on.join(", ")))
                    .collect();
                if !unrepairable.is_empty() {
                    return Err(DbError::Corruption(format!(
                        "refusing to apply migrations: cluster has partial migration(s) with no local .sql file: {}",
                        unrepairable.join("; ")
                    )));
                }
                if view.to_apply.is_empty() {
                    println!(
                        "Up to date: 0 pending migrations ({} already applied).",
                        plan.applied.len()
                    );
                    return Ok(());
                }
                for mig in &view.to_apply {
                    trajectdb::storage::migrations::split_sql_statements_checked(&mig.sql)
                        .map_err(|e| {
                            DbError::QueryParse(format!(
                                "migration '{}' parse failed: {e}",
                                mig.version
                            ))
                        })?;
                }
                let mut applied_count = 0usize;
                for mig in view.to_apply {
                    let mut body_map = BTreeMap::new();
                    body_map.insert("version".into(), JsonValue::String(mig.version.clone()));
                    body_map.insert("name".into(), JsonValue::String(mig.name.clone()));
                    body_map.insert("checksum".into(), JsonValue::String(mig.checksum.clone()));
                    body_map.insert("sql".into(), JsonValue::String(mig.sql.clone()));
                    let bytes = JsonValue::Object(body_map)
                        .to_canonical_string()
                        .into_bytes();
                    let (status, resp_body) = http.request(
                        url,
                        "/api/v1/admin/migrations/record",
                        "POST",
                        &bytes,
                    )?;
                    if !(200..300).contains(&status) {
                        return Err(DbError::Http(format!(
                            "migration '{}' failed with HTTP {status}: {resp_body}",
                            mig.version
                        )));
                    }
                    if coordinator {
                        verify_migration_delivery(url, &http, &mig.version, &mig.checksum)?;
                    }
                    applied_count += 1;
                    println!(
                        "  [APPLIED] {} (blake3:{}..)",
                        mig.version,
                        short_checksum(&mig.checksum, 12)
                    );
                }
                println!("Applied {applied_count} migration(s) cleanly against {url}.");
                Ok(())
            } else {
                let db = open_local_sql(&parsed, &data_dir)?;
                let applied_now = db.apply_migrations_dir(&dir, None)?;
                db.flush()?;
                if applied_now.is_empty() {
                    let total = db.migrations().list_applied()?.len();
                    println!("Up to date: 0 pending migrations ({total} already applied).");
                } else {
                    for r in &applied_now {
                        println!(
                            "  [APPLIED] {} ({} statement(s), {}ms)",
                            r.version, r.statements_count, r.execution_ms
                        );
                    }
                    println!(
                        "Applied {} migration(s) cleanly to {}.",
                        applied_now.len(),
                        data_dir.display()
                    );
                }
                Ok(())
            }
        }
        other => {
            print_migrate_help();
            Err(DbError::InvalidArgument(format!(
                "unknown migrate subcommand '{other}' (expected plan, up, status, or validate)"
            )))
        }
    }
}

fn cmd_backup(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--data-dir",
            "--data",
            "--url",
            "--out",
            "--api-key",
            "--api-key-file",
            "--ca-cert",
            "--client-cert",
            "--client-key",
            "--timeout-secs",
        ],
        &["--help", "-h"],
    )?;
    if parsed.bools.contains("--help") || parsed.bools.contains("-h") {
        println!(
            "USAGE:\n\
               trajectdb backup --data-dir <SRC> --out <LOCAL_DST>\n\
               trajectdb backup --url <URL> --out <NAME> --api-key-file <PATH>\n\
             \n\
             NOTES:\n\
               Offline (--data-dir): writes a BLAKE3-verified snapshot to local path <LOCAL_DST>.\n\
               Online  (--url):      writes on the SERVER under <data_dir>/backups/<NAME>\n\
                                     (or server --copy-allowed-dir / TRAJECTDB_COPY_ALLOWED_DIR).\n\
                                     Pass a plain backup name (e.g. --out snap-01) and an admin\n\
                                     --api-key / --api-key-file / TRAJECTDB_API_KEY (servers\n\
                                     started without authentication reject online backup with 401)."
        );
        return Ok(());
    }
    let out = parsed
        .val("--out")
        .ok_or_else(|| DbError::InvalidArgument("backup requires --out <dst-dir|name>".into()))?;
    let (url_opt, data_dir) = resolve_cli_target_url_or_dir(&parsed)?;
    if let Some(url) = url_opt {
        // Online `backup --url` writes inside the server's `<data_dir>/backups/<name>`
        // directory, NOT the client's current working directory. Reject empty or path-like `--out`
        // values (e.g. `./trajectdb_backup` or `/tmp/foo`) up front so users are never silently re-rooted.
        if out.trim().is_empty() || out.contains('/') || out.contains('\\') || out.starts_with('.')
        {
            return Err(DbError::InvalidArgument(format!(
                "online 'trajectdb backup --url' writes on the server under <data_dir>/backups/<name> (not your current working directory); pass a plain backup name such as '--out snap-01' instead of path '{out}', or run offline 'trajectdb backup --data-dir <SRC> --out {out}'"
            )));
        }
        let http = CliHttpOpts::from_parsed(&parsed, 300)?;
        let mut req = BTreeMap::new();
        req.insert("out".into(), JsonValue::String(out.clone()));
        let body_bytes = JsonValue::Object(req).to_canonical_string().into_bytes();
        let (status, resp) = http.request(&url, "/api/v1/admin/backup", "POST", &body_bytes)?;
        if !(200..300).contains(&status) {
            return Err(DbError::Http(format!(
                "remote backup failed with HTTP {status}: {resp}"
            )));
        }
        println!("Backup completed cleanly: {resp}");
        if let Ok(parsed_resp) = json::parse(&resp)
            && let Some(bdir) = parsed_resp.get("backup_dir").and_then(|v| v.as_str())
        {
            println!("backup_dir={bdir}");
            println!(
                "Note: backup written on the server at '{bdir}' (not in the current working directory). Verify with: trajectdb verify-backup --backup {bdir}"
            );
        }
        Ok(())
    } else {
        let db = TrajectDb::open_path(&data_dir)?;
        let rep = db.backup_to(&out)?;
        println!(
            "Backup completed cleanly: dir={} files={} bytes={}",
            rep.backup_dir, rep.files_copied, rep.total_bytes
        );
        Ok(())
    }
}

fn cmd_restore(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &["--backup", "--data-dir", "--data", "--discard-legacy"],
        &["--help", "-h"],
    )?;
    if parsed.bools.contains("--help") || parsed.bools.contains("-h") {
        println!(
            "USAGE:\n  trajectdb restore --backup <SRC> --data-dir <DST>\n  trajectdb restore --data-dir <DIR> --discard-legacy <LEGACY_DIR>"
        );
        return Ok(());
    }
    if let Some(legacy) = parsed.val("--discard-legacy") {
        // Remove one directory left next to <DIR> by an older release's restore. Nothing is
        // restored, so --backup is refused to keep the two operations apart.
        if parsed.val("--backup").is_some() {
            return Err(DbError::InvalidArgument(
                "--discard-legacy cannot be combined with --backup".into(),
            ));
        }
        let data_dir = resolve_cli_data_dir(&parsed).ok_or_else(|| {
            DbError::InvalidArgument(
                "--discard-legacy requires --data-dir <DIR>, the data directory the legacy directory sits next to".into(),
            )
        })?;
        let removed = trajectdb::storage::backup::discard_legacy_restore_sibling(
            &data_dir,
            std::path::Path::new(&legacy),
        )?;
        println!(
            "Removed legacy restore directory: {} ({}, {} bytes) next to data_dir={}",
            removed.path.display(),
            removed.kind,
            removed.bytes,
            data_dir.display()
        );
        return Ok(());
    }
    let backup = parsed
        .val("--backup")
        .ok_or_else(|| DbError::InvalidArgument("restore requires --backup <src-dir>".into()))?;
    let dst = resolve_cli_data_dir(&parsed).ok_or_else(|| {
        DbError::InvalidArgument("restore requires --data-dir <dst-dir>".into())
    })?;
    let rep = TrajectDb::restore_from_backup(&backup, &dst)?;
    println!(
        "Restore completed cleanly: backup={} -> data_dir={} (files={}, bytes={})",
        rep.backup_dir,
        dst.display(),
        rep.files_copied,
        rep.total_bytes
    );
    Ok(())
}

fn cmd_verify_backup(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(args, &["--backup"], &["--help", "-h"])?;
    if parsed.bools.contains("--help") || parsed.bools.contains("-h") {
        println!("USAGE:\n  trajectdb verify-backup --backup <DIR>");
        return Ok(());
    }
    let backup = parsed
        .val("--backup")
        .or_else(|| parsed.positionals.first().cloned())
        .ok_or_else(|| {
            DbError::InvalidArgument("verify-backup requires --backup <dir>".into())
        })?;
    let rep = TrajectDb::verify_backup(&backup)?;
    println!(
        "Backup VERIFIED (BLAKE3-256 OK): dir={} files={} bytes={}",
        rep.backup_dir, rep.files_copied, rep.total_bytes
    );
    Ok(())
}

fn cmd_doctor(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--url",
            "--data-dir",
            "--data",
            "--api-key",
            "--api-key-file",
            "--ca-cert",
            "--client-cert",
            "--client-key",
            "--timeout-secs",
        ],
        &["--json", "--help", "-h"],
    )?;
    if parsed.bools.contains("--help") || parsed.bools.contains("-h") {
        println!(
            "USAGE:\n\
               trajectdb doctor [--url <URL> | --data-dir <DIR>] [--api-key <KEY>] [--json]"
        );
        return Ok(());
    }
    let (url_opt, data_dir) = resolve_cli_target_url_or_dir(&parsed)?;
    let report: JsonValue = if let Some(url) = url_opt {
        let http = CliHttpOpts::from_parsed(&parsed, 60)?;
        let (status, body) = http.request(&url, "/api/v1/admin/doctor", "GET", &[])?;
        if !(200..300).contains(&status) {
            return Err(DbError::Http(format!(
                "GET /api/v1/admin/doctor failed with HTTP {status}: {body}"
            )));
        }
        json::parse(&body)?
    } else {
        let db = TrajectDb::open_path(&data_dir)?;
        db.doctor_report()
    };

    let healthy = report
        .get("healthy")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if parsed.bools.contains("--json") {
        println!("{}", report.to_canonical_string());
    } else {
        let ver = report
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let status = report
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let uptime = report
            .get("uptime_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let disk = report
            .get("disk_usage_bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let migs = report
            .get("migrations")
            .and_then(|m| m.get("applied_count"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let custom_tables = report
            .get("tables")
            .and_then(|t| t.get("custom_tables_count"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let total_parts = report
            .get("parts")
            .and_then(|p| p.get("total_parts_count"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let all_checks = report
            .get("checks")
            .and_then(|c| c.get("all_passed"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let spans_total = report
            .get("stats")
            .and_then(|s| s.get("total_spans"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        println!("=== TrajectDB Doctor Diagnostic Report ===");
        println!("Version:            {ver}");
        println!("Status:             {} (healthy={healthy})", status.to_uppercase());
        println!("Uptime:             {uptime}s");
        println!("Total spans:        {spans_total}");
        println!("Custom tables:      {custom_tables}");
        println!("Total parts:        {total_parts}");
        println!("Applied migrations: {migs}");
        println!("Integrity checks:   {}", if all_checks { "ALL PASSED" } else { "FAILED" });
        println!("Disk usage:         {disk} bytes");
        for line in doctor_legacy_restore_lines(&report) {
            println!("{line}");
        }
        println!("Report JSON:        {}", report.to_canonical_string());
    }
    if !healthy {
        return Err(DbError::Corruption(
            "doctor reported unhealthy storage integrity checks".into(),
        ));
    }
    Ok(())
}

/// The `doctor` text lines for legacy restore directories. A server from an earlier release
/// has no `legacy_restore_siblings` field, so its report gives no count rather than zero.
fn doctor_legacy_restore_lines(report: &JsonValue) -> Vec<String> {
    let Some(legacy) = report
        .get("legacy_restore_siblings")
        .and_then(|v| v.as_array())
    else {
        return vec!["Legacy restore dirs: not reported by this server".to_string()];
    };
    let mut lines = vec![format!("Legacy restore dirs: {}", legacy.len())];
    for sibling in legacy {
        let field = |k: &str| sibling.get(k).and_then(|v| v.as_str()).unwrap_or("");
        lines.push(format!(
            "  {} ({}, {} bytes). Kept until removed with: {}",
            field("path"),
            field("kind"),
            sibling.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0),
            field("discard_command")
        ));
    }
    lines
}

/// Write a single line to stdout without panicking on `EPIPE` / `BrokenPipe` (e.g. `| head`).
/// Returns `false` when the downstream reader closed the pipe so the caller can exit cleanly (rc 0).
fn writeln_stdout_pipe_safe(line: &str) -> Result<bool> {
    let mut out = io::stdout().lock();
    match out
        .write_all(line.as_bytes())
        .and_then(|_| out.write_all(b"\n"))
    {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(e) => Err(DbError::Io(e)),
    }
}

fn parse_verifying_key_arg(pk_arg: &str) -> Result<HybridPqVerifyingKey> {
    let trimmed = pk_arg.trim();
    let raw_json = if trimmed.starts_with('{') {
        trimmed.to_string()
    } else {
        fs::read_to_string(trimmed).map_err(|e| {
            DbError::InvalidArgument(format!("failed to read --public-key file '{trimmed}': {e}"))
        })?
    };
    let parsed = json::parse(raw_json.trim()).map_err(|e| {
        DbError::InvalidArgument(format!("invalid --public-key JSON: {e}"))
    })?;
    let key_val = parsed
        .get("public_key")
        .or_else(|| parsed.get("attestation_public_key"))
        .unwrap_or(&parsed);
    HybridPqVerifyingKey::from_json_value(key_val).map_err(|e| {
        DbError::InvalidArgument(format!(
            "invalid --public-key (expected JSON from GET /api/v1/security/attestation-key or SHOW ATTESTATION PUBLIC KEY): {e}"
        ))
    })
}

use trajectdb::security::compliance::{
    canonical_compliance_envelope_fields, COMPLIANCE_SIGNATURE_SCHEME,
};

/// Validates every unsigned top-level field of a `/api/v1/security/compliance-report` envelope
/// against the cryptographically verified [`ComplianceEvidenceBundle`] and returns the canonical
/// verified report JSON object. Rejects any mismatched or unexpected top-level field fail-closed.
fn validate_compliance_envelope(
    envelope: &JsonValue,
    bundle: &ComplianceEvidenceBundle,
) -> Result<JsonValue> {
    trajectdb::security::compliance::validate_compliance_envelope_fields(envelope, bundle)
        .map_err(|e| DbError::Corruption(e.to_string()))
}

fn cmd_audit_upgrade(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &["--legacy", "--output", "--expected-count", "--expected-head"],
        &["--help", "-h"],
    )?;
    if parsed.bools.contains("--help") || parsed.bools.contains("-h") {
        return writeln_stdout_pipe_safe(
            "USAGE: trajectdb audit-upgrade --legacy FILE --output FILE --expected-count N --expected-head HASH\nStop writers first. Use an independent trusted count and head. Choose a new sibling ledger with a distinct file stem. Keep the original archive in place.",
        )
        .map(|_| ());
    }
    if !parsed.positionals.is_empty() || parsed.multi_values.values().any(|v| v.len() > 1) {
        return Err(DbError::InvalidArgument(
            "audit-upgrade accepts each named argument once".into(),
        ));
    }
    let required = |name| {
        parsed
            .val(name)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DbError::InvalidArgument(format!("audit-upgrade requires {name}")))
    };
    let count = required("--expected-count")?
        .parse::<u64>()
        .map_err(|_| DbError::InvalidArgument("invalid --expected-count".into()))?;
    trajectdb::security::AuditLogger::upgrade_legacy(
        Path::new(&required("--legacy")?),
        Path::new(&required("--output")?),
        count,
        &required("--expected-head")?,
    )?;
    writeln_stdout_pipe_safe(
        "Verified v1 archive and initialized new ledger. Keep the original file in place. Start the writer with --audit-log-path set to the new file.",
    )
    .map(|_| ())
}

fn cmd_verify_compliance(args: &[String]) -> Result<()> {
    const MAX_OFFLINE_BUNDLE_BYTES: usize = 16 * 1024 * 1024;
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--bundle",
            "--url",
            "--api-key",
            "--api-key-file",
            "--public-key",
            "--ca-cert",
            "--client-cert",
            "--client-key",
            "--timeout-secs",
        ],
        &["--json", "--fetch-attestation-key", "--help", "-h"],
    )?;
    if parsed.bools.contains("--help") || parsed.bools.contains("-h") {
        let _ = writeln_stdout_pipe_safe(
            "USAGE:\n\
               Offline (zero-secret, no running server):\n\
                 trajectdb verify-compliance --bundle <FILE|-> --public-key <FILE_OR_JSON> [--json]\n\n\
               Stored bundle plus a ledger check on the node (POST /api/v1/security/compliance-report/verify):\n\
                 trajectdb verify-compliance --bundle <FILE|-> --public-key <FILE_OR_JSON> --url <http://...>\n\
                                             [--api-key <KEY>] [--api-key-file <PATH>] [--ca-cert <PEM>]\n\
                                             [--client-cert <PEM> --client-key <PEM>] [--timeout-secs N] [--json]\n\n\
               Online (fetches GET /api/v1/security/compliance-report):\n\
                 trajectdb verify-compliance --url <http://...> [--api-key <KEY>] [--api-key-file <PATH>]\n\
                                             [--public-key <FILE_OR_JSON>] [--fetch-attestation-key]\n\
                                             [--ca-cert <PEM>] [--client-cert <PEM> --client-key <PEM>]\n\
                                             [--timeout-secs N] [--json]\n\n\
             NOTES:\n\
               --bundle      Accepts either a raw ComplianceEvidenceBundle JSON file (SQL VERIFY COMPLIANCE)\n\
                             or a saved GET /api/v1/security/compliance-report JSON envelope.\n\
                             Alone it checks only the signed bundle and never reads the audit ledger.\n\
               --url         With --bundle (explicit flag only, not TRAJECTDB_URL): after the offline\n\
                             checks, ask that node whether the bundle's audit tip is still entry\n\
                             audit_entries_count of its verified ledger (superuser key). The answer is\n\
                             the node's own unsigned statement; send it to the node that issued the bundle.\n\
                             With --json the answer is added as 'ledger_check'. That output is a report,\n\
                             not --bundle input: it is rejected as an unexpected unsigned field. Keep the\n\
                             original bundle or envelope to verify again.\n\
               --public-key  Path or inline JSON from GET /api/v1/security/attestation-key or\n\
                             SHOW ATTESTATION PUBLIC KEY (version, ed25519_pk, mldsa65_pk, key_id).",
        )?;
        return Ok(());
    }

    let bundle_opt = parsed.val("--bundle");
    let public_key_opt = parsed.val("--public-key");
    let force_fetch = parsed.bools.contains("--fetch-attestation-key");
    // `--bundle` with an explicit `--url` flag (never TRAJECTDB_URL) also asks that node whether
    // the bundle's audit tip is still in its verified ledger (`TRA-72`).
    let ledger_url = if bundle_opt.is_some() {
        parsed.val("--url")
    } else {
        None
    };

    let (raw_envelope_opt, bundle, vk, is_offline) = if let Some(bundle_arg) = bundle_opt {
        if force_fetch && parsed.val_or_env("--url", "TRAJECTDB_URL").is_none() {
            return Err(DbError::InvalidArgument(
                "--fetch-attestation-key cannot be used with --bundle without --url; supply --public-key <FILE_OR_JSON> for offline verification".into(),
            ));
        }
        let pk_arg = public_key_opt.as_deref().ok_or_else(|| {
            DbError::InvalidArgument(
                "offline verify-compliance --bundle requires --public-key <FILE_OR_JSON> (JSON from GET /api/v1/security/attestation-key or SHOW ATTESTATION PUBLIC KEY)".into(),
            )
        })?;
        let vk = parse_verifying_key_arg(pk_arg)?;

        let raw_bundle = if bundle_arg == "-" {
            let mut buf = Vec::new();
            io::stdin()
                .take((MAX_OFFLINE_BUNDLE_BYTES + 1) as u64)
                .read_to_end(&mut buf)?;
            if buf.len() > MAX_OFFLINE_BUNDLE_BYTES {
                return Err(DbError::InvalidArgument(
                    "compliance bundle exceeds 16 MiB safety limit".into(),
                ));
            }
            String::from_utf8(buf).map_err(|_| {
                DbError::InvalidArgument("compliance bundle from stdin is not valid UTF-8".into())
            })?
        } else {
            let meta = fs::metadata(&bundle_arg).map_err(|e| {
                DbError::InvalidArgument(format!(
                    "failed to read --bundle file '{bundle_arg}': {e}"
                ))
            })?;
            if meta.len() > MAX_OFFLINE_BUNDLE_BYTES as u64 {
                return Err(DbError::InvalidArgument(format!(
                    "--bundle file '{bundle_arg}' exceeds 16 MiB safety limit"
                )));
            }
            fs::read_to_string(&bundle_arg).map_err(|e| {
                DbError::InvalidArgument(format!(
                    "failed to read --bundle file '{bundle_arg}': {e}"
                ))
            })?
        };
        let doc = json::parse(raw_bundle.trim()).map_err(|e| {
            DbError::Corruption(format!(
                "compliance verification failed: invalid bundle JSON: {e}"
            ))
        })?;
        let (env_opt, bundle_val) = if let Some(inner) = doc.get("bundle") {
            (Some(doc.clone()), inner.clone())
        } else {
            (None, doc)
        };
        let bundle = ComplianceEvidenceBundle::from_json_value(&bundle_val).map_err(|e| {
            DbError::Corruption(format!(
                "compliance verification failed: invalid ComplianceEvidenceBundle: {e}"
            ))
        })?;
        (env_opt, bundle, vk, true)
    } else {
        let url = parsed
            .val_or_env("--url", "TRAJECTDB_URL")
            .ok_or_else(|| {
                DbError::InvalidArgument(
                    "verify-compliance requires --bundle <FILE> --public-key <FILE_OR_JSON> (offline) or --url <http://host:port> (online)".into(),
                )
            })?;
        let http = CliHttpOpts::from_parsed(&parsed, 30)?;
        let trimmed_url = url.trim_end_matches('/');
        let base_url = trimmed_url
            .strip_suffix("/api/v1/security/compliance-report")
            .unwrap_or(trimmed_url);
        let (status, body) = if trimmed_url.ends_with("/api/v1/security/compliance-report") {
            cli_http_request(
                trimmed_url,
                "GET",
                &[],
                http.ca_cert.clone(),
                http.client_cert.clone(),
                http.client_key.clone(),
                http.api_key.clone(),
                http.timeout_secs,
            )?
        } else {
            http.request(base_url, "/api/v1/security/compliance-report", "GET", &[])?
        };
        if !(200..300).contains(&status) {
            return Err(DbError::Http(format!(
                "GET /api/v1/security/compliance-report failed with HTTP {status}: {body}"
            )));
        }
        let report = json::parse(&body)?;

        // Fail-closed cryptographic verification of the signed Hybrid PQ ComplianceEvidenceBundle (`[RT5-P0-5]`)!
        // Never trust a bare unsigned `{"all_passed": true}` JSON response.
        let bundle_val = report.get("bundle").ok_or_else(|| {
            DbError::Corruption(
                "compliance verification failed: response missing signed 'bundle' object".into(),
            )
        })?;
        let bundle = ComplianceEvidenceBundle::from_json_value(bundle_val).map_err(|e| {
            DbError::Corruption(format!(
                "compliance verification failed: invalid ComplianceEvidenceBundle: {e}"
            ))
        })?;

        let vk = if let Some(ref pk_arg) = public_key_opt
            && !force_fetch
        {
            parse_verifying_key_arg(pk_arg)?
        } else {
            if !force_fetch {
                eprintln!(
                    "[trajectdb] WARNING: --public-key not supplied; fetching attestation verifying key from {base_url}/api/v1/security/attestation-key (TOFU). Pin --public-key <file_or_json> for zero-trust offline verification."
                );
            }
            let (ak_status, ak_body) =
                http.request(base_url, "/api/v1/security/attestation-key", "GET", &[])?;
            if !(200..300).contains(&ak_status) {
                return Err(DbError::Http(format!(
                    "GET /api/v1/security/attestation-key failed with HTTP {ak_status}: {ak_body}"
                )));
            }
            HybridPqVerifyingKey::from_json(&ak_body).map_err(|e| {
                DbError::Corruption(format!(
                    "compliance verification failed: invalid attestation verifying key JSON: {e}"
                ))
            })?
        };
        (Some(report), bundle, vk, false)
    };

    if !bundle.crypto_self_test.verify_integrity() {
        return Err(DbError::Corruption(
            "compliance verification failed: crypto_self_test integrity check failed".into(),
        ));
    }
    let computed_digest = hex_encode(&bundle.compute_canonical_digest());
    if computed_digest != bundle.bundle_digest {
        return Err(DbError::Corruption(format!(
            "compliance verification failed: canonical bundle_digest mismatch (computed={computed_digest}, claimed={})",
            bundle.bundle_digest
        )));
    }

    verify_compliance_bundle_strict(&bundle, &vk).map_err(|e| {
        DbError::Corruption(format!(
            "compliance verification failed: Hybrid PQ ML-DSA-65+Ed25519 signature verification failed: {e}"
        ))
    })?;

    let mut report = if let Some(raw_env) = raw_envelope_opt {
        validate_compliance_envelope(&raw_env, &bundle)?
    } else {
        let mut fields = canonical_compliance_envelope_fields(&bundle);
        fields.insert("bundle".into(), bundle.to_json_value());
        JsonValue::Object(fields)
    };

    let all_passed = bundle.crypto_self_test.all_passed;
    if !all_passed {
        return Err(DbError::Corruption(
            "compliance verification failed: all_passed != true".into(),
        ));
    }

    let mut ledger_base_url: Option<String> = None;
    if let Some(url) = ledger_url.as_deref() {
        let (base_url, ledger_check) =
            cli_check_compliance_bundle_in_ledger(&parsed, url, &bundle)?;
        if let JsonValue::Object(ref mut m) = report {
            m.insert("ledger_check".into(), ledger_check);
        }
        ledger_base_url = Some(base_url);
    }

    if parsed.bools.contains("--json") {
        let _ = writeln_stdout_pipe_safe(&report.to_canonical_string())?;
    } else {
        let passed_count = bundle.crypto_self_test.passed_count;
        let primitives_tested = bundle.crypto_self_test.total_count;
        let elapsed_us = bundle.crypto_self_test.total_elapsed_us;
        let scheme = COMPLIANCE_SIGNATURE_SCHEME;
        let digest = &bundle.crypto_self_test.report_digest;
        let bundle_id = &bundle.bundle_id;
        let signer_key_id = &bundle.signer_key_id;
        let controls_count = bundle.controls.len();
        let tde = bundle.security_posture.tde_enabled;
        let pq_tls = bundle.security_posture.pq_tls_enabled;
        let rls = bundle.security_posture.rls_enabled;
        let mode_label = if is_offline { "offline (--bundle)" } else { "online (--url)" };
        let mut lines = vec![
            "=== TrajectDB Compliance & Crypto POST Verification ===".to_string(),
            format!("Mode:               {mode_label}"),
            format!("Status:             PASS (all_passed={all_passed})"),
            format!("Signature Verified: PASS ({scheme}, offline ML-DSA-65+Ed25519 verified)"),
            format!("Crypto POST KATs:   {passed_count}/{primitives_tested} passed in {elapsed_us} us"),
            format!("Signature Scheme:   {scheme}"),
            format!("Signer Key ID:      {signer_key_id}"),
            format!("Bundle ID:          {bundle_id}"),
            format!("Report Digest:      {digest}"),
            format!(
                "Security Posture:   tde_enabled={tde}, pq_tls_enabled={pq_tls}, rls_enabled={rls}, controls={controls_count}"
            ),
        ];
        if let Some(base_url) = ledger_base_url.as_deref() {
            lines.push(format!("Ledger Check:       PASS ({base_url})"));
        }
        lines.push(format!("Report JSON:        {}", report.to_canonical_string()));
        for line in &lines {
            if !writeln_stdout_pipe_safe(line)? {
                break;
            }
        }
    }
    Ok(())
}

/// Ask the node at `url` to re-check a stored, already offline-verified bundle against its own
/// audit ledger (`POST /api/v1/security/compliance-report/verify`, `TRA-72`). Returns the base URL
/// and the server's answer. A signature the node rejects and a missing audit tip are reported
/// as separate errors.
fn cli_check_compliance_bundle_in_ledger(
    parsed: &ParsedArgs,
    url: &str,
    bundle: &ComplianceEvidenceBundle,
) -> Result<(String, JsonValue)> {
    let http = CliHttpOpts::from_parsed(parsed, 30)?;
    let trimmed_url = url.trim_end_matches('/');
    let base_url = trimmed_url
        .strip_suffix("/api/v1/security/compliance-report")
        .unwrap_or(trimmed_url);
    let payload = bundle.to_json_value().to_canonical_string();
    let (status, body) = http.request(
        base_url,
        "/api/v1/security/compliance-report/verify",
        "POST",
        payload.as_bytes(),
    )?;
    if !(200..300).contains(&status) {
        return Err(DbError::Http(format!(
            "POST /api/v1/security/compliance-report/verify failed with HTTP {status}: {body}"
        )));
    }
    let answer = json::parse(&body)?;
    if answer.get("signature_valid").and_then(JsonValue::as_bool) != Some(true) {
        return Err(DbError::Corruption(
            "compliance verification failed: the server did not accept the bundle signature (different attestation key?)".into(),
        ));
    }
    if answer.get("audit_chain_valid").and_then(JsonValue::as_bool) != Some(true) {
        let n = bundle.security_posture.audit_entries_count;
        return Err(DbError::Corruption(format!(
            "compliance verification failed: bundle audit tip (count {n}) is not entry {n} of the server's verified audit chain"
        )));
    }
    Ok((base_url.to_string(), answer))
}

fn cmd_query(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--url",
            "--lake-local-root",
            "--lake-mount",
            "--data-dir",
            "--data",
            "--api-key",
            "--api-key-file",
            "--format",
            "-f",
            "--file",
            "--ca-cert",
            "--client-cert",
            "--client-key",
            "--timeout-secs",
        ],
        &["--help", "-h", "--sql-stdin"],
    )?;
    if parsed.bools.contains("--help") || parsed.bools.contains("-h") {
        println!(
            "USAGE:\n\
               trajectdb query [--url <URL> | --data-dir <DIR>] [--api-key <KEY>]\n\
                               [--lake-local-root DIR] [--lake-mount BUCKET[=URI]] (local only)\n\
                               [--format table|json|tsv|csv] [<SQL> | -f <file.sql> | --sql-stdin | -]"
        );
        return Ok(());
    }
    let format = parsed.val("--format").unwrap_or_else(|| "table".into());
    let file_opt = parsed.val("-f").or_else(|| parsed.val("--file"));
    let read_stdin = parsed.bools.contains("--sql-stdin")
        || file_opt.as_deref() == Some("-")
        || (file_opt.is_none()
            && parsed.positionals.len() == 1
            && parsed.positionals[0] == "-");
    let statements: Vec<String> = if read_stdin {
        let mut content = String::new();
        io::stdin().read_to_string(&mut content)?;
        let clean = content.strip_prefix('\u{FEFF}').unwrap_or(&content);
        let stmts = trajectdb::storage::migrations::split_sql_statements(clean);
        if stmts.is_empty() {
            return Err(DbError::InvalidArgument(
                "stdin SQL input contains no executable statements".into(),
            ));
        }
        stmts
    } else if let Some(fpath) = file_opt {
        let content = fs::read_to_string(&fpath)?;
        let clean = content.strip_prefix('\u{FEFF}').unwrap_or(&content);
        let stmts = trajectdb::storage::migrations::split_sql_statements(clean);
        if stmts.is_empty() {
            return Err(DbError::InvalidArgument(format!(
                "SQL file '{fpath}' contains no executable statements"
            )));
        }
        stmts
    } else if !parsed.positionals.is_empty() {
        let raw_sql = if parsed.positionals.len() == 1 {
            parsed.positionals[0].clone()
        } else {
            parsed.positionals.join(" ")
        };
        let clean = raw_sql.strip_prefix('\u{FEFF}').unwrap_or(&raw_sql);
        let stmts = trajectdb::storage::migrations::split_sql_statements(clean);
        if stmts.is_empty() {
            vec![clean.to_string()]
        } else {
            stmts
        }
    } else {
        return Err(DbError::InvalidArgument(
            "query requires a SQL statement argument, -f <file.sql>, or --sql-stdin".into(),
        ));
    };

    let (url_opt, data_dir) = resolve_cli_target_url_or_dir(&parsed)?;
    if let Some(url) = url_opt {
        let http = CliHttpOpts::from_parsed(&parsed, 60)?;
        for stmt in &statements {
            let res = execute_remote_sql(&url, &http, stmt)?;
            print!("{}", render_formatted_result(&res, &format)?);
        }
        Ok(())
    } else {
        let db = open_local_sql(&parsed, &data_dir)?;
        for stmt in &statements {
            let qres = db.query(stmt)?;
            let res = CliTableResult {
                columns: qres.columns,
                rows: qres.rows,
                text_output: qres.text_output,
            };
            print!("{}", render_formatted_result(&res, &format)?);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IngestPayloadKind {
    OtlpJson,
    Jsonl,
}

/// Returns `true` when `map` strictly matches the OTel `ExportTraceServiceRequest` envelope
/// structure:
/// - Contains `resourceSpans` or `resource_spans`.
/// - All top-level keys are a subset of the OTLP envelope keys
///   (`resourceSpans`, `resource_spans`, `schemaUrl`, `schema_url`) so JSONL spans carrying
///   any span field or alias (e.g. `kind`, `start_time`, `output_text`, `name`, `trace_id`)
///   alongside a `resourceSpans` key always route to JSONL.
/// - `resourceSpans` is an array where either:
///   - it is empty (`[]`), representing a valid empty OTLP export, OR
///   - every item is an object whose keys are a subset of the OTLP `ResourceSpans` keys
///     (`resource`, `scopeSpans`, `scope_spans`, `schemaUrl`, `schema_url`) — whether or not
///     `scopeSpans` is present (an empty ResourceSpans entry yields 0 OTLP spans, never a
///     junk JSONL row).
///
/// Malformed OTLP-only envelopes (non-array `resourceSpans` or array containing non-object
/// entries when all top-level keys are OTLP envelope keys) return `Err` loudly.
fn is_otlp_envelope_map(map: &std::collections::BTreeMap<String, JsonValue>) -> Result<bool> {
    let Some(rs) = map
        .get("resourceSpans")
        .or_else(|| map.get("resource_spans"))
    else {
        return Ok(false);
    };
    const OTLP_ENVELOPE_KEYS: &[&str] =
        &["resourceSpans", "resource_spans", "schemaUrl", "schema_url"];
    const OTLP_RESOURCE_SPANS_KEYS: &[&str] = &[
        "resource",
        "scopeSpans",
        "scope_spans",
        "schemaUrl",
        "schema_url",
    ];
    if !map
        .keys()
        .all(|k| OTLP_ENVELOPE_KEYS.contains(&k.as_str()))
    {
        return Ok(false);
    }
    let JsonValue::Array(items) = rs else {
        return Err(DbError::InvalidArgument(
            "OTLP JSON 'resourceSpans' must be an array".into(),
        ));
    };
    if items.is_empty() {
        return Ok(true);
    }
    let mut all_otlp_resource_spans = true;
    for item in items {
        let JsonValue::Object(item_map) = item else {
            return Err(DbError::InvalidArgument(
                "OTLP JSON 'resourceSpans' entries must be objects".into(),
            ));
        };
        if !item_map
            .keys()
            .all(|k| OTLP_RESOURCE_SPANS_KEYS.contains(&k.as_str()))
        {
            all_otlp_resource_spans = false;
        }
    }
    Ok(all_otlp_resource_spans)
}

/// Strictly classify an ingest payload by parsed JSON structure (never raw substring matching).
/// Only a single JSON document whose top-level object is an OTLP `ExportTraceServiceRequest`
/// envelope is classified as `OtlpJson`.
fn classify_ingest_payload(trimmed: &str) -> Result<IngestPayloadKind> {
    if let Ok(JsonValue::Object(map)) = json::parse(trimmed)
        && is_otlp_envelope_map(&map)?
    {
        return Ok(IngestPayloadKind::OtlpJson);
    }
    Ok(IngestPayloadKind::Jsonl)
}

fn cmd_ingest(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(args, &["--data", "--file"], &[])?;
    let dir = parsed
        .val_or_env("--data", "TRAJECTDB_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./trajectdb_data"));
    let file = parsed
        .val("--file")
        .ok_or_else(|| DbError::InvalidArgument("missing --file <path>".into()))?;
    let content = fs::read_to_string(&file)?;
    let mut cfg = DbConfig::new(dir);
    cfg.wal_sync_mode = trajectdb::storage::wal::SyncMode::Always;
    let db = TrajectDb::open(cfg)?;
    let trimmed = content.trim();
    if !trimmed.is_empty() && classify_ingest_payload(trimmed)? == IngestPayloadKind::OtlpJson {
        let count = db.ingest_otlp_json(trimmed)?;
        db.flush()?;
        println!("Ingested {count} OTLP span(s) from {file}.");
        return Ok(());
    }
    let mut spans = Vec::new();
    let mut otlp_count = 0usize;
    for line in content.lines() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        let v = json::parse(l)?;
        if let JsonValue::Object(ref map) = v
            && is_otlp_envelope_map(map)?
        {
            otlp_count += db.ingest_otlp_json(l)?;
            continue;
        }
        spans.push(Span::from_json(&v)?);
    }
    let n = spans.len();
    if n > 0 {
        db.ingest_spans(spans)?;
    }
    db.flush()?;
    if otlp_count > 0 && n == 0 {
        println!("Ingested {otlp_count} OTLP span(s) from {file}.");
    } else if otlp_count > 0 {
        println!("Ingested {n} JSONL span(s) and {otlp_count} OTLP span(s) from {file}.");
    } else {
        println!("Ingested {n} JSONL span(s) from {file}.");
    }
    Ok(())
}

fn print_bulk_convert_usage() {
    println!(
        "TrajectDB v{} — High-Throughput Multi-Shard Bulk Converter (`bulk-convert`)\n\n\
         USAGE:\n\
           trajectdb bulk-convert [OPTIONS]\n\n\
         INPUTS:\n\
           --input-dir DIR                      Auto-discover spans*.jsonl[.zst] and companion exports in DIR\n\
           --spans FILE[,FILE...]               Span JSONEachRow .jsonl / .jsonl.zst file(s) (repeatable)\n\
           --spans-file FILE                    Alias for --spans (repeatable)\n\
           --companion TABLE=FILE               Companion table export (repeatable; e.g. traces=traces.jsonl.zst)\n\
           --traces FILE                        Shortcut for --companion traces=FILE\n\
           --trace-sessions FILE                Shortcut for --companion trace_sessions=FILE\n\
           --end-users FILE                     Shortcut for --companion end_users=FILE\n\
           --tracer-eval-logger FILE            Shortcut for --companion tracer_eval_logger=FILE\n\
           --model-hub-cell FILE                Shortcut for --companion model_hub_cell=FILE\n\
           --usage-apicalllog FILE              Shortcut for --companion usage_apicalllog=FILE\n\
           --trajectory-items FILE              Shortcut for --companion trajectory_items=FILE\n\
           --scores FILE                        Shortcut for --companion scores=FILE (native Eval LSM)\n\n\
         SHARDING, CUTOFF & OUTPUTS:\n\
           --shards N                           Number of output shards shard_0..shard_{{N-1}} (default: 4)\n\
           --num-shards N                       Alias for --shards\n\
           --cutoff-ts ISO8601|UNIX_NS          Strictly exclude records after T0 & write cutoff_manifest.json\n\
           --out-dir DIR                        Local shard output root (<DIR>/shard_0..shard_{{N-1}})\n\
           --gcs-out gs://bucket/prefix         Publish shards + CAS manifests directly to GCS (or --object-store)\n\
           --object-store URI                   Publish shards to gs://, s3://, or file:// object store\n\
           --object-store-prefix PREFIX         Override object store prefix (default: URI prefix or 'trajectdb')\n\
           --gcs-endpoint URL                   Optional custom GCS API endpoint override\n\
           --gcs-ca-cert PEM                    Optional custom root CA PEM for GCS HTTPS\n\
           --gcs-access-token TOKEN             Optional explicit GCS OAuth2 Bearer token\n\
           --gcs-use-gcloud-auth                Allow local-dev gcloud auth print-access-token fallback\n\
           --scratch-dir DIR                    Scratch dir when publishing to GCS/S3 without --out-dir\n\n\
         TUNING & REPORT:\n\
           --workers N                          Parallel JSON parser workers (default: CPU count)\n\
           --segment-rows N                     Rows per flushed .tseg segment (default: 32768)\n\
           --segment-bytes N                    Raw bytes per flushed .tseg segment (default: 134217728)\n\
           --compression-profile PROFILE        fast | balanced (default) | max_ratio\n\
           --kms-key-file PATH                  Optional AEAD encryption key file\n\
           --kms-key-env VAR                    Optional AEAD encryption key env var\n\
           --report-out FILE                    Also write structured JSON summary report to FILE\n\
           --publish-only                       Publish already-converted --out-dir/shard_0..{{N-1}} to GCS/S3 without re-converting\n\
           --no-embeddings                      Skip auto semantic sketch embeddings during bulk ingest\n\
           --no-verify                          Skip post-convert verify_integrity() check\n",
        env!("CARGO_PKG_VERSION")
    );
}

fn cmd_bulk_convert(args: &[String]) -> Result<()> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_bulk_convert_usage();
        return Ok(());
    }

    // Extract repeatable multi-value flags (`--spans`, `--spans-file`, `--companion`) before
    // handing the remaining flags to the strict single-value `ParsedArgs` parser.
    let mut raw_spans_args: Vec<String> = Vec::new();
    let mut raw_companion_args: Vec<String> = Vec::new();
    let mut remaining: Vec<String> = Vec::with_capacity(args.len());
    let mut i = 0usize;
    while i < args.len() {
        let tok = &args[i];
        if let Some(v) = tok
            .strip_prefix("--spans=")
            .or_else(|| tok.strip_prefix("--spans-file="))
        {
            raw_spans_args.push(v.to_string());
            i += 1;
            continue;
        }
        if tok == "--spans" || tok == "--spans-file" {
            if i + 1 >= args.len() {
                return Err(DbError::InvalidArgument(format!(
                    "flag {tok} requires a value"
                )));
            }
            raw_spans_args.push(args[i + 1].clone());
            i += 2;
            continue;
        }
        if let Some(v) = tok.strip_prefix("--companion=") {
            raw_companion_args.push(v.to_string());
            i += 1;
            continue;
        }
        if tok == "--companion" {
            if i + 1 >= args.len() {
                return Err(DbError::InvalidArgument(
                    "flag --companion requires TABLE=PATH".into(),
                ));
            }
            raw_companion_args.push(args[i + 1].clone());
            i += 2;
            continue;
        }
        remaining.push(tok.clone());
        i += 1;
    }

    let parsed = ParsedArgs::parse(
        &remaining,
        &[
            "--input-dir",
            "--traces",
            "--trace-sessions",
            "--end-users",
            "--tracer-eval-logger",
            "--model-hub-cell",
            "--usage-apicalllog",
            "--trajectory-items",
            "--scores",
            "--shards",
            "--num-shards",
            "--cutoff-ts",
            "--out-dir",
            "--scratch-dir",
            "--gcs-out",
            "--object-store",
            "--object-store-dir",
            "--object-store-prefix",
            "--gcs-endpoint",
            "--gcs-ca-cert",
            "--gcs-access-token",
            "--s3-endpoint",
            "--s3-bucket",
            "--s3-region",
            "--s3-access-key-env",
            "--s3-secret-key-env",
            "--s3-session-token-env",
            "--s3-creds-file",
            "--s3-ca-cert",
            "--workers",
            "--segment-rows",
            "--segment-bytes",
            "--compression-profile",
            "--kms-key-file",
            "--kms-key-env",
            "--report-out",
        ],
        &[
            "--gcs-use-gcloud-auth",
            "--publish-only",
            "--no-embeddings",
            "--no-verify",
        ],
    )?;
    if !parsed.positionals.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "unexpected positional arguments to 'bulk-convert': {:?}",
            parsed.positionals
        )));
    }

    let mut cfg = BulkConvertConfig::default();

    if let Some(in_dir) = parsed.val("--input-dir") {
        let (disc_spans, disc_comp) = discover_export_files(Path::new(&in_dir))?;
        cfg.span_files.extend(disc_spans);
        cfg.companion_files.extend(disc_comp);
    }

    for entry in raw_spans_args {
        for part in entry.split(',') {
            let p = part.trim();
            if !p.is_empty() {
                cfg.span_files.push(PathBuf::from(p));
            }
        }
    }

    for entry in raw_companion_args {
        for part in entry.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            let (tbl, path_str) = p.split_once('=').ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "invalid --companion '{p}' (expected TABLE=PATH)"
                ))
            })?;
            cfg.companion_files.push(CompanionTableInput {
                table: tbl.trim().to_string(),
                path: PathBuf::from(path_str.trim()),
            });
        }
    }

    for (flag, tbl) in [
        ("--traces", "traces"),
        ("--trace-sessions", "trace_sessions"),
        ("--end-users", "end_users"),
        ("--tracer-eval-logger", "tracer_eval_logger"),
        ("--model-hub-cell", "model_hub_cell"),
        ("--usage-apicalllog", "usage_apicalllog"),
        ("--trajectory-items", "trajectory_items"),
        ("--scores", "scores"),
    ] {
        if let Some(p) = parsed.val(flag) {
            cfg.companion_files.push(CompanionTableInput {
                table: tbl.to_string(),
                path: PathBuf::from(p),
            });
        }
    }

    if let Some(s) = parsed.val("--shards").or_else(|| parsed.val("--num-shards")) {
        cfg.num_shards = s.trim().parse::<usize>().map_err(|_| {
            DbError::InvalidArgument(format!("invalid --shards '{s}' (expected integer >= 1)"))
        })?;
    }
    cfg.cutoff_ts = parsed.val("--cutoff-ts");
    cfg.out_dir = parsed.val("--out-dir").map(PathBuf::from);
    cfg.scratch_dir = parsed.val("--scratch-dir").map(PathBuf::from);
    cfg.object_store = build_object_store(&parsed)?;
    cfg.key_ring = load_keyring(&parsed)?;

    if let Some(w) = parsed.val("--workers") {
        cfg.workers = w.trim().parse::<usize>().map_err(|_| {
            DbError::InvalidArgument(format!("invalid --workers '{w}'"))
        })?;
    }
    if let Some(sr) = parsed.val("--segment-rows") {
        cfg.segment_rows = sr.trim().parse::<usize>().map_err(|_| {
            DbError::InvalidArgument(format!("invalid --segment-rows '{sr}'"))
        })?;
    }
    if let Some(sb) = parsed.val("--segment-bytes") {
        cfg.segment_bytes = sb.trim().parse::<usize>().map_err(|_| {
            DbError::InvalidArgument(format!("invalid --segment-bytes '{sb}'"))
        })?;
    }
    if let Some(prof) = parsed.val("--compression-profile") {
        cfg.compression_profile = DbConfig::parse_compression_profile(&prof)?;
    }
    if parsed.bools.contains("--no-embeddings") {
        cfg.auto_sketch_embeddings = false;
    }
    if parsed.bools.contains("--no-verify") {
        cfg.verify_integrity = false;
    }

    if parsed.bools.contains("--publish-only") {
        let out_dir = cfg.out_dir.as_deref().ok_or_else(|| {
            DbError::InvalidArgument("--publish-only requires --out-dir <DIR>".into())
        })?;
        let (store, prefix) = cfg.object_store.clone().ok_or_else(|| {
            DbError::InvalidArgument(
                "--publish-only requires --gcs-out <gs://...> or --object-store <URI>".into(),
            )
        })?;
        let rep = publish_existing_shards(
            out_dir,
            cfg.num_shards,
            store,
            &prefix,
            cfg.key_ring.as_ref(),
        )?;
        let report_json = rep.to_canonical_string();
        if let Some(rep_path) = parsed.val("--report-out") {
            if let Some(parent) = Path::new(&rep_path).parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            fs::write(&rep_path, format!("{report_json}\n"))?;
        }
        println!("{report_json}");
        return Ok(());
    }

    let report = bulk_convert(&cfg)?;
    let report_json = report.to_json().to_canonical_string();
    if let Some(rep_path) = parsed.val("--report-out") {
        if let Some(parent) = Path::new(&rep_path).parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(&rep_path, format!("{report_json}\n"))?;
    }
    println!("{report_json}");
    Ok(())
}

fn cmd_stats(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(args, &["--data"], &[])?;
    let dir = parsed
        .val_or_env("--data", "TRAJECTDB_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./trajectdb_data"));
    let db = TrajectDb::open_path(dir)?;
    let res = db.query("STATS")?;
    print!("{}", res.render_ascii());
    Ok(())
}

fn cmd_compact(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--url",
            "--data-dir",
            "--data",
            "--table",
            "--api-key",
            "--api-key-file",
            "--ca-cert",
            "--client-cert",
            "--client-key",
            "--timeout-secs",
            "--target-rows",
            "--workers",
        ],
        &["--help", "-h", "--tenant-partition"],
    )?;
    if parsed.bools.contains("--help") || parsed.bools.contains("-h") {
        println!(
            "USAGE:\n\
               trajectdb compact [--url <URL> | --data-dir <DIR>] [--table <NAME>] [--api-key <KEY>]\n\
                                 [--tenant-partition] [--target-rows <N>] [--workers <W>]"
        );
        return Ok(());
    }
    let table_opt = parsed.val("--table");
    let tenant_part = parsed.bools.contains("--tenant-partition");
    let target_rows: usize = parsed
        .val("--target-rows")
        .map(|s| {
            s.parse::<usize>()
                .map_err(|_| DbError::InvalidArgument(format!("invalid --target-rows '{s}'")))
        })
        .transpose()?
        .unwrap_or(262_144);
    let workers: usize = parsed
        .val("--workers")
        .map(|s| {
            s.parse::<usize>()
                .map_err(|_| DbError::InvalidArgument(format!("invalid --workers '{s}'")))
        })
        .transpose()?
        .unwrap_or(4)
        .clamp(1, 16);
    let (url_opt, data_dir) = resolve_cli_target_url_or_dir(&parsed)?;
    if let Some(url) = url_opt {
        if tenant_part {
            return Err(DbError::InvalidArgument(
                "--tenant-partition cannot be combined with --url; run tenant-partitioned compaction locally with --data-dir".into(),
            ));
        }
        let http = CliHttpOpts::from_parsed(&parsed, 120)?;
        let body = if let Some(ref tbl) = table_opt {
            let mut m = BTreeMap::new();
            m.insert("table".into(), JsonValue::String(tbl.clone()));
            JsonValue::Object(m).to_canonical_string().into_bytes()
        } else {
            b"{}".to_vec()
        };
        let (status, resp) = http.request(&url, "/api/v1/admin/compact", "POST", &body)?;
        if !(200..300).contains(&status) {
            return Err(DbError::Http(format!(
                "compact failed with HTTP {status}: {resp}"
            )));
        }
        println!("Compacted cleanly: {resp}");
        Ok(())
    } else if tenant_part {
        // Support both single-node `--data-dir` and sharded parent dirs containing `shard_0`, `shard_1`, ...
        let mut shard_dirs: Vec<PathBuf> = Vec::new();
        for sid in 0..1024usize {
            let cand = data_dir.join(format!("shard_{sid}"));
            if cand.is_dir() {
                shard_dirs.push(cand);
            } else if !shard_dirs.is_empty() {
                break;
            }
        }
        if shard_dirs.is_empty() {
            shard_dirs.push(data_dir);
        }
        let started = std::time::Instant::now();
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let conc = shard_dirs.len().min(workers);
        let results: Vec<Result<(PathBuf, usize, usize, usize)>> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..conc)
                .map(|_| {
                    let dirs_ref = &shard_dirs;
                    let idx_ref = &next_idx;
                    scope.spawn(move || -> Result<Vec<(PathBuf, usize, usize, usize)>> {
                        let mut local = Vec::new();
                        loop {
                            let i = idx_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if i >= dirs_ref.len() {
                                break;
                            }
                            let dir = dirs_ref[i].clone();
                            let mut cfg = DbConfig::new(&dir);
                            cfg.disable_inmem_secondary_indexes = true;
                            cfg.max_mmap_segments = 0;
                            cfg.solid_block_cache_bytes = Some(256 * 1024 * 1024);
                            cfg.enable_query_cache = false;
                            let db = TrajectDb::open(cfg)?;
                            let (segs_in, ssts_in) = db.compact_tenant_partitioned(target_rows)?;
                            let segs_after = db.stats()?.columnar_segments;
                            local.push((dir, segs_in, segs_after, ssts_in));
                        }
                        Ok(local)
                    })
                })
                .collect();
            let mut flat = Vec::new();
            for h in handles {
                match h.join() {
                    Ok(Ok(v)) => {
                        for item in v {
                            flat.push(Ok(item));
                        }
                    }
                    Ok(Err(e)) => flat.push(Err(e)),
                    Err(_) => flat.push(Err(DbError::Storage("compact worker panicked".into()))),
                }
            }
            flat
        });
        let mut total_in = 0usize;
        let mut total_after = 0usize;
        let mut total_ssts = 0usize;
        for r in results {
            let (dir, sin, safter, ssts) = r?;
            total_in += sin;
            total_after += safter;
            total_ssts += ssts;
            println!(
                "  [{}] tenant-compacted {} segs -> {} segs, eval_lsm compacted {} SSTs",
                dir.display(),
                sin,
                safter,
                ssts
            );
        }
        println!(
            "Tenant-partitioned compaction complete in {:.2}s: {} -> {} span segments, {} score SSTs compacted.",
            started.elapsed().as_secs_f64(),
            total_in,
            total_after,
            total_ssts
        );
        Ok(())
    } else {
        if let Some(ref tbl) = table_opt
            && matches!(tbl.to_ascii_lowercase().as_str(), "scores" | "eval_scores")
        {
            let mut shard_dirs: Vec<PathBuf> = Vec::new();
            for sid in 0..1024usize {
                let cand = data_dir.join(format!("shard_{sid}"));
                if cand.is_dir() {
                    shard_dirs.push(cand);
                } else if !shard_dirs.is_empty() {
                    break;
                }
            }
            if shard_dirs.is_empty() {
                shard_dirs.push(data_dir);
            }
            let started = std::time::Instant::now();
            let mut total_ssts = 0usize;
            for dir in &shard_dirs {
                let mut cfg = DbConfig::new(dir);
                cfg.disable_inmem_secondary_indexes = true;
                cfg.max_mmap_segments = 0;
                cfg.enable_query_cache = false;
                let db = TrajectDb::open(cfg)?;
                total_ssts += db.compact_scores_only()?;
            }
            println!(
                "Scores-only 0xB4 SCOL compaction complete across {} shard(s) in {:.2}s ({} SSTs compacted).",
                shard_dirs.len(),
                started.elapsed().as_secs_f64(),
                total_ssts
            );
            return Ok(());
        }
        let multi_raft_member = data_dir_is_multi_raft_member(&data_dir);
        let db = TrajectDb::open_path(data_dir.clone())?;
        if multi_raft_member {
            db.custom_tables().set_multi_raft_member(true);
            db.dictionaries().set_multi_raft_member(true);
        }
        if let Some(tbl) = table_opt
            && !tbl.eq_ignore_ascii_case("spans")
        {
            let rep = compact_custom_table_offline(&db, &tbl, multi_raft_member)?;
            println!("Compacted custom table '{tbl}': {rep:?}");
            if rep.ttl_skipped {
                println!(
                    "TTL not applied: this directory belongs to a Multi-Raft replica, so TTL runs only through the Raft log (OPTIMIZE TABLE, VACUUM or SYSTEM COMPACT sent to the cluster)."
                );
            }
            return Ok(());
        }
        let res = db.query("COMPACT")?;
        print!("{}", res.render_ascii());
        Ok(())
    }
}

fn cmd_rebuild_fst(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--data",
            "--data-dir",
            "--workers",
            "--kms-key-file",
            "--kms-key-env",
        ],
        &["--json", "--help", "-h"],
    )?;
    if parsed.bools.contains("--help") || parsed.bools.contains("-h") {
        println!(
            "USAGE:\n\
               trajectdb rebuild-fst --data <DIR> [--workers <N>] [--kms-key-file <PATH> | --kms-key-env <VAR>] [--json]\n\n\
             Atomically rebuilds `.tidx` FST inverted index sidecars in parallel across all flushed `.tseg`\n\
             segments using the current 256 KiB / 8,192-token budgets and pack-locality-ordered Merkle reads."
        );
        return Ok(());
    }
    if !parsed.positionals.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "unexpected positional arguments to 'rebuild-fst': {:?}",
            parsed.positionals
        )));
    }
    let dir = resolve_cli_data_dir(&parsed)
        .or_else(|| env::var("TRAJECTDB_DATA_DIR").ok().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("./trajectdb_data"));
    let workers: Option<usize> = match parsed.val("--workers") {
        Some(v) => {
            let n: usize = v.parse().map_err(|_| {
                DbError::InvalidArgument(format!("invalid --workers value '{v}'"))
            })?;
            if n == 0 {
                return Err(DbError::InvalidArgument(
                    "--workers must be >= 1".into(),
                ));
            }
            Some(n)
        }
        None => None,
    };
    let mut cfg = DbConfig::new(&dir);
    if let Some(kr) = load_keyring(&parsed)? {
        cfg.key_ring = Some(kr);
    }
    let db = TrajectDb::open(cfg)?;
    let report = db.rebuild_fst_indexes_with_workers(workers)?;
    if parsed.bools.contains("--json") {
        println!("{}", report.to_json_string());
    } else {
        println!(
            "rebuild-fst complete ({}): segments_rebuilt={} spans_indexed={} overflow_rows_before={} overflow_rows_after={} (core={} attr={}) tidx_total_bytes={} ({:.2} MiB) elapsed_secs={:.3}\n{}",
            dir.display(),
            report.segments_rebuilt,
            report.spans_indexed,
            report.overflow_rows_before,
            report.overflow_rows_after,
            report.core_overflow_rows_after,
            report.attr_overflow_rows_after,
            report.tidx_total_bytes,
            report.tidx_total_bytes as f64 / (1024.0 * 1024.0),
            report.elapsed_secs,
            report.to_json_string(),
        );
    }
    Ok(())
}

fn cmd_check_table(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--url",
            "--data-dir",
            "--data",
            "--table",
            "--api-key",
            "--api-key-file",
            "--ca-cert",
            "--client-cert",
            "--client-key",
            "--timeout-secs",
        ],
        &["--help", "-h"],
    )?;
    if parsed.bools.contains("--help") || parsed.bools.contains("-h") {
        println!(
            "USAGE:\n\
               trajectdb check-table [--url <URL> | --data-dir <DIR>] --table <NAME> [--api-key <KEY>]"
        );
        return Ok(());
    }
    let table = parsed
        .val("--table")
        .or_else(|| parsed.positionals.first().cloned())
        .ok_or_else(|| {
            DbError::InvalidArgument("check-table requires --table <name>".into())
        })?;
    let (url_opt, data_dir) = resolve_cli_target_url_or_dir(&parsed)?;

    if let Some(url) = url_opt {
        let http = CliHttpOpts::from_parsed(&parsed, 120)?;
        let res = execute_remote_sql(&url, &http, &format!("CHECK TABLE {table}"))?;
        print!("{}", render_ascii_table(&res.columns, &res.rows));
        let passed_idx = res
            .columns
            .iter()
            .position(|c| {
                c.eq_ignore_ascii_case("is_passed") || c.eq_ignore_ascii_case("passed")
            })
            .unwrap_or(1);
        let mut failed = 0usize;
        for r in &res.rows {
            if let Some(v) = r.get(passed_idx) {
                let ok = match v {
                    JsonValue::Bool(b) => *b,
                    JsonValue::Int(i) => *i != 0,
                    JsonValue::String(s) => {
                        s.eq_ignore_ascii_case("true") || s == "1"
                    }
                    _ => false,
                };
                if !ok {
                    failed += 1;
                }
            }
        }
        if failed > 0 {
            return Err(DbError::Corruption(format!(
                "CHECK TABLE {table} failed on {failed} part(s)"
            )));
        }
        Ok(())
    } else {
        let db = TrajectDb::open_path(data_dir)?;
        let parts = if table.eq_ignore_ascii_case("spans") {
            db.check_spans_integrity()?
        } else {
            db.custom_tables().check_table(&table)?
        };
        let cols = vec![
            "part_name".to_string(),
            "is_passed".to_string(),
            "rows".to_string(),
            "bytes".to_string(),
            "message".to_string(),
        ];
        let mut failed = 0usize;
        let rows: Vec<Vec<JsonValue>> = parts
            .iter()
            .map(|p| {
                if !p.passed {
                    failed += 1;
                }
                vec![
                    JsonValue::String(p.part_name.clone()),
                    JsonValue::Bool(p.passed),
                    JsonValue::Int(p.rows as i64),
                    JsonValue::Int(p.bytes as i64),
                    JsonValue::String(p.message.clone()),
                ]
            })
            .collect();
        print!("{}", render_ascii_table(&cols, &rows));
        if failed > 0 {
            return Err(DbError::Corruption(format!(
                "CHECK TABLE {table} failed on {failed} part(s)"
            )));
        }
        Ok(())
    }
}

fn print_roles_help() {
    println!(
        "USAGE:\n\
           trajectdb roles check --data <DIR> [--api-keys-file <PATH>] [--kms-key-file <PATH> | --kms-key-env <VAR>]\n\
                                 [--kms-provider local|vault|aws|gcp --kms-key-id ID [--kms-endpoint URL]]\n\
                                 [--audit-log-path PATH] [--node-id ID]\n\
                                 [--object-store URI | --object-store-dir DIR] [--object-store-prefix P] [--object-store-primary]\n\n\
         Opens a stopped local data directory the way `serve` does at start and prints what the key list\n\
         (--api-keys-file plus TRAJECTDB_API_KEYS) would change at the next start: the roles it would bind\n\
         or drop, and each [SECURITY WARNING] the start would log. Pass the same data, key, KMS, audit-log,\n\
         node ID and object-store settings as `serve`; the object-store and KMS flags read the same\n\
         environment variables and credentials. Apart from what opening the directory and its object\n\
         store does at any start (for example WAL recovery, or finishing a deferred erasure), it writes\n\
         nothing: no role, role WAL record, role audit record or cli_auth_latched file. Stop the server first. Exits 1 when the start would be refused, for example\n\
         when a keys-file role has the name of a role created by SQL or of an OIDC-scoped role, and names\n\
         that line of the keys file. It also exits 1:\n\
           - on a directory that is not empty and holds no TrajectDB data (an empty directory is checked as\n\
             a fresh start);\n\
           - on the data directory of an --object-store-primary node whose eval SSTs are in the object store,\n\
             when that object store is not set, because its roles cannot then be read from the directory.\n\
         It cannot check a --stateless-s3 node (it exits 1) or a reader: both load their roles from the\n\
         object store at each start, so a result for their local directory would not describe the next start."
    );
}

/// `trajectdb roles check`: on a stopped local data directory, report what reconciling the startup
/// key list would change at the next start, without changing it. A conflict that would refuse the
/// start is returned as an error, so the command exits 1.
fn cmd_roles(args: &[String]) -> Result<()> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_roles_help();
        return Ok(());
    }
    if args[0] != "check" {
        return Err(DbError::InvalidArgument(format!(
            "unknown roles subcommand '{}': expected check",
            args[0]
        )));
    }
    let parsed = ParsedArgs::parse(
        &args[1..],
        &[
            "--data",
            "--data-dir",
            "--api-keys-file",
            "--kms-key-file",
            "--kms-key-env",
            "--kms-provider",
            "--kms-key-id",
            "--kms-endpoint",
            "--kms-local-secret",
            "--kms-ca-cert",
            "--kms-client-cert",
            "--kms-client-key",
            "--audit-log-path",
            "--node-id",
            "--object-store",
            "--object-store-dir",
            "--object-store-prefix",
            "--s3-endpoint",
            "--s3-bucket",
            "--s3-region",
            "--s3-access-key-env",
            "--s3-secret-key-env",
            "--s3-session-token-env",
            "--s3-creds-file",
            "--s3-ca-cert",
            "--gcs-endpoint",
            "--gcs-ca-cert",
            "--gcs-access-token",
        ],
        &[
            "--help",
            "-h",
            "--object-store-primary",
            "--stateless-s3",
            "--gcs-use-gcloud-auth",
        ],
    )?;
    if parsed.bools.contains("--help") || parsed.bools.contains("-h") {
        print_roles_help();
        return Ok(());
    }
    if !parsed.positionals.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "unexpected positional arguments to 'roles check': {:?}",
            parsed.positionals
        )));
    }
    if parsed.bool_or_env("--stateless-s3", "TRAJECTDB_STATELESS_S3") {
        return Err(DbError::InvalidArgument(
            "roles check cannot check a --stateless-s3 node: it restores its roles from the object store into a temporary directory at each start, so no data directory describes its next start".into(),
        ));
    }
    let dir = resolve_cli_data_dir(&parsed)
        .or_else(|| {
            env::var("TRAJECTDB_DATA_DIR")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
        })
        .ok_or_else(|| DbError::InvalidArgument("roles check requires --data <DIR>".into()))?;
    // Opening a missing directory would create an empty database and report no conflict.
    if !dir.is_dir() {
        return Err(DbError::InvalidArgument(format!(
            "roles check: data directory '{}' does not exist",
            dir.display()
        )));
    }
    require_roles_check_layout(&dir)?;
    let explicit_id = parsed.val_or_env("--node-id", "TRAJECTDB_NODE_ID");
    if explicit_id.as_ref().is_some_and(|id| id.trim().is_empty()) {
        return Err(DbError::InvalidArgument("--node-id must not be empty".into()));
    }
    let api_keys = load_api_keys(&parsed)?;
    let mut cfg = DbConfig::new(&dir);
    cfg.key_ring = load_keyring(&parsed)?;
    if let Some((provider, key_id)) = load_kms_provider(&parsed)? {
        cfg.kms_provider = Some(provider);
        cfg.kms_key_id = Some(key_id);
    }
    if let Some(audit_path) = parsed.val_or_env("--audit-log-path", "TRAJECTDB_AUDIT_LOG_PATH") {
        cfg.audit_log_path = Some(PathBuf::from(audit_path));
    }
    // Attach the object store as `serve` does, so an object-store primary directory mounts the
    // eval SSTs that hold its roles. Without it, the preview refuses such a directory.
    if let Some((store, prefix)) = build_object_store(&parsed)? {
        cfg.cold_store = Some(store);
        cfg.object_store_prefix = prefix;
        cfg.object_store_primary =
            parsed.bool_or_env("--object-store-primary", "TRAJECTDB_OBJECT_STORE_PRIMARY");
    }
    // Resolve the node ID as `serve` does, so a primary directory mounts the manifest it owns. A
    // saved `object_store_node_id` is read when present and never written by this check.
    cfg.persist_default_node_id =
        explicit_id.is_none() && dir.join("object_store_node_id").is_file();
    cfg.node_id = explicit_id
        .or_else(|| env::var("POD_NAME").ok().filter(|s| !s.trim().is_empty()))
        .or_else(|| env::var("HOSTNAME").ok().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| "node-0".into());
    let db = TrajectDb::open(cfg)?;
    let preview = match db.preview_cli_api_key_roles(&api_keys) {
        Ok(preview) => preview,
        Err(err) => {
            if let Some(path) = parsed.val_or_env("--api-keys-file", "TRAJECTDB_API_KEYS_FILE")
                && let Ok(content) = fs::read_to_string(&path)
                && let Some(line) = conflicting_api_keys_file_line(&content, &err.to_string())
            {
                eprintln!("roles check: the conflicting entry is line {line} of {path}");
            }
            return Err(err);
        }
    };
    println!(
        "roles check: {} key list entries checked against {}",
        api_keys.len(),
        dir.display()
    );
    for name in &preview.binds {
        println!("bind {name}");
    }
    for name in &preview.drops {
        println!("drop {name}");
    }
    for warning in &preview.warnings {
        println!("[SECURITY WARNING] {warning}");
    }
    for change in &preview.privilege_changes {
        println!("[SECURITY WARNING] CLI role reconciliation changed {change}");
    }
    println!(
        "roles check: no conflict; the next start binds {} role(s) and drops {}",
        preview.binds.len(),
        preview.drops.len()
    );
    Ok(())
}

/// Refuse a `roles check` data directory that is not empty and holds no TrajectDB data, such as a
/// wrong path or the parent of the data directory: opening it would create a new database there and
/// report no conflict. An empty directory, or one that holds only the `lost+found` of a new volume,
/// is a fresh start.
fn require_roles_check_layout(dir: &Path) -> Result<()> {
    if ["wal", "eval_lsm", ".trajectdb.lock"]
        .iter()
        .any(|entry| dir.join(entry).exists())
    {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        if entry?.file_name() != "lost+found" {
            return Err(DbError::InvalidArgument(format!(
                "roles check: data directory '{}' is not empty but holds no TrajectDB data (no wal/, eval_lsm/ or .trajectdb.lock); pass the directory that serve uses as --data",
                dir.display()
            )));
        }
    }
    Ok(())
}

/// 1-based line of `content`, an `--api-keys-file`, holding the entry that a role-origin conflict
/// error names (`CLI role '<name>' conflicts with ...`). Entries resolve to role names as the
/// server resolves them: a `role:key` line by its role, bare keys as `admin`, `user_1`, ... in
/// file order. `None` for any other error, or when no line of the file has that role.
fn conflicting_api_keys_file_line(content: &str, error: &str) -> Option<usize> {
    let start = error.find("CLI role '")? + "CLI role '".len();
    let (role, rest) = error[start..].split_once('\'')?;
    if !rest.starts_with(" conflicts with") {
        return None;
    }
    let mut unnamed = 0usize;
    for (index, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let name = match trimmed.split_once(':') {
            Some((name, key)) if !name.trim().is_empty() && !key.trim().is_empty() => {
                name.trim().to_ascii_lowercase()
            }
            _ => {
                let position = unnamed;
                unnamed += 1;
                if position == 0 {
                    "admin".to_owned()
                } else {
                    format!("user_{position}")
                }
            }
        };
        if name.eq_ignore_ascii_case(role) {
            return Some(index + 1);
        }
    }
    None
}

fn cmd_scrub(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--data",
            "--data-dir",
            "--object-store",
            "--object-store-dir",
            "--object-store-prefix",
            "--s3-endpoint",
            "--s3-bucket",
            "--s3-region",
            "--s3-access-key-env",
            "--s3-secret-key-env",
            "--s3-session-token-env",
            "--s3-creds-file",
            "--s3-ca-cert",
            "--gcs-endpoint",
            "--gcs-ca-cert",
            "--gcs-access-token",
            "--kms-key-file",
            "--kms-key-env",
        ],
        &["--stateless-s3", "--object-store-primary", "--gcs-use-gcloud-auth"],
    )?;
    let dir = resolve_cli_data_dir(&parsed)
        .or_else(|| env::var("TRAJECTDB_DATA_DIR").ok().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("./trajectdb_data"));
    let mut cfg = DbConfig::new(&dir);
    cfg.key_ring = load_keyring(&parsed)?;
    let is_stateless = parsed.bool_or_env("--stateless-s3", "TRAJECTDB_STATELESS_S3");
    let mut is_primary = false;
    if let Some((store, prefix)) = build_object_store(&parsed)? {
        cfg.object_store_prefix = prefix.clone();
        if is_stateless {
            cfg.object_store_primary = false;
            let s3_cfg = StatelessS3Config::new(prefix, dir.join("stateless_cache"));
            cfg = cfg.with_stateless_s3(store, s3_cfg);
        } else {
            cfg.cold_store = Some(store);
            is_primary =
                parsed.bool_or_env("--object-store-primary", "TRAJECTDB_OBJECT_STORE_PRIMARY");
            cfg.object_store_primary = is_primary;
        }
    } else if is_stateless {
        return Err(DbError::InvalidArgument(
            "scrub --stateless-s3 requires --object-store, --object-store-dir, or --s3-bucket"
                .into(),
        ));
    }
    let db = TrajectDb::open(cfg)?;
    let rep = db.verify_integrity()?;
    if !is_stateless
        && !is_primary
        && rep.segments_checked == 0
        && rep.chunks_blake3_verified == 0
        && rep.dag_nodes_checked == 0
        && rep.eval_ssts_checked == 0
        && rep.corruptions_found.is_empty()
    {
        println!(
            "NOT_COVERED: 0 local segments, WAL files, or Merkle packs found in '{}'. \
             Stateless/remote object-store segments were NOT checked; pass --stateless-s3 \
             (or --object-store-primary) with --object-store/--object-store-dir to scrub them.",
            dir.display()
        );
        return Ok(());
    }
    let res = db.query("VERIFY INTEGRITY")?;
    print!("{}", res.render_ascii());
    Ok(())
}

fn cmd_shell(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--url",
            "--lake-local-root",
            "--lake-mount",
            "--data-dir",
            "--data",
            "--api-key",
            "--api-key-file",
            "--ca-cert",
            "--client-cert",
            "--client-key",
            "--timeout-secs",
        ],
        &["--help", "-h"],
    )?;
    if parsed.bools.contains("--help") || parsed.bools.contains("-h") {
        println!(
            "USAGE:\n\
               trajectdb shell [--url <URL> | --data-dir <DIR>] [--api-key <KEY>]\n\n\
             [--lake-local-root DIR] [--lake-mount BUCKET[=URI]] (local only)\n\
             META COMMANDS:\n\
               \\dt           List tables (SHOW TABLES)\n\
               \\d <table>    Describe table (DESCRIBE <table>)\n\
               \\l            List databases (SHOW DATABASES)\n\
               :stats        Show storage statistics (STATS)\n\
               \\q | exit     Exit shell"
        );
        return Ok(());
    }
    let (url_opt, data_dir) = resolve_cli_target_url_or_dir(&parsed)?;
    let http = CliHttpOpts::from_parsed(&parsed, 60)?;
    let local_db = if url_opt.is_none() {
        Some(open_local_sql(&parsed, &data_dir)?)
    } else {
        None
    };

    let target_label = url_opt
        .as_deref()
        .map(redact_url_credentials)
        .unwrap_or_else(|| data_dir.display().to_string());
    println!(
        "TrajectDB v{} Interactive SQL/ATQL Shell ({target_label})",
        env!("CARGO_PKG_VERSION")
    );
    println!("Enter ';'-terminated SQL statements or \\dt, \\d <table>, \\l, :stats, \\q\n");

    let run_sql = |sql: &str| -> Result<CliTableResult> {
        if let Some(ref url) = url_opt {
            execute_remote_sql(url, &http, sql)
        } else if let Some(ref db) = local_db {
            let r = db.query(sql)?;
            Ok(CliTableResult {
                columns: r.columns,
                rows: r.rows,
                text_output: r.text_output,
            })
        } else {
            unreachable!()
        }
    };

    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut buf = String::new();
    for line in stdin.lock().lines() {
        if buf.is_empty() {
            print!("trajectdb> ");
        } else {
            print!("        -> ");
        }
        let _ = stdout.flush();
        let Ok(raw) = line else { break };
        let raw = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw).to_string();
        let trimmed = raw.trim();
        if buf.is_empty() && trimmed.is_empty() {
            continue;
        }

        // Single-line meta commands when buffer is empty
        if buf.is_empty() {
            let low = trimmed.trim_end_matches(';').trim().to_ascii_lowercase();
            match low.as_str() {
                "\\q" | ":q" | ":quit" | "exit" | "quit" => break,
                "\\?" | ":help" | "help" => {
                    println!(
                        "Meta commands: \\dt (tables), \\d <table> (describe), \\l (databases), :stats, \\q (quit)\n\
                         SQL examples:\n\
                           SELECT model, COUNT(*), SUM(cost_usd) FROM spans GROUP BY model;\n\
                           SHOW TABLES;\n\
                           SHOW DATABASES;\n\
                           SELECT * FROM system.migrations;\n\
                           CHECK TABLE spans;\n"
                    );
                    continue;
                }
                "\\dt" => {
                    match run_sql("SHOW TABLES") {
                        Ok(r) => print!("{}", render_ascii_table(&r.columns, &r.rows)),
                        Err(e) => eprintln!("Error: {}", redact_secret(&e.to_string(), http.api_key.as_deref())),
                    }
                    continue;
                }
                "\\l" => {
                    match run_sql("SHOW DATABASES") {
                        Ok(r) => print!("{}", render_ascii_table(&r.columns, &r.rows)),
                        Err(e) => eprintln!("Error: {}", redact_secret(&e.to_string(), http.api_key.as_deref())),
                    }
                    continue;
                }
                ":stats" => {
                    match run_sql("STATS") {
                        Ok(r) => print!("{}", render_ascii_table(&r.columns, &r.rows)),
                        Err(e) => eprintln!("Error: {}", redact_secret(&e.to_string(), http.api_key.as_deref())),
                    }
                    continue;
                }
                _ => {}
            }
            if let Some(rest) = trimmed.strip_prefix("\\d ") {
                let tbl = rest.trim().trim_end_matches(';').trim();
                if !tbl.is_empty() {
                    match run_sql(&format!("DESCRIBE {tbl}")) {
                        Ok(r) => print!("{}", render_ascii_table(&r.columns, &r.rows)),
                        Err(e) => eprintln!("Error: {}", redact_secret(&e.to_string(), http.api_key.as_deref())),
                    }
                    continue;
                }
            }
        }

        buf.push_str(&raw);
        buf.push('\n');
        let stmts = extract_complete_shell_statements(&mut buf);
        for s in stmts {
            match run_sql(&s) {
                Ok(r) => match render_formatted_result(&r, "table") {
                    Ok(txt) => print!("{txt}"),
                    Err(e) => eprintln!("Error: {}", redact_secret(&e.to_string(), http.api_key.as_deref())),
                },
                Err(e) => eprintln!("Error: {}", redact_secret(&e.to_string(), http.api_key.as_deref())),
            }
        }
    }
    // Execute any remaining unterminated SQL statement on EOF
    let rem = buf.trim();
    if !rem.is_empty() {
        for s in trajectdb::storage::migrations::split_sql_statements(rem) {
            match run_sql(&s) {
                Ok(r) => {
                    if let Ok(txt) = render_formatted_result(&r, "table") {
                        print!("{txt}");
                    }
                }
                Err(e) => eprintln!("Error: {}", redact_secret(&e.to_string(), http.api_key.as_deref())),
            }
        }
    }
    Ok(())
}

/// Seed a realistic multi-agent coding/research dataset showcasing EVERY TrajectDB capability.
fn cmd_demo(args: &[String]) -> trajectdb::Result<()> {
    if args.iter().any(|arg| matches!(arg.as_str(), "-h" | "--help")) {
        println!("USAGE: trajectdb demo [--data DIR | --data-dir DIR] [--allow-existing]");
        println!("Seed 40 sample traces in an empty directory. Use --allow-existing to add demo data to a non-empty directory.");
        return Ok(());
    }
    let parsed = ParsedArgs::parse(args, &["--data", "--data-dir"], &["--allow-existing"])?;
    if !parsed.positionals.is_empty() {
        return Err(DbError::InvalidArgument("demo accepts no positional arguments".into()));
    }
    if parsed.values.len() > 1 {
        return Err(DbError::InvalidArgument("specify only one demo data directory".into()));
    }
    if parsed.values.values().any(|v| v.trim().is_empty() || v.starts_with("--")) {
        return Err(DbError::InvalidArgument("demo requires a nonempty data directory value".into()));
    }
    let dir = parsed.val("--data-dir")
        .or_else(|| parsed.val_or_env("--data", "TRAJECTDB_DATA_DIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./trajectdb_data"));
    let allow_existing = parsed.bools.contains("--allow-existing");
    if !allow_existing && dir.try_exists()? && fs::read_dir(&dir)?.next().is_some() {
        return Err(DbError::InvalidArgument(format!(
            "demo destination '{}' is not empty. Choose a fresh --data directory or explicitly pass --allow-existing",
            dir.display()
        )));
    }
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_pii_redaction = true;
    let db = TrajectDb::open(cfg)?;

    if !allow_existing && db.stats()?.total_spans != 0 {
        return Err(DbError::InvalidArgument("demo target already contains spans".into()));
    }
    println!("Seeding realistic multi-agent telemetry into {}...", dir.display());
    let base_ns = now_unix_nanos().saturating_sub(600_000_000_000);

    // Register two experiments: baseline v1 vs candidate v2
    for (eid, ver, model) in [
        ("exp_v1_baseline", "1.0.0", "claude-3-7-sonnet"),
        ("exp_v2_candidate", "2.0.0", "claude-4-sonnet"),
    ] {
        db.put_experiment(Experiment {
            experiment_id: eid.into(),
            name: eid.into(),
            dataset_name: "swe_agent_bench".into(),
            dataset_version: 1,
            agent_name: "CodeFixAgent".into(),
            agent_version: ver.into(),
            model: model.into(),
            prompt_hash: format!("sha_{ver}"),
            config: BTreeMap::new(),
            created_ns: base_ns,
        })?;
    }

    // Register two policy generations for recursive self-improvement lineage (`gen_0 -> gen_1`)
    db.put_generation(PolicyGeneration {
        generation_id: "gen_0".into(),
        parent_generation_id: None,
        model_name: "claude-3-7-sonnet".into(),
        policy_weights_sha: "sha_gen0_baseline".into(),
        training_method: "SFT".into(),
        training_dataset_ref: "swe_agent_bench@v1".into(),
        notes: "Initial baseline agent policy".into(),
        created_ns: base_ns,
    })?;
    db.put_generation(PolicyGeneration {
        generation_id: "gen_1".into(),
        parent_generation_id: Some("gen_0".into()),
        model_name: "claude-4-sonnet".into(),
        policy_weights_sha: "sha_gen1_grpo".into(),
        training_method: "GRPO".into(),
        training_dataset_ref: "mined_dpo_grpo_gen0".into(),
        notes: "Self-improved generation trained on TrajectDB mined rollouts".into(),
        created_ns: base_ns + 1_000_000,
    })?;

    let system_prompt = ChatMessage::new(
        "system",
        "You are CodeFixAgent, an autonomous Rust/Python software engineering agent. \
         Always run tests before proposing patches. Tools available: [bash, read_file, edit_file, sql_query, web_search]. "
            .repeat(12),
    );

    let mut sample_trace_v1 = TraceId::ZERO;
    let mut sample_trace_v2 = TraceId::ZERO;
    let mut cache_bust_trace = TraceId::ZERO;

    for item_idx in 0..20usize {
        let item_id = format!("task_{item_idx:03}");
        for &(exp_id, model, is_v2) in &[
            ("exp_v1_baseline", "claude-3-7-sonnet", false),
            ("exp_v2_candidate", "claude-4-sonnet", true),
        ] {
            let tid = TraceId::new_random();
            if item_idx == 2 && !is_v2 {
                sample_trace_v1 = tid;
            }
            if item_idx == 2 && is_v2 {
                sample_trace_v2 = tid;
            }
            if item_idx == 5 && !is_v2 {
                cache_bust_trace = tid;
            }

            let root_id = SpanId::new_random();
            let t0 = base_ns + (item_idx as u64) * 5_000_000_000 + if is_v2 { 1_000_000_000 } else { 0 };
            let mut spans = Vec::new();

            let uid = format!("user_{}", item_idx % 5);
            let conv_id = format!("conv_{}", item_idx % 10);
            let gen_id = if is_v2 { "gen_1" } else { "gen_0" };

            // Root agent span
            let mut root = Span {
                trace_id: tid,
                span_id: root_id,
                parent_span_id: None,
                user_id: uid.clone(),
                conversation_id: conv_id.clone(),
                session_id: format!("sess_{item_idx}"),
                agent_name: "CodeFixAgent".into(),
                agent_version: if is_v2 { "2.0.0".into() } else { "1.0.0".into() },
                generation_id: gen_id.into(),
                rollout_group_id: item_id.clone(),
                name: "invoke_agent CodeFixAgent".into(),
                operation_name: "invoke_agent".into(),
                kind: SpanKind::Agent,
                start_ns: t0,
                end_ns: t0 + 3_500_000_000,
                status: SpanStatus::Ok,
                step_index: 0,
                experiment_id: exp_id.into(),
                dataset_item_id: item_id.clone(),
                ..Span::default()
            };

            let mut history = vec![
                system_prompt.clone(),
                ChatMessage::new(
                    "user",
                    format!("Fix bug #{item_idx}: authentication handler returns 429 or SQL timeout. Contact dev@example.com"),
                ),
            ];

            let mut cur_t = t0 + 50_000_000;
            let turns = if is_v2 { 6u32 } else { 8u32 };
            let mut had_failure = false;

            for turn in 1..=turns {
                // Deliberately simulate a prompt-cache bust on trace 5 in v1!
                if tid == cache_bust_trace && turn == 5 {
                    history[0] = ChatMessage::new("system", "DYNAMIC TIMESTAMP MUTATED SYSTEM PROMPT!");
                }

                let llm_id = SpanId::new_random();
                let in_toks = 1200 + (turn as u64) * 650;
                let cache_read = if turn > 1 && !(tid == cache_bust_trace && turn >= 5) {
                    in_toks - 650
                } else {
                    0
                };
                let llm_dur = (if is_v2 { 320 } else { 480 } + (turn as u64) * 35) * 1_000_000;

                let llm_span = Span {
                    trace_id: tid,
                    span_id: llm_id,
                    parent_span_id: Some(root_id),
                    user_id: uid.clone(),
                    conversation_id: conv_id.clone(),
                    agent_name: "CodeFixAgent".into(),
                    generation_id: gen_id.into(),
                    rollout_group_id: item_id.clone(),
                    name: format!("chat turn_{turn}"),
                    operation_name: "chat".into(),
                    kind: SpanKind::Llm,
                    provider: "anthropic".into(),
                    model: model.into(),
                    start_ns: cur_t,
                    end_ns: cur_t + llm_dur,
                    status: SpanStatus::Ok,
                    finish_reason: if turn == turns { "stop".into() } else { "tool_calls".into() },
                    input_tokens: in_toks,
                    output_tokens: 240,
                    cache_read_tokens: cache_read,
                    step_index: turn * 2 - 1,
                    input_messages: history.clone(),
                    output_text: format!("Step {turn} reasoning for {item_id}"),
                    experiment_id: exp_id.into(),
                    dataset_item_id: item_id.clone(),
                    ..Span::default()
                };
                spans.push(llm_span);
                cur_t += llm_dur + 20_000_000;

                // Tool call span
                let (tool_name, is_err, err_msg) = if !is_v2 && item_idx % 3 == 0 && turn <= 3 {
                    ("bash", true, "cargo test failed: exit code 101 borrow checker E0499")
                } else if !is_v2 && item_idx % 5 == 1 && turn == 2 {
                    ("web_search", true, "HTTP 429 Too Many Requests: API rate limit exceeded")
                } else if item_idx % 7 == 2 && turn == 2 && !is_v2 {
                    ("sql_query", true, "PostgreSQL connection refused port 5432 auth timeout")
                } else if turn % 2 == 0 {
                    ("bash", false, "")
                } else {
                    ("read_file", false, "")
                };
                if is_err {
                    had_failure = true;
                }
                let tool_dur = 90_000_000;
                let mut attrs = BTreeMap::new();
                if err_msg.contains("429") {
                    attrs.insert("error.code".into(), JsonValue::Int(429));
                }
                let tool_span = Span {
                    trace_id: tid,
                    span_id: SpanId::new_random(),
                    parent_span_id: Some(llm_id),
                    user_id: uid.clone(),
                    conversation_id: conv_id.clone(),
                    agent_name: "CodeFixAgent".into(),
                    generation_id: gen_id.into(),
                    rollout_group_id: item_id.clone(),
                    name: format!("execute_tool {tool_name}"),
                    operation_name: "execute_tool".into(),
                    kind: SpanKind::Tool,
                    start_ns: cur_t,
                    end_ns: cur_t + tool_dur,
                    status: if is_err { SpanStatus::Error } else { SpanStatus::Ok },
                    status_message: err_msg.into(),
                    step_index: turn * 2,
                    tool_name: tool_name.into(),
                    tool_args: format!(r#"{{"task":"{item_id}","turn":{turn}}}"#),
                    tool_result: if is_err {
                        err_msg.into()
                    } else {
                        format!("ok: step {turn} passed all checks")
                    },
                    experiment_id: exp_id.into(),
                    dataset_item_id: item_id.clone(),
                    attributes: attrs,
                    ..Span::default()
                };
                spans.push(tool_span);
                cur_t += tool_dur + 10_000_000;

                history.push(ChatMessage::new("assistant", format!("Calling {tool_name} at turn {turn}")));
                history.push(ChatMessage::new(
                    "tool",
                    if is_err { err_msg.to_string() } else { format!("Tool {tool_name} returned OK") },
                ));
            }

            root.end_ns = cur_t;
            if had_failure && !is_v2 {
                root.status = SpanStatus::Error;
            }
            spans.insert(0, root);
            db.ingest_spans(spans)?;

            // Attach late-arriving eval scores into mutable LSM overlay
            let passed = if is_v2 {
                item_idx != 13 && item_idx != 19 // 90% pass rate in v2
            } else {
                item_idx % 3 != 0 && item_idx % 5 != 1 // 55% pass rate in v1
            };
            let score_val = if passed {
                if is_v2 { 0.92 } else { 0.85 }
            } else {
                0.22
            };
            db.put_score(EvalScore {
                score_id: format!("judge_{exp_id}_{item_id}"),
                trace_id: tid,
                span_id: None,
                name: "correctness".into(),
                value_num: Some(score_val),
                value_bool: Some(passed),
                value_cat: Some(if passed { "PASS".into() } else { "FAIL".into() }),
                source: ScoreSource::LlmJudge,
                evaluator_version: "judge-2026-v2".into(),
                rationale: if passed {
                    "Unit tests pass and patch is minimal".into()
                } else {
                    "Failed tool execution or incomplete fix".into()
                },
                experiment_id: exp_id.into(),
                dataset_item_id: item_id.clone(),
                created_ns: cur_t + 1_000_000,
                version_ns: cur_t + 1_000_000,
            })?;
            db.put_rl_signal(RlSignal {
                signal_id: format!("rl_{exp_id}_{item_id}"),
                trace_id: tid,
                span_id: None,
                rollout_group_id: item_id.clone(),
                generation_id: gen_id.into(),
                policy_version: if is_v2 { 2 } else { 1 },
                step_index: turns,
                prm_reward: Some(score_val),
                outcome_reward: Some(score_val),
                verifier_passed: Some(score_val >= 0.5),
                logprob_sum: Some(if is_v2 { -11.4 } else { -14.2 }),
                ref_logprob_sum: Some(-11.8),
                entropy: Some(0.35),
                verifier: "swe_unit_tests".into(),
                created_ns: cur_t + 1_500_000,
                ..RlSignal::default()
            })?;
        }
    }

    // Seed bi-temporal cognitive memories (showing belief superseding without erasing history)
    db.put_memory(MemoryRecord {
        memory_id: "mem_deploy_v1".into(),
        tier: MemoryTier::Procedural,
        agent_name: "CodeFixAgent".into(),
        user_id: "user_0".into(),
        conversation_id: "conv_0".into(),
        content: "User deploys Rust services using legacy Docker Compose scripts".into(),
        edges: vec![MemoryEdge {
            subject: "user_0".into(),
            predicate: "deploys_with".into(),
            object: "docker-compose".into(),
        }],
        confidence: 0.90,
        salience: 0.80,
        valid_from_ns: base_ns,
        valid_until_ns: None,
        recorded_ns: base_ns,
        superseded_by: None,
        source_trace_id: Some(sample_trace_v1),
        source_span_id: None,
        tags: vec!["ops".into()],
        attributes: BTreeMap::new(),
    })?;
    db.supersede_memory(
        "mem_deploy_v1",
        MemoryRecord {
            memory_id: "mem_deploy_v2".into(),
            tier: MemoryTier::Procedural,
            agent_name: "CodeFixAgent".into(),
            user_id: "user_0".into(),
            conversation_id: "conv_0".into(),
            content: "User migrated Rust services to Kubernetes StatefulSets with Prometheus scraping".into(),
            edges: vec![MemoryEdge {
                subject: "user_0".into(),
                predicate: "deploys_with".into(),
                object: "kubernetes".into(),
            }],
            confidence: 0.98,
            salience: 0.95,
            valid_from_ns: base_ns + 300_000_000_000,
            valid_until_ns: None,
            recorded_ns: base_ns + 300_000_000_000,
            superseded_by: None,
            source_trace_id: Some(sample_trace_v2),
            source_span_id: None,
            tags: vec!["ops".into(), "k8s".into()],
            attributes: BTreeMap::new(),
        },
    )?;

    // Seed embodied robotics kinematics/VLA frames + hierarchical plan graph
    for step in 0..3u32 {
        let mut blobs = BTreeMap::new();
        blobs.insert(
            "camera.rgb_wrist".into(),
            Hash256(trajectdb::crypto::blake3::hash(format!("demo_frame_{step}").as_bytes())),
        );
        db.put_sensor_frame(SensorFrame {
            frame_id: format!("demo_frm_{step}"),
            embodiment_id: "unitree_g1_demo".into(),
            episode_id: "ep_demo_01".into(),
            trace_id: sample_trace_v2,
            step_index: step,
            timestamp_ns: base_ns + (step as u64) * 20_000_000,
            control_hz: 50.0,
            joint_positions: vec![0.1 * step as f32; 7],
            joint_velocities: vec![0.02; 7],
            joint_torques: vec![1.5; 7],
            ee_pose: [0.4, 0.1, 0.85, 0.0, 0.0, 0.0, 1.0],
            action_chunk: vec![0.01; 7],
            modal_blob_refs: blobs,
            task_instruction: "Assemble battery pack safely".into(),
            vla_latency_ms: 12.4 + step as f64,
            safety_interlock_triggered: false,
            battery_pct: 91.0,
            thermal_c: 39.5,
            reward: Some(if step == 2 { 1.0 } else { 0.2 }),
            is_terminal: step == 2,
            attributes: BTreeMap::new(),
        })?;
    }
    db.put_plan(PlanGraph {
        plan_id: "plan_demo_01".into(),
        trace_id: sample_trace_v2,
        agent_name: "CodeFixAgent".into(),
        version: 1,
        goal: "Fix authentication 429 regression and verify tests".into(),
        steps: vec![PlanStep {
            node_id: "p1".into(),
            parent_id: None,
            description: "Run targeted auth integration test".into(),
            status: "DONE".into(),
            predicted_outcome: "passes after retry backoff".into(),
            actual_outcome: "passed in 420ms".into(),
            prediction_error: 0.04,
        }],
        created_ns: base_ns,
    })?;

    db.flush()?;
    println!("\n1) Engine & Merkle-DAG Prefix Deduplication Stats:");
    print!("{}", db.query("STATS")?.render_ascii());

    println!("\n2) Columnar Analytical Aggregation (Cost & Latency by Model):");
    print!(
        "{}",
        db.query("SELECT model, COUNT(*) AS calls, SUM(cost_usd) AS total_cost, P50(duration_ms) AS p50_ms, P95(duration_ms) AS p95_ms FROM spans WHERE kind = 'LLM' GROUP BY model ORDER BY total_cost DESC")?
            .render_ascii()
    );

    println!("\n3) Experiment Statistical Diff (Welch t-test + McNemar + 95% Bootstrap CI):");
    print!(
        "{}",
        db.query("DIFF EXPERIMENTS 'exp_v1_baseline' VS 'exp_v2_candidate' METRIC 'correctness'")?
            .render_ascii()
    );

    println!("\n4) Structural Trajectory Pattern Query (Bash Retry Loops):");
    print!(
        "{}",
        db.query("SELECT trace_id, experiment_id, error_count, anomalies FROM traces WHERE TRAJECTORY 'TOOL(bash, ERROR) >> TOOL(bash){>=3}' LIMIT 5")?
            .render_ascii()
    );

    println!("\n5) Merkle-DAG Prompt-Cache Invalidation Diagnosis:");
    print!(
        "{}",
        db.query(&format!("ANALYZE CACHE '{}'", cache_bust_trace.to_hex()))?
            .render_ascii()
    );

    println!("\n6) Semantic Failure Mode Clustering (k=3):");
    print!("{}", db.query("CLUSTER FAILURES K 3")?.render_ascii());

    println!("\n7) Trajectory LCS Divergence Diff (v1 vs v2 on task_002):");
    print!(
        "{}",
        db.query(&format!(
            "DIFF TRAJECTORIES '{}' VS '{}'",
            sample_trace_v1.to_hex(),
            sample_trace_v2.to_hex()
        ))?
        .render_ascii()
    );

    println!("\n8) Zero-Copy Promotion of Failing Traces to Regression Dataset:");
    print!(
        "{}",
        db.query("PROMOTE TO DATASET 'regression_golden' FROM TRACES WHERE error_count > 0")?
            .render_ascii()
    );

    println!("\n9) Forkable Replay Checkpoint from Step 4:");
    print!(
        "{}",
        db.query(&format!("REPLAY '{}' FROM STEP 4", sample_trace_v1.to_hex()))?
            .render_ascii()
    );

    println!("\n10) 4-Level User Analytics (Conversations, Traces, Cost, Pass Rate):");
    print!(
        "{}",
        db.query("SELECT user_id, conversation_count, trace_count, total_cost_usd, pass_rate FROM users ORDER BY total_cost_usd DESC")?
            .render_ascii()
    );

    println!("\n11) Recursive Self-Improvement Policy Lineage (gen_0 -> gen_1):");
    print!("{}", db.query("SHOW LINEAGE")?.render_ascii());

    println!("\n12) Automated DPO Preference Pair Mining (margin >= 0.5):");
    print!("{}", db.query("MINE DPO PAIRS MIN_MARGIN 0.5")?.render_ascii());

    println!("\n13) Bi-Temporal Cognitive Memory Recall (Active Belief for user_0):");
    print!(
        "{}",
        db.query("RECALL MEMORY 'deploy Rust services' USER 'user_0' LIMIT 3")?
            .render_ascii()
    );

    println!("\n14) Deep CRC32C + BLAKE3 Integrity Scrubber:");
    print!("{}", db.query("VERIFY INTEGRITY")?.render_ascii());

    println!("\nDemo DB persisted at {}. Launch Web UI with:\n  trajectdb serve --data {}", dir.display(), dir.display());
    Ok(())
}

/// Comprehensive performance & compression benchmark suite.
fn cmd_bench(args: &[String]) -> trajectdb::Result<()> {
    if args.iter().any(|arg| matches!(arg.as_str(), "-h" | "--help")) {
        println!("USAGE: trajectdb bench [--traces N] [--turns M]");
        println!("Run a temporary benchmark. Defaults are 200 traces and 20 turns.");
        return Ok(());
    }
    let parsed = ParsedArgs::parse(args, &["--traces", "--turns"], &[])?;
    if !parsed.positionals.is_empty() {
        return Err(DbError::InvalidArgument("bench accepts no positional arguments".into()));
    }
    let count = |flag: &str, default: usize| -> Result<usize> {
        let Some(raw) = parsed.val(flag) else { return Ok(default) };
        raw.parse::<usize>().ok().filter(|&n| n > 0)
            .ok_or_else(|| DbError::InvalidArgument(format!("{flag} requires a positive integer")))
    };
    let num_traces = count("--traces", 200)?;
    let turns_per_trace = count("--turns", 20)?;
    let total_spans = num_traces.checked_mul(turns_per_trace)
        .ok_or_else(|| DbError::InvalidArgument("benchmark span count overflow".into()))?;

    let dir = env::temp_dir().join(format!("trajectdb_bench_{}", SpanId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&dir);
    cfg.wal_sync_mode = SyncMode::EveryN(512);
    cfg.span_memtable_flush_rows = 2000;
    cfg.auto_sketch_embeddings = true;
    let db = TrajectDb::open(cfg)?;

    let sys = ChatMessage::new(
        "system",
        "You are a production autonomous software agent with 24 tool definitions and repository coding standards. "
            .repeat(20),
    );

    let mut raw_json_bytes: u64 = 0;
    let mut trace_ids = Vec::with_capacity(num_traces);

    let mut batches = Vec::with_capacity(num_traces);
    for tr in 0..num_traces {
        let tid = TraceId::new_random();
        trace_ids.push(tid);
        let mut history = vec![
            sys.clone(),
            ChatMessage::new("user", format!("Solve production issue #{tr} in microservice auth-gateway")),
        ];
        let mut batch = Vec::with_capacity(turns_per_trace);
        for step in 0..turns_per_trace {
            history.push(ChatMessage::new(
                "assistant",
                format!("Turn {step} analysis for trace {tr}: inspecting logs and running tests"),
            ));
            let s = Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                user_id: format!("user_{}", tr % 25),
                conversation_id: format!("conv_{}", tr % 80),
                agent_name: "BenchAgent".into(),
                name: format!("llm_turn_{step}"),
                kind: if step % 2 == 0 { SpanKind::Llm } else { SpanKind::Tool },
                model: if tr % 2 == 0 { "claude-4-sonnet".into() } else { "gpt-4o".into() },
                tool_name: if step % 2 == 1 { "bash".into() } else { String::new() },
                start_ns: 1_700_000_000_000_000_000 + ((tr * turns_per_trace + step) as u64) * 1_000_000,
                end_ns: 1_700_000_000_000_000_000 + ((tr * turns_per_trace + step) as u64) * 1_000_000 + 250_000_000,
                status: if step == 3 && tr % 10 == 0 { SpanStatus::Error } else { SpanStatus::Ok },
                status_message: if step == 3 && tr % 10 == 0 {
                    "HTTP 429 rate limit exceeded".into()
                } else {
                    String::new()
                },
                input_tokens: 1500 + (step as u64) * 400,
                output_tokens: 180,
                cache_read_tokens: if step > 0 { 1500 + ((step - 1) as u64) * 400 } else { 0 },
                step_index: step as u32,
                input_messages: if step % 2 == 0 { history.clone() } else { Vec::new() },
                output_text: format!("Completed turn {step} for issue #{tr}"),
                experiment_id: if tr % 2 == 0 { "bench_a".into() } else { "bench_b".into() },
                dataset_item_id: format!("item_{}", tr / 2),
                ..Span::default()
            };
            raw_json_bytes += s.to_json().to_canonical_string().len() as u64;
            batch.push(s);
        }
        batches.push(batch);
    }
    let t_ingest = Instant::now();
    for batch in batches {
        db.ingest_spans(batch)?;
    }
    let hot_ingest_secs = t_ingest.elapsed().as_secs_f64();
    db.flush()?;
    let ingest_secs = t_ingest.elapsed().as_secs_f64();

    // Benchmark mutable LSM eval score upserts
    let t_eval = Instant::now();
    let mut scores = Vec::with_capacity(num_traces);
    for (i, &tid) in trace_ids.iter().enumerate() {
        scores.push(EvalScore {
            score_id: format!("sc_{i}"),
            trace_id: tid,
            span_id: None,
            name: "correctness".into(),
            value_num: Some(if i % 4 == 0 { 0.2 } else { 0.95 }),
            value_bool: Some(i % 4 != 0),
            value_cat: None,
            source: ScoreSource::LlmJudge,
            evaluator_version: "v1".into(),
            rationale: "automated benchmark".into(),
            experiment_id: if i % 2 == 0 { "bench_a".into() } else { "bench_b".into() },
            dataset_item_id: format!("item_{}", i / 2),
            created_ns: now_unix_nanos(),
            version_ns: now_unix_nanos(),
        });
    }
    db.put_scores(scores)?;
    let eval_ms = t_eval.elapsed().as_secs_f64() * 1000.0;

    // Benchmark queries
    let t_agg = Instant::now();
    let _ = db.query("SELECT model, COUNT(*), SUM(cost_usd), P95(duration_ms) FROM spans GROUP BY model")?;
    let agg_ms = t_agg.elapsed().as_secs_f64() * 1000.0;

    let t_cached = Instant::now();
    let _ = db.query("SELECT model, COUNT(*), SUM(cost_usd), P95(duration_ms) FROM spans GROUP BY model")?;
    let cached_ms = t_cached.elapsed().as_secs_f64() * 1000.0;

    let t_tree = Instant::now();
    let _ = db.get_trace_tree(&trace_ids[num_traces / 2])?;
    let tree_ms = t_tree.elapsed().as_secs_f64() * 1000.0;

    let t_bm25 = Instant::now();
    let hits = db.search_fulltext("429 rate limit", 10)?;
    let bm25_ms = t_bm25.elapsed().as_secs_f64() * 1000.0;

    let t_hnsw = Instant::now();
    let vhits = db.search_vector_text("HTTP 429 rate limit exceeded", 10)?;
    let hnsw_ms = t_hnsw.elapsed().as_secs_f64() * 1000.0;

    let t_diff = Instant::now();
    let _ = db.diff_experiments("bench_a", "bench_b", "correctness")?;
    let diff_ms = t_diff.elapsed().as_secs_f64() * 1000.0;

    let t_users = Instant::now();
    let users_res = db.query("SELECT user_id, conversation_count, trace_count, total_cost_usd, pass_rate FROM users ORDER BY total_cost_usd DESC LIMIT 10")?;
    let users_ms = t_users.elapsed().as_secs_f64() * 1000.0;

    let t_scrub = Instant::now();
    let scrub_rep = db.verify_integrity()?;
    let scrub_ms = t_scrub.elapsed().as_secs_f64() * 1000.0;

    let stats = db.stats()?;
    let total_disk_bytes = dir_size(&dir);

    // Benchmark cold restart / recovery
    drop(db);
    let t_reopen = Instant::now();
    let _db2 = TrajectDb::open_path(&dir)?;
    let reopen_ms = t_reopen.elapsed().as_secs_f64() * 1000.0;

    // Dedicated Ultra-Wide 2,000-Attribute Shredded Columnar Benchmark (100 spans x 2,000 attrs = 200,000 attrs)
    let wide_dir = env::temp_dir().join(format!("trajectdb_wide_bench_{}", SpanId::new_random().to_hex()));
    let wide_db = TrajectDb::open(DbConfig::new(&wide_dir))?;
    let mut wide_batch = Vec::with_capacity(100);
    for i in 0..100usize {
        let mut attrs = BTreeMap::new();
        attrs.insert("tenant.region".into(), JsonValue::String(if i % 2 == 0 { "us-west".into() } else { "eu-central".into() }));
        attrs.insert("flag.canary".into(), JsonValue::Bool(i % 4 == 0));
        for k in 0..1998usize {
            attrs.insert(format!("attr_{k:04}"), JsonValue::Int((k + i) as i64));
        }
        wide_batch.push(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            user_id: format!("u_{}", i % 10),
            agent_name: "WideBench".into(),
            name: "wide_span".into(),
            kind: SpanKind::Llm,
            model: "claude-4-sonnet".into(),
            start_ns: 1_700_000_000_000_000_000 + (i as u64) * 1_000_000,
            end_ns: 1_700_000_000_000_000_000 + (i as u64) * 1_000_000 + 100_000_000,
            cost_usd: 0.02,
            attributes: attrs,
            ..Span::default()
        });
    }
    let t_wide_in = Instant::now();
    wide_db.ingest_spans(wide_batch)?;
    wide_db.flush()?;
    let wide_ingest_ms = t_wide_in.elapsed().as_secs_f64() * 1000.0;

    let t_wide_q = Instant::now();
    let wide_res = wide_db.query("SELECT attributes->'tenant.region' AS region, COUNT(*) AS cnt, SUM(cost_usd) AS cost FROM spans WHERE attributes->'flag.canary' = true GROUP BY attributes->'tenant.region'")?;
    let wide_query_ms = t_wide_q.elapsed().as_secs_f64() * 1000.0;
    drop(wide_db);
    let _ = fs::remove_dir_all(&wide_dir);

    println!("=== TrajectDB Benchmark Report ===");
    println!("Workload:                  {num_traces} traces x {turns_per_trace} turns = {total_spans} spans");
    println!("Hot Path Ingest (WAL+DAG): {:.3}s ({:.0} spans/sec)", hot_ingest_secs, total_spans as f64 / hot_ingest_secs.max(1e-6));
    println!("Ingest + Async Idx + Flush:{:.3}s ({:.0} spans/sec)", ingest_secs, total_spans as f64 / ingest_secs.max(1e-6));
    println!("Raw Uncompressed JSON:     {:.2} MiB", raw_json_bytes as f64 / (1024.0 * 1024.0));
    println!("Total On-Disk Footprint:   {:.2} MiB ({:.2}x overall compression vs raw JSON)",
        total_disk_bytes as f64 / (1024.0 * 1024.0),
        raw_json_bytes as f64 / total_disk_bytes.max(1) as f64
    );
    println!("Merkle-DAG Payload Dedup:  {:.2}x ({:.2} MiB logical -> {:.2} MiB physical, {} deduped msg refs)",
        stats.merkle.dedup_savings_ratio(),
        stats.merkle.total_logical_bytes as f64 / (1024.0 * 1024.0),
        stats.merkle.total_physical_bytes as f64 / (1024.0 * 1024.0),
        stats.merkle.deduplicated_message_refs
    );
    println!("Eval LSM Overlay Upsert:   {num_traces} scores in {eval_ms:.2} ms");
    println!("SQL Analytical Group-By:   {agg_ms:.2} ms (vectorized columnar fast-path; cached repeat: {cached_ms:.3} ms)");
    println!("4-Level User Aggregation:  {users_ms:.2} ms ({} users)", users_res.rows.len());
    println!("2,000-Attr Shredded Query: {wide_query_ms:.2} ms (200k attrs shredded in {wide_ingest_ms:.1} ms, {} groups)", wide_res.rows.len());
    println!("Single Trace Tree Lookup:  {tree_ms:.2} ms (Bloom-pruned)");
    println!("BM25 Full-Text Search:     {bm25_ms:.2} ms ({} hits)", hits.len());
    println!("HNSW Vector Search (SQ8):  {hnsw_ms:.2} ms ({} hits)", vhits.len());
    println!("Experiment Diff + Boot CI: {diff_ms:.2} ms");
    println!("Deep BLAKE3 Integrity Scrub: {scrub_ms:.2} ms ({} chunks verified, healthy={})", scrub_rep.chunks_blake3_verified, scrub_rep.is_healthy());
    println!("Cold Reopen & Recovery:    {reopen_ms:.2} ms");

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

fn dir_size(path: &PathBuf) -> u64 {
    let mut sum = 0u64;
    if let Ok(entries) = fs::read_dir(path) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                sum += dir_size(&p);
            } else if let Ok(m) = p.metadata() {
                sum += m.len();
            }
        }
    }
    sum
}

/// 1-command local interactive quickstart: seeds realistic AI agent traces, MCP calls, 40+ typed
/// shredded attributes, voice turns, eval scores & cognitive memories, then serves HTTP/Web UI + PGwire!
fn cmd_quickstart(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &["--data", "--bind", "--pg-bind", "--cors-allowed-origins", "--allowed-hosts",
            "--lake-local-root", "--lake-mount"],
        &["--no-seed", "--allow-private-stream-brokers"],
    )?;
    if !parsed.positionals.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "unexpected positional arguments to 'quickstart': {:?}",
            parsed.positionals
        )));
    }
    let data_dir = parsed
        .val_or_env("--data", "TRAJECTDB_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./trajectdb_quickstart"));
    let bind = parsed
        .val_or_env("--bind", "TRAJECTDB_BIND")
        .unwrap_or_else(|| "127.0.0.1:4318".into());
    let pg_bind = parsed
        .val_or_env("--pg-bind", "TRAJECTDB_PG_BIND")
        .unwrap_or_else(|| "127.0.0.1:5432".into());
    if !is_loopback_bind(&bind) || !is_loopback_bind(&pg_bind) {
        return Err(DbError::InvalidArgument(
            "quickstart binds to loopback only for safety; use 'trajectdb serve' with TLS + API keys for network binds".into(),
        ));
    }

    let db = open_local_sql(&parsed, &data_dir)?;
    if parsed.bool_or_env(
        "--allow-private-stream-brokers",
        "TRAJECTDB_ALLOW_PRIVATE_STREAM_BROKERS",
    ) {
        db.set_allow_private_stream_brokers(true);
    }
    if !parsed.bool_or_env("--no-seed", "TRAJECTDB_NO_SEED")
        && db.stats()?.total_spans == 0
    {
        let base_ns = now_unix_nanos().saturating_sub(60_000_000_000);
        let sys_prompt = "You are a Frontier AI Software Engineering & Voice Agent powered by TrajectDB. \
                          Always verify SQL queries, cite tool outputs, and respect latency SLAs.";
        let mut seed_spans = Vec::new();
        let projects = ["proj_futureagi", "proj_voice_ops"];
        let regions = ["us-east", "us-west", "eu-central"];
        let models = ["claude-4-sonnet", "gpt-5", "gemini-2.5-pro"];
        for t_idx in 0..6u64 {
            let tid = TraceId::new_random();
            let root_id = SpanId::new_random();
            let proj = projects[(t_idx as usize) % projects.len()];
            let reg = regions[(t_idx as usize) % regions.len()];
            let model = models[(t_idx as usize) % models.len()];
            let mut msgs = vec![ChatMessage::new("system", sys_prompt)];
            for step in 0..4u32 {
                msgs.push(ChatMessage::new(
                    "user",
                    format!("Step {step}: analyze latency spike in {reg} for {proj}"),
                ));
                let mut attrs = BTreeMap::new();
                attrs.insert("project_id".into(), JsonValue::String(proj.into()));
                attrs.insert("environment".into(), JsonValue::String("production".into()));
                attrs.insert("prompt_name".into(), JsonValue::String("incident_triage".into()));
                attrs.insert("prompt_version".into(), JsonValue::String("v3".into()));
                attrs.insert("tenant.region".into(), JsonValue::String(reg.into()));
                attrs.insert("flag.canary".into(), JsonValue::Bool(t_idx % 2 == 0));
                attrs.insert("ttft_ms".into(), JsonValue::Float(95.0 + (step as f64) * 18.0));
                for k in 0..32usize {
                    attrs.insert(
                        format!("telemetry.metric_{k:02}"),
                        JsonValue::Float(((t_idx as usize * 11 + k) % 100) as f64),
                    );
                }
                let is_mcp = step == 1;
                let sp = Span {
                    trace_id: tid,
                    span_id: if step == 0 {
                        root_id
                    } else {
                        SpanId::new_random()
                    },
                    parent_span_id: if step == 0 { None } else { Some(root_id) },
                    user_id: format!("user_{}", (t_idx % 3) + 1),
                    conversation_id: format!("sess_{}", (t_idx % 2) + 1),
                    session_id: format!("sess_{}", (t_idx % 2) + 1),
                    agent_name: if t_idx % 2 == 0 {
                        "TriageAgent".into()
                    } else {
                        "VoiceCopilot".into()
                    },
                    name: if is_mcp {
                        "mcp.query_metrics".into()
                    } else {
                        format!("llm.turn_{step}")
                    },
                    kind: if is_mcp { SpanKind::Mcp } else { SpanKind::Llm },
                    model: model.into(),
                    tool_name: if is_mcp {
                        "trajectdb_query_sql".into()
                    } else {
                        String::new()
                    },
                    start_ns: base_ns + (t_idx * 5 + step as u64) * 1_000_000_000,
                    end_ns: base_ns
                        + (t_idx * 5 + step as u64) * 1_000_000_000
                        + (140 + step as u64 * 45) * 1_000_000,
                    status: if t_idx == 5 && step == 1 {
                        SpanStatus::Error
                    } else {
                        SpanStatus::Ok
                    },
                    input_tokens: 900 + step as u64 * 250,
                    output_tokens: 210 + step as u64 * 40,
                    cost_usd: 0.004 + (step as f64) * 0.0015,
                    step_index: step,
                    input_messages: msgs.clone(),
                    output_text: if is_mcp {
                        "Returned 12 p95 latency buckets cleanly".into()
                    } else {
                        format!("Root cause isolated in {reg}; timeout retry threshold tuned.")
                    },
                    attributes: attrs,
                    ..Span::default()
                };
                seed_spans.push(sp);
                msgs.push(ChatMessage::new(
                    "assistant",
                    format!("Completed step {step} analysis cleanly."),
                ));
            }
            let _ = db.put_score(EvalScore {
                score_id: format!("qs_score_{t_idx}"),
                trace_id: tid,
                span_id: None,
                name: "groundedness".into(),
                value_num: Some(if t_idx == 5 { 0.42 } else { 0.94 }),
                value_bool: Some(t_idx != 5),
                value_cat: None,
                source: ScoreSource::LlmJudge,
                evaluator_version: "judge-v3".into(),
                rationale: "Verified against tool outputs".into(),
                experiment_id: if t_idx < 3 {
                    "exp_baseline".into()
                } else {
                    "exp_v3_candidate".into()
                },
                dataset_item_id: format!("item_{}", t_idx % 3),
                created_ns: now_unix_nanos(),
                version_ns: now_unix_nanos(),
            });
        }
        db.ingest_spans(seed_spans)?;
        let _ = db.put_memory(MemoryRecord {
            memory_id: "mem_quickstart_01".into(),
            tier: MemoryTier::Procedural,
            user_id: "user_1".into(),
            agent_name: "TriageAgent".into(),
            conversation_id: "sess_1".into(),
            content: "Always check attribute_catalog and P95(duration_ms) by tenant.region before scaling replicas.".into(),
            confidence: 0.96,
            salience: 0.92,
            valid_from_ns: base_ns,
            valid_until_ns: None,
            superseded_by: None,
            source_trace_id: None,
            source_span_id: None,
            tags: vec!["quickstart".into(), "ops".into()],
            edges: Vec::new(),
            attributes: BTreeMap::new(),
            recorded_ns: base_ns,
        });
        db.flush()?;
    }

    install_signal_handlers();
    let qs_shutdown = Arc::new(AtomicBool::new(false));
    let qs_cdc_shutdown = Arc::new(AtomicBool::new(false));
    let qs_stream_handle = db.spawn_stream_consumers(qs_shutdown.clone());
    let qs_cdc_sink_handle = db.spawn_cdc_sink_worker(qs_cdc_shutdown.clone());
    let mut http_cfg = HttpServerConfig::new(&bind);
    http_cfg.workers = 8;
    http_cfg.allowed_origins = parsed
        .val_or_env("--cors-allowed-origins", "TRAJECTDB_CORS_ALLOWED_ORIGINS")
        .map(|s| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
        .unwrap_or_default();
    http_cfg.allowed_hosts = parsed
        .val_or_env("--allowed-hosts", "TRAJECTDB_ALLOWED_HOSTS")
        .map(|s| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
        .unwrap_or_default();
    let http_srv = spawn_server_with_config(db.clone(), http_cfg)?;
    let pg_cfg = PgWireConfig::new(&pg_bind);
    let pg_srv = spawn_pgwire_server_with_config(db.clone(), pg_cfg).ok();

    println!("=========================================================================");
    println!("  TrajectDB v{} Quickstart LIVE!", env!("CARGO_PKG_VERSION"));
    println!("=========================================================================");
    println!("  Web Console & Autocomplete : http://{}/ui", http_srv.addr);
    println!("  OTLP/HTTP Endpoint         : http://{}/v1/traces", http_srv.addr);
    println!("  ClickHouse HTTP Drop-In    : http://{}/?query=SELECT+COUNT(*)+FROM+observations", http_srv.addr);
    println!("  Live Autocomplete API      : http://{}/api/v1/autocomplete?prefix=pro", http_srv.addr);
    println!("  Native MCP Server          : http://{}/mcp", http_srv.addr);
    if let Some(ref pg) = pg_srv {
        println!("  PostgreSQL Wire (psql)     : psql \"host=127.0.0.1 port={} dbname=trajectdb\"", pg.addr.rsplit_once(':').map(|(_, p)| p).unwrap_or("5432"));
    }
    println!("  Data Directory             : {}", data_dir.display());
    println!("=========================================================================");
    println!("  Press Ctrl+C to stop cleanly.");

    while !SIGNAL_STOP.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(100));
    }
    qs_shutdown.store(true, Ordering::Release);
    db.cancel_cdc_dlq_replays();
    http_srv.begin_drain();
    if let Some(pg) = pg_srv {
        pg.stop();
    }
    http_srv.stop();
    let _ = qs_stream_handle.join();
    qs_cdc_shutdown.store(true, Ordering::Release);
    db.notify_cdc_sink_worker();
    let _ = qs_cdc_sink_handle.join();
    let _ = db.flush();
    Ok(())
}

// Internal synchronous SDK protocol: stdin is a duplicate of the parent's lock file,
// not a flag to skip locking. A fresh descriptor must contend just like ordinary pack.
#[cfg(unix)]
fn cmd_embedded_bundle(args: &[String]) -> Result<()> {
    use std::os::fd::AsFd;
    use trajectdb::storage::bundle::LockedBundle;

    let (action, target, work_dir) = match args {
        [action, target] if action == "embedded-open" => (action.as_str(), target.as_str(), None),
        [action, target, work_dir] => (action.as_str(), target.as_str(), Some(work_dir.as_str())),
        _ => {
            return Err(DbError::InvalidArgument(
                "expected a bundle and work directory".into(),
            ));
        }
    };
    let lock = io::stdin().as_fd().try_clone_to_owned()?;
    let bundle = LockedBundle::acquire(Path::new(target), Some(lock.into()))?;
    match action {
        "embedded-open" => {
            if let Some(dir) = work_dir {
                bundle.unpack_if_present(Path::new(dir))?;
            } else {
                let prepared = bundle.prepare_workspace()?;
                let display = bundle.display_entry(&prepared);
                let work_str = display.to_str().ok_or_else(|| {
                    DbError::Storage(format!(
                        "prepared workspace path '{}' is not valid UTF-8",
                        display.display()
                    ))
                })?;
                println!(
                    "{}",
                    JsonValue::String(work_str.to_owned()).to_canonical_string()
                );
            }
        }
        "embedded-pack" => {
            let dir = work_dir.ok_or_else(|| {
                DbError::InvalidArgument("embedded-pack requires a work directory".into())
            })?;
            bundle.pack(Path::new(dir))?;
        }
        "embedded-retire" => {
            let dir = work_dir.ok_or_else(|| {
                DbError::InvalidArgument("embedded-retire requires a work directory".into())
            })?;
            let work_path = Path::new(dir);
            if !bundle.is_owned_ready_workspace(work_path) {
                return Err(DbError::InvalidArgument(format!(
                    "refusing to retire path '{}' outside bundle workspace",
                    work_path.display()
                )));
            }
            if work_path.try_exists()? {
                bundle.retire_workspace(work_path)?;
            }
        }
        other => {
            return Err(DbError::InvalidArgument(format!(
                "unknown embedded bundle action '{other}'"
            )));
        }
    }
    Ok(())
}

/// Cross-platform embedded `.tdb` bundle lock holder session (Windows `LockFileEx` and Unix `flock`).
/// Holds `LockedBundle` alive for the lifetime of the parent process (watching stdin EOF so a parent
/// crash releases the kernel lock immediately) and serves atomic `PACK` / `CLOSE` control messages.
fn cmd_embedded_session(args: &[String]) -> Result<()> {
    use trajectdb::storage::bundle::LockedBundle;

    let (target, external_work_dir, control_dir) = match args {
        [target, control_dir] => (target.as_str(), None, control_dir.as_str()),
        [target, work_dir, control_dir] => {
            (target.as_str(), Some(work_dir.as_str()), control_dir.as_str())
        }
        _ => {
            return Err(DbError::InvalidArgument(
                "usage: trajectdb embedded-session <target.tdb> [<work_dir>] <control_dir>".into(),
            ));
        }
    };
    let target_path = Path::new(target);
    let ctrl_path = Path::new(control_dir);
    fs::create_dir_all(ctrl_path)?;

    let write_res = |seq: u64, content: &str| -> Result<()> {
        let tmp = ctrl_path.join(format!(".res.{seq}.tmp"));
        let dst = ctrl_path.join(format!("res.{seq}"));
        fs::write(&tmp, content.as_bytes())?;
        fs::rename(&tmp, &dst)?;
        Ok(())
    };

    let (bundle, work_path, owns_workspace) = match external_work_dir {
        Some(work_dir) => {
            let work_path = PathBuf::from(work_dir);
            let bundle = match LockedBundle::acquire(target_path, None)
                .and_then(|b| b.unpack_if_present(&work_path).map(|()| b))
            {
                Ok(b) => {
                    write_res(0, "OK")?;
                    b
                }
                Err(e) => {
                    let _ = write_res(0, &format!("ERR:{e}"));
                    std::process::exit(1);
                }
            };
            (bundle, work_path, false)
        }
        None => {
            let opened = LockedBundle::acquire(target_path, None).and_then(|b| {
                let work = b.prepare_workspace()?;
                let display = b.display_entry(&work);
                let work_str = display
                    .to_str()
                    .ok_or_else(|| {
                        DbError::Storage(format!(
                            "prepared workspace path '{}' is not valid UTF-8",
                            display.display()
                        ))
                    })?
                    .to_owned();
                Ok((b, work, work_str))
            });
            match opened {
                Ok((b, work, work_str)) => {
                    let encoded = JsonValue::String(work_str).to_canonical_string();
                    write_res(0, &format!("OK:{encoded}"))?;
                    (b, work, true)
                }
                Err(e) => {
                    let _ = write_res(0, &format!("ERR:{e}"));
                    std::process::exit(1);
                }
            }
        }
    };

    // Parent liveness watchdog: when parent closes stdin or crashes, exit immediately so the OS
    // releases LockFileEx/flock on the bundle sidecar while leaving any owned workspace in place
    // for crash recovery on the next open.
    thread::spawn(|| {
        let mut stdin = io::stdin();
        let mut buf = [0u8; 64];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => std::process::exit(0),
                Ok(_) => {}
            }
        }
    });

    let mut seq = 1u64;
    loop {
        let req_path = ctrl_path.join(format!("req.{seq}"));
        match fs::read_to_string(&req_path) {
            Ok(cmd_raw) => {
                let _ = fs::remove_file(&req_path);
                let cmd = cmd_raw.trim();
                match cmd {
                    "PACK" => match bundle.pack(&work_path) {
                        Ok(_) => {
                            let _ = write_res(seq, "OK");
                        }
                        Err(e) => {
                            let _ = write_res(seq, &format!("ERR:{e}"));
                        }
                    },
                    "CLOSE" => {
                        let retire_res = if owns_workspace && work_path.exists() {
                            bundle.retire_workspace(&work_path)
                        } else {
                            Ok(())
                        };
                        // Release the lock before replying so a reopen right after
                        // `close()` returns never sees "already locked".
                        drop(bundle);
                        match retire_res {
                            Ok(()) => {
                                let _ = write_res(seq, "OK");
                                std::process::exit(0);
                            }
                            Err(e) => {
                                let _ = write_res(seq, &format!("ERR:{e}"));
                                std::process::exit(1);
                            }
                        }
                    }
                    other => {
                        let _ = write_res(seq, &format!("ERR:unknown session command '{other}'"));
                    }
                }
                seq += 1;
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

fn cmd_pack(args: &[String]) -> Result<()> {
    if args.len() != 2 {
        return Err(DbError::InvalidArgument(
            "usage: trajectdb pack <src_data_dir> <out_file.tdb>".into(),
        ));
    }
    let stats = trajectdb::pack_dir_to_tdb(&args[0], &args[1])?;
    println!(
        "Packed {} files ({} B raw archive -> {} B, {:.2}x) into {} [blake3={}]",
        stats.file_count,
        stats.raw_bytes,
        stats.compressed_bytes,
        stats.ratio,
        args[1],
        stats.blake3_hex
    );
    Ok(())
}

fn cmd_unpack(args: &[String]) -> Result<()> {
    if args.len() != 2 {
        return Err(DbError::InvalidArgument(
            "usage: trajectdb unpack <in_file.tdb> <dst_data_dir>".into(),
        ));
    }
    let stats = trajectdb::unpack_tdb_to_dir(&args[0], &args[1])?;
    println!(
        "Unpacked {} files ({} B -> {} B raw archive) into {} [blake3={} VERIFIED]",
        stats.file_count,
        stats.compressed_bytes,
        stats.raw_bytes,
        args[1],
        stats.blake3_hex
    );
    Ok(())
}

/// Resolve a workspace that an open of a `.tdb` file refuses: report it, pack it into the bundle
/// after verifying it, or move it out of the recovery namespace. Nothing is deleted.
fn cmd_embedded_recover(args: &[String]) -> Result<()> {
    use trajectdb::storage::bundle::{
        ADOPT_SETTLE, adopt_legacy_workspace, inspect_workspaces, set_aside_workspace,
    };

    match args {
        [bundle, action] if action == "--inspect" => {
            println!("{}", inspect_workspaces(Path::new(bundle))?);
        }
        [bundle, action, dir] if action == "--adopt" => {
            println!(
                "{}",
                adopt_legacy_workspace(Path::new(bundle), Path::new(dir), ADOPT_SETTLE)?
            );
        }
        [bundle, action, dir] if action == "--discard" => {
            let moved = set_aside_workspace(Path::new(bundle), Path::new(dir))?;
            println!(
                "Moved '{dir}' to '{}'. Nothing was deleted and '{bundle}' is unchanged.",
                moved.display()
            );
        }
        _ => {
            return Err(DbError::InvalidArgument(
                "usage: trajectdb embedded-recover <file.tdb> (--inspect | --adopt <dir> | --discard <dir>)"
                    .into(),
            ));
        }
    }
    Ok(())
}

fn print_pg_mirror_usage() {
    println!(
        "USAGE:\n  trajectdb pg-mirror [OPTIONS]\n\n\
         Native pure-Rust PostgreSQL Logical Replication (`pgoutput`) CDC Mirror.\n\
         Mirrors PostgreSQL OLTP tables into TrajectDB ReplacingMergeTree `.ctseg` tables\n\
         with zero PeerDB / Debezium / Temporal containers.\n\n\
         OPTIONS:\n\
           --pg-dsn URI                 PostgreSQL DSN (or env TRAJECTDB_PG_DSN; prefer env to avoid argv exposure)\n\
           --pg-host HOST               PostgreSQL host (or env TRAJECTDB_PG_HOST)\n\
           --pg-port PORT               PostgreSQL port (default: 5432)\n\
           --pg-db NAME                 PostgreSQL database (or env TRAJECTDB_PG_DB)\n\
           --pg-user USER               PostgreSQL user (or env TRAJECTDB_PG_USER)\n\
           --pg-tls-mode MODE           disable|prefer|require|verify-ca|verify-full (default: prefer; require/verify-ca/verify-full and prefer on TLS upgrade all enforce verify-full via rustls)\n\
           --pg-ca-cert PEM             Optional CA certificate PEM for PostgreSQL TLS verification\n\
           --pg-tls-server-name HOST    Optional TLS SNI hostname override for PostgreSQL STARTTLS\n\
           --slot NAME                  Logical replication slot name [a-z0-9_] (or env TRAJECTDB_PG_SLOT)\n\
           --publication NAME           PostgreSQL publication name (or env TRAJECTDB_PG_PUBLICATION)\n\
           --tables CSV                 Comma-separated schema.table allowlist (default: all tables in publication)\n\
           --target-url URL             TrajectDB Coordinator/Node HTTP(S) URL (or env TRAJECTDB_PG_TARGET_URL)\n\
           --target-database DB         Optional TrajectDB database name\n\
           --target-prefix PFX          Optional destination table name prefix\n\
           --target-ca-cert PEM         Optional CA certificate PEM for HTTPS TrajectDB sink\n\
           --target-client-cert PEM     Optional mTLS client certificate PEM for HTTPS TrajectDB sink\n\
           --target-client-key PEM      Optional mTLS client private key PEM for HTTPS TrajectDB sink\n\
           --data DIR                   Local/embedded TrajectDB data directory (alternative to --target-url)\n\
           --api-key-file PATH          File containing TrajectDB Bearer API key (or env TRAJECTDB_API_KEY)\n\
           --compat-columns MODE        peerdb (_peerdb_version/_peerdb_is_deleted) | native (default: peerdb)\n\
           --auto-create-publication    Create publication automatically if absent\n\
           --ignore-truncate            Ignore PostgreSQL TRUNCATE events (preserve archive rows)\n\
           --checkpoint PATH            Durable PGCD01 checkpoint path (default: ./pg_mirror_<slot>.pgcd)\n\
           --object-store URI           Optional GCS/S3/file:// object store for remote checkpoint backup\n\
           --object-store-prefix P      Optional object store prefix (default: trajectdb)\n\
           --gcs-use-gcloud-auth        Allow local-dev gcloud auth print-access-token fallback for GCS\n\
           --kms-key-file PATH          KMS master key file for encrypted checkpoints (or --kms-key-env)\n\
           --flush-interval-ms N        Micro-batch flush interval in ms (default: 250)\n\
           --flush-max-rows N           Max rows per WAL batch before flushing (default: 4096)\n\
           --max-tx-buffer-mb N         Hard cap on buffered bytes per uncommitted TX in MiB when spill is disabled (default: 64)\n\
           --max-tx-buffer-ops N        Buffered ops cap per TX before spilling (or fatal abort if spill=0) (default: 250000)\n\
           --tx-spill-threshold-mb N    Spill uncommitted TXs to disk above N MiB (default: 32; 0 disables spill; env TRAJECTDB_PG_TX_SPILL_THRESHOLD_MB)\n\
           --max-tx-spill-mb N          Hard disk spill ceiling per TX in MiB (default: 4096; env TRAJECTDB_PG_MAX_TX_SPILL_MB)\n\
           --status-interval-secs N     StandbyStatusUpdate heartbeat interval in secs (default: 10)\n\
           --heartbeat-interval-secs N  Optional pg_logical_emit_message heartbeat interval in secs (env TRAJECTDB_PG_HEARTBEAT_INTERVAL_SECS)\n\
           --pgoutput-messages          Enable pgoutput logical decoding messages ('M') (auto-enabled with --heartbeat-interval-secs)\n\
           --max-slot-lag-mb N          WAL lag alert threshold in MiB (default: 4096)\n\
           --max-slot-lag-hard-abort-mb N  WAL lag ceiling in MiB. Stops the mirror, leaving WAL retained by the slot (env TRAJECTDB_PG_MAX_SLOT_LAG_HARD_ABORT_MB)\n\
           --metrics-bind ADDR          Optional HTTP bind for /metrics, /readyz, /health, /healthz, /status\n\
           --allow-private-endpoints    Allow RFC1918/loopback PG & TrajectDB endpoints (VPC/local dev)\n\
           --rebootstrap NEW_SLOT       Reset mirror targets with a new, unused slot, leaving --slot untouched (use a fresh checkpoint)\n\
           --allow-rebootstrap-on-missing-checkpoint  Explicitly drop an existing slot, truncate mirrored tables, and re-snapshot if checkpoint is missing\n\
           --max-copy-row-mb N          Largest snapshot/backfill COPY row in MiB of wire text, 1..=128, at most 64 with --target-url or --snapshot-parallelism above 1; each snapshot worker holds about 6x this in memory, and the local sink stores at most 128 MiB of JSON-encoded row (default: 64; env TRAJECTDB_PG_MAX_COPY_ROW_MB)\n\
           --clear-halt                 Delete the halt marker left by a row the mirror could not copy, then start (pass once; command line only)\n\
           --pgoutput-proto-version N   pgoutput protocol version 1|2|3|4 (default: 1; env TRAJECTDB_PG_PGOUTPUT_PROTO_VERSION)\n\
           --pgoutput-streaming         Stream large transactions, raising pgoutput to at least v2 (env TRAJECTDB_PG_PGOUTPUT_STREAMING)\n\
           --pgoutput-two-phase         Decode two-phase commit, raising pgoutput to at least v3 (env TRAJECTDB_PG_PGOUTPUT_TWO_PHASE)\n\
           --publish-via-partition-root Publish partitioned tables via partition root (env TRAJECTDB_PG_PUBLISH_VIA_PARTITION_ROOT)\n\
           --snapshot-parallelism N     Parallel CTID EXPORT_SNAPSHOT worker count (default: 1; env TRAJECTDB_PG_SNAPSHOT_PARALLELISM)\n\
           --error-policy MODE          Row poison-pill policy: fail-closed|dead-letter (default: fail-closed; env TRAJECTDB_PG_ERROR_POLICY)\n\
           --dlq-table NAME             Dead-letter queue table name when --error-policy dead-letter (default: _trajectdb_cdc_dlq; env TRAJECTDB_PG_DLQ_TABLE)\n\
           --table-route-override SPEC  Comma-separated schema.table=dest_table route overrides (env TRAJECTDB_PG_TABLE_ROUTE_OVERRIDES)\n\
           --verify-parity              Run one-shot PG vs TrajectDB live row-count parity check and exit\n\
           --verify-parity-deep         Run one-shot 256-bit cryptographic deep row-level parity check and exit\n\
           --heal-drift                 When combined with --verify-parity-deep, surgically heal drifted tables and re-verify\n"
    );
}

fn cmd_pg_mirror(args: &[String]) -> Result<()> {
    use trajectdb::crypto::tls::TlsClientConfig;
    use trajectdb::streaming::pg_cdc::{
        format_pg_lsn, spawn_pg_mirror_metrics_server, LocalTrajectDbSink, PgCdcCompatColumns,
        PgCdcErrorPolicy, PgCdcSink, PgMirrorConfig, PgMirrorRunner, PgTlsMode,
        RemoteHttpTrajectDbSink, DEFAULT_PG_CDC_DLQ_TABLE,
    };
    use trajectdb::streaming::{NetworkEndpointPolicy, SecretString};

    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_pg_mirror_usage();
        return Ok(());
    }

    let parsed = ParsedArgs::parse(
        args,
        &[
            "--pg-dsn",
            "--pg-host",
            "--pg-port",
            "--pg-db",
            "--pg-user",
            "--pg-tls-mode",
            "--pg-ca-cert",
            "--pg-tls-server-name",
            "--slot",
            "--rebootstrap",
            "--publication",
            "--tables",
            "--target-url",
            "--target-database",
            "--target-prefix",
            "--target-ca-cert",
            "--target-client-cert",
            "--target-client-key",
            "--data",
            "--data-dir",
            "--api-key-file",
            "--compat-columns",
            "--checkpoint",
            "--object-store",
            "--object-store-dir",
            "--object-store-prefix",
            "--s3-endpoint",
            "--s3-bucket",
            "--s3-region",
            "--s3-access-key-env",
            "--s3-secret-key-env",
            "--s3-session-token-env",
            "--s3-creds-file",
            "--s3-ca-cert",
            "--gcs-endpoint",
            "--gcs-ca-cert",
            "--gcs-access-token",
            "--kms-key-file",
            "--kms-key-env",
            "--flush-interval-ms",
            "--flush-max-rows",
            "--max-tx-buffer-mb",
            "--max-tx-buffer-ops",
            "--tx-spill-threshold-mb",
            "--max-tx-spill-mb",
            "--status-interval-secs",
            "--heartbeat-interval-secs",
            "--max-slot-lag-mb",
            "--max-slot-lag-hard-abort-mb",
            "--max-copy-row-mb",
            "--pgoutput-proto-version",
            "--snapshot-parallelism",
            "--error-policy",
            "--dlq-table",
            "--table-route-override",
            "--metrics-bind",
            "--health-bind",
        ],
        &[
            "--auto-create-publication",
            "--ignore-truncate",
            "--allow-private-endpoints",
            "--allow-rebootstrap-on-missing-checkpoint",
            "--clear-halt",
            "--verify-parity",
            "--verify-parity-deep",
            "--heal-drift",
            "--gcs-use-gcloud-auth",
            "--pgoutput-messages",
            "--pgoutput-streaming",
            "--pgoutput-two-phase",
            "--publish-via-partition-root",
        ],
    )?;

    if parsed.bools.contains("--heal-drift") && !parsed.bools.contains("--verify-parity-deep") {
        return Err(DbError::InvalidArgument(
            "--heal-drift requires --verify-parity-deep".into(),
        ));
    }

    let slot = parsed
        .val_or_env("--slot", "TRAJECTDB_PG_SLOT")
        .ok_or_else(|| {
            DbError::InvalidArgument("pg-mirror requires --slot NAME (or TRAJECTDB_PG_SLOT)".into())
        })?;
    // `--rebootstrap NEW_SLOT` mirrors through an unused replacement slot and leaves `--slot`
    // in PostgreSQL. The default checkpoint path and object-store key follow the new slot.
    let replacement = parsed.val("--rebootstrap");
    if replacement.as_deref() == Some(slot.as_str()) {
        return Err(DbError::InvalidArgument(
            "--rebootstrap requires a different, unused slot than --slot".into(),
        ));
    }
    let replacing = replacement.is_some();
    let slot = replacement.unwrap_or(slot);
    let publication = parsed
        .val_or_env("--publication", "TRAJECTDB_PG_PUBLICATION")
        .ok_or_else(|| {
            DbError::InvalidArgument(
                "pg-mirror requires --publication NAME (or TRAJECTDB_PG_PUBLICATION)".into(),
            )
        })?;
    let checkpoint_path = PathBuf::from(
        parsed
            .val_or_env("--checkpoint", "TRAJECTDB_PG_CHECKPOINT")
            .unwrap_or_else(|| format!("pg_mirror_{slot}.pgcd")),
    );

    let mut cfg = if let Some(dsn) = parsed.val_or_env("--pg-dsn", "TRAJECTDB_PG_DSN") {
        PgMirrorConfig::from_dsn(&dsn, slot.clone(), publication.clone(), checkpoint_path)?
    } else {
        let host = parsed
            .val_or_env("--pg-host", "TRAJECTDB_PG_HOST")
            .ok_or_else(|| {
                DbError::InvalidArgument(
                    "pg-mirror requires --pg-dsn (or TRAJECTDB_PG_DSN) or --pg-host".into(),
                )
            })?;
        let port: u16 = match parsed.val_or_env("--pg-port", "TRAJECTDB_PG_PORT") {
            Some(s) => s.trim().parse::<u16>().map_err(|_| {
                DbError::InvalidArgument(format!("invalid --pg-port '{s}' (expected 1..=65535)"))
            })?,
            None => 5432,
        };
        let db = parsed
            .val_or_env("--pg-db", "TRAJECTDB_PG_DB")
            .unwrap_or_else(|| "postgres".into());
        let user = parsed
            .val_or_env("--pg-user", "TRAJECTDB_PG_USER")
            .unwrap_or_else(|| "postgres".into());
        let pwd = env::var("TRAJECTDB_PG_PASSWORD").unwrap_or_default();
        PgMirrorConfig::new(host, port, db, user, pwd, slot.clone(), publication.clone(), checkpoint_path)
    };
    if let Ok(env_pwd) = env::var("TRAJECTDB_PG_PASSWORD")
        && !env_pwd.is_empty()
        && cfg.pg_password.is_empty()
    {
        cfg.pg_password = SecretString::new(env_pwd);
    }

    if let Some(mode) = parsed.val_or_env("--pg-tls-mode", "TRAJECTDB_PG_TLS_MODE") {
        cfg.pg_tls_mode = PgTlsMode::parse(&mode)?;
    }
    if let Some(ca) = parsed.val_or_env("--pg-ca-cert", "TRAJECTDB_PG_CA_CERT") {
        cfg.pg_tls_config = Some(TlsClientConfig::from_pem_files_tls12_plus(Some(Path::new(&ca)))?);
    }
    if let Some(sni) = parsed.val_or_env("--pg-tls-server-name", "TRAJECTDB_PG_TLS_SERVER_NAME")
        && !sni.trim().is_empty()
    {
        cfg.pg_tls_server_name = Some(sni.trim().to_string());
    }
    if let Some(tables_csv) = parsed.val_or_env("--tables", "TRAJECTDB_PG_TABLES") {
        cfg.tables = tables_csv
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
    }
    if let Some(pfx) = parsed.val_or_env("--target-prefix", "TRAJECTDB_PG_TARGET_PREFIX")
        && !pfx.is_empty()
    {
        cfg.target_table_prefix = Some(pfx);
    }
    if let Some(compat) = parsed.val_or_env("--compat-columns", "TRAJECTDB_PG_COMPAT_COLUMNS") {
        cfg.compat_columns = PgCdcCompatColumns::parse(&compat)?;
    }
    cfg.auto_create_publication = parsed.bool_or_env(
        "--auto-create-publication",
        "TRAJECTDB_PG_AUTO_CREATE_PUBLICATION",
    );
    if parsed.bool_or_env("--ignore-truncate", "TRAJECTDB_PG_IGNORE_TRUNCATE") {
        cfg.apply_truncate = false;
    }
    if let Some(raw) = parsed.val("--flush-interval-ms") {
        let ms = raw.trim().parse::<u64>().map_err(|_| {
            DbError::InvalidArgument(format!("invalid --flush-interval-ms '{raw}' (expected integer ms)"))
        })?;
        cfg.flush_interval = Duration::from_millis(ms.max(10));
    }
    if let Some(raw) = parsed.val("--flush-max-rows") {
        let rows = raw.trim().parse::<usize>().map_err(|_| {
            DbError::InvalidArgument(format!("invalid --flush-max-rows '{raw}' (expected positive integer)"))
        })?;
        cfg.flush_max_rows = rows.max(1);
    }
    if let Some(raw) = parsed.val_or_env("--max-tx-buffer-mb", "TRAJECTDB_PG_MAX_TX_BUFFER_MB") {
        let mb = raw.trim().parse::<usize>().map_err(|_| {
            DbError::InvalidArgument(format!("invalid --max-tx-buffer-mb '{raw}' (expected positive integer MiB)"))
        })?;
        cfg.max_tx_buffer_bytes = mb.max(1).saturating_mul(1024 * 1024);
    }
    if let Some(raw) = parsed.val_or_env("--max-tx-buffer-ops", "TRAJECTDB_PG_MAX_TX_BUFFER_OPS") {
        let ops = raw.trim().parse::<usize>().map_err(|_| {
            DbError::InvalidArgument(format!("invalid --max-tx-buffer-ops '{raw}' (expected positive integer)"))
        })?;
        cfg.max_tx_buffer_ops = ops.max(1);
    }
    // Enable spill-to-disk by default in `pg-mirror` (32 MiB threshold, 4 GiB cap) so large
    // transactions > 250k ops or > 64 MiB apply cleanly instead of failing; pass 0 to disable.
    cfg.tx_spill_threshold_bytes = Some(32 * 1024 * 1024);
    if let Some(raw) =
        parsed.val_or_env("--tx-spill-threshold-mb", "TRAJECTDB_PG_TX_SPILL_THRESHOLD_MB")
    {
        let mb = raw.trim().parse::<usize>().map_err(|_| {
            DbError::InvalidArgument(format!(
                "invalid --tx-spill-threshold-mb '{raw}' (expected integer MiB)"
            ))
        })?;
        cfg.tx_spill_threshold_bytes = if mb == 0 {
            None
        } else {
            Some(mb.saturating_mul(1024 * 1024))
        };
    }
    if let Some(raw) = parsed.val_or_env("--max-tx-spill-mb", "TRAJECTDB_PG_MAX_TX_SPILL_MB") {
        let mb = raw.trim().parse::<u64>().map_err(|_| {
            DbError::InvalidArgument(format!(
                "invalid --max-tx-spill-mb '{raw}' (expected positive integer MiB)"
            ))
        })?;
        cfg.max_tx_spill_bytes = mb.max(1).saturating_mul(1024 * 1024);
    }
    if let Some(raw) = parsed.val("--status-interval-secs") {
        let secs = raw.trim().parse::<u64>().map_err(|_| {
            DbError::InvalidArgument(format!("invalid --status-interval-secs '{raw}' (expected positive integer secs)"))
        })?;
        cfg.status_interval = Duration::from_secs(secs.max(1));
    }
    if let Some(raw) = parsed.val("--max-slot-lag-mb") {
        let mb = raw.trim().parse::<u64>().map_err(|_| {
            DbError::InvalidArgument(format!("invalid --max-slot-lag-mb '{raw}' (expected integer MiB)"))
        })?;
        cfg.max_slot_lag_bytes = Some(mb.saturating_mul(1024 * 1024));
    }
    if let Some(raw) =
        parsed.val_or_env("--max-slot-lag-hard-abort-mb", "TRAJECTDB_PG_MAX_SLOT_LAG_HARD_ABORT_MB")
    {
        let mb = raw.trim().parse::<u64>().map_err(|_| {
            DbError::InvalidArgument(format!(
                "invalid --max-slot-lag-hard-abort-mb '{raw}' (expected integer MiB)"
            ))
        })?;
        if mb > 0 {
            cfg.max_slot_lag_hard_abort_bytes = Some(mb.saturating_mul(1024 * 1024));
        }
    }
    if let Some(raw) =
        parsed.val_or_env("--heartbeat-interval-secs", "TRAJECTDB_PG_HEARTBEAT_INTERVAL_SECS")
    {
        let secs = raw.trim().parse::<u64>().map_err(|_| {
            DbError::InvalidArgument(format!(
                "invalid --heartbeat-interval-secs '{raw}' (expected integer secs)"
            ))
        })?;
        if secs > 0 {
            cfg.heartbeat_interval = Some(Duration::from_secs(secs));
            cfg.pgoutput_messages = true;
        }
    }
    if parsed.bool_or_env("--pgoutput-messages", "TRAJECTDB_PG_PGOUTPUT_MESSAGES") {
        cfg.pgoutput_messages = true;
    }
    cfg.rebootstrap = replacing;
    cfg.allow_rebootstrap_on_missing_checkpoint = parsed.bool_or_env(
        "--allow-rebootstrap-on-missing-checkpoint",
        "TRAJECTDB_PG_ALLOW_REBOOTSTRAP_ON_MISSING_CHECKPOINT",
    );
    // One-shot: no environment mapping, so a supervisor's persistent settings cannot clear
    // every new halt marker on each restart.
    cfg.clear_halt = parsed.bools.contains("--clear-halt");
    if let Some(raw) = parsed.val_or_env("--max-copy-row-mb", "TRAJECTDB_PG_MAX_COPY_ROW_MB") {
        let mb = raw.trim().parse::<usize>().map_err(|_| {
            DbError::InvalidArgument(format!(
                "invalid --max-copy-row-mb '{raw}' (expected integer MiB, 1..=128)"
            ))
        })?;
        if !(1..=128).contains(&mb) {
            return Err(DbError::InvalidArgument(format!(
                "--max-copy-row-mb must be 1..=128 MiB, got {mb}"
            )));
        }
        // The HTTP sink sends each row in a request body of at most 64 MiB, so a larger COPY
        // row could be read but never stored.
        if mb > 64
            && parsed
                .val_or_env("--target-url", "TRAJECTDB_PG_TARGET_URL")
                .is_some()
        {
            return Err(DbError::InvalidArgument(format!(
                "--max-copy-row-mb {mb} needs a local --data sink; with --target-url the limit is at most 64 MiB"
            )));
        }
        cfg.max_copy_row_bytes = mb * 1024 * 1024;
    }
    if let Some(raw) =
        parsed.val_or_env("--pgoutput-proto-version", "TRAJECTDB_PG_PGOUTPUT_PROTO_VERSION")
    {
        let ver = raw.trim().parse::<u8>().map_err(|_| {
            DbError::InvalidArgument(format!(
                "invalid --pgoutput-proto-version '{raw}' (expected 1..=4)"
            ))
        })?;
        cfg.pgoutput_proto_version = ver;
    }
    if parsed.bool_or_env("--pgoutput-streaming", "TRAJECTDB_PG_PGOUTPUT_STREAMING") {
        cfg.pgoutput_streaming = true;
    }
    if parsed.bool_or_env("--pgoutput-two-phase", "TRAJECTDB_PG_PGOUTPUT_TWO_PHASE") {
        cfg.pgoutput_two_phase = true;
    }
    if parsed.bool_or_env(
        "--publish-via-partition-root",
        "TRAJECTDB_PG_PUBLISH_VIA_PARTITION_ROOT",
    ) {
        cfg.publish_via_partition_root = true;
    }
    if let Some(raw) =
        parsed.val_or_env("--snapshot-parallelism", "TRAJECTDB_PG_SNAPSHOT_PARALLELISM")
    {
        let p = raw.trim().parse::<usize>().map_err(|_| {
            DbError::InvalidArgument(format!(
                "invalid --snapshot-parallelism '{raw}' (expected positive integer)"
            ))
        })?;
        cfg.snapshot_parallelism = p.max(1);
    }
    if let Some(raw) = parsed.val_or_env("--error-policy", "TRAJECTDB_PG_ERROR_POLICY") {
        match raw.trim().to_ascii_lowercase().as_str() {
            "fail-closed" | "fail_closed" | "failclosed" => {
                cfg.error_policy = PgCdcErrorPolicy::FailClosed;
            }
            "dead-letter" | "dead_letter" | "deadletter" | "dlq" => {
                let dlq_table = parsed
                    .val_or_env("--dlq-table", "TRAJECTDB_PG_DLQ_TABLE")
                    .unwrap_or_else(|| DEFAULT_PG_CDC_DLQ_TABLE.to_string());
                cfg.error_policy = PgCdcErrorPolicy::DeadLetter {
                    table_name: dlq_table,
                };
            }
            other => {
                return Err(DbError::InvalidArgument(format!(
                    "invalid --error-policy '{other}' (expected 'fail-closed' or 'dead-letter')"
                )));
            }
        }
    }
    if let Some(raw) = parsed.val_or_env(
        "--table-route-override",
        "TRAJECTDB_PG_TABLE_ROUTE_OVERRIDES",
    ) {
        for pair in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let (src, dst) = pair.split_once('=').ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "invalid --table-route-override entry '{pair}' (expected schema.table=dest_table)"
                ))
            })?;
            cfg.table_route_overrides
                .insert(src.trim().to_string(), dst.trim().to_string());
        }
    }
    let allow_private = parsed.bool_or_env(
        "--allow-private-endpoints",
        "TRAJECTDB_ALLOW_PRIVATE_ENDPOINTS",
    );
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: allow_private,
    };
    let keyring_opt = load_keyring(&parsed)?;
    cfg.key_ring = keyring_opt.clone().map(Arc::new);
    if let Some((store, prefix)) = build_object_store(&parsed)? {
        let clean = prefix.trim_matches('/');
        let key = if clean.is_empty() {
            format!("pg_mirror/{slot}.pgcd")
        } else {
            format!("{clean}/pg_mirror/{slot}.pgcd")
        };
        cfg.checkpoint_object_store = Some((store, key));
    }

    let api_key = if let Some(path) = parsed.val("--api-key-file") {
        Some(fs::read_to_string(&path)?.trim().to_string())
    } else {
        env::var("TRAJECTDB_API_KEY")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let target_db = parsed.val_or_env("--target-database", "TRAJECTDB_PG_TARGET_DB");

    let sink: Arc<dyn PgCdcSink> =
        if let Some(url) = parsed.val_or_env("--target-url", "TRAJECTDB_PG_TARGET_URL") {
            let ca = parsed.val_or_env("--target-ca-cert", "TRAJECTDB_PG_TARGET_CA_CERT");
            let cli_cert = parsed.val("--target-client-cert");
            let cli_key = parsed.val("--target-client-key");
            if cli_cert.is_some() != cli_key.is_some() {
                return Err(DbError::InvalidArgument(
                    "--target-client-cert and --target-client-key must be provided together".into(),
                ));
            }
            let target_tls = if ca.is_some() || cli_cert.is_some() {
                Some(TlsClientConfig::from_pem_files(
                    ca.as_deref().map(Path::new),
                    cli_cert.as_deref().map(Path::new),
                    cli_key.as_deref().map(Path::new),
                )?)
            } else {
                None
            };
            Arc::new(RemoteHttpTrajectDbSink::from_url(
                &url,
                api_key,
                target_db,
                target_tls,
                cfg.network_policy,
            )?)
        } else if let Some(data_dir) = parsed
            .val("--data")
            .or_else(|| parsed.val("--data-dir"))
        {
            let mut db_cfg = DbConfig::new(&data_dir);
            db_cfg.key_ring = keyring_opt;
            Arc::new(LocalTrajectDbSink::new(Arc::new(TrajectDb::open(db_cfg)?)))
        } else {
            return Err(DbError::InvalidArgument(
                "pg-mirror requires either --target-url URL (or TRAJECTDB_PG_TARGET_URL) or --data DIR"
                    .into(),
            ));
        };

    let runner = PgMirrorRunner::new(cfg.clone(), sink)?;

    if parsed.bools.contains("--verify-parity-deep") {
        let mut reports = runner.verify_parity_deep()?;
        let do_heal = parsed.bools.contains("--heal-drift");
        if do_heal {
            for r in &reports {
                if !r.matched {
                    let healed = runner.heal_table_drift(r)?;
                    eprintln!(
                        "pg-mirror: healed {healed} drifted row(s) on {}.{} -> {}",
                        r.schema, r.pg_table, r.target_table
                    );
                }
            }
            reports = runner.verify_parity_deep()?;
        }
        let mut all_ok = true;
        let mut arr = Vec::with_capacity(reports.len());
        for r in &reports {
            if !r.matched {
                all_ok = false;
            }
            let mut m = BTreeMap::new();
            m.insert("schema".into(), JsonValue::String(r.schema.clone()));
            m.insert("pg_table".into(), JsonValue::String(r.pg_table.clone()));
            m.insert(
                "target_table".into(),
                JsonValue::String(r.target_table.clone()),
            );
            m.insert(
                "pg_row_count".into(),
                JsonValue::Int(r.pg_row_count as i64),
            );
            m.insert(
                "trajectdb_row_count".into(),
                JsonValue::Int(r.trajectdb_row_count as i64),
            );
            m.insert(
                "pg_digest_hex".into(),
                JsonValue::String(r.pg_digest_hex.clone()),
            );
            m.insert(
                "trajectdb_digest_hex".into(),
                JsonValue::String(r.trajectdb_digest_hex.clone()),
            );
            m.insert("matched".into(), JsonValue::Bool(r.matched));
            m.insert(
                "missing_in_trajectdb".into(),
                JsonValue::Array(
                    r.missing_in_trajectdb
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            );
            m.insert(
                "extra_in_trajectdb".into(),
                JsonValue::Array(
                    r.extra_in_trajectdb
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            );
            m.insert(
                "mismatched_pks".into(),
                JsonValue::Array(
                    r.mismatched_pks
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            );
            m.insert(
                "pg_read_lsn".into(),
                JsonValue::String(format_pg_lsn(r.pg_read_lsn)),
            );
            m.insert(
                "confirmed_flush_lsn".into(),
                JsonValue::String(format_pg_lsn(r.confirmed_flush_lsn)),
            );
            m.insert("caught_up".into(), JsonValue::Bool(r.caught_up));
            arr.push(JsonValue::Object(m));
        }
        println!("{}", JsonValue::Array(arr).to_canonical_string());
        if !all_ok {
            return Err(DbError::Corruption(
                "PostgreSQL vs TrajectDB deep parity check found drift".into(),
            ));
        }
        return Ok(());
    }

    if parsed.bools.contains("--verify-parity") {
        let reports = runner.verify_parity()?;
        let mut all_ok = true;
        let mut arr = Vec::with_capacity(reports.len());
        for r in &reports {
            if !r.matched {
                all_ok = false;
            }
            let mut m = BTreeMap::new();
            m.insert("schema".into(), JsonValue::String(r.schema.clone()));
            m.insert("pg_table".into(), JsonValue::String(r.pg_table.clone()));
            m.insert(
                "target_table".into(),
                JsonValue::String(r.target_table.clone()),
            );
            m.insert("pg_row_count".into(), JsonValue::Int(r.pg_row_count as i64));
            m.insert(
                "trajectdb_row_count".into(),
                JsonValue::Int(r.trajectdb_row_count as i64),
            );
            m.insert("matched".into(), JsonValue::Bool(r.matched));
            arr.push(JsonValue::Object(m));
        }
        println!("{}", JsonValue::Array(arr).to_canonical_string());
        if !all_ok {
            return Err(DbError::Storage(
                "PostgreSQL vs TrajectDB parity mismatch detected".into(),
            ));
        }
        return Ok(());
    }

    install_signal_handlers();
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_sig = Arc::clone(&shutdown);
    let sig_watcher = thread::spawn(move || {
        while !shutdown_sig.load(Ordering::Acquire) {
            if SIGNAL_STOP.load(Ordering::Acquire) {
                shutdown_sig.store(true, Ordering::Release);
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
    });

    let metrics_bind = parsed
        .val_or_env("--metrics-bind", "TRAJECTDB_PG_METRICS_BIND")
        .or_else(|| parsed.val("--health-bind"));
    let metrics_handle = if let Some(ref addr) = metrics_bind {
        let (bound, h) = spawn_pg_mirror_metrics_server(
            addr,
            cfg.slot_name.clone(),
            cfg.publication_name.clone(),
            runner.metrics(),
            Arc::clone(&shutdown),
        )?;
        println!("  pg-mirror metrics/readiness listening on http://{bound}");
        Some(h)
    } else {
        None
    };

    println!(
        "TrajectDB pg-mirror starting (pg={}:{}, db={}, slot={}, pub={}, compat={:?})",
        cfg.pg_host, cfg.pg_port, cfg.pg_database, cfg.slot_name, cfg.publication_name, cfg.compat_columns
    );
    let run_res = runner.run_until_shutdown(Arc::clone(&shutdown));
    if let Err(ref e) = run_res {
        eprintln!("ERROR: pg-mirror halted: {e}");
    }
    shutdown.store(true, Ordering::Release);
    if let Some(mh) = metrics_handle {
        let _ = mh.join();
    }
    let _ = sig_watcher.join();
    run_res
}

/// Apply `--http-max-queue` / `--http-max-connections` (shared by `serve` and `reader`). The HTTP
/// server derives an unset limit from host RAM and the open-file limit.
fn http_admission_overrides(parsed: &ParsedArgs, mut cfg: HttpServerConfig) -> Result<HttpServerConfig> {
    let positive = |flag: &str, raw: String| -> Result<usize> {
        raw.trim().parse::<usize>().ok().filter(|&v| v > 0).ok_or_else(|| {
            DbError::InvalidArgument(format!("invalid {flag} '{raw}' (expected a positive integer)"))
        })
    };
    if let Some(raw) = parsed.val_or_env("--http-max-queue", "TRAJECTDB_HTTP_MAX_QUEUE") {
        cfg.max_queue_depth = Some(positive("--http-max-queue", raw)?);
    }
    if let Some(raw) = parsed.val_or_env("--http-max-connections", "TRAJECTDB_HTTP_MAX_CONNECTIONS") {
        cfg.max_connections = Some(positive("--http-max-connections", raw)?);
    }
    if let Some(raw) =
        parsed.val_or_env("--http-max-pending-per-ip", "TRAJECTDB_HTTP_MAX_PENDING_PER_IP")
    {
        cfg.max_pending_per_ip = raw.trim().parse::<usize>().map_err(|_| {
            DbError::InvalidArgument(format!(
                "invalid --http-max-pending-per-ip '{raw}' (expected a non-negative integer; 0 sets no cap)"
            ))
        })?;
    }
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The server commands raise the soft open-file limit at startup (never lowering it); other
    /// commands leave it alone.
    #[test]
    fn server_commands_raise_the_open_file_limit() {
        use trajectdb::server::http::open_file_limit;
        let before = open_file_limit();
        assert_eq!(raise_open_file_limit_for_server_command("query"), None);
        assert_eq!(raise_open_file_limit_for_server_command("backup"), None);
        assert_eq!(open_file_limit(), before);
        for command in SERVER_COMMANDS {
            let raised = raise_open_file_limit_for_server_command(command)
                .unwrap_or_else(|| panic!("{command} must raise the limit"));
            assert!(raised >= before, "{command}: {raised} < {before}");
            assert_eq!(open_file_limit(), raised);
        }
    }

    /// The flag turns exit-on-storage-fault on; otherwise the environment decides, and without
    /// either it is on only for Multi-Raft replicas. A malformed value stops startup.
    #[test]
    fn exit_on_storage_fault_defaults_on_only_for_multi_raft() {
        for multi_raft in [false, true] {
            assert!(resolve_exit_on_storage_fault(true, None, multi_raft).unwrap());
            assert!(resolve_exit_on_storage_fault(true, Some("0"), multi_raft).unwrap());
            assert_eq!(resolve_exit_on_storage_fault(false, None, multi_raft).unwrap(), multi_raft);
            assert_eq!(resolve_exit_on_storage_fault(false, Some(" "), multi_raft).unwrap(), multi_raft);
            for on in ["1", "true", "YES"] {
                assert!(resolve_exit_on_storage_fault(false, Some(on), multi_raft).unwrap());
            }
            for off in ["0", "false", " No "] {
                assert!(!resolve_exit_on_storage_fault(false, Some(off), multi_raft).unwrap());
            }
            let err = resolve_exit_on_storage_fault(false, Some("sometimes"), multi_raft).unwrap_err();
            assert!(matches!(err, DbError::InvalidArgument(_)), "{err}");
        }
        let parsed = ParsedArgs::parse(
            &["--exit-on-storage-fault".to_string()],
            &[],
            &["--exit-on-storage-fault"],
        )
        .unwrap();
        assert!(parsed.bools.contains("--exit-on-storage-fault"));
    }

    /// Send `req` and return `(status, raw response, elapsed)`. Status 0 means no response
    /// arrived within `timeout`.
    fn probe_request(
        addr: std::net::SocketAddr,
        req: &str,
        timeout: Duration,
    ) -> (u16, String, Duration) {
        let started = Instant::now();
        let Ok(mut s) = TcpStream::connect_timeout(&addr, timeout) else {
            return (0, String::new(), started.elapsed());
        };
        let _ = s.set_read_timeout(Some(timeout));
        if s.write_all(req.as_bytes()).is_err() {
            return (0, String::new(), started.elapsed());
        }
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let raw = String::from_utf8_lossy(&raw).into_owned();
        let code = raw
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        (code, raw, started.elapsed())
    }

    /// True once `stream` has been closed by the server (end of stream or reset), false if
    /// `wait` passed with the connection still open.
    fn closed_by_server(stream: &mut TcpStream, wait: Duration) -> bool {
        let _ = stream.set_read_timeout(Some(wait));
        let mut buf = [0u8; 64];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => return true,
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    return !matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    );
                }
            }
        }
    }

    /// TRA-111: the raft and compactor `--health-bind` listener. The old listener read each
    /// connection inline on its one accept thread with a fresh 5 s timeout per read, so one
    /// client sending a header line every 200 ms, or a few silent sockets, held every probe for
    /// seconds, and a slow `/metrics` callback did too. Every probe below must answer within
    /// 1 s while those clients are connected.
    #[test]
    fn simple_health_listener_answers_probes_beside_slow_idle_and_scrape_clients() {
        // Goes through the entry point raft and compactor use, on a free loopback port.
        let addr = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let ready_fn: HealthCallback = Arc::new(|| Ok("{}".to_string()));
        let topology_fn: HealthCallback = Arc::new(|| Ok(r#"{"epoch":7}"#.to_string()));
        let propose_fn: ProposeCallback =
            Arc::new(|body: &[u8]| (200, format!(r#"{{"len":{}}}"#, body.len())));
        let metrics_fn: MetricsCallback = Arc::new(|| {
            thread::sleep(Duration::from_secs(3));
            "tra111_slow_metric 1\n".to_string()
        });
        let accept = spawn_simple_health_server_with_metrics(
            &addr.to_string(),
            "raft",
            ready_fn,
            Some(topology_fn),
            Some(propose_fn),
            Some(metrics_fn),
            shutdown.clone(),
        )
        .unwrap();
        let get = |path: &str| format!("GET {path} HTTP/1.1\r\nHost: probe\r\n\r\n");
        let one_sec = Duration::from_secs(1);

        // One client trickles header lines, one every 200 ms for 4 s.
        let mut slow = TcpStream::connect(addr).unwrap();
        let slow_opened = Instant::now();
        slow.write_all(b"GET /healthz HTTP/1.1\r\n").unwrap();
        let mut slow_writer = slow.try_clone().unwrap();
        let trickle = thread::spawn(move || {
            for _ in 0..20 {
                thread::sleep(Duration::from_millis(200));
                if slow_writer.write_all(b"X-Slow: 1\r\n").is_err() {
                    break;
                }
            }
        });
        // Fifty more connect and send nothing.
        let mut idle: Vec<TcpStream> = (0..50).map(|_| TcpStream::connect(addr).unwrap()).collect();
        thread::sleep(Duration::from_millis(100));

        for path in ["/healthz", "/readyz", "/healthz", "/readyz", "/healthz"] {
            let (code, raw, took) = probe_request(addr, &get(path), one_sec);
            assert_eq!(code, 200, "{path} beside slow and idle clients ({took:?}): {raw}");
            assert!(took < one_sec, "{path} took {took:?}");
        }

        // One deadline from accept closes the trickling client at 1.5 s, though it keeps
        // sending; a per-line timeout would keep it open for the whole 4 s.
        assert!(
            closed_by_server(&mut slow, Duration::from_secs(3)),
            "the slow-header client was never closed"
        );
        let slow_closed = slow_opened.elapsed();
        assert!(
            slow_closed < Duration::from_millis(2500),
            "slow client closed after {slow_closed:?}"
        );
        // A silent client is closed at its first-byte deadline.
        assert!(
            closed_by_server(&mut idle[0], Duration::from_secs(2)),
            "an idle client was never closed"
        );
        trickle.join().unwrap();

        // A slow `/metrics` scrape runs on its own thread, so probes do not wait for it.
        let scrape = thread::spawn(move || {
            probe_request(addr, "GET /metrics HTTP/1.1\r\n\r\n", Duration::from_secs(6))
        });
        thread::sleep(Duration::from_millis(200));
        let (code, raw, took) = probe_request(addr, &get("/healthz"), one_sec);
        assert_eq!(code, 200, "/healthz during a slow /metrics scrape ({took:?}): {raw}");
        let (m_code, m_raw, _) = scrape.join().unwrap();
        assert_eq!(m_code, 200, "{m_raw}");
        assert!(m_raw.contains("trajectdb_component_ready{role=\"raft\"} 1"), "{m_raw}");
        assert!(m_raw.contains("tra111_slow_metric 1"), "{m_raw}");

        // Positive controls: `/topology` and `POST /propose` with a body still work.
        let (code, raw, _) = probe_request(addr, &get("/topology"), Duration::from_secs(2));
        assert_eq!(code, 200, "{raw}");
        assert!(raw.ends_with(r#"{"epoch":7}"#), "{raw}");
        let propose = "POST /propose HTTP/1.1\r\nContent-Length: 5\r\n\r\nabcde";
        let (code, raw, _) = probe_request(addr, propose, Duration::from_secs(2));
        assert_eq!(code, 200, "{raw}");
        assert!(raw.ends_with(r#"{"len":5}"#), "{raw}");

        // At the loopback cap (128) a new connection replaces this address's oldest silent
        // socket.
        let filler: Vec<TcpStream> = (0..128).map(|_| TcpStream::connect(addr).unwrap()).collect();
        thread::sleep(Duration::from_millis(100));
        let (code, raw, took) = probe_request(addr, &get("/healthz"), one_sec);
        assert_eq!(code, 200, "/healthz at the loopback cap ({took:?}): {raw}");
        drop(filler);
        drop(idle);

        shutdown.store(true, Ordering::Release);
        accept.join().unwrap();
    }

    /// TRA-394 A-9: `serve` and `reader` pass these flags through `http_admission_overrides`
    /// with `?`, so a malformed or zero value stops startup with InvalidArgument instead of
    /// falling back to the derived default.
    #[test]
    fn http_admission_flags_reject_malformed_values() {
        let flags = ["--http-max-queue", "--http-max-connections"];
        for flag in flags {
            for bad in ["2k", "0", "-1", "1.5"] {
                let args = [flag.to_string(), bad.to_string()];
                let parsed = ParsedArgs::parse(&args, &flags, &[]).unwrap();
                let Err(err) =
                    http_admission_overrides(&parsed, HttpServerConfig::new("127.0.0.1:0"))
                else {
                    panic!("{flag} {bad}: a malformed admission flag must be refused");
                };
                assert!(matches!(err, DbError::InvalidArgument(_)), "{flag} {bad}: {err:?}");
                let expected = format!("invalid {flag} '{bad}' (expected a positive integer)");
                assert!(err.to_string().contains(&expected), "{flag} {bad}: {err}");
            }
        }
        let args: Vec<String> = ["--http-max-queue", "512", "--http-max-connections", "2048"]
            .iter()
            .map(|a| (*a).to_string())
            .collect();
        let parsed = ParsedArgs::parse(&args, &flags, &[]).unwrap();
        let cfg = http_admission_overrides(&parsed, HttpServerConfig::new("127.0.0.1:0")).unwrap();
        assert_eq!((cfg.max_queue_depth, cfg.max_connections), (Some(512), Some(2048)));
    }

    /// `doctor --url` against a server from an earlier release, whose report has no
    /// `legacy_restore_siblings` field, prints no count instead of a definite zero.
    #[test]
    fn doctor_legacy_restore_lines_distinguish_absent_from_zero() {
        let old_server = json::parse(r#"{"healthy":true}"#).unwrap();
        assert_eq!(
            doctor_legacy_restore_lines(&old_server),
            ["Legacy restore dirs: not reported by this server"]
        );
        let none = json::parse(r#"{"legacy_restore_siblings":[]}"#).unwrap();
        assert_eq!(doctor_legacy_restore_lines(&none), ["Legacy restore dirs: 0"]);
        let one = json::parse(
            r#"{"legacy_restore_siblings":[{"path":"/d/.trajectdb_restore_old_1_1","kind":"old","bytes":7,"discard_command":"trajectdb restore --data-dir /d/db --discard-legacy /d/.trajectdb_restore_old_1_1"}]}"#,
        )
        .unwrap();
        assert_eq!(
            doctor_legacy_restore_lines(&one),
            [
                "Legacy restore dirs: 1",
                "  /d/.trajectdb_restore_old_1_1 (old, 7 bytes). Kept until removed with: trajectdb restore --data-dir /d/db --discard-legacy /d/.trajectdb_restore_old_1_1",
            ]
        );
    }

    /// Offline `compact --data-dir` and local SQL (which also runs migration files) on a
    /// Multi-Raft replica's directory do not expire rows by this node's clock, since the other
    /// replicas keep them; on any other directory they apply TTL as before.
    #[test]
    fn offline_compaction_on_a_multi_raft_replica_dir_keeps_expired_rows() -> Result<()> {
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let old_ts = now_secs - 5 * 86_400;
        let run = |member: bool| -> Result<((usize, bool), usize)> {
            let dir =
                env::temp_dir().join(format!("offline_compact_{}", SpanId::new_random().to_hex()));
            if member {
                fs::create_dir_all(dir.join("multi_raft").join("shard_0"))?;
            }
            let create = "CREATE TABLE ev (id Int64, ts Int64) ENGINE = MergeTree ORDER BY id \
                          TTL ts + INTERVAL 1 DAY";
            let insert = format!("INSERT INTO ev VALUES (1, {old_ts}), (2, {now_secs})");
            // `trajectdb compact --data-dir <dir> --table ev`.
            let cli = {
                let db = TrajectDb::open_path(&dir)?;
                db.query(create)?;
                db.query(&insert)?;
                let rep =
                    compact_custom_table_offline(&db, "ev", data_dir_is_multi_raft_member(&dir))?;
                let left = db.custom_tables().scan_rows("ev", false)?.len();
                (left, rep.ttl_skipped)
            };
            // `trajectdb query` / `trajectdb migrate --data-dir <dir>`.
            let sql_left = {
                let parsed = ParsedArgs::parse(&[], &[], &[])?;
                let db = open_local_sql(&parsed, &dir)?;
                db.query(&format!("INSERT INTO ev VALUES (3, {old_ts})"))?;
                db.query("OPTIMIZE TABLE ev FINAL")?;
                db.query("SELECT id FROM ev")?.rows.len()
            };
            let _ = fs::remove_dir_all(&dir);
            Ok((cli, sql_left))
        };
        assert_eq!(run(true)?, ((2, true), 3), "replica dir: expired rows stay");
        assert_eq!(run(false)?, ((1, false), 1), "plain dir: TTL applies");
        Ok(())
    }

    /// The per-IP pending cap is off unless set; `0` keeps it off and a malformed value stops
    /// startup.
    #[test]
    fn http_max_pending_per_ip_is_opt_in() {
        let flags = ["--http-max-pending-per-ip"];
        let parse = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
            let parsed = ParsedArgs::parse(&args, &flags, &[]).unwrap();
            http_admission_overrides(&parsed, HttpServerConfig::new("127.0.0.1:0"))
        };
        if std::env::var_os("TRAJECTDB_HTTP_MAX_PENDING_PER_IP").is_none() {
            assert_eq!(parse(&[]).unwrap().max_pending_per_ip, 0);
        }
        assert_eq!(parse(&["--http-max-pending-per-ip", "0"]).unwrap().max_pending_per_ip, 0);
        assert_eq!(parse(&["--http-max-pending-per-ip", "256"]).unwrap().max_pending_per_ip, 256);
        for bad in ["-1", "2k", "1.5"] {
            let Err(err) = parse(&["--http-max-pending-per-ip", bad]) else {
                panic!("{bad}: a malformed --http-max-pending-per-ip was accepted");
            };
            assert!(matches!(err, DbError::InvalidArgument(_)), "{bad}: {err:?}");
        }
    }

    #[test]
    fn generic_help_prints_only_the_requested_command_block() {
        let help = |cmd: &str, args: &[&str]| {
            let args: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
            generic_command_help(cmd, &args)
        };
        for &(name, _) in GENERIC_HELP_COMMANDS {
            for flag in ["-h", "--help"] {
                let text = help(name, &[flag]).unwrap_or_else(|| panic!("{name} {flag}"));
                assert!(text.starts_with("USAGE:\n"), "{name}: {text}");
                assert_eq!(text.matches("trajectdb ").count(), 1, "{name}: {text}");
            }
        }
        let raft = help("raft", &["--id", "1", "--help"]).unwrap();
        assert!(raft.contains("trajectdb raft") && raft.contains("--peer-ca PEM"));
        assert!(!raft.contains("trajectdb compactor"));
        let verify = help("verify", &["--help"]).unwrap();
        assert!(verify.contains("trajectdb scrub"));
        assert!(help("unpack", &["-h"]).unwrap().contains("<IN_FILE.tdb> <DST_DATA_DIR>"));
        // No help flag, or a command with its own help handling, falls through to the command.
        assert!(help("raft", &["--id", "1"]).is_none());
        assert!(help("serve", &["--help"]).is_none());
        assert!(help("demo", &["--help"]).is_none());
    }

    /// `roles check` names the keys-file line of the entry a role-origin conflict refers to,
    /// resolving bare keys to `admin`, `user_1`, ... the way the server does.
    #[test]
    fn roles_check_names_the_keys_file_line_of_a_conflicting_role() {
        let file = "# comment\n\nbare-key-one\nIndependent:key-two\n  bare-key-three  \netl:key-four\n";
        let conflict = |role: &str| {
            format!(
                "Invalid argument: CLI role '{role}' conflicts with a separately managed role: --api-keys-file lists '{role}', which is a role of the same name created by SQL; no roles were changed."
            )
        };
        assert_eq!(conflicting_api_keys_file_line(file, &conflict("independent")), Some(4));
        assert_eq!(conflicting_api_keys_file_line(file, &conflict("admin")), Some(3));
        assert_eq!(conflicting_api_keys_file_line(file, &conflict("user_1")), Some(5));
        assert_eq!(conflicting_api_keys_file_line(file, &conflict("etl")), Some(6));
        assert_eq!(conflicting_api_keys_file_line(file, &conflict("absent")), None);
        // Other errors name no line.
        assert_eq!(
            conflicting_api_keys_file_line(file, "Invalid argument: duplicate CLI role 'etl'"),
            None
        );
        assert_eq!(
            conflicting_api_keys_file_line(
                file,
                "Invalid argument: API key is already bound to another role 'etl'"
            ),
            None
        );
    }

    #[test]
    fn test_object_store_publish_interval_ms_defaults_on_and_allows_disable() {
        assert_eq!(parse_object_store_publish_interval_ms(None).unwrap(), 1_000);
        assert_eq!(parse_object_store_publish_interval_ms(Some("0")).unwrap(), 0);
        assert_eq!(parse_object_store_publish_interval_ms(Some(" 250 ")).unwrap(), 250);

        for bad in ["", " ", "-1", "25ms", "1.5"] {
            let err = parse_object_store_publish_interval_ms(Some(bad))
                .expect_err("malformed publish interval must fail");
            assert!(matches!(err, DbError::InvalidArgument(_)), "{bad}: {err:?}");
        }
    }

    #[test]
    fn test_parse_multi_raft_shards_spec_valid() {
        let spec = "0=1@http://s0a:4318|127.0.0.1:7100+2@http://s0b:4318|127.0.0.1:7101,1=4@https://s1a:4318/|s1a:7200+5@https://s1b:4318|s1b:7200";
        let map = parse_multi_raft_shards_spec(spec).expect("valid multi-raft spec");
        assert_eq!(map.len(), 2);
        let s0 = &map[&0];
        assert_eq!(s0.len(), 2);
        assert_eq!(s0[0].node_id, 1);
        assert_eq!(s0[0].shard_id, 0);
        assert_eq!(s0[0].http_addr, "http://s0a:4318");
        assert_eq!(s0[0].raft_addr, "127.0.0.1:7100");
        assert_eq!(s0[1].node_id, 2);
        assert_eq!(s0[1].raft_addr, "127.0.0.1:7101");

        let s1 = &map[&1];
        assert_eq!(s1.len(), 2);
        assert_eq!(s1[0].node_id, 4);
        assert_eq!(s1[0].http_addr, "https://s1a:4318");
        assert_eq!(s1[0].raft_addr, "s1a:7200");
    }

    #[test]
    fn test_parse_multi_raft_shards_spec_rejects_malformed() {
        assert!(parse_multi_raft_shards_spec("").is_err());
        // duplicate shard
        assert!(
            parse_multi_raft_shards_spec(
                "0=1@http://127.0.0.1:4318|127.0.0.1:7100,0=2@http://127.0.0.1:4319|127.0.0.1:7101"
            )
            .is_err()
        );
        // duplicate node id in same shard
        assert!(
            parse_multi_raft_shards_spec(
                "0=1@http://127.0.0.1:4318|127.0.0.1:7100+1@http://127.0.0.1:4319|127.0.0.1:7101"
            )
            .is_err()
        );
        // node_id 0 rejected
        assert!(
            parse_multi_raft_shards_spec("0=0@http://127.0.0.1:4318|127.0.0.1:7100").is_err()
        );
        // missing scheme
        assert!(parse_multi_raft_shards_spec("0=1@127.0.0.1:4318|127.0.0.1:7100").is_err());
        // missing raft port
        assert!(
            parse_multi_raft_shards_spec("0=1@http://127.0.0.1:4318|127.0.0.1").is_err()
        );
    }

    #[test]
    fn test_is_loopback_endpoint_url() {
        assert!(is_loopback_endpoint_url("http://127.0.0.1:4318"));
        assert!(is_loopback_endpoint_url("https://localhost:4318/api"));
        assert!(is_loopback_endpoint_url("http://[::1]:4318"));
        assert!(!is_loopback_endpoint_url("http://10.0.0.5:4318"));
        assert!(!is_loopback_endpoint_url("https://s0a.svc.cluster.local:4318"));
    }

    /// The coordinator's verifier, which its HTTP listener calls for every JWT before decoding a
    /// body, limits forced JWKS refreshes on unknown `kid`s to one per 30 seconds.
    #[test]
    fn coordinator_oidc_verifier_limits_unknown_kid_refreshes() {
        let cfg = OidcConfig::new("https://sso.example", "trajectdb-prod");
        let default_cooldown = OidcVerifier::new(Some(cfg.clone())).jwks_force_refresh_cooldown_secs();
        let verifier = new_coordinator_oidc_verifier(Some(cfg), false);
        assert_eq!(verifier.jwks_force_refresh_cooldown_secs(), 30);
        assert!(verifier.jwks_force_refresh_cooldown_secs() > default_cooldown);
        assert!(verifier.is_configured());
        // A coordinator started without OIDC gets the same cooldown, for settings posted later.
        let unconfigured = build_coordinator_oidc_verifier(None, false);
        assert!(!unconfigured.is_configured());
        assert_eq!(unconfigured.jwks_force_refresh_cooldown_secs(), 30);
    }

    /// Tokens with random unknown `kid`s, sent concurrently through the coordinator's HTTP
    /// listener, all get 401 and cause at most one forced JWKS fetch per 30 seconds on top of the
    /// startup fetch.
    #[test]
    fn coordinator_http_unknown_kid_flood_fetches_jwks_at_most_once_per_cooldown() {
        use trajectdb::security::base64url_encode;

        fn post_with_bearer(addr: &str, token: &str) -> u16 {
            let Ok(mut s) = TcpStream::connect(addr) else {
                return 0;
            };
            let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
            let body = r#"{"query":"SELECT 1"}"#;
            // Head and body in one write, so a refusal cannot race a second write.
            let request = format!(
                "POST /api/v1/query HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            if s.write_all(request.as_bytes()).is_err() {
                return 0;
            }
            let mut resp = Vec::new();
            let _ = s.read_to_end(&mut resp);
            String::from_utf8_lossy(&resp)
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|c| c.parse::<u16>().ok())
                .unwrap_or(0)
        }

        // A loopback JWKS endpoint that serves one key and counts the fetches it answers.
        let jwks_body = format!(
            r#"{{"keys":[{{"kty":"oct","kid":"live-key","alg":"HS256","use":"sig","k":"{}"}}]}}"#,
            base64url_encode(b"coordinator-jwks-flood-test-secret")
        );
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind JWKS endpoint");
        let jwks_addr = listener.local_addr().expect("JWKS endpoint address");
        listener.set_nonblocking(true).expect("non-blocking JWKS listener");
        let fetches = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let server = {
            let fetches = Arc::clone(&fetches);
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let mut buf = [0u8; 1024];
                            let _ = stream.read(&mut buf);
                            fetches.fetch_add(1, Ordering::SeqCst);
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                jwks_body.len(),
                                jwks_body
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.flush();
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            })
        };

        // Build the verifier as `coordinator` does, including the startup fetch.
        let mut oidc = OidcConfig::new("https://sso.example", "trajectdb-prod");
        oidc.jwks_uri = Some(format!("http://{jwks_addr}/.well-known/jwks.json"));
        let verifier = new_coordinator_oidc_verifier(Some(oidc), true);
        assert_eq!(verifier.refresh_jwks_from_uri().expect("startup JWKS fetch"), 1);
        assert_eq!(fetches.load(Ordering::SeqCst), 1, "the startup fetch is the first fetch");

        const CLIENTS: usize = 8;
        const REQUESTS_PER_CLIENT: usize = 125;
        let mut coord_cfg = CoordinatorConfig::new("127.0.0.1:0");
        coord_cfg.workers = CLIENTS;
        coord_cfg.oidc_enabled = true;
        coord_cfg.oidc_verifier = Some(Arc::clone(&verifier));
        let coord = spawn_coordinator_with_config(ConsistentHashRing::new(16), coord_cfg)
            .expect("spawn OIDC coordinator");

        // RS256 tokens whose `kid` is new on every request. The signature is never checked
        // against a key, because no key with that `kid` exists.
        let payload = base64url_encode(
            br#"{"iss":"https://sso.example","aud":"trajectdb-prod","sub":"flood","role":"admin","exp":4102444800}"#,
        );
        let signature = base64url_encode(&[7u8; 256]);
        let flood_started = Instant::now();
        let clients: Vec<_> = (0..CLIENTS)
            .map(|_| {
                let addr = coord.addr.clone();
                let payload = payload.clone();
                let signature = signature.clone();
                thread::spawn(move || {
                    (0..REQUESTS_PER_CLIENT)
                        .map(|_| {
                            let kid = SpanId::new_random().to_hex();
                            let header = base64url_encode(
                                format!(r#"{{"alg":"RS256","typ":"JWT","kid":"{kid}"}}"#).as_bytes(),
                            );
                            post_with_bearer(&addr, &format!("{header}.{payload}.{signature}"))
                        })
                        .collect::<Vec<u16>>()
                })
            })
            .collect();
        let mut statuses = Vec::with_capacity(CLIENTS * REQUESTS_PER_CLIENT);
        for client in clients {
            statuses.extend(client.join().expect("flood client"));
        }
        let elapsed_secs = flood_started.elapsed().as_secs();
        coord.stop();
        let total_fetches = fetches.load(Ordering::SeqCst);
        stop.store(true, Ordering::Release);
        server.join().expect("JWKS endpoint thread");

        assert_eq!(statuses.len(), CLIENTS * REQUESTS_PER_CLIENT);
        let not_401: Vec<u16> = statuses.iter().copied().filter(|&s| s != 401).collect();
        assert!(not_401.is_empty(), "every unknown-kid token must get 401, got {not_401:?}");
        let forced = total_fetches.saturating_sub(1);
        assert!(forced >= 1, "an unknown kid must trigger one forced JWKS fetch");
        // One forced fetch, plus one more for each full 30 seconds the flood ran.
        let allowed = 1 + elapsed_secs as usize / 30;
        assert!(
            forced <= allowed,
            "{forced} forced JWKS fetches for {} requests in {elapsed_secs}s; at most {allowed} allowed",
            statuses.len()
        );
    }

    #[test]
    fn oidc_tenant_claim_distinguishes_scoped_invalid_and_absent() -> Result<()> {
        use trajectdb::security::sign_jwt_hs256;
        use trajectdb::server::http::HttpRequest;
        use trajectdb::server::routes::handle_request;

        let dir = env::temp_dir().join(format!("oidc_scope_{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open_path(&dir)?;
        db.query(
            "CREATE TABLE notes (id String, org_id String, body String) ENGINE = MergeTree() ORDER BY id",
        )?;
        db.query(
            "INSERT INTO notes (id, org_id, body) VALUES ('n1','1042','a'), ('n2','2077','b')",
        )?;

        let secret = "test-only-oidc-tenant-claim-secret";
        let mut cfg = OidcConfig::new("https://sso.example", "trajectdb-prod");
        cfg.hs256_secret = Some(secret.into());
        cfg.tenant_claim = "org_id".into();
        cfg.tenant_rls_column = "org_id".into();
        cfg.admin_roles = vec!["org_admin".into()];
        cfg.write_roles = vec!["member".into()];
        db.configure_oidc(cfg)?;

        let mut coord_cfg = CoordinatorConfig::new("127.0.0.1:0");
        coord_cfg.workers = 4;
        coord_cfg.oidc_enabled = true;
        let coord = spawn_coordinator_with_config(ConsistentHashRing::new(16), coord_cfg)?;
        let (inner, _) = coord.clickhouse_tcp_handler_with_cancel();
        let tcp = OidcAwareClickHouseHandler::new(inner, Arc::clone(db.oidc_verifier()), true);
        let mint = |role: &str, tenant: Option<JsonValue>| {
            let mut claims = BTreeMap::from([
                ("iss".into(), JsonValue::String("https://sso.example".into())),
                ("aud".into(), JsonValue::String("trajectdb-prod".into())),
                ("exp".into(), JsonValue::Int(4_102_444_800)),
                ("sub".into(), JsonValue::String("test-user".into())),
                ("role".into(), JsonValue::String(role.into())),
            ]);
            if let Some(value) = tenant {
                claims.insert("org_id".into(), value);
            }
            sign_jwt_hs256(None, &claims, secret.as_bytes())
        };
        let authenticate = |jwt: &str| {
            [db.authenticate_http_bearer(Some(jwt)), tcp.authenticate(Some(jwt))]
        };
        let request = |jwt: &str, method: &str, path: &str, body: &str| {
            let req = HttpRequest {
                method: method.into(),
                path: path.into(),
                query: String::new(),
                headers: HashMap::from([("authorization".into(), format!("Bearer {jwt}"))]),
                body: body.as_bytes().to_vec(),
            };
            handle_request(&db, &req)
        };
        let select = |jwt: &str| request(jwt, "POST", "/api/v1/query", "SELECT id FROM notes");
        let config = |jwt: &str| request(jwt, "GET", "/api/v1/security/oidc", "");
        let expected_rows = json::parse(r#"[{"id":"n1"}]"#)?;

        for role in ["member", "org_admin"] {
            for claim in [r#""1042""#, "1042", r#"["1042"]"#, r#"" 1042 ""#] {
                let jwt = mint(role, Some(json::parse(claim)?));
                for auth in authenticate(&jwt) {
                    let p = auth.expect("valid tenant claim");
                    assert!(!p.is_admin && !p.is_superuser && p.can_write, "{role}: {claim}");
                    assert_eq!(p.tenant_scopes, ["rls:org_id=1042"]);
                }
                let response = select(&jwt);
                assert_eq!(response.status, 200, "{role}: {claim}");
                let result = json::parse(std::str::from_utf8(&response.body).expect("query JSON"))?;
                assert_eq!(result.get("rows"), Some(&expected_rows));
                assert_eq!(config(&jwt).status, 403);
            }
        }

        for claim in [
            "1042.0",
            "true",
            "{}",
            "null",
            "[]",
            "[1042]",
            r#"["1042","2077"]"#,
            r#"[" "]"#,
            r#""""#,
            r#""  ""#,
        ] {
            let jwt = mint("org_admin", Some(json::parse(claim)?));
            assert!(
                matches!(
                    db.oidc_verifier().verify_jwt(&jwt),
                    Err(DbError::PermissionDenied(msg)) if msg.contains("org_id")
                ),
                "{claim}"
            );
            let [http_auth, tcp_auth] = authenticate(&jwt);
            assert!(matches!(http_auth, Err(HttpAuthFailure::Forbidden(_))), "{claim}");
            assert!(tcp_auth.is_err(), "{claim}");
            assert_eq!(select(&jwt).status, 403, "{claim}");
            assert_eq!(config(&jwt).status, 403, "{claim}");
        }
        assert_eq!(config("invalid.jwt.signature").status, 401);

        let jwt = mint("org_admin", None);
        for auth in authenticate(&jwt) {
            let p = auth.expect("unscoped admin");
            assert!(p.is_admin && p.is_superuser && p.resolved_role.is_none());
        }
        assert_eq!(config(&jwt).status, 200);
        let response = select(&jwt);
        assert_eq!(response.status, 200);
        let result = json::parse(std::str::from_utf8(&response.body).expect("query JSON"))?;
        assert_eq!(result.get("row_count"), Some(&JsonValue::Int(2)));

        coord.stop();
        drop(db);
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    /// A coordinator started without OIDC still builds its verifier and installs the settings
    /// hook. Before any configuration its listeners behave exactly as the plain handler; after
    /// settings are applied through the hook, they verify JWTs, refuse a login without
    /// credentials, and the coordinator stops treating credential-less requests as anonymous.
    /// A reset to the startup settings turns OIDC off again.
    #[test]
    fn coordinator_started_without_oidc_applies_oidc_configured_later() -> Result<()> {
        use trajectdb::security::sign_jwt_hs256;

        let verifier = build_coordinator_oidc_verifier(None, false);
        assert!(!verifier.is_configured());
        let mut coord_cfg = CoordinatorConfig::new("127.0.0.1:0");
        coord_cfg.workers = 2;
        coord_cfg.oidc_enabled = verifier.is_configured();
        coord_cfg.oidc_verifier = Some(Arc::clone(&verifier));
        let hook = coordinator_oidc_apply_hook(Arc::clone(&verifier), None, None, None, false);
        coord_cfg.oidc_settings_apply = Some(Arc::clone(&hook));
        let coord = spawn_coordinator_with_config(ConsistentHashRing::new(16), coord_cfg)?;
        let (inner, _) = coord.clickhouse_tcp_handler_with_cancel();
        // Started without OIDC, as `cmd_coordinator` passes `oidc_configured_at_start`.
        let tcp = OidcAwareClickHouseHandler::new(
            Arc::clone(&inner),
            Arc::clone(&verifier),
            verifier.is_configured(),
        );

        // Unconfigured: the same answers as the plain handler, including for a JWT-shaped key.
        assert!(!coord.state().oidc_active());
        let jwt_shaped = "aaa.bbb.ccc";
        for key in [None, Some("default"), Some(jwt_shaped)] {
            let wrapped = tcp.authenticate(key).map(|p| (p.actor, p.auth_method));
            let plain = inner.authenticate(key).map(|p| (p.actor, p.auth_method));
            assert_eq!(wrapped.is_ok(), plain.is_ok(), "{key:?}");
            if let (Ok(w), Ok(p)) = (wrapped, plain) {
                assert_eq!(w, p, "{key:?}");
            }
        }

        let secret = "test-only-late-oidc-secret";
        let mut cfg = OidcConfig::new("https://sso.example", "trajectdb-coord");
        cfg.hs256_secret = Some(secret.into());
        cfg.admin_roles = vec!["platform_admin".into()];
        hook(Some(cfg))?;
        assert!(verifier.is_configured());
        assert!(coord.state().oidc_active(), "OIDC applied after startup is active");
        assert!(matches!(tcp.authenticate(None), Err(HttpAuthFailure::Unauthorized(_))));
        assert!(tcp.authenticate(Some(jwt_shaped)).is_err(), "an unverifiable JWT is refused");
        let claims = BTreeMap::from([
            ("iss".into(), JsonValue::String("https://sso.example".into())),
            ("aud".into(), JsonValue::String("trajectdb-coord".into())),
            ("exp".into(), JsonValue::Int(4_102_444_800)),
            ("sub".into(), JsonValue::String("late-user".into())),
            ("role".into(), JsonValue::String("platform_admin".into())),
        ]);
        let jwt = sign_jwt_hs256(None, &claims, secret.as_bytes());
        let principal = tcp.authenticate(Some(&jwt)).expect("a valid JWT is accepted");
        assert_eq!(principal.actor, "oidc:late-user");
        assert_eq!(principal.auth_method, "oidc_jwt");
        // ClickHouse's default user is no longer an anonymous superuser on the plain handler.
        assert!(
            inner
                .authenticate(Some("default"))
                .is_ok_and(|p| p.auth_method != "anonymous"),
            "the default user must not map to anonymous while OIDC is active"
        );

        hook(None)?;
        assert!(!verifier.is_configured());
        assert!(!coord.state().oidc_active(), "a reset to startup turns OIDC off again");
        coord.stop();
        Ok(())
    }

    /// A coordinator started without OIDC flags but with OIDC settings saved by an earlier POST
    /// starts with OIDC active, wired as `cmd_coordinator` wires it. A reset to the startup
    /// settings leaves the verifier without a configuration, but the coordinator's HTTP
    /// admission (`oidc_active`) keeps requiring a credential until the process restarts, as
    /// its ClickHouse TCP and PGwire wrappers built with `started_with_oidc = true` do. This is
    /// a deliberate fail-closed change: HTTP admission used to follow the verifier, so such a
    /// coordinator with no API keys became credential-free on HTTP after a reset.
    #[test]
    fn coordinator_reset_keeps_oidc_loaded_from_saved_settings_until_restart() -> Result<()> {
        let mut saved = OidcConfig::new("https://sso.example", "trajectdb-coord");
        saved.hs256_secret = Some("test-only-saved-oidc-secret".into());
        let verifier = build_coordinator_oidc_verifier(Some(saved), false);
        assert!(verifier.is_configured());
        let mut coord_cfg = CoordinatorConfig::new("127.0.0.1:0");
        coord_cfg.workers = 2;
        // `cmd_coordinator` sets this from the verifier it built from the saved record.
        coord_cfg.oidc_enabled = verifier.is_configured();
        coord_cfg.oidc_verifier = Some(Arc::clone(&verifier));
        let hook = coordinator_oidc_apply_hook(Arc::clone(&verifier), None, None, None, false);
        coord_cfg.oidc_settings_apply = Some(Arc::clone(&hook));
        let coord = spawn_coordinator_with_config(ConsistentHashRing::new(16), coord_cfg)?;
        let (inner, _) = coord.clickhouse_tcp_handler_with_cancel();
        let addr = coord.addr.to_string();
        // The status line of a query sent over HTTP with no credential at all.
        let anonymous_query = || -> Result<String> {
            let mut stream = TcpStream::connect(&addr)?;
            stream.set_read_timeout(Some(Duration::from_secs(30)))?;
            write!(stream, "POST /api/v1/query HTTP/1.1\r\nHost: {addr}\r\n")?;
            stream.write_all(b"Connection: close\r\nContent-Length: 0\r\n\r\n")?;
            let mut raw = String::new();
            let _ = stream.read_to_string(&mut raw);
            Ok(raw.lines().next().unwrap_or_default().to_owned())
        };
        let default_is_anonymous = || {
            inner
                .authenticate(Some("default"))
                .is_ok_and(|p| p.auth_method == "anonymous")
        };
        assert!(coord.state().oidc_active(), "saved OIDC settings are active at startup");
        let status = anonymous_query()?;
        assert!(status.contains(" 401"), "no credential, OIDC at startup: {status}");
        assert!(!default_is_anonymous(), "no anonymous `default` user at startup");

        hook(None)?;
        assert!(!verifier.is_configured(), "the reset cleared the verifier");
        assert!(
            coord.state().oidc_active(),
            "a coordinator that started with OIDC keeps it active after a reset until restart"
        );
        let status = anonymous_query()?;
        assert!(status.contains(" 401"), "no credential, after a reset: {status}");
        assert!(!default_is_anonymous(), "no anonymous `default` user after a reset");
        coord.stop();
        Ok(())
    }

    /// A coordinator started without OIDC settings still wraps its ClickHouse TCP and PGwire
    /// handlers around an unconfigured verifier. The wrapper defers to the coordinator handler
    /// until the settings hook configures the verifier, then accepts JWTs signed by the posted
    /// key and refuses others.
    #[test]
    fn coordinator_without_startup_oidc_accepts_jwt_after_settings_hook() -> Result<()> {
        use trajectdb::security::sign_jwt_hs256;

        let coord = spawn_coordinator_with_config(
            ConsistentHashRing::new(16),
            CoordinatorConfig::new("127.0.0.1:0"),
        )?;
        let (inner, _) = coord.clickhouse_tcp_handler_with_cancel();
        let (reference, _) = coord.clickhouse_tcp_handler_with_cancel();
        let verifier = Arc::new(OidcVerifier::new(None));
        let tcp = OidcAwareClickHouseHandler::new(inner, Arc::clone(&verifier), false);

        let secret = "test-only-posted-hs256-fixture-secret";
        let mint = |key: &str| {
            let claims = BTreeMap::from([
                ("iss".into(), JsonValue::String("https://sso.example".into())),
                ("aud".into(), JsonValue::String("trajectdb-prod".into())),
                ("exp".into(), JsonValue::Int(4_102_444_800)),
                ("sub".into(), JsonValue::String("posted-admin".into())),
                ("role".into(), JsonValue::String("platform_admin".into())),
            ]);
            sign_jwt_hs256(None, &claims, key.as_bytes())
        };
        let jwt = mint(secret);

        // Unconfigured: identical answers to the unwrapped coordinator handler.
        for supplied in [None, Some(jwt.as_str()), Some("plain-key")] {
            let wrapped = tcp.authenticate(supplied).map(|p| p.auth_method);
            let plain = reference.authenticate(supplied).map(|p| p.auth_method);
            assert_eq!(wrapped.is_ok(), plain.is_ok(), "{supplied:?}");
            if let (Ok(a), Ok(b)) = (wrapped, plain) {
                assert_eq!(a, b, "{supplied:?}");
            }
        }

        // The hook `cmd_coordinator` installs, with no state directory.
        let mut posted = OidcConfig::new("https://sso.example", "trajectdb-prod");
        posted.allowed_algs = vec!["HS256".into()];
        posted.hs256_secret = Some(secret.into());
        posted.admin_roles = vec!["platform_admin".into()];
        TrajectDb::apply_coordinator_oidc_settings(None, &verifier, None, Some(posted), None)?;

        let principal = tcp
            .authenticate(Some(&jwt))
            .expect("a JWT signed by the posted key is accepted");
        assert_eq!(principal.auth_method, "oidc_jwt");
        assert!(principal.is_superuser);
        assert!(matches!(
            tcp.authenticate(Some(&mint("another-signing-key-of-equal-length!!"))),
            Err(HttpAuthFailure::Unauthorized(_))
        ));
        coord.stop();
        Ok(())
    }

    /// A coordinator that started with OIDC settings keeps requiring a credential on its
    /// ClickHouse TCP and PGwire listeners even when its verifier holds no settings by the time
    /// the wrapper is built, for example after a reset POST that landed before the listeners
    /// started. The startup state is passed in, not read from the verifier.
    #[test]
    fn coordinator_started_with_oidc_requires_a_credential_after_an_early_reset() -> Result<()> {
        let coord = spawn_coordinator_with_config(
            ConsistentHashRing::new(16),
            CoordinatorConfig::new("127.0.0.1:0"),
        )?;
        let (inner, _) = coord.clickhouse_tcp_handler_with_cancel();
        let (reference, _) = coord.clickhouse_tcp_handler_with_cancel();
        let mut startup = OidcConfig::new("https://sso.example", "trajectdb-prod");
        startup.allowed_algs = vec!["HS256".into()];
        startup.hs256_secret = Some("test-only-startup-hs256-fixture-secret".into());
        startup.admin_roles = vec!["platform_admin".into()];
        let verifier = Arc::new(OidcVerifier::new(Some(startup)));
        // The reset reaches the verifier before the wrapper exists (no state dir, no startup
        // settings recorded for the hook).
        TrajectDb::apply_coordinator_oidc_settings(None, &verifier, None, None, None)?;
        assert!(!verifier.is_configured(), "precondition: the reset cleared the verifier");

        let strict = OidcAwareClickHouseHandler::new(inner, Arc::clone(&verifier), true);
        assert!(
            reference.authenticate(None).is_ok(),
            "precondition: the coordinator handler alone accepts a login without a credential"
        );
        assert!(
            matches!(strict.authenticate(None), Err(HttpAuthFailure::Unauthorized(_))),
            "a coordinator that started with OIDC must not fall back to the wrapped handler"
        );
        assert!(matches!(
            strict.authenticate(Some("   ")),
            Err(HttpAuthFailure::Unauthorized(_))
        ));
        coord.stop();
        Ok(())
    }

    /// End to end for a coordinator started without OIDC settings and without a state
    /// directory: a POST through the coordinator reaches the shard, the settings hook that
    /// `cmd_coordinator` installs (no directory, no startup settings) applies it, and the PGwire
    /// handler wrapper then accepts a JWT signed by the posted key.
    #[cfg(unix)]
    #[test]
    fn coordinator_without_oidc_flags_applies_a_posted_config_to_pgwire() -> Result<()> {
        use trajectdb::security::sign_jwt_hs256;

        const ADMIN: &str = "coordinator-oidc-wiring-admin-key";
        let dir = env::temp_dir().join(format!(
            "trajectdb_coord_oidc_wiring_{}",
            SpanId::new_random().to_hex()
        ));
        let mut shard_cfg = DbConfig::new(dir.join("shard"));
        shard_cfg.api_keys = vec![ADMIN.into()];
        let shard =
            trajectdb::server::http::spawn_server(TrajectDb::open(shard_cfg)?, "127.0.0.1:0", 4)?;
        let mut ring = ConsistentHashRing::new(16);
        ring.add_shard(0, vec![format!("http://{}", shard.addr)]);

        // The coordinator's verifier and hook as `cmd_coordinator` builds them without
        // --oidc-* flags and without --state-dir or --raft-dir.
        let verifier = Arc::new(OidcVerifier::new(None));
        let mut coord_cfg = CoordinatorConfig::new("127.0.0.1:0");
        let hook_verifier = Arc::clone(&verifier);
        coord_cfg.oidc_settings_apply = Some(Arc::new(move |next: Option<OidcConfig>| {
            TrajectDb::apply_coordinator_oidc_settings(None, &hook_verifier, None, next, None)
        }));
        let coord = spawn_coordinator_with_config(ring, coord_cfg)?;
        let (pg_inner, _) = coord.pgwire_sql_handler_with_cancel();
        let pg = OidcAwareClickHouseHandler::new(pg_inner, Arc::clone(&verifier), false);

        let secret = "test-only-coordinator-wiring-hs256-secret";
        let claims = BTreeMap::from([
            ("iss".into(), JsonValue::String("https://sso.example".into())),
            ("aud".into(), JsonValue::String("trajectdb-prod".into())),
            ("exp".into(), JsonValue::Int(4_102_444_800)),
            ("sub".into(), JsonValue::String("posted-admin".into())),
            ("role".into(), JsonValue::String("platform_admin".into())),
        ]);
        let jwt = sign_jwt_hs256(None, &claims, secret.as_bytes());
        assert_ne!(
            pg.authenticate(Some(&jwt)).map(|p| p.auth_method).ok(),
            Some("oidc_jwt"),
            "precondition: no OIDC settings before the POST"
        );

        let mut posted = OidcConfig::new("https://sso.example", "trajectdb-prod");
        posted.allowed_algs = vec!["HS256".into()];
        posted.admin_roles = vec!["platform_admin".into()];
        let mut body = posted.to_public_json();
        if let JsonValue::Object(ref mut fields) = body {
            fields.remove("jwks_count");
            fields.remove("has_hs256_secret");
            fields.insert("hs256_secret".into(), JsonValue::String(secret.into()));
        }
        let body = body.to_canonical_string();
        let coord_addr = coord.addr.to_string();
        let mut stream = TcpStream::connect(&coord_addr)?;
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        stream.write_all(
            format!(
                "POST /api/v1/security/oidc HTTP/1.1\r\nHost: {coord_addr}\r\nAuthorization: Bearer {ADMIN}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )?;
        let mut raw = String::new();
        let _ = stream.read_to_string(&mut raw);
        assert!(
            raw.lines().next().is_some_and(|l| l.contains(" 200")),
            "the POST through the coordinator must succeed: {raw}"
        );

        assert!(verifier.is_configured(), "the hook applied the posted settings");
        let principal = pg
            .authenticate(Some(&jwt))
            .expect("a JWT signed by the posted key is accepted over PGwire");
        assert_eq!(principal.auth_method, "oidc_jwt");
        assert!(principal.is_superuser);
        coord.stop();
        shard.stop();
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// The reader's `--health-bind` listener, the port the Helm chart probes, reports `/readyz`
    /// 503 naming the shard while a mounted shard's audit ledger is degraded, and 200 once it
    /// recovers.
    #[test]
    fn reader_health_listener_readyz_reports_a_degraded_shard() -> Result<()> {
        let dir = env::temp_dir().join(format!(
            "trajectdb_reader_health_readyz_{}",
            SpanId::new_random().to_hex()
        ));
        let mut cfg = DbConfig::new(dir.join("shard7"));
        cfg.api_keys = vec!["reader-health-readyz-admin-key".into()];
        let db = Arc::new(TrajectDb::open(cfg)?);
        let mut groups: ReaderGroups = HashMap::new();
        groups.insert(
            7,
            ReaderGroup {
                replicas: vec![Arc::clone(&db)],
                require_checkpoint: false,
            },
        );
        let slot = Arc::new(std::sync::OnceLock::new());
        assert!(slot.set((Arc::new(groups), vec![7usize])).is_ok());
        let shutdown = Arc::new(AtomicBool::new(false));
        let (addr, join) = spawn_reader_health_server(
            "127.0.0.1:0",
            Arc::clone(&slot),
            Arc::new(AtomicBool::new(false)),
            Arc::clone(&shutdown),
        )?;
        let probe = |path: &str| -> Result<(String, String)> {
            let mut stream = TcpStream::connect(&addr)?;
            stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            stream.write_all(
                format!("GET {path} HTTP/1.1\r\nHost: probe\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )?;
            let mut raw = String::new();
            let _ = stream.read_to_string(&mut raw);
            let status = raw.lines().next().unwrap_or_default().to_string();
            let body = raw.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
            Ok((status, body))
        };
        let readyz = || probe("/readyz");
        let (status, body) = readyz()?;
        assert!(status.contains(" 200"), "{status}: {body}");
        // Both failure counters are on the probe port's `/metrics`, which the chart scrapes.
        let (status, metrics) = probe("/metrics")?;
        assert!(status.contains(" 200"), "{status}");
        for family in [
            "trajectdb_audit_append_failures_total",
            "trajectdb_oidc_settings_reload_failures_total",
        ] {
            assert!(metrics.contains(family), "{family} missing from:\n{metrics}");
        }

        // A directory at the checkpoint's temporary path makes every synced append fail with an
        // I/O error (the fault the audit ledger tests inject).
        let audit_path = db.audit_logger().path();
        let parent = audit_path.parent().map(Path::to_path_buf).unwrap_or_default();
        let anchor_dir = if parent.file_name().and_then(|n| n.to_str()) == Some("audit") {
            parent.parent().map(Path::to_path_buf).unwrap_or(parent)
        } else {
            parent
        };
        let stem = audit_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("siem_audit")
            .to_string();
        let fault = anchor_dir.join(format!(".{stem}_anchor.json.tmp"));
        fs::create_dir_all(&fault)?;
        assert!(
            db.audit_logger()
                .log_event("probe", "admin", "*", "auth.success", "GET /x", "allow")
                .is_err(),
            "precondition: the injected fault fails the append"
        );
        assert!(db.audit_logger().checkpoint_problem().is_some());
        let (status, body) = readyz()?;
        assert!(status.contains(" 503"), "{status}: {body}");
        assert!(
            body.contains("shard 7") && body.contains("audit ledger degraded"),
            "{body}"
        );

        fs::remove_dir(&fault)?;
        assert!(db.audit_logger().try_recover_transient()?);
        let (status, body) = readyz()?;
        assert!(status.contains(" 200"), "{status}: {body}");

        shutdown.store(true, Ordering::SeqCst);
        let _ = join.join();
        drop(slot);
        drop(db);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn test_coordinator_with_api_keys_file_loads_rbac_and_tenant_policies() {
        let path = env::temp_dir().join(format!(
            "trajectdb_coord_keys_{}.txt",
            SpanId::new_random().to_hex()
        ));
        fs::write(
            &path,
            "admin:k_admin\nanalyst:k_ro\ningestor:k_t1:project_id=proj_alpha\n",
        )
        .expect("write temp api keys file");
        let cfg = CoordinatorConfig::new("127.0.0.1:0")
            .with_api_keys_file(&path)
            .expect("load coordinator api keys file");
        let _ = fs::remove_file(&path);
        assert_eq!(cfg.api_key_hashes.len(), 3);
        assert_eq!(cfg.admin_api_key_hashes.len(), 1);
        assert_eq!(cfg.api_key_policies.len(), 3);
        assert!(cfg.api_key_policies[0].is_admin);
        assert!(!cfg.api_key_policies[1].can_write);
        assert!(cfg.api_key_policies[2].can_write);
        assert_eq!(
            cfg.api_key_policies[2].tenant_scopes.get("project_id"),
            Some(&vec!["proj_alpha".to_string()])
        );
    }

    #[test]
    fn test_coordinator_kms_key_file_and_env_wire_spill_key_ring() {
        let key_hex = "a1".repeat(32);
        let key_path = env::temp_dir().join(format!(
            "trajectdb_coord_kms_{}.key",
            SpanId::new_random().to_hex()
        ));
        fs::write(&key_path, &key_hex).expect("write temp kms key file");

        let args = vec![
            "--kms-key-file".to_string(),
            key_path.display().to_string(),
        ];
        let parsed = ParsedArgs::parse(&args, &["--kms-key-file", "--kms-key-env"], &[]).unwrap();
        let kr = load_keyring(&parsed)
            .expect("load keyring from --kms-key-file")
            .expect("expected Some(KeyRing)");
        let cfg = CoordinatorConfig::new("127.0.0.1:0").with_spill_key_ring(kr);
        assert!(cfg.spill_key_ring.is_some());
        let _ = fs::remove_file(&key_path);

        // Unset --kms-key-env MUST fail closed instead of silently returning None!
        let bad_args = vec![
            "--kms-key-env".to_string(),
            "TRAJECTDB_DEFINITELY_UNSET_KMS_VAR_9999".to_string(),
        ];
        let parsed_bad =
            ParsedArgs::parse(&bad_args, &["--kms-key-file", "--kms-key-env"], &[]).unwrap();
        assert!(load_keyring(&parsed_bad).is_err());
    }

    /// Without `--reader-max-staleness-ms` the coordinator bounds Multi-Raft reader replies at
    /// 10 s; `0` turns the bound off only when given, and a value that is not a whole number of
    /// milliseconds is refused.
    #[test]
    fn coordinator_reader_staleness_bound_defaults_to_ten_seconds() {
        assert_eq!(coordinator_reader_max_staleness_ms(None).unwrap(), 10_000);
        assert_eq!(
            coordinator_reader_max_staleness_ms(None).unwrap(),
            trajectdb::cluster::coordinator::DEFAULT_READER_MAX_STALENESS_MS
        );
        assert_eq!(coordinator_reader_max_staleness_ms(Some("0".into())).unwrap(), 0);
        assert_eq!(coordinator_reader_max_staleness_ms(Some(" 2500 ".into())).unwrap(), 2_500);
        for bad in ["", "-1", "1.5", "10s"] {
            assert!(coordinator_reader_max_staleness_ms(Some(bad.into())).is_err(), "{bad}");
        }
    }

    struct MockPgHandler {
        expected_key: Option<String>,
        query_delay: Duration,
        queries_run: Arc<AtomicUsize>,
    }

    impl ClickHouseTcpHandler for MockPgHandler {
        fn authenticate(
            &self,
            credential: Option<&str>,
        ) -> std::result::Result<AuthenticatedPrincipal, HttpAuthFailure> {
            match (&self.expected_key, credential) {
                (None, _) => Ok(AuthenticatedPrincipal {
                    actor: "admin".into(),
                    resolved_role: Some("admin".into()),
                    is_admin: true,
                    is_superuser: true,
                    can_write: false,
                    unscoped_single_tenant: false,
                    tenant_scopes: Vec::new(),
                    auth_method: "anonymous",
                    forwarding_credential: None,
                }),
                (Some(expected), Some(got)) if got == expected => Ok(AuthenticatedPrincipal {
                    actor: "api_key:k1".into(),
                    resolved_role: Some("admin".into()),
                    is_admin: true,
                    is_superuser: true,
                    can_write: false,
                    unscoped_single_tenant: false,
                    tenant_scopes: Vec::new(),
                    auth_method: "api_key",
                    forwarding_credential: None,
                }),
                _ => Err(HttpAuthFailure::Unauthorized("bad credentials".into())),
            }
        }

        fn execute_query(
            &self,
            _sql: &str,
            _principal: &AuthenticatedPrincipal,
        ) -> Result<QueryResult> {
            if !self.query_delay.is_zero() {
                thread::sleep(self.query_delay);
            }
            self.queries_run.fetch_add(1, Ordering::AcqRel);
            Ok(QueryResult {
                columns: vec!["ok".into()],
                rows: vec![vec![JsonValue::Int(1)]],
                elapsed_ms: 0.0,
                segments_scanned: 0,
                segments_pruned: 0,
                text_output: None,
                extra_json: None,
            })
        }

        fn describe_insert_target(
            &self,
            _table: &str,
            _requested_cols: &[String],
            _principal: &AuthenticatedPrincipal,
        ) -> Result<Vec<(String, ChType)>> {
            Ok(Vec::new())
        }

        fn execute_insert(
            &self,
            _table: &str,
            _rows: Vec<JsonValue>,
            _principal: &AuthenticatedPrincipal,
        ) -> Result<usize> {
            Ok(0)
        }
    }

    fn pg_send_startup(stream: &mut TcpStream, user: &str) {
        let mut body = Vec::new();
        body.extend_from_slice(&196608u32.to_be_bytes());
        body.extend_from_slice(b"user\0");
        body.extend_from_slice(user.as_bytes());
        body.push(0);
        body.push(0);
        let len = (body.len() + 4) as u32;
        stream.write_all(&len.to_be_bytes()).unwrap();
        stream.write_all(&body).unwrap();
        stream.flush().unwrap();
    }

    fn pg_read_frame(stream: &mut TcpStream) -> io::Result<(u8, Vec<u8>)> {
        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr)?;
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut payload = vec![0u8; len.saturating_sub(4)];
        stream.read_exact(&mut payload)?;
        Ok((hdr[0], payload))
    }

    mod oidc_sessions {
        use super::*;
        use std::sync::mpsc;

        const TEST_SECRET: &str = "coordinator-session-test-only-signing-key";

        fn token(subject: &str, tenant: &str, exp: u64) -> String {
            let claims = BTreeMap::from([
                ("iss".into(), JsonValue::String("test-issuer".into())),
                ("aud".into(), JsonValue::String("test-cluster".into())),
                ("sub".into(), JsonValue::String(subject.into())),
                ("role".into(), JsonValue::String("writer".into())),
                ("tenant_id".into(), JsonValue::String(tenant.into())),
                ("exp".into(), JsonValue::Int(exp as i64)),
            ]);
            trajectdb::security::sign_jwt_hs256(None, &claims, TEST_SECRET.as_bytes())
        }

        type Headers = HashMap<String, String>;

        fn record_requests(listener: TcpListener, tx: mpsc::Sender<Headers>) -> io::Result<()> {
            loop {
                let (mut stream, _) = listener.accept()?;
                stream.set_read_timeout(Some(Duration::from_secs(5)))?;
                let mut reader = io::BufReader::new(&stream);
                let mut request = String::new();
                if reader.read_line(&mut request)? == 0 {
                    return Ok(());
                }
                let mut headers = Headers::new();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line)?;
                    let Some((name, value)) = line.split_once(':') else {
                        break;
                    };
                    headers.insert(name.to_ascii_lowercase(), value.trim().to_string());
                }
                let response = if request.starts_with("GET /readyz ") {
                    r#"{"ready":true}"#
                } else {
                    let len = headers["content-length"].parse().expect("request length");
                    let mut body = vec![0; len];
                    reader.read_exact(&mut body)?;
                    tx.send(headers).expect("record shard request before replying");
                    if String::from_utf8_lossy(&body).contains("DESCRIBE TABLE") {
                        r#"{"columns":["name","type"],"rows":[{"name":"id","type":"String"}],"row_count":1}"#
                    } else {
                        r#"{"columns":["ok"],"rows":[{"ok":1}],"row_count":1}"#
                    }
                };
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
                    response.len()
                )?;
            }
        }

        fn with_handlers(
            check: impl FnOnce(
                OidcAwareClickHouseHandler,
                OidcAwareClickHouseHandler,
                mpsc::Receiver<Headers>,
            ),
        ) {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind recording shard");
            let addr = listener.local_addr().expect("shard address");
            let (tx, rx) = mpsc::channel();
            let shard = thread::spawn(move || record_requests(listener, tx));
            let mut ring = ConsistentHashRing::new(8);
            ring.add_shard(0, vec![format!("http://{addr}")]);
            let mut cfg = CoordinatorConfig::new("127.0.0.1:0");
            cfg.oidc_enabled = true;
            let coord = spawn_coordinator_with_config(ring, cfg).expect("start coordinator");
            let mut oidc = OidcConfig::new("test-issuer", "test-cluster");
            oidc.hs256_secret = Some(TEST_SECRET.into());
            oidc.write_roles.push("writer".into());
            let verifier = Arc::new(OidcVerifier::new(Some(oidc)));
            let (pg, _) = coord.pgwire_sql_handler_with_cancel();
            let (ch, _) = coord.clickhouse_tcp_handler_with_cancel();
            check(
                OidcAwareClickHouseHandler::new(pg, Arc::clone(&verifier), true),
                OidcAwareClickHouseHandler::new(ch, verifier, true),
                rx,
            );
            coord.stop();
            drop(TcpStream::connect(addr).expect("stop recording shard"));
            shard.join().expect("join shard").expect("serve shard");
        }

        fn expect_bearer(rx: &mpsc::Receiver<Headers>, jwt: &str) {
            let headers = rx.try_recv().expect("expected a shard request");
            assert!(!headers.contains_key("x-api-key"));
            assert!(headers["authorization"] == format!("Bearer {jwt}"));
        }

        fn pg_send(stream: &mut TcpStream, tag: u8, value: &str) {
            let mut frame = vec![tag];
            frame.extend_from_slice(&((value.len() + 5) as u32).to_be_bytes());
            frame.extend_from_slice(value.as_bytes());
            frame.push(0);
            stream.write_all(&frame).expect("write PGwire frame");
            loop {
                let (tag, payload) = pg_read_frame(stream).expect("read PGwire frame");
                assert_ne!(tag, b'E', "{}", String::from_utf8_lossy(&payload));
                if tag == b'Z' {
                    break;
                }
            }
        }

        fn pg_login(addr: &str, jwt: &str) -> TcpStream {
            let mut stream = TcpStream::connect(addr).expect("connect to PGwire");
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("timeout");
            pg_send_startup(&mut stream, "reporting");
            let (tag, challenge) = pg_read_frame(&mut stream).expect("password challenge");
            assert_eq!(tag, b'R');
            assert_eq!(challenge, 3u32.to_be_bytes());
            pg_send(&mut stream, b'p', jwt);
            stream
        }

        #[test]
        fn pgwire_select_and_insert_forward_the_login_token() {
            with_handlers(|pg, _, rx| {
                let server = spawn_coordinator_pgwire_server(
                    "127.0.0.1:0",
                    Arc::new(pg),
                    None,
                    4,
                    true,
                )
                .expect("start PGwire");
                let exp = now_unix_nanos() / 1_000_000_000 + 3600;
                let a = token("reporting", "acme", exp);
                let b = token("reporting", "globex", exp);
                let mut first = pg_login(&server.addr, &a);
                let mut second = pg_login(&server.addr, &b);
                pg_send(&mut first, b'Q', "SELECT 1 AS ok");
                expect_bearer(&rx, &a);
                pg_send(&mut second, b'Q', "SELECT 1 AS ok");
                expect_bearer(&rx, &b);
                pg_send(&mut first, b'Q', "INSERT INTO events (id) VALUES ('one')");
                expect_bearer(&rx, &a);
                drop((first, second));
                server.stop();
            });
        }

        #[test]
        fn handlers_keep_credentials_across_interleaved_authentication() {
            with_handlers(|pg, ch, rx| {
                let exp = now_unix_nanos() / 1_000_000_000 + 3600;
                let a = token("reporting", "acme", exp);
                let b = token("reporting", "globex", exp);
                for handler in [pg, ch] {
                    let first = handler.authenticate(Some(&a)).expect("first login");
                    let second = handler.authenticate(Some(&b)).expect("second login");
                    assert_eq!(first.actor, "oidc:reporting");
                    assert_eq!(first.actor, second.actor);
                    assert!(!format!("{first:?}").contains(&a));
                    handler
                        .execute_query("SELECT 1 AS ok", &first)
                        .expect("first read");
                    expect_bearer(&rx, &a);
                    handler
                        .execute_query("SELECT 1 AS ok", &second)
                        .expect("second read");
                    expect_bearer(&rx, &b);
                    handler
                        .describe_insert_target("events", &[], &first)
                        .expect("schema");
                    expect_bearer(&rx, &a);
                    let row = json::parse(r#"{"id":"one"}"#).expect("insert row");
                    let count = handler
                        .execute_insert("events", vec![row], &first)
                        .expect("insert");
                    assert_eq!(count, 1);
                    expect_bearer(&rx, &a);
                }
            });
        }

        #[test]
        fn api_key_is_forwarded_only_by_the_issuing_handler() {
            with_handlers(|pg, ch, rx| {
                let key = "session-test-key";
                let api = pg.authenticate(Some(key)).expect("API key login");
                assert!(!format!("{api:?}").contains(key));
                assert!(matches!(
                    ch.execute_query("SELECT 1 AS ok", &api),
                    Err(DbError::PermissionDenied(_))
                ));
                assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
                pg.execute_query("SELECT 1 AS ok", &api).expect("API key read");
                let headers = rx.try_recv().expect("API key request");
                assert_eq!(headers["x-api-key"], key);
                assert!(!headers.contains_key("authorization"));
            });
        }

        #[test]
        fn same_subject_and_tenant_expire_independently_in_both_login_orders() {
            with_handlers(|pg, ch, rx| {
                let now = now_unix_nanos() / 1_000_000_000;
                let mut pairs = Vec::new();
                // Separate subjects keep the two login orders independent on the same handler.
                for (subject, short_first) in [("early", true), ("late", false)] {
                    let short = token(subject, "acme", now + 2);
                    let long = token(subject, "acme", now + 3600);
                    for handler in [&pg, &ch] {
                        let login = |jwt: &str| handler.authenticate(Some(jwt)).expect("login");
                        let (expired, live) = if short_first {
                            (login(&short), login(&long))
                        } else {
                            let live = login(&long);
                            (login(&short), live)
                        };
                        pairs.push((handler, expired, live, long.clone()));
                    }
                }
                thread::sleep(Duration::from_secs(3));
                for (i, (handler, expired, live, long)) in pairs.into_iter().enumerate() {
                    let sql = format!("SELECT {i} AS ok");
                    let err = handler
                        .execute_query(&sql, &expired)
                        .expect_err("expired login");
                    assert!(matches!(err, DbError::PermissionDenied(msg) if msg.contains("expired")));
                    assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
                    handler.execute_query(&sql, &live).expect("live sibling");
                    expect_bearer(&rx, &long);
                }
            });
        }
    }
    /// Send one Simple Query and collect frames until ReadyForQuery.
    fn pg_simple_query(stream: &mut TcpStream, sql: &str) -> Vec<(u8, Vec<u8>)> {
        let mut msg = vec![b'Q'];
        msg.extend_from_slice(&((sql.len() + 5) as u32).to_be_bytes());
        msg.extend_from_slice(sql.as_bytes());
        msg.push(0);
        stream.write_all(&msg).unwrap();
        let mut frames = Vec::new();
        loop {
            let frame = pg_read_frame(stream).unwrap();
            let done = frame.0 == b'Z';
            frames.push(frame);
            if done {
                return frames;
            }
        }
    }

    #[test]
    fn test_coordinator_pgwire_refuses_hidden_privileged_session_changes() {
        let queries_run = Arc::new(AtomicUsize::new(0));
        let handler: Arc<dyn ClickHouseTcpHandler> = Arc::new(MockPgHandler {
            expected_key: None,
            query_delay: Duration::ZERO,
            queries_run: Arc::clone(&queries_run),
        });
        let handle = spawn_coordinator_pgwire_server_with_budget(
            "127.0.0.1:0",
            handler,
            None,
            16,
            false,
            1 << 20,
        )
        .expect("spawn coordinator pgwire");
        let mut c = TcpStream::connect(&handle.addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        pg_send_startup(&mut c, "admin");
        loop {
            let (t, _) = pg_read_frame(&mut c).unwrap();
            if t == b'Z' {
                break;
            }
        }

        // Every spelling must be refused at the coordinator: an ErrorResponse,
        // no "SET" CommandComplete, and nothing forwarded to a shard.
        for sql in [
            "SET ROLE analyst",
            "set  role analyst",
            "SET\tROLE analyst",
            "SET SESSION AUTHORIZATION analyst",
            "RESET ROLE",
            "SET GEO RESIDENCY POLICY 'acme' REGION 'eu-west-1'",
            "/* /* */ SET ROLE analyst -- */",
            "-- c\n/* /* */ SET ROLE analyst -- */",
            "/* /* */ SET\tGEO RESIDENCY POLICY t REGION r -- */ SELECT 1",
            "SET application_name = E'\\''; SET ROLE analyst; -- '",
            "SET application_name = $a$ $A$ $a$; SET ROLE analyst",
            "SET application_name = a$$; SET ROLE analyst; --$$",
            "SET application_name = €$$; SET ROLE analyst; --$$",
            "; SET ROLE analyst",
            "SELECT 1; SET ROLE analyst",
        ] {
            let before = queries_run.load(Ordering::Acquire);
            let frames = pg_simple_query(&mut c, sql);
            let error = frames
                .iter()
                .find(|(t, _)| *t == b'E')
                .map(|(_, p)| String::from_utf8_lossy(p).into_owned())
                .unwrap_or_else(|| panic!("no ErrorResponse for {sql:?}"));
            assert!(
                error.contains("0A000") || error.contains("42601"),
                "{sql:?}: unexpected error {error}"
            );
            assert!(
                !frames
                    .iter()
                    .any(|(t, p)| *t == b'C' && p.starts_with(b"SET")),
                "{sql:?}: acknowledged as SET"
            );
            assert_eq!(
                queries_run.load(Ordering::Acquire),
                before,
                "{sql:?}: forwarded to a shard"
            );
        }

        // After a refused role change on `c`, subsequent statements on the same session
        // are locked (SQLSTATE 42501) and never forwarded.
        let before = queries_run.load(Ordering::Acquire);
        for sql in [
            "DELETE FROM spans WHERE project_id = 'globex'",
            "SELECT 1",
            "SET application_name = 'bi'",
        ] {
            let frames = pg_simple_query(&mut c, sql);
            let error = frames
                .iter()
                .find(|(t, _)| *t == b'E')
                .map(|(_, p)| String::from_utf8_lossy(p).into_owned())
                .unwrap_or_else(|| panic!("expected locked-session ErrorResponse for {sql:?}"));
            assert!(error.contains("C42501"), "{sql:?}: {error}");
            assert!(
                !frames
                    .iter()
                    .any(|(t, p)| *t == b'C' && p.starts_with(b"SET")),
                "{sql:?}: acknowledged on locked session"
            );
            assert_eq!(
                queries_run.load(Ordering::Acquire),
                before,
                "{sql:?}: forwarded on locked session"
            );
        }
        drop(c);

        // Positive controls on a clean session: valid commented SELECTs with '$' or 'SET ROLE'
        // literals, allowlisted driver settings, and ordinary queries continue to work.
        let mut fresh = TcpStream::connect(&handle.addr).unwrap();
        fresh.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        pg_send_startup(&mut fresh, "admin");
        loop {
            let (t, _) = pg_read_frame(&mut fresh).unwrap();
            if t == b'Z' {
                break;
            }
        }
        for sql in [
            "/* report */ SELECT '$100'",
            "-- note\nSELECT 'SET ROLE'",
        ] {
            let before = queries_run.load(Ordering::Acquire);
            let frames = pg_simple_query(&mut fresh, sql);
            assert!(
                !frames.iter().any(|(t, _)| *t == b'E'),
                "{sql:?}: valid commented SELECT rejected: {frames:?}"
            );
            assert_eq!(
                queries_run.load(Ordering::Acquire),
                before + 1,
                "{sql:?}: valid commented SELECT not forwarded"
            );
        }

        // Non-role unsupported SET statements are refused without locking the session.
        let before = queries_run.load(Ordering::Acquire);
        let frames = pg_simple_query(
            &mut fresh,
            "SET GEO RESIDENCY POLICY 'acme' REGION 'eu-west-1'",
        );
        let err = frames
            .iter()
            .find(|(t, _)| *t == b'E')
            .map(|(_, p)| String::from_utf8_lossy(p).into_owned())
            .expect("expected 0A000 for SET GEO RESIDENCY POLICY");
        assert!(err.contains("C0A000"), "{err}");
        assert_eq!(queries_run.load(Ordering::Acquire), before);

        let frames = pg_simple_query(&mut fresh, "SET application_name = 'bi'");
        assert!(frames.iter().any(|(t, p)| *t == b'C' && p.starts_with(b"SET")));
        assert!(!frames.iter().any(|(t, _)| *t == b'E'));
        let before = queries_run.load(Ordering::Acquire);
        let frames = pg_simple_query(&mut fresh, "SELECT 1");
        assert!(!frames.iter().any(|(t, _)| *t == b'E'));
        assert_eq!(queries_run.load(Ordering::Acquire), before + 1);

        handle.stop();
    }

    /// Coordinator PGwire sessions hold a share of the process descriptor budget while they are
    /// open. With the serving share used up, a new client is answered SQLSTATE 53300 instead of
    /// being served, and the share of a closed session serves the next client.
    #[test]
    fn test_coordinator_pgwire_sessions_count_in_the_descriptor_budget() {
        let budget: &'static trajectdb::server::FdBudget =
            Box::leak(Box::new(trajectdb::server::FdBudget::new(256)));
        let serving = budget.serving_limit();
        // Leave exactly one serving share for the coordinator's sessions.
        let held: Vec<_> = (0..serving - 1)
            .map(|_| budget.try_acquire().expect("serving share"))
            .collect();
        let handler: Arc<dyn ClickHouseTcpHandler> = Arc::new(MockPgHandler {
            expected_key: None,
            query_delay: Duration::ZERO,
            queries_run: Arc::new(AtomicUsize::new(0)),
        });
        let handle = spawn_coordinator_pgwire_server_with_fd_budget(
            "127.0.0.1:0",
            handler,
            None,
            16,
            false,
            1 << 20,
            budget,
        )
        .expect("spawn coordinator pgwire");
        let startup_completes = |c: &mut TcpStream| -> bool {
            pg_send_startup(c, "admin");
            loop {
                match pg_read_frame(c) {
                    Ok((b'Z', _)) => return true,
                    Ok((b'E', _)) | Err(_) => return false,
                    Ok(_) => {}
                }
            }
        };

        // The first client takes the last serving share and keeps it while its session is open.
        let mut first = TcpStream::connect(&handle.addr).unwrap();
        first.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        assert!(startup_completes(&mut first), "the first session is served");
        assert!(budget.in_use() >= serving, "the open session holds a share");
        assert!(budget.try_acquire().is_none(), "the serving share is used up");

        // Over the serving share, a new client is refused at once with 53300.
        let mut refused = TcpStream::connect(&handle.addr).unwrap();
        refused.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let (tag, payload) = pg_read_frame(&mut refused).expect("an ErrorResponse");
        assert_eq!(tag, b'E');
        assert!(
            String::from_utf8_lossy(&payload).contains("53300"),
            "{}",
            String::from_utf8_lossy(&payload)
        );
        drop(refused);

        // Closing the first session gives its share back, and the next client is served.
        drop(first);
        let start = Instant::now();
        while budget.in_use() >= serving {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "the closed session kept its share: {} in use",
                budget.in_use()
            );
            thread::sleep(Duration::from_millis(5));
        }
        let mut next = TcpStream::connect(&handle.addr).unwrap();
        next.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        assert!(startup_completes(&mut next), "the freed share serves the next client");
        drop(next);

        handle.stop();
        drop(held);
        let start = Instant::now();
        while budget.in_use() != 0 {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "{} shares still held after the listener stopped",
                budget.in_use()
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// (actor, resolved role, is_admin, is_superuser) of one forwarded query.
    type SeenPrincipal = (String, Option<String>, bool, bool);

    /// Accepts one non-admin API key and records the principal of every forwarded query.
    struct PrincipalRecordingPgHandler {
        seen: Arc<std::sync::Mutex<Vec<SeenPrincipal>>>,
    }

    impl ClickHouseTcpHandler for PrincipalRecordingPgHandler {
        fn authenticate(
            &self,
            credential: Option<&str>,
        ) -> std::result::Result<AuthenticatedPrincipal, HttpAuthFailure> {
            match credential {
                Some("reader-login-key") => Ok(AuthenticatedPrincipal {
                    actor: "api_key:reader".into(),
                    resolved_role: Some("reader".into()),
                    is_admin: false,
                    is_superuser: false,
                    can_write: false,
                    unscoped_single_tenant: false,
                    tenant_scopes: Vec::new(),
                    auth_method: "api_key",
                    forwarding_credential: None,
                }),
                _ => Err(HttpAuthFailure::Unauthorized("bad credentials".into())),
            }
        }

        fn execute_query(
            &self,
            _sql: &str,
            principal: &AuthenticatedPrincipal,
        ) -> Result<QueryResult> {
            self.seen.lock().unwrap().push((
                principal.actor.clone(),
                principal.resolved_role.clone(),
                principal.is_admin,
                principal.is_superuser,
            ));
            Ok(QueryResult {
                columns: vec!["ok".into()],
                rows: vec![vec![JsonValue::Int(1)]],
                elapsed_ms: 0.0,
                segments_scanned: 0,
                segments_pruned: 0,
                text_output: None,
                extra_json: None,
            })
        }

        fn describe_insert_target(
            &self,
            _table: &str,
            _requested_cols: &[String],
            _principal: &AuthenticatedPrincipal,
        ) -> Result<Vec<(String, ChType)>> {
            Ok(Vec::new())
        }

        fn execute_insert(
            &self,
            _table: &str,
            _rows: Vec<JsonValue>,
            _principal: &AuthenticatedPrincipal,
        ) -> Result<usize> {
            Ok(0)
        }
    }

    /// The coordinator refuses role and session-authorization changes with 0A000, forwards
    /// nothing, and locks the session against further queries (42501) until reconnect. A fresh
    /// connection still authenticates and runs as its login principal.
    #[test]
    fn test_coordinator_pgwire_refused_role_change_locks_session_until_reconnect() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let handler: Arc<dyn ClickHouseTcpHandler> = Arc::new(PrincipalRecordingPgHandler {
            seen: Arc::clone(&seen),
        });
        let handle = spawn_coordinator_pgwire_server_with_budget(
            "127.0.0.1:0",
            handler,
            None,
            16,
            false,
            1 << 20,
        )
        .expect("spawn coordinator pgwire");

        let connect_reader = || -> TcpStream {
            let mut c = TcpStream::connect(&handle.addr).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            pg_send_startup(&mut c, "reader");
            let (tag, payload) = pg_read_frame(&mut c).unwrap();
            assert_eq!(tag, b'R');
            assert_eq!(payload, 3u32.to_be_bytes(), "expected a password challenge");
            let pw = b"reader-login-key\0";
            let mut pmsg = vec![b'p'];
            pmsg.extend_from_slice(&((pw.len() + 4) as u32).to_be_bytes());
            pmsg.extend_from_slice(pw);
            c.write_all(&pmsg).unwrap();
            loop {
                let (t, p) = pg_read_frame(&mut c).unwrap();
                assert_ne!(t, b'E', "login failed: {}", String::from_utf8_lossy(&p));
                if t == b'Z' {
                    break;
                }
            }
            c
        };

        let login: SeenPrincipal = ("api_key:reader".into(), Some("reader".into()), false, false);
        for sql in [
            "SET ROLE admin",
            "set role admin",
            "SET\tROLE admin",
            "SET SESSION ROLE admin",
            "SET LOCAL ROLE admin",
            "SET SESSION AUTHORIZATION admin",
            "SET role = 'admin'",
            "SET role TO 'admin'",
            "EXPLAIN ANALYZE SET ROLE admin",
            "\u{FEFF}SET ROLE admin",
            "RESET ROLE",
            "RESET SESSION AUTHORIZATION",
        ] {
            let mut c = connect_reader();
            let frames = pg_simple_query(&mut c, sql);
            assert_eq!(frames.len(), 2, "{sql:?}: {frames:?}");
            assert_eq!(frames[0].0, b'E', "{sql:?}: {frames:?}");
            let error = String::from_utf8_lossy(&frames[0].1).into_owned();
            assert!(error.contains("C0A000"), "{sql:?}: {error}");
            assert_eq!(frames[1], (b'Z', b"I".to_vec()), "{sql:?}");
            assert!(seen.lock().unwrap().is_empty(), "{sql:?}: forwarded");

            for followup in ["DELETE FROM spans WHERE project_id = 'globex'", "SELECT 1"] {
                let frames = pg_simple_query(&mut c, followup);
                assert_eq!(frames.len(), 2, "{sql:?} -> {followup:?}: {frames:?}");
                assert_eq!(frames[0].0, b'E', "{sql:?} -> {followup:?}: {frames:?}");
                let err = String::from_utf8_lossy(&frames[0].1).into_owned();
                assert!(err.contains("C42501"), "{sql:?} -> {followup:?}: {err}");
                assert_eq!(frames[1], (b'Z', b"I".to_vec()), "{sql:?} -> {followup:?}");
                assert!(seen.lock().unwrap().is_empty(), "{sql:?} -> {followup:?}: forwarded");
            }
        }

        // Startup `options=-c role=...` is rejected during startup with SQLSTATE 0A000.
        {
            let mut c = TcpStream::connect(&handle.addr).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut body = Vec::new();
            body.extend_from_slice(&196608u32.to_be_bytes());
            for (k, v) in [
                ("user", "reader"),
                ("database", "trajectdb"),
                ("options", "-c role=admin"),
            ] {
                body.extend_from_slice(k.as_bytes());
                body.push(0);
                body.extend_from_slice(v.as_bytes());
                body.push(0);
            }
            body.push(0);
            let mut pkt = ((body.len() + 4) as u32).to_be_bytes().to_vec();
            pkt.extend_from_slice(&body);
            c.write_all(&pkt).unwrap();
            let (tag, payload) = pg_read_frame(&mut c).unwrap();
            assert_eq!(tag, b'R');
            assert_eq!(payload, 3u32.to_be_bytes());
            let pw = b"reader-login-key\0";
            let mut pmsg = vec![b'p'];
            pmsg.extend_from_slice(&((pw.len() + 4) as u32).to_be_bytes());
            pmsg.extend_from_slice(pw);
            c.write_all(&pmsg).unwrap();
            let (tag, payload) = pg_read_frame(&mut c).unwrap();
            assert_eq!(tag, b'E');
            let err = String::from_utf8_lossy(&payload);
            assert!(err.contains("C0A000"), "startup role option: {err}");
        }

        // A fresh session that did not attempt a role change still runs as its login principal.
        let mut clean = connect_reader();
        let frames = pg_simple_query(&mut clean, "SELECT 1");
        assert!(!frames.iter().any(|(t, _)| *t == b'E'), "{frames:?}");
        assert_eq!(frames.last(), Some(&(b'Z', b"I".to_vec())));
        let recorded = seen.lock().unwrap().pop();
        assert_eq!(recorded.as_ref(), Some(&login));

        handle.stop();
    }

    /// End-to-end 2-shard + coordinator PGwire regression test:
    /// After a refused `SET ROLE` (and each variant), a subsequent `DELETE` on the same
    /// coordinator PGwire session fails without reaching the shards and leaves other projects'
    /// spans intact, while a clean admin session retains normal query and delete behavior.
    #[test]
    fn test_coordinator_pgwire_set_role_refusal_blocks_same_session_delete_across_shards()
    -> Result<()> {
        const ADMIN_KEY: &str = "coord-pgwire-role-e2e-admin-key";
        let dir = env::temp_dir().join(format!(
            "trajectdb_coord_pgwire_set_role_e2e_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir)?;
        let keys_path = dir.join("api_keys.txt");
        fs::write(&keys_path, format!("admin:{ADMIN_KEY}\n"))?;
        let cli_keys = vec![(Some("admin".to_string()), ADMIN_KEY.to_string())];

        let mut shard_handles = Vec::new();
        let mut ring = ConsistentHashRing::new(16);
        for sid in 0..2u32 {
            let mut shard_cfg = DbConfig::new(dir.join(format!("shard_{sid}")));
            shard_cfg.api_keys = vec![ADMIN_KEY.to_string()];
            let shard_db = TrajectDb::open(shard_cfg)?;
            register_cli_api_key_roles(&shard_db, &cli_keys)?;
            let shard_srv = trajectdb::server::http::spawn_server(shard_db, "127.0.0.1:0", 4)?;
            ring.add_shard(sid, vec![format!("http://{}", shard_srv.addr)]);
            shard_handles.push(shard_srv);
        }

        let coord_cfg = CoordinatorConfig::new("127.0.0.1:0").with_api_keys_file(&keys_path)?;
        let coord = spawn_coordinator_with_config(ring, coord_cfg)?;
        let pg_handler = coord.pgwire_sql_handler();
        let pg_srv = spawn_coordinator_pgwire_server(
            "127.0.0.1:0",
            pg_handler,
            None,
            32,
            true,
        )?;

        // Seed spans across three projects (acme=4, globex=3, initech=2) via the coordinator HTTP
        // batch endpoint using the admin API key.
        let now = now_unix_nanos();
        let mut span_objs = Vec::new();
        for (project, count) in [("acme", 4usize), ("globex", 3usize), ("initech", 2usize)] {
            for idx in 0..count {
                let s = Span {
                    trace_id: TraceId::new_random(),
                    span_id: SpanId::new_random(),
                    name: format!("{project}_span_{idx}"),
                    start_ns: now + (idx as u64) * 1_000,
                    end_ns: now + (idx as u64) * 1_000 + 500,
                    attributes: BTreeMap::from([(
                        "project_id".to_string(),
                        JsonValue::String(project.to_string()),
                    )]),
                    ..Span::default()
                };
                span_objs.push(s.to_json());
            }
        }
        let batch_body = JsonValue::Array(span_objs).to_canonical_string();
        {
            let mut http = TcpStream::connect(&coord.addr)?;
            http.set_read_timeout(Some(Duration::from_secs(10)))?;
            let req = format!(
                "POST /api/v1/spans/batch HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nX-Api-Key: {ADMIN_KEY}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{batch_body}",
                coord.addr,
                batch_body.len()
            );
            http.write_all(req.as_bytes())?;
            let mut resp = String::new();
            http.read_to_string(&mut resp)?;
            assert!(
                resp.starts_with("HTTP/1.1 200") || resp.starts_with("HTTP/1.1 201"),
                "coordinator batch ingest failed: {resp}"
            );
        }

        let connect_admin = || -> TcpStream {
            let mut c = TcpStream::connect(&pg_srv.addr).expect("connect coordinator pgwire");
            c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            pg_send_startup(&mut c, "admin");
            let (tag, payload) = pg_read_frame(&mut c).expect("password challenge");
            assert_eq!(tag, b'R');
            assert_eq!(payload, 3u32.to_be_bytes());
            let mut pw = ADMIN_KEY.as_bytes().to_vec();
            pw.push(0);
            let mut pmsg = vec![b'p'];
            pmsg.extend_from_slice(&((pw.len() + 4) as u32).to_be_bytes());
            pmsg.extend_from_slice(&pw);
            c.write_all(&pmsg).unwrap();
            loop {
                let (t, p) = pg_read_frame(&mut c).expect("startup response");
                assert_ne!(t, b'E', "admin login failed: {}", String::from_utf8_lossy(&p));
                if t == b'Z' {
                    break;
                }
            }
            c
        };

        let parse_project_counts = |frames: &[(u8, Vec<u8>)]| -> BTreeMap<String, usize> {
            assert!(
                !frames.iter().any(|(t, _)| *t == b'E'),
                "query failed: {frames:?}"
            );
            let mut counts = BTreeMap::new();
            for (tag, payload) in frames {
                if *tag != b'D' {
                    continue;
                }
                let ncols = u16::from_be_bytes([payload[0], payload[1]]) as usize;
                assert_eq!(ncols, 2);
                let mut pos = 2usize;
                let mut cols = Vec::with_capacity(2);
                for _ in 0..2 {
                    let len = i32::from_be_bytes([
                        payload[pos],
                        payload[pos + 1],
                        payload[pos + 2],
                        payload[pos + 3],
                    ]) as usize;
                    pos += 4;
                    cols.push(String::from_utf8_lossy(&payload[pos..pos + len]).into_owned());
                    pos += len;
                }
                let cnt: usize = cols[1].parse().expect("count integer");
                counts.insert(cols[0].clone(), cnt);
            }
            counts
        };

        // Configure acme_reader role, SELECT grant, and project_id = 'acme' policy across shards.
        {
            let mut setup = connect_admin();
            for ddl in [
                "CREATE ROLE acme_reader API_KEY 'k-acme-reader-e2e'",
                "GRANT SELECT ON spans TO acme_reader",
                "CREATE POLICY p_acme ON spans FOR acme_reader USING (project_id = 'acme')",
            ] {
                let frames = pg_simple_query(&mut setup, ddl);
                assert!(
                    !frames.iter().any(|(t, _)| *t == b'E'),
                    "{ddl}: {frames:?}"
                );
            }
        }

        // Verify SET ROLE and each variant is refused with 0A000 and blocks subsequent DELETE
        // and SELECT on the same session, leaving all globex rows untouched across both shards.
        for stmt in [
            "SET ROLE acme_reader",
            "SET LOCAL ROLE acme_reader",
            "SET SESSION AUTHORIZATION acme_reader",
            "set  role acme_reader",
            "SET\tROLE acme_reader",
            "EXPLAIN ANALYZE SET ROLE acme_reader",
            "\u{FEFF}SET ROLE acme_reader",
            "RESET ROLE",
        ] {
            let mut sess = connect_admin();
            let frames = pg_simple_query(&mut sess, stmt);
            let err = frames
                .iter()
                .find(|(t, _)| *t == b'E')
                .map(|(_, p)| String::from_utf8_lossy(p).into_owned())
                .unwrap_or_else(|| panic!("expected 0A000 ErrorResponse for {stmt:?}"));
            assert!(err.contains("C0A000"), "{stmt:?}: {err}");
            assert!(
                !frames
                    .iter()
                    .any(|(t, p)| *t == b'C' && p.starts_with(b"SET")),
                "{stmt:?}: unexpected SET CommandComplete"
            );

            // Same-session DELETE must fail and never execute on shards.
            let del_frames = pg_simple_query(
                &mut sess,
                "DELETE FROM spans WHERE project_id = 'globex'",
            );
            let del_err = del_frames
                .iter()
                .find(|(t, _)| *t == b'E')
                .map(|(_, p)| String::from_utf8_lossy(p).into_owned())
                .unwrap_or_else(|| panic!("same-session DELETE must fail after {stmt:?}"));
            assert!(del_err.contains("C42501"), "{stmt:?}: {del_err}");
            assert!(
                !del_frames.iter().any(|(t, _)| *t == b'C'),
                "{stmt:?}: DELETE produced CommandComplete"
            );

            // Same-session SELECT must also fail on the locked session.
            let sel_frames = pg_simple_query(
                &mut sess,
                "SELECT project_id, count() FROM spans GROUP BY project_id",
            );
            assert!(
                sel_frames.iter().any(|(t, _)| *t == b'E'),
                "{stmt:?}: same-session SELECT must fail on locked session"
            );
        }

        // Fresh admin session still sees all original counts (globex=3 preserved).
        {
            let mut verify = connect_admin();
            let frames = pg_simple_query(
                &mut verify,
                "SELECT project_id, count() FROM spans GROUP BY project_id",
            );
            let counts = parse_project_counts(&frames);
            assert_eq!(counts.get("acme").copied(), Some(4));
            assert_eq!(counts.get("globex").copied(), Some(3));
            assert_eq!(counts.get("initech").copied(), Some(2));
        }

        // Positive controls: allowlisted driver settings succeed, non-role unsupported SET
        // returns 0A000 without locking the session, and a clean admin session can DELETE initech.
        {
            let mut admin = connect_admin();
            for drv in ["SET extra_float_digits = 3", "SET application_name = 'psql'"] {
                let frames = pg_simple_query(&mut admin, drv);
                assert!(
                    !frames.iter().any(|(t, _)| *t == b'E'),
                    "{drv}: {frames:?}"
                );
                assert!(
                    frames
                        .iter()
                        .any(|(t, p)| *t == b'C' && p.starts_with(b"SET")),
                    "{drv}: missing SET tag"
                );
            }
            let geo_frames = pg_simple_query(
                &mut admin,
                "SET GEO RESIDENCY POLICY 'acme' REGION 'eu-west-1'",
            );
            let geo_err = geo_frames
                .iter()
                .find(|(t, _)| *t == b'E')
                .map(|(_, p)| String::from_utf8_lossy(p).into_owned())
                .expect("expected 0A000 for SET GEO RESIDENCY POLICY");
            assert!(geo_err.contains("C0A000"), "{geo_err}");

            let del_frames = pg_simple_query(
                &mut admin,
                "DELETE FROM spans WHERE project_id = 'initech'",
            );
            assert!(
                !del_frames.iter().any(|(t, _)| *t == b'E'),
                "clean admin DELETE failed: {del_frames:?}"
            );
        }

        {
            let mut verify = connect_admin();
            let frames = pg_simple_query(
                &mut verify,
                "SELECT project_id, count() FROM spans GROUP BY project_id",
            );
            let counts = parse_project_counts(&frames);
            assert_eq!(counts.get("acme").copied(), Some(4));
            assert_eq!(counts.get("globex").copied(), Some(3));
            assert_eq!(counts.get("initech").copied(), None);
        }

        pg_srv.stop();
        coord.stop();
        for s in shard_handles {
            s.stop();
        }
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn test_coordinator_pgwire_hardening_ssl_password_drain_and_budget() {
        let queries_run = Arc::new(AtomicUsize::new(0));
        let handler: Arc<dyn ClickHouseTcpHandler> = Arc::new(MockPgHandler {
            expected_key: Some("secret-pg-key".into()),
            query_delay: Duration::from_millis(80),
            queries_run: Arc::clone(&queries_run),
        });
        // Small 256-byte frame budget to deterministically verify 53200 OOM rejection!
        let handle = spawn_coordinator_pgwire_server_with_budget(
            "127.0.0.1:0",
            handler,
            None,
            16,
            true,
            256,
        )
        .expect("spawn coordinator pgwire");

        // 1. Duplicate SSLRequest must be rejected with 08P01 and closed!
        {
            let mut c = TcpStream::connect(&handle.addr).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let ssl_req = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
            c.write_all(&ssl_req).unwrap();
            let mut b = [0u8; 1];
            c.read_exact(&mut b).unwrap();
            assert_eq!(b[0], b'N', "first SSLRequest without TLS should reply 'N'");
            c.write_all(&ssl_req).unwrap();
            let (tag, payload) = pg_read_frame(&mut c).unwrap();
            assert_eq!(tag, b'E');
            let msg = String::from_utf8_lossy(&payload);
            assert!(msg.contains("08P01"), "expected 08P01 on duplicate SSLRequest, got {msg}");
        }

        // 2. --pg-require-password MUST challenge with AuthenticationCleartextPassword (tag R, 3)
        //    and reject empty password with 28P01 even if open handler!
        {
            let mut c = TcpStream::connect(&handle.addr).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            pg_send_startup(&mut c, "admin");
            let (tag, payload) = pg_read_frame(&mut c).unwrap();
            assert_eq!(tag, b'R');
            assert_eq!(payload, 3u32.to_be_bytes(), "must send AuthenticationCleartextPassword");
            // Send empty password -> 28P01
            let mut pmsg = Vec::new();
            pmsg.push(b'p');
            pmsg.extend_from_slice(&5u32.to_be_bytes());
            pmsg.push(0);
            c.write_all(&pmsg).unwrap();
            let (etag, epayload) = pg_read_frame(&mut c).unwrap();
            assert_eq!(etag, b'E');
            assert!(String::from_utf8_lossy(&epayload).contains("28P01"));
        }

        // 3. Global frame memory budget (>256 bytes) MUST fail with 53200 without allocating!
        {
            let mut c = TcpStream::connect(&handle.addr).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            pg_send_startup(&mut c, "admin");
            let _ = pg_read_frame(&mut c).unwrap(); // AuthCleartext
            let pw = b"secret-pg-key\0";
            let mut pmsg = vec![b'p'];
            pmsg.extend_from_slice(&((pw.len() + 4) as u32).to_be_bytes());
            pmsg.extend_from_slice(pw);
            c.write_all(&pmsg).unwrap();
            loop {
                let (t, _) = pg_read_frame(&mut c).unwrap();
                if t == b'Z' {
                    break;
                }
            }
            // Send a 512-byte SimpleQuery header (> 256-byte cap)
            let big_sql = format!("SELECT '{}'\0", "x".repeat(500));
            let mut qmsg = vec![b'Q'];
            qmsg.extend_from_slice(&((big_sql.len() + 4) as u32).to_be_bytes());
            qmsg.extend_from_slice(big_sql.as_bytes());
            c.write_all(&qmsg).unwrap();
            let (etag, epayload) = pg_read_frame(&mut c).unwrap();
            assert_eq!(etag, b'E');
            let msg = String::from_utf8_lossy(&epayload);
            assert!(msg.contains("53200"), "expected 53200 budget error, got {msg}");
        }

        // 4. Draining allows in-flight query to complete, then refuses new queries!
        {
            let mut c = TcpStream::connect(&handle.addr).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            pg_send_startup(&mut c, "admin");
            let _ = pg_read_frame(&mut c).unwrap();
            let pw = b"secret-pg-key\0";
            let mut pmsg = vec![b'p'];
            pmsg.extend_from_slice(&((pw.len() + 4) as u32).to_be_bytes());
            pmsg.extend_from_slice(pw);
            c.write_all(&pmsg).unwrap();
            loop {
                let (t, _) = pg_read_frame(&mut c).unwrap();
                if t == b'Z' {
                    break;
                }
            }
            // Start an in-flight query (takes 80ms) and immediately begin_drain()
            let sql = b"SELECT 1\0";
            let mut qmsg = vec![b'Q'];
            qmsg.extend_from_slice(&((sql.len() + 4) as u32).to_be_bytes());
            qmsg.extend_from_slice(sql);
            c.write_all(&qmsg).unwrap();
            thread::sleep(Duration::from_millis(15));
            handle.begin_drain();
            // First query MUST finish cleanly with ReadyForQuery ('Z')
            let mut saw_complete = false;
            loop {
                let (t, _) = pg_read_frame(&mut c).unwrap();
                if t == b'C' {
                    saw_complete = true;
                }
                if t == b'Z' {
                    break;
                }
            }
            assert!(saw_complete, "in-flight query must finish cleanly during drain");
            // Second query on same connection must NOT be executed after drain!
            let before = queries_run.load(Ordering::Acquire);
            let _ = c.write_all(&qmsg);
            let second_res = pg_read_frame(&mut c);
            if let Ok((t, p)) = second_res {
                assert_eq!(t, b'E', "post-drain query must error or close, got tag {}", t as char);
                assert!(String::from_utf8_lossy(&p).contains("57P01"));
            }
            assert_eq!(
                queries_run.load(Ordering::Acquire),
                before,
                "post-drain query must NOT execute"
            );
        }

        handle.stop();

        // 5. begin_drain on an unparseable addr must NOT connect to port 5432 or panic!
        let dummy = CoordinatorPgWireHandle {
            addr: "not-a-socket-addr".into(),
            draining: Arc::new(AtomicBool::new(false)),
            shutdown: Arc::new(AtomicBool::new(false)),
            accept_stopped: Arc::new(AtomicBool::new(true)),
            active_conns: Arc::new(AtomicUsize::new(0)),
            join: None,
        };
        dummy.begin_drain();
        assert!(dummy.draining.load(Ordering::Acquire));
    }

    #[test]
    fn test_validate_compliance_envelope_checks_every_top_level_field() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_cli_env_validate_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let bundle = db.verify_compliance().unwrap();

        let mut valid_map = canonical_compliance_envelope_fields(&bundle);
        valid_map.insert("bundle".into(), bundle.to_json_value());
        let valid_env = JsonValue::Object(valid_map.clone());

        // 1. Exact full envelope matching the verified bundle succeeds.
        let canonical = validate_compliance_envelope(&valid_env, &bundle)
            .expect("matching full envelope must pass");
        assert_eq!(
            canonical.get("signature_scheme").and_then(|v| v.as_str()),
            Some(COMPLIANCE_SIGNATURE_SCHEME)
        );
        assert_eq!(
            canonical.get("bundle_id").and_then(|v| v.as_str()),
            Some(bundle.bundle_id.as_str())
        );

        // 2. Tampering ANY top-level field MUST fail closed with Corruption.
        let tampered_cases: [(&str, JsonValue); 10] = [
            ("all_passed", JsonValue::Bool(!bundle.crypto_self_test.all_passed)),
            (
                "primitives_tested",
                JsonValue::Int(bundle.crypto_self_test.total_count as i64 + 1),
            ),
            (
                "passed_count",
                JsonValue::Int(bundle.crypto_self_test.passed_count as i64 + 1),
            ),
            (
                "elapsed_us",
                JsonValue::Int(bundle.crypto_self_test.total_elapsed_us as i64 + 1),
            ),
            ("report_digest", JsonValue::String("0".repeat(64))),
            ("bundle_id", JsonValue::String("forged-bundle-id".into())),
            ("bundle_digest", JsonValue::String("f".repeat(64))),
            ("signer_key_id", JsonValue::String("forged-key-id".into())),
            ("signature_scheme", JsonValue::String("NONE-UNSIGNED".into())),
            (
                "controls_count",
                JsonValue::Int(bundle.controls.len() as i64 + 5),
            ),
        ];
        for (field, bad_val) in tampered_cases {
            let mut bad_map = valid_map.clone();
            bad_map.insert(field.into(), bad_val);
            let err = validate_compliance_envelope(&JsonValue::Object(bad_map), &bundle)
                .expect_err(&format!("tampered top-level field '{field}' must be rejected"));
            let msg = format!("{err}");
            assert!(
                msg.contains(field),
                "error for tampered '{field}' should name the field, got: {msg}"
            );
        }

        // 3. Injecting an unexpected unsigned top-level field MUST fail closed.
        let mut extra_map = valid_map.clone();
        extra_map.insert("forged_claim".into(), JsonValue::Bool(true));
        let err_extra = validate_compliance_envelope(&JsonValue::Object(extra_map), &bundle)
            .expect_err("unexpected unsigned top-level field must be rejected");
        assert!(format!("{err_extra}").contains("forged_claim"));

        // 4. TRA-72: the unsigned `ledger_check` that `--bundle --url --json` adds to its report is
        // not bundle input either; an envelope carrying one is rejected like any unknown field.
        let mut ledger_check_map = valid_map.clone();
        let mut ledger_check = BTreeMap::new();
        ledger_check.insert("valid".to_string(), JsonValue::Bool(true));
        ledger_check_map.insert("ledger_check".into(), JsonValue::Object(ledger_check));
        let err_ledger_check =
            validate_compliance_envelope(&JsonValue::Object(ledger_check_map), &bundle)
                .expect_err("an envelope carrying ledger_check must be rejected");
        assert!(format!("{err_ledger_check}").contains("ledger_check"));

        let _ = fs::remove_dir_all(&dir);
    }

    /// TRA-72: `serve` shutdown must anchor buffered read outcomes even when the storage flush
    /// fails, and must still report that flush error.
    #[test]
    fn tra72_shutdown_audit_checkpoint_runs_when_storage_flush_fails() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_cli_shutdown_ckpt_{}",
            SpanId::new_random().to_hex()
        ));
        let path = dir.join("audit").join("siem_audit.jsonl");
        let anchor = dir.join(".siem_audit_anchor.json");
        let anchored_entries = || {
            let raw = fs::read_to_string(&anchor).unwrap();
            json::parse(raw.trim())
                .unwrap()
                .get("total_entries")
                .and_then(|v| v.as_i64())
                .unwrap()
        };
        let logger = trajectdb::security::AuditLogger::open(&path, true).unwrap();
        for i in 0..3 {
            logger
                .log_event_buffered("tester", "analyst", "acme", "sql.query", format!("SELECT {i}"), "allow")
                .unwrap();
        }
        assert_eq!(
            anchored_entries(),
            0,
            "buffered read outcomes must not move the checkpoint on their own"
        );

        let result = flush_then_checkpoint_audit(
            || Err(DbError::Storage("injected shutdown flush failure".into())),
            &logger,
        );
        assert!(
            matches!(result, Err(DbError::Storage(ref m)) if m.contains("injected shutdown flush failure")),
            "the flush error must still be returned, got {result:?}"
        );
        assert_eq!(
            anchored_entries(),
            3,
            "the shutdown checkpoint must cover the buffered records even when the flush fails"
        );

        drop(logger);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_object_store_prefixes_respects_cli_precedence_over_env() {
        let args = |argv: &[&str]| -> ParsedArgs {
            let owned: Vec<String> = argv.iter().map(|s| (*s).to_string()).collect();
            ParsedArgs::parse(
                &owned,
                &["--object-store-prefix", "--object-store-prefixes"],
                &[],
            )
            .unwrap()
        };

        // 1. CLI --object-store-prefix beats TRAJECTDB_OBJECT_STORE_PREFIXES
        let p = args(&["--object-store-prefix", "a"]);
        assert_eq!(
            resolve_object_store_prefixes_with_env(&p, "a".into(), Some("a,b,c")).unwrap(),
            vec!["a"]
        );

        // 2. Env list only returns [a, b, c]
        let p = args(&[]);
        assert_eq!(
            resolve_object_store_prefixes_with_env(&p, "trajectdb".into(), Some("a,b,c")).unwrap(),
            vec!["a", "b", "c"]
        );

        // 3. CLI --object-store-prefixes a,b returns [a, b]
        let p = args(&["--object-store-prefixes", "a,b"]);
        assert_eq!(
            resolve_object_store_prefixes_with_env(&p, "trajectdb".into(), Some("x,y,z")).unwrap(),
            vec!["a", "b"]
        );

        // 4. Nothing set returns [trajectdb]
        let p = args(&[]);
        assert_eq!(
            resolve_object_store_prefixes_with_env(&p, "trajectdb".into(), None).unwrap(),
            vec!["trajectdb"]
        );

        // 5. Passing both CLI flags fails closed
        let p = args(&["--object-store-prefix", "a", "--object-store-prefixes", "a,b"]);
        assert!(
            resolve_object_store_prefixes_with_env(&p, "a".into(), None).is_err(),
            "passing both singular and plural CLI prefix flags must error"
        );
    }

    #[test]
    fn tra270_stateless_prefix_env_adds_a_maintained_prefix() {
        let base = || vec!["trajectdb".to_string()];
        // Unset or blank: unchanged, as serve ignores a blank variable.
        assert_eq!(with_stateless_prefix(base(), None).unwrap(), base());
        assert_eq!(with_stateless_prefix(base(), Some("  ")).unwrap(), base());
        // Set: added after the resolved prefixes, never replacing them.
        assert_eq!(
            with_stateless_prefix(base(), Some("/lake/")).unwrap(),
            vec!["trajectdb".to_string(), "lake".to_string()]
        );
        // Already maintained: no duplicate worker for the same namespace.
        assert_eq!(
            with_stateless_prefix(vec!["a".into(), "lake".into()], Some("lake")).unwrap(),
            vec!["a".to_string(), "lake".to_string()]
        );
        // The bucket root cannot be maintained, so refuse instead of silently skipping it.
        assert!(with_stateless_prefix(base(), Some("/")).is_err());
    }

    #[test]
    fn test_validate_s3_endpoint_region_guard() {
        let err = validate_s3_endpoint_region("s3.us-east-1.amazonaws.com", "eu-west-1")
            .expect_err("mismatched AWS endpoint region must fail");
        let msg = format!("{err}");
        assert!(msg.contains("us-east-1"), "error must name endpoint region: {msg}");
        assert!(msg.contains("eu-west-1"), "error must name signing region: {msg}");

        validate_s3_endpoint_region("s3.eu-west-1.amazonaws.com", "eu-west-1")
            .expect("matching AWS endpoint region must pass");
        validate_s3_endpoint_region("s3.dualstack.eu-west-1.amazonaws.com", "eu-west-1")
            .expect("matching dualstack AWS endpoint region must pass");
        validate_s3_endpoint_region("minio.example.internal", "eu-west-1")
            .expect("non-AWS S3-compatible endpoint must pass");
        validate_s3_endpoint_region("s3.amazonaws.com", "eu-west-1")
            .expect("global s3.amazonaws.com endpoint has no region label and must pass");
    }

    #[test]
    fn test_detect_reader_stateless_s3_auto_and_explicit() {
        use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};

        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let prefix = "cluster-v3/shard-0";

        // Empty prefix defaults to classic unless explicitly flagged.
        assert!(!detect_reader_stateless_s3(&store, prefix, None, false));
        assert!(detect_reader_stateless_s3(&store, prefix, None, true));

        // Stateless CURRENT marker triggers auto-detection.
        store
            .put("cluster-v3/shard-0/stateless_manifests/CURRENT", b"1")
            .unwrap();
        assert!(detect_reader_stateless_s3(&store, prefix, None, false));

        // Stateless compacted prefix without CURRENT or v1 still triggers auto-detection via list.
        let store2: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let v5_key = trajectdb::storage::stateless_ingest::stateless_manifest_key(prefix, 5);
        store2.put(&v5_key, b"{}").unwrap();
        assert!(detect_reader_stateless_s3(&store2, prefix, None, false));

        // Classic manifest takes precedence when auto-detecting.
        let store3: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let cat = trajectdb::storage::compactor::ManifestCatalog::new(Arc::clone(&store3), prefix);
        let manifest = trajectdb::storage::compactor::ObjectStoreManifest {
            epoch: 1,
            parent_epoch: 0,
            raft_checkpoint: None,
            flushed_lsn: 1,
            next_segment_id: 1,
            created_ns: 1,
            writer_id: "writer-0".into(),
            owner_id: None,
            commit_nonce: "nonce-1".into(),
            segments: Vec::new(),
            segment_list_refs: Vec::new(),
            eval_ssts: Vec::new(),
            retired_segments: Vec::new(),
            catalog_v3_root_key: None,
            custom_tables_manifest_key: None,
            span_dedup_needed: None,
        };
        assert!(cat.try_commit(&manifest).unwrap());
        assert!(!detect_reader_stateless_s3(&store3, prefix, None, false));
        assert!(detect_reader_stateless_s3(&store3, prefix, None, true));
    }

    #[test]
    fn resolve_serve_multi_raft_keeps_single_group_false_even_when_node_id_reused() {
        let spec = "0=1@http://a|a:7200+2@http://b|b:7200,1=1@http://c|c:7200+2@http://d|d:7200";
        let (peers, shared_db) =
            resolve_serve_multi_raft_peers_and_shared_db(None, Some(spec), 0, 1).unwrap();
        assert!(!shared_db, "serve attaches one group and must not enable shared-DB mode");
        assert_eq!(peers.get(&2).map(String::as_str), Some("b:7200"));
        assert!(!peers.contains_key(&1));
    }

    #[test]
    fn resolve_serve_multi_raft_ignores_invalid_shards_spec_when_peers_given() {
        let bad_shards = "0=1@http://a|a:7200,0=2@http://b|b:7200";
        let (peers, shared_db) =
            resolve_serve_multi_raft_peers_and_shared_db(Some("2=b:7200"), Some(bad_shards), 0, 1)
                .unwrap();
        assert!(!shared_db);
        assert_eq!(peers.get(&2).map(String::as_str), Some("b:7200"));
    }
}
