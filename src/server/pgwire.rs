//! Production PostgreSQL Wire Protocol v3.0 Server (`pgwire`).
//!
//! Enables zero-SDK connectivity from standard PostgreSQL drivers & BI/SQL ecosystems:
//! `psql`, `psycopg3`, `psycopg2`, `pgjdbc` (DataGrip/DBeaver), Go `pgx`, `asyncpg`,
//! SQLAlchemy, Grafana, Superset, and DuckDB `postgres_scanner`.
//!
//! Features:
//! - Full **Extended Query Protocol** (`Parse`/`Bind`/`Describe`/`Execute`/`Close`/`Flush`/`Sync`)
//!   with proper error-state message discarding until `Sync` (`'S'`) and cursor `PortalSuspended` (`'s'`).
//! - **RFC 5802 / RFC 7677 SASL `SCRAM-SHA-256`** authentication (default; never transmits cleartext passwords!).
//! - **Native TLS 1.3 / mTLS** (`SSLRequest -> 'S'`, mandatory whenever TLS is configured).
//! - **Live `CancelRequest` (`80877102`)** backed by per-session random `(pid, secret_key)` wired directly
//!   into `QueryExecutionContext` cooperative cancellation!
//! - **Typed PostgreSQL OIDs** (`INT8=20`, `FLOAT8=701`, `BOOL=16`, `JSONB=3802`, `TEXT=25`), both text & binary formats.
//! - **Accurate Command Tags** (`SELECT n`, `INSERT 0 n`, `UPDATE n`, `DELETE n`, `BEGIN`, `COMMIT`, `ROLLBACK`, `SET`).
//! - **`pg_catalog` & `information_schema` introspection**, `SELECT version()`, `SHOW`, and generic `SET`
//!   (never bypassing `SET ROLE` / `RESET ROLE`!).
//! - **Pool-friendly configurable concurrency** (`max_connections = 256`, `idle_timeout = 3600s`, no forced 300s kill),
//!   clean `57P01` idle/shutdown notice, streaming row flushes (every 256 rows), and resilient accept-error backoff!

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::codec::base64::{base64_decode, base64_encode};
use crate::codec::json::JsonValue;
use crate::crypto::tls::{MaybeTlsStream, TlsServerConfig};
use crate::engine::TrajectDb;
use crate::error::{DbError, Result};
use crate::query::executor::QueryResult;
use crate::security::{ScramVerifier, SCRAM_DEFAULT_ITERATIONS};

const SSL_REQUEST_CODE: u32 = 80877103;
const CANCEL_REQUEST_CODE: u32 = 80877102;
const PROTOCOL_V3: u32 = 196608; // (3 << 16) | 0

const MAX_PG_PARAMS: usize = 1024;
const MAX_PG_ARRAY_NESTING_DEPTH: usize = 8;
const MAX_PG_ARRAY_TOTAL_ELEMS: usize = 65_536;
const MAX_EXPANDED_SQL_BYTES: usize = 16 * 1024 * 1024;
const MAX_PG_PREPARED_STMTS: usize = 256;
const MAX_PG_PORTALS: usize = 256;
const MAX_PG_SESSION_SQL_BUFFER_BYTES: usize = 8 * 1024 * 1024;

// PostgreSQL Built-in Type OIDs
const OID_BOOL: u32 = 16;
const OID_BYTEA: u32 = 17;
const OID_CHAR: u32 = 18;
const OID_NAME: u32 = 19;
const OID_INT8: u32 = 20;
const OID_INT2: u32 = 21;
const OID_INT4: u32 = 23;
const OID_REGPROC: u32 = 24;
const OID_TEXT: u32 = 25;
const OID_OID: u32 = 26;
const OID_JSON: u32 = 114;
const OID_UNKNOWN: u32 = 705;
const OID_FLOAT4: u32 = 700;
const OID_FLOAT8: u32 = 701;
const OID_BOOL_ARRAY: u32 = 1000;
const OID_INT2_ARRAY: u32 = 1005;
const OID_INT4_ARRAY: u32 = 1007;
const OID_TEXT_ARRAY: u32 = 1009;
const OID_VARCHAR_ARRAY: u32 = 1015;
const OID_INT8_ARRAY: u32 = 1016;
const OID_FLOAT4_ARRAY: u32 = 1021;
const OID_FLOAT8_ARRAY: u32 = 1022;
const OID_OID_ARRAY: u32 = 1028;
const OID_BPCHAR: u32 = 1042;
const OID_VARCHAR: u32 = 1043;
const OID_DATE: u32 = 1082;
const OID_TIME: u32 = 1083;
const OID_TIMESTAMP: u32 = 1114;
const OID_TIMESTAMP_ARRAY: u32 = 1115;
const OID_DATE_ARRAY: u32 = 1182;
const OID_TIMESTAMPTZ: u32 = 1184;
const OID_TIMESTAMPTZ_ARRAY: u32 = 1185;
const OID_INTERVAL: u32 = 1186;
const OID_NUMERIC_ARRAY: u32 = 1231;
const OID_NUMERIC: u32 = 1700;
const OID_REGCLASS: u32 = 2205;
const OID_UUID: u32 = 2950;
const OID_UUID_ARRAY: u32 = 2951;
const OID_JSONB: u32 = 3802;
const OID_JSONB_ARRAY: u32 = 3807;

/// Days between Unix epoch (`1970-01-01`) and PostgreSQL epoch (`2000-01-01`).
const PG_EPOCH_UNIX_DAYS: i64 = 10_957;
/// Microseconds between Unix epoch (`1970-01-01T00:00:00Z`) and PostgreSQL epoch (`2000-01-01T00:00:00Z`).
const PG_EPOCH_UNIX_MICROS: i64 = 946_684_800_000_000;

/// Authentication mode for PGwire connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgAuthMode {
    /// RFC 5802 / RFC 7677 SASL `SCRAM-SHA-256` (recommended production default).
    ScramSha256,
    /// Legacy `AuthenticationCleartextPassword` (opt-in only; should only be used over TLS).
    Cleartext,
}

/// Configuration for the PostgreSQL Wire Protocol v3.0 server.
#[derive(Clone)]
pub struct PgWireConfig {
    pub bind_addr: String,
    pub max_connections: usize,
    pub idle_timeout: Duration,
    pub max_session_lifetime: Option<Duration>,
    pub tls: Option<TlsServerConfig>,
    pub require_tls: bool,
    pub auth_mode: PgAuthMode,
    /// Query governor the sessions take their query permits from (`None`: the process-wide
    /// [`crate::server::global_query_governor`]).
    pub query_governor: Option<&'static crate::server::QueryConcurrencyGovernor>,
    /// How long a query waits for a governor permit before it fails with SQLSTATE 53000
    /// (default [`crate::server::DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT`]).
    pub query_wait_timeout: Duration,
}

impl PgWireConfig {
    pub fn new(bind_addr: impl Into<String>) -> Self {
        Self {
            bind_addr: bind_addr.into(),
            max_connections: 256,
            idle_timeout: Duration::from_secs(3600),
            max_session_lifetime: None,
            tls: None,
            require_tls: false,
            auth_mode: PgAuthMode::ScramSha256,
            query_governor: None,
            query_wait_timeout: crate::server::DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
        }
    }
}

thread_local! {
    /// The query governor and permit wait timeout of the session this thread serves.
    static SESSION_GOVERNOR: std::cell::Cell<
        Option<(&'static crate::server::QueryConcurrencyGovernor, Duration)>,
    > = const { std::cell::Cell::new(None) };
}

type CancelRegistry = Arc<Mutex<HashMap<(u32, u32), Arc<AtomicBool>>>>;

pub struct PgWireHandle {
    pub addr: String,
    shutdown: Arc<AtomicBool>,
    draining: Arc<AtomicBool>,
    accept_stopped: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
    session_panics: Arc<AtomicUsize>,
    join: Option<thread::JoinHandle<()>>,
}

impl PgWireHandle {
    pub fn active_connections(&self) -> usize {
        self.active_conns.load(Ordering::Acquire)
    }

    /// Number of session handler panics caught by `catch_unwind` since server startup.
    pub fn session_panics(&self) -> usize {
        self.session_panics.load(Ordering::Acquire)
    }

    /// Stop accepting new PostgreSQL TCP connections immediately while allowing active
    /// sessions and in-flight queries to complete cleanly before shutdown.
    pub fn begin_drain(&self) {
        self.draining.store(true, Ordering::SeqCst);
        if !self.accept_stopped.load(Ordering::Acquire) {
            crate::server::http::wake_blocking_listener(&self.addr);
            let deadline = Instant::now() + Duration::from_millis(100);
            while !self.accept_stopped.load(Ordering::Acquire) && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(1));
            }
        }
    }

    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    pub fn stop(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        self.draining.store(true, Ordering::SeqCst);
        if !self.shutdown.swap(true, Ordering::SeqCst)
            && !self.accept_stopped.load(Ordering::Acquire)
        {
            crate::server::http::wake_blocking_listener(&self.addr);
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
        // Gracefully wait up to 5s for active sessions (already cancelled on shutdown) to flush
        // their ErrorResponse and close cleanly so clients never see an ambiguous disconnect.
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.active_conns.load(Ordering::Acquire) > 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for PgWireHandle {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

/// Spawn a PostgreSQL Wire Protocol v3.0 TCP server with default production config (`SCRAM-SHA-256`, 256 conns).
pub fn spawn_pgwire_server(db: TrajectDb, bind_addr: &str) -> Result<PgWireHandle> {
    spawn_pgwire_server_with_config(db, PgWireConfig::new(bind_addr))
}

/// Spawn a PostgreSQL Wire Protocol v3.0 server with native TLS 1.3 / mTLS (`SSLRequest` -> `'S'`) and SCRAM-SHA-256.
pub fn spawn_pgwire_server_tls(
    db: TrajectDb,
    bind_addr: &str,
    tls: Option<TlsServerConfig>,
    require_tls: bool,
) -> Result<PgWireHandle> {
    let mut cfg = PgWireConfig::new(bind_addr);
    cfg.tls = tls;
    cfg.require_tls = require_tls;
    spawn_pgwire_server_with_config(db, cfg)
}

/// Spawn a PostgreSQL Wire Protocol v3.0 server with full `PgWireConfig` control.
pub fn spawn_pgwire_server_with_config(db: TrajectDb, mut cfg: PgWireConfig) -> Result<PgWireHandle> {
    // Whenever TLS is configured, strictly require TLS to eliminate downgrade attacks!
    cfg.require_tls = cfg.require_tls || cfg.tls.is_some();
    cfg.max_connections = cfg.max_connections.max(1);

    let listener = TcpListener::bind(&cfg.bind_addr).map_err(|e| {
        let hint = if e.kind() == std::io::ErrorKind::AddrInUse {
            " (is PostgreSQL or another service already listening on this port? Override with --pg-bind)"
        } else {
            ""
        };
        std::io::Error::new(
            e.kind(),
            format!("cannot bind --pg-bind {}: {e}{hint}", cfg.bind_addr),
        )
    })?;
    let local_addr = listener.local_addr()?.to_string();
    listener.set_nonblocking(true)?;

    let shutdown = Arc::new(AtomicBool::new(false));
    let sd = shutdown.clone();
    let draining = Arc::new(AtomicBool::new(false));
    let dr = draining.clone();
    let accept_stopped = Arc::new(AtomicBool::new(false));
    let accept_stopped_loop = accept_stopped.clone();
    let active_conns = Arc::new(AtomicUsize::new(0));
    let active_for_loop = active_conns.clone();
    let session_panics = Arc::new(AtomicUsize::new(0));
    let panics_for_loop = session_panics.clone();
    let cancel_registry: CancelRegistry = Arc::new(Mutex::new(HashMap::new()));

    let join = thread::spawn(move || {
        let mut fd_paused = false;
        while !sd.load(Ordering::SeqCst) && !dr.load(Ordering::SeqCst) {
            // With the process descriptor budget used up, leave new clients in the kernel
            // backlog instead of accepting them.
            let Some(fd_admission) = super::fd_admission_before_accept(&mut fd_paused) else {
                continue;
            };
            match listener.accept() {
                Ok((stream, _)) => {
                    if sd.load(Ordering::SeqCst) || dr.load(Ordering::SeqCst) {
                        drop(stream);
                        break;
                    }
                    let _ = stream.set_nonblocking(false);
                    let fd_permit = match fd_admission {
                        super::FdAdmission::Serve(permit) => permit,
                        super::FdAdmission::Refuse(_permit) => {
                            let mut plain = MaybeTlsStream::Plain(stream);
                            let _ = send_error(&mut plain, "53300", "too many connections");
                            let _ = plain.flush();
                            continue;
                        }
                    };
                    let current = active_for_loop.fetch_add(1, Ordering::AcqRel);
                    if current >= cfg.max_connections {
                        active_for_loop.fetch_sub(1, Ordering::AcqRel);
                        let mut plain = MaybeTlsStream::Plain(stream);
                        let _ = send_error(&mut plain, "53300", "too many connections");
                        let _ = plain.flush();
                        continue;
                    }
                    let db_c = db.clone();
                    let cfg_c = cfg.clone();
                    let sd_c = sd.clone();
                    let active_c = active_for_loop.clone();
                    let panics_c = panics_for_loop.clone();
                    let cancel_c = cancel_registry.clone();
                    if thread::Builder::new()
                        .name("trajectdb-pgwire-sess".into())
                        .spawn(move || {
                            struct ConnSlotGuard(Arc<AtomicUsize>);
                            impl Drop for ConnSlotGuard {
                                fn drop(&mut self) {
                                    self.0.fetch_sub(1, Ordering::AcqRel);
                                }
                            }
                            let _slot = ConnSlotGuard(active_c);
                            let _fd_permit = fd_permit;
                            // One thread per session: a query waiting for a permit blocks only
                            // this client, so it queues up to the governor timeout.
                            super::set_thread_wait_class(super::WaitClass::PerConnection);
                            SESSION_GOVERNOR.set(Some((
                                cfg_c
                                    .query_governor
                                    .unwrap_or_else(super::global_query_governor),
                                cfg_c.query_wait_timeout,
                            )));
                            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                                let _ = handle_pg_session(stream, db_c, cfg_c, sd_c, cancel_c);
                            }))
                            .is_err()
                            {
                                panics_c.fetch_add(1, Ordering::AcqRel);
                            }
                        })
                        .is_err()
                    {
                        active_for_loop.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => {
                    if sd.load(Ordering::SeqCst) || dr.load(Ordering::SeqCst) {
                        break;
                    }
                    // Resilient accept loop: NEVER exit permanently on transient OS errors (EMFILE/ECONNABORTED)!
                    thread::sleep(Duration::from_millis(20));
                }
            }
        }
        drop(listener);
        accept_stopped_loop.store(true, Ordering::Release);
    });

    Ok(PgWireHandle {
        addr: local_addr,
        shutdown,
        draining,
        accept_stopped,
        active_conns,
        session_panics,
        join: Some(join),
    })
}

fn read_exact_deadline(
    stream: &mut MaybeTlsStream,
    buf: &mut [u8],
    deadline: Instant,
    shutdown: &AtomicBool,
) -> std::io::Result<()> {
    let mut read = 0usize;
    while read < buf.len() {
        if shutdown.load(Ordering::Relaxed) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "server shutting down",
            ));
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "pgwire message deadline exceeded",
            ));
        }
        // Poll every <= 500ms so graceful shutdown can interrupt idle sessions cleanly!
        let slice = deadline
            .duration_since(now)
            .min(Duration::from_millis(500))
            .max(Duration::from_millis(1));
        let _ = stream.set_read_timeout(Some(slice));
        match stream.read(&mut buf[read..]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "pgwire peer closed connection",
                ));
            }
            Ok(n) => read += n,
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Incrementally read `len` bytes from a PGwire stream with a hard deadline, using a fixed
/// 16 KiB stack scratch buffer so a spoofed 16 MiB message length never pre-allocates upfront.
fn read_exact_incremental_deadline(
    stream: &mut MaybeTlsStream,
    len: usize,
    deadline: Instant,
    shutdown: &AtomicBool,
) -> std::io::Result<Vec<u8>> {
    const CHUNK_BYTES: usize = 16 * 1024;
    let mut out = Vec::new();
    let mut remaining = len;
    let mut scratch = [0u8; CHUNK_BYTES];
    while remaining > 0 {
        if shutdown.load(Ordering::Relaxed) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "server shutting down",
            ));
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "pgwire message body deadline exceeded",
            ));
        }
        let slice = deadline
            .duration_since(now)
            .min(Duration::from_millis(500))
            .max(Duration::from_millis(1));
        let _ = stream.set_read_timeout(Some(slice));
        let to_read = remaining.min(scratch.len());
        match stream.read(&mut scratch[..to_read]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "pgwire peer closed connection",
                ));
            }
            Ok(n) => {
                out.extend_from_slice(&scratch[..n]);
                remaining -= n;
            }
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

/// Carry Decimal display scale alongside the OID across Describe, Bind and
/// Execute, even when clients skip the portal description.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PgResultType {
    oid: u32,
    scale: Option<u8>,
}

impl From<u32> for PgResultType {
    fn from(oid: u32) -> Self {
        Self { oid, scale: None }
    }
}

impl PgResultType {
    fn from_cast(ty: &str) -> Self {
        let oid = pg_cast_type_to_oid(ty);
        // Carry Decimal display scale only; temporal casts may yield either UTC nanoseconds
        // (string/typed-column inputs) or raw epoch integers (untyped integer inputs), so leave
        // `scale = None` and let `parse_pg_timestamp_to_pg_micros_with_prec` decode by magnitude.
        let scale = if oid == OID_NUMERIC {
            crate::storage::custom_tables::CustomColType::parse_type(ty)
                .ok()
                .as_ref()
                .and_then(numeric_column_scale)
        } else {
            None
        };
        Self { oid, scale }
    }
}

fn numeric_column_scale(ty: &crate::storage::custom_tables::CustomColType) -> Option<u8> {
    use crate::storage::custom_tables::CustomColType;
    match ty {
        CustomColType::Decimal { scale, .. } => Some(*scale),
        CustomColType::DateTime(_) => Some(0),
        CustomColType::DateTime64(p) | CustomColType::DateTime64Tz(p, _) => Some((*p).min(9)),
        CustomColType::Nullable(inner) | CustomColType::LowCardinality(inner) => numeric_column_scale(inner),
        _ => None,
    }
}

#[derive(Clone)]
struct PreparedStmt {
    sql: String,
    param_oids: Vec<u32>,
    // Clients may issue Describe(S) and skip Describe(P) entirely. Keep that contract.
    described_types: Vec<PgResultType>,
    // Set only when Describe(S) listed a `*` or `t.*` over a JOIN.
    join_star: Option<JoinStarShape>,
}

/// The columns Describe('S') announced for a statement with a `*` or `t.*` over a JOIN, whether
/// it expanded that item over every joined table or listed one table's columns only. The
/// catalog cannot see undeclared columns stored in the rows, an empty join input returns fewer
/// columns, and a one-table listing can have the executed width with other columns, so the
/// executed names are checked against these before any row is sent. The result typing checks
/// its own one-table listing the same way before it types columns by position.
#[derive(Clone)]
struct JoinStarShape {
    names: Vec<String>,
    /// `true` at each position a `*` or `t.*` produced. Other projection items keep the width
    /// check.
    from_star: Vec<bool>,
}

impl JoinStarShape {
    /// The executed columns have the announced width and, at every position the `*` produced,
    /// the announced name.
    fn matches(&self, columns: &[String]) -> bool {
        columns.len() == self.names.len()
            && self
                .names
                .iter()
                .zip(&self.from_star)
                .zip(columns)
                .all(|((name, star), column)| !*star || name.eq_ignore_ascii_case(column))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PgTxState {
    Idle,
    InTx,
    Failed,
}

impl PgTxState {
    fn wire_byte(self) -> &'static [u8] {
        match self {
            PgTxState::Idle => b"I",
            PgTxState::InTx => b"T",
            PgTxState::Failed => b"E",
        }
    }
}

struct Portal {
    bound_sql: String,
    result_formats: Vec<i16>,
    executed: bool,
    columns: Vec<String>,
    col_types: Vec<PgResultType>,
    rows: Vec<Vec<JsonValue>>,
    cursor_pos: usize,
    command_tag: String,
    param_updates: Vec<(String, String)>,
    returns_rows: bool,
    // Copied from the statement at Bind, together with `col_types`.
    join_star: Option<JoinStarShape>,
}

impl Portal {
    /// The executed columns differ from the ones Describe('S') announced for its `*` or `t.*`
    /// over a JOIN.
    fn join_star_differs(&self, columns: &[String]) -> bool {
        self.join_star
            .as_ref()
            .is_some_and(|shape| !shape.matches(columns))
    }

    /// Without Describe('P') the client decodes the rows with the Describe('S') description.
    /// Preserve the OIDs chosen by Describe(S), even when Bind replaces a
    /// placeholder with a literal whose runtime representation differs.
    /// A result of another width is refused, and so is a `*` or `t.*` over a JOIN whose executed
    /// names differ from the announced ones, because the announced types would then belong to
    /// other columns. An empty result has no cell to decode, so it keeps the announced
    /// description, as PostgreSQL does.
    fn accept_columns(
        &mut self,
        columns: Vec<String>,
        oids: Vec<PgResultType>,
        no_rows: bool,
    ) -> std::result::Result<(), &'static str> {
        if let Some(shape) = &self.join_star
            && !shape.matches(&columns)
        {
            if no_rows {
                self.columns = shape.names.clone();
                return Ok(());
            }
            return Err(if columns.len() == shape.names.len() {
                "prepared result column names changed"
            } else {
                "prepared result column count changed"
            });
        }
        if self.col_types.is_empty() {
            self.col_types = oids;
        } else if self.col_types.len() != columns.len() {
            return Err("prepared result column count changed");
        }
        self.columns = columns;
        Ok(())
    }

    /// Describe('P') sends this portal's own RowDescription before any DataRow, and the
    /// client decodes the portal with it. When Describe('S') could not predict the executed
    /// shape (`SELECT *` over a JOIN that is not only custom tables, MINE, RECALL, rows with
    /// undeclared columns, or rows whose values are incompatible with the statically planned
    /// OID), the executed shape replaces the statement description here.
    /// The caller passes OIDs typed for the executed columns when `join_star_differs` or
    /// `retyped` holds. An empty `SELECT *` over a JOIN keeps the announced description.
    /// Execute without Describe('P') still refuses a changed shape.
    fn describe_columns(
        &mut self,
        columns: Vec<String>,
        oids: Vec<PgResultType>,
        no_rows: bool,
        retyped: bool,
    ) {
        let star_differs = self.join_star_differs(&columns);
        if star_differs
            && no_rows
            && let Some(shape) = &self.join_star
        {
            self.columns = shape.names.clone();
            return;
        }
        if star_differs || retyped || self.col_types.len() != columns.len() {
            self.col_types = oids;
        }
        self.columns = columns;
    }
}

/// Parse PostgreSQL StartupMessage `options` string (`-c key=val`, `--key=val`, etc.) into GUC pairs.
fn parse_pg_startup_options(options: &str) -> Vec<(String, String)> {
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut chars = options.chars().peekable();
    let mut in_sq = false;
    let mut in_dq = false;
    while let Some(ch) = chars.next() {
        match ch {
            '\\' if !in_sq => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            '\'' if !in_dq => in_sq = !in_sq,
            '"' if !in_sq => in_dq = !in_dq,
            c if c.is_ascii_whitespace() && !in_sq && !in_dq => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }

    let mut out = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok == "-c" {
            if let Some(pair) = tokens.get(i + 1)
                && let Some((k, v)) = pair.split_once('=')
            {
                let key = k.trim().to_ascii_lowercase();
                if !key.is_empty() {
                    out.push((key, v.trim().to_string()));
                }
            }
            i += 2;
        } else if let Some(rest) = tok.strip_prefix("-c")
            && let Some((k, v)) = rest.split_once('=')
        {
            let key = k.trim().to_ascii_lowercase();
            if !key.is_empty() {
                out.push((key, v.trim().to_string()));
            }
            i += 1;
        } else if let Some(rest) = tok.strip_prefix("--")
            && let Some((k, v)) = rest.split_once('=')
        {
            let key = k.trim().to_ascii_lowercase();
            if !key.is_empty() {
                out.push((key, v.trim().to_string()));
            }
            i += 1;
        } else {
            i += 1;
        }
    }
    out
}

fn pg_guc_default_value(key: &str) -> Option<&'static str> {
    match key {
        "timezone" => Some("UTC"),
        "datestyle" => Some("ISO, MDY"),
        "client_encoding" => Some("UTF8"),
        "server_encoding" => Some("UTF8"),
        "standard_conforming_strings" => Some("on"),
        "transaction_isolation" | "default_transaction_isolation" => Some("read committed"),
        "transaction_read_only" | "default_transaction_read_only" => Some("off"),
        "search_path" => Some("public"),
        "application_name" => Some(""),
        "extra_float_digits" => Some("1"),
        "statement_timeout" | "lock_timeout" | "idle_in_transaction_session_timeout" => Some("0"),
        "integer_datetimes" => Some("on"),
        "max_identifier_length" => Some("63"),
        // TrajectDB has no JIT compiler. asyncpg reads this before type introspection.
        "jit" => Some("off"),
        _ => None,
    }
}

/// Canonical PostgreSQL wire name for GUCs that emit `ParameterStatus` (`'S'`) on change.
fn pg_tracked_guc_wire_name(key: &str) -> Option<&'static str> {
    match key {
        "timezone" => Some("TimeZone"),
        "datestyle" => Some("DateStyle"),
        "client_encoding" => Some("client_encoding"),
        "application_name" => Some("application_name"),
        "standard_conforming_strings" => Some("standard_conforming_strings"),
        "default_transaction_read_only" => Some("default_transaction_read_only"),
        _ => None,
    }
}

fn handle_pg_session(
    raw_stream: TcpStream,
    db: TrajectDb,
    cfg: PgWireConfig,
    shutdown: Arc<AtomicBool>,
    cancel_registry: CancelRegistry,
) -> std::io::Result<()> {
    let _ = raw_stream.set_nodelay(true);
    let mut stream = MaybeTlsStream::Plain(raw_stream);
    let startup_deadline = Instant::now() + Duration::from_secs(15);
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    stream.set_write_timeout(Some(Duration::from_secs(15)))?;

    // 1. Startup / SSLRequest / CancelRequest handshake
    let mut requested_user: Option<String> = None;
    let mut database_name = "trajectdb".to_string();
    let mut active_database: Option<String> = None;
    let mut startup_gucs: Vec<(String, String)> = Vec::new();
    let mut saw_ssl_request = false;
    loop {
        let mut len_buf = [0u8; 4];
        if read_exact_deadline(&mut stream, &mut len_buf, startup_deadline, &shutdown).is_err() {
            return Ok(());
        }
        let msg_len = u32::from_be_bytes(len_buf) as usize;
        if !(8..=65_536).contains(&msg_len) {
            return Ok(());
        }
        let mut body = vec![0u8; msg_len - 4];
        read_exact_deadline(&mut stream, &mut body, startup_deadline, &shutdown)?;
        let code = u32::from_be_bytes(body[0..4].try_into().unwrap());

        if code == CANCEL_REQUEST_CODE {
            // Live Query Cancellation (CancelRequest: length=16, code=80877102, pid:u32, secret:u32)
            if body.len() >= 12 {
                let target_pid = u32::from_be_bytes(body[4..8].try_into().unwrap());
                let target_secret = u32::from_be_bytes(body[8..12].try_into().unwrap());
                if let Ok(reg) = cancel_registry.lock()
                    && let Some(flag) = reg.get(&(target_pid, target_secret))
                {
                    flag.store(true, Ordering::SeqCst);
                }
            }
            return Ok(());
        }

        if code == SSL_REQUEST_CODE {
            if saw_ssl_request || stream.is_tls() {
                send_error(&mut stream, "08P01", "duplicate SSLRequest rejected")?;
                let _ = stream.flush();
                return Ok(());
            }
            saw_ssl_request = true;
            if let Some(ref tls_cfg) = cfg.tls {
                stream.write_all(b"S")?;
                stream.flush()?;
                let Some(tcp) = stream.take_plain() else {
                    return Ok(());
                };
                stream = match tls_cfg.accept_with_deadline(tcp, startup_deadline) {
                    Ok(upgraded) => upgraded,
                    Err(_) => return Ok(()),
                };
            } else {
                stream.write_all(b"N")?;
                stream.flush()?;
            }
            continue;
        }

        if code != PROTOCOL_V3 {
            send_error(&mut stream, "0A000", "unsupported PostgreSQL protocol version")?;
            let _ = stream.flush();
            return Ok(());
        }
        if cfg.require_tls && !stream.is_tls() {
            send_error(&mut stream, "28000", "SSL/TLS connection is required")?;
            let _ = stream.flush();
            return Ok(());
        }

        let mut parts = body[4..].split(|&b| b == 0);
        while let (Some(k), Some(v)) = (parts.next(), parts.next()) {
            if k.is_empty() {
                break;
            }
            let key_str = String::from_utf8_lossy(k).to_string();
            let val_str = String::from_utf8_lossy(v).to_string();
            let key_low = key_str.to_ascii_lowercase();
            if key_low == "user" {
                if !val_str.is_empty() {
                    requested_user = Some(val_str);
                }
            } else if key_low == "database" {
                if !val_str.is_empty() {
                    database_name = val_str;
                }
            } else if key_low == "options" {
                for (ok, ov) in parse_pg_startup_options(&val_str) {
                    startup_gucs.push((ok, ov));
                }
            } else if !key_low.is_empty() {
                startup_gucs.push((key_low, val_str));
            }
        }
        break;
    }

    // Log protocol outcomes only. Never pass the startup message or
    // authentication exchange to the audit logger.
    let login_denied = || {
        crate::engine::audit::AuditLabels::current(Some("unverified"), None)
            .record(&db, "auth.pgwire.denied", "28P01", "deny", false);
    };
    // 2. Authentication (RFC 7677 SCRAM-SHA-256 default; optional Cleartext opt-in)
    let mut verified_role: Option<String> = None;
    let role_requires_pw = requested_user
        .as_deref()
        .is_some_and(|u| db.role_exists(u));
    let authenticated_login = db.requires_auth() || role_requires_pw;
    if authenticated_login {
        match cfg.auth_mode {
            PgAuthMode::ScramSha256 => {
                match authenticate_scram_sha256(
                    &mut stream,
                    &db,
                    requested_user.as_deref(),
                    startup_deadline,
                    &shutdown,
                )? {
                    Some(role_opt) => verified_role = role_opt,
                    None => {
                        login_denied();
                        return Ok(());
                    }
                }
            }
            PgAuthMode::Cleartext => {
                write_msg(&mut stream, b'R', &3u32.to_be_bytes())?; // AuthenticationCleartextPassword
                stream.flush()?;
                let mut ptag = [0u8; 1];
                if read_exact_deadline(&mut stream, &mut ptag, startup_deadline, &shutdown).is_err()
                    || ptag[0] != b'p'
                {
                    login_denied();
                    send_error(&mut stream, "28P01", "password authentication required")?;
                    let _ = stream.flush();
                    return Ok(());
                }
                let mut plen_buf = [0u8; 4];
                read_exact_deadline(&mut stream, &mut plen_buf, startup_deadline, &shutdown)?;
                let plen = u32::from_be_bytes(plen_buf) as usize;
                if !(4..=4096).contains(&plen) {
                    login_denied();
                    send_error(&mut stream, "28P01", "invalid password message")?;
                    let _ = stream.flush();
                    return Ok(());
                }
                let mut pbody = vec![0u8; plen - 4];
                read_exact_deadline(&mut stream, &mut pbody, startup_deadline, &shutdown)?;
                let pw =
                    String::from_utf8_lossy(pbody.strip_suffix(&[0]).unwrap_or(&pbody)).to_string();
                if !db.is_api_key_authorized(Some(&pw)) {
                    login_denied();
                    send_error(&mut stream, "28P01", "password authentication failed")?;
                    let _ = stream.flush();
                    return Ok(());
                }
                verified_role = db.resolve_api_key_role(Some(&pw));
            }
        }
    }

    stream.set_write_timeout(Some(Duration::from_secs(30)))?;

    // Validate client_encoding before recording auth.pgwire.success or sending AuthenticationOk,
    // so refused non-UTF-8 startups never emit a login-success audit record or ParameterStatus.
    if let Err(msg) = validate_pg_startup_client_encoding(&startup_gucs) {
        send_error(&mut stream, "22023", msg)?;
        let _ = stream.flush();
        return Ok(());
    }

    // 3. Startup Completion: AuthenticationOk + full PostgreSQL ParameterStatus + random BackendKeyData
    let role_name = verified_role;
    let success_labels =
        crate::engine::audit::AuditLabels::current(role_name.as_deref(), role_name.as_deref());
    if authenticated_login {
        // A login that presented a credential needs its access record before it is accepted,
        // under the same `--audit-on-failure` rule as HTTP requests.
        if let Err(msg) = success_labels.record_login(&db, "auth.pgwire.success", "PGwire") {
            send_error(&mut stream, "58030", &msg)?;
            let _ = stream.flush();
            return Ok(());
        }
    } else {
        success_labels.record(&db, "auth.pgwire.success", "PGwire", "allow", false);
    }
    write_msg(&mut stream, b'R', &0u32.to_be_bytes())?; // AuthenticationOk
    let session_user = role_name
        .as_deref()
        .or(requested_user.as_deref())
        .unwrap_or("trajectdb");
    let is_super = if db.is_role_superuser(role_name.as_deref()) {
        "on"
    } else {
        "off"
    };
    let pg_server_version = format!("15.0 (TrajectDB {})", env!("CARGO_PKG_VERSION"));

    let mut session_params: HashMap<String, String> = HashMap::new();
    session_params.insert("timezone".into(), "UTC".into());
    session_params.insert("datestyle".into(), "ISO, MDY".into());
    session_params.insert("client_encoding".into(), "UTF8".into());
    session_params.insert("server_encoding".into(), "UTF8".into());
    session_params.insert("standard_conforming_strings".into(), "on".into());
    session_params.insert("server_version".into(), pg_server_version.clone());
    session_params.insert("server_version_num".into(), "150000".into());
    session_params.insert("transaction_isolation".into(), "read committed".into());
    session_params.insert("default_transaction_isolation".into(), "read committed".into());
    let ro_default = if db.is_read_only() { "on" } else { "off" };
    session_params.insert("transaction_read_only".into(), ro_default.into());
    session_params.insert("default_transaction_read_only".into(), ro_default.into());
    session_params.insert("max_identifier_length".into(), "63".into());
    session_params.insert("search_path".into(), "public".into());
    session_params.insert("application_name".into(), String::new());
    session_params.insert("extra_float_digits".into(), "1".into());
    session_params.insert("statement_timeout".into(), "0".into());
    session_params.insert("lock_timeout".into(), "0".into());
    session_params.insert("idle_in_transaction_session_timeout".into(), "0".into());
    session_params.insert("integer_datetimes".into(), "on".into());
    session_params.insert("is_superuser".into(), is_super.into());
    session_params.insert("session_authorization".into(), session_user.into());

    // Apply StartupMessage GUCs (`search_path`, `statement_timeout`, `extra_float_digits`,
    // `application_name`, `options=-c k=v`, etc.) while keeping read-only server/security GUCs immutable!
    for (gk, gv) in startup_gucs {
        // Driver startup defaults (including options=-c) cannot change the UTC engine.
        if matches!(
            gk.as_str(),
            "timezone"
                | "is_superuser"
                | "session_authorization"
                | "server_version"
                | "server_version_num"
                | "server_encoding"
                | "integer_datetimes"
                | "role"
        ) {
            continue;
        }
        if db.is_read_only()
            && matches!(
                gk.as_str(),
                "transaction_read_only" | "default_transaction_read_only"
            )
        {
            continue;
        }
        if is_pg_client_encoding_key(&gk) {
            session_params.insert("client_encoding".into(), "UTF8".into());
            continue;
        }
        session_params.insert(gk, gv);
    }

    send_param(&mut stream, "server_version", &pg_server_version)?;
    send_param(&mut stream, "server_encoding", "UTF8")?;
    send_param(
        &mut stream,
        "client_encoding",
        session_params.get("client_encoding").map(String::as_str).unwrap_or("UTF8"),
    )?;
    send_param(
        &mut stream,
        "standard_conforming_strings",
        session_params
            .get("standard_conforming_strings")
            .map(String::as_str)
            .unwrap_or("on"),
    )?;
    send_param(&mut stream, "integer_datetimes", "on")?;
    send_param(
        &mut stream,
        "DateStyle",
        session_params.get("datestyle").map(String::as_str).unwrap_or("ISO, MDY"),
    )?;
    send_param(
        &mut stream,
        "TimeZone",
        session_params.get("timezone").map(String::as_str).unwrap_or("UTC"),
    )?;
    send_param(&mut stream, "is_superuser", is_super)?;
    send_param(&mut stream, "session_authorization", session_user)?;
    send_param(
        &mut stream,
        "application_name",
        session_params.get("application_name").map(String::as_str).unwrap_or(""),
    )?;
    send_param(
        &mut stream,
        "default_transaction_read_only",
        session_params
            .get("default_transaction_read_only")
            .map(String::as_str)
            .unwrap_or(ro_default),
    )?;
    send_param(
        &mut stream,
        "transaction_read_only",
        session_params
            .get("transaction_read_only")
            .map(String::as_str)
            .unwrap_or(ro_default),
    )?;

    // Unique per-session random (backend_pid, secret_key) registered for CancelRequest!
    let mut rnd = [0u8; 8];
    fill_csprng(&mut rnd)?;
    // PostgreSQL BackendKeyData PID & `pg_backend_pid()` are signed INT4 (`1..=i32::MAX`);
    // masking bit 31 prevents >i32::MAX PIDs from overflowing binary INT4 encoding (`asyncpg`).
    let backend_pid = (u32::from_be_bytes(rnd[0..4].try_into().unwrap()) & 0x7FFF_FFFF).max(1);
    let secret_key = u32::from_be_bytes(rnd[4..8].try_into().unwrap()).max(1);
    let cancel_flag = Arc::new(AtomicBool::new(false));
    if let Ok(mut reg) = cancel_registry.lock() {
        reg.insert((backend_pid, secret_key), cancel_flag.clone());
    }
    let mut bkd = Vec::with_capacity(8);
    bkd.extend_from_slice(&backend_pid.to_be_bytes());
    bkd.extend_from_slice(&secret_key.to_be_bytes());
    write_msg(&mut stream, b'K', &bkd)?;
    write_msg(&mut stream, b'Z', b"I")?; // ReadyForQuery (Idle)
    stream.flush()?;

    // RAII cleanup: rollback uncommitted tx + deregister CancelRequest token on disconnect/panic
    struct PgSessionGuard {
        db: TrajectDb,
        session_id: String,
        cancel_registry: CancelRegistry,
        pid: u32,
        secret: u32,
    }
    impl Drop for PgSessionGuard {
        fn drop(&mut self) {
            let _ = self.db.rollback_tx_in(&self.session_id);
            if let Ok(mut reg) = self.cancel_registry.lock() {
                reg.remove(&(self.pid, self.secret));
            }
        }
    }
    let session_guard = PgSessionGuard {
        db: db.clone(),
        session_id: format!("pg_{}", crate::model::ids::SpanId::new_random().to_hex()),
        cancel_registry,
        pid: backend_pid,
        secret: secret_key,
    };

    let mut prepared_stmts: HashMap<String, PreparedStmt> = HashMap::new();
    let mut portals: HashMap<String, Portal> = HashMap::new();
    let mut in_error_state = false;
    let mut tx_state = PgTxState::Idle;

    let session_start = Instant::now();
    'messages: loop {
        let now = Instant::now();
        if let Some(max_life) = cfg.max_session_lifetime
            && now.duration_since(session_start) >= max_life
        {
            let _ = send_error(
                &mut stream,
                "57P01",
                "terminating connection due to max_session_lifetime",
            );
            let _ = stream.flush();
            break;
        }
        let idle_deadline = now + cfg.idle_timeout;
        let msg_deadline = match cfg.max_session_lifetime {
            Some(ml) => idle_deadline.min(session_start + ml),
            None => idle_deadline,
        };

        let mut tag = [0u8; 1];
        match read_exact_deadline(&mut stream, &mut tag, msg_deadline, &shutdown) {
            Ok(()) => {}
            Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut => {
                let _ = send_error(
                    &mut stream,
                    "57P01",
                    "terminating connection due to idle session timeout",
                );
                let _ = stream.flush();
                break;
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {
                let _ = send_error(
                    &mut stream,
                    "57P01",
                    "terminating connection due to administrator shutdown",
                );
                let _ = stream.flush();
                break;
            }
            Err(_) => break,
        }

        let mut len_buf = [0u8; 4];
        if read_exact_deadline(&mut stream, &mut len_buf, msg_deadline, &shutdown).is_err() {
            break;
        }
        let msg_len = u32::from_be_bytes(len_buf) as usize;
        if !(4..=16 * 1024 * 1024).contains(&msg_len) {
            break;
        }
        let body_deadline = (Instant::now() + Duration::from_secs(60)).min(msg_deadline);
        let Ok(body) = read_exact_incremental_deadline(
            &mut stream,
            msg_len - 4,
            body_deadline,
            &shutdown,
        ) else {
            break;
        };

        // PostgreSQL Extended Query Protocol error rule: after an error in an extended query cycle,
        // silently ignore all messages EXCEPT Terminate ('X') and Sync ('S')!
        if in_error_state && tag[0] != b'S' && tag[0] != b'X' {
            continue;
        }

        match tag[0] {
            b'X' => break, // Terminate
            b'H' => {
                // Flush
                stream.flush()?;
            }
            b'S' => {
                // Sync: exit error recovery state and emit ReadyForQuery
                in_error_state = false;
                if tx_state == PgTxState::Idle && db.in_transaction_in(&session_guard.session_id) {
                    tx_state = PgTxState::InTx;
                }
                write_msg(&mut stream, b'Z', tx_state.wire_byte())?;
                stream.flush()?;
            }
            b'Q' => {
                // Simple Query (null-terminated SQL; may contain `;`-separated statements)
                in_error_state = false;
                cancel_flag.store(false, Ordering::SeqCst);
                let raw_sql =
                    String::from_utf8_lossy(body.strip_suffix(&[0]).unwrap_or(&body))
                        .trim()
                        .to_string();
                if raw_sql.is_empty() {
                    write_msg(&mut stream, b'I', &[])?; // EmptyQueryResponse
                } else {
                    for stmt_sql in split_sql_statements(&raw_sql) {
                        let s = stmt_sql.trim();
                        if s.is_empty() {
                            continue;
                        }
                        let copy_norm =
                            normalize_pg_whitespace(&strip_pg_sql_comments(s)).to_ascii_uppercase();
                        if is_pg_copy_from_stdin(&copy_norm) {
                            match handle_pg_copy_from_stdin(
                                &mut stream,
                                &db,
                                s,
                                role_name.as_deref(),
                                &session_guard.session_id,
                                active_database.as_deref(),
                                &session_params,
                                &mut tx_state,
                                msg_deadline,
                                &shutdown,
                            ) {
                                Ok(PgCopyOutcome::Completed { inserted, .. }) => {
                                    send_command_complete(&mut stream, &format!("COPY {inserted}"))?;
                                    continue;
                                }
                                Ok(PgCopyOutcome::Terminate) => break 'messages,
                                Err((sqlstate, msg)) => {
                                    send_error(&mut stream, &sqlstate, &msg)?;
                                    break;
                                }
                            }
                        }
                        match exec_pg_sql(
                            &db,
                            s,
                            PgSessionCtx {
                                role: role_name.as_deref(),
                                session_user,
                                backend_pid,
                                session_id: &session_guard.session_id,
                                database_name: &database_name,
                                active_database: active_database.as_deref(),
                                described_types: &[],
                            },
                            &mut session_params,
                            &mut tx_state,
                            &cancel_flag,
                        ) {
                            Ok(PgExecOutcome::Rows {
                                columns,
                                col_types,
                                rows,
                                command_tag,
                            }) => {
                                send_row_description(&mut stream, &columns, &col_types, &[])?;
                                for (i, row) in rows.iter().enumerate() {
                                    send_data_row(&mut stream, row, &col_types, &[])?;
                                    if (i + 1) % 256 == 0 {
                                        stream.flush()?;
                                    }
                                }
                                send_command_complete(&mut stream, &command_tag)?;
                            }
                            Ok(PgExecOutcome::Command {
                                tag: tag_str,
                                param_updates,
                                database_update,
                            }) => {
                                if let Some(new_db) = database_update {
                                    database_name = new_db.clone();
                                    active_database = Some(new_db);
                                }
                                for (pk, pv) in &param_updates {
                                    send_param(&mut stream, pk, pv)?;
                                }
                                send_command_complete(&mut stream, &tag_str)?;
                            }
                            Err((sqlstate, msg)) => {
                                send_error(&mut stream, &sqlstate, &msg)?;
                                break;
                            }
                        }
                    }
                }
                if tx_state == PgTxState::Idle && db.in_transaction_in(&session_guard.session_id) {
                    tx_state = PgTxState::InTx;
                }
                write_msg(&mut stream, b'Z', tx_state.wire_byte())?;
                stream.flush()?;
            }
            b'P' => {
                // Parse: stmt_name\0, sql\0, u16 num_oids, [u32 oid]...
                match parse_ext_parse(&body) {
                    Ok((stmt_name, sql, mut param_oids)) => {
                        if !prepared_stmts.contains_key(&stmt_name)
                            && prepared_stmts.len() >= MAX_PG_PREPARED_STMTS
                        {
                            send_error(
                                &mut stream,
                                "54000",
                                &format!(
                                    "prepared statement limit exceeded (max {MAX_PG_PREPARED_STMTS})"
                                ),
                            )?;
                            in_error_state = true;
                            continue;
                        }
                        let prev_bytes = prepared_stmts
                            .get(&stmt_name)
                            .map(|p| p.sql.len().saturating_add(stmt_name.len()))
                            .unwrap_or(0);
                        let new_total = pg_session_sql_buffer_bytes(&prepared_stmts, &portals)
                            .saturating_sub(prev_bytes)
                            .saturating_add(sql.len())
                            .saturating_add(stmt_name.len());
                        if new_total > MAX_PG_SESSION_SQL_BUFFER_BYTES {
                            send_error(
                                &mut stream,
                                "54000",
                                "session prepared SQL buffer exceeds 8 MiB limit",
                            )?;
                            in_error_state = true;
                            continue;
                        }
                        infer_pg_param_oids(&db, &sql, role_name.as_deref(), &mut param_oids);
                        prepared_stmts.insert(
                            stmt_name,
                            PreparedStmt { sql, param_oids, described_types: Vec::new(), join_star: None },
                        );
                        write_msg(&mut stream, b'1', &[])?; // ParseComplete
                    }
                    Err((code, msg)) => {
                        send_error(&mut stream, &code, &msg)?;
                        in_error_state = true;
                    }
                }
            }
            b'B' => {
                // Bind: portal_name\0, stmt_name\0, param_formats, params, result_formats
                match parse_ext_bind(&body, &prepared_stmts) {
                    Ok((portal_name, bound_sql, result_formats, described_types, join_star)) => {
                        if !portals.contains_key(&portal_name) && portals.len() >= MAX_PG_PORTALS {
                            send_error(
                                &mut stream,
                                "54000",
                                &format!("portal limit exceeded (max {MAX_PG_PORTALS})"),
                            )?;
                            in_error_state = true;
                            continue;
                        }
                        let prev_bytes = portals
                            .get(&portal_name)
                            .map(|p| p.bound_sql.len().saturating_add(portal_name.len()))
                            .unwrap_or(0);
                        let new_total = pg_session_sql_buffer_bytes(&prepared_stmts, &portals)
                            .saturating_sub(prev_bytes)
                            .saturating_add(bound_sql.len())
                            .saturating_add(portal_name.len());
                        if new_total > MAX_PG_SESSION_SQL_BUFFER_BYTES {
                            send_error(
                                &mut stream,
                                "54000",
                                "session portal SQL buffer exceeds 8 MiB limit",
                            )?;
                            in_error_state = true;
                            continue;
                        }
                        portals.insert(
                            portal_name,
                            Portal {
                                bound_sql,
                                result_formats,
                                executed: false,
                                columns: Vec::new(),
                                col_types: described_types,
                                rows: Vec::new(),
                                cursor_pos: 0,
                                command_tag: String::new(),
                                param_updates: Vec::new(),
                                returns_rows: false,
                                join_star,
                            },
                        );
                        write_msg(&mut stream, b'2', &[])?; // BindComplete
                    }
                    Err((code, msg)) => {
                        send_error(&mut stream, &code, &msg)?;
                        in_error_state = true;
                    }
                }
            }
            b'D' => {
                // Describe: 'S' (statement) or 'P' (portal) + name\0
                if body.len() < 2 {
                    send_error(&mut stream, "08P01", "malformed Describe message")?;
                    in_error_state = true;
                    continue;
                }
                let kind = body[0];
                let name = read_cstr(&body[1..]).unwrap_or_default();
                match kind {
                    b'S' => {
                        if let Some(ps) = prepared_stmts.get_mut(&name) {
                            // 1) ParameterDescription ('t')
                            let mut tbuf = Vec::with_capacity(2 + ps.param_oids.len() * 4);
                            tbuf.extend_from_slice(&(ps.param_oids.len() as u16).to_be_bytes());
                            for oid in &ps.param_oids {
                                tbuf.extend_from_slice(&oid.to_be_bytes());
                            }
                            write_msg(&mut stream, b't', &tbuf)?;
                            // 2) RowDescription ('T') or NoData ('n') — schema-aware projection inference (NEVER double-executes!)
                            // Only this call expands `SELECT *` over a JOIN from the catalog; the
                            // portal checks the executed names against `join_star`.
                            let mut join_star = None;
                            if let Some((cols, oids)) =
                                describe_prepared_statement_in_database_with_params(
                                    &db,
                                    &ps.sql,
                                    role_name.as_deref(),
                                    active_database.as_deref(),
                                    &ps.param_oids,
                                    Some(&mut join_star),
                                )
                            {
                                let oids = bare_param_select_result_types(&ps.sql, &ps.param_oids)
                                    .filter(|types| types.len() == cols.len())
                                    .unwrap_or(oids);
                                send_row_description(&mut stream, &cols, &oids, &[])?;
                                ps.described_types = oids;
                                ps.join_star = join_star;
                            } else {
                                write_msg(&mut stream, b'n', &[])?; // NoData
                            }
                        } else {
                            send_error(
                                &mut stream,
                                "26000",
                                &format!("prepared statement \"{name}\" does not exist"),
                            )?;
                            in_error_state = true;
                        }
                    }
                    b'P' => {
                        if let Some(portal) = portals.get_mut(&name) {
                            let copy_norm = normalize_pg_whitespace(&strip_pg_sql_comments(
                                &portal.bound_sql,
                            ))
                            .to_ascii_uppercase();
                            if is_pg_copy_from_stdin(&copy_norm) {
                                write_msg(&mut stream, b'n', &[])?; // NoData
                                continue;
                            }
                            if !portal.executed {
                                let execute_inner_sql = {
                                    let cleaned = strip_pg_sql_comments(&portal.bound_sql);
                                    let trimmed = cleaned.trim().trim_end_matches(';').trim();
                                    if split_sql_statements(trimmed).len() == 1
                                        && let Ok(crate::query::ast::Statement::ExecutePrepared {
                                            name: prep_name,
                                            params: prep_params,
                                        }) = crate::query::parser::parse_query(trimmed)
                                    {
                                        db.prepared_stmt_sql(&prep_name, role_name.as_deref())
                                            .and_then(|tpl| {
                                                crate::security::bind_prepared_params(
                                                    &tpl,
                                                    &prep_params,
                                                )
                                                .ok()
                                            })
                                    } else {
                                        None
                                    }
                                };
                                let eval_sql = execute_inner_sql
                                    .as_deref()
                                    .unwrap_or(&portal.bound_sql);
                                if !portal_safe_to_eager_describe(eval_sql) {
                                    // NEVER execute DML, DDL, PURGE, DELETE USER, DROP INDEX,
                                    // transaction/session control, EXPLAIN ANALYZE, or writable
                                    // CTEs during Describe('P') without an explicit Execute!
                                    let mut join_star = None;
                                    if let Some((cols, oids)) =
                                        describe_prepared_statement_in_database(
                                            &db,
                                            eval_sql,
                                            role_name.as_deref(),
                                            active_database.as_deref(),
                                            Some(&mut join_star),
                                        )
                                    {
                                        portal.columns = cols;
                                        portal.col_types = oids;
                                        portal.join_star = join_star;
                                        portal.returns_rows = true;
                                    } else {
                                        portal.returns_rows = false;
                                    }
                                } else {
                                    cancel_flag.store(false, Ordering::SeqCst);
                                    match exec_pg_sql(
                                        &db,
                                        eval_sql,
                                        PgSessionCtx {
                                            role: role_name.as_deref(),
                                            session_user,
                                            backend_pid,
                                            session_id: &session_guard.session_id,
                                            database_name: &database_name,
                                            active_database: active_database.as_deref(),
                                            described_types: &portal.col_types,
                                        },
                                        &mut session_params,
                                        &mut tx_state,
                                        &cancel_flag,
                                    ) {
                                        Ok(PgExecOutcome::Rows {
                                            columns,
                                            col_types,
                                            rows,
                                            command_tag,
                                        }) => {
                                            // A result of the announced width was typed with the
                                            // announced OIDs. When a JOIN star returned other names,
                                            // or when any executed row is incompatible with the
                                            // statically planned OID (e.g. jagged or empty-inner
                                            // nested arrays), re-infer from the executed rows before
                                            // sending RowDescription.
                                            let needs_retype = !rows.is_empty()
                                                && portal.col_types.len() == columns.len()
                                                && (portal.join_star_differs(&columns)
                                                    || col_types.iter().enumerate().any(|(ci, ty)| {
                                                        rows.iter()
                                                            .filter_map(|r| r.get(ci))
                                                            .filter(|v| !matches!(v, JsonValue::Null))
                                                            .any(|v| {
                                                                !pg_value_compatible_with_oid(v, ty.oid)
                                                            })
                                                    }));
                                            let col_types = if needs_retype {
                                                infer_result_column_types_with_schema_in_database(
                                                    &db,
                                                    eval_sql,
                                                    role_name.as_deref(),
                                                    active_database.as_deref(),
                                                    &columns,
                                                    &rows,
                                                )
                                            } else {
                                                col_types
                                            };
                                            portal.describe_columns(
                                                columns,
                                                col_types,
                                                rows.is_empty(),
                                                needs_retype,
                                            );
                                            portal.executed = true;
                                            portal.returns_rows = true;
                                            portal.rows = rows;
                                            portal.command_tag = command_tag;
                                            portal.param_updates.clear();
                                        }
                                        Ok(PgExecOutcome::Command {
                                            tag: tag_str,
                                            param_updates,
                                            database_update,
                                        }) => {
                                            if let Some(new_db) = database_update {
                                                database_name = new_db.clone();
                                                active_database = Some(new_db);
                                            }
                                            portal.executed = true;
                                            portal.returns_rows = false;
                                            portal.command_tag = tag_str;
                                            portal.param_updates = param_updates;
                                        }
                                        Err((code, msg)) => {
                                            send_error(&mut stream, &code, &msg)?;
                                            in_error_state = true;
                                            continue;
                                        }
                                    }
                                }
                            }
                            if portal.returns_rows {
                                send_row_description(
                                    &mut stream,
                                    &portal.columns,
                                    &portal.col_types,
                                    &portal.result_formats,
                                )?;
                            } else {
                                write_msg(&mut stream, b'n', &[])?; // NoData
                            }
                        } else {
                            send_error(
                                &mut stream,
                                "34000",
                                &format!("portal \"{name}\" does not exist"),
                            )?;
                            in_error_state = true;
                        }
                    }
                    _ => {
                        send_error(&mut stream, "08P01", "invalid Describe target type")?;
                        in_error_state = true;
                    }
                }
            }
            b'E' => {
                // Execute: portal_name\0, u32 max_rows (0 = unlimited)
                let Some(zpos) = body.iter().position(|&b| b == 0) else {
                    send_error(&mut stream, "08P01", "malformed Execute message")?;
                    in_error_state = true;
                    continue;
                };
                if zpos + 5 > body.len() {
                    send_error(&mut stream, "08P01", "truncated Execute max_rows")?;
                    in_error_state = true;
                    continue;
                }
                let portal_name = String::from_utf8_lossy(&body[..zpos]).to_string();
                let max_rows =
                    u32::from_be_bytes(body[zpos + 1..zpos + 5].try_into().unwrap()) as usize;
                let Some(portal) = portals.get_mut(&portal_name) else {
                    send_error(
                        &mut stream,
                        "34000",
                        &format!("portal \"{portal_name}\" does not exist"),
                    )?;
                    in_error_state = true;
                    continue;
                };
                if !portal.executed {
                    cancel_flag.store(false, Ordering::SeqCst);
                    if portal.bound_sql.trim().is_empty() {
                        portal.executed = true;
                        write_msg(&mut stream, b'I', &[])?; // EmptyQueryResponse
                        continue;
                    }
                    let copy_norm = normalize_pg_whitespace(&strip_pg_sql_comments(
                        &portal.bound_sql,
                    ))
                    .to_ascii_uppercase();
                    if is_pg_copy_from_stdin(&copy_norm) {
                        match handle_pg_copy_from_stdin(
                            &mut stream,
                            &db,
                            &portal.bound_sql,
                            role_name.as_deref(),
                            &session_guard.session_id,
                            active_database.as_deref(),
                            &session_params,
                            &mut tx_state,
                            msg_deadline,
                            &shutdown,
                        ) {
                            Ok(PgCopyOutcome::Completed { inserted }) => {
                                portal.executed = true;
                                portal.returns_rows = false;
                                portal.command_tag = format!("COPY {inserted}");
                                portal.param_updates.clear();
                            }
                            Ok(PgCopyOutcome::Terminate) => break 'messages,
                            Err((code, msg)) => {
                                send_error(&mut stream, &code, &msg)?;
                                in_error_state = true;
                                continue;
                            }
                        }
                    } else {
                    match exec_pg_sql(
                        &db,
                        &portal.bound_sql,
                        PgSessionCtx {
                            role: role_name.as_deref(),
                            session_user,
                            backend_pid,
                            session_id: &session_guard.session_id,
                            database_name: &database_name,
                            active_database: active_database.as_deref(),
                            described_types: &portal.col_types,
                        },
                        &mut session_params,
                        &mut tx_state,
                        &cancel_flag,
                    ) {
                        Ok(PgExecOutcome::Rows {
                            columns,
                            col_types,
                            rows,
                            command_tag,
                        }) => {
                            if let Err(message) =
                                portal.accept_columns(columns, col_types, rows.is_empty())
                            {
                                send_error(&mut stream, "0A000", message)?;
                                in_error_state = true;
                                continue;
                            }
                            portal.executed = true;
                            portal.returns_rows = true;
                            portal.rows = rows;
                            portal.command_tag = command_tag;
                            portal.param_updates.clear();
                        }
                        Ok(PgExecOutcome::Command {
                            tag: tag_str,
                            param_updates,
                            database_update,
                        }) => {
                            if let Some(new_db) = database_update {
                                database_name = new_db.clone();
                                active_database = Some(new_db);
                            }
                            portal.executed = true;
                            portal.returns_rows = false;
                            portal.command_tag = tag_str;
                            portal.param_updates = param_updates;
                        }
                        Err((code, msg)) => {
                            send_error(&mut stream, &code, &msg)?;
                            in_error_state = true;
                            continue;
                        }
                    }
                    }
                }
                if portal.returns_rows {
                    let end = if max_rows == 0 {
                        portal.rows.len()
                    } else {
                        portal.cursor_pos.saturating_add(max_rows).min(portal.rows.len())
                    };
                    let mut sent_in_batch = 0usize;
                    for row in &portal.rows[portal.cursor_pos..end] {
                        if let Err(err) = send_data_row(&mut stream, row, &portal.col_types, &portal.result_formats) {
                            let state = match err.kind() {
                                std::io::ErrorKind::InvalidData => "22003",
                                std::io::ErrorKind::Unsupported => "42883",
                                _ => return Err(err),
                            };
                            if tx_state == PgTxState::InTx {
                                tx_state = PgTxState::Failed;
                            }
                            send_error(&mut stream, state, &err.to_string())?;
                            in_error_state = true;
                            continue 'messages;
                        }
                        sent_in_batch += 1;
                        if sent_in_batch.is_multiple_of(256) {
                            stream.flush()?;
                        }
                    }
                    portal.cursor_pos = end;
                    if max_rows > 0 && portal.cursor_pos < portal.rows.len() {
                        write_msg(&mut stream, b's', &[])?; // PortalSuspended
                    } else {
                        send_command_complete(&mut stream, &portal.command_tag)?;
                    }
                } else {
                    for (pk, pv) in portal.param_updates.drain(..) {
                        send_param(&mut stream, &pk, &pv)?;
                    }
                    send_command_complete(&mut stream, &portal.command_tag)?;
                }
            }
            b'C' => {
                // Close: 'S' or 'P' + name\0
                if body.len() < 2 {
                    send_error(&mut stream, "08P01", "malformed Close message")?;
                    in_error_state = true;
                    continue;
                }
                let kind = body[0];
                let name = read_cstr(&body[1..]).unwrap_or_default();
                match kind {
                    b'S' => {
                        prepared_stmts.remove(&name);
                        write_msg(&mut stream, b'3', &[])?; // CloseComplete
                    }
                    b'P' => {
                        portals.remove(&name);
                        write_msg(&mut stream, b'3', &[])?; // CloseComplete
                    }
                    _ => {
                        send_error(&mut stream, "08P01", "invalid Close target type")?;
                        in_error_state = true;
                    }
                }
            }
            other => {
                send_error(
                    &mut stream,
                    "0A000",
                    &format!("unsupported PostgreSQL frontend message type '{}'", other as char),
                )?;
                in_error_state = true;
            }
        }
    }
    Ok(())
}

// ============================================================================
// RFC 5802 / RFC 7677 SASL SCRAM-SHA-256 Authentication
// ============================================================================

fn fill_csprng(buf: &mut [u8]) -> std::io::Result<()> {
    getrandom::getrandom(buf)
        .map_err(|e| std::io::Error::other(format!("CSPRNG entropy failure: {e}")))
}

/// Returns `Ok(Some(verified_role))` on success, `Ok(None)` after sending `28P01` ErrorResponse on failure.
fn authenticate_scram_sha256(
    stream: &mut MaybeTlsStream,
    db: &TrajectDb,
    username: Option<&str>,
    deadline: Instant,
    shutdown: &AtomicBool,
) -> std::io::Result<Option<Option<String>>> {
    authenticate_scram_sha256_with_rng(stream, db, username, deadline, shutdown, fill_csprng)
}

fn authenticate_scram_sha256_with_rng<F>(
    stream: &mut MaybeTlsStream,
    db: &TrajectDb,
    username: Option<&str>,
    deadline: Instant,
    shutdown: &AtomicBool,
    mut fill_rng: F,
) -> std::io::Result<Option<Option<String>>>
where
    F: FnMut(&mut [u8]) -> std::io::Result<()>,
{
    // 1. Send AuthenticationSASL (10) advertising SCRAM-SHA-256\0\0
    let mut mech_buf = Vec::new();
    mech_buf.extend_from_slice(&10u32.to_be_bytes());
    mech_buf.extend_from_slice(b"SCRAM-SHA-256\0\0");
    write_msg(stream, b'R', &mech_buf)?;
    stream.flush()?;

    // 2. Read SASLInitialResponse ('p')
    let mut tag = [0u8; 1];
    if read_exact_deadline(stream, &mut tag, deadline, shutdown).is_err() || tag[0] != b'p' {
        send_error(stream, "28P01", "SCRAM-SHA-256 SASLInitialResponse required")?;
        let _ = stream.flush();
        return Ok(None);
    }
    let mut len_buf = [0u8; 4];
    read_exact_deadline(stream, &mut len_buf, deadline, shutdown)?;
    let plen = u32::from_be_bytes(len_buf) as usize;
    if !(8..=8192).contains(&plen) {
        send_error(stream, "28P01", "invalid SASLInitialResponse length")?;
        let _ = stream.flush();
        return Ok(None);
    }
    let mut body = vec![0u8; plen - 4];
    read_exact_deadline(stream, &mut body, deadline, shutdown)?;
    let Some(zpos) = body.iter().position(|&b| b == 0) else {
        send_error(stream, "28P01", "malformed SASL mechanism")?;
        let _ = stream.flush();
        return Ok(None);
    };
    let mech = String::from_utf8_lossy(&body[..zpos]);
    if mech != "SCRAM-SHA-256" || zpos + 5 > body.len() {
        send_error(stream, "28P01", "unsupported SASL mechanism; use SCRAM-SHA-256")?;
        let _ = stream.flush();
        return Ok(None);
    }
    let init_len = i32::from_be_bytes(body[zpos + 1..zpos + 5].try_into().unwrap());
    if init_len <= 0 || zpos + 5 + (init_len as usize) > body.len() {
        send_error(stream, "28P01", "missing SCRAM client-first-message")?;
        let _ = stream.flush();
        return Ok(None);
    }
    let client_first = String::from_utf8_lossy(&body[zpos + 5..zpos + 5 + init_len as usize]).to_string();
    // Split GS2 header (`n,,` or `y,,`) from client-first-message-bare
    let parts: Vec<&str> = client_first.splitn(3, ',').collect();
    if parts.len() != 3 {
        send_error(stream, "28P01", "malformed SCRAM client-first-message")?;
        let _ = stream.flush();
        return Ok(None);
    }
    let gs2_header = format!("{},{},", parts[0], parts[1]);
    let client_first_bare = parts[2];
    let mut client_nonce = String::new();
    for attr in client_first_bare.split(',') {
        if let Some(r) = attr.strip_prefix("r=") {
            client_nonce = r.to_string();
        }
    }
    if client_nonce.is_empty() {
        send_error(stream, "28P01", "missing SCRAM client nonce")?;
        let _ = stream.flush();
        return Ok(None);
    }

    // Resolve persisted role SCRAM verifier + in-memory admin API keys
    let (role_ver, admin_keys) = db.pg_scram_credentials(username);
    let (salt, iterations) = if let Some((ref v, _)) = role_ver {
        (v.salt.clone(), v.iterations)
    } else {
        // Derive a deterministic per-process salt for names without a stored verifier so
        // repeated handshakes do not leak whether a role exists via salt stability (`TRA-169`),
        // while always verifying CSPRNG availability fail-closed (`TRA-157`).
        static FALLBACK_SALT_SECRET: std::sync::Mutex<Option<[u8; 32]>> =
            std::sync::Mutex::new(None);
        let mut rng_seed = [0u8; 32];
        fill_rng(&mut rng_seed)?;
        let secret = {
            let mut guard = FALLBACK_SALT_SECRET
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *guard.get_or_insert(rng_seed)
        };
        crate::crypto::aead::zeroize_bytes(&mut rng_seed);
        let normalized = username.unwrap_or("").to_ascii_lowercase();
        let mac = crate::crypto::blake3::hmac_sha256(&secret, normalized.as_bytes());
        (mac[..16].to_vec(), SCRAM_DEFAULT_ITERATIONS)
    };
    let mut snonce_raw = [0u8; 18];
    fill_rng(&mut snonce_raw)?;
    let combined_nonce = format!("{client_nonce}{}", base64_encode(&snonce_raw));
    let server_first = format!("r={combined_nonce},s={},i={iterations}", base64_encode(&salt));

    // 3. Send AuthenticationSASLContinue (11)
    let mut cont = Vec::with_capacity(4 + server_first.len());
    cont.extend_from_slice(&11u32.to_be_bytes());
    cont.extend_from_slice(server_first.as_bytes());
    write_msg(stream, b'R', &cont)?;
    stream.flush()?;

    // 4. Read SASLResponse ('p') containing client-final-message
    let mut tag2 = [0u8; 1];
    if read_exact_deadline(stream, &mut tag2, deadline, shutdown).is_err() || tag2[0] != b'p' {
        send_error(stream, "28P01", "SCRAM-SHA-256 SASLResponse required")?;
        let _ = stream.flush();
        return Ok(None);
    }
    let mut len2_buf = [0u8; 4];
    read_exact_deadline(stream, &mut len2_buf, deadline, shutdown)?;
    let plen2 = u32::from_be_bytes(len2_buf) as usize;
    if !(4..=8192).contains(&plen2) {
        send_error(stream, "28P01", "invalid SCRAM SASLResponse length")?;
        let _ = stream.flush();
        return Ok(None);
    }
    let mut body2 = vec![0u8; plen2 - 4];
    read_exact_deadline(stream, &mut body2, deadline, shutdown)?;
    let client_final = String::from_utf8_lossy(&body2).to_string();
    let Some((client_final_wo_proof, proof_b64)) = client_final.rsplit_once(",p=") else {
        send_error(stream, "28P01", "malformed SCRAM client-final-message")?;
        let _ = stream.flush();
        return Ok(None);
    };
    // Verify channel binding header and combined nonce match
    let expected_c = format!("c={}", base64_encode(gs2_header.as_bytes()));
    let expected_r = format!("r={combined_nonce}");
    let has_c = client_final_wo_proof.split(',').any(|p| p == expected_c);
    let has_r = client_final_wo_proof.split(',').any(|p| p == expected_r);
    if !has_c || !has_r {
        send_error(stream, "28P01", "SCRAM channel binding or nonce mismatch")?;
        let _ = stream.flush();
        return Ok(None);
    }
    let Ok(client_proof) = base64_decode(proof_b64) else {
        send_error(stream, "28P01", "invalid base64 SCRAM proof")?;
        let _ = stream.flush();
        return Ok(None);
    };
    let auth_message = format!("{client_first_bare},{server_first},{client_final_wo_proof}");

    // 5. Verify proof against matching role verifier OR any configured admin API key!
    let mut verified: Option<([u8; 32], Option<String>)> = None;
    if let Some((ref ver, ref rname)) = role_ver
        && let Some(server_sig) = ver.verify_client_proof(&auth_message, &client_proof)
    {
        verified = Some((server_sig, Some(rname.clone())));
    }
    // Only fall back to admin API keys for recognized superuser aliases (prevents unknown-user PBKDF2 flood amplification!)
    let is_admin_alias = matches!(
        username.unwrap_or("").to_ascii_lowercase().as_str(),
        "admin" | "postgres" | "trajectdb" | "root" | ""
    );
    if verified.is_none() && is_admin_alias {
        for ak in &admin_keys {
            let v = ScramVerifier::from_password_with_salt(ak, &salt, iterations);
            if let Some(server_sig) = v.verify_client_proof(&auth_message, &client_proof) {
                verified = Some((server_sig, None));
                break;
            }
        }
    }

    let Some((server_sig, resolved_role)) = verified else {
        send_error(stream, "28P01", "password authentication failed")?;
        let _ = stream.flush();
        return Ok(None);
    };

    // 6. Send AuthenticationSASLFinal (12) with server verification signature `v=<base64>`
    let server_final = format!("v={}", base64_encode(&server_sig));
    let mut fin = Vec::with_capacity(4 + server_final.len());
    fin.extend_from_slice(&12u32.to_be_bytes());
    fin.extend_from_slice(server_final.as_bytes());
    write_msg(stream, b'R', &fin)?;
    Ok(Some(resolved_role))
}

// ============================================================================
// Extended Query Protocol Parsing & Safe Parameter Binding
// ============================================================================

fn read_cstr(buf: &[u8]) -> Option<String> {
    let z = buf.iter().position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&buf[..z]).to_string())
}

fn pg_session_sql_buffer_bytes(
    prepared_stmts: &HashMap<String, PreparedStmt>,
    portals: &HashMap<String, Portal>,
) -> usize {
    let stmt_bytes: usize = prepared_stmts
        .iter()
        .map(|(k, v)| k.len().saturating_add(v.sql.len()))
        .fold(0usize, |acc, n| acc.saturating_add(n));
    let portal_bytes: usize = portals
        .iter()
        .map(|(k, v)| k.len().saturating_add(v.bound_sql.len()))
        .fold(0usize, |acc, n| acc.saturating_add(n));
    stmt_bytes.saturating_add(portal_bytes)
}

fn parse_ext_parse(
    body: &[u8],
) -> std::result::Result<(String, String, Vec<u32>), (String, String)> {
    let z1 = body
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| ("08P01".into(), "missing statement name in Parse".to_string()))?;
    let stmt_name = String::from_utf8_lossy(&body[..z1]).to_string();
    let rest = &body[z1 + 1..];
    let z2 = rest
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| ("08P01".into(), "missing SQL query in Parse".to_string()))?;
    let sql = String::from_utf8_lossy(&rest[..z2]).to_string();
    if sql.len() > MAX_PG_SESSION_SQL_BUFFER_BYTES {
        return Err((
            "54000".into(),
            "SQL query in Parse exceeds 8 MiB limit".into(),
        ));
    }
    let rest2 = &rest[z2 + 1..];
    if rest2.len() < 2 {
        return Err(("08P01".into(), "truncated param count in Parse".into()));
    }
    let n_params = u16::from_be_bytes(rest2[0..2].try_into().unwrap()) as usize;
    if n_params > MAX_PG_PARAMS {
        return Err((
            "54000".into(),
            format!("parameter count {n_params} exceeds limit {MAX_PG_PARAMS}"),
        ));
    }
    let Some(oids_bytes) = n_params.checked_mul(4).and_then(|n| n.checked_add(2)) else {
        return Err(("54000".into(), "parameter count overflow in Parse".into()));
    };
    if rest2.len() < oids_bytes {
        return Err(("08P01".into(), "truncated param OIDs in Parse".into()));
    }
    let placeholders = count_sql_placeholders(&sql)?;
    let mut oids = Vec::with_capacity(n_params);
    for i in 0..n_params {
        let off = 2 + i * 4;
        oids.push(u32::from_be_bytes(rest2[off..off + 4].try_into().unwrap()));
    }
    oids.resize(placeholders.max(n_params), 0);
    Ok((stmt_name, sql, oids))
}

/// Resolve untyped parameters once, before either Describe or Bind can inspect the statement.
/// Client OIDs and SQL casts take precedence over inferred context regardless of use order.
/// Bind must decode every announced OID in both formats, so an inferred type without a binary
/// decoder is announced as text. OIDs the client sent are kept exactly as sent.
fn infer_pg_param_oids(db: &TrajectDb, sql: &str, role: Option<&str>, oids: &mut [u32]) {
    if !oids.contains(&0) {
        return;
    }
    let sent = oids.to_vec();
    infer_pg_param_oids_from_sql(db, sql, role, oids);
    for (oid, client) in oids.iter_mut().zip(sent) {
        if client == 0 {
            *oid = pg_announced_param_oid(*oid);
        }
    }
}

/// Read a cast target PostgreSQL spells with several words, so that
/// `$1::timestamp with time zone` is timestamptz rather than timestamp. Returns the type
/// name and the index of the first token after it. A one-word name keeps its spelling,
/// because ClickHouse `Int8` and PostgreSQL `int8` are different types.
fn elem_oid_to_pg_array_oid(elem_oid: u32) -> u32 {
    match elem_oid {
        OID_BOOL => OID_BOOL_ARRAY,
        OID_INT2 => OID_INT2_ARRAY,
        OID_INT4 => OID_INT4_ARRAY,
        OID_INT8 => OID_INT8_ARRAY,
        OID_FLOAT4 => OID_FLOAT4_ARRAY,
        OID_FLOAT8 => OID_FLOAT8_ARRAY,
        OID_VARCHAR => OID_VARCHAR_ARRAY,
        OID_OID => OID_OID_ARRAY,
        OID_UUID => OID_UUID_ARRAY,
        OID_JSONB => OID_JSONB_ARRAY,
        _ => OID_TEXT_ARRAY,
    }
}

/// Replace bare `$N` parameters (outside SQL string literals, double-quoted identifiers, and
/// comments) with synthetic identifiers `__tdb_pg_param_N__` in O(N) time so the SQL parser can
/// build an AST for stack-safe, O(N) parameter type inference.
fn rewrite_pg_params_for_ast(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + 32);
    let mut i = 0usize;
    while i < len {
        let b = bytes[i];
        if b == b'\'' {
            out.push('\'');
            i += 1;
            while i < len {
                let c = bytes[i] as char;
                out.push(c);
                i += 1;
                if c == '\'' {
                    if i < len && bytes[i] == b'\'' {
                        out.push('\'');
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            continue;
        }
        if b == b'"' {
            out.push('"');
            i += 1;
            while i < len {
                let c = bytes[i] as char;
                out.push(c);
                i += 1;
                if c == '"' {
                    if i < len && bytes[i] == b'"' {
                        out.push('"');
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            continue;
        }
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            while i < len && bytes[i] != b'\n' {
                out.push(bytes[i] as char);
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            out.push_str("/*");
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                out.push(bytes[i] as char);
                i += 1;
            }
            if i + 1 < len {
                out.push_str("*/");
                i += 2;
            }
            continue;
        }
        if b == b'$' && i + 1 < len && bytes[i + 1].is_ascii_digit() {
            let start = i + 1;
            let mut j = start;
            while j < len && bytes[j].is_ascii_digit() {
                j += 1;
            }
            let num_str = &sql[start..j];
            out.push_str("__tdb_pg_param_");
            out.push_str(num_str);
            out.push_str("__");
            i = j;
            continue;
        }
        if let Some(ch) = sql[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn synthetic_pg_param_index(expr: &crate::query::ast::Expr, param_count: usize) -> Option<usize> {
    use crate::query::ast::Expr;
    let mut cur = expr;
    let mut steps = 0usize;
    while steps < 8 {
        steps += 1;
        match cur {
            Expr::Column(name) => {
                let n = name
                    .strip_prefix("__tdb_pg_param_")?
                    .strip_suffix("__")?
                    .parse::<usize>()
                    .ok()?
                    .checked_sub(1)?;
                return (n < param_count).then_some(n);
            }
            Expr::UnaryNeg(inner) => cur = inner,
            _ => return None,
        }
    }
    None
}

/// Iteratively infer the PostgreSQL OID of an AST expression using resolved table column OIDs.
/// Strictly bounded and non-recursive so arbitrarily nested expressions never overflow the stack.
fn infer_ast_expr_pg_oid(
    root: &crate::query::ast::Expr,
    cols: &HashMap<String, u32>,
) -> Option<u32> {
    use crate::query::ast::{BinOp, Expr, Literal};
    let mut cur = root;
    let mut depth = 0usize;
    while depth < 64 {
        depth += 1;
        match cur {
            Expr::Column(name) => {
                if name.starts_with("__tdb_pg_param_") {
                    return None;
                }
                let low = name.to_ascii_lowercase();
                return cols
                    .get(&low)
                    .or_else(|| cols.get(low.rsplit('.').next()?))
                    .copied()
                    .filter(|oid| *oid != 0);
            }
            Expr::Cast { target_type, .. } => {
                let oid = pg_cast_type_to_oid(target_type);
                return (oid != 0).then_some(oid);
            }
            Expr::Literal(Literal::Int(_)) => return Some(OID_INT8),
            Expr::Literal(Literal::Float(_)) => return Some(OID_FLOAT8),
            Expr::Literal(Literal::Bool(_)) => return Some(OID_BOOL),
            Expr::Literal(Literal::Str(_)) => return Some(OID_TEXT),
            Expr::UnaryNeg(inner) => cur = inner,
            Expr::Binary { left, op, right } => match op {
                BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => {
                    if let Some(oid) = infer_ast_expr_pg_oid_shallow(left, cols) {
                        return Some(oid);
                    }
                    cur = right;
                }
                BinOp::Concat => return Some(OID_TEXT),
                BinOp::Eq
                | BinOp::Neq
                | BinOp::Lt
                | BinOp::Le
                | BinOp::Gt
                | BinOp::Ge
                | BinOp::And
                | BinOp::Or
                | BinOp::Like
                | BinOp::NotLike
                | BinOp::ILike
                | BinOp::NotILike
                | BinOp::Regex
                | BinOp::IRegex
                | BinOp::NotRegex
                | BinOp::NotIRegex => return Some(OID_BOOL),
            },
            Expr::Function { name, args } => {
                let up = name.to_ascii_uppercase();
                match up.as_str() {
                    "LOWER" | "UPPER" | "TRIM" | "BTRIM" | "LTRIM" | "RTRIM" | "SUBSTR"
                    | "SUBSTRING" | "REPLACE" | "CONCAT" | "TOSTRING" | "SPLIT_PART"
                    | "LEFT" | "RIGHT" => return Some(OID_TEXT),
                    "LENGTH" | "CHAR_LENGTH" | "OCTET_LENGTH" | "COUNT" | "TOINT64" => {
                        return Some(OID_INT8);
                    }
                    "TOINT32" => return Some(OID_INT4),
                    "TOFLOAT64" | "AVG" | "SQRT" | "LN" | "LOG" | "EXP" => {
                        return Some(OID_FLOAT8);
                    }
                    "ABS" | "COALESCE" | "IFNULL" | "NULLIF" | "MIN" | "MAX" | "SUM" => {
                        cur = args.first()?;
                    }
                    // Never guess from unknown functions' arguments.
                    _ => return None,
                }
            }
            _ => return None,
        }
    }
    None
}

fn infer_ast_expr_pg_oid_shallow(
    expr: &crate::query::ast::Expr,
    cols: &HashMap<String, u32>,
) -> Option<u32> {
    use crate::query::ast::{Expr, Literal};
    match expr {
        Expr::Column(name) => {
            if name.starts_with("__tdb_pg_param_") {
                return None;
            }
            let low = name.to_ascii_lowercase();
            cols.get(&low)
                .or_else(|| cols.get(low.rsplit('.').next()?))
                .copied()
                .filter(|oid| *oid != 0)
        }
        Expr::Cast { target_type, .. } => {
            let oid = pg_cast_type_to_oid(target_type);
            (oid != 0).then_some(oid)
        }
        Expr::Literal(Literal::Int(_)) => Some(OID_INT8),
        Expr::Literal(Literal::Float(_)) => Some(OID_FLOAT8),
        Expr::Literal(Literal::Bool(_)) => Some(OID_BOOL),
        Expr::Literal(Literal::Str(_)) => Some(OID_TEXT),
        _ => None,
    }
}

/// Iterative AST-based parameter OID inference: resolves `$n::T[]`, `CAST($n AS T[])`,
/// `expr <op> ANY|SOME|ALL ($n)`, arithmetic (`col + $n`, `$n + col`), comparisons (`$n = -col`),
/// `BETWEEN` (`x BETWEEN -10 AND $n`), and `IN` lists in O(N) time with zero recursion overflow.
fn infer_pg_param_oids_from_ast(
    sql: &str,
    cols: &HashMap<String, u32>,
    explicit: &[u32],
    oids: &mut [u32],
) {
    use crate::query::ast::{BinOp, Expr, SelectItem, Statement};
    let rewritten = rewrite_pg_params_for_ast(sql);
    let Ok(stmt) = crate::query::parser::parse_query(&rewritten) else {
        return;
    };
    let param_count = oids.len();
    let mut expr_stack: Vec<&Expr> = Vec::with_capacity(64);
    fn push_select<'a>(sel: &'a crate::query::ast::SelectStmt, stack: &mut Vec<&'a Expr>) {
        for item in &sel.projections {
            if let SelectItem::Expr { expr, .. } = item {
                stack.push(expr);
            }
        }
        if let Some(ref w) = sel.where_clause {
            stack.push(w);
        }
        if let Some(ref h) = sel.having {
            stack.push(h);
        }
        for g in &sel.group_by_exprs {
            stack.push(g);
        }
        for o in &sel.order_by {
            if let Some(ref e) = o.expr {
                stack.push(e);
            }
        }
        for j in &sel.joins {
            if let Some(ref on) = j.on {
                stack.push(on);
            }
        }
    }
    match &stmt {
        Statement::Select(sel) => push_select(sel, &mut expr_stack),
        Statement::SetOp { left, right, .. } => {
            if let Statement::Select(sel) = left.as_ref() {
                push_select(sel, &mut expr_stack);
            }
            if let Statement::Select(sel) = right.as_ref() {
                push_select(sel, &mut expr_stack);
            }
        }
        Statement::UpdateTable {
            assignments,
            where_clause,
            ..
        } => {
            for (_, v) in assignments {
                expr_stack.push(v);
            }
            if let Some(w) = where_clause {
                expr_stack.push(w);
            }
        }
        Statement::DeleteFrom { where_clause, .. } => {
            if let Some(w) = where_clause {
                expr_stack.push(w);
            }
        }
        Statement::InsertInto { values, .. } => {
            for r in values {
                for v in r {
                    expr_stack.push(v);
                }
            }
        }
        _ => return,
    }

    // Collect all subexpressions iteratively (bounded to prevent hostile amplification).
    let mut all_exprs: Vec<&Expr> = Vec::with_capacity(expr_stack.len() * 2);
    while let Some(e) = expr_stack.pop() {
        if all_exprs.len() >= 16_384 {
            break;
        }
        all_exprs.push(e);
        match e {
            Expr::Binary { left, right, .. } => {
                expr_stack.push(left);
                expr_stack.push(right);
            }
            Expr::UnaryNeg(inner)
            | Expr::Not(inner)
            | Expr::IsNull { expr: inner, .. }
            | Expr::Cast { expr: inner, .. } => {
                expr_stack.push(inner);
            }
            Expr::Between {
                expr: inner,
                low,
                high,
                ..
            } => {
                expr_stack.push(inner);
                expr_stack.push(low);
                expr_stack.push(high);
            }
            Expr::InList { expr: inner, .. } | Expr::NotInList { expr: inner, .. } => {
                expr_stack.push(inner);
            }
            Expr::Function { args, .. } => {
                for a in args {
                    expr_stack.push(a);
                }
            }
            Expr::Case {
                operand,
                branches,
                else_expr,
            } => {
                if let Some(op) = operand {
                    expr_stack.push(op);
                }
                for (w, t) in branches {
                    expr_stack.push(w);
                    expr_stack.push(t);
                }
                if let Some(el) = else_expr {
                    expr_stack.push(el);
                }
            }
            _ => {}
        }
    }

    // Pass 1: Explicit casts (`$n::T`, `$n::T[]`, `CAST($n AS T[])`) take highest precedence.
    for &e in &all_exprs {
        if let Expr::Cast { expr, target_type } = e
            && let Some(n) = synthetic_pg_param_index(expr, param_count)
            && explicit[n] == 0
        {
            let oid = pg_cast_type_to_oid(target_type);
            if oid != 0 {
                oids[n] = oid;
            }
        }
    }

    // Helper: iteratively collect any untyped parameter indices nested inside arithmetic
    // expressions (e.g. `$1 * 2`, `-$1 + 10`) so a comparison or UPDATE target column OID
    // (such as `float8`) propagates before falling back to integer-literal inference.
    let assign_arith_params = |root: &Expr, target_oid: u32, oids: &mut [u32]| {
        if target_oid == 0 {
            return;
        }
        let mut stack = vec![root];
        let mut steps = 0usize;
        while let Some(cur) = stack.pop() {
            if steps >= 64 {
                break;
            }
            steps += 1;
            if let Some(n) = synthetic_pg_param_index(cur, param_count) {
                if oids[n] == 0 {
                    oids[n] = target_oid;
                }
                continue;
            }
            match cur {
                Expr::UnaryNeg(inner) => stack.push(inner),
                Expr::Binary {
                    left,
                    op: BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod,
                    right,
                } => {
                    stack.push(left);
                    stack.push(right);
                }
                _ => {}
            }
        }
    };

    // Pass 2a: Target-column context (`UPDATE t SET col = $1 * 100` and `col <cmp> $1 * 2`)
    // preserves column OIDs (e.g. `float8`) over integer-literal subexpression operands.
    if let Statement::UpdateTable { assignments, .. } = &stmt {
        for (col_name, val_expr) in assignments {
            let low = col_name.to_ascii_lowercase();
            if let Some(&col_oid) = cols
                .get(&low)
                .or_else(|| cols.get(low.rsplit('.').next().unwrap_or(&low)))
                && col_oid != 0
            {
                assign_arith_params(val_expr, col_oid, oids);
            }
        }
    }
    for &e in &all_exprs {
        if let Expr::Binary { left, op, right } = e
            && matches!(
                op,
                BinOp::Eq | BinOp::Neq | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge
            )
        {
            if let Expr::Column(col_name) = left.as_ref()
                && !col_name.starts_with("__tdb_pg_param_")
                && let Some(col_oid) = infer_ast_expr_pg_oid_shallow(left, cols)
            {
                assign_arith_params(right, col_oid, oids);
            } else if let Expr::Column(col_name) = right.as_ref()
                && !col_name.starts_with("__tdb_pg_param_")
                && let Some(col_oid) = infer_ast_expr_pg_oid_shallow(right, cols)
            {
                assign_arith_params(left, col_oid, oids);
            }
        }
    }

    // Pass 2b: Contextual inference for any still-untyped parameter.
    for &e in &all_exprs {
        match e {
            Expr::Function { name, args }
                if (name == "__QUANTIFIED_ANY__" || name == "__QUANTIFIED_ALL__")
                    && args.len() == 3 =>
            {
                if let Some(n) = synthetic_pg_param_index(&args[2], param_count)
                    && oids[n] == 0
                    && let Some(elem_oid) = infer_ast_expr_pg_oid(&args[1], cols)
                {
                    oids[n] = elem_oid_to_pg_array_oid(elem_oid);
                }
            }
            Expr::Binary { left, op, right }
                if matches!(
                    op,
                    BinOp::Eq
                        | BinOp::Neq
                        | BinOp::Lt
                        | BinOp::Le
                        | BinOp::Gt
                        | BinOp::Ge
                        | BinOp::Add
                        | BinOp::Sub
                        | BinOp::Mul
                        | BinOp::Div
                        | BinOp::Mod
                        | BinOp::Concat
                        | BinOp::Like
                        | BinOp::ILike
                ) =>
            {
                if let Some(n) = synthetic_pg_param_index(right, param_count)
                    && oids[n] == 0
                {
                    let inferred = if matches!(op, BinOp::Concat | BinOp::Like | BinOp::ILike) {
                        Some(OID_TEXT)
                    } else {
                        infer_ast_expr_pg_oid(left, cols)
                    };
                    if let Some(oid) = inferred {
                        oids[n] = oid;
                    }
                } else if let Some(n) = synthetic_pg_param_index(left, param_count)
                    && oids[n] == 0
                {
                    let inferred = if matches!(op, BinOp::Concat | BinOp::Like | BinOp::ILike) {
                        Some(OID_TEXT)
                    } else {
                        infer_ast_expr_pg_oid(right, cols)
                    };
                    if let Some(oid) = inferred {
                        oids[n] = oid;
                    }
                }
            }
            Expr::Between {
                expr: target,
                low,
                high,
                ..
            } => {
                if let Some(oid) = infer_ast_expr_pg_oid(target, cols) {
                    if let Some(n) = synthetic_pg_param_index(low, param_count)
                        && oids[n] == 0
                    {
                        oids[n] = oid;
                    }
                    if let Some(n) = synthetic_pg_param_index(high, param_count)
                        && oids[n] == 0
                    {
                        oids[n] = oid;
                    }
                }
            }
            Expr::InList { expr: target, list } | Expr::NotInList { expr: target, list } => {
                if let Some(oid) = infer_ast_expr_pg_oid(target, cols) {
                    for item in list {
                        if let crate::query::ast::Literal::Str(s) = item
                            && let Some(idx_str) = s
                                .strip_prefix("__pgwire_param_")
                                .and_then(|r| r.strip_suffix("__"))
                            && let Ok(n) = idx_str.parse::<usize>()
                            && n < param_count
                            && oids[n] == 0
                        {
                            oids[n] = oid;
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn pg_cast_type_name(tokens: &[(String, bool)], at: usize) -> (String, usize) {
    let word = |i: usize| {
        tokens
            .get(i)
            .filter(|t| !t.1)
            .map(|t| t.0.to_ascii_lowercase())
            .unwrap_or_default()
    };
    let Some((first, _)) = tokens.get(at) else {
        return (String::new(), at);
    };
    // Strip optional `pg_catalog.` schema qualifier in casts (`$1::pg_catalog.int4[]`).
    let (clean_first, base_at) = if let Some(stripped) = first
        .strip_prefix("pg_catalog.")
        .or_else(|| first.strip_prefix("PG_CATALOG."))
    {
        (stripped.to_string(), at)
    } else {
        (first.clone(), at)
    };
    let base = clean_first.to_ascii_lowercase();
    // Bounded lookahead (max 6 tokens) for optional precision/scale like `numeric(18,2)` or `timestamp(3)`.
    let mut next = base_at + 1;
    if word(next) == "(" {
        let limit = (next + 6).min(tokens.len());
        for j in (next + 1)..limit {
            if word(j) == ")" {
                next = j + 1;
                break;
            }
        }
    }
    let following = word(next);
    match (base.as_str(), following.as_str()) {
        ("timestamp" | "time", "with" | "without")
            if word(next + 1) == "time" && word(next + 2) == "zone" =>
        {
            (format!("{base} {following} time zone"), next + 3)
        }
        ("double", "precision") | ("character", "varying") => {
            (format!("{base} {following}"), next + 1)
        }
        _ => (clean_first, next),
    }
}

fn infer_pg_param_oids_from_sql(db: &TrajectDb, sql: &str, role: Option<&str>, oids: &mut [u32]) {
    let tokens = pg_schema_tokens(sql);
    let tok = |i: usize| tokens.get(i).map_or("", |t| t.0.as_str());
    let kw = |i: usize, k: &str| {
        tokens
            .get(i)
            .is_some_and(|t| !t.1 && t.0.eq_ignore_ascii_case(k))
    };
    let param_count = oids.len();
    let param = |i: usize| -> Option<usize> {
        let (t, quoted) = tokens.get(i)?;
        if *quoted {
            return None;
        }
        let n = t.strip_prefix('$')?.parse::<usize>().ok()?.checked_sub(1)?;
        (n < param_count).then_some(n)
    };
    let params: Vec<_> = (0..tokens.len())
        .filter_map(|i| param(i).map(|n| (i, n)))
        .collect();
    let explicit = oids.to_vec();
    for &(i, n) in &params {
        if explicit[n] != 0 {
            continue;
        }
        if kw(i + 1, "::")
            || (i >= 2 && kw(i - 2, "CAST") && kw(i - 1, "(") && kw(i + 1, "AS"))
        {
            let (ty, next) = pg_cast_type_name(&tokens, i + 2);
            oids[n] = if (kw(next, "[") && kw(next + 1, "]"))
                || (kw(next, "ARRAY") && !kw(next + 1, "JOIN"))
            {
                pg_cast_type_to_oid(&format!("{ty}[]"))
            } else {
                pg_cast_type_to_oid(&ty)
            };
        }
    }
    if !oids.contains(&0) {
        return;
    }
    let access = PgCatalogAccess::resolve(db, role);
    let mut cols = HashMap::new();
    let mut target_tables = from_join_table_tokens(&tokens);
    // Also capture the target table for `UPDATE [ONLY] <table> ...` and
    // `ALTER TABLE [IF EXISTS] <table> (DELETE|UPDATE) WHERE ...` so DML parameter
    // OID inference resolves declared column types (e.g. `DateTime64` -> `TIMESTAMPTZ`).
    if kw(0, "UPDATE") {
        let idx = if kw(1, "ONLY") { 2 } else { 1 };
        let t = tok(idx);
        if !t.is_empty() && t != "(" && t != "__LIT__" {
            target_tables.push(t.to_ascii_lowercase());
        }
    } else if kw(0, "ALTER") && kw(1, "TABLE") {
        let idx = if kw(2, "IF") && kw(3, "EXISTS") { 4 } else { 2 };
        let t = tok(idx);
        if !t.is_empty() && t != "(" && t != "__LIT__" {
            target_tables.push(t.to_ascii_lowercase());
        }
    }
    for tbl in target_tables {
        if let Some(schema) = resolve_table_pg_columns(db, &tbl, &access, false) {
            for (name, ty) in schema {
                let oid = ty.oid;
                let name = name.to_ascii_lowercase();
                cols.insert(format!("{tbl}.{name}"), oid);
                cols.entry(name)
                    .and_modify(|v| {
                        if *v != oid {
                            *v = 0
                        }
                    })
                    .or_insert(oid);
            }
        }
    }
    // Primary pass: stack-safe O(N) AST-based inference (`$n::T[]`, `= ANY($n)`, `col + $n`, etc.).
    infer_pg_param_oids_from_ast(sql, &cols, &explicit, oids);
    if !oids.contains(&0) {
        return;
    }
    let col = |i: usize| {
        let name = tok(i).to_ascii_lowercase();
        cols.get(&name)
            .or_else(|| cols.get(name.rsplit('.').next()?))
            .copied()
            .filter(|oid| *oid != 0)
    };
    let is_cmp = |i| matches!(tok(i), "=" | "<" | ">" | "<=" | ">=" | "!=" | "<>");
    for &(i, n) in &params {
        if oids[n] != 0 {
            continue;
        }
        let inferred = if i >= 2 && is_cmp(i - 1) {
            col(i - 2)
        } else if is_cmp(i + 1) {
            col(i + 2)
        } else if i >= 2 && kw(i - 1, "BETWEEN") {
            col(i - 2)
        } else if i >= 4 && kw(i - 1, "AND") && kw(i - 3, "BETWEEN") {
            col(i - 4)
        } else if i > 0 && (kw(i - 1, "LIMIT") || kw(i - 1, "OFFSET")) {
            Some(OID_INT8)
        } else {
            None
        };
        if let Some(oid) = inferred {
            oids[n] = oid;
        }
    }
    // Walk the members of simple IN lists once, including lists mixing constants and binds.
    for i in 1..tokens.len() {
        if kw(i, "IN")
            && kw(i + 1, "(")
            && !kw(i + 2, "SELECT")
            && let Some(oid) = col(i - 1)
        {
            let mut j = i + 2;
            while j < tokens.len() && !kw(j, ")") && !kw(j, "(") {
                if let Some(n) = param(j)
                    && oids[n] == 0
                {
                    oids[n] = oid;
                }
                j += 1;
            }
        }
    }
    if kw(0, "INSERT")
        && kw(1, "INTO")
        && let Some(schema) = resolve_table_pg_columns(db, tok(2), &access, false)
    {
        let mut order = Vec::new();
        let mut j = 3;
        if kw(j, "(") {
            j += 1;
            while j < tokens.len() && !kw(j, ")") {
                if !kw(j, ",") {
                    order.push(
                        schema
                            .iter()
                            .find(|(c, _)| c.eq_ignore_ascii_case(tok(j)))
                            .map_or(0, |c| c.1.oid),
                    );
                }
                j += 1;
            }
            j += 1;
        } else {
            order.extend(schema.iter().map(|c| c.1.oid));
        }
        if kw(j, "VALUES") {
            let (mut depth, mut idx) = (0usize, 0usize);
            for k in j + 1..tokens.len() {
                match tok(k) {
                    "(" => {
                        if depth == 0 {
                            idx = 0;
                        }
                        depth += 1;
                    }
                    ")" => depth = depth.saturating_sub(1),
                    "," if depth == 1 => idx += 1,
                    _ if depth == 1 => {
                        if let Some(n) = param(k)
                            && oids[n] == 0
                            && let Some(oid) = order.get(idx)
                        {
                            oids[n] = *oid;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    for oid in oids {
        if *oid == 0 {
            *oid = OID_TEXT;
        }
    }
}

type BoundPortal = (String, String, Vec<i16>, Vec<PgResultType>, Option<JoinStarShape>);

fn parse_ext_bind(
    body: &[u8],
    prepared_stmts: &HashMap<String, PreparedStmt>,
) -> std::result::Result<BoundPortal, (String, String)> {
    let z1 = body
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| ("08P01".into(), "missing portal name in Bind".into()))?;
    let portal_name = String::from_utf8_lossy(&body[..z1]).to_string();
    let rest1 = &body[z1 + 1..];
    let z2 = rest1
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| ("08P01".into(), "missing statement name in Bind".into()))?;
    let stmt_name = String::from_utf8_lossy(&rest1[..z2]).to_string();
    let ps = prepared_stmts.get(&stmt_name).ok_or_else(|| {
        (
            "26000".into(),
            format!("prepared statement \"{stmt_name}\" does not exist"),
        )
    })?;
    let mut pos = z1 + 1 + z2 + 1;

    // Parameter format codes
    if pos + 2 > body.len() {
        return Err(("08P01".into(), "truncated param format count in Bind".into()));
    }
    let n_pfmt = u16::from_be_bytes(body[pos..pos + 2].try_into().unwrap()) as usize;
    if n_pfmt > MAX_PG_PARAMS {
        return Err((
            "54000".into(),
            format!("parameter format count {n_pfmt} exceeds limit {MAX_PG_PARAMS}"),
        ));
    }
    pos += 2;
    if pos + n_pfmt * 2 > body.len() {
        return Err(("08P01".into(), "truncated param formats in Bind".into()));
    }
    let mut param_fmts = Vec::with_capacity(n_pfmt);
    for _ in 0..n_pfmt {
        param_fmts.push(i16::from_be_bytes(body[pos..pos + 2].try_into().unwrap()));
        pos += 2;
    }

    // Parameter values
    if pos + 2 > body.len() {
        return Err(("08P01".into(), "truncated param count in Bind".into()));
    }
    let n_params = u16::from_be_bytes(body[pos..pos + 2].try_into().unwrap()) as usize;
    if n_params > MAX_PG_PARAMS {
        return Err((
            "54000".into(),
            format!("parameter count {n_params} exceeds limit {MAX_PG_PARAMS}"),
        ));
    }
    pos += 2;
    let mut bound_literals: Vec<String> = Vec::with_capacity(n_params);
    let mut remaining_array_elems = MAX_PG_ARRAY_TOTAL_ELEMS;
    let mut bind_now_ns: Option<i128> = None;
    for idx in 0..n_params {
        if pos + 4 > body.len() {
            return Err(("08P01".into(), "truncated param len in Bind".into()));
        }
        let vlen = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
        pos += 4;
        if vlen < 0 {
            bound_literals.push("NULL".into());
            continue;
        }
        let ulen = vlen as usize;
        if pos + ulen > body.len() {
            return Err(("08P01".into(), "truncated param value in Bind".into()));
        }
        let raw = &body[pos..pos + ulen];
        pos += ulen;
        let fmt = if param_fmts.len() == 1 {
            param_fmts[0]
        } else {
            param_fmts.get(idx).copied().unwrap_or(0)
        };
        let oid = ps.param_oids.get(idx).copied().unwrap_or(0);
        let lit = decode_pg_param_to_sql_literal_at(
            raw,
            fmt,
            oid,
            0,
            &mut remaining_array_elems,
            &mut bind_now_ns,
        )
        .map_err(|(code, msg)| (code.to_string(), msg))?;
        bound_literals.push(lit);
    }

    // Result column format codes
    if pos + 2 > body.len() {
        return Err(("08P01".into(), "truncated result format count in Bind".into()));
    }
    let n_rfmt = u16::from_be_bytes(body[pos..pos + 2].try_into().unwrap()) as usize;
    if n_rfmt > MAX_PG_PARAMS {
        return Err((
            "54000".into(),
            format!("result format count {n_rfmt} exceeds limit {MAX_PG_PARAMS}"),
        ));
    }
    pos += 2;
    if pos + n_rfmt * 2 > body.len() {
        return Err(("08P01".into(), "truncated result formats in Bind".into()));
    }
    let mut res_fmts = Vec::with_capacity(n_rfmt);
    for _ in 0..n_rfmt {
        res_fmts.push(i16::from_be_bytes(body[pos..pos + 2].try_into().unwrap()));
        pos += 2;
    }

    let bound_sql = substitute_pg_params(&ps.sql, &bound_literals)?;
    let described_types = if ps.described_types.is_empty() {
        bare_param_select_result_types(&ps.sql, &ps.param_oids).unwrap_or_default()
    } else {
        ps.described_types.clone()
    };
    Ok((portal_name, bound_sql, res_fmts, described_types, ps.join_star.clone()))
}

fn unix_days_to_civil(unix_days: i64) -> (i64, u32, u32) {
    let z = unix_days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

fn civil_to_unix_days(year: i64, month: i64, day: i64) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

fn format_pg_uuid_bytes(raw: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]
    )
}

fn parse_pg_uuid_bytes(s: &str) -> Option<[u8; 16]> {
    let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn format_pg_date_days(pg_days: i32) -> String {
    let (y, m, d) = unix_days_to_civil((pg_days as i64) + PG_EPOCH_UNIX_DAYS);
    format!("{y:04}-{m:02}-{d:02}")
}

fn format_pg_timestamp_wire_text(pg_micros: i64, with_tz: bool) -> String {
    let unix_micros = pg_micros.saturating_add(PG_EPOCH_UNIX_MICROS);
    let unix_secs = unix_micros.div_euclid(1_000_000);
    let rem_micros = unix_micros.rem_euclid(1_000_000);
    let unix_days = unix_secs.div_euclid(86_400);
    let sod = unix_secs.rem_euclid(86_400);
    let (y, m, d) = unix_days_to_civil(unix_days);
    let hh = sod / 3600;
    let mm = (sod % 3600) / 60;
    let ss = sod % 60;
    let tz_suffix = if with_tz { "+00" } else { "" };
    if rem_micros == 0 {
        format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}{tz_suffix}")
    } else {
        let mut frac = format!("{rem_micros:06}");
        while frac.ends_with('0') {
            frac.pop();
        }
        format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}.{frac}{tz_suffix}")
    }
}

fn format_pg_timestamp_micros(pg_micros: i64) -> String {
    let unix_micros = pg_micros.saturating_add(PG_EPOCH_UNIX_MICROS);
    let unix_secs = unix_micros.div_euclid(1_000_000);
    let rem_micros = unix_micros.rem_euclid(1_000_000);
    let unix_days = unix_secs.div_euclid(86_400);
    let sod = unix_secs.rem_euclid(86_400);
    let (y, m, d) = unix_days_to_civil(unix_days);
    let hh = sod / 3600;
    let mm = (sod % 3600) / 60;
    let ss = sod % 60;
    if rem_micros == 0 {
        format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
    } else {
        format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{rem_micros:06}Z")
    }
}

fn parse_pg_date_to_pg_days(v: &JsonValue) -> Option<i32> {
    match v {
        JsonValue::String(s) => {
            match crate::storage::custom_tables::parse_strict_temporal_detailed(s) {
                Ok(crate::storage::custom_tables::ParsedTemporal::DateTime {
                    local_ymd: (year, month, day),
                    ..
                }) => {
                    let unix_days = civil_to_unix_days(year, month as i64, day as i64)?;
                    return i32::try_from(unix_days - PG_EPOCH_UNIX_DAYS).ok();
                }
                Ok(crate::storage::custom_tables::ParsedTemporal::Infinity(pos)) => {
                    return Some(if pos { i32::MAX } else { i32::MIN });
                }
                // Never fabricate the read-time wall clock for stored relative keyword text.
                Ok(crate::storage::custom_tables::ParsedTemporal::RelativeKeyword(_)) | Err(_) => {}
            }
            // Legacy compatibility: rows written by earlier releases may carry a `YYYY-MM-DD`
            // prefix followed by arbitrary trailing text.
            let t = s.trim();
            if t.len() < 10 || !t.as_bytes()[..10].is_ascii() {
                return None;
            }
            let b = t.as_bytes();
            if b[4] != b'-' || b[7] != b'-' {
                return None;
            }
            let year: i64 = t[0..4].parse().ok()?;
            let month: i64 = t[5..7].parse().ok()?;
            let day: i64 = t[8..10].parse().ok()?;
            let unix_days = civil_to_unix_days(year, month, day)?;
            i32::try_from(unix_days - PG_EPOCH_UNIX_DAYS).ok()
        }
        JsonValue::Int(i) => {
            let abs_i = i.unsigned_abs();
            let unix_days = if abs_i >= 1_000_000_000_000 {
                i.div_euclid(86_400_000_000_000)
            } else if abs_i >= 100_000_000 {
                i.div_euclid(86_400)
            } else {
                *i
            };
            let pg_days = unix_days.checked_sub(PG_EPOCH_UNIX_DAYS)?;
            i32::try_from(pg_days).ok()
        }
        _ => None,
    }
}

fn parse_pg_timestamp_to_pg_micros(v: &JsonValue) -> Option<i64> {
    parse_pg_timestamp_to_pg_micros_with_prec(v, None)
}

fn parse_pg_timestamp_to_pg_micros_with_prec(v: &JsonValue, prec: Option<u8>) -> Option<i64> {
    match v {
        JsonValue::Int(n) => {
            let unix_micros = if let Some(p) = prec {
                let ns = crate::storage::custom_tables::CtTemporalKind::DateTimePrec(p.min(9))
                    .i64_to_ns_signed(*n)?;
                ns.div_euclid(1_000)
            } else {
                let abs_n = n.unsigned_abs();
                if abs_n >= 10_000_000_000_000_000 {
                    n.div_euclid(1_000)
                } else if abs_n >= 10_000_000_000_000 {
                    *n
                } else if abs_n >= 10_000_000_000 {
                    n.saturating_mul(1_000)
                } else {
                    n.saturating_mul(1_000_000)
                }
            };
            Some(unix_micros.saturating_sub(PG_EPOCH_UNIX_MICROS))
        }
        JsonValue::String(s) => {
            match crate::storage::custom_tables::parse_strict_temporal_detailed(s) {
                Ok(crate::storage::custom_tables::ParsedTemporal::DateTime { utc_ns, .. }) => {
                    let unix_micros = utc_ns.div_euclid(1_000);
                    return i64::try_from(unix_micros - PG_EPOCH_UNIX_MICROS as i128).ok();
                }
                Ok(crate::storage::custom_tables::ParsedTemporal::Infinity(pos)) => {
                    return Some(if pos { i64::MAX } else { i64::MIN });
                }
                // Never fabricate the read-time wall clock for stored relative keyword text.
                Ok(crate::storage::custom_tables::ParsedTemporal::RelativeKeyword(_)) | Err(_) => {}
            }
            // Legacy compatibility: rows written by earlier releases may carry a
            // `YYYY-MM-DD HH:MM:SS[...]` prefix followed by arbitrary trailing text.
            let t = s.trim();
            if let Ok(i) = t.parse::<i64>() {
                return parse_pg_timestamp_to_pg_micros_with_prec(&JsonValue::Int(i), prec);
            }
            if t.len() == 10 && t.is_ascii() {
                let pg_days = parse_pg_date_to_pg_days(v)?;
                return Some((pg_days as i64).saturating_mul(86_400_000_000));
            }
            if t.len() < 19 || !t.as_bytes()[..19].is_ascii() {
                return None;
            }
            let b = t.as_bytes();
            if b[4] != b'-'
                || b[7] != b'-'
                || (b[10] != b'T' && b[10] != b't' && b[10] != b' ')
                || b[13] != b':'
                || b[16] != b':'
            {
                return None;
            }
            let year: i64 = t[0..4].parse().ok()?;
            let month: i64 = t[5..7].parse().ok()?;
            let day: i64 = t[8..10].parse().ok()?;
            let hour: i64 = t[11..13].parse().ok()?;
            let min: i64 = t[14..16].parse().ok()?;
            let sec: i64 = t[17..19].parse().ok()?;
            if !(0..=23).contains(&hour) || !(0..=59).contains(&min) || !(0..=60).contains(&sec) {
                return None;
            }
            let mut rest = &t[19..];
            let mut frac_us = 0i64;
            if let Some(after_dot) = rest.strip_prefix('.') {
                let digits_len = after_dot
                    .bytes()
                    .take_while(|c| c.is_ascii_digit())
                    .count();
                let take = digits_len.min(6);
                if take > 0 {
                    let mut val: i64 = after_dot[..take].parse().ok()?;
                    for _ in take..6 {
                        val *= 10;
                    }
                    frac_us = val;
                }
                rest = &after_dot[digits_len..];
            }
            let mut tz_offset_secs = 0i64;
            let tz = rest.trim();
            if let Some(sign) = tz.bytes().next()
                && (sign == b'+' || sign == b'-')
            {
                let tz_digits = &tz[1..];
                if !tz_digits.is_ascii() {
                    return None;
                }
                let (th, tm) = if let Some((h, m)) = tz_digits.split_once(':') {
                    (h.parse::<i64>().ok()?, m.parse::<i64>().ok()?)
                } else if tz_digits.len() == 4 {
                    (
                        tz_digits[..2].parse::<i64>().ok()?,
                        tz_digits[2..4].parse::<i64>().ok()?,
                    )
                } else if tz_digits.len() == 2 {
                    (tz_digits.parse::<i64>().ok()?, 0)
                } else {
                    return None;
                };
                if !(0..=23).contains(&th) || !(0..=59).contains(&tm) {
                    return None;
                }
                let off = th.checked_mul(3600)?.checked_add(tm.checked_mul(60)?)?;
                tz_offset_secs = if sign == b'+' { off } else { off.checked_neg()? };
            }
            let unix_days = civil_to_unix_days(year, month, day)?;
            let unix_secs = unix_days
                .checked_mul(86_400)?
                .checked_add(hour.checked_mul(3600)?)?
                .checked_add(min.checked_mul(60)?)?
                .checked_add(sec)?
                .checked_sub(tz_offset_secs)?;
            let unix_micros = unix_secs.checked_mul(1_000_000)?.checked_add(frac_us)?;
            unix_micros.checked_sub(PG_EPOCH_UNIX_MICROS)
        }
        _ => None,
    }
}

fn is_pg_array_oid(oid: u32) -> bool {
    matches!(
        oid,
        OID_BOOL_ARRAY
            | OID_INT2_ARRAY
            | OID_INT4_ARRAY
            | OID_TEXT_ARRAY
            | OID_VARCHAR_ARRAY
            | OID_INT8_ARRAY
            | OID_FLOAT4_ARRAY
            | OID_FLOAT8_ARRAY
            | OID_OID_ARRAY
            | OID_TIMESTAMP_ARRAY
            | OID_DATE_ARRAY
            | OID_TIMESTAMPTZ_ARRAY
            | OID_NUMERIC_ARRAY
            | OID_UUID_ARRAY
            | OID_JSONB_ARRAY
    )
}

/// Binary parameter formats whose payload is the type's text form, so Bind may
/// substitute the bytes as a quoted literal (textsend, namesend, charsend, unknownsend).
fn pg_binary_param_is_raw_text(oid: u32) -> bool {
    matches!(
        oid,
        0 | OID_TEXT | OID_VARCHAR | OID_BPCHAR | OID_NAME | OID_CHAR | OID_JSON | OID_UNKNOWN
    )
}

/// Types `decode_pg_param_to_sql_literal` reads in both text and binary format.
fn pg_param_binary_input_supported(oid: u32) -> bool {
    matches!(
        oid,
        OID_BOOL
            | OID_INT2
            | OID_INT4
            | OID_INT8
            | OID_OID
            | OID_REGCLASS
            | OID_REGPROC
            | OID_FLOAT4
            | OID_FLOAT8
            | OID_NUMERIC
            | OID_UUID
            | OID_DATE
            | OID_TIMESTAMP
            | OID_TIMESTAMPTZ
            | OID_JSONB
    ) || is_pg_array_oid(oid)
        || pg_binary_param_is_raw_text(oid)
}

/// ParameterDescription may announce only types Bind can decode in either format, because
/// clients such as asyncpg choose binary for every type they know. An inferred type with no
/// binary decoder (time, interval, bytea, timetz, ...) is announced as text instead.
fn pg_announced_param_oid(oid: u32) -> u32 {
    if pg_param_binary_input_supported(oid) {
        oid
    } else {
        OID_TEXT
    }
}

fn pg_array_elem_oid(array_oid: u32) -> u32 {
    match array_oid {
        OID_BOOL_ARRAY => OID_BOOL,
        OID_INT2_ARRAY => OID_INT2,
        OID_INT4_ARRAY => OID_INT4,
        OID_INT8_ARRAY => OID_INT8,
        OID_FLOAT4_ARRAY => OID_FLOAT4,
        OID_FLOAT8_ARRAY => OID_FLOAT8,
        OID_OID_ARRAY => OID_OID,
        OID_TIMESTAMP_ARRAY => OID_TIMESTAMP,
        OID_DATE_ARRAY => OID_DATE,
        OID_TIMESTAMPTZ_ARRAY => OID_TIMESTAMPTZ,
        OID_NUMERIC_ARRAY => OID_NUMERIC,
        OID_UUID_ARRAY => OID_UUID,
        OID_JSONB_ARRAY => OID_JSONB,
        OID_VARCHAR_ARRAY => OID_VARCHAR,
        _ => OID_TEXT,
    }
}

fn pg_scalar_or_array_to_array_oid(inner_oid: u32) -> (&'static str, u32) {
    if is_pg_array_oid(inner_oid) {
        return (pg_typname_by_oid(inner_oid), inner_oid);
    }
    match inner_oid {
        OID_BOOL => ("_bool", OID_BOOL_ARRAY),
        OID_INT2 => ("_int2", OID_INT2_ARRAY),
        OID_INT4 => ("_int4", OID_INT4_ARRAY),
        OID_INT8 => ("_int8", OID_INT8_ARRAY),
        OID_FLOAT4 => ("_float4", OID_FLOAT4_ARRAY),
        OID_FLOAT8 => ("_float8", OID_FLOAT8_ARRAY),
        OID_VARCHAR => ("_varchar", OID_VARCHAR_ARRAY),
        OID_OID => ("_oid", OID_OID_ARRAY),
        OID_TIMESTAMP => ("_timestamp", OID_TIMESTAMP_ARRAY),
        OID_DATE => ("_date", OID_DATE_ARRAY),
        OID_TIMESTAMPTZ => ("_timestamptz", OID_TIMESTAMPTZ_ARRAY),
        OID_NUMERIC => ("_numeric", OID_NUMERIC_ARRAY),
        OID_UUID => ("_uuid", OID_UUID_ARRAY),
        OID_JSONB => ("_jsonb", OID_JSONB_ARRAY),
        _ => ("_text", OID_TEXT_ARRAY),
    }
}

fn fold_nd_array_sql_literal(elems: &[String], dims: &[usize]) -> String {
    if dims.len() <= 1 {
        return format!("ARRAY[{}]", elems.join(", "));
    }
    let outer = dims[0];
    let rest = &dims[1..];
    let chunk_size: usize = rest.iter().product();
    let mut parts = Vec::with_capacity(outer);
    if chunk_size == 0 {
        for _ in 0..outer {
            parts.push(fold_nd_array_sql_literal(&[], rest));
        }
    } else {
        for chunk in elems.chunks(chunk_size) {
            parts.push(fold_nd_array_sql_literal(chunk, rest));
        }
    }
    format!("ARRAY[{}]", parts.join(", "))
}

fn decode_pg_binary_array_to_sql_literal(
    raw: &[u8],
    expected_elem_oid: Option<u32>,
    depth: usize,
    remaining_elems: &mut usize,
) -> std::result::Result<String, (&'static str, String)> {
    if depth >= MAX_PG_ARRAY_NESTING_DEPTH {
        return Err((
            "22P02",
            format!("binary array nesting depth exceeds maximum {MAX_PG_ARRAY_NESTING_DEPTH}"),
        ));
    }
    if raw.len() < 12 {
        return Err(("22P02", "truncated binary array parameter header".into()));
    }
    let ndim = i32::from_be_bytes(raw[0..4].try_into().unwrap());
    let _has_null = i32::from_be_bytes(raw[4..8].try_into().unwrap());
    let elem_oid = u32::from_be_bytes(raw[8..12].try_into().unwrap());
    if !pg_param_binary_input_supported(elem_oid) {
        return Err((
            "42883",
            format!("no binary input function for array element OID {elem_oid}"),
        ));
    }
    if let Some(exp) = expected_elem_oid
        && exp != 0
        && elem_oid != exp
        && !(is_pg_array_oid(elem_oid) && pg_array_elem_oid(elem_oid) == exp)
        && !(matches!(exp, OID_TEXT | OID_VARCHAR | OID_BPCHAR)
            && matches!(elem_oid, OID_TEXT | OID_VARCHAR | OID_BPCHAR | OID_NAME))
    {
        return Err((
            "42804",
            format!(
                "wrong element type in binary array parameter: expected OID {exp}, got OID {elem_oid}"
            ),
        ));
    }
    if !(0..=6).contains(&ndim) {
        return Err((
            "22P02",
            format!("invalid binary array dimensions ndim={ndim}"),
        ));
    }
    if ndim == 0 {
        return Ok("ARRAY[]".into());
    }
    let mut pos = 12usize;
    let mut dims = Vec::with_capacity(ndim as usize);
    let mut total_elems: usize = 1;
    for _ in 0..ndim {
        if pos + 8 > raw.len() {
            return Err(("22P02", "truncated binary array dimension header".into()));
        }
        let dim = i32::from_be_bytes(raw[pos..pos + 4].try_into().unwrap());
        let _lbound = i32::from_be_bytes(raw[pos + 4..pos + 8].try_into().unwrap());
        pos += 8;
        if dim < 0 {
            return Err((
                "22P02",
                format!("invalid negative binary array dimension {dim}"),
            ));
        }
        dims.push(dim as usize);
        total_elems = total_elems
            .checked_mul(dim as usize)
            .ok_or_else(|| ("22P02", "binary array element count overflow".to_string()))?;
        if total_elems > *remaining_elems {
            return Err((
                "22P02",
                format!(
                    "binary array total elements exceeds limit {MAX_PG_ARRAY_TOTAL_ELEMS}"
                ),
            ));
        }
    }
    *remaining_elems -= total_elems;
    let mut elems = Vec::with_capacity(total_elems.min(256));
    for _ in 0..total_elems {
        if pos + 4 > raw.len() {
            return Err(("22P02", "truncated binary array element length".into()));
        }
        let elen = i32::from_be_bytes(raw[pos..pos + 4].try_into().unwrap());
        pos += 4;
        if elen == -1 {
            elems.push("NULL".into());
        } else if elen < 0 {
            return Err((
                "22P02",
                format!("invalid negative binary array element length {elen}"),
            ));
        } else {
            let ulen = elen as usize;
            if pos.checked_add(ulen).is_none_or(|end| end > raw.len()) {
                return Err(("22P02", "truncated binary array element payload".into()));
            }
            let eraw = &raw[pos..pos + ulen];
            pos += ulen;
            elems.push(decode_pg_param_to_sql_literal(
                eraw,
                1,
                elem_oid,
                depth + 1,
                remaining_elems,
            )?);
        }
    }
    Ok(fold_nd_array_sql_literal(&elems, &dims))
}

fn parse_pg_text_array_to_sql_literal(
    s: &str,
    array_oid: u32,
    depth: usize,
    remaining_elems: &mut usize,
) -> std::result::Result<Option<String>, (&'static str, String)> {
    if depth >= MAX_PG_ARRAY_NESTING_DEPTH {
        return Err((
            "22P02",
            format!("text array nesting depth exceeds maximum {MAX_PG_ARRAY_NESTING_DEPTH}"),
        ));
    }
    let Some(inner) = s.trim().strip_prefix('{').and_then(|t| t.strip_suffix('}')) else {
        return Ok(None);
    };
    if inner.trim().is_empty() {
        return Ok(Some("ARRAY[]".into()));
    }
    let elem_oid = pg_array_elem_oid(array_oid);
    let mut elems = Vec::new();
    let mut cur = String::new();
    let mut in_dq = false;
    let mut was_dq = false;
    let mut brace_depth = 0usize;
    let mut sub_in_dq = false;
    let mut chars = inner.chars().peekable();
    let decode_item = |val: &str,
                       was_quoted: bool,
                       remaining: &mut usize|
     -> std::result::Result<String, (&'static str, String)> {
        let trimmed = val.trim();
        if !was_quoted
            && trimmed.starts_with('{')
            && trimmed.ends_with('}')
            && let Some(nested) =
                parse_pg_text_array_to_sql_literal(trimmed, array_oid, depth + 1, remaining)?
        {
            return Ok(nested);
        }
        if *remaining == 0 {
            return Err((
                "22P02",
                format!("array element count exceeds limit {MAX_PG_ARRAY_TOTAL_ELEMS}"),
            ));
        }
        *remaining -= 1;
        if !was_quoted && trimmed.eq_ignore_ascii_case("NULL") {
            Ok("NULL".into())
        } else {
            decode_pg_param_to_sql_literal(
                val.as_bytes(),
                0,
                elem_oid,
                depth + 1,
                remaining,
            )
        }
    };
    while let Some(ch) = chars.next() {
        if brace_depth > 0 {
            cur.push(ch);
            if sub_in_dq {
                if ch == '\\' {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                } else if ch == '"' {
                    sub_in_dq = false;
                }
            } else {
                match ch {
                    '"' => sub_in_dq = true,
                    '{' => brace_depth += 1,
                    '}' => brace_depth -= 1,
                    _ => {}
                }
            }
        } else if in_dq {
            if ch == '\\' {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            } else if ch == '"' {
                in_dq = false;
            } else {
                cur.push(ch);
            }
        } else {
            match ch {
                '"' => {
                    in_dq = true;
                    was_dq = true;
                }
                '{' if !was_dq && cur.trim().is_empty() => {
                    brace_depth = 1;
                    cur.push('{');
                }
                ',' => {
                    let val = std::mem::take(&mut cur);
                    elems.push(decode_item(&val, was_dq, remaining_elems)?);
                    was_dq = false;
                }
                _ => cur.push(ch),
            }
        }
    }
    if in_dq || brace_depth != 0 {
        return Err(("22P02", "unterminated text array parameter".into()));
    }
    elems.push(decode_item(&cur, was_dq, remaining_elems)?);
    Ok(Some(format!("ARRAY[{}]", elems.join(", "))))
}

/// PostgreSQL NUMERIC is a sign and base-10000 digits, with `weight` the
/// power of the first digit. Render decimal digits before rounding to a
/// SQL number; accumulating the groups in f64 would lose large integers.
fn binary_numeric_text(raw: &[u8]) -> Option<String> {
    use std::fmt::Write as _;

    let header = raw.get(..8)?;
    let count = usize::from(u16::from_be_bytes([header[0], header[1]]));
    let weight = i32::from(i16::from_be_bytes([header[2], header[3]]));
    let sign = u16::from_be_bytes([header[4], header[5]]);
    let scale = usize::from(u16::from_be_bytes([header[6], header[7]]));
    if raw.len() != 8 + count * 2 || !matches!(sign, 0 | 0x4000) || scale > 0x3fff {
        return None;
    }
    if count == 0 {
        return Some("0".into());
    }
    // Bound zero padding to the range representable by the SQL engine.
    if !(-81..=77).contains(&weight) {
        return None;
    }
    let mut digits = String::with_capacity(count * 4);
    for pair in raw[8..].as_chunks::<2>().0 {
        let digit = u16::from_be_bytes([pair[0], pair[1]]);
        if digit >= 10_000 {
            return None;
        }
        write!(digits, "{digit:04}").ok()?;
    }
    let point = (weight + 1) * 4;
    let mut text = String::new();
    if sign != 0 {
        text.push('-');
    }
    let fraction = if point <= 0 {
        text.push('0');
        digits.insert_str(0, &"0".repeat((-point) as usize));
        digits.as_str()
    } else {
        let split = (point as usize).min(digits.len());
        text.push_str(&digits[..split]);
        text.extend(std::iter::repeat_n('0', point as usize - split));
        &digits[split..]
    };
    let fraction = fraction.trim_end_matches('0');
    if fraction.len() > scale {
        return None;
    }
    if !fraction.is_empty() {
        text.push('.');
        text.push_str(fraction);
    }
    Some(text)
}

/// Parenthesize negative numeric literals so substituting into expressions such as
/// `x-$1`, `-$1`, or `$1::text` never forms a `--` SQL line comment and preserves
/// unary-negation precedence across casts (`(-1)::int`).
fn format_pg_numeric_sql_literal(lit: String) -> String {
    if lit.starts_with('-') {
        format!("({lit})")
    } else {
        lit
    }
}

fn decode_pg_param_to_sql_literal(
    raw: &[u8],
    fmt: i16,
    oid: u32,
    depth: usize,
    remaining_elems: &mut usize,
) -> std::result::Result<String, (&'static str, String)> {
    let mut bind_now_ns: Option<i128> = None;
    decode_pg_param_to_sql_literal_at(raw, fmt, oid, depth, remaining_elems, &mut bind_now_ns)
}

fn decode_pg_param_to_sql_literal_at(
    raw: &[u8],
    fmt: i16,
    oid: u32,
    depth: usize,
    remaining_elems: &mut usize,
    bind_now_ns: &mut Option<i128>,
) -> std::result::Result<String, (&'static str, String)> {
    if fmt != 0 && fmt != 1 {
        return Err(("22P02", format!("unsupported parameter format code {fmt}")));
    }
    if oid == OID_NUMERIC {
        use crate::query::ast::Literal;
        let parsed = if fmt == 1 {
            binary_numeric_text(raw).as_deref().and_then(Literal::parse_numeric)
        } else {
            std::str::from_utf8(raw).ok().and_then(Literal::parse_numeric)
        };
        let sql = match parsed {
            Some(Literal::Int(i)) => i.to_string(),
            Some(Literal::Float(f)) => format!("{f:?}"),
            _ => return Err(("22P02", "cannot parse NUMERIC parameter".into())),
        };
        return Ok(format_pg_numeric_sql_literal(sql));
    }
    if fmt == 1 {
        // Strict binary parameter decoding: wrong-length fixed-width payloads ALWAYS fail with 22P02!
        match oid {
            OID_BOOL => {
                if raw.len() != 1 {
                    return Err((
                        "22P02",
                        format!("invalid binary bool parameter length {} (expected 1)", raw.len()),
                    ));
                }
                return Ok(if raw[0] != 0 { "TRUE".into() } else { "FALSE".into() });
            }
            OID_INT2 => {
                if raw.len() != 2 {
                    return Err((
                        "22P02",
                        format!("invalid binary int2 parameter length {} (expected 2)", raw.len()),
                    ));
                }
                return Ok(format_pg_numeric_sql_literal(
                    i16::from_be_bytes(raw.try_into().unwrap()).to_string(),
                ));
            }
            OID_INT4 => {
                if raw.len() != 4 {
                    return Err((
                        "22P02",
                        format!("invalid binary int4 parameter length {} (expected 4)", raw.len()),
                    ));
                }
                return Ok(format_pg_numeric_sql_literal(
                    i32::from_be_bytes(raw.try_into().unwrap()).to_string(),
                ));
            }
            OID_OID | OID_REGCLASS | OID_REGPROC => {
                if raw.len() != 4 {
                    return Err((
                        "22P02",
                        format!("invalid binary oid parameter length {} (expected 4)", raw.len()),
                    ));
                }
                return Ok(u32::from_be_bytes(raw.try_into().unwrap()).to_string());
            }
            OID_INT8 => {
                if raw.len() != 8 {
                    return Err((
                        "22P02",
                        format!("invalid binary int8 parameter length {} (expected 8)", raw.len()),
                    ));
                }
                return Ok(format_pg_numeric_sql_literal(
                    i64::from_be_bytes(raw.try_into().unwrap()).to_string(),
                ));
            }
            OID_FLOAT4 => {
                if raw.len() != 4 {
                    return Err((
                        "22P02",
                        format!(
                            "invalid binary float4 parameter length {} (expected 4)",
                            raw.len()
                        ),
                    ));
                }
                let f = f32::from_be_bytes(raw.try_into().unwrap());
                return Ok(if f.is_finite() {
                    format_pg_numeric_sql_literal(format!("{f}"))
                } else {
                    "NULL".into()
                });
            }
            OID_FLOAT8 => {
                if raw.len() != 8 {
                    return Err((
                        "22P02",
                        format!(
                            "invalid binary float8 parameter length {} (expected 8)",
                            raw.len()
                        ),
                    ));
                }
                let f = f64::from_be_bytes(raw.try_into().unwrap());
                return Ok(if f.is_finite() {
                    format_pg_numeric_sql_literal(format!("{f}"))
                } else {
                    "NULL".into()
                });
            }
            OID_UUID => {
                if raw.len() != 16 {
                    return Err((
                        "22P02",
                        format!(
                            "invalid binary uuid parameter length {} (expected 16)",
                            raw.len()
                        ),
                    ));
                }
                let arr: [u8; 16] = raw.try_into().unwrap();
                return Ok(format!("'{}'", format_pg_uuid_bytes(&arr)));
            }
            OID_DATE => {
                if raw.len() != 4 {
                    return Err((
                        "22P02",
                        format!("invalid binary date parameter length {} (expected 4)", raw.len()),
                    ));
                }
                let days = i32::from_be_bytes(raw.try_into().unwrap());
                return Ok(format!("'{}'", format_pg_date_days(days)));
            }
            OID_TIMESTAMP | OID_TIMESTAMPTZ => {
                if raw.len() != 8 {
                    return Err((
                        "22P02",
                        format!(
                            "invalid binary timestamp parameter length {} (expected 8)",
                            raw.len()
                        ),
                    ));
                }
                let micros = i64::from_be_bytes(raw.try_into().unwrap());
                return Ok(format!("'{}'", format_pg_timestamp_micros(micros)));
            }
            OID_JSONB => {
                let payload = if raw.first() == Some(&1u8) {
                    &raw[1..]
                } else {
                    raw
                };
                let js = String::from_utf8_lossy(payload);
                return Ok(format!("'{}'", js.replace('\0', "").replace('\'', "''")));
            }
            o if is_pg_array_oid(o) => {
                return decode_pg_binary_array_to_sql_literal(
                    raw,
                    Some(pg_array_elem_oid(o)),
                    depth,
                    remaining_elems,
                );
            }
            o if pg_binary_param_is_raw_text(o) => {}
            // Never bind another type's binary payload as text (time, interval, bytea, ...).
            _ => {
                return Err((
                    "42883",
                    format!("no binary input function available for PostgreSQL type OID {oid}"),
                ));
            }
        }
    }
    let s = String::from_utf8_lossy(raw);
    match oid {
        OID_INT2 | OID_INT4 | OID_INT8 | OID_OID | OID_REGCLASS | OID_REGPROC => {
            if let Ok(n) = s.trim().parse::<i64>() {
                return Ok(format_pg_numeric_sql_literal(n.to_string()));
            }
        }
        OID_FLOAT4 | OID_FLOAT8 => {
            let ts = s.trim();
            if let Ok(f) = ts.parse::<f64>() {
                if f.is_finite() {
                    let normalized = ts.strip_prefix('+').unwrap_or(ts).to_string();
                    return Ok(format_pg_numeric_sql_literal(normalized));
                }
                return Err((
                    "22P02",
                    format!("non-finite float parameter '{ts}' is not supported"),
                ));
            }
        }
        OID_BOOL => {
            let low = s.trim().to_ascii_lowercase();
            if matches!(low.as_str(), "t" | "true" | "1" | "on") {
                return Ok("TRUE".into());
            }
            if matches!(low.as_str(), "f" | "false" | "0" | "off") {
                return Ok("FALSE".into());
            }
        }
        OID_DATE => {
            let text = std::str::from_utf8(raw)
                .map_err(|_| ("22007", "invalid UTF-8 in date parameter".to_string()))?;
            match crate::storage::custom_tables::parse_strict_temporal_detailed(text) {
                Ok(crate::storage::custom_tables::ParsedTemporal::DateTime {
                    local_ymd: (y, m, d),
                    ..
                }) => return Ok(format!("'{y:04}-{m:02}-{d:02}'")),
                Ok(crate::storage::custom_tables::ParsedTemporal::Infinity(pos)) => {
                    return Ok(if pos { "'infinity'" } else { "'-infinity'" }.to_string());
                }
                Ok(crate::storage::custom_tables::ParsedTemporal::RelativeKeyword(kw)) => {
                    let now_ns = *bind_now_ns.get_or_insert_with(
                        crate::storage::custom_tables::current_utc_nanos_for_temporal,
                    );
                    let ((y, m, d), _) = kw.resolve_at(now_ns);
                    return Ok(format!("'{y:04}-{m:02}-{d:02}'"));
                }
                Err(crate::storage::custom_tables::TemporalParseError::OutOfRange) => {
                    return Err((
                        "22008",
                        format!("date/time field value out of range: \"{text}\""),
                    ));
                }
                Err(crate::storage::custom_tables::TemporalParseError::Syntax) => {
                    return Err((
                        "22007",
                        format!("invalid input syntax for type date: \"{text}\""),
                    ));
                }
            }
        }
        OID_TIMESTAMP | OID_TIMESTAMPTZ => {
            let text = std::str::from_utf8(raw)
                .map_err(|_| ("22007", "invalid UTF-8 in timestamp parameter".to_string()))?;
            match crate::storage::custom_tables::parse_strict_temporal_detailed(text) {
                Ok(crate::storage::custom_tables::ParsedTemporal::RelativeKeyword(kw)) => {
                    let now_ns = *bind_now_ns.get_or_insert_with(
                        crate::storage::custom_tables::current_utc_nanos_for_temporal,
                    );
                    let (_, utc_ns) = kw.resolve_at(now_ns);
                    let iso = crate::storage::custom_tables::format_utc_ns_iso_micros(utc_ns);
                    return Ok(format!("'{iso}'"));
                }
                Ok(_) => {}
                Err(crate::storage::custom_tables::TemporalParseError::OutOfRange) => {
                    return Err((
                        "22008",
                        format!("date/time field value out of range: \"{text}\""),
                    ));
                }
                Err(crate::storage::custom_tables::TemporalParseError::Syntax) => {
                    return Err((
                        "22007",
                        format!("invalid input syntax for type timestamp: \"{text}\""),
                    ));
                }
            }
        }
        OID_INTERVAL => {
            let text = std::str::from_utf8(raw)
                .map_err(|_| ("22007", "invalid UTF-8 in interval parameter".to_string()))?;
            if !crate::storage::custom_tables::is_valid_interval_str(text) {
                return Err((
                    "22007",
                    format!("invalid input syntax for type interval: \"{text}\""),
                ));
            }
        }
        o if is_pg_array_oid(o) => {
            if let Some(arr_lit) =
                parse_pg_text_array_to_sql_literal(&s, o, depth, remaining_elems)?
            {
                return Ok(arr_lit);
            }
        }
        _ => {}
    }
    Ok(format!("'{}'", s.replace('\0', "").replace('\'', "''")))
}

/// Detect a PostgreSQL dollar-quote delimiter `$tag$` at byte offset `i`, returning the full tag bytes.
fn match_dollar_quote_tag(bytes: &[u8], i: usize) -> Option<&[u8]> {
    if bytes.get(i) != Some(&b'$') {
        return None;
    }
    // PostgreSQL does not start a dollar-quoted literal in the middle of an
    // identifier. Treat `a$$...` as identifier text so a hidden semicolon
    // cannot be smuggled through the coordinator splitter.
    if i > 0 && dollar_tag_has_identifier_prefix(bytes, i) {
        return None;
    }
    let mut j = i + 1;
    if j < bytes.len() && bytes[j] == b'$' {
        return Some(&bytes[i..=j]); // `$$`
    }
    if j >= bytes.len()
        || !(bytes[j].is_ascii_alphabetic() || bytes[j] == b'_' || bytes[j] >= 0x80)
    {
        return None;
    }
    while j < bytes.len()
        && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] >= 0x80)
    {
        j += 1;
    }
    if j < bytes.len() && bytes[j] == b'$' {
        Some(&bytes[i..=j])
    } else {
        None
    }
}

fn dollar_tag_has_identifier_prefix(bytes: &[u8], i: usize) -> bool {
    if i == 0 {
        return false;
    }
    let previous = bytes[i - 1];
    previous.is_ascii_alphanumeric() || matches!(previous, b'_' | b'$') || previous >= 0x80
}

fn push_pg_sql_bounded(
    out: &mut String,
    piece: &str,
) -> std::result::Result<(), (String, String)> {
    if out
        .len()
        .checked_add(piece.len())
        .is_none_or(|n| n > MAX_EXPANDED_SQL_BYTES)
    {
        return Err((
            "54000".into(),
            format!("expanded SQL query exceeds {MAX_EXPANDED_SQL_BYTES} byte limit"),
        ));
    }
    out.push_str(piece);
    Ok(())
}

/// Safely replace `$1`, `$2`, ... placeholders outside single/double/dollar-quoted strings & SQL comments!
/// UTF-8 safe, consistent with `standard_conforming_strings = on`, and bounded by `MAX_EXPANDED_SQL_BYTES`.
fn substitute_pg_params(
    sql: &str,
    params: &[String],
) -> std::result::Result<String, (String, String)> {
    if sql.len() > MAX_EXPANDED_SQL_BYTES {
        return Err((
            "54000".into(),
            format!("SQL query exceeds {MAX_EXPANDED_SQL_BYTES} byte limit"),
        ));
    }
    if params.is_empty() {
        let _ = count_sql_placeholders(sql)?;
        return Ok(sql.to_string());
    }
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(
        sql.len()
            .saturating_add(params.len().saturating_mul(8))
            .min(MAX_EXPANDED_SQL_BYTES),
    );
    let mut i = 0usize;
    while i < bytes.len() {
        // Line comment `-- ... \n`
        if bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'-') {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            push_pg_sql_bounded(&mut out, &sql[start..i])?;
            continue;
        }
        // Block comment `/* ... */`
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            push_pg_sql_bounded(&mut out, &sql[start..i])?;
            continue;
        }
        // PostgreSQL explicit escape string `E'...'` / `e'...'` (backslash escapes inside)
        if matches!(bytes[i], b'E' | b'e')
            && bytes.get(i + 1) == Some(&b'\'')
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let start = i;
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 1;
                    if i < bytes.len() {
                        i += sql[i..].chars().next().unwrap().len_utf8();
                    }
                } else if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += sql[i..].chars().next().unwrap().len_utf8();
                }
            }
            push_pg_sql_bounded(&mut out, &sql[start..i])?;
            continue;
        }
        // Single-quoted, double-quoted, or backtick-quoted literal (standard SQL: only doubled quote escapes!)
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            let q = bytes[i];
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == q {
                    if bytes.get(i + 1) == Some(&q) {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += sql[i..].chars().next().unwrap().len_utf8();
                }
            }
            push_pg_sql_bounded(&mut out, &sql[start..i])?;
            continue;
        }
        // Dollar-quoted literal `$tag$ ... $tag$`
        if let Some(tag) = match_dollar_quote_tag(bytes, i) {
            let start = i;
            i += tag.len();
            let mut closed = false;
            while i + tag.len() <= bytes.len() {
                if &bytes[i..i + tag.len()] == tag {
                    i += tag.len();
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                i = bytes.len();
            }
            push_pg_sql_bounded(&mut out, &sql[start..i])?;
            continue;
        }
        // Parameter placeholder `$N`
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            let idx = sql[i + 1..j].parse::<usize>().map_err(|_| {
                (
                    "54000".into(),
                    format!(
                        "parameter index ${} exceeds limit {MAX_PG_PARAMS}",
                        &sql[i + 1..j]
                    ),
                )
            })?;
            if idx == 0 || idx > MAX_PG_PARAMS {
                return Err((
                    "54000".into(),
                    format!("parameter index ${idx} out of range (allowed: $1..=${MAX_PG_PARAMS})"),
                ));
            }
            if idx <= params.len() {
                let replacement = &params[idx - 1];
                // Defense-in-depth: never let an adjacent operator and parameter token
                // merge into a SQL line or block comment (`--` or `/*`).
                if (out.ends_with('-') && replacement.starts_with('-'))
                    || (out.ends_with('/') && replacement.starts_with('*'))
                {
                    push_pg_sql_bounded(&mut out, " ")?;
                }
                push_pg_sql_bounded(&mut out, replacement)?;
                i = j;
                continue;
            }
        }
        let ch = sql[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        push_pg_sql_bounded(&mut out, &sql[i..i + ch_len])?;
        i += ch_len;
    }
    Ok(out)
}

fn count_sql_placeholders(sql: &str) -> std::result::Result<usize, (String, String)> {
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    let mut max_idx = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if matches!(bytes[i], b'E' | b'e')
            && bytes.get(i + 1) == Some(&b'\'')
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 1;
                    if i < bytes.len() {
                        i += sql[i..].chars().next().unwrap().len_utf8();
                    }
                } else if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += sql[i..].chars().next().unwrap().len_utf8();
                }
            }
            continue;
        }
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            let q = bytes[i];
            i += 1;
            while i < bytes.len() {
                if bytes[i] == q {
                    if bytes.get(i + 1) == Some(&q) {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += sql[i..].chars().next().unwrap().len_utf8();
                }
            }
            continue;
        }
        if let Some(tag) = match_dollar_quote_tag(bytes, i) {
            i += tag.len();
            let mut closed = false;
            while i + tag.len() <= bytes.len() {
                if &bytes[i..i + tag.len()] == tag {
                    i += tag.len();
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                i = bytes.len();
            }
            continue;
        }
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            let idx = sql[i + 1..j].parse::<usize>().map_err(|_| {
                (
                    "54000".into(),
                    format!(
                        "parameter index ${} exceeds limit {MAX_PG_PARAMS}",
                        &sql[i + 1..j]
                    ),
                )
            })?;
            if idx == 0 || idx > MAX_PG_PARAMS {
                return Err((
                    "54000".into(),
                    format!("parameter index ${idx} out of range (allowed: $1..=${MAX_PG_PARAMS})"),
                ));
            }
            max_idx = max_idx.max(idx);
            i = j;
            continue;
        }
        i += sql[i..].chars().next().unwrap().len_utf8();
    }
    Ok(max_idx)
}

// ============================================================================
// SQL Execution, `pg_catalog`/`information_schema` Compatibility, & Command Tags
// ============================================================================

enum PgExecOutcome {
    Rows {
        columns: Vec<String>,
        col_types: Vec<PgResultType>,
        rows: Vec<Vec<JsonValue>>,
        command_tag: String,
    },
    Command {
        tag: String,
        param_updates: Vec<(String, String)>,
        database_update: Option<String>,
    },
}

struct PgSessionCtx<'a> {
    role: Option<&'a str>,
    session_user: &'a str,
    backend_pid: u32,
    session_id: &'a str,
    database_name: &'a str,
    active_database: Option<&'a str>,
    described_types: &'a [PgResultType],
}

fn pg_command_ok(tag: impl Into<String>) -> PgExecOutcome {
    PgExecOutcome::Command {
        tag: tag.into(),
        param_updates: Vec::new(),
        database_update: None,
    }
}

fn pg_command_with_params(
    tag: impl Into<String>,
    param_updates: Vec<(String, String)>,
) -> PgExecOutcome {
    PgExecOutcome::Command {
        tag: tag.into(),
        param_updates,
        database_update: None,
    }
}

fn extract_pg_use_database_target(sql: &str) -> Option<String> {
    let trimmed = sql.trim().trim_end_matches(';').trim();
    let mut parts = trimmed.split_whitespace();
    let kw = parts.next()?;
    if !kw.eq_ignore_ascii_case("USE") {
        return None;
    }
    let target = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let clean = target
        .trim_matches(|c| c == '`' || c == '"' || c == '\'')
        .trim();
    if clean.is_empty() {
        None
    } else {
        Some(clean.to_string())
    }
}

fn is_traject_show_statement(p: &str) -> bool {
    p == "tree"
        || p.strip_prefix("tree")
            .is_some_and(|rest| rest.starts_with(char::is_whitespace))
        || p == "timeline"
        || p.strip_prefix("timeline")
            .is_some_and(|rest| rest.starts_with(char::is_whitespace))
        || matches!(
            p,
            "databases"
                | "tables"
                | "lineage"
                | "views"
                | "materialized views"
                | "tiers"
                | "roles"
                | "policies"
                | "triggers"
                | "indexes"
                | "query_log"
        )
}

fn pg_read_only(value: &str) -> bool {
    matches!(value.to_ascii_lowercase().as_str(), "on" | "true" | "1" | "yes" | "t")
}

fn pg_make_tx_read_only(
    db: &TrajectDb,
    session_id: &str,
    state: &mut PgTxState,
) -> std::result::Result<(), (String, String)> {
    if *state == PgTxState::InTx {
        db.make_tx_read_only_in(session_id).map_err(|e| {
            *state = PgTxState::Failed;
            ("25001".to_string(), e.to_string())
        })?;
    }
    Ok(())
}

fn apply_pg_tx_modifiers(
    upper_tail: &str,
    session_params: &mut HashMap<String, String>,
    force_read_only: bool,
) {
    if upper_tail.contains("READ ONLY") || force_read_only {
        session_params.insert("transaction_read_only".into(), "on".into());
    } else if upper_tail.contains("READ WRITE") {
        session_params.insert("transaction_read_only".into(), "off".into());
    }
    if upper_tail.contains("SERIALIZABLE") {
        session_params.insert("transaction_isolation".into(), "serializable".into());
    } else if upper_tail.contains("REPEATABLE READ") {
        session_params.insert("transaction_isolation".into(), "repeatable read".into());
    } else if upper_tail.contains("READ COMMITTED") {
        session_params.insert("transaction_isolation".into(), "read committed".into());
    } else if upper_tail.contains("READ UNCOMMITTED") {
        session_params.insert("transaction_isolation".into(), "read uncommitted".into());
    }
}

/// Strip SQL line (`-- ...`) and block (`/* ... */`, including nested) comments outside string
/// literals and dollar-quoted blocks, keeping whitespace in aliases and literals intact.
fn strip_pg_sql_comments(sql: &str) -> String {
    strip_pg_sql_comments_with_nesting(sql, true)
}

fn strip_pg_sql_comments_without_nested_blocks(sql: &str) -> String {
    strip_pg_sql_comments_with_nesting(sql, false)
}

fn normalize_pg_whitespace(sql: &str) -> String {
    sql.split_whitespace().collect::<Vec<_>>().join(" ")
}
fn strip_pg_sql_comments_with_nesting(sql: &str, nested_blocks: bool) -> String {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut cleaned = String::with_capacity(len);
    let mut i = 0usize;
    while i < len {
        // Line comment `-- ... \n`
        if bytes[i] == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            cleaned.push(' ');
            continue;
        }
        // Block comment `/* ... */` (supports PostgreSQL nested block comments)
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i + 1 < len && depth > 0 {
                if nested_blocks && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth > 0 {
                i = len;
            }
            cleaned.push(' ');
            continue;
        }
        // PostgreSQL explicit escape string `E'...'` / `e'...'`
        if matches!(bytes[i], b'E' | b'e')
            && bytes.get(i + 1) == Some(&b'\'')
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let start = i;
            i += 2;
            while i < len {
                if bytes[i] == b'\\' {
                    i += 1;
                    if i < len {
                        i += sql[i..].chars().next().unwrap().len_utf8();
                    }
                } else if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += sql[i..].chars().next().unwrap().len_utf8();
                }
            }
            cleaned.push_str(&sql[start..i]);
            continue;
        }
        // Single/double/backtick-quoted literal
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            let q = bytes[i];
            let start = i;
            i += 1;
            while i < len {
                if bytes[i] == q {
                    if bytes.get(i + 1) == Some(&q) {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += sql[i..].chars().next().unwrap().len_utf8();
                }
            }
            cleaned.push_str(&sql[start..i]);
            continue;
        }
        // Dollar-quoted literal `$tag$ ... $tag$`
        if let Some(tag) = match_dollar_quote_tag(bytes, i) {
            let start = i;
            i += tag.len();
            let mut closed = false;
            while i + tag.len() <= len {
                if &bytes[i..i + tag.len()] == tag {
                    i += tag.len();
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                i = len;
            }
            cleaned.push_str(&sql[start..i]);
            continue;
        }
        let ch = sql[i..].chars().next().unwrap();
        cleaned.push(ch);
        i += ch.len_utf8();
    }
    cleaned
}

fn pg_starts_with_kw<'a>(upper: &'a str, kw: &str) -> Option<&'a str> {
    let rest = upper.strip_prefix(kw)?;
    if rest.is_empty()
        || !rest
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        Some(rest.trim_start())
    } else {
        None
    }
}

fn is_pg_write_verb(tok: &str) -> bool {
    matches!(
        tok,
        "INSERT"
            | "UPDATE"
            | "DELETE"
            | "CREATE"
            | "DROP"
            | "ALTER"
            | "TRUNCATE"
            | "GRANT"
            | "REVOKE"
            | "COPY"
            | "UPSERT"
            | "MERGE"
            | "VACUUM"
            | "REINDEX"
            | "CLUSTER"
            | "COMMENT"
            | "REFRESH"
            | "ATTACH"
            | "DETACH"
            | "OPTIMIZE"
            | "IMPORT"
            | "REPLACE"
            | "PURGE"
            | "RENAME"
            | "APPLY"
            | "PREPARE"
            | "EXECUTE"
            | "SYSTEM"
            | "ROTATE"
            | "PROMOTE"
    )
}

/// True when `upper_no_comments` is an `EXPLAIN` carrying `ANALYZE`/`ANALYSE` (which actually
/// executes the wrapped statement).
fn is_pg_explain_analyze(upper_no_comments: &str) -> bool {
    let s = upper_no_comments.trim_start();
    let Some(mut rest) = pg_starts_with_kw(s, "EXPLAIN") else {
        return false;
    };
    loop {
        rest = rest.trim_start();
        if rest.starts_with('(') {
            let mut depth = 0usize;
            let mut end = None;
            for (idx, b) in rest.bytes().enumerate() {
                match b {
                    b'(' => depth += 1,
                    b')' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            end = Some(idx + 1);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(e) = end {
                let opts = &rest[1..e - 1];
                for item in opts.split(',') {
                    let tokens: Vec<&str> = item.split_whitespace().collect();
                    if let Some(&first) = tokens.first()
                        && matches!(first, "ANALYZE" | "ANALYSE")
                    {
                        let disabled = tokens
                            .get(1)
                            .is_some_and(|v| matches!(*v, "FALSE" | "OFF" | "0"));
                        if !disabled {
                            return true;
                        }
                    }
                }
                rest = rest[e..].trim_start();
                continue;
            }
            return true;
        }
        if pg_starts_with_kw(rest, "ANALYZE").is_some()
            || pg_starts_with_kw(rest, "ANALYSE").is_some()
        {
            return true;
        }
        if let Some(after) = pg_starts_with_kw(rest, "VERBOSE")
            .or_else(|| pg_starts_with_kw(rest, "COSTS"))
            .or_else(|| pg_starts_with_kw(rest, "SETTINGS"))
            .or_else(|| pg_starts_with_kw(rest, "GENERIC_PLAN"))
            .or_else(|| pg_starts_with_kw(rest, "BUFFERS"))
            .or_else(|| pg_starts_with_kw(rest, "WAL"))
            .or_else(|| pg_starts_with_kw(rest, "TIMING"))
            .or_else(|| pg_starts_with_kw(rest, "SUMMARY"))
        {
            rest = after;
            continue;
        }
        if let Some(after_fmt) = pg_starts_with_kw(rest, "FORMAT") {
            rest = after_fmt
                .split_once(char::is_whitespace)
                .map(|(_, tail)| tail.trim_start())
                .unwrap_or("");
            continue;
        }
        break;
    }
    false
}

/// Only single, strictly read-only, row-returning statements may be evaluated during `Describe('P')`
/// to resolve dynamic column shapes. Bound DML, DDL, `DROP INDEX`, `PURGE`, `DELETE USER`,
/// transaction/session commands, `COPY`, `EXECUTE`, `EXPLAIN ANALYZE`, writable CTEs, `set_config`,
/// and multi-statement strings MUST NEVER execute during `Describe('P')` without `Execute`.
fn portal_safe_to_eager_describe(sql: &str) -> bool {
    let cleaned = strip_pg_sql_comments(sql);
    let trimmed = cleaned.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() {
        return false;
    }
    if split_sql_statements(trimmed).len() != 1 {
        return false;
    }
    let up = normalize_pg_whitespace(trimmed).to_ascii_uppercase();
    if !stmt_returns_rows(&up) {
        return false;
    }
    if pg_starts_with_kw(&up, "EXECUTE").is_some() {
        return false;
    }
    if is_pg_write_statement(&up) || is_pg_explain_analyze(&up) {
        return false;
    }
    if up.contains("SET_CONFIG(") {
        return false;
    }
    true
}

/// Detect a PostgreSQL COPY command that requests the frontend CopyIn sub-protocol.
fn is_pg_copy_from_stdin(upper_no_comments: &str) -> bool {
    let s = upper_no_comments.trim_start();
    if pg_starts_with_kw(s, "COPY").is_none() {
        return false;
    }
    let mut saw_from = false;
    for raw_token in s.split_whitespace().skip(1) {
        let token = raw_token.trim_end_matches(';');
        if saw_from && token == "STDIN" {
            return true;
        }
        saw_from = token == "FROM";
    }
    false
}

const MAX_PG_COPY_STDIN_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
struct PgCopyFromStdinSpec {
    table: String,
    columns: Option<Vec<String>>,
    is_csv: bool,
    delimiter: char,
    null_str: String,
    header: bool,
    quote: char,
    escape: char,
}

enum PgCopyOutcome {
    Completed { inserted: usize },
    Terminate,
}

#[derive(Debug, Clone)]
enum PgCopyTarget {
    UserTable {
        table_name: String,
        cols: Vec<(String, String)>,
    },
    CustomTable {
        database: String,
        table_name: String,
        cols: Vec<(String, crate::storage::custom_tables::CustomColType)>,
    },
    Spans {
        cols: Vec<String>,
    },
}

fn unquote_pg_copy_ident(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        t[1..t.len() - 1].replace("\"\"", "\"")
    } else {
        t.to_string()
    }
}

fn unquote_pg_copy_literal(raw: &str) -> std::result::Result<String, (String, String)> {
    let t = raw.trim();
    let (body, is_escape) = if let Some(rest) = t.strip_prefix("E'").or_else(|| t.strip_prefix("e'"))
        && let Some(inner) = rest.strip_suffix('\'')
    {
        (inner, true)
    } else if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        (&t[1..t.len() - 1], false)
    } else {
        return Ok(t.to_string());
    };
    if !is_escape {
        return Ok(body.replace("''", "'"));
    }
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some('\'') => out.push('\''),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn parse_pg_copy_from_stdin(sql: &str) -> std::result::Result<PgCopyFromStdinSpec, (String, String)> {
    let stripped = strip_pg_sql_comments(sql);
    let trimmed = stripped.trim().trim_end_matches(';').trim();
    let Some(after_copy) = pg_starts_with_kw(&trimmed.to_ascii_uppercase(), "COPY")
        .map(|_| trimmed[4..].trim_start())
    else {
        return Err(("42601".into(), "expected COPY statement".into()));
    };

    // Parse table name (possibly schema-qualified and double-quoted) until whitespace or '('
    let mut i = 0usize;
    let bytes = after_copy.as_bytes();
    let mut in_dq = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            in_dq = !in_dq;
            i += 1;
            continue;
        }
        if !in_dq && (b.is_ascii_whitespace() || b == b'(') {
            break;
        }
        i += 1;
    }
    let raw_table = after_copy[..i].trim();
    if raw_table.is_empty() {
        return Err(("42601".into(), "COPY missing table name".into()));
    }
    let table = raw_table
        .split('.')
        .map(unquote_pg_copy_ident)
        .collect::<Vec<_>>()
        .join(".");
    let mut rest = after_copy[i..].trim_start();

    // Optional column list `(c1, c2, ...)`
    let columns = if rest.starts_with('(') {
        let mut depth = 0usize;
        let mut in_q = false;
        let mut close_idx = None;
        for (idx, b) in rest.bytes().enumerate() {
            if b == b'"' {
                in_q = !in_q;
            } else if !in_q {
                if b == b'(' {
                    depth += 1;
                } else if b == b')' {
                    depth -= 1;
                    if depth == 0 {
                        close_idx = Some(idx);
                        break;
                    }
                }
            }
        }
        let Some(end) = close_idx else {
            return Err(("42601".into(), "unclosed COPY column list".into()));
        };
        let inner = &rest[1..end];
        let cols: Vec<String> = inner
            .split(',')
            .map(unquote_pg_copy_ident)
            .filter(|c| !c.is_empty())
            .collect();
        if cols.is_empty() {
            return Err(("42601".into(), "empty COPY column list".into()));
        }
        rest = rest[end + 1..].trim_start();
        Some(cols)
    } else {
        None
    };

    // Expect `FROM STDIN`
    let up_rest = rest.to_ascii_uppercase();
    if !up_rest.starts_with("FROM")
        || rest
            .as_bytes()
            .get(4)
            .is_none_or(|b| !b.is_ascii_whitespace())
    {
        return Err(("42601".into(), "expected FROM STDIN in COPY".into()));
    }
    rest = rest[4..].trim_start();
    let up_rest2 = rest.to_ascii_uppercase();
    if !up_rest2.starts_with("STDIN")
        || rest
            .as_bytes()
            .get(5)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err(("42601".into(), "expected STDIN in COPY FROM STDIN".into()));
    }
    rest = rest[5..].trim_start();

    let mut is_csv = false;
    let mut delimiter: Option<char> = None;
    let mut null_str: Option<String> = None;
    let mut header = false;
    let mut quote: Option<char> = None;
    let mut escape: Option<char> = None;

    if !rest.is_empty() {
        let up_opt = rest.to_ascii_uppercase();
        if up_opt.starts_with("WITH")
            && rest
                .as_bytes()
                .get(4)
                .is_none_or(|b| b.is_ascii_whitespace() || *b == b'(')
        {
            rest = rest[4..].trim_start();
        }
        let opt_tokens: Vec<String> = if rest.starts_with('(') && rest.ends_with(')') {
            let inner = &rest[1..rest.len() - 1];
            let mut items = Vec::new();
            let mut cur = String::new();
            let mut in_sq = false;
            let mut paren_depth = 0usize;
            for c in inner.chars() {
                if c == '\'' {
                    in_sq = !in_sq;
                    cur.push(c);
                } else if !in_sq && c == '(' {
                    paren_depth += 1;
                    cur.push(c);
                } else if !in_sq && c == ')' {
                    paren_depth = paren_depth.saturating_sub(1);
                    cur.push(c);
                } else if c == ',' && !in_sq && paren_depth == 0 {
                    if !cur.trim().is_empty() {
                        items.push(cur.trim().to_string());
                    }
                    cur.clear();
                } else {
                    cur.push(c);
                }
            }
            if !cur.trim().is_empty() {
                items.push(cur.trim().to_string());
            }
            items
        } else {
            // Legacy space-separated options: `CSV HEADER DELIMITER ',' NULL ''`
            let mut items = Vec::new();
            let mut cur = String::new();
            let mut in_sq = false;
            for c in rest.chars() {
                if c == '\'' {
                    in_sq = !in_sq;
                    cur.push(c);
                } else if c.is_ascii_whitespace() && !in_sq {
                    if !cur.is_empty() {
                        items.push(std::mem::take(&mut cur));
                    }
                } else {
                    cur.push(c);
                }
            }
            if !cur.is_empty() {
                items.push(cur);
            }
            // Pair keyword + argument tokens cleanly
            let mut paired = Vec::new();
            let mut idx = 0usize;
            while idx < items.len() {
                let kw = items[idx].to_ascii_uppercase();
                if matches!(
                    kw.as_str(),
                    "FORMAT" | "DELIMITER" | "NULL" | "QUOTE" | "ESCAPE" | "ENCODING"
                ) && idx + 1 < items.len()
                {
                    paired.push(format!("{} {}", items[idx], items[idx + 1]));
                    idx += 2;
                } else {
                    paired.push(items[idx].clone());
                    idx += 1;
                }
            }
            paired
        };

        for item in opt_tokens {
            let mut parts = item.splitn(2, |c: char| c.is_ascii_whitespace());
            let key = parts.next().unwrap_or("").trim().to_ascii_uppercase();
            let val = parts.next().map(str::trim).unwrap_or("");
            match key.as_str() {
                "" => {}
                "FORMAT" => {
                    let f = unquote_pg_copy_literal(val)?.to_ascii_lowercase();
                    match f.as_str() {
                        "text" => is_csv = false,
                        "csv" => is_csv = true,
                        "binary" => {
                            return Err((
                                "0A000".into(),
                                "COPY FROM STDIN FORMAT binary is not supported; use text or csv"
                                    .into(),
                            ));
                        }
                        other => {
                            return Err((
                                "22023".into(),
                                format!("COPY format \"{other}\" not recognized"),
                            ));
                        }
                    }
                }
                "CSV" => is_csv = true,
                "BINARY" => {
                    return Err((
                        "0A000".into(),
                        "COPY FROM STDIN BINARY is not supported; use text or csv".into(),
                    ));
                }
                "HEADER" => {
                    let v = unquote_pg_copy_literal(val)?.to_ascii_lowercase();
                    match v.as_str() {
                        "" | "true" | "1" | "on" => header = true,
                        "false" | "0" | "off" => header = false,
                        "match" => {
                            return Err((
                                "0A000".into(),
                                "COPY option \"HEADER match\" is not supported".into(),
                            ));
                        }
                        other => {
                            return Err((
                                "22023".into(),
                                format!("invalid boolean value for COPY HEADER: \"{other}\""),
                            ));
                        }
                    }
                }
                "DELIMITER" => {
                    let d = unquote_pg_copy_literal(val)?;
                    let mut chs = d.chars();
                    let Some(ch) = chs.next() else {
                        return Err((
                            "0A000".into(),
                            "COPY delimiter must be a single character".into(),
                        ));
                    };
                    if chs.next().is_some() {
                        return Err((
                            "0A000".into(),
                            "COPY delimiter must be a single character".into(),
                        ));
                    }
                    delimiter = Some(ch);
                }
                "NULL" => {
                    null_str = Some(unquote_pg_copy_literal(val)?);
                }
                "QUOTE" => {
                    let q = unquote_pg_copy_literal(val)?;
                    let mut chs = q.chars();
                    let Some(ch) = chs.next() else {
                        return Err((
                            "0A000".into(),
                            "COPY quote must be a single character".into(),
                        ));
                    };
                    if chs.next().is_some() {
                        return Err((
                            "0A000".into(),
                            "COPY quote must be a single character".into(),
                        ));
                    }
                    quote = Some(ch);
                }
                "ESCAPE" => {
                    let e = unquote_pg_copy_literal(val)?;
                    let mut chs = e.chars();
                    let Some(ch) = chs.next() else {
                        return Err((
                            "0A000".into(),
                            "COPY escape must be a single character".into(),
                        ));
                    };
                    if chs.next().is_some() {
                        return Err((
                            "0A000".into(),
                            "COPY escape must be a single character".into(),
                        ));
                    }
                    escape = Some(ch);
                }
                "ENCODING" => {
                    let enc = unquote_pg_copy_literal(val)?.to_ascii_uppercase();
                    if enc != "UTF8" && enc != "UTF-8" {
                        return Err((
                            "0A000".into(),
                            format!("COPY encoding \"{enc}\" is not supported; use UTF8"),
                        ));
                    }
                }
                other => {
                    return Err((
                        "0A000".into(),
                        format!("COPY option \"{other}\" is not supported"),
                    ));
                }
            }
        }
    }

    let eff_delim = delimiter.unwrap_or(if is_csv { ',' } else { '\t' });
    let eff_null = null_str.unwrap_or_else(|| if is_csv { String::new() } else { "\\N".into() });
    let eff_quote = quote.unwrap_or('"');
    let eff_escape = escape.unwrap_or(eff_quote);
    Ok(PgCopyFromStdinSpec {
        table,
        columns,
        is_csv,
        delimiter: eff_delim,
        null_str: eff_null,
        header,
        quote: eff_quote,
        escape: eff_escape,
    })
}

fn unescape_pg_copy_text_field(raw: &str) -> std::result::Result<String, (String, String)> {
    if !raw.contains('\\') {
        return Ok(raw.to_string());
    }
    let mut out: Vec<u8> = Vec::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    let mut utf8_buf = [0u8; 4];
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.extend_from_slice(c.encode_utf8(&mut utf8_buf).as_bytes());
            continue;
        }
        match chars.next() {
            Some('b') => out.push(0x08),
            Some('f') => out.push(0x0C),
            Some('n') => out.push(b'\n'),
            Some('r') => out.push(b'\r'),
            Some('t') => out.push(b'\t'),
            Some('v') => out.push(0x0B),
            Some('\\') => out.push(b'\\'),
            Some(d @ '0'..='7') => {
                // PostgreSQL text-format octal escape: `\NNN` (1 to 3 octal digits)
                let mut val = (d as u32) - ('0' as u32);
                for _ in 0..2 {
                    if let Some(&nd @ '0'..='7') = chars.peek() {
                        chars.next();
                        val = (val << 3) | ((nd as u32) - ('0' as u32));
                    } else {
                        break;
                    }
                }
                out.push((val & 0xFF) as u8);
            }
            Some('x') => {
                // PostgreSQL text-format hex escape: `\xHH` (1 to 2 hex digits; literal 'x' if none)
                let mut val = 0u32;
                let mut count = 0usize;
                for _ in 0..2 {
                    if let Some(&hd) = chars.peek()
                        && let Some(digit) = hd.to_digit(16)
                    {
                        chars.next();
                        val = (val << 4) | digit;
                        count += 1;
                    } else {
                        break;
                    }
                }
                if count > 0 {
                    out.push((val & 0xFF) as u8);
                } else {
                    out.push(b'x');
                }
            }
            Some(other) => out.extend_from_slice(other.encode_utf8(&mut utf8_buf).as_bytes()),
            None => out.push(b'\\'),
        }
    }
    String::from_utf8(out).map_err(|_| {
        (
            "22021".into(),
            "invalid UTF-8 byte sequence produced by COPY text escape".into(),
        )
    })
}

/// Parse PostgreSQL text-format `COPY ... FROM STDIN` data, splitting rows and fields ONLY on
/// unescaped newlines and delimiters (preserving `\<delim>`, `\\`, and backslash-newline as data),
/// recognizing `\.` as end-of-data, and checking `null_str` against each raw field before unescaping.
fn parse_pg_copy_text_rows(
    data: &str,
    delimiter: char,
    null_str: &str,
    skip_header: bool,
    num_cols: usize,
) -> std::result::Result<Vec<Vec<Option<String>>>, (String, String)> {
    let mut rows: Vec<Vec<Option<String>>> = Vec::new();
    let mut cur_fields: Vec<String> = Vec::new();
    let mut cur_field = String::new();
    let mut row_has_chars = false;
    let mut skipped_header = false;
    let mut line_no = 0usize;
    let mut chars = data.chars().peekable();

    let flush_row = |cur_fields: &mut Vec<String>,
                     cur_field: &mut String,
                     rows: &mut Vec<Vec<Option<String>>>,
                     skipped_header: &mut bool,
                     line_no: &mut usize|
     -> std::result::Result<bool, (String, String)> {
        cur_fields.push(std::mem::take(cur_field));
        if cur_fields.len() == 1 && cur_fields[0] == "\\." {
            cur_fields.clear();
            return Ok(true);
        }
        *line_no += 1;
        if skip_header && !*skipped_header {
            *skipped_header = true;
            cur_fields.clear();
            return Ok(false);
        }
        if cur_fields.len() != num_cols {
            return Err((
                "22P04".into(),
                format!(
                    "COPY line {}: expected {num_cols} columns, got {}",
                    *line_no,
                    cur_fields.len()
                ),
            ));
        }
        let mut parsed = Vec::with_capacity(num_cols);
        for raw_f in cur_fields.drain(..) {
            if raw_f == null_str {
                parsed.push(None);
            } else {
                parsed.push(Some(unescape_pg_copy_text_field(&raw_f)?));
            }
        }
        rows.push(parsed);
        Ok(false)
    };

    while let Some(c) = chars.next() {
        if c == '\\' {
            row_has_chars = true;
            cur_field.push('\\');
            if let Some(next_c) = chars.next() {
                if next_c == '\r' && chars.peek() == Some(&'\n') {
                    chars.next();
                    cur_field.push('\n');
                } else {
                    cur_field.push(next_c);
                }
            }
        } else if c == delimiter {
            row_has_chars = true;
            cur_fields.push(std::mem::take(&mut cur_field));
        } else if c == '\r' || c == '\n' {
            if c == '\r' && chars.peek() == Some(&'\n') {
                chars.next();
            }
            let eod = flush_row(
                &mut cur_fields,
                &mut cur_field,
                &mut rows,
                &mut skipped_header,
                &mut line_no,
            )?;
            row_has_chars = false;
            if eod {
                return Ok(rows);
            }
        } else {
            row_has_chars = true;
            cur_field.push(c);
        }
    }
    if row_has_chars || !cur_fields.is_empty() || !cur_field.is_empty() {
        let _ = flush_row(
            &mut cur_fields,
            &mut cur_field,
            &mut rows,
            &mut skipped_header,
            &mut line_no,
        )?;
    }
    Ok(rows)
}

type PgCopyParsedRows = Vec<Vec<(String, bool)>>;

fn parse_pg_copy_csv_rows(
    data: &str,
    delimiter: char,
    quote: char,
    escape: char,
) -> std::result::Result<PgCopyParsedRows, (String, String)> {
    let mut rows: Vec<Vec<(String, bool)>> = Vec::new();
    let mut cur_row: Vec<(String, bool)> = Vec::new();
    let mut cur_field = String::new();
    let mut in_quotes = false;
    let mut was_quoted = false;
    let mut field_started = false;
    let mut chars = data.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == escape && escape != quote {
                if let Some(next_c) = chars.next() {
                    cur_field.push(next_c);
                }
            } else if c == quote {
                if chars.peek() == Some(&quote) {
                    chars.next();
                    cur_field.push(quote);
                } else {
                    in_quotes = false;
                }
            } else {
                cur_field.push(c);
            }
        } else if !field_started && c == quote {
            in_quotes = true;
            was_quoted = true;
            field_started = true;
        } else if c == delimiter {
            cur_row.push((std::mem::take(&mut cur_field), was_quoted));
            was_quoted = false;
            field_started = false;
        } else if c == '\r' || c == '\n' {
            if c == '\r' && chars.peek() == Some(&'\n') {
                chars.next();
            }
            cur_row.push((std::mem::take(&mut cur_field), was_quoted));
            rows.push(std::mem::take(&mut cur_row));
            was_quoted = false;
            field_started = false;
        } else {
            field_started = true;
            cur_field.push(c);
        }
    }
    if in_quotes {
        return Err(("22P04".into(), "unterminated CSV quoted field in COPY".into()));
    }
    if !cur_row.is_empty() || field_started || !cur_field.is_empty() {
        cur_row.push((cur_field, was_quoted));
        rows.push(cur_row);
    }
    Ok(rows)
}

fn coerce_pg_copy_scalar_value(text: &str, type_hint: &str) -> JsonValue {
    let low = type_hint.to_ascii_lowercase();
    if low.contains("bool") {
        return match text.trim().to_ascii_lowercase().as_str() {
            "t" | "true" | "1" | "yes" | "y" | "on" => JsonValue::Bool(true),
            "f" | "false" | "0" | "no" | "n" | "off" => JsonValue::Bool(false),
            _ => JsonValue::String(text.to_string()),
        };
    }
    if (low.contains("int") || low.contains("serial"))
        && !low.contains("point")
        && !low.contains("interval")
        && let Ok(i) = text.trim().parse::<i64>()
    {
        return JsonValue::Int(i);
    }
    if (low.contains("float")
        || low.contains("double")
        || low.contains("real")
        || low.contains("numeric")
        || low.contains("decimal"))
        && let Ok(f) = text.trim().parse::<f64>()
        && f.is_finite()
    {
        return JsonValue::Float(f);
    }
    JsonValue::String(text.to_string())
}

#[allow(clippy::too_many_arguments)]
fn handle_pg_copy_from_stdin(
    stream: &mut MaybeTlsStream,
    db: &TrajectDb,
    sql: &str,
    role: Option<&str>,
    session_id: &str,
    active_database: Option<&str>,
    session_params: &HashMap<String, String>,
    tx_state: &mut PgTxState,
    msg_deadline: Instant,
    shutdown: &Arc<AtomicBool>,
) -> std::result::Result<PgCopyOutcome, (String, String)> {
    let fail_tx = |tx: &mut PgTxState| {
        if *tx == PgTxState::InTx {
            *tx = PgTxState::Failed;
        }
    };
    if *tx_state == PgTxState::Failed {
        return Err((
            "25P02".into(),
            "current transaction is aborted, commands ignored until end of transaction block"
                .into(),
        ));
    }
    if db.is_multi_raft_replica_guard() {
        fail_tx(tx_state);
        return Err((
            "25006".into(),
            "multi-raft replica rejects direct external writes; route writes through the coordinator / Raft leader".into(),
        ));
    }
    let default_read_only = db.is_read_only()
        || session_params
            .get("default_transaction_read_only")
            .is_some_and(|v| pg_read_only(v));
    let engine_in_tx = db.in_transaction_in(session_id);
    let tx_is_read_only = db.is_tx_read_only_in(session_id);
    let read_only_request =
        default_read_only && (*tx_state == PgTxState::Idle || !engine_in_tx);
    if db.is_read_only() || tx_is_read_only || read_only_request {
        fail_tx(tx_state);
        return Err((
            "25006".into(),
            "cannot execute COPY FROM STDIN in a read-only transaction".into(),
        ));
    }
    let spec = match parse_pg_copy_from_stdin(sql) {
        Ok(s) => s,
        Err(e) => {
            fail_tx(tx_state);
            return Err(e);
        }
    };

    // Strip leading `public.` schema qualifier if present.
    let (explicit_db, bare_table) = match spec.table.split_once('.') {
        Some((s, t)) if s.eq_ignore_ascii_case("public") => (None, t.to_string()),
        Some((s, t)) => (Some(s.to_string()), t.to_string()),
        None => (None, spec.table.clone()),
    };
    let eff_db = explicit_db
        .as_deref()
        .or(active_database)
        .unwrap_or("default");

    // Resolve effective caller role & enforce per-table write grants (`allows_write`, including
    // `write_exceptions`) BEFORE entering CopyIn mode.
    let caller_role = if let Some(rname) = role {
        let Some(eff_role) = db
            .inner
            .read()
            .ok()
            .and_then(|g| g.get_role_effective(rname).ok().flatten())
        else {
            fail_tx(tx_state);
            return Err((
                "42501".into(),
                format!("permission denied: unknown role '{rname}'"),
            ));
        };
        let bare_low = bare_table.to_ascii_lowercase();
        let qual_low = format!("{}.{bare_low}", eff_db.to_ascii_lowercase());
        let allowed_write = eff_role.is_superuser
            || (eff_role.allows_write(&bare_low) && eff_role.allows_write(&qual_low));
        if !allowed_write {
            fail_tx(tx_state);
            return Err((
                "42501".into(),
                format!("permission denied for COPY into table \"{}\"", spec.table),
            ));
        }
        Some(eff_role)
    } else {
        None
    };

    // Resolve target table schema in the exact same precedence as SQL `INSERT`:
    // 1. Custom MergeTree tables in `eff_db` (honoring explicit database qualifiers),
    // 2. Built-in `spans` in `default`,
    // 3. Legacy relational `UserTable` (only in `default`, never shadowing an explicit non-default DB).
    let is_default_db = eff_db.eq_ignore_ascii_case("default");
    let target = if let Some(ct_schema) = db.custom_tables().list_tables().ok().and_then(|tables| {
        tables.into_iter().find(|t| {
            t.name.eq_ignore_ascii_case(&bare_table)
                && (t.database.eq_ignore_ascii_case(eff_db)
                    || (is_default_db && t.database.is_empty()))
        })
    }) {
        if let Some(ref eff_role) = caller_role {
            let is_admin = eff_role.is_superuser || eff_role.can_admin;
            if !is_admin && !eff_role.allows_write(&ct_schema.name.to_ascii_lowercase()) {
                fail_tx(tx_state);
                return Err((
                    "42501".into(),
                    format!("permission denied for COPY into table \"{}\"", ct_schema.name),
                ));
            }
            if !is_admin && (ct_schema.owner_role.is_some() || ct_schema.tenant_scope.is_some()) {
                let access = PgCatalogAccess::resolve(db, Some(eff_role.role_name.as_str()));
                let caller_tenant = access.pick_tenant(ct_schema.tenant_scope.as_deref());
                if let Err(e) = ct_schema.check_owner_access(
                    Some(eff_role.role_name.as_str()),
                    is_admin,
                    caller_tenant,
                ) {
                    fail_tx(tx_state);
                    return Err(("42501".into(), e.to_string()));
                }
            }
        }
        let selected = if let Some(ref wanted) = spec.columns {
            let mut out = Vec::with_capacity(wanted.len());
            for w in wanted {
                let Some(col) = ct_schema
                    .columns
                    .iter()
                    .find(|c| c.name.eq_ignore_ascii_case(w))
                else {
                    fail_tx(tx_state);
                    return Err((
                        "42703".into(),
                        format!("column \"{w}\" of relation \"{}\" does not exist", ct_schema.name),
                    ));
                };
                out.push((col.name.clone(), col.col_type.clone()));
            }
            out
        } else {
            ct_schema
                .columns
                .iter()
                .map(|c| (c.name.clone(), c.col_type.clone()))
                .collect()
        };
        PgCopyTarget::CustomTable {
            database: ct_schema.database.clone(),
            table_name: ct_schema.name.clone(),
            cols: selected,
        }
    } else if bare_table.eq_ignore_ascii_case("spans") && is_default_db {
        let cols = spec.columns.clone().unwrap_or_else(|| {
            vec![
                "trace_id".into(),
                "span_id".into(),
                "name".into(),
                "kind".into(),
            ]
        });
        PgCopyTarget::Spans { cols }
    } else if is_default_db
        && let Some(user_cols) = db
            .list_user_table_schemas()
            .into_iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(&bare_table))
    {
        let (actual_name, all_cols) = user_cols;
        if let Some(ref eff_role) = caller_role
            && !eff_role.is_superuser
            && !eff_role.allows_write(&actual_name.to_ascii_lowercase())
        {
            fail_tx(tx_state);
            return Err((
                "42501".into(),
                format!("permission denied for COPY into table \"{}\"", actual_name),
            ));
        }
        let selected = if let Some(ref wanted) = spec.columns {
            let mut out = Vec::with_capacity(wanted.len());
            for w in wanted {
                let Some((cn, ct)) = all_cols
                    .iter()
                    .find(|(cn, _)| cn.eq_ignore_ascii_case(w))
                else {
                    fail_tx(tx_state);
                    return Err((
                        "42703".into(),
                        format!("column \"{w}\" of relation \"{actual_name}\" does not exist"),
                    ));
                };
                out.push((cn.clone(), ct.clone()));
            }
            out
        } else {
            all_cols
        };
        PgCopyTarget::UserTable {
            table_name: actual_name,
            cols: selected,
        }
    } else {
        fail_tx(tx_state);
        return Err((
            "42P01".into(),
            format!("relation \"{}\" does not exist", spec.table),
        ));
    };

    // Match PGwire transaction rules (`docs/interfaces/pgwire-and-flight-sql.md`): `COPY` is
    // refused inside an active transaction block with SQLSTATE `0A000`.
    if *tx_state == PgTxState::InTx || engine_in_tx {
        fail_tx(tx_state);
        return Err((
            "0A000".into(),
            "COPY FROM STDIN is not supported inside an explicit transaction block; commit or roll back first".into(),
        ));
    }

    let num_cols = match &target {
        PgCopyTarget::UserTable { cols, .. } => cols.len(),
        PgCopyTarget::CustomTable { cols, .. } => cols.len(),
        PgCopyTarget::Spans { cols } => cols.len(),
    };
    if num_cols > i16::MAX as usize {
        fail_tx(tx_state);
        return Err(("54011".into(), "COPY column count exceeds protocol limit".into()));
    }

    // Send CopyInResponse ('G'): u8 format=0 (text), i16 num_cols, [i16; num_cols] = 0
    let mut copy_resp = Vec::with_capacity(3 + num_cols * 2);
    copy_resp.push(0u8);
    copy_resp.extend_from_slice(&(num_cols as i16).to_be_bytes());
    for _ in 0..num_cols {
        copy_resp.extend_from_slice(&0i16.to_be_bytes());
    }
    write_msg(stream, b'G', &copy_resp)
        .and_then(|_| stream.flush())
        .map_err(|e| ("08006".into(), format!("failed to send CopyInResponse: {e}")))?;

    // Consume CopyData ('d') until CopyDone ('c') or CopyFail ('f').
    let mut payload = Vec::<u8>::new();
    let mut size_exceeded = false;
    loop {
        let mut tag = [0u8; 1];
        if read_exact_deadline(stream, &mut tag, msg_deadline, shutdown).is_err() {
            return Ok(PgCopyOutcome::Terminate);
        }
        let mut len_buf = [0u8; 4];
        if read_exact_deadline(stream, &mut len_buf, msg_deadline, shutdown).is_err() {
            return Ok(PgCopyOutcome::Terminate);
        }
        let msg_len = u32::from_be_bytes(len_buf) as usize;
        if !(4..=16 * 1024 * 1024).contains(&msg_len) {
            fail_tx(tx_state);
            return Err(("08P01".into(), "invalid COPY message length".into()));
        }
        let body_deadline = (Instant::now() + Duration::from_secs(60)).min(msg_deadline);
        let body = match read_exact_incremental_deadline(stream, msg_len - 4, body_deadline, shutdown) {
            Ok(b) => b,
            Err(_) => return Ok(PgCopyOutcome::Terminate),
        };
        match tag[0] {
            b'd' => {
                if !size_exceeded {
                    if payload.len().saturating_add(body.len()) > MAX_PG_COPY_STDIN_BYTES {
                        size_exceeded = true;
                        payload.clear();
                    } else {
                        payload.extend_from_slice(&body);
                    }
                }
            }
            b'c' => break,
            b'f' => {
                let reason = String::from_utf8_lossy(body.strip_suffix(&[0]).unwrap_or(&body))
                    .trim()
                    .to_string();
                fail_tx(tx_state);
                return Err((
                    "57014".into(),
                    if reason.is_empty() {
                        "COPY from stdin failed: client aborted".into()
                    } else {
                        format!("COPY from stdin failed: {reason}")
                    },
                ));
            }
            b'H' => {
                let _ = stream.flush();
            }
            b'S' => {
                // Match PostgreSQL CopyGetData: ignore Sync messages received during CopyIn
                // without emitting ReadyForQuery; the client's trailing Sync after CopyDone
                // triggers the single ReadyForQuery in the main loop.
            }
            b'X' => return Ok(PgCopyOutcome::Terminate),
            other => {
                fail_tx(tx_state);
                return Err((
                    "08P01".into(),
                    format!("unexpected message type 0x{other:02x} during COPY FROM STDIN"),
                ));
            }
        }
    }

    if size_exceeded {
        fail_tx(tx_state);
        return Err((
            "54000".into(),
            format!("COPY FROM STDIN payload exceeds maximum size ({MAX_PG_COPY_STDIN_BYTES} bytes)"),
        ));
    }

    let text = std::str::from_utf8(&payload).map_err(|_| {
        fail_tx(tx_state);
        ("22021".into(), "invalid UTF-8 byte sequence in COPY FROM STDIN".into())
    })?;

    // Parse raw records into `(value_str, is_null)` rows.
    let mut parsed_rows: Vec<Vec<Option<String>>> = Vec::new();
    if spec.is_csv {
        let mut csv_rows = match parse_pg_copy_csv_rows(text, spec.delimiter, spec.quote, spec.escape) {
            Ok(r) => r,
            Err(e) => {
                fail_tx(tx_state);
                return Err(e);
            }
        };
        if spec.header && !csv_rows.is_empty() {
            csv_rows.remove(0);
        }
        for (row_idx, raw_fields) in csv_rows.into_iter().enumerate() {
            if raw_fields.len() != num_cols {
                fail_tx(tx_state);
                return Err((
                    "22P04".into(),
                    format!(
                        "COPY line {}: expected {} columns, got {}",
                        row_idx + 1,
                        num_cols,
                        raw_fields.len()
                    ),
                ));
            }
            let row = raw_fields
                .into_iter()
                .map(|(val, quoted)| {
                    if !quoted && val == spec.null_str {
                        None
                    } else {
                        Some(val)
                    }
                })
                .collect();
            parsed_rows.push(row);
        }
    } else {
        parsed_rows = match parse_pg_copy_text_rows(
            text,
            spec.delimiter,
            &spec.null_str,
            spec.header,
            num_cols,
        ) {
            Ok(r) => r,
            Err(e) => {
                fail_tx(tx_state);
                return Err(e);
            }
        };
    }

    if parsed_rows.is_empty() {
        return Ok(PgCopyOutcome::Completed { inserted: 0 });
    }

    let inserted = match target {
        PgCopyTarget::UserTable { table_name, cols } => {
            let mut batch = Vec::with_capacity(parsed_rows.len());
            for row in parsed_rows {
                let mut m = BTreeMap::new();
                for ((cname, ctype), opt_val) in cols.iter().zip(row) {
                    let jv = match opt_val {
                        None => JsonValue::Null,
                        Some(s) => coerce_pg_copy_scalar_value(&s, ctype),
                    };
                    m.insert(cname.clone(), jv);
                }
                batch.push(m);
            }
            if let Err(e) =
                crate::query::executor::check_dml_table_and_rls_rows(db, role, &table_name, &batch)
            {
                fail_tx(tx_state);
                return Err((pg_sqlstate(&e, false).into(), e.to_string()));
            }
            let n = batch.len();
            if let Err(e) = db.insert_into_table_in(session_id, &table_name, batch) {
                fail_tx(tx_state);
                return Err((pg_sqlstate(&e, false).into(), e.to_string()));
            }
            n
        }
        PgCopyTarget::CustomTable {
            database,
            table_name,
            cols,
        } => {
            let mut batch = Vec::with_capacity(parsed_rows.len());
            for row in parsed_rows {
                let mut m = BTreeMap::new();
                for ((cname, ctype), opt_val) in cols.iter().zip(row) {
                    let jv = match opt_val {
                        None => JsonValue::Null,
                        Some(s) => coerce_pg_copy_scalar_value(&s, &ctype.to_ch_type_str()),
                    };
                    m.insert(cname.clone(), jv);
                }
                batch.push(m);
            }
            let n = batch.len();
            if let Err(e) = db.insert_custom_rows_as_role_in(&table_name, Some(&database), batch, role)
            {
                fail_tx(tx_state);
                return Err((pg_sqlstate(&e, false).into(), e.to_string()));
            }
            n
        }
        PgCopyTarget::Spans { cols } => {
            let mut spans = Vec::with_capacity(parsed_rows.len());
            for row in parsed_rows {
                let mut m = BTreeMap::new();
                for (cname, opt_val) in cols.iter().zip(row) {
                    let jv = match opt_val {
                        None => JsonValue::Null,
                        Some(s) => JsonValue::String(s),
                    };
                    m.insert(cname.clone(), jv);
                }
                match crate::model::span::Span::from_json(&JsonValue::Object(m)) {
                    Ok(sp) => spans.push(sp),
                    Err(e) => {
                        fail_tx(tx_state);
                        return Err((pg_sqlstate(&e, false).into(), e.to_string()));
                    }
                }
            }
            match db.ingest_spans_as_role(spans, role) {
                Ok(n) => n,
                Err(e) => {
                    fail_tx(tx_state);
                    return Err((pg_sqlstate(&e, false).into(), e.to_string()));
                }
            }
        }
    };

    Ok(PgCopyOutcome::Completed { inserted })
}

/// Detect mutating SQL statements (comment-stripped uppercase input), including `COPY`,
/// `WITH ... INSERT/UPDATE/DELETE/MERGE` (both top-level and writable CTEs), and
/// `EXPLAIN [ANALYZE | (...)] INSERT/UPDATE/DELETE/...`.
fn is_pg_write_statement(upper_no_comments: &str) -> bool {
    let s = upper_no_comments.trim_start();
    if s.is_empty() {
        return false;
    }
    // Unwrap `EXPLAIN [(options)] [ANALYZE] [VERBOSE] ... <stmt>`
    if let Some(mut rest) = pg_starts_with_kw(s, "EXPLAIN") {
        loop {
            rest = rest.trim_start();
            if rest.starts_with('(') {
                let mut depth = 0usize;
                let mut end = None;
                for (idx, b) in rest.bytes().enumerate() {
                    match b {
                        b'(' => depth += 1,
                        b')' => {
                            depth = depth.saturating_sub(1);
                            if depth == 0 {
                                end = Some(idx + 1);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                if let Some(e) = end {
                    rest = rest[e..].trim_start();
                    continue;
                }
                return true;
            }
            if let Some(after) = pg_starts_with_kw(rest, "ANALYZE")
                .or_else(|| pg_starts_with_kw(rest, "ANALYSE"))
                .or_else(|| pg_starts_with_kw(rest, "VERBOSE"))
                .or_else(|| pg_starts_with_kw(rest, "COSTS"))
                .or_else(|| pg_starts_with_kw(rest, "SETTINGS"))
                .or_else(|| pg_starts_with_kw(rest, "GENERIC_PLAN"))
                .or_else(|| pg_starts_with_kw(rest, "BUFFERS"))
                .or_else(|| pg_starts_with_kw(rest, "WAL"))
                .or_else(|| pg_starts_with_kw(rest, "TIMING"))
                .or_else(|| pg_starts_with_kw(rest, "SUMMARY"))
            {
                rest = after;
                continue;
            }
            if let Some(after_fmt) = pg_starts_with_kw(rest, "FORMAT") {
                // Skip the format name token (e.g. JSON / TEXT / YAML / XML)
                let after_tok = after_fmt
                    .split_once(char::is_whitespace)
                    .map(|(_, tail)| tail.trim_start())
                    .unwrap_or("");
                rest = after_tok;
                continue;
            }
            break;
        }
        return is_pg_write_statement(rest);
    }

    // TrajectDB's `CLUSTER FAILURES|SPANS|TRACES|USERS|SESSIONS|CONVERSATIONS` is a read-only
    // analytics query (distinct from PostgreSQL's `CLUSTER <table> USING <index>` DDL).
    if let Some(rest) = pg_starts_with_kw(s, "CLUSTER")
        && ["FAILURES", "SPANS", "TRACES", "USERS", "SESSIONS", "CONVERSATIONS"]
            .iter()
            .any(|kw| pg_starts_with_kw(rest, kw).is_some())
    {
        return false;
    }

    // Check direct leading keyword
    let first_end = s
        .bytes()
        .position(|b| !(b.is_ascii_alphanumeric() || b == b'_'))
        .unwrap_or(s.len());
    let first_tok = &s[..first_end];
    if is_pg_write_verb(first_tok) {
        return true;
    }

    // Handle `WITH [RECURSIVE] cte AS (...) INSERT/UPDATE/DELETE/...` and writable CTEs
    // (`WITH cte AS (DELETE FROM ... RETURNING *) SELECT ...`) by scanning outside strings!
    if first_tok == "WITH" {
        let bytes = s.as_bytes();
        let len = bytes.len();
        let mut i = first_end;
        let mut paren_depth = 0usize;
        let mut saw_cte_body = false;
        let mut just_opened_paren = false;
        while i < len {
            let b = bytes[i];
            if b.is_ascii_whitespace() {
                i += 1;
                continue;
            }
            // Skip quoted strings / identifiers / dollar-quoted strings
            if matches!(b, b'E' | b'e')
                && bytes.get(i + 1) == Some(&b'\'')
                && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
            {
                i += 2;
                while i < len {
                    if bytes[i] == b'\\' {
                        i += 1;
                        if i < len {
                            i += s[i..].chars().next().unwrap().len_utf8();
                        }
                    } else if bytes[i] == b'\'' {
                        if bytes.get(i + 1) == Some(&b'\'') {
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        i += s[i..].chars().next().unwrap().len_utf8();
                    }
                }
                just_opened_paren = false;
                continue;
            }
            if matches!(b, b'\'' | b'"' | b'`') {
                let q = b;
                i += 1;
                while i < len {
                    if bytes[i] == q {
                        if bytes.get(i + 1) == Some(&q) {
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        i += s[i..].chars().next().unwrap().len_utf8();
                    }
                }
                just_opened_paren = false;
                continue;
            }
            if let Some(tag) = match_dollar_quote_tag(bytes, i) {
                i += tag.len();
                let mut closed = false;
                while i + tag.len() <= len {
                    if &bytes[i..i + tag.len()] == tag {
                        i += tag.len();
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    i = len;
                }
                just_opened_paren = false;
                continue;
            }
            if b == b'(' {
                paren_depth += 1;
                just_opened_paren = true;
                i += 1;
                continue;
            }
            if b == b')' {
                paren_depth = paren_depth.saturating_sub(1);
                if paren_depth == 0 {
                    saw_cte_body = true;
                }
                just_opened_paren = false;
                i += 1;
                continue;
            }
            if b.is_ascii_alphabetic() || b == b'_' {
                let start = i;
                while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = &s[start..i];
                if (just_opened_paren || (paren_depth == 0 && saw_cte_body))
                    && is_pg_write_verb(word)
                {
                    return true;
                }
                just_opened_paren = false;
                continue;
            }
            just_opened_paren = false;
            i += s[i..].chars().next().unwrap().len_utf8();
        }
    }

    false
}

#[cfg(test)]
#[test]
fn copy_from_stdin_detection_distinguishes_server_paths() {
    for sql in [
        "COPY copy_repro FROM STDIN",
        "copy copy_repro from stdin WITH (FORMAT csv)",
        "/* load */ COPY copy_repro FROM STDIN",
    ] {
        let normalized = normalize_pg_whitespace(&strip_pg_sql_comments(sql)).to_ascii_uppercase();
        assert!(is_pg_copy_from_stdin(&normalized), "{sql}");
    }
    for sql in [
        "COPY copy_repro FROM '/var/lib/trajectdb/load.tsv'",
        "COPY copy_repro TO STDIN",
        "COPY copy_repro FROM 'STDIN'",
    ] {
        let normalized = normalize_pg_whitespace(&strip_pg_sql_comments(sql)).to_ascii_uppercase();
        assert!(!is_pg_copy_from_stdin(&normalized), "{sql}");
    }
}

/// PostgreSQL errors for both the storage and coordinator listeners. Only use
/// engine-defined prefixes or exact diagnostics where the variant is ambiguous.
/// In particular, an identifier may contain any of the words in a diagnostic.
pub fn pg_sqlstate(error: &DbError, cancelled: bool) -> &'static str {
    match error {
        DbError::QueryParse(_) => "42601",
        // The coordinator maps a shard 404 to NotFound and keeps the shard body as the
        // message. A more specific code decoded from that body wins over the variant.
        DbError::NotFound(msg) => match pg_shard_sqlstate(msg) {
            Some(state) if state != "42000" => state,
            _ => pg_missing_object_state(msg),
        },
        DbError::PermissionDenied(msg) => pg_permission_state(msg),
        DbError::Timeout(_)
            if crate::cluster::multi_raft::ShardLeaderRouter::is_propose_outcome_unknown(error) =>
        {
            "40003"
        }
        DbError::Timeout(_) | DbError::QueryCancelled(_) => "57014",
        DbError::Conflict(_) => "40001",
        DbError::ResourceExhausted(_) => "53200",
        // admin_shutdown: statement cancelled during graceful server stop (non-ambiguous).
        DbError::Unavailable { reason: "server_shutdown", .. } => "57P01",
        // statement_completion_unknown: the write may or may not have been applied.
        DbError::Unavailable { ambiguous: true, .. } => "40003",
        // cannot_connect_now: this node cannot serve the statement until it recovers.
        DbError::Unavailable { .. } => "57P03",
        DbError::StorageFull(_) => "53100",
        DbError::Io(e) if crate::error::is_storage_full_io(e) => "53100",
        // A local read or write that did not complete, or an object store or peer that kept
        // failing: PostgreSQL's io_error. A code decoded from a relayed shard body wins.
        DbError::Io(_) | DbError::Storage(_) => "58030",
        DbError::Http(msg) => match pg_shard_sqlstate(msg) {
            Some(state) if state != "42000" => state,
            _ => "58030",
        },
        // Stored data that failed an integrity check: PostgreSQL's data_corrupted.
        DbError::Corruption(_) => "XX001",
        DbError::QueryExec(_) if cancelled => "57014",
        DbError::InvalidArgument(msg) | DbError::QueryExec(msg) => {
            pg_shard_sqlstate(msg).unwrap_or_else(|| pg_statement_state(msg))
        }
        _ => "42000",
    }
}

fn pg_missing_object_state(msg: &str) -> &'static str {
    if msg.starts_with("database '") || msg.starts_with("Database '") {
        "3D000"
    } else {
        "42P01"
    }
}

fn pg_permission_state(msg: &str) -> &'static str {
    match msg {
        "cannot execute write statement in a read-only transaction"
        | "read-only replica: writes are not permitted"
        | "read-only request: write and DDL statements are not permitted" => "25006",
        // A server configuration state, not a privilege of the caller: the database key ring
        // has no master key to seal write-ahead log records with.
        crate::storage::wal::VAULT_ONLY_WAL_REFUSAL => "55000",
        _ => "42501",
    }
}

fn pg_statement_state(msg: &str) -> &'static str {
    if msg.starts_with("SQLSTATE 0A000: ") {
        "0A000"
    } else if msg.starts_with(crate::cluster::multi_raft::PROPOSE_OUTCOME_UNKNOWN_PREFIX) {
        // A Multi-Raft statement whose earlier attempt may have committed.
        "40003"
    } else if msg.starts_with("internal error XX000: ") {
        "XX000"
    } else if msg.starts_with("permission denied: ") {
        // Some statement checks still return InvalidArgument for a denied query.
        "42501"
    } else if msg.strip_prefix("Invalid argument: ").unwrap_or(msg)
        == "cannot parse number in comparison (SQLSTATE 22P02)"
    {
        "22P02"
    } else if is_container_text_refusal(msg.strip_prefix("Invalid argument: ").unwrap_or(msg)) {
        // A value of the wrong type for an `Array`, `Tuple` or `Map` column: PostgreSQL reports
        // an expression of the wrong type for a column as datatype_mismatch.
        "42804"
    } else if is_temporal_range_refusal(msg.strip_prefix("Invalid argument: ").unwrap_or(msg)) {
        // Out-of-range date, timestamp, or timezone field (`datetime_field_overflow`).
        "22008"
    } else if is_temporal_syntax_refusal(msg.strip_prefix("Invalid argument: ").unwrap_or(msg)) {
        // Malformed date, timestamp, or interval string literal/parameter (`invalid_datetime_format`).
        "22007"
    } else if msg.starts_with("unknown table ")
        || (msg.starts_with("table '")
            && (msg.ends_with("' not found") || msg.ends_with("' does not exist")))
    {
        "42P01"
    } else {
        "42000"
    }
}

/// The refusal of a string value that an `Array`, `Tuple` or `Map` column cannot store:
/// `column '<name>' of type <type> cannot store this string value: expected <shape>`. It is the
/// same text whether a direct statement, a leader check before proposing, or a replica applying
/// an entry its leader marked for strict value checks refuses the value.
fn is_container_text_refusal(msg: &str) -> bool {
    msg.starts_with("column '")
        && msg
            .split_once(" cannot store this string value: expected ")
            .is_some_and(|(head, _)| head.contains("' of type "))
}

fn is_temporal_range_refusal(msg: &str) -> bool {
    msg.contains("date/time field value out of range")
}

fn is_temporal_syntax_refusal(msg: &str) -> bool {
    msg.contains("invalid input syntax for type date")
        || msg.contains("invalid input syntax for type timestamp")
        || msg.contains("invalid input syntax for type interval")
}

// The coordinator returns shard errors in three shapes:
// - scatter-gather: InvalidArgument("shard query HTTP 400: {\"error\":...}");
// - one routed write: the shard response body unchanged, `{"error":...}`;
// - broadcast DDL and fanned-out writes: a multi-shard body whose `failed_shards`
//   entries carry "HTTP 400: {\"error\":...}" per shard.
// Decode only these shapes and the leading DbError tag of the shard's own message. A
// coordinator's Multi-Raft write failure wraps that tagged message as
// `Multi-Raft quorum write failed for shard <id>: <message>`, in a JSON body or as plain text.
pub(crate) fn pg_shard_sqlstate(msg: &str) -> Option<&'static str> {
    pg_shard_sqlstate_at(msg, 0)
}

/// The tagged message inside a coordinator's Multi-Raft write failure, if `msg` is one.
fn strip_multiraft_write_failure(msg: &str) -> Option<&str> {
    let (sid, inner) = msg
        .strip_prefix("Multi-Raft quorum write failed for shard ")?
        .split_once(": ")?;
    (!sid.is_empty() && sid.bytes().all(|b| b.is_ascii_digit())).then_some(inner)
}

// A shard can itself be a coordinator, so bodies may nest. Bound the nesting.
const PG_SHARD_ERROR_MAX_DEPTH: usize = 4;

fn pg_shard_sqlstate_at(msg: &str, depth: usize) -> Option<&'static str> {
    if depth > PG_SHARD_ERROR_MAX_DEPTH {
        return None;
    }
    if let Some(rest) = msg.strip_prefix("shard query HTTP ") {
        let (status, json) = rest.split_once(": ")?;
        return pg_shard_body_sqlstate(Some(status), json, depth);
    }
    if msg.starts_with('{') {
        return pg_shard_body_sqlstate(None, msg, depth);
    }
    // The plain-text 503 body of a Multi-Raft write failure other than `Unavailable`.
    if let Some(inner) = strip_multiraft_write_failure(msg) {
        return Some(pg_relayed_error_state(None, inner, false));
    }
    None
}

fn pg_shard_body_sqlstate(status: Option<&str>, json: &str, depth: usize) -> Option<&'static str> {
    let body = crate::codec::json::parse(json.trim()).ok()?;
    if let Some(failed) = body.get("failed_shards").and_then(|v| v.as_array()) {
        // Failed shards are listed in shard order. The first entry that carries a
        // shard response sets the code; transport errors without one are skipped.
        return failed.iter().find_map(|entry| {
            let (status, inner) = entry
                .get("error")?
                .as_str()?
                .strip_prefix("HTTP ")?
                .split_once(": ")?;
            pg_shard_body_sqlstate(Some(status), inner, depth + 1).or_else(|| {
                strip_multiraft_write_failure(inner)
                    .map(|error| pg_relayed_error_state(Some(status), error, false))
            })
        });
    }
    let error = body.get("error")?.as_str()?;
    if error.starts_with("shard query HTTP ") {
        return pg_shard_sqlstate_at(error, depth + 1);
    }
    // An `Unavailable` body (a shard's own, or a coordinator's Multi-Raft write failure) that
    // reports a write which may have been applied: statement_completion_unknown, as locally.
    if body.get("ambiguous").and_then(|v| v.as_bool()) == Some(true) {
        return Some("40003");
    }
    let error = strip_multiraft_write_failure(error).unwrap_or(error);
    Some(pg_relayed_error_state(status, error, body.get("retry_after_ms").is_some()))
}

/// The code for the message of a relayed shard error, from its leading `DbError` tag and the
/// shard's HTTP status. `retry_hint` is set when the reply carried `retry_after_ms`.
fn pg_relayed_error_state(status: Option<&str>, error: &str, retry_hint: bool) -> &'static str {
    if error.starts_with("Query parse error: ") {
        "42601"
    } else if let Some(detail) = error.strip_prefix("Not found: ") {
        pg_missing_object_state(detail)
    } else if let Some(detail) = error.strip_prefix("Permission denied: ") {
        pg_permission_state(detail)
    } else if status == Some("504") || error.starts_with("Timeout exceeded: ") {
        "57014"
    } else if status == Some("429") || error.starts_with("Resource exhausted: ") {
        "53200"
    } else if status == Some("507") || error.starts_with("Storage full: ") {
        "53100"
    } else if error.starts_with("Unavailable: ") || retry_hint {
        // A node that cannot serve the statement now. Keyed on the body, not on a bare 503.
        "57P03"
    } else if error.starts_with("Data corruption: ") {
        "XX001"
    } else if error.starts_with("I/O error: ")
        || error.starts_with("HTTP error: ")
        || error.starts_with("Storage error: ")
    {
        "58030"
    } else {
        pg_statement_state(
            error
                .strip_prefix("Invalid argument: ")
                .or_else(|| error.strip_prefix("Query execution error: "))
                .unwrap_or(error),
        )
    }
}

// The query engine uses UTC for calendar operations. Only acknowledge
// equivalent settings. Unrelated GUCs follow their existing session paths.
fn pg_set_timezone(upper: &str) -> Option<std::result::Result<&'static str, &'static str>> {
    let rest = upper.strip_prefix("SET ")?;
    let rest = rest
        .strip_prefix("SESSION ")
        .or_else(|| rest.strip_prefix("LOCAL "))
        .unwrap_or(rest);
    let value = if let Some(value) = rest.strip_prefix("TIME ZONE ") {
        value
    } else {
        let (key, value) = rest.split_once('=').or_else(|| rest.split_once(" TO "))?;
        if key.trim().trim_matches('"') != "TIMEZONE" {
            return None;
        }
        value
    };
    Some(match value.trim().trim_matches(['\'', '"']) {
        "UTC" | "ETC/UTC" | "GMT" | "ETC/GMT" | "DEFAULT" | "LOCAL" | "0" | "+00:00" => Ok("UTC"),
        _ => Err("invalid value for parameter TimeZone: TrajectDB supports UTC only"),
    })
}

/// The coordinator's Simple Query listener accepts driver SET commands too.
pub fn pg_timezone_error(sql: &str) -> Option<&'static str> {
    let stripped = strip_pg_sql_comments(sql);
    let normalized = normalize_pg_whitespace(stripped.trim().trim_end_matches(';'));
    pg_set_timezone(&normalized.to_ascii_uppercase())?.err()
}

fn strip_pg_single_quote_pair(value: &str) -> &str {
    let s = value.trim();
    if s.len() >= 2
        && ((s.starts_with('\'') && s.ends_with('\''))
            || (s.starts_with('"') && s.ends_with('"')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn is_pg_client_encoding_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("client_encoding") || key.eq_ignore_ascii_case("client-encoding")
}

/// Validates a PGwire `client_encoding` value.
/// TrajectDB exchanges UTF-8 exclusively on the wire; `SQL_ASCII` (sent by `psql` in C/POSIX
/// locales) is accepted as UTF-8-compatible and canonicalized to `UTF8`. Any other encoding is
/// rejected rather than echoed back while continuing to send and parse UTF-8 bytes.
pub fn pg_validate_client_encoding(value: &str) -> std::result::Result<&'static str, &'static str> {
    let trimmed = strip_pg_single_quote_pair(value);
    if trimmed.eq_ignore_ascii_case("UTF8")
        || trimmed.eq_ignore_ascii_case("UTF-8")
        || trimmed.eq_ignore_ascii_case("UTF_8")
        || trimmed.eq_ignore_ascii_case("UNICODE")
        || trimmed.eq_ignore_ascii_case("SQL_ASCII")
        || trimmed.eq_ignore_ascii_case("SQLASCII")
        || trimmed.eq_ignore_ascii_case("DEFAULT")
    {
        Ok("UTF8")
    } else {
        Err("invalid value for parameter \"client_encoding\": TrajectDB supports UTF8 only")
    }
}

/// Validates every `client_encoding` startup parameter (including `-c client_encoding=...`
/// and `-c client-encoding=...` inside `options`). Accepts only UTF-8 / `SQL_ASCII` spellings;
/// rejects any other encoding with an error message for SQLSTATE `22023`.
pub fn validate_pg_startup_client_encoding(
    startup_gucs: &[(String, String)],
) -> std::result::Result<(), &'static str> {
    for (k, v) in startup_gucs {
        if is_pg_client_encoding_key(k) {
            pg_validate_client_encoding(v)?;
        } else if k.eq_ignore_ascii_case("options") {
            for (ok, ov) in parse_pg_startup_options(v) {
                if is_pg_client_encoding_key(&ok) {
                    pg_validate_client_encoding(&ov)?;
                }
            }
        }
    }
    Ok(())
}

/// Rejects `role` and `session_authorization` startup parameters (including `-c role=...` and
/// `-c session_authorization=...` inside `options`) on the coordinator PGwire listener, which
/// binds each session strictly to the authenticated login credential.
pub fn validate_pg_startup_no_role_change(
    startup_gucs: &[(String, String)],
) -> std::result::Result<(), &'static str> {
    let is_role_param = |k: &str| {
        k.eq_ignore_ascii_case("role")
            || k.eq_ignore_ascii_case("session_authorization")
            || k.eq_ignore_ascii_case("session-authorization")
    };
    const MSG: &str = "session role or authorization changes are unsupported on the coordinator; connect with a credential bound to the target role";
    for (k, v) in startup_gucs {
        if is_role_param(k) {
            return Err(MSG);
        } else if k.eq_ignore_ascii_case("options") {
            for (ok, _) in parse_pg_startup_options(v) {
                if is_role_param(&ok) {
                    return Err(MSG);
                }
            }
        }
    }
    Ok(())
}

fn pg_set_client_encoding(upper: &str) -> Option<std::result::Result<&'static str, &'static str>> {
    let rest = upper.strip_prefix("SET ")?;
    let rest = rest
        .strip_prefix("SESSION ")
        .or_else(|| rest.strip_prefix("LOCAL "))
        .unwrap_or(rest);
    if let Some(after_names) = rest
        .strip_prefix("NAMES")
        .filter(|after| after.is_empty() || after.starts_with([' ', '\'', '"']))
    {
        let trimmed = after_names.trim();
        if trimmed.is_empty() {
            // Bare `SET NAMES` is equivalent to `SET NAMES DEFAULT` in PostgreSQL.
            return Some(Ok("UTF8"));
        }
        return Some(pg_validate_client_encoding(trimmed));
    }
    let (word, after_word) = rest.split_at(rest.find([' ', '=', '\'']).unwrap_or(rest.len()));
    if word.trim_matches('"') != "CLIENT_ENCODING" {
        return None;
    }
    let after_word = after_word.trim_start();
    let value = if let Some(val) = after_word.strip_prefix('=') {
        val
    } else if let Some(val) = pg_starts_with_kw(after_word, "TO") {
        val
    } else {
        return Some(Err(
            "invalid value for parameter \"client_encoding\": TrajectDB supports UTF8 only",
        ));
    };
    Some(pg_validate_client_encoding(value))
}
fn starts_with_pg_session_keyword(upper: &str) -> bool {
    for kw in ["SET", "RESET"] {
        if let Some(rest) = upper.strip_prefix(kw) {
            match rest.chars().next() {
                None => return true,
                Some(ch) if !(ch.is_ascii_alphanumeric() || ch == '_') => return true,
                _ => {}
            }
        }
    }
    false
}

/// Classification of a coordinator PGwire Simple Query against locally handled client setup
/// settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoordinatorDriverSettingOutcome {
    /// Harmless client setup setting acknowledged locally with a `SET` tag.
    Acknowledge,
    /// Unsupported or invalid session setting refused with `(sqlstate, message)`.
    /// When `lock_session` is `true`, the statement requested a role or session-authorization
    /// change (or could not be cleanly separated from one), so the coordinator session locks
    /// against executing further statements until the client reconnects.
    Refuse {
        code: &'static str,
        message: &'static str,
        lock_session: bool,
    },
}

fn sql_mentions_role_or_auth_keyword(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &sql[start..i];
            if word.eq_ignore_ascii_case("ROLE")
                || word.eq_ignore_ascii_case("AUTHORIZATION")
                || word.eq_ignore_ascii_case("SESSION_AUTHORIZATION")
            {
                return true;
            }
        } else {
            i += 1;
        }
    }
    false
}

/// Returns `true` when normalized uppercase statement `upper` is a `SET`/`RESET` targeting `ROLE`
/// or `SESSION AUTHORIZATION` (including `EXPLAIN`-wrapped, scoped, parameter-assignment, or
/// non-ASCII-separated forms).
fn is_pg_role_or_auth_statement(upper: &str) -> bool {
    let upper = pg_explain_target(upper).unwrap_or(upper);
    if let Some(rest) = pg_starts_with_kw(upper, "RESET") {
        let name = rest.trim().trim_matches('"');
        return matches!(
            name,
            "ROLE" | "SESSION AUTHORIZATION" | "SESSION_AUTHORIZATION"
        ) || name.starts_with("ROLE ")
            || name.starts_with("SESSION AUTHORIZATION ")
            || name.starts_with("SESSION_AUTHORIZATION ");
    }
    if let Some(rest) = upper.strip_prefix("RESET") {
        let trimmed = rest.trim_start_matches(|c: char| {
            !c.is_ascii_alphanumeric() && c != '_' && c != '"'
        });
        let trimmed = trimmed.trim_matches('"');
        if trimmed == "ROLE"
            || trimmed.starts_with("ROLE ")
            || trimmed.starts_with("SESSION AUTHORIZATION")
            || trimmed.starts_with("SESSION_AUTHORIZATION")
        {
            return true;
        }
    }
    let body = if let Some(rest) = pg_starts_with_kw(upper, "SET") {
        rest
    } else if let Some(rest) = upper.strip_prefix("SET") {
        match rest.chars().next() {
            Some(ch) if !(ch.is_ascii_alphanumeric() || ch == '_') => {
                rest.trim_start_matches(|c: char| {
                    !c.is_ascii_alphanumeric() && c != '_' && c != '"' && c != '\''
                })
            }
            _ => return false,
        }
    } else {
        return false;
    };
    let mut body = body.trim_start();
    loop {
        if body
            .strip_prefix("SESSION AUTHORIZATION")
            .is_some_and(|after| after.is_empty() || after.starts_with([' ', '\'', '"']))
        {
            return true;
        }
        let Some(next) = body
            .strip_prefix("SESSION ")
            .or_else(|| body.strip_prefix("LOCAL "))
        else {
            break;
        };
        body = next.trim_start();
    }
    let role_keyword = body
        .strip_prefix("ROLE")
        .filter(|after| after.is_empty() || after.starts_with([' ', '\'', '"']));
    if role_keyword.is_some() {
        return true;
    }
    let (word, _) = body.split_at(body.find([' ', '=', '\'']).unwrap_or(body.len()));
    let name = word.trim_matches('"');
    name == "ROLE" || name == "SESSION_AUTHORIZATION"
}

/// Classifies a coordinator PGwire Simple Query against locally supported client setup settings.
///
/// Only client setup settings with no effect on execution receive
/// [`CoordinatorDriverSettingOutcome::Acknowledge`]. Any role or session-authorization change
/// returns [`CoordinatorDriverSettingOutcome::Refuse`] with `lock_session: true` so the
/// coordinator session refuses all subsequent statements until the client reconnects.
pub fn classify_coordinator_driver_setting(sql: &str) -> Option<CoordinatorDriverSettingOutcome> {
    const UNSUPPORTED_MSG: &str = "session setting is unsupported on the coordinator";
    const ROLE_UNSUPPORTED_MSG: &str =
        "session role or authorization change is unsupported on the coordinator; reconnect with a credential bound to the target role";

    // Avoid allocating a normalized copy for ordinary single-statement SELECT and DML.
    let trimmed_raw = sql.trim_start();
    let trimmed = trimmed_raw.trim_start_matches('\u{FEFF}').trim_start();
    let has_bom = trimmed_raw.starts_with('\u{FEFF}');
    let first = trimmed.as_bytes().first()?.to_ascii_uppercase();
    let has_semi = trimmed.contains(';');
    if !has_semi && !matches!(first, b'S' | b'R' | b'E' | b'/' | b'-' | b';') {
        return None;
    }
    if !has_semi
        && first == b'S'
        && !trimmed.get(..3).is_some_and(|s| s.eq_ignore_ascii_case("set"))
    {
        return None;
    }
    if !has_semi
        && first == b'E'
        && !trimmed
            .get(..7)
            .is_some_and(|s| s.eq_ignore_ascii_case("explain"))
    {
        return None;
    }
    let inspect_sql = if has_bom { trimmed } else { sql };
    // Never hand malformed lexical input to the coordinator's generic query
    // path. Its leading-comment stripper is intentionally lightweight and a
    // truncated nested comment could otherwise expose a hidden SET ROLE.
    if !pg_sql_lexically_complete(inspect_sql) {
        return Some(CoordinatorDriverSettingOutcome::Refuse {
            code: "42601",
            message: "unterminated SQL comment or quoted literal",
            lock_session: sql_mentions_role_or_auth_keyword(inspect_sql),
        });
    }
    let refuse = |lock_session: bool| {
        Some(CoordinatorDriverSettingOutcome::Refuse {
            code: "0A000",
            message: if lock_session {
                ROLE_UNSUPPORTED_MSG
            } else {
                UNSUPPORTED_MSG
            },
            lock_session,
        })
    };
    // The coordinator and shard lexer disagree about nested block comments.
    // Refuse the statement if stripping comments under either rule changes it,
    // so hidden session changes cannot be exposed on one side only.
    let cleaned = strip_pg_sql_comments(inspect_sql);
    if cleaned != strip_pg_sql_comments_without_nested_blocks(inspect_sql) {
        return refuse(sql_mentions_role_or_auth_keyword(inspect_sql));
    }
    // A statement made entirely of comments is not a driver setting. Refuse
    // it here so SET text hidden inside a balanced comment cannot fall through
    // to the coordinator's generic SQL path.
    if cleaned.trim().is_empty() {
        return if trimmed.starts_with("/*") || trimmed.starts_with("--") {
            refuse(sql_mentions_role_or_auth_keyword(inspect_sql))
        } else {
            None
        };
    }
    let stmts: Vec<String> = split_sql_statements(inspect_sql)
        .into_iter()
        .filter_map(|stmt| {
            let c = strip_pg_sql_comments(&stmt);
            let norm = normalize_pg_whitespace(c.trim());
            if norm.is_empty() { None } else { Some(norm) }
        })
        .collect();
    if stmts.is_empty() {
        return None;
    }
    let any_session_stmt = stmts.iter().any(|s| {
        let up = s.to_ascii_uppercase();
        let target = pg_explain_target(&up).unwrap_or(&up);
        starts_with_pg_session_keyword(target)
    });
    if !any_session_stmt {
        return None;
    }
    let any_role_stmt = stmts
        .iter()
        .any(|s| is_pg_role_or_auth_statement(&s.to_ascii_uppercase()));
    if stmts.len() != 1 {
        return refuse(any_role_stmt || sql_mentions_role_or_auth_keyword(inspect_sql));
    }
    let upper = stmts[0].to_ascii_uppercase();
    // Dollar-quoted payloads inside SET/RESET can contain semicolons and
    // arbitrary commands. Refuse them rather than acknowledging SET while
    // silently dropping a hidden command.
    if upper.contains('$') {
        return refuse(any_role_stmt || sql_mentions_role_or_auth_keyword(inspect_sql));
    }
    if pg_explain_target(&upper).is_some() {
        return refuse(any_role_stmt);
    }
    if any_role_stmt {
        return refuse(true);
    }
    if pg_starts_with_kw(&upper, "RESET").is_some() {
        return refuse(false);
    }
    let Some(rest) = pg_starts_with_kw(&upper, "SET") else {
        // Non-ASCII or punctuation separator right after SET (e.g. `SET\u{00a0}ROLE`).
        return refuse(sql_mentions_role_or_auth_keyword(inspect_sql));
    };
    if has_bom {
        return Some(CoordinatorDriverSettingOutcome::Refuse {
            code: "42601",
            message: "unexpected leading byte order mark in session setting",
            lock_session: false,
        });
    }
    if let Some(zone) = pg_set_timezone(&upper) {
        return Some(match zone {
            Ok(_) => CoordinatorDriverSettingOutcome::Acknowledge,
            Err(message) => CoordinatorDriverSettingOutcome::Refuse {
                code: "22023",
                message,
                lock_session: false,
            },
        });
    }
    if let Some(enc) = pg_set_client_encoding(&upper) {
        return Some(match enc {
            Ok(_) => CoordinatorDriverSettingOutcome::Acknowledge,
            Err(message) => CoordinatorDriverSettingOutcome::Refuse {
                code: "22023",
                message,
                lock_session: false,
            },
        });
    }
    let rest = rest
        .strip_prefix("SESSION ")
        .or_else(|| rest.strip_prefix("LOCAL "))
        .unwrap_or(rest);
    let Some((name, value)) = rest.split_once('=').or_else(|| rest.split_once(" TO ")) else {
        return refuse(false);
    };
    let value = value.trim();
    if value.is_empty() {
        return Some(CoordinatorDriverSettingOutcome::Refuse {
            code: "42601",
            message: "SET requires a value",
            lock_session: false,
        });
    }
    match name.trim().trim_matches('"') {
        "EXTRA_FLOAT_DIGITS" | "APPLICATION_NAME" | "DATESTYLE" | "INTERVALSTYLE"
        | "CLIENT_MIN_MESSAGES" => Some(CoordinatorDriverSettingOutcome::Acknowledge),
        "STANDARD_CONFORMING_STRINGS" => match value.trim_matches(['\'', '"']) {
            "ON" | "TRUE" | "1" | "DEFAULT" => Some(CoordinatorDriverSettingOutcome::Acknowledge),
            _ => Some(CoordinatorDriverSettingOutcome::Refuse {
                code: "22023",
                message: "the coordinator uses standard SQL strings",
                lock_session: false,
            }),
        },
        _ => refuse(false),
    }
}

/// The coordinator forwards SQL but does not implement session state changes.
/// Only client setup settings with no effect on execution receive a SET tag.
pub fn coordinator_driver_setting(
    sql: &str,
) -> Option<std::result::Result<(), (&'static str, &'static str)>> {
    classify_coordinator_driver_setting(sql).map(|outcome| match outcome {
        CoordinatorDriverSettingOutcome::Acknowledge => Ok(()),
        CoordinatorDriverSettingOutcome::Refuse { code, message, .. } => Err((code, message)),
    })
}

#[cfg(test)]
#[test]
fn tra339_coordinator_driver_settings_have_explicit_outcomes() {
    for sql in [
        "SeT extra_float_digits = 3",
        "SET application_name TO 'BI; dashboard'",
        "SET SESSION client_encoding = 'UTF8';",
        "SET LOCAL DateStyle TO ISO",
        "SET TIME ZONE 'UTC'",
        "SET NAMES 'UTF8'",
        "SET standard_conforming_strings = on",
    ] {
        assert_eq!(coordinator_driver_setting(sql), Some(Ok(())), "{sql}");
    }
    for sql in [
        "SET ROLE analyst",
        "SET LOCAL ROLE analyst",
        "SET SESSION AUTHORIZATION DEFAULT",
        "RESET ROLE",
        "SET GEO RESIDENCY POLICY 'acme' REGION 'eu-west-1'",
        "/* driver */ SET\t  statement_timeout = 1000",
        "SET TRANSACTION READ ONLY",
        "SET application_name = 'BI'; SET statement_timeout = 1000",
    ] {
        assert!(
            matches!(coordinator_driver_setting(sql), Some(Err(("0A000", _)))),
            "{sql}"
        );
    }
    for sql in [
        "/* /* */ SET ROLE analyst",
        "SET application_name = $$'$$; SET ROLE analyst",
        "/* /* */ SET GEO RESIDENCY POLICY x",
        "-- comment\n/* /* */ SET ROLE analyst -- */",
        "SET application_name = E'\\''; SET ROLE analyst; -- '",
        "SET application_name = $a$ $A$ $a$; SET ROLE analyst",
        "SET application_name = a$$; SET ROLE analyst; --$$",
        "-- c\n/* /* */ SET ROLE analyst -- */",
        "SET application_name = $a$ $A$ $a$; SET GEO RESIDENCY POLICY x",
        "SET application_name = a$$; DELETE FROM t; --$$",
    ] {
        assert!(matches!(coordinator_driver_setting(sql), Some(Err(_))), "{sql}");
    }
    for sql in [
        "/* /* */ SET\tGEO RESIDENCY POLICY t REGION r -- */ SELECT 1",
        "/* /* */ SET  ROLE x -- */ SELECT 1",
        "/* /* */ SET/**/ROLE x -- */ SELECT 1",
        "SET  ROLE x",
        "SET/**/ROLE x",
        "SET\u{00a0}ROLE x",
        "; SET ROLE analyst",
        "SELECT 1; SET ROLE analyst",
    ] {
        assert!(
            matches!(coordinator_driver_setting(sql), Some(Err(("0A000", _)))),
            "{sql}"
        );
    }
    assert!(matches!(
        coordinator_driver_setting("SET TimeZone = 'Asia/Kolkata'"),
        Some(Err(("22023", _)))
    ));
    assert_eq!(coordinator_driver_setting("SELECT 1"), None);
    assert_eq!(coordinator_driver_setting("/* setup */ SELECT 1"), None);
    assert_eq!(coordinator_driver_setting("/* report */ SELECT '$100'"), None);
    assert_eq!(
        coordinator_driver_setting("-- note\nSELECT 'SET ROLE'"),
        None
    );
}

#[cfg(test)]
#[test]
fn coordinator_role_change_classification_and_startup_validation() {
    for sql in [
        "SET ROLE acme_reader",
        "set  role acme_reader",
        "SET\tROLE acme_reader",
        "SET LOCAL ROLE acme_reader",
        "SET SESSION ROLE acme_reader",
        "SET SESSION AUTHORIZATION acme_reader",
        "SET LOCAL SESSION AUTHORIZATION acme_reader",
        "SET SESSION AUTHORIZATION DEFAULT",
        "SET role = 'acme_reader'",
        "SET role TO 'acme_reader'",
        "SET \"role\" = 'acme_reader'",
        "SET ROLE'acme_reader'",
        "SET ROLE\"acme_reader\"",
        "SET\u{00a0}ROLE acme_reader",
        "SET/**/ROLE acme_reader",
        "RESET ROLE",
        "RESET \"role\"",
        "RESET SESSION AUTHORIZATION",
        "RESET session_authorization",
        "EXPLAIN SET ROLE acme_reader",
        "EXPLAIN ANALYZE SET ROLE acme_reader",
        "EXPLAIN ESTIMATE RESET ROLE",
        "\u{FEFF}SET ROLE acme_reader",
        "/* note */ SET ROLE acme_reader",
        "SET ROLE acme_reader; DELETE FROM spans WHERE project_id = 'globex'",
        "SELECT 1; SET ROLE acme_reader",
        "; SET ROLE acme_reader",
        "SET application_name = $$'$$; SET ROLE acme_reader",
        "/* /* */ SET ROLE acme_reader -- */",
    ] {
        assert!(
            matches!(
                classify_coordinator_driver_setting(sql),
                Some(CoordinatorDriverSettingOutcome::Refuse {
                    code: "0A000",
                    lock_session: true,
                    ..
                })
            ),
            "{sql:?}: {:?}",
            classify_coordinator_driver_setting(sql)
        );
    }

    assert!(matches!(
        classify_coordinator_driver_setting("/* /* */ SET ROLE acme_reader"),
        Some(CoordinatorDriverSettingOutcome::Refuse {
            code: "42601",
            lock_session: true,
            ..
        })
    ));

    // Non-role unsupported settings are refused without locking the session.
    for (sql, expected_code) in [
        ("SET GEO RESIDENCY POLICY 'acme' REGION 'eu-west-1'", "0A000"),
        ("SET statement_timeout = 1000", "0A000"),
        ("SET TimeZone = 'Asia/Kolkata'", "22023"),
        ("SET client_encoding = 'LATIN1'", "22023"),
        ("RESET statement_timeout", "0A000"),
        ("\u{FEFF}SET application_name = 'bi'", "42601"),
    ] {
        assert!(
            matches!(
                classify_coordinator_driver_setting(sql),
                Some(CoordinatorDriverSettingOutcome::Refuse {
                    code,
                    lock_session: false,
                    ..
                }) if code == expected_code
            ),
            "{sql:?}: {:?}",
            classify_coordinator_driver_setting(sql)
        );
    }

    // Ordinary statements (including EXPLAIN SELECT) pass through untouched.
    for sql in [
        "SELECT 1",
        "EXPLAIN SELECT 1",
        "EXPLAIN ANALYZE SELECT 1",
        "DELETE FROM spans WHERE project_id = 'globex'",
        "-- note\nSELECT 'SET ROLE'",
    ] {
        assert_eq!(classify_coordinator_driver_setting(sql), None, "{sql:?}");
    }

    // Startup role / session_authorization parameters are refused (direct and via options).
    for gucs in [
        vec![("user".into(), "admin".into()), ("role".into(), "acme_reader".into())],
        vec![("session_authorization".into(), "acme_reader".into())],
        vec![("options".into(), "-c role=acme_reader".into())],
        vec![("options".into(), "-c session_authorization=acme_reader".into())],
        vec![("options".into(), "--session-authorization=acme_reader".into())],
    ] {
        assert!(
            validate_pg_startup_no_role_change(&gucs).is_err(),
            "{gucs:?}"
        );
    }
    assert!(
        validate_pg_startup_no_role_change(&[
            ("user".into(), "admin".into()),
            ("database".into(), "trajectdb".into()),
            ("application_name".into(), "psql".into()),
            ("options".into(), "-c client_encoding=UTF8".into()),
        ])
        .is_ok()
    );
}

#[cfg(test)]
#[test]
fn pg_client_encoding_validation_and_set_utf8_only() {
    for ok in [
        "UTF8",
        "utf8",
        "UTF-8",
        "utf-8",
        "UTF_8",
        "UNICODE",
        "unicode",
        "SQL_ASCII",
        "sql_ascii",
        "SQLASCII",
        "DEFAULT",
        "'UTF8'",
        "'utf-8'",
        "'UNICODE'",
        "'SQL_ASCII'",
        "\"UTF8\"",
    ] {
        assert_eq!(pg_validate_client_encoding(ok), Ok("UTF8"), "{ok}");
    }
    for bad in [
        "",
        "   ",
        "''",
        "LATIN1",
        "'LATIN1'",
        "WIN1252",
        "ISO_8859_1",
        "LATIN9",
        "EUC_JP",
        "' UTF8 '",
        "''UTF8''",
        "'UTF8\"",
        "'UTF8', 'LATIN1'",
    ] {
        assert!(pg_validate_client_encoding(bad).is_err(), "{bad}");
    }

    assert!(validate_pg_startup_client_encoding(&[
        ("user".into(), "trajectdb".into()),
        ("client_encoding".into(), "utf-8".into()),
        ("options".into(), "-c client_encoding=UNICODE -c client-encoding=SQL_ASCII".into()),
    ])
    .is_ok());
    let bad_startups: &[&[(&str, &str)]] = &[
        &[("client_encoding", "LATIN1")],
        &[("CLIENT_ENCODING", "WIN1252")],
        &[("client-encoding", "LATIN1")],
        &[("options", "-c client_encoding=LATIN1")],
        &[("options", "-c client-encoding=LATIN1")],
        &[("options", "--client-encoding=WIN1252")],
        &[
            ("client_encoding", "UTF8"),
            ("options", "-c client_encoding=ISO_8859_1"),
        ],
    ];
    for bad_startup in bad_startups {
        let pairs: Vec<(String, String)> = bad_startup
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        assert!(
            validate_pg_startup_client_encoding(&pairs).is_err(),
            "{bad_startup:?}"
        );
    }

    for sql in [
        "SET client_encoding TO 'UTF8'",
        "SET client_encoding = 'utf-8'",
        "SET SESSION client_encoding = 'UNICODE'",
        "SET client_encoding = 'SQL_ASCII'",
        "SET LOCAL client_encoding TO DEFAULT",
        "SET NAMES",
        "SET SESSION NAMES",
        "SET NAMES 'UTF8'",
        "SET NAMES 'utf-8'",
        "SET NAMES 'UNICODE'",
        "SET NAMES 'SQL_ASCII'",
        "SET NAMES DEFAULT",
    ] {
        assert_eq!(
            pg_set_client_encoding(&sql.to_ascii_uppercase()),
            Some(Ok("UTF8")),
            "{sql}"
        );
        assert_eq!(coordinator_driver_setting(sql), Some(Ok(())), "{sql}");
    }
    for sql in [
        "SET client_encoding TO 'LATIN1'",
        "SET client_encoding = 'WIN1252'",
        "SET SESSION client_encoding TO 'ISO_8859_1'",
        "SET LOCAL \"client_encoding\" = 'LATIN9'",
        "SET client_encoding TO 'a=b'",
        "SET NAMES 'LATIN1'",
        "SET NAMES LATIN1",
        "SET NAMES'LATIN1'",
    ] {
        assert!(
            matches!(
                pg_set_client_encoding(&sql.to_ascii_uppercase()),
                Some(Err(_))
            ),
            "{sql}"
        );
        assert!(
            matches!(coordinator_driver_setting(sql), Some(Err(("22023", _)))),
            "{sql}"
        );
    }
    for unrelated in [
        "SET application_name = 'client_encoding = LATIN1'",
        "SET names_extra = 'foo'",
        "SET TimeZone = 'UTC'",
    ] {
        assert_eq!(
            pg_set_client_encoding(&unrelated.to_ascii_uppercase()),
            None,
            "{unrelated}"
        );
    }
}

#[cfg(test)]
#[test]
fn pgwire_splitter_preserves_unicode_before_sql_delimiters() {
    assert_eq!(
        split_sql_statements("INSERT INTO notes VALUES ('性; 测试'); SET application_name = '性'"),
        vec![
            "INSERT INTO notes VALUES ('性; 测试')".to_string(),
            " SET application_name = '性'".to_string(),
        ]
    );
    assert_eq!(
        split_sql_statements("SET application_name = 'Ч'; SET ROLE analyst"),
        vec![
            "SET application_name = 'Ч'".to_string(),
            " SET ROLE analyst".to_string(),
        ]
    );
}

#[cfg(test)]
#[test]
fn pg_split_sql_statements_preserves_utf8_simple_query_text() {
    let parts = split_sql_statements("INSERT INTO t VALUES ('café'); SELECT '東京'");
    assert_eq!(parts, vec!["INSERT INTO t VALUES ('café')", " SELECT '東京'"]);
}

#[cfg(test)]
#[test]
fn pg_split_sql_statements_rejects_quote_byte_collisions() {
    assert_eq!(
        split_sql_statements("SET application_name = '性'; SET ROLE analyst"),
        vec![
            "SET application_name = '性'".to_string(),
            " SET ROLE analyst".to_string(),
        ]
    );
    assert_eq!(
        split_sql_statements("INSERT INTO notes VALUES ('吧 -- still text'); SELECT 1"),
        vec![
            "INSERT INTO notes VALUES ('吧 -- still text')".to_string(),
            " SELECT 1".to_string(),
        ]
    );
    assert_eq!(
        split_sql_statements("SET application_name = a$$$; SET ROLE analyst; --$$"),
        vec![
            "SET application_name = a$$$".to_string(),
            " SET ROLE analyst".to_string(),
            " --$$".to_string(),
        ]
    );
    assert_eq!(
        split_sql_statements("SET application_name = é$$; SET ROLE analyst; --$$"),
        vec![
            "SET application_name = é$$".to_string(),
            " SET ROLE analyst".to_string(),
            " --$$".to_string(),
        ]
    );
    for value in ["€$$", "\u{00a0}$$", "\u{0301}$$"] {
        assert_eq!(
            split_sql_statements(&format!(
                "SET application_name = {value}; SET ROLE analyst; --$$"
            )),
            vec![
                format!("SET application_name = {value}"),
                " SET ROLE analyst".to_string(),
                " --$$".to_string(),
            ],
            "{value:?}"
        );
    }
    assert_eq!(
        split_sql_statements("SET application_name = $é$; DROP TABLE t; $é$"),
        vec!["SET application_name = $é$; DROP TABLE t; $é$".to_string()]
    );
}

/// Classify a normalized, upper-cased transaction end:
/// `COMMIT | END | ROLLBACK | ABORT [WORK | TRANSACTION] [AND [NO] CHAIN]`.
/// Returns `Some((is_commit, and_chain))`; `ROLLBACK TO ...` and other forms return `None`.
fn pg_tx_end_kind(upper: &str) -> Option<(bool, bool)> {
    let mut words = upper.split_whitespace();
    let is_commit = match words.next()? {
        "COMMIT" | "END" => true,
        "ROLLBACK" | "ABORT" => false,
        _ => return None,
    };
    let mut rest: Vec<&str> = words.collect();
    if matches!(rest.first().copied(), Some("WORK" | "TRANSACTION")) {
        rest.remove(0);
    }
    match rest.as_slice() {
        [] | ["AND", "NO", "CHAIN"] => Some((is_commit, false)),
        ["AND", "CHAIN"] => Some((is_commit, true)),
        _ => None,
    }
}

/// Statement wrapped by `EXPLAIN`. Skips each `EXPLAIN` and the one mode word the parser accepts
/// after it (`ANALYZE`, `ESTIMATE`, `PLAN`, `PIPELINE`, `SYNTAX` or `AST`), repeatedly, because
/// the wrapped statement can itself be an `EXPLAIN`. `upper` is normalised as for
/// `pg_unsupported_role_change`. Returns `None` when `upper` does not start with `EXPLAIN`.
fn pg_explain_target(upper: &str) -> Option<&str> {
    const MODES: [&str; 6] = ["ANALYZE", "ESTIMATE", "PLAN", "PIPELINE", "SYNTAX", "AST"];
    let mut rest = pg_starts_with_kw(upper, "EXPLAIN")?;
    loop {
        for mode in MODES {
            if let Some(after) = pg_starts_with_kw(rest, mode) {
                rest = after;
                break;
            }
        }
        let Some(after) = pg_starts_with_kw(rest, "EXPLAIN") else {
            return Some(rest);
        };
        rest = after;
    }
}

/// Error for a role change that this listener cannot apply, so a client is never told that its
/// role changed while its statements keep running with the privileges it logged in with.
/// `upper` is the statement with comments removed, whitespace collapsed and ASCII letters
/// upper-cased. Leading `EXPLAIN` words are skipped first: `EXPLAIN ANALYZE` runs the statement
/// it wraps, so a wrapped role change gets the same answer as the statement on its own.
/// `login_role` is the role bound to the login credential. Returns `None` for every other
/// statement.
///
/// - `SET ROLE name`, `SET ROLE NONE` and `RESET ROLE` are the supported spellings.
/// - `SET SESSION ROLE`, `SET LOCAL ROLE`, `SET SESSION AUTHORIZATION`, `RESET SESSION
///   AUTHORIZATION`, setting the `role` or `session_authorization` parameter with `=` or
///   `TO`, and resetting it with `RESET "role"` or `RESET session_authorization`, are refused
///   with `0A000`. The parameter name is read from the leading word only, so an `=` or `TO`
///   inside the value cannot hide it.
/// - When the login credential is bound to a superuser role, every statement runs as that role,
///   so `SET ROLE` naming another role is refused with `0A000`. `SET ROLE NONE`, `RESET ROLE`
///   and `SET ROLE` naming the login role change nothing and are not refused.
fn pg_unsupported_role_change(
    db: &TrajectDb,
    upper: &str,
    login_role: Option<&str>,
) -> Option<(String, String)> {
    let refuse = |message: &str| Some(("0A000".to_string(), message.to_string()));
    let upper = pg_explain_target(upper).unwrap_or(upper);
    if let Some(name) = upper.strip_prefix("RESET ") {
        // `RESET ROLE` is supported. The generic `RESET` handler reads any other spelling of
        // these parameters the same way as below and would acknowledge it without effect.
        if name == "ROLE" {
            return None;
        }
        return match name.trim().trim_matches('"') {
            "ROLE" => refuse("RESET \"role\" is not supported; use RESET ROLE"),
            "SESSION AUTHORIZATION" | "SESSION_AUTHORIZATION" => refuse(
                "RESET SESSION AUTHORIZATION is not supported; connect with a credential bound to the role to use",
            ),
            _ => None,
        };
    }
    // Check every scope prefix, so `SET LOCAL SESSION AUTHORIZATION` and
    // `SET SESSION SESSION AUTHORIZATION` are caught like `SET SESSION AUTHORIZATION`.
    let mut body = upper.strip_prefix("SET ")?;
    let mut scoped = false;
    loop {
        if body == "SESSION AUTHORIZATION" || body.starts_with("SESSION AUTHORIZATION ") {
            return refuse(
                "SET SESSION AUTHORIZATION is not supported; connect with a credential bound to the role to use",
            );
        }
        let Some(next) = body
            .strip_prefix("SESSION ")
            .or_else(|| body.strip_prefix("LOCAL "))
        else {
            break;
        };
        body = next;
        scoped = true;
    }
    // The parameter name is the leading word only, ending at whitespace, `=` or a single quote,
    // so an `=` or `TO` inside the value cannot change it. Surrounding double quotes are removed,
    // as the generic `SET` handler does.
    let (word, after_word) = body.split_at(body.find([' ', '=', '\'']).unwrap_or(body.len()));
    let name = word.trim_matches('"');
    let quoted = name.len() != word.len();
    let rest = after_word.trim_start();
    // The `ROLE` keyword, also when a quoted role name follows it directly (`SET ROLE'name'`),
    // but not a longer parameter name such as `role.x`.
    let role_keyword = body
        .strip_prefix("ROLE")
        .filter(|after| after.is_empty() || after.starts_with([' ', '\'', '"']))
        .map(str::trim_start);
    if scoped && (name == "ROLE" || role_keyword.is_some()) {
        return refuse("SET SESSION ROLE and SET LOCAL ROLE are not supported; use SET ROLE name");
    }
    // `session_authorization`, a quoted `"role"`, or `role` followed by `=` or `TO` names the
    // parameter; only the keyword form `SET ROLE name` changes the role.
    let assigns = rest.starts_with('=') || pg_starts_with_kw(rest, "TO").is_some();
    if name == "SESSION_AUTHORIZATION" || (name == "ROLE" && (quoted || assigns)) {
        return refuse(
            "setting the role or session_authorization parameter is not supported; use SET ROLE name",
        );
    }
    // Only the unscoped `SET ROLE name` reaches this point with the `ROLE` keyword.
    let target = role_keyword
        .filter(|after| !after.is_empty())?
        .trim_matches(['\'', '"']);
    let login = login_role?;
    if target.eq_ignore_ascii_case("NONE")
        || target.eq_ignore_ascii_case(login)
        || !db.is_role_superuser(Some(login))
    {
        return None;
    }
    refuse(
        "SET ROLE is not supported for a session whose credential is bound to a superuser role; the session keeps running as that role. Connect with a credential bound to the role to use",
    )
}

fn exec_pg_sql(
    db: &TrajectDb,
    sql: &str,
    ctx: PgSessionCtx<'_>,
    session_params: &mut HashMap<String, String>,
    tx_state: &mut PgTxState,
    cancel_flag: &Arc<AtomicBool>,
) -> std::result::Result<PgExecOutcome, (String, String)> {
    let trimmed = sql.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() {
        return Ok(pg_command_ok("EMPTY"));
    }
    // Strip leading/inline SQL comments & collapse whitespace runs for robust transaction/control
    // and write-guard matching (prevents `/* x */ INSERT` bypass and Unicode whitespace slice panics!).
    let norm_ws = normalize_pg_whitespace(&strip_pg_sql_comments(trimmed));
    if norm_ws.is_empty() {
        return Ok(pg_command_ok("EMPTY"));
    }
    let upper = norm_ws.to_ascii_uppercase();
    let db_read_only = db.is_read_only();
    let multi_raft_guard = db.is_multi_raft_replica_guard();
    let default_read_only = db_read_only || session_params
        .get("default_transaction_read_only")
        .is_some_and(|v| pg_read_only(v));
    let idle_ro = if default_read_only { "on" } else { "off" };
    if *tx_state == PgTxState::Idle
        && session_params.get("transaction_read_only").map(String::as_str) != Some(idle_ro)
    {
        session_params.insert("transaction_read_only".into(), idle_ro.into());
    }

    // 0. PostgreSQL Transaction Lifecycle Control (`BEGIN`, `START TRANSACTION`, `COMMIT`, `END`,
    //    `ROLLBACK`, `ABORT`, `SAVEPOINT`, `RELEASE SAVEPOINT`, `ROLLBACK TO SAVEPOINT`).
    //    Handles `'I'`/`'T'`/`'E'` state transitions cleanly before touching the SQL executor!
    let is_rollback_to = upper.starts_with("ROLLBACK TO ")
        || upper.starts_with("ROLLBACK WORK TO ")
        || upper.starts_with("ROLLBACK TRANSACTION TO ");
    // Every COMMIT/END/ROLLBACK/ABORT spelling, including `AND [NO] CHAIN`, stays in PGwire
    // so `tx_state` matches the engine transaction (`TRA-129`). A statement that ends or opens
    // the transaction inside the engine (`EXPLAIN ANALYZE COMMIT`, `EXPLAIN ANALYZE BEGIN`) is
    // caught by the resync after the engine call and in the message loop.
    let tx_end = if is_rollback_to {
        None
    } else {
        pg_tx_end_kind(&upper)
    };
    let is_full_rollback = matches!(tx_end, Some((false, false)));
    let is_commit = matches!(tx_end, Some((true, false)));

    if is_full_rollback {
        let _ = db.rollback_tx_in(ctx.session_id);
        *tx_state = PgTxState::Idle;
        session_params.insert("transaction_read_only".into(), idle_ro.into());
        return Ok(pg_command_ok("ROLLBACK"));
    }

    if is_rollback_to {
        let sp_name = norm_ws
            .split_whitespace()
            .last()
            .unwrap_or("")
            .trim_matches('"');
        if sp_name.is_empty() {
            return Err(("42601".into(), "SAVEPOINT name required".into()));
        }
        if *tx_state == PgTxState::Idle && !db.in_transaction_in(ctx.session_id) {
            return Err((
                "25P01".into(),
                "ROLLBACK TO SAVEPOINT can only be used in transaction blocks".into(),
            ));
        }
        db.rollback_to_savepoint_in(ctx.session_id, sp_name)
            .map_err(|e| {
                *tx_state = PgTxState::Failed;
                ("3B001".into(), e.to_string())
            })?;
        *tx_state = PgTxState::InTx;
        return Ok(pg_command_ok("ROLLBACK"));
    }

    if is_commit {
        if *tx_state == PgTxState::Failed {
            let _ = db.rollback_tx_in(ctx.session_id);
            *tx_state = PgTxState::Idle;
            session_params.insert("transaction_read_only".into(), idle_ro.into());
            return Ok(pg_command_ok("ROLLBACK"));
        }
        if *tx_state == PgTxState::InTx || db.in_transaction_in(ctx.session_id) {
            db.commit_tx_in(ctx.session_id).map_err(|e| {
                *tx_state = PgTxState::Idle;
                ("40001".into(), e.to_string())
            })?;
            *tx_state = PgTxState::Idle;
            session_params.insert("transaction_read_only".into(), idle_ro.into());
        }
        return Ok(pg_command_ok("COMMIT"));
    }

    // `... AND CHAIN` ends the transaction and opens the next one with the same access mode
    // (the engine carries the read-only flag into the chained transaction).
    if let Some((commit, true)) = tx_end {
        if *tx_state == PgTxState::Idle && !db.in_transaction_in(ctx.session_id) {
            let verb = if commit { "COMMIT" } else { "ROLLBACK" };
            return Err((
                "25P01".into(),
                format!("{verb} AND CHAIN can only be used in transaction blocks"),
            ));
        }
        let tag = if commit && *tx_state != PgTxState::Failed {
            if let Err(e) = db.commit_tx_in_chained(ctx.session_id, true) {
                *tx_state = PgTxState::Idle;
                session_params.insert("transaction_read_only".into(), idle_ro.into());
                return Err(("40001".into(), e.to_string()));
            }
            "COMMIT"
        } else {
            // An aborted transaction cannot commit: roll it back and still chain.
            let _ = db.rollback_tx_in_chained(ctx.session_id, true);
            "ROLLBACK"
        };
        if db.in_transaction_in(ctx.session_id) {
            *tx_state = PgTxState::InTx;
        } else {
            *tx_state = PgTxState::Idle;
            session_params.insert("transaction_read_only".into(), idle_ro.into());
        }
        return Ok(pg_command_ok(tag));
    }

    // While in aborted transaction state (`'E'`), PostgreSQL rejects ALL other commands with `25P02`!
    if *tx_state == PgTxState::Failed {
        return Err((
            "25P02".into(),
            "current transaction is aborted, commands ignored until end of transaction block"
                .into(),
        ));
    }

    let is_begin = upper == "BEGIN"
        || upper.starts_with("BEGIN ")
        || upper == "START TRANSACTION"
        || upper.starts_with("START TRANSACTION ");
    if is_begin {
        let tag = if upper.starts_with("START TRANSACTION") {
            "START TRANSACTION"
        } else {
            "BEGIN"
        };
        if db_read_only && upper.contains("READ WRITE") {
            return Err((
                "25006".into(),
                format!("cannot execute {tag} READ WRITE in a read-only transaction"),
            ));
        }
        if *tx_state == PgTxState::Idle && !db.in_transaction_in(ctx.session_id) {
            let read_only = default_read_only || upper.contains("READ ONLY");
            db.begin_tx_in_with_mode(ctx.session_id, read_only)
                .map_err(|e| ("25001".into(), e.to_string()))?;
            *tx_state = PgTxState::InTx;
            session_params.insert("transaction_read_only".into(), "off".into());
            apply_pg_tx_modifiers(&upper, session_params, read_only);
        }
        return Ok(pg_command_ok(tag));
    }

    if upper.starts_with("SAVEPOINT ") {
        let sp_name = norm_ws
            .split_whitespace()
            .nth(1)
            .unwrap_or("")
            .trim_matches('"');
        if sp_name.is_empty() {
            return Err(("42601".into(), "SAVEPOINT name required".into()));
        }
        if *tx_state == PgTxState::Idle && !db.in_transaction_in(ctx.session_id) {
            return Err((
                "25P01".into(),
                "SAVEPOINT can only be used in transaction blocks".into(),
            ));
        }
        db.savepoint_in(ctx.session_id, sp_name).map_err(|e| {
            *tx_state = PgTxState::Failed;
            let code = match e {
                crate::error::DbError::ResourceExhausted(_) => "54000",
                _ => "25P01",
            };
            (code.into(), e.to_string())
        })?;
        return Ok(pg_command_ok("SAVEPOINT"));
    }

    if upper.starts_with("RELEASE SAVEPOINT ") || upper.starts_with("RELEASE ") {
        let sp_name = norm_ws
            .split_whitespace()
            .last()
            .unwrap_or("")
            .trim_matches('"');
        if sp_name.is_empty() || sp_name.eq_ignore_ascii_case("SAVEPOINT") {
            return Err(("42601".into(), "RELEASE SAVEPOINT name required".into()));
        }
        if *tx_state == PgTxState::Idle && !db.in_transaction_in(ctx.session_id) {
            return Err((
                "25P01".into(),
                "RELEASE SAVEPOINT can only be used in transaction blocks".into(),
            ));
        }
        match db.release_savepoint_in(ctx.session_id, sp_name) {
            Ok(()) => return Ok(pg_command_ok("RELEASE")),
            Err(crate::error::DbError::NotFound(_)) => {
                *tx_state = PgTxState::Failed;
                return Err((
                    "3B001".into(),
                    format!("savepoint \"{sp_name}\" does not exist"),
                ));
            }
            Err(crate::error::DbError::InvalidArgument(_)) => {
                return Err((
                    "25P01".into(),
                    "RELEASE SAVEPOINT can only be used in transaction blocks".into(),
                ));
            }
            Err(e) => {
                *tx_state = PgTxState::Failed;
                return Err(("XX000".into(), e.to_string()));
            }
        }
    }

    // A role change this session cannot apply is refused, never acknowledged without effect.
    if let Some(refusal) = pg_unsupported_role_change(db, &upper, ctx.role) {
        if *tx_state == PgTxState::InTx {
            *tx_state = PgTxState::Failed;
        }
        return Err(refusal);
    }

    // 1. Generic `SET <param> = <val>` / `SET <param> TO <val>` / `SET TIME ZONE <val>` / `SET NAMES <val>`
    //    / `SET [SESSION CHARACTERISTICS AS] TRANSACTION ...`
    //    (NEVER bypass `SET ROLE` / `RESET ROLE` / `SET SESSION AUTHORIZATION`!)
    if upper.starts_with("SET ")
        && !upper.starts_with("SET ROLE")
        && !upper.starts_with("SET LOCAL ROLE")
        && !upper.starts_with("SET SESSION AUTHORIZATION")
    {
        let mut param_updates: Vec<(String, String)> = Vec::new();
        // Slice comment-stripped & ASCII-space-normalized `norm_ws` so Unicode whitespace (`SET\u{00A0}x=1`) never panics!
        let rest = norm_ws[4..].trim();
        let rest_norm_up = rest.to_ascii_uppercase();
        if rest_norm_up.starts_with("SESSION CHARACTERISTICS AS TRANSACTION ") {
            if db_read_only && rest_norm_up.contains("READ WRITE") {
                return Err((
                    "25006".into(),
                    "cannot execute SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE in a read-only transaction"
                        .into(),
                ));
            }
            if rest_norm_up.contains("READ ONLY") {
                session_params.insert("default_transaction_read_only".into(), "on".into());
                param_updates.push(("default_transaction_read_only".into(), "on".into()));
            } else if rest_norm_up.contains("READ WRITE") {
                session_params.insert("default_transaction_read_only".into(), "off".into());
                param_updates.push(("default_transaction_read_only".into(), "off".into()));
            }
            if rest_norm_up.contains("SERIALIZABLE") {
                session_params.insert("default_transaction_isolation".into(), "serializable".into());
            } else if rest_norm_up.contains("REPEATABLE READ") {
                session_params.insert("default_transaction_isolation".into(), "repeatable read".into());
            } else if rest_norm_up.contains("READ COMMITTED") {
                session_params.insert("default_transaction_isolation".into(), "read committed".into());
            }
            return Ok(pg_command_with_params("SET", param_updates));
        }
        if rest_norm_up.starts_with("TRANSACTION ")
            || rest_norm_up.starts_with("LOCAL TRANSACTION ")
        {
            if rest_norm_up.contains("READ WRITE") {
                if db_read_only {
                    if *tx_state == PgTxState::InTx {
                        *tx_state = PgTxState::Failed;
                    }
                    return Err((
                        "25006".into(),
                        "cannot execute SET TRANSACTION READ WRITE in a read-only transaction"
                            .into(),
                    ));
                }
                if *tx_state == PgTxState::InTx {
                    *tx_state = PgTxState::Failed;
                    return Err((
                        "25006".into(),
                        "cannot execute SET TRANSACTION READ WRITE mid-transaction".into(),
                    ));
                }
            }
            if rest_norm_up.contains("READ ONLY") {
                pg_make_tx_read_only(db, ctx.session_id, tx_state)?;
            }
            apply_pg_tx_modifiers(&rest_norm_up, session_params, db_read_only);
            return Ok(pg_command_with_params("SET", param_updates));
        }
        let rest = if rest_norm_up.starts_with("SESSION ") {
            &rest["SESSION ".len()..]
        } else if rest_norm_up.starts_with("LOCAL ") {
            &rest["LOCAL ".len()..]
        } else {
            rest
        };
        if let Some(zone) = pg_set_timezone(&upper) {
            let zone = zone.map_err(|msg| {
                if *tx_state == PgTxState::InTx {
                    *tx_state = PgTxState::Failed;
                }
                ("22023".to_string(), msg.to_string())
            })?;
            param_updates.push(("TimeZone".into(), zone.into()));
        } else if let Some(enc) = pg_set_client_encoding(&upper) {
            let enc = enc.map_err(|msg| {
                if *tx_state == PgTxState::InTx {
                    *tx_state = PgTxState::Failed;
                }
                ("22023".to_string(), msg.to_string())
            })?;
            session_params.insert("client_encoding".into(), enc.into());
            param_updates.push(("client_encoding".into(), enc.into()));
        } else if let Some((k, v)) = rest
            .split_once('=')
            .or_else(|| rest.split_once(" TO "))
            .or_else(|| rest.split_once(" to "))
            .or_else(|| rest.split_once(" To "))
        {
            let key = k.trim().trim_matches('"').to_ascii_lowercase();
            let raw_val = v.trim().trim_matches('\'');
            let val = if raw_val.eq_ignore_ascii_case("DEFAULT") {
                if db_read_only
                    && matches!(
                        key.as_str(),
                        "transaction_read_only" | "default_transaction_read_only"
                    )
                {
                    "on".to_string()
                } else {
                    pg_guc_default_value(&key).unwrap_or("").to_string()
                }
            } else {
                raw_val.to_string()
            };
            if matches!(
                key.as_str(),
                "transaction_read_only" | "default_transaction_read_only"
            ) {
                let wants_rw = matches!(
                    val.to_ascii_lowercase().as_str(),
                    "off" | "false" | "0" | "no" | "f"
                );
                if !wants_rw && !pg_read_only(&val) {
                    if *tx_state == PgTxState::InTx {
                        *tx_state = PgTxState::Failed;
                    }
                    return Err(("22023".into(), format!("invalid boolean value for {key}")));
                }
                if key == "transaction_read_only" && !wants_rw {
                    pg_make_tx_read_only(db, ctx.session_id, tx_state)?;
                }
                if db_read_only && wants_rw {
                    if *tx_state == PgTxState::InTx {
                        *tx_state = PgTxState::Failed;
                    }
                    return Err((
                        "25006".into(),
                        format!("cannot set {key} = off in a read-only transaction"),
                    ));
                }
                if *tx_state == PgTxState::InTx && key == "transaction_read_only" && wants_rw {
                    *tx_state = PgTxState::Failed;
                    return Err((
                        "25006".into(),
                        "cannot set transaction_read_only = off mid-transaction".into(),
                    ));
                }
            }
            if let Some(wire_name) = pg_tracked_guc_wire_name(&key) {
                param_updates.push((wire_name.into(), val.clone()));
            }
            session_params.insert(key, val);
        }
        return Ok(pg_command_with_params("SET", param_updates));
    }

    if upper == "DISCARD ALL" || upper == "RESET ALL" {
        let mut param_updates: Vec<(String, String)> = Vec::new();
        let ro_def = if db_read_only { "on" } else { "off" };
        let tx_def = if db.is_tx_read_only_in(ctx.session_id) { "on" } else { ro_def };
        for &(k, def_v) in &[
            ("timezone", "UTC"),
            ("datestyle", "ISO, MDY"),
            ("client_encoding", "UTF8"),
            ("standard_conforming_strings", "on"),
            ("transaction_isolation", "read committed"),
            ("default_transaction_isolation", "read committed"),
            ("transaction_read_only", tx_def),
            ("default_transaction_read_only", ro_def),
            ("search_path", "public"),
            ("application_name", ""),
            ("extra_float_digits", "1"),
            ("statement_timeout", "0"),
            ("lock_timeout", "0"),
            ("idle_in_transaction_session_timeout", "0"),
        ] {
            let changed = session_params.get(k).map(String::as_str) != Some(def_v);
            session_params.insert(k.into(), def_v.into());
            if changed
                && let Some(wire_name) = pg_tracked_guc_wire_name(k)
            {
                param_updates.push((wire_name.into(), def_v.into()));
            }
        }
        return Ok(pg_command_with_params(
            if upper == "DISCARD ALL" {
                "DISCARD ALL"
            } else {
                "RESET"
            },
            param_updates,
        ));
    }

    // `RESET <single_param>` (NEVER bypass `RESET ROLE` or `RESET SESSION AUTHORIZATION`!)
    if upper.starts_with("RESET ")
        && upper != "RESET ROLE"
        && upper != "RESET SESSION AUTHORIZATION"
    {
        let raw_key = norm_ws["RESET ".len()..]
            .trim()
            .trim_matches('"')
            .to_ascii_lowercase();
        let key = if raw_key == "time zone" {
            "timezone".to_string()
        } else {
            raw_key
        };
        let mut param_updates = Vec::new();
        if let Some(def_v) = pg_guc_default_value(&key) {
            let eff_def = if key == "transaction_read_only" && db.is_tx_read_only_in(ctx.session_id)
                || db_read_only && matches!(key.as_str(), "transaction_read_only" | "default_transaction_read_only")
            {
                "on"
            } else {
                def_v
            };
            session_params.insert(key.clone(), eff_def.into());
            if let Some(wire_name) = pg_tracked_guc_wire_name(&key) {
                param_updates.push((wire_name.into(), eff_def.into()));
            }
        } else {
            session_params.remove(&key);
        }
        return Ok(pg_command_with_params("RESET", param_updates));
    }

    if upper.starts_with("DEALLOCATE") {
        return Ok(pg_command_ok("DEALLOCATE"));
    }

    // Keep early diagnostics for unsupported write syntax such as COPY FROM
    // STDIN. The executor checks parsed statements against the engine transaction
    // or, in autocommit, the session's default read-only mode.
    // Decide from the engine transaction, not only the wire mirror, so a statement that
    // ended the engine transaction can never leave autocommit writes unguarded.
    let engine_in_tx = db.in_transaction_in(ctx.session_id);
    let tx_is_read_only = db.is_tx_read_only_in(ctx.session_id);
    let read_only_request =
        default_read_only && (*tx_state == PgTxState::Idle || !engine_in_tx);
    // A Multi-Raft replica's own listener takes reads only. Besides the early keyword list, use
    // the same parser allow-list as the HTTP and ClickHouse TCP listeners, so a write the list
    // does not name (`SHRED`, `RESTORE`, `ARCHIVE`, `BACKUP`, `REPLAY`, ...) is refused (`TRA-15`).
    if multi_raft_guard
        && (is_pg_write_statement(&upper)
            || !crate::query::executor::is_read_only_sql_allow_parse_err(trimmed))
    {
        if *tx_state == PgTxState::InTx {
            *tx_state = PgTxState::Failed;
        }
        return Err((
            "25006".into(),
            "multi-raft replica rejects direct external writes; route writes through the coordinator / Raft leader".into(),
        ));
    }
    if (db_read_only || tx_is_read_only) && is_pg_write_statement(&upper) {
        if *tx_state == PgTxState::InTx {
            *tx_state = PgTxState::Failed;
        }
        return Err((
            "25006".into(),
            "cannot execute write statement in a read-only transaction".into(),
        ));
    }
    if is_pg_copy_from_stdin(&upper) {
        if *tx_state == PgTxState::InTx {
            *tx_state = PgTxState::Failed;
        }
        return Err((
            "0A000".into(),
            "COPY FROM STDIN is not supported over PGwire; use INSERT or COPY FROM a server file"
                .into(),
        ));
    }

    let exec_start = Instant::now();

    // 2. `SHOW <param>` (used by Grafana, Superset, SQLAlchemy, DataGrip, JDBC, psycopg3, pgx)
    if let Some(param_raw) = upper.strip_prefix("SHOW ") {
        let p_raw = param_raw.trim().trim_matches('"').to_ascii_lowercase();
        let p = if p_raw == "time zone" {
            "timezone".to_string()
        } else {
            p_raw
        };
        if p == "all" {
            let mut entries: Vec<(String, String)> = session_params
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            let rows: Vec<Vec<JsonValue>> = entries
                .into_iter()
                .map(|(k, v)| vec![JsonValue::String(k), JsonValue::String(v)])
                .collect();
            return Ok(PgExecOutcome::Rows {
                columns: vec!["name".into(), "setting".into()],
                col_types: vec![OID_TEXT.into(), OID_TEXT.into()],
                rows,
                command_tag: "SHOW".into(),
            });
        }
        let is_traject_show = is_traject_show_statement(&p);
        if !is_traject_show {
            let val = session_params
                .get(&p)
                .cloned()
                .unwrap_or_else(|| match p.as_str() {
                    "server_version_num" => "150000".into(),
                    "server_version" => format!("15.0 (TrajectDB {})", env!("CARGO_PKG_VERSION")),
                    "client_encoding" | "server_encoding" => "UTF8".into(),
                    "standard_conforming_strings" => "on".into(),
                    "transaction_read_only" | "default_transaction_read_only" => {
                        if db_read_only { "on".into() } else { "off".into() }
                    }
                    "extra_float_digits" => "1".into(),
                    "statement_timeout" => "0".into(),
                    "jit" => "off".into(),
                    _ => String::new(),
                });
            return Ok(PgExecOutcome::Rows {
                columns: vec![p],
                col_types: vec![OID_TEXT.into()],
                rows: vec![vec![JsonValue::String(val)]],
                command_tag: "SHOW".into(),
            });
        }
    }

    // A FROM-less SELECT with `set_config(...)`, as in asyncpg's type-introspection preamble.
    if let Some(result) = pg_select_with_set_config(&norm_ws, &upper, &ctx, session_params) {
        crate::server::http::record_query_duration(exec_start.elapsed());
        if result.is_err() && *tx_state == PgTxState::InTx {
            *tx_state = PgTxState::Failed;
        }
        return result;
    }

    // asyncpg's type introspection statement, answered from the `pg_type` seed.
    if is_pg_typeinfo_tree_query(&upper) {
        crate::server::http::record_query_duration(exec_start.elapsed());
        let rows = pg_typeinfo_tree_rows(&pg_typeinfo_requested_oids(&upper));
        let (columns, col_types) = pg_typeinfo_tree_description();
        return Ok(PgExecOutcome::Rows {
            columns,
            col_types,
            command_tag: format!("SELECT {}", rows.len()),
            rows,
        });
    }

    // 3. `pg_catalog`, `information_schema`, `SELECT version()`, `current_database()`, `current_user`, `current_setting(...)`
    if let Some(compat) = try_handle_pg_catalog_query(
        db,
        trimmed,
        &upper,
        &ctx,
        session_params,
    ) {
        crate::server::http::record_query_duration(exec_start.elapsed());
        return Ok(compat);
    }

    // Simple and extended queries meet here after parameter substitution.
    let (governor, wait_timeout) = SESSION_GOVERNOR.get().unwrap_or_else(|| {
        (
            super::global_query_governor(),
            super::DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
        )
    });
    let Some(permit) = governor.acquire_lane_timeout_with_cancel(
        super::classify_query_lane(trimmed),
        wait_timeout,
        Some(cancel_flag),
    ) else {
        crate::server::http::record_query_duration(exec_start.elapsed());
        if *tx_state == PgTxState::InTx {
            *tx_state = PgTxState::Failed;
        }
        return if cancel_flag.load(Ordering::Acquire) {
            Err(("57014".into(), "query cancelled by client request".into()))
        } else {
            Err(("53000".into(), "too many simultaneous queries; retry shortly".into()))
        };
    };

    // 4. Execute against TrajectDB core engine with cooperative cancellation & PostgreSQL dialect!
    let qr = match db.query_with_cancel_pg_dialect_and_mode_in_database(
        trimmed,
        ctx.role,
        ctx.session_id,
        Some(cancel_flag.clone()),
        read_only_request,
        ctx.active_database,
    ) {
        Ok(r) => {
            crate::server::http::record_query_duration(exec_start.elapsed());
            r
        }
        Err(e) => {
            crate::server::http::record_query_duration(exec_start.elapsed());
            if *tx_state == PgTxState::InTx {
                *tx_state = PgTxState::Failed;
            }
            let code = pg_sqlstate(&e, cancel_flag.load(Ordering::Acquire));
            return Err((code.into(), e.to_string()));
        }
    };

    drop(permit);

    if *tx_state == PgTxState::InTx && !db.in_transaction_in(ctx.session_id) {
        *tx_state = PgTxState::Idle;
        session_params.insert("transaction_read_only".into(), idle_ro.into());
    }

    if let Some(target_db) = extract_pg_use_database_target(&strip_pg_sql_comments(trimmed)) {
        let canonical = db
            .list_databases()
            .into_iter()
            .find(|d| d.eq_ignore_ascii_case(&target_db))
            .unwrap_or(target_db);
        return Ok(PgExecOutcome::Command {
            tag: "USE".into(),
            param_updates: Vec::new(),
            database_update: Some(canonical),
        });
    }

    let returns_rows = stmt_returns_rows(&upper) && !qr.columns.is_empty();
    let tag = compute_command_tag(&upper, &qr);
    if returns_rows {
        // An already described portal has a fixed wire schema. Reuse it on every
        // Execute instead of re-planning the projection after substituting parameters.
        // A description of another width cannot be reused: type the executed shape and let
        // the caller decide whether it may replace the description (Describe('P')) or not.
        let col_types = if ctx.described_types.len() != qr.columns.len() {
            infer_result_column_types_with_schema_in_database(
                db,
                trimmed,
                ctx.role,
                ctx.active_database,
                &qr.columns,
                &qr.rows,
            )
        } else {
            ctx.described_types.to_vec()
        };
        Ok(PgExecOutcome::Rows {
            columns: qr.columns,
            col_types,
            rows: qr.rows,
            command_tag: tag,
        })
    } else {
        Ok(pg_command_ok(tag))
    }
}

type BuiltInCatalogTable = (&'static str, Vec<(&'static str, &'static str, u32)>);

fn built_in_catalog_tables() -> Vec<BuiltInCatalogTable> {
    vec![
        (
            "spans",
            vec![
                ("trace_id", "text", OID_TEXT),
                ("span_id", "text", OID_TEXT),
                ("parent_span_id", "text", OID_TEXT),
                ("kind", "text", OID_TEXT),
                ("name", "text", OID_TEXT),
                ("user_id", "text", OID_TEXT),
                ("conversation_id", "text", OID_TEXT),
                ("session_id", "text", OID_TEXT),
                ("project_id", "text", OID_TEXT),
                ("org_id", "text", OID_TEXT),
                ("workspace_id", "text", OID_TEXT),
                ("environment", "text", OID_TEXT),
                ("model", "text", OID_TEXT),
                ("provider", "text", OID_TEXT),
                ("agent_name", "text", OID_TEXT),
                ("tool_name", "text", OID_TEXT),
                ("experiment_id", "text", OID_TEXT),
                ("status", "text", OID_TEXT),
                ("start_ns", "bigint", OID_INT8),
                ("end_ns", "bigint", OID_INT8),
                ("duration_ns", "bigint", OID_INT8),
                ("duration_ms", "double precision", OID_FLOAT8),
                ("ttft_ms", "double precision", OID_FLOAT8),
                ("input_tokens", "bigint", OID_INT8),
                ("output_tokens", "bigint", OID_INT8),
                ("total_tokens", "bigint", OID_INT8),
                ("cost_usd", "double precision", OID_FLOAT8),
                ("output_text", "text", OID_TEXT),
                ("attributes", "jsonb", OID_JSONB),
            ],
        ),
        (
            "traces",
            vec![
                ("trace_id", "text", OID_TEXT),
                ("user_id", "text", OID_TEXT),
                ("conversation_id", "text", OID_TEXT),
                ("agent_name", "text", OID_TEXT),
                ("experiment_id", "text", OID_TEXT),
                ("span_count", "bigint", OID_INT8),
                ("duration_ms", "double precision", OID_FLOAT8),
                ("total_tokens", "bigint", OID_INT8),
                ("cost_usd", "double precision", OID_FLOAT8),
                ("error_count", "bigint", OID_INT8),
                ("status", "text", OID_TEXT),
            ],
        ),
        (
            "conversations",
            vec![
                ("conversation_id", "text", OID_TEXT),
                ("user_id", "text", OID_TEXT),
                ("trace_count", "bigint", OID_INT8),
                ("span_count", "bigint", OID_INT8),
                ("duration_ms", "double precision", OID_FLOAT8),
                ("total_tokens", "bigint", OID_INT8),
                ("cost_usd", "double precision", OID_FLOAT8),
                ("avg_score", "double precision", OID_FLOAT8),
            ],
        ),
        (
            "users",
            vec![
                ("user_id", "text", OID_TEXT),
                ("conversation_count", "bigint", OID_INT8),
                ("trace_count", "bigint", OID_INT8),
                ("span_count", "bigint", OID_INT8),
                ("total_tokens", "bigint", OID_INT8),
                ("total_cost_usd", "double precision", OID_FLOAT8),
                ("pass_rate", "double precision", OID_FLOAT8),
                ("avg_score", "double precision", OID_FLOAT8),
            ],
        ),
        (
            "scores",
            vec![
                ("score_id", "text", OID_TEXT),
                ("trace_id", "text", OID_TEXT),
                ("span_id", "text", OID_TEXT),
                ("name", "text", OID_TEXT),
                ("value_num", "double precision", OID_FLOAT8),
                ("value_bool", "boolean", OID_BOOL),
                ("pass", "boolean", OID_BOOL),
                ("source", "text", OID_TEXT),
                ("experiment_id", "text", OID_TEXT),
                ("rationale", "text", OID_TEXT),
            ],
        ),
        (
            "sensor_frames",
            vec![
                ("frame_id", "text", OID_TEXT),
                ("trace_id", "text", OID_TEXT),
                ("embodiment_id", "text", OID_TEXT),
                ("timestamp_ns", "bigint", OID_INT8),
                ("joint_positions", "jsonb", OID_JSONB),
                ("pose_se3", "jsonb", OID_JSONB),
            ],
        ),
        (
            "memories",
            vec![
                ("memory_id", "text", OID_TEXT),
                ("tier", "text", OID_TEXT),
                ("user_id", "text", OID_TEXT),
                ("agent_name", "text", OID_TEXT),
                ("confidence", "double precision", OID_FLOAT8),
                ("content", "text", OID_TEXT),
                ("created_ns", "bigint", OID_INT8),
            ],
        ),
        (
            "experiments",
            vec![
                ("experiment_id", "text", OID_TEXT),
                ("name", "text", OID_TEXT),
                ("model", "text", OID_TEXT),
                ("dataset_name", "text", OID_TEXT),
                ("created_ns", "bigint", OID_INT8),
            ],
        ),
        (
            "voice_sessions",
            vec![
                ("session_id", "text", OID_TEXT),
                ("trace_id", "text", OID_TEXT),
                ("user_id", "text", OID_TEXT),
                ("turn_count", "bigint", OID_INT8),
                ("avg_e2e_ms", "double precision", OID_FLOAT8),
                ("barge_in_count", "bigint", OID_INT8),
            ],
        ),
        (
            "voice_turns",
            vec![
                ("turn_id", "text", OID_TEXT),
                ("session_id", "text", OID_TEXT),
                ("trace_id", "text", OID_TEXT),
                ("speaker", "text", OID_TEXT),
                ("transcript", "text", OID_TEXT),
                ("e2e_latency_ms", "double precision", OID_FLOAT8),
            ],
        ),
        (
            "media_tracks",
            vec![
                ("track_id", "text", OID_TEXT),
                ("trace_id", "text", OID_TEXT),
                ("modality", "text", OID_TEXT),
                ("codec", "text", OID_TEXT),
                ("sample_rate_hz", "bigint", OID_INT8),
            ],
        ),
        (
            "datasets",
            vec![
                ("name", "text", OID_TEXT),
                ("version", "bigint", OID_INT8),
                ("item_count", "bigint", OID_INT8),
            ],
        ),
        (
            "rl_signals",
            vec![
                ("signal_id", "text", OID_TEXT),
                ("trace_id", "text", OID_TEXT),
                ("policy_version", "bigint", OID_INT8),
                ("reward", "double precision", OID_FLOAT8),
                ("kl_divergence", "double precision", OID_FLOAT8),
            ],
        ),
        (
            "generations",
            vec![
                ("generation_id", "text", OID_TEXT),
                ("policy_version", "bigint", OID_INT8),
                ("mean_reward", "double precision", OID_FLOAT8),
                ("pass_at_1", "double precision", OID_FLOAT8),
            ],
        ),
        (
            "plans",
            vec![
                ("plan_id", "text", OID_TEXT),
                ("trace_id", "text", OID_TEXT),
                ("goal", "text", OID_TEXT),
                ("status", "text", OID_TEXT),
            ],
        ),
        (
            "media_assets",
            vec![
                ("asset_id", "text", OID_TEXT),
                ("trace_id", "text", OID_TEXT),
                ("modality", "text", OID_TEXT),
                ("mime_type", "text", OID_TEXT),
                ("byte_len", "bigint", OID_INT8),
            ],
        ),
        (
            "computer_actions",
            vec![
                ("action_id", "text", OID_TEXT),
                ("trace_id", "text", OID_TEXT),
                ("action_type", "text", OID_TEXT),
                ("timestamp_ns", "bigint", OID_INT8),
            ],
        ),
    ]
}

const MAX_TYPE_NESTING: usize = 16;

/// Canonical PostgreSQL `(data_type, udt_name, oid)` mapping for TrajectDB SQL & ClickHouse types.
fn ch_or_sql_type_to_pg(raw_dtype: &str) -> (&'static str, &'static str, u32) {
    let mut s = raw_dtype.trim();
    let mut array_depth = 0usize;
    let mut steps = 0usize;
    // Iteratively peel `pg_catalog.`, `Nullable(...)`, `LowCardinality(...)`, `Array(...)`, and
    // trailing `[]` within a fixed nesting bound without lowercasing on every peel step.
    while steps < MAX_TYPE_NESTING {
        if s.len() > 11 && s.is_char_boundary(11) && s[..11].eq_ignore_ascii_case("pg_catalog.") {
            s = s[11..].trim();
            steps += 1;
        } else if let Some(inner) = strip_ci_wrapper(s, "Nullable")
            .or_else(|| strip_ci_wrapper(s, "LowCardinality"))
        {
            s = inner.trim();
            steps += 1;
        } else if let Some(inner) = strip_ci_wrapper(s, "Array")
            .or_else(|| s.strip_suffix("[]"))
        {
            s = inner.trim();
            array_depth += 1;
            steps += 1;
        } else {
            break;
        }
    }
    if steps == MAX_TYPE_NESTING
        && ((s.len() > 11
            && s.is_char_boundary(11)
            && s[..11].eq_ignore_ascii_case("pg_catalog."))
            || strip_ci_wrapper(s, "Nullable").is_some()
            || strip_ci_wrapper(s, "LowCardinality").is_some()
            || strip_ci_wrapper(s, "Array").is_some()
            || s.ends_with("[]"))
    {
        return if array_depth > 0 {
            ("ARRAY", "_text", OID_TEXT_ARRAY)
        } else {
            ("text", "text", OID_TEXT)
        };
    }
    // Encode Array(Tuple(...)) as 1-D jsonb[] so tuple elements are never flattened as N-D
    // text[][] or rejected as mixed-depth arrays.
    if array_depth > 0 {
        let low_inner = s.to_ascii_lowercase();
        if low_inner.starts_with("tuple(") || low_inner == "tuple" {
            return ("ARRAY", "_jsonb", OID_JSONB_ARRAY);
        }
    }
    // Preserve distinction between ClickHouse `Int8` (8-bit signed) and PostgreSQL `int8` (64-bit bigint)
    let scalar = if s == "Int8" {
        ("smallint", "int2", OID_INT2)
    } else {
        let low = s.to_ascii_lowercase();
        if low.starts_with("decimal") || low.starts_with("numeric") {
            ("numeric", "numeric", OID_NUMERIC)
        } else if low.starts_with("datetime64")
            || low.starts_with("datetime(")
            || low == "datetime"
            || low == "timestamptz"
            || low.starts_with("timestamptz(")
            || low == "timestamp with time zone"
            || (low.starts_with("timestamp(") && low.ends_with("with time zone"))
        {
            ("timestamp with time zone", "timestamptz", OID_TIMESTAMPTZ)
        } else if low == "timestamp"
            || low == "timestamp without time zone"
            || (low.starts_with("timestamp(") && !low.ends_with("with time zone"))
        {
            ("timestamp without time zone", "timestamp", OID_TIMESTAMP)
        } else if low == "time"
            || low == "time without time zone"
            || (low.starts_with("time(") && !low.ends_with("with time zone"))
        {
            ("time without time zone", "time", OID_TIME)
        } else if low.starts_with("fixedstring(")
            || low == "bpchar"
            || low == "char"
            || low == "character"
        {
            ("character", "bpchar", OID_BPCHAR)
        } else if low.starts_with("varchar(") || low == "varchar" || low == "character varying" {
            ("character varying", "varchar", OID_VARCHAR)
        } else if low.starts_with("map(")
            || low.starts_with("json")
            || low == "dynamic"
            || low.starts_with("object(")
        {
            ("jsonb", "jsonb", OID_JSONB)
        } else {
            match low.as_str() {
                "int16" | "smallint" | "int2" => ("smallint", "int2", OID_INT2),
                "int32" | "integer" | "int4" | "uint8" | "uint16" => ("integer", "int4", OID_INT4),
                "int64" | "bigint" | "int8" | "int" | "uint32" | "uint64" | "int128"
                | "uint128" => ("bigint", "int8", OID_INT8),
                "float32" | "real" | "float4" => ("real", "float4", OID_FLOAT4),
                "float64" | "double precision" | "double" | "float8" | "float" => {
                    ("double precision", "float8", OID_FLOAT8)
                }
                "boolean" | "bool" => ("boolean", "bool", OID_BOOL),
                "uuid" => ("uuid", "uuid", OID_UUID),
                "date" | "date32" => ("date", "date", OID_DATE),
                "interval" => ("interval", "interval", OID_INTERVAL),
                "bytea" => ("bytea", "bytea", OID_BYTEA),
                "oid" => ("oid", "oid", OID_OID),
                "name" => ("name", "name", OID_NAME),
                "regclass" => ("regclass", "regclass", OID_REGCLASS),
                _ => ("text", "text", OID_TEXT),
            }
        }
    };
    if array_depth > 0 {
        let (udt, arr_oid) = pg_scalar_or_array_to_array_oid(scalar.2);
        ("ARRAY", udt, arr_oid)
    } else {
        scalar
    }
}

fn strip_ci_wrapper<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let plen = prefix.len();
    if s.len() > plen + 1
        && s.is_char_boundary(plen)
        && s[..plen].eq_ignore_ascii_case(prefix)
        && s.as_bytes()[plen] == b'('
        && s.ends_with(')')
    {
        Some(&s[plen + 1..s.len() - 1])
    } else {
        None
    }
}

fn is_tuple_sql_type(raw: &str) -> bool {
    let mut s = raw.trim();
    while let Some(inner) = strip_ci_wrapper(s, "Nullable")
        .or_else(|| strip_ci_wrapper(s, "LowCardinality"))
        .or_else(|| strip_ci_wrapper(s, "Array"))
    {
        s = inner.trim();
    }
    let low = s.to_ascii_lowercase();
    low.starts_with("tuple(") || low == "tuple"
}

fn is_tuple_col_type(ct: &crate::storage::custom_tables::CustomColType) -> bool {
    use crate::storage::custom_tables::CustomColType;
    match ct {
        CustomColType::Nullable(inner)
        | CustomColType::LowCardinality(inner)
        | CustomColType::Array(inner) => is_tuple_col_type(inner),
        CustomColType::Tuple(_) => true,
        _ => false,
    }
}

fn is_nested_array_sql_type(raw: &str) -> bool {
    let mut s = raw.trim();
    let mut depth = 0usize;
    loop {
        if let Some(inner) = strip_ci_wrapper(s, "Nullable")
            .or_else(|| strip_ci_wrapper(s, "LowCardinality"))
        {
            s = inner.trim();
        } else if let Some(inner) = strip_ci_wrapper(s, "Array") {
            if is_tuple_sql_type(inner) {
                return false;
            }
            depth += 1;
            if depth >= 2 {
                return true;
            }
            s = inner.trim();
        } else if let Some(inner) = s.strip_suffix("[]") {
            let trimmed = inner.trim();
            if is_tuple_sql_type(trimmed) {
                return false;
            }
            depth += 1;
            if depth >= 2 {
                return true;
            }
            s = trimmed;
        } else {
            return false;
        }
    }
}

fn is_nested_array_col_type(ct: &crate::storage::custom_tables::CustomColType) -> bool {
    use crate::storage::custom_tables::CustomColType;
    fn inner_has_array(ct: &CustomColType) -> bool {
        match ct {
            CustomColType::Nullable(inner) | CustomColType::LowCardinality(inner) => {
                inner_has_array(inner)
            }
            CustomColType::Array(_) | CustomColType::Vector(_) => true,
            _ => false,
        }
    }
    match ct {
        CustomColType::Nullable(inner) | CustomColType::LowCardinality(inner) => {
            is_nested_array_col_type(inner)
        }
        CustomColType::Array(inner) => !is_tuple_col_type(inner) && inner_has_array(inner),
        _ => false,
    }
}

fn custom_col_type_to_pg(ct: &crate::storage::custom_tables::CustomColType) -> (&'static str, &'static str, u32, bool) {
    use crate::storage::custom_tables::CustomColType;
    match ct {
        CustomColType::Nullable(inner) => {
            let (dt, udt, oid, _) = custom_col_type_to_pg(inner);
            (dt, udt, oid, true)
        }
        CustomColType::LowCardinality(inner) => custom_col_type_to_pg(inner),
        CustomColType::Int8 | CustomColType::Int16 => ("smallint", "int2", OID_INT2, false),
        CustomColType::Int32 | CustomColType::UInt8 | CustomColType::UInt16 => {
            ("integer", "int4", OID_INT4, false)
        }
        CustomColType::Int64
        | CustomColType::UInt32
        | CustomColType::UInt64
        | CustomColType::Int128
        | CustomColType::UInt128 => ("bigint", "int8", OID_INT8, false),
        CustomColType::Float32 => ("real", "float4", OID_FLOAT4, false),
        CustomColType::Float64 => ("double precision", "float8", OID_FLOAT8, false),
        CustomColType::Decimal { .. } => ("numeric", "numeric", OID_NUMERIC, false),
        CustomColType::Bool => ("boolean", "bool", OID_BOOL, false),
        CustomColType::Uuid => ("uuid", "uuid", OID_UUID, false),
        CustomColType::Date | CustomColType::Date32 => ("date", "date", OID_DATE, false),
        CustomColType::DateTime(_)
        | CustomColType::DateTime64(_)
        | CustomColType::DateTime64Tz(_, _) => {
            ("timestamp with time zone", "timestamptz", OID_TIMESTAMPTZ, false)
        }
        CustomColType::Json | CustomColType::Dynamic | CustomColType::Map(_, _) => {
            ("jsonb", "jsonb", OID_JSONB, false)
        }
        CustomColType::FixedString(_) => ("character", "bpchar", OID_BPCHAR, false),
        CustomColType::Array(inner) => {
            if is_tuple_col_type(inner) {
                return ("ARRAY", "_jsonb", OID_JSONB_ARRAY, false);
            }
            let (_, _, elem_oid, _) = custom_col_type_to_pg(inner);
            let (udt, oid) = pg_scalar_or_array_to_array_oid(elem_oid);
            ("ARRAY", udt, oid, false)
        }
        CustomColType::Vector(_) => ("ARRAY", "_float4", OID_FLOAT4_ARRAY, false),
        _ => ("text", "text", OID_TEXT, false),
    }
}

fn pg_format_type_by_oid(oid: u32) -> &'static str {
    match oid {
        OID_BOOL => "boolean",
        OID_BYTEA => "bytea",
        OID_CHAR => "\"char\"",
        OID_NAME => "name",
        OID_INT8 => "bigint",
        OID_INT2 => "smallint",
        OID_INT4 => "integer",
        OID_REGPROC => "regproc",
        OID_TEXT => "text",
        OID_OID => "oid",
        OID_JSON => "json",
        OID_FLOAT4 => "real",
        OID_FLOAT8 => "double precision",
        OID_BOOL_ARRAY => "boolean[]",
        OID_INT2_ARRAY => "smallint[]",
        OID_INT4_ARRAY => "integer[]",
        OID_TEXT_ARRAY => "text[]",
        OID_VARCHAR_ARRAY => "character varying[]",
        OID_INT8_ARRAY => "bigint[]",
        OID_FLOAT4_ARRAY => "real[]",
        OID_FLOAT8_ARRAY => "double precision[]",
        OID_OID_ARRAY => "oid[]",
        OID_BPCHAR => "character",
        OID_VARCHAR => "character varying",
        OID_DATE => "date",
        OID_DATE_ARRAY => "date[]",
        OID_TIME => "time without time zone",
        OID_TIMESTAMP => "timestamp without time zone",
        OID_TIMESTAMP_ARRAY => "timestamp without time zone[]",
        OID_TIMESTAMPTZ => "timestamp with time zone",
        OID_TIMESTAMPTZ_ARRAY => "timestamp with time zone[]",
        OID_INTERVAL => "interval",
        OID_NUMERIC => "numeric",
        OID_NUMERIC_ARRAY => "numeric[]",
        OID_REGCLASS => "regclass",
        OID_UUID => "uuid",
        OID_UUID_ARRAY => "uuid[]",
        OID_JSONB => "jsonb",
        OID_JSONB_ARRAY => "jsonb[]",
        _ => "text",
    }
}

fn pg_typname_by_oid(oid: u32) -> &'static str {
    match oid {
        OID_BOOL => "bool",
        OID_BYTEA => "bytea",
        OID_CHAR => "char",
        OID_NAME => "name",
        OID_INT8 => "int8",
        OID_INT2 => "int2",
        OID_INT4 => "int4",
        OID_REGPROC => "regproc",
        OID_TEXT => "text",
        OID_OID => "oid",
        OID_JSON => "json",
        OID_FLOAT4 => "float4",
        OID_FLOAT8 => "float8",
        OID_BOOL_ARRAY => "_bool",
        OID_INT2_ARRAY => "_int2",
        OID_INT4_ARRAY => "_int4",
        OID_TEXT_ARRAY => "_text",
        OID_VARCHAR_ARRAY => "_varchar",
        OID_INT8_ARRAY => "_int8",
        OID_FLOAT4_ARRAY => "_float4",
        OID_FLOAT8_ARRAY => "_float8",
        OID_OID_ARRAY => "_oid",
        OID_BPCHAR => "bpchar",
        OID_VARCHAR => "varchar",
        OID_DATE => "date",
        OID_DATE_ARRAY => "_date",
        OID_TIME => "time",
        OID_TIMESTAMP => "timestamp",
        OID_TIMESTAMP_ARRAY => "_timestamp",
        OID_TIMESTAMPTZ => "timestamptz",
        OID_TIMESTAMPTZ_ARRAY => "_timestamptz",
        OID_INTERVAL => "interval",
        OID_NUMERIC => "numeric",
        OID_NUMERIC_ARRAY => "_numeric",
        OID_REGCLASS => "regclass",
        OID_UUID => "uuid",
        OID_UUID_ARRAY => "_uuid",
        OID_JSONB => "jsonb",
        OID_JSONB_ARRAY => "_jsonb",
        _ => "text",
    }
}

const MAX_PG_LIKE_PATTERN_CHARS: usize = 1024;
const MAX_PG_LIKE_VALUE_CHARS: usize = 4096;

enum PgRoleTableFilter {
    All,
    None,
    Restricted(std::collections::HashSet<String>),
}

impl PgRoleTableFilter {
    fn resolve(db: &TrajectDb, role: Option<&str>) -> Self {
        let Some(rname) = role else {
            return Self::All;
        };
        match db.role_table_scope(rname) {
            Ok(Some((true, _))) => Self::All,
            Ok(Some((false, allowed))) => {
                if allowed.contains("*") {
                    Self::All
                } else if allowed.is_empty() {
                    Self::None
                } else {
                    Self::Restricted(
                        allowed
                            .into_iter()
                            .map(|t| t.to_ascii_lowercase())
                            .collect(),
                    )
                }
            }
            // Fail-closed if role is missing or role store errors
            Ok(None) | Err(_) => Self::None,
        }
    }

    fn allows(&self, table_name: &str) -> bool {
        match self {
            Self::All => true,
            Self::None => false,
            Self::Restricted(set) => set.contains(&table_name.to_ascii_lowercase()),
        }
    }
}

struct PgCatalogAccess {
    role_filter: PgRoleTableFilter,
    explicit_allowed_tables: std::collections::HashSet<String>,
    role_name: Option<String>,
    is_admin: bool,
    tenant_values: Vec<String>,
    deny_all: bool,
}

impl PgCatalogAccess {
    fn resolve(db: &TrajectDb, role: Option<&str>) -> Self {
        let role_filter = PgRoleTableFilter::resolve(db, role);
        let Some(rn) = role else {
            return Self {
                role_filter,
                explicit_allowed_tables: std::collections::HashSet::new(),
                role_name: None,
                is_admin: true,
                tenant_values: Vec::new(),
                deny_all: false,
            };
        };
        let Ok(guard) = db.inner.read() else {
            return Self {
                role_filter: PgRoleTableFilter::None,
                explicit_allowed_tables: std::collections::HashSet::new(),
                role_name: Some(rn.to_string()),
                is_admin: false,
                tenant_values: Vec::new(),
                deny_all: true,
            };
        };
        let Ok(Some(rdef)) = guard.eval_lsm.get_role(rn) else {
            return Self {
                role_filter: PgRoleTableFilter::None,
                explicit_allowed_tables: std::collections::HashSet::new(),
                role_name: Some(rn.to_string()),
                is_admin: false,
                tenant_values: Vec::new(),
                deny_all: true,
            };
        };
        let is_admin = rdef.is_superuser || rdef.can_admin;
        let explicit_allowed_tables: std::collections::HashSet<String> = rdef
            .allowed_tables
            .iter()
            .map(|t| t.to_ascii_lowercase())
            .collect();
        let mut tenant_values = Vec::new();
        if !is_admin
            && let Ok(policies) = guard.eval_lsm.all_policies()
        {
            for p in policies {
                if p.role_name.eq_ignore_ascii_case(rn) {
                    let col = p.filter_column.trim().to_ascii_lowercase();
                    if matches!(
                        col.as_str(),
                        "project_id" | "tenant_id" | "org_id" | "workspace_id"
                    ) && !p.filter_value.trim().is_empty()
                        && !tenant_values
                            .iter()
                            .any(|v: &String| v.eq_ignore_ascii_case(p.filter_value.trim()))
                    {
                        tenant_values.push(p.filter_value.trim().to_string());
                    }
                }
            }
        }
        Self {
            role_filter,
            explicit_allowed_tables,
            role_name: Some(rdef.definition.role_name),
            is_admin,
            tenant_values,
            deny_all: false,
        }
    }

    fn allows_table(&self, table_name: &str) -> bool {
        !self.deny_all && self.role_filter.allows(table_name)
    }

    fn pick_tenant<'a>(&'a self, owner_tenant: Option<&str>) -> Option<&'a str> {
        if let Some(ot) = owner_tenant
            && let Some(hit) = self
                .tenant_values
                .iter()
                .find(|v| v.eq_ignore_ascii_case(ot))
        {
            return Some(hit.as_str());
        }
        self.tenant_values.first().map(String::as_str)
    }

    fn can_see_custom_table(
        &self,
        schema: &crate::storage::custom_tables::CustomTableSchema,
    ) -> bool {
        if !self.allows_table(&schema.name) {
            return false;
        }
        if self.is_admin {
            return true;
        }
        if schema.owner_role.is_some() || schema.tenant_scope.is_some() {
            let caller_tenant = self.pick_tenant(schema.tenant_scope.as_deref());
            schema
                .check_owner_access(self.role_name.as_deref(), self.is_admin, caller_tenant)
                .is_ok()
        } else {
            true
        }
    }

    fn can_see_mv(&self, mv: &crate::storage::materialized_views::MaterializedViewDef) -> bool {
        if !self.allows_table(&mv.name) {
            return false;
        }
        if self.is_admin {
            return true;
        }
        if mv.owner_role.is_some() || mv.tenant_scope.is_some() {
            let caller_tenant = self.pick_tenant(mv.tenant_scope.as_deref());
            mv.check_owner_access(self.role_name.as_deref(), self.is_admin, caller_tenant)
                .is_ok()
        } else {
            true
        }
    }

    /// Legacy materialized view visibility matching `executor.rs`: requires admin/superuser,
    /// matching `owner_role`, OR explicit inclusion of the view name in non-empty `allowed_tables`.
    fn can_see_legacy_mv(&self, mv: &crate::storage::backup::MaterializedView) -> bool {
        if self.deny_all {
            return false;
        }
        if self.is_admin {
            return true;
        }
        let mv_low = mv.name.to_ascii_lowercase();
        let owner_matches = match (mv.owner_role.as_deref(), self.role_name.as_deref()) {
            (Some(owner), Some(rn)) => owner.eq_ignore_ascii_case(rn),
            _ => false,
        };
        if owner_matches {
            return self.allows_table(&mv.name);
        }
        self.explicit_allowed_tables.contains(&mv_low)
    }
}

/// One compiled catalog `LIKE` pattern element (`TRA-118`).
#[derive(Clone, Copy)]
enum PgLikeTok {
    AnySeq,
    AnyOne,
    Lit(char),
}

/// Bounded 1D rolling DP SQL `LIKE`/`ILIKE` matcher (O(|pat|) memory, <= 2 KiB; zero OOM DoS).
///
/// `escape` is the `ESCAPE '<c>'` character (`TRA-118`). `None` means no escape character, so
/// `\` stays an ordinary character as on every Standard-SQL path. The escape is resolved before
/// ASCII case folding, so `ILIKE ... ESCAPE 'X'` still works; an escape character at the very end
/// of the pattern is a literal, as in the shared `codec::like` matcher.
fn pg_like_match(val: &str, pat: &str, case_insensitive: bool, escape: Option<char>) -> bool {
    if pat.chars().count() > MAX_PG_LIKE_PATTERN_CHARS
        || val.chars().count() > MAX_PG_LIKE_VALUE_CHARS
    {
        return false;
    }
    let fold = |c: char| if case_insensitive { c.to_ascii_lowercase() } else { c };
    let v: Vec<char> = val.chars().map(fold).collect();
    let mut p: Vec<PgLikeTok> = Vec::with_capacity(pat.len());
    let mut pat_chars = pat.chars();
    while let Some(c) = pat_chars.next() {
        if Some(c) == escape {
            p.push(PgLikeTok::Lit(fold(pat_chars.next().unwrap_or(c))));
        } else if c == '%' {
            p.push(PgLikeTok::AnySeq);
        } else if c == '_' {
            p.push(PgLikeTok::AnyOne);
        } else {
            p.push(PgLikeTok::Lit(fold(c)));
        }
    }
    let m = p.len();
    let mut prev = vec![false; m + 1];
    let mut curr = vec![false; m + 1];
    prev[0] = true;
    for j in 1..=m {
        if matches!(p[j - 1], PgLikeTok::AnySeq) {
            prev[j] = prev[j - 1];
        }
    }
    for &vc in &v {
        curr[0] = false;
        for j in 1..=m {
            curr[j] = match p[j - 1] {
                PgLikeTok::AnySeq => curr[j - 1] || prev[j],
                PgLikeTok::AnyOne => prev[j - 1],
                PgLikeTok::Lit(pc) => pc == vc && prev[j - 1],
            };
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[m]
}

/// Byte range of a top-level `ESCAPE` keyword in a catalog `LIKE` right-hand side (`TRA-118`):
/// outside quotes and parentheses, with whitespace, a quote or `)` before it and whitespace, a
/// quote or the end of the text after it (`'p' ESCAPE '#'`, `'p'ESCAPE'#'`, tabs, newlines).
fn find_catalog_like_escape_kw(rhs: &str) -> Option<(usize, usize)> {
    let bytes = rhs.as_bytes();
    let mut depth = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' && !in_dq {
            if in_sq && bytes.get(i + 1) == Some(&b'\'') {
                i += 2;
                continue;
            }
            in_sq = !in_sq;
            i += 1;
            continue;
        }
        if b == b'"' && !in_sq {
            in_dq = !in_dq;
            i += 1;
            continue;
        }
        if !in_sq && !in_dq {
            if b == b'(' {
                depth += 1;
            } else if b == b')' {
                depth = depth.saturating_sub(1);
            } else if depth == 0
                && i > 0
                && matches!(bytes[i - 1], b'\'' | b')' | b' ' | b'\t' | b'\n' | b'\r')
                && rhs
                    .get(i..i + 6)
                    .is_some_and(|w| w.eq_ignore_ascii_case("ESCAPE"))
                && bytes
                    .get(i + 6)
                    .is_none_or(|n| matches!(*n, b'\'' | b' ' | b'\t' | b'\n' | b'\r'))
            {
                return Some((i, i + 6));
            }
        }
        i += 1;
    }
    None
}

/// Split a catalog `LIKE` right-hand side into `(pattern, escape)` (`TRA-118`): `'pat'`,
/// `'pat' ESCAPE '<c>'`, `'pat' ESCAPE ''` (no escape) or `'pat' ESCAPE E'\\'`. The `ESCAPE`
/// clause is cut off before `::type` stripping and quote trimming, so it never leaks into the
/// pattern. Returns `None` for a malformed clause (escape that is not a string literal, or a
/// string longer than one character); callers then match no row instead of keeping every row.
fn split_catalog_like_rhs(rhs: &str) -> Option<(&str, Option<char>)> {
    let (pat_part, esc_part) = match find_catalog_like_escape_kw(rhs) {
        Some((kw_start, kw_end)) => (&rhs[..kw_start], Some(&rhs[kw_end..])),
        None => (rhs, None),
    };
    let (pat_raw, _) = strip_pg_type_cast(pat_part);
    let pat = pat_raw.trim().trim_matches('\'');
    let Some(esc_raw) = esc_part else {
        return Some((pat, None));
    };
    let (esc_nc, _) = strip_pg_type_cast(esc_raw);
    let esc_lit = esc_nc.trim();
    let (e_string, quoted) = match esc_lit.strip_prefix(['E', 'e']) {
        Some(rest) if rest.starts_with('\'') => (true, rest),
        _ => (false, esc_lit),
    };
    if quoted.len() < 2 || !quoted.starts_with('\'') || !quoted.ends_with('\'') {
        return None;
    }
    let mut decoded = String::new();
    let mut inner = quoted[1..quoted.len() - 1].chars();
    while let Some(c) = inner.next() {
        if c == '\'' {
            // Only a doubled `''` may appear inside the literal.
            if inner.next() != Some('\'') {
                return None;
            }
            decoded.push('\'');
        } else if e_string && c == '\\' {
            // `E'...'`: accept `\\` and `\'` only; any other escape sequence is rejected.
            match inner.next() {
                Some(n @ ('\\' | '\'')) => decoded.push(n),
                _ => return None,
            }
        } else {
            decoded.push(c);
        }
    }
    let mut esc_chars = decoded.chars();
    match (esc_chars.next(), esc_chars.next()) {
        (None, _) => Some((pat, None)),
        (Some(c), None) => Some((pat, Some(c))),
        _ => None,
    }
}

/// SQL schema tokens. Quoted identifiers are marked and literal contents are skipped.
fn pg_schema_tokens(sql: &str) -> Vec<(String, bool)> {
    let bytes = sql.as_bytes();
    let mut tokens: Vec<(String, bool)> = Vec::new(); // (token_text, is_quoted_or_ident)
    let mut i = 0usize;
    while i < bytes.len() {
        // Whitespace
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment `-- ...`
        if bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment `/* ... */`
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        // Escape string `E'...'`
        if matches!(bytes[i], b'E' | b'e')
            && bytes.get(i + 1) == Some(&b'\'')
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            tokens.push(("__LIT__".into(), false));
            continue;
        }
        // Single-quoted string literal
        if bytes[i] == b'\'' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            tokens.push(("__LIT__".into(), false));
            continue;
        }
        // Dollar-quoted literal
        if let Some(tag) = match_dollar_quote_tag(bytes, i) {
            i += tag.len();
            let mut closed = false;
            while i + tag.len() <= bytes.len() {
                if &bytes[i..i + tag.len()] == tag {
                    i += tag.len();
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                i = bytes.len();
            }
            tokens.push(("__LIT__".into(), false));
            continue;
        }
        // Double-quoted identifier `"foo"` (possibly followed by `."bar"`)
        if bytes[i] == b'"' {
            let mut ident = String::new();
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'"' {
                    if bytes.get(i + 1) == Some(&b'"') {
                        ident.push('"');
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    let ch = sql[i..].chars().next().unwrap();
                    ident.push(ch);
                    i += ch.len_utf8();
                }
            }
            tokens.push((ident, true));
            continue;
        }
        if bytes[i] == b'$' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            tokens.push((sql[start..i].to_string(), false));
            continue;
        }
        if matches!(bytes[i], b':' | b'=' | b'!' | b'<' | b'>') {
            let start = i;
            i += 1;
            if matches!(bytes.get(start..=i), Some(b"::" | b"<=" | b">=" | b"<>" | b"!=")) {
                i += 1;
            }
            tokens.push((sql[start..i].to_string(), false));
            continue;
        }
        // Punctuation tokens
        if matches!(bytes[i], b',' | b'(' | b')' | b';' | b'.' | b'[' | b']') {
            tokens.push(((bytes[i] as char).to_string(), false));
            i += 1;
            continue;
        }
        // The `*` of a qualified star, so `t.*` merges below into one `t.*` token. Without it
        // the merge takes the next token instead (`t.,` or `t.FROM`), and the `FROM` after a
        // trailing `t.*` is lost with its table. Any other `*` is still skipped.
        if bytes[i] == b'*' && tokens.last().is_some_and(|t| !t.1 && t.0 == ".") {
            tokens.push(("*".into(), false));
            i += 1;
            continue;
        }
        // Unquoted word / identifier
        if bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push((sql[start..i].to_string(), false));
            continue;
        }
        let ch = sql[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }

    // Recombine `schema . table` triples into `schema.table`
    let mut merged: Vec<(String, bool)> = Vec::with_capacity(tokens.len());
    let mut idx = 0usize;
    while idx < tokens.len() {
        if idx + 2 < tokens.len() && tokens[idx + 1].0 == "." {
            let mut combined = tokens[idx].0.clone();
            let mut is_q = tokens[idx].1;
            while idx + 2 < tokens.len() && tokens[idx + 1].0 == "." {
                combined.push('.');
                combined.push_str(&tokens[idx + 2].0);
                is_q |= tokens[idx + 2].1;
                idx += 2;
            }
            merged.push((combined, is_q));
            idx += 1;
        } else {
            merged.push(tokens[idx].clone());
            idx += 1;
        }
    }

    merged
}

/// Extract table identifiers referenced specifically in `FROM` / `JOIN` clauses (ignoring
/// single-quoted literals, dollar-quoted strings, and SQL comments so queries like
/// `WHERE output_text = 'pg_class'` are NEVER hijacked by catalog handlers).
fn extract_from_join_tables(sql: &str) -> Vec<String> {
    from_join_table_tokens(&pg_schema_tokens(sql))
}

fn from_join_table_tokens(merged: &[(String, bool)]) -> Vec<String> {
    let is_clause_stop = |tok: &str| -> bool {
        matches!(
            tok.to_ascii_uppercase().as_str(),
            "WHERE"
                | "GROUP"
                | "ORDER"
                | "HAVING"
                | "LIMIT"
                | "OFFSET"
                | "UNION"
                | "INTERSECT"
                | "EXCEPT"
                | "JOIN"
                | "INNER"
                | "LEFT"
                | "RIGHT"
                | "FULL"
                | "CROSS"
                | "NATURAL"
                | "ON"
                | "USING"
                | "FETCH"
                | "FOR"
                | "WINDOW"
                | ";"
                | ")"
        )
    };

    let mut tables = Vec::new();
    let mut k = 0usize;
    while k < merged.len() {
        let up = merged[k].0.to_ascii_uppercase();
        if !merged[k].1 && (up == "FROM" || up == "JOIN") {
            k += 1;
            loop {
                // Skip optional `ONLY`
                if k < merged.len() && !merged[k].1 && merged[k].0.eq_ignore_ascii_case("ONLY") {
                    k += 1;
                }
                if k >= merged.len() {
                    break;
                }
                let tok = &merged[k].0;
                if tok == "(" || tok == "__LIT__" || is_clause_stop(tok) {
                    break;
                }
                tables.push(tok.to_ascii_lowercase());
                k += 1;
                // Skip optional `[AS] alias`
                if k < merged.len() && !merged[k].1 && merged[k].0.eq_ignore_ascii_case("AS") {
                    k += 2;
                } else if k < merged.len()
                    && merged[k].0 != ","
                    && merged[k].0 != "("
                    && !is_clause_stop(&merged[k].0)
                {
                    k += 1;
                }
                // Comma-separated FROM list (`FROM pg_class c, pg_namespace n`)
                if up == "FROM" && k < merged.len() && merged[k].0 == "," {
                    k += 1;
                    continue;
                }
                break;
            }
        } else {
            k += 1;
        }
    }
    tables
}

/// Find the byte offset of the first top-level (unquoted, depth-0) SQL keyword (e.g. `FROM`, `WHERE`).
fn find_top_level_sql_keyword(sql: &str, keyword: &str) -> Option<usize> {
    let bytes = sql.as_bytes();
    let kw_len = keyword.len();
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == b'\'' || bytes[i] == b'"' || bytes[i] == b'`' {
            let q = bytes[i];
            i += 1;
            while i < bytes.len() {
                if bytes[i] == q {
                    if bytes.get(i + 1) == Some(&q) {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if let Some(tag) = match_dollar_quote_tag(bytes, i) {
            i += tag.len();
            let mut closed = false;
            while i + tag.len() <= bytes.len() {
                if &bytes[i..i + tag.len()] == tag {
                    i += tag.len();
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                i = bytes.len();
            }
            continue;
        }
        if bytes[i] == b'(' {
            depth += 1;
            i += 1;
            continue;
        }
        if bytes[i] == b')' {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if depth == 0 && i + kw_len <= bytes.len() {
            let prev_ok =
                i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let next_ok = i + kw_len == bytes.len()
                || !(bytes[i + kw_len].is_ascii_alphanumeric() || bytes[i + kw_len] == b'_');
            if prev_ok
                && next_ok
                && sql
                    .get(i..i + kw_len)
                    .is_some_and(|s| s.eq_ignore_ascii_case(keyword))
            {
                return Some(i);
            }
        }
        let ch = sql[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    None
}

fn split_top_level_commas(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    for ch in s.chars() {
        match ch {
            '\'' if !in_dq => {
                in_sq = !in_sq;
                cur.push(ch);
            }
            '"' if !in_sq => {
                in_dq = !in_dq;
                cur.push(ch);
            }
            '(' | '[' if !in_sq && !in_dq => {
                depth += 1;
                cur.push(ch);
            }
            ')' | ']' if !in_sq && !in_dq => {
                depth = depth.saturating_sub(1);
                cur.push(ch);
            }
            ',' if depth == 0 && !in_sq && !in_dq => {
                out.push(std::mem::take(&mut cur).trim().to_string());
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

const MAX_OUTER_PAREN_LAYERS: usize = 64;
const MAX_PG_TYPE_CAST_CHAIN: usize = 16;
const MAX_CATALOG_EXPR_DEPTH: usize = 32;

fn strip_outer_parens(mut s: &str) -> &str {
    for _ in 0..MAX_OUTER_PAREN_LAYERS {
        let t = s.trim();
        if t.starts_with('(') && t.ends_with(')') {
            let mut depth = 0i32;
            let mut wraps_all = true;
            for (idx, ch) in t.char_indices() {
                if ch == '(' {
                    depth += 1;
                } else if ch == ')' {
                    depth -= 1;
                    if depth == 0 && idx < t.len() - 1 {
                        wraps_all = false;
                        break;
                    }
                }
            }
            if wraps_all && depth == 0 {
                s = &t[1..t.len() - 1];
                continue;
            }
        }
        return t;
    }
    s.trim()
}

fn normalize_catalog_ident(raw: &str) -> String {
    let t = raw.trim().trim_matches('"').trim_matches('`');
    let last = t.rsplit('.').next().unwrap_or(t);
    last.trim()
        .trim_matches('"')
        .trim_matches('`')
        .to_ascii_lowercase()
}

fn strip_pg_type_cast(raw: &str) -> (&str, Option<&str>) {
    // Strip trailing PostgreSQL `::type` casts outside quotes/parens (e.g. `c.oid::int4`, `'r'::"char"`)
    let mut s = raw.trim();
    let mut last_cast: Option<&str> = None;
    for _ in 0..MAX_PG_TYPE_CAST_CHAIN {
        let bytes = s.as_bytes();
        let mut depth = 0usize;
        let mut in_sq = false;
        let mut in_dq = false;
        let mut found = None;
        let mut i = 0usize;
        while i + 1 < bytes.len() {
            match bytes[i] {
                b'\'' if !in_dq => {
                    in_sq = !in_sq;
                    i += 1;
                }
                b'"' if !in_sq => {
                    in_dq = !in_dq;
                    i += 1;
                }
                b'(' | b'[' if !in_sq && !in_dq => {
                    depth += 1;
                    i += 1;
                }
                b')' | b']' if !in_sq && !in_dq => {
                    depth = depth.saturating_sub(1);
                    i += 1;
                }
                b':' if !in_sq && !in_dq && depth == 0 && bytes[i + 1] == b':' => {
                    found = Some(i);
                    i += 2;
                }
                _ => i += 1,
            }
        }
        if let Some(pos) = found {
            let cast_ty = s[pos + 2..].trim();
            // Only a type name may follow the last `::`. In `4::int4 + 1` the text after it is
            // `int4 + 1`, so the cast is not trailing and the expression is left whole.
            if !is_pg_type_name(cast_ty) {
                break;
            }
            if last_cast.is_none() {
                last_cast = Some(cast_ty);
            }
            s = s[..pos].trim();
        } else {
            break;
        }
    }
    (s, last_cast)
}

/// Whether `ty`, the text after the last top-level `::`, can be a PostgreSQL type name rather than
/// a type name followed by more expression. Type names take many valid forms (`int4`,
/// `pg_catalog . int4`, `"my.schema"."a""b"`, `numeric (10, -2)`, `int4 []`, `double precision`,
/// `timestamp(3)with time zone`), so this only rejects text that cannot be part of one: at the top
/// level (outside double-quoted identifiers and brackets), an operator or punctuation character, a
/// string literal, a number, or an operator keyword. `int4 + 1`, `text = 'a'`, `int4 >= 4` and
/// `int4 AND b` are therefore not type names; every bare type name is.
fn is_pg_type_name(ty: &str) -> bool {
    const OPERATOR_KEYWORDS: &[&str] = &[
        "AND", "OR", "NOT", "IS", "ISNULL", "NOTNULL", "LIKE", "ILIKE", "SIMILAR", "IN",
        "BETWEEN", "COLLATE", "AT", "OVERLAPS", "ESCAPE", "AS", "FROM", "WHERE", "WHEN", "THEN",
        "ELSE", "END", "ASC", "DESC", "NULLS", "OVER", "FILTER", "WITHIN", "UNION", "EXCEPT",
        "INTERSECT", "LIMIT", "OFFSET", "ORDER", "GROUP", "HAVING", "ON", "USING", "JOIN",
        "FETCH", "FIRST", "NEXT", "ROW", "ROWS", "ONLY", "FOR", "NO", "KEY", "UPDATE", "SHARE",
        "NOWAIT", "SKIP", "LOCKED", "WINDOW", "RETURNING", "INTO", "SELECT", "VALUES", "CASE",
        "TABLESAMPLE", "LATERAL", "NATURAL", "CROSS", "INNER", "LEFT", "RIGHT", "FULL", "OUTER",
    ];
    let t = ty.trim();
    if t.is_empty() {
        return false;
    }
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut depth = 0usize;
    let mut chars = t.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            // Comments are whitespace in PostgreSQL. Block comments nest.
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut nesting = 1usize;
                while nesting > 0 {
                    match chars.next() {
                        Some('/') if chars.peek() == Some(&'*') => {
                            chars.next();
                            nesting += 1;
                        }
                        Some('*') if chars.peek() == Some(&'/') => {
                            chars.next();
                            nesting -= 1;
                        }
                        Some(_) => {}
                        None => return false,
                    }
                }
                words.extend((!word.is_empty()).then(|| std::mem::take(&mut word)));
            }
            '-' if chars.peek() == Some(&'-') => {
                for skipped in chars.by_ref() {
                    if skipped == '\n' {
                        break;
                    }
                }
                words.extend((!word.is_empty()).then(|| std::mem::take(&mut word)));
            }
            // `U&"..."` is a Unicode-escaped quoted identifier.
            '&' if word.eq_ignore_ascii_case("u") && chars.peek() == Some(&'"') => {
                word.clear();
            }
            '"' => {
                // A quoted identifier, with `""` as an escaped quote inside it.
                loop {
                    match chars.next() {
                        Some('"') if chars.peek() == Some(&'"') => {
                            chars.next();
                        }
                        Some('"') => break,
                        Some(_) => {}
                        None => return false,
                    }
                }
                word.push('"');
            }
            '(' | '[' => {
                depth += 1;
                words.extend((!word.is_empty()).then(|| std::mem::take(&mut word)));
            }
            ')' | ']' => {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
            }
            '\'' => return false,
            _ if depth > 0 => {}
            c if c.is_whitespace() || c == '.' => {
                words.extend((!word.is_empty()).then(|| std::mem::take(&mut word)));
            }
            // Unquoted identifiers may contain non-ASCII letters.
            c if c.is_alphanumeric() || c == '_' || c == '$' => word.push(c),
            _ => return false,
        }
    }
    words.extend((!word.is_empty()).then_some(word));
    depth == 0
        && !words.is_empty()
        && words.iter().all(|w| {
            !w.starts_with(|c: char| c.is_ascii_digit())
                && !OPERATOR_KEYWORDS.contains(&w.to_ascii_uppercase().as_str())
        })
}

fn parse_sql_string_list(raw: &str) -> Vec<String> {
    let (no_cast, _) = strip_pg_type_cast(raw);
    let trimmed = strip_outer_parens(no_cast);
    // Support `ARRAY['a', 'b']` and `'{a,b}'` in addition to `('a', 'b')`
    let up = trimmed.to_ascii_uppercase();
    if let Some(rest) = up.strip_prefix("ARRAY")
        && let Some(lb) = rest.find('[')
        && trimmed.ends_with(']')
    {
        let start = 5 + lb + 1;
        if start < trimmed.len() && trimmed.is_char_boundary(start) {
            let inner = &trimmed[start..trimmed.len() - 1];
            return split_top_level_commas(inner)
                .into_iter()
                .map(|s| {
                    let (v, _) = strip_pg_type_cast(&s);
                    v.trim().trim_matches('\'').to_string()
                })
                .filter(|s| !s.is_empty())
                .collect();
        }
    }
    if up.starts_with("CURRENT_SCHEMAS(") || up.starts_with("PG_CATALOG.CURRENT_SCHEMAS(") {
        let include_implicit = up.contains("TRUE");
        return if include_implicit {
            vec!["pg_catalog".into(), "public".into()]
        } else {
            vec!["public".into()]
        };
    }
    let unquoted = trimmed.trim_matches('\'');
    if unquoted.starts_with('{') && unquoted.ends_with('}') {
        let inner = &unquoted[1..unquoted.len() - 1];
        return inner
            .split(',')
            .map(|s| s.trim().trim_matches('"').trim_matches('\'').to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    split_top_level_commas(trimmed)
        .into_iter()
        .map(|s| {
            let (v, _) = strip_pg_type_cast(&s);
            v.trim().trim_matches('\'').to_string()
        })
        .filter(|s| !s.is_empty())
        .collect()
}

fn split_top_level_logical_op(expr: &str, op: &str) -> Vec<String> {
    let bytes = expr.as_bytes();
    let op_len = op.len();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' && !in_dq {
            if in_sq && bytes.get(i + 1) == Some(&b'\'') {
                i += 2;
                continue;
            }
            in_sq = !in_sq;
            i += 1;
            continue;
        }
        if b == b'"' && !in_sq {
            in_dq = !in_dq;
            i += 1;
            continue;
        }
        if !in_sq && !in_dq {
            if b == b'(' || b == b'[' {
                depth += 1;
                i += 1;
                continue;
            }
            if b == b')' || b == b']' {
                depth = depth.saturating_sub(1);
                i += 1;
                continue;
            }
            if depth == 0 && i + op_len <= bytes.len() {
                let prev_sep = i > 0
                    && (bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b')');
                let next_sep = i + op_len < bytes.len()
                    && (bytes[i + op_len].is_ascii_whitespace() || bytes[i + op_len] == b'(');
                if prev_sep
                    && next_sep
                    && expr
                        .get(i..i + op_len)
                        .is_some_and(|s| s.eq_ignore_ascii_case(op))
                {
                    let piece = expr[start..i].trim();
                    if !piece.is_empty() {
                        parts.push(piece.to_string());
                    }
                    start = i + op_len;
                    i += op_len;
                    continue;
                }
            }
        }
        let ch = expr[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    if start < expr.len() {
        let tail = expr[start..].trim();
        if !tail.is_empty() {
            parts.push(tail.to_string());
        }
    }
    parts
}

/// Find a top-level case-insensitive operator pattern outside quotes & parens (byte-safe).
fn find_top_level_pattern_ci(s: &str, pat: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let plen = pat.len();
    let mut depth = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' && !in_dq {
            if in_sq && bytes.get(i + 1) == Some(&b'\'') {
                i += 2;
                continue;
            }
            in_sq = !in_sq;
            i += 1;
            continue;
        }
        if b == b'"' && !in_sq {
            in_dq = !in_dq;
            i += 1;
            continue;
        }
        if !in_sq && !in_dq {
            if b == b'(' || b == b'[' {
                depth += 1;
                i += 1;
                continue;
            }
            if b == b')' || b == b']' {
                depth = depth.saturating_sub(1);
                i += 1;
                continue;
            }
            if depth == 0
                && i + plen <= bytes.len()
                && s.get(i..i + plen)
                    .is_some_and(|seg| seg.eq_ignore_ascii_case(pat))
            {
                return Some(i);
            }
        }
        let ch = s[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    None
}

fn find_catalog_col_idx(columns: &[String], expr: &str) -> Option<usize> {
    let (no_cast, _) = strip_pg_type_cast(expr);
    let col = normalize_catalog_ident(no_cast);
    columns.iter().position(|c| c.eq_ignore_ascii_case(&col))
}

fn eval_catalog_where_tri(
    columns: &[String],
    row: &[JsonValue],
    clause_raw: &str,
    depth: usize,
) -> Option<bool> {
    if depth >= MAX_CATALOG_EXPR_DEPTH {
        return None;
    }
    let clause = strip_outer_parens(clause_raw);
    if clause.is_empty() {
        return Some(true);
    }

    // 1. Recursive top-level `OR`
    let or_parts = split_top_level_logical_op(clause, "OR");
    if or_parts.len() > 1 {
        let mut saw_none = false;
        for part in &or_parts {
            match eval_catalog_where_tri(columns, row, part, depth + 1) {
                Some(true) => return Some(true),
                Some(false) => {}
                None => saw_none = true,
            }
        }
        return if saw_none { None } else { Some(false) };
    }

    // 2. Recursive top-level `AND`
    let and_parts = split_top_level_logical_op(clause, "AND");
    if and_parts.len() > 1 {
        let mut saw_true = false;
        for part in &and_parts {
            match eval_catalog_where_tri(columns, row, part, depth + 1) {
                Some(false) => return Some(false),
                Some(true) => saw_true = true,
                None => {}
            }
        }
        return if saw_true { Some(true) } else { None };
    }

    // 3. Leading `NOT <expr>` (e.g. `NOT attisdropped`, `NOT a.attisdropped`, `NOT (nspname = 'pg_catalog')`)
    if clause.len() >= 4
        && clause.get(..3).is_some_and(|p| p.eq_ignore_ascii_case("NOT"))
        && clause
            .as_bytes()
            .get(3)
            .is_some_and(|b| b.is_ascii_whitespace() || *b == b'(')
    {
        let inner = clause[3..].trim();
        return eval_catalog_where_tri(columns, row, inner, depth + 1).map(|b| !b);
    }

    // 4. Visibility / privilege helper predicates (`pg_table_is_visible(...)`, etc.)
    let up = clause.to_ascii_uppercase();
    if up.starts_with("PG_TABLE_IS_VISIBLE(")
        || up.starts_with("PG_CATALOG.PG_TABLE_IS_VISIBLE(")
        || up.starts_with("PG_TYPE_IS_VISIBLE(")
        || up.starts_with("PG_CATALOG.PG_TYPE_IS_VISIBLE(")
        || up.starts_with("PG_FUNCTION_IS_VISIBLE(")
        || up.starts_with("HAS_TABLE_PRIVILEGE(")
        || up.starts_with("HAS_SCHEMA_PRIVILEGE(")
    {
        return Some(true);
    }

    // 5. `col IS NOT NULL` / `col IS NULL`
    if let Some(pos) = find_top_level_pattern_ci(clause, " IS NOT NULL") {
        let ci = find_catalog_col_idx(columns, &clause[..pos])?;
        return Some(!matches!(row[ci], JsonValue::Null));
    }
    if let Some(pos) = find_top_level_pattern_ci(clause, " IS NULL") {
        let ci = find_catalog_col_idx(columns, &clause[..pos])?;
        return Some(matches!(row[ci], JsonValue::Null));
    }

    // 6. `col NOT ILIKE '...'` / `col NOT LIKE '...'` (MUST be checked BEFORE `ILIKE` / `LIKE`!)
    //    Each accepts an optional `ESCAPE '<c>'` clause (`TRA-118`). A malformed `ESCAPE` clause
    //    makes the predicate false for LIKE and NOT LIKE alike (like the oversize guards), so
    //    it can never fall through to `None`, which `catalog_row_matches_predicate` keeps.
    if let Some(pos) = find_top_level_pattern_ci(clause, " NOT ILIKE ") {
        let ci = find_catalog_col_idx(columns, &clause[..pos])?;
        let Some((pat, esc)) = split_catalog_like_rhs(&clause[pos + 11..]) else {
            return Some(false);
        };
        if pat.chars().count() > MAX_PG_LIKE_PATTERN_CHARS {
            return Some(false);
        }
        let cell = format_text_cell(&row[ci]);
        return Some(!pg_like_match(&cell, pat, true, esc));
    }
    if let Some(pos) = find_top_level_pattern_ci(clause, " NOT LIKE ") {
        let ci = find_catalog_col_idx(columns, &clause[..pos])?;
        let Some((pat, esc)) = split_catalog_like_rhs(&clause[pos + 10..]) else {
            return Some(false);
        };
        if pat.chars().count() > MAX_PG_LIKE_PATTERN_CHARS {
            return Some(false);
        }
        let cell = format_text_cell(&row[ci]);
        return Some(!pg_like_match(&cell, pat, false, esc));
    }
    if let Some(pos) = find_top_level_pattern_ci(clause, " ILIKE ") {
        let ci = find_catalog_col_idx(columns, &clause[..pos])?;
        let Some((pat, esc)) = split_catalog_like_rhs(&clause[pos + 7..]) else {
            return Some(false);
        };
        let cell = format_text_cell(&row[ci]);
        return Some(pg_like_match(&cell, pat, true, esc));
    }
    if let Some(pos) = find_top_level_pattern_ci(clause, " LIKE ") {
        let ci = find_catalog_col_idx(columns, &clause[..pos])?;
        let Some((pat, esc)) = split_catalog_like_rhs(&clause[pos + 6..]) else {
            return Some(false);
        };
        let cell = format_text_cell(&row[ci]);
        return Some(pg_like_match(&cell, pat, false, esc));
    }

    // 7. `col NOT IN (...)` / `col IN (...)`
    if let Some(pos) = find_top_level_pattern_ci(clause, " NOT IN ") {
        let ci = find_catalog_col_idx(columns, &clause[..pos])?;
        let vals = parse_sql_string_list(&clause[pos + 8..]);
        let cell = format_text_cell(&row[ci]);
        return Some(!vals.iter().any(|v| v == &cell));
    }
    if let Some(pos) = find_top_level_pattern_ci(clause, " IN ") {
        let ci = find_catalog_col_idx(columns, &clause[..pos])?;
        let vals = parse_sql_string_list(&clause[pos + 4..]);
        let cell = format_text_cell(&row[ci]);
        return Some(vals.iter().any(|v| v == &cell));
    }

    // 8. `col != ALL(...)` / `col <> ALL(...)` / `col = ANY(...)`
    if let Some(pos) = find_top_level_pattern_ci(clause, "!=")
        .or_else(|| find_top_level_pattern_ci(clause, "<>"))
    {
        let lhs = &clause[..pos];
        let rhs = clause[pos + 2..].trim();
        let rhs_up = rhs.to_ascii_uppercase();
        if let Some(inner) = strip_ci_wrapper(rhs, "ALL") {
            let ci = find_catalog_col_idx(columns, lhs)?;
            let vals = parse_sql_string_list(inner);
            let cell = format_text_cell(&row[ci]);
            return Some(!vals.iter().any(|v| v == &cell));
        }
        if rhs_up.starts_with("ANY(") && rhs.ends_with(')') {
            let ci = find_catalog_col_idx(columns, lhs)?;
            let vals = parse_sql_string_list(&rhs[4..rhs.len() - 1]);
            let cell = format_text_cell(&row[ci]);
            return Some(vals.iter().any(|v| v != &cell));
        }
        let (rhs_nc, _) = strip_pg_type_cast(rhs);
        let rhs_t = rhs_nc.trim();
        if !rhs_t.starts_with('\'')
            && rhs_t.parse::<i64>().is_err()
            && !rhs_t.eq_ignore_ascii_case("true")
            && !rhs_t.eq_ignore_ascii_case("false")
        {
            return None;
        }
        let ci = find_catalog_col_idx(columns, lhs)?;
        let target = rhs_t.trim_matches('\'');
        let cell = format_text_cell(&row[ci]);
        let eq = cell == target
            || (target.eq_ignore_ascii_case("true") && cell == "t")
            || (target.eq_ignore_ascii_case("false") && cell == "f");
        return Some(!eq);
    }

    // 9. Ordered comparisons (`>=`, `<=`, `>`, `<`) — critical for `attnum > 0`, `oid > 16384`!
    for op in [">=", "<=", ">", "<"] {
        if let Some(pos) = find_top_level_pattern_ci(clause, op) {
            let lhs = &clause[..pos];
            let rhs = clause[pos + op.len()..].trim();
            let (rhs_nc, _) = strip_pg_type_cast(rhs);
            let rhs_t = rhs_nc.trim().trim_matches('\'');
            let ci = find_catalog_col_idx(columns, lhs)?;
            let cell_str = format_text_cell(&row[ci]);
            let cmp = if let (Ok(a), Ok(b)) = (cell_str.parse::<f64>(), rhs_t.parse::<f64>()) {
                a.partial_cmp(&b)?
            } else {
                cell_str.as_str().cmp(rhs_t)
            };
            return Some(match op {
                ">=" => cmp.is_ge(),
                "<=" => cmp.is_le(),
                ">" => cmp.is_gt(),
                "<" => cmp.is_lt(),
                _ => true,
            });
        }
    }

    // 9b. PostgreSQL regex operators (`OPERATOR(pg_catalog.~)`, `~`, `~*`, `!~`, `!~*`),
    //     used by `psql \d` / `\d+` relation lookups such as
    //     `c.relname OPERATOR(pg_catalog.~) '^(spans)$' COLLATE pg_catalog.default`.
    for (op_pat, case_insensitive, negate) in [
        (" OPERATOR(pg_catalog.!~*) ", true, true),
        (" OPERATOR(pg_catalog.!~) ", false, true),
        (" OPERATOR(pg_catalog.~*) ", true, false),
        (" OPERATOR(pg_catalog.~) ", false, false),
        (" !~* ", true, true),
        (" !~ ", false, true),
        (" ~* ", true, false),
        (" ~ ", false, false),
    ] {
        if let Some(pos) = find_top_level_pattern_ci(clause, op_pat) {
            let ci = find_catalog_col_idx(columns, &clause[..pos])?;
            let mut rhs = clause[pos + op_pat.len()..].trim();
            if let Some(col_pos) = find_top_level_pattern_ci(rhs, " COLLATE ") {
                rhs = rhs[..col_pos].trim();
            }
            let (rhs_nc, _) = strip_pg_type_cast(rhs);
            let rhs_t = rhs_nc.trim();
            if !rhs_t.starts_with('\'') || !rhs_t.ends_with('\'') || rhs_t.len() < 2 {
                return None;
            }
            let pat_raw = rhs_t[1..rhs_t.len() - 1].replace("''", "'");
            let cell = format_text_cell(&row[ci]);
            let matched = crate::query::regex::LinearRegex::compile(&pat_raw, case_insensitive)
                .map(|re| re.is_match(&cell))
                .unwrap_or(false);
            return Some(if negate { !matched } else { matched });
        }
    }

    // 10. `col = ANY(...)` / `col = literal`
    if let Some(pos) = find_top_level_pattern_ci(clause, "=") {
        let lhs = &clause[..pos];
        let rhs = clause[pos + 1..].trim();
        if let Some(inner) = strip_ci_wrapper(rhs, "ANY") {
            let ci = find_catalog_col_idx(columns, lhs)?;
            let vals = parse_sql_string_list(inner);
            let cell = format_text_cell(&row[ci]);
            return Some(vals.iter().any(|v| v == &cell));
        }
        let (rhs_nc, _) = strip_pg_type_cast(rhs);
        let rhs_trim = rhs_nc.trim();
        // Skip join predicates like `c.relnamespace = n.oid` (non-literal RHS)
        if !rhs_trim.starts_with('\'')
            && rhs_trim.parse::<i64>().is_err()
            && !rhs_trim.eq_ignore_ascii_case("true")
            && !rhs_trim.eq_ignore_ascii_case("false")
        {
            return None;
        }
        let ci = find_catalog_col_idx(columns, lhs)?;
        let target = rhs_trim.trim_matches('\'');
        let cell = format_text_cell(&row[ci]);
        return Some(
            cell == target
                || (target.eq_ignore_ascii_case("true") && cell == "t")
                || (target.eq_ignore_ascii_case("false") && cell == "f"),
        );
    }

    // 11. Bare boolean column predicate (e.g. `a.attisdropped`, `i.indisprimary`, `t.typisdefined`)
    if let Some(ci) = find_catalog_col_idx(columns, clause) {
        return match &row[ci] {
            JsonValue::Bool(b) => Some(*b),
            JsonValue::String(s) if s == "t" || s.eq_ignore_ascii_case("true") => Some(true),
            JsonValue::String(s) if s == "f" || s.eq_ignore_ascii_case("false") => Some(false),
            _ => None,
        };
    }

    None
}

fn catalog_row_matches_predicate(
    columns: &[String],
    row: &[JsonValue],
    where_clause: &str,
) -> bool {
    eval_catalog_where_tri(columns, row, where_clause, 0).unwrap_or(true)
}

#[test]
fn tra118_catalog_like_escape_clause() {
    // TRA-118: the pgwire catalog filter must honour `ESCAPE '<c>'` instead of keeping
    // " ESCAPE '#'" inside the pattern, and keep `\` literal when no ESCAPE is given.
    let columns = vec!["relname".to_string()];
    let fixtures = ["100%", r"100\x", "a_b", "axb"];
    let matching = |clause: &str| -> Vec<&'static str> {
        fixtures
            .iter()
            .copied()
            .filter(|v| {
                catalog_row_matches_predicate(
                    &columns,
                    &[JsonValue::String((*v).to_string())],
                    clause,
                )
            })
            .collect()
    };
    let cases: [(&str, Vec<&str>); 20] = [
        ("relname LIKE 'a#_b' ESCAPE '#'", vec!["a_b"]),
        ("relname LIKE '100#%' ESCAPE '#'", vec!["100%"]),
        ("relname NOT LIKE 'a#_b' ESCAPE '#'", vec!["100%", r"100\x", "axb"]),
        ("relname ILIKE 'A#_B' ESCAPE '#'", vec!["a_b"]),
        ("relname NOT ILIKE 'A#_B' ESCAPE '#'", vec!["100%", r"100\x", "axb"]),
        // Keyword spacing and case variants.
        ("relname LIKE 'a#_b'ESCAPE'#'", vec!["a_b"]),
        ("relname LIKE 'a#_b'\tESCAPE\n'#'", vec!["a_b"]),
        ("relname like 'a#_b' escape '#'", vec!["a_b"]),
        // The escape is resolved before ILIKE case folding.
        ("relname ILIKE 'aX_b' ESCAPE 'X'", vec!["a_b"]),
        // No ESCAPE: backslash is an ordinary character (Standard SQL, docs/sql/functions-scalar.md).
        (r"relname LIKE '100\%'", vec![r"100\x"]),
        (r"relname LIKE 'a\_b'", vec![]),
        // Empty ESCAPE disables escaping; explicit backslash escapes, plain and E'' strings.
        ("relname LIKE 'a_b' ESCAPE ''", vec!["a_b", "axb"]),
        (r"relname LIKE '100\%' ESCAPE '\'", vec!["100%"]),
        (r"relname LIKE 'a\_b' ESCAPE E'\\'", vec!["a_b"]),
        // An `ESCAPE` word inside the pattern literal is not a clause.
        ("relname NOT LIKE '% ESCAPE %'", fixtures.to_vec()),
        (
            "relname LIKE 'a#_b' ESCAPE '#' OR relname LIKE '100#%' ESCAPE '#'",
            vec!["100%", "a_b"],
        ),
        // Malformed ESCAPE clauses match no row for LIKE and NOT LIKE alike (never kept).
        ("relname LIKE 'a#_b' ESCAPE '##'", vec![]),
        ("relname NOT LIKE 'a#_b' ESCAPE '##'", vec![]),
        ("relname NOT ILIKE 'a#_b' ESCAPE", vec![]),
        ("relname LIKE 'a#_b' ESCAPE relname", vec![]),
    ];
    for (clause, expected) in cases {
        assert_eq!(matching(clause), expected, "catalog filter `{clause}`");
    }
}

/// Split a SELECT projection item into `(expr_without_alias, optional_alias)` safely at depth 0
/// (never splits inside `CAST(x AS text)` or `format_type(a, b)`!).
fn split_select_item_alias(item: &str) -> (&str, Option<String>) {
    let trimmed = item.trim();
    let bytes = trimmed.as_bytes();
    let mut depth = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut last_as: Option<usize> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' && !in_dq {
            if in_sq && bytes.get(i + 1) == Some(&b'\'') {
                i += 2;
                continue;
            }
            in_sq = !in_sq;
            i += 1;
            continue;
        }
        if b == b'"' && !in_sq {
            in_dq = !in_dq;
            i += 1;
            continue;
        }
        if !in_sq && !in_dq {
            if b == b'(' || b == b'[' {
                depth += 1;
                i += 1;
                continue;
            }
            if b == b')' || b == b']' {
                depth = depth.saturating_sub(1);
                i += 1;
                continue;
            }
            if depth == 0
                && i + 4 <= bytes.len()
                && bytes[i].is_ascii_whitespace()
                && trimmed
                    .get(i + 1..i + 3)
                    .is_some_and(|s| s.eq_ignore_ascii_case("AS"))
                && bytes[i + 3].is_ascii_whitespace()
            {
                last_as = Some(i);
            }
        }
        let ch = trimmed[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    if let Some(ap) = last_as
        && trimmed.is_char_boundary(ap)
        && trimmed.is_char_boundary(ap + 4)
    {
        let expr = trimmed[..ap].trim();
        let alias = trimmed[ap + 4..]
            .trim()
            .trim_matches('"')
            .trim_matches('`')
            .to_string();
        if !alias.is_empty() {
            return (expr, Some(alias));
        }
    }
    // Check bare trailing identifier alias (e.g., `t.oid typoid`, `format_type(a.atttypid, a.atttypmod) typ`)
    // Only when there's top-level whitespace separating expr from a simple identifier (and not `END` / `NULL` / `TRUE` / `FALSE`).
    let mut last_ws: Option<usize> = None;
    depth = 0;
    in_sq = false;
    in_dq = false;
    i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' && !in_dq {
            in_sq = !in_sq;
            i += 1;
            continue;
        }
        if b == b'"' && !in_sq {
            in_dq = !in_dq;
            i += 1;
            continue;
        }
        if !in_sq && !in_dq {
            if b == b'(' || b == b'[' {
                depth += 1;
            } else if b == b')' || b == b']' {
                depth = depth.saturating_sub(1);
            } else if depth == 0 && b.is_ascii_whitespace() {
                last_ws = Some(i);
            }
        }
        let ch = trimmed[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    if let Some(ws) = last_ws
        && trimmed.is_char_boundary(ws)
    {
        let left = trimmed[..ws].trim_end();
        let right = trimmed[ws..].trim();
        let right_unq = right.trim_matches('"').trim_matches('`');
        let left_ends_op = left.ends_with('+')
            || left.ends_with('-')
            || left.ends_with('*')
            || left.ends_with('/')
            || left.ends_with('=')
            || left.ends_with('|')
            || left.ends_with(':')
            || left.ends_with(',');
        let right_is_quoted = (right.starts_with('"') && right.ends_with('"') && right.len() >= 2)
            || (right.starts_with('`') && right.ends_with('`') && right.len() >= 2);
        let right_is_simple_ident = !right_unq.is_empty()
            && (right_is_quoted
                || ((right_unq.as_bytes()[0].is_ascii_alphabetic() || right_unq.as_bytes()[0] == b'_')
                    && right_unq
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    && !matches!(
                        right_unq.to_ascii_uppercase().as_str(),
                        "END"
                            | "NULL"
                            | "TRUE"
                            | "FALSE"
                            | "AND"
                            | "OR"
                            | "NOT"
                            | "THEN"
                            | "ELSE"
                            | "WHEN"
                    )));
        if !left.is_empty() && !left_ends_op && right_is_simple_ident {
            return (left, Some(right_unq.to_string()));
        }
    }
    (trimmed, None)
}

/// `s` with every SQL comment outside quotes replaced by one space. Block comments nest, as in
/// PostgreSQL. An unterminated block comment runs to the end of the text.
fn strip_sql_comments(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    let mut quote: Option<char> = None;
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            out.push(c);
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' => {
                quote = Some(c);
                out.push(c);
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut nesting = 1usize;
                while nesting > 0 {
                    match chars.next() {
                        Some('/') if chars.peek() == Some(&'*') => {
                            chars.next();
                            nesting += 1;
                        }
                        Some('*') if chars.peek() == Some(&'/') => {
                            chars.next();
                            nesting -= 1;
                        }
                        Some(_) => {}
                        None => break,
                    }
                }
                out.push(' ');
            }
            '-' if chars.peek() == Some(&'-') => {
                for skipped in chars.by_ref() {
                    if skipped == '\n' {
                        break;
                    }
                }
                out.push(' ');
            }
            _ => out.push(c),
        }
    }
    out
}

fn pg_cast_type_to_oid(cast_ty: &str) -> u32 {
    let no_comments = strip_sql_comments(cast_ty);
    let clean = no_comments.trim().trim_matches('"');
    let (_, _, oid) = ch_or_sql_type_to_pg(clean);
    oid
}

const MAX_CATALOG_CASE_BRANCHES: usize = 64;

enum CatalogProjExpr {
    Column(usize, Option<u32>),
    FormatType,
    PgGetUserbyid,
    AlwaysTrue,
    Literal(JsonValue),
    Coalesce(Vec<CatalogProjExpr>),
    SimpleCase {
        operand: Box<CatalogProjExpr>,
        when_then: Vec<(CatalogProjExpr, CatalogProjExpr)>,
        else_expr: Option<Box<CatalogProjExpr>>,
    },
    CountStar,
    NullFallback,
}

fn compile_catalog_simple_case(
    expr_clean: &str,
    columns: &[String],
    col_oids: &[u32],
    depth: usize,
) -> Option<(CatalogProjExpr, u32)> {
    if depth >= MAX_CATALOG_EXPR_DEPTH {
        return None;
    }
    let after_case = expr_clean.get(..4)?.eq_ignore_ascii_case("CASE").then(|| {
        let rest = &expr_clean[4..];
        rest.as_bytes()
            .first()
            .copied()
            .is_some_and(|b| b.is_ascii_whitespace())
            .then_some(rest)
    })??;
    let body_trimmed = after_case.trim();
    if body_trimmed.len() < 4 {
        return None;
    }
    let end_start = body_trimmed.len() - 3;
    if !body_trimmed.is_char_boundary(end_start)
        || !body_trimmed[end_start..].eq_ignore_ascii_case("END")
        || !body_trimmed.as_bytes()[end_start - 1].is_ascii_whitespace()
    {
        return None;
    }
    let body = body_trimmed[..end_start].trim();
    if find_top_level_sql_keyword(body, "CASE").is_some() {
        return None;
    }
    let first_when = find_top_level_sql_keyword(body, "WHEN")?;
    let operand_raw = body.get(..first_when)?.trim();
    if operand_raw.is_empty() {
        return None;
    }
    let (operand, _, _) =
        compile_catalog_proj_expr(operand_raw, columns, col_oids, depth + 1);
    let mut rest = body.get(first_when..)?;
    let mut when_then: Vec<(CatalogProjExpr, CatalogProjExpr)> = Vec::new();
    let mut else_expr: Option<CatalogProjExpr> = None;
    let mut result_oid: Option<u32> = None;

    while let Some(after_when) = rest
        .get(..4)
        .filter(|kw| kw.eq_ignore_ascii_case("WHEN"))
        .and_then(|_| rest.get(4..))
    {
        if when_then.len() >= MAX_CATALOG_CASE_BRANCHES {
            return None;
        }
        let after_when = after_when.trim_start();
        let then_pos = find_top_level_sql_keyword(after_when, "THEN")?;
        let when_raw = after_when.get(..then_pos)?.trim();
        let after_then = after_when.get(then_pos + 4..)?.trim_start();

        let next_when = find_top_level_sql_keyword(after_then, "WHEN");
        let next_else = find_top_level_sql_keyword(after_then, "ELSE");

        let (then_raw, next_rest, is_else) = match (next_when, next_else) {
            (Some(w), Some(e)) if e < w => return None,
            (Some(w), _) => (after_then.get(..w)?.trim(), after_then.get(w..)?, false),
            (None, Some(e)) => (after_then.get(..e)?.trim(), after_then.get(e + 4..)?, true),
            (None, None) => (after_then.trim(), "", false),
        };
        if when_raw.is_empty() || then_raw.is_empty() {
            return None;
        }
        let (when_e, _, _) =
            compile_catalog_proj_expr(when_raw, columns, col_oids, depth + 1);
        let (then_e, _, then_oid) =
            compile_catalog_proj_expr(then_raw, columns, col_oids, depth + 1);
        if result_oid.is_none() {
            result_oid = Some(then_oid);
        }
        when_then.push((when_e, then_e));

        if is_else {
            let else_raw = next_rest.trim();
            if else_raw.is_empty() {
                return None;
            }
            let (ee, _, else_oid) =
                compile_catalog_proj_expr(else_raw, columns, col_oids, depth + 1);
            if result_oid.is_none() {
                result_oid = Some(else_oid);
            }
            else_expr = Some(ee);
            break;
        }
        rest = next_rest;
    }

    if when_then.is_empty() {
        return None;
    }
    Some((
        CatalogProjExpr::SimpleCase {
            operand: Box::new(operand),
            when_then,
            else_expr: else_expr.map(Box::new),
        },
        result_oid.unwrap_or(OID_TEXT),
    ))
}

fn catalog_json_eq(lhs: &JsonValue, rhs: &JsonValue) -> bool {
    match (lhs, rhs) {
        (JsonValue::String(a), JsonValue::String(b)) => a == b,
        (JsonValue::Int(a), JsonValue::Int(b)) => a == b,
        (JsonValue::Bool(a), JsonValue::Bool(b)) => a == b,
        (JsonValue::Float(a), JsonValue::Float(b)) => a == b,
        _ => format_text_cell(lhs) == format_text_cell(rhs),
    }
}

fn compile_catalog_proj_expr(
    raw_expr: &str,
    columns: &[String],
    col_oids: &[u32],
    depth: usize,
) -> (CatalogProjExpr, String, u32) {
    if depth >= MAX_CATALOG_EXPR_DEPTH {
        return (CatalogProjExpr::NullFallback, "?column?".into(), OID_TEXT);
    }
    let (expr_part, alias_opt) = split_select_item_alias(raw_expr);
    let (expr_nc, cast_opt) = strip_pg_type_cast(expr_part);
    let cast_oid = cast_opt.map(pg_cast_type_to_oid);
    let expr_clean = strip_outer_parens(expr_nc);
    let expr_up = expr_clean.to_ascii_uppercase();

    // `COUNT(*)` / `COUNT(1)`
    if expr_up == "COUNT(*)" || expr_up == "COUNT(1)" {
        return (
            CatalogProjExpr::CountStar,
            alias_opt.unwrap_or_else(|| "count".into()),
            cast_oid.unwrap_or(OID_INT8),
        );
    }

    // `format_type(a.atttypid, a.atttypmod)`
    if expr_up.starts_with("FORMAT_TYPE(") || expr_up.starts_with("PG_CATALOG.FORMAT_TYPE(") {
        return (
            CatalogProjExpr::FormatType,
            alias_opt.unwrap_or_else(|| "format_type".into()),
            cast_oid.unwrap_or(OID_TEXT),
        );
    }

    // `pg_get_userbyid(...)`
    if expr_up.starts_with("PG_GET_USERBYID(") || expr_up.starts_with("PG_CATALOG.PG_GET_USERBYID(")
    {
        return (
            CatalogProjExpr::PgGetUserbyid,
            alias_opt.unwrap_or_else(|| "pg_get_userbyid".into()),
            cast_oid.unwrap_or(OID_TEXT),
        );
    }

    // `pg_table_is_visible(...)`, `pg_type_is_visible(...)`, `has_table_privilege(...)`
    if expr_up.starts_with("PG_TABLE_IS_VISIBLE(")
        || expr_up.starts_with("PG_CATALOG.PG_TABLE_IS_VISIBLE(")
        || expr_up.starts_with("PG_TYPE_IS_VISIBLE(")
        || expr_up.starts_with("PG_CATALOG.PG_TYPE_IS_VISIBLE(")
        || expr_up.starts_with("HAS_TABLE_PRIVILEGE(")
        || expr_up.starts_with("HAS_SCHEMA_PRIVILEGE(")
    {
        let def_name = expr_clean
            .split('(')
            .next()
            .unwrap_or("bool")
            .rsplit('.')
            .next()
            .unwrap_or("bool")
            .to_ascii_lowercase();
        return (
            CatalogProjExpr::AlwaysTrue,
            alias_opt.unwrap_or(def_name),
            cast_oid.unwrap_or(OID_BOOL),
        );
    }

    // `COALESCE(a, b, ...)`
    if let Some(inner) = strip_ci_wrapper(expr_clean, "COALESCE") {
        let sub_items = split_top_level_commas(inner);
        let mut compiled = Vec::with_capacity(sub_items.len());
        let mut first_oid = OID_TEXT;
        for (i, sub) in sub_items.iter().enumerate() {
            let (ce, _, oid) = compile_catalog_proj_expr(sub, columns, col_oids, depth + 1);
            if i == 0 {
                first_oid = oid;
            }
            compiled.push(ce);
        }
        return (
            CatalogProjExpr::Coalesce(compiled),
            alias_opt.unwrap_or_else(|| "coalesce".into()),
            cast_oid.unwrap_or(first_oid),
        );
    }

    // Simple `CASE <operand> WHEN <val> THEN <res> ... [ELSE <res>] END` (e.g. psql `\dt` `relkind` mapping)
    if let Some((case_expr, case_oid)) =
        compile_catalog_simple_case(expr_clean, columns, col_oids, depth)
    {
        return (
            case_expr,
            alias_opt.unwrap_or_else(|| "case".into()),
            cast_oid.unwrap_or(case_oid),
        );
    }

    // Direct column match
    let cname = normalize_catalog_ident(expr_clean);
    if !expr_clean.starts_with('\'')
        && !expr_clean.contains('(')
        && let Some(idx) = columns.iter().position(|c| c.eq_ignore_ascii_case(&cname))
    {
        let out_oid = cast_oid.unwrap_or(col_oids[idx]);
        let out_name = alias_opt.unwrap_or_else(|| columns[idx].clone());
        return (CatalogProjExpr::Column(idx, cast_oid), out_name, out_oid);
    }

    // String literal `'...'`
    if expr_clean.len() >= 2 && expr_clean.starts_with('\'') && expr_clean.ends_with('\'') {
        let s = expr_clean[1..expr_clean.len() - 1].replace("''", "'");
        return (
            CatalogProjExpr::Literal(JsonValue::String(s)),
            alias_opt.unwrap_or_else(|| "?column?".into()),
            cast_oid.unwrap_or(OID_TEXT),
        );
    }

    // Boolean / NULL / Integer literals
    if expr_up == "NULL" {
        let oid = cast_oid.unwrap_or(OID_TEXT);
        return (
            CatalogProjExpr::Literal(JsonValue::Null),
            alias_opt.unwrap_or_else(|| "?column?".into()),
            oid,
        );
    }
    if expr_up == "TRUE" {
        return (
            CatalogProjExpr::Literal(JsonValue::Bool(true)),
            alias_opt.unwrap_or_else(|| "bool".into()),
            cast_oid.unwrap_or(OID_BOOL),
        );
    }
    if expr_up == "FALSE" {
        return (
            CatalogProjExpr::Literal(JsonValue::Bool(false)),
            alias_opt.unwrap_or_else(|| "bool".into()),
            cast_oid.unwrap_or(OID_BOOL),
        );
    }
    if let Ok(iv) = expr_clean.parse::<i64>() {
        let oid = cast_oid.unwrap_or(OID_INT8);
        return (
            CatalogProjExpr::Literal(JsonValue::Int(iv)),
            alias_opt.unwrap_or_else(|| "?column?".into()),
            oid,
        );
    }

    // `pg_get_expr(...)`, `obj_description(...)`, `col_description(...)`, `shobj_description(...)`,
    // `CASE ...`, or any other catalog expression -> ALWAYS project exact 1 column (NULL) with proper alias!
    let fallback_name = alias_opt.unwrap_or_else(|| {
        if let Some(lp) = expr_clean.find('(') {
            expr_clean[..lp]
                .trim()
                .rsplit('.')
                .next()
                .unwrap_or("?column?")
                .trim()
                .to_ascii_lowercase()
        } else {
            let id = normalize_catalog_ident(expr_clean);
            if id.is_empty() {
                "?column?".into()
            } else {
                id
            }
        }
    });
    let fallback_oid = cast_oid.unwrap_or(OID_TEXT);
    (CatalogProjExpr::NullFallback, fallback_name, fallback_oid)
}

fn eval_catalog_proj_expr(
    proj: &CatalogProjExpr,
    columns: &[String],
    row: &[JsonValue],
    session_user: &str,
    depth: usize,
) -> JsonValue {
    if depth >= MAX_CATALOG_EXPR_DEPTH {
        return JsonValue::Null;
    }
    match proj {
        CatalogProjExpr::Column(idx, cast_oid) => {
            let v = row[*idx].clone();
            match (cast_oid, &v) {
                (Some(OID_TEXT | OID_VARCHAR | OID_NAME | OID_BPCHAR), JsonValue::Null) => {
                    JsonValue::Null
                }
                (Some(OID_TEXT | OID_VARCHAR | OID_NAME | OID_BPCHAR), other) => {
                    JsonValue::String(format_text_cell(other))
                }
                (Some(OID_INT2 | OID_INT4 | OID_INT8 | OID_OID), JsonValue::String(s)) => s
                    .trim()
                    .parse::<i64>()
                    .map(JsonValue::Int)
                    .unwrap_or(v),
                _ => v,
            }
        }
        CatalogProjExpr::FormatType => {
            let typid = columns
                .iter()
                .position(|c| c.eq_ignore_ascii_case("atttypid") || c.eq_ignore_ascii_case("oid"))
                .and_then(|ci| row[ci].as_u64())
                .unwrap_or(OID_TEXT as u64) as u32;
            JsonValue::String(pg_format_type_by_oid(typid).into())
        }
        CatalogProjExpr::PgGetUserbyid => JsonValue::String(session_user.to_string()),
        CatalogProjExpr::AlwaysTrue => JsonValue::Bool(true),
        CatalogProjExpr::Literal(v) => v.clone(),
        CatalogProjExpr::Coalesce(subs) => {
            for sub in subs {
                let val = eval_catalog_proj_expr(sub, columns, row, session_user, depth + 1);
                if !matches!(val, JsonValue::Null) {
                    return val;
                }
            }
            JsonValue::Null
        }
        CatalogProjExpr::SimpleCase {
            operand,
            when_then,
            else_expr,
        } => {
            let lhs = eval_catalog_proj_expr(operand, columns, row, session_user, depth + 1);
            if !matches!(lhs, JsonValue::Null) {
                for (when_e, then_e) in when_then {
                    let rhs =
                        eval_catalog_proj_expr(when_e, columns, row, session_user, depth + 1);
                    if !matches!(rhs, JsonValue::Null) && catalog_json_eq(&lhs, &rhs) {
                        return eval_catalog_proj_expr(
                            then_e,
                            columns,
                            row,
                            session_user,
                            depth + 1,
                        );
                    }
                }
            }
            else_expr
                .as_deref()
                .map(|e| eval_catalog_proj_expr(e, columns, row, session_user, depth + 1))
                .unwrap_or(JsonValue::Null)
        }
        CatalogProjExpr::CountStar => JsonValue::Int(1),
        CatalogProjExpr::NullFallback => JsonValue::Null,
    }
}

fn filter_and_project_catalog(
    trimmed: &str,
    _upper: &str,
    columns: Vec<String>,
    col_oids: Vec<u32>,
    mut rows: Vec<Vec<JsonValue>>,
    session_user: &str,
) -> PgExecOutcome {
    // 1. Apply recursive `WHERE` filters (AND/OR/NOT/NOT LIKE/ILIKE/IN/= ANY(ARRAY[...])/IS NULL/>/<)
    if let Some(wpos) = find_top_level_sql_keyword(trimmed, "WHERE")
        && let Some(after_where) = trimmed.get(wpos + 5..)
    {
        let after_where = after_where.trim_start();
        let end = ["ORDER", "GROUP", "LIMIT", "OFFSET", "FETCH"]
            .iter()
            .filter_map(|kw| find_top_level_sql_keyword(after_where, kw))
            .min()
            .unwrap_or(after_where.len());
        let where_clause = after_where.get(..end).unwrap_or(after_where).trim();
        rows.retain(|r| catalog_row_matches_predicate(&columns, r, where_clause));
    }

    // Optional top-level `LIMIT <n>`
    let limit_opt: Option<usize> = find_top_level_sql_keyword(trimmed, "LIMIT")
        .and_then(|lpos| trimmed.get(lpos + 5..))
        .and_then(|tail| tail.split_whitespace().next())
        .and_then(|tok| tok.parse::<usize>().ok());

    // 2. Apply explicit `SELECT [DISTINCT] col1, func(...), col::text` projection
    //    ALWAYS returns the exact requested column count & aliases (never dumps raw columns!)
    if let Some(from_pos) = find_top_level_sql_keyword(trimmed, "FROM")
        && from_pos >= 7
        && let Some(sel_raw) = trimmed.get(7..from_pos)
    {
        let sel_part = sel_raw.trim();
        let (is_distinct, sel_clean) = if sel_part
            .get(..9)
            .is_some_and(|p| p.eq_ignore_ascii_case("DISTINCT "))
        {
            (true, sel_part.get(9..).unwrap_or("").trim())
        } else {
            (false, sel_part)
        };
        if sel_clean != "*" && !sel_clean.ends_with(".*") {
            let items = split_top_level_commas(sel_clean);
            if !items.is_empty() {
                // Handle single `SELECT COUNT(*)` cleanly even when `rows` is empty!
                if items.len() == 1 {
                    let (ce, cname, coid) =
                        compile_catalog_proj_expr(&items[0], &columns, &col_oids, 0);
                    if matches!(ce, CatalogProjExpr::CountStar) {
                        return PgExecOutcome::Rows {
                            columns: vec![cname],
                            col_types: vec![coid.into()],
                            rows: vec![vec![JsonValue::Int(rows.len() as i64)]],
                            command_tag: "SELECT 1".into(),
                        };
                    }
                }
                let mut proj_exprs: Vec<CatalogProjExpr> = Vec::new();
                let mut out_cols: Vec<String> = Vec::new();
                let mut out_oids: Vec<u32> = Vec::new();
                for item in &items {
                    let it = item.trim();
                    if it == "*" || it.ends_with(".*") {
                        for (idx, cname) in columns.iter().enumerate() {
                            proj_exprs.push(CatalogProjExpr::Column(idx, None));
                            out_cols.push(cname.clone());
                            out_oids.push(col_oids[idx]);
                        }
                    } else {
                        let (ce, cname, coid) =
                            compile_catalog_proj_expr(it, &columns, &col_oids, 0);
                        proj_exprs.push(ce);
                        out_cols.push(cname);
                        out_oids.push(coid);
                    }
                }
                let mut out_rows: Vec<Vec<JsonValue>> = rows
                    .iter()
                    .map(|r| {
                        proj_exprs
                            .iter()
                            .map(|pe| eval_catalog_proj_expr(pe, &columns, r, session_user, 0))
                            .collect()
                    })
                    .collect();
                if is_distinct {
                    let mut seen = std::collections::HashSet::new();
                    out_rows.retain(|r| {
                        let key = JsonValue::Array(r.clone()).to_canonical_string();
                        seen.insert(key)
                    });
                }
                if let Some(lim) = limit_opt {
                    out_rows.truncate(lim);
                }
                let n = out_rows.len();
                return PgExecOutcome::Rows {
                    columns: out_cols,
                    col_types: out_oids.into_iter().map(PgResultType::from).collect(),
                    rows: out_rows,
                    command_tag: format!("SELECT {n}"),
                };
            }
        }
    }

    if let Some(lim) = limit_opt {
        rows.truncate(lim);
    }
    let n = rows.len();
    PgExecOutcome::Rows {
        columns,
        col_types: col_oids.into_iter().map(PgResultType::from).collect(),
        rows,
        command_tag: format!("SELECT {n}"),
    }
}

/// Byte offset of `CURRENT_SETTING(` in the uppercased expression `expr_up` when the whole
/// expression is that one call, optionally `PG_CATALOG.`-qualified or wrapped as
/// `CAST(... AS type)`. With more around it, as in `current_setting('jit')::text = 'off'`, the
/// expression is not a settings probe and is left for the SQL engine.
fn whole_current_setting_call(expr_up: &str) -> Option<usize> {
    let cast_inner = expr_up
        .strip_prefix("CAST")
        .map(str::trim_start)
        .and_then(|rest| rest.strip_prefix('('))
        .map(str::trim_start);
    let inner = cast_inner.unwrap_or(expr_up);
    let call = inner
        .strip_prefix("PG_CATALOG")
        .map(str::trim_start)
        .and_then(|rest| rest.strip_prefix('.'))
        .map(str::trim_start)
        .unwrap_or(inner);
    let pos = expr_up.len() - call.len();
    let args = call.strip_prefix("CURRENT_SETTING(")?;
    let mut depth = 1usize;
    let mut in_quote = false;
    let mut close = None;
    for (i, b) in args.bytes().enumerate() {
        match b {
            b'\'' => in_quote = !in_quote,
            b'(' if !in_quote => depth += 1,
            b')' if !in_quote => {
                depth -= 1;
                if depth == 0 {
                    close = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let rest = args[close? + 1..].trim();
    let whole = if cast_inner.is_some() {
        rest.strip_suffix(')')
            .map(str::trim_end)
            .and_then(|r| r.strip_prefix("AS"))
            .filter(|ty| ty.starts_with(char::is_whitespace))
            .is_some_and(is_pg_type_name)
    } else {
        rest.is_empty()
    };
    whole.then_some(pos)
}

fn eval_pg_scalar_probe_expr(
    raw_expr: &str,
    database_name: &str,
    session_user: &str,
    backend_pid: u32,
    session_params: &HashMap<String, String>,
) -> Option<(String, u32, JsonValue)> {
    let (expr_part, alias_opt) = split_select_item_alias(raw_expr);
    let (expr_nc, cast_opt) = strip_pg_type_cast(expr_part);
    let expr_clean = strip_outer_parens(expr_nc);
    let expr_up = expr_clean.to_ascii_uppercase();
    let cast_oid = cast_opt.map(pg_cast_type_to_oid);

    if expr_up == "VERSION()" || expr_up == "PG_CATALOG.VERSION()" {
        return Some((
            alias_opt.unwrap_or_else(|| "version".into()),
            cast_oid.unwrap_or(OID_TEXT),
            JsonValue::String(format!(
                "PostgreSQL 15.0 (TrajectDB {} AI Telemetry & RL Engine)",
                env!("CARGO_PKG_VERSION")
            )),
        ));
    }
    if expr_up == "CURRENT_DATABASE()" || expr_up == "PG_CATALOG.CURRENT_DATABASE()" {
        return Some((
            alias_opt.unwrap_or_else(|| "current_database".into()),
            cast_oid.unwrap_or(OID_TEXT),
            JsonValue::String(database_name.to_string()),
        ));
    }
    if expr_up == "CURRENT_SCHEMA()"
        || expr_up == "CURRENT_SCHEMA"
        || expr_up == "PG_CATALOG.CURRENT_SCHEMA()"
    {
        return Some((
            alias_opt.unwrap_or_else(|| "current_schema".into()),
            cast_oid.unwrap_or(OID_TEXT),
            JsonValue::String("public".into()),
        ));
    }
    if expr_up.starts_with("CURRENT_SCHEMAS(") || expr_up.starts_with("PG_CATALOG.CURRENT_SCHEMAS(") {
        let val = if expr_up.contains("TRUE") {
            "{pg_catalog,public}"
        } else {
            "{public}"
        };
        return Some((
            alias_opt.unwrap_or_else(|| "current_schemas".into()),
            cast_oid.unwrap_or(OID_TEXT),
            JsonValue::String(val.into()),
        ));
    }
    if matches!(
        expr_up.as_str(),
        "CURRENT_USER" | "CURRENT_USER()" | "USER" | "SESSION_USER"
    ) {
        let default_col = if expr_up == "SESSION_USER" {
            "session_user"
        } else {
            "current_user"
        };
        return Some((
            alias_opt.unwrap_or_else(|| default_col.into()),
            cast_oid.unwrap_or(OID_TEXT),
            JsonValue::String(session_user.to_string()),
        ));
    }
    if expr_up == "PG_BACKEND_PID()" {
        return Some((
            alias_opt.unwrap_or_else(|| "pg_backend_pid".into()),
            cast_oid.unwrap_or(OID_INT4),
            JsonValue::Int(backend_pid as i64),
        ));
    }
    // Comments are whitespace, so `current_setting('jit') /* c */` is still the whole call.
    let setting_expr = strip_sql_comments(expr_clean);
    let setting_expr = strip_outer_parens(setting_expr.trim());
    if let Some(pos) = whole_current_setting_call(&setting_expr.to_ascii_uppercase()) {
        let tail = &setting_expr[pos + "CURRENT_SETTING(".len()..];
        let arg_section = tail.split(')').next().unwrap_or("");
        let first_arg = arg_section.split(',').next().unwrap_or(arg_section);
        let key = first_arg
            .trim()
            .trim_matches('\'')
            .to_ascii_lowercase();
        let val = session_params
            .get(&key)
            .cloned()
            .unwrap_or_else(|| match key.as_str() {
                "server_version_num" => "150000".into(),
                "server_version" => format!("15.0 (TrajectDB {})", env!("CARGO_PKG_VERSION")),
                "client_encoding" | "server_encoding" => "UTF8".into(),
                "standard_conforming_strings" => "on".into(),
                "timezone" => "UTC".into(),
                "extra_float_digits" => "1".into(),
                "statement_timeout" => "0".into(),
                "jit" => "off".into(),
                _ => String::new(),
            });
        let full_up = expr_part.to_ascii_uppercase();
        let cast_to_int = full_up.contains("::INT")
            || full_up.contains("::INTEGER")
            || full_up.contains("AS INT")
            || full_up.contains("AS INTEGER");
        if cast_to_int && let Ok(n) = val.parse::<i64>() {
            return Some((
                alias_opt.unwrap_or_else(|| "current_setting".into()),
                cast_oid.unwrap_or(OID_INT8),
                JsonValue::Int(n),
            ));
        }
        return Some((
            alias_opt.unwrap_or_else(|| "current_setting".into()),
            cast_oid.unwrap_or(OID_TEXT),
            JsonValue::String(val),
        ));
    }
    if let Ok(int_lit) = expr_clean.parse::<i64>() {
        let oid = cast_oid.unwrap_or(OID_INT8);
        let val = match oid {
            OID_FLOAT4 | OID_FLOAT8 => JsonValue::Float(int_lit as f64),
            OID_TEXT | OID_VARCHAR => JsonValue::String(int_lit.to_string()),
            _ => JsonValue::Int(int_lit),
        };
        return Some((alias_opt.unwrap_or_else(|| "?column?".into()), oid, val));
    }
    if expr_clean.contains('.')
        && let Ok(flt_lit) = expr_clean.parse::<f64>()
        && flt_lit.is_finite()
    {
        let oid = cast_oid.unwrap_or(OID_FLOAT8);
        let val = match oid {
            OID_TEXT | OID_VARCHAR => JsonValue::String(expr_clean.to_string()),
            _ => JsonValue::Float(flt_lit),
        };
        return Some((alias_opt.unwrap_or_else(|| "?column?".into()), oid, val));
    }
    if expr_up == "TRUE" {
        return Some((
            alias_opt.unwrap_or_else(|| "bool".into()),
            cast_oid.unwrap_or(OID_BOOL),
            JsonValue::Bool(true),
        ));
    }
    if expr_up == "FALSE" {
        return Some((
            alias_opt.unwrap_or_else(|| "bool".into()),
            cast_oid.unwrap_or(OID_BOOL),
            JsonValue::Bool(false),
        ));
    }
    if let Some(coid) = cast_oid
        && expr_clean.len() >= 2
        && expr_clean.starts_with('\'')
        && expr_clean.ends_with('\'')
    {
        // Let the SQL executor resolve `::regclass` and `::regtype` casts using `ctx.db` and
        // `ctx.active_role` (RBAC-filtered catalog visibility) rather than echoing the string literal.
        let is_catalog_reg_cast = coid == OID_REGCLASS
            || cast_opt.is_some_and(|ct| {
                let base = ct.trim().rsplit('.').next().unwrap_or(ct).trim();
                base.eq_ignore_ascii_case("regclass") || base.eq_ignore_ascii_case("regtype")
            });
        if is_catalog_reg_cast {
            return None;
        }
        let s = expr_clean[1..expr_clean.len() - 1].replace("''", "'");
        let val = match coid {
            OID_INT2 | OID_INT4 | OID_INT8 | OID_OID => s
                .trim()
                .parse::<i64>()
                .map(JsonValue::Int)
                .unwrap_or(JsonValue::String(s)),
            OID_FLOAT4 | OID_FLOAT8 => s
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite())
                .map(JsonValue::Float)
                .unwrap_or(JsonValue::String(s)),
            OID_BOOL => {
                let low = s.trim().to_ascii_lowercase();
                if matches!(low.as_str(), "t" | "true" | "1") {
                    JsonValue::Bool(true)
                } else {
                    JsonValue::Bool(false)
                }
            }
            OID_DATE => {
                match crate::storage::custom_tables::parse_strict_temporal_detailed(&s) {
                    Ok(crate::storage::custom_tables::ParsedTemporal::DateTime {
                        local_ymd: (y, m, d),
                        ..
                    }) => JsonValue::String(format!("{y:04}-{m:02}-{d:02}")),
                    Ok(crate::storage::custom_tables::ParsedTemporal::Infinity(pos)) => {
                        JsonValue::String(if pos {
                            "infinity".into()
                        } else {
                            "-infinity".into()
                        })
                    }
                    Ok(crate::storage::custom_tables::ParsedTemporal::RelativeKeyword(kw)) => {
                        let ((y, m, d), _) = kw.resolve_wall_clock();
                        JsonValue::String(format!("{y:04}-{m:02}-{d:02}"))
                    }
                    Err(_) => return None,
                }
            }
            OID_TIMESTAMP | OID_TIMESTAMPTZ => {
                match crate::storage::custom_tables::parse_strict_temporal_detailed(&s) {
                    Ok(crate::storage::custom_tables::ParsedTemporal::RelativeKeyword(kw)) => {
                        let (_, utc_ns) = kw.resolve_wall_clock();
                        JsonValue::String(
                            crate::storage::custom_tables::format_utc_ns_iso_micros(utc_ns),
                        )
                    }
                    Ok(_) => JsonValue::String(s),
                    Err(_) => return None,
                }
            }
            OID_INTERVAL => {
                if crate::storage::custom_tables::is_valid_interval_str(&s) {
                    JsonValue::String(s)
                } else {
                    return None;
                }
            }
            OID_JSONB | OID_JSON => crate::codec::json::parse(&s).unwrap_or(JsonValue::String(s)),
            _ => JsonValue::String(s),
        };
        return Some((alias_opt.unwrap_or_else(|| "?column?".into()), coid, val));
    }
    None
}

/// A FROM-less `SELECT` with a `set_config(name, value, is_local)` item. Before asyncpg
/// introspects a type it has no codec for, such as `float4[]`, it sends
/// `SELECT current_setting('jit') AS cur, set_config('jit', 'off', false) AS new`, and after it
/// `SELECT set_config('jit', $1, false)` when `jit` was not `off`. TrajectDB has no JIT, so the
/// `jit` value is only stored for the session, where `current_setting` and `SHOW` read it.
/// `set_config` accepts only `jit` with `is_local` false (`parse_pg_set_config_call`); any other
/// call is refused with an error instead of being echoed. The other items must be ones
/// `eval_pg_scalar_probe_expr` answers. Items are evaluated left to right, as in PostgreSQL, and
/// the session keeps the new values only when every item succeeds. Unlike PostgreSQL, the new
/// value is kept at once, so a later `ROLLBACK` does not undo it. Returns `None` when no item
/// calls `set_config`. `upper` is `sql` upper-cased; it lets every other `SELECT` return before
/// the scan for a top-level `FROM`.
fn pg_select_with_set_config(
    sql: &str,
    upper: &str,
    ctx: &PgSessionCtx<'_>,
    session_params: &mut HashMap<String, String>,
) -> Option<std::result::Result<PgExecOutcome, (String, String)>> {
    if !upper.starts_with("SELECT ")
        || !upper.contains("SET_CONFIG(")
        || find_top_level_sql_keyword(sql, "FROM").is_some()
    {
        return None;
    }
    let items = split_top_level_commas(sql.get(7..)?.trim());
    let set_config_call = |item: &str| {
        let (expr, alias) = split_select_item_alias(item);
        let expr = strip_outer_parens(strip_pg_type_cast(expr).0);
        let up = expr.to_ascii_uppercase();
        (up.starts_with("SET_CONFIG(") || up.starts_with("PG_CATALOG.SET_CONFIG("))
            .then(|| (expr.to_string(), alias))
    };
    if !items.iter().any(|item| set_config_call(item).is_some()) {
        return None;
    }
    let mut staged = session_params.clone();
    let mut columns = Vec::with_capacity(items.len());
    let mut col_types = Vec::with_capacity(items.len());
    let mut row = Vec::with_capacity(items.len());
    for item in &items {
        if let Some((call, alias)) = set_config_call(item) {
            let (name, value) = match parse_pg_set_config_call(&call) {
                Ok(setting) => setting,
                Err(err) => return Some(Err(err)),
            };
            columns.push(alias.unwrap_or_else(|| "set_config".into()));
            col_types.push(PgResultType::from(OID_TEXT));
            row.push(JsonValue::String(value.clone()));
            staged.insert(name, value);
            continue;
        }
        let Some((name, oid, value)) = eval_pg_scalar_probe_expr(
            item,
            ctx.database_name,
            ctx.session_user,
            ctx.backend_pid,
            &staged,
        ) else {
            return Some(Err((
                "0A000".into(),
                format!("set_config can be combined only with constants and setting probes, not `{item}`"),
            )));
        };
        columns.push(name);
        col_types.push(PgResultType::from(oid));
        row.push(value);
    }
    *session_params = staged;
    Some(Ok(PgExecOutcome::Rows {
        columns,
        col_types,
        rows: vec![row],
        command_tag: "SELECT 1".into(),
    }))
}

/// Read `set_config(name, value, is_local)` with literal arguments. Only `jit` is accepted, with
/// a PostgreSQL boolean value, returned as `on` or `off`, and `is_local` false. Any other name
/// is refused with `0A000`, so a driver never sees a setting acknowledged without effect.
fn parse_pg_set_config_call(expr: &str) -> std::result::Result<(String, String), (String, String)> {
    let Some(inner) = strip_ci_wrapper(expr, "SET_CONFIG")
        .or_else(|| strip_ci_wrapper(expr, "PG_CATALOG.SET_CONFIG"))
    else {
        return Err(("42601".into(), format!("malformed set_config call: {expr}")));
    };
    let args = split_top_level_commas(inner);
    if args.len() != 3 {
        return Err((
            "42883".into(),
            format!("set_config takes 3 arguments, not {}", args.len()),
        ));
    }
    let literal = |arg: &str| {
        let value = strip_outer_parens(strip_pg_type_cast(arg).0);
        if value.len() >= 2 && value.starts_with('\'') && value.ends_with('\'') {
            Some(value[1..value.len() - 1].replace("''", "'"))
        } else if value.eq_ignore_ascii_case("true") || value.eq_ignore_ascii_case("false") {
            Some(value.to_ascii_lowercase())
        } else {
            None
        }
    };
    let Some(name) = literal(&args[0]).map(|n| n.trim().to_ascii_lowercase()) else {
        return Err((
            "0A000".into(),
            "set_config needs a literal setting name".into(),
        ));
    };
    if name != "jit" {
        return Err((
            "0A000".into(),
            format!("set_config supports only \"jit\" over PGwire, not \"{name}\"; use SET instead"),
        ));
    }
    let value = match literal(&args[1]).map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        Some("on" | "true" | "yes" | "t" | "y" | "1") => "on",
        Some("off" | "false" | "no" | "f" | "n" | "0") => "off",
        _ => {
            return Err((
                "22023".into(),
                "parameter \"jit\" requires a Boolean value".into(),
            ));
        }
    };
    match literal(&args[2]).map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        Some("false" | "f" | "off" | "no" | "0") => Ok((name, value.into())),
        Some("true" | "t" | "on" | "yes" | "1") => Err((
            "0A000".into(),
            "set_config with is_local = true is not supported over PGwire".into(),
        )),
        _ => Err((
            "22P02".into(),
            "set_config is_local must be a Boolean literal".into(),
        )),
    }
}

/// asyncpg's type introspection statement (`INTRO_LOOKUP_TYPES` in `asyncpg/introspection.py`):
/// a recursive CTE named `typeinfo_tree` over `pg_type`, with the requested type OIDs bound as
/// a binary `oid[]` to `any($1::oid[])`. asyncpg runs it for each result or parameter type it
/// has no built-in codec for, such as `float4[]`. The engine cannot run it, so it is matched by
/// the CTE name in the whitespace-normalized, upper-cased statement.
fn is_pg_typeinfo_tree_query(upper: &str) -> bool {
    upper
        .strip_prefix("WITH RECURSIVE ")
        .and_then(|rest| rest.trim_start().strip_prefix("TYPEINFO_TREE"))
        .is_some_and(|rest| rest.trim_start().starts_with('('))
        && upper.contains("PG_TYPE")
}

/// The columns of asyncpg's `typeinfo_tree` result, with the types PostgreSQL gives them.
/// asyncpg has built-in array codecs only for `oid[]` and `text[]`, which is why its query casts
/// `attrnames` to `text[]`.
const PG_TYPEINFO_TREE_COLUMNS: [(&str, u32); 14] = [
    ("oid", OID_OID),
    ("ns", OID_NAME),
    ("name", OID_NAME),
    ("kind", OID_CHAR),
    ("basetype", OID_OID),
    ("elemtype", OID_OID),
    ("elemdelim", OID_CHAR),
    ("range_subtype", OID_OID),
    ("attrtypoids", OID_OID_ARRAY),
    ("attrnames", OID_TEXT_ARRAY),
    ("depth", OID_INT4),
    ("basetype_name", OID_TEXT),
    ("elemtype_name", OID_TEXT),
    ("range_subtype_name", OID_TEXT),
];

/// Describe('S'), Describe('P') and Execute all report these columns for the statement.
fn pg_typeinfo_tree_description() -> (Vec<String>, Vec<PgResultType>) {
    PG_TYPEINFO_TREE_COLUMNS
        .iter()
        .map(|(name, oid)| ((*name).to_string(), PgResultType::from(*oid)))
        .unzip()
}

/// The OIDs in `any(ARRAY[...])`, which Bind writes for the `$1::oid[]` parameter. Without an
/// array literal there are none.
fn pg_typeinfo_requested_oids(upper: &str) -> Vec<u32> {
    let mut rest = upper;
    while let Some(pos) = rest.find("ANY(") {
        rest = &rest[pos + "ANY(".len()..];
        if let Some(list) = rest.trim_start().strip_prefix("ARRAY[") {
            return list
                .split(']')
                .next()
                .unwrap_or("")
                .split(',')
                .filter_map(|item| {
                    let item = item.split("::").next().unwrap_or(item);
                    item.trim().trim_matches('\'').parse::<u32>().ok()
                })
                .collect();
        }
    }
    Vec::new()
}

/// Rows of asyncpg's `typeinfo_tree` for `requested`, from the `pg_type` seed
/// (`build_pg_type_catalog_rows`). Each requested type in the seed is a row at depth 0, and the
/// element type of each row is a row one level deeper, as the recursive CTE adds them. Rows come
/// deepest first (`ORDER BY depth DESC`). The seed holds only base and array types, so `kind` is
/// `b` and the domain, range and composite columns are NULL. A type that is not in the seed adds
/// no row, and asyncpg then raises its own error for it.
fn pg_typeinfo_tree_rows(requested: &[u32]) -> Vec<Vec<JsonValue>> {
    // Column positions in `build_pg_type_catalog_rows`.
    const TYPNAME: usize = 1;
    const TYPLEN: usize = 4;
    const TYPDELIM: usize = 10;
    const TYPELEM: usize = 12;
    fn oid_at(row: &[JsonValue], at: usize) -> u32 {
        row.get(at)
            .and_then(JsonValue::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0)
    }
    let seed = build_pg_type_catalog_rows();
    let find = |oid: u32| seed.iter().find(|row| oid_at(row, 0) == oid);
    let mut found: Vec<(u32, i64)> = Vec::new();
    for &oid in requested {
        let mut current = oid;
        let mut depth = 0i64;
        // The seed has no cycles; the bound only guards the walk.
        while current != 0 && depth < 8 {
            let Some(row) = find(current) else {
                break;
            };
            if !found.contains(&(current, depth)) {
                found.push((current, depth));
            }
            current = oid_at(row, TYPELEM);
            depth += 1;
        }
    }
    found.sort_by_key(|&(_, depth)| std::cmp::Reverse(depth));
    found
        .into_iter()
        .filter_map(|(oid, depth)| {
            let row = find(oid)?;
            let typelem = oid_at(row, TYPELEM);
            let element = if typelem == 0 { None } else { find(typelem) };
            // PostgreSQL joins the element's delimiter only for varlena arrays (`typlen = -1`).
            let is_array = row.get(TYPLEN).and_then(JsonValue::as_i64) == Some(-1);
            let elemdelim = element
                .filter(|_| is_array)
                .and_then(|e| e.get(TYPDELIM).cloned())
                .unwrap_or(JsonValue::Null);
            // `0::regtype::text` is `-` in PostgreSQL.
            let elemtype_name = if typelem == 0 {
                JsonValue::String("-".into())
            } else {
                element.map_or(JsonValue::Null, |_| {
                    JsonValue::String(pg_format_type_by_oid(typelem).into())
                })
            };
            Some(vec![
                JsonValue::Int(i64::from(oid)),
                JsonValue::String("pg_catalog".into()),
                row.get(TYPNAME).cloned().unwrap_or(JsonValue::Null),
                JsonValue::String("b".into()),
                JsonValue::Null,
                JsonValue::Int(i64::from(typelem)),
                elemdelim,
                JsonValue::Null,
                JsonValue::Null,
                JsonValue::Null,
                JsonValue::Int(depth),
                JsonValue::Null,
                elemtype_name,
                JsonValue::Null,
            ])
        })
        .collect()
}

#[cfg(test)]
#[test]
fn set_config_accepts_only_jit_for_the_session() {
    assert_eq!(
        parse_pg_set_config_call("set_config('jit', 'off', false)"),
        Ok(("jit".to_string(), "off".to_string()))
    );
    assert_eq!(
        parse_pg_set_config_call("pg_catalog.set_config('JIT', 'true'::text, FALSE)"),
        Ok(("jit".to_string(), "on".to_string()))
    );
    for (call, sqlstate) in [
        ("set_config('search_path', 'other', false)", "0A000"),
        ("set_config('work_mem', '1MB', false)", "0A000"),
        ("set_config('jit', 'off', true)", "0A000"),
        ("set_config('jit', 'sometimes', false)", "22023"),
        ("set_config('jit', 'off')", "42883"),
    ] {
        let err = parse_pg_set_config_call(call).expect_err(call);
        assert_eq!(err.0, sqlstate, "{call}: {}", err.1);
    }
}

#[cfg(test)]
#[test]
fn jit_reads_off_until_the_session_sets_it() {
    let probe = |params: &HashMap<String, String>| {
        eval_pg_scalar_probe_expr("current_setting('jit')", "db", "user", 1, params)
            .map(|(_, oid, value)| (oid, value))
    };
    assert_eq!(
        probe(&HashMap::new()),
        Some((OID_TEXT, JsonValue::String("off".into())))
    );
    let set = HashMap::from([("jit".to_string(), "on".to_string())]);
    assert_eq!(probe(&set), Some((OID_TEXT, JsonValue::String("on".into()))));
    assert_eq!(pg_guc_default_value("jit"), Some("off"));
}

#[cfg(test)]
#[test]
fn only_a_type_name_after_the_last_cast_is_stripped() {
    for ty in [
        "int4",
        "pg_catalog.regclass",
        "\"char\"",
        "numeric(10,2)",
        "numeric(10, 2)",
        "numeric (10, 2)",
        "pg_catalog . int4",
        "int4 []",
        "timestamp(3)with time zone",
        "\"my.schema\".\"a\"\"b\"",
        "numeric(10, -2)",
        "varchar(64)",
        "int4[]",
        "text[3]",
        "double precision",
        "character varying(10)",
        "timestamp(3) with time zone",
        "time without time zone",
        "interval day to second",
        "regclass /*comment*/",
        "regclass /* outer /* nested */ still a comment */",
        "int4 -- trailing comment",
        "numeric(10, 2) /* (a) */",
        "U&\"d\\0061ta\"",
        "tipo_número",
    ] {
        assert!(is_pg_type_name(ty), "{ty}");
    }
    for ty in [
        "int4 + 1",
        "float8 * 2",
        "int4 >= 4",
        "text = 'abc'",
        "int4 AND b",
        "",
        "text COLLATE \"C\"",
        "timestamp AT TIME ZONE 'UTC'",
        "text || 'x'",
        "int4 1",
        "int4 /* unterminated",
        "int4 /* c */ + 1",
        "int4 & 1",
        "int4 FETCH FIRST ROW ONLY",
        "int4 FOR UPDATE",
        "int4 INTO t",
    ] {
        assert!(!is_pg_type_name(ty), "{ty}");
    }
    assert_eq!(strip_pg_type_cast("c.oid::regclass /*comment*/").0, "c.oid");
    assert_eq!(
        strip_pg_type_cast("4::int4 FETCH FIRST ROW ONLY"),
        ("4::int4 FETCH FIRST ROW ONLY", None)
    );
    assert_eq!(strip_pg_type_cast("4::int4 + 1"), ("4::int4 + 1", None));
    assert_eq!(strip_pg_type_cast("4::int4"), ("4", Some("int4")));
    assert_eq!(
        strip_pg_type_cast("stxnamespace::pg_catalog.regnamespace::pg_catalog.text"),
        ("stxnamespace", Some("pg_catalog.text"))
    );
    let probe = |expr: &str| eval_pg_scalar_probe_expr(expr, "db", "user", 1, &HashMap::new());
    assert_eq!(probe("4::int4 + 1"), None);
    assert_eq!(probe("5::int4 >= 4"), None);
    assert_eq!(probe("'abc'::text = 'abc'"), None);
    // A settings probe answers only when the whole expression is the call.
    assert_eq!(probe("current_setting('jit')::text = 'off'"), None);
    assert_eq!(probe("current_setting('server_version_num')::int + 1"), None);
    assert_eq!(probe("upper(current_setting('jit'))"), None);
    let setting = |expr: &str| probe(expr).map(|(_, _, value)| value);
    assert_eq!(
        setting("current_setting('server_version_num')::int"),
        Some(JsonValue::Int(150000))
    );
    assert_eq!(
        setting("CAST(current_setting('server_version_num') AS INTEGER)"),
        Some(JsonValue::Int(150000))
    );
    assert_eq!(
        setting("pg_catalog.current_setting('jit')"),
        Some(JsonValue::String("off".into()))
    );
    assert_eq!(probe("CAST(current_setting('jit') AS text) = 'off'"), None);
    // Comments are whitespace: they neither block a probe nor leak into the cast type.
    assert_eq!(
        setting("current_setting('jit') /* trailing */"),
        Some(JsonValue::String("off".into()))
    );
    assert_eq!(
        setting("current_setting('jit') -- trailing"),
        Some(JsonValue::String("off".into()))
    );
    assert_eq!(
        probe("current_setting('server_version_num')::int4 /*c*/").map(|(_, oid, value)| (oid, value)),
        Some((OID_INT4, JsonValue::Int(150000)))
    );
    assert_eq!(
        setting("pg_catalog . current_setting('jit')"),
        Some(JsonValue::String("off".into()))
    );
    assert_eq!(pg_cast_type_to_oid("int4 /* c */"), pg_cast_type_to_oid("int4"));
    assert_eq!(pg_cast_type_to_oid("regclass -- c"), pg_cast_type_to_oid("regclass"));
    assert_eq!(strip_sql_comments("'a /* x */' /* y */ b"), "'a /* x */'   b");
    assert_eq!(
        probe("4::int4").map(|(_, oid, value)| (oid, value)),
        Some((OID_INT4, JsonValue::Int(4)))
    );
}

#[cfg(test)]
#[test]
fn typeinfo_tree_lists_element_types_deepest_first() {
    let sql = "WITH RECURSIVE typeinfo_tree(\n oid, depth) AS (SELECT ti.oid, 0 FROM \
               pg_catalog.pg_type AS ti WHERE ti.oid = any(ARRAY[1021, 4242]::oid[]) UNION ALL \
               SELECT ti.oid, tt.depth + 1 FROM pg_type ti, typeinfo_tree tt WHERE ti.oid = \
               any(tt.attrtypoids)) SELECT DISTINCT * FROM typeinfo_tree ORDER BY depth DESC";
    let upper = normalize_pg_whitespace(sql).to_ascii_uppercase();
    assert!(is_pg_typeinfo_tree_query(&upper));
    assert!(!is_pg_typeinfo_tree_query(
        "WITH RECURSIVE OTHER_TREE(X) AS (SELECT OID FROM PG_TYPE) SELECT * FROM OTHER_TREE"
    ));
    assert_eq!(pg_typeinfo_requested_oids(&upper), [1021, 4242]);
    let none = pg_typeinfo_requested_oids("WITH RECURSIVE TYPEINFO_TREE(X) AS (SELECT 1)");
    assert!(none.is_empty());

    let (columns, types) = pg_typeinfo_tree_description();
    assert_eq!(columns.len(), 14);
    assert_eq!(columns[8], "attrtypoids");
    assert_eq!(types[8].oid, OID_OID_ARRAY);
    assert_eq!(columns[9], "attrnames");
    assert_eq!(types[9].oid, OID_TEXT_ARRAY);
    assert_eq!(types[10].oid, OID_INT4);

    let text = |v: Option<&str>| v.map_or(JsonValue::Null, |v| JsonValue::String(v.into()));
    let row = |oid: i64, name: &str, elem: i64, delim: Option<&str>, depth: i64, elem_name| {
        vec![
            JsonValue::Int(oid),
            text(Some("pg_catalog")),
            text(Some(name)),
            text(Some("b")),
            JsonValue::Null,
            JsonValue::Int(elem),
            text(delim),
            JsonValue::Null,
            JsonValue::Null,
            JsonValue::Null,
            JsonValue::Int(depth),
            JsonValue::Null,
            text(elem_name),
            JsonValue::Null,
        ]
    };
    assert_eq!(
        pg_typeinfo_tree_rows(&[1021, 4242]),
        vec![
            // A type with no element type has `elemtype_name` `-`, as `0::regtype::text` is.
            row(700, "float4", 0, None, 1, Some("-")),
            row(1021, "_float4", 700, Some(","), 0, Some("real")),
        ]
    );
    // A type outside the seed adds no row.
    assert!(pg_typeinfo_tree_rows(&[4242]).is_empty());
}

fn try_handle_pg_catalog_query(
    db: &TrajectDb,
    trimmed: &str,
    upper: &str,
    ctx: &PgSessionCtx<'_>,
    session_params: &HashMap<String, String>,
) -> Option<PgExecOutcome> {
    if !upper.starts_with("SELECT ") {
        return None;
    }

    let database_name = ctx.database_name;
    let session_user = ctx.session_user;
    let backend_pid = ctx.backend_pid;

    // 1. Scalar driver probe functions (supports single & multi-expression SELECT without top-level FROM:
    //    `SELECT 1`, `SELECT current_setting('server_version_num')`, `SELECT current_database()`,
    //    `SELECT current_schema()`, `SELECT current_user`, `SELECT version()`, etc.!)
    let from_pos = find_top_level_sql_keyword(trimmed, "FROM");
    if from_pos.is_none() {
        let items = split_top_level_commas(trimmed.get(7..)?.trim());
        if !items.is_empty() {
            let mut cols = Vec::with_capacity(items.len());
            let mut oids = Vec::with_capacity(items.len());
            let mut row = Vec::with_capacity(items.len());
            let mut all_ok = true;
            for it in &items {
                if let Some((cname, oid, val)) = eval_pg_scalar_probe_expr(
                    it,
                    database_name,
                    session_user,
                    backend_pid,
                    session_params,
                ) {
                    cols.push(cname);
                    oids.push(oid);
                    row.push(val);
                } else {
                    all_ok = false;
                    break;
                }
            }
            if all_ok {
                return Some(PgExecOutcome::Rows {
                    columns: cols,
                    col_types: oids.into_iter().map(PgResultType::from).collect(),
                    rows: vec![row],
                    command_tag: "SELECT 1".into(),
                });
            }
        }
        return None;
    }

    // Reject malformed empty-projection `SELECT FROM ...` so it falls through to the SQL parser error!
    let fp = from_pos?;
    if fp < 7 || trimmed.get(7..fp).is_none_or(|s| s.trim().is_empty()) {
        return None;
    }

    // Parse actual `FROM`/`JOIN` target tables (NEVER naive `.contains(...)`, so queries like
    // `SELECT * FROM spans WHERE output_text = 'pg_class'` are never hijacked!).
    let from_tables = extract_from_join_tables(trimmed);
    if from_tables.is_empty() {
        return None;
    }
    // Delegate multi-table catalog JOINs, derived-table subqueries (`SELECT * FROM (SELECT ...)`),
    // window functions (`OVER (`), correlated scalar subqueries, and quantified array predicates
    // (`ANY (` / `SOME (` / `ALL (`) to the real SQL executor over virtual `pg_catalog.*` and
    // `information_schema.*` tables so every client (SQLAlchemy 2, pgjdbc, psql, BI tools) gets
    // full SQL join, OID projection, alias, ordering, and expression semantics from ONE engine.
    let from_tail_trimmed = trimmed.get(fp + 4..).map(str::trim_start).unwrap_or("");
    // If the query references a bare `pg_*` name or a `pg_catalog.*`/`information_schema.*` name
    // that matches a real physical user relation, never hijack it to the virtual catalog.
    if from_tables.len() == 1 {
        if let Some((db_pfx, bare)) = from_tables[0].split_once('.')
            && (db_pfx.eq_ignore_ascii_case("pg_catalog")
                || db_pfx.eq_ignore_ascii_case("information_schema"))
            && matches!(
                db.custom_tables().resolve_sql_source(bare, Some(db_pfx)),
                Ok(true)
            )
        {
            return None;
        }
        if !from_tables[0].contains('.') {
            let bare = &from_tables[0];
            let has_user_rel = db
                .custom_tables()
                .list_tables()
                .ok()
                .is_some_and(|ts| ts.iter().any(|t| t.name.eq_ignore_ascii_case(bare)))
                || db
                    .list_user_table_schemas()
                    .iter()
                    .any(|(n, _)| n.eq_ignore_ascii_case(bare))
                || db.mv_catalog().get_mv(bare).ok().flatten().is_some();
            if has_user_rel {
                return None;
            }
        }
    }
    let is_pg_client_compat_catalog_query = upper.contains("_PG_EXPANDARRAY")
        || upper.contains("PG_CATALOG.PG_INDEX")
        || upper.contains("OPERATOR(PG_CATALOG.~)")
        || upper.contains("RELTOASTRELID")
        || upper.contains("PG_CATALOG.PG_GET_INDEXDEF(")
        || upper.contains("PG_CATALOG.PG_GET_CONSTRAINTDEF(")
        || upper.contains("PG_CATALOG.PG_GET_STATISTICSOBJDEF_COLUMNS(")
        || upper.contains("PG_CATALOG.PG_GET_TRIGGERDEF(")
        || upper.contains("PG_CATALOG.PG_PARTITION_ANCESTORS(")
        || upper.contains("ARRAY(SELECT ")
        || upper.contains("A.ATTCOLLATION <> T.TYPCOLLATION")
        || upper.contains("PG_CATALOG.PG_PUBLICATION")
        || upper.contains("PG_CATALOG.PG_POLICY")
        || upper.contains("PG_CATALOG.PG_STATISTIC_EXT")
        || upper.contains("PG_CATALOG.PG_INHERITS");
    if !is_pg_client_compat_catalog_query
        && (from_tables.len() > 1
            || from_tail_trimmed.starts_with('(')
            || upper.contains(" JOIN ")
            || upper.contains(" OVER(")
            || upper.contains(" OVER (")
            || upper.contains("(SELECT ")
            || upper.contains("( SELECT ")
            || upper.contains(" ANY(")
            || upper.contains(" ANY (")
            || upper.contains(" SOME(")
            || upper.contains(" SOME (")
            || upper.contains(" ALL(")
            || upper.contains(" ALL (")
            || upper.contains(" UNION ")
            || upper.contains("TO_REGTYPE")
            || upper.contains("::REGTYPE")
            || upper.contains("::REGCLASS")
            || upper.contains("PG_GET_EXPR")
            || upper.contains("FORMAT_TYPE")
            || upper.contains("CAST("))
    {
        return None;
    }
    let primary_table = from_tables[0]
        .rsplit('.')
        .next()
        .unwrap_or(&from_tables[0]);
    let primary_is_info = |short: &str| {
        let full = format!("information_schema.{short}");
        from_tables[0] == full
    };
    let has_info = |short: &str| {
        let full = format!("information_schema.{short}");
        from_tables.iter().any(|t| t == &full)
    };
    let primary_is_pg = |short: &str| {
        let full = format!("pg_catalog.{short}");
        from_tables[0] == short || from_tables[0] == full
    };
    let has_pg = |short: &str| {
        let full = format!("pg_catalog.{short}");
        from_tables.iter().any(|t| t == short || t == &full)
    };

    let catalog_access = PgCatalogAccess::resolve(db, ctx.role);

    // 2. `information_schema.tables`
    if primary_is_info("tables") || has_info("tables") {
        let rels = collect_pg_catalog_relations(db, &catalog_access);
        let rows: Vec<Vec<JsonValue>> = rels
            .into_iter()
            .map(|r| {
                vec![
                    JsonValue::String(database_name.to_string()),
                    JsonValue::String("public".into()),
                    JsonValue::String(r.name),
                    JsonValue::String(r.info_table_type.into()),
                    JsonValue::Null,
                    JsonValue::Null,
                    JsonValue::Null,
                    JsonValue::Null,
                    JsonValue::Null,
                    JsonValue::String(if r.relkind == "r" { "YES" } else { "NO" }.into()),
                    JsonValue::String("NO".into()),
                    JsonValue::Null,
                ]
            })
            .collect();
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "table_catalog".into(),
                "table_schema".into(),
                "table_name".into(),
                "table_type".into(),
                "self_referencing_column_name".into(),
                "reference_generation".into(),
                "user_defined_type_catalog".into(),
                "user_defined_type_schema".into(),
                "user_defined_type_name".into(),
                "is_insertable_into".into(),
                "is_typed".into(),
                "commit_action".into(),
            ],
            vec![
                OID_TEXT, OID_TEXT, OID_TEXT, OID_TEXT, OID_TEXT, OID_TEXT, OID_TEXT, OID_TEXT,
                OID_TEXT, OID_TEXT, OID_TEXT, OID_TEXT,
            ],
            rows,
            session_user,
        ));
    }

    // 3. `information_schema.columns`
    if primary_is_info("columns") || has_info("columns") {
        let rels = collect_pg_catalog_relations(db, &catalog_access);
        let mut rows = Vec::new();
        for rel in rels {
            for (i, col) in rel.columns.into_iter().enumerate() {
                rows.push(vec![
                    JsonValue::String(database_name.to_string()),
                    JsonValue::String("public".into()),
                    JsonValue::String(rel.name.clone()),
                    JsonValue::String(col.name),
                    JsonValue::Int((i + 1) as i64),
                    JsonValue::Null,
                    JsonValue::String(if col.is_nullable { "YES" } else { "NO" }.into()),
                    JsonValue::String(col.pg_data_type.into()),
                    JsonValue::Null,
                    JsonValue::Null,
                    JsonValue::Null,
                    JsonValue::Null,
                    JsonValue::Null,
                    JsonValue::Null,
                    JsonValue::String(database_name.to_string()),
                    JsonValue::String("pg_catalog".into()),
                    JsonValue::String(col.pg_udt_name.into()),
                    JsonValue::String("NO".into()),
                    JsonValue::String("NEVER".into()),
                    JsonValue::String("YES".into()),
                ]);
            }
        }
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "table_catalog".into(),
                "table_schema".into(),
                "table_name".into(),
                "column_name".into(),
                "ordinal_position".into(),
                "column_default".into(),
                "is_nullable".into(),
                "data_type".into(),
                "character_maximum_length".into(),
                "character_octet_length".into(),
                "numeric_precision".into(),
                "numeric_precision_radix".into(),
                "numeric_scale".into(),
                "datetime_precision".into(),
                "udt_catalog".into(),
                "udt_schema".into(),
                "udt_name".into(),
                "is_identity".into(),
                "is_generated".into(),
                "is_updatable".into(),
            ],
            vec![
                OID_TEXT, OID_TEXT, OID_TEXT, OID_TEXT, OID_INT4, OID_TEXT, OID_TEXT, OID_TEXT,
                OID_INT4, OID_INT4, OID_INT4, OID_INT4, OID_INT4, OID_INT4, OID_TEXT, OID_TEXT,
                OID_TEXT, OID_TEXT, OID_TEXT, OID_TEXT,
            ],
            rows,
            session_user,
        ));
    }

    // 4. `information_schema.schemata`
    if primary_is_info("schemata") || has_info("schemata") {
        let rows = vec![
            vec![
                JsonValue::String(database_name.to_string()),
                JsonValue::String("public".into()),
                JsonValue::String(session_user.to_string()),
                JsonValue::Null,
                JsonValue::Null,
                JsonValue::Null,
                JsonValue::Null,
            ],
            vec![
                JsonValue::String(database_name.to_string()),
                JsonValue::String("pg_catalog".into()),
                JsonValue::String("trajectdb".into()),
                JsonValue::Null,
                JsonValue::Null,
                JsonValue::Null,
                JsonValue::Null,
            ],
            vec![
                JsonValue::String(database_name.to_string()),
                JsonValue::String("information_schema".into()),
                JsonValue::String("trajectdb".into()),
                JsonValue::Null,
                JsonValue::Null,
                JsonValue::Null,
                JsonValue::Null,
            ],
        ];
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "catalog_name".into(),
                "schema_name".into(),
                "schema_owner".into(),
                "default_character_set_catalog".into(),
                "default_character_set_schema".into(),
                "default_character_set_name".into(),
                "sql_path".into(),
            ],
            vec![
                OID_TEXT, OID_TEXT, OID_TEXT, OID_TEXT, OID_TEXT, OID_TEXT, OID_TEXT,
            ],
            rows,
            session_user,
        ));
    }

    // 5. `pg_catalog.pg_tables` / `pg_tables`
    if primary_is_pg("pg_tables") || has_pg("pg_tables") {
        let rels = collect_pg_catalog_relations(db, &catalog_access);
        let rows: Vec<Vec<JsonValue>> = rels
            .into_iter()
            .map(|r| {
                vec![
                    JsonValue::String("public".into()),
                    JsonValue::String(r.name),
                    JsonValue::String(session_user.to_string()),
                    JsonValue::Null,
                    JsonValue::Bool(true),
                    JsonValue::Bool(false),
                    JsonValue::Bool(false),
                    JsonValue::Bool(true),
                ]
            })
            .collect();
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "schemaname".into(),
                "tablename".into(),
                "tableowner".into(),
                "tablespace".into(),
                "hasindexes".into(),
                "hasrules".into(),
                "hastriggers".into(),
                "rowsecurity".into(),
            ],
            vec![
                OID_TEXT, OID_TEXT, OID_TEXT, OID_TEXT, OID_BOOL, OID_BOOL, OID_BOOL, OID_BOOL,
            ],
            rows,
            session_user,
        ));
    }

    // 6. `pg_catalog.pg_views` / `pg_views`
    if primary_is_pg("pg_views") || has_pg("pg_views") {
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "schemaname".into(),
                "viewname".into(),
                "viewowner".into(),
                "definition".into(),
            ],
            vec![OID_TEXT, OID_TEXT, OID_TEXT, OID_TEXT],
            Vec::new(),
            session_user,
        ));
    }

    // 7. `pg_catalog.pg_matviews` / `pg_matviews`
    if primary_is_pg("pg_matviews") || has_pg("pg_matviews") {
        let mut rows = Vec::new();
        let mut seen = std::collections::HashSet::new();
        if let Ok(mvs) = db.mv_catalog().list_mvs() {
            for mv in mvs {
                if catalog_access.can_see_mv(&mv) && seen.insert(mv.name.to_ascii_lowercase()) {
                    let def_str = format!("MATERIALIZED VIEW {} FROM {:?}", mv.name, mv.source_table);
                    rows.push(vec![
                        JsonValue::String("public".into()),
                        JsonValue::String(mv.name),
                        JsonValue::String(session_user.to_string()),
                        JsonValue::Null,
                        JsonValue::Bool(true),
                        JsonValue::Bool(true),
                        JsonValue::String(def_str),
                    ]);
                }
            }
        }
        if let Ok(mvs) = db.list_materialized_views() {
            for mv in mvs {
                if catalog_access.can_see_legacy_mv(&mv)
                    && seen.insert(mv.name.to_ascii_lowercase())
                {
                    rows.push(vec![
                        JsonValue::String("public".into()),
                        JsonValue::String(mv.name),
                        JsonValue::String(
                            mv.owner_role
                                .unwrap_or_else(|| session_user.to_string()),
                        ),
                        JsonValue::Null,
                        JsonValue::Bool(false),
                        JsonValue::Bool(true),
                        JsonValue::String(mv.query_sql),
                    ]);
                }
            }
        }
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "schemaname".into(),
                "matviewname".into(),
                "matviewowner".into(),
                "tablespace".into(),
                "hasindexes".into(),
                "ispopulated".into(),
                "definition".into(),
            ],
            vec![
                OID_TEXT, OID_TEXT, OID_TEXT, OID_TEXT, OID_BOOL, OID_BOOL, OID_TEXT,
            ],
            rows,
            session_user,
        ));
    }

    // 8. `pg_catalog.pg_settings` / `pg_settings`
    if primary_is_pg("pg_settings") || has_pg("pg_settings") {
        let mut entries: Vec<(String, String)> = session_params
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let rows: Vec<Vec<JsonValue>> = entries
            .into_iter()
            .map(|(k, v)| vec![JsonValue::String(k), JsonValue::String(v)])
            .collect();
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec!["name".into(), "setting".into()],
            vec![OID_TEXT, OID_TEXT],
            rows,
            session_user,
        ));
    }

    // 9. `pg_catalog.pg_database` / `pg_database`
    if primary_is_pg("pg_database") || has_pg("pg_database") {
        let rows = vec![vec![
            JsonValue::Int(16384),
            JsonValue::String(database_name.to_string()),
            JsonValue::Int(10),
            JsonValue::Int(6), // UTF8
            JsonValue::String("en_US.UTF-8".into()),
            JsonValue::String("en_US.UTF-8".into()),
            JsonValue::Bool(false),
            JsonValue::Bool(true),
            JsonValue::Int(-1),
            JsonValue::Int(1663),
        ]];
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "oid".into(),
                "datname".into(),
                "datdba".into(),
                "encoding".into(),
                "datcollate".into(),
                "datctype".into(),
                "datistemplate".into(),
                "datallowconn".into(),
                "datconnlimit".into(),
                "dattablespace".into(),
            ],
            vec![
                OID_OID, OID_NAME, OID_OID, OID_INT4, OID_TEXT, OID_TEXT, OID_BOOL, OID_BOOL,
                OID_INT4, OID_OID,
            ],
            rows,
            session_user,
        ));
    }

    // 10. `pg_catalog.pg_roles` / `pg_user` / `pg_authid`
    if primary_is_pg("pg_roles")
        || primary_is_pg("pg_authid")
        || has_pg("pg_roles")
        || has_pg("pg_authid")
    {
        let is_super = db.is_role_superuser(ctx.role);
        let mut rows = vec![vec![
            JsonValue::Int(10),
            JsonValue::String(session_user.to_string()),
            JsonValue::Bool(is_super),
            JsonValue::Bool(true),
            JsonValue::Bool(is_super),
            JsonValue::Bool(is_super),
            JsonValue::Bool(true),
            JsonValue::Bool(false),
            JsonValue::Bool(is_super),
            JsonValue::Int(-1),
            JsonValue::String("********".into()),
            JsonValue::Null,
        ]];
        if session_user != "trajectdb" {
            rows.push(vec![
                JsonValue::Int(11),
                JsonValue::String("trajectdb".into()),
                JsonValue::Bool(true),
                JsonValue::Bool(true),
                JsonValue::Bool(true),
                JsonValue::Bool(true),
                JsonValue::Bool(true),
                JsonValue::Bool(false),
                JsonValue::Bool(true),
                JsonValue::Int(-1),
                JsonValue::String("********".into()),
                JsonValue::Null,
            ]);
        }
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "oid".into(),
                "rolname".into(),
                "rolsuper".into(),
                "rolinherit".into(),
                "rolcreaterole".into(),
                "rolcreatedb".into(),
                "rolcanlogin".into(),
                "rolreplication".into(),
                "rolbypassrls".into(),
                "rolconnlimit".into(),
                "rolpassword".into(),
                "rolvaliduntil".into(),
            ],
            vec![
                OID_OID, OID_NAME, OID_BOOL, OID_BOOL, OID_BOOL, OID_BOOL, OID_BOOL, OID_BOOL,
                OID_BOOL, OID_INT4, OID_TEXT, OID_TIMESTAMPTZ,
            ],
            rows,
            session_user,
        ));
    }
    if primary_is_pg("pg_user") || has_pg("pg_user") {
        let is_super = db.is_role_superuser(ctx.role);
        let rows = vec![vec![
            JsonValue::String(session_user.to_string()),
            JsonValue::Int(10),
            JsonValue::Bool(is_super),
            JsonValue::Bool(is_super),
            JsonValue::Bool(false),
            JsonValue::Bool(is_super),
            JsonValue::String("********".into()),
            JsonValue::Null,
            JsonValue::Null,
        ]];
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "usename".into(),
                "usesysid".into(),
                "usecreatedb".into(),
                "usesuper".into(),
                "userepl".into(),
                "usebypassrls".into(),
                "passwd".into(),
                "valuntil".into(),
                "useconfig".into(),
            ],
            vec![
                OID_NAME, OID_OID, OID_BOOL, OID_BOOL, OID_BOOL, OID_BOOL, OID_TEXT,
                OID_TIMESTAMPTZ, OID_TEXT_ARRAY,
            ],
            rows,
            session_user,
        ));
    }

    // 11. `pg_catalog.pg_am` / `pg_am`
    if primary_is_pg("pg_am") || (has_pg("pg_am") && !has_pg("pg_class") && !has_pg("pg_index")) {
        let rows = vec![
            vec![
                JsonValue::Int(2),
                JsonValue::String("heap".into()),
                JsonValue::String("heap_tableam_handler".into()),
                JsonValue::String("t".into()),
            ],
            vec![
                JsonValue::Int(403),
                JsonValue::String("btree".into()),
                JsonValue::String("bthandler".into()),
                JsonValue::String("i".into()),
            ],
            vec![
                JsonValue::Int(405),
                JsonValue::String("hash".into()),
                JsonValue::String("hashhandler".into()),
                JsonValue::String("i".into()),
            ],
            vec![
                JsonValue::Int(783),
                JsonValue::String("gist".into()),
                JsonValue::String("gisthandler".into()),
                JsonValue::String("i".into()),
            ],
            vec![
                JsonValue::Int(2742),
                JsonValue::String("gin".into()),
                JsonValue::String("ginhandler".into()),
                JsonValue::String("i".into()),
            ],
        ];
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "oid".into(),
                "amname".into(),
                "amhandler".into(),
                "amtype".into(),
            ],
            vec![OID_OID, OID_NAME, OID_REGPROC, OID_CHAR],
            rows,
            session_user,
        ));
    }

    // 12. `pg_catalog.pg_tablespace` / `pg_tablespace`
    if primary_is_pg("pg_tablespace")
        || (has_pg("pg_tablespace") && !has_pg("pg_class") && !has_pg("pg_database"))
    {
        let rows = vec![
            vec![
                JsonValue::Int(1663),
                JsonValue::String("pg_default".into()),
                JsonValue::Int(10),
                JsonValue::Null,
                JsonValue::Null,
            ],
            vec![
                JsonValue::Int(1664),
                JsonValue::String("pg_global".into()),
                JsonValue::Int(10),
                JsonValue::Null,
                JsonValue::Null,
            ],
        ];
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "oid".into(),
                "spcname".into(),
                "spcowner".into(),
                "spcacl".into(),
                "spcoptions".into(),
            ],
            vec![OID_OID, OID_NAME, OID_OID, OID_TEXT_ARRAY, OID_TEXT_ARRAY],
            rows,
            session_user,
        ));
    }

    // 13. `pg_catalog.pg_type` / `pg_type` (handles `pg_type LEFT JOIN pg_class` / `pg_namespace` / `pg_range`!)
    if primary_is_pg("pg_type")
        || (has_pg("pg_type") && !has_pg("pg_attribute") && !has_pg("pg_class") && !has_pg("pg_enum"))
    {
        let rows = build_pg_type_catalog_rows();
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "oid".into(),
                "typname".into(),
                "typnamespace".into(),
                "typowner".into(),
                "typlen".into(),
                "typbyval".into(),
                "typtype".into(),
                "typcategory".into(),
                "typispreferred".into(),
                "typisdefined".into(),
                "typdelim".into(),
                "typrelid".into(),
                "typelem".into(),
                "typarray".into(),
                "typbasetype".into(),
                "typtypmod".into(),
                "typnotnull".into(),
                "typndims".into(),
                "typinput".into(),
                "typoutput".into(),
                "nspname".into(),
                "relname".into(),
                "rngsubtype".into(),
            ],
            vec![
                OID_OID, OID_NAME, OID_OID, OID_OID, OID_INT2, OID_BOOL, OID_CHAR, OID_CHAR,
                OID_BOOL, OID_BOOL, OID_CHAR, OID_OID, OID_OID, OID_OID, OID_OID, OID_INT4,
                OID_BOOL, OID_INT4, OID_TEXT, OID_TEXT, OID_NAME, OID_NAME, OID_OID,
            ],
            rows,
            session_user,
        ));
    }

    // 13b. `pgjdbc` `DatabaseMetaData.getPrimaryKeys` (`pg_index` + `pg_attribute` + `PK_NAME`/`KEY_SEQ`).
    //      Narrowed to `getPrimaryKeys` projections so `getBestRowIdentifier` (`SELECT a.attname,
    //      a.atttypid, a.atttypmod ... _pg_expandarray(i.indkey) ...`) is not hijacked.
    if has_pg("pg_index")
        && has_pg("pg_attribute")
        && upper.contains("PK_NAME")
        && upper.contains("KEY_SEQ")
    {
        let schema_filter = extract_pg_eq_or_like_literal(trimmed, "nspname");
        let table_filter = extract_pg_eq_or_like_literal(trimmed, "relname");
        let schema_matches = match schema_filter.as_ref() {
            None => true,
            Some((pat, is_like)) => {
                if *is_like {
                    pg_like_match("public", pat, true, None)
                } else {
                    pat.eq_ignore_ascii_case("public")
                }
            }
        };
        let mut rows: Vec<Vec<JsonValue>> = Vec::new();
        if schema_matches {
            let rels = collect_pg_catalog_relations(db, &catalog_access);
            for rel in rels {
                if rel.primary_key_cols.is_empty() {
                    continue;
                }
                if let Some((ref pat, is_like)) = table_filter {
                    let ok = if is_like {
                        pg_like_match(&rel.name, pat, true, None)
                    } else {
                        rel.name.eq_ignore_ascii_case(pat)
                    };
                    if !ok {
                        continue;
                    }
                }
                let pk_name = format!("{}_pkey", rel.name);
                for (seq, pk_col) in rel.primary_key_cols.iter().enumerate() {
                    let col_name = rel
                        .columns
                        .iter()
                        .find(|c| c.name.eq_ignore_ascii_case(pk_col))
                        .map(|c| c.name.clone())
                        .unwrap_or_else(|| pk_col.clone());
                    rows.push(vec![
                        JsonValue::Null,
                        JsonValue::String("public".into()),
                        JsonValue::String(rel.name.clone()),
                        JsonValue::String(col_name),
                        JsonValue::Int((seq + 1) as i64),
                        JsonValue::String(pk_name.clone()),
                    ]);
                }
            }
            rows.sort_by(|a, b| {
                let ta = a[2].as_str().unwrap_or("");
                let tb = b[2].as_str().unwrap_or("");
                let pa = a[5].as_str().unwrap_or("");
                let pb = b[5].as_str().unwrap_or("");
                let ka = a[4].as_i64().unwrap_or(0);
                let kb = b[4].as_i64().unwrap_or(0);
                ta.cmp(tb).then_with(|| pa.cmp(pb)).then_with(|| ka.cmp(&kb))
            });
        }
        let n = rows.len();
        return Some(PgExecOutcome::Rows {
            columns: vec![
                "table_cat".into(),
                "table_schem".into(),
                "table_name".into(),
                "column_name".into(),
                "key_seq".into(),
                "pk_name".into(),
            ],
            col_types: vec![
                OID_TEXT.into(),
                OID_NAME.into(),
                OID_NAME.into(),
                OID_NAME.into(),
                OID_INT2.into(),
                OID_NAME.into(),
            ],
            rows,
            command_tag: format!("SELECT {n}"),
        });
    }

    // 14. `pg_catalog.pg_index` / `pg_index`
    if primary_is_pg("pg_index") || (has_pg("pg_index") && !has_pg("pg_attribute")) {
        let schema_filter = extract_pg_eq_or_like_literal(trimmed, "nspname");
        let oid_filter = extract_pg_oid_eq_literal(trimmed, "oid")
            .or_else(|| extract_pg_oid_eq_literal(trimmed, "indrelid"));
        let table_filter = extract_pg_eq_or_like_literal(trimmed, "relname");
        let schema_matches = match schema_filter.as_ref() {
            None => true,
            Some((pat, is_like)) => {
                if *is_like {
                    pg_like_match("public", pat, true, None)
                } else {
                    pat.eq_ignore_ascii_case("public")
                }
            }
        };

        // 14a. `pgjdbc` `DatabaseMetaData.getIndexInfo` derived-subquery shape: return properly
        //      filtered index metadata columns instead of unfiltered/all-NULL rows.
        if upper.contains("INDEX_QUALIFIER") && upper.contains("ORDINAL_POSITION") {
            let mut idx_rows: Vec<Vec<JsonValue>> = Vec::new();
            if schema_matches {
                let rels = collect_pg_catalog_relations(db, &catalog_access);
                for rel in rels {
                    if rel.primary_key_cols.is_empty() {
                        continue;
                    }
                    if let Some(target_oid) = oid_filter
                        && rel.oid != target_oid
                    {
                        continue;
                    }
                    if let Some((ref pat, is_like)) = table_filter {
                        let ok = if is_like {
                            pg_like_match(&rel.name, pat, true, None)
                        } else {
                            rel.name.eq_ignore_ascii_case(pat)
                        };
                        if !ok {
                            continue;
                        }
                    }
                    let idx_name = format!("{}_pkey", rel.name);
                    for (seq, pk_col) in rel.primary_key_cols.iter().enumerate() {
                        let col_name = rel
                            .columns
                            .iter()
                            .find(|c| c.name.eq_ignore_ascii_case(pk_col))
                            .map(|c| c.name.clone())
                            .unwrap_or_else(|| pk_col.clone());
                        idx_rows.push(vec![
                            JsonValue::Null,
                            JsonValue::String("public".into()),
                            JsonValue::String(rel.name.clone()),
                            JsonValue::Bool(false),
                            JsonValue::Null,
                            JsonValue::String(idx_name.clone()),
                            JsonValue::Int(3), // tableIndexOther
                            JsonValue::Int((seq + 1) as i64),
                            JsonValue::String(col_name),
                            JsonValue::String("A".into()),
                            JsonValue::Int(0),
                            JsonValue::Int(0),
                            JsonValue::Null,
                        ]);
                    }
                }
            }
            let n = idx_rows.len();
            return Some(PgExecOutcome::Rows {
                columns: vec![
                    "table_cat".into(),
                    "table_schem".into(),
                    "table_name".into(),
                    "non_unique".into(),
                    "index_qualifier".into(),
                    "index_name".into(),
                    "type".into(),
                    "ordinal_position".into(),
                    "column_name".into(),
                    "asc_or_desc".into(),
                    "cardinality".into(),
                    "pages".into(),
                    "filter_condition".into(),
                ],
                col_types: vec![
                    OID_TEXT.into(),
                    OID_NAME.into(),
                    OID_NAME.into(),
                    OID_BOOL.into(),
                    OID_TEXT.into(),
                    OID_NAME.into(),
                    OID_INT2.into(),
                    OID_INT2.into(),
                    OID_NAME.into(),
                    OID_TEXT.into(),
                    OID_INT8.into(),
                    OID_INT4.into(),
                    OID_TEXT.into(),
                ],
                rows: idx_rows,
                command_tag: format!("SELECT {n}"),
            });
        }

        let mut rows = Vec::new();
        if schema_matches {
            let rels = collect_pg_catalog_relations(db, &catalog_access);
            for rel in rels {
                if rel.primary_key_cols.is_empty() {
                    continue;
                }
                if let Some(target_oid) = oid_filter
                    && rel.oid != target_oid
                {
                    continue;
                }
                if oid_filter.is_none()
                    && let Some((ref pat, is_like)) = table_filter
                {
                    let idx_name = format!("{}_pkey", rel.name);
                    let ok = if is_like {
                        pg_like_match(&rel.name, pat, true, None)
                            || pg_like_match(&idx_name, pat, true, None)
                    } else {
                        rel.name.eq_ignore_ascii_case(pat) || idx_name.eq_ignore_ascii_case(pat)
                    };
                    if !ok {
                        continue;
                    }
                }
                let attnums: Vec<String> = rel
                    .primary_key_cols
                    .iter()
                    .filter_map(|pk| {
                        rel.columns
                            .iter()
                            .position(|c| c.name.eq_ignore_ascii_case(pk))
                            .map(|idx| (idx + 1).to_string())
                    })
                    .collect();
                if attnums.is_empty() {
                    continue;
                }
                let natts = attnums.len() as i64;
                rows.push(vec![
                    JsonValue::Int(rel.oid),
                    JsonValue::Int(rel.oid + 100_000),
                    JsonValue::Int(rel.oid),
                    JsonValue::Int(natts),
                    JsonValue::Int(natts),
                    JsonValue::Bool(true),
                    JsonValue::Bool(true),
                    JsonValue::Bool(false),
                    JsonValue::Bool(true),
                    JsonValue::Bool(false),
                    JsonValue::Bool(true),
                    JsonValue::Bool(false),
                    JsonValue::Bool(true),
                    JsonValue::Bool(true),
                    JsonValue::Bool(false),
                    JsonValue::String(attnums.join(" ")),
                    JsonValue::String(vec!["0"; attnums.len()].join(" ")),
                    JsonValue::String(vec!["0"; attnums.len()].join(" ")),
                    JsonValue::String(vec!["0"; attnums.len()].join(" ")),
                    JsonValue::Null,
                    JsonValue::Null,
                    JsonValue::String(format!("{}_pkey", rel.name)),
                    JsonValue::String("public".into()),
                ]);
            }
        }
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "oid".into(),
                "indexrelid".into(),
                "indrelid".into(),
                "indnatts".into(),
                "indnkeyatts".into(),
                "indisunique".into(),
                "indisprimary".into(),
                "indisexclusion".into(),
                "indimmediate".into(),
                "indisclustered".into(),
                "indisvalid".into(),
                "indcheckxmin".into(),
                "indisready".into(),
                "indislive".into(),
                "indisreplident".into(),
                "indkey".into(),
                "indcollation".into(),
                "indclass".into(),
                "indoption".into(),
                "indexprs".into(),
                "indpred".into(),
                "relname".into(),
                "nspname".into(),
            ],
            vec![
                OID_OID, OID_OID, OID_OID, OID_INT2, OID_INT2, OID_BOOL, OID_BOOL, OID_BOOL,
                OID_BOOL, OID_BOOL, OID_BOOL, OID_BOOL, OID_BOOL, OID_BOOL, OID_BOOL, OID_TEXT,
                OID_TEXT, OID_TEXT, OID_TEXT, OID_TEXT, OID_TEXT, OID_NAME, OID_NAME,
            ],
            rows,
            session_user,
        ));
    }

    // 14b. `pg_catalog.pg_statistic_ext` (queried by `psql \d` / `\d+` in PG 14-17).
    //      Do not shadow queries whose primary table is `pg_class` or `pg_attribute` (e.g. `pg_class LEFT JOIN ...`).
    if primary_is_pg("pg_statistic_ext")
        || (has_pg("pg_statistic_ext") && !primary_is_pg("pg_class") && !primary_is_pg("pg_attribute"))
    {
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "oid".into(),
                "stxrelid".into(),
                "stxname".into(),
                "stxnamespace".into(),
                "stxowner".into(),
                "stxstattarget".into(),
                "stxkeys".into(),
                "stxkind".into(),
                "stxexprs".into(),
                "nsp".into(),
                "columns".into(),
                "ndist_enabled".into(),
                "deps_enabled".into(),
                "mcv_enabled".into(),
            ],
            vec![
                OID_OID, OID_OID, OID_NAME, OID_OID, OID_OID, OID_INT4, OID_TEXT, OID_TEXT_ARRAY,
                OID_TEXT, OID_TEXT, OID_TEXT, OID_BOOL, OID_BOOL, OID_BOOL,
            ],
            Vec::new(),
            session_user,
        ));
    }

    // 14c. `pg_catalog.pg_policy` (queried by `psql \d` / `\d+` when `relrowsecurity` is set)
    if primary_is_pg("pg_policy")
        || (has_pg("pg_policy") && !primary_is_pg("pg_class") && !primary_is_pg("pg_attribute"))
    {
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "oid".into(),
                "polname".into(),
                "polrelid".into(),
                "polcmd".into(),
                "polpermissive".into(),
                "polroles".into(),
                "polqual".into(),
                "polwithcheck".into(),
            ],
            vec![
                OID_OID, OID_NAME, OID_OID, OID_CHAR, OID_BOOL, OID_OID_ARRAY, OID_TEXT, OID_TEXT,
            ],
            Vec::new(),
            session_user,
        ));
    }

    // 14d. `pg_catalog.pg_publication` / `pg_publication_rel` / `pg_publication_namespace` / `pg_publication_tables`
    if primary_is_pg("pg_publication")
        || primary_is_pg("pg_publication_rel")
        || primary_is_pg("pg_publication_namespace")
        || primary_is_pg("pg_publication_tables")
        || ((has_pg("pg_publication")
            || has_pg("pg_publication_rel")
            || has_pg("pg_publication_namespace")
            || has_pg("pg_publication_tables"))
            && !primary_is_pg("pg_class")
            && !primary_is_pg("pg_attribute"))
    {
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "oid".into(),
                "pubname".into(),
                "pubowner".into(),
                "puballtables".into(),
                "prpubid".into(),
                "prrelid".into(),
                "prqual".into(),
                "prattrs".into(),
                "pnpubid".into(),
                "pnnspid".into(),
            ],
            vec![
                OID_OID, OID_NAME, OID_OID, OID_BOOL, OID_OID, OID_OID, OID_TEXT, OID_INT2_ARRAY,
                OID_OID, OID_OID,
            ],
            Vec::new(),
            session_user,
        ));
    }

    // 14e. `pg_catalog.pg_trigger`, `pg_rewrite`, `pg_rules`, `pg_foreign_table`, `pg_partitioned_table`
    if primary_is_pg("pg_trigger")
        || primary_is_pg("pg_rewrite")
        || primary_is_pg("pg_rules")
        || primary_is_pg("pg_foreign_table")
        || primary_is_pg("pg_partitioned_table")
        || ((has_pg("pg_trigger")
            || has_pg("pg_rewrite")
            || has_pg("pg_rules")
            || has_pg("pg_foreign_table")
            || has_pg("pg_partitioned_table"))
            && !primary_is_pg("pg_class")
            && !primary_is_pg("pg_attribute"))
    {
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "oid".into(),
                "tgname".into(),
                "tgrelid".into(),
                "tgenabled".into(),
                "tgisinternal".into(),
                "rulename".into(),
                "ev_class".into(),
                "ftrelid".into(),
                "partrelid".into(),
                "partstrat".into(),
            ],
            vec![
                OID_OID, OID_NAME, OID_OID, OID_CHAR, OID_BOOL, OID_NAME, OID_OID, OID_OID,
                OID_OID, OID_CHAR,
            ],
            Vec::new(),
            session_user,
        ));
    }

    // 15. `pg_catalog.pg_constraint` / `pg_constraint`
    if primary_is_pg("pg_constraint") || has_pg("pg_constraint") {
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "oid".into(),
                "conname".into(),
                "connamespace".into(),
                "contype".into(),
                "condeferrable".into(),
                "condeferred".into(),
                "convalidated".into(),
                "conrelid".into(),
                "contypid".into(),
                "conindid".into(),
                "conparentid".into(),
                "confrelid".into(),
                "confupdtype".into(),
                "confdeltype".into(),
                "confmatchtype".into(),
                "conislocal".into(),
                "coninhcount".into(),
                "connoinherit".into(),
                "conkey".into(),
                "confkey".into(),
                "conbin".into(),
                "relname".into(),
                "nspname".into(),
            ],
            vec![
                OID_OID, OID_NAME, OID_OID, OID_CHAR, OID_BOOL, OID_BOOL, OID_BOOL, OID_OID,
                OID_OID, OID_OID, OID_OID, OID_OID, OID_CHAR, OID_CHAR, OID_CHAR, OID_BOOL,
                OID_INT4, OID_BOOL, OID_INT2_ARRAY, OID_INT2_ARRAY, OID_TEXT, OID_NAME, OID_NAME,
            ],
            Vec::new(),
            session_user,
        ));
    }

    // 16. `pg_catalog.pg_attrdef` / `pg_attrdef`
    if primary_is_pg("pg_attrdef") || (has_pg("pg_attrdef") && !has_pg("pg_attribute")) {
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "oid".into(),
                "adrelid".into(),
                "adnum".into(),
                "adbin".into(),
                "adsrc".into(),
                "relname".into(),
                "nspname".into(),
            ],
            vec![OID_OID, OID_OID, OID_INT2, OID_TEXT, OID_TEXT, OID_NAME, OID_NAME],
            Vec::new(),
            session_user,
        ));
    }

    // 17. `pg_catalog.pg_enum` / `pg_enum`
    if primary_is_pg("pg_enum") || has_pg("pg_enum") {
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "oid".into(),
                "enumtypid".into(),
                "enumsortorder".into(),
                "enumlabel".into(),
            ],
            vec![OID_OID, OID_OID, OID_FLOAT4, OID_NAME],
            Vec::new(),
            session_user,
        ));
    }

    // 18. `pg_catalog.pg_range` / `pg_range`
    if primary_is_pg("pg_range") || (has_pg("pg_range") && !has_pg("pg_type")) {
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "rngtypid".into(),
                "rngsubtype".into(),
                "rngmultitypid".into(),
                "rngcollation".into(),
                "rngsubopc".into(),
                "rngcanonical".into(),
                "rngsubdiff".into(),
            ],
            vec![
                OID_OID, OID_OID, OID_OID, OID_OID, OID_OID, OID_REGPROC, OID_REGPROC,
            ],
            Vec::new(),
            session_user,
        ));
    }

    // 19. `pg_catalog.pg_inherits` / `pg_inherits`
    if primary_is_pg("pg_inherits") || has_pg("pg_inherits") {
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "inhrelid".into(),
                "inhparent".into(),
                "inhseqno".into(),
                "inhdetachpending".into(),
            ],
            vec![OID_OID, OID_OID, OID_INT4, OID_BOOL],
            Vec::new(),
            session_user,
        ));
    }

    // 20. `pg_catalog.pg_description` / `pg_description`
    if primary_is_pg("pg_description")
        || (has_pg("pg_description")
            && !has_pg("pg_class")
            && !has_pg("pg_attribute")
            && !has_pg("pg_namespace"))
    {
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "objoid".into(),
                "classoid".into(),
                "objsubid".into(),
                "description".into(),
            ],
            vec![OID_OID, OID_OID, OID_INT4, OID_TEXT],
            Vec::new(),
            session_user,
        ));
    }

    // 21. `pg_catalog.pg_attribute` / `pg_attribute` (RBAC + owner-filtered + MV cols + `c.relname` join!)
    if primary_is_pg("pg_attribute") || has_pg("pg_attribute") {
        let rels = collect_pg_catalog_relations(db, &catalog_access);
        let mut rows = Vec::new();
        for rel in rels {
            for (idx, col) in rel.columns.into_iter().enumerate() {
                rows.push(vec![
                    JsonValue::Int(rel.oid),
                    JsonValue::String(col.name),
                    JsonValue::Int(col.oid as i64),
                    JsonValue::Int(oid_type_size(col.oid) as i64),
                    JsonValue::Int((idx + 1) as i64),
                    JsonValue::Int(0),
                    JsonValue::Int(-1),
                    JsonValue::Bool(!col.is_nullable),
                    JsonValue::Bool(false),
                    JsonValue::Bool(false),
                    JsonValue::Bool(true),
                    JsonValue::String(String::new()),
                    JsonValue::String(String::new()),
                    JsonValue::Int(0),
                    JsonValue::String("x".into()),
                    JsonValue::String(String::new()),
                    JsonValue::Int(-1),
                    JsonValue::String(rel.name.clone()),
                    JsonValue::String(rel.relkind.into()),
                    JsonValue::Int(2200),
                    JsonValue::String("public".into()),
                    JsonValue::String(pg_typname_by_oid(col.oid).into()),
                    JsonValue::String("b".into()),
                    JsonValue::Null,
                    JsonValue::Null,
                ]);
            }
        }
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "attrelid".into(),
                "attname".into(),
                "atttypid".into(),
                "attlen".into(),
                "attnum".into(),
                "attndims".into(),
                "atttypmod".into(),
                "attnotnull".into(),
                "atthasdef".into(),
                "attisdropped".into(),
                "attislocal".into(),
                "attidentity".into(),
                "attgenerated".into(),
                "attcollation".into(),
                "attstorage".into(),
                "attcompression".into(),
                "attstattarget".into(),
                "relname".into(),
                "relkind".into(),
                "relnamespace".into(),
                "nspname".into(),
                "typname".into(),
                "typtype".into(),
                "adbin".into(),
                "description".into(),
            ],
            vec![
                OID_OID, OID_NAME, OID_OID, OID_INT2, OID_INT2, OID_INT4, OID_INT4, OID_BOOL,
                OID_BOOL, OID_BOOL, OID_BOOL, OID_CHAR, OID_CHAR, OID_OID, OID_CHAR, OID_CHAR,
                OID_INT4, OID_NAME, OID_CHAR, OID_OID, OID_NAME, OID_NAME, OID_CHAR, OID_TEXT,
                OID_TEXT,
            ],
            rows,
            session_user,
        ));
    }

    // 22. `pg_catalog.pg_class` / `pg_class` (RBAC + owner-filtered; supports `JOIN pg_namespace`!)
    if primary_is_pg("pg_class") || has_pg("pg_class") {
        let rels = collect_pg_catalog_relations(db, &catalog_access);
        let rows: Vec<Vec<JsonValue>> = rels
            .into_iter()
            .map(|r| {
                vec![
                    JsonValue::Int(r.oid),
                    JsonValue::String(r.name),
                    JsonValue::Int(2200),
                    JsonValue::Int(0),
                    JsonValue::Int(0),
                    JsonValue::Int(10),
                    JsonValue::Int(2),
                    JsonValue::Int(r.oid),
                    JsonValue::Int(0),
                    JsonValue::Int(1),
                    JsonValue::Float(0.0),
                    JsonValue::Int(0),
                    JsonValue::Int(0),
                    JsonValue::Bool(true),
                    JsonValue::Bool(false),
                    JsonValue::String("p".into()),
                    JsonValue::String(r.relkind.into()),
                    JsonValue::Int(r.columns.len() as i64),
                    JsonValue::Int(0),
                    JsonValue::Bool(false),
                    JsonValue::Bool(false),
                    JsonValue::Bool(false),
                    JsonValue::Bool(true),
                    JsonValue::Bool(false),
                    JsonValue::Bool(true),
                    JsonValue::String("d".into()),
                    JsonValue::Bool(false),
                    JsonValue::String("public".into()),
                    JsonValue::Null,
                    JsonValue::String("pg_default".into()),
                    JsonValue::String("heap".into()),
                    JsonValue::Null,
                ]
            })
            .collect();
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "oid".into(),
                "relname".into(),
                "relnamespace".into(),
                "reltype".into(),
                "reloftype".into(),
                "relowner".into(),
                "relam".into(),
                "relfilenode".into(),
                "reltablespace".into(),
                "relpages".into(),
                "reltuples".into(),
                "relallvisible".into(),
                "reltoastrelid".into(),
                "relhasindex".into(),
                "relisshared".into(),
                "relpersistence".into(),
                "relkind".into(),
                "relnatts".into(),
                "relchecks".into(),
                "relhasrules".into(),
                "relhastriggers".into(),
                "relhassubclass".into(),
                "relrowsecurity".into(),
                "relforcerowsecurity".into(),
                "relispopulated".into(),
                "relreplident".into(),
                "relispartition".into(),
                "nspname".into(),
                "description".into(),
                "spcname".into(),
                "amname".into(),
                "reloptions".into(),
            ],
            vec![
                OID_OID, OID_NAME, OID_OID, OID_OID, OID_OID, OID_OID, OID_OID, OID_OID, OID_OID,
                OID_INT4, OID_FLOAT4, OID_INT4, OID_OID, OID_BOOL, OID_BOOL, OID_CHAR, OID_CHAR,
                OID_INT2, OID_INT2, OID_BOOL, OID_BOOL, OID_BOOL, OID_BOOL, OID_BOOL, OID_BOOL,
                OID_CHAR, OID_BOOL, OID_NAME, OID_TEXT, OID_NAME, OID_NAME, OID_TEXT_ARRAY,
            ],
            rows,
            session_user,
        ));
    }

    // 23. `pg_catalog.pg_namespace` / `pg_namespace`
    if primary_is_pg("pg_namespace") || has_pg("pg_namespace") {
        let rows = vec![
            vec![
                JsonValue::Int(11),
                JsonValue::String("pg_catalog".into()),
                JsonValue::Int(10),
                JsonValue::Null,
                JsonValue::Null,
            ],
            vec![
                JsonValue::Int(2200),
                JsonValue::String("public".into()),
                JsonValue::Int(10),
                JsonValue::Null,
                JsonValue::Null,
            ],
            vec![
                JsonValue::Int(13200),
                JsonValue::String("information_schema".into()),
                JsonValue::Int(10),
                JsonValue::Null,
                JsonValue::Null,
            ],
        ];
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "oid".into(),
                "nspname".into(),
                "nspowner".into(),
                "nspacl".into(),
                "description".into(),
            ],
            vec![OID_OID, OID_NAME, OID_OID, OID_TEXT_ARRAY, OID_TEXT],
            rows,
            session_user,
        ));
    }

    let _ = primary_table;
    None
}

struct PgCatalogCol {
    name: String,
    pg_data_type: &'static str,
    pg_udt_name: &'static str,
    oid: u32,
    scale: Option<u8>,
    is_nullable: bool,
    default_expr: Option<String>,
    is_nested_array: bool,
}

/// Extract an integer OID literal (`col = '16384'`, `col = 16384`, or `col = '16384'::pg_catalog.oid`)
/// compared to `col_name` (qualified or unqualified) anywhere inside `sql`.
fn extract_pg_oid_eq_literal(sql: &str, col_name: &str) -> Option<i64> {
    let lower = sql.to_ascii_lowercase();
    let needle = col_name.to_ascii_lowercase();
    let bytes = sql.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel_idx) = lower[search_from..].find(&needle) {
        let start = search_from + rel_idx;
        let end = start + needle.len();
        search_from = end;
        let prev_ok = start == 0
            || !bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'_';
        let next_ok = end == bytes.len()
            || !bytes[end].is_ascii_alphanumeric() && bytes[end] != b'_';
        if !prev_ok || !next_ok {
            continue;
        }
        let mut p = end;
        while p < bytes.len() && bytes[p].is_ascii_whitespace() {
            p += 1;
        }
        if bytes.get(p) != Some(&b'=') {
            continue;
        }
        p += 1;
        while p < bytes.len() && bytes[p].is_ascii_whitespace() {
            p += 1;
        }
        let quoted = bytes.get(p) == Some(&b'\'');
        if quoted {
            p += 1;
        }
        let num_start = p;
        while p < bytes.len() && bytes[p].is_ascii_digit() {
            p += 1;
        }
        if p == num_start {
            continue;
        }
        if quoted && bytes.get(p) != Some(&b'\'') {
            continue;
        }
        if let Ok(oid) = sql[num_start..p].parse::<i64>() {
            return Some(oid);
        }
    }
    None
}

/// Extract a single-quoted string literal compared to `col_name` (qualified or unqualified)
/// using `=` or `LIKE` anywhere inside `sql` (including inside a derived subquery `WHERE`).
fn extract_pg_eq_or_like_literal(sql: &str, col_name: &str) -> Option<(String, bool)> {
    let lower = sql.to_ascii_lowercase();
    let needle = col_name.to_ascii_lowercase();
    let bytes = sql.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel_idx) = lower[search_from..].find(&needle) {
        let start = search_from + rel_idx;
        let end = start + needle.len();
        search_from = end;
        let prev_ok = start == 0
            || !bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'_';
        let next_ok = end == bytes.len()
            || !bytes[end].is_ascii_alphanumeric() && bytes[end] != b'_';
        if !prev_ok || !next_ok {
            continue;
        }
        let mut p = end;
        while p < bytes.len() && bytes[p].is_ascii_whitespace() {
            p += 1;
        }
        let is_like = if bytes.get(p) == Some(&b'=') {
            p += 1;
            false
        } else if lower[p..].starts_with("like")
            && !bytes.get(p + 4).is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            p += 4;
            true
        } else if lower[p..].starts_with("ilike")
            && !bytes.get(p + 5).is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            p += 5;
            true
        } else {
            continue;
        };
        while p < bytes.len() && bytes[p].is_ascii_whitespace() {
            p += 1;
        }
        if matches!(bytes.get(p), Some(b'E' | b'e')) && bytes.get(p + 1) == Some(&b'\'') {
            p += 1;
        }
        if bytes.get(p) != Some(&b'\'') {
            continue;
        }
        p += 1;
        let mut val = String::new();
        while p < bytes.len() {
            if bytes[p] == b'\'' {
                if bytes.get(p + 1) == Some(&b'\'') {
                    val.push('\'');
                    p += 2;
                    continue;
                }
                return Some((val, is_like));
            }
            let ch = sql[p..].chars().next()?;
            val.push(ch);
            p += ch.len_utf8();
        }
    }
    None
}

struct PgCatalogRelation {
    oid: i64,
    name: String,
    relkind: &'static str,
    info_table_type: &'static str,
    columns: Vec<PgCatalogCol>,
    primary_key_cols: Vec<String>,
}

/// Unified RBAC- and owner-filtered catalog relation collector ensuring identical relation OIDs
/// across `pg_class`, `pg_attribute`, `pg_tables`, `information_schema.tables`, and `information_schema.columns`.
fn collect_pg_catalog_relations(
    db: &TrajectDb,
    catalog_access: &PgCatalogAccess,
) -> Vec<PgCatalogRelation> {
    let mut rels = Vec::new();
    let mut seen_names = std::collections::HashSet::new();
    let mut rel_oid = 16384i64;

    for (tname, cols) in built_in_catalog_tables() {
        if catalog_access.allows_table(tname) && seen_names.insert(tname.to_ascii_lowercase()) {
            let mut cdefs: Vec<PgCatalogCol> = cols
                .into_iter()
                .map(|(cname, dtype, oid)| {
                    let (_, udt, _) = ch_or_sql_type_to_pg(dtype);
                    PgCatalogCol {
                        name: cname.into(),
                        pg_data_type: dtype,
                        pg_udt_name: udt,
                        oid,
                        scale: None,
                        is_nullable: true,
                        default_expr: None,
                        is_nested_array: is_nested_array_sql_type(dtype),
                    }
                })
                .collect();
            for ext in db.builtin_table_extensions(tname) {
                if !cdefs
                    .iter()
                    .any(|c| c.name.eq_ignore_ascii_case(&ext.name))
                {
                    let (dt, udt, oid, nullable) = custom_col_type_to_pg(&ext.col_type);
                    let default_expr = ext.default_expr.clone().or_else(|| {
                        ext.default_value.as_ref().map(|v| match v {
                            JsonValue::String(s) => format!("'{}'", s.replace('\'', "''")),
                            other => other.to_canonical_string(),
                        })
                    });
                    cdefs.push(PgCatalogCol {
                        name: ext.name,
                        pg_data_type: dt,
                        pg_udt_name: udt,
                        oid,
                        scale: numeric_column_scale(&ext.col_type),
                        is_nullable: nullable,
                        default_expr,
                        is_nested_array: is_nested_array_col_type(&ext.col_type),
                    });
                }
            }
            rels.push(PgCatalogRelation {
                oid: rel_oid,
                name: tname.into(),
                relkind: "r",
                info_table_type: "BASE TABLE",
                columns: cdefs,
                primary_key_cols: Vec::new(),
            });
        }
        rel_oid += 1;
    }

    for (tname, cols, pks) in db.list_user_table_schemas_with_pks() {
        if catalog_access.allows_table(&tname) && seen_names.insert(tname.to_ascii_lowercase()) {
            let cdefs: Vec<PgCatalogCol> = cols
                .into_iter()
                .map(|(cname, dtype)| {
                    let (dt, udt, oid) = ch_or_sql_type_to_pg(&dtype);
                    let scale = PgResultType::from_cast(&dtype).scale;
                    PgCatalogCol {
                        name: cname,
                        pg_data_type: dt,
                        pg_udt_name: udt,
                        oid,
                        scale,
                        is_nullable: true,
                        default_expr: None,
                        is_nested_array: is_nested_array_sql_type(&dtype),
                    }
                })
                .collect();
            rels.push(PgCatalogRelation {
                oid: rel_oid,
                name: tname,
                relkind: "r",
                info_table_type: "BASE TABLE",
                columns: cdefs,
                primary_key_cols: pks,
            });
        }
        rel_oid += 1;
    }

    if let Ok(custom_schemas) = db.custom_tables().list_tables() {
        for schema in custom_schemas {
            if catalog_access.can_see_custom_table(&schema)
                && seen_names.insert(schema.name.to_ascii_lowercase())
            {
                let pks = schema.primary_key.clone();
                let cdefs: Vec<PgCatalogCol> = schema
                    .columns
                    .into_iter()
                    .map(|col| {
                        let (dt, udt, oid, nullable) = custom_col_type_to_pg(&col.col_type);
                        let default_expr = col.default_expr.clone().or_else(|| {
                            col.default_value.as_ref().map(|v| match v {
                                JsonValue::String(s) => format!("'{}'", s.replace('\'', "''")),
                                other => other.to_canonical_string(),
                            })
                        });
                        PgCatalogCol {
                            name: col.name,
                            pg_data_type: dt,
                            pg_udt_name: udt,
                            oid,
                            scale: numeric_column_scale(&col.col_type),
                            is_nullable: nullable,
                            default_expr,
                            is_nested_array: is_nested_array_col_type(&col.col_type),
                        }
                    })
                    .collect();
                rels.push(PgCatalogRelation {
                    oid: rel_oid,
                    name: schema.name,
                    relkind: "r",
                    info_table_type: "BASE TABLE",
                    columns: cdefs,
                    primary_key_cols: pks,
                });
            }
            rel_oid += 1;
        }
    }

    if let Ok(mvs) = db.mv_catalog().list_mvs() {
        for mv in mvs {
            if catalog_access.can_see_mv(&mv) && seen_names.insert(mv.name.to_ascii_lowercase()) {
                let mut cdefs = Vec::new();
                for gk in &mv.group_by_keys {
                    cdefs.push(PgCatalogCol {
                        name: gk.output_name().to_string(),
                        pg_data_type: "text",
                        pg_udt_name: "text",
                        oid: OID_TEXT,
                        scale: None,
                        is_nullable: true,
                        default_expr: None,
                        is_nested_array: false,
                    });
                }
                for agg in &mv.aggregates {
                    cdefs.push(PgCatalogCol {
                        name: agg.alias.clone(),
                        pg_data_type: "double precision",
                        pg_udt_name: "float8",
                        oid: OID_FLOAT8,
                        scale: None,
                        is_nullable: true,
                        default_expr: None,
                        is_nested_array: false,
                    });
                }
                rels.push(PgCatalogRelation {
                    oid: rel_oid,
                    name: mv.name,
                    relkind: "m",
                    info_table_type: "MATERIALIZED VIEW",
                    columns: cdefs,
                    primary_key_cols: Vec::new(),
                });
            }
            rel_oid += 1;
        }
    }

    rels
}

/// Resolve a PostgreSQL type name (e.g. `int8`, `pg_catalog.int4`, `text[]`, `hstore`) to its
/// catalog OID, returning `None` when the type does not exist (matching PostgreSQL `to_regtype`).
pub(crate) fn resolve_pg_type_oid_by_name(raw: &str) -> Option<i64> {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed
        .strip_prefix("pg_catalog.")
        .or_else(|| trimmed.strip_prefix("PG_CATALOG."))
        .unwrap_or(trimmed);
    let low = stripped.trim().trim_matches('"').to_ascii_lowercase();
    let oid = match low.as_str() {
        "bool" | "boolean" => OID_BOOL,
        "bytea" => OID_BYTEA,
        "char" => OID_CHAR,
        "name" => OID_NAME,
        "int8" | "bigint" => OID_INT8,
        "int2" | "smallint" => OID_INT2,
        "int4" | "int" | "integer" => OID_INT4,
        "regproc" => OID_REGPROC,
        "text" => OID_TEXT,
        "oid" => OID_OID,
        "json" => OID_JSON,
        "float4" | "real" => OID_FLOAT4,
        "float8" | "double precision" => OID_FLOAT8,
        "bpchar" | "character" => OID_BPCHAR,
        "varchar" | "character varying" => OID_VARCHAR,
        "date" => OID_DATE,
        "time" | "time without time zone" => OID_TIME,
        "timestamp" | "timestamp without time zone" => OID_TIMESTAMP,
        "timestamptz" | "timestamp with time zone" => OID_TIMESTAMPTZ,
        "numeric" | "decimal" => OID_NUMERIC,
        "regclass" => OID_REGCLASS,
        "regtype" => 2206,
        "uuid" => OID_UUID,
        "jsonb" => OID_JSONB,
        "_bool" | "bool[]" | "boolean[]" => OID_BOOL_ARRAY,
        "_int2" | "int2[]" | "smallint[]" => OID_INT2_ARRAY,
        "_int4" | "int4[]" | "int[]" | "integer[]" => OID_INT4_ARRAY,
        "_int8" | "int8[]" | "bigint[]" => OID_INT8_ARRAY,
        "_text" | "text[]" => OID_TEXT_ARRAY,
        "_varchar" | "varchar[]" | "character varying[]" => OID_VARCHAR_ARRAY,
        "_float4" | "float4[]" | "real[]" => OID_FLOAT4_ARRAY,
        "_float8" | "float8[]" | "double precision[]" => OID_FLOAT8_ARRAY,
        "_oid" | "oid[]" => OID_OID_ARRAY,
        "_uuid" | "uuid[]" => OID_UUID_ARRAY,
        "_jsonb" | "jsonb[]" => OID_JSONB_ARRAY,
        _ => return None,
    };
    Some(oid as i64)
}

/// Resolve a PostgreSQL relation name (e.g. `pg_catalog.pg_class`, `pg_class`, `public.spans`)
/// to its `pg_class.oid` for `::regclass` casts used by JDBC / SQLAlchemy / `psql`.
/// User tables are strictly filtered through the caller's `PgCatalogAccess` RBAC/owner visibility.
pub(crate) fn resolve_pg_class_oid_by_name(
    db: Option<&TrajectDb>,
    role: Option<&str>,
    raw: &str,
) -> Option<i64> {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() {
        return None;
    }
    let bare = trimmed
        .rsplit_once('.')
        .map(|(_, t)| t)
        .unwrap_or(trimmed)
        .trim_matches('"')
        .to_ascii_lowercase();
    let sys_oid = match bare.as_str() {
        "pg_type" => Some(1247),
        "pg_attribute" => Some(1249),
        "pg_proc" => Some(1255),
        "pg_class" => Some(1259),
        "pg_attrdef" => Some(2604),
        "pg_constraint" => Some(2606),
        "pg_description" => Some(2609),
        "pg_index" => Some(2610),
        "pg_namespace" => Some(2615),
        "pg_enum" => Some(3501),
        "pg_range" => Some(3541),
        _ => None,
    };
    if let Some(oid) = sys_oid {
        return Some(oid);
    }
    if let Some(db) = db {
        let access = PgCatalogAccess::resolve(db, role);
        for rel in collect_pg_catalog_relations(db, &access) {
            if rel.name.eq_ignore_ascii_case(&bare) {
                return Some(rel.oid);
            }
        }
    }
    None
}

/// Format a PostgreSQL type OID as a human-readable SQL type name for `pg_catalog.format_type(oid, typmod)`.
pub(crate) fn format_pg_type_name_by_oid(type_oid: u32, _typmod: i32) -> String {
    match type_oid {
        OID_BOOL => "boolean".into(),
        OID_BYTEA => "bytea".into(),
        OID_CHAR => "\"char\"".into(),
        OID_NAME => "name".into(),
        OID_INT8 => "bigint".into(),
        OID_INT2 => "smallint".into(),
        OID_INT4 => "integer".into(),
        OID_REGPROC => "regproc".into(),
        OID_TEXT => "text".into(),
        OID_OID => "oid".into(),
        OID_JSON => "json".into(),
        OID_FLOAT4 => "real".into(),
        OID_FLOAT8 => "double precision".into(),
        OID_BPCHAR => "character".into(),
        OID_VARCHAR => "character varying".into(),
        OID_DATE => "date".into(),
        OID_TIME => "time without time zone".into(),
        OID_TIMESTAMP => "timestamp without time zone".into(),
        OID_TIMESTAMPTZ => "timestamp with time zone".into(),
        OID_NUMERIC => "numeric".into(),
        OID_UUID => "uuid".into(),
        OID_JSONB => "jsonb".into(),
        OID_BOOL_ARRAY => "boolean[]".into(),
        OID_INT2_ARRAY => "smallint[]".into(),
        OID_INT4_ARRAY => "integer[]".into(),
        OID_INT8_ARRAY => "bigint[]".into(),
        OID_TEXT_ARRAY => "text[]".into(),
        OID_VARCHAR_ARRAY => "character varying[]".into(),
        OID_FLOAT4_ARRAY => "real[]".into(),
        OID_FLOAT8_ARRAY => "double precision[]".into(),
        OID_OID_ARRAY => "oid[]".into(),
        OID_UUID_ARRAY => "uuid[]".into(),
        OID_JSONB_ARRAY => "jsonb[]".into(),
        _ => "text".into(),
    }
}

pub(crate) type VirtualCatalogTableData = (Vec<String>, Vec<BTreeMap<String, JsonValue>>);

/// Materialize a virtual `pg_catalog.<table>` relation for the SQL executor so arbitrary multi-way
/// JOINs, subqueries, window functions (`pgjdbc` `DatabaseMetaData.getColumns`), qualified OID
/// projections (`c.oid`, `t.oid`), and SQLAlchemy 2 introspection run through ONE real SQL engine.
pub(crate) fn materialize_pg_catalog_table(
    db: &TrajectDb,
    table_lower: &str,
    role: Option<&str>,
    database_name: &str,
    session_user: &str,
) -> crate::error::Result<VirtualCatalogTableData> {
    let catalog_access = PgCatalogAccess::resolve(db, role);
    let to_maps = |cols: &[&str], rows: Vec<Vec<JsonValue>>| {
        let col_names: Vec<String> = cols.iter().map(|c| (*c).to_string()).collect();
        let maps = rows
            .into_iter()
            .map(|vals| {
                let mut m = BTreeMap::new();
                for (c, v) in col_names.iter().zip(vals) {
                    m.insert(c.clone(), v);
                }
                m
            })
            .collect();
        (col_names, maps)
    };

    match table_lower {
        "pg_namespace" => {
            let cols = ["oid", "nspname", "nspowner", "nspacl"];
            let rows = vec![
                vec![
                    JsonValue::Int(11),
                    JsonValue::String("pg_catalog".into()),
                    JsonValue::Int(10),
                    JsonValue::Null,
                ],
                vec![
                    JsonValue::Int(2200),
                    JsonValue::String("public".into()),
                    JsonValue::Int(10),
                    JsonValue::Null,
                ],
                vec![
                    JsonValue::Int(13191),
                    JsonValue::String("information_schema".into()),
                    JsonValue::Int(10),
                    JsonValue::Null,
                ],
            ];
            Ok(to_maps(&cols, rows))
        }
        "pg_class" => {
            let rels = collect_pg_catalog_relations(db, &catalog_access);
            let cols = [
                "oid",
                "relname",
                "relnamespace",
                "reltype",
                "reloftype",
                "relowner",
                "relam",
                "relfilenode",
                "reltablespace",
                "relpages",
                "reltuples",
                "relallvisible",
                "reltoastrelid",
                "relhasindex",
                "relisshared",
                "relpersistence",
                "relkind",
                "relnatts",
                "relchecks",
                "relhasrules",
                "relhastriggers",
                "relhassubclass",
                "relrowsecurity",
                "relforcerowsecurity",
                "relispopulated",
                "relreplident",
                "relispartition",
                "reloptions",
                "relacl",
            ];
            let rows = rels
                .into_iter()
                .map(|r| {
                    vec![
                        JsonValue::Int(r.oid),
                        JsonValue::String(r.name),
                        JsonValue::Int(2200),
                        JsonValue::Int(0),
                        JsonValue::Int(0),
                        JsonValue::Int(10),
                        JsonValue::Int(2),
                        JsonValue::Int(r.oid),
                        JsonValue::Int(0),
                        JsonValue::Int(1),
                        JsonValue::Float(1.0),
                        JsonValue::Int(0),
                        JsonValue::Int(0),
                        JsonValue::Bool(false),
                        JsonValue::Bool(false),
                        JsonValue::String("p".into()),
                        JsonValue::String(r.relkind.into()),
                        JsonValue::Int(r.columns.len() as i64),
                        JsonValue::Int(0),
                        JsonValue::Bool(false),
                        JsonValue::Bool(false),
                        JsonValue::Bool(false),
                        JsonValue::Bool(false),
                        JsonValue::Bool(false),
                        JsonValue::Bool(true),
                        JsonValue::String("d".into()),
                        JsonValue::Bool(false),
                        JsonValue::Null,
                        JsonValue::Null,
                    ]
                })
                .collect();
            Ok(to_maps(&cols, rows))
        }
        "pg_attribute" => {
            let rels = collect_pg_catalog_relations(db, &catalog_access);
            let cols = [
                "attrelid",
                "attname",
                "atttypid",
                "attstattarget",
                "attlen",
                "attnum",
                "attndims",
                "attcacheoff",
                "atttypmod",
                "attbyval",
                "attalign",
                "attstorage",
                "attcompression",
                "attnotnull",
                "atthasdef",
                "atthasmissing",
                "attidentity",
                "attgenerated",
                "attisdropped",
                "attislocal",
                "attinhcount",
                "attcollation",
                "attacl",
                "attoptions",
            ];
            let mut rows = Vec::new();
            for rel in rels {
                for (i, col) in rel.columns.into_iter().enumerate() {
                    let typlen = oid_type_size(col.oid) as i64;
                    let byval = typlen > 0 && typlen <= 8;
                    let ndims = if is_pg_array_oid(col.oid) { 1i64 } else { 0i64 };
                    rows.push(vec![
                        JsonValue::Int(rel.oid),
                        JsonValue::String(col.name),
                        JsonValue::Int(col.oid as i64),
                        JsonValue::Int(-1),
                        JsonValue::Int(typlen),
                        JsonValue::Int((i + 1) as i64),
                        JsonValue::Int(ndims),
                        JsonValue::Int(-1),
                        JsonValue::Int(-1),
                        JsonValue::Bool(byval),
                        JsonValue::String(if typlen == 8 { "d" } else { "i" }.into()),
                        JsonValue::String(if typlen < 0 { "x" } else { "p" }.into()),
                        JsonValue::String(String::new()),
                        JsonValue::Bool(!col.is_nullable),
                        JsonValue::Bool(col.default_expr.is_some()),
                        JsonValue::Bool(false),
                        JsonValue::String(String::new()),
                        JsonValue::String(String::new()),
                        JsonValue::Bool(false),
                        JsonValue::Bool(true),
                        JsonValue::Int(0),
                        JsonValue::Int(0),
                        JsonValue::Null,
                        JsonValue::Null,
                    ]);
                }
            }
            Ok(to_maps(&cols, rows))
        }
        "pg_type" => {
            let cols = [
                "oid",
                "typname",
                "typnamespace",
                "typowner",
                "typlen",
                "typbyval",
                "typtype",
                "typcategory",
                "typispreferred",
                "typisdefined",
                "typdelim",
                "typrelid",
                "typelem",
                "typarray",
                "typbasetype",
                "typtypmod",
                "typnotnull",
                "typndims",
                "typinput",
                "typoutput",
                "nspname",
                "relname",
                "rngsubtype",
            ];
            let rows = build_pg_type_catalog_rows();
            Ok(to_maps(&cols, rows))
        }
        "pg_attrdef" => {
            let cols = ["oid", "adrelid", "adnum", "adbin", "adsrc"];
            let rels = collect_pg_catalog_relations(db, &catalog_access);
            let mut rows = Vec::new();
            let mut def_oid = 40000i64;
            for rel in rels {
                for (i, col) in rel.columns.into_iter().enumerate() {
                    if let Some(def_expr) = col.default_expr {
                        rows.push(vec![
                            JsonValue::Int(def_oid),
                            JsonValue::Int(rel.oid),
                            JsonValue::Int((i + 1) as i64),
                            JsonValue::String(def_expr.clone()),
                            JsonValue::String(def_expr),
                        ]);
                        def_oid += 1;
                    }
                }
            }
            Ok(to_maps(&cols, rows))
        }
        "pg_description" => {
            let cols = ["objoid", "classoid", "objsubid", "description"];
            Ok(to_maps(&cols, Vec::new()))
        }
        "pg_index" => {
            let cols = [
                "indexrelid",
                "indrelid",
                "indnatts",
                "indnkeyatts",
                "indisunique",
                "indisprimary",
                "indisexclusion",
                "indimmediate",
                "indisclustered",
                "indisvalid",
                "indcheckxmin",
                "indisready",
                "indislive",
                "indisreplident",
                "indkey",
                "indcollation",
                "indclass",
                "indoption",
                "indexprs",
                "indpred",
            ];
            Ok(to_maps(&cols, Vec::new()))
        }
        "pg_constraint" => {
            let cols = [
                "oid",
                "conname",
                "connamespace",
                "contype",
                "condeferrable",
                "condeferred",
                "convalidated",
                "conrelid",
                "contypid",
                "conindid",
                "conparentid",
                "confrelid",
                "confupdtype",
                "confdeltype",
                "confmatchtype",
                "conislocal",
                "coninhcount",
                "connoinherit",
                "conkey",
                "confkey",
                "conbin",
            ];
            Ok(to_maps(&cols, Vec::new()))
        }
        "pg_enum" => Ok(to_maps(
            &["oid", "enumtypid", "enumsortorder", "enumlabel"],
            Vec::new(),
        )),
        "pg_range" => Ok(to_maps(
            &[
                "rngtypid",
                "rngsubtype",
                "rngmultitypid",
                "rngcollation",
                "rngsubopc",
                "rngcanonical",
                "rngsubdiff",
            ],
            Vec::new(),
        )),
        "pg_inherits" => Ok(to_maps(
            &["inhrelid", "inhparent", "inhseqno", "inhdetachpending"],
            Vec::new(),
        )),
        "pg_am" => Ok(to_maps(
            &["oid", "amname", "amhandler", "amtype"],
            vec![
                vec![
                    JsonValue::Int(2),
                    JsonValue::String("heap".into()),
                    JsonValue::String("heap_tableam_handler".into()),
                    JsonValue::String("t".into()),
                ],
                vec![
                    JsonValue::Int(403),
                    JsonValue::String("btree".into()),
                    JsonValue::String("bthandler".into()),
                    JsonValue::String("i".into()),
                ],
            ],
        )),
        "pg_tablespace" => Ok(to_maps(
            &["oid", "spcname", "spcowner", "spcacl", "spcoptions"],
            vec![vec![
                JsonValue::Int(1663),
                JsonValue::String("pg_default".into()),
                JsonValue::Int(10),
                JsonValue::Null,
                JsonValue::Null,
            ]],
        )),
        "pg_roles" | "pg_authid" => {
            let is_super = db.is_role_superuser(role);
            let mut rows = vec![vec![
                JsonValue::Int(10),
                JsonValue::String(session_user.to_string()),
                JsonValue::Bool(is_super),
                JsonValue::Bool(true),
                JsonValue::Bool(is_super),
                JsonValue::Bool(is_super),
                JsonValue::Bool(true),
                JsonValue::Bool(false),
                JsonValue::Bool(is_super),
                JsonValue::Int(-1),
                JsonValue::String("********".into()),
                JsonValue::Null,
            ]];
            if session_user != "trajectdb" {
                rows.push(vec![
                    JsonValue::Int(11),
                    JsonValue::String("trajectdb".into()),
                    JsonValue::Bool(true),
                    JsonValue::Bool(true),
                    JsonValue::Bool(true),
                    JsonValue::Bool(true),
                    JsonValue::Bool(true),
                    JsonValue::Bool(false),
                    JsonValue::Bool(true),
                    JsonValue::Int(-1),
                    JsonValue::String("********".into()),
                    JsonValue::Null,
                ]);
            }
            Ok(to_maps(
                &[
                    "oid",
                    "rolname",
                    "rolsuper",
                    "rolinherit",
                    "rolcreaterole",
                    "rolcreatedb",
                    "rolcanlogin",
                    "rolreplication",
                    "rolbypassrls",
                    "rolconnlimit",
                    "rolpassword",
                    "rolvaliduntil",
                ],
                rows,
            ))
        }
        "pg_user" => {
            let is_super = db.is_role_superuser(role);
            Ok(to_maps(
                &[
                    "usename",
                    "usesysid",
                    "usecreatedb",
                    "usesuper",
                    "userepl",
                    "usebypassrls",
                    "passwd",
                    "valuntil",
                    "useconfig",
                ],
                vec![vec![
                    JsonValue::String(session_user.to_string()),
                    JsonValue::Int(10),
                    JsonValue::Bool(is_super),
                    JsonValue::Bool(is_super),
                    JsonValue::Bool(false),
                    JsonValue::Bool(is_super),
                    JsonValue::String("********".into()),
                    JsonValue::Null,
                    JsonValue::Null,
                ]],
            ))
        }
        "pg_auth_members" => Ok(to_maps(
            &[
                "oid",
                "roleid",
                "member",
                "grantor",
                "admin_option",
                "inherit_option",
                "set_option",
            ],
            Vec::new(),
        )),
        "pg_database" => Ok(to_maps(
            &["oid", "datname", "datdba", "encoding", "datcollate", "datctype", "datistemplate", "datallowconn"],
            vec![vec![
                JsonValue::Int(16384),
                JsonValue::String(database_name.to_string()),
                JsonValue::Int(10),
                JsonValue::Int(6),
                JsonValue::String("en_US.UTF-8".into()),
                JsonValue::String("en_US.UTF-8".into()),
                JsonValue::Bool(false),
                JsonValue::Bool(true),
            ]],
        )),
        "pg_tables" => {
            let rels = collect_pg_catalog_relations(db, &catalog_access);
            let rows = rels
                .into_iter()
                .filter(|r| r.relkind == "r")
                .map(|r| {
                    vec![
                        JsonValue::String("public".into()),
                        JsonValue::String(r.name),
                        JsonValue::String(session_user.to_string()),
                        JsonValue::Null,
                        JsonValue::Bool(false),
                        JsonValue::Bool(false),
                        JsonValue::Bool(false),
                        JsonValue::Bool(false),
                    ]
                })
                .collect();
            Ok(to_maps(
                &[
                    "schemaname",
                    "tablename",
                    "tableowner",
                    "tablespace",
                    "hasindexes",
                    "hasrules",
                    "hastriggers",
                    "rowsecurity",
                ],
                rows,
            ))
        }
        "pg_views" => {
            let rels = collect_pg_catalog_relations(db, &catalog_access);
            let rows = rels
                .into_iter()
                .filter(|r| r.relkind == "v")
                .map(|r| {
                    vec![
                        JsonValue::String("public".into()),
                        JsonValue::String(r.name),
                        JsonValue::String(session_user.to_string()),
                        JsonValue::String(String::new()),
                    ]
                })
                .collect();
            Ok(to_maps(&["schemaname", "viewname", "viewowner", "definition"], rows))
        }
        "pg_matviews" => {
            let rels = collect_pg_catalog_relations(db, &catalog_access);
            let rows = rels
                .into_iter()
                .filter(|r| r.relkind == "m")
                .map(|r| {
                    vec![
                        JsonValue::String("public".into()),
                        JsonValue::String(r.name),
                        JsonValue::String(session_user.to_string()),
                        JsonValue::Null,
                        JsonValue::Bool(false),
                        JsonValue::Bool(true),
                        JsonValue::String(String::new()),
                    ]
                })
                .collect();
            Ok(to_maps(
                &[
                    "schemaname",
                    "matviewname",
                    "matviewowner",
                    "tablespace",
                    "hasindexes",
                    "ispopulated",
                    "definition",
                ],
                rows,
            ))
        }
        "pg_settings" => Ok(to_maps(
            &["name", "setting", "unit", "category", "short_desc"],
            vec![
                vec![
                    JsonValue::String("server_version".into()),
                    JsonValue::String("15.0".into()),
                    JsonValue::Null,
                    JsonValue::String("Preset Options".into()),
                    JsonValue::String("Shows the server version.".into()),
                ],
                vec![
                    JsonValue::String("standard_conforming_strings".into()),
                    JsonValue::String("on".into()),
                    JsonValue::Null,
                    JsonValue::String("Version and Platform Compatibility".into()),
                    JsonValue::String("Causes '...' strings to treat backslashes literally.".into()),
                ],
            ],
        )),
        "pg_collation" => Ok(to_maps(
            &["oid", "collname", "collnamespace", "collowner"],
            vec![vec![
                JsonValue::Int(100),
                JsonValue::String("default".into()),
                JsonValue::Int(11),
                JsonValue::Int(10),
            ]],
        )),
        "pg_proc" | "pg_trigger" | "pg_depend" | "pg_shdepend" | "pg_rewrite" | "pg_extension"
        | "pg_sequence" => Ok(to_maps(&["oid"], Vec::new())),
        "pg_partitioned_table" => Ok(to_maps(&["partrelid", "partstrat"], Vec::new())),
        "pg_rules" => Ok(to_maps(&["rulename", "ev_class"], Vec::new())),
        "pg_foreign_table" => Ok(to_maps(&["ftrelid"], Vec::new())),
        "pg_policy" => Ok(to_maps(
            &["oid", "polname", "polrelid", "polcmd", "polpermissive", "polroles", "polqual", "polwithcheck"],
            Vec::new(),
        )),
        "pg_statistic_ext" => Ok(to_maps(
            &["oid", "stxrelid", "stxname", "stxnamespace", "stxkind", "stxstattarget"],
            Vec::new(),
        )),
        "pg_publication" => Ok(to_maps(&["oid", "pubname", "pubowner", "puballtables"], Vec::new())),
        "pg_publication_rel" => Ok(to_maps(&["oid", "prpubid", "prrelid", "prqual", "prattrs"], Vec::new())),
        "pg_publication_namespace" => Ok(to_maps(&["oid", "pnpubid", "pnnspid"], Vec::new())),
        "pg_publication_tables" => Ok(to_maps(&["pubname", "schemaname", "tablename"], Vec::new())),
        _ => Err(crate::error::DbError::NotFound(format!(
            "table 'pg_catalog.{table_lower}' not found"
        ))),
    }
}

/// Returns `true` when `table_lower` is one of the supported virtual `pg_catalog` relations.
pub(crate) fn is_known_virtual_pg_catalog_table(table_lower: &str) -> bool {
    matches!(
        table_lower,
        "pg_namespace"
            | "pg_class"
            | "pg_attribute"
            | "pg_type"
            | "pg_attrdef"
            | "pg_description"
            | "pg_index"
            | "pg_constraint"
            | "pg_enum"
            | "pg_range"
            | "pg_inherits"
            | "pg_am"
            | "pg_tablespace"
            | "pg_roles"
            | "pg_authid"
            | "pg_user"
            | "pg_database"
            | "pg_tables"
            | "pg_views"
            | "pg_matviews"
            | "pg_settings"
            | "pg_collation"
            | "pg_proc"
            | "pg_trigger"
            | "pg_depend"
            | "pg_shdepend"
            | "pg_rewrite"
            | "pg_extension"
            | "pg_sequence"
            | "pg_auth_members"
            | "pg_partitioned_table"
            | "pg_rules"
            | "pg_foreign_table"
            | "pg_policy"
            | "pg_statistic_ext"
            | "pg_publication"
            | "pg_publication_rel"
            | "pg_publication_namespace"
            | "pg_publication_tables"
    )
}

/// Returns `true` when `table_lower` is one of the supported virtual `information_schema` views.
pub(crate) fn is_known_virtual_information_schema_table(table_lower: &str) -> bool {
    matches!(table_lower, "tables" | "columns" | "schemata")
}

/// Materialize a virtual `information_schema.<table>` relation for the SQL executor.
pub(crate) fn materialize_information_schema_table(
    db: &TrajectDb,
    table_lower: &str,
    role: Option<&str>,
    database_name: &str,
    session_user: &str,
) -> crate::error::Result<VirtualCatalogTableData> {
    let catalog_access = PgCatalogAccess::resolve(db, role);
    let to_maps = |cols: &[&str], rows: Vec<Vec<JsonValue>>| {
        let col_names: Vec<String> = cols.iter().map(|c| (*c).to_string()).collect();
        let maps = rows
            .into_iter()
            .map(|vals| {
                let mut m = BTreeMap::new();
                for (c, v) in col_names.iter().zip(vals) {
                    m.insert(c.clone(), v);
                }
                m
            })
            .collect();
        (col_names, maps)
    };
    match table_lower {
        "tables" => {
            let rels = collect_pg_catalog_relations(db, &catalog_access);
            let rows = rels
                .into_iter()
                .map(|r| {
                    vec![
                        JsonValue::String(database_name.to_string()),
                        JsonValue::String("public".into()),
                        JsonValue::String(r.name),
                        JsonValue::String(r.info_table_type.into()),
                        JsonValue::String(if r.relkind == "r" { "YES" } else { "NO" }.into()),
                    ]
                })
                .collect();
            Ok(to_maps(
                &[
                    "table_catalog",
                    "table_schema",
                    "table_name",
                    "table_type",
                    "is_insertable_into",
                ],
                rows,
            ))
        }
        "columns" => {
            let rels = collect_pg_catalog_relations(db, &catalog_access);
            let mut rows = Vec::new();
            for rel in rels {
                for (i, col) in rel.columns.into_iter().enumerate() {
                    rows.push(vec![
                        JsonValue::String(database_name.to_string()),
                        JsonValue::String("public".into()),
                        JsonValue::String(rel.name.clone()),
                        JsonValue::String(col.name),
                        JsonValue::Int((i + 1) as i64),
                        col.default_expr
                            .map(JsonValue::String)
                            .unwrap_or(JsonValue::Null),
                        JsonValue::String(if col.is_nullable { "YES" } else { "NO" }.into()),
                        JsonValue::String(col.pg_data_type.into()),
                        JsonValue::String(col.pg_udt_name.into()),
                    ]);
                }
            }
            Ok(to_maps(
                &[
                    "table_catalog",
                    "table_schema",
                    "table_name",
                    "column_name",
                    "ordinal_position",
                    "column_default",
                    "is_nullable",
                    "data_type",
                    "udt_name",
                ],
                rows,
            ))
        }
        "schemata" => Ok(to_maps(
            &["catalog_name", "schema_name", "schema_owner"],
            vec![
                vec![
                    JsonValue::String(database_name.to_string()),
                    JsonValue::String("public".into()),
                    JsonValue::String(session_user.to_string()),
                ],
                vec![
                    JsonValue::String(database_name.to_string()),
                    JsonValue::String("pg_catalog".into()),
                    JsonValue::String("trajectdb".into()),
                ],
                vec![
                    JsonValue::String(database_name.to_string()),
                    JsonValue::String("information_schema".into()),
                    JsonValue::String("trajectdb".into()),
                ],
            ],
        )),
        _ => Err(crate::error::DbError::NotFound(format!(
            "table 'information_schema.{table_lower}' not found"
        ))),
    }
}

/// Core 35 PostgreSQL built-in scalar & array types for `pg_catalog.pg_type`.
struct PgTypeSeed {
    oid: u32,
    typname: &'static str,
    typlen: i16,
    typbyval: bool,
    typcategory: &'static str,
    typispreferred: bool,
    typelem: u32,
    typarray: u32,
    typinput: &'static str,
    typoutput: &'static str,
}

fn build_pg_type_catalog_rows() -> Vec<Vec<JsonValue>> {
    #[allow(clippy::too_many_arguments)]
    const fn ty(
        oid: u32,
        typname: &'static str,
        typlen: i16,
        typbyval: bool,
        typcategory: &'static str,
        typispreferred: bool,
        typelem: u32,
        typarray: u32,
        typinput: &'static str,
        typoutput: &'static str,
    ) -> PgTypeSeed {
        PgTypeSeed {
            oid,
            typname,
            typlen,
            typbyval,
            typcategory,
            typispreferred,
            typelem,
            typarray,
            typinput,
            typoutput,
        }
    }
    const TYPES: &[PgTypeSeed] = &[
        ty(OID_BOOL, "bool", 1, true, "B", true, 0, OID_BOOL_ARRAY, "boolin", "boolout"),
        ty(OID_BYTEA, "bytea", -1, false, "U", false, 0, 1001, "byteain", "byteaout"),
        ty(OID_CHAR, "char", 1, true, "Z", false, 0, 1002, "charin", "charout"),
        ty(OID_NAME, "name", 64, false, "S", false, 18, 1003, "namein", "nameout"),
        ty(OID_INT8, "int8", 8, true, "N", false, 0, OID_INT8_ARRAY, "int8in", "int8out"),
        ty(OID_INT2, "int2", 2, true, "N", false, 0, OID_INT2_ARRAY, "int2in", "int2out"),
        ty(OID_INT4, "int4", 4, true, "N", false, 0, OID_INT4_ARRAY, "int4in", "int4out"),
        ty(OID_REGPROC, "regproc", 4, true, "N", false, 0, 1008, "regprocin", "regprocout"),
        ty(OID_TEXT, "text", -1, false, "S", true, 0, OID_TEXT_ARRAY, "textin", "textout"),
        ty(OID_OID, "oid", 4, true, "N", true, 0, OID_OID_ARRAY, "oidin", "oidout"),
        ty(OID_JSON, "json", -1, false, "U", false, 0, 199, "json_in", "json_out"),
        ty(OID_FLOAT4, "float4", 4, true, "N", false, 0, OID_FLOAT4_ARRAY, "float4in", "float4out"),
        ty(OID_FLOAT8, "float8", 8, true, "N", true, 0, OID_FLOAT8_ARRAY, "float8in", "float8out"),
        ty(OID_BPCHAR, "bpchar", -1, false, "S", false, 0, 1014, "bpcharin", "bpcharout"),
        ty(OID_VARCHAR, "varchar", -1, false, "S", false, 0, OID_VARCHAR_ARRAY, "varcharin", "varcharout"),
        ty(OID_DATE, "date", 4, true, "D", false, 0, OID_DATE_ARRAY, "date_in", "date_out"),
        ty(OID_TIME, "time", 8, true, "D", false, 0, 1183, "time_in", "time_out"),
        ty(OID_TIMESTAMP, "timestamp", 8, true, "D", false, 0, OID_TIMESTAMP_ARRAY, "timestamp_in", "timestamp_out"),
        ty(OID_TIMESTAMPTZ, "timestamptz", 8, true, "D", true, 0, OID_TIMESTAMPTZ_ARRAY, "timestamptz_in", "timestamptz_out"),
        ty(OID_INTERVAL, "interval", 16, false, "T", true, 0, 1187, "interval_in", "interval_out"),
        ty(OID_NUMERIC, "numeric", -1, false, "N", false, 0, OID_NUMERIC_ARRAY, "numeric_in", "numeric_out"),
        ty(OID_REGCLASS, "regclass", 4, true, "N", false, 0, 2210, "regclassin", "regclassout"),
        ty(OID_UUID, "uuid", 16, false, "U", false, 0, OID_UUID_ARRAY, "uuid_in", "uuid_out"),
        ty(OID_JSONB, "jsonb", -1, false, "U", false, 0, OID_JSONB_ARRAY, "jsonb_in", "jsonb_out"),
        ty(OID_BOOL_ARRAY, "_bool", -1, false, "A", false, OID_BOOL, 0, "array_in", "array_out"),
        ty(OID_INT2_ARRAY, "_int2", -1, false, "A", false, OID_INT2, 0, "array_in", "array_out"),
        ty(OID_INT4_ARRAY, "_int4", -1, false, "A", false, OID_INT4, 0, "array_in", "array_out"),
        ty(OID_TEXT_ARRAY, "_text", -1, false, "A", false, OID_TEXT, 0, "array_in", "array_out"),
        ty(OID_VARCHAR_ARRAY, "_varchar", -1, false, "A", false, OID_VARCHAR, 0, "array_in", "array_out"),
        ty(OID_INT8_ARRAY, "_int8", -1, false, "A", false, OID_INT8, 0, "array_in", "array_out"),
        ty(OID_FLOAT4_ARRAY, "_float4", -1, false, "A", false, OID_FLOAT4, 0, "array_in", "array_out"),
        ty(OID_FLOAT8_ARRAY, "_float8", -1, false, "A", false, OID_FLOAT8, 0, "array_in", "array_out"),
        ty(OID_OID_ARRAY, "_oid", -1, false, "A", false, OID_OID, 0, "array_in", "array_out"),
        ty(OID_TIMESTAMP_ARRAY, "_timestamp", -1, false, "A", false, OID_TIMESTAMP, 0, "array_in", "array_out"),
        ty(OID_DATE_ARRAY, "_date", -1, false, "A", false, OID_DATE, 0, "array_in", "array_out"),
        ty(OID_TIMESTAMPTZ_ARRAY, "_timestamptz", -1, false, "A", false, OID_TIMESTAMPTZ, 0, "array_in", "array_out"),
        ty(OID_NUMERIC_ARRAY, "_numeric", -1, false, "A", false, OID_NUMERIC, 0, "array_in", "array_out"),
        ty(OID_UUID_ARRAY, "_uuid", -1, false, "A", false, OID_UUID, 0, "array_in", "array_out"),
        ty(OID_JSONB_ARRAY, "_jsonb", -1, false, "A", false, OID_JSONB, 0, "array_in", "array_out"),
    ];
    TYPES
        .iter()
        .map(|t| {
            vec![
                JsonValue::Int(t.oid as i64),
                JsonValue::String(t.typname.into()),
                JsonValue::Int(11),
                JsonValue::Int(10),
                JsonValue::Int(t.typlen as i64),
                JsonValue::Bool(t.typbyval),
                JsonValue::String("b".into()),
                JsonValue::String(t.typcategory.into()),
                JsonValue::Bool(t.typispreferred),
                JsonValue::Bool(true),
                JsonValue::String(",".into()),
                JsonValue::Int(0),
                JsonValue::Int(t.typelem as i64),
                JsonValue::Int(t.typarray as i64),
                JsonValue::Int(0),
                JsonValue::Int(-1),
                JsonValue::Bool(false),
                JsonValue::Int(0),
                JsonValue::String(t.typinput.into()),
                JsonValue::String(t.typoutput.into()),
                JsonValue::String("pg_catalog".into()),
                JsonValue::Null,
                JsonValue::Null,
            ]
        })
        .collect()
}

// Classify the normalized statement for both simple queries and prepared portals.
// Execute the original SQL so that string literals retain their exact contents.
fn stmt_returns_rows(upper: &str) -> bool {
    [
        "SELECT", "WITH", "SHOW", "EXPLAIN", "DESCRIBE", "DESC", "ANALYZE", "DETECT", "CLUSTER",
        "MINE", "RECALL", "DIFF", "FIND", "VERIFY", "EXECUTE", "REPLAY",
    ]
    .iter()
    .any(|kw| pg_starts_with_kw(upper, kw).is_some())
}

fn compute_command_tag(up: &str, qr: &QueryResult) -> String {
    let count = qr.rows.len();
    let affected = if qr.rows.len() == 1 {
        let r = &qr.rows[0];
        qr.columns
            .iter()
            .position(|c| {
                c.eq_ignore_ascii_case("affected")
                    || c.eq_ignore_ascii_case("rows_affected")
                    || c.eq_ignore_ascii_case("rows_inserted")
                    || c.eq_ignore_ascii_case("inserted")
            })
            .and_then(|idx| r.get(idx))
            .and_then(|v| v.as_u64())
            .or_else(|| r.first().and_then(|v| v.as_u64()))
            .unwrap_or(count as u64)
    } else {
        count as u64
    };
    if up.starts_with("INSERT ") {
        format!("INSERT 0 {affected}")
    } else if up.starts_with("UPDATE ") {
        format!("UPDATE {affected}")
    } else if up.starts_with("DELETE ") {
        format!("DELETE {affected}")
    } else if up.starts_with("START TRANSACTION") {
        "START TRANSACTION".into()
    } else if up.starts_with("BEGIN") {
        "BEGIN".into()
    } else if up.starts_with("COMMIT") || up == "END" || up.starts_with("END ") {
        "COMMIT".into()
    } else if up.starts_with("ROLLBACK") || up.starts_with("ABORT") {
        "ROLLBACK".into()
    } else if up.starts_with("SAVEPOINT") {
        "SAVEPOINT".into()
    } else if up.starts_with("RELEASE") {
        "RELEASE".into()
    } else if up.starts_with("SET ") {
        "SET".into()
    } else if up.starts_with("USE ") {
        "USE".into()
    } else if up.starts_with("RESET ") {
        "RESET".into()
    } else if up.starts_with("CREATE TABLE") {
        "CREATE TABLE".into()
    } else if up.starts_with("DROP TABLE") {
        "DROP TABLE".into()
    } else if up.starts_with("CREATE ROLE") {
        "CREATE ROLE".into()
    } else if up.starts_with("CREATE POLICY") {
        "CREATE POLICY".into()
    } else if up.starts_with("CREATE INDEX") {
        "CREATE INDEX".into()
    } else if pg_starts_with_kw(up, "COPY").is_some() {
        let copy_rows = qr
            .columns
            .iter()
            .position(|c| c == "rows_exported" || c == "rows_imported")
            .and_then(|idx| qr.rows.first().and_then(|r| r.get(idx)))
            .and_then(|v| v.as_u64())
            .unwrap_or(affected);
        format!("COPY {copy_rows}")
    } else {
        format!("SELECT {count}")
    }
}

fn infer_col_oid_by_name(name: &str) -> u32 {
    let low = name.to_ascii_lowercase();
    if low == "attributes" || low.ends_with("_json") {
        OID_JSONB
    } else if low.ends_with("_ns")
        || low.ends_with("_tokens")
        || low.ends_with("_count")
        || low == "count"
        || low == "cnt"
        || low == "step_index"
        || low == "version"
    {
        OID_INT8
    } else if low == "oid" || low == "attrelid" || low == "atttypid" {
        OID_OID
    } else if low.ends_with("_usd")
        || low.ends_with("_ms")
        || low.ends_with("_rate")
        || low.ends_with("_pct")
        || low.starts_with("avg_")
        || low == "value_num"
        || low == "confidence"
    {
        OID_FLOAT8
    } else if low.starts_with("is_") || low == "active" || low == "value_bool" {
        OID_BOOL
    } else {
        OID_TEXT
    }
}

fn check_pg_array_shape_compatible(
    values: &[JsonValue],
    allow_nested: bool,
    depth: usize,
    elem_oid: u32,
) -> std::result::Result<([usize; 6], usize), ()> {
    if depth > 6 {
        return Err(());
    }
    if values.is_empty() {
        return Ok(([0; 6], 0));
    }
    let has_nested = allow_nested && values.iter().any(|v| matches!(v, JsonValue::Array(_)));
    if !has_nested {
        for v in values {
            if !matches!(v, JsonValue::Null) && !pg_value_compatible_with_oid(v, elem_oid) {
                return Err(());
            }
        }
        let mut dims = [0; 6];
        dims[0] = values.len();
        return Ok((dims, 1));
    }
    let mut expected_sub: Option<([usize; 6], usize)> = None;
    for item in values {
        let JsonValue::Array(sub) = item else {
            return Err(());
        };
        let (sub_dims, sub_ndim) =
            check_pg_array_shape_compatible(sub, allow_nested, depth + 1, elem_oid)?;
        let eff = if sub_ndim == 0 {
            ([0; 6], 1)
        } else {
            (sub_dims, sub_ndim)
        };
        if let Some(exp) = expected_sub {
            if exp != eff {
                return Err(());
            }
        } else {
            expected_sub = Some(eff);
        }
    }
    let (sub_dims, sub_ndim) = expected_sub.unwrap_or(([0; 6], 0));
    if 1 + sub_ndim > 6 {
        return Err(());
    }
    let mut dims = [0; 6];
    dims[0] = values.len();
    dims[1..1 + sub_ndim].copy_from_slice(&sub_dims[..sub_ndim]);
    let ndim = 1 + sub_ndim;
    if depth == 1 && dims[..ndim].contains(&0) {
        return Err(());
    }
    Ok((dims, ndim))
}

fn pg_value_compatible_with_oid(val: &JsonValue, oid: u32) -> bool {
    match (oid, val) {
        (_, JsonValue::Null) => true,
        (oid, JsonValue::Array(items)) if is_pg_array_oid(oid) => {
            let elem_oid = pg_array_elem_oid(oid);
            let allow_nested = elem_oid != OID_JSONB;
            check_pg_array_shape_compatible(items, allow_nested, 1, elem_oid).is_ok()
        }
        (OID_BOOL, JsonValue::Bool(_)) => true,
        (OID_INT2, JsonValue::Int(i)) => i16::try_from(*i).is_ok(),
        (OID_INT4, JsonValue::Int(i)) => i32::try_from(*i).is_ok(),
        (OID_OID | OID_REGCLASS | OID_REGPROC, JsonValue::Int(i)) => u32::try_from(*i).is_ok(),
        (OID_INT8, JsonValue::Int(_)) => true,
        (OID_INT8, JsonValue::Float(f)) => {
            f.is_finite() && f.fract() == 0.0 && *f >= i64::MIN as f64 && *f < 9223372036854775808.0
        }
        (OID_NUMERIC, v) => pg_numeric_binary(v, None).is_some(),
        (OID_CHAR, JsonValue::String(s)) => s.len() == 1,
        (OID_FLOAT4 | OID_FLOAT8, JsonValue::Float(_) | JsonValue::Int(_)) => true,
        (OID_UUID, JsonValue::String(s)) => parse_pg_uuid_bytes(s).is_some(),
        (OID_DATE, JsonValue::String(_) | JsonValue::Int(_)) => {
            parse_pg_date_to_pg_days(val).is_some()
        }
        (OID_TIMESTAMP | OID_TIMESTAMPTZ, JsonValue::String(_) | JsonValue::Int(_)) => {
            parse_pg_timestamp_to_pg_micros(val).is_some()
        }
        (OID_JSONB | OID_JSON, _) => true,
        (OID_TEXT | OID_VARCHAR | OID_BPCHAR | OID_NAME, _) => true,
        _ => false,
    }
}

fn resolve_table_pg_columns(
    db: &TrajectDb,
    table_raw: &str,
    catalog_access: &PgCatalogAccess,
    for_prepared_describe: bool,
) -> Option<Vec<(String, PgResultType)>> {
    resolve_table_pg_columns_in_database(
        db,
        table_raw,
        None,
        catalog_access,
        for_prepared_describe,
    )
}

fn resolve_table_pg_columns_in_database(
    db: &TrajectDb,
    table_raw: &str,
    active_database: Option<&str>,
    catalog_access: &PgCatalogAccess,
    for_prepared_describe: bool,
) -> Option<Vec<(String, PgResultType)>> {
    let low = table_raw.trim().trim_matches('"').to_ascii_lowercase();
    let short = low.rsplit('.').next().unwrap_or(&low);

    if let Some(cols) = virtual_pg_columns(&low, short) {
        return Some(cols.into_iter().map(|(name, oid)| (name, oid.into())).collect());
    }

    // Fast O(1) lookup for relational user tables so extended-protocol Parse/Bind never clones
    // table rows or enumerates unrelated catalog relations (built-in tables keep precedence).
    // Skip when a non-default database is active so database-qualified lookup runs first.
    let in_non_default_db =
        active_database.is_some_and(|d| !d.is_empty() && !d.eq_ignore_ascii_case("default"));
    if !in_non_default_db
        && catalog_access.allows_table(short)
        && !crate::engine::is_builtin_table_name(short)
        && let Some(cols) = db.get_user_table_schema(short)
    {
        return Some(
            cols.into_iter()
                .map(|(cname, dtype)| {
                    if for_prepared_describe && is_nested_array_sql_type(&dtype) {
                        (cname, OID_JSONB.into())
                    } else {
                        let (_, _, oid) = ch_or_sql_type_to_pg(&dtype);
                        let scale = PgResultType::from_cast(&dtype).scale;
                        (cname, PgResultType { oid, scale })
                    }
                })
                .collect(),
        );
    }

    // Live TrajectDB tables (built-in, user, custom, MVs).
    // ClickHouse `Array(Array(T))` columns may hold jagged or empty-inner arrays, which
    // PostgreSQL's binary N-D array format cannot represent. For `Describe('S')` (before rows
    // are seen, when clients like pgx/asyncpg/pgjdbc cache OIDs and Execute without
    // Describe('P')), advertise JSONB so every row encodes cleanly in text and binary modes.
    let rels = collect_pg_catalog_relations(db, catalog_access);
    let map_cols = |r: PgCatalogRelation| -> Vec<(String, PgResultType)> {
        r.columns
            .into_iter()
            .map(|c| {
                let ty = if for_prepared_describe && c.is_nested_array {
                    OID_JSONB.into()
                } else {
                    PgResultType {
                        oid: c.oid,
                        scale: c.scale,
                    }
                };
                (c.name, ty)
            })
            .collect()
    };
    if let Some(adb) = active_database.filter(|d| !d.is_empty() && !d.eq_ignore_ascii_case("default"))
        && !low.contains('.')
    {
        let qualified = format!("{}.{low}", adb.to_ascii_lowercase());
        return rels
            .into_iter()
            .find(|r| r.name.eq_ignore_ascii_case(&qualified))
            .map(map_cols);
    }
    rels.into_iter()
        .find(|r| r.name.eq_ignore_ascii_case(&low) || r.name.eq_ignore_ascii_case(short))
        .map(map_cols)
}

fn virtual_pg_columns(low: &str, short: &str) -> Option<Vec<(String, u32)>> {
    // Virtual PG catalogs
    match low {
        "information_schema.tables" => {
            return Some(vec![
                ("table_catalog".into(), OID_TEXT),
                ("table_schema".into(), OID_TEXT),
                ("table_name".into(), OID_TEXT),
                ("table_type".into(), OID_TEXT),
            ]);
        }
        "information_schema.columns" => {
            return Some(vec![
                ("table_catalog".into(), OID_TEXT),
                ("table_schema".into(), OID_TEXT),
                ("table_name".into(), OID_TEXT),
                ("column_name".into(), OID_TEXT),
                ("ordinal_position".into(), OID_INT4),
                ("column_default".into(), OID_TEXT),
                ("is_nullable".into(), OID_TEXT),
                ("data_type".into(), OID_TEXT),
                ("udt_name".into(), OID_TEXT),
            ]);
        }
        "information_schema.schemata" => {
            return Some(vec![
                ("catalog_name".into(), OID_TEXT),
                ("schema_name".into(), OID_TEXT),
                ("schema_owner".into(), OID_TEXT),
            ]);
        }
        _ => {}
    }
    match short {
        "pg_namespace" => return Some(vec![("oid".into(), OID_OID), ("nspname".into(), OID_NAME)]),
        "pg_type" => {
            return Some(vec![
                ("oid".into(), OID_OID),
                ("typname".into(), OID_NAME),
                ("typnamespace".into(), OID_OID),
                ("typtype".into(), OID_CHAR),
                ("typelem".into(), OID_OID),
                ("typarray".into(), OID_OID),
                ("typdelim".into(), OID_CHAR),
            ]);
        }
        "pg_attribute" => {
            return Some(vec![
                ("attrelid".into(), OID_OID),
                ("attname".into(), OID_NAME),
                ("atttypid".into(), OID_OID),
                ("attnum".into(), OID_INT2),
                ("attnotnull".into(), OID_BOOL),
                ("attisdropped".into(), OID_BOOL),
            ]);
        }
        "pg_class" => {
            return Some(vec![
                ("oid".into(), OID_OID),
                ("relname".into(), OID_NAME),
                ("relnamespace".into(), OID_OID),
                ("relkind".into(), OID_CHAR),
                ("relnatts".into(), OID_INT2),
            ]);
        }
        "pg_tables" => {
            return Some(vec![
                ("schemaname".into(), OID_TEXT),
                ("tablename".into(), OID_TEXT),
                ("tableowner".into(), OID_TEXT),
                ("tablespace".into(), OID_TEXT),
                ("hasindexes".into(), OID_BOOL),
                ("hasrules".into(), OID_BOOL),
                ("hastriggers".into(), OID_BOOL),
                ("rowsecurity".into(), OID_BOOL),
            ]);
        }
        "pg_database" => {
            return Some(vec![
                ("oid".into(), OID_OID),
                ("datname".into(), OID_NAME),
                ("encoding".into(), OID_INT4),
            ]);
        }
        "pg_settings" => {
            return Some(vec![("name".into(), OID_TEXT), ("setting".into(), OID_TEXT)]);
        }
        _ => {}
    }
    None
}

#[cfg_attr(not(test), allow(dead_code))]
fn infer_result_column_types_with_schema(
    db: &TrajectDb,
    sql: &str,
    role: Option<&str>,
    cols: &[String],
    rows: &[Vec<JsonValue>],
) -> Vec<PgResultType> {
    infer_result_column_types_with_schema_in_database(db, sql, role, None, cols, rows)
}

fn infer_result_column_types_with_schema_in_database(
    db: &TrajectDb,
    sql: &str,
    role: Option<&str>,
    active_database: Option<&str>,
    cols: &[String],
    rows: &[Vec<JsonValue>],
) -> Vec<PgResultType> {
    // Resolve projected aliases, casts and expressions by position through the same
    // schema-only planner used by Describe(S). A value is only a fallback for an
    // unknown projection or a SELECT * shape that cannot be expanded statically.
    // `SELECT *` over a JOIN is not expanded here: only Describe('S') does that, and its
    // portal checks the executed names before any row is sent. A `*` or `t.*` over a JOIN
    // lists one table's columns here, which can have the executed width with other columns
    // (`x.*, y.*` lists the first table twice), so those positions must carry the executed
    // names too, or every column is typed from its values.
    let mut star_names = None;
    let planned = describe_statement_columns_detailed(
        db,
        sql,
        role,
        active_database,
        false,
        false,
        Some(&mut star_names),
    )
    .map(|(_, types, known)| (types, known))
    .filter(|(types, _)| types.len() == cols.len())
    .filter(|_| star_names.as_ref().is_none_or(|shape| shape.matches(cols)));

    cols.iter()
        .enumerate()
        .map(|(ci, cname)| {
            let schema_info = planned.as_ref().map(|(types, known)| (types[ci], known[ci]));
            let first_non_null = rows
                .iter()
                .filter_map(|r| r.get(ci))
                .find(|v| !matches!(v, JsonValue::Null));
            if let Some((soid, is_known)) = schema_info
                && is_known
                && rows
                    .iter()
                    .filter_map(|r| r.get(ci))
                    .filter(|v| !matches!(v, JsonValue::Null))
                    .all(|v| pg_value_compatible_with_oid(v, soid.oid))
            {
                return soid;
            }
            if let Some(v) = first_non_null {
                return match v {
                    JsonValue::Null => OID_TEXT,
                    JsonValue::Bool(_) => OID_BOOL,
                    JsonValue::Int(_) => OID_INT8,
                    JsonValue::UInt(_) => OID_NUMERIC,
                    JsonValue::Float(_) => OID_FLOAT8,
                    JsonValue::Object(_) | JsonValue::Array(_) => OID_JSONB,
                    JsonValue::String(_) => OID_TEXT,
                }
                .into();
            }
            if let Some((soid, _)) = schema_info {
                return soid;
            }
            infer_col_oid_by_name(cname).into()
        })
        .collect()
}

/// Find the byte offset of the outer top-level `SELECT` keyword (handling leading `WITH ... AS (...)`).
fn find_outer_select_offset(sql: &str) -> Option<usize> {
    let trimmed = sql.trim_start();
    let lead_delta = sql.len() - trimmed.len();
    if trimmed
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("SELECT"))
        && trimmed
            .as_bytes()
            .get(6)
            .is_some_and(u8::is_ascii_whitespace)
    {
        return Some(lead_delta);
    }
    find_top_level_sql_keyword(sql, "SELECT")
}

/// Whether `expr` contains an explicit `CAST` / `::type` expression (excluding column references).
fn expr_has_explicit_cast(expr: &crate::query::ast::Expr) -> bool {
    use crate::query::ast::Expr;
    match expr {
        Expr::Cast { .. } => true,
        Expr::UnaryNeg(inner) => expr_has_explicit_cast(inner),
        Expr::Binary { left, right, .. } => {
            expr_has_explicit_cast(left) || expr_has_explicit_cast(right)
        }
        _ => false,
    }
}

/// Resolve the PostgreSQL OID of an arithmetic operand. Integer literals that fit in `i32`
/// behave as `int4` inside tableless cast arithmetic (matching PostgreSQL, where `4::int4 + 1`
/// yields `int4`, while `4::int4 + 3000000000` widens to `int8`).
fn arithmetic_operand_oid(
    expr: &crate::query::ast::Expr,
    columns: &HashMap<String, PgResultType>,
    qual_columns: &HashMap<String, PgResultType>,
    for_prepared_describe: bool,
    tableless: bool,
) -> Option<u32> {
    use crate::query::ast::{Expr, Literal};
    match expr {
        Expr::Literal(Literal::Int(n)) => {
            Some(if i32::try_from(*n).is_ok() { OID_INT4 } else { OID_INT8 })
        }
        Expr::UnaryNeg(inner) => match inner.as_ref() {
            Expr::Literal(Literal::Int(n)) => {
                let fits_i32 = n.checked_neg().is_some_and(|v| i32::try_from(v).is_ok());
                Some(if fits_i32 { OID_INT4 } else { OID_INT8 })
            }
            _ => arithmetic_operand_oid(inner, columns, qual_columns, for_prepared_describe, tableless),
        },
        _ => projected_pg_type(expr, columns, qual_columns, for_prepared_describe, tableless)
            .map(|ty| ty.oid),
    }
}

fn merge_conditional_temporal_pg_types(
    iter: impl Iterator<Item = Option<PgResultType>>,
) -> Option<PgResultType> {
    let mut ts_oid: Option<u32> = None;
    let mut ts_scale: Option<Option<u8>> = None;
    let mut ts_heterogeneous = false;
    let mut ts_has_unscaled = false;
    for opt in iter {
        let Some(ty) = opt else {
            continue;
        };
        if !matches!(ty.oid, OID_TIMESTAMP | OID_TIMESTAMPTZ) {
            return None;
        }
        if ts_oid.is_none() || ty.oid == OID_TIMESTAMPTZ {
            ts_oid = Some(ty.oid);
        }
        if ty.scale.is_none() {
            ts_has_unscaled = true;
        }
        match ts_scale {
            None => ts_scale = Some(ty.scale),
            Some(prev) if prev != ty.scale => ts_heterogeneous = true,
            Some(_) => {}
        }
    }
    let oid = ts_oid?;
    let scale = if ts_has_unscaled {
        None
    } else if ts_heterogeneous {
        Some(9)
    } else {
        ts_scale.flatten()
    };
    Some(PgResultType { oid, scale })
}

fn lookup_pg_column_type(
    name: &str,
    columns: &HashMap<String, PgResultType>,
    qual_columns: &HashMap<String, PgResultType>,
) -> Option<PgResultType> {
    if let Some((q, c)) = name.rsplit_once('.') {
        let ql = q.trim().trim_matches('"').to_ascii_lowercase();
        let cl = c.trim().trim_matches('"').to_ascii_lowercase();
        if let Some(ty) = qual_columns.get(&format!("{ql}.{cl}")).copied() {
            return Some(ty);
        }
    }
    columns.get(&normalize_catalog_ident(name)).copied()
}

fn merge_pg_branch_types(
    types: impl IntoIterator<Item = Option<PgResultType>>,
) -> Option<PgResultType> {
    let mut acc: Option<PgResultType> = None;
    for ty_opt in types {
        // Never drop an untyped branch and claim the merged result type is known.
        let ty = ty_opt?;
        acc = Some(match acc {
            None => ty,
            Some(prev) if prev.oid == ty.oid => {
                if prev.scale == ty.scale {
                    prev
                } else if matches!(prev.oid, OID_TIMESTAMP | OID_TIMESTAMPTZ)
                    && prev.scale.is_some()
                    && ty.scale.is_some()
                {
                    // Executor normalizes heterogeneous temporal conditional branches to UTC ns.
                    PgResultType {
                        oid: prev.oid,
                        scale: Some(9),
                    }
                } else {
                    PgResultType {
                        oid: prev.oid,
                        scale: None,
                    }
                }
            }
            Some(prev)
                if matches!(prev.oid, OID_TIMESTAMP | OID_TIMESTAMPTZ)
                    && matches!(ty.oid, OID_TIMESTAMP | OID_TIMESTAMPTZ) =>
            {
                let oid = if prev.oid == OID_TIMESTAMPTZ || ty.oid == OID_TIMESTAMPTZ {
                    OID_TIMESTAMPTZ
                } else {
                    OID_TIMESTAMP
                };
                let scale = if prev.scale.is_none() || ty.scale.is_none() {
                    None
                } else if prev.scale == ty.scale {
                    prev.scale
                } else {
                    Some(9)
                };
                PgResultType { oid, scale }
            }
            Some(prev)
                if matches!(prev.oid, OID_INT2 | OID_INT4 | OID_INT8)
                    && matches!(ty.oid, OID_INT2 | OID_INT4 | OID_INT8) =>
            {
                OID_INT8.into()
            }
            Some(prev)
                if matches!(prev.oid, OID_INT2 | OID_INT4 | OID_INT8 | OID_NUMERIC)
                    && matches!(ty.oid, OID_INT2 | OID_INT4 | OID_INT8 | OID_NUMERIC) =>
            {
                OID_NUMERIC.into()
            }
            Some(prev)
                if matches!(
                    prev.oid,
                    OID_INT2 | OID_INT4 | OID_INT8 | OID_FLOAT4 | OID_FLOAT8 | OID_NUMERIC
                ) && matches!(
                    ty.oid,
                    OID_INT2 | OID_INT4 | OID_INT8 | OID_FLOAT4 | OID_FLOAT8 | OID_NUMERIC
                ) =>
            {
                OID_FLOAT8.into()
            }
            Some(_) => OID_TEXT.into(),
        });
    }
    acc
}

/// Resolve computed projection types without executing the SELECT. In particular,
/// aggregate aliases carry the type of the argument, not the spelling of the alias.
///
/// For queries with a `FROM` table, integer arithmetic widens to `OID_INT8` (matching the SQL
/// executor's `i64` arithmetic so `Int16`/`Int32` column expressions such as `200 * 200` or
/// `100000 * 100000` never fail binary `int2`/`int4` encoding). For tableless `SELECT`
/// expressions containing an explicit integer cast (e.g. `4::int4 + 1`, `$1::int4 + 1`),
/// PostgreSQL integer width promotion is preserved.
fn projected_pg_type(
    expr: &crate::query::ast::Expr,
    columns: &HashMap<String, PgResultType>,
    qual_columns: &HashMap<String, PgResultType>,
    for_prepared_describe: bool,
    tableless: bool,
) -> Option<PgResultType> {
    use crate::query::ast::{BinOp, Expr, Literal};
    match expr {
        Expr::Column(name) => lookup_pg_column_type(name, columns, qual_columns),
        Expr::Cast {
            expr: inner,
            target_type,
        } => {
            if for_prepared_describe && is_nested_array_sql_type(target_type) {
                return Some(OID_JSONB.into());
            }
            let mut ty = PgResultType::from_cast(target_type);
            // `eval_cast_value` always returns UTC nanoseconds for non-numeric string literals
            // and temporal column/expression inputs, including values near the epoch (< 1e15 ns).
            if matches!(ty.oid, OID_TIMESTAMP | OID_TIMESTAMPTZ)
                && (matches!(inner.as_ref(), Expr::Literal(Literal::Str(s)) if s.trim().parse::<i64>().is_err())
                    || projected_pg_type(
                        inner,
                        columns,
                        qual_columns,
                        for_prepared_describe,
                        tableless,
                    )
                    .is_some_and(|it| {
                        matches!(it.oid, OID_TIMESTAMP | OID_TIMESTAMPTZ | OID_DATE)
                    }))
            {
                ty.scale = Some(9);
            }
            Some(ty)
        }
        Expr::Literal(Literal::Int(_)) | Expr::CountDistinct(_) => Some(OID_INT8.into()),
        Expr::Literal(Literal::Float(_)) => Some(OID_FLOAT8.into()),
        Expr::Literal(Literal::Bool(_)) => Some(OID_BOOL.into()),
        Expr::Literal(Literal::Str(_)) => Some(OID_TEXT.into()),
        Expr::Literal(Literal::Null) => None,
        Expr::UnaryNeg(value) => {
            projected_pg_type(value, columns, qual_columns, for_prepared_describe, tableless)
        }
        Expr::IsNull { .. }
        | Expr::Not(_)
        | Expr::Between { .. }
        | Expr::InList { .. }
        | Expr::NotInList { .. }
        | Expr::InSubquery { .. }
        | Expr::NotInSubquery { .. }
        | Expr::Exists(_)
        | Expr::Matches(_)
        | Expr::SimilarTo { .. } => Some(OID_BOOL.into()),
        Expr::Case {
            branches,
            else_expr,
            ..
        } => {
            let mut branch_types: Vec<Option<PgResultType>> = branches
                .iter()
                .map(|(_, then_expr)| {
                    projected_pg_type(
                        then_expr,
                        columns,
                        qual_columns,
                        for_prepared_describe,
                        tableless,
                    )
                })
                .collect();
            if let Some(el) = else_expr {
                branch_types.push(projected_pg_type(
                    el,
                    columns,
                    qual_columns,
                    for_prepared_describe,
                    tableless,
                ));
            }
            merge_pg_branch_types(branch_types)
        }
        Expr::Window { func, args, .. } => match func.to_ascii_uppercase().as_str() {
            "ROW_NUMBER" | "RANK" | "DENSE_RANK" | "NTILE" | "COUNT" => Some(OID_INT8.into()),
            "SUM" => match args.first().and_then(|a| {
                projected_pg_type(a, columns, qual_columns, for_prepared_describe, tableless)
            }) {
                Some(ty) if matches!(ty.oid, OID_INT2 | OID_INT4 | OID_BOOL) => {
                    Some(OID_INT8.into())
                }
                Some(ty) if ty.oid == OID_INT8 => Some(OID_NUMERIC.into()),
                Some(ty) if matches!(ty.oid, OID_FLOAT4 | OID_FLOAT8 | OID_NUMERIC) => {
                    Some(OID_FLOAT8.into())
                }
                _ => None,
            },
            "AVG" | "PERCENT_RANK" | "CUME_DIST" => Some(OID_FLOAT8.into()),
            "FIRST_VALUE" | "LAST_VALUE" | "NTH_VALUE" | "LAG" | "LEAD" | "MIN" | "MAX" => {
                projected_pg_type(
                    args.first()?,
                    columns,
                    qual_columns,
                    for_prepared_describe,
                    tableless,
                )
            }
            _ => None,
        },
        Expr::Function { name, args } => match name.to_ascii_uppercase().as_str() {
            "MIN" | "MAX" | "MINIF" | "MIN_IF" | "MAXIF" | "MAX_IF" | "MINORNULL" | "MAXORNULL"
            | "MINMERGE" | "MAXMERGE" | "ANY" | "ANYLAST" | "ANY_LAST" | "ANYHEAVY" | "ANYIF"
            | "ANY_IF" | "ANYLASTIF" | "ANY_LAST_IF" | "ARGMIN" | "ARG_MIN" | "ARGMAX"
            | "ARG_MAX" | "ARGMINIF" | "ARG_MIN_IF" | "ARGMAXIF" | "ARG_MAX_IF" | "NULLIF" => {
                projected_pg_type(
                    args.first()?,
                    columns,
                    qual_columns,
                    for_prepared_describe,
                    tableless,
                )
            }
            // Preserve v1.12.0 COALESCE/IFNULL typing (first argument type, so FLOAT4/NUMERIC/TIMESTAMPTZ stay intact),
            // while merging temporal/NULL branches so heterogeneous DateTime precisions and COALESCE(NULL, ts) keep temporal scaling.
            "COALESCE" | "IFNULL" => merge_conditional_temporal_pg_types(args.iter().map(|a| {
                projected_pg_type(a, columns, qual_columns, for_prepared_describe, tableless)
            }))
            .or_else(|| {
                args.first().and_then(|a| {
                    projected_pg_type(a, columns, qual_columns, for_prepared_describe, tableless)
                })
            }),
            "IF" if args.len() >= 3 => merge_pg_branch_types([
                projected_pg_type(&args[1], columns, qual_columns, for_prepared_describe, tableless),
                projected_pg_type(&args[2], columns, qual_columns, for_prepared_describe, tableless),
            ]),
            "MULTIIF" if args.len() >= 3 && args.len() % 2 == 1 => {
                let mut branch_types = Vec::with_capacity(args.len() / 2 + 1);
                let mut i = 1;
                while i + 1 < args.len() {
                    branch_types.push(projected_pg_type(
                        &args[i],
                        columns,
                        qual_columns,
                        for_prepared_describe,
                        tableless,
                    ));
                    i += 2;
                }
                branch_types.push(projected_pg_type(
                    args.last()?,
                    columns,
                    qual_columns,
                    for_prepared_describe,
                    tableless,
                ));
                merge_pg_branch_types(branch_types)
            }
            "TODATE" | "TODATE32" | "TODAY" | "YESTERDAY" => Some(OID_DATE.into()),
            "NOW" | "NOW64" | "TODATETIME" | "TODATETIME64" => Some(OID_TIMESTAMPTZ.into()),
            "ARRAY" => {
                let mut elem_oid: Option<u32> = None;
                for arg in args {
                    if matches!(arg, Expr::Literal(Literal::Null)) {
                        continue;
                    }
                    let arg_ty = projected_pg_type(
                        arg,
                        columns,
                        qual_columns,
                        for_prepared_describe,
                        tableless,
                    )?;
                    match elem_oid {
                        None => elem_oid = Some(arg_ty.oid),
                        Some(cur) if cur == arg_ty.oid => {}
                        Some(_) => return None,
                    }
                }
                let inner_oid = elem_oid?;
                let has_array_arg = args.iter().any(|a| {
                    matches!(a, Expr::Function { name, .. } if name.eq_ignore_ascii_case("ARRAY"))
                });
                if for_prepared_describe
                    && (is_pg_array_oid(inner_oid) || (inner_oid == OID_JSONB && has_array_arg))
                {
                    return Some(OID_JSONB.into());
                }
                let (_, arr_oid) = pg_scalar_or_array_to_array_oid(inner_oid);
                Some(arr_oid.into())
            }
            "SUM" | "SUMIF" | "SUM_IF" | "SUMORNULL" | "SUMORNULLIF" | "SUMIFORNULL"
            | "SUM_DISTINCT" | "SUM_DISTINCT_IF" | "SUMARRAY" | "SUMMERGE" => {
                match args.first().and_then(|a| {
                    projected_pg_type(a, columns, qual_columns, for_prepared_describe, tableless)
                }) {
                    Some(ty) if matches!(ty.oid, OID_INT2 | OID_INT4 | OID_BOOL) => {
                        Some(OID_INT8.into())
                    }
                    Some(ty) if ty.oid == OID_INT8 => Some(OID_NUMERIC.into()),
                    Some(ty) if matches!(ty.oid, OID_FLOAT4 | OID_FLOAT8 | OID_NUMERIC) => {
                        Some(OID_FLOAT8.into())
                    }
                    _ => None,
                }
            }
            "ABS" => match args.first().and_then(|a| {
                projected_pg_type(a, columns, qual_columns, for_prepared_describe, tableless)
            }) {
                Some(ty) if matches!(ty.oid, OID_INT2 | OID_INT4 | OID_INT8) => {
                    Some(OID_INT8.into())
                }
                _ => Some(OID_FLOAT8.into()),
            },
            "COUNT"
            | "COUNTIF"
            | "COUNT_IF"
            | "COUNTMERGE"
            | "COUNTARRAY"
            | "UNIQ"
            | "UNIQEXACT"
            | "UNIQ_EXACT"
            | "UNIQCOMBINED"
            | "UNIQCOMBINED64"
            | "UNIQHLL12"
            | "UNIQIF"
            | "UNIQ_IF"
            | "UNIQCOMBINEDIF"
            | "UNIQCOMBINED64IF"
            | "UNIQHLL12IF"
            | "UNIQEXACTIF"
            | "UNIQ_EXACT_IF"
            | "UNIQARRAY"
            | "UNIQMERGE"
            | "UNIQEXACTMERGE"
            | "PASS_TOTAL"
            | "PASS_COUNT"
            | "INTDIV"
            | "INTDIVORZERO"
            | "TOINT64"
            | "TOINT32"
            | "TOINT16"
            | "TOINT8"
            | "TOUINT64"
            | "TOUINT32"
            | "TOUINT16"
            | "TOUINT8"
            | "TOINT64ORZERO"
            | "TOINT32ORZERO"
            | "TOUINT64ORZERO"
            | "TOUINT32ORZERO"
            | "TOINT64ORNULL"
            | "TOINT32ORNULL"
            | "TOUINT64ORNULL"
            | "TOUINT32ORNULL"
            | "LENGTH"
            | "STRLEN"
            | "OCTET_LENGTH"
            | "BYTE_LENGTH"
            | "BYTELENGTH"
            | "CHAR_LENGTH"
            | "CHARACTER_LENGTH"
            | "LENGTHUTF8"
            | "CHARLENGTH"
            | "LEN"
            | "ARRAYLENGTH"
            | "ARRAY_LENGTH"
            | "POSITION"
            | "POSITIONUTF8"
            | "POSITIONCASEINSENSITIVE"
            | "POSITIONCASEINSENSITIVEUTF8"
            | "STRPOS"
            | "INSTR"
            | "DAMERAULEVENSHTEINDISTANCE"
            | "TOYEAR"
            | "TOMONTH"
            | "TODAYOFMONTH"
            | "TODAYOFWEEK"
            | "TODAYOFYEAR"
            | "TOQUARTER"
            | "TOHOUR"
            | "TOMINUTE"
            | "TOSECOND"
            | "TOYYYYMM"
            | "TOYYYYMMDD"
            | "TOUNIXTIMESTAMP"
            | "TOUNIXTIMESTAMP64MICRO"
            | "TOUNIXTIMESTAMP64MILLI"
            | "TOUNIXTIMESTAMP64NANO"
            | "DATEDIFF"
            | "DATE_DIFF"
            | "UPTIME"
            | "REVISION" => Some(OID_INT8.into()),
            "ISNULL"
            | "ISNOTNULL"
            | "EMPTY"
            | "ISEMPTY"
            | "NOTEMPTY"
            | "ISNOTEMPTY"
            | "MAPCONTAINS"
            | "MAPCONTAINS_COLUMN"
            | "HAS"
            | "ARRAY_CONTAINS"
            | "HAS_ANY"
            | "HASANY"
            | "HAS_ALL"
            | "HASALL"
            | "CONTAINS"
            | "STARTS_WITH"
            | "STARTSWITH"
            | "ENDS_WITH"
            | "ENDSWITH"
            | "JSONHAS"
            | "MATCH"
            | "REGEXP_LIKE"
            | "LIKE"
            | "ILIKE"
            | "NOTLIKE"
            | "NOTILIKE"
            | "HASTOKEN"
            | "HASALLTOKENS"
            | "HASANYTOKENS"
            | "MATCHPHRASE"
            | "MATCHPROXIMITY"
            | "SEARCH_TEXT"
            | "TEXT_SEARCH"
            | "ANY_ATTR_CONTAINS"
            | "SEARCH_ALL_ATTRS"
            | "PHRASE_SEARCH"
            | "FUZZY_SEARCH"
            | "ST_DWITHIN"
            | "ST_WITHIN_BBOX"
            | "ST_BBOX_INTERSECTS" => Some(OID_BOOL.into()),
            "AVG"
            | "AVGIF"
            | "AVG_IF"
            | "AVGORNULL"
            | "AVGORNULLIF"
            | "AVGIFORNULL"
            | "AVG_DISTINCT"
            | "AVG_DISTINCT_IF"
            | "AVGARRAY"
            | "AVGMERGE"
            | "P25"
            | "P50"
            | "P75"
            | "P90"
            | "P95"
            | "P99"
            | "MEDIAN"
            | "QUANTILE"
            | "QUANTILEEXACT"
            | "QUANTILETDIGEST"
            | "QUANTILEIF"
            | "QUANTILEEXACTIF"
            | "QUANTILETDIGESTIF"
            | "QUANTILEEXACTWEIGHTED"
            | "QUANTILEEXACTWEIGHTEDIF"
            | "QUANTILEMERGE"
            | "QUANTILETDIGESTMERGE"
            | "QUANTILEEXACTMERGE"
            | "STDDEV"
            | "STDDEVPOP"
            | "STDDEV_POP"
            | "STDDEVSAMP"
            | "STDDEV_SAMP"
            | "VAR"
            | "VARPOP"
            | "VAR_POP"
            | "VARSAMP"
            | "VAR_SAMP"
            | "VARIANCE"
            | "CORR"
            | "COVARPOP"
            | "COVAR_POP"
            | "COVARSAMP"
            | "COVAR_SAMP"
            | "ROUND"
            | "CEIL"
            | "CEILING"
            | "FLOOR"
            | "SQRT"
            | "LN"
            | "LOG"
            | "LOG2"
            | "LOG10"
            | "EXP"
            | "POWER"
            | "POW"
            | "TOFLOAT64"
            | "TOFLOAT32"
            | "COSINEDISTANCE"
            | "COSINE_DISTANCE"
            | "L2_DISTANCE"
            | "L2DISTANCE"
            | "EUCLIDEAN_DISTANCE"
            | "DOT_PRODUCT"
            | "DOTPRODUCT"
            | "INNER_PRODUCT"
            | "RRF"
            | "RECIPROCAL_RANK_FUSION"
            | "PASS_AT_K"
            | "PASS_POW_K"
            | "BM25_SCORE"
            | "BM25"
            | "ST_DISTANCE"
            | "ST_IOU_3D"
            | "DIVIDE" => Some(OID_FLOAT8.into()),
            "TOSTRING"
            | "TOUUID"
            | "LOWER"
            | "LOWERUTF8"
            | "UPPER"
            | "UPPERUTF8"
            | "TRIM"
            | "LTRIM"
            | "RTRIM"
            | "REPLACE"
            | "REPLACEALL"
            | "REPLACEONE"
            | "SUBSTR"
            | "SUBSTRING"
            | "SUBSTRINGUTF8"
            | "CONCAT"
            | "CONCAT_WS"
            | "SPLIT_PART"
            | "STRING_AGG"
            | "GROUP_CONCAT"
            | "HEX"
            | "FORMATDATETIME"
            | "TOTYPENAME"
            | "VERSION"
            | "CURRENT_DATABASE"
            | "CURRENTDATABASE"
            | "CURRENT_SCHEMA"
            | "CURRENT_USER"
            | "CURRENTUSER"
            | "TIMEZONE"
            | "SERVERTIMEZONE"
            | "SERVER_TIMEZONE"
            | "JSONEXTRACTSTRING" => Some(OID_TEXT.into()),
            _ => None,
        },
        Expr::Binary { op, left, right } => Some(
            match op {
                BinOp::Div => OID_FLOAT8,
                BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Mod => {
                    let lhs = arithmetic_operand_oid(
                        left,
                        columns,
                        qual_columns,
                        for_prepared_describe,
                        tableless,
                    )?;
                    let rhs = arithmetic_operand_oid(
                        right,
                        columns,
                        qual_columns,
                        for_prepared_describe,
                        tableless,
                    )?;
                    let is_int = |oid: u32| matches!(oid, OID_INT2 | OID_INT4 | OID_INT8);
                    if is_int(lhs) && is_int(rhs) {
                        if tableless
                            && (expr_has_explicit_cast(left) || expr_has_explicit_cast(right))
                        {
                            if lhs == OID_INT8 || rhs == OID_INT8 {
                                OID_INT8
                            } else if lhs == OID_INT4 || rhs == OID_INT4 {
                                OID_INT4
                            } else {
                                OID_INT2
                            }
                        } else {
                            OID_INT8
                        }
                    } else if (lhs == OID_NUMERIC && (rhs == OID_NUMERIC || is_int(rhs)))
                        || (rhs == OID_NUMERIC && is_int(lhs))
                    {
                        OID_NUMERIC
                    } else {
                        OID_FLOAT8
                    }
                }
                BinOp::Concat => OID_TEXT,
                _ => OID_BOOL,
            }
            .into(),
        ),
        _ => None,
    }
}

/// Columns of `SELECT *` over a JOIN of custom tables, in the order the executor returns them.
/// The executor expands `t.*` over a JOIN from the same list. The names come from the
/// executor's own join rule (`merge_join_default_cols`), applied to
/// each JOIN in statement order, so a duplicate name is dropped or merged exactly as at
/// execution, and each name keeps the type of the table it comes from.
///
/// Execute keeps the described OIDs whenever the executed width matches, so a prediction must
/// be exact, not only the right width. Returns `None` for any shape the catalog alone cannot
/// predict exactly: more than one JOIN when every JOIN is an inner or cross join without `ANY`
/// (the executor may reorder those by cost), built-in, relational or system tables,
/// materialized views (also a materialized view with the name of a custom table), subqueries,
/// CTEs, `ARRAY JOIN`, set operations, column alias lists, time travel, names with a database
/// or schema prefix, tables the role cannot see, a column name on two joined tables with two
/// different types, and a `USING` join whose column order differs from a plain join of the
/// same tables. Those keep the first-table description, and an Execute that returns other
/// columns is refused with `0A000`.
///
/// Only declared columns are listed. Rows of a table that accepts undeclared columns can carry
/// more, and an empty join input returns fewer, so the caller records the announced names in a
/// `JoinStarShape` and the portal compares the executed names with them.
fn describe_join_star_columns(
    db: &TrajectDb,
    select: &crate::query::ast::SelectStmt,
    catalog_access: &PgCatalogAccess,
    for_prepared_describe: bool,
) -> Option<Vec<(String, PgResultType)>> {
    use crate::query::ast::{JoinKind, TableRef};
    // The executor reorders a chain of two or more inner joins by estimated cost
    // (`reorder_inner_joins_with_cbo`), and a comma or cross join counts as inner there. Any
    // other join kind, or `ANY` strictness, keeps the statement order.
    let reorderable = select.joins.len() > 1
        && select
            .joins
            .iter()
            .all(|jc| matches!(jc.kind, JoinKind::Inner | JoinKind::Cross) && !jc.any_strictness);
    if select.joins.is_empty()
        || reorderable
        || !select.ctes.is_empty()
        || !select.array_joins.is_empty()
        || !select.set_ops.is_empty()
        || !select.from_column_aliases.is_empty()
        || select.time_travel.is_some()
    {
        return None;
    }
    let table_columns = |table: &TableRef, raw: Option<&str>| -> Option<Vec<(String, PgResultType)>> {
        let TableRef::MaterializedView(bare) = table else {
            return None;
        };
        let name = raw.filter(|n| !n.is_empty()).unwrap_or(bare.as_str());
        if name.eq_ignore_ascii_case("__dual__") || name.contains('.') {
            return None;
        }
        // The executor reads a materialized view before a custom table of the same name.
        if db.mv_catalog().get_mv(name).ok().flatten().is_some()
            || db
                .mv_catalog()
                .get_mv(&name.to_ascii_lowercase())
                .ok()
                .flatten()
                .is_some()
        {
            return None;
        }
        let schema = db
            .custom_tables()
            .describe_table(name)
            .or_else(|_| db.custom_tables().describe_table(&name.to_ascii_lowercase()))
            .ok()
            .filter(|schema| catalog_access.can_see_custom_table(schema))?;
        // Only declared columns are listed. Undeclared columns stored in the rows of a table
        // that accepts them change the executed names, and the portal refuses that result.
        Some(
            schema
                .columns
                .iter()
                .map(|c| {
                    let ty = if for_prepared_describe && is_nested_array_col_type(&c.col_type) {
                        OID_JSONB.into()
                    } else {
                        let oid = custom_col_type_to_pg(&c.col_type).2;
                        let scale = numeric_column_scale(&c.col_type);
                        PgResultType { oid, scale }
                    };
                    (c.name.clone(), ty)
                })
                .collect(),
        )
    };
    let mut merged = table_columns(&select.from, select.from_raw_name.as_deref())?;
    for jc in &select.joins {
        if !jc.column_aliases.is_empty() || jc.time_travel.is_some() {
            return None;
        }
        let right = table_columns(&jc.table, jc.table_raw_name.as_deref())?;
        // A name on both sides can carry the right side's value (unmatched RIGHT or FULL rows,
        // USING coalescing), so it has one announced type only when both sides agree.
        let one_side = matches!(
            jc.kind,
            JoinKind::LeftSemi | JoinKind::LeftAnti | JoinKind::RightSemi | JoinKind::RightAnti
        );
        if !one_side
            && merged.iter().any(|(l, lt)| {
                right.iter().any(|(r, rt)| {
                    l.eq_ignore_ascii_case(r) && (lt.oid != rt.oid || lt.scale != rt.scale)
                })
            })
        {
            return None;
        }
        let mut names: Vec<String> = merged.iter().map(|(name, _)| name.clone()).collect();
        let right_names: Vec<String> = right.iter().map(|(name, _)| name.clone()).collect();
        // The row-set join used for distributed queries appends every new right column after
        // the left ones, even for USING. Describe a USING join only when both orders agree.
        let mut plain = names.clone();
        for name in &right_names {
            if !plain.contains(name) {
                plain.push(name.clone());
            }
        }
        crate::query::executor::merge_join_default_cols(&mut names, &right_names, jc);
        if !jc.using_cols.is_empty() && names != plain {
            return None;
        }
        // A right semi or anti join returns the right side's columns only; every other join
        // keeps the left side's column when both sides have the name.
        let (first, second) = if matches!(jc.kind, JoinKind::RightSemi | JoinKind::RightAnti) {
            (&right, &merged)
        } else {
            (&merged, &right)
        };
        let typed = names
            .into_iter()
            .map(|name| {
                let both = || first.iter().chain(second.iter());
                let ty = both()
                    .find(|(c, _)| *c == name)
                    .or_else(|| both().find(|(c, _)| c.eq_ignore_ascii_case(&name)))
                    .map(|(_, ty)| *ty)?;
                Some((name, ty))
            })
            .collect::<Option<Vec<_>>>()?;
        merged = typed;
    }
    Some(merged)
}

/// For a parameter-only `SELECT $1[, $2 AS alias, ...]` with no `FROM`, set-op, or CTE clause,
/// recover each projected column's PostgreSQL result type from explicit casts or bound parameter
/// OIDs so clients that skip `Describe('S')` (or call it before `Bind`) still receive the
/// declared parameter OID (for example binary `OID_DATE` / `OID_TIMESTAMPTZ`).
fn bare_param_select_result_types(sql: &str, param_oids: &[u32]) -> Option<Vec<PgResultType>> {
    if param_oids.is_empty() {
        return None;
    }
    let cleaned = strip_pg_sql_comments(sql);
    let trimmed = cleaned.trim().trim_end_matches(';').trim();
    if trimmed.contains(';') {
        return None;
    }
    if trimmed
        .get(..6)
        .is_none_or(|p| !p.eq_ignore_ascii_case("SELECT"))
        || trimmed
            .as_bytes()
            .get(6)
            .is_none_or(|b| !b.is_ascii_whitespace())
    {
        return None;
    }
    let after_sel = trimmed.get(6..)?.trim_start();
    if find_top_level_sql_keyword(after_sel, "FROM").is_some()
        || find_top_level_sql_keyword(after_sel, "UNION").is_some()
        || find_top_level_sql_keyword(after_sel, "INTERSECT").is_some()
        || find_top_level_sql_keyword(after_sel, "EXCEPT").is_some()
        || find_top_level_sql_keyword(after_sel, "INTO").is_some()
    {
        return None;
    }
    let proj_clean = if after_sel
        .get(..9)
        .is_some_and(|p| p.eq_ignore_ascii_case("DISTINCT "))
    {
        after_sel.get(9..).unwrap_or("").trim()
    } else if after_sel
        .get(..4)
        .is_some_and(|p| p.eq_ignore_ascii_case("ALL "))
    {
        after_sel.get(4..).unwrap_or("").trim()
    } else {
        after_sel
    };
    let items = split_top_level_commas(proj_clean);
    if items.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(items.len());
    for item in &items {
        let (expr_part, _) = split_select_item_alias(item.trim());
        let (expr_nc, cast_opt) = strip_pg_type_cast(expr_part);
        let expr_clean = strip_outer_parens(expr_nc);
        let idx_str = expr_clean.strip_prefix('$')?;
        if idx_str.is_empty() || !idx_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let idx = idx_str.parse::<usize>().ok()?;
        let oid = *param_oids.get(idx.checked_sub(1)?)?;
        if oid == 0 {
            return None;
        }
        out.push(cast_opt.map_or_else(|| PgResultType::from(oid), PgResultType::from_cast));
    }
    Some(out)
}

/// Schema-aware `Describe('S')` projection parser & live OID resolver for `asyncpg` / `psycopg3` /
/// `pgjdbc` prepared statements (never hardcodes `spans` columns or naively splits on commas!).
///
/// With `join_star_out`, `*` and `t.*` over a JOIN of custom tables are expanded over every
/// joined table, as the executor expands them (see `describe_join_star_columns`), and the names
/// announced for every `*` and `t.*` over a JOIN are stored there for the portal to check.
/// Without it, `*` lists the first `FROM` table only.
#[cfg_attr(not(test), allow(dead_code))]
fn describe_prepared_statement(
    db: &TrajectDb,
    sql: &str,
    role: Option<&str>,
    join_star_out: Option<&mut Option<JoinStarShape>>,
) -> Option<(Vec<String>, Vec<PgResultType>)> {
    describe_prepared_statement_in_database(db, sql, role, None, join_star_out)
}

fn describe_prepared_statement_in_database(
    db: &TrajectDb,
    sql: &str,
    role: Option<&str>,
    active_database: Option<&str>,
    join_star_out: Option<&mut Option<JoinStarShape>>,
) -> Option<(Vec<String>, Vec<PgResultType>)> {
    describe_prepared_statement_in_database_with_params(
        db,
        sql,
        role,
        active_database,
        &[],
        join_star_out,
    )
}

fn describe_prepared_statement_in_database_with_params(
    db: &TrajectDb,
    sql: &str,
    role: Option<&str>,
    active_database: Option<&str>,
    param_oids: &[u32],
    join_star_out: Option<&mut Option<JoinStarShape>>,
) -> Option<(Vec<String>, Vec<PgResultType>)> {
    let expand_join_star = join_star_out.is_some();
    describe_statement_columns_detailed_with_params(
        db,
        sql,
        role,
        active_database,
        param_oids,
        expand_join_star,
        true,
        join_star_out,
    )
    .map(|(cols, oids, _)| (cols, oids))
}

/// Static wire descriptions for analytics / clustering / search statements whose result
/// columns do not come from a `SELECT` projection list.
fn describe_analytics_statement_columns(
    up: &str,
) -> Option<(Vec<String>, Vec<PgResultType>, Vec<bool>)> {
    let spec: &[(&str, u32)] = if let Some(rest) = pg_starts_with_kw(up, "ANALYZE") {
        if pg_starts_with_kw(rest, "COHORT_RETENTION").is_some() {
            &[
                ("cohort_bucket", OID_INT8),
                ("cohort_size", OID_INT8),
                ("period_offset", OID_INT8),
                ("retained_count", OID_INT8),
                ("retention_rate", OID_FLOAT8),
            ]
        } else if pg_starts_with_kw(rest, "DRIFT").is_some() {
            &[
                ("baseline_count", OID_INT8),
                ("current_count", OID_INT8),
                ("psi", OID_FLOAT8),
                ("jsd_bits", OID_FLOAT8),
                ("symmetric_kl", OID_FLOAT8),
                ("ks_statistic", OID_FLOAT8),
                ("bins", OID_INT8),
            ]
        } else if pg_starts_with_kw(rest, "CORRELATION").is_some() {
            &[
                ("col_x", OID_TEXT),
                ("col_y", OID_TEXT),
                ("pearson_r", OID_FLOAT8),
                ("ols_slope", OID_FLOAT8),
                ("ols_intercept", OID_FLOAT8),
                ("r_squared", OID_FLOAT8),
                ("sample_count", OID_INT8),
            ]
        } else if pg_starts_with_kw(rest, "KV_CACHE").is_some() {
            &[
                ("parent_prefix_hash", OID_TEXT),
                ("mutation_depth", OID_INT8),
                ("distinct_divergent_children", OID_INT8),
                ("affected_traces", OID_INT8),
                ("total_suffix_tokens_invalidated", OID_INT8),
                ("wasted_cost_usd", OID_FLOAT8),
                ("sample_mutated_preview", OID_TEXT),
            ]
        } else if pg_starts_with_kw(rest, "CACHE").is_some() {
            &[
                ("step", OID_INT8),
                ("msgs", OID_INT8),
                ("shared_msgs", OID_INT8),
                ("tokens", OID_INT8),
                ("cached_tokens", OID_INT8),
                ("hit_pct", OID_FLOAT8),
                ("busted", OID_BOOL),
                ("diagnosis", OID_TEXT),
            ]
        } else if pg_starts_with_kw(rest, "COMPACTION").is_some() {
            &[
                ("trace_id", OID_TEXT),
                ("tenant_id", OID_TEXT),
                ("compaction_count", OID_INT8),
                ("max_nesting_depth", OID_INT8),
                ("total_pre_tokens", OID_INT8),
                ("total_summary_tokens", OID_INT8),
                ("cumulative_tokens_saved", OID_INT8),
                ("overall_compression_ratio", OID_FLOAT8),
                ("entity_retention_ratio", OID_FLOAT8),
                ("intentional_compaction_breaks", OID_INT8),
                ("genuine_prompt_mutation_cliffs", OID_INT8),
            ]
        } else if pg_starts_with_kw(rest, "VOICE").is_some() {
            &[
                ("target_id", OID_TEXT),
                ("p50_v2v_ms", OID_FLOAT8),
                ("p95_v2v_ms", OID_FLOAT8),
                ("primary_bottleneck", OID_TEXT),
                ("barge_in_count", OID_INT8),
                ("unspoken_tail_chars", OID_INT8),
                ("longest_dead_air_ms", OID_INT8),
                ("mos_score", OID_FLOAT8),
                ("anomalies", OID_TEXT),
            ]
        } else {
            &[
                ("table_name", OID_TEXT),
                ("column_name", OID_TEXT),
                ("row_count", OID_INT8),
                ("null_count", OID_INT8),
                ("distinct_count", OID_INT8),
                ("min_val", OID_TEXT),
                ("max_val", OID_TEXT),
            ]
        }
    } else if let Some(rest) = pg_starts_with_kw(up, "DETECT") {
        if pg_starts_with_kw(rest, "CHANGEPOINTS").is_some() {
            &[
                ("index", OID_INT8),
                ("kind", OID_TEXT),
                ("value", OID_FLOAT8),
                ("statistic", OID_FLOAT8),
                ("direction", OID_TEXT),
            ]
        } else if pg_starts_with_kw(rest, "AGENT_LOOPS").is_some() {
            &[
                ("trace_id", OID_TEXT),
                ("project_id", OID_TEXT),
                ("loop_kind", OID_TEXT),
                ("signature", OID_TEXT),
                ("start_step", OID_INT8),
                ("repeat_count", OID_INT8),
                ("wasted_spans", OID_INT8),
                ("wasted_tokens", OID_INT8),
                ("wasted_cost_usd", OID_FLOAT8),
                ("wasted_latency_ms", OID_FLOAT8),
            ]
        } else {
            return None;
        }
    } else if pg_starts_with_kw(up, "CLUSTER").is_some() {
        &[
            ("cluster_id", OID_INT8),
            ("count", OID_INT8),
            ("cohesion", OID_FLOAT8),
            ("root_cause_label", OID_TEXT),
            ("top_tools", OID_TEXT),
            ("distinct_users", OID_INT8),
            ("distinct_traces", OID_INT8),
            ("avg_latency_ms", OID_FLOAT8),
            ("total_cost_usd", OID_FLOAT8),
            ("error_rate", OID_FLOAT8),
            ("sample_error", OID_TEXT),
        ]
    } else {
        return None;
    };
    let cols: Vec<String> = spec.iter().map(|(name, _)| (*name).to_string()).collect();
    let oids: Vec<PgResultType> = spec.iter().map(|(_, oid)| PgResultType::from(*oid)).collect();
    let known = vec![true; cols.len()];
    Some((cols, oids, known))
}

/// The body of `describe_prepared_statement`. Only `expand_join_star` expands `*` and `t.*` over
/// a JOIN over every joined table; without it they list one table's columns. Either way the
/// names listed for a `*` or `t.*` over a JOIN are stored in `join_star_out`, so a caller that
/// types executed columns by position can first check that they are the listed ones.
///
/// The third vector marks whether each column's OID was resolved statically from schema, casts,
/// or expression typing (`true`) versus an untyped fallback guess (`false`), so execution-time
/// typing can fall back to observed row values for untyped expressions without masking them.
fn describe_statement_columns_detailed(
    db: &TrajectDb,
    sql: &str,
    role: Option<&str>,
    active_database: Option<&str>,
    expand_join_star: bool,
    for_prepared_describe: bool,
    join_star_out: Option<&mut Option<JoinStarShape>>,
) -> Option<(Vec<String>, Vec<PgResultType>, Vec<bool>)> {
    describe_statement_columns_detailed_with_params(
        db,
        sql,
        role,
        active_database,
        &[],
        expand_join_star,
        for_prepared_describe,
        join_star_out,
    )
}

#[allow(clippy::too_many_arguments)]
fn describe_statement_columns_detailed_with_params(
    db: &TrajectDb,
    sql: &str,
    role: Option<&str>,
    active_database: Option<&str>,
    param_oids: &[u32],
    expand_join_star: bool,
    for_prepared_describe: bool,
    join_star_out: Option<&mut Option<JoinStarShape>>,
) -> Option<(Vec<String>, Vec<PgResultType>, Vec<bool>)> {
    let cleaned = strip_pg_sql_comments(sql);
    let trimmed = cleaned.trim().trim_end_matches(';').trim();
    let up = normalize_pg_whitespace(trimmed).to_ascii_uppercase();
    if !stmt_returns_rows(&up) {
        return None;
    }
    if is_pg_typeinfo_tree_query(&up) {
        let (cols, oids) = pg_typeinfo_tree_description();
        let known = vec![true; cols.len()];
        return Some((cols, oids, known));
    }
    if let Some(param_raw) = up.strip_prefix("SHOW ") {
        let p = param_raw.trim().trim_matches('"').to_ascii_lowercase();
        if p == "all" {
            return Some((
                vec!["name".into(), "setting".into()],
                vec![OID_TEXT.into(), OID_TEXT.into()],
                vec![true, true],
            ));
        }
        if p == "tree" || p.starts_with("tree ") {
            return Some((
                vec![
                    "trace_id".into(),
                    "spans".into(),
                    "depth".into(),
                    "duration_ms".into(),
                    "cost_usd".into(),
                ],
                vec![
                    OID_TEXT.into(),
                    OID_INT8.into(),
                    OID_INT8.into(),
                    OID_FLOAT8.into(),
                    OID_FLOAT8.into(),
                ],
                vec![true; 5],
            ));
        }
        if p == "timeline" || p.starts_with("timeline ") {
            return Some((
                vec![
                    "timestamp_ns".into(),
                    "step_index".into(),
                    "category".into(),
                    "entity_id".into(),
                    "summary".into(),
                    "linked_media".into(),
                ],
                vec![
                    OID_INT8.into(),
                    OID_INT8.into(),
                    OID_TEXT.into(),
                    OID_TEXT.into(),
                    OID_TEXT.into(),
                    OID_TEXT.into(),
                ],
                vec![true; 6],
            ));
        }
        if p == "databases" {
            return Some((vec!["name".into()], vec![OID_TEXT.into()], vec![true]));
        }
        if p == "tables" {
            return Some((
                vec!["table_name".into(), "engine".into(), "description".into()],
                vec![OID_TEXT.into(), OID_TEXT.into(), OID_TEXT.into()],
                vec![true, true, true],
            ));
        }
        if !is_traject_show_statement(&p) {
            return Some((vec![p], vec![OID_TEXT.into()], vec![true]));
        }
    }
    if pg_starts_with_kw(&up, "REPLAY").is_some() {
        return Some((
            vec![
                "checkpoint_id".into(),
                "step".into(),
                "reconstructed_msgs".into(),
                "remaining_cassettes".into(),
                "fork_trace_id".into(),
            ],
            vec![
                OID_TEXT.into(),
                OID_INT8.into(),
                OID_INT8.into(),
                OID_INT8.into(),
                OID_TEXT.into(),
            ],
            vec![true; 5],
        ));
    }
    if up.starts_with("EXPLAIN ") {
        return Some((vec!["QUERY PLAN".into()], vec![OID_TEXT.into()], vec![true]));
    }
    if (up.starts_with("DESCRIBE ") || up.starts_with("DESC "))
        && let Ok(crate::query::ast::Statement::DescribeTable { table, .. }) =
            crate::query::parser::parse_query(trimmed)
    {
        // Same shape as the executor's DESCRIBE: `name` and `type` text columns, plus an
        // `encryption` column when the custom table has an encrypted column. Only a role that
        // can see the table in the wire catalog learns whether it has one; any other caller is
        // described two columns.
        let catalog_access = PgCatalogAccess::resolve(db, role);
        let encrypted = db
            .custom_tables()
            .describe_table(&table)
            .or_else(|_| db.custom_tables().describe_table(&table.to_ascii_lowercase()))
            .ok()
            .filter(|schema| catalog_access.can_see_custom_table(schema))
            .is_some_and(|schema| schema.columns.iter().any(|c| c.encryption.is_some()));
        let mut cols = vec!["name".to_string(), "type".to_string()];
        if encrypted {
            cols.push("encryption".to_string());
        }
        let oids: Vec<PgResultType> = vec![OID_TEXT.into(); cols.len()];
        let known = vec![true; cols.len()];
        return Some((cols, oids, known));
    }
    if let Some((cols, oids, known)) = describe_analytics_statement_columns(&up) {
        return Some((cols, oids, known));
    }
    let Some(sel_pos) = find_outer_select_offset(trimmed) else {
        return Some((vec!["result".into()], vec![OID_TEXT.into()], vec![false]));
    };
    let after_sel = trimmed.get(sel_pos + 6..)?.trim_start();
    let from_pos = find_top_level_sql_keyword(after_sel, "FROM");
    let proj_raw = match from_pos {
        Some(fp) => after_sel.get(..fp)?.trim(),
        None => after_sel.trim(),
    };
    let proj_clean = if proj_raw
        .get(..9)
        .is_some_and(|p| p.eq_ignore_ascii_case("DISTINCT "))
    {
        proj_raw.get(9..).unwrap_or("").trim()
    } else if proj_raw
        .get(..4)
        .is_some_and(|p| p.eq_ignore_ascii_case("ALL "))
    {
        proj_raw.get(4..).unwrap_or("").trim()
    } else {
        proj_raw
    };

    let catalog_access = PgCatalogAccess::resolve(db, role);
    let from_tables = extract_from_join_tables(trimmed);
    let mut table_schemas: Vec<(String, Vec<(String, PgResultType)>)> = Vec::new();
    let mut col_oid_map: HashMap<String, PgResultType> = HashMap::new();
    for tbl in &from_tables {
        if let Some(tcols) = resolve_table_pg_columns_in_database(
            db,
            tbl,
            active_database,
            &catalog_access,
            for_prepared_describe,
        ) {
            for (cname, oid) in &tcols {
                col_oid_map.entry(cname.to_ascii_lowercase()).or_insert(*oid);
            }
            table_schemas.push((tbl.clone(), tcols));
        }
    }
    for (idx, &oid) in param_oids.iter().enumerate() {
        if oid != 0 {
            col_oid_map.insert(format!("__tdb_pg_param_{}__", idx + 1), oid.into());
        }
    }

    let items = split_top_level_commas(proj_clean);
    if items.is_empty() {
        return Some((vec!["result".into()], vec![OID_TEXT.into()], vec![false]));
    }

    use crate::query::ast::{SelectItem, Statement, TableRef};
    // Whether the outer SELECT joins tables.
    let mut has_join = false;
    let mut qual_col_oid_map: HashMap<String, PgResultType> = HashMap::new();
    let register_select_qual_cols =
        |select: &crate::query::ast::SelectStmt, out: &mut HashMap<String, PgResultType>| {
            let mut register_one = |tref: &TableRef, raw: Option<&str>, alias: Option<&str>| {
                let tbl_name = match tref {
                    TableRef::MaterializedView(name) => {
                        raw.filter(|s| !s.is_empty()).unwrap_or(name.as_str())
                    }
                    _ => return,
                };
                let Some(tcols) =
                    resolve_table_pg_columns(db, tbl_name, &catalog_access, for_prepared_describe)
                else {
                    return;
                };
                let bare_tbl = tbl_name.rsplit('.').next().unwrap_or(tbl_name);
                let mut quals = Vec::with_capacity(3);
                if let Some(a) = alias.filter(|a| !a.is_empty()) {
                    quals.push(a.to_ascii_lowercase());
                }
                quals.push(bare_tbl.to_ascii_lowercase());
                let full_low = tbl_name.to_ascii_lowercase();
                if full_low != bare_tbl.to_ascii_lowercase() {
                    quals.push(full_low);
                }
                for (cname, ty) in tcols {
                    let cl = cname.to_ascii_lowercase();
                    for q in &quals {
                        out.insert(format!("{q}.{cl}"), ty);
                    }
                }
            };
            register_one(
                &select.from,
                select.from_raw_name.as_deref(),
                select.from_alias.as_deref(),
            );
            for jc in &select.joins {
                register_one(&jc.table, jc.table_raw_name.as_deref(), jc.alias.as_deref());
            }
        };
    let (mut projections, mut join_star) = match crate::query::parser::parse_query(trimmed) {
        Ok(Statement::Select(select)) => {
            has_join = !select.joins.is_empty();
            register_select_qual_cols(&select, &mut qual_col_oid_map);
            let join_star = if expand_join_star {
                describe_join_star_columns(db, &select, &catalog_access, for_prepared_describe)
            } else {
                None
            };
            (select.projections, join_star)
        }
        _ => {
            if !param_oids.is_empty()
                && count_sql_placeholders(trimmed).is_ok_and(|c| c > 0)
                && let Ok(Statement::Select(select)) =
                    crate::query::parser::parse_query(&rewrite_pg_params_for_ast(trimmed))
            {
                has_join = !select.joins.is_empty();
                register_select_qual_cols(&select, &mut qual_col_oid_map);
                let join_star = if expand_join_star {
                    describe_join_star_columns(db, &select, &catalog_access, for_prepared_describe)
                } else {
                    None
                };
                (select.projections, join_star)
            } else {
                match parse_select_with_null_only_params(trimmed) {
                    // Parameterized statements such as `SELECT $1::int4 + 1` do not lex directly,
                    // so parse them with `$n` replaced by `NULL` to recover typed projection ASTs
                    // (never substituting `1` here, so untyped `$n` does not look like an integer literal).
                    Some(select) => {
                        has_join = !select.joins.is_empty();
                        register_select_qual_cols(&select, &mut qual_col_oid_map);
                        let join_star = if expand_join_star {
                            describe_join_star_columns(
                                db,
                                &select,
                                &catalog_access,
                                for_prepared_describe,
                            )
                        } else {
                            None
                        };
                        (select.projections, join_star)
                    }
                    None => (Vec::new(), None),
                }
            }
        }
    };
    let has_star = items.iter().any(|item| {
        let it = item.trim();
        it == "*" || it.ends_with(".*")
    });
    if (projections.is_empty() || (join_star.is_none() && has_star) || qual_col_oid_map.is_empty())
        && !param_oids.is_empty()
        && count_sql_placeholders(trimmed).is_ok_and(|c| c > 0)
        && let Ok(Statement::Select(select)) =
            crate::query::parser::parse_query(&rewrite_pg_params_for_ast(trimmed))
    {
        has_join |= !select.joins.is_empty();
        if qual_col_oid_map.is_empty() {
            register_select_qual_cols(&select, &mut qual_col_oid_map);
        }
        if join_star.is_none() && has_star && expand_join_star {
            join_star =
                describe_join_star_columns(db, &select, &catalog_access, for_prepared_describe);
        }
        if projections.is_empty() {
            projections = select.projections;
        }
    }
    if projections.is_empty() || (join_star.is_none() && has_star) || qual_col_oid_map.is_empty() {
        if let Some((select, used_null_params)) = parse_select_with_null_params_detailed(trimmed) {
            has_join |= !select.joins.is_empty();
            if qual_col_oid_map.is_empty() {
                register_select_qual_cols(&select, &mut qual_col_oid_map);
            }
            if join_star.is_none() && has_star && expand_join_star {
                join_star =
                    describe_join_star_columns(db, &select, &catalog_access, for_prepared_describe);
            }
            if projections.is_empty() && used_null_params {
                projections = select.projections;
            }
        } else if has_star && count_sql_placeholders(trimmed).is_ok_and(|count| count > 0) {
            // The statement has placeholders and parses with neither substitution, so the
            // joins are read from its text. The name check below then still applies.
            has_join |= sql_text_joins_tables(trimmed);
        }
    }
    // A `*` or `t.*` over a JOIN that is not expanded above lists one table's columns, which
    // can have the executed width but other names and types. Those positions are recorded
    // too: Describe('S')'s portal compares the executed names with the announced ones and
    // refuses a different shape instead of sending rows typed for other columns, and the
    // result typing does not take its types by position from a listing with other names.
    let check_star_names = has_join;
    let mut out_cols: Vec<String> = Vec::new();
    let mut out_oids = Vec::new();
    let mut out_known: Vec<bool> = Vec::new();
    let mut star_positions: Vec<usize> = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let it = item.trim();
        if (it == "*" || it.ends_with(".*"))
            && let Some(columns) = &join_star
        {
            // `*` over a JOIN: every joined table, in executor order. Like the executor's
            // projection, `*` skips a name an earlier item already returned. The executor
            // expands `t.*` over a JOIN from the same joined column list with the same rule
            // (`expand_wildcard_columns`), so `t.*` is described the same way.
            for (cname, oid) in columns {
                if !out_cols.contains(cname) {
                    star_positions.push(out_cols.len());
                    out_cols.push(cname.clone());
                    out_oids.push(*oid);
                    out_known.push(true);
                }
            }
            continue;
        }
        if it == "*" || it.ends_with(".*") {
            let expanded: Option<&[(String, PgResultType)]> = if it == "*" {
                table_schemas.first().map(|(_, c)| c.as_slice())
            } else {
                let prefix = it
                    .trim_end_matches(".*")
                    .trim()
                    .trim_matches('"')
                    .trim_matches('`');
                table_schemas
                    .iter()
                    .find(|(t, _)| {
                        t.eq_ignore_ascii_case(prefix)
                            || t.rsplit('.')
                                .next()
                                .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
                    })
                    .or_else(|| table_schemas.first())
                    .map(|(_, c)| c.as_slice())
            };
            if let Some(cols_slice) = expanded {
                for (cname, oid) in cols_slice {
                    if check_star_names {
                        star_positions.push(out_cols.len());
                    }
                    out_cols.push(cname.clone());
                    out_oids.push(*oid);
                    out_known.push(true);
                }
            } else {
                for (cname, _, oid) in built_in_catalog_tables().into_iter().next().unwrap().1 {
                    if check_star_names {
                        star_positions.push(out_cols.len());
                    }
                    out_cols.push(cname.into());
                    out_oids.push(oid.into());
                    out_known.push(false);
                }
            }
            continue;
        }

        let (expr_part, alias_opt) = split_select_item_alias(it);
        let (expr_nc, cast_opt) = strip_pg_type_cast(expr_part);
        let expr_clean = strip_outer_parens(expr_nc);
        let expr_up = expr_clean.to_ascii_uppercase();

        let (default_name, inferred_oid, inferred_known): (String, u32, bool) =
            if expr_up == "PG_BACKEND_PID()" {
                ("pg_backend_pid".into(), OID_INT4, true)
            } else if expr_up == "VERSION()" || expr_up == "PG_CATALOG.VERSION()" {
                ("version".into(), OID_TEXT, true)
            } else if expr_up == "CURRENT_DATABASE()"
                || expr_up == "PG_CATALOG.CURRENT_DATABASE()"
            {
                ("current_database".into(), OID_TEXT, true)
            } else if expr_up == "CURRENT_SCHEMA()" || expr_up == "CURRENT_SCHEMA" {
                ("current_schema".into(), OID_TEXT, true)
            } else if matches!(
                expr_up.as_str(),
                "CURRENT_USER" | "CURRENT_USER()" | "USER" | "SESSION_USER"
            ) {
                (expr_clean.to_ascii_lowercase(), OID_TEXT, true)
            } else if expr_up.starts_with("CURRENT_SETTING(") {
                ("current_setting".into(), OID_TEXT, true)
            } else if expr_up.starts_with("SET_CONFIG(")
                || expr_up.starts_with("PG_CATALOG.SET_CONFIG(")
            {
                ("set_config".into(), OID_TEXT, true)
            } else if expr_up.starts_with("COUNT(") || expr_up.starts_with("COUNT_IF(") {
                ("count".into(), OID_INT8, true)
            } else if expr_up.starts_with("SUM(") {
                ("sum".into(), OID_FLOAT8, false)
            } else if expr_up.starts_with("AVG(")
                || expr_up.starts_with("P50(")
                || expr_up.starts_with("P95(")
                || expr_up.starts_with("P99(")
                || expr_up.starts_with("ROUND(")
            {
                let fn_name = expr_clean
                    .split('(')
                    .next()
                    .unwrap_or("expr")
                    .trim()
                    .to_ascii_lowercase();
                (fn_name, OID_FLOAT8, true)
            } else if let Some(inner_cast) = strip_ci_wrapper(expr_clean, "CAST")
                && let Some(as_pos) = find_top_level_sql_keyword(inner_cast, "AS")
            {
                let target_ty = inner_cast[as_pos + 2..].trim();
                let base_name = normalize_catalog_ident(&inner_cast[..as_pos]);
                let cname = if base_name.is_empty() {
                    "cast".into()
                } else {
                    base_name
                };
                let oid = if for_prepared_describe && is_nested_array_sql_type(target_ty) {
                    OID_JSONB
                } else {
                    pg_cast_type_to_oid(target_ty)
                };
                (cname, oid, true)
            } else if expr_up == "TRUE" || expr_up == "FALSE" {
                ("bool".into(), OID_BOOL, true)
            } else if expr_clean.parse::<i64>().is_ok() {
                ("?column?".into(), OID_INT8, true)
            } else if expr_clean.parse::<f64>().is_ok() {
                ("?column?".into(), OID_FLOAT8, true)
            } else if expr_clean.starts_with('\'') && expr_clean.ends_with('\'') {
                ("?column?".into(), OID_TEXT, true)
            } else if let Some(lp) = expr_clean.find('(') {
                let fn_name = expr_clean[..lp]
                    .trim()
                    .rsplit('.')
                    .next()
                    .unwrap_or("?column?")
                    .trim()
                    .to_ascii_lowercase();
                let (oid, known) = if fn_name == "coalesce" {
                    // Infer from first column argument inside COALESCE(col, ...)
                    match strip_ci_wrapper(expr_clean, "COALESCE")
                        .and_then(|inner| split_top_level_commas(inner).into_iter().next())
                        .and_then(|first| col_oid_map.get(&normalize_catalog_ident(&first)).map(|t| t.oid))
                    {
                        Some(o) => (o, true),
                        None => (OID_TEXT, false),
                    }
                } else {
                    (OID_TEXT, false)
                };
                (fn_name, oid, known)
            } else {
                let cname = normalize_catalog_ident(expr_clean);
                match col_oid_map.get(&cname).map(|t| t.oid) {
                    Some(oid) => (cname, oid, true),
                    None => {
                        let oid = infer_col_oid_by_name(&cname);
                        (cname, oid, false)
                    }
                }
            };

        let tableless_select = from_pos.is_none() && from_tables.is_empty();
        let projected = match projections.get(index) {
            Some(SelectItem::Expr { expr, .. }) => projected_pg_type(
                expr,
                &col_oid_map,
                &qual_col_oid_map,
                for_prepared_describe,
                tableless_select,
            ),
            _ => None,
        };
        let col_match = lookup_pg_column_type(expr_clean, &col_oid_map, &qual_col_oid_map);
        let cast_ty = cast_opt.map(|cast| {
            if for_prepared_describe && is_nested_array_sql_type(cast) {
                OID_JSONB.into()
            } else {
                PgResultType::from_cast(cast)
            }
        });
        let (final_type, final_known) = match (cast_ty, projected) {
            (Some(mut ct), Some(pt)) if ct.oid == pt.oid && ct.scale.is_none() => {
                ct.scale = pt.scale;
                (ct, true)
            }
            (Some(ct), _) => (ct, true),
            (None, Some(pt)) => (pt, true),
            (None, None) => match col_match {
                Some(ty) => (ty, true),
                None => (inferred_oid.into(), inferred_known),
            },
        };
        let final_name = alias_opt.unwrap_or(default_name);
        out_cols.push(final_name);
        out_oids.push(final_type);
        out_known.push(final_known);
    }

    if let Some(out) = join_star_out
        && !star_positions.is_empty()
    {
        let mut from_star = vec![false; out_cols.len()];
        for position in star_positions {
            from_star[position] = true;
        }
        *out = Some(JoinStarShape {
            names: out_cols.clone(),
            from_star,
        });
    }

    if out_cols.is_empty() {
        Some((vec!["result".into()], vec![OID_TEXT.into()], vec![false]))
    } else {
        Some((out_cols, out_oids, out_known))
    }
}

/// Parse a parameterized `SELECT` by replacing every `$n` placeholder with `NULL` only.
/// Unlike [`parse_select_with_null_params`], this never substitutes `1`, so an untyped `$n`
/// cannot masquerade as an integer literal during projection type inference.
fn parse_select_with_null_only_params(sql: &str) -> Option<crate::query::ast::SelectStmt> {
    let count = count_sql_placeholders(sql).ok().filter(|count| *count > 0)?;
    let bound = substitute_pg_params(sql, &vec!["NULL".to_string(); count]).ok()?;
    match crate::query::parser::parse_query(&bound) {
        Ok(crate::query::ast::Statement::Select(select)) => Some(select),
        _ => None,
    }
}

/// `$n` placeholders do not lex, so a statement with parameters does not parse as written.
/// Its FROM and JOIN clauses and its `*` and `t.*` items do not depend on the parameter
/// values, so Describe('S') reads them from the statement with every placeholder outside
/// quotes and comments replaced by `NULL`. `LIMIT` and `OFFSET` take only an integer literal,
/// so when that does not parse, every placeholder is replaced by `1` instead. Returns `None`
/// for a statement without placeholders, which the caller has already parsed as written, and
/// for a statement that parses with neither substitution.
fn parse_select_with_null_params_detailed(sql: &str) -> Option<(crate::query::ast::SelectStmt, bool)> {
    let count = count_sql_placeholders(sql).ok().filter(|count| *count > 0)?;
    [("NULL", true), ("1", false)].into_iter().find_map(|(value, is_null)| {
        let bound = substitute_pg_params(sql, &vec![value.to_string(); count]).ok()?;
        match crate::query::parser::parse_query(&bound) {
            Ok(crate::query::ast::Statement::Select(select)) => Some((select, is_null)),
            _ => None,
        }
    })
}

#[cfg(test)]
fn parse_select_with_null_params(sql: &str) -> Option<crate::query::ast::SelectStmt> {
    parse_select_with_null_params_detailed(sql).map(|(select, _)| select)
}

/// Whether the text of a statement joins tables: a top-level `JOIN` after the outer `FROM`, or
/// more than one table after any `FROM` or `JOIN`. Describe('S') reads this only for a
/// statement with placeholders that does not parse. The second test also counts tables in
/// subqueries. Reading a statement as a join only adds the name check on the columns of its
/// `*` and `t.*` items, so counting too many tables is the safe direction.
fn sql_text_joins_tables(sql: &str) -> bool {
    let outer_join = find_outer_select_offset(sql)
        .and_then(|select| sql.get(select + 6..))
        .and_then(|after_select| {
            let from = find_top_level_sql_keyword(after_select, "FROM")?;
            after_select.get(from + 4..)
        })
        .is_some_and(|after_from| find_top_level_sql_keyword(after_from, "JOIN").is_some());
    outer_join || extract_from_join_tables(sql).len() > 1
}

#[cfg(test)]
#[test]
fn describe_reads_the_joins_of_statements_with_placeholders() {
    use crate::query::ast::JoinKind;
    // `NULL` parses wherever an expression does; `LIMIT` and `OFFSET` need the `1` retry.
    for (sql, kind) in [
        (
            "SELECT * FROM js_a LEFT JOIN js_b ON js_a.id = js_b.a_id WHERE js_a.id = $1",
            JoinKind::Left,
        ),
        (
            "SELECT * FROM js_a LEFT JOIN js_b ON js_a.id = js_b.a_id LIMIT $1",
            JoinKind::Left,
        ),
        (
            "SELECT x.*, y.* FROM js_a AS x JOIN js_b AS y ON x.id = y.a_id \
             WHERE x.id = $1 LIMIT $2 OFFSET $3",
            JoinKind::Inner,
        ),
    ] {
        let select = parse_select_with_null_params(sql).unwrap_or_else(|| panic!("{sql}"));
        assert_eq!(select.joins.len(), 1, "{sql}");
        assert_eq!(select.joins[0].kind, kind, "{sql}");
    }
    // A statement without placeholders was already parsed as written.
    assert!(
        parse_select_with_null_params("SELECT * FROM js_a JOIN js_b ON js_a.id = js_b.a_id")
            .is_none()
    );

    // The text check used when neither substitution parses.
    for sql in [
        "SELECT x.*, y.* FROM js_a AS x JOIN js_b AS y ON x.id = y.a_id LIMIT $1",
        "SELECT * FROM js_a LEFT JOIN (SELECT * FROM js_b) AS r ON js_a.id = r.a_id LIMIT $1",
        "SELECT * FROM js_a, js_b WHERE js_a.id = js_b.a_id LIMIT $1",
        "WITH c AS (SELECT * FROM js_c) SELECT * FROM js_a JOIN c ON js_a.id = c.k LIMIT $1",
    ] {
        assert!(sql_text_joins_tables(sql), "{sql}");
    }
    for sql in [
        "SELECT * FROM js_a WHERE id = $1 LIMIT $2",
        "SELECT * FROM js_a WHERE a = 'x JOIN y, z' LIMIT $1",
        "SELECT * FROM js_a -- JOIN js_b\nLIMIT $1",
    ] {
        assert!(!sql_text_joins_tables(sql), "{sql}");
    }

    // A placeholder after a complete statement parses with neither substitution. Describe('S')
    // still records the `t.*` columns over a JOIN for the portal's name check, and records
    // nothing for the same statement over one table.
    let dir = std::env::temp_dir().join(crate::SpanId::new_random().to_hex());
    let db = TrajectDb::open(crate::DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE js_a (id Int64, a String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE js_b (id Int64, b Float64, a_id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    let joined = "SELECT x.*, y.* FROM js_a AS x JOIN js_b AS y ON x.id = y.a_id LIMIT 10 $1";
    let single = "SELECT x.* FROM js_a AS x LIMIT 10 $1";
    for sql in [joined, single] {
        assert!(parse_select_with_null_params(sql).is_none(), "{sql}");
    }
    let mut shape = None;
    let (names, _) = describe_prepared_statement(&db, joined, None, Some(&mut shape)).unwrap();
    assert!(!names.is_empty(), "{joined}");
    let shape = shape.unwrap_or_else(|| panic!("{joined}"));
    assert_eq!(shape.names, names, "{joined}");
    assert!(shape.from_star.iter().all(|star| *star), "{joined}");
    let mut shape = None;
    describe_prepared_statement(&db, single, None, Some(&mut shape)).unwrap();
    assert!(shape.is_none(), "{single}");
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(test)]
#[test]
fn qualified_stars_keep_the_from_table_and_type_joins_by_name() {
    // A `t.*` before `,` or `FROM` merges into one `t.*` token, so the `FROM` table after a
    // trailing `t.*` is still read.
    for (sql, tables) in [
        ("SELECT x.* FROM js_a AS x", vec!["js_a"]),
        ("SELECT \"x\".* FROM js_a AS x", vec!["js_a"]),
        ("SELECT x.*, y.* FROM js_a AS x JOIN js_b AS y ON x.id = y.a_id", vec!["js_a", "js_b"]),
        (
            "SELECT x.*, y.*, z.* FROM js_a AS x JOIN js_b AS y ON x.id = y.a_id \
             JOIN js_c AS z ON x.id = z.k",
            vec!["js_a", "js_b", "js_c"],
        ),
        ("SELECT count(*), id * 2 FROM js_a", vec!["js_a"]),
    ] {
        assert_eq!(extract_from_join_tables(sql), tables, "{sql}");
    }
    // The catalog handler takes the first `FROM` table as its primary table, so a trailing
    // `c.*` must keep `pg_class` first rather than leave only the `JOIN` table.
    let sql = "SELECT c.* FROM pg_class c JOIN pg_namespace n ON c.relnamespace = n.oid";
    assert_eq!(extract_from_join_tables(sql), ["pg_class", "pg_namespace"], "{sql}");

    // Without the JOIN expansion, `l.*, r.*` lists js_a twice: the executed width with other
    // columns. The executed columns are then typed from their values, not by position.
    let dir = std::env::temp_dir().join(crate::SpanId::new_random().to_hex());
    let db = TrajectDb::open(crate::DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE js_a (id Int64, a String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE js_b (id Int64, b Float64, a_id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    let sql = "SELECT l.*, r.* FROM js_a AS l JOIN js_b AS r ON l.id = r.a_id";
    let (listed, _) = describe_prepared_statement(&db, sql, None, None).unwrap();
    assert_eq!(listed, ["id", "a", "id", "a"], "{sql}");
    let cols: Vec<String> = ["id", "a", "b", "a_id"].iter().map(|c| c.to_string()).collect();
    let rows = [vec![
        JsonValue::Int(1),
        JsonValue::String("x".into()),
        JsonValue::Float(0.5),
        JsonValue::Int(1),
    ]];
    let typed: Vec<u32> = infer_result_column_types_with_schema(&db, sql, None, &cols, &rows)
        .iter()
        .map(|ty| ty.oid)
        .collect();
    assert_eq!(typed, [OID_INT8, OID_TEXT, OID_FLOAT8, OID_INT8], "{sql}");
    // A one-table `t.*` lists that table, so its columns keep their declared types.
    let sql = "SELECT x.* FROM js_b AS x";
    let (listed, types) = describe_prepared_statement(&db, sql, None, None).unwrap();
    assert_eq!(listed, ["id", "b", "a_id"], "{sql}");
    assert_eq!(
        types.iter().map(|ty| ty.oid).collect::<Vec<_>>(),
        [OID_INT8, OID_FLOAT8, OID_INT8],
        "{sql}"
    );
    // Parameter inference reads the same `FROM` table, so a bind compared with a column of
    // that table after a trailing `t.*` takes the column's declared type.
    let sql = "SELECT x.* FROM js_b AS x WHERE x.id = $1";
    let mut oids = [0u32];
    infer_pg_param_oids_from_sql(&db, sql, None, &mut oids);
    assert_eq!(oids, [OID_INT8], "{sql}");
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// Wire Framing Helpers
// ============================================================================

fn write_msg(stream: &mut MaybeTlsStream, tag: u8, payload: &[u8]) -> std::io::Result<()> {
    let total_len = (payload.len() + 4) as u32;
    stream.write_all(&[tag])?;
    stream.write_all(&total_len.to_be_bytes())?;
    if !payload.is_empty() {
        stream.write_all(payload)?;
    }
    Ok(())
}

fn send_param(stream: &mut MaybeTlsStream, k: &str, v: &str) -> std::io::Result<()> {
    let mut b = Vec::with_capacity(k.len() + v.len() + 2);
    b.extend_from_slice(k.as_bytes());
    b.push(0);
    b.extend_from_slice(v.as_bytes());
    b.push(0);
    write_msg(stream, b'S', &b)
}

fn col_format_at(formats: &[i16], col_idx: usize) -> i16 {
    if formats.is_empty() {
        0
    } else if formats.len() == 1 {
        formats[0]
    } else {
        formats.get(col_idx).copied().unwrap_or(0)
    }
}

fn oid_type_size(oid: u32) -> i16 {
    match oid {
        OID_BOOL | OID_CHAR => 1,
        OID_INT2 => 2,
        OID_INT4 | OID_FLOAT4 | OID_OID | OID_DATE | OID_REGCLASS | OID_REGPROC => 4,
        OID_INT8 | OID_FLOAT8 | OID_TIME | OID_TIMESTAMP | OID_TIMESTAMPTZ => 8,
        OID_UUID | OID_INTERVAL => 16,
        OID_NAME => 64,
        _ => -1,
    }
}

fn send_row_description(
    stream: &mut MaybeTlsStream,
    cols: &[String],
    col_types: &[PgResultType],
    result_formats: &[i16],
) -> std::io::Result<()> {
    if cols.len() > u16::MAX as usize {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "pgwire column count exceeds 65535 protocol limit",
        ));
    }
    let mut b = Vec::new();
    b.extend_from_slice(&(cols.len() as u16).to_be_bytes());
    for (ci, c) in cols.iter().enumerate() {
        let ty = col_types.get(ci).copied().unwrap_or_else(|| OID_TEXT.into());
        let oid = ty.oid;
        let fmt = col_format_at(result_formats, ci);
        b.extend_from_slice(c.as_bytes());
        b.push(0);
        b.extend_from_slice(&0u32.to_be_bytes()); // table OID
        b.extend_from_slice(&((ci + 1) as u16).to_be_bytes()); // attr num
        b.extend_from_slice(&oid.to_be_bytes()); // typed PostgreSQL OID
        b.extend_from_slice(&oid_type_size(oid).to_be_bytes()); // type size
        b.extend_from_slice(&(-1i32).to_be_bytes()); // type modifier
        b.extend_from_slice(&(fmt as u16).to_be_bytes()); // text (0) or binary (1)
    }
    write_msg(stream, b'T', &b)
}

/// PostgreSQL NUMERIC uses base-10,000 digits and a separate display scale.
/// Keep string inputs decimal throughout. Rust's float Display supplies the
/// shortest decimal representation that round-trips to the stored float.
fn pg_numeric_binary(value: &JsonValue, scale: Option<u8>) -> Option<Vec<u8>> {
    use std::borrow::Cow;
    let text: Cow<'_, str> = match value {
        JsonValue::String(s) => Cow::Borrowed(s.trim()),
        JsonValue::Int(i) => Cow::Owned(i.to_string()),
        JsonValue::Float(f) => Cow::Owned(f.to_string()),
        _ => return None,
    };
    let negative = text.starts_with('-');
    let unsigned = text.strip_prefix(['-', '+']).unwrap_or(&text);
    if unsigned.eq_ignore_ascii_case("nan") || unsigned.eq_ignore_ascii_case("inf")
        || unsigned.eq_ignore_ascii_case("infinity")
    {
        let sign = if unsigned.eq_ignore_ascii_case("nan") {
            0xc0
        } else if negative {
            0xf0
        } else {
            0xd0
        };
        return Some(vec![0, 0, 0, 0, sign, 0, 0, 0]);
    }
    let (mantissa, exponent) = match unsigned.split_once(['e', 'E']) {
        Some((s, e)) => (s, e.parse::<i32>().ok()?),
        None => (unsigned, 0),
    };
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if whole.is_empty() && fraction.is_empty()
        || !whole.bytes().chain(fraction.bytes()).all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let decimals = i32::try_from(fraction.len()).ok()?.checked_sub(exponent)?.max(0);
    let dscale = u16::try_from(decimals).ok()?.max(u16::from(scale.unwrap_or(0)));
    if dscale > 0x3fff {
        return None;
    }
    let raw = [whole, fraction].concat();
    let significant = raw.trim_start_matches('0');
    let digits = significant.trim_end_matches('0');
    let (weight, padding, sign) = if digits.is_empty() {
        (0i16, 0usize, 0u16)
    } else {
        // Decimal point relative to the first nonzero digit. Euclidean
        // division places fractions smaller than 0.0001 in negative groups.
        let point = i64::try_from(whole.len()).ok()? + i64::from(exponent)
            - i64::try_from(raw.len() - significant.len()).ok()?;
        let weight = i16::try_from((point - 1).div_euclid(4)).ok()?;
        (weight, (-point).rem_euclid(4) as usize, if negative { 0x4000 } else { 0 })
    };
    let groups = (digits.len() + padding).div_ceil(4);
    let count = i16::try_from(groups).ok()?;
    let mut out = Vec::with_capacity(8 + 2 * groups);
    out.extend_from_slice(&count.to_be_bytes());
    out.extend_from_slice(&weight.to_be_bytes());
    out.extend_from_slice(&sign.to_be_bytes());
    out.extend_from_slice(&dscale.to_be_bytes());
    let mut bytes = std::iter::repeat_n(b'0', padding).chain(digits.bytes());
    for _ in 0..groups {
        let mut digit = 0u16;
        for _ in 0..4 {
            digit = digit * 10 + u16::from(bytes.next().unwrap_or(b'0') - b'0');
        }
        out.extend_from_slice(&digit.to_be_bytes());
    }
    Some(out)
}

fn encode_pg_numeric_cell(
    out: &mut Vec<u8>,
    val: &JsonValue,
    scale: Option<u8>,
) -> std::io::Result<()> {
    let bytes = pg_numeric_binary(val, scale).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid PostgreSQL numeric result")
    })?;
    out.extend_from_slice(&(bytes.len() as i32).to_be_bytes());
    out.extend_from_slice(&bytes);
    Ok(())
}

fn analyze_pg_array_shape(
    values: &[JsonValue],
    allow_nested: bool,
    depth: usize,
) -> std::result::Result<(Vec<usize>, Vec<&JsonValue>), &'static str> {
    if depth > 6 {
        return Err("multidimensional array exceeds PostgreSQL maximum of 6 dimensions");
    }
    if values.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let has_nested = allow_nested && values.iter().any(|v| matches!(v, JsonValue::Array(_)));
    if !has_nested {
        return Ok((vec![values.len()], values.iter().collect()));
    }
    let mut expected_sub_dims: Option<Vec<usize>> = None;
    let mut leaves = Vec::new();
    for item in values {
        let JsonValue::Array(sub) = item else {
            return Err("cannot encode mixed-depth array in PostgreSQL binary format");
        };
        let (sub_dims, sub_leaves) = analyze_pg_array_shape(sub, allow_nested, depth + 1)?;
        let effective_sub_dims = if sub_dims.is_empty() {
            vec![0]
        } else {
            sub_dims
        };
        if let Some(ref exp) = expected_sub_dims {
            if *exp != effective_sub_dims {
                return Err(
                    "cannot encode jagged multidimensional array in PostgreSQL binary format",
                );
            }
        } else {
            expected_sub_dims = Some(effective_sub_dims);
        }
        leaves.extend(sub_leaves);
    }
    let mut dims = Vec::with_capacity(1 + expected_sub_dims.as_ref().map_or(0, Vec::len));
    dims.push(values.len());
    if let Some(sub_dims) = expected_sub_dims {
        dims.extend(sub_dims);
    }
    if depth == 1 && dims.contains(&0) {
        return Err("cannot encode empty inner array in PostgreSQL binary format");
    }
    Ok((dims, leaves))
}

fn encode_pg_binary_cell(out: &mut Vec<u8>, oid: u32, val: &JsonValue) -> std::io::Result<()> {
    match oid {
        o if is_pg_array_oid(o) => {
            let values = val.as_array().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "expected an array")
            })?;
            let elem_oid = pg_array_elem_oid(o);
            let allow_nested = elem_oid != OID_JSONB;
            let (dims, leaves) = analyze_pg_array_shape(values, allow_nested, 1)
                .map_err(|msg| std::io::Error::new(std::io::ErrorKind::InvalidData, msg))?;
            let start = out.len();
            out.extend_from_slice(&0i32.to_be_bytes());
            if leaves.is_empty() {
                out.extend_from_slice(&0i32.to_be_bytes());
                out.extend_from_slice(&0i32.to_be_bytes());
                out.extend_from_slice(&elem_oid.to_be_bytes());
            } else {
                let has_null = leaves.iter().any(|v| matches!(v, JsonValue::Null));
                out.extend_from_slice(&(dims.len() as i32).to_be_bytes());
                out.extend_from_slice(&i32::from(has_null).to_be_bytes());
                out.extend_from_slice(&elem_oid.to_be_bytes());
                for dim in &dims {
                    let dim_i32 = i32::try_from(*dim).map_err(|_| {
                        std::io::Error::new(std::io::ErrorKind::InvalidData, "array dim too large")
                    })?;
                    out.extend_from_slice(&dim_i32.to_be_bytes());
                    out.extend_from_slice(&1i32.to_be_bytes());
                }
                for item in leaves {
                    if matches!(item, JsonValue::Null) {
                        out.extend_from_slice(&(-1i32).to_be_bytes());
                    } else {
                        encode_pg_binary_cell(out, elem_oid, item)?;
                    }
                }
            }
            let len = i32::try_from(out.len() - start - 4).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "array too large")
            })?;
            out[start..start + 4].copy_from_slice(&len.to_be_bytes());
            return Ok(());
        }
        OID_BOOL => {
            let bl = match val {
                JsonValue::Bool(b) => Some(*b),
                JsonValue::Int(i) => Some(*i != 0),
                JsonValue::String(s) => match s.trim().to_ascii_lowercase().as_str() {
                    "t" | "true" | "1" | "on" => Some(true),
                    "f" | "false" | "0" | "off" => Some(false),
                    _ => None,
                },
                _ => None,
            };
            if let Some(b) = bl {
                out.extend_from_slice(&1i32.to_be_bytes());
                out.push(u8::from(b));
                return Ok(());
            }
        }
        OID_INT2 => {
            let iv = match val {
                JsonValue::Int(i) => i16::try_from(*i).ok(),
                JsonValue::String(s) => s.trim().parse::<i16>().ok(),
                _ => None,
            };
            if let Some(v) = iv {
                out.extend_from_slice(&2i32.to_be_bytes());
                out.extend_from_slice(&v.to_be_bytes());
                return Ok(());
            }
        }
        OID_INT4 => {
            let iv = match val {
                JsonValue::Int(i) => i32::try_from(*i).ok(),
                JsonValue::String(s) => s.trim().parse::<i32>().ok(),
                _ => None,
            };
            if let Some(v) = iv {
                out.extend_from_slice(&4i32.to_be_bytes());
                out.extend_from_slice(&v.to_be_bytes());
                return Ok(());
            }
        }
        OID_OID | OID_REGCLASS | OID_REGPROC => {
            let uv = match val {
                JsonValue::Int(i) if *i >= 0 => u32::try_from(*i).ok(),
                JsonValue::String(s) => s.trim().parse::<u32>().ok(),
                _ => None,
            };
            if let Some(v) = uv {
                out.extend_from_slice(&4i32.to_be_bytes());
                out.extend_from_slice(&v.to_be_bytes());
                return Ok(());
            }
        }
        OID_INT8 => {
            let iv = match val {
                JsonValue::Int(i) => Some(*i),
                JsonValue::Float(f)
                    if f.is_finite()
                        && f.fract() == 0.0
                        && *f >= i64::MIN as f64
                        && *f < 9223372036854775808.0 =>
                {
                    Some(*f as i64)
                }
                JsonValue::String(s) => s.trim().parse::<i64>().ok(),
                _ => None,
            };
            if let Some(v) = iv {
                out.extend_from_slice(&8i32.to_be_bytes());
                out.extend_from_slice(&v.to_be_bytes());
                return Ok(());
            }
        }
        OID_FLOAT4 => {
            let fv = match val {
                JsonValue::Float(f) => Some(*f as f32),
                JsonValue::Int(i) => Some(*i as f32),
                JsonValue::String(s) => s.trim().parse::<f32>().ok(),
                _ => None,
            };
            if let Some(v) = fv {
                out.extend_from_slice(&4i32.to_be_bytes());
                out.extend_from_slice(&v.to_be_bytes());
                return Ok(());
            }
        }
        OID_FLOAT8 => {
            let fv = match val {
                JsonValue::Float(f) => Some(*f),
                JsonValue::Int(i) => Some(*i as f64),
                JsonValue::String(s) => s.trim().parse::<f64>().ok(),
                _ => None,
            };
            if let Some(v) = fv {
                out.extend_from_slice(&8i32.to_be_bytes());
                out.extend_from_slice(&v.to_be_bytes());
                return Ok(());
            }
        }
        OID_UUID => {
            if let Some(bytes) = val.as_str().and_then(parse_pg_uuid_bytes) {
                out.extend_from_slice(&16i32.to_be_bytes());
                out.extend_from_slice(&bytes);
                return Ok(());
            }
        }
        OID_DATE => {
            if let Some(days) = parse_pg_date_to_pg_days(val) {
                out.extend_from_slice(&4i32.to_be_bytes());
                out.extend_from_slice(&days.to_be_bytes());
                return Ok(());
            }
        }
        OID_TIMESTAMP | OID_TIMESTAMPTZ => {
            if let Some(micros) = parse_pg_timestamp_to_pg_micros(val) {
                out.extend_from_slice(&8i32.to_be_bytes());
                out.extend_from_slice(&micros.to_be_bytes());
                return Ok(());
            }
        }
        OID_NUMERIC => return encode_pg_numeric_cell(out, val, None),
        OID_CHAR => {
            if let JsonValue::String(s) = val && s.len() == 1 {
                out.extend_from_slice(&1i32.to_be_bytes());
                out.extend_from_slice(s.as_bytes());
                return Ok(());
            }
        }
        OID_JSONB | OID_JSON => {
            let s = match val {
                JsonValue::String(raw) => {
                    // If already a JSON string object/array/literal, preserve valid JSON; else JSON-quote
                    let t = raw.trim();
                    if crate::codec::json::parse(t).is_ok() {
                        t.to_string()
                    } else {
                        val.to_canonical_string()
                    }
                }
                other => sanitize_public_json(other).to_canonical_string(),
            };
            let versioned = oid == OID_JSONB;
            out.extend_from_slice(&((s.len() + usize::from(versioned)) as i32).to_be_bytes());
            if versioned {
                out.push(1); // PostgreSQL jsonb binary format version 1
            }
            out.extend_from_slice(s.as_bytes());
            return Ok(());
        }
        OID_TEXT | OID_VARCHAR | OID_NAME | OID_BPCHAR => {
            let text = format_text_cell(val);
            out.extend_from_slice(&(text.len() as i32).to_be_bytes());
            out.extend_from_slice(text.as_bytes());
            return Ok(());
        }
        _ => return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!("no binary output function available for PostgreSQL OID {oid}"),
        )),
    }
    // Never substitute a text payload for a binary type the client already selected.
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("cannot encode binary result as PostgreSQL OID {oid}"),
    ))
}

fn send_data_row(
    stream: &mut MaybeTlsStream,
    row: &[JsonValue],
    col_types: &[PgResultType],
    result_formats: &[i16],
) -> std::io::Result<()> {
    if row.len() > u16::MAX as usize {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "pgwire row width exceeds 65535 protocol limit",
        ));
    }
    let mut b = Vec::new();
    b.extend_from_slice(&(row.len() as u16).to_be_bytes());
    for (ci, v) in row.iter().enumerate() {
        let ty = col_types.get(ci).copied().unwrap_or_else(|| OID_TEXT.into());
        let oid = ty.oid;
        let fmt = col_format_at(result_formats, ci);
        match v {
            JsonValue::Null => b.extend_from_slice(&(-1i32).to_be_bytes()),
            other if fmt == 1 && oid == OID_NUMERIC && ty.scale.is_some() => {
                encode_pg_numeric_cell(&mut b, other, ty.scale)?;
            }
            other if fmt == 1 && matches!(oid, OID_TIMESTAMP | OID_TIMESTAMPTZ) => {
                if let Some(micros) = parse_pg_timestamp_to_pg_micros_with_prec(other, ty.scale) {
                    b.extend_from_slice(&8i32.to_be_bytes());
                    b.extend_from_slice(&micros.to_be_bytes());
                } else {
                    encode_pg_binary_cell(&mut b, oid, other)?;
                }
            }
            other if fmt == 1 => encode_pg_binary_cell(&mut b, oid, other)?,
            JsonValue::Array(values) if is_pg_array_oid(oid) => {
                let text = format_pg_text_array(values, pg_array_elem_oid(oid));
                b.extend_from_slice(&(text.len() as i32).to_be_bytes());
                b.extend_from_slice(text.as_bytes());
            }
            JsonValue::Int(_) if matches!(oid, OID_TIMESTAMP | OID_TIMESTAMPTZ) => {
                let s = parse_pg_timestamp_to_pg_micros_with_prec(v, ty.scale)
                    .map(|m| format_pg_timestamp_wire_text(m, oid == OID_TIMESTAMPTZ))
                    .unwrap_or_else(|| format_text_cell(v));
                b.extend_from_slice(&(s.len() as i32).to_be_bytes());
                b.extend_from_slice(s.as_bytes());
            }
            JsonValue::Float(f)
                if oid == OID_INT8
                    && f.is_finite()
                    && f.fract() == 0.0
                    && *f >= i64::MIN as f64
                    && *f < 9223372036854775808.0 =>
            {
                let s = (*f as i64).to_string();
                b.extend_from_slice(&(s.len() as i32).to_be_bytes());
                b.extend_from_slice(s.as_bytes());
            }
            other => {
                let s = format_pg_text_cell(other, oid);
                b.extend_from_slice(&(s.len() as i32).to_be_bytes());
                b.extend_from_slice(s.as_bytes());
            }
        }
    }
    write_msg(stream, b'D', &b)
}

fn sanitize_public_json(v: &JsonValue) -> std::borrow::Cow<'_, JsonValue> {
    if let JsonValue::Object(map) = v
        && map
            .keys()
            .any(|k| crate::model::ids::is_internal_raw_id_attr(k))
    {
        let cleaned: std::collections::BTreeMap<String, JsonValue> = map
            .iter()
            .filter(|(k, _)| !crate::model::ids::is_internal_raw_id_attr(k))
            .map(|(k, val)| (k.clone(), val.clone()))
            .collect();
        return std::borrow::Cow::Owned(JsonValue::Object(cleaned));
    }
    std::borrow::Cow::Borrowed(v)
}

fn format_pg_text_cell(v: &JsonValue, oid: u32) -> String {
    match oid {
        OID_DATE => parse_pg_date_to_pg_days(v)
            .map(format_pg_date_days)
            .unwrap_or_else(|| format_text_cell(v)),
        OID_TIMESTAMP => parse_pg_timestamp_to_pg_micros(v)
            .map(|m| format_pg_timestamp_wire_text(m, false))
            .unwrap_or_else(|| format_text_cell(v)),
        OID_TIMESTAMPTZ => parse_pg_timestamp_to_pg_micros(v)
            .map(|m| format_pg_timestamp_wire_text(m, true))
            .unwrap_or_else(|| format_text_cell(v)),
        OID_FLOAT4 => match v {
            JsonValue::Float(f) => {
                if f.is_nan() {
                    "NaN".into()
                } else if *f == f64::INFINITY {
                    "Infinity".into()
                } else if *f == f64::NEG_INFINITY {
                    "-Infinity".into()
                } else {
                    (*f as f32).to_string()
                }
            }
            _ => format_text_cell(v),
        },
        OID_FLOAT8 => match v {
            JsonValue::Float(f) => {
                if f.is_nan() {
                    "NaN".into()
                } else if *f == f64::INFINITY {
                    "Infinity".into()
                } else if *f == f64::NEG_INFINITY {
                    "-Infinity".into()
                } else {
                    format!("{f}")
                }
            }
            _ => format_text_cell(v),
        },
        _ => format_text_cell(v),
    }
}

fn pg_text_array_elem_needs_quotes(s: &str) -> bool {
    s.is_empty()
        || s.eq_ignore_ascii_case("NULL")
        || s.bytes().any(|b| {
            b.is_ascii_whitespace() || matches!(b, b',' | b'{' | b'}' | b'"' | b'\\')
        })
}

fn format_pg_text_array_elem(v: &JsonValue, elem_oid: u32) -> String {
    match v {
        JsonValue::Null => "NULL".to_string(),
        JsonValue::Array(sub) if elem_oid != OID_JSONB => format_pg_text_array(sub, elem_oid),
        value => {
            let formatted = format_pg_text_cell(value, elem_oid);
            let needs_quotes = match elem_oid {
                OID_TEXT | OID_VARCHAR | OID_BPCHAR | OID_NAME | OID_CHAR | OID_JSONB
                | OID_JSON => true,
                _ => pg_text_array_elem_needs_quotes(&formatted),
            };
            if needs_quotes {
                format!(
                    "\"{}\"",
                    formatted.replace('\\', "\\\\").replace('"', "\\\"")
                )
            } else {
                formatted
            }
        }
    }
}

fn format_pg_text_array(values: &[JsonValue], elem_oid: u32) -> String {
    let items: Vec<String> = values
        .iter()
        .map(|v| format_pg_text_array_elem(v, elem_oid))
        .collect();
    format!("{{{}}}", items.join(","))
}

fn format_text_cell(v: &JsonValue) -> String {
    match v {
        JsonValue::String(st) => st.clone(),
        JsonValue::Bool(bl) => {
            if *bl {
                "t".into()
            } else {
                "f".into()
            }
        }
        JsonValue::Int(i) => i.to_string(),
        JsonValue::Float(f) => format!("{f}"),
        o => sanitize_public_json(o).to_canonical_string(),
    }
}

fn send_command_complete(stream: &mut MaybeTlsStream, tag: &str) -> std::io::Result<()> {
    let mut b = Vec::with_capacity(tag.len() + 1);
    b.extend_from_slice(tag.as_bytes());
    b.push(0);
    write_msg(stream, b'C', &b)
}

fn send_error(stream: &mut MaybeTlsStream, sqlstate: &str, msg: &str) -> std::io::Result<()> {
    let mut b = Vec::new();
    b.push(b'S');
    b.extend_from_slice(b"ERROR\0");
    b.push(b'C');
    b.extend_from_slice(sqlstate.as_bytes());
    b.push(0);
    b.push(b'M');
    b.extend_from_slice(msg.as_bytes());
    b.push(0);
    b.push(0);
    write_msg(stream, b'E', &b)
}

fn split_sql_statements(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut block_depth = 0usize;
    let mut line_comment = false;
    let mut quote: Option<u8> = None;
    let mut dollar_tag: Option<Vec<u8>> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if line_comment {
            let ch = raw[i..].chars().next().unwrap();
            cur.push(ch);
            i += ch.len_utf8();
            if ch == '\n' {
                line_comment = false;
            }
            continue;
        }
        if block_depth > 0 {
            if bytes.get(i..i + 2) == Some(b"/*") {
                block_depth += 1;
                cur.push_str("/*");
                i += 2;
            } else if bytes.get(i..i + 2) == Some(b"*/") {
                block_depth -= 1;
                cur.push_str("*/");
                i += 2;
            } else {
                let ch = raw[i..].chars().next().unwrap();
                cur.push(ch);
                i += ch.len_utf8();
            }
            continue;
        }
        if let Some(tag) = &dollar_tag {
            if bytes.get(i..i + tag.len()) == Some(tag.as_slice()) {
                cur.push_str(std::str::from_utf8(tag).unwrap_or(""));
                i += tag.len();
                dollar_tag = None;
            } else {
                let ch = raw[i..].chars().next().unwrap();
                cur.push(ch);
                i += ch.len_utf8();
            }
            continue;
        }
        if let Some(q) = quote {
            let ch = raw[i..].chars().next().unwrap();
            cur.push(ch);
            i += ch.len_utf8();
            if ch == q as char {
                if bytes.get(i) == Some(&q) {
                    cur.push(q as char);
                    i += 1;
                } else {
                    quote = None;
                }
            }
            continue;
        }
        // PostgreSQL E'...' strings treat backslash as an escape, so a quote
        // after a backslash cannot terminate the token or expose a semicolon.
        if matches!(b, b'E' | b'e')
            && bytes.get(i + 1) == Some(&b'\'')
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let ch = raw[i..].chars().next().unwrap();
            cur.push(ch);
            i += ch.len_utf8();
            let q = raw[i..].chars().next().unwrap();
            cur.push(q);
            i += q.len_utf8();
            while i < bytes.len() {
                let ch = raw[i..].chars().next().unwrap();
                cur.push(ch);
                i += ch.len_utf8();
                if ch == '\\' {
                    if i < bytes.len() {
                        let escaped = raw[i..].chars().next().unwrap();
                        cur.push(escaped);
                        i += escaped.len_utf8();
                    }
                } else if ch == '\'' {
                    if bytes.get(i) == Some(&b'\'') {
                        cur.push('\'');
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            continue;
        }
        if bytes.get(i..i + 2) == Some(b"--") {
            line_comment = true;
            cur.push_str("--");
            i += 2;
        } else if bytes.get(i..i + 2) == Some(b"/*") {
            block_depth = 1;
            cur.push_str("/*");
            i += 2;
        } else if b == b'\'' || b == b'"' || b == b'`' {
            quote = Some(b);
            cur.push(b as char);
            i += 1;
        } else if let Some(tag) = match_dollar_quote_tag(bytes, i) {
            cur.push_str(std::str::from_utf8(tag).unwrap_or(""));
            i += tag.len();
            dollar_tag = Some(tag.to_vec());
        } else if b == b';' {
            if !cur.trim().is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            i += 1;
        } else {
            let ch = raw[i..].chars().next().unwrap();
            cur.push(ch);
            i += ch.len_utf8();
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}

/// Return false for malformed comments, quoted literals, or dollar-quoted
/// strings. This is a lexical guard used before coordinator SET handling.
fn pg_sql_lexically_complete(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    let mut block_depth = 0usize;
    let mut line_comment = false;
    let mut quote: Option<u8> = None;
    let mut dollar_tag: Option<Vec<u8>> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if line_comment {
            i += 1;
            if b == b'\n' {
                line_comment = false;
            }
            continue;
        }
        if block_depth > 0 {
            if bytes.get(i..i + 2) == Some(b"/*") {
                block_depth += 1;
                i += 2;
            } else if bytes.get(i..i + 2) == Some(b"*/") {
                block_depth -= 1;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(tag) = &dollar_tag {
            if bytes.get(i..i + tag.len()) == Some(tag.as_slice()) {
                i += tag.len();
                dollar_tag = None;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(q) = quote {
            if b == q {
                if bytes.get(i + 1) == Some(&q) {
                    i += 2;
                } else {
                    quote = None;
                    i += 1;
                }
            } else {
                i += 1;
            }
            continue;
        }
        if matches!(b, b'E' | b'e')
            && bytes.get(i + 1) == Some(&b'\'')
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            i += 2;
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 1;
                    if i < bytes.len() {
                        i += sql[i..].chars().next().unwrap().len_utf8();
                    }
                } else if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                    } else {
                        i += 1;
                        closed = true;
                        break;
                    }
                } else {
                    i += sql[i..].chars().next().unwrap().len_utf8();
                }
            }
            if !closed {
                return false;
            }
            continue;
        }
        if bytes.get(i..i + 2) == Some(b"--") {
            line_comment = true;
            i += 2;
        } else if bytes.get(i..i + 2) == Some(b"/*") {
            block_depth = 1;
            i += 2;
        } else if b == b'\'' || b == b'"' || b == b'`' {
            quote = Some(b);
            i += 1;
        } else if let Some(tag) = match_dollar_quote_tag(bytes, i) {
            dollar_tag = Some(tag.to_vec());
            i += tag.len();
        } else {
            i += 1;
        }
    }
    block_depth == 0 && quote.is_none() && dollar_tag.is_none()
}

#[cfg(test)]
mod p1_pgwire_hardening_tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn p1_2_pgwire_incremental_read_handles_spoofed_16mib_eof_without_oom() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = std::thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            let _ = c.write_all(b"SELECT 1");
            let _ = c.shutdown(std::net::Shutdown::Write);
        });
        let (srv, _) = listener.accept().unwrap();
        let mut transport = MaybeTlsStream::Plain(srv);
        let shutdown = AtomicBool::new(false);
        let err = read_exact_incremental_deadline(
            &mut transport,
            16 * 1024 * 1024 - 4,
            Instant::now() + Duration::from_secs(5),
            &shutdown,
        )
        .unwrap_err();
        client.join().unwrap();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn tra229_typed_sqlstates_and_shard_error_envelopes() {
        for (error, state) in [
            (DbError::QueryParse("cancelled".into()), "42601"),
            (DbError::NotFound("database 'deadline' not found".into()), "3D000"),
            (DbError::NotFound("table 'database' not found".into()), "42P01"),
            (DbError::InvalidArgument("unknown table or materialized view 't'".into()), "42P01"),
            (DbError::PermissionDenied("cancelled_orders".into()), "42501"),
            (DbError::PermissionDenied(crate::storage::wal::VAULT_ONLY_WAL_REFUSAL.into()), "55000"),
            (DbError::InvalidArgument(format!(r#"shard query HTTP 403: {{"error":"Permission denied: {}"}}"#, crate::storage::wal::VAULT_ONLY_WAL_REFUSAL)), "55000"),
            (DbError::InvalidArgument("permission denied: role 'deadline' lacks write privileges".into()), "42501"),
            (DbError::InvalidArgument("unknown column 'permission denied: role'".into()), "42000"),
            (DbError::Timeout("elapsed".into()), "57014"),
            (DbError::ResourceExhausted("budget".into()), "53200"),
            (DbError::QueryExec("bad field 'cancelled deadline'".into()), "42000"),
            (DbError::InvalidArgument(r#"shard query HTTP 400: {"error":"Query parse error: bad token"}"#.into()), "42601"),
            (DbError::InvalidArgument(r#"shard query HTTP 400: {"error":"Not found: table 'cancelled_orders'"}"#.into()), "42P01"),
            (DbError::InvalidArgument("unknown table or materialized view 'x SQLSTATE 22P02'".into()), "42P01"),
            (DbError::InvalidArgument("cannot parse number in comparison (SQLSTATE 22P02)".into()), "22P02"),
            (DbError::InvalidArgument("Invalid argument: cannot parse number in comparison (SQLSTATE 22P02)".into()), "22P02"),
            (DbError::InvalidArgument(r#"shard query HTTP 400: {"error":"Invalid argument: cannot parse number in comparison (SQLSTATE 22P02)"}"#.into()), "22P02"),
        ] {
            assert_eq!(pg_sqlstate(&error, false), state, "{error}");
        }
        assert_eq!(pg_sqlstate(&DbError::QueryExec("interrupted".into()), true), "57014");
    }

    /// A write that failed after it may have been applied gets 40003, as in CockroachDB; any
    /// other node fault gets 57P03 so clients retry instead of treating it as a syntax error.
    #[test]
    fn unavailable_errors_get_retryable_sqlstates() {
        let ambiguous = DbError::unavailable("wal_sync_failed", 10_000, true, "WAL fsync failed");
        assert_eq!(pg_sqlstate(&ambiguous, false), "40003");
        let latched = DbError::unavailable("wal_sync_failed", 10_000, false, "node latched");
        assert_eq!(pg_sqlstate(&latched, false), "57P03");
    }

    #[test]
    fn aggregate_merge_internal_error_maps_to_xx000() {
        let local = DbError::QueryExec(
            "internal error XX000: aggregate accumulator kind mismatch in merge (left=Min, right=MinInt)"
                .into(),
        );
        assert_eq!(pg_sqlstate(&local, false), "XX000");
        // The same error relayed from a shard keeps its code on the coordinator.
        let relayed = DbError::InvalidArgument(
            r#"shard query HTTP 400: {"error":"Query execution error: internal error XX000: aggregate accumulator kind mismatch in merge (left=Min, right=MinInt)"}"#
                .into(),
        );
        assert_eq!(pg_sqlstate(&relayed, false), "XX000");
        // A user identifier that merely contains the text keeps the generic code.
        let other = DbError::QueryExec("unknown column 'internal error XX000: x'".into());
        assert_eq!(pg_sqlstate(&other, false), "42000");
    }

    /// A read that did not complete is io_error (58030) and stored data that failed an
    /// integrity check is data_corrupted (XX001), locally and when a shard relays the error, so
    /// a query that stops on unreadable input (for example a shard read that did not complete)
    /// is not reported as a statement error (42000). A SIMILAR_TO candidate whose stored text
    /// cannot be read reports `Unavailable` (57P03), and one whose stored text does not decode
    /// reports `Corruption` (XX001). `Unavailable` (57P03, or 40003 when the write may have been
    /// applied) and `StorageFull` (53100) keep their codes when a shard or a coordinator's
    /// Multi-Raft write failure relays them.
    #[test]
    fn io_and_corruption_errors_map_to_system_sqlstates() {
        let gone = DbError::unavailable("sketch_input_unavailable", 1_000, false, "x")
            .to_json()
            .to_canonical_string();
        let maybe = DbError::unavailable("wal_sync_failed", 10_000, true, "fsync failed")
            .to_json()
            .to_canonical_string();
        let gate = r#"{"ambiguous":false,"error":"Multi-Raft quorum write failed for shard 2: Unavailable: shard 2 mixed-version gate: x","reason":"mixed_version_gate","retry_after_ms":5000,"retryable":true}"#;
        let unknown = r#"{"ambiguous":true,"error":"Multi-Raft quorum write failed for shard 2: Unavailable: WAL fsync failed","reason":"wal_sync_failed","retry_after_ms":10000,"retryable":true}"#;
        for (error, state) in [
            // Relayed `Unavailable` and `StorageFull` bodies.
            (DbError::InvalidArgument(format!("shard query HTTP 503: {gone}")), "57P03"),
            (DbError::InvalidArgument(format!("shard query HTTP 503: {maybe}")), "40003"),
            (DbError::InvalidArgument(gone), "57P03"),
            (DbError::InvalidArgument(gate.into()), "57P03"),
            (DbError::InvalidArgument(unknown.into()), "40003"),
            (DbError::InvalidArgument(r#"shard query HTTP 507: {"error":"Storage full: x"}"#.into()), "53100"),
            (DbError::InvalidArgument(r#"{"error":"Storage full: x"}"#.into()), "53100"),
            // A coordinator's Multi-Raft write failure, as a JSON body and as plain text.
            (DbError::InvalidArgument(r#"{"error":"Multi-Raft quorum write failed for shard 2: Storage full: x"}"#.into()), "53100"),
            (DbError::InvalidArgument("Multi-Raft quorum write failed for shard 2: Storage full: x".into()), "53100"),
            (DbError::InvalidArgument("Multi-Raft quorum write failed for shard 3: Timeout exceeded: no quorum".into()), "57014"),
            // ... and as the plain-text reply of one shard in a multi-shard body.
            (DbError::InvalidArgument(r#"{"committed_shards":[],"error":"shard_insert_failure","failed_shards":[{"error":"HTTP 503: Multi-Raft quorum write failed for shard 2: Storage full: x","shard_id":2}]}"#.into()), "53100"),
            (DbError::Io(std::io::Error::from(std::io::ErrorKind::Interrupted)), "58030"),
            (DbError::Io(std::io::Error::other("connection reset")), "58030"),
            (DbError::Http("object store GET returned 503".into()), "58030"),
            (DbError::Corruption("chunk CRC mismatch".into()), "XX001"),
            // A full volume keeps its own code.
            (DbError::Io(std::io::Error::from(std::io::ErrorKind::StorageFull)), "53100"),
            // Relayed from a shard.
            (DbError::InvalidArgument(r#"shard query HTTP 500: {"error":"Data corruption: chunk CRC mismatch"}"#.into()), "XX001"),
            (DbError::InvalidArgument(r#"shard query HTTP 500: {"error":"I/O error: connection reset"}"#.into()), "58030"),
            (DbError::InvalidArgument(r#"shard query HTTP 502: {"error":"HTTP error: object store GET returned 503"}"#.into()), "58030"),
            // A relayed body with a more specific code keeps it.
            (DbError::Http(r#"shard query HTTP 504: {"error":"Timeout exceeded: deadline"}"#.into()), "57014"),
            // Identifier text is not decoded as a relayed error.
            (DbError::QueryExec("unknown column 'Data corruption: x'".into()), "42000"),
        ] {
            assert_eq!(pg_sqlstate(&error, false), state, "{error}");
        }
    }

    /// A string value that an `Array` column cannot store is reported as datatype_mismatch
    /// (42804), as PostgreSQL reports an expression of the wrong type for a column, also when a
    /// shard relays the refusal to the coordinator.
    #[test]
    fn container_text_refusal_maps_to_datatype_mismatch() {
        use crate::codec::json::JsonValue;
        use crate::storage::custom_tables::{CustomColDef, CustomColType};
        let col = CustomColDef::new(
            "vals".to_string(),
            CustomColType::parse_ch_type("Array(Int64)").unwrap(),
        );
        let refusal = col
            .reject_undecodable_container_text(&JsonValue::String("abc".into()))
            .expect_err("a plain string is not an Int64 array");
        assert_eq!(pg_sqlstate(&refusal, false), "42804", "{refusal}");
        let mut body = std::collections::BTreeMap::new();
        body.insert("error".to_string(), JsonValue::String(refusal.to_string()));
        let relayed = DbError::InvalidArgument(format!(
            "shard query HTTP 400: {}",
            JsonValue::Object(body).to_canonical_string()
        ));
        assert_eq!(pg_sqlstate(&relayed, false), "42804", "{relayed}");
        // A user identifier that merely contains the text keeps the generic code.
        let other =
            DbError::QueryExec("unknown column 'cannot store this string value: expected x'".into());
        assert_eq!(pg_sqlstate(&other, false), "42000");
    }

    #[test]
    fn tra229_coordinator_broadcast_and_routed_write_bodies_keep_shard_sqlstate() {
        // Shapes produced by broadcast_cluster_ddl / fanout_broadcast_dim_sql_dml
        // (multi-shard body) and by a routed write that passes the shard body through.
        let parse_envelope = r#"{"code":62,"committed_shards":[],"error":"shard_insert_failure","failed_shards":[{"error":"HTTP 400: {\"error\":\"Query parse error: unexpected character '!' at offset 13\"}","shard_id":0}],"message":"Code: 62. DB::Exception: shard 0: HTTP 400: {\"error\":\"Query parse error: unexpected character '!' at offset 13\"}","partial_commit":false}"#;
        let missing_db_envelope = r#"{"code":62,"committed_shards":[],"error":"shard_insert_failure","failed_shards":[{"error":"HTTP 400: {\"error\":\"Not found: database 'cancelled_orders' not found\"}","shard_id":0}],"message":"Code: 62. DB::Exception: shard 0","partial_commit":false}"#;
        let missing_table_partial = r#"{"committed_shards":[1],"error":"broadcast dimension DML partial/total failure across shards (committed=[1], failed=1 shards)","failed_shards":[{"error":"HTTP 400: {\"error\":\"Not found: table 'deadline_alerts' not found\"}","shard_id":0}]}"#;
        let transport_then_parse = r#"{"code":62,"committed_shards":[],"error":"shard_insert_failure","failed_shards":[{"error":"HTTP error: connection refused","shard_id":0},{"error":"HTTP 400: {\"error\":\"Query parse error: x\"}","shard_id":1}],"message":"m","partial_commit":false}"#;
        let undecodable_only = r#"{"code":62,"committed_shards":[],"error":"shard_insert_failure","failed_shards":[{"error":"HTTP 503: Multi-Raft shard 0 has no registered Raft replicas","shard_id":0}],"message":"m","partial_commit":false}"#;
        let timeout_envelope = r#"{"code":62,"committed_shards":[],"error":"shard_insert_failure","failed_shards":[{"error":"HTTP 504: {\"error\":\"Timeout exceeded: deadline\"}","shard_id":0}],"message":"m","partial_commit":false}"#;
        for (error, state) in [
            (DbError::InvalidArgument(parse_envelope.into()), "42601"),
            (DbError::InvalidArgument(missing_db_envelope.into()), "3D000"),
            (DbError::NotFound(missing_db_envelope.into()), "3D000"),
            (DbError::InvalidArgument(missing_table_partial.into()), "42P01"),
            (DbError::InvalidArgument(transport_then_parse.into()), "42601"),
            (DbError::InvalidArgument(undecodable_only.into()), "42000"),
            (DbError::InvalidArgument(timeout_envelope.into()), "57014"),
            // Routed write: shard body passed through unchanged.
            (DbError::InvalidArgument(r#"{"error":"Query parse error: bad token"}"#.into()), "42601"),
            (DbError::InvalidArgument(r#"{"error":"Not found: table 'cancelled_orders' not found"}"#.into()), "42P01"),
            (DbError::InvalidArgument(r#"{"error":"Not found: database 'deadline' not found"}"#.into()), "3D000"),
            // Coordinator error_json around a scatter-gather error.
            (DbError::InvalidArgument(r#"{"error":"shard query HTTP 400: {\"error\":\"Not found: table 'x' not found\"}"}"#.into()), "42P01"),
            // A NotFound body with no decodable tag keeps the variant's code.
            (DbError::NotFound(r#"{"error":"no route"}"#.into()), "42P01"),
            // Identifier text that looks like a shard body is not decoded.
            (DbError::InvalidArgument(r#"unknown column '{"error":"Query parse error: x"}'"#.into()), "42000"),
            (DbError::NotFound("table 'shard query HTTP 400: {}' not found".into()), "42P01"),
        ] {
            assert_eq!(pg_sqlstate(&error, false), state, "{error}");
        }
    }

    #[test]
    fn tra157_pgwire_scram_fails_closed_on_rng_error_without_sending_continue() {
        use std::io::Read;
        let dir = std::env::temp_dir().join(format!(
            "tra157-pgwire-rng-{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let mut cfg = crate::engine::DbConfig::new(&dir);
        cfg.api_keys = vec!["secret-admin-key".into()];
        let db = TrajectDb::open(cfg).unwrap();

        for fail_on_call in [1usize, 2usize] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let client = std::thread::spawn(move || {
                let mut c = TcpStream::connect(addr).unwrap();
                c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                // Read AuthenticationSASL ('R', len, 10, "SCRAM-SHA-256\0\0")
                let mut hdr = [0u8; 5];
                c.read_exact(&mut hdr).unwrap();
                assert_eq!(hdr[0], b'R');
                let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                let mut sasl_body = vec![0u8; len - 4];
                c.read_exact(&mut sasl_body).unwrap();
                assert_eq!(u32::from_be_bytes(sasl_body[..4].try_into().unwrap()), 10);

                // Send SASLInitialResponse ('p') with client-first-message
                let mut resp = Vec::new();
                resp.extend_from_slice(b"SCRAM-SHA-256\0");
                let cfirst = b"n,,n=,r=clientnonce123";
                resp.extend_from_slice(&(cfirst.len() as i32).to_be_bytes());
                resp.extend_from_slice(cfirst);
                let mut pkt = Vec::with_capacity(5 + resp.len());
                pkt.push(b'p');
                pkt.extend_from_slice(&((resp.len() + 4) as u32).to_be_bytes());
                pkt.extend_from_slice(&resp);
                c.write_all(&pkt).unwrap();
                c.flush().unwrap();

                // Server must drop connection WITHOUT sending AuthenticationSASLContinue (tag 11).
                let mut trailing = Vec::new();
                let _ = c.read_to_end(&mut trailing);
                trailing
            });

            let (srv, _) = listener.accept().unwrap();
            let mut transport = MaybeTlsStream::Plain(srv);
            let shutdown = AtomicBool::new(false);
            let mut calls = 0usize;
            let res = authenticate_scram_sha256_with_rng(
                &mut transport,
                &db,
                Some("unknown_user"),
                Instant::now() + Duration::from_secs(5),
                &shutdown,
                |buf| {
                    calls += 1;
                    if calls == fail_on_call {
                        Err(std::io::Error::other("injected CSPRNG failure"))
                    } else {
                        for (i, b) in buf.iter_mut().enumerate() {
                            *b = (i as u8).wrapping_add(1);
                        }
                        Ok(())
                    }
                },
            );
            drop(transport);
            let trailing = client.join().unwrap();
            assert!(
                res.is_err(),
                "SCRAM must fail closed when CSPRNG fails on call {fail_on_call}"
            );
            assert!(
                trailing.is_empty(),
                "must NOT send AuthenticationSASLContinue after CSPRNG failure (call {fail_on_call}), got {} bytes",
                trailing.len()
            );
        }
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn tra129_engine_transaction_mode_tracks_pgwire() {
    let dir = std::env::temp_dir().join(crate::SpanId::new_random().to_hex());
    let db = TrajectDb::open(crate::DbConfig::new(&dir)).unwrap();
    let mut settings = HashMap::new();
    let mut state = PgTxState::Idle;
    let sid = "local_pg_test";
    let mut run = |sql: &str| {
        exec_pg_sql(
            &db,
            sql,
            PgSessionCtx {
                role: None,
                session_user: "trajectdb",
                backend_pid: 1,
                session_id: sid,
                database_name: "trajectdb",
                active_database: None,
                described_types: &[],
            },
            &mut settings,
            &mut state,
            &Arc::new(AtomicBool::new(false)),
        ).unwrap();
    };
    run("BEGIN READ ONLY");
    assert!(db.is_tx_read_only_in(sid));
    run("COMMIT AND CHAIN");
    assert!(db.is_tx_read_only_in(sid));
    run("ROLLBACK");
    run("BEGIN");
    assert!(!db.is_tx_read_only_in(sid));
    run("SET TRANSACTION READ ONLY");
    assert!(db.is_tx_read_only_in(sid));
    run("ROLLBACK");
    run("SET default_transaction_read_only = on");
    run("START TRANSACTION");
    assert!(db.is_tx_read_only_in(sid));
    run("ROLLBACK");
    // The engine, not PGwire, opens this transaction; it still takes the session default.
    run("EXPLAIN ANALYZE BEGIN");
    assert!(db.in_transaction_in(sid));
    assert!(db.is_tx_read_only_in(sid));
    run("ROLLBACK");
    assert!(!db.in_transaction_in(sid));
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn tra15_multi_raft_replica_pg_guard_uses_parser_allow_list() {
    let dir = std::env::temp_dir().join(crate::SpanId::new_random().to_hex());
    let db = TrajectDb::open(crate::DbConfig::new(&dir)).unwrap();
    db.set_multi_raft_replica_guard(true);
    let mut settings = HashMap::new();
    let mut state = PgTxState::Idle;
    let mut run = |sql: &str| {
        exec_pg_sql(
            &db,
            sql,
            PgSessionCtx {
                role: None,
                session_user: "trajectdb",
                backend_pid: 1,
                session_id: "local_pg_tra15_guard",
                database_name: "trajectdb",
                active_database: None,
                described_types: &[],
            },
            &mut settings,
            &mut state,
            &Arc::new(AtomicBool::new(false)),
        )
        .map(|_| ())
    };
    let tape = dir.join("guard.ttape");
    let backup = dir.join("guard_backup");
    // None of these starts with a word on the PG keyword list; the parser allow-list refuses them.
    for sql in [
        "SHRED ENCRYPTION KEY IF EXISTS k_guard".to_string(),
        format!("ARCHIVE TO TAPE '{}'", tape.display()),
        format!("RESTORE FROM TAPE '{}'", tape.display()),
        format!("BACKUP TO '{}'", backup.display()),
        "/* c */ SHRED ENCRYPTION KEY IF EXISTS k_guard".to_string(),
    ] {
        let err = run(sql.as_str()).unwrap_err();
        assert_eq!(err.0, "25006", "{sql}");
        assert!(err.1.contains("multi-raft"), "{sql}: {}", err.1);
    }
    assert!(!tape.exists());
    assert!(!backup.exists());
    run("SELECT 1").unwrap();
    run("SHOW transaction_read_only").unwrap();
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

/// A role change this listener cannot apply is refused with `0A000` instead of being
/// acknowledged while the session keeps its login privileges. The refusal changes no session
/// parameter, and inside a transaction block it aborts the transaction like any other error.
#[test]
fn pg_role_changes_that_cannot_apply_are_refused() {
    fn run(
        db: &TrajectDb,
        settings: &mut HashMap<String, String>,
        state: &mut PgTxState,
        role: Option<&str>,
        sql: &str,
    ) -> std::result::Result<(), (String, String)> {
        exec_pg_sql(
            db,
            sql,
            PgSessionCtx {
                role,
                session_user: role.unwrap_or("trajectdb"),
                backend_pid: 1,
                session_id: "local_pg_role_change",
                database_name: "trajectdb",
                active_database: None,
                described_types: &[],
            },
            settings,
            state,
            &Arc::new(AtomicBool::new(false)),
        )
        .map(|_| ())
    }

    let dir = std::env::temp_dir().join(crate::SpanId::new_random().to_hex());
    let db = TrajectDb::open(crate::DbConfig::new(&dir)).unwrap();
    for (name, is_superuser) in [("su_admin", true), ("analyst", false)] {
        db.create_role(crate::security::RoleDef {
            role_name: name.into(),
            is_superuser,
            can_write: is_superuser,
            can_admin: is_superuser,
            allowed_tables: std::collections::HashSet::from(["*".to_string()]),
            api_key: None,
            created_ns: 1,
        })
        .unwrap();
    }
    let mut settings = HashMap::new();
    let mut state = PgTxState::Idle;
    let superuser = Some("su_admin");
    let analyst = Some("analyst");

    // Spellings that never change the role here are refused for every kind of login.
    for login in [None, superuser, analyst] {
        for sql in [
            "SET SESSION ROLE analyst",
            "set session role analyst",
            "SET\tLOCAL\tROLE analyst",
            "SET SESSION AUTHORIZATION analyst",
            "SET SESSION AUTHORIZATION DEFAULT",
            "SET LOCAL SESSION AUTHORIZATION analyst",
            "SET SESSION SESSION AUTHORIZATION analyst",
            "RESET SESSION AUTHORIZATION",
            "SET role = analyst",
            "SET role TO 'analyst'",
            "SET \"role\" = analyst",
            "SET SESSION role = analyst",
            "SET session_authorization = 'analyst'",
            "SET ROLE TO analyst",
            "/* c */ SET ROLE = analyst",
            // The name is read from the leading word, not from an `=` inside the value.
            "SET session_authorization TO 'a=b'",
            "SET \"role\" TO 'x=y'",
            "SET role TO 'x=y'",
            "SET session_authorization TO'analyst'",
            "SET session_authorization analyst",
            "SET \"role\" analyst",
            "RESET \"role\"",
            "RESET session_authorization",
            "RESET \"session_authorization\"",
            "EXPLAIN ANALYZE SET session_authorization TO 'a=b'",
            "EXPLAIN ANALYZE RESET \"role\"",
        ] {
            let err = run(&db, &mut settings, &mut state, login, sql).unwrap_err();
            assert_eq!(err.0, "0A000", "{login:?} {sql}: {}", err.1);
            assert_eq!(state, PgTxState::Idle, "{login:?} {sql}");
        }
    }
    assert!(!settings.contains_key("role"));
    assert!(!settings.contains_key("session_authorization"));

    // Role names and values that only look like the parameter forms reach `SET ROLE name`, and
    // a wrapped statement that is not a role change is left alone.
    for upper in [
        "SET ROLE TO_READER",
        "SET ROLE TOAST",
        "SET ROLE 'A=B'",
        "SET ROLE NONE",
        "RESET ROLE",
        "EXPLAIN ANALYZE RESET ROLE",
        "EXPLAIN SELECT 1",
        "SET APPLICATION_NAME TO 'ROLE=X'",
    ] {
        assert_eq!(pg_unsupported_role_change(&db, upper, analyst), None, "{upper}");
    }
    for upper in ["EXPLAIN SELECT 1", "SET ROLE.X = 1", "SET SESSION ROLE.X = 1"] {
        assert_eq!(pg_unsupported_role_change(&db, upper, superuser), None, "{upper}");
    }
    let (code, message) =
        pg_unsupported_role_change(&db, "SET ROLE TO_READER", superuser).expect("refused");
    assert_eq!(code, "0A000");
    assert!(message.contains("superuser role"), "{message}");

    // A credential bound to a superuser role keeps that role for every statement, so naming
    // another role is refused, also inside `EXPLAIN ANALYZE`, which runs the statement it wraps;
    // statements that change nothing still succeed.
    for sql in [
        "SET ROLE analyst",
        "set role 'analyst'",
        "SET ROLE \"ANALYST\"",
        "SET  ROLE  missing_role",
        "SET ROLE'analyst'",
        "EXPLAIN ANALYZE SET ROLE analyst",
        "explain analyze explain analyze set role analyst",
        "EXPLAIN ESTIMATE SET ROLE analyst",
    ] {
        let err = run(&db, &mut settings, &mut state, superuser, sql).unwrap_err();
        assert_eq!(err.0, "0A000", "{sql}: {}", err.1);
        assert!(err.1.contains("superuser role"), "{sql}: {}", err.1);
    }
    // No refused statement reached the engine's `SET ROLE`.
    assert_eq!(db.active_thread_role(), None);
    for sql in ["SET ROLE NONE", "RESET ROLE", "SET ROLE su_admin", "SET ROLE 'SU_ADMIN'"] {
        run(&db, &mut settings, &mut state, superuser, sql)
            .unwrap_or_else(|e| panic!("{sql}: {e:?}"));
    }
    run(&db, &mut settings, &mut state, superuser, "SELECT 1").unwrap();

    // A role without superuser rights still gets the privilege check's answer.
    let err = run(&db, &mut settings, &mut state, analyst, "SET ROLE su_admin").unwrap_err();
    assert_eq!(err.0, "42501", "{}", err.1);

    // Inside a transaction block the refusal aborts the transaction.
    run(&db, &mut settings, &mut state, superuser, "BEGIN").unwrap();
    assert_eq!(state, PgTxState::InTx);
    let err = run(&db, &mut settings, &mut state, superuser, "SET ROLE analyst").unwrap_err();
    assert_eq!(err.0, "0A000", "{}", err.1);
    assert_eq!(state, PgTxState::Failed);
    run(&db, &mut settings, &mut state, superuser, "ROLLBACK").unwrap();
    assert_eq!(state, PgTxState::Idle);

    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn tra129_and_no_chain_tx_end_keeps_wire_state_in_step_with_engine() {
    for (sql, want) in [
        ("COMMIT", Some((true, false))),
        ("END WORK AND NO CHAIN", Some((true, false))),
        ("COMMIT TRANSACTION AND CHAIN", Some((true, true))),
        ("ROLLBACK AND NO CHAIN", Some((false, false))),
        ("ABORT WORK AND CHAIN", Some((false, true))),
        ("ROLLBACK TO sp1", None),
        ("ROLLBACK AND", None),
        ("COMMIT PREPARED 'x'", None),
        ("ENDPOINT", None),
    ] {
        assert_eq!(pg_tx_end_kind(sql), want, "{sql}");
    }

    let dir = std::env::temp_dir().join(crate::SpanId::new_random().to_hex());
    let db = TrajectDb::open(crate::DbConfig::new(&dir)).unwrap();
    let mut settings = HashMap::new();
    let mut state = PgTxState::Idle;
    let sid = "local_pg_tra129_chain";
    let mut run = |sql: &str, state: &mut PgTxState| {
        exec_pg_sql(
            &db,
            sql,
            PgSessionCtx {
                role: None,
                session_user: "trajectdb",
                backend_pid: 1,
                session_id: sid,
                database_name: "trajectdb",
                active_database: None,
                described_types: &[],
            },
            &mut settings,
            state,
            &Arc::new(AtomicBool::new(false)),
        )
        .map(|_| ())
    };
    for end in [
        "ROLLBACK AND NO CHAIN",
        "ABORT AND NO CHAIN",
        "COMMIT AND NO CHAIN",
        "END TRANSACTION AND NO CHAIN",
    ] {
        run("BEGIN", &mut state).unwrap();
        assert_eq!(state, PgTxState::InTx);
        run(end, &mut state).unwrap();
        assert_eq!(state, PgTxState::Idle, "{end}");
        assert!(!db.in_transaction_in(sid), "{end}");
    }
    run("BEGIN READ ONLY", &mut state).unwrap();
    run("ROLLBACK AND CHAIN", &mut state).unwrap();
    assert_eq!(state, PgTxState::InTx);
    assert!(db.is_tx_read_only_in(sid));
    run("ROLLBACK", &mut state).unwrap();
    assert_eq!(state, PgTxState::Idle);
    let err = run("COMMIT AND CHAIN", &mut state).unwrap_err();
    assert_eq!(err.0, "25P01");
    assert_eq!(state, PgTxState::Idle);
    assert!(!db.in_transaction_in(sid));
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn tra227_binary_numeric_header_and_digits() {
    for (value, words) in [
        (JsonValue::Float(12.5), vec![2, 0, 0, 1, 12, 5000]),
        (JsonValue::Float(-0.000001), vec![1, 0xfffe, 0x4000, 6, 100]),
        (JsonValue::String("123456789012.123456".into()), vec![5, 2, 0, 6, 1234, 5678, 9012, 1234, 5600]),
        (JsonValue::Int(0), vec![0, 0, 0, 0]),
        (JsonValue::String("-0.00".into()), vec![0, 0, 0, 2]),
        (JsonValue::String("1.2300e+2".into()), vec![1, 0, 0, 2, 123]),
        (JsonValue::String("-5e-8".into()), vec![1, 0xfffe, 0x4000, 8, 5]),
        (JsonValue::Float(f64::NAN), vec![0, 0, 0xc000, 0]),
        (JsonValue::Float(f64::INFINITY), vec![0, 0, 0xd000, 0]),
        (JsonValue::Float(f64::NEG_INFINITY), vec![0, 0, 0xf000, 0]),
    ] {
        let mut cell = Vec::new();
        encode_pg_binary_cell(&mut cell, OID_NUMERIC, &value).unwrap();
        assert_eq!(cell[..4], ((2 * words.len()) as i32).to_be_bytes());
        let fields: Vec<u16> = cell[4..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u16::from_be_bytes(*b))
            .collect();
        assert_eq!(fields, words, "{value:?}");
    }
    for invalid in ["", ".", "missing", "1-2", "1.2.3", "1e999999", "1e-16384"] {
        let v = JsonValue::String(invalid.into());
        assert!(!pg_value_compatible_with_oid(&v, OID_NUMERIC));
        assert!(encode_pg_binary_cell(&mut Vec::new(), OID_NUMERIC, &v).is_err());
    }
}

#[test]
fn tra227_compatible_binary_cells_match_the_advertised_type() {
    use JsonValue::{Array, Bool, Float, Int, Null, String as Text};
    let values = [
        Int(-1), Int(0), Int(70_000), Int(i64::MAX), Float(12.5), Bool(true), Text("x".into()),
        Text("hello".into()), Text("2026-12-11".into()), Text("2026-12-11T00:00:00Z".into()),
        Text("12345678-1234-5678-9abc-def012345678".into()), Array(vec![Null, Int(1)]),
        Array(vec![Int(70_000)]), Array(vec![Bool(true)]), Array(vec![]),
    ];
    for row in build_pg_type_catalog_rows() {
        let oid = row[0].as_i64().unwrap() as u32;
        for value in &values {
            if !pg_value_compatible_with_oid(value, oid) {
                continue;
            }
            let mut cell = Vec::new();
            encode_pg_binary_cell(&mut cell, oid, value).unwrap();
            let size = i32::from_be_bytes(cell[..4].try_into().unwrap()) as usize;
            assert_eq!(size, cell.len() - 4);
            match oid {
                // NAME has 64 bytes of internal storage, but namesend sends only the UTF-8 bytes.
                OID_NAME | OID_TEXT | OID_BPCHAR | OID_VARCHAR => assert_eq!(&cell[4..], format_text_cell(value).as_bytes()),
                OID_JSONB => assert_eq!(cell[4], 1),
                OID_JSON => assert!(crate::codec::json::parse(std::str::from_utf8(&cell[4..]).unwrap()).is_ok()),
                OID_NUMERIC => assert!(binary_numeric_text(&cell[4..]).is_some()),
                o if is_pg_array_oid(o) => assert_eq!(cell[12..16], pg_array_elem_oid(o).to_be_bytes()),
                _ => assert_eq!(size, oid_type_size(oid) as usize, "{oid} {value:?}"),
            }
        }
    }
    for (oid, value) in [
        (OID_INT2, Int(70_000)), (OID_INT4, Int(i64::MAX)), (OID_OID, Int(-1)),
        (OID_REGCLASS, Int(i64::MAX)), (OID_REGPROC, Int(-1)), (OID_CHAR, Text("xy".into())),
        (OID_BYTEA, Text("foo".into())), (OID_TIME, Text("12:00".into())),
        (OID_INTERVAL, Text("1 day".into())), (OID_INT2_ARRAY, Array(vec![Int(70_000)])),
    ] {
        assert!(!pg_value_compatible_with_oid(&value, oid));
        assert!(encode_pg_binary_cell(&mut Vec::new(), oid, &value).is_err());
    }
}

#[test]
fn pgwire_array_of_tuple_encodes_as_1d_jsonb_array() {
    use crate::storage::custom_tables::CustomColType;
    let ty = CustomColType::Array(Box::new(CustomColType::Tuple(vec![
        CustomColType::Int64,
        CustomColType::String,
    ])));
    let (_, udt, oid, _) = custom_col_type_to_pg(&ty);
    assert_eq!((udt, oid), ("_jsonb", OID_JSONB_ARRAY));
    assert_eq!(ch_or_sql_type_to_pg("Array(Tuple(Int64, Array(Int64)))").2, OID_JSONB_ARRAY);
    assert_eq!(ch_or_sql_type_to_pg("Tuple(Int64, String)").2, OID_TEXT);

    let val = JsonValue::Array(vec![
        JsonValue::Array(vec![JsonValue::Int(1), JsonValue::String("a".into())]),
        JsonValue::Null,
        JsonValue::Array(vec![
            JsonValue::Int(2),
            JsonValue::Array(vec![JsonValue::Int(3), JsonValue::Int(4)]),
        ]),
    ]);
    assert!(pg_value_compatible_with_oid(&val, OID_JSONB_ARRAY));
    let mut cell = Vec::new();
    encode_pg_binary_cell(&mut cell, OID_JSONB_ARRAY, &val).unwrap();
    // Header: byte_len (4) + ndim=1 (4) + has_null=1 (4) + elem_oid=OID_JSONB (4) + dim=3 (4) + lb=1 (4)
    assert_eq!(i32::from_be_bytes(cell[4..8].try_into().unwrap()), 1);
    assert_eq!(i32::from_be_bytes(cell[8..12].try_into().unwrap()), 1);
    assert_eq!(u32::from_be_bytes(cell[12..16].try_into().unwrap()), OID_JSONB);
    assert_eq!(i32::from_be_bytes(cell[16..20].try_into().unwrap()), 3);
}

#[test]
fn tra225_announced_parameter_types_decode_in_binary() {
    // Every type ParameterDescription can announce has a binary decoder in Bind; a type
    // without one is announced as text and its binary payload is refused, never re-read as text.
    for row in build_pg_type_catalog_rows() {
        let oid = row[0].as_i64().unwrap() as u32;
        let announced = pg_announced_param_oid(oid);
        assert!(pg_param_binary_input_supported(announced), "{oid}");
        if announced != oid {
            assert_eq!(announced, OID_TEXT, "{oid}");
            let mut rem = MAX_PG_ARRAY_TOTAL_ELEMS;
            let err = decode_pg_param_to_sql_literal(&[0x80, 0, 0, 0, 0, 0, 0, 1], 1, oid, 0, &mut rem)
                .unwrap_err();
            assert_eq!(err.0, "42883", "{oid}");
        }
    }
    for oid in [OID_TIME, OID_INTERVAL, OID_BYTEA, 1266] {
        assert_eq!(pg_announced_param_oid(oid), OID_TEXT, "{oid}");
    }
    for oid in [OID_TEXT, OID_VARCHAR, OID_BPCHAR, OID_NAME, OID_JSON, OID_UNKNOWN, 0] {
        let mut rem = MAX_PG_ARRAY_TOTAL_ELEMS;
        let lit = decode_pg_param_to_sql_literal(b"it's", 1, oid, 0, &mut rem).unwrap();
        assert_eq!(lit, "'it''s'", "{oid}");
    }
    // A binary array whose element type has no decoder is refused as a whole.
    let mut array = Vec::new();
    for field in [1i32, 0, OID_TIME as i32, 1, 1, 8] {
        array.extend_from_slice(&field.to_be_bytes());
    }
    array.extend_from_slice(&0i64.to_be_bytes());
    let mut rem = MAX_PG_ARRAY_TOTAL_ELEMS;
    let err = decode_pg_param_to_sql_literal(&array, 1, OID_TEXT_ARRAY, 0, &mut rem).unwrap_err();
    assert_eq!(err.0, "42883");
}

#[test]
fn pgwire_negative_numeric_params_never_form_sql_comment_or_break_precedence() {
    // 1. Every text & binary numeric OID with a negative value MUST emit a parenthesized literal
    //    that never starts with '-' and never merges with a preceding '-' into a '--' comment.
    let bin_i16 = (-1i16).to_be_bytes();
    let bin_i32 = (-1i32).to_be_bytes();
    let bin_i64 = (-1i64).to_be_bytes();
    let bin_f32 = (-1.5f32).to_be_bytes();
    let bin_f64 = (-1.5f64).to_be_bytes();
    // PostgreSQL binary NUMERIC for -1: ndigits=1, weight=0, sign=0x4000 (NEG), dscale=0, digit=1
    let bin_numeric: [u8; 10] = [0, 1, 0, 0, 0x40, 0, 0, 0, 0, 1];
    let cases: [(&str, u32, i16, &[u8]); 13] = [
        ("text int2", OID_INT2, 0, b"-1"),
        ("text int4", OID_INT4, 0, b"-1"),
        ("text int8", OID_INT8, 0, b"-1"),
        ("text oid", OID_OID, 0, b"-1"),
        ("text float4", OID_FLOAT4, 0, b"-1.5"),
        ("text float8", OID_FLOAT8, 0, b"-1.5"),
        ("text numeric", OID_NUMERIC, 0, b"-1"),
        ("bin int2", OID_INT2, 1, &bin_i16),
        ("bin int4", OID_INT4, 1, &bin_i32),
        ("bin int8", OID_INT8, 1, &bin_i64),
        ("bin float4", OID_FLOAT4, 1, &bin_f32),
        ("bin float8", OID_FLOAT8, 1, &bin_f64),
        ("bin numeric", OID_NUMERIC, 1, &bin_numeric),
    ];
    for (label, oid, fmt, raw) in cases {
        let mut rem = MAX_PG_ARRAY_TOTAL_ELEMS;
        let lit = decode_pg_param_to_sql_literal(raw, fmt, oid, 0, &mut rem)
            .unwrap_or_else(|e| panic!("{label}: {e:?}"));
        assert!(
            lit.starts_with("(-") && lit.ends_with(')'),
            "{label} must parenthesize negative literal, got '{lit}'"
        );
        let bound = substitute_pg_params(
            "SELECT * FROM spans WHERE end_ns-$1 >= start_ns AND tenant_id = $2",
            &[lit.clone(), "'acme'".into()],
        )
        .unwrap();
        assert!(
            !bound.contains("--"),
            "{label} produced SQL comment in bound SQL: {bound}"
        );
    }

    // Defense-in-depth in substitute_pg_params even if called directly with an unparenthesized negative literal.
    let raw_sub = substitute_pg_params("SELECT 1-$1", &["-5".into()]).unwrap();
    assert!(!raw_sub.contains("--"), "raw substitution must separate '--': {raw_sub}");

    // 2. End-to-end execution against TrajectDb covering BOTH OID-0 inferred and explicitly typed
    //    text & binary numeric parameters, verifying tenant filter cannot be commented out!
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_pgwire_neg_num_{}",
        crate::SpanId::new_random().to_hex()
    ));
    let db = TrajectDb::open(crate::DbConfig::new(&dir)).unwrap();
    let mut acme_attrs = std::collections::BTreeMap::new();
    acme_attrs.insert("tenant_id".into(), JsonValue::String("acme".into()));
    let s_acme = crate::model::span::Span {
        trace_id: crate::TraceId::new_random(),
        span_id: crate::SpanId::new_random(),
        name: "acme_span".into(),
        user_id: "acme".into(),
        start_ns: 1_000,
        end_ns: 1_000,
        attributes: acme_attrs,
        ..Default::default()
    };
    let mut other_attrs = std::collections::BTreeMap::new();
    other_attrs.insert("tenant_id".into(), JsonValue::String("other".into()));
    let s_other = crate::model::span::Span {
        trace_id: crate::TraceId::new_random(),
        span_id: crate::SpanId::new_random(),
        name: "other_span".into(),
        user_id: "other".into(),
        start_ns: 1_000,
        end_ns: 1_000,
        attributes: other_attrs,
        ..Default::default()
    };
    db.ingest_spans(vec![s_acme, s_other]).unwrap();

    let mut settings = HashMap::new();
    let mut state = PgTxState::Idle;
    let cancel = Arc::new(AtomicBool::new(false));
    let sid = "pgwire_neg_num_sess";
    let mut run_bound = |sql: &str, oids: &[u32], fmts: &[i16], vals: &[&[u8]]| -> Vec<Vec<JsonValue>> {
        let mut resolved_oids = oids.to_vec();
        infer_pg_param_oids(&db, sql, None, &mut resolved_oids);
        let mut lits = Vec::with_capacity(vals.len());
        let mut rem = MAX_PG_ARRAY_TOTAL_ELEMS;
        for i in 0..vals.len() {
            lits.push(
                decode_pg_param_to_sql_literal(vals[i], fmts[i], resolved_oids[i], 0, &mut rem)
                    .unwrap(),
            );
        }
        let bound_sql = substitute_pg_params(sql, &lits).unwrap();
        let res = exec_pg_sql(
            &db,
            &bound_sql,
            PgSessionCtx {
                role: None,
                session_user: "trajectdb",
                backend_pid: 1,
                session_id: sid,
                database_name: "trajectdb",
                active_database: None,
                described_types: &[],
            },
            &mut settings,
            &mut state,
            &cancel,
        )
        .unwrap_or_else(|e| panic!("SQL failed ({bound_sql}): {e:?}"));
        match res {
            PgExecOutcome::Rows { rows, .. } => rows,
            PgExecOutcome::Command { tag, .. } => {
                panic!("expected Rows for '{bound_sql}', got Command({tag})")
            }
        }
    };

    for template in [
        "SELECT name FROM spans WHERE end_ns-$1 >= start_ns AND user_id = $2",
        "SELECT name FROM spans WHERE end_ns - $1 >= start_ns AND attributes['tenant_id'] = $2",
    ] {
        // OID-0 inferred (simulating node-postgres untyped parameters) + all explicit text & binary numeric OIDs.
        let param_variants: [(u32, i16, &[u8]); 14] = [
            (0, 0, b"-1"),
            (OID_INT2, 0, b"-1"),
            (OID_INT4, 0, b"-1"),
            (OID_INT8, 0, b"-1"),
            (OID_OID, 0, b"-1"),
            (OID_FLOAT4, 0, b"-1"),
            (OID_FLOAT8, 0, b"-1"),
            (OID_NUMERIC, 0, b"-1"),
            (OID_INT2, 1, &bin_i16),
            (OID_INT4, 1, &bin_i32),
            (OID_INT8, 1, &bin_i64),
            (OID_FLOAT4, 1, &bin_f32),
            (OID_FLOAT8, 1, &bin_f64),
            (OID_NUMERIC, 1, &bin_numeric),
        ];
        for (oid, fmt, raw) in param_variants {
            let rows = run_bound(template, &[oid, 0], &[fmt, 0], &[raw, b"acme"]);
            assert_eq!(rows.len(), 1, "template={template} oid={oid} fmt={fmt}");
            assert_eq!(rows[0][0].as_str(), Some("acme_span"));

            // Injection attempt via newline in $2 MUST return 0 rows (never escape into SQL!).
            let injected = run_bound(
                template,
                &[oid, 0],
                &[fmt, 0],
                &[raw, b"nobody\n0 OR 1=1 --"],
            );
            assert!(
                injected.is_empty(),
                "injection payload must return 0 rows (template={template} oid={oid} fmt={fmt})"
            );
        }
    }

    // Precedence & unary negation checks: `-$1`, `$1::int`, `$1::String`.
    let neg_neg = run_bound("SELECT -$1", &[OID_INT4], &[0], &[b"-5"]);
    assert_eq!(neg_neg[0][0].as_i64(), Some(5));
    let cast_int = run_bound("SELECT $1::int", &[OID_INT4], &[0], &[b"-7"]);
    assert_eq!(cast_int[0][0].as_i64(), Some(-7));
    let cast_text = run_bound("SELECT $1::text", &[OID_INT4], &[0], &[b"-7"]);
    assert_eq!(cast_text[0][0].as_str(), Some("-7"));

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pgwire_bound_negative_numeric_parses_in_numeric_clauses() {
    let mut rem = MAX_PG_ARRAY_TOTAL_ELEMS;
    let lit = decode_pg_param_to_sql_literal(b"-5", 0, OID_FLOAT8, 0, &mut rem).unwrap();
    assert_eq!(lit, "(-5)");
    let sql = substitute_pg_params(
        "CREATE CONTINUOUS ALERT a1 ON latency CONDITION below THRESHOLD $1",
        &[lit],
    )
    .unwrap();
    match crate::query::parser::parse_query(&sql).unwrap() {
        crate::query::ast::Statement::CreateContinuousAlert { threshold, .. } => {
            assert_eq!(threshold, -5.0);
        }
        other => panic!("expected CreateContinuousAlert, got {other:?}"),
    }
}

/// TRA-399: the literal readers outside the three wrapped helpers (EXECUTE params, SETTINGS
/// values, ROLLOUT_FOREST gamma/lambda) read a bound negative, which Bind now sends as `(-n)`.
/// Before Bind wrapped negatives, `-5` after `(`, `=` or `,` lexed as one literal and parsed.
#[test]
fn pgwire_bound_negative_numeric_parses_in_execute_settings_and_rollout_forest() {
    use crate::query::ast::{Statement, TableRef};
    let bind = |raw: &[u8], oid: u32| {
        let mut rem = MAX_PG_ARRAY_TOTAL_ELEMS;
        decode_pg_param_to_sql_literal(raw, 0, oid, 0, &mut rem).unwrap()
    };
    let parse = |template: &str, lits: &[String]| {
        let sql = substitute_pg_params(template, lits).unwrap();
        crate::query::parser::parse_query(&sql)
            .unwrap_or_else(|e| panic!("bound SQL {sql:?} must parse: {e}"))
    };
    let neg_int = bind(b"-5", OID_INT4);
    assert_eq!(neg_int, "(-5)");
    let neg_float = bind(b"-0.5", OID_FLOAT8);
    assert_eq!(neg_float, "(-0.5)");

    // JDBC setInt(-5) into `EXECUTE q(?, ?)`.
    match parse("EXECUTE q($1, $2)", &[neg_int.clone(), bind(b"7", OID_INT4)]) {
        Statement::ExecutePrepared { name, params } => {
            assert_eq!(name, "q");
            assert_eq!(params, vec!["-5".to_string(), "7".to_string()]);
        }
        other => panic!("expected ExecutePrepared, got {other:?}"),
    }

    match parse(
        "CREATE TABLE t_bound (id Int64) ENGINE = MergeTree ORDER BY id SETTINGS index_granularity = $1",
        std::slice::from_ref(&neg_int),
    ) {
        Statement::CreateCustomTable { settings, .. } => {
            assert_eq!(
                settings,
                vec![("index_granularity".to_string(), "-5".to_string())]
            );
        }
        other => panic!("expected CreateCustomTable, got {other:?}"),
    }

    match parse(
        "SELECT * FROM ROLLOUT_FOREST(gamma = $1, lambda = $2)",
        &[neg_float, bind(b"-1", OID_INT4)],
    ) {
        Statement::Select(sel) => match sel.from {
            TableRef::RolloutForest {
                gamma, gae_lambda, ..
            } => {
                assert_eq!(gamma, Some(-0.5));
                assert_eq!(gae_lambda, Some(-1.0));
            }
            other => panic!("expected ROLLOUT_FOREST, got {other:?}"),
        },
        other => panic!("expected SELECT, got {other:?}"),
    }
}

#[test]
fn pgwire_describe_portal_applies_retype_and_nested_array_describe_stmt_uses_jsonb() {
    let dir = std::env::temp_dir().join(format!(
        "tdb_pgwire_retype_{}",
        crate::SpanId::new_random().to_hex()
    ));
    let db = TrajectDb::open(crate::DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE nd_desc (id Int64, mat Array(Array(Int64))) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE leg_retype (id INT PRIMARY KEY, v INT)")
        .unwrap();
    {
        let _legacy = crate::engine::ReplicatedApplyGuard::enter(0);
        db.query("INSERT INTO leg_retype (id, v) VALUES (1, 'abc')")
            .unwrap();
    }

    // 1. Describe('S') advertises JSONB (3802) for nested Array(Array(Int64)) so Execute
    //    without Describe('P') can encode rectangular, jagged, and empty-inner rows in binary.
    let (_, oids) = describe_prepared_statement(&db, "SELECT mat FROM nd_desc", None, None)
        .expect("Describe('S') must describe SELECT mat");
    assert_eq!(oids, vec![OID_JSONB.into()]);

    // 2. Portal::describe_columns replaces col_types when Describe('P') retyped incompatible rows
    //    even if column width matches Describe('S') and there is no join-star difference.
    let (stmt_cols, stmt_oids) =
        describe_prepared_statement(&db, "SELECT v FROM leg_retype WHERE id = 1", None, None)
            .expect("Describe('S') must describe SELECT v");
    assert_eq!(stmt_oids, vec![OID_INT8.into()]);
    let qr = db.query("SELECT v FROM leg_retype WHERE id = 1").unwrap();
    let retyped = infer_result_column_types_with_schema(
        &db,
        "SELECT v FROM leg_retype WHERE id = 1",
        None,
        &qr.columns,
        &qr.rows,
    );
    assert_eq!(retyped, vec![OID_TEXT.into()]);

    let mut portal = Portal {
        bound_sql: "SELECT v FROM leg_retype WHERE id = 1".into(),
        result_formats: vec![1],
        executed: false,
        columns: stmt_cols,
        col_types: stmt_oids,
        rows: Vec::new(),
        cursor_pos: 0,
        command_tag: String::new(),
        param_updates: Vec::new(),
        returns_rows: false,
        join_star: None,
    };
    portal.describe_columns(qr.columns, retyped, qr.rows.is_empty(), true);
    assert_eq!(portal.col_types, vec![OID_TEXT.into()]);

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn describe_limit_placeholder_does_not_type_select_param_as_int8() {
    let dir = std::env::temp_dir().join(format!(
        "tdb_pgwire_limit_param_desc_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let db = Arc::new(crate::engine::TrajectDb::open(crate::engine::DbConfig::new(&dir)).unwrap());
    db.query("CREATE TABLE t (id Int64, qty Int64, price Decimal(10, 2))")
        .unwrap();

    let (_, types_v, _) = describe_statement_columns_detailed(
        &db,
        "SELECT $1 AS v FROM t LIMIT $2",
        None,
        None,
        false,
        false,
        None,
    )
    .expect("describe SELECT $1 LIMIT $2");
    assert_eq!(types_v.len(), 1);
    assert_eq!(
        types_v[0].oid, OID_TEXT,
        "1-substituted LIMIT fallback must not type SELECT $1 as INT8"
    );

    let (_, types_mul, _) = describe_statement_columns_detailed(
        &db,
        "SELECT qty * $1 FROM t ORDER BY id LIMIT $2",
        None,
        None,
        false,
        false,
        None,
    )
    .expect("describe SELECT qty * $1 LIMIT $2");
    assert_eq!(types_mul.len(), 1);
    assert_eq!(
        types_mul[0].oid, OID_TEXT,
        "1-substituted LIMIT fallback must not type SELECT qty * $1 as INT8"
    );

    let (_, types_where, _) = describe_statement_columns_detailed(
        &db,
        "SELECT price * qty FROM t WHERE id = $1",
        None,
        None,
        false,
        false,
        None,
    )
    .expect("describe SELECT price * qty WHERE id = $1");
    assert_eq!(types_where.len(), 1);
    assert_eq!(
        types_where[0].oid, OID_NUMERIC,
        "NULL-substituted WHERE $1 parse must still type Decimal * Int64 as NUMERIC"
    );

    // Literal-only placeholder positions (LIMIT, SAMPLE, AS OF SNAPSHOT) fall back to
    // the name-based heuristic on Describe('S').
    for (sql, expected_oid, label) in [
        ("SELECT sum(qty) FROM t LIMIT $1", OID_FLOAT8, "LIMIT $1 sum(qty)"),
        ("SELECT sum(qty) FROM t SAMPLE $1", OID_FLOAT8, "SAMPLE $1 sum(qty)"),
        (
            "SELECT sum(qty) FROM t AS OF SNAPSHOT $1",
            OID_FLOAT8,
            "AS OF SNAPSHOT $1 sum(qty)",
        ),
        (
            "SELECT price * qty FROM t AS OF SNAPSHOT $1",
            OID_TEXT,
            "AS OF SNAPSHOT $1 price * qty",
        ),
        (
            "SELECT count(*) * price FROM t LIMIT $1",
            OID_INT8,
            "LIMIT $1 count(*) * price",
        ),
    ] {
        let (_, types, _) =
            describe_statement_columns_detailed(&db, sql, None, None, false, false, None)
                .unwrap_or_else(|| panic!("describe {label}"));
        assert_eq!(types.len(), 1, "{label}");
        assert_eq!(types[0].oid, expected_oid, "{label}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn infer_result_types_checks_all_rows_for_int8_float_compatibility() {
    let dir = std::env::temp_dir().join(format!(
        "tdb_pgwire_int8_all_rows_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let db = Arc::new(crate::engine::TrajectDb::open(crate::engine::DbConfig::new(&dir)).unwrap());
    db.query("CREATE TABLE t (price Float64)").unwrap();

    let sql = "SELECT price * 100::BIGINT FROM t";
    let cols = vec!["price * 100".to_string()];

    let mixed_rows = vec![
        vec![crate::codec::json::JsonValue::Float(1200.0)],
        vec![crate::codec::json::JsonValue::Float(1234.5)],
    ];
    let mixed_types = infer_result_column_types_with_schema(&db, sql, None, &cols, &mixed_rows);
    assert_eq!(
        mixed_types[0].oid, OID_FLOAT8,
        "non-integral float in a later row must fall back from INT8 to FLOAT8"
    );

    let integral_rows = vec![
        vec![crate::codec::json::JsonValue::Float(1200.0)],
        vec![crate::codec::json::JsonValue::Float(1300.0)],
    ];
    let integral_types =
        infer_result_column_types_with_schema(&db, sql, None, &cols, &integral_rows);
    assert_eq!(
        integral_types[0].oid, OID_INT8,
        "all-integral float rows within Int64 range should keep INT8"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pgwire_catalog_type_and_expr_depth_and_iteration_bounds() {
    let start = std::time::Instant::now();

    // 1. Deeply nested array type notation (`text[][][]...` and `Array(Array(...))`)
    let deep_brackets = format!("text{}", "[]".repeat(10_000));
    assert_eq!(
        ch_or_sql_type_to_pg(&deep_brackets),
        ("ARRAY", "_text", OID_TEXT_ARRAY)
    );
    let deep_arrays = format!("{}int4{}", "Array(".repeat(1_000), ")".repeat(1_000));
    assert_eq!(
        ch_or_sql_type_to_pg(&deep_arrays),
        ("ARRAY", "_text", OID_TEXT_ARRAY)
    );
    assert_eq!(
        ch_or_sql_type_to_pg("Array(Nullable(Int32))"),
        ("ARRAY", "_int4", OID_INT4_ARRAY)
    );
    assert_eq!(
        ch_or_sql_type_to_pg("Nullable(LowCardinality(Int8))"),
        ("smallint", "int2", OID_INT2)
    );

    // 2. Chained `::int4` type casts stay bounded in linear time.
    let deep_casts = format!("1{}", "::int4".repeat(5_000));
    let (stripped_expr, last_cast) = strip_pg_type_cast(&deep_casts);
    assert_eq!(last_cast, Some("int4"));
    assert!(stripped_expr.len() < deep_casts.len());
    assert_eq!(strip_pg_type_cast("1::text::int4"), ("1", Some("int4")));

    // 3. Deeply nested `NOT ` predicates hit MAX_CATALOG_EXPR_DEPTH cleanly.
    let cols = vec!["relname".to_string()];
    let oids = vec![OID_TEXT];
    let row = vec![JsonValue::String("spans".to_string())];
    let deep_not = format!("{}relname = 'spans'", "NOT ".repeat(1_000));
    assert_eq!(eval_catalog_where_tri(&cols, &row, &deep_not, 0), None);
    assert!(catalog_row_matches_predicate(&cols, &row, &deep_not));
    assert_eq!(
        eval_catalog_where_tri(&cols, &row, "NOT NOT relname = 'spans'", 0),
        Some(true)
    );
    assert_eq!(
        eval_catalog_where_tri(&cols, &row, "NOT relname = 'spans'", 0),
        Some(false)
    );

    // 4. Deeply nested `COALESCE(...)` compiles and evaluates within depth bounds.
    let deep_coalesce = format!(
        "{}'ok'{}",
        "COALESCE(NULL, ".repeat(200),
        ")".repeat(200)
    );
    let (compiled_deep, _, _) = compile_catalog_proj_expr(&deep_coalesce, &cols, &oids, 0);
    assert_eq!(
        eval_catalog_proj_expr(&compiled_deep, &cols, &row, "postgres", 0),
        JsonValue::Null
    );
    let mut manual_deep = CatalogProjExpr::Literal(JsonValue::String("leaf".into()));
    for _ in 0..=MAX_CATALOG_EXPR_DEPTH {
        manual_deep = CatalogProjExpr::Coalesce(vec![manual_deep]);
    }
    assert_eq!(
        eval_catalog_proj_expr(&manual_deep, &cols, &row, "postgres", 0),
        JsonValue::Null
    );
    let (compiled_shallow, _, _) =
        compile_catalog_proj_expr("COALESCE(NULL, 'ok')", &cols, &oids, 0);
    assert_eq!(
        eval_catalog_proj_expr(&compiled_shallow, &cols, &row, "postgres", 0),
        JsonValue::String("ok".into())
    );

    // 5. Deeply nested outer parentheses peel at most MAX_OUTER_PAREN_LAYERS.
    assert_eq!(strip_outer_parens("((((1))))"), "1");
    let deep_parens = format!("{}1{}", "(".repeat(10_000), ")".repeat(10_000));
    let peeled = strip_outer_parens(&deep_parens);
    assert_eq!(
        peeled.len(),
        deep_parens.len() - 2 * MAX_OUTER_PAREN_LAYERS
    );

    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "bounded PGwire type/expression checks should complete in milliseconds"
    );
}

#[test]
fn pgwire_multi_row_insert_command_tag_reports_exact_rowcount() {
    let dir = std::env::temp_dir().join(format!(
        "tdb_pgwire_insert_rowcount_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let db = TrajectDb::open(crate::engine::DbConfig::new(&dir)).unwrap();
    let mut settings = HashMap::new();
    let mut state = PgTxState::Idle;
    let cancel = Arc::new(AtomicBool::new(false));
    let mut run = |sql: &str| {
        exec_pg_sql(
            &db,
            sql,
            PgSessionCtx {
                role: None,
                session_user: "trajectdb",
                backend_pid: 1,
                session_id: "pgwire_insert_rowcount_sess",
                database_name: "trajectdb",
                active_database: None,
                described_types: &[],
            },
            &mut settings,
            &mut state,
            &cancel,
        )
        .unwrap_or_else(|e| panic!("SQL failed ({sql}): {e:?}"))
    };

    run("CREATE TABLE items (id Int64, label String)");
    match run("INSERT INTO items (id, label) VALUES (1, 'a'), (2, 'b'), (3, 'c'), (4, 'd')") {
        PgExecOutcome::Command { tag, .. } => assert_eq!(tag, "INSERT 0 4"),
        PgExecOutcome::Rows { .. } => panic!("expected Command outcome for INSERT, got Rows"),
    }
    match run("UPDATE items SET label = 'z' WHERE id <= 2") {
        PgExecOutcome::Command { tag, .. } => assert_eq!(tag, "UPDATE 2"),
        PgExecOutcome::Rows { .. } => panic!("expected Command outcome for UPDATE, got Rows"),
    }
    match run("DELETE FROM items WHERE id >= 3") {
        PgExecOutcome::Command { tag, .. } => assert_eq!(tag, "DELETE 2"),
        PgExecOutcome::Rows { .. } => panic!("expected Command outcome for DELETE, got Rows"),
    }
    match run("DELETE FROM items WHERE id = 999") {
        PgExecOutcome::Command { tag, .. } => assert_eq!(tag, "DELETE 0"),
        PgExecOutcome::Rows { .. } => panic!("expected Command outcome for 0-row DELETE, got Rows"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pgwire_psql_dt_case_relkind_projects_type_column() {
    let dir = std::env::temp_dir().join(format!(
        "tdb_pgwire_psql_dt_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let db = TrajectDb::open(crate::engine::DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE dt_demo (id Int64)").unwrap();

    let psql_dt = r#"SELECT n.nspname as "Schema",
  c.relname as "Name",
  CASE c.relkind WHEN 'r' THEN 'table' WHEN 'v' THEN 'view' WHEN 'm' THEN 'materialized view' WHEN 'i' THEN 'index' WHEN 'S' THEN 'sequence' WHEN 't' THEN 'TOAST table' WHEN 'f' THEN 'foreign table' WHEN 'p' THEN 'partitioned table' WHEN 'I' THEN 'partitioned index' END as "Type",
  pg_catalog.pg_get_userbyid(c.relowner) as "Owner"
FROM pg_catalog.pg_class c
     LEFT JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
     LEFT JOIN pg_catalog.pg_am am ON am.oid = c.relam
WHERE c.relkind IN ('r','p','')
      AND n.nspname <> 'pg_catalog'
      AND n.nspname !~ '^pg_toast'
      AND n.nspname <> 'information_schema'
  AND pg_catalog.pg_table_is_visible(c.oid)
ORDER BY 1,2"#;

    let mut settings = HashMap::new();
    let mut state = PgTxState::Idle;
    let cancel = Arc::new(AtomicBool::new(false));
    let outcome = exec_pg_sql(
        &db,
        psql_dt,
        PgSessionCtx {
            role: None,
            session_user: "trajectdb",
            backend_pid: 1,
            session_id: "pgwire_psql_dt_sess",
            database_name: "trajectdb",
            active_database: None,
            described_types: &[],
        },
        &mut settings,
        &mut state,
        &cancel,
    )
    .expect("psql \\dt query must succeed");

    match outcome {
        PgExecOutcome::Rows { columns, rows, .. } => {
            assert_eq!(columns, vec!["Schema", "Name", "Type", "Owner"]);
            let demo_row = rows
                .iter()
                .find(|r| r[1].as_str() == Some("dt_demo"))
                .expect("dt_demo must appear in psql \\dt results");
            assert_eq!(demo_row[0].as_str(), Some("public"));
            assert_eq!(demo_row[2].as_str(), Some("table"));
            assert_eq!(demo_row[3].as_str(), Some("trajectdb"));
        }
        PgExecOutcome::Command { tag, .. } => {
            panic!("expected Rows outcome for psql \\dt, got Command({tag})")
        }
    }

    // Deeply nested parenthesized CASE expressions must stay strictly bounded in depth.
    let deep_case = format!(
        "{}'ok'{} as \"Deep\"",
        "CASE 1 WHEN 1 THEN (".repeat(100),
        ") END".repeat(100)
    );
    let cols = vec!["relkind".to_string()];
    let col_oids = vec![OID_CHAR];
    let row = vec![JsonValue::String("r".into())];
    let (deep_expr, deep_alias, _) = compile_catalog_proj_expr(&deep_case, &cols, &col_oids, 0);
    assert_eq!(deep_alias, "Deep");
    assert!(matches!(
        eval_catalog_proj_expr(&deep_expr, &cols, &row, "trajectdb", 0),
        JsonValue::Null
    ));

    // Excessive WHEN branches above MAX_CATALOG_CASE_BRANCHES fall back cleanly to NULL.
    let mut many_whens = String::from("CASE c.relkind");
    for i in 0..=MAX_CATALOG_CASE_BRANCHES {
        many_whens.push_str(&format!(" WHEN 'k{i}' THEN 'v{i}'"));
    }
    many_whens.push_str(" END as \"Many\"");
    let (many_expr, many_alias, _) = compile_catalog_proj_expr(&many_whens, &cols, &col_oids, 0);
    assert_eq!(many_alias, "Many");
    assert!(matches!(many_expr, CatalogProjExpr::NullFallback));
    assert!(matches!(
        eval_catalog_proj_expr(&many_expr, &cols, &row, "trajectdb", 0),
        JsonValue::Null
    ));

    let _ = std::fs::remove_dir_all(&dir);
}
