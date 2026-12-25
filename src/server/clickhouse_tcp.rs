//! Pure-Rust ClickHouse Native TCP Wire Protocol Server (`:9000`).
//!
//! Enables zero-rewrite native TCP connectivity from real ClickHouse drivers & clients:
//! Python `clickhouse_driver` (FutureAGI / Langfuse / collector workloads), `clickhouse-client`,
//! Go `clickhouse-go`, and Java/Rust native TCP clients.
//!
//! Features:
//! - Full ClickHouse Native TCP framing (`LEB128` varints, length-prefixed UTF-8 strings,
//!   protocol revisions `54405..=54460` negotiated cleanly via `min(client_rev, 54460)`).
//! - Real RBAC authentication against `TrajectDb` API keys & roles (matching HTTP Basic auth
//!   semantics; fail-closed with `Server::Exception` `Code: 516` on invalid credentials,
//!   `Code: 497` on read-only writes or cross-tenant RLS violations).
//! - Uncompressed (`compression = 0`) AND ClickHouse LZ4 (`compression = 1`, method `0x82`)
//!   compressed blocks verified with pure-Rust ClickHouse CityHash128 (v1.0.2) + `crate::codec::lz4`.
//! - Streaming `SELECT` / `SHOW` / `DESCRIBE` / `EXPLAIN` execution with ClickHouse Native
//!   columnar blocks, empty header blocks for zero-row results, `Progress`, `ProfileInfo`,
//!   and `EndOfStream`.
//! - Streaming `INSERT INTO <table> [(cols)] VALUES` for `spans`, `observations`,
//!   `tracer_observation_span`, `scores`, `annotations`, `tracer_eval_logger`, and user tables
//!   with native binary column decoding (`UInt8..64`, `Int8..64`, `Float32/64`, `Bool`, `String`,
//!   `FixedString`, `LowCardinality`, `DateTime`, `DateTime64`, `Date`, `Date32`, `UUID`,
//!   `Nullable`, `Array`, `Map`), RBAC `can_write` enforcement, and tenant RLS write-scope checks.
//! - Bounded connection concurrency, read/write/idle timeouts, packet & block size caps, and
//!   graceful `AtomicBool` + `Drop` shutdown.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rustls::{ServerConfig as RustlsServerConfig, ServerConnection, StreamOwned};

use crate::codec::json::{self, JsonValue};
use crate::codec::lz4 as traject_lz4;
use crate::crypto::tls::ensure_tls_provider;
use crate::engine::{AuthenticatedPrincipal, HttpAuthFailure, TrajectDb};
use crate::error::DbError;
use crate::model::ids::{is_hidden_span_attr, is_internal_raw_id_attr};
use crate::model::span::Span;
use crate::query::executor::QueryResult;

// ============================================================================
// ClickHouse Native TCP Protocol Constants
// ============================================================================

const SERVER_NAME_DEFAULT: &str = "TrajectDB";
const SERVER_DISPLAY_NAME_DEFAULT: &str = "TrajectDB";
const SERVER_TIMEZONE_DEFAULT: &str = "UTC";
const SERVER_VERSION_MAJOR: u64 = 24;
const SERVER_VERSION_MINOR: u64 = 8;
const SERVER_VERSION_PATCH: u64 = 1;
const SERVER_VERSION_STRING: &str = "24.8.1.1";

/// Highest ClickHouse Native TCP protocol revision supported by this server.
pub const SERVER_TCP_PROTOCOL_VERSION: u64 = 54460;
/// Minimum ClickHouse Native TCP protocol revision explicitly tested/supported.
pub const MIN_TCP_PROTOCOL_VERSION: u64 = 54405;

// Protocol revision feature gates (identical to ClickHouse / clickhouse_driver).
const REV_TEMPORARY_TABLES: u64 = 50264;
const REV_TOTAL_ROWS_IN_PROGRESS: u64 = 51554;
const REV_BLOCK_INFO: u64 = 51903;
const REV_CLIENT_INFO: u64 = 54032;
const REV_SERVER_TIMEZONE: u64 = 54058;
const REV_QUOTA_KEY_IN_CLIENT_INFO: u64 = 54060;
const REV_SERVER_DISPLAY_NAME: u64 = 54372;
const REV_VERSION_PATCH: u64 = 54401;
const REV_CLIENT_WRITE_INFO: u64 = 54420;
const REV_SETTINGS_AS_STRINGS: u64 = 54429;
const REV_INTERSERVER_SECRET: u64 = 54441;
const REV_OPENTELEMETRY: u64 = 54442;
const REV_DISTRIBUTED_DEPTH: u64 = 54448;
const REV_INITIAL_QUERY_START_TIME: u64 = 54449;
const REV_PARALLEL_REPLICAS: u64 = 54453;
const REV_CUSTOM_SERIALIZATION: u64 = 54454;
const REV_PROFILE_EVENTS_IN_INSERT: u64 = 54456;
const REV_ADDENDUM: u64 = 54458;
const REV_PARAMETERS: u64 = 54459;
const REV_SERVER_QUERY_TIME_IN_PROGRESS: u64 = 54460;

// Client -> Server packet types
const CLIENT_HELLO: u64 = 0;
const CLIENT_QUERY: u64 = 1;
const CLIENT_DATA: u64 = 2;
const CLIENT_CANCEL: u64 = 3;
const CLIENT_PING: u64 = 4;
const CLIENT_TABLES_STATUS_REQUEST: u64 = 5;
const CLIENT_ADDENDUM: u64 = 6;

// Server -> Client packet types
const SERVER_HELLO: u64 = 0;
const SERVER_DATA: u64 = 1;
const SERVER_EXCEPTION: u64 = 2;
const SERVER_PROGRESS: u64 = 3;
const SERVER_PONG: u64 = 4;
const SERVER_END_OF_STREAM: u64 = 5;
const SERVER_PROFILE_INFO: u64 = 6;
const SERVER_TABLES_STATUS_RESPONSE: u64 = 9;
const SERVER_PROFILE_EVENTS: u64 = 14;

// ClickHouse compression method bytes
const COMPRESSION_METHOD_NONE: u8 = 0x02;
const COMPRESSION_METHOD_LZ4: u8 = 0x82;
const COMPRESSION_METHOD_ZSTD: u8 = 0x90;

/// Ordered row map shared with HTTP `FORMAT Native` (`rev = 0`) block encoding/decoding.
pub type RowMap = BTreeMap<String, JsonValue>;

// ClickHouse error codes
pub const CH_ERR_BAD_ARGUMENTS: i32 = 36;
pub const CH_ERR_UNKNOWN_TABLE: i32 = 60;
pub const CH_ERR_SYNTAX_ERROR: i32 = 62;
pub const CH_ERR_UNKNOWN_DATABASE: i32 = 81;
pub const CH_ERR_UNEXPECTED_PACKET: i32 = 102;
pub const CH_ERR_TIMEOUT_EXCEEDED: i32 = 159;
/// `READONLY`: query or setting modification refused because `readonly` mode is active.
pub const CH_ERR_READONLY: i32 = 164;
pub const CH_ERR_SIZES_OF_ARRAYS_DONT_MATCH: i32 = 190;
pub const CH_ERR_TOO_MANY_SIMULTANEOUS_QUERIES: i32 = 202;
pub const CH_ERR_MEMORY_LIMIT_EXCEEDED: i32 = 241;
/// `NOT_ENOUGH_SPACE`: the volume is full or the disk quota is exhausted.
pub const CH_ERR_NOT_ENOUGH_SPACE: i32 = 243;
pub const CH_ERR_CORRUPTED_DATA: i32 = 271;
pub const CH_ERR_QUERY_WAS_CANCELLED: i32 = 394;
pub const CH_ERR_QUERY_PARAMETER_MISSING: i32 = 456;
pub const CH_ERR_ACCESS_DENIED: i32 = 497;
pub const CH_ERR_AUTHENTICATION_FAILED: i32 = 516;
/// `UNKNOWN_EXCEPTION`, sent when a login's audit record cannot be written (SQLSTATE 58030).
pub const CH_ERR_AUDIT_WRITE_FAILED: i32 = 1002;
/// `UNKNOWN_EXCEPTION`, sent for a node that cannot serve the query now (`Unavailable`) and for
/// a write whose outcome is unknown. Unlike `SYNTAX_ERROR` (62) it does not tell the client the
/// query itself is wrong.
pub const CH_ERR_UNKNOWN_EXCEPTION: i32 = 1002;

// Streaming & DoS protection limits
const SELECT_BLOCK_CHUNK_ROWS: usize = 65_536;
const DEFAULT_MAX_CONNECTIONS: usize = 256;
const DEFAULT_MAX_PACKET_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_MAX_STRING_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_MAX_BLOCK_ROWS: usize = 1_000_000;
const DEFAULT_MAX_BLOCK_COLUMNS: usize = 4096;
const DEFAULT_READ_TIMEOUT_SECS: u64 = 300;
const DEFAULT_WRITE_TIMEOUT_SECS: u64 = 60;
const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 600;

/// Maximum recursion nesting depth for ClickHouse compound types (`Array`/`Map`/`Nullable`/`Tuple`).
pub const MAX_TYPE_NESTING_DEPTH: usize = 16;
/// Maximum total decoded elements across Array/Map/LowCardinality columns per block.
pub const MAX_ELEMENTS_PER_BLOCK: usize = 1_000_000;
/// Maximum byte length of a single column name in a native block.
pub const MAX_COLUMN_NAME_BYTES: usize = 256;
/// Maximum byte length of a column type descriptor string in a native block.
pub const MAX_COLUMN_TYPE_BYTES: usize = 4096;
/// Maximum byte length of any pre-login `Client::Hello` / initial `Addendum` string field.
pub const MAX_HELLO_FIELD_BYTES: usize = 4096;
/// Maximum total decoded bytes allowed across all blocks of a single query.
pub const MAX_QUERY_DECODED_BYTES: usize = 64 * 1024 * 1024;
/// Strict pre-login handshake deadline (seconds) covering TLS + Hello + initial Addendum.
pub const PRE_LOGIN_HANDSHAKE_TIMEOUT_SECS: u64 = 10;
/// Maximum allowed `FixedString(N)` width.
pub const MAX_FIXED_STRING_BYTES: usize = 65_536;
/// Maximum table entries accepted in a single `Client::TablesStatusRequest`.
pub const MAX_TABLES_STATUS_COUNT: usize = 1024;

// ============================================================================
// Server Configuration, Backend Handler Trait & Handle API
// ============================================================================

/// Configuration for the ClickHouse Native TCP protocol server (`:9000`).
#[derive(Debug, Clone)]
pub struct ClickHouseTcpConfig {
    pub bind_addr: String,
    pub max_connections: usize,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub idle_timeout: Duration,
    pub handshake_timeout: Duration,
    pub max_packet_bytes: usize,
    pub max_query_decoded_bytes: usize,
    pub max_block_rows: usize,
    pub max_block_columns: usize,
    pub server_name: String,
    pub server_display_name: String,
    pub timezone: String,
    /// Optional rustls TLS server config (`Some` wraps every accepted TCP connection in TLS!).
    pub tls_config: Option<Arc<RustlsServerConfig>>,
}

impl ClickHouseTcpConfig {
    pub fn new(bind_addr: impl Into<String>) -> Self {
        Self {
            bind_addr: bind_addr.into(),
            max_connections: DEFAULT_MAX_CONNECTIONS,
            read_timeout: Duration::from_secs(DEFAULT_READ_TIMEOUT_SECS),
            write_timeout: Duration::from_secs(DEFAULT_WRITE_TIMEOUT_SECS),
            idle_timeout: Duration::from_secs(DEFAULT_IDLE_TIMEOUT_SECS),
            handshake_timeout: Duration::from_secs(PRE_LOGIN_HANDSHAKE_TIMEOUT_SECS),
            max_packet_bytes: DEFAULT_MAX_PACKET_BYTES,
            max_query_decoded_bytes: MAX_QUERY_DECODED_BYTES,
            max_block_rows: DEFAULT_MAX_BLOCK_ROWS,
            max_block_columns: DEFAULT_MAX_BLOCK_COLUMNS,
            server_name: SERVER_NAME_DEFAULT.to_string(),
            server_display_name: SERVER_DISPLAY_NAME_DEFAULT.to_string(),
            timezone: SERVER_TIMEZONE_DEFAULT.to_string(),
            tls_config: None,
        }
    }

    /// Attach an optional TLS server configuration (`rustls::ServerConfig`) for native TLS `:9440`/`:9000`.
    pub fn with_tls_config(mut self, tls_config: Option<Arc<RustlsServerConfig>>) -> Self {
        self.tls_config = tls_config;
        self
    }
}

/// Pluggable backend handler for ClickHouse Native TCP servers.
///
/// Implemented by [`LocalDbClickHouseHandler`] for single-node `TrajectDb` instances and
/// implementable by multi-shard Coordinator nodes so `--clickhouse-tcp-port` works seamlessly
/// in both standalone and distributed Coordinator modes!
pub trait ClickHouseTcpHandler: Send + Sync + 'static {
    /// Authenticate credentials (`password` if non-empty, else `user`).
    /// Invoked both at login AND on every `Client::Query` so revoked keys take effect immediately!
    fn authenticate(
        &self,
        supplied_key: Option<&str>,
    ) -> std::result::Result<AuthenticatedPrincipal, HttpAuthFailure>;

    /// Log a successful API-key or OIDC JWT authentication event without ever recording raw
    /// credentials. `Err(message)` refuses the login because the record could not be written
    /// under `--audit-on-failure fail-operation`.
    fn audit_auth_success(
        &self,
        _principal: &AuthenticatedPrincipal,
        _database: &str,
        _negotiated_rev: u64,
    ) -> std::result::Result<(), String> {
        Ok(())
    }

    /// Execute a SQL query (`SELECT`, `SHOW`, `DESCRIBE`, `EXPLAIN`, DDL, inline DML) under `principal`.
    fn execute_query(
        &self,
        sql: &str,
        principal: &AuthenticatedPrincipal,
    ) -> crate::error::Result<QueryResult>;

    /// Session-isolated variant of [`Self::execute_query`] used by ClickHouse Native TCP connections
    /// so each TCP connection owns its own transaction session (`TRA-23`).
    fn execute_query_in_session(
        &self,
        sql: &str,
        principal: &AuthenticatedPrincipal,
        _session_id: &str,
    ) -> crate::error::Result<QueryResult> {
        self.execute_query(sql, principal)
    }

    /// Validate a non-built-in Hello database against the backend's catalog.
    fn database_exists(
        &self,
        database: &str,
        principal: &AuthenticatedPrincipal,
    ) -> crate::error::Result<bool> {
        let databases = self.execute_query("SHOW DATABASES", principal)?;
        Ok(databases.rows.iter().any(|row| {
            row.first().and_then(JsonValue::as_str).is_some_and(|d| d.eq_ignore_ascii_case(database))
        }))
    }

    /// Database selected by the client handshake or a successful USE statement.
    fn execute_query_in_database(
        &self,
        sql: &str,
        principal: &AuthenticatedPrincipal,
        session_id: &str,
        _database: &str,
    ) -> crate::error::Result<QueryResult> {
        self.execute_query_in_session(sql, principal, session_id)
    }

    /// Cooperative cancellation variant of [`Self::execute_query_in_database`] used when watching
    /// for ClickHouse Native TCP `Client::Cancel` packets during active query execution.
    fn execute_query_in_database_cancellable(
        &self,
        sql: &str,
        principal: &AuthenticatedPrincipal,
        session_id: &str,
        database: &str,
        _cancel: Arc<AtomicBool>,
    ) -> crate::error::Result<QueryResult> {
        self.execute_query_in_database(sql, principal, session_id, database)
    }

    /// Return schema-aware ClickHouse column type hints for 0-row SELECT header blocks.
    fn column_types_hint(&self, res: &QueryResult, sql_hint: Option<&str>) -> Vec<String> {
        res.clickhouse_column_types(sql_hint)
    }

    /// Session-aware variant of [`Self::column_types_hint`] used by Native TCP connections. A
    /// backend that reads declared types remotely (the coordinator's `DESCRIBE TABLE` on a
    /// shard) does so with the caller's credentials and session database, as for the query.
    fn column_types_hint_in_database(
        &self,
        res: &QueryResult,
        sql_hint: Option<&str>,
        _principal: &AuthenticatedPrincipal,
        _database: &str,
    ) -> Vec<String> {
        self.column_types_hint(res, sql_hint)
    }

    /// Resolve sample column `(name, ChType)` metadata for streaming `INSERT INTO <table> [(cols)] VALUES`.
    fn describe_insert_target(
        &self,
        table: &str,
        requested_cols: &[String],
        principal: &AuthenticatedPrincipal,
    ) -> crate::error::Result<Vec<(String, ChType)>>;

    /// Ingest decoded JSON rows from a streaming `INSERT INTO <table> [(cols)] VALUES`.
    fn execute_insert(
        &self,
        table: &str,
        rows: Vec<JsonValue>,
        principal: &AuthenticatedPrincipal,
    ) -> crate::error::Result<usize>;

    /// Session-aware variant of [`Self::execute_insert`] refusing non-transactional native inserts
    /// while a session transaction is active (`TRA-23`).
    fn execute_insert_in_session(
        &self,
        table: &str,
        rows: Vec<JsonValue>,
        principal: &AuthenticatedPrincipal,
        _session_id: &str,
    ) -> crate::error::Result<usize> {
        self.execute_insert(table, rows, principal)
    }

    /// Cleanup hook invoked when a ClickHouse Native TCP connection terminates (rolls back any
    /// uncommitted session transaction so disconnected clients never leak transaction state).
    fn on_session_close(&self, _session_id: &str) {}
}

/// Default single-node [`ClickHouseTcpHandler`] backed directly by a [`TrajectDb`].
#[derive(Clone)]
pub struct LocalDbClickHouseHandler {
    db: TrajectDb,
    governor: Option<Arc<crate::server::QueryConcurrencyGovernor>>,
    governor_timeout: Duration,
}

impl LocalDbClickHouseHandler {
    pub fn new(db: TrajectDb) -> Self {
        Self {
            db,
            governor: None,
            governor_timeout: crate::server::DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
        }
    }

    /// Attach a dedicated [`crate::server::QueryConcurrencyGovernor`] and wait timeout
    /// (defaults to the process-wide [`crate::server::global_query_governor`] with 45s timeout).
    pub fn with_governor(
        mut self,
        governor: Arc<crate::server::QueryConcurrencyGovernor>,
        timeout: Duration,
    ) -> Self {
        self.governor = Some(governor);
        self.governor_timeout = timeout;
        self
    }
}

impl ClickHouseTcpHandler for LocalDbClickHouseHandler {
    fn authenticate(
        &self,
        supplied_key: Option<&str>,
    ) -> std::result::Result<AuthenticatedPrincipal, HttpAuthFailure> {
        self.db.authenticate_http_bearer(supplied_key)
    }

    fn audit_auth_success(
        &self,
        p: &AuthenticatedPrincipal,
        database: &str,
        negotiated_rev: u64,
    ) -> std::result::Result<(), String> {
        if p.auth_method != "api_key" && p.auth_method != "oidc_jwt" {
            return Ok(());
        }
        let role_label = p.resolved_role.as_deref().unwrap_or(&p.actor);
        match self.db.audit_logger().log_event(
            &p.actor,
            p.resolved_role.as_deref().unwrap_or("admin"),
            p.tenant_label(),
            "auth.clickhouse_tcp.success",
            format!("role={role_label} db={database} rev={negotiated_rev}"),
            "allow",
        ) {
            Ok(_) => Ok(()),
            Err(err) => crate::engine::audit::login_audit_failure(
                &self.db,
                "auth.clickhouse_tcp.success",
                &err,
            ),
        }
    }

    fn execute_query(
        &self,
        sql: &str,
        principal: &AuthenticatedPrincipal,
    ) -> crate::error::Result<QueryResult> {
        self.execute_query_in_session(sql, principal, crate::engine::DEFAULT_TX_SESSION)
    }

    fn execute_query_in_session(
        &self,
        sql: &str,
        principal: &AuthenticatedPrincipal,
        session_id: &str,
    ) -> crate::error::Result<QueryResult> {
        self.execute_query_in_database(sql, principal, session_id, "default")
    }

    fn database_exists(
        &self,
        database: &str,
        _principal: &AuthenticatedPrincipal,
    ) -> crate::error::Result<bool> {
        Ok(self.db.list_databases().iter().any(|d| d.eq_ignore_ascii_case(database)))
    }

    fn execute_query_in_database(
        &self,
        sql: &str,
        principal: &AuthenticatedPrincipal,
        session_id: &str,
        database: &str,
    ) -> crate::error::Result<QueryResult> {
        let gov: &crate::server::QueryConcurrencyGovernor = match self.governor.as_deref() {
            Some(g) => g,
            None => crate::server::global_query_governor(),
        };
        let Some(_permit) = gov.acquire_for_sql_timeout(sql, self.governor_timeout) else {
            return Err(DbError::ResourceExhausted(
                "too many simultaneous queries; retry shortly".into(),
            ));
        };
        if self.db.is_multi_raft_replica_guard()
            && !crate::query::executor::is_read_only_sql_allow_parse_err(sql)
        {
            return Err(DbError::PermissionDenied(
                "multi-raft replica rejects direct external writes; route writes through the coordinator / Raft leader".into(),
            ));
        }
        let _audit = crate::engine::audit::AuditRequest::enter(principal);
        self.db.query_in_clickhouse_database(
            sql,
            principal.resolved_role.as_deref(),
            session_id,
            (!database.eq_ignore_ascii_case("default")).then_some(database),
        )
    }

    fn execute_query_in_database_cancellable(
        &self,
        sql: &str,
        principal: &AuthenticatedPrincipal,
        session_id: &str,
        database: &str,
        cancel: Arc<AtomicBool>,
    ) -> crate::error::Result<QueryResult> {
        let gov: &crate::server::QueryConcurrencyGovernor = match self.governor.as_deref() {
            Some(g) => g,
            None => crate::server::global_query_governor(),
        };
        let Some(_permit) =
            gov.acquire_for_sql_timeout_with_cancel(sql, self.governor_timeout, Some(&cancel))
        else {
            if cancel.load(Ordering::Acquire) {
                return Err(DbError::QueryCancelled("Query was cancelled".into()));
            }
            return Err(DbError::ResourceExhausted(
                "too many simultaneous queries; retry shortly".into(),
            ));
        };
        if cancel.load(Ordering::Acquire) {
            return Err(DbError::QueryCancelled("Query was cancelled".into()));
        }
        if self.db.is_multi_raft_replica_guard()
            && !crate::query::executor::is_read_only_sql_allow_parse_err(sql)
        {
            return Err(DbError::PermissionDenied(
                "multi-raft replica rejects direct external writes; route writes through the coordinator / Raft leader".into(),
            ));
        }
        let _audit = crate::engine::audit::AuditRequest::enter(principal);
        self.db.query_in_clickhouse_database_cancellable(
            sql,
            principal.resolved_role.as_deref(),
            session_id,
            (!database.eq_ignore_ascii_case("default")).then_some(database),
            cancel,
        )
    }

    fn column_types_hint(&self, res: &QueryResult, sql_hint: Option<&str>) -> Vec<String> {
        let mut types = res.clickhouse_column_types_with_db(&self.db, sql_hint);
        overlay_builtin_extension_type_hints(&self.db, &res.columns, sql_hint, &mut types);
        types
    }

    fn describe_insert_target(
        &self,
        table: &str,
        requested_cols: &[String],
        principal: &AuthenticatedPrincipal,
    ) -> crate::error::Result<Vec<(String, ChType)>> {
        let (_, cols) = resolve_local_insert_target(&self.db, table, requested_cols, principal)?;
        Ok(cols)
    }

    fn execute_insert(
        &self,
        table: &str,
        rows: Vec<JsonValue>,
        principal: &AuthenticatedPrincipal,
    ) -> crate::error::Result<usize> {
        self.execute_insert_in_session(table, rows, principal, "__stateless__:chtcp")
    }

    fn execute_insert_in_session(
        &self,
        table: &str,
        mut rows: Vec<JsonValue>,
        principal: &AuthenticatedPrincipal,
        session_id: &str,
    ) -> crate::error::Result<usize> {
        let _audit = crate::engine::audit::AuditRequest::enter(principal);
        self.db.audited_statement(
            principal.resolved_role.as_deref(),
            Some(&principal.actor),
            &format!("INSERT INTO {table} FORMAT Native"),
            false,
            true,
            || {
                if self.db.in_transaction_in(session_id) {
                    return Err(DbError::InvalidArgument(
                        "SQLSTATE 0A000: feature not supported — ClickHouse Native TCP streaming INSERT is non-transactional and refused inside an active transaction".into(),
                    ));
                }
                for obj in &mut rows {
                    strip_spoofed_internal_attrs(obj);
                }
                let (kind, sample_cols) =
                    resolve_local_insert_target(&self.db, table, &[], principal)?;
                execute_local_insert_in_session(
                    &self.db,
                    table,
                    kind,
                    &sample_cols,
                    rows,
                    principal,
                    session_id,
                )
            },
        )
    }

    fn on_session_close(&self, session_id: &str) {
        if self.db.in_transaction_in(session_id) {
            let _ = self.db.rollback_tx_in(session_id);
        }
    }
}

/// Pure-Rust ClickHouse Native TCP protocol server.
pub struct ClickHouseTcpServer {
    handler: Arc<dyn ClickHouseTcpHandler>,
    config: ClickHouseTcpConfig,
}

impl ClickHouseTcpServer {
    pub fn new(db: TrajectDb, config: ClickHouseTcpConfig) -> Self {
        Self {
            handler: Arc::new(LocalDbClickHouseHandler::new(db)),
            config,
        }
    }

    pub fn with_handler(
        handler: Arc<dyn ClickHouseTcpHandler>,
        config: ClickHouseTcpConfig,
    ) -> Self {
        Self { handler, config }
    }

    /// Bind and spawn the server on a background listener thread.
    pub fn spawn(self) -> io::Result<ClickHouseTcpHandle> {
        spawn_clickhouse_tcp_server_with_handler(self.handler, self.config)
    }
}

/// Running handle to a spawned ClickHouse Native TCP server.
/// Dropping the handle triggers graceful shutdown and joins the accept thread.
pub struct ClickHouseTcpHandle {
    pub addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    draining: Arc<AtomicBool>,
    accept_stopped: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
    panic_count: Arc<AtomicUsize>,
    join: Option<thread::JoinHandle<()>>,
}

impl ClickHouseTcpHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn addr_string(&self) -> String {
        self.addr.to_string()
    }

    pub fn active_connections(&self) -> usize {
        self.active_conns.load(Ordering::Acquire)
    }

    /// Number of connection handler threads that unwound with a panic.
    pub fn panic_count(&self) -> usize {
        self.panic_count.load(Ordering::Acquire)
    }

    /// Stop accepting new ClickHouse TCP connections immediately while allowing active
    /// queries on existing connections to finish cleanly before shutdown.
    pub fn begin_drain(&self) {
        self.draining.store(true, Ordering::SeqCst);
        if !self.accept_stopped.load(Ordering::Acquire) {
            crate::server::http::wake_blocking_listener(&self.addr.to_string());
            let deadline = Instant::now() + Duration::from_millis(100);
            while !self.accept_stopped.load(Ordering::Acquire) && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(1));
            }
        }
    }

    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    /// Signal graceful shutdown, wake the accept loop, and wait for completion.
    pub fn stop(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        self.draining.store(true, Ordering::SeqCst);
        if !self.shutdown.swap(true, Ordering::SeqCst)
            && !self.accept_stopped.load(Ordering::Acquire)
        {
            crate::server::http::wake_blocking_listener(&self.addr.to_string());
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

impl Drop for ClickHouseTcpHandle {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

/// Spawn a ClickHouse Native TCP server bound to `addr` (supports ephemeral `:0`).
pub fn spawn_clickhouse_tcp_server(addr: &str, db: TrajectDb) -> io::Result<ClickHouseTcpHandle> {
    spawn_clickhouse_tcp_server_with_config(db, ClickHouseTcpConfig::new(addr))
}

/// Spawn a ClickHouse Native TCP server with explicit [`ClickHouseTcpConfig`].
pub fn spawn_clickhouse_tcp_server_with_config(
    db: TrajectDb,
    cfg: ClickHouseTcpConfig,
) -> io::Result<ClickHouseTcpHandle> {
    spawn_clickhouse_tcp_server_with_handler(Arc::new(LocalDbClickHouseHandler::new(db)), cfg)
}

/// Spawn a ClickHouse Native TCP server backed by a custom [`ClickHouseTcpHandler`]
/// (used by Coordinator mode and custom proxy/federation backends).
pub fn spawn_clickhouse_tcp_server_with_handler(
    handler: Arc<dyn ClickHouseTcpHandler>,
    mut cfg: ClickHouseTcpConfig,
) -> io::Result<ClickHouseTcpHandle> {
    if cfg.tls_config.is_some() {
        ensure_tls_provider();
    }
    cfg.max_connections = cfg.max_connections.max(1);
    let listener = TcpListener::bind(&cfg.bind_addr).map_err(|e| {
        let hint = if e.kind() == io::ErrorKind::AddrInUse {
            " (is ClickHouse or another service already listening on this port? Override with --clickhouse-tcp-port)"
        } else {
            ""
        };
        io::Error::new(
            e.kind(),
            format!(
                "cannot bind --clickhouse-tcp-port ({}): {e}{hint}",
                cfg.bind_addr
            ),
        )
    })?;
    let local_addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;

    let shutdown = Arc::new(AtomicBool::new(false));
    let sd = shutdown.clone();
    let draining = Arc::new(AtomicBool::new(false));
    let dr = draining.clone();
    let accept_stopped = Arc::new(AtomicBool::new(false));
    let accept_stopped_loop = accept_stopped.clone();
    let active_conns = Arc::new(AtomicUsize::new(0));
    let active_for_loop = active_conns.clone();
    let panic_count = Arc::new(AtomicUsize::new(0));
    let panics_for_loop = panic_count.clone();
    let cfg = Arc::new(cfg);

    struct ConnGuard(Arc<AtomicUsize>);
    impl Drop for ConnGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    let join = thread::spawn(move || {
        let mut fd_paused = false;
        while !sd.load(Ordering::Acquire) && !dr.load(Ordering::Acquire) {
            // With the process descriptor budget used up, leave new clients in the kernel
            // backlog instead of accepting them.
            let Some(fd_admission) = super::fd_admission_before_accept(&mut fd_paused) else {
                continue;
            };
            match listener.accept() {
                Ok((stream, _peer)) => {
                    if sd.load(Ordering::Acquire) || dr.load(Ordering::Acquire) {
                        drop(stream);
                        break;
                    }
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_nodelay(true);
                    let current = active_for_loop.fetch_add(1, Ordering::AcqRel);
                    // Create RAII guard IMMEDIATELY so connection slot is ALWAYS released
                    // even if max_connections is exceeded OR `thread::Builder::spawn` fails!
                    let guard = ConnGuard(active_for_loop.clone());
                    let (fd_permit, over_fd_budget) = match fd_admission {
                        super::FdAdmission::Serve(permit) => (permit, false),
                        super::FdAdmission::Refuse(permit) => (permit, true),
                    };
                    if current >= cfg.max_connections || over_fd_budget {
                        if cfg.tls_config.is_none() {
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                            let mut w = io::BufWriter::new(stream);
                            let _ = write_exception(
                                &mut w,
                                CH_ERR_MEMORY_LIMIT_EXCEEDED,
                                "too many concurrent ClickHouse TCP connections",
                            );
                            let _ = w.flush();
                        }
                        drop(guard);
                        continue;
                    }
                    let handler_c = handler.clone();
                    let cfg_c = cfg.clone();
                    let sd_c = sd.clone();
                    let panics_c = panics_for_loop.clone();
                    // Move `guard` into closure; if `spawn` returns `Err`, the closure (and `guard`)
                    // is dropped immediately, releasing the connection slot cleanly!
                    let _ = thread::Builder::new()
                        .name("ch-tcp-conn".into())
                        .spawn(move || {
                            let _guard = guard;
                            let _fd_permit = fd_permit;
                            // One thread per connection: a query waiting for a permit blocks
                            // only this client, so it queues up to the governor timeout.
                            super::set_thread_wait_class(super::WaitClass::PerConnection);
                            if let Err(payload) = std::panic::catch_unwind(
                                std::panic::AssertUnwindSafe(move || {
                                    let _ = handle_connection(stream, handler_c, cfg_c, sd_c);
                                }),
                            ) {
                                panics_c.fetch_add(1, Ordering::AcqRel);
                                let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                                    *s
                                } else if let Some(s) = payload.downcast_ref::<String>() {
                                    s.as_str()
                                } else {
                                    "non-string panic payload"
                                };
                                eprintln!(
                                    "[clickhouse-tcp] server-thread panic in ch-tcp-conn: {msg}"
                                );
                            }
                        });
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(1));
                }
                Err(ref e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    // Transient client reset/abort in listen queue: immediately continue
                    // draining the accept backlog without stalling legitimate callers.
                    continue;
                }
                Err(_) => {
                    if sd.load(Ordering::Acquire) || dr.load(Ordering::Acquire) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(25));
                }
            }
        }
        drop(listener);
        accept_stopped_loop.store(true, Ordering::Release);
    });

    Ok(ClickHouseTcpHandle {
        addr: local_addr,
        shutdown,
        draining,
        accept_stopped,
        active_conns,
        panic_count,
        join: Some(join),
    })
}

// ============================================================================
// Unified Plain / TLS Buffered Transport
// ============================================================================

enum TcpTransport {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ServerConnection, TcpStream>>),
}

impl TcpTransport {
    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            TcpTransport::Plain(s) => s.set_read_timeout(dur),
            TcpTransport::Tls(t) => t.get_ref().set_read_timeout(dur),
        }
    }

    fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            TcpTransport::Plain(s) => s.set_write_timeout(dur),
            TcpTransport::Tls(t) => t.get_ref().set_write_timeout(dur),
        }
    }

    #[cfg(unix)]
    fn raw_fd(&self) -> i32 {
        use std::os::fd::AsRawFd;
        match self {
            TcpTransport::Plain(s) => s.as_raw_fd(),
            TcpTransport::Tls(t) => t.get_ref().as_raw_fd(),
        }
    }
}

impl Read for TcpTransport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            TcpTransport::Plain(s) => s.read(buf),
            TcpTransport::Tls(t) => t.read(buf),
        }
    }
}

impl Write for TcpTransport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            TcpTransport::Plain(s) => s.write(buf),
            TcpTransport::Tls(t) => t.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            TcpTransport::Plain(s) => s.flush(),
            TcpTransport::Tls(t) => t.flush(),
        }
    }
}

/// Single-owner buffered duplex stream supporting both plain TCP and `rustls::StreamOwned`
/// without `TcpStream::try_clone()`.
struct BufferedTransport {
    inner: TcpTransport,
    read_buf: Vec<u8>,
    read_pos: usize,
    read_len: usize,
    write_buf: Vec<u8>,
}

impl BufferedTransport {
    fn new(inner: TcpTransport) -> Self {
        Self {
            inner,
            read_buf: vec![0u8; 64 * 1024],
            read_pos: 0,
            read_len: 0,
            write_buf: Vec::with_capacity(64 * 1024),
        }
    }

    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(dur)
    }

    fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.inner.set_write_timeout(dur)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CancelPoll {
    Pending,
    Cancelled,
    Disconnected,
    OtherBytes,
    Unsupported,
}

trait ClickHouseTransport: Read + Write {
    fn supports_cancel_poll(&self) -> bool {
        false
    }

    #[cfg(unix)]
    fn cancel_poll_raw_fd(&self) -> Option<i32> {
        None
    }

    #[cfg(unix)]
    fn has_buffered_input(&self) -> bool {
        false
    }

    fn poll_client_cancel(&mut self, _timeout: Duration) -> CancelPoll {
        CancelPoll::Unsupported
    }

    fn restore_read_timeout(&self, _timeout: Option<Duration>) {}
}

#[cfg(unix)]
mod unix_cancel_wake {
    use std::ffi::c_void;

    use crate::server::http::poll_sys::{POLLERR, POLLHUP, POLLIN, PollFd, poll_fds};

    unsafe extern "C" {
        fn pipe(fds: *mut i32) -> i32;
        fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
        fn close(fd: i32) -> i32;
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum PollOutcome {
        Done,
        SocketReadable,
        Timeout,
    }

    pub(super) struct WakePipe {
        read_fd: i32,
        write_fd: i32,
    }

    impl WakePipe {
        pub(super) fn new() -> Option<Self> {
            let mut fds = [-1i32; 2];
            // SAFETY: `fds` is a valid 2-element array for POSIX `pipe(2)`.
            if unsafe { pipe(fds.as_mut_ptr()) } == 0 {
                Some(Self {
                    read_fd: fds[0],
                    write_fd: fds[1],
                })
            } else {
                None
            }
        }

        pub(super) fn write_fd(&self) -> i32 {
            self.write_fd
        }

        pub(super) fn wait_ready(&self, sock_fd: i32, timeout_ms: i32) -> PollOutcome {
            let mut fds = [
                PollFd {
                    fd: sock_fd,
                    events: POLLIN,
                    revents: 0,
                },
                PollFd {
                    fd: self.read_fd,
                    events: POLLIN,
                    revents: 0,
                },
            ];
            let Ok(ready) = poll_fds(&mut fds, timeout_ms) else {
                return PollOutcome::Timeout;
            };
            if ready == 0 {
                return PollOutcome::Timeout;
            }
            if (fds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0 {
                return PollOutcome::Done;
            }
            if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0 {
                return PollOutcome::SocketReadable;
            }
            PollOutcome::Timeout
        }
    }

    impl Drop for WakePipe {
        fn drop(&mut self) {
            // SAFETY: `read_fd` and `write_fd` are owned exclusively by this `WakePipe`, which is
            // dropped strictly after the scoped query worker thread has joined.
            unsafe {
                let _ = close(self.read_fd);
                let _ = close(self.write_fd);
            }
        }
    }

    pub(super) fn signal_fd(write_fd: i32) {
        let byte = [1u8];
        // SAFETY: `write_fd` stays open until `WakePipe::drop` after the worker thread joins.
        unsafe {
            let _ = write(write_fd, byte.as_ptr().cast::<c_void>(), 1);
        }
    }
}

impl ClickHouseTransport for BufferedTransport {
    fn supports_cancel_poll(&self) -> bool {
        true
    }

    #[cfg(unix)]
    fn cancel_poll_raw_fd(&self) -> Option<i32> {
        Some(self.inner.raw_fd())
    }

    #[cfg(unix)]
    fn has_buffered_input(&self) -> bool {
        self.read_pos < self.read_len
    }

    fn poll_client_cancel(&mut self, timeout: Duration) -> CancelPoll {
        if self.read_pos < self.read_len {
            if self.read_buf[self.read_pos] == CLIENT_CANCEL as u8 {
                self.read_pos += 1;
                return CancelPoll::Cancelled;
            }
            return CancelPoll::OtherBytes;
        }
        let _ = self.inner.set_read_timeout(Some(timeout));
        match self.inner.read(&mut self.read_buf) {
            Ok(0) => CancelPoll::Disconnected,
            Ok(n) => {
                self.read_pos = 0;
                self.read_len = n;
                if self.read_buf[0] == CLIENT_CANCEL as u8 {
                    self.read_pos = 1;
                    CancelPoll::Cancelled
                } else {
                    CancelPoll::OtherBytes
                }
            }
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                CancelPoll::Pending
            }
            Err(_) => CancelPoll::Disconnected,
        }
    }

    fn restore_read_timeout(&self, timeout: Option<Duration>) {
        let _ = self.inner.set_read_timeout(timeout);
    }
}

impl Read for BufferedTransport {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.read_pos < self.read_len {
            let n = (self.read_len - self.read_pos).min(out.len());
            out[..n].copy_from_slice(&self.read_buf[self.read_pos..self.read_pos + n]);
            self.read_pos += n;
            return Ok(n);
        }
        if out.len() >= self.read_buf.len() {
            return self.inner.read(out);
        }
        let n = self.inner.read(&mut self.read_buf)?;
        self.read_pos = 0;
        self.read_len = n;
        if n == 0 {
            return Ok(0);
        }
        let take = n.min(out.len());
        out[..take].copy_from_slice(&self.read_buf[..take]);
        self.read_pos = take;
        Ok(take)
    }
}

impl Write for BufferedTransport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.write_buf.len() + buf.len() > 64 * 1024 {
            self.flush()?;
            if buf.len() >= 64 * 1024 {
                self.inner.write_all(buf)?;
                return Ok(buf.len());
            }
        }
        self.write_buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.write_buf.is_empty() {
            self.inner.write_all(&self.write_buf)?;
            self.write_buf.clear();
        }
        self.inner.flush()
    }
}

fn accept_tls_with_deadline(
    mut stream: TcpStream,
    tls_cfg: &Arc<RustlsServerConfig>,
    deadline: Instant,
) -> io::Result<TcpTransport> {
    let mut conn = ServerConnection::new(tls_cfg.clone())
        .map_err(|e| io::Error::other(format!("TLS init failed: {e}")))?;
    while conn.is_handshaking() {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TLS pre-login handshake deadline exceeded",
            ));
        }
        let rem = (deadline - now).max(Duration::from_millis(1));
        let _ = stream.set_read_timeout(Some(rem));
        let _ = stream.set_write_timeout(Some(rem));
        if conn.wants_write() {
            conn.write_tls(&mut stream)?;
        }
        if conn.wants_read() {
            let n = conn.read_tls(&mut stream)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "TLS handshake unexpected EOF",
                ));
            }
            conn.process_new_packets()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("TLS error: {e}")))?;
        }
    }
    while conn.wants_write() {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TLS handshake flush deadline exceeded",
            ));
        }
        let rem = (deadline - now).max(Duration::from_millis(1));
        let _ = stream.set_write_timeout(Some(rem));
        conn.write_tls(&mut stream)?;
    }
    Ok(TcpTransport::Tls(Box::new(StreamOwned::new(conn, stream))))
}

// ============================================================================
// Pure-Rust ClickHouse CityHash128 (v1.0.2, bit-exact with ClickHouse C++)
// ============================================================================

const CH_K0: u64 = 0xc3a5_c85c_97cb_3127;
const CH_K1: u64 = 0xb492_b66f_be98_f273;
const CH_K2: u64 = 0x9ae1_6a3b_2f90_404f;
const CH_K3: u64 = 0xc949_d7c7_509e_6557;

#[inline(always)]
fn fetch64(s: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        s[off],
        s[off + 1],
        s[off + 2],
        s[off + 3],
        s[off + 4],
        s[off + 5],
        s[off + 6],
        s[off + 7],
    ])
}

#[inline(always)]
fn fetch32(s: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([s[off], s[off + 1], s[off + 2], s[off + 3]])
}

#[inline(always)]
fn ch_rotate(val: u64, shift: u32) -> u64 {
    if shift == 0 {
        val
    } else {
        val.rotate_right(shift)
    }
}

#[inline(always)]
fn ch_rotate_by_at_least_1(val: u64, shift: u32) -> u64 {
    (val >> (shift & 63)) | (val << (64u32.wrapping_sub(shift) & 63))
}

#[inline(always)]
fn ch_shift_mix(val: u64) -> u64 {
    val ^ (val >> 47)
}

#[inline(always)]
fn hash128_to_64(u: u64, v: u64) -> u64 {
    const K_MUL: u64 = 0x9ddf_ea08_eb38_2d69;
    let mut a = (u ^ v).wrapping_mul(K_MUL);
    a ^= a >> 47;
    let mut b = (v ^ a).wrapping_mul(K_MUL);
    b ^= b >> 47;
    b = b.wrapping_mul(K_MUL);
    b
}

#[inline(always)]
fn hash_len_0_to_16(s: &[u8]) -> u64 {
    let len = s.len();
    if len > 8 {
        let a = fetch64(s, 0);
        let b = fetch64(s, len - 8);
        return hash128_to_64(
            a,
            ch_rotate_by_at_least_1(b.wrapping_add(len as u64), len as u32),
        ) ^ b;
    }
    if len >= 4 {
        let a = fetch32(s, 0) as u64;
        return hash128_to_64(
            (len as u64).wrapping_add(a << 3),
            fetch32(s, len - 4) as u64,
        );
    }
    if len > 0 {
        let a = s[0] as u32;
        let b = s[len >> 1] as u32;
        let c = s[len - 1] as u32;
        let y = a.wrapping_add(b << 8);
        let z = (len as u32).wrapping_add(c << 2);
        return ch_shift_mix((y as u64).wrapping_mul(CH_K2) ^ (z as u64).wrapping_mul(CH_K3))
            .wrapping_mul(CH_K2);
    }
    CH_K2
}

#[inline(always)]
fn weak_hash_len_32_with_seeds_words(
    w: u64,
    x: u64,
    y: u64,
    z: u64,
    mut a: u64,
    mut b: u64,
) -> (u64, u64) {
    a = a.wrapping_add(w);
    b = ch_rotate(b.wrapping_add(a).wrapping_add(z), 21);
    let c = a;
    a = a.wrapping_add(x);
    a = a.wrapping_add(y);
    b = b.wrapping_add(ch_rotate(a, 44));
    (a.wrapping_add(z), b.wrapping_add(c))
}

#[inline(always)]
fn weak_hash_len_32_with_seeds(s: &[u8], off: usize, a: u64, b: u64) -> (u64, u64) {
    weak_hash_len_32_with_seeds_words(
        fetch64(s, off),
        fetch64(s, off + 8),
        fetch64(s, off + 16),
        fetch64(s, off + 24),
        a,
        b,
    )
}

fn city_murmur(s: &[u8], seed: (u64, u64)) -> (u64, u64) {
    let len = s.len();
    let mut a = seed.0;
    let mut b = seed.1;
    let mut c: u64;
    let mut d: u64;
    let l = (len as isize) - 16;
    if l <= 0 {
        a = ch_shift_mix(a.wrapping_mul(CH_K1)).wrapping_mul(CH_K1);
        c = b.wrapping_mul(CH_K1).wrapping_add(hash_len_0_to_16(s));
        d = ch_shift_mix(a.wrapping_add(if len >= 8 { fetch64(s, 0) } else { c }));
    } else {
        c = hash128_to_64(fetch64(s, len - 8).wrapping_add(CH_K1), a);
        d = hash128_to_64(
            b.wrapping_add(len as u64),
            c.wrapping_add(fetch64(s, len - 16)),
        );
        a = a.wrapping_add(d);
        let mut pos = 0usize;
        let mut rem = l;
        loop {
            a ^= ch_shift_mix(fetch64(s, pos).wrapping_mul(CH_K1)).wrapping_mul(CH_K1);
            a = a.wrapping_mul(CH_K1);
            b ^= a;
            c ^= ch_shift_mix(fetch64(s, pos + 8).wrapping_mul(CH_K1)).wrapping_mul(CH_K1);
            c = c.wrapping_mul(CH_K1);
            d ^= c;
            pos += 16;
            rem -= 16;
            if rem <= 0 {
                break;
            }
        }
    }
    a = hash128_to_64(a, c);
    b = hash128_to_64(d, b);
    (a ^ b, hash128_to_64(b, a))
}

fn city_hash_128_with_seed(s: &[u8], seed: (u64, u64)) -> (u64, u64) {
    let mut len = s.len();
    if len < 128 {
        return city_murmur(s, seed);
    }
    let mut v: (u64, u64) = (0, 0);
    let mut w: (u64, u64) = (0, 0);
    let mut x = seed.0;
    let mut y = seed.1;
    let mut z = (len as u64).wrapping_mul(CH_K1);
    v.0 = ch_rotate(y ^ CH_K1, 49)
        .wrapping_mul(CH_K1)
        .wrapping_add(fetch64(s, 0));
    v.1 = ch_rotate(v.0, 42)
        .wrapping_mul(CH_K1)
        .wrapping_add(fetch64(s, 8));
    w.0 = ch_rotate(y.wrapping_add(z), 35)
        .wrapping_mul(CH_K1)
        .wrapping_add(x);
    w.1 = ch_rotate(x.wrapping_add(fetch64(s, 88)), 53).wrapping_mul(CH_K1);

    let mut pos = 0usize;
    loop {
        x = ch_rotate(x.wrapping_add(y).wrapping_add(v.0).wrapping_add(fetch64(s, pos + 16)), 37)
            .wrapping_mul(CH_K1);
        y = ch_rotate(y.wrapping_add(v.1).wrapping_add(fetch64(s, pos + 48)), 42).wrapping_mul(CH_K1);
        x ^= w.1;
        y ^= v.0;
        z = ch_rotate(z ^ w.0, 33);
        v = weak_hash_len_32_with_seeds(s, pos, v.1.wrapping_mul(CH_K1), x.wrapping_add(w.0));
        w = weak_hash_len_32_with_seeds(
            s,
            pos + 32,
            z.wrapping_add(w.1),
            y,
        );
        std::mem::swap(&mut z, &mut x);
        pos += 64;

        x = ch_rotate(x.wrapping_add(y).wrapping_add(v.0).wrapping_add(fetch64(s, pos + 16)), 37)
            .wrapping_mul(CH_K1);
        y = ch_rotate(y.wrapping_add(v.1).wrapping_add(fetch64(s, pos + 48)), 42).wrapping_mul(CH_K1);
        x ^= w.1;
        y ^= v.0;
        z = ch_rotate(z ^ w.0, 33);
        v = weak_hash_len_32_with_seeds(s, pos, v.1.wrapping_mul(CH_K1), x.wrapping_add(w.0));
        w = weak_hash_len_32_with_seeds(
            s,
            pos + 32,
            z.wrapping_add(w.1),
            y,
        );
        std::mem::swap(&mut z, &mut x);
        pos += 64;

        len -= 128;
        if len < 128 {
            break;
        }
    }

    y = y.wrapping_add(ch_rotate(w.0, 37).wrapping_mul(CH_K0).wrapping_add(z));
    x = x.wrapping_add(ch_rotate(v.0.wrapping_add(z), 49).wrapping_mul(CH_K0));

    let end = s.len();
    let mut tail_done = 0usize;
    while tail_done < len {
        tail_done += 32;
        y = ch_rotate(y.wrapping_sub(x), 42)
            .wrapping_mul(CH_K0)
            .wrapping_add(v.1);
        w.0 = w.0.wrapping_add(fetch64(s, end - tail_done + 16));
        x = ch_rotate(x, 49).wrapping_mul(CH_K0).wrapping_add(w.0);
        w.0 = w.0.wrapping_add(v.0);
        v = weak_hash_len_32_with_seeds(s, end - tail_done, v.0, v.1);
    }

    x = hash128_to_64(x, v.0);
    y = hash128_to_64(y, w.0);
    (
        hash128_to_64(x.wrapping_add(v.1), w.1).wrapping_add(y),
        hash128_to_64(x.wrapping_add(w.1), y.wrapping_add(v.1)),
    )
}

/// Pure-Rust ClickHouse CityHash128 (v1.0.2), returning `(first, second)`.
/// On the ClickHouse wire, `first` is written as 8-byte LE followed by `second` as 8-byte LE.
pub fn clickhouse_cityhash128(data: &[u8]) -> (u64, u64) {
    let len = data.len();
    if len >= 16 {
        city_hash_128_with_seed(&data[16..], (fetch64(data, 0) ^ CH_K3, fetch64(data, 8)))
    } else if len >= 8 {
        city_hash_128_with_seed(
            &[],
            (
                fetch64(data, 0) ^ ((len as u64).wrapping_mul(CH_K0)),
                fetch64(data, len - 8) ^ CH_K1,
            ),
        )
    } else {
        city_hash_128_with_seed(data, (CH_K0, CH_K1))
    }
}

// ============================================================================
// ClickHouse LZ4 Compressed Block Framing (using crate::codec::lz4)
// ============================================================================

/// Encode uncompressed block bytes into a ClickHouse LZ4 compressed frame:
/// `[16B CityHash128][1B method=0x82][4B compressed_size_incl_9B_hdr][4B uncompressed_size][LZ4 raw block]`
pub fn encode_clickhouse_lz4_frame(uncompressed: &[u8]) -> Vec<u8> {
    let raw_lz4 = compress_to_raw_lz4_block(uncompressed);
    let comp_size_with_hdr = (9usize + raw_lz4.len()) as u32;
    let uncomp_size = uncompressed.len() as u32;

    let mut body = Vec::with_capacity(9 + raw_lz4.len());
    body.push(COMPRESSION_METHOD_LZ4);
    body.extend_from_slice(&comp_size_with_hdr.to_le_bytes());
    body.extend_from_slice(&uncomp_size.to_le_bytes());
    body.extend_from_slice(&raw_lz4);

    let (h0, h1) = clickhouse_cityhash128(&body);
    let mut frame = Vec::with_capacity(16 + body.len());
    frame.extend_from_slice(&h0.to_le_bytes());
    frame.extend_from_slice(&h1.to_le_bytes());
    frame.extend_from_slice(&body);
    frame
}

/// Produce a standard raw LZ4 block using `crate::codec::lz4::compress` (and a valid
/// literal-only LZ4 raw block when TrajectDB's framed codec chose raw bypass).
fn compress_to_raw_lz4_block(input: &[u8]) -> Vec<u8> {
    if input.is_empty() {
        return Vec::new();
    }
    let framed = traject_lz4::compress(input);
    if framed.first() == Some(&1u8) && framed.len() >= 5 {
        return framed[5..].to_vec();
    }
    // Emit a 100% standard literal-only raw LZ4 block.
    let len = input.len();
    let mut out = Vec::with_capacity(len + len / 255 + 2);
    let lit_nibble = len.min(15) as u8;
    out.push(lit_nibble << 4);
    if len >= 15 {
        let mut rem = len - 15;
        while rem >= 255 {
            out.push(255);
            rem -= 255;
        }
        out.push(rem as u8);
    }
    out.extend_from_slice(input);
    out
}

/// Encode uncompressed block bytes into a ClickHouse ZSTD (`0x90`) compressed frame:
/// `[16B CityHash128][1B method=0x90][4B compressed_size_incl_9B_hdr][4B uncompressed_size][ZSTD frame]`
pub fn encode_clickhouse_zstd_frame(uncompressed: &[u8]) -> Vec<u8> {
    let raw_zstd = zstd::stream::encode_all(uncompressed, 3).unwrap_or_default();
    let comp_size_with_hdr = (9usize + raw_zstd.len()) as u32;
    let uncomp_size = uncompressed.len() as u32;

    let mut body = Vec::with_capacity(9 + raw_zstd.len());
    body.push(COMPRESSION_METHOD_ZSTD);
    body.extend_from_slice(&comp_size_with_hdr.to_le_bytes());
    body.extend_from_slice(&uncomp_size.to_le_bytes());
    body.extend_from_slice(&raw_zstd);

    let (h0, h1) = clickhouse_cityhash128(&body);
    let mut frame = Vec::with_capacity(16 + body.len());
    frame.extend_from_slice(&h0.to_le_bytes());
    frame.extend_from_slice(&h1.to_le_bytes());
    frame.extend_from_slice(&body);
    frame
}

/// Decompress a ClickHouse ZSTD (`0x90`) compressed block payload with strict streaming zip-bomb
/// cap and exact declared-length verification.
fn decompress_zstd_block(
    payload: &[u8],
    uncompressed_size: usize,
    max_uncompressed: usize,
) -> io::Result<Vec<u8>> {
    if uncompressed_size > max_uncompressed {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "ClickHouse ZSTD block uncompressed size {uncompressed_size} exceeds cap {max_uncompressed}"
            ),
        ));
    }
    if uncompressed_size == 0 {
        if payload.is_empty() {
            return Ok(Vec::new());
        }
        let mut dec = zstd::stream::read::Decoder::new(payload).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("ZSTD decode failed: {e}"))
        })?;
        // Strict window cap for declared-empty frames (64 KiB max window prevents 128 MiB windowLog bombs).
        dec.window_log_max(16).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("ZSTD window cap failed: {e}"))
        })?;
        let mut probe = [0u8; 1];
        let n = dec.read(&mut probe).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("ZSTD decode failed: {e}"))
        })?;
        if n != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ClickHouse ZSTD block expanded past declared 0 uncompressed bytes",
            ));
        }
        return Ok(Vec::new());
    }
    let mut dec = zstd::stream::read::Decoder::new(payload).map_err(|e| {
        io::Error::new(io::ErrorKind::InvalidData, format!("ZSTD decode failed: {e}"))
    })?;
    // Cap streaming ZSTD history window to 8 MiB (2^23) BEFORE reading to defeat 10-byte windowLog=27 OOM bombs!
    dec.window_log_max(23).map_err(|e| {
        io::Error::new(io::ErrorKind::InvalidData, format!("ZSTD window cap failed: {e}"))
    })?;
    let cap = uncompressed_size.min(max_uncompressed);
    let mut out = Vec::with_capacity(cap.min(64 * 1024));
    let mut chunk = [0u8; 32 * 1024];
    loop {
        let n = dec.read(&mut chunk).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("ZSTD decode failed: {e}"))
        })?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > cap {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("ClickHouse ZSTD block exceeds cap {cap} (zip-bomb protection)"),
            ));
        }
        out.extend_from_slice(&chunk[..n]);
    }
    if out.len() != uncompressed_size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "ClickHouse ZSTD block length mismatch: expected {uncompressed_size}, got {}",
                out.len()
            ),
        ));
    }
    Ok(out)
}

/// Decompress a raw LZ4 block via `crate::codec::lz4::decompress_bounded` (zero code duplication,
/// full zip-bomb protection).
fn decompress_raw_lz4_block(
    raw_lz4: &[u8],
    uncompressed_size: usize,
    max_uncompressed: usize,
) -> io::Result<Vec<u8>> {
    if uncompressed_size == 0 {
        return Ok(Vec::new());
    }
    if uncompressed_size > max_uncompressed {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "ClickHouse compressed block uncompressed size {uncompressed_size} exceeds cap {max_uncompressed}"
            ),
        ));
    }
    let mut framed = Vec::with_capacity(5 + raw_lz4.len());
    framed.push(1u8); // mode = raw LZ4 block
    framed.extend_from_slice(&(uncompressed_size as u32).to_le_bytes());
    framed.extend_from_slice(raw_lz4);
    traject_lz4::decompress_bounded(&framed, max_uncompressed)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("LZ4 decode failed: {e}")))
}

/// Streaming reader over one or more ClickHouse compressed block frames.
struct CompressedFrameReader<'a, R: Read> {
    inner: &'a mut R,
    buf: Vec<u8>,
    pos: usize,
    max_packet_bytes: usize,
}

impl<'a, R: Read> CompressedFrameReader<'a, R> {
    fn new(inner: &'a mut R, max_packet_bytes: usize) -> Self {
        Self {
            inner,
            buf: Vec::new(),
            pos: 0,
            max_packet_bytes,
        }
    }

    fn read_next_frame(&mut self) -> io::Result<()> {
        let mut checksum_bytes = [0u8; 16];
        self.inner.read_exact(&mut checksum_bytes)?;
        let expected_h0 = u64::from_le_bytes(checksum_bytes[0..8].try_into().unwrap());
        let expected_h1 = u64::from_le_bytes(checksum_bytes[8..16].try_into().unwrap());

        let mut hdr = [0u8; 9];
        self.inner.read_exact(&mut hdr)?;
        let method = hdr[0];
        let comp_size_incl_hdr = u32::from_le_bytes(hdr[1..5].try_into().unwrap()) as usize;
        let uncomp_size = u32::from_le_bytes(hdr[5..9].try_into().unwrap()) as usize;

        if comp_size_incl_hdr < 9 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("ClickHouse compressed block size {comp_size_incl_hdr} < 9"),
            ));
        }
        if comp_size_incl_hdr > self.max_packet_bytes || uncomp_size > self.max_packet_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "ClickHouse compressed block exceeds limit (comp={comp_size_incl_hdr}, uncomp={uncomp_size}, max={})",
                    self.max_packet_bytes
                ),
            ));
        }

        let payload_len = comp_size_incl_hdr - 9;
        let mut full_body = Vec::with_capacity(comp_size_incl_hdr.min(64 * 1024));
        full_body.extend_from_slice(&hdr);
        if payload_len > 0 {
            let mut limited = self.inner.take(payload_len as u64);
            limited.read_to_end(&mut full_body)?;
            if full_body.len() != comp_size_incl_hdr {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated ClickHouse compressed block payload",
                ));
            }
        }

        let (actual_h0, actual_h1) = clickhouse_cityhash128(&full_body);
        if actual_h0 != expected_h0 || actual_h1 != expected_h1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ClickHouse compressed block CityHash128 checksum mismatch",
            ));
        }

        let payload = &full_body[9..];
        let decompressed = match method {
            COMPRESSION_METHOD_LZ4 => {
                decompress_raw_lz4_block(payload, uncomp_size, self.max_packet_bytes)?
            }
            COMPRESSION_METHOD_ZSTD => {
                decompress_zstd_block(payload, uncomp_size, self.max_packet_bytes)?
            }
            COMPRESSION_METHOD_NONE => {
                if payload.len() != uncomp_size {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ClickHouse uncompressed block length mismatch",
                    ));
                }
                payload.to_vec()
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported ClickHouse compression method 0x{other:02x}"),
                ));
            }
        };

        self.buf = decompressed;
        self.pos = 0;
        Ok(())
    }
}

impl<R: Read> Read for CompressedFrameReader<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.buf.len() {
            self.read_next_frame()?;
            if self.buf.is_empty() {
                return Ok(0);
            }
        }
        let avail = self.buf.len() - self.pos;
        let n = avail.min(out.len());
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

// ============================================================================
// Wire Primitives (LEB128 Varints, Strings, Fixed-Width LE)
// ============================================================================

pub fn write_varint<W: Write>(w: &mut W, mut v: u64) -> io::Result<()> {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        w.write_all(&[byte])?;
        if v == 0 {
            return Ok(());
        }
    }
}

pub fn read_varint<R: Read>(r: &mut R) -> io::Result<u64> {
    let mut res = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let mut b = [0u8; 1];
        r.read_exact(&mut b)?;
        let val = (b[0] & 0x7f) as u64;
        if shift == 63 && val > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "varint overflow (>64 bits)",
            ));
        }
        res |= val << shift;
        if (b[0] & 0x80) == 0 {
            return Ok(res);
        }
        shift += 7;
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "varint exceeded 10 bytes",
    ))
}

pub fn write_ch_bytes<W: Write>(w: &mut W, bytes: &[u8]) -> io::Result<()> {
    write_varint(w, bytes.len() as u64)?;
    w.write_all(bytes)
}

pub fn write_ch_string<W: Write>(w: &mut W, s: &str) -> io::Result<()> {
    write_ch_bytes(w, s.as_bytes())
}

/// Decode a single ClickHouse compressed block frame (CityHash128 + LZ4/ZSTD/None) with bounded size.
/// Useful for direct protocol verification and adversarial binary fuzzing.
pub fn decode_clickhouse_lz4_frame(frame: &[u8], max_bytes: usize) -> io::Result<Vec<u8>> {
    decode_clickhouse_compressed_frame(frame, max_bytes)
}

/// Decode a single ClickHouse compressed block frame (`0x82` LZ4, `0x90` ZSTD, or `0x02` NONE)
/// with CityHash128 verification and bounded zip-bomb cap.
pub fn decode_clickhouse_compressed_frame(frame: &[u8], max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut cursor = io::Cursor::new(frame);
    let mut reader = CompressedFrameReader::new(&mut cursor, max_bytes);
    reader.read_next_frame()?;
    Ok(reader.buf)
}

/// Decode a raw `Client::Data` block directly through the server's bounded block decoder.
/// Returns `(num_columns, num_rows)` on success; useful for direct adversarial fuzzing.
pub fn decode_raw_client_block_for_fuzz(
    bytes: &[u8],
    rev: u64,
    compression: bool,
    max_packet_bytes: usize,
) -> io::Result<(usize, usize)> {
    let mut cfg = ClickHouseTcpConfig::new("127.0.0.1:0");
    cfg.max_packet_bytes = max_packet_bytes;
    cfg.max_query_decoded_bytes = max_packet_bytes;
    let mut budget = DecodeBudget::new(max_packet_bytes, MAX_ELEMENTS_PER_BLOCK);
    let mut cursor = io::Cursor::new(bytes);
    let blk = read_client_data_packet(&mut cursor, rev, compression, true, &cfg, &mut budget)?;
    Ok((blk.num_columns, blk.num_rows))
}

/// Public wrapper around the server's ISO-8601 timestamp parser for direct fuzz testing.
pub fn parse_iso8601_timestamp_ns(s: &str) -> Option<i64> {
    parse_iso8601_to_ns(s)
}

/// Read exactly `len` bytes without upfront multi-MB heap allocation on truncated streams.
fn read_exact_incremental<R: Read>(r: &mut R, len: usize) -> io::Result<Vec<u8>> {
    if len == 0 {
        return Ok(Vec::new());
    }
    if len <= 64 * 1024 {
        let mut buf = vec![0u8; len];
        r.read_exact(&mut buf)?;
        return Ok(buf);
    }
    let mut buf = Vec::with_capacity(64 * 1024);
    let mut limited = r.take(len as u64);
    limited.read_to_end(&mut buf)?;
    if buf.len() != len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("truncated stream: expected {len} bytes, got {}", buf.len()),
        ));
    }
    Ok(buf)
}

pub fn read_ch_bytes<R: Read>(r: &mut R, max_len: usize) -> io::Result<Vec<u8>> {
    let raw_len = read_varint(r)?;
    let len = usize::try_from(raw_len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("string/bytes length {raw_len} overflows usize"),
        )
    })?;
    if len > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("string/bytes length {len} exceeds cap {max_len}"),
        ));
    }
    read_exact_incremental(r, len)
}

pub fn read_ch_string<R: Read>(r: &mut R, max_len: usize) -> io::Result<String> {
    let bytes = read_ch_bytes(r, max_len)?;
    String::from_utf8(bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("invalid UTF-8: {e}")))
}

#[inline]
fn read_u8<R: Read>(r: &mut R) -> io::Result<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    Ok(b[0])
}

#[inline]
fn read_i8<R: Read>(r: &mut R) -> io::Result<i8> {
    Ok(read_u8(r)? as i8)
}

#[inline]
fn read_u16_le<R: Read>(r: &mut R) -> io::Result<u16> {
    let mut b = [0u8; 2];
    r.read_exact(&mut b)?;
    Ok(u16::from_le_bytes(b))
}

#[inline]
fn read_i16_le<R: Read>(r: &mut R) -> io::Result<i16> {
    let mut b = [0u8; 2];
    r.read_exact(&mut b)?;
    Ok(i16::from_le_bytes(b))
}

#[inline]
fn read_u32_le<R: Read>(r: &mut R) -> io::Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

#[inline]
fn read_i32_le<R: Read>(r: &mut R) -> io::Result<i32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(i32::from_le_bytes(b))
}

#[inline]
fn read_u64_le<R: Read>(r: &mut R) -> io::Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

#[inline]
fn read_i64_le<R: Read>(r: &mut R) -> io::Result<i64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(i64::from_le_bytes(b))
}

#[inline]
fn read_f32_le<R: Read>(r: &mut R) -> io::Result<f32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(f32::from_le_bytes(b))
}

#[inline]
fn read_f64_le<R: Read>(r: &mut R) -> io::Result<f64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(f64::from_le_bytes(b))
}

fn write_exception<W: Write>(w: &mut W, code: i32, message: &str) -> io::Result<()> {
    write_varint(w, SERVER_EXCEPTION)?;
    w.write_all(&code.to_le_bytes())?;
    write_ch_string(w, "DB::Exception")?;
    let formatted = format!("Code: {code}. DB::Exception: {message}");
    write_ch_string(w, &formatted)?;
    write_ch_string(w, "")?; // stack_trace
    w.write_all(&[0u8])?; // has_nested = false
    Ok(())
}

struct ProgressStats {
    rows: u64,
    bytes: u64,
    total_rows: u64,
    written_rows: u64,
    written_bytes: u64,
    elapsed_ns: u64,
}

fn write_progress<W: Write>(w: &mut W, rev: u64, p: ProgressStats) -> io::Result<()> {
    write_varint(w, SERVER_PROGRESS)?;
    write_varint(w, p.rows)?;
    write_varint(w, p.bytes)?;
    if rev >= REV_TOTAL_ROWS_IN_PROGRESS {
        write_varint(w, p.total_rows)?;
    }
    if rev >= REV_CLIENT_WRITE_INFO {
        write_varint(w, p.written_rows)?;
        write_varint(w, p.written_bytes)?;
    }
    if rev >= REV_SERVER_QUERY_TIME_IN_PROGRESS {
        write_varint(w, p.elapsed_ns)?;
    }
    Ok(())
}

fn write_profile_info<W: Write>(
    w: &mut W,
    rows: u64,
    blocks: u64,
    bytes: u64,
) -> io::Result<()> {
    write_varint(w, SERVER_PROFILE_INFO)?;
    write_varint(w, rows)?;
    write_varint(w, blocks)?;
    write_varint(w, bytes)?;
    w.write_all(&[0u8])?; // applied_limit
    write_varint(w, rows)?; // rows_before_limit
    w.write_all(&[0u8])?; // calculated_rows_before_limit
    Ok(())
}

/// Column header of a `Server::ProfileEvents` block (upstream `ProfileEvents::getSampleBlock`).
/// `clickhouse-client` checks every ProfileEvents block against this header, even with 0 rows,
/// and fails the query with code 102 when the block has no columns.
fn profile_events_header() -> [(String, ChType); 6] {
    [
        ("host_name".to_string(), ChType::String),
        ("current_time".to_string(), ChType::DateTime),
        ("thread_id".to_string(), ChType::UInt64),
        (
            "type".to_string(),
            ChType::Enum8(vec![("increment".into(), 1), ("gauge".into(), 2)]),
        ),
        ("name".to_string(), ChType::String),
        ("value".to_string(), ChType::Int64),
    ]
}

fn write_empty_profile_events<W: Write>(w: &mut W, rev: u64) -> io::Result<()> {
    write_varint(w, SERVER_PROFILE_EVENTS)?;
    if rev >= REV_TEMPORARY_TABLES {
        write_ch_string(w, "")?;
    }
    // ProfileEvents blocks are ALWAYS uncompressed on the wire.
    write_block_uncompressed(w, rev, &profile_events_header(), &[])
}

fn write_end_of_stream<W: Write>(w: &mut W) -> io::Result<()> {
    write_varint(w, SERVER_END_OF_STREAM)
}

/// Finish a streaming INSERT. A Progress packet carrying the written totals is sent only to
/// clients at or above `REV_PROFILE_EVENTS_IN_INSERT`, the same revision that gates the
/// ProfileEvents packets sent during the INSERT; older drivers expect EndOfStream right after
/// their terminal data block.
fn write_insert_completion<W: Write>(
    w: &mut W,
    rev: u64,
    written_rows: u64,
    written_bytes: u64,
    elapsed_ns: u64,
) -> io::Result<()> {
    if rev >= REV_PROFILE_EVENTS_IN_INSERT {
        write_progress(
            w,
            rev,
            ProgressStats {
                rows: 0,
                bytes: 0,
                total_rows: 0,
                written_rows,
                written_bytes,
                elapsed_ns,
            },
        )?;
    }
    write_end_of_stream(w)
}

// ============================================================================
// Session & Connection Handler
// ============================================================================

static NEXT_CH_TCP_SESSION_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

struct SessionState {
    session_id: String,
    rev: u64,
    database: String,
    quota_key: String,
    /// Stored per connection ONLY for live re-authorization on every query (never logged!).
    supplied_key: Option<String>,
    principal: AuthenticatedPrincipal,
    /// Per-connection ClickHouse `readonly` mode latched via `SET readonly = 1|2`.
    readonly: crate::server::ch_http_format::ClickHouseReadOnlyMode,
}

struct ChSessionCleanupGuard {
    handler: Arc<dyn ClickHouseTcpHandler>,
    session_id: String,
}

impl Drop for ChSessionCleanupGuard {
    fn drop(&mut self) {
        self.handler.on_session_close(&self.session_id);
    }
}

fn handle_connection(
    stream: TcpStream,
    handler: Arc<dyn ClickHouseTcpHandler>,
    cfg: Arc<ClickHouseTcpConfig>,
    shutdown: Arc<AtomicBool>,
) -> io::Result<()> {
    // Enforce ONE strict overall pre-login handshake deadline across TLS + Hello + Addendum
    // to prevent pre-auth slow-loris / stalled-socket exhaustion!
    let handshake_deadline = Instant::now() + cfg.handshake_timeout;

    let transport = if let Some(ref tls_cfg) = cfg.tls_config {
        accept_tls_with_deadline(stream, tls_cfg, handshake_deadline)?
    } else {
        TcpTransport::Plain(stream)
    };
    let mut io = BufferedTransport::new(transport);

    let set_handshake_rem = |io: &BufferedTransport| -> io::Result<()> {
        let now = Instant::now();
        if now >= handshake_deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "pre-login handshake deadline exceeded",
            ));
        }
        let rem = (handshake_deadline - now).max(Duration::from_millis(1));
        let _ = io.set_read_timeout(Some(rem));
        let _ = io.set_write_timeout(Some(rem));
        Ok(())
    };
    set_handshake_rem(&io)?;

    // 1. Handshake: expect Client::Hello (0)
    let first_pkt = match read_varint(&mut io) {
        Ok(p) => p,
        Err(ref e) if e.kind() == io::ErrorKind::InvalidData => {
            let _ = write_exception(&mut io, CH_ERR_CORRUPTED_DATA, &e.to_string());
            let _ = io.flush();
            return Ok(());
        }
        Err(_) => return Ok(()),
    };
    if first_pkt != CLIENT_HELLO {
        let _ = write_exception(
            &mut io,
            CH_ERR_UNEXPECTED_PACKET,
            &format!("expected Client::Hello (0), got packet {first_pkt}"),
        );
        let _ = io.flush();
        return Ok(());
    }

    let hello_res = (|| -> io::Result<(u64, String, String, String)> {
        set_handshake_rem(&io)?;
        let _client_name = read_ch_string(&mut io, MAX_HELLO_FIELD_BYTES)?;
        let _client_ver_major = read_varint(&mut io)?;
        let _client_ver_minor = read_varint(&mut io)?;
        let client_rev = read_varint(&mut io)?;
        let database = read_ch_string(&mut io, MAX_HELLO_FIELD_BYTES)?;
        let user = read_ch_string(&mut io, MAX_HELLO_FIELD_BYTES)?;
        let password = read_ch_string(&mut io, MAX_HELLO_FIELD_BYTES)?;
        Ok((client_rev, database, user, password))
    })();

    let (client_rev, database, user, password) = match hello_res {
        Ok(v) => v,
        Err(e) => {
            send_io_error_exception(&mut io, &e);
            return Ok(());
        }
    };

    if client_rev < MIN_TCP_PROTOCOL_VERSION {
        let _ = write_exception(
            &mut io,
            CH_ERR_BAD_ARGUMENTS,
            &format!(
                "unsupported ClickHouse protocol revision {client_rev}, minimum is {MIN_TCP_PROTOCOL_VERSION}"
            ),
        );
        let _ = io.flush();
        return Ok(());
    }
    let negotiated_rev = client_rev.min(SERVER_TCP_PROTOCOL_VERSION);

    // 2. Real RBAC Authentication (matching HTTP Basic auth semantics).
    // NEVER echo or log raw `user` or `password` strings because API keys may be sent in either field!
    let supplied_key: Option<String> = if !password.is_empty() {
        Some(password)
    } else if !user.is_empty() {
        Some(user)
    } else {
        None
    };

    let principal = match handler.authenticate(supplied_key.as_deref()) {
        Ok(p) => {
            if let Err(msg) = handler.audit_auth_success(&p, &database, negotiated_rev) {
                let _ = write_exception(&mut io, CH_ERR_AUDIT_WRITE_FAILED, &msg);
                let _ = io.flush();
                return Ok(());
            }
            p
        }
        Err(HttpAuthFailure::Unauthorized(msg))
        | Err(HttpAuthFailure::Forbidden(msg))
        | Err(HttpAuthFailure::Unavailable(msg)) => {
            let _ = write_exception(
                &mut io,
                CH_ERR_AUTHENTICATION_FAILED,
                &format!("Authentication failed: {msg}"),
            );
            let _ = io.flush();
            return Ok(());
        }
    };

    // Check the catalog after authentication, before accepting the connection.
    let database = if database.is_empty() {
        "default".to_string()
    } else if database.eq_ignore_ascii_case("default") || database.eq_ignore_ascii_case("system") {
        database
    } else {
        let Ok(name) = crate::engine::validate_database_name(&database) else {
            write_exception(&mut io, CH_ERR_UNKNOWN_DATABASE, "Invalid database name (UNKNOWN_DATABASE)")?;
            io.flush()?;
            return Ok(());
        };
        match handler.database_exists(&name, &principal) {
            Ok(true) => name,
            Ok(false) => {
                write_exception(
                    &mut io,
                    CH_ERR_UNKNOWN_DATABASE,
                    &format!("Database '{name}' does not exist (UNKNOWN_DATABASE)"),
                )?;
                io.flush()?;
                return Ok(());
            }
            Err(err) => {
                write_exception(&mut io, map_db_error_to_clickhouse_code(&err), &err.to_string())?;
                io.flush()?;
                return Ok(());
            }
        }
    };

    // 3. Send Server::Hello (0) with revision-gated fields
    set_handshake_rem(&io)?;
    write_varint(&mut io, SERVER_HELLO)?;
    write_ch_string(&mut io, &cfg.server_name)?;
    write_varint(&mut io, SERVER_VERSION_MAJOR)?;
    write_varint(&mut io, SERVER_VERSION_MINOR)?;
    write_varint(&mut io, negotiated_rev)?;
    if negotiated_rev >= REV_SERVER_TIMEZONE {
        write_ch_string(&mut io, &cfg.timezone)?;
    }
    if negotiated_rev >= REV_SERVER_DISPLAY_NAME {
        write_ch_string(&mut io, &cfg.server_display_name)?;
    }
    if negotiated_rev >= REV_VERSION_PATCH {
        write_varint(&mut io, SERVER_VERSION_PATCH)?;
    }
    io.flush()?;

    // 4. Addendum (ClickHouse wire protocol >= 54458 sends bare quota_key string right after Hello)
    let mut quota_key = String::new();
    if negotiated_rev >= REV_ADDENDUM {
        set_handshake_rem(&io)?;
        match read_ch_string(&mut io, MAX_HELLO_FIELD_BYTES) {
            Ok(qk) => quota_key = qk,
            Err(e) => {
                send_io_error_exception(&mut io, &e);
                return Ok(());
            }
        }
    }

    let conn_session_id = format!(
        "chtcp-{}",
        NEXT_CH_TCP_SESSION_ID.fetch_add(1, Ordering::Relaxed)
    );
    let _session_cleanup = ChSessionCleanupGuard {
        handler: Arc::clone(&handler),
        session_id: conn_session_id.clone(),
    };
    let mut session = SessionState {
        session_id: conn_session_id,
        rev: negotiated_rev,
        database,
        quota_key,
        supplied_key,
        principal,
        readonly: crate::server::ch_http_format::ClickHouseReadOnlyMode::Off,
    };

    let _ = io.set_write_timeout(Some(cfg.write_timeout));

    // 5. Main packet loop
    let mut last_activity = Instant::now();
    // Use short read timeout polling so shutdown is promptly observed while idle.
    let _ = io.set_read_timeout(Some(Duration::from_millis(250)));

    while !shutdown.load(Ordering::Acquire) {
        let pkt = match read_varint(&mut io) {
            Ok(p) => {
                last_activity = Instant::now();
                p
            }
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                if last_activity.elapsed() >= cfg.idle_timeout {
                    break;
                }
                continue;
            }
            Err(ref e)
                if e.kind() == io::ErrorKind::UnexpectedEof
                    || e.kind() == io::ErrorKind::ConnectionReset
                    || e.kind() == io::ErrorKind::BrokenPipe =>
            {
                break;
            }
            Err(e) => {
                send_io_error_exception(&mut io, &e);
                break;
            }
        };

        // Restore full read timeout while processing an active packet.
        let _ = io.set_read_timeout(Some(cfg.read_timeout));

        let step_res: io::Result<bool> = match pkt {
            CLIENT_PING => {
                write_varint(&mut io, SERVER_PONG)?;
                io.flush()?;
                Ok(true)
            }
            CLIENT_CANCEL => {
                // Idle cancel is a no-op.
                Ok(true)
            }
            CLIENT_ADDENDUM => {
                session.quota_key = read_ch_string(&mut io, MAX_HELLO_FIELD_BYTES)?;
                Ok(true)
            }
            CLIENT_TABLES_STATUS_REQUEST => {
                let count = read_varint(&mut io)? as usize;
                if count > MAX_TABLES_STATUS_COUNT {
                    // Reject cleanly and close connection — NEVER partially drain & desync stream!
                    write_exception(
                        &mut io,
                        CH_ERR_BAD_ARGUMENTS,
                        &format!(
                            "TablesStatusRequest table count {count} exceeds cap {MAX_TABLES_STATUS_COUNT}"
                        ),
                    )?;
                    io.flush()?;
                    Ok(false)
                } else {
                    for _ in 0..count {
                        let _db = read_ch_string(&mut io, MAX_COLUMN_NAME_BYTES)?;
                        let _tbl = read_ch_string(&mut io, MAX_COLUMN_NAME_BYTES)?;
                    }
                    write_varint(&mut io, SERVER_TABLES_STATUS_RESPONSE)?;
                    write_varint(&mut io, 0)?;
                    io.flush()?;
                    Ok(true)
                }
            }
            CLIENT_DATA => {
                // Reject unexpected Client::Data outside INSERT BEFORE draining any bytes!
                if !session.principal.can_write {
                    write_exception(
                        &mut io,
                        CH_ERR_ACCESS_DENIED,
                        "role lacks WRITE privilege for Client::Data packet",
                    )?;
                } else {
                    write_exception(
                        &mut io,
                        CH_ERR_UNEXPECTED_PACKET,
                        "unexpected Client::Data packet outside INSERT query",
                    )?;
                }
                io.flush()?;
                Ok(false)
            }
            CLIENT_QUERY => handle_query_packet_with_shutdown(
                &mut io,
                handler.as_ref(),
                &mut session,
                &cfg,
                Some(&shutdown),
            ),
            other => {
                write_exception(
                    &mut io,
                    CH_ERR_UNEXPECTED_PACKET,
                    &format!("unexpected client packet type {other}"),
                )?;
                io.flush()?;
                Ok(false)
            }
        };

        match step_res {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => {
                send_io_error_exception(&mut io, &e);
                break;
            }
        }

        let _ = io.set_read_timeout(Some(Duration::from_millis(250)));
    }

    Ok(())
}

fn send_io_error_exception<W: Write>(w: &mut W, err: &io::Error) {
    let code = match err.kind() {
        io::ErrorKind::PermissionDenied => CH_ERR_ACCESS_DENIED,
        io::ErrorKind::TimedOut => CH_ERR_TIMEOUT_EXCEEDED,
        io::ErrorKind::InvalidData => {
            let msg = err.to_string().to_ascii_lowercase();
            if msg.contains("exceeds cap")
                || msg.contains("exceeds element cap")
                || msg.contains("exceeds remaining cap")
                || msg.contains("budget")
                || msg.contains("too large")
            {
                CH_ERR_MEMORY_LIMIT_EXCEEDED
            } else {
                CH_ERR_CORRUPTED_DATA
            }
        }
        _ => return,
    };
    let _ = write_exception(w, code, &err.to_string());
    let _ = w.flush();
}

// ============================================================================
// Client::Query Parsing & Dispatch
// ============================================================================

struct ParsedQueryPacket {
    #[allow(dead_code)]
    query_id: String,
    settings: BTreeMap<String, String>,
    compression: bool,
    query: String,
    parameters: BTreeMap<String, String>,
}

fn read_query_packet<R: Read>(
    r: &mut R,
    rev: u64,
    cfg: &ClickHouseTcpConfig,
) -> io::Result<ParsedQueryPacket> {
    let max_str = DEFAULT_MAX_STRING_BYTES.min(cfg.max_packet_bytes);
    let query_id = read_ch_string(r, MAX_HELLO_FIELD_BYTES)?;

    if rev >= REV_CLIENT_INFO {
        let query_kind = read_u8(r)?;
        if query_kind != 0 {
            let _initial_user = read_ch_string(r, MAX_HELLO_FIELD_BYTES)?;
            let _initial_query_id = read_ch_string(r, MAX_HELLO_FIELD_BYTES)?;
            let _initial_address = read_ch_string(r, MAX_HELLO_FIELD_BYTES)?;
            if rev >= REV_INITIAL_QUERY_START_TIME {
                let _initial_start_us = read_u64_le(r)?;
            }
            let _interface = read_u8(r)?;
            let _os_user = read_ch_string(r, MAX_HELLO_FIELD_BYTES)?;
            let _client_hostname = read_ch_string(r, MAX_HELLO_FIELD_BYTES)?;
            let _client_name = read_ch_string(r, MAX_HELLO_FIELD_BYTES)?;
            let _ver_major = read_varint(r)?;
            let _ver_minor = read_varint(r)?;
            let _client_rev = read_varint(r)?;
            if rev >= REV_QUOTA_KEY_IN_CLIENT_INFO {
                let _quota_key = read_ch_string(r, MAX_HELLO_FIELD_BYTES)?;
            }
            if rev >= REV_DISTRIBUTED_DEPTH {
                let _distributed_depth = read_varint(r)?;
            }
            if rev >= REV_VERSION_PATCH {
                let _ver_patch = read_varint(r)?;
            }
            if rev >= REV_OPENTELEMETRY {
                let has_otel = read_u8(r)?;
                if has_otel != 0 {
                    let mut trace_id = [0u8; 16];
                    r.read_exact(&mut trace_id)?;
                    let _span_id = read_u64_le(r)?;
                    let _tracestate = read_ch_string(r, MAX_HELLO_FIELD_BYTES)?;
                    let _trace_flags = read_u8(r)?;
                }
            }
            if rev >= REV_PARALLEL_REPLICAS {
                let _collab = read_varint(r)?;
                let _count_replicas = read_varint(r)?;
                let _curr_replica = read_varint(r)?;
            }
        }
    }

    // Query settings
    let settings = read_settings_map(r, rev >= REV_SETTINGS_AS_STRINGS, max_str)?;

    if rev >= REV_INTERSERVER_SECRET {
        let _secret = read_ch_string(r, MAX_HELLO_FIELD_BYTES)?;
    }

    let _stage = read_varint(r)?;
    let compression = read_varint(r)? != 0;
    let query = read_ch_string(r, max_str)?;

    // Server-side query parameters (rev >= 54459) — always serialized as string settings
    let parameters = if rev >= REV_PARAMETERS {
        read_settings_map(r, true, max_str)?
    } else {
        BTreeMap::new()
    };

    Ok(ParsedQueryPacket {
        query_id,
        settings,
        compression,
        query,
        parameters,
    })
}

fn read_settings_map<R: Read>(
    r: &mut R,
    as_strings: bool,
    max_str: usize,
) -> io::Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    let mut total_bytes = 0usize;
    for _ in 0..4096 {
        let name = read_ch_string(r, MAX_COLUMN_NAME_BYTES)?;
        if name.is_empty() {
            return Ok(map);
        }
        let val = if as_strings {
            let _flags = read_varint(r)?;
            read_ch_string(r, max_str.saturating_sub(total_bytes))?
        } else {
            // Legacy binary settings (rev < 54429): handle common integer/bool/string types.
            match name.as_str() {
                "max_threads"
                | "max_block_size"
                | "max_insert_block_size"
                | "max_execution_time"
                | "connect_timeout"
                | "receive_timeout"
                | "send_timeout"
                | "priority"
                | "max_memory_usage"
                | "max_rows_to_read"
                | "max_result_rows"
                | "extremes"
                | "use_uncompressed_cache"
                | "replace_running_query"
                | "readonly"
                | "allow_ddl" => read_varint(r)?.to_string(),
                _ => read_ch_string(r, max_str.saturating_sub(total_bytes))?,
            }
        };
        total_bytes = total_bytes.saturating_add(name.len() + val.len());
        if total_bytes > max_str {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "query settings/parameters exceed byte cap",
            ));
        }
        map.insert(name, val);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "query settings/parameters exceeded 4096 entries without terminator",
    ))
}

fn drain_external_tables<R: Read>(
    r: &mut R,
    rev: u64,
    compression: bool,
    allow_non_empty: bool,
    cfg: &ClickHouseTcpConfig,
    budget: &mut DecodeBudget,
) -> io::Result<bool> {
    // Standard ClickHouse Native TCP protocol ALWAYS sends external table blocks terminated by
    // an empty Client::Data (2) block (0 cols, 0 rows) immediately after Client::Query (1).
    const MAX_EXTERNAL_TABLE_BLOCKS: usize = 128;
    for _ in 0..MAX_EXTERNAL_TABLE_BLOCKS {
        let pkt = read_varint(r)?;
        match pkt {
            CLIENT_DATA => {
                let blk = read_client_data_packet(
                    r,
                    rev,
                    compression,
                    allow_non_empty,
                    cfg,
                    budget,
                )?;
                if blk.num_columns == 0 && blk.num_rows == 0 {
                    return Ok(false);
                }
            }
            CLIENT_CANCEL => return Ok(true),
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("expected Client::Data (external tables) after Query, got {other}"),
                ));
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "external tables stream exceeded maximum block count without empty terminator",
    ))
}

/// Returns `Ok(true)` to keep the connection open, `Ok(false)` to close cleanly (e.g. auth revoked).
#[cfg(test)]
fn handle_query_packet<RW: ClickHouseTransport>(
    io: &mut RW,
    handler: &dyn ClickHouseTcpHandler,
    session: &mut SessionState,
    cfg: &ClickHouseTcpConfig,
) -> io::Result<bool> {
    handle_query_packet_with_shutdown(io, handler, session, cfg, None)
}

/// Returns `Ok(true)` to keep the connection open, `Ok(false)` to close cleanly (e.g. auth revoked).
fn handle_query_packet_with_shutdown<RW: ClickHouseTransport>(
    io: &mut RW,
    handler: &dyn ClickHouseTcpHandler,
    session: &mut SessionState,
    cfg: &ClickHouseTcpConfig,
    shutdown: Option<&AtomicBool>,
) -> io::Result<bool> {
    let start = Instant::now();
    let parsed = read_query_packet(io, session.rev, cfg)?;

    // Live per-query re-authorization: revoked keys, dropped roles, and privilege/RLS changes
    // take effect IMMEDIATELY on the very next query!
    match handler.authenticate(session.supplied_key.as_deref()) {
        Ok(fresh_principal) => {
            session.principal = fresh_principal;
        }
        Err(HttpAuthFailure::Unauthorized(msg))
        | Err(HttpAuthFailure::Forbidden(msg))
        | Err(HttpAuthFailure::Unavailable(msg)) => {
            write_exception(
                io,
                CH_ERR_AUTHENTICATION_FAILED,
                &format!("Authentication failed: {msg}"),
            )?;
            io.flush()?;
            return Ok(false);
        }
    }

    // Per-query total decoded byte budget (prevents multi-block OOM amplification).
    let mut query_budget = DecodeBudget::new(
        cfg.max_query_decoded_bytes.min(cfg.max_packet_bytes),
        MAX_ELEMENTS_PER_BLOCK,
    );

    // Drain external tables stream (terminated by empty Client::Data block).
    // Read-only callers are rejected BEFORE decoding non-empty Client::Data columns!
    let cancelled = drain_external_tables(
        io,
        session.rev,
        parsed.compression,
        session.principal.can_write,
        cfg,
        &mut query_budget,
    )?;
    if cancelled {
        write_exception(io, CH_ERR_QUERY_WAS_CANCELLED, "Query was cancelled")?;
        io.flush()?;
        return Ok(true);
    }

    let raw_sql = parsed.query.trim();
    if raw_sql.is_empty() {
        write_exception(io, CH_ERR_SYNTAX_ERROR, "empty SQL query")?;
        io.flush()?;
        return Ok(true);
    }

    // A superuser span write's `lww_scope` is honoured over HTTP only. Every handler, single
    // node and coordinator alike, dispatches through here, so refuse a query that sets it instead
    // of storing its rows without the scope.
    if query_sets_lww_scope(&parsed.settings, raw_sql) {
        write_exception(io, CH_ERR_BAD_ARGUMENTS, LWW_SCOPE_NATIVE_TCP_REFUSAL)?;
        io.flush()?;
        return Ok(true);
    }

    // Enforce ClickHouse `readonly=1` / `readonly=2` from connection session state, Query packet
    // settings, and inline `SETTINGS` clauses.
    use crate::server::ch_http_format::{
        apply_inline_settings_readonly, check_clickhouse_readonly_sql,
        parse_clickhouse_set_statement, ClickHouseReadOnlyMode, ParsedClickHouseSet,
    };
    let mut query_ro = ClickHouseReadOnlyMode::Off;
    let mut explicit_query_ro = false;
    for (k, v) in &parsed.settings {
        if k.trim().eq_ignore_ascii_case("readonly") {
            let parsed_mode = match ClickHouseReadOnlyMode::parse_value(v) {
                Ok(m) => m,
                Err(msg) => {
                    write_exception(io, CH_ERR_BAD_ARGUMENTS, &msg)?;
                    io.flush()?;
                    return Ok(true);
                }
            };
            query_ro = query_ro.strictest(parsed_mode);
            explicit_query_ro = true;
        }
    }
    if session.readonly.is_active() && explicit_query_ro && query_ro != session.readonly {
        write_exception(
            io,
            CH_ERR_READONLY,
            "Cannot modify 'readonly' setting in read-only mode (READONLY)",
        )?;
        io.flush()?;
        return Ok(true);
    }
    let mut effective_ro = session.readonly.strictest(query_ro);

    let (_, _, trailing_settings) =
        crate::server::routes::strip_trailing_clickhouse_format_and_settings(raw_sql);
    effective_ro = match apply_inline_settings_readonly(effective_ro, &trailing_settings) {
        Ok(m) => m,
        Err((_, code, msg)) => {
            write_exception(io, code, &msg)?;
            io.flush()?;
            return Ok(true);
        }
    };

    // Check streaming `INSERT INTO <table> [(cols)] VALUES | FORMAT <name>` BEFORE param
    // substitution. The client sends the rows as Native blocks whatever the format name is.
    if let Some(insert_spec) = parse_streaming_insert(raw_sql) {
        if let Some(inline_ro_raw) = query_inline_readonly_setting(raw_sql) {
            match ClickHouseReadOnlyMode::parse_value(&inline_ro_raw) {
                Ok(m) => effective_ro = effective_ro.strictest(m),
                Err(msg) => {
                    write_exception(io, CH_ERR_BAD_ARGUMENTS, &msg)?;
                    io.flush()?;
                    return Ok(true);
                }
            }
        }
        if effective_ro.is_active() {
            write_exception(
                io,
                CH_ERR_READONLY,
                "Cannot execute INSERT query in read-only mode (READONLY)",
            )?;
            io.flush()?;
            return Ok(true);
        }
        return handle_streaming_insert(
            io,
            handler,
            session,
            cfg,
            insert_spec,
            parsed.compression,
            &mut query_budget,
            start,
        );
    }
    // Inline text after `FORMAT <name>` is not decoded on this protocol. Say so instead of
    // letting the SQL parser report a misleading "expected VALUES" syntax error.
    if let Some(format) = inline_insert_format(raw_sql) {
        if effective_ro.is_active() {
            write_exception(
                io,
                CH_ERR_READONLY,
                "Cannot execute INSERT query in read-only mode (READONLY)",
            )?;
            io.flush()?;
            return Ok(true);
        }
        write_exception(
            io,
            CH_ERR_BAD_ARGUMENTS,
            &format!(
                "INSERT ... FORMAT {format} with inline data is not supported over Native TCP; \
                 end the query at FORMAT {format} and send the rows as data blocks \
                 (clickhouse-client does this for data on stdin), use INSERT ... VALUES (...), \
                 or POST JSONEachRow or Native data to the HTTP interface"
            ),
        )?;
        io.flush()?;
        return Ok(true);
    }

    // Strip optional trailing `FORMAT <fmt>` / `SETTINGS ...` and safely substitute ClickHouse query parameters.
    let stripped_sql = if !trailing_settings.is_empty() {
        crate::server::routes::strip_trailing_clickhouse_format(raw_sql).0
    } else {
        strip_trailing_format(raw_sql)
    };
    let sql = if !parsed.parameters.is_empty() {
        match substitute_clickhouse_params(&stripped_sql, &parsed.parameters) {
            Ok(s) => s,
            Err(msg) => {
                write_exception(io, CH_ERR_QUERY_PARAMETER_MISSING, &msg)?;
                io.flush()?;
                return Ok(true);
            }
        }
    } else {
        stripped_sql
    };

    match parse_clickhouse_set_statement(&sql) {
        ParsedClickHouseSet::NotSet => {}
        ParsedClickHouseSet::TrajectDbSet | ParsedClickHouseSet::MalformedOrMulti => {
            if effective_ro.is_active() {
                write_exception(
                    io,
                    CH_ERR_READONLY,
                    "Cannot modify settings in read-only mode (READONLY)",
                )?;
                io.flush()?;
                return Ok(true);
            }
        }
        ParsedClickHouseSet::Settings(assignments) => {
            match effective_ro {
                ClickHouseReadOnlyMode::Strict => {
                    write_exception(
                        io,
                        CH_ERR_READONLY,
                        "Cannot modify settings in read-only mode (READONLY)",
                    )?;
                    io.flush()?;
                    return Ok(true);
                }
                ClickHouseReadOnlyMode::AllowSettings => {
                    if assignments
                        .iter()
                        .any(|a| a.key.eq_ignore_ascii_case("readonly"))
                    {
                        write_exception(
                            io,
                            CH_ERR_READONLY,
                            "Cannot modify 'readonly' setting in read-only mode (READONLY)",
                        )?;
                        io.flush()?;
                        return Ok(true);
                    }
                    write_end_of_stream(io)?;
                    io.flush()?;
                    return Ok(true);
                }
                ClickHouseReadOnlyMode::Off => {
                    if assignments
                        .iter()
                        .any(|a| a.key.eq_ignore_ascii_case("readonly"))
                    {
                        for a in &assignments {
                            if a.key.eq_ignore_ascii_case("readonly") {
                                match ClickHouseReadOnlyMode::parse_value(&a.value) {
                                    Ok(m) => {
                                        session.readonly = session.readonly.strictest(m);
                                    }
                                    Err(msg) => {
                                        write_exception(io, CH_ERR_BAD_ARGUMENTS, &msg)?;
                                        io.flush()?;
                                        return Ok(true);
                                    }
                                }
                            }
                        }
                        write_end_of_stream(io)?;
                        io.flush()?;
                        return Ok(true);
                    }
                }
            }
        }
    }

    if effective_ro.is_active()
        && let Err(msg) = check_clickhouse_readonly_sql(&sql)
    {
        write_exception(io, CH_ERR_READONLY, msg)?;
        io.flush()?;
        return Ok(true);
    }

    // Handle lightweight ClickHouse client handshake/metadata probe queries cleanly.
    if let Some(res) = try_clickhouse_compat_query(&sql, session) {
        crate::server::http::record_query_duration(start.elapsed());
        stream_query_result(
            io,
            session,
            parsed.compression,
            handler,
            Some(&sql),
            &res,
            start,
        )?;
        return Ok(true);
    }

    // Execute query via backend handler with real RBAC/RLS role enforcement, per-connection
    // session isolation, and concurrent Client::Cancel packet monitoring!
    let mut client_disconnected = false;
    let exec_res = if io.supports_cancel_poll() {
        #[cfg(unix)]
        let wake_pipe = unix_cancel_wake::WakePipe::new();
        #[cfg(unix)]
        let wake_write_fd = wake_pipe
            .as_ref()
            .map(unix_cancel_wake::WakePipe::write_fd);

        struct NotifyDoneOnDrop {
            signal: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
            #[cfg(unix)]
            wake_fd: Option<i32>,
        }
        impl Drop for NotifyDoneOnDrop {
            fn drop(&mut self) {
                let (lock, cv) = &*self.signal;
                if let Ok(mut done) = lock.lock() {
                    *done = true;
                }
                cv.notify_all();
                #[cfg(unix)]
                if let Some(fd) = self.wake_fd {
                    unix_cancel_wake::signal_fd(fd);
                }
            }
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let done_signal = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let cancel_w = Arc::clone(&cancel);
        let done_w = Arc::clone(&done_signal);
        let sql_ref = sql.as_str();
        let principal_ref = &session.principal;
        let session_id_ref = session.session_id.as_str();
        let database_ref = session.database.as_str();
        std::thread::scope(|scope| {
            let worker = match thread::Builder::new()
                .name("trajectdb-chtcp-exec".into())
                .stack_size(8 * 1024 * 1024)
                .spawn_scoped(scope, move || {
                    let _done_guard = NotifyDoneOnDrop {
                        signal: done_w,
                        #[cfg(unix)]
                        wake_fd: wake_write_fd,
                    };
                    crate::server::set_thread_wait_class(crate::server::WaitClass::PerConnection);
                    handler.execute_query_in_database_cancellable(
                        sql_ref,
                        principal_ref,
                        session_id_ref,
                        database_ref,
                        cancel_w,
                    )
                }) {
                Ok(h) => h,
                Err(err) => {
                    return Err(DbError::Io(err));
                }
            };
            let is_done = |wait: Duration| -> bool {
                let (lock, cv) = &*done_signal;
                let Ok(guard) = lock.lock() else {
                    return true;
                };
                if *guard {
                    return true;
                }
                if wait.is_zero() {
                    return false;
                }
                let Ok((g, _)) = cv.wait_timeout(guard, wait) else {
                    return true;
                };
                *g
            };
            let mut stop_polling = false;
            let mut touched_timeout = false;

            #[cfg(unix)]
            let used_event_poll = if let (Some(sock_fd), Some(pipe)) =
                (io.cancel_poll_raw_fd(), wake_pipe.as_ref())
            {
                while !is_done(Duration::ZERO) {
                    if shutdown.is_some_and(|sd| sd.load(Ordering::Acquire)) {
                        cancel.store(true, Ordering::Release);
                        let _ = is_done(Duration::from_millis(50));
                        continue;
                    }
                    if stop_polling {
                        let _ = is_done(Duration::from_millis(50));
                        continue;
                    }
                    if !io.has_buffered_input() {
                        match pipe.wait_ready(sock_fd, 50) {
                            unix_cancel_wake::PollOutcome::Done => break,
                            unix_cancel_wake::PollOutcome::Timeout => continue,
                            unix_cancel_wake::PollOutcome::SocketReadable => {}
                        }
                    }
                    touched_timeout = true;
                    match io.poll_client_cancel(Duration::from_millis(2)) {
                        CancelPoll::Pending => {}
                        CancelPoll::Cancelled => {
                            cancel.store(true, Ordering::Release);
                            stop_polling = true;
                        }
                        CancelPoll::Disconnected => {
                            client_disconnected = true;
                            cancel.store(true, Ordering::Release);
                            stop_polling = true;
                        }
                        CancelPoll::OtherBytes | CancelPoll::Unsupported => {
                            stop_polling = true;
                        }
                    }
                }
                true
            } else {
                false
            };

            #[cfg(not(unix))]
            let used_event_poll = false;

            if !used_event_poll && !is_done(Duration::from_millis(5)) {
                while !is_done(Duration::ZERO) {
                    if shutdown.is_some_and(|sd| sd.load(Ordering::Acquire)) {
                        cancel.store(true, Ordering::Release);
                        let _ = is_done(Duration::from_millis(10));
                        continue;
                    }
                    if stop_polling {
                        let _ = is_done(Duration::from_millis(10));
                        continue;
                    }
                    touched_timeout = true;
                    match io.poll_client_cancel(Duration::from_millis(10)) {
                        CancelPoll::Pending => {}
                        CancelPoll::Cancelled => {
                            cancel.store(true, Ordering::Release);
                            stop_polling = true;
                        }
                        CancelPoll::Disconnected => {
                            client_disconnected = true;
                            cancel.store(true, Ordering::Release);
                            stop_polling = true;
                        }
                        CancelPoll::OtherBytes | CancelPoll::Unsupported => {
                            stop_polling = true;
                        }
                    }
                }
            }
            if touched_timeout {
                io.restore_read_timeout(Some(cfg.read_timeout));
            }
            match worker.join() {
                Ok(r) => r,
                Err(_) => Err(DbError::QueryExec("query worker thread panicked".into())),
            }
        })
    } else {
        handler.execute_query_in_database(
            &sql,
            &session.principal,
            &session.session_id,
            &session.database,
        )
    };
    crate::server::http::record_query_duration(start.elapsed());
    if client_disconnected {
        return Ok(false);
    }
    let res = match exec_res {
        Ok(r) => r,
        Err(e) => {
            let code = map_db_error_to_clickhouse_code(&e);
            write_exception(io, code, &e.to_string())?;
            io.flush()?;
            return Ok(true);
        }
    };

    // Update session current database on successful `USE <db>` so subsequent `currentDatabase()`
    // calls on this ClickHouse Native TCP connection reflect the switched database.
    if let Some(new_db) = extract_use_database_target(&sql) {
        session.database = new_db;
    }

    stream_query_result(
        io,
        session,
        parsed.compression,
        handler,
        Some(&sql),
        &res,
        start,
    )?;
    Ok(true)
}

fn try_clickhouse_compat_query(sql: &str, session: &SessionState) -> Option<QueryResult> {
    let norm = sql
        .trim()
        .trim_end_matches(';')
        .trim()
        .to_ascii_lowercase();
    match norm.as_str() {
        "select 1" => Some(QueryResult {
            columns: vec!["1".into()],
            rows: vec![vec![JsonValue::Int(1)]],
            elapsed_ms: 0.0,
            segments_scanned: 0,
            segments_pruned: 0,
            text_output: None,
            extra_json: None,
        }),
        "select version()" => Some(QueryResult {
            columns: vec!["version()".into()],
            rows: vec![vec![JsonValue::String(SERVER_VERSION_STRING.into())]],
            elapsed_ms: 0.0,
            segments_scanned: 0,
            segments_pruned: 0,
            text_output: None,
            extra_json: None,
        }),
        "select currentdatabase()" | "select database()" => Some(QueryResult {
            columns: vec!["currentDatabase()".into()],
            rows: vec![vec![JsonValue::String(session.database.clone())]],
            elapsed_ms: 0.0,
            segments_scanned: 0,
            segments_pruned: 0,
            text_output: None,
            extra_json: None,
        }),
        "select timezone()" => Some(QueryResult {
            columns: vec!["timezone()".into()],
            rows: vec![vec![JsonValue::String(SERVER_TIMEZONE_DEFAULT.into())]],
            elapsed_ms: 0.0,
            segments_scanned: 0,
            segments_pruned: 0,
            text_output: None,
            extra_json: None,
        }),
        _ => None,
    }
}

fn extract_use_database_target(sql: &str) -> Option<String> {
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

fn stream_query_result<W: Write>(
    writer: &mut W,
    session: &SessionState,
    compression: bool,
    handler: &dyn ClickHouseTcpHandler,
    sql_hint: Option<&str>,
    res: &QueryResult,
    start: Instant,
) -> io::Result<()> {
    let rev = session.rev;
    // Handle text-only outputs (e.g. EXPLAIN) cleanly as a single String column.
    let (columns, rows_owned, is_text_only): (Vec<String>, Vec<Vec<JsonValue>>, bool) =
        if res.columns.is_empty() && res.text_output.is_some() {
            let lines: Vec<Vec<JsonValue>> = res
                .text_output
                .as_deref()
                .unwrap_or("")
                .lines()
                .map(|l| vec![JsonValue::String(l.to_string())])
                .collect();
            (vec!["explain".into()], lines, true)
        } else {
            (res.columns.clone(), res.rows.clone(), false)
        };

    // Declared types are read with the same principal and session database as the query.
    let hinted_types = if !is_text_only {
        handler.column_types_hint_in_database(res, sql_hint, &session.principal, &session.database)
    } else {
        Vec::new()
    };

    let col_specs: Vec<(String, ChType)> = columns
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let hint_str = hinted_types.get(i).map(String::as_str);
            let ch_ty = resolve_column_ch_type(name, hint_str, &rows_owned, i, is_text_only);
            (name.clone(), ch_ty)
        })
        .collect();

    let mut total_blocks = 0u64;
    let mut total_bytes = 0u64;

    if !col_specs.is_empty() {
        // Real ClickHouse Native TCP protocol ALWAYS emits a 0-row header block first
        // (even for non-empty results) so drivers like `clickhouse_driver` capture
        // `columns_with_types` cleanly for `with_column_types=True`!
        total_bytes += write_server_data_block(
            writer,
            rev,
            compression,
            &col_specs,
            &[],
        )? as u64;
        total_blocks += 1;

        for chunk in rows_owned.chunks(SELECT_BLOCK_CHUNK_ROWS) {
            total_bytes += write_server_data_block(
                writer,
                rev,
                compression,
                &col_specs,
                chunk,
            )? as u64;
            total_blocks += 1;
        }
    }

    let elapsed_ns = start.elapsed().as_nanos() as u64;
    let total_rows = rows_owned.len() as u64;
    write_progress(
        writer,
        rev,
        ProgressStats {
            rows: total_rows,
            bytes: total_bytes,
            total_rows,
            written_rows: 0,
            written_bytes: 0,
            elapsed_ns,
        },
    )?;
    write_profile_info(writer, total_rows, total_blocks, total_bytes)?;
    write_end_of_stream(writer)?;
    writer.flush()?;
    Ok(())
}

// ============================================================================
// Streaming INSERT INTO <table> [(cols)] VALUES | FORMAT <name>
// ============================================================================

#[derive(Debug, Clone)]
struct StreamingInsertSpec {
    raw_table: String,
    table: String,
    columns: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InsertTargetKind {
    Spans,
    Scores,
    CustomTable,
    Dictionary,
    UserTable,
}

/// Returns the text after `INSERT INTO ` (trailing `;` removed), or `None` for any other statement.
/// 100% UTF-8 char-boundary safe on arbitrary untrusted input.
fn strip_insert_into_prefix(sql: &str) -> Option<&str> {
    let trimmed = sql.trim().trim_end_matches(';').trim();
    // Safe ASCII prefix checks (NEVER slice on non-char-boundaries!)
    if !trimmed
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("INSERT"))
    {
        return None;
    }
    if !trimmed
        .as_bytes()
        .get(6)
        .is_some_and(u8::is_ascii_whitespace)
    {
        return None;
    }
    let after_insert = trimmed[6..].trim_start();
    if !after_insert
        .get(..4)
        .is_some_and(|p| p.eq_ignore_ascii_case("INTO"))
    {
        return None;
    }
    if !after_insert
        .as_bytes()
        .get(4)
        .is_some_and(u8::is_ascii_whitespace)
    {
        return None;
    }
    Some(after_insert[4..].trim_start())
}

/// Detects a streaming native-block INSERT:
/// `INSERT INTO <table> [(col1, col2, ...)] [SETTINGS k = v, ...] VALUES` or
/// `INSERT INTO <table> [(col1, col2, ...)] [SETTINGS k = v, ...] FORMAT <name> [SETTINGS ...]`
/// with NO inline data after `VALUES` / the format name.
///
/// Over Native TCP the client always sends the rows as Native data blocks after the server's
/// header block (clickhouse-client parses CSV/TSV/JSONEachRow input itself), so every format name
/// starts the same block upload. Inline `INSERT ... VALUES (...)`, `INSERT ... SELECT` and inline
/// data after `FORMAT <name>` return `None`.
/// 100% UTF-8 char-boundary safe on arbitrary untrusted input.
fn parse_streaming_insert(sql: &str) -> Option<StreamingInsertSpec> {
    let after_into = strip_insert_into_prefix(sql)?;
    if let Some(spec) =
        strip_trailing_ascii_keyword(after_into, "VALUES").and_then(parse_insert_target)
    {
        return Some(spec);
    }
    strip_trailing_insert_format(after_into).and_then(parse_insert_target)
}

/// Strips a trailing `FORMAT <name>` (optionally followed by `SETTINGS k = v, ...`) from the text
/// after `INSERT INTO`, returning the target before `FORMAT`. Returns `None` when anything else,
/// such as inline rows, follows the format name.
fn strip_trailing_insert_format(after_into: &str) -> Option<&str> {
    let mut toks = scan_top_level_sql_tokens(after_into);
    // Bracketed text such as an inline `{"id":1}` row is not tokenized; never hide it.
    if !after_into[toks.last()?.end..].trim().is_empty() {
        return None;
    }
    if let Some(s_idx) = toks
        .iter()
        .rposition(|t| !t.is_quoted && t.text.eq_ignore_ascii_case("SETTINGS"))
        && s_idx >= 3
        && is_valid_settings_tail(&toks[s_idx + 1..])
    {
        toks.truncate(s_idx);
    }
    let n = toks.len();
    // At least `<table> FORMAT <name>`.
    if n < 3 {
        return None;
    }
    let (kw, fmt) = (toks[n - 2], toks[n - 1]);
    if kw.is_quoted
        || !kw.text.eq_ignore_ascii_case("FORMAT")
        || fmt.is_quoted
        || fmt.text.is_empty()
        || !fmt
            .text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    Some(after_into[..kw.end - kw.text.len()].trim_end())
}

/// Detects `INSERT INTO <table> [(cols)] [SETTINGS ...] FORMAT <name> <inline data>` and returns the
/// format name. Native TCP clients send rows as data blocks, and the SQL parser only knows
/// `VALUES`, so the caller rejects this shape with a clear message instead of a syntax error.
/// A trailing `SETTINGS` clause is not inline data, and `INSERT ... SELECT ... FORMAT` stays on the
/// SQL path.
fn inline_insert_format(sql: &str) -> Option<String> {
    let after_into = strip_insert_into_prefix(sql)?;
    let toks = scan_top_level_sql_tokens(after_into);
    let f_idx = toks
        .iter()
        .position(|t| !t.is_quoted && t.text.eq_ignore_ascii_case("FORMAT"))?;
    let kw = toks[f_idx];
    let fmt = *toks.get(f_idx + 1)?;
    if fmt.is_quoted
        || fmt.text.is_empty()
        || !fmt
            .text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    parse_insert_target(after_into[..kw.end - kw.text.len()].trim_end())?;
    if after_into[fmt.end..].trim().is_empty() {
        return None;
    }
    let rest = &toks[f_idx + 2..];
    if rest
        .first()
        .is_some_and(|t| !t.is_quoted && t.text.eq_ignore_ascii_case("SETTINGS"))
        && is_valid_settings_tail(&rest[1..])
        && rest
            .last()
            .is_some_and(|last| after_into[last.end..].trim().is_empty())
    {
        return None;
    }
    Some(fmt.text.to_string())
}

/// Error message for a Native TCP query that sets `lww_scope` (see [`query_sets_lww_scope`]).
const LWW_SCOPE_NATIVE_TCP_REFUSAL: &str =
    "lww_scope is not supported over ClickHouse Native TCP; send the span write over HTTP with \
     lww_scope";

/// `true` when a Native TCP query sets `lww_scope`: in the Query packet's settings, or as a key
/// of a top-level `SETTINGS` clause of its SQL text (a quoted key included). Native TCP does not
/// stamp rows with that scope, so the caller refuses the query instead of running it without it.
fn query_sets_lww_scope(settings: &BTreeMap<String, String>, sql: &str) -> bool {
    const LWW_SCOPE: &str = "lww_scope";
    if settings.keys().any(|k| k.trim().eq_ignore_ascii_case(LWW_SCOPE)) {
        return true;
    }
    let toks = scan_top_level_sql_tokens(sql);
    toks.iter().enumerate().any(|(s_idx, t)| {
        if t.is_quoted || !t.text.eq_ignore_ascii_case("SETTINGS") {
            return false;
        }
        // Walk `key = value [, key = value ...]` after this `SETTINGS`.
        let mut idx = s_idx + 1;
        while let (Some(key), Some(eq)) = (toks.get(idx), toks.get(idx + 1)) {
            if eq.is_quoted || eq.text != "=" {
                return false;
            }
            if key
                .text
                .trim_matches(['\'', '"', '`'])
                .eq_ignore_ascii_case(LWW_SCOPE)
            {
                return true;
            }
            match toks.get(idx + 3) {
                Some(sep) if !sep.is_quoted && sep.text == "," => idx += 4,
                _ => return false,
            }
        }
        false
    })
}

fn query_inline_readonly_setting(sql: &str) -> Option<String> {
    let toks = scan_top_level_sql_tokens(sql);
    for (s_idx, t) in toks.iter().enumerate() {
        if t.is_quoted || !t.text.eq_ignore_ascii_case("SETTINGS") {
            continue;
        }
        let mut idx = s_idx + 1;
        while let (Some(key), Some(eq), Some(val)) =
            (toks.get(idx), toks.get(idx + 1), toks.get(idx + 2))
        {
            if eq.is_quoted || eq.text != "=" {
                break;
            }
            if key
                .text
                .trim_matches(['\'', '"', '`'])
                .eq_ignore_ascii_case("readonly")
            {
                return Some(val.text.trim_matches(['\'', '"']).to_string());
            }
            match toks.get(idx + 3) {
                Some(sep) if !sep.is_quoted && sep.text == "," => idx += 4,
                _ => break,
            }
        }
    }
    None
}

/// Parses `<table> [(col1, col2, ...)] [SETTINGS k = v, ...]`, the INSERT target before
/// `VALUES` / `FORMAT`. Anything else (for example `t SELECT ...` or `t VALUES (1, 'a')`)
/// returns `None` so the statement stays on the SQL path.
fn parse_insert_target(target: &str) -> Option<StreamingInsertSpec> {
    let mut before_values = target.trim();
    let toks = scan_top_level_sql_tokens(before_values);
    if let Some(s_idx) = toks
        .iter()
        .rposition(|t| !t.is_quoted && t.text.eq_ignore_ascii_case("SETTINGS"))
        && s_idx > 0
        && is_valid_settings_tail(&toks[s_idx + 1..])
        && toks
            .last()
            .is_some_and(|last| before_values[last.end..].trim().is_empty())
    {
        let kw = toks[s_idx];
        before_values = before_values[..kw.end - kw.text.len()].trim_end();
    }

    // Parse table name and optional `(col1, col2, ...)`
    let (raw_table, columns) = if let Some(lparen) = before_values.find('(') {
        let rparen = before_values.rfind(')')?;
        if rparen < lparen || !before_values[rparen + 1..].trim().is_empty() {
            return None;
        }
        let tbl = before_values[..lparen].trim();
        let cols_str = &before_values[lparen + 1..rparen];
        // A nested call or a string literal means this is not a column list.
        if cols_str.contains(['(', ')', '\'']) {
            return None;
        }
        let cols: Vec<String> = cols_str
            .split(',')
            .map(|c| {
                c.trim()
                    .trim_matches(|ch| ch == '`' || ch == '"')
                    .to_string()
            })
            .filter(|c| !c.is_empty())
            .collect();
        (tbl, cols)
    } else {
        (before_values.trim(), Vec::new())
    };

    if raw_table.is_empty() {
        return None;
    }
    // An unquoted table name has no whitespace: `t SELECT ...` or `t VALUES (...)` is SQL.
    if !raw_table.starts_with(['`', '"']) && raw_table.contains(|c: char| c.is_ascii_whitespace())
    {
        return None;
    }
    let cleaned_raw = raw_table
        .trim_matches(|ch| ch == '`' || ch == '"')
        .to_string();
    let table = cleaned_raw
        .split('.')
        .next_back()
        .unwrap_or("")
        .trim_matches(|ch| ch == '`' || ch == '"')
        .to_ascii_lowercase();
    if table.is_empty() || cleaned_raw.contains(';') {
        return None;
    }

    Some(StreamingInsertSpec {
        raw_table: cleaned_raw,
        table,
        columns,
    })
}

fn strip_trailing_ascii_keyword<'a>(orig: &'a str, kw: &str) -> Option<&'a str> {
    if orig.len() <= kw.len() {
        return None;
    }
    let idx = orig.len() - kw.len();
    if !orig.is_char_boundary(idx) {
        return None;
    }
    if !orig[idx..].eq_ignore_ascii_case(kw) {
        return None;
    }
    let prev = orig.as_bytes()[idx - 1];
    if prev.is_ascii_alphanumeric() || prev == b'_' {
        return None;
    }
    Some(orig[..idx].trim_end())
}

fn classify_core_insert_target(table: &str) -> Option<InsertTargetKind> {
    match table {
        "spans" | "observations" | "tracer_observation_span" | "tracer_observation_span_v2" => {
            Some(InsertTargetKind::Spans)
        }
        "scores" | "annotations" => Some(InsertTargetKind::Scores),
        _ => None,
    }
}

fn is_legacy_score_alias(table: &str) -> bool {
    matches!(
        table,
        "eval_results" | "tracer_eval_logger" | "tracer_eval_logger_v2" | "model_hub_score"
    )
}

fn custom_col_type_to_ch_type(ty: &crate::storage::custom_tables::CustomColType) -> ChType {
    use crate::storage::custom_tables::CustomColType;
    match ty {
        CustomColType::Int8 => ChType::Int8,
        CustomColType::Int16 => ChType::Int16,
        CustomColType::Int32 => ChType::Int32,
        CustomColType::Int64 => ChType::Int64,
        CustomColType::Int128 => ChType::Int128,
        CustomColType::UInt8 => ChType::UInt8,
        CustomColType::UInt16 => ChType::UInt16,
        CustomColType::UInt32 => ChType::UInt32,
        CustomColType::UInt64 => ChType::UInt64,
        CustomColType::UInt128 => ChType::UInt128,
        CustomColType::Float32 => ChType::Float32,
        CustomColType::Float64 => ChType::Float64,
        CustomColType::Decimal { precision, scale } => ChType::Decimal(*precision, *scale),
        CustomColType::Bool => ChType::Bool,
        CustomColType::String => ChType::String,
        CustomColType::FixedString(n) => ChType::FixedString(*n),
        CustomColType::Uuid => ChType::Uuid,
        CustomColType::Date => ChType::Date,
        CustomColType::Date32 => ChType::Date32,
        CustomColType::DateTime(None) => ChType::DateTime,
        CustomColType::DateTime(Some(zone)) => {
            if zone.eq_ignore_ascii_case("UTC") {
                ChType::DateTimeTz(zone.clone())
            } else {
                // Zone names are metadata; calendar operations use UTC. Do not advertise an
                // unapplied non-UTC zone on the Native wire, or clients shift naive datetimes
                // away from SQL/HTTP/PGwire.
                ChType::DateTime
            }
        }
        CustomColType::DateTime64(p) => ChType::DateTime64(u32::from(*p).min(9)),
        CustomColType::DateTime64Tz(p, zone) => {
            let scale = u32::from(*p).min(9);
            if zone.eq_ignore_ascii_case("UTC") {
                ChType::DateTime64Tz(scale, zone.clone())
            } else {
                ChType::DateTime64(scale)
            }
        }
        CustomColType::IPv4 => ChType::IPv4,
        CustomColType::IPv6 => ChType::IPv6,
        CustomColType::Enum8(entries) => ChType::Enum8(entries.clone()),
        CustomColType::Enum16(entries) => ChType::Enum16(entries.clone()),
        CustomColType::Nullable(inner) => {
            ChType::Nullable(Box::new(custom_col_type_to_ch_type(inner)))
        }
        CustomColType::LowCardinality(inner) => {
            ChType::LowCardinality(Box::new(custom_col_type_to_ch_type(inner)))
        }
        CustomColType::Array(inner) => ChType::Array(Box::new(custom_col_type_to_ch_type(inner))),
        CustomColType::Map(k, v) => ChType::Map(
            Box::new(custom_col_type_to_ch_type(k)),
            Box::new(custom_col_type_to_ch_type(v)),
        ),
        CustomColType::Tuple(elems) => {
            ChType::Tuple(elems.iter().map(custom_col_type_to_ch_type).collect())
        }
        CustomColType::Json | CustomColType::Dynamic | CustomColType::Variant(_) => ChType::String,
        CustomColType::AggregateFunction(spec) => ChType::AggregateFunction(spec.clone()),
        CustomColType::SimpleAggregateFunction(spec) => {
            if let Some((_, val_ty)) = split_top_level_comma(spec) {
                parse_ch_schema_hint_type(val_ty.trim()).unwrap_or(ChType::String)
            } else {
                ChType::String
            }
        }
        CustomColType::Vector(_) => ChType::Array(Box::new(ChType::Float32)),
    }
}

fn is_semistructured_ch_type_hint(spec: &str) -> bool {
    let mut s = spec.trim();
    while let Some(inner) =
        strip_wrapper(s, "Nullable").or_else(|| strip_wrapper(s, "LowCardinality"))
    {
        s = inner.trim();
    }
    let up = s.to_ascii_uppercase();
    up == "JSON"
        || up.starts_with("JSON(")
        || up == "DYNAMIC"
        || up.starts_with("DYNAMIC(")
        || up == "VARIANT"
        || up.starts_with("VARIANT(")
        || up.starts_with("OBJECT(")
}

/// Resolve the authoritative ClickHouse Native wire type for a result column (`TRA-36`).
///
/// Whenever a schema-declared type hint is available and parses cleanly, it is authoritative for
/// BOTH 0-row and non-empty results so header and data blocks always carry the exact declared
/// `ChType` (`Int8`–`Int128`, `UInt*`, `Float32`, `Decimal*`, `Date`/`Date32`/`DateTime*`, `UUID`,
/// `IPv4`/`IPv6`, `Enum8`/`Enum16`, `FixedString`, `LowCardinality`, `Nullable`, `Array`, `Map`,
/// `Tuple`). Inference is used only when no declared type hint is present (e.g. expressions).
fn resolve_column_ch_type(
    name: &str,
    hint_str: Option<&str>,
    rows: &[Vec<JsonValue>],
    col_idx: usize,
    is_text_only: bool,
) -> ChType {
    if is_text_only {
        return ChType::String;
    }
    if hint_str.is_some_and(is_semistructured_ch_type_hint) {
        let has_null = rows
            .iter()
            .any(|r| matches!(r.get(col_idx), None | Some(JsonValue::Null)));
        let hint_nullable = hint_str.is_some_and(|h| {
            h.trim()
                .get(..9)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("nullable("))
        });
        return if has_null || hint_nullable {
            ChType::Nullable(Box::new(ChType::String))
        } else {
            ChType::String
        };
    }
    if let Some(parsed_hint) = hint_str.and_then(parse_ch_schema_hint_type) {
        if !rows.is_empty() {
            return promote_ch_type_for_column(parsed_hint, rows, col_idx);
        }
        return parsed_hint;
    }
    infer_clickhouse_type(name, rows, col_idx)
}

fn promote_ch_type_for_column(ty: ChType, rows: &[Vec<JsonValue>], col_idx: usize) -> ChType {
    match ty {
        ChType::Nullable(_) | ChType::Map(_, _) => ty,
        ChType::LowCardinality(inner) => {
            if matches!(inner.as_ref(), ChType::Nullable(_)) {
                return ChType::LowCardinality(inner);
            }
            let has_null = rows
                .iter()
                .any(|r| matches!(r.get(col_idx), None | Some(JsonValue::Null)));
            if has_null {
                ChType::LowCardinality(Box::new(ChType::Nullable(inner)))
            } else {
                ChType::LowCardinality(inner)
            }
        }
        ChType::Array(_) | ChType::Tuple(_) => {
            let col_vals: Vec<&JsonValue> = rows
                .iter()
                .map(|r| r.get(col_idx).unwrap_or(&JsonValue::Null))
                .collect();
            promote_ch_type_for_values(ty, &col_vals, 0)
        }
        other => {
            let has_null = rows
                .iter()
                .any(|r| matches!(r.get(col_idx), None | Some(JsonValue::Null)));
            if has_null {
                ChType::Nullable(Box::new(other))
            } else {
                other
            }
        }
    }
}

fn promote_ch_type_for_values(ty: ChType, vals: &[&JsonValue], depth: usize) -> ChType {
    if vals.is_empty() || depth >= MAX_TYPE_NESTING_DEPTH {
        return ty;
    }
    match ty {
        ChType::Nullable(_) | ChType::Map(_, _) => ty,
        ChType::LowCardinality(inner) => {
            if matches!(inner.as_ref(), ChType::Nullable(_)) {
                return ChType::LowCardinality(inner);
            }
            if vals.iter().copied().any(|v| matches!(v, JsonValue::Null)) {
                ChType::LowCardinality(Box::new(ChType::Nullable(inner)))
            } else {
                ChType::LowCardinality(inner)
            }
        }
        ChType::Array(inner) => {
            if matches!(inner.as_ref(), ChType::Nullable(_))
                || matches!(
                    inner.as_ref(),
                    ChType::LowCardinality(u) if matches!(u.as_ref(), ChType::Nullable(_))
                )
            {
                return ChType::Array(inner);
            }
            let mut elem_refs: Vec<&JsonValue> = Vec::new();
            for &v in vals {
                if let JsonValue::Array(arr) = v {
                    elem_refs.extend(arr.iter());
                }
            }
            if elem_refs.is_empty() {
                ChType::Array(inner)
            } else {
                ChType::Array(Box::new(promote_ch_type_for_values(
                    *inner,
                    &elem_refs,
                    depth + 1,
                )))
            }
        }
        ChType::Tuple(elems) => {
            let promoted = elems
                .into_iter()
                .enumerate()
                .map(|(fi, elem_ty)| {
                    if matches!(elem_ty, ChType::Nullable(_))
                        || matches!(
                            &elem_ty,
                            ChType::LowCardinality(u) if matches!(u.as_ref(), ChType::Nullable(_))
                        )
                    {
                        return elem_ty;
                    }
                    let mut field_refs: Vec<&JsonValue> = Vec::new();
                    for &v in vals {
                        if let JsonValue::Array(tup) = v
                            && let Some(ev) = tup.get(fi)
                        {
                            field_refs.push(ev);
                        }
                    }
                    if field_refs.is_empty() {
                        elem_ty
                    } else {
                        promote_ch_type_for_values(elem_ty, &field_refs, depth + 1)
                    }
                })
                .collect();
            ChType::Tuple(promoted)
        }
        other => {
            if vals.iter().copied().any(|v| matches!(v, JsonValue::Null)) {
                ChType::Nullable(Box::new(other))
            } else {
                other
            }
        }
    }
}

fn parse_ch_schema_hint_type(spec: &str) -> Option<ChType> {
    parse_ch_schema_hint_type_depth(spec, 0)
}

fn parse_ch_schema_hint_type_depth(spec: &str, depth: usize) -> Option<ChType> {
    if depth >= MAX_TYPE_NESTING_DEPTH {
        return None;
    }
    let s = spec.trim();
    if let Some(inner) = strip_wrapper(s, "Nullable") {
        let inner_ty = parse_ch_schema_hint_type_depth(inner, depth + 1)?;
        return Some(match inner_ty {
            ChType::Nullable(_) => inner_ty,
            other => ChType::Nullable(Box::new(other)),
        });
    }
    if let Some(inner) = strip_wrapper(s, "LowCardinality") {
        let inner_ty = parse_ch_schema_hint_type_depth(inner, depth + 1)?;
        return Some(ChType::LowCardinality(Box::new(inner_ty)));
    }
    if let Some(inner) = strip_wrapper(s, "Array") {
        let inner_ty = parse_ch_schema_hint_type_depth(inner, depth + 1)?;
        return Some(ChType::Array(Box::new(inner_ty)));
    }
    if let Some(inner) = strip_wrapper(s, "Map")
        && let Some((k_s, v_s)) = split_top_level_comma(inner)
    {
        let k_ty = parse_ch_schema_hint_type_depth(k_s, depth + 1)?;
        let v_ty = parse_ch_schema_hint_type_depth(v_s, depth + 1)?;
        return Some(ChType::Map(Box::new(k_ty), Box::new(v_ty)));
    }
    if let Some(inner) = strip_wrapper(s, "Tuple") {
        let parts = split_top_level_commas(inner);
        if parts.is_empty() || parts.len() > 64 {
            return None;
        }
        let mut elems = Vec::with_capacity(parts.len());
        for p in parts {
            let elem_ty = parse_ch_schema_hint_type_depth(p, depth + 1).or_else(|| {
                strip_named_tuple_element_prefix(p)
                    .and_then(|ty_part| parse_ch_schema_hint_type_depth(ty_part, depth + 1))
            })?;
            elems.push(elem_ty);
        }
        return Some(ChType::Tuple(elems));
    }
    if strip_wrapper(s, "Vector").is_some() {
        return Some(ChType::Array(Box::new(ChType::Float32)));
    }
    if let Some(inner) = strip_wrapper(s, "SimpleAggregateFunction")
        && let Some((_, val_ty)) = split_top_level_comma(inner)
    {
        return parse_ch_schema_hint_type_depth(val_ty.trim(), depth + 1);
    }
    if is_semistructured_ch_type_hint(s) {
        return Some(ChType::String);
    }
    ChType::parse_with_depth(s, depth).ok()
}

/// Public helper for Coordinator/custom handlers to build ClickHouse sample-block schemas
/// for built-in `spans`/`scores` targets when streaming `INSERT INTO <table> [(cols)] VALUES`.
pub fn default_insert_schema_for_table(
    table: &str,
    requested_cols: &[String],
) -> Option<Vec<(String, ChType)>> {
    let norm = table.trim().to_ascii_lowercase();
    if let Some(kind) = classify_core_insert_target(&norm) {
        let cols = if requested_cols.is_empty() {
            match kind {
                InsertTargetKind::Spans => default_span_insert_columns(),
                InsertTargetKind::Scores => default_score_insert_columns(),
                _ => unreachable!(),
            }
        } else {
            requested_cols.to_vec()
        };
        return Some(
            cols.into_iter()
                .map(|c| {
                    let ty = match kind {
                        InsertTargetKind::Spans => span_column_ch_type(&c),
                        InsertTargetKind::Scores => score_column_ch_type(&c),
                        _ => ChType::String,
                    };
                    (c, ty)
                })
                .collect(),
        );
    }
    if is_legacy_score_alias(&norm) {
        let cols = if requested_cols.is_empty() {
            default_score_insert_columns()
        } else {
            requested_cols.to_vec()
        };
        return Some(
            cols.into_iter()
                .map(|c| {
                    let ty = score_column_ch_type(&c);
                    (c, ty)
                })
                .collect(),
        );
    }
    None
}

fn dict_attr_type_to_ch_type(ty: &crate::storage::dictionaries::DictionaryAttrType) -> ChType {
    use crate::storage::dictionaries::DictionaryAttrType;
    match ty {
        DictionaryAttrType::String => ChType::String,
        DictionaryAttrType::Int64 => ChType::Int64,
        DictionaryAttrType::UInt64 => ChType::UInt64,
        DictionaryAttrType::Float64 => ChType::Float64,
        DictionaryAttrType::Bool => ChType::Bool,
        DictionaryAttrType::DateTime64 => ChType::DateTime64(6),
        DictionaryAttrType::Uuid => ChType::Uuid,
        DictionaryAttrType::Nullable(inner) => {
            ChType::Nullable(Box::new(dict_attr_type_to_ch_type(inner)))
        }
    }
}

fn default_span_insert_columns() -> Vec<String> {
    [
        "trace_id",
        "span_id",
        "parent_span_id",
        "session_id",
        "user_id",
        "agent_name",
        "name",
        "kind",
        "provider",
        "model",
        "start_ns",
        "end_ns",
        "status",
        "input_tokens",
        "output_tokens",
        "cost_usd",
        "output_text",
        "tags",
        "attributes",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect()
}

fn default_score_insert_columns() -> Vec<String> {
    [
        "score_id",
        "trace_id",
        "span_id",
        "name",
        "value_num",
        "value_bool",
        "value_cat",
        "source",
        "evaluator_version",
        "rationale",
        "created_ns",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect()
}

fn span_column_ch_type(col: &str) -> ChType {
    match col.to_ascii_lowercase().as_str() {
        "start_ns"
        | "end_ns"
        | "start_time_unix_nano"
        | "end_time_unix_nano"
        | "input_tokens"
        | "prompt_tokens"
        | "output_tokens"
        | "completion_tokens"
        | "cache_read_tokens"
        | "cache_write_tokens"
        | "reasoning_tokens"
        | "total_tokens"
        | "_version"
        | "_peerdb_version" => ChType::UInt64,
        "start_time" | "end_time" | "timestamp" => ChType::DateTime64(9),
        "cost_usd" | "cost" | "total_cost" | "latency_ms" | "duration_ms" | "ttft_ms" => {
            ChType::Float64
        }
        "step_index" | "forked_from_step" => ChType::UInt32,
        "status_code" | "is_deleted" | "_peerdb_is_deleted" => ChType::UInt8,
        "guardrail_triggered" | "cache_hit" | "fallback_used" => ChType::Bool,
        "tags" => ChType::Array(Box::new(ChType::String)),
        "embedding" => ChType::Array(Box::new(ChType::Float32)),
        "attributes" | "attrs_string" | "metadata" | "resource_attrs" => {
            ChType::Map(Box::new(ChType::String), Box::new(ChType::String))
        }
        "attrs_number" | "attrs_float" => {
            ChType::Map(Box::new(ChType::String), Box::new(ChType::Float64))
        }
        "attrs_int" => ChType::Map(Box::new(ChType::String), Box::new(ChType::Int64)),
        "attrs_bool" => ChType::Map(Box::new(ChType::String), Box::new(ChType::Bool)),
        _ => ChType::String,
    }
}

fn score_column_ch_type(col: &str) -> ChType {
    match col.to_ascii_lowercase().as_str() {
        "value_num" | "output_float" | "score" | "numeric_value" | "value" => {
            ChType::Nullable(Box::new(ChType::Float64))
        }
        "value_bool" | "output_bool" | "passed" | "pass" => {
            ChType::Nullable(Box::new(ChType::Bool))
        }
        "created_ns" | "version_ns" | "_version" | "_peerdb_version" => ChType::UInt64,
        "created_at" | "updated_at" | "timestamp" | "start_time" => ChType::DateTime64(9),
        "is_deleted" | "_peerdb_is_deleted" => ChType::UInt8,
        "metadata" => ChType::Map(Box::new(ChType::String), Box::new(ChType::String)),
        _ => ChType::String,
    }
}

/// Strip any client-supplied internal `__trajectdb_raw_*` keys recursively so callers can
/// NEVER spoof lossless internal raw-ID attributes via ClickHouse Native TCP INSERT!
fn strip_spoofed_internal_attrs(v: &mut JsonValue) {
    match v {
        JsonValue::Object(map) => {
            map.retain(|k, _| !is_internal_raw_id_attr(k));
            for val in map.values_mut() {
                strip_spoofed_internal_attrs(val);
            }
        }
        JsonValue::Array(arr) => {
            for elem in arr.iter_mut() {
                strip_spoofed_internal_attrs(elem);
            }
        }
        _ => {}
    }
}

fn builtin_extension_to_ch_type(ext: &crate::engine::BuiltinColumnExtension) -> ChType {
    custom_col_type_to_ch_type(&ext.col_type)
}

fn builtin_extension_ch_type_str(ext: &crate::engine::BuiltinColumnExtension) -> String {
    ext.col_type.to_ch_type_str()
}

fn detect_builtin_table_from_sql(sql_hint: Option<&str>) -> Option<&'static str> {
    let sql = sql_hint?;
    let tokens: Vec<String> = sql
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    for pair in tokens.windows(2) {
        if pair[0] == "from" {
            let tbl = pair[1].rsplit('.').next().unwrap_or(&pair[1]);
            match tbl {
                "spans"
                | "observations"
                | "tracer_observation_span"
                | "tracer_observation_span_v2" => return Some("spans"),
                "scores"
                | "annotations"
                | "eval_results"
                | "tracer_eval_logger"
                | "tracer_eval_logger_v2"
                | "model_hub_score" => return Some("scores"),
                _ => {}
            }
        }
    }
    None
}

fn overlay_builtin_extension_type_hints(
    db: &TrajectDb,
    columns: &[String],
    sql_hint: Option<&str>,
    types: &mut [String],
) {
    let Some(builtin_tbl) = detect_builtin_table_from_sql(sql_hint) else {
        return;
    };
    let exts = db.builtin_table_extensions(builtin_tbl);
    if exts.is_empty() {
        return;
    }
    for (idx, col_name) in columns.iter().enumerate() {
        let bare = col_name.rsplit('.').next().unwrap_or(col_name);
        if let Some(ext) = exts.iter().find(|e| e.name.eq_ignore_ascii_case(bare))
            && let Some(slot) = types.get_mut(idx)
        {
            *slot = builtin_extension_ch_type_str(ext);
        }
    }
}

fn embed_score_extension_metadata_in_row(
    row: &mut JsonValue,
    exts: &[crate::engine::BuiltinColumnExtension],
) {
    if exts.is_empty() {
        return;
    }
    let JsonValue::Object(obj) = row else {
        return;
    };
    let mut extra = BTreeMap::new();
    for ext in exts {
        let found_key = obj
            .keys()
            .find(|k| k.eq_ignore_ascii_case(&ext.name))
            .cloned();
        if let Some(k) = found_key
            && let Some(val) = obj.get(&k)
            && !matches!(val, JsonValue::Null)
        {
            let coerced = ext.col_type.coerce_value(val);
            extra.insert(ext.attr_key.clone(), coerced);
        }
    }
    if extra.is_empty() {
        return;
    }
    let existing = obj
        .get("rationale")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let trimmed = existing.trim();
    let updated = if trimmed.is_empty() {
        JsonValue::Object(extra).to_canonical_string()
    } else if trimmed.starts_with('{')
        && trimmed.ends_with('}')
        && let Ok(JsonValue::Object(mut parsed)) = json::parse(trimmed)
    {
        for (k, v) in extra {
            parsed.insert(k, v);
        }
        JsonValue::Object(parsed).to_canonical_string()
    } else if let Some((head, tail)) = existing.rsplit_once("\n__meta__:") {
        let t = tail.trim();
        if t.starts_with('{')
            && t.ends_with('}')
            && let Ok(JsonValue::Object(mut parsed)) = json::parse(t)
        {
            for (k, v) in extra {
                parsed.insert(k, v);
            }
            format!("{head}\n__meta__:{}", JsonValue::Object(parsed).to_canonical_string())
        } else {
            format!(
                "{existing}\n__meta__:{}",
                JsonValue::Object(extra).to_canonical_string()
            )
        }
    } else {
        format!(
            "{existing}\n__meta__:{}",
            JsonValue::Object(extra).to_canonical_string()
        )
    };
    obj.insert("rationale".into(), JsonValue::String(updated));
}

fn is_valid_sql_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_COLUMN_NAME_BYTES
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn principal_caller_tenant_for_db(
    db: &TrajectDb,
    principal: &AuthenticatedPrincipal,
) -> Option<String> {
    db.effective_media_scopes(principal)
        .into_iter()
        .find_map(|s| {
            if s == "*" || s.starts_with("scope:") {
                None
            } else if let Some((_, v)) = s.split_once('=') {
                Some(v.to_string())
            } else {
                Some(s)
            }
        })
}

fn resolve_local_insert_target(
    db: &TrajectDb,
    table: &str,
    requested_cols: &[String],
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<(InsertTargetKind, Vec<(String, ChType)>)> {
    if db.is_read_only() {
        return Err(DbError::PermissionDenied(
            "read-only replica: writes are not permitted".into(),
        ));
    }
    if db.is_multi_raft_replica_guard() {
        return Err(DbError::PermissionDenied(
            "multi-raft replica rejects direct external writes; route writes through the coordinator / Raft leader".into(),
        ));
    }
    let role = principal.resolved_role.as_deref();
    let (database, table) = crate::query::namespace::split_name(table, "default");
    db.custom_tables().check_table_database(table, database)?;
    if !is_valid_sql_ident(table) {
        return Err(DbError::InvalidArgument(format!(
            "invalid INSERT target table name '{table}'"
        )));
    }
    if let Some(kind) = classify_core_insert_target(table) {
        match kind {
            InsertTargetKind::Spans => {
                if !principal.is_superuser {
                    db.validate_span_write_scope(&mut [], role)?;
                }
            }
            InsertTargetKind::Scores => {
                db.ingest_score_json_as_role(&[], role)?;
            }
            _ => unreachable!(),
        }
        let ext_tbl = match kind {
            InsertTargetKind::Spans => "spans",
            InsertTargetKind::Scores => "scores",
            _ => unreachable!(),
        };
        let exts = db.builtin_table_extensions(ext_tbl);
        let cols = if requested_cols.is_empty() {
            let mut base = match kind {
                InsertTargetKind::Spans => default_span_insert_columns(),
                InsertTargetKind::Scores => default_score_insert_columns(),
                _ => unreachable!(),
            };
            for ext in &exts {
                if !base.iter().any(|c| c.eq_ignore_ascii_case(&ext.name)) {
                    base.push(ext.name.clone());
                }
            }
            base
        } else {
            requested_cols.to_vec()
        };
        let typed = cols
            .into_iter()
            .map(|c| {
                let ty = if let Some(ext) = exts
                    .iter()
                    .find(|e| e.name.eq_ignore_ascii_case(&c))
                {
                    builtin_extension_to_ch_type(ext)
                } else {
                    match kind {
                        InsertTargetKind::Spans => span_column_ch_type(&c),
                        InsertTargetKind::Scores => score_column_ch_type(&c),
                        _ => ChType::String,
                    }
                };
                (c, ty)
            })
            .collect();
        return Ok((kind, typed));
    }

    if let Ok(schema) = db.custom_tables().describe_table(table) {
        // Enforce write privilege & table grant BEFORE returning column schema to caller!
        db.validate_custom_row_write_scope(table, &mut [], role)?;
        let mut schema_map: BTreeMap<String, ChType> = BTreeMap::new();
        let mut schema_map_lower: BTreeMap<String, ChType> = BTreeMap::new();
        let mut all_cols = Vec::with_capacity(schema.columns.len());
        for col in &schema.columns {
            let ch_ty = custom_col_type_to_ch_type(&col.col_type);
            schema_map.insert(col.name.clone(), ch_ty.clone());
            schema_map_lower.insert(col.name.to_ascii_lowercase(), ch_ty);
            all_cols.push(col.name.clone());
        }
        let cols = if requested_cols.is_empty() {
            all_cols
        } else {
            requested_cols.to_vec()
        };
        let typed = cols
            .into_iter()
            .map(|c| {
                let ty = schema_map
                    .get(&c)
                    .or_else(|| schema_map_lower.get(&c.to_ascii_lowercase()))
                    .cloned()
                    .unwrap_or(ChType::String);
                (c, ty)
            })
            .collect();
        return Ok((InsertTargetKind::CustomTable, typed));
    }

    if is_legacy_score_alias(table) {
        db.ingest_score_json_as_role(&[], role)?;
        let exts = db.builtin_table_extensions("scores");
        let cols = if requested_cols.is_empty() {
            let mut base = default_score_insert_columns();
            for ext in &exts {
                if !base.iter().any(|c| c.eq_ignore_ascii_case(&ext.name)) {
                    base.push(ext.name.clone());
                }
            }
            base
        } else {
            requested_cols.to_vec()
        };
        let typed = cols
            .into_iter()
            .map(|c| {
                let ty = if let Some(ext) = exts
                    .iter()
                    .find(|e| e.name.eq_ignore_ascii_case(&c))
                {
                    builtin_extension_to_ch_type(ext)
                } else {
                    score_column_ch_type(&c)
                };
                (c, ty)
            })
            .collect();
        return Ok((InsertTargetKind::Scores, typed));
    }

    if let Ok(Some(dict_def)) = db.dictionaries().get_dictionary(table) {
        // Enforce write grants and ownership before exposing dictionary column schema.
        db.validate_row_write_scope(table, &mut [], role, Some(&dict_def))?;
        let caller_tenant = principal_caller_tenant_for_db(db, principal);
        let unscoped_admin = db.principal_is_unscoped_admin(principal)?;
        dict_def.check_owner_access(role, unscoped_admin, caller_tenant.as_deref())?;
        let mut schema_map: BTreeMap<String, ChType> = BTreeMap::new();
        let mut all_cols = Vec::new();
        let pk_default_ty = match dict_def.layout {
            crate::storage::dictionaries::DictionaryLayout::Flat => ChType::UInt64,
            _ => ChType::String,
        };
        for pk in &dict_def.primary_keys {
            schema_map.insert(pk.clone(), pk_default_ty.clone());
            all_cols.push(pk.clone());
        }
        for attr in &dict_def.attributes {
            let ch_ty = dict_attr_type_to_ch_type(&attr.attr_type);
            if !schema_map.contains_key(&attr.name) {
                all_cols.push(attr.name.clone());
            }
            schema_map.insert(attr.name.clone(), ch_ty);
        }
        let cols = if requested_cols.is_empty() {
            all_cols
        } else {
            requested_cols.to_vec()
        };
        let typed = cols
            .into_iter()
            .map(|c| {
                let ty = schema_map.get(&c).cloned().unwrap_or(ChType::String);
                (c, ty)
            })
            .collect();
        return Ok((InsertTargetKind::Dictionary, typed));
    }

    // Check generic legacy user table directly without stateless DESCRIBE fallback so missing
    // tables return NotFound (ClickHouse exception code 60) before sending a sample header block.
    if !db.role_can_write(role, &[table]) {
        return Err(DbError::PermissionDenied(format!("missing WRITE on '{table}'")));
    }
    let Some(user_cols) = db.describe_user_table_stateless(table) else {
        return Err(DbError::NotFound(format!(
            "Table {database}.{table} does not exist"
        )));
    };
    if user_cols.is_empty() {
        return Err(DbError::NotFound(format!(
            "Table {database}.{table} does not exist"
        )));
    }
    let mut schema_map: BTreeMap<String, ChType> = BTreeMap::new();
    let mut all_cols = Vec::with_capacity(user_cols.len());
    for (cname, ctype_str) in user_cols {
        let normalized = crate::storage::custom_tables::CustomColType::parse_ch_type(&ctype_str)
            .map(|ct| ct.to_ch_type_str())
            .unwrap_or_else(|_| ctype_str.clone());
        let ch_ty = parse_sql_type_to_ch(&normalized);
        schema_map.insert(cname.clone(), ch_ty);
        all_cols.push(cname);
    }
    let cols = if requested_cols.is_empty() {
        all_cols
    } else {
        requested_cols.to_vec()
    };
    let typed = cols
        .into_iter()
        .map(|c| {
            let ty = schema_map.get(&c).cloned().unwrap_or(ChType::String);
            (c, ty)
        })
        .collect();
    Ok((InsertTargetKind::UserTable, typed))
}

fn apply_span_builtin_extensions(
    sp: &mut Span,
    v: &JsonValue,
    exts: &[crate::engine::BuiltinColumnExtension],
) {
    let Some(obj) = v.as_object() else {
        return;
    };
    // 1. Map declared extension column names (including renamed ones!) cleanly
    //    onto their stable `ext.attr_key` with `CustomColType::coerce_value`.
    for ext in exts {
        let raw_val = obj
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&ext.name))
            .map(|(_, val)| val)
            .or_else(|| {
                sp.attributes
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(&ext.name))
                    .map(|(_, val)| val)
            })
            .cloned();
        if let Some(val) = raw_val
            && !matches!(val, JsonValue::Null)
        {
            let coerced = ext.col_type.coerce_value(&val);
            if !ext.name.eq_ignore_ascii_case(&ext.attr_key)
                && !exts.iter().any(|o| o.attr_key.eq_ignore_ascii_case(&ext.name))
            {
                let alias_keys: Vec<String> = sp
                    .attributes
                    .keys()
                    .filter(|k| k.eq_ignore_ascii_case(&ext.name))
                    .cloned()
                    .collect();
                for ak in alias_keys {
                    sp.attributes.remove(&ak);
                }
            }
            sp.attributes.insert(ext.attr_key.clone(), coerced);
        }
    }
    // 2. Preserve any other undeclared extra top-level keys in attributes.
    for (k, val) in obj {
        let is_declared_ext = exts.iter().any(|e| e.name.eq_ignore_ascii_case(k));
        if !is_declared_ext
            && !is_known_span_top_level_key(k)
            && !is_hidden_span_attr(k)
            && !matches!(val, JsonValue::Null)
            && !sp.attributes.contains_key(k)
        {
            sp.attributes.insert(k.clone(), val.clone());
        }
    }
    // 3. Defense-in-depth reserved-key enforcement: remove any internal span keys supplied via
    //    JSON-stringified `metadata`/`resource_attrs`/`attributes_extra` when the corresponding
    //    top-level ID was NOT provided by the client!
    let has_non_empty = |keys: &[&str]| {
        keys.iter().any(|k| {
            obj.get(*k)
                .and_then(|x| x.as_str())
                .is_some_and(|s| !s.trim().is_empty())
        })
    };
    let has_trace_id = has_non_empty(&["trace_id"]);
    let has_span_id = has_non_empty(&["span_id", "id"]);
    let has_parent_id = has_non_empty(&["parent_span_id", "parent_id"]);
    sp.attributes.retain(|k, _| {
        if !is_hidden_span_attr(k) {
            return true;
        }
        match k.as_str() {
            crate::model::ids::ATTR_RAW_TRACE_ID => has_trace_id,
            crate::model::ids::ATTR_RAW_SPAN_ID => has_span_id,
            crate::model::ids::ATTR_RAW_PARENT_SPAN_ID => has_parent_id,
            _ => false,
        }
    });
}

fn execute_local_insert_in_session(
    db: &TrajectDb,
    table: &str,
    target_kind: InsertTargetKind,
    sample_cols: &[(String, ChType)],
    rows_json: Vec<JsonValue>,
    principal: &AuthenticatedPrincipal,
    session_id: &str,
) -> crate::error::Result<usize> {
    let role = principal.resolved_role.as_deref();
    let (database, table) = crate::query::namespace::split_name(table, "default");
    let count = rows_json.len();
    match target_kind {
        InsertTargetKind::Spans => {
            let exts = db.builtin_table_extensions("spans");
            let mut spans = Vec::with_capacity(rows_json.len());
            for v in &rows_json {
                let mut sp = Span::from_json(v)?;
                apply_span_builtin_extensions(&mut sp, v, &exts);
                spans.push(sp);
            }
            if !principal.is_superuser {
                db.validate_span_json_write_scope(&rows_json, &mut spans, role)?;
                db.ingest_spans_lww_as_role(spans, role)?;
            } else {
                db.ingest_spans_lww(spans)?;
            }
            Ok(count)
        }
        InsertTargetKind::Scores => {
            let exts = db.builtin_table_extensions("scores");
            if exts.is_empty() {
                db.ingest_score_json_as_role(&rows_json, role)
            } else {
                let mut rows_mut = rows_json;
                for row in &mut rows_mut {
                    embed_score_extension_metadata_in_row(row, &exts);
                }
                db.ingest_score_json_as_role(&rows_mut, role)
            }
        }
        InsertTargetKind::CustomTable => {
            if rows_json.is_empty() {
                return Ok(0);
            }
            let mut custom_rows = Vec::with_capacity(rows_json.len());
            for v in rows_json {
                if let JsonValue::Object(map) = v {
                    custom_rows.push(map);
                }
            }
            db.insert_custom_rows_as_role_in(table, Some(database), custom_rows, role)
        }
        InsertTargetKind::Dictionary => {
            if db.is_read_only() {
                return Err(DbError::PermissionDenied(
                    "read-only replica: dictionary writes are not permitted".into(),
                ));
            }
            if db.is_multi_raft_replica_guard() {
                return Err(DbError::PermissionDenied(
                    "multi-raft replica rejects direct external writes; route writes through the coordinator / Raft leader".into(),
                ));
            }
            let dict_def = db.dictionaries().get_dictionary(table)?.ok_or_else(|| {
                DbError::NotFound(format!("dictionary '{table}' not found"))
            })?;
            let caller_tenant = principal_caller_tenant_for_db(db, principal);
            let unscoped_admin = db.principal_is_unscoped_admin(principal)?;
            dict_def.check_owner_access(role, unscoped_admin, caller_tenant.as_deref())?;
            if rows_json.is_empty() {
                return Ok(0);
            }
            // Enforce tenant RLS write-scope on dictionary rows too!
            let mut check_rows = Vec::with_capacity(rows_json.len());
            for v in &rows_json {
                if let JsonValue::Object(map) = v {
                    check_rows.push(map.clone());
                }
            }
            if !unscoped_admin {
                db.validate_row_write_scope(table, &mut check_rows, role, Some(&dict_def))?;
            }
            use crate::storage::dictionaries::DictValue;
            let mut dict_rows = Vec::with_capacity(check_rows.len());
            for map in check_rows {
                dict_rows.push(
                    map.into_iter()
                        .map(|(k, val)| (k, DictValue::from_json(&val)))
                        .collect(),
                );
            }
            db.dictionaries().upsert_rows(table, dict_rows)
        }
        InsertTargetKind::UserTable => {
            if rows_json.is_empty() {
                return Ok(0);
            }
            let col_names: Vec<&str> = sample_cols
                .iter()
                .map(|(c, _)| c.as_str())
                .filter(|c| is_valid_sql_ident(c))
                .collect();
            if col_names.is_empty() {
                return Err(DbError::InvalidArgument(format!(
                    "no valid columns found for INSERT INTO {table}"
                )));
            }
            let mut value_tuples = Vec::with_capacity(rows_json.len());
            for row in &rows_json {
                let mut vals = Vec::with_capacity(col_names.len());
                for cname in &col_names {
                    let v = row.get(cname).unwrap_or(&JsonValue::Null);
                    vals.push(json_value_to_sql_literal(v));
                }
                value_tuples.push(format!("({})", vals.join(", ")));
            }
            let quoted_table = format!("`{}`", table.replace('`', "``"));
            let quoted_cols: Vec<String> = col_names
                .iter()
                .map(|c| format!("`{}`", c.replace('`', "``")))
                .collect();
            let sql = format!(
                "INSERT INTO {} ({}) VALUES {}",
                quoted_table,
                quoted_cols.join(", "),
                value_tuples.join(", ")
            );
            db.query_in_session(&sql, role, session_id)?;
            Ok(count)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_streaming_insert<RW: Read + Write>(
    io: &mut RW,
    handler: &dyn ClickHouseTcpHandler,
    session: &SessionState,
    cfg: &ClickHouseTcpConfig,
    spec: StreamingInsertSpec,
    compression: bool,
    budget: &mut DecodeBudget,
    start: Instant,
) -> io::Result<bool> {
    // 1. Check RBAC write privilege BEFORE accepting any client data!
    if !session.principal.can_write {
        write_exception(
            io,
            CH_ERR_ACCESS_DENIED,
            &format!(
                "role '{}' lacks WRITE privilege for INSERT INTO {}",
                session.principal.actor, spec.raw_table
            ),
        )?;
        io.flush()?;
        return Ok(true);
    }

    // Reject client-supplied internal `__trajectdb_raw_*` columns up front!
    if let Some(bad_col) = spec.columns.iter().find(|c| is_internal_raw_id_attr(c)) {
        write_exception(
            io,
            CH_ERR_ACCESS_DENIED,
            &format!("internal attribute column '{bad_col}' cannot be set by clients"),
        )?;
        io.flush()?;
        return Ok(true);
    }

    // Carry the same namespace through both the schema probe and the actual write.
    let database = spec.raw_table.rsplit_once('.').map_or(session.database.as_str(), |(db, _)| {
        db.trim().trim_matches(['`', '"'])
    });
    if database.is_empty() || !database.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')) {
        write_exception(io, CH_ERR_SYNTAX_ERROR, "invalid INSERT target database")?;
        io.flush()?;
        return Ok(true);
    }
    let target = if database.eq_ignore_ascii_case("default") {
        spec.table
    } else {
        format!("{database}.{}", spec.table)
    };
    // 2. Resolve target & sample block schema via handler
    let sample_cols = match handler.describe_insert_target(
        &target,
        &spec.columns,
        &session.principal,
    ) {
        Ok(cols) => cols,
        Err(e) => {
            let code = map_db_error_to_clickhouse_code(&e);
            write_exception(io, code, &e.to_string())?;
            io.flush()?;
            return Ok(true);
        }
    };

    // 3. Send sample/header Server::Data block (0 rows) describing column names & types
    write_server_data_block(io, session.rev, compression, &sample_cols, &[])?;
    io.flush()?;

    // 4. Read incoming Client::Data blocks until empty terminal block (0 cols / 0 rows)
    let mut rows_json: Vec<JsonValue> = Vec::new();
    let mut total_bytes_in = 0u64;
    // First value error (non-UTF-8 `String` / `FixedString(N)`) in a block that was read to its
    // end. The remaining blocks are then read and discarded up to the empty terminal block, the
    // INSERT stores nothing, and the session is kept, as ClickHouse does when it skips the data
    // of a failed INSERT from a packet boundary. Read and framing errors stay fatal.
    let mut rejected: Option<String> = None;

    loop {
        let pkt = read_varint(io)?;
        match pkt {
            CLIENT_DATA => {
                // Enforce cumulative query-wide element AND byte caps across ALL blocks!
                // The caps keep applying while a rejected INSERT is drained.
                let block =
                    match read_client_data_packet(io, session.rev, compression, true, cfg, budget) {
                        Ok(block) => Some(block),
                        Err(e) if is_block_value_error(&e) => {
                            if rejected.is_none() {
                                rejected = Some(e.to_string());
                            }
                            rows_json = Vec::new();
                            None
                        }
                        Err(e) => return Err(e),
                    };
                if session.rev >= REV_PROFILE_EVENTS_IN_INSERT {
                    write_empty_profile_events(io, session.rev)?;
                    io.flush()?;
                }
                let Some(block) = block else {
                    continue;
                };
                if block.num_columns == 0 && block.num_rows == 0 {
                    break;
                }
                if rejected.is_some() {
                    // Discard the remaining data of a rejected INSERT.
                    continue;
                }
                if rows_json.len().saturating_add(block.num_rows) > cfg.max_block_rows {
                    write_exception(
                        io,
                        CH_ERR_MEMORY_LIMIT_EXCEEDED,
                        &format!("INSERT row count exceeds safety cap {}", cfg.max_block_rows),
                    )?;
                    io.flush()?;
                    return Ok(false);
                }
                if let Some((bad_col, _)) = block
                    .columns
                    .iter()
                    .find(|(c, _)| is_internal_raw_id_attr(c))
                {
                    write_exception(
                        io,
                        CH_ERR_ACCESS_DENIED,
                        &format!("internal attribute column '{bad_col}' cannot be set by clients"),
                    )?;
                    io.flush()?;
                    return Ok(false);
                }
                total_bytes_in += block.approx_bytes as u64;
                let mut row_objs = match block_to_json_rows(block, budget) {
                    Ok(objs) => objs,
                    Err(e) => {
                        write_exception(io, CH_ERR_MEMORY_LIMIT_EXCEEDED, &e.to_string())?;
                        io.flush()?;
                        return Ok(false);
                    }
                };
                for obj in &mut row_objs {
                    strip_spoofed_internal_attrs(obj);
                }
                rows_json.append(&mut row_objs);
            }
            CLIENT_CANCEL => {
                write_exception(io, CH_ERR_QUERY_WAS_CANCELLED, "INSERT was cancelled")?;
                io.flush()?;
                return Ok(true);
            }
            other => {
                write_exception(
                    io,
                    CH_ERR_UNEXPECTED_PACKET,
                    &format!("expected Client::Data during INSERT, got packet {other}"),
                )?;
                io.flush()?;
                return Ok(false);
            }
        }
    }

    if let Some(msg) = rejected {
        write_exception(io, CH_ERR_CORRUPTED_DATA, &msg)?;
        io.flush()?;
        return Ok(true);
    }

    let inserted_rows = rows_json.len() as u64;

    // 5. Ingest decoded rows via backend handler with real RBAC + RLS + transaction guard enforcement
    if let Err(e) = handler.execute_insert_in_session(
        &target,
        rows_json,
        &session.principal,
        &session.session_id,
    ) {
        let code = map_db_error_to_clickhouse_code(&e);
        write_exception(io, code, &e.to_string())?;
        io.flush()?;
        return Ok(true);
    }

    let elapsed_ns = start.elapsed().as_nanos() as u64;
    write_insert_completion(io, session.rev, inserted_rows, total_bytes_in, elapsed_ns)?;
    io.flush()?;
    Ok(true)
}

fn is_known_span_top_level_key(k: &str) -> bool {
    matches!(
        k,
        "trace_id"
            | "span_id"
            | "id"
            | "parent_span_id"
            | "parent_id"
            | "session_id"
            | "trace_session_id"
            | "conversation_id"
            | "user_id"
            | "end_user_id"
            | "agent_name"
            | "service_name"
            | "agent_version"
            | "generation_id"
            | "rollout_group_id"
            | "embodiment_id"
            | "name"
            | "operation_name"
            | "kind"
            | "observation_type"
            | "type"
            | "provider"
            | "llm_provider"
            | "model"
            | "model_name"
            | "start_ns"
            | "end_ns"
            | "start_time"
            | "end_time"
            | "start_time_unix_nano"
            | "end_time_unix_nano"
            | "timestamp"
            | "latency_ms"
            | "duration_ms"
            | "status"
            | "status_code"
            | "status_message"
            | "finish_reason"
            | "input_tokens"
            | "prompt_tokens"
            | "output_tokens"
            | "completion_tokens"
            | "cache_read_tokens"
            | "cache_write_tokens"
            | "reasoning_tokens"
            | "cost_usd"
            | "cost"
            | "total_cost"
            | "step_index"
            | "tool_name"
            | "mcp_method"
            | "mcp_resource_uri"
            | "input_messages"
            | "input"
            | "input_text"
            | "output"
            | "output_text"
            | "tool_args"
            | "tool_result"
            | "experiment_id"
            | "dataset_item_id"
            | "forked_from_trace"
            | "forked_from_step"
            | "embedding"
            | "tags"
            | "attributes"
            | "attrs_string"
            | "attrs_number"
            | "attrs_bool"
            | "attributes_extra"
            | "resource_attrs"
            | "metadata"
            | "project_id"
            | "tracer_project_id"
            | "org_id"
            | "organization_id"
            | "workspace_id"
            | "environment"
    )
}

fn json_value_to_sql_literal(v: &JsonValue) -> String {
    match v {
        JsonValue::Null => "NULL".into(),
        JsonValue::Bool(b) => if *b { "TRUE" } else { "FALSE" }.into(),
        JsonValue::Int(i) => i.to_string(),
        JsonValue::Float(f) => {
            if f.is_nan() && f.is_sign_negative() {
                "-nan".into()
            } else {
                crate::codec::json::format_f64_shortest(*f)
            }
        }
        JsonValue::String(s) => format!("'{}'", s.replace('\'', "''")),
        other => format!("'{}'", other.to_canonical_string().replace('\'', "''")),
    }
}

// ============================================================================
// ClickHouse Native Type System & Columnar Block Codec
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChType {
    UInt8,
    UInt16,
    UInt32,
    UInt64,
    UInt128,
    Int8,
    Int16,
    Int32,
    Int64,
    Int128,
    Float32,
    Float64,
    Bool,
    Nothing,
    String,
    FixedString(usize),
    DateTime,
    DateTimeTz(String),
    DateTime64(u32),
    DateTime64Tz(u32, String),
    Date,
    Date32,
    Uuid,
    Decimal(u8, u8),
    Enum8(Vec<(String, i8)>),
    Enum16(Vec<(String, i16)>),
    IPv4,
    IPv6,
    Tuple(Vec<ChType>),
    AggregateFunction(String),
    Nullable(Box<ChType>),
    LowCardinality(Box<ChType>),
    Array(Box<ChType>),
    Map(Box<ChType>, Box<ChType>),
}

impl ChType {
    pub fn to_wire_name(&self) -> String {
        match self {
            ChType::UInt8 => "UInt8".into(),
            ChType::UInt16 => "UInt16".into(),
            ChType::UInt32 => "UInt32".into(),
            ChType::UInt64 => "UInt64".into(),
            ChType::UInt128 => "UInt128".into(),
            ChType::Int8 => "Int8".into(),
            ChType::Int16 => "Int16".into(),
            ChType::Int32 => "Int32".into(),
            ChType::Int64 => "Int64".into(),
            ChType::Int128 => "Int128".into(),
            ChType::Float32 => "Float32".into(),
            ChType::Float64 => "Float64".into(),
            ChType::Bool => "Bool".into(),
            ChType::Nothing => "Nothing".into(),
            ChType::String => "String".into(),
            ChType::FixedString(n) => format!("FixedString({n})"),
            ChType::DateTime => "DateTime".into(),
            ChType::DateTimeTz(zone) => format!("DateTime('{}')", zone.replace('\'', "''")),
            ChType::DateTime64(scale) => format!("DateTime64({scale})"),
            ChType::DateTime64Tz(scale, zone) => {
                format!("DateTime64({scale}, '{}')", zone.replace('\'', "''"))
            }
            ChType::Date => "Date".into(),
            ChType::Date32 => "Date32".into(),
            ChType::Uuid => "UUID".into(),
            ChType::Decimal(p, s) => format!("Decimal({p}, {s})"),
            ChType::Enum8(entries) => {
                let parts: Vec<String> = entries
                    .iter()
                    .map(|(k, v)| format!("'{}' = {v}", k.replace('\'', "\\'")))
                    .collect();
                format!("Enum8({})", parts.join(", "))
            }
            ChType::Enum16(entries) => {
                let parts: Vec<String> = entries
                    .iter()
                    .map(|(k, v)| format!("'{}' = {v}", k.replace('\'', "\\'")))
                    .collect();
                format!("Enum16({})", parts.join(", "))
            }
            ChType::IPv4 => "IPv4".into(),
            ChType::IPv6 => "IPv6".into(),
            ChType::Tuple(elems) => {
                let parts: Vec<String> = elems.iter().map(ChType::to_wire_name).collect();
                format!("Tuple({})", parts.join(", "))
            }
            ChType::AggregateFunction(_) => "String".into(),
            ChType::Nullable(inner) => format!("Nullable({})", inner.to_wire_name()),
            ChType::LowCardinality(inner) => format!("LowCardinality({})", inner.to_wire_name()),
            ChType::Array(inner) => format!("Array({})", inner.to_wire_name()),
            ChType::Map(k, v) => format!("Map({}, {})", k.to_wire_name(), v.to_wire_name()),
        }
    }

    pub fn parse(spec: &str) -> io::Result<Self> {
        Self::parse_with_depth(spec, 0)
    }

    fn parse_with_depth(spec: &str, depth: usize) -> io::Result<Self> {
        if depth >= MAX_TYPE_NESTING_DEPTH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("ClickHouse type nesting depth exceeds limit {MAX_TYPE_NESTING_DEPTH}"),
            ));
        }
        let s = spec.trim();
        if let Some(inner) = strip_wrapper(s, "Nullable") {
            return Ok(ChType::Nullable(Box::new(Self::parse_with_depth(
                inner,
                depth + 1,
            )?)));
        }
        if let Some(inner) = strip_wrapper(s, "LowCardinality") {
            return Ok(ChType::LowCardinality(Box::new(Self::parse_with_depth(
                inner,
                depth + 1,
            )?)));
        }
        if let Some(inner) = strip_wrapper(s, "Array") {
            return Ok(ChType::Array(Box::new(Self::parse_with_depth(
                inner,
                depth + 1,
            )?)));
        }
        if let Some(inner) = strip_wrapper(s, "Map") {
            let (k_str, v_str) = split_top_level_comma(inner).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid Map type '{spec}'"),
                )
            })?;
            return Ok(ChType::Map(
                Box::new(Self::parse_with_depth(k_str, depth + 1)?),
                Box::new(Self::parse_with_depth(v_str, depth + 1)?),
            ));
        }
        if let Some(inner) = strip_wrapper(s, "Tuple") {
            let parts = split_top_level_commas(inner);
            if parts.is_empty() || parts.len() > 64 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid Tuple arity in '{spec}'"),
                ));
            }
            let mut elems = Vec::with_capacity(parts.len());
            for p in parts {
                // Support both unnamed `Tuple(Int64, String)` and named `Tuple(a Int64, b String)`
                let elem_ty = match Self::parse_with_depth(p, depth + 1) {
                    Ok(t) => t,
                    Err(_) => {
                        if let Some(ty_part) = strip_named_tuple_element_prefix(p) {
                            Self::parse_with_depth(ty_part, depth + 1)?
                        } else {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("invalid Tuple element '{p}'"),
                            ));
                        }
                    }
                };
                elems.push(elem_ty);
            }
            return Ok(ChType::Tuple(elems));
        }
        if let Some(inner) = strip_wrapper(s, "FixedString") {
            let n = inner.trim().parse::<usize>().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid FixedString size '{spec}'"),
                )
            })?;
            if n == 0 || n > MAX_FIXED_STRING_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("FixedString size {n} out of range (1..={MAX_FIXED_STRING_BYTES})"),
                ));
            }
            return Ok(ChType::FixedString(n));
        }
        if s == "DateTime"
            || strip_wrapper(s, "DateTime").is_some()
            || strip_wrapper(s, "DateTime64").is_some()
        {
            let ty = crate::storage::custom_tables::CustomColType::parse_ch_type(s)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            return Ok(custom_col_type_to_ch_type(&ty));
        }
        if strip_wrapper(s, "Decimal32").is_some()
            || strip_wrapper(s, "Decimal64").is_some()
            || strip_wrapper(s, "Decimal128").is_some()
            || strip_wrapper(s, "Decimal256").is_some()
            || strip_wrapper(s, "Decimal").is_some()
        {
            let ty = crate::storage::custom_tables::CustomColType::parse_ch_type(s)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            return Ok(custom_col_type_to_ch_type(&ty));
        }
        if let Some(inner) = strip_wrapper(s, "Enum8") {
            let entries = parse_enum_entries_i8(inner)?;
            return Ok(ChType::Enum8(entries));
        }
        if let Some(inner) = strip_wrapper(s, "Enum16") {
            let entries = parse_enum_entries_i16(inner)?;
            return Ok(ChType::Enum16(entries));
        }
        if strip_wrapper(s, "Vector").is_some() {
            return Ok(ChType::Array(Box::new(ChType::Float32)));
        }
        if let Some(inner) = strip_wrapper(s, "SimpleAggregateFunction")
            && let Some((_, val_ty)) = split_top_level_comma(inner)
        {
            return Self::parse_with_depth(val_ty.trim(), depth + 1);
        }
        if let Some(inner) = strip_wrapper(s, "AggregateFunction") {
            return Ok(ChType::AggregateFunction(inner.trim().to_string()));
        }
        if is_semistructured_ch_type_hint(s) {
            return Ok(ChType::String);
        }
        match s {
            "UInt8" => Ok(ChType::UInt8),
            "UInt16" => Ok(ChType::UInt16),
            "UInt32" => Ok(ChType::UInt32),
            "UInt64" => Ok(ChType::UInt64),
            "UInt128" => Ok(ChType::UInt128),
            "Int8" => Ok(ChType::Int8),
            "Int16" => Ok(ChType::Int16),
            "Int32" => Ok(ChType::Int32),
            "Int64" => Ok(ChType::Int64),
            "Int128" => Ok(ChType::Int128),
            "Float32" => Ok(ChType::Float32),
            "Float64" => Ok(ChType::Float64),
            "Bool" | "Boolean" => Ok(ChType::Bool),
            "Nothing" => Ok(ChType::Nothing),
            "String" => Ok(ChType::String),
            "Date" => Ok(ChType::Date),
            "Date32" => Ok(ChType::Date32),
            "UUID" => Ok(ChType::Uuid),
            "IPv4" => Ok(ChType::IPv4),
            "IPv6" => Ok(ChType::IPv6),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported ClickHouse column type '{other}'"),
            )),
        }
    }
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut start = 0usize;
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                if i + 1 < bytes.len() && bytes[i + 1] == q {
                    i += 2;
                    continue;
                }
                quote = None;
            }
        } else {
            match b {
                b'\'' | b'"' | b'`' => quote = Some(b),
                b'(' => depth += 1,
                b')' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => {
                    let part = s[start..i].trim();
                    if !part.is_empty() {
                        out.push(part);
                    }
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn strip_named_tuple_element_prefix(elem: &str) -> Option<&str> {
    let s = elem.trim();
    let bytes = s.as_bytes();
    if let Some(&first) = bytes.first()
        && (first == b'`' || first == b'"')
    {
        let mut i = 1usize;
        while i < bytes.len() {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if bytes[i] == first {
                if i + 1 < bytes.len() && bytes[i + 1] == first {
                    i += 2;
                    continue;
                }
                let rest = s[i + 1..].trim();
                if !rest.is_empty() && !rest.starts_with('(') && !rest.starts_with('=') {
                    return Some(rest);
                }
                return None;
            }
            i += 1;
        }
        return None;
    }
    let (lead, rest) = s.split_once(char::is_whitespace)?;
    let rest = rest.trim();
    if !lead.is_empty()
        && !lead.contains('(')
        && !lead.contains(')')
        && !lead.contains('\'')
        && !lead.contains(',')
        && !rest.is_empty()
        && !rest.starts_with('(')
        && !rest.starts_with('=')
    {
        Some(rest)
    } else {
        None
    }
}

fn parse_enum_entry(part: &str) -> io::Result<(String, i64)> {
    let (lhs, rhs) = part.rsplit_once('=').ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid Enum entry '{part}'"),
        )
    })?;
    let label = lhs
        .trim()
        .trim_matches('\'')
        .replace("\\'", "'")
        .replace("''", "'");
    let code = rhs.trim().parse::<i64>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid Enum code in '{part}'"),
        )
    })?;
    Ok((label, code))
}

fn parse_enum_entries_i8(inner: &str) -> io::Result<Vec<(String, i8)>> {
    let parts = split_top_level_commas(inner);
    if parts.len() > 256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Enum8 exceeds 256 variants",
        ));
    }
    let mut out = Vec::with_capacity(parts.len());
    for p in parts {
        let (k, v) = parse_enum_entry(p)?;
        let v8 = i8::try_from(v).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, format!("Enum8 value {v} out of range"))
        })?;
        out.push((k, v8));
    }
    Ok(out)
}

fn parse_enum_entries_i16(inner: &str) -> io::Result<Vec<(String, i16)>> {
    let parts = split_top_level_commas(inner);
    if parts.len() > 65536 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Enum16 exceeds 65536 variants",
        ));
    }
    let mut out = Vec::with_capacity(parts.len());
    for p in parts {
        let (k, v) = parse_enum_entry(p)?;
        let v16 = i16::try_from(v).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Enum16 value {v} out of range"),
            )
        })?;
        out.push((k, v16));
    }
    Ok(out)
}

fn strip_wrapper<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(prefix)?;
    if !rest.starts_with('(') || !rest.ends_with(')') {
        return None;
    }
    let bytes = rest.as_bytes();
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                if i + 1 < bytes.len() && bytes[i + 1] == q {
                    i += 2;
                    continue;
                }
                quote = None;
            }
        } else {
            match b {
                b'\'' | b'"' | b'`' => quote = Some(b),
                b'(' => depth += 1,
                b')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 && i != bytes.len() - 1 {
                        return None;
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    if depth == 0 && quote.is_none() {
        Some(&rest[1..rest.len() - 1])
    } else {
        None
    }
}

fn split_top_level_comma(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                if i + 1 < bytes.len() && bytes[i + 1] == q {
                    i += 2;
                    continue;
                }
                quote = None;
            }
        } else {
            match b {
                b'\'' | b'"' | b'`' => quote = Some(b),
                b'(' => depth += 1,
                b')' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => return Some((s[..i].trim(), s[i + 1..].trim())),
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn parse_sql_type_to_ch(t: &str) -> ChType {
    match t.trim().to_ascii_uppercase().as_str() {
        "INT" | "INTEGER" | "BIGINT" | "INT64" => ChType::Int64,
        "UINT64" => ChType::UInt64,
        "FLOAT" | "DOUBLE" | "DOUBLE PRECISION" | "REAL" | "FLOAT64" => ChType::Float64,
        "BOOL" | "BOOLEAN" => ChType::Bool,
        "TIMESTAMP" => ChType::DateTime64(9),
        _ => ChType::String,
    }
}

fn infer_clickhouse_type(col_name: &str, rows: &[Vec<JsonValue>], col_idx: usize) -> ChType {
    let mut has_null = false;
    let mut has_int = false;
    let mut has_neg_int = false;
    let mut has_float = false;
    let mut has_bool = false;
    let mut has_str = false;
    let mut has_array = false;
    let mut has_object = false;
    let mut all_strings_iso_ts = true;
    let mut str_count = 0usize;

    for r in rows {
        match r.get(col_idx) {
            None | Some(JsonValue::Null) => has_null = true,
            Some(JsonValue::Int(i)) => {
                has_int = true;
                if *i < 0 {
                    has_neg_int = true;
                }
            }
            Some(JsonValue::UInt(_)) => {
                has_int = true;
            }
            Some(JsonValue::Float(_)) => has_float = true,
            Some(JsonValue::Bool(_)) => has_bool = true,
            Some(JsonValue::String(s)) => {
                has_str = true;
                str_count += 1;
                if parse_iso8601_to_ns(s).is_none() {
                    all_strings_iso_ts = false;
                }
            }
            Some(JsonValue::Array(_)) => has_array = true,
            Some(JsonValue::Object(_)) => has_object = true,
        }
    }

    let name_low = col_name.to_ascii_lowercase();
    let is_ts_name = matches!(
        name_low.as_str(),
        "start_time" | "end_time" | "timestamp" | "created_at" | "updated_at"
    );

    let base = if has_array && !has_int && !has_float && !has_bool && !has_str && !has_object {
        let mut elem_int = false;
        let mut elem_float = false;
        let mut elem_bool = false;
        let mut elem_other = false;
        for r in rows {
            if let Some(JsonValue::Array(arr)) = r.get(col_idx) {
                for item in arr {
                    match item {
                        JsonValue::Int(_) => elem_int = true,
                        JsonValue::Float(_) => elem_float = true,
                        JsonValue::Bool(_) => elem_bool = true,
                        JsonValue::Null => {}
                        _ => elem_other = true,
                    }
                }
            }
        }
        let elem_ty = if elem_int && !elem_float && !elem_bool && !elem_other {
            ChType::Int64
        } else if elem_float && !elem_bool && !elem_other {
            ChType::Float64
        } else if elem_bool && !elem_int && !elem_float && !elem_other {
            ChType::Bool
        } else {
            ChType::String
        };
        return ChType::Array(Box::new(elem_ty));
    } else if has_object && !has_int && !has_float && !has_bool && !has_str && !has_array {
        return ChType::Map(Box::new(ChType::String), Box::new(ChType::String));
    } else if has_str && !has_int && !has_float && !has_bool && !has_array && !has_object {
        if is_ts_name && str_count > 0 && all_strings_iso_ts {
            ChType::DateTime64(9)
        } else {
            ChType::String
        }
    } else if has_float && !has_bool && !has_str && !has_array && !has_object {
        ChType::Float64
    } else if has_int && !has_float && !has_bool && !has_str && !has_array && !has_object {
        if !has_neg_int
            && matches!(
                name_low.as_str(),
                "start_ns"
                    | "end_ns"
                    | "input_tokens"
                    | "output_tokens"
                    | "total_tokens"
                    | "cache_read_tokens"
                    | "cache_write_tokens"
                    | "reasoning_tokens"
                    | "created_ns"
                    | "version_ns"
            )
        {
            ChType::UInt64
        } else {
            ChType::Int64
        }
    } else if has_bool && !has_int && !has_float && !has_str && !has_array && !has_object {
        ChType::Bool
    } else if !has_int && !has_float && !has_bool && !has_str && !has_array && !has_object {
        // Empty result or all nulls: infer from well-known column names, else String.
        match name_low.as_str() {
            "count" | "cnt" | "row_count" => ChType::Int64,
            "start_ns" | "end_ns" | "input_tokens" | "output_tokens" | "total_tokens" => {
                ChType::UInt64
            }
            "cost_usd" | "latency_ms" | "value_num" => ChType::Float64,
            "tags" => return ChType::Array(Box::new(ChType::String)),
            "attributes" => {
                return ChType::Map(Box::new(ChType::String), Box::new(ChType::String));
            }
            _ => ChType::String,
        }
    } else {
        // Mixed types -> safe String representation
        ChType::String
    };

    if has_null && !rows.is_empty() {
        ChType::Nullable(Box::new(base))
    } else {
        base
    }
}

/// Cumulative per-query byte budget & per-block element budget preventing OOM amplification
/// across deeply nested `Array`/`Map`/`LowCardinality` columns and multi-block `INSERT` streams.
struct DecodeBudget {
    remaining_bytes: usize,
    total_decoded_bytes: usize,
    block_elements_cap: usize,
    remaining_block_elements: usize,
    /// First non-UTF-8 `String` / `FixedString(N)` value seen in the block being read.
    /// `read_block_inner` reads the block to its end and then returns it as a
    /// [`BlockValueError`], so the stream stays at a packet boundary.
    invalid_utf8: Option<String>,
}

impl DecodeBudget {
    fn new(max_query_bytes: usize, max_block_elements: usize) -> Self {
        Self {
            remaining_bytes: max_query_bytes,
            total_decoded_bytes: 0,
            block_elements_cap: max_block_elements,
            remaining_block_elements: max_block_elements,
            invalid_utf8: None,
        }
    }

    /// Record the first invalid UTF-8 value of the current block and keep reading.
    fn note_invalid_utf8(&mut self, msg: impl FnOnce() -> String) {
        if self.invalid_utf8.is_none() {
            self.invalid_utf8 = Some(msg());
        }
    }

    fn consume_bytes(&mut self, bytes: usize) -> io::Result<()> {
        if bytes > self.remaining_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "decoded query payload exceeds budget (requested {bytes}B, remaining {}B)",
                    self.remaining_bytes
                ),
            ));
        }
        self.remaining_bytes -= bytes;
        self.total_decoded_bytes = self.total_decoded_bytes.saturating_add(bytes);
        Ok(())
    }

    fn consume_elements(&mut self, count: usize) -> io::Result<()> {
        if count > self.remaining_block_elements {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "decoded block element count {count} exceeds remaining cap {} (max {})",
                    self.remaining_block_elements, self.block_elements_cap
                ),
            ));
        }
        self.remaining_block_elements -= count;
        Ok(())
    }
}

/// A block that was read to its end but holds a value TrajectDB does not store (non-UTF-8
/// `String` / `FixedString(N)` bytes). Unlike framing and read errors, the stream is at a packet
/// boundary, so a Native TCP INSERT can drain the remaining blocks and keep the session. Every
/// other caller treats it like any other decode error.
#[derive(Debug)]
struct BlockValueError(String);

impl std::fmt::Display for BlockValueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BlockValueError {}

fn is_block_value_error(err: &io::Error) -> bool {
    err.get_ref().is_some_and(|inner| inner.is::<BlockValueError>())
}

struct DecodedBlock {
    num_columns: usize,
    num_rows: usize,
    columns: Vec<(String, Vec<JsonValue>)>,
    approx_bytes: usize,
}

fn charge_row_map_materialization_budget(
    block: &DecodedBlock,
    budget: &mut DecodeBudget,
) -> io::Result<()> {
    if block.num_rows == 0 {
        return Ok(());
    }
    let mut est_bytes = block.num_rows.saturating_mul(64);
    for (col_name, _) in &block.columns {
        let per_col = block
            .num_rows
            .saturating_mul(col_name.len().saturating_add(64));
        est_bytes = est_bytes.saturating_add(per_col);
    }
    budget.consume_bytes(est_bytes)
}

fn block_to_json_rows(block: DecodedBlock, budget: &mut DecodeBudget) -> io::Result<Vec<JsonValue>> {
    charge_row_map_materialization_budget(&block, budget)?;
    let mut rows = Vec::with_capacity(block.num_rows.min(4096));
    for r in 0..block.num_rows {
        let mut obj = BTreeMap::new();
        for (name, vals) in &block.columns {
            if let Some(v) = vals.get(r) {
                obj.insert(name.clone(), v.clone());
            }
        }
        rows.push(JsonValue::Object(obj));
    }
    Ok(rows)
}

fn read_client_data_packet<R: Read>(
    r: &mut R,
    rev: u64,
    compression: bool,
    allow_non_empty: bool,
    cfg: &ClickHouseTcpConfig,
    budget: &mut DecodeBudget,
) -> io::Result<DecodedBlock> {
    if rev >= REV_TEMPORARY_TABLES {
        let _table_name = read_ch_string(r, MAX_COLUMN_NAME_BYTES)?;
    }
    if compression {
        let mut cr = CompressedFrameReader::new(r, cfg.max_packet_bytes);
        read_block_inner(&mut cr, rev, allow_non_empty, cfg, budget)
    } else {
        read_block_inner(r, rev, allow_non_empty, cfg, budget)
    }
}

fn read_block_info<R: Read>(r: &mut R) -> io::Result<()> {
    const MAX_BLOCK_INFO_FIELDS: usize = 16;
    for _ in 0..MAX_BLOCK_INFO_FIELDS {
        let field_num = read_varint(r)?;
        match field_num {
            0 => return Ok(()),
            1 => {
                let _is_overflows = read_u8(r)?;
            }
            2 => {
                let _bucket_num = read_i32_le(r)?;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unknown BlockInfo field {field_num}"),
                ));
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "BlockInfo exceeded maximum field count without terminator",
    ))
}

fn write_block_info<W: Write>(w: &mut W) -> io::Result<()> {
    write_varint(w, 1)?; // is_overflows
    w.write_all(&[0u8])?;
    write_varint(w, 2)?; // bucket_num
    w.write_all(&(-1i32).to_le_bytes())?;
    write_varint(w, 0)?; // end of BlockInfo
    Ok(())
}

fn read_block_inner<R: Read>(
    r: &mut R,
    rev: u64,
    allow_non_empty: bool,
    cfg: &ClickHouseTcpConfig,
    budget: &mut DecodeBudget,
) -> io::Result<DecodedBlock> {
    budget.invalid_utf8 = None;
    if rev >= REV_BLOCK_INFO {
        read_block_info(r)?;
    }
    let raw_cols = read_varint(r)?;
    let raw_rows = read_varint(r)?;
    let num_columns = usize::try_from(raw_cols).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("block column count {raw_cols} overflows usize"),
        )
    })?;
    let num_rows = usize::try_from(raw_rows).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("block row count {raw_rows} overflows usize"),
        )
    })?;

    if !allow_non_empty && (num_columns > 0 || num_rows > 0) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "role lacks WRITE privilege for non-empty Client::Data block",
        ));
    }

    if num_columns > cfg.max_block_columns {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "block column count {num_columns} exceeds cap {}",
                cfg.max_block_columns
            ),
        ));
    }
    if num_rows > cfg.max_block_rows {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("block row count {num_rows} exceeds cap {}", cfg.max_block_rows),
        ));
    }

    if num_columns == 0 && num_rows > 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid ClickHouse block: 0 columns with {num_rows} rows"),
        ));
    }

    let bytes_before = budget.total_decoded_bytes;
    if num_columns > 0 || num_rows > 0 {
        budget.consume_bytes(16)?;
    }
    let mut columns = Vec::with_capacity(num_columns.min(256));

    for _ in 0..num_columns {
        let col_name = read_ch_string(r, MAX_COLUMN_NAME_BYTES)?;
        let col_type_str = read_ch_string(r, MAX_COLUMN_TYPE_BYTES)?;
        budget.consume_bytes(
            col_name
                .len()
                .saturating_add(col_type_str.len())
                .saturating_add(8),
        )?;
        let has_custom_ser = if rev >= REV_CUSTOM_SERIALIZATION {
            read_u8(r)? != 0
        } else {
            false
        };
        if has_custom_ser {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("custom sparse serialization not supported for column '{col_name}'"),
            ));
        }

        let ch_ty = ChType::parse(&col_type_str)?;
        let vals = if num_rows > 0 {
            read_column_state_prefix(r, &ch_ty)?;
            read_column_data(r, &ch_ty, num_rows, budget)?
        } else {
            Vec::new()
        };
        columns.push((col_name, vals));
    }

    // UTF-8 is checked per value while decoding, but reported only once the whole block has
    // been read, so the caller is at a packet boundary when it sees the error.
    if let Some(msg) = budget.invalid_utf8.take() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            BlockValueError(msg),
        ));
    }

    let approx_bytes = budget.total_decoded_bytes.saturating_sub(bytes_before);

    Ok(DecodedBlock {
        num_columns,
        num_rows,
        columns,
        approx_bytes,
    })
}

fn write_server_data_block<W: Write>(
    w: &mut W,
    rev: u64,
    compression: bool,
    col_specs: &[(String, ChType)],
    rows: &[Vec<JsonValue>],
) -> io::Result<usize> {
    let mut raw_buf =
        Vec::with_capacity(rows.len().saturating_mul(col_specs.len()).saturating_mul(16) + 128);
    write_block_uncompressed(&mut raw_buf, rev, col_specs, rows)?;
    write_varint(w, SERVER_DATA)?;
    if rev >= REV_TEMPORARY_TABLES {
        write_ch_string(w, "")?;
    }
    if compression {
        let frame = encode_clickhouse_lz4_frame(&raw_buf);
        w.write_all(&frame)?;
        Ok(raw_buf.len())
    } else {
        w.write_all(&raw_buf)?;
        Ok(raw_buf.len())
    }
}

fn write_block_uncompressed<W: Write>(
    w: &mut W,
    rev: u64,
    col_specs: &[(String, ChType)],
    rows: &[Vec<JsonValue>],
) -> io::Result<()> {
    if rev >= REV_BLOCK_INFO {
        write_block_info(w)?;
    }
    write_varint(w, col_specs.len() as u64)?;
    write_varint(w, rows.len() as u64)?;

    for (col_idx, (name, ch_ty)) in col_specs.iter().enumerate() {
        write_ch_string(w, name)?;
        write_ch_string(w, &ch_ty.to_wire_name())?;
        if rev >= REV_CUSTOM_SERIALIZATION {
            w.write_all(&[0u8])?; // has_custom_serialization = false
        }
        if !rows.is_empty() {
            let col_vals: Vec<&JsonValue> = rows
                .iter()
                .map(|r| r.get(col_idx).unwrap_or(&JsonValue::Null))
                .collect();
            write_column_state_prefix(w, ch_ty)?;
            write_column_data(w, ch_ty, &col_vals)?;
        }
    }
    Ok(())
}

/// Encode `(cols, rows)` as a ClickHouse HTTP `FORMAT Native` (`rev = 0`, no BlockInfo /
/// custom-serialization header) binary columnar block for `clickhouse-connect` & `dbt-clickhouse`.
pub fn encode_http_native_block(cols: &[String], rows: &[RowMap]) -> Vec<u8> {
    encode_http_native_block_with_hints_and_rev(cols, rows, &[], 0)
}

/// Resolve ClickHouse Native wire column specs once for a positional row set so multi-block
/// chunked streaming encodes every block with identical wire types.
pub(crate) fn resolve_http_native_col_specs(
    cols: &[String],
    rows: &[Vec<JsonValue>],
    type_hints: &[String],
) -> Vec<(String, ChType)> {
    cols.iter()
        .enumerate()
        .map(|(i, name)| {
            let hint = type_hints.get(i).map(String::as_str);
            (
                name.clone(),
                resolve_column_ch_type(name, hint, rows, i, false),
            )
        })
        .collect()
}

/// Encode a single positional-row slice as a ClickHouse HTTP `FORMAT Native` block for wire
/// revision `rev` using pre-resolved `col_specs`.
pub(crate) fn try_encode_http_native_chunk(
    col_specs: &[(String, ChType)],
    rows: &[Vec<JsonValue>],
    rev: u64,
) -> io::Result<Vec<u8>> {
    let cap = rows
        .len()
        .saturating_mul(col_specs.len())
        .saturating_mul(16)
        .min(4 * 1024 * 1024)
        .saturating_add(64);
    let mut out = Vec::with_capacity(cap);
    write_block_uncompressed(&mut out, rev, col_specs, rows)?;
    Ok(out)
}

pub(crate) fn try_encode_http_native_block_rows_with_hints_and_rev(
    cols: &[String],
    rows: &[Vec<JsonValue>],
    type_hints: &[String],
    rev: u64,
) -> io::Result<Vec<u8>> {
    let col_specs = resolve_http_native_col_specs(cols, rows, type_hints);
    if rev == 0 {
        return try_encode_http_native_chunk(&col_specs, rows, 0);
    }
    let mut out = Vec::with_capacity(rows.len().saturating_mul(cols.len()).saturating_mul(16) + 64);
    write_block_uncompressed(&mut out, rev, &col_specs, rows)?;
    Ok(out)
}

pub(crate) fn encode_http_native_block_rows_with_hints_and_rev(
    cols: &[String],
    rows: &[Vec<JsonValue>],
    type_hints: &[String],
    rev: u64,
) -> Vec<u8> {
    try_encode_http_native_block_rows_with_hints_and_rev(cols, rows, type_hints, rev)
        .unwrap_or_default()
}

/// Schema-aware ClickHouse HTTP `FORMAT Native` encoder using declared column type hints when
/// available (`rev = 0`), matching Native TCP `:9000` wire types identically.
pub fn encode_http_native_block_with_hints(
    cols: &[String],
    rows: &[RowMap],
    type_hints: &[String],
) -> Vec<u8> {
    encode_http_native_block_with_hints_and_rev(cols, rows, type_hints, 0)
}

/// Schema-aware ClickHouse HTTP `FORMAT Native` encoder respecting a client-negotiated
/// `?client_protocol_version=<rev>` parameter (`BlockInfo` for `rev >= REV_BLOCK_INFO`,
/// custom-serialization flag byte for `rev >= REV_CUSTOM_SERIALIZATION`).
pub fn encode_http_native_block_with_hints_and_rev(
    cols: &[String],
    rows: &[RowMap],
    type_hints: &[String],
    rev: u64,
) -> Vec<u8> {
    let row_vecs: Vec<Vec<JsonValue>> = rows
        .iter()
        .map(|rm| {
            cols.iter()
                .map(|c| rm.get(c).cloned().unwrap_or(JsonValue::Null))
                .collect()
        })
        .collect();
    encode_http_native_block_rows_with_hints_and_rev(cols, &row_vecs, type_hints, rev)
}

/// Wrap raw ClickHouse HTTP `FORMAT Native` bytes in ClickHouse compressed block frames
/// (`CityHash128` + LZ4 or ZSTD) when the client requests `?compress=1`.
pub fn encode_http_native_compressed_frames(raw: &[u8], method: &str) -> Vec<u8> {
    const CHUNK_BYTES: usize = 1024 * 1024;
    if raw.is_empty() {
        return Vec::new();
    }
    let use_zstd = method.eq_ignore_ascii_case("zstd");
    let mut out = Vec::with_capacity(raw.len() + 32);
    for chunk in raw.chunks(CHUNK_BYTES) {
        let frame = if use_zstd {
            encode_clickhouse_zstd_frame(chunk)
        } else {
            encode_clickhouse_lz4_frame(chunk)
        };
        out.extend_from_slice(&frame);
    }
    out
}

/// Decode one or more concatenated ClickHouse HTTP `FORMAT Native` (`rev = 0`) binary columnar
/// blocks into `(column_names, rows)` with full ClickHouse type & budget validation.
pub fn decode_http_native_blocks(bytes: &[u8]) -> crate::error::Result<(Vec<String>, Vec<RowMap>)> {
    if bytes.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let cfg = ClickHouseTcpConfig::new("127.0.0.1:0");
    let mut budget = DecodeBudget::new(cfg.max_query_decoded_bytes, MAX_ELEMENTS_PER_BLOCK);
    let mut cursor = io::Cursor::new(bytes);
    let mut cols: Vec<String> = Vec::new();
    let mut all_rows: Vec<RowMap> = Vec::new();

    while (cursor.position() as usize) < bytes.len() {
        // Enforce a single cumulative query-wide element AND byte budget across ALL blocks!
        let block = read_block_inner(&mut cursor, 0, true, &cfg, &mut budget).map_err(|e| {
            let msg = e.to_string();
            if msg.contains("exceeds budget") || msg.contains("exceeds remaining cap") {
                DbError::PayloadTooLarge(format!(
                    "ClickHouse HTTP FORMAT Native payload exceeds decode budget: {msg}"
                ))
            } else {
                DbError::Codec(format!("invalid ClickHouse HTTP FORMAT Native block: {msg}"))
            }
        })?;
        if block.num_columns == 0 && block.num_rows == 0 {
            continue;
        }
        if cols.is_empty() {
            cols = block.columns.iter().map(|(n, _)| n.clone()).collect();
        }
        if all_rows.len().saturating_add(block.num_rows) > cfg.max_block_rows {
            return Err(DbError::PayloadTooLarge(format!(
                "ClickHouse HTTP FORMAT Native payload exceeds row cap {}",
                cfg.max_block_rows
            )));
        }
        // Charge row-map materialization amplification (`num_rows * (col_name.len() + 64)`) BEFORE cloning!
        charge_row_map_materialization_budget(&block, &mut budget).map_err(|e| {
            DbError::PayloadTooLarge(format!(
                "ClickHouse HTTP FORMAT Native row materialization exceeds 64 MiB cap: {e}"
            ))
        })?;
        all_rows.reserve(block.num_rows.min(4096));
        for r in 0..block.num_rows {
            let mut rm = RowMap::new();
            for (cname, vals) in &block.columns {
                if let Some(v) = vals.get(r) {
                    rm.insert(cname.clone(), v.clone());
                }
            }
            all_rows.push(rm);
        }
    }

    Ok((cols, all_rows))
}

// ============================================================================
// Column-Level State Prefixes & Binary Encoding / Decoding
// ============================================================================

fn read_column_state_prefix<R: Read>(r: &mut R, ty: &ChType) -> io::Result<()> {
    match ty {
        ChType::LowCardinality(_) => {
            let _ver = read_u64_le(r)?;
            Ok(())
        }
        ChType::Nullable(inner) | ChType::Array(inner) => read_column_state_prefix(r, inner),
        ChType::Map(k, v) => {
            read_column_state_prefix(r, k)?;
            read_column_state_prefix(r, v)
        }
        ChType::Tuple(elems) => {
            for e in elems {
                read_column_state_prefix(r, e)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn write_column_state_prefix<W: Write>(w: &mut W, ty: &ChType) -> io::Result<()> {
    match ty {
        ChType::LowCardinality(_) => {
            // KeysSerializationVersion = 1 (SharedDictionariesWithAdditionalKeys)
            w.write_all(&1i64.to_le_bytes())
        }
        ChType::Nullable(inner) | ChType::Array(inner) => write_column_state_prefix(w, inner),
        ChType::Map(k, v) => {
            write_column_state_prefix(w, k)?;
            write_column_state_prefix(w, v)
        }
        ChType::Tuple(elems) => {
            for e in elems {
                write_column_state_prefix(w, e)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn read_column_data<R: Read>(
    r: &mut R,
    ty: &ChType,
    n_rows: usize,
    budget: &mut DecodeBudget,
) -> io::Result<Vec<JsonValue>> {
    if n_rows == 0 {
        return Ok(Vec::new());
    }
    budget.consume_elements(n_rows)?;
    let cap = n_rows.min(4096);
    match ty {
        ChType::UInt8 => {
            budget.consume_bytes(n_rows)?;
            let buf = read_exact_incremental(r, n_rows)?;
            Ok(buf.into_iter().map(|b| JsonValue::Int(b as i64)).collect())
        }
        ChType::UInt16 => {
            budget.consume_bytes(n_rows.saturating_mul(2))?;
            let mut out = Vec::with_capacity(cap);
            for _ in 0..n_rows {
                out.push(JsonValue::Int(read_u16_le(r)? as i64));
            }
            Ok(out)
        }
        ChType::UInt32 => {
            budget.consume_bytes(n_rows.saturating_mul(4))?;
            let mut out = Vec::with_capacity(cap);
            for _ in 0..n_rows {
                out.push(JsonValue::Int(read_u32_le(r)? as i64));
            }
            Ok(out)
        }
        ChType::UInt64 => {
            budget.consume_bytes(n_rows.saturating_mul(8))?;
            let mut out = Vec::with_capacity(cap);
            for _ in 0..n_rows {
                let u = read_u64_le(r)?;
                // Preserve full unsigned 64-bit precision (never wrap > i64::MAX into negative!)
                if u <= i64::MAX as u64 {
                    out.push(JsonValue::Int(u as i64));
                } else {
                    out.push(JsonValue::String(u.to_string()));
                }
            }
            Ok(out)
        }
        ChType::UInt128 => {
            budget.consume_bytes(n_rows.saturating_mul(16))?;
            let mut out = Vec::with_capacity(cap);
            for _ in 0..n_rows {
                let mut b = [0u8; 16];
                r.read_exact(&mut b)?;
                out.push(JsonValue::String(u128::from_le_bytes(b).to_string()));
            }
            Ok(out)
        }
        ChType::Int8 => {
            budget.consume_bytes(n_rows)?;
            let mut out = Vec::with_capacity(cap);
            for _ in 0..n_rows {
                out.push(JsonValue::Int(read_i8(r)? as i64));
            }
            Ok(out)
        }
        ChType::Int16 => {
            budget.consume_bytes(n_rows.saturating_mul(2))?;
            let mut out = Vec::with_capacity(cap);
            for _ in 0..n_rows {
                out.push(JsonValue::Int(read_i16_le(r)? as i64));
            }
            Ok(out)
        }
        ChType::Int32 => {
            budget.consume_bytes(n_rows.saturating_mul(4))?;
            let mut out = Vec::with_capacity(cap);
            for _ in 0..n_rows {
                out.push(JsonValue::Int(read_i32_le(r)? as i64));
            }
            Ok(out)
        }
        ChType::Int64 => {
            budget.consume_bytes(n_rows.saturating_mul(8))?;
            let mut out = Vec::with_capacity(cap);
            for _ in 0..n_rows {
                out.push(JsonValue::Int(read_i64_le(r)?));
            }
            Ok(out)
        }
        ChType::Int128 => {
            budget.consume_bytes(n_rows.saturating_mul(16))?;
            let mut out = Vec::with_capacity(cap);
            for _ in 0..n_rows {
                let mut b = [0u8; 16];
                r.read_exact(&mut b)?;
                out.push(JsonValue::String(i128::from_le_bytes(b).to_string()));
            }
            Ok(out)
        }
        ChType::Float32 => {
            budget.consume_bytes(n_rows.saturating_mul(4))?;
            let mut out = Vec::with_capacity(cap);
            for _ in 0..n_rows {
                out.push(JsonValue::Float(read_f32_le(r)? as f64));
            }
            Ok(out)
        }
        ChType::Float64 => {
            budget.consume_bytes(n_rows.saturating_mul(8))?;
            let mut out = Vec::with_capacity(cap);
            for _ in 0..n_rows {
                out.push(JsonValue::Float(read_f64_le(r)?));
            }
            Ok(out)
        }
        ChType::Bool => {
            budget.consume_bytes(n_rows)?;
            let buf = read_exact_incremental(r, n_rows)?;
            Ok(buf.into_iter().map(|b| JsonValue::Bool(b != 0)).collect())
        }
        ChType::Nothing => {
            budget.consume_bytes(n_rows)?;
            let _ = read_exact_incremental(r, n_rows)?;
            Ok(vec![JsonValue::Null; n_rows])
        }
        ChType::String | ChType::AggregateFunction(_) => {
            let mut out = Vec::with_capacity(cap);
            for _ in 0..n_rows {
                // Length and byte errors stay fatal. A non-UTF-8 value is recorded and the
                // column is read to its end; `read_block_inner` then rejects the block.
                let bytes = read_ch_bytes(r, budget.remaining_bytes)?;
                budget.consume_bytes(bytes.len().saturating_add(8))?;
                match String::from_utf8(bytes) {
                    Ok(s) => out.push(JsonValue::String(s)),
                    Err(e) => {
                        budget.note_invalid_utf8(|| format!("invalid UTF-8: {e}"));
                        out.push(JsonValue::String(String::new()));
                    }
                }
            }
            Ok(out)
        }
        ChType::FixedString(width) => {
            if *width == 0 || *width > MAX_FIXED_STRING_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("FixedString width {width} out of range (1..={MAX_FIXED_STRING_BYTES})"),
                ));
            }
            let total = width
                .checked_mul(n_rows)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "FixedString column size overflow")
                })?;
            budget.consume_bytes(total)?;
            let buf = read_exact_incremental(r, total)?;
            let mut out = Vec::with_capacity(cap);
            for chunk in buf.chunks_exact(*width) {
                // Fail closed on non-UTF-8 bytes in `FixedString(N)` instead of silently
                // substituting U+FFFD. Both ClickHouse Native TCP (:9000) and HTTP
                // `FORMAT Native` share this decoder; TrajectDB stores UTF-8 strings only.
                // The value is recorded and the column is read to its end; `read_block_inner`
                // then rejects the whole block.
                match std::str::from_utf8(chunk) {
                    Ok(s_full) => {
                        out.push(JsonValue::String(s_full.trim_end_matches('\0').to_owned()));
                    }
                    Err(e) => {
                        budget.note_invalid_utf8(|| {
                            format!("invalid UTF-8 in FixedString({width}): {e}")
                        });
                        out.push(JsonValue::String(String::new()));
                    }
                }
            }
            Ok(out)
        }
        ChType::DateTime | ChType::DateTimeTz(_) => {
            budget.consume_bytes(n_rows.saturating_mul(4))?;
            let mut out = Vec::with_capacity(cap);
            for _ in 0..n_rows {
                let secs = read_u32_le(r)? as u64;
                out.push(JsonValue::Int(secs.saturating_mul(1_000_000_000) as i64));
            }
            Ok(out)
        }
        ChType::DateTime64(scale) | ChType::DateTime64Tz(scale, _) => {
            budget.consume_bytes(n_rows.saturating_mul(8))?;
            let mut out = Vec::with_capacity(cap);
            for _ in 0..n_rows {
                let ticks = read_i64_le(r)?;
                let ns = ticks_to_nanos(ticks, *scale);
                out.push(JsonValue::Int(ns));
            }
            Ok(out)
        }
        ChType::Date => {
            budget.consume_bytes(n_rows.saturating_mul(2))?;
            let mut out = Vec::with_capacity(cap);
            for _ in 0..n_rows {
                let days = read_u16_le(r)? as i64;
                out.push(JsonValue::Int(days.saturating_mul(86_400_000_000_000)));
            }
            Ok(out)
        }
        ChType::Date32 => {
            budget.consume_bytes(n_rows.saturating_mul(4))?;
            let mut out = Vec::with_capacity(cap);
            for _ in 0..n_rows {
                let days = read_i32_le(r)? as i64;
                out.push(JsonValue::Int(days.saturating_mul(86_400_000_000_000)));
            }
            Ok(out)
        }
        ChType::Uuid => {
            budget.consume_bytes(n_rows.saturating_mul(16))?;
            let mut out = Vec::with_capacity(cap);
            for _ in 0..n_rows {
                // ClickHouse UUID wire order: two LE uint64 words (high 64 bits first, low 64 bits second)
                let hi = read_u64_le(r)?;
                let lo = read_u64_le(r)?;
                let mut bytes = [0u8; 16];
                bytes[0..8].copy_from_slice(&hi.to_be_bytes());
                bytes[8..16].copy_from_slice(&lo.to_be_bytes());
                out.push(JsonValue::String(format_uuid_bytes(&bytes)));
            }
            Ok(out)
        }
        ChType::Decimal(precision, scale) => {
            let divisor = 10f64.powi(*scale as i32);
            let width = if *precision <= 9 {
                4usize
            } else if *precision <= 18 {
                8usize
            } else {
                16usize
            };
            budget.consume_bytes(n_rows.saturating_mul(width))?;
            let mut out = Vec::with_capacity(cap);
            for _ in 0..n_rows {
                let raw: i128 = match width {
                    4 => read_i32_le(r)? as i128,
                    8 => read_i64_le(r)? as i128,
                    _ => {
                        let mut b = [0u8; 16];
                        r.read_exact(&mut b)?;
                        i128::from_le_bytes(b)
                    }
                };
                if raw.unsigned_abs() > (1u128 << 53) {
                    out.push(JsonValue::String(format_scaled_decimal_i128(raw, *scale)));
                } else {
                    out.push(JsonValue::Float(raw as f64 / divisor));
                }
            }
            Ok(out)
        }
        ChType::Enum8(entries) => {
            budget.consume_bytes(n_rows)?;
            let mut out = Vec::with_capacity(cap);
            for _ in 0..n_rows {
                let code = read_i8(r)?;
                let label = entries
                    .iter()
                    .find(|(_, v)| *v == code)
                    .map(|(k, _)| k.clone())
                    .unwrap_or_else(|| code.to_string());
                out.push(JsonValue::String(label));
            }
            Ok(out)
        }
        ChType::Enum16(entries) => {
            budget.consume_bytes(n_rows.saturating_mul(2))?;
            let mut out = Vec::with_capacity(cap);
            for _ in 0..n_rows {
                let code = read_i16_le(r)?;
                let label = entries
                    .iter()
                    .find(|(_, v)| *v == code)
                    .map(|(k, _)| k.clone())
                    .unwrap_or_else(|| code.to_string());
                out.push(JsonValue::String(label));
            }
            Ok(out)
        }
        ChType::IPv4 => {
            budget.consume_bytes(n_rows.saturating_mul(4))?;
            let mut out = Vec::with_capacity(cap);
            for _ in 0..n_rows {
                let raw = read_u32_le(r)?;
                out.push(JsonValue::String(Ipv4Addr::from(raw).to_string()));
            }
            Ok(out)
        }
        ChType::IPv6 => {
            budget.consume_bytes(n_rows.saturating_mul(16))?;
            let mut out = Vec::with_capacity(cap);
            for _ in 0..n_rows {
                let mut b = [0u8; 16];
                r.read_exact(&mut b)?;
                out.push(JsonValue::String(Ipv6Addr::from(b).to_string()));
            }
            Ok(out)
        }
        ChType::Tuple(elem_types) => {
            let mut cols = Vec::with_capacity(elem_types.len());
            for et in elem_types {
                cols.push(read_column_data(r, et, n_rows, budget)?);
            }
            let mut out = Vec::with_capacity(cap);
            for row_i in 0..n_rows {
                let mut tuple_vals = Vec::with_capacity(cols.len());
                for c in &cols {
                    tuple_vals.push(c[row_i].clone());
                }
                out.push(JsonValue::Array(tuple_vals));
            }
            Ok(out)
        }
        ChType::Nullable(inner) => {
            budget.consume_bytes(n_rows)?;
            let null_map = read_exact_incremental(r, n_rows)?;
            let mut vals = read_column_data(r, inner, n_rows, budget)?;
            for (v, &is_null) in vals.iter_mut().zip(null_map.iter()) {
                if is_null != 0 {
                    *v = JsonValue::Null;
                }
            }
            Ok(vals)
        }
        ChType::LowCardinality(inner) => {
            let ser_type = read_u64_le(r)?;
            let key_type = ser_type & 0x0f;
            let (dict_inner, is_nullable) = match inner.as_ref() {
                ChType::Nullable(u) => (u.as_ref(), true),
                other => (other, false),
            };
            let raw_index_size = read_u64_le(r)?;
            let index_size = usize::try_from(raw_index_size).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("LowCardinality dictionary size {raw_index_size} overflows usize"),
                )
            })?;
            if index_size > MAX_ELEMENTS_PER_BLOCK {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "LowCardinality dictionary size {index_size} exceeds element cap {MAX_ELEMENTS_PER_BLOCK}"
                    ),
                ));
            }
            let mut dict = read_column_data(r, dict_inner, index_size, budget)?;
            if is_nullable && !dict.is_empty() {
                dict[0] = JsonValue::Null;
            }
            let dict_sizes: Vec<usize> = dict.iter().map(json_value_approx_bytes).collect();
            let raw_num_keys = read_u64_le(r)?;
            let num_keys = usize::try_from(raw_num_keys).unwrap_or(usize::MAX);
            if num_keys != n_rows {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("LowCardinality key count {num_keys} != n_rows {n_rows}"),
                ));
            }
            let key_width = match key_type {
                0 => 1usize,
                1 => 2,
                2 => 4,
                3 => 8,
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid LowCardinality key type {other}"),
                    ));
                }
            };
            budget.consume_bytes(n_rows.saturating_mul(key_width))?;
            let mut out = Vec::with_capacity(cap);
            for _ in 0..n_rows {
                let idx = match key_type {
                    0 => read_u8(r)? as usize,
                    1 => read_u16_le(r)? as usize,
                    2 => read_u32_le(r)? as usize,
                    _ => usize::try_from(read_u64_le(r)?).unwrap_or(usize::MAX),
                };
                let Some(&entry_bytes) = dict_sizes.get(idx) else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("LowCardinality key {idx} out of bounds ({})", dict.len()),
                    ));
                };
                budget.consume_bytes(entry_bytes)?;
                out.push(dict[idx].clone());
            }
            Ok(out)
        }
        ChType::Array(inner) => {
            budget.consume_bytes(n_rows.saturating_mul(8))?;
            let mut offsets = Vec::with_capacity(cap);
            let mut prev_off = 0usize;
            for _ in 0..n_rows {
                let raw_off = read_u64_le(r)?;
                let off = usize::try_from(raw_off).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("Array offset {raw_off} overflows usize"),
                    )
                })?;
                if off < prev_off {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Array offsets must be monotonically non-decreasing",
                    ));
                }
                if off > MAX_ELEMENTS_PER_BLOCK {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "Array total elements {off} exceeds element cap {MAX_ELEMENTS_PER_BLOCK}"
                        ),
                    ));
                }
                prev_off = off;
                offsets.push(off);
            }
            let total = offsets.last().copied().unwrap_or(0);
            let flat = if total > 0 {
                read_column_data(r, inner, total, budget)?
            } else {
                Vec::new()
            };
            let mut out = Vec::with_capacity(cap);
            let mut prev = 0usize;
            for end in offsets {
                if end < prev || end > flat.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Array offsets non-monotonic or out of bounds",
                    ));
                }
                out.push(JsonValue::Array(flat[prev..end].to_vec()));
                prev = end;
            }
            Ok(out)
        }
        ChType::Map(k_ty, v_ty) => {
            budget.consume_bytes(n_rows.saturating_mul(8))?;
            let mut offsets = Vec::with_capacity(cap);
            let mut prev_off = 0usize;
            for _ in 0..n_rows {
                let raw_off = read_u64_le(r)?;
                let off = usize::try_from(raw_off).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("Map offset {raw_off} overflows usize"),
                    )
                })?;
                if off < prev_off {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Map offsets must be monotonically non-decreasing",
                    ));
                }
                if off > MAX_ELEMENTS_PER_BLOCK {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "Map total entries {off} exceeds element cap {MAX_ELEMENTS_PER_BLOCK}"
                        ),
                    ));
                }
                prev_off = off;
                offsets.push(off);
            }
            let total = offsets.last().copied().unwrap_or(0);
            let keys = if total > 0 {
                read_column_data(r, k_ty, total, budget)?
            } else {
                Vec::new()
            };
            let vals = if total > 0 {
                read_column_data(r, v_ty, total, budget)?
            } else {
                Vec::new()
            };
            let mut out = Vec::with_capacity(cap);
            let mut prev = 0usize;
            for end in offsets {
                if end < prev || end > keys.len() || end > vals.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Map offsets non-monotonic or out of bounds",
                    ));
                }
                let mut m = BTreeMap::new();
                for i in prev..end {
                    let ks = match &keys[i] {
                        JsonValue::String(s) => s.clone(),
                        other => other.to_canonical_string(),
                    };
                    m.insert(ks, vals[i].clone());
                }
                out.push(JsonValue::Object(m));
                prev = end;
            }
            Ok(out)
        }
    }
}

fn write_column_data<W: Write>(w: &mut W, ty: &ChType, vals: &[&JsonValue]) -> io::Result<()> {
    match ty {
        ChType::UInt8 => {
            for v in vals {
                w.write_all(&[json_to_u64(v) as u8])?;
            }
            Ok(())
        }
        ChType::UInt16 => {
            for v in vals {
                w.write_all(&(json_to_u64(v) as u16).to_le_bytes())?;
            }
            Ok(())
        }
        ChType::UInt32 => {
            for v in vals {
                w.write_all(&(json_to_u64(v) as u32).to_le_bytes())?;
            }
            Ok(())
        }
        ChType::UInt64 => {
            for v in vals {
                w.write_all(&json_to_u64(v).to_le_bytes())?;
            }
            Ok(())
        }
        ChType::UInt128 => {
            for v in vals {
                let u: u128 = match v {
                    JsonValue::Int(i) if *i >= 0 => *i as u128,
                    JsonValue::Float(f) if f.is_finite() && *f >= 0.0 => *f as u128,
                    JsonValue::String(s) => s.trim().parse::<u128>().unwrap_or(0),
                    _ => 0,
                };
                w.write_all(&u.to_le_bytes())?;
            }
            Ok(())
        }
        ChType::Int8 => {
            for v in vals {
                w.write_all(&[(json_to_i64(v) as i8) as u8])?;
            }
            Ok(())
        }
        ChType::Int16 => {
            for v in vals {
                w.write_all(&(json_to_i64(v) as i16).to_le_bytes())?;
            }
            Ok(())
        }
        ChType::Int32 => {
            for v in vals {
                w.write_all(&(json_to_i64(v) as i32).to_le_bytes())?;
            }
            Ok(())
        }
        ChType::Int64 => {
            for v in vals {
                w.write_all(&json_to_i64(v).to_le_bytes())?;
            }
            Ok(())
        }
        ChType::Int128 => {
            for v in vals {
                let i: i128 = match v {
                    JsonValue::Int(x) => *x as i128,
                    JsonValue::Float(f) if f.is_finite() => *f as i128,
                    JsonValue::String(s) => s.trim().parse::<i128>().unwrap_or(0),
                    _ => 0,
                };
                w.write_all(&i.to_le_bytes())?;
            }
            Ok(())
        }
        ChType::Float32 => {
            for v in vals {
                w.write_all(&(json_to_f64(v) as f32).to_le_bytes())?;
            }
            Ok(())
        }
        ChType::Float64 => {
            for v in vals {
                w.write_all(&json_to_f64(v).to_le_bytes())?;
            }
            Ok(())
        }
        ChType::Bool => {
            for v in vals {
                let b = match v {
                    JsonValue::Bool(b) => *b,
                    JsonValue::Int(i) => *i != 0,
                    JsonValue::String(s) => s.eq_ignore_ascii_case("true") || s == "1",
                    _ => false,
                };
                w.write_all(&[u8::from(b)])?;
            }
            Ok(())
        }
        ChType::Nothing => {
            // ClickHouse `SerializationNothing::serializeBinaryBulk` writes one `'0'` byte per row.
            const ZEROS: [u8; 1024] = [b'0'; 1024];
            let mut remaining = vals.len();
            while remaining > 0 {
                let chunk = remaining.min(ZEROS.len());
                w.write_all(&ZEROS[..chunk])?;
                remaining -= chunk;
            }
            Ok(())
        }
        ChType::String | ChType::AggregateFunction(_) => {
            for v in vals {
                match v {
                    JsonValue::String(s) => write_ch_string(w, s)?,
                    JsonValue::Null => write_ch_string(w, "")?,
                    other => {
                        write_ch_string(w, &sanitize_public_json(other).to_canonical_string())?
                    }
                }
            }
            Ok(())
        }
        ChType::FixedString(width) => {
            if *width == 0 || *width > MAX_FIXED_STRING_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("FixedString width {width} out of range (1..={MAX_FIXED_STRING_BYTES})"),
                ));
            }
            for v in vals {
                let s = match v {
                    JsonValue::String(s) => s.as_bytes().to_vec(),
                    JsonValue::Null => Vec::new(),
                    other => sanitize_public_json(other)
                        .to_canonical_string()
                        .into_bytes(),
                };
                let mut buf = vec![0u8; *width];
                let n = s.len().min(*width);
                buf[..n].copy_from_slice(&s[..n]);
                w.write_all(&buf)?;
            }
            Ok(())
        }
        ChType::DateTime | ChType::DateTimeTz(_) => {
            for v in vals {
                // Native input and typed timestamp expressions already yield nanoseconds.
                let secs = json_to_timestamp_ns(v)
                    .div_euclid(1_000_000_000)
                    .clamp(0, i64::from(u32::MAX)) as u32;
                w.write_all(&secs.to_le_bytes())?;
            }
            Ok(())
        }
        ChType::DateTime64(scale) | ChType::DateTime64Tz(scale, _) => {
            for v in vals {
                let ticks = nanos_to_ticks(json_to_timestamp_ns(v), *scale);
                w.write_all(&ticks.to_le_bytes())?;
            }
            Ok(())
        }
        ChType::Date => {
            for v in vals {
                let days = match v {
                    JsonValue::Int(i) if (0..=u16::MAX as i64).contains(i) => *i as u16,
                    _ => {
                        let ns = json_to_timestamp_ns(v);
                        (ns / 86_400_000_000_000).clamp(0, u16::MAX as i64) as u16
                    }
                };
                w.write_all(&days.to_le_bytes())?;
            }
            Ok(())
        }
        ChType::Date32 => {
            for v in vals {
                let days = match v {
                    JsonValue::Int(i) if i.unsigned_abs() < 10_000_000 => *i as i32,
                    _ => {
                        let ns = json_to_timestamp_ns(v);
                        ns.div_euclid(86_400_000_000_000)
                            .clamp(i32::MIN as i64, i32::MAX as i64) as i32
                    }
                };
                w.write_all(&days.to_le_bytes())?;
            }
            Ok(())
        }
        ChType::Uuid => {
            for v in vals {
                let bytes = parse_uuid_bytes(v.as_str().unwrap_or(""));
                let hi = u64::from_be_bytes(bytes[0..8].try_into().unwrap());
                let lo = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
                w.write_all(&hi.to_le_bytes())?;
                w.write_all(&lo.to_le_bytes())?;
            }
            Ok(())
        }
        ChType::Decimal(precision, scale) => {
            let width = if *precision <= 9 {
                4usize
            } else if *precision <= 18 {
                8usize
            } else {
                16usize
            };
            for v in vals {
                let scaled = json_to_scaled_decimal_i128(v, *scale);
                match width {
                    4 => w.write_all(
                        &(scaled.clamp(i32::MIN as i128, i32::MAX as i128) as i32).to_le_bytes(),
                    )?,
                    8 => w.write_all(
                        &(scaled.clamp(i64::MIN as i128, i64::MAX as i128) as i64).to_le_bytes(),
                    )?,
                    _ => w.write_all(&scaled.to_le_bytes())?,
                }
            }
            Ok(())
        }
        ChType::Enum8(entries) => {
            let null_placeholder = entries.first().map(|(_, c)| *c).unwrap_or(0);
            for v in vals {
                let code: i8 = match v {
                    JsonValue::Null => null_placeholder,
                    JsonValue::Int(i) => i8::try_from(*i)
                        .ok()
                        .filter(|c| entries.iter().any(|(_, ec)| ec == c))
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("undeclared Enum8 value '{i}'"),
                            )
                        })?,
                    JsonValue::UInt(u) => i8::try_from(*u)
                        .ok()
                        .filter(|c| entries.iter().any(|(_, ec)| ec == c))
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("undeclared Enum8 value '{u}'"),
                            )
                        })?,
                    JsonValue::String(s) => entries
                        .iter()
                        .find(|(k, _)| k == s)
                        .map(|(_, c)| *c)
                        .or_else(|| {
                            s.trim()
                                .parse::<i8>()
                                .ok()
                                .filter(|c| entries.iter().any(|(_, ec)| ec == c))
                        })
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("undeclared Enum8 value '{s}'"),
                            )
                        })?,
                    other => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("undeclared Enum8 value '{}'", other.to_canonical_string()),
                        ));
                    }
                };
                w.write_all(&[code as u8])?;
            }
            Ok(())
        }
        ChType::Enum16(entries) => {
            let null_placeholder = entries.first().map(|(_, c)| *c).unwrap_or(0);
            for v in vals {
                let code: i16 = match v {
                    JsonValue::Null => null_placeholder,
                    JsonValue::Int(i) => i16::try_from(*i)
                        .ok()
                        .filter(|c| entries.iter().any(|(_, ec)| ec == c))
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("undeclared Enum16 value '{i}'"),
                            )
                        })?,
                    JsonValue::UInt(u) => i16::try_from(*u)
                        .ok()
                        .filter(|c| entries.iter().any(|(_, ec)| ec == c))
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("undeclared Enum16 value '{u}'"),
                            )
                        })?,
                    JsonValue::String(s) => entries
                        .iter()
                        .find(|(k, _)| k == s)
                        .map(|(_, c)| *c)
                        .or_else(|| {
                            s.trim()
                                .parse::<i16>()
                                .ok()
                                .filter(|c| entries.iter().any(|(_, ec)| ec == c))
                        })
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("undeclared Enum16 value '{s}'"),
                            )
                        })?,
                    other => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("undeclared Enum16 value '{}'", other.to_canonical_string()),
                        ));
                    }
                };
                w.write_all(&code.to_le_bytes())?;
            }
            Ok(())
        }
        ChType::IPv4 => {
            for v in vals {
                let ip: u32 = v
                    .as_str()
                    .and_then(|s| s.parse::<Ipv4Addr>().ok())
                    .map(u32::from)
                    .unwrap_or(0);
                w.write_all(&ip.to_le_bytes())?;
            }
            Ok(())
        }
        ChType::IPv6 => {
            for v in vals {
                let bytes = v
                    .as_str()
                    .and_then(|s| s.parse::<Ipv6Addr>().ok())
                    .map(|a| a.octets())
                    .unwrap_or([0u8; 16]);
                w.write_all(&bytes)?;
            }
            Ok(())
        }
        ChType::Tuple(elem_types) => {
            for (idx, et) in elem_types.iter().enumerate() {
                let mut elem_vals: Vec<&JsonValue> = Vec::with_capacity(vals.len());
                for row_v in vals {
                    let ev = row_v
                        .as_array()
                        .and_then(|a| a.get(idx))
                        .unwrap_or(&JsonValue::Null);
                    elem_vals.push(ev);
                }
                write_column_data(w, et, &elem_vals)?;
            }
            Ok(())
        }
        ChType::Nullable(inner) => {
            for v in vals {
                w.write_all(&[u8::from(matches!(v, JsonValue::Null))])?;
            }
            write_column_data(w, inner, vals)
        }
        ChType::LowCardinality(inner) => {
            if vals.is_empty() {
                return Ok(());
            }
            let (dict_inner, is_nullable) = match inner.as_ref() {
                ChType::Nullable(u) => (u.as_ref(), true),
                other => (other, false),
            };
            let mut dict: Vec<JsonValue> = Vec::new();
            let mut keys: Vec<usize> = Vec::with_capacity(vals.len());
            if is_nullable {
                dict.push(JsonValue::Null);
            }
            let mut lookup: BTreeMap<String, usize> = BTreeMap::new();
            for v in vals {
                if is_nullable && matches!(v, JsonValue::Null) {
                    keys.push(0);
                    continue;
                }
                let k = v.to_canonical_string();
                let idx = if let Some(&existing) = lookup.get(&k) {
                    existing
                } else {
                    let idx = dict.len();
                    dict.push((*v).clone());
                    lookup.insert(k, idx);
                    idx
                };
                keys.push(idx);
            }
            let key_type: u64 = if dict.len() <= 256 {
                0
            } else if dict.len() <= 65536 {
                1
            } else {
                2
            };
            let ser_type: u64 = (1u64 << 9) | (1u64 << 10) | key_type;
            w.write_all(&ser_type.to_le_bytes())?;
            w.write_all(&(dict.len() as u64).to_le_bytes())?;
            let dict_refs: Vec<&JsonValue> = dict.iter().collect();
            write_column_data(w, dict_inner, &dict_refs)?;
            w.write_all(&(keys.len() as u64).to_le_bytes())?;
            match key_type {
                0 => {
                    for k in keys {
                        w.write_all(&[k as u8])?;
                    }
                }
                1 => {
                    for k in keys {
                        w.write_all(&(k as u16).to_le_bytes())?;
                    }
                }
                _ => {
                    for k in keys {
                        w.write_all(&(k as u32).to_le_bytes())?;
                    }
                }
            }
            Ok(())
        }
        ChType::Array(inner) => {
            let mut flat: Vec<JsonValue> = Vec::new();
            let mut offset = 0u64;
            for v in vals {
                if let JsonValue::Array(arr) = v {
                    offset += arr.len() as u64;
                    flat.extend(arr.iter().cloned());
                }
                w.write_all(&offset.to_le_bytes())?;
            }
            if !flat.is_empty() {
                let refs: Vec<&JsonValue> = flat.iter().collect();
                write_column_data(w, inner, &refs)?;
            }
            Ok(())
        }
        ChType::Map(k_ty, v_ty) => {
            let mut flat_keys: Vec<JsonValue> = Vec::new();
            let mut flat_vals: Vec<JsonValue> = Vec::new();
            let mut offset = 0u64;
            for v in vals {
                if let JsonValue::Object(map) = v {
                    for (k, mv) in map {
                        if crate::model::ids::is_internal_raw_id_attr(k) {
                            continue;
                        }
                        offset += 1;
                        flat_keys.push(JsonValue::String(k.clone()));
                        flat_vals.push(mv.clone());
                    }
                }
                w.write_all(&offset.to_le_bytes())?;
            }
            if !flat_keys.is_empty() {
                let k_refs: Vec<&JsonValue> = flat_keys.iter().collect();
                let v_refs: Vec<&JsonValue> = flat_vals.iter().collect();
                write_column_data(w, k_ty, &k_refs)?;
                write_column_data(w, v_ty, &v_refs)?;
            }
            Ok(())
        }
    }
}

fn sanitize_public_json(v: &JsonValue) -> std::borrow::Cow<'_, JsonValue> {
    if let JsonValue::Object(map) = v
        && map
            .keys()
            .any(|k| crate::model::ids::is_internal_raw_id_attr(k))
    {
        let cleaned: BTreeMap<String, JsonValue> = map
            .iter()
            .filter(|(k, _)| !crate::model::ids::is_internal_raw_id_attr(k))
            .map(|(k, val)| (k.clone(), val.clone()))
            .collect();
        return std::borrow::Cow::Owned(JsonValue::Object(cleaned));
    }
    std::borrow::Cow::Borrowed(v)
}

fn json_to_i64(v: &JsonValue) -> i64 {
    match v {
        JsonValue::Int(i) => *i,
        JsonValue::Float(f) if f.is_finite() => *f as i64,
        JsonValue::Bool(b) => i64::from(*b),
        JsonValue::String(s) => s.trim().parse::<i64>().unwrap_or(0),
        _ => 0,
    }
}

fn json_to_u64(v: &JsonValue) -> u64 {
    match v {
        JsonValue::Int(i) => *i as u64,
        JsonValue::Float(f) if f.is_finite() && *f >= 0.0 => *f as u64,
        JsonValue::Bool(b) => u64::from(*b),
        JsonValue::String(s) => s.trim().parse::<u64>().unwrap_or(0),
        _ => 0,
    }
}

fn json_to_f64(v: &JsonValue) -> f64 {
    match v {
        JsonValue::Float(f) => *f,
        JsonValue::Int(i) => *i as f64,
        JsonValue::Bool(b) => if *b { 1.0 } else { 0.0 },
        JsonValue::String(s) => s.trim().parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    }
}

/// Format an exact scaled `i128` decimal value back into canonical base-10 text without `f64` loss.
fn format_scaled_decimal_i128(raw: i128, scale: u8) -> String {
    let neg = raw < 0;
    let abs_str = raw.unsigned_abs().to_string();
    let sc = scale as usize;
    if sc == 0 {
        return if neg { format!("-{abs_str}") } else { abs_str };
    }
    let mut out = String::with_capacity(abs_str.len() + sc + 3);
    if neg {
        out.push('-');
    }
    if abs_str.len() <= sc {
        out.push_str("0.");
        for _ in 0..(sc - abs_str.len()) {
            out.push('0');
        }
        out.push_str(&abs_str);
    } else {
        let split = abs_str.len() - sc;
        out.push_str(&abs_str[..split]);
        out.push('.');
        out.push_str(&abs_str[split..]);
    }
    out
}

/// Parse a base-10 decimal string (optional sign, fractional part, optional `e`/`E` exponent)
/// directly into an exact scaled `i128` (`value * 10^scale`), rounding half away from zero.
fn parse_decimal_str_scaled_i128(s: &str, scale: u8) -> Option<i128> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (neg, body) = if let Some(rest) = trimmed.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = trimmed.strip_prefix('+') {
        (false, rest)
    } else {
        (false, trimmed)
    };
    let (mantissa, exp10): (&str, i32) = match body.find(['e', 'E']) {
        Some(idx) => {
            let exp = body[idx + 1..].parse::<i32>().ok()?;
            (&body[..idx], exp)
        }
        None => (body, 0),
    };
    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((i, f)) => (i, f),
        None => (mantissa, ""),
    };
    if int_part.is_empty() && frac_part.is_empty() {
        return None;
    }
    if !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let mut digits = String::with_capacity(int_part.len() + frac_part.len());
    digits.push_str(int_part);
    digits.push_str(frac_part);
    // Effective decimal shift needed: `value = digits * 10^(exp10 - frac_part.len())`.
    // Target scaled value = `digits * 10^(exp10 - frac_part.len() + scale)`.
    let shift: i32 = exp10
        .checked_sub(frac_part.len() as i32)?
        .checked_add(i32::from(scale))?;

    let mut mag: u128 = 0;
    if shift >= 0 {
        for b in digits.bytes() {
            mag = mag.saturating_mul(10).saturating_add(u128::from(b - b'0'));
        }
        for _ in 0..shift.min(39) {
            mag = mag.saturating_mul(10);
        }
    } else {
        let drop = (-shift) as usize;
        if drop > digits.len() {
            mag = 0;
        } else {
            let keep = digits.len() - drop;
            for b in digits.bytes().take(keep) {
                mag = mag.saturating_mul(10).saturating_add(u128::from(b - b'0'));
            }
            if digits.as_bytes().get(keep).is_some_and(|&b| b >= b'5') {
                mag = mag.saturating_add(1);
            }
        }
    }
    let signed = if neg {
        if mag > (i128::MAX as u128) {
            i128::MIN
        } else {
            -(mag as i128)
        }
    } else if mag >= i128::MAX as u128 {
        i128::MAX
    } else {
        mag as i128
    };
    Some(signed)
}

/// Convert a `JsonValue` to an exact scaled `i128` for ClickHouse `Decimal(P, S)` wire encoding
/// without routing `Int` or decimal `String` values through lossy 53-bit `f64`.
fn json_to_scaled_decimal_i128(v: &JsonValue, scale: u8) -> i128 {
    match v {
        JsonValue::Int(i) => {
            let mut acc = i128::from(*i);
            for _ in 0..scale.min(38) {
                acc = acc.saturating_mul(10);
            }
            acc
        }
        JsonValue::String(s) => parse_decimal_str_scaled_i128(s, scale).unwrap_or(0),
        JsonValue::Float(f) if f.is_finite() => {
            parse_decimal_str_scaled_i128(&format!("{f}"), scale).unwrap_or(0)
        }
        JsonValue::Bool(true) => {
            let mut acc = 1i128;
            for _ in 0..scale.min(38) {
                acc = acc.saturating_mul(10);
            }
            acc
        }
        _ => 0,
    }
}

fn json_to_timestamp_ns(v: &JsonValue) -> i64 {
    match v {
        JsonValue::Int(i) => *i,
        JsonValue::Float(f) if f.is_finite() => (*f * 1e9) as i64,
        JsonValue::String(s) => parse_iso8601_to_ns(s)
            .or_else(|| s.trim().parse::<i64>().ok())
            .unwrap_or(0),
        _ => 0,
    }
}

/// ClickHouse HTTP text for an integer cell in a column declared `Date` or `Date32` (also inside
/// any number of `Nullable(...)` / `LowCardinality(...)` wrappers): the `YYYY-MM-DD` calendar date,
/// as ClickHouse prints it. The day number follows the same rule as the Native `Date` / `Date32`
/// encoders in `write_column_data`, so the text and Native wire paths agree. Returns `None` for
/// any other declared type and for any value that is not `JsonValue::Int` (strings, nulls, floats
/// and booleans keep their existing rendering).
pub(crate) fn ch_date_text_cell(v: &JsonValue, col_type: &str) -> Option<String> {
    let JsonValue::Int(i) = v else {
        return None;
    };
    let mut ty = col_type.trim();
    while let Some(inner) = strip_ascii_ci_wrapper(ty, "Nullable(")
        .or_else(|| strip_ascii_ci_wrapper(ty, "LowCardinality("))
    {
        ty = inner.trim();
    }
    let days: i64 = if ty.eq_ignore_ascii_case("Date") {
        if (0..=u16::MAX as i64).contains(i) {
            *i
        } else {
            (json_to_timestamp_ns(v) / 86_400_000_000_000).clamp(0, u16::MAX as i64)
        }
    } else if ty.eq_ignore_ascii_case("Date32") {
        if i.unsigned_abs() < 10_000_000 {
            *i
        } else {
            json_to_timestamp_ns(v)
                .div_euclid(86_400_000_000_000)
                .clamp(i32::MIN as i64, i32::MAX as i64)
        }
    } else {
        return None;
    };
    let (y, m, d) = ch_civil_from_days(days);
    Some(format!("{y:04}-{m:02}-{d:02}"))
}

/// Format an integer epoch value stored in a custom-table `DateTime` / `DateTime64(p)` column
/// into canonical UTC `YYYY-MM-DD HH:MM:SS[.frac]` text using the column's declared precision.
/// Leaves direct `DateTime64(9)` columns as integer nanoseconds unless `allow_p9` is set.
pub(crate) fn ch_datetime_text_cell(
    v: &JsonValue,
    ct: &crate::storage::custom_tables::CustomColType,
) -> Option<String> {
    ch_datetime_text_cell_inner(v, ct, false)
}

pub(crate) fn ch_datetime_text_cell_allow_p9(
    v: &JsonValue,
    ct: &crate::storage::custom_tables::CustomColType,
) -> Option<String> {
    ch_datetime_text_cell_inner(v, ct, true)
}

fn ch_datetime_text_cell_inner(
    v: &JsonValue,
    ct: &crate::storage::custom_tables::CustomColType,
    allow_p9: bool,
) -> Option<String> {
    use crate::storage::custom_tables::{CtTemporalKind, CustomColType};
    let JsonValue::Int(i) = v else {
        return None;
    };
    let mut base = ct;
    while let CustomColType::Nullable(inner) | CustomColType::LowCardinality(inner) = base {
        base = inner;
    }
    let prec = match base {
        CustomColType::DateTime(_) => 0u8,
        CustomColType::DateTime64(p) | CustomColType::DateTime64Tz(p, _)
            if *p < 9 || allow_p9 =>
        {
            (*p).min(9)
        }
        _ => return None,
    };
    let ns = CtTemporalKind::DateTimePrec(prec).i64_to_ns_signed(*i)?;
    let unix_secs = ns.div_euclid(1_000_000_000);
    let rem_ns = ns.rem_euclid(1_000_000_000);
    let (y, m, d) = ch_civil_from_days(unix_secs.div_euclid(86_400));
    let sod = unix_secs.rem_euclid(86_400);
    let hh = sod / 3600;
    let mm = (sod % 3600) / 60;
    let ss = sod % 60;
    if rem_ns == 0 || prec == 0 {
        Some(format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}"))
    } else {
        let frac = format!("{rem_ns:09}");
        let width = usize::from(prec).clamp(1, 9);
        Some(format!(
            "{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}.{}",
            &frac[..width]
        ))
    }
}

/// `prefix` (ASCII case-insensitive, ending in `(`) ... `)` around `s`: the text between them.
fn strip_ascii_ci_wrapper<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    if !head.eq_ignore_ascii_case(prefix) {
        return None;
    }
    s[prefix.len()..].strip_suffix(')')
}

/// Howard Hinnant's `civil_from_days`: Unix epoch days -> `(year, month, day)` in UTC.
fn ch_civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = (z as i128) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i128) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    (y.clamp(i64::MIN as i128, i64::MAX as i128) as i64, m as u32, d as u32)
}

/// Format UTC epoch nanoseconds as `YYYY-MM-DD HH:MM:SS` (scale 0) or
/// `YYYY-MM-DD HH:MM:SS.<frac>` (scale 1..=9), matching SQL text representation.
pub(crate) fn format_ch_datetime_ns(ns: i64, scale: u32) -> String {
    let scale = scale.min(9);
    let secs = ns.div_euclid(1_000_000_000);
    let subsec_ns = ns.rem_euclid(1_000_000_000) as u64;
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400) as u32;
    let (y, m, d) = ch_civil_from_days(days);
    let hh = secs_of_day / 3_600;
    let mm = (secs_of_day % 3_600) / 60;
    let ss = secs_of_day % 60;
    if scale == 0 {
        format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}")
    } else {
        let div = 10u64.pow(9 - scale);
        let frac = subsec_ns / div;
        let width = scale as usize;
        format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}.{frac:0width$}")
    }
}

/// ClickHouse HTTP `JSONEachRow` / `JSON` text for an integer cell in a column declared
/// `DateTime`, `DateTime('tz')`, `DateTime64(P)`, or `DateTime64(P, 'tz')` with `P < 9` (also
/// inside any number of `Nullable(...)` / `LowCardinality(...)` wrappers): UTC
/// `YYYY-MM-DD HH:MM:SS[.frac]`, matching SQL string literal inserts without changing the stored
/// `Int64` nanosecond representation.
///
/// Leaves `DateTime64(9)` as integer nanoseconds and leaves non-`Int` cells (strings, nulls,
/// floats, booleans) untouched.
pub(crate) fn ch_datetime_json_text_cell(v: &JsonValue, col_type: &str) -> Option<String> {
    let JsonValue::Int(ns) = *v else {
        return None;
    };
    let mut ty = col_type.trim();
    while let Some(inner) = strip_ascii_ci_wrapper(ty, "Nullable(")
        .or_else(|| strip_ascii_ci_wrapper(ty, "LowCardinality("))
    {
        ty = inner.trim();
    }
    let parsed = crate::storage::custom_tables::CustomColType::parse_ch_type(ty).ok()?;
    let scale = match parsed {
        crate::storage::custom_tables::CustomColType::DateTime(_) => 0u32,
        crate::storage::custom_tables::CustomColType::DateTime64(p)
        | crate::storage::custom_tables::CustomColType::DateTime64Tz(p, _)
            if p < 9 =>
        {
            u32::from(p)
        }
        _ => return None,
    };
    Some(format_ch_datetime_ns(ns, scale))
}

fn ticks_to_nanos(ticks: i64, scale: u32) -> i64 {
    if scale >= 9 {
        ticks
    } else {
        let mult = 10i64.pow(9 - scale);
        ticks.saturating_mul(mult)
    }
}

fn nanos_to_ticks(ns: i64, scale: u32) -> i64 {
    if scale >= 9 {
        ns
    } else {
        let div = 10i64.pow(9 - scale);
        ns.div_euclid(div)
    }
}

fn parse_iso8601_to_ns(s: &str) -> Option<i64> {
    let t = s.trim();
    // Support date-only `YYYY-MM-DD` (len == 10) in addition to full ISO-8601 / ClickHouse DateTime!
    if t.len() == 10 && t.is_ascii() {
        let b = t.as_bytes();
        if b[4] != b'-' || b[7] != b'-' {
            return None;
        }
        let year: i64 = t[0..4].parse().ok()?;
        let month: i64 = t[5..7].parse().ok()?;
        let day: i64 = t[8..10].parse().ok()?;
        if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
            return None;
        }
        let y = if month <= 2 { year - 1 } else { year };
        let era = y.div_euclid(400);
        let yoe = y.rem_euclid(400);
        let mp = if month > 2 { month - 3 } else { month + 9 };
        let doy = (153 * mp + 2) / 5 + day - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe - 719_468;
        return i64::try_from((days as i128) * 86_400_000_000_000).ok();
    }
    if t.len() < 19 || !t.as_bytes()[..19].is_ascii() {
        return None;
    }
    let b = t.as_bytes();
    if b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let year: i64 = t[0..4].parse().ok()?;
    let month: i64 = t[5..7].parse().ok()?;
    let day: i64 = t[8..10].parse().ok()?;
    let hour: i64 = t[11..13].parse().ok()?;
    let min: i64 = t[14..16].parse().ok()?;
    let sec: i64 = t[17..19].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let mut frac_ns = 0i64;
    let rest = &t[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits: String = after_dot
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .take(9)
            .collect();
        if !digits.is_empty() {
            let mut val: i64 = digits.parse().ok()?;
            for _ in digits.len()..9 {
                val *= 10;
            }
            frac_ns = val;
        }
    }
    // Howard Hinnant's civil-from-days inverse algorithm (UTC epoch days)
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = (days as i128) * 86_400 + (hour * 3600 + min * 60 + sec) as i128;
    let total_ns = secs.checked_mul(1_000_000_000)?.checked_add(frac_ns as i128)?;
    i64::try_from(total_ns).ok()
}

fn format_uuid_bytes(b: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn parse_uuid_bytes(s: &str) -> [u8; 16] {
    let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    let mut out = [0u8; 16];
    if hex.len() == 32 {
        for i in 0..16 {
            if let Ok(byte) = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16) {
                out[i] = byte;
            }
        }
    }
    out
}

// ============================================================================
// Parameter Substitution & Error Mapping
// ============================================================================

#[derive(Debug, Clone, Copy)]
struct TopLevelSqlTok<'a> {
    end: usize,
    text: &'a str,
    is_quoted: bool,
}

fn scan_top_level_sql_tokens(sql: &str) -> Vec<TopLevelSqlTok<'_>> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut depth = 0usize;

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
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
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }
        // Quoted string or identifier (handles `\'`, `\\`, and doubled quote `''`)
        if matches!(b, b'\'' | b'"' | b'`') {
            let q = b;
            let start = i;
            i += 1;
            while i < len {
                if q == b'\'' && bytes[i] == b'\\' {
                    i += 1;
                    if i < len {
                        i += sql[i..].chars().next().unwrap().len_utf8();
                    }
                } else if bytes[i] == q {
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
            if depth == 0 {
                out.push(TopLevelSqlTok {
                    end: i,
                    text: &sql[start..i],
                    is_quoted: true,
                });
            }
            continue;
        }
        if b == b'(' || b == b'[' || b == b'{' {
            depth += 1;
            i += 1;
            continue;
        }
        if b == b')' || b == b']' || b == b'}' {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if matches!(b, b',' | b'=' | b';') {
            if depth == 0 {
                out.push(TopLevelSqlTok {
                    end: i + 1,
                    text: &sql[i..i + 1],
                    is_quoted: false,
                });
            }
            i += 1;
            continue;
        }
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'+') {
            let start = i;
            i += 1;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'.'))
            {
                i += 1;
            }
            if depth == 0 {
                out.push(TopLevelSqlTok {
                    end: i,
                    text: &sql[start..i],
                    is_quoted: false,
                });
            }
            continue;
        }
        let ch = sql[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    out
}

fn is_valid_settings_tail(toks: &[TopLevelSqlTok<'_>]) -> bool {
    if toks.is_empty() {
        return false;
    }
    let mut idx = 0usize;
    while idx < toks.len() {
        // Expect `ident = value`
        let key = toks[idx];
        if key.is_quoted
            || key.text.is_empty()
            || !key
                .text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return false;
        }
        if idx + 2 >= toks.len() || toks[idx + 1].is_quoted || toks[idx + 1].text != "=" {
            return false;
        }
        let val = toks[idx + 2];
        if !val.is_quoted && matches!(val.text, "," | "=" | ";") {
            return false;
        }
        idx += 3;
        if idx == toks.len() {
            return true;
        }
        if toks[idx].is_quoted || toks[idx].text != "," {
            return false;
        }
        idx += 1;
        if idx == toks.len() {
            return false;
        }
    }
    true
}

/// Strip optional trailing ClickHouse `FORMAT <fmt>`, `SETTINGS k=v, ...`, and trailing
/// `/* comments */` / `-- comments` cleanly (in either `FORMAT ... SETTINGS ...` or
/// `SETTINGS ... FORMAT ...` order) without disturbing DDL `CREATE/ALTER TABLE ... SETTINGS ...`.
pub fn strip_trailing_format(sql: &str) -> String {
    let mut toks = scan_top_level_sql_tokens(sql);
    while toks.last().is_some_and(|t| !t.is_quoted && t.text == ";") {
        toks.pop();
    }
    if toks.is_empty() {
        return sql.to_string();
    }
    let is_ddl = !toks[0].is_quoted
        && matches!(
            toks[0].text.to_ascii_uppercase().as_str(),
            "CREATE" | "ALTER" | "ATTACH" | "OPTIMIZE" | "SYSTEM" | "MODIFY"
        );

    let orig_len = toks.len();
    let mut stripped_format = false;

    for _ in 0..2 {
        // 1. Strip trailing `FORMAT <fmt>`
        if toks.len() >= 3 {
            let fmt_tok = toks[toks.len() - 1];
            let kw_tok = toks[toks.len() - 2];
            if !kw_tok.is_quoted
                && kw_tok.text.eq_ignore_ascii_case("FORMAT")
                && !fmt_tok.is_quoted
                && !fmt_tok.text.is_empty()
                && fmt_tok
                    .text
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                toks.truncate(toks.len() - 2);
                stripped_format = true;
                continue;
            }
        }
        // 2. Strip trailing `SETTINGS k=v, ...` on non-DDL queries or whenever `FORMAT` was also present
        if (!is_ddl || stripped_format)
            && let Some(s_idx) = toks
                .iter()
                .rposition(|t| !t.is_quoted && t.text.eq_ignore_ascii_case("SETTINGS"))
            && s_idx > 0
            && is_valid_settings_tail(&toks[s_idx + 1..])
        {
            toks.truncate(s_idx);
            continue;
        }
        break;
    }

    if toks.len() == orig_len {
        return sql.to_string();
    }
    if let Some(last) = toks.last() {
        sql[..last.end].trim_end().to_string()
    } else {
        sql.to_string()
    }
}

/// Decode one level of ClickHouse backslash escaping (`\'`, `\\`, `\n`, `\t`, `\r`, `\0`, `\b`,
/// `\f`, `\a`, `\v`, `\e`). Unknown sequences keep their backslash.
fn ch_unescape_once(inner: &str) -> String {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('\'') => out.push('\''),
            Some('"') => out.push('"'),
            Some('`') => out.push('`'),
            Some('\\') => out.push('\\'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('0') => out.push('\0'),
            Some('b') => out.push('\u{08}'),
            Some('f') => out.push('\u{0C}'),
            Some('a') => out.push('\u{07}'),
            Some('v') => out.push('\u{0B}'),
            Some('e') => out.push('\u{1B}'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

fn ch_strip_single_quotes(s: &str) -> Option<&str> {
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        Some(&s[1..s.len() - 1])
    } else {
        None
    }
}

/// Unwrap a single ClickHouse `Field`-dump quote layer (`'...'` with one backslash unescape
/// pass). Used for `Nullable` null checks and `Array(...)` containers so inner element quoting
/// stays intact for the array parser.
fn unwrap_ch_field_once(raw: &str) -> String {
    let trimmed = raw.trim();
    match ch_strip_single_quotes(trimmed) {
        Some(field_inner) => ch_unescape_once(field_inner),
        None => trimmed.to_string(),
    }
}

/// Unwrap ClickHouse server-side parameter encoding so `{name:Type}` and `%(name)s` substitution
/// sees the exact value the client bound.
///
/// Native TCP parameters travel as custom settings whose value is a quoted `Field` dump of the
/// parameter's escaped-text form, so a string is escaped twice: `clickhouse_driver` with
/// `server_side_params=True` sends `it's` as `'it\\\'s'`. ClickHouse decodes the quoted `Field`
/// level first and then the escaped-text level; both are decoded here, so `it's`, `back\slash`,
/// a TAB, a newline and `x' OR '1'='1` all arrive byte-for-byte. Legacy nested quoting
/// (`'\'foo\''` -> `'foo'` -> `foo`) is still accepted, and unquoted raw values pass through
/// untouched. The result is always re-quoted by `sql_quote_string_literal` (or validated by the
/// typed binder), so decoding never weakens injection safety.
fn unwrap_ch_param_raw(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some(field_inner) = ch_strip_single_quotes(trimmed) else {
        return trimmed.to_string();
    };
    // Level 1: the quoted `Field` dump.
    let text = ch_unescape_once(field_inner);
    // Legacy clients wrap the escaped-text level in its own quotes.
    if let Some(nested) = ch_strip_single_quotes(&text) {
        return ch_unescape_once(nested);
    }
    // Level 2: the escaped-text form of the value.
    ch_unescape_once(&text)
}

fn sql_quote_string_literal(s: &str) -> String {
    // Escape backslashes FIRST so substituted ClickHouse parameters are 100% SQL-injection-proof
    // under `SqlDialect::ClickHouse` (where `\'`, `\\`, `\0` are decoded), while keeping `''` for
    // single quotes (`TRA-21`).
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("''"),
            '\0' => out.push_str("\\0"),
            other => out.push(other),
        }
    }
    out.push('\'');
    out
}

fn is_valid_decimal_literal(s: &str) -> bool {
    let s = s
        .strip_prefix('-')
        .or_else(|| s.strip_prefix('+'))
        .unwrap_or(s);
    if s.is_empty() {
        return false;
    }
    let mut dots = 0usize;
    let mut digits = 0usize;
    for b in s.bytes() {
        if b.is_ascii_digit() {
            digits += 1;
        } else if b == b'.' {
            dots += 1;
            if dots > 1 {
                return false;
            }
        } else {
            return false;
        }
    }
    digits > 0
}

/// Parse elements inside a ClickHouse array literal (`'a, b', 'it\'s', 'c''d'`, nested `[...]`,
/// or bare numeric/string tokens), preserving escaped quotes and commas inside elements.
/// Returns `Vec<(value, already_unquoted)>`.
fn split_ch_array_elements(inner: &str) -> std::result::Result<Vec<(String, bool)>, String> {
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = trimmed.as_bytes();
    let len = bytes.len();
    let mut out: Vec<(String, bool)> = Vec::new();
    let mut i = 0usize;

    while i < len {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }
        if bytes[i] == b'\'' || bytes[i] == b'"' {
            let q = bytes[i];
            i += 1;
            let mut val = String::new();
            let mut closed = false;
            while i < len {
                let b = bytes[i];
                if b == b'\\' {
                    i += 1;
                    if i < len {
                        let ch = trimmed[i..].chars().next().unwrap();
                        match ch {
                            '\'' => val.push('\''),
                            '"' => val.push('"'),
                            '\\' => val.push('\\'),
                            'n' => val.push('\n'),
                            'r' => val.push('\r'),
                            't' => val.push('\t'),
                            other => {
                                val.push('\\');
                                val.push(other);
                            }
                        }
                        i += ch.len_utf8();
                    } else {
                        return Err("unterminated escape sequence in ClickHouse array parameter".into());
                    }
                } else if b == q {
                    if bytes.get(i + 1) == Some(&q) {
                        val.push(q as char);
                        i += 2;
                    } else {
                        i += 1;
                        closed = true;
                        break;
                    }
                } else {
                    let ch = trimmed[i..].chars().next().unwrap();
                    val.push(ch);
                    i += ch.len_utf8();
                }
            }
            if !closed {
                return Err("unterminated quoted element in ClickHouse array parameter".into());
            }
            out.push((val, true));
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < len {
                if bytes[i] == b',' {
                    i += 1;
                } else {
                    return Err("expected ',' between elements in ClickHouse array parameter".into());
                }
            }
        } else {
            let start = i;
            let mut bracket_depth = 0usize;
            let mut paren_depth = 0usize;
            let mut in_sq = false;
            let mut in_dq = false;
            while i < len {
                let b = bytes[i];
                if in_sq {
                    if b == b'\\' && i + 1 < len {
                        i += 2;
                        continue;
                    }
                    if b == b'\'' {
                        if bytes.get(i + 1) == Some(&b'\'') {
                            i += 2;
                            continue;
                        }
                        in_sq = false;
                    }
                    i += 1;
                } else if in_dq {
                    if b == b'\\' && i + 1 < len {
                        i += 2;
                        continue;
                    }
                    if b == b'"' {
                        in_dq = false;
                    }
                    i += 1;
                } else {
                    match b {
                        b'\'' => {
                            in_sq = true;
                            i += 1;
                        }
                        b'"' => {
                            in_dq = true;
                            i += 1;
                        }
                        b'[' => {
                            bracket_depth += 1;
                            i += 1;
                        }
                        b']' => {
                            bracket_depth = bracket_depth.saturating_sub(1);
                            i += 1;
                        }
                        b'(' => {
                            paren_depth += 1;
                            i += 1;
                        }
                        b')' => {
                            paren_depth = paren_depth.saturating_sub(1);
                            i += 1;
                        }
                        b',' if bracket_depth == 0 && paren_depth == 0 => break,
                        _ => {
                            let ch = trimmed[i..].chars().next().unwrap();
                            i += ch.len_utf8();
                        }
                    }
                }
            }
            let part = trimmed[start..i].trim();
            if !part.is_empty() {
                out.push((part.to_string(), false));
            }
            if i < len && bytes[i] == b',' {
                i += 1;
            }
        }
    }
    Ok(out)
}

fn format_clickhouse_param_value(
    raw: &str,
    ch_type: &str,
    array_ctx: crate::server::routes::ArrayParamContext,
) -> std::result::Result<String, String> {
    format_clickhouse_param_value_depth(raw, ch_type, array_ctx, false, 0)
}

fn format_clickhouse_param_value_depth(
    raw: &str,
    ch_type: &str,
    array_ctx: crate::server::routes::ArrayParamContext,
    already_unquoted: bool,
    depth: usize,
) -> std::result::Result<String, String> {
    if depth >= MAX_TYPE_NESTING_DEPTH {
        return Err(format!(
            "ClickHouse parameter type nesting exceeds limit {MAX_TYPE_NESTING_DEPTH}"
        ));
    }
    let t = ch_type.trim();
    let t_low = t.to_ascii_lowercase();

    if let Some(inner) = t
        .strip_prefix("Nullable(")
        .or_else(|| t.strip_prefix("nullable("))
        .and_then(|s| s.strip_suffix(')'))
    {
        if !already_unquoted {
            let field_text = unwrap_ch_field_once(raw);
            if field_text == "\\N" || field_text.eq_ignore_ascii_case("null") {
                return Ok("NULL".into());
            }
        }
        return format_clickhouse_param_value_depth(
            raw,
            inner,
            array_ctx,
            already_unquoted,
            depth + 1,
        );
    }
    if let Some(inner) = t
        .strip_prefix("LowCardinality(")
        .or_else(|| t.strip_prefix("lowcardinality("))
        .and_then(|s| s.strip_suffix(')'))
    {
        return format_clickhouse_param_value_depth(
            raw,
            inner,
            array_ctx,
            already_unquoted,
            depth + 1,
        );
    }
    if let Some(inner) = t
        .strip_prefix("Array(")
        .or_else(|| t.strip_prefix("array("))
        .and_then(|s| s.strip_suffix(')'))
    {
        let val = if already_unquoted {
            raw.to_string()
        } else {
            unwrap_ch_field_once(raw)
        };
        let trimmed = val.trim();
        let elems: Vec<String> = if trimmed.starts_with('[') {
            if !trimmed.ends_with(']') {
                return Err(format!("malformed Array parameter '{val}' for {ch_type}"));
            }
            if let Ok(parsed) = json::parse(trimmed)
                && let Some(arr) = parsed.as_array()
            {
                let mut out = Vec::with_capacity(arr.len());
                for it in arr {
                    let (s, unq) = match it {
                        JsonValue::String(s) => (s.clone(), true),
                        JsonValue::Int(i) => (i.to_string(), false),
                        JsonValue::Float(f) => (format!("{f}"), false),
                        JsonValue::Bool(b) => (b.to_string(), false),
                        JsonValue::Null => ("\\N".into(), false),
                        o => (o.to_canonical_string(), false),
                    };
                    out.push(format_clickhouse_param_value_depth(
                        &s,
                        inner,
                        crate::server::routes::ArrayParamContext::ArrayLiteral,
                        unq,
                        depth + 1,
                    )?);
                }
                out
            } else {
                let inner_slice = &trimmed[1..trimmed.len() - 1];
                let parsed_elems = split_ch_array_elements(inner_slice)?;
                let mut out = Vec::with_capacity(parsed_elems.len());
                for (elem, was_quoted) in parsed_elems {
                    out.push(format_clickhouse_param_value_depth(
                        &elem,
                        inner,
                        crate::server::routes::ArrayParamContext::ArrayLiteral,
                        was_quoted,
                        depth + 1,
                    )?);
                }
                out
            }
        } else if trimmed.is_empty() {
            Vec::new()
        } else {
            let parsed_elems = split_ch_array_elements(trimmed)?;
            let mut out = Vec::with_capacity(parsed_elems.len());
            for (elem, was_quoted) in parsed_elems {
                out.push(format_clickhouse_param_value_depth(
                    &elem,
                    inner,
                    crate::server::routes::ArrayParamContext::ArrayLiteral,
                    was_quoted,
                    depth + 1,
                )?);
            }
            out
        };
        let body = elems.join(", ");
        return Ok(match array_ctx {
            crate::server::routes::ArrayParamContext::InListParens => body,
            crate::server::routes::ArrayParamContext::InListTuple => format!("({body})"),
            crate::server::routes::ArrayParamContext::ArrayLiteral => format!("[{body}]"),
        });
    }

    let val = if already_unquoted {
        raw.to_string()
    } else {
        unwrap_ch_param_raw(raw)
    };

    if t_low == "decimal"
        || t_low.starts_with("decimal(")
        || t_low.starts_with("decimal32(")
        || t_low.starts_with("decimal64(")
        || t_low.starts_with("decimal128(")
        || t_low.starts_with("decimal256(")
    {
        let num = val.trim();
        if !is_valid_decimal_literal(num) {
            return Err(format!("invalid Decimal parameter '{val}' for {ch_type}"));
        }
        return Ok(num.to_string());
    }

    match t_low.as_str() {
        "int8" | "int16" | "int32" | "int64" | "int" | "integer" | "bigint" => {
            let v = val
                .trim()
                .parse::<i64>()
                .map_err(|_| format!("invalid integer parameter '{val}' for {ch_type}"))?;
            Ok(v.to_string())
        }
        "int128" | "int256" => {
            let v = val
                .trim()
                .parse::<i128>()
                .map_err(|_| format!("invalid integer parameter '{val}' for {ch_type}"))?;
            Ok(crate::server::routes::wide_int_param_literal(v))
        }
        "uint8" | "uint16" | "uint32" | "uint64" => {
            let v = val
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("invalid unsigned integer '{val}' for {ch_type}"))?;
            Ok(v.to_string())
        }
        "uint128" | "uint256" => {
            let v = val
                .trim()
                .parse::<u128>()
                .map_err(|_| format!("invalid unsigned integer '{val}' for {ch_type}"))?;
            Ok(crate::server::routes::wide_uint_param_literal(v))
        }
        "float32" | "float64" | "float" | "double" => {
            let v = val
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite())
                .ok_or_else(|| format!("invalid float parameter '{val}' for {ch_type}"))?;
            Ok(format!("{v}"))
        }
        "bool" | "boolean" => match val.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => Ok("TRUE".into()),
            "false" | "0" => Ok("FALSE".into()),
            _ => Err(format!("invalid boolean parameter '{val}'")),
        },
        "identifier" => {
            let trimmed = val.trim();
            if trimmed.is_empty()
                || !trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
            {
                return Err(format!("invalid Identifier parameter '{val}'"));
            }
            Ok(trimmed.to_string())
        }
        _ => Ok(sql_quote_string_literal(&val)),
    }
}

const MAX_EXPANDED_SQL_BYTES: usize = 16 * 1024 * 1024;

fn json_value_approx_bytes(v: &JsonValue) -> usize {
    const BASE: usize = std::mem::size_of::<JsonValue>();
    match v {
        JsonValue::Null
        | JsonValue::Bool(_)
        | JsonValue::Int(_)
        | JsonValue::UInt(_)
        | JsonValue::Float(_) => BASE,
        JsonValue::String(s) => BASE.saturating_add(s.len()),
        JsonValue::Array(arr) => arr
            .iter()
            .fold(BASE, |acc, elem| acc.saturating_add(json_value_approx_bytes(elem))),
        JsonValue::Object(map) => map.iter().fold(BASE, |acc, (k, val)| {
            acc.saturating_add(k.len())
                .saturating_add(json_value_approx_bytes(val))
        }),
    }
}

fn push_ch_sql_bounded(out: &mut String, piece: &str) -> std::result::Result<(), String> {
    if out
        .len()
        .checked_add(piece.len())
        .is_none_or(|n| n > MAX_EXPANDED_SQL_BYTES)
    {
        return Err(format!(
            "expanded SQL query exceeds {MAX_EXPANDED_SQL_BYTES} byte limit"
        ));
    }
    out.push_str(piece);
    Ok(())
}

/// Safely substitute ClickHouse `{name:Type}` and `%(name)s` placeholders ONLY outside SQL
/// string literals & comments (SQL-injection safe, bounded by `MAX_EXPANDED_SQL_BYTES`).
pub fn substitute_clickhouse_params(
    sql: &str,
    params: &BTreeMap<String, String>,
) -> std::result::Result<String, String> {
    if sql.len() > MAX_EXPANDED_SQL_BYTES {
        return Err(format!(
            "SQL query exceeds {MAX_EXPANDED_SQL_BYTES} byte limit"
        ));
    }
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len.saturating_add(64).min(MAX_EXPANDED_SQL_BYTES));
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        // Line comment `-- ... \n`
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            let start = i;
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            push_ch_sql_bounded(&mut out, &sql[start..i])?;
            continue;
        }
        // Block comment `/* ... */`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            push_ch_sql_bounded(&mut out, &sql[start..i])?;
            continue;
        }
        // PostgreSQL explicit escape string `E'...'` / `e'...'` (backslash escapes inside)
        if matches!(b, b'E' | b'e')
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
            push_ch_sql_bounded(&mut out, &sql[start..i])?;
            continue;
        }
        // ClickHouse single/double-quoted literals & backtick identifiers using the EXACT same
        // scanner as `lexer::tokenize_query_with_dialect(..., SqlDialect::ClickHouse)` (`TRA-21`).
        if matches!(b, b'\'' | b'"' | b'`') {
            let start = i;
            let (next_i, _closed) = crate::query::lexer::scan_clickhouse_quoted_literal(sql, start, b);
            i = next_i;
            push_ch_sql_bounded(&mut out, &sql[start..i])?;
            continue;
        }
        // ClickHouse `{name:Type}` (also allows whitespace: `{ name : Type }`)
        if b == b'{' {
            let mut name_start = i + 1;
            while name_start < len && bytes[name_start].is_ascii_whitespace() {
                name_start += 1;
            }
            let mut name_end = name_start;
            while name_end < len
                && (bytes[name_end].is_ascii_alphanumeric() || bytes[name_end] == b'_')
            {
                name_end += 1;
            }
            let mut colon = name_end;
            while colon < len && bytes[colon].is_ascii_whitespace() {
                colon += 1;
            }
            if name_end > name_start && colon < len && bytes[colon] == b':' {
                let pname = &sql[name_start..name_end];
                let type_start = colon + 1;
                let mut k = type_start;
                let mut paren_depth = 0usize;
                while k < len {
                    match bytes[k] {
                        b'(' => paren_depth += 1,
                        b')' => paren_depth = paren_depth.saturating_sub(1),
                        b'}' if paren_depth == 0 => break,
                        _ => {}
                    }
                    k += 1;
                }
                if k < len && bytes[k] == b'}' {
                    let ch_type = sql[type_start..k].trim();
                    if !ch_type.is_empty() {
                        let raw = params
                            .get(pname)
                            .ok_or_else(|| format!("Query parameter '{pname}' was not set"))?;
                        let array_ctx =
                            crate::server::routes::detect_array_param_context(&out, &sql[k + 1..]);
                        let formatted = format_clickhouse_param_value(raw, ch_type, array_ctx)?;
                        push_ch_sql_bounded(&mut out, &formatted)?;
                        i = k + 1;
                        continue;
                    }
                }
            }
        }
        // Python `%(name)s`
        if b == b'%' && i + 2 < len && bytes[i + 1] == b'(' {
            let mut j = i + 2;
            while j < len && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            if j > i + 2
                && j + 1 < len
                && bytes[j] == b')'
                && bytes[j + 1] == b's'
                && (j + 2 == len
                    || !(bytes[j + 2].is_ascii_alphanumeric() || bytes[j + 2] == b'_'))
            {
                let pname = &sql[i + 2..j];
                let raw = params
                    .get(pname)
                    .ok_or_else(|| format!("Query parameter '{pname}' was not set"))?;
                let unquoted = unwrap_ch_param_raw(raw);
                let quoted = sql_quote_string_literal(&unquoted);
                push_ch_sql_bounded(&mut out, &quoted)?;
                i = j + 2;
                continue;
            }
        }
        let ch = sql[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        push_ch_sql_bounded(&mut out, &sql[i..i + ch_len])?;
        i += ch_len;
    }
    Ok(out)
}

/// `true` for a Multi-Raft write whose outcome is unknown: the router's own error, or the
/// coordinator's `{"error":"SQLSTATE 40003: ..."}` reply relayed as a message, also when it is
/// nested (escaped) in a multi-shard body. Its text may quote a leader's "does not exist", which
/// must not be reported as `UNKNOWN_TABLE`.
pub(crate) fn is_outcome_unknown_message(msg: &str) -> bool {
    use crate::cluster::multi_raft::PROPOSE_OUTCOME_UNKNOWN_PREFIX;
    msg.starts_with(PROPOSE_OUTCOME_UNKNOWN_PREFIX)
        || msg.contains(&format!("\"{PROPOSE_OUTCOME_UNKNOWN_PREFIX}"))
}

/// The retryable code for a node fault that the coordinator relays as a message: a shard or
/// Multi-Raft reply for a node that cannot serve the statement now, a write whose outcome is
/// unknown, or a full volume. The reply is decoded as the PostgreSQL front end decodes it, so both
/// front ends report the same class.
fn relayed_node_fault_code(msg: &str) -> Option<i32> {
    match crate::server::pgwire::pg_shard_sqlstate(msg)? {
        "57P03" | "40003" => Some(CH_ERR_UNKNOWN_EXCEPTION),
        "53100" => Some(CH_ERR_NOT_ENOUGH_SPACE),
        _ => None,
    }
}

fn map_db_error_to_clickhouse_code(err: &DbError) -> i32 {
    match err {
        DbError::PermissionDenied(_) => CH_ERR_ACCESS_DENIED,
        DbError::NotFound(_) => CH_ERR_UNKNOWN_TABLE,
        DbError::QueryParse(_) => CH_ERR_SYNTAX_ERROR,
        DbError::InvalidArgument(msg) | DbError::QueryExec(msg)
            if is_outcome_unknown_message(msg) =>
        {
            CH_ERR_UNKNOWN_EXCEPTION
        }
        DbError::InvalidArgument(msg) | DbError::QueryExec(msg) => {
            if let Some(code) = relayed_node_fault_code(msg) {
                return code;
            }
            let low = msg.to_ascii_lowercase();
            if low.contains("unknown table")
                || low.contains("does not exist")
                || (low.contains("table") && low.contains("not found"))
            {
                CH_ERR_UNKNOWN_TABLE
            } else if low.contains("syntax") || low.contains("unexpected token") {
                CH_ERR_SYNTAX_ERROR
            } else if low.contains("denied") || low.contains("forbidden") || low.contains("permission")
            {
                CH_ERR_ACCESS_DENIED
            } else if low.contains("different array size")
                || low.contains("sizes_of_arrays_dont_match")
            {
                CH_ERR_SIZES_OF_ARRAYS_DONT_MATCH
            } else {
                CH_ERR_BAD_ARGUMENTS
            }
        }
        DbError::Timeout(_)
            if crate::cluster::multi_raft::ShardLeaderRouter::is_propose_outcome_unknown(err) =>
        {
            CH_ERR_UNKNOWN_EXCEPTION
        }
        DbError::Timeout(_) => CH_ERR_TIMEOUT_EXCEEDED,
        DbError::QueryCancelled(_) => CH_ERR_QUERY_WAS_CANCELLED,
        DbError::ResourceExhausted(msg) => {
            let low = msg.to_ascii_lowercase();
            if low.contains("simultaneous") || low.contains("concurren") {
                CH_ERR_TOO_MANY_SIMULTANEOUS_QUERIES
            } else {
                CH_ERR_MEMORY_LIMIT_EXCEEDED
            }
        }
        DbError::PayloadTooLarge(_) => CH_ERR_MEMORY_LIMIT_EXCEEDED,
        DbError::Corruption(_) | DbError::Codec(_) => CH_ERR_CORRUPTED_DATA,
        DbError::StorageFull(_) => CH_ERR_NOT_ENOUGH_SPACE,
        DbError::Io(e) if crate::error::is_storage_full_io(e) => CH_ERR_NOT_ENOUGH_SPACE,
        // A node fault or storage error the client should not treat as a syntax error.
        DbError::Unavailable { .. } | DbError::Storage(_) | DbError::Io(_) => {
            CH_ERR_UNKNOWN_EXCEPTION
        }
        _ => CH_ERR_SYNTAX_ERROR,
    }
}

// ============================================================================
// Unit Tests (CityHash128 exact vectors, LZ4 framing, varint, types, params)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    // HTTP text formats print a declared `Date` / `Date32` integer cell as the same calendar day
    // the Native encoder writes for it.
    #[test]
    fn ch_date_text_cell_matches_native_date_day_numbers() {
        const DAY_NS: i64 = 86_400_000_000_000;
        let native_days = |ty: &ChType, v: &JsonValue| -> i64 {
            let mut buf = Vec::new();
            write_column_data(&mut buf, ty, &[v]).unwrap();
            match ty {
                ChType::Date => i64::from(u16::from_le_bytes([buf[0], buf[1]])),
                _ => i64::from(i32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]])),
            }
        };
        let cases = [
            ("Date", ChType::Date, 0),
            ("Date", ChType::Date, 19_723),
            ("Date", ChType::Date, 19_723 * DAY_NS),
            ("Date", ChType::Date, 70_000 * DAY_NS),
            ("Nullable(Date)", ChType::Date, 0),
            ("Nullable(Date)", ChType::Date, 19_723),
            ("Nullable(Date)", ChType::Date, 19_723 * DAY_NS),
            ("Nullable(Date)", ChType::Date, 70_000 * DAY_NS),
            ("Date32", ChType::Date32, -1),
        ];
        for (type_name, native_ty, i) in cases {
            let v = JsonValue::Int(i);
            let (y, m, d) = ch_civil_from_days(native_days(&native_ty, &v));
            assert_eq!(
                ch_date_text_cell(&v, type_name),
                Some(format!("{y:04}-{m:02}-{d:02}")),
                "{type_name} cell {i}"
            );
        }

        let text = |i: i64, ty: &str| ch_date_text_cell(&JsonValue::Int(i), ty);
        assert_eq!(text(0, "Date").as_deref(), Some("1970-01-01"));
        assert_eq!(text(19_723, "Date").as_deref(), Some("2024-01-01"));
        assert_eq!(text(19_723 * DAY_NS, "Nullable(Date)").as_deref(), Some("2024-01-01"));
        assert_eq!(
            text(20_045 * DAY_NS, "LowCardinality(Nullable(Date))").as_deref(),
            Some("2024-11-18")
        );
        assert_eq!(text(19_723 * DAY_NS, "nullable(date)").as_deref(), Some("2024-01-01"));
        // Date stops at day 65535 (2149-06-06), as the Native UInt16 day number does.
        assert_eq!(text(70_000 * DAY_NS, "Date").as_deref(), Some("2149-06-06"));
        assert_eq!(text(-1, "Date32").as_deref(), Some("1969-12-31"));
        assert_eq!(text(19_723 * DAY_NS, "Date32").as_deref(), Some("2024-01-01"));

        // Other declared types and non-integer cells keep their existing rendering.
        assert_eq!(text(19_723 * DAY_NS, "DateTime64(9)"), None);
        assert_eq!(text(19_723 * DAY_NS, "DateTime"), None);
        assert_eq!(text(19_723, "Int64"), None);
        assert_eq!(text(19_723, "Array(Date)"), None);
        assert_eq!(ch_date_text_cell(&JsonValue::String("2024-01-01".into()), "Date"), None);
        assert_eq!(ch_date_text_cell(&JsonValue::Null, "Nullable(Date)"), None);
        assert_eq!(ch_date_text_cell(&JsonValue::Float(19_723.0), "Date"), None);
        assert_eq!(ch_date_text_cell(&JsonValue::Bool(true), "Date"), None);
    }

    // A node fault and a full volume are not reported as a query to fix (SYNTAX_ERROR), and a
    // write whose outcome is unknown is not reported as a missing table.
    #[test]
    fn node_faults_and_unknown_outcomes_map_to_retryable_codes() {
        let unavailable = DbError::unavailable("sketch_input_unavailable", 1_000, false, "x");
        assert_eq!(map_db_error_to_clickhouse_code(&unavailable), CH_ERR_UNKNOWN_EXCEPTION);
        let ambiguous = DbError::unavailable("wal_sync_failed", 10_000, true, "fsync failed");
        assert_eq!(map_db_error_to_clickhouse_code(&ambiguous), CH_ERR_UNKNOWN_EXCEPTION);
        let full = DbError::StorageFull("ENOSPC".into());
        assert_eq!(map_db_error_to_clickhouse_code(&full), CH_ERR_NOT_ENOUGH_SPACE);
        let full_io = DbError::Io(std::io::Error::from(std::io::ErrorKind::StorageFull));
        assert_eq!(map_db_error_to_clickhouse_code(&full_io), CH_ERR_NOT_ENOUGH_SPACE);
        let local = DbError::QueryExec(format!(
            "{}the leader now reports: table 'x' does not exist",
            crate::cluster::multi_raft::PROPOSE_OUTCOME_UNKNOWN_PREFIX
        ));
        assert_eq!(map_db_error_to_clickhouse_code(&local), CH_ERR_UNKNOWN_EXCEPTION);
        let relayed = DbError::InvalidArgument(
            r#"{"error":"SQLSTATE 40003: the outcome of an earlier attempt on shard 0 is unknown and it may have committed; the leader now reports: table 'x' does not exist","retryable":false}"#
                .into(),
        );
        assert_eq!(map_db_error_to_clickhouse_code(&relayed), CH_ERR_UNKNOWN_EXCEPTION);
        let nested = DbError::InvalidArgument(
            r#"{"committed_shards":[],"error":"shard_insert_failure","failed_shards":[{"error":"HTTP 500: {\"error\":\"SQLSTATE 40003: the leader now reports: table 'x' does not exist\",\"retryable\":false}","shard_id":0}]}"#
                .into(),
        );
        assert_eq!(map_db_error_to_clickhouse_code(&nested), CH_ERR_UNKNOWN_EXCEPTION);
        // Node faults that the coordinator relays as a shard or Multi-Raft reply body keep their
        // retryable codes instead of BAD_ARGUMENTS, as on PGwire.
        let relayed_unavailable = DbError::InvalidArgument(
            DbError::unavailable("x", 1_000, false, "x")
                .to_json()
                .to_canonical_string(),
        );
        assert_eq!(
            map_db_error_to_clickhouse_code(&relayed_unavailable),
            CH_ERR_UNKNOWN_EXCEPTION
        );
        let relayed_unknown = DbError::InvalidArgument(
            r#"{"ambiguous":true,"error":"Multi-Raft quorum write failed for shard 2: Unavailable: WAL fsync failed","reason":"wal_sync_failed","retry_after_ms":10000,"retryable":true}"#
                .into(),
        );
        assert_eq!(map_db_error_to_clickhouse_code(&relayed_unknown), CH_ERR_UNKNOWN_EXCEPTION);
        let relayed_full = DbError::InvalidArgument(
            r#"shard query HTTP 507: {"error":"Storage full: x"}"#.into(),
        );
        assert_eq!(map_db_error_to_clickhouse_code(&relayed_full), CH_ERR_NOT_ENOUGH_SPACE);
        let multiraft_full = DbError::InvalidArgument(
            r#"{"error":"Multi-Raft quorum write failed for shard 2: Storage full: x"}"#.into(),
        );
        assert_eq!(map_db_error_to_clickhouse_code(&multiraft_full), CH_ERR_NOT_ENOUGH_SPACE);
        let multiraft_full_text = DbError::InvalidArgument(
            "Multi-Raft quorum write failed for shard 2: Storage full: x".into(),
        );
        assert_eq!(map_db_error_to_clickhouse_code(&multiraft_full_text), CH_ERR_NOT_ENOUGH_SPACE);
        // Positive control: a plain missing table keeps UNKNOWN_TABLE.
        let missing = DbError::InvalidArgument("table 'x' does not exist".into());
        assert_eq!(map_db_error_to_clickhouse_code(&missing), CH_ERR_UNKNOWN_TABLE);
    }

    // In stateless S3 mode a native TCP insert into a custom table that no view reads is
    // acknowledged only after a published catalog bundle holds its rows, so a replacement node
    // opened on the same prefix with an empty disk, after the first is dropped with no FLUSH,
    // holds them. This calls the insert handler, not the TCP listener.
    #[test]
    fn stateless_native_insert_into_a_custom_table_survives_node_replacement() {
        use crate::storage::object_store::{InMemoryObjectStore, ObjectStore};
        use crate::storage::stateless_ingest::StatelessS3Config;
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let base = std::env::temp_dir().join(format!(
            "chtcp_stateless_ct_{}",
            crate::model::ids::now_unix_nanos()
        ));
        let open = |dir: &str| {
            TrajectDb::open_stateless_s3(
                Arc::clone(&store),
                StatelessS3Config::new("chtcp-ct", base.join(dir)).with_manifest_poll_ttl_ms(0),
                None,
            )
            .expect("open stateless node")
        };
        let principal = AuthenticatedPrincipal {
            actor: "default".into(),
            resolved_role: None,
            is_admin: true,
            is_superuser: true,
            can_write: true,
            tenant_scopes: Vec::new(),
            unscoped_single_tenant: true,
            auth_method: "test",
            forwarding_credential: None,
        };
        {
            let db = open("first");
            db.query("CREATE TABLE events (id Int64) ENGINE = MergeTree ORDER BY id")
                .expect("create table");
            let rows = (1..=3)
                .map(|id| JsonValue::Object(BTreeMap::from([("id".to_string(), JsonValue::Int(id))])))
                .collect();
            let inserted = execute_local_insert_in_session(
                &db,
                "events",
                InsertTargetKind::CustomTable,
                &[],
                rows,
                &principal,
                "chtcp-test",
            )
            .expect("native insert");
            assert_eq!(inserted, 3);
            // Dropped with no FLUSH, as when a pod is replaced.
        }
        let db = open("next");
        let count = db.query("SELECT count() FROM events").expect("count");
        assert_eq!(count.rows[0][0].as_i64(), Some(3));
        drop(db);
        let _ = std::fs::remove_dir_all(base);
    }

    /// A native-protocol login is refused with SQLSTATE 58030 when its
    /// `auth.clickhouse_tcp.success` record cannot be written (fail-operation, the default),
    /// and accepted under continue, the same rule as HTTP requests.
    #[test]
    fn login_audit_failure_refuses_native_login_in_fail_operation_mode() {
        use crate::security::enterprise::{AuditFailurePolicy, audit_anchor_paths};
        const KEY: &str = "ch-tcp-audit-gate-admin-key";
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_ch_tcp_audit_gate_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let mut cfg = crate::DbConfig::new(&dir);
        cfg.api_keys = vec![KEY.into()];
        let db = TrajectDb::open(cfg).unwrap();
        let handler = LocalDbClickHouseHandler::new(db.clone());
        let principal = handler.authenticate(Some(KEY)).unwrap();
        assert!(handler.audit_auth_success(&principal, "default", 54460).is_ok());

        let fault = audit_anchor_paths(&db.audit_logger().path())
            .1
            .with_extension("json.tmp");
        std::fs::create_dir_all(&fault).unwrap();
        let refused = handler
            .audit_auth_success(&principal, "default", 54460)
            .expect_err("fail-operation refuses the login");
        assert!(refused.contains("58030"), "{refused}");

        db.audit_logger()
            .set_failure_policy(AuditFailurePolicy::Continue);
        assert!(handler.audit_auth_success(&principal, "default", 54460).is_ok());
        std::fs::remove_dir(&fault).unwrap();
        drop(handler);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_cityhash128_matches_clickhouse_v102_vectors() {
        // Exact bit-for-bit vectors verified against `clickhouse-cityhash==1.0.2.6`!
        let cases: &[(&[u8], (u64, u64))] = &[
            (b"", (0x3df0_9dfc_64c0_9a2b, 0x3cb5_40c3_92e5_1e29)),
            (b"abc", (0x900f_f195_5777_48fe, 0x13a9_1763_55b2_0d7e)),
            (
                b"0123456789abcdef",
                (0xc52e_a1ad_b29e_4800, 0x7369_a2fa_b076_de4c),
            ),
            (
                b"0123456789abcdef0123456789abcdef",
                (0x6237_f362_7f70_efa2, 0xc049_28ba_f0f9_944d),
            ),
            (
                b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                (0xd616_9462_0f44_a9f1, 0x0446_3c65_6ef4_e385),
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(
                clickhouse_cityhash128(input),
                *expected,
                "CityHash128 mismatch for len={}",
                input.len()
            );
        }

        let b128: Vec<u8> = (0u8..128).collect();
        assert_eq!(
            clickhouse_cityhash128(&b128),
            (0x7def_035b_5492_5590, 0xde34_765c_4aca_9038)
        );
        let b200: Vec<u8> = (0..200).map(|i| ((i * 37 + 13) & 0xff) as u8).collect();
        assert_eq!(
            clickhouse_cityhash128(&b200),
            (0x11af_48a9_156a_0450, 0x6b82_b8ee_ea8e_ef1e)
        );
        let b512: Vec<u8> = (0..512).map(|i| ((i * 131 + 7) & 0xff) as u8).collect();
        assert_eq!(
            clickhouse_cityhash128(&b512),
            (0x4e06_8d6c_18e3_2b94, 0xdd63_cee6_b9e2_9e3a)
        );
    }

    #[test]
    fn test_clickhouse_lz4_frame_roundtrip_and_checksum_reject() {
        for payload in [
            b"".to_vec(),
            b"hi".to_vec(),
            b"hello clickhouse native tcp!".to_vec(),
            "{\"agent\":\"coder\",\"model\":\"gpt-4o\",\"ok\":true}".repeat(100).into_bytes(),
        ] {
            let mut frame = encode_clickhouse_lz4_frame(&payload);
            let mut cur = Cursor::new(frame.as_slice());
            let mut reader = CompressedFrameReader::new(&mut cur, DEFAULT_MAX_PACKET_BYTES);
            let mut out = vec![0u8; payload.len()];
            reader.read_exact(&mut out).unwrap();
            assert_eq!(out, payload);

            // Corrupt 1 byte -> CityHash128 MUST fail!
            if frame.len() > 20 {
                frame[20] ^= 0x55;
                let mut bad_cur = Cursor::new(frame.as_slice());
                let mut bad_reader =
                    CompressedFrameReader::new(&mut bad_cur, DEFAULT_MAX_PACKET_BYTES);
                let mut sink = [0u8; 4];
                assert!(bad_reader.read(&mut sink).is_err());
            }
        }
    }

    #[test]
    fn test_varint_and_ch_string_roundtrip() {
        let mut buf = Vec::new();
        for &v in &[0u64, 1, 127, 128, 16384, 54460, u32::MAX as u64, u64::MAX] {
            write_varint(&mut buf, v).unwrap();
        }
        write_ch_string(&mut buf, "TrajectDB 🚀").unwrap();

        let mut cur = Cursor::new(buf.as_slice());
        for &v in &[0u64, 1, 127, 128, 16384, 54460, u32::MAX as u64, u64::MAX] {
            assert_eq!(read_varint(&mut cur).unwrap(), v);
        }
        assert_eq!(read_ch_string(&mut cur, 1024).unwrap(), "TrajectDB 🚀");
    }

    #[test]
    fn test_streaming_insert_completion_omits_progress_for_legacy_revisions() {
        // Drivers below REV_PROFILE_EVENTS_IN_INSERT read EndOfStream right after the terminal
        // data block of an INSERT; a Progress packet there is an unexpected packet for them.
        for rev in [54412u64, 54449, REV_PROFILE_EVENTS_IN_INSERT - 1] {
            let mut buf = Vec::new();
            write_insert_completion(&mut buf, rev, 3, 96, 1_000).unwrap();
            let mut cur = Cursor::new(buf.as_slice());
            assert_eq!(read_varint(&mut cur).unwrap(), SERVER_END_OF_STREAM, "rev {rev}");
            assert_eq!(cur.position() as usize, buf.len(), "rev {rev}");
        }

        // Newer drivers still receive the written totals before EndOfStream.
        for rev in [REV_PROFILE_EVENTS_IN_INSERT, REV_SERVER_QUERY_TIME_IN_PROGRESS] {
            let mut buf = Vec::new();
            write_insert_completion(&mut buf, rev, 3, 96, 1_000).unwrap();
            let mut cur = Cursor::new(buf.as_slice());
            assert_eq!(read_varint(&mut cur).unwrap(), SERVER_PROGRESS, "rev {rev}");
            assert_eq!(read_varint(&mut cur).unwrap(), 0, "rows, rev {rev}");
            assert_eq!(read_varint(&mut cur).unwrap(), 0, "bytes, rev {rev}");
            assert_eq!(read_varint(&mut cur).unwrap(), 0, "total_rows, rev {rev}");
            assert_eq!(read_varint(&mut cur).unwrap(), 3, "written_rows, rev {rev}");
            assert_eq!(read_varint(&mut cur).unwrap(), 96, "written_bytes, rev {rev}");
            if rev >= REV_SERVER_QUERY_TIME_IN_PROGRESS {
                assert_eq!(read_varint(&mut cur).unwrap(), 1_000, "elapsed_ns, rev {rev}");
            }
            assert_eq!(read_varint(&mut cur).unwrap(), SERVER_END_OF_STREAM, "rev {rev}");
            assert_eq!(cur.position() as usize, buf.len(), "rev {rev}");
        }
    }

    #[test]
    fn test_profile_events_block_carries_the_clickhouse_client_sample_header() {
        // TRA-172: clickhouse-client compares every ProfileEvents block with
        // ProfileEvents::getSampleBlock, even with 0 rows. A block with no columns made the
        // documented `clickhouse-client ... INSERT ... FORMAT JSONEachRow < file` exit 102
        // after the rows were stored.
        let expected = [
            ("host_name", "String"),
            ("current_time", "DateTime"),
            ("thread_id", "UInt64"),
            ("type", "Enum8('increment' = 1, 'gauge' = 2)"),
            ("name", "String"),
            ("value", "Int64"),
        ];
        for rev in [REV_PROFILE_EVENTS_IN_INSERT, SERVER_TCP_PROTOCOL_VERSION] {
            let mut buf = Vec::new();
            write_empty_profile_events(&mut buf, rev).unwrap();
            let mut cur = Cursor::new(buf.as_slice());
            assert_eq!(read_varint(&mut cur).unwrap(), SERVER_PROFILE_EVENTS, "rev {rev}");
            assert_eq!(read_ch_string(&mut cur, 1024).unwrap(), "", "table name, rev {rev}");
            read_block_info(&mut cur).unwrap();
            assert_eq!(
                read_varint(&mut cur).unwrap(),
                expected.len() as u64,
                "column count, rev {rev}"
            );
            assert_eq!(read_varint(&mut cur).unwrap(), 0, "row count, rev {rev}");
            for (name, ty) in expected {
                assert_eq!(read_ch_string(&mut cur, 1024).unwrap(), name, "rev {rev}");
                let wire_ty = read_ch_string(&mut cur, 1024).unwrap();
                assert_eq!(wire_ty, ty, "type of column {name}, rev {rev}");
                assert_eq!(
                    read_u8(&mut cur).unwrap(),
                    0,
                    "custom serialization flag of column {name}, rev {rev}"
                );
            }
            // 0 rows: no column data follows the header.
            assert_eq!(cur.position() as usize, buf.len(), "rev {rev}");
        }
    }

    const UTF8_TEST_REV: u64 = 54460;

    /// One Native block body. `with_rev_fields` adds the BlockInfo and per-column
    /// custom-serialization byte that a client at `UTF8_TEST_REV` sends.
    fn utf8_test_block(cols: &[(&str, &str, Vec<u8>)], rows: u64, with_rev_fields: bool) -> Vec<u8> {
        let mut b = Vec::new();
        if with_rev_fields {
            write_block_info(&mut b).unwrap();
        }
        write_varint(&mut b, cols.len() as u64).unwrap();
        write_varint(&mut b, rows).unwrap();
        for (name, ty, data) in cols {
            write_ch_string(&mut b, name).unwrap();
            write_ch_string(&mut b, ty).unwrap();
            if with_rev_fields {
                b.push(0);
            }
            b.extend_from_slice(data);
        }
        b
    }

    fn utf8_test_string_col(values: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for v in values {
            write_varint(&mut out, v.len() as u64).unwrap();
            out.extend_from_slice(v);
        }
        out
    }

    /// Block with a non-UTF-8 `String` value in row 0 of column `s` and a valid `FixedString(2)`
    /// column after it.
    fn utf8_bad_string_block(with_rev_fields: bool) -> Vec<u8> {
        utf8_test_block(
            &[
                ("s", "String", utf8_test_string_col(&[b"\xff\xfe", b"ok"])),
                ("f", "FixedString(2)", b"abcd".to_vec()),
            ],
            2,
            with_rev_fields,
        )
    }

    /// Block with valid columns `s` and `f`.
    fn utf8_good_block(with_rev_fields: bool) -> Vec<u8> {
        utf8_test_block(
            &[
                ("s", "String", utf8_test_string_col(&[b"hi", b"ok"])),
                ("f", "FixedString(2)", b"ab\0\0".to_vec()),
            ],
            2,
            with_rev_fields,
        )
    }

    /// `Client::Data` packet body after the packet id: temporary table name, then the block,
    /// LZ4-framed when `compress` is set.
    fn utf8_test_packet(block: &[u8], compress: bool) -> Vec<u8> {
        let mut p = Vec::new();
        write_ch_string(&mut p, "").unwrap();
        if compress {
            p.extend_from_slice(&encode_clickhouse_lz4_frame(block));
        } else {
            p.extend_from_slice(block);
        }
        p
    }

    fn utf8_test_budget() -> DecodeBudget {
        DecodeBudget::new(1 << 20, MAX_ELEMENTS_PER_BLOCK)
    }

    #[test]
    fn test_invalid_utf8_is_reported_after_the_whole_block_at_a_packet_boundary() {
        let cfg = ClickHouseTcpConfig::new("127.0.0.1:0");
        for compress in [false, true] {
            // A bad `String` block, a bad `FixedString` block, then a valid block, back to back.
            let bad_string = utf8_test_packet(&utf8_bad_string_block(true), compress);
            let bad_fixed = utf8_test_packet(
                &utf8_test_block(
                    &[
                        ("s", "String", utf8_test_string_col(&[b"hi"])),
                        ("f", "FixedString(4)", b"\xff\xfeA\x00".to_vec()),
                    ],
                    1,
                    true,
                ),
                compress,
            );
            let good = utf8_test_packet(&utf8_good_block(true), compress);
            let stream = [bad_string.clone(), bad_fixed.clone(), good].concat();
            let mut cur = Cursor::new(stream.as_slice());
            let mut budget = utf8_test_budget();

            let err = read_client_data_packet(&mut cur, UTF8_TEST_REV, compress, true, &cfg, &mut budget)
                .err()
                .expect("non-UTF-8 String must be rejected");
            assert!(is_block_value_error(&err), "compress={compress}: {err}");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(err.to_string().starts_with("invalid UTF-8: "), "{err}");
            assert_eq!(cur.position() as usize, bad_string.len(), "compress={compress}");
            assert!(budget.invalid_utf8.is_none());

            let err = read_client_data_packet(&mut cur, UTF8_TEST_REV, compress, true, &cfg, &mut budget)
                .err()
                .expect("non-UTF-8 FixedString must be rejected");
            assert!(is_block_value_error(&err), "compress={compress}: {err}");
            assert!(err.to_string().starts_with("invalid UTF-8 in FixedString(4): "), "{err}");
            assert_eq!(
                cur.position() as usize,
                bad_string.len() + bad_fixed.len(),
                "compress={compress}"
            );

            // The next packet decodes normally with the same query budget.
            let block = read_client_data_packet(&mut cur, UTF8_TEST_REV, compress, true, &cfg, &mut budget)
                .expect("valid block after a rejected block");
            assert_eq!(cur.position() as usize, stream.len());
            assert_eq!((block.num_columns, block.num_rows), (2, 2));
            assert_eq!(
                block.columns[0].1,
                vec![JsonValue::String("hi".into()), JsonValue::String("ok".into())]
            );
            assert_eq!(
                block.columns[1].1,
                vec![JsonValue::String("ab".into()), JsonValue::String(String::new())]
            );
        }
    }

    #[test]
    fn test_invalid_utf8_then_framing_error_stays_fatal() {
        let cfg = ClickHouseTcpConfig::new("127.0.0.1:0");
        // A framing error later in the same block wins over the recorded UTF-8 error.
        let bad_then_unknown_type = utf8_test_packet(
            &utf8_test_block(
                &[
                    ("s", "String", utf8_test_string_col(&[b"\xff"])),
                    ("x", "NotAClickHouseType", vec![0u8; 8]),
                ],
                1,
                true,
            ),
            false,
        );
        let mut budget = utf8_test_budget();
        let err = read_client_data_packet(
            &mut Cursor::new(bad_then_unknown_type.as_slice()),
            UTF8_TEST_REV,
            false,
            true,
            &cfg,
            &mut budget,
        )
        .err()
        .expect("unknown column type must fail");
        assert!(!is_block_value_error(&err), "{err}");

        // A truncated block after a bad value is a read error, not a value error.
        for compress in [false, true] {
            let mut truncated = utf8_bad_string_block(true);
            truncated.pop();
            let packet = utf8_test_packet(&truncated, compress);
            let mut budget = utf8_test_budget();
            let err = read_client_data_packet(
                &mut Cursor::new(packet.as_slice()),
                UTF8_TEST_REV,
                compress,
                true,
                &cfg,
                &mut budget,
            )
            .err()
            .expect("truncated block must fail");
            assert!(!is_block_value_error(&err), "compress={compress}: {err}");
        }

        // A corrupted LZ4 frame stays a checksum error.
        let mut packet = utf8_test_packet(&utf8_bad_string_block(true), true);
        let last = packet.len() - 1;
        packet[last] ^= 0x55;
        let mut budget = utf8_test_budget();
        let err = read_client_data_packet(
            &mut Cursor::new(packet.as_slice()),
            UTF8_TEST_REV,
            true,
            true,
            &cfg,
            &mut budget,
        )
        .err()
        .expect("corrupted frame must fail");
        assert!(!is_block_value_error(&err), "{err}");
    }

    #[test]
    fn test_invalid_utf8_http_native_still_fails_closed() {
        // HTTP `FORMAT Native` rejects the whole body, including the valid block after it.
        let body = [utf8_good_block(false), utf8_bad_string_block(false), utf8_good_block(false)].concat();
        let Err(err) = decode_http_native_blocks(&body) else {
            panic!("HTTP FORMAT Native with a non-UTF-8 block must be rejected");
        };
        assert!(err.to_string().contains("invalid UTF-8: "), "{err}");
        let Ok((cols, rows)) = decode_http_native_blocks(&utf8_good_block(false)) else {
            panic!("valid HTTP FORMAT Native block must decode");
        };
        assert_eq!(cols, vec!["s".to_string(), "f".to_string()]);
        assert_eq!(rows.len(), 2);
        // The fuzz entry point reports the same error.
        let packet = utf8_test_packet(&utf8_bad_string_block(true), false);
        let Err(err) = decode_raw_client_block_for_fuzz(&packet, UTF8_TEST_REV, false, 1 << 20)
        else {
            panic!("raw client block with a non-UTF-8 value must be rejected");
        };
        assert!(err.to_string().starts_with("invalid UTF-8: "), "{err}");
    }

    #[test]
    fn test_invalid_utf8_block_corruption_never_panics() {
        let cfg = ClickHouseTcpConfig::new("127.0.0.1:0");
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for compress in [false, true] {
            let base = utf8_good_block(true);
            for _ in 0..2_000 {
                let mut block = base.clone();
                for _ in 0..(1 + next() % 3) {
                    let i = (next() % block.len() as u64) as usize;
                    block[i] = next() as u8;
                }
                let packet = utf8_test_packet(&block, compress);
                let mut cur = Cursor::new(packet.as_slice());
                let mut budget = utf8_test_budget();
                // Every outcome is a decoded block, a value error raised after the block was
                // read to its end (the recorded error is consumed), or a fatal error. None panics.
                match read_client_data_packet(&mut cur, UTF8_TEST_REV, compress, true, &cfg, &mut budget) {
                    Ok(_) => {}
                    Err(e) if is_block_value_error(&e) => {
                        assert!(e.to_string().contains("invalid UTF-8"), "{e}");
                        assert!(budget.invalid_utf8.is_none());
                    }
                    Err(e) => assert!(!e.to_string().is_empty()),
                }
            }
        }
    }

    /// The property the Native TCP INSERT drain depends on: after a value error the stream sits
    /// at the next packet, so the following data packet and then the empty terminal packet decode
    /// on the same stream with the same budget. Any other outcome either keeps decoding packets
    /// that each consume bytes or ends in a fatal error, so draining never loops forever.
    #[test]
    fn test_invalid_utf8_block_corruption_keeps_the_stream_in_step() {
        fn assert_good_then_empty(
            cur: &mut Cursor<&[u8]>,
            budget: &mut DecodeBudget,
            cfg: &ClickHouseTcpConfig,
            compress: bool,
            ctx: &str,
        ) {
            let block = read_client_data_packet(&mut *cur, UTF8_TEST_REV, compress, true, cfg, budget)
                .unwrap_or_else(|e| panic!("{ctx}: valid block after the first block: {e}"));
            assert_eq!((block.num_columns, block.num_rows), (2, 2), "{ctx}");
            assert_eq!(
                block.columns[0].1,
                vec![JsonValue::String("hi".into()), JsonValue::String("ok".into())],
                "{ctx}"
            );
            let end = read_client_data_packet(&mut *cur, UTF8_TEST_REV, compress, true, cfg, budget)
                .unwrap_or_else(|e| panic!("{ctx}: empty terminal block: {e}"));
            assert_eq!((end.num_columns, end.num_rows), (0, 0), "{ctx}");
            assert_eq!(cur.position() as usize, cur.get_ref().len(), "{ctx}");
        }

        let cfg = ClickHouseTcpConfig::new("127.0.0.1:0");
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut any_byte_checked = [0usize; 2];
        let mut value_byte_errors = [0usize; 2];
        for (ci, compress) in [false, true].into_iter().enumerate() {
            let good = utf8_test_packet(&utf8_good_block(true), compress);
            let empty = utf8_test_packet(&utf8_test_block(&[], 0, true), compress);

            // 1. Any byte of the first block may change.
            let base = utf8_good_block(true);
            for _ in 0..2_000 {
                let mut block = base.clone();
                for _ in 0..(1 + next() % 3) {
                    let i = (next() % block.len() as u64) as usize;
                    block[i] = next() as u8;
                }
                let packet = utf8_test_packet(&block, compress);
                let stream = [packet.clone(), good.clone(), empty.clone()].concat();
                let mut cur = Cursor::new(stream.as_slice());
                let mut budget = utf8_test_budget();
                let ctx = format!("compress={compress} any-byte");
                let mut result =
                    read_client_data_packet(&mut cur, UTF8_TEST_REV, compress, true, &cfg, &mut budget);
                if let Err(e) = &result
                    && is_block_value_error(e)
                    && cur.position() as usize == packet.len()
                {
                    any_byte_checked[ci] += 1;
                    assert_good_then_empty(&mut cur, &mut budget, &cfg, compress, &ctx);
                    continue;
                }
                // A changed length can end the first block before or after the packet boundary.
                // Read on, as the INSERT loop does, until the terminal block or a fatal error.
                let mut reads = 1usize;
                loop {
                    match &result {
                        Ok(b) if b.num_columns == 0 && b.num_rows == 0 => break,
                        Err(e) if !is_block_value_error(e) => break,
                        _ => {}
                    }
                    let before = cur.position();
                    result =
                        read_client_data_packet(&mut cur, UTF8_TEST_REV, compress, true, &cfg, &mut budget);
                    reads += 1;
                    if result.is_ok() {
                        assert!(cur.position() > before, "{ctx}: a decoded packet must consume bytes");
                    }
                    assert!(reads <= stream.len() + 1, "{ctx}: reading on must end");
                }
            }

            // 2. Only value bytes change, to bytes of 0x80 and above, so the framing is intact:
            //    the first block decodes or is a value error, never a fatal error, and the stream
            //    continues at the next packet either way.
            for _ in 0..500 {
                let mut s0 = *b"hi";
                let mut s1 = *b"ok";
                let mut f = *b"ab\0\0";
                for _ in 0..(1 + next() % 2) {
                    let v = 0x80 | next() as u8;
                    match next() % 3 {
                        0 => s0[(next() % 2) as usize] = v,
                        1 => s1[(next() % 2) as usize] = v,
                        _ => f[(next() % 4) as usize] = v,
                    }
                }
                let block = utf8_test_block(
                    &[
                        ("s", "String", utf8_test_string_col(&[&s0[..], &s1[..]])),
                        ("f", "FixedString(2)", f.to_vec()),
                    ],
                    2,
                    true,
                );
                let packet = utf8_test_packet(&block, compress);
                let stream = [packet.clone(), good.clone(), empty.clone()].concat();
                let mut cur = Cursor::new(stream.as_slice());
                let mut budget = utf8_test_budget();
                let ctx = format!("compress={compress} value-bytes s={s0:?},{s1:?} f={f:?}");
                match read_client_data_packet(&mut cur, UTF8_TEST_REV, compress, true, &cfg, &mut budget) {
                    Ok(_) => {}
                    Err(e) if is_block_value_error(&e) => value_byte_errors[ci] += 1,
                    Err(e) => panic!("{ctx}: a non-UTF-8 value must not be a fatal error: {e}"),
                }
                assert_eq!(cur.position() as usize, packet.len(), "{ctx}");
                assert_good_then_empty(&mut cur, &mut budget, &cfg, compress, &ctx);
            }
        }
        assert!(any_byte_checked.iter().all(|&n| n > 0), "{any_byte_checked:?}");
        assert!(value_byte_errors.iter().all(|&n| n > 0), "{value_byte_errors:?}");
    }

    /// A non-UTF-8 `String` value inside `Array(String)` or `Nullable(String)` is a value error
    /// raised after the whole block, like a top-level `String` value, so the stream stays at the
    /// next packet.
    #[test]
    fn test_invalid_utf8_in_nested_string_is_a_value_error() {
        let cfg = ClickHouseTcpConfig::new("127.0.0.1:0");
        let mut array_col = 1u64.to_le_bytes().to_vec();
        array_col.extend_from_slice(&utf8_test_string_col(&[b"\xff"]));
        let mut nullable_col = vec![0u8];
        nullable_col.extend_from_slice(&utf8_test_string_col(&[b"\xff"]));
        for (ty, col) in [("Array(String)", array_col), ("Nullable(String)", nullable_col)] {
            for compress in [false, true] {
                let bad = utf8_test_packet(&utf8_test_block(&[("n", ty, col.clone())], 1, true), compress);
                let good = utf8_test_packet(&utf8_good_block(true), compress);
                let stream = [bad.clone(), good].concat();
                let mut cur = Cursor::new(stream.as_slice());
                let mut budget = utf8_test_budget();
                let err = read_client_data_packet(&mut cur, UTF8_TEST_REV, compress, true, &cfg, &mut budget)
                    .err()
                    .expect("a nested non-UTF-8 value must be rejected");
                assert!(is_block_value_error(&err), "{ty} compress={compress}: {err}");
                assert!(err.to_string().starts_with("invalid UTF-8: "), "{ty}: {err}");
                assert_eq!(cur.position() as usize, bad.len(), "{ty} compress={compress}");
                let block = read_client_data_packet(&mut cur, UTF8_TEST_REV, compress, true, &cfg, &mut budget)
                    .expect("valid block after a rejected nested value");
                assert_eq!((block.num_columns, block.num_rows), (2, 2), "{ty} compress={compress}");
            }
        }
    }

    #[test]
    fn test_column_roundtrip_complex_types() {
        let types = vec![
            (
                ChType::Nullable(Box::new(ChType::Int64)),
                vec![JsonValue::Int(42), JsonValue::Null, JsonValue::Int(-7)],
            ),
            (
                ChType::LowCardinality(Box::new(ChType::String)),
                vec![
                    JsonValue::String("gpt-4o".into()),
                    JsonValue::String("claude-3".into()),
                    JsonValue::String("gpt-4o".into()),
                ],
            ),
            (
                ChType::Array(Box::new(ChType::String)),
                vec![
                    JsonValue::Array(vec![JsonValue::String("a".into()), JsonValue::String("b".into())]),
                    JsonValue::Array(vec![]),
                    JsonValue::Array(vec![JsonValue::String("c".into())]),
                ],
            ),
            (
                ChType::Map(Box::new(ChType::String), Box::new(ChType::String)),
                vec![
                    JsonValue::Object(BTreeMap::from([(
                        "env".into(),
                        JsonValue::String("prod".into()),
                    )])),
                    JsonValue::Object(BTreeMap::new()),
                    JsonValue::Object(BTreeMap::from([(
                        "k".into(),
                        JsonValue::String("v".into()),
                    )])),
                ],
            ),
            (
                ChType::Uuid,
                vec![
                    JsonValue::String("12345678-1234-5678-9abc-def012345678".into()),
                    JsonValue::String("00000000-0000-0000-0000-000000000001".into()),
                    JsonValue::String("ffffffff-ffff-ffff-ffff-ffffffffffff".into()),
                ],
            ),
        ];

        for (ty, vals) in types {
            let mut buf = Vec::new();
            let refs: Vec<&JsonValue> = vals.iter().collect();
            write_column_state_prefix(&mut buf, &ty).unwrap();
            write_column_data(&mut buf, &ty, &refs).unwrap();

            let mut cur = Cursor::new(buf.as_slice());
            read_column_state_prefix(&mut cur, &ty).unwrap();
            let mut budget = DecodeBudget::new(1024 * 1024, MAX_ELEMENTS_PER_BLOCK);
            let decoded = read_column_data(&mut cur, &ty, vals.len(), &mut budget).unwrap();
            assert_eq!(decoded, vals, "roundtrip mismatch for {ty:?}");
        }
    }

    #[test]
    fn test_tra172_streaming_insert_accepts_any_format_name() {
        let spec = |sql: &str| {
            parse_streaming_insert(sql).map(|s| (s.raw_table, s.table, s.columns))
        };
        let plain = Some(("t".to_string(), "t".to_string(), Vec::<String>::new()));
        for sql in [
            "INSERT INTO t FORMAT JSONEachRow",
            "insert into t format CSV",
            "INSERT INTO t FORMAT TSV",
            "INSERT INTO t FORMAT TabSeparated",
            "INSERT INTO t FORMAT CSVWithNames;",
            "INSERT INTO t\nFORMAT JSONEachRow\n",
            "INSERT INTO t SETTINGS async_insert = 1 FORMAT CSV",
            "INSERT INTO t FORMAT CSV SETTINGS async_insert = 1, wait_for_async_insert = 0",
            // Positive controls: these two already streamed before TRA-172.
            "INSERT INTO t VALUES",
            "INSERT INTO t FORMAT Native",
            // These used to stream with a bogus table name ("t format", "t settings ...").
            "INSERT INTO t FORMAT Values",
            "INSERT INTO t SETTINGS async_insert = 1 VALUES",
        ] {
            assert_eq!(spec(sql), plain, "{sql}");
        }
        assert_eq!(
            spec("INSERT INTO t (id, `name`) FORMAT CSV"),
            Some((
                "t".to_string(),
                "t".to_string(),
                vec!["id".to_string(), "name".to_string()]
            ))
        );
        assert_eq!(
            spec("INSERT INTO analytics.Events FORMAT JSONEachRow"),
            Some((
                "analytics.Events".to_string(),
                "events".to_string(),
                Vec::<String>::new()
            ))
        );

        // Inline rows, INSERT ... SELECT and inline VALUES stay off the streaming path.
        for sql in [
            "INSERT INTO t VALUES (5, 'e')",
            "INSERT INTO t VALUES (1, 'a') FORMAT CSV",
            "INSERT INTO t SELECT * FROM u",
            "INSERT INTO t SELECT count() FORMAT CSV",
            "INSERT INTO t (id) SELECT max(id) FROM u FORMAT CSV",
            "INSERT INTO t FORMAT JSONEachRow {\"id\":1,\"name\":\"a\"}",
            "INSERT INTO t FORMAT CSV 1,a",
            "INSERT INTO t FORMAT",
            "INSERT INTO FORMAT CSV",
            "SELECT 1 FORMAT CSV",
        ] {
            assert!(parse_streaming_insert(sql).is_none(), "{sql}");
        }

        // Inline data after the format name is named in a clear rejection, never Code 62.
        assert_eq!(
            inline_insert_format("INSERT INTO t FORMAT JSONEachRow {\"id\":1}").as_deref(),
            Some("JSONEachRow")
        );
        assert_eq!(
            inline_insert_format("INSERT INTO t (id, name) FORMAT CSV 1,a").as_deref(),
            Some("CSV")
        );
        assert_eq!(
            inline_insert_format("INSERT INTO t FORMAT Values (1, 'a')").as_deref(),
            Some("Values")
        );
        for sql in [
            "INSERT INTO t FORMAT CSV",
            "INSERT INTO t FORMAT CSV SETTINGS async_insert = 1",
            "INSERT INTO t VALUES (1, 'a') FORMAT CSV",
            "INSERT INTO t SELECT 1 FORMAT CSV",
            "INSERT INTO t VALUES (1, 'a')",
            "SELECT 1 FORMAT CSV",
        ] {
            assert!(inline_insert_format(sql).is_none(), "{sql}");
        }
    }

    #[test]
    fn test_round3_panic_guards_and_extended_types() {
        // 1. Nesting depth cap (> 16 rejected cleanly)
        let deep = format!("{}String{}", "Array(".repeat(20), ")".repeat(20));
        assert!(ChType::parse(&deep).is_err());

        // 2. FixedString(0) rejected cleanly (no chunks_exact(0) panic!)
        assert!(ChType::parse("FixedString(0)").is_err());
        assert!(ChType::parse("FixedString(65537)").is_err());
        assert_eq!(ChType::parse("FixedString(16)").unwrap(), ChType::FixedString(16));

        // 3. Non-ASCII ISO-8601-like string & non-ASCII INSERT string MUST NEVER panic!
        assert!(parse_iso8601_to_ns("éé-éé-ééTéé:éé:ééééé").is_none());
        assert!(parse_iso8601_to_ns("😀😀😀😀-01-01T00:00:00Z").is_none());
        assert!(parse_streaming_insert("INSERT éééé VALUES").is_none());
        assert!(parse_streaming_insert("INSERT INTO éééé VALUES").is_some());

        // 4. Lossless UInt64 (> i64::MAX), Decimal, Enum8, IPv4, IPv6, Int128, Tuple roundtrip
        let extended: Vec<(ChType, Vec<JsonValue>)> = vec![
            (
                ChType::UInt64,
                vec![
                    JsonValue::Int(42),
                    JsonValue::String(u64::MAX.to_string()),
                ],
            ),
            (
                ChType::parse("Decimal64(2)").unwrap(),
                vec![JsonValue::Float(12.34), JsonValue::Float(-56.78)],
            ),
            (
                ChType::parse("Enum8('ok' = 1, 'err' = 2)").unwrap(),
                vec![JsonValue::String("ok".into()), JsonValue::String("err".into())],
            ),
            (
                ChType::IPv4,
                vec![JsonValue::String("10.0.0.1".into()), JsonValue::String("192.168.1.42".into())],
            ),
            (
                ChType::Int128,
                vec![JsonValue::String("-170141183460469231731687303715884105727".into())],
            ),
            (
                ChType::parse("Tuple(Int64, String)").unwrap(),
                vec![JsonValue::Array(vec![
                    JsonValue::Int(7),
                    JsonValue::String("tuple_ok".into()),
                ])],
            ),
        ];
        for (ty, vals) in extended {
            let mut buf = Vec::new();
            let refs: Vec<&JsonValue> = vals.iter().collect();
            write_column_state_prefix(&mut buf, &ty).unwrap();
            write_column_data(&mut buf, &ty, &refs).unwrap();
            let mut cur = Cursor::new(buf.as_slice());
            read_column_state_prefix(&mut cur, &ty).unwrap();
            let mut budget = DecodeBudget::new(1024 * 1024, MAX_ELEMENTS_PER_BLOCK);
            let decoded = read_column_data(&mut cur, &ty, vals.len(), &mut budget).unwrap();
            assert_eq!(decoded, vals, "extended roundtrip mismatch for {ty:?}");
        }
    }

    #[test]
    fn test_substitute_params_sql_injection_safe() {
        let mut params = BTreeMap::new();
        params.insert("agent".into(), "'O''Brien' OR 1=1".into());
        params.insert("min_tok".into(), "'100'".into());
        let sql = "SELECT name FROM spans WHERE agent_name = {agent:String} AND input_tokens >= {min_tok:Int64} AND note != '{agent:String}'";
        let out = substitute_clickhouse_params(sql, &params).unwrap();
        assert_eq!(
            out,
            "SELECT name FROM spans WHERE agent_name = '''O''''Brien'' OR 1=1' AND input_tokens >= 100 AND note != '{agent:String}'"
        );
    }

    #[test]
    fn test_lww_scope_is_detected_in_query_settings_and_settings_clauses() {
        let none = BTreeMap::new();
        for sql in [
            "INSERT INTO spans SETTINGS lww_scope = 'user_id=A' VALUES",
            "INSERT INTO spans SETTINGS async_insert = 1, LWW_SCOPE = 'user_id=A' FORMAT CSV",
            "INSERT INTO spans FORMAT JSONEachRow SETTINGS lww_scope='user_id=A'",
            "INSERT INTO spans SETTINGS lww_scope = 'user_id=A' VALUES ('t', 's')",
            "INSERT INTO spans SETTINGS `lww_scope` = 'user_id=A' VALUES",
        ] {
            assert!(query_sets_lww_scope(&none, sql), "{sql}");
        }
        for sql in [
            "INSERT INTO spans VALUES",
            "INSERT INTO spans SETTINGS async_insert = 1 FORMAT JSONEachRow",
            "INSERT INTO spans VALUES ('lww_scope = 1')",
            "SELECT lww_scope FROM t WHERE lww_scope = 'x'",
            "SELECT 'SETTINGS lww_scope = 1'",
        ] {
            assert!(!query_sets_lww_scope(&none, sql), "{sql}");
        }
        let packet = BTreeMap::from([("lww_scope".to_string(), "user_id=A".to_string())]);
        assert!(query_sets_lww_scope(&packet, "INSERT INTO spans VALUES"));
        let other = BTreeMap::from([("max_threads".to_string(), "1".to_string())]);
        assert!(!query_sets_lww_scope(&other, "INSERT INTO spans VALUES"));
    }

    /// In-memory connection: reads the client's bytes, collects the server's.
    struct Duplex {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Read for Duplex {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }

    impl Write for Duplex {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl ClickHouseTransport for Duplex {}

    /// Authenticates every caller as a superuser and counts the queries and inserts that reach it,
    /// answering each with an error.
    #[derive(Default)]
    struct CountingHandler {
        reached: AtomicUsize,
    }

    impl ClickHouseTcpHandler for CountingHandler {
        fn authenticate(
            &self,
            _supplied_key: Option<&str>,
        ) -> std::result::Result<AuthenticatedPrincipal, HttpAuthFailure> {
            Ok(AuthenticatedPrincipal {
                actor: "admin".into(),
                resolved_role: None,
                is_admin: true,
                is_superuser: true,
                can_write: true,
                tenant_scopes: Vec::new(),
                unscoped_single_tenant: true,
                auth_method: "test",
                forwarding_credential: None,
            })
        }

        fn execute_query(
            &self,
            _sql: &str,
            _principal: &AuthenticatedPrincipal,
        ) -> crate::error::Result<QueryResult> {
            self.reached.fetch_add(1, Ordering::SeqCst);
            Err(DbError::QueryExec("this test handler runs no queries".into()))
        }

        fn describe_insert_target(
            &self,
            _table: &str,
            _requested_cols: &[String],
            _principal: &AuthenticatedPrincipal,
        ) -> crate::error::Result<Vec<(String, ChType)>> {
            self.reached.fetch_add(1, Ordering::SeqCst);
            Err(DbError::NotFound("this test handler has no tables".into()))
        }

        fn execute_insert(
            &self,
            _table: &str,
            _rows: Vec<JsonValue>,
            _principal: &AuthenticatedPrincipal,
        ) -> crate::error::Result<usize> {
            self.reached.fetch_add(1, Ordering::SeqCst);
            Err(DbError::NotFound("this test handler has no tables".into()))
        }
    }

    /// The bytes after the `Client::Query` packet type at revision `REV_SETTINGS_AS_STRINGS`
    /// (no client info, string settings, no interserver secret, no parameters), followed by the
    /// empty external tables block.
    fn query_packet_bytes(settings: &[(&str, &str)], sql: &str) -> Vec<u8> {
        let mut buf = Vec::new();
        write_ch_string(&mut buf, "q-lww-scope").unwrap();
        buf.push(0); // query kind: no client info
        for (name, value) in settings {
            write_ch_string(&mut buf, name).unwrap();
            write_varint(&mut buf, 0).unwrap(); // setting flags
            write_ch_string(&mut buf, value).unwrap();
        }
        write_ch_string(&mut buf, "").unwrap(); // end of settings
        write_varint(&mut buf, 2).unwrap(); // stage: complete
        write_varint(&mut buf, 0).unwrap(); // no compression
        write_ch_string(&mut buf, sql).unwrap();
        write_varint(&mut buf, CLIENT_DATA).unwrap();
        write_ch_string(&mut buf, "").unwrap(); // external table name
        write_varint(&mut buf, 0).unwrap(); // end of block info
        write_varint(&mut buf, 0).unwrap(); // columns
        write_varint(&mut buf, 0).unwrap(); // rows
        buf
    }

    /// Native TCP refuses a query that sets `lww_scope`, in the Query packet's settings or in a
    /// `SETTINGS` clause, before the handler sees it. The single-node and coordinator handlers
    /// both dispatch through `handle_query_packet`, so the refusal covers both. The same insert
    /// without the setting reaches the handler.
    #[test]
    fn test_native_tcp_refuses_lww_scope_before_the_handler() {
        let cfg = ClickHouseTcpConfig::new("127.0.0.1:0");
        let run = |settings: &[(&str, &str)], sql: &str| -> (usize, Vec<u8>) {
            let handler = CountingHandler::default();
            let mut session = SessionState {
                session_id: "lww-scope-test".into(),
                rev: REV_SETTINGS_AS_STRINGS,
                database: "default".into(),
                quota_key: String::new(),
                supplied_key: None,
                principal: handler.authenticate(None).unwrap(),
                readonly: crate::server::ch_http_format::ClickHouseReadOnlyMode::Off,
            };
            let mut conn = Duplex {
                input: Cursor::new(query_packet_bytes(settings, sql)),
                output: Vec::new(),
            };
            assert!(
                handle_query_packet(&mut conn, &handler, &mut session, &cfg).unwrap(),
                "{sql}: the connection stays open"
            );
            (handler.reached.load(Ordering::SeqCst), conn.output)
        };
        let exception = |output: &[u8]| -> (i32, String) {
            let mut cur = Cursor::new(output);
            assert_eq!(read_varint(&mut cur).unwrap(), SERVER_EXCEPTION);
            let mut code = [0u8; 4];
            cur.read_exact(&mut code).unwrap();
            let _name = read_ch_string(&mut cur, 4096).unwrap();
            (i32::from_le_bytes(code), read_ch_string(&mut cur, 4096).unwrap())
        };

        let none: &[(&str, &str)] = &[];
        let packet: &[(&str, &str)] = &[("lww_scope", "user_id=A")];
        for (settings, sql) in [
            (none, "INSERT INTO spans SETTINGS lww_scope = 'user_id=A' VALUES"),
            (none, "INSERT INTO spans FORMAT JSONEachRow SETTINGS lww_scope = 'user_id=A'"),
            (none, "INSERT INTO spans SETTINGS lww_scope = 'user_id=A' VALUES ('t', 's')"),
            (packet, "INSERT INTO spans VALUES"),
        ] {
            let (reached, output) = run(settings, sql);
            assert_eq!(reached, 0, "{sql} must not reach the handler");
            let (code, message) = exception(&output);
            assert_eq!(code, CH_ERR_BAD_ARGUMENTS, "{sql}: {message}");
            assert!(message.contains("lww_scope"), "{sql}: {message}");
        }

        let (reached, output) = run(none, "INSERT INTO spans VALUES");
        assert_eq!(reached, 1, "an insert without lww_scope reaches the handler");
        let (_, message) = exception(&output);
        assert!(!message.contains("lww_scope"), "{message}");
    }

    #[test]
    fn zoned_datetime_native_wire_and_json_text_parity() {
        use crate::storage::custom_tables::CustomColType;

        // UTC zone is preserved on the Native wire (zero offset), while non-UTC zones are
        // stripped to unzoned DateTime / DateTime64(P) so clients encode/decode UTC ticks
        // matching SQL INSERT, HTTP, and PGwire (including inside nested wrappers).
        assert_eq!(
            custom_col_type_to_ch_type(&CustomColType::DateTime(Some("UTC".into()))).to_wire_name(),
            "DateTime('UTC')"
        );
        assert_eq!(
            custom_col_type_to_ch_type(&CustomColType::DateTime(Some("America/New_York".into())))
                .to_wire_name(),
            "DateTime"
        );
        assert_eq!(
            custom_col_type_to_ch_type(&CustomColType::DateTime64Tz(3, "UTC".into()))
                .to_wire_name(),
            "DateTime64(3, 'UTC')"
        );
        assert_eq!(
            custom_col_type_to_ch_type(&CustomColType::DateTime64Tz(
                3,
                "America/New_York".into()
            ))
            .to_wire_name(),
            "DateTime64(3)"
        );
        assert_eq!(
            custom_col_type_to_ch_type(&CustomColType::Nullable(Box::new(
                CustomColType::DateTime64Tz(3, "America/New_York".into())
            )))
            .to_wire_name(),
            "Nullable(DateTime64(3))"
        );
        assert_eq!(
            custom_col_type_to_ch_type(&CustomColType::LowCardinality(Box::new(
                CustomColType::DateTime(Some("Europe/London".into()))
            )))
            .to_wire_name(),
            "LowCardinality(DateTime)"
        );
        assert_eq!(
            custom_col_type_to_ch_type(&CustomColType::Array(Box::new(
                CustomColType::DateTime64Tz(3, "America/New_York".into())
            )))
            .to_wire_name(),
            "Array(DateTime64(3))"
        );
        assert_eq!(
            custom_col_type_to_ch_type(&CustomColType::Tuple(vec![CustomColType::DateTime(
                Some("America/New_York".into())
            )]))
            .to_wire_name(),
            "Tuple(DateTime)"
        );
        assert_eq!(
            custom_col_type_to_ch_type(&CustomColType::Map(
                Box::new(CustomColType::String),
                Box::new(CustomColType::DateTime64Tz(6, "Europe/Paris".into()))
            ))
            .to_wire_name(),
            "Map(String, DateTime64(6))"
        );
        assert_eq!(
            ChType::parse("DateTime64(3, 'America/New_York')")
                .unwrap()
                .to_wire_name(),
            "DateTime64(3)"
        );
        assert_eq!(
            ChType::parse("DateTime('America/New_York')")
                .unwrap()
                .to_wire_name(),
            "DateTime"
        );

        // Read-time HTTP JSON formatter matches SQL wall-clock literals across positive,
        // near-epoch, and pre-epoch timestamps for P < 9, leaving DateTime64(9) as integer ns.
        let cases = [
            (1_797_597_296_789_000_000i64, 3u32, "2026-12-18 12:34:56.789"),
            (1_797_597_296_000_000_000i64, 0u32, "2026-12-18 12:34:56"),
            (1_123_456_000i64, 6u32, "1970-01-01 00:00:01.123456"),
            (-500_000_000i64, 3u32, "1969-12-31 23:59:59.500"),
            (1_500_000_000i64, 9u32, "1970-01-01 00:00:01.500000000"),
        ];
        for (ns, scale, expected) in cases {
            let formatted = format_ch_datetime_ns(ns, scale);
            assert_eq!(formatted, expected, "ns={ns} scale={scale}");
            assert_eq!(parse_iso8601_to_ns(&formatted), Some(ns), "roundtrip {expected}");
        }
        assert_eq!(
            ch_datetime_json_text_cell(
                &JsonValue::Int(1_797_597_296_789_000_000),
                "DateTime64(3, 'America/New_York')"
            )
            .as_deref(),
            Some("2026-12-18 12:34:56.789")
        );
        assert_eq!(
            ch_datetime_json_text_cell(
                &JsonValue::Int(1_797_597_296_000_000_000),
                "Nullable(DateTime('UTC'))"
            )
            .as_deref(),
            Some("2026-12-18 12:34:56")
        );
        assert_eq!(
            ch_datetime_json_text_cell(
                &JsonValue::Int(1_797_597_296_789_123_456),
                "DateTime64(9)"
            ),
            None
        );
        assert_eq!(
            ch_datetime_json_text_cell(
                &JsonValue::String("2026-12-18 12:34:56.789".into()),
                "DateTime64(3)"
            ),
            None
        );
        assert_eq!(ch_datetime_json_text_cell(&JsonValue::Null, "DateTime"), None);

        // HTTP FORMAT Native block: DateTime/DateTime64 wire columns decode directly to UTC epoch
        // nanoseconds, while integer-typed wire columns stay stored as supplied without rescaling
        // or saturation.
        let mut blk = Vec::new();
        write_varint(&mut blk, 6).unwrap(); // ncols
        write_varint(&mut blk, 1).unwrap(); // nrows
        write_ch_string(&mut blk, "s_u32").unwrap();
        write_ch_string(&mut blk, "UInt32").unwrap();
        blk.extend_from_slice(&1_797_597_296u32.to_le_bytes());
        write_ch_string(&mut blk, "ms_i64").unwrap();
        write_ch_string(&mut blk, "Int64").unwrap();
        blk.extend_from_slice(&1_797_597_296_789i64.to_le_bytes());
        write_ch_string(&mut blk, "ns_i64").unwrap();
        write_ch_string(&mut blk, "Int64").unwrap();
        blk.extend_from_slice(&1_797_597_296_789_000_000i64.to_le_bytes());
        write_ch_string(&mut blk, "min_i64").unwrap();
        write_ch_string(&mut blk, "Int64").unwrap();
        blk.extend_from_slice(&i64::MIN.to_le_bytes());
        write_ch_string(&mut blk, "dt_wire").unwrap();
        write_ch_string(&mut blk, "DateTime('UTC')").unwrap();
        blk.extend_from_slice(&1_797_597_296u32.to_le_bytes());
        write_ch_string(&mut blk, "dt64_wire").unwrap();
        write_ch_string(&mut blk, "DateTime64(3, 'America/New_York')").unwrap();
        blk.extend_from_slice(&1_797_597_296_789i64.to_le_bytes());

        let (_, decoded) = decode_http_native_blocks(&blk).unwrap();
        assert_eq!(decoded[0].get("s_u32"), Some(&JsonValue::Int(1_797_597_296)));
        assert_eq!(
            decoded[0].get("ms_i64"),
            Some(&JsonValue::Int(1_797_597_296_789))
        );
        assert_eq!(
            decoded[0].get("ns_i64"),
            Some(&JsonValue::Int(1_797_597_296_789_000_000))
        );
        assert_eq!(decoded[0].get("min_i64"), Some(&JsonValue::Int(i64::MIN)));
        assert_eq!(
            decoded[0].get("dt_wire"),
            Some(&JsonValue::Int(1_797_597_296_000_000_000))
        );
        assert_eq!(
            decoded[0].get("dt64_wire"),
            Some(&JsonValue::Int(1_797_597_296_789_000_000))
        );
    }

    #[test]
    fn ch_type_nothing_wire_format_is_ascii_zero_byte_per_row() {
        let mut buf = Vec::new();
        let nulls = [JsonValue::Null, JsonValue::Null, JsonValue::Null];
        let refs: Vec<&JsonValue> = nulls.iter().collect();
        write_column_data(&mut buf, &ChType::Nothing, &refs).unwrap();
        assert_eq!(buf, b"000", "ClickHouse Nothing writes one '0' byte per row");

        let mut budget = DecodeBudget::new(1024 * 1024, 1024);
        let decoded = read_column_data(&mut Cursor::new(&buf), &ChType::Nothing, 3, &mut budget)
            .unwrap();
        assert_eq!(decoded, nulls);

        // Nullable(Nothing): null map (1 per row) followed by '0' byte per row.
        let nullable_nothing = ChType::Nullable(Box::new(ChType::Nothing));
        assert_eq!(nullable_nothing.to_wire_name(), "Nullable(Nothing)");
        assert_eq!(ChType::parse("Nullable(Nothing)").unwrap(), nullable_nothing);
        let mut nbuf = Vec::new();
        write_column_data(&mut nbuf, &nullable_nothing, &refs[..2]).unwrap();
        assert_eq!(nbuf, [1u8, 1u8, b'0', b'0']);
        let decoded_n = read_column_data(
            &mut Cursor::new(&nbuf),
            &nullable_nothing,
            2,
            &mut budget,
        )
        .unwrap();
        assert_eq!(decoded_n, [JsonValue::Null, JsonValue::Null]);

        // Array(Nothing) with an empty array writes only the 8-byte offset 0.
        let arr_nothing = ChType::Array(Box::new(ChType::Nothing));
        assert_eq!(ChType::parse("Array(Nothing)").unwrap(), arr_nothing);
        let empty = JsonValue::Array(Vec::new());
        let mut abuf = Vec::new();
        write_column_data(&mut abuf, &arr_nothing, &[&empty]).unwrap();
        assert_eq!(abuf, 0u64.to_le_bytes());
    }

    #[test]
    fn ch_type_named_tuples_nested_commas_and_depth_bounds() {
        let named = ChType::parse("Tuple(a Int64, b String)").unwrap();
        assert_eq!(named.to_wire_name(), "Tuple(Int64, String)");

        let nested =
            ChType::parse("Tuple(a Map(String, Int64), b Tuple(x UInt8, y Decimal(10, 2)))")
                .unwrap();
        assert_eq!(
            nested.to_wire_name(),
            "Tuple(Map(String, Int64), Tuple(UInt8, Decimal(10, 2)))"
        );

        let quoted =
            ChType::parse(r#"Tuple(`my, field` Int64, "other field" Enum8('a,b' = 1, 'c' = 2))"#)
                .unwrap();
        assert_eq!(
            quoted.to_wire_name(),
            "Tuple(Int64, Enum8('a,b' = 1, 'c' = 2))"
        );

        // Unbalanced wrapper must be rejected instead of stripping inner parens.
        assert!(strip_wrapper("Tuple(Int64), Tuple(String)", "Tuple").is_none());
        assert!(ChType::parse("Tuple(Int64), Tuple(String)").is_err());

        // Hint parser must not reset nesting depth when crossing Tuple wrappers.
        let mut deep = "Int64".to_string();
        for i in 0..=MAX_TYPE_NESTING_DEPTH {
            if i % 2 == 0 {
                deep = format!("Tuple({deep})");
            } else {
                deep = format!("Array({deep})");
            }
        }
        assert!(parse_ch_schema_hint_type(&deep).is_none());
        assert!(ChType::parse(&deep).is_err());
    }

    #[test]
    fn native_decoder_rejects_decimal_precision_above_38_and_invalid_scale() {
        for invalid in [
            "Decimal(76, 0)",
            "Decimal(39, 0)",
            "Decimal(0, 0)",
            "Decimal(10, 12)",
            "Decimal256(0)",
            "Decimal32(10)",
            "Decimal32(bad)",
            "Decimal64(20)",
            "Decimal128(39)",
            "Nullable(Decimal(76, 0))",
        ] {
            assert!(
                ChType::parse(invalid).is_err(),
                "ChType::parse must reject `{invalid}`"
            );
        }

        // Positive controls: valid Decimal types still parse with exact (precision, scale).
        assert_eq!(
            ChType::parse("Decimal(38, 0)").unwrap(),
            ChType::Decimal(38, 0)
        );
        assert_eq!(
            ChType::parse("Decimal(18, 4)").unwrap(),
            ChType::Decimal(18, 4)
        );
        assert_eq!(
            ChType::parse("Decimal32(2)").unwrap(),
            ChType::Decimal(9, 2)
        );
        assert_eq!(
            ChType::parse("Decimal64(4)").unwrap(),
            ChType::Decimal(18, 4)
        );
        assert_eq!(
            ChType::parse("Decimal128(6)").unwrap(),
            ChType::Decimal(38, 6)
        );

        // Raw HTTP FORMAT Native block with Decimal(76, 0) (32-byte values 7 and 5) must fail.
        let mut blk = Vec::new();
        write_varint(&mut blk, 1).unwrap();
        write_varint(&mut blk, 2).unwrap();
        write_ch_string(&mut blk, "d").unwrap();
        write_ch_string(&mut blk, "Decimal(76, 0)").unwrap();
        let mut v1 = [0u8; 32];
        v1[0] = 7;
        let mut v2 = [0u8; 32];
        v2[0] = 5;
        blk.extend_from_slice(&v1);
        blk.extend_from_slice(&v2);
        assert!(
            decode_http_native_blocks(&blk).is_err(),
            "HTTP FORMAT Native block declaring Decimal(76, 0) must be rejected"
        );

        // Positive control: valid Decimal(38, 0) (16-byte values 7 and 5) decodes cleanly.
        let mut ok_blk = Vec::new();
        write_varint(&mut ok_blk, 1).unwrap();
        write_varint(&mut ok_blk, 2).unwrap();
        write_ch_string(&mut ok_blk, "d").unwrap();
        write_ch_string(&mut ok_blk, "Decimal(38, 0)").unwrap();
        ok_blk.extend_from_slice(&7i128.to_le_bytes());
        ok_blk.extend_from_slice(&5i128.to_le_bytes());
        let (_, ok_rows) = decode_http_native_blocks(&ok_blk).unwrap();
        assert_eq!(ok_rows.len(), 2);
        assert_eq!(ok_rows[0].get("d"), Some(&JsonValue::Float(7.0)));
        assert_eq!(ok_rows[1].get("d"), Some(&JsonValue::Float(5.0)));
    }

    #[test]
    fn enum_undeclared_value_rejected_on_write_and_native_output() {
        let enum_zero = ChType::Enum8(vec![("ok".into(), 0), ("err".into(), 1)]);
        let enum_nonzero = ChType::Enum8(vec![("a".into(), 1), ("b".into(), 2)]);
        let enum16 = ChType::Enum16(vec![("low".into(), 10), ("high".into(), 20)]);

        // Positive controls: declared labels, declared codes, and Nullable(Enum8) NULL encode cleanly.
        let mut ok_buf = Vec::new();
        let v_ok = JsonValue::String("ok".into());
        let v_err = JsonValue::String("err".into());
        write_column_data(&mut ok_buf, &enum_zero, &[&v_ok, &v_err]).unwrap();
        assert_eq!(ok_buf, vec![0u8, 1u8]);

        let mut null_buf = Vec::new();
        let v_a = JsonValue::String("a".into());
        let v_null = JsonValue::Null;
        write_column_data(
            &mut null_buf,
            &ChType::Nullable(Box::new(enum_nonzero.clone())),
            &[&v_a, &v_null],
        )
        .unwrap();
        assert_eq!(null_buf, vec![0u8, 1u8, 1u8, 1u8]);

        // Undeclared labels and numeric codes must return Err instead of silently encoding 0.
        let v_bad = JsonValue::String("timeout".into());
        let v_bad_code = JsonValue::Int(99);
        for (ty, val) in [
            (&enum_zero, &v_bad),
            (&enum_nonzero, &v_bad),
            (&enum_nonzero, &v_bad_code),
            (&enum16, &v_bad),
            (&enum16, &v_bad_code),
        ] {
            let mut buf = Vec::new();
            let err = write_column_data(&mut buf, ty, &[val])
                .expect_err("undeclared Enum value must fail Native encoding instead of writing 0");
            assert!(
                err.to_string().contains("timeout") || err.to_string().contains("99"),
                "error must name the undeclared value: {err}"
            );
        }

        // HTTP FORMAT Native fallible encoder must propagate undeclared Enum value errors.
        let http_err = try_encode_http_native_block_rows_with_hints_and_rev(
            &["state".into()],
            &[vec![JsonValue::String("timeout".into())]],
            &["Enum8('ok' = 0, 'err' = 1)".into()],
            0,
        )
        .expect_err("HTTP FORMAT Native must return error for undeclared Enum8 value");
        assert!(http_err.to_string().contains("timeout"));

        // Write-time validation: inserting or updating an undeclared Enum label/code fails.
        let dir = std::env::temp_dir().join(format!(
            "tdb_enum_strict_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let db = TrajectDb::open(crate::engine::DbConfig::new(&dir)).unwrap();
        db.query(
            "CREATE TABLE jobs (id Int64, state Enum8('ok' = 0, 'err' = 1)) ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        // Positive control: declared label and declared numeric code succeed.
        db.query("INSERT INTO jobs VALUES (1, 'ok'), (2, 1)").unwrap();
        assert!(
            db.query("INSERT INTO jobs VALUES (3, 'timeout')").is_err(),
            "undeclared Enum8 label must be rejected on INSERT"
        );
        assert!(
            db.query("INSERT INTO jobs VALUES (4, 99)").is_err(),
            "undeclared Enum8 numeric code must be rejected on INSERT"
        );
        assert!(
            db.query("UPDATE jobs SET state = 'timeout' WHERE id = 1")
                .is_err(),
            "undeclared Enum8 label must be rejected on UPDATE"
        );
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
