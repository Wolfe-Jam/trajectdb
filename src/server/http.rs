//! Production HTTP/1.1 + HTTPS/mTLS Server supporting:
//! - Persistent **HTTP/1.1 Keep-Alive** (up to 1000 requests/connection, 30s idle timeout)
//! - Streaming **`Transfer-Encoding: chunked`** responses (Arrow IPC RecordBatches, Zstd Parquet v2, NDJSON)
//! - Separate header deadline (10s) vs throughput-based body deadline (min 128 KiB/s up to 300s) + `Expect: 100-continue`
//! - Request-smuggling defense (rejects conflicting `Content-Length` + `Transfer-Encoding` or differing duplicate `Content-Length`)
//! - Per-API-key / per-peer token-bucket rate limiter returning **`429 Too Many Requests` + `Retry-After`**
//! - TLS-aware **`503 Service Unavailable` + `Retry-After`** admission overflow pool (no raw TCP `ECONNRESET`!)
//! - Dedicated plaintext **`--health-bind`** probe listener (`/health`, `/healthz`, `/readyz`, `/metrics`)
//! - Graceful drain (`begin_drain()` flips `/readyz -> 503`, stops accepting, drains queue, and joins ALL worker threads!)
//! - Resilient `accept()` loop that backs off on transient OS errors (`EMFILE`/`ECONNABORTED`) instead of dying permanently!

use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use crate::crypto::tls::{MaybeTlsStream, TlsServerConfig};
use crate::engine::{ReaderCheckpoint, TrajectDb};
use crate::error::Result;
use crate::storage::compactor::RaftCheckpoint;

#[cfg(unix)]
pub(crate) mod poll_sys {
    use std::os::raw::{c_int, c_short};

    pub const POLLIN: c_short = 0x0001;
    pub const POLLOUT: c_short = 0x0004;
    pub const POLLERR: c_short = 0x0008;
    pub const POLLHUP: c_short = 0x0010;
    pub const POLLNVAL: c_short = 0x0020;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub type NfdsT = std::os::raw::c_ulong;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub type NfdsT = std::os::raw::c_uint;

    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct PollFd {
        pub fd: c_int,
        pub events: c_short,
        pub revents: c_short,
    }

    unsafe extern "C" {
        pub fn poll(fds: *mut PollFd, nfds: NfdsT, timeout: c_int) -> c_int;
        pub fn listen(sockfd: c_int, backlog: c_int) -> c_int;
    }

    #[inline]
    pub fn poll_fds(fds: &mut [PollFd], timeout_ms: i32) -> std::io::Result<usize> {
        // SAFETY: `fds.as_mut_ptr()` points to `fds.len()` valid `PollFd` entries for the duration
        // of the syscall, and `NfdsT` matches the platform's POSIX `nfds_t` ABI.
        let rc = unsafe { poll(fds.as_mut_ptr(), fds.len() as NfdsT, timeout_ms as c_int) };
        if rc < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    }
}

const MAX_KEEPALIVE_REQUESTS: usize = 1000;
const KEEPALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const HEADER_DEADLINE_SECS: u64 = 10;
const MAX_BODY_BYTES: usize = 96 * 1024 * 1024;
/// Maximum allowed decompressed HTTP request body size (strict streaming zip-bomb cap = 64 MiB).
pub const MAX_DECOMPRESSED_HTTP_BODY_BYTES: usize = 64 * 1024 * 1024;
/// Minimum uncompressed response body length eligible for HTTP response compression (`gzip`/`zstd`).
const MIN_COMPRESS_RESPONSE_BYTES: usize = 512;
const MIN_UPLOAD_BYTES_PER_SEC: usize = 128 * 1024;
const MAX_BODY_DEADLINE_SECS: u64 = 300;

/// Fixed Prometheus latency histogram bucket upper bounds (seconds).
const QUERY_DURATION_BUCKETS_SECS: [f64; 12] = [
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

/// Lock-free fixed-bucket Prometheus histogram tracking end-to-end query execution latency
/// across HTTP, ClickHouse Native TCP, and PGwire listeners (`trajectdb_query_duration_seconds`).
pub struct QueryLatencyHistogram {
    bucket_counts: [AtomicU64; 12],
    overflow_count: AtomicU64,
    sum_nanos: AtomicU64,
}

impl QueryLatencyHistogram {
    pub const fn new() -> Self {
        Self {
            bucket_counts: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            overflow_count: AtomicU64::new(0),
            sum_nanos: AtomicU64::new(0),
        }
    }

    /// Record a single observed query duration (lock-free, zero heap allocations).
    #[inline]
    pub fn observe(&self, duration: Duration) {
        let secs = duration.as_secs_f64();
        let nanos = duration.as_nanos().min(u64::MAX as u128) as u64;
        let mut recorded = false;
        for (i, &bound) in QUERY_DURATION_BUCKETS_SECS.iter().enumerate() {
            if secs <= bound {
                self.bucket_counts[i].fetch_add(1, Ordering::Relaxed);
                recorded = true;
                break;
            }
        }
        if !recorded {
            self.overflow_count.fetch_add(1, Ordering::Relaxed);
        }
        self.sum_nanos.fetch_add(nanos, Ordering::Relaxed);
    }

    /// Render standard Prometheus 0.0.4 histogram exposition text with strictly monotonic cumulative buckets.
    pub fn prometheus_metrics(&self) -> String {
        let mut out = String::with_capacity(1024);
        out.push_str(
            "# HELP trajectdb_query_duration_seconds End-to-end query execution latency in seconds\n\
             # TYPE trajectdb_query_duration_seconds histogram\n",
        );
        let mut cumulative = 0u64;
        for (i, &bound) in QUERY_DURATION_BUCKETS_SECS.iter().enumerate() {
            cumulative = cumulative.saturating_add(self.bucket_counts[i].load(Ordering::Relaxed));
            out.push_str(&format!(
                "trajectdb_query_duration_seconds_bucket{{le=\"{bound}\"}} {cumulative}\n"
            ));
        }
        let total = cumulative.saturating_add(self.overflow_count.load(Ordering::Relaxed));
        let sum_secs = self.sum_nanos.load(Ordering::Relaxed) as f64 / 1_000_000_000.0;
        out.push_str(&format!(
            "trajectdb_query_duration_seconds_bucket{{le=\"+Inf\"}} {total}\n\
             trajectdb_query_duration_seconds_sum {sum_secs:.6}\n\
             trajectdb_query_duration_seconds_count {total}\n"
        ));
        out
    }
}

impl Default for QueryLatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

/// Process-wide lock-free query latency histogram exported on `/metrics`.
pub fn global_query_latency_histogram() -> &'static QueryLatencyHistogram {
    static HIST: OnceLock<QueryLatencyHistogram> = OnceLock::new();
    HIST.get_or_init(QueryLatencyHistogram::new)
}

/// Record a query execution duration into the process-wide Prometheus latency histogram.
#[inline]
pub fn record_query_duration(duration: Duration) {
    global_query_latency_histogram().observe(duration);
}

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub(crate) fn is_otlp_protobuf(&self) -> bool {
        self.method == "POST"
            && self.path == "/v1/traces"
            && self.headers.get("content-type").is_some_and(|value| {
                let ct = value.to_ascii_lowercase();
                ct.contains("protobuf") || ct.contains("octet-stream")
            })
    }

    pub(crate) fn decode_content_encoding(&mut self) -> std::result::Result<(), (u16, String)> {
        if let Some(encoding) = self.headers.remove("content-encoding") {
            self.body = decompress_http_request_body_owned(
                std::mem::take(&mut self.body),
                &encoding,
                MAX_DECOMPRESSED_HTTP_BODY_BYTES,
            )?;
            if let Some(length) = self.headers.get_mut("content-length") {
                *length = self.body.len().to_string();
            }
        }
        Ok(())
    }
}

pub type ChunkStream = Box<dyn Iterator<Item = Result<Vec<u8>>> + Send>;

pub struct HttpResponse {
    pub status: u16,
    pub status_text: &'static str,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub extra_headers: Vec<(String, String)>,
    pub stream: Option<ChunkStream>,
}

impl std::fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("content_type", &self.content_type)
            .field("body_len", &self.body.len())
            .field("is_chunked_stream", &self.stream.is_some())
            .finish()
    }
}

impl HttpResponse {
    pub fn bytes(status: u16, content_type: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            status_text: reason_phrase(status),
            content_type,
            body,
            extra_headers: Vec::new(),
            stream: None,
        }
    }

    pub fn chunked(status: u16, content_type: &'static str, stream: ChunkStream) -> Self {
        Self {
            status,
            status_text: reason_phrase(status),
            content_type,
            body: Vec::new(),
            extra_headers: Vec::new(),
            stream: Some(stream),
        }
    }

    pub fn json(status: u16, body: String) -> Self {
        Self::bytes(status, "application/json; charset=utf-8", body.into_bytes())
    }

    pub fn html(body: &str) -> Self {
        Self::bytes(200, "text/html; charset=utf-8", body.as_bytes().to_vec())
    }

    pub fn empty(status: u16) -> Self {
        Self::bytes(status, "text/plain", Vec::new())
    }

    pub fn error_json(status: u16, msg: &str) -> Self {
        let mut m = std::collections::BTreeMap::new();
        m.insert(
            "error".into(),
            crate::codec::json::JsonValue::String(msg.to_string()),
        );
        Self::json(
            status,
            crate::codec::json::JsonValue::Object(m).to_canonical_string(),
        )
    }

    /// OTLP/HTTP uses ExportTraceServiceResponse on success and google.rpc.Status
    /// on failure. Retain transport headers such as Retry-After on early errors
    /// from authentication, rate limiting, decompression and dispatch.
    pub(crate) fn encode_otlp_error(&mut self, req: &HttpRequest) {
        if self.status < 400
            || self.content_type == "application/x-protobuf"
            || !req.is_otlp_protobuf()
        {
            return;
        }
        let text = String::from_utf8_lossy(&self.body);
        let error = crate::codec::json::parse(&text).ok();
        let message = error
            .as_ref()
            .and_then(|e| e.get("error"))
            .and_then(|v| v.as_str())
            .unwrap_or(&text);
        let code = match self.status {
            400 | 415 | 422 => 3, // INVALID_ARGUMENT
            401 => 16, // UNAUTHENTICATED
            403 => 7, // PERMISSION_DENIED
            404 => 5, // NOT_FOUND
            408 | 504 => 4, // DEADLINE_EXCEEDED
            409 => 10, // ABORTED
            413 | 429 => 8, // RESOURCE_EXHAUSTED
            499 => 1, // CANCELLED
            502 | 503 => 14, // UNAVAILABLE
            _ => 13, // INTERNAL
        };
        let mut status = crate::codec::protobuf::ProtoWriter::new();
        status.write_varint(1, code);
        status.write_string(2, message);
        self.content_type = "application/x-protobuf";
        self.body = status.into_bytes();
    }

    pub(crate) fn otlp_protobuf_success(rejected: usize, message: &str) -> Self {
        let body = if rejected == 0 {
            Vec::new()
        } else {
            crate::server::grpc::encode_otlp_partial_success_response(rejected as i64, message)
        };
        Self::bytes(200, "application/x-protobuf", body)
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_headers.push((name.into(), value.into()));
        self
    }

    /// Materialize a response body (joining chunks if streaming) — used for unit tests or proxies.
    pub fn into_body_bytes(mut self) -> Result<Vec<u8>> {
        if let Some(stream) = self.stream.take() {
            let mut out = Vec::new();
            for chunk in stream {
                out.extend_from_slice(&chunk?);
            }
            Ok(out)
        } else {
            Ok(self.body)
        }
    }
}

pub(crate) fn reason_phrase(code: u16) -> &'static str {
    match code {
        100 => "Continue",
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        499 => "Client Closed Request",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        507 => "Insufficient Storage",
        _ => "OK",
    }
}

/// Per-API-key / per-peer token-bucket rate limiter returning `429 Too Many Requests` + `Retry-After`.
struct RateLimiter {
    rps: f64,
    burst: f64,
    buckets: Mutex<HashMap<String, (f64, Instant)>>,
}

impl RateLimiter {
    fn new(rps: u64) -> Self {
        let r = rps.max(1) as f64;
        Self {
            rps: r,
            burst: (r * 2.0).max(4.0),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `Ok(())` if allowed, or `Err(retry_after_secs)` if rate-limited.
    /// Hard-capped at 16,384 buckets (evicts idle entries first, then oldest half if flooded).
    fn check(&self, key: &str) -> std::result::Result<(), u64> {
        let Ok(mut map) = self.buckets.lock() else {
            return Ok(());
        };
        let now = Instant::now();
        if map.len() >= 16_384 && !map.contains_key(key) {
            let cutoff = now - Duration::from_secs(60);
            map.retain(|_, (_, ts)| *ts >= cutoff);
            if map.len() >= 16_384 {
                // Hard memory cap even inside a 60s flood window: evict oldest 25%!
                let mut by_age: Vec<(String, Instant)> =
                    map.iter().map(|(k, (_, ts))| (k.clone(), *ts)).collect();
                by_age.sort_by_key(|(_, ts)| *ts);
                for (k, _) in by_age.into_iter().take(4_096) {
                    map.remove(&k);
                }
            }
        }
        let entry = map
            .entry(key.to_string())
            .or_insert((self.burst, now));
        let elapsed = now.duration_since(entry.1).as_secs_f64();
        entry.0 = (entry.0 + elapsed * self.rps).min(self.burst);
        entry.1 = now;
        if entry.0 >= 1.0 {
            entry.0 -= 1.0;
            Ok(())
        } else {
            let wait = ((1.0 - entry.0) / self.rps).ceil().max(1.0) as u64;
            Err(wait)
        }
    }
}

/// Per-listener HTTP Origin/CORS/Host security policy.
///
/// In unauthenticated loopback mode (`auth=false`), browser access is strictly limited to
/// the exact serving origin (`http(s)://<host>:<serving_port>`) and operator-configured
/// allowlist origins (`--cors-allow-origin` / `TRAJECTDB_CORS_ALLOW_ORIGINS`), NEVER
/// arbitrary loopback ports or cross-site web pages.
#[derive(Clone, Default)]
pub struct HttpSecurityPolicy {
    pub cors_allow_origins: Vec<String>,
    pub allowed_hosts: Vec<String>,
    pub serving_port: Option<u16>,
    pub use_tls: bool,
    /// True when the HTTP listener enforces mutual TLS (`--tls-client-ca`) client certificate verification.
    pub require_client_auth: bool,
    /// Optional shared cluster peer secret (`--raft-peer-token` / `TRAJECTDB_RAFT_PEER_TOKEN`)
    /// authenticating internal coordinator-to-shard requests (e.g. `/api/v1/internal/dremel/query`).
    pub internal_peer_token: Option<String>,
    /// Request bodies this listener decoded according to their `Content-Encoding`. Kept per
    /// listener (and read through [`ServerHandle::body_decompression_count`]) so a check that a
    /// refused request cost no decode is not affected by other servers in the same process.
    pub body_decompressions: Arc<AtomicU64>,
}

impl std::fmt::Debug for HttpSecurityPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpSecurityPolicy")
            .field("cors_allow_origins", &self.cors_allow_origins)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("serving_port", &self.serving_port)
            .field("use_tls", &self.use_tls)
            .field("require_client_auth", &self.require_client_auth)
            .field(
                "internal_peer_token",
                &self.internal_peer_token.as_ref().map(|_| "<redacted>"),
            )
            .field("body_decompressions", &self.body_decompressions)
            .finish()
    }
}

pub(crate) fn ct_eq_token(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn internal_dremel_peer_authenticated(
    req: &HttpRequest,
    policy: &HttpSecurityPolicy,
) -> bool {
    if let Some(ref expected) = policy.internal_peer_token {
        return req
            .headers
            .get("x-trajectdb-cluster-token")
            .or_else(|| req.headers.get("x-trajectdb-raft-peer-token"))
            .is_some_and(|supplied| ct_eq_token(supplied.trim(), expected.trim()));
    }
    // Without an explicit shared peer token, same-CA mTLS alone does NOT authorize internal
    // dremel queries; callers must satisfy `principal.is_admin`.
    false
}

/// Validate a single explicit `--cors-allow-origin` value (`http(s)://host[:port]`).
/// Rejects `*`, `null`, paths, query/fragment, userinfo, whitespace, and CR/LF.
pub fn validate_explicit_cors_origin(raw: &str) -> std::result::Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("CORS origin cannot be empty".into());
    }
    if trimmed == "*" {
        return Err("wildcard '*' is forbidden in --cors-allow-origin; specify explicit origin(s)".into());
    }
    if trimmed.eq_ignore_ascii_case("null") {
        return Err("'null' origin is forbidden in --cors-allow-origin".into());
    }
    if trimmed.contains(['\r', '\n']) || trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(format!("invalid CORS origin '{trimmed}': whitespace/control chars forbidden"));
    }
    if parse_origin_parts(trimmed).is_none() {
        return Err(format!(
            "invalid CORS origin '{trimmed}': expected exact 'http(s)://host[:port]' with no path, query, or userinfo"
        ));
    }
    Ok(trimmed.to_string())
}

/// Configuration for the HTTP/HTTPS server.
#[derive(Clone)]
pub struct HttpServerConfig {
    pub bind_addr: String,
    /// Optional dedicated plaintext health/readiness/metrics probe address (e.g. `0.0.0.0:8081`)
    /// isolated from the main mTLS query worker pool so K8s kubelet probes never fail or stall!
    pub health_bind_addr: Option<String>,
    /// Optional prebound health probe listener started before `TrajectDb::open` so `/healthz`
    /// answers 200 and `/readyz` answers 503 during slow S3/WAL startup.
    pub prebound_health: Option<EarlyHealthProbeHandle>,
    pub workers: usize,
    pub tls: Option<TlsServerConfig>,
    /// Optional shared cluster peer secret (`--raft-peer-token` / `TRAJECTDB_RAFT_PEER_TOKEN`)
    /// authenticating internal coordinator-to-shard routes such as `/api/v1/internal/dremel/query`.
    pub internal_peer_token: Option<String>,
    /// Optional per-API-key / per-peer rate limit in requests/sec (`429 Too Many Requests` + `Retry-After`).
    pub rate_limit_rps: Option<u64>,
    /// Optional multi-shard reader map (`shard_id -> TrajectDb`) for `X-TrajectDB-Target-Shard`
    /// dispatch on multi-shard stateless reader pods (fails closed with 400/404 when `len() > 1`
    /// and the target shard header is missing, invalid, or unmounted).
    pub shard_dbs: Option<Arc<HashMap<usize, Arc<TrajectDb>>>>,
    /// Explicit CORS allowed origins (`--cors-allow-origin`). Wildcard `*` is never permitted.
    pub cors_allow_origins: Vec<String>,
    /// Explicit operator allow-list of cross-origin browser origins (e.g. `https://console.example.com`).
    /// Wildcard (`*`) is ignored and never emitted. Empty by default (same-origin only).
    pub allowed_origins: Vec<String>,
    /// Additional allowed `Host` header hostnames (or `host:port`) accepted on loopback listeners
    /// (or enforced when non-empty on non-loopback listeners) for reverse-proxy deployments.
    pub allowed_hosts: Vec<String>,
    /// Ready HTTP requests buffered in the worker admission queue (`--http-max-queue`). Only
    /// connections with request bytes ready are queued. `None` derives it from host RAM, or a
    /// quarter of a lower cgroup memory limit (RAM / 128 KiB, clamped to `4096..=32768`);
    /// explicit values below `16` are raised to `16`.
    pub max_queue_depth: Option<usize>,
    /// Open connections held by the readiness reactor: accepted sockets waiting for their first
    /// request bytes plus idle keep-alive sockets (`--http-max-connections`). `None` derives it
    /// from host RAM (or a quarter of a lower cgroup memory limit) and the open-file limit;
    /// explicit values below `64` are raised to `64`.
    pub max_connections: Option<usize>,
    /// Accepted connections from one peer IP that may wait in the readiness reactor before
    /// sending their first request bytes (`--http-max-pending-per-ip`). A connection over the
    /// cap gets `503`. `0` (the default) sets no cap, which suits traffic that arrives through a
    /// load balancer, NAT or ingress from a few addresses. The cap applies on Unix only, where the
    /// readiness reactor runs; other targets log a warning at startup and apply no cap.
    pub max_pending_per_ip: usize,
}

impl HttpServerConfig {
    pub fn new(bind_addr: impl Into<String>) -> Self {
        Self {
            bind_addr: bind_addr.into(),
            health_bind_addr: None,
            prebound_health: None,
            workers: 32,
            tls: None,
            internal_peer_token: None,
            rate_limit_rps: None,
            shard_dbs: None,
            cors_allow_origins: Vec::new(),
            allowed_origins: Vec::new(),
            allowed_hosts: Vec::new(),
            max_queue_depth: None,
            max_connections: None,
            max_pending_per_ip: 0,
        }
    }

    /// Cap the connections from one peer IP that wait for their first request bytes (`0`: no
    /// cap).
    pub fn with_max_pending_per_ip(mut self, max_pending_per_ip: usize) -> Self {
        self.max_pending_per_ip = max_pending_per_ip;
        self
    }

    /// Override the number of ready requests buffered in the HTTP admission queue.
    pub fn with_max_queue_depth(mut self, depth: usize) -> Self {
        self.max_queue_depth = Some(depth);
        self
    }

    /// Override the number of open connections held by the HTTP readiness reactor.
    pub fn with_max_connections(mut self, max_connections: usize) -> Self {
        self.max_connections = Some(max_connections);
        self
    }

    /// Mount a multi-shard reader map (`shard_id -> TrajectDb`) for `X-TrajectDB-Target-Shard` dispatch.
    pub fn with_shard_dbs(mut self, shard_dbs: Arc<HashMap<usize, Arc<TrajectDb>>>) -> Self {
        self.shard_dbs = Some(shard_dbs);
        self
    }

    /// Configure explicit CORS allowlist origins (`http(s)://host[:port]`). Wildcard `*` is ignored.
    pub fn with_cors_allow_origins(mut self, origins: Vec<String>) -> Self {
        self.cors_allow_origins = origins;
        self
    }

    /// Configure explicit operator-allowed cross-origin browser origins (no wildcard `*`).
    pub fn with_allowed_origins(mut self, origins: Vec<String>) -> Self {
        self.allowed_origins = origins;
        self
    }

    /// Configure additional allowed `Host` header values.
    pub fn with_allowed_hosts(mut self, hosts: Vec<String>) -> Self {
        self.allowed_hosts = hosts;
        self
    }
}

/// Estimate total physical memory in bytes (Linux `/proc/meminfo`; 4 GiB elsewhere or on error).
fn detect_host_memory_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = std::fs::read_to_string("/proc/meminfo") {
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:")
                    && let Some(kb_str) = rest.split_whitespace().next()
                    && let Ok(kb) = kb_str.parse::<u64>()
                    && kb > 0
                {
                    return kb.saturating_mul(1024);
                }
            }
        }
    }
    4 * 1024 * 1024 * 1024
}

/// Parse a cgroup memory limit file: v2 `memory.max` (`max` means no limit) or v1
/// `memory.limit_in_bytes`. `None` for no limit, `0` or an unparsable value.
#[cfg(any(target_os = "linux", test))]
fn parse_cgroup_memory_limit(text: &str) -> Option<u64> {
    text.trim().parse::<u64>().ok().filter(|&bytes| bytes > 0)
}

/// Extract relative cgroup paths for unified cgroup v2 (`0::/path`) and cgroup v1 `memory`
/// controller (`N:...,memory,...:/path`) from `/proc/self/cgroup` content.
#[cfg(any(target_os = "linux", test))]
fn parse_proc_self_cgroup(text: &str) -> (Option<String>, Option<String>) {
    let mut v2_rel: Option<String> = None;
    let mut v1_mem_rel: Option<String> = None;
    for line in text.lines() {
        let mut parts = line.splitn(3, ':');
        let (Some(hierarchy), Some(controllers), Some(raw_path)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let rel = raw_path.trim().trim_start_matches('/').to_string();
        if hierarchy == "0" && controllers.is_empty() {
            v2_rel = Some(rel);
        } else if controllers.split(',').any(|c| c == "memory") {
            v1_mem_rel = Some(rel);
        }
    }
    (v2_rel, v1_mem_rel)
}

/// Join only normal path components of `rel` onto `root`, rejecting `..` or absolute escapes.
#[cfg(any(target_os = "linux", test))]
fn safe_join_cgroup_rel(root: &std::path::Path, rel: &str) -> Option<std::path::PathBuf> {
    let mut out = root.to_path_buf();
    for comp in std::path::Path::new(rel).components() {
        match comp {
            std::path::Component::Normal(part) => out.push(part),
            std::path::Component::CurDir => {}
            _ => return None,
        }
    }
    Some(out)
}

/// Walk a cgroup directory hierarchy from `root/<rel>` up to `root`, reading `file_name` at each
/// level and returning the tightest (minimum) positive byte limit found.
#[cfg(any(target_os = "linux", test))]
fn collect_cgroup_hierarchy_min_limit(
    root: &std::path::Path,
    rel_path: Option<&str>,
    file_name: &str,
) -> Option<u64> {
    let mut min_limit: Option<u64> = None;
    let mut check_dir = |dir: &std::path::Path| {
        if let Ok(text) = std::fs::read_to_string(dir.join(file_name))
            && let Some(bytes) = parse_cgroup_memory_limit(&text)
        {
            min_limit = Some(min_limit.map_or(bytes, |prev| prev.min(bytes)));
        }
    };
    check_dir(root);
    if let Some(rel) = rel_path.filter(|r| !r.is_empty())
        && let Some(mut cur) = safe_join_cgroup_rel(root, rel)
    {
        while cur.starts_with(root) && cur != root {
            check_dir(&cur);
            if !cur.pop() {
                break;
            }
        }
    }
    min_limit
}

/// Resolve the tightest effective container memory limit from cgroup v2 (`memory.max`) and
/// cgroup v1 (`memory.limit_in_bytes`) trees, walking nested cgroup hierarchies reported by
/// `/proc/self/cgroup` so hybrid hosts and non-cgroup-namespaced pods still honor their cap.
#[cfg(any(target_os = "linux", test))]
fn cgroup_memory_limit_from_roots(
    v2_root: &std::path::Path,
    v1_mem_root: &std::path::Path,
    proc_cgroup_text: Option<&str>,
) -> Option<u64> {
    let (v2_rel, v1_rel) = proc_cgroup_text
        .map(parse_proc_self_cgroup)
        .unwrap_or((None, None));
    let v2 = collect_cgroup_hierarchy_min_limit(v2_root, v2_rel.as_deref(), "memory.max");
    let v1 =
        collect_cgroup_hierarchy_min_limit(v1_mem_root, v1_rel.as_deref(), "memory.limit_in_bytes");
    match (v2, v1) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

/// The container memory limit from cgroup v2 `memory.max` and cgroup v1
/// `memory.limit_in_bytes`, walking `/proc/self/cgroup` ancestors (Linux only; `None` elsewhere
/// or when unlimited).
fn detect_cgroup_memory_limit() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let proc_cgroup = std::fs::read_to_string("/proc/self/cgroup").ok();
        cgroup_memory_limit_from_roots(
            std::path::Path::new("/sys/fs/cgroup"),
            std::path::Path::new("/sys/fs/cgroup/memory"),
            proc_cgroup.as_deref(),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Memory the HTTP admission defaults are sized from: host `MemTotal`, or a quarter of the
/// cgroup memory limit when one below `MemTotal` applies, so idle connections cannot take most
/// of a memory-limited container. A v1 "unlimited" value is above `MemTotal` and is ignored.
fn admission_memory_budget(mem_total: u64, cgroup_limit: Option<u64>) -> u64 {
    match cgroup_limit {
        Some(limit) if limit < mem_total => limit / 4,
        _ => mem_total,
    }
}

/// Read buffer each queued request holds, used to bound the default queue depth by memory.
const QUEUED_ITEM_BUFFER_BYTES: u64 = 16 * 1024;

/// `(max_queue_depth, max_connections)` for the HTTP admission path from host RAM, the soft
/// open-file limit and the operator overrides. The queue defaults to RAM / 128 KiB clamped to
/// `4096..=32768`, and never more than 3/4 of the open-file limit, the serving share of the
/// process descriptor budget (`FdBudget`) or RAM / 16 KiB: each queued request holds a
/// socket, with its budget permit, and a read buffer, so the queue depth is a descriptor and
/// memory bound (queue wait time is bounded separately, by the admission deadlines). Below a
/// limit of about 1,280 descriptors the serving share is the lower of the two descriptor bounds.
/// Connections default to RAM / 64 KiB clamped to `64..=65536`, capped at 3/4 of the open-file
/// limit, so the rest of the descriptors stay free for files, the WAL and the other listeners.
/// Overrides are raised to at least `16` / `64`.
fn http_admission_limits(
    mem_bytes: u64,
    nofile_limit: usize,
    max_queue_depth: Option<usize>,
    max_connections: Option<usize>,
) -> (usize, usize) {
    let fd_cap = nofile_limit.saturating_mul(3) / 4;
    let (fd_serving_share, _) = super::FdBudget::shares_for(nofile_limit);
    let mem_conns = (mem_bytes / (64 * 1024)).clamp(64, 65_536) as usize;
    let mem_queue_cap =
        usize::try_from(mem_bytes / QUEUED_ITEM_BUFFER_BYTES).unwrap_or(usize::MAX);
    let default_queue = ((mem_bytes / (128 * 1024)).clamp(4_096, 32_768) as usize)
        .min(mem_queue_cap)
        .min(fd_cap)
        .min(fd_serving_share)
        .max(16);
    (
        max_queue_depth.map_or(default_queue, |q| q.max(16)),
        max_connections.map_or(mem_conns.min(fd_cap), |c| c.max(64)),
    )
}

/// Resolve the HTTP admission limits for a new listener from the soft `RLIMIT_NOFILE` as it is
/// now. The library reads that limit and never raises it: it is process-wide state that belongs
/// to the program embedding the library. The `trajectdb` server commands raise it at startup
/// with [`raise_open_file_limit`]. "RAM" is `admission_memory_budget`: host memory, or a quarter
/// of a lower cgroup memory limit.
fn resolve_http_admission_limits(
    max_queue_depth: Option<usize>,
    max_connections: Option<usize>,
) -> (usize, usize) {
    let nofile_limit = fd_budget_soft_nofile_limit();
    http_admission_limits(
        admission_memory_budget(detect_host_memory_bytes(), detect_cgroup_memory_limit()),
        nofile_limit,
        max_queue_depth,
        max_connections,
    )
}

/// The soft open-file limit the process-wide connection descriptor budget is sized from. It is
/// read, never raised, so sizing the budget changes no process state.
pub(crate) fn fd_budget_soft_nofile_limit() -> usize {
    #[cfg(unix)]
    let limit = admission_sys::read_nofile_limit_for_fd_budget();
    #[cfg(not(unix))]
    let limit = 16_384usize;
    limit
}

/// The soft open-file limit (`RLIMIT_NOFILE`) of this process as it is now, read without
/// changing it. Listeners size their connection and queue limits from this value.
pub fn open_file_limit() -> usize {
    fd_budget_soft_nofile_limit()
}

/// Raise the soft open-file limit of this process to `min(hard limit, 65536)` and return the
/// resulting soft limit (`4096` where it cannot be read, `16384` on non-Unix targets).
///
/// Only a program should call this, once at startup and before it starts listeners: the limit
/// is process-wide, and code elsewhere in the process (for example `select(2)` callers, or child
/// processes that inherit it) may depend on its current value. The `trajectdb` server commands
/// call it; the library itself never does. A program that embeds the library and wants more
/// connections than its current limit allows calls it, or raises the limit itself (the process
/// descriptor budget then follows within about a second).
pub fn raise_open_file_limit() -> usize {
    #[cfg(unix)]
    let soft = admission_sys::ensure_nofile_limit(65_536);
    #[cfg(not(unix))]
    let soft = 16_384usize;
    // Listeners already running size new connections from the raised limit at once.
    super::refresh_fd_budget_soft_limit();
    soft
}

/// Raw `getrlimit`/`setrlimit` and `epoll` bindings used by the HTTP admission path. Each item is
/// compiled only for the targets whose ABI it matches; other targets fall back to defaults and to
/// the `poll(2)` readiness reactor.
#[cfg(unix)]
mod admission_sys {
    #[cfg(any(
        all(
            any(target_os = "linux", target_os = "android"),
            any(target_arch = "x86_64", target_arch = "aarch64")
        ),
        target_os = "macos",
        target_os = "freebsd"
    ))]
    mod nofile {
        use std::os::raw::c_int;

        #[cfg(any(target_os = "linux", target_os = "android"))]
        const RLIMIT_NOFILE: c_int = 7;
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        const RLIMIT_NOFILE: c_int = 8;

        /// `struct rlimit`: two 64-bit fields on every target this module is built for.
        #[repr(C)]
        struct RLimit {
            rlim_cur: u64,
            rlim_max: u64,
        }

        unsafe extern "C" {
            fn getrlimit(resource: c_int, rlim: *mut RLimit) -> c_int;
            fn setrlimit(resource: c_int, rlim: *const RLimit) -> c_int;
        }

        /// The current soft limit, read without changing it.
        pub fn read_soft_limit() -> Option<u64> {
            let mut lim = RLimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: `lim` is a valid, writable `struct rlimit` for this target.
            if unsafe { getrlimit(RLIMIT_NOFILE, &mut lim) } != 0 {
                return None;
            }
            Some(lim.rlim_cur)
        }

        /// Raise the soft limit towards `min(hard, target)`, halving the request when the kernel
        /// refuses it (macOS caps it below `RLIM_INFINITY`). Returns the resulting soft limit.
        pub fn raise_soft_limit(target: u64) -> Option<u64> {
            let mut lim = RLimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: `lim` is a valid, writable `struct rlimit` for this target.
            if unsafe { getrlimit(RLIMIT_NOFILE, &mut lim) } != 0 {
                return None;
            }
            let mut want = target.min(lim.rlim_max);
            while want > lim.rlim_cur {
                let next = RLimit {
                    rlim_cur: want,
                    rlim_max: lim.rlim_max,
                };
                // SAFETY: `next` is a valid `struct rlimit` with `rlim_cur <= rlim_max`.
                if unsafe { setrlimit(RLIMIT_NOFILE, &next) } == 0 {
                    return Some(want);
                }
                want /= 2;
            }
            Some(lim.rlim_cur)
        }
    }

    /// The soft `RLIMIT_NOFILE` as it is now, without raising it, or `4096` when it cannot be
    /// read on this target.
    pub fn read_nofile_limit_for_fd_budget() -> usize {
        #[cfg(any(
            all(
                any(target_os = "linux", target_os = "android"),
                any(target_arch = "x86_64", target_arch = "aarch64")
            ),
            target_os = "macos",
            target_os = "freebsd"
        ))]
        {
            if let Some(cur) = nofile::read_soft_limit() {
                return usize::try_from(cur).unwrap_or(usize::MAX);
            }
        }
        4096
    }

    /// Best-effort raise of the soft `RLIMIT_NOFILE` to `min(hard, target)` so many concurrent
    /// HTTP agents do not exhaust a default 1024-descriptor limit. Returns the resulting soft
    /// limit as the kernel reports it (sizing must not assume descriptors the process does not
    /// have), or `4096` when it cannot be read on this target.
    pub fn ensure_nofile_limit(target: u64) -> usize {
        #[cfg(any(
            all(
                any(target_os = "linux", target_os = "android"),
                any(target_arch = "x86_64", target_arch = "aarch64")
            ),
            target_os = "macos",
            target_os = "freebsd"
        ))]
        {
            if let Some(cur) = nofile::raise_soft_limit(target) {
                return usize::try_from(cur).unwrap_or(usize::MAX);
            }
        }
        let _ = target;
        4096
    }

    /// `epoll(7)` for the Linux readiness reactor. The kernel packs `struct epoll_event` on
    /// x86_64 only.
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub mod epoll {
        use std::os::raw::c_int;

        pub const EPOLL_CLOEXEC: c_int = 0x80000;
        pub const EPOLL_CTL_ADD: c_int = 1;
        pub const EPOLL_CTL_DEL: c_int = 2;
        pub const EPOLLIN: u32 = 0x001;
        pub const EPOLLERR: u32 = 0x008;
        pub const EPOLLHUP: u32 = 0x010;
        pub const EPOLLRDHUP: u32 = 0x2000;
        pub const EPOLLONESHOT: u32 = 1 << 30;

        #[cfg_attr(target_arch = "x86_64", repr(C, packed))]
        #[cfg_attr(not(target_arch = "x86_64"), repr(C))]
        #[derive(Clone, Copy)]
        pub struct EpollEvent {
            pub events: u32,
            pub data: u64,
        }

        unsafe extern "C" {
            pub fn epoll_create1(flags: c_int) -> c_int;
            pub fn epoll_ctl(epfd: c_int, op: c_int, fd: c_int, event: *mut EpollEvent) -> c_int;
            pub fn epoll_wait(
                epfd: c_int,
                events: *mut EpollEvent,
                maxevents: c_int,
                timeout: c_int,
            ) -> c_int;
        }
    }
}

pub(crate) struct KeepAliveConn {
    pub(crate) reader: BufReader<MaybeTlsStream>,
    pub(crate) peer_ip: String,
    pub(crate) requests_served: usize,
    pub(crate) idle_since: Instant,
    /// The last request on this connection carried `X-TrajectDB-Overload-Aware: 1`, so its next
    /// request may get an admission `503` after a queue deadline (see
    /// `WorkQueue::drain_expired_ready`). Clients that never send the header, including
    /// coordinators from releases that eject a replica on any `503`, keep queueing.
    pub(crate) overload_aware: bool,
    /// This connection's share of the process descriptor budget (`crate::server::FdBudget`).
    /// Declared after `reader`, so the socket closes before the share is given back.
    pub(crate) fd_permit: Option<crate::server::ConnPermit>,
}

/// Request header a client sends to accept an admission `503` for a keep-alive request that
/// waited too long in the queue (lower-case, as stored in `HttpRequest::headers`).
pub(crate) const OVERLOAD_AWARE_HEADER: &str = "x-trajectdb-overload-aware";

/// Response header on every admission `503`: the node refused the request before running it
/// because it is busy, not because it is failing, so a router should not mark it unhealthy.
pub(crate) const OVERLOADED_HEADER: &str = "X-TrajectDB-Overloaded";

/// Retry hint in the JSON body of every admission `503`, in milliseconds. It matches the
/// `Retry-After: 1` header, so a coordinator that forwards only a shard's reply body can still
/// give its own client a `Retry-After` header.
pub(crate) const ADMISSION_RETRY_AFTER_MS: i64 = 1_000;

/// JSON body of every admission `503`: the `error` message, `"reason": "overloaded"` and
/// `retry_after_ms` (see [`ADMISSION_RETRY_AFTER_MS`]).
pub(crate) fn admission_503_body(message: &str) -> String {
    use crate::codec::json::JsonValue;
    let mut m = std::collections::BTreeMap::new();
    m.insert("error".to_string(), JsonValue::String(message.to_string()));
    m.insert("reason".to_string(), JsonValue::String("overloaded".to_string()));
    m.insert(
        "retry_after_ms".to_string(),
        JsonValue::Int(ADMISSION_RETRY_AFTER_MS),
    );
    JsonValue::Object(m).to_canonical_string()
}

/// An admission `503` response: [`admission_503_body`], `Retry-After: 1` and
/// `X-TrajectDB-Overloaded: admission`.
pub(crate) fn admission_503_response(message: &str) -> HttpResponse {
    HttpResponse::json(503, admission_503_body(message))
        .with_header("Retry-After", "1")
        .with_header(OVERLOADED_HEADER, "admission")
}

impl KeepAliveConn {
    /// Record the per-request flags a later admission decision depends on.
    pub(crate) fn note_request(&mut self, req: &HttpRequest) {
        self.overload_aware = req
            .headers
            .get(OVERLOAD_AWARE_HEADER)
            .is_some_and(|v| v.trim() == "1");
    }
}

/// Answer a keep-alive request that waited too long in the admission queue with `503`,
/// `Retry-After: 1`, `X-TrajectDB-Overloaded: admission` and `Connection: close`.
pub(crate) fn write_ready_overload_503(conn: KeepAliveConn, message: &str) {
    let mut transport = conn.reader.into_inner();
    let _ = transport.set_write_timeout(Some(Duration::from_secs(3)));
    if let MaybeTlsStream::Plain(s) = &transport {
        discard_received_request_bytes(s);
    }
    let _ = write_http_response(&mut transport, admission_503_response(message), false, None);
}

/// A newly accepted socket and its share of the process descriptor budget, handed back by a
/// queue or reactor that cannot take it so the caller can answer it `503`.
pub(crate) type RefusedNewConn = (TcpStream, Option<crate::server::ConnPermit>);

pub(crate) enum WorkItem {
    /// A newly accepted socket. `fd_permit` is its descriptor budget share, declared after
    /// `stream` so the socket closes first.
    New {
        stream: TcpStream,
        peer_ip: String,
        fd_permit: Option<crate::server::ConnPermit>,
    },
    Ready(KeepAliveConn),
}

/// A keep-alive request from an overload-aware connection, which a queue deadline may expire.
fn is_overload_aware_ready(item: &WorkItem) -> bool {
    matches!(item, WorkItem::Ready(conn) if conn.overload_aware)
}

/// A connection the standalone listener answers with `503` + `Retry-After: 1`: a newly accepted
/// socket (descriptor budget, admission queue or reactor connection cap full, or admission wait
/// expired) with its descriptor budget share, or a keep-alive connection whose next request found
/// the admission queue full.
pub(crate) enum OverflowItem {
    New(TcpStream, Option<crate::server::ConnPermit>),
    #[cfg_attr(not(unix), allow(dead_code))]
    Ready(KeepAliveConn),
}

/// Read and discard request bytes that already arrived on a plaintext socket about to get a
/// `503`, so closing it sends FIN rather than a TCP reset that can destroy the response before
/// the client reads it. Never blocks and reads at most 64 KiB.
fn discard_received_request_bytes(stream: &TcpStream) {
    if stream.set_nonblocking(true).is_err() {
        return;
    }
    let mut reader = stream;
    let mut buf = [0u8; 4096];
    let mut total = 0usize;
    while total < 64 * 1024 {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    let _ = stream.set_nonblocking(false);
}

/// Answer one connection from the standalone listener's overflow pool with an admission `503`
/// (body from [`admission_503_body`], `Retry-After: 1`, `X-TrajectDB-Overloaded: admission`,
/// `Connection: close`) and close it. Its descriptor budget share is given back just after the
/// socket closes on every path: the reply written or not, and a TLS handshake that fails.
fn answer_overflow_503(item: OverflowItem, tls: Option<&TlsServerConfig>, message: &str) {
    HTTP_ADMISSION_REJECTED.fetch_add(1, Ordering::Relaxed);
    // `_fd_permit` is bound before `transport`, so it is dropped after the socket closes at the
    // end of this call.
    let (_fd_permit, mut transport) = match item {
        OverflowItem::New(s, fd_permit) => {
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(3)));
            let transport = match tls {
                Some(tcfg) => {
                    match tcfg.accept_with_deadline(s, Instant::now() + Duration::from_secs(3)) {
                        Ok(ts) => ts,
                        Err(_) => return,
                    }
                }
                None => {
                    discard_received_request_bytes(&s);
                    MaybeTlsStream::Plain(s)
                }
            };
            (fd_permit, transport)
        }
        OverflowItem::Ready(mut conn) => {
            let fd_permit = conn.fd_permit.take();
            let transport = conn.reader.into_inner();
            let _ = transport.set_write_timeout(Some(Duration::from_secs(3)));
            if let MaybeTlsStream::Plain(s) = &transport {
                discard_received_request_bytes(s);
            }
            (fd_permit, transport)
        }
    };
    let body = admission_503_body(message);
    let hdr = format!(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nRetry-After: 1\r\n{OVERLOADED_HEADER}: admission\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = transport.write_all(hdr.as_bytes());
    let _ = transport.write_all(body.as_bytes());
    let _ = transport.flush();
}

struct WorkQueueState {
    queue: VecDeque<(WorkItem, Instant)>,
    queued_new: usize,
    /// Queued keep-alive requests from overload-aware connections, the only items
    /// `drain_expired_ready` can take. While it is `0` that scan returns at once.
    queued_aware_ready: usize,
    closed: bool,
    /// When the queue was last seen empty: at creation, and whenever a pop leaves it empty or
    /// finds it empty. A queue that has not been empty for `READY_STANDING_QUEUE_INTERVAL` is a
    /// standing queue.
    last_empty: Instant,
}

/// Longest time a newly accepted connection may wait in the admission queue for a worker before
/// an overflow thread answers it with `503` + `Retry-After: 1` (standalone and coordinator
/// listeners).
pub(crate) const DEFAULT_ADMISSION_QUEUE_TIMEOUT: Duration = Duration::from_secs(2);

/// Queue wait after which an overload-aware keep-alive request gets an admission `503` while the
/// queue keeps emptying (a burst the workers are clearing).
const READY_BURST_QUEUE_TIMEOUT: Duration = DEFAULT_ADMISSION_QUEUE_TIMEOUT;

/// Queue wait after which an overload-aware keep-alive request gets an admission `503` while a
/// standing queue persists (the workers are not keeping up), following the sojourn-time rule of
/// CoDel (RFC 8289).
const READY_STANDING_QUEUE_TIMEOUT: Duration = Duration::from_millis(250);

/// How long the queue must stay non-empty before it counts as a standing queue.
const READY_STANDING_QUEUE_INTERVAL: Duration = Duration::from_secs(1);

/// Process-wide HTTP admission figures for `/metrics`, summed over every HTTP listener in the
/// process: connections waiting in admission queues, connections parked in readiness reactors,
/// connections handed to a 503 overflow pool, and connections closed with no response because
/// the 503 hand-off or a reactor was full.
static HTTP_ADMISSION_QUEUED: AtomicUsize = AtomicUsize::new(0);
static HTTP_ADMISSION_TRACKED: AtomicUsize = AtomicUsize::new(0);
static HTTP_ADMISSION_REJECTED: AtomicU64 = AtomicU64::new(0);
static HTTP_ADMISSION_DROPPED: AtomicU64 = AtomicU64::new(0);
static HTTP_ADMISSION_EVICTED: AtomicU64 = AtomicU64::new(0);
static HTTP_ADMISSION_PER_IP_REFUSED: AtomicU64 = AtomicU64::new(0);

fn note_http_admission_dropped() {
    HTTP_ADMISSION_DROPPED.fetch_add(1, Ordering::Relaxed);
}

/// Prometheus text for the process-wide HTTP admission figures.
fn http_admission_prometheus_metrics() -> String {
    format!(
        "# HELP trajectdb_http_admission_queue_depth HTTP connections waiting in admission queues for a worker\n\
         # TYPE trajectdb_http_admission_queue_depth gauge\n\
         trajectdb_http_admission_queue_depth {}\n\
         # HELP trajectdb_http_admission_tracked_connections HTTP connections parked in readiness reactors (new sockets before their first request bytes plus idle keep-alive sockets)\n\
         # TYPE trajectdb_http_admission_tracked_connections gauge\n\
         trajectdb_http_admission_tracked_connections {}\n\
         # HELP trajectdb_http_admission_rejected_total HTTP connections handed to the overflow pool for a 503 with Retry-After\n\
         # TYPE trajectdb_http_admission_rejected_total counter\n\
         trajectdb_http_admission_rejected_total {}\n\
         # HELP trajectdb_http_admission_dropped_total HTTP connections closed with no response because the 503 hand-off or the readiness reactor was full\n\
         # TYPE trajectdb_http_admission_dropped_total counter\n\
         trajectdb_http_admission_dropped_total {}\n\
         # HELP trajectdb_http_admission_evicted_total HTTP connections a full readiness reactor closed to make room for a keep-alive connection (sockets with no request bytes first, then keep-alive connections idle at least 1 s)\n\
         # TYPE trajectdb_http_admission_evicted_total counter\n\
         trajectdb_http_admission_evicted_total {}\n\
         # HELP trajectdb_http_admission_per_ip_refused_total New HTTP connections answered 503 because their peer IP had reached the pending-connection cap\n\
         # TYPE trajectdb_http_admission_per_ip_refused_total counter\n\
         trajectdb_http_admission_per_ip_refused_total {}\n",
        HTTP_ADMISSION_QUEUED.load(Ordering::Relaxed),
        HTTP_ADMISSION_TRACKED.load(Ordering::Relaxed),
        HTTP_ADMISSION_REJECTED.load(Ordering::Relaxed),
        HTTP_ADMISSION_DROPPED.load(Ordering::Relaxed),
        HTTP_ADMISSION_EVICTED.load(Ordering::Relaxed),
        HTTP_ADMISSION_PER_IP_REFUSED.load(Ordering::Relaxed),
    )
}

pub(crate) struct WorkQueue {
    inner: Mutex<WorkQueueState>,
    cv: Condvar,
    queued_total: AtomicUsize,
    max_queue: usize,
}

impl WorkQueue {
    pub(crate) fn new(max_queue: usize) -> Self {
        let max_queue = max_queue.max(16);
        Self {
            inner: Mutex::new(WorkQueueState {
                queue: VecDeque::with_capacity(max_queue.min(4096)),
                queued_new: 0,
                queued_aware_ready: 0,
                closed: false,
                last_empty: Instant::now(),
            }),
            cv: Condvar::new(),
            queued_total: AtomicUsize::new(0),
            max_queue,
        }
    }

    fn note_enqueued(&self) {
        self.queued_total.fetch_add(1, Ordering::Release);
        HTTP_ADMISSION_QUEUED.fetch_add(1, Ordering::Relaxed);
    }

    fn note_dequeued(&self, n: usize) {
        self.queued_total.fetch_sub(n, Ordering::AcqRel);
        HTTP_ADMISSION_QUEUED.fetch_sub(n, Ordering::Relaxed);
    }

    /// Admit a connection whose request bytes are ready (from the readiness reactor) while fewer
    /// than `max_queue` items, new and keep-alive alike, are waiting. Hands the item back when
    /// the queue is full or closed so the caller can answer `503`.
    #[cfg(unix)]
    fn try_push(&self, item: WorkItem) -> std::result::Result<(), WorkItem> {
        let Ok(mut st) = self.inner.lock() else {
            return Err(item);
        };
        if st.closed || st.queue.len() >= self.max_queue {
            return Err(item);
        }
        if matches!(item, WorkItem::New { .. }) {
            st.queued_new += 1;
        }
        if is_overload_aware_ready(&item) {
            st.queued_aware_ready += 1;
        }
        let now = Instant::now();
        if st.queue.is_empty() {
            st.last_empty = now;
        }
        st.queue.push_back((item, now));
        self.note_enqueued();
        self.cv.notify_one();
        Ok(())
    }

    /// Queue a newly accepted connection directly (coordinator listener, and the standalone
    /// listener on non-Unix targets) while fewer than `max_queue` new connections are waiting.
    /// The connection keeps `fd_permit` while it waits; a refused one is handed back with it.
    pub(crate) fn try_push_new(
        &self,
        stream: TcpStream,
        peer_ip: String,
        fd_permit: Option<crate::server::ConnPermit>,
    ) -> std::result::Result<(), RefusedNewConn> {
        let Ok(mut st) = self.inner.lock() else {
            return Err((stream, fd_permit));
        };
        if st.closed || st.queued_new >= self.max_queue {
            return Err((stream, fd_permit));
        }
        let now = Instant::now();
        if st.queue.is_empty() {
            st.last_empty = now;
        }
        st.queue.push_back((
            WorkItem::New {
                stream,
                peer_ip,
                fd_permit,
            },
            now,
        ));
        st.queued_new += 1;
        self.note_enqueued();
        self.cv.notify_one();
        Ok(())
    }

    pub(crate) fn push_ready(&self, conn: KeepAliveConn) {
        let Ok(mut st) = self.inner.lock() else {
            return;
        };
        if st.closed {
            return;
        }
        let now = Instant::now();
        if st.queue.is_empty() {
            st.last_empty = now;
        }
        if conn.overload_aware {
            st.queued_aware_ready += 1;
        }
        st.queue.push_back((WorkItem::Ready(conn), now));
        self.note_enqueued();
        self.cv.notify_one();
    }

    pub(crate) fn pop(&self) -> Option<WorkItem> {
        let mut st = self.inner.lock().ok()?;
        loop {
            if let Some((item, _enqueued_at)) = st.queue.pop_front() {
                if matches!(item, WorkItem::New { .. }) {
                    st.queued_new = st.queued_new.saturating_sub(1);
                }
                if is_overload_aware_ready(&item) {
                    st.queued_aware_ready = st.queued_aware_ready.saturating_sub(1);
                }
                if st.queue.is_empty() {
                    st.last_empty = Instant::now();
                }
                self.note_dequeued(1);
                return Some(item);
            }
            st.last_empty = Instant::now();
            if st.closed {
                return None;
            }
            st = self.cv.wait(st).ok()?;
        }
    }

    /// Extract keep-alive requests from overload-aware connections (see
    /// `KeepAliveConn::overload_aware`) whose queue wait passed the current sojourn bound, so
    /// overflow threads can answer them `503` + `Retry-After` while every worker is busy:
    /// `READY_BURST_QUEUE_TIMEOUT` while the queue has been empty within the last
    /// `READY_STANDING_QUEUE_INTERVAL`, and `READY_STANDING_QUEUE_TIMEOUT` while a standing queue
    /// persists. Requests from other connections keep waiting, as before.
    pub(crate) fn drain_expired_ready(&self) -> Vec<KeepAliveConn> {
        self.drain_expired_ready_at(Instant::now())
    }

    fn drain_expired_ready_at(&self, now: Instant) -> Vec<KeepAliveConn> {
        let Ok(mut st) = self.inner.lock() else {
            return Vec::new();
        };
        // Nothing to take: return without scanning a queue of requests from clients that never
        // sent the header, which may be long while the node is overloaded.
        if st.queued_aware_ready == 0 {
            return Vec::new();
        }
        let standing =
            now.saturating_duration_since(st.last_empty) >= READY_STANDING_QUEUE_INTERVAL;
        let max_wait = if standing {
            READY_STANDING_QUEUE_TIMEOUT
        } else {
            READY_BURST_QUEUE_TIMEOUT
        };
        // Items are queued in arrival order, so nothing can have expired while the oldest
        // item is still within the bound.
        match st.queue.front() {
            Some((_, enqueued_at)) if now.saturating_duration_since(*enqueued_at) >= max_wait => {}
            _ => return Vec::new(),
        }
        let mut expired = Vec::new();
        let len = st.queue.len();
        for _ in 0..len {
            let Some((item, enqueued_at)) = st.queue.pop_front() else {
                break;
            };
            match item {
                WorkItem::Ready(conn)
                    if conn.overload_aware
                        && now.saturating_duration_since(enqueued_at) >= max_wait =>
                {
                    st.queued_aware_ready = st.queued_aware_ready.saturating_sub(1);
                    self.note_dequeued(1);
                    expired.push(conn);
                }
                other => st.queue.push_back((other, enqueued_at)),
            }
        }
        if st.queue.is_empty() {
            st.last_empty = now;
        }
        expired
    }

    /// Extract newly accepted connections that have waited longer than `max_wait` in the
    /// admission queue so overflow responder threads can return a fast HTTP 503 + Retry-After
    /// even while all workers are busy. Each keeps its descriptor budget share until it closes.
    pub(crate) fn drain_expired_new(&self, max_wait: Duration) -> Vec<RefusedNewConn> {
        let Ok(mut st) = self.inner.lock() else {
            return Vec::new();
        };
        if st.queued_new == 0 {
            return Vec::new();
        }
        let now = Instant::now();
        let mut expired = Vec::new();
        let len = st.queue.len();
        for _ in 0..len {
            let Some((item, enqueued_at)) = st.queue.pop_front() else {
                break;
            };
            if now.saturating_duration_since(enqueued_at) >= max_wait {
                match item {
                    WorkItem::New {
                        stream, fd_permit, ..
                    } => {
                        st.queued_new = st.queued_new.saturating_sub(1);
                        self.note_dequeued(1);
                        expired.push((stream, fd_permit));
                    }
                    other => st.queue.push_back((other, enqueued_at)),
                }
            } else {
                st.queue.push_back((item, enqueued_at));
            }
        }
        expired
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.queued_total.load(Ordering::Acquire) == 0
    }

    /// Close the queue for shutdown. Newly accepted connections that are still waiting are
    /// closed at once, so shutdown never waits on their TLS handshakes or request reads.
    /// Keep-alive connections whose request is already readable stay queued for the workers.
    pub(crate) fn close(&self) {
        // Declared before the guard so the sockets close after the lock is released.
        let mut dropped_new: Vec<WorkItem> = Vec::new();
        if let Ok(mut st) = self.inner.lock() {
            st.closed = true;
            for (item, enqueued_at) in std::mem::take(&mut st.queue) {
                if matches!(item, WorkItem::New { .. }) {
                    dropped_new.push(item);
                } else {
                    st.queue.push_back((item, enqueued_at));
                }
            }
            st.queued_new = 0;
            self.note_dequeued(dropped_new.len());
            self.cv.notify_all();
        }
    }
}

impl Drop for WorkQueue {
    fn drop(&mut self) {
        HTTP_ADMISSION_QUEUED.fetch_sub(*self.queued_total.get_mut(), Ordering::Relaxed);
    }
}

/// A connection parked in the readiness reactor until request bytes arrive.
#[cfg(unix)]
enum MuxConn {
    /// Accepted socket that has not sent its first request bytes yet, with its descriptor budget
    /// share (declared after `stream`, so the socket closes first).
    New {
        stream: TcpStream,
        peer_ip: String,
        fd_permit: Option<crate::server::ConnPermit>,
    },
    /// Idle HTTP/1.1 keep-alive connection between requests.
    KeepAlive(KeepAliveConn),
}

#[cfg(unix)]
struct MuxEntry {
    conn: MuxConn,
    parked_at: Instant,
    /// Close the connection if no bytes arrive within this time of `parked_at`.
    deadline: Duration,
    /// The per-IP pending count this new socket holds; released when the entry leaves the
    /// reactor in any way (request bytes arrived, deadline, eviction or shutdown).
    _ip_slot: Option<PendingIpSlot>,
}

/// Count of reactor sockets from one peer IP that have sent no request bytes yet.
#[cfg(unix)]
type PendingPerIp = Arc<Mutex<HashMap<String, usize>>>;

/// One socket's share of the per-IP pending count; dropping it gives the share back.
#[cfg(unix)]
struct PendingIpSlot {
    table: PendingPerIp,
    ip: String,
}

#[cfg(unix)]
impl Drop for PendingIpSlot {
    fn drop(&mut self) {
        let mut map = self.table.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(count) = map.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.ip);
            }
        }
    }
}

/// A keep-alive connection must have been idle at least this long before the reactor closes it
/// to make room, so the race with the client's next request stays small.
#[cfg(unix)]
const KEEPALIVE_EVICT_MIN_IDLE: Duration = Duration::from_secs(1);

/// The parked connection to close when the reactor holds more than its cap, as
/// `(key, evicted_other)`: the oldest socket that has sent no request bytes, else the oldest
/// keep-alive connection idle for at least `KEEPALIVE_EVICT_MIN_IDLE` (`evicted_other` true),
/// else the most recently parked keep-alive connection, whose park went over the cap
/// (`evicted_other` false: the previous behaviour of closing it).
#[cfg(unix)]
fn pick_eviction_victim<'a, K: Copy>(
    entries: impl Iterator<Item = (K, &'a MuxEntry)>,
    now: Instant,
) -> Option<(K, bool)> {
    let mut oldest_new: Option<(K, Instant)> = None;
    let mut oldest_idle: Option<(K, Instant)> = None;
    let mut newest_keepalive: Option<(K, Instant)> = None;
    for (key, entry) in entries {
        let at = entry.parked_at;
        match entry.conn {
            MuxConn::New { .. } => {
                if oldest_new.is_none_or(|(_, t)| at < t) {
                    oldest_new = Some((key, at));
                }
            }
            MuxConn::KeepAlive(_) => {
                if now.saturating_duration_since(at) >= KEEPALIVE_EVICT_MIN_IDLE
                    && oldest_idle.is_none_or(|(_, t)| at < t)
                {
                    oldest_idle = Some((key, at));
                }
                if newest_keepalive.is_none_or(|(_, t)| at >= t) {
                    newest_keepalive = Some((key, at));
                }
            }
        }
    }
    oldest_new
        .or(oldest_idle)
        .map(|(k, _)| (k, true))
        .or(newest_keepalive.map(|(k, _)| (k, false)))
}

/// Count a connection the reactor closed to get back under its cap.
#[cfg(unix)]
fn note_reactor_eviction(evicted_other: bool) {
    if evicted_other {
        HTTP_ADMISSION_EVICTED.fetch_add(1, Ordering::Relaxed);
    } else {
        note_http_admission_dropped();
    }
}

/// Readiness reactor shared by the HTTP worker pools: accepted sockets waiting for their first
/// request bytes and idle keep-alive sockets wait here, taking no worker thread and no
/// admission-queue slot, until `run_keepalive_mux` sees them readable.
#[cfg(unix)]
pub(crate) struct KeepAliveMux {
    inbox: Mutex<VecDeque<MuxEntry>>,
    wake_tx: Mutex<std::os::unix::net::UnixStream>,
    wake_signalled: AtomicBool,
    /// Connections in `inbox` plus those the reactor thread is watching. It can exceed
    /// `max_conns` for a moment after a keep-alive park; the reactor then evicts.
    tracked_count: AtomicUsize,
    max_conns: usize,
    /// Cap on sockets from one peer IP that have sent no request bytes (`0`: no cap).
    max_pending_per_ip: AtomicUsize,
    pending_per_ip: PendingPerIp,
}

#[cfg(unix)]
impl KeepAliveMux {
    pub(crate) fn new(max_conns: usize) -> std::io::Result<(Arc<Self>, std::os::unix::net::UnixStream)> {
        let (wake_rx, wake_tx) = std::os::unix::net::UnixStream::pair()?;
        wake_rx.set_nonblocking(true)?;
        wake_tx.set_nonblocking(true)?;
        let mux = Arc::new(Self {
            inbox: Mutex::new(VecDeque::with_capacity(256)),
            wake_tx: Mutex::new(wake_tx),
            wake_signalled: AtomicBool::new(false),
            tracked_count: AtomicUsize::new(0),
            max_conns: max_conns.max(64),
            max_pending_per_ip: AtomicUsize::new(0),
            pending_per_ip: Arc::new(Mutex::new(HashMap::new())),
        });
        Ok((mux, wake_rx))
    }

    /// Set the cap on sockets from one peer IP that have sent no request bytes (`0`: no cap).
    pub(crate) fn set_max_pending_per_ip(&self, cap: usize) {
        self.max_pending_per_ip.store(cap, Ordering::Relaxed);
    }

    /// Take one per-IP pending share for `peer_ip`, or `Err(())` when the cap is set and full.
    fn take_ip_slot(&self, peer_ip: &str) -> std::result::Result<Option<PendingIpSlot>, ()> {
        let cap = self.max_pending_per_ip.load(Ordering::Relaxed);
        if cap == 0 {
            return Ok(None);
        }
        let mut map = self
            .pending_per_ip
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let count = map.entry(peer_ip.to_string()).or_insert(0);
        if *count >= cap {
            return Err(());
        }
        *count += 1;
        Ok(Some(PendingIpSlot {
            table: Arc::clone(&self.pending_per_ip),
            ip: peer_ip.to_string(),
        }))
    }

    pub(crate) fn wake(&self) {
        if !self.wake_signalled.swap(true, Ordering::SeqCst)
            && let Ok(mut tx) = self.wake_tx.lock()
        {
            let _ = tx.write(&[1u8]);
        }
    }

    /// Reserve one reactor slot; `false` when `max_conns` connections are already parked.
    fn try_reserve(&self) -> bool {
        if self.tracked_count.fetch_add(1, Ordering::AcqRel) >= self.max_conns {
            self.tracked_count.fetch_sub(1, Ordering::AcqRel);
            return false;
        }
        HTTP_ADMISSION_TRACKED.fetch_add(1, Ordering::Relaxed);
        true
    }

    fn release(&self, n: usize) {
        if n > 0 {
            self.tracked_count.fetch_sub(n, Ordering::AcqRel);
            HTTP_ADMISSION_TRACKED.fetch_sub(n, Ordering::Relaxed);
        }
    }

    /// Park a newly accepted socket until its first request bytes arrive (or the header deadline
    /// passes), so idle and slow clients take no worker and no admission-queue slot. Hands the
    /// socket back when `max_conns` connections are already parked, or when the per-IP pending
    /// cap is set and `peer_ip` already has that many sockets waiting for their first bytes.
    /// The socket keeps `fd_permit` while parked; a refused socket is handed back with it.
    pub(crate) fn register_new(
        &self,
        stream: TcpStream,
        peer_ip: String,
        fd_permit: Option<crate::server::ConnPermit>,
    ) -> std::result::Result<(), RefusedNewConn> {
        if !self.try_reserve() {
            return Err((stream, fd_permit));
        }
        let Ok(ip_slot) = self.take_ip_slot(&peer_ip) else {
            self.release(1);
            HTTP_ADMISSION_PER_IP_REFUSED.fetch_add(1, Ordering::Relaxed);
            return Err((stream, fd_permit));
        };
        let Ok(mut q) = self.inbox.lock() else {
            self.release(1);
            return Err((stream, fd_permit));
        };
        q.push_back(MuxEntry {
            conn: MuxConn::New {
                stream,
                peer_ip,
                fd_permit,
            },
            parked_at: Instant::now(),
            deadline: Duration::from_secs(HEADER_DEADLINE_SECS),
            _ip_slot: ip_slot,
        });
        drop(q);
        self.wake();
        Ok(())
    }

    /// Park an idle keep-alive connection until its next request arrives (or the idle timeout
    /// passes). When `max_conns` connections are already parked, it is parked anyway and the
    /// reactor closes one connection to get back under the cap (see `pick_eviction_victim`):
    /// a socket that has sent no request bytes or a long-idle keep-alive connection first.
    pub(crate) fn park(&self, mut conn: KeepAliveConn) {
        conn.idle_since = Instant::now();
        // Over the cap, take the slot anyway; the reactor evicts on its next pass.
        self.tracked_count.fetch_add(1, Ordering::AcqRel);
        HTTP_ADMISSION_TRACKED.fetch_add(1, Ordering::Relaxed);
        let Ok(mut q) = self.inbox.lock() else {
            self.release(1);
            return;
        };
        let parked_at = conn.idle_since;
        q.push_back(MuxEntry {
            conn: MuxConn::KeepAlive(conn),
            parked_at,
            deadline: KEEPALIVE_IDLE_TIMEOUT,
            _ip_slot: None,
        });
        drop(q);
        self.wake();
    }
}

#[cfg(unix)]
impl Drop for KeepAliveMux {
    fn drop(&mut self) {
        HTTP_ADMISSION_TRACKED.fetch_sub(*self.tracked_count.get_mut(), Ordering::Relaxed);
    }
}

#[derive(Clone, Debug)]
struct AllowedOriginEntry {
    scheme: String,
    host: String,
    port: u16,
    canonical: String,
}

#[derive(Clone, Debug)]
struct AllowedHostEntry {
    host: String,
    port: Option<u16>,
}

/// Server-side `Origin` (CSRF / cross-origin) and `Host` (DNS-rebinding) enforcement policy.
/// Applied to every request in every auth mode before `OPTIONS` and before route dispatch (`TRA-52`).
#[derive(Clone, Debug)]
pub(crate) struct HttpOriginPolicy {
    scheme: &'static str,
    port: u16,
    is_loopback_listener: bool,
    bound_host: String,
    allowed_origins: Vec<AllowedOriginEntry>,
    allowed_hosts: Vec<AllowedHostEntry>,
}

fn parse_host_header(raw: &str) -> Option<(String, Option<u16>)> {
    let s = raw.trim();
    if s.is_empty()
        || s.bytes().any(|b| {
            b <= 0x20
                || b == 0x7f
                || matches!(b, b',' | b'@' | b'/' | b'\\' | b'?' | b'#' | b'*')
        })
    {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (addr_str, after_bracket) = rest.split_once(']')?;
        let v6: std::net::Ipv6Addr = addr_str.parse().ok()?;
        let port = if after_bracket.is_empty() {
            None
        } else {
            let p_str = after_bracket.strip_prefix(':')?;
            if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let p = p_str.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            Some(p)
        };
        return Some((format!("[{v6}]"), port));
    }
    let (host_part, port) = match s.rsplit_once(':') {
        Some((h, p_str)) => {
            if h.contains(':') || p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let p = p_str.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            (h, Some(p))
        }
        None => (s, None),
    };
    if host_part.is_empty()
        || !host_part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return None;
    }
    Some((host_part.to_ascii_lowercase(), port))
}

fn parse_origin_header(raw: &str) -> Option<(String, String, u16, String)> {
    let s = raw.trim().trim_end_matches('/');
    if s.is_empty()
        || s.eq_ignore_ascii_case("null")
        || s == "*"
        || s.bytes().any(|b| {
            b <= 0x20 || b == 0x7f || matches!(b, b',' | b'@' | b'\\' | b'?' | b'#' | b'*')
        })
    {
        return None;
    }
    let (scheme_raw, authority) = s.split_once("://")?;
    let scheme = scheme_raw.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" => 80u16,
        "https" => 443u16,
        _ => return None,
    };
    if authority.contains('/') {
        return None;
    }
    let (host, opt_port) = parse_host_header(authority)?;
    let port = opt_port.unwrap_or(default_port);
    let canonical = if port == default_port && opt_port.is_none() {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    };
    Some((scheme, host, port, canonical))
}

impl HttpOriginPolicy {
    pub(crate) fn from_listener(
        local_sock: std::net::SocketAddr,
        is_tls: bool,
        allowed_origins_raw: &[String],
        allowed_hosts_raw: &[String],
    ) -> Self {
        let bound_host = match local_sock.ip() {
            std::net::IpAddr::V4(v4) => v4.to_string(),
            std::net::IpAddr::V6(v6) => format!("[{v6}]"),
        };
        let allowed_origins = allowed_origins_raw
            .iter()
            .filter_map(|raw| {
                let (scheme, host, port, canonical) = parse_origin_header(raw)?;
                Some(AllowedOriginEntry {
                    scheme,
                    host,
                    port,
                    canonical,
                })
            })
            .collect();
        let allowed_hosts = allowed_hosts_raw
            .iter()
            .filter_map(|raw| {
                let (host, port) = parse_host_header(raw)?;
                Some(AllowedHostEntry { host, port })
            })
            .collect();
        Self {
            scheme: if is_tls { "https" } else { "http" },
            port: local_sock.port(),
            is_loopback_listener: local_sock.ip().is_loopback(),
            bound_host,
            allowed_origins,
            allowed_hosts,
        }
    }

    fn is_host_explicitly_allowed(&self, host: &str, port: Option<u16>) -> bool {
        self.allowed_hosts
            .iter()
            .any(|ah| ah.host == host && (ah.port.is_none() || ah.port == port))
    }

    fn is_loopback_host_name(&self, host: &str) -> bool {
        host == "localhost" || host == "127.0.0.1" || host == "[::1]" || host == self.bound_host
    }

    /// Validate `Host` and `Origin` headers for every incoming HTTP request.
    /// Returns `Ok(Some(canonical_allowed_origin))` ONLY when `Origin` matched the explicit
    /// operator allow-list (so CORS headers echo only allow-listed origins, never `*`),
    /// `Ok(None)` when `Origin` is absent or matches the server's own origin, or `Err(HttpResponse)`
    /// (`400`/`403`) on any foreign `Origin`, foreign loopback `Host`, or malformed header.
    pub(crate) fn validate_request(
        &self,
        req: &HttpRequest,
    ) -> std::result::Result<Option<String>, HttpResponse> {
        let parsed_host = if let Some(raw_host) = req.headers.get("host") {
            let Some((host, opt_port)) = parse_host_header(raw_host) else {
                return Err(HttpResponse::error_json(400, "malformed Host header"));
            };
            if self.is_loopback_listener {
                if !self.is_loopback_host_name(&host)
                    && !self.is_host_explicitly_allowed(&host, opt_port)
                    && !is_explicitly_allowed_host(raw_host)
                {
                    return Err(HttpResponse::error_json(
                        403,
                        "forbidden Host header for loopback listener (DNS rebinding defense)",
                    ));
                }
            } else if !self.allowed_hosts.is_empty()
                && host != self.bound_host
                && !self.is_host_explicitly_allowed(&host, opt_port)
                && !is_explicitly_allowed_host(raw_host)
            {
                return Err(HttpResponse::error_json(403, "forbidden Host header"));
            }
            Some((host, opt_port))
        } else {
            None
        };

        let Some(raw_origin) = req.headers.get("origin") else {
            // Defense-in-depth (`TRA-52`): browsers omit `Origin` on no-cors `GET` requests
            // (such as `<img src=".../?query=...">`) and some cross-site/same-site navigations,
            // while sending `Sec-Fetch-Site`. Reject Origin-less cross-site/same-site mutating
            // requests and SQL GET query requests with HTTP 403!
            if let Some(sfs) = req.headers.get("sec-fetch-site") {
                let sfs_low = sfs.trim().to_ascii_lowercase();
                if sfs_low == "cross-site" || sfs_low == "same-site" {
                    let is_mutating_method =
                        !matches!(req.method.as_str(), "GET" | "HEAD" | "OPTIONS");
                    // The handler matches the decoded parameter name (`%71uery=` is `query=`).
                    let has_query_param =
                        || crate::server::routes::parse_query_param(&req.query, "query").is_some();
                    let is_sql_get = req.method == "GET"
                        && ((req.path == "/"
                            && (req.query.starts_with("query=")
                                || req.query.contains("&query=")
                                || has_query_param()))
                            || req.path.trim_end_matches('/') == "/api/v1/query");
                    if is_mutating_method || is_sql_get {
                        return Err(HttpResponse::error_json(
                            403,
                            "forbidden cross-site or same-site request without Origin (Sec-Fetch-Site CSRF defense)",
                        ));
                    }
                }
            }
            return Ok(None);
        };
        let Some((orig_scheme, orig_host, orig_port, canonical)) = parse_origin_header(raw_origin)
        else {
            return Err(HttpResponse::error_json(
                403,
                "forbidden or malformed Origin header",
            ));
        };

        // 1. Explicit operator allow-list (CLI/config or env) -> allow and echo this exact origin.
        if let Some(entry) = self.allowed_origins.iter().find(|ao| {
            ao.scheme == orig_scheme && ao.host == orig_host && ao.port == orig_port
        }) {
            return Ok(Some(entry.canonical.clone()));
        }
        if is_explicitly_allowed_cors_origin_with_policy(raw_origin, &HttpSecurityPolicy::default())
        {
            return Ok(Some(canonical));
        }

        // 2. Server's own origin (same-origin built-in UI / same-origin fetch) -> allow, no wildcard ACAO.
        let same_origin = if orig_scheme == self.scheme && orig_port == self.port {
            match parsed_host {
                Some((ref req_host, req_port_opt)) => {
                    orig_host == *req_host && req_port_opt.is_none_or(|p| p == orig_port)
                }
                None => {
                    if self.is_loopback_listener {
                        self.is_loopback_host_name(&orig_host)
                    } else {
                        orig_host == self.bound_host
                    }
                }
            }
        } else {
            false
        };
        if same_origin {
            return Ok(None);
        }

        Err(HttpResponse::error_json(
            403,
            "forbidden cross-origin request: Origin is not same-origin or allow-listed",
        ))
    }
}

pub struct ServerHandle {
    pub addr: String,
    pub health_addr: Option<String>,
    shutdown: Arc<AtomicBool>,
    draining: Arc<AtomicBool>,
    work_queue: Arc<WorkQueue>,
    #[cfg(unix)]
    keepalive_mux: Arc<KeepAliveMux>,
    accept_join: Option<thread::JoinHandle<()>>,
    keepalive_join: Option<thread::JoinHandle<()>>,
    health_join: Option<thread::JoinHandle<()>>,
    worker_joins: Vec<thread::JoinHandle<()>>,
    body_decompressions: Arc<AtomicU64>,
}

pub(crate) fn wake_blocking_listener(local_addr: &str) {
    let Ok(mut sock_addr) = local_addr.parse::<std::net::SocketAddr>() else {
        let _ = TcpStream::connect(local_addr);
        return;
    };
    if sock_addr.ip().is_unspecified() {
        match sock_addr {
            std::net::SocketAddr::V4(v4) => {
                sock_addr = std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
                    std::net::Ipv4Addr::LOCALHOST,
                    v4.port(),
                ));
            }
            std::net::SocketAddr::V6(v6) => {
                sock_addr = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
                    std::net::Ipv6Addr::LOCALHOST,
                    v6.port(),
                    0,
                    0,
                ));
            }
        }
    }
    let _ = TcpStream::connect_timeout(&sock_addr, Duration::from_millis(100));
}

impl ServerHandle {
    /// Number of request bodies this listener has decoded according to their `Content-Encoding`.
    /// Counted per listener, so it is not affected by other servers in the same process.
    pub fn body_decompression_count(&self) -> u64 {
        self.body_decompressions.load(Ordering::Relaxed)
    }

    /// Flip `/readyz` -> `503 Service Unavailable` so K8s/LB stops sending new traffic during graceful drain.
    pub fn begin_drain(&self) {
        self.draining.store(true, Ordering::SeqCst);
        #[cfg(unix)]
        self.keepalive_mux.wake();
    }

    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    /// Graceful shutdown: flips readiness to 503, stops accepting new connections, drops idle keep-alive
    /// sockets immediately, closes the work queue, and joins the accept thread, keep-alive multiplexer,
    /// health probe reactor, and EVERY worker thread cleanly!
    pub fn stop(mut self) {
        self.draining.store(true, Ordering::SeqCst);
        self.shutdown.store(true, Ordering::SeqCst);
        if self.accept_join.is_some() {
            wake_blocking_listener(&self.addr);
        }
        if self.health_join.is_some()
            && let Some(ref ha) = self.health_addr
        {
            wake_blocking_listener(ha);
        }
        #[cfg(unix)]
        self.keepalive_mux.wake();
        if let Some(j) = self.accept_join.take() {
            let _ = j.join();
        }
        if let Some(j) = self.keepalive_join.take() {
            let _ = j.join();
        }
        self.work_queue.close();
        if let Some(j) = self.health_join.take() {
            let _ = j.join();
        }
        for wj in self.worker_joins.drain(..) {
            let _ = wj.join();
        }
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.draining.store(true, Ordering::SeqCst);
        self.shutdown.store(true, Ordering::SeqCst);
        if self.accept_join.is_some() {
            wake_blocking_listener(&self.addr);
        }
        if self.health_join.is_some()
            && let Some(ref ha) = self.health_addr
        {
            wake_blocking_listener(ha);
        }
        #[cfg(unix)]
        self.keepalive_mux.wake();
        if let Some(j) = self.accept_join.take() {
            let _ = j.join();
        }
        if let Some(j) = self.keepalive_join.take() {
            let _ = j.join();
        }
        self.work_queue.close();
        if let Some(j) = self.health_join.take() {
            let _ = j.join();
        }
    }
}

/// Start TrajectDB HTTP + OTLP server in background threads and return a handle.
pub fn spawn_server(db: TrajectDb, bind_addr: &str, workers: usize) -> Result<ServerHandle> {
    spawn_server_tls(db, bind_addr, workers, None)
}

/// Start TrajectDB HTTP/HTTPS + OTLP server with optional native TLS 1.3 / mTLS (`rustls`).
pub fn spawn_server_tls(
    db: TrajectDb,
    bind_addr: &str,
    workers: usize,
    tls: Option<TlsServerConfig>,
) -> Result<ServerHandle> {
    let mut cfg = HttpServerConfig::new(bind_addr);
    cfg.workers = workers;
    cfg.tls = tls;
    spawn_server_with_config(db, cfg)
}

/// Start a multi-shard stateless reader HTTP server dispatching requests directly to the shard
/// named by `X-TrajectDB-Target-Shard: <id>` and emitting `X-TrajectDB-Served-Shard: <id>`.
/// Fails closed with HTTP `400`/`404` when multiple shards are mounted and the requested shard
/// ID is missing, malformed, or not mounted.
pub fn start_multi_shard_reader(
    shard_dbs: HashMap<usize, Arc<TrajectDb>>,
    bind_addr: &str,
    workers: usize,
) -> Result<ServerHandle> {
    let mut cfg = HttpServerConfig::new(bind_addr);
    cfg.workers = workers;
    start_multi_shard_reader_with_config(shard_dbs, cfg)
}

/// Start a multi-shard stateless reader HTTP/HTTPS server with full `HttpServerConfig`.
pub fn start_multi_shard_reader_with_config(
    shard_dbs: HashMap<usize, Arc<TrajectDb>>,
    mut cfg: HttpServerConfig,
) -> Result<ServerHandle> {
    let default_db = shard_dbs
        .iter()
        .min_by_key(|(sid, _)| **sid)
        .map(|(_, db)| (**db).clone())
        .ok_or_else(|| {
            crate::error::DbError::InvalidArgument(
                "start_multi_shard_reader requires at least one mounted shard".into(),
            )
        })?;
    cfg.shard_dbs = Some(Arc::new(shard_dbs));
    spawn_server_with_config(default_db, cfg)
}

/// Start TrajectDB HTTP/HTTPS server with full `HttpServerConfig` (Keep-Alive, streaming chunked,
/// rate limiting, multi-shard `X-TrajectDB-Target-Shard` dispatch, dedicated `--health-bind`
/// probe listener, and graceful worker drain!).
pub fn spawn_server_with_config(db: TrajectDb, cfg: HttpServerConfig) -> Result<ServerHandle> {
    let groups = cfg.shard_dbs.as_ref().map(|dbs| {
        Arc::new(dbs.iter().map(|(&id, db)| {
            (id, ReaderGroup { replicas: vec![Arc::clone(db)], require_checkpoint: false })
        }).collect())
    });
    spawn_with_groups(db, cfg, groups)
}

/// Logical reader shard IDs mapped to independently published replica prefixes.
pub type ReaderGroups = HashMap<usize, ReaderGroup>;

pub struct ReaderGroup {
    pub replicas: Vec<Arc<TrajectDb>>,
    /// Explicit logical mounts require publication even for a one-pod or partial group.
    pub require_checkpoint: bool,
}

/// Prebound health probe listener that answers `/healthz` -> 200 and `/readyz` -> 503
/// immediately while `TrajectDb::open` (WAL replay / S3 mount) is still running.
#[derive(Clone)]
pub struct EarlyHealthProbeHandle {
    pub health_addr: String,
    ready: Arc<AtomicBool>,
    draining: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    db_slot: Arc<std::sync::OnceLock<TrajectDb>>,
    join: Arc<Mutex<Option<thread::JoinHandle<()>>>>,
}

impl EarlyHealthProbeHandle {
    /// Bind `bind_addr` and start serving `/healthz` (200) and `/readyz` (503) immediately.
    pub fn spawn(bind_addr: &str) -> Result<Self> {
        let h_listener = TcpListener::bind(bind_addr).map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!("cannot bind --health-bind {bind_addr}: {e}"),
            )
        })?;
        crate::storage::kernel_io::tune_tcp_listener(&h_listener);
        let h_addr = h_listener.local_addr()?.to_string();
        let ready = Arc::new(AtomicBool::new(false));
        let draining = Arc::new(AtomicBool::new(false));
        let shutdown = Arc::new(AtomicBool::new(false));
        let db_slot = Arc::new(std::sync::OnceLock::new());

        let r_t = ready.clone();
        let d_t = draining.clone();
        let s_t = shutdown.clone();
        let db_t = db_slot.clone();
        let hj = thread::Builder::new()
            .name("trajectdb-health-probe".into())
            .spawn(move || {
                run_health_probe_listener(h_listener, db_t, s_t, d_t, r_t);
            })?;
        Ok(Self {
            health_addr: h_addr,
            ready,
            draining,
            shutdown,
            db_slot,
            join: Arc::new(Mutex::new(Some(hj))),
        })
    }

    /// Attach the opened `TrajectDb` and flip `/readyz` from 503 to 200.
    pub fn mark_ready(&self, db: TrajectDb) {
        let _ = self.db_slot.set(db);
        self.ready.store(true, Ordering::Release);
    }

    /// Stop the prebound health listener (used when startup fails before HTTP server start).
    pub fn stop(&self) {
        self.draining.store(true, Ordering::SeqCst);
        self.shutdown.store(true, Ordering::SeqCst);
        wake_blocking_listener(&self.health_addr);
        if let Ok(mut g) = self.join.lock()
            && let Some(j) = g.take()
        {
            let _ = j.join();
        }
    }

    fn take_join(&self) -> Option<thread::JoinHandle<()>> {
        self.join.lock().ok().and_then(|mut g| g.take())
    }
}

/// Start a cold reader with one or more physical mounts per logical shard.
pub fn spawn_reader_with_config(
    db: TrajectDb,
    cfg: HttpServerConfig,
    groups: Arc<ReaderGroups>,
) -> Result<ServerHandle> {
    spawn_with_groups(db, cfg, Some(groups))
}

fn spawn_with_groups(
    db: TrajectDb,
    cfg: HttpServerConfig,
    groups: Option<Arc<ReaderGroups>>,
) -> Result<ServerHandle> {
    let listener = TcpListener::bind(&cfg.bind_addr).map_err(|e| {
        let hint = if e.kind() == std::io::ErrorKind::AddrInUse {
            " (is an OpenTelemetry collector or another service already listening on this port? Override with --bind)"
        } else {
            ""
        };
        std::io::Error::new(
            e.kind(),
            format!("cannot bind --bind {}: {e}{hint}", cfg.bind_addr),
        )
    })?;
    crate::storage::kernel_io::tune_tcp_listener(&listener);
    let local_sock = listener.local_addr()?;
    let local_addr = local_sock.to_string();
    listener.set_nonblocking(false)?;
    // Raise the listen backlog above Rust std's default of 128 so bursts of thousands of agent
    // connections are not dropped at SYN time (the kernel still caps it at `somaxconn`).
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        // SAFETY: `listener` owns a bound, listening TCP socket; calling `listen` again only
        // updates its backlog.
        let _ = unsafe { poll_sys::listen(listener.as_raw_fd(), 8192) };
    }
    let mut merged_origins = cfg.cors_allow_origins.clone();
    merged_origins.extend(cfg.allowed_origins.iter().cloned());
    let origin_policy = Arc::new(HttpOriginPolicy::from_listener(
        local_sock,
        cfg.tls.is_some(),
        &merged_origins,
        &cfg.allowed_hosts,
    ));

    let security_policy = Arc::new(HttpSecurityPolicy {
        cors_allow_origins: merged_origins
            .iter()
            .filter_map(|o| validate_explicit_cors_origin(o).ok())
            .collect(),
        allowed_hosts: cfg.allowed_hosts.clone(),
        serving_port: Some(local_sock.port()),
        use_tls: cfg.tls.is_some(),
        require_client_auth: cfg.tls.as_ref().is_some_and(|t| t.require_client_auth),
        internal_peer_token: cfg.internal_peer_token.clone(),
        body_decompressions: Arc::new(AtomicU64::new(0)),
    });
    let body_decompressions = Arc::clone(&security_policy.body_decompressions);

    let (shutdown, draining, prebound_health) = if let Some(pre) = cfg.prebound_health {
        let sd = pre.shutdown.clone();
        let dr = pre.draining.clone();
        pre.mark_ready(db.clone());
        (sd, dr, Some(pre))
    } else {
        (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            None,
        )
    };
    let rate_limiter = cfg.rate_limit_rps.map(|r| Arc::new(RateLimiter::new(r)));
    let num_workers = cfg.workers.clamp(2, 256);

    // Optional dedicated plaintext probe listener (`/health`, `/healthz`, `/readyz`, `/metrics`)
    // completely decoupled from the main worker pool. On Unix, runs a non-blocking `poll(2)`
    // multiplexed reactor serving `/healthz` and `/readyz` inline (lock-free, O(1)) with short
    // first-byte/header deadlines, per-IP caps, and oldest 0-byte idle eviction so hundreds of
    // idle TCP connections cannot exhaust liveness/readiness probes; `/metrics` scrapes are
    // offloaded to a bounded worker pool only after full request headers arrive.
    let (health_addr, health_join) = if let Some(pre) = prebound_health {
        (Some(pre.health_addr.clone()), pre.take_join())
    } else if let Some(ref hbind) = cfg.health_bind_addr {
        let h_listener = TcpListener::bind(hbind).map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!("cannot bind --health-bind {hbind}: {e}"),
            )
        })?;
        crate::storage::kernel_io::tune_tcp_listener(&h_listener);
        let h_addr = h_listener.local_addr()?.to_string();
        let sd_h = shutdown.clone();
        let dr_h = draining.clone();
        let ready_h = Arc::new(AtomicBool::new(true));
        let db_slot = Arc::new(std::sync::OnceLock::new());
        let _ = db_slot.set(db.clone());
        let hj = thread::Builder::new()
            .name("trajectdb-health-probe".into())
            .spawn(move || {
                run_health_probe_listener(h_listener, db_slot, sd_h, dr_h, ready_h);
            })?;
        (Some(h_addr), Some(hj))
    } else {
        (None, None)
    };

    // Main worker pool + readiness reactor: newly accepted sockets waiting for their first
    // request bytes and idle HTTP/1.1 keep-alive sockets both park in one `epoll` (Linux) or
    // `poll(2)` reactor, taking no worker thread and no admission-queue slot. A connection enters
    // the bounded FIFO work queue only once its request bytes are ready, so thousands of idle or
    // slow agent connections cannot exhaust admission (non-Unix targets queue new sockets
    // directly). The queue and connection caps come from host RAM and the open-file limit
    // unless `--http-max-queue` / `--http-max-connections` set them.
    let (max_queue_depth, max_connections) =
        resolve_http_admission_limits(cfg.max_queue_depth, cfg.max_connections);
    let work_queue = Arc::new(WorkQueue::new(max_queue_depth));
    // Feeds the 503 responders below: new sockets over a cap and keep-alive requests that found
    // the admission queue full.
    let (ov_tx, ov_rx) = mpsc::sync_channel::<OverflowItem>(256);
    let ov_rx = Arc::new(Mutex::new(ov_rx));
    #[cfg(unix)]
    let (keepalive_mux, keepalive_join) = {
        let (mux, wake_rx) = KeepAliveMux::new(max_connections)?;
        mux.set_max_pending_per_ip(cfg.max_pending_per_ip);
        let mux_t = mux.clone();
        let wq_t = work_queue.clone();
        let ov_t = ov_tx.clone();
        let sd_t = shutdown.clone();
        let dr_t = draining.clone();
        let kj = thread::Builder::new()
            .name("trajectdb-http-keepalive".into())
            .spawn(move || {
                run_keepalive_mux(mux_t, wake_rx, wq_t, Some(ov_t), sd_t, dr_t);
            })?;
        (mux, Some(kj))
    };
    #[cfg(not(unix))]
    let keepalive_join: Option<thread::JoinHandle<()>> = None;
    #[cfg(not(unix))]
    let _ = max_connections;
    // The per-IP cap lives in the readiness reactor, which only Unix targets have.
    #[cfg(not(unix))]
    if cfg.max_pending_per_ip > 0 {
        eprintln!(
            "warning: --http-max-pending-per-ip {} has no effect on this platform; the per-IP cap applies on Unix only",
            cfg.max_pending_per_ip
        );
    }

    let mut worker_joins = Vec::with_capacity(num_workers);

    for wi in 0..num_workers {
        let wq_w = work_queue.clone();
        #[cfg(unix)]
        let mux_w = keepalive_mux.clone();
        let db_w = db.clone();
        let shards_w = groups.clone();
        let tls_w = cfg.tls.clone();
        let sd_w = shutdown.clone();
        let dr_w = draining.clone();
        let rl_w = rate_limiter.clone();
        let policy_w = security_policy.clone();
        let op_w = origin_policy.clone();
        let j = thread::Builder::new()
            .name(format!("trajectdb-http-w{wi}"))
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                super::set_http_worker_pool_size(num_workers);
                loop {
                    let Some(item) = wq_w.pop() else {
                        break;
                    };
                    let tls_c = tls_w.clone();
                    let db_c = db_w.clone();
                    let shards_c = shards_w.clone();
                    let sd_c = sd_w.clone();
                    let dr_c = dr_w.clone();
                    let rl_c = rl_w.clone();
                    let policy_c = policy_w.clone();
                    let op_c = op_w.clone();
                    let wq_c = wq_w.clone();
                    #[cfg(unix)]
                    let mux_c = mux_w.clone();
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                        let conn = match item {
                            WorkItem::New {
                                stream: s,
                                peer_ip,
                                fd_permit,
                            } => {
                                // Shutdown closes a new connection before its TLS handshake
                                // or request read, so `stop()` never waits on either.
                                if sd_c.load(Ordering::Acquire) {
                                    drop(s);
                                    return;
                                }
                                crate::storage::kernel_io::tune_tcp_stream(&s);
                                let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
                                let _ = s.set_write_timeout(Some(Duration::from_secs(15)));
                                let transport = match tls_c {
                                    Some(tcfg) => match tcfg.accept_with_deadline(
                                        s,
                                        Instant::now() + Duration::from_secs(10),
                                    ) {
                                        Ok(tls_stream) => tls_stream,
                                        Err(_) => return,
                                    },
                                    None => MaybeTlsStream::Plain(s),
                                };
                                KeepAliveConn {
                                    reader: BufReader::with_capacity(16 * 1024, transport),
                                    peer_ip,
                                    requests_served: 0,
                                    idle_since: Instant::now(),
                                    overload_aware: false,
                                    fd_permit,
                                }
                            }
                            WorkItem::Ready(c) => c,
                        };
                        #[cfg(unix)]
                        handle_connection_fair_unix(
                            conn,
                            &db_c,
                            shards_c.as_deref(),
                            &sd_c,
                            &dr_c,
                            rl_c.as_deref(),
                            &policy_c,
                            &op_c,
                            &wq_c,
                            &mux_c,
                        );
                        #[cfg(not(unix))]
                        handle_connection_non_unix(
                            conn,
                            &db_c,
                            shards_c.as_deref(),
                            &sd_c,
                            &dr_c,
                            rl_c.as_deref(),
                            &policy_c,
                            &op_c,
                            &wq_c,
                        );
                    }));
                }
            })?;
        worker_joins.push(j);
    }

    // Dedicated tiny overflow reject pool so even TLS and keep-alive clients get a clean HTTP 503
    // + Retry-After, both when the admission queue or the reactor's connection cap is full AND
    // when a queued connection exceeds the admission wait deadline while all workers are busy.
    // When this pool's own channel is full, the connection is closed without a response.
    for _ in 0..2 {
        let orx = ov_rx.clone();
        let tls_o = cfg.tls.clone();
        let wq_o = work_queue.clone();
        let j = thread::Builder::new()
            .name("trajectdb-http-503".into())
            .spawn(move || {
                loop {
                    let recv_res = {
                        let Ok(lock) = orx.lock() else {
                            break;
                        };
                        lock.recv_timeout(Duration::from_millis(100))
                    };
                    match recv_res {
                        Ok(item) => answer_overflow_503(
                            item,
                            tls_o.as_ref(),
                            "server overloaded: admission queue full",
                        ),
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                    for (expired, fd_permit) in
                        wq_o.drain_expired_new(DEFAULT_ADMISSION_QUEUE_TIMEOUT)
                    {
                        answer_overflow_503(
                            OverflowItem::New(expired, fd_permit),
                            tls_o.as_ref(),
                            "server overloaded: admission queue timeout",
                        );
                    }
                    for expired in wq_o.drain_expired_ready() {
                        answer_overflow_503(
                            OverflowItem::Ready(expired),
                            tls_o.as_ref(),
                            "server overloaded: admission queue timeout",
                        );
                    }
                }
            })?;
        worker_joins.push(j);
    }

    let sd_clone = shutdown.clone();
    #[cfg(unix)]
    let mux_accept = keepalive_mux.clone();
    #[cfg(not(unix))]
    let wq_accept = work_queue.clone();
    let accept_join = thread::Builder::new()
        .name("trajectdb-http-accept".into())
        .spawn(move || {
            let mut fd_paused = false;
            while !sd_clone.load(Ordering::SeqCst) {
                // Take the next connection's share of the process descriptor budget before
                // accepting it. With the budget used up, new clients wait in the kernel backlog.
                let Some(fd_admission) = super::fd_admission_before_accept(&mut fd_paused) else {
                    continue;
                };
                match listener.accept() {
                    Ok((stream, peer)) => {
                        if sd_clone.load(Ordering::SeqCst) {
                            drop(stream);
                            break;
                        }
                        crate::storage::kernel_io::tune_tcp_stream(&stream);
                        // `accept()` may have blocked for a long time: decide again now.
                        let fd_permit = match super::fd_admission_after_accept(fd_admission) {
                            super::FdAdmission::Serve(permit) => permit,
                            super::FdAdmission::Refuse(permit) => {
                                // Over the serving share: answer `503` and close.
                                if ov_tx
                                    .try_send(OverflowItem::New(stream, Some(permit)))
                                    .is_err()
                                {
                                    note_http_admission_dropped();
                                }
                                continue;
                            }
                        };
                        let peer_ip = peer.ip().to_string();
                        // Unix: park the socket in the readiness reactor until request bytes
                        // arrive. Elsewhere: queue it for a worker directly.
                        #[cfg(unix)]
                        let admitted = mux_accept.register_new(stream, peer_ip, Some(fd_permit));
                        #[cfg(not(unix))]
                        let admitted = wq_accept.try_push_new(stream, peer_ip, Some(fd_permit));
                        if let Err((s, p)) = admitted
                            && ov_tx.try_send(OverflowItem::New(s, p)).is_err()
                        {
                            note_http_admission_dropped();
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        if sd_clone.load(Ordering::SeqCst) {
                            break;
                        }
                        // Resilient accept loop: NEVER exit permanently on EMFILE / ECONNABORTED!
                        thread::sleep(Duration::from_millis(20));
                    }
                }
            }
            // Dropping `ov_tx` (and the reactor's clone when it exits) lets the 503 reject
            // threads exit cleanly.
            drop(ov_tx);
        })?;

    Ok(ServerHandle {
        addr: local_addr,
        health_addr,
        shutdown,
        draining,
        work_queue,
        #[cfg(unix)]
        keepalive_mux,
        accept_join: Some(accept_join),
        keepalive_join,
        health_join,
        worker_joins,
        body_decompressions,
    })
}

/// Run server blocking on the current thread (for `trajectdb serve`).
pub fn serve_blocking(db: TrajectDb, bind_addr: &str, workers: usize) -> Result<()> {
    serve_blocking_tls(db, bind_addr, workers, None)
}

/// Run HTTP/HTTPS server blocking on the current thread with optional TLS 1.3 / mTLS.
pub fn serve_blocking_tls(
    db: TrajectDb,
    bind_addr: &str,
    workers: usize,
    tls: Option<TlsServerConfig>,
) -> Result<()> {
    let scheme = if tls.is_some() { "https" } else { "http" };
    let mut handle = spawn_server_tls(db, bind_addr, workers, tls)?;
    println!("TrajectDB listening on {scheme}://{}", handle.addr);
    println!("  Observatory UI:     {scheme}://{}/", handle.addr);
    println!(
        "  OTLP/HTTP:          POST {scheme}://{}/v1/traces (JSON & Protobuf)",
        handle.addr
    );
    println!(
        "  SQL/ATQL Query:     POST {scheme}://{}/api/v1/query",
        handle.addr
    );
    println!(
        "  Arrow IPC Stream:   POST {scheme}://{}/api/v1/flight/query",
        handle.addr
    );
    println!(
        "  Zstd Parquet v2:    POST {scheme}://{}/api/v1/export/parquet",
        handle.addr
    );
    if let Some(j) = handle.accept_join.take() {
        let _ = j.join();
    }
    Ok(())
}

/// Raw descriptor of a parked connection, or `None` for a closed transport.
#[cfg(unix)]
fn mux_conn_raw_fd(conn: &MuxConn) -> Option<std::os::unix::io::RawFd> {
    use std::os::unix::io::AsRawFd;
    match conn {
        MuxConn::New { stream, .. } => Some(stream.as_raw_fd()),
        MuxConn::KeepAlive(c) => c.reader.get_ref().as_raw_fd(),
    }
}

/// Hand a parked connection whose request bytes (or EOF) arrived to the worker queue. With an
/// overflow channel (standalone listener) the queue is bounded by `max_queue`, and a rejected
/// connection is answered `503` + `Retry-After: 1` by the overflow pool. Without one
/// (coordinator listener) keep-alive connections are queued unconditionally, as before, and new
/// sockets go through `try_push_new`.
#[cfg(unix)]
fn dispatch_ready_mux_conn(
    conn: MuxConn,
    work_queue: &WorkQueue,
    overflow: Option<&mpsc::SyncSender<OverflowItem>>,
) {
    let Some(ov_tx) = overflow else {
        match conn {
            MuxConn::KeepAlive(c) => work_queue.push_ready(c),
            MuxConn::New {
                stream,
                peer_ip,
                fd_permit,
            } => {
                let _ = work_queue.try_push_new(stream, peer_ip, fd_permit);
            }
        }
        return;
    };
    let item = match conn {
        MuxConn::New {
            stream,
            peer_ip,
            fd_permit,
        } => WorkItem::New {
            stream,
            peer_ip,
            fd_permit,
        },
        MuxConn::KeepAlive(c) => WorkItem::Ready(c),
    };
    if let Err(rejected) = work_queue.try_push(item) {
        let item = match rejected {
            WorkItem::New {
                stream, fd_permit, ..
            } => OverflowItem::New(stream, fd_permit),
            WorkItem::Ready(c) => OverflowItem::Ready(c),
        };
        if ov_tx.try_send(item).is_err() {
            note_http_admission_dropped();
        }
    }
}

/// Readiness reactor thread (Linux `epoll`). Watches every parked connection with a one-shot
/// read interest, hands it to the worker queue as soon as request bytes or EOF arrive, and
/// closes connections whose header or keep-alive deadline passes. Falls back to the `poll(2)`
/// loop if `epoll` cannot be set up. `overflow` is the standalone listener's 503 channel (see
/// `dispatch_ready_mux_conn`).
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) fn run_keepalive_mux(
    mux: Arc<KeepAliveMux>,
    mut wake_rx: std::os::unix::net::UnixStream,
    work_queue: Arc<WorkQueue>,
    overflow: Option<mpsc::SyncSender<OverflowItem>>,
    shutdown: Arc<AtomicBool>,
    draining: Arc<AtomicBool>,
) {
    use admission_sys::epoll::{
        epoll_create1, epoll_ctl, epoll_wait, EpollEvent, EPOLLERR, EPOLLHUP, EPOLLIN,
        EPOLLONESHOT, EPOLLRDHUP, EPOLL_CLOEXEC, EPOLL_CTL_ADD, EPOLL_CTL_DEL,
    };
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    const WAKE_TOKEN: u64 = 0;

    // SAFETY: `epoll_create1` takes only flags and returns a new descriptor or -1.
    let raw_epfd = unsafe { epoll_create1(EPOLL_CLOEXEC) };
    if raw_epfd < 0 {
        run_keepalive_mux_poll(mux, wake_rx, work_queue, overflow, shutdown, draining);
        return;
    }
    // SAFETY: `raw_epfd` is a freshly created descriptor that nothing else owns.
    let epoll_fd = unsafe { OwnedFd::from_raw_fd(raw_epfd) };
    let epfd = epoll_fd.as_raw_fd();
    let mut wake_ev = EpollEvent {
        events: EPOLLIN,
        data: WAKE_TOKEN,
    };
    // SAFETY: `epfd` and `wake_rx` are open descriptors and `wake_ev` is a valid event.
    if unsafe { epoll_ctl(epfd, EPOLL_CTL_ADD, wake_rx.as_raw_fd(), &mut wake_ev) } != 0 {
        drop(epoll_fd);
        run_keepalive_mux_poll(mux, wake_rx, work_queue, overflow, shutdown, draining);
        return;
    }

    // Watched connections by token. Each entry keeps its descriptor open while it is in the map.
    let mut tracked: HashMap<u64, (MuxEntry, i32)> = HashMap::with_capacity(1024);
    let mut next_token: u64 = 1;
    let mut events = vec![EpollEvent { events: 0, data: 0 }; 1024];
    let mut last_sweep = Instant::now();
    let mut was_draining = false;
    // Stop watching `tok` and release its reactor slot.
    let untrack = |tracked: &mut HashMap<u64, (MuxEntry, i32)>, tok: u64| -> Option<MuxEntry> {
        let (entry, fd) = tracked.remove(&tok)?;
        // SAFETY: `fd` stays open until `entry` is dropped; `EPOLL_CTL_DEL` ignores the event.
        unsafe {
            let _ = epoll_ctl(epfd, EPOLL_CTL_DEL, fd, std::ptr::null_mut());
        }
        mux.release(1);
        Some(entry)
    };

    while !shutdown.load(Ordering::Acquire) {
        // Clear the wake flag BEFORE draining the inbox so a producer that pushes after this
        // point observes `false` and writes to `wake_tx` (no lost wakeups).
        mux.wake_signalled.store(false, Ordering::SeqCst);
        let drained: Vec<MuxEntry> = match mux.inbox.lock() {
            Ok(mut q) => q.drain(..).collect(),
            Err(_) => Vec::new(),
        };
        let is_draining = draining.load(Ordering::Acquire);
        for entry in drained {
            if is_draining && matches!(entry.conn, MuxConn::KeepAlive(_)) {
                mux.release(1);
                continue;
            }
            let Some(fd) = mux_conn_raw_fd(&entry.conn) else {
                mux.release(1);
                continue;
            };
            let token = next_token;
            next_token = next_token.wrapping_add(1).max(1);
            let mut ev = EpollEvent {
                events: EPOLLIN | EPOLLRDHUP | EPOLLONESHOT,
                data: token,
            };
            // SAFETY: `epfd` is open and `fd` belongs to `entry`, which `tracked` keeps alive.
            if unsafe { epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &mut ev) } == 0 {
                tracked.insert(token, (entry, fd));
            } else {
                mux.release(1);
                dispatch_ready_mux_conn(entry.conn, &work_queue, overflow.as_ref());
            }
        }

        // A keep-alive park may have gone over the cap: close connections until it holds.
        while tracked.len() > mux.max_conns {
            let victim = pick_eviction_victim(
                tracked.iter().map(|(&tok, (entry, _))| (tok, entry)),
                Instant::now(),
            );
            let Some((tok, evicted_other)) = victim else {
                break;
            };
            drop(untrack(&mut tracked, tok));
            note_reactor_eviction(evicted_other);
        }

        // Close connections past their deadline about once a second, draining or not. Draining
        // also closes idle keep-alive sockets: on the first pass after it starts (later ones
        // are dropped from the inbox above). New sockets may still send a request until their
        // header deadline.
        let now = Instant::now();
        let drain_started = is_draining && !was_draining;
        was_draining = is_draining;
        if drain_started || now.duration_since(last_sweep) >= Duration::from_secs(1) {
            last_sweep = now;
            let stale: Vec<u64> = tracked
                .iter()
                .filter(|(_, (entry, _))| {
                    (is_draining && matches!(entry.conn, MuxConn::KeepAlive(_)))
                        || now.duration_since(entry.parked_at) >= entry.deadline
                })
                .map(|(&tok, _)| tok)
                .collect();
            for tok in stale {
                drop(untrack(&mut tracked, tok));
            }
        }

        let timeout_ms: i32 = if tracked.is_empty() { 200 } else { 500 };
        // SAFETY: `events` holds `events.len()` writable `EpollEvent` slots.
        let n = unsafe { epoll_wait(epfd, events.as_mut_ptr(), events.len() as i32, timeout_ms) };
        if n < 0 {
            if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                thread::sleep(Duration::from_millis(5));
            }
            continue;
        }
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        for ev in &events[..n as usize] {
            let (tok, rev) = (ev.data, ev.events);
            if tok == WAKE_TOKEN {
                let mut drain_buf = [0u8; 64];
                while let Ok(k) = wake_rx.read(&mut drain_buf) {
                    if k == 0 {
                        break;
                    }
                }
                continue;
            }
            let Some(entry) = untrack(&mut tracked, tok) else {
                continue;
            };
            if (rev & EPOLLERR) != 0 && (rev & (EPOLLIN | EPOLLHUP | EPOLLRDHUP)) == 0 {
                drop(entry);
            } else {
                dispatch_ready_mux_conn(entry.conn, &work_queue, overflow.as_ref());
            }
        }
    }

    // Shutdown: close every watched connection. Closing a descriptor removes it from the epoll
    // set, which itself closes with `epoll_fd`.
    let remaining = tracked.len();
    tracked.clear();
    mux.release(remaining);
}

/// Readiness reactor thread on Unix targets without the `epoll` bindings.
#[cfg(all(
    unix,
    not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))
))]
pub(crate) fn run_keepalive_mux(
    mux: Arc<KeepAliveMux>,
    wake_rx: std::os::unix::net::UnixStream,
    work_queue: Arc<WorkQueue>,
    overflow: Option<mpsc::SyncSender<OverflowItem>>,
    shutdown: Arc<AtomicBool>,
    draining: Arc<AtomicBool>,
) {
    run_keepalive_mux_poll(mux, wake_rx, work_queue, overflow, shutdown, draining);
}

/// `poll(2)` readiness reactor: the loop on Unix targets without `epoll`, and the fallback when
/// `epoll` cannot be set up. Same contract as the `epoll` loop.
#[cfg(unix)]
fn run_keepalive_mux_poll(
    mux: Arc<KeepAliveMux>,
    mut wake_rx: std::os::unix::net::UnixStream,
    work_queue: Arc<WorkQueue>,
    overflow: Option<mpsc::SyncSender<OverflowItem>>,
    shutdown: Arc<AtomicBool>,
    draining: Arc<AtomicBool>,
) {
    use std::os::unix::io::AsRawFd;
    use poll_sys::{poll_fds, PollFd, POLLERR, POLLIN, POLLNVAL};

    let mut parked: Vec<MuxEntry> = Vec::new();
    let mut pfds: Vec<PollFd> = Vec::new();
    let mut last_sweep = Instant::now();
    let mut was_draining = false;

    while !shutdown.load(Ordering::Acquire) {
        // Clear the wake flag BEFORE draining the inbox so a producer that pushes after this
        // point observes `false` and writes to `wake_tx` (no lost wakeups).
        mux.wake_signalled.store(false, Ordering::SeqCst);
        let is_draining = draining.load(Ordering::Acquire);
        if let Ok(mut q) = mux.inbox.lock() {
            for entry in q.drain(..) {
                if is_draining && matches!(entry.conn, MuxConn::KeepAlive(_)) {
                    mux.release(1);
                } else {
                    parked.push(entry);
                }
            }
        }

        // A keep-alive park may have gone over the cap: close connections until it holds.
        while parked.len() > mux.max_conns {
            let Some((idx, evicted_other)) =
                pick_eviction_victim(parked.iter().enumerate(), Instant::now())
            else {
                break;
            };
            let victim = parked.swap_remove(idx);
            mux.release(1);
            drop(victim);
            note_reactor_eviction(evicted_other);
        }

        // Same sweep as the `epoll` loop: deadlines about once a second, draining or not, and
        // idle keep-alive sockets on the first pass after draining starts.
        let now = Instant::now();
        let drain_started = is_draining && !was_draining;
        was_draining = is_draining;
        if drain_started || now.duration_since(last_sweep) >= Duration::from_secs(1) {
            last_sweep = now;
            let before = parked.len();
            parked.retain(|e| {
                !(is_draining && matches!(e.conn, MuxConn::KeepAlive(_)))
                    && now.duration_since(e.parked_at) < e.deadline
            });
            mux.release(before - parked.len());
        }

        pfds.clear();
        pfds.push(PollFd {
            fd: wake_rx.as_raw_fd(),
            events: POLLIN,
            revents: 0,
        });
        for entry in &parked {
            pfds.push(PollFd {
                fd: mux_conn_raw_fd(&entry.conn).unwrap_or(-1),
                events: POLLIN,
                revents: 0,
            });
        }

        let timeout_ms: i32 = if parked.is_empty() { 200 } else { 500 };
        match poll_fds(&mut pfds, timeout_ms) {
            Ok(0) => continue,
            Ok(_) => {}
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                thread::sleep(Duration::from_millis(5));
                continue;
            }
        }

        if pfds[0].revents & POLLIN != 0 {
            let mut drain_buf = [0u8; 64];
            while let Ok(k) = wake_rx.read(&mut drain_buf) {
                if k == 0 {
                    break;
                }
            }
        }

        if shutdown.load(Ordering::Acquire) {
            break;
        }

        // Iterate in reverse so `swap_remove` preserves indices of remaining unvisited entries.
        for i in (0..parked.len()).rev() {
            let rev = pfds[i + 1].revents;
            if rev == 0 {
                continue;
            }
            let entry = parked.swap_remove(i);
            mux.release(1);
            if (rev & (POLLERR | POLLNVAL)) != 0 && (rev & POLLIN) == 0 {
                drop(entry);
            } else {
                dispatch_ready_mux_conn(entry.conn, &work_queue, overflow.as_ref());
            }
        }
    }

    let remaining = parked.len();
    parked.clear();
    mux.release(remaining);
}

const HEALTH_MAX_TOTAL_CONNS: usize = 1024;
const HEALTH_MAX_CONNS_PER_IP: usize = 64;
const HEALTH_MAX_CONNS_LOOPBACK_IP: usize = 512;
const HEALTH_FIRST_BYTE_TIMEOUT: Duration = Duration::from_millis(750);
const HEALTH_HEADER_TIMEOUT: Duration = Duration::from_millis(1500);
const HEALTH_MAX_HEADER_BYTES: usize = 8192;
const HEALTH_METRICS_WORKERS: usize = 2;
const HEALTH_METRICS_QUEUE: usize = 16;

struct HealthMetricsJob {
    stream: TcpStream,
    query: String,
    accept_encoding: Option<String>,
    is_head: bool,
}

fn find_http_header_end(buf: &[u8]) -> Option<usize> {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some(pos + 4);
    }
    if let Some(pos) = buf.windows(2).position(|w| w == b"\n\n") {
        return Some(pos + 2);
    }
    None
}

fn parse_health_probe_request(hdr_bytes: &[u8]) -> (String, String, Option<String>, bool) {
    let text = String::from_utf8_lossy(hdr_bytes);
    let mut lines = text.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let is_head = method.eq_ignore_ascii_case("HEAD");
    let raw_target = parts.next().unwrap_or("/");
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (raw_target.to_string(), String::new()),
    };
    let mut accept_encoding: Option<String> = None;
    for l in lines.take(32) {
        if l.is_empty() {
            break;
        }
        if let Some((k, v)) = l.split_once(':')
            && k.trim().eq_ignore_ascii_case("accept-encoding")
        {
            let val = v.trim();
            if !val.is_empty() {
                match &mut accept_encoding {
                    Some(existing) => {
                        existing.push_str(", ");
                        existing.push_str(val);
                    }
                    None => accept_encoding = Some(val.to_string()),
                }
            }
        }
    }
    (path, query, accept_encoding, is_head)
}

fn serialize_health_response(mut resp: HttpResponse, is_head: bool) -> Vec<u8> {
    let mut extra = String::new();
    for (k, v) in &resp.extra_headers {
        extra.push_str(k);
        extra.push_str(": ");
        extra.push_str(v);
        extra.push_str("\r\n");
    }
    let body = std::mem::take(&mut resp.body);
    let head = format!(
        "HTTP/1.1 {} {}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         {extra}Connection: close\r\n\r\n",
        resp.status,
        resp.status_text,
        resp.content_type,
        body.len()
    );
    let mut out = Vec::with_capacity(head.len() + if is_head { 0 } else { body.len() });
    out.extend_from_slice(head.as_bytes());
    if !is_head {
        out.extend_from_slice(&body);
    }
    out
}

fn serve_health_metrics_job(
    job: HealthMetricsJob,
    db_slot: &std::sync::OnceLock<TrajectDb>,
    draining: &AtomicBool,
) {
    let _ = job.stream.set_nonblocking(false);
    let _ = job.stream.set_write_timeout(Some(Duration::from_secs(2)));
    let mut resp = match db_slot.get() {
        Some(db) => match db.prometheus_metrics() {
            Ok(mut body) => {
                append_server_prometheus_metrics(&mut body, draining.load(Ordering::Acquire));
                HttpResponse::bytes(
                    200,
                    "text/plain; version=0.0.4; charset=utf-8",
                    body.into_bytes(),
                )
            }
            Err(e) => HttpResponse::error_json(500, &e.to_string()),
        },
        None => HttpResponse::error_json(503, "starting: metrics not yet available")
            .with_header("Retry-After", "2"),
    };
    if !job.is_head
        && let Some(enc) = negotiate_response_encoding(job.accept_encoding.as_deref(), &job.query)
    {
        maybe_compress_http_response(&mut resp, enc);
    }
    let wire = serialize_health_response(resp, job.is_head);
    let mut stream = job.stream;
    let _ = stream.write_all(&wire);
    let _ = stream.flush();
}

#[cfg(unix)]
fn run_health_probe_listener(
    h_listener: TcpListener,
    db_slot: Arc<std::sync::OnceLock<TrajectDb>>,
    shutdown: Arc<AtomicBool>,
    draining: Arc<AtomicBool>,
    ready: Arc<AtomicBool>,
) {
    use std::os::unix::io::AsRawFd;
    use poll_sys::{poll_fds, PollFd, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT};

    struct HealthConn {
        stream: TcpStream,
        peer_ip: IpAddr,
        accepted_at: Instant,
        read_buf: Vec<u8>,
        write_buf: Vec<u8>,
        write_pos: usize,
        writing: bool,
    }

    fn decrement_ip(counts: &mut HashMap<IpAddr, usize>, ip: IpAddr) {
        if let Some(c) = counts.get_mut(&ip) {
            if *c <= 1 {
                counts.remove(&ip);
            } else {
                *c -= 1;
            }
        }
    }

    fn remove_conn(
        conns: &mut Vec<HealthConn>,
        counts: &mut HashMap<IpAddr, usize>,
        idx: usize,
    ) -> HealthConn {
        let conn = conns.swap_remove(idx);
        decrement_ip(counts, conn.peer_ip);
        conn
    }

    fn find_oldest_zero_byte_idle_for_ip(conns: &[HealthConn], ip: IpAddr) -> Option<usize> {
        conns
            .iter()
            .enumerate()
            .filter(|(_, c)| c.peer_ip == ip && !c.writing && c.read_buf.is_empty())
            .min_by_key(|(_, c)| c.accepted_at)
            .map(|(i, _)| i)
    }

    fn find_heaviest_ip_oldest_zero_byte_idle(
        conns: &[HealthConn],
        counts: &HashMap<IpAddr, usize>,
    ) -> Option<usize> {
        conns
            .iter()
            .enumerate()
            .filter(|(_, c)| !c.writing && c.read_buf.is_empty())
            .max_by(|(_, a), (_, b)| {
                let ca = counts.get(&a.peer_ip).copied().unwrap_or(0);
                let cb = counts.get(&b.peer_ip).copied().unwrap_or(0);
                ca.cmp(&cb).then_with(|| b.accepted_at.cmp(&a.accepted_at))
            })
            .map(|(i, _)| i)
    }

    let _ = h_listener.set_nonblocking(true);
    // Raise kernel listen backlog above Rust std's default 128 so sudden 300+ idle-connection
    // bursts on Linux never drop SYNs before the health reactor drains accept().
    unsafe {
        let _ = poll_sys::listen(h_listener.as_raw_fd(), 1024);
    }

    // Bounded offload pool strictly for `/metrics` scrapes AFTER full HTTP headers arrive.
    // `/health`, `/healthz`, `/ping`, `/readyz`, `/ready` are served inline lock-free in O(1)!
    let (m_tx, m_rx) = mpsc::sync_channel::<HealthMetricsJob>(HEALTH_METRICS_QUEUE);
    let m_rx = Arc::new(Mutex::new(m_rx));
    let mut m_workers = Vec::with_capacity(HEALTH_METRICS_WORKERS);
    for wi in 0..HEALTH_METRICS_WORKERS {
        let rx_w = m_rx.clone();
        let db_w = db_slot.clone();
        let dr_w = draining.clone();
        if let Ok(j) = thread::Builder::new()
            .name(format!("trajectdb-health-metrics-w{wi}"))
            .spawn(move || loop {
                let item = {
                    let Ok(lock) = rx_w.lock() else {
                        break;
                    };
                    lock.recv()
                };
                match item {
                    Ok(job) => {
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            serve_health_metrics_job(job, &db_w, &dr_w);
                        }));
                    }
                    Err(_) => break,
                }
            })
        {
            m_workers.push(j);
        }
    }

    let mut conns: Vec<HealthConn> = Vec::with_capacity(64);
    let mut per_ip_counts: HashMap<IpAddr, usize> = HashMap::new();
    let mut pfds: Vec<PollFd> = Vec::with_capacity(65);
    let mut tmp = [0u8; 4096];

    while !shutdown.load(Ordering::Acquire) {
        pfds.clear();
        pfds.push(PollFd {
            fd: h_listener.as_raw_fd(),
            events: POLLIN,
            revents: 0,
        });
        for c in &conns {
            pfds.push(PollFd {
                fd: c.stream.as_raw_fd(),
                events: if c.writing { POLLOUT } else { POLLIN },
                revents: 0,
            });
        }

        let poll_res = poll_fds(&mut pfds, 25);
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let listener_ready = match poll_res {
            Ok(_) => (pfds[0].revents & POLLIN) != 0,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                thread::sleep(Duration::from_millis(5));
                continue;
            }
        };

        let now = Instant::now();

        // 1. Service existing ready connections FIRST (reverse order for safe `swap_remove`)
        //    so active probes always finish ahead of newly arriving idle flood connections!
        for i in (0..conns.len()).rev() {
            let rev = pfds[i + 1].revents;
            let mut close_conn = false;

            if (rev & (POLLERR | POLLNVAL)) != 0 {
                close_conn = true;
            } else if !conns[i].writing && (rev & (POLLIN | POLLHUP)) != 0 {
                let mut completed_hdr_end: Option<usize> = None;
                let mut header_too_large = false;
                loop {
                    match conns[i].stream.read(&mut tmp) {
                        Ok(0) => {
                            if find_http_header_end(&conns[i].read_buf).is_none() {
                                close_conn = true;
                            }
                            break;
                        }
                        Ok(n) => {
                            if conns[i].read_buf.len() + n > HEALTH_MAX_HEADER_BYTES {
                                header_too_large = true;
                                break;
                            }
                            conns[i].read_buf.extend_from_slice(&tmp[..n]);
                            if let Some(end) = find_http_header_end(&conns[i].read_buf) {
                                completed_hdr_end = Some(end);
                                break;
                            }
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            close_conn = true;
                            break;
                        }
                    }
                }

                if header_too_large {
                    let resp = HttpResponse::error_json(431, "probe request headers too large");
                    conns[i].write_buf = serialize_health_response(resp, false);
                    conns[i].write_pos = 0;
                    conns[i].writing = true;
                } else if let Some(end) = completed_hdr_end {
                    let (path, query, accept_encoding, is_head) =
                        parse_health_probe_request(&conns[i].read_buf[..end]);
                    if path == "/metrics" {
                        let taken = remove_conn(&mut conns, &mut per_ip_counts, i);
                        let job = HealthMetricsJob {
                            stream: taken.stream,
                            query,
                            accept_encoding,
                            is_head,
                        };
                        if let Err(mpsc::TrySendError::Full(mut rejected)) = m_tx.try_send(job) {
                            let resp = HttpResponse::error_json(
                                503,
                                "metrics scrape concurrency limit reached",
                            )
                            .with_header("Retry-After", "1");
                            let wire = serialize_health_response(resp, rejected.is_head);
                            let _ = rejected.stream.write_all(&wire);
                        }
                        continue;
                    }
                    let mut resp = match path.as_str() {
                        "/health" | "/healthz" | "/ping" => {
                            HttpResponse::json(200, "{\"status\":\"ok\"}".into())
                        }
                        "/readyz" | "/ready" => {
                            if draining.load(Ordering::Acquire) {
                                HttpResponse::error_json(
                                    503,
                                    "draining: shutting down gracefully",
                                )
                                .with_header("Retry-After", "5")
                            } else if !ready.load(Ordering::Acquire) {
                                HttpResponse::error_json(
                                    503,
                                    "starting: opening database and mounting storage",
                                )
                                .with_header("Retry-After", "5")
                            } else if let Some(db) = db_slot
                                .get()
                                .filter(|db| db.is_multi_raft_apply_halted())
                            {
                                HttpResponse::error_json(
                                    503,
                                    &crate::cluster::multi_raft::apply_halted_readiness_message(db),
                                )
                            } else if let Some(reason) =
                                db_slot.get().and_then(db_not_ready_reason)
                            {
                                HttpResponse::error_json(503, &format!("not ready: {reason}"))
                            } else if let Some(reason) =
                                db_slot.get().and_then(|db| db.write_fault_reason())
                            {
                                HttpResponse::error_json(
                                    503,
                                    &format!("not ready: writes refused: {reason}"),
                                )
                                .with_header("Retry-After", "10")
                            } else {
                                let extra = db_slot
                                    .get()
                                    .map(db_ready_extra_fields)
                                    .unwrap_or_default();
                                HttpResponse::json(200, format!("{{\"status\":\"ready\"{extra}}}"))
                            }
                        }
                        _ => HttpResponse::error_json(
                            404,
                            "probe listener serves /healthz, /readyz, /metrics only",
                        ),
                    };
                    if !is_head
                        && let Some(enc) =
                            negotiate_response_encoding(accept_encoding.as_deref(), &query)
                    {
                        maybe_compress_http_response(&mut resp, enc);
                    }
                    conns[i].write_buf = serialize_health_response(resp, is_head);
                    conns[i].write_pos = 0;
                    conns[i].writing = true;
                }
            }

            // Immediately flush inline probe response (typically completes in 1 syscall!)
            if !close_conn && conns[i].writing {
                let conn = &mut conns[i];
                while conn.write_pos < conn.write_buf.len() {
                    match conn.stream.write(&conn.write_buf[conn.write_pos..]) {
                        Ok(0) => {
                            close_conn = true;
                            break;
                        }
                        Ok(n) => {
                            conn.write_pos += n;
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            close_conn = true;
                            break;
                        }
                    }
                }
                if conn.write_pos >= conn.write_buf.len() {
                    close_conn = true;
                }
            }

            // Reap idle zero-byte connections & Slowloris headers promptly
            if !close_conn {
                let age = now.duration_since(conns[i].accepted_at);
                if (!conns[i].writing && conns[i].read_buf.is_empty() && age >= HEALTH_FIRST_BYTE_TIMEOUT)
                    || age >= HEALTH_HEADER_TIMEOUT
                {
                    close_conn = true;
                }
            }

            if close_conn {
                let _ = remove_conn(&mut conns, &mut per_ip_counts, i);
            }
        }

        // 2. Accept newly arriving connections (bounded per tick so ready probes never starve)
        if listener_ready {
            let mut accepted_this_tick = 0usize;
            while accepted_this_tick < 128 {
                match h_listener.accept() {
                    Ok((stream, peer)) => {
                        accepted_this_tick += 1;
                        if shutdown.load(Ordering::Acquire) {
                            drop(stream);
                            break;
                        }
                        let _ = stream.set_nonblocking(true);
                        crate::storage::kernel_io::tune_tcp_stream(&stream);
                        let ip = peer.ip();
                        let ip_cap = if ip.is_loopback() {
                            HEALTH_MAX_CONNS_LOOPBACK_IP
                        } else {
                            HEALTH_MAX_CONNS_PER_IP
                        };
                        let count_for_ip = per_ip_counts.get(&ip).copied().unwrap_or(0);
                        if count_for_ip >= ip_cap {
                            if let Some(evict_idx) = find_oldest_zero_byte_idle_for_ip(&conns, ip) {
                                let _ = remove_conn(&mut conns, &mut per_ip_counts, evict_idx);
                            } else {
                                drop(stream);
                                continue;
                            }
                        }
                        if conns.len() >= HEALTH_MAX_TOTAL_CONNS {
                            if let Some(evict_idx) =
                                find_heaviest_ip_oldest_zero_byte_idle(&conns, &per_ip_counts)
                            {
                                let _ = remove_conn(&mut conns, &mut per_ip_counts, evict_idx);
                            } else {
                                drop(stream);
                                continue;
                            }
                        }
                        *per_ip_counts.entry(ip).or_insert(0) += 1;
                        conns.push(HealthConn {
                            stream,
                            peer_ip: ip,
                            accepted_at: Instant::now(),
                            read_buf: Vec::new(),
                            write_buf: Vec::new(),
                            write_pos: 0,
                            writing: false,
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        // Under FD exhaustion (EMFILE/ENFILE), immediately reclaim slots from
                        // the heaviest offending IP's oldest zero-byte idle connections so fresh
                        // Kubernetes liveness/readiness probes always get accepted!
                        for _ in 0..16 {
                            if let Some(evict_idx) =
                                find_heaviest_ip_oldest_zero_byte_idle(&conns, &per_ip_counts)
                            {
                                let _ = remove_conn(&mut conns, &mut per_ip_counts, evict_idx);
                            } else {
                                break;
                            }
                        }
                        thread::sleep(Duration::from_millis(5));
                        break;
                    }
                }
            }
        }
    }

    conns.clear();
    drop(m_tx);
    for j in m_workers {
        let _ = j.join();
    }
}

/// Non-blocking concurrent health/readiness/metrics probe reactor (`TRA-111`) for auxiliary
/// listeners (Coordinator, Stateless Reader). Handles up to `HEALTH_MAX_TOTAL_CONNS` concurrent
/// connections with strict non-resetting first-byte (750ms) and total-header (1500ms) deadlines,
/// offloading `/metrics` scrapes to dedicated workers so slow scrapes or slowloris clients never
/// stall `/healthz` or `/readyz`.
#[cfg(unix)]
pub fn run_custom_health_probe_listener(
    h_listener: TcpListener,
    shutdown: Arc<AtomicBool>,
    handler: Arc<dyn Fn(&HttpRequest) -> HttpResponse + Send + Sync>,
) {
    use std::os::unix::io::AsRawFd;
    use poll_sys::{poll_fds, PollFd, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT};

    struct CustomHealthConn {
        stream: TcpStream,
        peer_ip: IpAddr,
        accepted_at: Instant,
        read_buf: Vec<u8>,
        write_buf: Vec<u8>,
        write_pos: usize,
        writing: bool,
    }

    fn dec_ip(counts: &mut HashMap<IpAddr, usize>, ip: IpAddr) {
        if let Some(c) = counts.get_mut(&ip) {
            if *c <= 1 {
                counts.remove(&ip);
            } else {
                *c -= 1;
            }
        }
    }

    let _ = h_listener.set_nonblocking(true);
    let listener_fd = h_listener.as_raw_fd();

    let (m_tx, m_rx) = mpsc::sync_channel::<(TcpStream, HttpRequest, bool)>(HEALTH_METRICS_QUEUE);
    let m_rx = Arc::new(Mutex::new(m_rx));
    let mut m_workers = Vec::with_capacity(HEALTH_METRICS_WORKERS);
    for wi in 0..HEALTH_METRICS_WORKERS {
        let rx_w = m_rx.clone();
        let h_w = handler.clone();
        if let Ok(j) = thread::Builder::new()
            .name(format!("trajectdb-chealth-metrics-w{wi}"))
            .spawn(move || loop {
                let item = {
                    let Ok(lock) = rx_w.lock() else {
                        break;
                    };
                    lock.recv()
                };
                match item {
                    Ok((mut stream, req, is_head)) => {
                        let h_c = h_w.clone();
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                            let resp = (h_c)(&req);
                            let wire = serialize_health_response(resp, is_head);
                            let _ = stream.write_all(&wire);
                            let _ = stream.flush();
                        }));
                    }
                    Err(_) => break,
                }
            })
        {
            m_workers.push(j);
        }
    }

    let mut conns: Vec<CustomHealthConn> = Vec::new();
    let mut per_ip_counts: HashMap<IpAddr, usize> = HashMap::new();
    let mut pfds: Vec<PollFd> = Vec::new();
    let mut tmp = [0u8; 2048];

    while !shutdown.load(Ordering::Acquire) {
        let now = Instant::now();
        for i in (0..conns.len()).rev() {
            let elapsed = now.duration_since(conns[i].accepted_at);
            let expired = if conns[i].writing {
                elapsed >= Duration::from_secs(2)
            } else if conns[i].read_buf.is_empty() {
                elapsed >= HEALTH_FIRST_BYTE_TIMEOUT
            } else {
                elapsed >= HEALTH_HEADER_TIMEOUT
            };
            if expired {
                let c = conns.swap_remove(i);
                dec_ip(&mut per_ip_counts, c.peer_ip);
            }
        }

        pfds.clear();
        pfds.push(PollFd {
            fd: listener_fd,
            events: POLLIN,
            revents: 0,
        });
        for c in &conns {
            pfds.push(PollFd {
                fd: c.stream.as_raw_fd(),
                events: if c.writing { POLLOUT } else { POLLIN },
                revents: 0,
            });
        }

        let timeout_ms: i32 = if conns.is_empty() { 100 } else { 25 };
        match poll_fds(&mut pfds, timeout_ms) {
            Ok(0) => continue,
            Ok(_) => {}
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                thread::sleep(Duration::from_millis(5));
                continue;
            }
        }

        if shutdown.load(Ordering::Acquire) {
            break;
        }

        for i in (0..conns.len()).rev() {
            let rev = pfds[i + 1].revents;
            if rev == 0 {
                continue;
            }
            if (rev & (POLLERR | POLLNVAL)) != 0 && (rev & (POLLIN | POLLOUT)) == 0 {
                let c = conns.swap_remove(i);
                dec_ip(&mut per_ip_counts, c.peer_ip);
                continue;
            }
            if conns[i].writing {
                let mut drop_it = false;
                let c = &mut conns[i];
                loop {
                    let rem = &c.write_buf[c.write_pos..];
                    if rem.is_empty() {
                        drop_it = true;
                        break;
                    }
                    match c.stream.write(rem) {
                        Ok(0) => {
                            drop_it = true;
                            break;
                        }
                        Ok(n) => {
                            c.write_pos += n;
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            drop_it = true;
                            break;
                        }
                    }
                }
                if drop_it {
                    let c = conns.swap_remove(i);
                    dec_ip(&mut per_ip_counts, c.peer_ip);
                }
            } else {
                let mut closed = false;
                let mut complete = false;
                loop {
                    let avail = HEALTH_MAX_HEADER_BYTES.saturating_sub(conns[i].read_buf.len());
                    if avail == 0 {
                        closed = true;
                        break;
                    }
                    let cap = avail.min(tmp.len());
                    match conns[i].stream.read(&mut tmp[..cap]) {
                        Ok(0) => {
                            closed = true;
                            break;
                        }
                        Ok(n) => {
                            conns[i].read_buf.extend_from_slice(&tmp[..n]);
                            if find_http_header_end(&conns[i].read_buf).is_some() {
                                complete = true;
                                break;
                            }
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            closed = true;
                            break;
                        }
                    }
                }
                if closed && !complete {
                    let c = conns.swap_remove(i);
                    dec_ip(&mut per_ip_counts, c.peer_ip);
                } else if complete {
                    let (path, query, _ae, is_head) = parse_health_probe_request(&conns[i].read_buf);
                    let method = if is_head { "HEAD" } else { "GET" }.to_string();
                    let req = HttpRequest {
                        method,
                        path: path.clone(),
                        query,
                        headers: HashMap::new(),
                        body: Vec::new(),
                    };
                    if path == "/metrics" {
                        let c = conns.swap_remove(i);
                        dec_ip(&mut per_ip_counts, c.peer_ip);
                        if let Err(mpsc::TrySendError::Full((mut s, _, is_h))) =
                            m_tx.try_send((c.stream, req, is_head))
                        {
                            let busy = HttpResponse::error_json(503, "metrics scrape queue full")
                                .with_header("Retry-After", "1");
                            let wire = serialize_health_response(busy, is_h);
                            let _ = s.write_all(&wire);
                        }
                    } else {
                        let resp = (handler)(&req);
                        let done = {
                            let c = &mut conns[i];
                            c.write_buf = serialize_health_response(resp, is_head);
                            c.write_pos = 0;
                            c.writing = true;
                            if let Ok(n) = c.stream.write(&c.write_buf) {
                                c.write_pos = n;
                                c.write_pos >= c.write_buf.len()
                            } else {
                                false
                            }
                        };
                        if done {
                            let c = conns.swap_remove(i);
                            dec_ip(&mut per_ip_counts, c.peer_ip);
                        }
                    }
                } else if (rev & POLLHUP) != 0 {
                    let c = conns.swap_remove(i);
                    dec_ip(&mut per_ip_counts, c.peer_ip);
                }
            }
        }

        if (pfds[0].revents & POLLIN) != 0 {
            loop {
                match h_listener.accept() {
                    Ok((stream, peer_addr)) => {
                        if shutdown.load(Ordering::Acquire) {
                            drop(stream);
                            break;
                        }
                        let peer_ip = peer_addr.ip();
                        let per_ip_cap = if peer_ip.is_loopback() {
                            HEALTH_MAX_CONNS_LOOPBACK_IP
                        } else {
                            HEALTH_MAX_CONNS_PER_IP
                        };
                        let cur_ip = per_ip_counts.get(&peer_ip).copied().unwrap_or(0);
                        let ip_full = cur_ip >= per_ip_cap;
                        if ip_full || conns.len() >= HEALTH_MAX_TOTAL_CONNS {
                            if let Some((evict_idx, _)) = conns
                                .iter()
                                .enumerate()
                                .filter(|(_, c)| {
                                    (!ip_full || c.peer_ip == peer_ip)
                                        && !c.writing
                                        && c.read_buf.is_empty()
                                })
                                .min_by_key(|(_, c)| c.accepted_at)
                            {
                                let ev = conns.swap_remove(evict_idx);
                                dec_ip(&mut per_ip_counts, ev.peer_ip);
                            } else {
                                drop(stream);
                                continue;
                            }
                        }
                        if stream.set_nonblocking(true).is_err() {
                            drop(stream);
                            continue;
                        }
                        crate::storage::kernel_io::tune_tcp_stream(&stream);
                        *per_ip_counts.entry(peer_ip).or_insert(0) += 1;
                        conns.push(CustomHealthConn {
                            stream,
                            peer_ip,
                            accepted_at: Instant::now(),
                            read_buf: Vec::new(),
                            write_buf: Vec::new(),
                            write_pos: 0,
                            writing: false,
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        thread::sleep(Duration::from_millis(5));
                        break;
                    }
                }
            }
        }
    }

    conns.clear();
    drop(m_tx);
    for j in m_workers {
        let _ = j.join();
    }
}

/// Worker threads that read requests on each non-Unix health probe listener.
#[cfg(not(unix))]
const HEALTH_NON_UNIX_WORKERS: usize = 8;
/// Accepted connections that can wait for a worker on each non-Unix health probe listener. A
/// connection that arrives while the queue is full is closed.
#[cfg(not(unix))]
const HEALTH_NON_UNIX_QUEUE: usize = 64;

/// Per-address cap on a non-Unix health probe listener. At most `HEALTH_NON_UNIX_QUEUE +
/// HEALTH_NON_UNIX_WORKERS` connections are open there at once, so with the Unix caps (64 per
/// address, 512 for loopback) one address could fill the queue and every other peer's
/// connection would be closed. One address is held to a quarter of the queue, or half of it
/// for a loopback address, and never more than the Unix cap.
#[cfg(not(unix))]
fn non_unix_health_ip_cap(ip: IpAddr) -> usize {
    if ip.is_loopback() {
        HEALTH_MAX_CONNS_LOOPBACK_IP.min(HEALTH_NON_UNIX_QUEUE / 2)
    } else {
        HEALTH_MAX_CONNS_PER_IP.min(HEALTH_NON_UNIX_QUEUE / 4)
    }
}

/// Per-peer and total connection counts for the non-Unix health probe listeners. They apply
/// the per-address cap from [`non_unix_health_ip_cap`] and the Unix total cap
/// (`HEALTH_MAX_TOTAL_CONNS`) to a connection from accept until it is closed or handed to the
/// metrics pool.
#[cfg(not(unix))]
#[derive(Default)]
struct HealthConnLimits {
    /// Open connections per peer address, and the total.
    counts: Mutex<(HashMap<IpAddr, usize>, usize)>,
}

/// One counted health probe connection. Dropping it releases the slot.
#[cfg(not(unix))]
struct HealthConnSlot {
    limits: Arc<HealthConnLimits>,
    ip: IpAddr,
}

#[cfg(not(unix))]
impl Drop for HealthConnSlot {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.limits.counts.lock() {
            let (per_ip, total) = &mut *guard;
            *total = total.saturating_sub(1);
            if let Some(count) = per_ip.get_mut(&self.ip) {
                if *count <= 1 {
                    per_ip.remove(&self.ip);
                } else {
                    *count -= 1;
                }
            }
        }
    }
}

/// Count a newly accepted connection from `ip`, or return `None` when that address or the
/// listener is at its cap. At a cap the Unix reactor first evicts an idle connection that has
/// sent no bytes; here waiting connections sit in a channel or in a worker's blocking read and
/// cannot be evicted, so the caller closes the new connection, which is what Unix does when
/// there is nothing to evict.
#[cfg(not(unix))]
fn try_acquire_health_slot(limits: &Arc<HealthConnLimits>, ip: IpAddr) -> Option<HealthConnSlot> {
    let ip_cap = non_unix_health_ip_cap(ip);
    let mut guard = limits.counts.lock().ok()?;
    let (per_ip, total) = &mut *guard;
    let for_ip = per_ip.get(&ip).copied().unwrap_or(0);
    if for_ip >= ip_cap || *total >= HEALTH_MAX_TOTAL_CONNS {
        return None;
    }
    per_ip.insert(ip, for_ip + 1);
    *total += 1;
    drop(guard);
    Some(HealthConnSlot {
        limits: Arc::clone(limits),
        ip,
    })
}

/// A connection accepted by a non-Unix health probe listener, waiting for a worker.
#[cfg(not(unix))]
struct HealthProbeConn {
    stream: TcpStream,
    accepted_at: Instant,
    slot: HealthConnSlot,
}

/// Outcome of reading a probe request's headers on a non-Unix listener.
#[cfg(not(unix))]
enum HealthHeaders {
    Complete(Vec<u8>),
    /// `HEALTH_MAX_HEADER_BYTES` read without the end of the headers.
    TooLarge,
    /// EOF, a read error, or a missed deadline.
    Closed,
}

/// Read a probe request's headers with the Unix reactor's deadlines, measured from accept: the
/// first byte within `HEALTH_FIRST_BYTE_TIMEOUT` and the complete headers within
/// `HEALTH_HEADER_TIMEOUT`, at most `HEALTH_MAX_HEADER_BYTES`. A connection reaches a worker
/// only when one is free, so after a missed deadline the bytes that have already arrived are
/// still read (without blocking), and a connection that waited in the queue gets at least
/// `HEALTH_HEADER_TIMEOUT - HEALTH_FIRST_BYTE_TIMEOUT` to complete its headers.
#[cfg(not(unix))]
fn read_health_probe_headers(stream: &mut TcpStream, accepted_at: Instant) -> HealthHeaders {
    let first_byte_deadline = accepted_at + HEALTH_FIRST_BYTE_TIMEOUT;
    let header_deadline = (accepted_at + HEALTH_HEADER_TIMEOUT)
        .max(Instant::now() + HEALTH_HEADER_TIMEOUT.saturating_sub(HEALTH_FIRST_BYTE_TIMEOUT));
    let mut buf: Vec<u8> = Vec::with_capacity(512);
    let mut tmp = [0u8; 2048];
    loop {
        let cap = HEALTH_MAX_HEADER_BYTES.saturating_sub(buf.len()).min(tmp.len());
        if cap == 0 {
            return HealthHeaders::TooLarge;
        }
        let deadline = if buf.is_empty() {
            first_byte_deadline
        } else {
            header_deadline
        };
        let wait = deadline.saturating_duration_since(Instant::now());
        let read = if wait.is_zero() {
            if stream.set_nonblocking(true).is_err() {
                return HealthHeaders::Closed;
            }
            let read = stream.read(&mut tmp[..cap]);
            if stream.set_nonblocking(false).is_err() {
                return HealthHeaders::Closed;
            }
            read
        } else {
            if stream.set_read_timeout(Some(wait)).is_err() {
                return HealthHeaders::Closed;
            }
            stream.read(&mut tmp[..cap])
        };
        match read {
            Ok(0) => return HealthHeaders::Closed,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if find_http_header_end(&buf).is_some() {
                    return HealthHeaders::Complete(buf);
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return HealthHeaders::Closed,
        }
    }
}

/// Thread-pool health/readiness/metrics probe listener for auxiliary listeners (Coordinator,
/// Stateless Reader) on targets without the Unix `poll(2)` reactor. It applies the same total
/// connection cap, first-byte and header deadlines, and bounded `/metrics` pool as the Unix
/// listener, and a lower per-address cap (`non_unix_health_ip_cap`); see
/// `docs/operations/windows.md` for what still differs.
#[cfg(not(unix))]
pub fn run_custom_health_probe_listener(
    h_listener: TcpListener,
    shutdown: Arc<AtomicBool>,
    handler: Arc<dyn Fn(&HttpRequest) -> HttpResponse + Send + Sync>,
) {
    let _ = h_listener.set_nonblocking(false);

    // `/metrics` scrapes go to their own bounded pool, as on Unix, so slow scrapes never hold
    // the probe workers.
    let (m_tx, m_rx) = mpsc::sync_channel::<(TcpStream, HttpRequest, bool)>(HEALTH_METRICS_QUEUE);
    let m_rx = Arc::new(Mutex::new(m_rx));
    let mut m_workers = Vec::with_capacity(HEALTH_METRICS_WORKERS);
    for wi in 0..HEALTH_METRICS_WORKERS {
        let rx_w = m_rx.clone();
        let h_w = handler.clone();
        if let Ok(j) = thread::Builder::new()
            .name(format!("trajectdb-chealth-metrics-w{wi}"))
            .spawn(move || loop {
                let item = {
                    let Ok(lock) = rx_w.lock() else {
                        break;
                    };
                    lock.recv()
                };
                match item {
                    Ok((mut stream, req, is_head)) => {
                        let h_c = h_w.clone();
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                            let resp = (h_c)(&req);
                            let wire = serialize_health_response(resp, is_head);
                            let _ = stream.write_all(&wire);
                            let _ = stream.flush();
                        }));
                    }
                    Err(_) => break,
                }
            })
        {
            m_workers.push(j);
        }
    }

    let limits = Arc::new(HealthConnLimits::default());
    let (h_tx, h_rx) = mpsc::sync_channel::<HealthProbeConn>(HEALTH_NON_UNIX_QUEUE);
    let h_rx = Arc::new(Mutex::new(h_rx));
    let mut workers = Vec::with_capacity(HEALTH_NON_UNIX_WORKERS);
    for wi in 0..HEALTH_NON_UNIX_WORKERS {
        let rx_w = h_rx.clone();
        let h_w = handler.clone();
        let m_tx_w = m_tx.clone();
        if let Ok(j) = thread::Builder::new()
            .name(format!("trajectdb-chealth-w{wi}"))
            .spawn(move || loop {
                let Ok(conn) = (match rx_w.lock() {
                    Ok(lock) => lock.recv(),
                    Err(_) => break,
                }) else {
                    break;
                };
                let h_c = h_w.clone();
                let m_tx_c = m_tx_w.clone();
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                    let HealthProbeConn {
                        mut stream,
                        accepted_at,
                        slot,
                    } = conn;
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    // Like Unix, an oversized or incomplete request is closed without a response.
                    let HealthHeaders::Complete(buf) = read_health_probe_headers(&mut stream, accepted_at)
                    else {
                        return;
                    };
                    let (path, query, _ae, is_head) = parse_health_probe_request(&buf);
                    let req = HttpRequest {
                        method: if is_head { "HEAD" } else { "GET" }.into(),
                        path: path.clone(),
                        query,
                        headers: HashMap::new(),
                        body: Vec::new(),
                    };
                    if path == "/metrics" {
                        // As on Unix, a connection handed to the metrics pool leaves the caps.
                        drop(slot);
                        if let Err(mpsc::TrySendError::Full((mut s, _, is_h))) =
                            m_tx_c.try_send((stream, req, is_head))
                        {
                            let busy = HttpResponse::error_json(503, "metrics scrape queue full")
                                .with_header("Retry-After", "1");
                            let wire = serialize_health_response(busy, is_h);
                            let _ = s.write_all(&wire);
                        }
                        return;
                    }
                    let wire = serialize_health_response((h_c)(&req), is_head);
                    let _ = stream.write_all(&wire);
                    let _ = stream.flush();
                }));
            })
        {
            workers.push(j);
        }
    }
    while !shutdown.load(Ordering::Acquire) {
        match h_listener.accept() {
            Ok((s, peer)) => {
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                let Some(slot) = try_acquire_health_slot(&limits, peer.ip()) else {
                    drop(s);
                    continue;
                };
                crate::storage::kernel_io::tune_tcp_stream(&s);
                let _ = h_tx.try_send(HealthProbeConn {
                    stream: s,
                    accepted_at: Instant::now(),
                    slot,
                });
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => thread::sleep(Duration::from_millis(20)),
        }
    }
    drop(h_tx);
    for j in workers {
        let _ = j.join();
    }
    drop(m_tx);
    for j in m_workers {
        let _ = j.join();
    }
}

#[cfg(not(unix))]
fn run_health_probe_listener(
    h_listener: TcpListener,
    db_slot: Arc<std::sync::OnceLock<TrajectDb>>,
    shutdown: Arc<AtomicBool>,
    draining: Arc<AtomicBool>,
    ready: Arc<AtomicBool>,
) {
    let _ = h_listener.set_nonblocking(false);

    // Bounded pool for `/metrics` scrapes, as on Unix, so slow scrapes never hold the probe
    // workers that answer `/healthz` and `/readyz`.
    let (m_tx, m_rx) = mpsc::sync_channel::<HealthMetricsJob>(HEALTH_METRICS_QUEUE);
    let m_rx = Arc::new(Mutex::new(m_rx));
    let mut m_workers = Vec::with_capacity(HEALTH_METRICS_WORKERS);
    for wi in 0..HEALTH_METRICS_WORKERS {
        let rx_w = m_rx.clone();
        let db_w = db_slot.clone();
        let dr_w = draining.clone();
        if let Ok(j) = thread::Builder::new()
            .name(format!("trajectdb-health-metrics-w{wi}"))
            .spawn(move || loop {
                let item = {
                    let Ok(lock) = rx_w.lock() else {
                        break;
                    };
                    lock.recv()
                };
                match item {
                    Ok(job) => {
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            serve_health_metrics_job(job, &db_w, &dr_w);
                        }));
                    }
                    Err(_) => break,
                }
            })
        {
            m_workers.push(j);
        }
    }

    let limits = Arc::new(HealthConnLimits::default());
    let (h_tx, h_rx) = mpsc::sync_channel::<HealthProbeConn>(HEALTH_NON_UNIX_QUEUE);
    let h_rx = Arc::new(Mutex::new(h_rx));
    let mut h_workers = Vec::with_capacity(HEALTH_NON_UNIX_WORKERS);
    for wi in 0..HEALTH_NON_UNIX_WORKERS {
        let rx_w = h_rx.clone();
        let db_w = db_slot.clone();
        let dr_w = draining.clone();
        let r_w = ready.clone();
        let m_tx_w = m_tx.clone();
        if let Ok(j) = thread::Builder::new()
            .name(format!("trajectdb-health-w{wi}"))
            .spawn(move || loop {
                let item = {
                    let Ok(lock) = rx_w.lock() else {
                        break;
                    };
                    lock.recv()
                };
                match item {
                    Ok(conn) => {
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            handle_health_probe_connection(conn, &db_w, &dr_w, &r_w, &m_tx_w);
                        }));
                    }
                    Err(_) => break,
                }
            })
        {
            h_workers.push(j);
        }
    }
    while !shutdown.load(Ordering::SeqCst) {
        match h_listener.accept() {
            Ok((stream, peer)) => {
                if shutdown.load(Ordering::SeqCst) {
                    drop(stream);
                    break;
                }
                // The per-address cap from `non_unix_health_ip_cap` and the Unix total cap; a
                // connection over a cap is closed.
                let Some(slot) = try_acquire_health_slot(&limits, peer.ip()) else {
                    drop(stream);
                    continue;
                };
                crate::storage::kernel_io::tune_tcp_stream(&stream);
                let _ = h_tx.try_send(HealthProbeConn {
                    stream,
                    accepted_at: Instant::now(),
                    slot,
                });
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                if shutdown.load(Ordering::SeqCst) {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
    drop(h_tx);
    for j in h_workers {
        let _ = j.join();
    }
    drop(m_tx);
    for j in m_workers {
        let _ = j.join();
    }
}

/// Serve one connection of the non-Unix `--health-bind` listener with the Unix reactor's
/// request handling: the same deadlines and header limit (`431` when exceeded), `/metrics`
/// handed to the bounded metrics pool (`503` + `Retry-After: 1` when it is full), and the same
/// response bytes, including `HEAD`.
#[cfg(not(unix))]
fn handle_health_probe_connection(
    conn: HealthProbeConn,
    db_slot: &std::sync::OnceLock<TrajectDb>,
    draining: &AtomicBool,
    ready: &AtomicBool,
    metrics_tx: &mpsc::SyncSender<HealthMetricsJob>,
) {
    let HealthProbeConn {
        mut stream,
        accepted_at,
        slot,
    } = conn;
    let _ = stream.set_write_timeout(Some(HEALTH_HEADER_TIMEOUT));
    let buf = match read_health_probe_headers(&mut stream, accepted_at) {
        HealthHeaders::Complete(buf) => buf,
        HealthHeaders::TooLarge => {
            let resp = HttpResponse::error_json(431, "probe request headers too large");
            let _ = stream.write_all(&serialize_health_response(resp, false));
            let _ = stream.flush();
            return;
        }
        HealthHeaders::Closed => return,
    };
    let end = find_http_header_end(&buf).unwrap_or(buf.len());
    let (path, query, accept_encoding, is_head) = parse_health_probe_request(&buf[..end]);
    if path == "/metrics" {
        // As on Unix, a connection handed to the metrics pool leaves the connection caps.
        drop(slot);
        let job = HealthMetricsJob {
            stream,
            query,
            accept_encoding,
            is_head,
        };
        if let Err(mpsc::TrySendError::Full(mut rejected)) = metrics_tx.try_send(job) {
            let resp = HttpResponse::error_json(503, "metrics scrape concurrency limit reached")
                .with_header("Retry-After", "1");
            let wire = serialize_health_response(resp, rejected.is_head);
            let _ = rejected.stream.write_all(&wire);
        }
        return;
    }
    let mut resp = match path.as_str() {
        "/health" | "/healthz" | "/ping" => HttpResponse::json(200, "{\"status\":\"ok\"}".into()),
        "/readyz" | "/ready" => {
            if draining.load(Ordering::Acquire) {
                HttpResponse::error_json(503, "draining: shutting down gracefully")
                    .with_header("Retry-After", "5")
            } else if !ready.load(Ordering::Acquire) {
                HttpResponse::error_json(503, "starting: opening database and mounting storage")
                    .with_header("Retry-After", "5")
            } else if let Some(db) = db_slot
                .get()
                .filter(|db| db.is_multi_raft_apply_halted())
            {
                HttpResponse::error_json(
                    503,
                    &crate::cluster::multi_raft::apply_halted_readiness_message(db),
                )
            } else if let Some(reason) = db_slot.get().and_then(db_not_ready_reason) {
                HttpResponse::error_json(503, &format!("not ready: {reason}"))
            } else if let Some(reason) = db_slot.get().and_then(|db| db.write_fault_reason()) {
                HttpResponse::error_json(503, &format!("not ready: writes refused: {reason}"))
                    .with_header("Retry-After", "10")
            } else {
                let extra = db_slot
                    .get()
                    .map(db_ready_extra_fields)
                    .unwrap_or_default();
                HttpResponse::json(200, format!("{{\"status\":\"ready\"{extra}}}"))
            }
        }
        _ => HttpResponse::error_json(404, "probe listener serves /healthz, /readyz, /metrics only"),
    };
    if !is_head
        && let Some(enc) = negotiate_response_encoding(accept_encoding.as_deref(), &query)
    {
        maybe_compress_http_response(&mut resp, enc);
    }
    let _ = stream.write_all(&serialize_health_response(resp, is_head));
    let _ = stream.flush();
}

fn append_server_prometheus_metrics_with_role(
    body: &mut String,
    is_draining: bool,
    role: &str,
) {
    if !body.is_empty() && !body.ends_with('\n') {
        body.push('\n');
    }
    if !body.contains("trajectdb_query_governor_max_concurrent") {
        body.push_str(&crate::server::global_query_governor().prometheus_metrics());
    }
    if !body.contains("trajectdb_query_duration_seconds") {
        body.push_str(&global_query_latency_histogram().prometheus_metrics());
    }
    if !body.contains("trajectdb_http_admission_queue_depth") {
        body.push_str(&http_admission_prometheus_metrics());
    }
    if !body.contains("trajectdb_raft_peer_term_refused_total") {
        body.push_str(&crate::cluster::multi_raft::raft_peer_trust_prometheus_metrics());
    }
    if !body.contains("trajectdb_multi_raft_peer_auth_mode")
        && let Some(mode) = crate::cluster::multi_raft::multi_raft_peer_auth_mode_metric()
    {
        body.push_str(&format!(
            "# HELP trajectdb_multi_raft_peer_auth_mode Peer authentication of this process's Multi-Raft listener (the active mode is 1)\n\
             # TYPE trajectdb_multi_raft_peer_auth_mode gauge\n\
             trajectdb_multi_raft_peer_auth_mode{{mode=\"{mode}\"}} 1\n"
        ));
    }
    if !body.contains("trajectdb_process_fd_budget")
        && let Some(budget) = crate::server::fd_budget_if_started()
    {
        body.push_str(&budget.prometheus_metrics());
    }
    if !body.contains("trajectdb_component_ready") {
        let ready_val = if is_draining { 0 } else { 1 };
        body.push_str(&format!(
            "# HELP trajectdb_component_ready Whether TrajectDB {role} component is ready (1=ready, 0=not_ready)\n\
             # TYPE trajectdb_component_ready gauge\n\
             trajectdb_component_ready{{role=\"{role}\"}} {ready_val}\n"
        ));
    }
}

fn append_server_prometheus_metrics(body: &mut String, is_draining: bool) {
    append_server_prometheus_metrics_with_role(body, is_draining, "shard");
}

fn is_process_wide_engine_metric(name: &str) -> bool {
    matches!(
        name,
        "trajectdb_kernel_hw_crc32c"
            | "trajectdb_kernel_mmap_active_segments"
            | "trajectdb_kernel_mmap_read_hits_total"
            | "trajectdb_kernel_io_uring_available"
            | "trajectdb_column_cache_hits_total"
            | "trajectdb_column_cache_misses_total"
            | "trajectdb_column_cache_bytes"
            | "trajectdb_multi_raft_apply_errors_total"
            | "trajectdb_multi_raft_apply_results_mismatch_total"
            | "trajectdb_multi_raft_span_parts_legacy_batches_total"
            | "trajectdb_raft_snapshot_install_refused_total"
    )
}

/// Counter of the audit ledger a mount writes to. Mounts opened with one `--audit-log-path`
/// share one ledger and so one counter, which a multi-mount reader renders once per ledger.
const AUDIT_APPEND_FAILURES_METRIC: &str = "trajectdb_audit_append_failures_total";

/// Render Prometheus `/metrics` across all mounted logical shards of a stateless reader.
/// A reader with a single mount keeps its unlabelled engine series. Otherwise every mount is
/// rendered, not only the replica that serves reads: per-mount families get `shard="<id>"`
/// (the `X-TrajectDB-Target-Shard` id) and, when a logical shard has several replica mounts,
/// also `replica="<n>"` (the mount's position among that shard's mounts, in
/// `--object-store-prefixes` order). A lagging or failing replica therefore stays visible, and a
/// change of serving replica does not make a series jump. `trajectdb_reader_replica_selected`
/// marks the replica that currently serves reads. Every family keeps one `# TYPE` line, and
/// process-wide families (column cache, kernel caps, governor, latency histogram, readiness)
/// are emitted once. `trajectdb_audit_append_failures_total` is emitted once per audit ledger,
/// labelled with the first mount that writes to it.
pub fn render_reader_groups_prometheus_metrics(
    groups: &ReaderGroups,
    ids: &[usize],
    is_draining: bool,
) -> String {
    let replicated = ids
        .iter()
        .any(|id| groups.get(id).is_some_and(|g| g.replicas.len() > 1));
    if ids.len() <= 1 && !replicated {
        let mut prom = ids
            .iter()
            .find_map(|id| reader_replica(*id, &groups[id]))
            .or_else(|| {
                ids.first()
                    .and_then(|id| groups[id].replicas.first())
                    .map(Arc::as_ref)
            })
            .and_then(|d| d.prometheus_metrics().ok())
            .unwrap_or_default();
        append_server_prometheus_metrics_with_role(&mut prom, is_draining, "reader");
        prom.push_str(&format!(
            "# HELP trajectdb_reader_mounted_shards Number of logical shards mounted by this reader\n\
             # TYPE trajectdb_reader_mounted_shards gauge\n\
             trajectdb_reader_mounted_shards {}\n",
            ids.len()
        ));
        return prom;
    }

    struct FamilyBuf {
        help: Option<String>,
        ty: Option<String>,
        process_wide: bool,
        samples: Vec<String>,
    }

    let mut family_order: Vec<String> = Vec::new();
    let mut families: HashMap<String, FamilyBuf> = HashMap::new();
    let mut selected_samples: Vec<String> = Vec::new();
    let mut process_wide_rendered = false;
    let mut rendered_ledgers = std::collections::HashSet::new();

    for id in ids {
        let Some(group) = groups.get(id) else {
            continue;
        };
        let multi = group.replicas.len() > 1;
        let serving = reader_replica(*id, group);
        for (replica_idx, replica) in group.replicas.iter().enumerate() {
            let db: &TrajectDb = Arc::as_ref(replica);
            let labels = if multi {
                format!("shard=\"{id}\",replica=\"{replica_idx}\"")
            } else {
                format!("shard=\"{id}\"")
            };
            if multi {
                let is_serving = serving.is_some_and(|s| std::ptr::eq(s, db));
                selected_samples.push(format!(
                    "trajectdb_reader_replica_selected{{{labels}}} {}",
                    u8::from(is_serving)
                ));
            }
            let Ok(raw) = db.prometheus_metrics() else {
                continue;
            };
            let emit_process_wide = !process_wide_rendered;
            process_wide_rendered = true;
            // The audit failure counter belongs to the ledger, so it is rendered for the first
            // mount of each ledger only; a sum over the scrape then counts each failure once.
            let ledger = db.audit_logger().path();
            let emit_ledger = ledger.as_os_str().is_empty() || rendered_ledgers.insert(ledger);
            render_reader_mount_samples(
                &raw,
                &labels,
                emit_process_wide,
                emit_ledger,
                &mut family_order,
                &mut families,
            );
        }
    }

    fn render_reader_mount_samples(
        raw: &str,
        labels: &str,
        emit_process_wide: bool,
        emit_ledger: bool,
        family_order: &mut Vec<String>,
        families: &mut HashMap<String, FamilyBuf>,
    ) {
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("# HELP ") {
                if let Some((name, _)) = rest.split_once(' ') {
                    let entry = families.entry(name.to_string()).or_insert_with(|| {
                        family_order.push(name.to_string());
                        FamilyBuf {
                            help: None,
                            ty: None,
                            process_wide: is_process_wide_engine_metric(name),
                            samples: Vec::new(),
                        }
                    });
                    if entry.help.is_none() {
                        entry.help = Some(trimmed.to_string());
                    }
                }
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("# TYPE ") {
                if let Some((name, _)) = rest.split_once(' ') {
                    let entry = families.entry(name.to_string()).or_insert_with(|| {
                        family_order.push(name.to_string());
                        FamilyBuf {
                            help: None,
                            ty: None,
                            process_wide: is_process_wide_engine_metric(name),
                            samples: Vec::new(),
                        }
                    });
                    if entry.ty.is_none() {
                        entry.ty = Some(trimmed.to_string());
                    }
                }
                continue;
            }
            if trimmed.starts_with('#') {
                continue;
            }
            let metric_name = trimmed
                .split(|c: char| c == '{' || c.is_ascii_whitespace())
                .next()
                .unwrap_or("");
            if metric_name.is_empty()
                || (!emit_ledger && metric_name == AUDIT_APPEND_FAILURES_METRIC)
            {
                continue;
            }
            let entry = families.entry(metric_name.to_string()).or_insert_with(|| {
                family_order.push(metric_name.to_string());
                FamilyBuf {
                    help: None,
                    ty: None,
                    process_wide: is_process_wide_engine_metric(metric_name),
                    samples: Vec::new(),
                }
            });
            if entry.process_wide {
                if emit_process_wide {
                    entry.samples.push(trimmed.to_string());
                }
            } else if let Some((head, val)) = trimmed.split_once(' ') {
                let labeled = match head.strip_suffix('}') {
                    Some(prefix) if prefix.ends_with('{') => format!("{prefix}{labels}}} {val}"),
                    Some(prefix) => format!("{prefix},{labels}}} {val}"),
                    None => format!("{head}{{{labels}}} {val}"),
                };
                entry.samples.push(labeled);
            }
        }
    }

    let mut prom = String::new();
    for name in family_order {
        if let Some(fam) = families.get(&name) {
            if let Some(ref h) = fam.help {
                prom.push_str(h);
                prom.push('\n');
            }
            if let Some(ref t) = fam.ty {
                prom.push_str(t);
                prom.push('\n');
            }
            for s in &fam.samples {
                prom.push_str(s);
                prom.push('\n');
            }
        }
    }
    if !selected_samples.is_empty() {
        prom.push_str(
            "# HELP trajectdb_reader_replica_selected Whether this replica mount currently serves reads for its logical shard (1=serving)\n\
             # TYPE trajectdb_reader_replica_selected gauge\n",
        );
        for s in &selected_samples {
            prom.push_str(s);
            prom.push('\n');
        }
    }
    append_server_prometheus_metrics_with_role(&mut prom, is_draining, "reader");
    prom.push_str(&format!(
        "# HELP trajectdb_reader_mounted_shards Number of logical shards mounted by this reader\n\
         # TYPE trajectdb_reader_mounted_shards gauge\n\
         trajectdb_reader_mounted_shards {}\n",
        ids.len()
    ));
    prom
}

fn is_query_http_request(req: &HttpRequest) -> bool {
    // The handler matches the decoded parameter name (`%71uery=` is `query=`).
    let decoded_query = || crate::server::routes::parse_query_param(&req.query, "query");
    matches!(
        req.path.as_str(),
        "/api/v1/query" | "/api/v1/sql" | "/api/v1/flight/query" | "/clickhouse"
    ) || (req.path == "/"
        && (req.method == "POST"
            || req
                .query
                .split('&')
                .any(|kv| kv.starts_with("query=") || kv == "query")
            || decoded_query().is_some()))
}

/// Dispatch an HTTP request with optional multi-shard reader map (`X-TrajectDB-Target-Shard: <id>`).
///
/// - When `shard_dbs` is `None`: dispatches directly to `default_db`.
/// - When `shard_dbs` is `Some(map)`:
///   - If `x-trajectdb-target-shard` is present: validates an exact unsigned integer shard ID
///     (`400` on invalid syntax) and dispatches to `map[&id]` (`404` if not mounted), adding
///     response header `X-TrajectDB-Served-Shard: <id>`.
///   - If `x-trajectdb-target-shard` is absent:
///     - Public health/readiness/metrics probes run against `default_db`.
///     - If `map.len() > 1`: FAILS CLOSED with HTTP `400` so queries never silently read the wrong shard.
///     - If `map.len() == 1`: dispatches to the single mounted shard with `X-TrajectDB-Served-Shard`.
pub fn handle_request_with_shards(
    default_db: &TrajectDb,
    shard_dbs: Option<&HashMap<usize, Arc<TrajectDb>>>,
    req: &HttpRequest,
) -> HttpResponse {
    dispatch_reader_request(
        default_db,
        shard_dbs,
        req,
        &HttpSecurityPolicy::default(),
        |db| (std::slice::from_ref(db), false),
    )
}

fn decompress_req_body_in_place(
    req: &mut HttpRequest,
    policy: &HttpSecurityPolicy,
) -> Option<HttpResponse> {
    let ce_raw = req.headers.get("content-encoding").cloned()?;
    policy.body_decompressions.fetch_add(1, Ordering::Relaxed);
    let raw_body = std::mem::take(&mut req.body);
    match decompress_http_request_body_owned(raw_body, &ce_raw, MAX_DECOMPRESSED_HTTP_BODY_BYTES) {
        Ok(decompressed) => {
            req.body = decompressed;
            req.headers.remove("content-encoding");
            if req.headers.contains_key("content-length") {
                req.headers
                    .insert("content-length".into(), req.body.len().to_string());
            }
            None
        }
        Err((status, msg)) => Some(HttpResponse::error_json(status, &msg)),
    }
}

/// Drop a body that the route never reads, without decoding its `Content-Encoding`.
pub(crate) fn discard_unread_req_body(req: &mut HttpRequest) {
    req.body = Vec::new();
    req.headers.remove("content-encoding");
    if req.headers.contains_key("content-length") {
        req.headers.insert("content-length".into(), "0".into());
    }
}

fn handle_request_auth_then_decompress(
    target_db: &TrajectDb,
    req: &mut HttpRequest,
    policy: &HttpSecurityPolicy,
) -> HttpResponse {
    let principal = match crate::server::routes::authenticate_http_request_with_policy(
        target_db, req, policy,
    ) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    if let Some(err_resp) = crate::server::routes::enforce_internal_dremel_auth_with_db(
        Some(target_db),
        req,
        &principal,
        policy,
    ) {
        return err_resp;
    }
    if crate::server::routes::is_public_probe_or_ui_request(req) {
        // Public probe/UI GETs run as the anonymous principal and never read the body, so an
        // unauthenticated caller must not make the server inflate one (`TRA-100`). Drop it.
        discard_unread_req_body(req);
    } else if let Some(err_resp) = decompress_req_body_in_place(req, policy) {
        return err_resp;
    }
    crate::server::routes::handle_authenticated_request_with_replica_guard(
        target_db, req, principal,
    )
}

/// Select by installed Raft checkpoint. A manifest epoch may advance on compaction
/// without applying a log entry. Untagged, non-replicated mounts retain their configured ID.
pub fn reader_replica(id: usize, group: &ReaderGroup) -> Option<&TrajectDb> {
    select_reader_replica(id, &group.replicas, group.require_checkpoint).map(|(db, _)| db)
}

/// Age in milliseconds, measured at `now_ns`, of a reader checkpoint whose writer had applied
/// every committed entry by `captured_ns`; `None` when the writer recorded no time. A time ahead
/// of the local clock counts as age 0.
pub(crate) fn checkpoint_age_ms(captured_ns: u64, now_ns: u64) -> Option<u64> {
    if captured_ns == 0 {
        None
    } else {
        Some(now_ns.saturating_sub(captured_ns) / 1_000_000)
    }
}

/// JSON fields, each with a leading comma, that a ready `/readyz` answer for `db` appends to its
/// object: `"span_ingest":"disabled"` and `"span_ingest_reason"` while the writer refuses every
/// main WAL append because its database key ring is vault-only. The node stays ready, because
/// reads and stores that do not use the main WAL keep working. Empty otherwise, so the usual
/// answer is unchanged.
pub fn db_ready_extra_fields(db: &TrajectDb) -> String {
    match db.main_wal_writes_disabled_reason() {
        Some(reason) => format!(
            r#","span_ingest":"disabled","span_ingest_reason":{}"#,
            crate::codec::json::JsonValue::String(reason.to_string()).to_canonical_string()
        ),
        None => String::new(),
    }
}

/// Why `db` should report `/readyz` not ready, besides draining and startup: a degraded audit
/// ledger, missing/truncated referenced span chunk files, or saved OIDC settings that have kept
/// failing to reload on a read-only node.
pub fn db_not_ready_reason(db: &TrajectDb) -> Option<String> {
    if let Some(problem) = db.audit_logger().checkpoint_problem() {
        return Some(format!("audit ledger degraded: {problem}"));
    }
    if let Some(chunk_err) = db.span_chunks_not_ready_reason() {
        return Some(chunk_err);
    }
    db.oidc_settings_reload_degraded().then(|| {
        "saved OIDC settings could not be reloaded; the settings in force are kept".to_string()
    })
}

/// [`db_not_ready_reason`] for every mount of a stateless reader, naming the first logical shard
/// (the `X-TrajectDB-Target-Shard` id) that has a problem. Every shard runs its own manifest
/// tailer and audit ledger, so a problem on any of them makes the reader not ready.
pub fn reader_groups_not_ready_reason(groups: &ReaderGroups, ids: &[usize]) -> Option<String> {
    ids.iter().find_map(|id| {
        groups.get(id)?.replicas.iter().find_map(|db| {
            db_not_ready_reason(db).map(|reason| format!("shard {id}: {reason}"))
        })
    })
}

fn select_reader_replica(
    id: usize,
    replicas: &[Arc<TrajectDb>],
    require_checkpoint: bool,
) -> Option<(&TrajectDb, Option<RaftCheckpoint>)> {
    replicas
        .iter()
        .filter_map(|db| match db.reader_checkpoint() {
            ReaderCheckpoint::Published(cp) if cp.shard_id as usize == id => {
                Some((db.as_ref(), Some(cp)))
            }
            ReaderCheckpoint::Untagged if !require_checkpoint && replicas.len() == 1 => {
                Some((db.as_ref(), None))
            }
            _ => None,
        })
        .max_by_key(|(_, cp)| cp.map(|c| c.applied_index))
}

fn dispatch_reader_request<T>(
    default_db: &TrajectDb,
    shard_dbs: Option<&HashMap<usize, T>>,
    req: &HttpRequest,
    policy: &HttpSecurityPolicy,
    replicas: impl Fn(&T) -> (&[Arc<TrajectDb>], bool),
) -> HttpResponse {
    let mut cloned = req.clone();
    dispatch_reader_request_auth_then_decompress(default_db, shard_dbs, &mut cloned, policy, replicas)
}

fn dispatch_reader_request_auth_then_decompress<T>(
    default_db: &TrajectDb,
    shard_dbs: Option<&HashMap<usize, T>>,
    req: &mut HttpRequest,
    policy: &HttpSecurityPolicy,
    replicas: impl Fn(&T) -> (&[Arc<TrajectDb>], bool),
) -> HttpResponse {
    let Some(map) = shard_dbs else {
        return handle_request_auth_then_decompress(default_db, req, policy);
    };
    // The handler matches the decoded parameter name (`%71uery=` is `query=`).
    let has_query_param =
        || crate::server::routes::parse_query_param(&req.query, "query").is_some();
    let is_clickhouse_sql = req.path == "/"
        && (req.method == "POST"
            || (req.method == "GET"
                && (req
                    .query
                    .split('&')
                    .any(|kv| kv.starts_with("query=") || kv == "query")
                    || has_query_param())));
    let is_public_probe = req.method == "GET"
        && !is_clickhouse_sql
        && matches!(
            req.path.as_str(),
            "/health" | "/healthz" | "/readyz" | "/ping" | "/metrics"
        );

    let target = req.headers.get("x-trajectdb-target-shard").cloned();
    let singleton_ui = map.len() == 1
        && req.method == "GET"
        && !is_clickhouse_sql
        && matches!(req.path.as_str(), "/" | "/ui" | "/index.html" | "/favicon.ico");
    if target.is_none() && (is_public_probe || singleton_ui) {
        return handle_request_auth_then_decompress(default_db, req, policy);
    }

    let parsed = target.as_deref().and_then(|raw| {
        let trimmed = raw.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        trimmed.parse::<usize>().ok()
    });
    let mounted = if target.is_none() && map.len() == 1 {
        map.iter().next()
    } else {
        parsed.and_then(|id| map.get_key_value(&id))
    };
    let selected = mounted.and_then(|(&id, mounts)| {
        let (dbs, require_checkpoint) = replicas(mounts);
        select_reader_replica(id, dbs, require_checkpoint).map(|(db, cp)| (id, db, cp))
    });

    // On a singleton the normal protected route authenticates this same DB. Keep the
    // pre-check for routing errors, targeted UI paths and cross-mount dispatch.
    let auth_on_route = map.len() == 1
        && !singleton_ui
        && selected.is_some_and(|(_, db, _)| Arc::ptr_eq(&db.inner, &default_db.inner));
    if !is_public_probe && !auth_on_route && default_db.requires_auth() {
        let supplied = crate::server::routes::extract_supplied_api_key(req, is_clickhouse_sql);
        if let Err(auth_err) = default_db.authenticate_http_bearer(supplied.as_deref()) {
            return match auth_err {
                crate::engine::HttpAuthFailure::Unauthorized(msg) => {
                    HttpResponse::error_json(401, &msg)
                }
                crate::engine::HttpAuthFailure::Forbidden(msg) => {
                    HttpResponse::error_json(403, &msg)
                }
                crate::engine::HttpAuthFailure::Unavailable(msg) => {
                    HttpResponse::error_json(503, &msg)
                }
            };
        }
    }

    if let Some((id, db, checkpoint)) = selected {
        let response = handle_request_auth_then_decompress(db, req, policy);
        // Stamp shard ownership and Multi-Raft checkpoint freshness headers on 2xx replies and on
        // mounted-shard application 400/404 replies (excluding auth 401/403 and 5xx) so a
        // coordinator enforcing `readers_only` + `reader_max_staleness_ms` can verify freshness
        // before propagating an application 400/404.
        if !((200..300).contains(&response.status) || matches!(response.status, 400 | 404)) {
            return response;
        }
        if let Some(cp) = checkpoint {
            let response = response
                .with_header("X-TrajectDB-Served-Shard", cp.shard_id.to_string())
                .with_header("X-TrajectDB-Raft-Index", cp.applied_index.to_string());
            // How long ago the writer had applied every committed entry this checkpoint holds.
            // Absent when the writer did not record it (an earlier release, or no caught-up pass).
            return match checkpoint_age_ms(cp.captured_ns, crate::model::ids::now_unix_nanos()) {
                Some(age_ms) => {
                    response.with_header("X-TrajectDB-Checkpoint-Age-Ms", age_ms.to_string())
                }
                None => response,
            };
        }
        return response.with_header("X-TrajectDB-Served-Shard", id.to_string());
    }
    if mounted.is_some() {
        // This is a shard miss, not a pod outage. A 503 would eject all healthy groups too.
        return HttpResponse::error_json(404, "no published replica for the configured shard");
    }
    if let Some(shard_id) = parsed {
        return HttpResponse::error_json(
            404,
            &format!("target shard {shard_id} is not mounted on this reader"),
        );
    }
    if let Some(raw_shard) = target {
        return HttpResponse::error_json(
            400,
            &format!("invalid X-TrajectDB-Target-Shard header '{raw_shard}'"),
        );
    }
    if map.is_empty() {
        return HttpResponse::error_json(404, "no shards are mounted on this reader");
    }
    HttpResponse::error_json(
        400,
        "missing required X-TrajectDB-Target-Shard header on multi-shard reader",
    )
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn handle_connection_fair_unix(
    mut conn: KeepAliveConn,
    db: &TrajectDb,
    shard_dbs: Option<&ReaderGroups>,
    shutdown: &AtomicBool,
    draining: &AtomicBool,
    rate_limiter: Option<&RateLimiter>,
    policy: &HttpSecurityPolicy,
    origin_policy: &HttpOriginPolicy,
    work_queue: &WorkQueue,
    keepalive_mux: &KeepAliveMux,
) {
    loop {
        let keep_alive = serve_single_http_request(
            &mut conn,
            db,
            shard_dbs,
            shutdown,
            draining,
            rate_limiter,
            policy,
            origin_policy,
            Duration::from_secs(HEADER_DEADLINE_SECS),
        );
        if !keep_alive {
            return;
        }
        // If a pipelined next request is already buffered in userspace (`BufReader` or `rustls`),
        // serve it right away when no other work is queued, or yield fairly to the back of the
        // FIFO work queue when other clients are waiting!
        let has_buffered = !conn.reader.buffer().is_empty()
            || conn.reader.get_mut().has_pending_tls_plaintext();
        if has_buffered {
            if work_queue.is_empty() {
                continue;
            }
            work_queue.push_ready(conn);
            return;
        }
        // Release this worker immediately and park the idle keep-alive socket in the `poll(2)`
        // multiplexer so idle clients NEVER pin worker threads.
        keepalive_mux.park(conn);
        return;
    }
}

/// How long a worker waits for the next request line on a connection when there is no Unix
/// readiness reactor (`handle_connection_non_unix` and the coordinator's non-Unix handler).
/// A new connection gets the header deadline. Between keep-alive requests the worker waits at
/// most 500 ms (25 ms when other connections are queued) and then closes the connection, so an
/// idle client never holds a worker for long. `KEEPALIVE_IDLE_TIMEOUT`, which `KeepAliveMux`
/// enforces on Unix, also bounds the total idle time since the last response (`idle_since`),
/// including time spent queued after `WorkQueue::push_ready`; once it has passed, the worker
/// waits 1 ms, so it only takes a request that has already arrived.
#[cfg(not(unix))]
pub(crate) fn non_unix_first_line_timeout(conn: &KeepAliveConn, work_queue: &WorkQueue) -> Duration {
    if conn.requests_served == 0 {
        return Duration::from_secs(HEADER_DEADLINE_SECS);
    }
    let slice = if work_queue.is_empty() {
        Duration::from_millis(500)
    } else {
        Duration::from_millis(25)
    };
    let idle_left = KEEPALIVE_IDLE_TIMEOUT.saturating_sub(conn.idle_since.elapsed());
    slice.min(idle_left).max(Duration::from_millis(1))
}

#[cfg(not(unix))]
#[allow(clippy::too_many_arguments)]
fn handle_connection_non_unix(
    mut conn: KeepAliveConn,
    db: &TrajectDb,
    shard_dbs: Option<&ReaderGroups>,
    shutdown: &AtomicBool,
    draining: &AtomicBool,
    rate_limiter: Option<&RateLimiter>,
    policy: &HttpSecurityPolicy,
    origin_policy: &HttpOriginPolicy,
    work_queue: &WorkQueue,
) {
    loop {
        let first_line_timeout = non_unix_first_line_timeout(&conn, work_queue);
        let keep_alive = serve_single_http_request(
            &mut conn,
            db,
            shard_dbs,
            shutdown,
            draining,
            rate_limiter,
            policy,
            origin_policy,
            first_line_timeout,
        );
        if !keep_alive {
            return;
        }
        // The connection is idle from here until its next request (see
        // `non_unix_first_line_timeout`).
        conn.idle_since = Instant::now();
        if !work_queue.is_empty() {
            work_queue.push_ready(conn);
            return;
        }
    }
}

/// Serve a single HTTP/1.1 request on `conn`. Returns `true` iff the connection remains healthy
/// and eligible for HTTP/1.1 Keep-Alive reuse.
#[allow(clippy::too_many_arguments)]
fn serve_single_http_request(
    conn: &mut KeepAliveConn,
    db: &TrajectDb,
    shard_dbs: Option<&ReaderGroups>,
    shutdown: &AtomicBool,
    draining: &AtomicBool,
    rate_limiter: Option<&RateLimiter>,
    policy: &HttpSecurityPolicy,
    origin_policy: &HttpOriginPolicy,
    first_line_timeout: Duration,
) -> bool {
    if shutdown.load(Ordering::Acquire) || conn.requests_served >= MAX_KEEPALIVE_REQUESTS {
        return false;
    }
    let is_keepalive_idle = conn.requests_served > 0;

    // Read HTTP headers & raw body WITHOUT decompressing yet so rate limiting (when enabled)
    // and authentication both execute BEFORE any Content-Encoding decompression CPU/RAM is spent!
    let parsed = match read_http_request_from_reader_raw(
        &mut conn.reader,
        first_line_timeout,
        is_keepalive_idle,
    ) {
        Ok(Some(p)) => p,
        Ok(None) => return false, // clean EOF or idle keep-alive close
        Err((status, msg)) => {
            let err_resp = HttpResponse::error_json(status, &msg);
            let _ = write_http_response(conn.reader.get_mut(), err_resp, false, None);
            close_http_error_conn(conn.reader.get_mut());
            return false;
        }
    };
    conn.requests_served += 1;

    let mut req = parsed.req;
    conn.note_request(&req);
    let peer_ip = conn.peer_ip.as_str();
    // Strip internal Dremel coordinator headers at the HTTP listener edge on all public routes
    // and on any unauthenticated external caller to `/api/v1/internal/dremel/query`.
    let is_internal_dremel_path =
        req.method == "POST" && req.path.trim_end_matches('/') == "/api/v1/internal/dremel/query";
    let is_iceberg_commit_path =
        crate::cluster::multi_raft::is_iceberg_commit_table_http_write(&req.method, &req.path);
    let iceberg_legacy_allowed = is_iceberg_commit_path
        && policy.internal_peer_token.is_some()
        && internal_dremel_peer_authenticated(&req, policy);
    if !iceberg_legacy_allowed {
        req.headers
            .remove(crate::cluster::multi_raft::ICEBERG_LEGACY_COMMIT_HEADER);
    }
    if !is_internal_dremel_path {
        req.headers.remove("x-trajectdb-internal-dremel");
        req.headers.remove("x-trajectdb-cluster-token");
    } else {
        let peer_is_loopback = peer_ip
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
        let edge_allowed = if policy.internal_peer_token.is_some() {
            internal_dremel_peer_authenticated(&req, policy)
        } else if policy.require_client_auth {
            true
        } else {
            peer_is_loopback
        };
        if !edge_allowed {
            req.headers.remove("x-trajectdb-internal-dremel");
            req.headers.remove("x-trajectdb-cluster-token");
        }
    }
    let client_wants_keepalive = parsed.keep_alive
        && !shutdown.load(Ordering::Acquire)
        && !draining.load(Ordering::Acquire)
        && conn.requests_served < MAX_KEEPALIVE_REQUESTS;

    // Enforce Origin (CSRF / cross-origin) and loopback Host (DNS-rebinding) validation in
    // EVERY auth mode BEFORE `OPTIONS` and BEFORE route dispatch (`TRA-52`).
    let (mut resp, origin_validated, cors_allow_origin) = match origin_policy.validate_request(&req) {
        Err(err_resp) => (err_resp, false, None),
        Ok(allowed_origin) => {
            // Check /readyz drain status immediately
            let track_latency = is_query_http_request(&req);
            let req_start = if track_latency {
                Some(Instant::now())
            } else {
                None
            };
            let resp = if req.path == "/readyz" && draining.load(Ordering::Acquire) {
                HttpResponse::error_json(503, "server draining for graceful shutdown")
                    .with_header("Retry-After", "5")
            } else if req.path == "/readyz" && db.is_multi_raft_apply_halted() {
                HttpResponse::error_json(
                    503,
                    &crate::cluster::multi_raft::apply_halted_readiness_message(db),
                )
            } else if req.path == "/readyz"
                && let Some(reason) = db_not_ready_reason(db)
            {
                HttpResponse::error_json(503, &format!("not ready: {reason}"))
            } else if req.path == "/readyz"
                && let Some(reason) = db.write_fault_reason()
            {
                HttpResponse::error_json(503, &format!("not ready: writes refused: {reason}"))
                    .with_header("Retry-After", "10")
            } else if req.method == "OPTIONS" {
                HttpResponse::empty(204)
            } else {
                // Only bodiless liveness/readiness probes (GET/HEAD) skip the limiter; POST and
                // other methods on these paths are authenticated requests and are limited.
                let is_exempt_probe = matches!(req.method.as_str(), "GET" | "HEAD")
                    && matches!(req.path.as_str(), "/health" | "/healthz" | "/readyz");
                let rate_limit_resp = if let Some(rl) = rate_limiter
                    && !is_exempt_probe
                {
                    // Key rate limiter by authenticated principal ONLY when verified; unauthenticated
                    // or garbage headers fall back strictly to `peer_ip` so header rotation cannot bypass limits!
                    // The handler matches the decoded parameter name (`%71uery=` is `query=`).
                    let has_query_param =
                        || crate::server::routes::parse_query_param(&req.query, "query").is_some();
                    let is_clickhouse_sql = req.path == "/"
                        && (req.method == "POST"
                            || (req.method == "GET"
                                && (req
                                    .query
                                    .split('&')
                                    .any(|kv| kv.starts_with("query=") || kv == "query")
                                    || has_query_param())));
                    let supplied =
                        crate::server::routes::extract_supplied_api_key(&req, is_clickhouse_sql);
                    let rl_key_owned: String = db
                        .rate_limit_principal_key(supplied.as_deref())
                        .unwrap_or_else(|| format!("ip:{peer_ip}"));
                    match rl.check(&rl_key_owned) {
                        Ok(()) => None,
                        Err(retry_secs) => Some(
                            HttpResponse::error_json(
                                429,
                                "rate limit exceeded; retry with exponential backoff",
                            )
                            .with_header("Retry-After", retry_secs.to_string()),
                        ),
                    }
                } else {
                    None
                };

                if let Some(rl_err) = rate_limit_resp {
                    rl_err
                } else {
                    // Authenticate BEFORE any `Content-Encoding` decompression on every protected
                    // path (including `POST /health` and regardless of rate-limiter settings), then
                    // decompress `req.body` by value to avoid a 96 MiB peak clone (`TRA-100`).
                    dispatch_reader_request_auth_then_decompress(
                        db,
                        shard_dbs,
                        &mut req,
                        policy,
                        |group| (group.replicas.as_slice(), group.require_checkpoint),
                    )
                }
            };

            if let Some(st) = req_start {
                record_query_duration(st.elapsed());
            }
            (resp, true, allowed_origin)
        }
    };

    resp.encode_otlp_error(&req);

    // Keep main listener `/metrics` in parity with `:8081 /metrics` (histogram + component_ready)
    if req.method == "GET"
        && req.path == "/metrics"
        && resp.status == 200
        && resp.stream.is_none()
    {
        if let Some(groups) = shard_dbs {
            let is_draining = draining.load(Ordering::Acquire);
            // Untargeted scrapes get every mount, including every replica of a logical shard.
            let all_mounts = groups.len() > 1 || groups.values().any(|g| g.replicas.len() > 1);
            if !req.headers.contains_key("x-trajectdb-target-shard") && all_mounts {
                let mut ids: Vec<_> = groups.keys().copied().collect();
                ids.sort_unstable();
                let prom = render_reader_groups_prometheus_metrics(groups, &ids, is_draining);
                resp.body = prom.into_bytes();
            } else if let Ok(mut text) = String::from_utf8(std::mem::take(&mut resp.body)) {
                append_server_prometheus_metrics_with_role(&mut text, is_draining, "reader");
                resp.body = text.into_bytes();
            }
        } else if let Ok(mut text) = String::from_utf8(std::mem::take(&mut resp.body)) {
            append_server_prometheus_metrics(&mut text, draining.load(Ordering::Acquire));
            resp.body = text.into_bytes();
        }
    }

    // Optional HTTP response compression (`Accept-Encoding: gzip | zstd` or `?enable_http_compression=1`)
    if req.method != "HEAD"
        && let Some(enc) = negotiate_response_encoding(
            req.headers.get("accept-encoding").map(String::as_str),
            &req.query,
        )
    {
        maybe_compress_http_response(&mut resp, enc);
    }

    let cors_origin = if origin_validated {
        cors_allow_origin.as_deref().or_else(|| {
            allowed_cors_origin_with_policy(
                req.headers.get("origin").map(String::as_str),
                req.headers.get("host").map(String::as_str),
                !db.requires_auth(),
                policy,
            )
        })
    } else {
        None
    };
    if write_http_response_with_cors(
        conn.reader.get_mut(),
        resp,
        client_wants_keepalive,
        cors_origin,
    )
    .is_err()
    {
        return false;
    }
    client_wants_keepalive
}

/// Validate that an HTTP `Host` header targets loopback (`localhost[:port]`, `127.0.0.1[:port]`,
/// `[::1][:port]`). Rejects DNS-rebinding hosts, subdomains like `localhost.evil.example`,
/// whitespace, userinfo, and CR/LF injection.
pub(crate) fn is_loopback_host(host_hdr: &str) -> bool {
    let trimmed = host_hdr.trim();
    if trimmed.is_empty()
        || trimmed.contains(['/', '?', '#', '@', '\r', '\n'])
        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
    {
        return false;
    }
    let port_opt = if let Some(after_v6) = trimmed.strip_prefix("[::1]") {
        if after_v6.is_empty() {
            None
        } else if let Some(p) = after_v6.strip_prefix(':') {
            Some(p)
        } else {
            return false;
        }
    } else {
        let (host, port) = match trimmed.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (trimmed, None),
        };
        if !host.eq_ignore_ascii_case("localhost") && host != "127.0.0.1" {
            return false;
        }
        port
    };
    if let Some(p) = port_opt {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if p.parse::<u16>().ok().filter(|&v| v > 0).is_none() {
            return false;
        }
    }
    true
}

fn effective_port(scheme: &str, explicit_port: Option<u16>) -> u16 {
    explicit_port.unwrap_or(if scheme == "https" { 443 } else { 80 })
}

fn parse_authority_parts(authority: &str) -> Option<(&str, Option<u16>)> {
    if authority.is_empty()
        || authority.contains(['/', '?', '#', '@', '\r', '\n'])
        || authority.bytes().any(|b| b.is_ascii_whitespace())
    {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']')?;
        let host_inner = &rest[..close];
        if host_inner.is_empty() {
            return None;
        }
        let host = &authority[..=close + 1];
        let after = &rest[close + 1..];
        let port = if after.is_empty() {
            None
        } else {
            let p_str = after.strip_prefix(':')?;
            if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(p_str.parse::<u16>().ok().filter(|&v| v > 0)?)
        };
        return Some((host, port));
    }
    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if host.is_empty() || host.contains(':') {
        return None;
    }
    let port = if let Some(p_str) = port_opt {
        if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some(p_str.parse::<u16>().ok().filter(|&v| v > 0)?)
    } else {
        None
    };
    Some((host, port))
}

fn parse_origin_parts(origin: &str) -> Option<(&'static str, &str, Option<u16>)> {
    let trimmed = origin.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("null")
        || trimmed == "*"
        || trimmed.contains(['\r', '\n'])
        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
    {
        return None;
    }
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else {
        let r = trimmed.strip_prefix("https://")?;
        ("https", r)
    };
    let (host, port) = parse_authority_parts(rest)?;
    Some((scheme, host, port))
}

fn origins_match(a: &str, b: &str) -> bool {
    let Some((sa, ha, pa)) = parse_origin_parts(a) else {
        return false;
    };
    let Some((sb, hb, pb)) = parse_origin_parts(b) else {
        return false;
    };
    sa == sb
        && ha.eq_ignore_ascii_case(hb)
        && effective_port(sa, pa) == effective_port(sb, pb)
}

pub(crate) fn is_explicitly_allowed_cors_origin_with_policy(
    origin: &str,
    policy: &HttpSecurityPolicy,
) -> bool {
    let orig = origin.trim();
    if parse_origin_parts(orig).is_none() {
        return false;
    }
    for entry in &policy.cors_allow_origins {
        let e = entry.trim();
        if !e.is_empty() && e != "*" && !e.contains(['\r', '\n']) && origins_match(e, orig) {
            return true;
        }
    }
    for env_key in ["TRAJECTDB_CORS_ALLOW_ORIGINS", "TRAJECTDB_CORS_ALLOW_ORIGIN"] {
        if let Ok(allowlist) = std::env::var(env_key) {
            for entry in allowlist
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "*")
            {
                if !entry.contains(['\r', '\n']) && origins_match(entry, orig) {
                    return true;
                }
            }
        }
    }
    false
}

fn host_matches_allowlist_entry(req_host: &str, req_port: Option<u16>, entry: &str) -> bool {
    let trimmed = entry.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed.contains(['\r', '\n']) {
        return false;
    }
    let Some((allowed_host, allowed_port)) = parse_host_header(trimmed) else {
        return false;
    };
    allowed_host == req_host && (allowed_port.is_none() || allowed_port == req_port)
}

fn is_explicitly_allowed_host_with_policy(host_hdr: &str, policy: &HttpSecurityPolicy) -> bool {
    let host = host_hdr.trim();
    if host.is_empty() || host.contains(['\r', '\n']) {
        return false;
    }
    let Some((req_host, req_port)) = parse_host_header(host) else {
        return false;
    };
    if policy
        .allowed_hosts
        .iter()
        .any(|entry| host_matches_allowlist_entry(&req_host, req_port, entry))
    {
        return true;
    }
    if let Ok(allowlist) = std::env::var("TRAJECTDB_ALLOWED_HOSTS") {
        for entry in allowlist.split(',') {
            if host_matches_allowlist_entry(&req_host, req_port, entry) {
                return true;
            }
        }
    }
    false
}

fn is_explicitly_allowed_host(host_hdr: &str) -> bool {
    is_explicitly_allowed_host_with_policy(host_hdr, &HttpSecurityPolicy::default())
}

fn is_same_origin_with_host(origin: &str, host_hdr: &str) -> bool {
    let Some((scheme, o_host, o_port)) = parse_origin_parts(origin) else {
        return false;
    };
    let Some((h_host, h_port)) = parse_authority_parts(host_hdr.trim()) else {
        return false;
    };
    o_host.eq_ignore_ascii_case(h_host)
        && effective_port(scheme, o_port) == effective_port(scheme, h_port)
}

/// Strictly verify that `origin` matches the server's OWN serving origin (`scheme://host:port`),
/// never trusting arbitrary other loopback ports (e.g. `http://localhost:8000` or
/// `http://127.0.0.1:8000` targeting a server bound on port `4318`).
fn is_serving_same_origin(
    origin: &str,
    host_hdr: Option<&str>,
    serving_port: Option<u16>,
    use_tls: bool,
) -> bool {
    let Some((scheme, o_host, o_port)) = parse_origin_parts(origin) else {
        return false;
    };
    let Some(raw_host) = host_hdr.map(str::trim).filter(|h| !h.is_empty()) else {
        return false;
    };
    let Some((h_host, h_port)) = parse_authority_parts(raw_host) else {
        return false;
    };
    let o_eff = effective_port(scheme, o_port);
    let h_eff = effective_port(scheme, h_port);
    if !o_host.eq_ignore_ascii_case(h_host) || o_eff != h_eff {
        return false;
    }
    if let Some(sp) = serving_port {
        let expected_scheme = if use_tls { "https" } else { "http" };
        if scheme != expected_scheme || o_eff != sp {
            return false;
        }
    }
    true
}

/// Returns true iff a browser-Origin state-changing request carries either a non-CORS-safelisted
/// `Content-Type` (such as `application/json`, `application/x-protobuf`, etc. — NOT `text/plain`,
/// `application/x-www-form-urlencoded`, or `multipart/form-data`) OR an explicit non-safelisted
/// client header (`X-Requested-With`, `X-TrajectDB-CSRF`, `Authorization`, `X-API-Key`, etc.).
/// Reverse-proxy headers (`X-Forwarded-*`, `X-Real-IP`) are intentionally excluded.
fn has_non_simple_browser_write_proof(req: &HttpRequest) -> bool {
    let has_non_simple_ct = req.headers.get("content-type").is_some_and(|ct| {
        let essence = ct
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        !essence.is_empty()
            && !matches!(
                essence.as_str(),
                "text/plain" | "application/x-www-form-urlencoded" | "multipart/form-data"
            )
    });
    if has_non_simple_ct {
        return true;
    }
    req.headers.iter().any(|(k, v)| {
        !v.trim().is_empty()
            && matches!(
                k.as_str(),
                "x-requested-with"
                    | "x-trajectdb-csrf"
                    | "x-csrf-token"
                    | "x-api-key"
                    | "x-clickhouse-user"
                    | "x-clickhouse-key"
                    | "x-clickhouse-format"
                    | "x-trajectdb-target-shard"
                    | "authorization"
                    | "idempotency-key"
            )
    })
}

/// Enforce browser cross-origin request protection (`Origin`, `Sec-Fetch-Site`, `Sec-Fetch-Mode`,
/// non-simple write proof, and DNS-rebinding `Host` validation) across all non-probe HTTP routes
/// and SQL endpoints.
///
/// In unauthenticated loopback mode (`requires_auth == false`), arbitrary loopback origins on
/// other ports (e.g. `http://localhost:8000` or `http://127.0.0.1:8000`) are REJECTED alongside
/// private-LAN and external origins: ONLY the exact serving origin and explicit
/// `--cors-allow-origin` / `TRAJECTDB_CORS_ALLOW_ORIGINS` allowlist origins are trusted.
/// Non-browser loopback clients (curl/SDK/CLI sending no `Origin`/`Sec-Fetch-*`) are unaffected.
pub(crate) fn check_cross_site_request_with_policy(
    req: &HttpRequest,
    requires_auth: bool,
    is_health_or_metrics_probe: bool,
    is_public_ui: bool,
    policy: &HttpSecurityPolicy,
) -> std::result::Result<(), String> {
    let host_opt = req.headers.get("host").map(String::as_str);

    // 1. Host header validation in unauthenticated mode: reject non-loopback `Host` headers
    //    on all routes except K8s health/metrics probes unless peer-authenticated (API key/OIDC,
    //    mutual TLS client certificate, or verified internal cluster peer token) or explicitly
    //    allowlisted via `--allowed-hosts` / `TRAJECTDB_ALLOWED_HOSTS`.
    let is_peer_authenticated =
        requires_auth || policy.require_client_auth || internal_dremel_peer_authenticated(req, policy);
    if !is_peer_authenticated
        && !is_health_or_metrics_probe
        && let Some(host) = host_opt
        && !host.trim().is_empty()
        && !is_loopback_host(host)
        && !is_explicitly_allowed_host_with_policy(host, policy)
    {
        return Err(
            "forbidden: non-loopback Host header rejected in unauthenticated loopback mode"
                .to_string(),
        );
    }

    // Read-only health/metrics probes and top-level static UI navigation do not leak/mutate DB data.
    if is_health_or_metrics_probe || is_public_ui {
        return Ok(());
    }

    let origin_opt = req.headers.get("origin").map(String::as_str);
    let explicitly_allowed =
        origin_opt.is_some_and(|o| is_explicitly_allowed_cors_origin_with_policy(o, policy));

    // 2. Reject `Sec-Fetch-Site: cross-site` AND `Sec-Fetch-Site: same-site` (a different port on
    //    `localhost` / `127.0.0.1` is same-site but cross-origin!) unless the request carries an
    //    explicitly allowlisted `Origin` from `--cors-allow-origin` / `TRAJECTDB_CORS_ALLOW_ORIGINS`.
    if let Some(sfs_raw) = req.headers.get("sec-fetch-site").map(String::as_str) {
        let sfs = sfs_raw.trim().to_ascii_lowercase();
        if (sfs == "cross-site" || sfs == "same-site") && !explicitly_allowed {
            return Err(format!(
                "forbidden: cross-origin browser request blocked (Sec-Fetch-Site: {sfs})"
            ));
        }
    }

    // 3. Validate `Origin` header whenever present on data/API/SQL routes: reject `null`,
    //    external/private-LAN origins, and unrelated loopback origins on other ports unless
    //    explicitly allowlisted or matching the exact serving origin.
    if let Some(orig) = origin_opt {
        let trimmed = orig.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
            return Err("forbidden: cross-site request with null/empty Origin rejected".to_string());
        }
        let origin_permitted = if explicitly_allowed {
            true
        } else if !requires_auth {
            is_serving_same_origin(trimmed, host_opt, policy.serving_port, policy.use_tls)
        } else {
            host_opt.is_some_and(|h| is_same_origin_with_host(trimmed, h))
        };
        if !origin_permitted {
            return Err(format!(
                "forbidden: cross-origin request from disallowed Origin '{trimmed}' rejected"
            ));
        }
    }

    // 4. Defense-in-depth on state-changing browser writes.
    check_browser_write_proof(req, explicitly_allowed)
}

/// Defense-in-depth on state-changing browser writes, shared by standalone nodes and the
/// coordinator. Call it only after the `Origin` header, when present, has been accepted.
///
/// A request whose method is not `GET`, `HEAD` or `OPTIONS` is refused when it carries
/// `Sec-Fetch-Mode: no-cors`, or when it carries `Origin` without a non-simple `Content-Type`
/// (e.g. `application/json`) or custom header. A same-origin `POST /` with no query string whose
/// body parses as a read-only SQL statement passes. `explicitly_allowed` is true when `Origin`
/// matched the operator allow-list; the read-only exception then does not apply.
pub(crate) fn check_browser_write_proof(
    req: &HttpRequest,
    explicitly_allowed: bool,
) -> std::result::Result<(), String> {
    let is_state_changing = !matches!(req.method.as_str(), "GET" | "HEAD" | "OPTIONS");
    if !is_state_changing {
        return Ok(());
    }
    if let Some(sfm) = req.headers.get("sec-fetch-mode").map(String::as_str)
        && sfm.trim().eq_ignore_ascii_case("no-cors")
    {
        return Err("forbidden: no-cors state-changing browser request rejected".to_string());
    }
    if req.headers.contains_key("origin") && !has_non_simple_browser_write_proof(req) {
        let is_same_origin_readonly_sql = !explicitly_allowed
            && req.method == "POST"
            && req.path == "/"
            && req.query.trim().is_empty()
            && std::str::from_utf8(&req.body)
                .ok()
                .and_then(|s| crate::query::parser::parse_query(s).ok())
                .is_some_and(|stmt| crate::query::executor::is_read_only_sql_stmt(&stmt));
        if !is_same_origin_readonly_sql {
            return Err(
                "forbidden: browser-Origin write requires non-simple Content-Type (e.g. application/json) or custom header (e.g. X-Requested-With)"
                    .to_string(),
            );
        }
    }
    Ok(())
}

/// Resolve the `Access-Control-Allow-Origin` value to echo for a request.
/// Never returns wildcard `*` and NEVER echoes arbitrary `http://localhost:<other-port>` origins:
/// only explicitly allowlisted origins (`--cors-allow-origin` / `TRAJECTDB_CORS_ALLOW_ORIGINS`)
/// or the exact serving same-origin (in unauthenticated loopback mode) are permitted.
pub(crate) fn allowed_cors_origin_with_policy<'a>(
    request_origin: Option<&'a str>,
    request_host: Option<&str>,
    allow_same_origin_loopback: bool,
    policy: &HttpSecurityPolicy,
) -> Option<&'a str> {
    let orig = request_origin?.trim();
    parse_origin_parts(orig)?;
    if is_explicitly_allowed_cors_origin_with_policy(orig, policy) {
        return Some(orig);
    }
    if allow_same_origin_loopback
        && request_host.is_some_and(|h| is_loopback_host(h) || is_explicitly_allowed_host(h))
        && is_serving_same_origin(orig, request_host, policy.serving_port, policy.use_tls)
    {
        return Some(orig);
    }
    None
}

pub(crate) fn write_http_response(
    stream: &mut MaybeTlsStream,
    resp: HttpResponse,
    keep_alive: bool,
    cors_allow_origin: Option<&str>,
) -> std::io::Result<()> {
    // Never emit wildcard `Access-Control-Allow-Origin: *` without a validated request Origin.
    write_http_response_with_cors(stream, resp, keep_alive, cors_allow_origin)
}

pub(crate) fn write_http_response_with_cors(
    stream: &mut MaybeTlsStream,
    mut resp: HttpResponse,
    keep_alive: bool,
    cors_origin: Option<&str>,
) -> std::io::Result<()> {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let cors_hdrs = if let Some(origin) = cors_origin {
        format!(
            "Access-Control-Allow-Origin: {origin}\r\n\
             Vary: Origin\r\n\
             Access-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\n\
             Access-Control-Allow-Headers: Content-Type, Authorization, X-API-Key, Idempotency-Key, X-Requested-With, X-TrajectDB-CSRF, X-ClickHouse-User, X-ClickHouse-Key, X-ClickHouse-Format\r\n"
        )
    } else {
        String::new()
    };
    let conn_hdr = if keep_alive {
        "Connection: keep-alive\r\nKeep-Alive: timeout=30, max=1000\r\n"
    } else {
        "Connection: close\r\n"
    };
    let mut extra = String::new();
    for (k, v) in &resp.extra_headers {
        extra.push_str(k);
        extra.push_str(": ");
        extra.push_str(v);
        extra.push_str("\r\n");
    }

    if let Some(chunk_iter) = resp.stream.take() {
        let head = format!(
            "HTTP/1.1 {} {}\r\n\
             Content-Type: {}\r\n\
             Transfer-Encoding: chunked\r\n\
             {extra}{cors_hdrs}{conn_hdr}\r\n",
            resp.status, resp.status_text, resp.content_type
        );
        stream.write_all(head.as_bytes())?;
        stream.flush()?;
        for chunk_res in chunk_iter {
            let chunk = match chunk_res {
                Ok(c) => c,
                Err(_) => {
                    // Abort stream cleanly (force connection close by returning Err)
                    return Err(std::io::Error::other("chunked stream producer error"));
                }
            };
            if chunk.is_empty() {
                continue;
            }
            let sz_hdr = format!("{:x}\r\n", chunk.len());
            stream.write_all(sz_hdr.as_bytes())?;
            stream.write_all(&chunk)?;
            stream.write_all(b"\r\n")?;
            stream.flush()?;
        }
        stream.write_all(b"0\r\n\r\n")?;
        stream.flush()?;
    } else {
        let head = format!(
            "HTTP/1.1 {} {}\r\n\
             Content-Type: {}\r\n\
             Content-Length: {}\r\n\
             {extra}{cors_hdrs}{conn_hdr}\r\n",
            resp.status,
            resp.status_text,
            resp.content_type,
            resp.body.len()
        );
        if resp.body.is_empty() {
            stream.write_all(head.as_bytes())?;
        } else if resp.body.len() <= 512 * 1024 {
            let mut frame = Vec::with_capacity(head.len() + resp.body.len());
            frame.extend_from_slice(head.as_bytes());
            frame.extend_from_slice(&resp.body);
            stream.write_all(&frame)?;
        } else {
            stream.write_all(head.as_bytes())?;
            stream.write_all(&resp.body)?;
        }
        stream.flush()?;
    }
    Ok(())
}

pub(crate) struct ParsedHttpRequest {
    pub(crate) req: HttpRequest,
    pub(crate) keep_alive: bool,
}

pub(crate) fn update_socket_deadline(stream: &MaybeTlsStream, deadline: Instant) -> std::io::Result<()> {
    let now = Instant::now();
    if now >= deadline {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "request deadline exceeded",
        ));
    }
    let rem = (deadline - now).max(Duration::from_millis(1));
    stream.set_read_timeout(Some(rem))?;
    Ok(())
}

pub(crate) fn read_bounded_line<R>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
    deadline: Instant,
) -> std::io::Result<String>
where
    R: Read + AsRef<MaybeTlsStream>,
{
    let mut buf = Vec::new();
    loop {
        update_socket_deadline(reader.get_ref().as_ref(), deadline)?;
        let available = reader.fill_buf()?;
        if available.is_empty() {
            break;
        }
        if let Some(nl) = available.iter().position(|&b| b == b'\n') {
            if buf.len() + nl + 1 > max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "HTTP header line too long",
                ));
            }
            buf.extend_from_slice(&available[..=nl]);
            reader.consume(nl + 1);
            break;
        }
        if buf.len() + available.len() > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP header line too long",
            ));
        }
        let len = available.len();
        buf.extend_from_slice(available);
        reader.consume(len);
    }
    String::from_utf8(buf).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "non-utf8 HTTP header")
    })
}

impl AsRef<MaybeTlsStream> for MaybeTlsStream {
    fn as_ref(&self) -> &MaybeTlsStream {
        self
    }
}

#[allow(dead_code)]
pub(crate) fn read_http_request_from_reader(
    reader: &mut BufReader<MaybeTlsStream>,
    first_line_timeout: Duration,
    is_keepalive_idle: bool,
) -> std::result::Result<Option<ParsedHttpRequest>, (u16, String)> {
    let Some(mut parsed) =
        read_http_request_from_reader_raw(reader, first_line_timeout, is_keepalive_idle)?
    else {
        return Ok(None);
    };
    parsed.req.decode_content_encoding()?;
    Ok(Some(parsed))
}

pub(crate) const MAX_HTTP_REQUEST_LINE_BYTES: usize = 8192;

/// After sending a `Connection: close` HTTP parse error (such as `414 URI Too Long` or `400 Bad
/// Request`) before the entire request was read, half-close the write side and drain a bounded
/// amount of any unread request bytes so closing the socket does not emit a TCP RST that could
/// race ahead of the error response.
pub(crate) fn close_http_error_conn(stream: &mut MaybeTlsStream) {
    if let MaybeTlsStream::Plain(s) = stream {
        let _ = s.shutdown(std::net::Shutdown::Write);
        let deadline = Instant::now() + Duration::from_millis(50);
        let mut scratch = [0u8; 4096];
        let mut drained = 0usize;
        while drained < 64 * 1024 {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if remaining.is_zero() {
                break;
            }
            let _ = s.set_read_timeout(Some(remaining.min(Duration::from_millis(20))));
            match s.read(&mut scratch) {
                Ok(0) | Err(_) => break,
                Ok(n) => drained += n,
            }
        }
    }
}

pub(crate) fn read_http_request_from_reader_raw(
    reader: &mut BufReader<MaybeTlsStream>,
    first_line_timeout: Duration,
    is_keepalive_idle: bool,
) -> std::result::Result<Option<ParsedHttpRequest>, (u16, String)> {
    let first_deadline = Instant::now() + first_line_timeout;
    let request_line = match read_bounded_line(reader, MAX_HTTP_REQUEST_LINE_BYTES, first_deadline) {
        Ok(line) => line,
        Err(ref e)
            if is_keepalive_idle
                && (e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::UnexpectedEof
                    || e.kind() == std::io::ErrorKind::ConnectionReset) =>
        {
            return Ok(None);
        }
        Err(e) => {
            if e.kind() == std::io::ErrorKind::TimedOut {
                return Err((408, "request header timeout".into()));
            }
            if e.kind() == std::io::ErrorKind::InvalidData {
                if e.to_string().contains("too long") {
                    return Err((
                        414,
                        format!(
                            "request URI exceeds {MAX_HTTP_REQUEST_LINE_BYTES}-byte (8 KiB) request-line limit; send large SQL queries in a POST body"
                        ),
                    ));
                }
                return Err((400, format!("malformed HTTP request line: {e}")));
            }
            return Ok(None);
        }
    };
    if request_line.is_empty() {
        return Ok(None);
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err((400, "malformed HTTP request line".into()));
    }
    let method = parts[0].to_ascii_uppercase();
    let raw_target = parts[1];
    let http_version = parts.get(2).copied().unwrap_or("HTTP/1.1");
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (raw_target.to_string(), String::new()),
    };
    // Reject non-canonical request paths (prevents `//v1/...`, `/./`, `/../`, or control-byte auth bypasses!)
    if !path.starts_with('/')
        || path.contains("//")
        || path.contains("/./")
        || path.contains("/../")
        || path.ends_with("/.")
        || path.ends_with("/..")
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err((400, "malformed or non-canonical HTTP request path".into()));
    }

    // Separate strict header deadline (10s)
    let hdr_deadline = Instant::now() + Duration::from_secs(HEADER_DEADLINE_SECS);
    let mut headers: HashMap<String, String> = HashMap::new();
    let mut seen_content_length: Option<usize> = None;
    let mut saw_transfer_encoding = false;

    let mut saw_header_end = false;
    for _ in 0..=128 {
        let line = read_bounded_line(reader, 8192, hdr_deadline)
            .map_err(|e| (400, format!("header read error: {e}")))?;
        if line.is_empty() {
            return Err((400, "unexpected EOF in HTTP headers".into()));
        }
        if line == "\r\n" || line == "\n" {
            saw_header_end = true;
            break;
        }
        let Some((k_raw, v_raw)) = line.split_once(':') else {
            return Err((400, "malformed HTTP header line missing ':'".into()));
        };
        // RFC 9112 §5.1: NO whitespace allowed inside or before ':' in field-name (smuggling defense!)
        if k_raw.is_empty() || k_raw.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
            return Err((400, "invalid whitespace/control char in HTTP header name".into()));
        }
        let k = k_raw.to_ascii_lowercase();
        let v = v_raw.trim().to_string();
        if k == "content-length" {
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err((400, "invalid Content-Length header".to_string()));
            }
            let cl = v
                .parse::<usize>()
                .map_err(|_| (400, "invalid Content-Length header".to_string()))?;
            if let Some(prev) = seen_content_length
                && prev != cl
            {
                return Err((
                    400,
                    "conflicting duplicate Content-Length headers rejected (smuggling defense)"
                        .into(),
                ));
            }
            seen_content_length = Some(cl);
            headers.insert(k, v);
        } else if k == "transfer-encoding" {
            saw_transfer_encoding = true;
            headers
                .entry(k)
                .and_modify(|existing| {
                    existing.push_str(", ");
                    existing.push_str(&v);
                })
                .or_insert(v);
        } else {
            // RFC 9110 §5.3: merge repeated headers instead of silently overwriting!
            headers
                .entry(k)
                .and_modify(|existing| {
                    existing.push_str(", ");
                    existing.push_str(&v);
                })
                .or_insert(v);
        }
    }
    if !saw_header_end {
        return Err((431, "too many HTTP headers".into()));
    }

    // RFC 9112 §6.3 request-smuggling defense: NEVER accept BOTH Content-Length AND Transfer-Encoding!
    if saw_transfer_encoding && seen_content_length.is_some() {
        return Err((
            400,
            "conflicting Transfer-Encoding and Content-Length headers rejected".into(),
        ));
    }
    // RFC 9112 §6.3: if Transfer-Encoding is present, ONLY exact final token "chunked" is supported!
    let is_valid_chunked = if saw_transfer_encoding {
        let tokens: Vec<String> = headers
            .get("transfer-encoding")
            .map(|v| {
                v.split(',')
                    .map(|t| t.trim().to_ascii_lowercase())
                    .filter(|t| !t.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        if tokens.as_slice() != ["chunked"] {
            return Err((
                400,
                "unsupported or malformed Transfer-Encoding header (only 'chunked' is accepted)"
                    .into(),
            ));
        }
        true
    } else {
        false
    };

    if let Some(cl) = seen_content_length
        && cl > MAX_BODY_BYTES
    {
        return Err((
            413,
            format!("request body exceeds {} MiB limit", MAX_BODY_BYTES / (1024 * 1024)),
        ));
    }

    // Honor `Expect: 100-continue` so curl / urllib3 / large media uploads don't stall for 1 second!
    if headers
        .get("expect")
        .is_some_and(|e| e.to_ascii_lowercase().contains("100-continue"))
    {
        let _ = reader.get_mut().write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = reader.get_mut().flush();
    }

    // Throughput-based body deadline (min 15s, up to 300s for large cross-region voice/video uploads!)
    let body_secs = seen_content_length
        .map(|cl| (cl / MIN_UPLOAD_BYTES_PER_SEC + 15) as u64)
        .unwrap_or(60)
        .clamp(15, MAX_BODY_DEADLINE_SECS);
    let body_deadline = Instant::now() + Duration::from_secs(body_secs);

    let mut body = Vec::new();
    if is_valid_chunked {
        loop {
            let sz_line = read_bounded_line(reader, 1024, body_deadline)
                .map_err(|e| (400, format!("chunked size read error: {e}")))?;
            let sz_hex = sz_line
                .trim_end_matches(&['\r', '\n'][..])
                .split(';')
                .next()
                .unwrap_or("")
                .trim_end_matches(&[' ', '\t'][..]);
            if sz_hex.is_empty() || !sz_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err((400, "malformed chunked size".to_string()));
            }
            let sz = usize::from_str_radix(sz_hex, 16)
                .map_err(|_| (400, "malformed chunked size".to_string()))?;
            if sz == 0 {
                // Consume optional trailing headers until empty line
                let mut saw_trailer_end = false;
                for _ in 0..=32 {
                    let tline = read_bounded_line(reader, 4096, body_deadline)
                        .map_err(|e| (400, format!("chunk trailer error: {e}")))?;
                    if tline.is_empty() {
                        return Err((400, "unexpected EOF in chunk trailers".into()));
                    }
                    if tline == "\r\n" || tline == "\n" {
                        saw_trailer_end = true;
                        break;
                    }
                }
                if !saw_trailer_end {
                    return Err((400, "too many chunk trailers".into()));
                }
                break;
            }
            let new_len = body
                .len()
                .checked_add(sz)
                .ok_or_else(|| (400, "chunked body overflow".to_string()))?;
            if new_len > MAX_BODY_BYTES {
                return Err((
                    413,
                    format!("chunked body exceeds {} MiB limit", MAX_BODY_BYTES / (1024 * 1024)),
                ));
            }
            read_exact_incremental_with_deadline(
                reader,
                &mut body,
                sz,
                body_deadline,
                "chunked body timeout",
                "chunk read error",
                "unexpected EOF in chunked body",
            )?;
            let mut crlf = [0u8; 2];
            update_socket_deadline(reader.get_ref(), body_deadline)
                .map_err(|_| (408, "chunked terminator timeout".to_string()))?;
            reader
                .read_exact(&mut crlf)
                .map_err(|e| (400, format!("chunk terminator read error: {e}")))?;
            if &crlf != b"\r\n" {
                return Err((400, "missing CRLF chunk terminator".into()));
            }
        }
    } else if let Some(cl) = seen_content_length {
        read_exact_incremental_with_deadline(
            reader,
            &mut body,
            cl,
            body_deadline,
            "request body timeout",
            "body read error",
            "unexpected EOF reading request body",
        )?;
    }

    let conn_hdr = headers
        .get("connection")
        .map(|v| v.to_ascii_lowercase())
        .unwrap_or_default();
    let keep_alive = if http_version.eq_ignore_ascii_case("HTTP/1.0") {
        conn_hdr.contains("keep-alive")
    } else {
        !conn_hdr.contains("close")
    };

    Ok(Some(ParsedHttpRequest {
        req: HttpRequest {
            method,
            path,
            query,
            headers,
            body,
        },
        keep_alive,
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpResponseEncoding {
    Gzip,
    Zstd,
}

impl HttpResponseEncoding {
    fn header_value(self) -> &'static str {
        match self {
            HttpResponseEncoding::Gzip => "gzip",
            HttpResponseEncoding::Zstd => "zstd",
        }
    }
}

fn read_decompressed_bounded<R: Read>(
    mut reader: R,
    remaining_budget: &mut usize,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, (u16, String)> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 32 * 1024];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if n > *remaining_budget {
                    return Err((
                        413,
                        format!(
                            "decompressed HTTP request body exceeds {} MiB cumulative limit",
                            max_bytes / (1024 * 1024)
                        ),
                    ));
                }
                *remaining_budget -= n;
                out.extend_from_slice(&chunk[..n]);
            }
            Err(e) => {
                return Err((400, format!("corrupt compressed HTTP request body: {e}")));
            }
        }
    }
    Ok(out)
}

fn parse_and_validate_content_encodings(
    content_encoding: &str,
) -> std::result::Result<Vec<String>, (u16, String)> {
    let encodings: Vec<String> = content_encoding
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if encodings.len() > 2 {
        return Err((400, "too many chained Content-Encoding layers (max 2)".into()));
    }
    // Validate every encoding token upfront so unknown encodings ALWAYS return 415 (even on empty bodies!)
    for enc in &encodings {
        if !matches!(
            enc.as_str(),
            "identity" | "gzip" | "x-gzip" | "deflate" | "zstd" | "lz4"
        ) {
            return Err((
                415,
                format!(
                    "unsupported Content-Encoding '{enc}'; supported encodings: gzip, deflate, zstd, lz4, identity"
                ),
            ));
        }
    }
    Ok(encodings)
}

/// Decompress an owned HTTP request body according to its `Content-Encoding` header (`gzip`,
/// `deflate`, `zstd`, `identity`), taking `body` by value to avoid peak 96 MiB clones, capping
/// chained layers to `<= 2`, bounding ZSTD `windowLog` to `23` (8 MiB), and enforcing a SINGLE
/// cumulative `max_bytes` budget across all layers and `deflate` fallback attempts!
static DECOMPRESS_HTTP_BODY_CALLS: AtomicU64 = AtomicU64::new(0);

/// Total number of calls to `decompress_http_request_body_owned` in this process.
pub fn http_body_decompression_call_count() -> u64 {
    DECOMPRESS_HTTP_BODY_CALLS.load(Ordering::Relaxed)
}

pub(crate) fn decompress_http_request_body_owned(
    body: Vec<u8>,
    content_encoding: &str,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, (u16, String)> {
    DECOMPRESS_HTTP_BODY_CALLS.fetch_add(1, Ordering::Relaxed);
    let encodings = parse_and_validate_content_encodings(content_encoding)?;
    if encodings.is_empty() {
        return Ok(body);
    }
    if body.is_empty() {
        return Ok(body);
    }
    // RFC 9110 §8.4: multiple Content-Encoding values are decoded in reverse order of application.
    let mut cur = body;
    let mut remaining_budget = max_bytes;
    for enc in encodings.iter().rev() {
        cur = match enc.as_str() {
            "identity" => {
                if cur.len() > max_bytes {
                    return Err((
                        413,
                        format!(
                            "HTTP request body exceeds {} MiB limit",
                            max_bytes / (1024 * 1024)
                        ),
                    ));
                }
                cur
            }
            "gzip" | "x-gzip" => {
                let dec = flate2::read::MultiGzDecoder::new(cur.as_slice());
                read_decompressed_bounded(dec, &mut remaining_budget, max_bytes)?
            }
            "deflate" => {
                // HTTP `deflate` is RFC 1950 zlib-wrapped; fall back to raw RFC 1951 deflate only on header error
                // (never on 413 zip-bomb!), sharing the SINGLE cumulative `remaining_budget` across both!
                let zlib_dec = flate2::read::ZlibDecoder::new(cur.as_slice());
                match read_decompressed_bounded(zlib_dec, &mut remaining_budget, max_bytes) {
                    Ok(v) => v,
                    Err((413, msg)) => return Err((413, msg)),
                    Err((first_status, first_msg)) => {
                        let raw_dec = flate2::read::DeflateDecoder::new(cur.as_slice());
                        match read_decompressed_bounded(raw_dec, &mut remaining_budget, max_bytes) {
                            Ok(v) => v,
                            Err((413, msg)) => return Err((413, msg)),
                            Err(_) => return Err((first_status, first_msg)),
                        }
                    }
                }
            }
            "zstd" => {
                let mut dec = zstd::stream::read::Decoder::new(cur.as_slice())
                    .map_err(|e| (400, format!("corrupt zstd HTTP request body: {e}")))?;
                // Cap streaming ZSTD window allocation to 8 MiB (2^23) BEFORE reading (defeats 10-byte windowLog=27 bombs!).
                dec.window_log_max(23)
                    .map_err(|e| (400, format!("failed to configure zstd window limit: {e}")))?;
                read_decompressed_bounded(dec, &mut remaining_budget, max_bytes)?
            }
            "lz4" => decompress_http_lz4_frames_bounded(&cur, &mut remaining_budget, max_bytes)?,
            _ => unreachable!("validated above"),
        };
    }
    Ok(cur)
}

/// Bounds-checked standard LZ4 Frame Format (`0x184D2204`) HTTP `Content-Encoding: lz4`
/// decompressor (used by `clickhouse-connect` and other ClickHouse HTTP clients). Supports single
/// and concatenated frames, independent and dependent blocks, and enforces the cumulative
/// `remaining_budget` / `max_bytes` zip-bomb limit (returning 413 on overflow, 400 on corruption).
fn decompress_http_lz4_frames_bounded(
    src: &[u8],
    remaining_budget: &mut usize,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, (u16, String)> {
    const LZ4_MAGIC: [u8; 4] = [0x04, 0x22, 0x4D, 0x18];
    let too_large = || {
        (
            413u16,
            format!(
                "decompressed HTTP request body exceeds {} MiB limit",
                max_bytes / (1024 * 1024)
            ),
        )
    };
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < src.len() {
        if pos + 7 > src.len() || src[pos..pos + 4] != LZ4_MAGIC {
            return Err((400, "corrupt lz4 HTTP request body: invalid LZ4 frame magic".into()));
        }
        let flg = src[pos + 4];
        let version = (flg >> 6) & 0x03;
        if version != 1 {
            return Err((
                400,
                format!("corrupt lz4 HTTP request body: unsupported LZ4 frame version {version}"),
            ));
        }
        if (flg & 0x02) != 0 {
            return Err((400, "corrupt lz4 HTTP request body: reserved FLG bit set".into()));
        }
        let has_block_checksum = (flg & 0x10) != 0;
        let has_content_size = (flg & 0x08) != 0;
        let has_content_checksum = (flg & 0x04) != 0;
        let has_dict_id = (flg & 0x01) != 0;
        pos += 6; // magic(4) + FLG(1) + BD(1)
        if has_content_size {
            if pos + 8 > src.len() {
                return Err((400, "corrupt lz4 HTTP request body: truncated content size".into()));
            }
            let csize = u64::from_le_bytes(src[pos..pos + 8].try_into().unwrap());
            if csize > *remaining_budget as u64 {
                return Err(too_large());
            }
            pos += 8;
        }
        if has_dict_id {
            if pos + 4 > src.len() {
                return Err((400, "corrupt lz4 HTTP request body: truncated dict id".into()));
            }
            pos += 4;
        }
        if pos >= src.len() {
            return Err((400, "corrupt lz4 HTTP request body: missing header checksum".into()));
        }
        pos += 1; // HC byte

        loop {
            if pos + 4 > src.len() {
                return Err((400, "corrupt lz4 HTTP request body: truncated block header".into()));
            }
            let raw_blk = u32::from_le_bytes(src[pos..pos + 4].try_into().unwrap());
            pos += 4;
            if raw_blk == 0 {
                if has_content_checksum {
                    if pos + 4 > src.len() {
                        return Err((
                            400,
                            "corrupt lz4 HTTP request body: truncated content checksum".into(),
                        ));
                    }
                    pos += 4;
                }
                break;
            }
            let uncompressed = (raw_blk & 0x8000_0000) != 0;
            let blk_len = (raw_blk & 0x7FFF_FFFF) as usize;
            if pos.checked_add(blk_len).is_none_or(|e| e > src.len()) {
                return Err((400, "corrupt lz4 HTTP request body: truncated block payload".into()));
            }
            let blk = &src[pos..pos + blk_len];
            pos += blk_len;
            if has_block_checksum {
                if pos + 4 > src.len() {
                    return Err((
                        400,
                        "corrupt lz4 HTTP request body: truncated block checksum".into(),
                    ));
                }
                pos += 4;
            }
            let before = out.len();
            if uncompressed {
                if blk.len() > *remaining_budget {
                    return Err(too_large());
                }
                out.extend_from_slice(blk);
            } else {
                let cap_total = before.saturating_add(*remaining_budget);
                let mut bp = 0usize;
                while bp < blk.len() {
                    let token = blk[bp];
                    bp += 1;
                    let mut lit_len = (token >> 4) as usize;
                    if lit_len == 15 {
                        loop {
                            let b = *blk.get(bp).ok_or_else(|| {
                                (400u16, "corrupt lz4 HTTP request body: truncated literal length".into())
                            })?;
                            bp += 1;
                            lit_len = lit_len.saturating_add(b as usize);
                            if lit_len > cap_total {
                                return Err(too_large());
                            }
                            if b != 255 {
                                break;
                            }
                        }
                    }
                    if bp.checked_add(lit_len).is_none_or(|e| e > blk.len()) {
                        return Err((400, "corrupt lz4 HTTP request body: truncated literals".into()));
                    }
                    if out.len().saturating_add(lit_len) > cap_total {
                        return Err(too_large());
                    }
                    out.extend_from_slice(&blk[bp..bp + lit_len]);
                    bp += lit_len;
                    if bp >= blk.len() {
                        break;
                    }
                    if bp + 2 > blk.len() {
                        return Err((400, "corrupt lz4 HTTP request body: truncated match offset".into()));
                    }
                    let offset = u16::from_le_bytes([blk[bp], blk[bp + 1]]) as usize;
                    bp += 2;
                    if offset == 0 || offset > out.len() {
                        return Err((400, "corrupt lz4 HTTP request body: invalid match offset".into()));
                    }
                    let mut match_len = ((token & 0x0F) as usize) + 4;
                    if (token & 0x0F) == 15 {
                        loop {
                            let b = *blk.get(bp).ok_or_else(|| {
                                (400u16, "corrupt lz4 HTTP request body: truncated match length".into())
                            })?;
                            bp += 1;
                            match_len = match_len.saturating_add(b as usize);
                            if match_len > cap_total {
                                return Err(too_large());
                            }
                            if b != 255 {
                                break;
                            }
                        }
                    }
                    if out.len().saturating_add(match_len) > cap_total {
                        return Err(too_large());
                    }
                    let start_idx = out.len() - offset;
                    for j in 0..match_len {
                        let byte = out[start_idx + j];
                        out.push(byte);
                    }
                }
            }
            let produced = out.len() - before;
            *remaining_budget = remaining_budget.saturating_sub(produced);
        }
    }
    Ok(out)
}

/// Borrowed wrapper for direct in-process `handle_request` callers (validates header tokens before cloning).
pub(crate) fn decompress_http_request_body(
    raw: &[u8],
    content_encoding: &str,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, (u16, String)> {
    let encodings = parse_and_validate_content_encodings(content_encoding)?;
    if encodings.is_empty() {
        return Ok(raw.to_vec());
    }
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if encodings.iter().all(|e| e == "identity") && raw.len() > max_bytes {
        return Err((
            413,
            format!(
                "HTTP request body exceeds {} MiB limit",
                max_bytes / (1024 * 1024)
            ),
        ));
    }
    decompress_http_request_body_owned(raw.to_vec(), content_encoding, max_bytes)
}

fn parse_enable_http_compression_flag(query: &str) -> Option<bool> {
    for kv in query.split('&') {
        if let Some((k, v)) = kv.split_once('=')
            && k.eq_ignore_ascii_case("enable_http_compression")
        {
            let v_low = v.trim().to_ascii_lowercase();
            return match v_low.as_str() {
                "1" | "true" | "yes" => Some(true),
                "0" | "false" | "no" => Some(false),
                _ => None,
            };
        }
    }
    None
}

fn negotiate_response_encoding(
    accept_encoding: Option<&str>,
    query: &str,
) -> Option<HttpResponseEncoding> {
    let explicit_flag = parse_enable_http_compression_flag(query);
    if explicit_flag == Some(false) {
        return None;
    }

    let mut gzip_q: Option<f32> = None;
    let mut zstd_q: Option<f32> = None;
    let mut star_q: Option<f32> = None;

    if let Some(ae) = accept_encoding {
        for raw_item in ae.split(',') {
            let item = raw_item.trim();
            if item.is_empty() {
                continue;
            }
            let mut parts = item.split(';');
            let coding = parts.next().unwrap_or("").trim().to_ascii_lowercase();
            let mut q = 1.0f32;
            for param in parts {
                if let Some((pk, pv)) = param.split_once('=')
                    && pk.trim().eq_ignore_ascii_case("q")
                    && let Ok(parsed) = pv.trim().parse::<f32>()
                    && parsed.is_finite()
                {
                    q = parsed.clamp(0.0, 1.0);
                }
            }
            match coding.as_str() {
                "zstd" => zstd_q = Some(zstd_q.map_or(q, |prev| prev.max(q))),
                "gzip" | "x-gzip" => gzip_q = Some(gzip_q.map_or(q, |prev| prev.max(q))),
                "*" => star_q = Some(star_q.map_or(q, |prev| prev.max(q))),
                _ => {}
            }
        }
    }

    let eff_zstd = zstd_q.or(star_q).unwrap_or(0.0);
    let eff_gzip = gzip_q.or(star_q).unwrap_or(0.0);

    if eff_zstd > 0.0 || eff_gzip > 0.0 {
        if eff_zstd >= eff_gzip && eff_zstd > 0.0 {
            Some(HttpResponseEncoding::Zstd)
        } else {
            Some(HttpResponseEncoding::Gzip)
        }
    } else if explicit_flag == Some(true) && gzip_q != Some(0.0) {
        // ClickHouse `?enable_http_compression=1` without `Accept-Encoding` defaults to gzip.
        Some(HttpResponseEncoding::Gzip)
    } else {
        None
    }
}

fn is_already_compressed_or_sse_content_type(ct: &str) -> bool {
    let base = ct.split(';').next().unwrap_or(ct).trim().to_ascii_lowercase();
    base == "text/event-stream"
        || base.contains("gzip")
        || base.contains("zstd")
        || base.contains("parquet")
        || base == "application/zip"
        || base == "application/x-bzip2"
        || base == "application/x-xz"
        || base == "image/png"
        || base == "image/jpeg"
        || base == "image/webp"
        || base == "image/gif"
        || base == "audio/mpeg"
        || base == "audio/ogg"
        || base.starts_with("video/")
}

/// Text-like chunked bodies (ClickHouse TSV/CSV/NDJSON/JSON and `Native` blocks, REST SQL JSON)
/// that keep `Accept-Encoding` compression while they stream. Arrow IPC, Parquet and SSE bodies
/// are left as they were.
fn is_compressible_stream_content_type(ct: &str) -> bool {
    let base = ct.split(';').next().unwrap_or(ct).trim().to_ascii_lowercase();
    (base.starts_with("text/") && base != "text/event-stream")
        || base == "application/json"
        || base == "application/x-ndjson"
        || base == "application/octet-stream"
}

enum StreamEncoder {
    Gzip(flate2::write::GzEncoder<Vec<u8>>),
    Zstd(zstd::stream::write::Encoder<'static, Vec<u8>>),
}

/// Incrementally compresses a chunked response. Every input chunk is sync-flushed, so the
/// client can decode each emitted chunk as soon as it arrives and memory stays one chunk wide.
struct CompressedChunkStream {
    inner: ChunkStream,
    enc: Option<StreamEncoder>,
}

impl Iterator for CompressedChunkStream {
    type Item = Result<Vec<u8>>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            self.enc.as_ref()?;
            match self.inner.next() {
                Some(Ok(chunk)) => {
                    let out = match self.enc.as_mut()? {
                        StreamEncoder::Gzip(g) => g
                            .write_all(&chunk)
                            .and_then(|_| g.flush())
                            .map(|_| std::mem::take(g.get_mut())),
                        StreamEncoder::Zstd(z) => z
                            .write_all(&chunk)
                            .and_then(|_| z.flush())
                            .map(|_| std::mem::take(z.get_mut())),
                    };
                    match out {
                        Ok(bytes) if bytes.is_empty() => continue,
                        Ok(bytes) => return Some(Ok(bytes)),
                        Err(e) => {
                            self.enc = None;
                            return Some(Err(crate::error::DbError::Io(e)));
                        }
                    }
                }
                Some(Err(e)) => {
                    self.enc = None;
                    return Some(Err(e));
                }
                None => {
                    let tail = match self.enc.take()? {
                        StreamEncoder::Gzip(g) => g.finish(),
                        StreamEncoder::Zstd(z) => z.finish(),
                    };
                    return match tail {
                        Ok(bytes) if bytes.is_empty() => None,
                        Ok(bytes) => Some(Ok(bytes)),
                        Err(e) => Some(Err(crate::error::DbError::Io(e))),
                    };
                }
            }
        }
    }
}

fn maybe_compress_http_stream(resp: &mut HttpResponse, enc: HttpResponseEncoding) {
    if !(200..300).contains(&resp.status)
        || resp.status == 204
        || !is_compressible_stream_content_type(resp.content_type)
        || resp
            .extra_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
    {
        return;
    }
    let Some(inner) = resp.stream.take() else {
        return;
    };
    let encoder = match enc {
        HttpResponseEncoding::Gzip => StreamEncoder::Gzip(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        )),
        HttpResponseEncoding::Zstd => match zstd::stream::write::Encoder::new(Vec::new(), 3) {
            Ok(z) => StreamEncoder::Zstd(z),
            Err(_) => {
                resp.stream = Some(inner);
                return;
            }
        },
    };
    resp.stream = Some(Box::new(CompressedChunkStream {
        inner,
        enc: Some(encoder),
    }));
    resp.extra_headers
        .push(("Content-Encoding".into(), enc.header_value().into()));
    if let Some((_, vary_val)) = resp
        .extra_headers
        .iter_mut()
        .find(|(k, _)| k.eq_ignore_ascii_case("vary"))
    {
        if !vary_val.to_ascii_lowercase().contains("accept-encoding") {
            vary_val.push_str(", Accept-Encoding");
        }
    } else {
        resp.extra_headers
            .push(("Vary".into(), "Accept-Encoding".into()));
    }
}

fn maybe_compress_http_response(resp: &mut HttpResponse, enc: HttpResponseEncoding) {
    if resp.stream.is_some() {
        maybe_compress_http_stream(resp, enc);
        return;
    }
    if resp.body.len() < MIN_COMPRESS_RESPONSE_BYTES
        || resp.status == 204
        || resp.status == 304
        || is_already_compressed_or_sse_content_type(resp.content_type)
        || resp
            .extra_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
    {
        return;
    }

    let compressed = match enc {
        HttpResponseEncoding::Gzip => {
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            if gz.write_all(&resp.body).is_err() {
                return;
            }
            match gz.finish() {
                Ok(v) => v,
                Err(_) => return,
            }
        }
        HttpResponseEncoding::Zstd => match zstd::stream::encode_all(resp.body.as_slice(), 3) {
            Ok(v) => v,
            Err(_) => return,
        },
    };

    resp.body = compressed;
    resp.extra_headers
        .push(("Content-Encoding".into(), enc.header_value().into()));
    if let Some((_, vary_val)) = resp
        .extra_headers
        .iter_mut()
        .find(|(k, _)| k.eq_ignore_ascii_case("vary"))
    {
        if !vary_val.to_ascii_lowercase().contains("accept-encoding") {
            vary_val.push_str(", Accept-Encoding");
        }
    } else {
        resp.extra_headers
            .push(("Vary".into(), "Accept-Encoding".into()));
    }
}

/// Incrementally read `len` bytes into `out` using a fixed 16 KiB stack scratch buffer so an
/// attacker-controlled `Content-Length` or chunk size (up to 96 MiB) NEVER allocates upfront
/// before bytes actually arrive on the socket.
fn read_exact_incremental_with_deadline(
    reader: &mut BufReader<MaybeTlsStream>,
    out: &mut Vec<u8>,
    len: usize,
    deadline: Instant,
    timeout_msg: &str,
    io_err_prefix: &str,
    eof_msg: &str,
) -> std::result::Result<(), (u16, String)> {
    const CHUNK_BYTES: usize = 16 * 1024;
    let mut remaining = len;
    let mut scratch = [0u8; CHUNK_BYTES];
    while remaining > 0 {
        update_socket_deadline(reader.get_ref(), deadline)
            .map_err(|_| (408, timeout_msg.to_string()))?;
        let to_read = remaining.min(scratch.len());
        let n = reader
            .read(&mut scratch[..to_read])
            .map_err(|e| (400, format!("{io_err_prefix}: {e}")))?;
        if n == 0 {
            return Err((400, eof_msg.to_string()));
        }
        out.extend_from_slice(&scratch[..n]);
        remaining -= n;
    }
    Ok(())
}

#[cfg(test)]
mod p1_security_hardening_tests {
    use super::*;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn p1_1_cors_rejects_evil_and_unrelated_loopback_origins_and_never_emits_wildcard() {
        let policy = HttpSecurityPolicy {
            cors_allow_origins: Vec::new(),
            serving_port: Some(4318),
            use_tls: false,
            ..Default::default()
        };
        let host = Some("127.0.0.1:4318");

        assert_eq!(allowed_cors_origin_with_policy(Some("https://evil.example"), host, true, &policy), None);
        assert_eq!(allowed_cors_origin_with_policy(Some("http://evil.example"), host, true, &policy), None);
        assert_eq!(allowed_cors_origin_with_policy(Some("http://10.20.0.123:8000"), host, true, &policy), None);
        assert_eq!(allowed_cors_origin_with_policy(Some("http://localhost.evil.example"), host, true, &policy), None);
        assert_eq!(allowed_cors_origin_with_policy(Some("http://127.0.0.1.evil.example"), host, true, &policy), None);
        assert_eq!(allowed_cors_origin_with_policy(Some("http://localhost@evil.example"), host, true, &policy), None);
        assert_eq!(allowed_cors_origin_with_policy(Some("null"), host, true, &policy), None);
        assert_eq!(allowed_cors_origin_with_policy(Some("*"), host, true, &policy), None);
        assert_eq!(allowed_cors_origin_with_policy(None, host, true, &policy), None);
        assert_eq!(allowed_cors_origin_with_policy(Some("http://localhost:3000\r\nX-Injected: 1"), host, true, &policy), None);

        // Unrelated loopback origins on other ports/hosts MUST NOT receive ACAO unless explicitly allowlisted
        assert_eq!(allowed_cors_origin_with_policy(Some("http://localhost:8000"), host, true, &policy), None);
        assert_eq!(allowed_cors_origin_with_policy(Some("http://localhost:3000"), host, true, &policy), None);
        assert_eq!(allowed_cors_origin_with_policy(Some("http://127.0.0.1:8000"), host, true, &policy), None);
        assert_eq!(allowed_cors_origin_with_policy(Some("http://[::1]:5173"), host, true, &policy), None);
        assert_eq!(allowed_cors_origin_with_policy(Some("http://localhost"), host, true, &policy), None);
        assert_eq!(allowed_cors_origin_with_policy(Some("http://localhost:4318"), host, true, &policy), None);
        assert_eq!(allowed_cors_origin_with_policy(Some("https://127.0.0.1:4318"), host, true, &policy), None);
        // Forged Host port != actual serving port must NOT be treated as same-origin
        assert_eq!(allowed_cors_origin_with_policy(Some("http://localhost:8000"), Some("localhost:8000"), true, &policy), None);

        // Exact serving same-origin IS permitted in unauthenticated loopback mode
        assert_eq!(
            allowed_cors_origin_with_policy(Some("http://127.0.0.1:4318"), host, true, &policy),
            Some("http://127.0.0.1:4318")
        );
        assert_eq!(
            allowed_cors_origin_with_policy(Some("http://localhost:4318"), Some("localhost:4318"), true, &policy),
            Some("http://localhost:4318")
        );
        assert_eq!(
            allowed_cors_origin_with_policy(Some("http://[::1]:4318"), Some("[::1]:4318"), true, &policy),
            Some("http://[::1]:4318")
        );

        // Explicit `--cors-allow-origin` allowlist permits ONLY listed origins
        let allow_policy = HttpSecurityPolicy {
            cors_allow_origins: vec!["http://localhost:3000".into()],
            serving_port: Some(4318),
            use_tls: false,
            ..Default::default()
        };
        assert_eq!(
            allowed_cors_origin_with_policy(Some("http://localhost:3000"), host, true, &allow_policy),
            Some("http://localhost:3000")
        );
        assert_eq!(
            allowed_cors_origin_with_policy(Some("http://localhost:8000"), host, true, &allow_policy),
            None
        );

        // When auth is required (allow_same_origin_loopback = false), unlisted origins receive no ACAO
        assert_eq!(allowed_cors_origin_with_policy(Some("http://127.0.0.1:4318"), host, false, &policy), None);
        assert_eq!(allowed_cors_origin_with_policy(Some("http://localhost:3000"), host, false, &policy), None);
        assert_eq!(
            allowed_cors_origin_with_policy(Some("http://localhost:3000"), host, false, &allow_policy),
            Some("http://localhost:3000")
        );

        // Verify wire output via loopback socket pair: evil & unrelated loopback origins MUST NOT receive ACAO or `*`
        for origin in ["https://evil.example", "http://localhost:8000", "http://127.0.0.1:8000"] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let client_handle = thread::spawn(move || {
                let mut c = TcpStream::connect(addr).unwrap();
                let mut out = String::new();
                c.read_to_string(&mut out).unwrap();
                out
            });
            let (srv_stream, _) = listener.accept().unwrap();
            let mut transport = MaybeTlsStream::Plain(srv_stream);
            let cors = allowed_cors_origin_with_policy(Some(origin), host, true, &policy);
            write_http_response_with_cors(
                &mut transport,
                HttpResponse::json(200, "{\"ok\":true}".into()),
                false,
                cors,
            )
            .unwrap();
            drop(transport);
            let raw_resp = client_handle.join().unwrap();
            assert!(
                !raw_resp.contains("Access-Control-Allow-Origin"),
                "disallowed origin '{origin}' must NOT receive Access-Control-Allow-Origin: {raw_resp}"
            );
            assert!(
                !raw_resp.contains("Access-Control-Allow-Origin: *"),
                "must NEVER emit wildcard CORS: {raw_resp}"
            );
        }
    }

    #[test]
    fn p1_2_incremental_http_body_read_does_not_preallocate_spoofed_content_length() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        // Client sends 10 bytes and immediately closes while claiming Content-Length = 96 MiB
        let client_handle = thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            c.write_all(b"0123456789").unwrap();
            let _ = c.shutdown(std::net::Shutdown::Write);
        });
        let (srv_stream, _) = listener.accept().unwrap();
        let transport = MaybeTlsStream::Plain(srv_stream);
        let mut reader = BufReader::new(transport);
        let mut out = Vec::new();
        let err = read_exact_incremental_with_deadline(
            &mut reader,
            &mut out,
            MAX_BODY_BYTES,
            Instant::now() + Duration::from_secs(5),
            "timeout",
            "io",
            "unexpected EOF",
        )
        .unwrap_err();
        client_handle.join().unwrap();
        assert_eq!(err.0, 400);
        assert_eq!(out.len(), 10);
        assert!(
            out.capacity() <= 64 * 1024,
            "spoofed 96 MiB Content-Length must NOT pre-allocate huge buffer, got capacity={}",
            out.capacity()
        );
    }

    #[test]
    fn p1_2_immediate_eof_allocates_zero_bytes_for_huge_content_length() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client_handle = thread::spawn(move || {
            let c = TcpStream::connect(addr).unwrap();
            drop(c);
        });
        let (srv_stream, _) = listener.accept().unwrap();
        let transport = MaybeTlsStream::Plain(srv_stream);
        let mut reader = BufReader::new(transport);
        let mut out = Vec::new();
        let err = read_exact_incremental_with_deadline(
            &mut reader,
            &mut out,
            MAX_BODY_BYTES,
            Instant::now() + Duration::from_secs(5),
            "timeout",
            "io",
            "unexpected EOF",
        )
        .unwrap_err();
        client_handle.join().unwrap();
        assert_eq!(err.0, 400);
        assert_eq!(out.capacity(), 0);
    }

    #[test]
    fn p1_4_health_probe_stalled_client_does_not_block_concurrent_healthz() {
        let tmp = std::env::temp_dir().join(format!(
            "tdb_p1_4_health_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let db = TrajectDb::open(crate::engine::DbConfig::new(&tmp)).unwrap();
        let mut cfg = HttpServerConfig::new("127.0.0.1:0");
        cfg.health_bind_addr = Some("127.0.0.1:0".into());
        let handle = spawn_server_with_config(db, cfg).unwrap();
        let h_addr = handle.health_addr.clone().unwrap();

        // Open a stalled client that connects and never sends anything
        let _stalled = TcpStream::connect(&h_addr).unwrap();
        // Give the accept thread a moment to accept the stalled socket
        thread::sleep(Duration::from_millis(30));

        // Concurrent /healthz probe MUST succeed promptly (< 1s, not blocked for 67s!)
        let start = Instant::now();
        let mut probe = TcpStream::connect(&h_addr).unwrap();
        probe.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        probe
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        probe.read_to_string(&mut resp).unwrap();
        let elapsed = start.elapsed();

        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "expected 200 OK from /healthz, got: {resp}"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "/healthz took too long ({elapsed:?}), head-of-line blocked!"
        );

        drop(_stalled);
        handle.stop();
        let _ = std::fs::remove_dir_all(&tmp);
    }
}

/// TRA-364: the HTTP layer matches the ClickHouse `query` parameter by its decoded name, as the
/// handler does, so `GET /?%71uery=...` is ClickHouse SQL everywhere.
#[cfg(test)]
mod tra364_decoded_query_name_tests {
    use super::*;

    fn get(query: &str, headers: &[(&str, &str)]) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            path: "/".into(),
            query: query.into(),
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            body: Vec::new(),
        }
    }

    /// The Origin-less Sec-Fetch-Site check refuses a cross-site SQL `GET` named by an encoded
    /// `query` parameter, and the query classification counts it. A bare `?query` is still the UI.
    #[test]
    fn csrf_check_and_query_classification_match_decoded_query_name() {
        let policy =
            HttpOriginPolicy::from_listener("127.0.0.1:4318".parse().unwrap(), false, &[], &[]);
        let cross_site = [("host", "127.0.0.1:4318"), ("sec-fetch-site", "cross-site")];
        for query in [
            "query=SELECT%201",
            "%71uery=SELECT%201",
            "a=1&%71uery=SELECT%201",
        ] {
            let resp = policy
                .validate_request(&get(query, &cross_site))
                .expect_err(query);
            assert_eq!(resp.status, 403, "{query}");
            assert!(is_query_http_request(&get(query, &[])), "{query}");
        }
        for query in ["query", "", "x=1"] {
            assert!(
                matches!(policy.validate_request(&get(query, &cross_site)), Ok(None)),
                "{query}"
            );
        }
        assert!(!is_query_http_request(&get("x=1", &[])));
    }

    /// A multi-mount reader authenticates before it routes. For ClickHouse SQL named by an
    /// encoded `query` parameter it reads `?password=`, as the handler does.
    #[test]
    fn reader_pre_auth_reads_password_for_encoded_query_name() {
        let root = std::env::temp_dir().join(format!(
            "tdb_tra364_reader_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let open = |name: &str| {
            let mut cfg = crate::engine::DbConfig::new(root.join(name));
            cfg.api_keys = vec!["reader-key".into()];
            Arc::new(TrajectDb::open(cfg).unwrap())
        };
        let mounts = HashMap::from([(0usize, open("a")), (1usize, open("b"))]);
        let shard = [("x-trajectdb-target-shard", "0")];
        for query in [
            "query=SELECT%201&password=reader-key",
            "%71uery=SELECT%201&password=reader-key",
        ] {
            let resp = handle_request_with_shards(&mounts[&0], Some(&mounts), &get(query, &shard));
            assert_eq!(
                resp.status,
                200,
                "{query}: {}",
                String::from_utf8_lossy(&resp.body)
            );
        }
        // Control: without the password the request is refused.
        let no_password = get("%71uery=SELECT%201", &shard);
        let resp = handle_request_with_shards(&mounts[&0], Some(&mounts), &no_password);
        assert_eq!(resp.status, 401);
        drop(mounts);
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod reader_audit_ledger_metric_tests {
    use super::*;

    fn count_samples(body: &str) -> usize {
        body.lines()
            .filter(|l| l.starts_with(AUDIT_APPEND_FAILURES_METRIC))
            .count()
    }

    /// Mounts opened with one audit ledger path share one failure counter, so a multi-mount
    /// reader renders `trajectdb_audit_append_failures_total` once for that ledger and a sum
    /// over the scrape counts each failure once. Mounts with their own ledgers keep one series
    /// each.
    #[test]
    fn shared_audit_ledger_counter_is_rendered_once_per_ledger() {
        let root = std::env::temp_dir().join(format!(
            "tdb_reader_audit_ledger_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let shared = root.join("shared").join("events.jsonl");
        let open = |name: &str, audit: Option<&std::path::Path>| {
            let mut cfg = crate::engine::DbConfig::new(root.join(name));
            cfg.audit_log_path = audit.map(std::path::Path::to_path_buf);
            Arc::new(TrajectDb::open(cfg).unwrap())
        };
        let group = |db: Arc<TrajectDb>| ReaderGroup {
            replicas: vec![db],
            require_checkpoint: false,
        };
        let mut groups = ReaderGroups::new();
        groups.insert(0, group(open("a", Some(shared.as_path()))));
        groups.insert(1, group(open("b", Some(shared.as_path()))));
        let body = render_reader_groups_prometheus_metrics(&groups, &[0, 1], false);
        assert_eq!(count_samples(&body), 1, "{body}");

        // Positive control: mounts on their own ledgers keep one series each.
        let mut own = ReaderGroups::new();
        own.insert(0, group(open("c", None)));
        own.insert(1, group(open("d", None)));
        let body = render_reader_groups_prometheus_metrics(&own, &[0, 1], false);
        assert_eq!(count_samples(&body), 2, "{body}");

        drop(groups);
        drop(own);
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod http_admission_limit_tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    #[test]
    fn admission_limits_follow_ram_fd_limit_and_overrides() {
        // 4 GiB and plenty of descriptors: both defaults reach their upper clamps.
        assert_eq!(http_admission_limits(4 * GIB, 1 << 20, None, None), (32_768, 65_536));
        // 256 MiB: both defaults sit at their lower clamps.
        assert_eq!(http_admission_limits(GIB / 4, 1 << 20, None, None), (4_096, 4_096));
        // Connections stay within 3/4 of the open-file limit, also when that limit is small: a
        // 256-descriptor limit gives at most 192, never a floor above what the process has.
        assert_eq!(http_admission_limits(4 * GIB, 8_192, None, None).1, 6_144);
        assert_eq!(http_admission_limits(4 * GIB, 1_024, None, None).1, 768);
        assert_eq!(http_admission_limits(4 * GIB, 256, None, None).1, 192);
        // Explicit values win and are raised to the floors of 16 and 64.
        assert_eq!(http_admission_limits(4 * GIB, 8_192, Some(1), Some(1)), (16, 64));
        assert_eq!(
            http_admission_limits(4 * GIB, 8_192, Some(512), Some(100_000)),
            (512, 100_000)
        );
    }

    /// TRA-394 A-4: a 1 GiB cgroup limit on a 64 GiB host sizes the defaults from a quarter of
    /// the limit, not from host memory.
    #[test]
    fn admission_limits_follow_a_lower_cgroup_memory_limit() {
        assert_eq!(parse_cgroup_memory_limit("max\n"), None);
        assert_eq!(parse_cgroup_memory_limit("0\n"), None);
        assert_eq!(parse_cgroup_memory_limit("1073741824\n"), Some(GIB));
        // cgroup v1 reports "unlimited" as a huge value, above any host's memory.
        let v1_unlimited = parse_cgroup_memory_limit("9223372036854771712\n");
        assert_eq!(admission_memory_budget(64 * GIB, v1_unlimited), 64 * GIB);
        assert_eq!(admission_memory_budget(64 * GIB, None), 64 * GIB);
        assert_eq!(admission_memory_budget(64 * GIB, Some(GIB)), GIB / 4);

        let budget = admission_memory_budget(64 * GIB, Some(GIB));
        let (queue, conns) = http_admission_limits(budget, 65_536, None, None);
        assert_eq!((queue, conns), (4_096, 4_096));
        // Each parked connection holds a 16 KiB read buffer; together, plus a ready buffer for
        // every queued item, they stay within a quarter of the 1 GiB limit. Host memory alone
        // would allow 49,152 connections (768 MiB of buffers).
        assert!(((conns + queue) as u64) * 16 * 1024 <= GIB / 4);
        assert_eq!(
            http_admission_limits(64 * GIB, 65_536, None, None).1,
            49_152
        );
    }

    /// The default queue depth is a descriptor and memory bound: it never exceeds 3/4 of the
    /// open-file limit, the serving share of the process descriptor budget or memory / 16 KiB,
    /// even where that is below the 4,096 floor. Explicit depths still win.
    #[test]
    fn default_queue_depth_stays_within_descriptor_and_memory_shares() {
        // A 1,024- or 256-descriptor limit caps the queue at the budget's serving share (720 and
        // 180), which is below 3/4 of the limit, the connection cap (768 and 192). A queued
        // request holds a serving permit, so a deeper default queue could never fill.
        assert_eq!(http_admission_limits(4 * GIB, 1_024, None, None), (720, 768));
        assert_eq!(http_admission_limits(4 * GIB, 256, None, None), (180, 192));
        for nofile in [256, 1_024, 4_096, 65_536] {
            let (queue, _) = http_admission_limits(4 * GIB, nofile, None, None);
            assert!(queue <= crate::server::FdBudget::shares_for(nofile).0, "nofile {nofile}");
            assert!(queue <= nofile * 3 / 4, "nofile {nofile}");
        }
        // Above about 1,280 descriptors 3/4 of the limit is the lower bound: 4,096 gives 3,072.
        assert_eq!(http_admission_limits(4 * GIB, 4_096, None, None).0, 3_072);
        // 32 MiB of memory: 16 KiB per queued item allows 2,048, below the 4,096 floor.
        let small = 32 * 1024 * 1024;
        assert_eq!(http_admission_limits(small, 1 << 20, None, None).0, 2_048);
        // Under a 1 GiB cgroup limit the queue's buffers fit its memory share.
        let budget = admission_memory_budget(64 * GIB, Some(GIB));
        let (queue, _) = http_admission_limits(budget, 1 << 20, None, None);
        assert!(queue as u64 * QUEUED_ITEM_BUFFER_BYTES <= budget);
        // Never below 16, and explicit values are not capped by the defaults' shares.
        assert_eq!(http_admission_limits(4 * GIB, 8, None, None).0, 16);
        assert_eq!(http_admission_limits(4 * GIB, 256, Some(10_000), None).0, 10_000);
    }

    /// Sizing a listener reads the open-file limit and leaves it unchanged; only
    /// `raise_open_file_limit`, which programs call, may change it.
    #[test]
    fn resolving_admission_limits_does_not_change_the_open_file_limit() {
        let before = open_file_limit();
        let (queue, conns) = resolve_http_admission_limits(None, None);
        assert_eq!(open_file_limit(), before);
        assert!(conns <= before.saturating_mul(3) / 4);
        assert!(queue <= (before.saturating_mul(3) / 4).max(16));
    }

    /// TRA-394 A-8: `/metrics` carries the HTTP admission families once, and the counters move.
    #[test]
    fn admission_metrics_render_and_count() {
        let value = |body: &str, name: &str| -> u64 {
            body.lines()
                .find_map(|line| line.strip_prefix(name)?.strip_prefix(' ')?.trim().parse().ok())
                .unwrap_or_else(|| panic!("{name} missing:\n{body}"))
        };
        let before = http_admission_prometheus_metrics();
        note_http_admission_dropped();
        let mut body = String::new();
        append_server_prometheus_metrics(&mut body, false);
        append_server_prometheus_metrics(&mut body, false);
        for family in [
            "trajectdb_http_admission_queue_depth",
            "trajectdb_http_admission_tracked_connections",
            "trajectdb_http_admission_rejected_total",
            "trajectdb_http_admission_dropped_total",
        ] {
            let types = body
                .lines()
                .filter(|l| l.starts_with(&format!("# TYPE {family} ")))
                .count();
            assert_eq!(types, 1, "{family}:\n{body}");
        }
        assert!(
            value(&body, "trajectdb_http_admission_dropped_total")
                > value(&before, "trajectdb_http_admission_dropped_total")
        );
    }

    /// TRA-394 A-3: closing the queue for shutdown closes waiting new connections at once and
    /// keeps the keep-alive requests that are already readable.
    #[cfg(unix)]
    #[test]
    fn close_drops_queued_new_connections() {
        let queue = WorkQueue::new(16);
        let mut clients = Vec::new();
        for (client, server) in socket_pairs(3) {
            clients.push(client);
            assert!(queue.try_push_new(server, "127.0.0.1".into(), None).is_ok());
        }
        let (client, server) = socket_pairs(1).pop().unwrap();
        clients.push(client);
        queue.push_ready(KeepAliveConn {
            reader: BufReader::new(MaybeTlsStream::Plain(server)),
            peer_ip: "127.0.0.1".into(),
            requests_served: 1,
            idle_since: Instant::now(),
            overload_aware: false,
            fd_permit: None,
        });
        queue.close();
        assert!(matches!(queue.pop(), Some(WorkItem::Ready(_))));
        assert!(queue.pop().is_none(), "no new connection may outlive close()");
        assert!(queue.is_empty());
        // The dropped sockets are closed: their clients read EOF.
        for client in &clients[..3] {
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = client;
            let mut buf = [0u8; 1];
            assert_eq!(reader.read(&mut buf).unwrap(), 0);
        }
    }

    /// Connected `(client, server)` socket pairs on loopback.
    #[cfg(unix)]
    fn socket_pairs(n: usize) -> Vec<(TcpStream, TcpStream)> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        (0..n)
            .map(|_| {
                let client = TcpStream::connect(addr).unwrap();
                let (server, _) = listener.accept().unwrap();
                (client, server)
            })
            .collect()
    }

    #[cfg(unix)]
    #[test]
    fn ready_queue_and_reactor_enforce_their_caps() {
        let mut clients = Vec::new();

        // The work queue admits at most `max_queue` ready items (16 at minimum).
        let queue = WorkQueue::new(1);
        let mut refused = 0;
        for (client, server) in socket_pairs(17) {
            clients.push(client);
            let item = WorkItem::New {
                stream: server,
                peer_ip: "127.0.0.1".into(),
                fd_permit: None,
            };
            if queue.try_push(item).is_err() {
                refused += 1;
            }
        }
        assert_eq!(refused, 1, "the 17th ready item must be handed back for a 503");
        assert!(matches!(queue.pop(), Some(WorkItem::New { .. })));
        let (client, server) = socket_pairs(1).pop().unwrap();
        clients.push(client);
        let item = WorkItem::New {
            stream: server,
            peer_ip: "127.0.0.1".into(),
            fd_permit: None,
        };
        assert!(queue.try_push(item).is_ok(), "a popped slot must be reusable");

        // The reactor parks at most `max_conns` connections (64 at minimum).
        let (mux, _wake_rx) = KeepAliveMux::new(1).unwrap();
        let mut refused = 0;
        for (client, server) in socket_pairs(65) {
            clients.push(client);
            if mux.register_new(server, "127.0.0.1".into(), None).is_err() {
                refused += 1;
            }
        }
        assert_eq!(refused, 1, "the 65th connection must be handed back for a 503");
        assert_eq!(mux.tracked_count.load(Ordering::Acquire), 64);
        // The reactor releases a slot once a connection becomes ready or closes.
        mux.release(1);
        let (client, server) = socket_pairs(1).pop().unwrap();
        clients.push(client);
        assert!(
            mux.register_new(server, "127.0.0.1".into(), None).is_ok(),
            "a released slot must be reusable"
        );
    }

    /// A queued keep-alive request from an overload-aware connection expires after 2 s while the
    /// queue keeps emptying and after 250 ms once a standing queue has persisted for 1 s. A
    /// request from a connection that never sent the header keeps waiting.
    #[cfg(unix)]
    #[test]
    fn ready_items_expire_by_sojourn_only_on_overload_aware_connections() {
        let queue = WorkQueue::new(16);
        let mut clients = Vec::new();
        let mut push = |aware: bool| {
            let (client, server) = socket_pairs(1).pop().unwrap();
            clients.push(client);
            queue.push_ready(KeepAliveConn {
                reader: BufReader::new(MaybeTlsStream::Plain(server)),
                peer_ip: "127.0.0.1".into(),
                requests_served: 1,
                idle_since: Instant::now(),
                overload_aware: aware,
                fd_permit: None,
            });
        };
        push(true);
        push(false);
        let t0 = Instant::now();
        // The queue was empty a moment ago, so the 2 s bound applies.
        assert!(queue.drain_expired_ready_at(t0 + Duration::from_millis(500)).is_empty());
        // After 1 s without emptying it is a standing queue: the 250 ms bound applies, and only
        // the overload-aware request is taken.
        let expired = queue.drain_expired_ready_at(t0 + Duration::from_millis(1_500));
        assert_eq!(expired.len(), 1);
        assert!(expired[0].overload_aware);
        assert!(queue.drain_expired_ready_at(t0 + Duration::from_secs(60)).is_empty());
        assert!(matches!(queue.pop(), Some(WorkItem::Ready(c)) if !c.overload_aware));
        assert!(queue.is_empty());
    }

    /// The queue counts the overload-aware keep-alive requests it holds through every way in
    /// and out, so the expiry scan can skip a queue that holds none of them.
    #[cfg(unix)]
    #[test]
    fn queue_counts_overload_aware_ready_items_for_the_expiry_scan() {
        let aware_count = |q: &WorkQueue| q.inner.lock().unwrap().queued_aware_ready;
        let queue = WorkQueue::new(16);
        let mut clients = Vec::new();
        let mut conn = |aware: bool| {
            let (client, server) = socket_pairs(1).pop().unwrap();
            clients.push(client);
            let mut c = keepalive_conn(server);
            c.overload_aware = aware;
            c
        };

        // Requests from clients that never sent the header are never counted or taken.
        for _ in 0..3 {
            queue.push_ready(conn(false));
        }
        assert_eq!(aware_count(&queue), 0);
        let t0 = Instant::now();
        assert!(queue.drain_expired_ready_at(t0 + Duration::from_secs(60)).is_empty());
        assert_eq!(queue.inner.lock().unwrap().queue.len(), 3);

        // Pushed through `push_ready` and `try_push`, given back by `pop` and by the expiry.
        queue.push_ready(conn(true));
        assert!(queue.try_push(WorkItem::Ready(conn(true))).is_ok());
        assert_eq!(aware_count(&queue), 2);
        for _ in 0..3 {
            assert!(matches!(queue.pop(), Some(WorkItem::Ready(c)) if !c.overload_aware));
        }
        assert!(matches!(queue.pop(), Some(WorkItem::Ready(c)) if c.overload_aware));
        assert_eq!(aware_count(&queue), 1);
        let expired = queue.drain_expired_ready_at(Instant::now() + Duration::from_secs(60));
        assert_eq!(expired.len(), 1);
        assert_eq!(aware_count(&queue), 0);

        // `close()` keeps queued keep-alive requests for the workers, and their count with them.
        queue.push_ready(conn(true));
        queue.close();
        assert_eq!(aware_count(&queue), 1);
        assert!(matches!(queue.pop(), Some(WorkItem::Ready(c)) if c.overload_aware));
        assert_eq!(aware_count(&queue), 0);
        assert!(queue.is_empty());
    }

    #[cfg(unix)]
    fn keepalive_conn(server: TcpStream) -> KeepAliveConn {
        KeepAliveConn {
            reader: BufReader::new(MaybeTlsStream::Plain(server)),
            peer_ip: "127.0.0.1".into(),
            requests_served: 1,
            idle_since: Instant::now(),
            overload_aware: false,
            fd_permit: None,
        }
    }

    /// The per-IP pending cap is off by default; when set it refuses the next socket from a
    /// full IP only, and a socket leaving the reactor gives its share back.
    #[cfg(unix)]
    #[test]
    fn per_ip_pending_cap_is_opt_in_and_per_address() {
        let mut clients = Vec::new();
        let (mux, _wake_rx) = KeepAliveMux::new(1).unwrap();
        for (client, server) in socket_pairs(10) {
            clients.push(client);
            assert!(mux.register_new(server, "127.0.0.2".into(), None).is_ok(), "no cap by default");
        }
        mux.inbox.lock().unwrap().clear();
        mux.release(10);

        mux.set_max_pending_per_ip(3);
        let before = HTTP_ADMISSION_PER_IP_REFUSED.load(Ordering::Relaxed);
        for (i, (client, server)) in socket_pairs(4).into_iter().enumerate() {
            clients.push(client);
            let res = mux.register_new(server, "127.0.0.2".into(), None);
            assert_eq!(res.is_ok(), i < 3, "socket {i} from a capped IP");
        }
        assert!(HTTP_ADMISSION_PER_IP_REFUSED.load(Ordering::Relaxed) > before);
        let (client, server) = socket_pairs(1).pop().unwrap();
        clients.push(client);
        assert!(
            mux.register_new(server, "127.0.0.3".into(), None).is_ok(),
            "another IP is unaffected"
        );
        // Entries leaving the reactor return their shares.
        mux.inbox.lock().unwrap().clear();
        mux.release(4);
        assert!(mux.pending_per_ip.lock().unwrap().is_empty());
        let (client, server) = socket_pairs(1).pop().unwrap();
        clients.push(client);
        assert!(mux.register_new(server, "127.0.0.2".into(), None).is_ok());
    }

    /// Victim order: a socket with no request bytes, then a keep-alive connection idle at least
    /// 1 s, and only then the newest keep-alive connection.
    #[cfg(unix)]
    #[test]
    fn eviction_prefers_zero_byte_sockets_then_long_idle_keepalive() {
        let mut pairs = socket_pairs(4);
        let now = Instant::now();
        let entry = |conn: MuxConn, idle: Duration| MuxEntry {
            conn,
            parked_at: now - idle,
            deadline: KEEPALIVE_IDLE_TIMEOUT,
            _ip_slot: None,
        };
        let (_c0, s0) = pairs.pop().unwrap();
        let (_c1, s1) = pairs.pop().unwrap();
        let (_c2, s2) = pairs.pop().unwrap();
        let (_c3, s3) = pairs.pop().unwrap();
        let entries = [
            entry(MuxConn::KeepAlive(keepalive_conn(s0)), Duration::from_millis(100)),
            entry(MuxConn::KeepAlive(keepalive_conn(s1)), Duration::from_secs(5)),
            entry(
                MuxConn::New {
                    stream: s2,
                    peer_ip: "127.0.0.1".into(),
                    fd_permit: None,
                },
                Duration::from_millis(10),
            ),
            entry(MuxConn::KeepAlive(keepalive_conn(s3)), Duration::from_millis(0)),
        ];
        assert_eq!(pick_eviction_victim(entries.iter().enumerate(), now), Some((2, true)));
        let no_new = [0usize, 1, 3];
        assert_eq!(
            pick_eviction_victim(no_new.iter().map(|&i| (i, &entries[i])), now),
            Some((1, true))
        );
        let fresh_only = [0usize, 3];
        assert_eq!(
            pick_eviction_victim(fresh_only.iter().map(|&i| (i, &entries[i])), now),
            Some((3, false)),
            "with no other victim, the connection whose park went over the cap is closed"
        );
    }

    /// A full reactor keeps a keep-alive connection that is parked again after a response and
    /// closes the oldest socket that has sent nothing instead.
    #[cfg(unix)]
    #[test]
    fn full_reactor_evicts_a_zero_byte_socket_for_a_keepalive_park() {
        let (mux, wake_rx) = KeepAliveMux::new(64).unwrap();
        let queue = Arc::new(WorkQueue::new(16));
        let shutdown = Arc::new(AtomicBool::new(false));
        let draining = Arc::new(AtomicBool::new(false));
        let reactor = {
            let (m, q, s, d) = (mux.clone(), queue.clone(), shutdown.clone(), draining.clone());
            thread::spawn(move || run_keepalive_mux(m, wake_rx, q, None, s, d))
        };
        // Each parked socket holds a share of its own descriptor budget.
        let budget: &'static crate::server::FdBudget =
            Box::leak(Box::new(crate::server::FdBudget::new(1_024)));
        let mut zero_byte_clients = Vec::new();
        for (client, server) in socket_pairs(64) {
            zero_byte_clients.push(client);
            let permit = budget.try_acquire().expect("descriptor permit");
            assert!(mux.register_new(server, "127.0.0.2".into(), Some(permit)).is_ok());
            // Distinct parked_at values so the first socket is the oldest.
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(budget.in_use(), 64);
        let (mut ka_client, ka_server) = socket_pairs(1).pop().unwrap();
        let evicted_before = HTTP_ADMISSION_EVICTED.load(Ordering::Relaxed);
        mux.park(keepalive_conn(ka_server));

        // The oldest zero-byte socket is closed: its client reads EOF.
        let oldest = &zero_byte_clients[0];
        oldest.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0u8; 1];
        assert_eq!((&*oldest).read(&mut buf).unwrap(), 0, "the oldest zero-byte socket is evicted");
        // The reactor counts the eviction just after it closes the socket, so the client can
        // read EOF before the count moves; wait for it, as for the descriptor share below.
        let start = Instant::now();
        while HTTP_ADMISSION_EVICTED.load(Ordering::Relaxed) <= evicted_before {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "the eviction was never counted: {} evicted, {evicted_before} before the park",
                HTTP_ADMISSION_EVICTED.load(Ordering::Relaxed)
            );
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(mux.tracked_count.load(Ordering::Acquire), 64);
        // The share is given back just after the socket closes.
        let start = Instant::now();
        while budget.in_use() != 63 {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "the evicted socket kept its descriptor share: {} in use",
                budget.in_use()
            );
            thread::sleep(Duration::from_millis(1));
        }

        // The keep-alive connection is still parked: its next request reaches the queue.
        ka_client.write_all(b"GET /health HTTP/1.1\r\n\r\n").unwrap();
        let start = Instant::now();
        while queue.is_empty() {
            assert!(start.elapsed() < Duration::from_secs(5), "keep-alive request never queued");
            thread::sleep(Duration::from_millis(5));
        }
        assert!(matches!(queue.pop(), Some(WorkItem::Ready(_))));

        shutdown.store(true, Ordering::Release);
        mux.wake();
        reactor.join().unwrap();
    }

    /// A new connection keeps its descriptor budget share in the reactor and the admission
    /// queue, gets it back with the socket when either refuses it or when its queue wait expires,
    /// and gives it back only when the socket is dropped (served, answered `503`, or closed at
    /// shutdown).
    #[cfg(unix)]
    #[test]
    fn descriptor_permits_stay_with_the_socket_until_it_closes() {
        let budget: &'static crate::server::FdBudget =
            Box::leak(Box::new(crate::server::FdBudget::new(1_024)));
        let permit = || Some(budget.try_acquire().expect("descriptor permit"));
        let mut clients = Vec::new();

        // Reactor: 64 parked sockets hold 64 shares; the refused 65th comes back with its own.
        let (mux, _wake_rx) = KeepAliveMux::new(1).unwrap();
        for (client, server) in socket_pairs(64) {
            clients.push(client);
            assert!(mux.register_new(server, "127.0.0.1".into(), permit()).is_ok());
        }
        assert_eq!(budget.in_use(), 64);
        let (client, server) = socket_pairs(1).pop().unwrap();
        clients.push(client);
        let Err(refused) = mux.register_new(server, "127.0.0.1".into(), permit()) else {
            panic!("a full reactor must hand the socket back");
        };
        assert!(refused.1.is_some(), "the refused socket keeps its share for its 503");
        assert_eq!(budget.in_use(), 65);
        drop(refused);
        assert_eq!(budget.in_use(), 64);
        // Entries leaving the reactor give their shares back.
        let parked: Vec<MuxEntry> = mux.inbox.lock().unwrap().drain(..).collect();
        mux.release(parked.len());
        drop(parked);
        assert_eq!(budget.in_use(), 0);

        // Queue: an expired new connection is handed out with its share for the 503.
        let queue = WorkQueue::new(16);
        for (client, server) in socket_pairs(3) {
            clients.push(client);
            assert!(queue.try_push_new(server, "127.0.0.1".into(), permit()).is_ok());
        }
        assert_eq!(budget.in_use(), 3);
        let expired = queue.drain_expired_new(Duration::ZERO);
        assert_eq!(expired.len(), 3);
        assert!(expired.iter().all(|(_, p)| p.is_some()));
        assert_eq!(budget.in_use(), 3, "expired connections keep their shares until answered");
        drop(expired);
        assert_eq!(budget.in_use(), 0);

        // A keep-alive connection carries its share through the queue; close() drops the queued
        // new connections and their shares at once.
        for (client, server) in socket_pairs(2) {
            clients.push(client);
            assert!(queue.try_push_new(server, "127.0.0.1".into(), permit()).is_ok());
        }
        let (client, server) = socket_pairs(1).pop().unwrap();
        clients.push(client);
        let mut conn = keepalive_conn(server);
        conn.fd_permit = permit();
        queue.push_ready(conn);
        assert_eq!(budget.in_use(), 3);
        queue.close();
        assert_eq!(budget.in_use(), 1);
        let ready = queue.pop();
        assert!(matches!(&ready, Some(WorkItem::Ready(c)) if c.fd_permit.is_some()));
        assert_eq!(budget.in_use(), 1, "a popped connection keeps its share while it is served");
        drop(ready);
        assert_eq!(budget.in_use(), 0);

        // A full queue hands a new connection back with its share.
        let full = WorkQueue::new(16);
        for (client, server) in socket_pairs(16) {
            clients.push(client);
            assert!(full.try_push_new(server, "127.0.0.1".into(), None).is_ok());
        }
        let (client, server) = socket_pairs(1).pop().unwrap();
        clients.push(client);
        let Err((_stream, refused_permit)) = full.try_push_new(server, "127.0.0.1".into(), permit())
        else {
            panic!("a full queue must hand the connection back");
        };
        assert!(refused_permit.is_some());
        drop(refused_permit);
        assert_eq!(budget.in_use(), 0);
    }

    /// Everything a client reads until the server closes the socket.
    #[cfg(unix)]
    fn read_until_closed(client: &TcpStream) -> String {
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut raw = Vec::new();
        let mut reader = client;
        let _ = reader.read_to_end(&mut raw);
        String::from_utf8_lossy(&raw).into_owned()
    }

    /// The JSON body of a raw HTTP response.
    #[cfg(unix)]
    fn response_json(raw: &str) -> crate::codec::json::JsonValue {
        let body = raw.split("\r\n\r\n").nth(1).unwrap_or("");
        crate::codec::json::parse(body).unwrap_or_else(|e| panic!("{e}: {raw}"))
    }

    /// Every admission `503` body carries `"reason": "overloaded"` and a `retry_after_ms` of
    /// 1000 next to its message, so a coordinator that forwards only the body can still give
    /// its client `Retry-After`.
    #[test]
    fn admission_503_body_and_response_carry_the_retry_hint() {
        let v = crate::codec::json::parse(&admission_503_body("server overloaded: admission queue full"))
            .expect("JSON body");
        assert_eq!(
            v.get("error").and_then(|x| x.as_str()),
            Some("server overloaded: admission queue full")
        );
        assert_eq!(v.get("reason").and_then(|x| x.as_str()), Some("overloaded"));
        assert_eq!(v.get("retry_after_ms").and_then(|x| x.as_u64()), Some(1_000));
        let resp = admission_503_response("coordinator overloaded: admission queue timeout");
        assert_eq!(resp.status, 503);
        let header = |name: &str| {
            resp.extra_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
        };
        assert_eq!(header("Retry-After").as_deref(), Some("1"));
        assert_eq!(header(OVERLOADED_HEADER).as_deref(), Some("admission"));
        assert!(String::from_utf8_lossy(&resp.body).contains("admission queue timeout"));
    }

    /// The overflow pool's `503` gives the descriptor budget share back once the socket is
    /// closed, for a new connection and for a keep-alive connection, and the client reads the
    /// whole admission `503` with its retry hint first.
    #[cfg(unix)]
    #[test]
    fn overflow_503_answers_and_gives_the_descriptor_share_back() {
        let budget: &'static crate::server::FdBudget =
            Box::leak(Box::new(crate::server::FdBudget::new(1_024)));

        // A new connection refused at the descriptor budget, the queue or the reactor cap.
        let (mut client, server) = socket_pairs(1).pop().unwrap();
        client.write_all(b"GET /api/v1/query HTTP/1.1\r\n\r\n").unwrap();
        let permit = budget.try_acquire().expect("descriptor permit");
        assert_eq!(budget.in_use(), 1);
        answer_overflow_503(
            OverflowItem::New(server, Some(permit)),
            None,
            "server overloaded: admission queue full",
        );
        assert_eq!(budget.in_use(), 0, "the share is given back once the 503 is sent");
        let raw = read_until_closed(&client);
        assert!(raw.starts_with("HTTP/1.1 503"), "{raw}");
        assert!(raw.contains("Retry-After: 1\r\n"), "{raw}");
        assert!(raw.contains("X-TrajectDB-Overloaded: admission\r\n"), "{raw}");
        let v = response_json(&raw);
        assert_eq!(v.get("retry_after_ms").and_then(|x| x.as_u64()), Some(1_000));
        assert_eq!(v.get("reason").and_then(|x| x.as_str()), Some("overloaded"));

        // A keep-alive connection whose next request found the queue full or waited too long.
        let (client, server) = socket_pairs(1).pop().unwrap();
        let mut conn = keepalive_conn(server);
        conn.fd_permit = Some(budget.try_acquire().expect("descriptor permit"));
        assert_eq!(budget.in_use(), 1);
        answer_overflow_503(
            OverflowItem::Ready(conn),
            None,
            "server overloaded: admission queue timeout",
        );
        assert_eq!(budget.in_use(), 0);
        let raw = read_until_closed(&client);
        assert!(raw.starts_with("HTTP/1.1 503"), "{raw}");
        assert!(raw.contains("admission queue timeout"), "{raw}");
    }

    /// A new socket parked in the reactor that never sends a byte is closed by the deadline
    /// sweep, and its descriptor budget share comes back with it.
    #[cfg(unix)]
    #[test]
    fn reactor_deadline_sweep_gives_the_descriptor_share_back() {
        let budget: &'static crate::server::FdBudget =
            Box::leak(Box::new(crate::server::FdBudget::new(1_024)));
        let (mux, wake_rx) = KeepAliveMux::new(64).unwrap();
        let queue = Arc::new(WorkQueue::new(16));
        let shutdown = Arc::new(AtomicBool::new(false));
        let draining = Arc::new(AtomicBool::new(false));
        let reactor = {
            let (m, q, s, d) = (mux.clone(), queue.clone(), shutdown.clone(), draining.clone());
            thread::spawn(move || run_keepalive_mux(m, wake_rx, q, None, s, d))
        };
        let (client, server) = socket_pairs(1).pop().unwrap();
        // Park it as `register_new` does, with a deadline that has already passed.
        assert!(mux.try_reserve());
        mux.inbox.lock().unwrap().push_back(MuxEntry {
            conn: MuxConn::New {
                stream: server,
                peer_ip: "127.0.0.1".into(),
                fd_permit: Some(budget.try_acquire().expect("descriptor permit")),
            },
            parked_at: Instant::now(),
            deadline: Duration::ZERO,
            _ip_slot: None,
        });
        mux.wake();
        assert_eq!(budget.in_use(), 1);
        // The sweep runs about once a second.
        let start = Instant::now();
        while budget.in_use() != 0 {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "the expired socket kept its descriptor share"
            );
            thread::sleep(Duration::from_millis(5));
        }
        assert!(read_until_closed(&client).is_empty(), "closed without a response");
        assert!(queue.is_empty(), "an expired socket never reaches a worker");
        // The `poll(2)` reactor releases its slots just after it closes the sockets.
        while mux.tracked_count.load(Ordering::Acquire) != 0 {
            assert!(start.elapsed() < Duration::from_secs(10), "the reactor kept the slot");
            thread::sleep(Duration::from_millis(5));
        }

        shutdown.store(true, Ordering::Release);
        mux.wake();
        reactor.join().unwrap();
    }

    /// A worker that panics while serving a connection gives the connection's descriptor budget
    /// share back as it unwinds, because the share lives inside the connection the worker owns.
    #[cfg(unix)]
    #[test]
    fn worker_panic_gives_the_descriptor_share_back() {
        let budget: &'static crate::server::FdBudget =
            Box::leak(Box::new(crate::server::FdBudget::new(1_024)));
        let (client, server) = socket_pairs(1).pop().unwrap();
        let mut conn = keepalive_conn(server);
        conn.fd_permit = Some(budget.try_acquire().expect("descriptor permit"));
        let item = WorkItem::Ready(conn);
        assert_eq!(budget.in_use(), 1);
        // The same shape as the worker loop: the item moves into a `catch_unwind` closure.
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let WorkItem::Ready(conn) = item else {
                return;
            };
            let _serving = conn;
            panic!("request handler panicked");
        }));
        assert!(outcome.is_err());
        assert_eq!(budget.in_use(), 0, "the panicking worker kept the descriptor share");
        assert!(read_until_closed(&client).is_empty(), "the socket is closed");
    }

    /// The flag follows the last request on the connection.
    #[cfg(unix)]
    #[test]
    fn overload_aware_flag_follows_the_request_header() {
        let (_client, server) = socket_pairs(1).pop().unwrap();
        let mut conn = KeepAliveConn {
            reader: BufReader::new(MaybeTlsStream::Plain(server)),
            peer_ip: "127.0.0.1".into(),
            requests_served: 0,
            idle_since: Instant::now(),
            overload_aware: false,
            fd_permit: None,
        };
        let mut req = HttpRequest {
            method: "GET".into(),
            path: "/health".into(),
            query: String::new(),
            headers: Default::default(),
            body: Vec::new(),
        };
        req.headers
            .insert(OVERLOAD_AWARE_HEADER.to_string(), "1".to_string());
        conn.note_request(&req);
        assert!(conn.overload_aware);
        req.headers.remove(OVERLOAD_AWARE_HEADER);
        conn.note_request(&req);
        assert!(!conn.overload_aware);
    }

    /// Hybrid cgroup v1+v2 hosts (where root v2 `memory.max` is `"max"`) and nested cgroup
    /// hierarchies reported via `/proc/self/cgroup` resolve to the tightest effective byte limit.
    #[test]
    fn cgroup_memory_limit_handles_hybrid_and_nested_hierarchies() {
        let base = std::env::temp_dir().join(format!(
            "trajectdb_cgroup_test_{}",
            crate::SpanId::new_random().to_hex()
        ));
        let v2_root = base.join("v2");
        let v1_root = base.join("v1");
        let pod_slice = v2_root.join("kubepods.slice/pod1");
        let ctr_dir = pod_slice.join("ctr1");
        let v1_docker = v1_root.join("docker/abc123");
        std::fs::create_dir_all(&ctr_dir).unwrap();
        std::fs::create_dir_all(&v1_docker).unwrap();

        // 1. Hybrid host: v2 root says "max", v1 root holds 1 GiB. Must not short-circuit on "max".
        std::fs::write(v2_root.join("memory.max"), "max\n").unwrap();
        std::fs::write(v1_root.join("memory.limit_in_bytes"), format!("{GIB}\n")).unwrap();
        assert_eq!(
            cgroup_memory_limit_from_roots(&v2_root, &v1_root, Some("0::/\n4:memory:/\n")),
            Some(GIB)
        );

        // 2. Nested v2 hierarchy: leaf is "max", parent slice has 512 MiB, v1 is unlimited.
        std::fs::write(v1_root.join("memory.limit_in_bytes"), "9223372036854771712\n").unwrap();
        std::fs::write(pod_slice.join("memory.max"), format!("{}\n", GIB / 2)).unwrap();
        std::fs::write(ctr_dir.join("memory.max"), "max\n").unwrap();
        let proc_v2 = "0::/kubepods.slice/pod1/ctr1\n";
        assert_eq!(
            cgroup_memory_limit_from_roots(&v2_root, &v1_root, Some(proc_v2)),
            Some(GIB / 2)
        );

        // 3. Nested v2 leaf (2 GiB) looser than parent slice (512 MiB): tightest limit wins.
        std::fs::write(ctr_dir.join("memory.max"), format!("{}\n", 2 * GIB)).unwrap();
        assert_eq!(
            cgroup_memory_limit_from_roots(&v2_root, &v1_root, Some(proc_v2)),
            Some(GIB / 2)
        );

        // 4. Nested v2 leaf tighter (256 MiB) than parent slice (512 MiB): leaf wins.
        std::fs::write(ctr_dir.join("memory.max"), format!("{}\n", GIB / 4)).unwrap();
        assert_eq!(
            cgroup_memory_limit_from_roots(&v2_root, &v1_root, Some(proc_v2)),
            Some(GIB / 4)
        );

        // 5. Nested v1 memory controller (co-mounted with cpu) with 384 MiB limit.
        let v1_limit = 384 * 1024 * 1024;
        std::fs::write(v1_docker.join("memory.limit_in_bytes"), format!("{v1_limit}\n")).unwrap();
        let proc_v1 = "0::/\n8:cpu,memory:/docker/abc123\n";
        assert_eq!(
            cgroup_memory_limit_from_roots(&v2_root, &v1_root, Some(proc_v1)),
            Some(v1_limit)
        );

        // 6. Path traversal components in `/proc/self/cgroup` are safely rejected.
        assert_eq!(
            cgroup_memory_limit_from_roots(&v2_root, &v1_root, Some("0::/../../etc\n")),
            Some(9_223_372_036_854_771_712)
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// Sub-1-GiB containers scale default `max_connections` down below 4,096 so parked read
    /// buffers stay within a small fraction of the container's memory limit, and very low
    /// open-file limits still cap `max_connections` below 3/4 of `RLIMIT_NOFILE`.
    #[test]
    fn sub_1gib_cgroup_and_low_nofile_scale_default_connections() {
        for (cgroup_mib, expected_conns) in [(512u64, 2_048usize), (256, 1_024), (128, 512)] {
            let cgroup_bytes = cgroup_mib * 1024 * 1024;
            let budget = admission_memory_budget(64 * GIB, Some(cgroup_bytes));
            assert_eq!(budget, cgroup_bytes / 4);
            let (_, conns) = http_admission_limits(budget, 65_536, None, None);
            assert_eq!(conns, expected_conns, "cgroup {cgroup_mib} MiB");
            assert!(
                (conns as u64) * 16 * 1024 <= budget / 4,
                "parked read buffers must stay within 1/4 of the admission memory budget"
            );
        }
        // Very low RLIMIT_NOFILE caps connections strictly below the process descriptor limit.
        assert_eq!(http_admission_limits(4 * GIB, 64, None, None).1, 48);
    }

    /// While draining, both readiness reactor loops (`epoll` and `poll`) drop idle keep-alive
    /// sockets immediately and still expire zero-byte new sockets once their deadline passes,
    /// releasing their reactor slots and descriptor permits.
    #[cfg(unix)]
    #[test]
    fn reactor_drain_drops_keepalive_and_still_expires_new_connections() {
        for use_poll_fallback in [false, true] {
            let budget: &'static crate::server::FdBudget =
                Box::leak(Box::new(crate::server::FdBudget::new(1_024)));
            let (mux, wake_rx) = KeepAliveMux::new(64).unwrap();
            let queue = Arc::new(WorkQueue::new(16));
            let shutdown = Arc::new(AtomicBool::new(false));
            let draining = Arc::new(AtomicBool::new(false));
            let reactor = {
                let (m, q, s, d) = (mux.clone(), queue.clone(), shutdown.clone(), draining.clone());
                thread::spawn(move || {
                    if use_poll_fallback {
                        run_keepalive_mux_poll(m, wake_rx, q, None, s, d);
                    } else {
                        run_keepalive_mux(m, wake_rx, q, None, s, d);
                    }
                })
            };

            let mut pairs = socket_pairs(2);
            let (ka_client, ka_server) = pairs.pop().unwrap();
            let (new_client, new_server) = pairs.pop().unwrap();

            let mut ka = keepalive_conn(ka_server);
            ka.fd_permit = Some(budget.try_acquire().expect("ka descriptor permit"));
            mux.park(ka);

            assert!(mux.try_reserve());
            mux.inbox.lock().unwrap().push_back(MuxEntry {
                conn: MuxConn::New {
                    stream: new_server,
                    peer_ip: "127.0.0.1".into(),
                    fd_permit: Some(budget.try_acquire().expect("new descriptor permit")),
                },
                parked_at: Instant::now(),
                deadline: Duration::from_millis(150),
                _ip_slot: None,
            });
            mux.wake();
            assert_eq!(budget.in_use(), 2);

            // Start draining: idle keep-alive closes promptly, while the zero-byte new socket
            // must also be swept once its deadline passes during drain.
            draining.store(true, Ordering::SeqCst);
            mux.wake();

            assert!(
                read_until_closed(&ka_client).is_empty(),
                "idle keep-alive socket must close immediately when draining starts (poll={use_poll_fallback})"
            );
            assert!(
                read_until_closed(&new_client).is_empty(),
                "zero-byte new socket must expire even while draining (poll={use_poll_fallback})"
            );

            let start = Instant::now();
            while budget.in_use() != 0 || mux.tracked_count.load(Ordering::Acquire) != 0 {
                assert!(
                    start.elapsed() < Duration::from_secs(5),
                    "expired sockets kept permits/slots while draining (poll={use_poll_fallback}, in_use={}, tracked={})",
                    budget.in_use(),
                    mux.tracked_count.load(Ordering::Acquire),
                );
                thread::sleep(Duration::from_millis(5));
            }
            assert!(queue.is_empty());

            shutdown.store(true, Ordering::Release);
            mux.wake();
            reactor.join().unwrap();
        }
    }
}

/// The thread-pool health probe listeners and the keep-alive wait used on targets without the
/// Unix readiness reactor. Each test builds its own `HealthConnLimits`, so they share no state.
#[cfg(all(test, not(unix)))]
mod non_unix_listener_tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// Connected `(client, server)` pair on loopback.
    fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    #[test]
    fn health_ip_cap_keeps_one_address_below_the_queue() {
        let remote = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3));
        let loopback_v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let loopback_v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let remote_cap = non_unix_health_ip_cap(remote);
        let loopback_cap = non_unix_health_ip_cap(loopback_v4);
        assert_eq!(remote_cap, HEALTH_MAX_CONNS_PER_IP.min(HEALTH_NON_UNIX_QUEUE / 4));
        assert_eq!(loopback_cap, HEALTH_MAX_CONNS_LOOPBACK_IP.min(HEALTH_NON_UNIX_QUEUE / 2));
        assert_eq!(non_unix_health_ip_cap(loopback_v6), loopback_cap);
        for cap in [remote_cap, loopback_cap] {
            assert!(cap > 0, "a probe must be admitted");
            assert!(cap < HEALTH_NON_UNIX_QUEUE, "one address must not fill the queue");
        }
    }

    #[test]
    fn health_slots_enforce_per_address_caps_and_release_on_drop() {
        let limits = Arc::new(HealthConnLimits::default());
        let remote = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3));
        let other = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 4));
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let remote_cap = non_unix_health_ip_cap(remote);
        let loopback_cap = non_unix_health_ip_cap(loopback);

        let mut remote_slots = Vec::new();
        for _ in 0..remote_cap {
            remote_slots.push(try_acquire_health_slot(&limits, remote).expect("under the per-address cap"));
        }
        assert!(try_acquire_health_slot(&limits, remote).is_none(), "per-address cap");
        let other_slot = try_acquire_health_slot(&limits, other).expect("another address has its own count");
        let mut loopback_slots = Vec::new();
        for _ in 0..loopback_cap {
            loopback_slots.push(try_acquire_health_slot(&limits, loopback).expect("under the loopback cap"));
        }
        assert!(try_acquire_health_slot(&limits, loopback).is_none(), "loopback cap");
        {
            let counts = limits.counts.lock().unwrap();
            assert_eq!(counts.0.get(&remote), Some(&remote_cap));
            assert_eq!(counts.0.get(&loopback), Some(&loopback_cap));
            assert_eq!(counts.0.get(&other), Some(&1));
            assert_eq!(counts.1, remote_cap + loopback_cap + 1);
        }

        // A released slot can be taken again.
        drop(remote_slots.pop());
        remote_slots.push(try_acquire_health_slot(&limits, remote).expect("a released slot is reusable"));

        // A worker that panics while it holds a slot still releases it.
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _slot = other_slot;
            panic!("injected worker panic while holding a health slot");
        }));
        assert!(panicked.is_err());
        assert_eq!(limits.counts.lock().unwrap().0.get(&other), None);

        drop(remote_slots);
        drop(loopback_slots);
        let counts = limits.counts.lock().unwrap();
        assert!(counts.0.is_empty(), "every per-address count returns to zero");
        assert_eq!(counts.1, 0, "the total returns to zero");
    }

    #[test]
    fn health_slots_enforce_the_total_cap() {
        let limits = Arc::new(HealthConnLimits::default());
        let per_ip = non_unix_health_ip_cap(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut held = Vec::with_capacity(HEALTH_MAX_TOTAL_CONNS);
        for i in 0..HEALTH_MAX_TOTAL_CONNS {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000u32 + (i / per_ip) as u32));
            held.push(try_acquire_health_slot(&limits, ip).expect("under both caps"));
        }
        let fresh = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        assert!(try_acquire_health_slot(&limits, fresh).is_none(), "total cap");
        drop(held.pop());
        assert!(try_acquire_health_slot(&limits, fresh).is_some(), "a released slot is reusable");
        drop(held);
        assert_eq!(limits.counts.lock().unwrap().1, 0);
    }

    #[test]
    fn probe_headers_follow_the_deadlines_and_size_limit() {
        // Complete headers that are already there are returned.
        let (mut client, mut server) = socket_pair();
        client.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        match read_health_probe_headers(&mut server, Instant::now()) {
            HealthHeaders::Complete(buf) => assert!(buf.ends_with(b"\r\n\r\n")),
            _ => panic!("complete headers must be returned"),
        }

        // A connection that waited in the queue past both deadlines is still served when its
        // request has already arrived.
        let (mut client, mut server) = socket_pair();
        client.write_all(b"GET /readyz HTTP/1.1\r\n\r\n").unwrap();
        thread::sleep(Duration::from_millis(200));
        let long_ago = Instant::now()
            .checked_sub(HEALTH_HEADER_TIMEOUT * 2)
            .expect("the clock is past twice the header deadline");
        assert!(matches!(
            read_health_probe_headers(&mut server, long_ago),
            HealthHeaders::Complete(_)
        ));

        // A silent connection is closed at the first-byte deadline.
        let (_silent, mut server) = socket_pair();
        let accepted = Instant::now();
        assert!(matches!(
            read_health_probe_headers(&mut server, accepted),
            HealthHeaders::Closed
        ));
        let waited = accepted.elapsed();
        assert!(waited + Duration::from_millis(50) >= HEALTH_FIRST_BYTE_TIMEOUT, "{waited:?}");
        assert!(waited < HEALTH_HEADER_TIMEOUT + Duration::from_secs(2), "{waited:?}");

        // Headers that do not end within `HEALTH_MAX_HEADER_BYTES` are refused.
        let (mut client, mut server) = socket_pair();
        client.write_all(&[b'a'; HEALTH_MAX_HEADER_BYTES]).unwrap();
        assert!(matches!(
            read_health_probe_headers(&mut server, Instant::now()),
            HealthHeaders::TooLarge
        ));
    }

    #[test]
    fn first_line_timeout_is_clamped_by_the_idle_limit() {
        let (_client, server) = socket_pair();
        let queue = WorkQueue::new(16);
        let mut conn = KeepAliveConn {
            reader: BufReader::new(MaybeTlsStream::Plain(server)),
            peer_ip: "127.0.0.1".into(),
            requests_served: 0,
            idle_since: Instant::now(),
            overload_aware: false,
            fd_permit: None,
        };
        // A new connection gets the header deadline.
        assert_eq!(
            non_unix_first_line_timeout(&conn, &queue),
            Duration::from_secs(HEADER_DEADLINE_SECS)
        );
        // Between keep-alive requests, with nothing else queued, the wait is 500 ms.
        conn.requests_served = 1;
        assert_eq!(non_unix_first_line_timeout(&conn, &queue), Duration::from_millis(500));
        // Once `KEEPALIVE_IDLE_TIMEOUT` has passed since the last response, the wait is 1 ms.
        conn.idle_since = Instant::now()
            .checked_sub(KEEPALIVE_IDLE_TIMEOUT + Duration::from_secs(1))
            .expect("the clock is past the keep-alive idle timeout");
        assert_eq!(non_unix_first_line_timeout(&conn, &queue), Duration::from_millis(1));
    }
}

#[cfg(test)]
mod internal_dremel_auth_tests {
    use super::*;

    #[test]
    fn internal_dremel_mtls_without_token_requires_admin_and_debug_redacts_token() {
        let mut headers = HashMap::new();
        headers.insert("x-trajectdb-internal-dremel".to_string(), "1".to_string());
        let req = HttpRequest {
            method: "POST".to_string(),
            path: "/api/v1/internal/dremel/query".to_string(),
            query: String::new(),
            headers,
            body: Vec::new(),
        };

        let mtls_no_token = HttpSecurityPolicy {
            use_tls: true,
            require_client_auth: true,
            internal_peer_token: None,
            ..Default::default()
        };
        let reader = crate::engine::AuthenticatedPrincipal {
            actor: "reader".to_string(),
            resolved_role: Some("reader".to_string()),
            is_admin: false,
            is_superuser: false,
            can_write: false,
            tenant_scopes: Vec::new(),
            unscoped_single_tenant: false,
            auth_method: "api_key",
            forwarding_credential: None,
        };
        let admin = crate::engine::AuthenticatedPrincipal {
            actor: "admin".to_string(),
            resolved_role: Some("admin".to_string()),
            is_admin: true,
            is_superuser: true,
            can_write: true,
            tenant_scopes: Vec::new(),
            unscoped_single_tenant: true,
            auth_method: "api_key",
            forwarding_credential: None,
        };

        let denied = crate::server::routes::enforce_internal_dremel_auth(&req, &reader, &mtls_no_token)
            .expect("same-CA mTLS without --raft-peer-token MUST refuse non-admin");
        assert_eq!(denied.status, 403);
        assert!(
            crate::server::routes::enforce_internal_dremel_auth(&req, &admin, &mtls_no_token)
                .is_none(),
            "same-CA mTLS without --raft-peer-token must allow admin"
        );

        let mtls_with_token = HttpSecurityPolicy {
            use_tls: true,
            require_client_auth: true,
            internal_peer_token: Some("super-secret-peer-tok".to_string()),
            ..Default::default()
        };
        let dbg = format!("{mtls_with_token:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("super-secret-peer-tok"));

        let mut req_tok = req.clone();
        req_tok
            .headers
            .insert("x-trajectdb-cluster-token".to_string(), "super-secret-peer-tok".to_string());
        assert!(
            crate::server::routes::enforce_internal_dremel_auth(&req_tok, &reader, &mtls_with_token)
                .is_none(),
            "matching cluster peer token must authorize internal dremel request"
        );
    }

    #[test]
    fn allowed_hosts_policy_matches_cli_flag_and_optional_port_while_blocking_foreign_hosts() {
        let policy = HttpSecurityPolicy {
            allowed_hosts: vec![
                "trajectdb-readers.ns.svc.cluster.local".to_string(),
                "10.244.0.15:4318".to_string(),
                "*".to_string(),
            ],
            serving_port: Some(4318),
            use_tls: false,
            ..Default::default()
        };

        let make_req = |host: &str, extra: &[(&str, &str)]| {
            let mut headers = HashMap::new();
            headers.insert("host".to_string(), host.to_string());
            headers.insert("content-type".to_string(), "application/json".to_string());
            for (k, v) in extra {
                headers.insert((*k).to_string(), (*v).to_string());
            }
            HttpRequest {
                method: "POST".to_string(),
                path: "/api/v1/query".to_string(),
                query: String::new(),
                headers,
                body: br#"{"query":"SELECT 1"}"#.to_vec(),
            }
        };

        // Host-only allowlist entry accepts both bare FQDN and explicit port.
        assert!(
            check_cross_site_request_with_policy(
                &make_req("trajectdb-readers.ns.svc.cluster.local:4318", &[]),
                false,
                false,
                false,
                &policy,
            )
            .is_ok()
        );
        assert!(
            check_cross_site_request_with_policy(
                &make_req("trajectdb-readers.ns.svc.cluster.local", &[]),
                false,
                false,
                false,
                &policy,
            )
            .is_ok()
        );

        // Explicit host:port allowlist entry matches only that exact port.
        assert!(
            check_cross_site_request_with_policy(
                &make_req("10.244.0.15:4318", &[]),
                false,
                false,
                false,
                &policy,
            )
            .is_ok()
        );
        assert!(
            check_cross_site_request_with_policy(
                &make_req("10.244.0.15:9999", &[]),
                false,
                false,
                false,
                &policy,
            )
            .is_err()
        );

        // Wildcard entry in allowlist is ignored and foreign Host headers remain rejected.
        assert!(
            check_cross_site_request_with_policy(
                &make_req("untrusted.example:4318", &[]),
                false,
                false,
                false,
                &policy,
            )
            .is_err()
        );

        // Browser Origin and Sec-Fetch-Site checks remain strictly enforced even for allowed hosts.
        assert!(
            check_cross_site_request_with_policy(
                &make_req(
                    "trajectdb-readers.ns.svc.cluster.local:4318",
                    &[("origin", "https://untrusted.example")],
                ),
                false,
                false,
                false,
                &policy,
            )
            .is_err()
        );
        assert!(
            check_cross_site_request_with_policy(
                &make_req(
                    "trajectdb-readers.ns.svc.cluster.local:4318",
                    &[("sec-fetch-site", "cross-site")],
                ),
                false,
                false,
                false,
                &policy,
            )
            .is_err()
        );

        // Mutual TLS listener accepts non-loopback cluster Host headers while still blocking foreign Origin.
        let mtls_policy = HttpSecurityPolicy {
            use_tls: true,
            require_client_auth: true,
            serving_port: Some(4318),
            ..Default::default()
        };
        assert!(
            check_cross_site_request_with_policy(
                &make_req("trajectdb-readers.ns.svc.cluster.local:4318", &[]),
                false,
                false,
                false,
                &mtls_policy,
            )
            .is_ok()
        );
        assert!(
            check_cross_site_request_with_policy(
                &make_req(
                    "trajectdb-readers.ns.svc.cluster.local:4318",
                    &[("origin", "https://untrusted.example")],
                ),
                false,
                false,
                false,
                &mtls_policy,
            )
            .is_err()
        );
    }

    #[test]
    fn test_decompress_http_lz4_frames_bounded_single_concat_dependent_overflow_and_corrupt() {
        let make_frame = |blocks: &[(bool, &[u8])]| -> Vec<u8> {
            let mut out = vec![0x04, 0x22, 0x4D, 0x18, 0x40, 0x40, 0x00];
            for &(uncompressed, data) in blocks {
                let len = (data.len() as u32) | if uncompressed { 0x8000_0000 } else { 0 };
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(data);
            }
            out.extend_from_slice(&0u32.to_le_bytes());
            out
        };

        // 1. Single frame with compressed block: literal "abcd" + match offset=4 len=8 ("abcdabcd")
        let blk1 = [0x44u8, b'a', b'b', b'c', b'd', 0x04, 0x00];
        let single = make_frame(&[(false, &blk1)]);
        let mut budget = 1024;
        let dec = decompress_http_lz4_frames_bounded(&single, &mut budget, 1024).unwrap();
        assert_eq!(dec, b"abcdabcdabcd");

        // 2. Concatenated frames (frame1 + uncompressed frame2 "XYZ")
        let mut concat = single.clone();
        concat.extend_from_slice(&make_frame(&[(true, b"XYZ")]));
        let mut budget2 = 1024;
        let dec2 = decompress_http_lz4_frames_bounded(&concat, &mut budget2, 1024).unwrap();
        assert_eq!(dec2, b"abcdabcdabcdXYZ");

        // 3. Dependent blocks: block 1 emits "hello", block 2 back-references offset=5 len=5 ("hello")
        let blk_dep = [0x01u8, 0x05, 0x00]; // 0 literals, match_len = 1+4 = 5, offset = 5
        let dep_frame = make_frame(&[(true, b"hello"), (false, &blk_dep)]);
        let mut budget3 = 1024;
        let dec3 = decompress_http_lz4_frames_bounded(&dep_frame, &mut budget3, 1024).unwrap();
        assert_eq!(dec3, b"hellohello");

        // 4. Budget overflow returns 413
        let mut small_budget = 8;
        let err_413 = decompress_http_lz4_frames_bounded(&single, &mut small_budget, 1024)
            .expect_err("exceeding decompression budget must return 413");
        assert_eq!(err_413.0, 413);

        // 5. Corrupt back-reference offset (> out.len()) returns 400
        let bad_blk = [0x10u8, b'a', 0x09, 0x00]; // literal 'a', offset=9 > 1
        let corrupt = make_frame(&[(false, &bad_blk)]);
        let mut budget5 = 1024;
        let err_400 = decompress_http_lz4_frames_bounded(&corrupt, &mut budget5, 1024)
            .expect_err("corrupt match offset must return 400");
        assert_eq!(err_400.0, 400);
    }
}
