//! Pure-Rust Native Google Cloud Storage (`gs://`) [`ObjectStore`] implementation.
//!
//! Zero external cloud SDK crates — built directly on TrajectDB's native TLS 1.3 (`rustls`)
//! and HTTP/1.1 transport with full GCS JSON API v1 semantics:
//! - `gs://bucket/optional/prefix` URI parsing
//! - Multi-tier authentication chain:
//!   1. Explicit OAuth2 Bearer access token (`GCS_ACCESS_TOKEN` / `TRAJECTDB_GCS_ACCESS_TOKEN`)
//!   2. GCE / GKE Workload Identity Metadata Server
//!      (`http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token`
//!      with `Metadata-Flavor: Google`), cached and auto-refreshed before expiry
//!   3. Local-dev opt-in `gcloud auth print-access-token` CLI helper (`GCS_USE_GCLOUD_AUTH=1`)
//!      OR GCS S3-compatible HMAC keys (`GCS_HMAC_ACCESS_KEY_ID`/`GCS_HMAC_SECRET_ACCESS_KEY` or
//!      `S3_ACCESS_KEY_ID`/`S3_SECRET_ACCESS_KEY` against `https://storage.googleapis.com`)
//! - Simple media upload (`<= 32 MiB`) and GCS resumable chunked upload (`> 32 MiB`)
//! - Single-shot atomic CAS create-if-absent (`ifGenerationMatch=0` -> `Ok(false)` on HTTP 412)
//! - Exact HTTP 206 `Range: bytes=start-end` partial reads and coalesced multi-range GETs
//! - Custom `endpoint` override (e.g. `http://127.0.0.1:<port>`) for deterministic offline tests

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use crate::codec::json;
use crate::crypto::tls::{MaybeTlsStream, TlsClientConfig};
use crate::error::{DbError, Result};
use crate::storage::object_store::{
    plan_coalesced_ranges, ByteRange, CoalescedGetStats, CoalescedRangePlan, HedgeConfig,
    HedgeStats, HedgeTracker, ObjectStore, S3HttpConfig, S3HttpObjectStore,
    DEFAULT_COALESCE_MAX_GAP_BYTES, DEFAULT_COALESCE_MAX_MERGED_BYTES,
};

/// Default GCS JSON API HTTPS endpoint.
pub const DEFAULT_GCS_ENDPOINT: &str = "https://storage.googleapis.com";

/// Default GCE / GKE Workload Identity metadata token endpoint.
pub const DEFAULT_GCE_METADATA_TOKEN_ENDPOINT: &str =
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token";

/// Default simple-upload ceiling (`32 MiB`); payloads larger than this automatically switch
/// to GCS resumable uploads (`uploadType=resumable`).
pub const GCS_SIMPLE_UPLOAD_MAX_BYTES: usize = 32 * 1024 * 1024;

/// Default GCS resumable upload chunk size (`8 MiB`, multiple of GCS's required `256 KiB` quantum).
pub const GCS_RESUMABLE_CHUNK_BYTES: usize = 8 * 1024 * 1024;

/// Default maximum idle persistent HTTP/1.1 + TLS 1.3 keep-alive connections in [`GcsHttpObjectStore`].
pub const DEFAULT_GCS_POOL_MAX_IDLE: usize = 64;

/// Default idle TTL for pooled GCS keep-alive connections (`45s`, safely under GFE idle eviction).
pub const DEFAULT_GCS_POOL_IDLE_TTL_SECS: u64 = 45;

/// Maximum concurrent coalesced range-GET worker threads per `get_ranges_coalesced_with_stats` call.
pub const DEFAULT_GCS_PARALLEL_RANGE_CONCURRENCY: usize = 16;

/// Global upper bound on concurrent hedged GET / Range-GET worker threads so stalled GCS sockets
/// can never exhaust OS thread limits (`EAGAIN`); saturated callers fall back synchronously.
const MAX_ACTIVE_HEDGE_THREADS: usize = 256;
static ACTIVE_HEDGE_THREADS: AtomicUsize = AtomicUsize::new(0);

struct HedgeThreadSlotGuard;

impl Drop for HedgeThreadSlotGuard {
    fn drop(&mut self) {
        ACTIVE_HEDGE_THREADS.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_hedge_thread_slot() -> Option<HedgeThreadSlotGuard> {
    let mut cur = ACTIVE_HEDGE_THREADS.load(Ordering::Acquire);
    loop {
        if cur >= MAX_ACTIVE_HEDGE_THREADS {
            return None;
        }
        match ACTIVE_HEDGE_THREADS.compare_exchange_weak(
            cur,
            cur + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return Some(HedgeThreadSlotGuard),
            Err(next) => cur = next,
        }
    }
}

/// Parsed `gs://bucket/optional/prefix` URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcsUri {
    pub bucket: String,
    pub prefix: Option<String>,
}

/// Parse a `gs://bucket/optional/prefix` URI cleanly, rejecting empty or unsafe bucket names.
pub fn parse_gcs_uri(uri: &str) -> Result<GcsUri> {
    let rest = uri.trim().strip_prefix("gs://").ok_or_else(|| {
        DbError::InvalidArgument(format!(
            "invalid GCS URI '{uri}' (expected gs://<bucket>[/prefix])"
        ))
    })?;
    let (bucket_raw, prefix_raw) = match rest.split_once('/') {
        Some((b, p)) => (b, Some(p)),
        None => (rest, None),
    };
    let bucket = bucket_raw.trim();
    if bucket.is_empty()
        || bucket.contains("..")
        || bucket.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid GCS bucket name in URI '{uri}'"
        )));
    }
    let prefix = prefix_raw
        .map(|p| p.trim().trim_matches('/').to_string())
        .filter(|p| !p.is_empty());
    if let Some(ref p) = prefix
        && p.split('/').any(|seg| seg == "..")
    {
        return Err(DbError::InvalidArgument(format!(
            "unsafe path traversal in GCS URI '{uri}'"
        )));
    }
    Ok(GcsUri {
        bucket: bucket.to_string(),
        prefix,
    })
}

/// Plan coalesced byte ranges within `max_gap_bytes`, capped at `max_merged_bytes`.
pub fn coalesce_byte_ranges(
    ranges: &[ByteRange],
    max_gap_bytes: u64,
    max_merged_bytes: u64,
) -> Result<Vec<CoalescedRangePlan>> {
    plan_coalesced_ranges(ranges, max_gap_bytes, max_merged_bytes)
}

/// GCS object metadata returned by [`GcsHttpObjectStore::head`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcsObjectMeta {
    pub name: String,
    pub size: u64,
    pub generation: Option<String>,
    pub etag: Option<String>,
    pub content_type: Option<String>,
    pub updated_secs: Option<u64>,
}

/// Authentication provider chain for [`GcsHttpObjectStore`].
#[derive(Debug, Clone)]
pub enum GcsAuthSource {
    /// Static OAuth2 Bearer access token (e.g. `GCS_ACCESS_TOKEN`).
    BearerToken(String),
    /// GCE / GKE Workload Identity Metadata Server (`Metadata-Flavor: Google`),
    /// cached and auto-refreshed ahead of expiry.
    MetadataServer { endpoint: String },
    /// Local-dev opt-in CLI helper (`gcloud auth print-access-token`), cached for 45 min.
    GcloudCli,
    /// GCS S3-compatible XML API HMAC keys (`S3_ACCESS_KEY_ID` / `S3_SECRET_ACCESS_KEY`
    /// or `GCS_HMAC_ACCESS_KEY_ID` / `GCS_HMAC_SECRET_ACCESS_KEY`).
    Hmac {
        access_key: String,
        secret_key: String,
    },
    /// Automatic GCP auth chain:
    /// 1) Explicit OAuth2 Bearer token (if provided)
    /// 2) GCE / GKE Metadata Server (`Metadata-Flavor: Google`, cached with auto-refresh)
    /// 3) Optional `gcloud auth print-access-token` CLI helper (only when `allow_gcloud_fallback == true`)
    ///    OR GCS HMAC S3-compatible credentials (if `hmac_fallback` is configured).
    Auto {
        explicit_token: Option<String>,
        metadata_endpoint: String,
        allow_gcloud_fallback: bool,
        hmac_fallback: Option<(String, String)>,
    },
    /// Unauthenticated requests (for local emulators or public buckets when explicitly configured).
    Anonymous,
}

impl Default for GcsAuthSource {
    fn default() -> Self {
        Self::from_env()
    }
}

impl GcsAuthSource {
    /// Resolve the default GCS auth chain from environment variables:
    /// 1. `GCS_ACCESS_TOKEN` / `TRAJECTDB_GCS_ACCESS_TOKEN`
    /// 2. GCE Metadata Server (honoring optional `GCE_METADATA_HOST` override)
    /// 3. Opt-in `GCS_USE_GCLOUD_AUTH=1` / `TRAJECTDB_GCS_USE_GCLOUD_AUTH=1` OR HMAC keys
    ///    (`GCS_HMAC_ACCESS_KEY_ID`+`GCS_HMAC_SECRET_ACCESS_KEY` or
    ///    `S3_ACCESS_KEY_ID`+`S3_SECRET_ACCESS_KEY`).
    pub fn from_env() -> Self {
        let explicit_token = std::env::var("GCS_ACCESS_TOKEN")
            .ok()
            .or_else(|| std::env::var("TRAJECTDB_GCS_ACCESS_TOKEN").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let metadata_endpoint = std::env::var("TRAJECTDB_GCS_METADATA_ENDPOINT")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                std::env::var("GCE_METADATA_HOST")
                    .ok()
                    .map(|h| h.trim().to_string())
                    .filter(|h| !h.is_empty())
                    .map(|h| {
                        let base = if h.starts_with("http://") || h.starts_with("https://") {
                            h.trim_end_matches('/').to_string()
                        } else {
                            format!("http://{}", h.trim_end_matches('/'))
                        };
                        format!(
                            "{base}/computeMetadata/v1/instance/service-accounts/default/token"
                        )
                    })
            })
            .unwrap_or_else(|| DEFAULT_GCE_METADATA_TOKEN_ENDPOINT.to_string());

        let allow_gcloud_fallback = std::env::var("GCS_USE_GCLOUD_AUTH")
            .ok()
            .or_else(|| std::env::var("TRAJECTDB_GCS_USE_GCLOUD_AUTH").ok())
            .is_some_and(|v| {
                matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                )
            });

        let hmac_fallback = read_hmac_keys_from_env();

        Self::Auto {
            explicit_token,
            metadata_endpoint,
            allow_gcloud_fallback,
            hmac_fallback,
        }
    }
}

fn read_hmac_keys_from_env() -> Option<(String, String)> {
    let pairs = [
        ("GCS_HMAC_ACCESS_KEY_ID", "GCS_HMAC_SECRET_ACCESS_KEY"),
        ("S3_ACCESS_KEY_ID", "S3_SECRET_ACCESS_KEY"),
    ];
    for (ak_var, sk_var) in pairs {
        if let (Ok(ak), Ok(sk)) = (std::env::var(ak_var), std::env::var(sk_var)) {
            let ak = ak.trim().to_string();
            let sk = sk.trim().to_string();
            if !ak.is_empty() && !sk.is_empty() {
                return Some((ak, sk));
            }
        }
    }
    None
}

/// Configuration for [`GcsHttpObjectStore`].
#[derive(Debug, Clone)]
pub struct GcsHttpConfig {
    /// GCS endpoint URL (default `https://storage.googleapis.com`, or `http://127.0.0.1:<port>` for tests).
    pub endpoint: String,
    /// Target GCS bucket name (without `gs://` prefix).
    pub bucket: String,
    /// Authentication strategy.
    pub auth: GcsAuthSource,
    /// Per-request socket timeout in seconds (default `30`).
    pub timeout_secs: u64,
    /// Optional custom TLS client configuration (CA bundle / mTLS); when `None` on HTTPS endpoints,
    /// the host OS root CA bundle is loaded automatically.
    pub tls_config: Option<TlsClientConfig>,
    /// Payloads larger than this switch from simple upload to GCS resumable upload (default `32 MiB`).
    pub resumable_threshold_bytes: usize,
    /// Chunk size for GCS resumable uploads (default `8 MiB`).
    pub resumable_chunk_bytes: usize,
    /// Maximum idle TLS 1.3 / HTTP/1.1 keep-alive connections cached in the pool (default `64`).
    pub max_idle_conns: usize,
    /// Idle keep-alive TTL in seconds before a pooled connection is discarded (default `45`).
    pub idle_ttl_secs: u64,
    /// Adaptive hedged Range-GET configuration for killing GCS tail-latency stalls.
    pub hedge: HedgeConfig,
}

impl GcsHttpConfig {
    /// Construct a production HTTPS GCS config for `bucket` using the standard environment auth chain.
    pub fn new(bucket: impl Into<String>) -> Self {
        let endpoint = std::env::var("TRAJECTDB_GCS_ENDPOINT")
            .ok()
            .or_else(|| std::env::var("STORAGE_EMULATOR_HOST").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(|ep| {
                if ep.starts_with("http://") || ep.starts_with("https://") {
                    ep
                } else {
                    format!("http://{ep}")
                }
            })
            .unwrap_or_else(|| DEFAULT_GCS_ENDPOINT.to_string());
        Self {
            endpoint,
            bucket: bucket.into(),
            auth: GcsAuthSource::from_env(),
            timeout_secs: 120,
            tls_config: None,
            resumable_threshold_bytes: GCS_SIMPLE_UPLOAD_MAX_BYTES,
            resumable_chunk_bytes: GCS_RESUMABLE_CHUNK_BYTES,
            max_idle_conns: DEFAULT_GCS_POOL_MAX_IDLE,
            idle_ttl_secs: DEFAULT_GCS_POOL_IDLE_TTL_SECS,
            hedge: HedgeConfig::from_env(),
        }
    }

    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = endpoint.into();
        self
    }

    pub fn with_auth(mut self, auth: GcsAuthSource) -> Self {
        self.auth = auth;
        self
    }

    pub fn with_timeout_secs(mut self, timeout_secs: u64) -> Self {
        self.timeout_secs = timeout_secs.max(1);
        self
    }

    pub fn with_tls_config(mut self, tls_config: Option<TlsClientConfig>) -> Self {
        self.tls_config = tls_config;
        self
    }

    pub fn with_ca_cert_path(mut self, ca_path: Option<&Path>) -> Result<Self> {
        if let Some(p) = ca_path {
            self.tls_config = Some(TlsClientConfig::from_pem_files(Some(p), None, None)?);
        }
        Ok(self)
    }

    pub fn with_resumable_threshold(mut self, threshold_bytes: usize) -> Self {
        self.resumable_threshold_bytes = threshold_bytes.max(1);
        self
    }

    pub fn with_resumable_chunk_size(mut self, chunk_bytes: usize) -> Self {
        self.resumable_chunk_bytes = chunk_bytes.max(1);
        self
    }

    pub fn with_max_idle_conns(mut self, max_idle_conns: usize) -> Self {
        self.max_idle_conns = max_idle_conns;
        self
    }

    pub fn with_idle_ttl_secs(mut self, idle_ttl_secs: u64) -> Self {
        self.idle_ttl_secs = idle_ttl_secs.max(1);
        self
    }

    pub fn with_hedge_config(mut self, hedge: HedgeConfig) -> Self {
        self.hedge = hedge;
        self
    }
}

#[derive(Debug, Clone)]
struct ParsedEndpoint {
    use_tls: bool,
    host: String,
    port: u16,
    base_path: String,
}

impl ParsedEndpoint {
    fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let (use_tls, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = trimmed.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(DbError::InvalidArgument(format!(
                "GCS endpoint '{raw}' must start with http:// or https://"
            )));
        };
        let (authority, path_part) = match rest.split_once('/') {
            Some((a, p)) => (a, format!("/{}", p.trim_end_matches('/'))),
            None => (rest, String::new()),
        };
        let (host, port) = parse_host_port(authority, if use_tls { 443 } else { 80 })?;
        if host.is_empty() {
            return Err(DbError::InvalidArgument(format!(
                "GCS endpoint '{raw}' missing hostname"
            )));
        }
        let base_path = if path_part == "/" {
            String::new()
        } else {
            path_part
        };
        Ok(Self {
            use_tls,
            host,
            port,
            base_path,
        })
    }

    fn host_header(&self) -> String {
        let default_port = if self.use_tls { 443 } else { 80 };
        if self.port == default_port {
            self.host.clone()
        } else if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    fn connect_addr(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    fn pool_key(&self) -> String {
        let scheme = if self.use_tls { "https" } else { "http" };
        format!("{scheme}://{}:{}", self.host.to_ascii_lowercase(), self.port)
    }
}

fn parse_host_port(authority: &str, default_port: u16) -> Result<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').ok_or_else(|| {
            DbError::InvalidArgument(format!("malformed IPv6 authority '{authority}'"))
        })?;
        if let Some(p_str) = tail.strip_prefix(':') {
            let port = p_str.parse::<u16>().map_err(|_| {
                DbError::InvalidArgument(format!("invalid port in '{authority}'"))
            })?;
            Ok((host.to_string(), port))
        } else if tail.is_empty() {
            Ok((host.to_string(), default_port))
        } else {
            Err(DbError::InvalidArgument(format!(
                "unexpected suffix in authority '{authority}'"
            )))
        }
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .map_err(|_| DbError::InvalidArgument(format!("invalid port in '{authority}'")))?;
        Ok((h.to_string(), port))
    } else {
        Ok((authority.to_string(), default_port))
    }
}

#[derive(Debug, Clone)]
struct CachedBearerToken {
    token: String,
    refresh_at: SystemTime,
}

enum ResolvedAuth {
    Bearer(String),
    Anonymous,
    UseHmac,
}

struct PooledGcsConn {
    endpoint_key: String,
    stream: MaybeTlsStream,
    last_used: Instant,
}

/// Snapshot of [`GcsHttpObjectStore`] persistent keep-alive pool and parallel range-fetch metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GcsPoolStats {
    pub keepalive_reuses: u64,
    pub new_handshakes: u64,
    pub parallel_range_fetches: u64,
    pub idle_connections: usize,
}

struct GcsHttpInner {
    cfg: GcsHttpConfig,
    endpoint: ParsedEndpoint,
    tls_config: Option<TlsClientConfig>,
    cached_token: RwLock<Option<CachedBearerToken>>,
    metadata_backoff_until: RwLock<Option<SystemTime>>,
    hmac_store: Option<S3HttpObjectStore>,
    conn_pool: Mutex<Vec<PooledGcsConn>>,
    keepalive_reuses: AtomicU64,
    new_handshakes: AtomicU64,
    parallel_range_fetches: AtomicU64,
    hedge_tracker: HedgeTracker,
}

/// Pure-Rust native Google Cloud Storage HTTP/HTTPS [`ObjectStore`].
#[derive(Clone)]
pub struct GcsHttpObjectStore {
    inner: Arc<GcsHttpInner>,
}

/// Convenience alias matching `S3ObjectStore`.
pub type GcsObjectStore = GcsHttpObjectStore;

impl GcsHttpObjectStore {
    /// Construct a new [`GcsHttpObjectStore`] from `cfg`, validating endpoint TLS/host safety.
    pub fn new(cfg: GcsHttpConfig) -> Result<Self> {
        if cfg.bucket.trim().is_empty() {
            return Err(DbError::InvalidArgument(
                "GCS bucket name must not be empty".into(),
            ));
        }
        let endpoint = ParsedEndpoint::parse(&cfg.endpoint)?;
        if !endpoint.use_tls && !is_loopback_host(&endpoint.host) {
            return Err(DbError::InvalidArgument(format!(
                "refusing plaintext HTTP GCS endpoint '{}' for non-loopback host; use https://",
                cfg.endpoint
            )));
        }
        let tls_config = if endpoint.use_tls {
            match cfg.tls_config.clone() {
                Some(t) => Some(t),
                None => Some(TlsClientConfig::from_pem_files(None, None, None)?),
            }
        } else {
            None
        };

        let hmac_pair = match &cfg.auth {
            GcsAuthSource::Hmac {
                access_key,
                secret_key,
            } => Some((access_key.clone(), secret_key.clone())),
            GcsAuthSource::Auto { hmac_fallback, .. } => hmac_fallback.clone(),
            _ => None,
        };
        let hmac_store = hmac_pair.map(|(access_key, secret_key)| {
            S3HttpObjectStore::new(S3HttpConfig {
                endpoint_host: endpoint.host.clone(),
                endpoint_port: endpoint.port,
                bucket: cfg.bucket.clone(),
                region: "auto".to_string(),
                access_key,
                secret_key,
                session_token: None,
                timeout_secs: cfg.timeout_secs,
                use_tls: endpoint.use_tls,
                tls_config: tls_config.clone(),
            })
        });
        let hedge_tracker = HedgeTracker::new(cfg.hedge);

        Ok(Self {
            inner: Arc::new(GcsHttpInner {
                cfg,
                endpoint,
                tls_config,
                cached_token: RwLock::new(None),
                metadata_backoff_until: RwLock::new(None),
                hmac_store,
                conn_pool: Mutex::new(Vec::new()),
                keepalive_reuses: AtomicU64::new(0),
                new_handshakes: AtomicU64::new(0),
                parallel_range_fetches: AtomicU64::new(0),
                hedge_tracker,
            }),
        })
    }

    /// Construct a [`GcsHttpObjectStore`] directly from a `gs://bucket/optional/prefix` URI,
    /// returning `(store, optional_prefix)`.
    pub fn from_uri(uri: &str) -> Result<(Self, Option<String>)> {
        let parsed = parse_gcs_uri(uri)?;
        let store = Self::new(GcsHttpConfig::new(parsed.bucket))?;
        Ok((store, parsed.prefix))
    }

    pub fn bucket(&self) -> &str {
        &self.inner.cfg.bucket
    }

    pub fn endpoint(&self) -> &str {
        &self.inner.cfg.endpoint
    }

    /// Number of HTTP requests that successfully reused a pooled keep-alive connection.
    pub fn keepalive_reuses(&self) -> u64 {
        self.inner.keepalive_reuses.load(Ordering::Relaxed)
    }

    /// Number of fresh TCP (+ TLS 1.3) handshakes opened by this store.
    pub fn new_handshakes(&self) -> u64 {
        self.inner.new_handshakes.load(Ordering::Relaxed)
    }

    /// Number of coalesced HTTP Range GETs dispatched concurrently across worker threads.
    pub fn parallel_range_fetches(&self) -> u64 {
        self.inner.parallel_range_fetches.load(Ordering::Relaxed)
    }

    /// Current number of idle connections cached in the keep-alive pool.
    pub fn idle_pool_len(&self) -> usize {
        self.inner.conn_pool.lock().map(|p| p.len()).unwrap_or(0)
    }

    /// Atomic snapshot of pool reuse, handshake, and parallel range-fetch metrics.
    pub fn pool_stats(&self) -> GcsPoolStats {
        GcsPoolStats {
            keepalive_reuses: self.keepalive_reuses(),
            new_handshakes: self.new_handshakes(),
            parallel_range_fetches: self.parallel_range_fetches(),
            idle_connections: self.idle_pool_len(),
        }
    }

    /// Access the adaptive Range-GET [`HedgeTracker`] for this GCS store.
    pub fn hedge_tracker(&self) -> &HedgeTracker {
        &self.inner.hedge_tracker
    }

    /// Atomic snapshot of adaptive hedging counters and rolling P95 latency.
    pub fn hedge_stats(&self) -> HedgeStats {
        self.inner.hedge_tracker.stats()
    }

    /// Fetch GCS object metadata (`size`, `generation`, `etag`, `content_type`) without downloading
    /// object payload bytes (`GET /storage/v1/b/{bucket}/o/{object}`). Returns `Ok(None)` on 404.
    pub fn head(&self, key: &str) -> Result<Option<GcsObjectMeta>> {
        let clean = normalize_object_key(key)?;
        if self.inner.should_delegate_hmac()? {
            let s3 = self.inner.hmac_store.as_ref().unwrap();
            return match s3.head_size(&clean)? {
                Some(size) => Ok(Some(GcsObjectMeta {
                    name: clean.clone(),
                    size,
                    generation: None,
                    etag: None,
                    content_type: None,
                    updated_secs: s3.last_modified_secs(&clean).ok().flatten(),
                })),
                None => Ok(None),
            };
        }
        let path = format!(
            "/storage/v1/b/{}/o/{}",
            gcs_uri_encode(&self.inner.cfg.bucket),
            gcs_uri_encode(&clean)
        );
        let (status, _, body) = self.inner.request_with_retry("GET", &path, &[], &[], true)?;
        if status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(DbError::Storage(format!(
                "GCS HEAD/meta '{clean}' failed with HTTP {status}: {}",
                truncate_err_body(&body)
            )));
        }
        let text = std::str::from_utf8(&body)
            .map_err(|e| DbError::Http(format!("invalid utf8 in GCS metadata response: {e}")))?;
        let val = json::parse(text)?;
        let name = val
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or(&clean)
            .to_string();
        let size = val
            .get("size")
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
            })
            .unwrap_or(0);
        let generation = val
            .get("generation")
            .and_then(|v| v.as_str().map(str::to_string).or_else(|| v.as_u64().map(|n| n.to_string())));
        let etag = val.get("etag").and_then(|v| v.as_str()).map(str::to_string);
        let content_type = val
            .get("contentType")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let updated_secs = val
            .get("updated")
            .or_else(|| val.get("timeCreated"))
            .and_then(|v| v.as_str())
            .and_then(parse_rfc3339_utc_secs);
        Ok(Some(GcsObjectMeta {
            name,
            size,
            generation,
            etag,
            content_type,
            updated_secs,
        }))
    }

    /// Coalesced multi-range read using default gap (`64 KiB`) and merged (`4 MiB`) thresholds.
    pub fn get_ranges(&self, key: &str, ranges: &[ByteRange]) -> Result<Vec<Vec<u8>>> {
        self.get_ranges_coalesced(
            key,
            ranges,
            DEFAULT_COALESCE_MAX_GAP_BYTES,
            DEFAULT_COALESCE_MAX_MERGED_BYTES,
        )
    }

    /// Coalesced multi-range read returning both exact per-range payloads and GET coalescing telemetry.
    pub fn get_ranges_with_stats(
        &self,
        key: &str,
        ranges: &[ByteRange],
        max_gap_bytes: u64,
        max_merged_bytes: u64,
    ) -> Result<(Vec<Vec<u8>>, CoalescedGetStats)> {
        self.get_ranges_coalesced_with_stats(key, ranges, max_gap_bytes, max_merged_bytes)
    }

    /// Force-invalidate any cached OAuth2 Bearer token (e.g. after HTTP 401 or in tests).
    pub fn clear_token_cache(&self) {
        self.inner.clear_token_cache();
    }
}

impl GcsHttpInner {
    fn clear_token_cache(&self) {
        if let Ok(mut guard) = self.cached_token.write() {
            *guard = None;
        }
    }

    fn should_delegate_hmac(&self) -> Result<bool> {
        match self.resolve_auth()? {
            ResolvedAuth::UseHmac => Ok(true),
            _ => Ok(false),
        }
    }

    fn resolve_auth(&self) -> Result<ResolvedAuth> {
        match &self.cfg.auth {
            GcsAuthSource::BearerToken(tok) => {
                validate_token(tok)?;
                Ok(ResolvedAuth::Bearer(tok.trim().to_string()))
            }
            GcsAuthSource::Anonymous => Ok(ResolvedAuth::Anonymous),
            GcsAuthSource::Hmac { .. } => Ok(ResolvedAuth::UseHmac),
            GcsAuthSource::MetadataServer { endpoint } => {
                let tok = self.resolve_cached_or_fetch_metadata(endpoint)?;
                Ok(ResolvedAuth::Bearer(tok))
            }
            GcsAuthSource::GcloudCli => {
                let tok = self.resolve_cached_or_fetch_gcloud()?;
                Ok(ResolvedAuth::Bearer(tok))
            }
            GcsAuthSource::Auto {
                explicit_token,
                metadata_endpoint,
                allow_gcloud_fallback,
                hmac_fallback,
            } => {
                // 1) Explicit `GCS_ACCESS_TOKEN`
                if let Some(tok) = explicit_token
                    && !tok.trim().is_empty()
                {
                    validate_token(tok)?;
                    return Ok(ResolvedAuth::Bearer(tok.trim().to_string()));
                }
                // 2) GCE / GKE Metadata Server (cached with auto-refresh before expiry;
                //    short negative backoff when falling back to HMAC/gcloud on non-GCE hosts)
                let skip_meta = hmac_fallback.is_some()
                    && self
                        .metadata_backoff_until
                        .read()
                        .ok()
                        .and_then(|g| *g)
                        .is_some_and(|until| SystemTime::now() < until);
                let meta_res = if skip_meta {
                    Err(DbError::Storage("metadata server in backoff".into()))
                } else {
                    self.resolve_cached_or_fetch_metadata(metadata_endpoint)
                };
                match meta_res {
                    Ok(tok) => Ok(ResolvedAuth::Bearer(tok)),
                    Err(meta_err) => {
                        if !skip_meta
                            && hmac_fallback.is_some()
                            && let Ok(mut g) = self.metadata_backoff_until.write()
                        {
                            *g = Some(SystemTime::now() + Duration::from_secs(60));
                        }
                        // 3a) Optional `gcloud auth print-access-token` CLI helper (opt-in local dev)
                        if *allow_gcloud_fallback {
                            match self.resolve_cached_or_fetch_gcloud() {
                                Ok(tok) => return Ok(ResolvedAuth::Bearer(tok)),
                                Err(gcloud_err) => {
                                    if hmac_fallback.is_some() && self.hmac_store.is_some() {
                                        return Ok(ResolvedAuth::UseHmac);
                                    }
                                    return Err(DbError::Storage(format!(
                                        "GCS auth failed (metadata: {meta_err}; gcloud: {gcloud_err})"
                                    )));
                                }
                            }
                        }
                        // 3b) GCS S3-compatible HMAC keys fallback
                        if hmac_fallback.is_some() && self.hmac_store.is_some() {
                            return Ok(ResolvedAuth::UseHmac);
                        }
                        Err(DbError::Storage(format!(
                            "GCS auth failed: set GCS_ACCESS_TOKEN, run on GCE/GKE Workload Identity, enable GCS_USE_GCLOUD_AUTH=1, or set GCS/S3 HMAC keys (metadata error: {meta_err})"
                        )))
                    }
                }
            }
        }
    }

    fn resolve_cached_or_fetch_metadata(&self, endpoint: &str) -> Result<String> {
        let now = SystemTime::now();
        if let Ok(guard) = self.cached_token.read()
            && let Some(ref c) = *guard
            && now < c.refresh_at
        {
            return Ok(c.token.clone());
        }
        let (tok, expires_in_secs) = fetch_gce_metadata_token(endpoint)?;
        validate_token(&tok)?;
        let margin = (expires_in_secs / 5).clamp(1, 300);
        let ttl = expires_in_secs.saturating_sub(margin).max(1);
        if let Ok(mut guard) = self.cached_token.write() {
            *guard = Some(CachedBearerToken {
                token: tok.clone(),
                refresh_at: now + Duration::from_secs(ttl),
            });
        }
        Ok(tok)
    }

    fn resolve_cached_or_fetch_gcloud(&self) -> Result<String> {
        let now = SystemTime::now();
        if let Ok(guard) = self.cached_token.read()
            && let Some(ref c) = *guard
            && now < c.refresh_at
        {
            return Ok(c.token.clone());
        }
        let output = Command::new("gcloud")
            .args(["auth", "print-access-token"])
            .output()
            .map_err(|e| {
                DbError::Storage(format!("failed to invoke 'gcloud auth print-access-token': {e}"))
            })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(DbError::Storage(format!(
                "'gcloud auth print-access-token' failed (status {}): {}",
                output.status,
                stderr.trim()
            )));
        }
        let tok = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if tok.is_empty() {
            return Err(DbError::Storage(
                "'gcloud auth print-access-token' returned empty token".into(),
            ));
        }
        validate_token(&tok)?;
        if let Ok(mut guard) = self.cached_token.write() {
            *guard = Some(CachedBearerToken {
                token: tok.clone(),
                refresh_at: now + Duration::from_secs(45 * 60),
            });
        }
        Ok(tok)
    }

    fn idle_ttl(&self) -> Duration {
        Duration::from_secs(self.cfg.idle_ttl_secs.max(1))
    }

    fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.cfg.timeout_secs.max(1))
    }

    fn take_pooled_conn(&self, endpoint_key: &str) -> Option<MaybeTlsStream> {
        if self.cfg.max_idle_conns == 0 {
            return None;
        }
        let idle_ttl = self.idle_ttl();
        loop {
            let candidate = {
                let mut pool = self
                    .conn_pool
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let now = Instant::now();
                let mut expired = Vec::new();
                let mut i = 0;
                while i < pool.len() {
                    if now.duration_since(pool[i].last_used) >= idle_ttl {
                        expired.push(pool.swap_remove(i));
                    } else {
                        i += 1;
                    }
                }
                let popped = pool
                    .iter()
                    .rposition(|c| c.endpoint_key == endpoint_key)
                    .map(|idx| pool.remove(idx));
                drop(pool);
                drop(expired);
                popped
            };
            let mut conn = candidate?;
            if is_pooled_stream_alive(&mut conn.stream) {
                return Some(conn.stream);
            }
            drop(conn);
        }
    }

    fn return_pooled_conn(&self, endpoint_key: String, mut stream: MaybeTlsStream) {
        if self.cfg.max_idle_conns == 0 || !is_stream_clean_for_pool(&mut stream) {
            drop(stream);
            return;
        }
        let idle_ttl = self.idle_ttl();
        let now = Instant::now();
        let mut evicted = Vec::new();
        {
            let mut pool = self
                .conn_pool
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut i = 0;
            while i < pool.len() {
                if now.duration_since(pool[i].last_used) >= idle_ttl {
                    evicted.push(pool.swap_remove(i));
                } else {
                    i += 1;
                }
            }
            if pool.len() < self.cfg.max_idle_conns {
                pool.push(PooledGcsConn {
                    endpoint_key,
                    stream,
                    last_used: now,
                });
            } else {
                drop(stream);
            }
        }
        drop(evicted);
    }

    fn open_fresh_conn(&self, ep: &ParsedEndpoint) -> Result<MaybeTlsStream> {
        let addr = ep.connect_addr();
        let timeout = self.request_timeout();
        let tcp = connect_tcp_with_timeout(&addr, timeout)?;
        let _ = tcp.set_nodelay(true);
        tcp.set_read_timeout(Some(timeout))?;
        tcp.set_write_timeout(Some(timeout))?;

        let stream = if ep.use_tls {
            let tls_cfg = match self.tls_config.as_ref() {
                Some(t) => t.clone(),
                None => TlsClientConfig::from_pem_files(None, None, None)?,
            };
            let hs_deadline = Instant::now() + timeout.min(Duration::from_secs(30));
            let s = tls_cfg.connect_with_deadline(&ep.host, tcp, hs_deadline)?;
            // Re-apply full request read/write timeout after handshake deadline override.
            let _ = s.set_read_timeout(Some(timeout));
            let _ = s.set_write_timeout(Some(timeout));
            s
        } else {
            MaybeTlsStream::Plain(tcp)
        };
        self.new_handshakes.fetch_add(1, Ordering::Relaxed);
        Ok(stream)
    }

    fn request_once_at(
        &self,
        ep: &ParsedEndpoint,
        method: &str,
        path_and_query: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
        bearer: Option<&str>,
    ) -> Result<(u16, HashMap<String, String>, Vec<u8>)> {
        self.request_once_at_with_resend(
            ep,
            method,
            path_and_query,
            extra_headers,
            body,
            bearer,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn request_once_at_with_resend(
        &self,
        ep: &ParsedEndpoint,
        method: &str,
        path_and_query: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
        bearer: Option<&str>,
        allow_pooled_resend: bool,
    ) -> Result<(u16, HashMap<String, String>, Vec<u8>)> {
        self.request_once_at_opts(
            ep,
            method,
            path_and_query,
            extra_headers,
            body,
            bearer,
            allow_pooled_resend,
            false,
            None,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn request_once_at_opts(
        &self,
        ep: &ParsedEndpoint,
        method: &str,
        path_and_query: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
        bearer: Option<&str>,
        allow_pooled_resend: bool,
        force_fresh_conn: bool,
        cancel_flag: Option<&AtomicBool>,
        abandon_pool_if: Option<&AtomicBool>,
        active_sock: Option<&Arc<Mutex<Option<TcpStream>>>>,
    ) -> Result<(u16, HashMap<String, String>, Vec<u8>)> {
        if !ep.use_tls && !is_loopback_host(&ep.host) {
            return Err(DbError::InvalidArgument(format!(
                "refusing plaintext HTTP GCS request to non-loopback host '{}'",
                ep.host
            )));
        }
        if cancel_flag.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(DbError::Storage("cancelled hedged GCS request".into()));
        }

        let target = if ep.base_path.is_empty() {
            path_and_query.to_string()
        } else if path_and_query.starts_with('/') {
            format!("{}{}", ep.base_path, path_and_query)
        } else {
            format!("{}/{}", ep.base_path, path_and_query)
        };

        let mut req_head = format!(
            "{method} {target} HTTP/1.1\r\nHost: {}\r\n",
            ep.host_header()
        );
        if let Some(tok) = bearer {
            req_head.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        for (k, v) in extra_headers {
            req_head.push_str(&format!("{k}: {v}\r\n"));
        }
        if !body.is_empty()
            || method.eq_ignore_ascii_case("POST")
            || method.eq_ignore_ascii_case("PUT")
        {
            req_head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req_head.push_str("Connection: keep-alive\r\n\r\n");

        let ep_key = ep.pool_key();
        let timeout = Some(self.request_timeout());

        // Attempt 1: borrow a warm TLS 1.3 / HTTP/1.1 keep-alive connection from the pool
        // (skipped when `force_fresh_conn == true` so backup hedge requests bypass stalled sockets!).
        if !force_fresh_conn
            && let Some(mut pooled) = self.take_pooled_conn(&ep_key)
        {
            let _ = pooled.set_read_timeout(timeout);
            let _ = pooled.set_write_timeout(timeout);
            if let Some(slot) = active_sock {
                if let Ok(mut g) = slot.lock() {
                    *g = clone_tcp_handle(&pooled);
                }
                if cancel_flag.is_some_and(|c| c.load(Ordering::Acquire)) {
                    clear_and_shutdown_socket_slot(slot);
                    drop(pooled);
                    return Err(DbError::Storage("cancelled hedged GCS request".into()));
                }
            }
            let exec_res = execute_http_on_stream(&mut pooled, req_head.as_bytes(), body, method);
            if let Some(slot) = active_sock
                && let Ok(mut g) = slot.lock()
            {
                *g = None;
            }
            match exec_res {
                Ok(resp) => {
                    let abandon = cancel_flag.is_some_and(|f| f.load(Ordering::Acquire))
                        || abandon_pool_if.is_some_and(|f| f.load(Ordering::Acquire));
                    if !abandon {
                        self.keepalive_reuses.fetch_add(1, Ordering::Relaxed);
                        if resp.clean_keepalive {
                            self.return_pooled_conn(ep_key, pooled);
                        }
                    } else {
                        drop(pooled);
                    }
                    return Ok((resp.status, resp.headers, resp.body));
                }
                Err(StreamAttemptError::BeforeResponseBytes(e)) => {
                    drop(pooled);
                    if cancel_flag.is_some_and(|c| c.load(Ordering::Acquire)) {
                        return Err(DbError::Storage("cancelled hedged GCS request".into()));
                    }
                    if !allow_pooled_resend {
                        return Err(e);
                    }
                }
                Err(StreamAttemptError::AfterResponseBytes(e)) => {
                    return Err(e);
                }
            }
        }

        // Fresh connection path (pool empty, disabled, stale pooled socket, or `force_fresh_conn`).
        let mut fresh = self.open_fresh_conn(ep)?;
        if let Some(slot) = active_sock {
            if let Ok(mut g) = slot.lock() {
                *g = clone_tcp_handle(&fresh);
            }
            if cancel_flag.is_some_and(|c| c.load(Ordering::Acquire)) {
                clear_and_shutdown_socket_slot(slot);
                drop(fresh);
                return Err(DbError::Storage("cancelled hedged GCS request".into()));
            }
        }
        let exec_res = execute_http_on_stream(&mut fresh, req_head.as_bytes(), body, method);
        if let Some(slot) = active_sock
            && let Ok(mut g) = slot.lock()
        {
            *g = None;
        }
        match exec_res {
            Ok(resp) => {
                let abandon = cancel_flag.is_some_and(|f| f.load(Ordering::Acquire))
                    || abandon_pool_if.is_some_and(|f| f.load(Ordering::Acquire));
                if resp.clean_keepalive && !abandon {
                    self.return_pooled_conn(ep_key, fresh);
                } else {
                    drop(fresh);
                }
                Ok((resp.status, resp.headers, resp.body))
            }
            Err(StreamAttemptError::BeforeResponseBytes(e))
            | Err(StreamAttemptError::AfterResponseBytes(e)) => Err(e),
        }
    }

    fn request_with_retry(
        &self,
        method: &str,
        path_and_query: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
        allow_retry: bool,
    ) -> Result<(u16, HashMap<String, String>, Vec<u8>)> {
        self.request_with_retry_opts(
            method,
            path_and_query,
            extra_headers,
            body,
            allow_retry,
            false,
            None,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn request_with_retry_opts(
        &self,
        method: &str,
        path_and_query: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
        allow_retry: bool,
        force_fresh_conn: bool,
        cancel_flag: Option<&AtomicBool>,
        abandon_pool_if: Option<&AtomicBool>,
        active_sock: Option<&Arc<Mutex<Option<TcpStream>>>>,
    ) -> Result<(u16, HashMap<String, String>, Vec<u8>)> {
        let max_attempts = if allow_retry { 3u32 } else { 1u32 };
        let mut last_err = DbError::Storage("GCS HTTP request failed".into());

        for attempt in 0..max_attempts {
            if cancel_flag.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err(DbError::Storage("cancelled hedged GCS request".into()));
            }
            let bearer = match self.resolve_auth()? {
                ResolvedAuth::Bearer(t) => Some(t),
                ResolvedAuth::Anonymous => None,
                ResolvedAuth::UseHmac => {
                    return Err(DbError::Storage(
                        "internal error: HMAC auth should delegate before GCS JSON request".into(),
                    ));
                }
            };
            match self.request_once_at_opts(
                &self.endpoint,
                method,
                path_and_query,
                extra_headers,
                body,
                bearer.as_deref(),
                allow_retry,
                force_fresh_conn,
                cancel_flag,
                abandon_pool_if,
                active_sock,
            ) {
                Ok((401, _, _)) if self.can_refresh_token() => {
                    self.clear_token_cache();
                    // Re-attempt immediately with refreshed token even for single-shot CAS.
                    let new_bearer = match self.resolve_auth()? {
                        ResolvedAuth::Bearer(t) => Some(t),
                        ResolvedAuth::Anonymous => None,
                        ResolvedAuth::UseHmac => None,
                    };
                    return self.request_once_at_opts(
                        &self.endpoint,
                        method,
                        path_and_query,
                        extra_headers,
                        body,
                        new_bearer.as_deref(),
                        allow_retry,
                        force_fresh_conn,
                        cancel_flag,
                        abandon_pool_if,
                        active_sock,
                    );
                }
                Ok((status, _, _))
                    if allow_retry
                        && matches!(status, 429 | 500 | 502 | 503 | 504)
                        && attempt + 1 < max_attempts =>
                {
                    last_err = DbError::Storage(format!("GCS transient HTTP {status}"));
                    if cancel_flag.is_some_and(|c| c.load(Ordering::Acquire)) {
                        return Err(last_err);
                    }
                    std::thread::sleep(Duration::from_millis(50 * (1u64 << attempt)));
                }
                Ok(ok) => return Ok(ok),
                Err(e) if allow_retry && attempt + 1 < max_attempts => {
                    last_err = e;
                    if cancel_flag.is_some_and(|c| c.load(Ordering::Acquire)) {
                        return Err(last_err);
                    }
                    std::thread::sleep(Duration::from_millis(50 * (1u64 << attempt)));
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err)
    }

    #[allow(clippy::too_many_arguments)]
    fn fetch_whole_object_validated(
        &self,
        clean: &str,
        path: &str,
        force_fresh_conn: bool,
        cancel_flag: Option<&AtomicBool>,
        abandon_pool_if: Option<&AtomicBool>,
        active_sock: Option<&Arc<Mutex<Option<TcpStream>>>>,
    ) -> Result<Vec<u8>> {
        let (status, _, body) = self.request_with_retry_opts(
            "GET",
            path,
            &[],
            &[],
            true,
            force_fresh_conn,
            cancel_flag,
            abandon_pool_if,
            active_sock,
        )?;
        if status == 404 {
            return Err(DbError::NotFound(format!("GCS object '{clean}'")));
        }
        if (200..300).contains(&status) {
            Ok(body)
        } else {
            Err(DbError::Storage(format!(
                "GCS GET '{clean}' failed with HTTP {status}: {}",
                truncate_err_body(&body)
            )))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn fetch_range_validated(
        &self,
        clean: &str,
        range: &str,
        path: &str,
        expected_len: usize,
        force_fresh_conn: bool,
        cancel_flag: Option<&AtomicBool>,
        abandon_pool_if: Option<&AtomicBool>,
        active_sock: Option<&Arc<Mutex<Option<TcpStream>>>>,
    ) -> Result<Vec<u8>> {
        let hdrs = [("Range", range)];
        let (status, _, body) = self.request_with_retry_opts(
            "GET",
            path,
            &hdrs,
            &[],
            true,
            force_fresh_conn,
            cancel_flag,
            abandon_pool_if,
            active_sock,
        )?;
        if status == 404 {
            return Err(DbError::NotFound(format!("GCS object '{clean}'")));
        }
        if status != 206 {
            return Err(DbError::Storage(format!(
                "GCS ranged GET '{clean}' ({range}) expected HTTP 206 Partial Content, got HTTP {status}: {}",
                truncate_err_body(&body)
            )));
        }
        if body.len() != expected_len {
            return Err(DbError::Storage(format!(
                "GCS ranged GET '{clean}' ({range}) returned {} bytes, expected {expected_len}",
                body.len()
            )));
        }
        Ok(body)
    }

    fn can_refresh_token(&self) -> bool {
        matches!(
            self.cfg.auth,
            GcsAuthSource::MetadataServer { .. }
                | GcsAuthSource::GcloudCli
                | GcsAuthSource::Auto {
                    explicit_token: None,
                    ..
                }
        )
    }

    /// Perform a GCS resumable upload (`POST uploadType=resumable` -> chunked `PUT Content-Range`).
    /// When `if_generation_match_zero` is `true`, returns `Ok(false)` on HTTP 412 Precondition Failed.
    fn put_resumable(
        &self,
        clean_key: &str,
        data: &[u8],
        if_generation_match_zero: bool,
    ) -> Result<bool> {
        let mut init_path = format!(
            "/upload/storage/v1/b/{}/o?uploadType=resumable&name={}",
            gcs_uri_encode(&self.cfg.bucket),
            gcs_uri_encode(clean_key)
        );
        if if_generation_match_zero {
            init_path.push_str("&ifGenerationMatch=0");
        }
        let total_len_str = data.len().to_string();
        let init_hdrs = [
            ("Content-Type", "application/json; charset=UTF-8"),
            ("X-Upload-Content-Type", "application/octet-stream"),
            ("X-Upload-Content-Length", total_len_str.as_str()),
        ];
        let (init_st, resp_hdrs, init_body) = self.request_with_retry(
            "POST",
            &init_path,
            &init_hdrs,
            b"{}",
            !if_generation_match_zero,
        )?;
        if if_generation_match_zero && init_st == 412 {
            return Ok(false);
        }
        if !(200..300).contains(&init_st) {
            return Err(DbError::Storage(format!(
                "GCS resumable init for '{clean_key}' failed with HTTP {init_st}: {}",
                truncate_err_body(&init_body)
            )));
        }
        let location = resp_hdrs.get("location").ok_or_else(|| {
            DbError::Storage(format!(
                "GCS resumable init for '{clean_key}' missing Location response header"
            ))
        })?;
        let (upload_ep, upload_target) = self.resolve_resumable_location(location)?;

        let mut bearer = self.resolve_bearer_opt()?;

        let chunk_sz = self.cfg.resumable_chunk_bytes.max(1);
        let total = data.len();
        if total == 0 {
            let hdrs = [
                ("Content-Type", "application/octet-stream"),
                ("Content-Range", "bytes */0"),
            ];
            let (st, _, resp) = self.request_once_at_with_resend(
                &upload_ep,
                "PUT",
                &upload_target,
                &hdrs,
                &[],
                bearer.as_deref(),
                !if_generation_match_zero,
            )?;
            if if_generation_match_zero && st == 412 {
                return Ok(false);
            }
            if (200..300).contains(&st) {
                return Ok(true);
            }
            return Err(DbError::Storage(format!(
                "GCS resumable empty finalize '{clean_key}' failed with HTTP {st}: {}",
                truncate_err_body(&resp)
            )));
        }

        const MAX_CHUNK_ATTEMPTS: u32 = 4;
        let mut offset = 0usize;
        while offset < total {
            let end_excl = offset.saturating_add(chunk_sz).min(total);
            let is_final = end_excl == total;
            let chunk = &data[offset..end_excl];
            let range_hdr = format!("bytes {}-{}/{total}", offset, end_excl - 1);
            let hdrs = [
                ("Content-Type", "application/octet-stream"),
                ("Content-Range", range_hdr.as_str()),
            ];

            let mut attempt = 0u32;
            let mut chunk_done = false;
            let mut last_err: Option<DbError> = None;

            while attempt < MAX_CHUNK_ATTEMPTS {
                attempt += 1;
                match self.request_once_at_with_resend(
                    &upload_ep,
                    "PUT",
                    &upload_target,
                    &hdrs,
                    chunk,
                    bearer.as_deref(),
                    !(if_generation_match_zero && is_final),
                ) {
                    Ok((401, _, _)) if self.can_refresh_token() && attempt < MAX_CHUNK_ATTEMPTS => {
                        self.clear_token_cache();
                        bearer = self.resolve_bearer_opt()?;
                        continue;
                    }
                    Ok((412, _, _)) if if_generation_match_zero => return Ok(false),
                    Ok((st, _, _)) if is_final && (200..300).contains(&st) => {
                        return Ok(true);
                    }
                    Ok((st, _, _)) if !is_final && (st == 308 || (200..300).contains(&st)) => {
                        offset = end_excl;
                        chunk_done = true;
                        break;
                    }
                    Ok((st, _, resp))
                        if matches!(st, 408 | 429 | 500 | 502 | 503 | 504)
                            && attempt < MAX_CHUNK_ATTEMPTS =>
                    {
                        last_err = Some(DbError::Storage(format!(
                            "GCS resumable chunk [{offset}..{end_excl}) for '{clean_key}' transient HTTP {st}: {}",
                            truncate_err_body(&resp)
                        )));
                        std::thread::sleep(Duration::from_millis(100 * (1u64 << (attempt - 1))));
                        if let Some(probed) = self.probe_resumable_progress(
                            &upload_ep,
                            &upload_target,
                            total,
                            if_generation_match_zero,
                            bearer.as_deref(),
                        )? {
                            match probed {
                                ResumableProbe::Completed => return Ok(true),
                                ResumableProbe::PreconditionFailed => return Ok(false),
                                ResumableProbe::NextOffset(next_off) if next_off > offset => {
                                    offset = next_off.min(total);
                                    chunk_done = true;
                                    break;
                                }
                                ResumableProbe::NextOffset(_) => {}
                            }
                        }
                    }
                    Ok((st, _, resp)) => {
                        let _ = self.request_once_at(
                            &upload_ep,
                            "DELETE",
                            &upload_target,
                            &[],
                            &[],
                            bearer.as_deref(),
                        );
                        return Err(DbError::Storage(format!(
                            "GCS resumable chunk [{offset}..{end_excl}) for '{clean_key}' failed with HTTP {st}: {}",
                            truncate_err_body(&resp)
                        )));
                    }
                    Err(e) if attempt < MAX_CHUNK_ATTEMPTS => {
                        last_err = Some(e);
                        std::thread::sleep(Duration::from_millis(100 * (1u64 << (attempt - 1))));
                        if let Some(probed) = self.probe_resumable_progress(
                            &upload_ep,
                            &upload_target,
                            total,
                            if_generation_match_zero,
                            bearer.as_deref(),
                        )? {
                            match probed {
                                ResumableProbe::Completed => return Ok(true),
                                ResumableProbe::PreconditionFailed => return Ok(false),
                                ResumableProbe::NextOffset(next_off) if next_off > offset => {
                                    offset = next_off.min(total);
                                    chunk_done = true;
                                    break;
                                }
                                ResumableProbe::NextOffset(_) => {}
                            }
                        }
                    }
                    Err(e) => {
                        let _ = self.request_once_at(
                            &upload_ep,
                            "DELETE",
                            &upload_target,
                            &[],
                            &[],
                            bearer.as_deref(),
                        );
                        return Err(e);
                    }
                }
            }

            if !chunk_done {
                let _ = self.request_once_at(
                    &upload_ep,
                    "DELETE",
                    &upload_target,
                    &[],
                    &[],
                    bearer.as_deref(),
                );
                return Err(last_err.unwrap_or_else(|| {
                    DbError::Storage(format!(
                        "GCS resumable upload '{clean_key}' exhausted retries at offset {offset}"
                    ))
                }));
            }
        }
        Ok(true)
    }

    fn resolve_bearer_opt(&self) -> Result<Option<String>> {
        match self.resolve_auth()? {
            ResolvedAuth::Bearer(t) => Ok(Some(t)),
            ResolvedAuth::Anonymous | ResolvedAuth::UseHmac => Ok(None),
        }
    }

    /// Query GCS resumable upload commit offset via `PUT Content-Range: bytes */<total>` after a
    /// transient 5xx/429/I/O error so retries never duplicate or lose committed chunks.
    fn probe_resumable_progress(
        &self,
        ep: &ParsedEndpoint,
        upload_target: &str,
        total: usize,
        if_generation_match_zero: bool,
        bearer: Option<&str>,
    ) -> Result<Option<ResumableProbe>> {
        let cr = format!("bytes */{total}");
        let hdrs = [("Content-Range", cr.as_str())];
        match self.request_once_at(ep, "PUT", upload_target, &hdrs, &[], bearer) {
            Ok((st, _, _)) if (200..300).contains(&st) => Ok(Some(ResumableProbe::Completed)),
            Ok((412, _, _)) if if_generation_match_zero => {
                Ok(Some(ResumableProbe::PreconditionFailed))
            }
            Ok((308, resp_hdrs, _)) => {
                let next_off = resp_hdrs
                    .get("range")
                    .and_then(|r| parse_gcs_committed_next_offset(r))
                    .unwrap_or(0);
                Ok(Some(ResumableProbe::NextOffset(next_off)))
            }
            _ => Ok(None),
        }
    }

    fn resolve_resumable_location(&self, location: &str) -> Result<(ParsedEndpoint, String)> {
        let loc = location.trim();
        if loc.starts_with("https://") || loc.starts_with("http://") {
            let (use_tls, rest) = if let Some(r) = loc.strip_prefix("https://") {
                (true, r)
            } else {
                (false, loc.strip_prefix("http://").unwrap_or(""))
            };
            let (authority, path_and_q) = match rest.split_once('/') {
                Some((a, p)) => (a, format!("/{p}")),
                None => (rest, "/".to_string()),
            };
            let (host, port) = parse_host_port(authority, if use_tls { 443 } else { 80 })?;
            let host_allowed = host.eq_ignore_ascii_case(&self.endpoint.host)
                || host.to_ascii_lowercase().ends_with(".googleapis.com")
                || is_loopback_host(&host);
            if !host_allowed {
                return Err(DbError::Storage(format!(
                    "refusing GCS resumable redirect to untrusted host '{host}'"
                )));
            }
            Ok((
                ParsedEndpoint {
                    use_tls,
                    host,
                    port,
                    base_path: String::new(),
                },
                path_and_q,
            ))
        } else if loc.starts_with('/') {
            Ok((
                ParsedEndpoint {
                    use_tls: self.endpoint.use_tls,
                    host: self.endpoint.host.clone(),
                    port: self.endpoint.port,
                    base_path: String::new(),
                },
                loc.to_string(),
            ))
        } else {
            Err(DbError::Storage(format!(
                "invalid GCS resumable Location header '{loc}'"
            )))
        }
    }
}

impl GcsHttpObjectStore {
    /// Execute a read-only GCS GET or Range-GET with adaptive rolling-P95 hedging,
    /// `<= 15%` concurrency budget, shared 256-thread semaphore, fresh non-pooled backup socket,
    /// and immediate `DbError::NotFound` return without hedging or waiting on a stalled leg.
    fn execute_hedged_fetch<F>(&self, op_label: &'static str, fetch: F) -> Result<Vec<u8>>
    where
        F: Fn(
                &GcsHttpInner,
                bool,
                Option<&AtomicBool>,
                Option<&AtomicBool>,
                Option<&Arc<Mutex<Option<TcpStream>>>>,
            ) -> Result<Vec<u8>>
            + Send
            + Sync
            + 'static,
    {
        let tracker = &self.inner.hedge_tracker;
        let _req_guard = tracker.enter_request();
        let t0 = Instant::now();

        if !tracker.enabled() {
            let res = fetch(&self.inner, false, None, None, None);
            if res.is_ok() {
                tracker.record_latency(t0.elapsed());
            }
            return res;
        }

        let Some(primary_slot) = try_acquire_hedge_thread_slot() else {
            let res = fetch(&self.inner, false, None, None, None);
            if res.is_ok() {
                tracker.record_latency(t0.elapsed());
            }
            return res;
        };

        let fetch = Arc::new(fetch);
        let delay = tracker.hedge_delay();
        let won = Arc::new(AtomicBool::new(false));
        let was_hedged = Arc::new(AtomicBool::new(false));
        let primary_sock: Arc<Mutex<Option<TcpStream>>> = Arc::new(Mutex::new(None));
        let backup_sock: Arc<Mutex<Option<TcpStream>>> = Arc::new(Mutex::new(None));
        let (tx, rx) = mpsc::channel::<(bool, Result<Vec<u8>>)>();

        // Primary leg runs over the pooled keep-alive connection (graceful sync fallback on EAGAIN).
        {
            let inner_p = Arc::clone(&self.inner);
            let fetch_p = Arc::clone(&fetch);
            let won_p = Arc::clone(&won);
            let hedged_p = Arc::clone(&was_hedged);
            let sock_p = Arc::clone(&primary_sock);
            let tx_p = tx.clone();
            let spawn_res = std::thread::Builder::new()
                .name("trajectdb-gcs-p".into())
                .spawn(move || {
                    let _slot = primary_slot;
                    let res = fetch_p(
                        &inner_p,
                        false,
                        Some(&won_p),
                        Some(&hedged_p),
                        Some(&sock_p),
                    );
                    let _ = tx_p.send((false, res));
                });
            if spawn_res.is_err() {
                let res = fetch(&self.inner, false, None, None, None);
                if res.is_ok() {
                    tracker.record_latency(t0.elapsed());
                }
                return res;
            }
        }

        // Fast path (95%+): if primary finishes within adaptive `hedge_delay()` (including 404),
        // return immediately with ZERO backup traffic and warm keep-alive reuse!
        match rx.recv_timeout(delay) {
            Ok((_, res)) => {
                won.store(true, Ordering::Release);
                if res.is_ok() {
                    tracker.record_latency(t0.elapsed());
                }
                return res;
            }
            Err(RecvTimeoutError::Disconnected) => {
                return Err(DbError::Io(std::io::Error::other(format!(
                    "primary {op_label} worker exited unexpectedly"
                ))));
            }
            Err(RecvTimeoutError::Timeout) => {}
        }

        // Primary exceeded rolling P95 `hedge_delay()`: check concurrency budget (<= 15% cap)
        // AND thread pool slot before spawning backup!
        let (Some(hedge_guard), Some(backup_slot)) = (
            tracker.try_acquire_hedge_budget(),
            try_acquire_hedge_thread_slot(),
        ) else {
            drop(tx);
            return match rx.recv() {
                Ok((_, res)) => {
                    won.store(true, Ordering::Release);
                    if res.is_ok() {
                        tracker.record_latency(t0.elapsed());
                    }
                    res
                }
                Err(_) => Err(DbError::Io(std::io::Error::other(format!(
                    "primary {op_label} worker exited unexpectedly"
                )))),
            };
        };

        // Spawn backup hedge on a FRESH non-pooled socket (`force_fresh_conn = true`) to route
        // around any stalled TCP connection or slow frontend.
        let backup_spawned = {
            let inner_b = Arc::clone(&self.inner);
            let fetch_b = fetch;
            let won_b = Arc::clone(&won);
            let sock_b = Arc::clone(&backup_sock);
            let tx_b = tx;
            std::thread::Builder::new()
                .name("trajectdb-gcs-h".into())
                .spawn(move || {
                    let _slot = backup_slot;
                    let res = fetch_b(&inner_b, true, Some(&won_b), Some(&won_b), Some(&sock_b));
                    drop(hedge_guard);
                    let _ = tx_b.send((true, res));
                })
                .is_ok()
        };
        if !backup_spawned {
            return match rx.recv() {
                Ok((_, res)) => {
                    won.store(true, Ordering::Release);
                    if res.is_ok() {
                        tracker.record_latency(t0.elapsed());
                    }
                    res
                }
                Err(_) => Err(DbError::Io(std::io::Error::other(format!(
                    "primary {op_label} worker exited unexpectedly"
                )))),
            };
        }
        was_hedged.store(true, Ordering::Release);
        tracker.record_hedge_fired();

        let finish_and_cancel_loser = |winner_is_hedge: bool| {
            if !won.swap(true, Ordering::AcqRel) {
                let loser_slot = if winner_is_hedge {
                    &primary_sock
                } else {
                    &backup_sock
                };
                clear_and_shutdown_socket_slot(loser_slot);
            }
        };

        // Race primary vs backup: first `Ok` wins; HTTP 404 (`NotFound`) returns immediately
        // without waiting on a stalled peer; other errors fall back to the second leg.
        // Immediately shut down the losing leg's TCP socket when `won` transitions `false -> true`!
        let first = match rx.recv() {
            Ok(v) => v,
            Err(_) => {
                if !won.swap(true, Ordering::AcqRel) {
                    clear_and_shutdown_socket_slot(&primary_sock);
                    clear_and_shutdown_socket_slot(&backup_sock);
                }
                return Err(DbError::Io(std::io::Error::other(format!(
                    "hedged {op_label} workers exited unexpectedly"
                ))));
            }
        };
        match first {
            (is_hedge, Ok(body)) => {
                finish_and_cancel_loser(is_hedge);
                tracker.record_latency(t0.elapsed());
                if is_hedge {
                    tracker.record_hedge_won();
                }
                Ok(body)
            }
            (is_hedge, Err(e @ DbError::NotFound(_))) => {
                finish_and_cancel_loser(is_hedge);
                Err(e)
            }
            (_, Err(first_err)) => match rx.recv() {
                Ok((is_hedge, Ok(body))) => {
                    finish_and_cancel_loser(is_hedge);
                    tracker.record_latency(t0.elapsed());
                    if is_hedge {
                        tracker.record_hedge_won();
                    }
                    Ok(body)
                }
                Ok((is_hedge, Err(second_err))) => {
                    finish_and_cancel_loser(is_hedge);
                    if matches!(first_err, DbError::NotFound(_)) {
                        Err(first_err)
                    } else {
                        Err(second_err)
                    }
                }
                Err(_) => {
                    if !won.swap(true, Ordering::AcqRel) {
                        clear_and_shutdown_socket_slot(&primary_sock);
                        clear_and_shutdown_socket_slot(&backup_sock);
                    }
                    Err(first_err)
                }
            },
        }
    }
}

impl ObjectStore for GcsHttpObjectStore {
    fn uri_root(&self) -> Result<Option<String>> {
        Ok(Some(format!("gs://{}", self.inner.cfg.bucket)))
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        let clean = normalize_object_key(key)?;
        if self.inner.should_delegate_hmac()? {
            return self.inner.hmac_store.as_ref().unwrap().put(&clean, data);
        }
        if data.len() > self.inner.cfg.resumable_threshold_bytes {
            let _ = self.inner.put_resumable(&clean, data, false)?;
            return Ok(());
        }
        let path = format!(
            "/upload/storage/v1/b/{}/o?uploadType=media&name={}",
            gcs_uri_encode(&self.inner.cfg.bucket),
            gcs_uri_encode(&clean)
        );
        let hdrs = [("Content-Type", "application/octet-stream")];
        let (status, _, body) = self
            .inner
            .request_with_retry("POST", &path, &hdrs, data, true)?;
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(DbError::Storage(format!(
                "GCS PUT '{clean}' failed with HTTP {status}: {}",
                truncate_err_body(&body)
            )))
        }
    }

    /// Atomic conditional create-if-absent using GCS `ifGenerationMatch=0`.
    /// Single-shot (never blindly retried on ambiguous transport errors) so a lost HTTP 200
    /// can never turn into a false HTTP 412 conflict.
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        let clean = normalize_object_key(key)?;
        if self.inner.should_delegate_hmac()? {
            return self
                .inner
                .hmac_store
                .as_ref()
                .unwrap()
                .put_if_none_match(&clean, data);
        }
        if data.len() > self.inner.cfg.resumable_threshold_bytes {
            return self.inner.put_resumable(&clean, data, true);
        }
        let path = format!(
            "/upload/storage/v1/b/{}/o?uploadType=media&name={}&ifGenerationMatch=0",
            gcs_uri_encode(&self.inner.cfg.bucket),
            gcs_uri_encode(&clean)
        );
        let hdrs = [("Content-Type", "application/octet-stream")];
        let (status, _, body) = self
            .inner
            .request_with_retry("POST", &path, &hdrs, data, false)?;
        match status {
            200..=299 => Ok(true),
            412 => Ok(false),
            other => Err(DbError::Storage(format!(
                "GCS conditional PUT '{clean}' (ifGenerationMatch=0) failed with HTTP {other}: {}",
                truncate_err_body(&body)
            ))),
        }
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        let clean = normalize_object_key(key)?;
        if self.inner.should_delegate_hmac()? {
            return self.inner.hmac_store.as_ref().unwrap().get(&clean);
        }
        let path = format!(
            "/storage/v1/b/{}/o/{}?alt=media",
            gcs_uri_encode(&self.inner.cfg.bucket),
            gcs_uri_encode(&clean)
        );
        self.execute_hedged_fetch("GCS GET", move |inner, fresh, cancel, abandon, sock| {
            inner.fetch_whole_object_validated(&clean, &path, fresh, cancel, abandon, sock)
        })
    }

    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        let clean = normalize_object_key(key)?;
        if self.inner.should_delegate_hmac()? {
            return self
                .inner
                .hmac_store
                .as_ref()
                .unwrap()
                .head_size(&clean);
        }
        Ok(self.head(&clean)?.map(|m| m.size))
    }

    fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
        let clean = normalize_object_key(key)?;
        if self.inner.should_delegate_hmac()? {
            return self
                .inner
                .hmac_store
                .as_ref()
                .unwrap()
                .last_modified_secs(&clean);
        }
        Ok(self.head(&clean)?.and_then(|m| m.updated_secs))
    }

    fn get_bounded(&self, key: &str, max_bytes: u64) -> Result<Vec<u8>> {
        let clean = normalize_object_key(key)?;
        if self.inner.should_delegate_hmac()? {
            return self
                .inner
                .hmac_store
                .as_ref()
                .unwrap()
                .get_bounded(&clean, max_bytes);
        }
        let Some(meta) = self.head(&clean)? else {
            return Err(DbError::NotFound(format!("GCS object '{clean}'")));
        };
        if meta.size > max_bytes {
            return Err(DbError::PayloadTooLarge(format!(
                "GCS object '{clean}' size {} exceeds max_bytes cap {max_bytes}",
                meta.size
            )));
        }
        if meta.size == 0 {
            return Ok(Vec::new());
        }
        self.get_range(&clean, 0, meta.size - 1)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        let clean = normalize_object_key(key)?;
        if self.inner.should_delegate_hmac()? {
            return self
                .inner
                .hmac_store
                .as_ref()
                .unwrap()
                .get_range(&clean, start, end_inclusive);
        }
        if end_inclusive < start {
            return Err(DbError::InvalidArgument(format!(
                "invalid GCS range {start}..={end_inclusive}"
            )));
        }
        let expected_len = usize::try_from(end_inclusive - start + 1)
            .map_err(|_| DbError::InvalidArgument("GCS range exceeds usize".into()))?;
        let range = format!("bytes={start}-{end_inclusive}");
        let path = format!(
            "/storage/v1/b/{}/o/{}?alt=media",
            gcs_uri_encode(&self.inner.cfg.bucket),
            gcs_uri_encode(&clean)
        );
        self.execute_hedged_fetch("GCS Range-GET", move |inner, fresh, cancel, abandon, sock| {
            inner.fetch_range_validated(
                &clean,
                &range,
                &path,
                expected_len,
                fresh,
                cancel,
                abandon,
                sock,
            )
        })
    }

    fn get_ranges_coalesced_with_stats(
        &self,
        key: &str,
        ranges: &[ByteRange],
        max_gap_bytes: u64,
        max_merged_bytes: u64,
    ) -> Result<(Vec<Vec<u8>>, CoalescedGetStats)> {
        if ranges.is_empty() {
            return Ok((Vec::new(), CoalescedGetStats::default()));
        }
        let clean = normalize_object_key(key)?;
        let plans = plan_coalesced_ranges(ranges, max_gap_bytes, max_merged_bytes)?;
        let mut results = vec![Vec::new(); ranges.len()];
        let requested_bytes = ranges
            .iter()
            .fold(0u64, |acc, r| acc.saturating_add(r.len));

        let mut jobs: Vec<(usize, u64, u64)> = Vec::with_capacity(plans.len());
        for (plan_idx, plan) in plans.iter().enumerate() {
            if plan.len == 0 {
                continue;
            }
            let end_inclusive = plan
                .offset
                .checked_add(plan.len - 1)
                .ok_or_else(|| DbError::InvalidArgument("coalesced byte range overflow".into()))?;
            jobs.push((plan_idx, plan.offset, end_inclusive));
        }

        let mut fetched_buffers: Vec<Option<Vec<u8>>> = vec![None; plans.len()];
        if jobs.len() == 1 {
            let (plan_idx, offset, end_inclusive) = jobs[0];
            fetched_buffers[plan_idx] = Some(self.get_range(&clean, offset, end_inclusive)?);
        } else if jobs.len() >= 2 {
            // Warm cached auth token once before fanning out across parallel worker threads.
            let _ = self.inner.resolve_auth()?;
            self.inner
                .parallel_range_fetches
                .fetch_add(jobs.len() as u64, Ordering::Relaxed);

            let concurrency = jobs.len().min(DEFAULT_GCS_PARALLEL_RANGE_CONCURRENCY);
            let next_idx = AtomicUsize::new(0);
            let cancel = AtomicBool::new(false);
            let slots: Vec<Mutex<Option<Vec<u8>>>> =
                (0..plans.len()).map(|_| Mutex::new(None)).collect();
            let first_err: Mutex<Option<DbError>> = Mutex::new(None);

            std::thread::scope(|scope| {
                for _ in 0..concurrency {
                    let clean_ref = clean.as_str();
                    let jobs_ref = &jobs;
                    let next_ref = &next_idx;
                    let cancel_ref = &cancel;
                    let slots_ref = &slots;
                    let err_ref = &first_err;
                    scope.spawn(move || {
                        loop {
                            if cancel_ref.load(Ordering::Acquire) {
                                break;
                            }
                            let ji = next_ref.fetch_add(1, Ordering::Relaxed);
                            if ji >= jobs_ref.len() {
                                break;
                            }
                            let (plan_idx, offset, end_inclusive) = jobs_ref[ji];
                            match self.get_range(clean_ref, offset, end_inclusive) {
                                Ok(buf) => {
                                    if let Ok(mut slot) = slots_ref[plan_idx].lock() {
                                        *slot = Some(buf);
                                    }
                                }
                                Err(e) => {
                                    cancel_ref.store(true, Ordering::Release);
                                    if let Ok(mut eg) = err_ref.lock()
                                        && eg.is_none()
                                    {
                                        *eg = Some(e);
                                    }
                                    break;
                                }
                            }
                        }
                    });
                }
            });

            if let Some(e) = first_err.into_inner().ok().flatten() {
                return Err(e);
            }
            for (plan_idx, slot) in slots.into_iter().enumerate() {
                fetched_buffers[plan_idx] = slot.into_inner().ok().flatten();
            }
        }

        let mut coalesced_get_calls = 0usize;
        let mut fetched_bytes = 0u64;
        for (plan_idx, plan) in plans.into_iter().enumerate() {
            if plan.len == 0 {
                continue;
            }
            let buf = fetched_buffers[plan_idx].take().ok_or_else(|| {
                DbError::Storage(format!(
                    "internal error: missing parallel GCS range buffer for '{clean}' plan {plan_idx}"
                ))
            })?;
            coalesced_get_calls += 1;
            fetched_bytes = fetched_bytes.saturating_add(buf.len() as u64);

            for orig_idx in plan.member_indices {
                let r = ranges[orig_idx];
                if r.len == 0 {
                    continue;
                }
                let rel_start_u64 = r.offset.saturating_sub(plan.offset);
                let rel_start = usize::try_from(rel_start_u64).map_err(|_| {
                    DbError::InvalidArgument("byte range offset exceeds usize".into())
                })?;
                let r_len = usize::try_from(r.len).map_err(|_| {
                    DbError::InvalidArgument("byte range length exceeds usize".into())
                })?;
                if rel_start >= buf.len() {
                    results[orig_idx] = Vec::new();
                } else {
                    let rel_end = rel_start.saturating_add(r_len).min(buf.len());
                    results[orig_idx] = buf[rel_start..rel_end].to_vec();
                }
            }
        }

        let stats = CoalescedGetStats {
            original_range_requests: ranges.len(),
            coalesced_get_calls,
            requested_bytes,
            fetched_bytes,
        };
        Ok((results, stats))
    }

    fn exists(&self, key: &str) -> Result<bool> {
        Ok(self.head(key)?.is_some())
    }

    fn delete(&self, key: &str) -> Result<()> {
        let clean = normalize_object_key(key)?;
        if self.inner.should_delegate_hmac()? {
            return self.inner.hmac_store.as_ref().unwrap().delete(&clean);
        }
        let path = format!(
            "/storage/v1/b/{}/o/{}",
            gcs_uri_encode(&self.inner.cfg.bucket),
            gcs_uri_encode(&clean)
        );
        let (status, _, body) = self
            .inner
            .request_with_retry("DELETE", &path, &[], &[], true)?;
        if (200..300).contains(&status) || status == 404 {
            Ok(())
        } else {
            Err(DbError::Storage(format!(
                "GCS DELETE '{clean}' failed with HTTP {status}: {}",
                truncate_err_body(&body)
            )))
        }
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        let clean_prefix = prefix.trim_start_matches('/');
        if self.inner.should_delegate_hmac()? {
            return self.inner.hmac_store.as_ref().unwrap().list(clean_prefix);
        }
        let enc_bucket = gcs_uri_encode(&self.inner.cfg.bucket);
        let enc_prefix = gcs_uri_encode(clean_prefix);
        let mut keys = Vec::new();
        let mut page_token: Option<String> = None;

        for _page in 0..10_000 {
            let path = match &page_token {
                Some(tok) => format!(
                    "/storage/v1/b/{enc_bucket}/o?prefix={enc_prefix}&pageToken={}",
                    gcs_uri_encode(tok)
                ),
                None => format!("/storage/v1/b/{enc_bucket}/o?prefix={enc_prefix}"),
            };
            let (status, _, body) = self
                .inner
                .request_with_retry("GET", &path, &[], &[], true)?;
            if !(200..300).contains(&status) {
                return Err(DbError::Storage(format!(
                    "GCS LIST prefix='{clean_prefix}' failed with HTTP {status}: {}",
                    truncate_err_body(&body)
                )));
            }
            let text = std::str::from_utf8(&body)
                .map_err(|e| DbError::Http(format!("invalid utf8 in GCS LIST response: {e}")))?;
            let val = json::parse(text)?;
            if let Some(items) = val.get("items").and_then(|v| v.as_array()) {
                for item in items {
                    if let Some(name) = item.get("name").and_then(|n| n.as_str()) {
                        keys.push(name.to_string());
                    }
                }
            }
            match val
                .get("nextPageToken")
                .and_then(|t| t.as_str())
                .filter(|t| !t.is_empty())
            {
                Some(next) => page_token = Some(next.to_string()),
                None => break,
            }
        }
        Ok(keys)
    }
}

fn fetch_gce_metadata_token(endpoint: &str) -> Result<(String, u64)> {
    let ep = ParsedEndpoint::parse(endpoint)?;
    if !ep.use_tls && !is_metadata_or_loopback_host(&ep.host) {
        return Err(DbError::InvalidArgument(format!(
            "refusing plaintext metadata token fetch from non-metadata host '{}'",
            ep.host
        )));
    }
    let path = if ep.base_path.is_empty() {
        "/computeMetadata/v1/instance/service-accounts/default/token".to_string()
    } else {
        ep.base_path.clone()
    };
    let addr_str = ep.connect_addr();
    let sock_addr = addr_str
        .to_socket_addrs()
        .map_err(|e| DbError::Storage(format!("metadata DNS resolve '{addr_str}' failed: {e}")))?
        .next()
        .ok_or_else(|| {
            DbError::Storage(format!("metadata host '{addr_str}' resolved to no addresses"))
        })?;
    let tcp = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(2))
        .map_err(|e| DbError::Storage(format!("metadata connect '{addr_str}' failed: {e}")))?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(3)));

    let mut stream = if ep.use_tls {
        let tls = TlsClientConfig::from_pem_files(None, None, None)?;
        tls.connect(&ep.host, tcp)?
    } else {
        MaybeTlsStream::Plain(tcp)
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nMetadata-Flavor: Google\r\nConnection: close\r\n\r\n",
        ep.host_header()
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let (status, _, body) = read_http_response(&mut stream, "GET")?;
    if !(200..300).contains(&status) {
        return Err(DbError::Storage(format!(
            "GCE metadata token fetch failed with HTTP {status}: {}",
            truncate_err_body(&body)
        )));
    }
    let text = std::str::from_utf8(&body)
        .map_err(|e| DbError::Http(format!("invalid utf8 in GCE metadata token response: {e}")))?;
    let v = json::parse(text)?;
    let token = v
        .get("access_token")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DbError::Storage("GCE metadata response missing 'access_token'".into()))?
        .to_string();
    let expires_in = v
        .get("expires_in")
        .and_then(|x| x.as_u64())
        .unwrap_or(3600);
    Ok((token, expires_in))
}

enum ResumableProbe {
    Completed,
    PreconditionFailed,
    NextOffset(usize),
}

fn parse_gcs_committed_next_offset(range_hdr: &str) -> Option<usize> {
    let trimmed = range_hdr.trim();
    let span = trimmed.strip_prefix("bytes=").unwrap_or(trimmed);
    let (_, end_s) = span.split_once('-')?;
    let end_incl = end_s.trim().parse::<usize>().ok()?;
    end_incl.checked_add(1)
}

fn resolve_cached_socket_addrs(addr: &str) -> std::io::Result<Vec<std::net::SocketAddr>> {
    use std::net::SocketAddr;
    use std::sync::OnceLock;
    type GcsDnsCacheMap = HashMap<String, (Instant, Vec<SocketAddr>)>;
    const DNS_TTL: Duration = Duration::from_secs(60);
    static DNS_CACHE: OnceLock<RwLock<GcsDnsCacheMap>> = OnceLock::new();
    let cache = DNS_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    if let Ok(guard) = cache.read()
        && let Some((ts, addrs)) = guard.get(addr)
        && ts.elapsed() < DNS_TTL
        && !addrs.is_empty()
    {
        return Ok(addrs.clone());
    }
    let mut resolved: Vec<SocketAddr> = addr.to_socket_addrs()?.collect();
    if resolved.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("no socket addresses resolved for '{addr}'"),
        ));
    }
    // Prefer IPv4 endpoints ahead of IPv6 so IPv4-only cloud VPCs avoid IPv6 connect stalls.
    resolved.sort_by_key(|sa| !sa.is_ipv4());
    if let Ok(mut guard) = cache.write() {
        if guard.len() > 64 {
            guard.clear();
        }
        guard.insert(addr.to_string(), (Instant::now(), resolved.clone()));
    }
    Ok(resolved)
}

fn connect_tcp_with_timeout(addr: &str, timeout: Duration) -> std::io::Result<TcpStream> {
    let addrs = resolve_cached_socket_addrs(addr)?;
    let mut last_err = None;
    for sa in addrs {
        match TcpStream::connect_timeout(&sa, timeout) {
            Ok(tcp) => return Ok(tcp),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotConnected,
            format!("failed to connect to '{addr}'"),
        )
    }))
}

fn clone_tcp_handle(stream: &MaybeTlsStream) -> Option<TcpStream> {
    match stream {
        MaybeTlsStream::Plain(tcp) => tcp.try_clone().ok(),
        MaybeTlsStream::TlsClient(guard) => guard.0.sock.try_clone().ok(),
        MaybeTlsStream::TlsServer(_) | MaybeTlsStream::Closed => None,
    }
}

fn clear_and_shutdown_socket_slot(slot: &Arc<Mutex<Option<TcpStream>>>) {
    if let Ok(mut g) = slot.lock()
        && let Some(s) = g.take()
    {
        let _ = s.shutdown(Shutdown::Both);
    }
}

/// Zero-syscall check before returning a stream to the keep-alive pool: verifies a TLS 1.3
/// stream has neither received `close_notify` nor buffered unsolicited trailing plaintext bytes.
fn is_stream_clean_for_pool(stream: &mut MaybeTlsStream) -> bool {
    match stream {
        MaybeTlsStream::Plain(_) => true,
        MaybeTlsStream::TlsClient(guard) => {
            if guard.0.conn.is_handshaking() {
                return false;
            }
            match guard.0.conn.process_new_packets() {
                Ok(io_state) => {
                    !io_state.peer_has_closed() && io_state.plaintext_bytes_to_read() == 0
                }
                Err(_) => false,
            }
        }
        MaybeTlsStream::TlsServer(_) | MaybeTlsStream::Closed => false,
    }
}

/// Non-blocking liveness probe before reusing a pooled keep-alive connection.
///
/// For TLS 1.3 connections to Google Front End, drains post-handshake `NewSessionTicket`
/// records cleanly via `read_tls` + `process_new_packets` rather than falsely evicting the
/// connection on encrypted control records, while immediately rejecting TCP FIN/RST, TLS
/// `close_notify`, or unexpected plaintext bytes!
fn is_pooled_stream_alive(stream: &mut MaybeTlsStream) -> bool {
    match stream {
        MaybeTlsStream::Plain(tcp) => {
            if tcp.set_nonblocking(true).is_err() {
                return false;
            }
            let mut buf = [0u8; 1];
            let peek_res = tcp.peek(&mut buf);
            if tcp.set_nonblocking(false).is_err() {
                return false;
            }
            matches!(peek_res, Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock)
        }
        MaybeTlsStream::TlsClient(guard) => {
            if guard.0.conn.is_handshaking() {
                return false;
            }
            match guard.0.conn.process_new_packets() {
                Ok(io_state)
                    if io_state.peer_has_closed() || io_state.plaintext_bytes_to_read() > 0 =>
                {
                    return false;
                }
                Err(_) => return false,
                Ok(_) => {}
            }
            if guard.0.sock.set_nonblocking(true).is_err() {
                return false;
            }
            let mut alive = true;
            for _ in 0..8 {
                match guard.0.conn.read_tls(&mut guard.0.sock) {
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Ok(0) | Err(_) => {
                        alive = false;
                        break;
                    }
                    Ok(_) => match guard.0.conn.process_new_packets() {
                        Ok(io_state) => {
                            if io_state.peer_has_closed() || io_state.plaintext_bytes_to_read() > 0
                            {
                                alive = false;
                                break;
                            }
                        }
                        Err(_) => {
                            alive = false;
                            break;
                        }
                    },
                }
            }
            if guard.0.sock.set_nonblocking(false).is_err() {
                return false;
            }
            alive
        }
        MaybeTlsStream::TlsServer(_) | MaybeTlsStream::Closed => false,
    }
}

struct HttpResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
    clean_keepalive: bool,
}

enum StreamAttemptError {
    /// Write failed OR peer returned 0 bytes / UnexpectedEof / BrokenPipe / ConnectionReset
    /// BEFORE any response bytes arrived (classic stale keep-alive eviction by GFE!).
    BeforeResponseBytes(DbError),
    /// Error after response bytes began arriving, timeout, or HTTP framing violation.
    AfterResponseBytes(DbError),
}

fn execute_http_on_stream<S: Read + Write>(
    stream: &mut S,
    req_head: &[u8],
    body: &[u8],
    method: &str,
) -> std::result::Result<HttpResponse, StreamAttemptError> {
    if let Err(e) = stream.write_all(req_head) {
        return Err(StreamAttemptError::BeforeResponseBytes(DbError::Io(e)));
    }
    if !body.is_empty()
        && let Err(e) = stream.write_all(body)
    {
        return Err(StreamAttemptError::BeforeResponseBytes(DbError::Io(e)));
    }
    if let Err(e) = stream.flush() {
        return Err(StreamAttemptError::BeforeResponseBytes(DbError::Io(e)));
    }
    read_http_response_framed(stream, method)
}

fn read_chunk_retry_eintr<R: Read>(stream: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match stream.read(buf) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

/// RFC 9112 framing-exact HTTP/1.1 response reader (compatibility wrapper).
fn read_http_response<R: Read>(
    stream: &mut R,
    method: &str,
) -> Result<(u16, HashMap<String, String>, Vec<u8>)> {
    match read_http_response_framed(stream, method) {
        Ok(resp) => Ok((resp.status, resp.headers, resp.body)),
        Err(StreamAttemptError::BeforeResponseBytes(e))
        | Err(StreamAttemptError::AfterResponseBytes(e)) => Err(e),
    }
}

/// RFC 9112 framing-exact HTTP/1.1 response reader with strict keep-alive safety.
///
/// Crucially NEVER reads past the framed HTTP message boundary (`HEAD`/204/304/308, exact
/// `Content-Length: N`, or `Transfer-Encoding: chunked` terminating `0\r\n` + trailer CRLF),
/// because Google Front End (`storage.googleapis.com`) closes TLS 1.3 sockets immediately after
/// sending the response body without a TLS `close_notify` alert (which causes `rustls`
/// `read_to_end` to return `UnexpectedEof`).
///
/// Sets `clean_keepalive = true` ONLY when:
/// 1. The response has exact RFC 9112 framing (`Content-Length`, `Transfer-Encoding: chunked`
///    with terminating trailer CRLF consumed, or `HEAD`/`204`/`304`/`308` with 0 body),
/// 2. Response headers do NOT contain `Connection: close` (and HTTP/1.1 or explicit HTTP/1.0
///    `Connection: keep-alive`), with status `< 500`, AND
/// 3. The stream neither hit EOF nor left unconsumed trailing bytes in the local read buffer.
fn read_http_response_framed<R: Read>(
    stream: &mut R,
    method: &str,
) -> std::result::Result<HttpResponse, StreamAttemptError> {
    const MAX_HEADER_BYTES: usize = 128 * 1024;
    let mut raw = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let split = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if raw.len() >= MAX_HEADER_BYTES {
            return Err(StreamAttemptError::AfterResponseBytes(DbError::Http(
                "GCS HTTP response headers exceed 128 KiB".into(),
            )));
        }
        match read_chunk_retry_eintr(stream, &mut tmp) {
            Ok(0) => {
                let err = DbError::Http(
                    "malformed GCS HTTP response: EOF before header terminator".into(),
                );
                return if raw.is_empty() {
                    Err(StreamAttemptError::BeforeResponseBytes(err))
                } else {
                    Err(StreamAttemptError::AfterResponseBytes(err))
                };
            }
            Ok(n) => raw.extend_from_slice(&tmp[..n]),
            Err(e) => {
                let is_stale_eof = matches!(
                    e.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                );
                return if raw.is_empty() && is_stale_eof {
                    Err(StreamAttemptError::BeforeResponseBytes(DbError::Io(e)))
                } else {
                    Err(StreamAttemptError::AfterResponseBytes(DbError::Io(e)))
                };
            }
        }
    };

    let head = std::str::from_utf8(&raw[..split]).map_err(|e| {
        StreamAttemptError::AfterResponseBytes(DbError::Http(format!(
            "invalid GCS HTTP header utf8: {e}"
        )))
    })?;
    let status_line = head.lines().next().ok_or_else(|| {
        StreamAttemptError::AfterResponseBytes(DbError::Http("missing GCS HTTP status line".into()))
    })?;
    let mut sl_parts = status_line.split_whitespace();
    let http_version = sl_parts.next().unwrap_or("");
    let status: u16 = sl_parts
        .next()
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| {
            StreamAttemptError::AfterResponseBytes(DbError::Http(
                "missing GCS HTTP status code".into(),
            ))
        })?;

    let mut resp_headers = HashMap::new();
    let mut server_wants_close = false;
    let mut server_says_keepalive = false;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if kl == "connection" {
                for token in val.split(',') {
                    let t = token.trim();
                    if t.eq_ignore_ascii_case("close") {
                        server_wants_close = true;
                    } else if t.eq_ignore_ascii_case("keep-alive") {
                        server_says_keepalive = true;
                    }
                }
            }
            resp_headers.insert(kl, val.to_string());
        }
    }

    let header_allows_keepalive = !server_wants_close
        && (http_version.eq_ignore_ascii_case("HTTP/1.1")
            || (http_version.eq_ignore_ascii_case("HTTP/1.0") && server_says_keepalive))
        && status < 500;

    let leftover = &raw[split + 4..];

    // 1. Bodyless responses (`HEAD`, 1xx, `204`, `304`, `308 Resume Incomplete`): return immediately!
    if method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || matches!(status, 204 | 304 | 308)
    {
        let clean_keepalive = if (100..200).contains(&status) {
            false
        } else if status == 308 {
            let zero_body_308 = resp_headers
                .get("content-length")
                .map(|v| v.trim() == "0")
                .unwrap_or(true)
                && !resp_headers
                    .get("transfer-encoding")
                    .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
            header_allows_keepalive && leftover.is_empty() && zero_body_308
        } else {
            header_allows_keepalive && leftover.is_empty()
        };
        return Ok(HttpResponse {
            status,
            headers: resp_headers,
            body: Vec::new(),
            clean_keepalive,
        });
    }

    // 2. Chunked transfer-encoding: decode incrementally, stop at `0\r\n` + trailer CRLF.
    let is_chunked = resp_headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    if is_chunked {
        let (body, chunked_clean) = read_chunked_body_framed(stream, leftover)
            .map_err(StreamAttemptError::AfterResponseBytes)?;
        // Never reuse if both Transfer-Encoding and Content-Length appeared (RFC 9112 smuggling guard).
        let no_ambiguous_cl = !resp_headers.contains_key("content-length");
        return Ok(HttpResponse {
            status,
            headers: resp_headers,
            body,
            clean_keepalive: header_allows_keepalive && chunked_clean && no_ambiguous_cl,
        });
    }

    // 3. Exact `Content-Length: N`: read exact N bytes and NEVER read past N to EOF!
    if let Some(cl_raw) = resp_headers.get("content-length") {
        let cl = cl_raw.trim().parse::<usize>().map_err(|_| {
            StreamAttemptError::AfterResponseBytes(DbError::Http(format!(
                "invalid GCS Content-Length header '{cl_raw}'"
            )))
        })?;
        if cl == 0 {
            return Ok(HttpResponse {
                status,
                headers: resp_headers,
                body: Vec::new(),
                clean_keepalive: header_allows_keepalive && leftover.is_empty(),
            });
        }
        let extra_leftover = leftover.len() > cl;
        let mut body = Vec::with_capacity(cl.min(16 * 1024 * 1024));
        let take = leftover.len().min(cl);
        body.extend_from_slice(&leftover[..take]);
        let mut read_buf = [0u8; 16 * 1024];
        while body.len() < cl {
            let want = (cl - body.len()).min(read_buf.len());
            match read_chunk_retry_eintr(stream, &mut read_buf[..want]) {
                Ok(0) => {
                    return Err(StreamAttemptError::AfterResponseBytes(DbError::Http(
                        format!(
                            "GCS truncated response body: expected {cl} bytes, got {}",
                            body.len()
                        ),
                    )));
                }
                Ok(n) => body.extend_from_slice(&read_buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Err(StreamAttemptError::AfterResponseBytes(DbError::Http(
                        format!(
                            "GCS truncated response body (UnexpectedEof): expected {cl} bytes, got {}",
                            body.len()
                        ),
                    )));
                }
                Err(e) => return Err(StreamAttemptError::AfterResponseBytes(DbError::Io(e))),
            }
        }
        return Ok(HttpResponse {
            status,
            headers: resp_headers,
            body,
            clean_keepalive: header_allows_keepalive && !extra_leftover,
        });
    }

    // 4. Unframed close-delimited body: read until EOF, tolerating TLS close without close_notify.
    //    NEVER reusable for keep-alive because EOF was reached!
    let mut body = leftover.to_vec();
    let mut read_buf = [0u8; 16 * 1024];
    loop {
        match read_chunk_retry_eintr(stream, &mut read_buf) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&read_buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(StreamAttemptError::AfterResponseBytes(DbError::Io(e))),
        }
    }
    Ok(HttpResponse {
        status,
        headers: resp_headers,
        body,
        clean_keepalive: false,
    })
}

fn read_chunked_body_framed<R: Read>(stream: &mut R, initial: &[u8]) -> Result<(Vec<u8>, bool)> {
    let mut buf = initial.to_vec();
    let mut pos = 0usize;
    let mut out = Vec::new();
    let mut tmp = [0u8; 8192];

    loop {
        let line_rel_end = loop {
            if let Some(rel) = buf[pos..].windows(2).position(|w| w == b"\r\n") {
                break rel;
            }
            match read_chunk_retry_eintr(stream, &mut tmp) {
                Ok(0) => return Err(DbError::Http("truncated HTTP chunk size line".into())),
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(e) => return Err(DbError::Io(e)),
            }
        };
        let sz_str = std::str::from_utf8(&buf[pos..pos + line_rel_end])
            .map_err(|_| DbError::Http("non-utf8 HTTP chunk size".into()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(sz_str, 16)
            .map_err(|_| DbError::Http(format!("invalid hex chunk size '{sz_str}'")))?;
        pos += line_rel_end + 2;

        if chunk_len == 0 {
            // Terminating 0-chunk reached: consume optional trailer headers + final CRLF so a
            // keep-alive socket stays aligned on the next response boundary, while tolerating
            // GFE closing the socket early without TLS close_notify (marking clean = false).
            let mut trailer_clean = true;
            loop {
                let trailer_line_end = loop {
                    if let Some(rel) = buf[pos..].windows(2).position(|w| w == b"\r\n") {
                        break rel;
                    }
                    if buf.len() - pos >= 64 * 1024 {
                        trailer_clean = false;
                        break 0;
                    }
                    match read_chunk_retry_eintr(stream, &mut tmp) {
                        Ok(0) => {
                            trailer_clean = false;
                            break 0;
                        }
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        Err(_) => {
                            trailer_clean = false;
                            break 0;
                        }
                    }
                };
                if !trailer_clean {
                    break;
                }
                pos += trailer_line_end + 2;
                if trailer_line_end == 0 {
                    break;
                }
            }
            let clean = trailer_clean && pos == buf.len();
            return Ok((out, clean));
        }

        let need_total = chunk_len
            .checked_add(2)
            .ok_or_else(|| DbError::Http("HTTP chunk length overflow".into()))?;
        while buf.len() - pos < need_total {
            let remaining = need_total - (buf.len() - pos);
            let want = remaining.min(tmp.len());
            match read_chunk_retry_eintr(stream, &mut tmp[..want]) {
                Ok(0) => return Err(DbError::Http("truncated HTTP chunk body".into())),
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(e) => return Err(DbError::Io(e)),
            }
        }
        out.extend_from_slice(&buf[pos..pos + chunk_len]);
        pos += chunk_len;
        if &buf[pos..pos + 2] != b"\r\n" {
            return Err(DbError::Http("missing CRLF after HTTP chunk body".into()));
        }
        pos += 2;

        if pos >= 64 * 1024 {
            buf.drain(..pos);
            pos = 0;
        }
    }
}

fn normalize_object_key(key: &str) -> Result<String> {
    let clean = key.trim_start_matches('/');
    if clean.is_empty() {
        return Err(DbError::InvalidArgument(
            "GCS object key must not be empty".into(),
        ));
    }
    if clean.split('/').any(|seg| seg == "..") {
        return Err(DbError::InvalidArgument(format!(
            "unsafe GCS object key '{key}'"
        )));
    }
    Ok(clean.to_string())
}

fn validate_token(tok: &str) -> Result<()> {
    let trimmed = tok.trim();
    if trimmed.is_empty() {
        return Err(DbError::InvalidArgument(
            "GCS Bearer token must not be empty".into(),
        ));
    }
    if trimmed.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(DbError::InvalidArgument(
            "GCS Bearer token contains invalid control characters".into(),
        ));
    }
    Ok(())
}

/// Percent-encode a string for GCS JSON API v1 object path segments & query params
/// (encodes `/` as `%2F` per GCS specification).
pub fn gcs_uri_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_matches(|c| c == '[' || c == ']');
    h.eq_ignore_ascii_case("localhost") || h == "127.0.0.1" || h == "::1"
}

fn is_metadata_or_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_matches(|c| c == '[' || c == ']');
    is_loopback_host(h)
        || h.eq_ignore_ascii_case("metadata.google.internal")
        || h.eq_ignore_ascii_case("metadata")
        || h == "169.254.169.254"
}

/// Parse a GCS RFC 3339 UTC timestamp (`"2026-12-11T12:34:56.789Z"`) into Unix epoch seconds (`TRA-20`).
fn parse_rfc3339_utc_secs(ts: &str) -> Option<u64> {
    let s = ts.trim().strip_suffix('Z').or_else(|| ts.trim().strip_suffix('z'))?;
    let (date_part, time_part) = s.split_once('T').or_else(|| s.split_once('t'))?;
    let mut dp = date_part.split('-');
    let year: i64 = dp.next()?.parse().ok()?;
    let mon: i64 = dp.next()?.parse().ok()?;
    let day: i64 = dp.next()?.parse().ok()?;
    let main_time = time_part.split('.').next()?;
    let mut tp = main_time.split(':');
    let hour: i64 = tp.next()?.parse().ok()?;
    let min: i64 = tp.next()?.parse().ok()?;
    let sec: i64 = tp.next()?.parse().ok()?;
    if year < 1970
        || !(1..=12).contains(&mon)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    let y = year - if mon <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = mon + if mon > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let total = days
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + min * 60 + sec)?;
    u64::try_from(total).ok()
}

fn truncate_err_body(body: &[u8]) -> String {
    String::from_utf8_lossy(body)
        .chars()
        .take(256)
        .collect::<String>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_gcs_uri() {
        let u1 = parse_gcs_uri("gs://my-bucket/trajectdb/shard_0").unwrap();
        assert_eq!(u1.bucket, "my-bucket");
        assert_eq!(u1.prefix.as_deref(), Some("trajectdb/shard_0"));

        let u2 = parse_gcs_uri("gs://my-bucket").unwrap();
        assert_eq!(u2.bucket, "my-bucket");
        assert_eq!(u2.prefix, None);

        let u3 = parse_gcs_uri("gs://my-bucket/").unwrap();
        assert_eq!(u3.bucket, "my-bucket");
        assert_eq!(u3.prefix, None);

        assert!(parse_gcs_uri("s3://my-bucket/prefix").is_err());
        assert!(parse_gcs_uri("gs://").is_err());
        assert!(parse_gcs_uri("gs://my-bucket/../escape").is_err());
    }

    #[test]
    fn test_gcs_uri_encode_escapes_slashes() {
        assert_eq!(
            gcs_uri_encode("shard_0/segments/seg_0001.tseg"),
            "shard_0%2Fsegments%2Fseg_0001.tseg"
        );
    }

    #[test]
    fn test_rejects_plaintext_non_loopback_endpoint() {
        let res = GcsHttpObjectStore::new(
            GcsHttpConfig::new("my-bucket")
                .with_endpoint("http://storage.googleapis.com")
                .with_auth(GcsAuthSource::BearerToken("tok".into())),
        );
        assert!(res.is_err());
    }

    /// Simulates Google Front End (`storage.googleapis.com`) closing a TLS 1.3 socket
    /// immediately after the HTTP body without sending TLS `close_notify` (`UnexpectedEof`).
    struct CloseWithoutNotifyReader<'a> {
        data: &'a [u8],
        pos: usize,
        max_step: usize,
    }

    impl<'a> Read for CloseWithoutNotifyReader<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.pos >= self.data.len() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "peer closed connection without sending TLS close_notify",
                ));
            }
            let take = (self.data.len() - self.pos).min(buf.len()).min(self.max_step);
            buf[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
            self.pos += take;
            Ok(take)
        }
    }

    #[test]
    fn test_read_http_response_handles_gfe_close_without_tls_close_notify() {
        // 1. Exact Content-Length: N (must NEVER read byte N+1)
        let r1 = b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nhello-gcs-gfe";
        let mut s1 = CloseWithoutNotifyReader { data: r1, pos: 0, max_step: 7 };
        let (st1, _, b1) = read_http_response(&mut s1, "GET").unwrap();
        assert_eq!(st1, 200);
        assert_eq!(b1, b"hello-gcs-gfe");

        // 2. Content-Length: 0 (e.g. resumable init)
        let r2 = b"HTTP/1.1 200 OK\r\nLocation: https://storage.googleapis.com/upload/s1\r\nContent-Length: 0\r\n\r\n";
        let mut s2 = CloseWithoutNotifyReader { data: r2, pos: 0, max_step: 16 };
        let (st2, h2, b2) = read_http_response(&mut s2, "POST").unwrap();
        assert_eq!(st2, 200);
        assert_eq!(
            h2.get("location").map(String::as_str),
            Some("https://storage.googleapis.com/upload/s1")
        );
        assert!(b2.is_empty());

        // 3. HTTP 308 Resume Incomplete (empty body + Range header)
        let r3 = b"HTTP/1.1 308 Resume Incomplete\r\nRange: bytes=0-8388607\r\nContent-Length: 0\r\n\r\n";
        let mut s3 = CloseWithoutNotifyReader { data: r3, pos: 0, max_step: 11 };
        let (st3, h3, b3) = read_http_response(&mut s3, "PUT").unwrap();
        assert_eq!(st3, 308);
        assert_eq!(
            parse_gcs_committed_next_offset(h3.get("range").unwrap()),
            Some(8_388_608)
        );
        assert!(b3.is_empty());

        // 4. HTTP 204 No Content (DELETE)
        let r4 = b"HTTP/1.1 204 No Content\r\n\r\n";
        let mut s4 = CloseWithoutNotifyReader { data: r4, pos: 0, max_step: 5 };
        let (st4, _, b4) = read_http_response(&mut s4, "DELETE").unwrap();
        assert_eq!(st4, 204);
        assert!(b4.is_empty());

        // 5. Transfer-Encoding: chunked (must stop at terminating `0\r\n` without hitting EOF!)
        let r5 = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n-world\r\n0\r\n\r\n";
        let mut s5 = CloseWithoutNotifyReader { data: r5, pos: 0, max_step: 3 };
        let (st5, _, b5) = read_http_response(&mut s5, "GET").unwrap();
        assert_eq!(st5, 200);
        assert_eq!(b5, b"hello-world");

        // 6. Genuine truncation before Content-Length MUST fail closed!
        let r6 = b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nshort";
        let mut s6 = CloseWithoutNotifyReader { data: r6, pos: 0, max_step: 64 };
        assert!(read_http_response(&mut s6, "GET").is_err());

        // 7. Unframed close-delimited body tolerates TLS close without close_notify
        let r7 = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nunframed-ok";
        let mut s7 = CloseWithoutNotifyReader { data: r7, pos: 0, max_step: 4 };
        let (st7, _, b7) = read_http_response(&mut s7, "GET").unwrap();
        assert_eq!(st7, 200);
        assert_eq!(b7, b"unframed-ok");
    }

    #[test]
    fn test_read_http_response_framed_keepalive_safety_rules() {
        // Exact Content-Length without Connection: close -> clean_keepalive == true
        let r1 = b"HTTP/1.1 206 Partial Content\r\nContent-Length: 5\r\n\r\nhello";
        let mut s1 = CloseWithoutNotifyReader { data: r1, pos: 0, max_step: 13 };
        let resp1 = read_http_response_framed(&mut s1, "GET").ok().unwrap();
        assert_eq!(resp1.status, 206);
        assert_eq!(resp1.body, b"hello");
        assert!(resp1.clean_keepalive);

        // Exact Content-Length WITH Connection: close -> clean_keepalive == false
        let r2 = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        let mut s2 = CloseWithoutNotifyReader { data: r2, pos: 0, max_step: 64 };
        let resp2 = read_http_response_framed(&mut s2, "GET").ok().unwrap();
        assert_eq!(resp2.body, b"ok");
        assert!(!resp2.clean_keepalive);

        // Chunked with terminating `0\r\n\r\n` -> clean_keepalive == true & consumes trailing CRLF
        let r3 = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nfast\r\n0\r\n\r\n";
        let mut s3 = CloseWithoutNotifyReader { data: r3, pos: 0, max_step: 5 };
        let resp3 = read_http_response_framed(&mut s3, "GET").ok().unwrap();
        assert_eq!(resp3.body, b"fast");
        assert!(resp3.clean_keepalive);
        assert_eq!(s3.pos, r3.len());

        // Chunked where GFE drops right after `0\r\n` without final CRLF -> body OK, clean_keepalive == false
        let r3b = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nfast\r\n0\r\n";
        let mut s3b = CloseWithoutNotifyReader { data: r3b, pos: 0, max_step: 5 };
        let resp3b = read_http_response_framed(&mut s3b, "GET").ok().unwrap();
        assert_eq!(resp3b.body, b"fast");
        assert!(!resp3b.clean_keepalive);

        // 204 / 304 / HEAD bodyless without Connection: close -> clean_keepalive == true
        let r4 = b"HTTP/1.1 204 No Content\r\n\r\n";
        let mut s4 = CloseWithoutNotifyReader { data: r4, pos: 0, max_step: 7 };
        let resp4 = read_http_response_framed(&mut s4, "DELETE").ok().unwrap();
        assert!(resp4.clean_keepalive);

        let r4h = b"HTTP/1.1 200 OK\r\nContent-Length: 99999\r\n\r\n";
        let mut s4h = CloseWithoutNotifyReader { data: r4h, pos: 0, max_step: 11 };
        let resp4h = read_http_response_framed(&mut s4h, "HEAD").ok().unwrap();
        assert!(resp4h.body.is_empty());
        assert!(resp4h.clean_keepalive);

        // Unframed close-delimited body -> NEVER keep-alive reusable
        let r5 = b"HTTP/1.1 200 OK\r\n\r\nclose-delimited";
        let mut s5 = CloseWithoutNotifyReader { data: r5, pos: 0, max_step: 6 };
        let resp5 = read_http_response_framed(&mut s5, "GET").ok().unwrap();
        assert_eq!(resp5.body, b"close-delimited");
        assert!(!resp5.clean_keepalive);

        // 0 bytes / UnexpectedEof BEFORE any response bytes -> BeforeResponseBytes (stale keep-alive)
        let mut s_empty = CloseWithoutNotifyReader { data: b"", pos: 0, max_step: 8 };
        assert!(matches!(
            read_http_response_framed(&mut s_empty, "GET"),
            Err(StreamAttemptError::BeforeResponseBytes(_))
        ));

        // Partial headers then EOF -> AfterResponseBytes (NOT stale keep-alive!)
        let mut s_partial = CloseWithoutNotifyReader {
            data: b"HTTP/1.1 200 OK\r\nContent-Len",
            pos: 0,
            max_step: 64,
        };
        assert!(matches!(
            read_http_response_framed(&mut s_partial, "GET"),
            Err(StreamAttemptError::AfterResponseBytes(_))
        ));
    }

    fn spawn_mock_range_server<F>(payload: Arc<Vec<u8>>, handler_cfg: F) -> (String, Arc<AtomicBool>, std::thread::JoinHandle<()>)
    where
        F: Fn(usize) -> (u64, u16) + Send + Sync + 'static,
    {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let cfg_fn = Arc::new(handler_cfg);
        let conn_seq = Arc::new(AtomicUsize::new(0));

        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        if stop_bg.load(Ordering::Acquire) {
                            break;
                        }
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_nodelay(true);
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = sock.set_write_timeout(Some(Duration::from_secs(5)));
                        let conn_id = conn_seq.fetch_add(1, Ordering::SeqCst) + 1;
                        let data = Arc::clone(&payload);
                        let stop_c = Arc::clone(&stop_bg);
                        let cfg_c = Arc::clone(&cfg_fn);
                        std::thread::spawn(move || {
                            let mut carry = Vec::new();
                            let mut buf = [0u8; 4096];
                            let mut req_on_conn = 0usize;
                            while !stop_c.load(Ordering::Acquire) {
                                let header_end = loop {
                                    if let Some(pos) = carry.windows(4).position(|w| w == b"\r\n\r\n") {
                                        break Some(pos + 4);
                                    }
                                    match sock.read(&mut buf) {
                                        Ok(0) | Err(_) => break None,
                                        Ok(n) => carry.extend_from_slice(&buf[..n]),
                                    }
                                };
                                let Some(he) = header_end else {
                                    break;
                                };
                                let head = String::from_utf8_lossy(&carry[..he - 4]).to_string();
                                carry.drain(..he);
                                req_on_conn += 1;

                                let mut range_hdr = None;
                                for line in head.lines().skip(1) {
                                    if let Some((k, v)) = line.split_once(':')
                                        && k.trim().eq_ignore_ascii_case("range")
                                    {
                                        range_hdr = Some(v.trim().to_string());
                                    }
                                }
                                let (delay_ms, status_code) = if req_on_conn == 1 {
                                    cfg_c(conn_id)
                                } else if range_hdr.is_some() {
                                    (2, 206)
                                } else {
                                    (2, 200)
                                };
                                // Sleep in short slices so teardown completes promptly on drop.
                                let deadline = Instant::now() + Duration::from_millis(delay_ms);
                                while Instant::now() < deadline && !stop_c.load(Ordering::Acquire) {
                                    let rem = deadline.saturating_duration_since(Instant::now());
                                    std::thread::sleep(rem.min(Duration::from_millis(25)));
                                }
                                if stop_c.load(Ordering::Acquire) {
                                    break;
                                }
                                if status_code == 200 {
                                    let resp_head = format!(
                                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                        data.len()
                                    );
                                    if sock.write_all(resp_head.as_bytes()).is_err()
                                        || sock.write_all(&data).is_err()
                                        || sock.flush().is_err()
                                    {
                                        break;
                                    }
                                    continue;
                                }
                                if status_code != 206 {
                                    let resp = format!(
                                        "HTTP/1.1 {status_code} Error\r\nContent-Length: 5\r\nConnection: close\r\n\r\nerror"
                                    );
                                    let _ = sock.write_all(resp.as_bytes());
                                    let _ = sock.flush();
                                    break;
                                }
                                let rng = range_hdr.as_deref().unwrap_or("bytes=0-0");
                                let bounds = rng.strip_prefix("bytes=").unwrap_or("0-0");
                                let (s_str, e_str) = bounds.split_once('-').unwrap_or(("0", "0"));
                                let s: usize = s_str.parse().unwrap_or(0);
                                let e: usize = e_str.parse().unwrap_or(0);
                                let slice = &data[s..=e];
                                let resp_head = format!(
                                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {s}-{e}/{}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                    data.len(),
                                    slice.len()
                                );
                                if sock.write_all(resp_head.as_bytes()).is_err()
                                    || sock.write_all(slice).is_err()
                                    || sock.flush().is_err()
                                {
                                    break;
                                }
                            }
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        (format!("http://127.0.0.1:{port}"), stop, handle)
    }

    #[test]
    fn test_gcs_hedged_get_range_kills_2500ms_straggler_under_400ms() {
        let payload = Arc::new(
            (0..8192u32)
                .map(|i| (i.wrapping_mul(37).wrapping_add(13) & 0xFF) as u8)
                .collect::<Vec<u8>>(),
        );
        // 1st connection stalls for 2,500ms; 2nd connection answers immediately in 5ms!
        let (endpoint, stop, srv) = spawn_mock_range_server(Arc::clone(&payload), |conn_id| {
            if conn_id == 1 {
                (2_500, 206)
            } else {
                (5, 206)
            }
        });

        let store = GcsHttpObjectStore::new(
            GcsHttpConfig::new("hedge-bucket")
                .with_endpoint(endpoint)
                .with_auth(GcsAuthSource::Anonymous)
                .with_hedge_config(HedgeConfig::new(80, 1_500, 15)),
        )
        .unwrap();

        let t0 = Instant::now();
        let got = store.get_range("seg/straggler.tseg", 100, 355).unwrap();
        let elapsed = t0.elapsed();

        assert_eq!(got.as_slice(), &payload[100..=355]);
        assert!(
            elapsed < Duration::from_millis(400),
            "hedged get_range must defeat 2500ms straggler in <400ms, took {elapsed:?}"
        );
        let hstats = store.hedge_stats();
        assert!(
            hstats.hedges_fired >= 1 && hstats.hedges_won >= 1,
            "expected hedges_fired >= 1 && hedges_won >= 1, got {hstats:?}"
        );

        // Follow-up Range-GET reuses the healthy pooled backup connection without stalling!
        let t1 = Instant::now();
        let got2 = store.get_range("seg/straggler.tseg", 400, 655).unwrap();
        assert_eq!(got2.as_slice(), &payload[400..=655]);
        assert!(
            t1.elapsed() < Duration::from_millis(200),
            "follow-up get_range over pooled backup conn must be fast"
        );
        assert_eq!(store.keepalive_reuses(), 1);

        stop.store(true, Ordering::Release);
        let _ = srv.join();
    }

    #[test]
    fn test_gcs_hedged_get_range_respects_disable_hedge_and_error_fallback_and_burst_cap() {
        let payload = Arc::new((0..4096u32).map(|i| (i & 0xFF) as u8).collect::<Vec<u8>>());

        // 1. Disabled via `TRAJECTDB_DISABLE_HEDGE=1`: never fires backup hedge!
        let (ep_dis, stop_dis, srv_dis) =
            spawn_mock_range_server(Arc::clone(&payload), |_| (130, 206));
        let disabled_cfg = HedgeConfig::from_env_with(|k| match k {
            "TRAJECTDB_DISABLE_HEDGE" => Some("1".into()),
            "TRAJECTDB_HEDGE_MIN_MS" => Some("30".into()),
            _ => None,
        });
        assert!(!disabled_cfg.enabled);
        let store_dis = GcsHttpObjectStore::new(
            GcsHttpConfig::new("hedge-bucket")
                .with_endpoint(ep_dis)
                .with_auth(GcsAuthSource::Anonymous)
                .with_hedge_config(disabled_cfg),
        )
        .unwrap();
        let got = store_dis.get_range("seg/a.tseg", 0, 127).unwrap();
        assert_eq!(got.as_slice(), &payload[0..128]);
        assert_eq!(store_dis.hedge_stats().hedges_fired, 0);
        assert_eq!(store_dis.hedge_stats().hedges_won, 0);
        assert_eq!(store_dis.new_handshakes(), 1);
        stop_dis.store(true, Ordering::Release);
        let _ = srv_dis.join();

        // 2. First leg returns non-retryable HTTP 400 after hedge fires; second leg wins cleanly!
        let (ep_err, stop_err, srv_err) =
            spawn_mock_range_server(Arc::clone(&payload), |conn_id| {
                if conn_id == 1 {
                    (90, 400)
                } else {
                    (110, 206)
                }
            });
        let store_err = GcsHttpObjectStore::new(
            GcsHttpConfig::new("hedge-bucket")
                .with_endpoint(ep_err)
                .with_auth(GcsAuthSource::Anonymous)
                .with_hedge_config(HedgeConfig::new(40, 1_500, 15)),
        )
        .unwrap();
        let got_err = store_err.get_range("seg/b.tseg", 256, 511).unwrap();
        assert_eq!(got_err.as_slice(), &payload[256..512]);
        assert_eq!(store_err.hedge_stats().hedges_fired, 1);
        assert_eq!(store_err.hedge_stats().hedges_won, 1);
        stop_err.store(true, Ordering::Release);
        let _ = srv_err.join();

        // 3. 20-request stalled burst caps concurrent hedges at <= 15% (<= 3 out of 20)!
        let (ep_burst, stop_burst, srv_burst) =
            spawn_mock_range_server(Arc::clone(&payload), |_| (220, 206));
        let store_burst = Arc::new(
            GcsHttpObjectStore::new(
                GcsHttpConfig::new("hedge-bucket")
                    .with_endpoint(ep_burst)
                    .with_auth(GcsAuthSource::Anonymous)
                    .with_hedge_config(HedgeConfig::new(50, 1_500, 15)),
            )
            .unwrap(),
        );
        let barrier = Arc::new(std::sync::Barrier::new(20));
        std::thread::scope(|s| {
            for i in 0..20usize {
                let st = Arc::clone(&store_burst);
                let b = Arc::clone(&barrier);
                let pl = Arc::clone(&payload);
                s.spawn(move || {
                    b.wait();
                    let off = (i * 64) as u64;
                    let chunk = st.get_range("seg/burst.tseg", off, off + 63).unwrap();
                    assert_eq!(chunk.as_slice(), &pl[off as usize..(off as usize + 64)]);
                });
            }
        });
        let bstats = store_burst.hedge_stats();
        assert_eq!(bstats.requests_total, 20);
        assert!(
            bstats.hedges_fired >= 1 && bstats.hedges_fired <= 3,
            "20-request burst with 15% hedge cap must fire 1..=3 hedges (no storm), got {}",
            bstats.hedges_fired
        );
        stop_burst.store(true, Ordering::Release);
        let _ = srv_burst.join();
    }

    #[test]
    fn test_gcs_hedged_whole_object_get_defeats_straggler_respects_disable_and_fast_404() {
        let payload = Arc::new(
            (0..16384u32)
                .map(|i| (i.wrapping_mul(53).wrapping_add(7) & 0xFF) as u8)
                .collect::<Vec<u8>>(),
        );

        // 1. Stalled primary (2500ms) is defeated by fresh-socket backup (5ms) in <400ms,
        //    and follow-up whole-object GET reuses the healthy backup keep-alive socket.
        let (ep, stop, srv) = spawn_mock_range_server(Arc::clone(&payload), |conn_id| {
            if conn_id == 1 {
                (2_500, 200)
            } else {
                (5, 200)
            }
        });
        let store = GcsHttpObjectStore::new(
            GcsHttpConfig::new("hedge-bucket")
                .with_endpoint(ep)
                .with_auth(GcsAuthSource::Anonymous)
                .with_hedge_config(HedgeConfig::new(80, 1_500, 15)),
        )
        .unwrap();
        let t0 = Instant::now();
        let got = store.get("merkle/packs/pack_000001.tidx").unwrap();
        let elapsed = t0.elapsed();
        assert_eq!(got.as_slice(), payload.as_slice());
        assert!(
            elapsed < Duration::from_millis(400),
            "hedged whole-object get must defeat 2500ms straggler in <400ms, took {elapsed:?}"
        );
        let hstats = store.hedge_stats();
        assert!(
            hstats.hedges_fired >= 1 && hstats.hedges_won >= 1,
            "expected hedges_fired >= 1 && hedges_won >= 1, got {hstats:?}"
        );
        let t1 = Instant::now();
        let got2 = store.get("merkle/packs/pack_000002.tidx").unwrap();
        assert_eq!(got2.as_slice(), payload.as_slice());
        assert!(t1.elapsed() < Duration::from_millis(200));
        assert_eq!(store.keepalive_reuses(), 1);
        stop.store(true, Ordering::Release);
        let _ = srv.join();

        // 2. Fast HTTP 404 returns DbError::NotFound immediately WITHOUT spawning a backup hedge.
        let (ep_404, stop_404, srv_404) =
            spawn_mock_range_server(Arc::clone(&payload), |_| (5, 404));
        let store_404 = GcsHttpObjectStore::new(
            GcsHttpConfig::new("hedge-bucket")
                .with_endpoint(ep_404)
                .with_auth(GcsAuthSource::Anonymous)
                .with_hedge_config(HedgeConfig::new(80, 1_500, 15)),
        )
        .unwrap();
        let err = store_404.get("missing/MANIFEST").unwrap_err();
        assert!(matches!(err, DbError::NotFound(_)), "expected NotFound, got {err:?}");
        assert_eq!(store_404.hedge_stats().hedges_fired, 0);
        assert_eq!(store_404.new_handshakes(), 1);
        stop_404.store(true, Ordering::Release);
        let _ = srv_404.join();

        // 3. Stalled primary (2500ms) + fast backup 404 (5ms) returns DbError::NotFound immediately
        //    instead of blocking on the stalled primary.
        let (ep_r404, stop_r404, srv_r404) =
            spawn_mock_range_server(Arc::clone(&payload), |conn_id| {
                if conn_id == 1 {
                    (2_500, 404)
                } else {
                    (5, 404)
                }
            });
        let store_r404 = GcsHttpObjectStore::new(
            GcsHttpConfig::new("hedge-bucket")
                .with_endpoint(ep_r404)
                .with_auth(GcsAuthSource::Anonymous)
                .with_hedge_config(HedgeConfig::new(80, 1_500, 15)),
        )
        .unwrap();
        let t_r404 = Instant::now();
        let err_r404 = store_r404.get("missing/stalled.tdv").unwrap_err();
        assert!(matches!(err_r404, DbError::NotFound(_)));
        assert!(
            t_r404.elapsed() < Duration::from_millis(400),
            "hedged 404 must not wait on stalled primary, took {:?}",
            t_r404.elapsed()
        );
        stop_r404.store(true, Ordering::Release);
        let _ = srv_r404.join();

        // 4. TRAJECTDB_DISABLE_HEDGE=1 disables hedging for whole-object get().
        let (ep_dis, stop_dis, srv_dis) =
            spawn_mock_range_server(Arc::clone(&payload), |_| (130, 200));
        let disabled_cfg = HedgeConfig::from_env_with(|k| match k {
            "TRAJECTDB_DISABLE_HEDGE" => Some("1".into()),
            "TRAJECTDB_HEDGE_MIN_MS" => Some("30".into()),
            _ => None,
        });
        assert!(!disabled_cfg.enabled);
        let store_dis = GcsHttpObjectStore::new(
            GcsHttpConfig::new("hedge-bucket")
                .with_endpoint(ep_dis)
                .with_auth(GcsAuthSource::Anonymous)
                .with_hedge_config(disabled_cfg),
        )
        .unwrap();
        let got_dis = store_dis.get("MANIFEST").unwrap();
        assert_eq!(got_dis.as_slice(), payload.as_slice());
        assert_eq!(store_dis.hedge_stats().hedges_fired, 0);
        assert_eq!(store_dis.hedge_stats().hedges_won, 0);
        assert_eq!(store_dis.new_handshakes(), 1);
        stop_dis.store(true, Ordering::Release);
        let _ = srv_dis.join();
    }
}
