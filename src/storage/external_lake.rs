//! Track 6 (TrajectDB v1.11.0): **Zero-ETL External Iceberg v2 & Parquet Lakehouse Federation**.
//!
//! Provides security-hardened, zero-copy federation over external Apache Parquet files/directories
//! (including Hive-partitioned & glob-matched object-store prefixes) and external Apache Iceberg
//! Format v2 tables (local filesystem or any attached [`ObjectStore`]), without copying external
//! data lakes into TrajectDB:
//!
//! 1. **Fail-Closed URI & Root Sandbox Resolver ([`ExternalLocation`] & [`ExternalAccessPolicy`]):**
//!    - Supports `file:///...` (and relative paths confined to explicit `allowed_local_roots`),
//!      `s3://bucket/prefix`, `gs://bucket/prefix`, and custom `Arc<dyn ObjectStore>` mounts.
//!    - Blocks `..` path traversal, URL-encoded traversal, symlink escapes outside
//!      `allowed_local_roots`, SSRF schemes/IPs/invalid buckets, null/control bytes, and cross-tenant
//!      catalog access.
//!    - Enforces `max_files_per_scan`, `max_scan_bytes`, `max_rows_per_scan`, and `max_cell_bytes`
//!      anti-DoS guardrails.
//! 2. **Zero-ETL External Parquet Scanner ([`ExternalParquetScanner`]):**
//!    - Single files, Hive-partitioned directories, and glob patterns (`dt=2026-12-*/*.parquet`).
//!    - Automatic Hive partition column injection & partition pruning **before** opening footers.
//!    - Parquet Row-Group Min/Max Statistics Pruning (`Eq`, `Gt`, `Ge`, `Lt`, `Le`, `Between`, `In`,
//!      `And`, `Or`, `Ne`, `IsNull`, `IsNotNull`, `Not`) skipping non-matching row groups completely.
//!    - Strict `ProjectionMask::roots(...)` column projection + direct Arrow-batch predicate filtering.
//! 3. **Zero-ETL External Iceberg v2 Scanner ([`ExternalIcebergScanner`]):**
//!    - Reuses TrajectDB v1.10.0 Iceberg v2 Avro OCF decoding, snapshot/branch/tag/timestamp
//!      resolution (`Latest`, `SnapshotId`, `RefName`, `AsOfTimestampMs`), Position Delete Files
//!      (`content = 1`), Equality Delete Files (`content = 2`, `PARQUET:field_id`, strict `<`
//!      sequence ordering), combined with manifest partition pruning, Parquet row-group min/max
//!      pruning, and exact global row-position tracking across pruned row groups.
//! 4. **Encrypted Tenant-Isolated Catalog & Hybrid Join ([`ExternalTableCatalog`] &
//!    [`FederatedLakeExecutor`]):**
//!    - `TEXT01` binary envelope with KMS TDE AEAD encryption (`KeyRing`), outer `CRC32C` integrity,
//!      downgrade protection, and atomic `0600` persistence.
//!    - Exact `INNER` / `LEFT` joins between external Parquet/Iceberg v2 scans (with automatic
//!      semi-join predicate pushdown + projection!) and live hot TrajectDB rows (`spans` / `scores`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, RwLock};

use arrow_array::{
    Array, BinaryArray, BinaryViewArray, BooleanArray, Date32Array, Date64Array, Decimal128Array,
    FixedSizeBinaryArray, FixedSizeListArray, Float16Array, Float32Array, Float64Array, Int16Array,
    Int32Array, Int64Array, Int8Array, LargeBinaryArray, LargeListArray, LargeStringArray,
    ListArray, MapArray, RecordBatch, StringArray, StringViewArray, StructArray,
    Time32MillisecondArray,
    Time32SecondArray, Time64MicrosecondArray, Time64NanosecondArray, TimestampMicrosecondArray,
    TimestampMillisecondArray, TimestampNanosecondArray, TimestampSecondArray, UInt16Array,
    UInt32Array, UInt64Array, UInt8Array,
};
use arrow_schema::{DataType, Schema, TimeUnit};
use bytes::Bytes;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::arrow::{ProjectionMask, PARQUET_FIELD_ID_META_KEY};
use parquet::errors::ParquetError;
use parquet::file::metadata::RowGroupMetaData;
use parquet::file::reader::{ChunkReader, Length};
use parquet::file::statistics::Statistics;
use parquet::schema::types::{SchemaDescriptor, Type as ParquetType};

use crate::codec::base64::{base64_decode_bounded, base64_encode};
use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::KeyRing;
use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};
use crate::model::ids::now_unix_nanos;
use crate::query::executor::QueryResult;
use crate::storage::custom_tables::is_reserved_table_name;
use crate::storage::iceberg::{
    ICEBERG_CONTENT_DATA, ICEBERG_CONTENT_EQUALITY_DELETES, ICEBERG_CONTENT_POSITION_DELETES,
    ICEBERG_MANIFEST_CONTENT_DATA, ICEBERG_MANIFEST_CONTENT_DELETES,
    ICEBERG_POS_DELETE_FILE_PATH_FIELD_ID, ICEBERG_POS_DELETE_POS_FIELD_ID,
};
use crate::storage::iceberg_catalog::{
    decode_avro_ocf, read_file_bounded_nofollow, resolve_snapshot_from_metadata_with_mode,
    target_iceberg_schema_id, validate_iceberg_ident, IcebergReadTarget, IcebergResolvedSnapshot,
};
use crate::storage::object_store::ObjectStore;

// =============================================================================
// Constants & Anti-DoS Defaults
// =============================================================================

/// Magic header for encrypted/integrity-checked persistent external table catalogs (`TEXT01`).
pub const EXTERNAL_CATALOG_MAGIC: &[u8; 6] = b"TEXT01";
const EXTERNAL_CATALOG_AAD: &[u8] = b"trajectdb:external_lake_catalog:v1";
const EXTERNAL_CATALOG_FLAG_PLAINTEXT: u8 = 0x00;
const EXTERNAL_CATALOG_FLAG_ENCRYPTED: u8 = 0x01;
const EXTERNAL_CATALOG_HEADER_LEN: usize = 6 + 1 + 1 + 4; // magic(6) + flags(1) + reserved(1) + payload_len(4)
const EXTERNAL_CATALOG_TRAILER_LEN: usize = 4; // crc32c(4)
const MAX_EXTERNAL_CATALOG_BYTES: u64 = 64 * 1024 * 1024;

/// Default maximum files scanned in a single external scan.
pub const DEFAULT_MAX_FILES_PER_SCAN: usize = 1_024;
/// Default maximum cumulative bytes read in a single external scan (512 MiB).
pub const DEFAULT_MAX_SCAN_BYTES: u64 = 512 * 1024 * 1024;
/// Default maximum single external file size (256 MiB).
pub const DEFAULT_MAX_SINGLE_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// Default maximum rows emitted from a single external scan (1,000,000 rows).
pub const DEFAULT_MAX_ROWS_PER_SCAN: usize = 1_000_000;
/// Default maximum decompressed cell bytes per scan (256 MiB zip-bomb protection).
pub const DEFAULT_MAX_CELL_BYTES: usize = 256 * 1024 * 1024;
/// Default maximum distinct hot join keys pushed down as an `IN (...)` semi-join predicate.
pub const DEFAULT_MAX_SEMI_JOIN_KEYS: usize = 4_096;

const DEFAULT_PARQUET_BATCH_ROWS: usize = 8_192;
const MAX_DISCOVERY_ENTRIES: usize = 65_536;
const MAX_LOCAL_DIR_WALK_DEPTH: usize = 32;

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

// =============================================================================
// Section 1: Security-Hardened URI & Root Sandbox Resolver
// =============================================================================

/// Supported remote cloud object-store URI schemes for external lakehouse federation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExternalScheme {
    S3,
    Gs,
}

impl ExternalScheme {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::S3 => "s3",
            Self::Gs => "gs",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "s3" | "s3a" | "s3n" => Ok(Self::S3),
            "gs" => Ok(Self::Gs),
            other => Err(DbError::InvalidArgument(format!(
                "unsupported external object-store scheme '{other}'"
            ))),
        }
    }
}

/// How an attached `Arc<dyn ObjectStore>` mount maps `s3://bucket/prefix` keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountKeyMode {
    /// Strip `bucket/` when accessing the mounted store (`s3://lake/events/a.parquet` -> `"events/a.parquet"`).
    StripBucket,
    /// Keep `bucket/` as the leading key segment (`s3://lake/iceberg/t` -> `"lake/iceberg/t"`),
    /// for shared keyspaces and explicit legacy Iceberg mounts.
    IncludeBucket,
}

/// Mounted `Arc<dyn ObjectStore>` backing an `s3://` or `gs://` bucket for Zero-ETL federation.
#[derive(Clone)]
pub struct ObjectStoreMount {
    pub store: Arc<dyn ObjectStore>,
    pub key_mode: MountKeyMode,
}

impl std::fmt::Debug for ObjectStoreMount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObjectStoreMount")
            .field("key_mode", &self.key_mode)
            .finish()
    }
}

impl ObjectStoreMount {
    pub fn strip_bucket(store: Arc<dyn ObjectStore>) -> Self {
        Self {
            store,
            key_mode: MountKeyMode::StripBucket,
        }
    }

    pub fn include_bucket(store: Arc<dyn ObjectStore>) -> Self {
        Self {
            store,
            key_mode: MountKeyMode::IncludeBucket,
        }
    }

    /// Translate `(bucket, prefix)` into the concrete key inside the mounted [`ObjectStore`].
    pub fn resolve_key(&self, bucket: &str, prefix: &str) -> String {
        let clean = collapse_slashes(prefix);
        match self.key_mode {
            MountKeyMode::StripBucket => clean,
            MountKeyMode::IncludeBucket => {
                if clean.is_empty() {
                    bucket.to_string()
                } else {
                    format!("{bucket}/{clean}")
                }
            }
        }
    }

    /// Translate `(bucket, prefix)` into a safe directory-scoped list prefix for `ObjectStore::list`.
    /// Always appends a trailing `/` in `IncludeBucket` mode (preventing `"bucket"` from matching
    /// `"bucket-other/"`) and when `ensure_trailing_slash` is set on a non-empty prefix (preventing
    /// `"metadata"` from matching `"metadata_evil/"`).
    pub fn resolve_list_prefix(
        &self,
        bucket: &str,
        prefix: &str,
        ensure_trailing_slash: bool,
    ) -> String {
        let clean = collapse_slashes(prefix);
        let mut out = match self.key_mode {
            MountKeyMode::StripBucket => clean,
            MountKeyMode::IncludeBucket => {
                if clean.is_empty() {
                    return format!("{bucket}/");
                }
                format!("{bucket}/{clean}")
            }
        };
        if ensure_trailing_slash && !out.is_empty() && !out.ends_with('/') {
            out.push('/');
        }
        out
    }
}

/// Validated external location after fail-closed SSRF, bucket, traversal, and root-sandbox checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalLocation {
    /// Canonicalized local file or directory strictly inside `allowed_root`, with optional
    /// relative glob pattern (e.g. `dt=2026-12-*/*.parquet`).
    Local {
        base_path: PathBuf,
        glob_pattern: Option<String>,
        allowed_root: PathBuf,
    },
    /// Validated `s3://bucket/prefix` or `gs://bucket/prefix` remote object-store location.
    ObjectStore {
        scheme: ExternalScheme,
        bucket: String,
        prefix: String,
        raw_uri: String,
    },
}

/// Fail-closed security sandbox, object-store mount table, and anti-DoS guardrail policy for
/// Zero-ETL external Parquet & Iceberg v2 federation.
#[derive(Clone)]
pub struct ExternalAccessPolicy {
    /// Explicit allowlist of canonical local root directories. Empty => ALL local paths rejected!
    pub allowed_local_roots: Vec<PathBuf>,
    /// Mounted `ObjectStore` backends keyed by `(scheme, lowercase_bucket)`.
    object_store_mounts: BTreeMap<(ExternalScheme, String), ObjectStoreMount>,
    /// File-backed bucket aliases use the same local path validation and reads
    /// as a local root. They do not authorize raw paths to that directory.
    local_buckets: BTreeMap<(ExternalScheme, String), PathBuf>,
    /// Optional fallback `ObjectStore` for allowed buckets.
    default_object_store: Option<Arc<dyn ObjectStore>>,
    /// Optional explicit allowlist of cloud bucket names (empty/None => mounted buckets allowed,
    /// or any valid non-SSRF bucket if `default_object_store` is configured).
    pub allowed_buckets: Option<BTreeSet<String>>,
    /// Anti-DoS: maximum files scanned per query.
    pub max_files_per_scan: usize,
    /// Anti-DoS: maximum cumulative bytes read across all files in a scan.
    pub max_scan_bytes: u64,
    /// Anti-DoS: maximum single file byte length.
    pub max_single_file_bytes: u64,
    /// Anti-DoS: maximum rows emitted from a single scan.
    pub max_rows_per_scan: usize,
    /// Anti-DoS: maximum decompressed cell bytes materialized in memory (zip-bomb protection).
    pub max_cell_bytes: usize,
    /// Optional tenant scope bound to this policy for catalog enforcement.
    pub tenant_id: Option<String>,
    /// Whether this policy represents a superuser/admin principal.
    pub is_admin: bool,
}

impl Default for ExternalAccessPolicy {
    fn default() -> Self {
        Self::fail_closed()
    }
}

impl std::fmt::Debug for ExternalAccessPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalAccessPolicy")
            .field("allowed_local_roots", &self.allowed_local_roots)
            .field("local_buckets", &self.local_buckets.keys().collect::<Vec<_>>())
            .field(
                "mounted_buckets",
                &self.object_store_mounts.keys().collect::<Vec<_>>(),
            )
            .field("has_default_object_store", &self.default_object_store.is_some())
            .field("allowed_buckets", &self.allowed_buckets)
            .field("max_files_per_scan", &self.max_files_per_scan)
            .field("max_scan_bytes", &self.max_scan_bytes)
            .field("max_single_file_bytes", &self.max_single_file_bytes)
            .field("max_rows_per_scan", &self.max_rows_per_scan)
            .field("max_cell_bytes", &self.max_cell_bytes)
            .field("tenant_id", &self.tenant_id)
            .field("is_admin", &self.is_admin)
            .finish()
    }
}

impl ExternalAccessPolicy {
    /// Create a strictly fail-closed policy with no allowed local roots and no mounted stores.
    pub fn fail_closed() -> Self {
        Self {
            allowed_local_roots: Vec::new(),
            object_store_mounts: BTreeMap::new(),
            local_buckets: BTreeMap::new(),
            default_object_store: None,
            allowed_buckets: None,
            max_files_per_scan: DEFAULT_MAX_FILES_PER_SCAN,
            max_scan_bytes: DEFAULT_MAX_SCAN_BYTES,
            max_single_file_bytes: DEFAULT_MAX_SINGLE_FILE_BYTES,
            max_rows_per_scan: DEFAULT_MAX_ROWS_PER_SCAN,
            max_cell_bytes: DEFAULT_MAX_CELL_BYTES,
            tenant_id: None,
            is_admin: false,
        }
    }

    /// Create a policy allowing reads strictly inside one local root directory.
    pub fn with_local_root(root: impl AsRef<Path>) -> Self {
        Self::fail_closed().allow_local_root(root)
    }

    /// Add an allowed local root directory to the sandbox allowlist.
    pub fn allow_local_root(mut self, root: impl AsRef<Path>) -> Self {
        self.allowed_local_roots.push(root.as_ref().to_path_buf());
        self
    }

    /// Parse and apply a CLI/env `--lake-mount` specification:
    /// - `s3://<bucket>=file:///abs/dir` or `gs://<bucket>=file:///abs/dir` (local alias mount)
    /// - `s3://<bucket>[=http(s)://host[:port][?region=<r>]]` (real S3/MinIO object-store mount)
    /// - `gs://<bucket>[=http(s)://host[:port]]` (real GCS object-store mount)
    ///
    /// An HTTPS endpoint trusts the host CA bundle. Use [`Self::mount_cli_spec_with_ca`] to
    /// trust a specific PEM root CA instead.
    pub fn mount_cli_spec(self, spec: &str) -> Result<Self> {
        self.mount_cli_spec_with_ca(spec, None)
    }

    /// [`Self::mount_cli_spec`] with an optional PEM root CA file for an HTTPS endpoint.
    /// `None` loads the host CA bundle, as `--object-store` does, and fails if none is found.
    /// The CA is not read for `file://` aliases or plain `http://` endpoints.
    pub fn mount_cli_spec_with_ca(self, spec: &str, ca_cert: Option<&Path>) -> Result<Self> {
        let invalid = || {
            DbError::InvalidArgument(
                "--lake-mount expects s3://bucket[=file:///dir|http(s)://endpoint] or gs://bucket[=file:///dir|http(s)://endpoint]"
                    .into(),
            )
        };
        let trimmed = spec.trim();
        let (lhs, rhs_opt) = match trimmed.split_once('=') {
            Some((l, r)) => (l.trim(), Some(r.trim())),
            None => (trimmed, None),
        };
        let (scheme_str, bucket_raw) = lhs.split_once("://").ok_or_else(invalid)?;
        let scheme = ExternalScheme::parse(scheme_str)?;
        let bucket = validate_bucket_name(bucket_raw)?;
        if let Some(uri) = rhs_opt
            && let Some(path) = uri.strip_prefix("file://")
        {
            if !Path::new(path).is_absolute() {
                return Err(invalid());
            }
            return self.mount_local_bucket(scheme, &bucket, path);
        }
        let key = (scheme, bucket.clone());
        if self.local_buckets.contains_key(&key) || self.object_store_mounts.contains_key(&key) {
            return Err(DbError::InvalidArgument(format!(
                "duplicate lake mount for '{}://{}'",
                scheme.as_str(),
                bucket
            )));
        }
        match scheme {
            ExternalScheme::S3 => {
                let mut region = std::env::var("AWS_REGION")
                    .or_else(|_| std::env::var("AWS_DEFAULT_REGION"))
                    .unwrap_or_else(|_| "us-east-1".to_string());
                let endpoint_raw = if let Some(uri) = rhs_opt {
                    let (base, query_opt) = match uri.split_once('?') {
                        Some((b, q)) => (b, Some(q)),
                        None => (uri, None),
                    };
                    if let Some(q) = query_opt {
                        for pair in q.split('&') {
                            if let Some((k, v)) = pair.split_once('=')
                                && k.eq_ignore_ascii_case("region")
                                && !v.trim().is_empty()
                            {
                                region = v.trim().to_string();
                            }
                        }
                    }
                    base.to_string()
                } else {
                    std::env::var("TRAJECTDB_S3_ENDPOINT")
                        .or_else(|_| std::env::var("AWS_ENDPOINT_URL"))
                        .or_else(|_| std::env::var("S3_ENDPOINT_URL"))
                        .unwrap_or_else(|_| format!("https://s3.{region}.amazonaws.com"))
                };
                let (use_tls, rest) = if let Some(r) = endpoint_raw.strip_prefix("https://") {
                    (true, r)
                } else if let Some(r) = endpoint_raw.strip_prefix("http://") {
                    (false, r)
                } else {
                    return Err(invalid());
                };
                let host_port = rest.split('/').next().unwrap_or("").trim();
                if host_port.is_empty() {
                    return Err(invalid());
                }
                let (endpoint_host, endpoint_port) = if let Some((h, p)) = host_port.rsplit_once(':')
                {
                    let port: u16 = p.parse().map_err(|_| invalid())?;
                    (h.to_string(), port)
                } else {
                    (host_port.to_string(), if use_tls { 443 } else { 80 })
                };
                // `S3HttpObjectStore` refuses HTTPS without a client TLS config, so build it
                // here the same way `--object-store` does.
                let tls_config = if use_tls {
                    Some(crate::crypto::tls::TlsClientConfig::from_pem_files(
                        ca_cert, None, None,
                    )?)
                } else {
                    None
                };
                let cfg = crate::storage::object_store::S3HttpConfig {
                    endpoint_host,
                    endpoint_port,
                    bucket: bucket.clone(),
                    region,
                    access_key: std::env::var("AWS_ACCESS_KEY_ID").unwrap_or_default(),
                    secret_key: std::env::var("AWS_SECRET_ACCESS_KEY").unwrap_or_default(),
                    session_token: std::env::var("AWS_SESSION_TOKEN")
                        .ok()
                        .filter(|s| !s.trim().is_empty()),
                    timeout_secs: 60,
                    use_tls,
                    tls_config,
                };
                let store: Arc<dyn ObjectStore> =
                    Arc::new(crate::storage::object_store::S3HttpObjectStore::new(cfg));
                Ok(self.mount_s3_bucket(bucket, store))
            }
            ExternalScheme::Gs => {
                let mut cfg = crate::storage::gcs_store::GcsHttpConfig::new(bucket.clone());
                if let Some(uri) = rhs_opt {
                    if !uri.starts_with("http://") && !uri.starts_with("https://") {
                        return Err(invalid());
                    }
                    cfg = cfg.with_endpoint(uri);
                }
                // Without a CA, `GcsHttpObjectStore` loads the host CA bundle for HTTPS.
                if cfg.endpoint.starts_with("https://") {
                    cfg = cfg.with_ca_cert_path(ca_cert)?;
                }
                let store: Arc<dyn ObjectStore> =
                    Arc::new(crate::storage::gcs_store::GcsHttpObjectStore::new(cfg)?);
                Ok(self.mount_gs_bucket(bucket, store))
            }
        }
    }

    /// Map a single logical bucket to a local directory for read-only lake scans.
    pub fn mount_local_bucket(
        mut self,
        scheme: ExternalScheme,
        bucket: &str,
        root: impl AsRef<Path>,
    ) -> Result<Self> {
        let bucket = validate_bucket_name(bucket)?;
        let root = fs::canonicalize(root)?;
        if !root.is_dir() {
            return Err(DbError::InvalidArgument("lake mount must be a directory".into()));
        }
        let key = (scheme, bucket);
        if self.local_buckets.contains_key(&key) || self.object_store_mounts.contains_key(&key) {
            return Err(DbError::InvalidArgument(format!(
                "duplicate lake mount for '{}://{}'", scheme.as_str(), key.1
            )));
        }
        self.local_buckets.insert(key, root);
        Ok(self)
    }

    /// Mount an [`ObjectStore`] for `s3://<bucket>/...` with [`MountKeyMode::StripBucket`].
    pub fn mount_s3_bucket(
        mut self,
        bucket: impl Into<String>,
        store: Arc<dyn ObjectStore>,
    ) -> Self {
        let b = bucket.into().trim().to_ascii_lowercase();
        self.object_store_mounts
            .insert((ExternalScheme::S3, b), ObjectStoreMount::strip_bucket(store));
        self
    }

    /// Mount an [`ObjectStore`] for `gs://<bucket>/...` with [`MountKeyMode::StripBucket`].
    pub fn mount_gs_bucket(
        mut self,
        bucket: impl Into<String>,
        store: Arc<dyn ObjectStore>,
    ) -> Self {
        let b = bucket.into().trim().to_ascii_lowercase();
        self.object_store_mounts
            .insert((ExternalScheme::Gs, b), ObjectStoreMount::strip_bucket(store));
        self
    }

    /// Mount an [`ObjectStore`] with explicit scheme, bucket, and [`MountKeyMode`].
    pub fn mount_object_store(
        mut self,
        scheme: ExternalScheme,
        bucket: impl Into<String>,
        mount: ObjectStoreMount,
    ) -> Self {
        let b = bucket.into().trim().to_ascii_lowercase();
        self.object_store_mounts.insert((scheme, b), mount);
        self
    }

    /// A single-bucket store strips its own bucket from qualified URIs.
    /// Shared keyspaces keep the bucket as the leading key segment.
    pub fn with_default_object_store(mut self, store: Arc<dyn ObjectStore>) -> Self {
        self.default_object_store = Some(store);
        self
    }

    /// Restrict remote object-store scans strictly to an explicit bucket allowlist.
    pub fn with_allowed_buckets<I, S>(mut self, buckets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_buckets = Some(
            buckets
                .into_iter()
                .map(|b| b.into().trim().to_ascii_lowercase())
                .collect(),
        );
        self
    }

    pub fn with_max_files_per_scan(mut self, max_files: usize) -> Self {
        self.max_files_per_scan = max_files;
        self
    }

    pub fn with_max_scan_bytes(mut self, max_bytes: u64) -> Self {
        self.max_scan_bytes = max_bytes;
        self
    }

    pub fn with_max_single_file_bytes(mut self, max_bytes: u64) -> Self {
        self.max_single_file_bytes = max_bytes;
        self
    }

    pub fn with_max_rows_per_scan(mut self, max_rows: usize) -> Self {
        self.max_rows_per_scan = max_rows;
        self
    }

    pub fn with_max_cell_bytes(mut self, max_cell_bytes: usize) -> Self {
        self.max_cell_bytes = max_cell_bytes;
        self
    }

    pub fn with_tenant(mut self, tenant_id: impl Into<String>, is_admin: bool) -> Self {
        self.tenant_id = Some(tenant_id.into());
        self.is_admin = is_admin;
        self
    }

    /// Enforce policy-bound tenant & admin restrictions (RT4-P0-13).
    /// When `self.tenant_id` is `Some(bound)` and `!self.is_admin`, rejects both admin privilege
    /// escalation (`requested_is_admin == true`) and any mismatched `target_tenant`.
    pub fn authorize_tenant_operation(
        &self,
        target_tenant: &str,
        requested_is_admin: bool,
    ) -> Result<()> {
        if let Some(ref bound_tenant) = self.tenant_id
            && !self.is_admin
        {
            if requested_is_admin {
                return Err(DbError::PermissionDenied(format!(
                    "external access policy bound to non-admin tenant '{bound_tenant}' cannot escalate to is_admin=true"
                )));
            }
            let clean_bound = bound_tenant.trim();
            let clean_target = target_tenant.trim();
            if clean_bound.is_empty() || !clean_target.eq_ignore_ascii_case(clean_bound) {
                return Err(DbError::PermissionDenied(format!(
                    "external access policy bound to tenant '{bound_tenant}' denied access for tenant '{target_tenant}'"
                )));
            }
        }
        Ok(())
    }

    /// Resolve a mounted [`ObjectStoreMount`] for `(scheme, bucket)` fail-closed.
    pub fn resolve_object_store(
        &self,
        scheme: ExternalScheme,
        bucket: &str,
    ) -> Result<ObjectStoreMount> {
        let lower = bucket.to_ascii_lowercase();
        if let Some(ref allowed) = self.allowed_buckets
            && !allowed.contains(&lower)
        {
            return Err(DbError::PermissionDenied(format!(
                "bucket '{bucket}' is not in the external access policy allowlist"
            )));
        }
        if let Some(mount) = self.object_store_mounts.get(&(scheme, lower)) {
            return Ok(mount.clone());
        }
        if let Some(ref default_store) = self.default_object_store {
            if let Some(root) = default_store.uri_root()? {
                if !root.eq_ignore_ascii_case(&format!("{}://{bucket}", scheme.as_str())) {
                    return Err(DbError::InvalidArgument(format!(
                        "no ObjectStore mount configured for '{}://{bucket}'", scheme.as_str()
                    )));
                }
                return Ok(ObjectStoreMount::strip_bucket(Arc::clone(default_store)));
            }
            return Ok(ObjectStoreMount::include_bucket(Arc::clone(default_store)));
        }
        Err(DbError::InvalidArgument(format!(
            "no ObjectStore mount configured for '{}://{bucket}'",
            scheme.as_str()
        )))
    }

    /// Strictly validate and resolve an external URI or local path against this policy.
    ///
    /// - Rejects NUL bytes, control chars, percent-encoded traversal, `..`, backslashes,
    ///   disallowed/SSRF schemes (`http://`, `https://`, `ftp://`, `gopher://`, etc.), IP/metadata
    ///   bucket names, non-empty `file://` hosts (other than `localhost`), and local paths/symlinks
    ///   escaping `allowed_local_roots`.
    pub fn resolve_location(&self, raw_uri: &str) -> Result<ExternalLocation> {
        self.resolve_location_with_mode(
            raw_uri,
            crate::cluster::apply_level::legacy_lake_reader_active(),
        )
    }

    pub(crate) fn resolve_location_with_mode(
        &self,
        raw_uri: &str,
        legacy: bool,
    ) -> Result<ExternalLocation> {
        validate_raw_uri_chars_with_mode(raw_uri, "external location", legacy)?;
        let trimmed = raw_uri.trim();

        if let Some((raw_scheme, rest)) = trimmed.split_once("://") {
            let lower_scheme = raw_scheme.to_ascii_lowercase();
            match lower_scheme.as_str() {
                "s3" | "s3a" | "s3n" | "gs" => {
                    let scheme = ExternalScheme::parse(&lower_scheme)?;
                    let (bucket, prefix) = parse_and_validate_bucket_and_prefix(rest, trimmed)?;
                    if let Some(ref allowed) = self.allowed_buckets
                        && !allowed.contains(&bucket)
                    {
                        return Err(DbError::PermissionDenied(format!(
                            "external bucket '{bucket}' denied by access policy"
                        )));
                    }
                    if let Some(root) = self.local_buckets.get(&(scheme, bucket.clone())) {
                        let key = if prefix.is_empty() { "." } else { prefix.as_str() };
                        return Self::with_local_root(root).resolve_local_path_str(key, trimmed);
                    }
                    return Ok(ExternalLocation::ObjectStore {
                        scheme,
                        bucket,
                        prefix,
                        raw_uri: trimmed.to_string(),
                    });
                }
                "file" => {
                    let local_part = strip_file_uri_authority(rest, trimmed)?;
                    return self.resolve_local_path_str(local_part, trimmed);
                }
                _ => {
                    return Err(DbError::InvalidArgument(format!(
                        "forbidden external URI scheme '{raw_scheme}://' (SSRF protection)"
                    )));
                }
            }
        }

        // Reject scheme-without-slashes smuggling (e.g. `http:169.254.169.254`, `file:/etc/passwd`).
        let lower = trimmed.to_ascii_lowercase();
        for blocked in [
            "http:",
            "https:",
            "ftp:",
            "ftps:",
            "gopher:",
            "dict:",
            "ldap:",
            "ldaps:",
            "file:",
            "s3:",
            "gs:",
            "data:",
            "javascript:",
        ] {
            if lower.starts_with(blocked) {
                return Err(DbError::InvalidArgument(format!(
                    "forbidden or malformed external URI scheme in '{trimmed}'"
                )));
            }
        }

        self.resolve_local_path_str(trimmed, trimmed)
    }

    fn resolve_local_path_str(&self, local_str: &str, orig_uri: &str) -> Result<ExternalLocation> {
        if self.allowed_local_roots.is_empty() {
            return Err(DbError::PermissionDenied(
                "local filesystem external access is disabled (allowed_local_roots is empty)"
                    .into(),
            ));
        }
        if local_str.is_empty() || local_str.contains('\\') {
            return Err(DbError::InvalidArgument(format!(
                "invalid local external path '{orig_uri}'"
            )));
        }

        // Reject any `..` traversal component BEFORE touching the filesystem.
        for seg in local_str.split('/') {
            if seg == ".." {
                return Err(DbError::InvalidArgument(format!(
                    "external path cannot contain '..' traversal: '{orig_uri}'"
                )));
            }
        }

        // Split into static base path + optional relative glob pattern at first wildcard segment.
        let (static_part, glob_pattern) = split_local_glob(local_str);
        let static_path = Path::new(&static_part);
        for comp in static_path.components() {
            if matches!(comp, Component::ParentDir) {
                return Err(DbError::InvalidArgument(format!(
                    "external path cannot contain '..' traversal: '{orig_uri}'"
                )));
            }
        }

        let mut last_err: Option<DbError> = None;
        for root in &self.allowed_local_roots {
            match validate_local_target_under_root(static_path, root) {
                Ok((canon_target, canon_root)) => {
                    return Ok(ExternalLocation::Local {
                        base_path: canon_target,
                        glob_pattern,
                        allowed_root: canon_root,
                    });
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            DbError::PermissionDenied(format!(
                "local external path '{orig_uri}' is outside all allowed_local_roots"
            ))
        }))
    }
}

pub(crate) fn location_has_legacy_forbidden_percent_escape(s: &str) -> Option<&'static str> {
    let lower = s.trim().to_ascii_lowercase();
    ["%2f", "%5c"].into_iter().find(|&bad| lower.contains(bad))
}

fn validate_raw_uri_chars(s: &str, label: &str) -> Result<()> {
    validate_raw_uri_chars_with_mode(
        s,
        label,
        crate::cluster::apply_level::legacy_lake_reader_active(),
    )
}

fn validate_raw_uri_chars_with_mode(s: &str, label: &str, legacy: bool) -> Result<()> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(DbError::InvalidArgument(format!("{label} cannot be empty")));
    }
    if s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(DbError::InvalidArgument(format!(
            "{label} contains forbidden null or control characters"
        )));
    }
    if trimmed.contains('\\') {
        return Err(DbError::InvalidArgument(format!(
            "{label} cannot contain backslashes"
        )));
    }
    // Paths and object keys are used literally (never percent-decoded before filesystem or
    // object-store access), and `..` segments are rejected separately; keep rejecting `%00`
    // and `%2e` while permitting literal `%2f`/`%5c` sequences emitted by Iceberg/Hive writers
    // for partition values containing slashes or backslashes. Below apply level 3, replicated
    // apply keeps the v1.13.2 rejection of `%2f`/`%5c`.
    let lower = trimmed.to_ascii_lowercase();
    let forbidden: &[&str] = if legacy {
        &["%00", "%2e", "%2f", "%5c"]
    } else {
        &["%00", "%2e"]
    };
    for bad in forbidden {
        if lower.contains(bad) {
            return Err(DbError::InvalidArgument(format!(
                "{label} contains forbidden percent-encoded sequence '{bad}'"
            )));
        }
    }
    Ok(())
}

/// The local path of a `file://` URI, given the text after `file://`: an empty or `localhost`
/// authority is dropped, and on Windows `/C:/data` becomes the drive path `C:/data` (RFC 8089),
/// so `file:///C:/...` locations resolve there as they do elsewhere.
fn strip_file_uri_authority<'a>(rest: &'a str, orig_uri: &str) -> Result<&'a str> {
    if rest.starts_with('/') {
        return Ok(crate::storage::iceberg::file_uri_local_path(rest));
    }
    // RT4-P1-7: Check ASCII byte prefix before slicing so multi-byte UTF-8 never panics!
    if rest
        .as_bytes()
        .get(..10)
        .is_some_and(|b| b[..9].eq_ignore_ascii_case(b"localhost") && b[9] == b'/')
    {
        return Ok(crate::storage::iceberg::file_uri_local_path(&rest[9..]));
    }
    Err(DbError::InvalidArgument(format!(
        "file:// URI must have an empty or localhost authority: '{orig_uri}'"
    )))
}

/// Strictly validate an S3/GCS bucket name & object prefix against SSRF, credential injection,
/// IP-literal cloud metadata endpoints (e.g. `169.254.169.254`), and `..` path traversal.
pub fn validate_bucket_name(bucket: &str) -> Result<String> {
    let trimmed = bucket.trim();
    if trimmed.len() < 3 || trimmed.len() > 63 {
        return Err(DbError::InvalidArgument(format!(
            "invalid bucket name '{trimmed}': length must be 3..=63 characters"
        )));
    }
    if trimmed.contains('@')
        || trimmed.contains(':')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('[')
        || trimmed.contains(']')
        || trimmed.contains(' ')
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid bucket name '{trimmed}': forbidden authority/SSRF characters"
        )));
    }
    let bytes = trimmed.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(DbError::InvalidArgument(format!(
            "invalid bucket name '{trimmed}': must start with lowercase alphanumeric"
        )));
    }
    let last = bytes[bytes.len() - 1];
    if !last.is_ascii_lowercase() && !last.is_ascii_digit() {
        return Err(DbError::InvalidArgument(format!(
            "invalid bucket name '{trimmed}': must end with lowercase alphanumeric"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid bucket name '{trimmed}': only lowercase [a-z0-9._-] allowed"
        )));
    }
    if trimmed.contains("..") || trimmed.contains(".-") || trimmed.contains("-.") {
        return Err(DbError::InvalidArgument(format!(
            "invalid bucket name '{trimmed}': consecutive dots or dot-dash sequence forbidden"
        )));
    }
    // Block IP literals & cloud IMDS / loopback SSRF hostnames!
    if trimmed.parse::<IpAddr>().is_ok()
        || trimmed == "localhost"
        || trimmed.ends_with(".internal")
        || trimmed.ends_with(".local")
        || trimmed.starts_with("169.254.")
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid bucket name '{trimmed}': IP addresses and internal metadata hostnames are forbidden (SSRF protection)"
        )));
    }
    Ok(trimmed.to_string())
}

fn parse_and_validate_bucket_and_prefix(rest: &str, orig_uri: &str) -> Result<(String, String)> {
    if rest.is_empty() || rest.starts_with('/') {
        return Err(DbError::InvalidArgument(format!(
            "object-store URI missing bucket name: '{orig_uri}'"
        )));
    }
    if rest.contains('@') || rest.contains('#') {
        return Err(DbError::InvalidArgument(format!(
            "object-store URI contains forbidden SSRF characters: '{orig_uri}'"
        )));
    }
    let (raw_bucket, raw_prefix) = match rest.split_once('/') {
        Some((b, p)) => (b, p),
        None => (rest, ""),
    };
    let bucket = validate_bucket_name(raw_bucket)?;
    if raw_prefix.split('/').any(|seg| seg == "..") {
        return Err(DbError::InvalidArgument(format!(
            "object-store URI cannot contain '..' traversal: '{orig_uri}'"
        )));
    }
    let prefix = collapse_slashes(raw_prefix);
    Ok((bucket, prefix))
}

fn collapse_slashes(s: &str) -> String {
    s.split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect::<Vec<_>>()
        .join("/")
}

fn split_local_glob(path_str: &str) -> (String, Option<String>) {
    let has_wild = path_str.contains('*') || path_str.contains('?');
    if !has_wild {
        return (path_str.to_string(), None);
    }
    let is_abs = path_str.starts_with('/');
    let parts: Vec<&str> = path_str.split('/').filter(|s| !s.is_empty()).collect();
    let split_idx = parts
        .iter()
        .position(|seg| seg.contains('*') || seg.contains('?'))
        .unwrap_or(parts.len());

    let base = if split_idx == 0 {
        if is_abs {
            "/".to_string()
        } else {
            ".".to_string()
        }
    } else {
        let joined = parts[..split_idx].join("/");
        if is_abs {
            format!("/{joined}")
        } else {
            joined
        }
    };
    let pattern = parts[split_idx..].join("/");
    (base, if pattern.is_empty() { None } else { Some(pattern) })
}

/// Strictly validate that `target` resolves inside canonicalized `allowed_root` with ZERO symlink
/// escapes (both intermediate components inside the sandbox and the leaf are checked with
/// `symlink_metadata`, AND `canonicalize` verifies final containment inside `canon_root`).
fn validate_local_target_under_root(
    target: &Path,
    allowed_root: &Path,
) -> Result<(PathBuf, PathBuf)> {
    let canon_root = fs::canonicalize(allowed_root).map_err(|e| {
        DbError::InvalidArgument(format!(
            "allowed_local_root '{}' is inaccessible: {e}",
            allowed_root.display()
        ))
    })?;
    if !canon_root.is_dir() {
        return Err(DbError::InvalidArgument(format!(
            "allowed_local_root '{}' is not a directory",
            canon_root.display()
        )));
    }

    let candidate = if target.is_absolute() {
        target.to_path_buf()
    } else if target == Path::new(".") {
        canon_root.clone()
    } else {
        canon_root.join(target)
    };

    // Inspect leaf directly before canonicalizing so symlinks (even dangling ones) are caught.
    let leaf_md = fs::symlink_metadata(&candidate).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            DbError::NotFound(format!("external local path '{}' not found", candidate.display()))
        } else {
            DbError::Io(e)
        }
    })?;
    if leaf_md.file_type().is_symlink() {
        return Err(DbError::PermissionDenied(format!(
            "refusing symlinked external path '{}' (symlink escape protection)",
            candidate.display()
        )));
    }

    // Check every intermediate component INSIDE the sandbox root (avoiding OS symlinks like
    // macOS `/var -> /private/var` that sit ABOVE `allowed_root`).
    let rel_opt = candidate
        .strip_prefix(&canon_root)
        .ok()
        .map(|s| (canon_root.as_path(), s))
        .or_else(|| {
            candidate
                .strip_prefix(allowed_root)
                .ok()
                .map(|s| (allowed_root, s))
        });
    if let Some((base, rel)) = rel_opt {
        let mut walk = base.to_path_buf();
        for comp in rel.components() {
            walk.push(comp);
            let md = fs::symlink_metadata(&walk).map_err(DbError::Io)?;
            if md.file_type().is_symlink() {
                return Err(DbError::PermissionDenied(format!(
                    "refusing symlinked path component '{}' inside external root",
                    walk.display()
                )));
            }
        }
    }

    let canon_target = fs::canonicalize(&candidate).map_err(DbError::Io)?;
    if !canon_target.starts_with(&canon_root) {
        return Err(DbError::PermissionDenied(format!(
            "external local path '{}' escapes allowed_local_root '{}'",
            candidate.display(),
            canon_root.display()
        )));
    }
    Ok((canon_target, canon_root))
}

#[cfg(unix)]
mod unix_openat {
    use std::ffi::{CString, c_char};
    use std::fs::File;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;
    use std::path::{Component, Path};

    use crate::error::{DbError, Result};

    const O_RDONLY: i32 = 0;

    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    const O_NOFOLLOW: i32 = 0x0100;
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    const O_DIRECTORY: i32 = 0x0010_0000;
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    const O_CLOEXEC: i32 = 0x0100_0000;

    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    const O_NOFOLLOW: i32 = 0o100000;
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    const O_DIRECTORY: i32 = 0o40000;
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    const O_CLOEXEC: i32 = 0o2000000;

    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    const O_NOFOLLOW: i32 = 0o400000;
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    const O_DIRECTORY: i32 = 0o200000;
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    const O_CLOEXEC: i32 = 0o2000000;

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "linux"
    )))]
    const O_NOFOLLOW: i32 = 0;
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "linux"
    )))]
    const O_DIRECTORY: i32 = 0;
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "linux"
    )))]
    const O_CLOEXEC: i32 = 0;

    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    const ELOOP_ERRNO: i32 = 62;
    #[cfg(target_os = "linux")]
    const ELOOP_ERRNO: i32 = 40;
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "linux"
    )))]
    const ELOOP_ERRNO: i32 = -1;

    const ENOTDIR_ERRNO: i32 = 20;

    unsafe extern "C" {
        fn open(path: *const c_char, oflag: i32, ...) -> i32;
        fn openat(dirfd: i32, path: *const c_char, oflag: i32, ...) -> i32;
        fn close(fd: i32) -> i32;
    }

    struct OwnedFd(i32);

    impl Drop for OwnedFd {
        fn drop(&mut self) {
            if self.0 >= 0 {
                // SAFETY: `OwnedFd` exclusively owns this valid Unix file descriptor.
                unsafe {
                    let _ = close(self.0);
                }
            }
        }
    }

    /// RT4-P0-8: Traverse every path component from `root` to `target` using step-by-step
    /// `openat(dirfd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` and open the final
    /// leaf with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`, then verify `fstat` is `S_ISREG`.
    /// Completely eliminates intermediate-directory symlink TOCTOU races!
    pub fn open_regular_file_under_root(root: &Path, target: &Path) -> Result<File> {
        let rel = target.strip_prefix(root).map_err(|_| {
            DbError::PermissionDenied(format!(
                "external local path '{}' escapes allowed root '{}'",
                target.display(),
                root.display()
            ))
        })?;
        let mut comps: Vec<CString> = Vec::new();
        for c in rel.components() {
            match c {
                Component::Normal(os) => {
                    let cs = CString::new(os.as_bytes()).map_err(|_| {
                        DbError::InvalidArgument(
                            "external path component contains interior NUL byte".into(),
                        )
                    })?;
                    comps.push(cs);
                }
                Component::CurDir => {}
                _ => {
                    return Err(DbError::PermissionDenied(format!(
                        "refusing non-normal path component in '{}'",
                        target.display()
                    )));
                }
            }
        }
        if comps.is_empty() {
            return Err(DbError::InvalidArgument(format!(
                "external path '{}' is a directory, not a regular file",
                target.display()
            )));
        }

        let c_root = CString::new(root.as_os_str().as_bytes())
            .map_err(|_| DbError::InvalidArgument("allowed root path contains NUL byte".into()))?;
        // SAFETY: `c_root` is NUL-terminated; opens canonical root dirfd read-only.
        let root_fd = unsafe { open(c_root.as_ptr(), O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
        if root_fd < 0 {
            return Err(DbError::Io(io::Error::last_os_error()));
        }
        let mut cur_dir = OwnedFd(root_fd);

        let (dirs, leaf) = comps.split_at(comps.len() - 1);
        for comp in dirs {
            // SAFETY: `cur_dir.0` is an open dirfd and `comp` is a NUL-terminated single segment.
            let next_fd = unsafe {
                openat(
                    cur_dir.0,
                    comp.as_ptr(),
                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
                )
            };
            if next_fd < 0 {
                let err = io::Error::last_os_error();
                let raw = err.raw_os_error();
                if raw == Some(ELOOP_ERRNO) || raw == Some(ENOTDIR_ERRNO) {
                    return Err(DbError::PermissionDenied(format!(
                        "refusing symlinked or non-directory intermediate path component while opening '{}'",
                        target.display()
                    )));
                }
                if err.kind() == io::ErrorKind::NotFound {
                    return Err(DbError::NotFound(format!(
                        "external path '{}' not found",
                        target.display()
                    )));
                }
                return Err(DbError::Io(err));
            }
            cur_dir = OwnedFd(next_fd);
        }

        // SAFETY: `cur_dir.0` is the verified non-symlink parent dirfd; leaf opened with O_NOFOLLOW.
        let file_fd = unsafe {
            openat(
                cur_dir.0,
                leaf[0].as_ptr(),
                O_RDONLY | O_NOFOLLOW | O_CLOEXEC,
            )
        };
        if file_fd < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ELOOP_ERRNO) {
                return Err(DbError::PermissionDenied(format!(
                    "refusing symlinked external file '{}' (symlink escape protection)",
                    target.display()
                )));
            }
            if err.kind() == io::ErrorKind::NotFound {
                return Err(DbError::NotFound(format!(
                    "external path '{}' not found",
                    target.display()
                )));
            }
            return Err(DbError::Io(err));
        }
        // SAFETY: `file_fd` is a newly opened valid fd transferred exclusively into `File`.
        let file = unsafe { File::from_raw_fd(file_fd) };
        // `file.metadata()` calls `fstat(file_fd)` on the opened fd (immune to path TOCTOU!).
        let meta = file.metadata().map_err(DbError::Io)?;
        if !meta.is_file() {
            return Err(DbError::InvalidArgument(format!(
                "external path '{}' is not a regular file",
                target.display()
            )));
        }
        Ok(file)
    }
}

/// Open a regular file strictly inside `root` without following ANY intermediate or leaf symlinks.
fn open_regular_file_under_root(root: &Path, target: &Path) -> Result<File> {
    #[cfg(unix)]
    {
        unix_openat::open_regular_file_under_root(root, target)
    }
    #[cfg(not(unix))]
    {
        let (safe_target, _) = validate_local_target_under_root(target, root)?;
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        // A symlink swapped in at the leaf after the check above is opened itself rather than
        // followed (FILE_FLAG_OPEN_REPARSE_POINT), so the regular-file check below rejects it.
        // Intermediate directories are not re-checked here; see docs/operations/windows.md.
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.custom_flags(0x0020_0000);
        }
        let file = opts.open(&safe_target).map_err(DbError::Io)?;
        let meta = file.metadata().map_err(DbError::Io)?;
        if !meta.is_file() {
            return Err(DbError::InvalidArgument(format!(
                "external path '{}' is not a regular file",
                safe_target.display()
            )));
        }
        Ok(file)
    }
}

/// Read a regular file strictly inside `root` (via `openat` no-symlink traversal) up to `max_bytes`.
fn read_file_under_root_bounded(root: &Path, target: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let file = open_regular_file_under_root(root, target)?;
    let len = file.metadata().map_err(DbError::Io)?.len();
    if len > max_bytes {
        return Err(DbError::PayloadTooLarge(format!(
            "external file '{}' size {len} bytes exceeds limit ({max_bytes} bytes)",
            target.display()
        )));
    }
    let mut buf = Vec::with_capacity(len.min(64 * 1024) as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(DbError::Io)?;
    if (buf.len() as u64) > max_bytes {
        return Err(DbError::PayloadTooLarge(format!(
            "external file '{}' size {} bytes exceeds limit ({max_bytes} bytes)",
            target.display(),
            buf.len()
        )));
    }
    Ok(buf)
}

// =============================================================================
// Section 2: Predicates, Exact Value Comparison, Glob Matching & Hive Partitions
// =============================================================================

/// Filter predicate pushed down to Hive partitions, Parquet Row-Group Min/Max Statistics,
/// Iceberg v2 manifests, and Arrow RecordBatch evaluation.
#[derive(Debug, Clone, PartialEq)]
pub enum ExternalPredicate {
    Eq(String, JsonValue),
    Ne(String, JsonValue),
    Gt(String, JsonValue),
    Ge(String, JsonValue),
    Lt(String, JsonValue),
    Le(String, JsonValue),
    Between(String, JsonValue, JsonValue),
    In(String, Vec<JsonValue>),
    IsNull(String),
    IsNotNull(String),
    And(Vec<ExternalPredicate>),
    Or(Vec<ExternalPredicate>),
    Not(Box<ExternalPredicate>),
}

impl ExternalPredicate {
    pub fn eq(col: impl Into<String>, val: JsonValue) -> Self {
        Self::Eq(col.into(), val)
    }

    pub fn ne(col: impl Into<String>, val: JsonValue) -> Self {
        Self::Ne(col.into(), val)
    }

    pub fn gt(col: impl Into<String>, val: JsonValue) -> Self {
        Self::Gt(col.into(), val)
    }

    pub fn ge(col: impl Into<String>, val: JsonValue) -> Self {
        Self::Ge(col.into(), val)
    }

    pub fn lt(col: impl Into<String>, val: JsonValue) -> Self {
        Self::Lt(col.into(), val)
    }

    pub fn le(col: impl Into<String>, val: JsonValue) -> Self {
        Self::Le(col.into(), val)
    }

    pub fn between(col: impl Into<String>, low: JsonValue, high: JsonValue) -> Self {
        Self::Between(col.into(), low, high)
    }

    pub fn in_list(col: impl Into<String>, values: Vec<JsonValue>) -> Self {
        Self::In(col.into(), values)
    }

    pub fn and(preds: Vec<ExternalPredicate>) -> Self {
        Self::And(preds)
    }

    pub fn or(preds: Vec<ExternalPredicate>) -> Self {
        Self::Or(preds)
    }

    /// Collect all column names referenced anywhere in this predicate tree.
    pub fn referenced_columns(&self, out: &mut Vec<String>) {
        self.referenced_columns_with_mode(out, false);
    }

    fn referenced_columns_with_mode(&self, out: &mut Vec<String>, legacy: bool) {
        match self {
            Self::Eq(c, _)
            | Self::Ne(c, _)
            | Self::Gt(c, _)
            | Self::Ge(c, _)
            | Self::Lt(c, _)
            | Self::Le(c, _)
            | Self::Between(c, _, _)
            | Self::In(c, _)
            | Self::IsNull(c)
            | Self::IsNotNull(c) => {
                let already = if legacy {
                    out.iter().any(|existing| existing.eq_ignore_ascii_case(c))
                } else {
                    out.iter().any(|existing| existing == c)
                };
                if !already {
                    out.push(c.clone());
                }
            }
            Self::And(list) | Self::Or(list) => {
                for p in list {
                    p.referenced_columns_with_mode(out, legacy);
                }
            }
            Self::Not(inner) => inner.referenced_columns_with_mode(out, legacy),
        }
    }
}

/// Sound 5-state summary over SQL 3-valued Kleene logic (`{True, False, Unknown}`) for
/// partition and Parquet row-group pruning (RT4-P0-9).
///
/// Distinguishes `AllFalse` (every row strictly `Some(false)`, safe to invert to `AllTrue` under
/// `Not`), `AllUnknown` (every row `None`, invariant under `Not`), and `NeverTrue` (every row is
/// `Some(false)` or `None`, safe to prune at top level but MUST become `Unknown` under `Not`!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TruthValue {
    /// Every row evaluates to `Some(true)`.
    AllTrue,
    /// Every row strictly evaluates to `Some(false)` (zero NULLs, zero NaNs).
    AllFalse,
    /// Every row evaluates to SQL `UNKNOWN` (`None`).
    AllUnknown,
    /// Every row evaluates to `Some(false)` or `None` (guaranteed zero `Some(true)` rows!).
    NeverTrue,
    /// Rows may evaluate to any combination including `Some(true)`.
    Unknown,
}

impl TruthValue {
    /// Returns `true` iff ZERO rows can possibly evaluate to SQL `TRUE` (100% safe top-level prune).
    #[inline]
    fn can_prune(self) -> bool {
        matches!(self, Self::AllFalse | Self::AllUnknown | Self::NeverTrue)
    }

    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::AllFalse, _) | (_, Self::AllFalse) => Self::AllFalse,
            (Self::AllTrue, x) | (x, Self::AllTrue) => x,
            (Self::AllUnknown, Self::AllUnknown) => Self::AllUnknown,
            (Self::AllUnknown | Self::NeverTrue, _) | (_, Self::AllUnknown | Self::NeverTrue) => {
                Self::NeverTrue
            }
            (Self::Unknown, Self::Unknown) => Self::Unknown,
        }
    }

    fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::AllTrue, _) | (_, Self::AllTrue) => Self::AllTrue,
            (Self::AllFalse, x) | (x, Self::AllFalse) => x,
            (Self::AllUnknown, Self::AllUnknown | Self::NeverTrue)
            | (Self::NeverTrue, Self::AllUnknown) => Self::AllUnknown,
            (Self::NeverTrue, Self::NeverTrue) => Self::NeverTrue,
            _ => Self::Unknown,
        }
    }

    fn not(self) -> Self {
        match self {
            Self::AllTrue => Self::AllFalse,
            Self::AllFalse => Self::AllTrue,
            Self::AllUnknown => Self::AllUnknown,
            Self::NeverTrue | Self::Unknown => Self::Unknown,
        }
    }
}

#[inline]
fn kleene_and(a: Option<bool>, b: Option<bool>) -> Option<bool> {
    match (a, b) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), Some(true)) => Some(true),
        _ => None,
    }
}

#[inline]
fn kleene_or(a: Option<bool>, b: Option<bool>) -> Option<bool> {
    match (a, b) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), Some(false)) => Some(false),
        _ => None,
    }
}

#[inline]
fn kleene_not(a: Option<bool>) -> Option<bool> {
    a.map(|b| !b)
}

/// Exact comparison between an `i64` and a finite `f64` without 53-bit float precision loss.
fn cmp_i64_f64(a: i64, b: f64) -> Option<Ordering> {
    if b.is_nan() {
        return None;
    }
    if b == f64::INFINITY {
        return Some(Ordering::Less);
    }
    if b == f64::NEG_INFINITY {
        return Some(Ordering::Greater);
    }
    // `i64::MIN` is exactly `-2^63` representable in f64; `2^63` is `9_223_372_036_854_775_808.0`.
    if b < -9_223_372_036_854_775_808.0 {
        return Some(Ordering::Greater);
    }
    if b >= 9_223_372_036_854_775_808.0 {
        return Some(Ordering::Less);
    }
    let trunc = b.trunc() as i64;
    match a.cmp(&trunc) {
        Ordering::Less => Some(Ordering::Less),
        Ordering::Greater => Some(Ordering::Greater),
        Ordering::Equal => {
            let frac = b.fract();
            if frac > 0.0 {
                Some(Ordering::Less)
            } else if frac < 0.0 {
                Some(Ordering::Greater)
            } else {
                Some(Ordering::Equal)
            }
        }
    }
}

fn cmp_u64_f64(a: u64, b: f64) -> Option<Ordering> {
    if b.is_nan() {
        return None;
    }
    if b < 0.0 {
        return Some(Ordering::Greater);
    }
    // `2^64` is exactly `18_446_744_073_709_551_616.0` in IEEE 754 f64.
    if b >= 18_446_744_073_709_551_616.0 {
        return Some(Ordering::Less);
    }
    let trunc = b.trunc() as u64;
    Some(a.cmp(&trunc).then_with(|| {
        if b.fract() > 0.0 {
            Ordering::Less
        } else {
            Ordering::Equal
        }
    }))
}

/// Exact total-order comparison for comparable `JsonValue` scalars (returning `None` for Null,
/// NaN, or mismatched scalar families).
fn cmp_json_values_with_mode(a: &JsonValue, b: &JsonValue, legacy: bool) -> Option<Ordering> {
    match (a, b) {
        (JsonValue::Int(x), JsonValue::Int(y)) => Some(x.cmp(y)),
        (JsonValue::UInt(x), JsonValue::UInt(y)) if !legacy => Some(x.cmp(y)),
        (JsonValue::UInt(x), JsonValue::Int(y)) if !legacy => Some(if *y < 0 {
            Ordering::Greater
        } else {
            x.cmp(&(*y as u64))
        }),
        (JsonValue::Int(x), JsonValue::UInt(y)) if !legacy => Some(if *x < 0 {
            Ordering::Less
        } else {
            (*x as u64).cmp(y)
        }),
        (JsonValue::Float(x), JsonValue::Float(y)) => {
            if x.is_nan() || y.is_nan() {
                None
            } else {
                x.partial_cmp(y)
            }
        }
        (JsonValue::Int(x), JsonValue::Float(y)) => cmp_i64_f64(*x, *y),
        (JsonValue::Float(x), JsonValue::Int(y)) => cmp_i64_f64(*y, *x).map(Ordering::reverse),
        (JsonValue::UInt(x), JsonValue::Float(y)) if !legacy => cmp_u64_f64(*x, *y),
        (JsonValue::Float(x), JsonValue::UInt(y)) if !legacy => {
            cmp_u64_f64(*y, *x).map(Ordering::reverse)
        }
        (JsonValue::String(x), JsonValue::String(y)) => Some(x.cmp(y)),
        (JsonValue::Bool(x), JsonValue::Bool(y)) => Some(x.cmp(y)),
        _ => None,
    }
}

/// Coerce a Hive directory string partition value (e.g. `"2026"` or `"true"`) to match a
/// numeric or boolean predicate literal (RT4-P0-14). Returns `None` on parse/type mismatch so
/// callers conservatively yield `TruthValue::Unknown` instead of a false prune!
fn coerce_hive_string_for_literal<'a>(
    val: &'a JsonValue,
    lit: &JsonValue,
    allow_hive_coercion: bool,
    legacy: bool,
) -> Option<std::borrow::Cow<'a, JsonValue>> {
    use std::borrow::Cow;
    if !allow_hive_coercion {
        return Some(Cow::Borrowed(val));
    }
    let JsonValue::String(s) = val else {
        return Some(Cow::Borrowed(val));
    };
    let trimmed = s.trim();
    match lit {
        JsonValue::String(_) => Some(Cow::Borrowed(val)),
        JsonValue::Int(_) => {
            if let Ok(i) = trimmed.parse::<i64>() {
                Some(Cow::Owned(JsonValue::Int(i)))
            } else if !legacy && let Ok(u) = trimmed.parse::<u64>() {
                Some(Cow::Owned(JsonValue::UInt(u)))
            } else if let Ok(f) = trimmed.parse::<f64>()
                && f.is_finite()
            {
                Some(Cow::Owned(JsonValue::Float(f)))
            } else {
                None
            }
        }
        JsonValue::UInt(_) if !legacy => {
            if let Ok(u) = trimmed.parse::<u64>() {
                Some(Cow::Owned(if u <= i64::MAX as u64 {
                    JsonValue::Int(u as i64)
                } else {
                    JsonValue::UInt(u)
                }))
            } else if let Ok(i) = trimmed.parse::<i64>() {
                Some(Cow::Owned(JsonValue::Int(i)))
            } else if let Ok(f) = trimmed.parse::<f64>()
                && f.is_finite()
            {
                Some(Cow::Owned(JsonValue::Float(f)))
            } else {
                None
            }
        }
        JsonValue::Float(_) => trimmed
            .parse::<f64>()
            .ok()
            .filter(|f| f.is_finite())
            .map(|f| Cow::Owned(JsonValue::Float(f))),
        JsonValue::Bool(_) => {
            if trimmed.eq_ignore_ascii_case("true") {
                Some(Cow::Owned(JsonValue::Bool(true)))
            } else if trimmed.eq_ignore_ascii_case("false") {
                Some(Cow::Owned(JsonValue::Bool(false)))
            } else {
                None
            }
        }
        JsonValue::Null => Some(Cow::Borrowed(val)),
        _ => None,
    }
}

/// Evaluate a scalar value against a single [`ExternalPredicate`] leaf under SQL 3-valued Kleene
/// logic (`Some(true)` / `Some(false)` / `None` = SQL UNKNOWN) (RT4-P0-9).
fn eval_predicate_on_known_value_3vl(
    pred: &ExternalPredicate,
    val: &JsonValue,
    allow_hive_coercion: bool,
    legacy: bool,
) -> Option<bool> {
    match pred {
        ExternalPredicate::IsNull(_) => Some(matches!(val, JsonValue::Null)),
        ExternalPredicate::IsNotNull(_) => Some(!matches!(val, JsonValue::Null)),
        ExternalPredicate::Eq(_, lit) => {
            if matches!(val, JsonValue::Null) || matches!(lit, JsonValue::Null) {
                return None;
            }
            if matches!(val, JsonValue::Float(f) if f.is_nan())
                || matches!(lit, JsonValue::Float(f) if f.is_nan())
            {
                return None;
            }
            let coerced = coerce_hive_string_for_literal(val, lit, allow_hive_coercion, legacy)?;
            cmp_json_values_with_mode(&coerced, lit, legacy).map(|o| o == Ordering::Equal)
        }
        ExternalPredicate::Ne(_, lit) => {
            if matches!(val, JsonValue::Null) || matches!(lit, JsonValue::Null) {
                return None;
            }
            if matches!(val, JsonValue::Float(f) if f.is_nan())
                || matches!(lit, JsonValue::Float(f) if f.is_nan())
            {
                return None;
            }
            let coerced = coerce_hive_string_for_literal(val, lit, allow_hive_coercion, legacy)?;
            cmp_json_values_with_mode(&coerced, lit, legacy).map(|o| o != Ordering::Equal)
        }
        ExternalPredicate::Gt(_, lit) => {
            if matches!(val, JsonValue::Null) || matches!(lit, JsonValue::Null) {
                return None;
            }
            let coerced = coerce_hive_string_for_literal(val, lit, allow_hive_coercion, legacy)?;
            cmp_json_values_with_mode(&coerced, lit, legacy).map(|o| o == Ordering::Greater)
        }
        ExternalPredicate::Ge(_, lit) => {
            if matches!(val, JsonValue::Null) || matches!(lit, JsonValue::Null) {
                return None;
            }
            let coerced = coerce_hive_string_for_literal(val, lit, allow_hive_coercion, legacy)?;
            cmp_json_values_with_mode(&coerced, lit, legacy)
                .map(|o| matches!(o, Ordering::Greater | Ordering::Equal))
        }
        ExternalPredicate::Lt(_, lit) => {
            if matches!(val, JsonValue::Null) || matches!(lit, JsonValue::Null) {
                return None;
            }
            let coerced = coerce_hive_string_for_literal(val, lit, allow_hive_coercion, legacy)?;
            cmp_json_values_with_mode(&coerced, lit, legacy).map(|o| o == Ordering::Less)
        }
        ExternalPredicate::Le(_, lit) => {
            if matches!(val, JsonValue::Null) || matches!(lit, JsonValue::Null) {
                return None;
            }
            let coerced = coerce_hive_string_for_literal(val, lit, allow_hive_coercion, legacy)?;
            cmp_json_values_with_mode(&coerced, lit, legacy)
                .map(|o| matches!(o, Ordering::Less | Ordering::Equal))
        }
        ExternalPredicate::Between(col, low, high) => {
            let ge = eval_predicate_on_known_value_3vl(
                &ExternalPredicate::Ge(col.clone(), low.clone()),
                val,
                allow_hive_coercion,
                legacy,
            );
            let le = eval_predicate_on_known_value_3vl(
                &ExternalPredicate::Le(col.clone(), high.clone()),
                val,
                allow_hive_coercion,
                legacy,
            );
            kleene_and(ge, le)
        }
        ExternalPredicate::In(col, list) => {
            if list.is_empty() {
                return Some(false);
            }
            if matches!(val, JsonValue::Null) {
                return None;
            }
            let mut acc = Some(false);
            for item in list {
                let eq = eval_predicate_on_known_value_3vl(
                    &ExternalPredicate::Eq(col.clone(), item.clone()),
                    val,
                    allow_hive_coercion,
                    legacy,
                );
                acc = kleene_or(acc, eq);
                if acc == Some(true) {
                    return Some(true);
                }
            }
            acc
        }
        ExternalPredicate::And(_) | ExternalPredicate::Or(_) | ExternalPredicate::Not(_) => None,
    }
}

/// Evaluate a known constant partition/missing value into our sound 5-state [`TruthValue`] lattice
/// (distinguishing `AllFalse` vs `AllUnknown` vs `Unknown` on type mismatch — RT4-P0-9 & RT4-P0-14).
fn eval_partition_leaf_truth(
    leaf: &ExternalPredicate,
    val: &JsonValue,
    allow_hive_coercion: bool,
    legacy: bool,
) -> TruthValue {
    match leaf {
        ExternalPredicate::IsNull(_) => {
            if matches!(val, JsonValue::Null) {
                TruthValue::AllTrue
            } else {
                TruthValue::AllFalse
            }
        }
        ExternalPredicate::IsNotNull(_) => {
            if matches!(val, JsonValue::Null) {
                TruthValue::AllFalse
            } else {
                TruthValue::AllTrue
            }
        }
        ExternalPredicate::Between(col, low, high) => {
            let ge = eval_partition_leaf_truth(
                &ExternalPredicate::Ge(col.clone(), low.clone()),
                val,
                allow_hive_coercion,
                legacy,
            );
            let le = eval_partition_leaf_truth(
                &ExternalPredicate::Le(col.clone(), high.clone()),
                val,
                allow_hive_coercion,
                legacy,
            );
            ge.and(le)
        }
        ExternalPredicate::In(col, list) => {
            if list.is_empty() {
                return TruthValue::AllFalse;
            }
            if matches!(val, JsonValue::Null) {
                return TruthValue::AllUnknown;
            }
            let mut acc = TruthValue::AllFalse;
            for item in list {
                let eq = eval_partition_leaf_truth(
                    &ExternalPredicate::Eq(col.clone(), item.clone()),
                    val,
                    allow_hive_coercion,
                    legacy,
                );
                acc = acc.or(eq);
                if acc == TruthValue::AllTrue {
                    return TruthValue::AllTrue;
                }
            }
            acc
        }
        ExternalPredicate::Eq(_, lit)
        | ExternalPredicate::Ne(_, lit)
        | ExternalPredicate::Gt(_, lit)
        | ExternalPredicate::Ge(_, lit)
        | ExternalPredicate::Lt(_, lit)
        | ExternalPredicate::Le(_, lit) => {
            if matches!(val, JsonValue::Null) || matches!(lit, JsonValue::Null) {
                return TruthValue::AllUnknown;
            }
            if matches!(val, JsonValue::Float(f) if f.is_nan())
                || matches!(lit, JsonValue::Float(f) if f.is_nan())
            {
                return TruthValue::AllUnknown;
            }
            // If coercion or scalar family comparison fails (type mismatch!), return `Unknown`
            // so we NEVER emit a false prune on numeric/bool Hive partitions (RT4-P0-14)!
            let Some(coerced) =
                coerce_hive_string_for_literal(val, lit, allow_hive_coercion, legacy)
            else {
                return TruthValue::Unknown;
            };
            let Some(ord) = cmp_json_values_with_mode(&coerced, lit, legacy) else {
                return TruthValue::Unknown;
            };
            let matched = match leaf {
                ExternalPredicate::Eq(_, _) => ord == Ordering::Equal,
                ExternalPredicate::Ne(_, _) => ord != Ordering::Equal,
                ExternalPredicate::Gt(_, _) => ord == Ordering::Greater,
                ExternalPredicate::Ge(_, _) => matches!(ord, Ordering::Greater | Ordering::Equal),
                ExternalPredicate::Lt(_, _) => ord == Ordering::Less,
                ExternalPredicate::Le(_, _) => matches!(ord, Ordering::Less | Ordering::Equal),
                _ => false,
            };
            if matched {
                TruthValue::AllTrue
            } else {
                TruthValue::AllFalse
            }
        }
        ExternalPredicate::And(_) | ExternalPredicate::Or(_) | ExternalPredicate::Not(_) => {
            TruthValue::Unknown
        }
    }
}

/// Sound 3-valued evaluation of an [`ExternalPredicate`] using ONLY known Hive/Iceberg partition
/// values (`None` for physical columns => `TruthValue::Unknown`).
fn eval_predicate_on_partitions(
    pred: &ExternalPredicate,
    partitions: &BTreeMap<String, JsonValue>,
    allow_hive_coercion: bool,
    legacy: bool,
) -> TruthValue {
    match pred {
        ExternalPredicate::And(children) => {
            let mut acc = TruthValue::AllTrue;
            for c in children {
                acc = acc.and(eval_predicate_on_partitions(
                    c,
                    partitions,
                    allow_hive_coercion,
                    legacy,
                ));
                if acc == TruthValue::AllFalse {
                    return TruthValue::AllFalse;
                }
            }
            acc
        }
        ExternalPredicate::Or(children) => {
            let mut acc = TruthValue::AllFalse;
            for c in children {
                acc = acc.or(eval_predicate_on_partitions(
                    c,
                    partitions,
                    allow_hive_coercion,
                    legacy,
                ));
                if acc == TruthValue::AllTrue {
                    return TruthValue::AllTrue;
                }
            }
            acc
        }
        ExternalPredicate::Not(inner) => {
            eval_predicate_on_partitions(inner, partitions, allow_hive_coercion, legacy).not()
        }
        leaf => {
            let col = match leaf {
                ExternalPredicate::Eq(c, _)
                | ExternalPredicate::Ne(c, _)
                | ExternalPredicate::Gt(c, _)
                | ExternalPredicate::Ge(c, _)
                | ExternalPredicate::Lt(c, _)
                | ExternalPredicate::Le(c, _)
                | ExternalPredicate::Between(c, _, _)
                | ExternalPredicate::In(c, _)
                | ExternalPredicate::IsNull(c)
                | ExternalPredicate::IsNotNull(c) => c,
                _ => return TruthValue::Unknown,
            };
            let found = partitions.get(col).or_else(|| {
                partitions
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(col))
                    .map(|(_, v)| v)
            });
            match found {
                Some(v) => eval_partition_leaf_truth(leaf, v, allow_hive_coercion, legacy),
                None => TruthValue::Unknown,
            }
        }
    }
}

/// Linear-time glob matcher supporting `*` (within segment), `**` (across `/`), and `?` (single
/// non-`/` char). Immune to exponential ReDoS backtracking.
fn glob_match_path(pattern: &str, text: &str) -> bool {
    let pat_segs: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    let txt_segs: Vec<&str> = text.split('/').filter(|s| !s.is_empty()).collect();
    let m = pat_segs.len();
    let n = txt_segs.len();
    // DP over path segments: dp[j] = pattern[..i] matches text[..j]
    let mut prev = vec![false; n + 1];
    let mut curr = vec![false; n + 1];
    prev[0] = true;

    for pat_seg in &pat_segs[..m] {
        curr.fill(false);
        if *pat_seg == "**" {
            let mut any = false;
            for j in 0..=n {
                if prev[j] {
                    any = true;
                }
                curr[j] = any;
            }
        } else {
            for j in 1..=n {
                if prev[j - 1] && glob_match_segment(pat_seg, txt_segs[j - 1]) {
                    curr[j] = true;
                }
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[n]
}

fn glob_match_segment(pat: &str, txt: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = txt.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Percent-decode a single Hive partition key or value component (matching Hive/Spark
/// `unescapePathName`). Leaves literal `+` untouched and preserves invalid `%` escapes or
/// non-UTF-8 byte sequences verbatim. The decoded value is used strictly as a column value,
/// never as a filesystem path or object-store key.
fn percent_decode_hive_component(raw: &str) -> String {
    if !raw.contains('%') {
        return raw.to_string();
    }
    fn hex_nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| raw.to_string())
}

/// Extract Hive-style `key=value` partition columns from directory segments of a path
/// (excluding the leaf filename), percent-decoding keys and values after splitting on `/` and `=`.
pub fn extract_hive_partitions(rel_path: &str) -> BTreeMap<String, JsonValue> {
    extract_hive_partitions_with_mode(rel_path, false)
}

fn extract_hive_partitions_with_mode(
    rel_path: &str,
    legacy: bool,
) -> BTreeMap<String, JsonValue> {
    let mut out = BTreeMap::new();
    let segs: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() <= 1 {
        return out;
    }
    for seg in &segs[..segs.len() - 1] {
        if seg.starts_with('.') || seg.starts_with('_') {
            continue;
        }
        if let Some((raw_k, raw_v)) = seg.split_once('=') {
            if legacy {
                if is_valid_hive_partition_key(raw_k) {
                    if raw_v == "__HIVE_DEFAULT_PARTITION__" {
                        out.insert(raw_k.to_string(), JsonValue::Null);
                    } else {
                        out.insert(raw_k.to_string(), JsonValue::String(raw_v.to_string()));
                    }
                }
            } else {
                let k = percent_decode_hive_component(raw_k);
                if is_valid_hive_partition_key(&k) {
                    if raw_v == "__HIVE_DEFAULT_PARTITION__" {
                        out.insert(k, JsonValue::Null);
                    } else {
                        let v = percent_decode_hive_component(raw_v);
                        if v == "__HIVE_DEFAULT_PARTITION__" {
                            out.insert(k, JsonValue::Null);
                        } else {
                            out.insert(k, JsonValue::String(v));
                        }
                    }
                }
            }
        }
    }
    out
}

fn is_valid_hive_partition_key(k: &str) -> bool {
    let bytes = k.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

// =============================================================================
// Section 3: Counting & Lazy Byte-Range Parquet ChunkReaders
// =============================================================================

#[derive(Debug)]
struct ScanBudgetExceeded(String);

impl std::fmt::Display for ScanBudgetExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ScanBudgetExceeded {}

fn charge_scan_bytes(counter: &AtomicU64, delta: u64, max_scan_bytes: u64) -> Result<()> {
    let prev = counter.fetch_add(delta, AtomicOrdering::Relaxed);
    let total = prev.saturating_add(delta);
    if total > max_scan_bytes {
        return Err(DbError::PayloadTooLarge(format!(
            "external scan exceeded max_scan_bytes cap ({total} > {max_scan_bytes} bytes)"
        )));
    }
    Ok(())
}

fn map_parquet_err(err: ParquetError, context: &str) -> DbError {
    if let ParquetError::External(ref ext) = err
        && ext.is::<ScanBudgetExceeded>()
    {
        return DbError::PayloadTooLarge(ext.to_string());
    }
    let msg = err.to_string();
    if msg.contains("max_scan_bytes") {
        return DbError::PayloadTooLarge(msg);
    }
    DbError::Corruption(format!("{context}: {msg}"))
}

fn map_arrow_err(err: arrow_schema::ArrowError, context: &str) -> DbError {
    let msg = err.to_string();
    if msg.contains("max_scan_bytes") {
        return DbError::PayloadTooLarge(msg);
    }
    DbError::Corruption(format!("{context}: {msg}"))
}

/// Local `File` [`ChunkReader`] that tracks exact bytes read (footer + projected column chunks
/// only!) and enforces `max_scan_bytes` fail-closed.
struct CountingFileChunkReader {
    file: Arc<File>,
    file_len: u64,
    bytes_read: Arc<AtomicU64>,
    max_scan_bytes: u64,
}

impl CountingFileChunkReader {
    fn new(
        file: File,
        file_len: u64,
        bytes_read: Arc<AtomicU64>,
        max_scan_bytes: u64,
    ) -> Self {
        Self {
            file: Arc::new(file),
            file_len,
            bytes_read,
            max_scan_bytes,
        }
    }
}

impl Length for CountingFileChunkReader {
    fn len(&self) -> u64 {
        self.file_len
    }
}

struct CountingReadStream {
    file: File,
    bytes_read: Arc<AtomicU64>,
    max_scan_bytes: u64,
}

impl Read for CountingReadStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.file.read(buf)?;
        if n > 0 {
            let prev = self.bytes_read.fetch_add(n as u64, AtomicOrdering::Relaxed);
            if prev.saturating_add(n as u64) > self.max_scan_bytes {
                return Err(io::Error::other(ScanBudgetExceeded(format!(
                    "external scan exceeded max_scan_bytes cap ({} > {} bytes)",
                    prev.saturating_add(n as u64),
                    self.max_scan_bytes
                ))));
            }
        }
        Ok(n)
    }
}

impl ChunkReader for CountingFileChunkReader {
    type T = CountingReadStream;

    fn get_read(&self, start: u64) -> parquet::errors::Result<Self::T> {
        let mut cloned = self.file.try_clone()?;
        cloned.seek(SeekFrom::Start(start))?;
        Ok(CountingReadStream {
            file: cloned,
            bytes_read: Arc::clone(&self.bytes_read),
            max_scan_bytes: self.max_scan_bytes,
        })
    }

    fn get_bytes(&self, start: u64, length: usize) -> parquet::errors::Result<Bytes> {
        if length == 0 {
            return Ok(Bytes::new());
        }
        let prev = self
            .bytes_read
            .fetch_add(length as u64, AtomicOrdering::Relaxed);
        let total = prev.saturating_add(length as u64);
        if total > self.max_scan_bytes {
            return Err(ParquetError::External(Box::new(ScanBudgetExceeded(
                format!(
                    "external scan exceeded max_scan_bytes cap ({total} > {} bytes)",
                    self.max_scan_bytes
                ),
            ))));
        }
        let mut buf = vec![0u8; length];
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.file.read_exact_at(&mut buf, start)?;
        }
        #[cfg(not(unix))]
        {
            let mut cloned = self.file.try_clone()?;
            cloned.seek(SeekFrom::Start(start))?;
            cloned.read_exact(&mut buf)?;
        }
        Ok(Bytes::from(buf))
    }
}

/// Lazy byte-range [`ChunkReader`] backed directly by an [`ObjectStore`].
/// Reads ONLY footer bytes and surviving projected column chunks via `store.get_range(...)`!
struct ObjectStoreRangeChunkReader {
    store: Arc<dyn ObjectStore>,
    key: String,
    file_len: u64,
    bytes_read: Arc<AtomicU64>,
    max_scan_bytes: u64,
}

impl ObjectStoreRangeChunkReader {
    fn new(
        store: Arc<dyn ObjectStore>,
        key: String,
        file_len: u64,
        bytes_read: Arc<AtomicU64>,
        max_scan_bytes: u64,
    ) -> Self {
        Self {
            store,
            key,
            file_len,
            bytes_read,
            max_scan_bytes,
        }
    }
}

impl Length for ObjectStoreRangeChunkReader {
    fn len(&self) -> u64 {
        self.file_len
    }
}

struct ObjectStoreStreamReader {
    store: Arc<dyn ObjectStore>,
    key: String,
    pos: u64,
    file_len: u64,
    bytes_read: Arc<AtomicU64>,
    max_scan_bytes: u64,
}

impl Read for ObjectStoreStreamReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.file_len || buf.is_empty() {
            return Ok(0);
        }
        let remaining = self.file_len - self.pos;
        let to_read = (buf.len() as u64).min(remaining);
        let end_inc = self.pos + to_read - 1;
        let chunk = self
            .store
            .get_range(&self.key, self.pos, end_inc)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let n = chunk.len().min(buf.len());
        let prev = self.bytes_read.fetch_add(n as u64, AtomicOrdering::Relaxed);
        let total = prev.saturating_add(n as u64);
        if total > self.max_scan_bytes {
            return Err(io::Error::other(ScanBudgetExceeded(format!(
                "external scan exceeded max_scan_bytes cap ({total} > {} bytes)",
                self.max_scan_bytes
            ))));
        }
        buf[..n].copy_from_slice(&chunk[..n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl ChunkReader for ObjectStoreRangeChunkReader {
    type T = ObjectStoreStreamReader;

    fn get_read(&self, start: u64) -> parquet::errors::Result<Self::T> {
        Ok(ObjectStoreStreamReader {
            store: Arc::clone(&self.store),
            key: self.key.clone(),
            pos: start,
            file_len: self.file_len,
            bytes_read: Arc::clone(&self.bytes_read),
            max_scan_bytes: self.max_scan_bytes,
        })
    }

    fn get_bytes(&self, start: u64, length: usize) -> parquet::errors::Result<Bytes> {
        if length == 0 {
            return Ok(Bytes::new());
        }
        let prev = self
            .bytes_read
            .fetch_add(length as u64, AtomicOrdering::Relaxed);
        let total = prev.saturating_add(length as u64);
        if total > self.max_scan_bytes {
            return Err(ParquetError::External(Box::new(ScanBudgetExceeded(
                format!(
                    "external scan exceeded max_scan_bytes cap ({total} > {} bytes)",
                    self.max_scan_bytes
                ),
            ))));
        }
        let end_inc = start
            .checked_add(length as u64 - 1)
            .ok_or_else(|| ParquetError::General("object-store byte range overflow".into()))?;
        let data = self
            .store
            .get_range(&self.key, start, end_inc)
            .map_err(|e| ParquetError::General(format!("object-store range GET error: {e}")))?;
        if data.len() != length {
            return Err(ParquetError::EOF(format!(
                "short read from object store '{}': expected {length} bytes at {start}, got {}",
                self.key,
                data.len()
            )));
        }
        Ok(Bytes::from(data))
    }
}

// =============================================================================
// Section 4: Row-Group Min/Max Statistics Pruning & Fast Arrow Evaluation
// =============================================================================

/// Compute the `[start, end)` leaf column index range for each top-level root field in a Parquet
/// schema (works for both primitive and nested struct/list columns, used for RT4-P1-9 uncompressed
/// column-chunk checks).
fn map_root_fields_to_leaf_ranges(pq_schema: &SchemaDescriptor) -> Vec<(usize, usize)> {
    fn count_leaves(t: &ParquetType) -> usize {
        if t.is_primitive() {
            1
        } else {
            t.get_fields().iter().map(|f| count_leaves(f)).sum()
        }
    }

    let mut out = Vec::new();
    let mut leaf_cursor = 0usize;
    for root_field in pq_schema.root_schema().get_fields() {
        let leaves = count_leaves(root_field);
        out.push((leaf_cursor, leaf_cursor + leaves));
        leaf_cursor += leaves;
    }
    out
}

/// Compute the leaf column index for each top-level root field in a Parquet schema
/// (`Some(leaf_idx)` iff the root field is a primitive column; `None` for nested structs/lists).
fn map_root_fields_to_primitive_leaf_indices(pq_schema: &SchemaDescriptor) -> Vec<Option<usize>> {
    fn count_leaves(t: &ParquetType) -> usize {
        if t.is_primitive() {
            1
        } else {
            t.get_fields().iter().map(|f| count_leaves(f)).sum()
        }
    }

    let mut out = Vec::new();
    let mut leaf_cursor = 0usize;
    for root_field in pq_schema.root_schema().get_fields() {
        let leaves = count_leaves(root_field);
        if root_field.is_primitive() && leaves == 1 {
            out.push(Some(leaf_cursor));
        } else {
            out.push(None);
        }
        leaf_cursor += leaves;
    }
    out
}

/// Extract `(min_value, max_value, min_exact, max_exact)` from Parquet row-group statistics
/// respecting logical Arrow signed/unsigned integer types, timestamps, dates, floats, booleans,
/// and UTF-8 strings. Returns `None` when statistics are unavailable or unsafe for pruning.
fn extract_rg_stat_bounds(
    stats: &Statistics,
    arrow_dt: &DataType,
) -> Option<(JsonValue, JsonValue, bool, bool)> {
    let min_exact = stats.min_is_exact();
    let max_exact = stats.max_is_exact();
    match (stats, arrow_dt) {
        (Statistics::Boolean(s), DataType::Boolean) => {
            let min = *s.min_opt()?;
            let max = *s.max_opt()?;
            if min && !max {
                return None;
            }
            Some((
                JsonValue::Bool(min),
                JsonValue::Bool(max),
                min_exact,
                max_exact,
            ))
        }
        (
            Statistics::Int32(s),
            DataType::Int8 | DataType::Int16 | DataType::Int32 | DataType::Date32 | DataType::Time32(_),
        ) => {
            let min = *s.min_opt()? as i64;
            let max = *s.max_opt()? as i64;
            if min > max {
                return None;
            }
            Some((
                JsonValue::Int(min),
                JsonValue::Int(max),
                min_exact,
                max_exact,
            ))
        }
        (Statistics::Int32(s), DataType::UInt8 | DataType::UInt16 | DataType::UInt32) => {
            let min = (*s.min_opt()? as u32) as i64;
            let max = (*s.max_opt()? as u32) as i64;
            if min > max {
                return None;
            }
            Some((
                JsonValue::Int(min),
                JsonValue::Int(max),
                min_exact,
                max_exact,
            ))
        }
        (
            Statistics::Int64(s),
            DataType::Int64
            | DataType::Date64
            | DataType::Time64(_)
            | DataType::Timestamp(_, _),
        ) => {
            let min = *s.min_opt()?;
            let max = *s.max_opt()?;
            if min > max {
                return None;
            }
            Some((
                JsonValue::Int(min),
                JsonValue::Int(max),
                min_exact,
                max_exact,
            ))
        }
        (Statistics::Int64(s), DataType::UInt64) => {
            let min_u = *s.min_opt()? as u64;
            let max_u = *s.max_opt()? as u64;
            if min_u > max_u || max_u > i64::MAX as u64 {
                return None;
            }
            Some((
                JsonValue::Int(min_u as i64),
                JsonValue::Int(max_u as i64),
                min_exact,
                max_exact,
            ))
        }
        (Statistics::Float(s), DataType::Float32) => {
            let min = *s.min_opt()? as f64;
            let max = *s.max_opt()? as f64;
            if !min.is_finite() || !max.is_finite() || min > max {
                return None;
            }
            Some((
                JsonValue::Float(min),
                JsonValue::Float(max),
                min_exact,
                max_exact,
            ))
        }
        (Statistics::Double(s), DataType::Float64) => {
            let min = *s.min_opt()?;
            let max = *s.max_opt()?;
            if !min.is_finite() || !max.is_finite() || min > max {
                return None;
            }
            Some((
                JsonValue::Float(min),
                JsonValue::Float(max),
                min_exact,
                max_exact,
            ))
        }
        (
            Statistics::ByteArray(s),
            DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View,
        ) => {
            let min_s = std::str::from_utf8(s.min_opt()?.data()).ok()?;
            let max_s = std::str::from_utf8(s.max_opt()?.data()).ok()?;
            if min_s > max_s {
                return None;
            }
            Some((
                JsonValue::String(min_s.to_string()),
                JsonValue::String(max_s.to_string()),
                min_exact,
                max_exact,
            ))
        }
        _ => None,
    }
}

enum PhysicalColLookup<'a> {
    Primitive(usize, &'a DataType),
    /// RT4-P0-10: Root column exists in the Parquet file as a nested Struct/List/Map (NOT absent!).
    NonPrimitivePresent,
    /// Column is genuinely absent from the Parquet file (may be a partition col or evolved NULL col).
    Absent,
}

struct RowGroupColumnLookup<'a> {
    rg: &'a RowGroupMetaData,
    arrow_schema: &'a Schema,
    logical_names: &'a [Option<String>],
    root_leaf_indices: &'a [Option<usize>],
    partitions: &'a BTreeMap<String, JsonValue>,
    allow_hive_coercion: bool,
    legacy: bool,
}

impl<'a> RowGroupColumnLookup<'a> {
    fn find_physical_col(&self, col_name: &str) -> PhysicalColLookup<'_> {
        let Some(root_idx) = self
            .logical_names
            .iter()
            .enumerate()
            .find_map(|(i, n)| n.as_deref().filter(|s| *s == col_name).map(|_| i))
            .or_else(|| {
                self.logical_names.iter().enumerate().find_map(|(i, n)| {
                    n.as_deref()
                        .filter(|s| s.eq_ignore_ascii_case(col_name))
                        .map(|_| i)
                })
            })
        else {
            return PhysicalColLookup::Absent;
        };
        match self.root_leaf_indices.get(root_idx).copied().flatten() {
            Some(leaf_idx) => {
                let dt = self.arrow_schema.field(root_idx).data_type();
                PhysicalColLookup::Primitive(leaf_idx, dt)
            }
            None => PhysicalColLookup::NonPrimitivePresent,
        }
    }

    fn find_partition_val(&self, col_name: &str) -> Option<&JsonValue> {
        self.partitions.get(col_name).or_else(|| {
            self.partitions
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(col_name))
                .map(|(_, v)| v)
        })
    }
}

/// Sound 5-state Kleene evaluation of an [`ExternalPredicate`] over a Parquet Row Group's min/max
/// statistics and file partition constants (RT4-P0-9, RT4-P0-10, RT4-P1-8).
/// - `can_prune()` (`AllFalse | AllUnknown | NeverTrue`) => 100% guaranteed zero matching rows -> **PRUNE!**
/// - `AllTrue`  => 100% guaranteed every row in this row group matches (never claimed for floats due to NaN!).
/// - `Unknown`  => Row group may contain matching rows -> keep and filter per-row.
fn eval_predicate_on_row_group(
    pred: &ExternalPredicate,
    ctx: &RowGroupColumnLookup<'_>,
) -> TruthValue {
    match pred {
        ExternalPredicate::And(children) => {
            let mut acc = TruthValue::AllTrue;
            for c in children {
                acc = acc.and(eval_predicate_on_row_group(c, ctx));
                if acc == TruthValue::AllFalse {
                    return TruthValue::AllFalse;
                }
            }
            acc
        }
        ExternalPredicate::Or(children) => {
            let mut acc = TruthValue::AllFalse;
            for c in children {
                acc = acc.or(eval_predicate_on_row_group(c, ctx));
                if acc == TruthValue::AllTrue {
                    return TruthValue::AllTrue;
                }
            }
            acc
        }
        ExternalPredicate::Not(inner) => eval_predicate_on_row_group(inner, ctx).not(),
        leaf => {
            let col_name = match leaf {
                ExternalPredicate::Eq(c, _)
                | ExternalPredicate::Ne(c, _)
                | ExternalPredicate::Gt(c, _)
                | ExternalPredicate::Ge(c, _)
                | ExternalPredicate::Lt(c, _)
                | ExternalPredicate::Le(c, _)
                | ExternalPredicate::Between(c, _, _)
                | ExternalPredicate::In(c, _)
                | ExternalPredicate::IsNull(c)
                | ExternalPredicate::IsNotNull(c) => c,
                _ => return TruthValue::Unknown,
            };

            let (leaf_idx, arrow_dt) = match ctx.find_physical_col(col_name) {
                PhysicalColLookup::Primitive(idx, dt) => (idx, dt),
                PhysicalColLookup::NonPrimitivePresent => {
                    // RT4-P0-10: Nested Struct/List column IS present — never treat as absent NULL!
                    return TruthValue::Unknown;
                }
                PhysicalColLookup::Absent => {
                    // Physical column absent -> check Hive/Iceberg partition constant!
                    if let Some(pval) = ctx.find_partition_val(col_name) {
                        return eval_partition_leaf_truth(
                            leaf,
                            pval,
                            ctx.allow_hive_coercion,
                            ctx.legacy,
                        );
                    }
                    // Truly absent evolved column behaves as NULL across the entire file.
                    return eval_partition_leaf_truth(leaf, &JsonValue::Null, false, ctx.legacy);
                }
            };

            let num_rows = ctx.rg.num_rows().max(0) as u64;
            if num_rows == 0 {
                return TruthValue::AllUnknown;
            }
            let Some(stats) = ctx.rg.column(leaf_idx).statistics() else {
                return TruthValue::Unknown;
            };
            let null_count = stats.null_count_opt();
            let all_null = null_count == Some(num_rows);
            let no_nulls = null_count == Some(0);

            match leaf {
                ExternalPredicate::IsNull(_) => {
                    if all_null {
                        return TruthValue::AllTrue;
                    }
                    if no_nulls {
                        return TruthValue::AllFalse;
                    }
                    return TruthValue::Unknown;
                }
                ExternalPredicate::IsNotNull(_) => {
                    if all_null {
                        return TruthValue::AllFalse;
                    }
                    if no_nulls {
                        return TruthValue::AllTrue;
                    }
                    return TruthValue::Unknown;
                }
                ExternalPredicate::In(_, list) if list.is_empty() => {
                    return TruthValue::AllFalse;
                }
                _ => {
                    if all_null {
                        return TruthValue::AllUnknown;
                    }
                }
            }

            let Some((rg_min, rg_max, min_exact, max_exact)) =
                extract_rg_stat_bounds(stats, arrow_dt)
            else {
                return TruthValue::Unknown;
            };
            let is_float = matches!(
                arrow_dt,
                DataType::Float16 | DataType::Float32 | DataType::Float64
            );

            eval_interval_predicate(
                leaf,
                &rg_min,
                &rg_max,
                no_nulls,
                min_exact,
                max_exact,
                is_float,
                ctx.legacy,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_interval_predicate(
    pred: &ExternalPredicate,
    rg_min: &JsonValue,
    rg_max: &JsonValue,
    no_nulls: bool,
    min_exact: bool,
    max_exact: bool,
    is_float: bool,
    legacy: bool,
) -> TruthValue {
    // RT4-P0-9 & RT4-P1-8:
    // - Only when `no_nulls && !is_float` can an interval violation prove every row is strictly
    //   `Some(false)` (`AllFalse`, safe to flip under `Not`). Otherwise, NULL or NaN rows evaluate
    //   to `None` (`UNKNOWN`), so the group is `NeverTrue` (safe to prune at top level, NEVER flips
    //   to `AllTrue` under `Not`!).
    // - For floating-point columns, Parquet min/max statistics exclude NaN values, so float stats
    //   can NEVER prove `AllTrue` either!
    let false_tv = if no_nulls && !is_float {
        TruthValue::AllFalse
    } else {
        TruthValue::NeverTrue
    };
    let true_tv = if no_nulls && !is_float {
        TruthValue::AllTrue
    } else {
        TruthValue::Unknown
    };

    match pred {
        ExternalPredicate::Eq(_, lit) => {
            if matches!(lit, JsonValue::Null) || matches!(lit, JsonValue::Float(f) if f.is_nan()) {
                return TruthValue::AllUnknown;
            }
            let (Some(c_min), Some(c_max)) =
                (cmp_json_values_with_mode(lit, rg_min, legacy), cmp_json_values_with_mode(lit, rg_max, legacy))
            else {
                return TruthValue::Unknown;
            };
            if c_min == Ordering::Less || c_max == Ordering::Greater {
                false_tv
            } else if min_exact && max_exact && c_min == Ordering::Equal && c_max == Ordering::Equal
            {
                true_tv
            } else {
                TruthValue::Unknown
            }
        }
        ExternalPredicate::Ne(_, lit) => {
            if matches!(lit, JsonValue::Null) || matches!(lit, JsonValue::Float(f) if f.is_nan()) {
                return TruthValue::AllUnknown;
            }
            let (Some(c_min), Some(c_max)) =
                (cmp_json_values_with_mode(lit, rg_min, legacy), cmp_json_values_with_mode(lit, rg_max, legacy))
            else {
                return TruthValue::Unknown;
            };
            if min_exact && max_exact && c_min == Ordering::Equal && c_max == Ordering::Equal {
                false_tv
            } else if c_min == Ordering::Less || c_max == Ordering::Greater {
                true_tv
            } else {
                TruthValue::Unknown
            }
        }
        ExternalPredicate::Gt(_, lit) => {
            if matches!(lit, JsonValue::Null) || matches!(lit, JsonValue::Float(f) if f.is_nan()) {
                return TruthValue::AllUnknown;
            }
            let (Some(c_min), Some(c_max)) =
                (cmp_json_values_with_mode(rg_min, lit, legacy), cmp_json_values_with_mode(rg_max, lit, legacy))
            else {
                return TruthValue::Unknown;
            };
            if matches!(c_max, Ordering::Less | Ordering::Equal) {
                false_tv
            } else if c_min == Ordering::Greater {
                true_tv
            } else {
                TruthValue::Unknown
            }
        }
        ExternalPredicate::Ge(_, lit) => {
            if matches!(lit, JsonValue::Null) || matches!(lit, JsonValue::Float(f) if f.is_nan()) {
                return TruthValue::AllUnknown;
            }
            let (Some(c_min), Some(c_max)) =
                (cmp_json_values_with_mode(rg_min, lit, legacy), cmp_json_values_with_mode(rg_max, lit, legacy))
            else {
                return TruthValue::Unknown;
            };
            if c_max == Ordering::Less {
                false_tv
            } else if matches!(c_min, Ordering::Greater | Ordering::Equal) {
                true_tv
            } else {
                TruthValue::Unknown
            }
        }
        ExternalPredicate::Lt(_, lit) => {
            if matches!(lit, JsonValue::Null) || matches!(lit, JsonValue::Float(f) if f.is_nan()) {
                return TruthValue::AllUnknown;
            }
            let (Some(c_min), Some(c_max)) =
                (cmp_json_values_with_mode(rg_min, lit, legacy), cmp_json_values_with_mode(rg_max, lit, legacy))
            else {
                return TruthValue::Unknown;
            };
            if matches!(c_min, Ordering::Greater | Ordering::Equal) {
                false_tv
            } else if c_max == Ordering::Less {
                true_tv
            } else {
                TruthValue::Unknown
            }
        }
        ExternalPredicate::Le(_, lit) => {
            if matches!(lit, JsonValue::Null) || matches!(lit, JsonValue::Float(f) if f.is_nan()) {
                return TruthValue::AllUnknown;
            }
            let (Some(c_min), Some(c_max)) =
                (cmp_json_values_with_mode(rg_min, lit, legacy), cmp_json_values_with_mode(rg_max, lit, legacy))
            else {
                return TruthValue::Unknown;
            };
            if c_min == Ordering::Greater {
                false_tv
            } else if matches!(c_max, Ordering::Less | Ordering::Equal) {
                true_tv
            } else {
                TruthValue::Unknown
            }
        }
        ExternalPredicate::Between(col, low, high) => {
            // Quoted bounds may be ordered differently once converted to
            // the physical column type. Only use this shortcut for like types.
            if cmp_json_values_with_mode(low, high, legacy) == Some(Ordering::Greater)
                && cmp_json_values_with_mode(rg_min, low, legacy).is_some()
                && cmp_json_values_with_mode(rg_max, high, legacy).is_some()
            {
                return false_tv;
            }
            let ge = eval_interval_predicate(
                &ExternalPredicate::Ge(col.clone(), low.clone()),
                rg_min,
                rg_max,
                no_nulls,
                min_exact,
                max_exact,
                is_float,
                legacy,
            );
            let le = eval_interval_predicate(
                &ExternalPredicate::Le(col.clone(), high.clone()),
                rg_min,
                rg_max,
                no_nulls,
                min_exact,
                max_exact,
                is_float,
                legacy,
            );
            ge.and(le)
        }
        ExternalPredicate::In(_, list) => {
            if list.is_empty() {
                return TruthValue::AllFalse;
            }
            let mut acc = TruthValue::AllFalse;
            for item in list {
                let eq_pred = ExternalPredicate::Eq(String::new(), item.clone());
                let t = eval_interval_predicate(
                    &eq_pred, rg_min, rg_max, no_nulls, min_exact, max_exact, is_float, legacy,
                );
                acc = acc.or(t);
                if acc == TruthValue::AllTrue {
                    return TruthValue::AllTrue;
                }
            }
            acc
        }
        _ => TruthValue::Unknown,
    }
}

// =============================================================================
// Section 5: Arrow Type Conversion & Fast RecordBatch Predicate Evaluation
// =============================================================================

fn format_decimal128(val: i128, scale: i8) -> String {
    if scale == 0 {
        return val.to_string();
    }
    if scale < 0 {
        return format!("{val}{}", "0".repeat((-scale) as usize));
    }
    let neg = val < 0;
    let digits = val.unsigned_abs().to_string();
    let s = scale as usize;
    if digits.len() <= s {
        format!(
            "{}0.{}{}",
            if neg { "-" } else { "" },
            "0".repeat(s - digits.len()),
            digits
        )
    } else {
        let split = digits.len() - s;
        format!(
            "{}{}.{}",
            if neg { "-" } else { "" },
            &digits[..split],
            &digits[split..]
        )
    }
}

/// Convert a single cell in any supported Apache Arrow [`Array`] into a TrajectDB [`JsonValue`],
/// accounting for decompressed cell bytes against `max_cell_bytes` (zip-bomb defense).
pub fn arrow_cell_to_json(
    array: &dyn Array,
    row_idx: usize,
    cell_bytes_acc: &mut usize,
    max_cell_bytes: usize,
) -> Result<JsonValue> {
    arrow_cell_to_json_with_mode(array, row_idx, cell_bytes_acc, max_cell_bytes, false)
}

fn arrow_cell_to_json_with_mode(
    array: &dyn Array,
    row_idx: usize,
    cell_bytes_acc: &mut usize,
    max_cell_bytes: usize,
    legacy: bool,
) -> Result<JsonValue> {
    let charge = |acc: &mut usize, delta: usize| -> Result<()> {
        *acc = acc.saturating_add(delta);
        if *acc > max_cell_bytes {
            return Err(DbError::PayloadTooLarge(format!(
                "external scan exceeded {max_cell_bytes} byte decompressed cell budget"
            )));
        }
        Ok(())
    };

    if array.is_null(row_idx) {
        charge(cell_bytes_acc, 1)?;
        return Ok(JsonValue::Null);
    }

    match array.data_type() {
        DataType::Null => {
            charge(cell_bytes_acc, 1)?;
            Ok(JsonValue::Null)
        }
        DataType::Boolean => {
            let a = array
                .as_any()
                .downcast_ref::<BooleanArray>()
                .ok_or_else(|| DbError::Codec("Arrow BooleanArray downcast failed".into()))?;
            charge(cell_bytes_acc, 1)?;
            Ok(JsonValue::Bool(a.value(row_idx)))
        }
        DataType::Int8 => {
            let a = array
                .as_any()
                .downcast_ref::<Int8Array>()
                .ok_or_else(|| DbError::Codec("Arrow Int8Array downcast failed".into()))?;
            charge(cell_bytes_acc, 1)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::Int16 => {
            let a = array
                .as_any()
                .downcast_ref::<Int16Array>()
                .ok_or_else(|| DbError::Codec("Arrow Int16Array downcast failed".into()))?;
            charge(cell_bytes_acc, 2)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::Int32 => {
            let a = array
                .as_any()
                .downcast_ref::<Int32Array>()
                .ok_or_else(|| DbError::Codec("Arrow Int32Array downcast failed".into()))?;
            charge(cell_bytes_acc, 4)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::Int64 => {
            let a = array
                .as_any()
                .downcast_ref::<Int64Array>()
                .ok_or_else(|| DbError::Codec("Arrow Int64Array downcast failed".into()))?;
            charge(cell_bytes_acc, 8)?;
            Ok(JsonValue::Int(a.value(row_idx)))
        }
        DataType::UInt8 => {
            let a = array
                .as_any()
                .downcast_ref::<UInt8Array>()
                .ok_or_else(|| DbError::Codec("Arrow UInt8Array downcast failed".into()))?;
            charge(cell_bytes_acc, 1)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::UInt16 => {
            let a = array
                .as_any()
                .downcast_ref::<UInt16Array>()
                .ok_or_else(|| DbError::Codec("Arrow UInt16Array downcast failed".into()))?;
            charge(cell_bytes_acc, 2)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::UInt32 => {
            let a = array
                .as_any()
                .downcast_ref::<UInt32Array>()
                .ok_or_else(|| DbError::Codec("Arrow UInt32Array downcast failed".into()))?;
            charge(cell_bytes_acc, 4)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::UInt64 => {
            let a = array
                .as_any()
                .downcast_ref::<UInt64Array>()
                .ok_or_else(|| DbError::Codec("Arrow UInt64Array downcast failed".into()))?;
            let v = a.value(row_idx);
            charge(cell_bytes_acc, 8)?;
            if v <= i64::MAX as u64 {
                Ok(JsonValue::Int(v as i64))
            } else {
                Ok(JsonValue::String(v.to_string()))
            }
        }
        DataType::Float16 => {
            let a = array
                .as_any()
                .downcast_ref::<Float16Array>()
                .ok_or_else(|| DbError::Codec("Arrow Float16Array downcast failed".into()))?;
            let f = a.value(row_idx).to_f64();
            charge(cell_bytes_acc, 2)?;
            Ok(if f.is_finite() {
                JsonValue::Float(f)
            } else {
                JsonValue::Null
            })
        }
        DataType::Float32 => {
            let a = array
                .as_any()
                .downcast_ref::<Float32Array>()
                .ok_or_else(|| DbError::Codec("Arrow Float32Array downcast failed".into()))?;
            let f = a.value(row_idx) as f64;
            charge(cell_bytes_acc, 4)?;
            Ok(if f.is_finite() {
                JsonValue::Float(f)
            } else {
                JsonValue::Null
            })
        }
        DataType::Float64 => {
            let a = array
                .as_any()
                .downcast_ref::<Float64Array>()
                .ok_or_else(|| DbError::Codec("Arrow Float64Array downcast failed".into()))?;
            let f = a.value(row_idx);
            charge(cell_bytes_acc, 8)?;
            Ok(if f.is_finite() {
                JsonValue::Float(f)
            } else {
                JsonValue::Null
            })
        }
        DataType::Utf8 => {
            let a = array
                .as_any()
                .downcast_ref::<StringArray>()
                .ok_or_else(|| DbError::Codec("Arrow StringArray downcast failed".into()))?;
            let s = a.value(row_idx);
            charge(cell_bytes_acc, s.len().max(1))?;
            Ok(JsonValue::String(s.to_string()))
        }
        DataType::LargeUtf8 => {
            let a = array
                .as_any()
                .downcast_ref::<LargeStringArray>()
                .ok_or_else(|| DbError::Codec("Arrow LargeStringArray downcast failed".into()))?;
            let s = a.value(row_idx);
            charge(cell_bytes_acc, s.len().max(1))?;
            Ok(JsonValue::String(s.to_string()))
        }
        DataType::Utf8View => {
            let a = array
                .as_any()
                .downcast_ref::<StringViewArray>()
                .ok_or_else(|| DbError::Codec("Arrow StringViewArray downcast failed".into()))?;
            let s = a.value(row_idx);
            charge(cell_bytes_acc, s.len().max(1))?;
            Ok(JsonValue::String(s.to_string()))
        }
        DataType::Binary => {
            let a = array
                .as_any()
                .downcast_ref::<BinaryArray>()
                .ok_or_else(|| DbError::Codec("Arrow BinaryArray downcast failed".into()))?;
            let b = a.value(row_idx);
            charge(cell_bytes_acc, b.len().max(1))?;
            Ok(JsonValue::String(base64_encode(b)))
        }
        DataType::LargeBinary => {
            let a = array
                .as_any()
                .downcast_ref::<LargeBinaryArray>()
                .ok_or_else(|| DbError::Codec("Arrow LargeBinaryArray downcast failed".into()))?;
            let b = a.value(row_idx);
            charge(cell_bytes_acc, b.len().max(1))?;
            Ok(JsonValue::String(base64_encode(b)))
        }
        DataType::BinaryView => {
            let a = array
                .as_any()
                .downcast_ref::<BinaryViewArray>()
                .ok_or_else(|| DbError::Codec("Arrow BinaryViewArray downcast failed".into()))?;
            let b = a.value(row_idx);
            charge(cell_bytes_acc, b.len().max(1))?;
            Ok(JsonValue::String(base64_encode(b)))
        }
        DataType::FixedSizeBinary(_) => {
            let a = array
                .as_any()
                .downcast_ref::<FixedSizeBinaryArray>()
                .ok_or_else(|| {
                    DbError::Codec("Arrow FixedSizeBinaryArray downcast failed".into())
                })?;
            let b = a.value(row_idx);
            charge(cell_bytes_acc, b.len().max(1))?;
            Ok(JsonValue::String(base64_encode(b)))
        }
        DataType::Timestamp(unit, _) => {
            charge(cell_bytes_acc, 8)?;
            let v = match unit {
                TimeUnit::Second => array
                    .as_any()
                    .downcast_ref::<TimestampSecondArray>()
                    .ok_or_else(|| DbError::Codec("TimestampSecondArray downcast failed".into()))?
                    .value(row_idx),
                TimeUnit::Millisecond => array
                    .as_any()
                    .downcast_ref::<TimestampMillisecondArray>()
                    .ok_or_else(|| {
                        DbError::Codec("TimestampMillisecondArray downcast failed".into())
                    })?
                    .value(row_idx),
                TimeUnit::Microsecond => array
                    .as_any()
                    .downcast_ref::<TimestampMicrosecondArray>()
                    .ok_or_else(|| {
                        DbError::Codec("TimestampMicrosecondArray downcast failed".into())
                    })?
                    .value(row_idx),
                TimeUnit::Nanosecond => array
                    .as_any()
                    .downcast_ref::<TimestampNanosecondArray>()
                    .ok_or_else(|| {
                        DbError::Codec("TimestampNanosecondArray downcast failed".into())
                    })?
                    .value(row_idx),
            };
            Ok(JsonValue::Int(v))
        }
        DataType::Date32 => {
            let a = array
                .as_any()
                .downcast_ref::<Date32Array>()
                .ok_or_else(|| DbError::Codec("Arrow Date32Array downcast failed".into()))?;
            charge(cell_bytes_acc, 4)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::Date64 => {
            let a = array
                .as_any()
                .downcast_ref::<Date64Array>()
                .ok_or_else(|| DbError::Codec("Arrow Date64Array downcast failed".into()))?;
            charge(cell_bytes_acc, 8)?;
            Ok(JsonValue::Int(a.value(row_idx)))
        }
        DataType::Time32(unit) => {
            charge(cell_bytes_acc, 4)?;
            let v = match unit {
                TimeUnit::Second => array
                    .as_any()
                    .downcast_ref::<Time32SecondArray>()
                    .ok_or_else(|| DbError::Codec("Time32SecondArray downcast failed".into()))?
                    .value(row_idx),
                TimeUnit::Millisecond => array
                    .as_any()
                    .downcast_ref::<Time32MillisecondArray>()
                    .ok_or_else(|| {
                        DbError::Codec("Time32MillisecondArray downcast failed".into())
                    })?
                    .value(row_idx),
                _ => {
                    return Err(DbError::Codec(format!(
                        "unexpected Time32 unit {unit:?}"
                    )));
                }
            };
            Ok(JsonValue::Int(v as i64))
        }
        DataType::Time64(unit) => {
            charge(cell_bytes_acc, 8)?;
            let v = match unit {
                TimeUnit::Microsecond => array
                    .as_any()
                    .downcast_ref::<Time64MicrosecondArray>()
                    .ok_or_else(|| {
                        DbError::Codec("Time64MicrosecondArray downcast failed".into())
                    })?
                    .value(row_idx),
                TimeUnit::Nanosecond => array
                    .as_any()
                    .downcast_ref::<Time64NanosecondArray>()
                    .ok_or_else(|| {
                        DbError::Codec("Time64NanosecondArray downcast failed".into())
                    })?
                    .value(row_idx),
                _ => {
                    return Err(DbError::Codec(format!(
                        "unexpected Time64 unit {unit:?}"
                    )));
                }
            };
            Ok(JsonValue::Int(v))
        }
        DataType::Decimal128(_, scale) => {
            let a = array
                .as_any()
                .downcast_ref::<Decimal128Array>()
                .ok_or_else(|| DbError::Codec("Arrow Decimal128Array downcast failed".into()))?;
            let raw = a.value(row_idx);
            if *scale == 0
                && let Ok(i) = i64::try_from(raw)
            {
                charge(cell_bytes_acc, 16)?;
                return Ok(JsonValue::Int(i));
            }
            let formatted = format_decimal128(raw, *scale);
            charge(cell_bytes_acc, formatted.len().max(16))?;
            Ok(JsonValue::String(formatted))
        }
        DataType::List(_) => {
            let a = array
                .as_any()
                .downcast_ref::<ListArray>()
                .ok_or_else(|| DbError::Codec("Arrow ListArray downcast failed".into()))?;
            let sub = a.value(row_idx);
            let mut out = Vec::with_capacity(sub.len());
            for i in 0..sub.len() {
                out.push(arrow_cell_to_json_with_mode(
                    sub.as_ref(),
                    i,
                    cell_bytes_acc,
                    max_cell_bytes,
                    legacy,
                )?);
            }
            Ok(JsonValue::Array(out))
        }
        DataType::LargeList(_) => {
            let a = array
                .as_any()
                .downcast_ref::<LargeListArray>()
                .ok_or_else(|| DbError::Codec("Arrow LargeListArray downcast failed".into()))?;
            let sub = a.value(row_idx);
            let mut out = Vec::with_capacity(sub.len());
            for i in 0..sub.len() {
                out.push(arrow_cell_to_json_with_mode(
                    sub.as_ref(),
                    i,
                    cell_bytes_acc,
                    max_cell_bytes,
                    legacy,
                )?);
            }
            Ok(JsonValue::Array(out))
        }
        DataType::FixedSizeList(_, _) => {
            let a = array
                .as_any()
                .downcast_ref::<FixedSizeListArray>()
                .ok_or_else(|| DbError::Codec("Arrow FixedSizeListArray downcast failed".into()))?;
            let sub = a.value(row_idx);
            let mut out = Vec::with_capacity(sub.len());
            for i in 0..sub.len() {
                out.push(arrow_cell_to_json_with_mode(
                    sub.as_ref(),
                    i,
                    cell_bytes_acc,
                    max_cell_bytes,
                    legacy,
                )?);
            }
            Ok(JsonValue::Array(out))
        }
        DataType::Struct(fields) => {
            let a = array
                .as_any()
                .downcast_ref::<StructArray>()
                .ok_or_else(|| DbError::Codec("Arrow StructArray downcast failed".into()))?;
            let mut m = BTreeMap::new();
            for (fi, field) in fields.iter().enumerate() {
                let val = arrow_cell_to_json_with_mode(
                    a.column(fi).as_ref(),
                    row_idx,
                    cell_bytes_acc,
                    max_cell_bytes,
                    legacy,
                )?;
                m.insert(field.name().clone(), val);
            }
            Ok(JsonValue::Object(m))
        }
        DataType::Map(_, _) if !legacy => {
            let a = array
                .as_any()
                .downcast_ref::<MapArray>()
                .ok_or_else(|| DbError::Codec("Arrow MapArray downcast failed".into()))?;
            let entries = a.value(row_idx);
            if entries.num_columns() < 2 {
                return Err(DbError::Codec(
                    "Arrow MapArray entries struct missing key/value columns".into(),
                ));
            }
            let keys = entries.column(0);
            let vals = entries.column(1);
            let mut m = BTreeMap::new();
            if entries.is_empty() {
                charge(cell_bytes_acc, 1)?;
            }
            for i in 0..entries.len() {
                if entries.is_null(i) {
                    charge(cell_bytes_acc, 1)?;
                    continue;
                }
                let key_val = arrow_cell_to_json_with_mode(
                    keys.as_ref(),
                    i,
                    cell_bytes_acc,
                    max_cell_bytes,
                    legacy,
                )?;
                let key_str = match key_val {
                    JsonValue::String(s) => s,
                    JsonValue::Int(n) => n.to_string(),
                    JsonValue::UInt(n) => n.to_string(),
                    JsonValue::Float(f) => f.to_string(),
                    JsonValue::Bool(b) => b.to_string(),
                    JsonValue::Null => "null".to_string(),
                    other => other.to_canonical_string(),
                };
                let val = arrow_cell_to_json_with_mode(
                    vals.as_ref(),
                    i,
                    cell_bytes_acc,
                    max_cell_bytes,
                    legacy,
                )?;
                m.insert(key_str, val);
            }
            Ok(JsonValue::Object(m))
        }
        other => Err(DbError::Codec(format!(
            "unsupported Arrow column data type '{other}'"
        ))),
    }
}

/// Column-name lookup for projected Arrow `RecordBatch` columns: resolves exact case first,
/// falling back to the first ASCII case-insensitive match when no exact name matches.
struct BatchColLookup {
    exact: HashMap<String, usize>,
    lower: HashMap<String, usize>,
    legacy: bool,
}

impl BatchColLookup {
    fn new(capacity: usize, legacy: bool) -> Self {
        Self {
            exact: if legacy {
                HashMap::new()
            } else {
                HashMap::with_capacity(capacity)
            },
            lower: HashMap::with_capacity(capacity),
            legacy,
        }
    }

    fn insert(&mut self, name: &str, batch_ci: usize) {
        if self.legacy {
            self.lower.insert(name.to_ascii_lowercase(), batch_ci);
        } else {
            self.exact.entry(name.to_string()).or_insert(batch_ci);
            self.lower
                .entry(name.to_ascii_lowercase())
                .or_insert(batch_ci);
        }
    }

    fn get(&self, name: &str) -> Option<usize> {
        if self.legacy {
            self.lower.get(&name.to_ascii_lowercase()).copied()
        } else {
            self.exact
                .get(name)
                .copied()
                .or_else(|| self.lower.get(&name.to_ascii_lowercase()).copied())
        }
    }
}

/// Fast zero-allocation batch-level predicate evaluation directly over Arrow arrays using exact
/// SQL 3-valued Kleene logic (`Some(true)` / `Some(false)` / `None` = UNKNOWN), keeping ONLY rows
/// where the top-level predicate evaluates to `Some(true)` (RT4-P0-9, RT4-P1-8, RT4-P1-9).
#[allow(clippy::too_many_arguments)]
fn eval_predicate_on_record_batch(
    pred: &ExternalPredicate,
    batch: &RecordBatch,
    batch_col_lookup: &BatchColLookup,
    partitions: &BTreeMap<String, JsonValue>,
    allow_hive_coercion: bool,
    cell_bytes_acc: &mut usize,
    max_cell_bytes: usize,
    legacy: bool,
) -> Result<Vec<bool>> {
    let mask_3vl = eval_predicate_on_record_batch_3vl(
        pred,
        batch,
        batch_col_lookup,
        partitions,
        allow_hive_coercion,
        cell_bytes_acc,
        max_cell_bytes,
        legacy,
    )?;
    Ok(mask_3vl.into_iter().map(|opt| opt == Some(true)).collect())
}

#[allow(clippy::too_many_arguments)]
fn eval_predicate_on_record_batch_3vl(
    pred: &ExternalPredicate,
    batch: &RecordBatch,
    batch_col_lookup: &BatchColLookup,
    partitions: &BTreeMap<String, JsonValue>,
    allow_hive_coercion: bool,
    cell_bytes_acc: &mut usize,
    max_cell_bytes: usize,
    legacy: bool,
) -> Result<Vec<Option<bool>>> {
    let n = batch.num_rows();
    match pred {
        ExternalPredicate::And(children) => {
            let mut mask = vec![Some(true); n];
            for child in children {
                let cm = eval_predicate_on_record_batch_3vl(
                    child,
                    batch,
                    batch_col_lookup,
                    partitions,
                    allow_hive_coercion,
                    cell_bytes_acc,
                    max_cell_bytes,
                    legacy,
                )?;
                let mut all_false = true;
                for i in 0..n {
                    mask[i] = kleene_and(mask[i], cm[i]);
                    if mask[i] != Some(false) {
                        all_false = false;
                    }
                }
                if all_false {
                    return Ok(mask);
                }
            }
            Ok(mask)
        }
        ExternalPredicate::Or(children) => {
            let mut mask = vec![Some(false); n];
            for child in children {
                let cm = eval_predicate_on_record_batch_3vl(
                    child,
                    batch,
                    batch_col_lookup,
                    partitions,
                    allow_hive_coercion,
                    cell_bytes_acc,
                    max_cell_bytes,
                    legacy,
                )?;
                let mut all_true = true;
                for i in 0..n {
                    mask[i] = kleene_or(mask[i], cm[i]);
                    if mask[i] != Some(true) {
                        all_true = false;
                    }
                }
                if all_true {
                    return Ok(mask);
                }
            }
            Ok(mask)
        }
        ExternalPredicate::Not(inner) => {
            let mut mask = eval_predicate_on_record_batch_3vl(
                inner,
                batch,
                batch_col_lookup,
                partitions,
                allow_hive_coercion,
                cell_bytes_acc,
                max_cell_bytes,
                legacy,
            )?;
            for b in &mut mask {
                *b = kleene_not(*b);
            }
            Ok(mask)
        }
        leaf => {
            let col_name = match leaf {
                ExternalPredicate::Eq(c, _)
                | ExternalPredicate::Ne(c, _)
                | ExternalPredicate::Gt(c, _)
                | ExternalPredicate::Ge(c, _)
                | ExternalPredicate::Lt(c, _)
                | ExternalPredicate::Le(c, _)
                | ExternalPredicate::Between(c, _, _)
                | ExternalPredicate::In(c, _)
                | ExternalPredicate::IsNull(c)
                | ExternalPredicate::IsNotNull(c) => c,
                _ => return Ok(vec![Some(true); n]),
            };
            let Some(col_idx) = batch_col_lookup.get(col_name) else {
                let (constant, is_part) = match partitions.get(col_name).or_else(|| {
                    partitions
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(col_name))
                        .map(|(_, v)| v)
                }) {
                    Some(v) => (v, allow_hive_coercion),
                    None => (&JsonValue::Null, false),
                };
                let typed = if matches!(constant, JsonValue::Int(_) | JsonValue::Float(_)) {
                    numeric_leaf(leaf)?
                } else {
                    None
                };
                let leaf = typed.as_ref().unwrap_or(leaf);
                return Ok(vec![
                    eval_predicate_on_known_value_3vl(leaf, constant, is_part, legacy);
                    n
                ]);
            };

            let array = batch.column(col_idx).as_ref();
            eval_leaf_predicate_on_arrow_array_3vl(
                leaf,
                array,
                cell_bytes_acc,
                max_cell_bytes,
                legacy,
            )
        }
    }
}

fn parse_numeric_cell(text: &str) -> Result<JsonValue> {
    crate::query::executor::parse_comparison_number(text)
        .ok_or_else(crate::query::executor::invalid_numeric_comparison)
}

/// The SQL planner may not know a Parquet column's type until the scan.
/// Normalize quoted bounds once per batch, keeping typed kernels unchanged.
fn numeric_leaf(leaf: &ExternalPredicate) -> Result<Option<ExternalPredicate>> {
    use self::ExternalPredicate as P;

    let needs_conversion = match leaf {
        P::Eq(_, v) | P::Ne(_, v) | P::Gt(_, v) | P::Ge(_, v) | P::Lt(_, v) | P::Le(_, v) => {
            matches!(v, JsonValue::String(_))
        }
        P::Between(_, lo, hi) => matches!(lo, JsonValue::String(_)) || matches!(hi, JsonValue::String(_)),
        P::In(_, list) => list.iter().any(|v| matches!(v, JsonValue::String(_))),
        _ => false,
    };
    if !needs_conversion {
        return Ok(None);
    }
    let convert = |v: &mut JsonValue| -> Result<()> {
        if let JsonValue::String(s) = v {
            *v = parse_numeric_cell(s)?;
        }
        Ok(())
    };
    let mut typed = leaf.clone();
    match &mut typed {
        P::Eq(_, v) | P::Ne(_, v) | P::Gt(_, v) | P::Ge(_, v) | P::Lt(_, v) | P::Le(_, v) => convert(v)?,
        P::Between(_, lo, hi) => {
            convert(lo)?;
            convert(hi)?;
        }
        P::In(_, list) => list.iter_mut().try_for_each(convert)?,
        _ => return Ok(None),
    }
    Ok(Some(typed))
}

/// Whether a returned row passes every `(column, value)` pair of a scan's row policy (see
/// [`ExternalScanOptions::row_policy`]). `cell(i)` returns the row's value for `columns[i]`.
/// This applies the same rule as the SQL row policy filter on the returned rows: the last
/// returned column of that exact name, or else the key in the returned `attributes` object
/// (exact name, then ASCII case), must hold a value that `rls_value_matches`.
fn row_passes_policy(
    row_policy: &[(String, String)],
    columns: &[String],
    cell: &mut dyn FnMut(usize) -> Result<JsonValue>,
) -> Result<bool> {
    for (column, value) in row_policy {
        let found = if let Some(i) = columns.iter().rposition(|c| c == column) {
            Some(cell(i)?)
        } else if let Some(i) = columns.iter().rposition(|c| c == "attributes") {
            match cell(i)? {
                JsonValue::Object(map) => map.get(column).cloned().or_else(|| {
                    map.iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(column))
                        .map(|(_, v)| v.clone())
                }),
                _ => None,
            }
        } else {
            None
        };
        if !found.is_some_and(|v| crate::query::executor::rls_value_matches(&v, value)) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Convert every bound in `pred` that a batch kernel would convert for this file's column types
/// (numeric Arrow columns and `Decimal128`), and return the first conversion error. Lets a scan
/// reject an invalid bound once per file instead of only when a batch is read.
fn validate_numeric_bounds(
    pred: &ExternalPredicate,
    arrow_schema: &Schema,
    logical_names: &[Option<String>],
) -> Result<()> {
    use self::ExternalPredicate as P;

    let leaf = match pred {
        P::And(list) | P::Or(list) => {
            return list
                .iter()
                .try_for_each(|p| validate_numeric_bounds(p, arrow_schema, logical_names));
        }
        P::Not(inner) => return validate_numeric_bounds(inner, arrow_schema, logical_names),
        P::IsNull(_) | P::IsNotNull(_) => return Ok(()),
        leaf => leaf,
    };
    let (col, bounds): (&str, Vec<&JsonValue>) = match leaf {
        P::Eq(c, v) | P::Ne(c, v) | P::Gt(c, v) | P::Ge(c, v) | P::Lt(c, v) | P::Le(c, v) => {
            (c.as_str(), vec![v])
        }
        P::Between(c, lo, hi) => (c.as_str(), vec![lo, hi]),
        P::In(c, list) => (c.as_str(), list.iter().collect()),
        _ => return Ok(()),
    };
    // Resolve the column as the row-group lookup does: exact name first, then ASCII case.
    let Some(idx) = logical_names
        .iter()
        .position(|n| n.as_deref() == Some(col))
        .or_else(|| {
            logical_names
                .iter()
                .position(|n| n.as_deref().is_some_and(|s| s.eq_ignore_ascii_case(col)))
        })
    else {
        return Ok(());
    };
    match arrow_schema.field(idx).data_type() {
        DataType::Decimal128(_, scale) => {
            for bound in bounds {
                DecimalBound::parse(bound, *scale)?;
            }
        }
        DataType::Int8
        | DataType::Int16
        | DataType::Int32
        | DataType::Int64
        | DataType::UInt8
        | DataType::UInt16
        | DataType::UInt32
        | DataType::UInt64
        | DataType::Float32
        | DataType::Float64 => {
            numeric_leaf(leaf)?;
        }
        _ => {}
    }
    Ok(())
}

/// Truncate a decimal bound to the array's scale, retaining the ordering at
/// the truncation point. Never round a Decimal128 through an f64 or round a
/// fractional bound to a value that would spuriously match an equality.
#[derive(Clone, Copy)]
struct DecimalBound(i128, Ordering);

impl DecimalBound {
    fn parse(value: &JsonValue, scale: i8) -> Result<Option<Self>> {
        let formatted;
        let text = match value {
            JsonValue::String(s) => s.trim(),
            JsonValue::Int(i) => {
                formatted = i.to_string();
                &formatted
            }
            JsonValue::Float(f) if f.is_finite() => {
                formatted = f.to_string();
                &formatted
            }
            _ => return Ok(None),
        };
        let invalid = crate::query::executor::invalid_numeric_comparison;
        crate::query::ast::Literal::parse_numeric(text).ok_or_else(invalid)?;
        let negative = text.starts_with('-');
        let unsigned = text.strip_prefix(['-', '+']).unwrap_or(text);
        let (mantissa, exponent) = match unsigned.split_once(['e', 'E']) {
            Some((m, e)) => (m, e.parse::<i32>().map_err(|_| invalid())?),
            None => (unsigned, 0),
        };
        let whole = mantissa.find('.').unwrap_or(mantissa.len());
        let point = whole as i64 + i64::from(exponent) + i64::from(scale);
        let mut raw = 0i128;
        let mut fractional = false;
        let mut digits = 0i64;
        for b in mantissa.bytes().filter(|&b| b != b'.') {
            if digits < point {
                raw = raw.saturating_mul(10).saturating_add(i128::from(b - b'0'));
            } else {
                fractional |= b != b'0';
            }
            digits += 1;
        }
        // Arrow precision is at most 38 digits. Saturation puts larger
        // magnitudes strictly outside the range of every valid cell.
        if point > digits && raw != 0 {
            raw = raw.saturating_mul(10i128.saturating_pow((point - digits).min(39) as u32));
        }
        let tie = if fractional { Ordering::Less } else { Ordering::Equal };
        Ok(Some(if negative { Self(-raw, tie.reverse()) } else { Self(raw, tie) }))
    }

    fn compare(self, raw: i128) -> Ordering {
        raw.cmp(&self.0).then(self.1)
    }
}

fn eval_decimal_predicate(
    leaf: &ExternalPredicate,
    array: &Decimal128Array,
    scale: i8,
    cell_bytes_acc: &mut usize,
    max_cell_bytes: usize,
) -> Result<Vec<Option<bool>>> {
    use self::ExternalPredicate as P;
    let bound = |v: &JsonValue| DecimalBound::parse(v, scale);
    let bounds = match leaf {
        P::Eq(_, v) | P::Ne(_, v) | P::Gt(_, v) | P::Ge(_, v) | P::Lt(_, v) | P::Le(_, v) => {
            vec![bound(v)?]
        }
        P::Between(_, lo, hi) => vec![bound(lo)?, bound(hi)?],
        P::In(_, list) => list.iter().map(bound).collect::<Result<Vec<_>>>()?,
        _ => return Err(DbError::InvalidArgument("expected decimal comparison".into())),
    };
    let mut out = Vec::with_capacity(array.len());
    for i in 0..array.len() {
        if array.is_null(i) {
            out.push(None);
            continue;
        }
        let raw = array.value(i);
        // Preserve the generic cell budget without allocating the display string.
        let digits = raw.unsigned_abs().checked_ilog10().unwrap_or(0) as usize + 1;
        let len = usize::from(raw < 0) + if scale > 0 {
            digits.max(scale as usize + 1) + 1
        } else {
            digits + scale.unsigned_abs() as usize
        };
        *cell_bytes_acc = cell_bytes_acc.saturating_add(len.max(16));
        if *cell_bytes_acc > max_cell_bytes {
            return Err(DbError::PayloadTooLarge(format!(
                "external scan exceeded {max_cell_bytes} byte decompressed cell budget"
            )));
        }
        let cmp = |idx: usize| bounds[idx].map(|b| b.compare(raw));
        out.push(match leaf {
            P::Eq(..) => cmp(0).map(|o| o.is_eq()),
            P::Ne(..) => cmp(0).map(|o| !o.is_eq()),
            P::Gt(..) => cmp(0).map(|o| o.is_gt()),
            P::Ge(..) => cmp(0).map(|o| o.is_ge()),
            P::Lt(..) => cmp(0).map(|o| o.is_lt()),
            P::Le(..) => cmp(0).map(|o| o.is_le()),
            P::Between(..) => kleene_and(cmp(0).map(|o| o.is_ge()), cmp(1).map(|o| o.is_le())),
            P::In(..) => {
                let mut hit = Some(false);
                for b in &bounds {
                    hit = kleene_or(hit, b.map(|b| b.compare(raw).is_eq()));
                    if hit == Some(true) {
                        break;
                    }
                }
                hit
            }
            _ => None,
        });
    }
    Ok(out)
}

fn eval_leaf_predicate_on_arrow_array_3vl(
    leaf: &ExternalPredicate,
    array: &dyn Array,
    cell_bytes_acc: &mut usize,
    max_cell_bytes: usize,
    legacy: bool,
) -> Result<Vec<Option<bool>>> {
    let n = array.len();
    match leaf {
        ExternalPredicate::IsNull(_) => {
            return Ok((0..n).map(|i| Some(array.is_null(i))).collect());
        }
        ExternalPredicate::IsNotNull(_) => {
            return Ok((0..n).map(|i| Some(!array.is_null(i))).collect());
        }
        ExternalPredicate::In(_, list) if list.is_empty() => {
            return Ok(vec![Some(false); n]);
        }
        _ => {}
    }

    let typed = match array.data_type() {
        DataType::Decimal128(_, scale) => {
            let decimals = array.as_any().downcast_ref::<Decimal128Array>()
                .ok_or_else(|| DbError::Codec("Arrow Decimal128Array downcast failed".into()))?;
            return eval_decimal_predicate(leaf, decimals, *scale, cell_bytes_acc, max_cell_bytes);
        }
        DataType::Int8 | DataType::Int16 | DataType::Int32 | DataType::Int64
        | DataType::UInt8 | DataType::UInt16 | DataType::UInt32 | DataType::UInt64
        | DataType::Float32 | DataType::Float64 => numeric_leaf(leaf)?,
        _ => None,
    };
    let leaf = typed.as_ref().unwrap_or(leaf);

    // Fast typed 3VL kernels for the hottest Parquet column types!
    if let Some(a) = array.as_any().downcast_ref::<Int64Array>() {
        return Ok(eval_i64_slice_pred_3vl(leaf, n, legacy, |i| {
            (!a.is_null(i)).then(|| a.value(i))
        }));
    }
    if let Some(a) = array.as_any().downcast_ref::<Int32Array>() {
        return Ok(eval_i64_slice_pred_3vl(leaf, n, legacy, |i| {
            (!a.is_null(i)).then(|| a.value(i) as i64)
        }));
    }
    if let Some(a) = array.as_any().downcast_ref::<Float64Array>() {
        return Ok(eval_f64_slice_pred_3vl(leaf, n, |i| {
            (!a.is_null(i)).then(|| a.value(i))
        }));
    }
    if let Some(a) = array.as_any().downcast_ref::<Float32Array>() {
        return Ok(eval_f64_slice_pred_3vl(leaf, n, |i| {
            (!a.is_null(i)).then(|| a.value(i) as f64)
        }));
    }
    if let Some(a) = array.as_any().downcast_ref::<StringArray>() {
        return eval_str_slice_pred_3vl(leaf, n, legacy, |i| {
            (!a.is_null(i)).then(|| a.value(i))
        });
    }
    if let Some(a) = array.as_any().downcast_ref::<LargeStringArray>() {
        return eval_str_slice_pred_3vl(leaf, n, legacy, |i| {
            (!a.is_null(i)).then(|| a.value(i))
        });
    }
    if !legacy
        && let Some(a) = array.as_any().downcast_ref::<UInt64Array>()
    {
        return Ok((0..n)
            .map(|i| {
                if a.is_null(i) {
                    None
                } else {
                    let v = a.value(i);
                    let jv = if v <= i64::MAX as u64 {
                        JsonValue::Int(v as i64)
                    } else {
                        JsonValue::UInt(v)
                    };
                    eval_predicate_on_known_value_3vl(leaf, &jv, false, legacy)
                }
            })
            .collect());
    }
    if let Some(a) = array.as_any().downcast_ref::<BooleanArray>() {
        return Ok((0..n)
            .map(|i| {
                if a.is_null(i) {
                    None
                } else {
                    eval_predicate_on_known_value_3vl(
                        leaf,
                        &JsonValue::Bool(a.value(i)),
                        false,
                        legacy,
                    )
                }
            })
            .collect());
    }

    // Generic fallback for Date32/Date64/Timestamp/UInt*/Struct/List — strictly enforcing
    // `max_cell_bytes` (RT4-P1-9: NEVER pass usize::MAX!).
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        if array.is_null(i) {
            out.push(None);
        } else {
            let v = arrow_cell_to_json_with_mode(array, i, cell_bytes_acc, max_cell_bytes, legacy)?;
            out.push(eval_predicate_on_known_value_3vl(leaf, &v, false, legacy));
        }
    }
    Ok(out)
}

fn eval_i64_slice_pred_3vl<F>(
    leaf: &ExternalPredicate,
    n: usize,
    legacy: bool,
    get: F,
) -> Vec<Option<bool>>
where
    F: Fn(usize) -> Option<i64>,
{
    let mut out = vec![None; n];
    match leaf {
        ExternalPredicate::Eq(_, JsonValue::Int(k)) => {
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = get(i).map(|v| v == *k);
            }
        }
        ExternalPredicate::Ne(_, JsonValue::Int(k)) => {
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = get(i).map(|v| v != *k);
            }
        }
        ExternalPredicate::Gt(_, JsonValue::Int(k)) => {
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = get(i).map(|v| v > *k);
            }
        }
        ExternalPredicate::Ge(_, JsonValue::Int(k)) => {
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = get(i).map(|v| v >= *k);
            }
        }
        ExternalPredicate::Lt(_, JsonValue::Int(k)) => {
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = get(i).map(|v| v < *k);
            }
        }
        ExternalPredicate::Le(_, JsonValue::Int(k)) => {
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = get(i).map(|v| v <= *k);
            }
        }
        ExternalPredicate::Between(_, JsonValue::Int(lo), JsonValue::Int(hi)) => {
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = get(i).map(|v| v >= *lo && v <= *hi);
            }
        }
        ExternalPredicate::In(_, list)
            if list.iter().all(|v| matches!(v, JsonValue::Int(_) | JsonValue::Null)) =>
        {
            let has_null = list.iter().any(|v| matches!(v, JsonValue::Null));
            let set: HashSet<i64> = list
                .iter()
                .filter_map(|v| match v {
                    JsonValue::Int(k) => Some(*k),
                    _ => None,
                })
                .collect();
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = get(i).and_then(|v| {
                    if set.contains(&v) {
                        Some(true)
                    } else if has_null {
                        None
                    } else {
                        Some(false)
                    }
                });
            }
        }
        _ => {
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = get(i)
                    .and_then(|v| {
                        eval_predicate_on_known_value_3vl(leaf, &JsonValue::Int(v), false, legacy)
                    });
            }
        }
    }
    out
}

/// Exact comparison between a float column cell `v` and a numeric literal `lit` using `cmp_i64_f64`
/// for `JsonValue::Int` (zero 53-bit float truncation!) and returning `None` on `NaN`/`Null`
/// (RT4-P1-8 & RT4-P0-9).
#[inline]
fn cmp_f64_against_literal(v: f64, lit: &JsonValue) -> Option<Ordering> {
    if v.is_nan() {
        return None;
    }
    match lit {
        JsonValue::Float(k) => {
            if k.is_nan() {
                None
            } else {
                v.partial_cmp(k)
            }
        }
        JsonValue::Int(k) => cmp_i64_f64(*k, v).map(Ordering::reverse),
        _ => None,
    }
}

fn eval_f64_slice_pred_3vl<F>(leaf: &ExternalPredicate, n: usize, get: F) -> Vec<Option<bool>>
where
    F: Fn(usize) -> Option<f64>,
{
    let mut out = vec![None; n];
    match leaf {
        ExternalPredicate::Eq(_, lit) => {
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = get(i).and_then(|v| cmp_f64_against_literal(v, lit).map(|o| o == Ordering::Equal));
            }
        }
        ExternalPredicate::Ne(_, lit) => {
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = get(i).and_then(|v| cmp_f64_against_literal(v, lit).map(|o| o != Ordering::Equal));
            }
        }
        ExternalPredicate::Gt(_, lit) => {
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = get(i).and_then(|v| cmp_f64_against_literal(v, lit).map(|o| o == Ordering::Greater));
            }
        }
        ExternalPredicate::Ge(_, lit) => {
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = get(i).and_then(|v| {
                    cmp_f64_against_literal(v, lit)
                        .map(|o| matches!(o, Ordering::Greater | Ordering::Equal))
                });
            }
        }
        ExternalPredicate::Lt(_, lit) => {
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = get(i).and_then(|v| cmp_f64_against_literal(v, lit).map(|o| o == Ordering::Less));
            }
        }
        ExternalPredicate::Le(_, lit) => {
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = get(i).and_then(|v| {
                    cmp_f64_against_literal(v, lit)
                        .map(|o| matches!(o, Ordering::Less | Ordering::Equal))
                });
            }
        }
        ExternalPredicate::Between(_, lo, hi) => {
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = get(i).and_then(|v| {
                    let ge = cmp_f64_against_literal(v, lo)
                        .map(|o| matches!(o, Ordering::Greater | Ordering::Equal));
                    let le = cmp_f64_against_literal(v, hi)
                        .map(|o| matches!(o, Ordering::Less | Ordering::Equal));
                    kleene_and(ge, le)
                });
            }
        }
        ExternalPredicate::In(_, list) => {
            if list.is_empty() {
                return vec![Some(false); n];
            }
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = get(i).and_then(|v| {
                    if v.is_nan() {
                        return None;
                    }
                    let mut acc = Some(false);
                    for item in list {
                        let eq = cmp_f64_against_literal(v, item).map(|o| o == Ordering::Equal);
                        acc = kleene_or(acc, eq);
                        if acc == Some(true) {
                            return Some(true);
                        }
                    }
                    acc
                });
            }
        }
        _ => {}
    }
    out
}

fn eval_str_slice_pred_3vl<'a, F>(
    leaf: &ExternalPredicate,
    n: usize,
    legacy: bool,
    get: F,
) -> Result<Vec<Option<bool>>>
where
    F: Fn(usize) -> Option<&'a str>,
{
    let mut out = vec![None; n];
    match leaf {
        ExternalPredicate::Eq(_, JsonValue::String(k)) => {
            let ks = k.as_str();
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = get(i).map(|v| v == ks);
            }
        }
        ExternalPredicate::Ne(_, JsonValue::String(k)) => {
            let ks = k.as_str();
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = get(i).map(|v| v != ks);
            }
        }
        ExternalPredicate::Gt(_, JsonValue::String(k)) => {
            let ks = k.as_str();
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = get(i).map(|v| v > ks);
            }
        }
        ExternalPredicate::Ge(_, JsonValue::String(k)) => {
            let ks = k.as_str();
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = get(i).map(|v| v >= ks);
            }
        }
        ExternalPredicate::Lt(_, JsonValue::String(k)) => {
            let ks = k.as_str();
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = get(i).map(|v| v < ks);
            }
        }
        ExternalPredicate::Le(_, JsonValue::String(k)) => {
            let ks = k.as_str();
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = get(i).map(|v| v <= ks);
            }
        }
        ExternalPredicate::Between(_, JsonValue::String(lo), JsonValue::String(hi)) => {
            let (ls, hs) = (lo.as_str(), hi.as_str());
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = get(i).map(|v| v >= ls && v <= hs);
            }
        }
        ExternalPredicate::In(_, list)
            if !list.iter().any(|v| matches!(v, JsonValue::Int(_) | JsonValue::Float(_))) =>
        {
            if list.is_empty() {
                return Ok(vec![Some(false); n]);
            }
            let has_unknown = list
                .iter()
                .any(|v| !matches!(v, JsonValue::String(_)));
            let set: HashSet<&str> = list
                .iter()
                .filter_map(|v| match v {
                    JsonValue::String(s) => Some(s.as_str()),
                    _ => None,
                })
                .collect();
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = get(i).and_then(|v| {
                    if set.contains(v) {
                        Some(true)
                    } else if has_unknown {
                        None
                    } else {
                        Some(false)
                    }
                });
            }
        }
        _ => {
            // Only mixed comparisons reach this branch. Keep the text/text
            // loops above, including dictionary-style membership, unchanged.
            for (i, slot) in out.iter_mut().enumerate() {
                let Some(text) = get(i) else { continue };
                let mut number = None;
                let mut cmp = |bound: &JsonValue| -> Result<Option<Ordering>> {
                    match bound {
                        JsonValue::String(s) => Ok(Some(text.cmp(s.as_str()))),
                        JsonValue::Int(_) | JsonValue::Float(_) => {
                            if number.is_none() {
                                number = Some(parse_numeric_cell(text)?);
                            }
                            Ok(number
                                .as_ref()
                                .and_then(|v| cmp_json_values_with_mode(v, bound, legacy)))
                        }
                        _ => Ok(None),
                    }
                };
                *slot = match leaf {
                    ExternalPredicate::Eq(_, k) => cmp(k)?.map(|o| o == Ordering::Equal),
                    ExternalPredicate::Ne(_, k) => cmp(k)?.map(|o| o != Ordering::Equal),
                    ExternalPredicate::Gt(_, k) => cmp(k)?.map(|o| o == Ordering::Greater),
                    ExternalPredicate::Ge(_, k) => cmp(k)?.map(|o| o != Ordering::Less),
                    ExternalPredicate::Lt(_, k) => cmp(k)?.map(|o| o == Ordering::Less),
                    ExternalPredicate::Le(_, k) => cmp(k)?.map(|o| o != Ordering::Greater),
                    ExternalPredicate::Between(_, lo, hi) => kleene_and(
                        cmp(lo)?.map(|o| o != Ordering::Less),
                        cmp(hi)?.map(|o| o != Ordering::Greater),
                    ),
                    ExternalPredicate::In(_, list) => {
                        let mut hit = Some(false);
                        for k in list {
                            hit = kleene_or(hit, cmp(k)?.map(|o| o == Ordering::Equal));
                            if hit == Some(true) { break; }
                        }
                        hit
                    }
                    _ => None,
                };
            }
        }
    }
    Ok(out)
}

// =============================================================================
// Section 6: Zero-ETL External Parquet Scanner
// =============================================================================

/// Scan options controlling column projection, predicate pushdown, and optional row limit.
#[derive(Debug, Clone, Default)]
pub struct ExternalScanOptions {
    pub projection: Option<Vec<String>>,
    pub predicate: Option<ExternalPredicate>,
    pub limit: Option<usize>,
    /// Row-level security filters as `(column, value)` pairs, applied with the same rule as the
    /// SQL row policy filter on the returned rows: a row passes a pair when its returned column of
    /// that exact name, or else the key of that name in its returned `attributes` object, holds
    /// a non-NULL value whose text equals `value`; a value of `NULL` in any case passes no row.
    /// A row that fails any pair is dropped before `predicate` is evaluated on it, so errors of
    /// the predicate never come from such a row.
    pub row_policy: Vec<(String, String)>,
}

impl ExternalScanOptions {
    pub fn full() -> Self {
        Self::default()
    }

    pub fn with_row_policy(mut self, row_policy: Vec<(String, String)>) -> Self {
        self.row_policy = row_policy;
        self
    }

    pub fn with_projection<I, S>(mut self, cols: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.projection = Some(cols.into_iter().map(Into::into).collect());
        self
    }

    pub fn with_predicate(mut self, predicate: ExternalPredicate) -> Self {
        self.predicate = Some(predicate);
        self
    }

    pub fn with_limit(mut self, limit: usize) -> Self {
        self.limit = Some(limit);
        self
    }
}

/// Exact telemetry returned from an external Parquet or Iceberg v2 scan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExternalScanStats {
    pub files_discovered: usize,
    pub files_scanned: usize,
    pub files_pruned_by_partition: usize,
    pub files_pruned_by_stats: usize,
    pub row_groups_total: usize,
    pub row_groups_pruned: usize,
    pub rows_scanned: usize,
    pub rows_emitted: usize,
    pub bytes_read: u64,
    pub delete_files_applied: usize,
    pub rows_deleted: usize,
}

/// Result of a Zero-ETL external Parquet or Iceberg v2 scan.
#[derive(Debug, Clone)]
pub struct ExternalTableResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<JsonValue>>,
    pub stats: ExternalScanStats,
}

impl ExternalTableResult {
    /// Materialize rows as ordered column-name -> `JsonValue` maps (for compatibility helpers).
    pub fn to_row_maps(&self) -> Vec<BTreeMap<String, JsonValue>> {
        self.rows
            .iter()
            .map(|r| {
                let mut m = BTreeMap::new();
                for (c, v) in self.columns.iter().zip(r.iter()) {
                    m.insert(c.clone(), v.clone());
                }
                m
            })
            .collect()
    }
}

/// Discovered Parquet file along with extracted Hive partition column values.
#[derive(Debug, Clone)]
pub enum DiscoveredParquetSource {
    Local(PathBuf),
    ObjectStore {
        scheme: ExternalScheme,
        bucket: String,
        store_key: String,
        mount: ObjectStoreMount,
    },
}

#[derive(Debug, Clone)]
pub struct DiscoveredParquetFile {
    pub display_uri: String,
    pub source: DiscoveredParquetSource,
    pub partitions: BTreeMap<String, JsonValue>,
}

/// Zero-ETL external Apache Parquet scanner with Hive partition pruning, Row-Group Min/Max
/// statistics pruning, strict `ProjectionMask::roots(...)` column projection, and fail-closed
/// sandbox & anti-DoS enforcement.
#[derive(Clone)]
pub struct ExternalParquetScanner {
    policy: ExternalAccessPolicy,
}

impl ExternalParquetScanner {
    pub fn new(policy: ExternalAccessPolicy) -> Self {
        Self { policy }
    }

    pub fn policy(&self) -> &ExternalAccessPolicy {
        &self.policy
    }

    /// Discover all `.parquet` files matching `location` (single file, directory tree, or glob
    /// pattern) with Hive partition extraction and fail-closed symlink/root-sandbox validation.
    pub fn discover_files(&self, location: &str) -> Result<Vec<DiscoveredParquetFile>> {
        let legacy = crate::cluster::apply_level::legacy_lake_reader_active();
        let (files, _) = self.discover_files_with_root(location, legacy)?;
        Ok(files)
    }

    fn discover_files_with_root(
        &self,
        location: &str,
        legacy: bool,
    ) -> Result<(Vec<DiscoveredParquetFile>, Option<PathBuf>)> {
        let resolved = self.policy.resolve_location_with_mode(location, legacy)?;
        match resolved {
            ExternalLocation::Local {
                base_path,
                glob_pattern,
                allowed_root,
            } => {
                let files = self.discover_local_files(
                    &base_path,
                    glob_pattern.as_deref(),
                    &allowed_root,
                    legacy,
                )?;
                Ok((files, Some(allowed_root)))
            }
            ExternalLocation::ObjectStore {
                scheme,
                bucket,
                prefix,
                ..
            } => {
                let files = self.discover_object_store_files(scheme, &bucket, &prefix, legacy)?;
                Ok((files, None))
            }
        }
    }

    fn discover_local_files(
        &self,
        base_path: &Path,
        glob_pattern: Option<&str>,
        allowed_root: &Path,
        legacy: bool,
    ) -> Result<Vec<DiscoveredParquetFile>> {
        let mut out = Vec::new();
        let md = fs::symlink_metadata(base_path).map_err(DbError::Io)?;
        if md.file_type().is_symlink() {
            return Err(DbError::PermissionDenied(format!(
                "refusing symlinked Parquet path '{}'",
                base_path.display()
            )));
        }

        if md.is_file() {
            if glob_pattern.is_some() {
                return Ok(out);
            }
            let rel_for_hive = base_path
                .strip_prefix(allowed_root)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| base_path.to_string_lossy().replace('\\', "/"));
            out.push(DiscoveredParquetFile {
                display_uri: crate::storage::iceberg::local_file_uri(base_path),
                source: DiscoveredParquetSource::Local(base_path.to_path_buf()),
                partitions: extract_hive_partitions_with_mode(&rel_for_hive, legacy),
            });
            return Ok(out);
        }

        let mut visited = 0usize;
        walk_local_parquet_dir(
            base_path,
            base_path,
            allowed_root,
            glob_pattern,
            0,
            &mut visited,
            legacy,
            &mut out,
        )?;
        out.sort_by(|a, b| a.display_uri.cmp(&b.display_uri));
        Ok(out)
    }

    fn discover_object_store_files(
        &self,
        scheme: ExternalScheme,
        bucket: &str,
        prefix: &str,
        legacy: bool,
    ) -> Result<Vec<DiscoveredParquetFile>> {
        let mount = self.policy.resolve_object_store(scheme, bucket)?;
        let has_glob = prefix.contains('*') || prefix.contains('?');
        let mut out = Vec::new();

        if !has_glob && prefix.ends_with(".parquet") {
            let store_key = mount.resolve_key(bucket, prefix);
            if !mount.store.exists(&store_key)? {
                return Err(DbError::NotFound(format!(
                    "external Parquet object '{}://{bucket}/{prefix}' not found",
                    scheme.as_str()
                )));
            }
            out.push(DiscoveredParquetFile {
                display_uri: format!("{}://{bucket}/{prefix}", scheme.as_str()),
                source: DiscoveredParquetSource::ObjectStore {
                    scheme,
                    bucket: bucket.to_string(),
                    store_key,
                    mount,
                },
                partitions: extract_hive_partitions_with_mode(prefix, legacy),
            });
            return Ok(out);
        }

        // Compute static list prefix up to the first wildcard segment.
        let list_logical_prefix = if has_glob {
            let idx = prefix
                .find(['*', '?'])
                .unwrap_or(prefix.len());
            let head = &prefix[..idx];
            match head.rfind('/') {
                Some(slash) => &head[..=slash],
                None => "",
            }
        } else {
            prefix
        };

        // RT4-P0-7: Always terminate directory/bucket list prefixes with `/` so `"bucket"` NEVER
        // matches `"bucket-secret/..."` and `"dir"` NEVER matches `"dir_other/..."`!
        let ensure_slash = !list_logical_prefix.is_empty();
        let store_list_prefix =
            mount.resolve_list_prefix(bucket, list_logical_prefix, ensure_slash);
        let keys = mount.store.list(&store_list_prefix)?;
        if keys.len() > MAX_DISCOVERY_ENTRIES {
            return Err(DbError::PayloadTooLarge(format!(
                "object-store discovery returned {} keys, exceeding {MAX_DISCOVERY_ENTRIES} cap",
                keys.len()
            )));
        }

        let bucket_strip_prefix = format!("{bucket}/");
        for store_key in keys {
            if !store_key.ends_with(".parquet") || store_key.contains(".tmp.") {
                continue;
            }
            // RT4-P0-7: In IncludeBucket mode, strictly skip any key NOT inside `"{bucket}/"`!
            let logical_key = match mount.key_mode {
                MountKeyMode::StripBucket => store_key.trim_start_matches('/').to_string(),
                MountKeyMode::IncludeBucket => {
                    let Some(stripped) = store_key
                        .trim_start_matches('/')
                        .strip_prefix(&bucket_strip_prefix)
                    else {
                        continue;
                    };
                    stripped.to_string()
                }
            };
            let matches = if has_glob {
                glob_match_path(prefix, &logical_key)
            } else {
                let clean_pfx = prefix.trim_end_matches('/');
                clean_pfx.is_empty()
                    || logical_key == clean_pfx
                    || logical_key.starts_with(&format!("{clean_pfx}/"))
            };
            if !matches {
                continue;
            }

            // Compute path relative to the non-glob base directory for Hive partition extraction.
            let hive_rel = if has_glob {
                let base_dir = list_logical_prefix.trim_matches('/');
                if base_dir.is_empty() {
                    logical_key.as_str()
                } else {
                    logical_key
                        .strip_prefix(&format!("{base_dir}/"))
                        .unwrap_or(&logical_key)
                }
            } else {
                let clean_pfx = prefix.trim_matches('/');
                if clean_pfx.is_empty() {
                    logical_key.as_str()
                } else {
                    logical_key
                        .strip_prefix(&format!("{clean_pfx}/"))
                        .unwrap_or(&logical_key)
                }
            };

            out.push(DiscoveredParquetFile {
                display_uri: format!("{}://{bucket}/{logical_key}", scheme.as_str()),
                source: DiscoveredParquetSource::ObjectStore {
                    scheme,
                    bucket: bucket.to_string(),
                    store_key,
                    mount: mount.clone(),
                },
                partitions: extract_hive_partitions_with_mode(hive_rel, legacy),
            });
        }
        out.sort_by(|a, b| a.display_uri.cmp(&b.display_uri));
        Ok(out)
    }

    /// Execute a Zero-ETL external Parquet scan with Hive partition pruning, Row-Group Min/Max
    /// statistics pruning, and strict `ProjectionMask::roots(...)` column projection.
    pub fn scan(
        &self,
        location: &str,
        options: &ExternalScanOptions,
    ) -> Result<ExternalTableResult> {
        let legacy = crate::cluster::apply_level::legacy_lake_reader_active();
        let (discovered, local_allowed_root) = self.discover_files_with_root(location, legacy)?;
        let mut stats = ExternalScanStats {
            files_discovered: discovered.len(),
            ..Default::default()
        };

        // Step 1: Partition pruning BEFORE reading any Parquet file footer!
        let mut surviving_files = Vec::with_capacity(discovered.len());
        let first_discovered = discovered.first().cloned();
        let mut all_discovered_partition_cols: Vec<String> = Vec::new();
        for file in discovered {
            for pk in file.partitions.keys() {
                if !all_discovered_partition_cols
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(pk))
                {
                    all_discovered_partition_cols.push(pk.clone());
                }
            }
            if let Some(ref pred) = options.predicate
                && eval_predicate_on_partitions(pred, &file.partitions, true, legacy).can_prune()
            {
                stats.files_pruned_by_partition += 1;
                continue;
            }
            surviving_files.push(file);
        }

        if surviving_files.len() > self.policy.max_files_per_scan {
            return Err(DbError::PayloadTooLarge(format!(
                "external Parquet scan matched {} files, exceeding max_files_per_scan ({})",
                surviving_files.len(),
                self.policy.max_files_per_scan
            )));
        }

        if surviving_files.is_empty() {
            // RT4-P1-10: When all files prune by partition with `projection == None`, read ONLY
            // the first discovered file's Parquet footer schema + discovered partition column names
            // so `LEFT JOIN` / `SELECT *` preserves full schema without scanning data pages!
            let columns = if let Some(ref proj) = options.projection {
                proj.clone()
            } else if let Some(ref first_file) = first_discovered {
                let mut cols = read_parquet_footer_schema_columns(
                    first_file,
                    local_allowed_root.as_deref(),
                    &self.policy,
                )?;
                for pk in &all_discovered_partition_cols {
                    if !cols.iter().any(|c| c.eq_ignore_ascii_case(pk)) {
                        cols.push(pk.clone());
                    }
                }
                cols
            } else {
                Vec::new()
            };
            return Ok(ExternalTableResult {
                columns,
                rows: Vec::new(),
                stats,
            });
        }

        let bytes_counter = Arc::new(AtomicU64::new(0));
        let mut cell_bytes_acc = 0usize;
        let mut output_columns: Vec<String> = Vec::new();
        let mut all_rows: Vec<Vec<JsonValue>> = Vec::new();

        for file in surviving_files {
            if let Some(lim) = options.limit
                && all_rows.len() >= lim
            {
                break;
            }
            match file.source {
                DiscoveredParquetSource::Local(path) => {
                    let root = local_allowed_root.as_deref().ok_or_else(|| {
                        DbError::PermissionDenied(
                            "local Parquet scan missing canonical allowed_local_root".into(),
                        )
                    })?;
                    let f = open_regular_file_under_root(root, &path)?;
                    let file_len = f.metadata().map_err(DbError::Io)?.len();
                    if file_len > self.policy.max_single_file_bytes {
                        return Err(DbError::PayloadTooLarge(format!(
                            "external Parquet file '{}' size {file_len} bytes exceeds max_single_file_bytes ({})",
                            path.display(),
                            self.policy.max_single_file_bytes
                        )));
                    }
                    let reader = CountingFileChunkReader::new(
                        f,
                        file_len,
                        Arc::clone(&bytes_counter),
                        self.policy.max_scan_bytes,
                    );
                    scan_parquet_chunk_reader(
                        reader,
                        &file.partitions,
                        true,
                        None,
                        None,
                        &[],
                        options,
                        &self.policy,
                        &mut output_columns,
                        &mut all_rows,
                        &mut stats,
                        &mut cell_bytes_acc,
                        legacy,
                    )?;
                }
                DiscoveredParquetSource::ObjectStore {
                    store_key, mount, ..
                } => {
                    // RT4-P0-12: Probe exact length via `head_size` and use lazy byte-range reads
                    // (`ObjectStoreRangeChunkReader`) or `get_bounded`, so production S3/GCS NEVER
                    // fail with HTTP 206 length mismatch on files smaller than max_single_file_bytes!
                    if let Some(file_len) = mount.store.head_size(&store_key)? {
                        if file_len > self.policy.max_single_file_bytes {
                            return Err(DbError::PayloadTooLarge(format!(
                                "remote Parquet file '{store_key}' size {file_len} exceeds max_single_file_bytes ({})",
                                self.policy.max_single_file_bytes
                            )));
                        }
                        let range_reader = ObjectStoreRangeChunkReader::new(
                            Arc::clone(&mount.store),
                            store_key,
                            file_len,
                            Arc::clone(&bytes_counter),
                            self.policy.max_scan_bytes,
                        );
                        scan_parquet_chunk_reader(
                            range_reader,
                            &file.partitions,
                            true,
                            None,
                            None,
                            &[],
                            options,
                            &self.policy,
                            &mut output_columns,
                            &mut all_rows,
                            &mut stats,
                            &mut cell_bytes_acc,
                            legacy,
                        )?;
                    } else {
                        let remaining_budget = self
                            .policy
                            .max_scan_bytes
                            .saturating_sub(bytes_counter.load(AtomicOrdering::Relaxed))
                            .min(self.policy.max_single_file_bytes);
                        let raw = mount.store.get_bounded(&store_key, remaining_budget)?;
                        if (raw.len() as u64) > self.policy.max_single_file_bytes {
                            return Err(DbError::PayloadTooLarge(format!(
                                "remote Parquet file '{store_key}' exceeds max_single_file_bytes ({})",
                                self.policy.max_single_file_bytes
                            )));
                        }
                        charge_scan_bytes(
                            &bytes_counter,
                            raw.len() as u64,
                            self.policy.max_scan_bytes,
                        )?;
                        scan_parquet_chunk_reader(
                            Bytes::from(raw),
                            &file.partitions,
                            true,
                            None,
                            None,
                            &[],
                            options,
                            &self.policy,
                            &mut output_columns,
                            &mut all_rows,
                            &mut stats,
                            &mut cell_bytes_acc,
                            legacy,
                        )?;
                    }
                }
            }
        }

        stats.bytes_read = bytes_counter.load(AtomicOrdering::Relaxed);
        stats.rows_emitted = all_rows.len();
        if output_columns.is_empty()
            && let Some(ref proj) = options.projection
        {
            output_columns = proj.clone();
        }
        Ok(ExternalTableResult {
            columns: output_columns,
            rows: all_rows,
            stats,
        })
    }

    /// Convenience helper accepting projection and predicate directly.
    pub fn scan_with(
        &self,
        location: &str,
        projection: Option<&[String]>,
        predicate: Option<&ExternalPredicate>,
    ) -> Result<ExternalTableResult> {
        let opts = ExternalScanOptions {
            projection: projection.map(<[String]>::to_vec),
            predicate: predicate.cloned(),
            limit: None,
            row_policy: Vec::new(),
        };
        self.scan(location, &opts)
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_local_parquet_dir(
    base_dir: &Path,
    cur_dir: &Path,
    allowed_root: &Path,
    glob_pattern: Option<&str>,
    depth: usize,
    visited: &mut usize,
    legacy: bool,
    out: &mut Vec<DiscoveredParquetFile>,
) -> Result<()> {
    if depth > MAX_LOCAL_DIR_WALK_DEPTH {
        return Err(DbError::PayloadTooLarge(format!(
            "external directory depth exceeded limit ({MAX_LOCAL_DIR_WALK_DEPTH})"
        )));
    }
    for entry_res in fs::read_dir(cur_dir).map_err(DbError::Io)? {
        *visited += 1;
        if *visited > MAX_DISCOVERY_ENTRIES {
            return Err(DbError::PayloadTooLarge(format!(
                "external directory discovery exceeded {MAX_DISCOVERY_ENTRIES} entries cap"
            )));
        }
        let entry = entry_res.map_err(DbError::Io)?;
        let path = entry.path();
        let md = fs::symlink_metadata(&path).map_err(DbError::Io)?;
        if md.file_type().is_symlink() {
            return Err(DbError::PermissionDenied(format!(
                "refusing symlink '{}' encountered while scanning external directory",
                path.display()
            )));
        }
        let canon = fs::canonicalize(&path).map_err(DbError::Io)?;
        if !canon.starts_with(allowed_root) {
            return Err(DbError::PermissionDenied(format!(
                "discovered path '{}' escapes allowed_local_root '{}'",
                path.display(),
                allowed_root.display()
            )));
        }
        if md.is_dir() {
            let fname = entry.file_name();
            if let Some(s) = fname.to_str()
                && s.starts_with('.')
            {
                continue;
            }
            walk_local_parquet_dir(
                base_dir,
                &canon,
                allowed_root,
                glob_pattern,
                depth + 1,
                visited,
                legacy,
                out,
            )?;
        } else if md.is_file() {
            let fname = entry.file_name().to_string_lossy().into_owned();
            if fname.starts_with('.') || fname.contains(".tmp.") || !fname.ends_with(".parquet") {
                continue;
            }
            let rel = canon
                .strip_prefix(base_dir)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| fname.clone());
            if let Some(pat) = glob_pattern
                && !glob_match_path(pat, &rel)
            {
                continue;
            }
            out.push(DiscoveredParquetFile {
                display_uri: crate::storage::iceberg::local_file_uri(&canon),
                source: DiscoveredParquetSource::Local(canon),
                partitions: extract_hive_partitions_with_mode(&rel, legacy),
            });
        }
    }
    Ok(())
}

/// RT4-P1-10: Read ONLY the Parquet footer schema of `file` (no data pages read!) to preserve
/// output columns when all files are pruned by Hive partition predicates.
fn read_parquet_footer_schema_columns(
    file: &DiscoveredParquetFile,
    local_allowed_root: Option<&Path>,
    policy: &ExternalAccessPolicy,
) -> Result<Vec<String>> {
    let footer_counter = Arc::new(AtomicU64::new(0));
    let arrow_schema = match &file.source {
        DiscoveredParquetSource::Local(path) => {
            let root = local_allowed_root.ok_or_else(|| {
                DbError::PermissionDenied(
                    "local Parquet footer inspection missing canonical allowed_local_root".into(),
                )
            })?;
            let f = open_regular_file_under_root(root, path)?;
            let file_len = f.metadata().map_err(DbError::Io)?.len();
            if file_len > policy.max_single_file_bytes {
                return Err(DbError::PayloadTooLarge(format!(
                    "external Parquet file '{}' size {file_len} bytes exceeds max_single_file_bytes ({})",
                    path.display(),
                    policy.max_single_file_bytes
                )));
            }
            let reader =
                CountingFileChunkReader::new(f, file_len, footer_counter, policy.max_scan_bytes);
            ParquetRecordBatchReaderBuilder::try_new(reader)
                .map_err(|e| map_parquet_err(e, "Parquet footer open failed"))?
                .schema()
                .clone()
        }
        DiscoveredParquetSource::ObjectStore {
            store_key, mount, ..
        } => {
            if let Some(file_len) = mount.store.head_size(store_key)? {
                if file_len > policy.max_single_file_bytes {
                    return Err(DbError::PayloadTooLarge(format!(
                        "remote Parquet file '{store_key}' size {file_len} exceeds max_single_file_bytes ({})",
                        policy.max_single_file_bytes
                    )));
                }
                let range_reader = ObjectStoreRangeChunkReader::new(
                    Arc::clone(&mount.store),
                    store_key.clone(),
                    file_len,
                    footer_counter,
                    policy.max_scan_bytes,
                );
                ParquetRecordBatchReaderBuilder::try_new(range_reader)
                    .map_err(|e| map_parquet_err(e, "Parquet footer open failed"))?
                    .schema()
                    .clone()
            } else {
                let cap = policy.max_scan_bytes.min(policy.max_single_file_bytes);
                let raw = mount.store.get_bounded(store_key, cap)?;
                ParquetRecordBatchReaderBuilder::try_new(Bytes::from(raw))
                    .map_err(|e| map_parquet_err(e, "Parquet footer open failed"))?
                    .schema()
                    .clone()
            }
        }
    };
    Ok(arrow_schema
        .fields()
        .iter()
        .map(|f| f.name().clone())
        .collect())
}

// =============================================================================
// Shared Core Parquet File Scanner (Row-Group Pruning + Projection + Iceberg Deletes)
// =============================================================================

/// Hashable canonical scalar key for Iceberg v2 Equality Deletes & Federated Hash Joins.
/// RT4-P0-11: Keeps `NaN`, `+Inf`, and `-Inf` strictly distinct from `Null`!
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum CanonicalScalarKey {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    FloatBits(u64),
    FloatNaN,
    FloatPosInf,
    FloatNegInf,
    Str(String),
    Json(String),
}

/// Exact canonical numeric key (`(-1)^neg * digits * 10^exp10`) for cross-type equijoins
/// across `Int`, `UInt` above `i64::MAX`, finite `Float`, Parquet `Decimal128` display text,
/// and Hive numeric partition strings.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ExactNumericJoinKey {
    neg: bool,
    digits: String,
    exp10: i32,
}

impl ExactNumericJoinKey {
    fn parse_str(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
            (true, r)
        } else if let Some(r) = s.strip_prefix('+') {
            (false, r)
        } else {
            (false, s)
        };
        if rest.is_empty() {
            return None;
        }
        let (mantissa, exp_base) = match rest.split_once(['e', 'E']) {
            Some((m, e)) => {
                let parsed_e = e.parse::<i32>().ok()?;
                (m, parsed_e)
            }
            None => (rest, 0i32),
        };
        let (int_part, frac_part) = match mantissa.split_once('.') {
            Some((i, f)) => {
                if f.contains('.') {
                    return None;
                }
                (i, f)
            }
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
        let frac_len = i32::try_from(frac_part.len()).ok()?;
        let mut exp10 = exp_base.checked_sub(frac_len)?;
        let mut combined = String::with_capacity(int_part.len() + frac_part.len());
        combined.push_str(int_part);
        combined.push_str(frac_part);
        let trimmed_lead = combined.trim_start_matches('0');
        if trimmed_lead.is_empty() {
            return Some(Self {
                neg: false,
                digits: "0".to_string(),
                exp10: 0,
            });
        }
        let trimmed = trimmed_lead.trim_end_matches('0');
        let trailing_zeros = i32::try_from(trimmed_lead.len() - trimmed.len()).ok()?;
        exp10 = exp10.checked_add(trailing_zeros)?;
        Some(Self {
            neg,
            digits: trimmed.to_string(),
            exp10,
        })
    }

    fn from_json(v: &JsonValue) -> Option<Self> {
        match v {
            JsonValue::Int(i) => Self::parse_str(&i.to_string()),
            JsonValue::UInt(u) => Self::parse_str(&u.to_string()),
            JsonValue::Float(f) if f.is_finite() => Self::parse_str(&f.to_string()),
            JsonValue::String(s) => Self::parse_str(s),
            _ => None,
        }
    }
}

impl CanonicalScalarKey {
    fn from_f64(f: f64) -> Self {
        if f.is_nan() {
            return Self::FloatNaN;
        }
        if f == f64::INFINITY {
            return Self::FloatPosInf;
        }
        if f == f64::NEG_INFINITY {
            return Self::FloatNegInf;
        }
        if f.is_finite()
            && f.fract() == 0.0
            && (-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(&f)
        {
            let iv = f as i64;
            if (iv as f64) == f {
                return Self::Int(iv);
            }
        }
        let bits = if f == 0.0 {
            0.0f64.to_bits()
        } else {
            f.to_bits()
        };
        Self::FloatBits(bits)
    }

    fn from_json(v: &JsonValue) -> Self {
        Self::from_json_with_mode(v, false)
    }

    fn from_json_with_mode(v: &JsonValue, legacy: bool) -> Self {
        match v {
            JsonValue::Null => Self::Null,
            JsonValue::Bool(b) => Self::Bool(*b),
            JsonValue::Int(i) => Self::Int(*i),
            JsonValue::UInt(u) if !legacy => {
                if *u <= i64::MAX as u64 {
                    Self::Int(*u as i64)
                } else {
                    Self::UInt(*u)
                }
            }
            JsonValue::Float(f) => Self::from_f64(*f),
            JsonValue::String(s) => Self::Str(s.clone()),
            other => Self::Json(other.to_canonical_string()),
        }
    }

    /// Extract a canonical scalar key directly from an Arrow array cell, preserving `NaN`,
    /// `+Inf`, and `-Inf` as distinct from `Null` (RT4-P0-11) while enforcing `max_cell_bytes`
    /// (RT4-P1-9).
    fn from_arrow_cell_with_mode(
        array: &dyn Array,
        row_idx: usize,
        cell_bytes_acc: &mut usize,
        max_cell_bytes: usize,
        legacy: bool,
    ) -> Result<Self> {
        let charge = |acc: &mut usize, delta: usize| -> Result<()> {
            *acc = acc.saturating_add(delta);
            if *acc > max_cell_bytes {
                return Err(DbError::PayloadTooLarge(format!(
                    "external scan exceeded {max_cell_bytes} byte decompressed cell budget"
                )));
            }
            Ok(())
        };
        if array.is_null(row_idx) {
            charge(cell_bytes_acc, 1)?;
            return Ok(Self::Null);
        }
        match array.data_type() {
            DataType::UInt64 if !legacy => {
                let a = array
                    .as_any()
                    .downcast_ref::<UInt64Array>()
                    .ok_or_else(|| DbError::Codec("Arrow UInt64Array downcast failed".into()))?;
                charge(cell_bytes_acc, 8)?;
                let v = a.value(row_idx);
                if v <= i64::MAX as u64 {
                    Ok(Self::Int(v as i64))
                } else {
                    Ok(Self::UInt(v))
                }
            }
            DataType::Float16 => {
                let a = array
                    .as_any()
                    .downcast_ref::<Float16Array>()
                    .ok_or_else(|| DbError::Codec("Arrow Float16Array downcast failed".into()))?;
                charge(cell_bytes_acc, 2)?;
                Ok(Self::from_f64(a.value(row_idx).to_f64()))
            }
            DataType::Float32 => {
                let a = array
                    .as_any()
                    .downcast_ref::<Float32Array>()
                    .ok_or_else(|| DbError::Codec("Arrow Float32Array downcast failed".into()))?;
                charge(cell_bytes_acc, 4)?;
                Ok(Self::from_f64(a.value(row_idx) as f64))
            }
            DataType::Float64 => {
                let a = array
                    .as_any()
                    .downcast_ref::<Float64Array>()
                    .ok_or_else(|| DbError::Codec("Arrow Float64Array downcast failed".into()))?;
                charge(cell_bytes_acc, 8)?;
                Ok(Self::from_f64(a.value(row_idx)))
            }
            _ => {
                let v = arrow_cell_to_json_with_mode(
                    array,
                    row_idx,
                    cell_bytes_acc,
                    max_cell_bytes,
                    legacy,
                )?;
                Ok(Self::from_json_with_mode(&v, legacy))
            }
        }
    }
}

struct ActiveEqualityDeleteSet {
    key_columns: Vec<String>,
    deleted_keys: HashSet<Vec<CanonicalScalarKey>>,
}

fn extract_parquet_root_field_ids(
    arrow_schema: &Schema,
    pq_schema: &SchemaDescriptor,
) -> Vec<Option<i32>> {
    let pq_root_fields = pq_schema.root_schema().get_fields();
    arrow_schema
        .fields()
        .iter()
        .enumerate()
        .map(|(idx, f)| {
            f.metadata()
                .get(PARQUET_FIELD_ID_META_KEY)
                .and_then(|s| s.parse::<i32>().ok())
                .or_else(|| {
                    pq_root_fields.get(idx).and_then(|pf| {
                        let bi = pf.get_basic_info();
                        if bi.has_id() {
                            Some(bi.id())
                        } else {
                            None
                        }
                    })
                })
        })
        .collect()
}

/// Core single-file Parquet reader shared by [`ExternalParquetScanner`] and
/// [`ExternalIcebergScanner`]:
/// 1. Reads ONLY the Parquet footer metadata.
/// 2. Evaluates `options.predicate` over every Row Group's Min/Max Statistics (`with_row_groups`).
/// 3. Computes minimal `ProjectionMask::roots(...)` covering output columns + predicate columns
///    (only if needed!) + active Iceberg equality-delete key columns.
/// 4. Streams RecordBatches, tracking EXACT 0-based file row positions even across pruned row
///    groups so Iceberg Position Deletes (`content = 1`) remain 100% exact!
/// 5. Filters batches directly on typed Arrow columns before allocating `JsonValue` cells!
#[allow(clippy::too_many_arguments)]
fn scan_parquet_chunk_reader<R: ChunkReader + 'static>(
    reader: R,
    partitions: &BTreeMap<String, JsonValue>,
    allow_hive_coercion: bool,
    field_id_to_name: Option<&HashMap<i32, String>>,
    applicable_pos_deletes: Option<&[&HashSet<i64>]>,
    applicable_eq_deletes: &[&ActiveEqualityDeleteSet],
    options: &ExternalScanOptions,
    policy: &ExternalAccessPolicy,
    output_columns: &mut Vec<String>,
    all_rows: &mut Vec<Vec<JsonValue>>,
    stats: &mut ExternalScanStats,
    cell_bytes_acc: &mut usize,
    legacy: bool,
) -> Result<()> {
    let mut builder = ParquetRecordBatchReaderBuilder::try_new(reader)
        .map_err(|e| map_parquet_err(e, "Parquet footer open failed"))?;

    let metadata = builder.metadata().clone();
    let num_rgs = metadata.num_row_groups();
    stats.row_groups_total += num_rgs;

    let arrow_schema = builder.schema().clone();
    let pq_schema = builder.parquet_schema().clone();
    let pq_field_ids = extract_parquet_root_field_ids(&arrow_schema, &pq_schema);
    let root_leaf_indices = map_root_fields_to_primitive_leaf_indices(&pq_schema);
    let root_leaf_ranges = map_root_fields_to_leaf_ranges(&pq_schema);

    // Resolve logical column names via Iceberg `PARQUET:field_id` first, then physical name.
    let logical_names: Vec<Option<String>> = arrow_schema
        .fields()
        .iter()
        .enumerate()
        .map(|(idx, f)| {
            if let Some(id_map) = field_id_to_name
                && !id_map.is_empty()
                && let Some(fid) = pq_field_ids.get(idx).copied().flatten()
            {
                return id_map.get(&fid).cloned();
            }
            Some(f.name().clone())
        })
        .collect();

    // Check every bound the predicate compares with a numeric column of this file once, before
    // any row group is pruned or read, so an invalid bound (SQLSTATE 22P02) fails whether or not
    // any row is read or visible to the caller. Replicated apply keeps the earlier behaviour, in
    // which only a batch that is read checks its bounds.
    if let Some(ref pred) = options.predicate
        && !(crate::engine::in_replicated_apply()
            || crate::cluster::multi_raft::current_raft_apply_entry().is_some())
    {
        validate_numeric_bounds(pred, &arrow_schema, &logical_names)?;
    }

    // Precompute exact 0-based file row offsets of every row group for Position Delete accuracy.
    let mut rg_start_positions = Vec::with_capacity(num_rgs);
    let mut rg_row_counts = Vec::with_capacity(num_rgs);
    let mut file_row_offset = 0i64;
    for rg in metadata.row_groups() {
        let cnt = rg.num_rows().max(0);
        rg_start_positions.push(file_row_offset);
        rg_row_counts.push(cnt);
        file_row_offset = file_row_offset.saturating_add(cnt);
    }

    // Step 1: Row-Group Min/Max Statistics Pruning!
    let mut surviving_rgs = Vec::with_capacity(num_rgs);
    let mut all_surviving_certain_true = true;
    for (rg_idx, &rg_rows) in rg_row_counts.iter().enumerate() {
        if rg_rows == 0 {
            stats.row_groups_pruned += 1;
            continue;
        }
        if let Some(ref pred) = options.predicate {
            let lookup = RowGroupColumnLookup {
                rg: metadata.row_group(rg_idx),
                arrow_schema: &arrow_schema,
                logical_names: &logical_names,
                root_leaf_indices: &root_leaf_indices,
                partitions,
                allow_hive_coercion,
                legacy,
            };
            let tv = eval_predicate_on_row_group(pred, &lookup);
            if tv.can_prune() {
                stats.row_groups_pruned += 1;
                continue;
            }
            if tv != TruthValue::AllTrue {
                all_surviving_certain_true = false;
            }
            surviving_rgs.push(rg_idx);
        } else {
            surviving_rgs.push(rg_idx);
        }
    }

    // Establish output column order from the Parquet footer even if all row groups prune out.
    if output_columns.is_empty() {
        if let Some(ref proj) = options.projection {
            for wanted in proj {
                let resolved = if legacy {
                    logical_names
                        .iter()
                        .filter_map(|o| o.as_deref())
                        .find(|n| n.eq_ignore_ascii_case(wanted))
                        .map(str::to_string)
                        .or_else(|| {
                            partitions
                                .keys()
                                .find(|k| k.eq_ignore_ascii_case(wanted))
                                .cloned()
                        })
                } else {
                    logical_names
                        .iter()
                        .filter_map(|o| o.as_deref())
                        .find(|n| *n == wanted.as_str())
                        .or_else(|| {
                            logical_names
                                .iter()
                                .filter_map(|o| o.as_deref())
                                .find(|n| n.eq_ignore_ascii_case(wanted))
                        })
                        .map(str::to_string)
                        .or_else(|| {
                            partitions
                                .keys()
                                .find(|k| k.as_str() == wanted.as_str())
                                .or_else(|| {
                                    partitions
                                        .keys()
                                        .find(|k| k.eq_ignore_ascii_case(wanted))
                                })
                                .cloned()
                        })
                };
                match resolved {
                    Some(name) => output_columns.push(name),
                    None if field_id_to_name.is_some() => {
                        // Iceberg schema evolution: column may be absent in older data files.
                        output_columns.push(wanted.clone());
                    }
                    None => {
                        return Err(DbError::InvalidArgument(format!(
                            "projected column '{wanted}' not found in Parquet schema or partition columns"
                        )));
                    }
                }
            }
        } else {
            for name in logical_names.iter().flatten() {
                output_columns.push(name.clone());
            }
            for pk in partitions.keys() {
                if !output_columns.iter().any(|c| c.eq_ignore_ascii_case(pk)) {
                    output_columns.push(pk.clone());
                }
            }
        }
    }

    if surviving_rgs.is_empty() {
        stats.files_pruned_by_stats += 1;
        return Ok(());
    }
    stats.files_scanned += 1;

    let need_row_predicate = options.predicate.is_some() && !all_surviving_certain_true;

    if output_columns.is_empty() {
        return Ok(());
    }

    // Helper: find physical root column index by case-insensitive logical name.
    let find_root_idx = |wanted: &str| -> Option<usize> {
        logical_names
            .iter()
            .enumerate()
            .find_map(|(i, o)| o.as_deref().filter(|n| *n == wanted).map(|_| i))
            .or_else(|| {
                logical_names.iter().enumerate().find_map(|(i, o)| {
                    o.as_deref()
                        .filter(|n| n.eq_ignore_ascii_case(wanted))
                        .map(|_| i)
                })
            })
    };

    // Step 3: Build minimal set of physical root column indices to project via ProjectionMask!
    let mut needed_root_indices: Vec<usize> = Vec::new();
    let mut add_needed = |name: &str| {
        if let Some(idx) = find_root_idx(name)
            && !needed_root_indices.contains(&idx)
        {
            needed_root_indices.push(idx);
        }
    };

    for col in output_columns.iter() {
        add_needed(col);
    }
    if need_row_predicate
        && let Some(ref pred) = options.predicate
    {
        let mut pred_cols = Vec::new();
        pred.referenced_columns_with_mode(&mut pred_cols, legacy);
        for pc in &pred_cols {
            add_needed(pc);
        }
    }
    for eq in applicable_eq_deletes {
        for kc in &eq.key_columns {
            add_needed(kc);
        }
    }
    needed_root_indices.sort_unstable();
    needed_root_indices.dedup();

    let has_pos_deletes = applicable_pos_deletes.is_some_and(|s| !s.is_empty());

    // Fast path: 0 physical columns needed (e.g. querying ONLY Hive partition columns!)
    if needed_root_indices.is_empty() && !need_row_predicate && applicable_eq_deletes.is_empty() {
        let mut const_row = Vec::with_capacity(output_columns.len());
        for col in output_columns.iter() {
            let val = partitions
                .get(col)
                .or_else(|| {
                    partitions
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(col))
                        .map(|(_, v)| v)
                })
                .cloned()
                .unwrap_or(JsonValue::Null);
            const_row.push(val);
        }
        // Every row of this file returns the same constants, so the row policy is checked once.
        if !options.row_policy.is_empty()
            && !row_passes_policy(
                &options.row_policy,
                output_columns.as_slice(),
                &mut |i: usize| -> Result<JsonValue> { Ok(const_row[i].clone()) },
            )?
        {
            return Ok(());
        }
        for &rg_idx in &surviving_rgs {
            let start = rg_start_positions[rg_idx];
            let count = rg_row_counts[rg_idx];
            for offset in 0..count {
                if let Some(lim) = options.limit
                    && all_rows.len() >= lim
                {
                    return Ok(());
                }
                stats.rows_scanned += 1;
                let file_pos = start + offset;
                if let Some(pos_sets) = applicable_pos_deletes
                    && pos_sets.iter().any(|s| s.contains(&file_pos))
                {
                    stats.rows_deleted += 1;
                    continue;
                }
                if all_rows.len() >= policy.max_rows_per_scan {
                    return Err(DbError::PayloadTooLarge(format!(
                        "external scan exceeded max_rows_per_scan ({})",
                        policy.max_rows_per_scan
                    )));
                }
                *cell_bytes_acc = cell_bytes_acc.saturating_add(const_row.len().max(1));
                if *cell_bytes_acc > policy.max_cell_bytes {
                    return Err(DbError::PayloadTooLarge(format!(
                        "external scan exceeded max_cell_bytes ({})",
                        policy.max_cell_bytes
                    )));
                }
                all_rows.push(const_row.clone());
            }
        }
        return Ok(());
    }

    // Apply strict ProjectionMask::roots(...) AND surviving row groups!
    let mask = ProjectionMask::roots(&pq_schema, needed_root_indices.clone());
    builder = builder
        .with_projection(mask)
        .with_row_groups(surviving_rgs.clone());

    // Map logical column name -> batch column index (exact case first, ASCII case fallback).
    let mut batch_col_lookup = BatchColLookup::new(needed_root_indices.len(), legacy);
    for (batch_ci, &root_idx) in needed_root_indices.iter().enumerate() {
        if let Some(ref lname) = logical_names[root_idx] {
            batch_col_lookup.insert(lname, batch_ci);
        }
    }

    // Pre-plan output column sources (Physical batch col idx OR Hive partition constant OR Null).
    enum OutColPlan {
        BatchCol(usize),
        Constant(JsonValue),
    }
    let out_plans: Vec<OutColPlan> = output_columns
        .iter()
        .map(|col| {
            if let Some(bci) = batch_col_lookup.get(col) {
                OutColPlan::BatchCol(bci)
            } else if let Some(pv) = partitions.get(col).or_else(|| {
                partitions
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(col))
                    .map(|(_, v)| v)
            }) {
                OutColPlan::Constant(pv.clone())
            } else {
                OutColPlan::Constant(JsonValue::Null)
            }
        })
        .collect();

    // Pre-plan equality delete column lookups, grouped by distinct key-column signature so each
    // surviving row extracts each key tuple at most once even across dozens of delete files.
    struct EqDeleteKeyGroup<'a> {
        col_indices: Vec<Option<usize>>,
        fallbacks: Vec<CanonicalScalarKey>,
        del_sets: Vec<&'a HashSet<Vec<CanonicalScalarKey>>>,
    }
    let mut eq_groups: Vec<EqDeleteKeyGroup<'_>> = Vec::new();
    for ed in applicable_eq_deletes {
        let mut col_indices = Vec::with_capacity(ed.key_columns.len());
        let mut fallback_keys = Vec::with_capacity(ed.key_columns.len());
        for kc in &ed.key_columns {
            if let Some(bci) = batch_col_lookup.get(kc) {
                col_indices.push(Some(bci));
                fallback_keys.push(CanonicalScalarKey::Null);
            } else {
                col_indices.push(None);
                let pv = partitions
                    .get(kc)
                    .or_else(|| {
                        partitions
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case(kc))
                            .map(|(_, v)| v)
                    })
                    .unwrap_or(&JsonValue::Null);
                fallback_keys.push(CanonicalScalarKey::from_json_with_mode(pv, legacy));
            }
        }
        if !legacy
            && let Some(group) = eq_groups
                .iter_mut()
                .find(|g| g.col_indices == col_indices && g.fallbacks == fallback_keys)
        {
            group.del_sets.push(&ed.deleted_keys);
        } else {
            eq_groups.push(EqDeleteKeyGroup {
                col_indices,
                fallbacks: fallback_keys,
                del_sets: vec![&ed.deleted_keys],
            });
        }
    }

    // RT4-P1-9: Check projected column-chunk `uncompressed_size()` against `policy.max_cell_bytes`
    // BEFORE building the batch reader (blocks Parquet zip-bombs prior to decompression!), and
    // allow `safe_batch_rows` down to `1` for wide rows!
    let mut surviving_projected_uncompressed: u64 = 0;
    let mut surviving_rows: u64 = 0;
    for &rg_idx in &surviving_rgs {
        let rg = metadata.row_group(rg_idx);
        let mut rg_proj_uncompressed: u64 = 0;
        for &root_idx in &needed_root_indices {
            if let Some(&(leaf_start, leaf_end)) = root_leaf_ranges.get(root_idx) {
                for leaf_idx in leaf_start..leaf_end {
                    if leaf_idx < rg.num_columns() {
                        let chunk_uncomp = rg.column(leaf_idx).uncompressed_size().max(0) as u64;
                        if chunk_uncomp > policy.max_cell_bytes as u64 {
                            return Err(DbError::PayloadTooLarge(format!(
                                "Parquet projected column chunk uncompressed size {chunk_uncomp} bytes exceeds max_cell_bytes ({})",
                                policy.max_cell_bytes
                            )));
                        }
                        rg_proj_uncompressed = rg_proj_uncompressed.saturating_add(chunk_uncomp);
                    }
                }
            }
        }
        if rg_proj_uncompressed > policy.max_cell_bytes as u64 {
            return Err(DbError::PayloadTooLarge(format!(
                "Parquet row group {rg_idx} projected uncompressed size {rg_proj_uncompressed} bytes exceeds max_cell_bytes ({})",
                policy.max_cell_bytes
            )));
        }
        surviving_projected_uncompressed =
            surviving_projected_uncompressed.saturating_add(rg_proj_uncompressed);
        surviving_rows = surviving_rows.saturating_add(rg.num_rows().max(0) as u64);
    }
    let avg_row_bytes = surviving_projected_uncompressed
        .checked_div(surviving_rows)
        .map_or(64, |v| v.max(1) as usize);
    let batch_mem_target = (4 * 1024 * 1024).min(policy.max_cell_bytes.max(1));
    let safe_batch_rows = (batch_mem_target / avg_row_bytes).clamp(1, DEFAULT_PARQUET_BATCH_ROWS);

    let batch_reader = builder
        .with_batch_size(safe_batch_rows)
        .build()
        .map_err(|e| map_parquet_err(e, "Parquet batch reader build failed"))?;

    // Track exact 0-based file row position across surviving row groups!
    let mut cur_surviving_slot = 0usize;
    let mut consumed_in_cur_rg = 0i64;
    let mut eq_key_scratch: Vec<CanonicalScalarKey> = Vec::new();

    for batch_res in batch_reader {
        let batch = batch_res.map_err(|e| map_arrow_err(e, "Parquet batch decode failed"))?;
        let num_rows = batch.num_rows();
        if num_rows == 0 {
            continue;
        }
        // RT4-P1-9: Charge Arrow RecordBatch heap allocation (`get_array_memory_size()`) against
        // `policy.max_cell_bytes` even if downstream predicates filter out every row!
        let batch_mem = batch.get_array_memory_size();
        *cell_bytes_acc = cell_bytes_acc.saturating_add(batch_mem);
        if *cell_bytes_acc > policy.max_cell_bytes {
            return Err(DbError::PayloadTooLarge(format!(
                "external scan Arrow batch memory ({} bytes) exceeded max_cell_bytes ({})",
                *cell_bytes_acc, policy.max_cell_bytes
            )));
        }
        stats.rows_scanned += num_rows;

        // Mark the rows that pass the row policy before the predicate runs. The policy cells are
        // dropped after the check, and a returned row's cells are charged when the row is built
        // below, so the check uses its own budget for each batch (the batch's Arrow memory is
        // already charged above). Charging the scan budget here would charge every hidden row
        // and charge each returned row's policy cell twice, so a scan with a row policy could
        // exceed `max_cell_bytes` where the same scan without one completes.
        let policy_mask: Option<Vec<bool>> = if options.row_policy.is_empty() {
            None
        } else {
            let mut policy_cell_bytes = 0usize;
            let mut visible = Vec::with_capacity(num_rows);
            for r in 0..num_rows {
                let mut cell = |i: usize| -> Result<JsonValue> {
                    match &out_plans[i] {
                        OutColPlan::BatchCol(bci) => arrow_cell_to_json_with_mode(
                            batch.column(*bci).as_ref(),
                            r,
                            &mut policy_cell_bytes,
                            policy.max_cell_bytes,
                            legacy,
                        ),
                        OutColPlan::Constant(v) => Ok(v.clone()),
                    }
                };
                visible.push(row_passes_policy(
                    &options.row_policy,
                    output_columns.as_slice(),
                    &mut cell,
                )?);
            }
            Some(visible)
        };

        let pred_mask: Option<Vec<bool>> = if need_row_predicate
            && let Some(ref pred) = options.predicate
        {
            match policy_mask {
                None => Some(eval_predicate_on_record_batch(
                    pred,
                    &batch,
                    &batch_col_lookup,
                    partitions,
                    allow_hive_coercion,
                    cell_bytes_acc,
                    policy.max_cell_bytes,
                    legacy,
                )?),
                Some(ref visible) => {
                    // Evaluate the predicate only on runs of rows that passed the row policy,
                    // so none of its errors comes from a row the caller cannot see.
                    let mut mask = vec![false; num_rows];
                    let mut r = 0;
                    while r < num_rows {
                        if !visible[r] {
                            r += 1;
                            continue;
                        }
                        let run_start = r;
                        while r < num_rows && visible[r] {
                            r += 1;
                        }
                        let run_mask = eval_predicate_on_record_batch(
                            pred,
                            &batch.slice(run_start, r - run_start),
                            &batch_col_lookup,
                            partitions,
                            allow_hive_coercion,
                            cell_bytes_acc,
                            policy.max_cell_bytes,
                            legacy,
                        )?;
                        mask[run_start..r].copy_from_slice(&run_mask);
                    }
                    Some(mask)
                }
            }
        } else {
            None
        };

        for r in 0..num_rows {
            // Advance global file row position cursor across surviving row groups!
            while cur_surviving_slot < surviving_rgs.len()
                && consumed_in_cur_rg >= rg_row_counts[surviving_rgs[cur_surviving_slot]]
            {
                cur_surviving_slot += 1;
                consumed_in_cur_rg = 0;
            }
            let file_pos = if cur_surviving_slot < surviving_rgs.len() {
                let rg_idx = surviving_rgs[cur_surviving_slot];
                let p = rg_start_positions[rg_idx] + consumed_in_cur_rg;
                consumed_in_cur_rg += 1;
                p
            } else {
                -1
            };

            if has_pos_deletes
                && let Some(pos_sets) = applicable_pos_deletes
                && pos_sets.iter().any(|s| s.contains(&file_pos))
            {
                stats.rows_deleted += 1;
                continue;
            }

            if let Some(ref visible) = policy_mask
                && !visible[r]
            {
                continue;
            }

            if let Some(ref mask) = pred_mask
                && !mask[r]
            {
                continue;
            }

            if !eq_groups.is_empty() {
                // Lookup keys live only in `eq_key_scratch` for this row; the batch's Arrow memory
                // was already charged to `cell_bytes_acc` above, so bound each temporary lookup
                // key per row instead of accumulating across all rows and delete files. Below
                // apply level 3, replicated apply keeps the v1.13.2 cumulative charge into
                // `cell_bytes_acc` per delete plan.
                let mut eq_deleted = false;
                for group in &eq_groups {
                    eq_key_scratch.clear();
                    let mut eq_row_bytes = 0usize;
                    let charge_acc: &mut usize = if legacy {
                        cell_bytes_acc
                    } else {
                        &mut eq_row_bytes
                    };
                    for (ci, bci_opt) in group.col_indices.iter().enumerate() {
                        let key = match bci_opt {
                            Some(bci) => CanonicalScalarKey::from_arrow_cell_with_mode(
                                batch.column(*bci).as_ref(),
                                r,
                                charge_acc,
                                policy.max_cell_bytes,
                                legacy,
                            )?,
                            None => group.fallbacks[ci].clone(),
                        };
                        eq_key_scratch.push(key);
                    }
                    if group.del_sets.iter().any(|s| s.contains(&eq_key_scratch)) {
                        eq_deleted = true;
                        break;
                    }
                }
                if eq_deleted {
                    stats.rows_deleted += 1;
                    continue;
                }
            }

            if let Some(lim) = options.limit
                && all_rows.len() >= lim
            {
                return Ok(());
            }
            if all_rows.len() >= policy.max_rows_per_scan {
                return Err(DbError::PayloadTooLarge(format!(
                    "external scan exceeded max_rows_per_scan ({})",
                    policy.max_rows_per_scan
                )));
            }

            let mut row = Vec::with_capacity(out_plans.len());
            for plan in &out_plans {
                let cell = match plan {
                    OutColPlan::BatchCol(bci) => arrow_cell_to_json_with_mode(
                        batch.column(*bci).as_ref(),
                        r,
                        cell_bytes_acc,
                        policy.max_cell_bytes,
                        legacy,
                    )?,
                    OutColPlan::Constant(v) => {
                        *cell_bytes_acc = cell_bytes_acc.saturating_add(1);
                        if *cell_bytes_acc > policy.max_cell_bytes {
                            return Err(DbError::PayloadTooLarge(format!(
                                "external scan exceeded max_cell_bytes ({})",
                                policy.max_cell_bytes
                            )));
                        }
                        v.clone()
                    }
                };
                row.push(cell);
            }
            all_rows.push(row);
        }
    }

    Ok(())
}

// =============================================================================
// Section 7: Zero-ETL External Iceberg v2 Table Scanner
// =============================================================================

/// Time-travel & snapshot ref selector for external Apache Iceberg v2 tables.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ExternalTimeTravel {
    /// Current `main` branch snapshot (`current-snapshot-id`).
    #[default]
    Latest,
    /// Explicit 64-bit snapshot ID (`AS OF SNAPSHOT <id>`).
    SnapshotId(i64),
    /// Named Iceberg v2 branch or tag ref (`AS OF VERSION '<ref>'`).
    RefName(String),
    /// Point-in-time epoch milliseconds (`AS OF TIMESTAMP <ms>`).
    AsOfTimestampMs(i64),
}

impl ExternalTimeTravel {
    /// Convert directly into our v1.10.0 [`IcebergReadTarget`] without duplicating resolution logic.
    pub fn to_iceberg_read_target(&self) -> IcebergReadTarget {
        match self {
            Self::Latest => IcebergReadTarget::Current,
            Self::SnapshotId(id) => IcebergReadTarget::SnapshotId(*id),
            Self::RefName(name) => IcebergReadTarget::RefName(name.clone()),
            Self::AsOfTimestampMs(ts) => IcebergReadTarget::TimestampMs(*ts),
        }
    }
}

/// Zero-ETL external Apache Iceberg Format v2 table scanner backed by local filesystem OR any
/// mounted [`ObjectStore`], reusing TrajectDB v1.10.0 Avro OCF decoding, snapshot/branch/tag
/// time-travel resolution, Position Delete Files (`content = 1`), and Equality Delete Files
/// (`content = 2` with `PARQUET:field_id` & strict `<` sequence ordering), layered with manifest
/// partition pruning, Parquet row-group min/max pruning, and strict column projection!
#[derive(Clone)]
pub struct ExternalIcebergScanner {
    policy: ExternalAccessPolicy,
}

impl ExternalIcebergScanner {
    pub fn new(policy: ExternalAccessPolicy) -> Self {
        Self { policy }
    }

    pub fn policy(&self) -> &ExternalAccessPolicy {
        &self.policy
    }

    /// Resolve the target Iceberg v2 snapshot metadata (`Latest`, `SnapshotId`, `RefName`, or
    /// `AsOfTimestampMs`) without scanning any data files.
    pub fn resolve_snapshot(
        &self,
        location: &str,
        time_travel: &ExternalTimeTravel,
    ) -> Result<Option<IcebergResolvedSnapshot>> {
        let legacy = crate::cluster::apply_level::legacy_lake_reader_active();
        let bytes_counter = Arc::new(AtomicU64::new(0));
        let (_, metadata) = self.load_table_metadata(location, &bytes_counter, legacy)?;
        resolve_snapshot_from_metadata_with_mode(
            &metadata,
            &time_travel.to_iceberg_read_target(),
            legacy,
        )
    }

    /// Scan an external Iceberg v2 table at its latest (`main`) snapshot.
    pub fn scan_latest(
        &self,
        location: &str,
        options: &ExternalScanOptions,
    ) -> Result<ExternalTableResult> {
        self.scan(location, &ExternalTimeTravel::Latest, options)
    }

    /// Execute a full Zero-ETL external Iceberg v2 scan at any [`ExternalTimeTravel`] target.
    pub fn scan(
        &self,
        location: &str,
        time_travel: &ExternalTimeTravel,
        options: &ExternalScanOptions,
    ) -> Result<ExternalTableResult> {
        let legacy = crate::cluster::apply_level::legacy_lake_reader_active();
        let bytes_counter = Arc::new(AtomicU64::new(0));
        let (domain, metadata) = self.load_table_metadata(location, &bytes_counter, legacy)?;

        let fmt_ver = metadata
            .get("format-version")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        if fmt_ver != 1 && fmt_ver != 2 {
            return Err(DbError::Corruption(format!(
                "unsupported Iceberg metadata format-version {fmt_ver}"
            )));
        }

        // Reuse v1.10.0 snapshot/branch/tag/timestamp resolution!
        let read_target = time_travel.to_iceberg_read_target();
        let resolved_snap =
            resolve_snapshot_from_metadata_with_mode(&metadata, &read_target, legacy)?;
        let target_schema_id = if legacy {
            resolved_snap.as_ref().map(|s| s.schema_id)
        } else {
            target_iceberg_schema_id(&read_target, resolved_snap.as_ref())
        };
        let schema_fields = extract_iceberg_schema_fields(&metadata, target_schema_id, legacy);
        let schema_columns: Vec<String> = schema_fields.iter().map(|(_, n)| n.clone()).collect();
        let field_id_to_name: HashMap<i32, String> = schema_fields.into_iter().collect();
        let (default_spec_id, partition_specs) =
            extract_iceberg_partition_specs(&metadata, &field_id_to_name);

        if let Some(ref proj) = options.projection
            && !schema_columns.is_empty()
        {
            for col in proj {
                if !schema_columns.iter().any(|sc| sc.eq_ignore_ascii_case(col)) {
                    return Err(DbError::InvalidArgument(format!(
                        "projected column '{col}' not found in Iceberg table schema"
                    )));
                }
            }
        }

        let fallback_columns = options
            .projection
            .clone()
            .unwrap_or_else(|| schema_columns.clone());

        let mut stats = ExternalScanStats::default();
        let Some(snap) = resolved_snap else {
            stats.bytes_read = bytes_counter.load(AtomicOrdering::Relaxed);
            return Ok(ExternalTableResult {
                columns: fallback_columns,
                rows: Vec::new(),
                stats,
            });
        };

        // 1. Read & decode Avro OCF manifest-list via v1.10.0 `decode_avro_ocf`!
        let avro_cap = self
            .policy
            .max_cell_bytes
            .min(self.policy.max_single_file_bytes as usize);
        let ml_bytes = domain.read_artifact_bytes(&snap.manifest_list, &self.policy, &bytes_counter)?;
        let ml_ocf = decode_avro_ocf(&ml_bytes, avro_cap)?;

        let mut data_manifests: Vec<(String, i64, i32)> = Vec::new();
        let mut delete_manifests: Vec<(String, i64, i32, bool)> = Vec::new();
        let max_manifests = self.policy.max_files_per_scan.max(1).saturating_mul(4);

        for rec in &ml_ocf.records {
            let content = rec.get("content").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let manifest_seq = rec
                .get("sequence_number")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            let raw_manifest_spec_id = rec
                .get("partition_spec_id")
                .and_then(|v| v.as_i64())
                .map(|x| x as i32);
            let manifest_spec_explicit = raw_manifest_spec_id.is_some();
            let manifest_spec_id = raw_manifest_spec_id.unwrap_or(default_spec_id);
            if let Some(mpath) = rec
                .get("manifest_path")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                if data_manifests.len().saturating_add(delete_manifests.len()) >= max_manifests {
                    return Err(DbError::PayloadTooLarge(format!(
                        "Iceberg snapshot exceeds {max_manifests} manifest cap"
                    )));
                }
                if content == ICEBERG_MANIFEST_CONTENT_DATA {
                    data_manifests.push((mpath.to_string(), manifest_seq, manifest_spec_id));
                } else if content == ICEBERG_MANIFEST_CONTENT_DELETES {
                    delete_manifests.push((
                        mpath.to_string(),
                        manifest_seq,
                        manifest_spec_id,
                        manifest_spec_explicit,
                    ));
                }
            }
        }

        // 2. Collect active DATA files (`status != 2`, `content == 0`) with identity-only pruning
        //    partition values (RT4-P0-14) AND full partition tuples for equality deletes (RT4-P0-11)!
        struct IcebergDataFile {
            file_path: String,
            data_sequence_number: i64,
            file_size_in_bytes: u64,
            partition_spec_id: i32,
            partition_tuple: Vec<(String, CanonicalScalarKey)>,
            partitions: BTreeMap<String, JsonValue>,
        }

        let mut active_data_files: Vec<IcebergDataFile> = Vec::new();
        for (m_uri, manifest_seq, manifest_spec_id) in &data_manifests {
            let mf_bytes = domain.read_artifact_bytes(m_uri, &self.policy, &bytes_counter)?;
            let mf_ocf = decode_avro_ocf(&mf_bytes, avro_cap)?;
            for entry in &mf_ocf.records {
                let status = entry.get("status").and_then(|v| v.as_i64()).unwrap_or(1);
                if status == 2 {
                    continue;
                }
                let Some(df) = entry.get("data_file") else {
                    continue;
                };
                let content = df.get("content").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                if content != ICEBERG_CONTENT_DATA {
                    continue;
                }
                let file_format = df
                    .get("file_format")
                    .and_then(|v| v.as_str())
                    .unwrap_or("PARQUET");
                if !file_format.eq_ignore_ascii_case("PARQUET") {
                    return Err(DbError::InvalidArgument(format!(
                        "unsupported Iceberg data file format '{file_format}' (only PARQUET supported)"
                    )));
                }
                let file_path = df
                    .get("file_path")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        DbError::Corruption("Iceberg manifest entry missing data_file.file_path".into())
                    })?;
                let data_seq = entry
                    .get("sequence_number")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(*manifest_seq);
                let file_size = df
                    .get("file_size_in_bytes")
                    .and_then(|v| v.as_i64())
                    .filter(|&n| n > 0)
                    .map(|n| n as u64)
                    .unwrap_or(0);
                let part_spec_id = df
                    .get("spec_id")
                    .or_else(|| entry.get("partition_spec_id"))
                    .and_then(|v| v.as_i64())
                    .map(|x| x as i32)
                    .unwrap_or(*manifest_spec_id);

                // RT4-P0-11: Full canonical partition tuple for equality delete scoping.
                let partition_tuple = extract_canonical_partition_tuple(df, legacy);

                // RT4-P0-14: ONLY extract partition fields whose Iceberg partition-spec transform
                // is `"identity"`! Never prune raw column predicates against bucket/truncate/year/
                // month/day/hour/void partition values!
                let mut part_vals = BTreeMap::new();
                if let Some(spec) = partition_specs.get(&part_spec_id)
                    && let Some(part_obj) = df.get("partition").and_then(|v| v.as_object())
                {
                    for (part_field_name, source_col_name) in &spec.identity_fields {
                        if let Some(val) = part_obj
                            .get(part_field_name)
                            .or_else(|| part_obj.get(source_col_name))
                        {
                            part_vals.insert(source_col_name.clone(), val.clone());
                        }
                    }
                }

                stats.files_discovered += 1;
                if let Some(ref pred) = options.predicate
                    && eval_predicate_on_partitions(pred, &part_vals, false, legacy).can_prune()
                {
                    stats.files_pruned_by_partition += 1;
                    continue;
                }

                if active_data_files.len() >= self.policy.max_files_per_scan {
                    return Err(DbError::PayloadTooLarge(format!(
                        "Iceberg snapshot exceeds max_files_per_scan ({})",
                        self.policy.max_files_per_scan
                    )));
                }
                active_data_files.push(IcebergDataFile {
                    file_path: file_path.to_string(),
                    data_sequence_number: data_seq,
                    file_size_in_bytes: file_size,
                    partition_spec_id: part_spec_id,
                    partition_tuple,
                    partitions: part_vals,
                });
            }
        }

        if active_data_files.is_empty() {
            stats.bytes_read = bytes_counter.load(AtomicOrdering::Relaxed);
            return Ok(ExternalTableResult {
                columns: fallback_columns,
                rows: Vec::new(),
                stats,
            });
        }

        // 3. Load active Position Delete (`content = 1`) and Equality Delete (`content = 2`) files
        //    that can apply to at least one surviving data file (sequence number, partition tuple,
        //    and single-file path bounds), caching normalized position-delete paths per distinct string!
        struct LoadedPosDeletes {
            delete_seq: i64,
            positions_by_file: HashMap<String, HashSet<i64>>,
        }
        struct LoadedEqDeletes {
            delete_seq: i64,
            partition_spec_id: i32,
            partition_tuple: Vec<(String, CanonicalScalarKey)>,
            is_unpartitioned: bool,
            delete_set: ActiveEqualityDeleteSet,
        }

        let active_norm_paths: Vec<String> = active_data_files
            .iter()
            .map(|df| domain.canonical_delete_match_key(&df.file_path))
            .collect();
        let active_norm_set: HashSet<&str> = active_norm_paths.iter().map(String::as_str).collect();
        let mut norm_path_cache: HashMap<String, String> = HashMap::new();

        let mut pos_deletes: Vec<LoadedPosDeletes> = Vec::new();
        let mut eq_deletes: Vec<LoadedEqDeletes> = Vec::new();
        let mut cell_bytes_acc = 0usize;
        let max_delete_files = self.policy.max_files_per_scan.max(1).saturating_mul(4);

        for (dm_uri, manifest_seq, manifest_spec_id, manifest_spec_explicit) in &delete_manifests {
            let mf_bytes = domain.read_artifact_bytes(dm_uri, &self.policy, &bytes_counter)?;
            let mf_ocf = decode_avro_ocf(&mf_bytes, avro_cap)?;
            for entry in &mf_ocf.records {
                let status = entry.get("status").and_then(|v| v.as_i64()).unwrap_or(1);
                if status == 2 {
                    continue;
                }
                let Some(del_file) = entry.get("data_file") else {
                    continue;
                };
                let content = del_file.get("content").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                if content != ICEBERG_CONTENT_POSITION_DELETES
                    && content != ICEBERG_CONTENT_EQUALITY_DELETES
                {
                    continue;
                }
                let delete_seq = entry
                    .get("sequence_number")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(*manifest_seq);
                let explicit_entry_spec_id = del_file
                    .get("spec_id")
                    .or_else(|| entry.get("partition_spec_id"))
                    .and_then(|v| v.as_i64())
                    .map(|x| x as i32);
                let del_spec_id = explicit_entry_spec_id.unwrap_or(*manifest_spec_id);
                let del_spec_from_fallback =
                    explicit_entry_spec_id.is_none() && !*manifest_spec_explicit;
                let del_partition_tuple = extract_canonical_partition_tuple(del_file, legacy);
                let is_unpartitioned = partition_specs
                    .get(&del_spec_id)
                    .map(|s| s.is_unpartitioned)
                    .unwrap_or_else(|| del_partition_tuple.is_empty());

                // Skip delete files that cannot apply to any surviving data file before I/O or
                // decoding (apply level 3+ / direct reads; below level 3 keep v1.13.2 eager load
                // and cap/error behavior).
                if !legacy {
                    if content == ICEBERG_CONTENT_EQUALITY_DELETES {
                        let applies_any = active_data_files.iter().any(|df| {
                            df.data_sequence_number < delete_seq
                                && (is_unpartitioned
                                    || (df.partition_spec_id == del_spec_id
                                        && df.partition_tuple == del_partition_tuple))
                        });
                        if !applies_any {
                            continue;
                        }
                    } else {
                        let del_partition_unscoped = is_unpartitioned
                            || del_partition_tuple.is_empty()
                            || del_partition_tuple
                                .iter()
                                .all(|(_, v)| matches!(v, CanonicalScalarKey::Null));
                        let any_active_diff_spec = active_data_files
                            .iter()
                            .any(|df| df.partition_spec_id != del_spec_id);
                        let can_partition_prune_pos_delete = !del_partition_unscoped
                            && !del_spec_from_fallback
                            && !any_active_diff_spec;

                        let applies_any = active_data_files.iter().any(|df| {
                            df.data_sequence_number <= delete_seq
                                && (!can_partition_prune_pos_delete
                                    || (df.partition_spec_id == del_spec_id
                                        && df.partition_tuple == del_partition_tuple))
                        });
                        if !applies_any {
                            continue;
                        }
                        if let Some(target_candidates) =
                            extract_single_pos_delete_target_paths(del_file)
                        {
                            let matches_active = target_candidates.into_iter().any(|cand| {
                                let norm = norm_path_cache
                                    .entry(cand)
                                    .or_insert_with_key(|k| domain.canonical_delete_match_key(k));
                                active_norm_set.contains(norm.as_str())
                            });
                            if !matches_active {
                                continue;
                            }
                        }
                    }
                }

                if pos_deletes.len().saturating_add(eq_deletes.len()) >= max_delete_files {
                    return Err(DbError::PayloadTooLarge(format!(
                        "Iceberg snapshot exceeds {max_delete_files} delete file cap"
                    )));
                }
                let file_format = del_file
                    .get("file_format")
                    .and_then(|v| v.as_str())
                    .unwrap_or("PARQUET");
                if !file_format.eq_ignore_ascii_case("PARQUET") {
                    return Err(DbError::InvalidArgument(format!(
                        "unsupported Iceberg delete file format '{file_format}'"
                    )));
                }
                let del_path = del_file
                    .get("file_path")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        DbError::Corruption("Iceberg delete entry missing file_path".into())
                    })?;
                let del_size = del_file
                    .get("file_size_in_bytes")
                    .and_then(|v| v.as_i64())
                    .filter(|&n| n > 0)
                    .map(|n| n as u64)
                    .unwrap_or(0);

                if content == ICEBERG_CONTENT_POSITION_DELETES {
                    let mut pos_id_map = HashMap::with_capacity(2);
                    pos_id_map.insert(
                        ICEBERG_POS_DELETE_FILE_PATH_FIELD_ID,
                        "file_path".to_string(),
                    );
                    pos_id_map.insert(ICEBERG_POS_DELETE_POS_FIELD_ID, "pos".to_string());

                    let (del_cols, del_rows) = read_iceberg_delete_parquet(
                        &domain,
                        del_path,
                        del_size,
                        &pos_id_map,
                        &self.policy,
                        &bytes_counter,
                        &mut cell_bytes_acc,
                    )?;
                    let fp_idx = del_cols
                        .iter()
                        .position(|c| c.eq_ignore_ascii_case("file_path"))
                        .ok_or_else(|| {
                            DbError::Corruption(
                                "Iceberg position delete Parquet missing 'file_path' column".into(),
                            )
                        })?;
                    let pos_idx = del_cols
                        .iter()
                        .position(|c| c.eq_ignore_ascii_case("pos"))
                        .ok_or_else(|| {
                            DbError::Corruption(
                                "Iceberg position delete Parquet missing 'pos' column".into(),
                            )
                        })?;

                    let mut by_file: HashMap<String, HashSet<i64>> = HashMap::new();
                    for row in del_rows {
                        let Some(fp) = row.get(fp_idx).and_then(|v| v.as_str()) else {
                            continue;
                        };
                        let Some(pos) = row.get(pos_idx).and_then(|v| v.as_i64()) else {
                            continue;
                        };
                        let norm = if let Some(cached) = norm_path_cache.get(fp) {
                            cached.as_str()
                        } else {
                            let computed = domain.canonical_delete_match_key(fp);
                            norm_path_cache
                                .entry(fp.to_string())
                                .or_insert(computed)
                                .as_str()
                        };
                        if !legacy && !active_norm_set.contains(norm) {
                            continue;
                        }
                        if let Some(set) = by_file.get_mut(norm) {
                            set.insert(pos);
                        } else {
                            let mut set = HashSet::new();
                            set.insert(pos);
                            by_file.insert(norm.to_string(), set);
                        }
                    }
                    stats.delete_files_applied += 1;
                    pos_deletes.push(LoadedPosDeletes {
                        delete_seq,
                        positions_by_file: by_file,
                    });
                } else {
                    // Equality Delete File (`content = 2`, `equality_ids` referencing schema field IDs)
                    let eq_ids: Vec<i32> = del_file
                        .get("equality_ids")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|x| x.as_i64().map(|id| id as i32))
                                .collect()
                        })
                        .unwrap_or_default();

                    // RT4-P0-11: Extract canonical Arrow keys directly so NaN/+Inf/-Inf stay
                    // strictly distinct from Null!
                    let (del_cols, del_key_rows) = read_iceberg_eq_delete_parquet(
                        &domain,
                        del_path,
                        del_size,
                        &field_id_to_name,
                        &self.policy,
                        &bytes_counter,
                        &mut cell_bytes_acc,
                    )?;

                    let key_columns: Vec<String> = if !eq_ids.is_empty() {
                        let mut mapped = Vec::with_capacity(eq_ids.len());
                        for fid in &eq_ids {
                            if let Some(cname) = field_id_to_name.get(fid) {
                                mapped.push(cname.clone());
                            } else {
                                return Err(DbError::Corruption(format!(
                                    "Iceberg equality delete field_id {fid} not found in table schema"
                                )));
                            }
                        }
                        mapped
                    } else {
                        del_cols.clone()
                    };
                    if key_columns.is_empty() {
                        continue;
                    }
                    // RT4-P0-11: Fail closed with DbError::Corruption if ANY equality_ids column
                    // is absent from `del_cols` (never silently substitute Null!).
                    let mut key_col_indices: Vec<usize> = Vec::with_capacity(key_columns.len());
                    for kc in &key_columns {
                        let idx = if legacy {
                            del_cols.iter().position(|c| c.eq_ignore_ascii_case(kc))
                        } else {
                            del_cols
                                .iter()
                                .position(|c| c == kc)
                                .or_else(|| {
                                    del_cols.iter().position(|c| c.eq_ignore_ascii_case(kc))
                                })
                        }
                            .ok_or_else(|| {
                                DbError::Corruption(format!(
                                    "Iceberg equality delete file '{del_path}' missing required equality_ids column '{kc}'"
                                ))
                            })?;
                        key_col_indices.push(idx);
                    }

                    let mut deleted_keys: HashSet<Vec<CanonicalScalarKey>> =
                        HashSet::with_capacity(del_key_rows.len());
                    for row in &del_key_rows {
                        let mut tuple = Vec::with_capacity(key_columns.len());
                        for &idx in &key_col_indices {
                            tuple.push(row[idx].clone());
                        }
                        deleted_keys.insert(tuple);
                    }

                    stats.delete_files_applied += 1;
                    eq_deletes.push(LoadedEqDeletes {
                        delete_seq,
                        partition_spec_id: del_spec_id,
                        partition_tuple: del_partition_tuple,
                        is_unpartitioned,
                        delete_set: ActiveEqualityDeleteSet {
                            key_columns,
                            deleted_keys,
                        },
                    });
                }
            }
        }

        // 4. Scan active DATA Parquet files with row-group pruning, column projection, AND
        //    strict Iceberg v2 sequence-number + partition-tuple delete rules (`pos: data_seq <= del_seq`,
        //    `eq: data_seq < del_seq && (unpartitioned || matching partition tuple)`)!
        let mut output_columns: Vec<String> = if let Some(ref proj) = options.projection {
            proj.iter()
                .map(|wanted| {
                    if legacy {
                        schema_columns
                            .iter()
                            .find(|sc| sc.eq_ignore_ascii_case(wanted))
                    } else {
                        schema_columns
                            .iter()
                            .find(|sc| *sc == wanted)
                            .or_else(|| {
                                schema_columns
                                    .iter()
                                    .find(|sc| sc.eq_ignore_ascii_case(wanted))
                            })
                    }
                    .cloned()
                    .unwrap_or_else(|| wanted.clone())
                })
                .collect()
        } else {
            schema_columns.clone()
        };
        let mut all_rows: Vec<Vec<JsonValue>> = Vec::new();

        for (df_idx, df) in active_data_files.iter().enumerate() {
            if let Some(lim) = options.limit
                && all_rows.len() >= lim
            {
                break;
            }
            let norm_path = &active_norm_paths[df_idx];

            let applicable_pos: Vec<&HashSet<i64>> = pos_deletes
                .iter()
                .filter(|pd| df.data_sequence_number <= pd.delete_seq)
                .filter_map(|pd| pd.positions_by_file.get(norm_path))
                .collect();

            // Strict `<` ordering AND partition tuple scoping per Apache Iceberg v2 spec (RT4-P0-11)!
            let applicable_eq: Vec<&ActiveEqualityDeleteSet> = eq_deletes
                .iter()
                .filter(|ed| {
                    df.data_sequence_number < ed.delete_seq
                        && (ed.is_unpartitioned
                            || (df.partition_spec_id == ed.partition_spec_id
                                && df.partition_tuple == ed.partition_tuple))
                })
                .map(|ed| &ed.delete_set)
                .collect();

            domain.scan_data_parquet(
                &df.file_path,
                df.file_size_in_bytes,
                &df.partitions,
                &field_id_to_name,
                Some(&applicable_pos),
                &applicable_eq,
                options,
                &self.policy,
                &bytes_counter,
                &mut output_columns,
                &mut all_rows,
                &mut stats,
                &mut cell_bytes_acc,
            )?;
        }

        if output_columns.is_empty() {
            output_columns = fallback_columns;
        }
        stats.bytes_read = bytes_counter.load(AtomicOrdering::Relaxed);
        stats.rows_emitted = all_rows.len();

        Ok(ExternalTableResult {
            columns: output_columns,
            rows: all_rows,
            stats,
        })
    }

    fn load_table_metadata(
        &self,
        location: &str,
        bytes_counter: &Arc<AtomicU64>,
        legacy: bool,
    ) -> Result<(IcebergDomain, JsonValue)> {
        let resolved = self.policy.resolve_location_with_mode(location, legacy)?;
        match resolved {
            ExternalLocation::Local {
                base_path,
                glob_pattern,
                allowed_root,
            } => {
                if glob_pattern.is_some() {
                    return Err(DbError::InvalidArgument(
                        "Iceberg table location cannot contain glob wildcards".into(),
                    ));
                }
                let (table_root, meta_path) =
                    resolve_local_iceberg_meta_path(&base_path, &allowed_root, legacy)?;
                let raw = read_file_under_root_bounded(
                    &allowed_root,
                    &meta_path,
                    self.policy.max_single_file_bytes,
                )?;
                charge_scan_bytes(
                    bytes_counter,
                    raw.len() as u64,
                    self.policy.max_scan_bytes,
                )?;
                let meta_name = meta_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("");
                let max_decoded = self
                    .policy
                    .max_scan_bytes
                    .saturating_sub(bytes_counter.load(AtomicOrdering::Relaxed))
                    .saturating_add(raw.len() as u64)
                    .min(self.policy.max_single_file_bytes);
                let decoded = crate::storage::iceberg::decode_iceberg_metadata_bytes(
                    meta_name,
                    &raw,
                    max_decoded,
                )?;
                if decoded.len() > raw.len() {
                    charge_scan_bytes(
                        bytes_counter,
                        (decoded.len() - raw.len()) as u64,
                        self.policy.max_scan_bytes,
                    )?;
                }
                let text = std::str::from_utf8(&decoded).map_err(|e| {
                    DbError::Corruption(format!("Iceberg metadata.json UTF-8 error: {e}"))
                })?;
                let meta = json::parse(text)?;
                Ok((
                    IcebergDomain::Local {
                        table_root,
                        allowed_root,
                        legacy,
                    },
                    meta,
                ))
            }
            ExternalLocation::ObjectStore {
                scheme,
                bucket,
                prefix,
                ..
            } => {
                if prefix.contains('*') || prefix.contains('?') {
                    return Err(DbError::InvalidArgument(
                        "Iceberg table location cannot contain glob wildcards".into(),
                    ));
                }
                let mount = self.policy.resolve_object_store(scheme, &bucket)?;
                let (table_logical_prefix, meta_logical_key) = resolve_remote_iceberg_meta_key(
                    &mount,
                    &bucket,
                    &prefix,
                    &self.policy,
                    bytes_counter,
                    legacy,
                )?;
                let meta_store_key = mount.resolve_key(&bucket, &meta_logical_key);
                let remaining_cap = self
                    .policy
                    .max_scan_bytes
                    .saturating_sub(bytes_counter.load(AtomicOrdering::Relaxed))
                    .min(self.policy.max_single_file_bytes);
                let raw = mount.store.get_bounded(&meta_store_key, remaining_cap)?;
                if (raw.len() as u64) > self.policy.max_single_file_bytes {
                    return Err(DbError::PayloadTooLarge(format!(
                        "remote Iceberg metadata '{meta_store_key}' exceeds max_single_file_bytes"
                    )));
                }
                charge_scan_bytes(
                    bytes_counter,
                    raw.len() as u64,
                    self.policy.max_scan_bytes,
                )?;
                let max_decoded = self
                    .policy
                    .max_scan_bytes
                    .saturating_sub(bytes_counter.load(AtomicOrdering::Relaxed))
                    .saturating_add(raw.len() as u64)
                    .min(self.policy.max_single_file_bytes);
                let decoded = crate::storage::iceberg::decode_iceberg_metadata_bytes(
                    &meta_logical_key,
                    &raw,
                    max_decoded,
                )?;
                if decoded.len() > raw.len() {
                    charge_scan_bytes(
                        bytes_counter,
                        (decoded.len() - raw.len()) as u64,
                        self.policy.max_scan_bytes,
                    )?;
                }
                let text = std::str::from_utf8(&decoded).map_err(|e| {
                    DbError::Corruption(format!("Iceberg metadata.json UTF-8 error: {e}"))
                })?;
                let meta = json::parse(text)?;
                Ok((
                    IcebergDomain::Remote {
                        bucket,
                        table_prefix: table_logical_prefix,
                        mount,
                        legacy,
                    },
                    meta,
                ))
            }
        }
    }
}

enum IcebergDomain {
    Local {
        table_root: PathBuf,
        allowed_root: PathBuf,
        legacy: bool,
    },
    Remote {
        bucket: String,
        table_prefix: String,
        mount: ObjectStoreMount,
        legacy: bool,
    },
}

impl IcebergDomain {
    fn legacy(&self) -> bool {
        match self {
            Self::Local { legacy, .. } | Self::Remote { legacy, .. } => *legacy,
        }
    }
    /// Normalize an Iceberg artifact path for Position Delete matching (`file_path == data_file`),
    /// stripping scheme/authority and resolving symlinks above `table_root` (e.g. macOS `/var`).
    fn canonical_delete_match_key(&self, uri: &str) -> String {
        let trimmed = uri.trim();
        match self {
            Self::Local { table_root, .. } => {
                // RT4-P1-7: Check ASCII byte prefixes before slicing so multi-byte UTF-8 never panics!
                let stripped = if trimmed
                    .as_bytes()
                    .get(..7)
                    .is_some_and(|b| b.eq_ignore_ascii_case(b"file://"))
                {
                    let rest = &trimmed[7..];
                    if rest
                        .as_bytes()
                        .get(..10)
                        .is_some_and(|b| b[..9].eq_ignore_ascii_case(b"localhost") && b[9] == b'/')
                    {
                        &rest[9..]
                    } else {
                        rest
                    }
                } else {
                    trimmed
                };
                let stripped = crate::storage::iceberg::file_uri_local_path(stripped);
                let raw_path = Path::new(stripped);
                let joined = if raw_path.is_absolute() {
                    raw_path.to_path_buf()
                } else {
                    table_root.join(raw_path)
                };
                // Windows: the path comes from untrusted metadata, and canonicalizing a network
                // share or device path connects to another host. Such a path is keyed as given,
                // without touching the filesystem, unless the table itself is on a share.
                #[cfg(windows)]
                if crate::storage::iceberg::windows_network_or_device_path(&joined)
                    && !crate::storage::iceberg::windows_network_or_device_path(table_root)
                {
                    return joined.to_string_lossy().into_owned();
                }
                fs::canonicalize(&joined)
                    .unwrap_or(joined)
                    .to_string_lossy()
                    .into_owned()
            }
            Self::Remote {
                bucket,
                table_prefix,
                ..
            } => {
                if let Some((raw_scheme, rest)) = trimmed.split_once("://") {
                    let low = raw_scheme.to_ascii_lowercase();
                    let clean = collapse_slashes(rest);
                    if matches!(low.as_str(), "s3" | "s3a" | "s3n" | "gs") {
                        return clean;
                    }
                    return format!("{low}://{clean}");
                }
                let clean = collapse_slashes(trimmed);
                let full_pfx = if table_prefix.is_empty() {
                    bucket.clone()
                } else {
                    format!("{bucket}/{table_prefix}")
                };
                if clean == full_pfx || clean.starts_with(&format!("{full_pfx}/")) {
                    clean
                } else if !table_prefix.is_empty()
                    && (clean == *table_prefix || clean.starts_with(&format!("{table_prefix}/")))
                {
                    format!("{bucket}/{clean}")
                } else if clean.is_empty() {
                    full_pfx
                } else {
                    format!("{full_pfx}/{clean}")
                }
            }
        }
    }

    fn resolve_local_artifact(&self, uri: &str) -> Result<PathBuf> {
        let Self::Local {
            table_root,
            allowed_root,
            legacy,
        } = self
        else {
            return Err(DbError::InvalidArgument(
                "remote Iceberg table cannot reference local file".into(),
            ));
        };
        validate_raw_uri_chars_with_mode(uri, "Iceberg artifact URI", *legacy)?;
        let trimmed = uri.trim();
        let raw_local = if let Some((scheme, rest)) = trimmed.split_once("://") {
            if !scheme.eq_ignore_ascii_case("file") {
                return Err(DbError::PermissionDenied(format!(
                    "local Iceberg table cannot reference remote URI scheme '{scheme}://'"
                )));
            }
            strip_file_uri_authority(rest, trimmed)?
        } else {
            let low = trimmed.to_ascii_lowercase();
            for blocked in ["http:", "https:", "s3:", "gs:", "ftp:", "file:"] {
                if low.starts_with(blocked) {
                    return Err(DbError::InvalidArgument(format!(
                        "unsafe local Iceberg artifact URI '{trimmed}'"
                    )));
                }
            }
            trimmed
        };
        if raw_local.split('/').any(|s| s == "..") {
            return Err(DbError::InvalidArgument(format!(
                "Iceberg artifact path cannot contain '..': '{trimmed}'"
            )));
        }
        let path = Path::new(raw_local);
        let candidate = if path.is_absolute() {
            path.to_path_buf()
        } else {
            table_root.join(path)
        };
        // Enforce containment inside BOTH `allowed_root` AND `table_root` (cross-table isolation)!
        let (canon_in_root, _) = validate_local_target_under_root(&candidate, allowed_root)?;
        let (canon_in_table, _) = validate_local_target_under_root(&canon_in_root, table_root)?;
        Ok(canon_in_table)
    }

    fn resolve_remote_artifact_store_key(&self, uri: &str) -> Result<String> {
        let Self::Remote {
            bucket,
            table_prefix,
            mount,
            legacy,
        } = self
        else {
            return Err(DbError::InvalidArgument(
                "local Iceberg table cannot reference remote object-store key".into(),
            ));
        };
        validate_raw_uri_chars_with_mode(uri, "Iceberg remote artifact URI", *legacy)?;
        let trimmed = uri.trim();
        let logical_rel = if let Some((raw_scheme, rest)) = trimmed.split_once("://") {
            let low = raw_scheme.to_ascii_lowercase();
            if !matches!(low.as_str(), "s3" | "s3a" | "s3n" | "gs") {
                return Err(DbError::PermissionDenied(format!(
                    "remote Iceberg table cannot reference scheme '{raw_scheme}://'"
                )));
            }
            let (art_bucket, art_prefix) = parse_and_validate_bucket_and_prefix(rest, trimmed)?;
            if !art_bucket.eq_ignore_ascii_case(bucket) {
                return Err(DbError::PermissionDenied(format!(
                    "remote Iceberg artifact bucket '{art_bucket}' escapes table bucket '{bucket}'"
                )));
            }
            art_prefix
        } else {
            if trimmed.split('/').any(|s| s == "..") {
                return Err(DbError::InvalidArgument(format!(
                    "Iceberg remote artifact path cannot contain '..': '{trimmed}'"
                )));
            }
            let clean = collapse_slashes(trimmed);
            if table_prefix.is_empty()
                || clean == *table_prefix
                || clean.starts_with(&format!("{table_prefix}/"))
            {
                clean
            } else {
                format!("{table_prefix}/{clean}")
            }
        };

        // Pin strictly inside `table_prefix` to prevent cross-tenant manifest traversal!
        if !table_prefix.is_empty()
            && logical_rel != *table_prefix
            && !logical_rel.starts_with(&format!("{table_prefix}/"))
        {
            return Err(DbError::PermissionDenied(format!(
                "remote Iceberg artifact '{logical_rel}' escapes table prefix '{table_prefix}'"
            )));
        }
        Ok(mount.resolve_key(bucket, &logical_rel))
    }

    fn read_artifact_bytes(
        &self,
        uri: &str,
        policy: &ExternalAccessPolicy,
        bytes_counter: &Arc<AtomicU64>,
    ) -> Result<Vec<u8>> {
        match self {
            Self::Local { allowed_root, .. } => {
                let p = self.resolve_local_artifact(uri)?;
                let raw = read_file_under_root_bounded(allowed_root, &p, policy.max_single_file_bytes)?;
                charge_scan_bytes(bytes_counter, raw.len() as u64, policy.max_scan_bytes)?;
                Ok(raw)
            }
            Self::Remote { mount, .. } => {
                let key = self.resolve_remote_artifact_store_key(uri)?;
                let remaining = policy
                    .max_scan_bytes
                    .saturating_sub(bytes_counter.load(AtomicOrdering::Relaxed))
                    .min(policy.max_single_file_bytes);
                let raw = mount.store.get_bounded(&key, remaining)?;
                if (raw.len() as u64) > policy.max_single_file_bytes {
                    return Err(DbError::PayloadTooLarge(format!(
                        "remote Iceberg artifact '{key}' exceeds max_single_file_bytes"
                    )));
                }
                charge_scan_bytes(bytes_counter, raw.len() as u64, policy.max_scan_bytes)?;
                Ok(raw)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_data_parquet(
        &self,
        uri: &str,
        manifest_file_size: u64,
        partitions: &BTreeMap<String, JsonValue>,
        field_id_to_name: &HashMap<i32, String>,
        applicable_pos: Option<&[&HashSet<i64>]>,
        applicable_eq: &[&ActiveEqualityDeleteSet],
        options: &ExternalScanOptions,
        policy: &ExternalAccessPolicy,
        bytes_counter: &Arc<AtomicU64>,
        output_columns: &mut Vec<String>,
        all_rows: &mut Vec<Vec<JsonValue>>,
        stats: &mut ExternalScanStats,
        cell_bytes_acc: &mut usize,
    ) -> Result<()> {
        match self {
            Self::Local { allowed_root, .. } => {
                let p = self.resolve_local_artifact(uri)?;
                let f = open_regular_file_under_root(allowed_root, &p)?;
                let file_len = f.metadata().map_err(DbError::Io)?.len();
                if file_len > policy.max_single_file_bytes {
                    return Err(DbError::PayloadTooLarge(format!(
                        "Iceberg Parquet file '{}' size {file_len} exceeds max_single_file_bytes",
                        p.display()
                    )));
                }
                let reader = CountingFileChunkReader::new(
                    f,
                    file_len,
                    Arc::clone(bytes_counter),
                    policy.max_scan_bytes,
                );
                scan_parquet_chunk_reader(
                    reader,
                    partitions,
                    false,
                    Some(field_id_to_name),
                    applicable_pos,
                    applicable_eq,
                    options,
                    policy,
                    output_columns,
                    all_rows,
                    stats,
                    cell_bytes_acc,
                    self.legacy(),
                )
            }
            Self::Remote { mount, .. } => {
                let key = self.resolve_remote_artifact_store_key(uri)?;
                if manifest_file_size > policy.max_single_file_bytes {
                    return Err(DbError::PayloadTooLarge(format!(
                        "remote Iceberg Parquet file '{key}' manifest size {manifest_file_size} exceeds max_single_file_bytes"
                    )));
                }
                // RT4-P0-12: Prefer exact `head_size` + lazy `ObjectStoreRangeChunkReader` so real
                // S3/GCS stores never fail with HTTP 206 length mismatches or over-fetch!
                if let Some(actual_len) = mount.store.head_size(&key)? {
                    if actual_len > policy.max_single_file_bytes {
                        return Err(DbError::PayloadTooLarge(format!(
                            "remote Iceberg Parquet file '{key}' size {actual_len} exceeds max_single_file_bytes"
                        )));
                    }
                    if actual_len >= 12 {
                        let range_reader = ObjectStoreRangeChunkReader::new(
                            Arc::clone(&mount.store),
                            key,
                            actual_len,
                            Arc::clone(bytes_counter),
                            policy.max_scan_bytes,
                        );
                        return scan_parquet_chunk_reader(
                            range_reader,
                            partitions,
                            false,
                            Some(field_id_to_name),
                            applicable_pos,
                            applicable_eq,
                            options,
                            policy,
                            output_columns,
                            all_rows,
                            stats,
                            cell_bytes_acc,
                            self.legacy(),
                        );
                    }
                } else if manifest_file_size >= 12
                    && let Ok(tail) =
                        mount
                            .store
                            .get_range(&key, manifest_file_size - 4, manifest_file_size - 1)
                    && tail.as_slice() == b"PAR1"
                {
                    let range_reader = ObjectStoreRangeChunkReader::new(
                        Arc::clone(&mount.store),
                        key,
                        manifest_file_size,
                        Arc::clone(bytes_counter),
                        policy.max_scan_bytes,
                    );
                    return scan_parquet_chunk_reader(
                        range_reader,
                        partitions,
                        false,
                        Some(field_id_to_name),
                        applicable_pos,
                        applicable_eq,
                        options,
                        policy,
                        output_columns,
                        all_rows,
                        stats,
                        cell_bytes_acc,
                        self.legacy(),
                    );
                }
                // Fallback when `head_size` is unsupported and manifest size is absent: `get_bounded`.
                let remaining = policy
                    .max_scan_bytes
                    .saturating_sub(bytes_counter.load(AtomicOrdering::Relaxed))
                    .min(policy.max_single_file_bytes);
                let raw = mount.store.get_bounded(&key, remaining)?;
                if (raw.len() as u64) > policy.max_single_file_bytes {
                    return Err(DbError::PayloadTooLarge(format!(
                        "remote Iceberg Parquet file '{key}' exceeds max_single_file_bytes"
                    )));
                }
                charge_scan_bytes(bytes_counter, raw.len() as u64, policy.max_scan_bytes)?;
                scan_parquet_chunk_reader(
                    Bytes::from(raw),
                    partitions,
                    false,
                    Some(field_id_to_name),
                    applicable_pos,
                    applicable_eq,
                    options,
                    policy,
                    output_columns,
                    all_rows,
                    stats,
                    cell_bytes_acc,
                    self.legacy(),
                )
            }
        }
    }
}

/// RT4-P0-11: Read an Iceberg v2 Equality Delete Parquet file directly into canonical Arrow scalar
/// keys (`CanonicalScalarKey::from_arrow_cell`), keeping `NaN`/`+Inf`/`-Inf` distinct from `Null`
/// and enforcing `policy.max_cell_bytes` + `policy.max_rows_per_scan`!
fn read_iceberg_eq_delete_parquet(
    domain: &IcebergDomain,
    del_uri: &str,
    del_size: u64,
    field_id_to_name: &HashMap<i32, String>,
    policy: &ExternalAccessPolicy,
    bytes_counter: &Arc<AtomicU64>,
    cell_bytes_acc: &mut usize,
) -> Result<(Vec<String>, Vec<Vec<CanonicalScalarKey>>)> {
    let legacy = domain.legacy();
    fn extract_from_reader<R: ChunkReader + 'static>(
        reader: R,
        field_id_to_name: &HashMap<i32, String>,
        policy: &ExternalAccessPolicy,
        cell_bytes_acc: &mut usize,
        legacy: bool,
    ) -> Result<(Vec<String>, Vec<Vec<CanonicalScalarKey>>)> {
        let builder = ParquetRecordBatchReaderBuilder::try_new(reader)
            .map_err(|e| map_parquet_err(e, "Iceberg equality delete Parquet open failed"))?;
        let metadata = builder.metadata().clone();
        let arrow_schema = builder.schema().clone();
        let pq_schema = builder.parquet_schema().clone();
        let pq_field_ids = extract_parquet_root_field_ids(&arrow_schema, &pq_schema);

        // Enforce RT4-P1-9 uncompressed size cap before decompression!
        let mut total_uncomp: u64 = 0;
        let mut total_rows: u64 = 0;
        for rg in metadata.row_groups() {
            let mut rg_uncomp: u64 = 0;
            for ci in 0..rg.num_columns() {
                let c_uncomp = rg.column(ci).uncompressed_size().max(0) as u64;
                if c_uncomp > policy.max_cell_bytes as u64 {
                    return Err(DbError::PayloadTooLarge(format!(
                        "Iceberg equality delete chunk uncompressed size {c_uncomp} exceeds max_cell_bytes ({})",
                        policy.max_cell_bytes
                    )));
                }
                rg_uncomp = rg_uncomp.saturating_add(c_uncomp);
            }
            if rg_uncomp > policy.max_cell_bytes as u64 {
                return Err(DbError::PayloadTooLarge(format!(
                    "Iceberg equality delete row group uncompressed size {rg_uncomp} exceeds max_cell_bytes ({})",
                    policy.max_cell_bytes
                )));
            }
            total_uncomp = total_uncomp.saturating_add(rg_uncomp);
            total_rows = total_rows.saturating_add(rg.num_rows().max(0) as u64);
        }

        let logical_cols: Vec<String> = arrow_schema
            .fields()
            .iter()
            .enumerate()
            .map(|(idx, f)| {
                if !field_id_to_name.is_empty()
                    && let Some(fid) = pq_field_ids.get(idx).copied().flatten()
                    && let Some(name) = field_id_to_name.get(&fid)
                {
                    return name.clone();
                }
                f.name().clone()
            })
            .collect();

        let avg_row_bytes = total_uncomp
            .checked_div(total_rows)
            .map_or(64, |v| v.max(1) as usize);
        let batch_mem_target = (4 * 1024 * 1024).min(policy.max_cell_bytes.max(1));
        let safe_batch_rows = (batch_mem_target / avg_row_bytes).clamp(1, DEFAULT_PARQUET_BATCH_ROWS);

        let batch_reader = builder
            .with_batch_size(safe_batch_rows)
            .build()
            .map_err(|e| map_parquet_err(e, "Iceberg equality delete batch reader failed"))?;

        let mut rows_out: Vec<Vec<CanonicalScalarKey>> = Vec::new();
        for batch_res in batch_reader {
            let batch =
                batch_res.map_err(|e| map_arrow_err(e, "Iceberg equality delete decode failed"))?;
            let batch_mem = batch.get_array_memory_size();
            *cell_bytes_acc = cell_bytes_acc.saturating_add(batch_mem);
            if *cell_bytes_acc > policy.max_cell_bytes {
                return Err(DbError::PayloadTooLarge(format!(
                    "Iceberg equality delete batch memory exceeded max_cell_bytes ({})",
                    policy.max_cell_bytes
                )));
            }
            let num_rows = batch.num_rows();
            let num_cols = batch.num_columns();
            for r in 0..num_rows {
                if rows_out.len() >= policy.max_rows_per_scan {
                    return Err(DbError::PayloadTooLarge(format!(
                        "Iceberg equality delete rows exceeded max_rows_per_scan ({})",
                        policy.max_rows_per_scan
                    )));
                }
                let mut row_keys = Vec::with_capacity(num_cols);
                for c in 0..num_cols {
                    row_keys.push(CanonicalScalarKey::from_arrow_cell_with_mode(
                        batch.column(c).as_ref(),
                        r,
                        cell_bytes_acc,
                        policy.max_cell_bytes,
                        legacy,
                    )?);
                }
                rows_out.push(row_keys);
            }
        }
        Ok((logical_cols, rows_out))
    }

    match domain {
        IcebergDomain::Local { allowed_root, .. } => {
            let p = domain.resolve_local_artifact(del_uri)?;
            let f = open_regular_file_under_root(allowed_root, &p)?;
            let file_len = f.metadata().map_err(DbError::Io)?.len();
            if file_len > policy.max_single_file_bytes {
                return Err(DbError::PayloadTooLarge(format!(
                    "Iceberg equality delete file '{}' size {file_len} exceeds max_single_file_bytes",
                    p.display()
                )));
            }
            let reader = CountingFileChunkReader::new(
                f,
                file_len,
                Arc::clone(bytes_counter),
                policy.max_scan_bytes,
            );
            extract_from_reader(reader, field_id_to_name, policy, cell_bytes_acc, legacy)
        }
        IcebergDomain::Remote { mount, .. } => {
            let key = domain.resolve_remote_artifact_store_key(del_uri)?;
            if del_size > policy.max_single_file_bytes {
                return Err(DbError::PayloadTooLarge(format!(
                    "remote Iceberg equality delete file '{key}' exceeds max_single_file_bytes"
                )));
            }
            if let Some(actual_len) = mount.store.head_size(&key)? {
                if actual_len > policy.max_single_file_bytes {
                    return Err(DbError::PayloadTooLarge(format!(
                        "remote Iceberg equality delete file '{key}' size {actual_len} exceeds max_single_file_bytes"
                    )));
                }
                if actual_len >= 12 {
                    let reader = ObjectStoreRangeChunkReader::new(
                        Arc::clone(&mount.store),
                        key,
                        actual_len,
                        Arc::clone(bytes_counter),
                        policy.max_scan_bytes,
                    );
                    return extract_from_reader(reader, field_id_to_name, policy, cell_bytes_acc, legacy);
                }
            }
            let remaining = policy
                .max_scan_bytes
                .saturating_sub(bytes_counter.load(AtomicOrdering::Relaxed))
                .min(policy.max_single_file_bytes);
            let raw = mount.store.get_bounded(&key, remaining)?;
            charge_scan_bytes(bytes_counter, raw.len() as u64, policy.max_scan_bytes)?;
            extract_from_reader(Bytes::from(raw), field_id_to_name, policy, cell_bytes_acc, legacy)
        }
    }
}

fn read_iceberg_delete_parquet(
    domain: &IcebergDomain,
    del_uri: &str,
    del_size: u64,
    field_id_to_name: &HashMap<i32, String>,
    policy: &ExternalAccessPolicy,
    bytes_counter: &Arc<AtomicU64>,
    cell_bytes_acc: &mut usize,
) -> Result<(Vec<String>, Vec<Vec<JsonValue>>)> {
    let mut cols = Vec::new();
    let mut rows = Vec::new();
    let mut dummy_stats = ExternalScanStats::default();
    let opts = ExternalScanOptions::full();
    let empty_parts = BTreeMap::new();
    domain.scan_data_parquet(
        del_uri,
        del_size,
        &empty_parts,
        field_id_to_name,
        None,
        &[],
        &opts,
        policy,
        bytes_counter,
        &mut cols,
        &mut rows,
        &mut dummy_stats,
        cell_bytes_acc,
    )?;
    Ok((cols, rows))
}

fn parse_metadata_version_num_legacy(fname: &str) -> Option<i64> {
    fname
        .strip_prefix('v')?
        .strip_suffix(".metadata.json")?
        .parse::<i64>()
        .ok()
}

fn resolve_local_iceberg_meta_path(
    target: &Path,
    allowed_root: &Path,
    legacy: bool,
) -> Result<(PathBuf, PathBuf)> {
    let md = fs::symlink_metadata(target).map_err(DbError::Io)?;
    if md.file_type().is_symlink() {
        return Err(DbError::PermissionDenied(format!(
            "refusing symlinked Iceberg path '{}'",
            target.display()
        )));
    }
    if md.is_file() {
        let meta_dir = target
            .parent()
            .ok_or_else(|| DbError::InvalidArgument("metadata file has no parent".into()))?;
        let table_root = if meta_dir.file_name().and_then(|n| n.to_str()) == Some("metadata") {
            meta_dir.parent().unwrap_or(meta_dir).to_path_buf()
        } else {
            meta_dir.to_path_buf()
        };
        let (safe_root, _) = validate_local_target_under_root(&table_root, allowed_root)?;
        return Ok((safe_root, target.to_path_buf()));
    }

    let (meta_dir, _) = validate_local_target_under_root(&target.join("metadata"), allowed_root)?;
    let hint_path = meta_dir.join("version-hint.text");
    let hint_bytes = if hint_path.try_exists()? {
        let (safe_hint, _) = validate_local_target_under_root(&hint_path, allowed_root)?;
        Some(read_file_under_root_bounded(allowed_root, &safe_hint, 4096)?)
    } else {
        None
    };
    let hint = hint_bytes.as_deref().map(std::str::from_utf8).transpose()
        .map_err(|e| DbError::Corruption(format!("version-hint.text UTF-8 error: {e}")))?;
    if let Some(name) = crate::storage::iceberg::latest_iceberg_metadata_name(
        hint, |name| Ok(meta_dir.join(name).try_exists()?),
    )? {
        let (safe, _) = validate_local_target_under_root(&meta_dir.join(name), allowed_root)?;
        return Ok((target.to_path_buf(), safe));
    }

    if legacy {
        let mut best_num: Option<(i64, PathBuf)> = None;
        let mut best_lex: Option<(String, PathBuf)> = None;
        for entry in fs::read_dir(&meta_dir).map_err(DbError::Io)? {
            let entry = entry.map_err(DbError::Io)?;
            let fname = entry.file_name().to_string_lossy().into_owned();
            if !fname.ends_with(".metadata.json") {
                continue;
            }
            let (cand, _) = validate_local_target_under_root(&entry.path(), allowed_root)?;
            if let Some(num) = parse_metadata_version_num_legacy(&fname) {
                if best_num.as_ref().is_none_or(|(b, _)| num > *b) {
                    best_num = Some((num, cand));
                }
            } else if best_lex.as_ref().is_none_or(|(b, _)| fname > *b) {
                best_lex = Some((fname, cand));
            }
        }
        if let Some(p) = best_num
            .map(|(_, p)| p)
            .or_else(|| best_lex.map(|(_, p)| p))
        {
            return Ok((target.to_path_buf(), p));
        }
    } else {
        let mut candidates: HashMap<String, PathBuf> = HashMap::new();
        for entry in fs::read_dir(&meta_dir).map_err(DbError::Io)? {
            let entry = entry.map_err(DbError::Io)?;
            let fname = entry.file_name().to_string_lossy().into_owned();
            if fname.starts_with('.') || !fname.ends_with(".metadata.json") {
                continue;
            }
            let (cand, _) = validate_local_target_under_root(&entry.path(), allowed_root)?;
            candidates.insert(fname, cand);
        }
        if let Some(best_name) =
            crate::storage::iceberg::pick_latest_metadata_filename(candidates.keys().cloned())
            && let Some(p) = candidates.remove(&best_name)
        {
            return Ok((target.to_path_buf(), p));
        }
    }
    Err(DbError::NotFound(format!(
        "no Iceberg v2 metadata.json found under '{}'",
        meta_dir.display()
    )))
}

fn resolve_remote_iceberg_meta_key(
    mount: &ObjectStoreMount,
    bucket: &str,
    logical_prefix: &str,
    policy: &ExternalAccessPolicy,
    bytes_counter: &Arc<AtomicU64>,
    legacy: bool,
) -> Result<(String, String)> {
    let trimmed = collapse_slashes(logical_prefix);
    if trimmed.ends_with(".metadata.json") {
        let table_prefix = if let Some((p, _)) = trimmed.rsplit_once("/metadata/") {
            p.to_string()
        } else if trimmed.starts_with("metadata/") {
            String::new()
        } else {
            trimmed
                .rsplit_once('/')
                .map(|(p, _)| p.to_string())
                .unwrap_or_default()
        };
        return Ok((table_prefix, trimmed));
    }

    let join_rel = |rel: &str| -> String {
        if trimmed.is_empty() {
            rel.to_string()
        } else {
            format!("{trimmed}/{rel}")
        }
    };

    // RT4-P1-9 & RT4-P0-12: Cap remote `version-hint.text` at 4 KiB via `get_bounded` and charge
    // `bytes_counter` (failing closed on PayloadTooLarge instead of ignoring oversized hints!).
    let hint_logical = join_rel("metadata/version-hint.text");
    let hint_store_key = mount.resolve_key(bucket, &hint_logical);
    let hint_bytes = match mount.store.get_bounded(&hint_store_key, 4096) {
        Ok(bytes) => {
            charge_scan_bytes(bytes_counter, bytes.len() as u64, policy.max_scan_bytes)?;
            Some(bytes)
        }
        Err(e @ DbError::PayloadTooLarge(_)) => return Err(e),
        Err(_) => None,
    };
    let hint = hint_bytes.as_deref().and_then(|raw| std::str::from_utf8(raw).ok());
    if let Some(name) = crate::storage::iceberg::latest_iceberg_metadata_name(hint, |name| {
        let key = mount.resolve_key(bucket, &join_rel(&format!("metadata/{name}")));
        mount.store.exists(&key)
    })? {
        let key = join_rel(&format!("metadata/{name}"));
        return Ok((trimmed, key));
    }

    // RT4-P0-7 & RT4-P1-9: Append trailing `/` on list prefix, enforce MAX_DISCOVERY_ENTRIES,
    // skip cross-bucket keys in IncludeBucket mode, and require direct child of `metadata/`
    // (ZERO extra `/` after `metadata/`)!
    let meta_dir_logical = join_rel("metadata");
    let meta_dir_prefix = format!("{meta_dir_logical}/");
    let meta_dir_store = mount.resolve_list_prefix(bucket, &meta_dir_logical, true);
    let keys = mount.store.list(&meta_dir_store)?;
    if keys.len() > MAX_DISCOVERY_ENTRIES {
        return Err(DbError::PayloadTooLarge(format!(
            "remote Iceberg metadata listing returned {} keys, exceeding {MAX_DISCOVERY_ENTRIES} cap",
            keys.len()
        )));
    }
    let bucket_strip = format!("{bucket}/");
    if legacy {
        let mut best_num: Option<(i64, String)> = None;
        let mut best_lex: Option<String> = None;

        for sk in keys {
            if !sk.ends_with(".metadata.json") {
                continue;
            }
            let logical = match mount.key_mode {
                MountKeyMode::StripBucket => sk.trim_start_matches('/').to_string(),
                MountKeyMode::IncludeBucket => {
                    let Some(stripped) = sk.trim_start_matches('/').strip_prefix(&bucket_strip)
                    else {
                        continue;
                    };
                    stripped.to_string()
                }
            };
            // Must be a DIRECT child of `<table_prefix>/metadata/` (no prefix hijack, no subdirs!).
            let Some(fname) = logical.strip_prefix(&meta_dir_prefix) else {
                continue;
            };
            if fname.is_empty() || fname.contains('/') {
                continue;
            }
            if let Some(num) = parse_metadata_version_num_legacy(fname) {
                if best_num.as_ref().is_none_or(|(b, _)| num > *b) {
                    best_num = Some((num, logical));
                }
            } else if best_lex.as_ref().is_none_or(|b| logical > *b) {
                best_lex = Some(logical);
            }
        }

        if let Some(meta_logical) = best_num.map(|(_, k)| k).or(best_lex) {
            return Ok((trimmed, meta_logical));
        }
    } else {
        let mut candidates: HashMap<String, String> = HashMap::new();

        for sk in keys {
            if !sk.ends_with(".metadata.json") {
                continue;
            }
            let logical = match mount.key_mode {
                MountKeyMode::StripBucket => sk.trim_start_matches('/').to_string(),
                MountKeyMode::IncludeBucket => {
                    let Some(stripped) = sk.trim_start_matches('/').strip_prefix(&bucket_strip)
                    else {
                        continue;
                    };
                    stripped.to_string()
                }
            };
            // Must be a DIRECT child of `<table_prefix>/metadata/` (no prefix hijack, no subdirs!).
            let Some(fname) = logical.strip_prefix(&meta_dir_prefix) else {
                continue;
            };
            if fname.is_empty() || fname.starts_with('.') || fname.contains('/') {
                continue;
            }
            candidates.insert(fname.to_string(), logical);
        }

        if let Some(best_name) =
            crate::storage::iceberg::pick_latest_metadata_filename(candidates.keys().cloned())
            && let Some(meta_logical) = candidates.remove(&best_name)
        {
            return Ok((trimmed, meta_logical));
        }
    }
    Err(DbError::NotFound(format!(
        "no Iceberg metadata.json found under '{bucket}/{trimmed}'"
    )))
}

struct IcebergPartitionSpec {
    /// `(partition_field_name, source_column_name)` ONLY for `"identity"` transform fields.
    identity_fields: Vec<(String, String)>,
    /// `true` iff this partition spec has zero active non-void partition fields.
    is_unpartitioned: bool,
}

fn extract_canonical_partition_tuple(
    df: &JsonValue,
    legacy: bool,
) -> Vec<(String, CanonicalScalarKey)> {
    let Some(obj) = df.get("partition").and_then(|v| v.as_object()) else {
        return Vec::new();
    };
    obj.iter()
        .map(|(k, v)| (k.clone(), CanonicalScalarKey::from_json_with_mode(v, legacy)))
        .collect()
}

/// If a position-delete manifest entry targets a single data file — either via Iceberg v2's
/// `referenced_data_file` Avro `"string"` field or via identical `lower_bounds` and
/// `upper_bounds` for `file_path` (`2147483546`, which `decode_avro_datum` decodes from Avro
/// `"bytes"` as base64) — return candidate target paths so deletes targeting only pruned data
/// files can be skipped before opening the delete Parquet file without skipping active deletes.
pub(crate) fn extract_single_pos_delete_target_paths(del_file: &JsonValue) -> Option<Vec<String>> {
    if let Some(ref_path) = del_file
        .get("referenced_data_file")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        return Some(vec![ref_path.to_string()]);
    }
    fn bound_str(bounds: &JsonValue, field_id: i64) -> Option<&str> {
        if let Some(arr) = bounds.as_array() {
            for entry in arr {
                if entry.get("key").and_then(|v| v.as_i64()) == Some(field_id) {
                    return entry.get("value").and_then(|v| v.as_str());
                }
            }
        } else if let Some(obj) = bounds.as_object() {
            return obj.get(&field_id.to_string()).and_then(|v| v.as_str());
        }
        None
    }
    let lo = bound_str(
        del_file.get("lower_bounds")?,
        i64::from(ICEBERG_POS_DELETE_FILE_PATH_FIELD_ID),
    )?;
    let hi = bound_str(
        del_file.get("upper_bounds")?,
        i64::from(ICEBERG_POS_DELETE_FILE_PATH_FIELD_ID),
    )?;
    if lo.is_empty() || lo != hi {
        return None;
    }
    let mut candidates = Vec::with_capacity(2);
    match base64_decode_bounded(lo, 64 * 1024) {
        Ok(raw_bytes) => {
            if let Ok(decoded) = String::from_utf8(raw_bytes)
                && !decoded.is_empty()
            {
                candidates.push(decoded);
            }
        }
        Err(DbError::PayloadTooLarge(_)) => return None,
        Err(_) => {}
    }
    if !candidates.iter().any(|c| c == lo) {
        candidates.push(lo.to_string());
    }
    Some(candidates)
}

/// RT4-P0-14 & RT4-P0-11: Parse Iceberg `partition-specs` from `metadata.json` so partition
/// pruning ONLY uses fields whose transform is `"identity"`, and equality delete scoping knows
/// whether a partition spec is unpartitioned!
fn extract_iceberg_partition_specs(
    metadata: &JsonValue,
    field_id_to_name: &HashMap<i32, String>,
) -> (i32, HashMap<i32, IcebergPartitionSpec>) {
    let default_spec_id = metadata
        .get("default-spec-id")
        .and_then(|v| v.as_i64())
        .unwrap_or(0) as i32;
    let mut specs: HashMap<i32, IcebergPartitionSpec> = HashMap::new();

    let parse_fields = |fields_arr: &[JsonValue]| -> IcebergPartitionSpec {
        let mut identity_fields = Vec::new();
        let mut is_unpartitioned = true;
        for f in fields_arr {
            let transform = f
                .get("transform")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if !transform.eq_ignore_ascii_case("void") {
                is_unpartitioned = false;
            }
            if transform.eq_ignore_ascii_case("identity")
                && let Some(part_name) = f.get("name").and_then(|v| v.as_str())
            {
                let source_col = f
                    .get("source-id")
                    .and_then(|v| v.as_i64())
                    .and_then(|id| field_id_to_name.get(&(id as i32)))
                    .cloned()
                    .unwrap_or_else(|| part_name.to_string());
                identity_fields.push((part_name.to_string(), source_col));
            }
        }
        IcebergPartitionSpec {
            identity_fields,
            is_unpartitioned,
        }
    };

    if let Some(arr) = metadata.get("partition-specs").and_then(|v| v.as_array()) {
        for spec_obj in arr {
            let sid = spec_obj
                .get("spec-id")
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as i32;
            let fields = spec_obj
                .get("fields")
                .and_then(|v| v.as_array())
                .unwrap_or(&[]);
            specs.insert(sid, parse_fields(fields));
        }
    } else if let Some(v1_fields) = metadata.get("partition-spec").and_then(|v| v.as_array()) {
        specs.insert(0, parse_fields(v1_fields));
    }

    (default_spec_id, specs)
}

fn extract_iceberg_schema_fields(
    metadata: &JsonValue,
    explicit_schema_id: Option<i32>,
    legacy: bool,
) -> Vec<(i32, String)> {
    let target_id = explicit_schema_id
        .map(|id| id as i64)
        .unwrap_or_else(|| {
            metadata
                .get("current-schema-id")
                .and_then(|v| v.as_i64())
                .unwrap_or(0)
        });
    let chosen = if let Some(schemas) = metadata.get("schemas").and_then(|v| v.as_array()) {
        schemas
            .iter()
            .find(|s| s.get("schema-id").and_then(|v| v.as_i64()) == Some(target_id))
            .or_else(|| schemas.first())
    } else if legacy {
        None
    } else {
        metadata.get("schema")
    };
    let Some(schema_obj) = chosen else {
        return Vec::new();
    };
    schema_obj
        .get("fields")
        .and_then(|v| v.as_array())
        .map(|fields| {
            fields
                .iter()
                .filter_map(|f| {
                    let id = f.get("id").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let name = f.get("name").and_then(|n| n.as_str())?.to_string();
                    Some((id, name))
                })
                .collect()
        })
        .unwrap_or_default()
}

// =============================================================================
// Section 8: KMS-Encrypted Tenant-Isolated ExternalTableCatalog (`TEXT01`)
// =============================================================================

/// Storage format of a registered external table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalTableFormat {
    Parquet,
    Iceberg,
}

impl ExternalTableFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Parquet => "PARQUET",
            Self::Iceberg => "ICEBERG",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "PARQUET" => Ok(Self::Parquet),
            "ICEBERG" | "ICEBERG_V2" => Ok(Self::Iceberg),
            other => Err(DbError::InvalidArgument(format!(
                "unsupported external table format '{other}' (expected PARQUET or ICEBERG)"
            ))),
        }
    }
}

/// Persisted tenant-scoped external table registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalTableEntry {
    pub name: String,
    pub tenant_id: String,
    pub format: ExternalTableFormat,
    pub location: String,
    pub properties: BTreeMap<String, String>,
    pub created_at_ns: u64,
}

impl ExternalTableEntry {
    fn to_json(&self) -> JsonValue {
        let mut props = BTreeMap::new();
        for (k, v) in &self.properties {
            props.insert(k.clone(), JsonValue::String(v.clone()));
        }
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("tenant_id".into(), JsonValue::String(self.tenant_id.clone()));
        m.insert(
            "format".into(),
            JsonValue::String(self.format.as_str().into()),
        );
        m.insert("location".into(), JsonValue::String(self.location.clone()));
        m.insert("properties".into(), JsonValue::Object(props));
        m.insert(
            "created_at_ns".into(),
            JsonValue::Int(self.created_at_ns as i64),
        );
        JsonValue::Object(m)
    }

    fn from_json(v: &JsonValue) -> Result<Self> {
        let name = v
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("TEXT01 catalog entry missing 'name'".into()))?
            .to_string();
        validate_iceberg_ident(&name)?;
        let tenant_id = v
            .get("tenant_id")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("TEXT01 catalog entry missing 'tenant_id'".into()))?
            .to_string();
        validate_iceberg_ident(&tenant_id)?;
        let fmt_str = v
            .get("format")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("TEXT01 catalog entry missing 'format'".into()))?;
        let format = ExternalTableFormat::parse(fmt_str)?;
        let location = v
            .get("location")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("TEXT01 catalog entry missing 'location'".into()))?
            .to_string();
        validate_raw_uri_chars(&location, "catalog entry location")?;
        let mut properties = BTreeMap::new();
        if let Some(pm) = v.get("properties").and_then(|x| x.as_object()) {
            for (k, val) in pm {
                if let Some(s) = val.as_str() {
                    properties.insert(k.clone(), s.to_string());
                }
            }
        }
        let created_at_ns = v
            .get("created_at_ns")
            .and_then(|x| x.as_u64())
            .unwrap_or_else(now_unix_nanos);
        Ok(Self {
            name,
            tenant_id,
            format,
            location,
            properties,
            created_at_ns,
        })
    }
}

/// Parsed representation of `CREATE EXTERNAL TABLE <name> FORMAT PARQUET|ICEBERG LOCATION '<uri>'`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCreateExternalTable {
    pub name: String,
    pub format: ExternalTableFormat,
    pub location: String,
}

/// Parse a `CREATE EXTERNAL TABLE <name> FORMAT PARQUET|ICEBERG LOCATION '<uri>'` DDL statement.
pub fn parse_create_external_table_ddl(sql: &str) -> Result<ParsedCreateExternalTable> {
    let trimmed = sql.trim().trim_end_matches(';').trim();
    let upper = trimmed.to_ascii_uppercase();
    let prefix = "CREATE EXTERNAL TABLE ";
    if !upper.starts_with(prefix) {
        return Err(DbError::QueryParse(
            "expected 'CREATE EXTERNAL TABLE <name> FORMAT PARQUET|ICEBERG LOCATION ...'".into(),
        ));
    }
    let rest = trimmed[prefix.len()..].trim();
    let rest_upper = rest.to_ascii_uppercase();
    let fmt_pos = rest_upper.find(" FORMAT ").ok_or_else(|| {
        DbError::QueryParse("CREATE EXTERNAL TABLE missing 'FORMAT PARQUET|ICEBERG' clause".into())
    })?;
    let name = rest[..fmt_pos].trim().trim_matches('"').trim_matches('`');
    validate_iceberg_ident(name)?;

    let after_fmt = rest[fmt_pos + " FORMAT ".len()..].trim();
    let after_fmt_upper = after_fmt.to_ascii_uppercase();
    let loc_pos = after_fmt_upper.find(" LOCATION ").ok_or_else(|| {
        DbError::QueryParse("CREATE EXTERNAL TABLE missing 'LOCATION <uri>' clause".into())
    })?;
    let format_str = after_fmt[..loc_pos].trim();
    let format = ExternalTableFormat::parse(format_str)?;

    let raw_loc = after_fmt[loc_pos + " LOCATION ".len()..].trim();
    let location = if (raw_loc.starts_with('\'') && raw_loc.ends_with('\'') && raw_loc.len() >= 2)
        || (raw_loc.starts_with('"') && raw_loc.ends_with('"') && raw_loc.len() >= 2)
    {
        &raw_loc[1..raw_loc.len() - 1]
    } else {
        return Err(DbError::QueryParse(
            "CREATE EXTERNAL TABLE LOCATION must be a quoted string literal".into(),
        ));
    };
    validate_raw_uri_chars(location, "external table location")?;

    Ok(ParsedCreateExternalTable {
        name: name.to_string(),
        format,
        location: location.to_string(),
    })
}

struct ExternalCatalogState {
    key_ring: Option<KeyRing>,
    /// Keyed by `(tenant_id_lower, table_name_lower)` for strict multi-tenant isolation.
    entries: BTreeMap<(String, String), ExternalTableEntry>,
}

/// Persistent, tenant-isolated, KMS TDE-encrypted catalog of named external Parquet & Iceberg v2
/// tables (`TEXT01` magic + AEAD `KeyRing` + outer `CRC32C` + atomic `0600` persistence).
pub struct ExternalTableCatalog {
    catalog_path: PathBuf,
    state: RwLock<ExternalCatalogState>,
}

impl ExternalTableCatalog {
    /// Open or initialize an [`ExternalTableCatalog`] in `dir_or_file` with optional KMS [`KeyRing`].
    ///
    /// If `dir_or_file` is a directory (or has no `.text01`/`.tcat` extension), stores the catalog
    /// atomically at `<dir>/external_lake_catalog.text01` with `0600` permissions.
    pub fn open(dir_or_file: impl AsRef<Path>, key_ring: Option<KeyRing>) -> Result<Self> {
        let p = dir_or_file.as_ref();
        let catalog_path = if p.is_dir()
            || p.extension()
                .and_then(|e| e.to_str())
                .is_none_or(|ext| !matches!(ext, "text01" | "tcat" | "bin"))
        {
            ensure_non_symlink_dir(p)?;
            p.join("external_lake_catalog.text01")
        } else {
            if let Some(parent) = p.parent() {
                ensure_non_symlink_dir(parent)?;
            }
            p.to_path_buf()
        };

        let entries = if catalog_path.exists() {
            let raw = read_file_bounded_nofollow(&catalog_path, MAX_EXTERNAL_CATALOG_BYTES)?;
            decode_text01_catalog(&raw, key_ring.as_ref())?
        } else {
            BTreeMap::new()
        };

        Ok(Self {
            catalog_path,
            state: RwLock::new(ExternalCatalogState { key_ring, entries }),
        })
    }

    /// Return the on-disk `TEXT01` catalog file path.
    pub fn catalog_path(&self) -> &Path {
        &self.catalog_path
    }

    /// RT5-P1-2 Helper: Atomically swap the active KMS [`KeyRing`] and re-encrypt the full
    /// `TEXT01` external table catalog on disk (`0600`), preserving every registered table entry
    /// verbatim (including `created_at_ns`, `properties`, `tenant_id`, and `location`)!
    pub fn reencrypt_with_keyring(&self, key_ring: KeyRing) -> Result<()> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| DbError::LockPoisoned("ExternalTableCatalog lock poisoned".into()))?;
        let encoded = encode_text01_catalog(&guard.entries, Some(&key_ring))?;
        atomic_write_file_0600(&self.catalog_path, &encoded)?;
        guard.key_ring = Some(key_ring);
        Ok(())
    }

    /// Register a new tenant-isolated external table after validating identifiers, reserved built-in
    /// table protection, policy tenant authorization (RT4-P0-13), and fail-closed
    /// `policy.resolve_location(location)` checks.
    pub fn register_table(
        &self,
        tenant_id: &str,
        name: &str,
        format: ExternalTableFormat,
        location: &str,
        policy: &ExternalAccessPolicy,
        properties: BTreeMap<String, String>,
    ) -> Result<ExternalTableEntry> {
        validate_iceberg_ident(tenant_id)?;
        validate_iceberg_ident(name)?;
        // RT4-P0-13: Enforce policy-bound tenant_id & is_admin!
        policy.authorize_tenant_operation(tenant_id, false)?;
        if is_reserved_table_name(name) {
            return Err(DbError::InvalidArgument(format!(
                "cannot shadow reserved built-in TrajectDB table '{name}'"
            )));
        }
        // Fail-closed location validation (rejects traversal, symlink escape, SSRF, disallowed buckets).
        if let ExternalLocation::ObjectStore { scheme, bucket, .. } = policy.resolve_location(location)? {
            policy.resolve_object_store(scheme, &bucket)?;
        }

        let key = (tenant_id.to_ascii_lowercase(), name.to_ascii_lowercase());
        let mut guard = self
            .state
            .write()
            .map_err(|_| DbError::LockPoisoned("ExternalTableCatalog lock poisoned".into()))?;
        if guard.entries.contains_key(&key) {
            return Err(DbError::InvalidArgument(format!(
                "external table '{name}' already exists for tenant '{tenant_id}'"
            )));
        }
        let entry = ExternalTableEntry {
            name: name.to_string(),
            tenant_id: tenant_id.to_string(),
            format,
            location: location.to_string(),
            properties,
            created_at_ns: now_unix_nanos(),
        };
        let mut next = guard.entries.clone();
        next.insert(key, entry.clone());
        let encoded = encode_text01_catalog(&next, guard.key_ring.as_ref())?;
        atomic_write_file_0600(&self.catalog_path, &encoded)?;
        guard.entries = next;
        Ok(entry)
    }

    /// Parse and register a `CREATE EXTERNAL TABLE ... FORMAT ... LOCATION '...'` statement.
    pub fn create_from_ddl(
        &self,
        tenant_id: &str,
        ddl: &str,
        policy: &ExternalAccessPolicy,
    ) -> Result<ExternalTableEntry> {
        let parsed = parse_create_external_table_ddl(ddl)?;
        self.register_table(
            tenant_id,
            &parsed.name,
            parsed.format,
            &parsed.location,
            policy,
            BTreeMap::new(),
        )
    }

    /// Retrieve a table owned by `owner_tenant`, strictly enforcing cross-tenant isolation
    /// (`PermissionDenied` if `!is_admin && caller_tenant != owner_tenant`).
    pub fn get_table(
        &self,
        caller_tenant: &str,
        is_admin: bool,
        owner_tenant: &str,
        name: &str,
    ) -> Result<ExternalTableEntry> {
        validate_iceberg_ident(caller_tenant)?;
        validate_iceberg_ident(owner_tenant)?;
        validate_iceberg_ident(name)?;
        if !is_admin && !caller_tenant.eq_ignore_ascii_case(owner_tenant) {
            return Err(DbError::PermissionDenied(format!(
                "cross-tenant access denied: tenant '{caller_tenant}' cannot access external table '{name}' owned by '{owner_tenant}'"
            )));
        }
        let key = (owner_tenant.to_ascii_lowercase(), name.to_ascii_lowercase());
        let guard = self
            .state
            .read()
            .map_err(|_| DbError::LockPoisoned("ExternalTableCatalog lock poisoned".into()))?;
        guard.entries.get(&key).cloned().ok_or_else(|| {
            DbError::NotFound(format!(
                "external table '{owner_tenant}.{name}' not found"
            ))
        })
    }

    /// Resolve a table by `name` for `caller_tenant`:
    /// - Returns `(caller_tenant, name)` if it exists.
    /// - If absent for `caller_tenant` but owned by another tenant:
    ///   - Non-admin => fails closed with [`DbError::PermissionDenied`] (cross-tenant denial!).
    ///   - Admin => returns the unique match if unambiguous, else `InvalidArgument`.
    pub fn resolve_table(
        &self,
        caller_tenant: &str,
        is_admin: bool,
        name: &str,
    ) -> Result<ExternalTableEntry> {
        validate_iceberg_ident(caller_tenant)?;
        validate_iceberg_ident(name)?;
        let t_low = caller_tenant.to_ascii_lowercase();
        let n_low = name.to_ascii_lowercase();
        let guard = self
            .state
            .read()
            .map_err(|_| DbError::LockPoisoned("ExternalTableCatalog lock poisoned".into()))?;
        if let Some(entry) = guard.entries.get(&(t_low, n_low.clone())) {
            return Ok(entry.clone());
        }
        let other_matches: Vec<&ExternalTableEntry> = guard
            .entries
            .iter()
            .filter(|((_, tbl), _)| tbl == &n_low)
            .map(|(_, e)| e)
            .collect();
        if other_matches.is_empty() {
            return Err(DbError::NotFound(format!(
                "external table '{name}' not found"
            )));
        }
        if !is_admin {
            return Err(DbError::PermissionDenied(format!(
                "cross-tenant access denied: tenant '{caller_tenant}' cannot access external table '{name}'"
            )));
        }
        if other_matches.len() == 1 {
            return Ok(other_matches[0].clone());
        }
        Err(DbError::InvalidArgument(format!(
            "external table name '{name}' is ambiguous across multiple tenants; specify owner tenant explicitly"
        )))
    }

    /// Drop an external table registration with strict tenant authorization.
    pub fn drop_table(
        &self,
        caller_tenant: &str,
        is_admin: bool,
        owner_tenant: &str,
        name: &str,
    ) -> Result<bool> {
        validate_iceberg_ident(caller_tenant)?;
        validate_iceberg_ident(owner_tenant)?;
        validate_iceberg_ident(name)?;
        if !is_admin && !caller_tenant.eq_ignore_ascii_case(owner_tenant) {
            return Err(DbError::PermissionDenied(format!(
                "cross-tenant drop denied: tenant '{caller_tenant}' cannot drop '{owner_tenant}.{name}'"
            )));
        }
        let key = (owner_tenant.to_ascii_lowercase(), name.to_ascii_lowercase());
        let mut guard = self
            .state
            .write()
            .map_err(|_| DbError::LockPoisoned("ExternalTableCatalog lock poisoned".into()))?;
        if !guard.entries.contains_key(&key) {
            return Ok(false);
        }
        let mut next = guard.entries.clone();
        next.remove(&key);
        let encoded = encode_text01_catalog(&next, guard.key_ring.as_ref())?;
        atomic_write_file_0600(&self.catalog_path, &encoded)?;
        guard.entries = next;
        Ok(true)
    }

    /// List external tables visible to `caller_tenant` (admins see all; tenants see ONLY their own).
    pub fn list_tables(
        &self,
        caller_tenant: &str,
        is_admin: bool,
    ) -> Result<Vec<ExternalTableEntry>> {
        validate_iceberg_ident(caller_tenant)?;
        let guard = self
            .state
            .read()
            .map_err(|_| DbError::LockPoisoned("ExternalTableCatalog lock poisoned".into()))?;
        Ok(guard
            .entries
            .values()
            .filter(|e| is_admin || e.tenant_id.eq_ignore_ascii_case(caller_tenant))
            .cloned()
            .collect())
    }
}

fn encode_text01_catalog(
    entries: &BTreeMap<(String, String), ExternalTableEntry>,
    key_ring: Option<&KeyRing>,
) -> Result<Vec<u8>> {
    let arr: Vec<JsonValue> = entries.values().map(ExternalTableEntry::to_json).collect();
    let mut root = BTreeMap::new();
    root.insert("version".into(), JsonValue::Int(1));
    root.insert("tables".into(), JsonValue::Array(arr));
    let json_bytes = JsonValue::Object(root).to_canonical_string().into_bytes();

    let (flags, payload) = match key_ring {
        Some(kr) => (
            EXTERNAL_CATALOG_FLAG_ENCRYPTED,
            kr.encrypt(EXTERNAL_CATALOG_AAD, &json_bytes)?,
        ),
        None => (EXTERNAL_CATALOG_FLAG_PLAINTEXT, json_bytes),
    };

    let payload_len = u32::try_from(payload.len())
        .map_err(|_| DbError::PayloadTooLarge("TEXT01 catalog payload exceeds u32".into()))?;
    let total_len = EXTERNAL_CATALOG_HEADER_LEN + payload.len() + EXTERNAL_CATALOG_TRAILER_LEN;
    if (total_len as u64) > MAX_EXTERNAL_CATALOG_BYTES {
        return Err(DbError::PayloadTooLarge(format!(
            "TEXT01 catalog size {total_len} exceeds {MAX_EXTERNAL_CATALOG_BYTES} byte cap"
        )));
    }

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(EXTERNAL_CATALOG_MAGIC);
    out.push(flags);
    out.push(0u8);
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&payload);
    let checksum = crc32c(&out);
    out.extend_from_slice(&checksum.to_le_bytes());
    Ok(out)
}

fn decode_text01_catalog(
    bytes: &[u8],
    key_ring: Option<&KeyRing>,
) -> Result<BTreeMap<(String, String), ExternalTableEntry>> {
    if bytes.len() < EXTERNAL_CATALOG_HEADER_LEN + EXTERNAL_CATALOG_TRAILER_LEN {
        return Err(DbError::Corruption(format!(
            "truncated TEXT01 external catalog ({} bytes)",
            bytes.len()
        )));
    }
    if &bytes[0..6] != EXTERNAL_CATALOG_MAGIC {
        return Err(DbError::Corruption(
            "invalid external catalog magic (expected 'TEXT01')".into(),
        ));
    }
    let body = &bytes[..bytes.len() - EXTERNAL_CATALOG_TRAILER_LEN];
    let stored_crc = u32::from_le_bytes(
        bytes[bytes.len() - EXTERNAL_CATALOG_TRAILER_LEN..]
            .try_into()
            .map_err(|_| DbError::Corruption("TEXT01 CRC slice mismatch".into()))?,
    );
    let computed_crc = crc32c(body);
    if stored_crc != computed_crc {
        return Err(DbError::Corruption(format!(
            "TEXT01 external catalog CRC32C mismatch (stored={stored_crc:#010x}, computed={computed_crc:#010x})"
        )));
    }

    let flags = bytes[6];
    let reserved = bytes[7];
    if reserved != 0 {
        return Err(DbError::Corruption(format!(
            "unsupported TEXT01 reserved byte {reserved}"
        )));
    }
    let payload_len = u32::from_le_bytes(
        bytes[8..12]
            .try_into()
            .map_err(|_| DbError::Corruption("TEXT01 payload_len slice mismatch".into()))?,
    ) as usize;
    let expected_total = EXTERNAL_CATALOG_HEADER_LEN + payload_len + EXTERNAL_CATALOG_TRAILER_LEN;
    if expected_total != bytes.len() {
        return Err(DbError::Corruption(format!(
            "TEXT01 catalog length mismatch: header declares {expected_total}, got {}",
            bytes.len()
        )));
    }
    let payload = &bytes[EXTERNAL_CATALOG_HEADER_LEN..EXTERNAL_CATALOG_HEADER_LEN + payload_len];

    let plaintext = match flags {
        EXTERNAL_CATALOG_FLAG_ENCRYPTED => {
            let kr = key_ring.ok_or_else(|| {
                DbError::PermissionDenied(
                    "TEXT01 external catalog is KMS TDE-encrypted but no KeyRing was provided"
                        .into(),
                )
            })?;
            kr.decrypt(EXTERNAL_CATALOG_AAD, payload)?
        }
        EXTERNAL_CATALOG_FLAG_PLAINTEXT => {
            if key_ring.is_some() {
                return Err(DbError::Corruption(
                    "plaintext TEXT01 catalog rejected while KMS KeyRing is configured (downgrade protection)"
                        .into(),
                ));
            }
            payload.to_vec()
        }
        other => {
            return Err(DbError::Corruption(format!(
                "unknown TEXT01 catalog flags {other:#04x}"
            )));
        }
    };

    let text = std::str::from_utf8(&plaintext)
        .map_err(|e| DbError::Corruption(format!("TEXT01 catalog JSON UTF-8 error: {e}")))?;
    let parsed = json::parse(text)?;
    let mut entries = BTreeMap::new();
    if let Some(arr) = parsed.get("tables").and_then(|v| v.as_array()) {
        for item in arr {
            let entry = ExternalTableEntry::from_json(item)?;
            let key = (
                entry.tenant_id.to_ascii_lowercase(),
                entry.name.to_ascii_lowercase(),
            );
            entries.insert(key, entry);
        }
    }
    Ok(entries)
}

fn ensure_non_symlink_dir(dir: &Path) -> Result<()> {
    if let Ok(md) = fs::symlink_metadata(dir)
        && md.file_type().is_symlink()
    {
        return Err(DbError::PermissionDenied(format!(
            "refusing symlinked catalog directory '{}'",
            dir.display()
        )));
    }
    fs::create_dir_all(dir).map_err(DbError::Io)?;
    if fs::symlink_metadata(dir)?.file_type().is_symlink() {
        return Err(DbError::PermissionDenied(format!(
            "refusing symlinked catalog directory '{}'",
            dir.display()
        )));
    }
    Ok(())
}

/// Crash-safe atomic file write with explicit `0600` owner-only permissions and fsync.
fn atomic_write_file_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_non_symlink_dir(parent)?;
    if let Ok(md) = fs::symlink_metadata(path)
        && md.file_type().is_symlink()
    {
        return Err(DbError::PermissionDenied(format!(
            "refusing to overwrite symlinked catalog file '{}'",
            path.display()
        )));
    }
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("external_lake_catalog.text01");
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let tmp = parent.join(format!(
        ".{fname}.{}.{}.{}.tmp",
        std::process::id(),
        seq,
        now_unix_nanos()
    ));

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp).map_err(DbError::Io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = f.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(DbError::Io(e));
        }
    }
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(DbError::Io(e));
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(DbError::Io(e));
    }
    let _ = crate::storage::kernel_io::sync_dir(parent);
    Ok(())
}

// =============================================================================
// Section 9: Hybrid Lake+Hot Join Helper (`FederatedLakeExecutor`)
// =============================================================================

/// Join semantics for hybrid live-hot TrajectDB rows (left) joined with an external lake scan (right).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FederatedJoinType {
    /// Emit only `(hot_row, ext_row)` pairs where non-null join keys match.
    Inner,
    /// Preserve every live `hot_row`, padding unmatched rows with `JsonValue::Null` for external columns.
    Left,
}

/// Target external data lake table for a federated scan or join.
#[derive(Debug, Clone)]
pub enum FederatedExternalSource {
    Parquet {
        location: String,
    },
    Iceberg {
        location: String,
        time_travel: ExternalTimeTravel,
    },
    CatalogTable {
        caller_tenant: String,
        is_admin: bool,
        table_name: String,
        time_travel: ExternalTimeTravel,
    },
}

/// Specification for executing a Zero-ETL hybrid join between hot TrajectDB rows and an external
/// Parquet or Iceberg v2 lake table.
#[derive(Debug, Clone)]
pub struct FederatedJoinSpec {
    pub source: FederatedExternalSource,
    pub join_type: FederatedJoinType,
    pub hot_join_column: String,
    pub external_join_column: String,
    /// Optional external columns to include in the joined output (`None` = all external columns).
    pub external_projection: Option<Vec<String>>,
    /// Optional predicate pushed down into the external lake scan.
    pub external_predicate: Option<ExternalPredicate>,
    /// Prefix used to disambiguate colliding external column names (defaults to `"ext"`).
    pub external_alias: Option<String>,
    /// Automatically synthesize an `IN (...)` semi-join predicate from distinct hot join keys to
    /// prune external partitions and Parquet row groups before scanning!
    pub enable_semi_join_pushdown: bool,
    /// Anti-DoS cap on total joined output rows (defaults to `policy.max_rows_per_scan`).
    pub max_output_rows: Option<usize>,
}

impl FederatedJoinSpec {
    pub fn inner_parquet(
        location: impl Into<String>,
        hot_join_column: impl Into<String>,
        external_join_column: impl Into<String>,
    ) -> Self {
        Self {
            source: FederatedExternalSource::Parquet {
                location: location.into(),
            },
            join_type: FederatedJoinType::Inner,
            hot_join_column: hot_join_column.into(),
            external_join_column: external_join_column.into(),
            external_projection: None,
            external_predicate: None,
            external_alias: None,
            enable_semi_join_pushdown: true,
            max_output_rows: None,
        }
    }

    pub fn left_parquet(
        location: impl Into<String>,
        hot_join_column: impl Into<String>,
        external_join_column: impl Into<String>,
    ) -> Self {
        let mut s = Self::inner_parquet(location, hot_join_column, external_join_column);
        s.join_type = FederatedJoinType::Left;
        s
    }

    pub fn inner_iceberg(
        location: impl Into<String>,
        time_travel: ExternalTimeTravel,
        hot_join_column: impl Into<String>,
        external_join_column: impl Into<String>,
    ) -> Self {
        Self {
            source: FederatedExternalSource::Iceberg {
                location: location.into(),
                time_travel,
            },
            join_type: FederatedJoinType::Inner,
            hot_join_column: hot_join_column.into(),
            external_join_column: external_join_column.into(),
            external_projection: None,
            external_predicate: None,
            external_alias: None,
            enable_semi_join_pushdown: true,
            max_output_rows: None,
        }
    }

    pub fn left_iceberg(
        location: impl Into<String>,
        time_travel: ExternalTimeTravel,
        hot_join_column: impl Into<String>,
        external_join_column: impl Into<String>,
    ) -> Self {
        let mut s = Self::inner_iceberg(location, time_travel, hot_join_column, external_join_column);
        s.join_type = FederatedJoinType::Left;
        s
    }

    pub fn with_projection<I, S>(mut self, cols: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.external_projection = Some(cols.into_iter().map(Into::into).collect());
        self
    }

    pub fn with_predicate(mut self, predicate: ExternalPredicate) -> Self {
        self.external_predicate = Some(predicate);
        self
    }

    pub fn with_alias(mut self, alias: impl Into<String>) -> Self {
        self.external_alias = Some(alias.into());
        self
    }

    pub fn with_semi_join_pushdown(mut self, enabled: bool) -> Self {
        self.enable_semi_join_pushdown = enabled;
        self
    }

    pub fn with_max_output_rows(mut self, max_rows: usize) -> Self {
        self.max_output_rows = Some(max_rows);
        self
    }
}

/// Output of a hybrid live-hot + external lakehouse join.
#[derive(Debug, Clone)]
pub struct FederatedJoinResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<JsonValue>>,
    pub hot_rows_input: usize,
    pub external_scan_stats: ExternalScanStats,
    pub matched_hot_rows: usize,
    pub unmatched_hot_rows: usize,
}

/// High-level Zero-ETL federated lakehouse executor combining [`ExternalParquetScanner`],
/// [`ExternalIcebergScanner`], optional [`ExternalTableCatalog`], and hybrid hot+lake joins.
#[derive(Clone)]
pub struct FederatedLakeExecutor {
    policy: ExternalAccessPolicy,
    catalog: Option<Arc<ExternalTableCatalog>>,
}

impl FederatedLakeExecutor {
    pub fn new(policy: ExternalAccessPolicy) -> Self {
        Self {
            policy,
            catalog: None,
        }
    }

    pub fn with_catalog(mut self, catalog: Arc<ExternalTableCatalog>) -> Self {
        self.catalog = Some(catalog);
        self
    }

    pub fn policy(&self) -> &ExternalAccessPolicy {
        &self.policy
    }

    pub fn catalog(&self) -> Option<&Arc<ExternalTableCatalog>> {
        self.catalog.as_ref()
    }

    pub fn scan_parquet(
        &self,
        location: &str,
        options: &ExternalScanOptions,
    ) -> Result<ExternalTableResult> {
        ExternalParquetScanner::new(self.policy.clone()).scan(location, options)
    }

    pub fn scan_iceberg(
        &self,
        location: &str,
        time_travel: &ExternalTimeTravel,
        options: &ExternalScanOptions,
    ) -> Result<ExternalTableResult> {
        ExternalIcebergScanner::new(self.policy.clone()).scan(location, time_travel, options)
    }

    pub fn scan_catalog_table(
        &self,
        caller_tenant: &str,
        is_admin: bool,
        table_name: &str,
        time_travel: &ExternalTimeTravel,
        options: &ExternalScanOptions,
    ) -> Result<ExternalTableResult> {
        // RT4-P0-13: Enforce policy-bound tenant_id & is_admin BEFORE resolving catalog entries!
        self.policy
            .authorize_tenant_operation(caller_tenant, is_admin)?;
        let catalog = self.catalog.as_ref().ok_or_else(|| {
            DbError::InvalidArgument(
                "FederatedLakeExecutor has no ExternalTableCatalog attached".into(),
            )
        })?;
        let entry = catalog.resolve_table(caller_tenant, is_admin, table_name)?;
        match entry.format {
            ExternalTableFormat::Parquet => {
                if !matches!(time_travel, ExternalTimeTravel::Latest) {
                    return Err(DbError::InvalidArgument(format!(
                        "time-travel is only supported on Iceberg tables, not Parquet table '{}'",
                        entry.name
                    )));
                }
                self.scan_parquet(&entry.location, options)
            }
            ExternalTableFormat::Iceberg => {
                self.scan_iceberg(&entry.location, time_travel, options)
            }
        }
    }

    /// Execute an exact `INNER` or `LEFT` Zero-ETL join between live hot TrajectDB rows
    /// (`spans` / `scores` / custom tables) and an external Parquet or Iceberg v2 lake scan,
    /// pushing down both caller predicates AND automatic semi-join key filters + column projection!
    pub fn federated_join_with_hot_rows(
        &self,
        hot_columns: &[String],
        hot_rows: &[Vec<JsonValue>],
        spec: &FederatedJoinSpec,
    ) -> Result<FederatedJoinResult> {
        let hot_key_idx = hot_columns
            .iter()
            .position(|c| c == &spec.hot_join_column)
            .or_else(|| {
                hot_columns
                    .iter()
                    .position(|c| c.eq_ignore_ascii_case(&spec.hot_join_column))
            })
            .ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "hot join column '{}' not found in hot columns {:?}",
                    spec.hot_join_column, hot_columns
                ))
            })?;

        for (ri, r) in hot_rows.iter().enumerate() {
            if r.len() != hot_columns.len() {
                return Err(DbError::InvalidArgument(format!(
                    "hot row {ri} width {} != hot_columns len {}",
                    r.len(),
                    hot_columns.len()
                )));
            }
        }

        let legacy = crate::cluster::apply_level::legacy_lake_reader_active();
        // RT4-P0-13: ALWAYS validate catalog ACL, policy tenant_id/is_admin, AND
        // `policy.resolve_location` BEFORE the `hot_rows.is_empty()` fast return!
        match &spec.source {
            FederatedExternalSource::Parquet { location }
            | FederatedExternalSource::Iceberg { location, .. } => {
                let _ = self.policy.resolve_location_with_mode(location, legacy)?;
            }
            FederatedExternalSource::CatalogTable {
                caller_tenant,
                is_admin,
                table_name,
                time_travel,
            } => {
                self.policy
                    .authorize_tenant_operation(caller_tenant, *is_admin)?;
                let catalog = self.catalog.as_ref().ok_or_else(|| {
                    DbError::InvalidArgument(
                        "FederatedLakeExecutor has no ExternalTableCatalog attached".into(),
                    )
                })?;
                let entry = catalog.resolve_table(caller_tenant, *is_admin, table_name)?;
                if entry.format == ExternalTableFormat::Parquet
                    && !matches!(time_travel, ExternalTimeTravel::Latest)
                {
                    return Err(DbError::InvalidArgument(format!(
                        "time-travel is only supported on Iceberg tables, not Parquet table '{}'",
                        entry.name
                    )));
                }
                let _ = self
                    .policy
                    .resolve_location_with_mode(&entry.location, legacy)?;
            }
        }

        // Empty hot input -> neither INNER nor LEFT join emits any rows (zero lake I/O!).
        if hot_rows.is_empty() {
            let mut cols = hot_columns.to_vec();
            if let Some(ref ext_proj) = spec.external_projection {
                let alias = spec.external_alias.as_deref().unwrap_or("ext");
                for c in ext_proj {
                    if cols.iter().any(|hc| hc.eq_ignore_ascii_case(c)) {
                        cols.push(format!("{alias}.{c}"));
                    } else {
                        cols.push(c.clone());
                    }
                }
            }
            return Ok(FederatedJoinResult {
                columns: cols,
                rows: Vec::new(),
                hot_rows_input: 0,
                external_scan_stats: ExternalScanStats::default(),
                matched_hot_rows: 0,
                unmatched_hot_rows: 0,
            });
        }

        // Ensure `external_join_column` is scanned even if the caller omitted it from output projection.
        let mut scan_proj: Option<Vec<String>> = None;
        let mut keep_ext_output_cols: Option<Vec<String>> = None;
        if let Some(ref req_proj) = spec.external_projection {
            keep_ext_output_cols = Some(req_proj.clone());
            let mut merged = req_proj.clone();
            let has_join_col = if legacy {
                merged
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(&spec.external_join_column))
            } else {
                merged.iter().any(|c| c == &spec.external_join_column)
            };
            if !has_join_col {
                merged.push(spec.external_join_column.clone());
            }
            scan_proj = Some(merged);
        }

        // Synthesize exact semi-join `IN (...)` predicate pushdown when distinct hot keys are bounded.
        let effective_predicate = build_semi_join_predicate(
            hot_rows,
            hot_key_idx,
            &spec.external_join_column,
            spec.external_predicate.as_ref(),
            spec.enable_semi_join_pushdown,
            legacy,
        );

        let scan_opts = ExternalScanOptions {
            projection: scan_proj,
            predicate: effective_predicate,
            limit: None,
            row_policy: Vec::new(),
        };

        let ext_res = match &spec.source {
            FederatedExternalSource::Parquet { location } => {
                self.scan_parquet(location, &scan_opts)?
            }
            FederatedExternalSource::Iceberg {
                location,
                time_travel,
            } => self.scan_iceberg(location, time_travel, &scan_opts)?,
            FederatedExternalSource::CatalogTable {
                caller_tenant,
                is_admin,
                table_name,
                time_travel,
            } => self.scan_catalog_table(
                caller_tenant,
                *is_admin,
                table_name,
                time_travel,
                &scan_opts,
            )?,
        };

        // Determine which external columns appear in the final joined schema.
        let ext_key_idx = if legacy {
            ext_res
                .columns
                .iter()
                .position(|c| c.eq_ignore_ascii_case(&spec.external_join_column))
        } else {
            ext_res
                .columns
                .iter()
                .position(|c| c == &spec.external_join_column)
                .or_else(|| {
                    ext_res
                        .columns
                        .iter()
                        .position(|c| c.eq_ignore_ascii_case(&spec.external_join_column))
                })
        };

        let ext_out_indices: Vec<usize> = match &keep_ext_output_cols {
            Some(wanted) => wanted
                .iter()
                .filter_map(|w| {
                    if legacy {
                        ext_res
                            .columns
                            .iter()
                            .position(|c| c.eq_ignore_ascii_case(w))
                    } else {
                        ext_res
                            .columns
                            .iter()
                            .position(|c| c == w)
                            .or_else(|| {
                                ext_res
                                    .columns
                                    .iter()
                                    .position(|c| c.eq_ignore_ascii_case(w))
                            })
                    }
                })
                .collect(),
            None => (0..ext_res.columns.len()).collect(),
        };

        // Build final disambiguated column list.
        let alias = spec.external_alias.as_deref().unwrap_or("ext");
        let mut out_columns = hot_columns.to_vec();
        for &ei in &ext_out_indices {
            let ec = &ext_res.columns[ei];
            if out_columns.iter().any(|hc| hc.eq_ignore_ascii_case(ec)) {
                out_columns.push(format!("{alias}.{ec}"));
            } else {
                out_columns.push(ec.clone());
            }
        }

        // Build hash index over external scan rows (ignoring NULL join keys per SQL equijoin semantics).
        // Index exact canonical keys alongside exact numeric and boolean domains so numeric/boolean
        // hot keys match Hive partition strings, UInt64 values above i64::MAX, and Decimal128 text
        // without conflating distinct string keys (e.g. "0042" vs "42").
        let mut ext_hash: HashMap<CanonicalScalarKey, Vec<usize>> =
            HashMap::with_capacity(ext_res.rows.len());
        let mut ext_numeric_hash: HashMap<ExactNumericJoinKey, Vec<usize>> = HashMap::new();
        let mut ext_bool_hash: HashMap<bool, Vec<usize>> = HashMap::new();
        if let Some(eki) = ext_key_idx {
            for (ri, erow) in ext_res.rows.iter().enumerate() {
                if let Some(kv) = erow.get(eki)
                    && !matches!(kv, JsonValue::Null)
                {
                    ext_hash
                        .entry(CanonicalScalarKey::from_json_with_mode(kv, legacy))
                        .or_default()
                        .push(ri);
                    if !legacy {
                        if let Some(nk) = ExactNumericJoinKey::from_json(kv) {
                            ext_numeric_hash.entry(nk).or_default().push(ri);
                        }
                        match kv {
                            JsonValue::Bool(b) => {
                                ext_bool_hash.entry(*b).or_default().push(ri);
                            }
                            JsonValue::String(s) => {
                                let trimmed = s.trim();
                                if trimmed.eq_ignore_ascii_case("true") {
                                    ext_bool_hash.entry(true).or_default().push(ri);
                                } else if trimmed.eq_ignore_ascii_case("false") {
                                    ext_bool_hash.entry(false).or_default().push(ri);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }

        let max_out = spec.max_output_rows.unwrap_or(self.policy.max_rows_per_scan);
        let mut out_rows = Vec::with_capacity(hot_rows.len());
        let mut matched_hot_rows = 0usize;
        let mut unmatched_hot_rows = 0usize;

        for hrow in hot_rows {
            let hkey = &hrow[hot_key_idx];
            let matches_opt = if legacy {
                if matches!(hkey, JsonValue::Null) {
                    None
                } else {
                    ext_hash.get(&CanonicalScalarKey::from_json_with_mode(hkey, true))
                }
            } else {
                match hkey {
                    JsonValue::Null => None,
                    JsonValue::Int(_) | JsonValue::UInt(_) | JsonValue::Float(_) => {
                        if let Some(nk) = ExactNumericJoinKey::from_json(hkey) {
                            ext_numeric_hash.get(&nk)
                        } else {
                            ext_hash.get(&CanonicalScalarKey::from_json(hkey))
                        }
                    }
                    JsonValue::Bool(b) => ext_bool_hash.get(b),
                    _ => ext_hash.get(&CanonicalScalarKey::from_json(hkey)),
                }
            };

            if let Some(matched_indices) = matches_opt {
                matched_hot_rows += 1;
                for &ext_ri in matched_indices {
                    if out_rows.len() >= max_out {
                        return Err(DbError::PayloadTooLarge(format!(
                            "federated join output exceeded max_output_rows ({max_out})"
                        )));
                    }
                    let mut merged = Vec::with_capacity(out_columns.len());
                    merged.extend_from_slice(hrow);
                    let erow = &ext_res.rows[ext_ri];
                    for &ei in &ext_out_indices {
                        merged.push(erow.get(ei).cloned().unwrap_or(JsonValue::Null));
                    }
                    out_rows.push(merged);
                }
            } else {
                unmatched_hot_rows += 1;
                if spec.join_type == FederatedJoinType::Left {
                    if out_rows.len() >= max_out {
                        return Err(DbError::PayloadTooLarge(format!(
                            "federated join output exceeded max_output_rows ({max_out})"
                        )));
                    }
                    let mut merged = Vec::with_capacity(out_columns.len());
                    merged.extend_from_slice(hrow);
                    for _ in 0..ext_out_indices.len() {
                        merged.push(JsonValue::Null);
                    }
                    out_rows.push(merged);
                }
            }
        }

        Ok(FederatedJoinResult {
            columns: out_columns,
            rows: out_rows,
            hot_rows_input: hot_rows.len(),
            external_scan_stats: ext_res.stats,
            matched_hot_rows,
            unmatched_hot_rows,
        })
    }

    /// Convenience wrapper joining a live [`QueryResult`] from `TrajectDb::query(...)` directly
    /// against an external Parquet or Iceberg v2 lakehouse table.
    pub fn federated_join_query_result(
        &self,
        hot_result: &QueryResult,
        spec: &FederatedJoinSpec,
    ) -> Result<FederatedJoinResult> {
        self.federated_join_with_hot_rows(&hot_result.columns, &hot_result.rows, spec)
    }
}

fn build_semi_join_predicate(
    hot_rows: &[Vec<JsonValue>],
    hot_key_idx: usize,
    ext_join_col: &str,
    user_pred: Option<&ExternalPredicate>,
    enable_semi_join: bool,
    legacy: bool,
) -> Option<ExternalPredicate> {
    if !enable_semi_join {
        return user_pred.cloned();
    }
    let mut seen: HashSet<CanonicalScalarKey> = HashSet::new();
    let mut distinct_vals: Vec<JsonValue> = Vec::new();
    for r in hot_rows {
        let v = &r[hot_key_idx];
        match v {
            JsonValue::Null => continue,
            JsonValue::Int(_) | JsonValue::Float(_) | JsonValue::String(_) | JsonValue::Bool(_) => {
                let ck = CanonicalScalarKey::from_json(v);
                if seen.insert(ck) {
                    distinct_vals.push(v.clone());
                    if distinct_vals.len() > DEFAULT_MAX_SEMI_JOIN_KEYS {
                        // Too many distinct keys for an IN(...) pushdown list -> fall back to user_pred.
                        return user_pred.cloned();
                    }
                }
            }
            JsonValue::UInt(u) if !legacy && *u <= i64::MAX as u64 => {
                let as_int = JsonValue::Int(*u as i64);
                let ck = CanonicalScalarKey::from_json(&as_int);
                if seen.insert(ck) {
                    distinct_vals.push(as_int);
                    if distinct_vals.len() > DEFAULT_MAX_SEMI_JOIN_KEYS {
                        return user_pred.cloned();
                    }
                }
            }
            _ => return user_pred.cloned(),
        }
    }
    let semi_pred = ExternalPredicate::In(ext_join_col.to_string(), distinct_vals);
    match user_pred {
        Some(up) => Some(ExternalPredicate::And(vec![up.clone(), semi_pred])),
        None => Some(semi_pred),
    }
}

// =============================================================================
// Unit Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_arrow_columns_accept_quoted_bounds() {
        let values = Int64Array::from(vec![60, 450, 1200, 5000]);
        let evaluate = |leaf: ExternalPredicate| {
            let mut bytes = 0;
            eval_leaf_predicate_on_arrow_array_3vl(&leaf, &values, &mut bytes, 1024, false)
        };
        for bound in [JsonValue::Int(500), JsonValue::String("500".into())] {
            let mask = evaluate(ExternalPredicate::ge("n", bound)).expect("numeric predicate");
            assert_eq!(mask, [Some(false), Some(false), Some(true), Some(true)]);
        }
        let invalid = ExternalPredicate::ge("n", JsonValue::String("bad".into()));
        assert!(evaluate(invalid).is_err());
        let text = StringArray::from(vec!["60", "1200"]);
        for (bound, expected) in [
            (JsonValue::Int(500), [Some(false), Some(true)]),
            (JsonValue::String("500".into()), [Some(true), Some(false)]),
        ] {
            let pred = ExternalPredicate::ge("s", bound);
            let mut bytes = 0;
            let mask = eval_leaf_predicate_on_arrow_array_3vl(&pred, &text, &mut bytes, 1024, false)
                .expect("string predicate");
            assert_eq!(mask, expected);
        }
    }

    #[test]
    fn decimal_bounds_keep_precision_and_nulls() {
        let mut builder = arrow_array::builder::Decimal128Builder::with_capacity(4)
            .with_data_type(DataType::Decimal128(24, 2));
        builder.append_value(-125);
        builder.append_value(900_719_925_474_099_201);
        builder.append_value(900_719_925_474_099_202);
        builder.append_null();
        let values = builder.finish();
        let evaluate = |leaf: ExternalPredicate| {
            let mut bytes = 0;
            eval_leaf_predicate_on_arrow_array_3vl(&leaf, &values, &mut bytes, 1024, false)
                .expect("decimal predicate")
        };
        let exact = ExternalPredicate::eq("n", JsonValue::String("9007199254740992.01".into()));
        assert_eq!(evaluate(exact), [Some(false), Some(true), Some(false), None]);
        let negative = ExternalPredicate::ge("n", JsonValue::String("-1249e-3".into()));
        assert_eq!(evaluate(negative), [Some(false), Some(true), Some(true), None]);
        let list = ExternalPredicate::in_list("n", vec![JsonValue::Float(-1.25), JsonValue::Null]);
        assert_eq!(evaluate(list), [Some(true), None, None, None]);
    }

    /// Bounds compared with numeric or Decimal columns are checked once per file, so an invalid
    /// bound fails even when no row is read. Text and absent columns keep their per-row rules.
    #[test]
    fn numeric_bounds_are_checked_per_file_without_reading_rows() {
        let schema = Schema::new(vec![
            arrow_schema::Field::new("amount", DataType::Decimal128(10, 2), true),
            arrow_schema::Field::new("n", DataType::Int64, true),
            arrow_schema::Field::new("label", DataType::Utf8, true),
        ]);
        let names: Vec<Option<String>> = ["amount", "n", "label"]
            .iter()
            .map(|n| Some((*n).to_string()))
            .collect();
        let check = |pred: ExternalPredicate| validate_numeric_bounds(&pred, &schema, &names);
        let text = |s: &str| JsonValue::String(s.into());

        assert!(check(ExternalPredicate::ge("amount", text("5.00"))).is_ok());
        assert!(check(ExternalPredicate::ge("AMOUNT", text("5"))).is_ok());
        let err = check(ExternalPredicate::ge("amount", text("abc"))).expect_err("invalid bound");
        assert!(err.to_string().contains("22P02"), "{err}");
        assert!(check(ExternalPredicate::between("amount", text("1"), text("x"))).is_err());
        let nested = ExternalPredicate::and(vec![
            ExternalPredicate::eq("label", text("x")),
            ExternalPredicate::Not(Box::new(ExternalPredicate::in_list(
                "n",
                vec![text("1"), text("bad")],
            ))),
        ]);
        assert!(check(nested).is_err());
        assert!(check(ExternalPredicate::gt("label", JsonValue::Int(5))).is_ok());
        assert!(check(ExternalPredicate::gt("missing", text("abc"))).is_ok());
        assert!(check(ExternalPredicate::IsNull("amount".into())).is_ok());
    }

    /// A scan's row policy applies the rule of the SQL row policy filter to the returned row.
    #[test]
    fn row_policy_follows_the_sql_row_filter_rule() {
        let columns = vec!["tenant_id".to_string(), "attributes".to_string()];
        let text = |s: &str| JsonValue::String(s.into());
        let attrs = |pairs: &[(&str, &str)]| {
            JsonValue::Object(
                pairs
                    .iter()
                    .map(|(k, v)| ((*k).to_string(), JsonValue::String((*v).to_string())))
                    .collect(),
            )
        };
        let passes = |row: Vec<JsonValue>, pairs: &[(&str, &str)]| {
            let row_policy: Vec<(String, String)> = pairs
                .iter()
                .map(|(c, v)| ((*c).to_string(), (*v).to_string()))
                .collect();
            row_passes_policy(&row_policy, &columns, &mut |i: usize| -> Result<JsonValue> {
                Ok(row[i].clone())
            })
            .expect("row policy")
        };

        assert!(passes(vec![text("acme"), JsonValue::Null], &[("tenant_id", "acme")]));
        assert!(!passes(vec![text("beta"), JsonValue::Null], &[("tenant_id", "acme")]));
        // A NULL value never passes, and a policy value of NULL passes no row.
        assert!(!passes(vec![JsonValue::Null, JsonValue::Null], &[("tenant_id", "NULL")]));
        assert!(!passes(vec![text("null"), JsonValue::Null], &[("tenant_id", "null")]));
        // A column the row lacks is looked up in `attributes`: exact key, then ASCII case.
        assert!(passes(vec![text("acme"), attrs(&[("Project", "p1")])], &[("project", "p1")]));
        assert!(!passes(vec![text("acme"), attrs(&[])], &[("project", "p1")]));
        // A returned column must match the policy column name exactly, as in the SQL filter.
        assert!(!passes(vec![text("acme"), JsonValue::Null], &[("TENANT_ID", "acme")]));
        // Every pair must pass.
        assert!(!passes(
            vec![text("acme"), attrs(&[("project", "p2")])],
            &[("tenant_id", "acme"), ("project", "p1")]
        ));
    }

    /// The row policy check does not charge the scan's cell budget: only the returned rows are
    /// charged, so a policy that passes every row needs no more `max_cell_bytes` than the same
    /// scan without a policy, and a policy that hides every row returns nothing.
    #[test]
    fn row_policy_check_does_not_charge_the_scan_cell_budget() {
        let root = std::env::temp_dir().join(format!(
            "external-lake-policy-budget-{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("rows.parquet");
        // A wide policy column, so charging it once more per row changes the budget needed.
        let tenant = "acme-".repeat(64);
        let rows: Vec<Vec<JsonValue>> = (0..64)
            .map(|i| {
                vec![
                    JsonValue::String(tenant.clone()),
                    JsonValue::String(format!("label-{i}")),
                ]
            })
            .collect();
        crate::codec::arrow_parquet::write_zstd_parquet_file(
            &path,
            &["tenant_id".to_string(), "label".to_string()],
            &rows,
        )
        .unwrap();
        // RFC 8089 form, so the location also parses on Windows (`file:///C:/...`).
        let location = crate::storage::iceberg::local_file_uri(&path);
        let scan = |max_cell_bytes: usize, row_policy: &[(&str, &str)]| {
            let mut policy = ExternalAccessPolicy::with_local_root(&root);
            policy.max_cell_bytes = max_cell_bytes;
            let row_policy = row_policy
                .iter()
                .map(|(c, v)| ((*c).to_string(), (*v).to_string()))
                .collect();
            ExternalParquetScanner::new(policy)
                .scan(&location, &ExternalScanOptions::full().with_row_policy(row_policy))
        };

        // The smallest budget at which the scan without a policy completes.
        let (mut lo, mut hi) = (0usize, 64usize << 20);
        if let Err(e) = scan(hi, &[]) {
            panic!("the scan must fit {hi} bytes: {e}");
        }
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if scan(mid, &[]).is_ok() {
                hi = mid;
            } else {
                lo = mid;
            }
        }
        let visible = scan(hi, &[("tenant_id", tenant.as_str())]).unwrap_or_else(|e| {
            panic!("a policy that passes every row must fit the same {hi}-byte budget: {e}")
        });
        assert_eq!(visible.rows.len(), 64);
        let hidden = scan(hi, &[("tenant_id", "beta")]).expect("a policy that hides every row");
        assert!(hidden.rows.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_glob_and_hive_partition_extraction() {
        assert!(glob_match_path(
            "events/dt=2026-12-*/*.parquet",
            "events/dt=2026-12-03/part-000.parquet"
        ));
        assert!(!glob_match_path(
            "events/dt=2026-12-*/*.parquet",
            "events/dt=2026-11-30/part-000.parquet"
        ));
        assert!(glob_match_path(
            "**/*.parquet",
            "dt=2026-12-07/region=eu/part-1.parquet"
        ));

        let parts = extract_hive_partitions("dt=2026-12-07/region=eu/part-000.parquet");
        assert_eq!(parts.get("dt"), Some(&JsonValue::String("2026-12-07".into())));
        assert_eq!(parts.get("region"), Some(&JsonValue::String("eu".into())));
        assert_eq!(parts.len(), 2);
    }

    #[test]
    fn test_bucket_and_ssrf_validation() {
        assert!(validate_bucket_name("my-lakehouse-prod-01").is_ok());
        assert!(validate_bucket_name("169.254.169.254").is_err());
        assert!(validate_bucket_name("127.0.0.1").is_err());
        assert!(validate_bucket_name("localhost").is_err());
        assert!(validate_bucket_name("metadata.google.internal").is_err());
        assert!(validate_bucket_name("bad@evil.com").is_err());
        assert!(validate_bucket_name("ab").is_err());

        let policy = ExternalAccessPolicy::fail_closed();
        assert!(policy.resolve_location("http://169.254.169.254/latest/meta-data").is_err());
        assert!(policy.resolve_location("https://evil.com/a.parquet").is_err());
        assert!(policy.resolve_location("s3://my-lake/a\0b.parquet").is_err());
        assert!(policy.resolve_location("s3://my-lake/../../secret.parquet").is_err());
        assert!(policy.resolve_location("file:///etc/passwd").is_err());
    }

    #[test]
    fn test_parse_create_external_table_ddl() {
        let p = parse_create_external_table_ddl(
            "CREATE EXTERNAL TABLE ext_events FORMAT PARQUET LOCATION 's3://lake/events/dt=2026-12-*/*.parquet';",
        )
        .unwrap();
        assert_eq!(p.name, "ext_events");
        assert_eq!(p.format, ExternalTableFormat::Parquet);
        assert_eq!(p.location, "s3://lake/events/dt=2026-12-*/*.parquet");

        let p2 = parse_create_external_table_ddl(
            "create external table eval_lake format iceberg location 'file:///data/iceberg/evals'",
        )
        .unwrap();
        assert_eq!(p2.name, "eval_lake");
        assert_eq!(p2.format, ExternalTableFormat::Iceberg);
        assert_eq!(p2.location, "file:///data/iceberg/evals");
    }

    #[test]
    fn test_i64_f64_exact_comparison() {
        assert_eq!(cmp_i64_f64(42, 42.0), Some(Ordering::Equal));
        assert_eq!(cmp_i64_f64(42, 42.5), Some(Ordering::Less));
        assert_eq!(cmp_i64_f64(42, 41.9), Some(Ordering::Greater));
        assert_eq!(cmp_i64_f64(-5, -5.5), Some(Ordering::Greater));
        assert_eq!(cmp_i64_f64(1, f64::NAN), None);
        // Large i64 where casting to f64 loses precision!
        let big = (1i64 << 53) + 1;
        assert_eq!(cmp_i64_f64(big, (1i64 << 53) as f64), Some(Ordering::Greater));
    }

    #[test]
    fn test_extract_single_pos_delete_target_paths_oversized_base64_fails_safe() {
        let huge_path = "a".repeat(70 * 1024);
        let huge_b64 = base64_encode(huge_path.as_bytes());
        let mut bounds = BTreeMap::new();
        bounds.insert(
            ICEBERG_POS_DELETE_FILE_PATH_FIELD_ID.to_string(),
            JsonValue::String(huge_b64),
        );
        let mut del_file = BTreeMap::new();
        del_file.insert("lower_bounds".into(), JsonValue::Object(bounds.clone()));
        del_file.insert("upper_bounds".into(), JsonValue::Object(bounds));
        assert_eq!(
            extract_single_pos_delete_target_paths(&JsonValue::Object(del_file)),
            None,
            "oversized base64 bound must fail safe (None) rather than skipping delete file"
        );
    }
}
