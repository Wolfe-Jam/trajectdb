//! Cross-Region Active-Active Async WAN Replication & Tenant Geo-Residency Engine (v1.11.0).
//!
//! Provides an enterprise-grade, fail-closed sovereign data residency and cross-region
//! active-active replication stack built directly on TrajectDB's native primitives:
//!
//! 1. **Tenant Geo-Residency Policy Engine ([`GeoResidencyRegistry`], [`GeoResidencyPolicy`]):**
//!    - Strict sovereign pinning (`ResidencyMode::StrictPinned`) for EU AI Act / GDPR / HIPAA
//!      workloads where tenant data must NEVER be written to, read from, or replicated to any
//!      region outside its authorized region set.
//!    - Explicit active-active multi-region replication (`ResidencyMode::ActiveActiveReplicated`).
//!    - Fail-closed write, read, and replication fences returning
//!      `DbError::PermissionDenied("geo_residency_violation: ...")` and appending tamper-evident
//!      BLAKE3 hash-chained [`GeoViolationEvent`] audit records.
//!    - Atomic `0600` KMS-encrypted catalog persistence (`TGEO01` + CRC32C + optional `KeyRing` AEAD)
//!      with zero plaintext leakage on disk under TDE.
//!
//! 2. **Compressed Async WAN WAL-Shipping & Active-Active Conflict Resolution
//!    ([`WanReplicationStream`], [`WanReplicationMesh`]):**
//!    - `TWAN01` length-prefixed binary wire framing with LZ4 or Zstd compression, constant-time
//!      BLAKE3 integrity verification, optional HMAC-SHA256 authentication, optional TLS 1.3 /
//!      post-quantum `X25519MLKEM768` mTLS (`crate::crypto::tls`), and a strict
//!      [`MAX_WAN_FRAME_BYTES`] (16 MiB) anti-OOM wire cap checked before allocation.
//!    - Residency-filtered outbound WAL batching guaranteeing zero unauthorized tenant bytes ever
//!      touch a cross-region wire, paired with inbound defense-in-depth residency verification.
//!    - Deterministic CRDT Last-Write-Wins (LWW) conflict resolution using
//!      [`HybridLogicalClock`] + `(hlc_ts_ns, hlc_logical, region_id, lsn, is_deleted)` total order
//!      and per-region [`RegionVectorClock`], so every active-active region converges to the exact
//!      same winning state regardless of delivery order, duplicates, or network partitions.
//!    - Durable per-peer `(peer_region, high_water_seq)` deduplication checkpoints (`TWNC01`
//!      KMS-encrypted atomic persistence).
//!    - Real TCP/TLS transport ([`WanTcpServer`], [`WanTcpSender`]) with bounded backpressure queue
//!      and live RPO lag telemetry ([`RegionLagReport`]).
//!
//! 3. **Federated Global Read Router ([`FederatedGeoReadRouter`]):**
//!    - 1-hop local read routing for `StrictPinned` tenants with zero cross-region data egress.
//!    - Explicitly authorized multi-region control-plane aggregations (`COUNT`/`SUM`/`MIN`/`MAX`,
//!      `TopN`, `UnionDedup`) with strict per-region cooperative timeouts, partial-failure reporting,
//!      and full RBAC/RLS enforcement via [`TrajectDb::query_with_cancel`].

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use crate::cluster::wan_outbound_log::WanOutboundLog;
use crate::codec::base64::{hex_decode, hex_encode};
use crate::codec::json::{self, JsonValue};
use crate::codec::lz4;
use crate::crypto::aead::{zeroize_bytes, KeyRing};
use crate::crypto::blake3::{hmac_sha256, Blake3Hasher};
use crate::crypto::crc32c::crc32c;
use crate::crypto::tls::{MaybeTlsStream, TlsClientConfig, TlsServerConfig};
use crate::engine::TrajectDb;
use crate::error::{DbError, Result};
use crate::model::ids::{
    now_unix_nanos, SpanId, TraceId, ATTR_RAW_PARENT_SPAN_ID, ATTR_RAW_SPAN_ID, ATTR_RAW_TRACE_ID,
    ATTR_RLS_TENANT_SCOPE, ATTR_WAN_TENANT_PROVENANCE,
};
use crate::model::span::{Span, SpanLwwKey};
use crate::query::executor::QueryResult;
use crate::security::ct_bytes_eq;
use crate::storage::columnar_seg::SpanUserMatch;

/// Binary persistence magic for KMS-encrypted Geo-Residency policy & audit catalog (`TGEO01`).
pub const TGEO_CATALOG_MAGIC: &[u8; 6] = b"TGEO01";
/// Binary wire framing magic for compressed async WAN replication frames (`TWAN01`).
pub const TWAN_FRAME_MAGIC: &[u8; 6] = b"TWAN01";
/// Binary persistence magic for KMS-encrypted per-peer WAN checkpoints (`TWNC01`).
pub const TWNC_CHECKPOINT_MAGIC: &[u8; 6] = b"TWNC01";
/// Binary persistence magic for per-peer bounded WAN holdback spill files (`TWLH01`).
const TWLH_HELD_MAGIC: &[u8; 6] = b"TWLH01";
/// AEAD associated data for `TWLH01` holdback spill frames.
const TWLH_AEAD_AAD: &[u8] = b"trajectdb:twlh01-held:v1";
/// Default maximum number of held-back records retained per peer outside `TWNC01`.
pub const DEFAULT_MAX_HELD_RECORDS_PER_PEER: usize = 65_536;
/// Default maximum total JSON payload bytes retained in a peer's holdback store (16 MiB).
pub const DEFAULT_MAX_HELD_BYTES_PER_PEER: u64 = 16 * 1024 * 1024;
/// Capability bit advertised in `BatchAck` JSON (`wan_caps`) when a receiver accepts extended
/// WAN tenant records (tenantless `"default"`, `user_id`-fallback, custom-column-only).
const WAN_CAP_EXTENDED_TENANTS: u64 = 1;

/// Strict anti-OOM cap on any single `TWAN01` wire frame body (16 MiB), checked BEFORE allocation.
pub const MAX_WAN_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Strict anti-zip-bomb cap on decompressed `TWAN01` payload bytes (64 MiB).
pub const MAX_WAN_UNCOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
/// Maximum size of a `TGEO01` persisted residency catalog file (16 MiB).
pub const MAX_GEO_CATALOG_BYTES: usize = 16 * 1024 * 1024;
/// Maximum size of a `TWNC01` persisted checkpoint file (16 MiB).
pub const MAX_WAN_CHECKPOINT_BYTES: usize = 16 * 1024 * 1024;
/// Default bounded per-peer outbound queue depth (backpressure limit).
pub const DEFAULT_MAX_PENDING_BATCHES: usize = 1024;
/// Maximum concurrent inbound WAN TCP handler threads per server (anti-thread-exhaustion cap).
pub const MAX_CONCURRENT_WAN_CONNECTIONS: usize = 64;
/// Maximum out-of-order batch sequence numbers tracked per peer above `high_water_seq`.
const MAX_OUT_OF_ORDER_SEQS: usize = 16_384;
/// Maximum in-memory violation audit entries retained before trimming oldest entries.
const MAX_VIOLATION_AUDIT_ENTRIES: usize = 16_384;
/// Maximum allowed future wall-clock drift on incoming HLC timestamps (60 seconds).
pub const MAX_HLC_FUTURE_DRIFT_NS: u64 = 60_000_000_000;
/// Maximum distinct region entries accepted in a single [`RegionVectorClock`].
pub const MAX_VECTOR_CLOCK_ENTRIES: usize = 256;
/// Bounded incremental chunk size (64 KiB) used when reading `TWAN01` wire frames from streams.
const WAN_READ_CHUNK_BYTES: usize = 64 * 1024;
/// Target serialized payload byte cap per outbound `TWAN01` batch (safely below `MAX_WAN_FRAME_BYTES`).
const MAX_WAN_BATCH_RAW_PAYLOAD_BYTES: usize = MAX_WAN_FRAME_BYTES - (256 * 1024);

/// Genesis hash for the tamper-evident BLAKE3 `GeoViolationEvent` hash chain.
pub const GEO_AUDIT_GENESIS_HASH: [u8; 32] = [0u8; 32];

/// Span attribute recording winning active-active HLC physical timestamp (nanoseconds).
pub const ATTR_GEO_HLC_TS_NS: &str = "_geo_hlc_ts_ns";
/// Span attribute recording winning active-active HLC logical counter.
pub const ATTR_GEO_HLC_LOGICAL: &str = "_geo_hlc_logical";
/// Span attribute recording winning origin `RegionId`.
pub const ATTR_GEO_ORIGIN_REGION: &str = "_geo_origin_region";
/// Span attribute recording winning origin WAL LSN.
pub const ATTR_GEO_ORIGIN_LSN: &str = "_geo_origin_lsn";
/// Internal WAN wire attribute carrying the custom OIDC tenant column name for spans that have
/// no standard tenant attribute (`project_id | tenant_id | org_id | workspace_id`). Stripped
/// before persisting spans into local storage.
const ATTR_GEO_TENANT_COL: &str = "_geo_tenant_col";

const SEALED_FILE_VERSION: u8 = 1;
const SEALED_FLAG_ENCRYPTED: u8 = 0x01;
const SEALED_HEADER_LEN: usize = 6 + 1 + 1 + 4 + 4; // magic(6) + flags(1) + version(1) + len(4) + crc32c(4)
const TGEO_AEAD_AAD: &[u8] = b"trajectdb-tgeo01-catalog-v1";
const TWNC_AEAD_AAD: &[u8] = b"trajectdb-twnc01-checkpoint-v1";
const TWAN_WIRE_VERSION: u8 = 1;
const TWAN_PREFIX_LEN: usize = 10; // magic(6) + body_len(4)

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Default cap on outbound log bytes retained for one peer (1 GiB). A peer further behind is
/// marked as needing a full resync and stops holding log space.
pub const DEFAULT_WAN_MAX_RETAINED_BYTES: u64 = 1024 * 1024 * 1024;
/// Default cap on in-memory conflict-resolution entries. Span entries beyond it are evicted and
/// re-read from the stamp stored on the span when needed again.
pub const DEFAULT_MAX_CONFLICT_ENTRIES: usize = 1_000_000;

thread_local! {
    /// Nesting depth of [`WanFeedSuppressGuard`] on this thread.
    static WAN_FEED_SUPPRESS_DEPTH: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// `true` while this thread runs a write that must not be queued for WAN peers: the WAN
/// stream applying a peer's batch or its own local write, or an internal shard import.
pub(crate) fn wan_feed_suppressed() -> bool {
    WAN_FEED_SUPPRESS_DEPTH.with(|d| d.get() > 0)
}

/// While alive, span writes on this thread are not queued for WAN peers (see
/// [`wan_feed_suppressed`]). Without it, a record applied from a peer would be stamped again
/// and shipped back to that peer.
pub(crate) struct WanFeedSuppressGuard(());

impl WanFeedSuppressGuard {
    pub(crate) fn new() -> Self {
        WAN_FEED_SUPPRESS_DEPTH.with(|d| d.set(d.get().saturating_add(1)));
        Self(())
    }
}

impl Drop for WanFeedSuppressGuard {
    fn drop(&mut self) {
        WAN_FEED_SUPPRESS_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    }
}

// ============================================================================
// Atomic 0600 File Persistence & KMS-Sealed Envelope Helpers (`TGEO01`/`TWNC01`)
// ============================================================================

fn ensure_non_symlink_dir(dir: &Path) -> Result<()> {
    if let Ok(md) = fs::symlink_metadata(dir) {
        if md.file_type().is_symlink() {
            return Err(DbError::InvalidArgument(format!(
                "refusing to use symlinked geo-replication directory '{}'",
                dir.display()
            )));
        }
        if !md.is_dir() {
            return Err(DbError::InvalidArgument(format!(
                "geo-replication directory path '{}' is not a directory",
                dir.display()
            )));
        }
        return Ok(());
    }
    fs::create_dir_all(dir)?;
    Ok(())
}

fn atomic_write_file_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_non_symlink_dir(parent)?;
    if let Ok(md) = fs::symlink_metadata(path)
        && md.file_type().is_symlink()
    {
        return Err(DbError::InvalidArgument(format!(
            "refusing to overwrite symlinked file '{}'",
            path.display()
        )));
    }
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("geo_state.bin");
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
    let write_res = f.write_all(bytes).and_then(|()| f.sync_all());
    if let Err(e) = write_res {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(DbError::Io(e));
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(DbError::Io(e));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    let _ = crate::storage::kernel_io::sync_dir(parent);
    Ok(())
}

#[cfg(unix)]
fn unix_o_nofollow() -> i32 {
    #[cfg(target_os = "macos")]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        0x8000
    }
    #[cfg(all(target_os = "linux", not(target_arch = "aarch64")))]
    {
        0x20000
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        0
    }
}

fn read_file_bounded_nofollow(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = unix_o_nofollow();
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT opens a symlink itself rather than its target, so the
        // regular-file check below rejects it, as O_NOFOLLOW does on Unix.
        opts.custom_flags(0x0020_0000);
    }
    let mut file = opts.open(path).map_err(DbError::Io)?;
    let meta = file.metadata().map_err(DbError::Io)?;
    if !meta.is_file() {
        return Err(DbError::InvalidArgument(format!(
            "geo-replication state path '{}' is not a regular file",
            path.display()
        )));
    }
    let len = meta.len();
    if len > max_bytes as u64 {
        return Err(DbError::PayloadTooLarge(format!(
            "geo-replication state file '{}' size {len} bytes exceeds {max_bytes} byte limit",
            path.display()
        )));
    }
    let mut out = Vec::with_capacity(len as usize);
    let mut limited = (&mut file).take((max_bytes as u64) + 1);
    limited.read_to_end(&mut out).map_err(DbError::Io)?;
    if out.len() > max_bytes {
        return Err(DbError::PayloadTooLarge(format!(
            "geo-replication state file '{}' exceeded {max_bytes} bytes while reading",
            path.display()
        )));
    }
    Ok(out)
}

/// Encode a `TGEO01` or `TWNC01` CRC32C-verified, optionally KMS-AEAD-sealed binary envelope.
fn seal_state_file(
    magic: &[u8; 6],
    aad: &[u8],
    plaintext: &[u8],
    key_ring: Option<&KeyRing>,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let (flags, body) = match key_ring {
        Some(kr) => (SEALED_FLAG_ENCRYPTED, kr.encrypt(aad, plaintext)?),
        None => (0u8, plaintext.to_vec()),
    };
    let total = SEALED_HEADER_LEN
        .checked_add(body.len())
        .ok_or_else(|| DbError::PayloadTooLarge("sealed file size overflow".into()))?;
    if total > max_bytes {
        return Err(DbError::PayloadTooLarge(format!(
            "sealed file size {total} exceeds limit {max_bytes}"
        )));
    }
    let payload_len = u32::try_from(body.len())
        .map_err(|_| DbError::PayloadTooLarge("sealed payload exceeds u32::MAX".into()))?;

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(magic);
    out.push(flags);
    out.push(SEALED_FILE_VERSION);
    out.extend_from_slice(&payload_len.to_le_bytes());
    let mut crc_input = Vec::with_capacity(12 + body.len());
    crc_input.extend_from_slice(&out[..12]);
    crc_input.extend_from_slice(&body);
    let checksum = crc32c(&crc_input);
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decode and verify a `TGEO01` or `TWNC01` binary envelope, failing closed on corruption,
/// missing `KeyRing`, wrong key, or plaintext downgrade under TDE.
fn unseal_state_file(
    magic: &[u8; 6],
    aad: &[u8],
    raw: &[u8],
    key_ring: Option<&KeyRing>,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let label = std::str::from_utf8(magic).unwrap_or("STATE");
    if raw.len() < SEALED_HEADER_LEN {
        return Err(DbError::Corruption(format!(
            "{label} file truncated ({} bytes < {SEALED_HEADER_LEN})",
            raw.len()
        )));
    }
    if raw.len() > max_bytes {
        return Err(DbError::PayloadTooLarge(format!(
            "{label} file size {} exceeds {max_bytes} byte limit",
            raw.len()
        )));
    }
    if &raw[0..6] != magic {
        return Err(DbError::Corruption(format!(
            "{label} magic mismatch (corrupted or wrong file type)"
        )));
    }
    let flags = raw[6];
    let version = raw[7];
    if version != SEALED_FILE_VERSION {
        return Err(DbError::Corruption(format!(
            "{label} unsupported format version {version}"
        )));
    }
    if (flags & !SEALED_FLAG_ENCRYPTED) != 0 {
        return Err(DbError::Corruption(format!(
            "{label} unknown/tampered header flags 0x{flags:02x}"
        )));
    }
    let payload_len = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
    let stored_crc = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    let expected_total = SEALED_HEADER_LEN
        .checked_add(payload_len)
        .ok_or_else(|| DbError::Corruption(format!("{label} payload_len overflow")))?;
    if raw.len() != expected_total {
        return Err(DbError::Corruption(format!(
            "{label} length mismatch: file has {} bytes, header declares {expected_total}",
            raw.len()
        )));
    }
    let body = &raw[SEALED_HEADER_LEN..];
    let mut crc_input = Vec::with_capacity(12 + body.len());
    crc_input.extend_from_slice(&raw[0..12]);
    crc_input.extend_from_slice(body);
    let computed_crc = crc32c(&crc_input);
    if computed_crc != stored_crc {
        return Err(DbError::Corruption(format!(
            "{label} CRC32C checksum mismatch (stored=0x{stored_crc:08x}, computed=0x{computed_crc:08x})"
        )));
    }

    let is_encrypted = (flags & SEALED_FLAG_ENCRYPTED) != 0;
    match (is_encrypted, key_ring) {
        (true, Some(kr)) => kr.decrypt(aad, body),
        (true, None) => Err(DbError::PermissionDenied(format!(
            "{label} file is KMS-encrypted (TDE); KeyRing required to open"
        ))),
        (false, Some(_)) => Err(DbError::PermissionDenied(format!(
            "{label} file is unencrypted plaintext, refusing downgrade under active KeyRing TDE"
        ))),
        (false, None) => Ok(body.to_vec()),
    }
}

#[inline]
fn u64_to_json_int(v: u64) -> JsonValue {
    JsonValue::Int(v.min(i64::MAX as u64) as i64)
}

#[inline]
fn is_tenant_attr_key(k: &str) -> bool {
    k.eq_ignore_ascii_case("project_id")
        || k.eq_ignore_ascii_case("tenant_id")
        || k.eq_ignore_ascii_case("org_id")
        || k.eq_ignore_ascii_case("workspace_id")
}

/// Well-known tenant scope used for unscoped/tenantless WAN records when
/// `default_deny_unregistered == false` and no residency policies are registered.
const DEFAULT_UNSCOPED_WAN_TENANT: &str = "default";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplicationDecision {
    Allowed,
    DeniedByPolicy,
    DeniedUnregistered,
}

/// Extract the optional unique canonical standard tenant identifier (`project_id`, `tenant_id`,
/// `org_id`, `workspace_id`, matched case-insensitively) on a [`Span`], preserving v1.12.0
/// canonical semantics.
///
/// Fails closed if:
/// - any standard tenant attribute contains a non-scalar/unsupported type,
/// - multiple distinct standard tenant identifiers (case-insensitive) appear, or
/// - `span.tenant_scope()` does not match the unique canonical standard tenant identifier.
fn extract_optional_std_span_tenant(span: &Span) -> Result<Option<String>> {
    let mut std_found: BTreeSet<String> = BTreeSet::new();
    for (k, val) in &span.attributes {
        if !is_tenant_attr_key(k) {
            continue;
        }
        match val {
            JsonValue::Null => {}
            JsonValue::String(s) => {
                if !s.trim().is_empty() {
                    let canon = validate_tenant_id(s).map_err(|e| {
                        DbError::PermissionDenied(format!(
                            "geo_residency_violation: invalid tenant attribute '{k}': {e}"
                        ))
                    })?;
                    std_found.insert(canon);
                }
            }
            JsonValue::Int(i) => {
                let canon = validate_tenant_id(&i.to_string()).map_err(|e| {
                    DbError::PermissionDenied(format!(
                        "geo_residency_violation: invalid integer tenant attribute '{k}': {e}"
                    ))
                })?;
                std_found.insert(canon);
            }
            _ => {
                return Err(DbError::PermissionDenied(format!(
                    "geo_residency_violation: unsupported non-scalar value for tenant attribute '{k}'"
                )));
            }
        }
    }
    if std_found.len() > 1 {
        let vals: Vec<String> = std_found.into_iter().collect();
        return Err(DbError::PermissionDenied(format!(
            "geo_residency_violation: conflicting tenant attributes on span ([{}])",
            vals.join(", ")
        )));
    }
    let Some(canonical) = std_found.into_iter().next() else {
        return Ok(None);
    };
    let raw_scope = span.tenant_scope();
    let scope_canon = raw_scope.trim().to_ascii_lowercase();
    if scope_canon.is_empty() || scope_canon != canonical {
        return Err(DbError::PermissionDenied(format!(
            "geo_residency_violation: span tenant_scope() '{scope_canon}' does not match canonical tenant attribute '{canonical}'"
        )));
    }
    Ok(Some(canonical))
}

/// Returns `true` for internal TrajectDB/WAN/raw-ID span attributes that must never be treated as
/// a user-configured custom OIDC tenant column (while still allowing user-defined `_`-prefixed
/// attributes such as `_tenant`).
fn is_internal_geo_or_raw_attr_key(col: &str) -> bool {
    col.eq_ignore_ascii_case(ATTR_GEO_TENANT_COL)
        || col.eq_ignore_ascii_case(ATTR_GEO_HLC_TS_NS)
        || col.eq_ignore_ascii_case(ATTR_GEO_HLC_LOGICAL)
        || col.eq_ignore_ascii_case(ATTR_GEO_ORIGIN_REGION)
        || col.eq_ignore_ascii_case(ATTR_GEO_ORIGIN_LSN)
        || col.eq_ignore_ascii_case(ATTR_RAW_TRACE_ID)
        || col.eq_ignore_ascii_case(ATTR_RAW_SPAN_ID)
        || col.eq_ignore_ascii_case(ATTR_RAW_PARENT_SPAN_ID)
        || col.eq_ignore_ascii_case(ATTR_RLS_TENANT_SCOPE)
        || col.eq_ignore_ascii_case(ATTR_WAN_TENANT_PROVENANCE)
}

/// Extract an optional auxiliary tenant identifier from the configured OIDC `tenant_rls_column`
/// when that column is a custom attribute (not one of the four built-in tenant keys, not
/// `"user_id"`, and not an internal TrajectDB/WAN attribute), or from `span.user_id` when
/// `oidc_tenant_col == "user_id"`.
///
/// This value never overrides a standard tenant attribute (`project_id | tenant_id | org_id |
/// workspace_id`); callers use it both to enforce explicit residency policies on custom OIDC
/// attributes and as a fallback only when no standard tenant attribute is present.
fn extract_aux_oidc_tenant(
    span: &Span,
    oidc_tenant_col: Option<&str>,
) -> Result<Option<String>> {
    let oidc_col_norm = oidc_tenant_col
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(col) = oidc_col_norm else {
        return Ok(None);
    };
    if is_tenant_attr_key(col) || is_internal_geo_or_raw_attr_key(col) {
        return Ok(None);
    }
    if col.eq_ignore_ascii_case("user_id") {
        if !span.user_id.trim().is_empty() {
            let canon = validate_tenant_id(&span.user_id).map_err(|e| {
                DbError::PermissionDenied(format!(
                    "geo_residency_violation: invalid user_id OIDC tenant scope: {e}"
                ))
            })?;
            return Ok(Some(canon));
        }
        return Ok(None);
    }

    let mut custom_found: BTreeSet<String> = BTreeSet::new();
    for (k, val) in &span.attributes {
        if !k.trim().eq_ignore_ascii_case(col) {
            continue;
        }
        match val {
            JsonValue::Null => {}
            JsonValue::String(s) => {
                if !s.trim().is_empty() {
                    let canon = validate_tenant_id(s).map_err(|e| {
                        DbError::PermissionDenied(format!(
                            "geo_residency_violation: invalid OIDC tenant attribute '{k}': {e}"
                        ))
                    })?;
                    custom_found.insert(canon);
                }
            }
            JsonValue::Int(i) => {
                let canon = validate_tenant_id(&i.to_string()).map_err(|e| {
                    DbError::PermissionDenied(format!(
                        "geo_residency_violation: invalid integer OIDC tenant attribute '{k}': {e}"
                    ))
                })?;
                custom_found.insert(canon);
            }
            _ => {
                return Err(DbError::PermissionDenied(format!(
                    "geo_residency_violation: unsupported non-scalar value for OIDC tenant attribute '{k}'"
                )));
            }
        }
    }
    if custom_found.len() > 1 {
        let vals: Vec<String> = custom_found.into_iter().collect();
        return Err(DbError::PermissionDenied(format!(
            "geo_residency_violation: conflicting OIDC tenant attributes on span ([{}])",
            vals.join(", ")
        )));
    }
    Ok(custom_found.into_iter().next())
}

/// Collect all valid canonical tenant identifiers present in the node-local auxiliary OIDC column
/// (`user_id` or a custom attribute matched case-insensitively).
///
/// Unlike [`extract_aux_oidc_tenant`], this helper never returns `Err` for free-form or non-scalar
/// attribute values (such as email `user_id`s or human-readable department names) that cannot match
/// any registered [`GeoResidencyPolicy`], and returns every distinct valid value when duplicate
/// case-variant keys exist so callers can check all of them for explicit residency denials.
fn collect_aux_oidc_candidates(span: &Span, oidc_tenant_col: Option<&str>) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let Some(col) = oidc_tenant_col.map(str::trim).filter(|s| !s.is_empty()) else {
        return found;
    };
    if is_tenant_attr_key(col) || is_internal_geo_or_raw_attr_key(col) {
        return found;
    }
    if col.eq_ignore_ascii_case("user_id") {
        if !span.user_id.trim().is_empty()
            && let Ok(canon) = validate_tenant_id(&span.user_id)
        {
            found.insert(canon);
        }
        return found;
    }
    for (k, val) in &span.attributes {
        if !k.trim().eq_ignore_ascii_case(col) {
            continue;
        }
        match val {
            JsonValue::String(s) => {
                if !s.trim().is_empty()
                    && let Ok(canon) = validate_tenant_id(s)
                {
                    found.insert(canon);
                }
            }
            JsonValue::Int(i) => {
                if let Ok(canon) = validate_tenant_id(&i.to_string()) {
                    found.insert(canon);
                }
            }
            _ => {}
        }
    }
    found
}

/// Returns the trimmed custom OIDC tenant column name when `oidc_tenant_col` is a custom
/// attribute (non-empty, not one of the four built-in tenant keys, not `"user_id"`, and not an
/// internal TrajectDB/WAN attribute). User-defined `_`-prefixed attributes such as `_tenant` are
/// supported.
fn custom_oidc_tenant_col_name(oidc_tenant_col: Option<&str>) -> Option<&str> {
    let col = oidc_tenant_col.map(str::trim).filter(|s| !s.is_empty())?;
    if is_internal_geo_or_raw_attr_key(col)
        || is_tenant_attr_key(col)
        || col.eq_ignore_ascii_case("user_id")
    {
        return None;
    }
    Some(col)
}

/// Extract and validate the internal wire-declared custom OIDC tenant column on a `SpanUpsert`.
fn wire_declared_custom_oidc_col(span: &Span) -> Option<&str> {
    custom_oidc_tenant_col_name(
        span.attributes
            .get(ATTR_GEO_TENANT_COL)
            .and_then(|v| v.as_str()),
    )
}

/// Recover the original extended WAN tenant identity stamped on a WAN-received span when
/// stored locally, verifying that the span still carries the referenced attribute or `user_id`.
/// Returns `(tenant_id, custom_oidc_col, include_user_id)`.
fn extract_wan_tenant_provenance<'a>(
    span: &'a Span,
    oidc_tenant_col: Option<&'a str>,
) -> Option<(String, Option<&'a str>, bool)> {
    let prov = span
        .attributes
        .get(ATTR_WAN_TENANT_PROVENANCE)
        .and_then(|v| v.as_str())?;
    if prov.is_empty() || prov != prov.trim() {
        return None;
    }
    if let Some(rest) = prov.strip_prefix("col:") {
        let (raw_col, raw_tenant) = rest.rsplit_once('=')?;
        if raw_col != raw_col.trim() || raw_tenant != raw_tenant.trim() {
            return None;
        }
        let col = custom_oidc_tenant_col_name(Some(raw_col))?;
        let tenant = validate_tenant_id(raw_tenant).ok()?;
        if matches!(
            extract_aux_oidc_tenant(span, Some(col)),
            Ok(Some(ref t)) if t == &tenant
        ) {
            return Some((tenant, Some(col), false));
        }
        return None;
    }
    if let Some(raw_tenant) = prov.strip_prefix("user_id=") {
        if raw_tenant != raw_tenant.trim() {
            return None;
        }
        let tenant = validate_tenant_id(raw_tenant).ok()?;
        if !span.user_id.trim().is_empty()
            && validate_tenant_id(&span.user_id).ok().as_deref() == Some(tenant.as_str())
        {
            return Some((tenant, None, true));
        }
        return None;
    }
    if let Some(raw_tenant) = prov.strip_prefix("tenant=") {
        if raw_tenant != raw_tenant.trim() {
            return None;
        }
        let tenant = validate_tenant_id(raw_tenant).ok()?;
        if let Some(col) = custom_oidc_tenant_col_name(oidc_tenant_col)
            && matches!(
                extract_aux_oidc_tenant(span, Some(col)),
                Ok(Some(ref t)) if t == &tenant
            )
        {
            return Some((tenant, Some(col), false));
        }
        if !span.user_id.trim().is_empty()
            && validate_tenant_id(&span.user_id).ok().as_deref() == Some(tenant.as_str())
        {
            return Some((tenant, None, true));
        }
        return None;
    }
    None
}

/// Returns `true` when `span` has no standard tenant attribute (`project_id | tenant_id |
/// org_id | workspace_id`) and therefore requires a peer that advertises
/// `WAN_CAP_EXTENDED_TENANTS`.
fn span_requires_extended_tenant_wire(span: &Span) -> bool {
    matches!(extract_optional_std_span_tenant(span), Ok(None))
}

fn validate_tenant_id(raw: &str) -> Result<String> {
    let canonical = raw.trim().to_ascii_lowercase();
    if canonical.is_empty() || canonical.len() > 128 {
        return Err(DbError::InvalidArgument(
            "tenant_id must be 1..=128 ASCII characters".into(),
        ));
    }
    if !canonical
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.' | b':'))
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid tenant_id '{canonical}': only [A-Za-z0-9_.:-] allowed"
        )));
    }
    Ok(canonical)
}

// ============================================================================
// Section 1: Tenant Geo-Residency Policy Engine
// ============================================================================

/// Strongly-typed, validated geographic cloud/datacenter region identifier (`[a-z0-9-]{2,32}`,
/// e.g. `"eu-west-1"`, `"us-east-1"`, `"ap-south-1"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RegionId(String);

impl RegionId {
    /// Validate and construct a [`RegionId`] matching `[a-z0-9-]{2,32}` with non-hyphen boundaries.
    pub fn new(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.len() < 2 || trimmed.len() > 32 {
            return Err(DbError::InvalidArgument(format!(
                "invalid region_id '{raw}': length must be 2..=32 bytes"
            )));
        }
        let bytes = trimmed.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err(DbError::InvalidArgument(format!(
                "invalid region_id '{raw}': cannot start or end with '-'"
            )));
        }
        if !bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(DbError::InvalidArgument(format!(
                "invalid region_id '{raw}': must match [a-z0-9-]{{2,32}}"
            )));
        }
        Ok(Self(trimmed.to_string()))
    }

    /// Borrow the canonical validated region string.
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RegionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Data residency and replication topology mode for a tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResidencyMode {
    /// Sovereign pinned residency (GDPR / EU AI Act / HIPAA): tenant data MUST NEVER be written
    /// to, replicated to, or read from any region outside `allowed_regions`.
    StrictPinned {
        home_region: RegionId,
        allowed_regions: Vec<RegionId>,
    },
    /// Active-active asynchronous WAN replication across `home_region` and `replica_regions`.
    ActiveActiveReplicated {
        home_region: RegionId,
        replica_regions: Vec<RegionId>,
    },
}

impl ResidencyMode {
    /// Validate invariants and return a normalized copy (sorted, deduplicated region lists).
    pub fn normalize(&self) -> Result<Self> {
        match self {
            Self::StrictPinned {
                home_region,
                allowed_regions,
            } => {
                if allowed_regions.is_empty() {
                    return Err(DbError::InvalidArgument(
                        "StrictPinned residency policy requires non-empty allowed_regions".into(),
                    ));
                }
                let mut set = BTreeSet::new();
                for r in allowed_regions {
                    set.insert(r.clone());
                }
                if !set.contains(home_region) {
                    return Err(DbError::InvalidArgument(format!(
                        "StrictPinned home_region '{home_region}' must be included in allowed_regions"
                    )));
                }
                Ok(Self::StrictPinned {
                    home_region: home_region.clone(),
                    allowed_regions: set.into_iter().collect(),
                })
            }
            Self::ActiveActiveReplicated {
                home_region,
                replica_regions,
            } => {
                let mut set = BTreeSet::new();
                for r in replica_regions {
                    if r != home_region {
                        set.insert(r.clone());
                    }
                }
                Ok(Self::ActiveActiveReplicated {
                    home_region: home_region.clone(),
                    replica_regions: set.into_iter().collect(),
                })
            }
        }
    }

    pub fn home_region(&self) -> &RegionId {
        match self {
            Self::StrictPinned { home_region, .. }
            | Self::ActiveActiveReplicated { home_region, .. } => home_region,
        }
    }

    /// Return the sorted, deduplicated set of all regions authorized to hold this tenant's data.
    pub fn authorized_regions(&self) -> Vec<RegionId> {
        let mut set = BTreeSet::new();
        match self {
            Self::StrictPinned {
                home_region,
                allowed_regions,
            } => {
                set.insert(home_region.clone());
                for r in allowed_regions {
                    set.insert(r.clone());
                }
            }
            Self::ActiveActiveReplicated {
                home_region,
                replica_regions,
            } => {
                set.insert(home_region.clone());
                for r in replica_regions {
                    set.insert(r.clone());
                }
            }
        }
        set.into_iter().collect()
    }

    pub fn mode_label(&self) -> &'static str {
        match self {
            Self::StrictPinned { .. } => "StrictPinned",
            Self::ActiveActiveReplicated { .. } => "ActiveActiveReplicated",
        }
    }
}

/// Complete tenant data-residency and cross-region replication policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoResidencyPolicy {
    pub tenant_id: String,
    pub mode: ResidencyMode,
    pub compliance_tags: Vec<String>,
    pub require_tls: bool,
    pub created_ns: u64,
    pub updated_ns: u64,
    pub policy_version: u64,
}

impl GeoResidencyPolicy {
    /// Construct a `StrictPinned` sovereign residency policy (e.g. EU-only GDPR / EU AI Act).
    pub fn strict_pinned(
        tenant_id: impl AsRef<str>,
        home_region: RegionId,
        allowed_regions: Vec<RegionId>,
    ) -> Result<Self> {
        let clean = validate_tenant_id(tenant_id.as_ref())?;
        let mode = ResidencyMode::StrictPinned {
            home_region,
            allowed_regions,
        }
        .normalize()?;
        let now = now_unix_nanos();
        Ok(Self {
            tenant_id: clean,
            mode,
            compliance_tags: Vec::new(),
            require_tls: false,
            created_ns: now,
            updated_ns: now,
            policy_version: 1,
        })
    }

    /// Construct an `ActiveActiveReplicated` multi-region policy.
    pub fn active_active(
        tenant_id: impl AsRef<str>,
        home_region: RegionId,
        replica_regions: Vec<RegionId>,
    ) -> Result<Self> {
        let clean = validate_tenant_id(tenant_id.as_ref())?;
        let mode = ResidencyMode::ActiveActiveReplicated {
            home_region,
            replica_regions,
        }
        .normalize()?;
        let now = now_unix_nanos();
        Ok(Self {
            tenant_id: clean,
            mode,
            compliance_tags: Vec::new(),
            require_tls: false,
            created_ns: now,
            updated_ns: now,
            policy_version: 1,
        })
    }

    /// Attach regulatory compliance labels (e.g. `["GDPR", "EU-AI-ACT"]`).
    pub fn with_compliance_tags(mut self, tags: Vec<String>) -> Self {
        self.compliance_tags = tags;
        self
    }

    /// Require TLS 1.3 / mTLS on all cross-region replication hops for this tenant.
    pub fn with_require_tls(mut self, require_tls: bool) -> Self {
        self.require_tls = require_tls;
        self
    }

    pub fn home_region(&self) -> &RegionId {
        self.mode.home_region()
    }

    pub fn authorized_regions(&self) -> Vec<RegionId> {
        self.mode.authorized_regions()
    }

    pub fn is_strict_pinned(&self) -> bool {
        matches!(self.mode, ResidencyMode::StrictPinned { .. })
    }

    pub fn allows_region(&self, region: &RegionId) -> bool {
        match &self.mode {
            ResidencyMode::StrictPinned {
                allowed_regions, ..
            } => allowed_regions.iter().any(|r| r == region),
            ResidencyMode::ActiveActiveReplicated {
                home_region,
                replica_regions,
            } => home_region == region || replica_regions.iter().any(|r| r == region),
        }
    }

    pub fn allows_replication(&self, src: &RegionId, dst: &RegionId) -> bool {
        if src == dst {
            return false;
        }
        self.allows_region(src) && self.allows_region(dst)
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("tenant_id".into(), JsonValue::String(self.tenant_id.clone()));
        match &self.mode {
            ResidencyMode::StrictPinned {
                home_region,
                allowed_regions,
            } => {
                m.insert("mode".into(), JsonValue::String("strict_pinned".into()));
                m.insert(
                    "home_region".into(),
                    JsonValue::String(home_region.as_str().into()),
                );
                m.insert(
                    "allowed_regions".into(),
                    JsonValue::Array(
                        allowed_regions
                            .iter()
                            .map(|r| JsonValue::String(r.as_str().into()))
                            .collect(),
                    ),
                );
            }
            ResidencyMode::ActiveActiveReplicated {
                home_region,
                replica_regions,
            } => {
                m.insert("mode".into(), JsonValue::String("active_active".into()));
                m.insert(
                    "home_region".into(),
                    JsonValue::String(home_region.as_str().into()),
                );
                m.insert(
                    "replica_regions".into(),
                    JsonValue::Array(
                        replica_regions
                            .iter()
                            .map(|r| JsonValue::String(r.as_str().into()))
                            .collect(),
                    ),
                );
            }
        }
        m.insert(
            "compliance_tags".into(),
            JsonValue::Array(
                self.compliance_tags
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        m.insert("require_tls".into(), JsonValue::Bool(self.require_tls));
        m.insert("created_ns".into(), u64_to_json_int(self.created_ns));
        m.insert("updated_ns".into(), u64_to_json_int(self.updated_ns));
        m.insert("policy_version".into(), u64_to_json_int(self.policy_version));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let tenant_id = validate_tenant_id(
            v.get("tenant_id")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("GeoResidencyPolicy missing tenant_id".into()))?,
        )?;
        let mode_str = v
            .get("mode")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("GeoResidencyPolicy missing mode".into()))?;
        let home_str = v
            .get("home_region")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("GeoResidencyPolicy missing home_region".into()))?;
        let home_region = RegionId::new(home_str)?;
        let mode = match mode_str {
            "strict_pinned" => {
                let arr = v
                    .get("allowed_regions")
                    .and_then(|x| x.as_array())
                    .ok_or_else(|| {
                        DbError::Corruption("StrictPinned policy missing allowed_regions".into())
                    })?;
                let mut allowed = Vec::with_capacity(arr.len());
                for item in arr {
                    let s = item.as_str().ok_or_else(|| {
                        DbError::Corruption("allowed_regions item must be string".into())
                    })?;
                    allowed.push(RegionId::new(s)?);
                }
                ResidencyMode::StrictPinned {
                    home_region,
                    allowed_regions: allowed,
                }
                .normalize()?
            }
            "active_active" => {
                let arr = v
                    .get("replica_regions")
                    .and_then(|x| x.as_array())
                    .ok_or_else(|| {
                        DbError::Corruption("ActiveActive policy missing replica_regions".into())
                    })?;
                let mut replicas = Vec::with_capacity(arr.len());
                for item in arr {
                    let s = item.as_str().ok_or_else(|| {
                        DbError::Corruption("replica_regions item must be string".into())
                    })?;
                    replicas.push(RegionId::new(s)?);
                }
                ResidencyMode::ActiveActiveReplicated {
                    home_region,
                    replica_regions: replicas,
                }
                .normalize()?
            }
            other => {
                return Err(DbError::Corruption(format!(
                    "unknown GeoResidencyPolicy mode '{other}'"
                )));
            }
        };
        let compliance_tags = v
            .get("compliance_tags")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|e| e.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let require_tls = v
            .get("require_tls")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        let created_ns = v.get("created_ns").and_then(|x| x.as_u64()).unwrap_or(0);
        let updated_ns = v
            .get("updated_ns")
            .and_then(|x| x.as_u64())
            .unwrap_or(created_ns);
        let policy_version = v
            .get("policy_version")
            .and_then(|x| x.as_u64())
            .unwrap_or(1);
        Ok(Self {
            tenant_id,
            mode,
            compliance_tags,
            require_tls,
            created_ns,
            updated_ns,
            policy_version,
        })
    }
}

/// Operation kind audited on a geo-residency violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoOperation {
    Write,
    Replicate,
    Read,
}

impl GeoOperation {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Write => "write",
            Self::Replicate => "replicate",
            Self::Read => "read",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "write" => Ok(Self::Write),
            "replicate" => Ok(Self::Replicate),
            "read" => Ok(Self::Read),
            other => Err(DbError::Corruption(format!(
                "unknown GeoOperation '{other}'"
            ))),
        }
    }
}

/// Tamper-evident hash-chained audit record emitted whenever a residency fence blocks an operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoViolationEvent {
    pub seq: u64,
    pub timestamp_ns: u64,
    pub operation: GeoOperation,
    pub tenant_id: String,
    pub source_region: Option<RegionId>,
    pub target_region: RegionId,
    pub policy_mode: String,
    pub reason: String,
    pub prev_hash: [u8; 32],
    pub entry_hash: [u8; 32],
}

impl GeoViolationEvent {
    /// Compute canonical domain-separated BLAKE3-256 hash chaining this entry to `prev_hash`.
    pub fn compute_entry_hash(&self) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        h.update(b"trajectdb-geo-violation-audit-v1\0");
        h.update(&self.seq.to_le_bytes());
        h.update(&self.timestamp_ns.to_le_bytes());
        let op = self.operation.as_str().as_bytes();
        h.update(&(op.len() as u32).to_le_bytes());
        h.update(op);
        h.update(&(self.tenant_id.len() as u32).to_le_bytes());
        h.update(self.tenant_id.as_bytes());
        match &self.source_region {
            Some(r) => {
                h.update(&[1u8]);
                h.update(&(r.as_str().len() as u32).to_le_bytes());
                h.update(r.as_str().as_bytes());
            }
            None => h.update(&[0u8]),
        }
        h.update(&(self.target_region.as_str().len() as u32).to_le_bytes());
        h.update(self.target_region.as_str().as_bytes());
        h.update(&(self.policy_mode.len() as u32).to_le_bytes());
        h.update(self.policy_mode.as_bytes());
        h.update(&(self.reason.len() as u32).to_le_bytes());
        h.update(self.reason.as_bytes());
        h.update(&self.prev_hash);
        h.finalize()
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("seq".into(), u64_to_json_int(self.seq));
        m.insert("timestamp_ns".into(), u64_to_json_int(self.timestamp_ns));
        m.insert(
            "operation".into(),
            JsonValue::String(self.operation.as_str().into()),
        );
        m.insert("tenant_id".into(), JsonValue::String(self.tenant_id.clone()));
        if let Some(ref src) = self.source_region {
            m.insert(
                "source_region".into(),
                JsonValue::String(src.as_str().into()),
            );
        }
        m.insert(
            "target_region".into(),
            JsonValue::String(self.target_region.as_str().into()),
        );
        m.insert(
            "policy_mode".into(),
            JsonValue::String(self.policy_mode.clone()),
        );
        m.insert("reason".into(), JsonValue::String(self.reason.clone()));
        m.insert(
            "prev_hash".into(),
            JsonValue::String(hex_encode(&self.prev_hash)),
        );
        m.insert(
            "entry_hash".into(),
            JsonValue::String(hex_encode(&self.entry_hash)),
        );
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let seq = v
            .get("seq")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("GeoViolationEvent missing seq".into()))?;
        let timestamp_ns = v
            .get("timestamp_ns")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let operation = GeoOperation::parse(
            v.get("operation")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("GeoViolationEvent missing operation".into()))?,
        )?;
        let tenant_id = v
            .get("tenant_id")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let source_region = match v.get("source_region").and_then(|x| x.as_str()) {
            Some(s) if !s.is_empty() => Some(RegionId::new(s)?),
            _ => None,
        };
        let target_region = RegionId::new(
            v.get("target_region")
                .and_then(|x| x.as_str())
                .ok_or_else(|| {
                    DbError::Corruption("GeoViolationEvent missing target_region".into())
                })?,
        )?;
        let policy_mode = v
            .get("policy_mode")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let reason = v
            .get("reason")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let prev_hash = decode_hex_32(
            v.get("prev_hash")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("GeoViolationEvent missing prev_hash".into()))?,
        )?;
        let entry_hash = decode_hex_32(
            v.get("entry_hash")
                .and_then(|x| x.as_str())
                .ok_or_else(|| {
                    DbError::Corruption("GeoViolationEvent missing entry_hash".into())
                })?,
        )?;
        Ok(Self {
            seq,
            timestamp_ns,
            operation,
            tenant_id,
            source_region,
            target_region,
            policy_mode,
            reason,
            prev_hash,
            entry_hash,
        })
    }
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32]> {
    let bytes = hex_decode(hex.trim())?;
    if bytes.len() != 32 {
        return Err(DbError::Corruption(format!(
            "expected 32-byte hex digest, got {} bytes",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[derive(Clone)]
struct GeoRegistryInner {
    policies: BTreeMap<String, GeoResidencyPolicy>,
    violations: VecDeque<GeoViolationEvent>,
    chain_anchor_hash: [u8; 32],
    last_audit_hash: [u8; 32],
    next_audit_seq: u64,
    default_deny_unregistered: bool,
    key_ring: Option<KeyRing>,
}

fn serialize_geo_registry_with_eviction(
    state: &mut GeoRegistryInner,
    violations_blocked: u64,
) -> Result<Vec<u8>> {
    while state.violations.len() > MAX_VIOLATION_AUDIT_ENTRIES {
        if let Some(evicted) = state.violations.pop_front() {
            state.chain_anchor_hash = evicted.entry_hash;
        }
    }
    loop {
        let mut root = BTreeMap::new();
        root.insert("format".into(), JsonValue::String("TGEO01".into()));
        root.insert(
            "default_deny_unregistered".into(),
            JsonValue::Bool(state.default_deny_unregistered),
        );
        root.insert(
            "chain_anchor_hash".into(),
            JsonValue::String(hex_encode(&state.chain_anchor_hash)),
        );
        root.insert("next_audit_seq".into(), u64_to_json_int(state.next_audit_seq));
        root.insert(
            "violations_blocked".into(),
            u64_to_json_int(violations_blocked),
        );
        root.insert(
            "policies".into(),
            JsonValue::Array(state.policies.values().map(|p| p.to_json()).collect()),
        );
        root.insert(
            "violations".into(),
            JsonValue::Array(state.violations.iter().map(|v| v.to_json()).collect()),
        );
        let mut plaintext = JsonValue::Object(root).to_canonical_string().into_bytes();
        let sealed_res = seal_state_file(
            TGEO_CATALOG_MAGIC,
            TGEO_AEAD_AAD,
            &plaintext,
            state.key_ring.as_ref(),
            MAX_GEO_CATALOG_BYTES,
        );
        zeroize_bytes(&mut plaintext);
        match sealed_res {
            Ok(sealed) => return Ok(sealed),
            Err(DbError::PayloadTooLarge(_)) if !state.violations.is_empty() => {
                // Evict oldest audit entries and advance chain_anchor_hash so TGEO01 stays bounded
                // without ever breaking cryptographic hash-chain continuity!
                let evict_count = (state.violations.len() / 4).max(1);
                for _ in 0..evict_count {
                    if let Some(evicted) = state.violations.pop_front() {
                        state.chain_anchor_hash = evicted.entry_hash;
                    }
                }
            }
            Err(e) => return Err(e),
        }
    }
}

/// Fail-closed Tenant Geo-Residency Policy Engine with tamper-evident violation audit logging
/// and KMS-encrypted atomic `TGEO01` persistence.
pub struct GeoResidencyRegistry {
    inner: RwLock<GeoRegistryInner>,
    catalog_path: Option<PathBuf>,
    violations_blocked: AtomicU64,
    policy_gen: AtomicU64,
}

impl fmt::Debug for GeoResidencyRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tde_enabled = self
            .inner
            .read()
            .map(|g| g.key_ring.is_some())
            .unwrap_or(false);
        f.debug_struct("GeoResidencyRegistry")
            .field("catalog_path", &self.catalog_path)
            .field("tde_enabled", &tde_enabled)
            .field(
                "violations_blocked",
                &self.violations_blocked.load(AtomicOrdering::Relaxed),
            )
            .finish()
    }
}

impl Default for GeoResidencyRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl GeoResidencyRegistry {
    /// Create a fail-closed in-memory residency registry (unregistered tenants denied by default).
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(GeoRegistryInner {
                policies: BTreeMap::new(),
                violations: VecDeque::new(),
                chain_anchor_hash: GEO_AUDIT_GENESIS_HASH,
                last_audit_hash: GEO_AUDIT_GENESIS_HASH,
                next_audit_seq: 1,
                default_deny_unregistered: true,
                key_ring: None,
            }),
            catalog_path: None,
            violations_blocked: AtomicU64::new(0),
            policy_gen: AtomicU64::new(1),
        }
    }

    /// Open or create a durable `TGEO01` residency catalog at `catalog_path` with optional KMS
    /// `KeyRing` AEAD encryption. Fails closed on corruption, tampered audit chains, missing
    /// `KeyRing` on encrypted catalogs, or plaintext downgrade under TDE.
    pub fn open(catalog_path: impl AsRef<Path>, key_ring: Option<KeyRing>) -> Result<Self> {
        let path = catalog_path.as_ref().to_path_buf();
        if path.exists() {
            let raw = read_file_bounded_nofollow(&path, MAX_GEO_CATALOG_BYTES)?;
            let mut pt = unseal_state_file(
                TGEO_CATALOG_MAGIC,
                TGEO_AEAD_AAD,
                &raw,
                key_ring.as_ref(),
                MAX_GEO_CATALOG_BYTES,
            )?;
            let parsed = std::str::from_utf8(&pt)
                .map_err(|_| DbError::Corruption("TGEO01 payload is not valid UTF-8".into()))
                .and_then(json::parse);
            zeroize_bytes(&mut pt);
            let root = parsed?;

            let default_deny = root
                .get("default_deny_unregistered")
                .and_then(|x| x.as_bool())
                .unwrap_or(true);
            let chain_anchor_hash = match root.get("chain_anchor_hash").and_then(|x| x.as_str()) {
                Some(h) => decode_hex_32(h)?,
                None => GEO_AUDIT_GENESIS_HASH,
            };
            let mut policies = BTreeMap::new();
            if let Some(arr) = root.get("policies").and_then(|x| x.as_array()) {
                for item in arr {
                    let pol = GeoResidencyPolicy::from_json(item)?;
                    policies.insert(pol.tenant_id.clone(), pol);
                }
            }
            let mut violations = VecDeque::new();
            let mut expected_prev = chain_anchor_hash;
            let mut max_seq = 0u64;
            if let Some(arr) = root.get("violations").and_then(|x| x.as_array()) {
                for item in arr {
                    let ev = GeoViolationEvent::from_json(item)?;
                    if !ct_bytes_eq(&ev.prev_hash, &expected_prev) {
                        return Err(DbError::Corruption(format!(
                            "TGEO01 violation audit chain broken at seq {}",
                            ev.seq
                        )));
                    }
                    let computed = ev.compute_entry_hash();
                    if !ct_bytes_eq(&ev.entry_hash, &computed) {
                        return Err(DbError::Corruption(format!(
                            "TGEO01 violation audit entry hash tampered at seq {}",
                            ev.seq
                        )));
                    }
                    expected_prev = ev.entry_hash;
                    max_seq = max_seq.max(ev.seq);
                    violations.push_back(ev);
                }
            }
            let total_blocked = root
                .get("violations_blocked")
                .and_then(|x| x.as_u64())
                .unwrap_or(violations.len() as u64);
            let next_audit_seq = root
                .get("next_audit_seq")
                .and_then(|x| x.as_u64())
                .unwrap_or(max_seq.saturating_add(1))
                .max(max_seq.saturating_add(1));

            Ok(Self {
                inner: RwLock::new(GeoRegistryInner {
                    policies,
                    violations,
                    chain_anchor_hash,
                    last_audit_hash: expected_prev,
                    next_audit_seq,
                    default_deny_unregistered: default_deny,
                    key_ring,
                }),
                catalog_path: Some(path),
                violations_blocked: AtomicU64::new(total_blocked),
                policy_gen: AtomicU64::new(1),
            })
        } else {
            let reg = Self {
                inner: RwLock::new(GeoRegistryInner {
                    policies: BTreeMap::new(),
                    violations: VecDeque::new(),
                    chain_anchor_hash: GEO_AUDIT_GENESIS_HASH,
                    last_audit_hash: GEO_AUDIT_GENESIS_HASH,
                    next_audit_seq: 1,
                    default_deny_unregistered: true,
                    key_ring,
                }),
                catalog_path: Some(path),
                violations_blocked: AtomicU64::new(0),
                policy_gen: AtomicU64::new(1),
            };
            reg.save()?;
            Ok(reg)
        }
    }

    /// Atomically swap the active KMS [`KeyRing`] and re-encrypt the full `TGEO01` state on disk,
    /// preserving ALL policies, violation audit chain, `chain_anchor_hash`, `violations_blocked`,
    /// `next_audit_seq`, and `default_deny_unregistered`. Fails closed without mutating in-memory
    /// state if disk persistence fails.
    pub fn reencrypt_with_keyring(&self, key_ring: KeyRing) -> Result<()> {
        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut staged = g.clone();
        staged.key_ring = Some(key_ring);
        if let Some(ref path) = self.catalog_path {
            let sealed = serialize_geo_registry_with_eviction(
                &mut staged,
                self.violations_blocked.load(AtomicOrdering::Relaxed),
            )?;
            atomic_write_file_0600(path, &sealed)?;
        }
        *g = staged;
        Ok(())
    }

    /// Return whether unregistered tenants are denied by default (fails closed on lock poison).
    pub fn default_deny_unregistered(&self) -> bool {
        self.inner
            .read()
            .map(|g| g.default_deny_unregistered)
            .unwrap_or(true)
    }

    /// Monotonic counter incremented on every policy or `default_deny_unregistered` mutation.
    pub(crate) fn policy_generation(&self) -> u64 {
        self.policy_gen.load(AtomicOrdering::Acquire)
    }

    /// Return whether at least one tenant residency policy is registered (fails closed on lock poison).
    pub fn has_policies(&self) -> bool {
        self.inner
            .read()
            .map(|g| !g.policies.is_empty())
            .unwrap_or(true)
    }

    /// Configure whether tenants without an explicit registered policy are denied (default `true`).
    /// Validates and persists `TGEO01` BEFORE mutating in-memory state.
    pub fn set_default_deny_unregistered(&self, deny: bool) -> Result<()> {
        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut staged = g.clone();
        staged.default_deny_unregistered = deny;
        if let Some(ref path) = self.catalog_path {
            let sealed = serialize_geo_registry_with_eviction(
                &mut staged,
                self.violations_blocked.load(AtomicOrdering::Relaxed),
            )?;
            atomic_write_file_0600(path, &sealed)?;
        }
        *g = staged;
        self.policy_gen.fetch_add(1, AtomicOrdering::Release);
        Ok(())
    }

    /// Insert or update a validated [`GeoResidencyPolicy`] and atomically persist `TGEO01`
    /// BEFORE swapping in-memory state (fail-closed on persistence errors).
    pub fn upsert_policy(&self, mut policy: GeoResidencyPolicy) -> Result<GeoResidencyPolicy> {
        policy.tenant_id = validate_tenant_id(&policy.tenant_id)?;
        policy.mode = policy.mode.normalize()?;
        let now = now_unix_nanos();
        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut staged = g.clone();
        if let Some(prev) = staged.policies.get(&policy.tenant_id) {
            policy.created_ns = prev.created_ns;
            policy.policy_version = prev.policy_version.saturating_add(1);
        } else {
            if policy.created_ns == 0 {
                policy.created_ns = now;
            }
            if policy.policy_version == 0 {
                policy.policy_version = 1;
            }
        }
        policy.updated_ns = now;
        staged.policies.insert(policy.tenant_id.clone(), policy.clone());
        if let Some(ref path) = self.catalog_path {
            let sealed = serialize_geo_registry_with_eviction(
                &mut staged,
                self.violations_blocked.load(AtomicOrdering::Relaxed),
            )?;
            atomic_write_file_0600(path, &sealed)?;
        }
        *g = staged;
        self.policy_gen.fetch_add(1, AtomicOrdering::Release);
        Ok(policy)
    }

    /// Remove a tenant's geo-residency policy and persist `TGEO01` BEFORE mutating in-memory state.
    pub fn remove_policy(&self, tenant_id: &str) -> Result<bool> {
        let canonical = tenant_id.trim().to_ascii_lowercase();
        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if !g.policies.contains_key(&canonical) {
            return Ok(false);
        }
        let mut staged = g.clone();
        staged.policies.remove(&canonical);
        if let Some(ref path) = self.catalog_path {
            let sealed = serialize_geo_registry_with_eviction(
                &mut staged,
                self.violations_blocked.load(AtomicOrdering::Relaxed),
            )?;
            atomic_write_file_0600(path, &sealed)?;
        }
        *g = staged;
        self.policy_gen.fetch_add(1, AtomicOrdering::Release);
        Ok(true)
    }

    /// Lookup a tenant's registered geo-residency policy (canonical case-insensitive lookup).
    pub fn get_policy(&self, tenant_id: &str) -> Result<Option<GeoResidencyPolicy>> {
        let canonical = tenant_id.trim().to_ascii_lowercase();
        let g = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(g.policies.get(&canonical).cloned())
    }

    /// List all registered tenant geo-residency policies sorted by `tenant_id`.
    pub fn list_policies(&self) -> Result<Vec<GeoResidencyPolicy>> {
        let g = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(g.policies.values().cloned().collect())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_violation_inner(
        &self,
        operation: GeoOperation,
        tenant_id: &str,
        source_region: Option<RegionId>,
        target_region: &RegionId,
        policy_mode: &str,
        reason: &str,
        persist_immediately: bool,
    ) {
        self.violations_blocked
            .fetch_add(1, AtomicOrdering::Relaxed);
        if let Ok(mut g) = self.inner.write() {
            while g.violations.len() >= MAX_VIOLATION_AUDIT_ENTRIES {
                if let Some(evicted) = g.violations.pop_front() {
                    g.chain_anchor_hash = evicted.entry_hash;
                }
            }
            let seq = g.next_audit_seq;
            g.next_audit_seq = g.next_audit_seq.saturating_add(1);
            let prev_hash = g.last_audit_hash;
            let mut ev = GeoViolationEvent {
                seq,
                timestamp_ns: now_unix_nanos(),
                operation,
                tenant_id: tenant_id.to_string(),
                source_region,
                target_region: target_region.clone(),
                policy_mode: policy_mode.to_string(),
                reason: reason.to_string(),
                prev_hash,
                entry_hash: [0u8; 32],
            };
            ev.entry_hash = ev.compute_entry_hash();
            g.last_audit_hash = ev.entry_hash;
            g.violations.push_back(ev);
        }
        if persist_immediately {
            let _ = self.save();
        }
    }

    fn record_violation(
        &self,
        operation: GeoOperation,
        tenant_id: &str,
        source_region: Option<RegionId>,
        target_region: &RegionId,
        policy_mode: &str,
        reason: &str,
    ) {
        self.record_violation_inner(
            operation,
            tenant_id,
            source_region,
            target_region,
            policy_mode,
            reason,
            true,
        );
    }

    /// Fail-closed write residency fence: verifies `tenant` is authorized to persist data in
    /// `target_region`. Records a tamper-evident [`GeoViolationEvent`] on denial.
    pub fn authorize_write(&self, tenant: &str, target_region: &RegionId) -> Result<()> {
        self.authorize_write_inner(tenant, target_region, true)
    }

    fn authorize_write_inner(
        &self,
        tenant: &str,
        target_region: &RegionId,
        persist_immediately: bool,
    ) -> Result<()> {
        let clean = tenant.trim().to_ascii_lowercase();
        // ALWAYS fail closed on empty/whitespace tenant_id regardless of `default_deny_unregistered`!
        if clean.is_empty() {
            let reason = format!(
                "geo_residency_violation: empty tenant_id denied write to region '{target_region}'"
            );
            self.record_violation_inner(
                GeoOperation::Write,
                &clean,
                None,
                target_region,
                "InvalidTenant",
                &reason,
                persist_immediately,
            );
            return Err(DbError::PermissionDenied(reason));
        }
        let (policy_opt, default_deny) = {
            let g = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            (g.policies.get(&clean).cloned(), g.default_deny_unregistered)
        };
        match policy_opt {
            Some(policy) => {
                if policy.allows_region(target_region) {
                    Ok(())
                } else {
                    let authorized = policy.authorized_regions();
                    let allowed: Vec<&str> = authorized.iter().map(|r| r.as_str()).collect();
                    let reason = format!(
                        "geo_residency_violation: tenant '{clean}' ({}) forbids write to region '{target_region}' (authorized: [{}])",
                        policy.mode.mode_label(),
                        allowed.join(", ")
                    );
                    self.record_violation_inner(
                        GeoOperation::Write,
                        &clean,
                        None,
                        target_region,
                        policy.mode.mode_label(),
                        &reason,
                        persist_immediately,
                    );
                    Err(DbError::PermissionDenied(reason))
                }
            }
            None => {
                if default_deny {
                    let reason = format!(
                        "geo_residency_violation: unregistered tenant '{clean}' denied write to region '{target_region}' (fail-closed)"
                    );
                    self.record_violation_inner(
                        GeoOperation::Write,
                        &clean,
                        None,
                        target_region,
                        "Unregistered",
                        &reason,
                        persist_immediately,
                    );
                    Err(DbError::PermissionDenied(reason))
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Read-only residency check verifying both replication (`src_region -> dst_region`) and
    /// destination write authorization without mutating violation counters or persisting files.
    /// Returns `Err((operation, policy_mode, reason))` on denial so callers can deduplicate
    /// audit persistence on retries before recording violations.
    fn check_replicate_and_write_allowed(
        &self,
        tenant: &str,
        src_region: &RegionId,
        dst_region: &RegionId,
        transport_is_tls: bool,
    ) -> std::result::Result<(), (GeoOperation, String, String)> {
        let clean = tenant.trim().to_ascii_lowercase();
        if clean.is_empty() {
            return Err((
                GeoOperation::Replicate,
                "InvalidTenant".into(),
                format!(
                    "geo_residency_violation: empty tenant_id forbidden from replication '{src_region}' -> '{dst_region}'"
                ),
            ));
        }
        let (policy_opt, default_deny) = match self.inner.read() {
            Ok(g) => (g.policies.get(&clean).cloned(), g.default_deny_unregistered),
            Err(_) => (None, true),
        };
        match policy_opt {
            Some(policy) => {
                if !policy.allows_replication(src_region, dst_region) {
                    let authorized = policy.authorized_regions();
                    let allowed: Vec<&str> = authorized.iter().map(|r| r.as_str()).collect();
                    return Err((
                        GeoOperation::Replicate,
                        policy.mode.mode_label().into(),
                        format!(
                            "geo_residency_violation: tenant '{clean}' ({}) forbids replication '{src_region}' -> '{dst_region}' (authorized: [{}])",
                            policy.mode.mode_label(),
                            allowed.join(", ")
                        ),
                    ));
                }
                if policy.require_tls && !transport_is_tls {
                    return Err((
                        GeoOperation::Replicate,
                        policy.mode.mode_label().into(),
                        format!(
                            "geo_residency_violation: tenant '{clean}' requires TLS 1.3/mTLS for replication '{src_region}' -> '{dst_region}'"
                        ),
                    ));
                }
                if !policy.allows_region(dst_region) {
                    let authorized = policy.authorized_regions();
                    let allowed: Vec<&str> = authorized.iter().map(|r| r.as_str()).collect();
                    return Err((
                        GeoOperation::Write,
                        policy.mode.mode_label().into(),
                        format!(
                            "geo_residency_violation: tenant '{clean}' ({}) forbids write to region '{dst_region}' (authorized: [{}])",
                            policy.mode.mode_label(),
                            allowed.join(", ")
                        ),
                    ));
                }
                Ok(())
            }
            None if !default_deny => Ok(()),
            None => Err((
                GeoOperation::Replicate,
                "Unregistered".into(),
                format!(
                    "geo_residency_violation: unregistered tenant '{clean}' forbidden from cross-region replication '{src_region}' -> '{dst_region}'"
                ),
            )),
        }
    }

    /// Fail-closed replication residency fence: verifies `tenant` is authorized to replicate from
    /// `src_region` to `dst_region`. Records a tamper-evident [`GeoViolationEvent`] on denial.
    pub fn authorize_replicate(
        &self,
        tenant: &str,
        src_region: &RegionId,
        dst_region: &RegionId,
    ) -> Result<()> {
        self.authorize_replicate_with_transport(tenant, src_region, dst_region, true)
    }

    /// Fail-closed replication residency fence that also enforces `policy.require_tls`.
    pub fn authorize_replicate_with_transport(
        &self,
        tenant: &str,
        src_region: &RegionId,
        dst_region: &RegionId,
        transport_is_tls: bool,
    ) -> Result<()> {
        self.authorize_replicate_with_transport_inner(
            tenant,
            src_region,
            dst_region,
            transport_is_tls,
            true,
        )
    }

    /// Side-effect-free check returning `true` only when an explicit registered policy for
    /// `tenant` forbids replication `src_region -> dst_region` (or requires TLS). Returns `false`
    /// when `tenant` has no registered policy.
    fn check_explicit_policy_denial(
        &self,
        tenant: &str,
        src_region: &RegionId,
        dst_region: &RegionId,
        transport_is_tls: bool,
    ) -> bool {
        let clean = tenant.trim().to_ascii_lowercase();
        if clean.is_empty() {
            return false;
        }
        let Ok(g) = self.inner.read() else {
            return true;
        };
        g.policies.get(&clean).is_some_and(|policy| {
            !policy.allows_replication(src_region, dst_region)
                || (policy.require_tls && !transport_is_tls)
        })
    }

    /// Side-effect-free check returning `true` only when an explicit registered policy for
    /// `tenant` forbids writes in `target_region`. Returns `false` when `tenant` has no policy.
    pub(crate) fn check_explicit_write_denial(&self, tenant: &str, target_region: &RegionId) -> bool {
        let clean = tenant.trim().to_ascii_lowercase();
        if clean.is_empty() {
            return false;
        }
        let Ok(g) = self.inner.read() else {
            return true;
        };
        g.policies
            .get(&clean)
            .is_some_and(|policy| !policy.allows_region(target_region))
    }

    /// Side-effect-free residency check for replication (does not append to violation audit chain).
    fn check_replicate_decision(
        &self,
        tenant: &str,
        src_region: &RegionId,
        dst_region: &RegionId,
        transport_is_tls: bool,
    ) -> ReplicationDecision {
        let clean = tenant.trim().to_ascii_lowercase();
        if clean.is_empty() {
            return ReplicationDecision::DeniedByPolicy;
        }
        let Ok(g) = self.inner.read() else {
            return ReplicationDecision::DeniedByPolicy;
        };
        match g.policies.get(&clean) {
            Some(policy) => {
                if !policy.allows_replication(src_region, dst_region)
                    || (policy.require_tls && !transport_is_tls)
                {
                    ReplicationDecision::DeniedByPolicy
                } else {
                    ReplicationDecision::Allowed
                }
            }
            None => {
                if g.default_deny_unregistered {
                    ReplicationDecision::DeniedUnregistered
                } else {
                    ReplicationDecision::Allowed
                }
            }
        }
    }

    fn authorize_replicate_with_transport_inner(
        &self,
        tenant: &str,
        src_region: &RegionId,
        dst_region: &RegionId,
        transport_is_tls: bool,
        persist_immediately: bool,
    ) -> Result<()> {
        let clean = tenant.trim().to_ascii_lowercase();
        if clean.is_empty() {
            let reason = format!(
                "geo_residency_violation: empty tenant_id forbidden from replication '{src_region}' -> '{dst_region}'"
            );
            self.record_violation_inner(
                GeoOperation::Replicate,
                &clean,
                Some(src_region.clone()),
                dst_region,
                "InvalidTenant",
                &reason,
                persist_immediately,
            );
            return Err(DbError::PermissionDenied(reason));
        }
        let (policy_opt, default_deny) = {
            let g = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            (g.policies.get(&clean).cloned(), g.default_deny_unregistered)
        };
        match policy_opt {
            Some(policy) => {
                if !policy.allows_replication(src_region, dst_region) {
                    let authorized = policy.authorized_regions();
                    let allowed: Vec<&str> = authorized.iter().map(|r| r.as_str()).collect();
                    let reason = format!(
                        "geo_residency_violation: tenant '{clean}' ({}) forbids replication '{src_region}' -> '{dst_region}' (authorized: [{}])",
                        policy.mode.mode_label(),
                        allowed.join(", ")
                    );
                    self.record_violation_inner(
                        GeoOperation::Replicate,
                        &clean,
                        Some(src_region.clone()),
                        dst_region,
                        policy.mode.mode_label(),
                        &reason,
                        persist_immediately,
                    );
                    return Err(DbError::PermissionDenied(reason));
                }
                if policy.require_tls && !transport_is_tls {
                    let reason = format!(
                        "geo_residency_violation: tenant '{clean}' requires TLS 1.3/mTLS for replication '{src_region}' -> '{dst_region}'"
                    );
                    self.record_violation_inner(
                        GeoOperation::Replicate,
                        &clean,
                        Some(src_region.clone()),
                        dst_region,
                        policy.mode.mode_label(),
                        &reason,
                        persist_immediately,
                    );
                    return Err(DbError::PermissionDenied(reason));
                }
                Ok(())
            }
            None => {
                if !default_deny {
                    return Ok(());
                }
                let reason = format!(
                    "geo_residency_violation: unregistered tenant '{clean}' forbidden from cross-region replication '{src_region}' -> '{dst_region}'"
                );
                self.record_violation_inner(
                    GeoOperation::Replicate,
                    &clean,
                    Some(src_region.clone()),
                    dst_region,
                    "Unregistered",
                    &reason,
                    persist_immediately,
                );
                Err(DbError::PermissionDenied(reason))
            }
        }
    }

    /// Fail-closed read residency fence: ensures `StrictPinned` data NEVER crosses sovereign
    /// boundaries to an unauthorized `caller_region`, and `target_region` is authorized.
    pub fn authorize_read(
        &self,
        tenant: &str,
        caller_region: &RegionId,
        target_region: &RegionId,
    ) -> Result<()> {
        let clean = tenant.trim().to_ascii_lowercase();
        // ALWAYS fail closed on empty/whitespace tenant_id regardless of `default_deny_unregistered`!
        if clean.is_empty() {
            let reason = format!(
                "geo_residency_violation: empty tenant_id denied read in region '{target_region}'"
            );
            self.record_violation(
                GeoOperation::Read,
                &clean,
                Some(caller_region.clone()),
                target_region,
                "InvalidTenant",
                &reason,
            );
            return Err(DbError::PermissionDenied(reason));
        }
        let (policy_opt, default_deny) = {
            let g = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            (g.policies.get(&clean).cloned(), g.default_deny_unregistered)
        };
        match policy_opt {
            Some(policy) => {
                if !policy.allows_region(target_region) {
                    let reason = format!(
                        "geo_residency_violation: tenant '{clean}' forbids read from unauthorized region '{target_region}'"
                    );
                    self.record_violation(
                        GeoOperation::Read,
                        &clean,
                        Some(caller_region.clone()),
                        target_region,
                        policy.mode.mode_label(),
                        &reason,
                    );
                    return Err(DbError::PermissionDenied(reason));
                }
                if policy.is_strict_pinned() && !policy.allows_region(caller_region) {
                    let reason = format!(
                        "geo_residency_violation: StrictPinned tenant '{clean}' forbids cross-region egress to caller in '{caller_region}' from '{target_region}'"
                    );
                    self.record_violation(
                        GeoOperation::Read,
                        &clean,
                        Some(caller_region.clone()),
                        target_region,
                        policy.mode.mode_label(),
                        &reason,
                    );
                    return Err(DbError::PermissionDenied(reason));
                }
                Ok(())
            }
            None => {
                if default_deny {
                    let reason = format!(
                        "geo_residency_violation: unregistered tenant '{clean}' denied read in region '{target_region}'"
                    );
                    self.record_violation(
                        GeoOperation::Read,
                        &clean,
                        Some(caller_region.clone()),
                        target_region,
                        "Unregistered",
                        &reason,
                    );
                    Err(DbError::PermissionDenied(reason))
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Snapshot all recorded tamper-evident [`GeoViolationEvent`] audit entries.
    pub fn violation_events(&self) -> Result<Vec<GeoViolationEvent>> {
        let g = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(g.violations.iter().cloned().collect())
    }

    /// Total count of residency violations blocked by this registry.
    pub fn violations_blocked(&self) -> u64 {
        self.violations_blocked.load(AtomicOrdering::Relaxed)
    }

    /// Verify cryptographic BLAKE3 hash-chain integrity across all stored [`GeoViolationEvent`]s.
    pub fn verify_violation_audit_chain(&self) -> Result<usize> {
        let g = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut expected_prev = g.chain_anchor_hash;
        for ev in &g.violations {
            if !ct_bytes_eq(&ev.prev_hash, &expected_prev) {
                return Err(DbError::Corruption(format!(
                    "geo violation audit chain link mismatch at seq {}",
                    ev.seq
                )));
            }
            let recomputed = ev.compute_entry_hash();
            if !ct_bytes_eq(&ev.entry_hash, &recomputed) {
                return Err(DbError::Corruption(format!(
                    "geo violation audit entry hash tampered at seq {}",
                    ev.seq
                )));
            }
            expected_prev = ev.entry_hash;
        }
        if !ct_bytes_eq(&g.last_audit_hash, &expected_prev) {
            return Err(DbError::Corruption(
                "geo violation audit chain head mismatch".into(),
            ));
        }
        Ok(g.violations.len())
    }

    /// Atomically persist the full catalog + violation audit chain to `TGEO01` (`0600` perms,
    /// KMS-encrypted if a `KeyRing` is attached), evicting oldest audit entries if approaching
    /// `MAX_GEO_CATALOG_BYTES` while preserving cryptographic chain continuity via `chain_anchor_hash`.
    pub fn save(&self) -> Result<()> {
        let Some(ref path) = self.catalog_path else {
            return Ok(());
        };
        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let sealed = serialize_geo_registry_with_eviction(
            &mut g,
            self.violations_blocked.load(AtomicOrdering::Relaxed),
        )?;
        atomic_write_file_0600(path, &sealed)
    }
}

// ============================================================================
// Section 2: Hybrid Logical Clock, Vector Clock & Deterministic LWW Resolution
// ============================================================================

/// Hybrid Logical Clock timestamp `(physical_ns, logical)` (Kulkarni et al., 2014).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct HlcTimestamp {
    pub physical_ns: u64,
    pub logical: u32,
}

impl HlcTimestamp {
    pub const fn new(physical_ns: u64, logical: u32) -> Self {
        Self {
            physical_ns,
            logical,
        }
    }
}

/// Monotonic Hybrid Logical Clock combining wall-clock time with causal logical counters.
#[derive(Debug, Clone, Default)]
pub struct HybridLogicalClock {
    physical_ns: u64,
    logical: u32,
}

impl HybridLogicalClock {
    pub fn new() -> Self {
        Self {
            physical_ns: 0,
            logical: 0,
        }
    }

    pub fn current(&self) -> HlcTimestamp {
        HlcTimestamp {
            physical_ns: self.physical_ns,
            logical: self.logical,
        }
    }

    /// Generate a strictly increasing local HLC timestamp using system wall-clock time.
    pub fn tick(&mut self) -> HlcTimestamp {
        self.tick_at(now_unix_nanos())
    }

    /// Generate a strictly increasing local HLC timestamp at explicit wall-clock `wall_ns`.
    pub fn tick_at(&mut self, wall_ns: u64) -> HlcTimestamp {
        let clamped_wall = wall_ns.min(i64::MAX as u64);
        let pt_old = self.physical_ns;
        self.physical_ns = pt_old.max(clamped_wall);
        if self.physical_ns == pt_old {
            self.logical = self.logical.saturating_add(1);
        } else {
            self.logical = 0;
        }
        self.current()
    }

    /// Advance the local HLC upon receiving a remote event stamped with `remote`.
    pub fn receive(&mut self, remote: HlcTimestamp) -> HlcTimestamp {
        self.receive_at(now_unix_nanos(), remote)
    }

    /// Validate that `remote` stays within `[0, min(wall_ns + MAX_HLC_FUTURE_DRIFT_NS, i64::MAX)]`
    /// and advance the local HLC. Fails closed on excessive future drift or `> i64::MAX` timestamps.
    pub fn try_receive_at(&mut self, wall_ns: u64, remote: HlcTimestamp) -> Result<HlcTimestamp> {
        if remote.physical_ns > i64::MAX as u64 {
            return Err(DbError::InvalidArgument(format!(
                "HLC physical_ns {} exceeds i64::MAX",
                remote.physical_ns
            )));
        }
        let max_allowed = wall_ns
            .saturating_add(MAX_HLC_FUTURE_DRIFT_NS)
            .min(i64::MAX as u64);
        if remote.physical_ns > max_allowed {
            return Err(DbError::InvalidArgument(format!(
                "HLC future drift violation: remote physical_ns {} exceeds max allowed {} (wall_ns={} + {}ns)",
                remote.physical_ns, max_allowed, wall_ns, MAX_HLC_FUTURE_DRIFT_NS
            )));
        }
        Ok(self.receive_at(wall_ns, remote))
    }

    /// Advance the local HLC upon receiving `remote` at explicit local wall clock `wall_ns`,
    /// strictly clamping `remote.physical_ns` to `min(wall_ns + MAX_HLC_FUTURE_DRIFT_NS, i64::MAX)`
    /// so maliciously skewed remote clocks can never poison the local HLC into the far future.
    pub fn receive_at(&mut self, wall_ns: u64, remote: HlcTimestamp) -> HlcTimestamp {
        let clamped_wall = wall_ns.min(i64::MAX as u64);
        let max_allowed = clamped_wall
            .saturating_add(MAX_HLC_FUTURE_DRIFT_NS)
            .min(i64::MAX as u64);
        let eff_remote_pt = remote.physical_ns.min(max_allowed);
        let eff_remote_logical = if eff_remote_pt == remote.physical_ns {
            remote.logical
        } else {
            0
        };
        let pt_old = self.physical_ns;
        let pt_new = pt_old.max(eff_remote_pt).max(clamped_wall);
        let logical_new = if pt_new == pt_old && pt_new == eff_remote_pt {
            self.logical.max(eff_remote_logical).saturating_add(1)
        } else if pt_new == pt_old {
            self.logical.saturating_add(1)
        } else if pt_new == eff_remote_pt {
            eff_remote_logical.saturating_add(1)
        } else {
            0
        };
        self.physical_ns = pt_new;
        self.logical = logical_new;
        self.current()
    }
}

/// Per-region causal Vector Clock tracking the highest observed LSN per region.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegionVectorClock {
    pub entries: BTreeMap<RegionId, u64>,
}

impl RegionVectorClock {
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    pub fn increment(&mut self, region: &RegionId) -> u64 {
        let slot = self.entries.entry(region.clone()).or_insert(0);
        *slot = slot.saturating_add(1);
        *slot
    }

    pub fn observe(&mut self, region: &RegionId, lsn: u64) {
        self.entries
            .entry(region.clone())
            .and_modify(|cur| *cur = (*cur).max(lsn))
            .or_insert(lsn);
    }

    pub fn merge(&mut self, other: &RegionVectorClock) {
        for (region, &lsn) in &other.entries {
            self.observe(region, lsn);
        }
    }

    pub fn get(&self, region: &RegionId) -> u64 {
        self.entries.get(region).copied().unwrap_or(0)
    }

    /// Returns `true` iff `self` causally dominates (is >= on every region and > on at least one).
    pub fn dominates(&self, other: &RegionVectorClock) -> bool {
        let mut strictly_greater = false;
        for (r, &ov) in &other.entries {
            let sv = self.get(r);
            if sv < ov {
                return false;
            }
            if sv > ov {
                strictly_greater = true;
            }
        }
        for (r, &sv) in &self.entries {
            if sv > other.get(r) {
                strictly_greater = true;
            }
        }
        strictly_greater
    }

    /// Returns `true` iff neither vector clock dominates the other and they are not identical.
    pub fn is_concurrent_with(&self, other: &RegionVectorClock) -> bool {
        self != other && !self.dominates(other) && !other.dominates(self)
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        for (r, &v) in &self.entries {
            m.insert(r.as_str().to_string(), u64_to_json_int(v));
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let mut entries = BTreeMap::new();
        if let Some(obj) = v.as_object() {
            if obj.len() > MAX_VECTOR_CLOCK_ENTRIES {
                return Err(DbError::PayloadTooLarge(format!(
                    "vector clock contains {} entries, exceeding limit {MAX_VECTOR_CLOCK_ENTRIES}",
                    obj.len()
                )));
            }
            for (k, val) in obj {
                let r = RegionId::new(k)?;
                let lsn = val.as_u64().ok_or_else(|| {
                    DbError::Corruption(format!("vector clock entry '{k}' must be non-negative u64"))
                })?;
                if lsn > i64::MAX as u64 {
                    return Err(DbError::Corruption(format!(
                        "vector clock entry '{k}' value {lsn} exceeds i64::MAX"
                    )));
                }
                entries.insert(r, lsn);
            }
        }
        Ok(Self { entries })
    }
}

/// Deterministic total-order Last-Write-Wins (LWW) conflict stamp:
/// `(hlc_ts_ns, hlc_logical, region_id, lsn, is_deleted)`.
///
/// Forms a commutative, associative, idempotent join-semilattice so concurrent writes across
/// active-active regions always converge to the exact same winning state regardless of delivery
/// order, duplicate replay, or network partition duration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LwwStamp {
    pub hlc_ts_ns: u64,
    pub hlc_logical: u32,
    pub region_id: RegionId,
    pub lsn: u64,
    pub is_deleted: bool,
}

impl LwwStamp {
    pub fn hlc(&self) -> HlcTimestamp {
        HlcTimestamp {
            physical_ns: self.hlc_ts_ns,
            logical: self.hlc_logical,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("hlc_ts_ns".into(), u64_to_json_int(self.hlc_ts_ns));
        m.insert(
            "hlc_logical".into(),
            JsonValue::Int(self.hlc_logical as i64),
        );
        m.insert(
            "region_id".into(),
            JsonValue::String(self.region_id.as_str().into()),
        );
        m.insert("lsn".into(), u64_to_json_int(self.lsn));
        m.insert("is_deleted".into(), JsonValue::Bool(self.is_deleted));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let hlc_ts_ns = v
            .get("hlc_ts_ns")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("LwwStamp missing hlc_ts_ns".into()))?;
        if hlc_ts_ns > i64::MAX as u64 {
            return Err(DbError::Corruption(format!(
                "LwwStamp hlc_ts_ns {hlc_ts_ns} exceeds i64::MAX"
            )));
        }
        let hlc_logical_u64 = v
            .get("hlc_logical")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let hlc_logical = u32::try_from(hlc_logical_u64).map_err(|_| {
            DbError::Corruption(format!(
                "LwwStamp hlc_logical {hlc_logical_u64} exceeds u32::MAX"
            ))
        })?;
        let region_id = RegionId::new(
            v.get("region_id")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("LwwStamp missing region_id".into()))?,
        )?;
        let lsn = v
            .get("lsn")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("LwwStamp missing lsn".into()))?;
        if lsn > i64::MAX as u64 {
            return Err(DbError::Corruption(format!(
                "LwwStamp lsn {lsn} exceeds i64::MAX"
            )));
        }
        let is_deleted = v
            .get("is_deleted")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        Ok(Self {
            hlc_ts_ns,
            hlc_logical,
            region_id,
            lsn,
            is_deleted,
        })
    }
}

impl Ord for LwwStamp {
    fn cmp(&self, other: &Self) -> Ordering {
        (
            self.hlc_ts_ns,
            self.hlc_logical,
            &self.region_id,
            self.lsn,
            self.is_deleted,
        )
            .cmp(&(
                other.hlc_ts_ns,
                other.hlc_logical,
                &other.region_id,
                other.lsn,
                other.is_deleted,
            ))
    }
}

impl PartialOrd for LwwStamp {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Canonical active-active entity key for deterministic LWW convergence.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ConflictKey {
    /// A policy-bound or losslessly parsed span needs its complete local
    /// identity. The residency tenant is still used separately for routing.
    ScopedSpan {
        tenant_id: String,
        key: SpanLwwKey,
    },
    Span {
        tenant_id: String,
        trace_id: TraceId,
        span_id: SpanId,
    },
    TableRow {
        tenant_id: String,
        table: String,
        pk: String,
    },
}

/// Replicated WAL mutation payload carried inside a `TWAN01` batch.
#[derive(Debug, Clone)]
pub enum WanRecordOp {
    SpanUpsert {
        span: Box<Span>,
    },
    SpanDelete {
        trace_id: TraceId,
        span_id: SpanId,
    },
    TableRowUpsert {
        table: String,
        pk: String,
        row: BTreeMap<String, JsonValue>,
    },
    TableRowDelete {
        table: String,
        pk: String,
    },
    /// Local-only placeholder retained in the outbound log after an erasure scrubs an unshipped
    /// record so dense log sequence numbers stay continuous without retaining erased span data.
    /// Never transmitted on the `TWAN01` wire.
    Skipped,
}

/// Compact identity of a locally erased span queued as a WAN delete tombstone.
#[derive(Debug, Clone)]
pub(crate) struct WanSpanDeleteTarget {
    pub(crate) trace_id: TraceId,
    pub(crate) span_id: SpanId,
    pub(crate) tenant_id: String,
    pub(crate) lww_key: SpanLwwKey,
    /// Compact payload-free tombstone preserved when the erased span carried a scoped identity
    /// (`rls_tenant_scope` or `raw_span_id`). Unscoped spans travel as `WanRecordOp::SpanDelete`.
    pub(crate) scoped_tombstone: Option<Span>,
}

impl WanSpanDeleteTarget {
    /// Extract a WAN delete target from a locally erased span, resolving the WAN tenant with the
    /// same precedence as WAN span enqueue:
    /// 1. Standard tenant attribute (`project_id | tenant_id | org_id | workspace_id`).
    /// 2. Configured auxiliary OIDC column (custom attribute including `_`-prefixed names such as
    ///    `_tenant`, or `user_id` when configured as `"user_id"`).
    /// 3. Unscoped fallback `"default"` (`DEFAULT_UNSCOPED_WAN_TENANT`), gated at enqueue time by
    ///    the WAN stream's residency registry (`authorize_write`).
    ///
    /// Extended-tenant spans (those without a standard tenant attribute) have an empty
    /// `SpanLwwKey::tenant_scope` unless `ATTR_RLS_TENANT_SCOPE` is present, so they travel as
    /// compact payload-free `scoped_tombstone` upserts carrying only the minimal identity needed
    /// to preserve their exact `SpanLwwKey` and receiver authorization.
    ///
    /// Returns `None` only when the span carries invalid or conflicting tenant attributes that
    /// could never have been queued for WAN replication.
    pub(crate) fn from_span_with_oidc(
        span: &Span,
        oidc_tenant_col: Option<&str>,
    ) -> Option<Self> {
        match extract_optional_std_span_tenant(span) {
            Ok(Some(std_t)) => Self::build_std_target(span, std_t),
            Ok(None) => {
                if let Some((prov_t, prov_col, prov_uid)) =
                    extract_wan_tenant_provenance(span, oidc_tenant_col)
                {
                    return Self::build_extended_target(span, prov_t, prov_col, prov_uid);
                }
                match extract_aux_oidc_tenant(span, oidc_tenant_col) {
                    Ok(Some(aux_t)) => {
                        let custom_col = custom_oidc_tenant_col_name(oidc_tenant_col);
                        let use_user_id = oidc_tenant_col
                            .map(str::trim)
                            .is_some_and(|c| c.eq_ignore_ascii_case("user_id"));
                        Self::build_extended_target(span, aux_t, custom_col, use_user_id)
                    }
                    Ok(None) => Self::build_extended_target(
                        span,
                        DEFAULT_UNSCOPED_WAN_TENANT.to_string(),
                        None,
                        false,
                    ),
                    Err(_) => None,
                }
            }
            Err(_) => None,
        }
    }

    /// Build a WAN delete target from a locally erased span using its already-resolved WAL
    /// `tenant_id` (used when scrubbing records from the outbound log, pending queues, or
    /// per-peer holdback store).
    pub(crate) fn from_span_with_tenant(
        span: &Span,
        tenant_id: String,
        oidc_tenant_col: Option<&str>,
    ) -> Option<Self> {
        let tenant_id = validate_tenant_id(&tenant_id).ok()?;
        match extract_optional_std_span_tenant(span) {
            Ok(Some(_)) => Self::build_std_target(span, tenant_id),
            Ok(None) => {
                let prov_col = extract_wan_tenant_provenance(span, oidc_tenant_col)
                    .and_then(|(t, col, _)| (t == tenant_id).then_some(col))
                    .flatten();
                let custom_col = wire_declared_custom_oidc_col(span)
                    .or(prov_col)
                    .or_else(|| custom_oidc_tenant_col_name(oidc_tenant_col));
                let use_user_id = !span.user_id.trim().is_empty()
                    && validate_tenant_id(&span.user_id).ok().as_deref()
                        == Some(tenant_id.as_str());
                let matched_custom = custom_col.filter(|col| {
                    matches!(
                        extract_aux_oidc_tenant(span, Some(col)),
                        Ok(Some(ref t)) if t == &tenant_id
                    )
                });
                Self::build_extended_target(
                    span,
                    tenant_id,
                    matched_custom,
                    matched_custom.is_none() && use_user_id,
                )
            }
            Err(_) => None,
        }
    }

    fn build_std_target(span: &Span, tenant_id: String) -> Option<Self> {
        let tenant_id = validate_tenant_id(&tenant_id).ok()?;
        let lww_key = span.lww_key();
        let scoped_tombstone =
            if span.rls_tenant_scope().is_some() || span.raw_span_id().is_some() {
                let mut attrs = BTreeMap::new();
                attrs.insert("tenant_id".into(), JsonValue::String(tenant_id.clone()));
                for k in [
                    ATTR_RAW_TRACE_ID,
                    ATTR_RAW_SPAN_ID,
                    ATTR_RAW_PARENT_SPAN_ID,
                    ATTR_RLS_TENANT_SCOPE,
                ] {
                    if let Some(v) = span.attributes.get(k) {
                        attrs.insert(k.to_string(), v.clone());
                    }
                }
                attrs.insert("is_deleted".into(), JsonValue::Bool(true));
                Some(Span {
                    trace_id: span.trace_id,
                    span_id: span.span_id,
                    parent_span_id: span.parent_span_id,
                    start_ns: span.start_ns,
                    end_ns: span.end_ns,
                    attributes: attrs,
                    ..Span::default()
                })
            } else {
                None
            };
        Some(Self {
            trace_id: span.trace_id,
            span_id: span.span_id,
            tenant_id,
            lww_key,
            scoped_tombstone,
        })
    }

    fn build_extended_target(
        span: &Span,
        tenant_id: String,
        custom_oidc_col: Option<&str>,
        include_user_id: bool,
    ) -> Option<Self> {
        let tenant_id = validate_tenant_id(&tenant_id).ok()?;
        let lww_key = span.lww_key();
        let mut attrs = BTreeMap::new();
        if let Some(col) = custom_oidc_col {
            attrs.insert(col.to_string(), JsonValue::String(tenant_id.clone()));
            attrs.insert(
                ATTR_GEO_TENANT_COL.into(),
                JsonValue::String(col.to_string()),
            );
        }
        for k in [
            ATTR_RAW_TRACE_ID,
            ATTR_RAW_SPAN_ID,
            ATTR_RAW_PARENT_SPAN_ID,
            ATTR_RLS_TENANT_SCOPE,
        ] {
            if let Some(v) = span.attributes.get(k) {
                attrs.insert(k.to_string(), v.clone());
            }
        }
        attrs.insert("is_deleted".into(), JsonValue::Bool(true));
        let user_id = if include_user_id {
            tenant_id.clone()
        } else {
            String::new()
        };
        let tomb = Span {
            trace_id: span.trace_id,
            span_id: span.span_id,
            parent_span_id: span.parent_span_id,
            start_ns: span.start_ns,
            end_ns: span.end_ns,
            user_id,
            attributes: attrs,
            ..Span::default()
        };
        Some(Self {
            trace_id: span.trace_id,
            span_id: span.span_id,
            tenant_id,
            lww_key,
            scoped_tombstone: Some(tomb),
        })
    }
}

/// Filter used during an erasure to scrub matching unshipped `SpanUpsert` records from the
/// durable outbound log and in-memory peer queues.
#[derive(Debug, Clone)]
pub(crate) enum WanOutboundScrubFilter {
    User { user_id: String },
    Trace { trace_id: TraceId },
    SpanKeys { keys: HashSet<SpanLwwKey> },
}

impl WanOutboundScrubFilter {
    fn matches_record(&self, rec: &WanWalRecord) -> bool {
        let WanRecordOp::SpanUpsert { span } = &rec.op else {
            return false;
        };
        if rec.stamp.is_deleted || span.is_lww_deleted() {
            return false;
        }
        match self {
            Self::User { user_id } => SpanUserMatch::purge(user_id).matches(span),
            Self::Trace { trace_id } => span.trace_id == *trace_id,
            Self::SpanKeys { keys } => keys.contains(&span.lww_key()),
        }
    }
}

enum StagedLocalWanEvent {
    Spans(Vec<Span>),
    Erasure {
        scrub: WanOutboundScrubFilter,
        deletes: Vec<WanSpanDeleteTarget>,
    },
}

/// A single replicated WAL record carrying tenant metadata, deterministic LWW stamp, and causal
/// vector clock.
#[derive(Debug, Clone)]
pub struct WanWalRecord {
    pub lsn: u64,
    pub tenant_id: String,
    pub stamp: LwwStamp,
    pub vector_clock: RegionVectorClock,
    pub op: WanRecordOp,
}

impl WanWalRecord {
    pub fn conflict_key(&self) -> ConflictKey {
        match &self.op {
            WanRecordOp::SpanUpsert { span }
                if span.rls_tenant_scope().is_some() || span.raw_span_id().is_some() =>
            {
                ConflictKey::ScopedSpan {
                    tenant_id: self.tenant_id.clone(),
                    key: span.lww_key(),
                }
            }
            WanRecordOp::SpanUpsert { span } => ConflictKey::Span {
                tenant_id: self.tenant_id.clone(),
                trace_id: span.trace_id,
                span_id: span.span_id,
            },
            WanRecordOp::SpanDelete { trace_id, span_id } => ConflictKey::Span {
                tenant_id: self.tenant_id.clone(),
                trace_id: *trace_id,
                span_id: *span_id,
            },
            WanRecordOp::TableRowUpsert { table, pk, .. }
            | WanRecordOp::TableRowDelete { table, pk } => ConflictKey::TableRow {
                tenant_id: self.tenant_id.clone(),
                table: table.clone(),
                pk: pk.clone(),
            },
            WanRecordOp::Skipped => ConflictKey::Span {
                tenant_id: self.tenant_id.clone(),
                trace_id: TraceId::ZERO,
                span_id: SpanId::ZERO,
            },
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("lsn".into(), u64_to_json_int(self.lsn));
        m.insert("tenant_id".into(), JsonValue::String(self.tenant_id.clone()));
        m.insert("stamp".into(), self.stamp.to_json());
        m.insert("vector_clock".into(), self.vector_clock.to_json());
        match &self.op {
            WanRecordOp::SpanUpsert { span } => {
                m.insert("op".into(), JsonValue::String("span_upsert".into()));
                m.insert("span".into(), span.to_internal_json());
            }
            WanRecordOp::SpanDelete { trace_id, span_id } => {
                m.insert("op".into(), JsonValue::String("span_delete".into()));
                m.insert("trace_id".into(), JsonValue::String(trace_id.to_hex()));
                m.insert("span_id".into(), JsonValue::String(span_id.to_hex()));
            }
            WanRecordOp::TableRowUpsert { table, pk, row } => {
                m.insert("op".into(), JsonValue::String("table_row_upsert".into()));
                m.insert("table".into(), JsonValue::String(table.clone()));
                m.insert("pk".into(), JsonValue::String(pk.clone()));
                m.insert("row".into(), JsonValue::Object(row.clone()));
            }
            WanRecordOp::TableRowDelete { table, pk } => {
                m.insert("op".into(), JsonValue::String("table_row_delete".into()));
                m.insert("table".into(), JsonValue::String(table.clone()));
                m.insert("pk".into(), JsonValue::String(pk.clone()));
            }
            WanRecordOp::Skipped => {
                m.insert("op".into(), JsonValue::String("skipped".into()));
            }
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let lsn = v
            .get("lsn")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("WanWalRecord missing lsn".into()))?;
        if lsn > i64::MAX as u64 {
            return Err(DbError::Corruption(format!(
                "WanWalRecord lsn {lsn} exceeds i64::MAX"
            )));
        }
        let tenant_id = validate_tenant_id(
            v.get("tenant_id")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("WanWalRecord missing tenant_id".into()))?,
        )?;
        let stamp = LwwStamp::from_json(
            v.get("stamp")
                .ok_or_else(|| DbError::Corruption("WanWalRecord missing stamp".into()))?,
        )?;
        let vector_clock = match v.get("vector_clock") {
            Some(vc) => RegionVectorClock::from_json(vc)?,
            None => RegionVectorClock::new(),
        };
        let op_str = v
            .get("op")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("WanWalRecord missing op".into()))?;
        let op = match op_str {
            "span_upsert" => {
                let sv = v
                    .get("span")
                    .ok_or_else(|| DbError::Corruption("span_upsert missing span".into()))?;
                let span = Span::from_internal_json(sv)?;
                WanRecordOp::SpanUpsert {
                    span: Box::new(span),
                }
            }
            "span_delete" => {
                let tid = TraceId::from_hex(
                    v.get("trace_id")
                        .and_then(|x| x.as_str())
                        .ok_or_else(|| DbError::Corruption("span_delete missing trace_id".into()))?,
                )?;
                let sid = SpanId::from_hex(
                    v.get("span_id")
                        .and_then(|x| x.as_str())
                        .ok_or_else(|| DbError::Corruption("span_delete missing span_id".into()))?,
                )?;
                WanRecordOp::SpanDelete {
                    trace_id: tid,
                    span_id: sid,
                }
            }
            "table_row_upsert" => {
                let table = v
                    .get("table")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::Corruption("table_row_upsert missing table".into()))?
                    .to_string();
                let pk = v
                    .get("pk")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::Corruption("table_row_upsert missing pk".into()))?
                    .to_string();
                let row = v
                    .get("row")
                    .and_then(|x| x.as_object())
                    .cloned()
                    .ok_or_else(|| DbError::Corruption("table_row_upsert missing row".into()))?;
                WanRecordOp::TableRowUpsert { table, pk, row }
            }
            "table_row_delete" => {
                let table = v
                    .get("table")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::Corruption("table_row_delete missing table".into()))?
                    .to_string();
                let pk = v
                    .get("pk")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::Corruption("table_row_delete missing pk".into()))?
                    .to_string();
                WanRecordOp::TableRowDelete { table, pk }
            }
            "skipped" => WanRecordOp::Skipped,
            other => {
                return Err(DbError::Corruption(format!(
                    "unknown WanWalRecord op '{other}'"
                )));
            }
        };
        Ok(Self {
            lsn,
            tenant_id,
            stamp,
            vector_clock,
            op,
        })
    }
}

/// Cumulative deterministic conflict-resolution metrics for an active-active region.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConflictResolutionStats {
    pub applied_new: u64,
    pub conflicts_won: u64,
    pub conflicts_lost: u64,
    pub ties_broken_by_region: u64,
    pub duplicates_ignored: u64,
}

// ============================================================================
// Section 3: `TWAN01` Compressed Authenticated Wire Framing
// ============================================================================

/// Wire compression algorithm used for `TWAN01` batch payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum WanCompression {
    None = 0,
    Lz4 = 1,
    #[default]
    Zstd = 2,
}

impl WanCompression {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::None),
            1 => Ok(Self::Lz4),
            2 => Ok(Self::Zstd),
            other => Err(DbError::Corruption(format!(
                "unknown TWAN01 compression tag {other}"
            ))),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Lz4 => "lz4",
            Self::Zstd => "zstd",
        }
    }
}

/// `TWAN01` wire frame message type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WanFrameType {
    WalBatch = 1,
    BatchAck = 2,
}

impl WanFrameType {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::WalBatch),
            2 => Ok(Self::BatchAck),
            other => Err(DbError::Corruption(format!(
                "unknown TWAN01 frame type {other}"
            ))),
        }
    }
}

/// Parsed metadata header for a verified `TWAN01` frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WanFrameHeader {
    pub version: u8,
    pub msg_type: WanFrameType,
    pub compression: WanCompression,
    pub authenticated: bool,
    pub source_region: RegionId,
    pub target_region: RegionId,
    pub batch_seq: u64,
    pub min_lsn: u64,
    pub max_lsn: u64,
    pub timestamp_ns: u64,
    pub uncompressed_len: u32,
    pub compressed_len: u32,
    pub payload_blake3: [u8; 32],
    pub hmac_tag: [u8; 32],
}

/// Parameters required to frame a `TWAN01` payload.
#[derive(Debug, Clone)]
pub struct WanFrameMeta {
    pub msg_type: WanFrameType,
    pub source_region: RegionId,
    pub target_region: RegionId,
    pub batch_seq: u64,
    pub min_lsn: u64,
    pub max_lsn: u64,
    pub timestamp_ns: u64,
}

/// Response acknowledgement sent by a peer `WanTcpServer` for each `TWAN01` batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WanBatchAck {
    pub accepted: bool,
    pub duplicate: bool,
    pub batch_seq: u64,
    pub applied_records: u64,
    pub conflicts_resolved: u64,
    pub violations_blocked: u64,
    pub blocked_tenants: Vec<String>,
    pub high_water_seq: u64,
    pub ack_timestamp_ns: u64,
    pub error: Option<String>,
}

impl WanBatchAck {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("accepted".into(), JsonValue::Bool(self.accepted));
        m.insert("duplicate".into(), JsonValue::Bool(self.duplicate));
        m.insert("batch_seq".into(), u64_to_json_int(self.batch_seq));
        m.insert(
            "applied_records".into(),
            u64_to_json_int(self.applied_records),
        );
        m.insert(
            "conflicts_resolved".into(),
            u64_to_json_int(self.conflicts_resolved),
        );
        m.insert(
            "violations_blocked".into(),
            u64_to_json_int(self.violations_blocked),
        );
        if !self.blocked_tenants.is_empty() {
            m.insert(
                "blocked_tenants".into(),
                JsonValue::Array(
                    self.blocked_tenants
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            );
        }
        m.insert(
            "high_water_seq".into(),
            u64_to_json_int(self.high_water_seq),
        );
        m.insert(
            "ack_timestamp_ns".into(),
            u64_to_json_int(self.ack_timestamp_ns),
        );
        if let Some(ref e) = self.error {
            m.insert("error".into(), JsonValue::String(e.clone()));
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let blocked_tenants = v
            .get("blocked_tenants")
            .and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| item.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            accepted: v.get("accepted").and_then(|x| x.as_bool()).unwrap_or(false),
            duplicate: v
                .get("duplicate")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
            batch_seq: v.get("batch_seq").and_then(|x| x.as_u64()).unwrap_or(0),
            applied_records: v
                .get("applied_records")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            conflicts_resolved: v
                .get("conflicts_resolved")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            violations_blocked: v
                .get("violations_blocked")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            blocked_tenants,
            high_water_seq: v
                .get("high_water_seq")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            ack_timestamp_ns: v
                .get("ack_timestamp_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            error: v
                .get("error")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string()),
        })
    }
}

fn compress_wan_payload(raw: &[u8], compression: WanCompression) -> Result<Vec<u8>> {
    match compression {
        WanCompression::None => Ok(raw.to_vec()),
        WanCompression::Lz4 => Ok(lz4::compress(raw)),
        WanCompression::Zstd => zstd::bulk::compress(raw, 3)
            .map_err(|e| DbError::Codec(format!("TWAN01 zstd compression failed: {e}"))),
    }
}

fn decompress_wan_payload(
    compressed: &[u8],
    compression: WanCompression,
    expected_uncompressed_len: usize,
) -> Result<Vec<u8>> {
    if expected_uncompressed_len > MAX_WAN_UNCOMPRESSED_BYTES {
        return Err(DbError::PayloadTooLarge(format!(
            "TWAN01 declared uncompressed size {expected_uncompressed_len} exceeds limit {MAX_WAN_UNCOMPRESSED_BYTES}"
        )));
    }
    let out = match compression {
        WanCompression::None => {
            if compressed.len() != expected_uncompressed_len {
                return Err(DbError::Corruption(format!(
                    "TWAN01 uncompressed payload length mismatch: got {}, expected {expected_uncompressed_len}",
                    compressed.len()
                )));
            }
            compressed.to_vec()
        }
        WanCompression::Lz4 => lz4::decompress_bounded(compressed, expected_uncompressed_len)?,
        WanCompression::Zstd => {
            // Streaming bounded decode prevents zip-bomb OOM allocation!
            let dec = zstd::stream::read::Decoder::new(compressed)
                .map_err(|e| DbError::Codec(format!("TWAN01 zstd decoder init failed: {e}")))?;
            let mut limited = dec.take((expected_uncompressed_len as u64).saturating_add(1));
            let mut buf = Vec::with_capacity(
                expected_uncompressed_len.min(compressed.len().saturating_mul(8).max(256)),
            );
            limited
                .read_to_end(&mut buf)
                .map_err(|e| DbError::Codec(format!("TWAN01 zstd decode failed: {e}")))?;
            if buf.len() > expected_uncompressed_len {
                return Err(DbError::PayloadTooLarge(format!(
                    "TWAN01 zstd payload expanded past declared {expected_uncompressed_len} bytes"
                )));
            }
            buf
        }
    };
    if out.len() != expected_uncompressed_len {
        return Err(DbError::Corruption(format!(
            "TWAN01 decompressed length {} != declared {}",
            out.len(),
            expected_uncompressed_len
        )));
    }
    Ok(out)
}

fn compute_wan_blake3(header_prefix_bytes: &[u8], compressed_payload: &[u8]) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.update(b"trajectdb-twan01-frame-digest-v1\0");
    h.update(header_prefix_bytes);
    h.update(compressed_payload);
    h.finalize()
}

fn compute_wan_hmac(
    key: &[u8; 32],
    header_prefix_bytes: &[u8],
    payload_blake3: &[u8; 32],
    compressed_payload: &[u8],
) -> [u8; 32] {
    let mut msg =
        Vec::with_capacity(24 + header_prefix_bytes.len() + 32 + compressed_payload.len());
    msg.extend_from_slice(b"trajectdb-twan01-hmac-v1");
    msg.extend_from_slice(header_prefix_bytes);
    msg.extend_from_slice(payload_blake3);
    msg.extend_from_slice(compressed_payload);
    hmac_sha256(key, &msg)
}

/// Encode a `TWAN01` compressed, BLAKE3-verified, optionally HMAC-authenticated wire frame.
/// Returns `(wire_bytes, raw_payload_len, compressed_payload_len)`.
pub fn encode_wan_frame(
    meta: &WanFrameMeta,
    raw_payload: &[u8],
    compression: WanCompression,
    hmac_key: Option<&[u8; 32]>,
) -> Result<(Vec<u8>, usize, usize)> {
    if raw_payload.len() > MAX_WAN_UNCOMPRESSED_BYTES {
        return Err(DbError::PayloadTooLarge(format!(
            "TWAN01 raw payload {} bytes exceeds {} byte cap",
            raw_payload.len(),
            MAX_WAN_UNCOMPRESSED_BYTES
        )));
    }
    let compressed = compress_wan_payload(raw_payload, compression)?;
    let src_bytes = meta.source_region.as_str().as_bytes();
    let dst_bytes = meta.target_region.as_str().as_bytes();
    let auth_mode: u8 = if hmac_key.is_some() { 1 } else { 0 };

    // Build authenticated header prefix (all metadata fields prior to digests).
    let mut header_prefix = Vec::with_capacity(4 + 2 + src_bytes.len() + 2 + dst_bytes.len() + 40);
    header_prefix.push(TWAN_WIRE_VERSION);
    header_prefix.push(meta.msg_type as u8);
    header_prefix.push(compression as u8);
    header_prefix.push(auth_mode);
    header_prefix.extend_from_slice(&(src_bytes.len() as u16).to_le_bytes());
    header_prefix.extend_from_slice(src_bytes);
    header_prefix.extend_from_slice(&(dst_bytes.len() as u16).to_le_bytes());
    header_prefix.extend_from_slice(dst_bytes);
    header_prefix.extend_from_slice(&meta.batch_seq.to_le_bytes());
    header_prefix.extend_from_slice(&meta.min_lsn.to_le_bytes());
    header_prefix.extend_from_slice(&meta.max_lsn.to_le_bytes());
    header_prefix.extend_from_slice(&meta.timestamp_ns.to_le_bytes());
    header_prefix.extend_from_slice(&(raw_payload.len() as u32).to_le_bytes());
    header_prefix.extend_from_slice(&(compressed.len() as u32).to_le_bytes());

    let payload_blake3 = compute_wan_blake3(&header_prefix, &compressed);
    let hmac_tag = match hmac_key {
        Some(k) => compute_wan_hmac(k, &header_prefix, &payload_blake3, &compressed),
        None => [0u8; 32],
    };

    let body_len = header_prefix
        .len()
        .checked_add(32 + 32)
        .and_then(|n| n.checked_add(compressed.len()))
        .ok_or_else(|| DbError::PayloadTooLarge("TWAN01 frame size overflow".into()))?;
    if body_len > MAX_WAN_FRAME_BYTES {
        return Err(DbError::PayloadTooLarge(format!(
            "TWAN01 encoded frame body {body_len} bytes exceeds MAX_WAN_FRAME_BYTES ({MAX_WAN_FRAME_BYTES})"
        )));
    }

    let mut wire = Vec::with_capacity(TWAN_PREFIX_LEN + body_len);
    wire.extend_from_slice(TWAN_FRAME_MAGIC);
    wire.extend_from_slice(&(body_len as u32).to_le_bytes());
    wire.extend_from_slice(&header_prefix);
    wire.extend_from_slice(&payload_blake3);
    wire.extend_from_slice(&hmac_tag);
    wire.extend_from_slice(&compressed);

    Ok((wire, raw_payload.len(), compressed.len()))
}

/// Decode, verify BLAKE3 + optional HMAC-SHA256, and decompress a `TWAN01` wire frame.
pub fn decode_wan_frame(
    wire: &[u8],
    expected_hmac_key: Option<&[u8; 32]>,
    require_hmac: bool,
) -> Result<(WanFrameHeader, Vec<u8>)> {
    if wire.len() < TWAN_PREFIX_LEN {
        return Err(DbError::Corruption(format!(
            "TWAN01 frame truncated ({} bytes < {TWAN_PREFIX_LEN})",
            wire.len()
        )));
    }
    if &wire[0..6] != TWAN_FRAME_MAGIC {
        return Err(DbError::Corruption("TWAN01 frame magic mismatch".into()));
    }
    let body_len = u32::from_le_bytes([wire[6], wire[7], wire[8], wire[9]]) as usize;
    if body_len > MAX_WAN_FRAME_BYTES {
        return Err(DbError::PayloadTooLarge(format!(
            "TWAN01 frame body_len {body_len} exceeds MAX_WAN_FRAME_BYTES ({MAX_WAN_FRAME_BYTES})"
        )));
    }
    let expected_total = TWAN_PREFIX_LEN + body_len;
    if wire.len() != expected_total {
        return Err(DbError::Corruption(format!(
            "TWAN01 frame length mismatch: got {}, declared {expected_total}",
            wire.len()
        )));
    }
    let body = &wire[TWAN_PREFIX_LEN..];
    let mut pos = 0usize;

    fn read_slice<'a>(b: &'a [u8], p: &mut usize, n: usize) -> Result<&'a [u8]> {
        let end = p
            .checked_add(n)
            .ok_or_else(|| DbError::Corruption("TWAN01 offset overflow".into()))?;
        if end > b.len() {
            return Err(DbError::Corruption("TWAN01 header truncated".into()));
        }
        let s = &b[*p..end];
        *p = end;
        Ok(s)
    }

    let fixed4 = read_slice(body, &mut pos, 4)?;
    let version = fixed4[0];
    if version != TWAN_WIRE_VERSION {
        return Err(DbError::Corruption(format!(
            "TWAN01 unsupported version {version}"
        )));
    }
    let msg_type = WanFrameType::from_u8(fixed4[1])?;
    let compression = WanCompression::from_u8(fixed4[2])?;
    let auth_mode = fixed4[3];
    if auth_mode > 1 {
        return Err(DbError::Corruption(format!(
            "TWAN01 invalid auth_mode {auth_mode}"
        )));
    }
    let authenticated = auth_mode == 1;

    let src_len_b = read_slice(body, &mut pos, 2)?;
    let src_len = u16::from_le_bytes([src_len_b[0], src_len_b[1]]) as usize;
    let src_str = std::str::from_utf8(read_slice(body, &mut pos, src_len)?)
        .map_err(|_| DbError::Corruption("TWAN01 non-UTF8 source_region".into()))?;
    let source_region = RegionId::new(src_str)?;

    let dst_len_b = read_slice(body, &mut pos, 2)?;
    let dst_len = u16::from_le_bytes([dst_len_b[0], dst_len_b[1]]) as usize;
    let dst_str = std::str::from_utf8(read_slice(body, &mut pos, dst_len)?)
        .map_err(|_| DbError::Corruption("TWAN01 non-UTF8 target_region".into()))?;
    let target_region = RegionId::new(dst_str)?;

    let nums = read_slice(body, &mut pos, 40)?;
    let batch_seq = u64::from_le_bytes(nums[0..8].try_into().unwrap());
    let min_lsn = u64::from_le_bytes(nums[8..16].try_into().unwrap());
    let max_lsn = u64::from_le_bytes(nums[16..24].try_into().unwrap());
    let timestamp_ns = u64::from_le_bytes(nums[24..32].try_into().unwrap());
    let uncompressed_len = u32::from_le_bytes(nums[32..36].try_into().unwrap());
    let compressed_len = u32::from_le_bytes(nums[36..40].try_into().unwrap());

    let header_prefix_bytes = &body[..pos];
    let mut payload_blake3 = [0u8; 32];
    payload_blake3.copy_from_slice(read_slice(body, &mut pos, 32)?);
    let mut hmac_tag = [0u8; 32];
    hmac_tag.copy_from_slice(read_slice(body, &mut pos, 32)?);

    let compressed_payload = &body[pos..];
    if compressed_payload.len() != compressed_len as usize {
        return Err(DbError::Corruption(format!(
            "TWAN01 compressed_len mismatch: header={}, actual={}",
            compressed_len,
            compressed_payload.len()
        )));
    }

    // 1. Verify BLAKE3 digest BEFORE decompressing (catches ANY bit flip in header or payload!).
    let computed_blake3 = compute_wan_blake3(header_prefix_bytes, compressed_payload);
    if !ct_bytes_eq(&computed_blake3, &payload_blake3) {
        return Err(DbError::Corruption(
            "TWAN01 BLAKE3 digest mismatch (corrupted or tampered WAN frame)".into(),
        ));
    }

    // 2. Enforce HMAC-SHA256 transport authentication whenever required OR an HMAC key is configured
    //    (prevents downgrade attacks where an attacker strips auth_mode=1 -> auth_mode=0!).
    if (require_hmac || expected_hmac_key.is_some()) && !authenticated {
        return Err(DbError::PermissionDenied(
            "TWAN01 HMAC authentication required; rejecting unauthenticated frame".into(),
        ));
    }
    if authenticated {
        let key = expected_hmac_key.ok_or_else(|| {
            DbError::PermissionDenied(
                "TWAN01 frame is HMAC-authenticated but receiver has no HMAC key configured".into(),
            )
        })?;
        let computed_hmac =
            compute_wan_hmac(key, header_prefix_bytes, &payload_blake3, compressed_payload);
        if !ct_bytes_eq(&computed_hmac, &hmac_tag) {
            return Err(DbError::PermissionDenied(
                "TWAN01 HMAC-SHA256 verification failed (invalid peer secret or tampered frame)"
                    .into(),
            ));
        }
    }

    // 3. Decompress with strict anti-zip-bomb bound.
    let decompressed =
        decompress_wan_payload(compressed_payload, compression, uncompressed_len as usize)?;

    let header = WanFrameHeader {
        version,
        msg_type,
        compression,
        authenticated,
        source_region,
        target_region,
        batch_seq,
        min_lsn,
        max_lsn,
        timestamp_ns,
        uncompressed_len,
        compressed_len,
        payload_blake3,
        hmac_tag,
    };
    Ok((header, decompressed))
}

/// Lightweight parser extracting `(msg_type, source_region, target_region, batch_seq)` from a
/// pre-framed `TWAN01` wire buffer without decompressing the payload.
fn parse_wan_frame_header_prefix(wire: &[u8]) -> Option<(WanFrameType, RegionId, RegionId, u64)> {
    if wire.len() < TWAN_PREFIX_LEN + 4 || &wire[0..6] != TWAN_FRAME_MAGIC {
        return None;
    }
    let body = &wire[TWAN_PREFIX_LEN..];
    if body.len() < 4 || body[0] != TWAN_WIRE_VERSION {
        return None;
    }
    let msg_type = WanFrameType::from_u8(body[1]).ok()?;
    let mut pos = 4usize;
    if pos + 2 > body.len() {
        return None;
    }
    let src_len = u16::from_le_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + src_len > body.len() {
        return None;
    }
    let src_str = std::str::from_utf8(&body[pos..pos + src_len]).ok()?;
    let source_region = RegionId::new(src_str).ok()?;
    pos += src_len;
    if pos + 2 > body.len() {
        return None;
    }
    let dst_len = u16::from_le_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + dst_len + 8 > body.len() {
        return None;
    }
    let dst_str = std::str::from_utf8(&body[pos..pos + dst_len]).ok()?;
    let target_region = RegionId::new(dst_str).ok()?;
    pos += dst_len;
    let batch_seq = u64::from_le_bytes(body[pos..pos + 8].try_into().ok()?);
    Some((msg_type, source_region, target_region, batch_seq))
}

fn read_exact_incremental(
    stream: &mut dyn Read,
    out: &mut Vec<u8>,
    mut remaining: usize,
    deadline: Option<Instant>,
) -> Result<()> {
    let mut chunk = [0u8; WAN_READ_CHUNK_BYTES];
    while remaining > 0 {
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            return Err(DbError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "TWAN01 frame read exceeded overall wall-clock deadline",
            )));
        }
        let want = remaining.min(chunk.len());
        match stream.read(&mut chunk[..want]) {
            Ok(0) => {
                return Err(DbError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF while reading TWAN01 frame",
                )));
            }
            Ok(n) => {
                out.extend_from_slice(&chunk[..n]);
                remaining -= n;
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(DbError::Io(e)),
        }
    }
    Ok(())
}

fn read_wan_frame_from_conn_with_deadline(
    conn: &mut MaybeTlsStream,
    expected_hmac_key: Option<&[u8; 32]>,
    require_hmac: bool,
    deadline: Instant,
) -> Result<(WanFrameHeader, Vec<u8>)> {
    let read_n_bounded = |conn: &mut MaybeTlsStream, out: &mut Vec<u8>, mut remaining: usize| -> Result<()> {
        let mut chunk = [0u8; WAN_READ_CHUNK_BYTES];
        while remaining > 0 {
            let Some(rem_dur) = deadline.checked_duration_since(Instant::now()) else {
                return Err(DbError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "TWAN01 frame read exceeded overall wall-clock deadline",
                )));
            };
            let _ = conn.set_read_timeout(Some(rem_dur.max(Duration::from_millis(1))));
            let want = remaining.min(chunk.len());
            match conn.read(&mut chunk[..want]) {
                Ok(0) => {
                    return Err(DbError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF while reading TWAN01 frame",
                    )));
                }
                Ok(n) => {
                    out.extend_from_slice(&chunk[..n]);
                    remaining -= n;
                }
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(DbError::Io(e)),
            }
        }
        Ok(())
    };

    let mut prefix = Vec::with_capacity(TWAN_PREFIX_LEN);
    read_n_bounded(conn, &mut prefix, TWAN_PREFIX_LEN)?;
    if &prefix[0..6] != TWAN_FRAME_MAGIC {
        return Err(DbError::Corruption(
            "TWAN01 stream frame magic mismatch".into(),
        ));
    }
    let body_len = u32::from_le_bytes([prefix[6], prefix[7], prefix[8], prefix[9]]) as usize;
    if body_len > MAX_WAN_FRAME_BYTES {
        return Err(DbError::PayloadTooLarge(format!(
            "TWAN01 stream frame body_len {body_len} exceeds MAX_WAN_FRAME_BYTES ({MAX_WAN_FRAME_BYTES}); rejected before allocation"
        )));
    }
    // Allocate only a single 64 KiB chunk upfront (never upfront `vec![0u8; 16 MiB]`)!
    let mut wire = Vec::with_capacity(TWAN_PREFIX_LEN + body_len.min(WAN_READ_CHUNK_BYTES));
    wire.extend_from_slice(&prefix);
    read_n_bounded(conn, &mut wire, body_len)?;
    decode_wan_frame(&wire, expected_hmac_key, require_hmac)
}

/// Read one `TWAN01` frame from a stream incrementally in bounded 64 KiB chunks under an optional
/// overall wall-clock `deadline`, checking `body_len <= MAX_WAN_FRAME_BYTES` BEFORE allocating!
pub fn read_wan_frame_from_stream_with_deadline(
    stream: &mut dyn Read,
    expected_hmac_key: Option<&[u8; 32]>,
    require_hmac: bool,
    deadline: Option<Instant>,
) -> Result<(WanFrameHeader, Vec<u8>)> {
    let mut prefix = Vec::with_capacity(TWAN_PREFIX_LEN);
    read_exact_incremental(stream, &mut prefix, TWAN_PREFIX_LEN, deadline)?;
    if &prefix[0..6] != TWAN_FRAME_MAGIC {
        return Err(DbError::Corruption(
            "TWAN01 stream frame magic mismatch".into(),
        ));
    }
    let body_len = u32::from_le_bytes([prefix[6], prefix[7], prefix[8], prefix[9]]) as usize;
    if body_len > MAX_WAN_FRAME_BYTES {
        return Err(DbError::PayloadTooLarge(format!(
            "TWAN01 stream frame body_len {body_len} exceeds MAX_WAN_FRAME_BYTES ({MAX_WAN_FRAME_BYTES}); rejected before allocation"
        )));
    }
    let mut wire = Vec::with_capacity(TWAN_PREFIX_LEN + body_len.min(WAN_READ_CHUNK_BYTES));
    wire.extend_from_slice(&prefix);
    read_exact_incremental(stream, &mut wire, body_len, deadline)?;
    decode_wan_frame(&wire, expected_hmac_key, require_hmac)
}

/// Read one `TWAN01` frame from a stream incrementally in bounded 64 KiB chunks, checking
/// `body_len <= MAX_WAN_FRAME_BYTES` BEFORE allocating (immune to oversized frame-bomb OOM attacks!).
pub fn read_wan_frame_from_stream(
    stream: &mut dyn Read,
    expected_hmac_key: Option<&[u8; 32]>,
    require_hmac: bool,
) -> Result<(WanFrameHeader, Vec<u8>)> {
    read_wan_frame_from_stream_with_deadline(stream, expected_hmac_key, require_hmac, None)
}

// ============================================================================
// Section 4: Durable KMS-Encrypted Per-Peer Checkpoints (`TWNC01`)
// ============================================================================

/// Durable deduplication checkpoint for an inbound peer region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCheckpoint {
    pub peer_region: RegionId,
    /// Highest contiguous `batch_seq` applied from this peer.
    pub high_water_seq: u64,
    /// Bounded set of out-of-order `batch_seq > high_water_seq` already applied.
    pub seen_above_hwm: BTreeSet<u64>,
    /// Monotonic replay-protection watermark for unsequenced deferred residency retry frames
    /// (`deferred_retry == true, batch_seq == 0`), tracked independently from `high_water_seq`.
    pub deferred_high_water_seq: u64,
    pub high_water_lsn: u64,
    pub last_applied_ns: u64,
    pub batches_applied: u64,
    pub records_applied: u64,
    pub duplicate_batches_skipped: u64,
}

impl PeerCheckpoint {
    pub fn new(peer_region: RegionId) -> Self {
        Self {
            peer_region,
            high_water_seq: 0,
            seen_above_hwm: BTreeSet::new(),
            deferred_high_water_seq: 0,
            high_water_lsn: 0,
            last_applied_ns: 0,
            batches_applied: 0,
            records_applied: 0,
            duplicate_batches_skipped: 0,
        }
    }

    pub fn is_deferred_duplicate(&self, deferred_seq: u64) -> bool {
        if deferred_seq == 0 || deferred_seq > i64::MAX as u64 {
            return true;
        }
        deferred_seq <= self.deferred_high_water_seq
    }

    pub fn is_duplicate(&self, batch_seq: u64) -> bool {
        if batch_seq == 0 || batch_seq > i64::MAX as u64 {
            return true;
        }
        batch_seq <= self.high_water_seq || self.seen_above_hwm.contains(&batch_seq)
    }

    pub fn can_mark_applied(&self, batch_seq: u64) -> Result<()> {
        if batch_seq == 0 || batch_seq > i64::MAX as u64 {
            return Err(DbError::InvalidArgument(format!(
                "invalid batch_seq {batch_seq} (must be in 1..={})",
                i64::MAX
            )));
        }
        if batch_seq > self.high_water_seq
            && batch_seq != self.high_water_seq.saturating_add(1)
            && !self.seen_above_hwm.contains(&batch_seq)
            && self.seen_above_hwm.len() >= MAX_OUT_OF_ORDER_SEQS
        {
            return Err(DbError::ResourceExhausted(format!(
                "peer '{}' out-of-order batch window exceeded {MAX_OUT_OF_ORDER_SEQS}",
                self.peer_region
            )));
        }
        Ok(())
    }

    pub fn mark_applied(&mut self, batch_seq: u64, max_lsn: u64, records: u64) -> Result<()> {
        self.can_mark_applied(batch_seq)?;
        if max_lsn > i64::MAX as u64 {
            return Err(DbError::InvalidArgument(format!(
                "invalid max_lsn {max_lsn} (exceeds i64::MAX)"
            )));
        }
        if batch_seq == self.high_water_seq.saturating_add(1) {
            self.high_water_seq = batch_seq;
            while self
                .seen_above_hwm
                .remove(&self.high_water_seq.saturating_add(1))
            {
                self.high_water_seq = self.high_water_seq.saturating_add(1);
            }
        } else if batch_seq > self.high_water_seq {
            if self.seen_above_hwm.len() >= MAX_OUT_OF_ORDER_SEQS {
                return Err(DbError::ResourceExhausted(format!(
                    "peer '{}' out-of-order batch window exceeded {MAX_OUT_OF_ORDER_SEQS}",
                    self.peer_region
                )));
            }
            self.seen_above_hwm.insert(batch_seq);
        }
        self.high_water_lsn = self.high_water_lsn.max(max_lsn);
        self.last_applied_ns = now_unix_nanos();
        self.batches_applied = self.batches_applied.saturating_add(1);
        self.records_applied = self.records_applied.saturating_add(records);
        Ok(())
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "peer_region".into(),
            JsonValue::String(self.peer_region.as_str().into()),
        );
        m.insert(
            "high_water_seq".into(),
            u64_to_json_int(self.high_water_seq),
        );
        m.insert(
            "seen_above_hwm".into(),
            JsonValue::Array(
                self.seen_above_hwm
                    .iter()
                    .map(|&s| u64_to_json_int(s))
                    .collect(),
            ),
        );
        if self.deferred_high_water_seq > 0 {
            m.insert(
                "deferred_high_water_seq".into(),
                u64_to_json_int(self.deferred_high_water_seq),
            );
        }
        m.insert(
            "high_water_lsn".into(),
            u64_to_json_int(self.high_water_lsn),
        );
        m.insert(
            "last_applied_ns".into(),
            u64_to_json_int(self.last_applied_ns),
        );
        m.insert(
            "batches_applied".into(),
            u64_to_json_int(self.batches_applied),
        );
        m.insert(
            "records_applied".into(),
            u64_to_json_int(self.records_applied),
        );
        m.insert(
            "duplicate_batches_skipped".into(),
            u64_to_json_int(self.duplicate_batches_skipped),
        );
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let peer_region = RegionId::new(
            v.get("peer_region")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("PeerCheckpoint missing peer_region".into()))?,
        )?;
        let high_water_seq = v
            .get("high_water_seq")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| {
                DbError::Corruption("PeerCheckpoint invalid or missing high_water_seq".into())
            })?;
        if high_water_seq > i64::MAX as u64 {
            return Err(DbError::Corruption(format!(
                "PeerCheckpoint high_water_seq {high_water_seq} exceeds i64::MAX"
            )));
        }
        let mut seen_above_hwm = BTreeSet::new();
        if let Some(arr) = v.get("seen_above_hwm").and_then(|x| x.as_array()) {
            if arr.len() > MAX_OUT_OF_ORDER_SEQS {
                return Err(DbError::Corruption(format!(
                    "PeerCheckpoint seen_above_hwm length {} exceeds limit {MAX_OUT_OF_ORDER_SEQS}",
                    arr.len()
                )));
            }
            for item in arr {
                let s = item.as_u64().ok_or_else(|| {
                    DbError::Corruption("PeerCheckpoint seen_above_hwm entry must be valid u64".into())
                })?;
                if s == 0 || s > i64::MAX as u64 {
                    return Err(DbError::Corruption(format!(
                        "PeerCheckpoint seen_above_hwm entry {s} out of range 1..={}",
                        i64::MAX
                    )));
                }
                seen_above_hwm.insert(s);
            }
        }
        let deferred_high_water_seq = v
            .get("deferred_high_water_seq")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        if deferred_high_water_seq > i64::MAX as u64 {
            return Err(DbError::Corruption(format!(
                "PeerCheckpoint deferred_high_water_seq {deferred_high_water_seq} exceeds i64::MAX"
            )));
        }
        Ok(Self {
            peer_region,
            high_water_seq,
            seen_above_hwm,
            deferred_high_water_seq,
            high_water_lsn: v
                .get("high_water_lsn")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            last_applied_ns: v
                .get("last_applied_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            batches_applied: v
                .get("batches_applied")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            records_applied: v
                .get("records_applied")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            duplicate_batches_skipped: v
                .get("duplicate_batches_skipped")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
        })
    }
}

/// Maximum number of in-flight batch ranges accepted per outbound cursor when decoding.
const MAX_OUTBOUND_INFLIGHT: usize = 1 << 20;

/// Outbound log range covered by one batch that was built but not yet acknowledged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundInflightBatch {
    pub batch_seq: u64,
    /// First outbound log sequence covered (records stripped by residency included).
    pub start_seq: u64,
    /// Last outbound log sequence covered.
    pub end_seq: u64,
    /// Logical log offset just past `end_seq`.
    pub end_offset: u64,
}

/// Durable position of one outbound peer in the outbound log, persisted in the `TWNC01`
/// checkpoint under `outbound`. Schema matches v1.12.0 so rollback remains lossless and never
/// triggers spurious full resyncs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundCursor {
    pub peer_region: RegionId,
    /// Every log record up to and including this sequence was acknowledged by the peer,
    /// stripped by policy, or spilled into the peer's bounded holdback store (0 before the first).
    pub acked_seq: u64,
    /// Logical log offset just past `acked_seq`.
    pub acked_offset: u64,
    /// Batch number the next new batch receives. Never reused for different content.
    pub next_batch_seq: u64,
    /// Built but unacknowledged batches, oldest first. After a restart each is rebuilt from the
    /// same log range under the same batch number.
    pub inflight: Vec<OutboundInflightBatch>,
    /// Set when the peer fell beyond the retention cap or the log lost records it still
    /// needed. Incremental shipping to it stops until the peer is rebuilt from a full copy.
    pub needs_resync: bool,
    pub resync_reason: Option<String>,
}

impl OutboundCursor {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "peer_region".into(),
            JsonValue::String(self.peer_region.as_str().into()),
        );
        m.insert("acked_seq".into(), u64_to_json_int(self.acked_seq));
        m.insert("acked_offset".into(), u64_to_json_int(self.acked_offset));
        m.insert("next_batch_seq".into(), u64_to_json_int(self.next_batch_seq));
        m.insert(
            "inflight".into(),
            JsonValue::Array(
                self.inflight
                    .iter()
                    .map(|b| {
                        let mut e = BTreeMap::new();
                        e.insert("batch_seq".into(), u64_to_json_int(b.batch_seq));
                        e.insert("start_seq".into(), u64_to_json_int(b.start_seq));
                        e.insert("end_seq".into(), u64_to_json_int(b.end_seq));
                        e.insert("end_offset".into(), u64_to_json_int(b.end_offset));
                        JsonValue::Object(e)
                    })
                    .collect(),
            ),
        );
        m.insert("needs_resync".into(), JsonValue::Bool(self.needs_resync));
        if let Some(ref r) = self.resync_reason {
            m.insert("resync_reason".into(), JsonValue::String(r.clone()));
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let field = |name: &str| -> Result<u64> {
            v.get(name).and_then(|x| x.as_u64()).ok_or_else(|| {
                DbError::Corruption(format!("TWNC01 outbound cursor missing {name}"))
            })
        };
        let peer_region = RegionId::new(v.get("peer_region").and_then(|x| x.as_str()).ok_or_else(
            || DbError::Corruption("TWNC01 outbound cursor missing peer_region".into()),
        )?)?;
        let mut inflight = Vec::new();
        if let Some(arr) = v.get("inflight").and_then(|x| x.as_array()) {
            if arr.len() > MAX_OUTBOUND_INFLIGHT {
                return Err(DbError::Corruption(format!(
                    "TWNC01 outbound cursor lists {} in-flight batches (limit {MAX_OUTBOUND_INFLIGHT})",
                    arr.len()
                )));
            }
            for item in arr {
                let get = |name: &str| -> Result<u64> {
                    item.get(name).and_then(|x| x.as_u64()).ok_or_else(|| {
                        DbError::Corruption(format!(
                            "TWNC01 outbound in-flight batch missing {name}"
                        ))
                    })
                };
                inflight.push(OutboundInflightBatch {
                    batch_seq: get("batch_seq")?,
                    start_seq: get("start_seq")?,
                    end_seq: get("end_seq")?,
                    end_offset: get("end_offset")?,
                });
            }
        }
        Ok(Self {
            peer_region,
            acked_seq: field("acked_seq")?,
            acked_offset: field("acked_offset")?,
            next_batch_seq: field("next_batch_seq")?.max(1),
            inflight,
            needs_resync: v
                .get("needs_resync")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
            resync_reason: v
                .get("resync_reason")
                .and_then(|x| x.as_str())
                .map(str::to_string),
        })
    }
}

/// Durable KMS-encrypted per-peer WAN replication checkpoint store (`TWNC01`, `0600` perms).
pub struct WanCheckpointStore {
    path: Option<PathBuf>,
    key_ring: Option<KeyRing>,
    max_checkpoint_bytes: usize,
    peers: BTreeMap<RegionId, PeerCheckpoint>,
    vector_clock: RegionVectorClock,
    last_hlc: HlcTimestamp,
    outbound: BTreeMap<RegionId, OutboundCursor>,
}

impl WanCheckpointStore {
    pub fn in_memory() -> Self {
        Self {
            path: None,
            key_ring: None,
            max_checkpoint_bytes: MAX_WAN_CHECKPOINT_BYTES,
            peers: BTreeMap::new(),
            vector_clock: RegionVectorClock::new(),
            last_hlc: HlcTimestamp::default(),
            outbound: BTreeMap::new(),
        }
    }

    /// Persisted outbound cursor for `peer`, if any.
    pub fn outbound_cursor(&self, peer: &RegionId) -> Option<OutboundCursor> {
        self.outbound.get(peer).cloned()
    }

    /// Every persisted outbound cursor.
    pub fn outbound_cursors(&self) -> Vec<OutboundCursor> {
        self.outbound.values().cloned().collect()
    }

    /// Persist `cursor`, replacing any earlier cursor for the same peer. In-memory state changes
    /// only after the write succeeds.
    pub fn put_outbound_cursor(&mut self, cursor: OutboundCursor) -> Result<()> {
        let mut staged = self.outbound.clone();
        staged.insert(cursor.peer_region.clone(), cursor);
        self.save_snapshot_with(&self.peers, &self.vector_clock, self.last_hlc, &staged)?;
        self.outbound = staged;
        Ok(())
    }

    pub fn open(path: impl AsRef<Path>, key_ring: Option<KeyRing>) -> Result<Self> {
        Self::open_with_max_bytes(path, key_ring, MAX_WAN_CHECKPOINT_BYTES)
    }

    /// Open or create a durable `TWNC01` checkpoint store enforcing an explicit sealed size cap
    /// (clamped to `[1024, MAX_WAN_CHECKPOINT_BYTES]`).
    pub fn open_with_max_bytes(
        path: impl AsRef<Path>,
        key_ring: Option<KeyRing>,
        max_bytes: usize,
    ) -> Result<Self> {
        let max_checkpoint_bytes = max_bytes.clamp(1024, MAX_WAN_CHECKPOINT_BYTES);
        let p = path.as_ref().to_path_buf();
        if p.exists() {
            let raw = read_file_bounded_nofollow(&p, max_checkpoint_bytes)?;
            let mut pt = unseal_state_file(
                TWNC_CHECKPOINT_MAGIC,
                TWNC_AEAD_AAD,
                &raw,
                key_ring.as_ref(),
                max_checkpoint_bytes,
            )?;
            let parsed = std::str::from_utf8(&pt)
                .map_err(|_| DbError::Corruption("TWNC01 payload is not valid UTF-8".into()))
                .and_then(json::parse);
            zeroize_bytes(&mut pt);
            let root = parsed?;

            let mut peers = BTreeMap::new();
            if let Some(arr) = root.get("peers").and_then(|x| x.as_array()) {
                for item in arr {
                    let cp = PeerCheckpoint::from_json(item)?;
                    peers.insert(cp.peer_region.clone(), cp);
                }
            }
            let vector_clock = match root.get("vector_clock") {
                Some(vc) => RegionVectorClock::from_json(vc)?,
                None => RegionVectorClock::new(),
            };
            let hlc_phys = root
                .get("hlc_physical_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or(0)
                .min(i64::MAX as u64);
            let hlc_log = root
                .get("hlc_logical")
                .and_then(|x| x.as_u64())
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            let mut outbound = BTreeMap::new();
            if let Some(arr) = root.get("outbound").and_then(|x| x.as_array()) {
                for item in arr {
                    let c = OutboundCursor::from_json(item)?;
                    outbound.insert(c.peer_region.clone(), c);
                }
            }
            Ok(Self {
                path: Some(p),
                key_ring,
                max_checkpoint_bytes,
                peers,
                vector_clock,
                last_hlc: HlcTimestamp::new(hlc_phys, hlc_log),
                outbound,
            })
        } else {
            let store = Self {
                path: Some(p),
                key_ring,
                max_checkpoint_bytes,
                peers: BTreeMap::new(),
                vector_clock: RegionVectorClock::new(),
                last_hlc: HlcTimestamp::default(),
                outbound: BTreeMap::new(),
            };
            store.save()?;
            Ok(store)
        }
    }

    pub fn is_duplicate(&self, peer: &RegionId, batch_seq: u64) -> bool {
        if batch_seq == 0 || batch_seq > i64::MAX as u64 {
            return true;
        }
        self.peers
            .get(peer)
            .is_some_and(|cp| cp.is_duplicate(batch_seq))
    }

    pub fn is_deferred_duplicate(&self, peer: &RegionId, deferred_seq: u64) -> bool {
        if deferred_seq == 0 || deferred_seq > i64::MAX as u64 {
            return true;
        }
        self.peers
            .get(peer)
            .is_some_and(|cp| cp.is_deferred_duplicate(deferred_seq))
    }

    /// Pre-check whether `(peer, batch_seq)` can be recorded without exceeding bounds or capacity.
    pub fn can_record_applied(&self, peer: &RegionId, batch_seq: u64) -> Result<()> {
        if batch_seq == 0 || batch_seq > i64::MAX as u64 {
            return Err(DbError::InvalidArgument(format!(
                "invalid TWAN01 batch_seq {batch_seq} (must be in 1..={})",
                i64::MAX
            )));
        }
        if let Some(cp) = self.peers.get(peer) {
            cp.can_mark_applied(batch_seq)?;
        }
        Ok(())
    }

    pub fn high_water_seq(&self, peer: &RegionId) -> u64 {
        self.peers.get(peer).map(|cp| cp.high_water_seq).unwrap_or(0)
    }

    pub fn get_peer(&self, peer: &RegionId) -> Option<PeerCheckpoint> {
        self.peers.get(peer).cloned()
    }

    pub fn vector_clock(&self) -> &RegionVectorClock {
        &self.vector_clock
    }

    pub fn last_hlc(&self) -> HlcTimestamp {
        self.last_hlc
    }

    pub fn record_duplicate(&mut self, peer: &RegionId) -> Result<u64> {
        let mut staged_peers = self.peers.clone();
        let cp = staged_peers
            .entry(peer.clone())
            .or_insert_with(|| PeerCheckpoint::new(peer.clone()));
        cp.duplicate_batches_skipped = cp.duplicate_batches_skipped.saturating_add(1);
        let hwm = cp.high_water_seq;
        self.save_snapshot(&staged_peers, &self.vector_clock, self.last_hlc)?;
        self.peers = staged_peers;
        Ok(hwm)
    }

    pub fn record_applied(
        &mut self,
        peer: &RegionId,
        batch_seq: u64,
        max_lsn: u64,
        records: u64,
        vc: &RegionVectorClock,
    ) -> Result<u64> {
        self.record_applied_with_hlc(peer, batch_seq, max_lsn, records, vc, self.last_hlc)
    }

    fn record_applied_with_hlc(
        &mut self,
        peer: &RegionId,
        batch_seq: u64,
        max_lsn: u64,
        records: u64,
        vc: &RegionVectorClock,
        hlc: HlcTimestamp,
    ) -> Result<u64> {
        self.can_record_applied(peer, batch_seq)?;
        let mut staged_peers = self.peers.clone();
        let cp = staged_peers
            .entry(peer.clone())
            .or_insert_with(|| PeerCheckpoint::new(peer.clone()));
        cp.mark_applied(batch_seq, max_lsn, records)?;
        let hwm = cp.high_water_seq;
        let mut staged_vc = self.vector_clock.clone();
        staged_vc.merge(vc);
        if staged_vc.entries.len() > MAX_VECTOR_CLOCK_ENTRIES {
            return Err(DbError::PayloadTooLarge(format!(
                "merged vector clock size {} exceeds MAX_VECTOR_CLOCK_ENTRIES ({MAX_VECTOR_CLOCK_ENTRIES})",
                staged_vc.entries.len()
            )));
        }
        let next_hlc = self.last_hlc.max(hlc);
        self.save_snapshot(&staged_peers, &staged_vc, next_hlc)?;
        self.peers = staged_peers;
        self.vector_clock = staged_vc;
        self.last_hlc = next_hlc;
        Ok(hwm)
    }

    /// Advance and persist the independent `deferred_high_water_seq` replay watermark (plus HLC /
    /// vector-clock state when records applied) for a deferred residency retry frame
    /// (`batch_seq == 0`, `deferred_retry == true`) WITHOUT mutating `high_water_seq` or
    /// `seen_above_hwm`.
    fn record_deferred_applied(
        &mut self,
        peer: &RegionId,
        deferred_seq: u64,
        records: u64,
        vc: &RegionVectorClock,
        hlc: HlcTimestamp,
    ) -> Result<u64> {
        if deferred_seq == 0 || deferred_seq > i64::MAX as u64 {
            return Err(DbError::InvalidArgument(format!(
                "invalid deferred_seq {deferred_seq} (must be in 1..={})",
                i64::MAX
            )));
        }
        let mut staged_peers = self.peers.clone();
        let cp = staged_peers
            .entry(peer.clone())
            .or_insert_with(|| PeerCheckpoint::new(peer.clone()));
        cp.deferred_high_water_seq = cp.deferred_high_water_seq.max(deferred_seq);
        if records > 0 {
            cp.records_applied = cp.records_applied.saturating_add(records);
            cp.last_applied_ns = now_unix_nanos();
        }
        let hwm = cp.high_water_seq;
        let mut staged_vc = self.vector_clock.clone();
        if records > 0 {
            staged_vc.merge(vc);
            if staged_vc.entries.len() > MAX_VECTOR_CLOCK_ENTRIES {
                return Err(DbError::PayloadTooLarge(format!(
                    "merged vector clock size {} exceeds MAX_VECTOR_CLOCK_ENTRIES ({MAX_VECTOR_CLOCK_ENTRIES})",
                    staged_vc.entries.len()
                )));
            }
        }
        let next_hlc = if records > 0 {
            self.last_hlc.max(hlc)
        } else {
            self.last_hlc
        };
        self.save_snapshot(&staged_peers, &staged_vc, next_hlc)?;
        self.peers = staged_peers;
        self.vector_clock = staged_vc;
        self.last_hlc = next_hlc;
        Ok(hwm)
    }

    fn save_snapshot(
        &self,
        peers: &BTreeMap<RegionId, PeerCheckpoint>,
        vector_clock: &RegionVectorClock,
        last_hlc: HlcTimestamp,
    ) -> Result<()> {
        self.save_snapshot_with(peers, vector_clock, last_hlc, &self.outbound)
    }

    fn save_snapshot_with(
        &self,
        peers: &BTreeMap<RegionId, PeerCheckpoint>,
        vector_clock: &RegionVectorClock,
        last_hlc: HlcTimestamp,
        outbound: &BTreeMap<RegionId, OutboundCursor>,
    ) -> Result<()> {
        let Some(ref path) = self.path else {
            return Ok(());
        };
        let mut root = BTreeMap::new();
        root.insert("format".into(), JsonValue::String("TWNC01".into()));
        root.insert(
            "peers".into(),
            JsonValue::Array(peers.values().map(|p| p.to_json()).collect()),
        );
        if !outbound.is_empty() {
            root.insert(
                "outbound".into(),
                JsonValue::Array(outbound.values().map(|c| c.to_json()).collect()),
            );
        }
        root.insert("vector_clock".into(), vector_clock.to_json());
        root.insert(
            "hlc_physical_ns".into(),
            u64_to_json_int(last_hlc.physical_ns),
        );
        root.insert(
            "hlc_logical".into(),
            JsonValue::Int(last_hlc.logical as i64),
        );
        let mut pt = JsonValue::Object(root).to_canonical_string().into_bytes();
        let sealed_res = seal_state_file(
            TWNC_CHECKPOINT_MAGIC,
            TWNC_AEAD_AAD,
            &pt,
            self.key_ring.as_ref(),
            self.max_checkpoint_bytes,
        );
        zeroize_bytes(&mut pt);
        let sealed = sealed_res?;
        atomic_write_file_0600(path, &sealed)
    }

    pub fn save(&self) -> Result<()> {
        self.save_snapshot(&self.peers, &self.vector_clock, self.last_hlc)
    }
}

// ============================================================================
// Section 5: WanReplicationStream (Residency-Filtered Shipping, LWW & RPO Lag)
// ============================================================================

/// Configuration for a [`WanReplicationStream`].
#[derive(Clone)]
pub struct WanStreamConfig {
    pub local_region: RegionId,
    pub compression: WanCompression,
    pub max_pending_batches: usize,
    pub max_records_per_batch: usize,
    pub checkpoint_path: Option<PathBuf>,
    pub checkpoint_key_ring: Option<KeyRing>,
    pub hmac_secret: Option<[u8; 32]>,
    pub require_hmac: bool,
    /// Directory of the durable outbound log. When unset and `checkpoint_path` is set, the
    /// log lives in `<checkpoint_path>.outbound`; with neither, the log is held in memory.
    pub outbound_log_dir: Option<PathBuf>,
    /// Per-peer cap on retained outbound log bytes (0 disables the cap).
    pub max_retained_bytes: u64,
    /// Cap on in-memory conflict-resolution entries.
    pub max_conflict_entries: usize,
    /// Per-peer cap on records retained in the decoupled holdback store.
    pub max_held_records: usize,
    /// Per-peer cap on total JSON payload bytes retained in the decoupled holdback store.
    pub max_held_bytes: u64,
    /// Maximum serialized size of the `TWNC01` checkpoint file (defaults to `MAX_WAN_CHECKPOINT_BYTES`).
    pub max_checkpoint_bytes: usize,
}

impl WanStreamConfig {
    pub fn new(local_region: RegionId) -> Self {
        Self {
            local_region,
            compression: WanCompression::Zstd,
            max_pending_batches: DEFAULT_MAX_PENDING_BATCHES,
            max_records_per_batch: 512,
            checkpoint_path: None,
            checkpoint_key_ring: None,
            hmac_secret: None,
            require_hmac: false,
            outbound_log_dir: None,
            max_retained_bytes: DEFAULT_WAN_MAX_RETAINED_BYTES,
            max_conflict_entries: DEFAULT_MAX_CONFLICT_ENTRIES,
            max_held_records: DEFAULT_MAX_HELD_RECORDS_PER_PEER,
            max_held_bytes: DEFAULT_MAX_HELD_BYTES_PER_PEER,
            max_checkpoint_bytes: MAX_WAN_CHECKPOINT_BYTES,
        }
    }

    /// Cap the maximum serialized size of the `TWNC01` checkpoint file (clamped to
    /// `[1024, MAX_WAN_CHECKPOINT_BYTES]`).
    pub fn with_max_checkpoint_bytes(mut self, bytes: usize) -> Self {
        self.max_checkpoint_bytes = bytes.clamp(1024, MAX_WAN_CHECKPOINT_BYTES);
        self
    }

    /// Cap the number of held-back records retained per peer outside `TWNC01`.
    pub fn with_max_held_records(mut self, records: usize) -> Self {
        self.max_held_records = records.max(1);
        self
    }

    /// Cap the total JSON payload bytes retained in each peer's holdback store.
    pub fn with_max_held_bytes(mut self, bytes: u64) -> Self {
        self.max_held_bytes = bytes.max(1);
        self
    }

    /// Keep the durable outbound log in `dir`.
    pub fn with_outbound_log_dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.outbound_log_dir = Some(dir.as_ref().to_path_buf());
        self
    }

    /// Cap the outbound log bytes retained for any one peer (0 disables the cap).
    pub fn with_max_retained_bytes(mut self, bytes: u64) -> Self {
        self.max_retained_bytes = bytes;
        self
    }

    /// Cap the number of in-memory conflict-resolution entries (minimum 1).
    pub fn with_max_conflict_entries(mut self, entries: usize) -> Self {
        self.max_conflict_entries = entries.max(1);
        self
    }

    pub fn with_compression(mut self, compression: WanCompression) -> Self {
        self.compression = compression;
        self
    }

    pub fn with_max_pending_batches(mut self, max_pending: usize) -> Self {
        self.max_pending_batches = max_pending.max(1);
        self
    }

    pub fn with_checkpoint(mut self, path: impl AsRef<Path>, key_ring: Option<KeyRing>) -> Self {
        self.checkpoint_path = Some(path.as_ref().to_path_buf());
        self.checkpoint_key_ring = key_ring;
        self
    }

    pub fn with_hmac_secret(mut self, secret: [u8; 32], require_hmac: bool) -> Self {
        self.hmac_secret = Some(secret);
        self.require_hmac = require_hmac;
        self
    }
}

impl Drop for WanStreamConfig {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.hmac_secret {
            zeroize_bytes(s);
        }
    }
}

/// Live RPO lag & bandwidth compression telemetry for one outbound peer link.
#[derive(Debug, Clone)]
pub struct RegionLagReport {
    pub source_region: RegionId,
    pub peer_region: RegionId,
    pub lag_ms: u64,
    pub pending_batches: usize,
    pub batches_shipped: u64,
    pub records_shipped: u64,
    pub records_filtered_residency: u64,
    /// Unregistered-tenant or deferred extended-tenant records currently held back in this
    /// peer's bounded holdback store.
    pub records_held_unregistered: u64,
    /// Held-back records dropped because this peer's holdback store reached its configured cap.
    pub records_held_overflow_dropped: u64,
    pub bytes_shipped_compressed: u64,
    pub bytes_raw: u64,
    pub compression_ratio: f64,
    pub last_ack_ns: u64,
    pub high_water_acked_seq: u64,
    pub violations_blocked: u64,
    pub last_error: Option<String>,
    /// Outbound log bytes written but not yet acknowledged by this peer.
    pub lag_bytes: u64,
    /// Outbound log bytes held for this peer.
    pub retained_bytes: u64,
    /// `streaming`, or `needs_resync` once incremental shipping to the peer has stopped.
    pub state: &'static str,
    pub resync_reason: Option<String>,
}

impl RegionLagReport {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "source_region".into(),
            JsonValue::String(self.source_region.as_str().into()),
        );
        m.insert(
            "peer_region".into(),
            JsonValue::String(self.peer_region.as_str().into()),
        );
        m.insert("lag_ms".into(), u64_to_json_int(self.lag_ms));
        m.insert(
            "pending_batches".into(),
            u64_to_json_int(self.pending_batches as u64),
        );
        m.insert(
            "batches_shipped".into(),
            u64_to_json_int(self.batches_shipped),
        );
        m.insert(
            "records_shipped".into(),
            u64_to_json_int(self.records_shipped),
        );
        m.insert(
            "records_filtered_residency".into(),
            u64_to_json_int(self.records_filtered_residency),
        );
        m.insert(
            "records_held_unregistered".into(),
            u64_to_json_int(self.records_held_unregistered),
        );
        if self.records_held_overflow_dropped > 0 {
            m.insert(
                "records_held_overflow_dropped".into(),
                u64_to_json_int(self.records_held_overflow_dropped),
            );
        }
        m.insert(
            "bytes_shipped_compressed".into(),
            u64_to_json_int(self.bytes_shipped_compressed),
        );
        m.insert("bytes_raw".into(), u64_to_json_int(self.bytes_raw));
        m.insert(
            "compression_ratio".into(),
            JsonValue::Float(self.compression_ratio),
        );
        m.insert("last_ack_ns".into(), u64_to_json_int(self.last_ack_ns));
        m.insert(
            "high_water_acked_seq".into(),
            u64_to_json_int(self.high_water_acked_seq),
        );
        m.insert(
            "violations_blocked".into(),
            u64_to_json_int(self.violations_blocked),
        );
        if let Some(ref err) = self.last_error {
            m.insert("last_error".into(), JsonValue::String(err.clone()));
        }
        m.insert("lag_bytes".into(), u64_to_json_int(self.lag_bytes));
        m.insert("retained_bytes".into(), u64_to_json_int(self.retained_bytes));
        m.insert("state".into(), JsonValue::String(self.state.into()));
        if let Some(ref r) = self.resync_reason {
            m.insert("resync_reason".into(), JsonValue::String(r.clone()));
        }
        JsonValue::Object(m)
    }
}

/// One residency-filtered, compressed `TWAN01` batch waiting in a peer's bounded backpressure queue.
#[derive(Debug, Clone)]
pub struct QueuedWanBatch {
    pub target_region: RegionId,
    pub batch_seq: u64,
    pub min_lsn: u64,
    pub max_lsn: u64,
    pub created_ns: u64,
    pub record_count: u64,
    pub raw_bytes: u64,
    pub compressed_bytes: u64,
    pub wire_frame: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum HeldKind {
    Unregistered = 0,
    ExtendedTenantDeferred = 1,
}

impl HeldKind {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Unregistered),
            1 => Some(Self::ExtendedTenantDeferred),
            _ => None,
        }
    }
}

const HELD_FRAME_RECORD: u8 = 1;
const HELD_FRAME_OVERFLOW: u8 = 2;
const HELD_OVERFLOW_COMPACT_SLACK: u64 = 64 * 1024;

#[derive(Debug, Clone)]
enum HeldBaseLocation {
    CheckpointPrefix(PathBuf),
    LogDir(PathBuf),
}

impl HeldBaseLocation {
    fn path_for_peer(&self, peer: &RegionId) -> PathBuf {
        match self {
            Self::CheckpointPrefix(base) => {
                let mut name = base.as_os_str().to_os_string();
                name.push(format!(".held.{}.twlh", peer.as_str()));
                PathBuf::from(name)
            }
            Self::LogDir(dir) => dir.join(format!("held.{}.twlh", peer.as_str())),
        }
    }
}

/// Bounded per-peer holdback store decoupled from `TWNC01` and the main outbound log retention
/// floor. Durable when a checkpoint path or outbound log directory is configured (`TWLH01`
/// append-only framed file, optionally KMS-AEAD-sealed with `KeyRing`); otherwise in memory.
#[derive(Debug)]
struct HeldRecordStore {
    path: Option<PathBuf>,
    key_ring: Option<KeyRing>,
    max_records: usize,
    max_bytes: u64,
    in_mem: VecDeque<(HeldKind, WanWalRecord, usize)>,
    unreg_tenant_counts: BTreeMap<String, usize>,
    extended_count: usize,
    record_count: usize,
    data_bytes: u64,
    file_bytes: u64,
    oldest_ts_ns: u64,
    overflow_dropped: u64,
    seen_keys: HashSet<(RegionId, u64)>,
    disk_reads: u64,
}

impl HeldRecordStore {
    fn in_memory(max_records: usize, max_bytes: u64) -> Self {
        Self {
            path: None,
            key_ring: None,
            max_records: max_records.max(1),
            max_bytes: max_bytes.max(1),
            in_mem: VecDeque::new(),
            unreg_tenant_counts: BTreeMap::new(),
            extended_count: 0,
            record_count: 0,
            data_bytes: 0,
            file_bytes: 0,
            oldest_ts_ns: 0,
            overflow_dropped: 0,
            seen_keys: HashSet::new(),
            disk_reads: 0,
        }
    }

    fn max_sealed_frame_bytes(&self) -> usize {
        (self.max_bytes.min(MAX_WAN_UNCOMPRESSED_BYTES as u64) as usize).saturating_add(4096)
    }

    fn reset_metadata(&mut self) {
        self.unreg_tenant_counts.clear();
        self.extended_count = 0;
        self.record_count = 0;
        self.data_bytes = 0;
        self.oldest_ts_ns = 0;
        self.seen_keys.clear();
    }

    fn record_meta(&mut self, kind: HeldKind, rec: &WanWalRecord, json_len: usize, now_ns: u64) {
        match kind {
            HeldKind::Unregistered => {
                *self
                    .unreg_tenant_counts
                    .entry(rec.tenant_id.clone())
                    .or_insert(0) += 1;
            }
            HeldKind::ExtendedTenantDeferred => {
                self.extended_count = self.extended_count.saturating_add(1);
            }
        }
        self.record_count = self.record_count.saturating_add(1);
        self.data_bytes = self.data_bytes.saturating_add(json_len as u64);
        let ts = if rec.stamp.hlc_ts_ns > 0 {
            rec.stamp.hlc_ts_ns.min(now_ns).max(1)
        } else {
            now_ns.max(1)
        };
        self.oldest_ts_ns = if self.oldest_ts_ns == 0 {
            ts
        } else {
            self.oldest_ts_ns.min(ts)
        };
        self.seen_keys.insert((rec.stamp.region_id.clone(), rec.lsn));
    }

    fn encode_record_frame(&self, kind: HeldKind, rec: &WanWalRecord) -> Result<(Vec<u8>, usize)> {
        let json_bytes = rec.to_json().to_canonical_string().into_bytes();
        let json_len = json_bytes.len();
        let mut inner = Vec::with_capacity(2 + json_len);
        inner.push(HELD_FRAME_RECORD);
        inner.push(kind as u8);
        inner.extend_from_slice(&json_bytes);
        let sealed = seal_state_file(
            TWLH_HELD_MAGIC,
            TWLH_AEAD_AAD,
            &inner,
            self.key_ring.as_ref(),
            self.max_sealed_frame_bytes(),
        )?;
        let len_u32 = u32::try_from(sealed.len())
            .map_err(|_| DbError::PayloadTooLarge("TWLH01 frame exceeds u32::MAX".into()))?;
        let mut frame = Vec::with_capacity(4 + sealed.len());
        frame.extend_from_slice(&len_u32.to_le_bytes());
        frame.extend_from_slice(&sealed);
        Ok((frame, json_len))
    }

    fn encode_overflow_frame(&self, overflow_total: u64) -> Result<Vec<u8>> {
        let mut inner = [0u8; 9];
        inner[0] = HELD_FRAME_OVERFLOW;
        inner[1..9].copy_from_slice(&overflow_total.to_le_bytes());
        let sealed = seal_state_file(
            TWLH_HELD_MAGIC,
            TWLH_AEAD_AAD,
            &inner,
            self.key_ring.as_ref(),
            self.max_sealed_frame_bytes(),
        )?;
        let len_u32 = u32::try_from(sealed.len())
            .map_err(|_| DbError::PayloadTooLarge("TWLH01 overflow frame exceeds u32::MAX".into()))?;
        let mut frame = Vec::with_capacity(4 + sealed.len());
        frame.extend_from_slice(&len_u32.to_le_bytes());
        frame.extend_from_slice(&sealed);
        Ok(frame)
    }

    fn decode_frame(
        &self,
        sealed: &[u8],
    ) -> Result<Option<(HeldKind, WanWalRecord, usize)>> {
        let mut pt = unseal_state_file(
            TWLH_HELD_MAGIC,
            TWLH_AEAD_AAD,
            sealed,
            self.key_ring.as_ref(),
            self.max_sealed_frame_bytes(),
        )?;
        if pt.is_empty() {
            zeroize_bytes(&mut pt);
            return Err(DbError::Corruption("TWLH01 frame payload is empty".into()));
        }
        let tag = pt[0];
        let res = match tag {
            HELD_FRAME_RECORD => {
                if pt.len() < 3 {
                    Err(DbError::Corruption("TWLH01 record frame truncated".into()))
                } else {
                    let kind = HeldKind::from_u8(pt[1]).ok_or_else(|| {
                        DbError::Corruption(format!("TWLH01 unknown held kind {}", pt[1]))
                    })?;
                    let json_slice = &pt[2..];
                    let json_len = json_slice.len();
                    let text = std::str::from_utf8(json_slice).map_err(|_| {
                        DbError::Corruption("TWLH01 record payload not valid UTF-8".into())
                    })?;
                    let rec = WanWalRecord::from_json(&json::parse(text)?)?;
                    Ok(Some((kind, rec, json_len)))
                }
            }
            HELD_FRAME_OVERFLOW => Ok(None),
            other => Err(DbError::Corruption(format!(
                "TWLH01 unknown frame tag {other}"
            ))),
        };
        zeroize_bytes(&mut pt);
        res
    }

    fn open_read_file(path: &Path) -> Result<fs::File> {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(unix_o_nofollow());
        }
        opts.open(path).map_err(DbError::Io)
    }

    fn open_append_file(path: &Path) -> Result<fs::File> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(DbError::Io)?;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(unix_o_nofollow());
        }
        opts.open(path).map_err(DbError::Io)
    }

    fn open(
        path: PathBuf,
        key_ring: Option<KeyRing>,
        max_records: usize,
        max_bytes: u64,
    ) -> Result<Self> {
        let mut store = Self {
            path: Some(path.clone()),
            key_ring,
            max_records: max_records.max(1),
            max_bytes: max_bytes.max(1),
            in_mem: VecDeque::new(),
            unreg_tenant_counts: BTreeMap::new(),
            extended_count: 0,
            record_count: 0,
            data_bytes: 0,
            file_bytes: 0,
            oldest_ts_ns: 0,
            overflow_dropped: 0,
            seen_keys: HashSet::new(),
            disk_reads: 0,
        };
        if !path.exists() {
            return Ok(store);
        }
        let mut f = Self::open_read_file(&path)?;
        let file_len = f.metadata().map_err(DbError::Io)?.len();
        let max_frame = store.max_sealed_frame_bytes();
        let now_ns = now_unix_nanos().max(1);
        let mut pos = 0u64;
        let mut len_buf = [0u8; 4];
        while pos < file_len {
            if file_len - pos < 4 {
                break;
            }
            if f.read_exact(&mut len_buf).is_err() {
                break;
            }
            let flen = u32::from_le_bytes(len_buf) as usize;
            if flen == 0 || flen > max_frame || (flen as u64) > file_len - pos - 4 {
                break;
            }
            let mut sealed = vec![0u8; flen];
            if f.read_exact(&mut sealed).is_err() {
                break;
            }
            let mut pt = match unseal_state_file(
                TWLH_HELD_MAGIC,
                TWLH_AEAD_AAD,
                &sealed,
                store.key_ring.as_ref(),
                max_frame,
            ) {
                Ok(pt) => pt,
                Err(e @ DbError::PermissionDenied(_)) => {
                    // Fail closed when KMS-encrypted frames are opened without a KeyRing or
                    // when plaintext downgrade is attempted under TDE.
                    return Err(e);
                }
                Err(e) if store.key_ring.is_some() => {
                    // Fail closed on wrong key ring / tampered AEAD frame rather than truncating.
                    return Err(e);
                }
                Err(_) => break,
            };
            if pt.is_empty() {
                zeroize_bytes(&mut pt);
                break;
            }
            match pt[0] {
                HELD_FRAME_RECORD => {
                    if pt.len() < 3 {
                        zeroize_bytes(&mut pt);
                        break;
                    }
                    let Some(kind) = HeldKind::from_u8(pt[1]) else {
                        zeroize_bytes(&mut pt);
                        break;
                    };
                    let json_len = pt.len() - 2;
                    let parsed = std::str::from_utf8(&pt[2..])
                        .ok()
                        .and_then(|t| json::parse(t).ok())
                        .and_then(|v| WanWalRecord::from_json(&v).ok());
                    zeroize_bytes(&mut pt);
                    let Some(rec) = parsed else {
                        break;
                    };
                    let key = (rec.stamp.region_id.clone(), rec.lsn);
                    if store.seen_keys.contains(&key) {
                        pos += 4 + flen as u64;
                        continue;
                    }
                    store.record_meta(kind, &rec, json_len, now_ns);
                }
                HELD_FRAME_OVERFLOW => {
                    if pt.len() == 9 {
                        let mut b = [0u8; 8];
                        b.copy_from_slice(&pt[1..9]);
                        store.overflow_dropped = store.overflow_dropped.max(u64::from_le_bytes(b));
                    }
                    zeroize_bytes(&mut pt);
                }
                _ => {
                    zeroize_bytes(&mut pt);
                    break;
                }
            }
            pos += 4 + flen as u64;
        }
        drop(f);
        if pos < file_len {
            let wf = OpenOptions::new().write(true).open(&path).map_err(DbError::Io)?;
            wf.set_len(pos).map_err(DbError::Io)?;
            wf.sync_all().map_err(DbError::Io)?;
        }
        store.file_bytes = pos;
        Ok(store)
    }

    fn has_records(&self) -> bool {
        self.record_count > 0
    }

    fn oldest_lag_ms(&self, now_ns: u64) -> u64 {
        if self.record_count > 0 && self.oldest_ts_ns > 0 {
            (now_ns.saturating_sub(self.oldest_ts_ns) / 1_000_000).max(1)
        } else if self.overflow_dropped > 0 {
            1
        } else {
            0
        }
    }

    fn read_all_entries(&mut self) -> Result<Vec<(HeldKind, WanWalRecord)>> {
        if self.path.is_none() {
            return Ok(self
                .in_mem
                .iter()
                .map(|(k, r, _)| (*k, r.clone()))
                .collect());
        }
        let path = self.path.clone().unwrap();
        if !path.exists() {
            return Ok(Vec::new());
        }
        self.disk_reads = self.disk_reads.saturating_add(1);
        let mut f = Self::open_read_file(&path)?;
        let file_len = f.metadata().map_err(DbError::Io)?.len();
        let max_frame = self.max_sealed_frame_bytes();
        let mut out = Vec::with_capacity(self.record_count);
        let mut seen = HashSet::new();
        let mut pos = 0u64;
        let mut len_buf = [0u8; 4];
        while pos + 4 <= file_len {
            f.read_exact(&mut len_buf).map_err(DbError::Io)?;
            let flen = u32::from_le_bytes(len_buf) as usize;
            if flen == 0 || flen > max_frame || (flen as u64) > file_len - pos - 4 {
                break;
            }
            let mut sealed = vec![0u8; flen];
            f.read_exact(&mut sealed).map_err(DbError::Io)?;
            if let Some((kind, rec, _)) = self.decode_frame(&sealed)? {
                let key = (rec.stamp.region_id.clone(), rec.lsn);
                if seen.insert(key) {
                    out.push((kind, rec));
                }
            }
            pos += 4 + flen as u64;
        }
        Ok(out)
    }

    fn append_records(&mut self, items: &[(HeldKind, WanWalRecord)]) -> Result<(usize, u64)> {
        if items.is_empty() {
            return Ok((0, 0));
        }
        let now_ns = now_unix_nanos().max(1);
        let mut added = 0usize;
        let mut overflow_added = 0u64;
        let mut staged_frames: Vec<u8> = Vec::new();
        let mut staged_mem: Vec<(HeldKind, WanWalRecord, usize)> = Vec::new();

        for (kind, rec) in items {
            let key = (rec.stamp.region_id.clone(), rec.lsn);
            if self.seen_keys.contains(&key) {
                continue;
            }
            let (frame, json_len) = match self.encode_record_frame(*kind, rec) {
                Ok(pair) => pair,
                Err(_) => {
                    self.overflow_dropped = self.overflow_dropped.saturating_add(1);
                    overflow_added = overflow_added.saturating_add(1);
                    continue;
                }
            };
            if self.record_count >= self.max_records
                || self.data_bytes.saturating_add(json_len as u64) > self.max_bytes
            {
                self.overflow_dropped = self.overflow_dropped.saturating_add(1);
                overflow_added = overflow_added.saturating_add(1);
                continue;
            }
            self.record_meta(*kind, rec, json_len, now_ns);
            if self.path.is_some() {
                staged_frames.extend_from_slice(&frame);
            } else {
                staged_mem.push((*kind, rec.clone(), json_len));
            }
            added += 1;
        }

        if let Some(ref path) = self.path {
            if overflow_added > 0 {
                let ov = self.encode_overflow_frame(self.overflow_dropped)?;
                staged_frames.extend_from_slice(&ov);
            }
            if !staged_frames.is_empty() {
                let next_file_bytes = self.file_bytes.saturating_add(staged_frames.len() as u64);
                let compact_limit = self
                    .max_bytes
                    .saturating_add((self.max_records as u64).saturating_mul(128))
                    .saturating_add(HELD_OVERFLOW_COMPACT_SLACK);
                if overflow_added > 0 && next_file_bytes > compact_limit {
                    let all = self.read_all_entries()?;
                    self.replace_retained(all)?;
                } else {
                    let mut f = Self::open_append_file(path)?;
                    f.write_all(&staged_frames).map_err(DbError::Io)?;
                    f.sync_all().map_err(DbError::Io)?;
                    self.file_bytes = next_file_bytes;
                }
            }
        } else {
            self.in_mem.extend(staged_mem);
        }
        Ok((added, overflow_added))
    }

    fn replace_retained(&mut self, kept: Vec<(HeldKind, WanWalRecord)>) -> Result<()> {
        let now_ns = now_unix_nanos().max(1);
        if let Some(path) = self.path.clone() {
            if kept.is_empty() && self.overflow_dropped == 0 {
                if path.exists() {
                    let _ = fs::remove_file(&path);
                }
                self.reset_metadata();
                self.file_bytes = 0;
                return Ok(());
            }
            let mut buf = Vec::new();
            let mut new_unreg: BTreeMap<String, usize> = BTreeMap::new();
            let mut new_ext = 0usize;
            let mut new_count = 0usize;
            let mut new_bytes = 0u64;
            let mut new_oldest = 0u64;
            let mut new_seen = HashSet::new();
            for (kind, rec) in &kept {
                let key = (rec.stamp.region_id.clone(), rec.lsn);
                if !new_seen.insert(key) {
                    continue;
                }
                let (frame, json_len) = self.encode_record_frame(*kind, rec)?;
                buf.extend_from_slice(&frame);
                match kind {
                    HeldKind::Unregistered => {
                        *new_unreg.entry(rec.tenant_id.clone()).or_insert(0) += 1;
                    }
                    HeldKind::ExtendedTenantDeferred => {
                        new_ext = new_ext.saturating_add(1);
                    }
                }
                new_count = new_count.saturating_add(1);
                new_bytes = new_bytes.saturating_add(json_len as u64);
                let ts = if rec.stamp.hlc_ts_ns > 0 {
                    rec.stamp.hlc_ts_ns.min(now_ns).max(1)
                } else {
                    now_ns
                };
                new_oldest = if new_oldest == 0 {
                    ts
                } else {
                    new_oldest.min(ts)
                };
            }
            if self.overflow_dropped > 0 {
                let ov = self.encode_overflow_frame(self.overflow_dropped)?;
                buf.extend_from_slice(&ov);
            }
            atomic_write_file_0600(&path, &buf)?;
            self.unreg_tenant_counts = new_unreg;
            self.extended_count = new_ext;
            self.record_count = new_count;
            self.data_bytes = new_bytes;
            self.file_bytes = buf.len() as u64;
            self.oldest_ts_ns = new_oldest;
            self.seen_keys = new_seen;
        } else {
            self.in_mem.clear();
            self.reset_metadata();
            for (kind, rec) in kept {
                let json_len = rec.to_json().to_canonical_string().len();
                self.record_meta(kind, &rec, json_len, now_ns);
                self.in_mem.push_back((kind, rec, json_len));
            }
        }
        Ok(())
    }

    /// Physically scrub held records matching `matches` from memory and the on-disk `TWLH01`
    /// spill file (via atomic rewrite in [`Self::replace_retained`]), returning the removed
    /// records so the caller can emit compact delete tombstones.
    fn scrub_erased<F>(&mut self, mut matches: F) -> Result<Vec<WanWalRecord>>
    where
        F: FnMut(&WanWalRecord) -> bool,
    {
        if self.record_count == 0 {
            return Ok(Vec::new());
        }
        let all = self.read_all_entries()?;
        let mut kept: Vec<(HeldKind, WanWalRecord)> = Vec::with_capacity(all.len());
        let mut removed: Vec<WanWalRecord> = Vec::new();
        for (kind, rec) in all {
            if matches(&rec) {
                removed.push(rec);
            } else {
                kept.push((kind, rec));
            }
        }
        if !removed.is_empty() {
            self.replace_retained(kept)?;
        }
        Ok(removed)
    }

    fn clear(&mut self) -> Result<()> {
        self.overflow_dropped = 0;
        self.in_mem.clear();
        self.reset_metadata();
        self.file_bytes = 0;
        if let Some(ref path) = self.path
            && path.exists()
        {
            fs::remove_file(path).map_err(DbError::Io)?;
        }
        Ok(())
    }

    fn install_key_ring(&mut self, key_ring: KeyRing) -> Result<()> {
        if self.path.is_none() || self.key_ring.is_some() {
            return Ok(());
        }
        let entries = if self.path.as_ref().is_some_and(|p| p.exists()) {
            self.read_all_entries()?
        } else {
            Vec::new()
        };
        self.key_ring = Some(key_ring);
        if !entries.is_empty() || self.overflow_dropped > 0 {
            self.replace_retained(entries)?;
        }
        Ok(())
    }
}

/// Per-tenant byte cap for records deferred on the sender while a receiver's residency policy
/// does not yet authorize that tenant. Keeps one tenant's residency gap bounded without stalling
/// or triggering `needs_resync` for other tenants replicating to the same peer.
const MAX_DEFERRED_RESIDENCY_BYTES_PER_TENANT: u64 = 16 * 1024 * 1024;
const DEFERRED_RETRY_INITIAL_BACKOFF_MS: u64 = 250;
const DEFERRED_RETRY_MAX_BACKOFF_MS: u64 = 5_000;
const RECEIVER_RESIDENCY_DEDUP_WINDOW: Duration = Duration::from_secs(60);
const MAX_RECEIVER_RESIDENCY_DEDUP_ENTRIES: usize = 4_096;

#[derive(Debug)]
struct DeferredTenantQueue {
    records: VecDeque<(WanWalRecord, u64)>,
    bytes: u64,
    retry_backoff_ms: u64,
    next_retry_at: Option<Instant>,
    last_error: Option<String>,
}

impl DeferredTenantQueue {
    fn new(last_error: Option<String>) -> Self {
        Self {
            records: VecDeque::new(),
            bytes: 0,
            retry_backoff_ms: DEFERRED_RETRY_INITIAL_BACKOFF_MS,
            next_retry_at: Some(
                Instant::now() + Duration::from_millis(DEFERRED_RETRY_INITIAL_BACKOFF_MS),
            ),
            last_error,
        }
    }

    fn push_bounded(&mut self, rec: WanWalRecord, est_bytes: u64) -> bool {
        let sz = est_bytes.max(1);
        if self.bytes.saturating_add(sz) > MAX_DEFERRED_RESIDENCY_BYTES_PER_TENANT {
            return false;
        }
        self.bytes = self.bytes.saturating_add(sz);
        self.records.push_back((rec, sz));
        true
    }
}

#[derive(Debug)]
struct PeerOutboundState {
    /// Next outbound log sequence to scan into a batch.
    scan_seq: u64,
    /// Logical log offset where `scan_seq` starts.
    scan_offset: u64,
    /// Every record up to this sequence was acknowledged, stripped by policy, or spilled to
    /// `held` (see [`OutboundCursor`]).
    acked_seq: u64,
    acked_offset: u64,
    next_batch_seq: u64,
    pending_queue: VecDeque<QueuedWanBatch>,
    /// Log range of each entry of `pending_queue`, in the same order.
    inflight: VecDeque<OutboundInflightBatch>,
    /// Per-tenant records temporarily held after the receiver blocked that tenant for residency,
    /// so allowed tenants keep streaming without head-of-line stalling.
    deferred_by_tenant: BTreeMap<String, DeferredTenantQueue>,
    /// Monotonic sender-assigned identifier for deferred residency retry frames (independent of
    /// `next_batch_seq`; seeded from wall-clock nanos so it advances across sender restarts).
    last_deferred_seq: u64,
    needs_resync: bool,
    resync_reason: Option<String>,
    batches_shipped: u64,
    records_shipped: u64,
    records_filtered_residency: u64,
    bytes_shipped_compressed: u64,
    bytes_raw: u64,
    last_ack_ns: u64,
    high_water_acked_seq: u64,
    violations_blocked: u64,
    last_error: Option<String>,
    /// Bounded holdback store for unregistered-tenant and deferred extended-tenant records.
    /// Completely decoupled from `TWNC01` and the main outbound log retention floor.
    held: HeldRecordStore,
    /// Last `GeoResidencyRegistry::policy_generation()` evaluated against `held`.
    last_held_eval_gen: u64,
    /// Whether `unscoped_spans_allowed()` was true during the last held evaluation.
    last_held_eval_unscoped: bool,
    /// Whether this peer has responded to at least one batch ACK (capability discovery completed).
    peer_caps_probed: bool,
    /// Whether this peer advertised `WAN_CAP_EXTENDED_TENANTS` in `BatchAck` JSON.
    peer_supports_extended_tenants: bool,
    /// Set when peer capabilities upgraded mid-sync so `sync_peer_inner` immediately drains
    /// deferred extended-tenant records.
    force_held_eval: bool,
    /// Timestamp (unix nanos) when the peer entered `needs_resync` (0 when streaming).
    needs_resync_since_ns: u64,
}

impl PeerOutboundState {
    fn starting_at(seq: u64, offset: u64, held: HeldRecordStore) -> Self {
        Self {
            scan_seq: seq,
            scan_offset: offset,
            acked_seq: seq.saturating_sub(1),
            acked_offset: offset,
            next_batch_seq: 1,
            pending_queue: VecDeque::new(),
            inflight: VecDeque::new(),
            deferred_by_tenant: BTreeMap::new(),
            last_deferred_seq: 0,
            needs_resync: false,
            resync_reason: None,
            batches_shipped: 0,
            records_shipped: 0,
            records_filtered_residency: 0,
            bytes_shipped_compressed: 0,
            bytes_raw: 0,
            last_ack_ns: 0,
            high_water_acked_seq: 0,
            violations_blocked: 0,
            last_error: None,
            held,
            last_held_eval_gen: 0,
            last_held_eval_unscoped: false,
            peer_caps_probed: false,
            peer_supports_extended_tenants: false,
            force_held_eval: false,
            needs_resync_since_ns: 0,
        }
    }

    fn cursor(&self, peer: &RegionId) -> OutboundCursor {
        OutboundCursor {
            peer_region: peer.clone(),
            acked_seq: self.acked_seq,
            acked_offset: self.acked_offset,
            next_batch_seq: self.next_batch_seq,
            inflight: self.inflight.iter().cloned().collect(),
            needs_resync: self.needs_resync,
            resync_reason: self.resync_reason.clone(),
        }
    }

    /// Stop incremental shipping to this peer until it is rebuilt from a full copy.
    fn mark_needs_resync(&mut self, reason: String) {
        self.needs_resync = true;
        if self.needs_resync_since_ns == 0 {
            self.needs_resync_since_ns = now_unix_nanos().max(1);
        }
        self.last_error = Some(reason.clone());
        self.resync_reason = Some(reason);
        self.pending_queue.clear();
        self.inflight.clear();
        self.deferred_by_tenant.clear();
    }

    /// Synchronize advertised peer capabilities from a peer `BatchAck` (accepted or rejected).
    /// Returns `true` when `peer_supports_extended_tenants` transitioned from `true` to `false`
    /// (for example when a peer rolled back to v1.12.0 while this sender kept running).
    fn update_peer_caps(&mut self, peer_caps: u64) -> bool {
        let supports_ext = (peer_caps & WAN_CAP_EXTENDED_TENANTS) != 0;
        let downgraded = self.peer_supports_extended_tenants && !supports_ext;
        self.peer_caps_probed = true;
        if supports_ext && !self.peer_supports_extended_tenants {
            self.peer_supports_extended_tenants = true;
            if self.held.extended_count > 0 {
                self.force_held_eval = true;
            }
        } else if downgraded {
            self.peer_supports_extended_tenants = false;
        }
        downgraded
    }
}

fn peer_retention_floor_seq(p: &PeerOutboundState, durable: bool) -> u64 {
    if durable {
        p.acked_seq.saturating_add(1)
    } else {
        p.scan_seq
    }
}

fn peer_retention_floor_offset(p: &PeerOutboundState, durable: bool) -> u64 {
    if durable {
        p.acked_offset
    } else {
        p.scan_offset
    }
}

#[derive(Debug, Clone)]
struct ResolvedEntry {
    stamp: LwwStamp,
    local_db_version: u64,
}

struct WanStreamState {
    hlc: HybridLogicalClock,
    vector_clock: RegionVectorClock,
    next_local_lsn: u64,
    /// Local records queued for peers. Each peer reads it from its own cursor. On disk when a
    /// checkpoint path or log directory is configured, otherwise in memory.
    log: WanOutboundLog,
    peers: BTreeMap<RegionId, PeerOutboundState>,
    conflict_table: HashMap<ConflictKey, ResolvedEntry>,
    /// Span entries evicted from `conflict_table`; while non-zero a miss on a peer record
    /// re-reads the stamp stored on the span.
    conflict_evictions: u64,
    /// Table size above which the next eviction scan runs while entries that are never evicted
    /// hold it above the cap (0: scan whenever it is above the cap).
    conflict_rescan_at: usize,
    table_rows: BTreeMap<(String, String, String), BTreeMap<String, JsonValue>>,
    conflict_stats: ConflictResolutionStats,
    checkpoints: WanCheckpointStore,
    /// Deduplicates repeated receiver-side residency violation persistence and audit writes when
    /// a sender retries the same deferred `(min_lsn, max_lsn)` range for `(source_region, tenant)`.
    residency_block_dedup: HashMap<(RegionId, String), (u64, u64, Instant)>,
}

/// Release outbound log records that no peer needs any more and enforce the per-peer retention
/// cap. A durable log keeps each record until the peer acknowledged it, so it can be resent
/// after a restart; an in-memory log keeps it only until the peer batched it, because the
/// queued frame then holds the only copy that matters. A peer that would hold more than
/// `max_retained_bytes` is marked as needing a full resync and stops holding log space. With
/// no peer left to hold records, the log is trimmed to the cap.
fn release_outbound_log(st: &mut WanStreamState, max_retained_bytes: u64) {
    let durable = st.log.is_durable();
    let end = st.log.end_offset();
    let mut changed: Vec<RegionId> = Vec::new();
    if max_retained_bytes > 0 {
        for (peer, p) in st.peers.iter_mut() {
            if p.needs_resync {
                continue;
            }
            let floor = peer_retention_floor_offset(p, durable);
            let retained = end.saturating_sub(floor);
            if retained > max_retained_bytes {
                p.mark_needs_resync(format!(
                    "peer is {retained} outbound bytes behind, above the {max_retained_bytes} byte retention cap; rebuild it from a full copy"
                ));
                changed.push(peer.clone());
            }
        }
    }
    for peer in changed {
        let cursor = st.peers.get(&peer).map(|p| p.cursor(&peer));
        if let Some(c) = cursor
            && durable
            && let Err(e) = st.checkpoints.put_outbound_cursor(c)
        {
            eprintln!("[trajectdb] WAN peer '{peer}' needs a full resync but the cursor could not be persisted: {e}");
        }
    }
    let floor_seq = st
        .peers
        .values()
        .filter(|p| !p.needs_resync)
        .map(|p| peer_retention_floor_seq(p, durable))
        .min();
    let res = match floor_seq {
        Some(seq) => st.log.truncate_before(seq),
        None if !st.peers.is_empty() => {
            let next = st.log.next_seq();
            st.log.truncate_before(next)
        }
        None if max_retained_bytes > 0 => st.log.trim_to_bytes(max_retained_bytes),
        None => Ok(()),
    };
    if let Err(e) = res {
        eprintln!("[trajectdb] WAN outbound log release error: {e}");
    }
}

/// Append the record of a local span write to the outbound log. When the write is already
/// `committed` to the database, a failed append does not fail it: the change is stored and the
/// caller keeps its LSN and clock, so the error is logged and reported on every peer instead.
/// Otherwise the error is returned.
fn append_local_record_after_commit(
    st: &mut WanStreamState,
    record: &WanWalRecord,
    committed: bool,
) -> Result<()> {
    let Err(e) = st.log.append(std::slice::from_ref(record)) else {
        return Ok(());
    };
    if !committed {
        return Err(e);
    }
    let msg = format!(
        "outbound record of a committed local write (LSN {}) could not be queued; the change may not reach this peer: {e}",
        record.lsn
    );
    eprintln!("[trajectdb] WAN {msg}");
    for p in st.peers.values_mut() {
        p.last_error = Some(msg.clone());
    }
    Ok(())
}

/// The stream state held across a TDE transition. Obtained from
/// [`WanReplicationStream::begin_key_ring_install`]; nothing is queued or shipped while it lives.
pub struct WanKeyRingInstall<'a> {
    stream: &'a WanReplicationStream,
    st: std::sync::MutexGuard<'a, WanStreamState>,
}

impl WanKeyRingInstall<'_> {
    /// Seal a plaintext durable outbound log with `key_ring` (see
    /// [`WanOutboundLog::install_key_ring`]) and move the peer cursors to the sealed offsets.
    /// Does nothing when the log is in memory or already sealed.
    pub fn install(&mut self, key_ring: &KeyRing) -> Result<()> {
        let st = &mut *self.st;
        let mut wanted: Vec<u64> = Vec::new();
        for p in st.peers.values() {
            wanted.push(p.acked_seq);
            wanted.push(p.scan_seq.saturating_sub(1));
            wanted.extend(p.inflight.iter().map(|b| b.end_seq));
        }
        let Some(moved) = st.log.install_key_ring(key_ring.clone(), &wanted)? else {
            return Ok(());
        };
        for p in st.peers.values_mut() {
            if let Some(&off) = moved.get(&p.acked_seq) {
                p.acked_offset = off;
            }
            if let Some(&off) = moved.get(&p.scan_seq.saturating_sub(1)) {
                p.scan_offset = off;
            }
            for b in p.inflight.iter_mut() {
                if let Some(&off) = moved.get(&b.end_seq) {
                    b.end_offset = off;
                }
            }
            if let Err(e) = p.held.install_key_ring(key_ring.clone()) {
                eprintln!(
                    "[trajectdb] WAN holdback store could not be sealed after TDE key ring install: {e}"
                );
            }
        }
        if let Ok(mut kr) = self.stream.held_key_ring.lock() {
            *kr = Some(key_ring.clone());
        }
        // The offsets only count bytes for the retention cap and lag reports, so a cursor that
        // cannot be persisted now is corrected by the next acknowledgement.
        let peers: Vec<RegionId> = st.peers.keys().cloned().collect();
        for peer in peers {
            if let Err(e) = self.stream.persist_outbound_cursor(st, &peer) {
                eprintln!(
                    "[trajectdb] WAN peer '{peer}': outbound cursor could not be persisted after the outbound log was sealed: {e}"
                );
            }
        }
        Ok(())
    }
}

/// Core Active-Active Async WAN Replication Stream for one region.
///
/// Handles residency-fenced local writes, residency-filtered compressed `TWAN01` outbound shipping,
/// bounded backpressure queues, inbound defense-in-depth verification, `TWNC01` checkpoint
/// deduplication, deterministic `(hlc_ts_ns, hlc_logical, region_id, lsn, is_deleted)` LWW
/// conflict resolution, and live RPO lag telemetry.
pub struct WanReplicationStream {
    local_region: RegionId,
    db: Arc<TrajectDb>,
    registry: Arc<GeoResidencyRegistry>,
    compression: WanCompression,
    max_pending_batches: usize,
    max_records_per_batch: usize,
    hmac_secret: Option<[u8; 32]>,
    require_hmac: bool,
    max_retained_bytes: u64,
    max_conflict_entries: usize,
    max_held_records: usize,
    max_held_bytes: u64,
    held_location: Option<HeldBaseLocation>,
    held_key_ring: Mutex<Option<KeyRing>>,
    state: Mutex<WanStreamState>,
    /// Committed local span writes and erasures waiting to be stamped, in commit order. Filled
    /// by the engine while it holds an engine write/flush gate (which must not wait on `state`)
    /// and drained under `state` by [`WanReplicationStream::flush_staged_local_spans`].
    staged: Mutex<Vec<StagedLocalWanEvent>>,
    /// Count of local spans dropped before entering the outbound WAN log (missing/invalid tenant
    /// attributes or local write residency denial).
    enqueue_dropped_records: AtomicU64,
    /// Count of inbound records quarantined/skipped due to span tenant mismatch/ambiguity.
    inbound_records_quarantined: AtomicU64,
}

impl Drop for WanReplicationStream {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.hmac_secret {
            zeroize_bytes(s);
        }
    }
}

impl WanReplicationStream {
    pub fn new(
        db: Arc<TrajectDb>,
        registry: Arc<GeoResidencyRegistry>,
        config: WanStreamConfig,
    ) -> Result<Self> {
        let checkpoints = match &config.checkpoint_path {
            Some(path) => WanCheckpointStore::open_with_max_bytes(
                path,
                config.checkpoint_key_ring.clone(),
                config.max_checkpoint_bytes,
            )?,
            None => WanCheckpointStore::in_memory(),
        };
        let initial_vc = checkpoints.vector_clock().clone();
        let persisted_hlc = checkpoints.last_hlc();
        let hmac_secret = config.hmac_secret;
        let require_hmac = config.require_hmac;
        let local_region = config.local_region.clone();
        let compression = config.compression;
        let max_pending_batches = config.max_pending_batches.max(1);
        let max_records_per_batch = config.max_records_per_batch.max(1);

        let log_dir = config.outbound_log_dir.clone().or_else(|| {
            config.checkpoint_path.as_ref().map(|p| {
                let mut name = p.as_os_str().to_os_string();
                name.push(".outbound");
                PathBuf::from(name)
            })
        });
        let held_location = config
            .checkpoint_path
            .as_ref()
            .map(|p| HeldBaseLocation::CheckpointPrefix(p.clone()))
            .or_else(|| {
                config
                    .outbound_log_dir
                    .as_ref()
                    .map(|d| HeldBaseLocation::LogDir(d.clone()))
            });
        let held_key_ring = if held_location.is_some() {
            match config.checkpoint_key_ring.clone() {
                Some(kr) => Some(kr),
                None => db.require_unlocked_tde_keyring()?,
            }
        } else {
            None
        };
        let log = match log_dir {
            Some(dir) => {
                // Queued records hold span payloads, so they are sealed whenever the checkpoint
                // key ring or the database's TDE key ring is active.
                let key_ring = match config.checkpoint_key_ring.clone() {
                    Some(kr) => Some(kr),
                    None => db.require_unlocked_tde_keyring()?,
                };
                // An empty directory continues the numbering above every persisted cursor.
                let cursors = checkpoints.outbound_cursors();
                let start_seq = cursors
                    .iter()
                    .map(|c| {
                        c.inflight
                            .iter()
                            .map(|b| b.end_seq)
                            .max()
                            .unwrap_or(0)
                            .max(c.acked_seq)
                    })
                    .max()
                    .unwrap_or(0)
                    .saturating_add(1);
                let start_offset = cursors
                    .iter()
                    .map(|c| {
                        c.inflight
                            .iter()
                            .map(|b| b.end_offset)
                            .max()
                            .unwrap_or(0)
                            .max(c.acked_offset)
                    })
                    .max()
                    .unwrap_or(0);
                WanOutboundLog::open_dir(&dir, key_ring, start_seq, start_offset)?
            }
            None => WanOutboundLog::in_memory(),
        };
        let initial_lsn = initial_vc
            .get(&local_region)
            .saturating_add(1)
            .max(log.last_lsn().saturating_add(1));

        let max_conflict_entries = config.max_conflict_entries.max(1);

        Ok(Self {
            local_region,
            db,
            registry,
            compression,
            max_pending_batches,
            max_records_per_batch,
            hmac_secret,
            require_hmac,
            max_retained_bytes: config.max_retained_bytes,
            max_conflict_entries,
            max_held_records: config.max_held_records.max(1),
            max_held_bytes: config.max_held_bytes.max(1),
            held_location,
            held_key_ring: Mutex::new(held_key_ring),
            state: Mutex::new(WanStreamState {
                hlc: HybridLogicalClock {
                    physical_ns: persisted_hlc.physical_ns,
                    logical: persisted_hlc.logical,
                },
                vector_clock: initial_vc,
                next_local_lsn: initial_lsn,
                log,
                peers: BTreeMap::new(),
                conflict_table: HashMap::new(),
                conflict_evictions: 0,
                conflict_rescan_at: 0,
                table_rows: BTreeMap::new(),
                conflict_stats: ConflictResolutionStats::default(),
                checkpoints,
                residency_block_dedup: HashMap::new(),
            }),
            staged: Mutex::new(Vec::new()),
            enqueue_dropped_records: AtomicU64::new(0),
            inbound_records_quarantined: AtomicU64::new(0),
        })
    }

    pub fn local_region(&self) -> &RegionId {
        &self.local_region
    }

    /// Cumulative count of local spans dropped before entering the outbound WAN log.
    pub fn enqueue_dropped_records(&self) -> u64 {
        self.enqueue_dropped_records.load(AtomicOrdering::Relaxed)
    }

    /// Cumulative count of inbound records quarantined/skipped on tenant mismatch or invalidity.
    pub fn inbound_records_quarantined(&self) -> u64 {
        self.inbound_records_quarantined
            .load(AtomicOrdering::Relaxed)
    }

    /// Queue already-ingested local spans into the outbound WAN WAL stream without re-ingesting
    /// them into `self.db` (`TRA-85`). Per-peer residency egress filtering still runs on ship.
    /// With no registered peer nothing is queued (returns 0). A span carrying an LWW delete
    /// marker is queued as a tombstone, so the peer deletes the row instead of storing it.
    /// With a durable outbound log the records are synced to disk before this returns.
    pub fn enqueue_local_spans(&self, spans: &[Span]) -> Result<usize> {
        let mut st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        self.drain_staged_events_locked(&mut st)?;
        self.enqueue_local_spans_locked(&mut st, spans)
    }

    /// Hold committed local span changes (live versions and tombstones) for
    /// [`Self::flush_staged_local_spans`]. Never waits on the stream state, so the engine can
    /// call it while holding its write or flush gates; the staging order is the commit order.
    pub fn stage_local_spans(&self, spans: Vec<Span>) {
        if spans.is_empty() {
            return;
        }
        match self.staged.lock() {
            Ok(mut q) => q.push(StagedLocalWanEvent::Spans(spans)),
            Err(e) => e.into_inner().push(StagedLocalWanEvent::Spans(spans)),
        }
    }

    /// Hold a committed local erasure (scrub filter for queued spans plus tombstones for erased
    /// spans) for [`Self::flush_staged_local_spans`]. Never waits on the stream state, so the
    /// engine can call it under its exclusive flush gate in exact commit order.
    pub(crate) fn stage_local_erasure(
        &self,
        scrub: WanOutboundScrubFilter,
        deletes: Vec<WanSpanDeleteTarget>,
    ) {
        let ev = StagedLocalWanEvent::Erasure { scrub, deletes };
        match self.staged.lock() {
            Ok(mut q) => q.push(ev),
            Err(e) => e.into_inner().push(ev),
        }
    }

    fn take_staged_events(&self) -> Vec<StagedLocalWanEvent> {
        match self.staged.lock() {
            Ok(mut q) => std::mem::take(&mut *q),
            Err(e) => std::mem::take(&mut *e.into_inner()),
        }
    }

    fn drain_staged_events_locked(&self, st: &mut WanStreamState) -> Result<usize> {
        let staged = self.take_staged_events();
        if staged.is_empty() {
            return Ok(0);
        }
        self.process_staged_events_locked(st, staged)
    }

    /// Stamp and queue every staged local change and erasure in staging order. The staging queue
    /// is drained while the stream state is held, so concurrent callers stamp changes in commit
    /// order.
    pub fn flush_staged_local_spans(&self) -> Result<usize> {
        let mut st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        self.drain_staged_events_locked(&mut st)
    }

    fn process_staged_events_locked(
        &self,
        st: &mut WanStreamState,
        events: Vec<StagedLocalWanEvent>,
    ) -> Result<usize> {
        let mut total = 0usize;
        for ev in events {
            match ev {
                StagedLocalWanEvent::Spans(spans) => {
                    total = total.saturating_add(self.enqueue_local_spans_locked(st, &spans)?);
                }
                StagedLocalWanEvent::Erasure { scrub, deletes } => {
                    total = total.saturating_add(self.enqueue_erasure_locked(st, scrub, deletes)?);
                }
            }
        }
        Ok(total)
    }

    /// Scrub unshipped `SpanUpsert` records matching `scrub` from the outbound log, every peer's
    /// in-memory `pending_queue`, and every peer's per-peer holdback store (`HeldRecordStore` /
    /// `TWLH01`), then append compact tombstones for every erased span (preserving per-tenant
    /// residency filtering and scoped span identity).
    fn enqueue_erasure_locked(
        &self,
        st: &mut WanStreamState,
        scrub: WanOutboundScrubFilter,
        mut deletes: Vec<WanSpanDeleteTarget>,
    ) -> Result<usize> {
        let mut extra_deletes: Vec<WanSpanDeleteTarget> = Vec::new();
        let mut scrubbed_any = false;
        let oidc_col = self.db.configured_oidc_tenant_col();

        // 1. Scrub retained records in the durable/in-memory outbound log so erased span payloads
        //    are removed from disk and never rebuilt into batches after a restart.
        let mut wanted: Vec<u64> = Vec::new();
        for p in st.peers.values() {
            wanted.push(p.acked_seq);
            wanted.push(p.scan_seq.saturating_sub(1));
            wanted.extend(p.inflight.iter().map(|b| b.end_seq));
        }
        if let Some((_count, moved)) = st.log.scrub_records(
            &wanted,
            |rec| scrub.matches_record(rec),
            |rec| {
                if let WanRecordOp::SpanUpsert { span } = &rec.op
                    && let Some(target) = WanSpanDeleteTarget::from_span_with_tenant(
                        span,
                        rec.tenant_id.clone(),
                        oidc_col.as_deref(),
                    )
                {
                    extra_deletes.push(target);
                }
                WanWalRecord {
                    lsn: rec.lsn,
                    tenant_id: rec.tenant_id.clone(),
                    stamp: rec.stamp.clone(),
                    vector_clock: RegionVectorClock::new(),
                    op: WanRecordOp::Skipped,
                }
            },
        )? {
            scrubbed_any = true;
            for p in st.peers.values_mut() {
                if let Some(&off) = moved.get(&p.acked_seq) {
                    p.acked_offset = off;
                }
                if let Some(&off) = moved.get(&p.scan_seq.saturating_sub(1)) {
                    p.scan_offset = off;
                }
                for b in p.inflight.iter_mut() {
                    if let Some(&off) = moved.get(&b.end_seq) {
                        b.end_offset = off;
                    }
                }
            }
            let peers: Vec<RegionId> = st.peers.keys().cloned().collect();
            for peer in peers {
                if let Err(e) = self.persist_outbound_cursor(st, &peer) {
                    eprintln!(
                        "[trajectdb] WAN peer '{peer}': outbound cursor could not be persisted after scrubbing erased records: {e}"
                    );
                }
            }
        }

        // 2. Scrub any already-framed batches sitting in each peer's in-memory `pending_queue`,
        //    keeping each batch's `batch_seq` intact so in-order checkpoints never stall.
        let hmac_required = self.require_hmac || self.hmac_secret.is_some();
        for (peer_region, p) in st.peers.iter_mut() {
            for slot in p.pending_queue.iter_mut() {
                let (_hdr, raw_payload) =
                    decode_wan_frame(&slot.wire_frame, self.hmac_secret.as_ref(), hmac_required)?;
                let records = deserialize_wal_batch_payload(&raw_payload)?;
                let mut surviving = Vec::with_capacity(records.len());
                let mut removed_any = false;
                for rec in records {
                    if matches!(rec.op, WanRecordOp::Skipped) {
                        removed_any = true;
                        continue;
                    }
                    if scrub.matches_record(&rec) {
                        if let WanRecordOp::SpanUpsert { span } = &rec.op
                            && let Some(target) = WanSpanDeleteTarget::from_span_with_tenant(
                                span,
                                rec.tenant_id.clone(),
                                oidc_col.as_deref(),
                            )
                        {
                            extra_deletes.push(target);
                        }
                        removed_any = true;
                    } else {
                        surviving.push(rec);
                    }
                }
                if !removed_any {
                    continue;
                }
                scrubbed_any = true;
                let min_lsn = surviving.first().map(|r| r.lsn).unwrap_or(slot.min_lsn);
                let max_lsn = surviving.last().map(|r| r.lsn).unwrap_or(slot.max_lsn);
                let new_raw = serialize_wal_batch_payload(&surviving);
                let meta = WanFrameMeta {
                    msg_type: WanFrameType::WalBatch,
                    source_region: self.local_region.clone(),
                    target_region: peer_region.clone(),
                    batch_seq: slot.batch_seq,
                    min_lsn,
                    max_lsn,
                    timestamp_ns: slot.created_ns,
                };
                let (wire_frame, raw_len, comp_len) = encode_wan_frame(
                    &meta,
                    &new_raw,
                    self.compression,
                    self.hmac_secret.as_ref(),
                )?;
                slot.min_lsn = min_lsn;
                slot.max_lsn = max_lsn;
                slot.record_count = surviving.len() as u64;
                slot.raw_bytes = raw_len as u64;
                slot.compressed_bytes = comp_len as u64;
                slot.wire_frame = wire_frame;
            }
        }

        // 2b. Scrub every peer's holdback store (`HeldRecordStore` / `TWLH01`) and receiver-side
        //     deferred residency queues (`deferred_by_tenant`) so erased span payloads are
        //     removed and never resurrected once a policy is registered or widened.
        for p in st.peers.values_mut() {
            let removed = p.held.scrub_erased(|rec| scrub.matches_record(rec))?;
            if !removed.is_empty() {
                scrubbed_any = true;
                for rec in removed {
                    if let WanRecordOp::SpanUpsert { span } = &rec.op
                        && let Some(target) = WanSpanDeleteTarget::from_span_with_tenant(
                            span,
                            rec.tenant_id,
                            oidc_col.as_deref(),
                        )
                    {
                        extra_deletes.push(target);
                    }
                }
            }
            let mut empty_deferred_tenants: Vec<String> = Vec::new();
            for (tenant, q) in p.deferred_by_tenant.iter_mut() {
                let mut kept = VecDeque::with_capacity(q.records.len());
                let mut new_bytes = 0u64;
                let mut removed_any = false;
                while let Some((rec, sz)) = q.records.pop_front() {
                    if scrub.matches_record(&rec) {
                        removed_any = true;
                        scrubbed_any = true;
                        if let WanRecordOp::SpanUpsert { span } = &rec.op
                            && let Some(target) = WanSpanDeleteTarget::from_span_with_tenant(
                                span,
                                rec.tenant_id,
                                oidc_col.as_deref(),
                            )
                        {
                            extra_deletes.push(target);
                        }
                    } else {
                        new_bytes = new_bytes.saturating_add(sz);
                        kept.push_back((rec, sz));
                    }
                }
                q.records = kept;
                q.bytes = new_bytes;
                if removed_any && q.records.is_empty() {
                    empty_deferred_tenants.push(tenant.clone());
                }
            }
            for t in empty_deferred_tenants {
                p.deferred_by_tenant.remove(&t);
            }
        }

        // 3. Deduplicate erased targets and queue compact tombstones (updating local conflict
        //    state even when no outbound peer is registered, so stale peer replays cannot
        //    resurrect erased rows).
        deletes.extend(extra_deletes);
        let mut seen: HashSet<(String, SpanLwwKey)> = HashSet::with_capacity(deletes.len());
        let queue = !st.peers.is_empty();
        let mut staged_hlc = st.hlc.clone();
        let mut staged_vc = st.vector_clock.clone();
        let mut next_lsn = st.next_local_lsn;
        let mut staged_conflicts = HashMap::new();
        let mut staged_stats = st.conflict_stats.clone();
        let mut records: Vec<WanWalRecord> = Vec::new();
        for target in deletes {
            if !seen.insert((target.tenant_id.clone(), target.lww_key.clone())) {
                continue;
            }
            if self
                .registry
                .authorize_write(&target.tenant_id, &self.local_region)
                .is_err()
            {
                continue;
            }
            let lsn = next_lsn;
            let hlc_ts = staged_hlc.tick();
            staged_vc.observe(&self.local_region, lsn);
            let stamp = LwwStamp {
                hlc_ts_ns: hlc_ts.physical_ns,
                hlc_logical: hlc_ts.logical,
                region_id: self.local_region.clone(),
                lsn,
                is_deleted: true,
            };
            let op = match target.scoped_tombstone {
                Some(mut tomb) => {
                    apply_geo_attrs_to_span(&mut tomb, &stamp);
                    WanRecordOp::SpanUpsert {
                        span: Box::new(tomb),
                    }
                }
                None => WanRecordOp::SpanDelete {
                    trace_id: target.trace_id,
                    span_id: target.span_id,
                },
            };
            let record = WanWalRecord {
                lsn,
                tenant_id: target.tenant_id,
                stamp,
                vector_clock: staged_vc.clone(),
                op,
            };
            let _ = resolve_and_prepare_span_staged(
                &st.conflict_table,
                &mut staged_conflicts,
                &mut staged_stats,
                &record,
            )?;
            next_lsn = next_lsn.saturating_add(1);
            if queue {
                records.push(record);
            }
        }
        if !records.is_empty() {
            st.log.append(&records)?;
        }
        st.hlc = staged_hlc;
        st.vector_clock = staged_vc;
        st.next_local_lsn = next_lsn;
        st.conflict_stats = staged_stats;
        for (k, v) in staged_conflicts {
            st.conflict_table.insert(k, v);
        }
        self.bound_conflict_table(st);
        if !records.is_empty() || scrubbed_any {
            release_outbound_log(st, self.max_retained_bytes);
        }
        Ok(records.len())
    }

    fn enqueue_local_spans_locked(&self, st: &mut WanStreamState, spans: &[Span]) -> Result<usize> {
        // With no registered peer nothing would ever scan these records. The local
        // LWW stamps are still recorded so incoming peer records keep resolving against these
        // writes. A peer registered later does not receive spans ingested before it was
        // registered.
        let queue = !st.peers.is_empty();
        let mut staged_hlc = st.hlc.clone();
        let mut staged_vc = st.vector_clock.clone();
        let mut next_lsn = st.next_local_lsn;
        let mut staged_conflicts = HashMap::new();
        let mut staged_stats = st.conflict_stats.clone();
        let mut records: Vec<WanWalRecord> = Vec::new();
        let oidc_col = self.db.configured_oidc_tenant_col();
        let allow_unscoped = self.unscoped_spans_allowed();
        for raw_span in spans {
            let std_opt = match extract_optional_std_span_tenant(raw_span) {
                Ok(opt) => opt,
                Err(e) => {
                    self.enqueue_dropped_records
                        .fetch_add(1, AtomicOrdering::Relaxed);
                    self.registry.record_violation(
                        GeoOperation::Write,
                        &raw_span.tenant_scope().trim().to_ascii_lowercase(),
                        None,
                        &self.local_region,
                        "InvalidTenant",
                        &e.to_string(),
                    );
                    continue;
                }
            };
            let (tenant_id, is_custom_oidc_only) = match std_opt {
                Some(std_t) => (std_t, false),
                None => {
                    let aux_opt = match extract_aux_oidc_tenant(raw_span, oidc_col.as_deref()) {
                        Ok(opt) => opt,
                        Err(e) => {
                            self.enqueue_dropped_records
                                .fetch_add(1, AtomicOrdering::Relaxed);
                            self.registry.record_violation(
                                GeoOperation::Write,
                                &raw_span.tenant_scope().trim().to_ascii_lowercase(),
                                None,
                                &self.local_region,
                                "InvalidTenant",
                                &e.to_string(),
                            );
                            continue;
                        }
                    };
                    match aux_opt {
                        Some(t) => (t, true),
                        None => {
                            if allow_unscoped {
                                (DEFAULT_UNSCOPED_WAN_TENANT.to_string(), false)
                            } else {
                                self.enqueue_dropped_records
                                    .fetch_add(1, AtomicOrdering::Relaxed);
                                continue;
                            }
                        }
                    }
                }
            };
            if self
                .registry
                .authorize_write(&tenant_id, &self.local_region)
                .is_err()
            {
                self.enqueue_dropped_records
                    .fetch_add(1, AtomicOrdering::Relaxed);
                continue;
            }
            if collect_aux_oidc_candidates(raw_span, oidc_col.as_deref())
                .into_iter()
                .any(|aux_t| {
                    aux_t != tenant_id
                        && self
                            .registry
                            .check_explicit_write_denial(&aux_t, &self.local_region)
                })
            {
                self.enqueue_dropped_records
                    .fetch_add(1, AtomicOrdering::Relaxed);
                continue;
            }
            let stored_ver = raw_span.lww_version();
            let mut span = raw_span.clone();
            span.attributes.remove(ATTR_GEO_TENANT_COL);
            span.attributes.remove(ATTR_WAN_TENANT_PROVENANCE);
            if is_custom_oidc_only
                && let Some(custom_col) = custom_oidc_tenant_col_name(oidc_col.as_deref())
            {
                span.attributes.insert(
                    ATTR_GEO_TENANT_COL.into(),
                    JsonValue::String(custom_col.to_string()),
                );
            }
            if span.trace_id.is_zero() {
                span.trace_id = TraceId::new_random();
            }
            if span.span_id.is_zero() {
                span.span_id = SpanId::new_random();
            }
            if span.start_ns == 0 {
                span.start_ns = now_unix_nanos();
            }
            let lsn = next_lsn;
            let hlc_ts = staged_hlc.tick();
            staged_vc.observe(&self.local_region, lsn);
            let stamp = LwwStamp {
                hlc_ts_ns: hlc_ts.physical_ns,
                hlc_logical: hlc_ts.logical,
                region_id: self.local_region.clone(),
                lsn,
                // The receiver keeps or strips the delete marker from this flag, so a local
                // tombstone must travel as one.
                is_deleted: span.is_lww_deleted(),
            };
            apply_geo_attrs_to_span(&mut span, &stamp);
            let record = WanWalRecord {
                lsn,
                tenant_id,
                stamp,
                vector_clock: staged_vc.clone(),
                op: WanRecordOp::SpanUpsert {
                    span: Box::new(span),
                },
            };
            // No stored stamp is read back here: a fresh tick is above every stamp this node
            // has observed (received stamps advance the clock), so it wins against any entry.
            let _ = resolve_and_prepare_span_staged(
                &st.conflict_table,
                &mut staged_conflicts,
                &mut staged_stats,
                &record,
            )?;
            // Preserve the local storage `_version` so a later winning peer record always
            // derives a strictly higher storage version even if the local client supplied a
            // version ahead of the node's HLC clock.
            let ckey = record.conflict_key();
            if let Some(entry) = staged_conflicts.get_mut(&ckey) {
                entry.local_db_version = entry
                    .local_db_version
                    .max(stored_ver)
                    .min(i64::MAX as u64);
            }
            next_lsn = next_lsn.saturating_add(1);
            if queue {
                records.push(record);
            }
        }
        let append_err = if !records.is_empty() {
            st.log.append(&records).err()
        } else {
            None
        };
        st.hlc = staged_hlc;
        st.vector_clock = staged_vc;
        st.next_local_lsn = next_lsn;
        st.conflict_stats = staged_stats;
        for (k, v) in staged_conflicts {
            st.conflict_table.insert(k, v);
        }
        self.bound_conflict_table(st);
        if let Some(err) = append_err {
            let msg = format!(
                "outbound batch of {} committed local span(s) could not be queued; peers may miss them: {err}",
                records.len()
            );
            for p in st.peers.values_mut() {
                p.last_error = Some(msg.clone());
            }
            return Err(err);
        }
        if !records.is_empty() {
            release_outbound_log(st, self.max_retained_bytes);
        }
        Ok(records.len())
    }

    /// When span entries were evicted from the conflict table and `rec`'s key is missing,
    /// re-read the winning stamp stored on the span (its `_geo_*` attributes) into `staged`.
    fn hydrate_span_conflict_entry(
        &self,
        st: &WanStreamState,
        staged: &mut HashMap<ConflictKey, ResolvedEntry>,
        rec: &WanWalRecord,
    ) {
        if st.conflict_evictions == 0 && !rec.stamp.is_deleted {
            return;
        }
        let key = rec.conflict_key();
        if matches!(key, ConflictKey::TableRow { .. })
            || staged.contains_key(&key)
            || st.conflict_table.contains_key(&key)
        {
            return;
        }
        let trace_id = match &key {
            ConflictKey::Span { trace_id, .. } => *trace_id,
            ConflictKey::ScopedSpan { key: k, .. } => k.trace_id,
            ConflictKey::TableRow { .. } => return,
        };
        let Ok(spans) = self.db.get_trace_spans(&trace_id) else {
            return;
        };
        for sp in &spans {
            let matches_key = match &key {
                ConflictKey::Span { span_id, .. } => {
                    sp.span_id == *span_id
                        && sp.rls_tenant_scope().is_none()
                        && sp.raw_span_id().is_none()
                }
                ConflictKey::ScopedSpan { key: k, .. } => sp.lww_key() == *k,
                ConflictKey::TableRow { .. } => false,
            };
            if !matches_key {
                continue;
            }
            if let Some(stamp) = stored_span_stamp(sp) {
                let local_db_version = sp
                    .attributes
                    .get("_version")
                    .and_then(|v| v.as_u64())
                    .unwrap_or_else(|| derive_durable_db_version(&stamp));
                staged.insert(
                    key,
                    ResolvedEntry {
                        stamp,
                        local_db_version,
                    },
                );
            }
            return;
        }
    }

    /// Keep the conflict table within its cap by evicting the entries whose stamp can be read
    /// back from storage: live spans applied from a peer, which are stored with their `_geo_*`
    /// stamp. Table-row entries hold state that exists nowhere else, a local change queued from
    /// the engine is stored without the stamp, and a deleted span is not returned by reads, so
    /// those entries are never evicted and can keep the table above the cap.
    fn bound_conflict_table(&self, st: &mut WanStreamState) {
        let len = st.conflict_table.len();
        if len <= self.max_conflict_entries || len <= st.conflict_rescan_at {
            return;
        }
        let target = self.max_conflict_entries - self.max_conflict_entries / 10;
        let excess = len.saturating_sub(target);
        let local = &self.local_region;
        let victims: Vec<ConflictKey> = st
            .conflict_table
            .iter()
            .filter(|(k, e)| {
                !matches!(k, ConflictKey::TableRow { .. })
                    && !e.stamp.is_deleted
                    && e.stamp.region_id != *local
            })
            .take(excess)
            .map(|(k, _)| k.clone())
            .collect();
        st.conflict_evictions = st.conflict_evictions.saturating_add(victims.len() as u64);
        for k in victims {
            st.conflict_table.remove(&k);
        }
        // When kept entries hold the table above the cap, scan again only after it grew by a
        // tenth, so the scan cost stays proportional to the growth.
        let left = st.conflict_table.len();
        st.conflict_rescan_at = if left > self.max_conflict_entries {
            left.saturating_add(left / 10)
        } else {
            0
        };
    }

    pub fn db(&self) -> &Arc<TrajectDb> {
        &self.db
    }

    pub fn registry(&self) -> &Arc<GeoResidencyRegistry> {
        &self.registry
    }

    pub fn hmac_secret(&self) -> Option<[u8; 32]> {
        self.hmac_secret
    }

    pub fn require_hmac(&self) -> bool {
        self.require_hmac
    }

    /// Register a remote peer region for residency-filtered outbound WAN shipping.
    ///
    /// With a durable outbound log, a peer that has a persisted cursor resumes from it: its
    /// unacknowledged batches are rebuilt from the same log ranges under the same batch numbers,
    /// so a batch number never carries different records. A peer without a cursor starts at the
    /// oldest retained record. A peer whose unacknowledged records are no longer in the log is
    /// marked as needing a full resync. Any other failure to rebuild them (an I/O error, for
    /// example) is returned and leaves the peer unregistered and its cursor unchanged.
    pub fn register_peer(&self, peer_region: RegionId) -> Result<()> {
        if peer_region == self.local_region {
            return Err(DbError::InvalidArgument(
                "cannot register local_region as its own WAN peer".into(),
            ));
        }
        let mut st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if st.peers.contains_key(&peer_region) {
            return Ok(());
        }
        let durable = st.log.is_durable();
        let persisted = if durable {
            st.checkpoints.outbound_cursor(&peer_region)
        } else {
            None
        };
        let held = match &self.held_location {
            Some(loc) => {
                let kr = self
                    .held_key_ring
                    .lock()
                    .ok()
                    .and_then(|g| g.clone());
                HeldRecordStore::open(
                    loc.path_for_peer(&peer_region),
                    kr,
                    self.max_held_records,
                    self.max_held_bytes,
                )?
            }
            None => HeldRecordStore::in_memory(self.max_held_records, self.max_held_bytes),
        };
        let mut p = PeerOutboundState::starting_at(st.log.first_seq(), st.log.first_offset(), held);
        let mut dirty = false;
        if let Some(c) = persisted {
            p.next_batch_seq = c.next_batch_seq.max(1);
            p.acked_seq = c.acked_seq;
            p.acked_offset = c.acked_offset;
            p.scan_seq = c.acked_seq.saturating_add(1);
            p.scan_offset = c.acked_offset;
            if c.needs_resync {
                p.needs_resync = true;
                p.needs_resync_since_ns = now_unix_nanos().max(1);
                p.resync_reason = c.resync_reason.clone();
                p.last_error = c.resync_reason.clone();
            } else if let Err(reason) = self.restore_inflight(&mut st, &mut p, &c)? {
                p.mark_needs_resync(reason);
                dirty = true;
            }
        }
        if dirty
            && let Err(e) = st.checkpoints.put_outbound_cursor(p.cursor(&peer_region))
        {
            eprintln!("[trajectdb] WAN peer '{peer_region}' needs a full resync but the cursor could not be persisted: {e}");
        }
        st.peers.insert(peer_region, p);
        Ok(())
    }

    /// Re-inspect held-back records against the current residency registry after policies or
    /// `default_deny_unregistered` are synced on startup (e.g. dropping any entry whose tenant
    /// was explicitly pinned locally). O(1) when policy generation has not changed or no held
    /// tenant's decision changed.
    pub(crate) fn refresh_held_unregistered_state(&self) {
        let Ok(mut st) = self.state.lock() else {
            return;
        };
        let cur_gen = self.registry.policy_generation();
        let cur_unscoped = self.unscoped_spans_allowed();
        let peers: Vec<RegionId> = st.peers.keys().cloned().collect();
        for peer in peers {
            let needs_scan = {
                let Some(p) = st.peers.get(&peer).filter(|p| !p.needs_resync) else {
                    continue;
                };
                if !p.held.has_records() {
                    continue;
                }
                if p.last_held_eval_gen == cur_gen && p.last_held_eval_unscoped == cur_unscoped {
                    continue;
                }
                let unreg_changed = p.held.unreg_tenant_counts.keys().any(|t| {
                    self.registry
                        .check_replicate_decision(t, &self.local_region, &peer, true)
                        == ReplicationDecision::DeniedByPolicy
                });
                let ext_changed = p.held.extended_count > 0 && cur_unscoped != p.last_held_eval_unscoped;
                unreg_changed || ext_changed
            };
            if !needs_scan {
                continue;
            }
            let entries = match st.peers.get_mut(&peer) {
                Some(p) => match p.held.read_all_entries() {
                    Ok(e) => e,
                    Err(_) => continue,
                },
                None => continue,
            };
            let mut kept = Vec::with_capacity(entries.len());
            let mut dropped_any = false;
            for (kind, rec) in entries {
                if self.check_record_replication_decision(&rec, &peer, true)
                    == ReplicationDecision::DeniedByPolicy
                {
                    dropped_any = true;
                } else {
                    kept.push((kind, rec));
                }
            }
            if dropped_any
                && let Some(p) = st.peers.get_mut(&peer)
            {
                let _ = p.held.replace_retained(kept);
            }
        }
    }

    fn unscoped_spans_allowed(&self) -> bool {
        !self.registry.default_deny_unregistered()
            && !self.registry.has_policies()
            && !self.db.geo_residency_enforcement_active()
    }

    /// Side-effect-free replication residency decision for one outbound record.
    /// Standard tenant attributes (`project_id | tenant_id | org_id | workspace_id`) are always
    /// authoritative for `rec.tenant_id` (matching v1.12.0). A configured custom OIDC column is
    /// additionally checked for explicit policy denials so both directions always enforce a
    /// sovereign pin, while an unregistered custom column never strips an already-authorized
    /// registered standard tenant after an OIDC configuration change.
    fn check_record_replication_decision(
        &self,
        rec: &WanWalRecord,
        peer: &RegionId,
        transport_is_tls: bool,
    ) -> ReplicationDecision {
        if let WanRecordOp::SpanUpsert { span } = &rec.op {
            let oidc_col = self.db.configured_oidc_tenant_col();
            match extract_optional_std_span_tenant(span) {
                Ok(Some(std_tenant)) => {
                    if std_tenant != rec.tenant_id {
                        return ReplicationDecision::DeniedByPolicy;
                    }
                    for aux_tenant in collect_aux_oidc_candidates(span, oidc_col.as_deref()) {
                        if aux_tenant != std_tenant
                            && self.registry.check_explicit_policy_denial(
                                &aux_tenant,
                                &self.local_region,
                                peer,
                                transport_is_tls,
                            )
                        {
                            return ReplicationDecision::DeniedByPolicy;
                        }
                    }
                    return self.registry.check_replicate_decision(
                        &std_tenant,
                        &self.local_region,
                        peer,
                        transport_is_tls,
                    );
                }
                Ok(None) => {
                    if rec.tenant_id == DEFAULT_UNSCOPED_WAN_TENANT {
                        if !self.unscoped_spans_allowed() {
                            return ReplicationDecision::DeniedByPolicy;
                        }
                        for aux_tenant in collect_aux_oidc_candidates(span, oidc_col.as_deref()) {
                            if self.registry.check_explicit_policy_denial(
                                &aux_tenant,
                                &self.local_region,
                                peer,
                                transport_is_tls,
                            ) {
                                return ReplicationDecision::DeniedByPolicy;
                            }
                        }
                        return self.registry.check_replicate_decision(
                            &rec.tenant_id,
                            &self.local_region,
                            peer,
                            transport_is_tls,
                        );
                    }
                    // Extended-tenant record (`user_id`-fallback or custom OIDC column only).
                    for aux_tenant in collect_aux_oidc_candidates(span, oidc_col.as_deref()) {
                        if aux_tenant != rec.tenant_id
                            && self.registry.check_explicit_policy_denial(
                                &aux_tenant,
                                &self.local_region,
                                peer,
                                transport_is_tls,
                            )
                        {
                            return ReplicationDecision::DeniedByPolicy;
                        }
                    }
                    let aux_matches = matches!(
                        extract_aux_oidc_tenant(span, oidc_col.as_deref()),
                        Ok(Some(ref aux_tenant)) if aux_tenant == &rec.tenant_id
                    );
                    let user_id_matches = !span.user_id.trim().is_empty()
                        && validate_tenant_id(&span.user_id).ok().as_deref()
                            == Some(rec.tenant_id.as_str());
                    let wire_col_matches = wire_declared_custom_oidc_col(span).is_some_and(|col| {
                        matches!(
                            extract_aux_oidc_tenant(span, Some(col)),
                            Ok(Some(ref wt)) if wt == &rec.tenant_id
                        )
                    });
                    if !aux_matches && !user_id_matches && !wire_col_matches {
                        return ReplicationDecision::DeniedByPolicy;
                    }
                    return self.registry.check_replicate_decision(
                        &rec.tenant_id,
                        &self.local_region,
                        peer,
                        transport_is_tls,
                    );
                }
                Err(_) => {
                    // Conflicting or invalid standard tenant attributes MUST be dropped permanently.
                    return ReplicationDecision::DeniedByPolicy;
                }
            }
        }
        self.registry.check_replicate_decision(
            &rec.tenant_id,
            &self.local_region,
            peer,
            transport_is_tls,
        )
    }

    /// Record a violation audit event for a record denied by `check_record_replication_decision`.
    fn audit_record_replication_denial(
        &self,
        rec: &WanWalRecord,
        peer: &RegionId,
        transport_is_tls: bool,
    ) {
        if self
            .registry
            .authorize_replicate_with_transport_inner(
                &rec.tenant_id,
                &self.local_region,
                peer,
                transport_is_tls,
                false,
            )
            .is_ok()
        {
            // Denial came from span-level tenant conflict / unscoped span restriction.
            self.registry.record_violation_inner(
                GeoOperation::Replicate,
                &rec.tenant_id,
                Some(self.local_region.clone()),
                peer,
                "SpanTenantResidencyFence",
                "outbound SpanUpsert denied by span tenant / custom OIDC residency fence",
                false,
            );
        }
    }

    /// Rebuild the unacknowledged batches of a persisted cursor. Returns `Ok(Err(reason))` when
    /// the log provably no longer holds what the peer still needs (its range starts before the
    /// oldest retained record, runs past the newest, or reads back short), and `Err` for any
    /// other failure, which is no reason to give up on the peer.
    fn restore_inflight(
        &self,
        st: &mut WanStreamState,
        p: &mut PeerOutboundState,
        c: &OutboundCursor,
    ) -> Result<std::result::Result<(), String>> {
        let (first, next) = (st.log.first_seq(), st.log.next_seq());
        let resume = c.acked_seq.saturating_add(1);
        if resume < first || resume > next {
            return Ok(Err(format!(
                "the outbound log holds sequences {first}..{next} but the peer resumes at {resume}; rebuild it from a full copy"
            )));
        }
        let now_ns = now_unix_nanos().max(1);
        let mut expected = resume;
        for b in &c.inflight {
            if b.start_seq != expected || b.end_seq < b.start_seq || b.end_seq >= next {
                return Ok(Err(format!(
                    "in-flight batch {} covers sequences {}..={} outside the outbound log; rebuild the peer from a full copy",
                    b.batch_seq, b.start_seq, b.end_seq
                )));
            }
            let count = usize::try_from(b.end_seq - b.start_seq + 1).unwrap_or(usize::MAX);
            let entries = st.log.read_from(b.start_seq, count)?;
            if entries.len() != count {
                return Ok(Err(format!(
                    "in-flight batch {} is incomplete in the outbound log",
                    b.batch_seq
                )));
            }
            // Not filtered here: peers can be registered before the residency policies are
            // loaded. `revalidate_pending_head` strips every forbidden record right before the
            // batch is sent. The scan bounds each range by all the records it covers, so the
            // unfiltered batch fits one frame. Scrubbed placeholders never leave the node.
            let records: Vec<WanWalRecord> = entries
                .into_iter()
                .map(|e| e.record)
                .filter(|r| !matches!(r.op, WanRecordOp::Skipped))
                .collect();
            let batch = self.encode_batch(&c.peer_region, b.batch_seq, &records, now_ns)?;
            p.pending_queue.push_back(batch);
            p.inflight.push_back(b.clone());
            p.scan_seq = b.end_seq + 1;
            p.scan_offset = b.end_offset;
            expected = b.end_seq + 1;
        }
        p.next_batch_seq = p
            .next_batch_seq
            .max(c.inflight.iter().map(|b| b.batch_seq + 1).max().unwrap_or(1));
        Ok(Ok(()))
    }

    /// Encode `records` (possibly none) as one `TWAN01` batch for `peer`.
    fn encode_batch(
        &self,
        peer: &RegionId,
        batch_seq: u64,
        records: &[WanWalRecord],
        created_ns: u64,
    ) -> Result<QueuedWanBatch> {
        self.encode_batch_with_flags(peer, batch_seq, records, created_ns, None)
    }

    fn encode_deferred_batch(
        &self,
        peer: &RegionId,
        deferred_seq: u64,
        records: &[WanWalRecord],
        created_ns: u64,
    ) -> Result<QueuedWanBatch> {
        self.encode_batch_with_flags(peer, 0, records, created_ns, Some(deferred_seq))
    }

    fn encode_batch_with_flags(
        &self,
        peer: &RegionId,
        batch_seq: u64,
        records: &[WanWalRecord],
        created_ns: u64,
        deferred_seq: Option<u64>,
    ) -> Result<QueuedWanBatch> {
        let min_lsn = records.first().map(|r| r.lsn).unwrap_or(0);
        let max_lsn = records.last().map(|r| r.lsn).unwrap_or(0);
        let raw_payload = serialize_wal_batch_payload_with_flags(records, deferred_seq);
        let meta = WanFrameMeta {
            msg_type: WanFrameType::WalBatch,
            source_region: self.local_region.clone(),
            target_region: peer.clone(),
            batch_seq,
            min_lsn,
            max_lsn,
            timestamp_ns: created_ns,
        };
        let (wire_frame, raw_len, comp_len) = encode_wan_frame(
            &meta,
            &raw_payload,
            self.compression,
            self.hmac_secret.as_ref(),
        )?;
        Ok(QueuedWanBatch {
            target_region: peer.clone(),
            batch_seq,
            min_lsn,
            max_lsn,
            created_ns,
            record_count: records.len() as u64,
            raw_bytes: raw_len as u64,
            compressed_bytes: comp_len as u64,
            wire_frame,
        })
    }

    /// Persist `peer`'s outbound cursor when the outbound log is durable.
    fn persist_outbound_cursor(&self, st: &mut WanStreamState, peer: &RegionId) -> Result<()> {
        if !st.log.is_durable() {
            return Ok(());
        }
        let Some(cursor) = st.peers.get(peer).map(|p| p.cursor(peer)) else {
            return Ok(());
        };
        st.checkpoints.put_outbound_cursor(cursor)
    }

    /// The outbound cursor of `peer` as currently held in memory.
    pub fn outbound_cursor(&self, peer: &RegionId) -> Result<Option<OutboundCursor>> {
        let st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(st.peers.get(peer).map(|p| p.cursor(peer)))
    }

    /// Resume incremental shipping to `peer` from the current end of the outbound log. Call it
    /// only after the peer was rebuilt from a full copy of the data it is authorized to hold:
    /// records written before this call are never sent to it. Batch numbers keep increasing.
    pub fn reset_peer_after_rebuild(&self, peer: &RegionId) -> Result<()> {
        let mut st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let (next, end) = (st.log.next_seq(), st.log.end_offset());
        let p = st
            .peers
            .get_mut(peer)
            .ok_or_else(|| DbError::NotFound(format!("WAN peer '{peer}' not registered")))?;
        p.needs_resync = false;
        p.needs_resync_since_ns = 0;
        p.resync_reason = None;
        p.last_error = None;
        p.pending_queue.clear();
        p.inflight.clear();
        p.held.clear()?;
        p.last_held_eval_gen = 0;
        p.last_held_eval_unscoped = false;
        p.deferred_by_tenant.clear();
        p.scan_seq = next;
        p.scan_offset = end;
        p.acked_seq = next.saturating_sub(1);
        p.acked_offset = end;
        self.persist_outbound_cursor(&mut st, peer)?;
        release_outbound_log(&mut st, self.max_retained_bytes);
        Ok(())
    }

    /// Hold the stream state across a TDE transition, so the outbound log is sealed in the same
    /// step as the database's other stores and no record is queued in between. Take it before
    /// any engine lock: the stream applies peer records through the engine while it holds this
    /// state.
    pub fn begin_key_ring_install(&self) -> Result<WanKeyRingInstall<'_>> {
        let st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(WanKeyRingInstall { stream: self, st })
    }

    /// The reason `peer` needs a full resync, or `None` while it is streaming.
    pub fn peer_resync_reason(&self, peer: &RegionId) -> Result<Option<String>> {
        let st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(st.peers.get(peer).and_then(|p| {
            p.needs_resync.then(|| {
                p.resync_reason
                    .clone()
                    .unwrap_or_else(|| "outbound records it needed are gone".to_string())
            })
        }))
    }

    /// `(oldest retained sequence, next sequence, retained bytes)` of the outbound log.
    pub fn outbound_log_stats(&self) -> Result<(u64, u64, u64)> {
        let st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok((
            st.log.first_seq(),
            st.log.next_seq(),
            st.log.retained_bytes(),
        ))
    }

    /// Filter a slice of WAL records for `target_peer` using the residency registry.
    /// Returns `(authorized_records, filtered_out_count)`. Zero unauthorized tenant rows survive.
    pub fn filter_records_for_peer(
        &self,
        records: &[WanWalRecord],
        target_peer: &RegionId,
        transport_is_tls: bool,
    ) -> (Vec<WanWalRecord>, usize) {
        let mut allowed = Vec::new();
        let mut blocked = 0usize;
        for rec in records {
            if self
                .registry
                .authorize_replicate_with_transport_inner(
                    &rec.tenant_id,
                    &self.local_region,
                    target_peer,
                    transport_is_tls,
                    false,
                )
                .is_ok()
            {
                allowed.push(rec.clone());
            } else {
                blocked += 1;
            }
        }
        if blocked > 0 {
            let _ = self.registry.save();
        }
        (allowed, blocked)
    }

    /// Perform a residency-fenced local span write, stamping HLC + LWW metadata, persisting into
    /// local `TrajectDb`, and appending to the outbound WAN replication WAL.
    pub fn local_write_span(
        &self,
        mut span: Span,
        explicit_hlc_ts_ns: Option<u64>,
    ) -> Result<(LwwStamp, WanWalRecord)> {
        if let Some(ts) = explicit_hlc_ts_ns
            && ts > i64::MAX as u64
        {
            return Err(DbError::InvalidArgument(format!(
                "explicit_hlc_ts_ns {ts} exceeds i64::MAX"
            )));
        }
        let oidc_col = self.db.configured_oidc_tenant_col();
        let std_opt = match extract_optional_std_span_tenant(&span) {
            Ok(opt) => opt,
            Err(e) => {
                self.registry.record_violation(
                    GeoOperation::Write,
                    &span.tenant_scope().trim().to_ascii_lowercase(),
                    None,
                    &self.local_region,
                    "InvalidTenant",
                    &e.to_string(),
                );
                return Err(e);
            }
        };
        let (tenant_id, is_custom_oidc_only) = match std_opt {
            Some(std_t) => (std_t, false),
            None => {
                let aux_opt = match extract_aux_oidc_tenant(&span, oidc_col.as_deref()) {
                    Ok(opt) => opt,
                    Err(e) => {
                        self.registry.record_violation(
                            GeoOperation::Write,
                            &span.tenant_scope().trim().to_ascii_lowercase(),
                            None,
                            &self.local_region,
                            "InvalidTenant",
                            &e.to_string(),
                        );
                        return Err(e);
                    }
                };
                match aux_opt {
                    Some(t) => (t, true),
                    None => {
                        let e = DbError::PermissionDenied(
                            "geo_residency_violation: span missing required tenant scope attribute"
                                .into(),
                        );
                        self.registry.record_violation(
                            GeoOperation::Write,
                            "",
                            None,
                            &self.local_region,
                            "InvalidTenant",
                            &e.to_string(),
                        );
                        return Err(e);
                    }
                }
            }
        };
        self.registry
            .authorize_write(&tenant_id, &self.local_region)?;
        for aux_t in collect_aux_oidc_candidates(&span, oidc_col.as_deref()) {
            if aux_t != tenant_id
                && self
                    .registry
                    .check_explicit_write_denial(&aux_t, &self.local_region)
            {
                self.registry
                    .authorize_write(&aux_t, &self.local_region)?;
            }
        }

        span.attributes.remove(ATTR_GEO_TENANT_COL);
        span.attributes.remove(ATTR_WAN_TENANT_PROVENANCE);
        if is_custom_oidc_only
            && let Some(custom_col) = custom_oidc_tenant_col_name(oidc_col.as_deref())
        {
            span.attributes.insert(
                ATTR_GEO_TENANT_COL.into(),
                JsonValue::String(custom_col.to_string()),
            );
        }

        if span.trace_id.is_zero() {
            span.trace_id = TraceId::new_random();
        }
        if span.span_id.is_zero() {
            span.span_id = SpanId::new_random();
        }
        if span.start_ns == 0 {
            span.start_ns = now_unix_nanos();
        }

        let mut st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if let Err(e) = self.drain_staged_events_locked(&mut st) {
            eprintln!(
                "[trajectdb] WAN staged local span drain error before local_write_span: {e}"
            );
        }
        let lsn = st.next_local_lsn;
        let mut staged_hlc = st.hlc.clone();
        let hlc_ts = match explicit_hlc_ts_ns {
            Some(ts) => {
                // Deterministic explicit timestamp for active-active tie testing while keeping HLC monotonic.
                let cur = staged_hlc.current();
                if ts > cur.physical_ns {
                    staged_hlc.tick_at(ts)
                } else {
                    HlcTimestamp::new(ts, 0)
                }
            }
            None => staged_hlc.tick(),
        };
        let mut staged_vc = st.vector_clock.clone();
        staged_vc.observe(&self.local_region, lsn);
        let stamp = LwwStamp {
            hlc_ts_ns: hlc_ts.physical_ns,
            hlc_logical: hlc_ts.logical,
            region_id: self.local_region.clone(),
            lsn,
            is_deleted: span.is_lww_deleted(),
        };
        let vc_snap = staged_vc.clone();

        // Stamp canonical geo metadata onto the span before applying through conflict resolver.
        apply_geo_attrs_to_span(&mut span, &stamp);
        let record = WanWalRecord {
            lsn,
            tenant_id,
            stamp: stamp.clone(),
            vector_clock: vc_snap,
            op: WanRecordOp::SpanUpsert {
                span: Box::new(span),
            },
        };

        // Stage LWW resolution and commit to `st` ONLY AFTER `ingest_spans_lww` succeeds!
        let mut staged_conflicts = HashMap::new();
        let mut staged_stats = st.conflict_stats.clone();
        // A fresh tick is above every stamp this node has observed, so only an explicit
        // timestamp can lose to an evicted entry and needs the stamp stored on the span.
        if explicit_hlc_ts_ns.is_some() {
            self.hydrate_span_conflict_entry(&st, &mut staged_conflicts, &record);
        }
        let db_span = resolve_and_prepare_span_staged(
            &st.conflict_table,
            &mut staged_conflicts,
            &mut staged_stats,
            &record,
        )?;
        let committed = db_span.is_some();
        if let Some(sp_to_ingest) = db_span {
            // This record is queued below; the engine must not queue it a second time.
            let _no_feed = WanFeedSuppressGuard::new();
            self.db.ingest_spans_lww_trusted(vec![sp_to_ingest])?;
        }
        append_local_record_after_commit(&mut st, &record, committed)?;
        st.next_local_lsn = st.next_local_lsn.saturating_add(1);
        st.hlc = staged_hlc;
        st.vector_clock = staged_vc;
        st.conflict_stats = staged_stats;
        for (k, v) in staged_conflicts {
            st.conflict_table.insert(k, v);
        }
        self.bound_conflict_table(&mut st);
        release_outbound_log(&mut st, self.max_retained_bytes);
        Ok((stamp, record))
    }

    /// Perform a residency-fenced local span delete tombstone (`is_deleted = true`) and replicate.
    pub fn local_delete_span(
        &self,
        tenant_id: &str,
        trace_id: TraceId,
        span_id: SpanId,
        explicit_hlc_ts_ns: Option<u64>,
    ) -> Result<(LwwStamp, WanWalRecord)> {
        if let Some(ts) = explicit_hlc_ts_ns
            && ts > i64::MAX as u64
        {
            return Err(DbError::InvalidArgument(format!(
                "explicit_hlc_ts_ns {ts} exceeds i64::MAX"
            )));
        }
        self.registry
            .authorize_write(tenant_id, &self.local_region)?;
        let canonical_tenant = validate_tenant_id(tenant_id)?;
        let mut st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if let Err(e) = self.drain_staged_events_locked(&mut st) {
            eprintln!(
                "[trajectdb] WAN staged local span drain error before local_delete_span: {e}"
            );
        }
        let lsn = st.next_local_lsn;
        let mut staged_hlc = st.hlc.clone();
        let hlc_ts = match explicit_hlc_ts_ns {
            Some(ts) => {
                if ts > staged_hlc.current().physical_ns {
                    staged_hlc.tick_at(ts)
                } else {
                    HlcTimestamp::new(ts, 0)
                }
            }
            None => staged_hlc.tick(),
        };
        let mut staged_vc = st.vector_clock.clone();
        staged_vc.observe(&self.local_region, lsn);
        let stamp = LwwStamp {
            hlc_ts_ns: hlc_ts.physical_ns,
            hlc_logical: hlc_ts.logical,
            region_id: self.local_region.clone(),
            lsn,
            is_deleted: true,
        };
        let record = WanWalRecord {
            lsn,
            tenant_id: canonical_tenant,
            stamp: stamp.clone(),
            vector_clock: staged_vc.clone(),
            op: WanRecordOp::SpanDelete { trace_id, span_id },
        };
        let mut staged_conflicts = HashMap::new();
        let mut staged_stats = st.conflict_stats.clone();
        if explicit_hlc_ts_ns.is_some() {
            self.hydrate_span_conflict_entry(&st, &mut staged_conflicts, &record);
        }
        let mut committed = false;
        if let Some(tombstone) = resolve_and_prepare_span_staged(
            &st.conflict_table,
            &mut staged_conflicts,
            &mut staged_stats,
            &record,
        )? {
            // This record is queued below; the engine must not queue it a second time.
            let _no_feed = WanFeedSuppressGuard::new();
            self.db.ingest_spans_lww_trusted(vec![tombstone])?;
            committed = true;
        }
        append_local_record_after_commit(&mut st, &record, committed)?;
        st.next_local_lsn = st.next_local_lsn.saturating_add(1);
        st.hlc = staged_hlc;
        st.vector_clock = staged_vc;
        st.conflict_stats = staged_stats;
        for (k, v) in staged_conflicts {
            st.conflict_table.insert(k, v);
        }
        self.bound_conflict_table(&mut st);
        release_outbound_log(&mut st, self.max_retained_bytes);
        Ok((stamp, record))
    }

    /// Perform a residency-fenced local `(table, pk)` row upsert for active-active convergence.
    pub fn local_write_table_row(
        &self,
        tenant_id: &str,
        table: &str,
        pk: &str,
        row: BTreeMap<String, JsonValue>,
        explicit_hlc_ts_ns: Option<u64>,
    ) -> Result<(LwwStamp, WanWalRecord)> {
        if let Some(ts) = explicit_hlc_ts_ns
            && ts > i64::MAX as u64
        {
            return Err(DbError::InvalidArgument(format!(
                "explicit_hlc_ts_ns {ts} exceeds i64::MAX"
            )));
        }
        self.registry
            .authorize_write(tenant_id, &self.local_region)?;
        let canonical_tenant = validate_tenant_id(tenant_id)?;
        let mut st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let lsn = st.next_local_lsn;
        st.next_local_lsn = st.next_local_lsn.saturating_add(1);
        let hlc_ts = match explicit_hlc_ts_ns {
            Some(ts) => {
                if ts > st.hlc.current().physical_ns {
                    st.hlc.tick_at(ts)
                } else {
                    HlcTimestamp::new(ts, 0)
                }
            }
            None => st.hlc.tick(),
        };
        st.vector_clock.observe(&self.local_region, lsn);
        let stamp = LwwStamp {
            hlc_ts_ns: hlc_ts.physical_ns,
            hlc_logical: hlc_ts.logical,
            region_id: self.local_region.clone(),
            lsn,
            is_deleted: false,
        };
        let record = WanWalRecord {
            lsn,
            tenant_id: canonical_tenant,
            stamp: stamp.clone(),
            vector_clock: st.vector_clock.clone(),
            op: WanRecordOp::TableRowUpsert {
                table: table.to_string(),
                pk: pk.to_string(),
                row,
            },
        };
        apply_table_row_record(&mut st, &record);
        st.log.append(std::slice::from_ref(&record))?;
        release_outbound_log(&mut st, self.max_retained_bytes);
        Ok((stamp, record))
    }

    /// Perform a residency-fenced local `(table, pk)` row delete tombstone.
    pub fn local_delete_table_row(
        &self,
        tenant_id: &str,
        table: &str,
        pk: &str,
        explicit_hlc_ts_ns: Option<u64>,
    ) -> Result<(LwwStamp, WanWalRecord)> {
        if let Some(ts) = explicit_hlc_ts_ns
            && ts > i64::MAX as u64
        {
            return Err(DbError::InvalidArgument(format!(
                "explicit_hlc_ts_ns {ts} exceeds i64::MAX"
            )));
        }
        self.registry
            .authorize_write(tenant_id, &self.local_region)?;
        let canonical_tenant = validate_tenant_id(tenant_id)?;
        let mut st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let lsn = st.next_local_lsn;
        st.next_local_lsn = st.next_local_lsn.saturating_add(1);
        let hlc_ts = match explicit_hlc_ts_ns {
            Some(ts) => {
                if ts > st.hlc.current().physical_ns {
                    st.hlc.tick_at(ts)
                } else {
                    HlcTimestamp::new(ts, 0)
                }
            }
            None => st.hlc.tick(),
        };
        st.vector_clock.observe(&self.local_region, lsn);
        let stamp = LwwStamp {
            hlc_ts_ns: hlc_ts.physical_ns,
            hlc_logical: hlc_ts.logical,
            region_id: self.local_region.clone(),
            lsn,
            is_deleted: true,
        };
        let record = WanWalRecord {
            lsn,
            tenant_id: canonical_tenant,
            stamp: stamp.clone(),
            vector_clock: st.vector_clock.clone(),
            op: WanRecordOp::TableRowDelete {
                table: table.to_string(),
                pk: pk.to_string(),
            },
        };
        apply_table_row_record(&mut st, &record);
        st.log.append(std::slice::from_ref(&record))?;
        release_outbound_log(&mut st, self.max_retained_bytes);
        Ok((stamp, record))
    }

    /// Read the converged active-active value of a replicated `(tenant, table, pk)` row.
    pub fn get_table_row(
        &self,
        tenant_id: &str,
        table: &str,
        pk: &str,
    ) -> Result<Option<BTreeMap<String, JsonValue>>> {
        let st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(st
            .table_rows
            .get(&(
                tenant_id.trim().to_ascii_lowercase(),
                table.to_string(),
                pk.to_string(),
            ))
            .cloned())
    }

    /// Scan new outbound WAL records for `peer_region`, strictly stripping EVERY record whose
    /// tenant `GeoResidencyPolicy` forbids `peer_region`, dynamically capping each batch's
    /// serialized payload size strictly below `MAX_WAN_FRAME_BYTES`, and enqueuing compressed
    /// `TWAN01` frames into the peer's bounded backpressure queue.
    ///
    /// Returns the number of newly enqueued `TWAN01` batches. A peer marked as needing a full
    /// resync gets no new batches. With a durable outbound log, the log range of every new
    /// batch is persisted before the batch can be sent.
    pub fn enqueue_batches_for_peer(
        &self,
        peer_region: &RegionId,
        transport_is_tls: bool,
    ) -> Result<usize> {
        let mut st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if !st.peers.contains_key(peer_region) {
            return Err(DbError::NotFound(format!(
                "WAN peer region '{peer_region}' is not registered"
            )));
        }
        self.drain_staged_events_locked(&mut st)?;
        let p0 = st.peers.get(peer_region).unwrap();
        if p0.needs_resync {
            return Ok(0);
        }
        // Restored if the new batch ranges cannot be persisted.
        let before = (
            p0.scan_seq,
            p0.scan_offset,
            p0.acked_seq,
            p0.acked_offset,
            p0.next_batch_seq,
            p0.pending_queue.len(),
            p0.inflight.len(),
            p0.inflight.back().cloned(),
        );

        let cur_policy_gen = self.registry.policy_generation();
        let cur_unscoped = self.unscoped_spans_allowed();
        let mut enqueued = 0usize;
        let mut any_violation_audit = false;
        let mut cursor_dirty = false;
        let result: Result<usize> = (|| {
            // Phase 1: Re-evaluate held-back records ONLY when the residency policy generation,
            // unscoped-span mode, or peer extended-tenant capability changed (O(1) with zero disk
            // reads on steady-state ticks). Newly-allowed records are appended back to the tail of
            // `WanOutboundLog` so `TWNC01` in-flight ranges stay strictly contiguous for v1.12.0
            // rollback.
            let should_eval_held = {
                let p = st.peers.get(peer_region).unwrap();
                if !p.held.has_records() || p.pending_queue.len() >= self.max_pending_batches {
                    false
                } else if p.force_held_eval
                    || (p.peer_supports_extended_tenants && p.held.extended_count > 0)
                {
                    true
                } else if p.last_held_eval_gen != cur_policy_gen
                    || p.last_held_eval_unscoped != cur_unscoped
                {
                    let unreg_changed = p.held.unreg_tenant_counts.keys().any(|t| {
                        self.registry.check_replicate_decision(
                            t,
                            &self.local_region,
                            peer_region,
                            transport_is_tls,
                        ) != ReplicationDecision::DeniedUnregistered
                    });
                    let ext_changed =
                        p.held.extended_count > 0 && cur_unscoped != p.last_held_eval_unscoped;
                    unreg_changed || ext_changed
                } else {
                    false
                }
            };
            if should_eval_held {
                let peer_ext_ok = st
                    .peers
                    .get(peer_region)
                    .unwrap()
                    .peer_supports_extended_tenants;
                let held_entries = st
                    .peers
                    .get_mut(peer_region)
                    .unwrap()
                    .held
                    .read_all_entries()?;
                let mut released: Vec<WanWalRecord> = Vec::new();
                let mut kept: Vec<(HeldKind, WanWalRecord)> = Vec::new();
                let mut dropped_any = false;
                let mut kind_changed = false;
                for (kind, rec) in held_entries {
                    let is_ext = matches!(&rec.op, WanRecordOp::SpanUpsert { span } if span_requires_extended_tenant_wire(span));
                    match self.check_record_replication_decision(
                        &rec,
                        peer_region,
                        transport_is_tls,
                    ) {
                        ReplicationDecision::Allowed => {
                            if is_ext && !peer_ext_ok {
                                if kind != HeldKind::ExtendedTenantDeferred {
                                    kind_changed = true;
                                }
                                kept.push((HeldKind::ExtendedTenantDeferred, rec));
                            } else {
                                released.push(rec);
                            }
                        }
                        ReplicationDecision::DeniedByPolicy => {
                            dropped_any = true;
                        }
                        ReplicationDecision::DeniedUnregistered => {
                            if kind != HeldKind::Unregistered {
                                kind_changed = true;
                            }
                            kept.push((HeldKind::Unregistered, rec));
                        }
                    }
                }
                if !released.is_empty() {
                    // Append to the durable outbound log FIRST so crash recovery never loses a
                    // released record (LWW deduplicates if crash occurs before replacing held).
                    st.log.append(&released)?;
                    let p = st.peers.get_mut(peer_region).unwrap();
                    p.held.replace_retained(kept)?;
                    p.last_held_eval_gen = cur_policy_gen;
                    p.last_held_eval_unscoped = cur_unscoped;
                    p.force_held_eval = false;
                } else if dropped_any || kind_changed {
                    let p = st.peers.get_mut(peer_region).unwrap();
                    p.held.replace_retained(kept)?;
                    p.last_held_eval_gen = cur_policy_gen;
                    p.last_held_eval_unscoped = cur_unscoped;
                    p.force_held_eval = false;
                } else {
                    let p = st.peers.get_mut(peer_region).unwrap();
                    p.last_held_eval_gen = cur_policy_gen;
                    p.last_held_eval_unscoped = cur_unscoped;
                    p.force_held_eval = false;
                }
            } else {
                let p = st.peers.get_mut(peer_region).unwrap();
                if p.last_held_eval_gen != cur_policy_gen
                    || p.last_held_eval_unscoped != cur_unscoped
                {
                    p.last_held_eval_gen = cur_policy_gen;
                    p.last_held_eval_unscoped = cur_unscoped;
                }
            }

            // Phase 2: Scan new entries from `scan_seq`. Unregistered-tenant records and
            // extended-tenant records for peers that have not advertised `WAN_CAP_EXTENDED_TENANTS`
            // are spilled to `p.held` so registered standard-tenant traffic keeps streaming past
            // them without advancing the main outbound log retention floor or altering `TWNC01`.
            loop {
                let (scan_seq, pending_len, peer_ext_ok) = {
                    let p = st.peers.get(peer_region).unwrap();
                    (
                        p.scan_seq,
                        p.pending_queue.len(),
                        p.peer_supports_extended_tenants,
                    )
                };
                if scan_seq >= st.log.next_seq() {
                    break;
                }
                if pending_len >= self.max_pending_batches {
                    return Err(DbError::ResourceExhausted(format!(
                        "WAN outbound queue for peer '{peer_region}' reached backpressure limit ({} batches)",
                        self.max_pending_batches
                    )));
                }

                let entries = st.log.read_from(scan_seq, self.max_records_per_batch)?;
                if entries.is_empty() {
                    break;
                }
                let mut batch_records = Vec::new();
                let mut filtered_count = 0u64;
                let mut new_held: Vec<(HeldKind, WanWalRecord)> = Vec::new();
                // Bytes of every record the window covers, stripped ones included: after a
                // restart the window's range is rebuilt before the residency policies may be
                // loaded (see `restore_inflight`), so the unfiltered range must fit one frame too.
                let mut window_bytes = 32usize;
                let mut next_seq = scan_seq;
                let mut next_offset = st.peers.get(peer_region).unwrap().scan_offset;
                let now_ns = now_unix_nanos().max(1);

                for entry in entries {
                    let rec_est = entry.json_len.saturating_add(1);
                    if next_seq > scan_seq
                        && window_bytes.saturating_add(rec_est) > MAX_WAN_BATCH_RAW_PAYLOAD_BYTES
                    {
                        // Stop before exceeding MAX_WAN_FRAME_BYTES; next batch picks up `rec`.
                        break;
                    }
                    window_bytes = window_bytes.saturating_add(rec_est);
                    if !matches!(entry.record.op, WanRecordOp::Skipped) {
                        let is_ext = matches!(&entry.record.op, WanRecordOp::SpanUpsert { span } if span_requires_extended_tenant_wire(span));
                        match self.check_record_replication_decision(
                            &entry.record,
                            peer_region,
                            transport_is_tls,
                        ) {
                            ReplicationDecision::Allowed => {
                                if is_ext && !peer_ext_ok {
                                    // Never send tenantless `"default"`, `user_id`-fallback, or
                                    // custom-column-only records to a peer that has not advertised
                                    // `WAN_CAP_EXTENDED_TENANTS`.
                                    new_held.push((HeldKind::ExtendedTenantDeferred, entry.record));
                                } else {
                                    let canon_t =
                                        entry.record.tenant_id.trim().to_ascii_lowercase();
                                    if let Some(deferred_q) = st
                                        .peers
                                        .get_mut(peer_region)
                                        .and_then(|p| p.deferred_by_tenant.get_mut(&canon_t))
                                    {
                                        // Keep per-tenant FIFO order while this tenant is waiting on
                                        // the receiver's residency policy, without stalling other
                                        // tenants.
                                        if !deferred_q.push_bounded(entry.record, rec_est as u64) {
                                            filtered_count += 1;
                                        }
                                    } else {
                                        batch_records.push(entry.record);
                                    }
                                }
                            }
                            ReplicationDecision::DeniedByPolicy => {
                                // Explicitly policy-denied (StrictPinned / region / TLS / conflicting
                                // tenant) records are permanently stripped and NEVER held back!
                                self.audit_record_replication_denial(
                                    &entry.record,
                                    peer_region,
                                    transport_is_tls,
                                );
                                filtered_count += 1;
                                any_violation_audit = true;
                            }
                            ReplicationDecision::DeniedUnregistered => {
                                // Spill this unregistered record to the peer's bounded holdback store
                                // and continue scanning so registered tenants are never blocked and
                                // the main outbound log retention floor never stalls!
                                self.audit_record_replication_denial(
                                    &entry.record,
                                    peer_region,
                                    transport_is_tls,
                                );
                                filtered_count += 1;
                                any_violation_audit = true;
                                new_held.push((HeldKind::Unregistered, entry.record));
                            }
                        }
                    }
                    next_seq = entry.seq + 1;
                    next_offset = entry.end_offset;
                }

                // Spill held records durably BEFORE advancing `scan_seq` / `acked_seq`.
                let mut overflow_added = 0u64;
                if !new_held.is_empty() {
                    let p = st.peers.get_mut(peer_region).unwrap();
                    let (_added, ov) = p.held.append_records(&new_held)?;
                    overflow_added = ov;
                }

                if batch_records.is_empty()
                    && st.peers.get(peer_region).is_some_and(|p| p.inflight.is_empty())
                {
                    let p = st.peers.get_mut(peer_region).unwrap();
                    p.scan_seq = next_seq;
                    p.scan_offset = next_offset;
                    p.acked_seq = next_seq - 1;
                    p.acked_offset = next_offset;
                    p.records_filtered_residency = p
                        .records_filtered_residency
                        .saturating_add(filtered_count);
                    p.violations_blocked = p.violations_blocked.saturating_add(filtered_count);
                    if overflow_added > 0 {
                        p.last_error = Some(format!(
                            "holdback store reached cap; dropped {overflow_added} excess unregistered/deferred record(s)"
                        ));
                    }
                    cursor_dirty = true;
                    continue;
                }
                // A stripped window behind an unacknowledged batch becomes an empty batch of its
                // own (the peer accepts empty batches), so each in-flight range covers at most
                // one scan window instead of growing for as long as the peer is unreachable.
                let batch_seq = st.peers.get(peer_region).unwrap().next_batch_seq;
                let batch = self.encode_batch(peer_region, batch_seq, &batch_records, now_ns)?;

                let p = st.peers.get_mut(peer_region).unwrap();
                p.scan_seq = next_seq;
                p.scan_offset = next_offset;
                p.next_batch_seq = p.next_batch_seq.saturating_add(1);
                p.records_filtered_residency = p
                    .records_filtered_residency
                    .saturating_add(filtered_count);
                p.violations_blocked = p.violations_blocked.saturating_add(filtered_count);
                if overflow_added > 0 {
                    p.last_error = Some(format!(
                        "holdback store reached cap; dropped {overflow_added} excess unregistered/deferred record(s)"
                    ));
                }
                p.inflight.push_back(OutboundInflightBatch {
                    batch_seq,
                    start_seq: scan_seq,
                    end_seq: next_seq - 1,
                    end_offset: next_offset,
                });
                p.pending_queue.push_back(batch);
                cursor_dirty = true;
                enqueued += 1;
            }
            Ok(enqueued)
        })();
        // Persist the new batch ranges before any of them can be sent, including after a
        // backpressure error, which can follow partial progress.
        if cursor_dirty && let Err(e) = self.persist_outbound_cursor(&mut st, peer_region) {
            let p = st.peers.get_mut(peer_region).unwrap();
            let (
                scan_seq,
                scan_offset,
                acked_seq,
                acked_offset,
                next_batch,
                pending,
                inflight,
                back,
            ) = before;
            p.scan_seq = scan_seq;
            p.scan_offset = scan_offset;
            p.acked_seq = acked_seq;
            p.acked_offset = acked_offset;
            p.next_batch_seq = next_batch;
            p.pending_queue.truncate(pending);
            p.inflight.truncate(inflight);
            if let (Some(b), Some(slot)) = (back, p.inflight.back_mut()) {
                *slot = b;
            }
            p.last_error = Some(format!("outbound cursor could not be persisted: {e}"));
            if any_violation_audit {
                let _ = self.registry.save();
            }
            return Err(e);
        }
        // Release the outbound records no registered peer still needs.
        release_outbound_log(&mut st, self.max_retained_bytes);
        if any_violation_audit {
            let _ = self.registry.save();
        }
        result
    }

    /// Re-validate the head queued batch for `peer_region` against the CURRENT
    /// [`GeoResidencyRegistry`] policies and transport TLS state right before transmission.
    ///
    /// Drops/filters any records whose tenant was newly pinned or newly marked `require_tls` while
    /// sitting in the outbound queue (e.g. during a WAN partition), guaranteeing zero revoked
    /// tenant bytes ever touch the wire!
    pub fn revalidate_pending_head(
        &self,
        peer_region: &RegionId,
        transport_is_tls: bool,
    ) -> Result<Option<QueuedWanBatch>> {
        let mut st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        self.drain_staged_events_locked(&mut st)?;
        let mut any_violation_audit = false;
        let out: Result<Option<QueuedWanBatch>> = (|| {
            let Some(front) = st
                .peers
                .get(peer_region)
                .and_then(|p| p.pending_queue.front().cloned())
            else {
                return Ok(None);
            };
            let (_hdr, raw_payload) = decode_wan_frame(
                &front.wire_frame,
                self.hmac_secret.as_ref(),
                self.require_hmac || self.hmac_secret.is_some(),
            )?;
            let records = deserialize_wal_batch_payload(&raw_payload)?;
            let mut surviving = Vec::with_capacity(records.len());
            let mut residency_stripped = 0u64;
            let mut deferred_count = 0u64;
            let mut skipped = 0u64;
            let mut to_hold: Vec<(HeldKind, WanWalRecord)> = Vec::new();
            let peer_ext_ok = st
                .peers
                .get(peer_region)
                .is_some_and(|p| p.peer_supports_extended_tenants);
            for rec in records {
                if matches!(rec.op, WanRecordOp::Skipped) {
                    skipped += 1;
                    continue;
                }
                let is_ext = matches!(&rec.op, WanRecordOp::SpanUpsert { span } if span_requires_extended_tenant_wire(span));
                match self.check_record_replication_decision(&rec, peer_region, transport_is_tls) {
                    ReplicationDecision::Allowed => {
                        if is_ext && !peer_ext_ok {
                            to_hold.push((HeldKind::ExtendedTenantDeferred, rec));
                            deferred_count += 1;
                        } else {
                            surviving.push(rec);
                        }
                    }
                    ReplicationDecision::DeniedByPolicy => {
                        self.audit_record_replication_denial(&rec, peer_region, transport_is_tls);
                        residency_stripped += 1;
                        any_violation_audit = true;
                    }
                    ReplicationDecision::DeniedUnregistered => {
                        self.audit_record_replication_denial(&rec, peer_region, transport_is_tls);
                        residency_stripped += 1;
                        any_violation_audit = true;
                        to_hold.push((HeldKind::Unregistered, rec));
                    }
                }
            }
            if residency_stripped == 0 && deferred_count == 0 && skipped == 0 {
                return Ok(Some(front));
            }
            let mut overflow_added = 0u64;
            if !to_hold.is_empty() {
                let p = st.peers.get_mut(peer_region).unwrap();
                let (_added, ov) = p.held.append_records(&to_hold)?;
                overflow_added = ov;
            }
            let p = st.peers.get_mut(peer_region).unwrap();
            p.records_filtered_residency = p
                .records_filtered_residency
                .saturating_add(residency_stripped);
            p.violations_blocked = p.violations_blocked.saturating_add(residency_stripped);
            if overflow_added > 0 {
                p.last_error = Some(format!(
                    "holdback store reached cap; dropped {overflow_added} excess unregistered/deferred record(s)"
                ));
            }
            let p = st.peers.get_mut(peer_region).unwrap();
            // A batch whose records are all forbidden now is still sent, empty: the peer must
            // see every batch number, because a gap stalls its in-order checkpoint.
            let min_lsn = surviving.first().map(|r| r.lsn).unwrap_or(front.min_lsn);
            let max_lsn = surviving.last().map(|r| r.lsn).unwrap_or(front.max_lsn);
            let new_raw = serialize_wal_batch_payload(&surviving);
            let meta = WanFrameMeta {
                msg_type: WanFrameType::WalBatch,
                source_region: self.local_region.clone(),
                target_region: peer_region.clone(),
                batch_seq: front.batch_seq,
                min_lsn,
                max_lsn,
                timestamp_ns: front.created_ns,
            };
            let (wire_frame, raw_len, comp_len) = encode_wan_frame(
                &meta,
                &new_raw,
                self.compression,
                self.hmac_secret.as_ref(),
            )?;
            let updated = QueuedWanBatch {
                target_region: front.target_region,
                batch_seq: front.batch_seq,
                min_lsn,
                max_lsn,
                created_ns: front.created_ns,
                record_count: surviving.len() as u64,
                raw_bytes: raw_len as u64,
                compressed_bytes: comp_len as u64,
                wire_frame,
            };
            if let Some(slot) = p.pending_queue.front_mut() {
                *slot = updated.clone();
            }
            Ok(Some(updated))
        })();
        if any_violation_audit {
            let _ = self.registry.save();
        }
        out
    }

    /// Peek the head batch awaiting delivery to `peer_region`.
    pub fn peek_pending_batch(&self, peer_region: &RegionId) -> Result<Option<QueuedWanBatch>> {
        let st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(st
            .peers
            .get(peer_region)
            .and_then(|p| p.pending_queue.front().cloned()))
    }

    /// Acknowledge successful delivery of the head pending batch for `peer_region` and update
    /// live RPO lag & compression telemetry.
    pub fn ack_pending_batch(
        &self,
        peer_region: &RegionId,
        batch_seq: u64,
        ack: &WanBatchAck,
    ) -> Result<()> {
        self.ack_pending_batch_with_caps(peer_region, batch_seq, ack, 0)
    }

    fn ack_pending_batch_with_caps(
        &self,
        peer_region: &RegionId,
        batch_seq: u64,
        ack: &WanBatchAck,
        peer_caps: u64,
    ) -> Result<()> {
        let mut st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let Some(p) = st.peers.get_mut(peer_region) else {
            return Ok(());
        };
        let Some(front_seq) = p.pending_queue.front().map(|b| b.batch_seq) else {
            return Ok(());
        };
        if front_seq != batch_seq {
            return Ok(());
        }
        p.update_peer_caps(peer_caps);
        if ack.duplicate && ack.high_water_seq >= p.next_batch_seq {
            // The peer has applied batch numbers this stream has not issued yet, so the
            // numbering restarted (for example after an upgrade from a release that did not
            // persist it). Renumber the queued batches above the peer's high-water mark instead
            // of dropping them as duplicates.
            return self.renumber_pending(&mut st, peer_region, ack.high_water_seq + 1);
        }
        let batch = p.pending_queue.pop_front().unwrap();
        let mut delivered_count = batch.record_count;
        let mut newly_deferred = false;
        if ack.violations_blocked > 0 && !ack.blocked_tenants.is_empty() {
            let blocked_set: HashSet<String> = ack
                .blocked_tenants
                .iter()
                .map(|t| t.trim().to_ascii_lowercase())
                .collect();
            let hmac_required = self.require_hmac || self.hmac_secret.is_some();
            if let Ok((_hdr, raw_payload)) =
                decode_wan_frame(&batch.wire_frame, self.hmac_secret.as_ref(), hmac_required)
                && let Ok(recs) = deserialize_wal_batch_payload(&raw_payload)
            {
                let mut blocked_in_batch = 0u64;
                for rec in recs {
                    let canon_t = rec.tenant_id.trim().to_ascii_lowercase();
                    if blocked_set.contains(&canon_t) {
                        blocked_in_batch = blocked_in_batch.saturating_add(1);
                        let est = rec.to_json().to_canonical_string().len() as u64 + 1;
                        let q = p
                            .deferred_by_tenant
                            .entry(canon_t)
                            .or_insert_with(|| DeferredTenantQueue::new(ack.error.clone()));
                        q.last_error = ack.error.clone();
                        if !q.push_bounded(rec, est) {
                            p.records_filtered_residency =
                                p.records_filtered_residency.saturating_add(1);
                        } else {
                            newly_deferred = true;
                        }
                    }
                }
                delivered_count = batch.record_count.saturating_sub(blocked_in_batch);
            } else {
                delivered_count = batch.record_count.saturating_sub(ack.violations_blocked);
            }
        }
        if delivered_count > 0 || ack.violations_blocked == 0 {
            p.batches_shipped = p.batches_shipped.saturating_add(1);
        }
        p.records_shipped = p.records_shipped.saturating_add(delivered_count);
        p.bytes_raw = p.bytes_raw.saturating_add(batch.raw_bytes);
        p.bytes_shipped_compressed = p
            .bytes_shipped_compressed
            .saturating_add(batch.compressed_bytes);
        p.last_ack_ns = ack.ack_timestamp_ns.max(now_unix_nanos());
        p.high_water_acked_seq = p.high_water_acked_seq.max(batch_seq);
        p.violations_blocked = p.violations_blocked.saturating_add(ack.violations_blocked);
        if newly_deferred || !p.deferred_by_tenant.is_empty() {
            if let Some(ref err) = ack.error {
                p.last_error = Some(err.clone());
            } else if p.last_error.is_none() {
                p.last_error = p
                    .deferred_by_tenant
                    .values()
                    .find_map(|q| q.last_error.clone());
            }
        } else {
            p.last_error = None;
        }
        if p.inflight.front().is_some_and(|r| r.batch_seq == batch_seq) {
            let range = p.inflight.pop_front().unwrap();
            p.acked_seq = p.acked_seq.max(range.end_seq);
            p.acked_offset = p.acked_offset.max(range.end_offset);
        }
        if let Err(e) = self.persist_outbound_cursor(&mut st, peer_region) {
            // The batch was delivered; after a restart it is resent and the peer ignores it as
            // a duplicate.
            if let Some(p) = st.peers.get_mut(peer_region) {
                p.last_error = Some(format!("outbound cursor could not be persisted: {e}"));
            }
        }
        release_outbound_log(&mut st, self.max_retained_bytes);
        Ok(())
    }

    fn peer_needs_cap_probe(&self, peer_region: &RegionId) -> Result<bool> {
        let st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(st.peers.get(peer_region).is_some_and(|p| {
            !p.needs_resync
                && !p.peer_caps_probed
                && p.pending_queue.is_empty()
                && p.held.extended_count > 0
        }))
    }

    fn prepare_cap_probe_batch(&self, peer_region: &RegionId) -> Result<QueuedWanBatch> {
        let st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let batch_seq = st
            .peers
            .get(peer_region)
            .ok_or_else(|| DbError::NotFound(format!("WAN peer '{peer_region}' not registered")))?
            .next_batch_seq;
        self.encode_batch(peer_region, batch_seq, &[], now_unix_nanos().max(1))
    }

    fn record_cap_probe_ack(
        &self,
        peer_region: &RegionId,
        probe_batch_seq: u64,
        ack: &WanBatchAck,
        peer_caps: u64,
    ) -> Result<()> {
        let mut st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let Some(p) = st.peers.get_mut(peer_region) else {
            return Ok(());
        };
        p.update_peer_caps(peer_caps);
        let next_seq = probe_batch_seq
            .max(ack.high_water_seq)
            .saturating_add(1);
        p.next_batch_seq = p.next_batch_seq.max(next_seq);
        if ack.accepted {
            p.high_water_acked_seq = p.high_water_acked_seq.max(probe_batch_seq);
            p.last_ack_ns = ack.ack_timestamp_ns.max(now_unix_nanos());
            p.last_error = None;
        }
        let _ = self.persist_outbound_cursor(&mut st, peer_region);
        Ok(())
    }

    fn take_force_held_eval(&self, peer_region: &RegionId) -> Result<bool> {
        let mut st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(st
            .peers
            .get_mut(peer_region)
            .map(|p| std::mem::take(&mut p.force_held_eval))
            .unwrap_or(false))
    }

    /// Return `(retained_held_records, overflow_dropped, held_disk_reads)` for `peer_region`.
    pub fn held_store_stats(&self, peer_region: &RegionId) -> Result<Option<(usize, u64, u64)>> {
        let st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(st
            .peers
            .get(peer_region)
            .map(|p| (p.held.record_count, p.held.overflow_dropped, p.held.disk_reads)))
    }

    /// Build the next idempotent deferred residency retry batch (`batch_seq == 0`,
    /// `deferred_retry == true`) for a due per-tenant queue (or forced on a direct `sync_peer`
    /// call). Does NOT allocate or persist `next_batch_seq`, so transport failures, sender
    /// restarts, or sender-side revocations can never leave a receiver checkpoint gap.
    fn next_deferred_retry_batch(
        &self,
        peer_region: &RegionId,
        transport_is_tls: bool,
        force_due: bool,
        attempted: &HashSet<String>,
    ) -> Result<Option<(String, usize, QueuedWanBatch)>> {
        let mut st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut any_violation_audit = false;
        let now = Instant::now();

        let result: Result<Option<(String, usize, QueuedWanBatch)>> = (|| {
            let mut revoked_tenants: Vec<String> = Vec::new();
            let mut chosen: Option<(String, Vec<WanWalRecord>)> = None;

            if let Some(p) = st.peers.get(peer_region) {
                if p.needs_resync {
                    return Ok(None);
                }
                for (tenant, q) in &p.deferred_by_tenant {
                    if q.records.is_empty() || attempted.contains(tenant) {
                        continue;
                    }
                    if self
                        .registry
                        .authorize_replicate_with_transport_inner(
                            tenant,
                            &self.local_region,
                            peer_region,
                            transport_is_tls,
                            false,
                        )
                        .is_err()
                    {
                        revoked_tenants.push(tenant.clone());
                        continue;
                    }
                    if !force_due && q.next_retry_at.is_some_and(|due| now < due) {
                        continue;
                    }
                    let mut recs = Vec::new();
                    let mut raw_est = 32usize;
                    for (rec, est) in &q.records {
                        if recs.len() >= self.max_records_per_batch {
                            break;
                        }
                        let est_u = *est as usize;
                        if !recs.is_empty()
                            && raw_est.saturating_add(est_u) > MAX_WAN_BATCH_RAW_PAYLOAD_BYTES
                        {
                            break;
                        }
                        raw_est = raw_est.saturating_add(est_u);
                        recs.push(rec.clone());
                    }
                    if !recs.is_empty() {
                        chosen = Some((tenant.clone(), recs));
                        break;
                    }
                }
            }

            if !revoked_tenants.is_empty()
                && let Some(p) = st.peers.get_mut(peer_region)
            {
                for t in revoked_tenants {
                    if let Some(q) = p.deferred_by_tenant.remove(&t) {
                        let dropped = q.records.len() as u64;
                        p.records_filtered_residency =
                            p.records_filtered_residency.saturating_add(dropped);
                        p.violations_blocked = p.violations_blocked.saturating_add(dropped);
                        any_violation_audit = true;
                    }
                }
                if p.deferred_by_tenant.is_empty() {
                    p.last_error = None;
                }
            }

            let Some((tenant, recs)) = chosen else {
                return Ok(None);
            };
            let count = recs.len();
            let now_ns = now_unix_nanos();
            let deferred_seq = if let Some(p) = st.peers.get_mut(peer_region) {
                let next = now_ns
                    .min(i64::MAX as u64)
                    .max(p.last_deferred_seq.saturating_add(1))
                    .max(1)
                    .min(i64::MAX as u64);
                p.last_deferred_seq = next;
                next
            } else {
                return Ok(None);
            };
            let batch = self.encode_deferred_batch(peer_region, deferred_seq, &recs, now_ns)?;
            Ok(Some((tenant, count, batch)))
        })();

        if any_violation_audit {
            let _ = self.registry.save();
        }
        result
    }

    /// Apply the peer's response for an unsequenced per-tenant deferred retry batch: drain
    /// delivered records on success, or advance exponential backoff while keeping them queued if
    /// still blocked or rejected.
    fn complete_deferred_retry_batch(
        &self,
        peer_region: &RegionId,
        tenant: &str,
        sent_count: usize,
        batch: &QueuedWanBatch,
        ack: &WanBatchAck,
    ) -> Result<bool> {
        let mut st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let Some(p) = st.peers.get_mut(peer_region) else {
            return Ok(false);
        };
        let still_blocked = !ack.accepted
            || ack.duplicate
            || ack.violations_blocked > 0
            || ack
                .blocked_tenants
                .iter()
                .any(|t| t.eq_ignore_ascii_case(tenant));
        if still_blocked {
            if let Some(q) = p.deferred_by_tenant.get_mut(tenant) {
                q.retry_backoff_ms = q
                    .retry_backoff_ms
                    .saturating_mul(2)
                    .clamp(DEFERRED_RETRY_INITIAL_BACKOFF_MS, DEFERRED_RETRY_MAX_BACKOFF_MS);
                q.next_retry_at = Some(Instant::now() + Duration::from_millis(q.retry_backoff_ms));
                q.last_error = ack.error.clone();
            }
            p.last_error = ack.error.clone().or_else(|| {
                Some(format!(
                    "geo_residency_violation: peer '{peer_region}' refused tenant '{tenant}'"
                ))
            });
            return Ok(false);
        }
        if let Some(q) = p.deferred_by_tenant.get_mut(tenant) {
            for _ in 0..sent_count {
                if let Some((_, sz)) = q.records.pop_front() {
                    q.bytes = q.bytes.saturating_sub(sz);
                }
            }
            q.retry_backoff_ms = DEFERRED_RETRY_INITIAL_BACKOFF_MS;
            q.next_retry_at = None;
            q.last_error = None;
            if q.records.is_empty() {
                p.deferred_by_tenant.remove(tenant);
            }
        }
        p.batches_shipped = p.batches_shipped.saturating_add(1);
        p.records_shipped = p.records_shipped.saturating_add(sent_count as u64);
        p.bytes_raw = p.bytes_raw.saturating_add(batch.raw_bytes);
        p.bytes_shipped_compressed = p
            .bytes_shipped_compressed
            .saturating_add(batch.compressed_bytes);
        p.last_ack_ns = ack.ack_timestamp_ns.max(now_unix_nanos());
        if p.deferred_by_tenant.is_empty() {
            p.last_error = None;
        }
        Ok(true)
    }

    /// Give every queued batch of `peer` a new number starting at `start`, keeping its records,
    /// and persist the new numbering before any of them is sent again.
    fn renumber_pending(&self, st: &mut WanStreamState, peer: &RegionId, start: u64) -> Result<()> {
        let hmac_required = self.require_hmac || self.hmac_secret.is_some();
        let p = st
            .peers
            .get_mut(peer)
            .ok_or_else(|| DbError::NotFound(format!("WAN peer '{peer}' not registered")))?;
        let mut seq = start;
        for slot in p.pending_queue.iter_mut() {
            let old_seq = slot.batch_seq;
            let (hdr, raw_payload) =
                decode_wan_frame(&slot.wire_frame, self.hmac_secret.as_ref(), hmac_required)?;
            let meta = WanFrameMeta {
                msg_type: WanFrameType::WalBatch,
                source_region: self.local_region.clone(),
                target_region: peer.clone(),
                batch_seq: seq,
                min_lsn: hdr.min_lsn,
                max_lsn: hdr.max_lsn,
                timestamp_ns: slot.created_ns,
            };
            let (wire_frame, raw_len, comp_len) = encode_wan_frame(
                &meta,
                &raw_payload,
                self.compression,
                self.hmac_secret.as_ref(),
            )?;
            slot.batch_seq = seq;
            slot.wire_frame = wire_frame;
            slot.raw_bytes = raw_len as u64;
            slot.compressed_bytes = comp_len as u64;
            if let Some(range) = p.inflight.iter_mut().find(|r| r.batch_seq == old_seq) {
                range.batch_seq = seq;
            }
            seq += 1;
        }
        p.next_batch_seq = seq;
        self.persist_outbound_cursor(st, peer)
    }

    /// Record a transient transport failure for a peer link (batch stays queued for retry).
    pub fn record_peer_send_error(&self, peer_region: &RegionId, err: &str) {
        if let Ok(mut st) = self.state.lock()
            && let Some(p) = st.peers.get_mut(peer_region)
        {
            p.last_error = Some(err.to_string());
        }
    }

    /// Record a live TCP/TLS transport failure and reset peer capability discovery so a peer
    /// that restarted on an older release (e.g. v1.12.0 rollback) is never sent extended-tenant
    /// batches before re-advertising `WAN_CAP_EXTENDED_TENANTS`.
    fn record_peer_transport_error(&self, peer_region: &RegionId, err: &str) {
        if let Ok(mut st) = self.state.lock()
            && let Some(p) = st.peers.get_mut(peer_region)
        {
            p.last_error = Some(err.to_string());
            p.peer_supports_extended_tenants = false;
            p.peer_caps_probed = false;
        }
    }

    /// Record a rejected `BatchAck` from `peer_region` and sync advertised peer capabilities.
    /// Returns `true` when `peer_supports_extended_tenants` was downgraded from `true` to
    /// `false` so the caller can immediately revalidate the head batch for v1.12.0 compatibility.
    fn record_peer_nack_with_caps(
        &self,
        peer_region: &RegionId,
        peer_caps: u64,
        err: &str,
    ) -> Result<bool> {
        let mut st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let Some(p) = st.peers.get_mut(peer_region) else {
            return Ok(false);
        };
        p.last_error = Some(err.to_string());
        Ok(p.update_peer_caps(peer_caps))
    }

    /// Verify, deduplicate, residency-check, conflict-resolve, and apply one inbound `TWAN01`
    /// replication frame received over TCP/TLS from a peer region.
    pub fn apply_incoming_frame(
        &self,
        wire_bytes: &[u8],
        transport_is_tls: bool,
    ) -> Result<WanBatchAck> {
        let (header, raw_payload) =
            decode_wan_frame(wire_bytes, self.hmac_secret.as_ref(), self.require_hmac)?;
        self.apply_decoded_batch(&header, &raw_payload, transport_is_tls)
    }

    /// Apply an already-decoded `TWAN01` batch (shared by TCP server and direct frame tests).
    pub fn apply_decoded_batch(
        &self,
        header: &WanFrameHeader,
        raw_payload: &[u8],
        transport_is_tls: bool,
    ) -> Result<WanBatchAck> {
        self.apply_decoded_batch_inner(header, raw_payload, transport_is_tls, false)
    }

    /// Apply a decoded `TWAN01` batch received over a live peer TCP/TLS link, quarantining any
    /// tenant-mismatched/invalid `SpanUpsert` records per record and acknowledging the batch so
    /// one bad record never wedges the peer stream.
    fn apply_decoded_batch_for_peer(
        &self,
        header: &WanFrameHeader,
        raw_payload: &[u8],
        transport_is_tls: bool,
    ) -> Result<WanBatchAck> {
        self.apply_decoded_batch_inner(header, raw_payload, transport_is_tls, true)
    }

    fn apply_decoded_batch_inner(
        &self,
        header: &WanFrameHeader,
        raw_payload: &[u8],
        transport_is_tls: bool,
        quarantine_all_tenant_mismatches: bool,
    ) -> Result<WanBatchAck> {
        if header.msg_type != WanFrameType::WalBatch {
            return Err(DbError::InvalidArgument(format!(
                "expected TWAN01 WalBatch frame, got {:?}",
                header.msg_type
            )));
        }
        // RT4-P0-2: Self-region replication frames are ALWAYS forbidden fail-closed!
        if header.source_region == self.local_region {
            self.registry.record_violation_inner(
                GeoOperation::Replicate,
                "_frame",
                Some(header.source_region.clone()),
                &self.local_region,
                "self_region_loop",
                "self-region TWAN01 replication frame rejected",
                true,
            );
            self.db.record_wan_residency_violations(
                &header.source_region,
                &self.local_region,
                header.batch_seq,
                &[(
                    GeoOperation::Replicate,
                    "_frame".into(),
                    "self_region_loop".into(),
                    "self-region TWAN01 replication frame rejected".into(),
                )],
            );
            return Err(DbError::PermissionDenied(format!(
                "geo_residency_violation: TWAN01 frame source_region '{}' equals local_region '{}'",
                header.source_region, self.local_region
            )));
        }
        if header.target_region != self.local_region {
            return Err(DbError::PermissionDenied(format!(
                "geo_residency_violation: TWAN01 frame targets '{}' but arrived at '{}'",
                header.target_region, self.local_region
            )));
        }
        if header.min_lsn > i64::MAX as u64
            || header.max_lsn > i64::MAX as u64
            || header.timestamp_ns > i64::MAX as u64
        {
            return Err(DbError::InvalidArgument(
                "TWAN01 frame header contains LSN or timestamp exceeding i64::MAX".into(),
            ));
        }

        let (records, deferred_seq_opt) = deserialize_wal_batch_payload_with_flags(raw_payload)?;
        if let Some(deferred_seq) = deferred_seq_opt {
            if header.batch_seq != 0 {
                return Err(DbError::InvalidArgument(format!(
                    "invalid TWAN01 deferred_retry batch_seq {} (must be 0)",
                    header.batch_seq
                )));
            }
            if deferred_seq == 0 || deferred_seq > i64::MAX as u64 {
                return Err(DbError::InvalidArgument(format!(
                    "invalid TWAN01 deferred_seq {} (must be in 1..={})",
                    deferred_seq,
                    i64::MAX
                )));
            }
        } else {
            // RT4-P1-2 & RT4-P0-6: Reject batch_seq == 0 or > i64::MAX so u64 -> i64 JSON
            // serialization can NEVER wrap/replay across TWNC01 restarts!
            if header.batch_seq == 0 || header.batch_seq > i64::MAX as u64 {
                return Err(DbError::InvalidArgument(format!(
                    "invalid TWAN01 batch_seq {} (must be in 1..={})",
                    header.batch_seq,
                    i64::MAX
                )));
            }
        }

        let mut st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        // 1. Durable per-peer checkpoint deduplication (`TWNC01`)!
        //    Deferred residency retries (`deferred_retry == true, batch_seq == 0`) enforce a
        //    separate monotonic `deferred_high_water_seq` replay watermark without touching
        //    `high_water_seq` or `seen_above_hwm`, preventing both replay and sequence gaps.
        if let Some(deferred_seq) = deferred_seq_opt {
            if st
                .checkpoints
                .is_deferred_duplicate(&header.source_region, deferred_seq)
            {
                let hwm = st.checkpoints.record_duplicate(&header.source_region)?;
                st.conflict_stats.duplicates_ignored =
                    st.conflict_stats.duplicates_ignored.saturating_add(1);
                return Ok(WanBatchAck {
                    accepted: true,
                    duplicate: true,
                    batch_seq: 0,
                    applied_records: 0,
                    conflicts_resolved: 0,
                    violations_blocked: 0,
                    blocked_tenants: Vec::new(),
                    high_water_seq: hwm,
                    ack_timestamp_ns: now_unix_nanos(),
                    error: None,
                });
            }
        } else {
            if st
                .checkpoints
                .is_duplicate(&header.source_region, header.batch_seq)
            {
                let hwm = st.checkpoints.record_duplicate(&header.source_region)?;
                st.conflict_stats.duplicates_ignored =
                    st.conflict_stats.duplicates_ignored.saturating_add(1);
                return Ok(WanBatchAck {
                    accepted: true,
                    duplicate: true,
                    batch_seq: header.batch_seq,
                    applied_records: 0,
                    conflicts_resolved: 0,
                    violations_blocked: 0,
                    blocked_tenants: Vec::new(),
                    high_water_seq: hwm,
                    ack_timestamp_ns: now_unix_nanos(),
                    error: None,
                });
            }

            // RT4-P1-4: Pre-check checkpoint capacity & bounds BEFORE staging or mutating any state!
            st.checkpoints
                .can_record_applied(&header.source_region, header.batch_seq)?;
        }

        // Phase A: Validate every record's tenant scope, residency policy, and header/vector-clock
        // bounds before acquiring the storage LWW import lock or mutating any state.
        // Allowed records in a mixed batch still apply so one tenant's residency gap never stalls
        // other tenants replicating from the same peer; blocked tenants are reported in
        // `WanBatchAck.blocked_tenants` so the sender holds and retries only those records.
        let mut violations_blocked = 0u64;
        let mut any_violation_audit = false;
        let mut quarantined_in_batch = 0u64;
        let mut first_quarantine_reason: Option<String> = None;
        let mut first_quarantine_violation: Option<(GeoOperation, String, RegionId, String, String)> =
            None;
        let mut allowed_records: Vec<(&WanWalRecord, String)> = Vec::with_capacity(records.len());
        // tenant -> (op, min_lsn, max_lsn, count, policy_mode, first_reason)
        let mut blocked_by_tenant: BTreeMap<String, (GeoOperation, u64, u64, usize, String, String)> =
            BTreeMap::new();
        let mut fatal_violation: Option<(GeoOperation, String, RegionId, String, String)> = None;

        let validation_res: Result<()> = (|| {
            'records: for rec in &records {
                if matches!(rec.op, WanRecordOp::Skipped) {
                    return Err(DbError::InvalidArgument(
                        "TWAN01 batch cannot contain local skipped placeholder".into(),
                    ));
                }
                let rec_tenant = validate_tenant_id(&rec.tenant_id)?;

                // Verify SpanUpsert carries a single unambiguous standard tenant matching
                // `rec.tenant_id` (matching v1.12.0). Custom OIDC tenant columns are additionally
                // checked for explicit policy denials so both directions always enforce a sovereign
                // pin, while an unregistered or non-tenant value in the receiver's node-local
                // OIDC column never silently drops an allowed record from a v1.12.0 or
                // differently configured sender.
                if let WanRecordOp::SpanUpsert { span } = &rec.op {
                    let oidc_col = self.db.configured_oidc_tenant_col();
                    match extract_optional_std_span_tenant(span) {
                        Ok(Some(ref std_tenant)) if std_tenant == &rec_tenant => {
                            for aux_tenant in collect_aux_oidc_candidates(span, oidc_col.as_deref())
                            {
                                if aux_tenant != *std_tenant
                                    && (self.registry.check_explicit_policy_denial(
                                        &aux_tenant,
                                        &header.source_region,
                                        &self.local_region,
                                        transport_is_tls,
                                    ) || self
                                        .registry
                                        .check_explicit_write_denial(&aux_tenant, &self.local_region))
                                {
                                    self.registry.record_violation_inner(
                                        GeoOperation::Replicate,
                                        &aux_tenant,
                                        Some(header.source_region.clone()),
                                        &self.local_region,
                                        "inbound_oidc_tenant_denied",
                                        "inbound SpanUpsert auxiliary OIDC tenant denied by residency policy",
                                        false,
                                    );
                                    violations_blocked += 1;
                                    any_violation_audit = true;
                                    continue 'records;
                                }
                            }
                        }
                        Ok(None) if rec_tenant == DEFAULT_UNSCOPED_WAN_TENANT => {
                            if !self.unscoped_spans_allowed() {
                                let detail =
                                    "inbound unscoped SpanUpsert rejected under active residency enforcement"
                                        .to_string();
                                let reason = format!("geo_residency_violation: {detail}");
                                self.registry.record_violation_inner(
                                    GeoOperation::Replicate,
                                    &rec_tenant,
                                    Some(header.source_region.clone()),
                                    &self.local_region,
                                    "inbound_span_tenant_missing",
                                    &detail,
                                    false,
                                );
                                violations_blocked += 1;
                                quarantined_in_batch += 1;
                                if first_quarantine_reason.is_none() {
                                    first_quarantine_reason = Some(reason);
                                    first_quarantine_violation = Some((
                                        GeoOperation::Replicate,
                                        rec_tenant.clone(),
                                        header.source_region.clone(),
                                        "inbound_span_tenant_missing".into(),
                                        detail,
                                    ));
                                }
                                any_violation_audit = true;
                                continue 'records;
                            }
                            for aux_tenant in collect_aux_oidc_candidates(span, oidc_col.as_deref())
                            {
                                if self.registry.check_explicit_policy_denial(
                                    &aux_tenant,
                                    &header.source_region,
                                    &self.local_region,
                                    transport_is_tls,
                                ) || self
                                    .registry
                                    .check_explicit_write_denial(&aux_tenant, &self.local_region)
                                {
                                    violations_blocked += 1;
                                    any_violation_audit = true;
                                    continue 'records;
                                }
                            }
                        }
                        Ok(None) => {
                            // Extended-tenant record (custom OIDC column only or `user_id` fallback).
                            for aux_tenant in collect_aux_oidc_candidates(span, oidc_col.as_deref())
                            {
                                if aux_tenant != rec_tenant
                                    && (self.registry.check_explicit_policy_denial(
                                        &aux_tenant,
                                        &header.source_region,
                                        &self.local_region,
                                        transport_is_tls,
                                    ) || self
                                        .registry
                                        .check_explicit_write_denial(&aux_tenant, &self.local_region))
                                {
                                    self.registry.record_violation_inner(
                                        GeoOperation::Replicate,
                                        &aux_tenant,
                                        Some(header.source_region.clone()),
                                        &self.local_region,
                                        "inbound_oidc_tenant_denied",
                                        "inbound SpanUpsert auxiliary OIDC tenant denied by residency policy",
                                        false,
                                    );
                                    violations_blocked += 1;
                                    any_violation_audit = true;
                                    continue 'records;
                                }
                            }
                            let rx_col_match = matches!(
                                extract_aux_oidc_tenant(span, oidc_col.as_deref()),
                                Ok(Some(ref at)) if at == &rec_tenant
                            );
                            let user_id_match = !span.user_id.trim().is_empty()
                                && validate_tenant_id(&span.user_id).ok().as_deref()
                                    == Some(rec_tenant.as_str());
                            let wire_col_match =
                                wire_declared_custom_oidc_col(span).is_some_and(|col| {
                                    matches!(
                                        extract_aux_oidc_tenant(span, Some(col)),
                                        Ok(Some(ref wt)) if wt == &rec_tenant
                                    )
                                });
                            if !rx_col_match && !user_id_match && !wire_col_match {
                                let detail =
                                    "inbound SpanUpsert missing tenant attribute scope".to_string();
                                let reason = format!(
                                    "geo_residency_violation: inbound SpanUpsert missing tenant scope for WAL record tenant '{}'",
                                    rec_tenant
                                );
                                self.registry.record_violation_inner(
                                    GeoOperation::Replicate,
                                    &rec_tenant,
                                    Some(header.source_region.clone()),
                                    &self.local_region,
                                    "inbound_span_tenant_missing",
                                    &detail,
                                    false,
                                );
                                violations_blocked += 1;
                                quarantined_in_batch += 1;
                                if first_quarantine_reason.is_none() {
                                    first_quarantine_reason = Some(reason);
                                    first_quarantine_violation = Some((
                                        GeoOperation::Replicate,
                                        rec_tenant.clone(),
                                        header.source_region.clone(),
                                        "inbound_span_tenant_missing".into(),
                                        detail,
                                    ));
                                }
                                any_violation_audit = true;
                                continue 'records;
                            }
                        }
                        Ok(Some(span_tenant)) => {
                            let detail = format!(
                                "inbound SpanUpsert tenant '{}' mismatches WAL record tenant '{}'",
                                span_tenant, rec_tenant
                            );
                            let reason = format!(
                                "geo_residency_violation: inbound SpanUpsert tenant '{}' does not match WAL record tenant '{}'",
                                span_tenant, rec_tenant
                            );
                            self.registry.record_violation_inner(
                                GeoOperation::Replicate,
                                &rec_tenant,
                                Some(header.source_region.clone()),
                                &self.local_region,
                                "inbound_span_tenant_mismatch",
                                &detail,
                                false,
                            );
                            violations_blocked += 1;
                            quarantined_in_batch += 1;
                            if first_quarantine_reason.is_none() {
                                first_quarantine_reason = Some(reason);
                                first_quarantine_violation = Some((
                                    GeoOperation::Replicate,
                                    rec_tenant.clone(),
                                    header.source_region.clone(),
                                    "inbound_span_tenant_mismatch".into(),
                                    detail,
                                ));
                            }
                            any_violation_audit = true;
                            continue 'records;
                        }
                        Err(e) => {
                            let detail =
                                format!("inbound SpanUpsert ambiguous tenant attributes: {e}");
                            let reason = format!("geo_residency_violation: {e}");
                            self.registry.record_violation_inner(
                                GeoOperation::Replicate,
                                &rec_tenant,
                                Some(header.source_region.clone()),
                                &self.local_region,
                                "inbound_span_tenant_ambiguous",
                                &detail,
                                false,
                            );
                            violations_blocked += 1;
                            quarantined_in_batch += 1;
                            if first_quarantine_reason.is_none() {
                                first_quarantine_reason = Some(reason);
                                first_quarantine_violation = Some((
                                    GeoOperation::Replicate,
                                    rec_tenant.clone(),
                                    header.source_region.clone(),
                                    "inbound_span_tenant_ambiguous".into(),
                                    detail,
                                ));
                            }
                            any_violation_audit = true;
                            continue 'records;
                        }
                    }
                }

                // 2. Read-only inbound defense-in-depth residency check (audit persistence is
                //    deduplicated per `(source_region, tenant, min_lsn..=max_lsn)` below so
                //    retries of deferred records never rewrite the sealed catalog or flood logs).
                if let Err((op, mode, reason)) = self.registry.check_replicate_and_write_allowed(
                    &rec_tenant,
                    &header.source_region,
                    &self.local_region,
                    transport_is_tls,
                ) {
                    violations_blocked += 1;
                    blocked_by_tenant
                        .entry(rec_tenant)
                        .and_modify(|e| {
                            e.1 = e.1.min(rec.lsn);
                            e.2 = e.2.max(rec.lsn);
                            e.3 = e.3.saturating_add(1);
                        })
                        .or_insert((op, rec.lsn, rec.lsn, 1, mode, reason));
                    continue;
                }

                // RT4-P0-6: Validate origin stamp region authorization, vector clock bounds, and HLC drift!
                if let Some(pol) = self.registry.get_policy(&rec_tenant)?
                    && !pol.allows_region(&rec.stamp.region_id)
                {
                    let reason =
                        "inbound WAL record stamp.region_id is unauthorized for tenant".to_string();
                    self.registry.record_violation_inner(
                        GeoOperation::Replicate,
                        &rec_tenant,
                        Some(rec.stamp.region_id.clone()),
                        &self.local_region,
                        pol.mode.mode_label(),
                        &reason,
                        false,
                    );
                    any_violation_audit = true;
                    fatal_violation = Some((
                        GeoOperation::Replicate,
                        rec_tenant.clone(),
                        rec.stamp.region_id.clone(),
                        pol.mode.mode_label().into(),
                        reason,
                    ));
                    return Err(DbError::PermissionDenied(format!(
                        "geo_residency_violation: WAL record stamp.region_id '{}' is not authorized for tenant '{}'",
                        rec.stamp.region_id, rec_tenant
                    )));
                }
                if rec.lsn > i64::MAX as u64 || rec.stamp.lsn > i64::MAX as u64 {
                    return Err(DbError::InvalidArgument(
                        "inbound WAL record LSN exceeds i64::MAX".into(),
                    ));
                }
                if rec.vector_clock.entries.len() > MAX_VECTOR_CLOCK_ENTRIES {
                    return Err(DbError::PayloadTooLarge(format!(
                        "inbound WAL record vector_clock has {} entries (max {MAX_VECTOR_CLOCK_ENTRIES})",
                        rec.vector_clock.entries.len()
                    )));
                }
                for (&_, &v) in &rec.vector_clock.entries {
                    if v > i64::MAX as u64 {
                        return Err(DbError::InvalidArgument(
                            "inbound WAL record vector_clock value exceeds i64::MAX".into(),
                        ));
                    }
                }
                allowed_records.push((rec, rec_tenant));
            }
            Ok(())
        })();

        // Record non-deduplicated residency violations into the mesh registry and collect
        // database-level violations to persist after releasing `st`.
        let mut db_violations_to_record: Vec<(GeoOperation, String, String, String)> = Vec::new();
        let blocked_tenants: Vec<String> = blocked_by_tenant.keys().cloned().collect();
        let first_block_error: Option<String> = blocked_by_tenant
            .values()
            .next()
            .map(|(_, _, _, _, _, r)| {
                format!(
                    "{r} ({violations_blocked} record(s) blocked in batch {})",
                    header.batch_seq
                )
            });
        if validation_res.is_ok() && !blocked_by_tenant.is_empty() {
            let now_inst = Instant::now();
            if st.residency_block_dedup.len() >= MAX_RECEIVER_RESIDENCY_DEDUP_ENTRIES {
                st.residency_block_dedup
                    .retain(|_, (_, _, at)| at.elapsed() < RECEIVER_RESIDENCY_DEDUP_WINDOW);
                if st.residency_block_dedup.len() >= MAX_RECEIVER_RESIDENCY_DEDUP_ENTRIES {
                    st.residency_block_dedup.clear();
                }
            }
            for (tenant, (op, min_lsn, max_lsn, count, mode, reason)) in &blocked_by_tenant {
                let dkey = (header.source_region.clone(), tenant.clone());
                let is_recent_dup = st.residency_block_dedup.get(&dkey).is_some_and(
                    |&(prev_min, prev_max, prev_at)| {
                        prev_min == *min_lsn
                            && prev_max == *max_lsn
                            && prev_at.elapsed() < RECEIVER_RESIDENCY_DEDUP_WINDOW
                    },
                );
                if is_recent_dup {
                    continue;
                }
                st.residency_block_dedup
                    .insert(dkey, (*min_lsn, *max_lsn, now_inst));
                for _ in 0..*count {
                    self.registry.record_violation_inner(
                        *op,
                        tenant,
                        Some(header.source_region.clone()),
                        &self.local_region,
                        mode,
                        reason,
                        false,
                    );
                    db_violations_to_record.push((
                        *op,
                        tenant.clone(),
                        mode.clone(),
                        reason.clone(),
                    ));
                }
                any_violation_audit = true;
            }
        }

        // RT4-P1-3: Persist batched residency violation audit entries ONCE outside the per-record loop.
        if any_violation_audit {
            let _ = self.registry.save();
        }
        if let Err(err) = validation_res {
            drop(st);
            if let Some((op, tenant, src, mode, reason)) = fatal_violation {
                self.db.record_wan_residency_violations(
                    &src,
                    &self.local_region,
                    header.batch_seq,
                    &[(op, tenant, mode, reason)],
                );
            }
            return Err(err);
        }
        if !quarantine_all_tenant_mismatches
            && quarantined_in_batch > 0
            && quarantined_in_batch == records.len() as u64
            && let Some(reason) = first_quarantine_reason
        {
            drop(st);
            if let Some((op, tenant, src, mode, detail)) = first_quarantine_violation {
                self.db.record_wan_residency_violations(
                    &src,
                    &self.local_region,
                    header.batch_seq,
                    &[(op, tenant, mode, detail)],
                );
            }
            return Err(DbError::PermissionDenied(reason));
        }
        if quarantined_in_batch > 0 {
            self.inbound_records_quarantined
                .fetch_add(quarantined_in_batch, AtomicOrdering::Relaxed);
        }

        // Phase B: Serialize inbound peer conflict resolution and storage apply against local
        // LWW writes (`state -> dedup_import_lock` lock order), draining any already-committed
        // local LWW changes first so storage commit order and conflict-table stamp order never
        // invert under concurrent writes. A drain failure on an already-committed local span is
        // logged and never stalls inbound peer apply.
        let dedup_guard = self.db.lock_dedup_import()?;
        if let Err(e) = self.drain_staged_events_locked(&mut st) {
            eprintln!(
                "[trajectdb] WAN staged local span drain error before inbound apply (already committed locally): {e}"
            );
        }

        // Stage ALL in-memory state mutations so any failure leaves `st` 100% untouched!
        let mut staged_hlc = st.hlc.clone();
        let mut staged_vc = st.vector_clock.clone();
        let mut staged_conflicts: HashMap<ConflictKey, ResolvedEntry> = HashMap::new();
        let mut staged_table_ops: Vec<StagedTableOp> = Vec::new();
        let mut staged_stats = st.conflict_stats.clone();

        let mut spans_to_ingest: Vec<Span> = Vec::new();
        let mut span_wan_tenants: Vec<String> = Vec::new();
        let mut proven_winners: HashSet<SpanLwwKey> = HashSet::new();
        let mut span_conflict_keys: Vec<(SpanLwwKey, ConflictKey)> = Vec::new();
        let mut applied_records = 0u64;
        let mut conflicts_resolved = 0u64;
        let mut batch_vc = RegionVectorClock::new();
        let now_ns = now_unix_nanos();

        for (rec, rec_tenant) in &allowed_records {
            // 3. Validate & advance staged HLC (strictly bounded future drift + <= i64::MAX)
            //    and causal vector clock.
            let _ = staged_hlc.try_receive_at(now_ns, rec.stamp.hlc())?;
            staged_vc.merge(&rec.vector_clock);
            staged_vc.observe(&rec.stamp.region_id, rec.stamp.lsn);
            if staged_vc.entries.len() > MAX_VECTOR_CLOCK_ENTRIES {
                return Err(DbError::PayloadTooLarge(format!(
                    "merged vector_clock size {} exceeds MAX_VECTOR_CLOCK_ENTRIES ({MAX_VECTOR_CLOCK_ENTRIES})",
                    staged_vc.entries.len()
                )));
            }
            batch_vc.merge(&rec.vector_clock);
            batch_vc.observe(&rec.stamp.region_id, rec.stamp.lsn);

            // 4. Deterministic active-active LWW conflict resolution into staged state.
            let prev_won = staged_stats.conflicts_won;
            let prev_lost = staged_stats.conflicts_lost;
            match &rec.op {
                WanRecordOp::SpanUpsert { .. } | WanRecordOp::SpanDelete { .. } => {
                    self.hydrate_span_conflict_entry(&st, &mut staged_conflicts, rec);
                    let (sp_opt, was_proven_winner) = resolve_and_prepare_span_staged_ex(
                        &st.conflict_table,
                        &mut staged_conflicts,
                        &mut staged_stats,
                        rec,
                    )?;
                    if let Some(sp) = sp_opt {
                        let lww_key = sp.lww_key();
                        if was_proven_winner {
                            proven_winners.insert(lww_key.clone());
                        }
                        span_conflict_keys.push((lww_key, rec.conflict_key()));
                        spans_to_ingest.push(sp);
                        span_wan_tenants.push(rec_tenant.clone());
                        applied_records += 1;
                    }
                }
                WanRecordOp::TableRowUpsert { .. } | WanRecordOp::TableRowDelete { .. } => {
                    if resolve_and_stage_table_row(
                        &st.conflict_table,
                        &mut staged_conflicts,
                        &mut staged_stats,
                        &mut staged_table_ops,
                        rec,
                    ) {
                        applied_records += 1;
                    }
                }
                WanRecordOp::Skipped => {}
            }
            if staged_stats.conflicts_won > prev_won || staged_stats.conflicts_lost > prev_lost {
                conflicts_resolved += 1;
            }
        }

        // 5. Commit all winning spans atomically into local `TrajectDb` BEFORE advancing checkpoint!
        //    A peer's records are never queued for WAN shipping again (no echo back to the peer).
        let mut wan_lww_outcome = None;
        if !spans_to_ingest.is_empty() {
            let _no_feed = WanFeedSuppressGuard::new();
            let out = self.db.apply_wan_winning_spans_locked(
                &dedup_guard,
                spans_to_ingest,
                &proven_winners,
                &span_wan_tenants,
            )?;
            let applied_map: HashMap<SpanLwwKey, u64> =
                out.applied_versions.iter().cloned().collect();
            for (lww_key, ck) in &span_conflict_keys {
                if let Some(&eff_ver) = applied_map.get(lww_key) {
                    if let Some(entry) = staged_conflicts.get_mut(ck) {
                        entry.local_db_version = entry.local_db_version.max(eff_ver);
                    }
                } else {
                    // Storage rejected the peer record as stale against a newer stored stamp or
                    // newer local row/tombstone (e.g. after a restart); do not record the stale stamp.
                    staged_conflicts.remove(ck);
                    applied_records = applied_records.saturating_sub(1);
                }
            }
            wan_lww_outcome = Some(out);
        }

        // 6. Atomically advance and persist `TWNC01` per-peer checkpoint & HLC watermark!
        let hwm = if let Some(deferred_seq) = deferred_seq_opt {
            st.checkpoints.record_deferred_applied(
                &header.source_region,
                deferred_seq,
                applied_records,
                &batch_vc,
                staged_hlc.current(),
            )?
        } else {
            st.checkpoints.record_applied_with_hlc(
                &header.source_region,
                header.batch_seq,
                header.max_lsn,
                applied_records,
                &batch_vc,
                staged_hlc.current(),
            )?
        };

        // 7. RT4-P1-4: Commit staged in-memory state ONLY AFTER both DB ingest & checkpoint succeed!
        st.hlc = staged_hlc;
        st.vector_clock = staged_vc;
        st.conflict_stats = staged_stats;
        for (k, v) in staged_conflicts {
            st.conflict_table.insert(k, v);
        }
        for (tenant, table, pk, val_opt) in staged_table_ops {
            match val_opt {
                Some(row) => {
                    st.table_rows.insert((tenant, table, pk), row);
                }
                None => {
                    st.table_rows.remove(&(tenant, table, pk));
                }
            }
        }
        self.bound_conflict_table(&mut st);
        drop(dedup_guard);
        drop(st);

        if let Some(out) = wan_lww_outcome {
            out.finish_stateless_rollup_publish(&self.db);
        }

        if !db_violations_to_record.is_empty() {
            self.db.record_wan_residency_violations(
                &header.source_region,
                &self.local_region,
                header.batch_seq,
                &db_violations_to_record,
            );
        }

        Ok(WanBatchAck {
            accepted: true,
            duplicate: false,
            batch_seq: header.batch_seq,
            applied_records,
            conflicts_resolved,
            violations_blocked,
            blocked_tenants,
            high_water_seq: hwm,
            ack_timestamp_ns: now_unix_nanos(),
            error: first_block_error,
        })
    }

    /// Return live RPO lag & compression telemetry for a specific outbound peer.
    pub fn lag_report(&self, peer_region: &RegionId) -> Result<Option<RegionLagReport>> {
        let st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(st
            .peers
            .get(peer_region)
            .map(|p| build_lag_report(&self.local_region, peer_region, p, &st.log)))
    }

    /// Return live RPO lag & compression telemetry for every registered outbound peer.
    pub fn all_lag_reports(&self) -> Result<Vec<RegionLagReport>> {
        let st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(st
            .peers
            .iter()
            .map(|(peer, p)| build_lag_report(&self.local_region, peer, p, &st.log))
            .collect())
    }

    /// Return a snapshot of this region's causal [`RegionVectorClock`].
    pub fn vector_clock(&self) -> Result<RegionVectorClock> {
        let st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(st.vector_clock.clone())
    }

    /// Return cumulative deterministic conflict-resolution statistics.
    pub fn conflict_stats(&self) -> Result<ConflictResolutionStats> {
        let st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(st.conflict_stats.clone())
    }

    /// Inspect durable inbound checkpoint state for `peer_region`.
    pub fn peer_checkpoint(&self, peer_region: &RegionId) -> Result<Option<PeerCheckpoint>> {
        let st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(st.checkpoints.get_peer(peer_region))
    }

    /// Inspect the winning [`LwwStamp`] currently held for a [`ConflictKey`].
    pub fn winning_stamp(&self, key: &ConflictKey) -> Result<Option<LwwStamp>> {
        let st = self
            .state
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(st.conflict_table.get(key).map(|e| e.stamp.clone()))
    }
}

fn build_lag_report(
    source_region: &RegionId,
    peer_region: &RegionId,
    p: &PeerOutboundState,
    log: &WanOutboundLog,
) -> RegionLagReport {
    let end = log.end_offset();
    let deferred_bytes: u64 = p.deferred_by_tenant.values().map(|q| q.bytes).sum();
    let deferred_tenants: usize = p.deferred_by_tenant.len();
    let (lag_bytes, retained_bytes) = if p.needs_resync {
        (
            end.saturating_sub(p.acked_offset)
                .saturating_add(p.held.data_bytes)
                .saturating_add(deferred_bytes),
            0,
        )
    } else {
        let lag_floor = peer_retention_floor_offset(p, true);
        let retain_floor = peer_retention_floor_offset(p, log.is_durable());
        (
            end.saturating_sub(lag_floor)
                .saturating_add(p.held.data_bytes)
                .saturating_add(deferred_bytes),
            end.saturating_sub(retain_floor.max(log.first_offset())),
        )
    };
    let now = now_unix_nanos();
    let queue_lag_ms = match p.pending_queue.front() {
        Some(oldest) => now.saturating_sub(oldest.created_ns) / 1_000_000,
        None => 0,
    };
    let held_lag_ms = p.held.oldest_lag_ms(now);
    let resync_lag_ms = if p.needs_resync && p.needs_resync_since_ns > 0 {
        (now.saturating_sub(p.needs_resync_since_ns) / 1_000_000).max(1)
    } else {
        0
    };
    let lag_ms = queue_lag_ms.max(held_lag_ms).max(resync_lag_ms);
    let compression_ratio = if p.bytes_shipped_compressed > 0 {
        (p.bytes_raw as f64) / (p.bytes_shipped_compressed as f64)
    } else {
        1.0
    };
    RegionLagReport {
        source_region: source_region.clone(),
        peer_region: peer_region.clone(),
        lag_ms,
        pending_batches: p.pending_queue.len().saturating_add(deferred_tenants),
        batches_shipped: p.batches_shipped,
        records_shipped: p.records_shipped,
        records_filtered_residency: p.records_filtered_residency,
        records_held_unregistered: p.held.record_count as u64,
        records_held_overflow_dropped: p.held.overflow_dropped,
        bytes_shipped_compressed: p.bytes_shipped_compressed,
        bytes_raw: p.bytes_raw,
        compression_ratio,
        last_ack_ns: p.last_ack_ns,
        high_water_acked_seq: p.high_water_acked_seq,
        violations_blocked: p.violations_blocked,
        last_error: p.last_error.clone(),
        lag_bytes,
        retained_bytes,
        state: if p.needs_resync {
            "needs_resync"
        } else {
            "streaming"
        },
        resync_reason: p.resync_reason.clone(),
    }
}

/// Read back the winning stamp that [`apply_geo_attrs_to_span`] stored on a span.
pub(crate) fn stored_span_stamp(sp: &Span) -> Option<LwwStamp> {
    let int = |key: &str| sp.attributes.get(key).and_then(|v| v.as_u64());
    let region = sp
        .attributes
        .get(ATTR_GEO_ORIGIN_REGION)
        .and_then(|v| v.as_str())
        .and_then(|s| RegionId::new(s).ok())?;
    Some(LwwStamp {
        hlc_ts_ns: int(ATTR_GEO_HLC_TS_NS)?,
        hlc_logical: u32::try_from(int(ATTR_GEO_HLC_LOGICAL)?).ok()?,
        region_id: region,
        lsn: int(ATTR_GEO_ORIGIN_LSN)?,
        is_deleted: sp.is_lww_deleted(),
    })
}

fn apply_geo_attrs_to_span(span: &mut Span, stamp: &LwwStamp) {
    span.attributes.insert(
        ATTR_GEO_HLC_TS_NS.into(),
        JsonValue::Int(stamp.hlc_ts_ns.min(i64::MAX as u64) as i64),
    );
    span.attributes.insert(
        ATTR_GEO_HLC_LOGICAL.into(),
        JsonValue::Int(stamp.hlc_logical as i64),
    );
    span.attributes.insert(
        ATTR_GEO_ORIGIN_REGION.into(),
        JsonValue::String(stamp.region_id.as_str().into()),
    );
    span.attributes.insert(
        ATTR_GEO_ORIGIN_LSN.into(),
        JsonValue::Int(stamp.lsn.min(i64::MAX as u64) as i64),
    );
}

/// Derive a durable, strictly monotonic `_version` from the winning [`LwwStamp`] so restarts
/// NEVER reset `_version` back to `1` and lose newer updates in `TrajectDb::ingest_spans_lww`!
fn derive_durable_db_version(stamp: &LwwStamp) -> u64 {
    stamp
        .hlc_ts_ns
        .saturating_add(stamp.hlc_logical as u64)
        .max(1)
        .min(i64::MAX as u64)
}

fn resolve_lww_key_staged_ex(
    base_table: &HashMap<ConflictKey, ResolvedEntry>,
    staged_table: &mut HashMap<ConflictKey, ResolvedEntry>,
    stats: &mut ConflictResolutionStats,
    key: ConflictKey,
    incoming: &LwwStamp,
) -> Option<(u64, bool)> {
    let derived = derive_durable_db_version(incoming);
    let existing_opt = staged_table
        .get(&key)
        .or_else(|| base_table.get(&key))
        .cloned();
    if let Some(existing) = existing_opt {
        match incoming.cmp(&existing.stamp) {
            Ordering::Greater => {
                if incoming.hlc_ts_ns == existing.stamp.hlc_ts_ns
                    && incoming.hlc_logical == existing.stamp.hlc_logical
                    && incoming.region_id != existing.stamp.region_id
                {
                    stats.ties_broken_by_region = stats.ties_broken_by_region.saturating_add(1);
                }
                stats.conflicts_won = stats.conflicts_won.saturating_add(1);
                let next_ver = derived
                    .max(existing.local_db_version.saturating_add(1))
                    .min(i64::MAX as u64);
                staged_table.insert(
                    key,
                    ResolvedEntry {
                        stamp: incoming.clone(),
                        local_db_version: next_ver,
                    },
                );
                Some((next_ver, true))
            }
            Ordering::Equal => {
                stats.duplicates_ignored = stats.duplicates_ignored.saturating_add(1);
                None
            }
            Ordering::Less => {
                if incoming.hlc_ts_ns == existing.stamp.hlc_ts_ns
                    && incoming.hlc_logical == existing.stamp.hlc_logical
                    && incoming.region_id != existing.stamp.region_id
                {
                    stats.ties_broken_by_region = stats.ties_broken_by_region.saturating_add(1);
                }
                stats.conflicts_lost = stats.conflicts_lost.saturating_add(1);
                None
            }
        }
    } else {
        stats.applied_new = stats.applied_new.saturating_add(1);
        staged_table.insert(
            key,
            ResolvedEntry {
                stamp: incoming.clone(),
                local_db_version: derived,
            },
        );
        Some((derived, false))
    }
}

fn resolve_lww_key_staged(
    base_table: &HashMap<ConflictKey, ResolvedEntry>,
    staged_table: &mut HashMap<ConflictKey, ResolvedEntry>,
    stats: &mut ConflictResolutionStats,
    key: ConflictKey,
    incoming: &LwwStamp,
) -> Option<u64> {
    resolve_lww_key_staged_ex(base_table, staged_table, stats, key, incoming).map(|(v, _)| v)
}

fn resolve_lww_key(
    st: &mut WanStreamState,
    key: ConflictKey,
    incoming: &LwwStamp,
) -> Option<u64> {
    let mut staged = HashMap::new();
    let res = resolve_lww_key_staged(
        &st.conflict_table,
        &mut staged,
        &mut st.conflict_stats,
        key,
        incoming,
    );
    for (k, v) in staged {
        st.conflict_table.insert(k, v);
    }
    res
}

fn resolve_and_prepare_span_staged_ex(
    base_table: &HashMap<ConflictKey, ResolvedEntry>,
    staged_table: &mut HashMap<ConflictKey, ResolvedEntry>,
    stats: &mut ConflictResolutionStats,
    rec: &WanWalRecord,
) -> Result<(Option<Span>, bool)> {
    let key = rec.conflict_key();
    let Some((db_version, proven_winner)) =
        resolve_lww_key_staged_ex(base_table, staged_table, stats, key, &rec.stamp)
    else {
        return Ok((None, false));
    };
    match &rec.op {
        WanRecordOp::SpanUpsert { span } => {
            let mut sp = (**span).clone();
            let wire_col = wire_declared_custom_oidc_col(&sp).map(str::to_string);
            sp.attributes.remove(ATTR_GEO_TENANT_COL);
            sp.attributes.remove(ATTR_WAN_TENANT_PROVENANCE);
            if !rec.stamp.is_deleted
                && matches!(extract_optional_std_span_tenant(&sp), Ok(None))
                && let Ok(canon_tenant) = validate_tenant_id(&rec.tenant_id)
                && canon_tenant != DEFAULT_UNSCOPED_WAN_TENANT
            {
                let prov = if let Some(col) = wire_col.as_deref().filter(|col| {
                    matches!(
                        extract_aux_oidc_tenant(&sp, Some(col)),
                        Ok(Some(ref t)) if t == &canon_tenant
                    )
                }) {
                    format!("col:{col}={canon_tenant}")
                } else if !sp.user_id.trim().is_empty()
                    && validate_tenant_id(&sp.user_id).ok().as_deref()
                        == Some(canon_tenant.as_str())
                {
                    format!("user_id={canon_tenant}")
                } else {
                    format!("tenant={canon_tenant}")
                };
                sp.attributes
                    .insert(ATTR_WAN_TENANT_PROVENANCE.into(), JsonValue::String(prov));
            }
            apply_geo_attrs_to_span(&mut sp, &rec.stamp);
            sp.attributes.insert(
                "_version".into(),
                JsonValue::Int(db_version.min(i64::MAX as u64) as i64),
            );
            sp.attributes.remove("_peerdb_version");
            // Full-identity tombstones travel with the original span fields.
            // The older ID-only SpanDelete operation remains unscoped.
            if rec.stamp.is_deleted {
                sp.attributes.insert("is_deleted".into(), JsonValue::Bool(true));
            } else {
                sp.attributes.remove("is_deleted");
                sp.attributes.remove("_peerdb_is_deleted");
            }
            Ok((Some(sp), proven_winner))
        }
        WanRecordOp::SpanDelete { trace_id, span_id } => {
            let mut attrs = BTreeMap::new();
            let canonical_tenant = rec.tenant_id.trim().to_ascii_lowercase();
            if !canonical_tenant.is_empty() {
                attrs.insert(
                    "tenant_id".into(),
                    JsonValue::String(canonical_tenant),
                );
            }
            attrs.insert(
                "_version".into(),
                JsonValue::Int(db_version.min(i64::MAX as u64) as i64),
            );
            attrs.insert("is_deleted".into(), JsonValue::Bool(true));
            let mut tomb = Span {
                trace_id: *trace_id,
                span_id: *span_id,
                start_ns: rec.stamp.hlc_ts_ns,
                end_ns: rec.stamp.hlc_ts_ns,
                attributes: attrs,
                ..Span::default()
            };
            apply_geo_attrs_to_span(&mut tomb, &rec.stamp);
            Ok((Some(tomb), proven_winner))
        }
        _ => Ok((None, false)),
    }
}

fn resolve_and_prepare_span_staged(
    base_table: &HashMap<ConflictKey, ResolvedEntry>,
    staged_table: &mut HashMap<ConflictKey, ResolvedEntry>,
    stats: &mut ConflictResolutionStats,
    rec: &WanWalRecord,
) -> Result<Option<Span>> {
    resolve_and_prepare_span_staged_ex(base_table, staged_table, stats, rec).map(|(sp, _)| sp)
}

type StagedTableOp = (String, String, String, Option<BTreeMap<String, JsonValue>>);

fn resolve_and_stage_table_row(
    base_table: &HashMap<ConflictKey, ResolvedEntry>,
    staged_table: &mut HashMap<ConflictKey, ResolvedEntry>,
    stats: &mut ConflictResolutionStats,
    staged_ops: &mut Vec<StagedTableOp>,
    rec: &WanWalRecord,
) -> bool {
    let key = rec.conflict_key();
    if resolve_lww_key_staged(base_table, staged_table, stats, key, &rec.stamp).is_none() {
        return false;
    }
    let canonical_tenant = rec.tenant_id.trim().to_ascii_lowercase();
    match &rec.op {
        WanRecordOp::TableRowUpsert { table, pk, row } => {
            staged_ops.push((canonical_tenant, table.clone(), pk.clone(), Some(row.clone())));
            true
        }
        WanRecordOp::TableRowDelete { table, pk } => {
            staged_ops.push((canonical_tenant, table.clone(), pk.clone(), None));
            true
        }
        _ => false,
    }
}

fn apply_table_row_record(st: &mut WanStreamState, rec: &WanWalRecord) -> bool {
    let key = rec.conflict_key();
    if resolve_lww_key(st, key, &rec.stamp).is_none() {
        return false;
    }
    let canonical_tenant = rec.tenant_id.trim().to_ascii_lowercase();
    match &rec.op {
        WanRecordOp::TableRowUpsert { table, pk, row } => {
            st.table_rows.insert(
                (canonical_tenant, table.clone(), pk.clone()),
                row.clone(),
            );
            true
        }
        WanRecordOp::TableRowDelete { table, pk } => {
            st.table_rows
                .remove(&(canonical_tenant, table.clone(), pk.clone()));
            true
        }
        _ => false,
    }
}

fn serialize_wal_batch_payload(records: &[WanWalRecord]) -> Vec<u8> {
    serialize_wal_batch_payload_with_flags(records, None)
}

fn serialize_wal_batch_payload_with_flags(
    records: &[WanWalRecord],
    deferred_seq: Option<u64>,
) -> Vec<u8> {
    let mut root = BTreeMap::new();
    root.insert(
        "records".into(),
        JsonValue::Array(records.iter().map(|r| r.to_json()).collect()),
    );
    if let Some(seq) = deferred_seq {
        root.insert("deferred_retry".into(), JsonValue::Bool(true));
        root.insert("deferred_seq".into(), u64_to_json_int(seq));
    }
    JsonValue::Object(root).to_canonical_string().into_bytes()
}

fn deserialize_wal_batch_payload(raw: &[u8]) -> Result<Vec<WanWalRecord>> {
    deserialize_wal_batch_payload_with_flags(raw).map(|(recs, _)| recs)
}

fn deserialize_wal_batch_payload_with_flags(raw: &[u8]) -> Result<(Vec<WanWalRecord>, Option<u64>)> {
    let s = std::str::from_utf8(raw)
        .map_err(|_| DbError::Corruption("TWAN01 batch payload is not valid UTF-8".into()))?;
    let v = json::parse(s)?;
    let arr = v
        .get("records")
        .and_then(|x| x.as_array())
        .ok_or_else(|| DbError::Corruption("TWAN01 batch payload missing records array".into()))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(WanWalRecord::from_json(item)?);
    }
    let deferred_retry = v
        .get("deferred_retry")
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    let deferred_seq = if deferred_retry {
        let seq = v
            .get("deferred_seq")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        Some(seq)
    } else {
        None
    };
    Ok((out, deferred_seq))
}

// ============================================================================
// Section 6: Real Loopback / WAN TCP + TLS 1.3 (PQ X25519MLKEM768) Transport
// ============================================================================

/// Transport authentication & TLS 1.3 / mTLS configuration for WAN TCP links.
#[derive(Clone)]
pub struct WanAuthConfig {
    pub hmac_secret: Option<[u8; 32]>,
    pub require_hmac: bool,
    pub tls_server: Option<TlsServerConfig>,
    pub tls_client: Option<TlsClientConfig>,
    pub tls_server_name: Option<String>,
    pub io_timeout: Duration,
    /// When `true`, bind each incoming TWAN01 frame's claimed `source_region` to a verified
    /// X.509 client certificate identity (either via `allowed_peer_identities` or exact SAN
    /// `<source_region>` / `wan.<source_region>`).
    pub verify_peer_region_identity: bool,
    /// Optional explicit `region_id -> exact X.509 SAN` allowlist for WAN mTLS peers.
    pub allowed_peer_identities: BTreeMap<String, String>,
}

impl WanAuthConfig {
    /// Returns `true` if peer authentication is enforced via HMAC-SHA256 or dedicated mutual TLS
    /// with peer/region identity binding.
    pub fn has_peer_auth(&self) -> bool {
        self.hmac_secret.is_some()
            || self.require_hmac
            || (self
                .tls_server
                .as_ref()
                .is_some_and(|t| t.require_client_auth)
                && (self.verify_peer_region_identity || !self.allowed_peer_identities.is_empty()))
    }
}

impl Default for WanAuthConfig {
    fn default() -> Self {
        Self {
            hmac_secret: None,
            require_hmac: false,
            tls_server: None,
            tls_client: None,
            tls_server_name: None,
            io_timeout: Duration::from_secs(5),
            verify_peer_region_identity: false,
            allowed_peer_identities: BTreeMap::new(),
        }
    }
}

impl Drop for WanAuthConfig {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.hmac_secret {
            zeroize_bytes(s);
        }
    }
}

/// Real TCP / TLS 1.3 (`X25519MLKEM768` PQ hybrid) WAN replication server listening for
/// incoming compressed `TWAN01` WAL batches from remote regions.
pub struct WanTcpServer {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    last_pq_kx: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
    accept_thread: Option<thread::JoinHandle<()>>,
}

impl WanTcpServer {
    /// Bind and spawn a live `WanTcpServer` on `bind_addr` (supports `"127.0.0.1:0"`).
    pub fn spawn(
        bind_addr: &str,
        stream: Arc<WanReplicationStream>,
        auth: WanAuthConfig,
    ) -> Result<Self> {
        let listener = TcpListener::bind(bind_addr).map_err(|e| {
            DbError::Io(std::io::Error::new(
                e.kind(),
                format!("cannot bind --wan-bind {bind_addr}: {e}"),
            ))
        })?;
        listener.set_nonblocking(true).map_err(DbError::Io)?;
        let addr = listener.local_addr().map_err(DbError::Io)?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let last_pq_kx = Arc::new(AtomicBool::new(false));
        let active_conns = Arc::new(AtomicUsize::new(0));

        let sd_clone = Arc::clone(&shutdown);
        let pq_clone = Arc::clone(&last_pq_kx);
        let conns_clone = Arc::clone(&active_conns);

        let handle = thread::Builder::new()
            .name(format!("wan-srv-{}", stream.local_region()))
            .spawn(move || {
                while !sd_clone.load(AtomicOrdering::Acquire) {
                    match listener.accept() {
                        Ok((tcp, _peer_addr)) => {
                            if conns_clone.fetch_add(1, AtomicOrdering::AcqRel)
                                >= MAX_CONCURRENT_WAN_CONNECTIONS
                            {
                                conns_clone.fetch_sub(1, AtomicOrdering::AcqRel);
                                drop(tcp);
                                continue;
                            }
                            let _ = tcp.set_nonblocking(false);
                            let _ = tcp.set_nodelay(true);
                            let stream_ref = Arc::clone(&stream);
                            let auth_clone = auth.clone();
                            let pq_ref = Arc::clone(&pq_clone);
                            let conns_ref = Arc::clone(&conns_clone);
                            let sd_conn = Arc::clone(&sd_clone);
                            let _ = thread::Builder::new()
                                .name("wan-conn".into())
                                .spawn(move || {
                                    handle_wan_connection(
                                        tcp,
                                        stream_ref,
                                        auth_clone,
                                        pq_ref,
                                        sd_conn,
                                    );
                                    conns_ref.fetch_sub(1, AtomicOrdering::AcqRel);
                                });
                        }
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => {
                            if sd_clone.load(AtomicOrdering::Acquire) {
                                break;
                            }
                            thread::sleep(Duration::from_millis(10));
                        }
                    }
                }
            })
            .map_err(DbError::Io)?;

        Ok(Self {
            addr,
            shutdown,
            last_pq_kx,
            active_conns,
            accept_thread: Some(handle),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns `true` if the most recent TLS connection negotiated post-quantum `X25519MLKEM768`.
    pub fn last_negotiated_pq_kx(&self) -> bool {
        self.last_pq_kx.load(AtomicOrdering::Acquire)
    }

    pub fn active_connections(&self) -> usize {
        self.active_conns.load(AtomicOrdering::Acquire)
    }

    /// Gracefully stop accepting connections and join the accept loop thread.
    pub fn shutdown(&mut self) {
        self.shutdown.store(true, AtomicOrdering::Release);
        // Nudge listener in case blocking occurred on any platform.
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(50));
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for WanTcpServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn verify_wan_peer_identity(
    conn: &MaybeTlsStream,
    auth: &WanAuthConfig,
    claimed_source_region: &RegionId,
) -> Result<()> {
    let require_id = auth.verify_peer_region_identity || !auth.allowed_peer_identities.is_empty();
    if !require_id {
        return Ok(());
    }
    if !conn.is_tls() {
        return Err(DbError::PermissionDenied(
            "WAN peer identity verification requires mutual TLS client certificate".into(),
        ));
    }
    let region_key = claimed_source_region.as_str();
    let matched = if !auth.allowed_peer_identities.is_empty() {
        auth.allowed_peer_identities
            .get(region_key)
            .is_some_and(|expected_san| conn.peer_has_exact_identity(expected_san))
    } else {
        conn.peer_has_exact_identity(region_key)
            || conn.peer_has_exact_identity(&format!("wan.{region_key}"))
    };
    if !matched {
        return Err(DbError::PermissionDenied(format!(
            "WAN peer certificate identity does not match claimed source_region '{region_key}'"
        )));
    }
    Ok(())
}

fn handle_wan_connection(
    tcp: TcpStream,
    stream: Arc<WanReplicationStream>,
    auth: WanAuthConfig,
    last_pq_kx: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
) {
    let io_timeout = auth.io_timeout.max(Duration::from_millis(200));
    let _ = tcp.set_read_timeout(Some(io_timeout));
    let _ = tcp.set_write_timeout(Some(io_timeout));

    let mut conn = match &auth.tls_server {
        Some(tls_cfg) => {
            let deadline = Instant::now() + io_timeout;
            match tls_cfg.accept_with_deadline(tcp, deadline) {
                Ok(s) => {
                    // Defense-in-depth: whenever server TLS is configured with a client CA,
                    // verify that a client certificate chain was actually negotiated.
                    if tls_cfg.require_client_auth && s.peer_cert_identities().is_none() {
                        return;
                    }
                    if s.is_post_quantum_kx() {
                        last_pq_kx.store(true, AtomicOrdering::Release);
                    }
                    s
                }
                Err(_) => return,
            }
        }
        None => MaybeTlsStream::Plain(tcp),
    };
    let _ = conn.set_read_timeout(Some(io_timeout));
    let _ = conn.set_write_timeout(Some(io_timeout));
    let is_tls = conn.is_tls();
    let hmac_key = auth.hmac_secret.or_else(|| stream.hmac_secret());
    let require_hmac = auth.require_hmac || stream.require_hmac() || hmac_key.is_some();

    while !shutdown.load(AtomicOrdering::Acquire) {
        let frame_deadline = Instant::now() + io_timeout;
        let frame_res = read_wan_frame_from_conn_with_deadline(
            &mut conn,
            hmac_key.as_ref(),
            require_hmac,
            frame_deadline,
        );
        let (header, payload) = match frame_res {
            Ok(pair) => pair,
            Err(DbError::Io(ref e))
                if matches!(
                    e.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::BrokenPipe
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(err) => {
                // Send explicit NACK frame on protocol/tamper/oversized/auth error then close.
                let nack = WanBatchAck {
                    accepted: false,
                    duplicate: false,
                    batch_seq: 0,
                    applied_records: 0,
                    conflicts_resolved: 0,
                    violations_blocked: 0,
                    blocked_tenants: Vec::new(),
                    high_water_seq: 0,
                    ack_timestamp_ns: now_unix_nanos(),
                    error: Some(err.to_string()),
                };
                let ack_meta = WanFrameMeta {
                    msg_type: WanFrameType::BatchAck,
                    source_region: stream.local_region().clone(),
                    target_region: stream.local_region().clone(),
                    batch_seq: 0,
                    min_lsn: 0,
                    max_lsn: 0,
                    timestamp_ns: now_unix_nanos(),
                };
                let ack_bytes = nack.to_json().to_canonical_string().into_bytes();
                if let Ok((wire, _, _)) = encode_wan_frame(
                    &ack_meta,
                    &ack_bytes,
                    WanCompression::None,
                    hmac_key.as_ref(),
                ) {
                    let _ = conn.write_all(&wire);
                    let _ = conn.flush();
                }
                break;
            }
        };

        let ack = match verify_wan_peer_identity(&conn, &auth, &header.source_region)
            .and_then(|()| stream.apply_decoded_batch_for_peer(&header, &payload, is_tls))
        {
            Ok(ack) => ack,
            Err(err) => WanBatchAck {
                accepted: false,
                duplicate: false,
                batch_seq: header.batch_seq,
                applied_records: 0,
                conflicts_resolved: 0,
                violations_blocked: 1,
                blocked_tenants: Vec::new(),
                high_water_seq: 0,
                ack_timestamp_ns: now_unix_nanos(),
                error: Some(err.to_string()),
            },
        };

        let ack_meta = WanFrameMeta {
            msg_type: WanFrameType::BatchAck,
            source_region: stream.local_region().clone(),
            target_region: header.source_region.clone(),
            batch_seq: header.batch_seq,
            min_lsn: header.min_lsn,
            max_lsn: header.max_lsn,
            timestamp_ns: now_unix_nanos(),
        };
        let mut ack_json = ack.to_json();
        if let JsonValue::Object(ref mut m) = ack_json {
            m.insert(
                "wan_caps".into(),
                u64_to_json_int(WAN_CAP_EXTENDED_TENANTS),
            );
        }
        let ack_bytes = ack_json.to_canonical_string().into_bytes();
        let Ok((ack_wire, _, _)) = encode_wan_frame(
            &ack_meta,
            &ack_bytes,
            WanCompression::None,
            hmac_key.as_ref(),
        ) else {
            break;
        };
        if conn.write_all(&ack_wire).is_err() || conn.flush().is_err() {
            break;
        }
    }
}

/// Real TCP / TLS 1.3 (`X25519MLKEM768` PQ hybrid) WAN batch sender.
#[derive(Clone)]
pub struct WanTcpSender {
    endpoint: String,
    auth: WanAuthConfig,
    expected_peer: Option<RegionId>,
}

impl WanTcpSender {
    pub fn new(endpoint: impl Into<String>, auth: WanAuthConfig) -> Self {
        Self {
            endpoint: endpoint.into(),
            auth,
            expected_peer: None,
        }
    }

    pub fn with_expected_peer(mut self, peer: RegionId) -> Self {
        self.expected_peer = Some(peer);
        self
    }

    pub fn is_tls(&self) -> bool {
        self.auth.tls_client.is_some()
    }

    /// Connect to peer endpoint (upgrading to TLS 1.3 / PQ `X25519MLKEM768` mTLS if configured),
    /// transmit a pre-framed `TWAN01` wire frame, and return `(WanBatchAck, used_pq_kx)`.
    pub fn send_raw_frame(&self, wire_frame: &[u8]) -> Result<(WanBatchAck, bool)> {
        let (ack, used_pq, _caps) = self.send_raw_frame_with_caps(wire_frame)?;
        Ok((ack, used_pq))
    }

    fn send_raw_frame_with_caps(&self, wire_frame: &[u8]) -> Result<(WanBatchAck, bool, u64)> {
        let timeout = self.auth.io_timeout.max(Duration::from_millis(200));
        // Best-effort parse of outbound frame header prefix so ACK peer & batch_seq are strictly
        // correlated (while still allowing raw malformed frames to be sent in negative tests).
        let sent_meta = parse_wan_frame_header_prefix(wire_frame);

        let mut conn = match &self.auth.tls_client {
            Some(tls_cli) => {
                let sni = self
                    .auth
                    .tls_server_name
                    .as_deref()
                    .unwrap_or("localhost");
                tls_cli.connect_addr(&self.endpoint, sni, timeout)?
            }
            None => {
                let sock_addr = self
                    .endpoint
                    .to_socket_addrs()
                    .map_err(|e| {
                        DbError::Http(format!("WAN resolve '{}' failed: {e}", self.endpoint))
                    })?
                    .next()
                    .ok_or_else(|| {
                        DbError::Http(format!("WAN endpoint '{}' resolved no addresses", self.endpoint))
                    })?;
                let tcp = TcpStream::connect_timeout(&sock_addr, timeout)
                    .map_err(|e| DbError::Http(format!("WAN TCP connect failed: {e}")))?;
                let _ = tcp.set_nodelay(true);
                MaybeTlsStream::Plain(tcp)
            }
        };
        let _ = conn.set_read_timeout(Some(timeout));
        let _ = conn.set_write_timeout(Some(timeout));
        let used_pq_kx = conn.is_post_quantum_kx();

        conn.write_all(wire_frame).map_err(DbError::Io)?;
        conn.flush().map_err(DbError::Io)?;

        // RT4-P0-5 & RT4-P1-1: Require HMAC on ACK whenever hmac_secret is configured, and enforce
        // a single bounded per-frame wall-clock deadline!
        let require_ack_hmac = self.auth.require_hmac || self.auth.hmac_secret.is_some();
        let ack_deadline = Instant::now() + timeout;
        let (ack_hdr, ack_raw) = read_wan_frame_from_conn_with_deadline(
            &mut conn,
            self.auth.hmac_secret.as_ref(),
            require_ack_hmac,
            ack_deadline,
        )?;
        if ack_hdr.msg_type != WanFrameType::BatchAck {
            return Err(DbError::Corruption(format!(
                "expected TWAN01 BatchAck response, got {:?}",
                ack_hdr.msg_type
            )));
        }
        // RT4-P0-5: Verify ACK source_region matches expected peer and sent target_region!
        if let Some(ref expected_peer) = self.expected_peer
            && &ack_hdr.source_region != expected_peer
        {
            return Err(DbError::PermissionDenied(format!(
                "TWAN01 BatchAck source_region '{}' does not match expected peer '{}'",
                ack_hdr.source_region, expected_peer
            )));
        }
        if let Some((_, _, ref sent_target, _)) = sent_meta
            && &ack_hdr.source_region != sent_target
        {
            return Err(DbError::PermissionDenied(format!(
                "TWAN01 BatchAck source_region '{}' does not match sent target_region '{}'",
                ack_hdr.source_region, sent_target
            )));
        }
        let ack_str = std::str::from_utf8(&ack_raw)
            .map_err(|_| DbError::Corruption("TWAN01 BatchAck payload non-UTF8".into()))?;
        let ack_val = json::parse(ack_str)?;
        let peer_caps = ack_val
            .get("wan_caps")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let ack = WanBatchAck::from_json(&ack_val)?;
        if ack_hdr.batch_seq != ack.batch_seq {
            return Err(DbError::Corruption(format!(
                "TWAN01 BatchAck header batch_seq {} mismatches payload batch_seq {}",
                ack_hdr.batch_seq, ack.batch_seq
            )));
        }
        // RT4-P0-5: Verify ACK batch_seq matches the sent batch_seq (only permitting batch_seq == 0
        // on explicit protocol-error NACKs where ack.accepted == false)!
        if let Some((_, _, _, sent_batch_seq)) = sent_meta
            && (ack.accepted || ack_hdr.batch_seq != 0)
            && ack_hdr.batch_seq != sent_batch_seq
        {
            return Err(DbError::PermissionDenied(format!(
                "TWAN01 BatchAck batch_seq {} does not match sent batch_seq {}",
                ack_hdr.batch_seq, sent_batch_seq
            )));
        }
        Ok((ack, used_pq_kx, peer_caps))
    }
}

/// Summary report returned by one outbound sync cycle to a peer region.
#[derive(Debug, Clone)]
pub struct PeerSyncReport {
    pub peer_region: RegionId,
    pub batches_sent: usize,
    pub records_applied_remote: u64,
    pub duplicate_acks: u64,
    pub violations_blocked_remote: u64,
    pub used_post_quantum_tls: bool,
}

struct PeerRoute {
    sender: WanTcpSender,
    partitioned: AtomicBool,
}

/// RAII handle for a background asynchronous WAN replication loop.
pub struct WanReplicatorHandle {
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl WanReplicatorHandle {
    pub fn stop(&mut self) {
        self.stop.store(true, AtomicOrdering::Release);
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

impl Drop for WanReplicatorHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Complete Cross-Region Active-Active WAN Replication Node orchestrating local `TrajectDb`,
/// [`GeoResidencyRegistry`], [`WanReplicationStream`], live [`WanTcpServer`], and remote peers.
pub struct WanReplicationMesh {
    stream: Arc<WanReplicationStream>,
    server: Mutex<WanTcpServer>,
    peers: Arc<RwLock<BTreeMap<RegionId, Arc<PeerRoute>>>>,
}

impl WanReplicationMesh {
    /// Start a live active-active WAN replication region node listening on `bind_addr`.
    pub fn start(
        bind_addr: &str,
        db: Arc<TrajectDb>,
        registry: Arc<GeoResidencyRegistry>,
        stream_cfg: WanStreamConfig,
        server_auth: WanAuthConfig,
    ) -> Result<Self> {
        let stream = Arc::new(WanReplicationStream::new(db, registry, stream_cfg)?);
        let server = WanTcpServer::spawn(bind_addr, Arc::clone(&stream), server_auth)?;
        Ok(Self {
            stream,
            server: Mutex::new(server),
            peers: Arc::new(RwLock::new(BTreeMap::new())),
        })
    }

    pub fn local_region(&self) -> &RegionId {
        self.stream.local_region()
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        let srv = self
            .server
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(srv.local_addr())
    }

    pub fn last_server_negotiated_pq_kx(&self) -> bool {
        self.server
            .lock()
            .map(|s| s.last_negotiated_pq_kx())
            .unwrap_or(false)
    }

    pub fn stream(&self) -> &Arc<WanReplicationStream> {
        &self.stream
    }

    /// Add a remote active-active peer region endpoint.
    pub fn add_peer(
        &self,
        peer_region: RegionId,
        endpoint: impl Into<String>,
        client_auth: WanAuthConfig,
    ) -> Result<()> {
        self.stream.register_peer(peer_region.clone())?;
        let mut peers = self
            .peers
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        peers.insert(
            peer_region.clone(),
            Arc::new(PeerRoute {
                sender: WanTcpSender::new(endpoint, client_auth).with_expected_peer(peer_region),
                partitioned: AtomicBool::new(false),
            }),
        );
        Ok(())
    }

    /// Simulate a WAN network partition (or heal) on the link to `peer_region`.
    pub fn set_peer_partitioned(&self, peer_region: &RegionId, partitioned: bool) -> Result<()> {
        let peers = self
            .peers
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let route = peers
            .get(peer_region)
            .ok_or_else(|| DbError::NotFound(format!("WAN peer '{peer_region}' not registered")))?;
        route
            .partitioned
            .store(partitioned, AtomicOrdering::Release);
        Ok(())
    }

    /// Residency-fenced local span write (automatically queued for authorized active-active peers).
    pub fn write_span(&self, span: Span) -> Result<LwwStamp> {
        let (stamp, _) = self.stream.local_write_span(span, None)?;
        Ok(stamp)
    }

    /// Queue already-ingested local spans for outbound WAN replication (`TRA-85`).
    pub fn enqueue_local_spans(&self, spans: &[Span]) -> Result<usize> {
        self.stream.enqueue_local_spans(spans)
    }

    /// Hold committed local span changes for [`Self::flush_staged_local_spans`].
    pub fn stage_local_spans(&self, spans: Vec<Span>) {
        self.stream.stage_local_spans(spans);
    }

    /// Hold a committed local erasure for [`Self::flush_staged_local_spans`].
    pub(crate) fn stage_local_erasure(
        &self,
        scrub: WanOutboundScrubFilter,
        deletes: Vec<WanSpanDeleteTarget>,
    ) {
        self.stream.stage_local_erasure(scrub, deletes);
    }

    /// Stamp and queue every staged local change and erasure, in commit order.
    pub fn flush_staged_local_spans(&self) -> Result<usize> {
        self.stream.flush_staged_local_spans()
    }

    /// Residency-fenced local span write with an explicit HLC timestamp (for deterministic tie tests).
    pub fn write_span_at_hlc(&self, span: Span, hlc_ts_ns: u64) -> Result<LwwStamp> {
        let (stamp, _) = self.stream.local_write_span(span, Some(hlc_ts_ns))?;
        Ok(stamp)
    }

    /// Residency-fenced local span delete tombstone.
    pub fn delete_span(
        &self,
        tenant_id: &str,
        trace_id: TraceId,
        span_id: SpanId,
    ) -> Result<LwwStamp> {
        let (stamp, _) = self
            .stream
            .local_delete_span(tenant_id, trace_id, span_id, None)?;
        Ok(stamp)
    }

    /// Residency-fenced local `(table, pk)` row upsert.
    pub fn write_table_row(
        &self,
        tenant_id: &str,
        table: &str,
        pk: &str,
        row: BTreeMap<String, JsonValue>,
    ) -> Result<LwwStamp> {
        let (stamp, _) = self
            .stream
            .local_write_table_row(tenant_id, table, pk, row, None)?;
        Ok(stamp)
    }

    /// Residency-fenced local `(table, pk)` row upsert at an explicit HLC timestamp.
    pub fn write_table_row_at_hlc(
        &self,
        tenant_id: &str,
        table: &str,
        pk: &str,
        row: BTreeMap<String, JsonValue>,
        hlc_ts_ns: u64,
    ) -> Result<LwwStamp> {
        let (stamp, _) =
            self.stream
                .local_write_table_row(tenant_id, table, pk, row, Some(hlc_ts_ns))?;
        Ok(stamp)
    }

    /// Enqueue residency-filtered batches and drain all pending `TWAN01` frames to `peer_region`.
    pub fn sync_peer(&self, peer_region: &RegionId) -> Result<PeerSyncReport> {
        let route = {
            let peers = self
                .peers
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            peers
                .get(peer_region)
                .cloned()
                .ok_or_else(|| DbError::NotFound(format!("WAN peer '{peer_region}' not found")))?
        };
        sync_peer_inner(&self.stream, peer_region, &route, true)
    }

    /// Sync all registered peers once, returning per-peer sync outcomes.
    pub fn sync_all_peers(&self) -> BTreeMap<RegionId, Result<PeerSyncReport>> {
        let peer_list: Vec<(RegionId, Arc<PeerRoute>)> = self
            .peers
            .read()
            .map(|m| m.iter().map(|(k, v)| (k.clone(), Arc::clone(v))).collect())
            .unwrap_or_default();
        let mut results = BTreeMap::new();
        for (peer_id, route) in peer_list {
            let r = sync_peer_inner(&self.stream, &peer_id, &route, true);
            results.insert(peer_id, r);
        }
        results
    }

    /// Send an explicit raw `TWAN01` frame to `peer_region` (e.g. for duplicate replay testing).
    pub fn send_raw_frame_to_peer(
        &self,
        peer_region: &RegionId,
        wire_frame: &[u8],
    ) -> Result<WanBatchAck> {
        let route = {
            let peers = self
                .peers
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            peers
                .get(peer_region)
                .cloned()
                .ok_or_else(|| DbError::NotFound(format!("WAN peer '{peer_region}' not found")))?
        };
        if route.partitioned.load(AtomicOrdering::Acquire) {
            return Err(DbError::Http(format!(
                "WAN link to peer '{peer_region}' is partitioned"
            )));
        }
        let (ack, _) = route.sender.send_raw_frame(wire_frame)?;
        Ok(ack)
    }

    /// Spawn a background asynchronous replicator thread that continuously ships queued batches.
    pub fn spawn_background_replicator(&self, poll_interval: Duration) -> Result<WanReplicatorHandle> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_ref = Arc::clone(&stop);
        let stream_ref = Arc::clone(&self.stream);
        let peers_ref = Arc::clone(&self.peers);
        let interval = poll_interval.max(Duration::from_millis(5));

        let handle = thread::Builder::new()
            .name(format!("wan-repl-{}", self.local_region()))
            .spawn(move || {
                while !stop_ref.load(AtomicOrdering::Acquire) {
                    let list: Vec<(RegionId, Arc<PeerRoute>)> = peers_ref
                        .read()
                        .map(|m| m.iter().map(|(k, v)| (k.clone(), Arc::clone(v))).collect())
                        .unwrap_or_default();
                    for (peer_id, route) in list {
                        if stop_ref.load(AtomicOrdering::Acquire) {
                            break;
                        }
                        let _ = sync_peer_inner(&stream_ref, &peer_id, &route, false);
                    }
                    thread::sleep(interval);
                }
            })
            .map_err(DbError::Io)?;

        Ok(WanReplicatorHandle {
            stop,
            join: Some(handle),
        })
    }

    pub fn lag_reports(&self) -> Result<Vec<RegionLagReport>> {
        self.stream.all_lag_reports()
    }

    pub fn lag_report_for(&self, peer_region: &RegionId) -> Result<Option<RegionLagReport>> {
        self.stream.lag_report(peer_region)
    }

    pub fn shutdown(&self) {
        if let Ok(mut srv) = self.server.lock() {
            srv.shutdown();
        }
    }
}

fn sync_peer_inner(
    stream: &WanReplicationStream,
    peer_region: &RegionId,
    route: &PeerRoute,
    force_retry_deferred: bool,
) -> Result<PeerSyncReport> {
    let is_tls = route.sender.is_tls();
    // A full queue still drains: send what is queued and batch the rest on a later pass.
    // Returning here would leave a backlogged peer stuck forever.
    match stream.enqueue_batches_for_peer(peer_region, is_tls) {
        Ok(_) | Err(DbError::ResourceExhausted(_)) => {}
        Err(e) => return Err(e),
    }
    if let Some(reason) = stream.peer_resync_reason(peer_region)? {
        return Err(DbError::Conflict(format!(
            "WAN peer '{peer_region}' needs a full resync: {reason}"
        )));
    }

    if route.partitioned.load(AtomicOrdering::Acquire) {
        let msg = format!("WAN link to '{peer_region}' is partitioned");
        stream.record_peer_send_error(peer_region, &msg);
        return Err(DbError::Http(msg));
    }

    let mut report = PeerSyncReport {
        peer_region: peer_region.clone(),
        batches_sent: 0,
        records_applied_remote: 0,
        duplicate_acks: 0,
        violations_blocked_remote: 0,
        used_post_quantum_tls: false,
    };

    let mut attempted_blocked: HashSet<String> = HashSet::new();
    for _round in 0..2 {
        if stream.peer_needs_cap_probe(peer_region)? {
            let probe = stream.prepare_cap_probe_batch(peer_region)?;
            match route.sender.send_raw_frame_with_caps(&probe.wire_frame) {
                Ok((ack, used_pq, peer_caps)) => {
                    stream.record_cap_probe_ack(peer_region, probe.batch_seq, &ack, peer_caps)?;
                    if used_pq {
                        report.used_post_quantum_tls = true;
                    }
                    if ack.accepted && stream.take_force_held_eval(peer_region)? {
                        match stream.enqueue_batches_for_peer(peer_region, is_tls) {
                            Ok(_) | Err(DbError::ResourceExhausted(_)) => {}
                            Err(e) => return Err(e),
                        }
                    }
                }
                Err(e) => {
                    stream.record_peer_transport_error(peer_region, &e.to_string());
                    return Err(e);
                }
            }
        }

        let mut retries_after_downgrade = 0u8;
        while let Some(batch) = stream.revalidate_pending_head(peer_region, is_tls)? {
            if route.partitioned.load(AtomicOrdering::Acquire) {
                let msg = format!("WAN link to '{peer_region}' partitioned mid-sync");
                stream.record_peer_send_error(peer_region, &msg);
                return Err(DbError::Http(msg));
            }
            match route.sender.send_raw_frame_with_caps(&batch.wire_frame) {
                Ok((ack, used_pq, peer_caps)) => {
                    if !ack.accepted {
                        let err_msg = ack
                            .error
                            .unwrap_or_else(|| "remote peer rejected WAN batch".into());
                        let downgraded =
                            stream.record_peer_nack_with_caps(peer_region, peer_caps, &err_msg)?;
                        if downgraded && retries_after_downgrade == 0 {
                            retries_after_downgrade += 1;
                            continue;
                        }
                        return Err(DbError::PermissionDenied(err_msg));
                    }
                    retries_after_downgrade = 0;
                    for t in &ack.blocked_tenants {
                        attempted_blocked.insert(t.trim().to_ascii_lowercase());
                    }
                    stream.ack_pending_batch_with_caps(
                        peer_region,
                        batch.batch_seq,
                        &ack,
                        peer_caps,
                    )?;
                    report.batches_sent += 1;
                    report.records_applied_remote += ack.applied_records;
                    if ack.duplicate {
                        report.duplicate_acks += 1;
                    }
                    report.violations_blocked_remote += ack.violations_blocked;
                    if used_pq {
                        report.used_post_quantum_tls = true;
                    }
                }
                Err(e) => {
                    stream.record_peer_transport_error(peer_region, &e.to_string());
                    return Err(e);
                }
            }
        }

        if stream.take_force_held_eval(peer_region)? {
            match stream.enqueue_batches_for_peer(peer_region, is_tls) {
                Ok(_) | Err(DbError::ResourceExhausted(_)) => {}
                Err(e) => return Err(e),
            }
            continue;
        }
        break;
    }

    // Probe any due per-tenant deferred queues (records previously blocked by the receiver's
    // residency policy). Each blocked tenant is probed at most once per sync pass and backs off
    // exponentially while blocked, draining completely as soon as the receiver's policy widens.
    while let Some((tenant, count, batch)) = stream.next_deferred_retry_batch(
        peer_region,
        is_tls,
        force_retry_deferred,
        &attempted_blocked,
    )? {
        if route.partitioned.load(AtomicOrdering::Acquire) {
            let msg = format!("WAN link to '{peer_region}' partitioned mid-sync");
            stream.record_peer_send_error(peer_region, &msg);
            return Err(DbError::Http(msg));
        }
        match route.sender.send_raw_frame(&batch.wire_frame) {
            Ok((ack, used_pq)) => {
                let delivered = stream
                    .complete_deferred_retry_batch(peer_region, &tenant, count, &batch, &ack)?;
                report.batches_sent += 1;
                report.records_applied_remote += ack.applied_records;
                if ack.duplicate {
                    report.duplicate_acks += 1;
                }
                report.violations_blocked_remote += ack.violations_blocked;
                if used_pq {
                    report.used_post_quantum_tls = true;
                }
                if !delivered {
                    attempted_blocked.insert(tenant);
                }
            }
            Err(e) => {
                stream.record_peer_send_error(peer_region, &e.to_string());
                return Err(e);
            }
        }
    }
    Ok(report)
}

// ============================================================================
// Section 7: Federated Global Read Router (`FederatedGeoReadRouter`)
// ============================================================================

/// Control-plane merge operator for federated cross-region aggregations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FederatedAggOp {
    Count,
    Sum,
    Min,
    Max,
}

/// Specification of one aggregated column in a federated global aggregation merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FederatedAggSpec {
    pub column: String,
    pub op: FederatedAggOp,
}

/// How [`FederatedGeoReadRouter`] executes and merges regional query results.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FederatedMergeStrategy {
    /// 1-hop read routed to a single authorized region (mandatory zero-egress path for
    /// single-region `StrictPinned` tenants).
    SingleRegion,
    /// Multi-region union with optional deduplication by key column, sorting, and `LIMIT`.
    UnionDedup {
        dedup_column: Option<String>,
        order_by: Option<(String, bool)>,
        limit: Option<usize>,
    },
    /// Global control-plane `COUNT`/`SUM`/`MIN`/`MAX` merge across authorized regions (optional
    /// `GROUP BY`, `ORDER BY`, and `LIMIT`).
    AggregateMerge {
        group_by_columns: Vec<String>,
        aggs: Vec<FederatedAggSpec>,
        order_by: Option<(String, bool)>,
        limit: Option<usize>,
    },
    /// Distributed top-N merge across authorized regions with optional deduplication.
    TopN {
        order_by_column: String,
        descending: bool,
        limit: usize,
        dedup_column: Option<String>,
    },
}

/// Tenant-scoped, residency-enforced federated read request.
#[derive(Debug, Clone)]
pub struct FederatedReadRequest {
    pub tenant_id: String,
    pub sql: String,
    /// RBAC role forwarded verbatim to every region's `TrajectDb` to enforce strict RLS.
    pub role: Option<String>,
    /// Region where the caller issued this query (enforced against sovereign egress policies).
    pub caller_region: RegionId,
    /// Strict per-region execution deadline; slow regions are cancelled cooperatively.
    pub per_region_timeout: Duration,
    /// If `true`, returns merged results from healthy regions + structured `failed_regions`.
    /// If `false`, any regional timeout/failure fails the entire query closed.
    pub allow_partial_results: bool,
    /// Explicit opt-in authorizing cross-region control-plane fan-out for multi-region tenants.
    /// NEVER overrides `StrictPinned` data sovereignty!
    pub authorize_global_control_plane: bool,
    pub merge_strategy: FederatedMergeStrategy,
}

impl FederatedReadRequest {
    pub fn local_read(
        tenant_id: impl Into<String>,
        sql: impl Into<String>,
        caller_region: RegionId,
    ) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            sql: sql.into(),
            role: None,
            caller_region,
            per_region_timeout: Duration::from_secs(5),
            allow_partial_results: false,
            authorize_global_control_plane: false,
            merge_strategy: FederatedMergeStrategy::SingleRegion,
        }
    }

    pub fn with_role(mut self, role: impl Into<String>) -> Self {
        self.role = Some(role.into());
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.per_region_timeout = timeout;
        self
    }

    pub fn with_allow_partial(mut self, allow: bool) -> Self {
        self.allow_partial_results = allow;
        self
    }

    pub fn with_global_control_plane(mut self, strategy: FederatedMergeStrategy) -> Self {
        self.authorize_global_control_plane = true;
        self.merge_strategy = strategy;
        self
    }
}

/// Structured partial-failure entry for an unresponsive or failing peer region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionQueryFailure {
    pub region: RegionId,
    pub error: String,
    pub timed_out: bool,
}

/// Result returned by [`FederatedGeoReadRouter::execute`].
#[derive(Debug, Clone)]
pub struct FederatedReadResponse {
    pub result: QueryResult,
    pub routed_regions: Vec<RegionId>,
    pub succeeded_regions: Vec<RegionId>,
    pub failed_regions: Vec<RegionQueryFailure>,
    pub partial: bool,
    pub local_one_hop: bool,
    pub cross_region_egress: bool,
    pub total_elapsed_ms: f64,
}

type CustomRegionExecFn =
    Arc<dyn Fn(&str, Option<&str>, Duration) -> Result<QueryResult> + Send + Sync>;

#[derive(Clone)]
enum GeoReadBackend {
    LocalDb(Arc<TrajectDb>),
    Custom(CustomRegionExecFn),
}

/// Residency-aware Federated Global Read Router enforcing zero-egress 1-hop reads for
/// `StrictPinned` tenants, explicitly authorized multi-region `COUNT`/`SUM`/`MIN`/`MAX`/top-N
/// merges, strict per-region timeouts with partial-failure reporting, and full RBAC/RLS enforcement.
pub struct FederatedGeoReadRouter {
    registry: Arc<GeoResidencyRegistry>,
    backends: RwLock<BTreeMap<RegionId, GeoReadBackend>>,
}

impl FederatedGeoReadRouter {
    pub fn new(registry: Arc<GeoResidencyRegistry>) -> Self {
        Self {
            registry,
            backends: RwLock::new(BTreeMap::new()),
        }
    }

    /// Register a real in-process regional [`TrajectDb`] instance.
    pub fn register_local_db(&self, region: RegionId, db: Arc<TrajectDb>) -> Result<()> {
        let mut g = self
            .backends
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        g.insert(region, GeoReadBackend::LocalDb(db));
        Ok(())
    }

    /// Register a custom regional executor (e.g. remote RPC adapter or fault-injection backend).
    pub fn register_custom_executor<F>(&self, region: RegionId, exec: F) -> Result<()>
    where
        F: Fn(&str, Option<&str>, Duration) -> Result<QueryResult> + Send + Sync + 'static,
    {
        let mut g = self
            .backends
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        g.insert(region, GeoReadBackend::Custom(Arc::new(exec)));
        Ok(())
    }

    /// Unregister a regional backend.
    pub fn unregister_region(&self, region: &RegionId) -> Result<bool> {
        let mut g = self
            .backends
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(g.remove(region).is_some())
    }

    /// Plan which authorized regions a [`FederatedReadRequest`] is permitted to touch.
    /// Returns `(target_regions, local_one_hop, cross_region_egress)`.
    pub fn plan_target_regions(
        &self,
        req: &FederatedReadRequest,
    ) -> Result<(Vec<RegionId>, bool, bool)> {
        let clean_tenant = req.tenant_id.trim().to_ascii_lowercase();
        if clean_tenant.is_empty() {
            let _ = self
                .registry
                .authorize_read("", &req.caller_region, &req.caller_region);
            return Err(DbError::PermissionDenied(
                "geo_residency_violation: empty tenant_id denied federated read".into(),
            ));
        }
        let policy = self.registry.get_policy(&clean_tenant)?.ok_or_else(|| {
            // Invoke authorize_read so violation audit is recorded consistently.
            let _ = self
                .registry
                .authorize_read(&clean_tenant, &req.caller_region, &req.caller_region);
            DbError::PermissionDenied(format!(
                "geo_residency_violation: unregistered tenant '{clean_tenant}' denied federated read"
            ))
        })?;

        let registered: BTreeSet<RegionId> = {
            let g = self
                .backends
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            g.keys().cloned().collect()
        };

        match &policy.mode {
            ResidencyMode::StrictPinned {
                home_region,
                allowed_regions,
            } => {
                // Fail-closed sovereign egress check: caller MUST reside inside allowed_regions!
                self.registry
                    .authorize_read(&clean_tenant, &req.caller_region, home_region)?;

                let wants_multi = !matches!(req.merge_strategy, FederatedMergeStrategy::SingleRegion);
                if !wants_multi || allowed_regions.len() == 1 {
                    // 1-hop local read with zero cross-region data egress!
                    let target = if registered.contains(&req.caller_region)
                        && policy.allows_region(&req.caller_region)
                    {
                        req.caller_region.clone()
                    } else if registered.contains(home_region) {
                        home_region.clone()
                    } else {
                        return Err(DbError::NotFound(format!(
                            "no registered backend available in authorized region for pinned tenant '{clean_tenant}'"
                        )));
                    };
                    self.registry
                        .authorize_read(&clean_tenant, &req.caller_region, &target)?;
                    let cross_egress = target != req.caller_region;
                    return Ok((vec![target], !cross_egress, cross_egress));
                }

                // Multi-region query for a StrictPinned tenant with >1 allowed regions (e.g.
                // intra-EU multi-region): STILL strictly fenced to `allowed_regions` only!
                if !req.authorize_global_control_plane {
                    return Err(DbError::PermissionDenied(format!(
                        "geo_residency_violation: multi-region query for tenant '{clean_tenant}' requires explicit authorize_global_control_plane"
                    )));
                }
                let targets: Vec<RegionId> = allowed_regions
                    .iter()
                    .filter(|r| registered.contains(*r))
                    .cloned()
                    .collect();
                if targets.is_empty() {
                    return Err(DbError::NotFound(format!(
                        "no registered backends in allowed_regions for tenant '{clean_tenant}'"
                    )));
                }
                for t in &targets {
                    self.registry
                        .authorize_read(&clean_tenant, &req.caller_region, t)?;
                }
                let cross_egress = targets.iter().any(|t| t != &req.caller_region);
                Ok((targets, !cross_egress, cross_egress))
            }
            ResidencyMode::ActiveActiveReplicated {
                home_region,
                replica_regions,
            } => {
                let authorized = policy.authorized_regions();
                let wants_multi = !matches!(req.merge_strategy, FederatedMergeStrategy::SingleRegion);
                if !wants_multi {
                    // Prefer 1-hop local read if caller_region holds a replica; else home_region.
                    let target = if policy.allows_region(&req.caller_region)
                        && registered.contains(&req.caller_region)
                    {
                        req.caller_region.clone()
                    } else if registered.contains(home_region) {
                        home_region.clone()
                    } else if let Some(rep) = replica_regions.iter().find(|r| registered.contains(*r))
                    {
                        rep.clone()
                    } else {
                        return Err(DbError::NotFound(format!(
                            "no registered backend for active-active tenant '{clean_tenant}'"
                        )));
                    };
                    self.registry
                        .authorize_read(&clean_tenant, &req.caller_region, &target)?;
                    let cross = target != req.caller_region;
                    return Ok((vec![target], !cross, cross));
                }

                if !req.authorize_global_control_plane {
                    return Err(DbError::PermissionDenied(format!(
                        "geo_residency_violation: global federated aggregation for tenant '{clean_tenant}' requires explicit authorize_global_control_plane"
                    )));
                }
                let targets: Vec<RegionId> = authorized
                    .into_iter()
                    .filter(|r| registered.contains(r))
                    .collect();
                if targets.is_empty() {
                    return Err(DbError::NotFound(format!(
                        "no registered authorized regions available for tenant '{clean_tenant}'"
                    )));
                }
                for t in &targets {
                    self.registry
                        .authorize_read(&clean_tenant, &req.caller_region, t)?;
                }
                let cross = targets.iter().any(|t| t != &req.caller_region);
                let local_one_hop = targets.len() == 1 && !cross;
                Ok((targets, local_one_hop, cross))
            }
        }
    }

    /// Execute a residency-enforced, RLS-enforced read-only query across the tenant's authorized
    /// region(s) with strict per-region cooperative timeouts and deterministic merge semantics.
    pub fn execute(&self, req: &FederatedReadRequest) -> Result<FederatedReadResponse> {
        let start = Instant::now();

        // RT4-P0-3 (1): Parse SQL and strictly require a read-only SELECT / SetOp query
        // (rejecting DELETE, INSERT, UPDATE, DROP, ALTER, COPY, GRANT, and all DDL/DML!).
        let parsed_stmt = crate::query::parser::parse_query(req.sql.trim())?;
        if !is_read_only_federated_statement(&parsed_stmt) {
            return Err(DbError::PermissionDenied(
                "geo_residency_violation: FederatedGeoReadRouter only allows read-only SELECT statements"
                    .into(),
            ));
        }

        // Plan authorized regions (also validates canonical non-empty tenant_id and residency).
        let (targets, local_one_hop, cross_region_egress) = self.plan_target_regions(req)?;
        let canonical_tenant = req.tenant_id.trim().to_ascii_lowercase();

        // RT4-P0-3 (2): Require an explicit non-empty RBAC role on every federated read request!
        let role_name = req
            .role
            .as_deref()
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .ok_or_else(|| {
                DbError::PermissionDenied(format!(
                    "geo_residency_violation: FederatedGeoReadRouter requires an explicit tenant-scoped role for tenant '{canonical_tenant}'"
                ))
            })?;

        let mut referenced_tables = BTreeSet::new();
        collect_referenced_tables_from_stmt(&parsed_stmt, &mut referenced_tables);

        let target_backends: Vec<(RegionId, GeoReadBackend)> = {
            let g = self
                .backends
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            targets
                .iter()
                .filter_map(|r| g.get(r).map(|b| (r.clone(), b.clone())))
                .collect()
        };

        // RT4-P0-3 (3): Validate on every LocalDb backend that `role_name` exists and is strictly
        // tenant-scoped to `canonical_tenant` (rejecting mismatched, unscoped, or superuser/admin
        // roles on cross-region reads; superuser/admin is permitted ONLY on explicit same-region
        // 1-hop local reads!).
        for (region, backend) in &target_backends {
            if let GeoReadBackend::LocalDb(db) = backend {
                let is_same_region_local =
                    local_one_hop && !cross_region_egress && region == &req.caller_region;
                validate_federated_role_for_tenant(
                    db,
                    region,
                    role_name,
                    &canonical_tenant,
                    &referenced_tables,
                    is_same_region_local,
                )?;
            }
        }

        // Fast 1-hop path (single target region, zero thread-fanout overhead unless timeout-guarded).
        let timeout = req.per_region_timeout.max(Duration::from_millis(1));
        let mut regional_results: Vec<(RegionId, QueryResult)> = Vec::new();
        let mut failed_regions: Vec<RegionQueryFailure> = Vec::new();
        let mut permission_denied_err: Option<String> = None;

        // Spawn one worker per target region with cooperative cancellation + strict deadline!
        let mut receivers = Vec::with_capacity(target_backends.len());
        for (region, backend) in target_backends {
            let sql = req.sql.clone();
            let role = Some(role_name.to_string());
            let cancel = Arc::new(AtomicBool::new(false));
            let cancel_worker = Arc::clone(&cancel);
            let (tx, rx) = mpsc::channel::<Result<QueryResult>>();
            let _ = thread::Builder::new()
                .name(format!("geo-read-{region}"))
                .spawn(move || {
                    let res = match backend {
                        GeoReadBackend::LocalDb(db) => db.query_with_cancel(
                            &sql,
                            role.as_deref(),
                            "geo-federated-read",
                            Some(cancel_worker),
                        ),
                        GeoReadBackend::Custom(f) => f(&sql, role.as_deref(), timeout),
                    };
                    let _ = tx.send(res);
                });
            receivers.push((region, cancel, rx));
        }

        let deadline = Instant::now() + timeout;
        for (region, cancel, rx) in receivers {
            let rem = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(rem) {
                Ok(Ok(qr)) => regional_results.push((region, qr)),
                Ok(Err(DbError::PermissionDenied(msg))) => {
                    // Security/RBAC/RLS denials NEVER get downgraded into partial availability results!
                    if permission_denied_err.is_none() {
                        permission_denied_err = Some(format!("region '{region}': {msg}"));
                    }
                    failed_regions.push(RegionQueryFailure {
                        region,
                        error: msg,
                        timed_out: false,
                    });
                }
                Ok(Err(DbError::InvalidArgument(msg)))
                    if msg.to_ascii_lowercase().contains("permission denied") =>
                {
                    // TrajectDB's SQL RBAC checker returns InvalidArgument("permission denied ...");
                    // promote to fail-closed PermissionDenied so partial-failure mode NEVER swallows RBAC!
                    if permission_denied_err.is_none() {
                        permission_denied_err = Some(format!("region '{region}': {msg}"));
                    }
                    failed_regions.push(RegionQueryFailure {
                        region,
                        error: msg,
                        timed_out: false,
                    });
                }
                Ok(Err(e)) => {
                    let timed_out = matches!(e, DbError::Timeout(_));
                    failed_regions.push(RegionQueryFailure {
                        region,
                        error: e.to_string(),
                        timed_out,
                    });
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    cancel.store(true, AtomicOrdering::SeqCst);
                    failed_regions.push(RegionQueryFailure {
                        region,
                        error: format!(
                            "region query timed out after {} ms",
                            timeout.as_millis()
                        ),
                        timed_out: true,
                    });
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    failed_regions.push(RegionQueryFailure {
                        region,
                        error: "region query worker disconnected".into(),
                        timed_out: false,
                    });
                }
            }
        }

        if let Some(msg) = permission_denied_err {
            return Err(DbError::PermissionDenied(msg));
        }

        if !failed_regions.is_empty() && !req.allow_partial_results {
            let first = &failed_regions[0];
            if first.timed_out {
                return Err(DbError::Timeout(format!(
                    "federated read region '{}' timed out: {}",
                    first.region, first.error
                )));
            }
            return Err(DbError::QueryExec(format!(
                "federated read region '{}' failed: {}",
                first.region, first.error
            )));
        }

        if regional_results.is_empty() {
            let reason = failed_regions
                .first()
                .map(|f| f.error.clone())
                .unwrap_or_else(|| "no regions returned results".into());
            return Err(DbError::Timeout(format!(
                "all federated regions failed: {reason}"
            )));
        }

        let succeeded_regions: Vec<RegionId> =
            regional_results.iter().map(|(r, _)| r.clone()).collect();
        let merged = merge_regional_results(&regional_results, &req.merge_strategy)?;
        let total_elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        let partial = !failed_regions.is_empty();

        Ok(FederatedReadResponse {
            result: QueryResult {
                elapsed_ms: total_elapsed_ms,
                ..merged
            },
            routed_regions: targets,
            succeeded_regions,
            failed_regions,
            partial,
            local_one_hop,
            cross_region_egress,
            total_elapsed_ms,
        })
    }
}

fn is_read_only_federated_statement(stmt: &crate::query::ast::Statement) -> bool {
    match stmt {
        crate::query::ast::Statement::Select(_) => true,
        crate::query::ast::Statement::SetOp { left, right, .. } => {
            is_read_only_federated_statement(left) && is_read_only_federated_statement(right)
        }
        _ => false,
    }
}

fn canonical_table_ref_name(t: &crate::query::ast::TableRef) -> String {
    use crate::query::ast::TableRef;
    match t {
        TableRef::Spans => "spans".into(),
        TableRef::Traces => "traces".into(),
        TableRef::Conversations => "conversations".into(),
        TableRef::Users => "users".into(),
        TableRef::Scores => "scores".into(),
        TableRef::Datasets | TableRef::DatasetNamed { .. } => "datasets".into(),
        TableRef::Experiments | TableRef::ExperimentNamed { .. } => "experiments".into(),
        TableRef::Checkpoints => "checkpoints".into(),
        TableRef::PromptCacheStats => "prompt_cache_stats".into(),
        TableRef::RolloutForest { .. } => "rollout_forest".into(),
        TableRef::Memories => "memories".into(),
        TableRef::Generations => "generations".into(),
        TableRef::RlSignals => "rl_signals".into(),
        TableRef::SensorFrames => "sensor_frames".into(),
        TableRef::Plans => "plans".into(),
        TableRef::MediaAssets => "media_assets".into(),
        TableRef::ComputerActions => "computer_actions".into(),
        TableRef::VoiceSessions => "voice_sessions".into(),
        TableRef::VoiceTurns => "voice_turns".into(),
        TableRef::MediaTracks => "media_tracks".into(),
        TableRef::StorageTiers => "storage_tiers".into(),
        TableRef::QueryLog => "query_log".into(),
        TableRef::TableStats => "table_stats".into(),
        TableRef::AttributeCatalog => "attribute_catalog".into(),
        TableRef::MaterializedView(n) => n.to_ascii_lowercase(),
        TableRef::ExternalParquet { .. } => "__external_parquet__".into(),
        TableRef::ExternalIceberg { .. } => "__external_iceberg__".into(),
        TableRef::RollupView { .. } => "spans".into(),
        TableRef::Subquery(_) => String::new(),
    }
}

fn collect_tables_from_ref(
    t: &crate::query::ast::TableRef,
    raw_name: Option<&str>,
    ctes: &HashSet<String>,
    out: &mut BTreeSet<String>,
) {
    if let crate::query::ast::TableRef::Subquery(sub) = t {
        collect_referenced_tables_from_select(sub, ctes, out);
        return;
    }
    // A constant SELECT has no physical source. Check CTE scope while the
    // parser's raw spelling still distinguishes events from analytics.events.
    if (raw_name.is_none()
        && matches!(t, crate::query::ast::TableRef::MaterializedView(n) if n == "__dual__"))
        || crate::query::namespace::references_cte(raw_name, ctes)
    {
        return;
    }
    // Grants and tenant policies use physical names. Forwarded SQL retains the
    // qualifier and is bound independently against each regional catalog.
    let name = raw_name
        .map(|s| match s.split_once('.') {
            Some((db, table)) if !db.eq_ignore_ascii_case("system") => table,
            _ => s,
        })
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| canonical_table_ref_name(t));
    if !name.is_empty() {
        out.insert(name);
    }
}

pub(crate) fn collect_tables_from_expr(
    expr: &crate::query::ast::Expr,
    ctes: &HashSet<String>,
    out: &mut BTreeSet<String>,
) {
    use crate::query::ast::Expr;
    match expr {
        Expr::InSubquery { expr, subquery } | Expr::NotInSubquery { expr, subquery } => {
            collect_tables_from_expr(expr, ctes, out);
            collect_referenced_tables_from_select(subquery, ctes, out);
        }
        Expr::Exists(subquery) | Expr::ScalarSubquery(subquery) => {
            collect_referenced_tables_from_select(subquery, ctes, out);
        }
        Expr::Function { args, .. } => {
            for a in args {
                collect_tables_from_expr(a, ctes, out);
            }
        }
        Expr::Lambda { body, .. }
        | Expr::CountDistinct(body)
        | Expr::UnaryNeg(body)
        | Expr::Not(body)
        | Expr::Cast { expr: body, .. }
        | Expr::InList { expr: body, .. }
        | Expr::NotInList { expr: body, .. }
        | Expr::IsNull { expr: body, .. } => {
            collect_tables_from_expr(body, ctes, out);
        }
        Expr::Window {
            args,
            partition_by_exprs,
            order_by,
            ..
        } => {
            for a in args {
                collect_tables_from_expr(a, ctes, out);
            }
            for p in partition_by_exprs {
                collect_tables_from_expr(p, ctes, out);
            }
            for ob in order_by {
                if let Some(ref e) = ob.expr {
                    collect_tables_from_expr(e, ctes, out);
                }
            }
        }
        Expr::Binary { left, right, .. } => {
            collect_tables_from_expr(left, ctes, out);
            collect_tables_from_expr(right, ctes, out);
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            collect_tables_from_expr(expr, ctes, out);
            collect_tables_from_expr(low, ctes, out);
            collect_tables_from_expr(high, ctes, out);
        }
        Expr::Case {
            operand,
            branches,
            else_expr,
        } => {
            if let Some(op) = operand {
                collect_tables_from_expr(op, ctes, out);
            }
            for (c, t) in branches {
                collect_tables_from_expr(c, ctes, out);
                collect_tables_from_expr(t, ctes, out);
            }
            if let Some(e) = else_expr {
                collect_tables_from_expr(e, ctes, out);
            }
        }
        Expr::Literal(_)
        | Expr::Ordinal(_)
        | Expr::Column(_)
        | Expr::JsonExtract { .. }
        | Expr::Matches(_)
        | Expr::SimilarTo { .. }
        | Expr::Trajectory(_)
        | Expr::QualifiedTrajectory(_) => {}
    }
}

pub(crate) fn collect_referenced_tables_from_select(
    sel: &crate::query::ast::SelectStmt,
    outer_ctes: &HashSet<String>,
    out: &mut BTreeSet<String>,
) {
    let mut ctes = outer_ctes.clone();
    for cte in &sel.ctes {
        collect_referenced_tables_from_select(&cte.query, &ctes, out);
        ctes.insert(cte.name.to_ascii_lowercase());
    }
    collect_tables_from_ref(&sel.from, sel.from_raw_name.as_deref(), &ctes, out);
    for jc in &sel.joins {
        collect_tables_from_ref(&jc.table, jc.table_raw_name.as_deref(), &ctes, out);
        if let Some(ref on) = jc.on {
            collect_tables_from_expr(on, &ctes, out);
        }
    }
    for aj in &sel.array_joins {
        collect_tables_from_expr(&aj.expr, &ctes, out);
    }
    for item in &sel.projections {
        if let crate::query::ast::SelectItem::Expr { expr, .. } = item {
            collect_tables_from_expr(expr, &ctes, out);
        }
    }
    if let Some(ref w) = sel.where_clause {
        collect_tables_from_expr(w, &ctes, out);
    }
    for ge in &sel.group_by_exprs {
        collect_tables_from_expr(ge, &ctes, out);
    }
    if let Some(ref h) = sel.having {
        collect_tables_from_expr(h, &ctes, out);
    }
    for ob in &sel.order_by {
        if let Some(ref e) = ob.expr {
            collect_tables_from_expr(e, &ctes, out);
        }
    }
    if let Some((_, ref lb_exprs)) = sel.limit_by {
        for e in lb_exprs {
            collect_tables_from_expr(e, &ctes, out);
        }
    }
    for (_, sub_sel) in &sel.set_ops {
        collect_referenced_tables_from_select(sub_sel, &ctes, out);
    }
}

fn collect_referenced_tables_from_stmt(
    stmt: &crate::query::ast::Statement,
    out: &mut BTreeSet<String>,
) {
    match stmt {
        crate::query::ast::Statement::Select(sel) => {
            collect_referenced_tables_from_select(sel, &HashSet::new(), out);
        }
        crate::query::ast::Statement::SetOp {
            left,
            right,
            order_by,
            ..
        } => {
            collect_referenced_tables_from_stmt(left, out);
            collect_referenced_tables_from_stmt(right, out);
            let empty_ctes = HashSet::new();
            for ob in order_by {
                if let Some(ref e) = ob.expr {
                    collect_tables_from_expr(e, &empty_ctes, out);
                }
            }
        }
        _ => {}
    }
}

fn validate_federated_role_for_tenant(
    db: &TrajectDb,
    region: &RegionId,
    role_name: &str,
    canonical_tenant: &str,
    referenced_tables: &BTreeSet<String>,
    is_same_region_local: bool,
) -> Result<()> {
    let roles = db.list_roles()?;
    let Some(role_def) = roles
        .iter()
        .find(|r| r.role_name.eq_ignore_ascii_case(role_name))
    else {
        return Err(DbError::PermissionDenied(format!(
            "region '{region}': unknown RBAC role '{role_name}'"
        )));
    };
    if role_def.is_superuser || role_def.can_admin {
        if !is_same_region_local {
            return Err(DbError::PermissionDenied(format!(
                "geo_residency_violation: region '{region}': superuser/admin role '{role_name}' is forbidden on cross-region federated reads"
            )));
        }
        return Ok(());
    }

    let policies = db.list_policies()?;
    let tenant_policies: Vec<_> = policies
        .iter()
        .filter(|p| {
            p.role_name.eq_ignore_ascii_case(&role_def.role_name)
                && is_tenant_attr_key(p.filter_column.trim())
        })
        .collect();
    if tenant_policies.is_empty() {
        return Err(DbError::PermissionDenied(format!(
            "geo_residency_violation: region '{region}': role '{role_name}' lacks tenant-scoping RLS policy for tenant '{canonical_tenant}'"
        )));
    }
    for pol in &tenant_policies {
        let pol_tenant = pol.filter_value.trim().to_ascii_lowercase();
        if pol_tenant != canonical_tenant {
            return Err(DbError::PermissionDenied(format!(
                "geo_residency_violation: region '{region}': role '{role_name}' tenant scope '{}' does not match requested tenant '{canonical_tenant}'",
                pol.filter_value
            )));
        }
    }
    for tbl in referenced_tables {
        let covered = tenant_policies
            .iter()
            .any(|p| p.table_name == "*" || p.table_name.eq_ignore_ascii_case(tbl));
        if !covered {
            return Err(DbError::PermissionDenied(format!(
                "geo_residency_violation: region '{region}': role '{role_name}' lacks tenant-scoping RLS policy on table '{tbl}' for tenant '{canonical_tenant}'"
            )));
        }
    }
    Ok(())
}

fn find_col_idx(columns: &[String], target: &str) -> Result<usize> {
    columns
        .iter()
        .position(|c| c.eq_ignore_ascii_case(target))
        .ok_or_else(|| {
            DbError::InvalidArgument(format!(
                "federated merge column '{target}' not found in regional result columns {:?}",
                columns
            ))
        })
}

/// RT4-P1-6: Remap one regional `QueryResult`'s rows by column name (case-insensitive) into
/// `canonical_cols` order so regions returning columns in different orders never corrupt merges.
fn remap_regional_rows(
    canonical_cols: &[String],
    qr: &QueryResult,
) -> Result<Vec<Vec<JsonValue>>> {
    if qr.columns.is_empty() && qr.rows.is_empty() {
        return Ok(Vec::new());
    }
    if qr.columns.len() == canonical_cols.len()
        && qr
            .columns
            .iter()
            .zip(canonical_cols.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    {
        return Ok(qr.rows.clone());
    }
    if qr.columns.len() != canonical_cols.len() {
        return Err(DbError::InvalidArgument(format!(
            "federated merge column count mismatch: expected {:?}, got {:?}",
            canonical_cols, qr.columns
        )));
    }
    let mut col_map = Vec::with_capacity(canonical_cols.len());
    let mut used = vec![false; qr.columns.len()];
    for target in canonical_cols {
        let idx = qr
            .columns
            .iter()
            .enumerate()
            .find(|(i, c)| !used[*i] && c.eq_ignore_ascii_case(target))
            .map(|(i, _)| i)
            .ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "federated merge schema mismatch: column '{target}' missing from regional columns {:?}",
                    qr.columns
                ))
            })?;
        used[idx] = true;
        col_map.push(idx);
    }
    let mut remapped = Vec::with_capacity(qr.rows.len());
    for row in &qr.rows {
        let mut out_row = Vec::with_capacity(col_map.len());
        for &src_idx in &col_map {
            out_row.push(row.get(src_idx).cloned().unwrap_or(JsonValue::Null));
        }
        remapped.push(out_row);
    }
    Ok(remapped)
}

fn cmp_json_values(a: &JsonValue, b: &JsonValue) -> Ordering {
    match (a, b) {
        (JsonValue::Null, JsonValue::Null) => Ordering::Equal,
        (JsonValue::Null, _) => Ordering::Less,
        (_, JsonValue::Null) => Ordering::Greater,
        (JsonValue::Int(x), JsonValue::Int(y)) => x.cmp(y),
        (JsonValue::Float(x), JsonValue::Float(y)) => x.total_cmp(y),
        (JsonValue::Int(x), JsonValue::Float(y)) => (*x as f64).total_cmp(y),
        (JsonValue::Float(x), JsonValue::Int(y)) => x.total_cmp(&(*y as f64)),
        (JsonValue::Bool(x), JsonValue::Bool(y)) => x.cmp(y),
        (JsonValue::String(x), JsonValue::String(y)) => x.cmp(y),
        _ => a.to_canonical_string().cmp(&b.to_canonical_string()),
    }
}

fn merge_agg_cell(op: FederatedAggOp, acc: Option<JsonValue>, val: &JsonValue) -> JsonValue {
    match op {
        FederatedAggOp::Count => {
            let prev = acc.and_then(|v| v.as_i64()).unwrap_or(0);
            let cur = val.as_i64().unwrap_or(0);
            JsonValue::Int(prev.saturating_add(cur))
        }
        FederatedAggOp::Sum => match (acc, val) {
            (None, JsonValue::Null) => JsonValue::Null,
            (None, v) => v.clone(),
            (Some(a), JsonValue::Null) => a,
            (Some(JsonValue::Null), v) => v.clone(),
            (Some(JsonValue::Int(x)), JsonValue::Int(y)) => JsonValue::Int(x.saturating_add(*y)),
            (Some(a), b) => {
                let fa = a.as_f64().unwrap_or(0.0);
                let fb = b.as_f64().unwrap_or(0.0);
                JsonValue::Float(fa + fb)
            }
        },
        FederatedAggOp::Min => match (acc, val) {
            (None, JsonValue::Null) => JsonValue::Null,
            (None, v) => v.clone(),
            (Some(a), JsonValue::Null) => a,
            (Some(JsonValue::Null), v) => v.clone(),
            (Some(a), b) => {
                if cmp_json_values(b, &a) == Ordering::Less {
                    b.clone()
                } else {
                    a
                }
            }
        },
        FederatedAggOp::Max => match (acc, val) {
            (None, JsonValue::Null) => JsonValue::Null,
            (None, v) => v.clone(),
            (Some(a), JsonValue::Null) => a,
            (Some(JsonValue::Null), v) => v.clone(),
            (Some(a), b) => {
                if cmp_json_values(b, &a) == Ordering::Greater {
                    b.clone()
                } else {
                    a
                }
            }
        },
    }
}

fn merge_regional_results(
    results: &[(RegionId, QueryResult)],
    strategy: &FederatedMergeStrategy,
) -> Result<QueryResult> {
    let first = &results[0].1;
    let columns = results
        .iter()
        .find(|(_, r)| !r.columns.is_empty())
        .map(|(_, r)| r.columns.clone())
        .unwrap_or_else(|| first.columns.clone());
    let total_scanned: usize = results.iter().map(|(_, r)| r.segments_scanned).sum();
    let total_pruned: usize = results.iter().map(|(_, r)| r.segments_pruned).sum();

    match strategy {
        FederatedMergeStrategy::SingleRegion => Ok(first.clone()),
        FederatedMergeStrategy::UnionDedup {
            dedup_column,
            order_by,
            limit,
        } => {
            let dedup_idx = match dedup_column {
                Some(col) => Some(find_col_idx(&columns, col)?),
                None => None,
            };
            let mut seen = HashSet::new();
            let mut rows = Vec::new();
            for (_, qr) in results {
                let remapped_rows = remap_regional_rows(&columns, qr)?;
                for row in remapped_rows {
                    if let Some(idx) = dedup_idx {
                        let key = row
                            .get(idx)
                            .map(|v| v.to_canonical_string())
                            .unwrap_or_default();
                        if !seen.insert(key) {
                            continue;
                        }
                    }
                    rows.push(row);
                }
            }
            if let Some((ord_col, desc)) = order_by {
                let oidx = find_col_idx(&columns, ord_col)?;
                rows.sort_by(|a, b| {
                    let ord = cmp_json_values(
                        a.get(oidx).unwrap_or(&JsonValue::Null),
                        b.get(oidx).unwrap_or(&JsonValue::Null),
                    );
                    if *desc { ord.reverse() } else { ord }
                });
            }
            if let Some(lim) = limit {
                rows.truncate(*lim);
            }
            Ok(QueryResult {
                columns,
                rows,
                elapsed_ms: 0.0,
                segments_scanned: total_scanned,
                segments_pruned: total_pruned,
                text_output: None,
                extra_json: None,
            })
        }
        FederatedMergeStrategy::TopN {
            order_by_column,
            descending,
            limit,
            dedup_column,
        } => merge_regional_results(
            results,
            &FederatedMergeStrategy::UnionDedup {
                dedup_column: dedup_column.clone(),
                order_by: Some((order_by_column.clone(), *descending)),
                limit: Some(*limit),
            },
        ),
        FederatedMergeStrategy::AggregateMerge {
            group_by_columns,
            aggs,
            order_by,
            limit,
        } => {
            let group_indices: Vec<usize> = group_by_columns
                .iter()
                .map(|c| find_col_idx(&columns, c))
                .collect::<Result<Vec<_>>>()?;
            let agg_indices: Vec<(usize, FederatedAggOp)> = aggs
                .iter()
                .map(|a| Ok((find_col_idx(&columns, &a.column)?, a.op)))
                .collect::<Result<Vec<_>>>()?;

            let mut groups: BTreeMap<String, Vec<Option<JsonValue>>> = BTreeMap::new();
            for (_, qr) in results {
                let remapped_rows = remap_regional_rows(&columns, qr)?;
                for row in &remapped_rows {
                    let key = if group_indices.is_empty() {
                        String::new()
                    } else {
                        group_indices
                            .iter()
                            .map(|&gi| {
                                row.get(gi)
                                    .map(|v| v.to_canonical_string())
                                    .unwrap_or_else(|| "null".into())
                            })
                            .collect::<Vec<_>>()
                            .join("\0")
                    };
                    let entry = groups
                        .entry(key)
                        .or_insert_with(|| vec![None; columns.len()]);
                    for &gi in &group_indices {
                        if entry[gi].is_none() {
                            entry[gi] = row.get(gi).cloned();
                        }
                    }
                    for &(ai, op) in &agg_indices {
                        if let Some(val) = row.get(ai) {
                            let merged_val = merge_agg_cell(op, entry[ai].take(), val);
                            entry[ai] = Some(merged_val);
                        }
                    }
                }
            }

            let mut rows: Vec<Vec<JsonValue>> = groups
                .into_values()
                .map(|vals| {
                    vals.into_iter()
                        .map(|opt| opt.unwrap_or(JsonValue::Null))
                        .collect()
                })
                .collect();

            if let Some((ord_col, desc)) = order_by {
                let oidx = find_col_idx(&columns, ord_col)?;
                rows.sort_by(|a, b| {
                    let ord = cmp_json_values(
                        a.get(oidx).unwrap_or(&JsonValue::Null),
                        b.get(oidx).unwrap_or(&JsonValue::Null),
                    );
                    if *desc { ord.reverse() } else { ord }
                });
            }
            if let Some(lim) = limit {
                rows.truncate(*lim);
            }
            Ok(QueryResult {
                columns,
                rows,
                elapsed_ms: 0.0,
                segments_scanned: total_scanned,
                segments_pruned: total_pruned,
                text_output: None,
                extra_json: None,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tra209_federated_plan_distinguishes_qualified_sources_from_ctes() {
        let plan = |sql: &str| {
            let parsed = crate::query::parser::parse_query(sql).unwrap();
            let mut names = BTreeSet::new();
            collect_referenced_tables_from_stmt(&parsed, &mut names);
            names
        };
        let source = "WITH events AS (SELECT id FROM seeds)";
        assert_eq!(
            plan(&format!("{source} SELECT id FROM EVENTS")),
            BTreeSet::from(["seeds".to_string()])
        );
        for query in [
            "SELECT id FROM analytics.events",
            "SELECT a.id FROM events a JOIN analytics.events b ON a.id=b.id",
            "SELECT id FROM events WHERE id IN (SELECT id FROM analytics.events)",
        ] {
            assert_eq!(
                plan(&format!("{source} {query}")),
                BTreeSet::from(["events".to_string(), "seeds".to_string()]),
                "{query}"
            );
        }
    }

    #[test]
    fn tra209_federated_constants_have_no_physical_source() {
        let mut names = BTreeSet::new();
        let sql = "WITH events AS (SELECT 2 AS id) SELECT id FROM events";
        let parsed = crate::query::parser::parse_query(sql).unwrap();
        collect_referenced_tables_from_stmt(&parsed, &mut names);
        assert!(names.is_empty(), "{names:?}");
    }

    #[test]
    fn test_region_id_validation() {
        assert!(RegionId::new("eu-west-1").is_ok());
        assert!(RegionId::new("us-east-1").is_ok());
        assert!(RegionId::new("ap-south-1").is_ok());
        assert!(RegionId::new("r1").is_ok());
        assert!(RegionId::new("a").is_err());
        assert!(RegionId::new("EU-WEST-1").is_err());
        assert!(RegionId::new("-eu-west-1").is_err());
        assert!(RegionId::new("eu-west-1-").is_err());
        assert!(RegionId::new("eu_west_1").is_err());
        assert!(RegionId::new(&"a".repeat(33)).is_err());
    }

    #[test]
    fn test_hlc_monotonic_and_lww_total_order() {
        let mut hlc = HybridLogicalClock::new();
        let t1 = hlc.tick_at(1_000);
        let t2 = hlc.tick_at(1_000);
        let t3 = hlc.tick_at(900); // wall clock drifted backward -> stays monotonic!
        assert!(t1 < t2);
        assert!(t2 < t3);
        let t4 = hlc.receive_at(950, HlcTimestamp::new(2_000, 5));
        assert_eq!(t4, HlcTimestamp::new(2_000, 6));

        let eu = RegionId::new("eu-west-1").unwrap();
        let us = RegionId::new("us-east-1").unwrap();
        let s_eu = LwwStamp {
            hlc_ts_ns: 5_000,
            hlc_logical: 0,
            region_id: eu,
            lsn: 99,
            is_deleted: false,
        };
        let s_us = LwwStamp {
            hlc_ts_ns: 5_000,
            hlc_logical: 0,
            region_id: us,
            lsn: 1,
            is_deleted: false,
        };
        assert!(s_us > s_eu, "us-east-1 deterministically breaks exact HLC tie");
    }

    #[test]
    fn test_twan01_frame_roundtrip_and_tamper() {
        let eu = RegionId::new("eu-west-1").unwrap();
        let us = RegionId::new("us-east-1").unwrap();
        let key = [0x42u8; 32];
        let payload = b"repeated-telemetry-span-payload-".repeat(200);
        let meta = WanFrameMeta {
            msg_type: WanFrameType::WalBatch,
            source_region: eu,
            target_region: us,
            batch_seq: 7,
            min_lsn: 10,
            max_lsn: 20,
            timestamp_ns: 123_456_789,
        };
        let (mut wire, raw_len, comp_len) =
            encode_wan_frame(&meta, &payload, WanCompression::Zstd, Some(&key)).unwrap();
        assert!(raw_len > comp_len * 5);

        let (hdr, decoded) = decode_wan_frame(&wire, Some(&key), true).unwrap();
        assert_eq!(hdr.batch_seq, 7);
        assert_eq!(decoded, payload);

        // Flip one byte in compressed payload -> BLAKE3 mismatch rejected!
        let last = wire.len() - 1;
        wire[last] ^= 0x01;
        let err = decode_wan_frame(&wire, Some(&key), true).unwrap_err();
        assert!(err.to_string().contains("BLAKE3"));
    }

    #[test]
    fn test_wan_auth_config_peer_auth_and_strict_mtls_enforcement() {
        let eu = RegionId::new("eu-west-1").unwrap();
        let us = RegionId::new("us-east-1").unwrap();

        // 1. Default auth config has no peer auth; HMAC config enables peer auth.
        assert!(!WanAuthConfig::default().has_peer_auth());
        let hmac_auth = WanAuthConfig {
            hmac_secret: Some([0x22u8; 32]),
            require_hmac: true,
            tls_server: None,
            tls_client: None,
            tls_server_name: None,
            io_timeout: Duration::from_secs(10),
            verify_peer_region_identity: false,
            allowed_peer_identities: BTreeMap::new(),
        };
        assert!(hmac_auth.has_peer_auth());

        // 2. Forged unauthenticated TWAN01 frame rejected whenever HMAC is configured or required.
        let meta = WanFrameMeta {
            msg_type: WanFrameType::WalBatch,
            source_region: us.clone(),
            target_region: eu.clone(),
            batch_seq: 1,
            min_lsn: 1,
            max_lsn: 1,
            timestamp_ns: 1_760_000_000_000_000_000,
        };
        let (forged_wire, _, _) =
            encode_wan_frame(&meta, br#"{"records":[]}"#, WanCompression::None, None).unwrap();
        assert!(matches!(
            decode_wan_frame(&forged_wire, Some(&[0x22u8; 32]), true),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(matches!(
            decode_wan_frame(&forged_wire, None, true),
            Err(DbError::PermissionDenied(_))
        ));

        // 3. Build ephemeral PKI: one-way TLS does NOT satisfy peer auth, strict mTLS DOES,
        //    and a live mTLS WAN listener rejects clients that do not present a CA-signed cert.
        let mut ca_params = rcgen::CertificateParams::new(vec!["wan-mtls-ca".into()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let srv_params =
            rcgen::CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
        let srv_key = rcgen::KeyPair::generate().unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

        let ca_pem = ca_cert.pem().into_bytes();
        let srv_cert_pem = srv_cert.pem().into_bytes();
        let srv_key_pem = srv_key.serialize_pem().into_bytes();

        let one_way_tls =
            TlsServerConfig::from_pem_bytes(&srv_cert_pem, &srv_key_pem, None).unwrap();
        let strict_mtls =
            TlsServerConfig::from_pem_bytes(&srv_cert_pem, &srv_key_pem, Some(&ca_pem)).unwrap();
        let one_way_auth = WanAuthConfig {
            hmac_secret: None,
            require_hmac: false,
            tls_server: Some(one_way_tls),
            tls_client: None,
            tls_server_name: None,
            io_timeout: Duration::from_secs(10),
            verify_peer_region_identity: false,
            allowed_peer_identities: BTreeMap::new(),
        };
        assert!(
            !one_way_auth.has_peer_auth(),
            "one-way TLS without client CA must not count as peer authentication"
        );
        let unbound_mtls_auth = WanAuthConfig {
            hmac_secret: None,
            require_hmac: false,
            tls_server: Some(strict_mtls.clone()),
            tls_client: None,
            tls_server_name: None,
            io_timeout: Duration::from_secs(10),
            verify_peer_region_identity: false,
            allowed_peer_identities: BTreeMap::new(),
        };
        assert!(
            !unbound_mtls_auth.has_peer_auth(),
            "mTLS without peer/region identity binding must not satisfy WAN peer auth"
        );
        let strict_auth = WanAuthConfig {
            hmac_secret: None,
            require_hmac: false,
            tls_server: Some(strict_mtls.clone()),
            tls_client: None,
            tls_server_name: None,
            io_timeout: Duration::from_secs(10),
            verify_peer_region_identity: true,
            allowed_peer_identities: BTreeMap::new(),
        };
        assert!(
            strict_auth.has_peer_auth(),
            "strict mTLS with dedicated CA and region identity binding must satisfy peer authentication"
        );

        let dir = std::env::temp_dir().join(format!(
            "trajectdb_wan_mtls_test_{}",
            SpanId::new_random().to_hex()
        ));
        let db = Arc::new(TrajectDb::open(crate::DbConfig::new(&dir)).unwrap());
        let reg = Arc::new(GeoResidencyRegistry::new());
        let srv_auth = WanAuthConfig {
            hmac_secret: None,
            require_hmac: false,
            tls_server: Some(strict_mtls.clone()),
            tls_client: None,
            tls_server_name: None,
            io_timeout: Duration::from_secs(2),
            verify_peer_region_identity: true,
            allowed_peer_identities: BTreeMap::new(),
        };
        let mesh = WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db),
            reg,
            WanStreamConfig::new(eu),
            srv_auth,
        )
        .unwrap();
        let addr = mesh.local_addr().unwrap();

        // Client trusts server CA but presents NO client certificate -> MUST be rejected!
        let unauth_cli_tls = TlsClientConfig::from_pem_bytes(&ca_pem, None).unwrap();
        let tcp = TcpStream::connect(addr).unwrap();
        let cli_res = unauth_cli_tls.connect("localhost", tcp);
        let rejected = match cli_res {
            Err(_) => true,
            Ok(mut stream) => {
                // TLS 1.3 sends client-cert alert after server receives client Finished.
                let _ = stream.write_all(&forged_wire);
                let _ = stream.flush();
                let mut buf = [0u8; 64];
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => true,
                    Ok(_) => false,
                }
            }
        };
        assert!(
            rejected,
            "strict mTLS WAN listener must reject client without verified client certificate"
        );

        // Client signed by the same CA with an unrelated HTTP client SAN (`analytics-reader.internal`)
        // MUST be rejected when claiming `source_region = us-east-1`!
        let rogue_params =
            rcgen::CertificateParams::new(vec!["analytics-reader.internal".into()]).unwrap();
        let rogue_key = rcgen::KeyPair::generate().unwrap();
        let rogue_cert = rogue_params.signed_by(&rogue_key, &ca_cert, &ca_key).unwrap();
        let rogue_tls = TlsClientConfig::from_pem_bytes(
            &ca_pem,
            Some((
                rogue_cert.pem().as_bytes(),
                rogue_key.serialize_pem().as_bytes(),
            )),
        )
        .unwrap();
        let mut rogue_stream = rogue_tls
            .connect("localhost", TcpStream::connect(addr).unwrap())
            .unwrap();
        rogue_stream.write_all(&forged_wire).unwrap();
        rogue_stream.flush().unwrap();
        let (_ack_hdr, ack_payload) = read_wan_frame_from_conn_with_deadline(
            &mut rogue_stream,
            None,
            false,
            Instant::now() + Duration::from_secs(3),
        )
        .expect("server must return NACK frame on peer region identity mismatch");
        let ack_json = json::parse(std::str::from_utf8(&ack_payload).unwrap()).unwrap();
        assert_eq!(
            ack_json.get("accepted").and_then(|v| v.as_bool()),
            Some(false)
        );
        assert!(
            ack_json
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .contains("does not match claimed source_region"),
            "expected source_region identity mismatch error, got: {ack_json:?}"
        );

        // Client with exact `us-east-1` peer SAN succeeds for `source_region = us-east-1`,
        // while claiming a different region (`ap-south-1`) is rejected!
        let peer_params = rcgen::CertificateParams::new(vec!["us-east-1".into()]).unwrap();
        let peer_key = rcgen::KeyPair::generate().unwrap();
        let peer_cert = peer_params.signed_by(&peer_key, &ca_cert, &ca_key).unwrap();
        let peer_tls = TlsClientConfig::from_pem_bytes(
            &ca_pem,
            Some((
                peer_cert.pem().as_bytes(),
                peer_key.serialize_pem().as_bytes(),
            )),
        )
        .unwrap();
        let mut peer_stream = peer_tls
            .connect("localhost", TcpStream::connect(addr).unwrap())
            .unwrap();
        peer_stream.write_all(&forged_wire).unwrap();
        peer_stream.flush().unwrap();
        let (_ok_hdr, ok_payload) = read_wan_frame_from_conn_with_deadline(
            &mut peer_stream,
            None,
            false,
            Instant::now() + Duration::from_secs(3),
        )
        .expect("matching peer region SAN must be accepted");
        let ok_json = json::parse(std::str::from_utf8(&ok_payload).unwrap()).unwrap();
        assert_eq!(ok_json.get("accepted").and_then(|v| v.as_bool()), Some(true));

        let spoof_meta = WanFrameMeta {
            source_region: RegionId::new("ap-south-1").unwrap(),
            ..meta
        };
        let (spoof_wire, _, _) =
            encode_wan_frame(&spoof_meta, br#"{"records":[]}"#, WanCompression::None, None).unwrap();
        peer_stream.write_all(&spoof_wire).unwrap();
        peer_stream.flush().unwrap();
        let (_sp_hdr, sp_payload) = read_wan_frame_from_conn_with_deadline(
            &mut peer_stream,
            None,
            false,
            Instant::now() + Duration::from_secs(3),
        )
        .expect("spoofed region frame must receive NACK");
        let sp_json = json::parse(std::str::from_utf8(&sp_payload).unwrap()).unwrap();
        assert_eq!(sp_json.get("accepted").and_then(|v| v.as_bool()), Some(false));

        drop(mesh);
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    /// TRA-419: `--wan-allowed-peers REGION=SAN` (`allowed_peer_identities`) replaces the default
    /// `<region>` / `wan.<region>` SAN rule. A listed region accepts only its exact SAN, and a region
    /// missing from the allowlist is refused even when the certificate carries the default-rule SANs.
    #[test]
    fn test_wan_allowed_peers_allowlist_binds_region_to_exact_san() {
        let eu = RegionId::new("eu-west-1").unwrap();
        let us = RegionId::new("us-east-1").unwrap();
        let ap = RegionId::new("ap-south-1").unwrap();

        let mut ca_params =
            rcgen::CertificateParams::new(vec!["wan-allowlist-ca".into()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let srv_params =
            rcgen::CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
        let srv_key = rcgen::KeyPair::generate().unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();
        let ca_pem = ca_cert.pem().into_bytes();
        let strict_mtls = TlsServerConfig::from_pem_bytes(
            srv_cert.pem().as_bytes(),
            srv_key.serialize_pem().as_bytes(),
            Some(&ca_pem),
        )
        .unwrap();

        let mut allowlist = BTreeMap::new();
        allowlist.insert(us.as_str().to_string(), "wan-peer-us.internal".to_string());

        // A non-empty allowlist on a client-CA listener counts as peer authentication by itself.
        let allowlist_only = WanAuthConfig {
            hmac_secret: None,
            require_hmac: false,
            tls_server: Some(strict_mtls.clone()),
            tls_client: None,
            tls_server_name: None,
            io_timeout: Duration::from_secs(2),
            verify_peer_region_identity: false,
            allowed_peer_identities: allowlist.clone(),
        };
        assert!(
            allowlist_only.has_peer_auth(),
            "dedicated WAN mTLS with an explicit region allowlist must satisfy peer authentication"
        );

        let dir = std::env::temp_dir().join(format!(
            "trajectdb_wan_allowlist_test_{}",
            SpanId::new_random().to_hex()
        ));
        let db = Arc::new(TrajectDb::open(crate::DbConfig::new(&dir)).unwrap());
        // Same shape `serve` builds for `--wan-tls-client-ca` plus `--wan-allowed-peers`.
        let srv_auth = WanAuthConfig {
            hmac_secret: None,
            require_hmac: false,
            tls_server: Some(strict_mtls),
            tls_client: None,
            tls_server_name: None,
            io_timeout: Duration::from_secs(2),
            verify_peer_region_identity: true,
            allowed_peer_identities: allowlist,
        };
        let mesh = WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db),
            Arc::new(GeoResidencyRegistry::new()),
            WanStreamConfig::new(eu.clone()),
            srv_auth,
        )
        .unwrap();
        let addr = mesh.local_addr().unwrap();

        let frame_from = |source: &RegionId| -> Vec<u8> {
            let meta = WanFrameMeta {
                msg_type: WanFrameType::WalBatch,
                source_region: source.clone(),
                target_region: eu.clone(),
                batch_seq: 1,
                min_lsn: 1,
                max_lsn: 1,
                timestamp_ns: 1_760_000_000_000_000_000,
            };
            encode_wan_frame(&meta, br#"{"records":[]}"#, WanCompression::None, None)
                .unwrap()
                .0
        };
        // Every client certificate is signed by the WAN CA, so the handshake succeeds and only the
        // SAN-to-source_region binding decides.
        let peer_with_sans = |sans: &[&str]| -> MaybeTlsStream {
            let params = rcgen::CertificateParams::new(
                sans.iter().map(|s| s.to_string()).collect::<Vec<String>>(),
            )
            .unwrap();
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = params.signed_by(&key, &ca_cert, &ca_key).unwrap();
            let cli = TlsClientConfig::from_pem_bytes(
                &ca_pem,
                Some((cert.pem().as_bytes(), key.serialize_pem().as_bytes())),
            )
            .unwrap();
            cli.connect("localhost", TcpStream::connect(addr).unwrap()).unwrap()
        };
        let send = |conn: &mut MaybeTlsStream, wire: &[u8]| -> JsonValue {
            conn.write_all(wire).unwrap();
            conn.flush().unwrap();
            let (_hdr, payload) = read_wan_frame_from_conn_with_deadline(
                conn,
                None,
                false,
                Instant::now() + Duration::from_secs(3),
            )
            .expect("WAN listener must answer every frame with an ACK or NACK");
            json::parse(std::str::from_utf8(&payload).unwrap()).unwrap()
        };
        let assert_refused = |ack: &JsonValue, case: &str| {
            assert_eq!(
                ack.get("accepted").and_then(|v| v.as_bool()),
                Some(false),
                "{case}: {ack:?}"
            );
            assert!(
                ack.get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .contains("does not match claimed source_region"),
                "{case}: expected the peer identity error, got {ack:?}"
            );
        };

        // 1. Mismatched SAN. `us-east-1` satisfies the default rule, but the allowlist pins
        //    us-east-1 to `wan-peer-us.internal`, so the frame is refused. So is an unrelated SAN.
        let mut default_rule_peer = peer_with_sans(&["us-east-1", "wan.us-east-1"]);
        assert_refused(
            &send(&mut default_rule_peer, &frame_from(&us)),
            "default-rule SANs for an allowlisted region",
        );
        let mut rogue_peer = peer_with_sans(&["analytics-reader.internal"]);
        assert_refused(&send(&mut rogue_peer, &frame_from(&us)), "unrelated SAN");

        // 2. The exact allowlisted SAN is accepted for its region, and cannot claim another one.
        let mut listed_peer = peer_with_sans(&["wan-peer-us.internal"]);
        let ok = send(&mut listed_peer, &frame_from(&us));
        assert_eq!(
            ok.get("accepted").and_then(|v| v.as_bool()),
            Some(true),
            "exact allowlisted SAN claiming its region must be accepted: {ok:?}"
        );
        assert_refused(
            &send(&mut listed_peer, &frame_from(&ap)),
            "allowlisted SAN claiming an unlisted region",
        );

        // 3. A region missing from the allowlist is refused even with the default-rule SANs.
        let mut unlisted_peer = peer_with_sans(&["ap-south-1", "wan.ap-south-1"]);
        assert_refused(
            &send(&mut unlisted_peer, &frame_from(&ap)),
            "region missing from the allowlist",
        );

        drop(mesh);
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tra85_outbound_log_drops_records_every_peer_has_batched() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_tra85_outbound_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        let db = Arc::new(TrajectDb::open(crate::DbConfig::new(&dir)).unwrap());
        let us = RegionId::new("us-east-1").unwrap();
        let eu = RegionId::new("eu-west-1").unwrap();
        let ap = RegionId::new("ap-south-1").unwrap();
        let registry = Arc::new(GeoResidencyRegistry::new());
        registry
            .upsert_policy(
                GeoResidencyPolicy::active_active("tra85-tenant", us.clone(), vec![eu.clone()])
                    .unwrap(),
            )
            .unwrap();
        let stream =
            WanReplicationStream::new(Arc::clone(&db), registry, WanStreamConfig::new(us))
                .unwrap();
        let spans = |n: usize| -> Vec<Span> {
            (0..n)
                .map(|_| {
                    let mut attrs = BTreeMap::new();
                    attrs.insert(
                        "tenant_id".to_string(),
                        JsonValue::String("tra85-tenant".into()),
                    );
                    Span {
                        trace_id: TraceId::new_random(),
                        span_id: SpanId::new_random(),
                        start_ns: 1_750_000_000_000_000_000,
                        end_ns: 1_750_000_000_000_000_001,
                        attributes: attrs,
                        ..Span::default()
                    }
                })
                .collect()
        };
        let log_len =
            |s: &WanReplicationStream| s.state.lock().unwrap().log.retained_len() as usize;

        // 1. No registered peer: nothing would ever scan these records, so none are kept.
        assert_eq!(stream.enqueue_local_spans(&spans(3)).unwrap(), 0);
        assert_eq!(log_len(&stream), 0);

        // 2. Records stay until EVERY registered peer has scanned them.
        stream.register_peer(eu.clone()).unwrap();
        stream.register_peer(ap.clone()).unwrap();
        assert_eq!(stream.enqueue_local_spans(&spans(4)).unwrap(), 4);
        assert_eq!(log_len(&stream), 4);
        assert_eq!(stream.enqueue_batches_for_peer(&eu, true).unwrap(), 1);
        assert_eq!(log_len(&stream), 4, "ap has not scanned the records yet");
        // ap is not an allowed region: its scan strips every record but still consumes them.
        assert_eq!(stream.enqueue_batches_for_peer(&ap, true).unwrap(), 0);
        assert_eq!(
            log_len(&stream),
            0,
            "records every peer has batched must be dropped"
        );

        // 3. After the rebase, later records are batched exactly once and in LSN order.
        assert_eq!(stream.enqueue_local_spans(&spans(2)).unwrap(), 2);
        assert_eq!(stream.enqueue_batches_for_peer(&eu, true).unwrap(), 1);
        assert_eq!(stream.enqueue_batches_for_peer(&eu, true).unwrap(), 0);
        assert_eq!(log_len(&stream), 2, "ap still has to scan the 2 new records");
        assert_eq!(stream.enqueue_batches_for_peer(&ap, true).unwrap(), 0);
        assert_eq!(log_len(&stream), 0);
        {
            let st = stream.state.lock().unwrap();
            let q = &st.peers.get(&eu).unwrap().pending_queue;
            assert_eq!(q.len(), 2);
            assert_eq!(q[0].record_count, 4);
            assert_eq!(q[1].record_count, 2);
            assert_eq!(
                q[1].min_lsn,
                q[0].max_lsn + 1,
                "no record may be shipped twice or skipped after compaction"
            );
            assert!(st.peers.get(&ap).unwrap().pending_queue.is_empty());
        }

        drop(stream);
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    fn tra85_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_tra85_{label}_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn tra85_registry(us: &RegionId, eu: &RegionId) -> Arc<GeoResidencyRegistry> {
        let registry = Arc::new(GeoResidencyRegistry::new());
        registry
            .upsert_policy(
                GeoResidencyPolicy::active_active("tra85-tenant", us.clone(), vec![eu.clone()])
                    .unwrap(),
            )
            .unwrap();
        registry
    }

    fn tra85_span(version: i64, deleted: bool) -> Span {
        let mut attrs = BTreeMap::new();
        attrs.insert(
            "tenant_id".to_string(),
            JsonValue::String("tra85-tenant".into()),
        );
        attrs.insert("_version".to_string(), JsonValue::Int(version));
        if deleted {
            attrs.insert("is_deleted".to_string(), JsonValue::Bool(true));
        }
        Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            start_ns: 1_750_000_000_000_000_000,
            end_ns: 1_750_000_000_000_000_001,
            attributes: attrs,
            ..Span::default()
        }
    }

    fn queued_records(stream: &WanReplicationStream, peer: &RegionId) -> Vec<WanWalRecord> {
        let batch = stream.peek_pending_batch(peer).unwrap().expect("a queued batch");
        let (_, payload) = decode_wan_frame(&batch.wire_frame, None, false).unwrap();
        deserialize_wal_batch_payload(&payload).unwrap()
    }

    #[test]
    fn tra85_local_tombstone_is_queued_as_a_tombstone() {
        let dir = tra85_dir("tombstone");
        let db = Arc::new(TrajectDb::open(crate::DbConfig::new(&dir)).unwrap());
        let us = RegionId::new("us-east-1").unwrap();
        let eu = RegionId::new("eu-west-1").unwrap();
        let stream =
            WanReplicationStream::new(db, tra85_registry(&us, &eu), WanStreamConfig::new(us))
                .unwrap();
        stream.register_peer(eu.clone()).unwrap();
        assert_eq!(
            stream
                .enqueue_local_spans(&[tra85_span(1, false), tra85_span(2, true)])
                .unwrap(),
            2
        );
        assert_eq!(stream.enqueue_batches_for_peer(&eu, true).unwrap(), 1);
        let recs = queued_records(&stream, &eu);
        assert_eq!(recs.len(), 2);
        assert!(!recs[0].stamp.is_deleted);
        assert!(
            recs[1].stamp.is_deleted,
            "the receiver strips the delete marker unless the stamp says deleted"
        );
        drop(stream);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tra85_durable_log_rebuilds_unacknowledged_batches_after_restart() {
        let dir = tra85_dir("durable");
        let db = Arc::new(TrajectDb::open(crate::DbConfig::new(dir.join("db"))).unwrap());
        let us = RegionId::new("us-east-1").unwrap();
        let eu = RegionId::new("eu-west-1").unwrap();
        let cp = dir.join("wan.twnc");
        let cfg = || WanStreamConfig::new(us.clone()).with_checkpoint(&cp, None);
        let reg = tra85_registry(&us, &eu);

        let first_frame;
        {
            let stream = WanReplicationStream::new(Arc::clone(&db), Arc::clone(&reg), cfg()).unwrap();
            stream.register_peer(eu.clone()).unwrap();
            stream
                .enqueue_local_spans(&[tra85_span(1, false), tra85_span(1, false), tra85_span(1, false)])
                .unwrap();
            assert_eq!(stream.enqueue_batches_for_peer(&eu, true).unwrap(), 1);
            first_frame = queued_records(&stream, &eu);
            assert_eq!(stream.peek_pending_batch(&eu).unwrap().unwrap().batch_seq, 1);
            // Dropped without an acknowledgement, as in a crash.
        }

        let stream = WanReplicationStream::new(Arc::clone(&db), Arc::clone(&reg), cfg()).unwrap();
        stream.register_peer(eu.clone()).unwrap();
        let head = stream
            .peek_pending_batch(&eu)
            .unwrap()
            .expect("the unacknowledged batch must survive the restart");
        assert_eq!(head.batch_seq, 1, "a batch keeps its number across a restart");
        let rebuilt = queued_records(&stream, &eu);
        assert_eq!(rebuilt.len(), first_frame.len());
        for (a, b) in rebuilt.iter().zip(first_frame.iter()) {
            assert_eq!(a.stamp, b.stamp, "a batch number never carries different records");
        }

        // New records go into a new batch number.
        stream.enqueue_local_spans(&[tra85_span(1, false)]).unwrap();
        assert_eq!(stream.enqueue_batches_for_peer(&eu, true).unwrap(), 1);
        let cursor = stream.outbound_cursor(&eu).unwrap().unwrap();
        assert_eq!(cursor.next_batch_seq, 3);
        assert_eq!(cursor.inflight.len(), 2);

        // Acknowledging both releases the log and survives another restart.
        for _ in 0..2 {
            let b = stream.peek_pending_batch(&eu).unwrap().unwrap();
            let ack = WanBatchAck {
                accepted: true,
                duplicate: false,
                batch_seq: b.batch_seq,
                applied_records: b.record_count,
                conflicts_resolved: 0,
                violations_blocked: 0,
                blocked_tenants: Vec::new(),
                high_water_seq: b.batch_seq,
                ack_timestamp_ns: now_unix_nanos(),
                error: None,
            };
            stream.ack_pending_batch(&eu, b.batch_seq, &ack).unwrap();
        }
        let (first, next, _) = stream.outbound_log_stats().unwrap();
        assert_eq!(next, 5);
        assert!(first >= 1);
        drop(stream);
        let stream = WanReplicationStream::new(Arc::clone(&db), Arc::clone(&reg), cfg()).unwrap();
        stream.register_peer(eu.clone()).unwrap();
        assert!(stream.peek_pending_batch(&eu).unwrap().is_none());
        assert_eq!(stream.enqueue_batches_for_peer(&eu, true).unwrap(), 0);
        let cursor = stream.outbound_cursor(&eu).unwrap().unwrap();
        assert_eq!(cursor.acked_seq, 4);
        assert_eq!(cursor.next_batch_seq, 3);
        drop(stream);
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tra85_lost_outbound_records_mark_the_peer_for_resync() {
        let dir = tra85_dir("lost");
        let db = Arc::new(TrajectDb::open(crate::DbConfig::new(dir.join("db"))).unwrap());
        let us = RegionId::new("us-east-1").unwrap();
        let eu = RegionId::new("eu-west-1").unwrap();
        let cp = dir.join("wan.twnc");
        let reg = tra85_registry(&us, &eu);
        {
            let stream = WanReplicationStream::new(
                Arc::clone(&db),
                Arc::clone(&reg),
                WanStreamConfig::new(us.clone()).with_checkpoint(&cp, None),
            )
            .unwrap();
            stream.register_peer(eu.clone()).unwrap();
            stream.enqueue_local_spans(&[tra85_span(1, false)]).unwrap();
            assert_eq!(stream.enqueue_batches_for_peer(&eu, true).unwrap(), 1);
        }
        let mut log_dir = cp.as_os_str().to_os_string();
        log_dir.push(".outbound");
        fs::remove_dir_all(PathBuf::from(log_dir)).unwrap();
        let stream = WanReplicationStream::new(
            Arc::clone(&db),
            Arc::clone(&reg),
            WanStreamConfig::new(us.clone()).with_checkpoint(&cp, None),
        )
        .unwrap();
        stream.register_peer(eu.clone()).unwrap();
        assert!(stream.peer_resync_reason(&eu).unwrap().is_some());
        assert_eq!(stream.enqueue_batches_for_peer(&eu, true).unwrap(), 0);
        let report = stream.lag_report(&eu).unwrap().unwrap();
        assert_eq!(report.state, "needs_resync");
        drop(stream);
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tra85_retention_cap_marks_a_lagging_peer_and_releases_its_records() {
        let dir = tra85_dir("cap");
        let db = Arc::new(TrajectDb::open(crate::DbConfig::new(&dir)).unwrap());
        let us = RegionId::new("us-east-1").unwrap();
        let eu = RegionId::new("eu-west-1").unwrap();
        let stream = WanReplicationStream::new(
            db,
            tra85_registry(&us, &eu),
            WanStreamConfig::new(us).with_max_retained_bytes(1),
        )
        .unwrap();
        stream.register_peer(eu.clone()).unwrap();
        stream.enqueue_local_spans(&[tra85_span(1, false)]).unwrap();
        let report = stream.lag_report(&eu).unwrap().unwrap();
        assert_eq!(report.state, "needs_resync");
        assert!(report.resync_reason.is_some());
        assert_eq!(report.retained_bytes, 0);
        assert!(report.lag_bytes > 1);
        let (first, next, retained) = stream.outbound_log_stats().unwrap();
        assert_eq!((first, retained), (next, 0), "the lagging peer holds no log space");
        assert_eq!(stream.enqueue_batches_for_peer(&eu, true).unwrap(), 0);

        // After a rebuild the peer streams again from the end of the log.
        stream.reset_peer_after_rebuild(&eu).unwrap();
        assert_eq!(stream.lag_report(&eu).unwrap().unwrap().state, "streaming");
        assert!(stream.peer_resync_reason(&eu).unwrap().is_none());
        drop(stream);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tra85_duplicate_ack_above_the_numbering_renumbers_instead_of_dropping() {
        let dir = tra85_dir("renumber");
        let db = Arc::new(TrajectDb::open(crate::DbConfig::new(&dir)).unwrap());
        let us = RegionId::new("us-east-1").unwrap();
        let eu = RegionId::new("eu-west-1").unwrap();
        let stream =
            WanReplicationStream::new(db, tra85_registry(&us, &eu), WanStreamConfig::new(us))
                .unwrap();
        stream.register_peer(eu.clone()).unwrap();
        stream.enqueue_local_spans(&[tra85_span(1, false)]).unwrap();
        assert_eq!(stream.enqueue_batches_for_peer(&eu, true).unwrap(), 1);
        let before = queued_records(&stream, &eu);
        // The peer already applied batches 1..=50 from an earlier run of this region.
        let ack = WanBatchAck {
            accepted: true,
            duplicate: true,
            batch_seq: 1,
            applied_records: 0,
            conflicts_resolved: 0,
            violations_blocked: 0,
            blocked_tenants: Vec::new(),
            high_water_seq: 50,
            ack_timestamp_ns: now_unix_nanos(),
            error: None,
        };
        stream.ack_pending_batch(&eu, 1, &ack).unwrap();
        let head = stream
            .peek_pending_batch(&eu)
            .unwrap()
            .expect("the batch must not be dropped as a duplicate");
        assert_eq!(head.batch_seq, 51);
        let after = queued_records(&stream, &eu);
        assert_eq!(after.len(), before.len());
        assert_eq!(after[0].stamp, before[0].stamp);
        let (hdr, _) = decode_wan_frame(&head.wire_frame, None, false).unwrap();
        assert_eq!(hdr.batch_seq, 51);
        drop(stream);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tra85_versioned_writes_feed_the_mesh_without_echo() {
        let dir = tra85_dir("lww_feed");
        let db = Arc::new(TrajectDb::open(crate::DbConfig::new(&dir)).unwrap());
        let us = RegionId::new("us-east-1").unwrap();
        let eu = RegionId::new("eu-west-1").unwrap();
        let mesh = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db),
                tra85_registry(&us, &eu),
                WanStreamConfig::new(us.clone()),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        // Never contacted: the test only inspects what is queued.
        mesh.add_peer(eu.clone(), "127.0.0.1:9", WanAuthConfig::default())
            .unwrap();
        db.attach_wan_mesh(Arc::clone(&mesh)).unwrap();
        // Records ever appended to the outbound log (sequences start at 1).
        let count = || mesh.stream().outbound_log_stats().unwrap().1 - 1;

        let live = tra85_span(1, false);
        db.ingest_spans_lww(vec![live.clone()]).unwrap();
        assert_eq!(count(), 1, "a versioned live write must be queued for peers");
        let mut tomb = live.clone();
        tomb.attributes.insert("_version".into(), JsonValue::Int(2));
        tomb.attributes.insert("is_deleted".into(), JsonValue::Bool(true));
        db.ingest_spans_lww(vec![tomb]).unwrap();
        assert_eq!(count(), 2, "a winning tombstone must be queued for peers");
        // A stale version loses locally and is not queued.
        db.ingest_spans_lww(vec![live.clone()]).unwrap();
        assert_eq!(count(), 2);
        // Internal shard imports are not queued again.
        db.ingest_spans_dedup(vec![tra85_span(1, false)]).unwrap();
        assert_eq!(count(), 2);

        assert_eq!(mesh.stream().enqueue_batches_for_peer(&eu, true).unwrap(), 1);
        let recs = queued_records(mesh.stream(), &eu);
        assert_eq!(recs.len(), 2);
        assert!(!recs[0].stamp.is_deleted);
        assert!(recs[1].stamp.is_deleted);

        // A record applied from the peer is not queued back to it.
        let now = now_unix_nanos();
        let mut peer_span = tra85_span(1, false);
        peer_span.name = "from_eu".into();
        let rec = WanWalRecord {
            lsn: 1,
            tenant_id: "tra85-tenant".into(),
            stamp: LwwStamp {
                hlc_ts_ns: now.saturating_sub(1_000_000_000),
                hlc_logical: 0,
                region_id: eu.clone(),
                lsn: 1,
                is_deleted: false,
            },
            vector_clock: RegionVectorClock::new(),
            op: WanRecordOp::SpanUpsert {
                span: Box::new(peer_span),
            },
        };
        let meta = WanFrameMeta {
            msg_type: WanFrameType::WalBatch,
            source_region: eu.clone(),
            target_region: us.clone(),
            batch_seq: 1,
            min_lsn: 1,
            max_lsn: 1,
            timestamp_ns: now,
        };
        let (wire, _, _) = encode_wan_frame(
            &meta,
            &serialize_wal_batch_payload(&[rec]),
            WanCompression::None,
            None,
        )
        .unwrap();
        let ack = mesh.stream().apply_incoming_frame(&wire, true).unwrap();
        assert_eq!(ack.applied_records, 1);
        assert_eq!(count(), 2, "a peer's record must not be shipped back to it");

        drop(mesh);
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    fn peer_frame(
        source: &RegionId,
        target: &RegionId,
        batch_seq: u64,
        recs: &[WanWalRecord],
    ) -> Vec<u8> {
        let meta = WanFrameMeta {
            msg_type: WanFrameType::WalBatch,
            source_region: source.clone(),
            target_region: target.clone(),
            batch_seq,
            min_lsn: recs.first().map(|r| r.lsn).unwrap_or(0),
            max_lsn: recs.last().map(|r| r.lsn).unwrap_or(0),
            timestamp_ns: now_unix_nanos(),
        };
        encode_wan_frame(
            &meta,
            &serialize_wal_batch_payload(recs),
            WanCompression::None,
            None,
        )
        .unwrap()
        .0
    }

    /// A record from `peer` that upserts `span` (or deletes it, when it carries `is_deleted`).
    fn peer_upsert(peer: &RegionId, lsn: u64, hlc_ts_ns: u64, span: Span) -> WanWalRecord {
        let is_deleted = span.is_lww_deleted();
        WanWalRecord {
            lsn,
            tenant_id: "tra85-tenant".into(),
            stamp: LwwStamp {
                hlc_ts_ns,
                hlc_logical: 0,
                region_id: peer.clone(),
                lsn,
                is_deleted,
            },
            vector_clock: RegionVectorClock::new(),
            op: WanRecordOp::SpanUpsert {
                span: Box::new(span),
            },
        }
    }

    fn wan_mesh_for(
        db: &Arc<TrajectDb>,
        us: &RegionId,
        eu: &RegionId,
        cfg: WanStreamConfig,
    ) -> Arc<WanReplicationMesh> {
        let mesh = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(db),
                tra85_registry(us, eu),
                cfg,
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        // Never contacted: the tests only inspect what is queued.
        mesh.add_peer(eu.clone(), "127.0.0.1:9", WanAuthConfig::default())
            .unwrap();
        db.attach_wan_mesh(Arc::clone(&mesh)).unwrap();
        mesh
    }

    #[test]
    fn wan_outbound_log_is_sealed_when_tde_is_enabled_at_runtime() {
        let dir = tra85_dir("tde_upgrade");
        let db = Arc::new(TrajectDb::open(crate::DbConfig::new(dir.join("db"))).unwrap());
        let us = RegionId::new("us-east-1").unwrap();
        let eu = RegionId::new("eu-west-1").unwrap();
        let cp = dir.join("wan.twnc");
        let cfg = || WanStreamConfig::new(us.clone()).with_checkpoint(&cp, None);
        let mesh = wan_mesh_for(&db, &us, &eu, cfg());
        let mut log_dir = cp.as_os_str().to_os_string();
        log_dir.push(".outbound");
        let log_dir = PathBuf::from(log_dir);
        let on_disk = |marker: &str| -> bool {
            fs::read_dir(&log_dir)
                .unwrap()
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("twol"))
                .any(|p| {
                    fs::read(&p)
                        .unwrap()
                        .windows(marker.len())
                        .any(|w| w == marker.as_bytes())
                })
        };
        let named = |name: &str| {
            let mut sp = tra85_span(1, false);
            sp.name = name.into();
            sp
        };

        mesh.stream()
            .enqueue_local_spans(&[named("queued-before-tde-7f3a")])
            .unwrap();
        assert!(on_disk("queued-before-tde-7f3a"), "the log starts in plaintext");
        db.rotate_encryption_key(1, [0x42u8; 32]).unwrap();
        assert!(
            !on_disk("queued-before-tde-7f3a"),
            "records queued before TDE was enabled must be sealed"
        );
        mesh.stream()
            .enqueue_local_spans(&[named("queued-after-tde-9c1d")])
            .unwrap();
        assert!(!on_disk("queued-after-tde-9c1d"), "later records must be sealed");
        assert_eq!(mesh.stream().enqueue_batches_for_peer(&eu, true).unwrap(), 1);
        assert_eq!(queued_records(mesh.stream(), &eu).len(), 2);

        // A restart opens the sealed log under the database key ring and rebuilds the batch.
        let restarted = WanReplicationStream::new(
            Arc::clone(&db),
            tra85_registry(&us, &eu),
            cfg(),
        )
        .unwrap();
        restarted.register_peer(eu.clone()).unwrap();
        let names: Vec<String> = queued_records(&restarted, &eu)
            .into_iter()
            .filter_map(|r| match r.op {
                WanRecordOp::SpanUpsert { span } => Some(span.name.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(names, vec!["queued-before-tde-7f3a", "queued-after-tde-9c1d"]);
        drop(restarted);
        drop(mesh);
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    const LWW_FEED_FAIL_CHILD_DIR_ENV: &str = "TDB_WAN_LWW_FEED_FAIL_CHILD_DIR";

    /// Child process of [`committed_lww_versions_are_queued_when_a_later_step_fails`]. Run
    /// directly by the test harness, it does nothing.
    #[test]
    fn lww_feed_fail_child() {
        let Some(dir) = std::env::var_os(LWW_FEED_FAIL_CHILD_DIR_ENV) else {
            return;
        };
        let db = Arc::new(TrajectDb::open(crate::DbConfig::new(PathBuf::from(dir))).unwrap());
        let us = RegionId::new("us-east-1").unwrap();
        let eu = RegionId::new("eu-west-1").unwrap();
        let mesh = wan_mesh_for(&db, &us, &eu, WanStreamConfig::new(us.clone()));
        let count = || mesh.stream().outbound_log_stats().unwrap().1 - 1;
        // v1 reaches a flushed segment without being queued (shard imports are not queued).
        let v1 = tra85_span(1, false);
        db.ingest_spans_dedup(vec![v1.clone()]).unwrap();
        db.flush().unwrap();
        assert_eq!(count(), 0);
        // v2 is committed, then the removal of v1's segment row fails once.
        let mut v2 = v1.clone();
        v2.attributes.insert("_version".into(), JsonValue::Int(2));
        v2.name = "v2".into();
        assert!(
            db.ingest_spans_lww(vec![v2]).is_err(),
            "the injected delete failure is returned"
        );
        assert_eq!(count(), 1, "the committed version must still be queued for peers");
        assert_eq!(mesh.stream().enqueue_batches_for_peer(&eu, true).unwrap(), 1);
        let recs = queued_records(mesh.stream(), &eu);
        assert_eq!(recs.len(), 1);
        match &recs[0].op {
            WanRecordOp::SpanUpsert { span } => assert_eq!(span.name, "v2"),
            other => panic!("expected the v2 upsert, got {other:?}"),
        }
        drop(mesh);
        drop(db);
    }

    /// A versioned write whose new version is committed but whose cleanup of the older copy
    /// fails returns the error, and the committed version still reaches the outbound log. A
    /// retry of the same version is skipped as a duplicate, so it would never be queued.
    #[test]
    fn committed_lww_versions_are_queued_when_a_later_step_fails() {
        let dir = tra85_dir("lww_feed_fail");
        let exact = match module_path!().split_once("::") {
            Some((_, module)) => format!("{module}::lww_feed_fail_child"),
            None => "lww_feed_fail_child".to_string(),
        };
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &exact, "--nocapture", "--test-threads=1"])
            .env(LWW_FEED_FAIL_CHILD_DIR_ENV, &dir)
            .env(crate::fault_hooks::FAIL_ONCE_AT_ENV, "lww_segment_delete")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success()
                && stderr.contains("fail point 'lww_segment_delete' reached")
                && stdout.contains("1 passed"),
            "the child must reach the fail point and pass; status {:?}, stdout: {stdout}, stderr: {stderr}",
            out.status
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// Seeded runs of interleaved local changes and peer records (upserts and deletes): a stream
    /// whose conflict table holds 2 entries converges to the same rows as one that never evicts.
    #[test]
    fn evicting_conflict_entries_does_not_change_the_converged_rows() {
        let us = RegionId::new("us-east-1").unwrap();
        let eu = RegionId::new("eu-west-1").unwrap();
        for seed in 1..=12u64 {
            let dirs = [tra85_dir("evict_small"), tra85_dir("evict_unbounded")];
            let setups: Vec<(Arc<TrajectDb>, WanReplicationStream)> = dirs
                .iter()
                .zip([2usize, usize::MAX])
                .map(|(dir, cap)| {
                    let db = Arc::new(TrajectDb::open(crate::DbConfig::new(dir)).unwrap());
                    let cfg = WanStreamConfig::new(us.clone()).with_max_conflict_entries(cap);
                    let stream =
                        WanReplicationStream::new(Arc::clone(&db), tra85_registry(&us, &eu), cfg)
                            .unwrap();
                    (db, stream)
                })
                .collect();
            let keys: Vec<(TraceId, SpanId)> = (0..6)
                .map(|_| (TraceId::new_random(), SpanId::new_random()))
                .collect();
            let base = now_unix_nanos();
            let mut rng = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            let mut peer_batch = 0u64;
            for i in 0..80u64 {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let (trace_id, span_id) = keys[(rng % keys.len() as u64) as usize];
                let mut span = tra85_span(1, false);
                span.trace_id = trace_id;
                span.span_id = span_id;
                span.name = format!("op-{i}");
                if (rng >> 16) % 5 == 0 {
                    span.attributes
                        .insert("is_deleted".into(), JsonValue::Bool(true));
                }
                if (rng >> 8) % 4 == 0 {
                    // A local change queued from the engine: storage keeps no stamp for it.
                    for (_, stream) in &setups {
                        stream
                            .enqueue_local_spans(std::slice::from_ref(&span))
                            .unwrap();
                    }
                    continue;
                }
                // A peer record older than every local change, or newer than everything so far.
                let hlc_ts_ns = if (rng >> 8) % 4 == 1 {
                    base - 10_000_000_000 + i * 1_000
                } else {
                    base + 30_000_000_000 + i * 1_000_000
                };
                peer_batch += 1;
                let rec = peer_upsert(&eu, peer_batch, hlc_ts_ns, span);
                let wire = peer_frame(&eu, &us, peer_batch, &[rec]);
                for (_, stream) in &setups {
                    stream.apply_incoming_frame(&wire, true).unwrap();
                }
            }
            let rows = |db: &Arc<TrajectDb>| -> Vec<Option<String>> {
                keys.iter()
                    .map(|(t, s)| {
                        db.get_trace_spans(t)
                            .unwrap()
                            .into_iter()
                            .find(|sp| sp.span_id == *s)
                            .map(|sp| sp.name)
                    })
                    .collect()
            };
            assert_eq!(rows(&setups[0].0), rows(&setups[1].0), "seed {seed}");
            drop(setups);
            for dir in dirs {
                let _ = fs::remove_dir_all(&dir);
            }
        }
    }

    #[test]
    fn a_stripped_window_behind_an_unacknowledged_batch_gets_its_own_batch() {
        let dir = tra85_dir("stripped_window");
        let db = Arc::new(TrajectDb::open(crate::DbConfig::new(dir.join("db"))).unwrap());
        let us = RegionId::new("us-east-1").unwrap();
        let eu = RegionId::new("eu-west-1").unwrap();
        let reg = tra85_registry(&us, &eu);
        reg.upsert_policy(
            GeoResidencyPolicy::strict_pinned("pinned-tenant", us.clone(), vec![us.clone()])
                .unwrap(),
        )
        .unwrap();
        let cp = dir.join("wan.twnc");
        let cfg = || WanStreamConfig::new(us.clone()).with_checkpoint(&cp, None);
        let pinned = || {
            let mut sp = tra85_span(1, false);
            sp.attributes.insert(
                "tenant_id".into(),
                JsonValue::String("pinned-tenant".into()),
            );
            sp
        };
        {
            let stream =
                WanReplicationStream::new(Arc::clone(&db), Arc::clone(&reg), cfg()).unwrap();
            stream.register_peer(eu.clone()).unwrap();
            stream.enqueue_local_spans(&[tra85_span(1, false)]).unwrap();
            assert_eq!(stream.enqueue_batches_for_peer(&eu, true).unwrap(), 1);
            // While batch 1 is unacknowledged, each window of the pinned tenant's records gets
            // a batch of its own instead of lengthening batch 1.
            for _ in 0..3 {
                stream.enqueue_local_spans(&[pinned()]).unwrap();
                assert_eq!(stream.enqueue_batches_for_peer(&eu, true).unwrap(), 1);
            }
            let cursor = stream.outbound_cursor(&eu).unwrap().unwrap();
            assert_eq!(cursor.inflight.len(), 4);
            assert!(cursor.inflight.iter().all(|b| b.start_seq == b.end_seq));
            let st = stream.state.lock().unwrap();
            let counts: Vec<u64> = st.peers[&eu]
                .pending_queue
                .iter()
                .map(|b| b.record_count)
                .collect();
            assert_eq!(counts, vec![1, 0, 0, 0], "no pinned record enters a batch");
        }
        // After a restart each range is rebuilt on its own, under its own number.
        let stream = WanReplicationStream::new(Arc::clone(&db), Arc::clone(&reg), cfg()).unwrap();
        stream.register_peer(eu.clone()).unwrap();
        assert!(stream.peer_resync_reason(&eu).unwrap().is_none());
        let cursor = stream.outbound_cursor(&eu).unwrap().unwrap();
        assert_eq!(cursor.inflight.len(), 4);
        assert!(cursor.inflight.iter().all(|b| b.start_seq == b.end_seq));
        drop(stream);
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_committed_local_write_succeeds_when_its_outbound_append_fails() {
        let dir = tra85_dir("append_fail");
        let db = Arc::new(TrajectDb::open(crate::DbConfig::new(dir.join("db"))).unwrap());
        let us = RegionId::new("us-east-1").unwrap();
        let eu = RegionId::new("eu-west-1").unwrap();
        let log_dir = dir.join("outbound");
        let stream = WanReplicationStream::new(
            Arc::clone(&db),
            tra85_registry(&us, &eu),
            WanStreamConfig::new(us.clone()).with_outbound_log_dir(&log_dir),
        )
        .unwrap();
        stream.register_peer(eu.clone()).unwrap();
        let (first, _) = stream.local_write_span(tra85_span(1, false), None).unwrap();
        // The active segment disappears, so every later append fails.
        fs::remove_dir_all(&log_dir).unwrap();
        let sp = tra85_span(1, false);
        let (stamp, _) = stream
            .local_write_span(sp.clone(), None)
            .expect("the span is stored locally, so the write succeeds");
        assert!(
            db.get_trace_spans(&sp.trace_id)
                .unwrap()
                .iter()
                .any(|s| s.span_id == sp.span_id)
        );
        let report = stream.lag_report(&eu).unwrap().unwrap();
        assert!(report.last_error.is_some(), "the queueing failure is reported");
        // The LSN and clock moved past the stored write: the next write gets a new LSN.
        let (next, _) = stream.local_write_span(tra85_span(1, false), None).unwrap();
        assert!(stamp.lsn > first.lsn && next.lsn > stamp.lsn);
        assert!(next > stamp);
        drop(stream);
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A stateless append, a peer batch and a span delete run side by side. The append queues
    /// its spans for peers only after it released the view gate that the peer apply (which
    /// holds the stream state) and the delete also take, so all three finish. The interleaving
    /// is timing-dependent: a run that passes does not prove the lock order, but an inversion
    /// can hang it, and the watchdog then fails the test instead of hanging it.
    #[test]
    fn stateless_append_peer_apply_and_span_delete_finish_side_by_side() {
        let dir = tra85_dir("stateless_race");
        let store: Arc<dyn crate::storage::object_store::ObjectStore> =
            Arc::new(crate::storage::object_store::InMemoryObjectStore::new());
        let db = Arc::new(
            TrajectDb::open_stateless_s3(
                store,
                crate::storage::stateless_ingest::StatelessS3Config::new("wan-race", &dir),
                None,
            )
            .unwrap(),
        );
        let us = RegionId::new("us-east-1").unwrap();
        let eu = RegionId::new("eu-west-1").unwrap();
        let mesh = wan_mesh_for(&db, &us, &eu, WanStreamConfig::new(us.clone()));
        const ROUNDS: u64 = 40;
        let (tx, rx) = mpsc::channel::<&'static str>();
        let mut workers = Vec::new();
        {
            let (db, tx) = (Arc::clone(&db), tx.clone());
            workers.push(thread::spawn(move || {
                for _ in 0..ROUNDS {
                    db.ingest_spans(vec![tra85_span(1, false)]).unwrap();
                }
                let _ = tx.send("stateless append");
            }));
        }
        {
            let (stream, tx) = (Arc::clone(mesh.stream()), tx.clone());
            let (us, eu) = (us.clone(), eu.clone());
            workers.push(thread::spawn(move || {
                for seq in 1..=ROUNDS {
                    let ts = now_unix_nanos().saturating_sub(1_000_000_000);
                    let rec = peer_upsert(&eu, seq, ts, tra85_span(1, false));
                    stream
                        .apply_incoming_frame(&peer_frame(&eu, &us, seq, &[rec]), true)
                        .unwrap();
                }
                let _ = tx.send("peer apply");
            }));
        }
        {
            let (db, tx) = (Arc::clone(&db), tx.clone());
            workers.push(thread::spawn(move || {
                for _ in 0..ROUNDS {
                    db.query("DELETE FROM spans WHERE user_id = 'erased-user'")
                        .unwrap();
                }
                let _ = tx.send("span delete");
            }));
        }
        drop(tx);
        for _ in 0..workers.len() {
            assert!(
                rx.recv_timeout(Duration::from_secs(120)).is_ok(),
                "a writer failed or did not finish within 120 s (lock-order deadlock between the WAN stream and the engine?)"
            );
        }
        for w in workers {
            w.join().unwrap();
        }
        assert_eq!(
            mesh.stream().outbound_log_stats().unwrap().1 - 1,
            ROUNDS,
            "every stateless append is queued for the peer, and no peer record is queued back"
        );
        drop(mesh);
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wan_erasure_replicates_delete_user_purge_trace_and_delete_spans_with_residency() {
        let dir_a = tra85_dir("wan_erase_rep_a");
        let dir_b = tra85_dir("wan_erase_rep_b");
        let db_a = Arc::new(TrajectDb::open(crate::DbConfig::new(&dir_a)).unwrap());
        let db_b = Arc::new(TrajectDb::open(crate::DbConfig::new(&dir_b)).unwrap());
        let us = RegionId::new("us-east-1").unwrap();
        let eu = RegionId::new("eu-west-1").unwrap();

        let make_reg = || {
            let reg = Arc::new(GeoResidencyRegistry::new());
            reg.upsert_policy(
                GeoResidencyPolicy::active_active("global-saas", us.clone(), vec![eu.clone()])
                    .unwrap(),
            )
            .unwrap();
            reg.upsert_policy(
                GeoResidencyPolicy::strict_pinned("us-strict", us.clone(), vec![us.clone()])
                    .unwrap(),
            )
            .unwrap();
            reg
        };

        let mesh_a = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_a),
                make_reg(),
                WanStreamConfig::new(us.clone())
                    .with_outbound_log_dir(dir_a.join("wan_outbound")),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        let mesh_b = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_b),
                make_reg(),
                WanStreamConfig::new(eu.clone())
                    .with_outbound_log_dir(dir_b.join("wan_outbound")),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        mesh_a
            .add_peer(
                eu.clone(),
                mesh_b.local_addr().unwrap().to_string(),
                WanAuthConfig::default(),
            )
            .unwrap();
        db_a.attach_wan_mesh(Arc::clone(&mesh_a)).unwrap();
        db_b.attach_wan_mesh(Arc::clone(&mesh_b)).unwrap();

        let make_span = |tenant: &str, user: &str, name: &str| {
            let mut sp = tra85_span(1, false);
            sp.user_id = user.into();
            sp.name = name.into();
            sp.attributes
                .insert("tenant_id".into(), JsonValue::String(tenant.into()));
            sp
        };

        // 1. Ingest active-active spans (including one scoped via raw_span_id + rls_tenant_scope)
        //    and one strict-pinned US-only span.
        let sp_user = make_span("global-saas", "alice", "erase_user");
        let mut sp_user_scoped = make_span("global-saas", "alice", "erase_user_scoped");
        sp_user_scoped.attributes.insert(
            ATTR_RAW_SPAN_ID.into(),
            JsonValue::String("custom-raw-span-id-alice".into()),
        );
        sp_user_scoped.attributes.insert(
            ATTR_RLS_TENANT_SCOPE.into(),
            JsonValue::String("tenant_id=global-saas".into()),
        );
        let sp_trace = make_span("global-saas", "bob", "erase_trace");
        let trace_tid = sp_trace.trace_id;
        let sp_sql_pred = make_span("global-saas", "carol", "erase_sql_pred");
        let sp_keep = make_span("global-saas", "dave", "keep_span");
        let sp_strict = make_span("us-strict", "alice", "strict_only");

        db_a.ingest_spans(vec![
            sp_user,
            sp_user_scoped,
            sp_trace,
            sp_sql_pred,
            sp_keep,
            sp_strict,
        ])
        .unwrap();
        mesh_a.sync_peer(&eu).unwrap();

        let count_b = |sql: &str| -> i64 {
            db_b.query(sql).unwrap().rows[0][0].as_i64().unwrap()
        };
        assert_eq!(count_b("SELECT COUNT(*) FROM spans"), 5);
        assert_eq!(
            count_b("SELECT COUNT(*) FROM spans WHERE user_id = 'alice'"),
            2
        );
        assert_eq!(
            count_b("SELECT COUNT(*) FROM spans WHERE name = 'strict_only'"),
            0
        );

        // 2. DELETE USER replicates to B (removing both unscoped and scoped spans) while strict
        //    tombstones are filtered out by residency.
        db_a.delete_user_data("alice").unwrap();
        mesh_a.sync_peer(&eu).unwrap();
        assert_eq!(
            count_b("SELECT COUNT(*) FROM spans WHERE user_id = 'alice'"),
            0,
            "DELETE USER must delete both unscoped and scoped spans on peer B"
        );
        assert_eq!(count_b("SELECT COUNT(*) FROM spans"), 3);

        // 3. PURGE TRACE replicates to B.
        db_a.purge_trace(&trace_tid).unwrap();
        mesh_a.sync_peer(&eu).unwrap();
        assert_eq!(
            count_b("SELECT COUNT(*) FROM spans WHERE user_id = 'bob'"),
            0,
            "PURGE TRACE must remove trace spans on peer B"
        );
        assert_eq!(count_b("SELECT COUNT(*) FROM spans"), 2);

        // 4. SQL DELETE FROM spans with general WHERE predicate replicates to B.
        db_a.query("DELETE FROM spans WHERE name = 'erase_sql_pred'")
            .unwrap();
        mesh_a.sync_peer(&eu).unwrap();
        assert_eq!(
            count_b("SELECT COUNT(*) FROM spans WHERE name = 'erase_sql_pred'"),
            0,
            "DELETE FROM spans must remove matched spans on peer B"
        );
        assert_eq!(
            count_b("SELECT COUNT(*) FROM spans WHERE name = 'keep_span'"),
            1,
            "unrelated span must remain intact on peer B"
        );

        drop(mesh_a);
        drop(mesh_b);
        drop(db_a);
        drop(db_b);
        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }

    #[test]
    fn wan_erasure_scrubs_queued_spans_for_offline_peer_and_survives_sender_restart() {
        let dir_a = tra85_dir("wan_erase_offline_a");
        let dir_b = tra85_dir("wan_erase_offline_b");
        let us = RegionId::new("us-east-1").unwrap();
        let eu = RegionId::new("eu-west-1").unwrap();
        let ckpt_a = dir_a.join("wan_checkpoint.twnc");
        let out_a = dir_a.join("wan_outbound");

        let db_b = Arc::new(TrajectDb::open(crate::DbConfig::new(&dir_b)).unwrap());
        let mesh_b = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_b),
                tra85_registry(&us, &eu),
                WanStreamConfig::new(eu.clone()),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        db_b.attach_wan_mesh(Arc::clone(&mesh_b)).unwrap();
        let b_addr = mesh_b.local_addr().unwrap().to_string();

        let secret_marker = "OFFLINE_ERASED_USER_SECRET_MARKER_7741";
        {
            let db_a = Arc::new(TrajectDb::open(crate::DbConfig::new(&dir_a)).unwrap());
            let mesh_a = Arc::new(
                WanReplicationMesh::start(
                    "127.0.0.1:0",
                    Arc::clone(&db_a),
                    tra85_registry(&us, &eu),
                    WanStreamConfig::new(us.clone())
                        .with_checkpoint(&ckpt_a, None)
                        .with_outbound_log_dir(&out_a),
                    WanAuthConfig::default(),
                )
                .unwrap(),
            );
            mesh_a
                .add_peer(eu.clone(), &b_addr, WanAuthConfig::default())
                .unwrap();
            mesh_a.set_peer_partitioned(&eu, true).unwrap();
            db_a.attach_wan_mesh(Arc::clone(&mesh_a)).unwrap();

            let mut erased = tra85_span(1, false);
            erased.user_id = "offline-alice".into();
            erased.name = "offline_erased".into();
            erased.output_text = secret_marker.into();
            let mut kept = tra85_span(2, false);
            kept.user_id = "offline-bob".into();
            kept.name = "offline_kept".into();

            db_a.ingest_spans(vec![erased, kept]).unwrap();
            // Build an in-flight pending batch while peer B is unreachable/partitioned.
            let _ = mesh_a.sync_peer(&eu);
            assert!(
                mesh_a
                    .stream()
                    .peek_pending_batch(&eu)
                    .unwrap()
                    .is_some(),
                "batch must be queued in pending_queue while peer is partitioned"
            );

            // Positive control: before erasure, the durable outbound log holds the secret marker.
            let log_contains_secret = || {
                fs::read_dir(&out_a)
                    .unwrap()
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("twol"))
                    .any(|p| {
                        fs::read(&p)
                            .unwrap()
                            .windows(secret_marker.len())
                            .any(|w| w == secret_marker.as_bytes())
                    })
            };
            assert!(
                log_contains_secret(),
                "positive control: durable outbound log must hold the queued span before erasure"
            );

            // Erase offline-alice on A while B is still unreachable.
            db_a.delete_user_data("offline-alice").unwrap();

            // Verify the queued pending batch no longer carries offline-alice's secret marker.
            let head = mesh_a
                .stream()
                .peek_pending_batch(&eu)
                .unwrap()
                .expect("head batch stays numbered for in-order checkpointing");
            let (_, raw_head) = decode_wan_frame(&head.wire_frame, None, false).unwrap();
            let head_text = String::from_utf8(raw_head).unwrap();
            assert!(
                !head_text.contains(secret_marker) && !head_text.contains("offline_erased"),
                "pending_queue batch must not retain erased user's span"
            );
            assert!(
                head_text.contains("offline_kept"),
                "unrelated span in the same pending batch must remain"
            );

            // Verify the durable outbound log on disk no longer contains the erased payload.
            assert!(
                !log_contains_secret(),
                "durable outbound log segments must not retain erased payload after DELETE USER"
            );
            db_a.detach_wan_mesh();
        }

        // Restart sender A from disk, reconnect to B, and sync: B must receive ONLY offline_kept
        // and never see offline-alice.
        let db_a2 = Arc::new(TrajectDb::open(crate::DbConfig::new(&dir_a)).unwrap());
        let mesh_a2 = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_a2),
                tra85_registry(&us, &eu),
                WanStreamConfig::new(us.clone())
                    .with_checkpoint(&ckpt_a, None)
                    .with_outbound_log_dir(&out_a),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        mesh_a2
            .add_peer(eu.clone(), &b_addr, WanAuthConfig::default())
            .unwrap();
        db_a2.attach_wan_mesh(Arc::clone(&mesh_a2)).unwrap();

        mesh_a2.sync_peer(&eu).unwrap();
        let cnt_erased = db_b
            .query("SELECT COUNT(*) FROM spans WHERE user_id = 'offline-alice'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap();
        let cnt_kept = db_b
            .query("SELECT COUNT(*) FROM spans WHERE user_id = 'offline-bob'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(cnt_erased, 0, "erased offline user must never appear on peer B");
        assert_eq!(cnt_kept, 1, "unrelated offline user must still replicate to peer B");

        drop(mesh_a2);
        drop(mesh_b);
        drop(db_a2);
        drop(db_b);
        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }

    #[test]
    fn wan_tenant_provenance_internal_json_preserves_verbatim_and_rejects_malformed() {
        let base_span = || {
            let mut sp = Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: "prov_parity".into(),
                start_ns: 1_760_000_000_000_000_000,
                end_ns: 1_760_000_000_000_500_000,
                ..Span::default()
            };
            sp.attributes
                .insert("_tenant".into(), JsonValue::String("acme-eu".into()));
            sp
        };

        // Level-1 mixed-version apply parity: non-string, empty, and whitespace-padded
        // `__trajectdb_wan_tenant` values emitted by a pre-upgrade leader survive
        // `from_internal_json` -> `to_internal_json` verbatim, while
        // `extract_wan_tenant_provenance` ignores all malformed values.
        for malformed in [
            JsonValue::Int(5),
            JsonValue::String(String::new()),
            JsonValue::String(" col:_tenant=acme-eu ".into()),
            JsonValue::String("col:_tenant=acme-eu ".into()),
        ] {
            let mut sp = base_span();
            sp.attributes
                .insert(ATTR_WAN_TENANT_PROVENANCE.into(), malformed.clone());
            let wire = sp.to_internal_json();
            assert_eq!(
                wire.get("attributes")
                    .and_then(|a| a.get(ATTR_WAN_TENANT_PROVENANCE)),
                Some(&malformed),
                "to_internal_json must preserve {malformed:?} verbatim"
            );
            let decoded = Span::from_internal_json(&wire).unwrap();
            assert_eq!(
                decoded.attributes.get(ATTR_WAN_TENANT_PROVENANCE),
                Some(&malformed),
                "from_internal_json must preserve {malformed:?} verbatim"
            );
            assert!(
                extract_wan_tenant_provenance(&decoded, None).is_none(),
                "extract_wan_tenant_provenance must reject malformed {malformed:?}"
            );
        }

        // Canonical provenance round-trips and validates cleanly.
        let mut ok_sp = base_span();
        ok_sp.attributes.insert(
            ATTR_WAN_TENANT_PROVENANCE.into(),
            JsonValue::String("col:_tenant=acme-eu".into()),
        );
        let decoded_ok = Span::from_internal_json(&ok_sp.to_internal_json()).unwrap();
        assert_eq!(
            extract_wan_tenant_provenance(&decoded_ok, Some("org_unit")),
            Some(("acme-eu".to_string(), Some("_tenant"), false))
        );
    }

    #[test]
    fn wan_tenant_provenance_reservation_is_gated_by_apply_level_2() {
        use crate::cluster::apply_level::{
            ApplyLevelScope, APPLY_LEVEL_UNSTAMPED, LEVEL_WAN_TENANT_PROVENANCE,
        };
        use crate::model::ids::is_internal_raw_id_attr;
        use crate::server::http::HttpRequest;
        use crate::server::routes::handle_request;

        let dir = std::env::temp_dir().join(format!(
            "wan_prov_lvl_gate_{}_{}",
            std::process::id(),
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let db = TrajectDb::open(crate::engine::DbConfig::new(&dir)).unwrap();

        let make_batch_req = |tid: &str, sid: &str, name: &str| HttpRequest {
            method: "POST".into(),
            path: "/api/v1/spans/batch".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: format!(
                r#"[{{"trace_id":"{tid}","span_id":"{sid}","name":"{name}","start_ns":1760000000000000000,"end_ns":1760000000000500000,"attributes":{{"_tenant":"acme-eu","__trajectdb_wan_tenant":"col:_tenant=acme-eu"}}}}]"#
            )
            .into_bytes(),
        };

        // 1. Direct execution (outside replicated apply): reserved and stripped.
        assert!(is_internal_raw_id_attr(ATTR_WAN_TENANT_PROVENANCE));
        let tid_direct = "5c0e0000000000000000000000000101";
        let resp_direct = handle_request(
            &db,
            &make_batch_req(tid_direct, "5c0e000000000101", "direct_strip"),
        );
        assert!((200..300).contains(&resp_direct.status));
        let sp_direct = &db
            .get_trace_spans(&TraceId::parse_flexible(tid_direct).unwrap())
            .unwrap()[0];
        assert!(
            !sp_direct.attributes.contains_key(ATTR_WAN_TENANT_PROVENANCE),
            "direct /api/v1/spans/batch must strip __trajectdb_wan_tenant"
        );

        // 2. Replicated apply at level 1 (`APPLY_LEVEL_UNSTAMPED`): unreserved for v1.12 parity.
        let tid_l1 = "5c0e0000000000000000000000000102";
        {
            let _lvl1 = ApplyLevelScope::enter(APPLY_LEVEL_UNSTAMPED);
            assert!(
                !is_internal_raw_id_attr(ATTR_WAN_TENANT_PROVENANCE),
                "level-1 replicated apply must not reserve __trajectdb_wan_tenant"
            );
            let raw_json = json::parse(
                r#"{"trace_id":"5c0e0000000000000000000000000102","span_id":"5c0e000000000102","name":"l1_keep","attributes":{"__trajectdb_wan_tenant":5}}"#,
            )
            .unwrap();
            let parsed_l1 = Span::from_json(&raw_json).unwrap();
            assert_eq!(
                parsed_l1.attributes.get(ATTR_WAN_TENANT_PROVENANCE),
                Some(&JsonValue::Int(5)),
                "level-1 Span::from_json must preserve __trajectdb_wan_tenant verbatim"
            );
            let resp_l1 = handle_request(
                &db,
                &make_batch_req(tid_l1, "5c0e000000000102", "l1_http_keep"),
            );
            assert!((200..300).contains(&resp_l1.status));
        }
        let sp_l1 = &db
            .get_trace_spans(&TraceId::parse_flexible(tid_l1).unwrap())
            .unwrap()[0];
        assert_eq!(
            sp_l1
                .attributes
                .get(ATTR_WAN_TENANT_PROVENANCE)
                .and_then(|v| v.as_str()),
            Some("col:_tenant=acme-eu"),
            "level-1 ApplyLocalHttpWrite replay of /api/v1/spans/batch must keep __trajectdb_wan_tenant"
        );

        // 3. Replicated apply at level 2 (`LEVEL_WAN_TENANT_PROVENANCE`): reserved and stripped.
        let tid_l2 = "5c0e0000000000000000000000000103";
        {
            let _lvl2 = ApplyLevelScope::enter(LEVEL_WAN_TENANT_PROVENANCE);
            assert!(
                is_internal_raw_id_attr(ATTR_WAN_TENANT_PROVENANCE),
                "level-2 replicated apply must reserve __trajectdb_wan_tenant"
            );
            let resp_l2 = handle_request(
                &db,
                &make_batch_req(tid_l2, "5c0e000000000103", "l2_http_strip"),
            );
            assert!((200..300).contains(&resp_l2.status));
        }
        let sp_l2 = &db
            .get_trace_spans(&TraceId::parse_flexible(tid_l2).unwrap())
            .unwrap()[0];
        assert!(
            !sp_l2.attributes.contains_key(ATTR_WAN_TENANT_PROVENANCE),
            "level-2 ApplyLocalHttpWrite replay of /api/v1/spans/batch must strip __trajectdb_wan_tenant"
        );

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wan_tenant_provenance_level_1_pii_redaction_forwards_to_span_prep_workers() {
        use crate::cluster::apply_level::{
            ApplyLevelScope, APPLY_LEVEL_UNSTAMPED, LEVEL_WAN_TENANT_PROVENANCE,
        };
        use crate::server::http::HttpRequest;
        use crate::server::routes::handle_request;

        let dir = std::env::temp_dir().join(format!(
            "wan_prov_lvl1_pii_workers_{}_{}",
            std::process::id(),
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut cfg = crate::engine::DbConfig::new(&dir);
        cfg.enable_pii_redaction = true;
        let db = TrajectDb::open(cfg).unwrap();

        let build_200_span_batch = |trace_hex: &str, sid_prefix: u64| -> HttpRequest {
            let mut items = Vec::with_capacity(200);
            for i in 0..200u64 {
                let sid = format!("{:016x}", sid_prefix + i);
                items.push(format!(
                    r#"{{"trace_id":"{trace_hex}","span_id":"{sid}","name":"batch_{i}","start_ns":{},"end_ns":{},"attributes":{{"__trajectdb_wan_tenant":"alice@example.com"}}}}"#,
                    1_760_000_000_000_000_000u64 + i,
                    1_760_000_000_000_500_000u64 + i
                ));
            }
            HttpRequest {
                method: "POST".into(),
                path: "/api/v1/spans/batch".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: format!("[{}]", items.join(",")).into_bytes(),
            }
        };

        // 1. Level-1 replicated apply with 200 spans (>= 128 triggers `std::thread::scope`
        //    worker fan-out in `ingest_spans_internal`): every span must keep
        //    `__trajectdb_wan_tenant` AND have its email value PII-redacted by the workers,
        //    matching v1.12.0 bit-for-bit.
        let tid_l1 = "5c0e0000000000000000000000000201";
        {
            let _lvl1 = ApplyLevelScope::enter(APPLY_LEVEL_UNSTAMPED);
            let resp = handle_request(&db, &build_200_span_batch(tid_l1, 0x5c0e_0000_0001_0000));
            assert!((200..300).contains(&resp.status));
        }
        let l1_spans = db
            .get_trace_spans(&TraceId::parse_flexible(tid_l1).unwrap())
            .unwrap();
        assert_eq!(l1_spans.len(), 200);
        for sp in &l1_spans {
            let val = sp
                .attributes
                .get(ATTR_WAN_TENANT_PROVENANCE)
                .and_then(|v| v.as_str())
                .expect("level-1 200-span batch must retain __trajectdb_wan_tenant");
            assert!(
                !val.contains("alice@example.com") && val.contains("REDACTED"),
                "level-1 span prep worker must PII-redact __trajectdb_wan_tenant, got: {val:?}"
            );
        }

        // 2. Level-2 replicated apply with 200 spans: `__trajectdb_wan_tenant` is stripped.
        let tid_l2 = "5c0e0000000000000000000000000202";
        {
            let _lvl2 = ApplyLevelScope::enter(LEVEL_WAN_TENANT_PROVENANCE);
            let resp = handle_request(&db, &build_200_span_batch(tid_l2, 0x5c0e_0000_0002_0000));
            assert!((200..300).contains(&resp.status));
        }
        let l2_spans = db
            .get_trace_spans(&TraceId::parse_flexible(tid_l2).unwrap())
            .unwrap();
        assert_eq!(l2_spans.len(), 200);
        assert!(
            l2_spans
                .iter()
                .all(|sp| !sp.attributes.contains_key(ATTR_WAN_TENANT_PROVENANCE)),
            "level-2 200-span batch must strip __trajectdb_wan_tenant on every span"
        );

        // 3. Direct execution (outside replicated apply) with 200 spans: stripped on every span.
        let tid_direct = "5c0e0000000000000000000000000203";
        let resp_direct =
            handle_request(&db, &build_200_span_batch(tid_direct, 0x5c0e_0000_0003_0000));
        assert!((200..300).contains(&resp_direct.status));
        let direct_spans = db
            .get_trace_spans(&TraceId::parse_flexible(tid_direct).unwrap())
            .unwrap();
        assert_eq!(direct_spans.len(), 200);
        assert!(
            direct_spans
                .iter()
                .all(|sp| !sp.attributes.contains_key(ATTR_WAN_TENANT_PROVENANCE)),
            "direct 200-span batch must strip __trajectdb_wan_tenant on every span"
        );

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wan_tenant_provenance_level_1_forwards_to_parallel_ch_jsoneachrow_workers() {
        use crate::cluster::apply_level::{
            ApplyLevelScope, APPLY_LEVEL_UNSTAMPED, LEVEL_WAN_TENANT_PROVENANCE,
        };
        use crate::server::http::HttpRequest;
        use crate::server::routes::handle_request;

        let dir = std::env::temp_dir().join(format!(
            "wan_prov_ch_ndjson_workers_{}_{}",
            std::process::id(),
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let db = TrajectDb::open(crate::engine::DbConfig::new(&dir)).unwrap();

        // Create a custom table with `DEFAULT ''` so `CtJsonColPlan::build` returns `None`,
        // forcing the `use_parallel_ndjson` (`count >= 2 && len >= 128 KiB`) `parse_custom_slice`
        // `std::thread::scope` worker path on ClickHouse HTTP JSONEachRow inserts.
        db.query(
            "CREATE TABLE ct_wan_prov_par (id Int64, pad String DEFAULT '', __trajectdb_wan_tenant String DEFAULT '') ENGINE = MergeTree() ORDER BY id",
        )
        .unwrap();

        let big_pad = "x".repeat(40 * 1024);

        let build_spans_ch_req = |trace_hex: &str, sid_prefix: u64, tag: &str| -> HttpRequest {
            let mut body = String::from("INSERT INTO spans FORMAT JSONEachRow\n");
            for i in 0..4u64 {
                let sid = format!("{:016x}", sid_prefix + i);
                body.push_str(&format!(
                    r#"{{"trace_id":"{trace_hex}","span_id":"{sid}","name":"ch_{tag}_{i}","start_ns":{},"end_ns":{},"output_text":"{big_pad}","attributes":{{"__trajectdb_wan_tenant":"{tag}_{i}"}}}}"#,
                    1_760_000_000_000_000_000u64 + i,
                    1_760_000_000_000_500_000u64 + i
                ));
                body.push('\n');
            }
            assert!(body.len() >= 128 * 1024);
            HttpRequest {
                method: "POST".into(),
                path: "/".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: body.into_bytes(),
            }
        };

        let build_ct_ch_req = |id_base: i64, tag: &str| -> HttpRequest {
            let mut body = String::from("INSERT INTO ct_wan_prov_par FORMAT JSONEachRow\n");
            for i in 0..4i64 {
                body.push_str(&format!(
                    r#"{{"id":{},"pad":"{big_pad}","__trajectdb_wan_tenant":"{tag}_{i}"}}"#,
                    id_base + i
                ));
                body.push('\n');
            }
            assert!(body.len() >= 128 * 1024);
            HttpRequest {
                method: "POST".into(),
                path: "/".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: body.into_bytes(),
            }
        };

        // 1. Level-1 replicated apply: BOTH parallel ClickHouse HTTP JSONEachRow parsers
        //    (spans and custom table) must preserve `__trajectdb_wan_tenant` verbatim.
        let tid_l1 = "5c0e0000000000000000000000000301";
        {
            let _lvl1 = ApplyLevelScope::enter(APPLY_LEVEL_UNSTAMPED);
            let resp_sp = handle_request(
                &db,
                &build_spans_ch_req(tid_l1, 0x5c0e_0000_0004_0000, "l1_span"),
            );
            assert!(
                (200..300).contains(&resp_sp.status),
                "level-1 spans CH JSONEachRow failed: status={} body={}",
                resp_sp.status,
                String::from_utf8_lossy(&resp_sp.body)
            );
            let resp_ct = handle_request(&db, &build_ct_ch_req(100, "l1_ct"));
            assert!(
                (200..300).contains(&resp_ct.status),
                "level-1 custom table CH JSONEachRow failed: status={} body={}",
                resp_ct.status,
                String::from_utf8_lossy(&resp_ct.body)
            );
        }

        let l1_spans = db
            .get_trace_spans(&TraceId::parse_flexible(tid_l1).unwrap())
            .unwrap();
        assert_eq!(l1_spans.len(), 4);
        for sp in &l1_spans {
            let val = sp
                .attributes
                .get(ATTR_WAN_TENANT_PROVENANCE)
                .and_then(|v| v.as_str())
                .expect("level-1 parallel CH JSONEachRow spans must keep __trajectdb_wan_tenant");
            assert!(
                val.starts_with("l1_span_"),
                "unexpected level-1 span provenance value: {val:?}"
            );
        }

        let l1_ct_res = db
            .query(
                "SELECT id, __trajectdb_wan_tenant FROM ct_wan_prov_par WHERE id >= 100 AND id < 104 ORDER BY id",
            )
            .unwrap();
        assert_eq!(l1_ct_res.rows.len(), 4);
        for (i, row) in l1_ct_res.rows.iter().enumerate() {
            assert_eq!(
                row[1].as_str(),
                Some(format!("l1_ct_{i}").as_str()),
                "level-1 parallel CH JSONEachRow custom-table worker must keep __trajectdb_wan_tenant"
            );
        }

        // 2. Level-2 replicated apply: BOTH parallel ClickHouse HTTP JSONEachRow parsers
        //    must strip `__trajectdb_wan_tenant`.
        let tid_l2 = "5c0e0000000000000000000000000302";
        {
            let _lvl2 = ApplyLevelScope::enter(LEVEL_WAN_TENANT_PROVENANCE);
            let resp_sp = handle_request(
                &db,
                &build_spans_ch_req(tid_l2, 0x5c0e_0000_0005_0000, "l2_span"),
            );
            assert!(
                (200..300).contains(&resp_sp.status),
                "level-2 spans CH JSONEachRow failed: status={} body={}",
                resp_sp.status,
                String::from_utf8_lossy(&resp_sp.body)
            );
            let resp_ct = handle_request(&db, &build_ct_ch_req(200, "l2_ct"));
            assert!(
                (200..300).contains(&resp_ct.status),
                "level-2 custom table CH JSONEachRow failed: status={} body={}",
                resp_ct.status,
                String::from_utf8_lossy(&resp_ct.body)
            );
        }

        let l2_spans = db
            .get_trace_spans(&TraceId::parse_flexible(tid_l2).unwrap())
            .unwrap();
        assert_eq!(l2_spans.len(), 4);
        assert!(
            l2_spans
                .iter()
                .all(|sp| !sp.attributes.contains_key(ATTR_WAN_TENANT_PROVENANCE)),
            "level-2 parallel CH JSONEachRow spans must strip __trajectdb_wan_tenant"
        );

        let l2_ct_res = db
            .query(
                "SELECT id, __trajectdb_wan_tenant FROM ct_wan_prov_par WHERE id >= 200 AND id < 204 ORDER BY id",
            )
            .unwrap();
        assert_eq!(l2_ct_res.rows.len(), 4);
        for row in &l2_ct_res.rows {
            assert_eq!(
                row[1].as_str(),
                Some(""),
                "level-2 parallel CH JSONEachRow custom-table worker must strip __trajectdb_wan_tenant to DEFAULT ''"
            );
        }

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wan_tenant_provenance_level_1_forwards_to_parallel_merkle_offload_workers() {
        use crate::cluster::apply_level::{
            ApplyLevelScope, APPLY_LEVEL_UNSTAMPED, LEVEL_WAN_TENANT_PROVENANCE,
        };
        use crate::engine::ATTR_CDC_STR_PREFIX;
        use crate::server::http::HttpRequest;
        use crate::server::routes::handle_request;

        let dir = std::env::temp_dir().join(format!(
            "wan_prov_merkle_par_workers_{}_{}",
            std::process::id(),
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let db = TrajectDb::open(crate::engine::DbConfig::new(&dir)).unwrap();

        let big_val = "v".repeat(3000);
        let build_20_span_http_batch = |trace_hex: &str, sid_prefix: u64| -> HttpRequest {
            let mut items = Vec::with_capacity(20);
            for i in 0..20u64 {
                let sid = format!("{:016x}", sid_prefix + i);
                items.push(format!(
                    r#"{{"trace_id":"{trace_hex}","span_id":"{sid}","name":"mk_{i}","start_ns":{},"end_ns":{},"attributes":{{"__trajectdb_wan_tenant":"{big_val}"}}}}"#,
                    1_760_000_000_000_000_000u64 + i,
                    1_760_000_000_000_500_000u64 + i
                ));
            }
            HttpRequest {
                method: "POST".into(),
                path: "/api/v1/spans/batch".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: format!("[{}]", items.join(",")).into_bytes(),
            }
        };

        // 1. Level-1 replicated apply with 20 spans (>= 16 triggers
        //    `merkle_dag::prepare_spans_merkle_parallel` `std::thread::scope` workers):
        //    the 3000-byte `__trajectdb_wan_tenant` attribute must be offloaded to
        //    `__tdb_cdc__:<hash>` identically to v1.12.0.
        let tid_l1 = "5c0e0000000000000000000000000401";
        {
            let _lvl1 = ApplyLevelScope::enter(APPLY_LEVEL_UNSTAMPED);
            let resp = handle_request(
                &db,
                &build_20_span_http_batch(tid_l1, 0x5c0e_0000_0006_0000),
            );
            assert!(
                (200..300).contains(&resp.status),
                "level-1 20-span batch failed: status={}",
                resp.status
            );
        }
        let l1_spans = db
            .get_trace_spans(&TraceId::parse_flexible(tid_l1).unwrap())
            .unwrap();
        assert_eq!(l1_spans.len(), 20);
        for sp in &l1_spans {
            let val = sp
                .attributes
                .get(ATTR_WAN_TENANT_PROVENANCE)
                .and_then(|v| v.as_str())
                .expect("level-1 parallel Merkle offload must retain __trajectdb_wan_tenant");
            assert!(
                val.starts_with(ATTR_CDC_STR_PREFIX),
                "level-1 parallel Merkle worker must offload >=2048B __trajectdb_wan_tenant to {ATTR_CDC_STR_PREFIX}, got len={}",
                val.len()
            );
        }

        // 2. Level-2 internal `ingest_spans` with 20 spans: `__trajectdb_wan_tenant` is treated as
        //    an inline identity attribute and kept inline (never offloaded to `__tdb_cdc__:`).
        let tid_l2_internal = TraceId::parse_flexible("5c0e0000000000000000000000000402").unwrap();
        let mut l2_internal_batch = Vec::with_capacity(20);
        for i in 0..20u64 {
            let mut sp = Span {
                trace_id: tid_l2_internal,
                span_id: SpanId::from_hex(&format!("{:016x}", 0x5c0e_0000_0007_0000u64 + i))
                    .unwrap(),
                name: format!("mk_l2_int_{i}"),
                start_ns: 1_760_000_000_000_000_000u64 + i,
                end_ns: 1_760_000_000_000_500_000u64 + i,
                ..Span::default()
            };
            sp.attributes.insert(
                ATTR_WAN_TENANT_PROVENANCE.to_string(),
                JsonValue::String(big_val.clone()),
            );
            l2_internal_batch.push(sp);
        }
        {
            let _lvl2 = ApplyLevelScope::enter(LEVEL_WAN_TENANT_PROVENANCE);
            db.ingest_spans(l2_internal_batch).unwrap();
        }
        let l2_int_spans = db.get_trace_spans(&tid_l2_internal).unwrap();
        assert_eq!(l2_int_spans.len(), 20);
        for sp in &l2_int_spans {
            let val = sp
                .attributes
                .get(ATTR_WAN_TENANT_PROVENANCE)
                .and_then(|v| v.as_str())
                .expect("level-2 internal ingest must retain __trajectdb_wan_tenant inline");
            assert_eq!(
                val,
                big_val.as_str(),
                "level-2 parallel Merkle worker must keep __trajectdb_wan_tenant inline"
            );
        }

        // 3. Level-2 HTTP `/api/v1/spans/batch` with 20 spans: stripped on every span.
        let tid_l2_http = "5c0e0000000000000000000000000403";
        {
            let _lvl2 = ApplyLevelScope::enter(LEVEL_WAN_TENANT_PROVENANCE);
            let resp = handle_request(
                &db,
                &build_20_span_http_batch(tid_l2_http, 0x5c0e_0000_0008_0000),
            );
            assert!((200..300).contains(&resp.status));
        }
        let l2_http_spans = db
            .get_trace_spans(&TraceId::parse_flexible(tid_l2_http).unwrap())
            .unwrap();
        assert_eq!(l2_http_spans.len(), 20);
        assert!(
            l2_http_spans
                .iter()
                .all(|sp| !sp.attributes.contains_key(ATTR_WAN_TENANT_PROVENANCE)),
            "level-2 HTTP batch must strip __trajectdb_wan_tenant"
        );

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wan_peer_preserves_empty_column_rls_alert_tenant_override_and_skip() {
        use crate::model::ids::now_unix_nanos;
        use crate::query::streaming_alerts::{
            AlertCondition, AlertRule, AlertSeverity, AlertSinkConfig,
        };
        use crate::security::RoleDef;
        use std::collections::HashSet;

        let us = RegionId::new("us-east-1").unwrap();
        let eu = RegionId::new("eu-west-1").unwrap();
        let dir_a = tra85_dir("wan_rls_alert_override_a");
        let dir_b = tra85_dir("wan_rls_alert_override_b");

        let db_a = Arc::new(TrajectDb::open(crate::DbConfig::new(&dir_a)).unwrap());
        let db_b = Arc::new(TrajectDb::open(crate::DbConfig::new(&dir_b)).unwrap());

        let make_reg = || {
            let reg = Arc::new(GeoResidencyRegistry::new());
            reg.upsert_policy(
                GeoResidencyPolicy::active_active("b", us.clone(), vec![eu.clone()]).unwrap(),
            )
            .unwrap();
            reg
        };

        let mesh_a = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_a),
                make_reg(),
                WanStreamConfig::new(us.clone())
                    .with_outbound_log_dir(dir_a.join("wan_outbound")),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        let mesh_b = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_b),
                make_reg(),
                WanStreamConfig::new(eu.clone())
                    .with_outbound_log_dir(dir_b.join("wan_outbound")),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        mesh_a
            .add_peer(
                eu.clone(),
                mesh_b.local_addr().unwrap().to_string(),
                WanAuthConfig::default(),
            )
            .unwrap();
        db_a.attach_wan_mesh(Arc::clone(&mesh_a)).unwrap();
        db_b.attach_wan_mesh(Arc::clone(&mesh_b)).unwrap();

        // Origin role with sole empty-column policy `'' = 'Y'` (no persisted __trajectdb_rls_scope).
        db_a.create_role(RoleDef {
            role_name: "writer_empty_col".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: None,
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db_a.query("CREATE POLICY p_empty_y ON spans FOR writer_empty_col USING ('' = 'Y')")
            .unwrap();

        let mk_rule = |name: &str, tenant: &str| {
            AlertRule::new(
                name,
                tenant,
                "latency_ms",
                AlertCondition::CusumDrift {
                    target_mean: 10.0,
                    slack_k: 0.0,
                    threshold_h: 5.0,
                    reset_on_fire: false,
                },
                AlertSeverity::Warning,
                0,
                AlertSinkConfig::SseBroadcast,
            )
        };
        for db in [&db_a, &db_b] {
            for (rname, tenant) in [("rule_b", "B"), ("rule_y", "Y"), ("rule_x", "X")] {
                db.streaming_alerts
                    .create_rule(mk_rule(rname, tenant), true)
                    .unwrap();
            }
        }

        // 1. Plain role-scoped ingest with client-supplied tenant_id = 'B' replicates over WAN.
        let tid_plain = TraceId::new_random();
        let mut sp_plain = Span {
            trace_id: tid_plain,
            span_id: SpanId::new_random(),
            name: "wan_empty_col_plain".into(),
            start_ns: 1_000,
            end_ns: 101_000_000,
            ..Span::default()
        };
        sp_plain
            .attributes
            .insert("tenant_id".into(), JsonValue::String("B".into()));
        db_a.ingest_spans_as_role(vec![sp_plain], Some("writer_empty_col"))
            .unwrap();

        // 2. LWW role-scoped ingest with client-supplied tenant_id = 'B' replicates over WAN.
        let tid_lww = TraceId::new_random();
        let mut sp_lww = Span {
            trace_id: tid_lww,
            span_id: SpanId::new_random(),
            name: "wan_empty_col_lww".into(),
            start_ns: 1_000,
            end_ns: 101_000_000,
            ..Span::default()
        };
        sp_lww
            .attributes
            .insert("tenant_id".into(), JsonValue::String("B".into()));
        sp_lww
            .attributes
            .insert("_version".into(), JsonValue::Int(1));
        db_a.ingest_spans_lww_as_role(vec![sp_lww], Some("writer_empty_col"))
            .unwrap();

        mesh_a.sync_peer(&eu).unwrap();

        // Origin and WAN peer must both route alerts strictly to Y and never fire B.
        for (label, db) in [("origin", &db_a), ("wan_peer", &db_b)] {
            assert!(
                db.streaming_alerts.alert_history(Some("B"), 0, 10).is_empty(),
                "{label}: tenant B must receive zero alerts"
            );
            assert_eq!(
                db.streaming_alerts.alert_history(Some("Y"), 0, 10).len(),
                2,
                "{label}: tenant Y must receive both alerts"
            );
        }

        // Persisted span bytes/LWW scope remain unchanged (no __trajectdb_rls_scope stamp).
        for tid in [tid_plain, tid_lww] {
            let peer_spans = db_b.get_trace_spans(&tid).unwrap();
            assert_eq!(peer_spans.len(), 1);
            assert_eq!(peer_spans[0].rls_tenant_scope(), None);
            assert!(!peer_spans[0]
                .attributes
                .contains_key("__tdb_rls_alert_tenant_override"));
        }

        // 3. Skip override (`Some(None)`) survives WAN wire serialization and suppresses peer alerts.
        let tid_skip = TraceId::new_random();
        let mut sp_skip = Span {
            trace_id: tid_skip,
            span_id: SpanId::new_random(),
            name: "wan_skip_override".into(),
            start_ns: 1_000,
            end_ns: 101_000_000,
            rls_alert_tenant_override: Some(None),
            ..Span::default()
        };
        sp_skip
            .attributes
            .insert("tenant_id".into(), JsonValue::String("B".into()));
        mesh_a.write_span(sp_skip).unwrap();
        mesh_a.sync_peer(&eu).unwrap();

        assert_eq!(db_b.get_trace_spans(&tid_skip).unwrap().len(), 1);
        assert!(
            db_b.streaming_alerts.alert_history(Some("B"), 0, 10).is_empty(),
            "peer must skip B alerts when override is Some(None)"
        );
        assert!(
            db_b.streaming_alerts.alert_history(Some("X"), 0, 10).is_empty(),
            "peer must skip X alerts when override is Some(None)"
        );
        assert_eq!(
            db_b.streaming_alerts.alert_history(Some("Y"), 0, 10).len(),
            2,
            "peer must not fire Y when override is Some(None)"
        );

        // 4. WanWalRecord JSON round-trip preserves both Some(Some(..)) and Some(None).
        for ov in [None, Some(Some("Y".to_string())), Some(None)] {
            let mut sp_rt = tra85_span(1, false);
            sp_rt
                .attributes
                .insert("tenant_id".into(), JsonValue::String("B".into()));
            sp_rt.rls_alert_tenant_override = ov.clone();
            let rec = WanWalRecord {
                lsn: 1,
                tenant_id: "b".into(),
                stamp: LwwStamp {
                    hlc_ts_ns: 1_000,
                    hlc_logical: 0,
                    region_id: us.clone(),
                    lsn: 1,
                    is_deleted: false,
                },
                vector_clock: RegionVectorClock::new(),
                op: WanRecordOp::SpanUpsert {
                    span: Box::new(sp_rt),
                },
            };
            let decoded = WanWalRecord::from_json(&rec.to_json()).unwrap();
            let WanRecordOp::SpanUpsert { span } = decoded.op else {
                panic!("expected SpanUpsert");
            };
            assert_eq!(span.rls_alert_tenant_override, ov);
        }

        db_a.detach_wan_mesh();
        db_b.detach_wan_mesh();
        drop(mesh_a);
        drop(mesh_b);
        drop(db_a);
        drop(db_b);
        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }
}
