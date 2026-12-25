//! Bounded-RAM Spill-to-Disk External Query Operators (`spill`).
//!
//! Pure-Rust, zero-new-crate external execution primitives that prevent OOM on multi-million-group
//! `GROUP BY` and large `ORDER BY` queries:
//! - [`SpillDir`]: Lazily-created per-query temporary directory under `<base_dir>/.spill/` with
//!   guaranteed RAII cleanup on `Drop` (even on error, cancellation, or panic).
//! - [`ExternalMergeSorter`]: Bounded-RAM run generation + LZ4-compressed CRC32C-verified run
//!   files + exact SQL k-way min-heap merge with `OFFSET` / `LIMIT` early-stop.
//! - [`ExternalHashAggregator`]: 16-partition hash-partitioned spill-to-disk aggregation supporting
//!   `COUNT`, `SUM`, `AVG`, `MIN`, `MAX`, `HLL++`, `DDSketch`, `Welford` (`STDDEV`/`VAR`), and
//!   `ANY` — cutting peak working RAM by `16×` while producing 100% identical final aggregates!
//! - [`ExternalGraceHashJoin`]: Adaptive hybrid RAM -> 32-partition BLAKE3 Grace-hash spill join
//!   supporting `INNER`, `LEFT`, `RIGHT`, `FULL`, `SEMI`, and `ANTI` equi-joins with LZ4 framing,
//!   CRC32C verification, and optional KMS AEAD encryption.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use crate::cluster::ddsketch::DdSketch;
use crate::cluster::hll::HllSketch;
use crate::codec::json::JsonValue;
use crate::codec::lz4;
use crate::codec::varint;
use crate::crypto::aead::{zeroize_bytes, KeyRing};
use crate::crypto::crc32c::{crc32c, crc32c_append};
use crate::error::{DbError, Result};
use crate::model::ids::now_unix_nanos;

const SPILL_FRAME_MAGIC: &[u8; 4] = b"SPL1";
const TSGB_FRAME_MAGIC: &[u8; 6] = b"TSGB01";
const TSMS_FRAME_MAGIC: &[u8; 6] = b"TSMS01";
const TAGGED_FLAG_ENCRYPTED: u8 = 0x01;
const TAGGED_FLAG_LZ4: u8 = 0x02;
const TAGGED_FRAME_HEADER_LEN: usize = 6 + 1 + 4 + 4; // magic(6) + flags(1) + len(4) + crc32c(4)
const DEFAULT_SPILL_PARTITIONS: usize = 16;
const DEFAULT_GRACE_JOIN_PARTITIONS: usize = 32;
const MAX_GRACE_JOIN_PARTITIONS: usize = 64;
const GRACE_JOIN_MAX_FRAME_RAW_BYTES: usize = 4 * 1024 * 1024;
const MAX_SPILL_FRAME_BYTES: usize = 64 * 1024 * 1024;
const MAX_GROUP_ENTRY_BYTES: usize = MAX_SPILL_FRAME_BYTES / 4;
const MAX_SPILL_VEC_LEN: usize = 16 * 1024 * 1024;
/// Raw sample-payload budget of one encoded [`ExternalHashAggregator`] spill entry. A group whose
/// exact-sample state (`SpillAcc::ExactSamples` / `SpillAcc::ExactIntSamples`) is larger is written
/// as one head entry plus continuation entries for the same key, so no spill frame ever exceeds
/// [`MAX_SPILL_FRAME_BYTES`] however many values a single group holds (`TRA-57`).
const MAX_SPILL_ENTRY_SAMPLE_BYTES: usize = 2 * 1024 * 1024;
const MAX_MERGE_FAN_IN: usize = 64;

static TOTAL_AGG_SPILL_FLUSHES: AtomicU64 = AtomicU64::new(0);
static TOTAL_AGG_SPILL_BYTES: AtomicU64 = AtomicU64::new(0);

/// Total external hash-aggregation spill flushes written across the process.
pub fn total_agg_spill_flushes() -> u64 {
    TOTAL_AGG_SPILL_FLUSHES.load(AtomicOrdering::Relaxed)
}

/// Total external hash-aggregation spill bytes written across the process.
pub fn total_agg_spill_bytes() -> u64 {
    TOTAL_AGG_SPILL_BYTES.load(AtomicOrdering::Relaxed)
}

/// Sort specification for one `ORDER BY` key column inside [`ExternalMergeSorter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpillSortSpec {
    pub desc: bool,
    pub nulls_first: bool,
}

#[inline]
fn json_type_rank(v: &JsonValue) -> u8 {
    match v {
        JsonValue::Null => 0,
        JsonValue::Bool(_) => 1,
        JsonValue::Int(_) | JsonValue::UInt(_) | JsonValue::Float(_) => 2,
        JsonValue::String(_) => 3,
        JsonValue::Array(_) => 4,
        JsonValue::Object(_) => 5,
    }
}

/// Exact strict-weak-order numeric comparison for two `f64` values:
/// `-Inf < finite (-0.0 == +0.0) < +Inf < NaN (all NaNs equal)`.
#[inline]
fn cmp_f64_numeric(x: f64, y: f64) -> Ordering {
    match (x.is_nan(), y.is_nan()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => x.partial_cmp(&y).unwrap_or(Ordering::Equal),
    }
}

/// Exact mathematical comparison between `i64` and `f64` with ZERO 53-bit precision loss.
/// Consistent with [`cmp_f64_numeric`]: `-Inf < i64 < +Inf < NaN` and `0 == -0.0 == +0.0`.
#[inline]
fn cmp_i64_f64_exact(i: i64, f: f64) -> Ordering {
    if f.is_nan() {
        return Ordering::Less;
    }
    // `2^63 = 9223372036854775808.0` is exact in IEEE-754 f64 and strictly > i64::MAX.
    if f >= 9_223_372_036_854_775_808.0 {
        return Ordering::Less;
    }
    // `-2^63 = -9223372036854775808.0` is exact in IEEE-754 f64 and == i64::MIN.
    if f < -9_223_372_036_854_775_808.0 {
        return Ordering::Greater;
    }
    // `-2^63 <= f < 2^63`, so `f.trunc()` is an exact integer representable in `i64`.
    let trunc_f = f.trunc();
    let trunc_i = trunc_f as i64;
    match i.cmp(&trunc_i) {
        Ordering::Equal => {
            let frac = f - trunc_f;
            if frac > 0.0 {
                Ordering::Less
            } else if frac < 0.0 {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        }
        ord => ord,
    }
}

/// Exact mathematical comparison between `u64` and `f64` with ZERO 53-bit precision loss.
#[inline]
pub(crate) fn cmp_u64_f64_exact(u: u64, f: f64) -> Ordering {
    if f.is_nan() {
        return Ordering::Less;
    }
    if f < 0.0 {
        return Ordering::Greater;
    }
    // `2^64 = 18446744073709551616.0` is exact in IEEE-754 f64 and strictly > u64::MAX.
    if f >= 18_446_744_073_709_551_616.0 {
        return Ordering::Less;
    }
    let trunc_f = f.trunc();
    let trunc_u = trunc_f as u64;
    match u.cmp(&trunc_u) {
        Ordering::Equal => {
            if f > trunc_f {
                Ordering::Less
            } else {
                Ordering::Equal
            }
        }
        ord => ord,
    }
}

#[inline]
fn cmp_json_non_null(a: &JsonValue, b: &JsonValue) -> Ordering {
    let ra = json_type_rank(a);
    let rb = json_type_rank(b);
    if ra != rb {
        return ra.cmp(&rb);
    }
    match (a, b) {
        (JsonValue::Bool(x), JsonValue::Bool(y)) => x.cmp(y),
        (JsonValue::Int(x), JsonValue::Int(y)) => x.cmp(y),
        (JsonValue::UInt(x), JsonValue::UInt(y)) => x.cmp(y),
        (JsonValue::Int(x), JsonValue::UInt(y)) => {
            if *x < 0 {
                Ordering::Less
            } else {
                (*x as u64).cmp(y)
            }
        }
        (JsonValue::UInt(x), JsonValue::Int(y)) => {
            if *y < 0 {
                Ordering::Greater
            } else {
                x.cmp(&(*y as u64))
            }
        }
        (JsonValue::Float(x), JsonValue::Float(y)) => cmp_f64_numeric(*x, *y),
        (JsonValue::Int(x), JsonValue::Float(y)) => cmp_i64_f64_exact(*x, *y),
        (JsonValue::Float(x), JsonValue::Int(y)) => cmp_i64_f64_exact(*y, *x).reverse(),
        (JsonValue::UInt(x), JsonValue::Float(y)) => cmp_u64_f64_exact(*x, *y),
        (JsonValue::Float(x), JsonValue::UInt(y)) => cmp_u64_f64_exact(*y, *x).reverse(),
        (JsonValue::String(x), JsonValue::String(y)) => x.cmp(y),
        (JsonValue::Array(xs), JsonValue::Array(ys)) => {
            for (x, y) in xs.iter().zip(ys.iter()) {
                let ord = cmp_json_total(x, y);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            xs.len().cmp(&ys.len())
        }
        (JsonValue::Object(mx), JsonValue::Object(my)) => {
            for ((kx, vx), (ky, vy)) in mx.iter().zip(my.iter()) {
                let ord = kx.cmp(ky).then_with(|| cmp_json_total(vx, vy));
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            mx.len().cmp(&my.len())
        }
        _ => Ordering::Equal,
    }
}

/// Canonical mathematically strict weak ordering for `JsonValue` across all variants:
/// `Null < Bool < Numeric (exact Int/Float math order) < String < Array < Object`.
#[inline]
pub fn cmp_json_total(a: &JsonValue, b: &JsonValue) -> Ordering {
    match (a, b) {
        (JsonValue::Null, JsonValue::Null) => Ordering::Equal,
        (JsonValue::Null, _) => Ordering::Less,
        (_, JsonValue::Null) => Ordering::Greater,
        _ => cmp_json_non_null(a, b),
    }
}

/// Exact mathematical comparison between `u128` and `f64` with ZERO 53-bit precision loss.
/// Consistent with [`cmp_f64_numeric`]: `-Inf < u128 < +Inf < NaN` and `0 == -0.0 == +0.0`.
#[inline]
fn cmp_u128_f64_exact(u: u128, f: f64) -> Ordering {
    if f.is_nan() {
        return Ordering::Less;
    }
    if f < 0.0 {
        return Ordering::Greater;
    }
    if f == 0.0 {
        return u.cmp(&0);
    }
    // `2^128` is exact in IEEE-754 f64 (`0x47f0_0000_0000_0000`) and strictly > `u128::MAX`.
    // Also covers `+Inf`.
    if f >= 340_282_366_920_938_463_463_374_607_431_768_211_456.0 {
        return Ordering::Less;
    }
    // `0.0 < f < 2^128`, so `f.trunc()` is an exact integer representable in `u128`.
    let trunc_f = f.trunc();
    let trunc_u = trunc_f as u128;
    match u.cmp(&trunc_u) {
        Ordering::Equal => {
            if f > trunc_f {
                Ordering::Less
            } else {
                Ordering::Equal
            }
        }
        ord => ord,
    }
}

/// Exact mathematical comparison between `i128` and `f64` with ZERO 53-bit precision loss.
/// Consistent with [`cmp_f64_numeric`]: `-Inf < i128 < +Inf < NaN` and `0 == -0.0 == +0.0`.
#[inline]
fn cmp_i128_f64_exact(i: i128, f: f64) -> Ordering {
    if f.is_nan() {
        return Ordering::Less;
    }
    if i >= 0 {
        cmp_u128_f64_exact(i as u128, f)
    } else if f >= 0.0 {
        Ordering::Less
    } else {
        cmp_u128_f64_exact(i.unsigned_abs(), -f).reverse()
    }
}

#[derive(Clone, Copy)]
enum WideNum {
    U(u128),
    I(i128),
    F(f64),
}

#[inline]
fn parse_wide_num(v: &JsonValue, unsigned: bool) -> Option<WideNum> {
    match v {
        JsonValue::Int(i) => {
            if unsigned && *i >= 0 {
                Some(WideNum::U(*i as u128))
            } else {
                Some(WideNum::I(i128::from(*i)))
            }
        }
        JsonValue::UInt(u) => Some(WideNum::U(u128::from(*u))),
        JsonValue::Float(f) => Some(WideNum::F(*f)),
        JsonValue::String(s) => {
            let trimmed = s.trim();
            if unsigned {
                trimmed.parse::<u128>().ok().map(WideNum::U)
            } else {
                trimmed
                    .parse::<i128>()
                    .ok()
                    .map(WideNum::I)
                    .or_else(|| trimmed.parse::<u128>().ok().map(WideNum::U))
            }
        }
        _ => None,
    }
}

#[inline]
fn cmp_wide_num(a: WideNum, b: WideNum) -> Ordering {
    match (a, b) {
        (WideNum::U(x), WideNum::U(y)) => x.cmp(&y),
        (WideNum::I(x), WideNum::I(y)) => x.cmp(&y),
        (WideNum::F(x), WideNum::F(y)) => cmp_f64_numeric(x, y),
        (WideNum::U(u), WideNum::I(i)) => {
            if i < 0 {
                Ordering::Greater
            } else {
                u.cmp(&(i as u128))
            }
        }
        (WideNum::I(i), WideNum::U(u)) => {
            if i < 0 {
                Ordering::Less
            } else {
                (i as u128).cmp(&u)
            }
        }
        (WideNum::U(u), WideNum::F(f)) => cmp_u128_f64_exact(u, f),
        (WideNum::F(f), WideNum::U(u)) => cmp_u128_f64_exact(u, f).reverse(),
        (WideNum::I(i), WideNum::F(f)) => cmp_i128_f64_exact(i, f),
        (WideNum::F(f), WideNum::I(i)) => cmp_i128_f64_exact(i, f).reverse(),
    }
}

/// Exact strict weak ordering for columns whose resolved SQL type is a wide integer
/// (`UInt64`, `Int128`, or `UInt128`), comparing decimal-string integers, `Int`, and `Float`
/// numerically without losing precision or misordering `Float` against decimal strings.
#[inline]
pub(crate) fn compare_wide_int_json(a: &JsonValue, b: &JsonValue, unsigned: bool) -> Ordering {
    let pa = parse_wide_num(a, unsigned);
    let pb = parse_wide_num(b, unsigned);
    match (pa, pb) {
        (Some(na), Some(nb)) => cmp_wide_num(na, nb),
        (Some(_), None) => 2u8.cmp(&json_type_rank(b)),
        (None, Some(_)) => json_type_rank(a).cmp(&2u8),
        (None, None) => cmp_json_total(a, b),
    }
}

/// Single shared `ORDER BY` comparator for `JsonValue` across row sort, window sort,
/// set-op sort, and vectorized JOIN sort. When `wide_unsigned` is `Some(unsigned)`,
/// non-null values are ordered numerically via [`compare_wide_int_json`].
#[inline]
pub(crate) fn compare_json_ordered_wide(
    a: &JsonValue,
    b: &JsonValue,
    desc: bool,
    nulls_first: Option<bool>,
    wide_unsigned: Option<bool>,
) -> Ordering {
    match (matches!(a, JsonValue::Null), matches!(b, JsonValue::Null)) {
        (true, true) => Ordering::Equal,
        (true, false) => match nulls_first {
            Some(true) => Ordering::Less,
            Some(false) => Ordering::Greater,
            None if desc => Ordering::Greater,
            None => Ordering::Less,
        },
        (false, true) => match nulls_first {
            Some(true) => Ordering::Greater,
            Some(false) => Ordering::Less,
            None if desc => Ordering::Less,
            None => Ordering::Greater,
        },
        (false, false) => {
            let ord = match wide_unsigned {
                Some(unsigned) => compare_wide_int_json(a, b, unsigned),
                None => cmp_json_non_null(a, b),
            };
            if desc { ord.reverse() } else { ord }
        }
    }
}

/// Canonical SQL comparison for `JsonValue` respecting `ASC`/`DESC` and `NULLS FIRST`/`LAST`,
/// backed by the exact strict weak order in [`cmp_json_non_null`].
#[inline]
pub fn cmp_json_spill(a: &JsonValue, b: &JsonValue, spec: SpillSortSpec) -> Ordering {
    match (a, b) {
        (JsonValue::Null, JsonValue::Null) => Ordering::Equal,
        (JsonValue::Null, _) => {
            if spec.nulls_first {
                Ordering::Less
            } else {
                Ordering::Greater
            }
        }
        (_, JsonValue::Null) => {
            if spec.nulls_first {
                Ordering::Greater
            } else {
                Ordering::Less
            }
        }
        _ => {
            let base = cmp_json_non_null(a, b);
            if spec.desc {
                base.reverse()
            } else {
                base
            }
        }
    }
}

#[inline]
pub fn cmp_sort_keys(a: &[JsonValue], b: &[JsonValue], specs: &[SpillSortSpec]) -> Ordering {
    for ((va, vb), &spec) in a.iter().zip(b.iter()).zip(specs.iter()) {
        let o = cmp_json_spill(va, vb, spec);
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

/// Lazily initialized temporary spill directory with guaranteed RAII cleanup on `Drop`
/// and optional KMS AEAD frame encryption when at-rest encryption is active.
pub struct SpillDir {
    path: PathBuf,
    created: bool,
    // Stateless pods can share a cache directory. Hold a kernel lease on this
    // scan's directory so an opener can tell it apart from a crashed scan.
    #[cfg(unix)]
    _lease: Option<File>,
    key_ring: Option<KeyRing>,
}

impl std::fmt::Debug for SpillDir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpillDir")
            .field("path", &self.path)
            .field("created", &self.created)
            .field("encrypted", &self.key_ring.is_some())
            .finish()
    }
}

impl SpillDir {
    pub fn new(base_dir: &Path) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let pid = std::process::id();
        let ts = now_unix_nanos();
        let path = base_dir
            .join(".spill")
            .join(format!("q_{pid}_{seq}_{ts}"));
        Self {
            path,
            created: false,
            #[cfg(unix)]
            _lease: None,
            key_ring: None,
        }
    }

    /// Attach an optional KMS [`KeyRing`] so every spilled frame is AEAD-encrypted on disk.
    pub fn with_key_ring(mut self, key_ring: Option<KeyRing>) -> Self {
        self.key_ring = key_ring;
        self
    }

    pub fn key_ring(&self) -> Option<&KeyRing> {
        self.key_ring.as_ref()
    }

    /// Sweep orphaned `<data_dir>/.spill/q_*` directories left behind by a prior `SIGKILL` / crash.
    /// Intended to be called on `TrajectDb::open` after acquiring the exclusive data-dir lock.
    pub fn sweep_stale_dirs(data_dir: &Path) -> usize {
        let spill_root = data_dir.join(".spill");
        let Ok(entries) = fs::read_dir(&spill_root) else {
            return 0;
        };
        let mut removed = 0usize;
        for entry in entries.flatten() {
            let p = entry.path();
            let is_q = entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("q_"));
            if is_q {
                let res = if p.is_dir() {
                    fs::remove_dir_all(&p)
                } else {
                    fs::remove_file(&p)
                };
                if res.is_ok() {
                    removed += 1;
                }
            }
        }
        removed
    }

    /// A stateless cache directory has no exclusive database lock and can be shared. Remove only
    /// `q_<pid>_<seq>_<ts>` scan directories whose creator no longer holds its lease. Encrypted
    /// `SecureSpillDir` names never match. An empty cache path is skipped, as for segment files.
    #[cfg(unix)]
    pub(crate) fn sweep_inactive_dirs(cache: &Path) {
        if cache.as_os_str().is_empty() {
            return;
        }
        let Ok(entries) = fs::read_dir(cache.join(".spill")) else {
            return;
        };
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            let name = entry.file_name();
            let Some(suffix) = name.to_str().and_then(|s| s.strip_prefix("q_")) else {
                continue;
            };
            if suffix.split('_').count() != 3 || !suffix.split('_').all(|v| v.parse::<u64>().is_ok()) {
                continue;
            }
            let path = entry.path();
            // A creator may still be between mkdir and flock. A nonempty scan
            // directory has already taken its lease at least once.
            if fs::read_dir(&path).is_ok_and(|mut files| files.next().is_some())
                && let Ok(dir) = File::open(&path)
                && crate::storage::backup::try_flock_exclusive(&dir).is_ok()
            {
                let _ = fs::remove_dir_all(&path);
            }
        }
    }

    pub fn ensure_created(&mut self) -> Result<&Path> {
        if !self.created {
            fs::create_dir_all(&self.path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                // Lease the directory before any spill file exists in it.
                let dir = File::open(&self.path)?;
                crate::storage::backup::try_flock_exclusive(&dir)?;
                self._lease = Some(dir);
                if let Some(parent) = self.path.parent() {
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                }
                let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o700));
            }
            self.created = true;
        }
        Ok(&self.path)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SpillDir {
    fn drop(&mut self) {
        if self.created {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

// ---------------------------------------------------------------------------
// Compact binary JsonValue & LZ4/CRC32C framed spill I/O
// ---------------------------------------------------------------------------

fn encode_json_val(v: &JsonValue, out: &mut Vec<u8>) {
    match v {
        JsonValue::Null => out.push(0),
        JsonValue::Bool(false) => out.push(1),
        JsonValue::Bool(true) => out.push(2),
        JsonValue::Int(i) => {
            out.push(3);
            out.extend_from_slice(&i.to_le_bytes());
        }
        JsonValue::UInt(u) => {
            out.push(7);
            out.extend_from_slice(&u.to_le_bytes());
        }
        JsonValue::Float(f) => {
            out.push(4);
            out.extend_from_slice(&f.to_bits().to_le_bytes());
        }
        JsonValue::String(s) => {
            out.push(5);
            varint::encode_u64(s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
        }
        JsonValue::Array(_) | JsonValue::Object(_) => {
            out.push(6);
            let canon = v.to_tagged_internal_string();
            varint::encode_u64(canon.len() as u64, out);
            out.extend_from_slice(canon.as_bytes());
        }
    }
}

fn decode_json_val(buf: &[u8], pos: &mut usize) -> Result<JsonValue> {
    if *pos >= buf.len() {
        return Err(DbError::Corruption("truncated spill JsonValue tag".into()));
    }
    let tag = buf[*pos];
    *pos += 1;
    match tag {
        0 => Ok(JsonValue::Null),
        1 => Ok(JsonValue::Bool(false)),
        2 => Ok(JsonValue::Bool(true)),
        3 => {
            if *pos + 8 > buf.len() {
                return Err(DbError::Corruption("truncated spill Int".into()));
            }
            let i = i64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
            *pos += 8;
            Ok(JsonValue::Int(i))
        }
        4 => {
            if *pos + 8 > buf.len() {
                return Err(DbError::Corruption("truncated spill Float".into()));
            }
            let bits = u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
            *pos += 8;
            Ok(JsonValue::Float(f64::from_bits(bits)))
        }
        5 => {
            let len = varint::decode_u64(buf, pos)? as usize;
            let end = pos
                .checked_add(len)
                .ok_or_else(|| DbError::Corruption("spill str len overflow".into()))?;
            if end > buf.len() {
                return Err(DbError::Corruption("truncated spill String".into()));
            }
            let s = String::from_utf8(buf[*pos..end].to_vec())
                .map_err(|e| DbError::Corruption(e.to_string()))?;
            *pos = end;
            Ok(JsonValue::String(s))
        }
        6 => {
            let len = varint::decode_u64(buf, pos)? as usize;
            let end = pos
                .checked_add(len)
                .ok_or_else(|| DbError::Corruption("spill json len overflow".into()))?;
            if end > buf.len() {
                return Err(DbError::Corruption("truncated spill JSON".into()));
            }
            let s = std::str::from_utf8(&buf[*pos..end])
                .map_err(|e| DbError::Corruption(e.to_string()))?;
            *pos = end;
            crate::codec::json::parse_tagged_internal(s)
        }
        7 => {
            if *pos + 8 > buf.len() {
                return Err(DbError::Corruption("truncated spill UInt".into()));
            }
            let u = u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
            *pos += 8;
            Ok(JsonValue::from_u64(u))
        }
        _ => Err(DbError::Corruption(format!("invalid spill JsonValue tag {tag}"))),
    }
}

pub(crate) fn estimate_json_bytes(v: &JsonValue) -> usize {
    match v {
        JsonValue::Null
        | JsonValue::Bool(_)
        | JsonValue::Int(_)
        | JsonValue::UInt(_)
        | JsonValue::Float(_) => 24,
        JsonValue::String(s) => 32 + s.len(),
        JsonValue::Array(a) => 32 + a.iter().map(estimate_json_bytes).sum::<usize>(),
        JsonValue::Object(m) => {
            48 + m
                .iter()
                .map(|(k, val)| k.len() + estimate_json_bytes(val))
                .sum::<usize>()
        }
    }
}

pub(crate) fn write_spill_frame<W: Write>(
    w: &mut W,
    raw_payload: &[u8],
    key_ring: Option<&KeyRing>,
    aad: &[u8],
) -> Result<u64> {
    if raw_payload.len() > MAX_SPILL_FRAME_BYTES {
        return Err(DbError::Storage(format!(
            "spill frame payload {} exceeds max {MAX_SPILL_FRAME_BYTES}",
            raw_payload.len()
        )));
    }
    let comp = lz4::compress(raw_payload);
    let stored = if let Some(kr) = key_ring {
        kr.encrypt(aad, &comp)?
    } else {
        comp
    };
    if stored.len() > MAX_SPILL_FRAME_BYTES {
        return Err(DbError::Storage(format!(
            "encoded spill frame {} exceeds max {MAX_SPILL_FRAME_BYTES}",
            stored.len()
        )));
    }
    let len_u32 = u32::try_from(stored.len())
        .map_err(|_| DbError::Storage("spill frame exceeds u32::MAX".into()))?;
    let crc = crc32c(&stored);
    w.write_all(SPILL_FRAME_MAGIC)?;
    w.write_all(&len_u32.to_le_bytes())?;
    w.write_all(&crc.to_le_bytes())?;
    w.write_all(&stored)?;
    Ok(12 + stored.len() as u64)
}

pub(crate) fn read_spill_frame<R: Read>(
    r: &mut R,
    key_ring: Option<&KeyRing>,
    aad: &[u8],
) -> Result<Option<Vec<u8>>> {
    let mut hdr = [0u8; 12];
    match r.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(DbError::Io(e)),
    }
    if &hdr[0..4] != SPILL_FRAME_MAGIC {
        return Err(DbError::Corruption("invalid spill frame magic".into()));
    }
    let clen = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
    if clen == 0 || clen > MAX_SPILL_FRAME_BYTES {
        return Err(DbError::Corruption(format!(
            "invalid spill frame length {clen} (must be 1..={MAX_SPILL_FRAME_BYTES})"
        )));
    }
    let stored_crc = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
    let mut stored = vec![0u8; clen];
    r.read_exact(&mut stored)?;
    if crc32c(&stored) != stored_crc {
        return Err(DbError::Corruption("CRC32C mismatch in spill frame".into()));
    }
    let comp = if crate::crypto::aead::is_aead_envelope(&stored) {
        let kr = key_ring.ok_or_else(|| {
            DbError::Corruption(
                "spill frame is AEAD-encrypted but no encryption key_ring was configured".into(),
            )
        })?;
        kr.decrypt(aad, &stored)?
    } else if key_ring.is_some() {
        return Err(DbError::Corruption(
            "plaintext spill frame rejected while at-rest encryption is configured".into(),
        ));
    } else {
        stored
    };
    lz4::decompress_bounded(&comp, MAX_SPILL_FRAME_BYTES).map(Some)
}

// ---------------------------------------------------------------------------
// 1. External K-Way Merge Sorter (`ORDER BY` spill-to-disk)
// ---------------------------------------------------------------------------

struct RunRow {
    sort_keys: Vec<JsonValue>,
    row: Vec<JsonValue>,
}

struct RunReader {
    reader: BufReader<File>,
    file_tag: String,
    key_ring: Option<KeyRing>,
    frame_idx: u64,
    pending_buf: Vec<u8>,
    pending_pos: usize,
    pending_rem: usize,
}

impl RunReader {
    fn open(path: &Path, key_ring: Option<KeyRing>) -> Result<Self> {
        let file_tag = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("run")
            .to_string();
        Ok(Self {
            reader: BufReader::with_capacity(64 * 1024, File::open(path)?),
            file_tag,
            key_ring,
            frame_idx: 0,
            pending_buf: Vec::new(),
            pending_pos: 0,
            pending_rem: 0,
        })
    }

    fn next_row(&mut self) -> Result<Option<RunRow>> {
        while self.pending_rem == 0 {
            let aad = format!("spill:{}:frame:{}", self.file_tag, self.frame_idx);
            let Some(frame) =
                read_spill_frame(&mut self.reader, self.key_ring.as_ref(), aad.as_bytes())?
            else {
                return Ok(None);
            };
            self.frame_idx = self.frame_idx.saturating_add(1);
            let mut pos = 0usize;
            let count = varint::decode_u64(&frame, &mut pos)? as usize;
            if count > MAX_SPILL_VEC_LEN {
                return Err(DbError::Corruption(format!(
                    "spill run frame row count {count} exceeds max {MAX_SPILL_VEC_LEN}"
                )));
            }
            self.pending_buf = frame;
            self.pending_pos = pos;
            self.pending_rem = count;
        }
        let klen = varint::decode_u64(&self.pending_buf, &mut self.pending_pos)? as usize;
        if klen > MAX_SPILL_VEC_LEN
            || klen > self.pending_buf.len().saturating_sub(self.pending_pos)
        {
            return Err(DbError::Corruption(format!(
                "spill run sort_keys length {klen} exceeds safe bounds"
            )));
        }
        let mut sort_keys = Vec::with_capacity(klen);
        for _ in 0..klen {
            sort_keys.push(decode_json_val(&self.pending_buf, &mut self.pending_pos)?);
        }
        let rlen = varint::decode_u64(&self.pending_buf, &mut self.pending_pos)? as usize;
        if rlen > MAX_SPILL_VEC_LEN
            || rlen > self.pending_buf.len().saturating_sub(self.pending_pos)
        {
            return Err(DbError::Corruption(format!(
                "spill run row length {rlen} exceeds safe bounds"
            )));
        }
        let mut row = Vec::with_capacity(rlen);
        for _ in 0..rlen {
            row.push(decode_json_val(&self.pending_buf, &mut self.pending_pos)?);
        }
        self.pending_rem -= 1;
        Ok(Some(RunRow { sort_keys, row }))
    }
}

struct HeapItem<'a> {
    run_idx: usize,
    item: RunRow,
    specs: &'a [SpillSortSpec],
}

impl Eq for HeapItem<'_> {}
impl PartialEq for HeapItem<'_> {
    fn eq(&self, other: &Self) -> bool {
        cmp_sort_keys(&self.item.sort_keys, &other.item.sort_keys, self.specs) == Ordering::Equal
            && self.run_idx == other.run_idx
    }
}
impl Ord for HeapItem<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        // BinaryHeap is a max-heap; reverse comparison so smallest sorted row pops FIRST!
        cmp_sort_keys(&other.item.sort_keys, &self.item.sort_keys, self.specs)
            .then_with(|| other.run_idx.cmp(&self.run_idx))
    }
}
impl PartialOrd for HeapItem<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Bounded-RAM external k-way merge sorter for arbitrary SQL `ORDER BY` results.
pub struct ExternalMergeSorter {
    spill_dir: SpillDir,
    specs: Vec<SpillSortSpec>,
    memory_budget_bytes: usize,
    in_mem: Vec<RunRow>,
    in_mem_bytes: usize,
    run_paths: Vec<PathBuf>,
    spilled_bytes: u64,
}

impl ExternalMergeSorter {
    pub fn new(base_dir: &Path, specs: Vec<SpillSortSpec>, memory_budget_bytes: usize) -> Self {
        Self {
            spill_dir: SpillDir::new(base_dir),
            specs,
            memory_budget_bytes: memory_budget_bytes.max(16 * 1024),
            in_mem: Vec::new(),
            in_mem_bytes: 0,
            run_paths: Vec::new(),
            spilled_bytes: 0,
        }
    }

    /// Attach an optional KMS [`KeyRing`] so spilled sort run files are AEAD-encrypted on disk.
    pub fn with_key_ring(mut self, key_ring: Option<KeyRing>) -> Self {
        self.spill_dir = self.spill_dir.with_key_ring(key_ring);
        self
    }

    pub fn push(&mut self, sort_keys: Vec<JsonValue>, row: Vec<JsonValue>) -> Result<()> {
        let est = 48
            + sort_keys.iter().map(estimate_json_bytes).sum::<usize>()
            + row.iter().map(estimate_json_bytes).sum::<usize>();
        self.in_mem.push(RunRow { sort_keys, row });
        self.in_mem_bytes += est;
        if self.in_mem_bytes >= self.memory_budget_bytes {
            self.flush_run()?;
        }
        Ok(())
    }

    pub fn spilled_run_count(&self) -> usize {
        self.run_paths.len()
    }

    pub fn spilled_bytes(&self) -> u64 {
        self.spilled_bytes
    }

    fn flush_run(&mut self) -> Result<()> {
        if self.in_mem.is_empty() {
            return Ok(());
        }
        let specs = &self.specs;
        self.in_mem
            .sort_by(|a, b| cmp_sort_keys(&a.sort_keys, &b.sort_keys, specs));
        let run_idx = self.run_paths.len();
        let file_name = format!("run_{run_idx:05}.spill");
        let key_ring = self.spill_dir.key_ring().cloned();
        let dir = self.spill_dir.ensure_created()?;
        let run_path = dir.join(&file_name);
        let mut w = BufWriter::with_capacity(64 * 1024, File::create(&run_path)?);
        let mut frame = Vec::with_capacity(64 * 1024);
        const ROWS_PER_FRAME: usize = 512;
        for (frame_idx, chunk) in self.in_mem.chunks(ROWS_PER_FRAME).enumerate() {
            frame.clear();
            varint::encode_u64(chunk.len() as u64, &mut frame);
            for rr in chunk {
                varint::encode_u64(rr.sort_keys.len() as u64, &mut frame);
                for k in &rr.sort_keys {
                    encode_json_val(k, &mut frame);
                }
                varint::encode_u64(rr.row.len() as u64, &mut frame);
                for c in &rr.row {
                    encode_json_val(c, &mut frame);
                }
            }
            let aad = format!("spill:{file_name}:frame:{frame_idx}");
            self.spilled_bytes += write_spill_frame(&mut w, &frame, key_ring.as_ref(), aad.as_bytes())?;
        }
        w.flush()?;
        self.run_paths.push(run_path);
        self.in_mem.clear();
        self.in_mem_bytes = 0;
        Ok(())
    }

    fn merge_run_batch_to_file(
        &mut self,
        batch: &[PathBuf],
        out_name: &str,
    ) -> Result<PathBuf> {
        let key_ring = self.spill_dir.key_ring().cloned();
        let mut readers: Vec<RunReader> = Vec::with_capacity(batch.len());
        for p in batch {
            readers.push(RunReader::open(p, key_ring.clone())?);
        }
        let mut heap: BinaryHeap<HeapItem<'_>> = BinaryHeap::with_capacity(readers.len());
        for (ri, rdr) in readers.iter_mut().enumerate() {
            if let Some(rr) = rdr.next_row()? {
                heap.push(HeapItem {
                    run_idx: ri,
                    item: rr,
                    specs: &self.specs,
                });
            }
        }
        let out_path = self.spill_dir.path().join(out_name);
        let mut w = BufWriter::with_capacity(64 * 1024, File::create(&out_path)?);
        let mut frame = Vec::with_capacity(64 * 1024);
        const ROWS_PER_FRAME: usize = 512;
        let mut buffered: Vec<RunRow> = Vec::with_capacity(ROWS_PER_FRAME);
        let mut frame_idx: u64 = 0;

        let flush_chunk = |buf: &mut Vec<RunRow>,
                           frame: &mut Vec<u8>,
                           w: &mut BufWriter<File>,
                           fidx: &mut u64|
         -> Result<u64> {
            frame.clear();
            varint::encode_u64(buf.len() as u64, frame);
            for rr in buf.iter() {
                varint::encode_u64(rr.sort_keys.len() as u64, frame);
                for k in &rr.sort_keys {
                    encode_json_val(k, frame);
                }
                varint::encode_u64(rr.row.len() as u64, frame);
                for c in &rr.row {
                    encode_json_val(c, frame);
                }
            }
            let aad = format!("spill:{out_name}:frame:{}", *fidx);
            *fidx += 1;
            buf.clear();
            write_spill_frame(w, frame, key_ring.as_ref(), aad.as_bytes())
        };

        while let Some(top) = heap.pop() {
            let ri = top.run_idx;
            if let Some(nxt) = readers[ri].next_row()? {
                heap.push(HeapItem {
                    run_idx: ri,
                    item: nxt,
                    specs: &self.specs,
                });
            }
            buffered.push(top.item);
            if buffered.len() >= ROWS_PER_FRAME {
                self.spilled_bytes += flush_chunk(&mut buffered, &mut frame, &mut w, &mut frame_idx)?;
            }
        }
        if !buffered.is_empty() {
            self.spilled_bytes += flush_chunk(&mut buffered, &mut frame, &mut w, &mut frame_idx)?;
        }
        w.flush()?;
        drop(heap);
        drop(readers);
        for p in batch {
            let _ = fs::remove_file(p);
        }
        Ok(out_path)
    }

    /// Finalize sort and return rows applying `offset` and optional `limit` (early-stopping merge!).
    pub fn finish(mut self, offset: usize, limit: Option<usize>) -> Result<Vec<Vec<JsonValue>>> {
        if limit == Some(0) {
            return Ok(Vec::new());
        }
        if self.run_paths.is_empty() {
            let specs = &self.specs;
            self.in_mem
                .sort_by(|a, b| cmp_sort_keys(&a.sort_keys, &b.sort_keys, specs));
            let iter = self.in_mem.into_iter().skip(offset);
            return Ok(match limit {
                Some(l) => iter.take(l).map(|r| r.row).collect(),
                None => iter.map(|r| r.row).collect(),
            });
        }
        if !self.in_mem.is_empty() {
            self.flush_run()?;
        }
        // Free in-memory sort buffer capacity BEFORE opening k-way merge readers!
        self.in_mem = Vec::new();

        // Multi-pass fan-in cap (at most `MAX_MERGE_FAN_IN` = 64 open run FDs per pass) so
        // huge sorts never exhaust OS file descriptors or reader buffer RAM!
        let mut pass_idx = 0usize;
        while self.run_paths.len() > MAX_MERGE_FAN_IN {
            let old_runs = std::mem::take(&mut self.run_paths);
            let mut next_runs = Vec::with_capacity(old_runs.len().div_ceil(MAX_MERGE_FAN_IN));
            for (batch_idx, chunk) in old_runs.chunks(MAX_MERGE_FAN_IN).enumerate() {
                if chunk.len() == 1 {
                    next_runs.push(chunk[0].clone());
                } else {
                    let out_name = format!("pass_{pass_idx:03}_run_{batch_idx:05}.spill");
                    let merged = self.merge_run_batch_to_file(chunk, &out_name)?;
                    next_runs.push(merged);
                }
            }
            self.run_paths = next_runs;
            pass_idx += 1;
        }

        let key_ring = self.spill_dir.key_ring().cloned();
        let mut readers: Vec<RunReader> = Vec::with_capacity(self.run_paths.len());
        for p in &self.run_paths {
            readers.push(RunReader::open(p, key_ring.clone())?);
        }
        let mut heap: BinaryHeap<HeapItem<'_>> = BinaryHeap::with_capacity(readers.len());
        for (ri, rdr) in readers.iter_mut().enumerate() {
            if let Some(rr) = rdr.next_row()? {
                heap.push(HeapItem {
                    run_idx: ri,
                    item: rr,
                    specs: &self.specs,
                });
            }
        }
        let mut out = Vec::with_capacity(limit.unwrap_or(1024).min(65_536));
        let mut skipped = 0usize;
        while let Some(top) = heap.pop() {
            let ri = top.run_idx;
            if let Some(nxt) = readers[ri].next_row()? {
                heap.push(HeapItem {
                    run_idx: ri,
                    item: nxt,
                    specs: &self.specs,
                });
            }
            if skipped < offset {
                skipped += 1;
                continue;
            }
            out.push(top.item.row);
            if let Some(lim) = limit
                && out.len() >= lim
            {
                break;
            }
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 2. Partitioned Spill-to-Disk Hash Aggregator (`GROUP BY` spill-to-disk)
// ---------------------------------------------------------------------------

/// Serializable group key for spillable hash aggregation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SpillGroupKey {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    FloatBits(u64),
    Str(String),
}

impl SpillGroupKey {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Null => out.push(0),
            Self::Bool(false) => out.push(1),
            Self::Bool(true) => out.push(2),
            Self::Int(i) => {
                out.push(3);
                out.extend_from_slice(&i.to_le_bytes());
            }
            Self::UInt(u) => {
                out.push(6);
                out.extend_from_slice(&u.to_le_bytes());
            }
            Self::FloatBits(b) => {
                out.push(4);
                out.extend_from_slice(&b.to_le_bytes());
            }
            Self::Str(s) => {
                out.push(5);
                varint::encode_u64(s.len() as u64, out);
                out.extend_from_slice(s.as_bytes());
            }
        }
    }

    fn decode(buf: &[u8], pos: &mut usize) -> Result<Self> {
        if *pos >= buf.len() {
            return Err(DbError::Corruption("truncated SpillGroupKey".into()));
        }
        let tag = buf[*pos];
        *pos += 1;
        match tag {
            0 => Ok(Self::Null),
            1 => Ok(Self::Bool(false)),
            2 => Ok(Self::Bool(true)),
            3 => {
                if *pos + 8 > buf.len() {
                    return Err(DbError::Corruption("truncated SpillGroupKey::Int".into()));
                }
                let v = i64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
                *pos += 8;
                Ok(Self::Int(v))
            }
            4 => {
                if *pos + 8 > buf.len() {
                    return Err(DbError::Corruption(
                        "truncated SpillGroupKey::FloatBits".into(),
                    ));
                }
                let v = u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
                *pos += 8;
                Ok(Self::FloatBits(v))
            }
            5 => {
                let len = varint::decode_u64(buf, pos)? as usize;
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| DbError::Corruption("SpillGroupKey str overflow".into()))?;
                if end > buf.len() {
                    return Err(DbError::Corruption("truncated SpillGroupKey::Str".into()));
                }
                let s = String::from_utf8(buf[*pos..end].to_vec())
                    .map_err(|e| DbError::Corruption(e.to_string()))?;
                *pos = end;
                Ok(Self::Str(s))
            }
            6 => {
                if *pos + 8 > buf.len() {
                    return Err(DbError::Corruption("truncated SpillGroupKey::UInt".into()));
                }
                let v = u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
                *pos += 8;
                Ok(Self::UInt(v))
            }
            _ => Err(DbError::Corruption(format!("invalid SpillGroupKey tag {tag}"))),
        }
    }

    fn est_bytes(&self) -> usize {
        match self {
            Self::Str(s) => 32 + s.len(),
            _ => 16,
        }
    }
}

/// Serializable exact `i128`/`u128` partial sum/avg accumulator for [`ExternalHashAggregator`],
/// promoting to `f64` only on float inputs or 128-bit overflow.
#[derive(Clone, Debug, Default)]
pub struct SpillExactSum {
    pub int_sum: i128,
    pub uint_sum: u128,
    pub use_uint: bool,
    pub float_sum: f64,
    pub has_float: bool,
    pub has_wide_int: bool,
    pub any: bool,
    pub count: u64,
}

/// Add an exact unsigned `u128` and signed `i128`, returning `Ok((use_uint, u, i))` when the
/// sum fits in either `u128` or `i128` without precision loss, or `Err(f64)` only on overflow.
#[inline]
fn add_u128_and_i128(u: u128, i: i128) -> std::result::Result<(bool, u128, i128), f64> {
    if i >= 0 {
        match u.checked_add(i as u128) {
            Some(v) => Ok((true, v, 0)),
            None => Err(u as f64 + i as f64),
        }
    } else {
        let mag = i.unsigned_abs();
        if u >= mag {
            Ok((true, u - mag, 0))
        } else {
            let diff = mag - u;
            let neg = if diff == (i128::MAX as u128) + 1 {
                i128::MIN
            } else {
                -(diff as i128)
            };
            Ok((false, 0, neg))
        }
    }
}

impl SpillExactSum {
    #[inline]
    pub fn to_f64(&self) -> f64 {
        if self.has_float {
            self.float_sum
        } else if self.use_uint {
            self.uint_sum as f64
        } else {
            self.int_sum as f64
        }
    }

    pub fn merge_from(&mut self, other: &Self) {
        if !other.any && other.count == 0 {
            return;
        }
        self.any |= other.any;
        self.count = self.count.saturating_add(other.count);
        self.has_wide_int |= other.has_wide_int;
        if self.has_float || other.has_float {
            self.float_sum = self.to_f64() + other.to_f64();
            self.has_float = true;
            return;
        }
        match (self.use_uint, other.use_uint) {
            (true, true) => match self.uint_sum.checked_add(other.uint_sum) {
                Some(v) => self.uint_sum = v,
                None => {
                    self.float_sum = self.uint_sum as f64 + other.uint_sum as f64;
                    self.has_float = true;
                }
            },
            (false, false) => match self.int_sum.checked_add(other.int_sum) {
                Some(v) => self.int_sum = v,
                None if self.int_sum >= 0 && other.int_sum >= 0 => {
                    // Both operands are in [0, i128::MAX], so their sum fits in u128.
                    self.uint_sum = (self.int_sum as u128) + (other.int_sum as u128);
                    self.use_uint = true;
                }
                None => {
                    self.float_sum = self.int_sum as f64 + other.int_sum as f64;
                    self.has_float = true;
                }
            },
            (true, false) => match add_u128_and_i128(self.uint_sum, other.int_sum) {
                Ok((use_uint, u, i)) => {
                    self.use_uint = use_uint;
                    self.uint_sum = u;
                    self.int_sum = i;
                }
                Err(f) => {
                    self.float_sum = f;
                    self.has_float = true;
                }
            },
            (false, true) => match add_u128_and_i128(other.uint_sum, self.int_sum) {
                Ok((use_uint, u, i)) => {
                    self.use_uint = use_uint;
                    self.uint_sum = u;
                    self.int_sum = i;
                }
                Err(f) => {
                    self.float_sum = f;
                    self.has_float = true;
                }
            },
        }
    }
}

/// Serializable partial aggregate state for [`ExternalHashAggregator`].
#[derive(Clone, Debug)]
pub enum SpillAcc {
    Count(u64),
    Sum(f64, bool),
    Avg(f64, u64),
    Min(f64),
    Max(f64),
    Hll(HllSketch),
    DdSketch(DdSketch),
    Welford { count: u64, mean: f64, m2: f64 },
    AnyVal(Option<JsonValue>, bool), // (value, is_last)
    MinJson(Option<JsonValue>),
    MaxJson(Option<JsonValue>),
    /// Exact unbounded f64 multiset for `PERCENTILE_DISC` so disk spill never degrades to DDSketch (`TRA-57`).
    ExactSamples(Vec<f64>),
    /// Exact unbounded i64 multiset for integer-column `PERCENTILE_DISC` (`start_ns`, `end_ns`, etc.) so >2^53 ints stay exact across spill (`TRA-57`).
    ExactIntSamples(Vec<i64>),
    /// Exact `i128`/`u128` partial sum/avg accumulator so spilled GROUP BY preserves full integer precision.
    ExactSum(SpillExactSum),
    /// Numeric `MIN` accumulator for wide integer columns (`UInt64`, `Int128`, `UInt128`).
    MinWideInt {
        val: Option<JsonValue>,
        unsigned: bool,
    },
    /// Numeric `MAX` accumulator for wide integer columns (`UInt64`, `Int128`, `UInt128`).
    MaxWideInt {
        val: Option<JsonValue>,
        unsigned: bool,
    },
}

impl SpillAcc {
    pub fn merge(&mut self, other: Self) {
        match (self, other) {
            (Self::Count(a), Self::Count(b)) => *a += b,
            (Self::Sum(sa, aa), Self::Sum(sb, ab)) => {
                *sa += sb;
                *aa |= ab;
            }
            (Self::Avg(sa, ca), Self::Avg(sb, cb)) => {
                *sa += sb;
                *ca += cb;
            }
            (Self::Min(a), Self::Min(b)) => {
                if b < *a {
                    *a = b;
                }
            }
            (Self::Max(a), Self::Max(b)) => {
                if b > *a {
                    *a = b;
                }
            }
            (Self::Hll(a), Self::Hll(b)) => a.merge(&b),
            (Self::DdSketch(a), Self::DdSketch(b)) => a.merge(&b),
            (
                Self::Welford {
                    count: ca,
                    mean: ma,
                    m2: m2a,
                },
                Self::Welford {
                    count: cb,
                    mean: mb,
                    m2: m2b,
                },
            ) => {
                if cb > 0 {
                    if *ca == 0 {
                        *ca = cb;
                        *ma = mb;
                        *m2a = m2b;
                    } else {
                        let total = *ca + cb;
                        let delta = mb - *ma;
                        *ma += delta * (cb as f64 / total as f64);
                        *m2a += m2b + delta * delta * (*ca as f64) * (cb as f64) / (total as f64);
                        *ca = total;
                    }
                }
            }
            (Self::AnyVal(a, is_last), Self::AnyVal(b, _)) => {
                if *is_last {
                    if b.is_some() {
                        *a = b;
                    }
                } else if a.is_none() {
                    *a = b;
                }
            }
            (Self::MinJson(a), Self::MinJson(b)) => {
                let skip_nan = !crate::cluster::apply_level::legacy_minmax_skip_nan_active();
                if skip_nan && matches!(a.as_ref(), Some(JsonValue::Float(f)) if f.is_nan()) {
                    *a = None;
                }
                if let Some(bv) = b
                    && !matches!(bv, JsonValue::Null)
                    && !(skip_nan && matches!(bv, JsonValue::Float(f) if f.is_nan()))
                {
                    match a {
                        None => *a = Some(bv),
                        Some(av) => {
                            if matches!(av, JsonValue::Null)
                                || cmp_json_total(&bv, av) == Ordering::Less
                            {
                                *av = bv;
                            }
                        }
                    }
                }
            }
            (Self::MaxJson(a), Self::MaxJson(b)) => {
                let skip_nan = !crate::cluster::apply_level::legacy_minmax_skip_nan_active();
                if skip_nan && matches!(a.as_ref(), Some(JsonValue::Float(f)) if f.is_nan()) {
                    *a = None;
                }
                if let Some(bv) = b
                    && !matches!(bv, JsonValue::Null)
                    && !(skip_nan && matches!(bv, JsonValue::Float(f) if f.is_nan()))
                {
                    match a {
                        None => *a = Some(bv),
                        Some(av) => {
                            if matches!(av, JsonValue::Null)
                                || cmp_json_total(&bv, av) != Ordering::Less
                            {
                                *av = bv;
                            }
                        }
                    }
                }
            }
            (Self::ExactSamples(a), Self::ExactSamples(mut b)) => {
                a.append(&mut b);
            }
            (Self::ExactIntSamples(a), Self::ExactIntSamples(mut b)) => {
                a.append(&mut b);
            }
            (Self::ExactSum(a), Self::ExactSum(b)) => {
                a.merge_from(&b);
            }
            (
                Self::MinWideInt {
                    val: a,
                    unsigned: ua,
                },
                Self::MinWideInt { val: b, .. },
            ) => {
                if let Some(bv) = b
                    && !matches!(bv, JsonValue::Null)
                {
                    match a {
                        None => *a = Some(bv),
                        Some(av) => {
                            if matches!(av, JsonValue::Null)
                                || compare_wide_int_json(&bv, av, *ua) == Ordering::Less
                            {
                                *av = bv;
                            }
                        }
                    }
                }
            }
            (
                Self::MaxWideInt {
                    val: a,
                    unsigned: ua,
                },
                Self::MaxWideInt { val: b, .. },
            ) => {
                if let Some(bv) = b
                    && !matches!(bv, JsonValue::Null)
                {
                    match a {
                        None => *a = Some(bv),
                        Some(av) => {
                            if matches!(av, JsonValue::Null)
                                || compare_wide_int_json(&bv, av, *ua) == Ordering::Greater
                            {
                                *av = bv;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Count(c) => {
                out.push(0);
                varint::encode_u64(*c, out);
            }
            Self::Sum(s, any) => {
                out.push(1);
                out.extend_from_slice(&s.to_bits().to_le_bytes());
                out.push(if *any { 1 } else { 0 });
            }
            Self::Avg(s, c) => {
                out.push(2);
                out.extend_from_slice(&s.to_bits().to_le_bytes());
                varint::encode_u64(*c, out);
            }
            Self::Min(m) => {
                out.push(3);
                out.extend_from_slice(&m.to_bits().to_le_bytes());
            }
            Self::Max(m) => {
                out.push(4);
                out.extend_from_slice(&m.to_bits().to_le_bytes());
            }
            Self::Hll(h) => {
                out.push(5);
                let b = h.to_bytes();
                varint::encode_u64(b.len() as u64, out);
                out.extend_from_slice(&b);
            }
            Self::DdSketch(d) => {
                out.push(6);
                let b = d.to_bytes();
                varint::encode_u64(b.len() as u64, out);
                out.extend_from_slice(&b);
            }
            Self::Welford { count, mean, m2 } => {
                out.push(7);
                varint::encode_u64(*count, out);
                out.extend_from_slice(&mean.to_bits().to_le_bytes());
                out.extend_from_slice(&m2.to_bits().to_le_bytes());
            }
            Self::AnyVal(v, is_last) => {
                out.push(8);
                out.push(if *is_last { 1 } else { 0 });
                match v {
                    None => out.push(0),
                    Some(jv) => {
                        out.push(1);
                        encode_json_val(jv, out);
                    }
                }
            }
            Self::MinJson(v) => {
                out.push(9);
                match v {
                    None => out.push(0),
                    Some(jv) => {
                        out.push(1);
                        encode_json_val(jv, out);
                    }
                }
            }
            Self::MaxJson(v) => {
                out.push(10);
                match v {
                    None => out.push(0),
                    Some(jv) => {
                        out.push(1);
                        encode_json_val(jv, out);
                    }
                }
            }
            Self::ExactSamples(vals) => {
                out.push(11);
                varint::encode_u64(vals.len() as u64, out);
                for &v in vals {
                    out.extend_from_slice(&v.to_bits().to_le_bytes());
                }
            }
            Self::ExactIntSamples(vals) => {
                out.push(12);
                varint::encode_u64(vals.len() as u64, out);
                for &v in vals {
                    out.extend_from_slice(&v.to_le_bytes());
                }
            }
            Self::ExactSum(s) => {
                out.push(13);
                let flags = u8::from(s.use_uint)
                    | (u8::from(s.has_float) << 1)
                    | (u8::from(s.has_wide_int) << 2)
                    | (u8::from(s.any) << 3);
                out.push(flags);
                out.extend_from_slice(&s.int_sum.to_le_bytes());
                out.extend_from_slice(&s.uint_sum.to_le_bytes());
                out.extend_from_slice(&s.float_sum.to_bits().to_le_bytes());
                varint::encode_u64(s.count, out);
            }
            Self::MinWideInt { val, unsigned } => {
                out.push(14);
                let flags = u8::from(val.is_some()) | (u8::from(*unsigned) << 1);
                out.push(flags);
                if let Some(jv) = val {
                    encode_json_val(jv, out);
                }
            }
            Self::MaxWideInt { val, unsigned } => {
                out.push(15);
                let flags = u8::from(val.is_some()) | (u8::from(*unsigned) << 1);
                out.push(flags);
                if let Some(jv) = val {
                    encode_json_val(jv, out);
                }
            }
        }
    }

    fn decode(buf: &[u8], pos: &mut usize) -> Result<Self> {
        if *pos >= buf.len() {
            return Err(DbError::Corruption("truncated SpillAcc tag".into()));
        }
        let tag = buf[*pos];
        *pos += 1;
        match tag {
            0 => Ok(Self::Count(varint::decode_u64(buf, pos)?)),
            1 => {
                if *pos + 9 > buf.len() {
                    return Err(DbError::Corruption("truncated SpillAcc::Sum".into()));
                }
                let s = f64::from_bits(u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap()));
                let any = buf[*pos + 8] != 0;
                *pos += 9;
                Ok(Self::Sum(s, any))
            }
            2 => {
                if *pos + 8 > buf.len() {
                    return Err(DbError::Corruption("truncated SpillAcc::Avg".into()));
                }
                let s = f64::from_bits(u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap()));
                *pos += 8;
                let c = varint::decode_u64(buf, pos)?;
                Ok(Self::Avg(s, c))
            }
            3 => {
                if *pos + 8 > buf.len() {
                    return Err(DbError::Corruption("truncated SpillAcc::Min".into()));
                }
                let m = f64::from_bits(u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap()));
                *pos += 8;
                Ok(Self::Min(m))
            }
            4 => {
                if *pos + 8 > buf.len() {
                    return Err(DbError::Corruption("truncated SpillAcc::Max".into()));
                }
                let m = f64::from_bits(u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap()));
                *pos += 8;
                Ok(Self::Max(m))
            }
            5 => {
                let len = varint::decode_u64(buf, pos)? as usize;
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| DbError::Corruption("SpillAcc HLL overflow".into()))?;
                if end > buf.len() {
                    return Err(DbError::Corruption("truncated SpillAcc HLL".into()));
                }
                let h = HllSketch::from_bytes(&buf[*pos..end])?;
                *pos = end;
                Ok(Self::Hll(h))
            }
            6 => {
                let len = varint::decode_u64(buf, pos)? as usize;
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| DbError::Corruption("SpillAcc DdSketch overflow".into()))?;
                if end > buf.len() {
                    return Err(DbError::Corruption("truncated SpillAcc DdSketch".into()));
                }
                let d = DdSketch::from_bytes(&buf[*pos..end])?;
                *pos = end;
                Ok(Self::DdSketch(d))
            }
            7 => {
                let count = varint::decode_u64(buf, pos)?;
                if *pos + 16 > buf.len() {
                    return Err(DbError::Corruption("truncated SpillAcc::Welford".into()));
                }
                let mean =
                    f64::from_bits(u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap()));
                let m2 =
                    f64::from_bits(u64::from_le_bytes(buf[*pos + 8..*pos + 16].try_into().unwrap()));
                *pos += 16;
                Ok(Self::Welford { count, mean, m2 })
            }
            8 => {
                if *pos + 2 > buf.len() {
                    return Err(DbError::Corruption("truncated SpillAcc::AnyVal".into()));
                }
                let is_last = buf[*pos] != 0;
                let has_val = buf[*pos + 1] != 0;
                *pos += 2;
                let v = if has_val {
                    Some(decode_json_val(buf, pos)?)
                } else {
                    None
                };
                Ok(Self::AnyVal(v, is_last))
            }
            9 | 10 => {
                if *pos >= buf.len() {
                    return Err(DbError::Corruption(
                        "truncated SpillAcc::MinJson/MaxJson".into(),
                    ));
                }
                let has_val = buf[*pos] != 0;
                *pos += 1;
                let v = if has_val {
                    Some(decode_json_val(buf, pos)?)
                } else {
                    None
                };
                if tag == 9 {
                    Ok(Self::MinJson(v))
                } else {
                    Ok(Self::MaxJson(v))
                }
            }
            11 => {
                let count = varint::decode_u64(buf, pos)? as usize;
                let bytes_needed = count
                    .checked_mul(8)
                    .ok_or_else(|| DbError::Corruption("SpillAcc ExactSamples overflow".into()))?;
                let end = pos
                    .checked_add(bytes_needed)
                    .ok_or_else(|| DbError::Corruption("SpillAcc ExactSamples end overflow".into()))?;
                if end > buf.len() {
                    return Err(DbError::Corruption(
                        "truncated SpillAcc::ExactSamples".into(),
                    ));
                }
                let mut vals = Vec::with_capacity(count);
                for &chunk in buf[*pos..end].as_chunks::<8>().0 {
                    vals.push(f64::from_bits(u64::from_le_bytes(chunk)));
                }
                *pos = end;
                Ok(Self::ExactSamples(vals))
            }
            12 => {
                let count = varint::decode_u64(buf, pos)? as usize;
                let bytes_needed = count
                    .checked_mul(8)
                    .ok_or_else(|| DbError::Corruption("SpillAcc ExactIntSamples overflow".into()))?;
                let end = pos
                    .checked_add(bytes_needed)
                    .ok_or_else(|| {
                        DbError::Corruption("SpillAcc ExactIntSamples end overflow".into())
                    })?;
                if end > buf.len() {
                    return Err(DbError::Corruption(
                        "truncated SpillAcc::ExactIntSamples".into(),
                    ));
                }
                let mut vals = Vec::with_capacity(count);
                for &chunk in buf[*pos..end].as_chunks::<8>().0 {
                    vals.push(i64::from_le_bytes(chunk));
                }
                *pos = end;
                Ok(Self::ExactIntSamples(vals))
            }
            13 => {
                if *pos + 41 > buf.len() {
                    return Err(DbError::Corruption("truncated SpillAcc::ExactSum".into()));
                }
                let flags = buf[*pos];
                let int_sum = i128::from_le_bytes(buf[*pos + 1..*pos + 17].try_into().unwrap());
                let uint_sum = u128::from_le_bytes(buf[*pos + 17..*pos + 33].try_into().unwrap());
                let float_sum =
                    f64::from_bits(u64::from_le_bytes(buf[*pos + 33..*pos + 41].try_into().unwrap()));
                *pos += 41;
                let count = varint::decode_u64(buf, pos)?;
                Ok(Self::ExactSum(SpillExactSum {
                    int_sum,
                    uint_sum,
                    use_uint: (flags & 1) != 0,
                    float_sum,
                    has_float: (flags & 2) != 0,
                    has_wide_int: (flags & 4) != 0,
                    any: (flags & 8) != 0,
                    count,
                }))
            }
            14 | 15 => {
                if *pos >= buf.len() {
                    return Err(DbError::Corruption(
                        "truncated SpillAcc::MinWideInt/MaxWideInt".into(),
                    ));
                }
                let flags = buf[*pos];
                *pos += 1;
                let val = if (flags & 1) != 0 {
                    Some(decode_json_val(buf, pos)?)
                } else {
                    None
                };
                let unsigned = (flags & 2) != 0;
                if tag == 14 {
                    Ok(Self::MinWideInt { val, unsigned })
                } else {
                    Ok(Self::MaxWideInt { val, unsigned })
                }
            }
            _ => Err(DbError::Corruption(format!("invalid SpillAcc tag {tag}"))),
        }
    }

    fn est_bytes(&self) -> usize {
        match self {
            Self::Hll(_) => 16_384,
            Self::DdSketch(_) => 4_096,
            Self::AnyVal(Some(v), _)
            | Self::MinJson(Some(v))
            | Self::MaxJson(Some(v))
            | Self::MinWideInt { val: Some(v), .. }
            | Self::MaxWideInt { val: Some(v), .. } => 32 + estimate_json_bytes(v),
            Self::ExactSamples(vals) => 32 + vals.len().saturating_mul(8),
            Self::ExactIntSamples(vals) => 32 + vals.len().saturating_mul(8),
            Self::ExactSum(_) => 64,
            _ => 32,
        }
    }

    /// Number of raw samples held by an exact-sample accumulator, `None` for every other variant.
    fn exact_sample_len(&self) -> Option<usize> {
        match self {
            Self::ExactSamples(vals) => Some(vals.len()),
            Self::ExactIntSamples(vals) => Some(vals.len()),
            _ => None,
        }
    }

    /// Encode samples `[lo, hi)` (clamped to the held length) of an exact-sample accumulator with
    /// the same tag and layout as [`Self::encode`]; byte-identical to [`Self::encode`] when the range
    /// covers every sample. Any other variant is encoded whole.
    fn encode_sample_range(&self, lo: usize, hi: usize, out: &mut Vec<u8>) {
        match self {
            Self::ExactSamples(vals) => {
                let hi = hi.min(vals.len());
                let lo = lo.min(hi);
                out.push(11);
                varint::encode_u64((hi - lo) as u64, out);
                for &v in &vals[lo..hi] {
                    out.extend_from_slice(&v.to_bits().to_le_bytes());
                }
            }
            Self::ExactIntSamples(vals) => {
                let hi = hi.min(vals.len());
                let lo = lo.min(hi);
                out.push(12);
                varint::encode_u64((hi - lo) as u64, out);
                for &v in &vals[lo..hi] {
                    out.extend_from_slice(&v.to_le_bytes());
                }
            }
            _ => self.encode(out),
        }
    }
}

/// Split plan for one [`ExternalHashAggregator`] group: `(samples_per_entry, entry_count)`.
///
/// Groups without exact-sample accumulators, and groups whose largest exact-sample accumulator fits
/// in one entry, are written as a single entry exactly as before (`entry_count == 1`).
fn spill_entry_plan(accs: &[SpillAcc]) -> (usize, usize) {
    let mut sample_accs = 0usize;
    let mut max_len = 0usize;
    for a in accs {
        if let Some(n) = a.exact_sample_len() {
            sample_accs += 1;
            max_len = max_len.max(n);
        }
    }
    if sample_accs == 0 {
        return (usize::MAX, 1);
    }
    let per_entry = (MAX_SPILL_ENTRY_SAMPLE_BYTES / 8 / sample_accs).max(1);
    (per_entry, max_len.div_ceil(per_entry).max(1))
}

/// Encode entry `part` of one group's spill state into `out`.
///
/// Entry `0` (the head) carries every accumulator, with each exact-sample accumulator limited to its
/// first `per_entry` samples. Each later entry (a continuation) carries the next `per_entry` samples
/// of every exact-sample accumulator and `SpillAcc::Count(0)` in every other slot. `Count(0)` merges
/// as `+ 0` into a `Count` slot and as a no-op into every other variant (the `_ => {}` arm of
/// [`SpillAcc::merge`]), and exact samples merge by append, so merging the head and all its
/// continuations yields exactly the unsplit state. [`ExternalHashAggregator::flush_partitions`]
/// writes a key's head before its continuations in the same partition file, and earlier flushes
/// precede later ones, so [`ExternalHashAggregator::finalize_each`] always sees a key's head first.
fn encode_spill_entry(
    key: &[SpillGroupKey],
    accs: &[SpillAcc],
    per_entry: usize,
    part: usize,
    out: &mut Vec<u8>,
) {
    varint::encode_u64(key.len() as u64, out);
    for kp in key {
        kp.encode(out);
    }
    varint::encode_u64(accs.len() as u64, out);
    let lo = part.saturating_mul(per_entry);
    let hi = lo.saturating_add(per_entry);
    for a in accs {
        if a.exact_sample_len().is_some() {
            a.encode_sample_range(lo, hi, out);
        } else if part == 0 {
            a.encode(out);
        } else {
            SpillAcc::Count(0).encode(out);
        }
    }
}

fn hash_spill_key(key: &[SpillGroupKey]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for k in key {
        match k {
            SpillGroupKey::Null => h = (h ^ 0xA1).wrapping_mul(0x100_0000_01b3),
            SpillGroupKey::Bool(b) => h = (h ^ (*b as u64 + 1)).wrapping_mul(0x100_0000_01b3),
            SpillGroupKey::Int(i) => h = (h ^ (*i as u64)).wrapping_mul(0x100_0000_01b3),
            SpillGroupKey::UInt(u) => h = (h ^ *u ^ 0x5555_5555_5555_5555).wrapping_mul(0x100_0000_01b3),
            SpillGroupKey::FloatBits(f) => h = (h ^ *f).wrapping_mul(0x100_0000_01b3),
            SpillGroupKey::Str(s) => {
                for &b in s.as_bytes() {
                    h = (h ^ (b as u64)).wrapping_mul(0x100_0000_01b3);
                }
            }
        }
    }
    h ^= h >> 33;
    h
}

/// 16-partition hash-partitioned spill-to-disk aggregator for high-cardinality `GROUP BY`.
pub struct ExternalHashAggregator {
    spill_dir: SpillDir,
    num_partitions: usize,
    memory_budget_bytes: usize,
    in_mem: HashMap<Vec<SpillGroupKey>, Vec<SpillAcc>>,
    in_mem_bytes: usize,
    part_paths: Vec<Option<PathBuf>>,
    part_frame_counts: Vec<u64>,
    spilled_bytes: u64,
    spill_flushes: usize,
    /// Optional per-query flush counter (`QueryExecutionContext::exec_stats`), bumped once per
    /// spill flush alongside the process-global [`total_agg_spill_flushes`] (`TRA-84`).
    flush_counter: Option<std::sync::Arc<AtomicU64>>,
}

impl ExternalHashAggregator {
    pub fn new(base_dir: &Path, memory_budget_bytes: usize) -> Self {
        Self::with_partitions(base_dir, memory_budget_bytes, DEFAULT_SPILL_PARTITIONS)
    }

    pub fn with_partitions(
        base_dir: &Path,
        memory_budget_bytes: usize,
        num_partitions: usize,
    ) -> Self {
        let p = num_partitions.clamp(2, 64);
        Self {
            spill_dir: SpillDir::new(base_dir),
            num_partitions: p,
            memory_budget_bytes: memory_budget_bytes.max(4 * 1024),
            in_mem: HashMap::new(),
            in_mem_bytes: 0,
            part_paths: vec![None; p],
            part_frame_counts: vec![0; p],
            spilled_bytes: 0,
            spill_flushes: 0,
            flush_counter: None,
        }
    }

    /// Attach an optional KMS [`KeyRing`] so spilled hash partitions are AEAD-encrypted on disk.
    pub fn with_key_ring(mut self, key_ring: Option<KeyRing>) -> Self {
        self.spill_dir = self.spill_dir.with_key_ring(key_ring);
        self
    }

    /// Attach a per-query counter that is incremented once per spill flush, so a caller can tell
    /// whether one specific query spilled (the process-global [`total_agg_spill_flushes`] also
    /// counts every concurrent query) (`TRA-84`).
    pub fn with_flush_counter(mut self, counter: std::sync::Arc<AtomicU64>) -> Self {
        self.flush_counter = Some(counter);
        self
    }

    /// Merge a `(group_key, partial_accs)` entry, automatically spilling hash partitions to disk
    /// whenever working RAM crosses `memory_budget_bytes`.
    pub fn merge_group(&mut self, key: Vec<SpillGroupKey>, accs: Vec<SpillAcc>) -> Result<()> {
        if let Some(existing) = self.in_mem.get_mut(&key) {
            let before: usize = existing.iter().map(SpillAcc::est_bytes).sum();
            for (dst, src) in existing.iter_mut().zip(accs) {
                dst.merge(src);
            }
            let after: usize = existing.iter().map(SpillAcc::est_bytes).sum();
            self.in_mem_bytes = self.in_mem_bytes.saturating_add(after.saturating_sub(before));
            if self.in_mem_bytes >= self.memory_budget_bytes {
                self.flush_partitions()?;
            }
            return Ok(());
        }
        let est = 64
            + key.iter().map(SpillGroupKey::est_bytes).sum::<usize>()
            + accs.iter().map(SpillAcc::est_bytes).sum::<usize>();
        self.in_mem.insert(key, accs);
        self.in_mem_bytes += est;
        if self.in_mem_bytes >= self.memory_budget_bytes {
            self.flush_partitions()?;
        }
        Ok(())
    }

    pub fn spill_flushes(&self) -> usize {
        self.spill_flushes
    }

    pub fn spilled_bytes(&self) -> u64 {
        self.spilled_bytes
    }

    fn flush_partitions(&mut self) -> Result<()> {
        if self.in_mem.is_empty() {
            return Ok(());
        }
        let key_ring = self.spill_dir.key_ring().cloned();
        let dir = self.spill_dir.ensure_created()?.to_path_buf();
        let mut buckets: Vec<Vec<(Vec<SpillGroupKey>, Vec<SpillAcc>)>> =
            (0..self.num_partitions).map(|_| Vec::new()).collect();
        for (k, v) in self.in_mem.drain() {
            let pid = (hash_spill_key(&k) as usize) % self.num_partitions;
            buckets[pid].push((k, v));
        }
        self.in_mem_bytes = 0;

        let mut frame = Vec::with_capacity(64 * 1024);
        let mut body_bytes = Vec::with_capacity(64 * 1024);
        let mut item_scratch = Vec::with_capacity(512);
        for (pid, items) in buckets.into_iter().enumerate() {
            if items.is_empty() {
                continue;
            }
            let path = self.part_paths[pid]
                .get_or_insert_with(|| dir.join(format!("part_{pid:03}.spill")))
                .clone();
            let f = OpenOptions::new().create(true).append(true).open(&path)?;
            let mut w = BufWriter::with_capacity(64 * 1024, f);
            let mut idx = 0usize;
            // Entry index within `items[idx]`: a group with more exact samples than one entry holds
            // is written as a head plus continuation entries (`TRA-57`, see `encode_spill_entry`).
            let mut part = 0usize;
            while idx < items.len() {
                body_bytes.clear();
                let mut chunk_count = 0usize;
                while idx < items.len() {
                    let (k, accs) = &items[idx];
                    let (per_entry, entry_count) = spill_entry_plan(accs);
                    item_scratch.clear();
                    encode_spill_entry(k, accs, per_entry, part, &mut item_scratch);
                    if chunk_count > 0
                        && body_bytes.len().saturating_add(item_scratch.len())
                            >= GRACE_JOIN_MAX_FRAME_RAW_BYTES
                    {
                        break;
                    }
                    body_bytes.extend_from_slice(&item_scratch);
                    chunk_count += 1;
                    part += 1;
                    if part >= entry_count {
                        part = 0;
                        idx += 1;
                    }
                    if body_bytes.len() >= GRACE_JOIN_MAX_FRAME_RAW_BYTES {
                        break;
                    }
                }
                frame.clear();
                varint::encode_u64(chunk_count as u64, &mut frame);
                frame.extend_from_slice(&body_bytes);
                let fidx = self.part_frame_counts[pid];
                self.part_frame_counts[pid] = fidx.saturating_add(1);
                let aad = format!("spill:part_{pid:03}.spill:frame:{fidx}");
                let written =
                    write_spill_frame(&mut w, &frame, key_ring.as_ref(), aad.as_bytes())?;
                self.spilled_bytes += written;
                TOTAL_AGG_SPILL_BYTES.fetch_add(written, AtomicOrdering::Relaxed);
            }
            w.flush()?;
        }
        self.spill_flushes += 1;
        TOTAL_AGG_SPILL_FLUSHES.fetch_add(1, AtomicOrdering::Relaxed);
        if let Some(counter) = &self.flush_counter {
            counter.fetch_add(1, AtomicOrdering::Relaxed);
        }
        Ok(())
    }

    /// Finalize all partitions one at a time, invoking `on_group(key, merged_accs)` with strictly
    /// bounded RAM (`~1/num_partitions` of total cardinality!).
    pub fn finalize_each<F>(mut self, mut on_group: F) -> Result<()>
    where
        F: FnMut(Vec<SpillGroupKey>, Vec<SpillAcc>) -> Result<()>,
    {
        if self.spill_flushes == 0 {
            for (k, accs) in self.in_mem.drain() {
                on_group(k, accs)?;
            }
            return Ok(());
        }
        if !self.in_mem.is_empty() {
            self.flush_partitions()?;
        }
        self.in_mem = HashMap::new();
        let key_ring = self.spill_dir.key_ring().cloned();
        for (pid, path_opt) in self.part_paths.iter().enumerate() {
            let Some(path) = path_opt else {
                continue;
            };
            let mut rdr = BufReader::with_capacity(64 * 1024, File::open(path)?);
            let mut part_map: HashMap<Vec<SpillGroupKey>, Vec<SpillAcc>> = HashMap::new();
            let mut fidx = 0u64;
            loop {
                let aad = format!("spill:part_{pid:03}.spill:frame:{fidx}");
                let Some(frame) =
                    read_spill_frame(&mut rdr, key_ring.as_ref(), aad.as_bytes())?
                else {
                    break;
                };
                fidx = fidx.saturating_add(1);
                let mut pos = 0usize;
                let count = varint::decode_u64(&frame, &mut pos)? as usize;
                if count > MAX_SPILL_VEC_LEN {
                    return Err(DbError::Corruption(format!(
                        "spill partition group count {count} exceeds max {MAX_SPILL_VEC_LEN}"
                    )));
                }
                for _ in 0..count {
                    let klen = varint::decode_u64(&frame, &mut pos)? as usize;
                    if klen > MAX_SPILL_VEC_LEN || klen > frame.len().saturating_sub(pos) {
                        return Err(DbError::Corruption(format!(
                            "spill partition key length {klen} exceeds safe bounds"
                        )));
                    }
                    let mut k = Vec::with_capacity(klen);
                    for _ in 0..klen {
                        k.push(SpillGroupKey::decode(&frame, &mut pos)?);
                    }
                    let alen = varint::decode_u64(&frame, &mut pos)? as usize;
                    if alen > MAX_SPILL_VEC_LEN || alen > frame.len().saturating_sub(pos) {
                        return Err(DbError::Corruption(format!(
                            "spill partition accs length {alen} exceeds safe bounds"
                        )));
                    }
                    let mut accs = Vec::with_capacity(alen);
                    for _ in 0..alen {
                        accs.push(SpillAcc::decode(&frame, &mut pos)?);
                    }
                    if let Some(existing) = part_map.get_mut(&k) {
                        for (dst, src) in existing.iter_mut().zip(accs) {
                            dst.merge(src);
                        }
                    } else {
                        part_map.insert(k, accs);
                    }
                }
            }
            for (k, accs) in part_map {
                on_group(k, accs)?;
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 3. Adaptive Hybrid Out-of-Core Grace-Hash Join (`ExternalGraceHashJoin`)
// ---------------------------------------------------------------------------

/// Join strategy supported by [`ExternalGraceHashJoin`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraceJoinType {
    Inner,
    Left,
    Right,
    Full,
    Semi,
    Anti,
}

/// Telemetry reported by [`ExternalGraceHashJoin`] during and after execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GraceHashJoinMetrics {
    pub spilled: bool,
    pub partitions: usize,
    pub spilled_bytes: u64,
    pub build_rows: u64,
    pub probe_rows: u64,
    pub output_rows: u64,
}

/// Canonical SQL equi-join key atom (`NULL` is filtered prior to hashing/matching).
///
/// Guarantees exact SQL equality across `Int`/`Float` (e.g. `5 == 5.0`, `-0.0 == 0.0`)
/// and deterministic domain-separated BLAKE3 partition hashing.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum JoinKeyAtom {
    Bool(bool),
    Int(i64),
    FloatBits(u64),
    Str(String),
    Complex(String),
}

impl JoinKeyAtom {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Bool(false) => out.push(0),
            Self::Bool(true) => out.push(1),
            Self::Int(i) => {
                out.push(2);
                out.extend_from_slice(&i.to_le_bytes());
            }
            Self::FloatBits(bits) => {
                out.push(3);
                out.extend_from_slice(&bits.to_le_bytes());
            }
            Self::Str(s) => {
                out.push(4);
                varint::encode_u64(s.len() as u64, out);
                out.extend_from_slice(s.as_bytes());
            }
            Self::Complex(s) => {
                out.push(5);
                varint::encode_u64(s.len() as u64, out);
                out.extend_from_slice(s.as_bytes());
            }
        }
    }

    fn decode(buf: &[u8], pos: &mut usize) -> Result<Self> {
        if *pos >= buf.len() {
            return Err(DbError::Corruption("truncated JoinKeyAtom tag".into()));
        }
        let tag = buf[*pos];
        *pos += 1;
        match tag {
            0 => Ok(Self::Bool(false)),
            1 => Ok(Self::Bool(true)),
            2 => {
                if *pos + 8 > buf.len() {
                    return Err(DbError::Corruption("truncated JoinKeyAtom::Int".into()));
                }
                let v = i64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
                *pos += 8;
                Ok(Self::Int(v))
            }
            3 => {
                if *pos + 8 > buf.len() {
                    return Err(DbError::Corruption(
                        "truncated JoinKeyAtom::FloatBits".into(),
                    ));
                }
                let v = u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
                *pos += 8;
                Ok(Self::FloatBits(v))
            }
            4 | 5 => {
                let len = varint::decode_u64(buf, pos)? as usize;
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| DbError::Corruption("JoinKeyAtom str len overflow".into()))?;
                if end > buf.len() {
                    return Err(DbError::Corruption("truncated JoinKeyAtom string".into()));
                }
                let s = String::from_utf8(buf[*pos..end].to_vec())
                    .map_err(|e| DbError::Corruption(e.to_string()))?;
                *pos = end;
                if tag == 4 {
                    Ok(Self::Str(s))
                } else {
                    Ok(Self::Complex(s))
                }
            }
            _ => Err(DbError::Corruption(format!("invalid JoinKeyAtom tag {tag}"))),
        }
    }

    fn est_bytes(&self) -> usize {
        match self {
            Self::Str(s) | Self::Complex(s) => 32 + s.len(),
            _ => 16,
        }
    }
}

/// Convert a multi-column SQL join key tuple into canonical [`JoinKeyAtom`]s.
/// Returns `None` if ANY column in `key` is `JsonValue::Null` (SQL `NULL != NULL`).
pub fn canonicalize_join_key(key: &[JsonValue]) -> Option<Vec<JoinKeyAtom>> {
    let mut out = Vec::with_capacity(key.len());
    for v in key {
        match v {
            JsonValue::Null => return None,
            JsonValue::Bool(b) => out.push(JoinKeyAtom::Bool(*b)),
            JsonValue::Int(i) => out.push(JoinKeyAtom::Int(*i)),
            JsonValue::Float(f) => {
                if f.is_nan() {
                    out.push(JoinKeyAtom::FloatBits(f64::NAN.to_bits()));
                } else if *f == 0.0 {
                    out.push(JoinKeyAtom::Int(0));
                } else if f.is_finite()
                    && f.fract() == 0.0
                    && *f >= (i64::MIN as f64)
                    && *f < 9223372036854775808.0
                    && ((*f as i64) as f64) == *f
                {
                    out.push(JoinKeyAtom::Int(*f as i64));
                } else {
                    out.push(JoinKeyAtom::FloatBits(f.to_bits()));
                }
            }
            JsonValue::String(s) => out.push(JoinKeyAtom::Str(s.clone())),
            other => out.push(JoinKeyAtom::Complex(other.to_tagged_internal_string())),
        }
    }
    Some(out)
}

/// Encode a canonical [`JoinKeyAtom`] tuple into deterministic canonical bytes (suitable for
/// BLAKE3 partitioning and semi-join Bloom filter hashing).
pub fn encode_join_key_bytes(key: &[JoinKeyAtom], out: &mut Vec<u8>) {
    varint::encode_u64(key.len() as u64, out);
    for atom in key {
        atom.encode(out);
    }
}

/// Deterministically map a canonical join key tuple to a partition in `0..num_partitions`
/// using BLAKE3 hashing.
pub fn blake3_join_partition(key: &[JoinKeyAtom], num_partitions: usize) -> usize {
    let p = num_partitions.max(1);
    let mut buf = Vec::with_capacity(key.len().saturating_mul(16) + 8);
    encode_join_key_bytes(key, &mut buf);
    let digest = crate::crypto::blake3::hash(&buf);
    let h = u64::from_le_bytes(digest[0..8].try_into().unwrap());
    (h as usize) % p
}

struct JoinPartitionReader {
    reader: BufReader<File>,
    file_tag: String,
    key_ring: Option<KeyRing>,
    frame_idx: u64,
    pending_buf: Vec<u8>,
    pending_pos: usize,
    pending_rem: usize,
}

impl JoinPartitionReader {
    fn open(path: &Path, key_ring: Option<KeyRing>) -> Result<Self> {
        let file_tag = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("join_part")
            .to_string();
        Ok(Self {
            reader: BufReader::with_capacity(64 * 1024, File::open(path)?),
            file_tag,
            key_ring,
            frame_idx: 0,
            pending_buf: Vec::new(),
            pending_pos: 0,
            pending_rem: 0,
        })
    }

    fn next_entry(&mut self) -> Result<Option<(Vec<JoinKeyAtom>, Vec<JsonValue>)>> {
        while self.pending_rem == 0 {
            let aad = format!("spill:{}:frame:{}", self.file_tag, self.frame_idx);
            let Some(frame) =
                read_spill_frame(&mut self.reader, self.key_ring.as_ref(), aad.as_bytes())?
            else {
                return Ok(None);
            };
            self.frame_idx = self.frame_idx.saturating_add(1);
            let mut pos = 0usize;
            let count = varint::decode_u64(&frame, &mut pos)? as usize;
            if count > MAX_SPILL_VEC_LEN {
                return Err(DbError::Corruption(format!(
                    "spill join frame row count {count} exceeds max {MAX_SPILL_VEC_LEN}"
                )));
            }
            self.pending_buf = frame;
            self.pending_pos = pos;
            self.pending_rem = count;
        }
        let klen = varint::decode_u64(&self.pending_buf, &mut self.pending_pos)? as usize;
        if klen > MAX_SPILL_VEC_LEN
            || klen > self.pending_buf.len().saturating_sub(self.pending_pos)
        {
            return Err(DbError::Corruption(format!(
                "spill join key length {klen} exceeds safe bounds"
            )));
        }
        let mut key = Vec::with_capacity(klen);
        for _ in 0..klen {
            key.push(JoinKeyAtom::decode(&self.pending_buf, &mut self.pending_pos)?);
        }
        let rlen = varint::decode_u64(&self.pending_buf, &mut self.pending_pos)? as usize;
        if rlen > MAX_SPILL_VEC_LEN
            || rlen > self.pending_buf.len().saturating_sub(self.pending_pos)
        {
            return Err(DbError::Corruption(format!(
                "spill join row length {rlen} exceeds safe bounds"
            )));
        }
        let mut row = Vec::with_capacity(rlen);
        for _ in 0..rlen {
            row.push(decode_json_val(&self.pending_buf, &mut self.pending_pos)?);
        }
        self.pending_rem -= 1;
        Ok(Some((key, row)))
    }
}

struct JoinNullRowReader {
    reader: BufReader<File>,
    file_tag: String,
    key_ring: Option<KeyRing>,
    frame_idx: u64,
    pending_buf: Vec<u8>,
    pending_pos: usize,
    pending_rem: usize,
}

impl JoinNullRowReader {
    fn open(path: &Path, key_ring: Option<KeyRing>) -> Result<Self> {
        let file_tag = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("join_null")
            .to_string();
        Ok(Self {
            reader: BufReader::with_capacity(64 * 1024, File::open(path)?),
            file_tag,
            key_ring,
            frame_idx: 0,
            pending_buf: Vec::new(),
            pending_pos: 0,
            pending_rem: 0,
        })
    }

    fn next_row(&mut self) -> Result<Option<Vec<JsonValue>>> {
        while self.pending_rem == 0 {
            let aad = format!("spill:{}:frame:{}", self.file_tag, self.frame_idx);
            let Some(frame) =
                read_spill_frame(&mut self.reader, self.key_ring.as_ref(), aad.as_bytes())?
            else {
                return Ok(None);
            };
            self.frame_idx = self.frame_idx.saturating_add(1);
            let mut pos = 0usize;
            let count = varint::decode_u64(&frame, &mut pos)? as usize;
            if count > MAX_SPILL_VEC_LEN {
                return Err(DbError::Corruption(format!(
                    "spill join null-frame row count {count} exceeds max {MAX_SPILL_VEC_LEN}"
                )));
            }
            self.pending_buf = frame;
            self.pending_pos = pos;
            self.pending_rem = count;
        }
        let rlen = varint::decode_u64(&self.pending_buf, &mut self.pending_pos)? as usize;
        if rlen > MAX_SPILL_VEC_LEN
            || rlen > self.pending_buf.len().saturating_sub(self.pending_pos)
        {
            return Err(DbError::Corruption(format!(
                "spill join null-row length {rlen} exceeds safe bounds"
            )));
        }
        let mut row = Vec::with_capacity(rlen);
        for _ in 0..rlen {
            row.push(decode_json_val(&self.pending_buf, &mut self.pending_pos)?);
        }
        self.pending_rem -= 1;
        Ok(Some(row))
    }
}

/// Adaptive hybrid out-of-core Grace-hash equi-join operator (`INNER`, `LEFT`, `RIGHT`, `FULL`,
/// `SEMI`, `ANTI`) over arbitrary multi-column `Vec<JsonValue>` keys.
///
/// - **Zero-overhead in-memory mode:** When the build side stays within `memory_budget_bytes`,
///   executes completely in RAM with zero disk I/O and zero temp-dir creation.
/// - **Grace-hash spill mode:** The moment build-side bytes exceed `memory_budget_bytes`,
///   transitions automatically to `P` (default `32`) BLAKE3-hashed partitions written as
///   LZ4-compressed, CRC32C-verified, and optionally KMS-AEAD-encrypted (`SPL1`) partition files
///   under RAII [`SpillDir`]. During `finish*()`, loads one build partition at a time into RAM
///   (`O(N / P)` working set) and streams the matching probe partition row-by-row.
pub struct ExternalGraceHashJoin {
    spill_dir: SpillDir,
    join_type: GraceJoinType,
    num_partitions: usize,
    memory_budget_bytes: usize,
    spilled: bool,
    spilled_bytes: u64,
    build_rows_total: u64,
    probe_rows_total: u64,
    build_width: Option<usize>,
    probe_width: Option<usize>,
    // In-memory staging (used until build side crosses `memory_budget_bytes`).
    build_in_mem: Vec<(Vec<JoinKeyAtom>, Vec<JsonValue>)>,
    probe_in_mem: Vec<(Vec<JoinKeyAtom>, Vec<JsonValue>)>,
    null_build_in_mem: Vec<Vec<JsonValue>>,
    null_probe_in_mem: Vec<Vec<JsonValue>>,
    build_in_mem_bytes: usize,
    probe_in_mem_bytes: usize,
    // Grace-hash partitioned disk spill state (allocated lazily only if `spilled == true`).
    build_part_bufs: Vec<Vec<(Vec<JoinKeyAtom>, Vec<JsonValue>)>>,
    build_part_buf_bytes: usize,
    build_part_paths: Vec<Option<PathBuf>>,
    build_part_frame_counts: Vec<u64>,
    probe_part_bufs: Vec<Vec<(Vec<JoinKeyAtom>, Vec<JsonValue>)>>,
    probe_part_buf_bytes: usize,
    probe_part_paths: Vec<Option<PathBuf>>,
    probe_part_frame_counts: Vec<u64>,
    null_build_buf: Vec<Vec<JsonValue>>,
    null_build_buf_bytes: usize,
    null_build_path: Option<PathBuf>,
    null_build_frame_count: u64,
    null_probe_buf: Vec<Vec<JsonValue>>,
    null_probe_buf_bytes: usize,
    null_probe_path: Option<PathBuf>,
    null_probe_frame_count: u64,
}

impl ExternalGraceHashJoin {
    pub fn new(base_dir: &Path, join_type: GraceJoinType, memory_budget_bytes: usize) -> Self {
        Self::with_partitions(
            base_dir,
            join_type,
            memory_budget_bytes,
            DEFAULT_GRACE_JOIN_PARTITIONS,
        )
    }

    pub fn with_partitions(
        base_dir: &Path,
        join_type: GraceJoinType,
        memory_budget_bytes: usize,
        num_partitions: usize,
    ) -> Self {
        let p = num_partitions.clamp(2, MAX_GRACE_JOIN_PARTITIONS);
        Self {
            spill_dir: SpillDir::new(base_dir),
            join_type,
            num_partitions: p,
            memory_budget_bytes: memory_budget_bytes.max(512),
            spilled: false,
            spilled_bytes: 0,
            build_rows_total: 0,
            probe_rows_total: 0,
            build_width: None,
            probe_width: None,
            build_in_mem: Vec::new(),
            probe_in_mem: Vec::new(),
            null_build_in_mem: Vec::new(),
            null_probe_in_mem: Vec::new(),
            build_in_mem_bytes: 0,
            probe_in_mem_bytes: 0,
            build_part_bufs: Vec::new(),
            build_part_buf_bytes: 0,
            build_part_paths: Vec::new(),
            build_part_frame_counts: Vec::new(),
            probe_part_bufs: Vec::new(),
            probe_part_buf_bytes: 0,
            probe_part_paths: Vec::new(),
            probe_part_frame_counts: Vec::new(),
            null_build_buf: Vec::new(),
            null_build_buf_bytes: 0,
            null_build_path: None,
            null_build_frame_count: 0,
            null_probe_buf: Vec::new(),
            null_probe_buf_bytes: 0,
            null_probe_path: None,
            null_probe_frame_count: 0,
        }
    }

    /// Attach an optional KMS [`KeyRing`] so spilled join partition files are AEAD-encrypted.
    pub fn with_key_ring(mut self, key_ring: Option<KeyRing>) -> Self {
        self.spill_dir = self.spill_dir.with_key_ring(key_ring);
        self
    }

    /// Explicitly specify expected probe (left) and build (right) column counts for outer-join
    /// NULL padding even when one side receives zero rows.
    pub fn with_widths(mut self, probe_width: usize, build_width: usize) -> Self {
        self.probe_width = Some(probe_width);
        self.build_width = Some(build_width);
        self
    }

    #[inline]
    pub fn spilled(&self) -> bool {
        self.spilled
    }

    #[inline]
    pub fn partitions(&self) -> usize {
        self.num_partitions
    }

    #[inline]
    pub fn spilled_bytes(&self) -> u64 {
        self.spilled_bytes
    }

    pub fn spill_dir_path(&self) -> &Path {
        self.spill_dir.path()
    }

    pub fn metrics(&self) -> GraceHashJoinMetrics {
        GraceHashJoinMetrics {
            spilled: self.spilled,
            partitions: self.num_partitions,
            spilled_bytes: self.spilled_bytes,
            build_rows: self.build_rows_total,
            probe_rows: self.probe_rows_total,
            output_rows: 0,
        }
    }

    #[inline]
    fn spill_flush_watermark(&self) -> usize {
        (self.memory_budget_bytes / 2).clamp(2048, 4 * 1024 * 1024)
    }

    #[inline]
    fn estimate_entry_bytes(key: &[JoinKeyAtom], row: &[JsonValue]) -> usize {
        64 + key.iter().map(JoinKeyAtom::est_bytes).sum::<usize>()
            + row.iter().map(estimate_json_bytes).sum::<usize>()
    }

    #[inline]
    fn estimate_row_bytes(row: &[JsonValue]) -> usize {
        32 + row.iter().map(estimate_json_bytes).sum::<usize>()
    }

    /// Ingest a build-side (right-side) row with its arbitrary multi-column join key.
    pub fn push_build(&mut self, join_key: Vec<JsonValue>, row: Vec<JsonValue>) -> Result<()> {
        if self.build_width.is_none() {
            self.build_width = Some(row.len());
        }
        self.build_rows_total = self.build_rows_total.saturating_add(1);
        let keep_null_build = matches!(self.join_type, GraceJoinType::Right | GraceJoinType::Full);
        let Some(canon_key) = canonicalize_join_key(&join_key) else {
            if !keep_null_build {
                return Ok(());
            }
            let est = Self::estimate_row_bytes(&row);
            if !self.spilled {
                self.null_build_in_mem.push(row);
                self.build_in_mem_bytes = self.build_in_mem_bytes.saturating_add(est);
                if self.build_in_mem_bytes > self.memory_budget_bytes {
                    self.transition_to_spilled()?;
                }
            } else {
                self.null_build_buf.push(row);
                self.null_build_buf_bytes = self.null_build_buf_bytes.saturating_add(est);
                if self.null_build_buf_bytes >= self.spill_flush_watermark() {
                    self.flush_null_build_buf()?;
                }
            }
            return Ok(());
        };

        let est = Self::estimate_entry_bytes(&canon_key, &row);
        if !self.spilled {
            self.build_in_mem.push((canon_key, row));
            self.build_in_mem_bytes = self.build_in_mem_bytes.saturating_add(est);
            if self.build_in_mem_bytes > self.memory_budget_bytes {
                self.transition_to_spilled()?;
            }
        } else {
            let pid = blake3_join_partition(&canon_key, self.num_partitions);
            self.build_part_bufs[pid].push((canon_key, row));
            self.build_part_buf_bytes = self.build_part_buf_bytes.saturating_add(est);
            if self.build_part_buf_bytes >= self.spill_flush_watermark() {
                self.flush_build_part_bufs(false)?;
            }
        }
        Ok(())
    }

    /// Ingest a probe-side (left-side) row with its arbitrary multi-column join key.
    pub fn push_probe(&mut self, join_key: Vec<JsonValue>, row: Vec<JsonValue>) -> Result<()> {
        if self.probe_width.is_none() {
            self.probe_width = Some(row.len());
        }
        self.probe_rows_total = self.probe_rows_total.saturating_add(1);
        let keep_null_probe = matches!(
            self.join_type,
            GraceJoinType::Left | GraceJoinType::Full | GraceJoinType::Anti
        );
        let Some(canon_key) = canonicalize_join_key(&join_key) else {
            if !keep_null_probe {
                return Ok(());
            }
            let est = Self::estimate_row_bytes(&row);
            if !self.spilled {
                self.null_probe_in_mem.push(row);
                self.probe_in_mem_bytes = self.probe_in_mem_bytes.saturating_add(est);
                if self
                    .build_in_mem_bytes
                    .saturating_add(self.probe_in_mem_bytes)
                    > self.memory_budget_bytes
                {
                    self.transition_to_spilled()?;
                }
            } else {
                self.null_probe_buf.push(row);
                self.null_probe_buf_bytes = self.null_probe_buf_bytes.saturating_add(est);
                if self.null_probe_buf_bytes >= self.spill_flush_watermark() {
                    self.flush_null_probe_buf()?;
                }
            }
            return Ok(());
        };

        let est = Self::estimate_entry_bytes(&canon_key, &row);
        if !self.spilled {
            self.probe_in_mem.push((canon_key, row));
            self.probe_in_mem_bytes = self.probe_in_mem_bytes.saturating_add(est);
            if self
                .build_in_mem_bytes
                .saturating_add(self.probe_in_mem_bytes)
                > self.memory_budget_bytes
            {
                self.transition_to_spilled()?;
            }
        } else {
            let pid = blake3_join_partition(&canon_key, self.num_partitions);
            self.probe_part_bufs[pid].push((canon_key, row));
            self.probe_part_buf_bytes = self.probe_part_buf_bytes.saturating_add(est);
            if self.probe_part_buf_bytes >= self.spill_flush_watermark() {
                self.flush_probe_part_bufs(false)?;
            }
        }
        Ok(())
    }

    fn transition_to_spilled(&mut self) -> Result<()> {
        if self.spilled {
            return Ok(());
        }
        self.spill_dir.ensure_created()?;
        let p = self.num_partitions;
        self.build_part_bufs = (0..p).map(|_| Vec::new()).collect();
        self.build_part_paths = vec![None; p];
        self.build_part_frame_counts = vec![0; p];
        self.probe_part_bufs = (0..p).map(|_| Vec::new()).collect();
        self.probe_part_paths = vec![None; p];
        self.probe_part_frame_counts = vec![0; p];
        self.spilled = true;

        let build_existing = std::mem::take(&mut self.build_in_mem);
        self.build_in_mem_bytes = 0;
        self.probe_in_mem_bytes = 0;
        for (k, r) in build_existing {
            let pid = blake3_join_partition(&k, p);
            self.build_part_bufs[pid].push((k, r));
        }
        self.flush_build_part_bufs(true)?;

        let null_b = std::mem::take(&mut self.null_build_in_mem);
        if !null_b.is_empty() {
            self.null_build_buf.extend(null_b);
            self.flush_null_build_buf()?;
        }

        let probe_existing = std::mem::take(&mut self.probe_in_mem);
        if !probe_existing.is_empty() {
            for (k, r) in probe_existing {
                let pid = blake3_join_partition(&k, p);
                self.probe_part_bufs[pid].push((k, r));
            }
            self.flush_probe_part_bufs(true)?;
        }

        let null_p = std::mem::take(&mut self.null_probe_in_mem);
        if !null_p.is_empty() {
            self.null_probe_buf.extend(null_p);
            self.flush_null_probe_buf()?;
        }
        Ok(())
    }

    fn write_keyed_partition_frames(
        dir: &Path,
        key_ring: Option<&KeyRing>,
        prefix: &str,
        pid: usize,
        items: &mut Vec<(Vec<JoinKeyAtom>, Vec<JsonValue>)>,
        path_slot: &mut Option<PathBuf>,
        frame_count: &mut u64,
    ) -> Result<u64> {
        if items.is_empty() {
            return Ok(0);
        }
        let file_name = format!("{prefix}_p{pid:03}.spill");
        let path = path_slot
            .get_or_insert_with(|| dir.join(&file_name))
            .clone();
        let f = OpenOptions::new().create(true).append(true).open(&path)?;
        let mut w = BufWriter::with_capacity(32 * 1024, f);
        let mut written = 0u64;
        let mut frame = Vec::with_capacity(16 * 1024);
        let mut row_scratch = Vec::with_capacity(512);

        let mut idx = 0usize;
        while idx < items.len() {
            let chunk_start = idx;
            let mut body_bytes = Vec::with_capacity(16 * 1024);
            let mut chunk_count = 0usize;
            while idx < items.len() {
                let (k, r) = &items[idx];
                row_scratch.clear();
                varint::encode_u64(k.len() as u64, &mut row_scratch);
                for atom in k {
                    atom.encode(&mut row_scratch);
                }
                varint::encode_u64(r.len() as u64, &mut row_scratch);
                for cell in r {
                    encode_json_val(cell, &mut row_scratch);
                }
                if chunk_count > 0
                    && body_bytes.len().saturating_add(row_scratch.len())
                        > GRACE_JOIN_MAX_FRAME_RAW_BYTES
                {
                    break;
                }
                body_bytes.extend_from_slice(&row_scratch);
                chunk_count += 1;
                idx += 1;
                if chunk_count >= 512 {
                    break;
                }
            }
            debug_assert!(idx > chunk_start);
            frame.clear();
            varint::encode_u64(chunk_count as u64, &mut frame);
            frame.extend_from_slice(&body_bytes);
            let fidx = *frame_count;
            *frame_count = fidx.saturating_add(1);
            let aad = format!("spill:{file_name}:frame:{fidx}");
            written += write_spill_frame(&mut w, &frame, key_ring, aad.as_bytes())?;
        }
        w.flush()?;
        items.clear();
        Ok(written)
    }

    fn write_null_row_frames(
        dir: &Path,
        key_ring: Option<&KeyRing>,
        file_name: &str,
        items: &mut Vec<Vec<JsonValue>>,
        path_slot: &mut Option<PathBuf>,
        frame_count: &mut u64,
    ) -> Result<u64> {
        if items.is_empty() {
            return Ok(0);
        }
        let path = path_slot
            .get_or_insert_with(|| dir.join(file_name))
            .clone();
        let f = OpenOptions::new().create(true).append(true).open(&path)?;
        let mut w = BufWriter::with_capacity(32 * 1024, f);
        let mut written = 0u64;
        let mut frame = Vec::with_capacity(16 * 1024);
        let mut row_scratch = Vec::with_capacity(512);

        let mut idx = 0usize;
        while idx < items.len() {
            let mut body_bytes = Vec::with_capacity(16 * 1024);
            let mut chunk_count = 0usize;
            while idx < items.len() {
                let r = &items[idx];
                row_scratch.clear();
                varint::encode_u64(r.len() as u64, &mut row_scratch);
                for cell in r {
                    encode_json_val(cell, &mut row_scratch);
                }
                if chunk_count > 0
                    && body_bytes.len().saturating_add(row_scratch.len())
                        > GRACE_JOIN_MAX_FRAME_RAW_BYTES
                {
                    break;
                }
                body_bytes.extend_from_slice(&row_scratch);
                chunk_count += 1;
                idx += 1;
                if chunk_count >= 512 {
                    break;
                }
            }
            frame.clear();
            varint::encode_u64(chunk_count as u64, &mut frame);
            frame.extend_from_slice(&body_bytes);
            let fidx = *frame_count;
            *frame_count = fidx.saturating_add(1);
            let aad = format!("spill:{file_name}:frame:{fidx}");
            written += write_spill_frame(&mut w, &frame, key_ring, aad.as_bytes())?;
        }
        w.flush()?;
        items.clear();
        Ok(written)
    }

    fn flush_build_part_bufs(&mut self, flush_all: bool) -> Result<()> {
        let key_ring = self.spill_dir.key_ring().cloned();
        let dir = self.spill_dir.ensure_created()?.to_path_buf();
        if flush_all {
            for pid in 0..self.num_partitions {
                if !self.build_part_bufs[pid].is_empty() {
                    self.spilled_bytes += Self::write_keyed_partition_frames(
                        &dir,
                        key_ring.as_ref(),
                        "join_build",
                        pid,
                        &mut self.build_part_bufs[pid],
                        &mut self.build_part_paths[pid],
                        &mut self.build_part_frame_counts[pid],
                    )?;
                }
            }
            self.build_part_buf_bytes = 0;
        } else {
            // Flush the largest staging partition first to maximize LZ4 frame batching.
            let target = self.spill_flush_watermark() / 2;
            while self.build_part_buf_bytes > target {
                let Some((best_pid, _)) = self
                    .build_part_bufs
                    .iter()
                    .enumerate()
                    .filter(|(_, b)| !b.is_empty())
                    .max_by_key(|(_, b)| b.len())
                else {
                    self.build_part_buf_bytes = 0;
                    break;
                };
                let est: usize = self.build_part_bufs[best_pid]
                    .iter()
                    .map(|(k, r)| Self::estimate_entry_bytes(k, r))
                    .sum();
                self.spilled_bytes += Self::write_keyed_partition_frames(
                    &dir,
                    key_ring.as_ref(),
                    "join_build",
                    best_pid,
                    &mut self.build_part_bufs[best_pid],
                    &mut self.build_part_paths[best_pid],
                    &mut self.build_part_frame_counts[best_pid],
                )?;
                self.build_part_buf_bytes = self.build_part_buf_bytes.saturating_sub(est);
            }
        }
        Ok(())
    }

    fn flush_probe_part_bufs(&mut self, flush_all: bool) -> Result<()> {
        let key_ring = self.spill_dir.key_ring().cloned();
        let dir = self.spill_dir.ensure_created()?.to_path_buf();
        if flush_all {
            for pid in 0..self.num_partitions {
                if !self.probe_part_bufs[pid].is_empty() {
                    self.spilled_bytes += Self::write_keyed_partition_frames(
                        &dir,
                        key_ring.as_ref(),
                        "join_probe",
                        pid,
                        &mut self.probe_part_bufs[pid],
                        &mut self.probe_part_paths[pid],
                        &mut self.probe_part_frame_counts[pid],
                    )?;
                }
            }
            self.probe_part_buf_bytes = 0;
        } else {
            let target = self.spill_flush_watermark() / 2;
            while self.probe_part_buf_bytes > target {
                let Some((best_pid, _)) = self
                    .probe_part_bufs
                    .iter()
                    .enumerate()
                    .filter(|(_, b)| !b.is_empty())
                    .max_by_key(|(_, b)| b.len())
                else {
                    self.probe_part_buf_bytes = 0;
                    break;
                };
                let est: usize = self.probe_part_bufs[best_pid]
                    .iter()
                    .map(|(k, r)| Self::estimate_entry_bytes(k, r))
                    .sum();
                self.spilled_bytes += Self::write_keyed_partition_frames(
                    &dir,
                    key_ring.as_ref(),
                    "join_probe",
                    best_pid,
                    &mut self.probe_part_bufs[best_pid],
                    &mut self.probe_part_paths[best_pid],
                    &mut self.probe_part_frame_counts[best_pid],
                )?;
                self.probe_part_buf_bytes = self.probe_part_buf_bytes.saturating_sub(est);
            }
        }
        Ok(())
    }

    fn flush_null_build_buf(&mut self) -> Result<()> {
        if self.null_build_buf.is_empty() {
            return Ok(());
        }
        let key_ring = self.spill_dir.key_ring().cloned();
        let dir = self.spill_dir.ensure_created()?.to_path_buf();
        self.spilled_bytes += Self::write_null_row_frames(
            &dir,
            key_ring.as_ref(),
            "join_build_null.spill",
            &mut self.null_build_buf,
            &mut self.null_build_path,
            &mut self.null_build_frame_count,
        )?;
        self.null_build_buf_bytes = 0;
        Ok(())
    }

    fn flush_null_probe_buf(&mut self) -> Result<()> {
        if self.null_probe_buf.is_empty() {
            return Ok(());
        }
        let key_ring = self.spill_dir.key_ring().cloned();
        let dir = self.spill_dir.ensure_created()?.to_path_buf();
        self.spilled_bytes += Self::write_null_row_frames(
            &dir,
            key_ring.as_ref(),
            "join_probe_null.spill",
            &mut self.null_probe_buf,
            &mut self.null_probe_path,
            &mut self.null_probe_frame_count,
        )?;
        self.null_probe_buf_bytes = 0;
        Ok(())
    }

    /// Execute the join and stream every output `(Option<&[JsonValue]>, Option<&[JsonValue]>)`
    /// pair into `on_match`, applying an optional residual `predicate(probe_row, build_row)`.
    ///
    /// - `(Some(probe), Some(build))` -> matched pair (`Inner`, `Left`, `Right`, `Full`)
    /// - `(Some(probe), None)` -> unmatched probe row (`Left`, `Full`, `Anti`) or matched probe row (`Semi`)
    /// - `(None, Some(build))` -> unmatched build row (`Right`, `Full`)
    pub fn finish_each_filtered<P, F>(
        mut self,
        mut predicate: P,
        mut on_match: F,
    ) -> Result<GraceHashJoinMetrics>
    where
        P: FnMut(&[JsonValue], &[JsonValue]) -> bool,
        F: FnMut(Option<&[JsonValue]>, Option<&[JsonValue]>) -> Result<()>,
    {
        let join_type = self.join_type;
        let track_build_matched = matches!(join_type, GraceJoinType::Right | GraceJoinType::Full);
        let emit_unmatched_probe = matches!(
            join_type,
            GraceJoinType::Left | GraceJoinType::Full | GraceJoinType::Anti
        );
        let mut output_rows = 0u64;

        let probe_against_partition =
            |build_rows: &[Vec<JsonValue>],
             build_index: &HashMap<Vec<JoinKeyAtom>, Vec<usize>>,
             probe_key: &[JoinKeyAtom],
             probe_row: &[JsonValue],
             build_matched: &mut [bool],
             predicate: &mut P,
             on_match: &mut F,
             output_rows: &mut u64|
             -> Result<()> {
                let mut any_match = false;
                if let Some(indices) = build_index.get(probe_key) {
                    match join_type {
                        GraceJoinType::Semi => {
                            for &bi in indices {
                                if predicate(probe_row, &build_rows[bi]) {
                                    any_match = true;
                                    break;
                                }
                            }
                            if any_match {
                                on_match(Some(probe_row), None)?;
                                *output_rows = output_rows.saturating_add(1);
                            }
                        }
                        GraceJoinType::Anti => {
                            for &bi in indices {
                                if predicate(probe_row, &build_rows[bi]) {
                                    any_match = true;
                                    break;
                                }
                            }
                        }
                        GraceJoinType::Inner
                        | GraceJoinType::Left
                        | GraceJoinType::Right
                        | GraceJoinType::Full => {
                            for &bi in indices {
                                if predicate(probe_row, &build_rows[bi]) {
                                    any_match = true;
                                    if track_build_matched {
                                        build_matched[bi] = true;
                                    }
                                    on_match(Some(probe_row), Some(&build_rows[bi]))?;
                                    *output_rows = output_rows.saturating_add(1);
                                }
                            }
                        }
                    }
                }
                if !any_match && emit_unmatched_probe {
                    on_match(Some(probe_row), None)?;
                    *output_rows = output_rows.saturating_add(1);
                }
                Ok(())
            };

        if !self.spilled {
            // Fast in-memory execution path (zero disk I/O!).
            let build_entries = std::mem::take(&mut self.build_in_mem);
            let mut build_rows: Vec<Vec<JsonValue>> = Vec::with_capacity(build_entries.len());
            let mut build_index: HashMap<Vec<JoinKeyAtom>, Vec<usize>> =
                HashMap::with_capacity(build_entries.len());
            for (k, row) in build_entries {
                let idx = build_rows.len();
                build_rows.push(row);
                build_index.entry(k).or_default().push(idx);
            }
            let mut build_matched = if track_build_matched {
                vec![false; build_rows.len()]
            } else {
                Vec::new()
            };
            let probe_entries = std::mem::take(&mut self.probe_in_mem);
            for (pkey, prow) in probe_entries {
                probe_against_partition(
                    &build_rows,
                    &build_index,
                    &pkey,
                    &prow,
                    &mut build_matched,
                    &mut predicate,
                    &mut on_match,
                    &mut output_rows,
                )?;
            }
            if track_build_matched {
                for (bi, brow) in build_rows.iter().enumerate() {
                    if !build_matched[bi] {
                        on_match(None, Some(brow))?;
                        output_rows = output_rows.saturating_add(1);
                    }
                }
            }
            if emit_unmatched_probe {
                for prow in std::mem::take(&mut self.null_probe_in_mem) {
                    on_match(Some(&prow), None)?;
                    output_rows = output_rows.saturating_add(1);
                }
            }
            if track_build_matched {
                for brow in std::mem::take(&mut self.null_build_in_mem) {
                    on_match(None, Some(&brow))?;
                    output_rows = output_rows.saturating_add(1);
                }
            }
            return Ok(GraceHashJoinMetrics {
                spilled: false,
                partitions: self.num_partitions,
                spilled_bytes: 0,
                build_rows: self.build_rows_total,
                probe_rows: self.probe_rows_total,
                output_rows,
            });
        }

        // Spilled Grace-Hash phase 2: flush remaining staging buffers, reclaim RAM,
        // then join one BLAKE3 partition at a time (`O(N / P)` memory).
        self.flush_build_part_bufs(true)?;
        self.flush_probe_part_bufs(true)?;
        self.flush_null_build_buf()?;
        self.flush_null_probe_buf()?;
        self.build_part_bufs = Vec::new();
        self.probe_part_bufs = Vec::new();
        self.null_build_buf = Vec::new();
        self.null_probe_buf = Vec::new();

        let key_ring = self.spill_dir.key_ring().cloned();
        for pid in 0..self.num_partitions {
            let b_path = self.build_part_paths[pid].as_deref();
            let p_path = self.probe_part_paths[pid].as_deref();
            match (b_path, p_path) {
                (None, None) => continue,
                (None, Some(pp)) => {
                    if emit_unmatched_probe {
                        let mut prdr = JoinPartitionReader::open(pp, key_ring.clone())?;
                        while let Some((_, prow)) = prdr.next_entry()? {
                            on_match(Some(&prow), None)?;
                            output_rows = output_rows.saturating_add(1);
                        }
                    }
                }
                (Some(bp), None) => {
                    if track_build_matched {
                        let mut brdr = JoinPartitionReader::open(bp, key_ring.clone())?;
                        while let Some((_, brow)) = brdr.next_entry()? {
                            on_match(None, Some(&brow))?;
                            output_rows = output_rows.saturating_add(1);
                        }
                    }
                }
                (Some(bp), Some(pp)) => {
                    // Load ONLY this single build partition into bounded RAM.
                    let mut brdr = JoinPartitionReader::open(bp, key_ring.clone())?;
                    let mut build_rows: Vec<Vec<JsonValue>> = Vec::new();
                    let mut build_index: HashMap<Vec<JoinKeyAtom>, Vec<usize>> = HashMap::new();
                    while let Some((bkey, brow)) = brdr.next_entry()? {
                        let idx = build_rows.len();
                        build_rows.push(brow);
                        build_index.entry(bkey).or_default().push(idx);
                    }
                    drop(brdr);

                    let mut build_matched = if track_build_matched {
                        vec![false; build_rows.len()]
                    } else {
                        Vec::new()
                    };

                    // Stream matching probe partition row-by-row.
                    let mut prdr = JoinPartitionReader::open(pp, key_ring.clone())?;
                    while let Some((pkey, prow)) = prdr.next_entry()? {
                        probe_against_partition(
                            &build_rows,
                            &build_index,
                            &pkey,
                            &prow,
                            &mut build_matched,
                            &mut predicate,
                            &mut on_match,
                            &mut output_rows,
                        )?;
                    }
                    drop(prdr);

                    if track_build_matched {
                        for (bi, brow) in build_rows.iter().enumerate() {
                            if !build_matched[bi] {
                                on_match(None, Some(brow))?;
                                output_rows = output_rows.saturating_add(1);
                            }
                        }
                    }
                }
            }
        }

        if emit_unmatched_probe && let Some(ref pnull) = self.null_probe_path {
            let mut rdr = JoinNullRowReader::open(pnull, key_ring.clone())?;
            while let Some(prow) = rdr.next_row()? {
                on_match(Some(&prow), None)?;
                output_rows = output_rows.saturating_add(1);
            }
        }
        if track_build_matched && let Some(ref bnull) = self.null_build_path {
            let mut rdr = JoinNullRowReader::open(bnull, key_ring.clone())?;
            while let Some(brow) = rdr.next_row()? {
                on_match(None, Some(&brow))?;
                output_rows = output_rows.saturating_add(1);
            }
        }

        Ok(GraceHashJoinMetrics {
            spilled: true,
            partitions: self.num_partitions,
            spilled_bytes: self.spilled_bytes,
            build_rows: self.build_rows_total,
            probe_rows: self.probe_rows_total,
            output_rows,
        })
    }

    /// Execute the join and stream every output `(Option<&[JsonValue]>, Option<&[JsonValue]>)`
    /// pair into `on_match`.
    pub fn finish_each<F>(self, on_match: F) -> Result<GraceHashJoinMetrics>
    where
        F: FnMut(Option<&[JsonValue]>, Option<&[JsonValue]>) -> Result<()>,
    {
        self.finish_each_filtered(|_, _| true, on_match)
    }

    /// Execute the join and materialize concatenated output rows together with execution metrics.
    ///
    /// - `Inner`/`Left`/`Right`/`Full`: `[probe_cols..., build_cols...]` (NULL-padded on unmatched side).
    /// - `Semi`/`Anti`: `[probe_cols...]` (each matching/unmatched probe row emitted once).
    pub fn finish_with_metrics(self) -> Result<(Vec<Vec<JsonValue>>, GraceHashJoinMetrics)> {
        let join_type = self.join_type;
        let probe_w = self.probe_width.unwrap_or(0);
        let build_w = self.build_width.unwrap_or(0);
        let mut out: Vec<Vec<JsonValue>> = Vec::new();
        let metrics = self.finish_each(|probe_opt, build_opt| {
            match join_type {
                GraceJoinType::Semi | GraceJoinType::Anti => {
                    if let Some(p) = probe_opt {
                        let mut row = p.to_vec();
                        if row.len() < probe_w {
                            row.resize(probe_w, JsonValue::Null);
                        }
                        out.push(row);
                    }
                }
                GraceJoinType::Inner
                | GraceJoinType::Left
                | GraceJoinType::Right
                | GraceJoinType::Full => {
                    let mut combined = Vec::with_capacity(probe_w + build_w);
                    match probe_opt {
                        Some(p) => {
                            combined.extend_from_slice(p);
                            if p.len() < probe_w {
                                combined.resize(probe_w, JsonValue::Null);
                            }
                        }
                        None => combined.resize(probe_w, JsonValue::Null),
                    }
                    match build_opt {
                        Some(b) => {
                            combined.extend_from_slice(b);
                            if b.len() < build_w {
                                combined.resize(probe_w + build_w, JsonValue::Null);
                            }
                        }
                        None => combined.resize(probe_w + build_w, JsonValue::Null),
                    }
                    out.push(combined);
                }
            }
            Ok(())
        })?;
        Ok((out, metrics))
    }

    /// Execute the join and materialize all output rows.
    pub fn finish(self) -> Result<Vec<Vec<JsonValue>>> {
        self.finish_with_metrics().map(|(rows, _)| rows)
    }
}

// ---------------------------------------------------------------------------
// 4. Tagged KMS-Encrypted NVMe Spill Framing (`TSGB01` / `TSMS01`) & Secure RAII Guard
// ---------------------------------------------------------------------------

/// Overwrite a temporary spill file with zeros, truncate to 0, and unlink it.
///
/// Best-effort on `Drop` so cleanup never panics even if the file was already removed.
fn secure_zeroize_and_unlink(path: &Path) {
    if let Ok(meta) = fs::metadata(path)
        && meta.is_file()
    {
        let file_len = meta.len();
        if file_len > 0
            && let Ok(mut f) = OpenOptions::new().write(true).open(path)
        {
            let zeros = [0u8; 64 * 1024];
            let mut rem = file_len;
            while rem > 0 {
                let n = (rem as usize).min(zeros.len());
                if f.write_all(&zeros[..n]).is_err() {
                    break;
                }
                rem -= n as u64;
            }
            let _ = f.set_len(0);
        }
    }
    let _ = fs::remove_file(path);
}

fn secure_remove_spill_tree(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        let _ = fs::remove_dir_all(dir);
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            secure_remove_spill_tree(&p);
        } else {
            secure_zeroize_and_unlink(&p);
        }
    }
    let _ = fs::remove_dir_all(dir);
}

/// Per-operator temporary spill directory with unique query ID, KMS [`KeyRing`] TDE support,
/// and secure zeroize-and-unlink RAII cleanup on `Drop` (even on error or panic!).
struct SecureSpillDir {
    path: PathBuf,
    created: bool,
    query_id: u64,
    key_ring: Option<KeyRing>,
}

impl SecureSpillDir {
    fn new(base_dir: &Path, tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let pid = std::process::id();
        let ts = now_unix_nanos();
        let path = base_dir
            .join(".spill")
            .join(format!("q_{tag}_{pid}_{seq}_{ts}"));
        Self {
            path,
            created: false,
            query_id: seq,
            key_ring: None,
        }
    }

    fn with_key_ring(mut self, key_ring: Option<KeyRing>) -> Self {
        self.key_ring = key_ring;
        self
    }

    fn ensure_created(&mut self) -> Result<&Path> {
        if !self.created {
            fs::create_dir_all(&self.path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Some(parent) = self.path.parent() {
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                }
                let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o700));
            }
            self.created = true;
        }
        Ok(&self.path)
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn key_ring(&self) -> Option<&KeyRing> {
        self.key_ring.as_ref()
    }

    fn query_id(&self) -> u64 {
        self.query_id
    }
}

impl Drop for SecureSpillDir {
    fn drop(&mut self) {
        if self.created || self.path.exists() {
            secure_remove_spill_tree(&self.path);
        }
    }
}

fn write_tagged_spill_frame<W: Write>(
    w: &mut W,
    magic: &[u8; 6],
    raw_payload: &[u8],
    key_ring: Option<&KeyRing>,
    aad: &[u8],
) -> Result<u64> {
    if raw_payload.len() > MAX_SPILL_FRAME_BYTES {
        return Err(DbError::Storage(format!(
            "spill frame payload {} exceeds max {MAX_SPILL_FRAME_BYTES}",
            raw_payload.len()
        )));
    }
    let mut comp = lz4::compress(raw_payload);
    let (flags, stored) = if let Some(kr) = key_ring {
        let sealed = kr.encrypt(aad, &comp)?;
        zeroize_bytes(&mut comp);
        (TAGGED_FLAG_ENCRYPTED | TAGGED_FLAG_LZ4, sealed)
    } else {
        (TAGGED_FLAG_LZ4, comp)
    };
    if stored.is_empty() || stored.len() > MAX_SPILL_FRAME_BYTES {
        return Err(DbError::Storage(format!(
            "encoded spill frame {} exceeds valid range 1..={MAX_SPILL_FRAME_BYTES}",
            stored.len()
        )));
    }
    let len_u32 = u32::try_from(stored.len())
        .map_err(|_| DbError::Storage("spill frame exceeds u32::MAX".into()))?;
    let mut hdr = [0u8; TAGGED_FRAME_HEADER_LEN];
    hdr[0..6].copy_from_slice(magic);
    hdr[6] = flags;
    hdr[7..11].copy_from_slice(&len_u32.to_le_bytes());
    let crc = crc32c_append(crc32c(&hdr[0..11]), &stored);
    hdr[11..15].copy_from_slice(&crc.to_le_bytes());
    w.write_all(&hdr)?;
    w.write_all(&stored)?;
    Ok((TAGGED_FRAME_HEADER_LEN + stored.len()) as u64)
}

fn read_tagged_spill_frame<R: Read>(
    r: &mut R,
    expected_magic: &[u8; 6],
    key_ring: Option<&KeyRing>,
    aad: &[u8],
) -> Result<Option<Vec<u8>>> {
    let mut hdr = [0u8; TAGGED_FRAME_HEADER_LEN];
    let mut read_so_far = 0usize;
    while read_so_far < TAGGED_FRAME_HEADER_LEN {
        match r.read(&mut hdr[read_so_far..]) {
            Ok(0) => {
                if read_so_far == 0 {
                    return Ok(None);
                }
                return Err(DbError::Corruption(
                    "truncated tagged spill frame header".into(),
                ));
            }
            Ok(n) => read_so_far += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(DbError::Io(e)),
        }
    }
    if &hdr[0..6] != expected_magic {
        return Err(DbError::Corruption(format!(
            "invalid spill frame magic (expected {:?}, got {:?})",
            std::str::from_utf8(expected_magic).unwrap_or("?"),
            &hdr[0..6]
        )));
    }
    let flags = hdr[6];
    let stored_len = u32::from_le_bytes(hdr[7..11].try_into().unwrap()) as usize;
    if stored_len == 0 || stored_len > MAX_SPILL_FRAME_BYTES {
        return Err(DbError::Corruption(format!(
            "invalid tagged spill frame length {stored_len} (must be 1..={MAX_SPILL_FRAME_BYTES})"
        )));
    }
    let stored_crc = u32::from_le_bytes(hdr[11..15].try_into().unwrap());
    let mut stored = vec![0u8; stored_len];
    r.read_exact(&mut stored).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            DbError::Corruption("truncated tagged spill frame payload".into())
        } else {
            DbError::Io(e)
        }
    })?;
    let actual_crc = crc32c_append(crc32c(&hdr[0..11]), &stored);
    if actual_crc != stored_crc {
        return Err(DbError::Corruption(format!(
            "CRC32C mismatch in {} spill frame (expected {stored_crc:#010x}, got {actual_crc:#010x})",
            std::str::from_utf8(expected_magic).unwrap_or("spill")
        )));
    }

    let is_enc = (flags & TAGGED_FLAG_ENCRYPTED) != 0;
    let is_lz4 = (flags & TAGGED_FLAG_LZ4) != 0;
    let mut plain = if is_enc {
        let kr = key_ring.ok_or_else(|| {
            DbError::Corruption(
                "encrypted spill frame rejected: no KMS KeyRing configured".into(),
            )
        })?;
        kr.decrypt(aad, &stored)?
    } else if key_ring.is_some() {
        return Err(DbError::Corruption(
            "plaintext spill frame rejected while KMS TDE KeyRing is active".into(),
        ));
    } else {
        stored
    };

    if is_lz4 {
        let out = lz4::decompress_bounded(&plain, MAX_SPILL_FRAME_BYTES)?;
        if is_enc {
            zeroize_bytes(&mut plain);
        }
        Ok(Some(out))
    } else {
        Ok(Some(plain))
    }
}

// ---------------------------------------------------------------------------
// 5. Out-of-Core KMS-Encrypted `ExternalMergeSort` (`ORDER BY` + Top-K)
// ---------------------------------------------------------------------------

/// Multi-key sort specification for [`ExternalMergeSort`] over arbitrary `Vec<JsonValue>` rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SortSpec {
    /// Column index into each input row (`Vec<JsonValue>`).
    pub col_idx: usize,
    /// `true` for descending (`DESC`), `false` for ascending (`ASC`).
    pub desc: bool,
    /// `true` for `NULLS FIRST`, `false` for `NULLS LAST`.
    pub nulls_first: bool,
}

impl SortSpec {
    #[inline]
    pub fn asc(col_idx: usize) -> Self {
        Self {
            col_idx,
            desc: false,
            nulls_first: false,
        }
    }

    #[inline]
    pub fn desc(col_idx: usize) -> Self {
        Self {
            col_idx,
            desc: true,
            nulls_first: false,
        }
    }

    #[inline]
    pub fn with_nulls_first(mut self, nulls_first: bool) -> Self {
        self.nulls_first = nulls_first;
        self
    }
}

/// Compare two tabular rows under multi-key [`SortSpec`]s (`ASC`/`DESC`, `NULLS FIRST`/`LAST`,
/// exact 64-bit numeric & string ordering).
#[inline]
pub fn cmp_rows_by_sort_specs(a: &[JsonValue], b: &[JsonValue], specs: &[SortSpec]) -> Ordering {
    for spec in specs {
        let va = a.get(spec.col_idx).unwrap_or(&JsonValue::Null);
        let vb = b.get(spec.col_idx).unwrap_or(&JsonValue::Null);
        let o = cmp_json_spill(
            va,
            vb,
            SpillSortSpec {
                desc: spec.desc,
                nulls_first: spec.nulls_first,
            },
        );
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

/// Telemetry reported by [`ExternalMergeSort`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MergeSortStats {
    pub spilled_runs: usize,
    pub spilled_bytes: u64,
    pub peak_ram_bytes: usize,
    pub total_input_rows: u64,
    pub output_rows: u64,
    pub used_top_k_heap: bool,
}

struct MergeSortRow {
    seq: u64,
    est_bytes: usize,
    row: Vec<JsonValue>,
}

#[inline]
fn cmp_merge_sort_row(a: &MergeSortRow, b: &MergeSortRow, specs: &[SortSpec]) -> Ordering {
    cmp_rows_by_sort_specs(&a.row, &b.row, specs).then_with(|| a.seq.cmp(&b.seq))
}

fn max_heap_sift_up(heap: &mut [MergeSortRow], mut idx: usize, specs: &[SortSpec]) {
    while idx > 0 {
        let parent = (idx - 1) / 2;
        if cmp_merge_sort_row(&heap[idx], &heap[parent], specs) == Ordering::Greater {
            heap.swap(idx, parent);
            idx = parent;
        } else {
            break;
        }
    }
}

fn max_heap_sift_down(heap: &mut [MergeSortRow], mut idx: usize, specs: &[SortSpec]) {
    let len = heap.len();
    loop {
        let left = idx * 2 + 1;
        if left >= len {
            break;
        }
        let right = left + 1;
        let mut largest = left;
        if right < len
            && cmp_merge_sort_row(&heap[right], &heap[left], specs) == Ordering::Greater
        {
            largest = right;
        }
        if cmp_merge_sort_row(&heap[largest], &heap[idx], specs) == Ordering::Greater {
            heap.swap(idx, largest);
            idx = largest;
        } else {
            break;
        }
    }
}

struct TsmsRunReader {
    reader: BufReader<File>,
    query_id: u64,
    pass_idx: u32,
    run_id: usize,
    key_ring: Option<KeyRing>,
    frame_idx: u64,
    pending_buf: Vec<u8>,
    pending_pos: usize,
    pending_rem: usize,
}

impl TsmsRunReader {
    fn open(
        path: &Path,
        query_id: u64,
        pass_idx: u32,
        run_id: usize,
        buf_cap: usize,
        key_ring: Option<KeyRing>,
    ) -> Result<Self> {
        Ok(Self {
            reader: BufReader::with_capacity(buf_cap.clamp(4096, 64 * 1024), File::open(path)?),
            query_id,
            pass_idx,
            run_id,
            key_ring,
            frame_idx: 0,
            pending_buf: Vec::new(),
            pending_pos: 0,
            pending_rem: 0,
        })
    }

    fn next_row(&mut self) -> Result<Option<MergeSortRow>> {
        while self.pending_rem == 0 {
            let aad = format!(
                "TSMS01:q={}:p={}:r={}:f={}",
                self.query_id, self.pass_idx, self.run_id, self.frame_idx
            );
            let Some(frame) = read_tagged_spill_frame(
                &mut self.reader,
                TSMS_FRAME_MAGIC,
                self.key_ring.as_ref(),
                aad.as_bytes(),
            )?
            else {
                if !self.pending_buf.is_empty() && self.key_ring.is_some() {
                    zeroize_bytes(&mut self.pending_buf);
                }
                self.pending_buf.clear();
                return Ok(None);
            };
            self.frame_idx = self.frame_idx.saturating_add(1);
            let mut pos = 0usize;
            let count = varint::decode_u64(&frame, &mut pos)? as usize;
            if count > MAX_SPILL_VEC_LEN {
                return Err(DbError::Corruption(format!(
                    "TSMS01 run frame row count {count} exceeds max {MAX_SPILL_VEC_LEN}"
                )));
            }
            if !self.pending_buf.is_empty() && self.key_ring.is_some() {
                zeroize_bytes(&mut self.pending_buf);
            }
            self.pending_buf = frame;
            self.pending_pos = pos;
            self.pending_rem = count;
        }
        let seq = varint::decode_u64(&self.pending_buf, &mut self.pending_pos)?;
        let rlen = varint::decode_u64(&self.pending_buf, &mut self.pending_pos)? as usize;
        if rlen > MAX_SPILL_VEC_LEN
            || rlen > self.pending_buf.len().saturating_sub(self.pending_pos)
        {
            return Err(DbError::Corruption(format!(
                "TSMS01 row length {rlen} exceeds safe bounds"
            )));
        }
        let mut row = Vec::with_capacity(rlen);
        let mut est_bytes = 40usize;
        for _ in 0..rlen {
            let val = decode_json_val(&self.pending_buf, &mut self.pending_pos)?;
            est_bytes = est_bytes.saturating_add(estimate_json_bytes(&val));
            row.push(val);
        }
        self.pending_rem -= 1;
        Ok(Some(MergeSortRow {
            seq,
            est_bytes,
            row,
        }))
    }
}

impl Drop for TsmsRunReader {
    fn drop(&mut self) {
        if self.key_ring.is_some() && !self.pending_buf.is_empty() {
            zeroize_bytes(&mut self.pending_buf);
        }
    }
}

struct TsmsHeapEntry<'a> {
    run_idx: usize,
    item: MergeSortRow,
    specs: &'a [SortSpec],
}

impl Eq for TsmsHeapEntry<'_> {}
impl PartialEq for TsmsHeapEntry<'_> {
    fn eq(&self, other: &Self) -> bool {
        cmp_merge_sort_row(&self.item, &other.item, self.specs) == Ordering::Equal
            && self.run_idx == other.run_idx
    }
}
impl Ord for TsmsHeapEntry<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        // BinaryHeap is a max-heap; reverse order so smallest sorted row pops FIRST.
        cmp_merge_sort_row(&other.item, &self.item, self.specs)
            .then_with(|| other.run_idx.cmp(&self.run_idx))
    }
}
impl PartialOrd for TsmsHeapEntry<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Out-of-core bounded-RAM multi-way k-merge external sort (`ORDER BY` + Top-K `LIMIT`/`OFFSET`)
/// with `TSMS01` CRC32C-verified, optional KMS [`KeyRing`] TDE-encrypted spill runs and full
/// RAII zeroize-and-unlink cleanup on `Drop`.
pub struct ExternalMergeSort {
    spill_dir: SecureSpillDir,
    specs: Vec<SortSpec>,
    memory_limit_bytes: usize,
    limit: Option<usize>,
    offset: usize,
    top_k_cap: Option<usize>,
    in_top_k_mode: bool,
    in_mem: Vec<MergeSortRow>,
    in_mem_bytes: usize,
    run_files: Vec<(PathBuf, u32, usize)>,
    next_seq: u64,
    spilled_runs: usize,
    spilled_bytes: u64,
    peak_ram_bytes: usize,
    total_input_rows: u64,
}

impl ExternalMergeSort {
    pub fn new(base_dir: &Path, specs: Vec<SortSpec>, memory_limit_bytes: usize) -> Self {
        Self {
            spill_dir: SecureSpillDir::new(base_dir, "ms"),
            specs,
            memory_limit_bytes: memory_limit_bytes.max(16 * 1024),
            limit: None,
            offset: 0,
            top_k_cap: None,
            in_top_k_mode: false,
            in_mem: Vec::new(),
            in_mem_bytes: 0,
            run_files: Vec::new(),
            next_seq: 0,
            spilled_runs: 0,
            spilled_bytes: 0,
            peak_ram_bytes: 0,
            total_input_rows: 0,
        }
    }

    /// Configure `LIMIT` and `OFFSET` before pushing rows. When `limit + offset` fits within
    /// `memory_limit_bytes`, uses an `O(N log K)` bounded binary heap with zero disk spill;
    /// if heap bytes ever cross `memory_limit_bytes`, seamlessly spills into sorted `TSMS01` runs!
    pub fn with_limit_offset(mut self, limit: Option<usize>, offset: usize) -> Self {
        self.limit = limit;
        self.offset = offset;
        self.top_k_cap = limit.map(|l| offset.saturating_add(l));
        self.in_top_k_mode = self
            .top_k_cap
            .is_some_and(|k| k > 0 && k <= 1_000_000);
        self
    }

    /// Attach an optional KMS [`KeyRing`] so every spilled `TSMS01` frame is AEAD-encrypted on disk.
    pub fn with_key_ring(mut self, key_ring: Option<KeyRing>) -> Self {
        self.spill_dir = self.spill_dir.with_key_ring(key_ring);
        self
    }

    pub fn spill_dir_path(&self) -> &Path {
        self.spill_dir.path()
    }

    pub fn stats(&self) -> MergeSortStats {
        MergeSortStats {
            spilled_runs: self.spilled_runs,
            spilled_bytes: self.spilled_bytes,
            peak_ram_bytes: self.peak_ram_bytes,
            total_input_rows: self.total_input_rows,
            output_rows: 0,
            used_top_k_heap: self.in_top_k_mode && self.spilled_runs == 0,
        }
    }

    #[inline]
    fn frame_raw_cap(&self) -> usize {
        (self.memory_limit_bytes / 8).clamp(8 * 1024, 64 * 1024)
    }

    #[inline]
    fn merge_fan_in(&self) -> usize {
        (self.memory_limit_bytes / (24 * 1024)).clamp(4, MAX_MERGE_FAN_IN)
    }

    /// Push a single row into the sorter.
    pub fn push(&mut self, row: Vec<JsonValue>) -> Result<()> {
        self.total_input_rows = self.total_input_rows.saturating_add(1);
        if self.limit == Some(0) {
            return Ok(());
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let est_bytes = 40 + row.iter().map(estimate_json_bytes).sum::<usize>();
        let item = MergeSortRow {
            seq,
            est_bytes,
            row,
        };

        if self.in_top_k_mode
            && let Some(k) = self.top_k_cap
        {
            if self.in_mem.len() < k {
                self.in_mem_bytes = self.in_mem_bytes.saturating_add(item.est_bytes);
                self.in_mem.push(item);
                let last = self.in_mem.len() - 1;
                max_heap_sift_up(&mut self.in_mem, last, &self.specs);
            } else if !self.in_mem.is_empty()
                && cmp_merge_sort_row(&item, &self.in_mem[0], &self.specs) == Ordering::Less
            {
                let old_bytes = self.in_mem[0].est_bytes;
                let new_bytes = item.est_bytes;
                self.in_mem[0] = item;
                self.in_mem_bytes = self
                    .in_mem_bytes
                    .saturating_sub(old_bytes)
                    .saturating_add(new_bytes);
                max_heap_sift_down(&mut self.in_mem, 0, &self.specs);
            } else {
                // Evicted immediately without ever entering RAM!
                return Ok(());
            }
            self.peak_ram_bytes = self.peak_ram_bytes.max(self.in_mem_bytes);
            if self.in_mem_bytes >= self.memory_limit_bytes {
                // K exceeded our RAM budget: transition seamlessly to external sorted runs!
                // Every previously evicted row was >= all K rows currently in `in_mem`, so
                // spilling `in_mem` preserves 100% exact global Top-K semantics.
                self.in_top_k_mode = false;
                self.flush_run()?;
            }
            return Ok(());
        }

        self.in_mem_bytes = self.in_mem_bytes.saturating_add(item.est_bytes);
        self.in_mem.push(item);
        self.peak_ram_bytes = self.peak_ram_bytes.max(self.in_mem_bytes);
        if self.in_mem_bytes >= self.memory_limit_bytes {
            self.flush_run()?;
        }
        Ok(())
    }

    fn write_sorted_rows_to_run(
        dir: &Path,
        query_id: u64,
        pass_idx: u32,
        run_id: usize,
        rows: &[MergeSortRow],
        frame_raw_cap: usize,
        key_ring: Option<&KeyRing>,
    ) -> Result<(PathBuf, u64)> {
        let file_name = format!("p{pass_idx:03}_r{run_id:05}.tsms");
        let run_path = dir.join(&file_name);
        let mut w = BufWriter::with_capacity(32 * 1024, File::create(&run_path)?);
        let mut body = Vec::with_capacity(frame_raw_cap);
        let mut frame = Vec::with_capacity(frame_raw_cap + 16);
        let mut row_scratch = Vec::with_capacity(256);
        let mut written = 0u64;
        let mut frame_idx = 0u64;
        let mut idx = 0usize;

        while idx < rows.len() {
            body.clear();
            let mut count = 0usize;
            while idx < rows.len() {
                let rr = &rows[idx];
                row_scratch.clear();
                varint::encode_u64(rr.seq, &mut row_scratch);
                varint::encode_u64(rr.row.len() as u64, &mut row_scratch);
                for c in &rr.row {
                    encode_json_val(c, &mut row_scratch);
                }
                if count > 0 && body.len().saturating_add(row_scratch.len()) > frame_raw_cap {
                    break;
                }
                body.extend_from_slice(&row_scratch);
                count += 1;
                idx += 1;
                if count >= 512 || body.len() >= frame_raw_cap {
                    break;
                }
            }
            frame.clear();
            varint::encode_u64(count as u64, &mut frame);
            frame.extend_from_slice(&body);
            let aad = format!("TSMS01:q={query_id}:p={pass_idx}:r={run_id}:f={frame_idx}");
            written += write_tagged_spill_frame(&mut w, TSMS_FRAME_MAGIC, &frame, key_ring, aad.as_bytes())?;
            frame_idx = frame_idx.saturating_add(1);
        }
        w.flush()?;
        if key_ring.is_some() {
            zeroize_bytes(&mut body);
            zeroize_bytes(&mut frame);
            zeroize_bytes(&mut row_scratch);
        }
        Ok((run_path, written))
    }

    fn flush_run(&mut self) -> Result<()> {
        if self.in_mem.is_empty() {
            return Ok(());
        }
        let specs = &self.specs;
        self.in_mem
            .sort_by(|a, b| cmp_merge_sort_row(a, b, specs));
        let run_id = self.run_files.len();
        let query_id = self.spill_dir.query_id();
        let key_ring = self.spill_dir.key_ring().cloned();
        let frame_cap = self.frame_raw_cap();
        let dir = self.spill_dir.ensure_created()?.to_path_buf();
        let (path, bytes) = Self::write_sorted_rows_to_run(
            &dir,
            query_id,
            0,
            run_id,
            &self.in_mem,
            frame_cap,
            key_ring.as_ref(),
        )?;
        self.run_files.push((path, 0, run_id));
        self.spilled_runs = self.spilled_runs.saturating_add(1);
        self.spilled_bytes = self.spilled_bytes.saturating_add(bytes);
        self.in_mem.clear();
        self.in_mem_bytes = 0;
        Ok(())
    }

    fn merge_batch_to_run(
        &mut self,
        batch: &[(PathBuf, u32, usize)],
        out_pass: u32,
        out_run_id: usize,
    ) -> Result<(PathBuf, u32, usize)> {
        let query_id = self.spill_dir.query_id();
        let key_ring = self.spill_dir.key_ring().cloned();
        let frame_cap = self.frame_raw_cap();
        let per_run_buf = (self.memory_limit_bytes / (2 * batch.len().max(1))).clamp(4096, 32 * 1024);

        let mut readers = Vec::with_capacity(batch.len());
        for (p, pass, rid) in batch {
            readers.push(TsmsRunReader::open(
                p,
                query_id,
                *pass,
                *rid,
                per_run_buf,
                key_ring.clone(),
            )?);
        }

        let mut heap: BinaryHeap<TsmsHeapEntry<'_>> = BinaryHeap::with_capacity(readers.len());
        for (idx, rdr) in readers.iter_mut().enumerate() {
            if let Some(rr) = rdr.next_row()? {
                heap.push(TsmsHeapEntry {
                    run_idx: idx,
                    item: rr,
                    specs: &self.specs,
                });
            }
        }

        let out_name = format!("p{out_pass:03}_r{out_run_id:05}.tsms");
        let out_path = self.spill_dir.path().join(&out_name);
        let mut w = BufWriter::with_capacity(32 * 1024, File::create(&out_path)?);
        let mut body = Vec::with_capacity(frame_cap);
        let mut frame = Vec::with_capacity(frame_cap + 16);
        let mut row_scratch = Vec::with_capacity(256);
        let mut frame_idx = 0u64;
        let mut count_in_frame = 0usize;
        let mut written = 0u64;

        let flush_frame = |body: &mut Vec<u8>,
                           frame: &mut Vec<u8>,
                           cnt: &mut usize,
                           fidx: &mut u64,
                           w: &mut BufWriter<File>|
         -> Result<u64> {
            if *cnt == 0 {
                return Ok(0);
            }
            frame.clear();
            varint::encode_u64(*cnt as u64, frame);
            frame.extend_from_slice(body);
            let aad = format!("TSMS01:q={query_id}:p={out_pass}:r={out_run_id}:f={}", *fidx);
            *fidx = fidx.saturating_add(1);
            *cnt = 0;
            body.clear();
            write_tagged_spill_frame(w, TSMS_FRAME_MAGIC, frame, key_ring.as_ref(), aad.as_bytes())
        };

        while let Some(top) = heap.pop() {
            let ri = top.run_idx;
            if let Some(nxt) = readers[ri].next_row()? {
                heap.push(TsmsHeapEntry {
                    run_idx: ri,
                    item: nxt,
                    specs: &self.specs,
                });
            }
            row_scratch.clear();
            varint::encode_u64(top.item.seq, &mut row_scratch);
            varint::encode_u64(top.item.row.len() as u64, &mut row_scratch);
            for c in &top.item.row {
                encode_json_val(c, &mut row_scratch);
            }
            if count_in_frame > 0 && body.len().saturating_add(row_scratch.len()) > frame_cap {
                written += flush_frame(&mut body, &mut frame, &mut count_in_frame, &mut frame_idx, &mut w)?;
            }
            body.extend_from_slice(&row_scratch);
            count_in_frame += 1;
            if count_in_frame >= 512 || body.len() >= frame_cap {
                written += flush_frame(&mut body, &mut frame, &mut count_in_frame, &mut frame_idx, &mut w)?;
            }
        }
        written += flush_frame(&mut body, &mut frame, &mut count_in_frame, &mut frame_idx, &mut w)?;
        w.flush()?;
        if key_ring.is_some() {
            zeroize_bytes(&mut body);
            zeroize_bytes(&mut frame);
            zeroize_bytes(&mut row_scratch);
        }

        drop(heap);
        drop(readers);
        for (p, _, _) in batch {
            secure_zeroize_and_unlink(p);
        }
        self.spilled_bytes = self.spilled_bytes.saturating_add(written);
        self.spilled_runs = self.spilled_runs.saturating_add(1);
        Ok((out_path, out_pass, out_run_id))
    }

    /// Stream finalized sorted rows into `on_row` applying configured `offset` and `limit`
    /// with strictly bounded RAM (zero output materialization!).
    pub fn finish_each<F>(mut self, mut on_row: F) -> Result<MergeSortStats>
    where
        F: FnMut(Vec<JsonValue>) -> Result<()>,
    {
        let offset = self.offset;
        let limit = self.limit;
        if limit == Some(0) {
            return Ok(MergeSortStats {
                spilled_runs: self.spilled_runs,
                spilled_bytes: self.spilled_bytes,
                peak_ram_bytes: self.peak_ram_bytes,
                total_input_rows: self.total_input_rows,
                output_rows: 0,
                used_top_k_heap: self.in_top_k_mode && self.spilled_runs == 0,
            });
        }

        if self.run_files.is_empty() {
            let used_top_k = self.in_top_k_mode;
            let specs = &self.specs;
            self.in_mem
                .sort_by(|a, b| cmp_merge_sort_row(a, b, specs));
            let mut emitted = 0u64;
            let iter = self.in_mem.drain(..).skip(offset);
            if let Some(lim) = limit {
                for rr in iter.take(lim) {
                    on_row(rr.row)?;
                    emitted += 1;
                }
            } else {
                for rr in iter {
                    on_row(rr.row)?;
                    emitted += 1;
                }
            }
            return Ok(MergeSortStats {
                spilled_runs: 0,
                spilled_bytes: 0,
                peak_ram_bytes: self.peak_ram_bytes,
                total_input_rows: self.total_input_rows,
                output_rows: emitted,
                used_top_k_heap: used_top_k,
            });
        }

        if !self.in_mem.is_empty() {
            self.flush_run()?;
        }
        // Release Phase 1 sort buffer RAM completely before opening k-way merge readers!
        self.in_mem = Vec::new();
        self.in_mem_bytes = 0;

        let fan_in = self.merge_fan_in();
        let mut pass_idx = 1u32;
        while self.run_files.len() > fan_in {
            let old_runs = std::mem::take(&mut self.run_files);
            let mut next_runs = Vec::with_capacity(old_runs.len().div_ceil(fan_in));
            for (batch_idx, chunk) in old_runs.chunks(fan_in).enumerate() {
                if chunk.len() == 1 {
                    next_runs.push(chunk[0].clone());
                } else {
                    let merged = self.merge_batch_to_run(chunk, pass_idx, batch_idx)?;
                    next_runs.push(merged);
                }
            }
            self.run_files = next_runs;
            pass_idx = pass_idx.saturating_add(1);
        }

        let query_id = self.spill_dir.query_id();
        let key_ring = self.spill_dir.key_ring().cloned();
        let per_run_buf =
            (self.memory_limit_bytes / (2 * self.run_files.len().max(1))).clamp(4096, 32 * 1024);
        let merge_ram = self
            .run_files
            .len()
            .saturating_mul(per_run_buf + self.frame_raw_cap());
        self.peak_ram_bytes = self.peak_ram_bytes.max(merge_ram);

        let mut readers = Vec::with_capacity(self.run_files.len());
        for (p, pass, rid) in &self.run_files {
            readers.push(TsmsRunReader::open(
                p,
                query_id,
                *pass,
                *rid,
                per_run_buf,
                key_ring.clone(),
            )?);
        }

        let mut heap: BinaryHeap<TsmsHeapEntry<'_>> = BinaryHeap::with_capacity(readers.len());
        for (ri, rdr) in readers.iter_mut().enumerate() {
            if let Some(rr) = rdr.next_row()? {
                heap.push(TsmsHeapEntry {
                    run_idx: ri,
                    item: rr,
                    specs: &self.specs,
                });
            }
        }

        let mut skipped = 0usize;
        let mut emitted = 0u64;
        while let Some(top) = heap.pop() {
            let ri = top.run_idx;
            if let Some(nxt) = readers[ri].next_row()? {
                heap.push(TsmsHeapEntry {
                    run_idx: ri,
                    item: nxt,
                    specs: &self.specs,
                });
            }
            if skipped < offset {
                skipped += 1;
                continue;
            }
            on_row(top.item.row)?;
            emitted += 1;
            if let Some(lim) = limit
                && emitted >= lim as u64
            {
                break;
            }
        }

        drop(heap);
        drop(readers);

        Ok(MergeSortStats {
            spilled_runs: self.spilled_runs,
            spilled_bytes: self.spilled_bytes,
            peak_ram_bytes: self.peak_ram_bytes,
            total_input_rows: self.total_input_rows,
            output_rows: emitted,
            used_top_k_heap: false,
        })
    }

    /// Finalize and collect sorted output rows applying configured `offset` and `limit`.
    pub fn finish(self) -> Result<(Vec<Vec<JsonValue>>, MergeSortStats)> {
        let cap = self.limit.unwrap_or(1024).min(65_536);
        let mut out = Vec::with_capacity(cap);
        let stats = self.finish_each(|row| {
            out.push(row);
            Ok(())
        })?;
        Ok((out, stats))
    }

    /// Convenience variant applying explicit `offset` and `limit` at finalize time.
    pub fn finish_with_limit(
        mut self,
        offset: usize,
        limit: Option<usize>,
    ) -> Result<(Vec<Vec<JsonValue>>, MergeSortStats)> {
        self.offset = offset;
        self.limit = limit;
        self.finish()
    }
}

// ---------------------------------------------------------------------------
// 6. Out-of-Core KMS-Encrypted `ExternalSpillGroupBy` (`TSGB01`, exact COUNT_DISTINCT)
// ---------------------------------------------------------------------------

/// Supported aggregate functions inside [`ExternalSpillGroupBy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AggKind {
    Count,
    Sum,
    Min,
    Max,
    Avg,
    CountDistinct,
    AnyValue,
}

/// Canonical totally-ordered, hashable value for exact `GROUP BY` keys and `COUNT(DISTINCT)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CanonicalValue {
    Null,
    Bool(bool),
    Int(i64),
    FloatBits(u64),
    Str(String),
    Complex(String),
}

impl CanonicalValue {
    pub fn from_json(v: &JsonValue) -> Self {
        match v {
            JsonValue::Null => Self::Null,
            JsonValue::Bool(b) => Self::Bool(*b),
            JsonValue::Int(i) => Self::Int(*i),
            JsonValue::Float(f) => {
                if f.is_nan() {
                    Self::FloatBits(f64::NAN.to_bits())
                } else if *f == 0.0 {
                    Self::FloatBits(0.0f64.to_bits())
                } else {
                    Self::FloatBits(f.to_bits())
                }
            }
            JsonValue::String(s) => Self::Str(s.clone()),
            other => Self::Complex(other.to_tagged_internal_string()),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        match self {
            Self::Null => JsonValue::Null,
            Self::Bool(b) => JsonValue::Bool(*b),
            Self::Int(i) => JsonValue::Int(*i),
            Self::FloatBits(bits) => JsonValue::Float(f64::from_bits(*bits)),
            Self::Str(s) => JsonValue::String(s.clone()),
            Self::Complex(s) => crate::codec::json::parse_tagged_internal(s).unwrap_or_else(|_| JsonValue::String(s.clone())),
        }
    }

    #[inline]
    fn variant_rank(&self) -> u8 {
        match self {
            Self::Null => 0,
            Self::Bool(_) => 1,
            Self::Int(_) => 2,
            Self::FloatBits(_) => 3,
            Self::Str(_) => 4,
            Self::Complex(_) => 5,
        }
    }

    fn est_bytes(&self) -> usize {
        match self {
            Self::Str(s) | Self::Complex(s) => 32 + s.len(),
            _ => 16,
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Null => out.push(0),
            Self::Bool(false) => out.push(1),
            Self::Bool(true) => out.push(2),
            Self::Int(i) => {
                out.push(3);
                out.extend_from_slice(&i.to_le_bytes());
            }
            Self::FloatBits(b) => {
                out.push(4);
                out.extend_from_slice(&b.to_le_bytes());
            }
            Self::Str(s) => {
                out.push(5);
                varint::encode_u64(s.len() as u64, out);
                out.extend_from_slice(s.as_bytes());
            }
            Self::Complex(s) => {
                out.push(6);
                varint::encode_u64(s.len() as u64, out);
                out.extend_from_slice(s.as_bytes());
            }
        }
    }

    fn decode(buf: &[u8], pos: &mut usize) -> Result<Self> {
        if *pos >= buf.len() {
            return Err(DbError::Corruption("truncated CanonicalValue tag".into()));
        }
        let tag = buf[*pos];
        *pos += 1;
        match tag {
            0 => Ok(Self::Null),
            1 => Ok(Self::Bool(false)),
            2 => Ok(Self::Bool(true)),
            3 => {
                if *pos + 8 > buf.len() {
                    return Err(DbError::Corruption("truncated CanonicalValue::Int".into()));
                }
                let v = i64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
                *pos += 8;
                Ok(Self::Int(v))
            }
            4 => {
                if *pos + 8 > buf.len() {
                    return Err(DbError::Corruption(
                        "truncated CanonicalValue::FloatBits".into(),
                    ));
                }
                let v = u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
                *pos += 8;
                Ok(Self::FloatBits(v))
            }
            5 | 6 => {
                let len = varint::decode_u64(buf, pos)? as usize;
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| DbError::Corruption("CanonicalValue str len overflow".into()))?;
                if end > buf.len() {
                    return Err(DbError::Corruption("truncated CanonicalValue string".into()));
                }
                let s = String::from_utf8(buf[*pos..end].to_vec())
                    .map_err(|e| DbError::Corruption(e.to_string()))?;
                *pos = end;
                if tag == 5 {
                    Ok(Self::Str(s))
                } else {
                    Ok(Self::Complex(s))
                }
            }
            _ => Err(DbError::Corruption(format!(
                "invalid CanonicalValue tag {tag}"
            ))),
        }
    }
}

impl Ord for CanonicalValue {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Null, Self::Null) => Ordering::Equal,
            (Self::Bool(a), Self::Bool(b)) => a.cmp(b),
            (Self::Int(a), Self::Int(b)) => a.cmp(b),
            (Self::FloatBits(a), Self::FloatBits(b)) => {
                f64::from_bits(*a).total_cmp(&f64::from_bits(*b))
            }
            (Self::Str(a), Self::Str(b)) => a.cmp(b),
            (Self::Complex(a), Self::Complex(b)) => a.cmp(b),
            _ => self.variant_rank().cmp(&other.variant_rank()),
        }
    }
}

impl PartialOrd for CanonicalValue {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn blake3_group_partition(key: &[CanonicalValue], num_partitions: usize) -> usize {
    let p = num_partitions.max(1);
    let mut buf = Vec::with_capacity(key.len().saturating_mul(16) + 8);
    varint::encode_u64(key.len() as u64, &mut buf);
    for k in key {
        k.encode(&mut buf);
    }
    let digest = crate::crypto::blake3::hash(&buf);
    let h = u64::from_le_bytes(digest[0..8].try_into().unwrap());
    (h as usize) % p
}

#[inline]
fn neumaier_add(sum: &mut f64, comp: &mut f64, val: f64) {
    let t = *sum + val;
    if !val.is_finite() || !t.is_finite() {
        *sum = t;
        return;
    }
    if sum.abs() >= val.abs() {
        *comp += (*sum - t) + val;
    } else {
        *comp += (val - t) + *sum;
    }
    *sum = t;
}

/// Encode a [`CanonicalValue`] into a 2-column sort row `[variant_rank, exact_value_key]`
/// whose sort equivalence under `[SortSpec::asc(0), SortSpec::asc(1)]` is a 100% bijection
/// with `CanonicalValue::eq` (so `Int(1)` and `Float(1.0)` NEVER interleave across runs!).
fn canonical_value_to_sort_row(cv: CanonicalValue) -> Vec<JsonValue> {
    match cv {
        CanonicalValue::Null => vec![JsonValue::Int(0), JsonValue::Null],
        CanonicalValue::Bool(b) => vec![JsonValue::Int(1), JsonValue::Bool(b)],
        CanonicalValue::Int(i) => vec![JsonValue::Int(2), JsonValue::Int(i)],
        CanonicalValue::FloatBits(bits) => vec![JsonValue::Int(3), JsonValue::Int(bits as i64)],
        CanonicalValue::Str(s) => vec![JsonValue::Int(4), JsonValue::String(s)],
        CanonicalValue::Complex(s) => vec![JsonValue::Int(5), JsonValue::String(s)],
    }
}

/// Streaming input cell paired with its aggregate operator for [`ExternalSpillGroupBy`].
#[derive(Debug, Clone, PartialEq)]
pub enum AggInput {
    /// `COUNT(*)` — increments row count by 1 regardless of NULLs.
    CountStar,
    /// `COUNT(expr)` — increments count by 1 iff value is non-`Null`.
    Count(JsonValue),
    /// `SUM(expr)` — exact integer/Neumaier-float sum ignoring `Null`.
    Sum(JsonValue),
    /// `MIN(expr)` — exact SQL total-order minimum ignoring `Null`.
    Min(JsonValue),
    /// `MAX(expr)` — exact SQL total-order maximum ignoring `Null`.
    Max(JsonValue),
    /// `AVG(expr)` — exact `(sum, count)` average ignoring `Null`.
    Avg(JsonValue),
    /// `COUNT(DISTINCT expr)` — exact distinct cardinality via hash-partitioned spill ignoring `Null`.
    CountDistinct(JsonValue),
    /// `ANY_VALUE(expr)` — retains first non-`Null` value (or `Null` if all `Null`).
    AnyValue(JsonValue),
    /// Pre-aggregated partial accumulator (used by 2-stage distributed shard -> coordinator merges).
    Partial(SpillGroupAcc),
}

/// Serializable partial aggregate accumulator for [`ExternalSpillGroupBy`].
#[derive(Debug, Clone, PartialEq)]
pub enum SpillGroupAcc {
    Count(u64),
    Sum {
        int_sum: i128,
        float_sum: f64,
        float_comp: f64,
        has_float: bool,
        has_value: bool,
    },
    Min(Option<JsonValue>),
    Max(Option<JsonValue>),
    Avg {
        int_sum: i128,
        float_sum: f64,
        float_comp: f64,
        count: u64,
    },
    CountDistinct(HashSet<CanonicalValue>),
    AnyValue(Option<JsonValue>),
}

impl SpillGroupAcc {
    pub fn from_input(input: AggInput) -> Self {
        match input {
            AggInput::CountStar => Self::Count(1),
            AggInput::Count(v) => Self::Count(u64::from(!matches!(v, JsonValue::Null))),
            AggInput::Sum(v) => {
                let mut acc = Self::Sum {
                    int_sum: 0,
                    float_sum: 0.0,
                    float_comp: 0.0,
                    has_float: false,
                    has_value: false,
                };
                acc.update(AggInput::Sum(v));
                acc
            }
            AggInput::Min(v) => {
                let skip_nan = !crate::cluster::apply_level::legacy_minmax_skip_nan_active();
                if matches!(v, JsonValue::Null)
                    || (skip_nan && matches!(v, JsonValue::Float(f) if f.is_nan()))
                {
                    Self::Min(None)
                } else {
                    Self::Min(Some(v))
                }
            }
            AggInput::Max(v) => {
                let skip_nan = !crate::cluster::apply_level::legacy_minmax_skip_nan_active();
                if matches!(v, JsonValue::Null)
                    || (skip_nan && matches!(v, JsonValue::Float(f) if f.is_nan()))
                {
                    Self::Max(None)
                } else {
                    Self::Max(Some(v))
                }
            }
            AggInput::Avg(v) => {
                let mut acc = Self::Avg {
                    int_sum: 0,
                    float_sum: 0.0,
                    float_comp: 0.0,
                    count: 0,
                };
                acc.update(AggInput::Avg(v));
                acc
            }
            AggInput::CountDistinct(v) => {
                let mut set = HashSet::new();
                if !matches!(v, JsonValue::Null) {
                    set.insert(CanonicalValue::from_json(&v));
                }
                Self::CountDistinct(set)
            }
            AggInput::AnyValue(v) => {
                if matches!(v, JsonValue::Null) {
                    Self::AnyValue(None)
                } else {
                    Self::AnyValue(Some(v))
                }
            }
            AggInput::Partial(acc) => acc,
        }
    }

    /// Update accumulator with one input, returning estimated additional heap bytes consumed.
    pub fn update(&mut self, input: AggInput) -> usize {
        if let AggInput::Partial(other) = input {
            return self.merge(other);
        }
        match (self, input) {
            (Self::Count(c), AggInput::CountStar) => {
                *c = c.saturating_add(1);
                0
            }
            (Self::Count(c), AggInput::Count(v)) => {
                if !matches!(v, JsonValue::Null) {
                    *c = c.saturating_add(1);
                }
                0
            }
            (
                Self::Sum {
                    int_sum,
                    float_sum,
                    float_comp,
                    has_float,
                    has_value,
                },
                AggInput::Sum(v),
            ) => {
                match v {
                    JsonValue::Int(i) => {
                        *int_sum = int_sum.saturating_add(i as i128);
                        *has_value = true;
                    }
                    JsonValue::Float(f) => {
                        neumaier_add(float_sum, float_comp, f);
                        *has_float = true;
                        *has_value = true;
                    }
                    _ => {}
                }
                0
            }
            (Self::Min(cur), AggInput::Min(v)) => {
                let skip_nan = !crate::cluster::apply_level::legacy_minmax_skip_nan_active();
                if skip_nan && matches!(cur.as_ref(), Some(JsonValue::Float(f)) if f.is_nan()) {
                    *cur = None;
                }
                if matches!(v, JsonValue::Null)
                    || (skip_nan && matches!(v, JsonValue::Float(f) if f.is_nan()))
                {
                    return 0;
                }
                match cur {
                    None => {
                        let added = estimate_json_bytes(&v);
                        *cur = Some(v);
                        added
                    }
                    Some(existing) => {
                        if matches!(existing, JsonValue::Null)
                            || cmp_json_total(&v, existing) == Ordering::Less
                        {
                            let old_b = estimate_json_bytes(existing);
                            let new_b = estimate_json_bytes(&v);
                            *existing = v;
                            new_b.saturating_sub(old_b)
                        } else {
                            0
                        }
                    }
                }
            }
            (Self::Max(cur), AggInput::Max(v)) => {
                let skip_nan = !crate::cluster::apply_level::legacy_minmax_skip_nan_active();
                if skip_nan && matches!(cur.as_ref(), Some(JsonValue::Float(f)) if f.is_nan()) {
                    *cur = None;
                }
                if matches!(v, JsonValue::Null)
                    || (skip_nan && matches!(v, JsonValue::Float(f) if f.is_nan()))
                {
                    return 0;
                }
                match cur {
                    None => {
                        let added = estimate_json_bytes(&v);
                        *cur = Some(v);
                        added
                    }
                    Some(existing) => {
                        if matches!(existing, JsonValue::Null)
                            || cmp_json_total(&v, existing) == Ordering::Greater
                        {
                            let old_b = estimate_json_bytes(existing);
                            let new_b = estimate_json_bytes(&v);
                            *existing = v;
                            new_b.saturating_sub(old_b)
                        } else {
                            0
                        }
                    }
                }
            }
            (
                Self::Avg {
                    int_sum,
                    float_sum,
                    float_comp,
                    count,
                },
                AggInput::Avg(v),
            ) => {
                match v {
                    JsonValue::Int(i) => {
                        *int_sum = int_sum.saturating_add(i as i128);
                        *count = count.saturating_add(1);
                    }
                    JsonValue::Float(f) => {
                        neumaier_add(float_sum, float_comp, f);
                        *count = count.saturating_add(1);
                    }
                    _ => {}
                }
                0
            }
            (Self::CountDistinct(set), AggInput::CountDistinct(v)) => {
                if matches!(v, JsonValue::Null) {
                    return 0;
                }
                let cv = CanonicalValue::from_json(&v);
                let est = 24 + cv.est_bytes();
                if set.insert(cv) { est } else { 0 }
            }
            (Self::AnyValue(cur), AggInput::AnyValue(v))
                if cur.is_none() && !matches!(v, JsonValue::Null) =>
            {
                let added = estimate_json_bytes(&v);
                *cur = Some(v);
                added
            }
            _ => 0,
        }
    }

    /// Merge another partial accumulator into `self`, returning estimated additional heap bytes.
    pub fn merge(&mut self, other: Self) -> usize {
        match (self, other) {
            (Self::Count(a), Self::Count(b)) => {
                *a = a.saturating_add(b);
                0
            }
            (
                Self::Sum {
                    int_sum: ia,
                    float_sum: fa,
                    float_comp: ca,
                    has_float: hfa,
                    has_value: hva,
                },
                Self::Sum {
                    int_sum: ib,
                    float_sum: fb,
                    float_comp: cb,
                    has_float: hfb,
                    has_value: hvb,
                },
            ) => {
                *ia = ia.saturating_add(ib);
                if hfb {
                    neumaier_add(fa, ca, fb);
                    neumaier_add(fa, ca, cb);
                }
                *hfa |= hfb;
                *hva |= hvb;
                0
            }
            (Self::Min(a), Self::Min(b)) => {
                let skip_nan = !crate::cluster::apply_level::legacy_minmax_skip_nan_active();
                if skip_nan && matches!(a.as_ref(), Some(JsonValue::Float(f)) if f.is_nan()) {
                    *a = None;
                }
                if let Some(bv) = b
                    && !matches!(bv, JsonValue::Null)
                    && !(skip_nan && matches!(bv, JsonValue::Float(f) if f.is_nan()))
                {
                    match a {
                        None => {
                            let added = estimate_json_bytes(&bv);
                            *a = Some(bv);
                            return added;
                        }
                        Some(av) => {
                            if matches!(av, JsonValue::Null)
                                || cmp_json_total(&bv, av) == Ordering::Less
                            {
                                let old_b = estimate_json_bytes(av);
                                let new_b = estimate_json_bytes(&bv);
                                *av = bv;
                                return new_b.saturating_sub(old_b);
                            }
                        }
                    }
                }
                0
            }
            (Self::Max(a), Self::Max(b)) => {
                let skip_nan = !crate::cluster::apply_level::legacy_minmax_skip_nan_active();
                if skip_nan && matches!(a.as_ref(), Some(JsonValue::Float(f)) if f.is_nan()) {
                    *a = None;
                }
                if let Some(bv) = b
                    && !matches!(bv, JsonValue::Null)
                    && !(skip_nan && matches!(bv, JsonValue::Float(f) if f.is_nan()))
                {
                    match a {
                        None => {
                            let added = estimate_json_bytes(&bv);
                            *a = Some(bv);
                            return added;
                        }
                        Some(av) => {
                            if matches!(av, JsonValue::Null)
                                || cmp_json_total(&bv, av) == Ordering::Greater
                            {
                                let old_b = estimate_json_bytes(av);
                                let new_b = estimate_json_bytes(&bv);
                                *av = bv;
                                return new_b.saturating_sub(old_b);
                            }
                        }
                    }
                }
                0
            }
            (
                Self::Avg {
                    int_sum: ia,
                    float_sum: fa,
                    float_comp: ca,
                    count: cnt_a,
                },
                Self::Avg {
                    int_sum: ib,
                    float_sum: fb,
                    float_comp: cb,
                    count: cnt_b,
                },
            ) => {
                *ia = ia.saturating_add(ib);
                neumaier_add(fa, ca, fb);
                neumaier_add(fa, ca, cb);
                *cnt_a = cnt_a.saturating_add(cnt_b);
                0
            }
            (Self::CountDistinct(set_a), Self::CountDistinct(set_b)) => {
                let mut added = 0usize;
                for v in set_b {
                    let est = 24 + v.est_bytes();
                    if set_a.insert(v) {
                        added = added.saturating_add(est);
                    }
                }
                added
            }
            (Self::AnyValue(a), Self::AnyValue(b)) => {
                if a.is_none()
                    && let Some(bv) = b
                    && !matches!(bv, JsonValue::Null)
                {
                    let added = estimate_json_bytes(&bv);
                    *a = Some(bv);
                    return added;
                }
                0
            }
            _ => 0,
        }
    }

    pub fn finalize(self) -> JsonValue {
        match self {
            Self::Count(c) => JsonValue::Int(c as i64),
            Self::Sum {
                int_sum,
                float_sum,
                float_comp,
                has_float,
                has_value,
            } => {
                if !has_value {
                    JsonValue::Null
                } else if has_float {
                    JsonValue::Float((int_sum as f64) + float_sum + float_comp)
                } else if let Ok(v) = i64::try_from(int_sum) {
                    JsonValue::Int(v)
                } else {
                    JsonValue::Float(int_sum as f64)
                }
            }
            Self::Min(v) | Self::Max(v) => match v {
                Some(JsonValue::Float(f))
                    if f.is_nan()
                        && !crate::cluster::apply_level::legacy_minmax_skip_nan_active() =>
                {
                    JsonValue::Null
                }
                other => other.unwrap_or(JsonValue::Null),
            },
            Self::AnyValue(v) => v.unwrap_or(JsonValue::Null),
            Self::Avg {
                int_sum,
                float_sum,
                float_comp,
                count,
            } => {
                if count == 0 {
                    JsonValue::Null
                } else {
                    let total = (int_sum as f64) + float_sum + float_comp;
                    JsonValue::Float(total / (count as f64))
                }
            }
            Self::CountDistinct(set) => JsonValue::Int(set.len() as i64),
        }
    }

    pub fn est_bytes(&self) -> usize {
        match self {
            Self::Count(_) => 24,
            Self::Sum { .. } | Self::Avg { .. } => 48,
            Self::Min(Some(v)) | Self::Max(Some(v)) | Self::AnyValue(Some(v)) => {
                32 + estimate_json_bytes(v)
            }
            Self::Min(None) | Self::Max(None) | Self::AnyValue(None) => 24,
            Self::CountDistinct(set) => {
                64 + set
                    .iter()
                    .map(|v| 24 + v.est_bytes())
                    .sum::<usize>()
            }
        }
    }

    fn empty_like(&self) -> Self {
        match self {
            Self::Count(_) => Self::Count(0),
            Self::Sum { .. } => Self::Sum {
                int_sum: 0,
                float_sum: 0.0,
                float_comp: 0.0,
                has_float: false,
                has_value: false,
            },
            Self::Min(_) => Self::Min(None),
            Self::Max(_) => Self::Max(None),
            Self::Avg { .. } => Self::Avg {
                int_sum: 0,
                float_sum: 0.0,
                float_comp: 0.0,
                count: 0,
            },
            Self::CountDistinct(_) => Self::CountDistinct(HashSet::new()),
            Self::AnyValue(_) => Self::AnyValue(None),
        }
    }

    fn encoded_len_hint(&self) -> usize {
        match self {
            Self::Count(_) => 10,
            Self::Sum { .. } | Self::Avg { .. } => 42,
            Self::Min(Some(v)) | Self::Max(Some(v)) | Self::AnyValue(Some(v)) => {
                4 + estimate_json_bytes(v)
            }
            Self::Min(None) | Self::Max(None) | Self::AnyValue(None) => 2,
            Self::CountDistinct(set) => {
                10 + set
                    .iter()
                    .map(|v| match v {
                        CanonicalValue::Str(s) | CanonicalValue::Complex(s) => 10 + s.len(),
                        _ => 10,
                    })
                    .sum::<usize>()
            }
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Count(c) => {
                out.push(0);
                varint::encode_u64(*c, out);
            }
            Self::Sum {
                int_sum,
                float_sum,
                float_comp,
                has_float,
                has_value,
            } => {
                out.push(1);
                out.extend_from_slice(&int_sum.to_le_bytes());
                out.extend_from_slice(&float_sum.to_bits().to_le_bytes());
                out.extend_from_slice(&float_comp.to_bits().to_le_bytes());
                out.push((u8::from(*has_float) << 1) | u8::from(*has_value));
            }
            Self::Min(v) => {
                out.push(2);
                match v {
                    None => out.push(0),
                    Some(jv) => {
                        out.push(1);
                        encode_json_val(jv, out);
                    }
                }
            }
            Self::Max(v) => {
                out.push(3);
                match v {
                    None => out.push(0),
                    Some(jv) => {
                        out.push(1);
                        encode_json_val(jv, out);
                    }
                }
            }
            Self::Avg {
                int_sum,
                float_sum,
                float_comp,
                count,
            } => {
                out.push(4);
                out.extend_from_slice(&int_sum.to_le_bytes());
                out.extend_from_slice(&float_sum.to_bits().to_le_bytes());
                out.extend_from_slice(&float_comp.to_bits().to_le_bytes());
                varint::encode_u64(*count, out);
            }
            Self::CountDistinct(set) => {
                out.push(5);
                let mut sorted: Vec<&CanonicalValue> = set.iter().collect();
                sorted.sort();
                varint::encode_u64(sorted.len() as u64, out);
                for cv in sorted {
                    cv.encode(out);
                }
            }
            Self::AnyValue(v) => {
                out.push(6);
                match v {
                    None => out.push(0),
                    Some(jv) => {
                        out.push(1);
                        encode_json_val(jv, out);
                    }
                }
            }
        }
    }

    fn decode(buf: &[u8], pos: &mut usize) -> Result<Self> {
        if *pos >= buf.len() {
            return Err(DbError::Corruption("truncated SpillGroupAcc tag".into()));
        }
        let tag = buf[*pos];
        *pos += 1;
        match tag {
            0 => Ok(Self::Count(varint::decode_u64(buf, pos)?)),
            1 => {
                if *pos + 33 > buf.len() {
                    return Err(DbError::Corruption("truncated SpillGroupAcc::Sum".into()));
                }
                let int_sum = i128::from_le_bytes(buf[*pos..*pos + 16].try_into().unwrap());
                let float_sum =
                    f64::from_bits(u64::from_le_bytes(buf[*pos + 16..*pos + 24].try_into().unwrap()));
                let float_comp =
                    f64::from_bits(u64::from_le_bytes(buf[*pos + 24..*pos + 32].try_into().unwrap()));
                let flags = buf[*pos + 32];
                *pos += 33;
                Ok(Self::Sum {
                    int_sum,
                    float_sum,
                    float_comp,
                    has_float: (flags & 0x02) != 0,
                    has_value: (flags & 0x01) != 0,
                })
            }
            2 | 3 | 6 => {
                if *pos >= buf.len() {
                    return Err(DbError::Corruption(
                        "truncated SpillGroupAcc optional JsonValue".into(),
                    ));
                }
                let present = buf[*pos] != 0;
                *pos += 1;
                let v = if present {
                    Some(decode_json_val(buf, pos)?)
                } else {
                    None
                };
                match tag {
                    2 => Ok(Self::Min(v)),
                    3 => Ok(Self::Max(v)),
                    _ => Ok(Self::AnyValue(v)),
                }
            }
            4 => {
                if *pos + 32 > buf.len() {
                    return Err(DbError::Corruption("truncated SpillGroupAcc::Avg".into()));
                }
                let int_sum = i128::from_le_bytes(buf[*pos..*pos + 16].try_into().unwrap());
                let float_sum =
                    f64::from_bits(u64::from_le_bytes(buf[*pos + 16..*pos + 24].try_into().unwrap()));
                let float_comp =
                    f64::from_bits(u64::from_le_bytes(buf[*pos + 24..*pos + 32].try_into().unwrap()));
                *pos += 32;
                let count = varint::decode_u64(buf, pos)?;
                Ok(Self::Avg {
                    int_sum,
                    float_sum,
                    float_comp,
                    count,
                })
            }
            5 => {
                let len = varint::decode_u64(buf, pos)? as usize;
                if len > MAX_SPILL_VEC_LEN || len > buf.len().saturating_sub(*pos) {
                    return Err(DbError::Corruption(format!(
                        "SpillGroupAcc::CountDistinct len {len} exceeds safe bounds"
                    )));
                }
                let mut set = HashSet::with_capacity(len.min(65_536));
                for _ in 0..len {
                    set.insert(CanonicalValue::decode(buf, pos)?);
                }
                Ok(Self::CountDistinct(set))
            }
            _ => Err(DbError::Corruption(format!(
                "invalid SpillGroupAcc tag {tag}"
            ))),
        }
    }
}

/// Finalized grouped row `(group_key_values, aggregate_values)` emitted by [`ExternalSpillGroupBy`].
pub type SpillGroupRow = (Vec<JsonValue>, Vec<JsonValue>);

/// Telemetry reported by [`ExternalSpillGroupBy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SpillGroupByStats {
    pub spilled_runs: usize,
    pub spilled_bytes: u64,
    pub peak_ram_bytes: usize,
    pub total_input_rows: u64,
    pub output_groups: u64,
    pub partitions: usize,
}

#[derive(Debug, Clone)]
struct TsgbRunSpan {
    path: PathBuf,
    pass_idx: u32,
    run_id: usize,
    offset: u64,
    frame_count: u64,
}

struct TsgbRunReader {
    reader: BufReader<File>,
    query_id: u64,
    pid: usize,
    pass_idx: u32,
    run_id: usize,
    frames_remaining: u64,
    frame_idx: u64,
    key_ring: Option<KeyRing>,
    pending_buf: Vec<u8>,
    pending_pos: usize,
    pending_rem: usize,
}

impl TsgbRunReader {
    fn open(
        span: &TsgbRunSpan,
        query_id: u64,
        pid: usize,
        buf_cap: usize,
        key_ring: Option<KeyRing>,
    ) -> Result<Self> {
        let mut f = File::open(&span.path)?;
        if span.offset > 0 {
            f.seek(SeekFrom::Start(span.offset))?;
        }
        Ok(Self {
            reader: BufReader::with_capacity(buf_cap.clamp(4096, 64 * 1024), f),
            query_id,
            pid,
            pass_idx: span.pass_idx,
            run_id: span.run_id,
            frames_remaining: span.frame_count,
            frame_idx: 0,
            key_ring,
            pending_buf: Vec::new(),
            pending_pos: 0,
            pending_rem: 0,
        })
    }

    fn next_entry(&mut self) -> Result<Option<(Vec<CanonicalValue>, Vec<SpillGroupAcc>)>> {
        while self.pending_rem == 0 {
            if self.frames_remaining == 0 {
                if self.key_ring.is_some() && !self.pending_buf.is_empty() {
                    zeroize_bytes(&mut self.pending_buf);
                }
                self.pending_buf.clear();
                return Ok(None);
            }
            let aad = format!(
                "TSGB01:q={}:p={}:pass={}:r={}:f={}",
                self.query_id, self.pid, self.pass_idx, self.run_id, self.frame_idx
            );
            let Some(frame) = read_tagged_spill_frame(
                &mut self.reader,
                TSGB_FRAME_MAGIC,
                self.key_ring.as_ref(),
                aad.as_bytes(),
            )?
            else {
                return Err(DbError::Corruption(
                    "unexpected EOF before expected TSGB01 run frame count".into(),
                ));
            };
            self.frames_remaining -= 1;
            self.frame_idx = self.frame_idx.saturating_add(1);
            let mut pos = 0usize;
            let count = varint::decode_u64(&frame, &mut pos)? as usize;
            if count > MAX_SPILL_VEC_LEN {
                return Err(DbError::Corruption(format!(
                    "TSGB01 frame group count {count} exceeds max {MAX_SPILL_VEC_LEN}"
                )));
            }
            if self.key_ring.is_some() && !self.pending_buf.is_empty() {
                zeroize_bytes(&mut self.pending_buf);
            }
            self.pending_buf = frame;
            self.pending_pos = pos;
            self.pending_rem = count;
        }
        let klen = varint::decode_u64(&self.pending_buf, &mut self.pending_pos)? as usize;
        if klen > MAX_SPILL_VEC_LEN
            || klen > self.pending_buf.len().saturating_sub(self.pending_pos)
        {
            return Err(DbError::Corruption(format!(
                "TSGB01 group key length {klen} exceeds safe bounds"
            )));
        }
        let mut key = Vec::with_capacity(klen);
        for _ in 0..klen {
            key.push(CanonicalValue::decode(&self.pending_buf, &mut self.pending_pos)?);
        }
        let alen = varint::decode_u64(&self.pending_buf, &mut self.pending_pos)? as usize;
        if alen > MAX_SPILL_VEC_LEN
            || alen > self.pending_buf.len().saturating_sub(self.pending_pos)
        {
            return Err(DbError::Corruption(format!(
                "TSGB01 accumulator count {alen} exceeds safe bounds"
            )));
        }
        let mut accs = Vec::with_capacity(alen);
        for _ in 0..alen {
            accs.push(SpillGroupAcc::decode(&self.pending_buf, &mut self.pending_pos)?);
        }
        self.pending_rem -= 1;
        Ok(Some((key, accs)))
    }
}

impl Drop for TsgbRunReader {
    fn drop(&mut self) {
        if self.key_ring.is_some() && !self.pending_buf.is_empty() {
            zeroize_bytes(&mut self.pending_buf);
        }
    }
}

struct TsgbHeapItem {
    run_idx: usize,
    key: Vec<CanonicalValue>,
    accs: Vec<SpillGroupAcc>,
}

impl Eq for TsgbHeapItem {}
impl PartialEq for TsgbHeapItem {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key && self.run_idx == other.run_idx
    }
}
impl Ord for TsgbHeapItem {
    fn cmp(&self, other: &Self) -> Ordering {
        // Min-heap by canonical group key (reverse for Rust BinaryHeap).
        other
            .key
            .cmp(&self.key)
            .then_with(|| other.run_idx.cmp(&self.run_idx))
    }
}
impl PartialOrd for TsgbHeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Out-of-core bounded-RAM hash-partitioned `GROUP BY` operator supporting exact `COUNT`, `SUM`,
/// `MIN`, `MAX`, `AVG`, `COUNT_DISTINCT`, and `ANY_VALUE` under a strict `memory_limit_bytes` cap.
///
/// - **Phase 1:** Aggregates in RAM until estimated heap usage hits `memory_limit_bytes`, then
///   hash-partitions partial states via BLAKE3 into `P` sorted/partitioned `TSGB01` spill runs
///   (LZ4 + CRC32C + optional KMS [`KeyRing`] TDE encryption with unique per-run/per-frame AAD).
/// - **Phase 2:** Processes ONE partition at a time via bounded multi-pass k-way merge of sorted
///   runs (emitting 1 finalized group at a time — `O(1)` groups resident in RAM!), with automatic
///   external sort-dedup fallback if a single skewed group's `COUNT(DISTINCT)` exceeds RAM!
/// - **RAII Cleanup:** Securely overwrites with zeros and unlinks all temp spill files on `Drop`
///   even on error or panic.
pub struct ExternalSpillGroupBy {
    spill_dir: SecureSpillDir,
    num_partitions: usize,
    memory_limit_bytes: usize,
    in_mem: HashMap<Vec<CanonicalValue>, Vec<SpillGroupAcc>>,
    in_mem_bytes: usize,
    part_paths: Vec<Option<PathBuf>>,
    part_runs: Vec<Vec<TsgbRunSpan>>,
    next_run_id: usize,
    spilled_runs: usize,
    spilled_bytes: u64,
    peak_ram_bytes: usize,
    total_input_rows: u64,
}

impl ExternalSpillGroupBy {
    pub fn new(base_dir: &Path, memory_limit_bytes: usize) -> Self {
        Self::with_partitions(base_dir, memory_limit_bytes, DEFAULT_SPILL_PARTITIONS)
    }

    pub fn with_partitions(
        base_dir: &Path,
        memory_limit_bytes: usize,
        num_partitions: usize,
    ) -> Self {
        let p = num_partitions.clamp(2, 64);
        Self {
            spill_dir: SecureSpillDir::new(base_dir, "gb"),
            num_partitions: p,
            memory_limit_bytes: memory_limit_bytes.max(16 * 1024),
            in_mem: HashMap::new(),
            in_mem_bytes: 0,
            part_paths: vec![None; p],
            part_runs: (0..p).map(|_| Vec::new()).collect(),
            next_run_id: 0,
            spilled_runs: 0,
            spilled_bytes: 0,
            peak_ram_bytes: 0,
            total_input_rows: 0,
        }
    }

    /// Attach an optional KMS [`KeyRing`] so every spilled `TSGB01` frame is AEAD-encrypted on disk.
    pub fn with_key_ring(mut self, key_ring: Option<KeyRing>) -> Self {
        self.spill_dir = self.spill_dir.with_key_ring(key_ring);
        self
    }

    pub fn spill_dir_path(&self) -> &Path {
        self.spill_dir.path()
    }

    pub fn stats(&self) -> SpillGroupByStats {
        SpillGroupByStats {
            spilled_runs: self.spilled_runs,
            spilled_bytes: self.spilled_bytes,
            peak_ram_bytes: self.peak_ram_bytes,
            total_input_rows: self.total_input_rows,
            output_groups: 0,
            partitions: self.num_partitions,
        }
    }

    #[inline]
    fn frame_raw_cap(&self) -> usize {
        (self.memory_limit_bytes / 8).clamp(8 * 1024, 64 * 1024)
    }

    #[inline]
    fn merge_fan_in(&self) -> usize {
        (self.memory_limit_bytes / (24 * 1024)).clamp(4, MAX_MERGE_FAN_IN)
    }

    /// Ingest a single streaming row `(group_key, agg_inputs)`.
    pub fn push(&mut self, group_key: Vec<JsonValue>, agg_inputs: Vec<AggInput>) -> Result<()> {
        self.total_input_rows = self.total_input_rows.saturating_add(1);
        let ckey: Vec<CanonicalValue> = group_key.iter().map(CanonicalValue::from_json).collect();

        if let Some(existing) = self.in_mem.get_mut(&ckey) {
            let mut added = 0usize;
            for (dst, inp) in existing.iter_mut().zip(agg_inputs) {
                added = added.saturating_add(dst.update(inp));
            }
            self.in_mem_bytes = self.in_mem_bytes.saturating_add(added);
        } else {
            let accs: Vec<SpillGroupAcc> = agg_inputs
                .into_iter()
                .map(SpillGroupAcc::from_input)
                .collect();
            let est = 72
                + ckey.iter().map(CanonicalValue::est_bytes).sum::<usize>()
                + accs.iter().map(SpillGroupAcc::est_bytes).sum::<usize>();
            self.in_mem.insert(ckey, accs);
            self.in_mem_bytes = self.in_mem_bytes.saturating_add(est);
        }

        self.peak_ram_bytes = self.peak_ram_bytes.max(self.in_mem_bytes);
        if self.in_mem_bytes >= self.memory_limit_bytes {
            self.flush_in_mem_to_partitions()?;
        }
        Ok(())
    }

    /// Ingest a pre-aggregated partial group `(group_key, partial_accs)` (e.g. from a shard).
    pub fn push_partial(
        &mut self,
        group_key: Vec<JsonValue>,
        mut accs: Vec<SpillGroupAcc>,
    ) -> Result<()> {
        self.total_input_rows = self.total_input_rows.saturating_add(1);
        let ckey: Vec<CanonicalValue> = group_key.iter().map(CanonicalValue::from_json).collect();

        if let Some(existing) = self.in_mem.get_mut(&ckey) {
            let mut added = 0usize;
            for (dst, src) in existing.iter_mut().zip(accs) {
                added = added.saturating_add(dst.merge(src));
            }
            self.in_mem_bytes = self.in_mem_bytes.saturating_add(added);
        } else {
            if !crate::cluster::apply_level::legacy_minmax_skip_nan_active() {
                for acc in &mut accs {
                    match acc {
                        SpillGroupAcc::Min(slot) | SpillGroupAcc::Max(slot)
                            if matches!(slot.as_ref(), Some(JsonValue::Float(f)) if f.is_nan()) =>
                        {
                            *slot = None;
                        }
                        _ => {}
                    }
                }
            }
            let est = 72
                + ckey.iter().map(CanonicalValue::est_bytes).sum::<usize>()
                + accs.iter().map(SpillGroupAcc::est_bytes).sum::<usize>();
            self.in_mem.insert(ckey, accs);
            self.in_mem_bytes = self.in_mem_bytes.saturating_add(est);
        }

        self.peak_ram_bytes = self.peak_ram_bytes.max(self.in_mem_bytes);
        if self.in_mem_bytes >= self.memory_limit_bytes {
            self.flush_in_mem_to_partitions()?;
        }
        Ok(())
    }

    fn encode_group_entry(
        key: &[CanonicalValue],
        accs: &[SpillGroupAcc],
        scratch: &mut Vec<u8>,
    ) {
        scratch.clear();
        varint::encode_u64(key.len() as u64, scratch);
        for k in key {
            k.encode(scratch);
        }
        varint::encode_u64(accs.len() as u64, scratch);
        for a in accs {
            a.encode(scratch);
        }
    }

    /// Encode `(key, accs)` into one or more sorted entries with the same `key`, splitting any
    /// skewed `CountDistinct` accumulator(s) whenever a single group entry would exceed
    /// `max_entry_bytes` (strictly `< MAX_SPILL_FRAME_BYTES / 2`).
    fn emit_group_entry_chunks<F>(
        key: &[CanonicalValue],
        accs: &[SpillGroupAcc],
        max_entry_bytes: usize,
        scratch: &mut Vec<u8>,
        mut on_encoded: F,
    ) -> Result<()>
    where
        F: FnMut(&[u8]) -> Result<()>,
    {
        let est_key: usize = 10
            + key
                .iter()
                .map(|v| match v {
                    CanonicalValue::Str(s) | CanonicalValue::Complex(s) => 10 + s.len(),
                    _ => 10,
                })
                .sum::<usize>();
        let est_accs: usize = 10 + accs.iter().map(SpillGroupAcc::encoded_len_hint).sum::<usize>();
        let has_splittable_distinct = accs
            .iter()
            .any(|a| matches!(a, SpillGroupAcc::CountDistinct(s) if s.len() > 1));

        if !has_splittable_distinct || est_key.saturating_add(est_accs) <= max_entry_bytes {
            Self::encode_group_entry(key, accs, scratch);
            if !has_splittable_distinct || scratch.len() <= max_entry_bytes {
                return on_encoded(scratch);
            }
        }

        // Split oversized `CountDistinct` sets across multiple entries sharing `key`.
        // Entry 0 carries all non-distinct accumulators; follow-up entries carry neutral identities.
        let mut cur_accs: Vec<SpillGroupAcc> = accs
            .iter()
            .map(|a| match a {
                SpillGroupAcc::CountDistinct(_) => SpillGroupAcc::CountDistinct(HashSet::new()),
                other => other.clone(),
            })
            .collect();
        let mut cur_est = est_key
            + 10
            + cur_accs
                .iter()
                .map(SpillGroupAcc::encoded_len_hint)
                .sum::<usize>();
        let mut cur_has_payload = true;

        let empty_template: Vec<SpillGroupAcc> = accs.iter().map(SpillGroupAcc::empty_like).collect();
        let empty_base_est = est_key
            + 10
            + empty_template
                .iter()
                .map(SpillGroupAcc::encoded_len_hint)
                .sum::<usize>();

        for (ci, acc) in accs.iter().enumerate() {
            if let SpillGroupAcc::CountDistinct(set) = acc {
                let mut sorted: Vec<&CanonicalValue> = set.iter().collect();
                sorted.sort();
                for cv in sorted {
                    let item_est = match cv {
                        CanonicalValue::Str(s) | CanonicalValue::Complex(s) => 10 + s.len(),
                        _ => 10,
                    };
                    let cur_distinct_non_empty = cur_accs
                        .iter()
                        .any(|a| matches!(a, SpillGroupAcc::CountDistinct(s) if !s.is_empty()));
                    if cur_distinct_non_empty
                        && cur_est.saturating_add(item_est) > max_entry_bytes
                    {
                        Self::encode_group_entry(key, &cur_accs, scratch);
                        on_encoded(scratch)?;
                        cur_accs = empty_template.clone();
                        cur_est = empty_base_est;
                    }
                    if let SpillGroupAcc::CountDistinct(dst_set) = &mut cur_accs[ci] {
                        dst_set.insert((*cv).clone());
                    }
                    cur_est = cur_est.saturating_add(item_est);
                    cur_has_payload = true;
                }
            }
        }

        if cur_has_payload {
            Self::encode_group_entry(key, &cur_accs, scratch);
            on_encoded(scratch)?;
        }
        Ok(())
    }

    fn flush_in_mem_to_partitions(&mut self) -> Result<()> {
        if self.in_mem.is_empty() {
            return Ok(());
        }
        let query_id = self.spill_dir.query_id();
        let key_ring = self.spill_dir.key_ring().cloned();
        let frame_cap = self.frame_raw_cap();
        let max_entry_bytes = MAX_GROUP_ENTRY_BYTES.min(self.memory_limit_bytes.max(64 * 1024));
        let dir = self.spill_dir.ensure_created()?.to_path_buf();
        let run_id = self.next_run_id;
        self.next_run_id = self.next_run_id.saturating_add(1);

        let mut buckets: Vec<Vec<(Vec<CanonicalValue>, Vec<SpillGroupAcc>)>> =
            (0..self.num_partitions).map(|_| Vec::new()).collect();
        for (k, v) in self.in_mem.drain() {
            let pid = blake3_group_partition(&k, self.num_partitions);
            buckets[pid].push((k, v));
        }
        self.in_mem_bytes = 0;

        let mut body = Vec::with_capacity(frame_cap);
        let mut frame = Vec::with_capacity(frame_cap + 16);
        let mut entry_scratch = Vec::with_capacity(512);

        for (pid, mut items) in buckets.into_iter().enumerate() {
            if items.is_empty() {
                continue;
            }
            items.sort_by(|a, b| a.0.cmp(&b.0));

            let path = self.part_paths[pid]
                .get_or_insert_with(|| dir.join(format!("part_{pid:03}.tsgb")))
                .clone();
            let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
            let start_offset = f.metadata()?.len();
            let mut w = BufWriter::with_capacity(32 * 1024, &mut f);

            let mut frame_idx = 0u64;
            let mut count = 0usize;
            body.clear();

            let flush_cur_frame = |body: &mut Vec<u8>,
                                   frame: &mut Vec<u8>,
                                   count: &mut usize,
                                   frame_idx: &mut u64,
                                   w: &mut BufWriter<&mut File>,
                                   spilled_bytes: &mut u64|
             -> Result<()> {
                if *count == 0 {
                    return Ok(());
                }
                frame.clear();
                varint::encode_u64(*count as u64, frame);
                frame.extend_from_slice(body);
                let aad = format!(
                    "TSGB01:q={query_id}:p={pid}:pass=0:r={run_id}:f={}",
                    *frame_idx
                );
                *spilled_bytes += write_tagged_spill_frame(
                    w,
                    TSGB_FRAME_MAGIC,
                    frame,
                    key_ring.as_ref(),
                    aad.as_bytes(),
                )?;
                *frame_idx = frame_idx.saturating_add(1);
                *count = 0;
                body.clear();
                Ok(())
            };

            for (k, accs) in &items {
                Self::emit_group_entry_chunks(
                    k,
                    accs,
                    max_entry_bytes,
                    &mut entry_scratch,
                    |encoded| {
                        if count > 0 && body.len().saturating_add(encoded.len()) > frame_cap {
                            flush_cur_frame(
                                &mut body,
                                &mut frame,
                                &mut count,
                                &mut frame_idx,
                                &mut w,
                                &mut self.spilled_bytes,
                            )?;
                        }
                        body.extend_from_slice(encoded);
                        count += 1;
                        if body.len() >= frame_cap {
                            flush_cur_frame(
                                &mut body,
                                &mut frame,
                                &mut count,
                                &mut frame_idx,
                                &mut w,
                                &mut self.spilled_bytes,
                            )?;
                        }
                        Ok(())
                    },
                )?;
            }
            flush_cur_frame(
                &mut body,
                &mut frame,
                &mut count,
                &mut frame_idx,
                &mut w,
                &mut self.spilled_bytes,
            )?;
            w.flush()?;
            self.part_runs[pid].push(TsgbRunSpan {
                path,
                pass_idx: 0,
                run_id,
                offset: start_offset,
                frame_count: frame_idx,
            });
        }

        if key_ring.is_some() {
            zeroize_bytes(&mut body);
            zeroize_bytes(&mut frame);
            zeroize_bytes(&mut entry_scratch);
        }
        self.spilled_runs = self.spilled_runs.saturating_add(1);
        Ok(())
    }

    fn merge_partition_runs_to_file(
        &mut self,
        pid: usize,
        batch: &[TsgbRunSpan],
        out_pass: u32,
        out_run_id: usize,
    ) -> Result<TsgbRunSpan> {
        let query_id = self.spill_dir.query_id();
        let key_ring = self.spill_dir.key_ring().cloned();
        let frame_cap = self.frame_raw_cap();
        let per_run_buf =
            (self.memory_limit_bytes / (2 * batch.len().max(1))).clamp(4096, 32 * 1024);

        let mut readers = Vec::with_capacity(batch.len());
        for span in batch {
            readers.push(TsgbRunReader::open(
                span,
                query_id,
                pid,
                per_run_buf,
                key_ring.clone(),
            )?);
        }

        let mut heap: BinaryHeap<TsgbHeapItem> = BinaryHeap::with_capacity(readers.len());
        for (ri, rdr) in readers.iter_mut().enumerate() {
            if let Some((key, accs)) = rdr.next_entry()? {
                heap.push(TsgbHeapItem {
                    run_idx: ri,
                    key,
                    accs,
                });
            }
        }

        let out_path = self
            .spill_dir
            .path()
            .join(format!("part_{pid:03}_pass_{out_pass:03}_r{out_run_id:05}.tsgb"));
        let mut w = BufWriter::with_capacity(32 * 1024, File::create(&out_path)?);
        let mut body = Vec::with_capacity(frame_cap);
        let mut frame = Vec::with_capacity(frame_cap + 16);
        let mut entry_scratch = Vec::with_capacity(512);
        let mut frame_idx = 0u64;
        let mut count_in_frame = 0usize;
        let mut written = 0u64;

        let flush_frame = |body: &mut Vec<u8>,
                           frame: &mut Vec<u8>,
                           cnt: &mut usize,
                           fidx: &mut u64,
                           w: &mut BufWriter<File>|
         -> Result<u64> {
            if *cnt == 0 {
                return Ok(0);
            }
            frame.clear();
            varint::encode_u64(*cnt as u64, frame);
            frame.extend_from_slice(body);
            let aad = format!(
                "TSGB01:q={query_id}:p={pid}:pass={out_pass}:r={out_run_id}:f={}",
                *fidx
            );
            *fidx = fidx.saturating_add(1);
            *cnt = 0;
            body.clear();
            write_tagged_spill_frame(w, TSGB_FRAME_MAGIC, frame, key_ring.as_ref(), aad.as_bytes())
        };

        let distinct_cap =
            (self.memory_limit_bytes / 2).clamp(16 * 1024, MAX_GROUP_ENTRY_BYTES / 2);
        let max_entry_bytes = MAX_GROUP_ENTRY_BYTES.min(self.memory_limit_bytes.max(64 * 1024));

        while let Some(first) = heap.pop() {
            let ri = first.run_idx;
            if let Some((k, a)) = readers[ri].next_entry()? {
                heap.push(TsgbHeapItem {
                    run_idx: ri,
                    key: k,
                    accs: a,
                });
            }
            let cur_key = first.key;
            let mut cur_accs = first.accs;
            let mut cur_distinct_bytes: usize = cur_accs
                .iter()
                .filter(|a| matches!(a, SpillGroupAcc::CountDistinct(_)))
                .map(SpillGroupAcc::est_bytes)
                .sum();

            // Merge equal keys across runs while staying bounded; if a single skewed group's
            // CountDistinct exceeds `distinct_cap`, flush the partial group early and emit
            // another chunk with the same key (still sorted!) so the final pass handles it via
            // external sort-dedup without ever blowing RAM or `MAX_SPILL_FRAME_BYTES`!
            while let Some(peek) = heap.peek() {
                if peek.key != cur_key {
                    break;
                }
                if cur_distinct_bytes >= distinct_cap {
                    break;
                }
                let next_item = heap.pop().unwrap();
                let nri = next_item.run_idx;
                if let Some((k, a)) = readers[nri].next_entry()? {
                    heap.push(TsgbHeapItem {
                        run_idx: nri,
                        key: k,
                        accs: a,
                    });
                }
                for (dst, src) in cur_accs.iter_mut().zip(next_item.accs) {
                    let added = dst.merge(src);
                    if matches!(dst, SpillGroupAcc::CountDistinct(_)) {
                        cur_distinct_bytes = cur_distinct_bytes.saturating_add(added);
                    }
                }
            }

            Self::emit_group_entry_chunks(
                &cur_key,
                &cur_accs,
                max_entry_bytes,
                &mut entry_scratch,
                |encoded| {
                    if count_in_frame > 0 && body.len().saturating_add(encoded.len()) > frame_cap {
                        written += flush_frame(
                            &mut body,
                            &mut frame,
                            &mut count_in_frame,
                            &mut frame_idx,
                            &mut w,
                        )?;
                    }
                    body.extend_from_slice(encoded);
                    count_in_frame += 1;
                    if body.len() >= frame_cap {
                        written += flush_frame(
                            &mut body,
                            &mut frame,
                            &mut count_in_frame,
                            &mut frame_idx,
                            &mut w,
                        )?;
                    }
                    Ok(())
                },
            )?;
        }
        written += flush_frame(&mut body, &mut frame, &mut count_in_frame, &mut frame_idx, &mut w)?;
        w.flush()?;

        if key_ring.is_some() {
            zeroize_bytes(&mut body);
            zeroize_bytes(&mut frame);
            zeroize_bytes(&mut entry_scratch);
        }
        drop(heap);
        drop(readers);

        // Clean up any intermediate pass files from `batch` (keep original pass=0 partition file
        // until all its spans have been consumed at the end of partition `pid`).
        let mut unlinked = HashSet::new();
        for span in batch {
            if span.pass_idx > 0 && unlinked.insert(span.path.clone()) {
                secure_zeroize_and_unlink(&span.path);
            }
        }

        self.spilled_bytes = self.spilled_bytes.saturating_add(written);
        self.spilled_runs = self.spilled_runs.saturating_add(1);
        Ok(TsgbRunSpan {
            path: out_path,
            pass_idx: out_pass,
            run_id: out_run_id,
            offset: 0,
            frame_count: frame_idx,
        })
    }

    /// Phase 2: Merge all partitions one at a time in strictly bounded RAM, emitting each final
    /// `(group_key_json, agg_results_json)` to `on_group`!
    pub fn finish_each<F>(mut self, mut on_group: F) -> Result<SpillGroupByStats>
    where
        F: FnMut(Vec<JsonValue>, Vec<JsonValue>) -> Result<()>,
    {
        if self.spilled_runs == 0 {
            let mut emitted = 0u64;
            for (ckey, accs) in self.in_mem.drain() {
                let key_json: Vec<JsonValue> = ckey.iter().map(CanonicalValue::to_json).collect();
                let vals: Vec<JsonValue> = accs.into_iter().map(SpillGroupAcc::finalize).collect();
                on_group(key_json, vals)?;
                emitted += 1;
            }
            return Ok(SpillGroupByStats {
                spilled_runs: 0,
                spilled_bytes: 0,
                peak_ram_bytes: self.peak_ram_bytes,
                total_input_rows: self.total_input_rows,
                output_groups: emitted,
                partitions: self.num_partitions,
            });
        }

        if !self.in_mem.is_empty() {
            self.flush_in_mem_to_partitions()?;
        }
        // Reclaim all Phase 1 hash-table RAM before Phase 2 partition merges!
        self.in_mem = HashMap::new();
        self.in_mem_bytes = 0;

        let fan_in = self.merge_fan_in();
        let distinct_spill_limit = (self.memory_limit_bytes / 2).max(16 * 1024);
        let mut emitted = 0u64;

        for pid in 0..self.num_partitions {
            let mut spans = std::mem::take(&mut self.part_runs[pid]);
            if spans.is_empty() {
                continue;
            }
            let mut pass_idx = 1u32;
            while spans.len() > fan_in {
                let mut next_spans = Vec::with_capacity(spans.len().div_ceil(fan_in));
                for (batch_idx, chunk) in spans.chunks(fan_in).enumerate() {
                    if chunk.len() == 1 {
                        next_spans.push(chunk[0].clone());
                    } else {
                        let merged =
                            self.merge_partition_runs_to_file(pid, chunk, pass_idx, batch_idx)?;
                        next_spans.push(merged);
                    }
                }
                spans = next_spans;
                pass_idx = pass_idx.saturating_add(1);
            }

            let query_id = self.spill_dir.query_id();
            let key_ring = self.spill_dir.key_ring().cloned();
            let per_run_buf =
                (self.memory_limit_bytes / (2 * spans.len().max(1))).clamp(4096, 32 * 1024);
            let merge_ram = spans
                .len()
                .saturating_mul(per_run_buf + self.frame_raw_cap());
            self.peak_ram_bytes = self.peak_ram_bytes.max(merge_ram);

            let mut readers = Vec::with_capacity(spans.len());
            for span in &spans {
                readers.push(TsgbRunReader::open(
                    span,
                    query_id,
                    pid,
                    per_run_buf,
                    key_ring.clone(),
                )?);
            }

            let mut heap: BinaryHeap<TsgbHeapItem> = BinaryHeap::with_capacity(readers.len());
            for (ri, rdr) in readers.iter_mut().enumerate() {
                if let Some((key, accs)) = rdr.next_entry()? {
                    heap.push(TsgbHeapItem {
                        run_idx: ri,
                        key,
                        accs,
                    });
                }
            }

            let spill_root_for_distinct = self.spill_dir.path().to_path_buf();

            while let Some(first) = heap.pop() {
                let ri = first.run_idx;
                if let Some((k, a)) = readers[ri].next_entry()? {
                    heap.push(TsgbHeapItem {
                        run_idx: ri,
                        key: k,
                        accs: a,
                    });
                }
                let cur_key = first.key;
                let mut cur_accs = first.accs;
                // Optional external sort-dedup spillers for any single skewed group whose
                // `COUNT(DISTINCT)` exceeds `distinct_spill_limit`!
                let mut distinct_spillers: Vec<Option<ExternalMergeSort>> =
                    (0..cur_accs.len()).map(|_| None).collect();
                let mut distinct_bytes: Vec<usize> = cur_accs
                    .iter()
                    .map(|a| {
                        if matches!(a, SpillGroupAcc::CountDistinct(_)) {
                            a.est_bytes()
                        } else {
                            0
                        }
                    })
                    .collect();

                while let Some(peek) = heap.peek() {
                    if peek.key != cur_key {
                        break;
                    }
                    let next_item = heap.pop().unwrap();
                    let nri = next_item.run_idx;
                    if let Some((k, a)) = readers[nri].next_entry()? {
                        heap.push(TsgbHeapItem {
                            run_idx: nri,
                            key: k,
                            accs: a,
                        });
                    }
                    for (ci, (dst, src)) in
                        cur_accs.iter_mut().zip(next_item.accs).enumerate()
                    {
                        if let Some(ref mut sorter) = distinct_spillers[ci] {
                            if let SpillGroupAcc::CountDistinct(s) = src {
                                for cv in s {
                                    sorter.push(canonical_value_to_sort_row(cv))?;
                                }
                            }
                            continue;
                        }
                        if matches!(dst, SpillGroupAcc::CountDistinct(_)) {
                            let added = dst.merge(src);
                            distinct_bytes[ci] = distinct_bytes[ci].saturating_add(added);
                            if distinct_bytes[ci] >= distinct_spill_limit {
                                let mut sorter = ExternalMergeSort::new(
                                    &spill_root_for_distinct,
                                    vec![SortSpec::asc(0), SortSpec::asc(1)],
                                    distinct_spill_limit,
                                )
                                .with_key_ring(key_ring.clone());
                                if let SpillGroupAcc::CountDistinct(set) = dst {
                                    for cv in set.drain() {
                                        sorter.push(canonical_value_to_sort_row(cv))?;
                                    }
                                    set.shrink_to_fit();
                                }
                                distinct_bytes[ci] = 0;
                                distinct_spillers[ci] = Some(sorter);
                            }
                        } else {
                            let _ = dst.merge(src);
                        }
                    }
                }

                let mut final_vals = Vec::with_capacity(cur_accs.len());
                for (ci, acc) in cur_accs.into_iter().enumerate() {
                    if let Some(sorter) = distinct_spillers[ci].take() {
                        let mut prev: Option<Vec<JsonValue>> = None;
                        let mut exact_cnt = 0u64;
                        let sort_stats = sorter.finish_each(|row| {
                            if prev.as_ref() != Some(&row) {
                                exact_cnt = exact_cnt.saturating_add(1);
                                prev = Some(row);
                            }
                            Ok(())
                        })?;
                        self.spilled_bytes =
                            self.spilled_bytes.saturating_add(sort_stats.spilled_bytes);
                        self.spilled_runs =
                            self.spilled_runs.saturating_add(sort_stats.spilled_runs);
                        final_vals.push(JsonValue::Int(exact_cnt as i64));
                    } else {
                        final_vals.push(acc.finalize());
                    }
                }

                let key_json: Vec<JsonValue> = cur_key.iter().map(CanonicalValue::to_json).collect();
                on_group(key_json, final_vals)?;
                emitted += 1;
            }

            drop(heap);
            drop(readers);

            // Reclaim NVMe space immediately for completed partition `pid`!
            let mut unlinked = HashSet::new();
            for span in &spans {
                if unlinked.insert(span.path.clone()) {
                    secure_zeroize_and_unlink(&span.path);
                }
            }
            if let Some(orig_path) = self.part_paths[pid].take()
                && unlinked.insert(orig_path.clone())
            {
                secure_zeroize_and_unlink(&orig_path);
            }
        }

        Ok(SpillGroupByStats {
            spilled_runs: self.spilled_runs,
            spilled_bytes: self.spilled_bytes,
            peak_ram_bytes: self.peak_ram_bytes,
            total_input_rows: self.total_input_rows,
            output_groups: emitted,
            partitions: self.num_partitions,
        })
    }

    /// Finalize and collect all `(group_key_json, agg_results_json)` pairs plus exact telemetry.
    pub fn finish(self) -> Result<(Vec<SpillGroupRow>, SpillGroupByStats)> {
        let mut out = Vec::new();
        let stats = self.finish_each(|k, v| {
            out.push((k, v));
            Ok(())
        })?;
        Ok((out, stats))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_external_merge_sorter_spills_and_cleans_up() {
        let base = std::env::temp_dir().join(format!("tdb_spill_sort_{}", now_unix_nanos()));
        let specs = vec![SpillSortSpec {
            desc: true,
            nulls_first: false,
        }];
        let mut sorter = ExternalMergeSorter::new(&base, specs, 16 * 1024);
        let spill_path = sorter.spill_dir.path().to_path_buf();
        for i in 0..2_000i64 {
            let k = (i * 7919) % 2_000;
            sorter
                .push(
                    vec![JsonValue::Int(k)],
                    vec![JsonValue::Int(k), JsonValue::String(format!("row_{k:04}"))],
                )
                .unwrap();
        }
        assert!(sorter.spilled_run_count() >= 2);
        assert!(sorter.spilled_bytes() > 0);
        let top10 = sorter.finish(5, Some(10)).unwrap();
        assert_eq!(top10.len(), 10);
        for (idx, row) in top10.iter().enumerate() {
            assert_eq!(row[0], JsonValue::Int(1999 - 5 - idx as i64));
        }
        // RAII Drop must remove the per-query spill directory cleanly!
        assert!(!spill_path.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_external_hash_aggregator_spills_and_matches_exact() {
        let base = std::env::temp_dir().join(format!("tdb_spill_agg_{}", now_unix_nanos()));
        let mut agg = ExternalHashAggregator::new(&base, 24 * 1024);
        let spill_path = agg.spill_dir.path().to_path_buf();
        for i in 0..3_000u64 {
            let g = format!("user_{:04}", i % 600);
            agg.merge_group(
                vec![SpillGroupKey::Str(g)],
                vec![
                    SpillAcc::Count(1),
                    SpillAcc::Sum(i as f64, true),
                    SpillAcc::Min(i as f64),
                    SpillAcc::Max(i as f64),
                ],
            )
            .unwrap();
        }
        assert!(agg.spill_flushes() >= 2);
        let mut out: HashMap<String, (u64, f64, f64, f64)> = HashMap::new();
        agg.finalize_each(|k, accs| {
            let SpillGroupKey::Str(name) = &k[0] else {
                unreachable!();
            };
            let SpillAcc::Count(c) = accs[0] else { unreachable!() };
            let SpillAcc::Sum(s, _) = accs[1] else { unreachable!() };
            let SpillAcc::Min(mn) = accs[2] else { unreachable!() };
            let SpillAcc::Max(mx) = accs[3] else { unreachable!() };
            out.insert(name.clone(), (c, s, mn, mx));
            Ok(())
        })
        .unwrap();
        assert_eq!(out.len(), 600);
        // user_0000 saw i in {0, 600, 1200, 1800, 2400} -> count=5, sum=6000, min=0, max=2400
        assert_eq!(out["user_0000"], (5, 6000.0, 0.0, 2400.0));
        assert!(!spill_path.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_external_merge_sorter_limit_zero_and_multipass_fan_in() {
        let base = std::env::temp_dir().join(format!("tdb_spill_lim0_{}", now_unix_nanos()));
        let specs = vec![SpillSortSpec {
            desc: false,
            nulls_first: true,
        }];
        // 1. LIMIT 0 with spilled runs MUST return 0 rows (not 1!)
        let mut sorter = ExternalMergeSorter::new(&base, specs.clone(), 16 * 1024);
        for i in 0..1_000i64 {
            sorter
                .push(
                    vec![JsonValue::Int(i)],
                    vec![JsonValue::Int(i), JsonValue::String(format!("r_{i:04}"))],
                )
                .unwrap();
        }
        assert!(sorter.spilled_run_count() >= 2);
        let empty = sorter.finish(0, Some(0)).unwrap();
        assert!(empty.is_empty(), "LIMIT 0 on spilled sorter must return 0 rows");

        // 2. Multi-pass merge (> 64 spilled runs -> capped at 64 runs/pass!)
        let mut big = ExternalMergeSorter::new(&base, specs, 16 * 1024);
        let total = 2_500i64;
        for i in 0..total {
            let k = (i * 1999) % total;
            big.push(
                vec![JsonValue::Int(k)],
                vec![
                    JsonValue::Int(k),
                    JsonValue::String(format!("payload_{k:04}_{}", "x".repeat(400))),
                ],
            )
            .unwrap();
        }
        assert!(
            big.spilled_run_count() > MAX_MERGE_FAN_IN,
            "expected > {MAX_MERGE_FAN_IN} runs to exercise multi-pass merge, got {}",
            big.spilled_run_count()
        );
        let top20 = big.finish(10, Some(20)).unwrap();
        assert_eq!(top20.len(), 20);
        for (idx, row) in top20.iter().enumerate() {
            assert_eq!(row[0], JsonValue::Int(10 + idx as i64));
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_spill_corrupt_crc_oversized_clen_and_vec_caps() {
        // 1. Oversized clen (> 64 MiB) rejected immediately without allocating 4 GiB!
        let mut huge_hdr = Vec::new();
        huge_hdr.extend_from_slice(SPILL_FRAME_MAGIC);
        huge_hdr.extend_from_slice(&(u32::MAX).to_le_bytes());
        huge_hdr.extend_from_slice(&0u32.to_le_bytes());
        let mut cursor = std::io::Cursor::new(huge_hdr);
        assert!(matches!(
            read_spill_frame(&mut cursor, None, b"aad"),
            Err(DbError::Corruption(_))
        ));

        // 2. Zero-length clen rejected!
        let mut zero_hdr = Vec::new();
        zero_hdr.extend_from_slice(SPILL_FRAME_MAGIC);
        zero_hdr.extend_from_slice(&0u32.to_le_bytes());
        zero_hdr.extend_from_slice(&0u32.to_le_bytes());
        let mut cursor = std::io::Cursor::new(zero_hdr);
        assert!(matches!(
            read_spill_frame(&mut cursor, None, b"aad"),
            Err(DbError::Corruption(_))
        ));

        // 3. Corrupt CRC32C rejected!
        let mut frame_buf = Vec::new();
        write_spill_frame(&mut frame_buf, b"hello_spill_world", None, b"aad").unwrap();
        let last = frame_buf.len() - 1;
        frame_buf[last] ^= 0xFF;
        let mut cursor = std::io::Cursor::new(frame_buf);
        assert!(matches!(
            read_spill_frame(&mut cursor, None, b"aad"),
            Err(DbError::Corruption(_))
        ));

        // 4. Oversized klen in RunReader rejected without OOM!
        let base = std::env::temp_dir().join(format!("tdb_spill_badvec_{}", now_unix_nanos()));
        fs::create_dir_all(&base).unwrap();
        let bad_run = base.join("bad_run.spill");
        let mut payload = Vec::new();
        varint::encode_u64(1, &mut payload); // 1 row
        varint::encode_u64((MAX_SPILL_VEC_LEN as u64) + 10, &mut payload); // huge klen!
        {
            let mut f = File::create(&bad_run).unwrap();
            write_spill_frame(&mut f, &payload, None, b"spill:bad_run.spill:frame:0").unwrap();
        }
        let mut rdr = RunReader::open(&bad_run, None).unwrap();
        assert!(matches!(rdr.next_row(), Err(DbError::Corruption(_))));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_spill_kms_aead_roundtrip_wrong_key_and_sweep_stale_dirs() {
        let base = std::env::temp_dir().join(format!("tdb_spill_kms_{}", now_unix_nanos()));
        let kr1 = KeyRing::new(1, [0x33u8; 32]);
        let kr_wrong = KeyRing::new(1, [0x44u8; 32]);

        // 1. KMS AEAD frame round-trip + wrong-key / missing-key / downgrade fail-closed!
        let secret = b"TOP_SECRET_SPILL_PAYLOAD_1234567890";
        let mut enc_frame = Vec::new();
        write_spill_frame(&mut enc_frame, secret, Some(&kr1), b"spill:test:frame:0").unwrap();
        assert!(
            !enc_frame.windows(secret.len()).any(|w| w == secret),
            "encrypted spill frame must never contain plaintext!"
        );
        // Correct key succeeds:
        let dec = read_spill_frame(
            &mut std::io::Cursor::new(&enc_frame),
            Some(&kr1),
            b"spill:test:frame:0",
        )
        .unwrap()
        .unwrap();
        assert_eq!(dec, secret);
        // Wrong key fails closed:
        assert!(
            read_spill_frame(
                &mut std::io::Cursor::new(&enc_frame),
                Some(&kr_wrong),
                b"spill:test:frame:0",
            )
            .is_err()
        );
        // Wrong AAD fails closed:
        assert!(
            read_spill_frame(
                &mut std::io::Cursor::new(&enc_frame),
                Some(&kr1),
                b"spill:test:frame:1",
            )
            .is_err()
        );
        // Missing key fails closed:
        assert!(
            read_spill_frame(&mut std::io::Cursor::new(&enc_frame), None, b"spill:test:frame:0")
                .is_err()
        );
        // Plaintext frame rejected when keyring is configured (downgrade protection!):
        let mut plain_frame = Vec::new();
        write_spill_frame(&mut plain_frame, secret, None, b"spill:test:frame:0").unwrap();
        assert!(
            read_spill_frame(
                &mut std::io::Cursor::new(&plain_frame),
                Some(&kr1),
                b"spill:test:frame:0",
            )
            .is_err()
        );

        // 2. ExternalMergeSorter + ExternalHashAggregator full KMS AEAD round-trip!
        let specs = vec![SpillSortSpec {
            desc: false,
            nulls_first: true,
        }];
        let mut sorter =
            ExternalMergeSorter::new(&base, specs, 16 * 1024).with_key_ring(Some(kr1.clone()));
        for i in (0..600i64).rev() {
            sorter
                .push(
                    vec![JsonValue::Int(i)],
                    vec![JsonValue::Int(i), JsonValue::String(format!("secret_{i:04}"))],
                )
                .unwrap();
        }
        assert!(sorter.spilled_run_count() >= 2);
        let sorted = sorter.finish(0, Some(5)).unwrap();
        assert_eq!(sorted.len(), 5);
        assert_eq!(sorted[0][0], JsonValue::Int(0));
        assert_eq!(sorted[4][0], JsonValue::Int(4));

        let mut agg = ExternalHashAggregator::new(&base, 16 * 1024).with_key_ring(Some(kr1));
        for i in 0..1_200u64 {
            let mut hll = HllSketch::new();
            hll.add_hash(i);
            let mut dd = DdSketch::new(0.01);
            dd.add((i % 50) as f64 + 1.0);
            agg.merge_group(
                vec![
                    SpillGroupKey::Int((i % 200) as i64),
                    SpillGroupKey::Bool(i % 2 == 0),
                    SpillGroupKey::Null,
                    SpillGroupKey::FloatBits((1.5f64).to_bits()),
                ],
                vec![
                    SpillAcc::Avg(i as f64, 1),
                    SpillAcc::Hll(hll),
                    SpillAcc::DdSketch(dd),
                    SpillAcc::Welford {
                        count: 1,
                        mean: i as f64,
                        m2: 0.0,
                    },
                    SpillAcc::AnyVal(Some(JsonValue::Int(i as i64)), true),
                ],
            )
            .unwrap();
        }
        assert!(agg.spill_flushes() >= 1);
        let mut group_cnt = 0usize;
        agg.finalize_each(|_k, accs| {
            assert_eq!(accs.len(), 5);
            group_cnt += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(group_cnt, 200);

        // 3. `sweep_stale_dirs` removes orphaned `q_*` directories cleanly!
        let orphan1 = base.join(".spill").join("q_99999_1_12345");
        let orphan2 = base.join(".spill").join("q_99999_2_67890");
        let keep_file = base.join(".spill").join("keep_me.txt");
        fs::create_dir_all(&orphan1).unwrap();
        fs::create_dir_all(&orphan2).unwrap();
        fs::write(orphan1.join("run_00000.spill"), b"orphaned").unwrap();
        fs::write(&keep_file, b"ok").unwrap();
        let swept = SpillDir::sweep_stale_dirs(&base);
        assert_eq!(swept, 2);
        assert!(!orphan1.exists());
        assert!(!orphan2.exists());
        assert!(keep_file.exists());
        let _ = fs::remove_dir_all(&base);
    }

    fn naive_nested_loop_join(
        probe: &[(Vec<JsonValue>, Vec<JsonValue>)],
        build: &[(Vec<JsonValue>, Vec<JsonValue>)],
        join_type: GraceJoinType,
        probe_w: usize,
        build_w: usize,
    ) -> Vec<Vec<JsonValue>> {
        let keys_eq = |a: &[JsonValue], b: &[JsonValue]| -> bool {
            match (canonicalize_join_key(a), canonicalize_join_key(b)) {
                (Some(ka), Some(kb)) => ka == kb,
                _ => false,
            }
        };
        let mut out = Vec::new();
        let mut build_matched = vec![false; build.len()];
        for (pk, pr) in probe {
            let mut matched = false;
            for (bi, (bk, br)) in build.iter().enumerate() {
                if keys_eq(pk, bk) {
                    matched = true;
                    build_matched[bi] = true;
                    match join_type {
                        GraceJoinType::Inner
                        | GraceJoinType::Left
                        | GraceJoinType::Right
                        | GraceJoinType::Full => {
                            let mut row = pr.clone();
                            row.extend_from_slice(br);
                            out.push(row);
                        }
                        GraceJoinType::Semi => {
                            out.push(pr.clone());
                            break;
                        }
                        GraceJoinType::Anti => {
                            break;
                        }
                    }
                }
            }
            if !matched {
                match join_type {
                    GraceJoinType::Left | GraceJoinType::Full => {
                        let mut row = pr.clone();
                        row.resize(probe_w + build_w, JsonValue::Null);
                        out.push(row);
                    }
                    GraceJoinType::Anti => {
                        out.push(pr.clone());
                    }
                    _ => {}
                }
            }
        }
        if matches!(join_type, GraceJoinType::Right | GraceJoinType::Full) {
            for (bi, (_, br)) in build.iter().enumerate() {
                if !build_matched[bi] {
                    let mut row = vec![JsonValue::Null; probe_w];
                    row.extend_from_slice(br);
                    out.push(row);
                }
            }
        }
        out
    }

    fn canonical_sort_rows(rows: &mut [Vec<JsonValue>]) {
        rows.sort_by(|a, b| {
            let sa: Vec<String> = a.iter().map(JsonValue::to_canonical_string).collect();
            let sb: Vec<String> = b.iter().map(JsonValue::to_canonical_string).collect();
            sa.cmp(&sb)
        });
    }

    #[test]
    fn test_external_grace_hash_join_all_modes_forced_spill_plain_and_kms() {
        let base = std::env::temp_dir().join(format!("tdb_grace_join_{}", now_unix_nanos()));
        let kr = KeyRing::new(1, [0xA7u8; 32]);

        // Dataset with:
        // - Composite 2-column join keys (Int/Float numeric equivalence + String)
        // - Heavily skewed hot key ("hot", 7) with many duplicates on both sides
        // - SQL NULL keys in col 0, col 1, or both on both sides
        // - Unmatched probe keys and unmatched build keys
        let mut build_data: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = Vec::new();
        for i in 0..220i64 {
            let key = if i < 35 {
                vec![JsonValue::Int(7), JsonValue::String("hot".into())]
            } else if i < 50 {
                vec![JsonValue::Null, JsonValue::String(format!("bn_{i}"))]
            } else if i < 60 {
                vec![JsonValue::Int(i), JsonValue::Null]
            } else if i % 4 == 0 {
                // Float 5.0 must match Int 5 on probe side!
                vec![JsonValue::Float((i % 30) as f64), JsonValue::String(format!("k_{}", i % 30))]
            } else if i < 160 {
                vec![JsonValue::Int(i % 45), JsonValue::String(format!("k_{}", i % 45))]
            } else {
                vec![JsonValue::Int(10_000 + i), JsonValue::String(format!("only_b_{i}"))]
            };
            let row = vec![
                JsonValue::Int(i),
                JsonValue::String(format!("build_secret_payload_{i:04}")),
            ];
            build_data.push((key, row));
        }

        let mut probe_data: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = Vec::new();
        for j in 0..180i64 {
            let key = if j < 20 {
                vec![JsonValue::Int(7), JsonValue::String("hot".into())]
            } else if j < 35 {
                vec![JsonValue::Null, JsonValue::String(format!("pn_{j}"))]
            } else if j < 45 {
                vec![JsonValue::Int(j), JsonValue::Null]
            } else if j < 130 {
                vec![JsonValue::Int(j % 45), JsonValue::String(format!("k_{}", j % 45))]
            } else {
                vec![JsonValue::Int(20_000 + j), JsonValue::String(format!("only_p_{j}"))]
            };
            let row = vec![
                JsonValue::Int(j),
                JsonValue::String(format!("probe_val_{j:04}")),
                JsonValue::Bool(j % 2 == 0),
            ];
            probe_data.push((key, row));
        }

        let all_modes = [
            GraceJoinType::Inner,
            GraceJoinType::Left,
            GraceJoinType::Right,
            GraceJoinType::Full,
            GraceJoinType::Semi,
            GraceJoinType::Anti,
        ];

        for &mode in &all_modes {
            let mut expected = naive_nested_loop_join(&probe_data, &build_data, mode, 3, 2);
            canonical_sort_rows(&mut expected);

            // 1. In-memory adaptive fast path (high budget -> zero disk I/O!)
            let mut mem_join = ExternalGraceHashJoin::new(&base, mode, 64 * 1024 * 1024)
                .with_widths(3, 2);
            let mem_dir = mem_join.spill_dir_path().to_path_buf();
            for (k, r) in &build_data {
                mem_join.push_build(k.clone(), r.clone()).unwrap();
            }
            for (k, r) in &probe_data {
                mem_join.push_probe(k.clone(), r.clone()).unwrap();
            }
            assert!(!mem_join.spilled(), "mode {mode:?} should stay in RAM under 64 MiB");
            assert!(!mem_dir.exists(), "zero temp dir creation when in RAM");
            let (mut mem_rows, mem_metrics) = mem_join.finish_with_metrics().unwrap();
            assert!(!mem_metrics.spilled);
            assert_eq!(mem_metrics.spilled_bytes, 0);
            canonical_sort_rows(&mut mem_rows);
            assert_eq!(mem_rows, expected, "in-memory parity mismatch for {mode:?}");

            // 2. Forced Grace-Hash spill (4096 bytes) WITHOUT KMS encryption
            let mut plain_join = ExternalGraceHashJoin::new(&base, mode, 4096).with_widths(3, 2);
            let plain_dir = plain_join.spill_dir_path().to_path_buf();
            for (k, r) in &build_data {
                plain_join.push_build(k.clone(), r.clone()).unwrap();
            }
            for (k, r) in &probe_data {
                plain_join.push_probe(k.clone(), r.clone()).unwrap();
            }
            assert!(plain_join.spilled(), "mode {mode:?} must spill at 4096B budget");
            assert_eq!(plain_join.partitions(), 32);
            let (mut plain_rows, plain_metrics) = plain_join.finish_with_metrics().unwrap();
            assert!(plain_metrics.spilled);
            assert!(plain_metrics.spilled_bytes > 0);
            assert_eq!(plain_metrics.partitions, 32);
            assert!(!plain_dir.exists(), "RAII Drop must delete spill dir");
            canonical_sort_rows(&mut plain_rows);
            assert_eq!(plain_rows, expected, "spilled plain parity mismatch for {mode:?}");

            // 3. Forced Grace-Hash spill (4096 bytes) WITH KMS KeyRing AEAD encryption
            let mut kms_join = ExternalGraceHashJoin::new(&base, mode, 4096)
                .with_key_ring(Some(kr.clone()))
                .with_widths(3, 2);
            let kms_dir = kms_join.spill_dir_path().to_path_buf();
            for (k, r) in &build_data {
                kms_join.push_build(k.clone(), r.clone()).unwrap();
            }
            for (k, r) in &probe_data {
                kms_join.push_probe(k.clone(), r.clone()).unwrap();
            }
            assert!(kms_join.spilled());
            // Verify zero plaintext leakage on disk across all spilled KMS files!
            for entry in fs::read_dir(&kms_dir).unwrap().flatten() {
                let raw = fs::read(entry.path()).unwrap();
                assert!(
                    !raw.windows(b"build_secret_payload_".len())
                        .any(|w| w == b"build_secret_payload_"),
                    "KMS-encrypted join spill file must never contain plaintext!"
                );
            }
            let (mut kms_rows, kms_metrics) = kms_join.finish_with_metrics().unwrap();
            assert!(kms_metrics.spilled);
            assert!(kms_metrics.spilled_bytes > 0);
            assert!(!kms_dir.exists(), "RAII Drop must delete KMS spill dir");
            canonical_sort_rows(&mut kms_rows);
            assert_eq!(kms_rows, expected, "spilled KMS parity mismatch for {mode:?}");
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_external_grace_hash_join_tamper_rejection_and_raii_cleanup() {
        let base = std::env::temp_dir().join(format!("tdb_grace_tamper_{}", now_unix_nanos()));
        let kr = KeyRing::new(1, [0x5Cu8; 32]);

        for use_kms in [false, true] {
            let mut join = ExternalGraceHashJoin::new(&base, GraceJoinType::Inner, 4096)
                .with_key_ring(if use_kms { Some(kr.clone()) } else { None })
                .with_widths(2, 2);
            let spill_path = join.spill_dir_path().to_path_buf();
            for i in 0..200i64 {
                join.push_build(
                    vec![JsonValue::Int(i % 50)],
                    vec![JsonValue::Int(i), JsonValue::String(format!("secret_row_{i:04}"))],
                )
                .unwrap();
            }
            for i in 0..100i64 {
                join.push_probe(
                    vec![JsonValue::Int(i % 50)],
                    vec![JsonValue::Int(i), JsonValue::String(format!("probe_row_{i:04}"))],
                )
                .unwrap();
            }
            assert!(join.spilled());
            // Corrupt a spilled build partition file on disk!
            let target_file = fs::read_dir(&spill_path)
                .unwrap()
                .flatten()
                .map(|e| e.path())
                .find(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|s| s.starts_with("join_build_p"))
                })
                .expect("expected at least one spilled build partition file");
            let mut bytes = fs::read(&target_file).unwrap();
            assert!(bytes.len() > 16);
            let flip_idx = bytes.len() - 3;
            bytes[flip_idx] ^= 0xAA;
            fs::write(&target_file, &bytes).unwrap();

            let err = join.finish();
            assert!(
                matches!(err, Err(DbError::Corruption(_))),
                "corrupted spill file (use_kms={use_kms}) must fail closed with Corruption, got: {err:?}"
            );
            assert!(
                !spill_path.exists(),
                "RAII Drop must still clean up spill dir on corruption error"
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_out_of_core_group_by_and_join_spill_parity_through_db_query() {
        use crate::engine::{DbConfig, TrajectDb};
        use crate::model::eval::EvalScore;
        use crate::model::ids::{SpanId, TraceId};
        use crate::model::span::Span;

        let ts = now_unix_nanos();
        let dir_mem = std::env::temp_dir().join(format!("tdb_qspill_mem_{ts}"));
        let dir_spill = std::env::temp_dir().join(format!("tdb_qspill_disk_{ts}"));
        let dir_env = std::env::temp_dir().join(format!("tdb_qspill_env_{ts}"));

        let mut cfg_mem = DbConfig::new(&dir_mem);
        cfg_mem.enable_query_cache = false;
        cfg_mem.max_query_memory_bytes = 256 * 1024 * 1024;
        cfg_mem.query_spill_threshold_bytes = None;

        let mut cfg_spill = DbConfig::new(&dir_spill);
        cfg_spill.enable_query_cache = false;
        // Tight memory budget + 4 KiB spill threshold + KMS AEAD key_ring!
        cfg_spill.max_query_memory_bytes = 2 * 1024 * 1024;
        cfg_spill.query_spill_threshold_bytes = Some(4096);
        cfg_spill.key_ring = Some(KeyRing::new(1, [0x71u8; 32]));

        let mut cfg_env = DbConfig::new(&dir_env);
        cfg_env.enable_query_cache = false;
        cfg_env.query_spill_threshold_bytes = None;

        let db_mem = TrajectDb::open(cfg_mem).unwrap();
        let db_spill = TrajectDb::open(cfg_spill).unwrap();
        let db_env = TrajectDb::open(cfg_env).unwrap();

        let mut spans = Vec::new();
        let mut scores = Vec::new();
        for i in 0..480u64 {
            let user_idx = i % 160;
            let tid = TraceId((10_000 + i as u128).to_be_bytes());
            let sid = SpanId((50_000 + i).to_be_bytes());
            let start_ns = 1_700_000_000_000_000_000 + i * 1_000_000;
            let end_ns = start_ns + ((i % 25) + 1) * 1_000_000;
            let status = if i % 9 == 0 { "ERROR" } else { "OK" };
            let span_json = format!(
                r#"{{"trace_id":"{}","span_id":"{}","name":"span_{i}","kind":"LLM","user_id":"user_{user_idx:04}","model":"model_{}","start_ns":{start_ns},"end_ns":{end_ns},"input_tokens":{},"output_tokens":{},"cost_usd":{},"status":"{status}"}}"#,
                tid.to_hex(),
                sid.to_hex(),
                i % 5,
                10 + (i % 50),
                20 + (i % 70),
                ((i % 17) as f64) * 0.01 + 0.005,
            );
            let sp = Span::from_json(&crate::codec::json::parse(&span_json).unwrap()).unwrap();
            spans.push(sp);

            if i % 2 == 0 {
                let score_json = format!(
                    r#"{{"score_id":"sc_{i:04}","trace_id":"{}","name":"metric_{:03}","value_num":{},"value_cat":"user_{user_idx:04}","source":"LLM_JUDGE"}}"#,
                    tid.to_hex(),
                    (i / 2) % 120,
                    ((i % 100) as f64) / 100.0,
                );
                let sc =
                    EvalScore::from_json(&crate::codec::json::parse(&score_json).unwrap()).unwrap();
                scores.push(sc);
            }
        }

        for db in [&db_mem, &db_spill, &db_env] {
            db.ingest_spans(spans[..240].to_vec()).unwrap();
            db.flush().unwrap();
            db.ingest_spans(spans[240..].to_vec()).unwrap();
            db.ingest_scores_as_role(scores.clone(), None).unwrap();
        }

        // 1. Vectorized spans GROUP BY (segment + memtable) with HAVING + ORDER BY + LIMIT
        //    (round float SUM in ORDER BY to 6 decimals so 1-ULP IEEE-754 merge-order variance
        //     cannot break mathematically tied `total_cost` groups across spill flushes!)
        let q_spans_gb = "SELECT user_id, COUNT(*) AS cnt, SUM(cost_usd) AS total_cost, \
            AVG(duration_ms) AS avg_dur, MIN(input_tokens) AS min_in, MAX(output_tokens) AS max_out \
            FROM spans GROUP BY user_id HAVING COUNT(*) >= 2 \
            ORDER BY ROUND(total_cost, 6) DESC, user_id ASC LIMIT 30";
        let r_mem = db_mem.query(q_spans_gb).unwrap();
        let r_spill = db_spill.query(q_spans_gb).unwrap();
        assert_eq!(r_mem.columns, r_spill.columns);
        assert_eq!(r_mem.rows.len(), 30);
        assert_eq!(r_spill.rows.len(), r_mem.rows.len());
        for (a, b) in r_mem.rows.iter().zip(r_spill.rows.iter()) {
            assert_eq!(a[0], b[0]); // user_id
            assert_eq!(a[1], b[1]); // cnt
            assert!((a[2].as_f64().unwrap() - b[2].as_f64().unwrap()).abs() < 1e-9);
            assert!((a[3].as_f64().unwrap() - b[3].as_f64().unwrap()).abs() < 1e-9);
            assert_eq!(a[4], b[4]);
            assert_eq!(a[5], b[5]);
        }

        // 2. General-purpose execute_aggregation GROUP BY on `scores`
        let q_scores_gb = "SELECT name, COUNT(*) AS cnt, SUM(value_num) AS s, \
            AVG(value_num) AS a, MIN(value_num) AS mn, MAX(value_num) AS mx \
            FROM scores GROUP BY name ORDER BY name ASC";
        let s_mem = db_mem.query(q_scores_gb).unwrap();
        let s_spill = db_spill.query(q_scores_gb).unwrap();
        assert_eq!(s_mem.columns, s_spill.columns);
        assert_eq!(s_mem.rows.len(), 120);
        assert_eq!(s_spill.rows.len(), s_mem.rows.len());
        for (a, b) in s_mem.rows.iter().zip(s_spill.rows.iter()) {
            assert_eq!(a[0], b[0]);
            assert_eq!(a[1], b[1]);
            assert!((a[2].as_f64().unwrap() - b[2].as_f64().unwrap()).abs() < 1e-9);
            assert!((a[3].as_f64().unwrap() - b[3].as_f64().unwrap()).abs() < 1e-9);
            assert!((a[4].as_f64().unwrap() - b[4].as_f64().unwrap()).abs() < 1e-9);
            assert!((a[5].as_f64().unwrap() - b[5].as_f64().unwrap()).abs() < 1e-9);
        }

        // 3. Forced-spill Grace-Hash JOIN (`LEFT JOIN` and `INNER JOIN`) through TrajectDb::query
        let q_join = "SELECT s.user_id, sc.name, sc.value_num \
            FROM spans s LEFT JOIN scores sc ON s.trace_id = sc.trace_id \
            ORDER BY s.user_id ASC, sc.name ASC LIMIT 50";
        let j_mem = db_mem.query(q_join).unwrap();
        let j_spill = db_spill.query(q_join).unwrap();
        assert_eq!(j_mem.columns, j_spill.columns);
        assert_eq!(j_mem.rows, j_spill.rows);

        // 4. TRAJECTDB_SPILL_MEMORY_MB environment variable wiring check
        // SAFETY: unit test restores the environment variable immediately after reading.
        unsafe {
            std::env::set_var("TRAJECTDB_SPILL_MEMORY_MB", "0.004");
        }
        let env_bytes = crate::query::executor::QueryExecutionContext::env_spill_memory_bytes();
        let r_env = db_env.query(q_spans_gb).unwrap();
        let s_env = db_env.query(q_scores_gb).unwrap();
        unsafe {
            std::env::remove_var("TRAJECTDB_SPILL_MEMORY_MB");
        }
        assert!(env_bytes.is_some_and(|b| (4000..=4500).contains(&b)));
        assert_eq!(r_env.rows.len(), r_mem.rows.len());
        assert_eq!(s_env.rows.len(), s_mem.rows.len());

        // 5. Verify RAII cleaned up all temporary `q_*` spill directories!
        for d in [&dir_spill, &dir_env] {
            let spill_root = d.join(".spill");
            if spill_root.exists() {
                let remaining: Vec<_> = fs::read_dir(&spill_root)
                    .unwrap()
                    .flatten()
                    .collect();
                assert!(
                    remaining.is_empty(),
                    "expected zero leftover spill dirs under {}, found {:?}",
                    spill_root.display(),
                    remaining
                );
            }
        }

        drop(db_mem);
        drop(db_spill);
        drop(db_env);
        let _ = fs::remove_dir_all(&dir_mem);
        let _ = fs::remove_dir_all(&dir_spill);
        let _ = fs::remove_dir_all(&dir_env);
    }

    #[test]
    fn test_spill_acc_min_max_json_types_and_64bit_precision() {
        let base = std::env::temp_dir().join(format!("tdb_spill_min_max_json_{}", now_unix_nanos()));
        let mut agg = ExternalHashAggregator::new(&base, 16 * 1024);
        let base_ns: i64 = 1_700_000_000_000_000_000; // > 2^53 (exact i64 needed!)
        for i in 0..1_200i64 {
            let g = format!("grp_{:03}", i % 200);
            let s_val = if i % 10 == 0 {
                None
            } else {
                Some(JsonValue::String(format!("model_{:04}", (i * 37) % 1000)))
            };
            let ts_val = if g == "grp_199" {
                None // all-NULL group!
            } else {
                Some(JsonValue::Int(base_ns + i))
            };
            let b_val = Some(JsonValue::Bool(i % 400 >= 200));
            let f_val = Some(JsonValue::Float((i % 50) as f64 + 0.25));
            agg.merge_group(
                vec![SpillGroupKey::Str(g)],
                vec![
                    SpillAcc::MinJson(s_val.clone()),
                    SpillAcc::MaxJson(s_val),
                    SpillAcc::MinJson(ts_val.clone()),
                    SpillAcc::MaxJson(ts_val),
                    SpillAcc::MinJson(b_val.clone()),
                    SpillAcc::MaxJson(b_val),
                    SpillAcc::MinJson(f_val.clone()),
                    SpillAcc::MaxJson(f_val),
                ],
            )
            .unwrap();
        }
        assert!(
            agg.spill_flushes() >= 2,
            "expected multiple spill flushes to exercise MinJson/MaxJson codec"
        );
        let mut results: HashMap<String, Vec<Option<JsonValue>>> = HashMap::new();
        agg.finalize_each(|k, accs| {
            let SpillGroupKey::Str(name) = &k[0] else {
                unreachable!();
            };
            let vals: Vec<Option<JsonValue>> = accs
                .into_iter()
                .map(|a| match a {
                    SpillAcc::MinJson(v) | SpillAcc::MaxJson(v) => v,
                    _ => unreachable!(),
                })
                .collect();
            results.insert(name.clone(), vals);
            Ok(())
        })
        .unwrap();

        assert_eq!(results.len(), 200);
        // grp_001 saw i in {1, 201, 401, 601, 801, 1001}
        let g1 = &results["grp_001"];
        assert_eq!(g1[0], Some(JsonValue::String("model_0037".into())));
        assert_eq!(g1[1], Some(JsonValue::String("model_0837".into())));
        // Exact 64-bit i64 preserved (> 2^53)
        assert_eq!(g1[2], Some(JsonValue::Int(base_ns + 1)));
        assert_eq!(g1[3], Some(JsonValue::Int(base_ns + 1001)));
        // Exact Bool preserved
        assert_eq!(g1[4], Some(JsonValue::Bool(false)));
        assert_eq!(g1[5], Some(JsonValue::Bool(true)));
        // Exact Float preserved
        assert_eq!(g1[6], Some(JsonValue::Float(1.25)));
        assert_eq!(g1[7], Some(JsonValue::Float(1.25)));

        // grp_199 had all-NULL timestamps -> None
        let g199 = &results["grp_199"];
        assert_eq!(g199[2], None);
        assert_eq!(g199[3], None);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_external_spill_group_by_tsgb01_exact_and_kms_tamper() {
        let base = std::env::temp_dir().join(format!("tdb_tsgb01_unit_{}", now_unix_nanos()));
        let kr = KeyRing::new(1, [0x6Bu8; 32]);

        let mut gb = ExternalSpillGroupBy::with_partitions(&base, 32 * 1024, 8)
            .with_key_ring(Some(kr.clone()));
        let spill_path = gb.spill_dir_path().to_path_buf();

        for i in 0..4_000i64 {
            let g = format!("tenant_{:03}", i % 400);
            let distinct_v = format!("secret_tok_{:03}", (i * 13) % 17);
            gb.push(
                vec![JsonValue::String(g)],
                vec![
                    AggInput::CountStar,
                    AggInput::Sum(JsonValue::Int(i)),
                    AggInput::Min(JsonValue::Int(i)),
                    AggInput::Max(JsonValue::Int(i)),
                    AggInput::Avg(JsonValue::Int(i)),
                    AggInput::CountDistinct(JsonValue::String(distinct_v)),
                    AggInput::AnyValue(JsonValue::String(format!("any_{i}"))),
                ],
            )
            .unwrap();
        }
        assert!(gb.stats().spilled_runs > 0);
        // Verify TSGB01 magic + zero plaintext on disk!
        let mut saw_tsgb_file = false;
        for entry in fs::read_dir(&spill_path).unwrap().flatten() {
            let raw = fs::read(entry.path()).unwrap();
            assert!(raw.starts_with(b"TSGB01"));
            assert!(
                !raw.windows(b"secret_tok_".len()).any(|w| w == b"secret_tok_"),
                "TSGB01 KMS spill file leaked plaintext"
            );
            saw_tsgb_file = true;
        }
        assert!(saw_tsgb_file);

        let (groups, stats) = gb.finish().unwrap();
        assert_eq!(stats.output_groups, 400);
        assert_eq!(stats.total_input_rows, 4_000);
        assert!(stats.spilled_runs > 0);
        assert!(stats.spilled_bytes > 0);
        assert!(stats.peak_ram_bytes > 0);
        assert!(!spill_path.exists());

        // Check tenant_000: i in {0, 400, 800, ..., 3600} -> 10 rows, sum=18000, min=0, max=3600, avg=1800.0
        let map: HashMap<String, Vec<JsonValue>> = groups
            .into_iter()
            .map(|(k, v)| (k[0].as_str().unwrap().to_string(), v))
            .collect();
        let g0 = &map["tenant_000"];
        assert_eq!(g0[0], JsonValue::Int(10));
        assert_eq!(g0[1], JsonValue::Int(18_000));
        assert_eq!(g0[2], JsonValue::Int(0));
        assert_eq!(g0[3], JsonValue::Int(3_600));
        assert_eq!(g0[4], JsonValue::Float(1_800.0));
        assert_eq!(g0[5], JsonValue::Int(10)); // 10 distinct values mod 17 since gcd(400*13, 17)=1

        // Tamper test: corrupt CRC32C in TSGB01 spill file -> DbError::Corruption + cleanup!
        let mut gb2 = ExternalSpillGroupBy::new(&base, 24 * 1024).with_key_ring(Some(kr));
        let p2 = gb2.spill_dir_path().to_path_buf();
        for i in 0..2_000i64 {
            gb2.push(
                vec![JsonValue::String(format!("k_{i}"))],
                vec![AggInput::CountStar],
            )
            .unwrap();
        }
        let target = fs::read_dir(&p2)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|e| e == "tsgb"))
            .expect("expected .tsgb file");
        let mut bytes = fs::read(&target).unwrap();
        let idx = bytes.len() - 4;
        bytes[idx] ^= 0x55;
        fs::write(&target, &bytes).unwrap();
        assert!(matches!(gb2.finish(), Err(DbError::Corruption(_))));
        assert!(!p2.exists(), "RAII Drop must clean up on corruption error");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_external_merge_sort_tsms01_topk_and_spilled() {
        let base = std::env::temp_dir().join(format!("tdb_tsms01_unit_{}", now_unix_nanos()));
        let kr = KeyRing::new(1, [0x7Du8; 32]);
        let specs = vec![
            SortSpec::desc(0).with_nulls_first(false),
            SortSpec::asc(1).with_nulls_first(true),
        ];

        // 1. Small LIMIT + OFFSET -> bounded O(N log K) Top-K heap, ZERO disk spill!
        let mut topk = ExternalMergeSort::new(&base, specs.clone(), 512 * 1024)
            .with_limit_offset(Some(10), 5)
            .with_key_ring(Some(kr.clone()));
        let topk_dir = topk.spill_dir_path().to_path_buf();
        for i in 0..5_000i64 {
            let k0 = if i % 500 == 0 {
                JsonValue::Null
            } else {
                JsonValue::Int((i * 7919) % 1_000)
            };
            topk.push(vec![k0, JsonValue::String(format!("s_{i:05}"))])
                .unwrap();
        }
        let (rows_topk, st_topk) = topk.finish().unwrap();
        assert!(st_topk.used_top_k_heap);
        assert_eq!(st_topk.spilled_runs, 0);
        assert!(!topk_dir.exists());
        assert_eq!(rows_topk.len(), 10);

        // 2. Unbounded sort under tight 32 KiB RAM cap with KMS encryption -> TSMS01 spill!
        let mut ext = ExternalMergeSort::new(&base, specs.clone(), 32 * 1024)
            .with_key_ring(Some(kr));
        let ext_dir = ext.spill_dir_path().to_path_buf();
        let mut oracle = Vec::new();
        for i in 0..2_500i64 {
            let k0 = if i % 250 == 0 {
                JsonValue::Null
            } else {
                JsonValue::Int((i * 7919) % 500)
            };
            let row = vec![k0, JsonValue::String(format!("secret_sort_{i:05}"))];
            oracle.push(row.clone());
            ext.push(row).unwrap();
        }
        assert!(ext.stats().spilled_runs >= 2);
        for entry in fs::read_dir(&ext_dir).unwrap().flatten() {
            let raw = fs::read(entry.path()).unwrap();
            assert!(raw.starts_with(b"TSMS01"));
            assert!(!raw.windows(b"secret_sort_".len()).any(|w| w == b"secret_sort_"));
        }
        let (rows_ext, st_ext) = ext.finish().unwrap();
        assert!(!st_ext.used_top_k_heap);
        assert!(st_ext.spilled_runs >= 2);
        assert!(!ext_dir.exists());

        oracle.sort_by(|a, b| cmp_rows_by_sort_specs(a, b, &specs));
        assert_eq!(rows_ext, oracle);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_tra57_spill_entry_split_is_lossless_and_head_first() {
        // Small groups keep the single-entry encoding byte for byte.
        let small = [
            SpillAcc::Count(3),
            SpillAcc::ExactSamples(vec![1.5, 2.5, 3.5]),
            SpillAcc::ExactIntSamples(vec![i64::MAX, i64::MIN, 7]),
        ];
        let key = [SpillGroupKey::Str("g".into())];
        let (per_entry, entries) = spill_entry_plan(&small);
        assert_eq!(entries, 1);
        let mut split = Vec::new();
        encode_spill_entry(&key, &small, per_entry, 0, &mut split);
        let mut whole = Vec::new();
        varint::encode_u64(key.len() as u64, &mut whole);
        for kp in &key {
            kp.encode(&mut whole);
        }
        varint::encode_u64(small.len() as u64, &mut whole);
        for a in &small {
            a.encode(&mut whole);
        }
        assert_eq!(split, whole, "unsplit groups must keep the exact pre-split encoding");
        assert_eq!(
            spill_entry_plan(&[SpillAcc::Count(1), SpillAcc::Sum(2.0, true)]),
            (usize::MAX, 1)
        );

        // A group above one entry's sample budget splits; every entry stays far below the frame
        // limit, and decoding + merging head-then-continuations rebuilds the exact state.
        let per_acc = MAX_SPILL_ENTRY_SAMPLE_BYTES / 8 / 2;
        let n_f = per_acc * 2 + 17;
        let n_i = per_acc / 3;
        let accs = [
            SpillAcc::Count(n_f as u64),
            SpillAcc::Sum(-0.0, true),
            SpillAcc::MinJson(Some(JsonValue::Int(-5))),
            SpillAcc::ExactSamples((0..n_f).map(|i| i as f64 + 0.25).collect()),
            SpillAcc::ExactIntSamples((0..n_i).map(|i| i64::MAX - i as i64).collect()),
            SpillAcc::Welford { count: 2, mean: 1.0, m2: 0.5 },
        ];
        let (per_entry, entries) = spill_entry_plan(&accs);
        assert_eq!(per_entry, per_acc);
        assert_eq!(entries, 3);
        let mut merged: Option<Vec<SpillAcc>> = None;
        for part in 0..entries {
            let mut buf = Vec::new();
            encode_spill_entry(&key, &accs, per_entry, part, &mut buf);
            assert!(buf.len() <= MAX_SPILL_ENTRY_SAMPLE_BYTES + 4096);
            let mut pos = 0usize;
            let klen = varint::decode_u64(&buf, &mut pos).unwrap() as usize;
            for _ in 0..klen {
                SpillGroupKey::decode(&buf, &mut pos).unwrap();
            }
            let alen = varint::decode_u64(&buf, &mut pos).unwrap() as usize;
            assert_eq!(alen, accs.len());
            let decoded: Vec<SpillAcc> =
                (0..alen).map(|_| SpillAcc::decode(&buf, &mut pos).unwrap()).collect();
            assert_eq!(pos, buf.len());
            match merged.as_mut() {
                None => merged = Some(decoded),
                Some(dst) => {
                    for (d, s) in dst.iter_mut().zip(decoded) {
                        d.merge(s);
                    }
                }
            }
        }
        let merged = merged.unwrap();
        assert!(matches!(merged[0], SpillAcc::Count(c) if c == n_f as u64));
        assert!(
            matches!(merged[1], SpillAcc::Sum(s, true) if s.to_bits() == (-0.0f64).to_bits())
        );
        assert!(matches!(&merged[2], SpillAcc::MinJson(Some(JsonValue::Int(-5)))));
        let SpillAcc::ExactSamples(f) = &merged[3] else {
            panic!("expected ExactSamples, got {:?}", merged[3]);
        };
        assert_eq!(f.len(), n_f);
        assert!(f.iter().enumerate().all(|(i, &v)| v.to_bits() == (i as f64 + 0.25).to_bits()));
        let SpillAcc::ExactIntSamples(iv) = &merged[4] else {
            panic!("expected ExactIntSamples, got {:?}", merged[4]);
        };
        assert_eq!(iv.len(), n_i);
        assert!(iv.iter().enumerate().all(|(i, &v)| v == i64::MAX - i as i64));
        assert!(matches!(
            merged[5],
            SpillAcc::Welford { count: 2, mean, m2 }
                if mean.to_bits() == 1.0f64.to_bits() && m2.to_bits() == 0.5f64.to_bits()
        ));
    }

    #[test]
    fn test_tra57_single_group_beyond_spill_frame_limit_stays_exact() {
        // One GROUP BY group whose exact samples exceed the 64 MiB spill frame must spill and
        // finalize with every sample instead of failing with "spill frame payload ... exceeds max"
        // (`TRA-57`). The first partial alone holds more than 64 MiB of samples (one flush entry
        // that the unsplit encoding could not write); a second small partial for the same key
        // spills in a later flush, after all of the first flush's continuations.
        let base = std::env::temp_dir().join(format!("tdb_spill_tra57_big_{}", now_unix_nanos()));
        let n: usize = MAX_SPILL_FRAME_BYTES / 8 + 501_000;
        let first = n - 1_000;
        assert!(first * 8 > MAX_SPILL_FRAME_BYTES, "first partial must exceed one spill frame");
        // `7919` is prime and does not divide `n`, so `(i * 7919) % n` permutes `0..n`.
        assert_ne!(n % 7919, 0);
        let perm = |i: usize| (i * 7919) % n;
        let n_int: usize = 300_000;
        let int_base: i64 = 1_700_000_000_000_000_000; // > 2^53
        let mut agg = ExternalHashAggregator::new(&base, 4 * 1024);
        let key = || vec![SpillGroupKey::Str("one_big_group".into())];
        agg.merge_group(
            key(),
            vec![
                SpillAcc::Count(first as u64),
                SpillAcc::ExactSamples((0..first).map(|i| perm(i) as f64 + 0.5).collect()),
                SpillAcc::ExactIntSamples((0..n_int).map(|i| int_base + i as i64).collect()),
                SpillAcc::MinJson(Some(JsonValue::Int(int_base))),
            ],
        )
        .unwrap();
        assert_eq!(agg.spill_flushes(), 1, "first partial must spill on its own");
        agg.merge_group(
            key(),
            vec![
                SpillAcc::Count((n - first) as u64),
                SpillAcc::ExactSamples((first..n).map(|i| perm(i) as f64 + 0.5).collect()),
                SpillAcc::ExactIntSamples(Vec::new()),
                SpillAcc::MinJson(Some(JsonValue::Int(int_base + 1))),
            ],
        )
        .unwrap();
        assert_eq!(agg.spill_flushes(), 2, "second partial must spill on its own");
        assert!(agg.spilled_bytes() > 0);

        let mut groups = 0usize;
        agg.finalize_each(|k, accs| {
            groups += 1;
            assert_eq!(k, key());
            assert_eq!(accs.len(), 4);
            assert!(matches!(accs[0], SpillAcc::Count(c) if c == n as u64));
            let SpillAcc::ExactSamples(vals) = &accs[1] else {
                panic!("expected ExactSamples");
            };
            assert_eq!(vals.len(), n, "every f64 sample must survive the spill");
            let mut seen = vec![false; n];
            for &v in vals {
                let idx = (v - 0.5) as usize;
                assert!(idx < n && (idx as f64 + 0.5).to_bits() == v.to_bits());
                assert!(!seen[idx], "sample {v} duplicated by the spill split");
                seen[idx] = true;
            }
            let SpillAcc::ExactIntSamples(ints) = &accs[2] else {
                panic!("expected ExactIntSamples");
            };
            assert_eq!(ints.len(), n_int);
            assert!(ints.iter().enumerate().all(|(i, &v)| v == int_base + i as i64));
            assert!(matches!(&accs[3], SpillAcc::MinJson(Some(JsonValue::Int(v))) if *v == int_base));
            Ok(())
        })
        .unwrap();
        assert_eq!(groups, 1);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn spill_exact_sum_i128_overflow_preserves_u128_and_i128_min() {
        let mut a = SpillExactSum {
            int_sum: i128::MAX,
            any: true,
            count: 1,
            ..Default::default()
        };
        let b = SpillExactSum {
            int_sum: 10,
            any: true,
            count: 1,
            ..Default::default()
        };
        a.merge_from(&b);
        assert!(!a.has_float, "positive i128 overflow must keep exact u128");
        assert!(a.use_uint);
        assert_eq!(a.uint_sum, (i128::MAX as u128) + 10);
        assert_eq!(a.count, 2);

        // Merging unsigned 0 with i128::MIN must remain exact i128::MIN (not f64).
        let mut u = SpillExactSum {
            uint_sum: 0,
            use_uint: true,
            any: true,
            count: 1,
            ..Default::default()
        };
        let neg_min = SpillExactSum {
            int_sum: i128::MIN,
            any: true,
            count: 1,
            ..Default::default()
        };
        u.merge_from(&neg_min);
        assert!(!u.has_float);
        assert!(!u.use_uint);
        assert_eq!(u.int_sum, i128::MIN);
        assert_eq!(u.count, 2);

        // Symmetric (false, true) arm with i128::MIN + 5.
        let mut neg_first = SpillExactSum {
            int_sum: i128::MIN,
            any: true,
            count: 1,
            ..Default::default()
        };
        let u5 = SpillExactSum {
            uint_sum: 5,
            use_uint: true,
            any: true,
            count: 1,
            ..Default::default()
        };
        neg_first.merge_from(&u5);
        assert!(!neg_first.has_float);
        assert!(!neg_first.use_uint);
        assert_eq!(neg_first.int_sum, i128::MIN + 5);
    }

    #[test]
    fn spill_min_max_wide_int_codec_and_numeric_merge() {
        // Two wide UInt64 strings (> i64::MAX) with different digit counts:
        // lexicographic order puts "10000000000000000006" < "9500000000000000000",
        // numeric order puts 9500000000000000000 < 10000000000000000006.
        let u_small = JsonValue::String("9500000000000000000".into());
        let u_big = JsonValue::String("10000000000000000006".into());
        // Signed Int128 positive pair with different digit counts ("1..." < "9..." lex, opposite math)
        // and negative pair with opposite lex vs numeric order ("-2..." < "-9..." lex, -9e21 < -2e21 math).
        let i_pos_small = JsonValue::String("90000000000000000000007".into());
        let i_pos_big = JsonValue::String("100000000000000000000003".into());
        let i_neg_small = JsonValue::String("-9000000000000000000000".into());
        let i_neg_big = JsonValue::String("-2000000000000000000000".into());

        let mut min_u = SpillAcc::MinWideInt {
            val: Some(u_big.clone()),
            unsigned: true,
        };
        min_u.merge(SpillAcc::MinWideInt {
            val: Some(u_small.clone()),
            unsigned: true,
        });
        let mut buf = Vec::new();
        min_u.encode(&mut buf);
        let mut pos = 0;
        let dec_min = SpillAcc::decode(&buf, &mut pos).unwrap();
        assert_eq!(pos, buf.len());
        assert!(matches!(
            dec_min,
            SpillAcc::MinWideInt {
                val: Some(ref v),
                unsigned: true
            } if v == &u_small
        ));

        let mut max_u = SpillAcc::MaxWideInt {
            val: Some(u_small),
            unsigned: true,
        };
        max_u.merge(SpillAcc::MaxWideInt {
            val: Some(u_big.clone()),
            unsigned: true,
        });
        buf.clear();
        max_u.encode(&mut buf);
        pos = 0;
        let dec_max = SpillAcc::decode(&buf, &mut pos).unwrap();
        assert_eq!(pos, buf.len());
        assert!(matches!(
            dec_max,
            SpillAcc::MaxWideInt {
                val: Some(ref v),
                unsigned: true
            } if v == &u_big
        ));

        let mut min_ip = SpillAcc::MinWideInt {
            val: Some(i_pos_big.clone()),
            unsigned: false,
        };
        min_ip.merge(SpillAcc::MinWideInt {
            val: Some(i_pos_small.clone()),
            unsigned: false,
        });
        assert!(matches!(
            min_ip,
            SpillAcc::MinWideInt {
                val: Some(ref v),
                unsigned: false
            } if v == &i_pos_small
        ));

        let mut max_ip = SpillAcc::MaxWideInt {
            val: Some(i_pos_small),
            unsigned: false,
        };
        max_ip.merge(SpillAcc::MaxWideInt {
            val: Some(i_pos_big.clone()),
            unsigned: false,
        });
        assert!(matches!(
            max_ip,
            SpillAcc::MaxWideInt {
                val: Some(ref v),
                unsigned: false
            } if v == &i_pos_big
        ));

        let mut min_in = SpillAcc::MinWideInt {
            val: Some(i_neg_big.clone()),
            unsigned: false,
        };
        min_in.merge(SpillAcc::MinWideInt {
            val: Some(i_neg_small.clone()),
            unsigned: false,
        });
        assert!(matches!(
            min_in,
            SpillAcc::MinWideInt {
                val: Some(ref v),
                unsigned: false
            } if v == &i_neg_small
        ));

        let mut max_in = SpillAcc::MaxWideInt {
            val: Some(i_neg_small),
            unsigned: false,
        };
        max_in.merge(SpillAcc::MaxWideInt {
            val: Some(i_neg_big.clone()),
            unsigned: false,
        });
        assert!(matches!(
            max_in,
            SpillAcc::MaxWideInt {
                val: Some(ref v),
                unsigned: false
            } if v == &i_neg_big
        ));
    }

    #[test]
    fn compare_wide_int_json_orders_float_and_decimal_strings_numerically() {
        let s = JsonValue::String("9500000000000000000".into());
        let f = JsonValue::Float(2.7e19);
        assert_eq!(compare_wide_int_json(&f, &s, true), Ordering::Greater);
        assert_eq!(compare_wide_int_json(&s, &f, true), Ordering::Less);
        assert_eq!(
            compare_wide_int_json(&JsonValue::Float(-0.0), &JsonValue::Int(0), false),
            Ordering::Equal
        );
        assert_eq!(
            compare_wide_int_json(&s, &JsonValue::Float(f64::NAN), true),
            Ordering::Less
        );
        assert_eq!(
            compare_wide_int_json(&s, &JsonValue::Float(f64::INFINITY), true),
            Ordering::Less
        );
        assert_eq!(
            compare_wide_int_json(&s, &JsonValue::Float(f64::NEG_INFINITY), true),
            Ordering::Greater
        );
    }

    #[test]
    fn spill_group_acc_and_external_group_by_nan_min_max_level3_vs_level2() {
        use crate::cluster::apply_level::ApplyLevelScope;

        let is_nan_json = |v: &JsonValue| matches!(v, JsonValue::Float(f) if f.is_nan());

        // ── Apply level 3 (skip NaN in MIN/MAX) ─────────────────────────────
        {
            let _l3 = ApplyLevelScope::enter(3);

            // 1. Direct SpillGroupAcc: NaN-first + finite later, finite-first + NaN later, all-NaN
            let mut min_nf = SpillGroupAcc::from_input(AggInput::Min(JsonValue::Float(f64::NAN)));
            let mut max_nf = SpillGroupAcc::from_input(AggInput::Max(JsonValue::Float(f64::NAN)));
            assert!(matches!(min_nf, SpillGroupAcc::Min(None)));
            assert!(matches!(max_nf, SpillGroupAcc::Max(None)));
            min_nf.update(AggInput::Min(JsonValue::Float(10.0)));
            min_nf.update(AggInput::Min(JsonValue::Float(99.0)));
            max_nf.update(AggInput::Max(JsonValue::Float(10.0)));
            max_nf.update(AggInput::Max(JsonValue::Float(99.0)));
            assert_eq!(min_nf.finalize(), JsonValue::Float(10.0));
            assert_eq!(max_nf.finalize(), JsonValue::Float(99.0));

            let mut min_fn = SpillGroupAcc::from_input(AggInput::Min(JsonValue::Float(10.0)));
            let mut max_fn = SpillGroupAcc::from_input(AggInput::Max(JsonValue::Float(10.0)));
            min_fn.update(AggInput::Min(JsonValue::Float(f64::NAN)));
            min_fn.update(AggInput::Min(JsonValue::Float(99.0)));
            max_fn.update(AggInput::Max(JsonValue::Float(f64::NAN)));
            max_fn.update(AggInput::Max(JsonValue::Float(99.0)));
            assert_eq!(min_fn.finalize(), JsonValue::Float(10.0));
            assert_eq!(max_fn.finalize(), JsonValue::Float(99.0));

            let mut min_all = SpillGroupAcc::from_input(AggInput::Min(JsonValue::Float(f64::NAN)));
            let mut max_all = SpillGroupAcc::from_input(AggInput::Max(JsonValue::Float(f64::NAN)));
            min_all.update(AggInput::Min(JsonValue::Float(f64::NAN)));
            max_all.update(AggInput::Max(JsonValue::Float(f64::NAN)));
            assert_eq!(min_all.finalize(), JsonValue::Null);
            assert_eq!(max_all.finalize(), JsonValue::Null);

            // Pre-seeded Some(Float(NaN)) accumulator updated or merged must also ignore NaN at L3
            let mut pre_min = SpillGroupAcc::Min(Some(JsonValue::Float(f64::NAN)));
            pre_min.update(AggInput::Min(JsonValue::Float(42.0)));
            assert_eq!(pre_min.finalize(), JsonValue::Float(42.0));

            let mut pre_max = SpillGroupAcc::Max(Some(JsonValue::Float(f64::NAN)));
            pre_max.update(AggInput::Max(JsonValue::Float(99.0)));
            assert_eq!(pre_max.finalize(), JsonValue::Float(99.0));

            let mut m_min = SpillGroupAcc::Min(Some(JsonValue::Float(f64::NAN)));
            m_min.merge(SpillGroupAcc::Min(Some(JsonValue::Float(10.0))));
            assert_eq!(m_min.finalize(), JsonValue::Float(10.0));

            let mut m_max = SpillGroupAcc::Max(Some(JsonValue::Float(f64::NAN)));
            m_max.merge(SpillGroupAcc::Max(Some(JsonValue::Float(99.0))));
            assert_eq!(m_max.finalize(), JsonValue::Float(99.0));

            let mut m_nan_only = SpillGroupAcc::Max(Some(JsonValue::Float(f64::NAN)));
            m_nan_only.merge(SpillGroupAcc::Max(None));
            assert_eq!(m_nan_only.finalize(), JsonValue::Null);

            // 2. ExternalSpillGroupBy push + push_partial (including NaN-seeded partials)
            let dir = std::env::temp_dir().join(format!(
                "tdb_spill_nan_l3_{}",
                crate::model::ids::SpanId::new_random().to_hex()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let mut gb = ExternalSpillGroupBy::new(&dir, 64 * 1024);
            // Group "nan_first": [NaN, 10.0, 99.0]
            for val in [f64::NAN, 10.0, 99.0] {
                gb.push(
                    vec![JsonValue::String("nan_first".into())],
                    vec![
                        AggInput::Min(JsonValue::Float(val)),
                        AggInput::Max(JsonValue::Float(val)),
                    ],
                )
                .unwrap();
            }
            // Group "finite_first": [10.0, NaN, 99.0]
            for val in [10.0, f64::NAN, 99.0] {
                gb.push(
                    vec![JsonValue::String("finite_first".into())],
                    vec![
                        AggInput::Min(JsonValue::Float(val)),
                        AggInput::Max(JsonValue::Float(val)),
                    ],
                )
                .unwrap();
            }
            // Group "all_nan": [NaN, NaN]
            for val in [f64::NAN, f64::NAN] {
                gb.push(
                    vec![JsonValue::String("all_nan".into())],
                    vec![
                        AggInput::Min(JsonValue::Float(val)),
                        AggInput::Max(JsonValue::Float(val)),
                    ],
                )
                .unwrap();
            }
            // Group "partial_nan_then_finite": push_partial(NaN) then push_partial(99.0)
            gb.push_partial(
                vec![JsonValue::String("partial_nan_then_finite".into())],
                vec![
                    SpillGroupAcc::Min(Some(JsonValue::Float(f64::NAN))),
                    SpillGroupAcc::Max(Some(JsonValue::Float(f64::NAN))),
                ],
            )
            .unwrap();
            gb.push_partial(
                vec![JsonValue::String("partial_nan_then_finite".into())],
                vec![
                    SpillGroupAcc::Min(Some(JsonValue::Float(10.0))),
                    SpillGroupAcc::Max(Some(JsonValue::Float(99.0))),
                ],
            )
            .unwrap();
            // Group "partial_all_nan": single NaN partial only
            gb.push_partial(
                vec![JsonValue::String("partial_all_nan".into())],
                vec![
                    SpillGroupAcc::Min(Some(JsonValue::Float(f64::NAN))),
                    SpillGroupAcc::Max(Some(JsonValue::Float(f64::NAN))),
                ],
            )
            .unwrap();

            let (rows, _) = gb.finish().unwrap();
            let by_key: HashMap<String, Vec<JsonValue>> = rows
                .into_iter()
                .map(|(k, v)| (k[0].as_str().unwrap().to_string(), v))
                .collect();
            assert_eq!(
                by_key["nan_first"],
                vec![JsonValue::Float(10.0), JsonValue::Float(99.0)]
            );
            assert_eq!(
                by_key["finite_first"],
                vec![JsonValue::Float(10.0), JsonValue::Float(99.0)]
            );
            assert_eq!(by_key["all_nan"], vec![JsonValue::Null, JsonValue::Null]);
            assert_eq!(
                by_key["partial_nan_then_finite"],
                vec![JsonValue::Float(10.0), JsonValue::Float(99.0)]
            );
            assert_eq!(
                by_key["partial_all_nan"],
                vec![JsonValue::Null, JsonValue::Null]
            );
            let _ = std::fs::remove_dir_all(&dir);

            // 3. SpillAcc::MinJson / MaxJson at L3
            let mut s_min = SpillAcc::MinJson(Some(JsonValue::Float(f64::NAN)));
            s_min.merge(SpillAcc::MinJson(Some(JsonValue::Float(10.0))));
            s_min.merge(SpillAcc::MinJson(Some(JsonValue::Float(99.0))));
            assert!(matches!(s_min, SpillAcc::MinJson(Some(JsonValue::Float(v))) if v == 10.0));

            let mut s_max = SpillAcc::MaxJson(Some(JsonValue::Float(f64::NAN)));
            s_max.merge(SpillAcc::MaxJson(Some(JsonValue::Float(10.0))));
            s_max.merge(SpillAcc::MaxJson(Some(JsonValue::Float(99.0))));
            assert!(matches!(s_max, SpillAcc::MaxJson(Some(JsonValue::Float(v))) if v == 99.0));

            let mut s_all_nan = SpillAcc::MaxJson(Some(JsonValue::Float(f64::NAN)));
            s_all_nan.merge(SpillAcc::MaxJson(Some(JsonValue::Float(f64::NAN))));
            assert!(matches!(s_all_nan, SpillAcc::MaxJson(None)));
        }

        // ── Apply level 2 (legacy NaN propagation preserved) ────────────────
        {
            let _l2 = ApplyLevelScope::enter(2);

            let mut min_nf = SpillGroupAcc::from_input(AggInput::Min(JsonValue::Float(f64::NAN)));
            let mut max_nf = SpillGroupAcc::from_input(AggInput::Max(JsonValue::Float(f64::NAN)));
            assert!(matches!(min_nf, SpillGroupAcc::Min(Some(JsonValue::Float(f))) if f.is_nan()));
            assert!(matches!(max_nf, SpillGroupAcc::Max(Some(JsonValue::Float(f))) if f.is_nan()));
            min_nf.update(AggInput::Min(JsonValue::Float(10.0)));
            min_nf.update(AggInput::Min(JsonValue::Float(99.0)));
            max_nf.update(AggInput::Max(JsonValue::Float(10.0)));
            max_nf.update(AggInput::Max(JsonValue::Float(99.0)));
            assert_eq!(min_nf.finalize(), JsonValue::Float(10.0));
            assert!(is_nan_json(&max_nf.finalize()));

            let mut min_all = SpillGroupAcc::from_input(AggInput::Min(JsonValue::Float(f64::NAN)));
            let mut max_all = SpillGroupAcc::from_input(AggInput::Max(JsonValue::Float(f64::NAN)));
            min_all.update(AggInput::Min(JsonValue::Float(f64::NAN)));
            max_all.update(AggInput::Max(JsonValue::Float(f64::NAN)));
            assert!(is_nan_json(&min_all.finalize()));
            assert!(is_nan_json(&max_all.finalize()));

            let dir = std::env::temp_dir().join(format!(
                "tdb_spill_nan_l2_{}",
                crate::model::ids::SpanId::new_random().to_hex()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let mut gb = ExternalSpillGroupBy::new(&dir, 64 * 1024);
            for val in [f64::NAN, 10.0, 99.0] {
                gb.push(
                    vec![JsonValue::String("nan_first".into())],
                    vec![
                        AggInput::Min(JsonValue::Float(val)),
                        AggInput::Max(JsonValue::Float(val)),
                    ],
                )
                .unwrap();
            }
            for val in [10.0, f64::NAN, 99.0] {
                gb.push(
                    vec![JsonValue::String("finite_first".into())],
                    vec![
                        AggInput::Min(JsonValue::Float(val)),
                        AggInput::Max(JsonValue::Float(val)),
                    ],
                )
                .unwrap();
            }
            gb.push_partial(
                vec![JsonValue::String("partial_nan".into())],
                vec![
                    SpillGroupAcc::Min(Some(JsonValue::Float(f64::NAN))),
                    SpillGroupAcc::Max(Some(JsonValue::Float(f64::NAN))),
                ],
            )
            .unwrap();
            gb.push_partial(
                vec![JsonValue::String("partial_nan".into())],
                vec![
                    SpillGroupAcc::Min(Some(JsonValue::Float(10.0))),
                    SpillGroupAcc::Max(Some(JsonValue::Float(99.0))),
                ],
            )
            .unwrap();
            let (rows, _) = gb.finish().unwrap();
            let by_key: HashMap<String, Vec<JsonValue>> = rows
                .into_iter()
                .map(|(k, v)| (k[0].as_str().unwrap().to_string(), v))
                .collect();
            assert_eq!(by_key["nan_first"][0], JsonValue::Float(10.0));
            assert!(is_nan_json(&by_key["nan_first"][1]));
            assert_eq!(by_key["finite_first"][0], JsonValue::Float(10.0));
            assert!(is_nan_json(&by_key["finite_first"][1]));
            assert_eq!(by_key["partial_nan"][0], JsonValue::Float(10.0));
            assert!(is_nan_json(&by_key["partial_nan"][1]));
            let _ = std::fs::remove_dir_all(&dir);

            // SpillAcc::MinJson / MaxJson at L2
            let mut s_max = SpillAcc::MaxJson(Some(JsonValue::Float(10.0)));
            s_max.merge(SpillAcc::MaxJson(Some(JsonValue::Float(f64::NAN))));
            s_max.merge(SpillAcc::MaxJson(Some(JsonValue::Float(99.0))));
            assert!(matches!(s_max, SpillAcc::MaxJson(Some(JsonValue::Float(v))) if v.is_nan()));
        }
    }

}
