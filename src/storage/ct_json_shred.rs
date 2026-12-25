//! First-class `.ctseg` recursive dot-path typed JSON shredding, lossless reconstruction,
//! and streaming zero-AST bulk NDJSON ingestion (`JSONBench` / semi-structured analytics).
//!
//! Zero `.ctseg` format bump & 100% Whole-DB TDE compatible:
//! - Promoted typed scalar paths (`Int64`, `Float64`, `Bool`, `String`) live as first-class
//!   `CtsegColEntry` blocks in the reserved `col_id` range `0x8000_0000..0xFFFF_FF00` with
//!   native `.ctseg` codecs (`BP128`, `ALP`, `FDBP`, `TiledZstd/ZDF3`, `Bool`), full
//!   `ZoneMapRange` + `non_null_count`, and directory name:
//!   `__jshred:<parent_col_id>:<flags>:<escaped_dot_path>`.
//! - A zero-byte directory metadata entry `__jshred_meta:<parent_col_id>:<64-hex-bloom>`
//!   records a 256-bit Bloom filter of all unpromoted paths remaining in the parent's residual
//!   JSON block, enabling 100% sound (0% false-negative) sparse-segment resolution when a
//!   segment has 0 occurrences of a promoted path.
//! - The parent `CustomColType::Json` column block stores ONLY residual unpromoted, array,
//!   empty-object, explicit-null, and type-overflow fields so `SELECT data` / `SELECT *`
//!   reconstructs the exact original `JsonValue` 100% losslessly.

use super::*;
use std::borrow::Cow;

pub(super) const JSON_SHRED_COL_ID_START: u32 = 0x8000_0000;
pub(super) const JSON_SHRED_COL_ID_END: u32 = 0xFFFF_FF00;
const JSON_SHRED_COL_ID_SPAN: u32 = JSON_SHRED_COL_ID_END - JSON_SHRED_COL_ID_START;

const JSON_SHRED_PREFIX: &str = "__jshred:";
const JSON_SHRED_META_PREFIX: &str = "__jshred_meta:";
const JSON_SHRED_FLAG_OVERFLOW: u8 = 0x01;
const JSON_SHRED_MAX_DEPTH: usize = 8;
const MAX_NDJSON_NESTING_DEPTH: usize = 128;
const JSON_SHRED_MAX_SUBCOLS: usize = 64;
/// Maximum total directory bytes (name + per-entry metadata) promoted JSON sub-columns may
/// consume across all JSON columns in a single `.ctseg` file. Keeping promoted names well below
/// `MAX_CTSEG_DIR_WRITE_BYTES` prevents many keys just below `u16::MAX` from pushing a segment
/// directory past the 16 MiB cap and failing flush, `BACKUP`, or `ALTER`.
pub(super) const JSON_SHRED_MAX_DIR_BYTES_PER_FILE: usize = 4 * 1024 * 1024;
const JSON_SHRED_KEY_DOT_ESC: char = '\x1e';

/// Empty keys (`""`) and keys containing the internal dot-escape control byte (`\x1e`) are NEVER
/// promoted into shredded sub-columns: they stay verbatim in residual JSON with zero mutation,
/// zero data loss, and zero collision with dot-containing keys (e.g. `{"a.b": 1}` vs `{"a\x1eb": 42}`).
#[inline(always)]
fn is_promotable_jshred_key_seg(seg: &str) -> bool {
    !seg.is_empty() && !seg.as_bytes().contains(&(JSON_SHRED_KEY_DOT_ESC as u8))
}

#[inline(always)]
fn is_promotable_jshred_key_bytes(seg: &[u8]) -> bool {
    !seg.is_empty() && !seg.contains(&(JSON_SHRED_KEY_DOT_ESC as u8))
}

/// Virtual column name prefix used internally by the SQL executor & columnar fast-agg engines
/// to reference a promoted JSON sub-column (`__jshred_path:<parent_col>:<escaped_dot_path>`).
pub const VIRTUAL_JSHRED_COL_PREFIX: &str = "__jshred_path:";

/// Per-segment metadata for a promoted typed JSON sub-column.
#[derive(Debug, Clone)]
pub(crate) struct JsonSubcolMeta {
    pub(crate) sub_col_id: u32,
    pub(crate) col_type: CustomColType,
    pub(crate) has_overflow: bool,
}

/// Table-wide resolved JSON sub-column returned by [`CustomTableStore::resolve_json_subcol`].
#[derive(Debug, Clone)]
pub struct ResolvedJsonSubcol {
    /// Synthetic virtual column name (`__jshred_path:<parent_col>:<escaped_dot_path>`).
    pub virtual_col_name: String,
    /// Canonical declared parent `JSON` column name.
    pub parent_col: String,
    /// Escaped dot-separated path inside `parent_col` (e.g. `commit.collection`).
    pub path: String,
    /// Promoted native `.ctseg` scalar type (`Int64`, `Float64`, `Bool`, or `String`).
    pub col_type: CustomColType,
    /// `true` iff every row across all non-empty segments has a non-null value for this path.
    pub all_non_null: bool,
}

/// 256-bit (3-hash) Bloom filter of unpromoted paths remaining in a segment's residual JSON block.
/// Guarantees 0% false negatives so sparse segments with 0 occurrences of a promoted path can be
/// safely treated as all-NULL virtual columns while segments with any residual occurrence never
/// silently drop rows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct JsonResidualBloom {
    words: [u64; 4],
}

impl JsonResidualBloom {
    #[inline]
    pub(crate) fn new_empty() -> Self {
        Self { words: [0; 4] }
    }

    #[inline]
    pub(crate) fn insert_hash(&mut self, h: u64) {
        let h1 = h;
        let h2 = h.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(27);
        let h3 = (h ^ (h >> 33)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        for v in [h1, h2, h3] {
            let bit = (v as usize) & 255;
            self.words[bit >> 6] |= 1u64 << (bit & 63);
        }
    }

    #[inline]
    pub(crate) fn may_contain_path(&self, escaped_path: &str) -> bool {
        let h = hash_escaped_jshred_path(escaped_path);
        let h1 = h;
        let h2 = h.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(27);
        let h3 = (h ^ (h >> 33)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        for v in [h1, h2, h3] {
            let bit = (v as usize) & 255;
            if (self.words[bit >> 6] & (1u64 << (bit & 63))) == 0 {
                return false;
            }
        }
        true
    }

    fn to_hex(self) -> String {
        format!(
            "{:016x}{:016x}{:016x}{:016x}",
            self.words[0], self.words[1], self.words[2], self.words[3]
        )
    }

    fn from_hex(s: &str) -> Option<Self> {
        if s.len() != 64 {
            return None;
        }
        let w0 = u64::from_str_radix(&s[0..16], 16).ok()?;
        let w1 = u64::from_str_radix(&s[16..32], 16).ok()?;
        let w2 = u64::from_str_radix(&s[32..48], 16).ok()?;
        let w3 = u64::from_str_radix(&s[48..64], 16).ok()?;
        Some(Self {
            words: [w0, w1, w2, w3],
        })
    }
}

const FNV_OFFSET_64: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME_64: u64 = 0x0000_0100_0000_01b3;

#[inline]
fn fnv_extend_byte(h: u64, b: u8) -> u64 {
    (h ^ (b as u64)).wrapping_mul(FNV_PRIME_64)
}

#[inline]
fn fnv_extend_raw_key_seg(mut h: u64, has_prefix: bool, raw_key: &[u8]) -> u64 {
    if has_prefix {
        h = fnv_extend_byte(h, b'.');
    }
    for &b in raw_key {
        let eb = if b == b'.' {
            JSON_SHRED_KEY_DOT_ESC as u8
        } else {
            b
        };
        h = fnv_extend_byte(h, eb);
    }
    h
}

#[inline]
fn hash_escaped_jshred_path(escaped_path: &str) -> u64 {
    let mut h = FNV_OFFSET_64;
    for &b in escaped_path.as_bytes() {
        h = fnv_extend_byte(h, b);
    }
    h
}

#[inline]
pub fn format_virtual_jshred_col(parent_col: &str, escaped_path: &str) -> String {
    format!("{VIRTUAL_JSHRED_COL_PREFIX}{parent_col}:{escaped_path}")
}

#[inline]
pub fn parse_virtual_jshred_col(name: &str) -> Option<(&str, &str)> {
    let rest = name.strip_prefix(VIRTUAL_JSHRED_COL_PREFIX)?;
    let (parent, path) = rest.split_once(':')?;
    if parent.is_empty() || path.is_empty() || path.split('.').any(|s| s.is_empty()) {
        return None;
    }
    Some((parent, path))
}

#[inline]
pub fn escape_jshred_key_seg(seg: &str) -> Cow<'_, str> {
    if seg.contains('.') {
        Cow::Owned(seg.replace('.', "\x1e"))
    } else {
        Cow::Borrowed(seg)
    }
}

#[inline]
fn unescape_jshred_key_seg(seg: &str) -> Cow<'_, str> {
    if seg.contains(JSON_SHRED_KEY_DOT_ESC) {
        Cow::Owned(seg.replace(JSON_SHRED_KEY_DOT_ESC, "."))
    } else {
        Cow::Borrowed(seg)
    }
}

fn parse_jshred_col_name(col_name: &str) -> Option<(u32, u8, &str)> {
    let rest = col_name.strip_prefix(JSON_SHRED_PREFIX)?;
    let (parent_s, rest) = rest.split_once(':')?;
    let parent_col_id = parent_s.parse::<u32>().ok()?;
    let (flags_s, path) = rest.split_once(':')?;
    let flags = flags_s.parse::<u8>().ok()?;
    if path.is_empty() || path.split('.').any(|s| s.is_empty()) {
        return None;
    }
    Some((parent_col_id, flags, path))
}

fn parse_jshred_meta_name(col_name: &str) -> Option<(u32, JsonResidualBloom)> {
    let rest = col_name.strip_prefix(JSON_SHRED_META_PREFIX)?;
    let (parent_s, hex) = rest.split_once(':')?;
    let parent_col_id = parent_s.parse::<u32>().ok()?;
    let bloom = JsonResidualBloom::from_hex(hex)?;
    Some((parent_col_id, bloom))
}

pub(super) fn extract_json_shred_meta_from_cols(
    cols_by_id: &HashMap<u32, CtsegColEntry>,
) -> (
    HashMap<(u32, String), JsonSubcolMeta>,
    HashMap<u32, JsonResidualBloom>,
) {
    let mut subcols = HashMap::new();
    let mut blooms = HashMap::new();
    for entry in cols_by_id.values() {
        if entry.col_id < JSON_SHRED_COL_ID_START || entry.col_id >= JSON_SHRED_COL_ID_END {
            continue;
        }
        if let Some((parent_col_id, flags, path)) = parse_jshred_col_name(&entry.col_name) {
            subcols.insert(
                (parent_col_id, path.to_string()),
                JsonSubcolMeta {
                    sub_col_id: entry.col_id,
                    col_type: entry.col_type.clone(),
                    has_overflow: (flags & JSON_SHRED_FLAG_OVERFLOW) != 0,
                },
            );
        } else if let Some((parent_col_id, bloom)) = parse_jshred_meta_name(&entry.col_name) {
            blooms.insert(parent_col_id, bloom);
        }
    }
    (subcols, blooms)
}

pub(super) fn allocate_jshred_col_id(
    parent_col_id: u32,
    tag_or_path: &str,
    used: &mut HashSet<u32>,
) -> u32 {
    let mut h = FNV_OFFSET_64 ^ (parent_col_id as u64);
    for &b in tag_or_path.as_bytes() {
        h = fnv_extend_byte(h, b);
    }
    let mut off = (h as u32) % JSON_SHRED_COL_ID_SPAN;
    loop {
        let cand = JSON_SHRED_COL_ID_START + off;
        if used.insert(cand) {
            return cand;
        }
        off = (off + 1) % JSON_SHRED_COL_ID_SPAN;
    }
}

pub(super) fn seg_jshred_subcols_for_parent(
    seg: &CtsegMeta,
    parent_col_id: u32,
) -> Vec<(String, u32)> {
    let mut out: Vec<(String, u32)> = seg
        .json_subcols
        .iter()
        .filter(|((pid, _), _)| *pid == parent_col_id)
        .map(|((_, path), meta)| (path.clone(), meta.sub_col_id))
        .collect();
    if out.len() > 1 {
        out.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    }
    out
}

/// Merge a non-null promoted sub-column value back into a reconstructed parent JSON object.
pub(super) fn merge_jshred_val_into_obj(
    obj: &mut BTreeMap<String, JsonValue>,
    escaped_path: &str,
    val: JsonValue,
) {
    if matches!(val, JsonValue::Null) {
        return;
    }
    if !escaped_path.contains('.') {
        obj.insert(unescape_jshred_key_seg(escaped_path).into_owned(), val);
        return;
    }
    let mut parts = escaped_path.split('.');
    let mut cur = obj;
    let Some(mut seg) = parts.next() else {
        return;
    };
    for next_seg in parts {
        let key = unescape_jshred_key_seg(seg).into_owned();
        let entry = cur
            .entry(key)
            .or_insert_with(|| JsonValue::Object(BTreeMap::new()));
        if !matches!(entry, JsonValue::Object(_)) {
            *entry = JsonValue::Object(BTreeMap::new());
        }
        let JsonValue::Object(child_map) = entry else {
            unreachable!();
        };
        cur = child_map;
        seg = next_seg;
    }
    cur.insert(unescape_jshred_key_seg(seg).into_owned(), val);
}

/// Synthesize a 0-byte directory-only metadata entry carrying the 256-bit residual Bloom filter
/// for `parent_col_id`. Because `compressed_len == 0` and the directory itself is AEAD-encrypted
/// under Whole-DB TDE, this adds zero block I/O and maintains 100% TDE confidentiality.
fn make_jshred_meta_entry(
    parent_col_id: u32,
    bloom: JsonResidualBloom,
    used_ids: &mut HashSet<u32>,
) -> (CtsegColEntry, Vec<u8>) {
    let meta_col_id = allocate_jshred_col_id(parent_col_id, "__jshred_meta__", used_ids);
    let entry = CtsegColEntry {
        col_id: meta_col_id,
        col_name: format!("{JSON_SHRED_META_PREFIX}{parent_col_id}:{}", bloom.to_hex()),
        col_type: CustomColType::UInt8,
        long_type_hash: None,
        zone_map: None,
        temporal_zm_mode: TemporalZmMode::Legacy,
        non_null_count: 0,
        offset: 0,
        compressed_len: 0,
        uncompressed_len: 0,
        block_crc32c: crc32c(&[]),
    };
    (entry, Vec::new())
}

// =============================================================================
// Shared Typed Sub-Column Buffer & Native `.ctseg` Block Encoder
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShredScalarKind {
    Int64,
    Float64,
    Bool,
    String,
}

impl ShredScalarKind {
    fn to_col_type(self) -> CustomColType {
        match self {
            Self::Int64 => CustomColType::Int64,
            Self::Float64 => CustomColType::Float64,
            Self::Bool => CustomColType::Bool,
            Self::String => CustomColType::String,
        }
    }
}

#[derive(Default)]
struct ShredPathStat {
    int_cnt: u32,
    float_cnt: u32,
    bool_cnt: u32,
    str_cnt: u32,
    non_scalar_cnt: u32,
}

impl ShredPathStat {
    fn dominant(&self) -> Option<(ShredScalarKind, u32, bool)> {
        let mut best_kind = ShredScalarKind::String;
        let mut best_cnt = self.str_cnt;
        if self.int_cnt > best_cnt {
            best_kind = ShredScalarKind::Int64;
            best_cnt = self.int_cnt;
        }
        if self.float_cnt > best_cnt {
            best_kind = ShredScalarKind::Float64;
            best_cnt = self.float_cnt;
        }
        if self.bool_cnt > best_cnt {
            best_kind = ShredScalarKind::Bool;
            best_cnt = self.bool_cnt;
        }
        if best_cnt == 0 {
            return None;
        }
        let total_scalar = self
            .int_cnt
            .saturating_add(self.float_cnt)
            .saturating_add(self.bool_cnt)
            .saturating_add(self.str_cnt);
        let has_overflow = total_scalar > best_cnt || self.non_scalar_cnt > 0;
        Some((best_kind, best_cnt, has_overflow))
    }
}

struct PromotedSubcolSpec {
    escaped_path: String,
    kind: ShredScalarKind,
    sub_col_id: u32,
}

enum ShredSubcolBuf {
    Int64 {
        vals: Vec<i64>,
        null_bm: Vec<u8>,
    },
    Float64 {
        vals: Vec<f64>,
        null_bm: Vec<u8>,
    },
    Bool {
        val_bm: Vec<u8>,
        null_bm: Vec<u8>,
    },
    Str {
        data: Vec<u8>,
        spans: Vec<(u32, u32)>,
        null_bm: Vec<u8>,
    },
}

impl ShredSubcolBuf {
    fn new(kind: ShredScalarKind, n: usize) -> Self {
        let bm_len = n.div_ceil(8);
        let mut null_bm = vec![0xFFu8; bm_len];
        if !null_bm.is_empty() && (n & 7) != 0 {
            null_bm[bm_len - 1] = (1u8 << (n & 7)) - 1;
        }
        match kind {
            ShredScalarKind::Int64 => Self::Int64 {
                vals: vec![0i64; n],
                null_bm,
            },
            ShredScalarKind::Float64 => Self::Float64 {
                vals: vec![0.0f64; n],
                null_bm,
            },
            ShredScalarKind::Bool => Self::Bool {
                val_bm: vec![0u8; bm_len],
                null_bm,
            },
            ShredScalarKind::String => Self::Str {
                data: Vec::new(),
                spans: vec![(0, 0); n],
                null_bm,
            },
        }
    }

    #[inline(always)]
    fn set_null(&mut self, row: usize) {
        let null_bm = match self {
            Self::Int64 { null_bm, .. }
            | Self::Float64 { null_bm, .. }
            | Self::Bool { null_bm, .. }
            | Self::Str { null_bm, .. } => null_bm,
        };
        null_bm[row >> 3] |= 1u8 << (row & 7);
    }

    #[inline(always)]
    fn set_i64(&mut self, row: usize, v: i64) {
        if let Self::Int64 { vals, null_bm } = self {
            vals[row] = v;
            null_bm[row >> 3] &= !(1u8 << (row & 7));
        }
    }

    #[inline(always)]
    fn set_f64(&mut self, row: usize, v: f64) {
        if let Self::Float64 { vals, null_bm } = self {
            vals[row] = v;
            null_bm[row >> 3] &= !(1u8 << (row & 7));
        }
    }

    #[inline(always)]
    fn set_bool(&mut self, row: usize, v: bool) {
        if let Self::Bool { val_bm, null_bm } = self {
            let bit = 1u8 << (row & 7);
            if v {
                val_bm[row >> 3] |= bit;
            } else {
                val_bm[row >> 3] &= !bit;
            }
            null_bm[row >> 3] &= !bit;
        }
    }

    #[inline(always)]
    fn set_str_bytes(&mut self, row: usize, bytes: &[u8]) -> Result<()> {
        if let Self::Str {
            data,
            spans,
            null_bm,
        } = self
        {
            let off = u32::try_from(data.len()).map_err(|_| {
                DbError::InvalidArgument("shredded JSON string column arena exceeds 4 GiB".into())
            })?;
            let len = u32::try_from(bytes.len()).map_err(|_| {
                DbError::InvalidArgument("shredded JSON string value exceeds 4 GiB".into())
            })?;
            data.extend_from_slice(bytes);
            spans[row] = (off, len);
            null_bm[row >> 3] &= !(1u8 << (row & 7));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn encode_to_entry(
        mut self,
        schema: &CustomTableSchema,
        seg_id: u64,
        parent_col: &CustomColDef,
        spec: &PromotedSubcolSpec,
        has_overflow: bool,
        row_count: usize,
        has_master_key: bool,
        key_ring: Option<&KeyRing>,
        profile: CompressionProfile,
    ) -> Result<(CtsegColEntry, Vec<u8>)> {
        let policy = write_policy_for_col(schema, spec.sub_col_id, key_ring)?;
        let preserve_tiled_aead = !matches!(policy, BlockEncPolicy::Plaintext);
        let col_type = spec.kind.to_col_type();
        let flags: u8 = if has_overflow {
            JSON_SHRED_FLAG_OVERFLOW
        } else {
            0
        };
        let col_name = format!(
            "{JSON_SHRED_PREFIX}{}:{flags}:{}",
            parent_col.col_id, spec.escaped_path
        );
        let mut dummy_col_def = parent_col.clone();
        dummy_col_def.col_id = spec.sub_col_id;
        dummy_col_def.name = col_name.clone();
        dummy_col_def.col_type = col_type.clone();
        dummy_col_def.default_value = None;
        dummy_col_def.default_expr = None;
        dummy_col_def.encryption = None;

        let (raw, raw_zm, non_null_count) = match &mut self {
            Self::Int64 { vals, null_bm } => {
                let mut non_null = 0u32;
                let mut min_v = i64::MAX;
                let mut max_v = i64::MIN;
                let mut has_nulls = false;
                let mut last_non_null = 0i64;
                for (i, v) in vals.iter_mut().enumerate() {
                    if (null_bm[i >> 3] & (1u8 << (i & 7))) != 0 {
                        has_nulls = true;
                        *v = last_non_null;
                    } else {
                        let x = *v;
                        last_non_null = x;
                        non_null += 1;
                        if x < min_v {
                            min_v = x;
                        }
                        if x > max_v {
                            max_v = x;
                        }
                    }
                }
                let zm = if non_null > 0 {
                    Some(ZoneMapRange::Int {
                        min: min_v,
                        max: max_v,
                    })
                } else {
                    None
                };
                let raw = encode_typed_i64_column_with_profile(
                    vals,
                    if has_nulls { Some(null_bm) } else { None },
                    profile,
                    preserve_tiled_aead,
                );
                (raw, zm, non_null)
            }
            Self::Float64 { vals, null_bm } => {
                let mut non_null = 0u32;
                let mut min_v = f64::INFINITY;
                let mut max_v = f64::NEG_INFINITY;
                let mut all_finite = true;
                let mut has_nulls = false;
                let mut last_non_null = 0.0f64;
                for (i, v) in vals.iter_mut().enumerate() {
                    if (null_bm[i >> 3] & (1u8 << (i & 7))) != 0 {
                        has_nulls = true;
                        *v = last_non_null;
                    } else {
                        let x = *v;
                        last_non_null = x;
                        non_null += 1;
                        if x.is_finite() {
                            if x < min_v {
                                min_v = x;
                            }
                            if x > max_v {
                                max_v = x;
                            }
                        } else {
                            all_finite = false;
                        }
                    }
                }
                let zm = if non_null > 0 && all_finite {
                    Some(ZoneMapRange::Float {
                        min: min_v,
                        max: max_v,
                    })
                } else {
                    None
                };
                let raw = encode_typed_f64_column_with_profile(
                    vals,
                    if has_nulls { Some(null_bm) } else { None },
                    profile,
                    preserve_tiled_aead,
                );
                (raw, zm, non_null)
            }
            Self::Bool { val_bm, null_bm } => {
                let mut non_null = 0u32;
                for i in 0..row_count {
                    if (null_bm[i >> 3] & (1u8 << (i & 7))) == 0 {
                        non_null += 1;
                    }
                }
                let mut raw = Vec::with_capacity(1 + null_bm.len() + val_bm.len());
                raw.push(COL_ENC_BOOL);
                raw.extend_from_slice(null_bm);
                raw.extend_from_slice(val_bm);
                (raw, None, non_null)
            }
            Self::Str {
                data,
                spans,
                null_bm,
            } => {
                let mut non_null = 0u32;
                let mut min_s: Option<&[u8]> = None;
                let mut max_s: Option<&[u8]> = None;
                let want_zm = !has_master_key;
                for (i, &(off, len)) in spans.iter().enumerate() {
                    if (null_bm[i >> 3] & (1u8 << (i & 7))) == 0 {
                        non_null += 1;
                        if want_zm {
                            let st = off as usize;
                            let sl = &data[st..st + len as usize];
                            min_s = Some(min_s.map_or(sl, |c| if sl < c { sl } else { c }));
                            max_s = Some(max_s.map_or(sl, |c| if sl > c { sl } else { c }));
                        }
                    }
                }
                let zm = if want_zm {
                    min_s.zip(max_s).and_then(|(lo, hi)| {
                        let lo_s = std::str::from_utf8(lo).ok()?;
                        let hi_s = std::str::from_utf8(hi).ok()?;
                        Some(ZoneMapRange::Str {
                            min: lo_s.to_string(),
                            max: hi_s.to_string(),
                        })
                    })
                } else {
                    None
                };
                let data_ref = data.as_slice();
                let spans_ref = spans.as_slice();
                let nbm_ref = null_bm.as_slice();
                let raw = encode_str_column_from_slices_with_profile(
                    row_count,
                    |i| {
                        if (nbm_ref[i >> 3] & (1u8 << (i & 7))) != 0 {
                            None
                        } else {
                            let (off, len) = spans_ref[i];
                            let st = off as usize;
                            Some(&data_ref[st..st + len as usize])
                        }
                    },
                    profile,
                );
                (raw, zm, non_null)
            }
        };

        let zone_map = sanitize_zone_map_for_encryption(raw_zm, &dummy_col_def, has_master_key);
        let comp = compress_and_encrypt_ctseg_block(
            &raw,
            &schema.name,
            seg_id,
            spec.sub_col_id,
            &policy,
            key_ring,
        )?;
        let (compressed_len, uncompressed_len) =
            checked_ctseg_block_lens(&col_name, raw.len(), comp.len())?;
        let entry = CtsegColEntry {
            col_id: spec.sub_col_id,
            col_name,
            col_type,
            long_type_hash: None,
            zone_map,
            temporal_zm_mode: TemporalZmMode::Legacy,
            non_null_count,
            offset: 0,
            compressed_len,
            uncompressed_len,
            block_crc32c: crc32c(&comp),
        };
        Ok((entry, comp))
    }
}

fn promoted_subcol_dir_entry_bytes(dir_name_len: usize, kind: ShredScalarKind) -> usize {
    const FIXED_ENTRY_BYTES: usize = 33;
    let type_len = kind.to_col_type().to_ch_type_str().len();
    // String zone maps can be dropped by `fit_ctseg_directory_zone_maps`; numeric/bool zone
    // maps stay in the directory (at most 16 bytes for min+max).
    let non_droppable_zm_bytes = match kind {
        ShredScalarKind::String => 0,
        ShredScalarKind::Int64 | ShredScalarKind::Float64 | ShredScalarKind::Bool => 16,
    };
    FIXED_ENTRY_BYTES
        .saturating_add(dir_name_len)
        .saturating_add(type_len)
        .saturating_add(non_droppable_zm_bytes)
}

/// Compute the remaining per-file directory byte budget available for promoted JSON
/// sub-columns in a `.ctseg` file for `schema`. Bounded by both
/// [`JSON_SHRED_MAX_DIR_BYTES_PER_FILE`] and the space remaining below
/// `MAX_CTSEG_DIR_WRITE_BYTES` after reserving `__write_seq`, all declared columns (and
/// potential `__jshred_meta` entries), and optional `__extra`.
pub(super) fn ctseg_shred_dir_budget_for_schema(schema: &CustomTableSchema) -> usize {
    const FIXED_ENTRY_BYTES: usize = 33;
    const MAX_NON_STR_ZM_BYTES: usize = 16;
    // `__jshred_meta:<u32>:<64-hex>` (max 89 bytes) + type `"UInt8"` (5 bytes) + fixed (33).
    const MAX_JSHRED_META_ENTRY_BYTES: usize = FIXED_ENTRY_BYTES + 14 + 10 + 1 + 64 + 5;
    // `__write_seq` (11 bytes) + `"UInt64"` (6 bytes) + UInt zone map (16 bytes) + fixed (33).
    const WRITE_SEQ_ENTRY_BYTES: usize = FIXED_ENTRY_BYTES + 11 + 6 + 16;
    // `__extra` (7 bytes) + `"JSON"` (4 bytes) + fixed (33).
    const EXTRA_ENTRY_BYTES: usize = FIXED_ENTRY_BYTES + 7 + 4;

    let mut base_bytes = 4usize.saturating_add(WRITE_SEQ_ENTRY_BYTES);
    if schema.allow_extra_columns {
        base_bytes = base_bytes.saturating_add(EXTRA_ENTRY_BYTES);
    }
    for col in &schema.columns {
        let name_len = ctseg_dir_col_name(col.col_id, &col.name).len();
        let type_len = ctseg_dir_type_str_for_col_type(&col.col_type).len();
        base_bytes = base_bytes.saturating_add(
            FIXED_ENTRY_BYTES
                .saturating_add(name_len)
                .saturating_add(type_len)
                .saturating_add(MAX_NON_STR_ZM_BYTES),
        );
        if matches!(unwrap_custom_col_type_ct(&col.col_type), CustomColType::Json) {
            base_bytes = base_bytes.saturating_add(MAX_JSHRED_META_ENTRY_BYTES);
        }
    }
    MAX_CTSEG_DIR_WRITE_BYTES
        .saturating_sub(base_bytes)
        .min(JSON_SHRED_MAX_DIR_BYTES_PER_FILE)
}

fn select_promoted_specs(
    stats: HashMap<String, ShredPathStat>,
    sample_n: usize,
    parent_col_id: u32,
    used_col_ids: &mut HashSet<u32>,
    remaining_dir_budget: &mut usize,
) -> Vec<(PromotedSubcolSpec, bool)> {
    let min_count = (sample_n.div_ceil(200)).max(1) as u32;
    // The directory entry name is `__jshred:<parent_col_id>:<flags>:<escaped_path>` where
    // `<flags>` is a single ASCII digit (`0` or `1`). Skip paths whose full directory name
    // would exceed the u16 length field so they stay in the residual JSON block.
    let dir_name_prefix_len = format!("{JSON_SHRED_PREFIX}{parent_col_id}:0:").len();
    let mut cands: Vec<(String, ShredScalarKind, u32, bool)> = Vec::new();
    for (path, st) in stats {
        if path.is_empty()
            || path.split('.').any(|s| s.is_empty())
            || dir_name_prefix_len.saturating_add(path.len()) > u16::MAX as usize
        {
            continue;
        }
        if let Some((kind, cnt, has_ov)) = st.dominant()
            && cnt >= min_count
        {
            cands.push((path, kind, cnt, has_ov));
        }
    }
    if cands.is_empty() {
        return Vec::new();
    }
    cands.sort_unstable_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    let mut selected: Vec<(PromotedSubcolSpec, bool)> =
        Vec::with_capacity(cands.len().min(JSON_SHRED_MAX_SUBCOLS));
    for (escaped_path, kind, _cnt, has_ov) in cands {
        if selected.len() >= JSON_SHRED_MAX_SUBCOLS {
            break;
        }
        let entry_bytes = promoted_subcol_dir_entry_bytes(
            dir_name_prefix_len.saturating_add(escaped_path.len()),
            kind,
        );
        if entry_bytes > *remaining_dir_budget {
            continue;
        }
        *remaining_dir_budget -= entry_bytes;
        let sub_col_id = allocate_jshred_col_id(parent_col_id, &escaped_path, used_col_ids);
        selected.push((
            PromotedSubcolSpec {
                escaped_path,
                kind,
                sub_col_id,
            },
            has_ov,
        ));
    }
    selected
}

// =============================================================================
// 1. AST-Based Recursive Shredder (for `write_ctseg_file_with_profile`)
// =============================================================================

fn collect_ast_shred_stats(
    obj: &BTreeMap<String, JsonValue>,
    prefix: &mut String,
    depth: usize,
    stats: &mut HashMap<String, ShredPathStat>,
) {
    let saved_len = prefix.len();
    for (k, v) in obj {
        if !is_promotable_jshred_key_seg(k) {
            continue;
        }
        prefix.truncate(saved_len);
        if saved_len > 0 {
            prefix.push('.');
        }
        prefix.push_str(&escape_jshred_key_seg(k));
        match v {
            JsonValue::Object(child) => {
                if depth + 1 < JSON_SHRED_MAX_DEPTH && !child.is_empty() {
                    stats
                        .entry(prefix.clone())
                        .or_default()
                        .non_scalar_cnt += 1;
                    collect_ast_shred_stats(child, prefix, depth + 1, stats);
                } else {
                    stats
                        .entry(prefix.clone())
                        .or_default()
                        .non_scalar_cnt += 1;
                }
            }
            JsonValue::Array(_) | JsonValue::UInt(_) => {
                stats
                    .entry(prefix.clone())
                    .or_default()
                    .non_scalar_cnt += 1;
            }
            JsonValue::Null => {
                // Explicit JSON null stays in residual so `{"k": null}` round-trips losslessly
                // without marking scalar type overflow!
            }
            JsonValue::Int(_) => {
                stats.entry(prefix.clone()).or_default().int_cnt += 1;
            }
            JsonValue::Float(_) => {
                stats.entry(prefix.clone()).or_default().float_cnt += 1;
            }
            JsonValue::Bool(_) => {
                stats.entry(prefix.clone()).or_default().bool_cnt += 1;
            }
            JsonValue::String(_) => {
                stats.entry(prefix.clone()).or_default().str_cnt += 1;
            }
        }
    }
    prefix.truncate(saved_len);
}

fn mark_ast_subtree_bloom(v: &JsonValue, cur_hash: u64, depth: usize, bloom: &mut JsonResidualBloom) {
    bloom.insert_hash(cur_hash);
    if depth + 1 < JSON_SHRED_MAX_DEPTH
        && let JsonValue::Object(map) = v
    {
        for (k, child) in map {
            let ch = fnv_extend_raw_key_seg(cur_hash, true, k.as_bytes());
            mark_ast_subtree_bloom(child, ch, depth + 1, bloom);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_ast_obj_shredded(
    obj: &BTreeMap<String, JsonValue>,
    prefix: &mut String,
    path_hash: u64,
    depth: usize,
    row_idx: usize,
    promoted_map: &HashMap<&str, (usize, ShredScalarKind)>,
    prefix_set: &HashSet<&str>,
    bufs: &mut [ShredSubcolBuf],
    overflows: &mut [bool],
    res_bloom: &mut JsonResidualBloom,
) -> Result<BTreeMap<String, JsonValue>> {
    let mut residual = BTreeMap::new();
    let saved_len = prefix.len();
    for (k, v) in obj {
        if !is_promotable_jshred_key_seg(k) {
            let cur_hash = fnv_extend_raw_key_seg(path_hash, saved_len > 0, k.as_bytes());
            mark_ast_subtree_bloom(v, cur_hash, depth, res_bloom);
            residual.insert(k.clone(), v.clone());
            continue;
        }
        prefix.truncate(saved_len);
        if saved_len > 0 {
            prefix.push('.');
        }
        prefix.push_str(&escape_jshred_key_seg(k));
        let cur_hash = fnv_extend_raw_key_seg(path_hash, saved_len > 0, k.as_bytes());
        let p_str = prefix.as_str();

        if let JsonValue::Object(child) = v
            && depth + 1 < JSON_SHRED_MAX_DEPTH
            && !child.is_empty()
            && prefix_set.contains(p_str)
        {
            if let Some(&(slot, _)) = promoted_map.get(p_str) {
                overflows[slot] = true;
            }
            let child_res = extract_ast_obj_shredded(
                child,
                prefix,
                cur_hash,
                depth + 1,
                row_idx,
                promoted_map,
                prefix_set,
                bufs,
                overflows,
                res_bloom,
            )?;
            if !child_res.is_empty() {
                residual.insert(k.clone(), JsonValue::Object(child_res));
            }
            continue;
        }

        if let Some(&(slot, kind)) = promoted_map.get(p_str) {
            let matched = match (kind, v) {
                (ShredScalarKind::Int64, JsonValue::Int(x)) => {
                    bufs[slot].set_i64(row_idx, *x);
                    true
                }
                (ShredScalarKind::Float64, JsonValue::Float(f)) => {
                    bufs[slot].set_f64(row_idx, *f);
                    true
                }
                (ShredScalarKind::Bool, JsonValue::Bool(b)) => {
                    bufs[slot].set_bool(row_idx, *b);
                    true
                }
                (ShredScalarKind::String, JsonValue::String(s)) => {
                    bufs[slot].set_str_bytes(row_idx, s.as_bytes())?;
                    true
                }
                (_, JsonValue::Null) => {
                    // Explicit JSON null stays in residual without marking type overflow.
                    residual.insert(k.clone(), JsonValue::Null);
                    true
                }
                _ => false,
            };
            if matched {
                continue;
            }
            overflows[slot] = true;
        }

        // Unpromoted path, array, empty object, or type-overflow value -> keep in residual!
        mark_ast_subtree_bloom(v, cur_hash, depth, res_bloom);
        residual.insert(k.clone(), v.clone());
    }
    prefix.truncate(saved_len);
    Ok(residual)
}

/// Encode a declared `CustomColType::Json` column as a residual parent block + up to 64 promoted
/// first-class typed `.ctseg` sub-column blocks + 0-byte residual Bloom metadata entry.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(super) fn encode_shredded_json_col_from_values(
    schema: &CustomTableSchema,
    seg_id: u64,
    col: &CustomColDef,
    vals: &[&JsonValue],
    has_master_key: bool,
    key_ring: Option<&KeyRing>,
    profile: CompressionProfile,
    used_col_ids: &mut HashSet<u32>,
    remaining_dir_budget: &mut usize,
) -> Result<Option<Vec<(CtsegColEntry, Vec<u8>)>>> {
    let n = vals.len();
    if n == 0 || !vals.iter().any(|v| matches!(v, JsonValue::Object(_))) {
        return Ok(None);
    }

    let mut stats: HashMap<String, ShredPathStat> = HashMap::new();
    let mut prefix = String::with_capacity(64);
    for &v in vals {
        if let JsonValue::Object(obj) = v {
            prefix.clear();
            collect_ast_shred_stats(obj, &mut prefix, 0, &mut stats);
        }
    }
    let promoted_with_ov =
        select_promoted_specs(stats, n, col.col_id, used_col_ids, remaining_dir_budget);
    if promoted_with_ov.is_empty() {
        return Ok(None);
    }

    let specs: Vec<PromotedSubcolSpec> = promoted_with_ov.iter().map(|(s, _)| PromotedSubcolSpec {
        escaped_path: s.escaped_path.clone(),
        kind: s.kind,
        sub_col_id: s.sub_col_id,
    }).collect();
    let mut overflows: Vec<bool> = promoted_with_ov.iter().map(|(_, ov)| *ov).collect();

    let mut promoted_map: HashMap<&str, (usize, ShredScalarKind)> =
        HashMap::with_capacity(specs.len());
    let mut prefix_set: HashSet<&str> = HashSet::new();
    for (slot, spec) in specs.iter().enumerate() {
        promoted_map.insert(spec.escaped_path.as_str(), (slot, spec.kind));
        let mut s = spec.escaped_path.as_str();
        while let Some((pfx, _)) = s.rsplit_once('.') {
            prefix_set.insert(pfx);
            s = pfx;
        }
    }

    let mut bufs: Vec<ShredSubcolBuf> = specs
        .iter()
        .map(|s| ShredSubcolBuf::new(s.kind, n))
        .collect();
    let mut residuals: Vec<JsonValue> = Vec::with_capacity(n);
    let mut res_bloom = JsonResidualBloom::new_empty();
    let mut parent_non_null = 0u32;

    for (row_idx, &v) in vals.iter().enumerate() {
        match v {
            JsonValue::Null => {
                residuals.push(JsonValue::Null);
            }
            JsonValue::Object(obj) => {
                parent_non_null += 1;
                prefix.clear();
                let res_map = extract_ast_obj_shredded(
                    obj,
                    &mut prefix,
                    FNV_OFFSET_64,
                    0,
                    row_idx,
                    &promoted_map,
                    &prefix_set,
                    &mut bufs,
                    &mut overflows,
                    &mut res_bloom,
                )?;
                residuals.push(JsonValue::Object(res_map));
            }
            other => {
                parent_non_null += 1;
                residuals.push(other.clone());
            }
        }
    }

    // Encode parent residual block + promoted sub-column blocks in parallel!
    let parent_policy = write_policy_for_col(schema, col.col_id, key_ring)?;
    let preserve_tiled_aead = !matches!(parent_policy, BlockEncPolicy::Plaintext);
    let res_refs: Vec<&JsonValue> = residuals.iter().collect();
    let parent_raw = encode_json_column_with_profile(&res_refs, profile, preserve_tiled_aead);
    let parent_comp = compress_and_encrypt_ctseg_block(
        &parent_raw,
        &schema.name,
        seg_id,
        col.col_id,
        &parent_policy,
        key_ring,
    )?;
    let (p_comp_len, p_uncomp_len) =
        checked_ctseg_block_lens(&col.name, parent_raw.len(), parent_comp.len())?;
    let parent_entry = CtsegColEntry {
        col_id: col.col_id,
        col_name: col.name.clone(),
        col_type: col.col_type.clone(),
        long_type_hash: None,
        zone_map: None,
        temporal_zm_mode: TemporalZmMode::Legacy,
        non_null_count: parent_non_null,
        offset: 0,
        compressed_len: p_comp_len,
        uncompressed_len: p_uncomp_len,
        block_crc32c: crc32c(&parent_comp),
    };

    let mut out = Vec::with_capacity(specs.len() + 2);
    out.push((parent_entry, parent_comp));

    let k = specs.len();
    if n >= 4_096 && k >= 2 {
        let mut bufs_opt: Vec<Option<ShredSubcolBuf>> = bufs.into_iter().map(Some).collect();
        let bufs_mtx: Vec<Mutex<Option<ShredSubcolBuf>>> =
            bufs_opt.drain(..).map(Mutex::new).collect();
        let specs_ref = specs.as_slice();
        let ov_ref = overflows.as_slice();
        let mtx_ref = bufs_mtx.as_slice();
        let workers = ct_worker_count().min(k);
        let results = run_scoped_map(workers, k, |idx| -> Result<(CtsegColEntry, Vec<u8>)> {
            let buf = mtx_ref[idx].lock().unwrap().take().unwrap();
            buf.encode_to_entry(
                schema,
                seg_id,
                col,
                &specs_ref[idx],
                ov_ref[idx],
                n,
                has_master_key,
                key_ring,
                profile,
            )
        });
        for item in results {
            out.push(item?);
        }
    } else {
        for ((buf, spec), ov) in bufs.into_iter().zip(specs.iter()).zip(overflows.iter().copied()) {
            out.push(buf.encode_to_entry(
                schema,
                seg_id,
                col,
                spec,
                ov,
                n,
                has_master_key,
                key_ring,
                profile,
            )?);
        }
    }

    out.push(make_jshred_meta_entry(col.col_id, res_bloom, used_col_ids));
    Ok(Some(out))
}

// =============================================================================
// 2. Streaming Zero-AST Bulk NDJSON Shredder (`ingest_ndjson_json_column_no_wal`)
// =============================================================================

#[inline(always)]
fn skip_ws(b: &[u8], pos: &mut usize) {
    while *pos < b.len() {
        match b[*pos] {
            b' ' | b'\t' | b'\r' | b'\n' => *pos += 1,
            _ => break,
        }
    }
}

/// Scan a JSON string starting at `b[*pos] == b'"'`, returning `(inner_start, inner_end, has_escape)`
/// and advancing `*pos` immediately past the closing quote.
#[inline(always)]
fn scan_json_string_raw(b: &[u8], pos: &mut usize) -> Result<(usize, usize, bool)> {
    let len = b.len();
    if *pos >= len || b[*pos] != b'"' {
        return Err(DbError::InvalidArgument(
            "expected '\"' starting JSON string".into(),
        ));
    }
    *pos += 1;
    let start = *pos;
    let mut has_escape = false;
    while *pos < len {
        let c = b[*pos];
        if c == b'"' {
            let end = *pos;
            *pos += 1;
            return Ok((start, end, has_escape));
        }
        if c == b'\\' {
            has_escape = true;
            *pos += 1;
            if *pos >= len {
                return Err(DbError::InvalidArgument(
                    "unterminated escape in JSON string".into(),
                ));
            }
            match b[*pos] {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                    *pos += 1;
                }
                b'u' => {
                    *pos += 1;
                    let _ = decode_hex4(b.get(*pos..).unwrap_or(&[]))?;
                    *pos += 4;
                }
                other => {
                    return Err(DbError::InvalidArgument(format!(
                        "invalid JSON escape '\\{}'",
                        other as char
                    )));
                }
            }
            continue;
        }
        if c < 0x20 {
            return Err(DbError::InvalidArgument(
                "unescaped control character in JSON string".into(),
            ));
        }
        *pos += 1;
    }
    Err(DbError::InvalidArgument("unterminated JSON string".into()))
}

#[inline]
fn decode_hex4(b: &[u8]) -> Result<u16> {
    if b.len() < 4 {
        return Err(DbError::InvalidArgument("truncated \\uXXXX escape".into()));
    }
    let mut v = 0u16;
    for &c in &b[..4] {
        let d = match c {
            b'0'..=b'9' => (c - b'0') as u16,
            b'a'..=b'f' => (c - b'a' + 10) as u16,
            b'A'..=b'F' => (c - b'A' + 10) as u16,
            _ => {
                return Err(DbError::InvalidArgument(
                    "invalid hex digit in \\uXXXX escape".into(),
                ));
            }
        };
        v = (v << 4) | d;
    }
    Ok(v)
}

fn unescape_json_str_into(raw_inner: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let len = raw_inner.len();
    let mut i = 0usize;
    let mut chunk_start = 0usize;
    while i < len {
        if raw_inner[i] != b'\\' {
            i += 1;
            continue;
        }
        if i > chunk_start {
            out.extend_from_slice(&raw_inner[chunk_start..i]);
        }
        i += 1;
        if i >= len {
            return Err(DbError::InvalidArgument(
                "trailing backslash in JSON string".into(),
            ));
        }
        match raw_inner[i] {
            b'"' => {
                out.push(b'"');
                i += 1;
            }
            b'\\' => {
                out.push(b'\\');
                i += 1;
            }
            b'/' => {
                out.push(b'/');
                i += 1;
            }
            b'b' => {
                out.push(0x08);
                i += 1;
            }
            b'f' => {
                out.push(0x0C);
                i += 1;
            }
            b'n' => {
                out.push(b'\n');
                i += 1;
            }
            b'r' => {
                out.push(b'\r');
                i += 1;
            }
            b't' => {
                out.push(b'\t');
                i += 1;
            }
            b'u' => {
                i += 1;
                let code = decode_hex4(raw_inner.get(i..).unwrap_or(&[]))?;
                i += 4;
                let ch = if (0xD800..=0xDBFF).contains(&code) {
                    if i + 6 <= len && raw_inner[i] == b'\\' && raw_inner[i + 1] == b'u' {
                        let low = decode_hex4(&raw_inner[i + 2..i + 6])?;
                        if (0xDC00..=0xDFFF).contains(&low) {
                            i += 6;
                            let cp = 0x10000
                                + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            char::from_u32(cp).ok_or_else(|| {
                                DbError::InvalidArgument("invalid unicode surrogate pair".into())
                            })?
                        } else {
                            char::REPLACEMENT_CHARACTER
                        }
                    } else {
                        char::REPLACEMENT_CHARACTER
                    }
                } else {
                    char::from_u32(code as u32).unwrap_or(char::REPLACEMENT_CHARACTER)
                };
                let mut utf8_buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut utf8_buf).as_bytes());
            }
            other => {
                return Err(DbError::InvalidArgument(format!(
                    "invalid JSON escape '\\{}'",
                    other as char
                )));
            }
        }
        chunk_start = i;
    }
    if chunk_start < len {
        out.extend_from_slice(&raw_inner[chunk_start..len]);
    }
    Ok(())
}

#[inline(always)]
fn scan_json_number_raw(b: &[u8], pos: &mut usize) -> Result<(usize, usize, bool)> {
    let len = b.len();
    let start = *pos;
    if *pos < len && b[*pos] == b'-' {
        *pos += 1;
    }
    if *pos >= len || !b[*pos].is_ascii_digit() {
        return Err(DbError::InvalidArgument("invalid JSON number".into()));
    }
    if b[*pos] == b'0' {
        *pos += 1;
    } else {
        while *pos < len && b[*pos].is_ascii_digit() {
            *pos += 1;
        }
    }
    let mut is_float = false;
    if *pos < len && b[*pos] == b'.' {
        is_float = true;
        *pos += 1;
        if *pos >= len || !b[*pos].is_ascii_digit() {
            return Err(DbError::InvalidArgument(
                "invalid fractional JSON number".into(),
            ));
        }
        while *pos < len && b[*pos].is_ascii_digit() {
            *pos += 1;
        }
    }
    if *pos < len && (b[*pos] == b'e' || b[*pos] == b'E') {
        is_float = true;
        *pos += 1;
        if *pos < len && (b[*pos] == b'+' || b[*pos] == b'-') {
            *pos += 1;
        }
        if *pos >= len || !b[*pos].is_ascii_digit() {
            return Err(DbError::InvalidArgument(
                "invalid exponent in JSON number".into(),
            ));
        }
        while *pos < len && b[*pos].is_ascii_digit() {
            *pos += 1;
        }
    }
    Ok((start, *pos, is_float))
}

#[inline(always)]
fn parse_fast_i64(s: &[u8]) -> Option<i64> {
    if s.is_empty() {
        return None;
    }
    let (neg, digits) = if s[0] == b'-' {
        (true, &s[1..])
    } else {
        (false, s)
    };
    if digits.is_empty() || digits.len() > 19 {
        return std::str::from_utf8(s).ok()?.parse::<i64>().ok();
    }
    let mut acc: u64 = 0;
    for &c in digits {
        acc = acc.checked_mul(10)?.checked_add((c - b'0') as u64)?;
    }
    if neg {
        if acc == (i64::MAX as u64) + 1 {
            Some(i64::MIN)
        } else if acc <= i64::MAX as u64 {
            Some(-(acc as i64))
        } else {
            None
        }
    } else if acc <= i64::MAX as u64 {
        Some(acc as i64)
    } else {
        None
    }
}

/// Skip any JSON value starting at `*pos` (validating syntax and enforcing
/// `MAX_NDJSON_NESTING_DEPTH`) and optionally mark all nested object paths up to
/// `JSON_SHRED_MAX_DEPTH` in `bloom_opt` with zero allocations.
fn skip_json_value_and_bloom(
    b: &[u8],
    pos: &mut usize,
    cur_hash: u64,
    bloom_depth: usize,
    nesting_depth: usize,
    mut bloom_opt: Option<&mut JsonResidualBloom>,
) -> Result<(usize, usize)> {
    if nesting_depth > MAX_NDJSON_NESTING_DEPTH {
        return Err(DbError::InvalidArgument(
            "JSON nesting depth exceeds limit".into(),
        ));
    }
    skip_ws(b, pos);
    let len = b.len();
    if *pos >= len {
        return Err(DbError::InvalidArgument("unexpected EOF in JSON value".into()));
    }
    let start = *pos;
    if let Some(bloom) = bloom_opt.as_deref_mut() {
        bloom.insert_hash(cur_hash);
    }
    match b[*pos] {
        b'"' => {
            let _ = scan_json_string_raw(b, pos)?;
        }
        b'{' => {
            if nesting_depth >= MAX_NDJSON_NESTING_DEPTH {
                return Err(DbError::InvalidArgument(
                    "JSON nesting depth exceeds limit".into(),
                ));
            }
            *pos += 1;
            skip_ws(b, pos);
            if *pos < len && b[*pos] == b'}' {
                *pos += 1;
                return Ok((start, *pos));
            }
            let mut key_scratch = Vec::new();
            loop {
                skip_ws(b, pos);
                let (ks, ke, has_esc) = scan_json_string_raw(b, pos)?;
                let child_hash = if bloom_opt.is_some() && bloom_depth + 1 < JSON_SHRED_MAX_DEPTH {
                    let key_bytes: &[u8] = if !has_esc {
                        &b[ks..ke]
                    } else {
                        key_scratch.clear();
                        unescape_json_str_into(&b[ks..ke], &mut key_scratch)?;
                        &key_scratch
                    };
                    fnv_extend_raw_key_seg(cur_hash, true, key_bytes)
                } else {
                    0
                };
                skip_ws(b, pos);
                if *pos >= len || b[*pos] != b':' {
                    return Err(DbError::InvalidArgument("expected ':' in JSON object".into()));
                }
                *pos += 1;
                let pass_bloom = if bloom_depth + 1 < JSON_SHRED_MAX_DEPTH {
                    bloom_opt.as_deref_mut()
                } else {
                    None
                };
                skip_json_value_and_bloom(
                    b,
                    pos,
                    child_hash,
                    bloom_depth + 1,
                    nesting_depth + 1,
                    pass_bloom,
                )?;
                skip_ws(b, pos);
                if *pos >= len {
                    return Err(DbError::InvalidArgument("unterminated JSON object".into()));
                }
                match b[*pos] {
                    b',' => *pos += 1,
                    b'}' => {
                        *pos += 1;
                        break;
                    }
                    _ => {
                        return Err(DbError::InvalidArgument(
                            "expected ',' or '}' in JSON object".into(),
                        ));
                    }
                }
            }
        }
        b'[' => {
            if nesting_depth >= MAX_NDJSON_NESTING_DEPTH {
                return Err(DbError::InvalidArgument(
                    "JSON nesting depth exceeds limit".into(),
                ));
            }
            *pos += 1;
            skip_ws(b, pos);
            if *pos < len && b[*pos] == b']' {
                *pos += 1;
                return Ok((start, *pos));
            }
            loop {
                skip_json_value_and_bloom(
                    b,
                    pos,
                    0,
                    JSON_SHRED_MAX_DEPTH,
                    nesting_depth + 1,
                    None,
                )?;
                skip_ws(b, pos);
                if *pos >= len {
                    return Err(DbError::InvalidArgument("unterminated JSON array".into()));
                }
                match b[*pos] {
                    b',' => *pos += 1,
                    b']' => {
                        *pos += 1;
                        break;
                    }
                    _ => {
                        return Err(DbError::InvalidArgument(
                            "expected ',' or ']' in JSON array".into(),
                        ));
                    }
                }
            }
        }
        b't' => {
            if b.get(*pos..*pos + 4) == Some(b"true") {
                *pos += 4;
            } else {
                return Err(DbError::InvalidArgument("invalid JSON literal".into()));
            }
        }
        b'f' => {
            if b.get(*pos..*pos + 5) == Some(b"false") {
                *pos += 5;
            } else {
                return Err(DbError::InvalidArgument("invalid JSON literal".into()));
            }
        }
        b'n' => {
            if b.get(*pos..*pos + 4) == Some(b"null") {
                *pos += 4;
            } else {
                return Err(DbError::InvalidArgument("invalid JSON literal".into()));
            }
        }
        b'-' | b'0'..=b'9' => {
            let _ = scan_json_number_raw(b, pos)?;
        }
        _ => {
            return Err(DbError::InvalidArgument(format!(
                "unexpected byte 0x{:02x} in JSON value",
                b[*pos]
            )));
        }
    }
    Ok((start, *pos))
}

fn sample_ndjson_obj_stats(
    b: &[u8],
    pos: &mut usize,
    prefix: &mut String,
    key_scratch: &mut Vec<u8>,
    depth: usize,
    stats: &mut HashMap<String, ShredPathStat>,
) -> Result<()> {
    if depth >= MAX_NDJSON_NESTING_DEPTH {
        return Err(DbError::InvalidArgument(
            "JSON nesting depth exceeds limit".into(),
        ));
    }
    let len = b.len();
    debug_assert!(*pos < len && b[*pos] == b'{');
    *pos += 1;
    skip_ws(b, pos);
    if *pos < len && b[*pos] == b'}' {
        *pos += 1;
        return Ok(());
    }
    let saved_len = prefix.len();
    loop {
        skip_ws(b, pos);
        let (ks, ke, has_esc) = scan_json_string_raw(b, pos)?;
        let promotable = {
            let key_str: &str = if !has_esc {
                std::str::from_utf8(&b[ks..ke])
                    .map_err(|e| DbError::InvalidArgument(format!("invalid UTF-8 JSON key: {e}")))?
            } else {
                key_scratch.clear();
                unescape_json_str_into(&b[ks..ke], key_scratch)?;
                std::str::from_utf8(key_scratch)
                    .map_err(|e| DbError::InvalidArgument(format!("invalid UTF-8 JSON key: {e}")))?
            };
            if is_promotable_jshred_key_seg(key_str) {
                prefix.truncate(saved_len);
                if saved_len > 0 {
                    prefix.push('.');
                }
                prefix.push_str(&escape_jshred_key_seg(key_str));
                true
            } else {
                false
            }
        };

        skip_ws(b, pos);
        if *pos >= len || b[*pos] != b':' {
            return Err(DbError::InvalidArgument("expected ':' in JSON object".into()));
        }
        *pos += 1;
        skip_ws(b, pos);
        if *pos >= len {
            return Err(DbError::InvalidArgument("unexpected EOF after ':'".into()));
        }
        if !promotable {
            skip_json_value_and_bloom(b, pos, 0, JSON_SHRED_MAX_DEPTH, depth + 1, None)?;
        } else {
            match b[*pos] {
                b'"' => {
                    let _ = scan_json_string_raw(b, pos)?;
                    stats.entry(prefix.clone()).or_default().str_cnt += 1;
                }
                b'{' => {
                    stats.entry(prefix.clone()).or_default().non_scalar_cnt += 1;
                    if depth + 1 < JSON_SHRED_MAX_DEPTH {
                        sample_ndjson_obj_stats(b, pos, prefix, key_scratch, depth + 1, stats)?;
                    } else {
                        skip_json_value_and_bloom(
                            b,
                            pos,
                            0,
                            JSON_SHRED_MAX_DEPTH,
                            depth + 1,
                            None,
                        )?;
                    }
                }
                b'[' => {
                    stats.entry(prefix.clone()).or_default().non_scalar_cnt += 1;
                    skip_json_value_and_bloom(
                        b,
                        pos,
                        0,
                        JSON_SHRED_MAX_DEPTH,
                        depth + 1,
                        None,
                    )?;
                }
                b't' | b'f' => {
                    skip_json_value_and_bloom(
                        b,
                        pos,
                        0,
                        JSON_SHRED_MAX_DEPTH,
                        depth + 1,
                        None,
                    )?;
                    stats.entry(prefix.clone()).or_default().bool_cnt += 1;
                }
                b'n' => {
                    skip_json_value_and_bloom(
                        b,
                        pos,
                        0,
                        JSON_SHRED_MAX_DEPTH,
                        depth + 1,
                        None,
                    )?;
                }
                b'-' | b'0'..=b'9' => {
                    let (ns, ne, is_float) = scan_json_number_raw(b, pos)?;
                    if !is_float && parse_fast_i64(&b[ns..ne]).is_some() {
                        stats.entry(prefix.clone()).or_default().int_cnt += 1;
                    } else {
                        stats.entry(prefix.clone()).or_default().float_cnt += 1;
                    }
                }
                _ => {
                    return Err(DbError::InvalidArgument("unexpected JSON value byte".into()));
                }
            }
        }
        skip_ws(b, pos);
        if *pos >= len {
            return Err(DbError::InvalidArgument("unterminated JSON object".into()));
        }
        match b[*pos] {
            b',' => *pos += 1,
            b'}' => {
                *pos += 1;
                break;
            }
            _ => {
                return Err(DbError::InvalidArgument(
                    "expected ',' or '}' in JSON object".into(),
                ));
            }
        }
    }
    prefix.truncate(saved_len);
    Ok(())
}

struct ShredTrieNode {
    children: Vec<(Box<[u8]>, usize)>,
    slot: Option<(usize, ShredScalarKind)>,
}

impl ShredTrieNode {
    fn new() -> Self {
        Self {
            children: Vec::new(),
            slot: None,
        }
    }

    #[inline(always)]
    fn find_child(&self, key: &[u8]) -> Option<usize> {
        for (k, idx) in &self.children {
            if k.as_ref() == key {
                return Some(*idx);
            }
        }
        None
    }
}

struct ShredTrie {
    nodes: Vec<ShredTrieNode>,
}

impl ShredTrie {
    fn build(specs: &[PromotedSubcolSpec]) -> Self {
        let mut nodes = vec![ShredTrieNode::new()];
        for (slot, spec) in specs.iter().enumerate() {
            if spec.escaped_path.is_empty()
                || spec.escaped_path.split('.').any(|s| s.is_empty())
            {
                continue;
            }
            let mut cur = 0usize;
            for seg in spec.escaped_path.split('.') {
                let unesc = unescape_jshred_key_seg(seg);
                let kb = unesc.as_bytes();
                let next = if let Some(idx) = nodes[cur].find_child(kb) {
                    idx
                } else {
                    let idx = nodes.len();
                    nodes.push(ShredTrieNode::new());
                    nodes[cur]
                        .children
                        .push((kb.to_vec().into_boxed_slice(), idx));
                    idx
                };
                cur = next;
            }
            nodes[cur].slot = Some((slot, spec.kind));
        }
        Self { nodes }
    }

    fn clear_subtree_slots(&self, node_idx: usize, row_idx: usize, bufs: &mut [ShredSubcolBuf]) {
        let node = &self.nodes[node_idx];
        if let Some((slot, _)) = node.slot {
            bufs[slot].set_null(row_idx);
        }
        for &(_, child_idx) in &node.children {
            self.clear_subtree_slots(child_idx, row_idx, bufs);
        }
    }
}

/// Recursively scan a JSON object starting at `b[*pos] == b'{'`, writing promoted typed scalars
/// directly into `bufs` (zero AST!) and appending any remaining fields verbatim into `res_out`.
///
/// Returns `Ok(wrote_object)` — `true` if `res_out` now ends with `{...}` (either non-empty
/// residual, an originally empty `{}`, or a duplicate-key replacement forcing `{}`), or `false`
/// if this nested object was non-empty and every single child field was promoted (so the caller
/// should roll back its `"key":` prefix).
#[allow(clippy::too_many_arguments)]
fn shred_ndjson_obj_streaming(
    b: &[u8],
    pos: &mut usize,
    trie: &ShredTrie,
    node_idx: usize,
    path_hash: u64,
    depth: usize,
    row_idx: usize,
    row_gen: u64,
    force_keep_empty: bool,
    res_out: &mut Vec<u8>,
    bufs: &mut [ShredSubcolBuf],
    overflows: &mut [bool],
    res_bloom: &mut JsonResidualBloom,
    node_seen_gen: &mut [u64],
    key_scratch: &mut Vec<u8>,
    str_scratch: &mut Vec<u8>,
) -> Result<bool> {
    if depth >= MAX_NDJSON_NESTING_DEPTH {
        return Err(DbError::InvalidArgument(
            "JSON nesting depth exceeds limit".into(),
        ));
    }
    let len = b.len();
    if *pos >= len || b[*pos] != b'{' {
        return Err(DbError::InvalidArgument("expected '{' in JSON object".into()));
    }
    *pos += 1;
    skip_ws(b, pos);
    let obj_start_out = res_out.len();
    res_out.push(b'{');
    if *pos < len && b[*pos] == b'}' {
        *pos += 1;
        res_out.push(b'}');
        return Ok(true); // Preserve originally empty `{}` losslessly!
    }

    let mut wrote_any = false;
    loop {
        skip_ws(b, pos);
        let raw_key_quote_start = *pos;
        let (ks, ke, has_esc) = scan_json_string_raw(b, pos)?;
        let raw_key_with_quotes = &b[raw_key_quote_start..*pos];

        let child_node_opt = {
            let key_bytes: &[u8] = if !has_esc {
                &b[ks..ke]
            } else {
                key_scratch.clear();
                unescape_json_str_into(&b[ks..ke], key_scratch)?;
                key_scratch.as_slice()
            };
            if is_promotable_jshred_key_bytes(key_bytes) {
                trie.nodes[node_idx].find_child(key_bytes)
            } else {
                None
            }
        };

        skip_ws(b, pos);
        if *pos >= len || b[*pos] != b':' {
            return Err(DbError::InvalidArgument("expected ':' in JSON object".into()));
        }
        *pos += 1;
        skip_ws(b, pos);
        if *pos >= len {
            return Err(DbError::InvalidArgument(
                "unexpected EOF after ':' in JSON object".into(),
            ));
        }

        let mut handled_promoted = false;
        if let Some(child_idx) = child_node_opt {
            let is_dup = node_seen_gen[child_idx] == row_gen;
            node_seen_gen[child_idx] = row_gen;
            if is_dup {
                // Last-key-wins on duplicate NDJSON keys: clear any previously promoted slot(s)
                // under this key so a later `null`, type mismatch, array, or object NEVER
                // resurrects stale earlier values during reconstruction.
                trie.clear_subtree_slots(child_idx, row_idx, bufs);
            }
            let child_node = &trie.nodes[child_idx];
            let first_b = b[*pos];

            if first_b == b'{' && !child_node.children.is_empty() && depth + 1 < JSON_SHRED_MAX_DEPTH
            {
                if let Some((slot, _)) = child_node.slot {
                    overflows[slot] = true;
                }
                let child_hash = {
                    let key_bytes = if !has_esc {
                        &b[ks..ke]
                    } else {
                        key_scratch.as_slice()
                    };
                    fnv_extend_raw_key_seg(path_hash, depth > 0, key_bytes)
                };
                let saved_out = res_out.len();
                if wrote_any {
                    res_out.push(b',');
                }
                res_out.extend_from_slice(raw_key_with_quotes);
                res_out.push(b':');
                let kept_child = shred_ndjson_obj_streaming(
                    b,
                    pos,
                    trie,
                    child_idx,
                    child_hash,
                    depth + 1,
                    row_idx,
                    row_gen,
                    is_dup,
                    res_out,
                    bufs,
                    overflows,
                    res_bloom,
                    node_seen_gen,
                    key_scratch,
                    str_scratch,
                )?;
                if kept_child {
                    wrote_any = true;
                } else {
                    res_out.truncate(saved_out);
                }
                handled_promoted = true;
            } else if let Some((slot, kind)) = child_node.slot {
                match (kind, first_b) {
                    (ShredScalarKind::String, b'"') => {
                        let (vs, ve, v_esc) = scan_json_string_raw(b, pos)?;
                        if !v_esc {
                            bufs[slot].set_str_bytes(row_idx, &b[vs..ve])?;
                        } else {
                            str_scratch.clear();
                            unescape_json_str_into(&b[vs..ve], str_scratch)?;
                            bufs[slot].set_str_bytes(row_idx, str_scratch)?;
                        }
                        handled_promoted = true;
                    }
                    (ShredScalarKind::Int64, b'-' | b'0'..=b'9') => {
                        let saved_pos = *pos;
                        let (ns, ne, is_float) = scan_json_number_raw(b, pos)?;
                        if !is_float && let Some(iv) = parse_fast_i64(&b[ns..ne]) {
                            bufs[slot].set_i64(row_idx, iv);
                            handled_promoted = true;
                        } else {
                            *pos = saved_pos;
                            overflows[slot] = true;
                        }
                    }
                    (ShredScalarKind::Float64, b'-' | b'0'..=b'9') => {
                        let saved_pos = *pos;
                        let (ns, ne, is_float) = scan_json_number_raw(b, pos)?;
                        if is_float
                            && let Ok(s) = std::str::from_utf8(&b[ns..ne])
                            && let Ok(fv) = s.parse::<f64>()
                            && fv.is_finite()
                        {
                            bufs[slot].set_f64(row_idx, fv);
                            handled_promoted = true;
                        } else {
                            *pos = saved_pos;
                            overflows[slot] = true;
                        }
                    }
                    (ShredScalarKind::Bool, b't') if b.get(*pos..*pos + 4) == Some(b"true") => {
                        *pos += 4;
                        bufs[slot].set_bool(row_idx, true);
                        handled_promoted = true;
                    }
                    (ShredScalarKind::Bool, b'f') if b.get(*pos..*pos + 5) == Some(b"false") => {
                        *pos += 5;
                        bufs[slot].set_bool(row_idx, false);
                        handled_promoted = true;
                    }
                    (_, b'n') if b.get(*pos..*pos + 4) == Some(b"null") => {
                        // Explicit JSON null stays in residual (does NOT mark type overflow!).
                        *pos += 4;
                        if wrote_any {
                            res_out.push(b',');
                        }
                        res_out.extend_from_slice(raw_key_with_quotes);
                        res_out.extend_from_slice(b":null");
                        wrote_any = true;
                        handled_promoted = true;
                    }
                    _ => {
                        overflows[slot] = true;
                    }
                }
            }
        }

        if !handled_promoted {
            let child_hash = {
                let key_bytes = if !has_esc {
                    &b[ks..ke]
                } else {
                    key_scratch.as_slice()
                };
                fnv_extend_raw_key_seg(path_hash, depth > 0, key_bytes)
            };
            let (vs, ve) = skip_json_value_and_bloom(
                b,
                pos,
                child_hash,
                depth,
                depth + 1,
                Some(res_bloom),
            )?;
            if wrote_any {
                res_out.push(b',');
            }
            res_out.extend_from_slice(raw_key_with_quotes);
            res_out.push(b':');
            res_out.extend_from_slice(&b[vs..ve]);
            wrote_any = true;
        }

        skip_ws(b, pos);
        if *pos >= len {
            return Err(DbError::InvalidArgument("unterminated JSON object".into()));
        }
        match b[*pos] {
            b',' => *pos += 1,
            b'}' => {
                *pos += 1;
                break;
            }
            _ => {
                return Err(DbError::InvalidArgument(
                    "expected ',' or '}' in JSON object".into(),
                ));
            }
        }
    }

    if wrote_any || depth == 0 || force_keep_empty {
        res_out.push(b'}');
        Ok(true)
    } else {
        res_out.truncate(obj_start_out);
        Ok(false)
    }
}

impl CustomTableStore {
    /// Streaming zero-AST bulk NDJSON loader for a declared `CustomColType::Json` column!
    ///
    /// Directly scans `lines` (raw NDJSON JSON lines) without building `BTreeMap<String, JsonValue>`
    /// ASTs, promotes the top 64 scalar dot-paths (`>= 0.5%` presence, up to depth 8) into
    /// first-class native `.ctseg` typed sub-column blocks (`BP128` / `ALP` / `FDBP` / `ZDF3` /
    /// `Bool`) + compact residual `COL_ENC_JSON_LINES` block, encodes all blocks in parallel
    /// lock-free, writes `<seg_id>.ctseg` atomically, and updates `manifest.json`.
    pub fn ingest_ndjson_json_column_no_wal(
        &self,
        table: &str,
        col_name: &str,
        lines: &[&[u8]],
    ) -> Result<u64> {
        let _v2_guard = self.enter_compact_v2_write_guard();
        let row_count = lines.len();
        if row_count == 0 {
            return Err(DbError::InvalidArgument(
                "ingest_ndjson_json_column_no_wal requires non-empty lines".into(),
            ));
        }
        let row_count_u32 = u32::try_from(row_count).map_err(|_| {
            DbError::InvalidArgument(format!(".ctseg row count {row_count} overflows u32"))
        })?;
        let kr = self.key_ring_clone();

        // Phase 1: Acquire write lock to validate, flush any buffered memtable rows so no
        // `.ctseg` segment is registered with `next_write_seq` above unflushed WAL rows (`TRA-37`),
        // and reserve `(seg_id, write_seq)`.
        let (actual_table, schema, target_ci, seg_id, start_seq, end_seq, table_dir, profile) = {
            let lease = self.tables.lease(table, true)?;
            let mut guard = lease.edit(table)?;
            let state = &mut *guard;
            let actual_table = state.schema.name.clone();
            if (state.tde_encrypted_memtable || state.segments.iter().any(|s| s.tde_encrypted))
                && !kr.as_ref().is_some_and(|k| k.has_master_key())
            {
                return Err(DbError::PermissionDenied(format!(
                    "table '{}' is TDE-encrypted; cannot ingest while database master KMS KeyRing is locked",
                    state.schema.name
                )));
            }
            validate_schema_write_keys(&state.schema, kr.as_ref())?;
            let Some(ci) = find_schema_col_index(&state.schema, col_name) else {
                return Err(DbError::InvalidArgument(format!(
                    "unknown column '{col_name}' for table '{}'",
                    state.schema.name
                )));
            };
            let col_def = &state.schema.columns[ci];
            if !matches!(unwrap_custom_col_type_ct(&col_def.col_type), CustomColType::Json) {
                return Err(DbError::InvalidArgument(format!(
                    "column '{}' on '{}' is not JSON (got '{}')",
                    col_def.name,
                    state.schema.name,
                    col_def.col_type.to_ch_type_str()
                )));
            }
            if col_def.encryption.is_some() {
                return Err(DbError::InvalidArgument(format!(
                    "column '{}' uses per-column encryption; use standard INSERT/flush path",
                    col_def.name
                )));
            }
            if !state.schema.order_by.is_empty() {
                return Err(DbError::InvalidArgument(format!(
                    "ingest_ndjson_json_column_no_wal requires empty ORDER BY on '{}'",
                    state.schema.name
                )));
            }

            // TRA-37 sibling fix: flush any buffered memtable rows BEFORE reserving `(seg_id, start_seq, end_seq)`
            // so reopen recovery never advances `flushed_through_seq` past unflushed WAL rows!
            if !state.memtable.is_empty() {
                self.flush_state_locked(&actual_table, state, false)?;
            }

            let seg_id = state.next_seg_id;
            state.next_seg_id = seg_id.saturating_add(1);
            let start_seq = state.next_seq;
            let end_seq = start_seq.saturating_add(row_count as u64);
            state.next_seq = end_seq;
            let table_dir = self.table_dir(&actual_table);
            (
                actual_table,
                state.schema.clone(),
                ci,
                seg_id,
                start_seq,
                end_seq,
                table_dir,
                self.compression_profile(),
            )
        };

        // Phase 2: 100% lock-free streaming zero-AST shredding, parallel column encoding & write!
        fs::create_dir_all(&table_dir)?;
        let target_col = &schema.columns[target_ci];
        let has_master_key = kr.as_ref().is_some_and(|k| k.has_master_key());
        let min_write_seq = start_seq;
        let max_write_seq = end_seq.saturating_sub(1);

        let mut used_col_ids: HashSet<u32> = HashSet::with_capacity(schema.columns.len() + 70);
        used_col_ids.insert(WRITE_SEQ_COL_ID);
        used_col_ids.insert(EXTRA_COL_ID);
        for c in &schema.columns {
            used_col_ids.insert(c.col_id);
        }

        // Pass 1: Sampled schema discovery (exact on <= 16,384 rows, evenly strided on larger batches).
        const SAMPLE_CAP: usize = 16_384;
        let mut stats: HashMap<String, ShredPathStat> = HashMap::new();
        let mut prefix_buf = String::with_capacity(64);
        let mut key_scratch = Vec::with_capacity(64);
        let mut sample_count = 0usize;
        if row_count <= SAMPLE_CAP {
            for &line in lines {
                let mut pos = 0usize;
                skip_ws(line, &mut pos);
                if pos < line.len() && line[pos] == b'{' {
                    prefix_buf.clear();
                    sample_ndjson_obj_stats(
                        line,
                        &mut pos,
                        &mut prefix_buf,
                        &mut key_scratch,
                        0,
                        &mut stats,
                    )?;
                }
                sample_count += 1;
            }
        } else {
            for s_idx in 0..SAMPLE_CAP {
                let idx = (s_idx * row_count) / SAMPLE_CAP;
                let line = lines[idx];
                let mut pos = 0usize;
                skip_ws(line, &mut pos);
                if pos < line.len() && line[pos] == b'{' {
                    prefix_buf.clear();
                    sample_ndjson_obj_stats(
                        line,
                        &mut pos,
                        &mut prefix_buf,
                        &mut key_scratch,
                        0,
                        &mut stats,
                    )?;
                }
                sample_count += 1;
            }
        }

        let mut shred_dir_budget = ctseg_shred_dir_budget_for_schema(&schema);
        let promoted_with_ov = select_promoted_specs(
            stats,
            sample_count,
            target_col.col_id,
            &mut used_col_ids,
            &mut shred_dir_budget,
        );
        let specs: Vec<PromotedSubcolSpec> = promoted_with_ov
            .into_iter()
            .map(|(s, _)| s)
            .collect();
        let trie = ShredTrie::build(&specs);

        // Pass 2: Full streaming zero-AST extraction across ALL `row_count` lines!
        // Note: `overflows` starts all-false and is computed EXACTLY across every single row!
        let mut bufs: Vec<ShredSubcolBuf> = specs
            .iter()
            .map(|s| ShredSubcolBuf::new(s.kind, row_count))
            .collect();
        let mut overflows = vec![false; specs.len()];
        let mut res_bloom = JsonResidualBloom::new_empty();
        let mut residual_raw = Vec::with_capacity(1 + row_count * 12);
        residual_raw.push(COL_ENC_JSON_LINES);
        let mut parent_non_null = 0u32;
        let mut node_seen_gen = vec![0u64; trie.nodes.len()];
        let mut str_scratch = Vec::with_capacity(256);

        for (row_idx, &line) in lines.iter().enumerate() {
            if std::str::from_utf8(line).is_err() {
                return Err(DbError::InvalidArgument(format!(
                    "invalid UTF-8 in NDJSON line at row {row_idx}"
                )));
            }
            let mut pos = 0usize;
            skip_ws(line, &mut pos);
            if pos >= line.len() {
                return Err(DbError::InvalidArgument(format!(
                    "empty NDJSON line at row {row_idx}"
                )));
            }
            match line[pos] {
                b'{' => {
                    parent_non_null += 1;
                    let len_pos = residual_raw.len();
                    residual_raw.extend_from_slice(&0u32.to_le_bytes());
                    let row_gen = (row_idx as u64) + 1;
                    shred_ndjson_obj_streaming(
                        line,
                        &mut pos,
                        &trie,
                        0,
                        FNV_OFFSET_64,
                        0,
                        row_idx,
                        row_gen,
                        false,
                        &mut residual_raw,
                        &mut bufs,
                        &mut overflows,
                        &mut res_bloom,
                        &mut node_seen_gen,
                        &mut key_scratch,
                        &mut str_scratch,
                    )?;
                    skip_ws(line, &mut pos);
                    if pos != line.len() {
                        return Err(DbError::InvalidArgument(format!(
                            "trailing bytes after JSON object at row {row_idx}"
                        )));
                    }
                    let res_len = residual_raw.len() - len_pos - 4;
                    let res_len_u32 = u32::try_from(res_len).map_err(|_| {
                        DbError::InvalidArgument("residual JSON row overflows u32".into())
                    })?;
                    residual_raw[len_pos..len_pos + 4].copy_from_slice(&res_len_u32.to_le_bytes());
                }
                b'n' if line.get(pos..pos + 4) == Some(b"null") => {
                    pos += 4;
                    skip_ws(line, &mut pos);
                    if pos != line.len() {
                        return Err(DbError::InvalidArgument(format!(
                            "trailing bytes after null at row {row_idx}"
                        )));
                    }
                    residual_raw.extend_from_slice(&0u32.to_le_bytes());
                }
                _ => {
                    let (vs, ve) = skip_json_value_and_bloom(
                        line,
                        &mut pos,
                        0,
                        JSON_SHRED_MAX_DEPTH,
                        0,
                        None,
                    )?;
                    skip_ws(line, &mut pos);
                    if pos != line.len() {
                        return Err(DbError::InvalidArgument(format!(
                            "trailing bytes after JSON value at row {row_idx}"
                        )));
                    }
                    parent_non_null += 1;
                    let vlen = u32::try_from(ve - vs).map_err(|_| {
                        DbError::InvalidArgument("JSON value overflows u32".into())
                    })?;
                    residual_raw.extend_from_slice(&vlen.to_le_bytes());
                    residual_raw.extend_from_slice(&line[vs..ve]);
                }
            }
        }

        // Encode `WRITE_SEQ_COL_ID`, parent residual block, any default columns, and all promoted
        // sub-columns in parallel!
        let mut entries: Vec<CtsegColEntry> =
            Vec::with_capacity(schema.columns.len() + specs.len() + 3);
        let mut blocks: Vec<Vec<u8>> = Vec::with_capacity(schema.columns.len() + specs.len() + 3);

        // 1. WRITE_SEQ_COL_ID
        let seqs: Vec<u64> = (start_seq..end_seq).collect();
        let seq_raw = encode_u64_seq_column(&seqs);
        let seq_policy = write_policy_for_col(&schema, WRITE_SEQ_COL_ID, kr.as_ref())?;
        let seq_comp = compress_and_encrypt_ctseg_block(
            &seq_raw,
            &schema.name,
            seg_id,
            WRITE_SEQ_COL_ID,
            &seq_policy,
            kr.as_ref(),
        )?;
        let (seq_comp_len, seq_uncomp_len) =
            checked_ctseg_block_lens("__write_seq", seq_raw.len(), seq_comp.len())?;
        entries.push(CtsegColEntry {
            col_id: WRITE_SEQ_COL_ID,
            col_name: "__write_seq".into(),
            col_type: CustomColType::UInt64,
            long_type_hash: None,
            zone_map: Some(ZoneMapRange::UInt {
                min: min_write_seq,
                max: max_write_seq,
            }),
            temporal_zm_mode: TemporalZmMode::Legacy,
            non_null_count: row_count_u32,
            offset: 0,
            compressed_len: seq_comp_len,
            uncompressed_len: seq_uncomp_len,
            block_crc32c: crc32c(&seq_comp),
        });
        blocks.push(seq_comp);

        // 2. Other declared columns (if table has extra declared columns alongside `data`)
        for (ci, col) in schema.columns.iter().enumerate() {
            if ci == target_ci {
                continue;
            }
            let def = col.materialize_default();
            let vals: Vec<&JsonValue> = vec![&def; row_count];
            let (raw_zm, non_null, raw_zm_mode) = compute_zone_map(&vals, &col.col_type);
            let zone_map = sanitize_zone_map_for_encryption(raw_zm, col, has_master_key);
            let temporal_zm_mode = if zone_map.is_some() {
                raw_zm_mode
            } else {
                TemporalZmMode::Legacy
            };
            let policy = write_policy_for_col(&schema, col.col_id, kr.as_ref())?;
            let preserve_tiled_aead = !matches!(policy, BlockEncPolicy::Plaintext);
            let raw = encode_json_column_with_profile(&vals, profile, preserve_tiled_aead);
            let comp = compress_and_encrypt_ctseg_block(
                &raw,
                &schema.name,
                seg_id,
                col.col_id,
                &policy,
                kr.as_ref(),
            )?;
            let (comp_len, uncomp_len) =
                checked_ctseg_block_lens(&col.name, raw.len(), comp.len())?;
            entries.push(CtsegColEntry {
                col_id: col.col_id,
                col_name: col.name.clone(),
                col_type: col.col_type.clone(),
                long_type_hash: None,
                zone_map,
                temporal_zm_mode,
                non_null_count: non_null,
                offset: 0,
                compressed_len: comp_len,
                uncompressed_len: uncomp_len,
                block_crc32c: crc32c(&comp),
            });
            blocks.push(comp);
        }

        // 3. Parent JSON residual block + promoted typed sub-column blocks encoded in parallel!
        let k = specs.len();
        let total_jobs = 1 + k;
        let residual_mtx = Mutex::new(Some(residual_raw));
        let bufs_mtx: Vec<Mutex<Option<ShredSubcolBuf>>> =
            bufs.into_iter().map(|b| Mutex::new(Some(b))).collect();
        let specs_ref = specs.as_slice();
        let ov_ref = overflows.as_slice();
        let schema_ref = &schema;
        let kr_ref = kr.as_ref();
        let res_mtx_ref = &residual_mtx;
        let bufs_mtx_ref = bufs_mtx.as_slice();

        let encode_job = |job_idx: usize| -> Result<(CtsegColEntry, Vec<u8>)> {
            if job_idx == 0 {
                let raw = res_mtx_ref.lock().unwrap().take().unwrap();
                let policy = write_policy_for_col(schema_ref, target_col.col_id, kr_ref)?;
                let comp = compress_and_encrypt_ctseg_block(
                    &raw,
                    &schema_ref.name,
                    seg_id,
                    target_col.col_id,
                    &policy,
                    kr_ref,
                )?;
                let (comp_len, uncomp_len) =
                    checked_ctseg_block_lens(&target_col.name, raw.len(), comp.len())?;
                Ok((
                    CtsegColEntry {
                        col_id: target_col.col_id,
                        col_name: target_col.name.clone(),
                        col_type: target_col.col_type.clone(),
                        long_type_hash: None,
                        zone_map: None,
                        temporal_zm_mode: TemporalZmMode::Legacy,
                        non_null_count: parent_non_null,
                        offset: 0,
                        compressed_len: comp_len,
                        uncompressed_len: uncomp_len,
                        block_crc32c: crc32c(&comp),
                    },
                    comp,
                ))
            } else {
                let s_idx = job_idx - 1;
                let buf = bufs_mtx_ref[s_idx].lock().unwrap().take().unwrap();
                buf.encode_to_entry(
                    schema_ref,
                    seg_id,
                    target_col,
                    &specs_ref[s_idx],
                    ov_ref[s_idx],
                    row_count,
                    has_master_key,
                    kr_ref,
                    profile,
                )
            }
        };

        if row_count >= 1_024 && total_jobs >= 2 {
            let workers = ct_worker_count().min(total_jobs);
            let results = run_scoped_map(workers, total_jobs, encode_job);
            for item in results {
                let (ent, blk) = item?;
                entries.push(ent);
                blocks.push(blk);
            }
        } else {
            for j in 0..total_jobs {
                let (ent, blk) = encode_job(j)?;
                entries.push(ent);
                blocks.push(blk);
            }
        }

        if !specs.is_empty() {
            let (meta_ent, meta_blk) =
                make_jshred_meta_entry(target_col.col_id, res_bloom, &mut used_col_ids);
            entries.push(meta_ent);
            blocks.push(meta_blk);
        }

        let seg_path = ctseg_path_in(&table_dir, seg_id);
        let meta = write_ctseg_from_encoded_blocks(
            &seg_path,
            &schema,
            seg_id,
            row_count as u64,
            schema.schema_version,
            min_write_seq,
            max_write_seq,
            end_seq,
            entries,
            blocks,
            None,
            Vec::new(),
            Vec::new(),
            kr.as_ref(),
        )?;

        // Phase 3: Briefly re-acquire write lock to register segment & persist manifest!
        let lease = self.tables.lease(&actual_table, false)?;
        let mut guard = lease.edit(&actual_table)?;
        let state = &mut *guard;
        if state.schema.table_uuid != schema.table_uuid || state.schema.schema_version != schema.schema_version {
            remove_ctseg_and_sidecars(&seg_path);
            return Err(DbError::InvalidArgument(format!(
                "schema version changed during NDJSON ingest for '{}'",
                state.schema.name
            )));
        }
        let new_clean_deduped = if state.schema.engine.has_final_merge_semantics() {
            false
        } else {
            state.clean_deduped && state.memtable.is_empty()
        };
        let new_clean_deduped_l2 = if state.schema.engine.has_final_merge_semantics() {
            false
        } else {
            state.clean_deduped_level2 && state.memtable.is_empty()
        };
        let new_flushed_through_seq = if state.memtable.is_empty() {
            state.flushed_through_seq.max(end_seq)
        } else {
            state.flushed_through_seq
        };
        let mut active_seg_ids: Vec<u64> = state.segments.iter().map(|s| s.seg_id).collect();
        active_seg_ids.push(seg_id);
        active_seg_ids.sort_unstable();
        let new_manifest = TableManifest {
            active_seg_ids,
            next_seg_id: state.next_seg_id,
            flushed_through_seq: new_flushed_through_seq,
            clean_deduped: new_clean_deduped,
            clean_deduped_level2: new_clean_deduped_l2,
            applied_raft_indices: state.applied_raft_indices.clone(),
            applied_raft_steps: state.applied_raft_steps.clone(),
            applied_op_ids: state.applied_op_ids_vec(),
            update_seq_ranges: state.update_seq_ranges.clone(),
            update_seq_tracking: true,
            applied_raft_step_seqs: state.applied_raft_step_seqs.clone(),
            temporal_zm_modes: collect_temporal_zm_modes(
                state.segments.iter().chain(std::iter::once(&meta)),
            ),
        };
        if let Err(err) =
            write_table_manifest(&table_dir, &state.schema.name, &new_manifest, kr.as_ref())
        {
            remove_ctseg_and_sidecars(&seg_path);
            return Err(err);
        }
        state.segments.push(meta);
        state.segments.sort_by_key(|s| s.seg_id);
        state.flushed_through_seq = new_flushed_through_seq;
        state.clean_deduped = new_clean_deduped;
        state.clean_deduped_level2 = new_clean_deduped_l2;
        Ok(seg_id)
    }

    /// Resolve a dot-path inside a declared `CustomColType::Json` column across all segments of
    /// `table`.
    ///
    /// Returns `Some(ResolvedJsonSubcol)` iff:
    /// - `memtable` is empty and there is at least one non-empty `.ctseg` segment,
    /// - `parent_col` is a declared unencrypted `JSON` column not subject to partial `CLEAR COLUMN`,
    /// - at least one segment has `(parent_col_id, path)` promoted with `!has_overflow`,
    /// - every non-empty segment EITHER has `(parent_col_id, path)` promoted with `!has_overflow`
    ///   and identical scalar type, OR has a residual Bloom proving 0 occurrences of `path`
    ///   (cleanly materialized as an all-NULL virtual column!).
    pub fn resolve_json_subcol(
        &self,
        table: &str,
        parent_col: &str,
        escaped_path: &str,
    ) -> Option<ResolvedJsonSubcol> {
        if escaped_path.is_empty() || escaped_path.split('.').any(|s| s.is_empty()) {
            return None;
        }
        let state = self.tables.lookup(table, true).ok()??;
        if !state.memtable.is_empty() || state.segments.is_empty() {
            return None;
        }
        let parent_ci = find_schema_col_index(&state.schema, parent_col)?;
        let parent_def = &state.schema.columns[parent_ci];
        if !matches!(unwrap_custom_col_type_ct(&parent_def.col_type), CustomColType::Json)
            || parent_def.encryption.is_some()
        {
            return None;
        }
        if let Some(&cleared_seq) = state.schema.col_cleared_before_seq.get(&parent_def.col_id) {
            for seg in &state.segments {
                if seg.row_count > 0 && cleared_seq > seg.min_write_seq {
                    return None;
                }
            }
        }

        let mut unified_type: Option<CustomColType> = None;
        let mut any_non_empty = false;
        let mut all_non_null = true;
        let lookup_key = (parent_def.col_id, escaped_path.to_string());
        for seg in &state.segments {
            if seg.row_count == 0 {
                continue;
            }
            any_non_empty = true;
            if let Some(meta) = seg.json_subcols.get(&lookup_key) {
                if meta.has_overflow {
                    return None;
                }
                if let Some(ref prev_ty) = unified_type {
                    if *prev_ty != meta.col_type {
                        return None;
                    }
                } else {
                    unified_type = Some(meta.col_type.clone());
                }
                if seg
                    .cols_by_id
                    .get(&meta.sub_col_id)
                    .is_none_or(|e| e.non_null_count as u64 != seg.row_count)
                {
                    all_non_null = false;
                }
            } else {
                // Segment lacks a promoted sub-column for `escaped_path`: only safe to treat as
                // all-NULL if this segment was shredded with a residual Bloom proving 0 residual
                // occurrences of `escaped_path`!
                let bloom = seg.json_residual_blooms.get(&parent_def.col_id)?;
                if bloom.may_contain_path(escaped_path) {
                    return None;
                }
                all_non_null = false;
            }
        }
        if !any_non_empty {
            return None;
        }
        let col_type = unified_type?;
        Some(ResolvedJsonSubcol {
            virtual_col_name: format_virtual_jshred_col(&parent_def.name, escaped_path),
            parent_col: parent_def.name.clone(),
            path: escaped_path.to_string(),
            col_type,
            all_non_null,
        })
    }
}

/// Build an optional virtual-column schema overlay for fast-agg queries referencing one or more
/// promoted JSON sub-columns (`__jshred_path:<parent_col>:<escaped_dot_path>`).
///
/// - Returns `Some((None, col_idx_by_low, access_names))` when NO referenced column is virtual
///   (zero schema clone overhead!).
/// - Returns `Some((Some(overlay_schema), col_idx_by_low, access_names))` when virtual columns
///   resolve cleanly across all non-empty segments (each virtual column is appended to
///   `overlay_schema.columns` with its deterministic `sub_col_id` and unified scalar `col_type`).
/// - Returns `None` if any declared or virtual column cannot be served through the columnar fast
///   path (e.g., memtable non-empty for virtual col, type/overflow conflict, schema evolution,
///   or residual Bloom hit).
#[allow(clippy::type_complexity)]
pub(super) fn resolve_fast_agg_schema_and_cols(
    state: &TableState,
    all_check_names: &[&str],
) -> Option<(
    Option<CustomTableSchema>,
    CtFastHashMap<String, usize>,
    HashSet<String>,
)> {
    let has_virtual = all_check_names
        .iter()
        .any(|n| n.starts_with(VIRTUAL_JSHRED_COL_PREFIX));
    if !has_virtual {
        let mut col_idx_by_low: CtFastHashMap<String, usize> =
            HashMap::with_capacity_and_hasher(all_check_names.len(), CtBuildHasher::default());
        let mut access_names = HashSet::with_capacity(all_check_names.len());
        for &name in all_check_names {
            let col_idx = find_schema_col_index(&state.schema, name)?;
            let col_def = &state.schema.columns[col_idx];
            if let Some(&cleared_seq) = state.schema.col_cleared_before_seq.get(&col_def.col_id) {
                for seg in &state.segments {
                    if seg.row_count > 0 && cleared_seq > seg.min_write_seq {
                        return None;
                    }
                }
                if !state.memtable.is_empty() {
                    return None;
                }
            }
            for seg in &state.segments {
                if seg.row_count == 0 {
                    continue;
                }
                let entry = seg.cols_by_id.get(&col_def.col_id)?;
                if entry.col_type != col_def.col_type {
                    return None;
                }
            }
            col_idx_by_low.insert(name.to_ascii_lowercase(), col_idx);
            access_names.insert(col_def.name.clone());
        }
        return Some((None, col_idx_by_low, access_names));
    }

    if !state.memtable.is_empty() || state.segments.is_empty() {
        return None;
    }

    let mut overlay = state.schema.clone();
    let mut col_idx_by_low: CtFastHashMap<String, usize> =
        HashMap::with_capacity_and_hasher(all_check_names.len(), CtBuildHasher::default());
    let mut access_names = HashSet::with_capacity(all_check_names.len());

    for &name in all_check_names {
        let low = name.to_ascii_lowercase();
        if col_idx_by_low.contains_key(&low) {
            continue;
        }
        if let Some((parent_col, escaped_path)) = parse_virtual_jshred_col(name) {
            let parent_ci = find_schema_col_index(&state.schema, parent_col)?;
            let parent_def = &state.schema.columns[parent_ci];
            if !matches!(unwrap_custom_col_type_ct(&parent_def.col_type), CustomColType::Json)
                || parent_def.encryption.is_some()
            {
                return None;
            }
            if let Some(&cleared_seq) = state.schema.col_cleared_before_seq.get(&parent_def.col_id)
            {
                for seg in &state.segments {
                    if seg.row_count > 0 && cleared_seq > seg.min_write_seq {
                        return None;
                    }
                }
            }
            let lookup_key = (parent_def.col_id, escaped_path.to_string());
            let mut unified_type: Option<CustomColType> = None;
            let mut unified_sub_id: Option<u32> = None;
            for seg in &state.segments {
                if seg.row_count == 0 {
                    continue;
                }
                if let Some(meta) = seg.json_subcols.get(&lookup_key) {
                    if meta.has_overflow {
                        return None;
                    }
                    if let Some(ref prev_ty) = unified_type {
                        if *prev_ty != meta.col_type {
                            return None;
                        }
                    } else {
                        unified_type = Some(meta.col_type.clone());
                    }
                    if let Some(prev_id) = unified_sub_id {
                        if prev_id != meta.sub_col_id {
                            return None;
                        }
                    } else {
                        unified_sub_id = Some(meta.sub_col_id);
                    }
                } else {
                    let bloom = seg.json_residual_blooms.get(&parent_def.col_id)?;
                    if bloom.may_contain_path(escaped_path) {
                        return None;
                    }
                }
            }
            let col_type = unified_type?;
            let sub_col_id = unified_sub_id?;
            let new_idx = overlay.columns.len();
            let mut synth_def = parent_def.clone();
            synth_def.name = name.to_string();
            synth_def.col_type = col_type;
            synth_def.col_id = sub_col_id;
            synth_def.default_value = None;
            synth_def.default_expr = None;
            synth_def.encryption = None;
            synth_def.codec = None;
            synth_def.comment = None;
            synth_def.materialized_expr = None;
            synth_def.alias_expr = None;
            overlay.columns.push(synth_def);
            col_idx_by_low.insert(low, new_idx);
            access_names.insert(parent_def.name.clone());
        } else {
            let col_idx = find_schema_col_index(&state.schema, name)?;
            let col_def = &state.schema.columns[col_idx];
            if let Some(&cleared_seq) = state.schema.col_cleared_before_seq.get(&col_def.col_id) {
                for seg in &state.segments {
                    if seg.row_count > 0 && cleared_seq > seg.min_write_seq {
                        return None;
                    }
                }
            }
            for seg in &state.segments {
                if seg.row_count == 0 {
                    continue;
                }
                let entry = seg.cols_by_id.get(&col_def.col_id)?;
                if entry.col_type != col_def.col_type {
                    return None;
                }
            }
            col_idx_by_low.insert(low, col_idx);
            access_names.insert(col_def.name.clone());
        }
    }
    Some((Some(overlay), col_idx_by_low, access_names))
}

/// Synthesize an all-NULL encoded `.ctseg` column block of `col_type` for `row_count` rows.
/// Used when a sparse segment has 0 occurrences of a promoted JSON sub-column so all multi-seg
/// and single-seg vectorized engines see a standard zero-copy `CtBlockView`!
pub(super) fn synthesize_all_null_ctseg_block(
    col_type: &CustomColType,
    row_count: usize,
) -> Vec<u8> {
    let bm_len = row_count.div_ceil(8);
    let mut null_bm = vec![0xFFu8; bm_len];
    if !null_bm.is_empty() && (row_count & 7) != 0 {
        null_bm[bm_len - 1] = (1u8 << (row_count & 7)) - 1;
    }
    match unwrap_custom_col_type_ct(col_type) {
        CustomColType::Int64 => {
            let mut raw = Vec::with_capacity(1 + bm_len + row_count * 8);
            raw.push(COL_ENC_INT64);
            raw.extend_from_slice(&null_bm);
            raw.resize(1 + bm_len + row_count * 8, 0);
            raw
        }
        CustomColType::Float64 => {
            let mut raw = Vec::with_capacity(1 + bm_len + row_count * 8);
            raw.push(COL_ENC_FLOAT64);
            raw.extend_from_slice(&null_bm);
            raw.resize(1 + bm_len + row_count * 8, 0);
            raw
        }
        CustomColType::Bool => {
            let mut raw = Vec::with_capacity(1 + bm_len * 2);
            raw.push(COL_ENC_BOOL);
            raw.extend_from_slice(&null_bm);
            raw.resize(1 + bm_len * 2, 0);
            raw
        }
        _ => {
            // `COL_ENC_STRING`: tag + all-1s null bitmap (0 string bytes needed!)
            let mut raw = Vec::with_capacity(1 + bm_len);
            raw.push(COL_ENC_STRING);
            raw.extend_from_slice(&null_bm);
            raw
        }
    }
}

#[inline]
pub(super) fn unwrap_custom_col_type_ct(ct: &CustomColType) -> &CustomColType {
    match ct {
        CustomColType::Nullable(inner) | CustomColType::LowCardinality(inner) => {
            unwrap_custom_col_type_ct(inner)
        }
        other => other,
    }
}

#[cfg(test)]
mod shred_budget_tests {
    use super::*;

    #[test]
    fn select_promoted_specs_respects_shared_file_budget() {
        let mut used_ids = HashSet::new();
        let make_stat = |cnt: u32| ShredPathStat {
            int_cnt: cnt,
            ..Default::default()
        };

        // Column 1 has two large keys (60,000 bytes each) and one short key.
        // With a 70,000-byte shared budget, only one large key plus the short key fit.
        let k_big1 = format!("a_{}", "x".repeat(59_998));
        let k_big2 = format!("b_{}", "x".repeat(59_998));
        let mut stats1 = HashMap::new();
        stats1.insert(k_big1.clone(), make_stat(10));
        stats1.insert(k_big2.clone(), make_stat(9));
        stats1.insert("short_1".into(), make_stat(5));

        let mut budget = 70_000usize;
        let sel1 = select_promoted_specs(stats1, 10, 2, &mut used_ids, &mut budget);
        let names1: Vec<&str> = sel1.iter().map(|(s, _)| s.escaped_path.as_str()).collect();
        assert_eq!(names1, vec![k_big1.as_str(), "short_1"]);
        assert!(budget < 10_000);

        // Column 2 shares the remaining budget: its large key is skipped, while its short key
        // still fits and gets promoted.
        let k_big3 = format!("c_{}", "y".repeat(20_000));
        let mut stats2 = HashMap::new();
        stats2.insert(k_big3, make_stat(10));
        stats2.insert("short_2".into(), make_stat(5));

        let sel2 = select_promoted_specs(stats2, 10, 3, &mut used_ids, &mut budget);
        let names2: Vec<&str> = sel2.iter().map(|(s, _)| s.escaped_path.as_str()).collect();
        assert_eq!(names2, vec!["short_2"]);
    }
}
