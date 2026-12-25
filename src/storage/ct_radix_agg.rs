//! Wave 2 Lock-Free Multi-Way L2/L3-Resident Radix Hash Aggregation Primitives.
//!
//! Pure data structures and two-pass lock-free chunk-scatter helpers used by the
//! multi-segment ClickBench / OLAP execution engines in `custom_tables.rs`:
//! - **Radix Engine 1**: 512/1024-way compact 24B-row / 40B-slot pair inline map (`Q30`–`Q32`, `Q40`, `Q41`)
//! - **Radix Engine 2**: Disjoint empty-string fast lane + 512-way radix (`Q16`, `Q18`, `Q14`)
//! - **Radix Engine 3**: Zero-copy 20B-row / 24B-slot pointer radix for strings (`Q33`, `Q34`, `Q12`) + `1-Int` (`Q15`, `Q35`)
//! - **Radix Engine 4**: 256-way lock-free L2-resident `COUNT(DISTINCT)` (`Q04`, `Q05`, `Q08`, `Q09`, `Q10`, `Q13`) + 64-way `(Int, Str)` (`Q11`)

use super::*;
use crate::codec::bp128::Bp128BlockMeta;

#[cfg(test)]
pub(super) static Q16_Q18_LANE0_PIGEONHOLE_HITS: AtomicU64 = AtomicU64::new(0);

#[inline]
pub(super) fn total_active_rows(active_segs: &[&CtsegMeta]) -> u64 {
    active_segs.iter().map(|s| s.row_count).sum()
}

/// Adaptive power-of-two radix fanout (`P`) scaling smoothly from unit tests & 1M datasets
/// (`lo_parts`) up to 100M datasets (`hi_parts`) so Pass-2 hash tables stay L2/L3-resident.
#[inline]
pub(super) fn adaptive_radix_parts(
    total_rows: u64,
    lo_parts: usize,
    mid_parts: usize,
    hi_parts: usize,
) -> usize {
    let p = if total_rows >= 20_000_000 {
        hi_parts
    } else if total_rows >= 2_000_000 {
        mid_parts
    } else {
        lo_parts
    };
    debug_assert!(p.is_power_of_two() && (2..=4096).contains(&p));
    p
}

/// Adaptive per-partition distinct-group estimate from observed Pass-2 `(seen_rows, seen_groups)`
/// ratio, eliminating mid-loop rehashes on high-cardinality queries (`Q32`, `Q33`, `Q18`) while
/// shrinking back to L1/L2 size on low-cardinality skewed queries (`Q30`, `Q31`).
#[inline]
pub(super) fn adaptive_part_est(part_items: usize, seen_rows: u64, seen_groups: u64) -> usize {
    let cap_hi = part_items.clamp(16, 262_144);
    if seen_rows == 0 {
        part_items.clamp(16, 65_536)
    } else {
        let est = ((part_items as u128)
            .saturating_mul((seen_groups as u128).saturating_mul(5))
            / (seen_rows as u128).saturating_mul(4).max(1)) as usize;
        est.clamp(16, cap_hi)
    }
}

/// Right-shift amount to extract the top `log2(parts)` bits of a 64-bit hash, keeping radix
/// partition routing completely orthogonal to the low bits probed by Pass-2 hash tables.
#[inline(always)]
pub(super) fn radix_part_shift(parts: usize) -> u32 {
    debug_assert!(parts.is_power_of_two() && (2..=4096).contains(&parts));
    64 - parts.trailing_zeros()
}

#[inline(always)]
pub(super) fn radix_part_of(h: u64, shift: u32) -> usize {
    (h >> shift) as usize
}

/// Lock-free-Pass-2 partitioned chunk collector for fixed-size `Copy` items.
///
/// Pass-1 workers scatter into small thread-local staging `Vec<T>`s and perform a single pointer
/// push per full chunk (zero hash-table locking!). Pass-2 workers atomically steal partitions
/// `0..P`, take all chunks, probe ONE worker-reused L2/L3-resident hash table, and drop each
/// chunk immediately after scanning it for bounded peak RSS.
pub(super) struct RadixPartChunks<T> {
    parts: Vec<Mutex<Vec<Vec<T>>>>,
    mem: CtAtomicMemGuard,
}

impl<T> RadixPartChunks<T> {
    #[inline]
    pub(super) fn new(num_parts: usize) -> Self {
        let parts = (0..num_parts).map(|_| Mutex::new(Vec::new())).collect();
        Self {
            parts,
            mem: CtAtomicMemGuard::current(),
        }
    }

    #[inline(always)]
    pub(super) fn is_failed(&self) -> bool {
        self.mem.is_failed()
    }

    #[inline]
    pub(super) fn check(&self) -> Result<()> {
        self.mem.check()
    }

    #[inline(always)]
    pub(super) fn push_chunk(&self, p: usize, chunk: Vec<T>) {
        if !chunk.is_empty() {
            let bytes = chunk.capacity().saturating_mul(std::mem::size_of::<T>());
            if !self.mem.reserve_ok(bytes) {
                return;
            }
            self.parts[p].lock().unwrap().push(chunk);
        }
    }

    #[inline]
    pub(super) fn take_part(&self, p: usize) -> Vec<Vec<T>> {
        let chunks = std::mem::take(&mut *self.parts[p].lock().unwrap());
        let bytes: usize = chunks
            .iter()
            .map(|c| c.capacity().saturating_mul(std::mem::size_of::<T>()))
            .sum();
        self.mem.release(bytes);
        chunks
    }
}

pub(super) struct RadixScatterBufs<T> {
    bufs: Vec<Vec<T>>,
    chunk_cap: usize,
    shift: u32,
}

impl<T> RadixScatterBufs<T> {
    /// Lazily allocates each partition's staging buffer on first push so sparse/filtered
    /// queries allocate zero memory for untouched partitions.
    #[inline]
    pub(super) fn new(num_parts: usize, chunk_cap: usize) -> Self {
        let bufs = (0..num_parts).map(|_| Vec::new()).collect();
        Self {
            bufs,
            chunk_cap: chunk_cap.max(16),
            shift: radix_part_shift(num_parts),
        }
    }

    #[inline(always)]
    pub(super) fn push(&mut self, hash: u64, item: T, dst: &RadixPartChunks<T>) {
        if dst.is_failed() {
            return;
        }
        let p = radix_part_of(hash, self.shift);
        let b = &mut self.bufs[p];
        if b.is_empty() {
            b.reserve_exact(self.chunk_cap);
        }
        b.push(item);
        if b.len() >= self.chunk_cap {
            let full = std::mem::take(b);
            dst.push_chunk(p, full);
        }
    }

    /// Flush all partial staging buffers at worker exit, staggering by `wid` to avoid lock convoy
    /// and trimming excess capacity on partial chunks for tight peak RSS.
    pub(super) fn flush_all(&mut self, dst: &RadixPartChunks<T>, wid: usize) {
        if dst.is_failed() {
            return;
        }
        let n = self.bufs.len();
        let mask = n - 1;
        let off = wid.wrapping_mul(7) & mask;
        for k in 0..n {
            let p = (k + off) & mask;
            if !self.bufs[p].is_empty() {
                let mut chunk = std::mem::take(&mut self.bufs[p]);
                if chunk.capacity() > chunk.len().saturating_mul(2) && chunk.capacity() >= 256 {
                    chunk.shrink_to_fit();
                }
                dst.push_chunk(p, chunk);
            }
        }
    }
}

// =============================================================================
// L1-Resident Write-Combining & Pre-Aggregated Radix Primitives (`Q15`, `Q35`, `Q30`)
// =============================================================================

/// 12-byte-per-run split-array chunk for `1-Int + COUNT(*)` radix partitions (`Q15`, `Q35`):
/// stores `(key: i64, cnt: u32)` with zero struct padding!
pub(super) struct IntRunChunk {
    pub(super) keys: Vec<i64>,
    pub(super) cnts: Vec<u32>,
}

impl IntRunChunk {
    #[inline]
    fn new_empty() -> Self {
        Self {
            keys: Vec::new(),
            cnts: Vec::new(),
        }
    }

    #[inline]
    fn with_capacity(cap: usize) -> Self {
        Self {
            keys: Vec::with_capacity(cap),
            cnts: Vec::with_capacity(cap),
        }
    }

    #[inline]
    pub(super) fn len(&self) -> usize {
        self.keys.len()
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

pub(super) struct IntRunPartChunks {
    parts: Vec<Mutex<Vec<IntRunChunk>>>,
}

impl IntRunPartChunks {
    #[inline]
    pub(super) fn new(num_parts: usize) -> Self {
        let parts = (0..num_parts).map(|_| Mutex::new(Vec::new())).collect();
        Self { parts }
    }

    #[inline(always)]
    pub(super) fn push_chunk(&self, p: usize, chunk: IntRunChunk) {
        if !chunk.is_empty() {
            self.parts[p].lock().unwrap().push(chunk);
        }
    }

    #[inline]
    pub(super) fn take_part(&self, p: usize) -> Vec<IntRunChunk> {
        std::mem::take(&mut *self.parts[p].lock().unwrap())
    }
}

const INT_RUN_L1_SLOTS: usize = 512;
const INT_RUN_WC_LINE: usize = 4;

/// Combined 6 KiB L1-resident direct-mapped pre-aggregation cache (`512` slots) + contiguous
/// L1-resident write-combining scatter buffer (`num_parts * 48B`, e.g., `24 KiB` at `P = 512`)
/// for `1-Int + COUNT(*)` (`Q15`, `Q35`). Collapses nearby repeats in L1d and flushes 4-item
/// bursts sequentially to per-partition `IntRunChunk`s with ZERO L1 dTLB thrashing!
pub(super) struct IntRunL1WcScatter {
    l1_keys: Box<[i64; INT_RUN_L1_SLOTS]>,
    l1_cnts: Box<[u32; INT_RUN_L1_SLOTS]>,
    wc_keys: Vec<[i64; INT_RUN_WC_LINE]>,
    wc_cnts: Vec<[u32; INT_RUN_WC_LINE]>,
    wc_len: Vec<u8>,
    staging: Vec<IntRunChunk>,
    chunk_cap: usize,
    shift: u32,
}

impl IntRunL1WcScatter {
    pub(super) fn new(num_parts: usize, chunk_cap: usize) -> Self {
        Self {
            l1_keys: vec![0i64; INT_RUN_L1_SLOTS]
                .into_boxed_slice()
                .try_into()
                .unwrap(),
            l1_cnts: vec![0u32; INT_RUN_L1_SLOTS]
                .into_boxed_slice()
                .try_into()
                .unwrap(),
            wc_keys: vec![[0i64; INT_RUN_WC_LINE]; num_parts],
            wc_cnts: vec![[0u32; INT_RUN_WC_LINE]; num_parts],
            wc_len: vec![0u8; num_parts],
            staging: (0..num_parts).map(|_| IntRunChunk::new_empty()).collect(),
            chunk_cap: chunk_cap.max(64),
            shift: radix_part_shift(num_parts),
        }
    }

    #[inline(always)]
    fn push_wc(&mut self, hash: u64, key: i64, cnt: u32, dst: &IntRunPartChunks) {
        let p = radix_part_of(hash, self.shift);
        let len = self.wc_len[p] as usize;
        self.wc_keys[p][len] = key;
        self.wc_cnts[p][len] = cnt;
        if len + 1 == INT_RUN_WC_LINE {
            self.flush_wc_line(p, dst);
        } else {
            self.wc_len[p] = (len + 1) as u8;
        }
    }

    #[cold]
    fn flush_wc_line(&mut self, p: usize, dst: &IntRunPartChunks) {
        let s = &mut self.staging[p];
        if s.is_empty() {
            s.keys.reserve_exact(self.chunk_cap);
            s.cnts.reserve_exact(self.chunk_cap);
        }
        s.keys.extend_from_slice(&self.wc_keys[p]);
        s.cnts.extend_from_slice(&self.wc_cnts[p]);
        self.wc_len[p] = 0;
        if s.len() >= self.chunk_cap {
            let full = std::mem::replace(s, IntRunChunk::with_capacity(self.chunk_cap));
            dst.push_chunk(p, full);
        }
    }

    #[inline(always)]
    pub(super) fn add_run(&mut self, key: i64, cnt: u32, dst: &IntRunPartChunks) {
        if cnt == 0 {
            return;
        }
        let h = ct_mul_hash_u64(key as u64);
        let slot = (h as usize) & (INT_RUN_L1_SLOTS - 1);
        let cur = self.l1_cnts[slot];
        if cur != 0 {
            if self.l1_keys[slot] == key {
                if let Some(sum) = cur.checked_add(cnt) {
                    self.l1_cnts[slot] = sum;
                    return;
                }
                self.push_wc(h, key, cur, dst);
                self.l1_cnts[slot] = cnt;
                return;
            }
            let old_k = self.l1_keys[slot];
            self.push_wc(ct_mul_hash_u64(old_k as u64), old_k, cur, dst);
        }
        self.l1_keys[slot] = key;
        self.l1_cnts[slot] = cnt;
    }

    #[inline]
    pub(super) fn add_run_u64(&mut self, key: i64, mut cnt: u64, dst: &IntRunPartChunks) {
        while cnt > 0 {
            let chunk = cnt.min(u32::MAX as u64) as u32;
            self.add_run(key, chunk, dst);
            cnt -= chunk as u64;
        }
    }

    pub(super) fn flush_all(&mut self, dst: &IntRunPartChunks, wid: usize) {
        for slot in 0..INT_RUN_L1_SLOTS {
            let c = self.l1_cnts[slot];
            if c != 0 {
                let k = self.l1_keys[slot];
                self.l1_cnts[slot] = 0;
                self.push_wc(ct_mul_hash_u64(k as u64), k, c, dst);
            }
        }
        let n = self.staging.len();
        let mask = n - 1;
        let off = wid.wrapping_mul(7) & mask;
        for k in 0..n {
            let p = (k + off) & mask;
            let rem = self.wc_len[p] as usize;
            if rem > 0 {
                self.staging[p]
                    .keys
                    .extend_from_slice(&self.wc_keys[p][..rem]);
                self.staging[p]
                    .cnts
                    .extend_from_slice(&self.wc_cnts[p][..rem]);
                self.wc_len[p] = 0;
            }
            if !self.staging[p].is_empty() {
                let mut chunk = std::mem::replace(&mut self.staging[p], IntRunChunk::new_empty());
                if chunk.keys.capacity() > chunk.keys.len().saturating_mul(2)
                    && chunk.keys.capacity() >= 256
                {
                    chunk.keys.shrink_to_fit();
                    chunk.cnts.shrink_to_fit();
                }
                dst.push_chunk(p, chunk);
            }
        }
    }
}

const COMPACT_PAIR_WC_LINE: usize = 4; // 4 * 24B = 96B per bucket (24 KiB at P = 256)

/// Contiguous L1-resident write-combining scatterer for 24-byte [`CompactPairRow`]s (`Q30`!),
/// eliminating dTLB thrashing across radix partitions during Pass 1.
pub(super) struct CompactPairWcScatter {
    wc: Vec<[CompactPairRow; COMPACT_PAIR_WC_LINE]>,
    wc_len: Vec<u8>,
    staging: Vec<Vec<CompactPairRow>>,
    chunk_cap: usize,
    shift: u32,
}

impl CompactPairWcScatter {
    pub(super) fn new(num_parts: usize, chunk_cap: usize) -> Self {
        let zero = CompactPairRow {
            k0: 0,
            k1: 0,
            a0: 0,
            a1: 0,
            nulls: 0,
        };
        Self {
            wc: vec![[zero; COMPACT_PAIR_WC_LINE]; num_parts],
            wc_len: vec![0u8; num_parts],
            staging: (0..num_parts).map(|_| Vec::new()).collect(),
            chunk_cap: chunk_cap.max(64),
            shift: radix_part_shift(num_parts),
        }
    }

    #[inline(always)]
    pub(super) fn push(
        &mut self,
        hash: u64,
        row: CompactPairRow,
        dst: &RadixPartChunks<CompactPairRow>,
    ) {
        let p = radix_part_of(hash, self.shift);
        let len = self.wc_len[p] as usize;
        self.wc[p][len] = row;
        if len + 1 == COMPACT_PAIR_WC_LINE {
            self.flush_line(p, dst);
        } else {
            self.wc_len[p] = (len + 1) as u8;
        }
    }

    #[cold]
    fn flush_line(&mut self, p: usize, dst: &RadixPartChunks<CompactPairRow>) {
        let s = &mut self.staging[p];
        if s.is_empty() {
            s.reserve_exact(self.chunk_cap);
        }
        s.extend_from_slice(&self.wc[p]);
        self.wc_len[p] = 0;
        if s.len() >= self.chunk_cap {
            let full = std::mem::replace(s, Vec::with_capacity(self.chunk_cap));
            dst.push_chunk(p, full);
        }
    }

    pub(super) fn flush_all(&mut self, dst: &RadixPartChunks<CompactPairRow>, wid: usize) {
        let n = self.staging.len();
        let mask = n - 1;
        let off = wid.wrapping_mul(7) & mask;
        for k in 0..n {
            let p = (k + off) & mask;
            let rem = self.wc_len[p] as usize;
            if rem > 0 {
                self.staging[p].extend_from_slice(&self.wc[p][..rem]);
                self.wc_len[p] = 0;
            }
            if !self.staging[p].is_empty() {
                let mut chunk = std::mem::take(&mut self.staging[p]);
                if chunk.capacity() > chunk.len().saturating_mul(2) && chunk.capacity() >= 256 {
                    chunk.shrink_to_fit();
                }
                dst.push_chunk(p, chunk);
            }
        }
    }
}

/// Contiguous byte-arena + fixed-size header chunk for variable-length string radix partitions.
pub(super) struct StrPayloadChunk<H> {
    pub(super) bytes: Vec<u8>,
    pub(super) items: Vec<H>,
}

impl<H> StrPayloadChunk<H> {
    #[inline]
    fn new_empty() -> Self {
        Self {
            bytes: Vec::new(),
            items: Vec::new(),
        }
    }
}

pub(super) struct RadixStrChunks<H> {
    parts: Vec<Mutex<Vec<StrPayloadChunk<H>>>>,
    mem: CtAtomicMemGuard,
}

impl<H> RadixStrChunks<H> {
    #[inline]
    pub(super) fn new(num_parts: usize) -> Self {
        let parts = (0..num_parts).map(|_| Mutex::new(Vec::new())).collect();
        Self {
            parts,
            mem: CtAtomicMemGuard::current(),
        }
    }

    #[inline(always)]
    pub(super) fn is_failed(&self) -> bool {
        self.mem.is_failed()
    }

    #[inline(always)]
    pub(super) fn push_chunk(&self, p: usize, chunk: StrPayloadChunk<H>) {
        if !chunk.items.is_empty() {
            let bytes = chunk
                .bytes
                .capacity()
                .saturating_add(chunk.items.capacity().saturating_mul(std::mem::size_of::<H>()));
            if !self.mem.reserve_ok(bytes) {
                return;
            }
            self.parts[p].lock().unwrap().push(chunk);
        }
    }

    #[inline]
    pub(super) fn take_part(&self, p: usize) -> Vec<StrPayloadChunk<H>> {
        let chunks = std::mem::take(&mut *self.parts[p].lock().unwrap());
        let bytes: usize = chunks
            .iter()
            .map(|c| {
                c.bytes
                    .capacity()
                    .saturating_add(c.items.capacity().saturating_mul(std::mem::size_of::<H>()))
            })
            .sum();
        self.mem.release(bytes);
        chunks
    }
}

pub(super) struct RadixStrScatterBufs<H> {
    bufs: Vec<StrPayloadChunk<H>>,
    byte_cap: usize,
    item_cap: usize,
    shift: u32,
}

impl<H> RadixStrScatterBufs<H> {
    #[inline]
    pub(super) fn new(num_parts: usize, byte_cap: usize, item_cap: usize) -> Self {
        let bufs = (0..num_parts)
            .map(|_| StrPayloadChunk::new_empty())
            .collect();
        Self {
            bufs,
            byte_cap: byte_cap.max(4096),
            item_cap: item_cap.max(32),
            shift: radix_part_shift(num_parts),
        }
    }

    /// Push a string slice + header constructed from `(byte_off, byte_len)` into partition routed by
    /// `route_hash`. Returns `false` only if `s.len() >= u32::MAX as usize`.
    #[inline(always)]
    pub(super) fn push<F>(
        &mut self,
        route_hash: u64,
        s: &[u8],
        make_hdr: F,
        dst: &RadixStrChunks<H>,
    ) -> bool
    where
        F: FnOnce(u32, u32) -> H,
    {
        if dst.is_failed() {
            return true;
        }
        if s.len() >= u32::MAX as usize {
            return false;
        }
        let p = radix_part_of(route_hash, self.shift);
        if s.len() >= self.byte_cap {
            if !self.bufs[p].items.is_empty() {
                let prev = std::mem::replace(&mut self.bufs[p], StrPayloadChunk::new_empty());
                dst.push_chunk(p, prev);
            }
            let chunk = StrPayloadChunk {
                bytes: s.to_vec(),
                items: vec![make_hdr(0, s.len() as u32)],
            };
            dst.push_chunk(p, chunk);
            return true;
        }
        let b = &mut self.bufs[p];
        if !b.items.is_empty()
            && (b.bytes.len().saturating_add(s.len()) > self.byte_cap
                || b.items.len() >= self.item_cap)
        {
            let full = std::mem::replace(b, StrPayloadChunk::new_empty());
            dst.push_chunk(p, full);
        }
        let b = &mut self.bufs[p];
        if b.items.is_empty() {
            b.bytes.reserve(self.byte_cap.min(16_384).max(s.len()));
            b.items.reserve(self.item_cap.min(512));
        }
        let off = b.bytes.len() as u32;
        b.bytes.extend_from_slice(s);
        b.items.push(make_hdr(off, s.len() as u32));
        if b.bytes.len() >= self.byte_cap || b.items.len() >= self.item_cap {
            let full = std::mem::replace(b, StrPayloadChunk::new_empty());
            dst.push_chunk(p, full);
        }
        true
    }

    pub(super) fn flush_all(&mut self, dst: &RadixStrChunks<H>, wid: usize) {
        if dst.is_failed() {
            return;
        }
        let n = self.bufs.len();
        let mask = n - 1;
        let off = wid.wrapping_mul(7) & mask;
        for k in 0..n {
            let p = (k + off) & mask;
            if !self.bufs[p].items.is_empty() {
                let mut chunk = std::mem::replace(&mut self.bufs[p], StrPayloadChunk::new_empty());
                if chunk.bytes.capacity() > chunk.bytes.len().saturating_mul(2)
                    && chunk.bytes.capacity() >= 4096
                {
                    chunk.bytes.shrink_to_fit();
                }
                if chunk.items.capacity() > chunk.items.len().saturating_mul(2)
                    && chunk.items.capacity() >= 128
                {
                    chunk.items.shrink_to_fit();
                }
                dst.push_chunk(p, chunk);
            }
        }
    }
}

// =============================================================================
// L1 Exact Pre-Dedup Filters for COUNT(DISTINCT) (Q04, Q08, Q09, Q13)
// =============================================================================

/// Zero-false-positive 1-slot RLE + 4,096-entry L1 direct-mapped exact pre-dedup filter for
/// `i64` values (32.5 KiB total: `[i64; 4096]` + `[u64; 64]` occupancy bitmap).
///
/// Guarantees ZERO false positives: a value is skipped ONLY when it matches `last_v` or the exact
/// occupied entry at `hash & 4095`. Hash collisions overwrite the slot and emit downstream (at
/// worst a harmless duplicate that Pass 2 deduplicates), NEVER dropping a distinct value!
pub(super) struct L1I64PreDedup {
    has_last: bool,
    last_v: i64,
    occ: [u64; 64],
    vals: Box<[i64; 4096]>,
}

impl L1I64PreDedup {
    #[inline]
    pub(super) fn new() -> Self {
        let vals: Box<[i64; 4096]> = vec![0i64; 4096]
            .into_boxed_slice()
            .try_into()
            .unwrap();
        Self {
            has_last: false,
            last_v: 0,
            occ: [0u64; 64],
            vals,
        }
    }

    /// Returns `None` iff `v` was provably already emitted earlier in this worker; otherwise
    /// records `v` and returns `Some(ct_mul_hash_u64(v as u64))` for radix scatter.
    #[inline(always)]
    pub(super) fn check_insert(&mut self, v: i64) -> Option<u64> {
        if self.has_last && self.last_v == v {
            return None;
        }
        self.has_last = true;
        self.last_v = v;
        self.check_insert_no_rle(v)
    }

    /// Direct L1 4096-slot pre-dedup probe for callers that already performed a register-level
    /// consecutive-row duplicate skip (`if v == prev_val { continue; }`).
    #[inline(always)]
    pub(super) fn check_insert_no_rle(&mut self, v: i64) -> Option<u64> {
        let h = ct_mul_hash_u64(v as u64);
        let idx = (h as usize) & 4095;
        let word = idx >> 6;
        let bit = 1u64 << (idx & 63);
        if (self.occ[word] & bit) != 0 && self.vals[idx] == v {
            return None;
        }
        self.occ[word] |= bit;
        self.vals[idx] = v;
        Some(h)
    }
}

/// Zero-false-positive 1-slot RLE + 4,096-entry L1 direct-mapped exact pre-dedup filter for
/// `(i64, i64)` pairs (64.5 KiB total: `[(i64, i64); 4096]` + `[u64; 64]` occupancy bitmap).
pub(super) struct L1PairPreDedup {
    has_last: bool,
    last_k: i64,
    last_u: i64,
    occ: [u64; 64],
    vals: Box<[(i64, i64); 4096]>,
}

impl L1PairPreDedup {
    #[inline]
    pub(super) fn new() -> Self {
        let vals: Box<[(i64, i64); 4096]> = vec![(0i64, 0i64); 4096]
            .into_boxed_slice()
            .try_into()
            .unwrap();
        Self {
            has_last: false,
            last_k: 0,
            last_u: 0,
            occ: [0u64; 64],
            vals,
        }
    }

    /// Returns `None` iff `(k, u)` was provably already emitted earlier in this worker; otherwise
    /// records `(k, u)` and returns `Some(FlatPairSet::hash_pair(k, u))` for radix scatter.
    #[inline(always)]
    pub(super) fn check_insert(&mut self, k: i64, u: i64) -> Option<u64> {
        if self.has_last && self.last_k == k && self.last_u == u {
            return None;
        }
        self.has_last = true;
        self.last_k = k;
        self.last_u = u;
        self.check_insert_no_rle(k, u)
    }

    /// Identical to [`Self::check_insert`], skipping the redundant 1-slot RLE memory check/store
    /// when the caller already tracks `(prev_g, prev_u)` directly in CPU registers.
    #[inline(always)]
    pub(super) fn check_insert_no_rle(&mut self, k: i64, u: i64) -> Option<u64> {
        let h = FlatPairSet::hash_pair(k, u);
        let idx = (h as usize) & 4095;
        let word = idx >> 6;
        let bit = 1u64 << (idx & 63);
        if (self.occ[word] & bit) != 0 && self.vals[idx] == (k, u) {
            return None;
        }
        self.occ[word] |= bit;
        self.vals[idx] = (k, u);
        Some(h)
    }
}

/// Zero-false-positive 1-slot RLE + 4,096-entry L1 direct-mapped exact pre-dedup filter for
/// per-segment `(dict_code: u32, uid: i64)` pairs (48.5 KiB total, O(1) 512-byte `reset()`!).
pub(super) struct L1CodeUidPreDedup {
    has_last: bool,
    last_code: u32,
    last_uid: i64,
    occ: [u64; 64],
    codes: Box<[u32; 4096]>,
    uids: Box<[i64; 4096]>,
}

impl L1CodeUidPreDedup {
    #[inline]
    pub(super) fn new() -> Self {
        let codes: Box<[u32; 4096]> = vec![0u32; 4096]
            .into_boxed_slice()
            .try_into()
            .unwrap();
        let uids: Box<[i64; 4096]> = vec![0i64; 4096]
            .into_boxed_slice()
            .try_into()
            .unwrap();
        Self {
            has_last: false,
            last_code: 0,
            last_uid: 0,
            occ: [0u64; 64],
            codes,
            uids,
        }
    }

    #[inline]
    pub(super) fn reset(&mut self) {
        self.has_last = false;
        self.occ = [0u64; 64];
    }

    /// Returns `false` iff `(code, uid)` was provably already seen in the current segment;
    /// otherwise records `(code, uid)` and returns `true`.
    #[inline(always)]
    pub(super) fn check_insert(&mut self, code: u32, uid: i64) -> bool {
        if self.has_last && self.last_code == code && self.last_uid == uid {
            return false;
        }
        self.has_last = true;
        self.last_code = code;
        self.last_uid = uid;
        let idx = (FlatPairSet::hash_pair(code as i64, uid) as usize) & 4095;
        let word = idx >> 6;
        let bit = 1u64 << (idx & 63);
        if (self.occ[word] & bit) != 0 && self.codes[idx] == code && self.uids[idx] == uid {
            return false;
        }
        self.occ[word] |= bit;
        self.codes[idx] = code;
        self.uids[idx] = uid;
        true
    }
}

// =============================================================================
// Radix Engine 1: Compact 24B-Row / 40B-Slot Pair Inline Map (Q30, Q31, Q32, Q41)
// =============================================================================

/// Exact 24-byte scatter tuple for `(k0: i64, k1: i32)` + up to 2 `i32` agg payloads + null mask.
/// - `nulls` bit 0: `k0` is NULL (`k0` canonicalized to `0`)
/// - `nulls` bit 1: `k1` is NULL (`k1` canonicalized to `0`)
/// - `nulls` bit 2: non-CountStar agg slot 0 is NULL
/// - `nulls` bit 3: non-CountStar agg slot 1 is NULL
#[derive(Clone, Copy)]
pub(super) struct CompactPairRow {
    pub(super) k0: i64,
    pub(super) k1: i32,
    pub(super) a0: i32,
    pub(super) a1: i32,
    pub(super) nulls: u32,
}
const _: () = assert!(std::mem::size_of::<CompactPairRow>() == 24);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CompactAggRole {
    CountStar,
    Slot0Count,
    Slot0SumAvg,
    Slot1Count,
    Slot1SumAvg,
}

#[derive(Clone, Copy)]
pub(super) struct CompactPairAggPlan {
    pub(super) n_aggs: usize,
    pub(super) roles: [CompactAggRole; 3],
    pub(super) s0_agg_idx: Option<usize>,
    pub(super) s1_agg_idx: Option<usize>,
    pub(super) s0_has_sum: bool,
    pub(super) s1_has_sum: bool,
}

impl CompactPairAggPlan {
    /// Build a compact plan when `1 <= n_aggs <= 3`, every agg is `CountStar|CountCol|SumInt|AvgInt`,
    /// at most 2 aggs are non-`CountStar`, and every `SumInt|AvgInt` column fits in `i32`.
    pub(super) fn try_build(
        aggs: &[CustomFastAgg],
        final_inline_kinds: &[InlineAggKind],
        schema: &CustomTableSchema,
        col_idx_by_low: &CtFastHashMap<String, usize>,
        active_segs: &[&CtsegMeta],
        total_rows: u64,
    ) -> Option<Self> {
        // Guarantee 30-bit row_cnt (< 1_073_741_824) and exact i64 SUM(i32) (1e9 * 2.15e9 < 9.22e18).
        if total_rows > 1_000_000_000 || final_inline_kinds.is_empty() || final_inline_kinds.len() > 3
        {
            return None;
        }
        let mut roles = [CompactAggRole::CountStar; 3];
        let mut s0_agg_idx = None;
        let mut s1_agg_idx = None;
        let mut s0_has_sum = false;
        let mut s1_has_sum = false;
        let mut non_star = 0usize;

        for (ai, (&kind, spec)) in final_inline_kinds.iter().zip(aggs.iter()).enumerate() {
            match kind {
                InlineAggKind::CountStar => {
                    roles[ai] = CompactAggRole::CountStar;
                }
                InlineAggKind::CountCol(_) => {
                    if non_star == 0 {
                        roles[ai] = CompactAggRole::Slot0Count;
                        s0_agg_idx = Some(ai);
                    } else if non_star == 1 {
                        roles[ai] = CompactAggRole::Slot1Count;
                        s1_agg_idx = Some(ai);
                    } else {
                        return None;
                    }
                    non_star += 1;
                }
                InlineAggKind::SumInt(_) | InlineAggKind::AvgInt(_) => {
                    let col_name = spec.column_name()?;
                    let ci = *col_idx_by_low.get(&col_name.to_ascii_lowercase())?;
                    if !col_guaranteed_fits_i32(active_segs, schema, ci) {
                        return None;
                    }
                    if non_star == 0 {
                        roles[ai] = CompactAggRole::Slot0SumAvg;
                        s0_agg_idx = Some(ai);
                        s0_has_sum = true;
                    } else if non_star == 1 {
                        roles[ai] = CompactAggRole::Slot1SumAvg;
                        s1_agg_idx = Some(ai);
                        s1_has_sum = true;
                    } else {
                        return None;
                    }
                    non_star += 1;
                }
                _ => return None,
            }
        }
        Some(Self {
            n_aggs: final_inline_kinds.len(),
            roles,
            s0_agg_idx,
            s1_agg_idx,
            s0_has_sum,
            s1_has_sum,
        })
    }
}

/// Returns `true` iff column `col_idx` is declared as a non-temporal integer type (`Int8..Int64`
/// or `UInt8..UInt64`, optionally wrapped in `Nullable`/`LowCardinality`) AND every active
/// segment's zone map confirms all non-null values lie in `i32::MIN..=i32::MAX`.
///
/// Strict safety: if ANY active segment with non-null rows lacks an integer zone map (e.g. TDE
/// encrypted column) or exceeds `i32::MIN..=i32::MAX`, this returns `false` and the engine falls
/// back to Tier 2 (`i64`).
#[inline]
pub(super) fn col_guaranteed_fits_i32(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    col_idx: usize,
) -> bool {
    if !is_declared_i32_narrowable_int(&schema.columns[col_idx].col_type) {
        return false;
    }
    let cid = schema.columns[col_idx].col_id;
    for seg in active_segs {
        if seg.row_count == 0 {
            continue;
        }
        let Some(ent) = seg.cols_by_id.get(&cid) else {
            return false;
        };
        if ent.non_null_count == 0 {
            continue;
        }
        match ent.zone_map.as_ref() {
            Some(ZoneMapRange::Int { min, max }) => {
                if *min < i32::MIN as i64 || *max > i32::MAX as i64 {
                    return false;
                }
            }
            Some(ZoneMapRange::UInt { max, .. }) => {
                if *max > i32::MAX as u64 {
                    return false;
                }
            }
            // No zone map (e.g. encrypted column) or non-integer zone map: decline compact i32
            // narrowing for 100% safety.
            _ => return false,
        }
    }
    true
}

#[inline]
pub(super) fn is_declared_i32_narrowable_int(ct: &CustomColType) -> bool {
    match ct {
        CustomColType::Nullable(inner) | CustomColType::LowCardinality(inner) => {
            is_declared_i32_narrowable_int(inner)
        }
        CustomColType::Int8
        | CustomColType::Int16
        | CustomColType::Int32
        | CustomColType::Int64
        | CustomColType::UInt8
        | CustomColType::UInt16
        | CustomColType::UInt32
        | CustomColType::UInt64 => true,
        _ => false,
    }
}

/// Exact 40-byte inline open-addressed hash table slot for `(k0: i64, k1: i32)` + up to 3 inline
/// numeric aggregates (at most 2 non-`CountStar`).
/// - `meta == 0` is the empty sentinel.
/// - Bits `0..30` of `meta`: group row count (`1..=1_073_741_823`).
/// - Bit 30: `k0` is NULL; Bit 31: `k1` is NULL.
#[derive(Clone, Copy)]
pub(super) struct CompactPairSlot {
    pub(super) k0: i64,
    pub(super) sum0: i64,
    pub(super) sum1: i64,
    pub(super) k1: i32,
    pub(super) meta: u32,
    pub(super) cnt0: u32,
    pub(super) cnt1: u32,
}
const _: () = assert!(std::mem::size_of::<CompactPairSlot>() == 40);

impl CompactPairSlot {
    const EMPTY: Self = Self {
        k0: 0,
        sum0: 0,
        sum1: 0,
        k1: 0,
        meta: 0,
        cnt0: 0,
        cnt1: 0,
    };
    const NULL_MASK: u32 = 0xC000_0000;
    const CNT_MASK: u32 = 0x3FFF_FFFF;

    #[inline(always)]
    pub(super) fn row_cnt(self) -> u32 {
        self.meta & Self::CNT_MASK
    }

    #[inline(always)]
    pub(super) fn key_nulls_u8(self) -> u8 {
        (self.meta >> 30) as u8
    }

    #[inline(always)]
    pub(super) fn to_packed_key(self) -> PackedPairKey {
        PackedPairKey {
            k0: self.k0,
            k1: self.k1 as i64,
            nulls: self.key_nulls_u8(),
        }
    }

    #[inline(always)]
    pub(super) fn to_inline_accs(self, plan: &CompactPairAggPlan) -> [InlineNumAcc; 3] {
        let mut out = [InlineNumAcc::ZERO; 3];
        let rcnt = self.row_cnt() as u64;
        for (dst, &role) in out.iter_mut().zip(plan.roles.iter()).take(plan.n_aggs) {
            *dst = match role {
                CompactAggRole::CountStar => InlineNumAcc {
                    int_sum: 0,
                    flt_sum: 0.0,
                    count_flags: rcnt,
                },
                CompactAggRole::Slot0Count => InlineNumAcc {
                    int_sum: 0,
                    flt_sum: 0.0,
                    count_flags: self.cnt0 as u64,
                },
                CompactAggRole::Slot0SumAvg => InlineNumAcc {
                    int_sum: self.sum0 as i128,
                    flt_sum: 0.0,
                    count_flags: self.cnt0 as u64,
                },
                CompactAggRole::Slot1Count => InlineNumAcc {
                    int_sum: 0,
                    flt_sum: 0.0,
                    count_flags: self.cnt1 as u64,
                },
                CompactAggRole::Slot1SumAvg => InlineNumAcc {
                    int_sum: self.sum1 as i128,
                    flt_sum: 0.0,
                    count_flags: self.cnt1 as u64,
                },
            };
        }
        out
    }
}

pub(super) struct CompactPairMap {
    pub(super) slots: Vec<CompactPairSlot>,
    mask: usize,
    pub(super) len: usize,
}

impl CompactPairMap {
    #[inline]
    pub(super) fn with_capacity(expected: usize) -> Self {
        let cap = expected.saturating_mul(2).max(16).next_power_of_two();
        Self {
            slots: vec![CompactPairSlot::EMPTY; cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub(super) fn capacity(&self) -> usize {
        self.slots.len()
    }

    #[inline]
    #[allow(dead_code)]
    pub(super) fn clear_and_reserve(&mut self, expected: usize) {
        let needed = expected.saturating_mul(2).max(16).next_power_of_two();
        if needed > self.slots.len() {
            self.slots = vec![CompactPairSlot::EMPTY; needed];
            self.mask = needed - 1;
            self.len = 0;
        } else {
            self.clear();
        }
    }

    #[inline(always)]
    pub(super) fn hash_k(k0: i64, k1: i32, key_nulls: u8) -> u64 {
        FlatPairArenaMap::hash_pk(PackedPairKey {
            k0,
            k1: k1 as i64,
            nulls: key_nulls,
        })
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill(CompactPairSlot::EMPTY);
            self.len = 0;
        }
    }

    #[inline]
    pub(super) fn reset_for_est(&mut self, est: usize) {
        let want_cap = (est.saturating_mul(3) / 2 + 2).max(16).next_power_of_two();
        if want_cap > self.slots.len()
            || (self.slots.len() > 8192 && self.slots.len() > want_cap.saturating_mul(4))
        {
            self.slots = vec![CompactPairSlot::EMPTY; want_cap];
            self.mask = want_cap - 1;
            self.len = 0;
        } else {
            self.clear();
        }
    }

    #[inline(always)]
    pub(super) fn add_row(&mut self, r: CompactPairRow, plan: &CompactPairAggPlan) {
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let key_nulls = (r.nulls & 3) as u8;
        let null_hi = (key_nulls as u32) << 30;
        let mut idx = (Self::hash_k(r.k0, r.k1, key_nulls) as usize) & self.mask;
        loop {
            let s = &mut self.slots[idx];
            if s.meta == 0 {
                s.k0 = r.k0;
                s.k1 = r.k1;
                s.meta = null_hi | 1;
                if plan.s0_agg_idx.is_some() && (r.nulls & (1 << 2)) == 0 {
                    s.cnt0 = 1;
                    s.sum0 = if plan.s0_has_sum { r.a0 as i64 } else { 0 };
                } else {
                    s.cnt0 = 0;
                    s.sum0 = 0;
                }
                if plan.s1_agg_idx.is_some() && (r.nulls & (1 << 3)) == 0 {
                    s.cnt1 = 1;
                    s.sum1 = if plan.s1_has_sum { r.a1 as i64 } else { 0 };
                } else {
                    s.cnt1 = 0;
                    s.sum1 = 0;
                }
                self.len += 1;
                return;
            }
            if s.k0 == r.k0 && s.k1 == r.k1 && (s.meta & CompactPairSlot::NULL_MASK) == null_hi {
                s.meta += 1;
                if plan.s0_agg_idx.is_some() && (r.nulls & (1 << 2)) == 0 {
                    s.cnt0 += 1;
                    if plan.s0_has_sum {
                        s.sum0 += r.a0 as i64;
                    }
                }
                if plan.s1_agg_idx.is_some() && (r.nulls & (1 << 3)) == 0 {
                    s.cnt1 += 1;
                    if plan.s1_has_sum {
                        s.sum1 += r.a1 as i64;
                    }
                }
                return;
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![CompactPairSlot::EMPTY; new_cap];
        for &s in &self.slots {
            if s.meta != 0 {
                let mut idx = (Self::hash_k(s.k0, s.k1, s.key_nulls_u8()) as usize) & new_mask;
                while new_slots[idx].meta != 0 {
                    idx = (idx + 1) & new_mask;
                }
                new_slots[idx] = s;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    #[inline]
    pub(super) fn iter_slots(&self) -> impl Iterator<Item = CompactPairSlot> + '_ {
        self.slots.iter().copied().filter(|s| s.meta != 0)
    }

    #[inline(always)]
    pub(super) fn merge_slot(&mut self, src: CompactPairSlot, plan: &CompactPairAggPlan) {
        if src.meta == 0 {
            return;
        }
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let key_nulls = src.key_nulls_u8();
        let null_hi = src.meta & CompactPairSlot::NULL_MASK;
        let src_cnt = src.row_cnt();
        let mut idx = (Self::hash_k(src.k0, src.k1, key_nulls) as usize) & self.mask;
        loop {
            let s = &mut self.slots[idx];
            if s.meta == 0 {
                *s = src;
                self.len += 1;
                return;
            }
            if s.k0 == src.k0 && s.k1 == src.k1 && (s.meta & CompactPairSlot::NULL_MASK) == null_hi
            {
                s.meta = null_hi | (s.row_cnt().saturating_add(src_cnt) & CompactPairSlot::CNT_MASK);
                if plan.s0_agg_idx.is_some() {
                    s.cnt0 = s.cnt0.saturating_add(src.cnt0);
                    if plan.s0_has_sum {
                        s.sum0 += src.sum0;
                    }
                }
                if plan.s1_agg_idx.is_some() {
                    s.cnt1 = s.cnt1.saturating_add(src.cnt1);
                    if plan.s1_has_sum {
                        s.sum1 += src.sum1;
                    }
                }
                return;
            }
            idx = (idx + 1) & self.mask;
        }
    }
}

// =============================================================================
// Radix Engine 2: Disjoint Empty-String Fast Lane Pair Count Maps (Q16, Q18, Q14)
// =============================================================================

/// Exact 16-byte run-length-coalesced scatter row for Lane 0 (`s == ""`) when `n_ints == 1` (`Q16`).
#[derive(Clone, Copy, Debug)]
pub(super) struct EmptyStrSingleRow {
    pub(super) k0: i64,
    pub(super) count: u64,
}
const _: () = assert!(std::mem::size_of::<EmptyStrSingleRow>() == 16);

/// Exact 16-byte run-length-coalesced scatter row for Lane 0 (`s == ""`) when `n_ints == 2` and
/// `k1` fits in `i32` (e.g. `Q18`: `(UserID: i64, EXTRACT(MINUTE FROM EventTime): 0..=59, "")`).
/// - Bits `30..32` of `meta`: key null mask (bit 30 = `k0` NULL, bit 31 = `k1` NULL).
/// - Bits `0..30` of `meta`: coalesced run count (`1..=0x3FFF_FFFF`).
#[derive(Clone, Copy, Debug)]
pub(super) struct EmptyStrPairRow {
    pub(super) k0: i64,
    pub(super) k1: i32,
    pub(super) meta: u32,
}
const _: () = assert!(std::mem::size_of::<EmptyStrPairRow>() == 16);

impl EmptyStrPairRow {
    pub(super) const MAX_RUN_CNT: u32 = 0x3FFF_FFFF;

    #[inline(always)]
    pub(super) fn new(k0: i64, k1: i32, nulls: u8, count: u32) -> Self {
        debug_assert!((1..=Self::MAX_RUN_CNT).contains(&count));
        Self {
            k0,
            k1,
            meta: (((nulls & 3) as u32) << 30) | (count & Self::MAX_RUN_CNT),
        }
    }

    #[inline(always)]
    pub(super) fn nulls(self) -> u32 {
        self.meta >> 30
    }

    #[inline(always)]
    pub(super) fn count(self) -> u32 {
        self.meta & Self::MAX_RUN_CNT
    }
}

/// Weighted scatter row for Lane 0 (`s == ""`) when `n_ints == 2` and `k1` is full `i64`.
#[derive(Clone, Copy)]
pub(super) struct EmptyStrWidePairRow {
    pub(super) pk: PackedPairKey,
    pub(super) count: u64,
}

#[derive(Clone, Copy)]
pub(super) struct CompactPairCountSlot {
    pub(super) k0: i64,
    pub(super) count: u64, // 0 == empty
    pub(super) k1: i32,
    pub(super) nulls: u32,
}
const _: () = assert!(std::mem::size_of::<CompactPairCountSlot>() == 24);

pub(super) struct FlatCompactPairCountMap {
    slots: Vec<CompactPairCountSlot>,
    mask: usize,
    pub(super) len: usize,
}

impl FlatCompactPairCountMap {
    const EMPTY: CompactPairCountSlot = CompactPairCountSlot {
        k0: 0,
        count: 0,
        k1: 0,
        nulls: 0,
    };

    #[inline]
    pub(super) fn with_capacity(expected: usize) -> Self {
        let cap = expected.saturating_mul(2).max(16).next_power_of_two();
        Self {
            slots: vec![Self::EMPTY; cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub(super) fn capacity(&self) -> usize {
        self.slots.len()
    }

    #[inline]
    #[allow(dead_code)]
    pub(super) fn clear_and_reserve(&mut self, expected: usize) {
        let needed = expected.saturating_mul(2).max(16).next_power_of_two();
        if needed > self.slots.len() {
            self.slots = vec![Self::EMPTY; needed];
            self.mask = needed - 1;
            self.len = 0;
        } else {
            self.clear();
        }
    }

    #[inline(always)]
    pub(super) fn hash_row(r: EmptyStrPairRow) -> u64 {
        CompactPairMap::hash_k(r.k0, r.k1, r.nulls() as u8)
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill(Self::EMPTY);
            self.len = 0;
        }
    }

    #[inline]
    pub(super) fn reset_for_est(&mut self, est: usize) {
        let want_cap = (est.saturating_mul(3) / 2 + 2).max(16).next_power_of_two();
        if want_cap > self.slots.len()
            || (self.slots.len() > 8192 && self.slots.len() > want_cap.saturating_mul(4))
        {
            self.slots = vec![Self::EMPTY; want_cap];
            self.mask = want_cap - 1;
            self.len = 0;
        } else {
            self.clear();
        }
    }

    #[inline(always)]
    pub(super) fn add_weighted(&mut self, k0: i64, k1: i32, nulls: u32, cnt: u64) {
        let h = CompactPairMap::hash_k(k0, k1, nulls as u8);
        self.add_weighted_with_hash(k0, k1, nulls, cnt, h);
    }

    #[inline(always)]
    pub(super) fn add_weighted_with_hash(
        &mut self,
        k0: i64,
        k1: i32,
        nulls: u32,
        cnt: u64,
        hash: u64,
    ) {
        if cnt == 0 {
            return;
        }
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let mut idx = (hash as usize) & self.mask;
        loop {
            let s = &mut self.slots[idx];
            if s.count == 0 {
                s.k0 = k0;
                s.k1 = k1;
                s.nulls = nulls;
                s.count = cnt;
                self.len += 1;
                return;
            }
            if s.k0 == k0 && s.k1 == k1 && s.nulls == nulls {
                s.count += cnt;
                return;
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[inline(always)]
    pub(super) fn add_row(&mut self, r: EmptyStrPairRow) {
        self.add_weighted(r.k0, r.k1, r.nulls(), r.count() as u64);
    }

    #[inline(always)]
    #[allow(dead_code)]
    pub(super) fn add_row_with_hash(&mut self, r: EmptyStrPairRow, hash: u64) {
        self.add_weighted_with_hash(r.k0, r.k1, r.nulls(), r.count() as u64, hash);
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![Self::EMPTY; new_cap];
        for &s in &self.slots {
            if s.count != 0 {
                let mut idx =
                    (CompactPairMap::hash_k(s.k0, s.k1, s.nulls as u8) as usize) & new_mask;
                while new_slots[idx].count != 0 {
                    idx = (idx + 1) & new_mask;
                }
                new_slots[idx] = s;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    #[inline]
    pub(super) fn iter(&self) -> impl Iterator<Item = CompactPairCountSlot> + '_ {
        self.slots.iter().copied().filter(|s| s.count != 0)
    }
}

/// Wide `(i64, i64, nulls) -> u64` frequency table for Lane 0 (`s == ""`) when `k1` is full `i64`.
#[derive(Clone, Copy)]
pub(super) struct WidePairCountSlot {
    pub(super) pk: PackedPairKey,
    pub(super) count: u64, // 0 == empty
}

pub(super) struct FlatWidePairCountMap {
    slots: Vec<WidePairCountSlot>,
    mask: usize,
    pub(super) len: usize,
}

impl FlatWidePairCountMap {
    const EMPTY: WidePairCountSlot = WidePairCountSlot {
        pk: PackedPairKey {
            k0: 0,
            k1: 0,
            nulls: 0,
        },
        count: 0,
    };

    #[inline]
    pub(super) fn with_capacity(est: usize) -> Self {
        let cap = est.saturating_mul(2).max(16).next_power_of_two();
        Self {
            slots: vec![Self::EMPTY; cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill(Self::EMPTY);
            self.len = 0;
        }
    }

    #[inline]
    pub(super) fn reset_for_est(&mut self, est: usize) {
        let want_cap = (est.saturating_mul(3) / 2 + 2).max(16).next_power_of_two();
        if want_cap > self.slots.len()
            || (self.slots.len() > 8192 && self.slots.len() > want_cap.saturating_mul(4))
        {
            self.slots = vec![Self::EMPTY; want_cap];
            self.mask = want_cap - 1;
            self.len = 0;
        } else {
            self.clear();
        }
    }

    #[inline(always)]
    pub(super) fn add_weighted(&mut self, pk: PackedPairKey, cnt: u64) {
        let h = FlatPairArenaMap::hash_pk(pk);
        self.add_weighted_with_hash(pk, cnt, h);
    }

    #[inline(always)]
    pub(super) fn add_weighted_with_hash(&mut self, pk: PackedPairKey, cnt: u64, hash: u64) {
        if cnt == 0 {
            return;
        }
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let mut idx = (hash as usize) & self.mask;
        loop {
            let s = &mut self.slots[idx];
            if s.count == 0 {
                s.pk = pk;
                s.count = cnt;
                self.len += 1;
                return;
            }
            if s.pk == pk {
                s.count += cnt;
                return;
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![Self::EMPTY; new_cap];
        for &s in &self.slots {
            if s.count != 0 {
                let mut idx = (FlatPairArenaMap::hash_pk(s.pk) as usize) & new_mask;
                while new_slots[idx].count != 0 {
                    idx = (idx + 1) & new_mask;
                }
                new_slots[idx] = s;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    #[inline]
    pub(super) fn iter(&self) -> impl Iterator<Item = (PackedPairKey, u64)> + '_ {
        self.slots
            .iter()
            .filter(|s| s.count != 0)
            .map(|s| (s.pk, s.count))
    }
}

/// Chunk header for Lane 1 (`s0 != Some(b"")`, i.e., non-empty string or NULL string) in Radix Engine 2.
#[derive(Clone, Copy)]
pub(super) struct Lane1StrItem {
    pub(super) hash: u64,
    pub(super) i0: i64,
    pub(super) i1: i64,
    pub(super) off: u32,
    pub(super) len: u32,
    pub(super) count: u64,
    pub(super) nulls: u8,
}
const _: () = assert!(std::mem::size_of::<Lane1StrItem>() == 48);

/// Sentinel dictionary code for SQL `NULL` string in `LocalPackedU64CountMap`.
/// Guaranteed strictly `< u32::MAX` and `> 262_144` (max FDBP dict len), so packed key
/// `((v0 as u32 as u64) << 32) | code` can NEVER equal `u64::MAX` (empty-slot sentinel).
pub(super) const LOCAL_PACKED_NULL_STR_CODE: u32 = u32::MAX - 1;

/// Ultra-fast L2/L3-resident open-addressed `(u64 -> u64)` counter for per-segment local
/// pre-aggregation of `(int32_val, dict_code: u32)` before resolving `dict_code` -> UTF-8 bytes
/// (`ClickBench Q14`: cuts string-byte hashing & radix copying 6–10×!).
pub(super) struct LocalPackedU64CountMap {
    slots: Vec<(u64, u64)>,
    mask: usize,
    len: usize,
    max_len: usize,
}

impl LocalPackedU64CountMap {
    const EMPTY: u64 = u64::MAX;

    pub(super) fn with_capacity(init_cap: usize, max_len: usize) -> Self {
        let cap = init_cap.max(64).next_power_of_two();
        Self {
            slots: vec![(Self::EMPTY, 0u64); cap],
            mask: cap - 1,
            len: 0,
            max_len: max_len.max(64),
        }
    }

    #[inline(always)]
    pub(super) fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline(always)]
    fn hash_u64(k: u64) -> usize {
        ((k.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (k >> 32)) >> 32) as usize
    }

    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(64);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![(Self::EMPTY, 0u64); new_cap];
        for &(k, c) in &self.slots {
            if k == Self::EMPTY {
                continue;
            }
            let mut idx = Self::hash_u64(k) & new_mask;
            while new_slots[idx].0 != Self::EMPTY {
                idx = (idx + 1) & new_mask;
            }
            new_slots[idx] = (k, c);
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    /// Increment `key` by 1. Returns `false` if inserting a new key would exceed `max_len`
    /// (caller flushes to the downstream radix channel, calls `clear()`, and retries).
    #[inline(always)]
    pub(super) fn try_inc(&mut self, key: u64) -> bool {
        debug_assert_ne!(key, Self::EMPTY);
        let mut idx = Self::hash_u64(key) & self.mask;
        loop {
            let slot = &mut self.slots[idx];
            if slot.0 == key {
                slot.1 += 1;
                return true;
            }
            if slot.0 == Self::EMPTY {
                if self.len >= self.max_len {
                    return false;
                }
                if (self.len + 1) * 10 >= self.slots.len() * 7 {
                    self.grow();
                    return self.try_inc(key);
                }
                self.slots[idx] = (key, 1);
                self.len += 1;
                return true;
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[inline]
    pub(super) fn iter(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.slots.iter().copied().filter(|&(k, _)| k != Self::EMPTY)
    }

    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill((Self::EMPTY, 0u64));
            self.len = 0;
        }
    }
}

pub(super) const LANE1_DICT_PREAGG_CAP: usize = 4_096;
const LANE1_DICT_PREAGG_MASK: usize = LANE1_DICT_PREAGG_CAP - 1;
const LANE1_DICT_PREAGG_MAX_OCCUPIED: usize = 2_048;

/// Exact 32-byte L2-resident pre-aggregation slot for `(k0, k1, dict_code, nulls) -> count`
/// on `DictStr` / `DictStrFdbp` segments in Radix Engine 2 (`Q16`, `Q18`).
#[derive(Clone, Copy)]
pub(super) struct Lane1DictPreAggSlot {
    pub(super) k0: i64,
    pub(super) k1: i64,
    pub(super) code: u32,
    pub(super) count: u32, // 0 == empty
    pub(super) nulls: u8,
}
const _: () = assert!(std::mem::size_of::<Lane1DictPreAggSlot>() == 32);

impl Lane1DictPreAggSlot {
    const EMPTY: Self = Self {
        k0: 0,
        k1: 0,
        code: 0,
        count: 0,
        nulls: 0,
    };
}

/// Fixed 128 KiB L2-resident per-worker pre-aggregation map for `DictStr` Lane 1 rows.
/// Collapses repeated `(k0, k1, dict_code)` tuples within a segment so each unique tuple copies
/// its UTF-8 string bytes into `RadixStrChunks<Lane1StrItem>` ONCE instead of per row!
/// Uses a 512-byte L1-resident occupied-slot bitmask so `flush_for_seg` visits ONLY occupied slots.
pub(super) struct Lane1DictPreAggMap {
    slots: Vec<Lane1DictPreAggSlot>,
    occ: [u64; LANE1_DICT_PREAGG_CAP / 64],
    pub(super) len: usize,
}

impl Lane1DictPreAggMap {
    #[inline]
    pub(super) fn new() -> Self {
        Self {
            slots: vec![Lane1DictPreAggSlot::EMPTY; LANE1_DICT_PREAGG_CAP],
            occ: [0u64; LANE1_DICT_PREAGG_CAP / 64],
            len: 0,
        }
    }

    #[inline(always)]
    fn hash_tuple(k0: i64, k1: i64, code: u32, nulls: u8) -> usize {
        let mut h = (k0 as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        h = (h.rotate_left(13) ^ (k1 as u64)).wrapping_mul(0x517C_C1B7_2722_0A95);
        h = (h.rotate_left(17) ^ (((code as u64) << 8) | (nulls as u64)))
            .wrapping_mul(0x9E37_79B9_7F4A_7C15);
        ((h ^ (h >> 33)) as usize) & LANE1_DICT_PREAGG_MASK
    }

    /// Increment `(k0, k1, code, nulls)` in L2 cache. Returns `false` if full (caller should
    /// flush all occupied entries for the current segment and then retry `try_inc`).
    #[inline(always)]
    pub(super) fn try_inc(&mut self, k0: i64, k1: i64, code: u32, nulls: u8) -> bool {
        let mut idx = Self::hash_tuple(k0, k1, code, nulls);
        loop {
            let s = &mut self.slots[idx];
            if s.count == 0 {
                if self.len >= LANE1_DICT_PREAGG_MAX_OCCUPIED {
                    return false;
                }
                s.k0 = k0;
                s.k1 = k1;
                s.code = code;
                s.count = 1;
                s.nulls = nulls;
                self.occ[idx >> 6] |= 1u64 << (idx & 63);
                self.len += 1;
                return true;
            }
            if s.k0 == k0 && s.k1 == k1 && s.code == code && s.nulls == nulls {
                if s.count == u32::MAX {
                    return false;
                }
                s.count += 1;
                return true;
            }
            idx = (idx + 1) & LANE1_DICT_PREAGG_MASK;
        }
    }

    /// Flush all occupied slots for the current segment into `l1_sc` / `l1_dst` and clear the map.
    /// Returns `false` only if a string exceeds `u32::MAX` bytes.
    #[inline]
    pub(super) fn flush_for_seg(
        &mut self,
        n_ints: u8,
        dict: &[&[u8]],
        dict_hashes: &[u64],
        l1_sc: &mut RadixStrScatterBufs<Lane1StrItem>,
        l1_dst: &RadixStrChunks<Lane1StrItem>,
    ) -> bool {
        if self.len == 0 {
            return true;
        }
        let mut ok = true;
        for (wi, word_slot) in self.occ.iter_mut().enumerate() {
            let mut w = *word_slot;
            if w == 0 {
                continue;
            }
            *word_slot = 0;
            let base = wi << 6;
            while w != 0 {
                let bit = w.trailing_zeros() as usize;
                w &= w - 1;
                let s = &mut self.slots[base + bit];
                let item_k0 = s.k0;
                let item_k1 = s.k1;
                let item_code = s.code;
                let item_cnt = s.count;
                let item_nulls = s.nulls;
                s.count = 0;
                if !ok || item_cnt == 0 {
                    continue;
                }
                let (s0, s0_h) = if (item_nulls & (1 << 3)) != 0 {
                    (&[][..], 0u64)
                } else {
                    let ci = item_code as usize;
                    let b = dict[ci];
                    let sh = if let Some(&h) = dict_hashes.get(ci) {
                        h
                    } else if b.is_empty() {
                        0
                    } else {
                        ct_hash_bytes(b)
                    };
                    (b, sh)
                };
                let h = FlatMultiIntStrCountMap::hash_key_with_s0_hash(
                    [item_k0, item_k1, 0],
                    n_ints,
                    s0_h,
                    item_nulls,
                );
                if !l1_sc.push(
                    h,
                    s0,
                    |off, len| Lane1StrItem {
                        hash: h,
                        i0: item_k0,
                        i1: item_k1,
                        off,
                        len,
                        count: item_cnt as u64,
                        nulls: item_nulls,
                    },
                    l1_dst,
                ) {
                    ok = false;
                }
            }
        }
        self.len = 0;
        ok
    }
}

// =============================================================================
// Radix Engine 3: Zipfian L2 Hot-Table + Stream-Drop Owned Radix (Q33, Q34, Q12)
// =============================================================================

pub(super) const HOT_STR_CAP: usize = 8_192;
const HOT_STR_MASK: usize = HOT_STR_CAP - 1;
const HOT_STR_MAX_OCCUPIED: usize = 4_096;
#[allow(dead_code)]
pub(super) const HOT_STR_MAX_KEYS: usize = HOT_STR_MAX_OCCUPIED;
const HOT_STR_ARENA_CAP: usize = 2 * 1024 * 1024;
const HOT_STR_MAX_KEY_LEN: usize = 4_096;

/// Exact 24-byte L2-resident open-addressed slot for Pass-1 Zipfian hot-string pre-aggregation
/// (`8_192 * 24B = 192 KiB`, backed by a bounded 2 MiB byte arena).
/// `count == 0` is the empty sentinel, keeping `hash` bit-for-bit identical to `ct_hash_bytes(b)`!
#[derive(Clone, Copy)]
pub(super) struct HotStrSlot {
    pub(super) hash: u64,
    pub(super) off: u32,
    pub(super) len: u32,
    pub(super) count: u64,
}
const _: () = assert!(std::mem::size_of::<HotStrSlot>() == 24);

impl HotStrSlot {
    const EMPTY: Self = Self {
        hash: 0,
        off: 0,
        len: 0,
        count: 0,
    };
}

/// Per-worker L2-resident 8K-slot Zipfian hot-string counter for `execute_multi_seg_shape_b_1str`.
/// Absorbs the hottest ~4K strings directly in L2 cache so tail radix scatter & Pass 2 touch only
/// low-frequency strings while decoded column tiles are dropped immediately!
pub(super) struct HotStrCountMap {
    slots: Vec<HotStrSlot>,
    arena: Vec<u8>,
    max_arena_bytes: usize,
    pub(super) len: usize,
}

impl HotStrCountMap {
    #[inline]
    pub(super) fn new() -> Self {
        Self::with_max_arena(HOT_STR_ARENA_CAP)
    }

    #[inline]
    #[allow(dead_code)]
    pub(super) fn with_max_arena(max_arena_bytes: usize) -> Self {
        let capped = max_arena_bytes.min(u32::MAX as usize);
        Self {
            slots: vec![HotStrSlot::EMPTY; HOT_STR_CAP],
            arena: Vec::with_capacity(capped.min(65_536)),
            max_arena_bytes: capped,
            len: 0,
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub(super) fn len(&self) -> usize {
        self.len
    }

    #[inline]
    #[allow(dead_code)]
    pub(super) fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    #[allow(dead_code)]
    pub(super) fn arena_len(&self) -> usize {
        self.arena.len()
    }

    #[inline]
    #[allow(dead_code)]
    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill(HotStrSlot::EMPTY);
            self.arena.clear();
            self.len = 0;
        }
    }

    /// Try to increment `b` (with exact hash `h = ct_hash_bytes(b)`) in the L2 hot table.
    /// Returns `true` if absorbed, `false` if the caller should scatter `b` to tail radix.
    #[inline(always)]
    pub(super) fn try_add(&mut self, b: &[u8], h: u64) -> bool {
        if b.len() > HOT_STR_MAX_KEY_LEN {
            return false;
        }
        self.try_add_weighted(b, h, 1)
    }

    #[inline(always)]
    #[allow(dead_code)]
    pub(super) fn try_increment_or_insert(&mut self, bytes: &[u8], hash: u64) -> bool {
        self.try_add_weighted(bytes, hash, 1)
    }

    #[inline(always)]
    pub(super) fn try_add_weighted(&mut self, b: &[u8], h: u64, delta: u64) -> bool {
        if delta == 0 {
            return true;
        }
        let mut idx = (h as usize) & HOT_STR_MASK;
        loop {
            let s = &mut self.slots[idx];
            if s.count == 0 {
                if self.len >= HOT_STR_MAX_OCCUPIED
                    || self.arena.len().checked_add(b.len()).is_none_or(|e| e > self.max_arena_bytes)
                {
                    return false;
                }
                let off = self.arena.len() as u32;
                self.arena.extend_from_slice(b);
                s.hash = h;
                s.off = off;
                s.len = b.len() as u32;
                s.count = delta;
                self.len += 1;
                return true;
            }
            if s.hash == h
                && s.len as usize == b.len()
                && (b.is_empty() || &self.arena[s.off as usize..s.off as usize + b.len()] == b)
            {
                s.count += delta;
                return true;
            }
            idx = (idx + 1) & HOT_STR_MASK;
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub(super) fn iter(&self) -> impl Iterator<Item = (&[u8], u64)> + '_ {
        let arena = &self.arena;
        self.slots.iter().filter(|s| s.count != 0).map(move |s| {
            let b = if s.len == 0 {
                &[][..]
            } else {
                let st = s.off as usize;
                &arena[st..st + s.len as usize]
            };
            (b, s.count)
        })
    }

    #[inline]
    #[allow(dead_code)]
    pub(super) fn iter_with_hash(&self) -> impl Iterator<Item = (&[u8], u64, u64)> + '_ {
        let arena = &self.arena;
        self.slots.iter().filter(|s| s.count != 0).map(move |s| {
            let b = if s.len == 0 {
                &[][..]
            } else {
                let st = s.off as usize;
                &arena[st..st + s.len as usize]
            };
            (b, s.hash, s.count)
        })
    }

    /// Flush all occupied hot entries as `WeightedStrItem`s into `wt_sc` / `wt_dst` routed by
    /// the exact same hash bits as tail entries so Pass 2 merges hot + tail seamlessly.
    #[inline]
    pub(super) fn flush_into_radix(
        &self,
        wt_sc: &mut RadixStrScatterBufs<WeightedStrItem>,
        wt_dst: &RadixStrChunks<WeightedStrItem>,
    ) -> bool {
        if self.len == 0 {
            return true;
        }
        for s in &self.slots {
            if s.count == 0 {
                continue;
            }
            let b = if s.len == 0 {
                &[][..]
            } else {
                let st = s.off as usize;
                &self.arena[st..st + s.len as usize]
            };
            let h = s.hash;
            let cnt = s.count;
            if !wt_sc.push(
                h,
                b,
                |off, len| WeightedStrItem {
                    hash: h,
                    off,
                    len,
                    count: cnt,
                },
                wt_dst,
            ) {
                return false;
            }
        }
        true
    }
}

/// Chunk header for weighted `(bytes, hash, count)` string entries (`DictStr` `Q12`, expr keys,
/// and `Q13`/`Q10` Pass-3 count merging).
#[derive(Clone, Copy)]
pub(super) struct WeightedStrItem {
    pub(super) hash: u64,
    pub(super) off: u32,
    pub(super) len: u32,
    pub(super) count: u64,
}

// =============================================================================
// Radix Engine 4: Lock-Free COUNT(DISTINCT) Helpers (Q13, Q10, Q11)
// =============================================================================

/// Chunk header for `(str, uid)` pairs in `Q13` / `Q10`.
#[derive(Clone, Copy)]
pub(super) struct StrDistItem {
    pub(super) str_hash: u64,
    pub(super) uid: i64,
    pub(super) off: u32,
    pub(super) len: u32,
}

/// Chunk header for `(k_int, str, gk_nulls, uid)` in `Q11`.
/// `gk_nulls`: bit 0 = `k_int` is NULL (`k_int == 0`), bit 1 = `str` is NULL (`len == 0`).
#[derive(Clone, Copy)]
pub(super) struct IntStrDistItem {
    pub(super) gk_hash: u64,
    pub(super) k_int: i64,
    pub(super) uid: i64,
    pub(super) off: u32,
    pub(super) len: u32,
    pub(super) gk_nulls: u8,
}

/// Chunk header for Pass-3 merged `(k_int, str, gk_nulls, count)` counts in `Q11`.
#[derive(Clone, Copy)]
pub(super) struct IntStrCountItem {
    pub(super) gk_hash: u64,
    pub(super) k_int: i64,
    pub(super) count: u64,
    pub(super) off: u32,
    pub(super) len: u32,
    pub(super) gk_nulls: u8,
}

/// Exact 32-byte open-addressed slot mapping `(k_int, &[u8], gk_nulls) -> id: u32` for `Q11` Pass 2.
#[derive(Clone, Copy)]
struct FlatIntStrIdSlot {
    hash: u64, // 0 == empty; occupied stores (gk_hash | 1)
    k_int: i64,
    off: u32,
    len: u32,
    id: u32,
    gk_nulls: u8,
}
const _: () = assert!(std::mem::size_of::<FlatIntStrIdSlot>() == 32);

impl FlatIntStrIdSlot {
    const EMPTY: Self = Self {
        hash: 0,
        k_int: 0,
        off: 0,
        len: 0,
        id: 0,
        gk_nulls: 0,
    };
}

/// Worker-reusable L2-resident `(k_int, str, gk_nulls)` + `uid` deduplicator for `Q11` Pass 2!
pub(super) struct FlatIntStrPairDistinctShard {
    arena: Vec<u8>,
    slots: Vec<FlatIntStrIdSlot>,
    mask: usize,
    len: usize,
    counts: Vec<u64>,
    pair_set: FlatPairSet,
}

impl FlatIntStrPairDistinctShard {
    #[inline]
    pub(super) fn with_capacity(est_keys: usize, est_arena: usize, est_pairs: usize) -> Self {
        let cap = est_keys.saturating_mul(2).max(16).next_power_of_two();
        Self {
            arena: Vec::with_capacity(est_arena),
            slots: vec![FlatIntStrIdSlot::EMPTY; cap],
            mask: cap - 1,
            len: 0,
            counts: Vec::with_capacity(est_keys),
            pair_set: FlatPairSet::with_capacity(est_pairs),
        }
    }

    #[inline(always)]
    pub(super) fn hash_gk_with_str_hash(k_int: i64, s_hash: u64, gk_nulls: u8) -> u64 {
        let mut h = (gk_nulls as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        h = (h.rotate_left(7) ^ (k_int as u64)).wrapping_mul(0x517C_C1B7_2722_0A95);
        if (gk_nulls & 2) == 0 {
            h = (h.rotate_left(11) ^ s_hash).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        }
        (h ^ (h >> 33)) | 1
    }

    #[inline(always)]
    pub(super) fn hash_gk(k_int: i64, s: &[u8], gk_nulls: u8) -> u64 {
        let sh = if (gk_nulls & 2) == 0 {
            ct_hash_bytes(s)
        } else {
            0
        };
        Self::hash_gk_with_str_hash(k_int, sh, gk_nulls)
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill(FlatIntStrIdSlot::EMPTY);
            self.arena.clear();
            self.counts.clear();
            self.len = 0;
        }
        self.pair_set.clear();
    }

    #[inline(always)]
    pub(super) fn try_insert_pair(
        &mut self,
        k_int: i64,
        s: &[u8],
        gk_nulls: u8,
        gk_hash: u64,
        uid: i64,
    ) -> bool {
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let stored_h = gk_hash | 1;
        let has_str = (gk_nulls & 2) == 0;
        let mut idx = (stored_h as usize) & self.mask;
        let kid: usize = loop {
            let sh = self.slots[idx].hash;
            if sh == 0 {
                let next_id = self.counts.len();
                if next_id >= u32::MAX as usize {
                    return false;
                }
                let add = if has_str { s.len() } else { 0 };
                let Some(end) = self.arena.len().checked_add(add) else {
                    return false;
                };
                if end >= u32::MAX as usize {
                    return false;
                }
                let off = if add > 0 {
                    let o = self.arena.len() as u32;
                    self.arena.extend_from_slice(s);
                    o
                } else {
                    0
                };
                self.slots[idx] = FlatIntStrIdSlot {
                    hash: stored_h,
                    k_int,
                    off,
                    len: add as u32,
                    id: next_id as u32,
                    gk_nulls,
                };
                self.counts.push(0);
                self.len += 1;
                break next_id;
            }
            if sh == stored_h
                && self.slots[idx].gk_nulls == gk_nulls
                && self.slots[idx].k_int == k_int
            {
                let sl = &self.slots[idx];
                let str_eq = !has_str
                    || (sl.len as usize == s.len()
                        && (s.is_empty()
                            || &self.arena[sl.off as usize..sl.off as usize + s.len()] == s));
                if str_eq {
                    break sl.id as usize;
                }
            }
            idx = (idx + 1) & self.mask;
        };
        if self.pair_set.insert(kid as i64, uid) {
            self.counts[kid] += 1;
        }
        true
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![FlatIntStrIdSlot::EMPTY; new_cap];
        for &s in &self.slots {
            if s.hash != 0 {
                let mut idx = (s.hash as usize) & new_mask;
                while new_slots[idx].hash != 0 {
                    idx = (idx + 1) & new_mask;
                }
                new_slots[idx] = s;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    #[inline]
    pub(super) fn iter_counts(&self) -> impl Iterator<Item = (i64, &[u8], u8, u64, u64)> + '_ {
        let arena = &self.arena;
        let counts = &self.counts;
        self.slots.iter().filter(|s| s.hash != 0).map(move |s| {
            let b = if (s.gk_nulls & 2) != 0 || s.len == 0 {
                &[][..]
            } else {
                let st = s.off as usize;
                &arena[st..st + s.len as usize]
            };
            (s.k_int, b, s.gk_nulls, s.hash, counts[s.id as usize])
        })
    }
}

// =============================================================================
// Radix Engine 5 (V4): Zero-Copy L2 Zipfian Hot-Domain + 256-Way Radix for Q28
// =============================================================================

/// Exact order-preserving 8-byte big-endian prefix of a byte slice (zero-padded on the right).
/// Mathematically guaranteed:
/// - `first_8_bytes_be_u64(a) < first_8_bytes_be_u64(b)` ALWAYS implies `a < b`!
/// - `first_8_bytes_be_u64(a) > first_8_bytes_be_u64(b)` ALWAYS implies `a > b`!
///   Only on prefix equality (`==`) do callers compare full slices.
#[inline(always)]
pub(super) fn first_8_bytes_be_u64(b: &[u8]) -> u64 {
    let n = b.len();
    if n >= 8 {
        u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    } else {
        let mut buf = [0u8; 8];
        buf[..n].copy_from_slice(b);
        u64::from_be_bytes(buf)
    }
}

pub(super) const Q28_HOT_CAP: usize = 16_384;
pub(super) const Q28_HOT_MAX_OCCUPIED: usize = 8_192;
const Q28_HOT_MAX_ARENA_BYTES: usize = 64 * 1024 * 1024;
const Q28_TAIL_CAP: usize = 4_096;
const Q28_TAIL_MAX_OCCUPIED: usize = 2_048;
const Q28_TAIL_MAX_ARENA_BYTES: usize = 1024 * 1024;

/// Exact 48-byte owned item stored in `RadixStrChunks<Q28OwnedItem>` for 256-way lock-free
/// Pass-2 merging with ZERO tile pinning across segments!
/// Because `extract_clickbench_url_domain_bytes(ref)` ALWAYS returns a sub-slice starting at
/// `dom_delta` inside `ref`, storing ONLY `ref_bytes` once in the chunk's byte arena addresses
/// BOTH `dom` (`ref_off + dom_delta .. + dom_len`) and `MIN(Referer)` (`ref_off .. + ref_len`).
#[derive(Clone, Copy)]
pub(super) struct Q28OwnedItem {
    pub(super) hash: u64,
    pub(super) len_sum: u64,
    pub(super) count: u64,
    pub(super) min_pfx: u64,
    pub(super) ref_off: u32,
    pub(super) ref_len: u32,
    pub(super) dom_delta: u32,
    pub(super) dom_len: u32,
}
const _: () = assert!(std::mem::size_of::<Q28OwnedItem>() == 48);

/// Exact 48-byte open-addressed slot with full `u64` count used by BOTH Pass-1 owned
/// `Q28HotMap` (`16_384 * 48B = 768 KiB`, strictly inside L2!) and Pass-2 owned `Q28PartMap`.
#[derive(Clone, Copy)]
pub(super) struct Q28HotSlot {
    pub(super) hash: u64, // 0 == empty; occupied stores (h | 1)
    pub(super) len_sum: u64,
    pub(super) count: u64,
    pub(super) min_pfx: u64,
    pub(super) min_off: u32,
    pub(super) min_len: u32,
    pub(super) dom_delta: u32,
    pub(super) dom_len: u32,
}
const _: () = assert!(std::mem::size_of::<Q28HotSlot>() == 48);

impl Q28HotSlot {
    const EMPTY: Self = Self {
        hash: 0,
        len_sum: 0,
        count: 0,
        min_pfx: 0,
        min_off: 0,
        min_len: 0,
        dom_delta: 0,
        dom_len: 0,
    };
}

/// Fixed-size L2-resident Pass-1 owned domain pre-aggregator (ZERO external tile pinning!).
/// Used in two tiers:
/// - `Q28HotMap::new()`: permanent `16_384`-slot (`8_192`-occupied) Zipfian hot-domain map.
/// - `Q28HotMap::new_tail_pre_reducer()`: rolling `4_096`-slot (`2_048`-occupied / 1 MiB arena)
///   local tail pre-reducer that collapses clustered tail domains before copying into radix!
pub(super) struct Q28HotMap {
    slots: Vec<Q28HotSlot>,
    mask: usize,
    max_occupied: usize,
    max_arena_bytes: usize,
    arena: Vec<u8>,
    pub(super) len: usize,
}

impl Q28HotMap {
    #[inline]
    pub(super) fn new() -> Self {
        Self {
            slots: vec![Q28HotSlot::EMPTY; Q28_HOT_CAP],
            mask: Q28_HOT_CAP - 1,
            max_occupied: Q28_HOT_MAX_OCCUPIED,
            max_arena_bytes: Q28_HOT_MAX_ARENA_BYTES,
            arena: Vec::with_capacity(64 * 1024),
            len: 0,
        }
    }

    #[inline]
    pub(super) fn new_tail_pre_reducer() -> Self {
        Self {
            slots: vec![Q28HotSlot::EMPTY; Q28_TAIL_CAP],
            mask: Q28_TAIL_CAP - 1,
            max_occupied: Q28_TAIL_MAX_OCCUPIED,
            max_arena_bytes: Q28_TAIL_MAX_ARENA_BYTES,
            arena: Vec::with_capacity(64 * 1024),
            len: 0,
        }
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill(Q28HotSlot::EMPTY);
            self.arena.clear();
            self.len = 0;
        }
    }

    /// Probe owned L2 map for `dom`; updates in-place on hit or inserts if within occupied and
    /// arena bounds. Returns `true` if absorbed, `false` if the caller should spill/flush.
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_add_weighted(
        &mut self,
        dom: &[u8],
        ref_bytes: &[u8],
        hash: u64,
        ref_pfx: u64,
        dom_delta: u32,
        add_count: u64,
        add_len_sum: u64,
    ) -> bool {
        debug_assert!(dom_delta as usize + dom.len() <= ref_bytes.len());
        let stored_h = hash | 1;
        let dom_len = dom.len() as u32;
        let ref_len_usize = ref_bytes.len();
        let arena_cap = self.max_arena_bytes.min(u32::MAX as usize);
        let mut idx = (stored_h as usize) & self.mask;
        loop {
            let s = &mut self.slots[idx];
            if s.hash == 0 {
                if self.len >= self.max_occupied {
                    return false;
                }
                let start = self.arena.len();
                let Some(end) = start.checked_add(ref_len_usize) else {
                    return false;
                };
                if end > arena_cap {
                    return false;
                }
                self.arena.extend_from_slice(ref_bytes);
                s.hash = stored_h;
                s.len_sum = add_len_sum;
                s.count = add_count;
                s.min_pfx = ref_pfx;
                s.min_off = start as u32;
                s.min_len = ref_len_usize as u32;
                s.dom_delta = dom_delta;
                s.dom_len = dom_len;
                self.len += 1;
                return true;
            }
            if s.hash == stored_h && s.dom_len == dom_len {
                let s_ref_st = s.min_off as usize;
                let s_dom_st = s_ref_st + s.dom_delta as usize;
                if &self.arena[s_dom_st..s_dom_st + dom_len as usize] == dom {
                    let is_new_min = if ref_pfx < s.min_pfx {
                        true
                    } else if ref_pfx == s.min_pfx {
                        ref_bytes < &self.arena[s_ref_st..s_ref_st + s.min_len as usize]
                    } else {
                        false
                    };
                    if is_new_min && ref_len_usize > s.min_len as usize {
                        let start = self.arena.len();
                        let Some(end) = start.checked_add(ref_len_usize) else {
                            return false;
                        };
                        if end > arena_cap {
                            return false;
                        }
                        self.arena.extend_from_slice(ref_bytes);
                        s.min_pfx = ref_pfx;
                        s.min_off = start as u32;
                        s.min_len = ref_len_usize as u32;
                        s.dom_delta = dom_delta;
                    } else if is_new_min {
                        // Overwrite in-place without growing `self.arena`!
                        self.arena[s_ref_st..s_ref_st + ref_len_usize].copy_from_slice(ref_bytes);
                        s.min_pfx = ref_pfx;
                        s.min_len = ref_len_usize as u32;
                        s.dom_delta = dom_delta;
                    }
                    s.count += add_count;
                    s.len_sum += add_len_sum;
                    return true;
                }
            }
            idx = (idx + 1) & self.mask;
        }
    }

    /// Flush every occupied slot into `sc` (and clear `self` for reuse).
    /// Returns `false` only if a single string exceeds `u32::MAX` bytes.
    pub(super) fn flush_into_scatter(
        &mut self,
        sc: &mut RadixStrScatterBufs<Q28OwnedItem>,
        dst: &RadixStrChunks<Q28OwnedItem>,
    ) -> bool {
        if self.len == 0 {
            return true;
        }
        for s in &self.slots {
            if s.hash == 0 {
                continue;
            }
            let st = s.min_off as usize;
            let ref_bytes = &self.arena[st..st + s.min_len as usize];
            if !sc.push(
                s.hash,
                ref_bytes,
                |off, len| Q28OwnedItem {
                    hash: s.hash,
                    len_sum: s.len_sum,
                    count: s.count,
                    min_pfx: s.min_pfx,
                    ref_off: off,
                    ref_len: len,
                    dom_delta: s.dom_delta,
                    dom_len: s.dom_len,
                },
                dst,
            ) {
                return false;
            }
        }
        self.clear();
        true
    }
}

/// Worker-reusable owned L2/L3-resident Pass-2 partition map merging `Q28OwnedItem`s from
/// `RadixStrChunks<Q28OwnedItem>` with ZERO pinned tiles!
pub(super) struct Q28PartMap {
    slots: Vec<Q28HotSlot>,
    mask: usize,
    arena: Vec<u8>,
    pub(super) len: usize,
}

impl Q28PartMap {
    #[inline]
    pub(super) fn with_capacity(est: usize) -> Self {
        let cap = est.saturating_mul(2).max(16).next_power_of_two();
        Self {
            slots: vec![Q28HotSlot::EMPTY; cap],
            mask: cap - 1,
            arena: Vec::with_capacity(est.saturating_mul(64).min(256 * 1024)),
            len: 0,
        }
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill(Q28HotSlot::EMPTY);
            self.arena.clear();
            self.len = 0;
        }
    }

    #[inline(always)]
    pub(super) fn dom_slice(&self, s: &Q28HotSlot) -> &[u8] {
        let st = s.min_off as usize + s.dom_delta as usize;
        &self.arena[st..st + s.dom_len as usize]
    }

    #[inline(always)]
    pub(super) fn min_ref_slice(&self, s: &Q28HotSlot) -> &[u8] {
        let st = s.min_off as usize;
        &self.arena[st..st + s.min_len as usize]
    }

    /// Merge an owned radix item + its `ref_bytes` slice. Returns `false` only if the per-partition
    /// arena exceeds 4 GiB.
    #[inline(always)]
    pub(super) fn merge_owned(&mut self, item: Q28OwnedItem, ref_bytes: &[u8]) -> bool {
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let stored_h = item.hash | 1;
        let dom_len = item.dom_len;
        let dom_st = item.dom_delta as usize;
        let e_dom = &ref_bytes[dom_st..dom_st + dom_len as usize];
        let ref_len_usize = ref_bytes.len();

        let mut idx = (stored_h as usize) & self.mask;
        loop {
            let s = &mut self.slots[idx];
            if s.hash == 0 {
                let start = self.arena.len();
                let Some(end) = start.checked_add(ref_len_usize) else {
                    return false;
                };
                if end >= u32::MAX as usize {
                    return false;
                }
                self.arena.extend_from_slice(ref_bytes);
                s.hash = stored_h;
                s.len_sum = item.len_sum;
                s.count = item.count;
                s.min_pfx = item.min_pfx;
                s.min_off = start as u32;
                s.min_len = ref_len_usize as u32;
                s.dom_delta = item.dom_delta;
                s.dom_len = dom_len;
                self.len += 1;
                return true;
            }
            if s.hash == stored_h && s.dom_len == dom_len {
                let s_ref_st = s.min_off as usize;
                let s_dom_st = s_ref_st + s.dom_delta as usize;
                if &self.arena[s_dom_st..s_dom_st + dom_len as usize] == e_dom {
                    s.len_sum += item.len_sum;
                    s.count += item.count;
                    let is_new_min = if item.min_pfx < s.min_pfx {
                        true
                    } else if item.min_pfx == s.min_pfx {
                        ref_bytes < &self.arena[s_ref_st..s_ref_st + s.min_len as usize]
                    } else {
                        false
                    };
                    if is_new_min {
                        if ref_len_usize <= s.min_len as usize {
                            self.arena[s_ref_st..s_ref_st + ref_len_usize]
                                .copy_from_slice(ref_bytes);
                            s.min_pfx = item.min_pfx;
                            s.min_len = ref_len_usize as u32;
                            s.dom_delta = item.dom_delta;
                        } else {
                            let start = self.arena.len();
                            let Some(end) = start.checked_add(ref_len_usize) else {
                                return false;
                            };
                            if end >= u32::MAX as usize {
                                return false;
                            }
                            self.arena.extend_from_slice(ref_bytes);
                            s.min_pfx = item.min_pfx;
                            s.min_off = start as u32;
                            s.min_len = ref_len_usize as u32;
                            s.dom_delta = item.dom_delta;
                        }
                    }
                    return true;
                }
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![Q28HotSlot::EMPTY; new_cap];
        for &s in &self.slots {
            if s.hash != 0 {
                let mut idx = (s.hash as usize) & new_mask;
                while new_slots[idx].hash != 0 {
                    idx = (idx + 1) & new_mask;
                }
                new_slots[idx] = s;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    #[inline]
    pub(super) fn iter_occupied(&self) -> impl Iterator<Item = &Q28HotSlot> {
        self.slots.iter().filter(|s| s.hash != 0)
    }
}

// =============================================================================
// Radix Engine 5: Lock-Free 1-Int Sum/Avg Radix (`TPC-H Q18` HAVING Pushdown)
// =============================================================================

/// Exact 24-byte pre-aggregated scatter tuple for `1-Int + SUM/AVG(Float64)` radix (`TPC-H Q18`).
/// `cnt == 0` encodes a group with seen rows whose values were all NULL.
#[derive(Clone, Copy)]
pub(super) struct RadixIntF64Row {
    pub(super) key: i64,
    pub(super) sum: f64,
    pub(super) cnt: u64,
}
const _: () = assert!(std::mem::size_of::<RadixIntF64Row>() == 24);

/// Exact 24-byte open-addressed slot for `1-Int + SUM/AVG(Float64)` Pass-2 radix partition.
/// `cnt_flags == 0` is the empty sentinel; bit 63 is always `1` for occupied slots, and bits
/// `0..63` store the count of non-null values (`0` means an all-NULL group).
#[derive(Clone, Copy)]
pub(super) struct RadixIntF64Slot {
    pub(super) key: i64,
    pub(super) sum: f64,
    pub(super) cnt_flags: u64,
}
const _: () = assert!(std::mem::size_of::<RadixIntF64Slot>() == 24);

/// Worker-reusable L2/L3-resident `i64 -> (f64, u64)` map for `1-Int + SUM/AVG(Float64)` Pass 2.
pub(super) struct FlatIntF64Map {
    slots: Vec<RadixIntF64Slot>,
    mask: usize,
    pub(super) len: usize,
}

impl FlatIntF64Map {
    const OCCUPIED_BIT: u64 = 1u64 << 63;
    const CNT_MASK: u64 = !Self::OCCUPIED_BIT;
    const EMPTY: RadixIntF64Slot = RadixIntF64Slot {
        key: 0,
        sum: 0.0,
        cnt_flags: 0,
    };

    #[inline]
    pub(super) fn with_capacity(est: usize) -> Self {
        let cap = est.saturating_mul(2).max(16).next_power_of_two();
        Self {
            slots: vec![Self::EMPTY; cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill(Self::EMPTY);
            self.len = 0;
        }
    }

    #[inline(always)]
    pub(super) fn add(&mut self, key: i64, sum: f64, cnt: u64) {
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let mut idx = (ct_mul_hash_u64(key as u64) as usize) & self.mask;
        loop {
            let s = &mut self.slots[idx];
            if s.cnt_flags == 0 {
                s.key = key;
                s.sum = if cnt > 0 { sum } else { 0.0 };
                s.cnt_flags = Self::OCCUPIED_BIT | (cnt & Self::CNT_MASK);
                self.len += 1;
                return;
            }
            if s.key == key {
                if cnt > 0 {
                    s.sum += sum;
                    let cur = s.cnt_flags & Self::CNT_MASK;
                    s.cnt_flags = Self::OCCUPIED_BIT | (cur.saturating_add(cnt) & Self::CNT_MASK);
                }
                return;
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![Self::EMPTY; new_cap];
        for &s in &self.slots {
            if s.cnt_flags != 0 {
                let mut idx = (ct_mul_hash_u64(s.key as u64) as usize) & new_mask;
                while new_slots[idx].cnt_flags != 0 {
                    idx = (idx + 1) & new_mask;
                }
                new_slots[idx] = s;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    #[inline]
    pub(super) fn iter(&self) -> impl Iterator<Item = (i64, f64, u64)> + '_ {
        self.slots
            .iter()
            .filter(|s| s.cnt_flags != 0)
            .map(|s| (s.key, s.sum, s.cnt_flags & Self::CNT_MASK))
    }
}

/// Exact 32-byte pre-aggregated scatter tuple for `1-Int + SUM/AVG(Int64)` radix (`TPC-H Q18`).
#[derive(Clone, Copy)]
pub(super) struct RadixIntI128Row {
    pub(super) key: i64,
    pub(super) cnt: u64,
    pub(super) sum: i128,
}
const _: () = assert!(std::mem::size_of::<RadixIntI128Row>() == 32);

/// Exact 32-byte open-addressed slot for `1-Int + SUM/AVG(Int64)` Pass-2 radix partition.
/// `cnt_flags == 0` is the empty sentinel; bit 63 is `1` for occupied slots.
#[derive(Clone, Copy)]
pub(super) struct RadixIntI128Slot {
    pub(super) key: i64,
    pub(super) cnt_flags: u64,
    pub(super) sum: i128,
}
const _: () = assert!(std::mem::size_of::<RadixIntI128Slot>() == 32);

/// Worker-reusable L2/L3-resident `i64 -> (i128, u64)` map for `1-Int + SUM/AVG(Int64)` Pass 2.
pub(super) struct FlatIntI128Map {
    slots: Vec<RadixIntI128Slot>,
    mask: usize,
    pub(super) len: usize,
}

impl FlatIntI128Map {
    const OCCUPIED_BIT: u64 = 1u64 << 63;
    const CNT_MASK: u64 = !Self::OCCUPIED_BIT;
    const EMPTY: RadixIntI128Slot = RadixIntI128Slot {
        key: 0,
        cnt_flags: 0,
        sum: 0,
    };

    #[inline]
    pub(super) fn with_capacity(est: usize) -> Self {
        let cap = est.saturating_mul(2).max(16).next_power_of_two();
        Self {
            slots: vec![Self::EMPTY; cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill(Self::EMPTY);
            self.len = 0;
        }
    }

    #[inline(always)]
    pub(super) fn add(&mut self, key: i64, sum: i128, cnt: u64) {
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let mut idx = (ct_mul_hash_u64(key as u64) as usize) & self.mask;
        loop {
            let s = &mut self.slots[idx];
            if s.cnt_flags == 0 {
                s.key = key;
                s.sum = if cnt > 0 { sum } else { 0 };
                s.cnt_flags = Self::OCCUPIED_BIT | (cnt & Self::CNT_MASK);
                self.len += 1;
                return;
            }
            if s.key == key {
                if cnt > 0 {
                    s.sum += sum;
                    let cur = s.cnt_flags & Self::CNT_MASK;
                    s.cnt_flags = Self::OCCUPIED_BIT | (cur.saturating_add(cnt) & Self::CNT_MASK);
                }
                return;
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![Self::EMPTY; new_cap];
        for &s in &self.slots {
            if s.cnt_flags != 0 {
                let mut idx = (ct_mul_hash_u64(s.key as u64) as usize) & new_mask;
                while new_slots[idx].cnt_flags != 0 {
                    idx = (idx + 1) & new_mask;
                }
                new_slots[idx] = s;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    #[inline]
    pub(super) fn iter(&self) -> impl Iterator<Item = (i64, i128, u64)> + '_ {
        self.slots
            .iter()
            .filter(|s| s.cnt_flags != 0)
            .map(|s| (s.key, s.sum, s.cnt_flags & Self::CNT_MASK))
    }
}

// =============================================================================
// Radix Engine 6 (JSONBench Q2): 1-Str Low-Card GROUP BY + COUNT(*) + uniqExact(Str)
// =============================================================================

/// Exact 24-byte radix scatter header carrying a string key (`did`) and a 64-bit group bitmask
/// (`bit g = 1` iff `did` appeared in global group slot `g`; bit 63 = NULL group).
#[derive(Clone, Copy)]
pub(super) struct BitmaskStrDistItem {
    pub(super) hash: u64,
    pub(super) mask: u64,
    pub(super) off: u32,
    pub(super) len: u32,
}
const _: () = assert!(std::mem::size_of::<BitmaskStrDistItem>() == 24);

/// Worker-reusable L1/L2-resident `bytes -> u64 group bitmask` hash table for Q2 Pass 2!
pub(super) struct FlatStrBitmaskMap {
    arena: Vec<u8>,
    slots: Vec<BitmaskStrDistItem>, // hash == 0 -> empty; occupied stores (h | 1)
    mask: usize,
    pub(super) len: usize,
}

impl FlatStrBitmaskMap {
    const EMPTY: BitmaskStrDistItem = BitmaskStrDistItem {
        hash: 0,
        mask: 0,
        off: 0,
        len: 0,
    };

    #[inline]
    pub(super) fn with_capacity(est_keys: usize, est_arena: usize) -> Self {
        let cap = est_keys.saturating_mul(2).max(16).next_power_of_two();
        Self {
            arena: Vec::with_capacity(est_arena),
            slots: vec![Self::EMPTY; cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill(Self::EMPTY);
            self.arena.clear();
            self.len = 0;
        }
    }

    #[inline(always)]
    pub(super) fn add_mask(&mut self, s: &[u8], raw_hash: u64, g_mask: u64) -> bool {
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let stored_h = raw_hash | 1;
        let mut idx = (stored_h as usize) & self.mask;
        loop {
            let sh = self.slots[idx].hash;
            if sh == 0 {
                let Some(end) = self.arena.len().checked_add(s.len()) else {
                    return false;
                };
                if end >= u32::MAX as usize {
                    return false;
                }
                let off = self.arena.len() as u32;
                self.arena.extend_from_slice(s);
                self.slots[idx] = BitmaskStrDistItem {
                    hash: stored_h,
                    mask: g_mask,
                    off,
                    len: s.len() as u32,
                };
                self.len += 1;
                return true;
            }
            if sh == stored_h && self.slots[idx].len as usize == s.len() {
                let st = self.slots[idx].off as usize;
                if s.is_empty() || &self.arena[st..st + s.len()] == s {
                    self.slots[idx].mask |= g_mask;
                    return true;
                }
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![Self::EMPTY; new_cap];
        for &s in &self.slots {
            if s.hash != 0 {
                let mut idx = (s.hash as usize) & new_mask;
                while new_slots[idx].hash != 0 {
                    idx = (idx + 1) & new_mask;
                }
                new_slots[idx] = s;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    #[inline]
    pub(super) fn accumulate_group_distincts(&self, out_counts: &mut [u64; 64]) {
        for s in &self.slots {
            if s.hash != 0 {
                let mut m = s.mask;
                while m != 0 {
                    let bit = m.trailing_zeros() as usize;
                    out_counts[bit] += 1;
                    m &= m - 1;
                }
            }
        }
    }
}

/// Exact 24-byte radix scatter header for `64 <= G <= 4096` `(group_slot, distinct_str)` pairs.
#[derive(Clone, Copy)]
pub(super) struct SlotStrDistItem {
    pub(super) hash: u64,
    pub(super) g_slot: u32, // u32::MAX == NULL group
    pub(super) off: u32,
    pub(super) len: u32,
    pub(super) _pad: u32,
}
const _: () = assert!(std::mem::size_of::<SlotStrDistItem>() == 24);

/// Worker-reusable L2-resident `(g_slot, str_bytes)` deduplicating set for `64 <= G <= 4096`.
pub(super) struct FlatSlotStrDistSet {
    arena: Vec<u8>,
    slots: Vec<SlotStrDistItem>, // hash == 0 -> empty; occupied stores (h | 1)
    mask: usize,
    pub(super) len: usize,
}

impl FlatSlotStrDistSet {
    const EMPTY: SlotStrDistItem = SlotStrDistItem {
        hash: 0,
        g_slot: 0,
        off: 0,
        len: 0,
        _pad: 0,
    };

    #[inline]
    pub(super) fn with_capacity(est_keys: usize, est_arena: usize) -> Self {
        let cap = est_keys.saturating_mul(2).max(16).next_power_of_two();
        Self {
            arena: Vec::with_capacity(est_arena),
            slots: vec![Self::EMPTY; cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill(Self::EMPTY);
            self.arena.clear();
            self.len = 0;
        }
    }

    #[inline(always)]
    pub(super) fn insert_pair(&mut self, g_slot: u32, s: &[u8], pair_hash: u64) -> Option<bool> {
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let stored_h = pair_hash | 1;
        let mut idx = (stored_h as usize) & self.mask;
        loop {
            let sh = self.slots[idx].hash;
            if sh == 0 {
                let end = self.arena.len().checked_add(s.len())?;
                if end >= u32::MAX as usize {
                    return None;
                }
                let off = self.arena.len() as u32;
                self.arena.extend_from_slice(s);
                self.slots[idx] = SlotStrDistItem {
                    hash: stored_h,
                    g_slot,
                    off,
                    len: s.len() as u32,
                    _pad: 0,
                };
                self.len += 1;
                return Some(true);
            }
            if sh == stored_h
                && self.slots[idx].g_slot == g_slot
                && self.slots[idx].len as usize == s.len()
            {
                let st = self.slots[idx].off as usize;
                if s.is_empty() || &self.arena[st..st + s.len()] == s {
                    return Some(false);
                }
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![Self::EMPTY; new_cap];
        for &s in &self.slots {
            if s.hash != 0 {
                let mut idx = (s.hash as usize) & new_mask;
                while new_slots[idx].hash != 0 {
                    idx = (idx + 1) & new_mask;
                }
                new_slots[idx] = s;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }
}

/// Multi-segment (and 1-segment!) low-cardinality `1-Str GROUP BY` + `[CountStar?, CountDistinctCol(Str)]`
/// engine (`JSONBench Q2`).
///
/// - When distinct groups `G <= 63` (e.g. Bluesky `commit.collection`: `G = 14`), uses a 64-bit
///   group-membership bitmask per distinct `did`!
///   - When `did` is `DictStrFdbp`: Pass 1 updates a segment-local `Vec<AtomicU64>` (`seen_mask[did_code]`)
///     with read-before-RMW (`ZERO` hashing in the inner row loop!) and scatters EACH unique `did`
///     ONCE with its full 64-bit group bitmask into `P`-way lock-free radix!
///   - When `did` is `TiledZstdStr`/`ChunkedStr`/`PlainStr`: Pass 1 scatters `(1u64 << g_slot, did_bytes)`
///     into the exact same `P`-way lock-free radix!
///   - Pass 2 folds each partition in ONE worker-reused L1/L2 `FlatStrBitmaskMap`!
/// - When `64 <= G <= 4096`, falls through to exact `(g_slot, did_bytes)` `P`-way lock-free radix.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(super) fn execute_multi_seg_1str_count_distinct_str(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    pred_plan: &CompiledCtPlan<'_>,
    load_col_indices: &[usize],
    group_col_idx: usize,
    dist_col_idx: usize,
    aggs: &[CustomFastAgg],
    top_k: Option<&CtAggTopK>,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<(Vec<(Vec<JsonValue>, Vec<JsonValue>)>, u64)>> {
    const MAX_LOW_CARD_GROUPS: usize = 4_096;
    const NULL_SLOT: u32 = u32::MAX;

    if active_segs.is_empty() {
        return Ok(Some((Vec::new(), 0)));
    }
    let total_rows = total_active_rows(active_segs);
    let num_parts = adaptive_radix_parts(total_rows, 64, 256, 256);

    // Phase 0: Prepare all segments & discover low-cardinality group dictionary.
    // Note: use flat prep for `active_segs.len() <= 16` local, or parallel seg prep!
    let mut ready_segs: Vec<FlatPreparedSeg> = Vec::with_capacity(active_segs.len());
    let mut total_pgm_sk = 0u64;
    if active_segs.len() == 1 && !active_segs[0].is_remote() {
        let full_w = ct_worker_count().max(1);
        for (seg_idx, &seg) in active_segs.iter().enumerate() {
            let Some(prep) = prepare_segment_raw_for_multi_agg(
                seg,
                schema,
                pred_plan,
                load_col_indices,
                key_ring,
                block_cache,
                full_w,
            )?
            else {
                return Ok(None);
            };
            match prep {
                PreparedSegRaw::Empty(sk) => total_pgm_sk = total_pgm_sk.saturating_add(sk),
                PreparedSegRaw::Ready {
                    raw_blocks,
                    active_col_indices,
                    pgm_row_window,
                    tile_range,
                    phase1_sels,
                    pgm_tiles_skipped,
                } => {
                    total_pgm_sk = total_pgm_sk.saturating_add(pgm_tiles_skipped);
                    ready_segs.push(FlatPreparedSeg {
                        seg_idx,
                        raw_blocks,
                        active_col_indices,
                        pgm_row_window,
                        tile_range,
                        phase1_sels,
                    });
                }
            }
        }
    } else {
        let (seg_w, per_seg_w) = multi_seg_worker_plan(active_segs);
        let preps = run_ct_tasks(active_segs.len(), seg_w, |seg_idx| {
            prepare_segment_raw_for_multi_agg(
                active_segs[seg_idx],
                schema,
                pred_plan,
                load_col_indices,
                key_ring,
                block_cache,
                per_seg_w,
            )
        })?;
        for (seg_idx, prep_opt) in preps.into_iter().enumerate() {
            let Some(prep) = prep_opt else {
                return Ok(None);
            };
            match prep {
                PreparedSegRaw::Empty(sk) => total_pgm_sk = total_pgm_sk.saturating_add(sk),
                PreparedSegRaw::Ready {
                    raw_blocks,
                    active_col_indices,
                    pgm_row_window,
                    tile_range,
                    phase1_sels,
                    pgm_tiles_skipped,
                } => {
                    total_pgm_sk = total_pgm_sk.saturating_add(pgm_tiles_skipped);
                    ready_segs.push(FlatPreparedSeg {
                        seg_idx,
                        raw_blocks,
                        active_col_indices,
                        pgm_row_window,
                        tile_range,
                        phase1_sels,
                    });
                }
            }
        }
    }
    if ready_segs.is_empty() {
        return Ok(Some((Vec::new(), total_pgm_sk)));
    }

    // Parse views & intern all group dictionary strings globally (must be low-card DictStr or all-NULL).
    let mut group_strs: Vec<Box<[u8]>> = Vec::new();
    let mut group_map: CtFastHashMap<Box<[u8]>, u32> =
        HashMap::with_hasher(CtBuildHasher::default());

    struct ParsedQ2Seg<'a> {
        row_count: usize,
        views: Vec<CtBlockView<'a>>,
        gv: usize,
        dv: usize,
        bound_pred: BoundTilePlan<'a>,
        pgm_row_window: Option<(usize, usize)>,
        phase1_sels: Option<&'a [Vec<u16>]>,
        dense_unfiltered: bool,
        /// `None` => all-NULL sparse group column; `Some(vec)` => `seg_dict_code -> global_group_slot`.
        g_code_to_slot: Option<Vec<u32>>,
        did_dict_len: Option<usize>,
        did_seen_mask: Vec<AtomicU64>,
    }

    let mut parsed: Vec<ParsedQ2Seg<'_>> = Vec::with_capacity(ready_segs.len());
    let mut flat_tiles: Vec<(usize, usize)> = Vec::new();
    let mut flat_work_rows = 0usize;

    for rseg in &ready_segs {
        let seg = active_segs[rseg.seg_idx];
        let row_count = seg.row_count as usize;
        let Some((views, col_idx_to_view)) = parse_prepared_views(
            &rseg.raw_blocks,
            &rseg.active_col_indices,
            schema,
            row_count,
            seg,
            key_ring,
            block_cache,
        )?
        else {
            return Ok(None);
        };
        let gv = col_idx_to_view[&group_col_idx];
        let dv = col_idx_to_view[&dist_col_idx];
        if !view_is_str(&views[gv]) || !view_is_str(&views[dv]) {
            return Ok(None);
        }
        let g_code_to_slot = if let Some(dict) = views[gv].dict_entries() {
            let mut remap = Vec::with_capacity(dict.len());
            for &entry in dict {
                if let Some(&slot) = group_map.get(entry) {
                    remap.push(slot);
                } else {
                    if group_strs.len() >= MAX_LOW_CARD_GROUPS {
                        return Ok(None);
                    }
                    let slot = group_strs.len() as u32;
                    let boxed: Box<[u8]> = entry.to_vec().into_boxed_slice();
                    group_strs.push(boxed.clone());
                    group_map.insert(boxed, slot);
                    remap.push(slot);
                }
            }
            Some(remap)
        } else if matches!(views[gv], CtBlockView::PlainStr { body, .. } if body.len() == row_count.div_ceil(8))
        {
            // Synthesized all-NULL sparse segment block!
            None
        } else {
            return Ok(None);
        };

        let bound_pred =
            BoundTilePlan::bind_for_seg(pred_plan, &col_idx_to_view, &views, seg, schema);
        if bound_pred.always_false {
            continue;
        }
        let sels_ref = rseg.phase1_sels.as_deref();
        let dense_unfiltered = sels_ref.is_none() && bound_pred.is_empty();
        let did_dict_len = views[dv].dict_entries().map(<[&[u8]]>::len);
        let seg_pos = parsed.len();
        let (ts, te) = rseg.tile_range;
        for t in ts..te {
            let rows_in_t = if let Some(s) = sels_ref {
                s[t].len()
            } else {
                (row_count - t * CT_TILE_ROWS).min(CT_TILE_ROWS)
            };
            if rows_in_t > 0 {
                flat_tiles.push((seg_pos, t));
                flat_work_rows = flat_work_rows.saturating_add(rows_in_t);
            }
        }
        parsed.push(ParsedQ2Seg {
            row_count,
            views,
            gv,
            dv,
            bound_pred,
            pgm_row_window: rseg.pgm_row_window,
            phase1_sels: sels_ref,
            dense_unfiltered,
            g_code_to_slot,
            did_dict_len,
            did_seen_mask: Vec::new(),
        });
    }

    if flat_tiles.is_empty() {
        return Ok(Some((Vec::new(), total_pgm_sk)));
    }

    let num_groups = group_strs.len();
    let use_bitmask64 = num_groups <= 63;

    // Allocate lock-free atomic `did_seen_mask` arrays ONLY for `use_bitmask64` + `DictStrFdbp` `did` segments!
    if use_bitmask64 {
        for ps in &mut parsed {
            if let Some(dlen) = ps.did_dict_len {
                ps.did_seen_mask = (0..dlen).map(|_| AtomicU64::new(0)).collect();
            }
        }
    }

    let workers = ct_worker_count()
        .min(flat_tiles.len())
        .min(flat_work_rows.div_ceil(2048).max(1))
        .max(1);

    let parsed_ref = parsed.as_slice();
    let ft_ref = flat_tiles.as_slice();
    let next_ft = AtomicUsize::new(0);
    let next_ft_ref = &next_ft;
    let fallback = AtomicBool::new(false);
    let fb_ref = &fallback;

    let mut total_group_counts = vec![0u64; num_groups];
    let mut total_null_group_count = 0u64;
    let mut total_group_distincts = vec![0u64; num_groups];
    let mut total_null_group_distinct = 0u64;

    if use_bitmask64 {
        let mask_parts: RadixStrChunks<BitmaskStrDistItem> = RadixStrChunks::new(num_parts);
        let mask_parts_ref = &mask_parts;

        // Pass 1A: Flat `(seg, tile)` wave across ALL CPU cores!
        // - For `DictStrFdbp` `did` segments: ZERO hashing! Read-before-RMW `AtomicU64` bitmask OR!
        // - For non-dict `did` segments: scatter `(1u64 << g_slot, did_hash, did_bytes)` into 256-way radix!
        let worker_counts: Vec<(Vec<u64>, u64)> = run_ct_workers(workers, |wid| {
            let mut local_counts = vec![0u64; num_groups];
            let mut local_null = 0u64;
            let mut sc = RadixStrScatterBufs::<BitmaskStrDistItem>::new(num_parts, 32_768, 512);
            let mut mask_buf = Vec::new();
            let mut sel_buf = Vec::new();
            let mut g_buf = [u32::MAX; 128];
            let mut d_buf = [u32::MAX; 128];
            let mut g_reader = CachedDictCodeBlockReader::new();
            let mut d_reader = CachedDictCodeBlockReader::new();
            let mut str_cursors: Vec<CtTileStrCursor<'_>> = Vec::new();
            let mut last_seg: Option<usize> = None;

            loop {
                if fb_ref.load(AtomicOrdering::Relaxed) {
                    break;
                }
                let pos = next_ft_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if pos >= ft_ref.len() {
                    break;
                }
                let (seg_pos, t) = ft_ref[pos];
                let ps = &parsed_ref[seg_pos];
                if last_seg != Some(seg_pos) {
                    str_cursors.clear();
                    str_cursors.resize_with(ps.views.len(), CtTileStrCursor::new_empty);
                    g_reader.reset();
                    d_reader.reset();
                    last_seg = Some(seg_pos);
                }

                let gv = ps.gv;
                let dv = ps.dv;
                let g_remap = ps.g_code_to_slot.as_deref();
                let seen_masks = ps.did_seen_mask.as_slice();
                let is_did_dict = !seen_masks.is_empty();

                if is_did_dict && ps.dense_unfiltered {
                    let start = t * CT_TILE_ROWS;
                    let len = (ps.row_count - start).min(CT_TILE_ROWS);
                    let (r_lo, r_hi) = if let Some((w_lo, w_hi)) = ps.pgm_row_window {
                        (w_lo.max(start), w_hi.min(start + len))
                    } else {
                        (start, start + len)
                    };
                    let mut row = r_lo;
                    while row < r_hi {
                        let take = (r_hi - row).min(128);
                        ps.views[dv].unpack_dict_codes_range(row, take, &mut d_buf[..take]);
                        if let Some(remap) = g_remap {
                            ps.views[gv].unpack_dict_codes_range(row, take, &mut g_buf[..take]);
                            for j in 0..take {
                                let gc = g_buf[j];
                                let g_bit = if gc == u32::MAX {
                                    local_null += 1;
                                    1u64 << 63
                                } else {
                                    let slot = remap[gc as usize] as usize;
                                    local_counts[slot] += 1;
                                    1u64 << slot
                                };
                                let dc = d_buf[j];
                                if dc != u32::MAX {
                                    let cell = &seen_masks[dc as usize];
                                    if (cell.load(AtomicOrdering::Relaxed) & g_bit) == 0 {
                                        cell.fetch_or(g_bit, AtomicOrdering::Relaxed);
                                    }
                                }
                            }
                        } else {
                            local_null += take as u64;
                            let g_bit = 1u64 << 63;
                            for &dc in &d_buf[..take] {
                                if dc != u32::MAX {
                                    let cell = &seen_masks[dc as usize];
                                    if (cell.load(AtomicOrdering::Relaxed) & g_bit) == 0 {
                                        cell.fetch_or(g_bit, AtomicOrdering::Relaxed);
                                    }
                                }
                            }
                        }
                        row += take;
                    }
                } else {
                    let tile_start = t * CT_TILE_ROWS;
                    let tile_len = (ps.row_count - tile_start).min(CT_TILE_ROWS);
                    let rows_sels: &[u16] = if ps.dense_unfiltered && ps.pgm_row_window.is_none() {
                        sel_buf.clear();
                        sel_buf.extend(0..tile_len as u16);
                        &sel_buf
                    } else if let Some(sels) = ps.phase1_sels {
                        &sels[t]
                    } else {
                        for (c, v) in str_cursors.iter_mut().zip(ps.views.iter()) {
                            c.reset_for_tile(v, t, tile_start);
                        }
                        let words =
                            init_tile_mask(&mut mask_buf, tile_start, tile_len, ps.pgm_row_window);
                        if !eval_bound_plan_on_tile(
                            &ps.bound_pred,
                            &ps.views,
                            t,
                            tile_start,
                            tile_len,
                            &mut mask_buf[..words],
                            &mut str_cursors,
                        )? {
                            continue;
                        }
                        compact_mask_to_sel_u16(&mask_buf, words, &mut sel_buf);
                        &sel_buf
                    };
                    if rows_sels.is_empty() {
                        continue;
                    }
                    if is_did_dict {
                        for &off in rows_sels {
                            let row = tile_start + off as usize;
                            let g_bit = if let Some(remap) = g_remap {
                                match g_reader.get(&ps.views[gv], row, ps.row_count) {
                                    Some(gc) => {
                                        let slot = remap[gc] as usize;
                                        local_counts[slot] += 1;
                                        1u64 << slot
                                    }
                                    None => {
                                        local_null += 1;
                                        1u64 << 63
                                    }
                                }
                            } else {
                                local_null += 1;
                                1u64 << 63
                            };
                            if let Some(dc) = d_reader.get(&ps.views[dv], row, ps.row_count) {
                                let cell = &seen_masks[dc];
                                if (cell.load(AtomicOrdering::Relaxed) & g_bit) == 0 {
                                    cell.fetch_or(g_bit, AtomicOrdering::Relaxed);
                                }
                            }
                        }
                    } else {
                        str_cursors[dv].reset_for_tile(&ps.views[dv], t, tile_start);
                        for &off in rows_sels {
                            let row = tile_start + off as usize;
                            let g_bit = if let Some(remap) = g_remap {
                                match g_reader.get(&ps.views[gv], row, ps.row_count) {
                                    Some(gc) => {
                                        let slot = remap[gc] as usize;
                                        local_counts[slot] += 1;
                                        1u64 << slot
                                    }
                                    None => {
                                        local_null += 1;
                                        1u64 << 63
                                    }
                                }
                            } else {
                                local_null += 1;
                                1u64 << 63
                            };
                            if let Some(db) =
                                read_view_bytes_at(&ps.views[dv], &mut str_cursors[dv], row)?
                            {
                                let dh = ct_hash_bytes(db);
                                if !sc.push(
                                    dh,
                                    db,
                                    |off, len| BitmaskStrDistItem {
                                        hash: dh,
                                        mask: g_bit,
                                        off,
                                        len,
                                    },
                                    mask_parts_ref,
                                ) {
                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            sc.flush_all(mask_parts_ref, wid);
            Ok((local_counts, local_null))
        })?;
        if fallback.load(AtomicOrdering::Relaxed) {
            return Ok(None);
        }
        for (lc, ln) in worker_counts {
            for (d, s) in total_group_counts.iter_mut().zip(lc) {
                *d += s;
            }
            total_null_group_count += ln;
        }

        // Pass 1B: For `DictStrFdbp` `did` segments, scatter EACH unique seen `did` ONCE (parallel)!
        let dict_segs: Vec<usize> = parsed
            .iter()
            .enumerate()
            .filter(|(_, ps)| !ps.did_seen_mask.is_empty())
            .map(|(i, _)| i)
            .collect();
        if !dict_segs.is_empty() {
            // If only 1 segment total and it's dict-encoded, we don't even need Pass 2!
            if parsed.len() == 1 {
                let mut dist_arr = [0u64; 64];
                for cell in &parsed[0].did_seen_mask {
                    let mut m = cell.load(AtomicOrdering::Relaxed);
                    while m != 0 {
                        let bit = m.trailing_zeros() as usize;
                        dist_arr[bit] += 1;
                        m &= m - 1;
                    }
                }
                for (i, d) in total_group_distincts.iter_mut().enumerate() {
                    *d = dist_arr[i];
                }
                total_null_group_distinct = dist_arr[63];
            } else {
                // Chunk dict ranges `(seg_pos, start_code, end_code)` across all CPU cores!
                let mut dict_chunks: Vec<(usize, usize, usize)> = Vec::new();
                for &sp in &dict_segs {
                    let dlen = parsed[sp].did_seen_mask.len();
                    let mut st = 0usize;
                    while st < dlen {
                        let en = (st + 8192).min(dlen);
                        dict_chunks.push((sp, st, en));
                        st = en;
                    }
                }
                let next_dc = AtomicUsize::new(0);
                let dc_ref = dict_chunks.as_slice();
                let next_dc_ref = &next_dc;
                let sc_workers = ct_worker_count().min(dict_chunks.len()).max(1);
                let _ = run_ct_workers(sc_workers, |wid| {
                    let mut sc =
                        RadixStrScatterBufs::<BitmaskStrDistItem>::new(num_parts, 32_768, 512);
                    loop {
                        if fb_ref.load(AtomicOrdering::Relaxed) {
                            break;
                        }
                        let pos = next_dc_ref.fetch_add(1, AtomicOrdering::Relaxed);
                        if pos >= dc_ref.len() {
                            break;
                        }
                        let (sp, st, en) = dc_ref[pos];
                        let ps = &parsed_ref[sp];
                        let dict = ps.views[ps.dv].dict_entries().unwrap();
                        let masks = &ps.did_seen_mask;
                        for c in st..en {
                            let m = masks[c].load(AtomicOrdering::Relaxed);
                            if m != 0 {
                                let db = dict[c];
                                let dh = ct_hash_bytes(db);
                                if !sc.push(
                                    dh,
                                    db,
                                    |off, len| BitmaskStrDistItem {
                                        hash: dh,
                                        mask: m,
                                        off,
                                        len,
                                    },
                                    mask_parts_ref,
                                ) {
                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                    break;
                                }
                            }
                        }
                    }
                    sc.flush_all(mask_parts_ref, wid);
                    Ok(())
                })?;
                if fallback.load(AtomicOrdering::Relaxed) {
                    return Ok(None);
                }
            }
        }

        // Pass 2: Parallel L1/L2-resident dedup across `0..num_parts` (skipped if 1-seg dict shortcut ran)!
        let ran_single_seg_dict_shortcut = parsed.len() == 1 && !parsed[0].did_seen_mask.is_empty();
        if !ran_single_seg_dict_shortcut {
            let p2_workers = ct_worker_count().min(num_parts).max(1);
            let next_p = AtomicUsize::new(0);
            let next_p_ref = &next_p;
            let part_dists: Vec<[u64; 64]> = run_ct_workers(p2_workers, |_| {
                let mut map = FlatStrBitmaskMap::with_capacity(512, 16_384);
                let mut local_dist = [0u64; 64];
                loop {
                    if fb_ref.load(AtomicOrdering::Relaxed) {
                        break;
                    }
                    let p = next_p_ref.fetch_add(1, AtomicOrdering::Relaxed);
                    if p >= num_parts {
                        break;
                    }
                    ct_query_check()?;
                    let chunks = mask_parts_ref.take_part(p);
                    if chunks.is_empty() {
                        continue;
                    }
                    map.clear();
                    for chunk in chunks {
                        let bytes = chunk.bytes.as_slice();
                        for it in &chunk.items {
                            let st = it.off as usize;
                            let s = &bytes[st..st + it.len as usize];
                            if !map.add_mask(s, it.hash, it.mask) {
                                fb_ref.store(true, AtomicOrdering::Relaxed);
                                break;
                            }
                        }
                    }
                    map.accumulate_group_distincts(&mut local_dist);
                }
                Ok(local_dist)
            })?;
            if fallback.load(AtomicOrdering::Relaxed) {
                return Ok(None);
            }
            for pd in part_dists {
                for (i, d) in total_group_distincts.iter_mut().enumerate() {
                    *d += pd[i];
                }
                total_null_group_distinct += pd[63];
            }
        }
    } else {
        // General low-card path (`64 <= G <= 4096`): scatter `(g_slot, did_bytes)` into `P`-way radix!
        let slot_parts: RadixStrChunks<SlotStrDistItem> = RadixStrChunks::new(num_parts);
        let slot_parts_ref = &slot_parts;

        let worker_counts: Vec<(Vec<u64>, u64)> = run_ct_workers(workers, |wid| {
            let mut local_counts = vec![0u64; num_groups];
            let mut local_null = 0u64;
            let mut sc = RadixStrScatterBufs::<SlotStrDistItem>::new(num_parts, 32_768, 512);
            let mut mask_buf = Vec::new();
            let mut sel_buf = Vec::new();
            let mut g_reader = CachedDictCodeBlockReader::new();
            let mut str_cursors: Vec<CtTileStrCursor<'_>> = Vec::new();
            let mut last_seg: Option<usize> = None;

            loop {
                if fb_ref.load(AtomicOrdering::Relaxed) {
                    break;
                }
                let pos = next_ft_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if pos >= ft_ref.len() {
                    break;
                }
                let (seg_pos, t) = ft_ref[pos];
                let ps = &parsed_ref[seg_pos];
                if last_seg != Some(seg_pos) {
                    str_cursors.clear();
                    str_cursors.resize_with(ps.views.len(), CtTileStrCursor::new_empty);
                    g_reader.reset();
                    last_seg = Some(seg_pos);
                }
                let gv = ps.gv;
                let dv = ps.dv;
                let g_remap = ps.g_code_to_slot.as_deref();
                let tile_start = t * CT_TILE_ROWS;
                let tile_len = (ps.row_count - tile_start).min(CT_TILE_ROWS);
                let rows_sels: &[u16] = if ps.dense_unfiltered && ps.pgm_row_window.is_none() {
                    sel_buf.clear();
                    sel_buf.extend(0..tile_len as u16);
                    &sel_buf
                } else if let Some(sels) = ps.phase1_sels {
                    &sels[t]
                } else {
                    for (c, v) in str_cursors.iter_mut().zip(ps.views.iter()) {
                        c.reset_for_tile(v, t, tile_start);
                    }
                    let words =
                        init_tile_mask(&mut mask_buf, tile_start, tile_len, ps.pgm_row_window);
                    if !eval_bound_plan_on_tile(
                        &ps.bound_pred,
                        &ps.views,
                        t,
                        tile_start,
                        tile_len,
                        &mut mask_buf[..words],
                        &mut str_cursors,
                    )? {
                        continue;
                    }
                    compact_mask_to_sel_u16(&mask_buf, words, &mut sel_buf);
                    &sel_buf
                };
                if rows_sels.is_empty() {
                    continue;
                }
                str_cursors[dv].reset_for_tile(&ps.views[dv], t, tile_start);
                for &off in rows_sels {
                    let row = tile_start + off as usize;
                    let g_slot = if let Some(remap) = g_remap {
                        match g_reader.get(&ps.views[gv], row, ps.row_count) {
                            Some(gc) => {
                                let slot = remap[gc];
                                local_counts[slot as usize] += 1;
                                slot
                            }
                            None => {
                                local_null += 1;
                                NULL_SLOT
                            }
                        }
                    } else {
                        local_null += 1;
                        NULL_SLOT
                    };
                    if let Some(db) = read_view_bytes_at(&ps.views[dv], &mut str_cursors[dv], row)?
                    {
                        let dh = ct_hash_bytes(db);
                        let ph = FlatPairSet::hash_pair(g_slot as i64, dh as i64);
                        if !sc.push(
                            ph,
                            db,
                            |off, len| SlotStrDistItem {
                                hash: ph,
                                g_slot,
                                off,
                                len,
                                _pad: 0,
                            },
                            slot_parts_ref,
                        ) {
                            fb_ref.store(true, AtomicOrdering::Relaxed);
                            break;
                        }
                    }
                }
            }
            sc.flush_all(slot_parts_ref, wid);
            Ok((local_counts, local_null))
        })?;
        if fallback.load(AtomicOrdering::Relaxed) {
            return Ok(None);
        }
        for (lc, ln) in worker_counts {
            for (d, s) in total_group_counts.iter_mut().zip(lc) {
                *d += s;
            }
            total_null_group_count += ln;
        }

        let p2_workers = ct_worker_count().min(num_parts).max(1);
        let next_p = AtomicUsize::new(0);
        let next_p_ref = &next_p;
        let part_dists: Vec<(Vec<u64>, u64)> = run_ct_workers(p2_workers, |_| {
            let mut set = FlatSlotStrDistSet::with_capacity(512, 16_384);
            let mut local_dist = vec![0u64; num_groups];
            let mut local_null_dist = 0u64;
            loop {
                if fb_ref.load(AtomicOrdering::Relaxed) {
                    break;
                }
                let p = next_p_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if p >= num_parts {
                    break;
                }
                ct_query_check()?;
                let chunks = slot_parts_ref.take_part(p);
                if chunks.is_empty() {
                    continue;
                }
                set.clear();
                for chunk in chunks {
                    let bytes = chunk.bytes.as_slice();
                    for it in &chunk.items {
                        let st = it.off as usize;
                        let s = &bytes[st..st + it.len as usize];
                        match set.insert_pair(it.g_slot, s, it.hash) {
                            Some(true) => {
                                if it.g_slot == NULL_SLOT {
                                    local_null_dist += 1;
                                } else {
                                    local_dist[it.g_slot as usize] += 1;
                                }
                            }
                            Some(false) => {}
                            None => {
                                fb_ref.store(true, AtomicOrdering::Relaxed);
                                break;
                            }
                        }
                    }
                }
            }
            Ok((local_dist, local_null_dist))
        })?;
        if fallback.load(AtomicOrdering::Relaxed) {
            return Ok(None);
        }
        for (ld, lnd) in part_dists {
            for (d, s) in total_group_distincts.iter_mut().zip(ld) {
                *d += s;
            }
            total_null_group_distinct += lnd;
        }
    }

    // Build final rows!
    let mut rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = Vec::with_capacity(num_groups + 1);
    for (g, bytes) in group_strs.iter().enumerate() {
        let cnt = total_group_counts[g];
        if cnt == 0 {
            continue;
        }
        let dist = total_group_distincts[g];
        let vals: Vec<JsonValue> = aggs
            .iter()
            .map(|a| match a {
                CustomFastAgg::CountStar => JsonValue::Int(cnt as i64),
                CustomFastAgg::CountDistinctCol(_) => JsonValue::Int(dist as i64),
                _ => JsonValue::Null,
            })
            .collect();
        rows.push((
            vec![JsonValue::String(
                String::from_utf8_lossy(bytes).into_owned(),
            )],
            vals,
        ));
    }
    if total_null_group_count > 0 {
        let vals: Vec<JsonValue> = aggs
            .iter()
            .map(|a| match a {
                CustomFastAgg::CountStar => JsonValue::Int(total_null_group_count as i64),
                CustomFastAgg::CountDistinctCol(_) => JsonValue::Int(total_null_group_distinct as i64),
                _ => JsonValue::Null,
            })
            .collect();
        rows.push((vec![JsonValue::Null], vals));
    }
    apply_final_rows_topk(&mut rows, top_k);
    Ok(Some((rows, total_pgm_sk)))
}

// =============================================================================
// L1 Flat Array Engine (JSONBench Q3): `(DictStrFdbp, ExtractHour[Micro]) + COUNT(*)`
// =============================================================================

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(super) fn execute_multi_seg_dict_str_extract_hour_count(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    pred_plan: &CompiledCtPlan<'_>,
    load_col_indices: &[usize],
    str_col_idx: usize,
    ts_col_idx: usize,
    is_micro: bool,
    str_first: bool,
    top_k: Option<&CtAggTopK>,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<(Vec<(Vec<JsonValue>, Vec<JsonValue>)>, u64)>> {
    const MAX_FLAT_DICT: usize = 16_384;
    const HOURS_STRIDE: usize = 25; // 0..24 = UTC hour, 24 = NULL timestamp

    if active_segs.is_empty() {
        return Ok(Some((Vec::new(), 0)));
    }

    let mut ready_segs: Vec<FlatPreparedSeg> = Vec::with_capacity(active_segs.len());
    let mut total_pgm_sk = 0u64;
    if active_segs.len() == 1 && !active_segs[0].is_remote() {
        let full_w = ct_worker_count().max(1);
        for (seg_idx, &seg) in active_segs.iter().enumerate() {
            let Some(prep) = prepare_segment_raw_for_multi_agg(
                seg,
                schema,
                pred_plan,
                load_col_indices,
                key_ring,
                block_cache,
                full_w,
            )?
            else {
                return Ok(None);
            };
            match prep {
                PreparedSegRaw::Empty(sk) => total_pgm_sk = total_pgm_sk.saturating_add(sk),
                PreparedSegRaw::Ready {
                    raw_blocks,
                    active_col_indices,
                    pgm_row_window,
                    tile_range,
                    phase1_sels,
                    pgm_tiles_skipped,
                } => {
                    total_pgm_sk = total_pgm_sk.saturating_add(pgm_tiles_skipped);
                    ready_segs.push(FlatPreparedSeg {
                        seg_idx,
                        raw_blocks,
                        active_col_indices,
                        pgm_row_window,
                        tile_range,
                        phase1_sels,
                    });
                }
            }
        }
    } else {
        let (seg_w, per_seg_w) = multi_seg_worker_plan(active_segs);
        let preps = run_ct_tasks(active_segs.len(), seg_w, |seg_idx| {
            prepare_segment_raw_for_multi_agg(
                active_segs[seg_idx],
                schema,
                pred_plan,
                load_col_indices,
                key_ring,
                block_cache,
                per_seg_w,
            )
        })?;
        for (seg_idx, prep_opt) in preps.into_iter().enumerate() {
            let Some(prep) = prep_opt else {
                return Ok(None);
            };
            match prep {
                PreparedSegRaw::Empty(sk) => total_pgm_sk = total_pgm_sk.saturating_add(sk),
                PreparedSegRaw::Ready {
                    raw_blocks,
                    active_col_indices,
                    pgm_row_window,
                    tile_range,
                    phase1_sels,
                    pgm_tiles_skipped,
                } => {
                    total_pgm_sk = total_pgm_sk.saturating_add(pgm_tiles_skipped);
                    ready_segs.push(FlatPreparedSeg {
                        seg_idx,
                        raw_blocks,
                        active_col_indices,
                        pgm_row_window,
                        tile_range,
                        phase1_sels,
                    });
                }
            }
        }
    }
    if ready_segs.is_empty() {
        return Ok(Some((Vec::new(), total_pgm_sk)));
    }

    let mut group_strs: Vec<Box<[u8]>> = Vec::new();
    let mut group_map: CtFastHashMap<Box<[u8]>, u32> =
        HashMap::with_hasher(CtBuildHasher::default());

    struct ParsedQ3Seg<'a> {
        row_count: usize,
        views: Vec<CtBlockView<'a>>,
        sv: usize,
        tv: usize,
        bound_pred: BoundTilePlan<'a>,
        pgm_row_window: Option<(usize, usize)>,
        phase1_sels: Option<&'a [Vec<u16>]>,
        dense_unfiltered: bool,
        s_code_to_slot: Option<Vec<u32>>,
    }

    let mut parsed: Vec<ParsedQ3Seg<'_>> = Vec::with_capacity(ready_segs.len());
    let mut flat_tiles: Vec<(usize, usize)> = Vec::new();
    let mut flat_work_rows = 0usize;

    for rseg in &ready_segs {
        let seg = active_segs[rseg.seg_idx];
        let row_count = seg.row_count as usize;
        let Some((views, col_idx_to_view)) = parse_prepared_views(
            &rseg.raw_blocks,
            &rseg.active_col_indices,
            schema,
            row_count,
            seg,
            key_ring,
            block_cache,
        )?
        else {
            return Ok(None);
        };
        let sv = col_idx_to_view[&str_col_idx];
        let tv = col_idx_to_view[&ts_col_idx];
        if !views[tv].is_int_col() {
            return Ok(None);
        }
        let s_code_to_slot = if let Some(dict) = views[sv].dict_entries() {
            let mut remap = Vec::with_capacity(dict.len());
            for &entry in dict {
                if let Some(&slot) = group_map.get(entry) {
                    remap.push(slot);
                } else {
                    if group_strs.len() >= MAX_FLAT_DICT {
                        return Ok(None);
                    }
                    let slot = group_strs.len() as u32;
                    let boxed: Box<[u8]> = entry.to_vec().into_boxed_slice();
                    group_strs.push(boxed.clone());
                    group_map.insert(boxed, slot);
                    remap.push(slot);
                }
            }
            Some(remap)
        } else if matches!(views[sv], CtBlockView::PlainStr { body, .. } if body.len() == row_count.div_ceil(8))
        {
            None
        } else {
            return Ok(None);
        };
        let bound_pred =
            BoundTilePlan::bind_for_seg(pred_plan, &col_idx_to_view, &views, seg, schema);
        if bound_pred.always_false {
            continue;
        }
        let sels_ref = rseg.phase1_sels.as_deref();
        let dense_unfiltered = sels_ref.is_none() && bound_pred.is_empty();
        let seg_pos = parsed.len();
        let (ts, te) = rseg.tile_range;
        for t in ts..te {
            let rows_in_t = if let Some(s) = sels_ref {
                s[t].len()
            } else {
                (row_count - t * CT_TILE_ROWS).min(CT_TILE_ROWS)
            };
            if rows_in_t > 0 {
                flat_tiles.push((seg_pos, t));
                flat_work_rows = flat_work_rows.saturating_add(rows_in_t);
            }
        }
        parsed.push(ParsedQ3Seg {
            row_count,
            views,
            sv,
            tv,
            bound_pred,
            pgm_row_window: rseg.pgm_row_window,
            phase1_sels: sels_ref,
            dense_unfiltered,
            s_code_to_slot,
        });
    }

    if flat_tiles.is_empty() {
        return Ok(Some((Vec::new(), total_pgm_sk)));
    }

    let num_str_slots = group_strs.len();
    let null_str_slot = num_str_slots;
    let table_len = (num_str_slots + 1) * HOURS_STRIDE;

    let workers = ct_worker_count()
        .min(flat_tiles.len())
        .min(flat_work_rows.div_ceil(2048).max(1))
        .max(1);
    let parsed_ref = parsed.as_slice();
    let ft_ref = flat_tiles.as_slice();
    let next_ft = AtomicUsize::new(0);
    let next_ft_ref = &next_ft;

    #[inline(always)]
    fn fast_hour_slot(ts: i64, is_micro: bool) -> usize {
        if is_micro {
            if ts >= 0 {
                (((ts as u64 / 1_000_000) % 86_400) / 3_600) as usize
            } else {
                epoch_us_i64_to_hour_of_day(ts) as usize
            }
        } else {
            epoch_i64_to_hour_of_day(ts) as usize
        }
    }

    let partials: Vec<Vec<u64>> = run_ct_workers(workers, |_| {
        let mut counts = vec![0u64; table_len];
        let mut mask_buf = Vec::new();
        let mut sel_buf = Vec::new();
        let mut c_buf = [u32::MAX; 128];
        let mut t_buf = [0i64; 128];
        let mut c_reader = CachedDictCodeBlockReader::new();
        let mut t_reader = CachedI64BlockReader::new();
        let mut str_cursors: Vec<CtTileStrCursor<'_>> = Vec::new();
        let mut last_seg: Option<usize> = None;

        loop {
            let pos = next_ft_ref.fetch_add(1, AtomicOrdering::Relaxed);
            if pos >= ft_ref.len() {
                break;
            }
            let (seg_pos, t) = ft_ref[pos];
            let ps = &parsed_ref[seg_pos];
            if last_seg != Some(seg_pos) {
                str_cursors.clear();
                str_cursors.resize_with(ps.views.len(), CtTileStrCursor::new_empty);
                c_reader.reset();
                t_reader.reset();
                last_seg = Some(seg_pos);
            }
            let sv = ps.sv;
            let tv = ps.tv;
            let s_remap = ps.s_code_to_slot.as_deref();
            let tv_nbm = ps.views[tv].null_bitmap();

            if ps.dense_unfiltered {
                let start = t * CT_TILE_ROWS;
                let len = (ps.row_count - start).min(CT_TILE_ROWS);
                let (r_lo, r_hi) = if let Some((w_lo, w_hi)) = ps.pgm_row_window {
                    (w_lo.max(start), w_hi.min(start + len))
                } else {
                    (start, start + len)
                };
                let mut row = r_lo;
                while row < r_hi {
                    let take = (r_hi - row).min(128);
                    ps.views[tv].unpack_i64_range(row, take, &mut t_buf[..take]);
                    if let Some(remap) = s_remap {
                        ps.views[sv].unpack_dict_codes_range(row, take, &mut c_buf[..take]);
                        if let Some(nbm) = tv_nbm {
                            for j in 0..take {
                                let r = row + j;
                                let s_slot = if c_buf[j] == u32::MAX {
                                    null_str_slot
                                } else {
                                    remap[c_buf[j] as usize] as usize
                                };
                                let h_slot = if (nbm[r >> 3] & (1u8 << (r & 7))) != 0 {
                                    24
                                } else {
                                    fast_hour_slot(t_buf[j], is_micro)
                                };
                                counts[s_slot * HOURS_STRIDE + h_slot] += 1;
                            }
                        } else {
                            for j in 0..take {
                                let s_slot = if c_buf[j] == u32::MAX {
                                    null_str_slot
                                } else {
                                    remap[c_buf[j] as usize] as usize
                                };
                                let h_slot = fast_hour_slot(t_buf[j], is_micro);
                                counts[s_slot * HOURS_STRIDE + h_slot] += 1;
                            }
                        }
                    } else {
                        for (j, &ts_v) in t_buf.iter().enumerate().take(take) {
                            let r = row + j;
                            let h_slot = if tv_nbm
                                .is_some_and(|nbm| (nbm[r >> 3] & (1u8 << (r & 7))) != 0)
                            {
                                24
                            } else {
                                fast_hour_slot(ts_v, is_micro)
                            };
                            counts[null_str_slot * HOURS_STRIDE + h_slot] += 1;
                        }
                    }
                    row += take;
                }
            } else {
                let tile_start = t * CT_TILE_ROWS;
                let tile_len = (ps.row_count - tile_start).min(CT_TILE_ROWS);
                let rows_sels: &[u16] = if let Some(sels) = ps.phase1_sels {
                    &sels[t]
                } else {
                    for (c, v) in str_cursors.iter_mut().zip(ps.views.iter()) {
                        c.reset_for_tile(v, t, tile_start);
                    }
                    let words =
                        init_tile_mask(&mut mask_buf, tile_start, tile_len, ps.pgm_row_window);
                    if !eval_bound_plan_on_tile(
                        &ps.bound_pred,
                        &ps.views,
                        t,
                        tile_start,
                        tile_len,
                        &mut mask_buf[..words],
                        &mut str_cursors,
                    )? {
                        continue;
                    }
                    compact_mask_to_sel_u16(&mask_buf, words, &mut sel_buf);
                    &sel_buf
                };
                if rows_sels.is_empty() {
                    continue;
                }
                for &off in rows_sels {
                    let row = tile_start + off as usize;
                    let s_slot = if let Some(remap) = s_remap {
                        match c_reader.get(&ps.views[sv], row, ps.row_count) {
                            Some(gc) => remap[gc] as usize,
                            None => null_str_slot,
                        }
                    } else {
                        null_str_slot
                    };
                    let h_slot = match t_reader.get(&ps.views[tv], row, ps.row_count) {
                        Some(ts) => fast_hour_slot(ts, is_micro),
                        None => 24,
                    };
                    counts[s_slot * HOURS_STRIDE + h_slot] += 1;
                }
            }
        }
        Ok(counts)
    })?;

    let mut merged = vec![0u64; table_len];
    for p in partials {
        for (d, s) in merged.iter_mut().zip(p) {
            *d += s;
        }
    }

    let mut rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = Vec::new();
    for s_slot in 0..=num_str_slots {
        let base = s_slot * HOURS_STRIDE;
        let mut s_val_opt: Option<JsonValue> = None;
        for h in 0..HOURS_STRIDE {
            let c = merged[base + h];
            if c == 0 {
                continue;
            }
            let sv = s_val_opt.get_or_insert_with(|| {
                group_strs.get(s_slot).map_or(JsonValue::Null, |b| {
                    JsonValue::String(String::from_utf8_lossy(b).into_owned())
                })
            });
            let hv = if h == 24 {
                JsonValue::Null
            } else {
                JsonValue::Int(h as i64)
            };
            let gkeys = if str_first {
                vec![sv.clone(), hv]
            } else {
                vec![hv, sv.clone()]
            };
            rows.push((gkeys, vec![JsonValue::Int(c as i64)]));
        }
    }
    apply_final_rows_topk(&mut rows, top_k);
    Ok(Some((rows, total_pgm_sk)))
}

// =============================================================================
// Radix Engine 7 (JSONBench Q4 & Q5): 256-Way Lock-Free `1-Str GROUP BY + MIN/MAX(Int64)`
// =============================================================================

/// Exact 32-byte scatter & Pass-2 open-addressed slot for `1-Str + MIN(i64) / MAX(i64)` (`Q4`/`Q5`).
/// - `hash == 0` is the empty sentinel; occupied slots store `h | 1`.
/// - Bit 31 of `len_flags` = `has_val` (`1` if at least one non-null `i64` was observed for this key).
#[derive(Clone, Copy)]
pub(super) struct StrMinMaxSlot {
    pub(super) hash: u64,
    pub(super) min_v: i64,
    pub(super) max_v: i64,
    pub(super) off: u32,
    pub(super) len_flags: u32,
}
const _: () = assert!(std::mem::size_of::<StrMinMaxSlot>() == 32);

impl StrMinMaxSlot {
    const EMPTY: Self = Self {
        hash: 0,
        min_v: i64::MAX,
        max_v: i64::MIN,
        off: 0,
        len_flags: 0,
    };
    const HAS_VAL_BIT: u32 = 1u32 << 31;
    const LEN_MASK: u32 = !Self::HAS_VAL_BIT;

    #[inline(always)]
    pub(super) fn str_len(self) -> usize {
        (self.len_flags & Self::LEN_MASK) as usize
    }

    #[inline(always)]
    pub(super) fn has_val(self) -> bool {
        (self.len_flags & Self::HAS_VAL_BIT) != 0
    }
}

/// Worker-reusable L2-resident `bytes -> (min_i64, max_i64, has_val)` open-addressed table for Q4/Q5 Pass 2!
pub(super) struct FlatStrMinMaxMap {
    arena: Vec<u8>,
    slots: Vec<StrMinMaxSlot>,
    mask: usize,
    pub(super) len: usize,
}

impl FlatStrMinMaxMap {
    #[inline]
    pub(super) fn with_capacity(est_keys: usize, est_arena: usize) -> Self {
        let cap = est_keys.saturating_mul(2).max(16).next_power_of_two();
        Self {
            arena: Vec::with_capacity(est_arena),
            slots: vec![StrMinMaxSlot::EMPTY; cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill(StrMinMaxSlot::EMPTY);
            self.arena.clear();
            self.len = 0;
        }
    }

    #[inline(always)]
    pub(super) fn merge_item(
        &mut self,
        s: &[u8],
        raw_hash: u64,
        min_v: i64,
        max_v: i64,
        has_val: bool,
    ) -> bool {
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let stored_h = raw_hash | 1;
        let mut idx = (stored_h as usize) & self.mask;
        loop {
            let sh = self.slots[idx].hash;
            if sh == 0 {
                let Some(end) = self.arena.len().checked_add(s.len()) else {
                    return false;
                };
                if end >= u32::MAX as usize || s.len() > StrMinMaxSlot::LEN_MASK as usize {
                    return false;
                }
                let off = self.arena.len() as u32;
                self.arena.extend_from_slice(s);
                self.slots[idx] = StrMinMaxSlot {
                    hash: stored_h,
                    min_v: if has_val { min_v } else { i64::MAX },
                    max_v: if has_val { max_v } else { i64::MIN },
                    off,
                    len_flags: (s.len() as u32)
                        | if has_val {
                            StrMinMaxSlot::HAS_VAL_BIT
                        } else {
                            0
                        },
                };
                self.len += 1;
                return true;
            }
            if sh == stored_h && self.slots[idx].str_len() == s.len() {
                let st = self.slots[idx].off as usize;
                if s.is_empty() || &self.arena[st..st + s.len()] == s {
                    if has_val {
                        let sl = &mut self.slots[idx];
                        if sl.has_val() {
                            if min_v < sl.min_v {
                                sl.min_v = min_v;
                            }
                            if max_v > sl.max_v {
                                sl.max_v = max_v;
                            }
                        } else {
                            sl.min_v = min_v;
                            sl.max_v = max_v;
                            sl.len_flags |= StrMinMaxSlot::HAS_VAL_BIT;
                        }
                    }
                    return true;
                }
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![StrMinMaxSlot::EMPTY; new_cap];
        for &s in &self.slots {
            if s.hash != 0 {
                let mut idx = (s.hash as usize) & new_mask;
                while new_slots[idx].hash != 0 {
                    idx = (idx + 1) & new_mask;
                }
                new_slots[idx] = s;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    #[inline(always)]
    pub(super) fn slice_of(&self, slot: &StrMinMaxSlot) -> &[u8] {
        let n = slot.str_len();
        if n == 0 {
            return &[];
        }
        let st = slot.off as usize;
        &self.arena[st..st + n]
    }
}

/// 256-way lock-free radix fast lane for `1-Str GROUP BY` + `MIN(Int64) / MAX(Int64)` on the
/// same integer column (`JSONBench Q4` & `Q5`!), eliminating 32-mutex contention on ~2M unique
/// `did`s AND extracting parallel per-partition Top-K (`MIN ASC` or `MAX - MIN DESC`) BEFORE
/// `JsonValue::String` materialization!
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(super) fn try_execute_multi_seg_1str_minmax_int_radix(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    pred_plan: &CompiledCtPlan<'_>,
    load_col_indices: &[usize],
    col_idx_by_low: &CtFastHashMap<String, usize>,
    group_col_idx: usize,
    aggs: &[CustomFastAgg],
    top_k: Option<&CtAggTopK>,
    span_top_k: Option<&CtAggSpanTopK>,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<(Vec<(Vec<JsonValue>, Vec<JsonValue>)>, u64)>> {
    if active_segs.is_empty() || aggs.is_empty() {
        return Ok(None);
    }
    // Check that EVERY agg is `MinCol(c)` or `MaxCol(c)` on the SAME declared Int64 column `val_col_idx`.
    let mut val_col_idx_opt: Option<usize> = None;
    let mut agg_is_max: Vec<bool> = Vec::with_capacity(aggs.len());
    for agg in aggs {
        let (c, is_max) = match agg {
            CustomFastAgg::MinCol(c) => (c.as_str(), false),
            CustomFastAgg::MaxCol(c) => (c.as_str(), true),
            _ => return Ok(None),
        };
        let Some(&ci) = col_idx_by_low.get(&c.to_ascii_lowercase()) else {
            return Ok(None);
        };
        if !is_declared_int_non_temporal(&schema.columns[ci].col_type) {
            return Ok(None);
        }
        if let Some(prev) = val_col_idx_opt {
            if prev != ci {
                return Ok(None);
            }
        } else {
            val_col_idx_opt = Some(ci);
        }
        agg_is_max.push(is_max);
    }
    let val_col_idx = val_col_idx_opt.unwrap();

    let total_rows = total_active_rows(active_segs);
    let num_parts = adaptive_radix_parts(total_rows, 64, 256, 256);
    let radix_parts: RadixStrChunks<StrMinMaxSlot> = RadixStrChunks::new(num_parts);
    let radix_parts_ref = &radix_parts;
    let pgm_skipped = AtomicU64::new(0);
    let fallback = AtomicBool::new(false);
    let pgm_ref = &pgm_skipped;
    let fb_ref = &fallback;

    // Pass 1: Lock-free parallel scan into `radix_parts`!
    // Uses flat `(seg, tile)` scheduling for local `active_segs.len() < ct_worker_count()`, and
    // segment-parallel workers for `>= ct_worker_count()` (e.g. 100M 100-segment JSONBench!).
    #[derive(Clone, Copy)]
    struct NullGroupMinMax {
        seen: bool,
        has_val: bool,
        min_v: i64,
        max_v: i64,
    }
    impl NullGroupMinMax {
        const EMPTY: Self = Self {
            seen: false,
            has_val: false,
            min_v: i64::MAX,
            max_v: i64::MIN,
        };
        #[inline(always)]
        fn add(&mut self, v_opt: Option<i64>) {
            self.seen = true;
            if let Some(v) = v_opt {
                if self.has_val {
                    if v < self.min_v {
                        self.min_v = v;
                    }
                    if v > self.max_v {
                        self.max_v = v;
                    }
                } else {
                    self.min_v = v;
                    self.max_v = v;
                    self.has_val = true;
                }
            }
        }
        #[inline(always)]
        fn merge(&mut self, other: Self) {
            if other.seen {
                self.seen = true;
                if other.has_val {
                    if self.has_val {
                        self.min_v = self.min_v.min(other.min_v);
                        self.max_v = self.max_v.max(other.max_v);
                    } else {
                        self.min_v = other.min_v;
                        self.max_v = other.max_v;
                        self.has_val = true;
                    }
                }
            }
        }
    }

    let mut null_agg = NullGroupMinMax::EMPTY;

    let use_flat = active_segs.len() < ct_worker_count() && !active_segs.iter().any(|s| s.is_remote());
    if use_flat {
        let mut ready_segs: Vec<FlatPreparedSeg> = Vec::with_capacity(active_segs.len());
        let mut sk_sum = 0u64;
        if active_segs.len() == 1 {
            let full_w = ct_worker_count().max(1);
            for (seg_idx, &seg) in active_segs.iter().enumerate() {
                let Some(prep) = prepare_segment_raw_for_multi_agg(
                    seg,
                    schema,
                    pred_plan,
                    load_col_indices,
                    key_ring,
                    block_cache,
                    full_w,
                )?
                else {
                    return Ok(None);
                };
                match prep {
                    PreparedSegRaw::Empty(sk) => sk_sum = sk_sum.saturating_add(sk),
                    PreparedSegRaw::Ready {
                        raw_blocks,
                        active_col_indices,
                        pgm_row_window,
                        tile_range,
                        phase1_sels,
                        pgm_tiles_skipped,
                    } => {
                        sk_sum = sk_sum.saturating_add(pgm_tiles_skipped);
                        ready_segs.push(FlatPreparedSeg {
                            seg_idx,
                            raw_blocks,
                            active_col_indices,
                            pgm_row_window,
                            tile_range,
                            phase1_sels,
                        });
                    }
                }
            }
        } else {
            let (seg_w, per_seg_w) = multi_seg_worker_plan(active_segs);
            let preps = run_ct_tasks(active_segs.len(), seg_w, |seg_idx| {
                prepare_segment_raw_for_multi_agg(
                    active_segs[seg_idx],
                    schema,
                    pred_plan,
                    load_col_indices,
                    key_ring,
                    block_cache,
                    per_seg_w,
                )
            })?;
            for (seg_idx, prep_opt) in preps.into_iter().enumerate() {
                let Some(prep) = prep_opt else {
                    return Ok(None);
                };
                match prep {
                    PreparedSegRaw::Empty(sk) => sk_sum = sk_sum.saturating_add(sk),
                    PreparedSegRaw::Ready {
                        raw_blocks,
                        active_col_indices,
                        pgm_row_window,
                        tile_range,
                        phase1_sels,
                        pgm_tiles_skipped,
                    } => {
                        sk_sum = sk_sum.saturating_add(pgm_tiles_skipped);
                        ready_segs.push(FlatPreparedSeg {
                            seg_idx,
                            raw_blocks,
                            active_col_indices,
                            pgm_row_window,
                            tile_range,
                            phase1_sels,
                        });
                    }
                }
            }
        }
        pgm_skipped.fetch_add(sk_sum, AtomicOrdering::Relaxed);
        if ready_segs.is_empty() {
            return Ok(Some((Vec::new(), sk_sum)));
        }

        struct ParsedQ45Seg<'a> {
            row_count: usize,
            views: Vec<CtBlockView<'a>>,
            gv: usize,
            vv: usize,
            bound_pred: BoundTilePlan<'a>,
            pgm_row_window: Option<(usize, usize)>,
            phase1_sels: Option<&'a [Vec<u16>]>,
            dense_unfiltered: bool,
            dict_len: Option<usize>,
        }
        let mut parsed: Vec<ParsedQ45Seg<'_>> = Vec::with_capacity(ready_segs.len());
        let mut flat_tiles: Vec<(usize, usize)> = Vec::new();
        let mut flat_work_rows = 0usize;

        for rseg in &ready_segs {
            let seg = active_segs[rseg.seg_idx];
            let row_count = seg.row_count as usize;
            let Some((views, col_idx_to_view)) = parse_prepared_views(
                &rseg.raw_blocks,
                &rseg.active_col_indices,
                schema,
                row_count,
                seg,
                key_ring,
                block_cache,
            )?
            else {
                return Ok(None);
            };
            let gv = col_idx_to_view[&group_col_idx];
            let vv = col_idx_to_view[&val_col_idx];
            if !view_is_str(&views[gv]) || !views[vv].is_int_col() {
                return Ok(None);
            }
            let bound_pred =
                BoundTilePlan::bind_for_seg(pred_plan, &col_idx_to_view, &views, seg, schema);
            if bound_pred.always_false {
                continue;
            }
            let sels_ref = rseg.phase1_sels.as_deref();
            let dense_unfiltered = sels_ref.is_none() && bound_pred.is_empty();
            let dict_len = views[gv].dict_entries().map(<[&[u8]]>::len);
            let seg_pos = parsed.len();
            let (ts, te) = rseg.tile_range;
            for t in ts..te {
                let rows_in_t = if let Some(s) = sels_ref {
                    s[t].len()
                } else {
                    (row_count - t * CT_TILE_ROWS).min(CT_TILE_ROWS)
                };
                if rows_in_t > 0 {
                    flat_tiles.push((seg_pos, t));
                    flat_work_rows = flat_work_rows.saturating_add(rows_in_t);
                }
            }
            parsed.push(ParsedQ45Seg {
                row_count,
                views,
                gv,
                vv,
                bound_pred,
                pgm_row_window: rseg.pgm_row_window,
                phase1_sels: sels_ref,
                dense_unfiltered,
                dict_len,
            });
        }

        if flat_tiles.is_empty() {
            return Ok(Some((Vec::new(), pgm_skipped.load(AtomicOrdering::Relaxed))));
        }

        let workers = ct_worker_count()
            .min(flat_tiles.len())
            .min(flat_work_rows.div_ceil(2048).max(1))
            .max(1);
        let parsed_ref = parsed.as_slice();
        let ft_ref = flat_tiles.as_slice();
        let next_ft = AtomicUsize::new(0);
        let next_ft_ref = &next_ft;

        let worker_nulls: Vec<NullGroupMinMax> = run_ct_workers(workers, |wid| {
            let mut sc = RadixStrScatterBufs::<StrMinMaxSlot>::new(num_parts, 32_768, 512);
            let mut w_null = NullGroupMinMax::EMPTY;
            let mut mask_buf = Vec::new();
            let mut sel_buf = Vec::new();
            let mut c_reader = CachedDictCodeBlockReader::new();
            let mut v_reader = CachedI64BlockReader::new();
            let mut str_cursors: Vec<CtTileStrCursor<'_>> = Vec::new();
            let mut last_seg: Option<usize> = None;
            // Per-worker flat dict pre-aggregation (only allocated when a segment has DictStr!)
            let mut dict_aggs: Vec<Option<(Vec<(i64, i64, u8)>, Vec<u32>)>> =
                vec![None; parsed_ref.len()];

            loop {
                if fb_ref.load(AtomicOrdering::Relaxed) {
                    break;
                }
                let pos = next_ft_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if pos >= ft_ref.len() {
                    break;
                }
                let (seg_pos, t) = ft_ref[pos];
                let ps = &parsed_ref[seg_pos];
                if last_seg != Some(seg_pos) {
                    str_cursors.clear();
                    str_cursors.resize_with(ps.views.len(), CtTileStrCursor::new_empty);
                    c_reader.reset();
                    v_reader.reset();
                    last_seg = Some(seg_pos);
                }
                let gv = ps.gv;
                let vv = ps.vv;
                let tile_start = t * CT_TILE_ROWS;
                let tile_len = (ps.row_count - tile_start).min(CT_TILE_ROWS);
                let rows_sels: &[u16] = if ps.dense_unfiltered && ps.pgm_row_window.is_none() {
                    sel_buf.clear();
                    sel_buf.extend(0..tile_len as u16);
                    &sel_buf
                } else if let Some(sels) = ps.phase1_sels {
                    &sels[t]
                } else {
                    for (c, v) in str_cursors.iter_mut().zip(ps.views.iter()) {
                        c.reset_for_tile(v, t, tile_start);
                    }
                    let words =
                        init_tile_mask(&mut mask_buf, tile_start, tile_len, ps.pgm_row_window);
                    if !eval_bound_plan_on_tile(
                        &ps.bound_pred,
                        &ps.views,
                        t,
                        tile_start,
                        tile_len,
                        &mut mask_buf[..words],
                        &mut str_cursors,
                    )? {
                        continue;
                    }
                    compact_mask_to_sel_u16(&mask_buf, words, &mut sel_buf);
                    &sel_buf
                };
                if rows_sels.is_empty() {
                    continue;
                }

                if let Some(dlen) = ps.dict_len
                    && dlen <= 4_096
                {
                    let (ref mut arr, ref mut touched) = *dict_aggs[seg_pos]
                        .get_or_insert_with(|| (vec![(i64::MAX, i64::MIN, 0u8); dlen], Vec::new()));
                    for &off in rows_sels {
                        let row = tile_start + off as usize;
                        let v_opt = v_reader.get(&ps.views[vv], row, ps.row_count);
                        if let Some(gc) = c_reader.get(&ps.views[gv], row, ps.row_count) {
                            let entry = &mut arr[gc];
                            if entry.2 == 0 {
                                touched.push(gc as u32);
                                if let Some(v) = v_opt {
                                    *entry = (v, v, 2);
                                } else {
                                    entry.2 = 1;
                                }
                            } else if let Some(v) = v_opt {
                                if entry.2 == 2 {
                                    if v < entry.0 {
                                        entry.0 = v;
                                    }
                                    if v > entry.1 {
                                        entry.1 = v;
                                    }
                                } else {
                                    *entry = (v, v, 2);
                                }
                            }
                        } else {
                            w_null.add(v_opt);
                        }
                    }
                } else if let Some(dict) = ps.views[gv].dict_entries() {
                    // High-card DictStr (`dlen > 4096`, e.g. 65k Bluesky `did`s): scatter directly
                    // from dictionary slice without allocating a 1.5 MiB array per worker × segment!
                    for &off in rows_sels {
                        let row = tile_start + off as usize;
                        let v_opt = v_reader.get(&ps.views[vv], row, ps.row_count);
                        if let Some(gc) = c_reader.get(&ps.views[gv], row, ps.row_count) {
                            let gb = dict[gc];
                            let gh = ct_hash_bytes(gb);
                            let (min_v, max_v, has_val) = match v_opt {
                                Some(v) => (v, v, true),
                                None => (i64::MAX, i64::MIN, false),
                            };
                            if !sc.push(
                                gh,
                                gb,
                                |off, len| StrMinMaxSlot {
                                    hash: gh,
                                    min_v,
                                    max_v,
                                    off,
                                    len_flags: len
                                        | if has_val {
                                            StrMinMaxSlot::HAS_VAL_BIT
                                        } else {
                                            0
                                        },
                                },
                                radix_parts_ref,
                            ) {
                                fb_ref.store(true, AtomicOrdering::Relaxed);
                                break;
                            }
                        } else {
                            w_null.add(v_opt);
                        }
                    }
                } else {
                    str_cursors[gv].reset_for_tile(&ps.views[gv], t, tile_start);
                    for &off in rows_sels {
                        let row = tile_start + off as usize;
                        let v_opt = v_reader.get(&ps.views[vv], row, ps.row_count);
                        if let Some(gb) =
                            read_view_bytes_at(&ps.views[gv], &mut str_cursors[gv], row)?
                        {
                            let gh = ct_hash_bytes(gb);
                            let (min_v, max_v, has_val) = match v_opt {
                                Some(v) => (v, v, true),
                                None => (i64::MAX, i64::MIN, false),
                            };
                            if !sc.push(
                                gh,
                                gb,
                                |off, len| StrMinMaxSlot {
                                    hash: gh,
                                    min_v,
                                    max_v,
                                    off,
                                    len_flags: len
                                        | if has_val {
                                            StrMinMaxSlot::HAS_VAL_BIT
                                        } else {
                                            0
                                        },
                                },
                                radix_parts_ref,
                            ) {
                                fb_ref.store(true, AtomicOrdering::Relaxed);
                                break;
                            }
                        } else {
                            w_null.add(v_opt);
                        }
                    }
                }
            }

            // Flush worker's touched dict entries into lock-free radix!
            for (seg_pos, opt) in dict_aggs.into_iter().enumerate() {
                if let Some((arr, touched)) = opt {
                    let dict = parsed_ref[seg_pos].views[parsed_ref[seg_pos].gv]
                        .dict_entries()
                        .unwrap();
                    for gc in touched {
                        let (min_v, max_v, st) = arr[gc as usize];
                        let has_val = st == 2;
                        let gb = dict[gc as usize];
                        let gh = ct_hash_bytes(gb);
                        if !sc.push(
                            gh,
                            gb,
                            |off, len| StrMinMaxSlot {
                                hash: gh,
                                min_v,
                                max_v,
                                off,
                                len_flags: len
                                    | if has_val {
                                        StrMinMaxSlot::HAS_VAL_BIT
                                    } else {
                                        0
                                    },
                            },
                            radix_parts_ref,
                        ) {
                            fb_ref.store(true, AtomicOrdering::Relaxed);
                            break;
                        }
                    }
                }
            }
            sc.flush_all(radix_parts_ref, wid);
            Ok(w_null)
        })?;
        if fallback.load(AtomicOrdering::Relaxed) {
            return Ok(None);
        }
        for wn in worker_nulls {
            null_agg.merge(wn);
        }
    } else {
        // Segment-parallel Pass 1 (`active_segs.len() >= ct_worker_count()`, e.g. 100M JSONBench!)
        let (seg_workers, per_seg_workers) = multi_seg_worker_plan(active_segs);
        let next_seg = AtomicUsize::new(0);
        let next_seg_ref = &next_seg;
        let worker_nulls: Vec<NullGroupMinMax> = run_ct_workers(seg_workers, |wid| {
            let mut sc = RadixStrScatterBufs::<StrMinMaxSlot>::new(num_parts, 32_768, 512);
            let mut w_null = NullGroupMinMax::EMPTY;
            let mut local_sk = 0u64;
            let mut mask_buf = Vec::new();
            let mut sel_buf = Vec::new();
            let mut c_reader = CachedDictCodeBlockReader::new();
            let mut v_reader = CachedI64BlockReader::new();

            loop {
                if fb_ref.load(AtomicOrdering::Relaxed) {
                    break;
                }
                let idx = next_seg_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if idx >= active_segs.len() {
                    break;
                }
                let seg = active_segs[idx];
                let Some(prep) = prepare_segment_raw_for_multi_agg(
                    seg,
                    schema,
                    pred_plan,
                    load_col_indices,
                    key_ring,
                    block_cache,
                    per_seg_workers,
                )?
                else {
                    fb_ref.store(true, AtomicOrdering::Relaxed);
                    break;
                };
                let PreparedSegRaw::Ready {
                    raw_blocks,
                    active_col_indices,
                    pgm_row_window,
                    tile_range: (tile_start, tile_end),
                    phase1_sels,
                    pgm_tiles_skipped,
                } = prep
                else {
                    if let PreparedSegRaw::Empty(sk) = prep {
                        local_sk = local_sk.saturating_add(sk);
                    }
                    continue;
                };
                local_sk = local_sk.saturating_add(pgm_tiles_skipped);
                let row_count = seg.row_count as usize;
                let Some((views, col_idx_to_view)) = parse_prepared_views(
                    &raw_blocks,
                    &active_col_indices,
                    schema,
                    row_count,
                    seg,
                    key_ring,
                    block_cache,
                )?
                else {
                    fb_ref.store(true, AtomicOrdering::Relaxed);
                    break;
                };
                let gv = col_idx_to_view[&group_col_idx];
                let vv = col_idx_to_view[&val_col_idx];
                if !view_is_str(&views[gv]) || !views[vv].is_int_col() {
                    fb_ref.store(true, AtomicOrdering::Relaxed);
                    break;
                }
                let bound_pred =
                    BoundTilePlan::bind_for_seg(pred_plan, &col_idx_to_view, &views, seg, schema);
                if bound_pred.always_false {
                    continue;
                }
                let sels_ref = phase1_sels.as_deref();
                let dense_unfiltered = sels_ref.is_none() && bound_pred.is_empty();
                let mut str_cursors: Vec<CtTileStrCursor<'_>> = (0..views.len())
                    .map(|_| CtTileStrCursor::new_empty())
                    .collect();
                c_reader.reset();
                v_reader.reset();

                let surv_est = sels_ref.map_or(row_count, |s| {
                    s[tile_start..tile_end].iter().map(Vec::len).sum()
                });
                if let Some(dict) = views[gv].dict_entries()
                    && (dict.len() <= 16_384 || surv_est > dict.len().saturating_mul(2))
                {
                    let mut arr = vec![(i64::MAX, i64::MIN, 0u8); dict.len()];
                    let mut touched: Vec<u32> = Vec::new();
                    for t in tile_start..tile_end {
                        let t_start = t * CT_TILE_ROWS;
                        let t_len = (row_count - t_start).min(CT_TILE_ROWS);
                        let rows_sels: &[u16] = if dense_unfiltered && pgm_row_window.is_none() {
                            sel_buf.clear();
                            sel_buf.extend(0..t_len as u16);
                            &sel_buf
                        } else if let Some(sels) = sels_ref {
                            &sels[t]
                        } else {
                            for (c, v) in str_cursors.iter_mut().zip(views.iter()) {
                                c.reset_for_tile(v, t, t_start);
                            }
                            let words = init_tile_mask(&mut mask_buf, t_start, t_len, pgm_row_window);
                            if !eval_bound_plan_on_tile(
                                &bound_pred,
                                &views,
                                t,
                                t_start,
                                t_len,
                                &mut mask_buf[..words],
                                &mut str_cursors,
                            )? {
                                continue;
                            }
                            compact_mask_to_sel_u16(&mask_buf, words, &mut sel_buf);
                            &sel_buf
                        };
                        for &off in rows_sels {
                            let row = t_start + off as usize;
                            let v_opt = v_reader.get(&views[vv], row, row_count);
                            if let Some(gc) = c_reader.get(&views[gv], row, row_count) {
                                let entry = &mut arr[gc];
                                if entry.2 == 0 {
                                    touched.push(gc as u32);
                                    if let Some(v) = v_opt {
                                        *entry = (v, v, 2);
                                    } else {
                                        entry.2 = 1;
                                    }
                                } else if let Some(v) = v_opt {
                                    if entry.2 == 2 {
                                        if v < entry.0 {
                                            entry.0 = v;
                                        }
                                        if v > entry.1 {
                                            entry.1 = v;
                                        }
                                    } else {
                                        *entry = (v, v, 2);
                                    }
                                }
                            } else {
                                w_null.add(v_opt);
                            }
                        }
                    }
                    for gc in touched {
                        let (min_v, max_v, st) = arr[gc as usize];
                        let has_val = st == 2;
                        let gb = dict[gc as usize];
                        let gh = ct_hash_bytes(gb);
                        if !sc.push(
                            gh,
                            gb,
                            |off, len| StrMinMaxSlot {
                                hash: gh,
                                min_v,
                                max_v,
                                off,
                                len_flags: len
                                    | if has_val {
                                        StrMinMaxSlot::HAS_VAL_BIT
                                    } else {
                                        0
                                    },
                            },
                            radix_parts_ref,
                        ) {
                            fb_ref.store(true, AtomicOrdering::Relaxed);
                            break;
                        }
                    }
                } else {
                    for t in tile_start..tile_end {
                        let t_start = t * CT_TILE_ROWS;
                        let t_len = (row_count - t_start).min(CT_TILE_ROWS);
                        let rows_sels: &[u16] = if dense_unfiltered && pgm_row_window.is_none() {
                            sel_buf.clear();
                            sel_buf.extend(0..t_len as u16);
                            &sel_buf
                        } else if let Some(sels) = sels_ref {
                            &sels[t]
                        } else {
                            for (c, v) in str_cursors.iter_mut().zip(views.iter()) {
                                c.reset_for_tile(v, t, t_start);
                            }
                            let words = init_tile_mask(&mut mask_buf, t_start, t_len, pgm_row_window);
                            if !eval_bound_plan_on_tile(
                                &bound_pred,
                                &views,
                                t,
                                t_start,
                                t_len,
                                &mut mask_buf[..words],
                                &mut str_cursors,
                            )? {
                                continue;
                            }
                            compact_mask_to_sel_u16(&mask_buf, words, &mut sel_buf);
                            &sel_buf
                        };
                        if rows_sels.is_empty() {
                            continue;
                        }
                        str_cursors[gv].reset_for_tile(&views[gv], t, t_start);
                        for &off in rows_sels {
                            let row = t_start + off as usize;
                            let v_opt = v_reader.get(&views[vv], row, row_count);
                            if let Some(gb) =
                                read_view_bytes_at(&views[gv], &mut str_cursors[gv], row)?
                            {
                                let gh = ct_hash_bytes(gb);
                                let (min_v, max_v, has_val) = match v_opt {
                                    Some(v) => (v, v, true),
                                    None => (i64::MAX, i64::MIN, false),
                                };
                                if !sc.push(
                                    gh,
                                    gb,
                                    |off, len| StrMinMaxSlot {
                                        hash: gh,
                                        min_v,
                                        max_v,
                                        off,
                                        len_flags: len
                                            | if has_val {
                                                StrMinMaxSlot::HAS_VAL_BIT
                                            } else {
                                                0
                                            },
                                    },
                                    radix_parts_ref,
                                ) {
                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                    break;
                                }
                            } else {
                                w_null.add(v_opt);
                            }
                        }
                    }
                }
            }
            sc.flush_all(radix_parts_ref, wid);
            if local_sk > 0 {
                pgm_ref.fetch_add(local_sk, AtomicOrdering::Relaxed);
            }
            Ok(w_null)
        })?;
        if fallback.load(AtomicOrdering::Relaxed) {
            return Ok(None);
        }
        for wn in worker_nulls {
            null_agg.merge(wn);
        }
    }

    // Determine fast numeric per-partition Top-K mode (Q4: `MIN/MAX ASC/DESC LIMIT k`, Q5: `span DESC LIMIT k`)!
    #[derive(Clone, Copy)]
    enum PartTopKMode {
        None,
        SingleAgg {
            limit: usize,
            is_max: bool,
            desc: bool,
        },
        Span {
            limit: usize,
            micro_to_ms_boundary: bool,
            desc: bool,
        },
    }
    let tk_mode = if let Some(stk) = span_top_k
        && stk.limit >= 1
        && stk.min_agg_idx < agg_is_max.len()
        && stk.max_agg_idx < agg_is_max.len()
        && !agg_is_max[stk.min_agg_idx]
        && agg_is_max[stk.max_agg_idx]
    {
        PartTopKMode::Span {
            limit: stk.limit,
            micro_to_ms_boundary: stk.micro_to_ms_boundary,
            desc: stk.desc,
        }
    } else if let Some(tk) = top_k
        && tk.limit >= 1
        && tk.order_by.len() == 1
        && !tk.order_by[0].is_group_key
        && tk.order_by[0].index < agg_is_max.len()
    {
        PartTopKMode::SingleAgg {
            limit: tk.limit,
            is_max: agg_is_max[tk.order_by[0].index],
            desc: tk.order_by[0].desc,
        }
    } else {
        PartTopKMode::None
    };

    #[inline(always)]
    fn slot_rank_key(sl: &StrMinMaxSlot, mode: PartTopKMode) -> Option<i64> {
        if !sl.has_val() {
            return None;
        }
        match mode {
            PartTopKMode::None => None,
            PartTopKMode::SingleAgg { is_max, .. } => {
                Some(if is_max { sl.max_v } else { sl.min_v })
            }
            PartTopKMode::Span {
                micro_to_ms_boundary,
                ..
            } => Some(if micro_to_ms_boundary {
                sl.max_v
                    .div_euclid(1_000)
                    .saturating_sub(sl.min_v.div_euclid(1_000))
            } else {
                sl.max_v.saturating_sub(sl.min_v)
            }),
        }
    }

    #[inline(always)]
    fn cmp_opt_i64_nulls_last(a: Option<i64>, b: Option<i64>, desc: bool) -> Ordering {
        match (a, b) {
            (Some(av), Some(bv)) => {
                if desc {
                    bv.cmp(&av)
                } else {
                    av.cmp(&bv)
                }
            }
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        }
    }

    let make_agg_vals = |min_v: i64, max_v: i64, has_val: bool| -> Vec<JsonValue> {
        if !has_val {
            vec![JsonValue::Null; agg_is_max.len()]
        } else {
            agg_is_max
                .iter()
                .map(|&is_max| JsonValue::Int(if is_max { max_v } else { min_v }))
                .collect()
        }
    };
    let make_agg_vals_ref = &make_agg_vals;

    // Pass 2: Parallel L2-resident partition merging + per-partition Top-K extraction BEFORE String alloc!
    let p2_workers = ct_worker_count().min(num_parts).max(1);
    let next_p = AtomicUsize::new(0);
    let next_p_ref = &next_p;

    let part_rows: Vec<Vec<(Vec<JsonValue>, Vec<JsonValue>)>> = run_ct_workers(p2_workers, |_| {
        let mut map = FlatStrMinMaxMap::with_capacity(512, 16_384);
        let mut out_rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = Vec::new();
        let mut top_cands: Vec<(Option<i64>, usize)> = Vec::new();
        loop {
            if fb_ref.load(AtomicOrdering::Relaxed) {
                break;
            }
            let p = next_p_ref.fetch_add(1, AtomicOrdering::Relaxed);
            if p >= num_parts {
                break;
            }
            ct_query_check()?;
            let chunks = radix_parts_ref.take_part(p);
            if chunks.is_empty() {
                continue;
            }
            map.clear();
            for chunk in chunks {
                let bytes = chunk.bytes.as_slice();
                for it in &chunk.items {
                    let st = it.off as usize;
                    let s = &bytes[st..st + it.str_len()];
                    if !map.merge_item(s, it.hash, it.min_v, it.max_v, it.has_val()) {
                        fb_ref.store(true, AtomicOrdering::Relaxed);
                        break;
                    }
                }
            }
            match tk_mode {
                PartTopKMode::None => {
                    for sl in &map.slots {
                        if sl.hash != 0 {
                            let s = String::from_utf8_lossy(map.slice_of(sl)).into_owned();
                            out_rows.push((
                                vec![JsonValue::String(s)],
                                make_agg_vals_ref(sl.min_v, sl.max_v, sl.has_val()),
                            ));
                        }
                    }
                }
                PartTopKMode::SingleAgg { limit, desc, .. }
                | PartTopKMode::Span { limit, desc, .. } => {
                    top_cands.clear();
                    for (si, sl) in map.slots.iter().enumerate() {
                        if sl.hash != 0 {
                            top_cands.push((slot_rank_key(sl, tk_mode), si));
                        }
                    }
                    if top_cands.len() > limit {
                        top_cands.select_nth_unstable_by(limit - 1, |a, b| {
                            cmp_opt_i64_nulls_last(a.0, b.0, desc)
                        });
                        top_cands.truncate(limit);
                    }
                    for &(_, si) in &top_cands {
                        let sl = &map.slots[si];
                        let s = String::from_utf8_lossy(map.slice_of(sl)).into_owned();
                        out_rows.push((
                            vec![JsonValue::String(s)],
                            make_agg_vals_ref(sl.min_v, sl.max_v, sl.has_val()),
                        ));
                    }
                }
            }
        }
        Ok(out_rows)
    })?;

    if fallback.load(AtomicOrdering::Relaxed) {
        return Ok(None);
    }

    let total_len: usize = part_rows.iter().map(Vec::len).sum::<usize>() + usize::from(null_agg.seen);
    let mut rows = Vec::with_capacity(total_len);
    for pr in part_rows {
        rows.extend(pr);
    }
    if null_agg.seen {
        rows.push((
            vec![JsonValue::Null],
            make_agg_vals(null_agg.min_v, null_agg.max_v, null_agg.has_val),
        ));
    }

    match tk_mode {
        PartTopKMode::Span {
            limit,
            micro_to_ms_boundary,
            desc,
        } => {
            let min_i = span_top_k.unwrap().min_agg_idx;
            let max_i = span_top_k.unwrap().max_agg_idx;
            let span_of = |row: &(Vec<JsonValue>, Vec<JsonValue>)| -> Option<i64> {
                match (&row.1[min_i], &row.1[max_i]) {
                    (JsonValue::Int(lo), JsonValue::Int(hi)) => Some(if micro_to_ms_boundary {
                        hi.div_euclid(1_000).saturating_sub(lo.div_euclid(1_000))
                    } else {
                        hi.saturating_sub(*lo)
                    }),
                    _ => None,
                }
            };
            if rows.len() > limit {
                rows.select_nth_unstable_by(limit - 1, |a, b| {
                    cmp_opt_i64_nulls_last(span_of(a), span_of(b), desc)
                });
                rows.truncate(limit);
            }
            rows.sort_by(|a, b| cmp_opt_i64_nulls_last(span_of(a), span_of(b), desc));
        }
        _ => apply_final_rows_topk(&mut rows, top_k),
    }

    Ok(Some((rows, pgm_skipped.load(AtomicOrdering::Relaxed))))
}

// =============================================================================
// Zero-Copy Radix Primitives: L2 Zipfian Hot-Table, Owned Tail Radix, L1 Dedup Filters
// =============================================================================

/// Fixed slot count for L2-resident [`HotStrCountMap`] (`8_192 * 24B = 192 KiB`, fits cleanly in L2).
/// Compact 16-byte chunk header for owned tail-string radix scatter (`RadixStrChunks<OwnedTailStrRow>`).
///
/// Enables Pass-1 workers in `Q33`/`Q34` to scatter only long-tail misses (after [`HotStrCountMap`])
/// into per-partition byte chunks and drop decoded segment tile buffers immediately, avoiding
/// pinning 10+ GiB of decoded string tiles across 100 segments.
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub(super) struct OwnedTailStrRow {
    pub(super) hash: u64,
    pub(super) off: u32,
    pub(super) len: u32,
}
const _: () = assert!(std::mem::size_of::<OwnedTailStrRow>() == 16);

/// Compact 32-byte owned chunk header for `Q28` tail spills in `RadixStrChunks<OwnedQ28TailRow>`.
///
/// Stores `ref_bytes` once in `StrPayloadChunk.bytes[ref_off..ref_off + ref_len]` with the extracted
/// domain slice at `ref_off + dom_delta .. ref_off + dom_delta + dom_len`, so decoded segment tiles
/// can be dropped immediately after Pass-1 scan.
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub(super) struct OwnedQ28TailRow {
    pub(super) hash: u64,
    pub(super) min_pfx: u64,
    pub(super) ref_off: u32,
    pub(super) ref_len: u32,
    pub(super) dom_len: u32,
    pub(super) dom_delta: u32,
}
const _: () = assert!(std::mem::size_of::<OwnedQ28TailRow>() == 32);

#[allow(dead_code)]
impl OwnedQ28TailRow {
    #[inline(always)]
    pub(super) fn ref_slice(self, chunk_bytes: &[u8]) -> &[u8] {
        let st = self.ref_off as usize;
        &chunk_bytes[st..st + self.ref_len as usize]
    }

    #[inline(always)]
    pub(super) fn dom_slice(self, chunk_bytes: &[u8]) -> &[u8] {
        let st = self.ref_off as usize + self.dom_delta as usize;
        &chunk_bytes[st..st + self.dom_len as usize]
    }
}

/// Exact 24-byte open-addressed slot for [`OwnedStrRadixCountMap`].
/// `hash == 0` is the empty sentinel; occupied slots store `hash | 1`.
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub(super) struct OwnedStrCountSlot {
    pub(super) hash: u64,
    pub(super) off: u32,
    pub(super) len: u32,
    pub(super) count: u64,
}
const _: () = assert!(std::mem::size_of::<OwnedStrCountSlot>() == 24);

impl OwnedStrCountSlot {
    const EMPTY: Self = Self {
        hash: 0,
        off: 0,
        len: 0,
        count: 0,
    };
}

/// Worker-reusable Pass-2 open-addressed string frequency table backed by a single contiguous byte
/// arena for merging `RadixStrChunks<OwnedTailStrRow>` and [`HotStrCountMap`] entries with exact
/// upfront power-of-2 sizing and zero tile pinning.
// Used by custom_tables.rs radix engines.
#[allow(dead_code)]
pub(super) struct OwnedStrRadixCountMap {
    arena: Vec<u8>,
    slots: Vec<OwnedStrCountSlot>,
    mask: usize,
    len: usize,
}

#[allow(dead_code)]
impl OwnedStrRadixCountMap {
    #[inline]
    pub(super) fn with_capacity(expected_keys: usize, expected_arena_bytes: usize) -> Self {
        let cap = expected_keys.saturating_mul(2).max(16).next_power_of_two();
        Self {
            arena: Vec::with_capacity(expected_arena_bytes),
            slots: vec![OwnedStrCountSlot::EMPTY; cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline]
    pub(super) fn capacity(&self) -> usize {
        self.slots.len()
    }

    #[inline]
    pub(super) fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill(OwnedStrCountSlot::EMPTY);
            self.arena.clear();
            self.len = 0;
        }
    }

    #[inline]
    pub(super) fn clear_and_reserve(&mut self, expected_keys: usize, expected_arena_bytes: usize) {
        let needed = expected_keys.saturating_mul(2).max(16).next_power_of_two();
        if needed > self.slots.len() {
            self.slots = vec![OwnedStrCountSlot::EMPTY; needed];
            self.mask = needed - 1;
            self.arena.clear();
            self.len = 0;
        } else {
            self.clear();
        }
        if expected_arena_bytes > self.arena.capacity() {
            self.arena.reserve(expected_arena_bytes - self.arena.len());
        }
    }

    #[inline(always)]
    pub(super) fn add_bytes(&mut self, bytes: &[u8], raw_hash: u64, delta: u64) -> bool {
        if delta == 0 {
            return true;
        }
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let stored_h = raw_hash | 1;
        let mut idx = (stored_h as usize) & self.mask;
        loop {
            let s = &mut self.slots[idx];
            if s.hash == 0 {
                let Some(end) = self.arena.len().checked_add(bytes.len()) else {
                    return false;
                };
                if end >= u32::MAX as usize {
                    return false;
                }
                let off = self.arena.len() as u32;
                self.arena.extend_from_slice(bytes);
                s.hash = stored_h;
                s.off = off;
                s.len = bytes.len() as u32;
                s.count = delta;
                self.len += 1;
                return true;
            }
            if s.hash == stored_h && s.len as usize == bytes.len() {
                let st = s.off as usize;
                if bytes.is_empty() || &self.arena[st..st + bytes.len()] == bytes {
                    s.count += delta;
                    return true;
                }
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[inline(always)]
    pub(super) fn add_row(&mut self, row: OwnedTailStrRow, chunk_bytes: &[u8]) -> bool {
        let st = row.off as usize;
        let bytes = &chunk_bytes[st..st + row.len as usize];
        self.add_bytes(bytes, row.hash, 1)
    }

    #[inline]
    pub(super) fn merge_hot_table(&mut self, hot: &HotStrCountMap) -> bool {
        for (bytes, hash, count) in hot.iter_with_hash() {
            if !self.add_bytes(bytes, hash, count) {
                return false;
            }
        }
        true
    }

    #[inline]
    pub(super) fn merge_hot_for_partition(
        &mut self,
        hot: &HotStrCountMap,
        part: usize,
        shift: u32,
    ) -> bool {
        for (bytes, hash, count) in hot.iter_with_hash() {
            if radix_part_of(hash, shift) == part && !self.add_bytes(bytes, hash, count) {
                return false;
            }
        }
        true
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![OwnedStrCountSlot::EMPTY; new_cap];
        for &s in &self.slots {
            if s.hash != 0 {
                let mut idx = (s.hash as usize) & new_mask;
                while new_slots[idx].hash != 0 {
                    idx = (idx + 1) & new_mask;
                }
                new_slots[idx] = s;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    #[inline(always)]
    pub(super) fn slice_of(&self, slot: &OwnedStrCountSlot) -> &[u8] {
        if slot.len == 0 {
            return &[];
        }
        let st = slot.off as usize;
        &self.arena[st..st + slot.len as usize]
    }

    #[inline]
    pub(super) fn iter_slots(&self) -> impl Iterator<Item = OwnedStrCountSlot> + '_ {
        self.slots.iter().copied().filter(|s| s.hash != 0)
    }

    #[inline]
    pub(super) fn iter(&self) -> impl Iterator<Item = (&[u8], u64)> + '_ {
        let arena = &self.arena;
        self.slots.iter().filter(|s| s.hash != 0).map(move |s| {
            let b = if s.len == 0 {
                &[][..]
            } else {
                let st = s.off as usize;
                &arena[st..st + s.len as usize]
            };
            (b, s.count)
        })
    }
}

/// Slot count for L1-resident direct-mapped exact pre-dedup filters (`4_096` entries).
#[allow(dead_code)]
pub(super) const L1_DEDUP_SLOTS: usize = 4_096;
#[allow(dead_code)]
const L1_DEDUP_MASK: usize = L1_DEDUP_SLOTS - 1;
#[allow(dead_code)]
const L1_DEDUP_WORDS: usize = L1_DEDUP_SLOTS / 64;

/// L1-resident exact direct-mapped `i64` pre-dedup filter (`32.5 KiB`: `Box<[i64; 4096]>` +
/// `[u64; 64]` occupancy bitmask + 1-slot `last` run-length fast path) for `COUNT(DISTINCT)` (`Q04`).
///
/// Exactness guarantee: [`Self::seen_or_insert`] returns `true` ONLY when `v` was provably already
/// observed in this exact filter since creation or [`Self::clear`] (ZERO false positives!). Cache
/// collisions evict the prior slot and return `false` so downstream exact dedup remains lossless.
// Used by custom_tables.rs COUNT(DISTINCT) pipelines.
#[allow(dead_code)]
pub(super) struct L1DedupI64Filter {
    last: i64,
    has_last: bool,
    vals: Box<[i64; L1_DEDUP_SLOTS]>,
    occupied: [u64; L1_DEDUP_WORDS],
}

#[allow(dead_code)]
impl L1DedupI64Filter {
    #[inline]
    pub(super) fn new() -> Self {
        let vals: Box<[i64; L1_DEDUP_SLOTS]> = vec![0i64; L1_DEDUP_SLOTS]
            .into_boxed_slice()
            .try_into()
            .unwrap();
        Self {
            last: 0,
            has_last: false,
            vals,
            occupied: [0u64; L1_DEDUP_WORDS],
        }
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        self.has_last = false;
        self.occupied.fill(0);
    }

    /// Returns `true` iff `v` was provably already seen in this pass; otherwise inserts `v` into
    /// the L1 direct-mapped slot and returns `false`.
    #[inline(always)]
    pub(super) fn seen_or_insert(&mut self, v: i64) -> bool {
        if self.has_last && self.last == v {
            return true;
        }
        let h = ct_mul_hash_u64(v as u64);
        self.seen_or_insert_with_hash(v, h)
    }

    #[inline(always)]
    pub(super) fn seen_or_insert_with_hash(&mut self, v: i64, hash: u64) -> bool {
        if self.has_last && self.last == v {
            return true;
        }
        self.last = v;
        self.has_last = true;
        let idx = (hash as usize) & L1_DEDUP_MASK;
        let word = idx >> 6;
        let bit = 1u64 << (idx & 63);
        if (self.occupied[word] & bit) != 0 && self.vals[idx] == v {
            return true;
        }
        self.occupied[word] |= bit;
        self.vals[idx] = v;
        false
    }
}

/// L1-resident exact direct-mapped `(i64, i64)` pre-dedup filter (`64.5 KiB`: `Box<[(i64, i64); 4096]>`
/// with `[u64; 64]` occupancy bitmask and 1-slot `last` fast path) for grouped `COUNT(DISTINCT)` (`Q08`, `Q09`).
///
/// Exactness guarantee: [`Self::seen_or_insert`] returns `true` ONLY when exact `(k, u)` was
/// provably already observed in this filter since creation or [`Self::clear`] (ZERO false positives!).
// Used by custom_tables.rs COUNT(DISTINCT) pipelines.
#[allow(dead_code)]
pub(super) struct L1DedupPairFilter {
    last_k: i64,
    last_u: i64,
    has_last: bool,
    vals: Box<[(i64, i64); L1_DEDUP_SLOTS]>,
    occupied: [u64; L1_DEDUP_WORDS],
}

#[allow(dead_code)]
impl L1DedupPairFilter {
    #[inline]
    pub(super) fn new() -> Self {
        let vals: Box<[(i64, i64); L1_DEDUP_SLOTS]> = vec![(0i64, 0i64); L1_DEDUP_SLOTS]
            .into_boxed_slice()
            .try_into()
            .unwrap();
        Self {
            last_k: 0,
            last_u: 0,
            has_last: false,
            vals,
            occupied: [0u64; L1_DEDUP_WORDS],
        }
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        self.has_last = false;
        self.occupied.fill(0);
    }

    #[inline(always)]
    pub(super) fn seen_or_insert(&mut self, k: i64, u: i64) -> bool {
        if self.has_last && self.last_k == k && self.last_u == u {
            return true;
        }
        let h = FlatPairSet::hash_pair(k, u);
        self.seen_or_insert_with_hash(k, u, h)
    }

    #[inline(always)]
    pub(super) fn seen_or_insert_with_hash(&mut self, k: i64, u: i64, hash: u64) -> bool {
        if self.has_last && self.last_k == k && self.last_u == u {
            return true;
        }
        self.last_k = k;
        self.last_u = u;
        self.has_last = true;
        let idx = (hash as usize) & L1_DEDUP_MASK;
        let word = idx >> 6;
        let bit = 1u64 << (idx & 63);
        if (self.occupied[word] & bit) != 0 && self.vals[idx] == (k, u) {
            return true;
        }
        self.occupied[word] |= bit;
        self.vals[idx] = (k, u);
        false
    }
}

/// L1-resident exact direct-mapped `(dict_code: u32, uid: i64)` pre-dedup filter (`64.5 KiB`) for
/// per-segment `DictStrFdbp` `COUNT(DISTINCT)` (`Q13`).
///
/// Exactness guarantee: [`Self::seen_or_insert`] returns `true` ONLY when exact `(dict_code, uid)`
/// was provably already observed in this filter since creation or [`Self::clear`] (ZERO false positives!).
// Used by custom_tables.rs COUNT(DISTINCT) pipelines.
#[allow(dead_code)]
pub(super) struct L1DedupU32I64Filter {
    last_code: u32,
    has_last: bool,
    last_uid: i64,
    vals: Box<[(u32, i64); L1_DEDUP_SLOTS]>,
    occupied: [u64; L1_DEDUP_WORDS],
}

#[allow(dead_code)]
impl L1DedupU32I64Filter {
    #[inline]
    pub(super) fn new() -> Self {
        let vals: Box<[(u32, i64); L1_DEDUP_SLOTS]> = vec![(0u32, 0i64); L1_DEDUP_SLOTS]
            .into_boxed_slice()
            .try_into()
            .unwrap();
        Self {
            last_code: 0,
            has_last: false,
            last_uid: 0,
            vals,
            occupied: [0u64; L1_DEDUP_WORDS],
        }
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        self.has_last = false;
        self.occupied.fill(0);
    }

    #[inline(always)]
    pub(super) fn seen_or_insert(&mut self, dict_code: u32, uid: i64) -> bool {
        if self.has_last && self.last_code == dict_code && self.last_uid == uid {
            return true;
        }
        let h = FlatPairSet::hash_pair(dict_code as i64, uid);
        self.seen_or_insert_with_hash(dict_code, uid, h)
    }

    #[inline(always)]
    pub(super) fn seen_or_insert_with_hash(&mut self, dict_code: u32, uid: i64, hash: u64) -> bool {
        if self.has_last && self.last_code == dict_code && self.last_uid == uid {
            return true;
        }
        self.last_code = dict_code;
        self.last_uid = uid;
        self.has_last = true;
        let idx = (hash as usize) & L1_DEDUP_MASK;
        let word = idx >> 6;
        let bit = 1u64 << (idx & 63);
        if (self.occupied[word] & bit) != 0 && self.vals[idx] == (dict_code, uid) {
            return true;
        }
        self.occupied[word] |= bit;
        self.vals[idx] = (dict_code, uid);
        false
    }
}

// =============================================================================
// Disjoint-Lane Radix Engine (`Q16` + `Q18` / General `(1..=2 Ints, 1 Str) + COUNT(*)`)
// =============================================================================
//
// Core architectural breakthroughs (100% general-purpose, zero hardcoded query/table/column names):
// 1. Contiguous L2-resident `FlatSlabScatterBufs` (`P = 512`, `32` items/bucket = `256 KiB` =
//    64 4KiB pages = 100% L1 DTLB hit rate!) draining into `64 KiB` (`4096`-item) contiguous
//    `FlatSlabPartChunks` slabs (32× fewer heap allocations + peak hardware-prefetcher Pass 2).
// 2. 3-tier Lane-0 coalescing: register 1-slot RLE -> 16 KiB L1D direct-mapped write-back cache
//    (`L1SingleWriteBackCache` / `L1PairWriteBackCache`, absorbing interleaved heavy hitters) ->
//    contiguous `FlatSlabScatterBufs`.
// 3. Direct fused 128-row BP128 + `DictStrFdbp` block scanner (`scan_shape_d_bp128_fdbp_nullfree_tile`):
//    - O(1) tile & 128-row block skip on all-empty `DictStrFdbp` blocks (`min_val == max_val == ec`).
//    - O(1) constant-minute `EventTime` BP128 block skip (`min_val / step == max_val / step`).
//    - Scale-aware zero-division `RawMinuteMode` + `FastMinuteWindow` (eliminates `scale * 1e9`
//      then `/ 60e9` and replaces `idiv` with 1-cycle window compare + magic-multiplier fallback).
// 4. Exact 8-bit saturating L2-resident `TopKCountSketch` (`<= 256 KiB`) for `ORDER BY COUNT(*) DESC
//    LIMIT K` (with arbitrary tie-breakers & `OFFSET`):
//    - Uses a provable disjoint-partition lower bound `global_kth_lb` (`AtomicU64`).
//    - `sketch[h & smask] >= min(255, exact_count(k))` ALWAYS holds (collisions only increase!).
//    - Any key with `sketch[h & smask] < min(255, global_kth_lb)` is mathematically proven to have
//      `exact_count(k) < global_kth_lb` and NEVER touches the exact hash table (99%+ elimination!).
//    - Propagates exact Lane-0 `global_kth_lb` directly into Pass 2B Lane 1 so Partition 0 of Lane 1
//      skips string byte reads & arena copies immediately!

#[allow(dead_code)]
const FLAT_SLAB_BUCKET_CAP: usize = 32;
#[allow(dead_code)]
const L1_WB_CAP: usize = 1_024;
#[allow(dead_code)]
const L1_WB_MASK: usize = L1_WB_CAP - 1;
#[allow(dead_code)]
const TOPK_SKETCH_DEFAULT_MIN_ITEMS: usize = 4_096;

#[cfg(test)]
static TEST_TOPK_SKETCH_MIN_ITEMS: AtomicUsize = AtomicUsize::new(TOPK_SKETCH_DEFAULT_MIN_ITEMS);
#[cfg(test)]
static TEST_TOPK_SKETCH_PART_HITS: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
static TEST_TOPK_SKETCH_PART_SKIPS: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
static TEST_BP128_DIRECT_BLOCKS: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
static TEST_SAME_MINUTE_BLOCKS: AtomicU64 = AtomicU64::new(0);

#[inline(always)]
#[allow(dead_code)]
fn topk_sketch_min_items() -> usize {
    #[cfg(test)]
    {
        TEST_TOPK_SKETCH_MIN_ITEMS.load(AtomicOrdering::Relaxed)
    }
    #[cfg(not(test))]
    {
        TOPK_SKETCH_DEFAULT_MIN_ITEMS
    }
}

#[allow(dead_code)]
struct FlatSlabPartInner<T> {
    full: Vec<Vec<T>>,
    active: Vec<T>,
}

/// Partitioned contiguous slab collector for fixed-size `Copy` scatter items.
/// Batches incoming worker bucket flushes into large contiguous `slab_cap` slabs (`64 KiB` at
/// `4096 × 16B`), slashing allocator traffic and giving Pass 2 full hardware-prefetcher bandwidth.
#[allow(dead_code)]
pub(super) struct FlatSlabPartChunks<T> {
    parts: Vec<Mutex<FlatSlabPartInner<T>>>,
    slab_cap: usize,
    mem: CtAtomicMemGuard,
}

#[allow(dead_code)]
impl<T: Copy> FlatSlabPartChunks<T> {
    #[inline]
    pub(super) fn new(num_parts: usize, slab_cap: usize) -> Self {
        let parts = (0..num_parts)
            .map(|_| {
                Mutex::new(FlatSlabPartInner {
                    full: Vec::new(),
                    active: Vec::new(),
                })
            })
            .collect();
        Self {
            parts,
            slab_cap: slab_cap.max(64),
            mem: CtAtomicMemGuard::current(),
        }
    }

    #[inline(always)]
    pub(super) fn is_failed(&self) -> bool {
        self.mem.is_failed()
    }

    #[inline]
    pub(super) fn check(&self) -> Result<()> {
        self.mem.check()
    }

    #[inline]
    pub(super) fn push_slice(&self, p: usize, slice: &[T]) {
        if slice.is_empty() || self.mem.is_failed() {
            return;
        }
        let mut g = self.parts[p].lock().unwrap();
        let cap = self.slab_cap;
        let slab_bytes = cap.saturating_mul(std::mem::size_of::<T>());
        let mut rem = slice;
        while !rem.is_empty() {
            if g.active.is_empty() {
                if !self.mem.reserve_ok(slab_bytes) {
                    return;
                }
                g.active.reserve_exact(cap);
            }
            let avail = cap.saturating_sub(g.active.len());
            if avail == 0 {
                let full = std::mem::take(&mut g.active);
                g.full.push(full);
                continue;
            }
            let take = rem.len().min(avail);
            g.active.extend_from_slice(&rem[..take]);
            rem = &rem[take..];
            if g.active.len() >= cap {
                let full = std::mem::take(&mut g.active);
                g.full.push(full);
            }
        }
    }

    #[inline]
    pub(super) fn take_part(&self, p: usize) -> Vec<Vec<T>> {
        let mut g = self.parts[p].lock().unwrap();
        let mut out = std::mem::take(&mut g.full);
        if !g.active.is_empty() {
            out.push(std::mem::take(&mut g.active));
        }
        let bytes: usize = out
            .iter()
            .map(|c| c.capacity().saturating_mul(std::mem::size_of::<T>()))
            .sum();
        self.mem.release(bytes);
        out
    }
}

/// Single-allocation contiguous L2/L1-TLB-resident worker staging slab for `Copy` scatter items.
/// At `P = 512` and `16B` items, occupies `256 KiB` (`64 × 4KiB` pages -> 100% L1 DTLB hit rate!).
#[allow(dead_code)]
pub(super) struct FlatSlabScatterBufs<T: Copy> {
    buf: Vec<T>,
    lens: Vec<u16>,
    shift: u32,
}

#[allow(dead_code)]
impl<T: Copy> FlatSlabScatterBufs<T> {
    #[inline]
    pub(super) fn new(num_parts: usize, zero: T) -> Self {
        Self {
            buf: vec![zero; num_parts * FLAT_SLAB_BUCKET_CAP],
            lens: vec![0u16; num_parts],
            shift: radix_part_shift(num_parts),
        }
    }

    #[inline(always)]
    pub(super) fn push(&mut self, hash: u64, item: T, dst: &FlatSlabPartChunks<T>) {
        let p = radix_part_of(hash, self.shift);
        let len = self.lens[p] as usize;
        let base = p * FLAT_SLAB_BUCKET_CAP;
        self.buf[base + len] = item;
        let nlen = len + 1;
        if nlen == FLAT_SLAB_BUCKET_CAP {
            dst.push_slice(p, &self.buf[base..base + FLAT_SLAB_BUCKET_CAP]);
            self.lens[p] = 0;
        } else {
            self.lens[p] = nlen as u16;
        }
    }

    pub(super) fn flush_all(&mut self, dst: &FlatSlabPartChunks<T>, wid: usize) {
        let n = self.lens.len();
        let mask = n - 1;
        let off = wid.wrapping_mul(7) & mask;
        for k in 0..n {
            let p = (k + off) & mask;
            let len = self.lens[p] as usize;
            if len > 0 {
                let base = p * FLAT_SLAB_BUCKET_CAP;
                dst.push_slice(p, &self.buf[base..base + len]);
                self.lens[p] = 0;
            }
        }
    }
}

/// Lossless 16 KiB (`1024 × 16B`) L1D direct-mapped write-back cache for `EmptyStrSingleRow`.
/// Absorbs interleaved heavy-hitter runs before touching L2 staging slabs; every eviction emits
/// its exact accumulated count downstream.
#[allow(dead_code)]
struct L1SingleWriteBackCache {
    slots: Box<[EmptyStrSingleRow; L1_WB_CAP]>,
}

#[allow(dead_code)]
impl L1SingleWriteBackCache {
    #[inline]
    fn new() -> Self {
        let slots: Box<[EmptyStrSingleRow; L1_WB_CAP]> =
            vec![EmptyStrSingleRow { k0: 0, count: 0 }; L1_WB_CAP]
                .into_boxed_slice()
                .try_into()
                .unwrap();
        Self { slots }
    }

    #[inline(always)]
    fn add(
        &mut self,
        k0: i64,
        cnt: u64,
        sc: &mut FlatSlabScatterBufs<EmptyStrSingleRow>,
        dst: &FlatSlabPartChunks<EmptyStrSingleRow>,
    ) {
        let h = ct_mul_hash_u64(k0 as u64);
        let idx = (h as usize) & L1_WB_MASK;
        let slot = &mut self.slots[idx];
        if slot.count != 0 {
            if slot.k0 == k0 {
                slot.count += cnt;
                return;
            }
            let evicted = *slot;
            sc.push(ct_mul_hash_u64(evicted.k0 as u64), evicted, dst);
        }
        *slot = EmptyStrSingleRow { k0, count: cnt };
    }

    fn flush(
        &mut self,
        sc: &mut FlatSlabScatterBufs<EmptyStrSingleRow>,
        dst: &FlatSlabPartChunks<EmptyStrSingleRow>,
    ) {
        for slot in self.slots.iter_mut() {
            if slot.count != 0 {
                let evicted = *slot;
                slot.count = 0;
                sc.push(ct_mul_hash_u64(evicted.k0 as u64), evicted, dst);
            }
        }
    }
}

/// Lossless 16 KiB (`1024 × 16B`) L1D direct-mapped write-back cache for `EmptyStrPairRow`.
#[allow(dead_code)]
struct L1PairWriteBackCache {
    slots: Box<[EmptyStrPairRow; L1_WB_CAP]>,
}

#[allow(dead_code)]
impl L1PairWriteBackCache {
    const EMPTY: EmptyStrPairRow = EmptyStrPairRow {
        k0: 0,
        k1: 0,
        meta: 0,
    };

    #[inline]
    fn new() -> Self {
        let slots: Box<[EmptyStrPairRow; L1_WB_CAP]> = vec![Self::EMPTY; L1_WB_CAP]
            .into_boxed_slice()
            .try_into()
            .unwrap();
        Self { slots }
    }

    #[inline(always)]
    fn add(
        &mut self,
        k0: i64,
        k1: i32,
        nulls: u8,
        cnt: u32,
        sc: &mut FlatSlabScatterBufs<EmptyStrPairRow>,
        dst: &FlatSlabPartChunks<EmptyStrPairRow>,
    ) {
        let row = EmptyStrPairRow::new(k0, k1, nulls, cnt);
        let h = FlatCompactPairCountMap::hash_row(row);
        let idx = (h as usize) & L1_WB_MASK;
        let slot = &mut self.slots[idx];
        if slot.meta != 0 {
            let null_hi = ((nulls & 3) as u32) << 30;
            if slot.k0 == k0
                && slot.k1 == k1
                && (slot.meta & !EmptyStrPairRow::MAX_RUN_CNT) == null_hi
                && let Some(sum) = slot.count().checked_add(cnt)
                && sum <= EmptyStrPairRow::MAX_RUN_CNT
            {
                slot.meta = null_hi | sum;
                return;
            }
            let evicted = *slot;
            sc.push(FlatCompactPairCountMap::hash_row(evicted), evicted, dst);
        }
        *slot = row;
    }

    fn flush(
        &mut self,
        sc: &mut FlatSlabScatterBufs<EmptyStrPairRow>,
        dst: &FlatSlabPartChunks<EmptyStrPairRow>,
    ) {
        for slot in self.slots.iter_mut() {
            if slot.meta != 0 {
                let evicted = *slot;
                *slot = Self::EMPTY;
                sc.push(FlatCompactPairCountMap::hash_row(evicted), evicted, dst);
            }
        }
    }
}

/// Verified non-negative timestamp unit band derived from segment integer zone maps.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[allow(dead_code)]
enum MinuteBand {
    /// Every non-null value lies in `0 .. 10_000_000_000` (positive seconds).
    PosSec,
    /// Every non-null value lies in `10_000_000_000 .. 10_000_000_000_000` (positive milliseconds).
    PosMs,
    /// Positive declared microsecond ticks (`DateTime64(6)` / `TIMESTAMP`).
    PosUs,
    /// Every non-null value is positive nanoseconds (`>= 1e13` untyped or declared `DateTime64(7..=9)`).
    PosNs,
    /// Negative/pre-1970, mixed-band, or unverified zone map for untyped columns -> exact `epoch_i64_to_minute_of_hour`.
    General,
    /// Negative/pre-1970, mixed-band, or non-{0,3,6,9} declared precision -> exact `FastTsScale::i64_to_minute_of_hour`.
    GeneralScale(FastTsScale),
}

#[allow(dead_code)]
impl MinuteBand {
    #[inline]
    fn from_zone_map(zm: Option<&ZoneMapRange>) -> Self {
        Self::from_zone_map_and_scale(zm, FastTsScale::Auto)
    }

    #[inline]
    fn from_zone_map_and_scale(zm: Option<&ZoneMapRange>, scale: FastTsScale) -> Self {
        match (scale, zm) {
            (FastTsScale::Prec(p), Some(ZoneMapRange::Int { min, max })) if *min >= 0 => {
                let ns_factor = 10i64.pow(9 - u32::from(p));
                if max.checked_mul(ns_factor).is_some() {
                    match p {
                        0 => Self::PosSec,
                        3 => Self::PosMs,
                        6 => Self::PosUs,
                        _ => Self::GeneralScale(scale),
                    }
                } else if *min >= 10_000_000_000_000_000 {
                    Self::PosNs
                } else {
                    Self::GeneralScale(scale)
                }
            }
            (FastTsScale::RawNs, Some(ZoneMapRange::Int { min, .. })) if *min >= 0 => Self::PosNs,
            (FastTsScale::Auto, Some(ZoneMapRange::Int { min, max })) if *min >= 0 => {
                if *max < 10_000_000_000 {
                    Self::PosSec
                } else if *min >= 10_000_000_000 && *max < 10_000_000_000_000 {
                    Self::PosMs
                } else if *min >= 10_000_000_000_000 {
                    Self::PosNs
                } else {
                    Self::General
                }
            }
            (FastTsScale::Auto, _) => Self::General,
            (_, _) => Self::GeneralScale(scale),
        }
    }

    #[inline]
    fn ts_scale(self) -> FastTsScale {
        match self {
            Self::PosSec => FastTsScale::Prec(0),
            Self::PosMs => FastTsScale::Prec(3),
            Self::PosUs => FastTsScale::Prec(6),
            Self::PosNs => FastTsScale::RawNs,
            Self::General => FastTsScale::Auto,
            Self::GeneralScale(s) => s,
        }
    }

    #[inline]
    fn raw_bp128_mode(self, scale: i64) -> RawMinuteMode {
        match (self, scale) {
            (Self::PosSec, 1)
            | (Self::PosMs, 1_000)
            | (Self::PosUs, 1_000_000)
            | (Self::PosNs, 1_000_000_000) => RawMinuteMode::RawSec,
            (Self::PosMs, 1) | (Self::PosUs, 1_000) | (Self::PosNs, 1_000_000) => {
                RawMinuteMode::RawMs
            }
            (Self::PosUs, 1) | (Self::PosNs, 1_000) => RawMinuteMode::RawUs,
            (Self::PosNs, 1) => RawMinuteMode::RawNs,
            _ => RawMinuteMode::GeneralScaled(scale, self.ts_scale()),
        }
    }
}

/// Direct raw-BP128 `EXTRACT(MINUTE FROM ts)` mode respecting GCD `scale` and unit band.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[allow(dead_code)]
enum RawMinuteMode {
    RawSec,
    RawMs,
    RawUs,
    RawNs,
    GeneralScaled(i64, FastTsScale),
}

/// 1-cycle zero-division minute window tracker: stays in registers while consecutive rows remain
/// in the same minute (or advance by 1 minute), using compile-time constant magic-multiplier
/// division only on jumps!
#[derive(Clone, Copy)]
#[allow(dead_code)]
struct FastMinuteWindow {
    win_lo: u64,
    win_min: i32,
    valid: bool,
    last_raw: i64,
    last_gen_min: i32,
    gen_valid: bool,
}

#[allow(dead_code)]
impl FastMinuteWindow {
    #[inline(always)]
    const fn new() -> Self {
        Self {
            win_lo: 0,
            win_min: 0,
            valid: false,
            last_raw: 0,
            last_gen_min: 0,
            gen_valid: false,
        }
    }

    #[inline(always)]
    fn reset(&mut self) {
        self.valid = false;
        self.gen_valid = false;
    }

    #[inline(always)]
    fn extract_const_step<const STEP: u64>(&mut self, v: u64) -> i32 {
        if self.valid {
            let d = v.wrapping_sub(self.win_lo);
            if d < STEP {
                return self.win_min;
            }
            if d < STEP * 2 {
                self.win_lo = self.win_lo.wrapping_add(STEP);
                self.win_min = if self.win_min == 59 {
                    0
                } else {
                    self.win_min + 1
                };
                return self.win_min;
            }
        }
        let total_mins = v / STEP;
        self.win_lo = total_mins * STEP;
        self.win_min = (total_mins % 60) as i32;
        self.valid = true;
        self.win_min
    }

    #[inline(always)]
    fn extract_one(&mut self, v: i64, band: MinuteBand) -> i64 {
        let mut tmp = [v];
        self.transform_i64_slice(&mut tmp, band);
        tmp[0]
    }

    #[inline(always)]
    fn extract_general(&mut self, v: i64, ts_scale: FastTsScale) -> i32 {
        if self.gen_valid && self.last_raw == v {
            return self.last_gen_min;
        }
        let m = ts_scale.i64_to_minute_of_hour(v) as i32;
        self.last_raw = v;
        self.last_gen_min = m;
        self.gen_valid = true;
        m
    }

    #[inline(always)]
    fn extract_band_scaled(&mut self, v: i64, band: MinuteBand) -> i64 {
        match band {
            MinuteBand::PosSec => self.extract_const_step::<60>(v as u64) as i64,
            MinuteBand::PosMs => self.extract_const_step::<60_000>(v as u64) as i64,
            MinuteBand::PosUs => self.extract_const_step::<60_000_000>(v as u64) as i64,
            MinuteBand::PosNs => self.extract_const_step::<60_000_000_000>(v as u64) as i64,
            MinuteBand::General => self.extract_general(v, FastTsScale::Auto) as i64,
            MinuteBand::GeneralScale(s) => self.extract_general(v, s) as i64,
        }
    }

    #[inline(always)]
    fn transform_i64_slice(&mut self, buf: &mut [i64], band: MinuteBand) {
        match band {
            MinuteBand::PosSec => {
                for slot in buf {
                    *slot = self.extract_const_step::<60>(*slot as u64) as i64;
                }
            }
            MinuteBand::PosMs => {
                for slot in buf {
                    *slot = self.extract_const_step::<60_000>(*slot as u64) as i64;
                }
            }
            MinuteBand::PosUs => {
                for slot in buf {
                    *slot = self.extract_const_step::<60_000_000>(*slot as u64) as i64;
                }
            }
            MinuteBand::PosNs => {
                for slot in buf {
                    *slot = self.extract_const_step::<60_000_000_000>(*slot as u64) as i64;
                }
            }
            MinuteBand::General => {
                for slot in buf {
                    *slot = self.extract_general(*slot, FastTsScale::Auto) as i64;
                }
            }
            MinuteBand::GeneralScale(s) => {
                for slot in buf {
                    *slot = self.extract_general(*slot, s) as i64;
                }
            }
        }
    }
}

#[allow(dead_code)]
impl RawMinuteMode {
    /// If every value in a 128-row BP128 block maps to the EXACT same minute `0..=59`, returns
    /// `Some(minute)` in O(1) without unpacking the BP128 block!
    #[inline(always)]
    fn const_block_minute(self, meta: &Bp128BlockMeta, is_delta: bool) -> Option<i32> {
        let is_const = meta.bit_width == 0 && (!is_delta || meta.delta_base == 0);
        match self {
            Self::RawSec => {
                if (meta.min_val as i64) >= 0 && meta.max_val >= meta.min_val {
                    let m_lo = meta.min_val / 60;
                    if is_const || m_lo == meta.max_val / 60 {
                        return Some((m_lo % 60) as i32);
                    }
                }
                None
            }
            Self::RawMs => {
                if (meta.min_val as i64) >= 0 && meta.max_val >= meta.min_val {
                    let m_lo = meta.min_val / 60_000;
                    if is_const || m_lo == meta.max_val / 60_000 {
                        return Some((m_lo % 60) as i32);
                    }
                }
                None
            }
            Self::RawUs => {
                if (meta.min_val as i64) >= 0 && meta.max_val >= meta.min_val {
                    let m_lo = meta.min_val / 60_000_000;
                    if is_const || m_lo == meta.max_val / 60_000_000 {
                        return Some((m_lo % 60) as i32);
                    }
                }
                None
            }
            Self::RawNs => {
                if (meta.min_val as i64) >= 0 && meta.max_val >= meta.min_val {
                    let m_lo = meta.min_val / 60_000_000_000;
                    if is_const || m_lo == meta.max_val / 60_000_000_000 {
                        return Some((m_lo % 60) as i32);
                    }
                }
                None
            }
            Self::GeneralScaled(scale, ts_scale) => {
                if is_const {
                    let v = (meta.base_val as i64).wrapping_mul(scale);
                    Some(ts_scale.i64_to_minute_of_hour(v) as i32)
                } else {
                    None
                }
            }
        }
    }

    #[inline(always)]
    fn extract_slice(
        self,
        raw: &[u64],
        dst: &mut [i32],
        win: &mut FastMinuteWindow,
    ) {
        match self {
            Self::RawSec => {
                for (&r, d) in raw.iter().zip(dst.iter_mut()) {
                    *d = win.extract_const_step::<60>(r);
                }
            }
            Self::RawMs => {
                for (&r, d) in raw.iter().zip(dst.iter_mut()) {
                    *d = win.extract_const_step::<60_000>(r);
                }
            }
            Self::RawUs => {
                for (&r, d) in raw.iter().zip(dst.iter_mut()) {
                    *d = win.extract_const_step::<60_000_000>(r);
                }
            }
            Self::RawNs => {
                for (&r, d) in raw.iter().zip(dst.iter_mut()) {
                    *d = win.extract_const_step::<60_000_000_000>(r);
                }
            }
            Self::GeneralScaled(scale, ts_scale) => {
                if scale == 1 {
                    for (&r, d) in raw.iter().zip(dst.iter_mut()) {
                        *d = win.extract_general(r as i64, ts_scale);
                    }
                } else {
                    for (&r, d) in raw.iter().zip(dst.iter_mut()) {
                        *d = win.extract_general((r as i64).wrapping_mul(scale), ts_scale);
                    }
                }
            }
        }
    }
}

/// Exact 8-bit saturating L2-resident pre-filter (`8 KiB ..= 256 KiB`) for `ORDER BY COUNT(*) DESC
/// LIMIT K` Pass-2 partitions.
///
/// Soundness invariant: for every key `k` in a disjoint radix partition `p`, hash collisions can
/// ONLY increase `counts[h(k) & mask]`, so after Pass 2.1:
/// `counts[h(k) & mask] >= min(255, exact_total_count(k))`.
/// Therefore, when `thresh = min(255, global_kth_lb) >= 2`, ANY key with `counts[h(k) & mask] < thresh`
/// strictly satisfies `exact_total_count(k) < global_kth_lb` and CANNOT enter the global Top-K
/// (even with arbitrary secondary tie-breaker columns or `OFFSET > 0`)!
#[allow(dead_code)]
pub(super) struct TopKCountSketch {
    counts: Vec<u8>,
    mask: usize,
}

#[allow(dead_code)]
impl TopKCountSketch {
    #[inline]
    pub(super) fn new() -> Self {
        Self {
            counts: Vec::new(),
            mask: 0,
        }
    }

    /// Prepare a zeroed power-of-two sketch sized to `part_items` (clamped to `8 KiB ..= 256 KiB`
    /// so it stays L2-resident on every core).
    #[inline]
    pub(super) fn reset_for_part(&mut self, part_items: usize) {
        let want = part_items.next_power_of_two().clamp(8_192, 262_144);
        if self.counts.len() < want {
            self.counts.resize(want, 0);
        }
        self.counts[..want].fill(0);
        self.mask = want - 1;
    }

    #[inline(always)]
    pub(super) fn add_u64(&mut self, hash: u64, cnt: u64) -> u8 {
        let idx = (hash as usize) & self.mask;
        let add = cnt.min(255) as u8;
        let nv = self.counts[idx].saturating_add(add);
        self.counts[idx] = nv;
        nv
    }

    #[inline(always)]
    pub(super) fn add_u32(&mut self, hash: u64, cnt: u32) -> u8 {
        let idx = (hash as usize) & self.mask;
        let add = cnt.min(255) as u8;
        let nv = self.counts[idx].saturating_add(add);
        self.counts[idx] = nv;
        nv
    }

    #[inline(always)]
    pub(super) fn may_qualify(&self, hash: u64, thresh: u8) -> bool {
        self.counts[(hash as usize) & self.mask] >= thresh
    }
}

#[allow(dead_code)]
enum Lane0PartStore {
    Single(FlatSlabPartChunks<EmptyStrSingleRow>),
    CompactPair(FlatSlabPartChunks<EmptyStrPairRow>),
    WidePair(FlatSlabPartChunks<EmptyStrWidePairRow>),
}

impl Lane0PartStore {
    fn check(&self) -> Result<()> {
        match self {
            Self::Single(c) => c.check(),
            Self::CompactPair(c) => c.check(),
            Self::WidePair(c) => c.check(),
        }
    }
}

#[allow(dead_code)]
struct ShapeDV2Radix {
    l0: Lane0PartStore,
    l1_chunks: RadixStrChunks<Lane1StrItem>,
}

#[allow(dead_code)]
enum Lane0WorkerScatter {
    Single(L1SingleWriteBackCache, FlatSlabScatterBufs<EmptyStrSingleRow>),
    CompactPair(L1PairWriteBackCache, FlatSlabScatterBufs<EmptyStrPairRow>),
    WidePair(FlatSlabScatterBufs<EmptyStrWidePairRow>),
}

/// Per-worker 3-tier Lane-0 coalescer (register 1-slot RLE -> 16 KiB L1D write-back cache ->
/// 256 KiB contiguous L2 `FlatSlabScatterBufs`) + Lane-1 string scatter buffers.
#[allow(dead_code)]
struct ShapeDV2Scatter {
    l0: Lane0WorkerScatter,
    l0_null_k0: u64,
    l1: RadixStrScatterBufs<Lane1StrItem>,
    has_run: bool,
    run_k0: i64,
    run_k1: i64,
    run_nulls: u8,
    run_cnt: u32,
}

#[allow(dead_code)]
impl ShapeDV2Scatter {
    fn new(n_ints: u8, k1_fits_i32: bool, lane0_parts: usize, lane1_parts: usize) -> Self {
        let l0 = if n_ints == 1 {
            Lane0WorkerScatter::Single(
                L1SingleWriteBackCache::new(),
                FlatSlabScatterBufs::new(lane0_parts, EmptyStrSingleRow { k0: 0, count: 0 }),
            )
        } else if k1_fits_i32 {
            Lane0WorkerScatter::CompactPair(
                L1PairWriteBackCache::new(),
                FlatSlabScatterBufs::new(
                    lane0_parts,
                    EmptyStrPairRow {
                        k0: 0,
                        k1: 0,
                        meta: 0,
                    },
                ),
            )
        } else {
            Lane0WorkerScatter::WidePair(FlatSlabScatterBufs::new(
                lane0_parts,
                EmptyStrWidePairRow {
                    pk: PackedPairKey {
                        k0: 0,
                        k1: 0,
                        nulls: 0,
                    },
                    count: 0,
                },
            ))
        };
        Self {
            l0,
            l0_null_k0: 0,
            l1: RadixStrScatterBufs::new(lane1_parts, 32_768, 512),
            has_run: false,
            run_k0: 0,
            run_k1: 0,
            run_nulls: 0,
            run_cnt: 0,
        }
    }

    #[inline(always)]
    fn emit_run(&mut self, l0_dst: &Lane0PartStore) {
        let cnt = self.run_cnt;
        match (&mut self.l0, l0_dst) {
            (Lane0WorkerScatter::Single(wb, sc), Lane0PartStore::Single(dst)) => {
                if (self.run_nulls & 1) != 0 {
                    self.l0_null_k0 += cnt as u64;
                } else {
                    wb.add(self.run_k0, cnt as u64, sc, dst);
                }
            }
            (Lane0WorkerScatter::CompactPair(wb, sc), Lane0PartStore::CompactPair(dst)) => {
                wb.add(self.run_k0, self.run_k1 as i32, self.run_nulls, cnt, sc, dst);
            }
            (Lane0WorkerScatter::WidePair(sc), Lane0PartStore::WidePair(dst)) => {
                let pk = PackedPairKey {
                    k0: self.run_k0,
                    k1: self.run_k1,
                    nulls: self.run_nulls & 3,
                };
                sc.push(
                    FlatPairArenaMap::hash_pk(pk),
                    EmptyStrWidePairRow {
                        pk,
                        count: cnt as u64,
                    },
                    dst,
                );
            }
            _ => unreachable!("Lane0WorkerScatter variant mismatch"),
        }
    }

    #[inline(always)]
    fn push_empty_str_weighted(
        &mut self,
        n_ints: u8,
        v0: i64,
        v1: i64,
        int_nulls: u8,
        add_cnt: u32,
        l0_dst: &Lane0PartStore,
    ) {
        debug_assert!((1..=EmptyStrPairRow::MAX_RUN_CNT).contains(&add_cnt));
        let eff_k1 = if n_ints == 1 { 0 } else { v1 };
        let eff_nulls = if n_ints == 1 {
            int_nulls & 1
        } else {
            int_nulls & 3
        };
        if self.has_run
            && self.run_k0 == v0
            && self.run_k1 == eff_k1
            && self.run_nulls == eff_nulls
            && let Some(sum) = self.run_cnt.checked_add(add_cnt)
            && sum <= EmptyStrPairRow::MAX_RUN_CNT
        {
            self.run_cnt = sum;
            return;
        }
        if self.has_run {
            self.emit_run(l0_dst);
        }
        self.has_run = true;
        self.run_k0 = v0;
        self.run_k1 = eff_k1;
        self.run_nulls = eff_nulls;
        self.run_cnt = add_cnt;
    }

    #[inline(always)]
    fn push_empty_str(
        &mut self,
        n_ints: u8,
        v0: i64,
        v1: i64,
        int_nulls: u8,
        l0_dst: &Lane0PartStore,
    ) {
        self.push_empty_str_weighted(n_ints, v0, v1, int_nulls, 1, l0_dst);
    }

    fn flush_all(
        &mut self,
        wid: usize,
        l0_dst: &Lane0PartStore,
        l0_null_dst: &AtomicU64,
        l1_dst: &RadixStrChunks<Lane1StrItem>,
    ) {
        if self.has_run {
            self.emit_run(l0_dst);
            self.has_run = false;
            self.run_cnt = 0;
        }
        match (&mut self.l0, l0_dst) {
            (Lane0WorkerScatter::Single(wb, sc), Lane0PartStore::Single(dst)) => {
                wb.flush(sc, dst);
                sc.flush_all(dst, wid);
                if self.l0_null_k0 > 0 {
                    l0_null_dst.fetch_add(self.l0_null_k0, AtomicOrdering::Relaxed);
                    self.l0_null_k0 = 0;
                }
            }
            (Lane0WorkerScatter::CompactPair(wb, sc), Lane0PartStore::CompactPair(dst)) => {
                wb.flush(sc, dst);
                sc.flush_all(dst, wid);
            }
            (Lane0WorkerScatter::WidePair(sc), Lane0PartStore::WidePair(dst)) => {
                sc.flush_all(dst, wid);
            }
            _ => unreachable!("Lane0WorkerScatter variant mismatch"),
        }
        self.l1.flush_all(l1_dst, wid);
    }
}

/// L1D-resident per-segment Lane-1 string-code filter built from an exact Lane-0 Pigeonhole
/// lower bound (`B_K_lb` -> `tau_str = ceil(B_K_lb / S)` -> exact global `COUNT(s) >= B_K_lb`).
/// 100% mathematically exact even with arbitrary secondary tie-breakers because every pruned string
/// has `total_global_count(s) < B_K_lb` (strictly less than at least `K` distinct Lane-0 groups!).
enum SegLane1Filter {
    /// Zero non-empty strings in this segment can ever reach `B_K_lb`.
    SkipAll { skip_null_str: bool },
    /// Only the exact sorted `codes` (accelerated by an exact L1/L2 bitset when span <= 524,288,
    /// falling back to a 1024-bit bloom + binary search for huge spans) can reach `B_K_lb`.
    Allowed {
        bitset: Option<Vec<u64>>,
        bloom: [u64; 16],
        codes: Vec<u32>,
        min_code: u32,
        max_code: u32,
        skip_null_str: bool,
    },
}

impl SegLane1Filter {
    fn from_sorted_codes(codes: Vec<u32>, skip_null_str: bool) -> Self {
        if codes.is_empty() {
            return Self::SkipAll { skip_null_str };
        }
        let mut bloom = [0u64; 16];
        let min_code = codes[0];
        let max_code = *codes.last().unwrap();
        let span = (max_code - min_code) as usize + 1;
        let bitset = if span <= 524_288 {
            let mut bm = vec![0u64; span.div_ceil(64)];
            for &c in &codes {
                let rel = (c - min_code) as usize;
                bm[rel >> 6] |= 1u64 << (rel & 63);
            }
            Some(bm)
        } else {
            for &c in &codes {
                let h = (c.wrapping_mul(0x9e37_79b1) >> 22) as usize;
                bloom[h >> 6] |= 1u64 << (h & 63);
            }
            None
        };
        Self::Allowed {
            bitset,
            bloom,
            codes,
            min_code,
            max_code,
            skip_null_str,
        }
    }

    #[inline(always)]
    fn skip_all_non_empty(&self) -> bool {
        matches!(self, Self::SkipAll { .. })
    }

    #[inline(always)]
    fn allows_null_str(&self) -> bool {
        match *self {
            Self::SkipAll { skip_null_str } | Self::Allowed { skip_null_str, .. } => !skip_null_str,
        }
    }

    #[inline(always)]
    fn allows_non_empty_code(&self, code: u32) -> bool {
        match self {
            Self::SkipAll { .. } => false,
            Self::Allowed {
                bitset,
                bloom,
                codes,
                min_code,
                max_code,
                ..
            } => {
                if code < *min_code || code > *max_code {
                    return false;
                }
                if let Some(bm) = bitset.as_deref() {
                    let rel = (code - *min_code) as usize;
                    return (bm[rel >> 6] & (1u64 << (rel & 63))) != 0;
                }
                let h = (code.wrapping_mul(0x9e37_79b1) >> 22) as usize;
                if (bloom[h >> 6] & (1u64 << (h & 63))) == 0 {
                    return false;
                }
                codes.binary_search(&code).is_ok()
            }
        }
    }
}

/// O(1) empty-string detection on lex-sorted `DictStrFdbp` (falls back to O(D) for unsorted dicts).
#[inline]
fn detect_dict_empty_info(view: &CtBlockView<'_>) -> (bool, Option<u32>) {
    if let CtBlockView::DictStrFdbp(d) = view
        && d.lex_sorted
    {
        if d.dict.is_empty() || !d.dict[0].is_empty() {
            return (false, None);
        }
        if d.dict.get(1).is_none_or(|b| !b.is_empty()) {
            return (true, Some(0));
        }
        return (true, None);
    }
    let Some(dict) = view.dict_entries() else {
        return (false, None);
    };
    let mut empty_cnt = 0usize;
    let mut first_empty = None;
    for (i, b) in dict.iter().enumerate() {
        if b.is_empty() {
            empty_cnt += 1;
            if first_empty.is_none() {
                first_empty = Some(i as u32);
            }
        }
    }
    (empty_cnt > 0, if empty_cnt == 1 { first_empty } else { None })
}

/// Header-only pre-check context for Two-Phase Lane-0-Exact-First execution (`Q16`/`Q18`!):
/// Phase 1 scans Lane 0 (`s == ""`) ONLY (zero Lane-1 work, O(1) non-empty tile/block skips!) and
/// computes exact global `B_K_exact` in Pass 2A. Phase 2 then computes `tau_str = ceil(B_K_exact / S)`
/// across all `S` cached `DictStrFdbpHeader`s (~1.5 ms) and either skips Lane 1 completely (0 heavy
/// non-empty strings) or runs a targeted Lane-1-ONLY scan over ONLY surviving heavy dict codes!
struct ShapeDTwoPhaseCtx {
    hdrs: Vec<Arc<DictStrFdbpHeader>>,
    empty_counts: Vec<u64>,
    total_null_str: u64,
    str_col_idx: usize,
    int_specs: Vec<(usize, usize, bool)>, // (gi, col_idx, is_extract_minute)
}

enum Phase2Lane1Plan {
    /// Mathematically proven: zero non-empty or NULL strings can reach or tie `B_K_exact`!
    SkipCompletely,
    /// Only a tiny set of per-segment allowed dict codes (or NULLs) can reach `B_K_exact`.
    Filtered(Vec<SegLane1Filter>),
    /// Fallback (e.g. `< K` Lane-0 groups or flat distribution): scan all non-empty/NULL rows.
    Unfiltered,
}

#[allow(clippy::too_many_arguments)]
fn try_prepare_shape_d_two_phase_ctx(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    pred_plan: &CompiledCtPlan<'_>,
    group_keys: &[CustomGroupKey],
    col_idx_by_low: &CtFastHashMap<String, usize>,
    n_ints: u8,
    top_k: Option<&CtAggTopK>,
    total_rows: u64,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<ShapeDTwoPhaseCtx>> {
    if !pred_plan.is_empty() || active_segs.len() < 4 || total_rows == 0 {
        return Ok(None);
    }
    let Some(tk) = top_k else {
        return Ok(None);
    };
    if tk.limit < 1
        || tk.limit > 128
        || tk.order_by.is_empty()
        || tk.order_by[0].is_group_key
        || !tk.order_by[0].desc
    {
        return Ok(None);
    }
    let mut int_specs: Vec<(usize, usize, bool)> = Vec::with_capacity(2);
    let mut str_col_idx_opt: Option<usize> = None;
    for (gi, gk) in group_keys.iter().enumerate() {
        match gk {
            CustomGroupKey::Column(name) => {
                let Some(&ci) = col_idx_by_low.get(&name.to_ascii_lowercase()) else {
                    return Ok(None);
                };
                let base_ty = match &schema.columns[ci].col_type {
                    CustomColType::Nullable(inner) | CustomColType::LowCardinality(inner) => {
                        inner.as_ref()
                    }
                    other => other,
                };
                match base_ty {
                    CustomColType::Int8
                    | CustomColType::Int16
                    | CustomColType::Int32
                    | CustomColType::Int64
                    | CustomColType::UInt8
                    | CustomColType::UInt16
                    | CustomColType::UInt32
                    | CustomColType::UInt64
                    | CustomColType::Date
                    | CustomColType::Date32
                    | CustomColType::DateTime(_)
                    | CustomColType::DateTime64(_)
                    | CustomColType::DateTime64Tz(_, _) => {
                        int_specs.push((gi, ci, false));
                    }
                    CustomColType::String | CustomColType::FixedString(_) => {
                        if str_col_idx_opt.is_some() {
                            return Ok(None);
                        }
                        str_col_idx_opt = Some(ci);
                    }
                    _ => return Ok(None),
                }
            }
            CustomGroupKey::ExtractMinute(name) => {
                let Some(&ci) = col_idx_by_low.get(&name.to_ascii_lowercase()) else {
                    return Ok(None);
                };
                let base_ty = match &schema.columns[ci].col_type {
                    CustomColType::Nullable(inner) | CustomColType::LowCardinality(inner) => {
                        inner.as_ref()
                    }
                    other => other,
                };
                match base_ty {
                    CustomColType::Int8
                    | CustomColType::Int16
                    | CustomColType::Int32
                    | CustomColType::Int64
                    | CustomColType::UInt8
                    | CustomColType::UInt16
                    | CustomColType::UInt32
                    | CustomColType::UInt64
                    | CustomColType::Date
                    | CustomColType::Date32
                    | CustomColType::DateTime(_)
                    | CustomColType::DateTime64(_)
                    | CustomColType::DateTime64Tz(_, _) => {
                        int_specs.push((gi, ci, true));
                    }
                    _ => return Ok(None),
                }
            }
            _ => return Ok(None),
        }
    }
    let Some(str_col_idx) = str_col_idx_opt else {
        return Ok(None);
    };
    if int_specs.len() != n_ints as usize {
        return Ok(None);
    }
    let str_cid = schema.columns[str_col_idx].col_id;
    let s_count = active_segs.len();
    let mut hdrs: Vec<Arc<DictStrFdbpHeader>> = Vec::with_capacity(s_count);
    let mut empty_counts: Vec<u64> = Vec::with_capacity(s_count);
    let mut total_empty_rows = 0u64;
    let mut total_null_str = 0u64;
    for seg in active_segs {
        if !matches!(
            resolve_pgm_row_window(seg, schema, pred_plan),
            PgmWindowOutcome::Full
        ) {
            return Ok(None);
        }
        let Some(col_ent) = seg.cols_by_id.get(&str_cid) else {
            return Ok(None);
        };
        if col_ent.col_type != schema.columns[str_col_idx].col_type {
            return Ok(None);
        }
        let Some(hdr) =
            read_dict_str_fdbp_header_only(seg, schema, str_cid, key_ring, block_cache)?
        else {
            return Ok(None);
        };
        if !hdr.lex_sorted || hdr.dict_counts.is_none() {
            return Ok(None);
        }
        let counts = hdr.dict_counts.as_deref().unwrap();
        let ec = if hdr.dict_len() > 0 && hdr.dict_bytes(0).is_empty() {
            if hdr.dict_len() > 1 && hdr.dict_bytes(1).is_empty() {
                return Ok(None);
            }
            counts[0] as u64
        } else {
            0
        };
        empty_counts.push(ec);
        total_empty_rows = total_empty_rows.saturating_add(ec);
        total_null_str =
            total_null_str.saturating_add(seg.row_count.saturating_sub(col_ent.non_null_count as u64));
        hdrs.push(hdr);
    }
    if total_empty_rows.saturating_mul(2) < total_rows {
        return Ok(None);
    }
    Ok(Some(ShapeDTwoPhaseCtx {
        hdrs,
        empty_counts,
        total_null_str,
        str_col_idx,
        int_specs,
    }))
}

fn build_phase2_lane1_plan_from_exact_bk(
    ctx: &ShapeDTwoPhaseCtx,
    b_k_exact: u64,
    have_k_groups: bool,
) -> Result<Phase2Lane1Plan> {
    let s_count = ctx.hdrs.len();
    if !have_k_groups || b_k_exact < 2 {
        return Ok(Phase2Lane1Plan::Unfiltered);
    }
    let tau_str = b_k_exact.div_ceil(s_count as u64);
    if tau_str < 2 {
        return Ok(Phase2Lane1Plan::Unfiltered);
    }
    let tau_u32 = u32::try_from(tau_str).unwrap_or(u32::MAX);
    let hdrs_ref = ctx.hdrs.as_slice();
    let empty_counts_ref = ctx.empty_counts.as_slice();
    let scan_ok = AtomicBool::new(true);
    let next_s = AtomicUsize::new(0);
    let scan_workers = ct_worker_count().min(s_count).max(1);
    let scan_ok_ref = &scan_ok;
    let next_s_ref = &next_s;
    let per_worker_cands: Vec<Vec<(usize, u32, u32)>> = run_ct_workers(scan_workers, |_| {
        let mut local: Vec<(usize, u32, u32)> = Vec::new();
        loop {
            if !scan_ok_ref.load(AtomicOrdering::Relaxed) {
                break;
            }
            let si = next_s_ref.fetch_add(1, AtomicOrdering::Relaxed);
            if si >= s_count {
                break;
            }
            let counts = hdrs_ref[si].dict_counts.as_deref().unwrap();
            let start_code = usize::from(empty_counts_ref[si] > 0);
            let mut seg_hits = 0usize;
            for (ci, &cnt) in counts.iter().enumerate().skip(start_code) {
                if cnt >= tau_u32 {
                    seg_hits += 1;
                    if seg_hits > 65_536 {
                        scan_ok_ref.store(false, AtomicOrdering::Relaxed);
                        break;
                    }
                    local.push((si, ci as u32, cnt));
                }
            }
        }
        Ok(local)
    })?;
    if !scan_ok.load(AtomicOrdering::Relaxed) {
        return Ok(Phase2Lane1Plan::Unfiltered);
    }

    let mut cand_partial: CtFastHashMap<&[u8], (u64, u32)> =
        HashMap::with_capacity_and_hasher(4096, CtBuildHasher::default());
    for batch in &per_worker_cands {
        for &(si, ci, cnt) in batch {
            let b = ctx.hdrs[si].dict_bytes(ci as usize);
            if !b.is_empty() {
                if let Some(ent) = cand_partial.get_mut(b) {
                    ent.0 = ent.0.saturating_add(cnt as u64);
                    ent.1 = ent.1.saturating_add(1);
                } else {
                    if cand_partial.len() >= 262_144 {
                        return Ok(Phase2Lane1Plan::Unfiltered);
                    }
                    cand_partial.insert(b, (cnt as u64, 1));
                }
            }
        }
    }
    let tau_m1 = tau_str.saturating_sub(1);
    let mut cand_strs: Vec<&[u8]> = Vec::new();
    for (s, (p_sum, seen_segs)) in cand_partial {
        let rem_segs = (s_count as u64).saturating_sub(seen_segs as u64);
        let ub = p_sum.saturating_add(rem_segs.saturating_mul(tau_m1));
        if ub >= b_k_exact {
            cand_strs.push(s);
        }
    }
    if cand_strs.len() > 32_768 {
        return Ok(Phase2Lane1Plan::Unfiltered);
    }

    let mut heavy_strs: Vec<&[u8]> = Vec::new();
    if cand_strs.len() >= 64 {
        let cand_ref = cand_strs.as_slice();
        let next_c = AtomicUsize::new(0);
        let next_c_ref = &next_c;
        let vw = ct_worker_count().min(cand_strs.len().div_ceil(16)).max(1);
        let parts: Vec<Vec<usize>> = run_ct_workers(vw, |_| {
            let mut kept = Vec::new();
            loop {
                let ci = next_c_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if ci >= cand_ref.len() {
                    break;
                }
                let s = cand_ref[ci];
                let mut sum = 0u64;
                for h in hdrs_ref {
                    if let Some(code) = h.find_dict_code(s) {
                        sum += h.dict_counts.as_deref().unwrap()[code] as u64;
                    }
                }
                if sum >= b_k_exact {
                    kept.push(ci);
                }
            }
            Ok(kept)
        })?;
        for batch in parts {
            for ci in batch {
                heavy_strs.push(cand_strs[ci]);
            }
        }
    } else {
        for &s in &cand_strs {
            let mut sum = 0u64;
            for h in hdrs_ref {
                if let Some(code) = h.find_dict_code(s) {
                    sum += h.dict_counts.as_deref().unwrap()[code] as u64;
                }
            }
            if sum >= b_k_exact {
                heavy_strs.push(s);
            }
        }
    }

    if heavy_strs.len() > 8_192 {
        return Ok(Phase2Lane1Plan::Unfiltered);
    }
    let skip_null_str = ctx.total_null_str < b_k_exact;
    #[cfg(test)]
    Q16_Q18_LANE0_PIGEONHOLE_HITS.fetch_add(1, AtomicOrdering::Relaxed);

    if heavy_strs.is_empty() && skip_null_str {
        return Ok(Phase2Lane1Plan::SkipCompletely);
    }

    let heavy_ref = heavy_strs.as_slice();
    let next_f = AtomicUsize::new(0);
    let next_f_ref = &next_f;
    let fw = ct_worker_count().min(s_count).max(1);
    let parts: Vec<Vec<(usize, SegLane1Filter)>> = run_ct_workers(fw, |_| {
        let mut out = Vec::new();
        loop {
            let si = next_f_ref.fetch_add(1, AtomicOrdering::Relaxed);
            if si >= s_count {
                break;
            }
            let h = &hdrs_ref[si];
            let mut codes: Vec<u32> = Vec::new();
            for &s in heavy_ref {
                if let Some(c) = h.find_dict_code(s) {
                    codes.push(c as u32);
                }
            }
            codes.sort_unstable();
            codes.dedup();
            out.push((si, SegLane1Filter::from_sorted_codes(codes, skip_null_str)));
        }
        Ok(out)
    })?;
    let mut flat: Vec<(usize, SegLane1Filter)> = parts.into_iter().flatten().collect();
    flat.sort_unstable_by_key(|(si, _)| *si);
    Ok(Phase2Lane1Plan::Filtered(
        flat.into_iter().map(|(_, f)| f).collect(),
    ))
}

/// Targeted Phase-2 Lane-1-ONLY scan executed ONLY when Phase-2 header Pigeonhole finds `>= 1`
/// heavy non-empty/NULL string (or falls back on `< K` Lane-0 groups). Skips all segments with
/// `SkipAll { skip_null_str: true }`, skips all empty strings, and skips 128-row blocks outside
/// `[min_code..=max_code]` in O(1)!
#[allow(clippy::too_many_arguments)]
fn scan_shape_d_lane1_only_for_phase2(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    ctx: &ShapeDTwoPhaseCtx,
    filters_opt: Option<&[SegLane1Filter]>,
    n_ints: u8,
    lane1_parts: usize,
    l1_dst: &RadixStrChunks<Lane1StrItem>,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<bool> {
    let s_count = active_segs.len();
    let mut seg_idxs: Vec<usize> = Vec::with_capacity(s_count);
    for si in 0..s_count {
        if let Some(fs) = filters_opt
            && matches!(fs[si], SegLane1Filter::SkipAll { skip_null_str: true })
        {
            continue;
        }
        seg_idxs.push(si);
    }
    if seg_idxs.is_empty() {
        return Ok(true);
    }

    let mut cols: Vec<usize> = Vec::with_capacity(3);
    cols.push(ctx.str_col_idx);
    for &(_, ci, _) in &ctx.int_specs {
        if !cols.contains(&ci) {
            cols.push(ci);
        }
    }
    cols.sort_unstable();
    let cids: Vec<u32> = cols.iter().map(|&ci| schema.columns[ci].col_id).collect();
    let sv_pos = cols.iter().position(|&ci| ci == ctx.str_col_idx).unwrap();
    let iv0_pos = cols.iter().position(|&ci| ci == ctx.int_specs[0].1).unwrap();
    let iv1_pos = if n_ints == 2 {
        Some(cols.iter().position(|&ci| ci == ctx.int_specs[1].1).unwrap())
    } else {
        None
    };

    let next_p = AtomicUsize::new(0);
    let ok_flag = AtomicBool::new(true);
    let workers = ct_worker_count().min(seg_idxs.len()).max(1);
    let seg_idxs_ref = seg_idxs.as_slice();
    let cols_ref = cols.as_slice();
    let cids_ref = cids.as_slice();
    let next_p_ref = &next_p;
    let ok_ref = &ok_flag;

    let _ = run_ct_workers(workers, |wid| {
        let mut l1_sc = RadixStrScatterBufs::<Lane1StrItem>::new(lane1_parts, 32_768, 512);
        let mut l1_preagg = Lane1DictPreAggMap::new();
        let mut i0_buf = [0i64; 128];
        let mut i1_buf = [0i64; 128];
        let mut c_buf = [u32::MAX; 128];
        let mut mw0 = FastMinuteWindow::new();
        let mut mw1 = FastMinuteWindow::new();
        loop {
            if !ok_ref.load(AtomicOrdering::Relaxed) {
                break;
            }
            let pos = next_p_ref.fetch_add(1, AtomicOrdering::Relaxed);
            if pos >= seg_idxs_ref.len() {
                break;
            }
            let si = seg_idxs_ref[pos];
            let seg = active_segs[si];
            let row_count = seg.row_count as usize;
            let f_opt = filters_opt.map(|fs| &fs[si]);

            let mut raw_blocks: HashMap<u32, Arc<Vec<u8>>> = HashMap::with_capacity(cids_ref.len());
            let mut missing = Vec::new();
            let cache_allowed =
                !seg.tde_encrypted || key_ring.is_some_and(|kr| kr.has_master_key());
            for &cid in cids_ref {
                if cache_allowed
                    && CtBlockCache::is_cacheable(schema, cid)
                    && let Some(cache) = block_cache
                    && let Some(hit) = cache.get(&schema.name, seg.seg_id, cid)
                {
                    raw_blocks.insert(cid, hit);
                } else {
                    missing.push(cid);
                }
            }
            if !missing.is_empty() {
                let mut file = seg.open_reader()?;
                read_ctseg_raw_blocks_selective(
                    &mut file,
                    seg,
                    &missing,
                    None,
                    row_count,
                    &mut raw_blocks,
                    schema,
                    key_ring,
                    block_cache,
                )?;
            }
            let Some((views, _)) = parse_prepared_views(
                &raw_blocks,
                cols_ref,
                schema,
                row_count,
                seg,
                key_ring,
                block_cache,
            )?
            else {
                ok_ref.store(false, AtomicOrdering::Relaxed);
                break;
            };
            let Some(dict) = views[sv_pos].dict_entries() else {
                ok_ref.store(false, AtomicOrdering::Relaxed);
                break;
            };
            let has_empty0 = ctx.empty_counts[si] > 0;
            let band0 = if ctx.int_specs[0].2 {
                let col0 = &schema.columns[ctx.int_specs[0].1];
                let scale0 = FastTsScale::from_col_type(&col0.col_type, false);
                seg.cols_by_id
                    .get(&col0.col_id)
                    .filter(|e| e.non_null_count > 0)
                    .map_or(MinuteBand::GeneralScale(scale0), |e| {
                        MinuteBand::from_zone_map_and_scale(e.zone_map.as_ref(), scale0)
                    })
            } else {
                MinuteBand::General
            };
            let band1 = if n_ints == 2 && ctx.int_specs[1].2 {
                let col1 = &schema.columns[ctx.int_specs[1].1];
                let scale1 = FastTsScale::from_col_type(&col1.col_type, false);
                seg.cols_by_id
                    .get(&col1.col_id)
                    .filter(|e| e.non_null_count > 0)
                    .map_or(MinuteBand::GeneralScale(scale1), |e| {
                        MinuteBand::from_zone_map_and_scale(e.zone_map.as_ref(), scale1)
                    })
            } else {
                MinuteBand::General
            };
            mw0.reset();
            mw1.reset();
            let nbm0 = views[iv0_pos].null_bitmap();
            let nbm1 = iv1_pos.and_then(|p| views[p].null_bitmap());
            let fdbp_opt = match &views[sv_pos] {
                CtBlockView::DictStrFdbp(d) => Some(d),
                _ => None,
            };
            let (blk_min_code, blk_max_code, can_blk_range_skip) = match f_opt {
                Some(SegLane1Filter::Allowed {
                    min_code,
                    max_code,
                    skip_null_str,
                    ..
                }) => (
                    *min_code as u64,
                    *max_code as u64,
                    *skip_null_str || fdbp_opt.is_some_and(|d| d.null_bm.is_none()),
                ),
                _ => (0u64, u64::MAX, false),
            };
            let id_blocks_opt = fdbp_opt.map(|d| d.ids.blocks());

            let mut row = 0usize;
            let mut b_idx = 0usize;
            while row < row_count {
                let take = (row_count - row).min(128);
                if can_blk_range_skip
                    && let Some(id_blocks) = id_blocks_opt
                    && b_idx < id_blocks.len()
                {
                    let bm = &id_blocks[b_idx];
                    if bm.max_val < blk_min_code || bm.min_val > blk_max_code {
                        row += take;
                        b_idx += 1;
                        continue;
                    }
                }
                views[sv_pos].unpack_dict_codes_range(row, take, &mut c_buf[..take]);
                let mut hit_idxs = [0u8; 128];
                let mut hit_n = 0usize;
                for (j, &code) in c_buf[..take].iter().enumerate() {
                    if has_empty0 && code == 0 {
                        continue;
                    }
                    let keep = if let Some(f) = f_opt {
                        if code == u32::MAX {
                            f.allows_null_str()
                        } else {
                            f.allows_non_empty_code(code)
                        }
                    } else {
                        true
                    };
                    if keep {
                        hit_idxs[hit_n] = j as u8;
                        hit_n += 1;
                    }
                }
                if hit_n == 0 {
                    row += take;
                    b_idx += 1;
                    continue;
                }
                views[iv0_pos].unpack_i64_range(row, take, &mut i0_buf[..take]);
                if ctx.int_specs[0].2 {
                    for &hj in &hit_idxs[..hit_n] {
                        let j = hj as usize;
                        mw0.transform_i64_slice(&mut i0_buf[j..=j], band0);
                    }
                }
                if let Some(p1) = iv1_pos {
                    views[p1].unpack_i64_range(row, take, &mut i1_buf[..take]);
                    if ctx.int_specs[1].2 {
                        for &hj in &hit_idxs[..hit_n] {
                            let j = hj as usize;
                            mw1.transform_i64_slice(&mut i1_buf[j..=j], band1);
                        }
                    }
                }
                for &hj in &hit_idxs[..hit_n] {
                    let j = hj as usize;
                    let code = c_buf[j];
                    let r = row + j;
                    let mut int_nulls = 0u8;
                    let v0 = if nbm0.is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0) {
                        int_nulls |= 1u8;
                        0
                    } else {
                        i0_buf[j]
                    };
                    let v1 = if iv1_pos.is_some() {
                        if nbm1.is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0) {
                            int_nulls |= 2u8;
                            0
                        } else {
                            i1_buf[j]
                        }
                    } else {
                        0
                    };
                    let preagg_nulls = if code == u32::MAX {
                        int_nulls | (1u8 << 3)
                    } else {
                        int_nulls
                    };
                    if !l1_preagg.try_inc(v0, v1, code, preagg_nulls) {
                        if !l1_preagg.flush_for_seg(n_ints, dict, &[], &mut l1_sc, l1_dst) {
                            ok_ref.store(false, AtomicOrdering::Relaxed);
                            return Ok(());
                        }
                        let _ = l1_preagg.try_inc(v0, v1, code, preagg_nulls);
                    }
                }
                row += take;
                b_idx += 1;
            }
            if l1_preagg.len > 0
                && !l1_preagg.flush_for_seg(n_ints, dict, &[], &mut l1_sc, l1_dst)
            {
                ok_ref.store(false, AtomicOrdering::Relaxed);
                return Ok(());
            }
        }
        l1_sc.flush_all(l1_dst, wid);
        Ok(())
    })?;
    Ok(ok_flag.load(AtomicOrdering::Relaxed))
}

/// Direct 128-row BP128 + `DictStrFdbp` null-free tile scanner for dense unfiltered `Q16`/`Q18`!
/// - Skips unpacking `d.ids` entirely on all-empty tiles (`d.tile_minmax[t] == (ec, ec)`) AND on
///   every all-empty 128-row BP128 block (`min_val == ec && max_val == ec`).
/// - Skips unpacking `EventTime` (`k1`) entirely on every 128-row block lying within a single
///   minute (`RawMinuteMode::const_block_minute`), and uses 1-cycle window tracking otherwise.
/// - Emits constant-key 128-row blocks in O(1) via `push_empty_str_weighted(count_in_blk)`.
#[allow(clippy::too_many_arguments, dead_code)]
fn scan_shape_d_bp128_fdbp_nullfree_tile(
    k0_bp: &ParsedInt64Bp128<'_>,
    k1_spec: Option<(&ParsedInt64Bp128<'_>, Option<RawMinuteMode>)>,
    d: &ParsedDictStrFdbp<'_>,
    dict_hashes: &[u64],
    unique_empty_code: u32,
    n_ints: u8,
    t: usize,
    r_lo: usize,
    r_hi: usize,
    l1_filter: Option<&SegLane1Filter>,
    sc: &mut ShapeDV2Scatter,
    l1_preagg: &mut Lane1DictPreAggMap,
    l0_dst: &Lane0PartStore,
    l1_dst: &RadixStrChunks<Lane1StrItem>,
) -> bool {
    if r_lo >= r_hi {
        return true;
    }
    let skip_all_l1 = l1_filter.is_some_and(SegLane1Filter::skip_all_non_empty);
    if skip_all_l1
        && d.tile_minmax
            .get(t)
            .is_some_and(|&(lo, hi)| unique_empty_code < lo || unique_empty_code > hi)
    {
        return true;
    }
    let ec_u64 = unique_empty_code as u64;
    let tile_all_empty = d
        .tile_minmax
        .get(t)
        .is_some_and(|&(lo, hi)| lo == unique_empty_code && hi == unique_empty_code);
    let k0_scale = k0_bp.scale;
    let k0_blocks = k0_bp.bp.blocks();
    let k0_is_delta = k0_bp.bp.is_delta();
    let id_blocks = d.ids.blocks();
    let id_is_delta = d.ids.is_delta();
    let dict = d.dict.as_slice();

    let b_start = r_lo / 128;
    let b_end = r_hi.div_ceil(128);
    let mut u0_buf = [0u64; 128];
    let mut u1_buf = [0u64; 128];
    let mut m1_buf = [0i32; 128];
    let mut c_buf = [0u64; 128];
    let mut min_win = FastMinuteWindow::new();

    for b in b_start..b_end {
        #[cfg(test)]
        TEST_BP128_DIRECT_BLOCKS.fetch_add(1, AtomicOrdering::Relaxed);

        let blk_row0 = b * 128;
        let k0_meta = &k0_blocks[b];
        let blen = k0_meta.block_len as usize;
        let local_start = r_lo.saturating_sub(blk_row0);
        let local_end = (r_hi - blk_row0).min(blen);
        if local_start >= local_end {
            continue;
        }
        let count_in_blk = (local_end - local_start) as u32;
        let k0_const = k0_meta.bit_width == 0 && (!k0_is_delta || k0_meta.delta_base == 0);
        let id_meta = &id_blocks[b];
        if skip_all_l1 && (id_meta.min_val > ec_u64 || id_meta.max_val < ec_u64) {
            continue;
        }
        let blk_all_empty = tile_all_empty
            || (id_meta.min_val == ec_u64 && id_meta.max_val == ec_u64)
            || (id_meta.bit_width == 0
                && (!id_is_delta || id_meta.delta_base == 0)
                && id_meta.base_val == ec_u64);

        if let Some((k1_bp, k1_min_mode)) = k1_spec {
            let k1_blocks = k1_bp.bp.blocks();
            let k1_is_delta = k1_bp.bp.is_delta();
            let k1_meta = &k1_blocks[b];
            let k1_const_val: Option<i64> = if let Some(mmode) = k1_min_mode {
                let cm = mmode.const_block_minute(k1_meta, k1_is_delta);
                #[cfg(test)]
                if cm.is_some() {
                    TEST_SAME_MINUTE_BLOCKS.fetch_add(1, AtomicOrdering::Relaxed);
                }
                cm.map(i64::from)
            } else if k1_meta.bit_width == 0 && (!k1_is_delta || k1_meta.delta_base == 0) {
                Some((k1_meta.base_val as i64).wrapping_mul(k1_bp.scale))
            } else {
                None
            };

            if blk_all_empty {
                if k0_const && let Some(v1) = k1_const_val {
                    let v0 = (k0_meta.base_val as i64).wrapping_mul(k0_scale);
                    sc.push_empty_str_weighted(n_ints, v0, v1, 0, count_in_blk, l0_dst);
                    continue;
                }
                if !k0_const {
                    k0_bp.bp.unpack_block(b, &mut u0_buf);
                }
                if let Some(v1) = k1_const_val {
                    if k0_scale == 1 {
                        for &raw0 in &u0_buf[local_start..local_end] {
                            sc.push_empty_str(n_ints, raw0 as i64, v1, 0, l0_dst);
                        }
                    } else {
                        for &raw0 in &u0_buf[local_start..local_end] {
                            sc.push_empty_str(
                                n_ints,
                                (raw0 as i64).wrapping_mul(k0_scale),
                                v1,
                                0,
                                l0_dst,
                            );
                        }
                    }
                    continue;
                }
                k1_bp.bp.unpack_block(b, &mut u1_buf);
                if let Some(mmode) = k1_min_mode {
                    mmode.extract_slice(
                        &u1_buf[local_start..local_end],
                        &mut m1_buf[local_start..local_end],
                        &mut min_win,
                    );
                    if k0_const {
                        let v0 = (k0_meta.base_val as i64).wrapping_mul(k0_scale);
                        for &m1 in &m1_buf[local_start..local_end] {
                            sc.push_empty_str(n_ints, v0, m1 as i64, 0, l0_dst);
                        }
                    } else if k0_scale == 1 {
                        for j in local_start..local_end {
                            sc.push_empty_str(n_ints, u0_buf[j] as i64, m1_buf[j] as i64, 0, l0_dst);
                        }
                    } else {
                        for j in local_start..local_end {
                            sc.push_empty_str(
                                n_ints,
                                (u0_buf[j] as i64).wrapping_mul(k0_scale),
                                m1_buf[j] as i64,
                                0,
                                l0_dst,
                            );
                        }
                    }
                } else {
                    let k1_scale = k1_bp.scale;
                    if k0_const {
                        let v0 = (k0_meta.base_val as i64).wrapping_mul(k0_scale);
                        for &raw1 in &u1_buf[local_start..local_end] {
                            let v1 = if k1_scale == 1 {
                                raw1 as i64
                            } else {
                                (raw1 as i64).wrapping_mul(k1_scale)
                            };
                            sc.push_empty_str(n_ints, v0, v1, 0, l0_dst);
                        }
                    } else {
                        for j in local_start..local_end {
                            let v0 = if k0_scale == 1 {
                                u0_buf[j] as i64
                            } else {
                                (u0_buf[j] as i64).wrapping_mul(k0_scale)
                            };
                            let v1 = if k1_scale == 1 {
                                u1_buf[j] as i64
                            } else {
                                (u1_buf[j] as i64).wrapping_mul(k1_scale)
                            };
                            sc.push_empty_str(n_ints, v0, v1, 0, l0_dst);
                        }
                    }
                }
                continue;
            }

            // Mixed empty + non-empty `SearchPhrase` block for `n_ints == 2`:
            d.ids.unpack_block(b, &mut c_buf);
            if !k0_const {
                k0_bp.bp.unpack_block(b, &mut u0_buf);
            }
            let k0_fixed = if k0_const {
                (k0_meta.base_val as i64).wrapping_mul(k0_scale)
            } else {
                0
            };
            if let Some(v1) = k1_const_val {
                for j in local_start..local_end {
                    let v0 = if k0_const {
                        k0_fixed
                    } else if k0_scale == 1 {
                        u0_buf[j] as i64
                    } else {
                        (u0_buf[j] as i64).wrapping_mul(k0_scale)
                    };
                    let code = c_buf[j];
                    if code == ec_u64 {
                        sc.push_empty_str(n_ints, v0, v1, 0, l0_dst);
                    } else if !skip_all_l1
                        && l1_filter.is_none_or(|f| f.allows_non_empty_code(code as u32))
                        && !l1_preagg.try_inc(v0, v1, code as u32, 0)
                    {
                        if !l1_preagg.flush_for_seg(n_ints, dict, dict_hashes, &mut sc.l1, l1_dst)
                        {
                            return false;
                        }
                        let _ = l1_preagg.try_inc(v0, v1, code as u32, 0);
                    }
                }
            } else {
                k1_bp.bp.unpack_block(b, &mut u1_buf);
                if let Some(mmode) = k1_min_mode {
                    mmode.extract_slice(
                        &u1_buf[local_start..local_end],
                        &mut m1_buf[local_start..local_end],
                        &mut min_win,
                    );
                    for j in local_start..local_end {
                        let v0 = if k0_const {
                            k0_fixed
                        } else if k0_scale == 1 {
                            u0_buf[j] as i64
                        } else {
                            (u0_buf[j] as i64).wrapping_mul(k0_scale)
                        };
                        let v1 = m1_buf[j] as i64;
                        let code = c_buf[j];
                        if code == ec_u64 {
                            sc.push_empty_str(n_ints, v0, v1, 0, l0_dst);
                        } else if !skip_all_l1
                            && l1_filter.is_none_or(|f| f.allows_non_empty_code(code as u32))
                            && !l1_preagg.try_inc(v0, v1, code as u32, 0)
                        {
                            if !l1_preagg
                                .flush_for_seg(n_ints, dict, dict_hashes, &mut sc.l1, l1_dst)
                            {
                                return false;
                            }
                            let _ = l1_preagg.try_inc(v0, v1, code as u32, 0);
                        }
                    }
                } else {
                    let k1_scale = k1_bp.scale;
                    for j in local_start..local_end {
                        let v0 = if k0_const {
                            k0_fixed
                        } else if k0_scale == 1 {
                            u0_buf[j] as i64
                        } else {
                            (u0_buf[j] as i64).wrapping_mul(k0_scale)
                        };
                        let v1 = if k1_scale == 1 {
                            u1_buf[j] as i64
                        } else {
                            (u1_buf[j] as i64).wrapping_mul(k1_scale)
                        };
                        let code = c_buf[j];
                        if code == ec_u64 {
                            sc.push_empty_str(n_ints, v0, v1, 0, l0_dst);
                        } else if !skip_all_l1
                            && l1_filter.is_none_or(|f| f.allows_non_empty_code(code as u32))
                            && !l1_preagg.try_inc(v0, v1, code as u32, 0)
                        {
                            if !l1_preagg
                                .flush_for_seg(n_ints, dict, dict_hashes, &mut sc.l1, l1_dst)
                            {
                                return false;
                            }
                            let _ = l1_preagg.try_inc(v0, v1, code as u32, 0);
                        }
                    }
                }
            }
        } else {
            // `n_ints == 1` (`Q16` hot path):
            if blk_all_empty {
                if k0_const {
                    let v0 = (k0_meta.base_val as i64).wrapping_mul(k0_scale);
                    sc.push_empty_str_weighted(1, v0, 0, 0, count_in_blk, l0_dst);
                    continue;
                }
                k0_bp.bp.unpack_block(b, &mut u0_buf);
                if k0_scale == 1 {
                    for &raw0 in &u0_buf[local_start..local_end] {
                        sc.push_empty_str(1, raw0 as i64, 0, 0, l0_dst);
                    }
                } else {
                    for &raw0 in &u0_buf[local_start..local_end] {
                        sc.push_empty_str(
                            1,
                            (raw0 as i64).wrapping_mul(k0_scale),
                            0,
                            0,
                            l0_dst,
                        );
                    }
                }
                continue;
            }
            d.ids.unpack_block(b, &mut c_buf);
            if k0_const {
                let v0 = (k0_meta.base_val as i64).wrapping_mul(k0_scale);
                for &code in &c_buf[local_start..local_end] {
                    if code == ec_u64 {
                        sc.push_empty_str(1, v0, 0, 0, l0_dst);
                    } else if !skip_all_l1
                        && l1_filter.is_none_or(|f| f.allows_non_empty_code(code as u32))
                        && !l1_preagg.try_inc(v0, 0, code as u32, 0)
                    {
                        if !l1_preagg.flush_for_seg(1, dict, dict_hashes, &mut sc.l1, l1_dst) {
                            return false;
                        }
                        let _ = l1_preagg.try_inc(v0, 0, code as u32, 0);
                    }
                }
            } else {
                k0_bp.bp.unpack_block(b, &mut u0_buf);
                for j in local_start..local_end {
                    let v0 = if k0_scale == 1 {
                        u0_buf[j] as i64
                    } else {
                        (u0_buf[j] as i64).wrapping_mul(k0_scale)
                    };
                    let code = c_buf[j];
                    if code == ec_u64 {
                        sc.push_empty_str(1, v0, 0, 0, l0_dst);
                    } else if !skip_all_l1
                        && l1_filter.is_none_or(|f| f.allows_non_empty_code(code as u32))
                        && !l1_preagg.try_inc(v0, 0, code as u32, 0)
                    {
                        if !l1_preagg.flush_for_seg(1, dict, dict_hashes, &mut sc.l1, l1_dst) {
                            return false;
                        }
                        let _ = l1_preagg.try_inc(v0, 0, code as u32, 0);
                    }
                }
            }
        }
    }
    true
}

/// Disjoint-Lane Radix Engine for `(1..=2 Ints, 1 Column Str) + COUNT(*)` (`Q16`, `Q18`, `Q14`).
///
/// Exact drop-in replacement for `execute_multi_seg_shape_d_empty_str_radix` combining:
/// - Direct fused BP128 + `DictStrFdbp` null-free block scanner with O(1) all-empty & same-minute skips
/// - Zero-division GCD-scale-aware `FastMinuteWindow`
/// - 3-tier Lane-0 coalescing (register RLE -> 16 KiB L1D write-back cache -> 256 KiB L2 contiguous
///   `FlatSlabScatterBufs` -> `64 KiB` contiguous `FlatSlabPartChunks`)
/// - Exact 8-bit saturating L2-resident `TopKCountSketch` with cross-lane `global_kth_lb` propagation
///   for `ORDER BY COUNT(*) DESC LIMIT K` (zero false negatives, 100% exact tie-breakers & `OFFSET`).
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
#[cfg(test)]
pub(super) static Q18_K0_CMS_PREFILTER_HITS: AtomicU64 = AtomicU64::new(0);

#[inline(always)]
fn k0_cms_h0(v: i64) -> usize {
    let mut x = (v as u64).wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x as usize
}

#[inline(always)]
fn k0_cms_h1(v: i64) -> usize {
    let mut x = (v as u64).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    x = x.wrapping_mul(0x517c_c1b7_2722_0a95);
    x ^= x >> 29;
    x as usize
}

/// 100% mathematically exact Leading-Key (`k0`) Count-Min Upper-Bound Pre-Filter for multi-column
/// `GROUP BY (k0, [k1], str_col) ORDER BY COUNT(*) DESC LIMIT K` (`Q18`, `Q16`!).
///
/// Exactness proof:
/// - For ANY tuple `(k0, [k1], s)` with global `COUNT(k0, [k1], s) >= B_K_lb`, we MUST have
///   `COUNT(k0) >= COUNT(k0, [k1], s) >= B_K_lb`.
/// - By Count-Min monotonicity (`cms0[h0(k0)] >= COUNT(k0)` AND `cms1[h1(k0)] >= COUNT(k0)`),
///   every row belonging to any true Top-K (or boundary-tied) group is 100% guaranteed to pass
///   `mask0[h0(k0)] && mask1[h1(k0)]` (ZERO false negatives!).
/// - NULL `k0` is explicitly tracked and allowed through whenever `total_null_k0 >= B_K_lb`.
type ExactK0GroupKey = (Option<i64>, Option<i64>, Option<Vec<u8>>);

/// Monomorphized parallel exact scan of `(k0, [k1], str_col)` for any row predicate `allow_k0`.
/// - Zero `dyn Fn` indirect dispatch across 100M+ rows (fully inlined by LLVM).
/// - Direct `Int64Bp128` block unpack + O(1) constant-block skip when `!allow_k0(const_v0)`.
/// - Lazy loading of `k1` + `str_col` ONLY on segments that have at least one matching row.
/// - 3-register RLE coalescing `(run_k0, run_k1, run_code, run_cnt)` before `seg_map.entry(...)`.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn eval_k0_filtered_exact<F>(
    active_segs: &[&CtsegMeta],
    seg_subset: Option<&[usize]>,
    schema: &CustomTableSchema,
    k0_cid: u32,
    k1_spec_opt: Option<(usize, bool)>,
    k1_cid_opt: Option<u32>,
    str_cid: u32,
    workers: usize,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
    allow_null_k0: bool,
    min_k0_bound: Option<(i64, i64)>,
    max_groups_per_worker: usize,
    allow_k0: F,
) -> Result<Option<CtFastHashMap<ExactK0GroupKey, u64>>>
where
    F: Fn(i64) -> bool + Sync,
{
    let n_segs = seg_subset.map_or(active_segs.len(), |s| s.len());
    if n_segs == 0 {
        return Ok(Some(HashMap::with_capacity_and_hasher(
            0,
            CtBuildHasher::default(),
        )));
    }
    let eff_workers = workers.min(n_segs).max(1);
    let next_s = AtomicUsize::new(0);
    let next_s_ref = &next_s;
    let ok_flag = AtomicBool::new(true);
    let ok_ref = &ok_flag;
    let load_cids: Vec<u32> = if let Some(k1c) = k1_cid_opt {
        vec![k0_cid, k1c, str_cid]
    } else {
        vec![k0_cid, str_cid]
    };
    let load_cids_ref = load_cids.as_slice();
    let allow_k0_ref = &allow_k0;
    let k1_is_min = k1_spec_opt.is_some_and(|(_, is_min)| is_min);

    let per_w: Vec<CtFastHashMap<ExactK0GroupKey, u64>> = run_ct_workers(eff_workers, |_| {
        let mut w_map: CtFastHashMap<ExactK0GroupKey, u64> =
            HashMap::with_capacity_and_hasher(512, CtBuildHasher::default());
        let mut seg_map: CtFastHashMap<(Option<i64>, Option<i64>, u32), u64> =
            HashMap::with_capacity_and_hasher(512, CtBuildHasher::default());
        // Compact 16-byte non-null segment map `(k0, ((min_or_0 as u64) << 32) | code)` for Q18/Q16!
        let mut seg_map_nn: CtFastHashMap<(i64, u64), u64> =
            HashMap::with_capacity_and_hasher(2048, CtBuildHasher::default());
        let mut k0_buf = [0i64; 128];
        let mut k0_ubuf = [0u64; 128];
        let mut k1_buf = [0i64; 128];
        let mut k1_ubuf = [0u64; 128];
        let mut c_buf = [u32::MAX; 128];
        let mut hit_idxs = [0u8; 128];
        let mut mw1 = FastMinuteWindow::new();

        loop {
            if !ok_ref.load(AtomicOrdering::Relaxed) {
                break;
            }
            let pos = next_s_ref.fetch_add(1, AtomicOrdering::Relaxed);
            if pos >= n_segs {
                break;
            }
            let si = seg_subset.map_or(pos, |s| s[pos]);
            let seg = active_segs[si];
            let rc = seg.row_count as usize;
            if rc == 0 {
                continue;
            }
            if !allow_null_k0
                && let Some((bmin, bmax)) = min_k0_bound
                && let Some(ent) = seg.cols_by_id.get(&k0_cid)
                && let Some(ZoneMapRange::Int { min, max }) = ent.zone_map
                && (max < bmin || min > bmax)
            {
                continue;
            }

            let mut file_opt: Option<CtsegReader> = None;
            let mut raw_cache: HashMap<u32, Arc<Vec<u8>>> = HashMap::with_capacity(3);
            read_ctseg_raw_blocks_selective_lazy(
                &mut file_opt,
                seg,
                &[k0_cid],
                None,
                rc,
                &mut raw_cache,
                schema,
                key_ring,
                block_cache,
            )?;
            let Some(k0_raw) = raw_cache.get(&k0_cid).cloned() else {
                ok_ref.store(false, AtomicOrdering::Relaxed);
                break;
            };
            let Some(k0_view) = CtBlockView::parse_cached(
                &k0_raw,
                rc,
                block_cache,
                seg,
                schema,
                k0_cid,
                key_ring,
            )?
            else {
                ok_ref.store(false, AtomicOrdering::Relaxed);
                break;
            };
            if !k0_view.is_int_col() {
                ok_ref.store(false, AtomicOrdering::Relaxed);
                break;
            }
            let k0_nbm = k0_view.null_bitmap();

            let mut rest_loaded = false;
            let k1_raw_cell: std::sync::OnceLock<Arc<Vec<u8>>> = std::sync::OnceLock::new();
            let str_raw_cell: std::sync::OnceLock<Arc<Vec<u8>>> = std::sync::OnceLock::new();
            let mut k1_view_opt: Option<CtBlockView<'_>> = None;
            let mut str_view_opt: Option<CtBlockView<'_>> = None;
            let band1 = if let Some((k1_ci, true)) = k1_spec_opt {
                let col1 = &schema.columns[k1_ci];
                let scale1 = FastTsScale::from_col_type(&col1.col_type, false);
                seg.cols_by_id
                    .get(&col1.col_id)
                    .filter(|e| e.non_null_count > 0)
                    .map_or(MinuteBand::GeneralScale(scale1), |e| {
                        MinuteBand::from_zone_map_and_scale(e.zone_map.as_ref(), scale1)
                    })
            } else {
                MinuteBand::General
            };
            mw1.reset();
            seg_map.clear();
            seg_map_nn.clear();

            let mut has_run = false;
            let mut run_k0: Option<i64> = None;
            let mut run_k1: Option<i64> = None;
            let mut run_code: u32 = u32::MAX;
            let mut run_cnt: u64 = 0;
            let mut has_nn_run = false;
            let mut nn_run_k0: i64 = 0;
            let mut nn_run_pack: u64 = 0;
            let mut nn_run_cnt: u64 = 0;

            if k0_nbm.is_none()
                && let CtBlockView::Int64Bp128(p0) = &k0_view
            {
                let g_scale = p0.scale;
                let blocks = p0.bp.blocks();
                let is_delta = p0.bp.is_delta();
                for (b, meta) in blocks.iter().enumerate() {
                    let take = meta.block_len as usize;
                    let row = b << 7;
                    let mut hit_n = 0usize;
                    let mut const_k0_opt: Option<i64> = None;
                    if meta.bit_width == 0 && (!is_delta || meta.delta_base == 0) {
                        let cv = (meta.base_val as i64).wrapping_mul(g_scale);
                        if !allow_k0_ref(cv) {
                            continue;
                        }
                        const_k0_opt = Some(cv);
                        hit_n = take;
                    } else {
                        p0.bp.unpack_block(b, &mut k0_ubuf);
                        if g_scale == 1 {
                            for (j, &raw) in k0_ubuf[..take].iter().enumerate() {
                                let v0 = raw as i64;
                                if allow_k0_ref(v0) {
                                    hit_idxs[hit_n] = j as u8;
                                    hit_n += 1;
                                }
                            }
                        } else {
                            for (j, slot) in k0_ubuf[..take].iter_mut().enumerate() {
                                let v0 = (*slot as i64).wrapping_mul(g_scale);
                                *slot = v0 as u64;
                                if allow_k0_ref(v0) {
                                    hit_idxs[hit_n] = j as u8;
                                    hit_n += 1;
                                }
                            }
                        }
                        if hit_n == 0 {
                            continue;
                        }
                    }
                    if !rest_loaded {
                        read_ctseg_raw_blocks_selective_lazy(
                            &mut file_opt,
                            seg,
                            &load_cids_ref[1..],
                            None,
                            rc,
                            &mut raw_cache,
                            schema,
                            key_ring,
                            block_cache,
                        )?;
                        let Some(sr) = raw_cache.get(&str_cid).cloned() else {
                            ok_ref.store(false, AtomicOrdering::Relaxed);
                            break;
                        };
                        let sr_ref = str_raw_cell.get_or_init(|| sr);
                        let Some(sv) = CtBlockView::parse_cached(
                            sr_ref,
                            rc,
                            block_cache,
                            seg,
                            schema,
                            str_cid,
                            key_ring,
                        )?
                        else {
                            ok_ref.store(false, AtomicOrdering::Relaxed);
                            break;
                        };
                        if sv.dict_entries().is_none() {
                            ok_ref.store(false, AtomicOrdering::Relaxed);
                            break;
                        }
                        str_view_opt = Some(sv);
                        if let Some(k1c) = k1_cid_opt {
                            let Some(kr) = raw_cache.get(&k1c).cloned() else {
                                ok_ref.store(false, AtomicOrdering::Relaxed);
                                break;
                            };
                            let kr_ref = k1_raw_cell.get_or_init(|| kr);
                            let Some(kv) = CtBlockView::parse_cached(
                                kr_ref,
                                rc,
                                block_cache,
                                seg,
                                schema,
                                k1c,
                                key_ring,
                            )?
                            else {
                                ok_ref.store(false, AtomicOrdering::Relaxed);
                                break;
                            };
                            if !kv.is_int_col() {
                                ok_ref.store(false, AtomicOrdering::Relaxed);
                                break;
                            }
                            k1_view_opt = Some(kv);
                        }
                        rest_loaded = true;
                    }
                    let sv = str_view_opt.as_ref().unwrap();
                    sv.unpack_dict_codes_range(row, take, &mut c_buf[..take]);
                    let k1_nbm = k1_view_opt.as_ref().and_then(CtBlockView::null_bitmap);
                    let use_nn_pack = k1_nbm.is_none() && (k1_view_opt.is_none() || k1_is_min);
                    let mut k1_const_opt: Option<i64> = None;
                    let mut k1_from_ubuf = false;
                    let mut k1_scale_eff = 1i64;
                    if let Some(kv) = k1_view_opt.as_ref() {
                        if k1_nbm.is_none()
                            && let CtBlockView::Int64Bp128(p1) = kv
                        {
                            let m1 = &p1.bp.blocks()[b];
                            if m1.bit_width == 0 && (!p1.bp.is_delta() || m1.delta_base == 0) {
                                let mut cv1 = (m1.base_val as i64).wrapping_mul(p1.scale);
                                if k1_is_min {
                                    cv1 = mw1.extract_one(cv1, band1);
                                }
                                k1_const_opt = Some(cv1);
                            } else {
                                p1.bp.unpack_block(b, &mut k1_ubuf);
                                k1_from_ubuf = true;
                                k1_scale_eff = p1.scale;
                            }
                        } else {
                            kv.unpack_i64_range(row, take, &mut k1_buf[..take]);
                        }
                    }

                    if use_nn_pack {
                        if let Some(cv0) = const_k0_opt {
                            for j in 0..take {
                                let m_hi: u64 = if k1_view_opt.is_some() {
                                    let v1 = if let Some(cv1) = k1_const_opt {
                                        cv1
                                    } else {
                                        let raw1 = if k1_from_ubuf {
                                            let r = k1_ubuf[j] as i64;
                                            if k1_scale_eff == 1 { r } else { r.wrapping_mul(k1_scale_eff) }
                                        } else {
                                            k1_buf[j]
                                        };
                                        mw1.extract_one(raw1, band1)
                                    };
                                    (v1 as u32 as u64) << 32
                                } else {
                                    0
                                };
                                let pack = m_hi | (c_buf[j] as u64);
                                if has_nn_run && cv0 == nn_run_k0 && pack == nn_run_pack {
                                    nn_run_cnt += 1;
                                } else {
                                    if has_nn_run {
                                        *seg_map_nn.entry((nn_run_k0, nn_run_pack)).or_insert(0) +=
                                            nn_run_cnt;
                                    }
                                    has_nn_run = true;
                                    nn_run_k0 = cv0;
                                    nn_run_pack = pack;
                                    nn_run_cnt = 1;
                                }
                            }
                        } else {
                            for &hj in &hit_idxs[..hit_n] {
                                let j = hj as usize;
                                let v0 = k0_ubuf[j] as i64;
                                let m_hi: u64 = if k1_view_opt.is_some() {
                                    let v1 = if let Some(cv1) = k1_const_opt {
                                        cv1
                                    } else {
                                        let raw1 = if k1_from_ubuf {
                                            let r = k1_ubuf[j] as i64;
                                            if k1_scale_eff == 1 { r } else { r.wrapping_mul(k1_scale_eff) }
                                        } else {
                                            k1_buf[j]
                                        };
                                        mw1.extract_one(raw1, band1)
                                    };
                                    (v1 as u32 as u64) << 32
                                } else {
                                    0
                                };
                                let pack = m_hi | (c_buf[j] as u64);
                                if has_nn_run && v0 == nn_run_k0 && pack == nn_run_pack {
                                    nn_run_cnt += 1;
                                } else {
                                    if has_nn_run {
                                        *seg_map_nn.entry((nn_run_k0, nn_run_pack)).or_insert(0) +=
                                            nn_run_cnt;
                                    }
                                    has_nn_run = true;
                                    nn_run_k0 = v0;
                                    nn_run_pack = pack;
                                    nn_run_cnt = 1;
                                }
                            }
                        }
                    } else if let Some(cv0) = const_k0_opt {
                        let k0_opt = Some(cv0);
                        for j in 0..take {
                            let k1_opt = if k1_view_opt.is_some() {
                                if let Some(cv1) = k1_const_opt {
                                    Some(cv1)
                                } else if k1_nbm.is_some_and(|bm| {
                                    let r = row + j;
                                    (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                }) {
                                    None
                                } else {
                                    let raw1 = if k1_from_ubuf {
                                        let r = k1_ubuf[j] as i64;
                                        if k1_scale_eff == 1 { r } else { r.wrapping_mul(k1_scale_eff) }
                                    } else {
                                        k1_buf[j]
                                    };
                                    Some(if k1_is_min { mw1.extract_one(raw1, band1) } else { raw1 })
                                }
                            } else {
                                None
                            };
                            let code = c_buf[j];
                            if has_run && k0_opt == run_k0 && k1_opt == run_k1 && code == run_code {
                                run_cnt += 1;
                            } else {
                                if has_run {
                                    *seg_map.entry((run_k0, run_k1, run_code)).or_insert(0) +=
                                        run_cnt;
                                }
                                has_run = true;
                                run_k0 = k0_opt;
                                run_k1 = k1_opt;
                                run_code = code;
                                run_cnt = 1;
                            }
                        }
                    } else {
                        for &hj in &hit_idxs[..hit_n] {
                            let j = hj as usize;
                            let k0_opt = Some(k0_ubuf[j] as i64);
                            let k1_opt = if k1_view_opt.is_some() {
                                if let Some(cv1) = k1_const_opt {
                                    Some(cv1)
                                } else if k1_nbm.is_some_and(|bm| {
                                    let r = row + j;
                                    (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                }) {
                                    None
                                } else {
                                    let raw1 = if k1_from_ubuf {
                                        let r = k1_ubuf[j] as i64;
                                        if k1_scale_eff == 1 { r } else { r.wrapping_mul(k1_scale_eff) }
                                    } else {
                                        k1_buf[j]
                                    };
                                    Some(if k1_is_min { mw1.extract_one(raw1, band1) } else { raw1 })
                                }
                            } else {
                                None
                            };
                            let code = c_buf[j];
                            if has_run && k0_opt == run_k0 && k1_opt == run_k1 && code == run_code {
                                run_cnt += 1;
                            } else {
                                if has_run {
                                    *seg_map.entry((run_k0, run_k1, run_code)).or_insert(0) +=
                                        run_cnt;
                                }
                                has_run = true;
                                run_k0 = k0_opt;
                                run_k1 = k1_opt;
                                run_code = code;
                                run_cnt = 1;
                            }
                        }
                    }
                }
            } else {
                let mut row = 0usize;
                while row < rc {
                    let take = (rc - row).min(128);
                    k0_view.unpack_i64_range(row, take, &mut k0_buf[..take]);
                    let mut hit_n = 0usize;
                    if let Some(bm) = k0_nbm {
                        for (j, &v0) in k0_buf[..take].iter().enumerate() {
                            let r = row + j;
                            let is_null = (bm[r >> 3] & (1u8 << (r & 7))) != 0;
                            let pass = if is_null {
                                allow_null_k0
                            } else {
                                allow_k0_ref(v0)
                            };
                            if pass {
                                hit_idxs[hit_n] = j as u8;
                                hit_n += 1;
                            }
                        }
                    } else {
                        for (j, &v0) in k0_buf[..take].iter().enumerate() {
                            if allow_k0_ref(v0) {
                                hit_idxs[hit_n] = j as u8;
                                hit_n += 1;
                            }
                        }
                    }
                    if hit_n == 0 {
                        row += take;
                        continue;
                    }
                    if !rest_loaded {
                        read_ctseg_raw_blocks_selective_lazy(
                            &mut file_opt,
                            seg,
                            &load_cids_ref[1..],
                            None,
                            rc,
                            &mut raw_cache,
                            schema,
                            key_ring,
                            block_cache,
                        )?;
                        let Some(sr) = raw_cache.get(&str_cid).cloned() else {
                            ok_ref.store(false, AtomicOrdering::Relaxed);
                            break;
                        };
                        let sr_ref = str_raw_cell.get_or_init(|| sr);
                        let Some(sv) = CtBlockView::parse_cached(
                            sr_ref,
                            rc,
                            block_cache,
                            seg,
                            schema,
                            str_cid,
                            key_ring,
                        )?
                        else {
                            ok_ref.store(false, AtomicOrdering::Relaxed);
                            break;
                        };
                        if sv.dict_entries().is_none() {
                            ok_ref.store(false, AtomicOrdering::Relaxed);
                            break;
                        }
                        str_view_opt = Some(sv);
                        if let Some(k1c) = k1_cid_opt {
                            let Some(kr) = raw_cache.get(&k1c).cloned() else {
                                ok_ref.store(false, AtomicOrdering::Relaxed);
                                break;
                            };
                            let kr_ref = k1_raw_cell.get_or_init(|| kr);
                            let Some(kv) = CtBlockView::parse_cached(
                                kr_ref,
                                rc,
                                block_cache,
                                seg,
                                schema,
                                k1c,
                                key_ring,
                            )?
                            else {
                                ok_ref.store(false, AtomicOrdering::Relaxed);
                                break;
                            };
                            if !kv.is_int_col() {
                                ok_ref.store(false, AtomicOrdering::Relaxed);
                                break;
                            }
                            k1_view_opt = Some(kv);
                        }
                        rest_loaded = true;
                    }
                    let sv = str_view_opt.as_ref().unwrap();
                    sv.unpack_dict_codes_range(row, take, &mut c_buf[..take]);
                    let k1_nbm = k1_view_opt.as_ref().and_then(CtBlockView::null_bitmap);
                    if let Some(kv) = k1_view_opt.as_ref() {
                        kv.unpack_i64_range(row, take, &mut k1_buf[..take]);
                        if k1_is_min {
                            for &hj in &hit_idxs[..hit_n] {
                                let j = hj as usize;
                                mw1.transform_i64_slice(&mut k1_buf[j..=j], band1);
                            }
                        }
                    }
                    for &hj in &hit_idxs[..hit_n] {
                        let j = hj as usize;
                        let r = row + j;
                        let k0_opt = if k0_nbm
                            .is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0)
                        {
                            None
                        } else {
                            Some(k0_buf[j])
                        };
                        let k1_opt = if k1_view_opt.is_some() {
                            if k1_nbm.is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0) {
                                None
                            } else {
                                Some(k1_buf[j])
                            }
                        } else {
                            None
                        };
                        let code = c_buf[j];
                        if has_run && k0_opt == run_k0 && k1_opt == run_k1 && code == run_code {
                            run_cnt += 1;
                        } else {
                            if has_run {
                                *seg_map.entry((run_k0, run_k1, run_code)).or_insert(0) += run_cnt;
                            }
                            has_run = true;
                            run_k0 = k0_opt;
                            run_k1 = k1_opt;
                            run_code = code;
                            run_cnt = 1;
                        }
                    }
                    row += take;
                }
            }

            if has_run {
                *seg_map.entry((run_k0, run_k1, run_code)).or_insert(0) += run_cnt;
            }
            if has_nn_run {
                *seg_map_nn.entry((nn_run_k0, nn_run_pack)).or_insert(0) += nn_run_cnt;
            }
            if !ok_ref.load(AtomicOrdering::Relaxed) {
                break;
            }
            if !seg_map.is_empty() || !seg_map_nn.is_empty() {
                let dict = str_view_opt.as_ref().unwrap().dict_entries().unwrap();
                let has_k1 = k1_view_opt.is_some();
                for ((k0_v, pack), cnt) in seg_map_nn.drain() {
                    let code = pack as u32;
                    let k1_opt = has_k1.then_some((pack >> 32) as u32 as i32 as i64);
                    let s_opt = if code == u32::MAX {
                        None
                    } else {
                        Some(dict[code as usize].to_vec())
                    };
                    let gk = (Some(k0_v), k1_opt, s_opt);
                    if let Some(v) = w_map.get_mut(&gk) {
                        *v = v.saturating_add(cnt);
                    } else {
                        if w_map.len() >= max_groups_per_worker {
                            ok_ref.store(false, AtomicOrdering::Relaxed);
                            break;
                        }
                        w_map.insert(gk, cnt);
                    }
                }
                for ((k0_opt, k1_opt, code), cnt) in seg_map.drain() {
                    let s_opt = if code == u32::MAX {
                        None
                    } else {
                        Some(dict[code as usize].to_vec())
                    };
                    let gk = (k0_opt, k1_opt, s_opt);
                    if let Some(v) = w_map.get_mut(&gk) {
                        *v = v.saturating_add(cnt);
                    } else {
                        if w_map.len() >= max_groups_per_worker {
                            ok_ref.store(false, AtomicOrdering::Relaxed);
                            break;
                        }
                        w_map.insert(gk, cnt);
                    }
                }
            }
        }
        Ok(w_map)
    })?;

    if !ok_flag.load(AtomicOrdering::Relaxed) {
        return Ok(None);
    }
    let mut merged: CtFastHashMap<ExactK0GroupKey, u64> =
        HashMap::with_capacity_and_hasher(1024, CtBuildHasher::default());
    for wm in per_w {
        for (k, v) in wm {
            *merged.entry(k).or_insert(0) += v;
        }
    }
    Ok(Some(merged))
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn try_execute_shape_d_k0_cms_prefilter(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    ctx: &ShapeDTwoPhaseCtx,
    n_ints: u8,
    key_order: &[(bool, u8)],
    top_k: Option<&CtAggTopK>,
    total_rows: u64,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<(Vec<(Vec<JsonValue>, Vec<JsonValue>)>, u64)>> {
    if ct_int_expr_legacy() {
        return Ok(None);
    }
    ct_query_check()?;
    if active_segs.len() < 4 || !(1..=2).contains(&n_ints) || total_rows < 20_000 {
        return Ok(None);
    }
    let mut cms_mem = CtMemGuard::current();
    cms_mem.reserve(65_536)?;
    let Some(tk) = top_k else {
        return Ok(None);
    };
    let k_lim = tk.limit;
    if k_lim == 0
        || k_lim > 64
        || tk.order_by.is_empty()
        || tk.order_by[0].is_group_key
        || tk.order_by[0].index != 0
        || !tk.order_by[0].desc
    {
        return Ok(None);
    }
    // Leading key `k0` must be a bare integer column (not `extract(minute)`).
    if ctx.int_specs.is_empty() || ctx.int_specs[0].2 {
        return Ok(None);
    }

    let s_count = active_segs.len();
    let k0_ci = ctx.int_specs[0].1;
    let k0_cid = schema.columns[k0_ci].col_id;
    let k1_spec_opt = (n_ints == 2).then(|| (ctx.int_specs[1].1, ctx.int_specs[1].2));
    let k1_cid_opt = k1_spec_opt.map(|(ci, _)| schema.columns[ci].col_id);
    let str_cid = schema.columns[ctx.str_col_idx].col_id;

    let cms_w: usize = if total_rows >= 5_000_000 {
        1_048_576
    } else if total_rows >= 500_000 {
        65_536
    } else {
        16_384
    };
    let cms_mask = cms_w - 1;
    let workers = ct_worker_count().min(s_count).max(1);
    // Reserve actual working-set bytes for all per-worker `c0` + `c1` `Vec<u16>` tables + merged.
    cms_mem.reserve(workers.saturating_add(1).saturating_mul(cms_w).saturating_mul(4))?;

    let probe_a = 0usize;
    let probe_b = s_count / 2;
    let probe_c = s_count - 1;

    // Pass 1: Parallel direct-BP128 scan of `k0` ONLY -> 2-row `u16` CMS + heavy `(cnt, k0, si)` seeds!
    let next_s1 = AtomicUsize::new(0);
    let next_s1_ref = &next_s1;
    let p1_ok = AtomicBool::new(true);
    let p1_ok_ref = &p1_ok;
    let p1_null_k0 = AtomicU64::new(0);
    let p1_null_ref = &p1_null_k0;

    type P1Out = (Vec<u16>, Vec<u16>, Vec<(u64, i64, usize)>);
    let p1_parts: Vec<P1Out> = run_ct_workers(workers, |_| {
        let mut c0 = vec![0u16; cms_w];
        let mut c1 = vec![0u16; cms_w];
        let mut local_seeds: Vec<(u64, i64, usize)> = Vec::new();
        let mut buf = [0i64; 128];
        let mut ubuf = [0u64; 128];
        let mut local_null = 0u64;
        loop {
            if !p1_ok_ref.load(AtomicOrdering::Relaxed) {
                break;
            }
            let si = next_s1_ref.fetch_add(1, AtomicOrdering::Relaxed);
            if si >= s_count {
                break;
            }
            let seg = active_segs[si];
            let rc = seg.row_count as usize;
            if rc == 0 {
                continue;
            }
            let mut file_opt: Option<CtsegReader> = None;
            let mut raw_cache: HashMap<u32, Arc<Vec<u8>>> = HashMap::with_capacity(1);
            read_ctseg_raw_blocks_selective_lazy(
                &mut file_opt,
                seg,
                &[k0_cid],
                None,
                rc,
                &mut raw_cache,
                schema,
                key_ring,
                block_cache,
            )?;
            let Some(k0_raw) = raw_cache.get(&k0_cid) else {
                p1_ok_ref.store(false, AtomicOrdering::Relaxed);
                break;
            };
            let Some(k0_view) =
                CtBlockView::parse_cached(k0_raw, rc, block_cache, seg, schema, k0_cid, key_ring)?
            else {
                p1_ok_ref.store(false, AtomicOrdering::Relaxed);
                break;
            };
            if !k0_view.is_int_col() {
                p1_ok_ref.store(false, AtomicOrdering::Relaxed);
                break;
            }
            let nbm = k0_view.null_bitmap();
            let is_probe_seg = si == probe_a || si == probe_b || si == probe_c;
            let mut probe_map = if is_probe_seg {
                Some(FlatIntCountMap::with_capacity(4096))
            } else {
                None
            };

            let mut best_run_cnt = 0u64;
            let mut best_run_k = 0i64;
            let mut has_run = false;
            let mut run_k = 0i64;
            let mut run_cnt = 0u32;

            if nbm.is_none()
                && let CtBlockView::Int64Bp128(p0) = &k0_view
            {
                let g_scale = p0.scale;
                let blocks = p0.bp.blocks();
                let is_delta = p0.bp.is_delta();
                for (b, meta) in blocks.iter().enumerate() {
                    let take = meta.block_len as usize;
                    if meta.bit_width == 0 && (!is_delta || meta.delta_base == 0) {
                        let v = (meta.base_val as i64).wrapping_mul(g_scale);
                        if has_run && v == run_k && run_cnt.saturating_add(take as u32) <= u16::MAX as u32 {
                            run_cnt += take as u32;
                        } else {
                            if has_run {
                                let add = run_cnt.min(u16::MAX as u32) as u16;
                                let i0 = k0_cms_h0(run_k) & cms_mask;
                                let i1 = k0_cms_h1(run_k) & cms_mask;
                                c0[i0] = c0[i0].saturating_add(add);
                                c1[i1] = c1[i1].saturating_add(add);
                                if let Some(ref mut pm) = probe_map {
                                    pm.add(run_k, run_cnt as u64);
                                }
                                if (run_cnt as u64) > best_run_cnt {
                                    best_run_cnt = run_cnt as u64;
                                    best_run_k = run_k;
                                }
                            }
                            has_run = true;
                            run_k = v;
                            run_cnt = take as u32;
                        }
                        continue;
                    }
                    p0.bp.unpack_block(b, &mut ubuf);
                    for &raw in &ubuf[..take] {
                        let v = if g_scale == 1 {
                            raw as i64
                        } else {
                            (raw as i64).wrapping_mul(g_scale)
                        };
                        if has_run && v == run_k && run_cnt < u16::MAX as u32 {
                            run_cnt += 1;
                        } else {
                            if has_run {
                                let add = run_cnt.min(u16::MAX as u32) as u16;
                                let i0 = k0_cms_h0(run_k) & cms_mask;
                                let i1 = k0_cms_h1(run_k) & cms_mask;
                                c0[i0] = c0[i0].saturating_add(add);
                                c1[i1] = c1[i1].saturating_add(add);
                                if let Some(ref mut pm) = probe_map {
                                    pm.add(run_k, run_cnt as u64);
                                }
                                if (run_cnt as u64) > best_run_cnt {
                                    best_run_cnt = run_cnt as u64;
                                    best_run_k = run_k;
                                }
                            }
                            has_run = true;
                            run_k = v;
                            run_cnt = 1;
                        }
                    }
                }
            } else {
                let mut row = 0usize;
                while row < rc {
                    let take = (rc - row).min(128);
                    k0_view.unpack_i64_range(row, take, &mut buf[..take]);
                    if let Some(bm) = nbm {
                        for (j, &v) in buf[..take].iter().enumerate() {
                            let r = row + j;
                            if (bm[r >> 3] & (1u8 << (r & 7))) != 0 {
                                local_null += 1;
                                continue;
                            }
                            if has_run && v == run_k && run_cnt < u16::MAX as u32 {
                                run_cnt += 1;
                            } else {
                                if has_run {
                                    let add = run_cnt.min(u16::MAX as u32) as u16;
                                    let i0 = k0_cms_h0(run_k) & cms_mask;
                                    let i1 = k0_cms_h1(run_k) & cms_mask;
                                    c0[i0] = c0[i0].saturating_add(add);
                                    c1[i1] = c1[i1].saturating_add(add);
                                    if let Some(ref mut pm) = probe_map {
                                        pm.add(run_k, run_cnt as u64);
                                    }
                                    if (run_cnt as u64) > best_run_cnt {
                                        best_run_cnt = run_cnt as u64;
                                        best_run_k = run_k;
                                    }
                                }
                                has_run = true;
                                run_k = v;
                                run_cnt = 1;
                            }
                        }
                    } else {
                        for &v in &buf[..take] {
                            if has_run && v == run_k && run_cnt < u16::MAX as u32 {
                                run_cnt += 1;
                            } else {
                                if has_run {
                                    let add = run_cnt.min(u16::MAX as u32) as u16;
                                    let i0 = k0_cms_h0(run_k) & cms_mask;
                                    let i1 = k0_cms_h1(run_k) & cms_mask;
                                    c0[i0] = c0[i0].saturating_add(add);
                                    c1[i1] = c1[i1].saturating_add(add);
                                    if let Some(ref mut pm) = probe_map {
                                        pm.add(run_k, run_cnt as u64);
                                    }
                                    if (run_cnt as u64) > best_run_cnt {
                                        best_run_cnt = run_cnt as u64;
                                        best_run_k = run_k;
                                    }
                                }
                                has_run = true;
                                run_k = v;
                                run_cnt = 1;
                            }
                        }
                    }
                    row += take;
                }
            }
            if has_run {
                let add = run_cnt.min(u16::MAX as u32) as u16;
                let i0 = k0_cms_h0(run_k) & cms_mask;
                let i1 = k0_cms_h1(run_k) & cms_mask;
                c0[i0] = c0[i0].saturating_add(add);
                c1[i1] = c1[i1].saturating_add(add);
                if let Some(ref mut pm) = probe_map {
                    pm.add(run_k, run_cnt as u64);
                }
                if (run_cnt as u64) > best_run_cnt {
                    best_run_cnt = run_cnt as u64;
                    best_run_k = run_k;
                }
            }
            if best_run_cnt >= 16 {
                local_seeds.push((best_run_cnt, best_run_k, si));
            }
            if let Some(pm) = probe_map {
                let mut heap: std::collections::BinaryHeap<std::cmp::Reverse<(u64, i64)>> =
                    std::collections::BinaryHeap::with_capacity(20);
                for (k, cnt) in pm.iter() {
                    if heap.len() < 16 {
                        heap.push(std::cmp::Reverse((cnt, k)));
                    } else if let Some(&std::cmp::Reverse((mc, _))) = heap.peek()
                        && cnt > mc
                    {
                        heap.pop();
                        heap.push(std::cmp::Reverse((cnt, k)));
                    }
                }
                for std::cmp::Reverse((cnt, k)) in heap {
                    local_seeds.push((cnt, k, si));
                }
            }
        }
        if local_null > 0 {
            p1_null_ref.fetch_add(local_null, AtomicOrdering::Relaxed);
        }
        Ok((c0, c1, local_seeds))
    })?;

    if !p1_ok.load(AtomicOrdering::Relaxed) {
        return Ok(None);
    }

    // Parallel merge of per-worker CMS arrays in slices of `chunk_w` buckets (~1 ms!).
    let mut all_seeds_raw: Vec<(u64, i64, usize)> = Vec::new();
    for (_, _, ls) in &p1_parts {
        all_seeds_raw.extend_from_slice(ls);
    }
    let parts_ref = p1_parts.as_slice();
    let merge_w = ct_worker_count().clamp(1, 16);
    let chunk_w = cms_w.div_ceil(merge_w);
    let merged_chunks: Vec<(Vec<u16>, Vec<u16>)> = run_ct_workers(merge_w, |tid| {
        let lo = tid * chunk_w;
        let hi = (lo + chunk_w).min(cms_w);
        if lo >= hi {
            return Ok((Vec::new(), Vec::new()));
        }
        let len = hi - lo;
        let mut m0 = vec![0u16; len];
        let mut m1 = vec![0u16; len];
        for (p0, p1, _) in parts_ref {
            for (dst, &src) in m0.iter_mut().zip(&p0[lo..hi]) {
                *dst = dst.saturating_add(src);
            }
            for (dst, &src) in m1.iter_mut().zip(&p1[lo..hi]) {
                *dst = dst.saturating_add(src);
            }
        }
        Ok((m0, m1))
    })?;
    drop(p1_parts);

    let mut cms0 = Vec::with_capacity(cms_w);
    let mut cms1 = Vec::with_capacity(cms_w);
    for (m0, m1) in merged_chunks {
        cms0.extend_from_slice(&m0);
        cms1.extend_from_slice(&m1);
    }

    // Rank seed `k0`s by CMS estimate -> pick top 24 unique `k0`s + their originating segments!
    let mut seed_dedup: CtFastHashSet<i64> =
        HashSet::with_capacity_and_hasher(64, CtBuildHasher::default());
    let mut ranked_seeds: Vec<(u64, i64, usize)> = Vec::new();
    for &(_, k, si) in &all_seeds_raw {
        if seed_dedup.insert(k) {
            let est = cms0[k0_cms_h0(k) & cms_mask].min(cms1[k0_cms_h1(k) & cms_mask]) as u64;
            ranked_seeds.push((est, k, si));
        }
    }
    ranked_seeds.sort_unstable_by_key(|a| std::cmp::Reverse(a.0));
    ranked_seeds.truncate(24);
    if ranked_seeds.is_empty() {
        return Ok(None);
    }
    let mut seed_seg_idxs: Vec<usize> = Vec::with_capacity(ranked_seeds.len() + 3);
    seed_seg_idxs.push(probe_a);
    seed_seg_idxs.push(probe_b);
    seed_seg_idxs.push(probe_c);
    let mut seed_min = i64::MAX;
    let mut seed_max = i64::MIN;
    let mut seed_set: CtFastHashSet<i64> =
        HashSet::with_capacity_and_hasher(ranked_seeds.len() * 2, CtBuildHasher::default());
    for &(_, k, si) in &ranked_seeds {
        seed_min = seed_min.min(k);
        seed_max = seed_max.max(k);
        seed_set.insert(k);
        seed_seg_idxs.push(si);
    }
    seed_seg_idxs.sort_unstable();
    seed_seg_idxs.dedup();

    // Step 2: Fast subset seed pass (`<= 27` segments, ~4ms!) for a 100% mathematically sound
    // lower bound `b_k_lb`. If the subset yields `< k_lim` groups or `b_k_lb < 64` (e.g. uniform
    // data spread across all segments), fall back cleanly to scanning all segments!
    let seed_set_ref = &seed_set;
    let mut b_k_lb: u64 = 0;
    if seed_seg_idxs.len() < s_count
        && let Some(sub_groups) = eval_k0_filtered_exact(
            active_segs,
            Some(&seed_seg_idxs),
            schema,
            k0_cid,
            k1_spec_opt,
            k1_cid_opt,
            str_cid,
            workers,
            key_ring,
            block_cache,
            false,
            Some((seed_min, seed_max)),
            262_144,
            |v| v >= seed_min && v <= seed_max && seed_set_ref.contains(&v),
        )?
        && sub_groups.len() >= k_lim
    {
        let mut sub_cnts: Vec<u64> = sub_groups.values().copied().collect();
        let (_, kth_ref, _) = sub_cnts.select_nth_unstable_by(k_lim - 1, |a, b| b.cmp(a));
        b_k_lb = *kth_ref;
    }

    if b_k_lb < 64 {
        let Some(seed_groups) = eval_k0_filtered_exact(
            active_segs,
            None,
            schema,
            k0_cid,
            k1_spec_opt,
            k1_cid_opt,
            str_cid,
            workers,
            key_ring,
            block_cache,
            false,
            Some((seed_min, seed_max)),
            262_144,
            |v| v >= seed_min && v <= seed_max && seed_set_ref.contains(&v),
        )?
        else {
            return Ok(None);
        };
        if seed_groups.len() < k_lim {
            return Ok(None);
        }
        let mut seed_cnts: Vec<u64> = seed_groups.values().copied().collect();
        let (_, kth_ref, _) = seed_cnts.select_nth_unstable_by(k_lim - 1, |a, b| b.cmp(a));
        b_k_lb = *kth_ref;
        if b_k_lb < 64 {
            return Ok(None);
        }
    }

    // Build two compact L2-resident bitmasks (`64 KiB` each at 524,288 buckets):
    let thresh_u16 = b_k_lb.min(u16::MAX as u64) as u16;
    let n_words = cms_w.div_ceil(64);
    let mut mask0 = vec![0u64; n_words];
    let mut mask1 = vec![0u64; n_words];
    let mut pass0 = 0usize;
    let mut pass1 = 0usize;
    for (i, (&v0, &v1)) in cms0.iter().zip(cms1.iter()).enumerate() {
        if v0 >= thresh_u16 {
            mask0[i >> 6] |= 1u64 << (i & 63);
            pass0 += 1;
        }
        if v1 >= thresh_u16 {
            mask1[i >> 6] |= 1u64 << (i & 63);
            pass1 += 1;
        }
    }
    let est_fpr = (pass0 as f64 / cms_w as f64) * (pass1 as f64 / cms_w as f64);
    if est_fpr > 0.04 {
        return Ok(None);
    }

    // Step 3: Exact Monomorphized 1-Pass Evaluation over ALL rows passing `mask0 && mask1`!
    let total_null_k0 = p1_null_k0.load(AtomicOrdering::Relaxed);
    let allow_null_k0 = total_null_k0 >= b_k_lb;
    let m0_ref = mask0.as_slice();
    let m1_ref = mask1.as_slice();
    let Some(all_groups) = eval_k0_filtered_exact(
        active_segs,
        None,
        schema,
        k0_cid,
        k1_spec_opt,
        k1_cid_opt,
        str_cid,
        workers,
        key_ring,
        block_cache,
        allow_null_k0,
        None,
        262_144,
        |v| {
            let i0 = k0_cms_h0(v) & cms_mask;
            if (m0_ref[i0 >> 6] & (1u64 << (i0 & 63))) == 0 {
                return false;
            }
            let i1 = k0_cms_h1(v) & cms_mask;
            (m1_ref[i1 >> 6] & (1u64 << (i1 & 63))) != 0
        },
    )?
    else {
        return Ok(None);
    };

    // Filter to `cnt >= b_k_lb` (exact: every true top-K & boundary-tie group has `cnt >= b_k_lb`),
    // sort by `tk.order_by`, truncate to `k_lim`, and materialize `Vec<(Vec<JsonValue>, Vec<JsonValue>)>`!
    type OwnedRow = ([i64; 3], Option<Vec<u8>>, Option<Vec<u8>>, u8, u64);
    let mut entries: Vec<OwnedRow> = Vec::with_capacity(k_lim * 4);
    for ((k0_opt, k1_opt, s_opt), cnt) in all_groups {
        if cnt < b_k_lb {
            continue;
        }
        let mut nulls = 0u8;
        let i0 = match k0_opt {
            Some(v) => v,
            None => {
                nulls |= 1u8;
                0
            }
        };
        let i1 = if n_ints == 2 {
            match k1_opt {
                Some(v) => v,
                None => {
                    nulls |= 2u8;
                    0
                }
            }
        } else {
            0
        };
        if s_opt.is_none() {
            nulls |= 1u8 << 3;
        }
        entries.push(([i0, i1, 0], s_opt, None, nulls, cnt));
    }
    if entries.len() < k_lim {
        return Ok(None);
    }

    let order_by = &tk.order_by;
    entries.sort_unstable_by(|a, b| {
        cmp_multi_int_str_topk(
            a.0,
            a.1.as_deref(),
            a.2.as_deref(),
            a.3,
            a.4,
            b.0,
            b.1.as_deref(),
            b.2.as_deref(),
            b.3,
            b.4,
            key_order,
            order_by,
        )
    });
    entries.truncate(k_lim);

    let mut rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = Vec::with_capacity(entries.len());
    for (ints, s0, _, nulls, cnt) in entries {
        let mut ks = Vec::with_capacity(key_order.len());
        for &(is_str, slot) in key_order {
            if is_str {
                ks.push(match &s0 {
                    Some(b) => JsonValue::String(String::from_utf8_lossy(b).into_owned()),
                    None => JsonValue::Null,
                });
            } else {
                let s = slot as usize;
                if (nulls & (1u8 << s)) != 0 {
                    ks.push(JsonValue::Null);
                } else {
                    ks.push(JsonValue::Int(ints[s]));
                }
            }
        }
        rows.push((ks, vec![JsonValue::Int(cnt as i64)]));
    }
    #[cfg(test)]
    Q18_K0_CMS_PREFILTER_HITS.fetch_add(1, AtomicOrdering::Relaxed);
    note_ct_sota_fast_path_hit();
    Ok(Some((rows, 0)))
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(super) fn execute_multi_seg_shape_d_empty_str_radix_v2(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    pred_plan: &CompiledCtPlan<'_>,
    load_col_indices: &[usize],
    group_keys: &[CustomGroupKey],
    col_idx_by_low: &CtFastHashMap<String, usize>,
    n_ints: u8,
    key_order: &[(bool, u8)],
    k1_fits_i32: bool,
    top_k: Option<&CtAggTopK>,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<(Vec<(Vec<JsonValue>, Vec<JsonValue>)>, u64)>> {
    if ct_int_expr_legacy() {
        return Ok(None);
    }
    let total_rows = total_active_rows(active_segs);
    // 512 partitions at >= 20M rows keeps Pass-1 `FlatSlabScatterBufs` at 256 KiB (100% L1 DTLB +
    // 1/2 L2 cache!) and Pass-2 `TopKCountSketch` at <= 256 KiB (L2-resident!).
    let lane0_parts = adaptive_radix_parts(total_rows, 64, 256, 512);
    ct_query_check()?;
    let mut shaped_mem = CtMemGuard::current();
    shaped_mem.reserve(lane0_parts.saturating_mul(256))?;
    let lane1_parts = if n_ints == 2 {
        adaptive_radix_parts(total_rows, 64, 256, 512)
    } else {
        adaptive_radix_parts(total_rows, 64, 256, 256)
    };
    let l0_slab_cap = if total_rows >= 2_000_000 { 4_096 } else { 512 };

    let radix_cell: std::sync::OnceLock<ShapeDV2Radix> = std::sync::OnceLock::new();
    let get_radix = || -> &ShapeDV2Radix {
        radix_cell.get_or_init(|| ShapeDV2Radix {
            l0: if n_ints == 1 {
                Lane0PartStore::Single(FlatSlabPartChunks::new(lane0_parts, l0_slab_cap))
            } else if k1_fits_i32 {
                Lane0PartStore::CompactPair(FlatSlabPartChunks::new(lane0_parts, l0_slab_cap))
            } else {
                Lane0PartStore::WidePair(FlatSlabPartChunks::new(lane0_parts, l0_slab_cap))
            },
            l1_chunks: RadixStrChunks::new(lane1_parts),
        })
    };
    let l0_null_k0_cnt = AtomicU64::new(0);
    let pgm_skipped = AtomicU64::new(0);
    let fallback = AtomicBool::new(false);
    let next_seg = AtomicUsize::new(0);
    let (seg_workers, per_seg_workers) = multi_seg_worker_plan(active_segs);

    let l0_null_ref = &l0_null_k0_cnt;
    let pgm_ref = &pgm_skipped;
    let fb_ref = &fallback;
    let next_ref = &next_seg;

    let seg_key_minute_band = |seg: &CtsegMeta, gi: usize, scale: FastTsScale| -> MinuteBand {
        let cname = group_keys[gi].col_name();
        let Some(&ci) = col_idx_by_low.get(&cname.to_ascii_lowercase()) else {
            return MinuteBand::GeneralScale(scale);
        };
        let cid = schema.columns[ci].col_id;
        seg.cols_by_id
            .get(&cid)
            .filter(|e| e.non_null_count > 0)
            .map_or(MinuteBand::GeneralScale(scale), |e| {
                MinuteBand::from_zone_map_and_scale(e.zone_map.as_ref(), scale)
            })
    };

    type FastIntSpecV2 = (usize, bool, MinuteBand); // (view_idx, is_extract_minute, band)

    // Two-Phase Lane-0-Exact-First pre-check (`Q16`/`Q18`!): ~3 us on cached headers!
    // When eligible, Pass 1 skips ALL Lane-1 rows (`SkipAll { skip_null_str: true }`), Pass 2A
    // computes exact global `B_K_exact`, and Phase 2 checks `dict_counts >= ceil(B_K_exact / S)`!
    let two_phase_ctx: Option<ShapeDTwoPhaseCtx> = try_prepare_shape_d_two_phase_ctx(
        active_segs,
        schema,
        pred_plan,
        group_keys,
        col_idx_by_low,
        n_ints,
        top_k,
        total_rows,
        key_ring,
        block_cache,
    )?;
    if let Some(ref ctx) = two_phase_ctx
        && let Some(res) = try_execute_shape_d_k0_cms_prefilter(
            active_segs,
            schema,
            ctx,
            n_ints,
            key_order,
            top_k,
            total_rows,
            key_ring,
            block_cache,
        )?
    {
        return Ok(Some(res));
    }
    let l1_filters: Option<Vec<SegLane1Filter>> = two_phase_ctx.as_ref().map(|_| {
        (0..active_segs.len())
            .map(|_| SegLane1Filter::SkipAll {
                skip_null_str: true,
            })
            .collect()
    });
    let l1_filters_ref: Option<&[SegLane1Filter]> = l1_filters.as_deref();

    // Pass 1: Lock-free parallel scan routing empty strings -> Lane 0, non-empty/NULL -> Lane 1.
    if should_use_flat_tile_multi_seg(active_segs) {
        let Some((ready_segs, sk)) = prepare_flat_segments_for_multi_agg(
            active_segs,
            schema,
            pred_plan,
            load_col_indices,
            key_ring,
            block_cache,
        )?
        else {
            return Ok(None);
        };
        pgm_skipped.fetch_add(sk, AtomicOrdering::Relaxed);

        struct ParsedShapeDV2Seg<'a> {
            seg_idx: usize,
            row_count: usize,
            views: Vec<CtBlockView<'a>>,
            bound_keys: Vec<BoundGroupKey<'a>>,
            int_idxs: Vec<usize>,
            s0_bk_idx: usize,
            bound_pred: BoundTilePlan<'a>,
            pgm_row_window: Option<(usize, usize)>,
            phase1_sels: Option<&'a [Vec<u16>]>,
            dense_unfiltered: bool,
            fast_int_dict_spec: Option<(FastIntSpecV2, Option<FastIntSpecV2>, usize)>,
            fast_int_tiled_spec: Option<(FastIntSpecV2, Option<FastIntSpecV2>, usize)>,
            dict_hashes: Vec<u64>,
            has_any_empty: bool,
            unique_empty_code: Option<u32>,
            v0_fits_i32: bool,
            not_empty_dict_only: bool,
        }

        let mut parsed: Vec<ParsedShapeDV2Seg<'_>> = Vec::with_capacity(ready_segs.len());
        let mut flat_tiles: Vec<(usize, usize)> = Vec::new();
        let mut flat_work_rows = 0usize;
        for rseg in &ready_segs {
            let seg = active_segs[rseg.seg_idx];
            let row_count = seg.row_count as usize;
            let Some((views, col_idx_to_view)) = parse_prepared_views(
                &rseg.raw_blocks,
                &rseg.active_col_indices,
                schema,
                row_count,
                seg,
                key_ring,
                block_cache,
            )?
            else {
                return Ok(None);
            };
            let Some(bound_keys) = bind_custom_group_keys_on_views(
                group_keys,
                schema,
                col_idx_by_low,
                &col_idx_to_view,
                &views,
            ) else {
                return Ok(None);
            };
            let Some((int_idxs, str_idxs, seg_order)) =
                classify_multi_int_str_bound_keys(&bound_keys, &views)
            else {
                return Ok(None);
            };
            if seg_order != key_order || str_idxs.len() != 1 {
                return Ok(None);
            }
            let bound_pred =
                BoundTilePlan::bind_for_seg(pred_plan, &col_idx_to_view, &views, seg, schema);
            if bound_pred.always_false {
                continue;
            }
            let s0_bk_idx = str_idxs[0];
            let sels_ref = rseg.phase1_sels.as_deref();
            let dense_unfiltered = sels_ref.is_none() && bound_pred.is_empty();
            let parse_int_bk = |gi: usize| -> Option<FastIntSpecV2> {
                match bound_keys[gi] {
                    BoundGroupKey::Column(v) if views[v].is_int_col() => {
                        Some((v, false, MinuteBand::General))
                    }
                    BoundGroupKey::ExtractMinute(v, scale) if views[v].is_int_col() => {
                        Some((v, true, seg_key_minute_band(seg, gi, scale)))
                    }
                    _ => None,
                }
            };
            let int_pair_opt: Option<(FastIntSpecV2, Option<FastIntSpecV2>)> =
                if let Some(i0) = parse_int_bk(int_idxs[0]) {
                    if n_ints == 1 {
                        Some((i0, None))
                    } else {
                        parse_int_bk(int_idxs[1]).map(|i1| (i0, Some(i1)))
                    }
                } else {
                    None
                };
            let fast_int_dict_spec = match (int_pair_opt, &bound_keys[s0_bk_idx]) {
                (Some((i0, i1)), &BoundGroupKey::Column(sv))
                    if views[sv].dict_entries().is_some() =>
                {
                    Some((i0, i1, sv))
                }
                _ => None,
            };
            let fast_int_tiled_spec = if fast_int_dict_spec.is_none()
                && dense_unfiltered
                && rseg.pgm_row_window.is_none()
            {
                match (int_pair_opt, &bound_keys[s0_bk_idx]) {
                    (Some((i0, i1)), &BoundGroupKey::Column(sv))
                        if matches!(
                            views[sv],
                            CtBlockView::TiledZstdStr(_)
                                | CtBlockView::ChunkedStr(_)
                                | CtBlockView::PlainStr { .. }
                        ) =>
                    {
                        Some((i0, i1, sv))
                    }
                    _ => None,
                }
            } else {
                None
            };
            let (dict_hashes, has_any_empty, unique_empty_code): (Vec<u64>, bool, Option<u32>) =
                if let Some((_, _, sv)) = fast_int_dict_spec {
                    let (has_empty, uec) = detect_dict_empty_info(&views[sv]);
                    (Vec::new(), has_empty, uec)
                } else {
                    (Vec::new(), false, None)
                };
            let seg_pos = parsed.len();
            let (ts, te) = rseg.tile_range;
            for t in ts..te {
                let rows_in_t = if let Some(s) = sels_ref {
                    s[t].len()
                } else {
                    (row_count - t * CT_TILE_ROWS).min(CT_TILE_ROWS)
                };
                if rows_in_t > 0 {
                    flat_tiles.push((seg_pos, t));
                    flat_work_rows = flat_work_rows.saturating_add(rows_in_t);
                }
            }
            let prefer_direct_bp128_fdbp = dense_unfiltered
                && unique_empty_code.is_some()
                && fast_int_dict_spec.is_some_and(|((iv0, ext0, _), i1, sv)| {
                    i1.is_none()
                        && !ext0
                        && matches!(&views[iv0], CtBlockView::Int64Bp128(p) if p.null_bm.is_none())
                        && matches!(&views[sv], CtBlockView::DictStrFdbp(d) if d.null_bm.is_none())
                });
            let v0_fits_i32 = n_ints == 1
                && l1_filters_ref.is_none()
                && !prefer_direct_bp128_fdbp
                && fast_int_dict_spec.is_some()
                && seg_group_int_fits_i32(seg, schema, &group_keys[int_idxs[0]], col_idx_by_low);
            let not_empty_dict_only = sels_ref.is_none()
                && fast_int_dict_spec.is_some_and(|(_, _, sv)| {
                    bound_plan_is_single_not_empty_str_on_view(&bound_pred, sv)
                });
            parsed.push(ParsedShapeDV2Seg {
                seg_idx: rseg.seg_idx,
                row_count,
                views,
                bound_keys,
                int_idxs,
                s0_bk_idx,
                bound_pred,
                pgm_row_window: rseg.pgm_row_window,
                phase1_sels: sels_ref,
                dense_unfiltered,
                fast_int_dict_spec,
                fast_int_tiled_spec,
                dict_hashes,
                has_any_empty,
                unique_empty_code,
                v0_fits_i32,
                not_empty_dict_only,
            });
        }

        if flat_tiles.is_empty() {
            return Ok(Some((Vec::new(), pgm_skipped.load(AtomicOrdering::Relaxed))));
        }

        // Small-work bypass (`<= 250_000` surviving rows when not overridden in tests):
        let bypass_limit = if cfg!(test) { 0usize } else { 250_000usize };
        if flat_work_rows <= bypass_limit {
            let workers = ct_worker_count()
                .min(flat_tiles.len())
                .min(flat_work_rows.div_ceil(4096).max(1))
                .max(1);
            let next_ft = AtomicUsize::new(0);
            let parsed_ref = parsed.as_slice();
            let ft_ref = flat_tiles.as_slice();
            let next_ft_ref = &next_ft;
            let worker_maps: Vec<FlatMultiIntStrCountMap> = run_ct_workers(workers, |_| {
                let mut map = FlatMultiIntStrCountMap::with_capacity(
                    (flat_work_rows / workers.max(1)).clamp(64, 4096),
                    16_384,
                    n_ints,
                    1,
                );
                let mut mask_buf = Vec::new();
                let mut sel_buf = Vec::new();
                let mut scratch0 = Vec::new();
                let mut minute_caches: [Option<([u8; 16], i64)>; 2] = [None; 2];
                let mut mw0 = FastMinuteWindow::new();
                let mut mw1 = FastMinuteWindow::new();
                let mut r_i0 = CachedI64BlockReader::new();
                let mut r_i1 = CachedI64BlockReader::new();
                let mut r_code = CachedDictCodeBlockReader::new();
                let mut str_cursors: Vec<CtTileStrCursor<'_>> = Vec::new();
                let mut i64_readers: Vec<CachedI64BlockReader> = Vec::new();
                let mut last_seg: Option<usize> = None;

                loop {
                    if fb_ref.load(AtomicOrdering::Relaxed) {
                        return Ok(map);
                    }
                    let pos = next_ft_ref.fetch_add(1, AtomicOrdering::Relaxed);
                    if pos >= ft_ref.len() {
                        break;
                    }
                    let (seg_pos, t) = ft_ref[pos];
                    let ps = &parsed_ref[seg_pos];
                    if last_seg != Some(seg_pos) {
                        r_i0.reset();
                        r_i1.reset();
                        r_code.reset();
                        mw0.reset();
                        mw1.reset();
                        str_cursors.clear();
                        str_cursors.resize_with(ps.views.len(), CtTileStrCursor::new_empty);
                        i64_readers.clear();
                        i64_readers.resize_with(ps.views.len(), CachedI64BlockReader::new);
                        last_seg = Some(seg_pos);
                    }
                    let row_count = ps.row_count;
                    let views_ref = ps.views.as_slice();
                    let pred_ref = &ps.bound_pred;
                    let sels_ref = ps.phase1_sels;
                    let pgm_row_window = ps.pgm_row_window;
                    let dict_hashes_ref = ps.dict_hashes.as_slice();
                    let bkeys_ref = ps.bound_keys.as_slice();
                    let iidxs_ref = ps.int_idxs.as_slice();
                    let s0_bk_idx = ps.s0_bk_idx;

                    if let Some(((iv0, ext0, band0), i1_spec, sv)) = ps.fast_int_dict_spec {
                        let dict = views_ref[sv].dict_entries().unwrap();
                        let nbm0 = views_ref[iv0].null_bitmap();
                        let nbm1 = i1_spec.and_then(|(iv1, _, _)| views_ref[iv1].null_bitmap());
                        run_tile_rows_sels_or_window(
                            t,
                            CT_TILE_ROWS,
                            row_count,
                            pgm_row_window,
                            sels_ref,
                            pred_ref,
                            views_ref,
                            &mut mask_buf,
                            &mut sel_buf,
                            &mut str_cursors,
                            |row, _curs| {
                                if fb_ref.load(AtomicOrdering::Relaxed) {
                                    return Ok(());
                                }
                                let mut int_nulls = 0u8;
                                let v0 = if nbm0
                                    .is_some_and(|bm| (bm[row >> 3] & (1u8 << (row & 7))) != 0)
                                {
                                    int_nulls |= 1u8;
                                    0
                                } else if let Some(raw) = r_i0.get(&views_ref[iv0], row, row_count)
                                {
                                    if ext0 {
                                        mw0.extract_band_scaled(raw, band0)
                                    } else {
                                        raw
                                    }
                                } else {
                                    int_nulls |= 1u8;
                                    0
                                };
                                let v1 = if let Some((iv1, ext1, band1)) = i1_spec {
                                    if nbm1
                                        .is_some_and(|bm| (bm[row >> 3] & (1u8 << (row & 7))) != 0)
                                    {
                                        int_nulls |= 2u8;
                                        0
                                    } else if let Some(raw) =
                                        r_i1.get(&views_ref[iv1], row, row_count)
                                    {
                                        if ext1 {
                                            mw1.extract_band_scaled(raw, band1)
                                        } else {
                                            raw
                                        }
                                    } else {
                                        int_nulls |= 2u8;
                                        0
                                    }
                                } else {
                                    0
                                };
                                let (s0, s0_h, nulls) =
                                    match r_code.get(&views_ref[sv], row, row_count) {
                                        None => (&[][..], 0u64, int_nulls | (1u8 << 3)),
                                        Some(ci) => {
                                            let b = dict[ci];
                                            let sh = if b.is_empty() {
                                                ct_hash_bytes(b"")
                                            } else if let Some(&h) = dict_hashes_ref.get(ci) {
                                                h
                                            } else {
                                                ct_hash_bytes(b)
                                            };
                                            (b, sh, int_nulls)
                                        }
                                    };
                                let h = FlatMultiIntStrCountMap::hash_key_with_s0_hash(
                                    [v0, v1, 0],
                                    n_ints,
                                    s0_h,
                                    nulls,
                                );
                                if !map.try_add_key([v0, v1, 0], s0, &[], nulls, h, 1) {
                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                }
                                Ok(())
                            },
                        )?;
                    } else {
                        run_tile_rows_sels_or_window(
                            t,
                            CT_TILE_ROWS,
                            row_count,
                            pgm_row_window,
                            sels_ref,
                            pred_ref,
                            views_ref,
                            &mut mask_buf,
                            &mut sel_buf,
                            &mut str_cursors,
                            |row, curs| {
                                if fb_ref.load(AtomicOrdering::Relaxed) {
                                    return Ok(());
                                }
                                let mut ints = [0i64; 2];
                                let mut int_nulls = 0u8;
                                for (slot, &gi) in iidxs_ref.iter().enumerate() {
                                    match eval_any_bound_int_key_at_cached(
                                        &bkeys_ref[gi],
                                        views_ref,
                                        curs,
                                        &mut i64_readers,
                                        row,
                                        row_count,
                                        &mut minute_caches[slot],
                                    )? {
                                        Some(v) => ints[slot] = v,
                                        None => int_nulls |= 1u8 << slot,
                                    }
                                }
                                let (s0, nulls) = match eval_bound_str_key_at_cached(
                                    &bkeys_ref[s0_bk_idx],
                                    views_ref,
                                    curs,
                                    &mut i64_readers,
                                    row,
                                    row_count,
                                    &mut scratch0,
                                )? {
                                    Some(b) => (b, int_nulls),
                                    None => (&[][..], int_nulls | (1u8 << 3)),
                                };
                                let h = FlatMultiIntStrCountMap::hash_key(
                                    [ints[0], ints[1], 0],
                                    n_ints,
                                    s0,
                                    &[],
                                    1,
                                    nulls,
                                );
                                if !map.try_add_key([ints[0], ints[1], 0], s0, &[], nulls, h, 1) {
                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                }
                                Ok(())
                            },
                        )?;
                    }
                }
                Ok(map)
            })?;
            if fallback.load(AtomicOrdering::Relaxed) {
                return Ok(None);
            }
            let total_sk = pgm_skipped.load(AtomicOrdering::Relaxed);
            let mut maps_iter = worker_maps.into_iter().filter(|m| !m.is_empty());
            let Some(mut merged) = maps_iter.next() else {
                return Ok(Some((Vec::new(), total_sk)));
            };
            for m in maps_iter {
                for slot in &m.slots {
                    if slot.hash == 0 {
                        continue;
                    }
                    let s0 = m.s0_slice(slot).unwrap_or(&[]);
                    if !merged.try_add_key(slot.ints, s0, &[], slot.nulls, slot.hash, slot.count) {
                        return Ok(None);
                    }
                }
            }
            let topk_spec = top_k.filter(|tk| {
                tk.limit >= 1
                    && tk.limit <= 65_536
                    && !tk.order_by.is_empty()
                    && tk.order_by.iter().all(|ok| {
                        if ok.is_group_key {
                            ok.index < key_order.len()
                        } else {
                            ok.index == 0
                        }
                    })
            });
            if let Some(tk) = topk_spec {
                let k_lim = tk.limit;
                let order_by = &tk.order_by;
                let cmp_slot = |&a_idx: &usize, &b_idx: &usize| {
                    let sa = &merged.slots[a_idx];
                    let sb = &merged.slots[b_idx];
                    cmp_multi_int_str_topk(
                        sa.ints,
                        merged.s0_slice(sa),
                        None,
                        sa.nulls,
                        sa.count,
                        sb.ints,
                        merged.s0_slice(sb),
                        None,
                        sb.nulls,
                        sb.count,
                        key_order,
                        order_by,
                    )
                };
                let mut p_top: Vec<usize> = Vec::with_capacity(k_lim.min(1024));
                for (si, slot) in merged.slots.iter().enumerate() {
                    if slot.hash == 0 {
                        continue;
                    }
                    push_topk_auto(&mut p_top, k_lim, si, &cmp_slot);
                }
                let p_top = finish_topk_vec(p_top, k_lim, &cmp_slot);
                let rows = p_top
                    .into_iter()
                    .map(|si| {
                        let s = &merged.slots[si];
                        (
                            multi_int_str_to_json_key(
                                s.ints,
                                merged.s0_slice(s),
                                None,
                                s.nulls,
                                key_order,
                            ),
                            vec![JsonValue::Int(s.count as i64)],
                        )
                    })
                    .collect();
                note_ct_sota_fast_path_hit();
                return Ok(Some((rows, total_sk)));
            }
            let unordered_lim =
                top_k.and_then(|tk| (tk.order_by.is_empty() && tk.limit >= 1).then_some(tk.limit));
            let mut rows =
                Vec::with_capacity(unordered_lim.map_or(merged.len, |lim| merged.len.min(lim)));
            for slot in &merged.slots {
                if slot.hash == 0 {
                    continue;
                }
                rows.push((
                    multi_int_str_to_json_key(
                        slot.ints,
                        merged.s0_slice(slot),
                        None,
                        slot.nulls,
                        key_order,
                    ),
                    vec![JsonValue::Int(slot.count as i64)],
                ));
                if let Some(lim) = unordered_lim
                    && rows.len() >= lim
                {
                    break;
                }
            }
            note_ct_sota_fast_path_hit();
            return Ok(Some((rows, total_sk)));
        }

        {
            let radix = get_radix();
            radix.l0.check()?;
            radix.l1_chunks.mem.check()?;
            let l0_ref = &radix.l0;
            let l1_ref = &radix.l1_chunks;
            let workers = ct_worker_count()
                .min(flat_tiles.len())
                .min(flat_work_rows.div_ceil(4096).max(1))
                .max(1);
            let next_ft = AtomicUsize::new(0);
            let parsed_ref = parsed.as_slice();
            let ft_ref = flat_tiles.as_slice();
            let next_ft_ref = &next_ft;
            let _ = run_ct_workers(workers, |wid| {
                let mut sc = ShapeDV2Scatter::new(n_ints, k1_fits_i32, lane0_parts, lane1_parts);
                let mut l1_preagg = Lane1DictPreAggMap::new();
                let mut mask_buf = Vec::new();
                let mut sel_buf = Vec::new();
                let mut scratch0 = Vec::new();
                let mut minute_caches: [Option<([u8; 16], i64)>; 2] = [None; 2];
                let mut mw0 = FastMinuteWindow::new();
                let mut mw1 = FastMinuteWindow::new();
                let mut i0_buf = [0i64; 128];
                let mut i1_buf = [0i64; 128];
                let mut c_buf = [u32::MAX; 128];
                let mut r_i0 = CachedI64BlockReader::new();
                let mut r_i1 = CachedI64BlockReader::new();
                let mut r_code = CachedDictCodeBlockReader::new();
                let mut str_cursors: Vec<CtTileStrCursor<'_>> = Vec::new();
                let mut i64_readers: Vec<CachedI64BlockReader> = Vec::new();
                let mut local_u64 = LocalPackedU64CountMap::with_capacity(4096, 131_072);
                let mut null_v0_counts: CtFastHashMap<u32, u64> =
                    HashMap::with_hasher(CtBuildHasher::default());
                let mut last_seg: Option<usize> = None;

                loop {
                    if fb_ref.load(AtomicOrdering::Relaxed) {
                        return Ok(());
                    }
                    let pos = next_ft_ref.fetch_add(1, AtomicOrdering::Relaxed);
                    if pos >= ft_ref.len() {
                        break;
                    }
                    let (seg_pos, t) = ft_ref[pos];
                    let ps = &parsed_ref[seg_pos];
                    if last_seg != Some(seg_pos) {
                        if let Some(prev_sp) = last_seg
                            && let Some((_, _, prev_sv)) = parsed_ref[prev_sp].fast_int_dict_spec
                        {
                            if !local_u64.is_empty() || !null_v0_counts.is_empty() {
                                let prev_dict =
                                    parsed_ref[prev_sp].views[prev_sv].dict_entries().unwrap();
                                if !flush_local_int32_dict_counts(
                                    &mut local_u64,
                                    &mut null_v0_counts,
                                    prev_dict,
                                    parsed_ref[prev_sp].dict_hashes.as_slice(),
                                    &mut sc.l1,
                                    l1_ref,
                                ) {
                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                    return Ok(());
                                }
                            }
                            if l1_preagg.len > 0 {
                                let prev_dict =
                                    parsed_ref[prev_sp].views[prev_sv].dict_entries().unwrap();
                                if !l1_preagg.flush_for_seg(
                                    n_ints,
                                    prev_dict,
                                    &parsed_ref[prev_sp].dict_hashes,
                                    &mut sc.l1,
                                    l1_ref,
                                ) {
                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                    return Ok(());
                                }
                            }
                        }
                        r_i0.reset();
                        r_i1.reset();
                        r_code.reset();
                        mw0.reset();
                        mw1.reset();
                        str_cursors.clear();
                        str_cursors.resize_with(ps.views.len(), CtTileStrCursor::new_empty);
                        i64_readers.clear();
                        i64_readers.resize_with(ps.views.len(), CachedI64BlockReader::new);
                        last_seg = Some(seg_pos);
                    }
                    let row_count = ps.row_count;
                    let views_ref = ps.views.as_slice();
                    let pred_ref = &ps.bound_pred;
                    let sels_ref = ps.phase1_sels;
                    let pgm_row_window = ps.pgm_row_window;
                    let dict_hashes_ref = ps.dict_hashes.as_slice();
                    let has_any_empty = ps.has_any_empty;
                    let unique_empty_code = ps.unique_empty_code;
                    let seg_l1_filter: Option<&SegLane1Filter> =
                        l1_filters_ref.map(|fs| &fs[ps.seg_idx]);

                    if ps.v0_fits_i32
                        && let Some(((iv0, ext0, band0), None, sv)) = ps.fast_int_dict_spec
                    {
                        let dict = views_ref[sv].dict_entries().unwrap();
                        let nbm0 = views_ref[iv0].null_bitmap();
                        if ps.not_empty_dict_only {
                            if dict_tile_all_empty_or_null(&views_ref[sv], t, unique_empty_code) {
                                continue;
                            }
                            let start = t * CT_TILE_ROWS;
                            let len = (row_count - start).min(CT_TILE_ROWS);
                            let (r_lo, r_hi) = if let Some((w_lo, w_hi)) = pgm_row_window {
                                (w_lo.max(start), w_hi.min(start + len))
                            } else {
                                (start, start + len)
                            };
                            let mut row = r_lo;
                            while row < r_hi {
                                let take = (r_hi - row).min(128);
                                views_ref[sv]
                                    .unpack_dict_codes_range(row, take, &mut c_buf[..take]);
                                let mut any_live = false;
                                for &code in &c_buf[..take] {
                                    if dict_code_is_non_empty(
                                        code,
                                        has_any_empty,
                                        unique_empty_code,
                                        dict,
                                    ) {
                                        any_live = true;
                                        break;
                                    }
                                }
                                if !any_live {
                                    row += take;
                                    continue;
                                }
                                views_ref[iv0].unpack_i64_range(row, take, &mut i0_buf[..take]);
                                if ext0 {
                                    mw0.transform_i64_slice(&mut i0_buf[..take], band0);
                                }
                                if let Some(bm) = nbm0 {
                                    for j in 0..take {
                                        let code = c_buf[j];
                                        if !dict_code_is_non_empty(
                                            code,
                                            has_any_empty,
                                            unique_empty_code,
                                            dict,
                                        ) {
                                            continue;
                                        }
                                        let r = row + j;
                                        if (bm[r >> 3] & (1u8 << (r & 7))) != 0 {
                                            *null_v0_counts.entry(code).or_insert(0) += 1;
                                        } else {
                                            let packed = ((i0_buf[j] as i32 as u32 as u64) << 32)
                                                | (code as u64);
                                            if !local_u64.try_inc(packed) {
                                                if !flush_local_int32_dict_counts(
                                                    &mut local_u64,
                                                    &mut null_v0_counts,
                                                    dict,
                                                    dict_hashes_ref,
                                                    &mut sc.l1,
                                                    l1_ref,
                                                ) {
                                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                                    return Ok(());
                                                }
                                                let _ = local_u64.try_inc(packed);
                                            }
                                        }
                                    }
                                } else {
                                    for j in 0..take {
                                        let code = c_buf[j];
                                        if !dict_code_is_non_empty(
                                            code,
                                            has_any_empty,
                                            unique_empty_code,
                                            dict,
                                        ) {
                                            continue;
                                        }
                                        let packed = ((i0_buf[j] as i32 as u32 as u64) << 32)
                                            | (code as u64);
                                        if !local_u64.try_inc(packed) {
                                            if !flush_local_int32_dict_counts(
                                                &mut local_u64,
                                                &mut null_v0_counts,
                                                dict,
                                                dict_hashes_ref,
                                                &mut sc.l1,
                                                l1_ref,
                                            ) {
                                                fb_ref.store(true, AtomicOrdering::Relaxed);
                                                return Ok(());
                                            }
                                            let _ = local_u64.try_inc(packed);
                                        }
                                    }
                                }
                                row += take;
                            }
                            continue;
                        }
                        if ps.dense_unfiltered {
                            let start = t * CT_TILE_ROWS;
                            let len = (row_count - start).min(CT_TILE_ROWS);
                            let (r_lo, r_hi) = if let Some((w_lo, w_hi)) = pgm_row_window {
                                (w_lo.max(start), w_hi.min(start + len))
                            } else {
                                (start, start + len)
                            };
                            let mut row = r_lo;
                            while row < r_hi {
                                let take = (r_hi - row).min(128);
                                views_ref[iv0].unpack_i64_range(row, take, &mut i0_buf[..take]);
                                if ext0 {
                                    mw0.transform_i64_slice(&mut i0_buf[..take], band0);
                                }
                                views_ref[sv]
                                    .unpack_dict_codes_range(row, take, &mut c_buf[..take]);
                                for j in 0..take {
                                    let r = row + j;
                                    let v0_null = nbm0.is_some_and(|bm| {
                                        (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                    });
                                    let v0 = if v0_null { 0 } else { i0_buf[j] };
                                    let code = c_buf[j];
                                    if has_any_empty
                                        && code != u32::MAX
                                        && (unique_empty_code == Some(code)
                                            || (unique_empty_code.is_none()
                                                && dict[code as usize].is_empty()))
                                    {
                                        sc.push_empty_str(1, v0, 0, u8::from(v0_null), l0_ref);
                                        continue;
                                    }
                                    if let Some(f) = seg_l1_filter {
                                        if code == u32::MAX {
                                            if !f.allows_null_str() {
                                                continue;
                                            }
                                        } else if !f.allows_non_empty_code(code) {
                                            continue;
                                        }
                                    }
                                    let pcode = if code == u32::MAX {
                                        LOCAL_PACKED_NULL_STR_CODE
                                    } else {
                                        code
                                    };
                                    if v0_null {
                                        *null_v0_counts.entry(pcode).or_insert(0) += 1;
                                    } else {
                                        let packed =
                                            ((v0 as i32 as u32 as u64) << 32) | (pcode as u64);
                                        if !local_u64.try_inc(packed) {
                                            if !flush_local_int32_dict_counts(
                                                &mut local_u64,
                                                &mut null_v0_counts,
                                                dict,
                                                dict_hashes_ref,
                                                &mut sc.l1,
                                                l1_ref,
                                            ) {
                                                fb_ref.store(true, AtomicOrdering::Relaxed);
                                                return Ok(());
                                            }
                                            let _ = local_u64.try_inc(packed);
                                        }
                                    }
                                }
                                row += take;
                            }
                            continue;
                        }
                        run_tile_rows_sels_or_window(
                            t,
                            CT_TILE_ROWS,
                            row_count,
                            pgm_row_window,
                            sels_ref,
                            pred_ref,
                            views_ref,
                            &mut mask_buf,
                            &mut sel_buf,
                            &mut str_cursors,
                            |row, _| {
                                if fb_ref.load(AtomicOrdering::Relaxed) {
                                    return Ok(());
                                }
                                let (v0, v0_null) = match r_i0.get(&views_ref[iv0], row, row_count) {
                                    Some(v) => (
                                        if ext0 {
                                            mw0.extract_band_scaled(v, band0)
                                        } else {
                                            v
                                        },
                                        false,
                                    ),
                                    None => (0, true),
                                };
                                match r_code.get(&views_ref[sv], row, row_count) {
                                    Some(ci)
                                        if has_any_empty
                                            && (unique_empty_code == Some(ci as u32)
                                                || (unique_empty_code.is_none()
                                                    && dict[ci].is_empty())) =>
                                    {
                                        sc.push_empty_str(1, v0, 0, u8::from(v0_null), l0_ref);
                                    }
                                    other => {
                                        let pcode = match other {
                                            Some(ci) => ci as u32,
                                            None => LOCAL_PACKED_NULL_STR_CODE,
                                        };
                                        if v0_null {
                                            *null_v0_counts.entry(pcode).or_insert(0) += 1;
                                        } else {
                                            let packed =
                                                ((v0 as i32 as u32 as u64) << 32) | (pcode as u64);
                                            if !local_u64.try_inc(packed) {
                                                if !flush_local_int32_dict_counts(
                                                    &mut local_u64,
                                                    &mut null_v0_counts,
                                                    dict,
                                                    dict_hashes_ref,
                                                    &mut sc.l1,
                                                    l1_ref,
                                                ) {
                                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                                    return Ok(());
                                                }
                                                let _ = local_u64.try_inc(packed);
                                            }
                                        }
                                    }
                                }
                                Ok(())
                            },
                        )?;
                        continue;
                    }

                    if let Some(((iv0, ext0, band0), i1_spec, sv)) = ps.fast_int_dict_spec {
                        let dict = views_ref[sv].dict_entries().unwrap();
                        if ps.dense_unfiltered {
                            let start = t * CT_TILE_ROWS;
                            let len = (row_count - start).min(CT_TILE_ROWS);
                            let (r_lo, r_hi) = if let Some((w_lo, w_hi)) = pgm_row_window {
                                (w_lo.max(start), w_hi.min(start + len))
                            } else {
                                (start, start + len)
                            };
                            // Direct fused 128-row BP128 + DictStrFdbp null-free scanner (`Q16`/`Q18`)!
                            if !ext0
                                && let Some(ec) = unique_empty_code
                                && let CtBlockView::Int64Bp128(k0_bp) = &views_ref[iv0]
                                && k0_bp.null_bm.is_none()
                                && let CtBlockView::DictStrFdbp(d) = &views_ref[sv]
                                && d.null_bm.is_none()
                            {
                                let k1_bp_opt = match i1_spec {
                                    None => Some(None),
                                    Some((iv1, ext1, band1)) => match &views_ref[iv1] {
                                        CtBlockView::Int64Bp128(k1_bp)
                                            if k1_bp.null_bm.is_none() =>
                                        {
                                            let mmode =
                                                ext1.then(|| band1.raw_bp128_mode(k1_bp.scale));
                                            Some(Some((k1_bp, mmode)))
                                        }
                                        _ => None,
                                    },
                                };
                                if let Some(k1_direct) = k1_bp_opt {
                                    if !scan_shape_d_bp128_fdbp_nullfree_tile(
                                        k0_bp,
                                        k1_direct,
                                        d,
                                        dict_hashes_ref,
                                        ec,
                                        n_ints,
                                        t,
                                        r_lo,
                                        r_hi,
                                        seg_l1_filter,
                                        &mut sc,
                                        &mut l1_preagg,
                                        l0_ref,
                                        l1_ref,
                                    ) {
                                        fb_ref.store(true, AtomicOrdering::Relaxed);
                                        return Ok(());
                                    }
                                    continue;
                                }
                            }

                            let nbm0 = views_ref[iv0].null_bitmap();
                            let nbm1 = i1_spec.and_then(|(iv1, _, _)| views_ref[iv1].null_bitmap());
                            let no_int_nulls = nbm0.is_none() && nbm1.is_none();
                            let mut row = r_lo;
                            while row < r_hi {
                                let take = (r_hi - row).min(128);
                                views_ref[iv0].unpack_i64_range(row, take, &mut i0_buf[..take]);
                                if ext0 {
                                    mw0.transform_i64_slice(&mut i0_buf[..take], band0);
                                }
                                if let Some((iv1, ext1, band1)) = i1_spec {
                                    views_ref[iv1].unpack_i64_range(row, take, &mut i1_buf[..take]);
                                    if ext1 {
                                        mw1.transform_i64_slice(&mut i1_buf[..take], band1);
                                    }
                                }
                                views_ref[sv]
                                    .unpack_dict_codes_range(row, take, &mut c_buf[..take]);
                                if no_int_nulls {
                                    for j in 0..take {
                                        let v0 = i0_buf[j];
                                        let v1 = if i1_spec.is_some() { i1_buf[j] } else { 0 };
                                        let code = c_buf[j];
                                        if has_any_empty
                                            && code != u32::MAX
                                            && (unique_empty_code == Some(code)
                                                || (unique_empty_code.is_none()
                                                    && dict[code as usize].is_empty()))
                                        {
                                            sc.push_empty_str(n_ints, v0, v1, 0, l0_ref);
                                            continue;
                                        }
                                        if let Some(f) = seg_l1_filter {
                                            if code == u32::MAX {
                                                if !f.allows_null_str() {
                                                    continue;
                                                }
                                            } else if !f.allows_non_empty_code(code) {
                                                continue;
                                            }
                                        }
                                        let preagg_nulls = if code == u32::MAX {
                                            1u8 << 3
                                        } else {
                                            0u8
                                        };
                                        if !l1_preagg.try_inc(v0, v1, code, preagg_nulls) {
                                            if !l1_preagg.flush_for_seg(
                                                n_ints,
                                                dict,
                                                dict_hashes_ref,
                                                &mut sc.l1,
                                                l1_ref,
                                            ) {
                                                fb_ref.store(true, AtomicOrdering::Relaxed);
                                                return Ok(());
                                            }
                                            let _ = l1_preagg.try_inc(v0, v1, code, preagg_nulls);
                                        }
                                    }
                                } else {
                                    for j in 0..take {
                                        let r = row + j;
                                        let mut int_nulls = 0u8;
                                        let v0 = if nbm0.is_some_and(|bm| {
                                            (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                        }) {
                                            int_nulls |= 1u8;
                                            0
                                        } else {
                                            i0_buf[j]
                                        };
                                        let v1 = if i1_spec.is_some() {
                                            if nbm1.is_some_and(|bm| {
                                                (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                            }) {
                                                int_nulls |= 2u8;
                                                0
                                            } else {
                                                i1_buf[j]
                                            }
                                        } else {
                                            0
                                        };
                                        let code = c_buf[j];
                                        if has_any_empty
                                            && code != u32::MAX
                                            && (unique_empty_code == Some(code)
                                                || (unique_empty_code.is_none()
                                                    && dict[code as usize].is_empty()))
                                        {
                                            sc.push_empty_str(n_ints, v0, v1, int_nulls, l0_ref);
                                            continue;
                                        }
                                        if let Some(f) = seg_l1_filter {
                                            if code == u32::MAX {
                                                if !f.allows_null_str() {
                                                    continue;
                                                }
                                            } else if !f.allows_non_empty_code(code) {
                                                continue;
                                            }
                                        }
                                        let preagg_nulls = if code == u32::MAX {
                                            int_nulls | (1u8 << 3)
                                        } else {
                                            int_nulls
                                        };
                                        if !l1_preagg.try_inc(v0, v1, code, preagg_nulls) {
                                            if !l1_preagg.flush_for_seg(
                                                n_ints,
                                                dict,
                                                dict_hashes_ref,
                                                &mut sc.l1,
                                                l1_ref,
                                            ) {
                                                fb_ref.store(true, AtomicOrdering::Relaxed);
                                                return Ok(());
                                            }
                                            let _ = l1_preagg.try_inc(v0, v1, code, preagg_nulls);
                                        }
                                    }
                                }
                                row += take;
                            }
                            continue;
                        }
                        run_tile_rows_sels_or_window(
                            t,
                            CT_TILE_ROWS,
                            row_count,
                            pgm_row_window,
                            sels_ref,
                            pred_ref,
                            views_ref,
                            &mut mask_buf,
                            &mut sel_buf,
                            &mut str_cursors,
                            |row, _| {
                                if fb_ref.load(AtomicOrdering::Relaxed) {
                                    return Ok(());
                                }
                                let mut int_nulls = 0u8;
                                let v0 = match r_i0.get(&views_ref[iv0], row, row_count) {
                                    Some(v) => {
                                        if ext0 {
                                            mw0.extract_band_scaled(v, band0)
                                        } else {
                                            v
                                        }
                                    }
                                    None => {
                                        int_nulls |= 1u8;
                                        0
                                    }
                                };
                                let v1 = match i1_spec {
                                    Some((iv1, ext1, band1)) => {
                                        match r_i1.get(&views_ref[iv1], row, row_count) {
                                            Some(v) => {
                                                if ext1 {
                                                    mw1.extract_band_scaled(v, band1)
                                                } else {
                                                    v
                                                }
                                            }
                                            None => {
                                                int_nulls |= 2u8;
                                                0
                                            }
                                        }
                                    }
                                    None => 0,
                                };
                                match r_code.get(&views_ref[sv], row, row_count) {
                                    Some(ci)
                                        if has_any_empty
                                            && (unique_empty_code == Some(ci as u32)
                                                || (unique_empty_code.is_none()
                                                    && dict[ci].is_empty())) =>
                                    {
                                        sc.push_empty_str(n_ints, v0, v1, int_nulls, l0_ref);
                                    }
                                    other => {
                                        let (code, preagg_nulls) = match other {
                                            Some(ci) => (ci as u32, int_nulls),
                                            None => (u32::MAX, int_nulls | (1u8 << 3)),
                                        };
                                        if !l1_preagg.try_inc(v0, v1, code, preagg_nulls) {
                                            if !l1_preagg.flush_for_seg(
                                                n_ints,
                                                dict,
                                                dict_hashes_ref,
                                                &mut sc.l1,
                                                l1_ref,
                                            ) {
                                                fb_ref.store(true, AtomicOrdering::Relaxed);
                                                return Ok(());
                                            }
                                            let _ = l1_preagg.try_inc(v0, v1, code, preagg_nulls);
                                        }
                                    }
                                }
                                Ok(())
                            },
                        )?;
                        continue;
                    }

                    if let Some(((iv0, ext0, band0), i1_spec, sv)) = ps.fast_int_tiled_spec
                        && views_ref[sv].tile_rows() <= CT_TILE_ROWS
                    {
                        let start = t * CT_TILE_ROWS;
                        let len = (row_count - start).min(CT_TILE_ROWS);
                        let tile_end_row = start + len;
                        let is_tiled = matches!(views_ref[sv], CtBlockView::TiledZstdStr(_));
                        let sub_tr = if is_tiled {
                            views_ref[sv].tile_rows()
                        } else {
                            CT_TILE_ROWS
                        };
                        str_cursors[sv].reset_for_tile(&views_ref[sv], t, start);
                        let nbm0 = views_ref[iv0].null_bitmap();
                        let nbm1 = i1_spec.and_then(|(iv1, _, _)| views_ref[iv1].null_bitmap());
                        let s_nbm = views_ref[sv].null_bitmap();
                        let no_nulls = nbm0.is_none() && nbm1.is_none() && s_nbm.is_none();
                        let mut sub_ok = true;
                        let mut sub_start = start;
                        while sub_start < tile_end_row {
                            let sub_end = (sub_start + sub_tr).min(tile_end_row);
                            let sub_len = sub_end - sub_start;
                            let data_opt = if is_tiled {
                                str_cursors[sv]
                                    .decoded_tile_bytes_for_phys_tile(sub_start / sub_tr)?
                            } else {
                                str_cursors[sv].decoded_tile_bytes()?
                            };
                            let Some(data) = data_opt else {
                                sub_ok = false;
                                break;
                            };
                            let mut pos = 0usize;
                            let mut rel = 0usize;
                            while rel < sub_len {
                                let take = (sub_len - rel).min(128);
                                let row = sub_start + rel;
                                views_ref[iv0].unpack_i64_range(row, take, &mut i0_buf[..take]);
                                if ext0 {
                                    mw0.transform_i64_slice(&mut i0_buf[..take], band0);
                                }
                                if let Some((iv1, ext1, band1)) = i1_spec {
                                    views_ref[iv1].unpack_i64_range(row, take, &mut i1_buf[..take]);
                                    if ext1 {
                                        mw1.transform_i64_slice(&mut i1_buf[..take], band1);
                                    }
                                }
                                if no_nulls {
                                    for j in 0..take {
                                        if pos + 4 > data.len() {
                                            return Err(DbError::Corruption(
                                                "truncated string length in Shape D v2 tiled pass"
                                                    .into(),
                                            ));
                                        }
                                        let slen = u32::from_le_bytes(
                                            data[pos..pos + 4].try_into().unwrap(),
                                        ) as usize;
                                        let str_start = pos + 4;
                                        let str_end = str_start
                                            .checked_add(slen)
                                            .filter(|&p| p <= data.len())
                                            .ok_or_else(|| {
                                                DbError::Corruption(
                                                    "truncated string payload in Shape D v2 tiled pass"
                                                        .into(),
                                                )
                                            })?;
                                        pos = str_end;
                                        let v0 = i0_buf[j];
                                        let v1 = if i1_spec.is_some() { i1_buf[j] } else { 0 };
                                        if slen == 0 {
                                            sc.push_empty_str(n_ints, v0, v1, 0, l0_ref);
                                            continue;
                                        }
                                        let s0 = &data[str_start..str_end];
                                        let h = FlatMultiIntStrCountMap::hash_key(
                                            [v0, v1, 0],
                                            n_ints,
                                            s0,
                                            &[],
                                            1,
                                            0,
                                        );
                                        if !sc.l1.push(
                                            h,
                                            s0,
                                            |off, sl| Lane1StrItem {
                                                hash: h,
                                                i0: v0,
                                                i1: v1,
                                                off,
                                                len: sl,
                                                nulls: 0,
                                                count: 1,
                                            },
                                            l1_ref,
                                        ) {
                                            fb_ref.store(true, AtomicOrdering::Relaxed);
                                            return Ok(());
                                        }
                                    }
                                } else {
                                    for j in 0..take {
                                        let r = row + j;
                                        let mut int_nulls = 0u8;
                                        let v0 = if nbm0.is_some_and(|bm| {
                                            (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                        }) {
                                            int_nulls |= 1u8;
                                            0
                                        } else {
                                            i0_buf[j]
                                        };
                                        let v1 = if i1_spec.is_some() {
                                            if nbm1.is_some_and(|bm| {
                                                (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                            }) {
                                                int_nulls |= 2u8;
                                                0
                                            } else {
                                                i1_buf[j]
                                            }
                                        } else {
                                            0
                                        };
                                        if s_nbm.is_some_and(|bm| {
                                            (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                        }) {
                                            let nulls = int_nulls | (1u8 << 3);
                                            let h = FlatMultiIntStrCountMap::hash_key(
                                                [v0, v1, 0],
                                                n_ints,
                                                &[],
                                                &[],
                                                1,
                                                nulls,
                                            );
                                            if !sc.l1.push(
                                                h,
                                                &[],
                                                |off, sl| Lane1StrItem {
                                                    hash: h,
                                                    i0: v0,
                                                    i1: v1,
                                                    off,
                                                    len: sl,
                                                    nulls,
                                                    count: 1,
                                                },
                                                l1_ref,
                                            ) {
                                                fb_ref.store(true, AtomicOrdering::Relaxed);
                                                return Ok(());
                                            }
                                            continue;
                                        }
                                        if pos + 4 > data.len() {
                                            return Err(DbError::Corruption(
                                                "truncated string length in Shape D v2 tiled pass"
                                                    .into(),
                                            ));
                                        }
                                        let slen = u32::from_le_bytes(
                                            data[pos..pos + 4].try_into().unwrap(),
                                        ) as usize;
                                        let str_start = pos + 4;
                                        let str_end = str_start
                                            .checked_add(slen)
                                            .filter(|&p| p <= data.len())
                                            .ok_or_else(|| {
                                                DbError::Corruption(
                                                    "truncated string payload in Shape D v2 tiled pass"
                                                        .into(),
                                                )
                                            })?;
                                        pos = str_end;
                                        if slen == 0 {
                                            sc.push_empty_str(n_ints, v0, v1, int_nulls, l0_ref);
                                            continue;
                                        }
                                        let s0 = &data[str_start..str_end];
                                        let h = FlatMultiIntStrCountMap::hash_key(
                                            [v0, v1, 0],
                                            n_ints,
                                            s0,
                                            &[],
                                            1,
                                            int_nulls,
                                        );
                                        if !sc.l1.push(
                                            h,
                                            s0,
                                            |off, sl| Lane1StrItem {
                                                hash: h,
                                                i0: v0,
                                                i1: v1,
                                                off,
                                                len: sl,
                                                nulls: int_nulls,
                                                count: 1,
                                            },
                                            l1_ref,
                                        ) {
                                            fb_ref.store(true, AtomicOrdering::Relaxed);
                                            return Ok(());
                                        }
                                    }
                                }
                                rel += take;
                            }
                            sub_start = sub_end;
                        }
                        if sub_ok {
                            continue;
                        }
                    }

                    let bkeys_ref = ps.bound_keys.as_slice();
                    let iidxs_ref = ps.int_idxs.as_slice();
                    let s0_bk_idx = ps.s0_bk_idx;
                    run_tile_rows_sels_or_window(
                        t,
                        CT_TILE_ROWS,
                        row_count,
                        pgm_row_window,
                        sels_ref,
                        pred_ref,
                        views_ref,
                        &mut mask_buf,
                        &mut sel_buf,
                        &mut str_cursors,
                        |row, curs| {
                            if fb_ref.load(AtomicOrdering::Relaxed) {
                                return Ok(());
                            }
                            let mut ints = [0i64; 2];
                            let mut int_nulls = 0u8;
                            for (slot, &gi) in iidxs_ref.iter().enumerate() {
                                match eval_any_bound_int_key_at_cached(
                                    &bkeys_ref[gi],
                                    views_ref,
                                    curs,
                                    &mut i64_readers,
                                    row,
                                    row_count,
                                    &mut minute_caches[slot],
                                )? {
                                    Some(v) => ints[slot] = v,
                                    None => int_nulls |= 1u8 << slot,
                                }
                            }
                            match eval_bound_str_key_at_cached(
                                &bkeys_ref[s0_bk_idx],
                                views_ref,
                                curs,
                                &mut i64_readers,
                                row,
                                row_count,
                                &mut scratch0,
                            )? {
                                Some([]) => {
                                    sc.push_empty_str(n_ints, ints[0], ints[1], int_nulls, l0_ref);
                                }
                                other => {
                                    let (s0, nulls) = match other {
                                        Some(b) => (b, int_nulls),
                                        None => (&[][..], int_nulls | (1u8 << 3)),
                                    };
                                    let h = FlatMultiIntStrCountMap::hash_key(
                                        [ints[0], ints[1], 0],
                                        n_ints,
                                        s0,
                                        &[],
                                        1,
                                        nulls,
                                    );
                                    if !sc.l1.push(
                                        h,
                                        s0,
                                        |off, len| Lane1StrItem {
                                            hash: h,
                                            i0: ints[0],
                                            i1: ints[1],
                                            off,
                                            len,
                                            nulls,
                                            count: 1,
                                        },
                                        l1_ref,
                                    ) {
                                        fb_ref.store(true, AtomicOrdering::Relaxed);
                                    }
                                }
                            }
                            Ok(())
                        },
                    )?;
                }
                if let Some(prev_sp) = last_seg
                    && let Some((_, _, prev_sv)) = parsed_ref[prev_sp].fast_int_dict_spec
                {
                    if !local_u64.is_empty() || !null_v0_counts.is_empty() {
                        let prev_dict = parsed_ref[prev_sp].views[prev_sv].dict_entries().unwrap();
                        if !flush_local_int32_dict_counts(
                            &mut local_u64,
                            &mut null_v0_counts,
                            prev_dict,
                            parsed_ref[prev_sp].dict_hashes.as_slice(),
                            &mut sc.l1,
                            l1_ref,
                        ) {
                            fb_ref.store(true, AtomicOrdering::Relaxed);
                            return Ok(());
                        }
                    }
                    if l1_preagg.len > 0 {
                        let prev_dict = parsed_ref[prev_sp].views[prev_sv].dict_entries().unwrap();
                        if !l1_preagg.flush_for_seg(
                            n_ints,
                            prev_dict,
                            &parsed_ref[prev_sp].dict_hashes,
                            &mut sc.l1,
                            l1_ref,
                        ) {
                            fb_ref.store(true, AtomicOrdering::Relaxed);
                            return Ok(());
                        }
                    }
                }
                sc.flush_all(wid, l0_ref, l0_null_ref, l1_ref);
                Ok(())
            })?;
        }
    } else {
        let radix = get_radix();
        let l0_ref = &radix.l0;
        let l1_ref = &radix.l1_chunks;
        let _ = run_ct_workers(seg_workers, |wid| {
            let mut w_scatter = ShapeDV2Scatter::new(n_ints, k1_fits_i32, lane0_parts, lane1_parts);
            let mut local_sk = 0u64;
            loop {
                if fb_ref.load(AtomicOrdering::Relaxed) {
                    return Ok(());
                }
                let idx = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if idx >= active_segs.len() {
                    break;
                }
                let seg = active_segs[idx];
                let Some(prep) = prepare_segment_raw_for_multi_agg(
                    seg,
                    schema,
                    pred_plan,
                    load_col_indices,
                    key_ring,
                    block_cache,
                    per_seg_workers,
                )?
                else {
                    fb_ref.store(true, AtomicOrdering::Relaxed);
                    return Ok(());
                };
                let PreparedSegRaw::Ready {
                    raw_blocks,
                    active_col_indices,
                    pgm_row_window,
                    tile_range: (tile_start, tile_end),
                    phase1_sels,
                    pgm_tiles_skipped,
                } = prep
                else {
                    if let PreparedSegRaw::Empty(sk) = prep {
                        local_sk = local_sk.saturating_add(sk);
                    }
                    continue;
                };
                local_sk = local_sk.saturating_add(pgm_tiles_skipped);
                let row_count = seg.row_count as usize;
                let Some((views, col_idx_to_view)) = parse_prepared_views(
                    &raw_blocks,
                    &active_col_indices,
                    schema,
                    row_count,
                    seg,
                    key_ring,
                    block_cache,
                )?
                else {
                    fb_ref.store(true, AtomicOrdering::Relaxed);
                    return Ok(());
                };
                let Some(bound_keys) = bind_custom_group_keys_on_views(
                    group_keys,
                    schema,
                    col_idx_by_low,
                    &col_idx_to_view,
                    &views,
                ) else {
                    fb_ref.store(true, AtomicOrdering::Relaxed);
                    return Ok(());
                };
                let Some((int_idxs, str_idxs, seg_order)) =
                    classify_multi_int_str_bound_keys(&bound_keys, &views)
                else {
                    fb_ref.store(true, AtomicOrdering::Relaxed);
                    return Ok(());
                };
                if seg_order != key_order || str_idxs.len() != 1 {
                    fb_ref.store(true, AtomicOrdering::Relaxed);
                    return Ok(());
                }
                let bound_pred =
                    BoundTilePlan::bind_for_seg(pred_plan, &col_idx_to_view, &views, seg, schema);
                if bound_pred.always_false {
                    continue;
                }
                let active_tiles = tile_end.saturating_sub(tile_start);
                let tile_workers = if seg_workers == 1 && per_seg_workers >= 2 && active_tiles >= 2
                {
                    per_seg_workers.min(active_tiles)
                } else {
                    1
                };
                let next_t = AtomicUsize::new(tile_start);
                let views_ref = &views;
                let pred_ref = &bound_pred;
                let bkeys_ref = bound_keys.as_slice();
                let iidxs_ref = int_idxs.as_slice();
                let s0_bk_idx = str_idxs[0];
                let sels_ref = phase1_sels.as_deref();
                let dense_unfiltered = sels_ref.is_none() && pred_ref.is_empty();

                let parse_int_bk = |gi: usize| -> Option<FastIntSpecV2> {
                    match bound_keys[gi] {
                        BoundGroupKey::Column(v) if views[v].is_int_col() => {
                            Some((v, false, MinuteBand::General))
                        }
                        BoundGroupKey::ExtractMinute(v, scale) if views[v].is_int_col() => {
                            Some((v, true, seg_key_minute_band(seg, gi, scale)))
                        }
                        _ => None,
                    }
                };
                let int_pair_opt: Option<(FastIntSpecV2, Option<FastIntSpecV2>)> =
                    if let Some(i0) = parse_int_bk(int_idxs[0]) {
                        if n_ints == 1 {
                            Some((i0, None))
                        } else {
                            parse_int_bk(int_idxs[1]).map(|i1| (i0, Some(i1)))
                        }
                    } else {
                        None
                    };
                let fast_int_dict_spec = match (int_pair_opt, &bound_keys[s0_bk_idx]) {
                    (Some((i0, i1)), &BoundGroupKey::Column(sv))
                        if views[sv].dict_entries().is_some() =>
                    {
                        Some((i0, i1, sv))
                    }
                    _ => None,
                };
                let fast_int_tiled_spec = if fast_int_dict_spec.is_none()
                    && dense_unfiltered
                    && pgm_row_window.is_none()
                {
                    match (int_pair_opt, &bound_keys[s0_bk_idx]) {
                        (Some((i0, i1)), &BoundGroupKey::Column(sv))
                            if matches!(
                                views[sv],
                                CtBlockView::TiledZstdStr(_)
                                    | CtBlockView::ChunkedStr(_)
                                    | CtBlockView::PlainStr { .. }
                            ) =>
                        {
                            Some((i0, i1, sv))
                        }
                        _ => None,
                    }
                } else {
                    None
                };
                let (dict_hashes, has_any_empty, unique_empty_code): (Vec<u64>, bool, Option<u32>) =
                    if let Some((_, _, sv)) = fast_int_dict_spec {
                        let (has_empty, uec) = detect_dict_empty_info(&views[sv]);
                        (Vec::new(), has_empty, uec)
                    } else {
                        (Vec::new(), false, None)
                    };
                let dict_hashes_ref = dict_hashes.as_slice();
                let seg_l1_filter: Option<&SegLane1Filter> =
                    l1_filters_ref.map(|fs| &fs[idx]);
                let prefer_direct_bp128_fdbp = dense_unfiltered
                    && unique_empty_code.is_some()
                    && fast_int_dict_spec.is_some_and(|((iv0, ext0, _), i1, sv)| {
                        i1.is_none()
                            && !ext0
                            && matches!(&views[iv0], CtBlockView::Int64Bp128(p) if p.null_bm.is_none())
                            && matches!(&views[sv], CtBlockView::DictStrFdbp(d) if d.null_bm.is_none())
                    });
                let v0_fits_i32 = n_ints == 1
                    && l1_filters_ref.is_none()
                    && !prefer_direct_bp128_fdbp
                    && fast_int_dict_spec.is_some()
                    && seg_group_int_fits_i32(seg, schema, &group_keys[int_idxs[0]], col_idx_by_low);
                let not_empty_dict_only = sels_ref.is_none()
                    && fast_int_dict_spec.is_some_and(|(_, _, sv)| {
                        bound_plan_is_single_not_empty_str_on_view(pred_ref, sv)
                    });

                let scan_tiles = |sc: &mut ShapeDV2Scatter| -> Result<()> {
                    let mut l1_preagg = Lane1DictPreAggMap::new();
                    let mut mask_buf = Vec::new();
                    let mut sel_buf = Vec::new();
                    let mut scratch0 = Vec::new();
                    let mut minute_caches: [Option<([u8; 16], i64)>; 2] = [None; 2];
                    let mut mw0 = FastMinuteWindow::new();
                    let mut mw1 = FastMinuteWindow::new();
                    let mut i0_buf = [0i64; 128];
                    let mut i1_buf = [0i64; 128];
                    let mut c_buf = [u32::MAX; 128];
                    let mut r_i0 = CachedI64BlockReader::new();
                    let mut r_i1 = CachedI64BlockReader::new();
                    let mut r_code = CachedDictCodeBlockReader::new();
                    let mut local_u64 = if v0_fits_i32 {
                        LocalPackedU64CountMap::with_capacity(4096, 131_072)
                    } else {
                        LocalPackedU64CountMap::with_capacity(64, 64)
                    };
                    let mut null_v0_counts: CtFastHashMap<u32, u64> =
                        HashMap::with_hasher(CtBuildHasher::default());
                    let mut str_cursors: Vec<CtTileStrCursor<'_>> = (0..views_ref.len())
                        .map(|_| CtTileStrCursor::new_empty())
                        .collect();
                    let mut i64_readers: Vec<CachedI64BlockReader> = (0..views_ref.len())
                        .map(|_| CachedI64BlockReader::new())
                        .collect();

                    loop {
                        if fb_ref.load(AtomicOrdering::Relaxed) {
                            return Ok(());
                        }
                        let t = next_t.fetch_add(1, AtomicOrdering::Relaxed);
                        if t >= tile_end {
                            break;
                        }
                        if v0_fits_i32
                            && let Some(((iv0, ext0, band0), None, sv)) = fast_int_dict_spec
                        {
                            let dict = views_ref[sv].dict_entries().unwrap();
                            let nbm0 = views_ref[iv0].null_bitmap();
                            if not_empty_dict_only {
                                if dict_tile_all_empty_or_null(&views_ref[sv], t, unique_empty_code)
                                {
                                    continue;
                                }
                                let start = t * CT_TILE_ROWS;
                                let len = (row_count - start).min(CT_TILE_ROWS);
                                let (r_lo, r_hi) = if let Some((w_lo, w_hi)) = pgm_row_window {
                                    (w_lo.max(start), w_hi.min(start + len))
                                } else {
                                    (start, start + len)
                                };
                                let mut row = r_lo;
                                while row < r_hi {
                                    let take = (r_hi - row).min(128);
                                    views_ref[sv]
                                        .unpack_dict_codes_range(row, take, &mut c_buf[..take]);
                                    let mut any_live = false;
                                    for &code in &c_buf[..take] {
                                        if dict_code_is_non_empty(
                                            code,
                                            has_any_empty,
                                            unique_empty_code,
                                            dict,
                                        ) {
                                            any_live = true;
                                            break;
                                        }
                                    }
                                    if !any_live {
                                        row += take;
                                        continue;
                                    }
                                    views_ref[iv0].unpack_i64_range(row, take, &mut i0_buf[..take]);
                                    if ext0 {
                                        mw0.transform_i64_slice(&mut i0_buf[..take], band0);
                                    }
                                    if let Some(bm) = nbm0 {
                                        for j in 0..take {
                                            let code = c_buf[j];
                                            if !dict_code_is_non_empty(
                                                code,
                                                has_any_empty,
                                                unique_empty_code,
                                                dict,
                                            ) {
                                                continue;
                                            }
                                            let r = row + j;
                                            if (bm[r >> 3] & (1u8 << (r & 7))) != 0 {
                                                *null_v0_counts.entry(code).or_insert(0) += 1;
                                            } else {
                                                let packed = ((i0_buf[j] as i32 as u32 as u64)
                                                    << 32)
                                                    | (code as u64);
                                                if !local_u64.try_inc(packed) {
                                                    if !flush_local_int32_dict_counts(
                                                        &mut local_u64,
                                                        &mut null_v0_counts,
                                                        dict,
                                                        dict_hashes_ref,
                                                        &mut sc.l1,
                                                        l1_ref,
                                                    ) {
                                                        fb_ref.store(true, AtomicOrdering::Relaxed);
                                                        return Ok(());
                                                    }
                                                    let _ = local_u64.try_inc(packed);
                                                }
                                            }
                                        }
                                    } else {
                                        for j in 0..take {
                                            let code = c_buf[j];
                                            if !dict_code_is_non_empty(
                                                code,
                                                has_any_empty,
                                                unique_empty_code,
                                                dict,
                                            ) {
                                                continue;
                                            }
                                            let packed = ((i0_buf[j] as i32 as u32 as u64) << 32)
                                                | (code as u64);
                                            if !local_u64.try_inc(packed) {
                                                if !flush_local_int32_dict_counts(
                                                    &mut local_u64,
                                                    &mut null_v0_counts,
                                                    dict,
                                                    dict_hashes_ref,
                                                    &mut sc.l1,
                                                    l1_ref,
                                                ) {
                                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                                    return Ok(());
                                                }
                                                let _ = local_u64.try_inc(packed);
                                            }
                                        }
                                    }
                                    row += take;
                                }
                                continue;
                            }
                            if dense_unfiltered {
                                let start = t * CT_TILE_ROWS;
                                let len = (row_count - start).min(CT_TILE_ROWS);
                                let (r_lo, r_hi) = if let Some((w_lo, w_hi)) = pgm_row_window {
                                    (w_lo.max(start), w_hi.min(start + len))
                                } else {
                                    (start, start + len)
                                };
                                let mut row = r_lo;
                                while row < r_hi {
                                    let take = (r_hi - row).min(128);
                                    views_ref[iv0].unpack_i64_range(row, take, &mut i0_buf[..take]);
                                    if ext0 {
                                        mw0.transform_i64_slice(&mut i0_buf[..take], band0);
                                    }
                                    views_ref[sv]
                                        .unpack_dict_codes_range(row, take, &mut c_buf[..take]);
                                    for j in 0..take {
                                        let r = row + j;
                                        let v0_null = nbm0.is_some_and(|bm| {
                                            (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                        });
                                        let v0 = if v0_null { 0 } else { i0_buf[j] };
                                        let code = c_buf[j];
                                        if has_any_empty
                                            && code != u32::MAX
                                            && (unique_empty_code == Some(code)
                                                || (unique_empty_code.is_none()
                                                    && dict[code as usize].is_empty()))
                                        {
                                            sc.push_empty_str(1, v0, 0, u8::from(v0_null), l0_ref);
                                            continue;
                                        }
                                        if let Some(f) = seg_l1_filter {
                                            if code == u32::MAX {
                                                if !f.allows_null_str() {
                                                    continue;
                                                }
                                            } else if !f.allows_non_empty_code(code) {
                                                continue;
                                            }
                                        }
                                        let pcode = if code == u32::MAX {
                                            LOCAL_PACKED_NULL_STR_CODE
                                        } else {
                                            code
                                        };
                                        if v0_null {
                                            *null_v0_counts.entry(pcode).or_insert(0) += 1;
                                        } else {
                                            let packed =
                                                ((v0 as i32 as u32 as u64) << 32) | (pcode as u64);
                                            if !local_u64.try_inc(packed) {
                                                if !flush_local_int32_dict_counts(
                                                    &mut local_u64,
                                                    &mut null_v0_counts,
                                                    dict,
                                                    dict_hashes_ref,
                                                    &mut sc.l1,
                                                    l1_ref,
                                                ) {
                                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                                    return Ok(());
                                                }
                                                let _ = local_u64.try_inc(packed);
                                            }
                                        }
                                    }
                                    row += take;
                                }
                                continue;
                            }
                            run_tile_rows_sels_or_window(
                                t,
                                CT_TILE_ROWS,
                                row_count,
                                pgm_row_window,
                                sels_ref,
                                pred_ref,
                                views_ref,
                                &mut mask_buf,
                                &mut sel_buf,
                                &mut str_cursors,
                                |row, _| {
                                    if fb_ref.load(AtomicOrdering::Relaxed) {
                                        return Ok(());
                                    }
                                    let (v0, v0_null) =
                                        match r_i0.get(&views_ref[iv0], row, row_count) {
                                            Some(v) => (
                                                if ext0 {
                                                    mw0.extract_band_scaled(v, band0)
                                                } else {
                                                    v
                                                },
                                                false,
                                            ),
                                            None => (0, true),
                                        };
                                    match r_code.get(&views_ref[sv], row, row_count) {
                                        Some(ci)
                                            if has_any_empty
                                                && (unique_empty_code == Some(ci as u32)
                                                    || (unique_empty_code.is_none()
                                                        && dict[ci].is_empty())) =>
                                        {
                                            sc.push_empty_str(1, v0, 0, u8::from(v0_null), l0_ref);
                                        }
                                        other => {
                                            let pcode = match other {
                                                Some(ci) => ci as u32,
                                                None => LOCAL_PACKED_NULL_STR_CODE,
                                            };
                                            if v0_null {
                                                *null_v0_counts.entry(pcode).or_insert(0) += 1;
                                            } else {
                                                let packed = ((v0 as i32 as u32 as u64) << 32)
                                                    | (pcode as u64);
                                                if !local_u64.try_inc(packed) {
                                                    if !flush_local_int32_dict_counts(
                                                        &mut local_u64,
                                                        &mut null_v0_counts,
                                                        dict,
                                                        dict_hashes_ref,
                                                        &mut sc.l1,
                                                        l1_ref,
                                                    ) {
                                                        fb_ref.store(true, AtomicOrdering::Relaxed);
                                                        return Ok(());
                                                    }
                                                    let _ = local_u64.try_inc(packed);
                                                }
                                            }
                                        }
                                    }
                                    Ok(())
                                },
                            )?;
                            continue;
                        }

                        if let Some(((iv0, ext0, band0), i1_spec, sv)) = fast_int_dict_spec {
                            let dict = views_ref[sv].dict_entries().unwrap();
                            if dense_unfiltered {
                                let start = t * CT_TILE_ROWS;
                                let len = (row_count - start).min(CT_TILE_ROWS);
                                let (r_lo, r_hi) = if let Some((w_lo, w_hi)) = pgm_row_window {
                                    (w_lo.max(start), w_hi.min(start + len))
                                } else {
                                    (start, start + len)
                                };
                                // Direct fused 128-row BP128 + DictStrFdbp null-free scanner (`Q16`/`Q18`)!
                                if !ext0
                                    && let Some(ec) = unique_empty_code
                                    && let CtBlockView::Int64Bp128(k0_bp) = &views_ref[iv0]
                                    && k0_bp.null_bm.is_none()
                                    && let CtBlockView::DictStrFdbp(d) = &views_ref[sv]
                                    && d.null_bm.is_none()
                                {
                                    let k1_bp_opt = match i1_spec {
                                        None => Some(None),
                                        Some((iv1, ext1, band1)) => match &views_ref[iv1] {
                                            CtBlockView::Int64Bp128(k1_bp)
                                                if k1_bp.null_bm.is_none() =>
                                            {
                                                let mmode =
                                                    ext1.then(|| band1.raw_bp128_mode(k1_bp.scale));
                                                Some(Some((k1_bp, mmode)))
                                            }
                                            _ => None,
                                        },
                                    };
                                    if let Some(k1_direct) = k1_bp_opt {
                                        if !scan_shape_d_bp128_fdbp_nullfree_tile(
                                            k0_bp,
                                            k1_direct,
                                            d,
                                            dict_hashes_ref,
                                            ec,
                                            n_ints,
                                            t,
                                            r_lo,
                                            r_hi,
                                            seg_l1_filter,
                                            sc,
                                            &mut l1_preagg,
                                            l0_ref,
                                            l1_ref,
                                        ) {
                                            fb_ref.store(true, AtomicOrdering::Relaxed);
                                            return Ok(());
                                        }
                                        continue;
                                    }
                                }

                                let nbm0 = views_ref[iv0].null_bitmap();
                                let nbm1 =
                                    i1_spec.and_then(|(iv1, _, _)| views_ref[iv1].null_bitmap());
                                let no_int_nulls = nbm0.is_none() && nbm1.is_none();
                                let mut row = r_lo;
                                while row < r_hi {
                                    let take = (r_hi - row).min(128);
                                    views_ref[iv0].unpack_i64_range(row, take, &mut i0_buf[..take]);
                                    if ext0 {
                                        mw0.transform_i64_slice(&mut i0_buf[..take], band0);
                                    }
                                    if let Some((iv1, ext1, band1)) = i1_spec {
                                        views_ref[iv1]
                                            .unpack_i64_range(row, take, &mut i1_buf[..take]);
                                        if ext1 {
                                            mw1.transform_i64_slice(&mut i1_buf[..take], band1);
                                        }
                                    }
                                    views_ref[sv]
                                        .unpack_dict_codes_range(row, take, &mut c_buf[..take]);
                                    if no_int_nulls {
                                        for j in 0..take {
                                            let v0 = i0_buf[j];
                                            let v1 = if i1_spec.is_some() { i1_buf[j] } else { 0 };
                                            let code = c_buf[j];
                                            if has_any_empty
                                                && code != u32::MAX
                                                && (unique_empty_code == Some(code)
                                                    || (unique_empty_code.is_none()
                                                        && dict[code as usize].is_empty()))
                                            {
                                                sc.push_empty_str(n_ints, v0, v1, 0, l0_ref);
                                                continue;
                                            }
                                            if let Some(f) = seg_l1_filter {
                                                if code == u32::MAX {
                                                    if !f.allows_null_str() {
                                                        continue;
                                                    }
                                                } else if !f.allows_non_empty_code(code) {
                                                    continue;
                                                }
                                            }
                                            let preagg_nulls = if code == u32::MAX {
                                                1u8 << 3
                                            } else {
                                                0u8
                                            };
                                            if !l1_preagg.try_inc(v0, v1, code, preagg_nulls) {
                                                if !l1_preagg.flush_for_seg(
                                                    n_ints,
                                                    dict,
                                                    dict_hashes_ref,
                                                    &mut sc.l1,
                                                    l1_ref,
                                                ) {
                                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                                    return Ok(());
                                                }
                                                let _ =
                                                    l1_preagg.try_inc(v0, v1, code, preagg_nulls);
                                            }
                                        }
                                    } else {
                                        for j in 0..take {
                                            let r = row + j;
                                            let mut int_nulls = 0u8;
                                            let v0 = if nbm0.is_some_and(|bm| {
                                                (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                            }) {
                                                int_nulls |= 1u8;
                                                0
                                            } else {
                                                i0_buf[j]
                                            };
                                            let v1 = if i1_spec.is_some() {
                                                if nbm1.is_some_and(|bm| {
                                                    (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                                }) {
                                                    int_nulls |= 2u8;
                                                    0
                                                } else {
                                                    i1_buf[j]
                                                }
                                            } else {
                                                0
                                            };
                                            let code = c_buf[j];
                                            if has_any_empty
                                                && code != u32::MAX
                                                && (unique_empty_code == Some(code)
                                                    || (unique_empty_code.is_none()
                                                        && dict[code as usize].is_empty()))
                                            {
                                                sc.push_empty_str(
                                                    n_ints, v0, v1, int_nulls, l0_ref,
                                                );
                                                continue;
                                            }
                                            if let Some(f) = seg_l1_filter {
                                                if code == u32::MAX {
                                                    if !f.allows_null_str() {
                                                        continue;
                                                    }
                                                } else if !f.allows_non_empty_code(code) {
                                                    continue;
                                                }
                                            }
                                            let preagg_nulls = if code == u32::MAX {
                                                int_nulls | (1u8 << 3)
                                            } else {
                                                int_nulls
                                            };
                                            if !l1_preagg.try_inc(v0, v1, code, preagg_nulls) {
                                                if !l1_preagg.flush_for_seg(
                                                    n_ints,
                                                    dict,
                                                    dict_hashes_ref,
                                                    &mut sc.l1,
                                                    l1_ref,
                                                ) {
                                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                                    return Ok(());
                                                }
                                                let _ =
                                                    l1_preagg.try_inc(v0, v1, code, preagg_nulls);
                                            }
                                        }
                                    }
                                    row += take;
                                }
                                continue;
                            }
                            run_tile_rows_sels_or_window(
                                t,
                                CT_TILE_ROWS,
                                row_count,
                                pgm_row_window,
                                sels_ref,
                                pred_ref,
                                views_ref,
                                &mut mask_buf,
                                &mut sel_buf,
                                &mut str_cursors,
                                |row, _| {
                                    if fb_ref.load(AtomicOrdering::Relaxed) {
                                        return Ok(());
                                    }
                                    let mut int_nulls = 0u8;
                                    let v0 = match r_i0.get(&views_ref[iv0], row, row_count) {
                                        Some(v) => {
                                            if ext0 {
                                                mw0.extract_band_scaled(v, band0)
                                            } else {
                                                v
                                            }
                                        }
                                        None => {
                                            int_nulls |= 1u8;
                                            0
                                        }
                                    };
                                    let v1 = match i1_spec {
                                        Some((iv1, ext1, band1)) => {
                                            match r_i1.get(&views_ref[iv1], row, row_count) {
                                                Some(v) => {
                                                    if ext1 {
                                                        mw1.extract_band_scaled(v, band1)
                                                    } else {
                                                        v
                                                    }
                                                }
                                                None => {
                                                    int_nulls |= 2u8;
                                                    0
                                                }
                                            }
                                        }
                                        None => 0,
                                    };
                                    match r_code.get(&views_ref[sv], row, row_count) {
                                        Some(ci)
                                            if has_any_empty
                                                && (unique_empty_code == Some(ci as u32)
                                                    || (unique_empty_code.is_none()
                                                        && dict[ci].is_empty())) =>
                                        {
                                            sc.push_empty_str(n_ints, v0, v1, int_nulls, l0_ref);
                                        }
                                        other => {
                                            let (code, preagg_nulls) = match other {
                                                Some(ci) => (ci as u32, int_nulls),
                                                None => (u32::MAX, int_nulls | (1u8 << 3)),
                                            };
                                            if !l1_preagg.try_inc(v0, v1, code, preagg_nulls) {
                                                if !l1_preagg.flush_for_seg(
                                                    n_ints,
                                                    dict,
                                                    dict_hashes_ref,
                                                    &mut sc.l1,
                                                    l1_ref,
                                                ) {
                                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                                    return Ok(());
                                                }
                                                let _ =
                                                    l1_preagg.try_inc(v0, v1, code, preagg_nulls);
                                            }
                                        }
                                    }
                                    Ok(())
                                },
                            )?;
                            continue;
                        }

                        if let Some(((iv0, ext0, band0), i1_spec, sv)) = fast_int_tiled_spec
                            && views_ref[sv].tile_rows() <= CT_TILE_ROWS
                        {
                            let start = t * CT_TILE_ROWS;
                            let len = (row_count - start).min(CT_TILE_ROWS);
                            let tile_end_row = start + len;
                            let is_tiled = matches!(views_ref[sv], CtBlockView::TiledZstdStr(_));
                            let sub_tr = if is_tiled {
                                views_ref[sv].tile_rows()
                            } else {
                                CT_TILE_ROWS
                            };
                            str_cursors[sv].reset_for_tile(&views_ref[sv], t, start);
                            let nbm0 = views_ref[iv0].null_bitmap();
                            let nbm1 =
                                i1_spec.and_then(|(iv1, _, _)| views_ref[iv1].null_bitmap());
                            let s_nbm = views_ref[sv].null_bitmap();
                            let no_nulls = nbm0.is_none() && nbm1.is_none() && s_nbm.is_none();
                            let mut sub_ok = true;
                            let mut sub_start = start;
                            while sub_start < tile_end_row {
                                let sub_end = (sub_start + sub_tr).min(tile_end_row);
                                let sub_len = sub_end - sub_start;
                                let data_opt = if is_tiled {
                                    str_cursors[sv]
                                        .decoded_tile_bytes_for_phys_tile(sub_start / sub_tr)?
                                } else {
                                    str_cursors[sv].decoded_tile_bytes()?
                                };
                                let Some(data) = data_opt else {
                                    sub_ok = false;
                                    break;
                                };
                                let mut pos = 0usize;
                                let mut rel = 0usize;
                                while rel < sub_len {
                                    let take = (sub_len - rel).min(128);
                                    let row = sub_start + rel;
                                    views_ref[iv0].unpack_i64_range(row, take, &mut i0_buf[..take]);
                                    if ext0 {
                                        mw0.transform_i64_slice(&mut i0_buf[..take], band0);
                                    }
                                    if let Some((iv1, ext1, band1)) = i1_spec {
                                        views_ref[iv1]
                                            .unpack_i64_range(row, take, &mut i1_buf[..take]);
                                        if ext1 {
                                            mw1.transform_i64_slice(&mut i1_buf[..take], band1);
                                        }
                                    }
                                    if no_nulls {
                                        for j in 0..take {
                                            if pos + 4 > data.len() {
                                                return Err(DbError::Corruption(
                                                    "truncated string length in Shape D v2 tiled pass"
                                                        .into(),
                                                ));
                                            }
                                            let slen = u32::from_le_bytes(
                                                data[pos..pos + 4].try_into().unwrap(),
                                            ) as usize;
                                            let str_start = pos + 4;
                                            let str_end = str_start
                                                .checked_add(slen)
                                                .filter(|&p| p <= data.len())
                                                .ok_or_else(|| {
                                                    DbError::Corruption(
                                                        "truncated string payload in Shape D v2 tiled pass"
                                                            .into(),
                                                    )
                                                })?;
                                            pos = str_end;
                                            let v0 = i0_buf[j];
                                            let v1 = if i1_spec.is_some() { i1_buf[j] } else { 0 };
                                            if slen == 0 {
                                                sc.push_empty_str(n_ints, v0, v1, 0, l0_ref);
                                                continue;
                                            }
                                            let s0 = &data[str_start..str_end];
                                            let h = FlatMultiIntStrCountMap::hash_key(
                                                [v0, v1, 0],
                                                n_ints,
                                                s0,
                                                &[],
                                                1,
                                                0,
                                            );
                                            if !sc.l1.push(
                                                h,
                                                s0,
                                                |off, sl| Lane1StrItem {
                                                    hash: h,
                                                    i0: v0,
                                                    i1: v1,
                                                    off,
                                                    len: sl,
                                                    nulls: 0,
                                                    count: 1,
                                                },
                                                l1_ref,
                                            ) {
                                                fb_ref.store(true, AtomicOrdering::Relaxed);
                                                return Ok(());
                                            }
                                        }
                                    } else {
                                        for j in 0..take {
                                            let r = row + j;
                                            let mut int_nulls = 0u8;
                                            let v0 = if nbm0.is_some_and(|bm| {
                                                (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                            }) {
                                                int_nulls |= 1u8;
                                                0
                                            } else {
                                                i0_buf[j]
                                            };
                                            let v1 = if i1_spec.is_some() {
                                                if nbm1.is_some_and(|bm| {
                                                    (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                                }) {
                                                    int_nulls |= 2u8;
                                                    0
                                                } else {
                                                    i1_buf[j]
                                                }
                                            } else {
                                                0
                                            };
                                            if s_nbm.is_some_and(|bm| {
                                                (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                            }) {
                                                let nulls = int_nulls | (1u8 << 3);
                                                let h = FlatMultiIntStrCountMap::hash_key(
                                                    [v0, v1, 0],
                                                    n_ints,
                                                    &[],
                                                    &[],
                                                    1,
                                                    nulls,
                                                );
                                                if !sc.l1.push(
                                                    h,
                                                    &[],
                                                    |off, sl| Lane1StrItem {
                                                        hash: h,
                                                        i0: v0,
                                                        i1: v1,
                                                        off,
                                                        len: sl,
                                                        nulls,
                                                        count: 1,
                                                    },
                                                    l1_ref,
                                                ) {
                                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                                    return Ok(());
                                                }
                                                continue;
                                            }
                                            if pos + 4 > data.len() {
                                                return Err(DbError::Corruption(
                                                    "truncated string length in Shape D v2 tiled pass"
                                                        .into(),
                                                ));
                                            }
                                            let slen = u32::from_le_bytes(
                                                data[pos..pos + 4].try_into().unwrap(),
                                            ) as usize;
                                            let str_start = pos + 4;
                                            let str_end = str_start
                                                .checked_add(slen)
                                                .filter(|&p| p <= data.len())
                                                .ok_or_else(|| {
                                                    DbError::Corruption(
                                                        "truncated string payload in Shape D v2 tiled pass"
                                                            .into(),
                                                    )
                                                })?;
                                            pos = str_end;
                                            if slen == 0 {
                                                sc.push_empty_str(
                                                    n_ints, v0, v1, int_nulls, l0_ref,
                                                );
                                                continue;
                                            }
                                            let s0 = &data[str_start..str_end];
                                            let h = FlatMultiIntStrCountMap::hash_key(
                                                [v0, v1, 0],
                                                n_ints,
                                                s0,
                                                &[],
                                                1,
                                                int_nulls,
                                            );
                                            if !sc.l1.push(
                                                h,
                                                s0,
                                                |off, sl| Lane1StrItem {
                                                    hash: h,
                                                    i0: v0,
                                                    i1: v1,
                                                    off,
                                                    len: sl,
                                                    nulls: int_nulls,
                                                    count: 1,
                                                },
                                                l1_ref,
                                            ) {
                                                fb_ref.store(true, AtomicOrdering::Relaxed);
                                                return Ok(());
                                            }
                                        }
                                    }
                                    rel += take;
                                }
                                sub_start = sub_end;
                            }
                            if sub_ok {
                                continue;
                            }
                        }

                        run_tile_rows_sels_or_window(
                            t,
                            CT_TILE_ROWS,
                            row_count,
                            pgm_row_window,
                            sels_ref,
                            pred_ref,
                            views_ref,
                            &mut mask_buf,
                            &mut sel_buf,
                            &mut str_cursors,
                            |row, curs| {
                                if fb_ref.load(AtomicOrdering::Relaxed) {
                                    return Ok(());
                                }
                                let mut ints = [0i64; 2];
                                let mut int_nulls = 0u8;
                                for (slot, &gi) in iidxs_ref.iter().enumerate() {
                                    match eval_any_bound_int_key_at_cached(
                                        &bkeys_ref[gi],
                                        views_ref,
                                        curs,
                                        &mut i64_readers,
                                        row,
                                        row_count,
                                        &mut minute_caches[slot],
                                    )? {
                                        Some(v) => ints[slot] = v,
                                        None => int_nulls |= 1u8 << slot,
                                    }
                                }
                                match eval_bound_str_key_at_cached(
                                    &bkeys_ref[s0_bk_idx],
                                    views_ref,
                                    curs,
                                    &mut i64_readers,
                                    row,
                                    row_count,
                                    &mut scratch0,
                                )? {
                                    Some([]) => {
                                        sc.push_empty_str(
                                            n_ints, ints[0], ints[1], int_nulls, l0_ref,
                                        );
                                    }
                                    other => {
                                        let (s0, nulls) = match other {
                                            Some(b) => (b, int_nulls),
                                            None => (&[][..], int_nulls | (1u8 << 3)),
                                        };
                                        let h = FlatMultiIntStrCountMap::hash_key(
                                            [ints[0], ints[1], 0],
                                            n_ints,
                                            s0,
                                            &[],
                                            1,
                                            nulls,
                                        );
                                        if !sc.l1.push(
                                            h,
                                            s0,
                                            |off, len| Lane1StrItem {
                                                hash: h,
                                                i0: ints[0],
                                                i1: ints[1],
                                                off,
                                                len,
                                                nulls,
                                                count: 1,
                                            },
                                            l1_ref,
                                        ) {
                                            fb_ref.store(true, AtomicOrdering::Relaxed);
                                        }
                                    }
                                }
                                Ok(())
                            },
                        )?;
                    }
                    if let Some((_, _, sv)) = fast_int_dict_spec {
                        if v0_fits_i32 && (!local_u64.is_empty() || !null_v0_counts.is_empty()) {
                            let dict = views_ref[sv].dict_entries().unwrap();
                            if !flush_local_int32_dict_counts(
                                &mut local_u64,
                                &mut null_v0_counts,
                                dict,
                                dict_hashes_ref,
                                &mut sc.l1,
                                l1_ref,
                            ) {
                                fb_ref.store(true, AtomicOrdering::Relaxed);
                                return Ok(());
                            }
                        }
                        if l1_preagg.len > 0 {
                            let dict = views_ref[sv].dict_entries().unwrap();
                            if !l1_preagg.flush_for_seg(
                                n_ints,
                                dict,
                                dict_hashes_ref,
                                &mut sc.l1,
                                l1_ref,
                            ) {
                                fb_ref.store(true, AtomicOrdering::Relaxed);
                                return Ok(());
                            }
                        }
                    }
                    Ok(())
                };

                if tile_workers >= 2 {
                    let _ = run_ct_workers(tile_workers, |tw_id| {
                        let mut t_sc =
                            ShapeDV2Scatter::new(n_ints, k1_fits_i32, lane0_parts, lane1_parts);
                        scan_tiles(&mut t_sc)?;
                        t_sc.flush_all(
                            wid.wrapping_mul(13).wrapping_add(tw_id),
                            l0_ref,
                            l0_null_ref,
                            l1_ref,
                        );
                        Ok(())
                    })?;
                } else {
                    scan_tiles(&mut w_scatter)?;
                }
            }
            w_scatter.flush_all(wid, l0_ref, l0_null_ref, l1_ref);
            if local_sk > 0 {
                pgm_ref.fetch_add(local_sk, AtomicOrdering::Relaxed);
            }
            Ok(())
        })?;
    }

    if fallback.load(AtomicOrdering::Relaxed) {
        return Ok(None);
    }

    let total_sk = pgm_skipped.load(AtomicOrdering::Relaxed);
    let Some(radix) = radix_cell.get() else {
        return Ok(Some((Vec::new(), total_sk)));
    };
    let l0_ref = &radix.l0;
    let l1_ref = &radix.l1_chunks;
    type OwnedEntry = ([i64; 3], Option<Vec<u8>>, Option<Vec<u8>>, u8, u64);

    let topk_spec = top_k.filter(|tk| {
        tk.limit >= 1
            && tk.limit <= 65_536
            && !tk.order_by.is_empty()
            && tk.order_by.iter().all(|ok| {
                if ok.is_group_key {
                    ok.index < key_order.len()
                } else {
                    ok.index == 0
                }
            })
    });

    if let Some(tk) = topk_spec {
        let k_lim = tk.limit;
        let order_by = &tk.order_by;
        let fast_count_ord = !order_by[0].is_group_key;
        let fast_count_desc = order_by[0].desc;
        let single_ord_key = order_by.len() == 1;
        let enable_desc_sketch = fast_count_ord && fast_count_desc;
        let sketch_min_items = topk_sketch_min_items();
        let global_kth_lb = AtomicU64::new(0);
        let global_kth_lb_ref = &global_kth_lb;

        let cmp_owned = |a: &OwnedEntry, b: &OwnedEntry| {
            cmp_multi_int_str_topk(
                a.0,
                a.1.as_deref(),
                a.2.as_deref(),
                a.3,
                a.4,
                b.0,
                b.1.as_deref(),
                b.2.as_deref(),
                b.3,
                b.4,
                key_order,
                order_by,
            )
        };

        let publish_worker_lb = |w_top: &mut Vec<OwnedEntry>| {
            if !enable_desc_sketch || w_top.len() < k_lim {
                return;
            }
            if k_lim <= 128 {
                global_kth_lb_ref.fetch_max(w_top[k_lim - 1].4, AtomicOrdering::Relaxed);
            } else if w_top.len() >= k_lim.saturating_mul(2)
                || global_kth_lb_ref.load(AtomicOrdering::Relaxed) < 255
            {
                w_top.select_nth_unstable_by(k_lim - 1, &cmp_owned);
                w_top.truncate(k_lim);
                global_kth_lb_ref.fetch_max(w_top[k_lim - 1].4, AtomicOrdering::Relaxed);
            }
        };

        // Pass 2A: Lock-Free Lane 0 (`s == ""`) Top-K with exact 8-bit saturating heavy-hitter sketch!
        let p2_l0_workers = ct_worker_count().min(lane0_parts).max(1);
        let mut l0_seed_tops: Vec<OwnedEntry> = Vec::new();
        let start_p0 = if enable_desc_sketch
            && lane0_parts >= 32
            && let Lane0PartStore::CompactPair(dst) = l0_ref
        {
            let seed_parts = 16usize.min(lane0_parts);
            let sw = ct_worker_count().min(seed_parts).max(1);
            let seed_outs: Vec<Vec<OwnedEntry>> = run_ct_workers(sw, |tid| {
                let mut map = FlatCompactPairCountMap::with_capacity(4096);
                let mut w_top: Vec<OwnedEntry> =
                    Vec::with_capacity(k_lim.min(1024).saturating_mul(2));
                let mut p = tid;
                while p < seed_parts {
                    ct_query_check()?;
                    let chunks = dst.take_part(p);
                    if !chunks.is_empty() {
                        let part_items: usize = chunks.iter().map(Vec::len).sum();
                        map.reset_for_est(part_items.min(131_072));
                        for chunk in chunks {
                            for r in chunk {
                                map.add_row(r);
                            }
                        }
                        for s in map.iter() {
                            push_topk_auto(
                                &mut w_top,
                                k_lim,
                                (
                                    [s.k0, s.k1 as i64, 0],
                                    Some(Vec::new()),
                                    None,
                                    s.nulls as u8,
                                    s.count,
                                ),
                                &cmp_owned,
                            );
                        }
                    }
                    p += sw;
                }
                Ok(finish_topk_vec(w_top, k_lim, &cmp_owned))
            })?;
            for wt in seed_outs {
                l0_seed_tops.extend(wt);
            }
            l0_seed_tops = finish_topk_vec(l0_seed_tops, k_lim, &cmp_owned);
            if l0_seed_tops.len() == k_lim {
                global_kth_lb.fetch_max(l0_seed_tops[k_lim - 1].4, AtomicOrdering::Relaxed);
            }
            seed_parts
        } else {
            0usize
        };
        let next_p0 = AtomicUsize::new(start_p0);
        let next_p0_ref = &next_p0;
        let l0_worker_tops: Vec<Vec<OwnedEntry>> = run_ct_workers(p2_l0_workers, |_| {
            let mut w_top: Vec<OwnedEntry> = Vec::with_capacity(k_lim.min(1024));
            let mut sketch = TopKCountSketch::new();
            let mut seen_rows = 0u64;
            let mut seen_groups = 0u64;
            match l0_ref {
                Lane0PartStore::Single(dst) => {
                    let mut map = FlatIntCountMap::with_capacity(2048);
                    loop {
                        let p = next_p0_ref.fetch_add(1, AtomicOrdering::Relaxed);
                        if p >= lane0_parts {
                            break;
                        }
                        ct_query_check()?;
                        let chunks = dst.take_part(p);
                        if chunks.is_empty() {
                            continue;
                        }
                        let part_items: usize = chunks.iter().map(Vec::len).sum();
                        let lb = if enable_desc_sketch {
                            global_kth_lb_ref.load(AtomicOrdering::Relaxed)
                        } else {
                            0
                        };
                        let thresh_u8 = lb.min(255) as u8;
                        if enable_desc_sketch && thresh_u8 >= 2 && part_items >= sketch_min_items {
                            #[cfg(test)]
                            TEST_TOPK_SKETCH_PART_HITS.fetch_add(1, AtomicOrdering::Relaxed);
                            sketch.reset_for_part(part_items);
                            let mut any_cand = false;
                            for chunk in &chunks {
                                for r in chunk {
                                    let h = ct_mul_hash_u64(r.k0 as u64);
                                    if sketch.add_u64(h, r.count) >= thresh_u8 {
                                        any_cand = true;
                                    }
                                }
                            }
                            if !any_cand {
                                #[cfg(test)]
                                TEST_TOPK_SKETCH_PART_SKIPS.fetch_add(1, AtomicOrdering::Relaxed);
                                continue;
                            }
                            map.reset_for_est(64);
                            for chunk in chunks {
                                for r in chunk {
                                    let h = ct_mul_hash_u64(r.k0 as u64);
                                    if sketch.may_qualify(h, thresh_u8) {
                                        map.add(r.k0, r.count);
                                    }
                                }
                            }
                        } else {
                            map.reset_for_est(adaptive_part_est(part_items, seen_rows, seen_groups));
                            for chunk in chunks {
                                for r in chunk {
                                    map.add(r.k0, r.count);
                                }
                            }
                            seen_rows = seen_rows.saturating_add(part_items as u64);
                            seen_groups = seen_groups.saturating_add(map.len as u64);
                        }
                        let glb = if enable_desc_sketch {
                            global_kth_lb_ref.load(AtomicOrdering::Relaxed)
                        } else {
                            0
                        };
                        for (k0, cnt) in map.iter() {
                            if enable_desc_sketch && cnt < glb {
                                continue;
                            }
                            if fast_count_ord
                                && k_lim <= 128
                                && w_top.len() == k_lim
                                && can_skip_count_topk(
                                    cnt,
                                    w_top[k_lim - 1].4,
                                    fast_count_desc,
                                    single_ord_key,
                                )
                            {
                                continue;
                            }
                            push_topk_auto(
                                &mut w_top,
                                k_lim,
                                ([k0, 0, 0], Some(Vec::new()), None, 0u8, cnt),
                                &cmp_owned,
                            );
                        }
                        publish_worker_lb(&mut w_top);
                    }
                }
                Lane0PartStore::CompactPair(dst) => {
                    let mut map = FlatCompactPairCountMap::with_capacity(2048);
                    loop {
                        let p = next_p0_ref.fetch_add(1, AtomicOrdering::Relaxed);
                        if p >= lane0_parts {
                            break;
                        }
                        ct_query_check()?;
                        let chunks = dst.take_part(p);
                        if chunks.is_empty() {
                            continue;
                        }
                        let part_items: usize = chunks.iter().map(Vec::len).sum();
                        let lb = if enable_desc_sketch {
                            global_kth_lb_ref.load(AtomicOrdering::Relaxed)
                        } else {
                            0
                        };
                        let thresh_u8 = lb.min(255) as u8;
                        if enable_desc_sketch && thresh_u8 >= 2 && part_items >= sketch_min_items {
                            #[cfg(test)]
                            TEST_TOPK_SKETCH_PART_HITS.fetch_add(1, AtomicOrdering::Relaxed);
                            sketch.reset_for_part(part_items);
                            let mut any_cand = false;
                            for chunk in &chunks {
                                for r in chunk {
                                    let h = FlatCompactPairCountMap::hash_row(*r);
                                    if sketch.add_u32(h, r.count()) >= thresh_u8 {
                                        any_cand = true;
                                    }
                                }
                            }
                            if !any_cand {
                                #[cfg(test)]
                                TEST_TOPK_SKETCH_PART_SKIPS.fetch_add(1, AtomicOrdering::Relaxed);
                                continue;
                            }
                            map.reset_for_est(64);
                            for chunk in chunks {
                                for r in chunk {
                                    let h = FlatCompactPairCountMap::hash_row(r);
                                    if sketch.may_qualify(h, thresh_u8) {
                                        map.add_row_with_hash(r, h);
                                    }
                                }
                            }
                        } else {
                            map.reset_for_est(adaptive_part_est(part_items, seen_rows, seen_groups));
                            for chunk in chunks {
                                for r in chunk {
                                    map.add_row(r);
                                }
                            }
                            seen_rows = seen_rows.saturating_add(part_items as u64);
                            seen_groups = seen_groups.saturating_add(map.len as u64);
                        }
                        let glb = if enable_desc_sketch {
                            global_kth_lb_ref.load(AtomicOrdering::Relaxed)
                        } else {
                            0
                        };
                        for s in map.iter() {
                            if enable_desc_sketch && s.count < glb {
                                continue;
                            }
                            if fast_count_ord
                                && k_lim <= 128
                                && w_top.len() == k_lim
                                && can_skip_count_topk(
                                    s.count,
                                    w_top[k_lim - 1].4,
                                    fast_count_desc,
                                    single_ord_key,
                                )
                            {
                                continue;
                            }
                            push_topk_auto(
                                &mut w_top,
                                k_lim,
                                (
                                    [s.k0, s.k1 as i64, 0],
                                    Some(Vec::new()),
                                    None,
                                    s.nulls as u8,
                                    s.count,
                                ),
                                &cmp_owned,
                            );
                        }
                        publish_worker_lb(&mut w_top);
                    }
                }
                Lane0PartStore::WidePair(dst) => {
                    let mut map = FlatWidePairCountMap::with_capacity(2048);
                    loop {
                        let p = next_p0_ref.fetch_add(1, AtomicOrdering::Relaxed);
                        if p >= lane0_parts {
                            break;
                        }
                        ct_query_check()?;
                        let chunks = dst.take_part(p);
                        if chunks.is_empty() {
                            continue;
                        }
                        let part_items: usize = chunks.iter().map(Vec::len).sum();
                        let lb = if enable_desc_sketch {
                            global_kth_lb_ref.load(AtomicOrdering::Relaxed)
                        } else {
                            0
                        };
                        let thresh_u8 = lb.min(255) as u8;
                        if enable_desc_sketch && thresh_u8 >= 2 && part_items >= sketch_min_items {
                            #[cfg(test)]
                            TEST_TOPK_SKETCH_PART_HITS.fetch_add(1, AtomicOrdering::Relaxed);
                            sketch.reset_for_part(part_items);
                            let mut any_cand = false;
                            for chunk in &chunks {
                                for r in chunk {
                                    let h = FlatPairArenaMap::hash_pk(r.pk);
                                    if sketch.add_u64(h, r.count) >= thresh_u8 {
                                        any_cand = true;
                                    }
                                }
                            }
                            if !any_cand {
                                #[cfg(test)]
                                TEST_TOPK_SKETCH_PART_SKIPS.fetch_add(1, AtomicOrdering::Relaxed);
                                continue;
                            }
                            map.reset_for_est(64);
                            for chunk in chunks {
                                for r in chunk {
                                    let h = FlatPairArenaMap::hash_pk(r.pk);
                                    if sketch.may_qualify(h, thresh_u8) {
                                        map.add_weighted_with_hash(r.pk, r.count, h);
                                    }
                                }
                            }
                        } else {
                            map.reset_for_est(adaptive_part_est(part_items, seen_rows, seen_groups));
                            for chunk in chunks {
                                for r in chunk {
                                    map.add_weighted(r.pk, r.count);
                                }
                            }
                            seen_rows = seen_rows.saturating_add(part_items as u64);
                            seen_groups = seen_groups.saturating_add(map.len as u64);
                        }
                        let glb = if enable_desc_sketch {
                            global_kth_lb_ref.load(AtomicOrdering::Relaxed)
                        } else {
                            0
                        };
                        for (pk, cnt) in map.iter() {
                            if enable_desc_sketch && cnt < glb {
                                continue;
                            }
                            if fast_count_ord
                                && k_lim <= 128
                                && w_top.len() == k_lim
                                && can_skip_count_topk(
                                    cnt,
                                    w_top[k_lim - 1].4,
                                    fast_count_desc,
                                    single_ord_key,
                                )
                            {
                                continue;
                            }
                            push_topk_auto(
                                &mut w_top,
                                k_lim,
                                ([pk.k0, pk.k1, 0], Some(Vec::new()), None, pk.nulls, cnt),
                                &cmp_owned,
                            );
                        }
                        publish_worker_lb(&mut w_top);
                    }
                }
            }
            Ok(finish_topk_vec(w_top, k_lim, &cmp_owned))
        })?;

        // Merge Lane-0 worker Top-K BEFORE Pass 2B so `global_kth_lb` starts at the EXACT global
        // Lane-0 K-th threshold right from Partition 0 of Lane 1 (disjoint key spaces!).
        let mut l0_merged: Vec<OwnedEntry> = Vec::with_capacity(
            l0_seed_tops.len() + l0_worker_tops.iter().map(Vec::len).sum::<usize>() + 1,
        );
        l0_merged.extend(l0_seed_tops);
        for wt in l0_worker_tops {
            l0_merged.extend(wt);
        }
        if n_ints == 1 {
            let null_k0 = l0_null_k0_cnt.load(AtomicOrdering::Relaxed);
            if null_k0 > 0 {
                l0_merged.push(([0, 0, 0], Some(Vec::new()), None, 1u8, null_k0));
            }
        }
        let l0_merged = finish_topk_vec(l0_merged, k_lim, &cmp_owned);
        if enable_desc_sketch && l0_merged.len() == k_lim {
            global_kth_lb.fetch_max(l0_merged[k_lim - 1].4, AtomicOrdering::Relaxed);
        }

        // Phase 2 of Two-Phase Lane-0-Exact-First (`Q16`/`Q18`!):
        // Using exact global `B_K_exact` from Pass 2A, check `dict_counts >= ceil(B_K_exact / S)`
        // across all `S` headers (~1.5 ms) and either skip Lane 1 completely or scan ONLY heavy codes!
        let mut skip_pass2b = false;
        if let Some(ref ctx) = two_phase_ctx {
            let b_k_exact = if l0_merged.len() == k_lim {
                l0_merged[k_lim - 1].4
            } else {
                0
            };
            match build_phase2_lane1_plan_from_exact_bk(ctx, b_k_exact, l0_merged.len() == k_lim)? {
                Phase2Lane1Plan::SkipCompletely => {
                    skip_pass2b = true;
                }
                Phase2Lane1Plan::Filtered(filters) => {
                    if !scan_shape_d_lane1_only_for_phase2(
                        active_segs,
                        schema,
                        ctx,
                        Some(&filters),
                        n_ints,
                        lane1_parts,
                        l1_ref,
                        key_ring,
                        block_cache,
                    )? {
                        return Ok(None);
                    }
                }
                Phase2Lane1Plan::Unfiltered => {
                    if !scan_shape_d_lane1_only_for_phase2(
                        active_segs,
                        schema,
                        ctx,
                        None,
                        n_ints,
                        lane1_parts,
                        l1_ref,
                        key_ring,
                        block_cache,
                    )? {
                        return Ok(None);
                    }
                }
            }
        }

        // Pass 2B: Lock-Free Lane 1 (`s != ""`) Top-K with exact 8-bit saturating sketch!
        // Pass 2.1 reads ONLY `item.hash` & `item.count` (ZERO touches to `chunk.bytes`!).
        let p2_l1_workers = ct_worker_count().min(lane1_parts).max(1);
        let next_p1 = AtomicUsize::new(0);
        let next_p1_ref = &next_p1;
        let l1_ov = AtomicBool::new(false);
        let l1_ov_ref = &l1_ov;
        let l1_worker_tops: Vec<Vec<OwnedEntry>> = if skip_pass2b {
            Vec::new()
        } else {
            run_ct_workers(p2_l1_workers, |_| {
            let mut map = FlatMultiIntStrCountMap::with_capacity(1024, 16_384, n_ints, 1);
            let mut sketch = TopKCountSketch::new();
            let mut seen_rows = 0u64;
            let mut seen_groups = 0u64;
            let mut w_top: Vec<OwnedEntry> = Vec::with_capacity(k_lim.min(1024));
            loop {
                if l1_ov_ref.load(AtomicOrdering::Relaxed) {
                    return Ok(Vec::new());
                }
                let p = next_p1_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if p >= lane1_parts {
                    break;
                }
                ct_query_check()?;
                let chunks = l1_ref.take_part(p);
                if chunks.is_empty() {
                    continue;
                }
                let part_items: usize = chunks.iter().map(|c| c.items.len()).sum();
                let lb = if enable_desc_sketch {
                    global_kth_lb_ref.load(AtomicOrdering::Relaxed)
                } else {
                    0
                };
                let thresh_u8 = lb.min(255) as u8;
                if enable_desc_sketch && thresh_u8 >= 2 && part_items >= sketch_min_items {
                    #[cfg(test)]
                    TEST_TOPK_SKETCH_PART_HITS.fetch_add(1, AtomicOrdering::Relaxed);
                    sketch.reset_for_part(part_items);
                    let mut any_cand = false;
                    for chunk in &chunks {
                        for item in &chunk.items {
                            if sketch.add_u64(item.hash, item.count) >= thresh_u8 {
                                any_cand = true;
                            }
                        }
                    }
                    if !any_cand {
                        #[cfg(test)]
                        TEST_TOPK_SKETCH_PART_SKIPS.fetch_add(1, AtomicOrdering::Relaxed);
                        continue;
                    }
                    map.reset_for_est(64, 2_048);
                    for chunk in chunks {
                        let bytes = chunk.bytes;
                        for item in chunk.items {
                            if !sketch.may_qualify(item.hash, thresh_u8) {
                                continue;
                            }
                            let s0 = if (item.nulls & (1 << 3)) != 0 || item.len == 0 {
                                &[][..]
                            } else {
                                let st = item.off as usize;
                                &bytes[st..st + item.len as usize]
                            };
                            if !map.try_add_key(
                                [item.i0, item.i1, 0],
                                s0,
                                &[],
                                item.nulls,
                                item.hash,
                                item.count,
                            ) {
                                l1_ov_ref.store(true, AtomicOrdering::Relaxed);
                                return Ok(Vec::new());
                            }
                        }
                    }
                } else {
                    let part_bytes: usize = chunks.iter().map(|c| c.bytes.len()).sum();
                    let est_groups = adaptive_part_est(part_items, seen_rows, seen_groups);
                    let est_bytes = if seen_rows == 0 {
                        part_bytes
                    } else {
                        ((part_bytes as u128).saturating_mul(est_groups as u128)
                            / (part_items.max(1) as u128)) as usize
                    };
                    map.reset_for_est(est_groups, est_bytes);
                    for chunk in chunks {
                        let bytes = chunk.bytes;
                        for item in chunk.items {
                            let s0 = if (item.nulls & (1 << 3)) != 0 || item.len == 0 {
                                &[][..]
                            } else {
                                let st = item.off as usize;
                                &bytes[st..st + item.len as usize]
                            };
                            if !map.try_add_key(
                                [item.i0, item.i1, 0],
                                s0,
                                &[],
                                item.nulls,
                                item.hash,
                                item.count,
                            ) {
                                l1_ov_ref.store(true, AtomicOrdering::Relaxed);
                                return Ok(Vec::new());
                            }
                        }
                    }
                    seen_rows = seen_rows.saturating_add(part_items as u64);
                    seen_groups = seen_groups.saturating_add(map.len as u64);
                }

                let glb = if enable_desc_sketch {
                    global_kth_lb_ref.load(AtomicOrdering::Relaxed)
                } else {
                    0
                };
                let mut p_top: Vec<usize> = Vec::with_capacity(k_lim.min(1024));
                let cmp_slot = |&a_idx: &usize, &b_idx: &usize| {
                    let sa = &map.slots[a_idx];
                    let sb = &map.slots[b_idx];
                    cmp_multi_int_str_topk(
                        sa.ints,
                        map.s0_slice(sa),
                        None,
                        sa.nulls,
                        sa.count,
                        sb.ints,
                        map.s0_slice(sb),
                        None,
                        sb.nulls,
                        sb.count,
                        key_order,
                        order_by,
                    )
                };
                for (si, slot) in map.slots.iter().enumerate() {
                    if slot.hash == 0 {
                        continue;
                    }
                    if enable_desc_sketch && slot.count < glb {
                        continue;
                    }
                    if fast_count_ord
                        && k_lim <= 128
                        && ((w_top.len() == k_lim
                            && can_skip_count_topk(
                                slot.count,
                                w_top[k_lim - 1].4,
                                fast_count_desc,
                                single_ord_key,
                            ))
                            || (p_top.len() == k_lim
                                && can_skip_count_topk(
                                    slot.count,
                                    map.slots[p_top[k_lim - 1]].count,
                                    fast_count_desc,
                                    single_ord_key,
                                )))
                    {
                        continue;
                    }
                    push_topk_auto(&mut p_top, k_lim, si, &cmp_slot);
                }
                let p_top = finish_topk_vec(p_top, k_lim, &cmp_slot);
                for si in p_top {
                    let s = &map.slots[si];
                    if fast_count_ord
                        && k_lim <= 128
                        && w_top.len() == k_lim
                        && can_skip_count_topk(
                            s.count,
                            w_top[k_lim - 1].4,
                            fast_count_desc,
                            single_ord_key,
                        )
                    {
                        continue;
                    }
                    push_topk_auto(
                        &mut w_top,
                        k_lim,
                        (
                            s.ints,
                            map.s0_slice(s).map(<[u8]>::to_vec),
                            None,
                            s.nulls,
                            s.count,
                        ),
                        &cmp_owned,
                    );
                }
                publish_worker_lb(&mut w_top);
            }
            Ok(finish_topk_vec(w_top, k_lim, &cmp_owned))
        })?
        };
        if l1_ov.load(AtomicOrdering::Relaxed) {
            return Ok(None);
        }

        let mut merged_top: Vec<OwnedEntry> = Vec::with_capacity(
            l0_merged.len() + l1_worker_tops.iter().map(Vec::len).sum::<usize>(),
        );
        merged_top.extend(l0_merged);
        for wt in l1_worker_tops {
            merged_top.extend(wt);
        }
        let merged_top = finish_topk_vec(merged_top, k_lim, &cmp_owned);
        let rows = merged_top
            .into_iter()
            .map(|(ints, s0, s1, nulls, cnt)| {
                (
                    multi_int_str_to_json_key(ints, s0.as_deref(), s1.as_deref(), nulls, key_order),
                    vec![JsonValue::Int(cnt as i64)],
                )
            })
            .collect();
        note_ct_sota_fast_path_hit();
        return Ok(Some((rows, total_sk)));
    }

    // Full output OR unordered LIMIT across disjoint Lane 0 + Lane 1.
    let unordered_lim =
        top_k.and_then(|tk| (tk.order_by.is_empty() && tk.limit >= 1).then_some(tk.limit));
    let emitted = AtomicUsize::new(0);
    let emitted_ref = &emitted;

    let p2_l0_workers = ct_worker_count().min(lane0_parts).max(1);
    let next_p0 = AtomicUsize::new(0);
    let next_p0_ref = &next_p0;
    let l0_rows: Vec<Vec<(Vec<JsonValue>, Vec<JsonValue>)>> =
        run_ct_workers(p2_l0_workers, |_| {
            let mut w_rows = Vec::new();
            let mut seen_rows = 0u64;
            let mut seen_groups = 0u64;
            match l0_ref {
                Lane0PartStore::Single(dst) => {
                    let mut map = FlatIntCountMap::with_capacity(2048);
                    loop {
                        if let Some(lim) = unordered_lim
                            && emitted_ref.load(AtomicOrdering::Relaxed) >= lim
                        {
                            break;
                        }
                        let p = next_p0_ref.fetch_add(1, AtomicOrdering::Relaxed);
                        if p >= lane0_parts {
                            break;
                        }
                        ct_query_check()?;
                        let chunks = dst.take_part(p);
                        if chunks.is_empty() {
                            continue;
                        }
                        let part_items: usize = chunks.iter().map(Vec::len).sum();
                        map.reset_for_est(adaptive_part_est(part_items, seen_rows, seen_groups));
                        for chunk in chunks {
                            for r in chunk {
                                map.add(r.k0, r.count);
                            }
                        }
                        seen_rows = seen_rows.saturating_add(part_items as u64);
                        seen_groups = seen_groups.saturating_add(map.len as u64);
                        for (k0, cnt) in map.iter() {
                            if let Some(lim) = unordered_lim
                                && emitted_ref.fetch_add(1, AtomicOrdering::Relaxed) >= lim
                            {
                                break;
                            }
                            w_rows.push((
                                multi_int_str_to_json_key(
                                    [k0, 0, 0],
                                    Some(b""),
                                    None,
                                    0,
                                    key_order,
                                ),
                                vec![JsonValue::Int(cnt as i64)],
                            ));
                        }
                    }
                }
                Lane0PartStore::CompactPair(dst) => {
                    let mut map = FlatCompactPairCountMap::with_capacity(2048);
                    loop {
                        if let Some(lim) = unordered_lim
                            && emitted_ref.load(AtomicOrdering::Relaxed) >= lim
                        {
                            break;
                        }
                        let p = next_p0_ref.fetch_add(1, AtomicOrdering::Relaxed);
                        if p >= lane0_parts {
                            break;
                        }
                        ct_query_check()?;
                        let chunks = dst.take_part(p);
                        if chunks.is_empty() {
                            continue;
                        }
                        let part_items: usize = chunks.iter().map(Vec::len).sum();
                        map.reset_for_est(adaptive_part_est(part_items, seen_rows, seen_groups));
                        for chunk in chunks {
                            for r in chunk {
                                map.add_row(r);
                            }
                        }
                        seen_rows = seen_rows.saturating_add(part_items as u64);
                        seen_groups = seen_groups.saturating_add(map.len as u64);
                        for s in map.iter() {
                            if let Some(lim) = unordered_lim
                                && emitted_ref.fetch_add(1, AtomicOrdering::Relaxed) >= lim
                            {
                                break;
                            }
                            w_rows.push((
                                multi_int_str_to_json_key(
                                    [s.k0, s.k1 as i64, 0],
                                    Some(b""),
                                    None,
                                    s.nulls as u8,
                                    key_order,
                                ),
                                vec![JsonValue::Int(s.count as i64)],
                            ));
                        }
                    }
                }
                Lane0PartStore::WidePair(dst) => {
                    let mut map = FlatWidePairCountMap::with_capacity(2048);
                    loop {
                        if let Some(lim) = unordered_lim
                            && emitted_ref.load(AtomicOrdering::Relaxed) >= lim
                        {
                            break;
                        }
                        let p = next_p0_ref.fetch_add(1, AtomicOrdering::Relaxed);
                        if p >= lane0_parts {
                            break;
                        }
                        ct_query_check()?;
                        let chunks = dst.take_part(p);
                        if chunks.is_empty() {
                            continue;
                        }
                        let part_items: usize = chunks.iter().map(Vec::len).sum();
                        map.reset_for_est(adaptive_part_est(part_items, seen_rows, seen_groups));
                        for chunk in chunks {
                            for r in chunk {
                                map.add_weighted(r.pk, r.count);
                            }
                        }
                        seen_rows = seen_rows.saturating_add(part_items as u64);
                        seen_groups = seen_groups.saturating_add(map.len as u64);
                        for (pk, cnt) in map.iter() {
                            if let Some(lim) = unordered_lim
                                && emitted_ref.fetch_add(1, AtomicOrdering::Relaxed) >= lim
                            {
                                break;
                            }
                            w_rows.push((
                                multi_int_str_to_json_key(
                                    [pk.k0, pk.k1, 0],
                                    Some(b""),
                                    None,
                                    pk.nulls,
                                    key_order,
                                ),
                                vec![JsonValue::Int(cnt as i64)],
                            ));
                        }
                    }
                }
            }
            Ok(w_rows)
        })?;

    let p2_l1_workers = ct_worker_count().min(lane1_parts).max(1);
    let next_p1 = AtomicUsize::new(0);
    let next_p1_ref = &next_p1;
    let l1_ov = AtomicBool::new(false);
    let l1_ov_ref = &l1_ov;
    let l1_rows: Vec<Vec<(Vec<JsonValue>, Vec<JsonValue>)>> =
        run_ct_workers(p2_l1_workers, |_| {
            let mut map = FlatMultiIntStrCountMap::with_capacity(1024, 16_384, n_ints, 1);
            let mut seen_rows = 0u64;
            let mut seen_groups = 0u64;
            let mut w_rows = Vec::new();
            loop {
                if l1_ov_ref.load(AtomicOrdering::Relaxed) {
                    return Ok(Vec::new());
                }
                if let Some(lim) = unordered_lim
                    && emitted_ref.load(AtomicOrdering::Relaxed) >= lim
                {
                    break;
                }
                let p = next_p1_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if p >= lane1_parts {
                    break;
                }
                ct_query_check()?;
                let chunks = l1_ref.take_part(p);
                if chunks.is_empty() {
                    continue;
                }
                let part_items: usize = chunks.iter().map(|c| c.items.len()).sum();
                let part_bytes: usize = chunks.iter().map(|c| c.bytes.len()).sum();
                let est_groups = adaptive_part_est(part_items, seen_rows, seen_groups);
                let est_bytes = if seen_rows == 0 {
                    part_bytes
                } else {
                    ((part_bytes as u128).saturating_mul(est_groups as u128)
                        / (part_items.max(1) as u128)) as usize
                };
                map.reset_for_est(est_groups, est_bytes);
                for chunk in chunks {
                    let bytes = chunk.bytes;
                    for item in chunk.items {
                        let s0 = if (item.nulls & (1 << 3)) != 0 || item.len == 0 {
                            &[][..]
                        } else {
                            let st = item.off as usize;
                            &bytes[st..st + item.len as usize]
                        };
                        if !map.try_add_key(
                            [item.i0, item.i1, 0],
                            s0,
                            &[],
                            item.nulls,
                            item.hash,
                            item.count,
                        ) {
                            l1_ov_ref.store(true, AtomicOrdering::Relaxed);
                            return Ok(Vec::new());
                        }
                    }
                }
                seen_rows = seen_rows.saturating_add(part_items as u64);
                seen_groups = seen_groups.saturating_add(map.len as u64);
                for s in map.iter_slots() {
                    if let Some(lim) = unordered_lim
                        && emitted_ref.fetch_add(1, AtomicOrdering::Relaxed) >= lim
                    {
                        break;
                    }
                    w_rows.push((
                        multi_int_str_to_json_key(
                            s.ints,
                            map.s0_slice(s),
                            None,
                            s.nulls,
                            key_order,
                        ),
                        vec![JsonValue::Int(s.count as i64)],
                    ));
                }
            }
            Ok(w_rows)
        })?;
    if l1_ov.load(AtomicOrdering::Relaxed) {
        return Ok(None);
    }

    let mut rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = Vec::with_capacity(
        l0_rows.iter().map(Vec::len).sum::<usize>()
            + l1_rows.iter().map(Vec::len).sum::<usize>()
            + 1,
    );
    for wr in l0_rows {
        rows.extend(wr);
    }
    if n_ints == 1 {
        let null_k0 = l0_null_k0_cnt.load(AtomicOrdering::Relaxed);
        if null_k0 > 0 {
            rows.push((
                multi_int_str_to_json_key([0, 0, 0], Some(b""), None, 1u8, key_order),
                vec![JsonValue::Int(null_k0 as i64)],
            ));
        }
    }
    for wr in l1_rows {
        rows.extend(wr);
    }
    if let Some(lim) = unordered_lim {
        rows.truncate(lim);
        note_ct_sota_fast_path_hit();
        return Ok(Some((rows, total_sk)));
    }
    apply_final_rows_topk(&mut rows, top_k);
    note_ct_sota_fast_path_hit();
    Ok(Some((rows, total_sk)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_test_schema(col_type: CustomColType) -> CustomTableSchema {
        let mut col = CustomColDef::new("c0", col_type);
        col.col_id = 1;
        CustomTableSchema::new(
            "t_radix_test",
            vec![col],
            CustomTableEngine::MergeTree,
            Vec::new(),
        )
    }

    fn make_test_seg(
        seg_id: u64,
        row_count: u64,
        col_entry: Option<CtsegColEntry>,
    ) -> CtsegMeta {
        let mut cols_by_id = HashMap::new();
        if let Some(ent) = col_entry {
            cols_by_id.insert(ent.col_id, ent);
        }
        CtsegMeta {
            seg_id,
            format_version: 2,
            path: PathBuf::new(),
            source: CtsegSource::Local(PathBuf::new()),
            file_len: 0,
            row_count,
            schema_version: 1,
            min_write_seq: 1,
            max_write_seq: 1,
            next_write_seq: 2,
            cols_by_id,
            json_subcols: HashMap::new(),
            json_residual_blooms: HashMap::new(),
            pgm_index: None,
            text_indexes: HashMap::new(),
            tde_encrypted: false,
            dir_crc: 0,
            tile_index: None,
            col_int_stats: HashMap::new(),
            int_bloom_cache: Arc::new(std::sync::RwLock::new(
                crate::storage::custom_tables::CtsegIntBloomState::Absent,
            )),
        }
    }

    fn make_col_entry(
        col_type: CustomColType,
        non_null_count: u32,
        zone_map: Option<ZoneMapRange>,
    ) -> CtsegColEntry {
        CtsegColEntry {
            col_id: 1,
            col_name: "c0".to_string(),
            col_type,
            long_type_hash: None,
            zone_map,
            non_null_count,
            offset: 0,
            compressed_len: 0,
            uncompressed_len: 0,
            block_crc32c: 0,
            temporal_zm_mode: crate::storage::custom_tables::TemporalZmMode::Legacy,
        }
    }

    #[test]
    fn test_col_guaranteed_fits_i32_zone_map_bounds() {
        // 1. Int64 column with all segments strictly within i32::MIN..=i32::MAX -> accepted!
        let schema_i64 = make_test_schema(CustomColType::Int64);
        let seg1 = make_test_seg(
            1,
            1000,
            Some(make_col_entry(
                CustomColType::Int64,
                1000,
                Some(ZoneMapRange::Int {
                    min: i32::MIN as i64,
                    max: 1920,
                }),
            )),
        );
        let seg2 = make_test_seg(
            2,
            500,
            Some(make_col_entry(
                CustomColType::Int64,
                500,
                Some(ZoneMapRange::Int {
                    min: 0,
                    max: i32::MAX as i64,
                }),
            )),
        );
        let seg_all_null = make_test_seg(
            3,
            100,
            Some(make_col_entry(CustomColType::Int64, 0, None)),
        );
        let seg_empty = make_test_seg(4, 0, None);
        assert!(col_guaranteed_fits_i32(
            &[&seg1, &seg2, &seg_all_null, &seg_empty],
            &schema_i64,
            0
        ));

        // 2. Int64 exceeding i32::MAX or below i32::MIN -> rejected!
        let seg_hi = make_test_seg(
            5,
            100,
            Some(make_col_entry(
                CustomColType::Int64,
                100,
                Some(ZoneMapRange::Int {
                    min: 0,
                    max: i32::MAX as i64 + 1,
                }),
            )),
        );
        assert!(!col_guaranteed_fits_i32(&[&seg1, &seg_hi], &schema_i64, 0));

        let seg_lo = make_test_seg(
            6,
            100,
            Some(make_col_entry(
                CustomColType::Int64,
                100,
                Some(ZoneMapRange::Int {
                    min: i32::MIN as i64 - 1,
                    max: 0,
                }),
            )),
        );
        assert!(!col_guaranteed_fits_i32(&[&seg1, &seg_lo], &schema_i64, 0));

        // 3. Missing zone map (e.g., encrypted) or missing column entry -> rejected!
        let seg_no_zm = make_test_seg(
            7,
            100,
            Some(make_col_entry(CustomColType::Int64, 100, None)),
        );
        assert!(!col_guaranteed_fits_i32(&[&seg1, &seg_no_zm], &schema_i64, 0));

        let seg_missing_col = make_test_seg(8, 100, None);
        assert!(!col_guaranteed_fits_i32(
            &[&seg1, &seg_missing_col],
            &schema_i64,
            0
        ));

        // 4. UInt64 bounded by i32::MAX -> accepted; exceeding i32::MAX -> rejected!
        let schema_u64 = make_test_schema(CustomColType::Nullable(Box::new(CustomColType::UInt64)));
        let seg_u_ok = make_test_seg(
            9,
            100,
            Some(make_col_entry(
                CustomColType::UInt64,
                100,
                Some(ZoneMapRange::UInt {
                    min: 0,
                    max: i32::MAX as u64,
                }),
            )),
        );
        assert!(col_guaranteed_fits_i32(&[&seg_u_ok], &schema_u64, 0));

        let seg_u_hi = make_test_seg(
            10,
            100,
            Some(make_col_entry(
                CustomColType::UInt64,
                100,
                Some(ZoneMapRange::UInt {
                    min: 0,
                    max: i32::MAX as u64 + 1,
                }),
            )),
        );
        assert!(!col_guaranteed_fits_i32(&[&seg_u_ok, &seg_u_hi], &schema_u64, 0));

        // 5. Non-integer types -> always rejected!
        let schema_str = make_test_schema(CustomColType::String);
        assert!(!col_guaranteed_fits_i32(&[&seg1], &schema_str, 0));
        let schema_dt = make_test_schema(CustomColType::DateTime(None));
        assert!(!col_guaranteed_fits_i32(&[&seg1], &schema_dt, 0));
    }

    #[test]
    fn test_presized_maps_exact_power_of_two_no_rehash() {
        let expected = 1_000usize;
        let expected_cap = (expected * 2).next_power_of_two(); // 2048
        let plan = CompactPairAggPlan {
            n_aggs: 1,
            roles: [
                CompactAggRole::CountStar,
                CompactAggRole::CountStar,
                CompactAggRole::CountStar,
            ],
            s0_agg_idx: None,
            s1_agg_idx: None,
            s0_has_sum: false,
            s1_has_sum: false,
        };

        let mut cpm = CompactPairMap::with_capacity(expected);
        assert_eq!(cpm.capacity(), expected_cap);
        for i in 0..expected as i64 {
            cpm.add_row(
                CompactPairRow {
                    k0: i,
                    k1: i as i32,
                    a0: 0,
                    a1: 0,
                    nulls: 0,
                },
                &plan,
            );
        }
        assert_eq!(cpm.len, expected);
        assert_eq!(cpm.capacity(), expected_cap, "zero mid-loop rehashes");

        cpm.clear_and_reserve(3_000);
        assert_eq!(cpm.len, 0);
        assert_eq!(cpm.capacity(), 8_192);

        let mut owned = OwnedStrRadixCountMap::with_capacity(expected, expected * 16);
        assert_eq!(owned.capacity(), expected_cap);
        for i in 0..expected {
            let s = format!("url_{i}");
            let h = ct_hash_bytes(s.as_bytes());
            assert!(owned.add_bytes(s.as_bytes(), h, 1));
        }
        assert_eq!(owned.len(), expected);
        assert_eq!(owned.capacity(), expected_cap, "zero mid-loop rehashes");
        owned.clear_and_reserve(2_500, 65_536);
        assert_eq!(owned.len(), 0);
        assert_eq!(owned.capacity(), 8_192);
    }

    #[test]
    fn test_hot_str_count_map_hit_miss_overflow_collision_conservation() {
        // 1. Hit, empty string, and forced hash collision
        let mut hot = HotStrCountMap::new();
        let collide_h = 0x1234_5678_9ABC_DEF0u64;
        assert!(hot.try_increment_or_insert(b"", collide_h));
        assert!(hot.try_increment_or_insert(b"alpha", collide_h));
        assert!(hot.try_increment_or_insert(b"beta", collide_h));
        assert!(hot.try_increment_or_insert(b"", collide_h));
        assert!(hot.try_increment_or_insert(b"alpha", collide_h));
        assert!(hot.try_increment_or_insert(b"alpha", collide_h));
        assert_eq!(hot.len(), 3);
        let got: HashMap<Vec<u8>, u64> = hot.iter().map(|(k, c)| (k.to_vec(), c)).collect();
        assert_eq!(got.get(b"".as_slice()), Some(&2));
        assert_eq!(got.get(b"alpha".as_slice()), Some(&3));
        assert_eq!(got.get(b"beta".as_slice()), Some(&1));

        // 2. Arena cap overflow rejects oversized new key but still increments existing hot keys
        let mut small_arena = HotStrCountMap::with_max_arena(16);
        let h1 = ct_hash_bytes(b"hot_key_1");
        let h2 = ct_hash_bytes(b"too_long_to_fit_arena");
        let h3 = ct_hash_bytes(b"tiny");
        assert!(small_arena.try_increment_or_insert(b"hot_key_1", h1));
        assert!(!small_arena.try_increment_or_insert(b"too_long_to_fit_arena", h2));
        // Existing hot key STILL hits even after a miss!
        assert!(small_arena.try_increment_or_insert(b"hot_key_1", h1));
        // Smaller key that fits remaining arena bytes still inserts cleanly!
        assert!(small_arena.try_increment_or_insert(b"tiny", h3));
        let got2: HashMap<Vec<u8>, u64> = small_arena.iter().map(|(k, c)| (k.to_vec(), c)).collect();
        assert_eq!(got2.get(b"hot_key_1".as_slice()), Some(&2));
        assert_eq!(got2.get(b"tiny".as_slice()), Some(&1));
        assert_eq!(got2.len(), 2);

        // 3. Slot cap overflow (4096 keys) + exact sum conservation with radix tail merge
        let mut hot = HotStrCountMap::new();
        let num_parts = 16usize;
        let shift = radix_part_shift(num_parts);
        let radix_chunks: RadixStrChunks<OwnedTailStrRow> = RadixStrChunks::new(num_parts);
        let mut sc = RadixStrScatterBufs::<OwnedTailStrRow>::new(num_parts, 4096, 128);
        let mut oracle: HashMap<Vec<u8>, u64> = HashMap::new();

        // Insert 4096 hot keys first, then 2000 tail keys, then re-hit hot keys and tail keys.
        let mut total_rows = 0u64;
        for i in 0..6_096usize {
            let key = format!("https://example.com/page/{i}");
            let b = key.as_bytes();
            let h = ct_hash_bytes(b);
            *oracle.entry(b.to_vec()).or_insert(0) += 1;
            total_rows += 1;
            let absorbed = hot.try_increment_or_insert(b, h);
            if i < HOT_STR_MAX_KEYS {
                assert!(absorbed, "first 4096 keys must fit hot table");
            } else {
                assert!(!absorbed, "keys beyond 4096 must spill to tail");
                assert!(sc.push(h, b, |off, len| OwnedTailStrRow { hash: h, off, len }, &radix_chunks));
            }
        }
        // Re-hit 1000 hot keys (must ALL absorb in L2 even though table is full!) and 1000 tail keys.
        for i in 0..1_000usize {
            let key = format!("https://example.com/page/{i}");
            let b = key.as_bytes();
            let h = ct_hash_bytes(b);
            *oracle.entry(b.to_vec()).or_insert(0) += 1;
            total_rows += 1;
            assert!(
                hot.try_increment_or_insert(b, h),
                "existing hot key must hit even when table is at 4096 cap"
            );
        }
        for i in 4_500..5_500usize {
            let key = format!("https://example.com/page/{i}");
            let b = key.as_bytes();
            let h = ct_hash_bytes(b);
            *oracle.entry(b.to_vec()).or_insert(0) += 1;
            total_rows += 1;
            assert!(!hot.try_increment_or_insert(b, h));
            assert!(sc.push(h, b, |off, len| OwnedTailStrRow { hash: h, off, len }, &radix_chunks));
        }
        sc.flush_all(&radix_chunks, 0);

        // Pass 2: merge each partition's tail chunks + hot entries belonging to that partition!
        let mut merged: HashMap<Vec<u8>, u64> = HashMap::new();
        let mut part_map = OwnedStrRadixCountMap::with_capacity(512, 16_384);
        for p in 0..num_parts {
            part_map.clear();
            for chunk in radix_chunks.take_part(p) {
                for &row in &chunk.items {
                    assert!(part_map.add_row(row, &chunk.bytes));
                }
            }
            assert!(part_map.merge_hot_for_partition(&hot, p, shift));
            for (k, c) in part_map.iter() {
                let prev = merged.insert(k.to_vec(), c);
                assert!(prev.is_none(), "partitions must be strictly disjoint");
            }
        }
        let merged_sum: u64 = merged.values().sum();
        assert_eq!(merged_sum, total_rows);
        assert_eq!(merged, oracle);
    }

    #[test]
    fn test_l1_dedup_i64_filter_zero_false_positives() {
        let mut f = L1DedupI64Filter::new();
        // Boundary values: 0, i64::MIN, i64::MAX must all return false on first sight, true on repeat.
        for v in [0i64, i64::MIN, i64::MAX, -1, 1] {
            assert!(!f.seen_or_insert(v), "first insert of {v} must be false");
            assert!(f.seen_or_insert(v), "immediate repeat of {v} must be true");
        }
        // Clustered/sorted runs + heavy eviction stress test (>24x table capacity!)
        f.clear();
        let mut oracle = HashSet::new();
        let mut downstream = HashSet::new();
        let mut filtered_dups = 0usize;
        // Sorted runs of 200 distinct keys repeated 10x each
        for k in 0..200i64 {
            for _ in 0..10 {
                oracle.insert(k);
                if f.seen_or_insert(k) {
                    filtered_dups += 1;
                } else {
                    downstream.insert(k);
                }
            }
        }
        assert_eq!(filtered_dups, 200 * 9, "100% of sorted run duplicates must be caught in L1");

        // High-cardinality eviction stress: 100,000 distinct values + interleaved repeats
        for i in 1_000..101_000i64 {
            let v = i.wrapping_mul(0x517C_C1B7_2722_0A95_u64 as i64);
            oracle.insert(v);
            if !f.seen_or_insert(v) {
                downstream.insert(v);
            }
            // Repeat an older key periodically
            if i % 7 == 0 {
                let old = i - 3;
                oracle.insert(old);
                if !f.seen_or_insert(old) {
                    downstream.insert(old);
                }
            }
        }
        assert_eq!(downstream, oracle, "ZERO false positives allowed");

        // Verify clear() resets state cleanly
        f.clear();
        assert!(!f.seen_or_insert(0));
    }

    #[test]
    fn test_l1_dedup_pair_and_u32_i64_filters_zero_false_positives() {
        // 1. L1DedupPairFilter
        let mut pf = L1DedupPairFilter::new();
        for &(k, u) in &[
            (0i64, 0i64),
            (i64::MIN, i64::MIN),
            (i64::MAX, i64::MIN),
            (1, 2),
            (2, 1),
        ] {
            assert!(!pf.seen_or_insert(k, u));
            assert!(pf.seen_or_insert(k, u));
        }

        pf.clear();
        let mut oracle_p: HashSet<(i64, i64)> = HashSet::new();
        let mut downstream_p: HashSet<(i64, i64)> = HashSet::new();
        let mut caught_p = 0usize;
        for g in 0..500i64 {
            for u in 0..20i64 {
                for _ in 0..4 {
                    oracle_p.insert((g, u));
                    if pf.seen_or_insert(g, u) {
                        caught_p += 1;
                    } else {
                        downstream_p.insert((g, u));
                    }
                }
            }
        }
        assert_eq!(caught_p, 500 * 20 * 3);
        // Eviction pressure: 40,000 distinct pairs
        for i in 0..40_000i64 {
            let pair = (i % 1000, i.wrapping_mul(1_000_003));
            oracle_p.insert(pair);
            if !pf.seen_or_insert(pair.0, pair.1) {
                downstream_p.insert(pair);
            }
        }
        assert_eq!(downstream_p, oracle_p, "ZERO false positives for L1DedupPairFilter");

        // 2. L1DedupU32I64Filter (Q13 per-segment DictStrFdbp)
        let mut uf = L1DedupU32I64Filter::new();
        for &(c, u) in &[(0u32, 0i64), (u32::MAX, i64::MIN), (7, -42)] {
            assert!(!uf.seen_or_insert(c, u));
            assert!(uf.seen_or_insert(c, u));
        }
        uf.clear();
        let mut oracle_u: HashSet<(u32, i64)> = HashSet::new();
        let mut downstream_u: HashSet<(u32, i64)> = HashSet::new();
        for i in 0..30_000u32 {
            let pair = (i % 5000, (i as i64).wrapping_mul(97));
            oracle_u.insert(pair);
            if !uf.seen_or_insert(pair.0, pair.1) {
                downstream_u.insert(pair);
            }
            // Immediate duplicate must always hit
            assert!(uf.seen_or_insert(pair.0, pair.1));
        }
        assert_eq!(downstream_u, oracle_u, "ZERO false positives for L1DedupU32I64Filter");
        uf.clear();
        assert!(!uf.seen_or_insert(0, 0));
    }

    #[test]
    fn test_owned_q28_tail_row_slices() {
        let chunks: RadixStrChunks<OwnedQ28TailRow> = RadixStrChunks::new(4);
        let mut sc = RadixStrScatterBufs::<OwnedQ28TailRow>::new(4, 4096, 64);
        let url = b"https://www.google.com/search?q=trajectdb";
        let dom_delta = 12u32; // "google.com"
        let dom_len = 10u32;
        let dom = &url[dom_delta as usize..dom_delta as usize + dom_len as usize];
        let h = ct_hash_bytes(dom);
        let pfx = first_8_bytes_be_u64(url);
        assert!(sc.push(
            h,
            url,
            |ref_off, ref_len| OwnedQ28TailRow {
                hash: h,
                min_pfx: pfx,
                ref_off,
                ref_len,
                dom_len,
                dom_delta,
            },
            &chunks,
        ));
        sc.flush_all(&chunks, 0);
        let p = radix_part_of(h, radix_part_shift(4));
        let got = chunks.take_part(p);
        assert_eq!(got.len(), 1);
        let item = got[0].items[0];
        assert_eq!(item.ref_slice(&got[0].bytes), url);
        assert_eq!(item.dom_slice(&got[0].bytes), b"google.com");
    }

    fn shape_d_v2_temp_dir(tag: &str) -> PathBuf {
        let nanos = now_unix_nanos();
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_shape_d_{tag}_{}_{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn shape_d_v2_run(
        store: &CustomTableStore,
        table_name: &str,
        preds: &[CtColPred],
        group_keys: &[CustomGroupKey],
        top_k: Option<&CtAggTopK>,
    ) -> Vec<(Vec<JsonValue>, Vec<JsonValue>)> {
        let state = store.tables.get(table_name).unwrap();
        let schema = &state.schema;
        let mut col_idx_by_low: CtFastHashMap<String, usize> =
            HashMap::with_hasher(CtBuildHasher::default());
        for (i, c) in schema.columns.iter().enumerate() {
            col_idx_by_low.insert(c.name.to_ascii_lowercase(), i);
        }
        let mut load_col_indices: Vec<usize> = Vec::new();
        let mut needed: Vec<&str> = Vec::new();
        for gk in group_keys {
            gk.collect_col_names(&mut needed);
        }
        for p in preds {
            p.collect_col_names(&mut needed);
        }
        for name in needed {
            let ci = col_idx_by_low[&name.to_ascii_lowercase()];
            if !load_col_indices.contains(&ci) {
                load_col_indices.push(ci);
            }
        }
        let pred_plan = compile_ct_pred_plan(schema, preds).unwrap();
        let active_segs: Vec<&CtsegMeta> = state.segments.iter().filter(|s| s.row_count > 0).collect();
        let (n_ints, n_strs, key_order) =
            classify_multi_seg_int_str_keys(group_keys, schema, &col_idx_by_low).unwrap();
        assert_eq!(n_strs, 1);
        let k1_fits_i32 = if n_ints == 2 {
            key_order
                .iter()
                .position(|&(is_str, slot)| !is_str && slot == 1)
                .is_some_and(|pos| match &group_keys[pos] {
                    CustomGroupKey::ExtractMinute(_)
                    | CustomGroupKey::ExtractHour(_)
                    | CustomGroupKey::ExtractHourMicro(_) => true,
                    CustomGroupKey::ConstInt(v) => i32::try_from(*v).is_ok(),
                    CustomGroupKey::Column(c) => col_idx_by_low
                        .get(&c.to_ascii_lowercase())
                        .is_some_and(|&ci| col_guaranteed_fits_i32(&active_segs, schema, ci)),
                    _ => false,
                })
        } else {
            false
        };
        let (rows, _) = execute_multi_seg_shape_d_empty_str_radix_v2(
            &active_segs,
            schema,
            &pred_plan,
            &load_col_indices,
            group_keys,
            &col_idx_by_low,
            n_ints,
            &key_order,
            k1_fits_i32,
            top_k,
            None,
            Some(store.block_cache.as_ref()),
        )
        .unwrap()
        .expect("v2 engine must handle Shape D query");
        rows
    }

    fn shape_d_v2_json_key_cmp(a: &JsonValue, b: &JsonValue) -> Ordering {
        match (a, b) {
            (JsonValue::Null, JsonValue::Null) => Ordering::Equal,
            (JsonValue::Null, _) => Ordering::Less,
            (_, JsonValue::Null) => Ordering::Greater,
            (JsonValue::Int(x), JsonValue::Int(y)) => x.cmp(y),
            (JsonValue::String(x), JsonValue::String(y)) => x.as_bytes().cmp(y.as_bytes()),
            _ => panic!("unexpected key JsonValue pair: {a:?} vs {b:?}"),
        }
    }

    fn shape_d_v2_apply_oracle_topk(
        mut rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)>,
        top_k: Option<&CtAggTopK>,
    ) -> Vec<(Vec<JsonValue>, Vec<JsonValue>)> {
        if let Some(tk) = top_k {
            if !tk.order_by.is_empty() {
                rows.sort_by(|a, b| {
                    for ok in &tk.order_by {
                        let ord = if ok.is_group_key {
                            shape_d_v2_json_key_cmp(&a.0[ok.index], &b.0[ok.index])
                        } else {
                            shape_d_v2_json_key_cmp(&a.1[ok.index], &b.1[ok.index])
                        };
                        let directed = if ok.desc { ord.reverse() } else { ord };
                        if directed != Ordering::Equal {
                            return directed;
                        }
                    }
                    Ordering::Equal
                });
            }
            rows.truncate(tk.limit);
        }
        rows
    }

    #[test]
    fn test_shape_d_v2_fast_minute_window_and_raw_bp128_modes_exact_parity() {
        // 1. Positive seconds, ms, us, ns with minute crossings, hour rollovers, backwards jumps
        let sec_samples: Vec<i64> = vec![
            0, 1, 59, 60, 61, 119, 120, 3539, 3540, 3599, 3600, 3601, 3540, 0,
            1_374_000_000, 1_374_000_059, 1_374_000_060, 1_374_003_599, 1_374_003_600,
            9_999_999_999, 9_999_999_940,
        ];
        let mut mw = FastMinuteWindow::new();
        for &v in &sec_samples {
            assert_eq!(
                mw.extract_band_scaled(v, MinuteBand::PosSec),
                epoch_i64_to_minute_of_hour(v),
                "PosSec mismatch at {v}"
            );
        }

        // Positive ms band (10e9 .. 10e12)
        let ms_samples: Vec<i64> = vec![
            10_000_000_000,
            10_000_059_999,
            10_000_060_000,
            1_374_000_000_000,
            1_374_000_059_999,
            1_374_000_060_000,
            1_374_003_599_999,
            1_374_003_600_000,
            9_999_999_999_999,
        ];
        mw.reset();
        for &v in &ms_samples {
            assert_eq!(
                mw.extract_band_scaled(v, MinuteBand::PosMs),
                epoch_i64_to_minute_of_hour(v),
                "PosMs mismatch at {v}"
            );
        }

        // Positive ns band (>= 10e12) with GCD scales 1, 1e3, 1e6, 1e9!
        for &scale in &[1i64, 1_000, 1_000_000, 1_000_000_000] {
            let mode = MinuteBand::PosNs.raw_bp128_mode(scale);
            let base_sec = 1_374_000_000i64;
            let raw_vals: Vec<u64> = (0..200i64)
                .map(|i| {
                    let ns = (base_sec + i * 23 - if i % 17 == 0 { 130 } else { 0 })
                        * 1_000_000_000;
                    (ns / scale) as u64
                })
                .collect();
            let mut out = vec![0i32; raw_vals.len()];
            mw.reset();
            mode.extract_slice(&raw_vals, &mut out, &mut mw);
            for (&raw, &got) in raw_vals.iter().zip(out.iter()) {
                let full_ns = (raw as i64).wrapping_mul(scale);
                assert_eq!(
                    got as i64,
                    epoch_i64_to_minute_of_hour(full_ns),
                    "PosNs scale={scale} raw={raw}"
                );
            }
        }

        // Negative / pre-1970 and mixed-band timestamps via MinuteBand::General
        let neg_samples: Vec<i64> = vec![
            -1, -59, -60, -61, -120, -3599, -3600, -3601, -86_400, -86_401,
            -10_000_000_000, -10_000_060_000, -10_000_000_000_000, -10_000_060_000_000,
            -1_374_000_000_000_000_000, 0, 1, 59, 60, 1_374_000_000_000_000_000,
        ];
        mw.reset();
        for &v in &neg_samples {
            assert_eq!(
                mw.extract_band_scaled(v, MinuteBand::General),
                epoch_i64_to_minute_of_hour(v),
                "General mismatch at {v}"
            );
        }

        // Verify RawMinuteMode::const_block_minute (same-minute vs crossing-minute!)
        let same_min_meta = Bp128BlockMeta {
            base_val: 1_374_000_000,
            delta_base: 0,
            min_val: 1_374_000_000, // 00:00:00
            max_val: 1_374_000_059, // 00:00:59
            bit_width: 6,
            block_len: 128,
            payload_off: 0,
            payload_len: 96,
        };
        assert_eq!(
            RawMinuteMode::RawSec.const_block_minute(&same_min_meta, false),
            Some(((1_374_000_000u64 / 60) % 60) as i32)
        );
        let cross_min_meta = Bp128BlockMeta {
            max_val: 1_374_000_060, // crosses into minute +1!
            ..same_min_meta
        };
        assert_eq!(
            RawMinuteMode::RawSec.const_block_minute(&cross_min_meta, false),
            None
        );
    }

    #[test]
    fn test_shape_d_v2_flat_slab_l1_wb_and_lane1_preagg_conservation() {
        // 1. FlatSlabPartChunks + FlatSlabScatterBufs + L1SingleWriteBackCache + L1PairWriteBackCache
        let parts = 64usize;
        let single_dst: FlatSlabPartChunks<EmptyStrSingleRow> =
            FlatSlabPartChunks::new(parts, 128);
        let mut single_sc =
            FlatSlabScatterBufs::new(parts, EmptyStrSingleRow { k0: 0, count: 0 });
        let mut single_wb = L1SingleWriteBackCache::new();
        let mut oracle_single: HashMap<i64, u64> = HashMap::new();

        let keys = [0i64, i64::MIN, i64::MAX, -1, 1, 42, 42, -999, 0, i64::MIN];
        for rep in 0..500usize {
            let k = if rep % 3 == 0 {
                keys[rep % keys.len()]
            } else {
                ((rep * 7919) % 2500) as i64 - 1250
            };
            let w = (rep % 7 + 1) as u64;
            *oracle_single.entry(k).or_insert(0) += w;
            single_wb.add(k, w, &mut single_sc, &single_dst);
        }
        single_wb.flush(&mut single_sc, &single_dst);
        single_sc.flush_all(&single_dst, 0);

        let mut got_single: HashMap<i64, u64> = HashMap::new();
        for p in 0..parts {
            for chunk in single_dst.take_part(p) {
                for r in chunk {
                    *got_single.entry(r.k0).or_insert(0) += r.count;
                }
            }
        }
        assert_eq!(got_single, oracle_single);

        // Pair write-back cache including NULL mask bits & heavy collisions
        let pair_dst: FlatSlabPartChunks<EmptyStrPairRow> = FlatSlabPartChunks::new(parts, 128);
        let mut pair_sc = FlatSlabScatterBufs::new(
            parts,
            EmptyStrPairRow {
                k0: 0,
                k1: 0,
                meta: 0,
            },
        );
        let mut pair_wb = L1PairWriteBackCache::new();
        let mut oracle_pair: HashMap<(i64, i32, u8), u64> = HashMap::new();
        for i in 0..6_000usize {
            let k0 = if i % 13 == 0 {
                0
            } else if i % 17 == 0 {
                i64::MIN
            } else {
                (i % 1500) as i64
            };
            let k1 = (i % 60) as i32;
            let nulls = (i % 4) as u8;
            let cnt = (i % 5 + 1) as u32;
            *oracle_pair.entry((k0, k1, nulls)).or_insert(0) += cnt as u64;
            pair_wb.add(k0, k1, nulls, cnt, &mut pair_sc, &pair_dst);
        }
        pair_wb.flush(&mut pair_sc, &pair_dst);
        pair_sc.flush_all(&pair_dst, 1);

        let mut got_pair: HashMap<(i64, i32, u8), u64> = HashMap::new();
        for p in 0..parts {
            for chunk in pair_dst.take_part(p) {
                for r in chunk {
                    *got_pair
                        .entry((r.k0, r.k1, r.nulls() as u8))
                        .or_insert(0) += r.count() as u64;
                }
            }
        }
        assert_eq!(got_pair, oracle_pair);

        // 2. Lane1DictPreAggMap occupied bitmask sparse + full flush conservation
        let dict: Vec<&[u8]> = (0..32)
            .map(|i| match i % 4 {
                0 => b"alpha".as_slice(),
                1 => b"beta".as_slice(),
                2 => b"gamma".as_slice(),
                _ => b"delta".as_slice(),
            })
            .collect();
        let dict_hashes: Vec<u64> = dict.iter().map(|b| ct_hash_bytes(b)).collect();
        let l1_dst: RadixStrChunks<Lane1StrItem> = RadixStrChunks::new(16);
        let mut l1_sc = RadixStrScatterBufs::<Lane1StrItem>::new(16, 4096, 128);
        let mut pre = Lane1DictPreAggMap::new();
        type L1TestKey = (i64, i64, Option<Vec<u8>>, u8);
        let mut oracle_l1: HashMap<L1TestKey, u64> = HashMap::new();
        for i in 0..5_000usize {
            let k0 = (i % 2500) as i64;
            let k1 = (i % 7) as i64;
            let is_null = i % 19 == 0;
            let (code, nulls) = if is_null {
                (u32::MAX, 1u8 << 3)
            } else {
                ((i % dict.len()) as u32, 0u8)
            };
            let s_key = if is_null {
                None
            } else {
                Some(dict[code as usize].to_vec())
            };
            *oracle_l1.entry((k0, k1, s_key, nulls)).or_insert(0) += 1;
            if !pre.try_inc(k0, k1, code, nulls) {
                assert!(pre.flush_for_seg(2, &dict, &dict_hashes, &mut l1_sc, &l1_dst));
                assert!(pre.try_inc(k0, k1, code, nulls));
            }
        }
        assert!(pre.flush_for_seg(2, &dict, &dict_hashes, &mut l1_sc, &l1_dst));
        l1_sc.flush_all(&l1_dst, 0);

        let mut got_l1: HashMap<L1TestKey, u64> = HashMap::new();
        for p in 0..16 {
            for ch in l1_dst.take_part(p) {
                for it in ch.items {
                    let s_key = if (it.nulls & (1 << 3)) != 0 {
                        None
                    } else {
                        let st = it.off as usize;
                        Some(ch.bytes[st..st + it.len as usize].to_vec())
                    };
                    *got_l1.entry((it.i0, it.i1, s_key, it.nulls)).or_insert(0) += it.count;
                }
            }
        }
        assert_eq!(got_l1, oracle_l1);
    }

    #[test]
    fn test_shape_d_v2_topk_count_sketch_exact_zero_false_negatives() {
        // Test counts right across 14/15/16 AND 254/255/256 boundaries + hash saturation
        let mut sketch = TopKCountSketch::new();
        sketch.reset_for_part(8_192);
        let mut items: Vec<(i64, u64)> = Vec::new();
        // 5000 singleton keys
        for k in 0..5_000i64 {
            items.push((k, 1));
        }
        // Boundary keys split into count-1 pieces
        for (idx, &cnt) in [14u64, 15, 16, 254, 255, 256, 400].iter().enumerate() {
            let key = 100_000 + idx as i64;
            for _ in 0..cnt {
                items.push((key, 1));
            }
        }
        for &(k, c) in &items {
            sketch.add_u64(ct_mul_hash_u64(k as u64), c);
        }
        // At thresh=15: 15, 16, 254, 255, 256, 400 MUST ALL qualify!
        for &idx in &[1usize, 2, 3, 4, 5, 6] {
            let key = 100_000 + idx as i64;
            assert!(
                sketch.may_qualify(ct_mul_hash_u64(key as u64), 15),
                "boundary key idx={idx} must never be falsely pruned at thresh=15"
            );
        }
        // At thresh=255: 255, 256, 400 MUST ALL qualify!
        for &idx in &[4usize, 5, 6] {
            let key = 100_000 + idx as i64;
            assert!(
                sketch.may_qualify(ct_mul_hash_u64(key as u64), 255),
                "boundary key idx={idx} must never be falsely pruned at thresh=255"
            );
        }
        // And >95% of singletons must be pruned at thresh=15!
        let singletons_passed = (0..5_000i64)
            .filter(|&k| sketch.may_qualify(ct_mul_hash_u64(k as u64), 15))
            .count();
        assert!(
            singletons_passed < 50,
            "sketch should prune >99% of singletons, got {singletons_passed}/5000"
        );
    }

    static SHAPE_D_TEST_COUNTER_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn test_shape_d_v2_q16_radix_v2_exhaustive_parity_vs_bruteforce() {
        let _counter_guard = SHAPE_D_TEST_COUNTER_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = shape_d_v2_temp_dir("q16_v2_parity");
        let store = CustomTableStore::open(&dir).unwrap();

        // Lower sketch min_items in tests so the 8-bit saturating sketch exercises every path!
        let prev_min = TEST_TOPK_SKETCH_MIN_ITEMS.swap(8, AtomicOrdering::Relaxed);
        TEST_TOPK_SKETCH_PART_HITS.store(0, AtomicOrdering::Relaxed);
        TEST_BP128_DIRECT_BLOCKS.store(0, AtomicOrdering::Relaxed);

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // --- Case A: Zipfian heavy hitters + 14/15/16 + 254/255/256 boundaries + exact ties at K + OFFSET ---
            let schema_a = CustomTableSchema::new(
                "q16_zipf",
                vec![
                    CustomColDef::new("uid", CustomColType::Int64),
                    CustomColDef::new("phrase", CustomColType::String),
                ],
                CustomTableEngine::MergeTree,
                vec!["uid".into()],
            );
            store.create_table(schema_a, false).unwrap();

            let mut oracle_a: HashMap<(Option<i64>, Option<String>), u64> = HashMap::new();
            let mut rng = 0x9E37_79B9_7F4A_7C15u64;
            let mut next_rand = || -> u64 {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                rng
            };

            let mut seg_rows: Vec<(Vec<i64>, Vec<String>)> =
                (0..4).map(|_| (Vec::new(), Vec::new())).collect();
            let mut push_row = |seg: usize, u: i64, s: &str| {
                seg_rows[seg].0.push(u);
                seg_rows[seg].1.push(s.to_string());
                *oracle_a.entry((Some(u), Some(s.to_string()))).or_insert(0) += 1;
            };

            // 5 super heavy hitters in Lane 0 (`""`) with counts 310..350
            for h in 0..5i64 {
                let cnt = 310 + h * 10;
                for c in 0..cnt {
                    push_row((c as usize) % 4, 1_000 + h, "");
                }
            }
            // 15 exact-tie keys at count 255 in Lane 0 & Lane 1 (tests tie-breaking at saturation!)
            for t in 0..15i64 {
                let ph = if t < 10 { "" } else { "hot_term" };
                for c in 0..255usize {
                    push_row((c + t as usize) % 4, 2_000 + t, ph);
                }
            }
            // Boundary keys at exact counts 14, 15, 16, 254, 256
            for (idx, &cnt) in [14usize, 15, 16, 254, 256].iter().enumerate() {
                for c in 0..cnt {
                    push_row(c % 4, 3_000 + idx as i64, "");
                }
            }
            // 12,000 long-tail singleton/pair keys across Lane 0 (85%) and Lane 1 (15%)
            let phrases = ["", "", "", "", "", "", "rust", "clickbench", "sql", "olap"];
            for i in 0..12_000usize {
                let r = next_rand();
                let u = 100_000 + (r % 9_000) as i64;
                let ph = phrases[(r >> 16) as usize % phrases.len()];
                push_row(i % 4, u, ph);
            }
            // Add an all-empty 256-row run to trigger O(1) BP128 all-empty block shortcut!
            for _ in 0..256usize {
                push_row(0, 777_777, "");
            }

            for (uids, phs) in seg_rows {
                let n = uids.len();
                store
                    .ingest_columnar_segment_no_wal(
                        "q16_zipf",
                        n,
                        vec![
                            ("uid".into(), BulkColumnInput::Int64 { values: uids, null_bm: None }),
                            ("phrase".into(), BulkColumnInput::Str { values: phs, null_bm: None }),
                        ],
                    )
                    .unwrap();
            }

            let oracle_rows_a: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = oracle_a
                .into_iter()
                .map(|((u, s), c)| {
                    (
                        vec![
                            u.map_or(JsonValue::Null, JsonValue::Int),
                            s.map_or(JsonValue::Null, JsonValue::String),
                        ],
                        vec![JsonValue::Int(c as i64)],
                    )
                })
                .collect();

            let q16_keys = [
                CustomGroupKey::Column("uid".into()),
                CustomGroupKey::Column("phrase".into()),
            ];

            // Test: Top-10 DESC with tie-breakers, OFFSET-simulated limit=25, ASC, key-order, full!
            for tk in [
                CtAggTopK {
                    limit: 10,
                    order_by: vec![
                        CtAggOrderKey { is_group_key: false, index: 0, desc: true },
                        CtAggOrderKey { is_group_key: true, index: 0, desc: false },
                        CtAggOrderKey { is_group_key: true, index: 1, desc: false },
                    ],
                },
                CtAggTopK {
                    limit: 25, // simulates LIMIT 10 OFFSET 15 across exact count=255 ties!
                    order_by: vec![
                        CtAggOrderKey { is_group_key: false, index: 0, desc: true },
                        CtAggOrderKey { is_group_key: true, index: 0, desc: true },
                        CtAggOrderKey { is_group_key: true, index: 1, desc: false },
                    ],
                },
                CtAggTopK {
                    limit: 160, // exercises k_lim > 128 select_nth_unstable_by + global_kth_lb!
                    order_by: vec![
                        CtAggOrderKey { is_group_key: false, index: 0, desc: true },
                        CtAggOrderKey { is_group_key: true, index: 0, desc: false },
                        CtAggOrderKey { is_group_key: true, index: 1, desc: false },
                    ],
                },
                CtAggTopK {
                    limit: 12,
                    order_by: vec![
                        CtAggOrderKey { is_group_key: false, index: 0, desc: false },
                        CtAggOrderKey { is_group_key: true, index: 0, desc: false },
                        CtAggOrderKey { is_group_key: true, index: 1, desc: false },
                    ],
                },
            ] {
                let got = shape_d_v2_run(&store, "q16_zipf", &[], &q16_keys, Some(&tk));
                let exp = shape_d_v2_apply_oracle_topk(oracle_rows_a.clone(), Some(&tk));
                assert_eq!(got, exp, "Q16 v2 TopK mismatch for {tk:?}");
            }
            assert!(
                TEST_TOPK_SKETCH_PART_HITS.load(AtomicOrdering::Relaxed) > 0,
                "8-bit TopKCountSketch must fire during Q16 DESC Top-K!"
            );
            assert!(
                TEST_BP128_DIRECT_BLOCKS.load(AtomicOrdering::Relaxed) > 0,
                "direct BP128+FDBP null-free block scanner must fire during Q16!"
            );

            // Full output parity
            let mut got_full = shape_d_v2_run(&store, "q16_zipf", &[], &q16_keys, None);
            let mut exp_full = oracle_rows_a.clone();
            let sort_all = |v: &mut Vec<(Vec<JsonValue>, Vec<JsonValue>)>| {
                v.sort_by(|a, b| {
                    shape_d_v2_json_key_cmp(&a.0[0], &b.0[0])
                        .then_with(|| shape_d_v2_json_key_cmp(&a.0[1], &b.0[1]))
                });
            };
            sort_all(&mut got_full);
            sort_all(&mut exp_full);
            assert_eq!(got_full, exp_full, "Q16 v2 full output mismatch");

            // --- Case B: All-unique keys (max count == 1!) + NULLs in BOTH columns ---
            let schema_b = CustomTableSchema::new(
                "q16_unique_nulls",
                vec![
                    CustomColDef::new("uid", CustomColType::Nullable(Box::new(CustomColType::Int64))),
                    CustomColDef::new(
                        "phrase",
                        CustomColType::Nullable(Box::new(CustomColType::String)),
                    ),
                ],
                CustomTableEngine::MergeTree,
                vec![],
            );
            store.create_table(schema_b, false).unwrap();

            let mut oracle_b: HashMap<(Option<i64>, Option<String>), u64> = HashMap::new();
            for seg in 0..3usize {
                let n = 1_500usize;
                let mut uids = Vec::with_capacity(n);
                let mut phs = Vec::with_capacity(n);
                let mut u_nbm = vec![0u8; n.div_ceil(8)];
                let mut p_nbm = vec![0u8; n.div_ceil(8)];
                for i in 0..n {
                    let gid = (seg * n + i) as i64;
                    let u_null = i % 11 == 0;
                    let p_null = i % 13 == 0;
                    let u_val = if u_null {
                        u_nbm[i >> 3] |= 1u8 << (i & 7);
                        0
                    } else if i % 29 == 0 {
                        // A few repeated NULL/non-NULL combos so max count isn't only 1 in NULL lanes
                        -42
                    } else {
                        gid
                    };
                    let p_val = if p_null {
                        p_nbm[i >> 3] |= 1u8 << (i & 7);
                        String::new()
                    } else if i % 5 != 0 {
                        String::new()
                    } else {
                        format!("q_{}", gid % 500)
                    };
                    let ok = (
                        if u_null { None } else { Some(u_val) },
                        if p_null { None } else { Some(p_val.clone()) },
                    );
                    *oracle_b.entry(ok).or_insert(0) += 1;
                    uids.push(u_val);
                    phs.push(p_val);
                }
                store
                    .ingest_columnar_segment_no_wal(
                        "q16_unique_nulls",
                        n,
                        vec![
                            (
                                "uid".into(),
                                BulkColumnInput::Int64 {
                                    values: uids,
                                    null_bm: Some(u_nbm),
                                },
                            ),
                            (
                                "phrase".into(),
                                BulkColumnInput::Str {
                                    values: phs,
                                    null_bm: Some(p_nbm),
                                },
                            ),
                        ],
                    )
                    .unwrap();
            }

            let oracle_rows_b: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = oracle_b
                .into_iter()
                .map(|((u, s), c)| {
                    (
                        vec![
                            u.map_or(JsonValue::Null, JsonValue::Int),
                            s.map_or(JsonValue::Null, JsonValue::String),
                        ],
                        vec![JsonValue::Int(c as i64)],
                    )
                })
                .collect();
            let tk_b = CtAggTopK {
                limit: 15,
                order_by: vec![
                    CtAggOrderKey { is_group_key: false, index: 0, desc: true },
                    CtAggOrderKey { is_group_key: true, index: 0, desc: false },
                    CtAggOrderKey { is_group_key: true, index: 1, desc: false },
                ],
            };
            let got_b = shape_d_v2_run(&store, "q16_unique_nulls", &[], &q16_keys, Some(&tk_b));
            let exp_b = shape_d_v2_apply_oracle_topk(oracle_rows_b, Some(&tk_b));
            assert_eq!(got_b, exp_b, "Q16 v2 nullable + unique TopK mismatch");

            // --- Case C: Strictly all-unique (every single key has exact count == 1) ---
            let schema_c = CustomTableSchema::new(
                "q16_all_ones",
                vec![
                    CustomColDef::new("uid", CustomColType::Int64),
                    CustomColDef::new("phrase", CustomColType::String),
                ],
                CustomTableEngine::MergeTree,
                vec!["uid".into()],
            );
            store.create_table(schema_c, false).unwrap();
            let mut oracle_c: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = Vec::new();
            for seg in 0..2usize {
                let uids: Vec<i64> = (0..1_000i64).map(|i| (seg as i64) * 10_000 + i).collect();
                let phs: Vec<String> = (0..1_000usize)
                    .map(|i| if i % 4 == 0 { "x".into() } else { String::new() })
                    .collect();
                for (&u, p) in uids.iter().zip(phs.iter()) {
                    oracle_c.push((
                        vec![JsonValue::Int(u), JsonValue::String(p.clone())],
                        vec![JsonValue::Int(1)],
                    ));
                }
                store
                    .ingest_columnar_segment_no_wal(
                        "q16_all_ones",
                        1_000,
                        vec![
                            ("uid".into(), BulkColumnInput::Int64 { values: uids, null_bm: None }),
                            ("phrase".into(), BulkColumnInput::Str { values: phs, null_bm: None }),
                        ],
                    )
                    .unwrap();
            }
            let got_c = shape_d_v2_run(&store, "q16_all_ones", &[], &q16_keys, Some(&tk_b));
            let exp_c = shape_d_v2_apply_oracle_topk(oracle_c, Some(&tk_b));
            assert_eq!(got_c, exp_c, "Q16 v2 all-unique (max count=1) mismatch");
        }));

        TEST_TOPK_SKETCH_MIN_ITEMS.store(prev_min, AtomicOrdering::Relaxed);
        drop(store);
        let _ = fs::remove_dir_all(&dir);
        if let Err(e) = result {
            std::panic::resume_unwind(e);
        }
    }

    #[test]
    fn test_shape_d_v2_q18_radix_v2_exhaustive_parity_vs_bruteforce() {
        let _counter_guard = SHAPE_D_TEST_COUNTER_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = shape_d_v2_temp_dir("q18_v2_parity");
        let store = CustomTableStore::open(&dir).unwrap();

        let prev_min = TEST_TOPK_SKETCH_MIN_ITEMS.swap(8, AtomicOrdering::Relaxed);
        TEST_TOPK_SKETCH_PART_HITS.store(0, AtomicOrdering::Relaxed);
        TEST_SAME_MINUTE_BLOCKS.store(0, AtomicOrdering::Relaxed);

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // --- Case A: GCD-scaled 1e9 ns timestamps + same-minute BP128 blocks + ties + OFFSET ---
            let schema_a = CustomTableSchema::new(
                "q18_gcd_ns",
                vec![
                    CustomColDef::new("uid", CustomColType::Int64),
                    CustomColDef::new("ev_time", CustomColType::DateTime(None)),
                    CustomColDef::new("phrase", CustomColType::String),
                ],
                CustomTableEngine::MergeTree,
                vec!["uid".into(), "ev_time".into()],
            );
            store.create_table(schema_a, false).unwrap();

            type Q18OracleKey = (Option<i64>, Option<i64>, Option<String>);
            let mut oracle_a: HashMap<Q18OracleKey, u64> = HashMap::new();
            let base_ns: i64 = 1_374_000_000_000_000_000; // exact 1e9-divisible ns!
            let mut seg_data: Vec<(Vec<i64>, Vec<i64>, Vec<String>)> =
                (0..4).map(|_| (Vec::new(), Vec::new(), Vec::new())).collect();
            let mut push_q18 = |seg: usize, u: i64, ts: i64, ph: &str| {
                seg_data[seg].0.push(u);
                seg_data[seg].1.push(ts);
                seg_data[seg].2.push(ph.to_string());
                let m = epoch_i64_to_minute_of_hour(ts);
                *oracle_a
                    .entry((Some(u), Some(m), Some(ph.to_string())))
                    .or_insert(0) += 1;
            };

            // Same-minute 256-row blocks (all within second 0..59 of minute 7!) -> triggers O(1) same-minute skip!
            for c in 0..256i64 {
                push_q18(
                    0,
                    500 + (c % 2),
                    base_ns + (7 * 60 + (c % 60)) * 1_000_000_000,
                    "",
                );
            }
            // Heavy hitters + exact ties at count 15 & count 255 crossing minute boundaries (59 -> 0)
            for t in 0..12i64 {
                let min_idx = if t % 2 == 0 { 59 } else { 0 };
                let ph = if t < 9 { "" } else { "search_hit" };
                for c in 0..255i64 {
                    let ts = base_ns + (min_idx * 60 + (c % 60)) * 1_000_000_000;
                    push_q18((c as usize + t as usize) % 4, 10_000 + t, ts, ph);
                }
            }
            for (idx, &cnt) in [14i64, 15, 16, 254, 256, 320].iter().enumerate() {
                for c in 0..cnt {
                    let ts = base_ns + (42 * 60 + (c % 60)) * 1_000_000_000;
                    push_q18((c as usize) % 4, 20_000 + idx as i64, ts, "");
                }
            }
            // 10,000 long-tail rows with random minutes & phrases
            let mut rng = 0x517C_C1B7_2722_0A95u64;
            let phrases = ["", "", "", "", "", "", "q18_a", "q18_b", "q18_c"];
            for i in 0..10_000usize {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let u = 500_000 + (rng % 7_000) as i64;
                let sec_off = (rng >> 16) % 7_200;
                let ts = base_ns + (sec_off as i64) * 1_000_000_000;
                let ph = phrases[(rng >> 32) as usize % phrases.len()];
                push_q18(i % 4, u, ts, ph);
            }

            for (uids, evs, phs) in seg_data {
                let n = uids.len();
                store
                    .ingest_columnar_segment_no_wal(
                        "q18_gcd_ns",
                        n,
                        vec![
                            ("uid".into(), BulkColumnInput::Int64 { values: uids, null_bm: None }),
                            (
                                "ev_time".into(),
                                BulkColumnInput::Int64 {
                                    values: evs,
                                    null_bm: None,
                                },
                            ),
                            ("phrase".into(), BulkColumnInput::Str { values: phs, null_bm: None }),
                        ],
                    )
                    .unwrap();
            }

            let oracle_rows_a: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = oracle_a
                .into_iter()
                .map(|((u, m, s), c)| {
                    (
                        vec![
                            u.map_or(JsonValue::Null, JsonValue::Int),
                            m.map_or(JsonValue::Null, JsonValue::Int),
                            s.map_or(JsonValue::Null, JsonValue::String),
                        ],
                        vec![JsonValue::Int(c as i64)],
                    )
                })
                .collect();

            let q18_keys = [
                CustomGroupKey::Column("uid".into()),
                CustomGroupKey::ExtractMinute("ev_time".into()),
                CustomGroupKey::Column("phrase".into()),
            ];
            for lim in [10usize, 22usize] {
                let tk = CtAggTopK {
                    limit: lim,
                    order_by: vec![
                        CtAggOrderKey { is_group_key: false, index: 0, desc: true },
                        CtAggOrderKey { is_group_key: true, index: 0, desc: false },
                        CtAggOrderKey { is_group_key: true, index: 1, desc: false },
                        CtAggOrderKey { is_group_key: true, index: 2, desc: false },
                    ],
                };
                let got = shape_d_v2_run(&store, "q18_gcd_ns", &[], &q18_keys, Some(&tk));
                let exp = shape_d_v2_apply_oracle_topk(oracle_rows_a.clone(), Some(&tk));
                assert_eq!(got, exp, "Q18 v2 Top-{lim} mismatch");
            }
            assert!(
                TEST_TOPK_SKETCH_PART_HITS.load(AtomicOrdering::Relaxed) > 0,
                "8-bit TopKCountSketch must fire during Q18 DESC Top-K!"
            );
            assert!(
                TEST_SAME_MINUTE_BLOCKS.load(AtomicOrdering::Relaxed) > 0,
                "same-minute BP128 block skip must fire during Q18!"
            );

            // --- Case B: Negative / pre-1970 timestamps + NULLs in all 3 columns ---
            let schema_b = CustomTableSchema::new(
                "q18_neg_nulls",
                vec![
                    CustomColDef::new("uid", CustomColType::Nullable(Box::new(CustomColType::Int64))),
                    CustomColDef::new(
                        "ev_time",
                        CustomColType::Nullable(Box::new(CustomColType::Int64)),
                    ),
                    CustomColDef::new(
                        "phrase",
                        CustomColType::Nullable(Box::new(CustomColType::String)),
                    ),
                ],
                CustomTableEngine::MergeTree,
                vec![],
            );
            store.create_table(schema_b, false).unwrap();

            let mut oracle_b: HashMap<Q18OracleKey, u64> = HashMap::new();
            let special_ts: [i64; 10] = [
                -1,
                -59,
                -60,
                -61,
                -3600,
                -3601,
                0,
                59,
                60,
                -1_374_000_000_000_000_000,
            ];
            for seg in 0..3usize {
                let n = 1_200usize;
                let mut uids = Vec::with_capacity(n);
                let mut evs = Vec::with_capacity(n);
                let mut phs = Vec::with_capacity(n);
                let mut u_nbm = vec![0u8; n.div_ceil(8)];
                let mut e_nbm = vec![0u8; n.div_ceil(8)];
                let mut p_nbm = vec![0u8; n.div_ceil(8)];
                for i in 0..n {
                    let u_null = i % 17 == 0;
                    let e_null = i % 19 == 0;
                    let p_null = i % 23 == 0;
                    let u = if u_null {
                        u_nbm[i >> 3] |= 1u8 << (i & 7);
                        0
                    } else {
                        ((seg * 3 + i) % 40) as i64 - 20
                    };
                    let ts = if e_null {
                        e_nbm[i >> 3] |= 1u8 << (i & 7);
                        0
                    } else if i % 3 == 0 {
                        special_ts[i % special_ts.len()]
                    } else {
                        -86_400 + (i as i64) * 37
                    };
                    let ph = if p_null {
                        p_nbm[i >> 3] |= 1u8 << (i & 7);
                        String::new()
                    } else if i % 4 != 0 {
                        String::new()
                    } else {
                        format!("p{}", i % 9)
                    };
                    let ok = (
                        if u_null { None } else { Some(u) },
                        if e_null {
                            None
                        } else {
                            Some(epoch_i64_to_minute_of_hour(ts))
                        },
                        if p_null { None } else { Some(ph.clone()) },
                    );
                    *oracle_b.entry(ok).or_insert(0) += 1;
                    uids.push(u);
                    evs.push(ts);
                    phs.push(ph);
                }
                store
                    .ingest_columnar_segment_no_wal(
                        "q18_neg_nulls",
                        n,
                        vec![
                            (
                                "uid".into(),
                                BulkColumnInput::Int64 {
                                    values: uids,
                                    null_bm: Some(u_nbm),
                                },
                            ),
                            (
                                "ev_time".into(),
                                BulkColumnInput::Int64 {
                                    values: evs,
                                    null_bm: Some(e_nbm),
                                },
                            ),
                            (
                                "phrase".into(),
                                BulkColumnInput::Str {
                                    values: phs,
                                    null_bm: Some(p_nbm),
                                },
                            ),
                        ],
                    )
                    .unwrap();
            }

            let oracle_rows_b: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = oracle_b
                .into_iter()
                .map(|((u, m, s), c)| {
                    (
                        vec![
                            u.map_or(JsonValue::Null, JsonValue::Int),
                            m.map_or(JsonValue::Null, JsonValue::Int),
                            s.map_or(JsonValue::Null, JsonValue::String),
                        ],
                        vec![JsonValue::Int(c as i64)],
                    )
                })
                .collect();
            let tk_b = CtAggTopK {
                limit: 18,
                order_by: vec![
                    CtAggOrderKey { is_group_key: false, index: 0, desc: true },
                    CtAggOrderKey { is_group_key: true, index: 0, desc: false },
                    CtAggOrderKey { is_group_key: true, index: 1, desc: false },
                    CtAggOrderKey { is_group_key: true, index: 2, desc: false },
                ],
            };
            let got_b = shape_d_v2_run(&store, "q18_neg_nulls", &[], &q18_keys, Some(&tk_b));
            let exp_b = shape_d_v2_apply_oracle_topk(oracle_rows_b, Some(&tk_b));
            assert_eq!(got_b, exp_b, "Q18 v2 negative pre-1970 + NULLs mismatch");
        }));

        TEST_TOPK_SKETCH_MIN_ITEMS.store(prev_min, AtomicOrdering::Relaxed);
        drop(store);
        let _ = fs::remove_dir_all(&dir);
        if let Err(e) = result {
            std::panic::resume_unwind(e);
        }
    }
}
