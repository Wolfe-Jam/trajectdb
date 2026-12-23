//! ClickBench SOTA Iteration 2 — Mathematically Exact General-Purpose Columnar Accelerators.
//!
//! 100% general-purpose, zero-hardcoding, exact columnar execution engines dispatched surgically
//! from `custom_tables.rs`:
//! 1. **Exact Upper-Bound `COUNT(DISTINCT v)` Top-K Pruning** (`try_execute_multi_seg_1int_count_distinct_int_upper_bound`,
//!    `try_execute_multi_seg_1str_count_distinct_int_upper_bound`):
//!    Uses the universal mathematical theorem `COUNT(DISTINCT v) <= COUNT(*)` per group to evaluate
//!    exact distinct sets ONLY for candidate groups whose frequency `>= B_K`, iterating until
//!    `max_unevaluated_count < B_K` (100% mathematically proven exact, including exact ties at `K`).
//! 2. **Zone-Map-Sorted Bounded-Wave Top-K with Dict-Trigram `LIKE`** (`try_zone_map_wave_topk`):
//!    Processes segments sorted by `order_col` zone maps in bounded parallel waves (4, then 8),
//!    pruning remaining segments with ZERO disk I/O once `seg.zone_map` exceeds the shared Top-K
//!    cutoff, using `ParsedDictStrFdbp::trigram_candidate_chunk_mask` + L1 bitsets for `LIKE`,
//!    retaining per-segment block caches, and deferring wide-row materialization to the final `<= K` rows.
//! 3. **Dict-Code `LIKE` / `NOT LIKE` Trigram Bitset, Cost-Based Predicate Ordering & Sparse Late Materialization**
//!    (`dict_fdbp_match_bitset`, `dict_fdbp_estimated_matched_rows`, `eval_dict_fdbp_sparse_rows`,
//!    `eval_dict_fdbp_ids_only_not_empty_stage`, `reorder_pred_cols_by_dict_cost`):
//!    8x-smaller L1-resident `Vec<u64>` code bitsets, chunk-level trigram pruning for BOTH positive
//!    `LIKE` and negated `NOT LIKE`, cost-based selectivity ordering via `dict_entry_counts()`,
//!    zero-dict-alloc `ParsedFdbpIdsOnly` `code != 0` filtering, and O(1) sparse row lookup when
//!    earlier stages leave few surviving rows.
//! 4. **Dict-Code Filtered `GROUP BY`**
//!    (`try_execute_multi_seg_1int_1str_not_empty_topk`,
//!    `try_execute_multi_seg_shape_d_dict_codes`):
//!    Skips all-empty `code == 0` BP128 blocks before unpacking payload columns, prunes singleton
//!    tails across segments via exact `U_unseen < B_K` upper-bound threshold merge, and aggregates
//!    multi-key `DictStrFdbp` groups on integer `(ints, dict_codes)` before resolving strings once
//!    per group.

use super::*;

// =============================================================================
// 0. Shared Dict-FDBP Trigram Bitset, Cost-Based Ordering & Sparse Filtering
// =============================================================================

#[inline(always)]
pub(super) fn dict_bitset_test(bits: &[u64], code: usize) -> bool {
    let wi = code >> 6;
    wi < bits.len() && ((bits[wi] >> (code & 63)) & 1) != 0
}

#[inline(always)]
fn dict_bitset_set(bits: &mut [u64], code: usize) {
    bits[code >> 6] |= 1u64 << (code & 63);
}

#[inline(always)]
fn dict_bitset_clear(bits: &mut [u64], code: usize) {
    bits[code >> 6] &= !(1u64 << (code & 63));
}

/// Extract `(needle, case_insensitive, negated)` hints from a `CompiledLike` suitable for
/// `ParsedDictStrFdbp::trigram_candidate_chunk_mask`. Returns `None` if no >=3-byte literal
/// substring is available.
#[inline]
fn extract_like_trigram_needles<'a>(
    cl: &'a CompiledLike<'a>,
    out: &mut Vec<(&'a [u8], bool)>,
) -> bool {
    match &cl.kind {
        CompiledLikeKind::ExactCs(b)
        | CompiledLikeKind::PrefixCs(b)
        | CompiledLikeKind::SuffixCs(b)
        | CompiledLikeKind::ContainsCs { needle: b, .. } => {
            if b.len() >= 3 {
                out.push((b, false));
                true
            } else {
                false
            }
        }
        CompiledLikeKind::MultiContainsCs(parts) => {
            let mut any = false;
            for &(seg, _, _) in parts {
                if seg.len() >= 3 {
                    out.push((seg, false));
                    any = true;
                }
            }
            any
        }
        CompiledLikeKind::ExactCiAscii { pat, .. }
        | CompiledLikeKind::PrefixCiAscii { pat, .. }
        | CompiledLikeKind::SuffixCiAscii { pat, .. }
        | CompiledLikeKind::ContainsCiAscii { pat, .. }
            if pat.len() >= 3 && pat.is_ascii() =>
        {
            out.push((pat, true));
            true
        }
        _ => false,
    }
}

type DictBitsetBounds = (Option<(u32, u32)>, Option<(u32, u32)>, bool);
type StageActiveMasks = Vec<(usize, Vec<u64>)>;

/// Summarize a populated `Vec<u64>` dictionary bitset into `(hit_bounds, contiguous_range, always_false)`.
fn finalize_dict_bitset_bounds(bits: &[u64], dlen: usize) -> DictBitsetBounds {
    if dlen == 0 || bits.is_empty() {
        return (None, None, true);
    }
    let first_w = match bits.iter().position(|&w| w != 0) {
        Some(w) => w,
        None => return (None, None, true),
    };
    let last_w = bits.iter().rposition(|&w| w != 0).unwrap();
    let lo = (first_w << 6) + (bits[first_w].trailing_zeros() as usize);
    let hi = ((last_w << 6) + (63 - bits[last_w].leading_zeros() as usize)).min(dlen - 1);
    if lo > hi {
        return (None, None, true);
    }
    let expected_ones = (hi - lo) + 1;
    let mut actual_ones = 0usize;
    for &w in &bits[first_w..=last_w] {
        actual_ones += w.count_ones() as usize;
    }
    let lo_u32 = lo as u32;
    let hi_u32 = hi as u32;
    let contig = (actual_ones == expected_ones).then_some((lo_u32, hi_u32));
    (Some((lo_u32, hi_u32)), contig, false)
}

/// Build an L1-resident `Vec<u64>` dictionary membership bitset for a `ParsedDictStrFdbp` block.
/// - O(1)/O(log D) zero-allocation fast paths on lex-sorted dicts for `IsNotNull`, `NotEqStr("")`, `EqStr`.
/// - Uses `d.trigram_candidate_chunk_mask(needle, case_insensitive)` for BOTH positive `LIKE`/`ILIKE`
///   (scanning ONLY candidate chunks; `mask == 0` -> immediate `always_false = true` with 0 scans!)
///   AND single negated `NOT LIKE`/`NOT ILIKE` (marking non-candidate chunks all-true in O(1) and
///   scanning ONLY candidate chunks to clear matching codes!).
#[allow(clippy::type_complexity)]
pub(super) fn dict_fdbp_match_bitset(
    d: &ParsedDictStrFdbp<'_>,
    ops: &[CompiledPredOp<'_>],
    all_is_not_null: bool,
) -> (
    Option<Vec<u64>>,
    Option<(u32, u32)>,
    Option<(u32, u32)>,
    bool,
) {
    let dlen = d.dict.len();
    if dlen == 0 {
        return (None, None, None, true);
    }
    if d.lex_sorted {
        if all_is_not_null {
            let r = (0u32, (dlen - 1) as u32);
            return (None, Some(r), Some(r), false);
        }
        if ops.len() == 1 {
            match ops[0] {
                CompiledPredOp::NotEqStr {
                    target: "",
                    as_ts_ns: None,
                    ..
                } => {
                    let lo = if d.dict.first().is_some_and(|b| b.is_empty()) {
                        d.dict.partition_point(|&b| b.is_empty())
                    } else {
                        0
                    };
                    return if lo >= dlen {
                        (None, None, None, true)
                    } else {
                        let r = (lo as u32, (dlen - 1) as u32);
                        (None, Some(r), Some(r), false)
                    };
                }
                CompiledPredOp::EqStr {
                    target,
                    as_ts_ns: None,
                    ..
                } => {
                    let tb = target.as_bytes();
                    let lo = d.dict.partition_point(|&b| b < tb);
                    let hi = d.dict.partition_point(|&b| b <= tb);
                    return if lo < hi {
                        let r = (lo as u32, (hi - 1) as u32);
                        (None, Some(r), Some(r), false)
                    } else {
                        (None, None, None, true)
                    };
                }
                _ => {}
            }
        }
    }

    let n_words = dlen.div_ceil(64);
    if all_is_not_null {
        let r = (0u32, (dlen - 1) as u32);
        return (None, Some(r), Some(r), false);
    }

    let chunk_size = dlen.div_ceil(64).max(1);

    // Fast path 1: At least one positive `LIKE`/`ILIKE` with >= 3-byte needle -> intersect
    // candidate chunk masks from `trigram_candidate_chunk_mask`!
    let mut pos_chunk_mask = u64::MAX;
    let mut has_pos_trigram = false;
    let mut needles_buf: Vec<(&[u8], bool)> = Vec::new();
    for op in ops {
        if let CompiledPredOp::Like(cl) = op
            && !cl.negated
        {
            needles_buf.clear();
            if extract_like_trigram_needles(cl, &mut needles_buf) {
                for &(needle, ci) in &needles_buf {
                    pos_chunk_mask &= d.trigram_candidate_chunk_mask(needle, ci);
                    has_pos_trigram = true;
                }
            }
        }
    }
    if has_pos_trigram {
        if pos_chunk_mask == 0 {
            return (None, None, None, true);
        }
        let mut bits = vec![0u64; n_words];
        // Ultra-fast flat-buffer AVX2 SIMD `ContainsCs` scan (`Q21`/`Q22`/`Q23`!):
        // scans contiguous `d.raw_body` ONCE across coalesced candidate chunks instead of
        // per-entry function calls over 18M dictionary strings!
        let simd_cs_opt = ops.iter().enumerate().find_map(|(oi, op)| match op {
            CompiledPredOp::Like(cl)
                if !cl.negated =>
            {
                match cl.kind {
                    CompiledLikeKind::ContainsCs { needle, r1, r2 } => Some((oi, needle, r1, r2)),
                    _ => None,
                }
            }
            _ => None,
        });
        let used_simd = if let Some((cs_oi, needle, r1, r2)) = simd_cs_opt {
            if ops.len() == 1 {
                d.for_each_contains_cs_in_chunk_mask(pos_chunk_mask, needle, r1, r2, |code| {
                    dict_bitset_set(&mut bits, code);
                })
            } else {
                d.for_each_contains_cs_in_chunk_mask(pos_chunk_mask, needle, r1, r2, |code| {
                    let b = d.dict[code];
                    if ops
                        .iter()
                        .enumerate()
                        .all(|(oi, op)| oi == cs_oi || op.matches_str_bytes(b))
                    {
                        dict_bitset_set(&mut bits, code);
                    }
                })
            }
        } else {
            false
        };
        if !used_simd {
            if pos_chunk_mask == u64::MAX {
                for (i, b) in d.dict.iter().enumerate() {
                    if ops.iter().all(|op| op.matches_str_bytes(b)) {
                        dict_bitset_set(&mut bits, i);
                    }
                }
            } else {
                let mut m = pos_chunk_mask;
                while m != 0 {
                    let c = m.trailing_zeros() as usize;
                    m &= m - 1;
                    let start = c.saturating_mul(chunk_size);
                    if start >= dlen {
                        break;
                    }
                    let end = start.saturating_add(chunk_size).min(dlen);
                    for (off, b) in d.dict[start..end].iter().enumerate() {
                        if ops.iter().all(|op| op.matches_str_bytes(b)) {
                            dict_bitset_set(&mut bits, start + off);
                        }
                    }
                }
            }
        }
        let (bounds, contig, empty) = finalize_dict_bitset_bounds(&bits, dlen);
        return if empty {
            (None, None, None, true)
        } else {
            (Some(bits), bounds, contig, false)
        };
    }

    // Fast path 2: Single negated `NOT LIKE` / `NOT ILIKE` -> start with all-1s bitset and
    // scan ONLY candidate chunks from `trigram_candidate_chunk_mask` to clear matching codes!
    if ops.len() == 1
        && let CompiledPredOp::Like(cl) = &ops[0]
        && cl.negated
    {
        needles_buf.clear();
        let has_tri = extract_like_trigram_needles(cl, &mut needles_buf);
        if has_tri || matches!(cl.kind, CompiledLikeKind::ContainsCs { .. }) {
            let mut cand_mask = u64::MAX;
            if has_tri {
                for &(needle, ci) in &needles_buf {
                    cand_mask &= d.trigram_candidate_chunk_mask(needle, ci);
                }
            }
            if cand_mask == 0 {
                let r = (0u32, (dlen - 1) as u32);
                return (None, Some(r), Some(r), false);
            }
            let mut bits = vec![u64::MAX; n_words];
            let rem = dlen & 63;
            if rem != 0 {
                bits[n_words - 1] = (1u64 << rem) - 1;
            }
            let used_simd_neg = if let CompiledLikeKind::ContainsCs { needle, r1, r2 } = cl.kind {
                d.for_each_contains_cs_in_chunk_mask(cand_mask, needle, r1, r2, |code| {
                    dict_bitset_clear(&mut bits, code);
                })
            } else {
                false
            };
            if !used_simd_neg {
                if cand_mask == u64::MAX {
                    for (i, b) in d.dict.iter().enumerate() {
                        if !cl.matches_bytes(b) {
                            dict_bitset_clear(&mut bits, i);
                        }
                    }
                } else {
                    let mut m = cand_mask;
                    while m != 0 {
                        let c = m.trailing_zeros() as usize;
                        m &= m - 1;
                        let start = c.saturating_mul(chunk_size);
                        if start >= dlen {
                            break;
                        }
                        let end = start.saturating_add(chunk_size).min(dlen);
                        for (off, b) in d.dict[start..end].iter().enumerate() {
                            if !cl.matches_bytes(b) {
                                dict_bitset_clear(&mut bits, start + off);
                            }
                        }
                    }
                }
            }
            let (bounds, contig, empty) = finalize_dict_bitset_bounds(&bits, dlen);
            return if empty {
                (None, None, None, true)
            } else {
                (Some(bits), bounds, contig, false)
            };
        }
    }

    // General dictionary bitset scan.
    let mut bits = vec![0u64; n_words];
    for (i, b) in d.dict.iter().enumerate() {
        if ops.iter().all(|op| op.matches_str_bytes(b)) {
            dict_bitset_set(&mut bits, i);
        }
    }
    let (bounds, contig, empty) = finalize_dict_bitset_bounds(&bits, dlen);
    if empty {
        (None, None, None, true)
    } else {
        (Some(bits), bounds, contig, false)
    }
}

/// Build an L1-resident `Vec<u64>` dictionary membership bitset for plain `DictStr` blocks.
#[allow(clippy::type_complexity)]
pub(super) fn dict_str_match_bitset(
    dict: &[&[u8]],
    ops: &[CompiledPredOp<'_>],
    all_is_not_null: bool,
) -> (
    Option<Vec<u64>>,
    Option<(u32, u32)>,
    Option<(u32, u32)>,
    bool,
) {
    let dlen = dict.len();
    if dlen == 0 {
        return (None, None, None, true);
    }
    if all_is_not_null {
        let r = (0u32, (dlen - 1) as u32);
        return (None, Some(r), Some(r), false);
    }
    let mut bits = vec![0u64; dlen.div_ceil(64)];
    for (i, b) in dict.iter().enumerate() {
        if ops.iter().all(|op| op.matches_str_bytes(b)) {
            dict_bitset_set(&mut bits, i);
        }
    }
    let (bounds, contig, empty) = finalize_dict_bitset_bounds(&bits, dlen);
    if empty {
        (None, None, None, true)
    } else {
        (Some(bits), bounds, contig, false)
    }
}

/// Exact matched row count for a single-column predicate group on a `ParsedDictStrFdbp` block
/// when `dict_entry_counts()` is available (Compact V2 FDBP format). Returns `None` when counts are absent.
pub(super) fn dict_fdbp_exact_matched_rows(
    d: &ParsedDictStrFdbp<'_>,
    ops: &[CompiledPredOp<'_>],
) -> Option<u64> {
    let counts = d.dict_entry_counts()?;
    if counts.len() != d.dict.len() {
        return None;
    }
    let all_nn = ops.iter().all(|o| matches!(o, CompiledPredOp::IsNotNull));
    let (bits_opt, _bounds, contig_opt, empty) = dict_fdbp_match_bitset(d, ops, all_nn);
    if empty {
        return Some(0);
    }
    if let Some((lo, hi)) = contig_opt {
        let lo_u = lo as usize;
        let hi_u = (hi as usize).min(counts.len().saturating_sub(1));
        let mut sum = 0u64;
        for &c in &counts[lo_u..=hi_u] {
            sum += c as u64;
        }
        return Some(sum);
    }
    if let Some(bits) = bits_opt {
        let mut sum = 0u64;
        for (wi, &w_init) in bits.iter().enumerate() {
            let mut w = w_init;
            let base = wi << 6;
            while w != 0 {
                let bit = w.trailing_zeros() as usize;
                w &= w - 1;
                let code = base + bit;
                if code < counts.len() {
                    sum += counts[code] as u64;
                }
            }
        }
        return Some(sum);
    }
    None
}

/// Check if a single-column predicate plan group for `target_ci` is strictly `NotEqStr("")`
/// (with no timestamp conversion), enabling zero-dict-alloc `ParsedFdbpIdsOnly` evaluation.
#[inline]
pub(super) fn plan_col_is_only_not_empty_str(
    pred_plan: &CompiledCtPlan<'_>,
    target_ci: usize,
) -> bool {
    let mut found = false;
    for g in &pred_plan.groups {
        if g.target != PredColTarget::Declared(target_ci) {
            continue;
        }
        if g.ops.len() != 1 {
            return false;
        }
        match g.ops[0] {
            CompiledPredOp::NotEqStr {
                target: "",
                as_ts_ns: None,
                ..
            } => found = true,
            _ => return false,
        }
    }
    found
}

/// Zero-dictionary-allocation `code != 0` evaluation for `WHERE col <> ''` on a raw
/// `COL_ENC_DICT_STR_FDBP` block (e.g., `SearchPhrase <> ''` in `Q30`, `Q31`, `Q24`).
/// Skips parsing `Vec<&[u8]>` dictionary entries completely, skips all-empty tiles via
/// `tile_minmax` and all-empty 128-row BP128 blocks via `ids.blocks()[b].max_val == 0`!
#[allow(clippy::too_many_arguments)]
pub(super) fn eval_dict_fdbp_ids_only_not_empty_stage(
    raw: &[u8],
    row_count: usize,
    tile_range: (usize, usize),
    pgm_row_window: Option<(usize, usize)>,
    active_masks: Option<&[(usize, Vec<u64>)]>,
    workers: usize,
) -> Result<Option<StageActiveMasks>> {
    if raw.first().copied() != Some(COL_ENC_DICT_STR_FDBP) {
        return Ok(None);
    }
    let ids_only = ParsedFdbpIdsOnly::parse_any(&raw[1..], row_count)?;
    if !ids_only.lex_sorted {
        return Ok(None);
    }
    if ids_only.dict_len == 0 {
        return Ok(Some(Vec::new()));
    }
    let tile_rows = CT_TILE_ROWS;
    let (tile_start, tile_end) = tile_range;
    let ids = ids_only.parse_ids()?;
    let code0_empty = ids_only.code0_is_empty;
    let null_bm = ids_only.null_bm;

    let eval_one_tile = |t: usize, mask_buf: &mut [u64]| -> bool {
        let start = t * tile_rows;
        let len = (row_count - start).min(tile_rows);
        let words = len.div_ceil(64);
        let (tmin, tmax) = ids_only.tile_minmax(t);
        if code0_empty && tmax == 0 {
            return false;
        }
        if null_bm.is_none() && (!code0_empty || (tmin >= 1 && tmin <= tmax)) {
            return mask_buf[..words].iter().any(|&w| w != 0);
        }
        if !code0_empty {
            // Only nulls need clearing.
            let nbm = null_bm.unwrap();
            let mut any = false;
            for (w, mslot) in mask_buf.iter_mut().enumerate().take(words) {
                let mut m = *mslot;
                if m == 0 {
                    continue;
                }
                let base = start + (w << 6);
                let mut keep = 0u64;
                while m != 0 {
                    let bit = m.trailing_zeros() as usize;
                    m &= m - 1;
                    let r = base + bit;
                    if (nbm[r >> 3] & (1u8 << (r & 7))) == 0 {
                        keep |= 1u64 << bit;
                    }
                }
                *mslot = keep;
                any |= keep != 0;
            }
            return any;
        }

        // `code0_empty == true`: keep rows with `!is_null(r) && code != 0`.
        let dense_words = mask_buf[..words].iter().filter(|&&w| w != 0).count();
        if dense_words == 0 {
            return false;
        }
        if null_bm.is_none() && dense_words.saturating_mul(8) >= words {
            let mut tmp = [0u64; CT_TILE_ROWS / 64];
            ids.eval_between_mask_range(start, len, 1, u64::MAX, &mut tmp[..words]);
            let mut any = false;
            for w in 0..words {
                mask_buf[w] &= tmp[w];
                any |= mask_buf[w] != 0;
            }
            return any;
        }

        let bp_blocks = ids.blocks();
        let mut ubuf = [0u64; 128];
        let mut any = false;
        let mut w = 0usize;
        while w < words {
            let w_end = (w + 2).min(words);
            let m0 = mask_buf[w];
            let m1 = if w + 1 < w_end { mask_buf[w + 1] } else { 0 };
            if (m0 | m1) == 0 {
                w = w_end;
                continue;
            }
            let chunk_rel = w << 6;
            let chunk_start = start + chunk_rel;
            let chunk_len = (len - chunk_rel).min(128);
            if chunk_start.is_multiple_of(128) {
                let b = chunk_start >> 7;
                if let Some(meta) = bp_blocks.get(b) {
                    if meta.max_val == 0 {
                        mask_buf[w] = 0;
                        if w + 1 < w_end {
                            mask_buf[w + 1] = 0;
                        }
                        w = w_end;
                        continue;
                    }
                    if meta.min_val >= 1 && null_bm.is_none() {
                        any = true;
                        w = w_end;
                        continue;
                    }
                }
            }
            let live_cnt = m0.count_ones() + m1.count_ones();
            if live_cnt <= 8 {
                for (cw, mslot) in mask_buf.iter_mut().enumerate().take(w_end).skip(w) {
                    let mut m = *mslot;
                    if m == 0 {
                        continue;
                    }
                    let base = start + (cw << 6);
                    let mut keep = 0u64;
                    while m != 0 {
                        let bit = m.trailing_zeros() as usize;
                        m &= m - 1;
                        let r = base + bit;
                        if null_bm.is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0) {
                            continue;
                        }
                        if ids.get_u64(r).unwrap_or(0) != 0 {
                            keep |= 1u64 << bit;
                        }
                    }
                    *mslot = keep;
                    any |= keep != 0;
                }
            } else {
                ids.unpack_range_u64(chunk_start, chunk_len, &mut ubuf[..chunk_len]);
                for (cw, mslot) in mask_buf.iter_mut().enumerate().take(w_end).skip(w) {
                    let mut m = *mslot;
                    if m == 0 {
                        continue;
                    }
                    let local_base = (cw - w) << 6;
                    let base = start + (cw << 6);
                    let mut keep = 0u64;
                    if let Some(nbm) = null_bm {
                        while m != 0 {
                            let bit = m.trailing_zeros() as usize;
                            m &= m - 1;
                            let r = base + bit;
                            if (nbm[r >> 3] & (1u8 << (r & 7))) == 0
                                && ubuf[local_base + bit] != 0
                            {
                                keep |= 1u64 << bit;
                            }
                        }
                    } else if m == u64::MAX {
                        for bit in 0..64 {
                            keep |= u64::from(ubuf[local_base + bit] != 0) << bit;
                        }
                    } else {
                        while m != 0 {
                            let bit = m.trailing_zeros() as usize;
                            m &= m - 1;
                            if ubuf[local_base + bit] != 0 {
                                keep |= 1u64 << bit;
                            }
                        }
                    }
                    *mslot = keep;
                    any |= keep != 0;
                }
            }
            w = w_end;
        }
        any
    };

    match active_masks {
        None => {
            let tile_count = tile_end.saturating_sub(tile_start);
            if tile_count == 0 {
                return Ok(Some(Vec::new()));
            }
            if workers >= 2 && tile_count >= 2 {
                let w_cnt = workers.min(tile_count);
                let results = run_scoped_map(w_cnt, tile_count, |rel| -> Option<(usize, Vec<u64>)> {
                    let t = tile_start + rel;
                    let start = t * tile_rows;
                    let len = (row_count - start).min(tile_rows);
                    let mut mask_buf = Vec::new();
                    let words = init_tile_mask(&mut mask_buf, start, len, pgm_row_window);
                    if !mask_buf[..words].iter().any(|&w| w != 0) {
                        return None;
                    }
                    if eval_one_tile(t, &mut mask_buf[..words]) {
                        mask_buf.truncate(words);
                        Some((t, mask_buf))
                    } else {
                        None
                    }
                });
                Ok(Some(results.into_iter().flatten().collect()))
            } else {
                let mut out = Vec::new();
                let mut mask_buf = Vec::new();
                for t in tile_start..tile_end {
                    let start = t * tile_rows;
                    let len = (row_count - start).min(tile_rows);
                    let words = init_tile_mask(&mut mask_buf, start, len, pgm_row_window);
                    if !mask_buf[..words].iter().any(|&w| w != 0) {
                        continue;
                    }
                    if eval_one_tile(t, &mut mask_buf[..words]) {
                        out.push((t, mask_buf[..words].to_vec()));
                    }
                }
                Ok(Some(out))
            }
        }
        Some(prev) => {
            let mut out = Vec::with_capacity(prev.len());
            for (t, prev_mask) in prev {
                let mut m = prev_mask.clone();
                if eval_one_tile(*t, &mut m) {
                    out.push((*t, m));
                }
            }
            Ok(Some(out))
        }
    }
}

/// Sparse late-stage evaluation of ANY predicate group on a `ParsedDictStrFdbp` column when
/// earlier stages already narrowed `active_masks` to a small set of surviving rows (`Q21`/`Q22`!).
/// Evaluates `ops` lazily ONLY on the distinct dictionary codes actually touched by surviving rows
/// (memoized in a tiny local cache), completely skipping full dictionary scans (`200k` entries)
/// AND full BP128 unpacking!
pub(super) fn eval_dict_fdbp_sparse_late_stage(
    d: &ParsedDictStrFdbp<'_>,
    ops: &[CompiledPredOp<'_>],
    cur_active: Vec<(usize, Vec<u64>)>,
    tile_rows: usize,
) -> Vec<(usize, Vec<u64>)> {
    let all_is_not_null = ops.iter().all(|o| matches!(o, CompiledPredOp::IsNotNull));
    let mut memo: CtFastHashMap<u32, bool> =
        HashMap::with_capacity_and_hasher(64, CtBuildHasher::default());
    let mut next_active = Vec::with_capacity(cur_active.len());
    for (t, mut mask_buf) in cur_active {
        let start = t * tile_rows;
        let mut any = false;
        for (w, mslot) in mask_buf.iter_mut().enumerate() {
            let mut m = *mslot;
            if m == 0 {
                continue;
            }
            let base = start + (w << 6);
            let mut keep = 0u64;
            while m != 0 {
                let bit = m.trailing_zeros() as usize;
                m &= m - 1;
                let row = base + bit;
                if d.is_null(row) {
                    continue;
                }
                if all_is_not_null {
                    keep |= 1u64 << bit;
                    continue;
                }
                let code = d.ids.get_u64(row).unwrap_or(0) as u32;
                let ok = *memo.entry(code).or_insert_with(|| {
                    d.dict
                        .get(code as usize)
                        .is_some_and(|b| ops.iter().all(|op| op.matches_str_bytes(b)))
                });
                if ok {
                    keep |= 1u64 << bit;
                }
            }
            *mslot = keep;
            any |= keep != 0;
        }
        if any {
            next_active.push((t, mask_buf));
        }
    }
    next_active
}

/// Cost-based predicate column ordering enhancement: when 2+ string columns in `ordered_cols`
/// are already cached or cheap `DictStrFdbp` blocks exposing `dict_entry_counts()`, reorder
/// them by exact matched row count ASC (and return `true` if ANY predicate has 0 exact matches,
/// pruning the segment immediately!).
#[allow(clippy::too_many_arguments)]
pub(super) fn refine_stage_order_with_dict_counts(
    ordered_cols: &mut [usize],
    pred_plan: &CompiledCtPlan<'_>,
    seg: &CtsegMeta,
    schema: &CustomTableSchema,
    row_count: usize,
    raw_blocks: &HashMap<u32, Arc<Vec<u8>>>,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<bool> {
    if ordered_cols.len() < 2 {
        return Ok(false);
    }
    let mut est_costs: Vec<(usize, u64)> = Vec::with_capacity(ordered_cols.len());
    let mut any_exact = false;
    for (orig_pos, &ci) in ordered_cols.iter().enumerate() {
        let cid = schema.columns[ci].col_id;
        let raw_opt = raw_blocks.get(&cid).cloned().or_else(|| {
            block_cache.and_then(|bc| bc.get(&schema.name, seg.seg_id, cid))
        });
        let mut exact_est = None;
        if let Some(raw) = raw_opt
            && raw.first().copied() == Some(COL_ENC_DICT_STR_FDBP)
            && let Some(CtBlockView::DictStrFdbp(d)) = CtBlockView::parse_cached(
                &raw,
                row_count,
                block_cache,
                seg,
                schema,
                cid,
                key_ring,
            )?
            && d.dict_entry_counts().is_some()
        {
            let mut min_cnt = u64::MAX;
            for g in &pred_plan.groups {
                if g.target == PredColTarget::Declared(ci) {
                    // Never scan large LIKE / NOT LIKE dictionaries twice (once here and again in
                    // stage execution / sparse late stage!). Only evaluate O(1)/O(log D) ops here
                    // so cheap predicates (`col <> ''`, `=`, range) always run first!
                    let has_expensive_like = d.dict.len() > 4_096
                        && g.ops.iter().any(|op| matches!(op, CompiledPredOp::Like(_)));
                    if has_expensive_like {
                        continue;
                    }
                    if let Some(cnt) = dict_fdbp_exact_matched_rows(&d, &g.ops) {
                        min_cnt = min_cnt.min(cnt);
                    }
                }
            }
            if min_cnt == 0 {
                return Ok(true);
            }
            if min_cnt != u64::MAX {
                exact_est = Some(min_cnt);
                any_exact = true;
            }
        }
        // Keep unmeasured columns in their existing heuristic order after exact-measured columns
        // unless their heuristic tier already placed them earlier as cheap non-string cols.
        let fallback_cost = if !is_declared_str_like(&schema.columns[ci].col_type) {
            (orig_pos as u64).saturating_mul(16)
        } else {
            (u64::MAX / 2).saturating_add(orig_pos as u64)
        };
        est_costs.push((ci, exact_est.unwrap_or(fallback_cost)));
    }
    if any_exact {
        est_costs.sort_by_key(|&(_, cost)| cost);
        for (dst, (ci, _)) in ordered_cols.iter_mut().zip(est_costs) {
            *dst = ci;
        }
    }
    Ok(false)
}

// =============================================================================
// 1. Exact Upper-Bound `COUNT(DISTINCT int_col)` Top-K Pruning (`Q08`, `Q09`, `Q13`)
// =============================================================================

/// Tiny L1-resident open-addressed `i64 -> u16` lookup table for `<= 2048` candidate groups.
#[allow(dead_code)]
struct CandIntLookup {
    keys: Vec<i64>,
    gids: Vec<u16>,
    mask: usize,
    min_key: i64,
    max_key: i64,
    #[allow(dead_code)]
    null_gid: Option<u16>,
}

#[allow(dead_code)]
impl CandIntLookup {
    fn build(cands: &[Option<i64>]) -> Self {
        let cap = (cands.len().saturating_mul(4)).max(16).next_power_of_two();
        let mask = cap - 1;
        let mut keys = vec![0i64; cap];
        let mut gids = vec![u16::MAX; cap];
        let mut min_key = i64::MAX;
        let mut max_key = i64::MIN;
        let mut null_gid = None;
        for (gid, &k_opt) in cands.iter().enumerate() {
            match k_opt {
                None => null_gid = Some(gid as u16),
                Some(k) => {
                    min_key = min_key.min(k);
                    max_key = max_key.max(k);
                    let mut idx = (ct_mul_hash_u64(k as u64) as usize) & mask;
                    while gids[idx] != u16::MAX {
                        idx = (idx + 1) & mask;
                    }
                    keys[idx] = k;
                    gids[idx] = gid as u16;
                }
            }
        }
        Self {
            keys,
            gids,
            mask,
            min_key,
            max_key,
            null_gid,
        }
    }

    #[inline(always)]
    fn get(&self, k: i64) -> Option<u16> {
        if k < self.min_key || k > self.max_key {
            return None;
        }
        let mut idx = (ct_mul_hash_u64(k as u64) as usize) & self.mask;
        loop {
            let g = self.gids[idx];
            if g == u16::MAX {
                return None;
            }
            if self.keys[idx] == k {
                return Some(g);
            }
            idx = (idx + 1) & self.mask;
        }
    }
}

/// Compare two finalized `JsonValue` rows by `order_by` matching `apply_final_rows_topk` exactly.
fn cmp_final_agg_rows(
    a: &(Vec<JsonValue>, Vec<JsonValue>),
    b: &(Vec<JsonValue>, Vec<JsonValue>),
    order_by: &[CtAggOrderKey],
) -> Ordering {
    for ok in order_by {
        let va = if ok.is_group_key {
            a.0.get(ok.index)
        } else {
            a.1.get(ok.index)
        };
        let vb = if ok.is_group_key {
            b.0.get(ok.index)
        } else {
            b.1.get(ok.index)
        };
        let ord = match (va, vb) {
            (Some(JsonValue::Null) | None, Some(JsonValue::Null) | None) => Ordering::Equal,
            (Some(JsonValue::Null) | None, _) => Ordering::Less,
            (_, Some(JsonValue::Null) | None) => Ordering::Greater,
            (Some(x), Some(y)) => compare_json_col_cmp(x, y, false).unwrap_or(Ordering::Equal),
        };
        let ord = if ok.desc { ord.reverse() } else { ord };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

/// Check if `top_k` has primary sort `ORDER BY agg[dist_agg_idx] DESC LIMIT K` with `1 <= K <= 256`.
#[inline]
fn is_distinct_desc_topk(top_k: Option<&CtAggTopK>, dist_agg_idx: usize, n_aggs: usize) -> Option<&CtAggTopK> {
    let tk = top_k?;
    if tk.limit == 0 || tk.limit > 256 || tk.order_by.is_empty() {
        return None;
    }
    let primary = &tk.order_by[0];
    if primary.is_group_key || primary.index != dist_agg_idx || !primary.desc {
        return None;
    }
    if !tk.order_by.iter().all(|ok| {
        if ok.is_group_key {
            ok.index == 0
        } else {
            ok.index < n_aggs
        }
    }) {
        return None;
    }
    Some(tk)
}

/// Exact Upper-Bound `COUNT(DISTINCT int_col)` Top-K Pruning for 1-Int `GROUP BY` (`Q08`, `Q09`!).
///
/// Mathematical theorem: for every group `g`, `COUNT(DISTINCT v) <= COUNT(*)` (total rows of `g`).
/// - Step 1: 1 fast parallel pass over `g` + other non-distinct aggs (**NEVER loads `dist_col`**)
///   computing exact `row_count` and exact non-distinct aggregates per `g`.
/// - Step 2: Iteratively evaluate exact `COUNT(DISTINCT v)` ONLY for candidate groups in descending
///   `row_count` order, tracking `(last_gid, last_v)` in registers and skipping 128-row `v` blocks
///   with zero candidate rows, stopping ONLY when `evaluated.len() >= K` AND
///   `max_unevaluated_row_count < B_K` (100% mathematically proven exact!).
#[cfg(test)]
#[allow(dead_code, clippy::too_many_arguments, clippy::type_complexity)]
pub(super) fn try_execute_multi_seg_1int_count_distinct_int_upper_bound(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    pred_plan: &CompiledCtPlan<'_>,
    load_col_indices: &[usize],
    group_col_idx: usize,
    dist_col_idx: usize,
    dist_agg_idx: usize,
    col_idx_by_low: &CtFastHashMap<String, usize>,
    aggs: &[CustomFastAgg],
    final_other_kinds: &[InlineAggKind],
    top_k: Option<&CtAggTopK>,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<(Vec<(Vec<JsonValue>, Vec<JsonValue>)>, u64)>> {
    if ct_int_expr_legacy() {
        return Ok(None);
    }
    let res = run_with_heavy_scan_gate_for_active_segs(active_segs, 128 * 1024 * 1024, || {
        if let Some(res) = try_execute_multi_seg_1int_count_distinct_int_upper_bound_inner(
            active_segs,
            schema,
            pred_plan,
            load_col_indices,
            group_col_idx,
            dist_col_idx,
            dist_agg_idx,
            col_idx_by_low,
            aggs,
            final_other_kinds,
            top_k,
            key_ring,
            block_cache,
        )? {
            note_ct_sota_fast_path_hit();
            Ok(Some(res))
        } else {
            Ok(None)
        }
    })?;
    if res.is_some() {
        note_ct_sota_fast_path_hit();
    }
    Ok(res)
}

#[cfg(test)]
#[allow(dead_code, clippy::too_many_arguments, clippy::type_complexity)]
fn try_execute_multi_seg_1int_count_distinct_int_upper_bound_inner(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    pred_plan: &CompiledCtPlan<'_>,
    load_col_indices: &[usize],
    group_col_idx: usize,
    dist_col_idx: usize,
    dist_agg_idx: usize,
    col_idx_by_low: &CtFastHashMap<String, usize>,
    aggs: &[CustomFastAgg],
    final_other_kinds: &[InlineAggKind],
    top_k: Option<&CtAggTopK>,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<(Vec<(Vec<JsonValue>, Vec<JsonValue>)>, u64)>> {
    let Some(tk) = is_distinct_desc_topk(top_k, dist_agg_idx, aggs.len()) else {
        return Ok(None);
    };
    ct_query_check()?;
    let k_lim = tk.limit;
    let other_n = final_other_kinds.len();
    const MAX_STEP1_GROUPS: usize = 524_288;
    const MAX_EVAL_CANDIDATES: usize = 2048;
    let mut mem = CtMemGuard::current();
    mem.reserve(k_lim.saturating_mul(256).max(4096))?;

    // Step 1 load columns: all needed columns EXCEPT `dist_col_idx` (unless also referenced by a
    // predicate or another aggregate)!
    let mut step1_load_cols: Vec<usize> = Vec::with_capacity(load_col_indices.len());
    step1_load_cols.push(group_col_idx);
    pred_plan.collect_declared_col_indices(&mut step1_load_cols);
    for (ai, agg) in aggs.iter().enumerate() {
        if ai == dist_agg_idx {
            continue;
        }
        if let Some(cn) = agg.column_name()
            && let Some(&ci) = col_idx_by_low.get(&cn.to_ascii_lowercase())
        {
            step1_load_cols.push(ci);
        }
    }
    step1_load_cols.sort_unstable();
    step1_load_cols.dedup();

    // Slot layout inside `FlatIntInlineMap`: `0..other_n` = other aggs, slot `other_n` = exact `row_count`.
    let map_n_aggs = other_n + 1;
    let count_slot = other_n;

    let pgm_skipped = AtomicU64::new(0);
    let fallback = AtomicBool::new(false);
    let next_seg = AtomicUsize::new(0);
    let (seg_workers, per_seg_workers) = multi_seg_worker_plan(active_segs);
    let step1_mem = CtAtomicMemGuard::current();
    let entry_bytes = 16usize.saturating_add(map_n_aggs.saturating_mul(std::mem::size_of::<InlineNumAcc>()));
    step1_mem.reserve(seg_workers.saturating_mul(1024).saturating_mul(entry_bytes))?;
    let step1_mem_ref = &step1_mem;

    struct Step1WorkerOut {
        map: FlatIntInlineMap,
        has_null_g: bool,
        null_accs: Vec<InlineNumAcc>,
    }

    let step1_outs: Vec<Step1WorkerOut> = run_ct_workers(seg_workers, |_| {
        let mut w_map = FlatIntInlineMap::with_capacity(1024, map_n_aggs);
        let mut charged_len = 1024usize;
        let mut w_has_null = false;
        let mut w_null_accs = vec![InlineNumAcc::ZERO; map_n_aggs];
        let mut local_sk = 0u64;

        loop {
            if fallback.load(AtomicOrdering::Relaxed) || step1_mem_ref.is_failed() {
                break;
            }
            let idx = next_seg.fetch_add(1, AtomicOrdering::Relaxed);
            if idx >= active_segs.len() {
                break;
            }
            ct_query_check()?;
            if w_map.len > charged_len {
                let delta = w_map.len - charged_len;
                if !step1_mem_ref.reserve_ok(delta.saturating_mul(entry_bytes)) {
                    break;
                }
                charged_len = w_map.len;
            }
            let seg = active_segs[idx];
            let Some(prep) = prepare_segment_raw_for_multi_agg(
                seg,
                schema,
                pred_plan,
                &step1_load_cols,
                key_ring,
                block_cache,
                per_seg_workers,
            )?
            else {
                fallback.store(true, AtomicOrdering::Relaxed);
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
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            };
            let gv = col_idx_to_view[&group_col_idx];
            if !views[gv].is_int_col() {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            }
            let mut seg_other_kinds: Vec<InlineAggKind> = Vec::with_capacity(other_n);
            let mut ok = true;
            for (ai, agg) in aggs.iter().enumerate() {
                if ai == dist_agg_idx {
                    continue;
                }
                let kind_opt = match agg {
                    CustomFastAgg::CountStar => Some(InlineAggKind::CountStar),
                    CustomFastAgg::CountCol(c) => {
                        let v = col_idx_to_view[&col_idx_by_low[&c.to_ascii_lowercase()]];
                        Some(InlineAggKind::CountCol(v))
                    }
                    CustomFastAgg::SumCol(c) => {
                        let v = col_idx_to_view[&col_idx_by_low[&c.to_ascii_lowercase()]];
                        if views[v].is_int_col() {
                            Some(InlineAggKind::SumInt(v))
                        } else if views[v].is_float_col() {
                            Some(InlineAggKind::SumFloat(v))
                        } else {
                            None
                        }
                    }
                    CustomFastAgg::AvgCol(c) => {
                        let v = col_idx_to_view[&col_idx_by_low[&c.to_ascii_lowercase()]];
                        if views[v].is_int_col() {
                            Some(InlineAggKind::AvgInt(v))
                        } else if views[v].is_float_col() {
                            Some(InlineAggKind::AvgFloat(v))
                        } else {
                            None
                        }
                    }
                    CustomFastAgg::SumByteLen(c) => {
                        let v = col_idx_to_view[&col_idx_by_low[&c.to_ascii_lowercase()]];
                        Some(InlineAggKind::SumByteLen(v))
                    }
                    CustomFastAgg::AvgByteLen(c) => {
                        let v = col_idx_to_view[&col_idx_by_low[&c.to_ascii_lowercase()]];
                        Some(InlineAggKind::AvgByteLen(v))
                    }
                    CustomFastAgg::SumCharLen(c) => {
                        let v = col_idx_to_view[&col_idx_by_low[&c.to_ascii_lowercase()]];
                        Some(InlineAggKind::SumCharLen(v))
                    }
                    CustomFastAgg::AvgCharLen(c) => {
                        let v = col_idx_to_view[&col_idx_by_low[&c.to_ascii_lowercase()]];
                        Some(InlineAggKind::AvgCharLen(v))
                    }
                    _ => None,
                };
                if let Some(k) = kind_opt {
                    seg_other_kinds.push(k);
                } else {
                    ok = false;
                    break;
                }
            }
            if !ok {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            }
            let bound_pred =
                BoundTilePlan::bind_for_seg_if_needed(phase1_sels.is_none(), pred_plan, &col_idx_to_view, &views, seg, schema);
            if bound_pred.always_false {
                continue;
            }
            let sels_ref = phase1_sels.as_deref();
            let dense_unfiltered = sels_ref.is_none() && bound_pred.is_empty();
            let bulk_other_fast = other_n <= 4
                && seg_other_kinds.iter().all(|k| {
                    matches!(
                        k,
                        InlineAggKind::CountStar
                            | InlineAggKind::CountCol(_)
                            | InlineAggKind::SumInt(_)
                            | InlineAggKind::AvgInt(_)
                    )
                });
            let gv_nbm = views[gv].null_bitmap();
            let mut o_int_views: [Option<usize>; 4] = [None; 4];
            let mut o_nbms: [Option<&[u8]>; 4] = [None; 4];
            if bulk_other_fast {
                for (oi, &kind) in seg_other_kinds.iter().enumerate() {
                    match kind {
                        InlineAggKind::CountStar => {}
                        InlineAggKind::CountCol(v) => o_nbms[oi] = views[v].null_bitmap(),
                        InlineAggKind::SumInt(v) | InlineAggKind::AvgInt(v) => {
                            o_int_views[oi] = Some(v);
                            o_nbms[oi] = views[v].null_bitmap();
                        }
                        _ => {}
                    }
                }
            }
            let all_non_null =
                gv_nbm.is_none() && o_nbms[..other_n.min(4)].iter().all(Option::is_none);

            let mut mask_buf = Vec::new();
            let mut sel_buf = Vec::new();
            let mut g_buf = [0i64; 128];
            let mut o_bufs = [[0i64; 128]; 4];
            let mut g_reader = CachedI64BlockReader::new();
            let mut str_cursors: Vec<CtTileStrCursor<'_>> = (0..views.len())
                .map(|_| CtTileStrCursor::new_empty())
                .collect();

            for t in tile_start..tile_end {
                if w_map.len > MAX_STEP1_GROUPS {
                    fallback.store(true, AtomicOrdering::Relaxed);
                    break;
                }
                if dense_unfiltered && bulk_other_fast {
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
                        views[gv].unpack_i64_range(row, take, &mut g_buf[..take]);
                        for oi in 0..other_n {
                            if let Some(v) = o_int_views[oi] {
                                views[v].unpack_i64_range(row, take, &mut o_bufs[oi][..take]);
                            }
                        }
                        if all_non_null {
                            if other_n == 0 {
                                // Sorted-run register collapse for `Q08`!
                                let mut run_k = g_buf[0];
                                let mut run_c = 1u64;
                                for &k in &g_buf[1..take] {
                                    if k == run_k {
                                        run_c += 1;
                                    } else {
                                        w_map.get_or_insert_slice(run_k)[0].add_count(run_c);
                                        run_k = k;
                                        run_c = 1;
                                    }
                                }
                                w_map.get_or_insert_slice(run_k)[0].add_count(run_c);
                            } else {
                                // Cache last slot offset across consecutive identical keys (`Q09`!).
                                let mut last_k = g_buf[0];
                                let mut last_off = w_map.get_or_insert_off(last_k);
                                for j in 0..take {
                                    let k = g_buf[j];
                                    if k != last_k {
                                        last_k = k;
                                        last_off = w_map.get_or_insert_off(k);
                                    }
                                    let accs = w_map.accs_slice_mut(last_off);
                                    accs[count_slot].add_count(1);
                                    for (oi, &kind) in seg_other_kinds.iter().enumerate() {
                                        match kind {
                                            InlineAggKind::CountStar
                                            | InlineAggKind::CountCol(_) => {
                                                accs[oi].add_count(1);
                                            }
                                            InlineAggKind::SumInt(_) | InlineAggKind::AvgInt(_) => {
                                                accs[oi].int_sum += o_bufs[oi][j] as i128;
                                                accs[oi].add_count(1);
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                            }
                        } else {
                            for j in 0..take {
                                let r = row + j;
                                let g_null = gv_nbm
                                    .is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0);
                                let accs: &mut [InlineNumAcc] = if g_null {
                                    w_has_null = true;
                                    &mut w_null_accs
                                } else {
                                    w_map.get_or_insert_slice(g_buf[j])
                                };
                                accs[count_slot].add_count(1);
                                for (oi, &kind) in seg_other_kinds.iter().enumerate() {
                                    if o_nbms[oi]
                                        .is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0)
                                    {
                                        continue;
                                    }
                                    match kind {
                                        InlineAggKind::CountStar | InlineAggKind::CountCol(_) => {
                                            accs[oi].add_count(1);
                                        }
                                        InlineAggKind::SumInt(_) | InlineAggKind::AvgInt(_) => {
                                            accs[oi].int_sum += o_bufs[oi][j] as i128;
                                            accs[oi].add_count(1);
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                        row += take;
                    }
                } else {
                    run_tile_rows_sels_or_window(
                        t,
                        CT_TILE_ROWS,
                        row_count,
                        pgm_row_window,
                        sels_ref,
                        &bound_pred,
                        &views,
                        &mut mask_buf,
                        &mut sel_buf,
                        &mut str_cursors,
                        |row, curs| {
                            let accs: &mut [InlineNumAcc] =
                                match g_reader.get(&views[gv], row, row_count) {
                                    None => {
                                        w_has_null = true;
                                        &mut w_null_accs
                                    }
                                    Some(k) => w_map.get_or_insert_slice(k),
                                };
                            accs[count_slot].add_count(1);
                            for (oi, &kind) in seg_other_kinds.iter().enumerate() {
                                kind.add_row(&mut accs[oi], &views, curs, row)?;
                            }
                            Ok(())
                        },
                    )?;
                }
            }
        }
        if local_sk > 0 {
            pgm_skipped.fetch_add(local_sk, AtomicOrdering::Relaxed);
        }
        Ok(Step1WorkerOut {
            map: w_map,
            has_null_g: w_has_null,
            null_accs: w_null_accs,
        })
    })?;
    step1_mem.check()?;

    if fallback.load(AtomicOrdering::Relaxed) {
        return Ok(None);
    }
    let total_sk = pgm_skipped.load(AtomicOrdering::Relaxed);

    // Merge per-worker small maps into `merged`.
    let mut merged = FlatIntInlineMap::with_capacity(
        step1_outs.iter().map(|w| w.map.len).max().unwrap_or(64),
        map_n_aggs,
    );
    let mut has_null_g = false;
    let mut merged_null = vec![InlineNumAcc::ZERO; map_n_aggs];
    for wo in step1_outs {
        if !wo.map.is_empty() {
            merged.merge_from_ref(&wo.map);
        }
        if wo.has_null_g {
            has_null_g = true;
            for (d, s) in merged_null.iter_mut().zip(wo.null_accs) {
                d.merge_from(s);
            }
        }
    }

    if merged.is_empty() && !has_null_g {
        return Ok(Some((Vec::new(), total_sk)));
    }

    // Collect all groups sorted by `row_count` DESC (exact mathematical upper bound on distinct!).
    let mut groups: Vec<(Option<i64>, u64, Vec<InlineNumAcc>)> =
        Vec::with_capacity(merged.len + usize::from(has_null_g));
    if has_null_g {
        groups.push((
            None,
            merged_null[count_slot].count(),
            merged_null[..other_n].to_vec(),
        ));
    }
    for (k, sl) in merged.iter() {
        groups.push((Some(k), sl[count_slot].count(), sl[..other_n].to_vec()));
    }
    groups.sort_unstable_by_key(|a| std::cmp::Reverse(a.1));

    // Step 2: Load columns for targeted distinct evaluation (`group_col`, `dist_col`, + pred cols).
    let mut step2_load_cols: Vec<usize> = Vec::with_capacity(4);
    step2_load_cols.push(group_col_idx);
    step2_load_cols.push(dist_col_idx);
    pred_plan.collect_declared_col_indices(&mut step2_load_cols);
    step2_load_cols.sort_unstable();
    step2_load_cols.dedup();

    let mut evaluated: Vec<(Vec<JsonValue>, Vec<JsonValue>, u64)> = Vec::new();
    let mut next_idx = 0usize;
    let init_batch = (k_lim * 4).clamp(32, 64);

    while next_idx < groups.len() {
        // Compute current exact `B_K` (K-th largest `COUNT(DISTINCT v)` evaluated so far).
        let b_k_opt: Option<u64> = if evaluated.len() >= k_lim {
            evaluated.sort_by(|a, b| {
                cmp_final_agg_rows(
                    &(a.0.clone(), a.1.clone()),
                    &(b.0.clone(), b.1.clone()),
                    &tk.order_by,
                )
            });
            Some(evaluated[k_lim - 1].2)
        } else {
            None
        };

        if let Some(b_k) = b_k_opt
            && groups[next_idx].1 < b_k
        {
            // 100% MATHEMATICALLY PROVEN EXACT!
            // Every unevaluated group has `COUNT(DISTINCT v) <= row_count <= groups[next_idx].1 < b_k`.
            break;
        }

        let batch_end = if let Some(b_k) = b_k_opt {
            // Find all remaining groups with `row_count >= b_k` (handles exact ties at `b_k`!).
            let need_end = groups[next_idx..]
                .partition_point(|g| g.1 >= b_k)
                + next_idx;
            let rem_needed = need_end.saturating_sub(next_idx);
            if next_idx + rem_needed > MAX_EVAL_CANDIDATES {
                return Ok(None);
            }
            (next_idx + rem_needed.min(256)).min(groups.len())
        } else {
            (next_idx + init_batch).min(groups.len())
        };

        let batch_keys: Vec<Option<i64>> = groups[next_idx..batch_end]
            .iter()
            .map(|g| g.0)
            .collect();
        let batch_len = batch_keys.len();
        let lookup = CandIntLookup::build(&batch_keys);
        let lookup_ref = &lookup;

        let next_s = AtomicUsize::new(0);
        let s2_fallback = AtomicBool::new(false);
        let worker_sets: Vec<Vec<FlatI64Set>> = run_ct_workers(seg_workers, |_| {
            let mut sets: Vec<FlatI64Set> = (0..batch_len)
                .map(|_| FlatI64Set::new_empty())
                .collect();
            loop {
                if s2_fallback.load(AtomicOrdering::Relaxed) {
                    break;
                }
                let idx = next_s.fetch_add(1, AtomicOrdering::Relaxed);
                if idx >= active_segs.len() {
                    break;
                }
                let seg = active_segs[idx];
                let Some(prep) = prepare_segment_raw_for_multi_agg(
                    seg,
                    schema,
                    pred_plan,
                    &step2_load_cols,
                    key_ring,
                    block_cache,
                    per_seg_workers,
                )?
                else {
                    s2_fallback.store(true, AtomicOrdering::Relaxed);
                    break;
                };
                let PreparedSegRaw::Ready {
                    raw_blocks,
                    active_col_indices,
                    pgm_row_window,
                    tile_range: (tile_start, tile_end),
                    phase1_sels,
                    ..
                } = prep
                else {
                    continue;
                };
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
                    s2_fallback.store(true, AtomicOrdering::Relaxed);
                    break;
                };
                let gv = col_idx_to_view[&group_col_idx];
                let dv = col_idx_to_view[&dist_col_idx];
                let bound_pred =
                    BoundTilePlan::bind_for_seg_if_needed(phase1_sels.is_none(), pred_plan, &col_idx_to_view, &views, seg, schema);
                if bound_pred.always_false {
                    continue;
                }
                let sels_ref = phase1_sels.as_deref();
                let dense_unfiltered = sels_ref.is_none() && bound_pred.is_empty();
                let gv_nbm = views[gv].null_bitmap();
                let dv_nbm = views[dv].null_bitmap();
                let mut g_buf = [0i64; 128];
                let mut u_buf = [0i64; 128];
                let mut hit_gids = [u16::MAX; 128];
                let mut mask_buf = Vec::new();
                let mut sel_buf = Vec::new();
                let mut g_reader = CachedI64BlockReader::new();
                let mut u_reader = CachedI64BlockReader::new();
                let mut str_cursors: Vec<CtTileStrCursor<'_>> = (0..views.len())
                    .map(|_| CtTileStrCursor::new_empty())
                    .collect();

                // Register cache for consecutive `(gid, v)` skips!
                let mut has_last_hit = false;
                let mut last_hit_gid = u16::MAX;
                let mut last_hit_v = 0i64;

                for t in tile_start..tile_end {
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
                            views[gv].unpack_i64_range(row, take, &mut g_buf[..take]);
                            let mut any_hit = false;
                            let mut prev_k = i64::MIN;
                            let mut prev_gid: Option<u16> = None;
                            let mut has_prev = false;
                            if let Some(nbm) = gv_nbm {
                                for j in 0..take {
                                    let r = row + j;
                                    let g_opt = if (nbm[r >> 3] & (1u8 << (r & 7))) != 0 {
                                        lookup_ref.null_gid
                                    } else {
                                        let k = g_buf[j];
                                        if has_prev && k == prev_k {
                                            prev_gid
                                        } else {
                                            let g = lookup_ref.get(k);
                                            prev_k = k;
                                            prev_gid = g;
                                            has_prev = true;
                                            g
                                        }
                                    };
                                    if let Some(gid) = g_opt {
                                        hit_gids[j] = gid;
                                        any_hit = true;
                                    } else {
                                        hit_gids[j] = u16::MAX;
                                    }
                                }
                            } else {
                                for j in 0..take {
                                    let k = g_buf[j];
                                    let g_opt = if has_prev && k == prev_k {
                                        prev_gid
                                    } else {
                                        let g = lookup_ref.get(k);
                                        prev_k = k;
                                        prev_gid = g;
                                        has_prev = true;
                                        g
                                    };
                                    if let Some(gid) = g_opt {
                                        hit_gids[j] = gid;
                                        any_hit = true;
                                    } else {
                                        hit_gids[j] = u16::MAX;
                                    }
                                }
                            }
                            if !any_hit {
                                row += take;
                                continue;
                            }
                            views[dv].unpack_i64_range(row, take, &mut u_buf[..take]);
                            if let Some(nbm) = dv_nbm {
                                for j in 0..take {
                                    let gid = hit_gids[j];
                                    if gid == u16::MAX {
                                        continue;
                                    }
                                    let r = row + j;
                                    if (nbm[r >> 3] & (1u8 << (r & 7))) != 0 {
                                        continue;
                                    }
                                    let v = u_buf[j];
                                    if has_last_hit && last_hit_gid == gid && last_hit_v == v {
                                        continue;
                                    }
                                    has_last_hit = true;
                                    last_hit_gid = gid;
                                    last_hit_v = v;
                                    sets[gid as usize].insert(v);
                                }
                            } else {
                                for j in 0..take {
                                    let gid = hit_gids[j];
                                    if gid == u16::MAX {
                                        continue;
                                    }
                                    let v = u_buf[j];
                                    if has_last_hit && last_hit_gid == gid && last_hit_v == v {
                                        continue;
                                    }
                                    has_last_hit = true;
                                    last_hit_gid = gid;
                                    last_hit_v = v;
                                    sets[gid as usize].insert(v);
                                }
                            }
                            row += take;
                        }
                    } else {
                        run_tile_rows_sels_or_window(
                            t,
                            CT_TILE_ROWS,
                            row_count,
                            pgm_row_window,
                            sels_ref,
                            &bound_pred,
                            &views,
                            &mut mask_buf,
                            &mut sel_buf,
                            &mut str_cursors,
                            |row, _| {
                                let g_opt = match g_reader.get(&views[gv], row, row_count) {
                                    None => lookup_ref.null_gid,
                                    Some(k) => lookup_ref.get(k),
                                };
                                let Some(gid) = g_opt else {
                                    return Ok(());
                                };
                                if let Some(v) = u_reader.get(&views[dv], row, row_count) {
                                    if has_last_hit && last_hit_gid == gid && last_hit_v == v {
                                        return Ok(());
                                    }
                                    has_last_hit = true;
                                    last_hit_gid = gid;
                                    last_hit_v = v;
                                    sets[gid as usize].insert(v);
                                }
                                Ok(())
                            },
                        )?;
                    }
                }
            }
            Ok(sets)
        })?;

        if s2_fallback.load(AtomicOrdering::Relaxed) {
            return Ok(None);
        }

        // Parallel merge of per-worker `FlatI64Set`s across `gid = 0..batch_len`!
        let merge_workers = ct_worker_count().min(batch_len).max(1);
        let ws_ref = worker_sets.as_slice();
        let exact_distincts: Vec<u64> = run_ct_tasks(batch_len, merge_workers, |gid| {
            let mut merged_set = FlatI64Set::new_empty();
            for w in ws_ref {
                merged_set.merge_from(&w[gid]);
            }
            Ok(merged_set.len() as u64)
        })?;

        for (rel, dist_cnt) in exact_distincts.into_iter().enumerate() {
            let (k_opt, _rc, ref other_accs) = groups[next_idx + rel];
            let k_json = match k_opt {
                Some(k) => JsonValue::Int(k),
                None => JsonValue::Null,
            };
            let mut vals = Vec::with_capacity(aggs.len());
            let mut oi = 0usize;
            for ai in 0..aggs.len() {
                if ai == dist_agg_idx {
                    vals.push(JsonValue::Int(dist_cnt as i64));
                } else {
                    vals.push(final_other_kinds[oi].finalize_json(other_accs[oi]));
                    oi += 1;
                }
            }
            evaluated.push((vec![k_json], vals, dist_cnt));
        }

        next_idx = batch_end;
    }

    evaluated.sort_by(|a, b| {
        cmp_final_agg_rows(
            &(a.0.clone(), a.1.clone()),
            &(b.0.clone(), b.1.clone()),
            &tk.order_by,
        )
    });
    evaluated.truncate(k_lim);
    let out = evaluated.into_iter().map(|(k, v, _)| (k, v)).collect();
    Ok(Some((out, total_sk)))
}

/// Exact Upper-Bound `COUNT(DISTINCT int_col)` Top-K Pruning for 1-Str `GROUP BY` (`Q13`!).
///
/// - Step 1: Fast exact `COUNT(*)` per string group (**NEVER loads `dist_col`**!):
///   - When `pred_plan` is empty or single-column on `group_col_idx` AND a segment encodes
///     `group_col_idx` as `DictStrFdbp` with `dict_entry_counts() == Some(counts)`: reads
///     `counts[code]` directly (**ZERO BP128 unpack, ~5 ms across 139 segments!**).
///   - Otherwise: fast per-segment dict-code / string frequency scan into 64 lock-free shards,
///     extracting top `M = 2048` candidate strings + exact `max_outside_m`!
/// - Step 2: Iteratively evaluate exact `COUNT(DISTINCT v)` ONLY for candidate strings:
///   - On lex-sorted `DictStrFdbp`: O(log D) binary search per candidate -> if 0 candidates match
///     in this segment, SKIP ENTIRE SEGMENT (0 BP128 unpack, 0 `UserID` read)! Otherwise unpack
///     `UserID` ONLY for 128-row blocks containing a candidate code!
///   - Stop ONLY when `evaluated.len() >= K` AND `next_upper_bound < B_K` (100% proven exact!).
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(super) fn try_execute_multi_seg_1str_count_distinct_int_upper_bound(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    pred_plan: &CompiledCtPlan<'_>,
    load_col_indices: &[usize],
    group_col_idx: usize,
    dist_col_idx: usize,
    top_k: Option<&CtAggTopK>,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<(Vec<(Vec<JsonValue>, Vec<JsonValue>)>, u64)>> {
    if ct_int_expr_legacy() {
        return Ok(None);
    }
    run_with_heavy_scan_gate_for_active_segs(active_segs, 128 * 1024 * 1024, || {
        try_execute_multi_seg_1str_count_distinct_int_upper_bound_inner(
            active_segs,
            schema,
            pred_plan,
            load_col_indices,
            group_col_idx,
            dist_col_idx,
            top_k,
            key_ring,
            block_cache,
        )
    })
}

#[cfg(test)]
pub(super) static Q13_PIGEONHOLE_STEP1_EXECUTIONS: AtomicU64 = AtomicU64::new(0);

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn try_execute_multi_seg_1str_count_distinct_int_upper_bound_inner(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    pred_plan: &CompiledCtPlan<'_>,
    load_col_indices: &[usize],
    group_col_idx: usize,
    dist_col_idx: usize,
    top_k: Option<&CtAggTopK>,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<(Vec<(Vec<JsonValue>, Vec<JsonValue>)>, u64)>> {
    let Some(tk) = is_distinct_desc_topk(top_k, 0, 1) else {
        return Ok(None);
    };
    ct_query_check()?;
    let k_lim = tk.limit;
    const TOP_M_KEEP: usize = 2048;
    const STEP1_SHARDS: usize = 64;
    let mut mem = CtMemGuard::current();
    mem.reserve(STEP1_SHARDS * 2048 + k_lim.saturating_mul(256))?;

    // Step 1 load cols: all predicate cols + group col (NO `dist_col` unless in predicate!).
    let mut step1_load_cols: Vec<usize> = Vec::with_capacity(load_col_indices.len());
    step1_load_cols.push(group_col_idx);
    pred_plan.collect_declared_col_indices(&mut step1_load_cols);
    step1_load_cols.sort_unstable();
    step1_load_cols.dedup();

    let pred_only_on_group_col = !pred_plan.has_extra()
        && pred_plan.col_cmps.is_empty()
        && pred_plan.or_groups.is_empty()
        && pred_plan
            .groups
            .iter()
            .all(|g| g.target == PredColTarget::Declared(group_col_idx));
    let header_dict_pred = if pred_only_on_group_col {
        ct_topk_exact::classify_single_col_dict_pred(pred_plan, group_col_idx)
    } else {
        None
    };
    let group_cid = schema.columns[group_col_idx].col_id;

    let (seg_workers, per_seg_workers) = multi_seg_worker_plan(active_segs);

    // Step 1 pre-pass (pigeonhole lower-bound pruning): 100% mathematically exact Pigeonhole Lower-Bound Pruning!
    // When `S = active_segs.len() >= 4`, `header_dict_pred.is_some()`, and `k_lim <= 64`:
    // 1. Probe up to 3 spread segments' header `entry_counts` and pick the single segment `seg0`
    //    with the highest `k_lim`-th matching `entry_count`.
    // 2. Compute EXACT `COUNT(DISTINCT dist_col)` inside `seg0` for the top `M0` candidate codes
    //    (1 segment = ~1 ms!) -> `L_k = k_lim`-th largest exact distinct count in `seg0`.
    // 3. Set `tau = ceil(L_k / S)`. Any group with `cnt_i < tau` in ALL `S` segments has
    //    `total_count_star <= S * (tau - 1) <= L_k - 1 < L_k`, so it can NEVER beat OR tie the
    //    `k_lim`-th global distinct count!
    // 4. Scan ONLY `entry_counts[code] >= tau` across all `S` segments (skipping 99.9%+ of 20M
    //    dict entries!), assigning exact sound upper bound
    //    `ub(g) = sum_hit_cnt + (S - hit_segs) * (tau - 1)` and `max_outside = S * (tau - 1)`.
    let mut step2_load_cols_pre: Vec<usize> = Vec::with_capacity(4);
    step2_load_cols_pre.push(group_col_idx);
    step2_load_cols_pre.push(dist_col_idx);
    pred_plan.collect_declared_col_indices(&mut step2_load_cols_pre);
    step2_load_cols_pre.sort_unstable();
    step2_load_cols_pre.dedup();

    let mut pigeonhole_result: Option<(Vec<(Option<Box<[u8]>>, u64)>, u64, u64)> = None;
    let mut pre_evaluated_seeds: Vec<(Vec<JsonValue>, Vec<JsonValue>, u64)> = Vec::new();
    let mut pre_evaluated_keys: CtFastHashSet<Option<Box<[u8]>>> =
        HashSet::with_hasher(CtBuildHasher::default());

    if active_segs.len() >= 4
        && k_lim <= 64
        && let Some(ref dpred) = header_dict_pred
    {
        let num_segs = active_segs.len();
        // Step 0: Load all `S` cached `DictStrFdbpHeader`s in parallel (~0.2 ms when cached!).
        let hdr_abort = AtomicBool::new(false);
        let hdr_next = AtomicUsize::new(0);
        let hdr_abort_ref = &hdr_abort;
        let hdr_next_ref = &hdr_next;
        let hdr_parts: Vec<Vec<(usize, Arc<DictStrFdbpHeader>, u64)>> =
            run_ct_workers(seg_workers, |_| {
                let mut local = Vec::new();
                loop {
                    if hdr_abort_ref.load(AtomicOrdering::Relaxed) {
                        break;
                    }
                    let si = hdr_next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                    if si >= num_segs {
                        break;
                    }
                    let seg = active_segs[si];
                    if seg.row_count == 0 {
                        continue;
                    }
                    if !matches!(
                        resolve_pgm_row_window(seg, schema, pred_plan),
                        PgmWindowOutcome::Full
                    ) {
                        hdr_abort_ref.store(true, AtomicOrdering::Relaxed);
                        break;
                    }
                    let Some(hdr) = read_dict_str_fdbp_header_only(
                        seg,
                        schema,
                        group_cid,
                        key_ring,
                        block_cache,
                    )?
                    else {
                        hdr_abort_ref.store(true, AtomicOrdering::Relaxed);
                        break;
                    };
                    if !hdr.lex_sorted {
                        hdr_abort_ref.store(true, AtomicOrdering::Relaxed);
                        break;
                    }
                    let Some(ec) = hdr.dict_entry_counts() else {
                        hdr_abort_ref.store(true, AtomicOrdering::Relaxed);
                        break;
                    };
                    if ec.len() != hdr.dict_len() {
                        hdr_abort_ref.store(true, AtomicOrdering::Relaxed);
                        break;
                    }
                    let rc = seg.row_count;
                    let nn_sum: u64 = ec.iter().map(|&c| c as u64).sum();
                    if nn_sum > rc {
                        hdr_abort_ref.store(true, AtomicOrdering::Relaxed);
                        break;
                    }
                    let seg_null = if dpred.matches_null() { rc - nn_sum } else { 0 };
                    local.push((si, hdr, seg_null));
                }
                Ok(local)
            })?;

        if !hdr_abort.load(AtomicOrdering::Relaxed) {
            let mut all_hdrs: Vec<Option<Arc<DictStrFdbpHeader>>> =
                (0..num_segs).map(|_| None).collect();
            let mut ph_null_total = 0u64;
            for batch in hdr_parts {
                for (si, h, sn) in batch {
                    all_hdrs[si] = Some(h);
                    ph_null_total = ph_null_total.saturating_add(sn);
                }
            }

            // Step 1a: Collect up to `M0` top matching seed strings from 3 spread segments.
            let m0_per_seg = (k_lim * 3).clamp(16, 48);
            let mut seed_set: CtFastHashSet<Option<Box<[u8]>>> =
                HashSet::with_capacity_and_hasher(m0_per_seg * 3, CtBuildHasher::default());
            if ph_null_total > 0 {
                seed_set.insert(None);
            }
            for si in [0usize, num_segs / 2, num_segs - 1] {
                let Some(ref hdr) = all_hdrs[si] else {
                    continue;
                };
                let ec = hdr.dict_entry_counts().unwrap();
                let mut heap: std::collections::BinaryHeap<std::cmp::Reverse<(u32, usize)>> =
                    std::collections::BinaryHeap::with_capacity(m0_per_seg + 1);
                let mut push_c = |cnt: u32, code: usize| {
                    if cnt == 0 {
                        return;
                    }
                    if heap.len() < m0_per_seg {
                        heap.push(std::cmp::Reverse((cnt, code)));
                    } else if let Some(&std::cmp::Reverse((min_c, _))) = heap.peek()
                        && cnt > min_c
                    {
                        heap.pop();
                        heap.push(std::cmp::Reverse((cnt, code)));
                    }
                };
                match dpred {
                    ct_topk_exact::DictEntryPred::NotEmpty => {
                        let start_code =
                            usize::from(hdr.dict_len() > 0 && hdr.dict_bytes(0).is_empty());
                        for (rel, &c) in ec[start_code..].iter().enumerate() {
                            push_c(c, start_code + rel);
                        }
                    }
                    ct_topk_exact::DictEntryPred::SingleLike(cl) if !cl.negated => {
                        let mut mask =
                            ct_topk_exact::dict_like_positive_chunk_mask(hdr.as_ref(), cl);
                        while mask != 0 {
                            let c = mask.trailing_zeros() as usize;
                            mask &= mask - 1;
                            for code in hdr.dict_trigram_chunk_range(c) {
                                let cnt = ec[code];
                                if cnt > 0 && dpred.matches_bytes(hdr.dict_bytes(code)) {
                                    push_c(cnt, code);
                                }
                            }
                        }
                    }
                    _ => {
                        for (code, &cnt) in ec.iter().enumerate() {
                            if cnt > 0 && dpred.matches_bytes(hdr.dict_bytes(code)) {
                                push_c(cnt, code);
                            }
                        }
                    }
                }
                for std::cmp::Reverse((_, code)) in heap {
                    seed_set.insert(Some(hdr.dict_bytes(code).to_vec().into_boxed_slice()));
                }
            }

            // Rank seeds by exact global COUNT(*) via O(log D) `find_dict_code` and keep top `seed_eval_cap`!
            let raw_seeds: Vec<Option<Box<[u8]>>> = seed_set.into_iter().collect();
            let seed_eval_cap = (k_lim * 3).clamp(16, 40);
            let mut seed_with_cnt: Vec<(Option<Box<[u8]>>, u64)> = raw_seeds
                .into_iter()
                .map(|k| {
                    let g_cnt = match &k {
                        None => ph_null_total,
                        Some(b) => {
                            let mut s = 0u64;
                            for h_opt in &all_hdrs {
                                if let Some(h) = h_opt
                                    && let Some(c) = h.find_dict_code(b)
                                {
                                    s += h.dict_entry_counts().unwrap()[c] as u64;
                                }
                            }
                            s
                        }
                    };
                    (k, g_cnt)
                })
                .collect();
            seed_with_cnt.sort_unstable_by_key(|a| std::cmp::Reverse(a.1));
            seed_with_cnt.truncate(seed_eval_cap);

            // Step 1b: Evaluate EXACT global `COUNT(DISTINCT dist_col)` across ALL `S` segments for
            // those `<= 40` seeds in parallel (O(log D) `find_dict_code` -> skips segments & blocks
            // with 0 matching codes!).
            if seed_with_cnt.len() >= k_lim {
                let seed_len = seed_with_cnt.len();
                let seeds_ref = seed_with_cnt.as_slice();
                let all_hdrs_ref = all_hdrs.as_slice();
                let dist_cid = schema.columns[dist_col_idx].col_id;
                let s_next = AtomicUsize::new(0);
                let s_ok = AtomicBool::new(true);
                let s_next_ref = &s_next;
                let s_ok_ref = &s_ok;

                let seed_worker_sets: Vec<Vec<FlatI64Set>> = run_ct_workers(seg_workers, |_| {
                    let mut sets: Vec<FlatI64Set> = (0..seed_len)
                        .map(|_| FlatI64Set::new_empty())
                        .collect();
                    let mut c_buf = [u32::MAX; 128];
                    let mut u_buf = [0i64; 128];
                    let mut hit_slots = [u16::MAX; 128];
                    let mut code_to_slot: CtFastHashMap<u32, u16> =
                        HashMap::with_capacity_and_hasher(seed_len * 2, CtBuildHasher::default());
                    loop {
                        if !s_ok_ref.load(AtomicOrdering::Relaxed) {
                            break;
                        }
                        let si = s_next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                        if si >= num_segs {
                            break;
                        }
                        let Some(ref hdr) = all_hdrs_ref[si] else {
                            continue;
                        };
                        let seg = active_segs[si];
                        let rc = seg.row_count as usize;
                        code_to_slot.clear();
                        let mut null_slot: Option<u16> = None;
                        let mut min_code = u32::MAX;
                        let mut max_code = 0u32;
                        for (slot, (k_opt, _)) in seeds_ref.iter().enumerate() {
                            match k_opt {
                                None => null_slot = Some(slot as u16),
                                Some(b) => {
                                    if let Some(c) = hdr.find_dict_code(b) {
                                        let cu = c as u32;
                                        min_code = min_code.min(cu);
                                        max_code = max_code.max(cu);
                                        code_to_slot.insert(cu, slot as u16);
                                    }
                                }
                            }
                        }
                        if code_to_slot.is_empty() && null_slot.is_none() {
                            continue;
                        }
                        let code_bits: Option<Vec<u64>> = if !code_to_slot.is_empty() {
                            let span = (max_code - min_code) as usize + 1;
                            if span <= 524_288 {
                                let mut bm = vec![0u64; span.div_ceil(64)];
                                for &cu in code_to_slot.keys() {
                                    let rel = (cu - min_code) as usize;
                                    bm[rel >> 6] |= 1u64 << (rel & 63);
                                }
                                Some(bm)
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        let mut raw_blocks: HashMap<u32, Arc<Vec<u8>>> = HashMap::with_capacity(2);
                        let mut missing = Vec::new();
                        let cache_allowed =
                            !seg.tde_encrypted || key_ring.is_some_and(|kr| kr.has_master_key());
                        for &cid in &[group_cid, dist_cid] {
                            if cache_allowed
                                && CtBlockCache::is_cacheable(schema, cid)
                                && let Some(cache) = block_cache
                                && let Some(hit) = cache.get(&schema.name, seg.seg_id, cid)
                            {
                                raw_blocks.insert(cid, hit);
                            } else if !missing.contains(&cid) {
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
                                rc,
                                &mut raw_blocks,
                                schema,
                                key_ring,
                                block_cache,
                            )?;
                        }
                        let Some((views, col_to_v)) = parse_prepared_views(
                            &raw_blocks,
                            &step2_load_cols_pre,
                            schema,
                            rc,
                            seg,
                            key_ring,
                            block_cache,
                        )?
                        else {
                            s_ok_ref.store(false, AtomicOrdering::Relaxed);
                            break;
                        };
                        let gv = col_to_v[&group_col_idx];
                        let dv = col_to_v[&dist_col_idx];
                        let CtBlockView::DictStrFdbp(d) = &views[gv] else {
                            s_ok_ref.store(false, AtomicOrdering::Relaxed);
                            break;
                        };
                        if !views[dv].is_int_col() || d.dict.len() != hdr.dict_len() {
                            s_ok_ref.store(false, AtomicOrdering::Relaxed);
                            break;
                        }
                        let has_null_slot = null_slot.is_some() && d.null_bm.is_some();
                        let dv_nbm = views[dv].null_bitmap();
                        let id_blocks = d.ids.blocks();
                        let id_is_delta = d.ids.is_delta();
                        let small_lut: Option<Vec<u16>> = if !has_null_slot
                            && d.null_bm.is_none()
                            && d.dict.len() <= 16_384
                        {
                            let mut lut = vec![u16::MAX; d.dict.len()];
                            for (&cu, &sl) in &code_to_slot {
                                if (cu as usize) < lut.len() {
                                    lut[cu as usize] = sl;
                                }
                            }
                            Some(lut)
                        } else {
                            None
                        };
                        let mut c_ubuf = [0u64; 128];
                        let mut v_ubuf = [0u64; 128];
                        let num_tiles = rc.div_ceil(CT_TILE_ROWS);
                        let mut has_last = false;
                        let mut last_slot = u16::MAX;
                        let mut last_v = 0i64;
                        for t in 0..num_tiles {
                            if !has_null_slot {
                                let (tmin, tmax) = d.tile_minmax(t);
                                if tmax < min_code || tmin > max_code {
                                    continue;
                                }
                            }
                            let start = t * CT_TILE_ROWS;
                            let end = (start + CT_TILE_ROWS).min(rc);
                            let mut row = start;
                            let mut b_idx = start / 128;
                            while row < end {
                                let take = (end - row).min(128);
                                if !has_null_slot && b_idx < id_blocks.len() {
                                    let bm = &id_blocks[b_idx];
                                    if bm.max_val < min_code as u64 || bm.min_val > max_code as u64
                                    {
                                        row += take;
                                        b_idx += 1;
                                        continue;
                                    }
                                    if let Some(ref lut) = small_lut
                                        && bm.bit_width == 0
                                        && (!id_is_delta || bm.delta_base == 0)
                                    {
                                        let c = bm.base_val as usize;
                                        let sl = if c < lut.len() { lut[c] } else { u16::MAX };
                                        if sl == u16::MAX {
                                            row += take;
                                            b_idx += 1;
                                            continue;
                                        }
                                        if dv_nbm.is_none()
                                            && let CtBlockView::Int64Bp128(p_v) = &views[dv]
                                            && p_v.scale == 1
                                        {
                                            p_v.bp.unpack_block(b_idx, &mut v_ubuf);
                                            let set = &mut sets[sl as usize];
                                            for &raw_v in &v_ubuf[..take] {
                                                let v = raw_v as i64;
                                                if has_last && sl == last_slot && v == last_v {
                                                    continue;
                                                }
                                                has_last = true;
                                                last_slot = sl;
                                                last_v = v;
                                                set.insert(v);
                                            }
                                            row += take;
                                            b_idx += 1;
                                            continue;
                                        }
                                    }
                                }
                                let mut any_hit = false;
                                if let Some(ref lut) = small_lut
                                    && b_idx < id_blocks.len()
                                {
                                    d.ids.unpack_block(b_idx, &mut c_ubuf);
                                    let l_len = lut.len();
                                    for j in 0..take {
                                        let c = c_ubuf[j] as usize;
                                        let sl = if c < l_len { lut[c] } else { u16::MAX };
                                        hit_slots[j] = sl;
                                        if sl != u16::MAX {
                                            any_hit = true;
                                        }
                                    }
                                } else {
                                    views[gv].unpack_dict_codes_range(row, take, &mut c_buf[..take]);
                                    for j in 0..take {
                                        let code = c_buf[j];
                                        let s_opt = if code == u32::MAX {
                                            null_slot
                                        } else if code >= min_code && code <= max_code {
                                            let bit_ok = match code_bits.as_deref() {
                                                Some(bm) => {
                                                    let rel = (code - min_code) as usize;
                                                    (bm[rel >> 6] & (1u64 << (rel & 63))) != 0
                                                }
                                                None => true,
                                            };
                                            if bit_ok {
                                                code_to_slot.get(&code).copied()
                                            } else {
                                                None
                                            }
                                        } else {
                                            None
                                        };
                                        if let Some(sl) = s_opt {
                                            hit_slots[j] = sl;
                                            any_hit = true;
                                        } else {
                                            hit_slots[j] = u16::MAX;
                                        }
                                    }
                                }
                                if !any_hit {
                                    row += take;
                                    b_idx += 1;
                                    continue;
                                }
                                if dv_nbm.is_none()
                                    && let CtBlockView::Int64Bp128(p_v) = &views[dv]
                                    && p_v.scale == 1
                                    && b_idx < p_v.bp.blocks().len()
                                {
                                    p_v.bp.unpack_block(b_idx, &mut v_ubuf);
                                    for j in 0..take {
                                        let sl = hit_slots[j];
                                        if sl == u16::MAX {
                                            continue;
                                        }
                                        let v = v_ubuf[j] as i64;
                                        if has_last && sl == last_slot && v == last_v {
                                            continue;
                                        }
                                        has_last = true;
                                        last_slot = sl;
                                        last_v = v;
                                        sets[sl as usize].insert(v);
                                    }
                                } else {
                                    views[dv].unpack_i64_range(row, take, &mut u_buf[..take]);
                                    for j in 0..take {
                                        let sl = hit_slots[j];
                                        if sl == u16::MAX {
                                            continue;
                                        }
                                        let r = row + j;
                                        if dv_nbm
                                            .is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0)
                                        {
                                            continue;
                                        }
                                        let v = u_buf[j];
                                        if has_last && sl == last_slot && v == last_v {
                                            continue;
                                        }
                                        has_last = true;
                                        last_slot = sl;
                                        last_v = v;
                                        sets[sl as usize].insert(v);
                                    }
                                }
                                row += take;
                                b_idx += 1;
                            }
                        }
                    }
                    Ok(sets)
                })?;

                if s_ok.load(AtomicOrdering::Relaxed) {
                    // Parallelize per-slot `FlatI64Set` merge across `0..seed_len` (`Q10`/`Q13`!)
                    // with capacity pre-sizing so zero rehashes occur during merge!
                    let merge_workers = ct_worker_count().min(seed_len).max(1);
                    let sws_ref = seed_worker_sets.as_slice();
                    let seed_dist_counts: Vec<u64> =
                        run_ct_tasks(seed_len, merge_workers, |slot| {
                            let est: usize = sws_ref.iter().map(|w| w[slot].len()).sum();
                            let mut merged_set = if est > 0 {
                                FlatI64Set::with_capacity(est.min(4 * 1024 * 1024))
                            } else {
                                FlatI64Set::new_empty()
                            };
                            for w in sws_ref {
                                if w[slot].len() > 0 {
                                    merged_set.merge_from(&w[slot]);
                                }
                            }
                            Ok(merged_set.len() as u64)
                        })?;
                    drop(seed_worker_sets);
                    let mut dist_counts: Vec<u64> = seed_dist_counts.clone();
                    dist_counts.sort_unstable_by_key(|&c| std::cmp::Reverse(c));
                    let l_k = dist_counts[k_lim - 1];
                    let tau = l_k.div_ceil(num_segs as u64);

                    if tau >= 2 && let Ok(tau_u32) = u32::try_from(tau) {
                        // Parallel Pigeonhole Step 1 across ALL `S` already-loaded headers (~1.5 ms)!
                        let ph_abort = AtomicBool::new(false);
                        let ph_next = AtomicUsize::new(0);
                        let ph_abort_ref = &ph_abort;
                        let ph_next_ref = &ph_next;
                        let max_local_heavy = TOP_M_KEEP * 4;

                        let worker_maps: Vec<CtFastHashMap<Box<[u8]>, (u64, u32)>> =
                            run_ct_workers(seg_workers, |_| {
                                let mut local_map: CtFastHashMap<Box<[u8]>, (u64, u32)> =
                                    HashMap::with_capacity_and_hasher(256, CtBuildHasher::default());
                                loop {
                                    if ph_abort_ref.load(AtomicOrdering::Relaxed) {
                                        break;
                                    }
                                    let si = ph_next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                                    if si >= num_segs {
                                        break;
                                    }
                                    let Some(ref hdr_arc) = all_hdrs_ref[si] else {
                                        continue;
                                    };
                                    let entry_counts = hdr_arc.dict_entry_counts().unwrap();
                                    let mut record_heavy = |b: &[u8], cnt: u32| -> bool {
                                        if let Some(entry) = local_map.get_mut(b) {
                                            entry.0 = entry.0.saturating_add(cnt as u64);
                                            entry.1 = entry.1.saturating_add(1);
                                        } else {
                                            if local_map.len() >= max_local_heavy {
                                                return false;
                                            }
                                            local_map.insert(
                                                b.to_vec().into_boxed_slice(),
                                                (cnt as u64, 1),
                                            );
                                        }
                                        true
                                    };
                                    let mut ok = true;
                                    match dpred {
                                        ct_topk_exact::DictEntryPred::NotEmpty => {
                                            let start_code = usize::from(
                                                hdr_arc.dict_len() > 0
                                                    && hdr_arc.dict_bytes(0).is_empty(),
                                            );
                                            for (rel, &cnt) in
                                                entry_counts[start_code..].iter().enumerate()
                                            {
                                                if cnt < tau_u32 {
                                                    continue;
                                                }
                                                if !record_heavy(
                                                    hdr_arc.dict_bytes(start_code + rel),
                                                    cnt,
                                                ) {
                                                    ok = false;
                                                    break;
                                                }
                                            }
                                        }
                                        ct_topk_exact::DictEntryPred::SingleLike(cl)
                                            if !cl.negated =>
                                        {
                                            let mut mask =
                                                ct_topk_exact::dict_like_positive_chunk_mask(
                                                    hdr_arc.as_ref(),
                                                    cl,
                                                );
                                            while mask != 0 && ok {
                                                let c = mask.trailing_zeros() as usize;
                                                mask &= mask - 1;
                                                for code in hdr_arc.dict_trigram_chunk_range(c) {
                                                    let cnt = entry_counts[code];
                                                    if cnt < tau_u32 {
                                                        continue;
                                                    }
                                                    let b = hdr_arc.dict_bytes(code);
                                                    if dpred.matches_bytes(b)
                                                        && !record_heavy(b, cnt)
                                                    {
                                                        ok = false;
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                        _ => {
                                            for (code, &cnt) in entry_counts.iter().enumerate() {
                                                if cnt < tau_u32 {
                                                    continue;
                                                }
                                                let b = hdr_arc.dict_bytes(code);
                                                if dpred.matches_bytes(b) && !record_heavy(b, cnt) {
                                                    ok = false;
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    if !ok {
                                        ph_abort_ref.store(true, AtomicOrdering::Relaxed);
                                        break;
                                    }
                                }
                                Ok(local_map)
                            })?;

                        if !ph_abort.load(AtomicOrdering::Relaxed) {
                            // Pre-populate Step 2's `evaluated` with the exact global seed results!
                            for (slot, (k_opt, _)) in seed_with_cnt.iter().enumerate() {
                                let u_cnt = seed_dist_counts[slot];
                                let kv = match k_opt {
                                    None => JsonValue::Null,
                                    Some(b) => JsonValue::String(
                                        String::from_utf8_lossy(b).into_owned(),
                                    ),
                                };
                                pre_evaluated_seeds.push((
                                    vec![kv],
                                    vec![JsonValue::Int(u_cnt as i64)],
                                    u_cnt,
                                ));
                                pre_evaluated_keys.insert(k_opt.clone());
                            }

                            let mut merged: CtFastHashMap<Box<[u8]>, (u64, u32)> =
                                HashMap::with_capacity_and_hasher(512, CtBuildHasher::default());
                            for wm in worker_maps {
                                for (k, (sc, hs)) in wm {
                                    if let Some(dst) = merged.get_mut(k.as_ref()) {
                                        dst.0 = dst.0.saturating_add(sc);
                                        dst.1 = dst.1.saturating_add(hs);
                                    } else {
                                        merged.insert(k, (sc, hs));
                                    }
                                }
                            }
                            let s_u64 = num_segs as u64;
                            let tau_m1 = tau - 1;
                            let mut max_outside_ph = s_u64.saturating_mul(tau_m1);
                            let mut cands: Vec<(Option<Box<[u8]>>, u64)> =
                                Vec::with_capacity(merged.len() + usize::from(ph_null_total > 0));
                            if ph_null_total > 0 && !pre_evaluated_keys.contains(&None) {
                                cands.push((None, ph_null_total));
                            }
                            for (b, (sum_cnt, hit_segs)) in merged {
                                let opt_b = Some(b);
                                if pre_evaluated_keys.contains(&opt_b) {
                                    continue;
                                }
                                let missed = s_u64.saturating_sub(hit_segs as u64);
                                // Exact global COUNT(*) via O(log D) `find_dict_code` when `merged.len()` is small,
                                // or sound UB otherwise — both are 100% sound upper bounds on `COUNT(DISTINCT)`!
                                let ub = sum_cnt.saturating_add(missed.saturating_mul(tau_m1));
                                if ub >= l_k {
                                    cands.push((opt_b, ub));
                                }
                            }
                            cands.sort_unstable_by_key(|a| std::cmp::Reverse(a.1));
                            if cands.len() > TOP_M_KEEP {
                                max_outside_ph = max_outside_ph.max(cands[TOP_M_KEEP].1);
                                cands.truncate(TOP_M_KEEP);
                            }
                            #[cfg(test)]
                            Q13_PIGEONHOLE_STEP1_EXECUTIONS.fetch_add(1, AtomicOrdering::Relaxed);
                            pigeonhole_result = Some((cands, max_outside_ph, 0u64));
                        }
                    }
                }
            }
        }
    }

    let (candidates, max_outside_m, total_sk) = if let Some(ph) = pigeonhole_result {
        ph
    } else {
    let weighted_parts: RadixStrChunks<WeightedStrItem> = RadixStrChunks::new(STEP1_SHARDS);
    let null_g_cnt = AtomicU64::new(0);
    let pgm_skipped = AtomicU64::new(0);
    let fallback = AtomicBool::new(false);
    let next_seg = AtomicUsize::new(0);

    let _ = run_ct_workers(seg_workers, |wid| {
        let mut wt_sc = RadixStrScatterBufs::<WeightedStrItem>::new(STEP1_SHARDS, 32_768, 512);
        let mut hot_map = HotStrCountMap::new();
        let mut local_null = 0u64;
        let mut local_sk = 0u64;
        loop {
            if fallback.load(AtomicOrdering::Relaxed) {
                break;
            }
            let idx = next_seg.fetch_add(1, AtomicOrdering::Relaxed);
            if idx >= active_segs.len() {
                break;
            }
            let seg = active_segs[idx];

            // Ultra-Fast Header-Only Path (Compact V2 FDBP header-only): read ONLY the Compact V2 FDBP
            // dictionary header + `dict_counts` via partial `pread` (ZERO BP128 row-code I/O and
            // ZERO `block_cache` pollution on cold queries!).
            if let Some(ref dpred) = header_dict_pred
                && matches!(resolve_pgm_row_window(seg, schema, pred_plan), PgmWindowOutcome::Full)
                && let Some(hdr) =
                    read_dict_str_fdbp_header_only(seg, schema, group_cid, key_ring, block_cache)?
                && let Some(entry_counts) = hdr.dict_entry_counts()
                && entry_counts.len() == hdr.dict_len()
            {
                let row_count = seg.row_count as usize;
                let non_null_sum: u64 = entry_counts.iter().map(|&c| c as u64).sum();
                if non_null_sum <= row_count as u64 {
                    if dpred.matches_null() {
                        local_null += (row_count as u64) - non_null_sum;
                    }
                    let mut push_code = |code: usize| -> bool {
                        let cnt = entry_counts[code] as u64;
                        if cnt == 0 {
                            return true;
                        }
                        let b = hdr.dict_bytes(code);
                        if !dpred.matches_bytes(b) {
                            return true;
                        }
                        let h = ct_hash_bytes(b);
                        wt_sc.push(
                            h,
                            b,
                            |off, len| WeightedStrItem {
                                hash: h,
                                off,
                                len,
                                count: cnt,
                            },
                            &weighted_parts,
                        )
                    };
                    let mut ok = true;
                    match dpred {
                        ct_topk_exact::DictEntryPred::NotEmpty if hdr.lex_sorted => {
                            let start_code =
                                usize::from(hdr.dict_len() > 0 && hdr.dict_bytes(0).is_empty());
                            for code in start_code..hdr.dict_len() {
                                if !push_code(code) {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                        ct_topk_exact::DictEntryPred::SingleLike(cl) if !cl.negated => {
                            let mut mask =
                                ct_topk_exact::dict_like_positive_chunk_mask(hdr.as_ref(), cl);
                            while mask != 0 && ok {
                                let c = mask.trailing_zeros() as usize;
                                mask &= mask - 1;
                                for code in hdr.dict_trigram_chunk_range(c) {
                                    if !push_code(code) {
                                        ok = false;
                                        break;
                                    }
                                }
                            }
                        }
                        _ => {
                            for code in 0..hdr.dict_len() {
                                if !push_code(code) {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                    }
                    if !ok {
                        fallback.store(true, AtomicOrdering::Relaxed);
                        return Ok(());
                    }
                    continue;
                }
            }

            let Some(prep) = prepare_segment_raw_for_multi_agg(
                seg,
                schema,
                pred_plan,
                &step1_load_cols,
                key_ring,
                block_cache,
                per_seg_workers,
            )?
            else {
                fallback.store(true, AtomicOrdering::Relaxed);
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
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            };
            let gv = col_idx_to_view[&group_col_idx];
            if !view_is_str(&views[gv]) {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            }
            let bound_pred =
                BoundTilePlan::bind_for_seg_if_needed(phase1_sels.is_none(), pred_plan, &col_idx_to_view, &views, seg, schema);
            if bound_pred.always_false {
                continue;
            }
            let sels_ref = phase1_sels.as_deref();

            // Ultra-Fast Path: ZERO row scan via `ParsedDictStrFdbp::dict_entry_counts()`!
            if pred_only_on_group_col
                && pgm_row_window.is_none()
                && let CtBlockView::DictStrFdbp(d) = &views[gv]
                && let Some(entry_counts) = d.dict_entry_counts()
                && entry_counts.len() == d.dict.len()
            {
                let g_ops: &[CompiledPredOp<'_>] = bound_pred
                    .groups
                    .first()
                    .map_or(&[], |g| g.ops);
                let allows_null = bound_pred.is_empty();
                let mut total_non_null = 0u64;
                if g_ops.is_empty() {
                    for (code, &cnt_u32) in entry_counts.iter().enumerate() {
                        let cnt = cnt_u32 as u64;
                        total_non_null += cnt;
                        if cnt > 0 {
                            let b = d.dict[code];
                            let h = ct_hash_bytes(b);
                            if !wt_sc.push(
                                h,
                                b,
                                |off, len| WeightedStrItem {
                                    hash: h,
                                    off,
                                    len,
                                    count: cnt,
                                },
                                &weighted_parts,
                            ) {
                                fallback.store(true, AtomicOrdering::Relaxed);
                                return Ok(());
                            }
                        }
                    }
                    if allows_null {
                        local_null += (row_count as u64).saturating_sub(total_non_null);
                    }
                } else {
                    let all_nn = g_ops.iter().all(|o| matches!(o, CompiledPredOp::IsNotNull));
                    let (bits_opt, _bounds, contig_opt, empty) =
                        dict_fdbp_match_bitset(d, g_ops, all_nn);
                    if !empty {
                        if let Some((lo, hi)) = contig_opt {
                            let lo_u = lo as usize;
                            let hi_u = (hi as usize).min(entry_counts.len() - 1);
                            for code in lo_u..=hi_u {
                                let cnt = entry_counts[code] as u64;
                                if cnt > 0 {
                                    let b = d.dict[code];
                                    let h = ct_hash_bytes(b);
                                    if !wt_sc.push(
                                        h,
                                        b,
                                        |off, len| WeightedStrItem {
                                            hash: h,
                                            off,
                                            len,
                                            count: cnt,
                                        },
                                        &weighted_parts,
                                    ) {
                                        fallback.store(true, AtomicOrdering::Relaxed);
                                        return Ok(());
                                    }
                                }
                            }
                        } else if let Some(bits) = bits_opt {
                            for (wi, &w_init) in bits.iter().enumerate() {
                                let mut w = w_init;
                                let base = wi << 6;
                                while w != 0 {
                                    let bit = w.trailing_zeros() as usize;
                                    w &= w - 1;
                                    let code = base + bit;
                                    if code < entry_counts.len() {
                                        let cnt = entry_counts[code] as u64;
                                        if cnt > 0 {
                                            let b = d.dict[code];
                                            let h = ct_hash_bytes(b);
                                            if !wt_sc.push(
                                                h,
                                                b,
                                                |off, len| WeightedStrItem {
                                                    hash: h,
                                                    off,
                                                    len,
                                                    count: cnt,
                                                },
                                                &weighted_parts,
                                            ) {
                                                fallback.store(true, AtomicOrdering::Relaxed);
                                                return Ok(());
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                continue;
            }

            // Fast Dict-code frequency scan when `dict_entry_counts` is unavailable or filtered.
            if let Some(dict) = views[gv].dict_entries() {
                let mut counts = vec![0u64; dict.len()];
                let dense_unfiltered = sels_ref.is_none() && bound_pred.is_empty();
                let (has_any_empty, unique_empty_code) = classify_dict_empty_codes(dict);
                let not_empty_only = sels_ref.is_none()
                    && bound_plan_is_single_not_empty_str_on_view(&bound_pred, gv);
                let mut c_buf = [u32::MAX; 128];
                let mut mask_buf = Vec::new();
                let mut sel_buf = Vec::new();
                let mut c_reader = CachedDictCodeBlockReader::new();
                let mut str_cursors: Vec<CtTileStrCursor<'_>> = (0..views.len())
                    .map(|_| CtTileStrCursor::new_empty())
                    .collect();

                for t in tile_start..tile_end {
                    if not_empty_only {
                        if dict_tile_all_empty_or_null(&views[gv], t, unique_empty_code) {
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
                            views[gv].unpack_dict_codes_range(row, take, &mut c_buf[..take]);
                            if let Some(ec) = unique_empty_code {
                                for &code in &c_buf[..take] {
                                    if code != u32::MAX && code != ec {
                                        counts[code as usize] += 1;
                                    }
                                }
                            } else if !has_any_empty {
                                for &code in &c_buf[..take] {
                                    if code != u32::MAX {
                                        counts[code as usize] += 1;
                                    }
                                }
                            } else {
                                for &code in &c_buf[..take] {
                                    if code != u32::MAX && !dict[code as usize].is_empty() {
                                        counts[code as usize] += 1;
                                    }
                                }
                            }
                            row += take;
                        }
                    } else if dense_unfiltered {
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
                            views[gv].unpack_dict_codes_range(row, take, &mut c_buf[..take]);
                            for &code in &c_buf[..take] {
                                if code == u32::MAX {
                                    local_null += 1;
                                } else {
                                    counts[code as usize] += 1;
                                }
                            }
                            row += take;
                        }
                    } else {
                        run_tile_rows_sels_or_window(
                            t,
                            CT_TILE_ROWS,
                            row_count,
                            pgm_row_window,
                            sels_ref,
                            &bound_pred,
                            &views,
                            &mut mask_buf,
                            &mut sel_buf,
                            &mut str_cursors,
                            |row, _| {
                                match c_reader.get(&views[gv], row, row_count) {
                                    None => local_null += 1,
                                    Some(c) => counts[c] += 1,
                                }
                                Ok(())
                            },
                        )?;
                    }
                }
                for (code, &cnt) in counts.iter().enumerate() {
                    if cnt > 0 {
                        let b = dict[code];
                        let h = ct_hash_bytes(b);
                        if !wt_sc.push(
                            h,
                            b,
                            |off, len| WeightedStrItem {
                                hash: h,
                                off,
                                len,
                                count: cnt,
                            },
                            &weighted_parts,
                        ) {
                            fallback.store(true, AtomicOrdering::Relaxed);
                            return Ok(());
                        }
                    }
                }
            } else {
                // Non-dict string column fallback.
                let mut mask_buf = Vec::new();
                let mut sel_buf = Vec::new();
                let mut str_cursors: Vec<CtTileStrCursor<'_>> = (0..views.len())
                    .map(|_| CtTileStrCursor::new_empty())
                    .collect();
                for t in tile_start..tile_end {
                    run_tile_rows_sels_or_window(
                        t,
                        CT_TILE_ROWS,
                        row_count,
                        pgm_row_window,
                        sels_ref,
                        &bound_pred,
                        &views,
                        &mut mask_buf,
                        &mut sel_buf,
                        &mut str_cursors,
                        |row, curs| {
                            if fallback.load(AtomicOrdering::Relaxed) {
                                return Ok(());
                            }
                            match read_view_bytes_at(&views[gv], &mut curs[gv], row)? {
                                None => local_null += 1,
                                Some(b) => {
                                    let h = ct_hash_bytes(b);
                                    if !hot_map.try_add(b, h)
                                        && !wt_sc.push(
                                            h,
                                            b,
                                            |off, len| WeightedStrItem {
                                                hash: h,
                                                off,
                                                len,
                                                count: 1,
                                            },
                                            &weighted_parts,
                                        )
                                    {
                                        fallback.store(true, AtomicOrdering::Relaxed);
                                    }
                                }
                            }
                            Ok(())
                        },
                    )?;
                }
            }
        }
        if !hot_map.flush_into_radix(&mut wt_sc, &weighted_parts) {
            fallback.store(true, AtomicOrdering::Relaxed);
        }
        wt_sc.flush_all(&weighted_parts, wid);
        if local_null > 0 {
            null_g_cnt.fetch_add(local_null, AtomicOrdering::Relaxed);
        }
        if local_sk > 0 {
            pgm_skipped.fetch_add(local_sk, AtomicOrdering::Relaxed);
        }
        Ok(())
    })?;

    if fallback.load(AtomicOrdering::Relaxed) {
        return Ok(None);
    }
    let total_sk = pgm_skipped.load(AtomicOrdering::Relaxed);
    let merged_null_cnt = null_g_cnt.load(AtomicOrdering::Relaxed);

    // Pass 1b: Merge 64 shards in parallel, extracting top `TOP_M_KEEP` strings + exact `max_outside`.
    let p2_workers = ct_worker_count().clamp(1, STEP1_SHARDS);
    let next_p = AtomicUsize::new(0);
    let shard_outs: Vec<(Vec<(Box<[u8]>, u64)>, u64)> = run_ct_workers(p2_workers, |_| {
        let mut map: FlatArenaStrMap<u64> = FlatArenaStrMap::with_capacity(1024, 32_768);
        let mut local_top: Vec<(Box<[u8]>, u64)> = Vec::new();
        let mut local_max_outside = 0u64;
        loop {
            let p = next_p.fetch_add(1, AtomicOrdering::Relaxed);
            if p >= STEP1_SHARDS {
                break;
            }
            let chunks = weighted_parts.take_part(p);
            if chunks.is_empty() {
                continue;
            }
            map.clear();
            for chunk in chunks {
                for it in &chunk.items {
                    let s = it.off as usize;
                    let b = &chunk.bytes[s..s + it.len as usize];
                    let Some(cnt_ref) = map.get_or_insert_with(b, it.hash, || 0u64) else {
                        fallback.store(true, AtomicOrdering::Relaxed);
                        return Ok((Vec::new(), 0));
                    };
                    *cnt_ref += it.count;
                }
            }
            // Extract top `TOP_M_KEEP` from this shard and record exact max of any excluded key.
            let mut entries: Vec<(usize, u64)> = Vec::with_capacity(map.len);
            for (si, s) in map.slots.iter().enumerate() {
                if s.off != u32::MAX {
                    entries.push((si, s.val));
                }
            }
            if entries.len() > TOP_M_KEEP {
                entries.select_nth_unstable_by(TOP_M_KEEP, |a, b| b.1.cmp(&a.1));
                for &(_, c) in &entries[TOP_M_KEEP..] {
                    local_max_outside = local_max_outside.max(c);
                }
                entries.truncate(TOP_M_KEEP);
            }
            for (si, c) in entries {
                let s = &map.slots[si];
                let b = map.slice_at(s.off, s.len);
                local_top.push((b.to_vec().into_boxed_slice(), c));
            }
        }
        Ok((local_top, local_max_outside))
    })?;

    if fallback.load(AtomicOrdering::Relaxed) {
        return Ok(None);
    }

    let mut candidates: Vec<(Option<Box<[u8]>>, u64)> = Vec::new();
    let mut max_outside_m = 0u64;
    if merged_null_cnt > 0 {
        candidates.push((None, merged_null_cnt));
    }
    for (lt, lmo) in shard_outs {
        max_outside_m = max_outside_m.max(lmo);
        for (b, c) in lt {
            candidates.push((Some(b), c));
        }
    }
    candidates.sort_unstable_by_key(|a| std::cmp::Reverse(a.1));
    if candidates.len() > TOP_M_KEEP {
        max_outside_m = max_outside_m.max(candidates[TOP_M_KEEP].1);
        candidates.truncate(TOP_M_KEEP);
    }
    (candidates, max_outside_m, total_sk)
    };
    if candidates.is_empty() && pre_evaluated_seeds.is_empty() {
        return Ok(Some((Vec::new(), total_sk)));
    }

    // Step 2: Iterative exact `COUNT(DISTINCT v)` evaluation on candidate strings!
    let mut step2_load_cols: Vec<usize> = Vec::with_capacity(4);
    step2_load_cols.push(group_col_idx);
    step2_load_cols.push(dist_col_idx);
    pred_plan.collect_declared_col_indices(&mut step2_load_cols);
    step2_load_cols.sort_unstable();
    step2_load_cols.dedup();

    let mut evaluated: Vec<(Vec<JsonValue>, Vec<JsonValue>, u64)> = pre_evaluated_seeds;
    let mut next_idx = 0usize;
    let init_batch = (k_lim * 4).clamp(32, 64);

    while next_idx <= candidates.len() {
        let b_k_opt: Option<u64> = if evaluated.len() >= k_lim {
            evaluated.sort_by(|a, b| {
                cmp_final_agg_rows(
                    &(a.0.clone(), a.1.clone()),
                    &(b.0.clone(), b.1.clone()),
                    &tk.order_by,
                )
            });
            Some(evaluated[k_lim - 1].2)
        } else {
            None
        };

        let next_upper_bound = if next_idx < candidates.len() {
            candidates[next_idx].1
        } else {
            max_outside_m
        };

        if let Some(b_k) = b_k_opt
            && next_upper_bound < b_k
        {
            // 100% MATHEMATICALLY PROVEN EXACT!
            break;
        }
        if next_idx >= candidates.len() {
            // Even after evaluating all `TOP_M_KEEP` candidates, `max_outside_m >= B_K`!
            // Fall back cleanly to general radix engine to guarantee 100% exactness!
            if b_k_opt.is_some_and(|b_k| max_outside_m >= b_k)
                || (b_k_opt.is_none() && max_outside_m > 0)
            {
                return Ok(None);
            }
            break;
        }

        let batch_end = if let Some(b_k) = b_k_opt {
            let need_end = candidates[next_idx..]
                .partition_point(|c| c.1 >= b_k)
                + next_idx;
            let rem = need_end.saturating_sub(next_idx).max(1);
            (next_idx + rem.min(256)).min(candidates.len())
        } else {
            (next_idx + init_batch).min(candidates.len())
        };

        let batch_slice = &candidates[next_idx..batch_end];
        let batch_len = batch_slice.len();
        let mut str_to_gid: CtFastHashMap<&[u8], u16> =
            HashMap::with_capacity_and_hasher(batch_len * 2, CtBuildHasher::default());
        let mut null_gid: Option<u16> = None;
        let mut min_slen = usize::MAX;
        let mut max_slen = 0usize;
        for (gid, (b_opt, _)) in batch_slice.iter().enumerate() {
            match b_opt {
                None => null_gid = Some(gid as u16),
                Some(b) => {
                    min_slen = min_slen.min(b.len());
                    max_slen = max_slen.max(b.len());
                    str_to_gid.insert(b.as_ref(), gid as u16);
                }
            }
        }
        let str_to_gid_ref = &str_to_gid;

        let next_s = AtomicUsize::new(0);
        let s2_fallback = AtomicBool::new(false);
        let worker_sets: Vec<Vec<FlatI64Set>> = run_ct_workers(seg_workers, |_| {
            let mut sets: Vec<FlatI64Set> = (0..batch_len)
                .map(|_| FlatI64Set::new_empty())
                .collect();
            loop {
                if s2_fallback.load(AtomicOrdering::Relaxed) {
                    break;
                }
                let idx = next_s.fetch_add(1, AtomicOrdering::Relaxed);
                if idx >= active_segs.len() {
                    break;
                }
                let seg = active_segs[idx];
                let Some(prep) = prepare_segment_raw_for_multi_agg(
                    seg,
                    schema,
                    pred_plan,
                    &step2_load_cols,
                    key_ring,
                    block_cache,
                    per_seg_workers,
                )?
                else {
                    s2_fallback.store(true, AtomicOrdering::Relaxed);
                    break;
                };
                let PreparedSegRaw::Ready {
                    raw_blocks,
                    active_col_indices,
                    pgm_row_window,
                    tile_range: (tile_start, tile_end),
                    phase1_sels,
                    ..
                } = prep
                else {
                    continue;
                };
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
                    s2_fallback.store(true, AtomicOrdering::Relaxed);
                    break;
                };
                let gv = col_idx_to_view[&group_col_idx];
                let dv = col_idx_to_view[&dist_col_idx];
                let bound_pred =
                    BoundTilePlan::bind_for_seg_if_needed(phase1_sels.is_none(), pred_plan, &col_idx_to_view, &views, seg, schema);
                if bound_pred.always_false {
                    continue;
                }
                let sels_ref = phase1_sels.as_deref();
                let dv_nbm = views[dv].null_bitmap();

                let mut has_last_hit = false;
                let mut last_hit_gid = u16::MAX;
                let mut last_hit_v = 0i64;

                // Ultra-Fast Dict Path: O(log D) binary search per candidate on lex-sorted `DictStrFdbp`!
                if let Some(dict) = views[gv].dict_entries() {
                    let is_lex_sorted = matches!(&views[gv], CtBlockView::DictStrFdbp(d) if d.lex_sorted);
                    let mut code_to_gid: Vec<(u32, u16)> = Vec::new();
                    if is_lex_sorted {
                        for (gid, (b_opt, _)) in batch_slice.iter().enumerate() {
                            if let Some(b) = b_opt {
                                let target = b.as_ref();
                                let lo = dict.partition_point(|&entry| entry < target);
                                let hi = dict.partition_point(|&entry| entry <= target);
                                for code in lo..hi {
                                    code_to_gid.push((code as u32, gid as u16));
                                }
                            }
                        }
                    } else {
                        for (code, &entry) in dict.iter().enumerate() {
                            if entry.len() >= min_slen
                                && entry.len() <= max_slen
                                && let Some(&gid) = str_to_gid_ref.get(entry)
                            {
                                code_to_gid.push((code as u32, gid));
                            }
                        }
                    }
                    let seg_has_nulls = null_gid.is_some() && views[gv].null_bitmap().is_some();
                    if code_to_gid.is_empty() && !seg_has_nulls {
                        // ZERO candidates exist in this segment -> skip completely!
                        continue;
                    }
                    let mut min_code = u32::MAX;
                    let mut max_code = 0u32;
                    let mut code_map: CtFastHashMap<u32, u16> =
                        HashMap::with_capacity_and_hasher(code_to_gid.len() * 2, CtBuildHasher::default());
                    for &(c, gid) in &code_to_gid {
                        min_code = min_code.min(c);
                        max_code = max_code.max(c);
                        code_map.insert(c, gid);
                    }
                    let dense_or_not_empty = sels_ref.is_none()
                        && (bound_pred.is_empty()
                            || bound_plan_is_single_not_empty_str_on_view(&bound_pred, gv));
                    let mut c_buf = [u32::MAX; 128];
                    let mut u_buf = [0i64; 128];
                    let mut hit_gids = [u16::MAX; 128];
                    let mut mask_buf = Vec::new();
                    let mut sel_buf = Vec::new();
                    let mut c_reader = CachedDictCodeBlockReader::new();
                    let mut u_reader = CachedI64BlockReader::new();
                    let mut str_cursors: Vec<CtTileStrCursor<'_>> = (0..views.len())
                        .map(|_| CtTileStrCursor::new_empty())
                        .collect();

                    for t in tile_start..tile_end {
                        // O(1) per-tile `(min_rank, max_rank)` skip when no nulls match!
                        if !seg_has_nulls
                            && let CtBlockView::DictStrFdbp(d) = &views[gv]
                        {
                            let (tmin, tmax) = d.tile_minmax(t);
                            if tmax < min_code || tmin > max_code {
                                continue;
                            }
                        }
                        if dense_or_not_empty {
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
                                views[gv].unpack_dict_codes_range(row, take, &mut c_buf[..take]);
                                let mut any_hit = false;
                                for j in 0..take {
                                    let code = c_buf[j];
                                    let gid_opt = if code == u32::MAX {
                                        null_gid
                                    } else if code >= min_code && code <= max_code {
                                        code_map.get(&code).copied()
                                    } else {
                                        None
                                    };
                                    if let Some(gid) = gid_opt {
                                        hit_gids[j] = gid;
                                        any_hit = true;
                                    } else {
                                        hit_gids[j] = u16::MAX;
                                    }
                                }
                                if !any_hit {
                                    row += take;
                                    continue;
                                }
                                // Unpack `dist_col` ONLY for blocks that have >= 1 candidate hit!
                                views[dv].unpack_i64_range(row, take, &mut u_buf[..take]);
                                for j in 0..take {
                                    let gid = hit_gids[j];
                                    if gid == u16::MAX {
                                        continue;
                                    }
                                    let r = row + j;
                                    if dv_nbm.is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0)
                                    {
                                        continue;
                                    }
                                    let v = u_buf[j];
                                    if has_last_hit && last_hit_gid == gid && last_hit_v == v {
                                        continue;
                                    }
                                    has_last_hit = true;
                                    last_hit_gid = gid;
                                    last_hit_v = v;
                                    sets[gid as usize].insert(v);
                                }
                                row += take;
                            }
                        } else {
                            run_tile_rows_sels_or_window(
                                t,
                                CT_TILE_ROWS,
                                row_count,
                                pgm_row_window,
                                sels_ref,
                                &bound_pred,
                                &views,
                                &mut mask_buf,
                                &mut sel_buf,
                                &mut str_cursors,
                                |row, _| {
                                    let gid_opt = match c_reader.get(&views[gv], row, row_count) {
                                        None => null_gid,
                                        Some(ci) => {
                                            let c = ci as u32;
                                            if c >= min_code && c <= max_code {
                                                code_map.get(&c).copied()
                                            } else {
                                                None
                                            }
                                        }
                                    };
                                    let Some(gid) = gid_opt else {
                                        return Ok(());
                                    };
                                    if let Some(v) = u_reader.get(&views[dv], row, row_count) {
                                        if has_last_hit && last_hit_gid == gid && last_hit_v == v {
                                            return Ok(());
                                        }
                                        has_last_hit = true;
                                        last_hit_gid = gid;
                                        last_hit_v = v;
                                        sets[gid as usize].insert(v);
                                    }
                                    Ok(())
                                },
                            )?;
                        }
                    }
                } else {
                    // Non-dict string column path.
                    let mut mask_buf = Vec::new();
                    let mut sel_buf = Vec::new();
                    let mut u_reader = CachedI64BlockReader::new();
                    let mut str_cursors: Vec<CtTileStrCursor<'_>> = (0..views.len())
                        .map(|_| CtTileStrCursor::new_empty())
                        .collect();
                    for t in tile_start..tile_end {
                        run_tile_rows_sels_or_window(
                            t,
                            CT_TILE_ROWS,
                            row_count,
                            pgm_row_window,
                            sels_ref,
                            &bound_pred,
                            &views,
                            &mut mask_buf,
                            &mut sel_buf,
                            &mut str_cursors,
                            |row, curs| {
                                let gid_opt = match read_view_bytes_at(&views[gv], &mut curs[gv], row)? {
                                    None => null_gid,
                                    Some(b) => {
                                        if b.len() >= min_slen && b.len() <= max_slen {
                                            str_to_gid_ref.get(b).copied()
                                        } else {
                                            None
                                        }
                                    }
                                };
                                let Some(gid) = gid_opt else {
                                    return Ok(());
                                };
                                if let Some(v) = u_reader.get(&views[dv], row, row_count) {
                                    if has_last_hit && last_hit_gid == gid && last_hit_v == v {
                                        return Ok(());
                                    }
                                    has_last_hit = true;
                                    last_hit_gid = gid;
                                    last_hit_v = v;
                                    sets[gid as usize].insert(v);
                                }
                                Ok(())
                            },
                        )?;
                    }
                }
            }
            Ok(sets)
        })?;

        if s2_fallback.load(AtomicOrdering::Relaxed) {
            return Ok(None);
        }

        let merge_workers = ct_worker_count().min(batch_len).max(1);
        let ws_ref = worker_sets.as_slice();
        let exact_distincts: Vec<u64> = run_ct_tasks(batch_len, merge_workers, |gid| {
            let mut merged_set = FlatI64Set::new_empty();
            for w in ws_ref {
                merged_set.merge_from(&w[gid]);
            }
            Ok(merged_set.len() as u64)
        })?;

        for (rel, dist_cnt) in exact_distincts.into_iter().enumerate() {
            let k_json = match &candidates[next_idx + rel].0 {
                Some(b) => JsonValue::String(String::from_utf8_lossy(b).into_owned()),
                None => JsonValue::Null,
            };
            evaluated.push((vec![k_json], vec![JsonValue::Int(dist_cnt as i64)], dist_cnt));
        }

        next_idx = batch_end;
    }

    evaluated.sort_by(|a, b| {
        cmp_final_agg_rows(
            &(a.0.clone(), a.1.clone()),
            &(b.0.clone(), b.1.clone()),
            &tk.order_by,
        )
    });
    evaluated.truncate(k_lim);
    let out = evaluated.into_iter().map(|(k, v, _)| (k, v)).collect();
    Ok(Some((out, total_sk)))
}

// =============================================================================
// 2. Zone-Map-Sorted Bounded-Wave Top-K with Dict-Trigram `LIKE` (`Q23`, `Q24`, `Q25`, `Q26`)
// =============================================================================

/// Zone-map-sorted bounded-wave Top-K engine for multi-segment filtered
/// `ORDER BY <int|temporal> [ASC|DESC] LIMIT K`:
/// - `candidate_segs` is ALREADY sorted by `order_col` zone map (`min` ASC / `max` DESC).
/// - Processes segments in bounded parallel waves (wave 0 = 4, wave 1+ = 8), NEVER reading all 139
///   segments upfront!
/// - Between waves AND before opening each segment inside a wave, checks `seg.zone_map` against the
///   global Top-K cutoff and prunes all remaining segments immediately with ZERO disk reads!
/// - Inside each active segment:
///   - When a tight cutoff is already established: loads ONLY `order_col` first, prunes 128-row
///     BP128 blocks against `cutoff` (if 0 blocks survive -> skips segment WITHOUT loading filter
///     columns!), and evaluates sparse surviving rows directly with a persistent per-segment cache.
///   - When a positive `LIKE` targets a `DictStrFdbp` column: uses `trigram_candidate_chunk_mask` +
///     L1 bitset to skip 0-match segments completely (ZERO BP128 unpack, ZERO `order_col` read!),
///     or collects tiny `matching_row_ids` and reads `order_col` ONLY for matching tiles/rows!
///   - Otherwise: sorts the segment's 128-row `order_col` blocks best-first and evaluates in batches
///     with a PERSISTENT per-segment `raw_cache` (eliminating the `Q23`/`Q24` cache-drop regression!).
#[allow(clippy::too_many_arguments)]
pub(super) fn try_zone_map_wave_topk(
    segs_slice: &[CtsegMeta],
    candidate_segs: &[(usize, Option<TopKKey>, bool)],
    schema: &CustomTableSchema,
    ord_def: &CustomColDef,
    order_is_temporal: bool,
    desc: bool,
    limit: usize,
    preds: &[CtColPred],
    plan: &CompiledCtPlan<'_>,
    heap: &mut BinaryHeap<TopKHeapItem>,
    saved_ord_blocks: &mut HashMap<usize, Arc<Vec<u8>>>,
    pruned_segs_out: &mut u64,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<bool> {
    if ct_int_expr_legacy()
        || candidate_segs.len() < 2
        || limit == 0
        || limit > 1024
        || plan.is_empty()
        || plan.has_extra()
        || !is_declared_int_or_datetime(&ord_def.col_type)
    {
        return Ok(false);
    }
    ct_query_check()?;
    let order_tkind = CtTemporalKind::from_col_type(&ord_def.col_type);
    let order_temporal_v2 = order_is_temporal && !legacy_ct_temporal_apply();
    let mut mem = CtMemGuard::current();
    mem.reserve(limit.saturating_mul(128).max(4096))?;

    let mut pred_col_indices: Vec<usize> = Vec::new();
    plan.collect_declared_col_indices(&mut pred_col_indices);
    pred_col_indices.sort_unstable();
    pred_col_indices.dedup();

    let null_beats_non_null = !desc;
    let mut any_seg_has_nulls = false;
    for &(seg_idx, _, all_non_null) in candidate_segs {
        let seg = &segs_slice[seg_idx];
        if seg.is_remote() || !seg.text_indexes.is_empty() {
            return Ok(false);
        }
        if schema
            .col_cleared_before_seq
            .get(&ord_def.col_id)
            .is_some_and(|&c| c > seg.min_write_seq)
        {
            return Ok(false);
        }
        let Some(entry) = seg.cols_by_id.get(&ord_def.col_id) else {
            return Ok(false);
        };
        if entry.col_type != ord_def.col_type {
            return Ok(false);
        }
        if !all_non_null {
            if null_beats_non_null {
                return Ok(false);
            }
            any_seg_has_nulls = true;
        }
        if order_is_temporal {
            let Some(zm) = entry.zone_map.as_ref() else {
                return Ok(false);
            };
            let ok_scale = if order_temporal_v2 {
                match zm {
                    ZoneMapRange::Int { min, max } => temporal_int_ns_bounds_signed_for_mode(
                        *min,
                        *max,
                        order_tkind,
                        entry.temporal_zm_mode,
                    )
                    .is_some(),
                    _ => false,
                }
            } else {
                match zm {
                    ZoneMapRange::Int { min, max } => temporal_int_ns_bounds(*min, *max).is_some(),
                    ZoneMapRange::UInt { min, max } => {
                        temporal_uint_ns_bounds(*min, *max).is_some()
                    }
                    _ => false,
                }
            };
            if !ok_scale {
                return Ok(false);
            }
        }
        for &ci in &pred_col_indices {
            let cdef = &schema.columns[ci];
            if schema
                .col_cleared_before_seq
                .get(&cdef.col_id)
                .is_some_and(|&c| c > seg.min_write_seq)
            {
                return Ok(false);
            }
            if !seg
                .cols_by_id
                .get(&cdef.col_id)
                .is_some_and(|e| e.col_type == cdef.col_type)
            {
                return Ok(false);
            }
        }
    }

    if !desc
        && !any_seg_has_nulls
        && heap.len() >= limit
        && matches!(heap.peek().unwrap().key, TopKKey::Null)
    {
        *pruned_segs_out += candidate_segs.len() as u64;
        return Ok(true);
    }

    #[inline(always)]
    fn i64_to_ord_u64(
        v: i64,
        is_temporal: bool,
        temporal_v2: bool,
        tkind: CtTemporalKind,
    ) -> Option<u64> {
        if temporal_v2 {
            tkind.i64_to_ns_signed(v).map(|ns| (ns as u64) ^ (1u64 << 63))
        } else if is_temporal {
            epoch_i64_to_ns(v)
        } else {
            Some((v as u64) ^ (1u64 << 63))
        }
    }

    #[inline(always)]
    fn key_to_ord_u64(k: &TopKKey, is_temporal: bool, temporal_v2: bool) -> Option<u64> {
        match *k {
            TopKKey::Int(v) if !is_temporal => Some((v as u64) ^ (1u64 << 63)),
            TopKKey::Temporal(Some(ns), _) if temporal_v2 => Some((ns as u64) ^ (1u64 << 63)),
            TopKKey::TsNs(ns) if is_temporal && !temporal_v2 => Some(ns),
            _ => None,
        }
    }

    #[inline(always)]
    fn make_i64_topk_key(
        v: i64,
        is_temporal: bool,
        temporal_v2: bool,
        tkind: CtTemporalKind,
    ) -> TopKKey {
        if temporal_v2 {
            TopKKey::Temporal(tkind.i64_to_ns_signed(v), Some(TemporalRawTie::Int(v)))
        } else if is_temporal {
            match epoch_i64_to_ns(v) {
                Some(ns) => TopKKey::TsNs(ns),
                None => TopKKey::Int(v),
            }
        } else {
            TopKKey::Int(v)
        }
    }

    // Identify primary positive `LIKE` column (if pure conjunctive plan has one) for dict-trigram path.
    let primary_like_col_idx: Option<usize> = if plan.col_cmps.is_empty() && plan.or_groups.is_empty()
    {
        plan.groups.iter().find_map(|g| {
            let PredColTarget::Declared(ci) = g.target else {
                return None;
            };
            let has_pos_like = g.ops.iter().any(|op| {
                matches!(
                    op,
                    CompiledPredOp::Like(cl)
                        if !cl.negated && !matches!(cl.kind, CompiledLikeKind::MatchAll)
                )
            });
            has_pos_like.then_some(ci)
        })
    } else {
        None
    };

    let mut work_heap = heap.clone();
    let shared_cutoff = AtomicU64::new(if desc { 0u64 } else { u64::MAX });
    let cutoff_valid = AtomicBool::new(false);

    let sync_cutoff_from_heap = |h: &BinaryHeap<TopKHeapItem>| {
        if h.len() >= limit
            && let Some(co) =
                key_to_ord_u64(&h.peek().unwrap().key, order_is_temporal, order_temporal_v2)
        {
            if desc {
                shared_cutoff.fetch_max(co, AtomicOrdering::Relaxed);
            } else {
                shared_cutoff.fetch_min(co, AtomicOrdering::Relaxed);
            }
            cutoff_valid.store(true, AtomicOrdering::Release);
        }
    };
    sync_cutoff_from_heap(&work_heap);

    let can_beat = |h: &BinaryHeap<TopKHeapItem>, key: &TopKKey, loc: TopKLoc| -> bool {
        if h.len() < limit {
            return true;
        }
        let worst = h.peek().unwrap();
        let key_cmp = if desc {
            worst.key.cmp(key)
        } else {
            key.cmp(&worst.key)
        };
        key_cmp.then_with(|| loc.cmp(&worst.loc)) == Ordering::Less
    };
    let push_cand = |h: &mut BinaryHeap<TopKHeapItem>, key: TopKKey, loc: TopKLoc| {
        let item = TopKHeapItem { key, loc, desc };
        if h.len() < limit {
            h.push(item);
        } else if let Some(worst) = h.peek()
            && item < *worst
        {
            h.pop();
            h.push(item);
        }
    };

    let all_cands_non_null = candidate_segs.iter().all(|&(_, _, nn)| nn);
    let mut wave_start = 0usize;
    let mut wave_idx = 0usize;
    let mut bail_fallback = false;
    let mut wave_saved_ord: HashMap<usize, Arc<Vec<u8>>> = HashMap::new();
    let max_workers = ct_worker_count();

    while wave_start < candidate_segs.len() {
        // Between-wave exact zone-map pruning!
        if work_heap.len() >= limit
            && let Some(ref seg_bound) = candidate_segs[wave_start].1
        {
            let worst = &work_heap.peek().unwrap().key;
            if desc && *seg_bound < *worst {
                *pruned_segs_out += (candidate_segs.len() - wave_start) as u64;
                break;
            }
            if !desc && all_cands_non_null && *seg_bound > *worst {
                *pruned_segs_out += (candidate_segs.len() - wave_start) as u64;
                break;
            }
        }

        let target_wave_sz = if wave_idx == 0 {
            4usize
        } else {
            8usize
        }
        .min(max_workers.max(1));
        let wave_end = (wave_start + target_wave_sz).min(candidate_segs.len());
        let wave_slice = &candidate_segs[wave_start..wave_end];
        let wave_workers = wave_slice.len().min(max_workers).max(1);

        struct WaveSegOut {
            seg_idx: usize,
            hits: Vec<(usize, TopKKey)>,
            ord_raw: Option<Arc<Vec<u8>>>,
            pruned: bool,
            ok: bool,
        }

        let shared_co_ref = &shared_cutoff;
        let co_valid_ref = &cutoff_valid;

        let wave_res: Vec<WaveSegOut> = run_ct_tasks(wave_slice.len(), wave_workers, |wi| {
            let (seg_idx, ref bound_opt, all_non_null) = wave_slice[wi];
            let seg = &segs_slice[seg_idx];

            // Pre-segment zone-map pruning against live `shared_cutoff` (ZERO disk I/O!).
            if co_valid_ref.load(AtomicOrdering::Acquire)
                && let Some(sb_key) = bound_opt
                && let Some(sb) =
                    key_to_ord_u64(sb_key, order_is_temporal, order_temporal_v2)
            {
                let cur = shared_co_ref.load(AtomicOrdering::Relaxed);
                if (desc && sb < cur) || (!desc && all_non_null && sb > cur) {
                    return Ok(WaveSegOut {
                        seg_idx,
                        hits: Vec::new(),
                        ord_raw: None,
                        pruned: true,
                        ok: true,
                    });
                }
            }

            let row_count = seg.row_count as usize;
            let (win_lo, win_hi) = match resolve_pgm_row_window(seg, schema, plan) {
                PgmWindowOutcome::Empty => {
                    return Ok(WaveSegOut {
                        seg_idx,
                        hits: Vec::new(),
                        ord_raw: None,
                        pruned: false,
                        ok: true,
                    });
                }
                PgmWindowOutcome::Full => (0usize, row_count),
                PgmWindowOutcome::Window(lo, hi) => (lo, hi.min(row_count)),
            };
            if win_lo >= win_hi {
                return Ok(WaveSegOut {
                    seg_idx,
                    hits: Vec::new(),
                    ord_raw: None,
                    pruned: false,
                    ok: true,
                });
            }

            // Drop segment-universal tautologies before evaluating predicates.
            let kept_preds_owned: Option<Vec<CtColPred>>;
            let kept_plan_owned: Option<CompiledCtPlan<'_>>;
            let mut all_tautology = false;
            let eff_plan: &CompiledCtPlan<'_> = if preds
                .iter()
                .any(|p| segment_satisfies_pred_universally(seg, schema, p))
            {
                let kept: Vec<CtColPred> = preds
                    .iter()
                    .filter(|p| !segment_satisfies_pred_universally(seg, schema, p))
                    .cloned()
                    .collect();
                if kept.is_empty() {
                    all_tautology = true;
                    plan
                } else {
                    kept_preds_owned = Some(kept);
                    let Some(ep) =
                        compile_ct_pred_plan(schema, kept_preds_owned.as_deref().unwrap())
                    else {
                        return Ok(WaveSegOut {
                            seg_idx,
                            hits: Vec::new(),
                            ord_raw: None,
                            pruned: false,
                            ok: true,
                        });
                    };
                    kept_plan_owned = Some(ep);
                    kept_plan_owned.as_ref().unwrap()
                }
            } else {
                plan
            };

            let mut file_opt: Option<CtsegReader> = None;
            let mut raw_cache: HashMap<u32, Arc<Vec<u8>>> = HashMap::new();
            let mut local_heap: BinaryHeap<TopKHeapItem> = BinaryHeap::with_capacity(limit + 1);

            let live_cutoff = |h: &BinaryHeap<TopKHeapItem>| -> Option<u64> {
                let mut co = if co_valid_ref.load(AtomicOrdering::Acquire) {
                    Some(shared_co_ref.load(AtomicOrdering::Relaxed))
                } else {
                    None
                };
                if h.len() >= limit
                    && let Some(lco) =
                        key_to_ord_u64(&h.peek().unwrap().key, order_is_temporal, order_temporal_v2)
                {
                    co = Some(match co {
                        None => lco,
                        Some(g) => if desc { g.max(lco) } else { g.min(lco) },
                    });
                }
                co
            };

            let publish_local = |h: &BinaryHeap<TopKHeapItem>| {
                if h.len() >= limit
                    && let Some(lco) =
                        key_to_ord_u64(&h.peek().unwrap().key, order_is_temporal, order_temporal_v2)
                {
                    if desc {
                        shared_co_ref.fetch_max(lco, AtomicOrdering::Relaxed);
                    } else {
                        shared_co_ref.fetch_min(lco, AtomicOrdering::Relaxed);
                    }
                    co_valid_ref.store(true, AtomicOrdering::Release);
                }
            };

            // Fast Mode B (Dict-Trigram `LIKE` first when no tight cutoff yet!):
            // If `primary_like_col_idx` is `COL_ENC_DICT_STR_FDBP` and cutoff isn't tight yet,
            // load ONLY the LIKE column first, prune via `trigram_candidate_chunk_mask`, skip
            // 0-match segments with ZERO BP128 unpack and ZERO `order_col` read!
            let try_like_first = !all_tautology
                && !co_valid_ref.load(AtomicOrdering::Acquire)
                && primary_like_col_idx.is_some();
            if try_like_first
                && let Some(like_ci) = primary_like_col_idx
            {
                let like_cid = schema.columns[like_ci].col_id;
                let num_tiles = row_count.div_ceil(CT_TILE_ROWS);
                let like_ops: &[CompiledPredOp<'_>] = eff_plan
                    .groups
                    .iter()
                    .find(|g| g.target == PredColTarget::Declared(like_ci))
                    .map_or(&[], |g| g.ops.as_slice());

                // Cold `V2_SUPERBLOCKS` partial-superblock LIKE path (`Q23`!): skips reading &
                // decompressing non-matching superblocks (and skips BP128 completely on 0 matches!).
                let sb_rows_opt: Option<Vec<u32>> = if like_ops.len() == 1
                    && !raw_cache.contains_key(&like_cid)
                    && let CompiledPredOp::Like(cl) = &like_ops[0]
                    && !cl.negated
                    && !matches!(cl.kind, CompiledLikeKind::MatchAll)
                {
                    try_eval_fdbp_v2_like_superblocks_matching_rows(
                        seg,
                        schema,
                        like_cid,
                        cl,
                        win_lo,
                        win_hi,
                        key_ring,
                        block_cache,
                    )?
                } else {
                    None
                };

                let mode_b_rows: Option<Vec<u32>> = if let Some(rows) = sb_rows_opt {
                    Some(rows)
                } else {
                    let pgm_at = if win_lo > 0 || win_hi < row_count {
                        let mut at = vec![false; num_tiles];
                        let ts = win_lo / CT_TILE_ROWS;
                        let te = win_hi.div_ceil(CT_TILE_ROWS).min(num_tiles);
                        at[ts..te].fill(true);
                        Some(at)
                    } else {
                        None
                    };
                    read_ctseg_raw_blocks_selective_lazy(
                        &mut file_opt,
                        seg,
                        &[like_cid],
                        pgm_at.as_deref(),
                        row_count,
                        &mut raw_cache,
                        schema,
                        key_ring,
                        block_cache,
                    )?;
                    if !like_ops.is_empty()
                        && let Some(like_raw) = raw_cache.get(&like_cid).cloned()
                        && like_raw.first().copied() == Some(COL_ENC_DICT_STR_FDBP)
                        && let Some(CtBlockView::DictStrFdbp(d)) = CtBlockView::parse_cached(
                            &like_raw,
                            row_count,
                            block_cache,
                            seg,
                            schema,
                            like_cid,
                            key_ring,
                        )?
                    {
                        let (bits_opt, bounds_opt, contig_opt, empty) =
                            dict_fdbp_match_bitset(&d, like_ops, false);
                        if empty {
                            Some(Vec::new())
                        } else {
                            let mut matching_rows: Vec<u32> = Vec::new();
                            let ts = win_lo / CT_TILE_ROWS;
                            let te = win_hi.div_ceil(CT_TILE_ROWS).min(num_tiles);
                            let mut ubuf = [0u64; 128];
                            for t in ts..te {
                                let (tmin, tmax) = d.tile_minmax(t);
                                if let Some((bmin, bmax)) = bounds_opt
                                    && (tmax < bmin || tmin > bmax)
                                {
                                    continue;
                                }
                                let t_start = (t * CT_TILE_ROWS).max(win_lo);
                                let t_end = ((t + 1) * CT_TILE_ROWS).min(win_hi);
                                let mut row = t_start;
                                while row < t_end {
                                    let take = (t_end - row).min(128);
                                    d.ids.unpack_range_u64(row, take, &mut ubuf[..take]);
                                    for (j, &c_u64) in ubuf[..take].iter().enumerate() {
                                        let r = row + j;
                                        if d.is_null(r) {
                                            continue;
                                        }
                                        let c = c_u64 as usize;
                                        let matched = if let Some((lo, hi)) = contig_opt {
                                            c >= lo as usize && c <= hi as usize
                                        } else if let Some(ref bits) = bits_opt {
                                            dict_bitset_test(bits, c)
                                        } else {
                                            false
                                        };
                                        if matched {
                                            matching_rows.push(r as u32);
                                        }
                                    }
                                    row += take;
                                }
                            }
                            Some(matching_rows)
                        }
                    } else {
                        None
                    }
                };
                if let Some(matching_rows) = mode_b_rows {
                    {
                        if matching_rows.is_empty() {
                            return Ok(WaveSegOut {
                                seg_idx,
                                hits: Vec::new(),
                                ord_raw: None,
                                pruned: false,
                                ok: true,
                            });
                        }
                        // Evaluate any remaining predicate columns ONLY on `matching_rows`!
                        let has_other_preds = eff_plan
                            .groups
                            .iter()
                            .any(|g| g.target != PredColTarget::Declared(like_ci));
                        let final_rows: Vec<u32> = if has_other_preds {
                            let Some(sels) = filter_doc_ids_to_tile_sels_with_residual_ex(
                                &mut file_opt,
                                seg,
                                schema,
                                eff_plan,
                                &matching_rows,
                                None,
                                &mut raw_cache,
                                None,
                                false,
                                key_ring,
                                block_cache,
                            )?
                            else {
                                return Ok(WaveSegOut {
                                    seg_idx,
                                    hits: Vec::new(),
                                    ord_raw: None,
                                    pruned: false,
                                    ok: false,
                                });
                            };
                            let mut out = Vec::new();
                            for (t, sel) in sels.iter().enumerate() {
                                let base = t * CT_TILE_ROWS;
                                for &off in sel {
                                    out.push((base + off as usize) as u32);
                                }
                            }
                            out
                        } else {
                            matching_rows
                        };
                        if final_rows.is_empty() {
                            return Ok(WaveSegOut {
                                seg_idx,
                                hits: Vec::new(),
                                ord_raw: None,
                                pruned: false,
                                ok: true,
                            });
                        }
                        // Load `order_col` ONLY for tiles containing `final_rows`!
                        let ord_at = if num_tiles >= 2 && final_rows.len() < row_count {
                            let mut at = vec![false; num_tiles];
                            for &r in &final_rows {
                                at[(r as usize) / CT_TILE_ROWS] = true;
                            }
                            at.iter().any(|&a| !a).then_some(at)
                        } else {
                            None
                        };
                        read_ctseg_raw_blocks_selective_lazy(
                            &mut file_opt,
                            seg,
                            &[ord_def.col_id],
                            ord_at.as_deref(),
                            row_count,
                            &mut raw_cache,
                            schema,
                            key_ring,
                            block_cache,
                        )?;
                        let Some(ord_raw) = raw_cache.get(&ord_def.col_id).cloned() else {
                            return Ok(WaveSegOut {
                                seg_idx,
                                hits: Vec::new(),
                                ord_raw: None,
                                pruned: false,
                                ok: false,
                            });
                        };
                        let Some(ord_view) = CtBlockView::parse_cached(
                            &ord_raw,
                            row_count,
                            block_cache,
                            seg,
                            schema,
                            ord_def.col_id,
                            key_ring,
                        )?
                        else {
                            return Ok(WaveSegOut {
                                seg_idx,
                                hits: Vec::new(),
                                ord_raw: None,
                                pruned: false,
                                ok: false,
                            });
                        };
                        let mut i64_reader = CachedI64BlockReader::new();
                        for &r_u32 in &final_rows {
                            let r = r_u32 as usize;
                            let Some(v) = i64_reader.get(&ord_view, r, row_count) else {
                                continue;
                            };
                            let Some(vk) = i64_to_ord_u64(
                                v,
                                order_is_temporal,
                                order_temporal_v2,
                                order_tkind,
                            ) else {
                                return Ok(WaveSegOut {
                                    seg_idx,
                                    hits: Vec::new(),
                                    ord_raw: None,
                                    pruned: false,
                                    ok: false,
                                });
                            };
                            if let Some(co) = live_cutoff(&local_heap)
                                && ((!desc && vk > co) || (desc && vk < co))
                            {
                                continue;
                            }
                            let key = make_i64_topk_key(
                                v,
                                order_is_temporal,
                                order_temporal_v2,
                                order_tkind,
                            );
                            let loc = TopKLoc::Segment(seg_idx, r);
                            if can_beat(&local_heap, &key, loc) {
                                push_cand(&mut local_heap, key, loc);
                                publish_local(&local_heap);
                            }
                        }
                        let hits: Vec<(usize, TopKKey)> = local_heap
                            .into_iter()
                            .filter_map(|item| match item.loc {
                                TopKLoc::Segment(_, r) => Some((r, item.key)),
                                _ => None,
                            })
                            .collect();
                        let saved = (!hits.is_empty()).then_some(ord_raw);
                        return Ok(WaveSegOut {
                            seg_idx,
                            hits,
                            ord_raw: saved,
                            pruned: false,
                            ok: true,
                        });
                    }
                }
            }

            // Mode A / Mode C: Load `order_col` first, extract 128-row block bounds, prune against
            // live `cutoff`, and evaluate surviving blocks in best-bound order with persistent cache!
            read_ctseg_raw_blocks_selective_lazy(
                &mut file_opt,
                seg,
                &[ord_def.col_id],
                None,
                row_count,
                &mut raw_cache,
                schema,
                key_ring,
                block_cache,
            )?;
            let Some(ord_raw) = raw_cache.get(&ord_def.col_id).cloned() else {
                return Ok(WaveSegOut {
                    seg_idx,
                    hits: Vec::new(),
                    ord_raw: None,
                    pruned: false,
                    ok: false,
                });
            };
            let Some(ord_view) = CtBlockView::parse_cached(
                &ord_raw,
                row_count,
                block_cache,
                seg,
                schema,
                ord_def.col_id,
                key_ring,
            )?
            else {
                return Ok(WaveSegOut {
                    seg_idx,
                    hits: Vec::new(),
                    ord_raw: None,
                    pruned: false,
                    ok: false,
                });
            };

            #[derive(Clone, Copy)]
            struct SegBlk {
                bound: u64,
                other_bound: u64,
                block_idx: u32,
            }
            let init_co = live_cutoff(&local_heap);
            let mut seg_blocks: Vec<SegBlk> = Vec::new();
            match &ord_view {
                CtBlockView::Int64Bp128(p) => {
                    if p.null_bm.is_some() && null_beats_non_null {
                        return Ok(WaveSegOut {
                            seg_idx,
                            hits: Vec::new(),
                            ord_raw: None,
                            pruned: false,
                            ok: false,
                        });
                    }
                    let bp_blocks = p.bp.blocks();
                    let is_signed = p.bp.is_signed();
                    let b_start = win_lo / 128;
                    let b_end = win_hi.div_ceil(128).min(bp_blocks.len());
                    seg_blocks.reserve(b_end.saturating_sub(b_start));
                    for (rel, meta) in bp_blocks[b_start..b_end].iter().enumerate() {
                        if !is_signed
                            && meta.max_val > i64::MAX as u64
                            && meta.min_val <= i64::MAX as u64
                        {
                            return Ok(WaveSegOut {
                                seg_idx,
                                hits: Vec::new(),
                                ord_raw: None,
                                pruned: false,
                                ok: false,
                            });
                        }
                        let (bmin_i, bmax_i) = if p.scale == 1 {
                            (meta.min_val as i64, meta.max_val as i64)
                        } else {
                            let Some((mn, mx)) = p.block_signed_minmax(b_start + rel) else {
                                return Ok(WaveSegOut {
                                    seg_idx,
                                    hits: Vec::new(),
                                    ord_raw: None,
                                    pruned: false,
                                    ok: false,
                                });
                            };
                            (mn, mx)
                        };
                        let (bmin_k, bmax_k) = if order_temporal_v2 {
                            let zm_mode = seg
                                .cols_by_id
                                .get(&ord_def.col_id)
                                .map_or(TemporalZmMode::Legacy, |e| e.temporal_zm_mode);
                            let Some((lo, hi)) = temporal_int_ns_bounds_signed_for_mode(
                                bmin_i,
                                bmax_i,
                                order_tkind,
                                zm_mode,
                            ) else {
                                return Ok(WaveSegOut {
                                    seg_idx,
                                    hits: Vec::new(),
                                    ord_raw: None,
                                    pruned: false,
                                    ok: false,
                                });
                            };
                            ((lo as u64) ^ (1u64 << 63), (hi as u64) ^ (1u64 << 63))
                        } else if order_is_temporal {
                            let Some((lo, hi)) = temporal_int_ns_bounds(bmin_i, bmax_i) else {
                                return Ok(WaveSegOut {
                                    seg_idx,
                                    hits: Vec::new(),
                                    ord_raw: None,
                                    pruned: false,
                                    ok: false,
                                });
                            };
                            (lo, hi)
                        } else {
                            (
                                (bmin_i as u64) ^ (1u64 << 63),
                                (bmax_i as u64) ^ (1u64 << 63),
                            )
                        };
                        let (bound, other_bound) = if desc {
                            (bmax_k, bmin_k)
                        } else {
                            (bmin_k, bmax_k)
                        };
                        if let Some(co) = init_co
                            && ((!desc && bound > co) || (desc && bound < co))
                        {
                            continue;
                        }
                        seg_blocks.push(SegBlk {
                            bound,
                            other_bound,
                            block_idx: (b_start + rel) as u32,
                        });
                    }
                }
                CtBlockView::Int64 { null_bm, data } => {
                    if null_bm.is_some() && null_beats_non_null {
                        return Ok(WaveSegOut {
                            seg_idx,
                            hits: Vec::new(),
                            ord_raw: None,
                            pruned: false,
                            ok: false,
                        });
                    }
                    let n_blks = row_count.div_ceil(128);
                    let b_start = win_lo / 128;
                    let b_end = win_hi.div_ceil(128).min(n_blks);
                    seg_blocks.reserve(b_end.saturating_sub(b_start));
                    for b in b_start..b_end {
                        let r_lo = (b * 128).max(win_lo);
                        let r_hi = ((b + 1) * 128).min(win_hi);
                        let mut mn = i64::MAX;
                        let mut mx = i64::MIN;
                        let mut any_nn = false;
                        for r in r_lo..r_hi {
                            if let Some(bm) = null_bm
                                && (bm[r >> 3] & (1u8 << (r & 7))) != 0
                            {
                                continue;
                            }
                            let off = r * 8;
                            let v = i64::from_le_bytes(data[off..off + 8].try_into().unwrap());
                            mn = mn.min(v);
                            mx = mx.max(v);
                            any_nn = true;
                        }
                        if !any_nn {
                            continue;
                        }
                        let (bmin_k, bmax_k) = if order_temporal_v2 {
                            let zm_mode = seg
                                .cols_by_id
                                .get(&ord_def.col_id)
                                .map_or(TemporalZmMode::Legacy, |e| e.temporal_zm_mode);
                            let Some((lo, hi)) = temporal_int_ns_bounds_signed_for_mode(
                                mn,
                                mx,
                                order_tkind,
                                zm_mode,
                            ) else {
                                return Ok(WaveSegOut {
                                    seg_idx,
                                    hits: Vec::new(),
                                    ord_raw: None,
                                    pruned: false,
                                    ok: false,
                                });
                            };
                            ((lo as u64) ^ (1u64 << 63), (hi as u64) ^ (1u64 << 63))
                        } else if order_is_temporal {
                            let Some((lo, hi)) = temporal_int_ns_bounds(mn, mx) else {
                                return Ok(WaveSegOut {
                                    seg_idx,
                                    hits: Vec::new(),
                                    ord_raw: None,
                                    pruned: false,
                                    ok: false,
                                });
                            };
                            (lo, hi)
                        } else {
                            ((mn as u64) ^ (1u64 << 63), (mx as u64) ^ (1u64 << 63))
                        };
                        let (bound, other_bound) = if desc {
                            (bmax_k, bmin_k)
                        } else {
                            (bmin_k, bmax_k)
                        };
                        if let Some(co) = init_co
                            && ((!desc && bound > co) || (desc && bound < co))
                        {
                            continue;
                        }
                        seg_blocks.push(SegBlk {
                            bound,
                            other_bound,
                            block_idx: b as u32,
                        });
                    }
                }
                _ => {
                    return Ok(WaveSegOut {
                        seg_idx,
                        hits: Vec::new(),
                        ord_raw: None,
                        pruned: false,
                        ok: false,
                    });
                }
            }

            if seg_blocks.is_empty() {
                // ZERO blocks survive `cutoff` -> SKIP SEGMENT WITHOUT READING ANY FILTER COLUMN!
                return Ok(WaveSegOut {
                    seg_idx,
                    hits: Vec::new(),
                    ord_raw: None,
                    pruned: false,
                    ok: true,
                });
            }

            // Sort this segment's surviving blocks in best-bound order!
            if desc {
                seg_blocks.sort_unstable_by(|a, b| {
                    b.bound
                        .cmp(&a.bound)
                        .then_with(|| a.block_idx.cmp(&b.block_idx))
                });
            } else {
                seg_blocks.sort_unstable_by(|a, b| {
                    a.bound
                        .cmp(&b.bound)
                        .then_with(|| a.block_idx.cmp(&b.block_idx))
                });
            }

            // Evaluate blocks in growing batches while RETAINING `raw_cache` across batches
            // (eliminating the `Q23`/`Q24` repeated-decode regression!).
            let ord_nbm = ord_view.null_bitmap();
            let mut blk_i64 = [0i64; 128];
            let mut i64_reader = CachedI64BlockReader::new();
            let mut cursor = 0usize;
            let mut batch_sz = limit.clamp(16, 64);

            while cursor < seg_blocks.len() {
                let cur_co = live_cutoff(&local_heap);
                if let Some(co) = cur_co
                    && ((!desc && seg_blocks[cursor].bound > co)
                        || (desc && seg_blocks[cursor].bound < co))
                {
                    break;
                }
                let take = batch_sz.min(seg_blocks.len() - cursor);
                let mut batch_blks: Vec<SegBlk> = seg_blocks[cursor..cursor + take]
                    .iter()
                    .copied()
                    .filter(|gb| match cur_co {
                        None => true,
                        Some(co) => (!desc && gb.bound <= co) || (desc && gb.bound >= co),
                    })
                    .collect();
                cursor += take;
                if batch_blks.is_empty() {
                    break;
                }
                batch_blks.sort_unstable_by_key(|b| b.block_idx);

                let mut batch_docs: Vec<u32> = Vec::with_capacity(batch_blks.len() * 128);
                for gb in batch_blks {
                    let b = gb.block_idx as usize;
                    let r_lo = (b * 128).max(win_lo);
                    let r_hi = (b * 128 + 128).min(win_hi);
                    if r_lo >= r_hi {
                        continue;
                    }
                    let whole_ok = match cur_co {
                        None => true,
                        Some(co) => {
                            (!desc && gb.other_bound <= co) || (desc && gb.other_bound >= co)
                        }
                    };
                    if whole_ok {
                        if let Some(bm) = ord_nbm {
                            for r in r_lo..r_hi {
                                if (bm[r >> 3] & (1u8 << (r & 7))) == 0 {
                                    batch_docs.push(r as u32);
                                }
                            }
                        } else {
                            for r in r_lo..r_hi {
                                batch_docs.push(r as u32);
                            }
                        }
                    } else {
                        let co = cur_co.unwrap();
                        let n = r_hi - r_lo;
                        ord_view.unpack_i64_range(r_lo, n, &mut blk_i64[..n]);
                        for (j, &v) in blk_i64[..n].iter().enumerate() {
                            let r = r_lo + j;
                            if ord_nbm.is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0) {
                                continue;
                            }
                            let Some(vk) = i64_to_ord_u64(
                                v,
                                order_is_temporal,
                                order_temporal_v2,
                                order_tkind,
                            ) else {
                                return Ok(WaveSegOut {
                                    seg_idx,
                                    hits: Vec::new(),
                                    ord_raw: None,
                                    pruned: false,
                                    ok: false,
                                });
                            };
                            if (!desc && vk <= co) || (desc && vk >= co) {
                                batch_docs.push(r as u32);
                            }
                        }
                    }
                }
                if batch_docs.is_empty() {
                    continue;
                }

                if all_tautology {
                    for &d_u32 in &batch_docs {
                        let r = d_u32 as usize;
                        if let Some(v) = i64_reader.get(&ord_view, r, row_count) {
                            let key = make_i64_topk_key(
                                v,
                                order_is_temporal,
                                order_temporal_v2,
                                order_tkind,
                            );
                            let loc = TopKLoc::Segment(seg_idx, r);
                            if can_beat(&local_heap, &key, loc) {
                                push_cand(&mut local_heap, key, loc);
                                publish_local(&local_heap);
                            }
                        }
                    }
                } else {
                    // Keep predicate blocks cached in `raw_cache` across batches in this segment!
                    let keep_set: HashSet<u32> = pred_col_indices
                        .iter()
                        .map(|&ci| schema.columns[ci].col_id)
                        .collect();
                    let Some(sels) = filter_doc_ids_to_tile_sels_with_residual_ex(
                        &mut file_opt,
                        seg,
                        schema,
                        eff_plan,
                        &batch_docs,
                        Some(&keep_set),
                        &mut raw_cache,
                        None,
                        false,
                        key_ring,
                        block_cache,
                    )?
                    else {
                        return Ok(WaveSegOut {
                            seg_idx,
                            hits: Vec::new(),
                            ord_raw: None,
                            pruned: false,
                            ok: false,
                        });
                    };
                    for (t, sel) in sels.iter().enumerate() {
                        if sel.is_empty() {
                            continue;
                        }
                        let t_start = t * CT_TILE_ROWS;
                        for &off in sel {
                            let r = t_start + off as usize;
                            if let Some(v) = i64_reader.get(&ord_view, r, row_count) {
                                let key = make_i64_topk_key(
                                    v,
                                    order_is_temporal,
                                    order_temporal_v2,
                                    order_tkind,
                                );
                                let loc = TopKLoc::Segment(seg_idx, r);
                                if can_beat(&local_heap, &key, loc) {
                                    push_cand(&mut local_heap, key, loc);
                                    publish_local(&local_heap);
                                }
                            }
                        }
                    }
                }

                if local_heap.len() < limit {
                    batch_sz = (batch_sz * 2).min(512);
                }
            }

            let hits: Vec<(usize, TopKKey)> = local_heap
                .into_iter()
                .filter_map(|item| match item.loc {
                    TopKLoc::Segment(_, r) => Some((r, item.key)),
                    _ => None,
                })
                .collect();
            let saved = (!hits.is_empty()).then_some(ord_raw);
            Ok(WaveSegOut {
                seg_idx,
                hits,
                ord_raw: saved,
                pruned: false,
                ok: true,
            })
        })?;

        for out in wave_res {
            if !out.ok {
                bail_fallback = true;
                break;
            }
            if out.pruned {
                *pruned_segs_out += 1;
                continue;
            }
            for (r, key) in out.hits {
                let loc = TopKLoc::Segment(out.seg_idx, r);
                if can_beat(&work_heap, &key, loc) {
                    push_cand(&mut work_heap, key, loc);
                }
            }
            if let Some(raw) = out.ord_raw {
                wave_saved_ord.insert(out.seg_idx, raw);
            }
        }
        if bail_fallback {
            return Ok(false);
        }

        sync_cutoff_from_heap(&work_heap);
        wave_start = wave_end;
        wave_idx += 1;
    }

    if any_seg_has_nulls && work_heap.len() < limit {
        return Ok(false);
    }

    for item in &work_heap {
        if let TopKLoc::Segment(s, _) = item.loc
            && let Some(raw) = wave_saved_ord.remove(&s)
        {
            saved_ord_blocks.insert(s, raw);
        }
    }
    *heap = work_heap;
    Ok(true)
}

// (Section 3 `try_execute_multi_seg_1int_sorted_run_topk` was superseded by the
// single-pass Hybrid L2-Direct + Register-Run-Collapsed L1-WC `IntRunChunk` Radix engine in
// `execute_multi_seg_shape_a_1int`, eliminating DRAM hash-table thrashing and Pass-2 re-scans.)

// =============================================================================
// 4. `code != 0` Late-Materialized Filtered `(Int, DictStr) + COUNT(*)` Top-K (`Q14`, `Q16`)
// =============================================================================

/// Exact `code != 0` block-skipping + late `int_col` materialization + per-segment pre-aggregation
/// + exact upper-bound threshold merge for `GROUP BY (int_col, str_col) WHERE str_col <> ''
/// ORDER BY COUNT(*) DESC LIMIT K` (`Q14` `SearchEngineID, SearchPhrase` & `Q16` `UserID, SearchPhrase`!).
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
#[cfg(test)]
pub(super) static Q14_HEADER_PIGEONHOLE_HITS: AtomicU64 = AtomicU64::new(0);

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(super) fn try_execute_multi_seg_1int_1str_not_empty_topk(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    pred_plan: &CompiledCtPlan<'_>,
    group_keys: &[CustomGroupKey],
    col_idx_by_low: &CtFastHashMap<String, usize>,
    key_order: &[(bool, u8)],
    top_k: Option<&CtAggTopK>,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<(Vec<(Vec<JsonValue>, Vec<JsonValue>)>, u64)>> {
    if ct_int_expr_legacy() {
        return Ok(None);
    }
    run_with_heavy_scan_gate_for_active_segs(active_segs, 128 * 1024 * 1024, || {
        try_execute_multi_seg_1int_1str_not_empty_topk_inner(
            active_segs,
            schema,
            pred_plan,
            group_keys,
            col_idx_by_low,
            key_order,
            top_k,
            key_ring,
            block_cache,
        )
    })
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn try_execute_multi_seg_1int_1str_not_empty_topk_inner(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    pred_plan: &CompiledCtPlan<'_>,
    group_keys: &[CustomGroupKey],
    col_idx_by_low: &CtFastHashMap<String, usize>,
    key_order: &[(bool, u8)],
    top_k: Option<&CtAggTopK>,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<(Vec<(Vec<JsonValue>, Vec<JsonValue>)>, u64)>> {
    if active_segs.len() < 2 || group_keys.len() != 2 || key_order.len() != 2 {
        return Ok(None);
    }
    ct_query_check()?;
    let Some(tk) = top_k else {
        return Ok(None);
    };
    let mut mem = CtMemGuard::current();
    mem.reserve(tk.limit.saturating_mul(256).max(4096))?;
    if tk.limit == 0
        || tk.limit > 256
        || tk.order_by.is_empty()
        || tk.order_by[0].is_group_key
        || tk.order_by[0].index != 0
        || !tk.order_by[0].desc
    {
        return Ok(None);
    }

    // Identify `(int_col_idx, str_col_idx, str_first)` where both keys are bare declared columns.
    let (int_pos, str_pos) = match (key_order[0].0, key_order[1].0) {
        (false, true) => (0usize, 1usize),
        (true, false) => (1usize, 0usize),
        _ => return Ok(None),
    };
    let (CustomGroupKey::Column(int_name), CustomGroupKey::Column(str_name)) =
        (&group_keys[int_pos], &group_keys[str_pos])
    else {
        return Ok(None);
    };
    let Some(&int_col_idx) = col_idx_by_low.get(&int_name.to_ascii_lowercase()) else {
        return Ok(None);
    };
    let Some(&str_col_idx) = col_idx_by_low.get(&str_name.to_ascii_lowercase()) else {
        return Ok(None);
    };
    if !is_declared_int_non_temporal(&schema.columns[int_col_idx].col_type)
        || !is_declared_str_like(&schema.columns[str_col_idx].col_type)
    {
        return Ok(None);
    }

    // Require single `str_col <> ''` predicate (no extra/col_cmps/or_groups).
    if pred_plan.has_extra()
        || !pred_plan.col_cmps.is_empty()
        || !pred_plan.or_groups.is_empty()
        || pred_plan.groups.len() != 1
        || pred_plan.groups[0].target != PredColTarget::Declared(str_col_idx)
        || !plan_col_is_only_not_empty_str(pred_plan, str_col_idx)
    {
        return Ok(None);
    }

    let k_lim = tk.limit;
    let keep_m = (k_lim * 16).clamp(256, 2048);
    let str_cid = schema.columns[str_col_idx].col_id;
    let int_cid = schema.columns[int_col_idx].col_id;

    // 100% mathematically exact Header-Pigeonhole fast path (`Q14`!):
    // For any `(int_val, str_val)` group, `COUNT(int_val, str_val) <= global_count(str_val)`.
    // 1. Seed top `<= 32` heavy non-empty strings from 3 spread FDBP headers (~1 ms).
    // 2. Evaluate exact `(Option<i64>, seed_str)` counts across all S segments using O(1)
    //    `[min_code..=max_code]` tile & 128-row BP128 block skips (~6 ms) -> tight exact `L_k`!
    // 3. Set `tau = ceil(L_k / S)`, scan `dict_counts >= tau` with exact partial-sum upper-bound
    //    pruning `p_sum + (S - seen_segs) * (tau - 1) >= L_k`, verify exact `global_count(s) >= L_k`.
    // 4. Evaluate ONLY the tiny remaining non-seed survivors (typically 0..10 strings!), merge,
    //    sort by `tk.order_by`, truncate to `k_lim`, and return!
    if active_segs.len() >= 4 && k_lim <= 64 {
        let s_count = active_segs.len();
        let all_clear_ok = active_segs.iter().all(|seg| {
            seg.row_count > 0
                && !schema
                    .col_cleared_before_seq
                    .get(&str_cid)
                    .is_some_and(|&c| c > seg.min_write_seq)
                && !schema
                    .col_cleared_before_seq
                    .get(&int_cid)
                    .is_some_and(|&c| c > seg.min_write_seq)
        });
        let mut hdrs_opt: Option<Vec<Arc<DictStrFdbpHeader>>> = None;
        if all_clear_ok {
            let mut hdrs: Vec<Arc<DictStrFdbpHeader>> = Vec::with_capacity(s_count);
            let mut ok = true;
            for seg in active_segs {
                if let Some(h) = read_dict_str_fdbp_header_only(
                    seg,
                    schema,
                    str_cid,
                    key_ring,
                    block_cache,
                )?
                    && h.lex_sorted
                    && h.dict_entry_counts().is_some()
                {
                    hdrs.push(h);
                } else {
                    ok = false;
                    break;
                }
            }
            if ok && hdrs.len() == s_count {
                let hdr_mem_bytes: usize = hdrs
                    .iter()
                    .map(|h| h.dict_len().saturating_mul(16))
                    .sum();
                mem.reserve(hdr_mem_bytes.min(64 * 1024 * 1024))?;
                hdrs_opt = Some(hdrs);
            }
        }

        if let Some(hdrs) = hdrs_opt {
            let hdrs_ref = hdrs.as_slice();
            let seed_cap = (k_lim * 5).clamp(24, 64);
            let probe_idxs = [0usize, s_count / 2, s_count - 1];
            let mut seed_set: CtFastHashSet<&[u8]> =
                HashSet::with_capacity_and_hasher(seed_cap * 3, CtBuildHasher::default());
            let mut heap: std::collections::BinaryHeap<std::cmp::Reverse<(u32, usize)>> =
                std::collections::BinaryHeap::with_capacity(seed_cap + 1);
            for &si in &probe_idxs {
                let h = &hdrs_ref[si];
                let counts = h.dict_entry_counts().unwrap();
                let start_code = usize::from(h.dict_len() > 0 && h.dict_bytes(0).is_empty());
                heap.clear();
                for (code, &cnt) in counts.iter().enumerate().skip(start_code) {
                    if cnt == 0 {
                        continue;
                    }
                    if heap.len() < seed_cap {
                        heap.push(std::cmp::Reverse((cnt, code)));
                    } else if let Some(&std::cmp::Reverse((mc, _))) = heap.peek()
                        && cnt > mc
                    {
                        heap.pop();
                        heap.push(std::cmp::Reverse((cnt, code)));
                    }
                }
                for std::cmp::Reverse((_, code)) in heap.drain() {
                    let b = h.dict_bytes(code);
                    if !b.is_empty() {
                        seed_set.insert(b);
                    }
                }
            }
            let raw_seeds: Vec<&[u8]> = seed_set.into_iter().collect();
            let seed_totals: Vec<u64> = {
                let sw = ct_worker_count().min(s_count).max(1);
                let next_s = AtomicUsize::new(0);
                let next_ref = &next_s;
                let rs_ref = raw_seeds.as_slice();
                let per_w: Vec<Vec<u64>> = run_ct_workers(sw, |_| {
                    let mut local = vec![0u64; rs_ref.len()];
                    loop {
                        let si = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                        if si >= s_count {
                            break;
                        }
                        let h = &hdrs_ref[si];
                        let counts = h.dict_entry_counts().unwrap();
                        for (ri, &b) in rs_ref.iter().enumerate() {
                            if let Some(c) = h.find_dict_code(b) {
                                local[ri] = local[ri].saturating_add(counts[c] as u64);
                            }
                        }
                    }
                    Ok(local)
                })?;
                let mut tot = vec![0u64; rs_ref.len()];
                for lv in per_w {
                    for (d, s) in tot.iter_mut().zip(lv) {
                        *d = d.saturating_add(s);
                    }
                }
                tot
            };
            let mut ranked_seeds: Vec<(u64, &[u8])> = seed_totals
                .into_iter()
                .zip(raw_seeds)
                .collect();
            ranked_seeds.sort_unstable_by_key(|a| std::cmp::Reverse(a.0));
            ranked_seeds.truncate(48);
            let seed_strs: Vec<&[u8]> = ranked_seeds.into_iter().map(|(_, b)| b).collect();

            // Helper: evaluate exact `(Option<i64>, target_idx)` counts across ALL S segments for
            // a small target string set `targets` (`<= 2048`), skipping non-overlapping tiles &
            // 128-row BP128 blocks in O(1) BEFORE unpacking `int_col`!
            let eval_targets = |targets: &[&[u8]]| -> Result<Option<CtFastHashMap<(Option<i64>, usize), u64>>> {
                if targets.is_empty() {
                    return Ok(Some(HashMap::with_hasher(CtBuildHasher::default())));
                }
                let ok_flag = AtomicBool::new(true);
                let ok_ref = &ok_flag;
                let next_s = AtomicUsize::new(0);
                let next_ref = &next_s;
                let (sw, _) = multi_seg_worker_plan(active_segs);
                let per_w: Vec<CtFastHashMap<(Option<i64>, usize), u64>> = run_ct_workers(sw, |_| {
                    let mut w_map: CtFastHashMap<(Option<i64>, usize), u64> =
                        HashMap::with_capacity_and_hasher(256, CtBuildHasher::default());
                    let mut c_buf = [0u32; 128];
                    let mut i_buf = [0i64; 128];
                    let mut hit_t = [u16::MAX; 128];
                    let mut code_to_t: CtFastHashMap<u32, u16> =
                        HashMap::with_capacity_and_hasher(targets.len() * 2, CtBuildHasher::default());
                    loop {
                        if !ok_ref.load(AtomicOrdering::Relaxed) {
                            break;
                        }
                        let si = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                        if si >= s_count {
                            break;
                        }
                        let h = &hdrs_ref[si];
                        code_to_t.clear();
                        let mut min_c = u32::MAX;
                        let mut max_c = 0u32;
                        for (ti, &tbytes) in targets.iter().enumerate() {
                            if let Some(code) = h.find_dict_code(tbytes) {
                                let cu = code as u32;
                                code_to_t.insert(cu, ti as u16);
                                if cu < min_c {
                                    min_c = cu;
                                }
                                if cu > max_c {
                                    max_c = cu;
                                }
                            }
                        }
                        if code_to_t.is_empty() {
                            continue;
                        }
                        let code_bits: Option<Vec<u64>> = {
                            let span = (max_c - min_c) as usize + 1;
                            if span <= 524_288 {
                                let mut bm = vec![0u64; span.div_ceil(64)];
                                for &cu in code_to_t.keys() {
                                    let rel = (cu - min_c) as usize;
                                    bm[rel >> 6] |= 1u64 << (rel & 63);
                                }
                                Some(bm)
                            } else {
                                None
                            }
                        };
                        let seg = active_segs[si];
                        let rc = seg.row_count as usize;
                        let mut file_opt: Option<CtsegReader> = None;
                        let mut raw_cache: HashMap<u32, Arc<Vec<u8>>> = HashMap::with_capacity(2);
                        read_ctseg_raw_blocks_selective_lazy(
                            &mut file_opt,
                            seg,
                            &[str_cid, int_cid],
                            None,
                            rc,
                            &mut raw_cache,
                            schema,
                            key_ring,
                            block_cache,
                        )?;
                        let (Some(str_raw), Some(int_raw)) =
                            (raw_cache.get(&str_cid), raw_cache.get(&int_cid))
                        else {
                            ok_ref.store(false, AtomicOrdering::Relaxed);
                            break;
                        };
                        let Some(CtBlockView::DictStrFdbp(d)) = CtBlockView::parse_cached(
                            str_raw,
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
                        let Some(int_view) = CtBlockView::parse_cached(
                            int_raw,
                            rc,
                            block_cache,
                            seg,
                            schema,
                            int_cid,
                            key_ring,
                        )?
                        else {
                            ok_ref.store(false, AtomicOrdering::Relaxed);
                            break;
                        };
                        if !int_view.is_int_col() || d.dict.len() != h.dict_len() {
                            ok_ref.store(false, AtomicOrdering::Relaxed);
                            break;
                        }
                        let str_view = CtBlockView::DictStrFdbp(d);
                        let CtBlockView::DictStrFdbp(ref d_ref) = str_view else {
                            unreachable!();
                        };
                        let id_blocks = d_ref.ids.blocks();
                        let int_nbm = int_view.null_bitmap();
                        let num_tiles = rc.div_ceil(CT_TILE_ROWS);
                        for t in 0..num_tiles {
                            let (tmin, tmax) = d_ref.tile_minmax(t);
                            if tmax < min_c || tmin > max_c {
                                continue;
                            }
                            let start = t * CT_TILE_ROWS;
                            let end = (start + CT_TILE_ROWS).min(rc);
                            let mut row = start;
                            let mut b_idx = start / 128;
                            while row < end {
                                let take = (end - row).min(128);
                                if b_idx < id_blocks.len() {
                                    let bm = &id_blocks[b_idx];
                                    if bm.max_val < min_c as u64 || bm.min_val > max_c as u64 {
                                        row += take;
                                        b_idx += 1;
                                        continue;
                                    }
                                }
                                str_view.unpack_dict_codes_range(row, take, &mut c_buf[..take]);
                                let mut any_hit = false;
                                if let Some(bm) = code_bits.as_deref() {
                                    for j in 0..take {
                                        let c = c_buf[j];
                                        let sl = if c >= min_c && c <= max_c {
                                            let rel = (c - min_c) as usize;
                                            if (bm[rel >> 6] & (1u64 << (rel & 63))) != 0 {
                                                code_to_t.get(&c).copied().unwrap_or(u16::MAX)
                                            } else {
                                                u16::MAX
                                            }
                                        } else {
                                            u16::MAX
                                        };
                                        hit_t[j] = sl;
                                        if sl != u16::MAX {
                                            any_hit = true;
                                        }
                                    }
                                } else {
                                    for j in 0..take {
                                        let c = c_buf[j];
                                        let sl = if c != u32::MAX && c >= min_c && c <= max_c {
                                            code_to_t.get(&c).copied().unwrap_or(u16::MAX)
                                        } else {
                                            u16::MAX
                                        };
                                        hit_t[j] = sl;
                                        if sl != u16::MAX {
                                            any_hit = true;
                                        }
                                    }
                                }
                                if !any_hit {
                                    row += take;
                                    b_idx += 1;
                                    continue;
                                }
                                int_view.unpack_i64_range(row, take, &mut i_buf[..take]);
                                for j in 0..take {
                                    let sl = hit_t[j];
                                    if sl == u16::MAX {
                                        continue;
                                    }
                                    let r = row + j;
                                    let ik = if int_nbm
                                        .is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0)
                                    {
                                        None
                                    } else {
                                        Some(i_buf[j])
                                    };
                                    *w_map.entry((ik, sl as usize)).or_insert(0) += 1;
                                }
                                row += take;
                                b_idx += 1;
                            }
                        }
                    }
                    Ok(w_map)
                })?;
                if !ok_flag.load(AtomicOrdering::Relaxed) {
                    return Ok(None);
                }
                let mut merged: CtFastHashMap<(Option<i64>, usize), u64> =
                    HashMap::with_capacity_and_hasher(512, CtBuildHasher::default());
                for wm in per_w {
                    for (k, v) in wm {
                        *merged.entry(k).or_insert(0) += v;
                    }
                }
                Ok(Some(merged))
            };

            if let Some(seed_counts) = eval_targets(&seed_strs)?
                && seed_counts.len() >= k_lim
            {
                let mut vals_desc: Vec<u64> = seed_counts.values().copied().collect();
                let (_, kth_ref, _) =
                    vals_desc.select_nth_unstable_by(k_lim - 1, |a, b| b.cmp(a));
                let l_k = *kth_ref;
                let tau = l_k.div_ceil(s_count as u64);
                if l_k >= 2 && tau >= 2 {
                    let tau_u32 = u32::try_from(tau).unwrap_or(u32::MAX);
                    let scan_ok = AtomicBool::new(true);
                    let scan_ok_ref = &scan_ok;
                    let next_s = AtomicUsize::new(0);
                    let next_s_ref = &next_s;
                    let sw = ct_worker_count().min(s_count).max(1);
                    let per_w_cands: Vec<Vec<(usize, u32, u32)>> = run_ct_workers(sw, |_| {
                        let mut local = Vec::new();
                        loop {
                            if !scan_ok_ref.load(AtomicOrdering::Relaxed) {
                                break;
                            }
                            let si = next_s_ref.fetch_add(1, AtomicOrdering::Relaxed);
                            if si >= s_count {
                                break;
                            }
                            let h = &hdrs_ref[si];
                            let counts = h.dict_entry_counts().unwrap();
                            let start_code =
                                usize::from(h.dict_len() > 0 && h.dict_bytes(0).is_empty());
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

                    if scan_ok.load(AtomicOrdering::Relaxed) {
                        let seed_lookup: CtFastHashSet<&[u8]> =
                            seed_strs.iter().copied().collect();
                        let mut cand_partial: CtFastHashMap<&[u8], (u64, u32)> =
                            HashMap::with_capacity_and_hasher(2048, CtBuildHasher::default());
                        let mut partial_ok = true;
                        'outer: for batch in &per_w_cands {
                            for &(si, ci, cnt) in batch {
                                let b = hdrs_ref[si].dict_bytes(ci as usize);
                                if b.is_empty() || seed_lookup.contains(b) {
                                    continue;
                                }
                                if let Some(ent) = cand_partial.get_mut(b) {
                                    ent.0 = ent.0.saturating_add(cnt as u64);
                                    ent.1 = ent.1.saturating_add(1);
                                } else {
                                    if cand_partial.len() >= 262_144 {
                                        partial_ok = false;
                                        break 'outer;
                                    }
                                    cand_partial.insert(b, (cnt as u64, 1));
                                }
                            }
                        }

                        if partial_ok {
                            let tau_m1 = tau.saturating_sub(1);
                            let mut ub_cands: Vec<&[u8]> = Vec::new();
                            for (b, (p_sum, seen_segs)) in cand_partial {
                                let rem_segs = (s_count as u64).saturating_sub(seen_segs as u64);
                                let ub = p_sum.saturating_add(rem_segs.saturating_mul(tau_m1));
                                if ub >= l_k {
                                    ub_cands.push(b);
                                }
                            }

                            if ub_cands.len() <= 32_768 {
                                let rem_strs: Vec<&[u8]> = if ub_cands.len() >= 32 {
                                    let ub_ref = ub_cands.as_slice();
                                    let next_u = AtomicUsize::new(0);
                                    let next_u_ref = &next_u;
                                    let vw = ct_worker_count().min(ub_cands.len().div_ceil(8)).max(1);
                                    let parts: Vec<Vec<usize>> = run_ct_workers(vw, |_| {
                                        let mut kept = Vec::new();
                                        loop {
                                            let ui = next_u_ref.fetch_add(1, AtomicOrdering::Relaxed);
                                            if ui >= ub_ref.len() {
                                                break;
                                            }
                                            let b = ub_ref[ui];
                                            let mut sum = 0u64;
                                            for h in hdrs_ref {
                                                if let Some(c) = h.find_dict_code(b) {
                                                    sum = sum.saturating_add(
                                                        h.dict_entry_counts().unwrap()[c] as u64,
                                                    );
                                                }
                                            }
                                            if sum >= l_k {
                                                kept.push(ui);
                                            }
                                        }
                                        Ok(kept)
                                    })?;
                                    let mut out = Vec::new();
                                    for batch in parts {
                                        for ui in batch {
                                            out.push(ub_cands[ui]);
                                        }
                                    }
                                    out
                                } else {
                                    let mut out = Vec::new();
                                    for &b in &ub_cands {
                                        let mut sum = 0u64;
                                        for h in hdrs_ref {
                                            if let Some(c) = h.find_dict_code(b) {
                                                sum = sum.saturating_add(
                                                    h.dict_entry_counts().unwrap()[c] as u64,
                                                );
                                            }
                                        }
                                        if sum >= l_k {
                                            out.push(b);
                                        }
                                    }
                                    out
                                };

                                if rem_strs.len() <= 2_048
                                    && let Some(rem_counts) = eval_targets(&rem_strs)?
                                {
                                    let mut all_groups: Vec<(Option<i64>, Vec<u8>, u64)> =
                                        Vec::with_capacity(seed_counts.len() + rem_counts.len());
                                    for ((ik, si), cnt) in seed_counts {
                                        if cnt > 0 {
                                            all_groups.push((ik, seed_strs[si].to_vec(), cnt));
                                        }
                                    }
                                    for ((ik, ri), cnt) in rem_counts {
                                        if cnt > 0 {
                                            all_groups.push((ik, rem_strs[ri].to_vec(), cnt));
                                        }
                                    }
                                    all_groups.sort_unstable_by(|a, b| {
                                        for ok in &tk.order_by {
                                            let ord = if !ok.is_group_key {
                                                a.2.cmp(&b.2)
                                            } else if ok.index == int_pos {
                                                match (a.0, b.0) {
                                                    (None, None) => Ordering::Equal,
                                                    (None, Some(_)) => Ordering::Less,
                                                    (Some(_), None) => Ordering::Greater,
                                                    (Some(x), Some(y)) => x.cmp(&y),
                                                }
                                            } else {
                                                a.1.cmp(&b.1)
                                            };
                                            let ord = if ok.desc { ord.reverse() } else { ord };
                                            if ord != Ordering::Equal {
                                                return ord;
                                            }
                                        }
                                        Ordering::Equal
                                    });
                                    all_groups.truncate(k_lim);
                                    let mut rows = Vec::with_capacity(all_groups.len());
                                    for (ik, sb, cnt) in all_groups {
                                        let iv = match ik {
                                            Some(v) => JsonValue::Int(v),
                                            None => JsonValue::Null,
                                        };
                                        let sv = JsonValue::String(
                                            String::from_utf8_lossy(&sb).into_owned(),
                                        );
                                        let ks = if int_pos == 0 {
                                            vec![iv, sv]
                                        } else {
                                            vec![sv, iv]
                                        };
                                        rows.push((ks, vec![JsonValue::Int(cnt as i64)]));
                                    }
                                    #[cfg(test)]
                                    Q14_HEADER_PIGEONHOLE_HITS
                                        .fetch_add(1, AtomicOrdering::Relaxed);
                                    return Ok(Some((rows, 0)));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    struct SegTopIntStr {
        seg_idx: usize,
        top: Vec<(Option<i64>, Box<[u8]>, u64)>,
        max_skipped: u64,
    }

    let fallback = AtomicBool::new(false);
    let next_seg = AtomicUsize::new(0);
    let (seg_workers, _) = multi_seg_worker_plan(active_segs);

    let worker_segs: Vec<Vec<SegTopIntStr>> = run_ct_workers(seg_workers, |_| {
        let mut local_counts: CtFastHashMap<(Option<i64>, u32), u64> =
            HashMap::with_capacity_and_hasher(4096, CtBuildHasher::default());
        let mut out = Vec::new();
        loop {
            if fallback.load(AtomicOrdering::Relaxed) {
                break;
            }
            let idx = next_seg.fetch_add(1, AtomicOrdering::Relaxed);
            if idx >= active_segs.len() {
                break;
            }
            let seg = active_segs[idx];
            let row_count = seg.row_count as usize;
            if row_count == 0 {
                continue;
            }
            if schema
                .col_cleared_before_seq
                .get(&str_cid)
                .is_some_and(|&c| c > seg.min_write_seq)
                || schema
                    .col_cleared_before_seq
                    .get(&int_cid)
                    .is_some_and(|&c| c > seg.min_write_seq)
            {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            }
            let mut file_opt: Option<CtsegReader> = None;
            let mut raw_cache: HashMap<u32, Arc<Vec<u8>>> = HashMap::with_capacity(2);
            // Step 1a: Load ONLY `str_col` first!
            read_ctseg_raw_blocks_selective_lazy(
                &mut file_opt,
                seg,
                &[str_cid],
                None,
                row_count,
                &mut raw_cache,
                schema,
                key_ring,
                block_cache,
            )?;
            let Some(str_raw) = raw_cache.get(&str_cid).cloned() else {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            };
            if str_raw.first().copied() != Some(COL_ENC_DICT_STR_FDBP) {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            }
            let Some(CtBlockView::DictStrFdbp(d)) = CtBlockView::parse_cached(
                &str_raw,
                row_count,
                block_cache,
                seg,
                schema,
                str_cid,
                key_ring,
            )?
            else {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            };
            if !d.lex_sorted {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            }
            let code0_empty = d.dict.first().is_some_and(|b| b.is_empty());
            if d.dict.is_empty() || (code0_empty && d.dict.len() == 1) {
                continue;
            }

            // Determine active tiles (tiles where `tile_minmax.max > 0` when `code0_empty`)!
            let num_tiles = row_count.div_ceil(CT_TILE_ROWS);
            let mut active_tiles = vec![false; num_tiles];
            let mut any_tile = false;
            for (t, slot) in active_tiles.iter_mut().enumerate() {
                let (_, tmax) = d.tile_minmax(t);
                if !code0_empty || tmax > 0 {
                    *slot = true;
                    any_tile = true;
                }
            }
            if !any_tile {
                continue;
            }

            // Step 1b: Load `int_col` ONLY for active tiles!
            let at_arg = active_tiles.iter().any(|&a| !a).then_some(active_tiles.as_slice());
            read_ctseg_raw_blocks_selective_lazy(
                &mut file_opt,
                seg,
                &[int_cid],
                at_arg,
                row_count,
                &mut raw_cache,
                schema,
                key_ring,
                block_cache,
            )?;
            let Some(int_raw) = raw_cache.get(&int_cid) else {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            };
            let Some(int_view) = CtBlockView::parse_cached(
                int_raw,
                row_count,
                block_cache,
                seg,
                schema,
                int_cid,
                key_ring,
            )?
            else {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            };
            if !int_view.is_int_col() {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            }

            local_counts.clear();
            let int_nbm = int_view.null_bitmap();
            let bp_blocks = d.ids.blocks();
            let mut c_buf = [0u64; 128];
            let mut i_buf = [0i64; 128];

            for (t, &is_act) in active_tiles.iter().enumerate() {
                if !is_act {
                    continue;
                }
                let t_start = t * CT_TILE_ROWS;
                let t_end = (t_start + CT_TILE_ROWS).min(row_count);
                let mut row = t_start;
                while row < t_end {
                    let take = (t_end - row).min(128);
                    // O(1) 128-row BP128 block skip when all 128 codes are 0 (`""`)!
                    if code0_empty
                        && row.is_multiple_of(128)
                        && let Some(meta) = bp_blocks.get(row >> 7)
                        && meta.max_val == 0
                    {
                        row += take;
                        continue;
                    }
                    d.ids.unpack_range_u64(row, take, &mut c_buf[..take]);
                    let mut any_live = false;
                    for (j, &c_u64) in c_buf[..take].iter().enumerate() {
                        if !d.is_null(row + j) && (!code0_empty || c_u64 != 0) {
                            any_live = true;
                            break;
                        }
                    }
                    if !any_live {
                        row += take;
                        continue;
                    }
                    // Unpack `int_col` ONLY for blocks with >= 1 non-empty string row!
                    int_view.unpack_i64_range(row, take, &mut i_buf[..take]);
                    let mut has_run = false;
                    let mut run_k: (Option<i64>, u32) = (None, 0);
                    let mut run_len = 0u64;
                    for j in 0..take {
                        let r = row + j;
                        if d.is_null(r) {
                            continue;
                        }
                        let c = c_buf[j] as u32;
                        if code0_empty && c == 0 {
                            continue;
                        }
                        let iv = if int_nbm.is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0) {
                            None
                        } else {
                            Some(i_buf[j])
                        };
                        let key = (iv, c);
                        if has_run && key == run_k {
                            run_len += 1;
                        } else {
                            if has_run {
                                *local_counts.entry(run_k).or_insert(0) += run_len;
                            }
                            has_run = true;
                            run_k = key;
                            run_len = 1;
                        }
                    }
                    if has_run {
                        *local_counts.entry(run_k).or_insert(0) += run_len;
                    }
                    row += take;
                }
            }

            let mut entries: Vec<((Option<i64>, u32), u64)> = local_counts.drain().collect();
            let mut max_skipped = 0u64;
            if entries.len() > keep_m {
                entries.select_nth_unstable_by(keep_m, |a, b| b.1.cmp(&a.1));
                for &(_, c) in &entries[keep_m..] {
                    max_skipped = max_skipped.max(c);
                }
                entries.truncate(keep_m);
            }
            let top: Vec<(Option<i64>, Box<[u8]>, u64)> = entries
                .into_iter()
                .map(|((iv, code), cnt)| {
                    (iv, d.dict[code as usize].to_vec().into_boxed_slice(), cnt)
                })
                .collect();
            out.push(SegTopIntStr {
                seg_idx: idx,
                top,
                max_skipped,
            });
        }
        Ok(out)
    })?;

    if fallback.load(AtomicOrdering::Relaxed) {
        return Ok(None);
    }

    let mut seg_tops: Vec<SegTopIntStr> = Vec::with_capacity(active_segs.len());
    for ws in worker_segs {
        seg_tops.extend(ws);
    }

    let u_unseen: u64 = seg_tops.iter().map(|s| s.max_skipped).sum();
    let mut global_lb: CtFastHashMap<(Option<i64>, Box<[u8]>), (u64, u64)> =
        HashMap::with_capacity_and_hasher(keep_m * 4, CtBuildHasher::default());
    for st in &seg_tops {
        let ms = st.max_skipped;
        for (iv, sbytes, cnt) in &st.top {
            let e = global_lb
                .entry((*iv, sbytes.clone()))
                .or_insert((0, 0));
            e.0 += *cnt;
            e.1 += ms;
        }
    }
    if global_lb.is_empty() {
        return Ok(Some((Vec::new(), 0)));
    }

    let mut lb_vals: Vec<u64> = global_lb.values().map(|&(lb, _)| lb).collect();
    let b_k = if lb_vals.len() >= k_lim {
        lb_vals.select_nth_unstable_by(k_lim - 1, |a, b| b.cmp(a));
        lb_vals[k_lim - 1]
    } else {
        0
    };
    if (b_k == 0 || u_unseen >= b_k) && u_unseen > 0 {
        return Ok(None);
    }

    let mut finalists: Vec<(Option<i64>, Box<[u8]>, u64, u64)> = Vec::new();
    for ((iv, sb), (lb, pres_sk)) in global_lb {
        let ub = lb.saturating_add(u_unseen.saturating_sub(pres_sk));
        if ub >= b_k {
            finalists.push((iv, sb, lb, pres_sk));
        }
    }
    if finalists.len() > 1024 {
        return Ok(None);
    }

    let need_refine = finalists.iter().any(|f| f.3 < u_unseen);
    let mut final_rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> =
        Vec::with_capacity(finalists.len());

    if !need_refine {
        for (iv, sb, lb, _) in finalists {
            let iv_j = iv.map_or(JsonValue::Null, JsonValue::Int);
            let s_j = JsonValue::String(String::from_utf8_lossy(&sb).into_owned());
            let keys = if str_pos == 0 {
                vec![s_j, iv_j]
            } else {
                vec![iv_j, s_j]
            };
            final_rows.push((keys, vec![JsonValue::Int(lb as i64)]));
        }
    } else {
        // Refine missing `(seg_idx, finalist)` counts using O(log D) binary search on `d.dict`!
        let f_len = finalists.len();
        let mut f_map: CtFastHashMap<(Option<i64>, &[u8]), usize> =
            HashMap::with_capacity_and_hasher(f_len * 2, CtBuildHasher::default());
        for (fi, (iv, sb, _, _)) in finalists.iter().enumerate() {
            f_map.insert((*iv, sb.as_ref()), fi);
        }

        let mut seg_missing: Vec<(usize, Vec<usize>)> = Vec::new();
        let mut present = vec![false; f_len];
        for st in &seg_tops {
            if st.max_skipped == 0 {
                continue;
            }
            present.fill(false);
            for (iv, sb, _) in &st.top {
                if let Some(&fi) = f_map.get(&(*iv, sb.as_ref())) {
                    present[fi] = true;
                }
            }
            let missing: Vec<usize> = (0..f_len).filter(|&fi| !present[fi]).collect();
            if !missing.is_empty() {
                seg_missing.push((st.seg_idx, missing));
            }
        }

        let sm_ref = seg_missing.as_slice();
        let fin_ref = finalists.as_slice();
        let r_workers = ct_worker_count().min(sm_ref.len()).max(1);
        let refine_fb = AtomicBool::new(false);
        let next_sm = AtomicUsize::new(0);
        let partial_adds: Vec<Vec<u64>> = run_ct_workers(r_workers, |_| {
            let mut adds = vec![0u64; f_len];
            loop {
                if refine_fb.load(AtomicOrdering::Relaxed) {
                    break;
                }
                let pos = next_sm.fetch_add(1, AtomicOrdering::Relaxed);
                if pos >= sm_ref.len() {
                    break;
                }
                let (seg_idx, ref missing_fis) = sm_ref[pos];
                let seg = active_segs[seg_idx];
                let row_count = seg.row_count as usize;
                let mut file_opt: Option<CtsegReader> = None;
                let mut raw_cache: HashMap<u32, Arc<Vec<u8>>> = HashMap::with_capacity(2);
                read_ctseg_raw_blocks_selective_lazy(
                    &mut file_opt,
                    seg,
                    &[str_cid],
                    None,
                    row_count,
                    &mut raw_cache,
                    schema,
                    key_ring,
                    block_cache,
                )?;
                let Some(str_raw) = raw_cache.get(&str_cid).cloned() else {
                    refine_fb.store(true, AtomicOrdering::Relaxed);
                    break;
                };
                let Some(CtBlockView::DictStrFdbp(d)) = CtBlockView::parse_cached(
                    &str_raw,
                    row_count,
                    block_cache,
                    seg,
                    schema,
                    str_cid,
                    key_ring,
                )?
                else {
                    refine_fb.store(true, AtomicOrdering::Relaxed);
                    break;
                };
                // Binary search ONLY the missing finalist strings in `d.dict`!
                let mut code_targets: CtFastHashMap<u32, Vec<(Option<i64>, usize)>> =
                    HashMap::with_capacity_and_hasher(missing_fis.len(), CtBuildHasher::default());
                let mut min_code = u32::MAX;
                let mut max_code = 0u32;
                for &fi in missing_fis {
                    let target = fin_ref[fi].1.as_ref();
                    let lo = d.dict.partition_point(|&b| b < target);
                    let hi = d.dict.partition_point(|&b| b <= target);
                    for code in lo..hi {
                        let cu = code as u32;
                        min_code = min_code.min(cu);
                        max_code = max_code.max(cu);
                        code_targets.entry(cu).or_default().push((fin_ref[fi].0, fi));
                    }
                }
                if code_targets.is_empty() {
                    continue;
                }
                read_ctseg_raw_blocks_selective_lazy(
                    &mut file_opt,
                    seg,
                    &[int_cid],
                    None,
                    row_count,
                    &mut raw_cache,
                    schema,
                    key_ring,
                    block_cache,
                )?;
                let Some(int_raw) = raw_cache.get(&int_cid) else {
                    refine_fb.store(true, AtomicOrdering::Relaxed);
                    break;
                };
                let Some(int_view) = CtBlockView::parse_cached(
                    int_raw,
                    row_count,
                    block_cache,
                    seg,
                    schema,
                    int_cid,
                    key_ring,
                )?
                else {
                    refine_fb.store(true, AtomicOrdering::Relaxed);
                    break;
                };
                let int_nbm = int_view.null_bitmap();
                let num_tiles = row_count.div_ceil(CT_TILE_ROWS);
                let mut c_buf = [0u64; 128];
                let mut i_buf = [0i64; 128];
                for t in 0..num_tiles {
                    let (tmin, tmax) = d.tile_minmax(t);
                    if tmax < min_code || tmin > max_code {
                        continue;
                    }
                    let t_start = t * CT_TILE_ROWS;
                    let t_end = (t_start + CT_TILE_ROWS).min(row_count);
                    let mut row = t_start;
                    while row < t_end {
                        let take = (t_end - row).min(128);
                        d.ids.unpack_range_u64(row, take, &mut c_buf[..take]);
                        let mut any = false;
                        for &c_u64 in &c_buf[..take] {
                            let c = c_u64 as u32;
                            if c >= min_code && c <= max_code && code_targets.contains_key(&c) {
                                any = true;
                                break;
                            }
                        }
                        if !any {
                            row += take;
                            continue;
                        }
                        int_view.unpack_i64_range(row, take, &mut i_buf[..take]);
                        for j in 0..take {
                            let r = row + j;
                            if d.is_null(r) {
                                continue;
                            }
                            let c = c_buf[j] as u32;
                            if c >= min_code
                                && c <= max_code
                                && let Some(targets) = code_targets.get(&c)
                            {
                                let iv = if int_nbm
                                    .is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0)
                                {
                                    None
                                } else {
                                    Some(i_buf[j])
                                };
                                for &(want_iv, fi) in targets {
                                    if want_iv == iv {
                                        adds[fi] += 1;
                                    }
                                }
                            }
                        }
                        row += take;
                    }
                }
            }
            Ok(adds)
        })?;

        if refine_fb.load(AtomicOrdering::Relaxed) {
            return Ok(None);
        }

        let mut exact_adds = vec![0u64; f_len];
        for pa in partial_adds {
            for (d, s) in exact_adds.iter_mut().zip(pa) {
                *d += s;
            }
        }
        for (fi, (iv, sb, lb, _)) in finalists.into_iter().enumerate() {
            let iv_j = iv.map_or(JsonValue::Null, JsonValue::Int);
            let s_j = JsonValue::String(String::from_utf8_lossy(&sb).into_owned());
            let keys = if str_pos == 0 {
                vec![s_j, iv_j]
            } else {
                vec![iv_j, s_j]
            };
            final_rows.push((keys, vec![JsonValue::Int((lb + exact_adds[fi]) as i64)]));
        }
    }

    final_rows.sort_by(|a, b| cmp_final_agg_rows(a, b, &tk.order_by));
    final_rows.truncate(k_lim);
    Ok(Some((final_rows, 0)))
}

// =============================================================================
// 5. Parallel Tiled Zero-Alloc Dict-Code Pre-Aggregation for Multi-Key `GROUP BY` (`Q39`!)
// =============================================================================

/// Borrowed view of an already-prepared & parsed segment for
/// [`try_execute_shape_d_dict_codes_on_parsed_segs`], allowing `execute_multi_seg_shape_d_multi_int_str`
/// to fall back cleanly to `FlatMultiIntStrCountMap` on non-dict (`STR_TILED_ZSTD`) segments with
/// ZERO duplicate I/O, ZERO duplicate Phase-1 predicate evaluation, and ZERO duplicate dict parsing!
pub(super) struct ShapeDParsedSegRef<'a, 'b> {
    pub(super) row_count: usize,
    pub(super) views: &'b [CtBlockView<'a>],
    pub(super) bound_keys: &'b [BoundGroupKey<'b>],
    pub(super) int_idxs: &'b [usize],
    pub(super) str_idxs: &'b [usize],
    pub(super) bound_pred: &'b BoundTilePlan<'a>,
    pub(super) pgm_row_window: Option<(usize, usize)>,
    pub(super) tile_range: (usize, usize),
    pub(super) phase1_sels: Option<&'b [Vec<u16>]>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct ShapeDDictTupleKey {
    ints: [i64; 3],
    codes: [u32; 2],
    int_nulls: u8,
}

#[inline(always)]
fn hash_shape_d_dict_tuple(k: &ShapeDDictTupleKey) -> u64 {
    let mut h = (k.ints[0] as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ (k.ints[1] as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9)
        ^ (k.ints[2] as u64).wrapping_mul(0x94D0_49BB_1331_11EB)
        ^ (((k.codes[0] as u64) << 32) | (k.codes[1] as u64))
            .wrapping_mul(0xD6E8_FEB8_6659_FD93)
        ^ ((k.int_nulls as u64).wrapping_mul(0xA076_1D64_78BD_642F));
    h ^= h >> 30;
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94D0_49BB_1331_11EB);
    h ^ (h >> 31)
}

#[inline(always)]
fn hash_shape_d_borrowed_global(
    ints: [i64; 3],
    int_nulls: u8,
    s0: Option<&[u8]>,
    s1: Option<&[u8]>,
) -> u64 {
    let h0 = match s0 {
        Some(b) => ct_hash_bytes(b),
        None => 0x517C_C1B7_2722_0A95,
    };
    let h1 = match s1 {
        Some(b) => ct_hash_bytes(b),
        None => 0x9E37_79B9_7F4A_7C15,
    };
    let mut h = (ints[0] as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ (ints[1] as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9)
        ^ (ints[2] as u64).wrapping_mul(0x94D0_49BB_1331_11EB)
        ^ h0.wrapping_mul(0xD6E8_FEB8_6659_FD93)
        ^ h1.rotate_left(17).wrapping_mul(0xA076_1D64_78BD_642F)
        ^ (int_nulls as u64);
    h ^= h >> 30;
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h ^= h >> 27;
    h ^ (h >> 31)
}

#[inline]
fn shape_d_count_desc_topk(top_k: Option<&CtAggTopK>) -> Option<(usize, bool)> {
    let tk = top_k?;
    if tk.limit == 0 || tk.limit > 65_536 || tk.order_by.is_empty() {
        return None;
    }
    let first = &tk.order_by[0];
    if first.is_group_key || first.index != 0 || !first.desc {
        return None;
    }
    Some((tk.limit, tk.order_by.len() == 1))
}

type ShapeDResolvedRow<'a> = ([i64; 3], u8, Option<&'a [u8]>, Option<&'a [u8]>, u64);

#[inline]
fn cmp_shape_d_resolved_row(
    a: &ShapeDResolvedRow<'_>,
    b: &ShapeDResolvedRow<'_>,
    key_order: &[(bool, u8)],
    order_by: &[CtAggOrderKey],
) -> std::cmp::Ordering {
    for ok in order_by {
        let ord = if !ok.is_group_key {
            a.4.cmp(&b.4)
        } else {
            let (is_str, slot) = key_order[ok.index];
            if is_str {
                let sa = if slot == 0 { a.2 } else { a.3 };
                let sb = if slot == 0 { b.2 } else { b.3 };
                match (sa, sb) {
                    (Some(x), Some(y)) => x.cmp(y),
                    (None, None) => std::cmp::Ordering::Equal,
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                }
            } else {
                let si = slot as usize;
                let na = (a.1 & (1u8 << si)) != 0;
                let nb = (b.1 & (1u8 << si)) != 0;
                match (na, nb) {
                    (false, false) => a.0[si].cmp(&b.0[si]),
                    (true, true) => std::cmp::Ordering::Equal,
                    (false, true) => std::cmp::Ordering::Less,
                    (true, false) => std::cmp::Ordering::Greater,
                }
            }
        };
        let ord = if ok.desc { ord.reverse() } else { ord };
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
    }
    std::cmp::Ordering::Equal
}

#[inline]
fn materialize_shape_d_row(
    ints: [i64; 3],
    int_nulls: u8,
    s0: Option<&[u8]>,
    s1: Option<&[u8]>,
    cnt: u64,
    key_order: &[(bool, u8)],
) -> (Vec<JsonValue>, Vec<JsonValue>) {
    let mut gkey = Vec::with_capacity(key_order.len());
    for &(is_str, slot) in key_order {
        if is_str {
            let b_opt = if slot == 0 { s0 } else { s1 };
            match b_opt {
                Some(b) => gkey.push(JsonValue::String(String::from_utf8_lossy(b).into_owned())),
                None => gkey.push(JsonValue::Null),
            }
        } else {
            let si = slot as usize;
            if (int_nulls & (1u8 << si)) != 0 {
                gkey.push(JsonValue::Null);
            } else {
                gkey.push(JsonValue::Int(ints[si]));
            }
        }
    }
    (gkey, vec![JsonValue::Int(cnt as i64)])
}

/// 16-Core Parallel Tiled Zero-Allocation Dict-Code Engine on already-prepared & parsed segments
/// (`Q39`: `TraficSourceID, SearchEngineID, AdvEngineID, CASE WHEN ... THEN Referer ELSE '' END,
/// URL` + `COUNT(*)`):
/// - Parallelizes tile scanning across ALL CPU cores (`flat_tiles`) even on 1–2 active segments!
/// - Maps `CaseWhenIntEqAnd` `else_bytes` to its exact dictionary code when present in `dict`.
/// - When only 1 segment matches (`segs.len() == 1`): merges 32 lock-free shards in parallel and
///   extracts Top-K (`LIMIT K`) directly over `u32` dict codes — ZERO `Box<[u8]>`, ZERO string
///   hashing, resolving `dict[code]` ONLY for the final `<= K` winning rows!
/// - When `>= 2` segments match: merges per-segment `DictTupleKey` maps in parallel, then merges
///   across segments using zero-copy borrowed `&[u8]` slices into 32 parallel shards and extracts
///   Top-K BEFORE allocating any `String` / `JsonValue`!
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(super) fn try_execute_shape_d_dict_codes_on_parsed_segs<'a, 'b>(
    segs: &[ShapeDParsedSegRef<'a, 'b>],
    n_ints: u8,
    n_strs: u8,
    key_order: &[(bool, u8)],
    top_k: Option<&CtAggTopK>,
) -> Result<Option<Vec<(Vec<JsonValue>, Vec<JsonValue>)>>> {
    if ct_int_expr_legacy() {
        return Ok(None);
    }
    if !(1..=3).contains(&n_ints) || !(1..=2).contains(&n_strs) {
        return Ok(None);
    }
    if segs.is_empty() {
        return Ok(Some(Vec::new()));
    }

    const ELSE_SENTINEL_CODE: u32 = u32::MAX - 1;
    const NULL_SENTINEL_CODE: u32 = u32::MAX;
    const SHARDS: usize = 32;
    const SHARD_MASK: usize = SHARDS - 1;

    enum DictStrSpec<'b> {
        Bare(usize),
        CaseWhen {
            conds: &'b [(usize, i64)],
            then_view: usize,
            else_bytes: &'b [u8],
            else_code: u32,
        },
    }

    struct SegDictExecSpec<'b> {
        int_views: [usize; 3],
        str_specs: Vec<DictStrSpec<'b>>,
    }

    let mut seg_specs: Vec<SegDictExecSpec<'b>> = Vec::with_capacity(segs.len());
    let mut flat_tiles: Vec<(usize, usize)> = Vec::new();
    let mut flat_work_rows = 0usize;
    let mut all_else_exact = true;

    for (seg_pos, s) in segs.iter().enumerate() {
        let mut int_views = [0usize; 3];
        for (ii, &gi) in s.int_idxs.iter().enumerate() {
            if let BoundGroupKey::Column(v) = s.bound_keys[gi]
                && s.views[v].is_int_col()
            {
                int_views[ii] = v;
            } else {
                return Ok(None);
            }
        }
        let mut str_specs: Vec<DictStrSpec<'b>> = Vec::with_capacity(s.str_idxs.len());
        for &gi in s.str_idxs {
            match &s.bound_keys[gi] {
                BoundGroupKey::Column(sv) if s.views[*sv].dict_entries().is_some() => {
                    str_specs.push(DictStrSpec::Bare(*sv));
                }
                BoundGroupKey::CaseWhenIntEqAnd {
                    conds,
                    then_view,
                    else_bytes,
                } if s.views[*then_view].dict_entries().is_some()
                    && conds.iter().all(|&(cv, _)| s.views[cv].is_int_col()) =>
                {
                    let (else_code, else_exact) = match &s.views[*then_view] {
                        CtBlockView::DictStrFdbp(d) if d.lex_sorted => (
                            d.find_dict_code(else_bytes)
                                .map(|c| c as u32)
                                .unwrap_or(ELSE_SENTINEL_CODE),
                            true,
                        ),
                        v => {
                            let dict = v.dict_entries().unwrap();
                            if dict.len() <= 256 {
                                (
                                    dict.iter()
                                        .position(|&b| b == else_bytes.as_slice())
                                        .map(|c| c as u32)
                                        .unwrap_or(ELSE_SENTINEL_CODE),
                                    true,
                                )
                            } else {
                                (ELSE_SENTINEL_CODE, false)
                            }
                        }
                    };
                    if !else_exact {
                        all_else_exact = false;
                    }
                    str_specs.push(DictStrSpec::CaseWhen {
                        conds: conds.as_slice(),
                        then_view: *then_view,
                        else_bytes: else_bytes.as_slice(),
                        else_code,
                    });
                }
                _ => return Ok(None),
            }
        }
        let (ts, te) = s.tile_range;
        for t in ts..te {
            let rows_in_t = if let Some(sels) = s.phase1_sels {
                sels[t].len()
            } else {
                (s.row_count - t * CT_TILE_ROWS).min(CT_TILE_ROWS)
            };
            if rows_in_t > 0 {
                flat_tiles.push((seg_pos, t));
                flat_work_rows = flat_work_rows.saturating_add(rows_in_t);
            }
        }
        seg_specs.push(SegDictExecSpec {
            int_views,
            str_specs,
        });
    }

    if flat_tiles.is_empty() {
        return Ok(Some(Vec::new()));
    }

    let num_segs = segs.len();
    let workers = ct_worker_count()
        .min(flat_tiles.len())
        .min(flat_work_rows.div_ceil(2048).max(1))
        .max(1);
    let next_ft = AtomicUsize::new(0);
    let ft_ref = flat_tiles.as_slice();
    let specs_ref = seg_specs.as_slice();
    let next_ref = &next_ft;

    // Phase 1: Parallel tiled work-stealing into per-worker `[seg_pos][shard]` maps of `DictTupleKey`.
    let mut worker_seg_shards: Vec<Vec<Vec<CtFastHashMap<ShapeDDictTupleKey, u64>>>> =
        run_ct_workers(workers, |_| {
            let mut local: Vec<Vec<CtFastHashMap<ShapeDDictTupleKey, u64>>> = (0..num_segs)
                .map(|_| {
                    (0..SHARDS)
                        .map(|_| HashMap::with_hasher(CtBuildHasher::default()))
                        .collect()
                })
                .collect();
            let mut mask_buf = Vec::new();
            let mut sel_buf = Vec::new();
            let mut i64_readers: Vec<CachedI64BlockReader> = Vec::new();
            let mut code_readers: Vec<CachedDictCodeBlockReader> = Vec::new();
            let mut str_cursors: Vec<CtTileStrCursor<'_>> = Vec::new();
            let mut last_seg: Option<usize> = None;

            loop {
                let pos = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if pos >= ft_ref.len() {
                    break;
                }
                let (seg_pos, t) = ft_ref[pos];
                let s = &segs[seg_pos];
                let spec = &specs_ref[seg_pos];
                if last_seg != Some(seg_pos) {
                    i64_readers.clear();
                    i64_readers.resize_with(s.views.len(), CachedI64BlockReader::new);
                    code_readers.clear();
                    code_readers.resize_with(s.views.len(), CachedDictCodeBlockReader::new);
                    str_cursors.clear();
                    str_cursors.resize_with(s.views.len(), CtTileStrCursor::new_empty);
                    last_seg = Some(seg_pos);
                }
                let views = s.views;
                let row_count = s.row_count;
                let int_views = spec.int_views;
                let str_specs = spec.str_specs.as_slice();
                let seg_shards = &mut local[seg_pos];

                run_tile_rows_sels_or_window(
                    t,
                    CT_TILE_ROWS,
                    row_count,
                    s.pgm_row_window,
                    s.phase1_sels,
                    s.bound_pred,
                    views,
                    &mut mask_buf,
                    &mut sel_buf,
                    &mut str_cursors,
                    |row, _| {
                        let mut ints = [0i64; 3];
                        let mut int_nulls = 0u8;
                        for ii in 0..(n_ints as usize) {
                            let v = int_views[ii];
                            match i64_readers[v].get(&views[v], row, row_count) {
                                Some(iv) => ints[ii] = iv,
                                None => int_nulls |= 1u8 << ii,
                            }
                        }
                        let mut codes = [NULL_SENTINEL_CODE; 2];
                        for (si, sp) in str_specs.iter().enumerate() {
                            codes[si] = match *sp {
                                DictStrSpec::Bare(sv) => {
                                    match code_readers[sv].get(&views[sv], row, row_count) {
                                        Some(c) => c as u32,
                                        None => NULL_SENTINEL_CODE,
                                    }
                                }
                                DictStrSpec::CaseWhen {
                                    conds,
                                    then_view,
                                    else_code,
                                    ..
                                } => {
                                    let mut cond_ok = true;
                                    for &(cv, target) in conds {
                                        if i64_readers[cv].get(&views[cv], row, row_count)
                                            != Some(target)
                                        {
                                            cond_ok = false;
                                            break;
                                        }
                                    }
                                    if cond_ok {
                                        match code_readers[then_view]
                                            .get(&views[then_view], row, row_count)
                                        {
                                            Some(c) => c as u32,
                                            None => NULL_SENTINEL_CODE,
                                        }
                                    } else {
                                        else_code
                                    }
                                }
                            };
                        }
                        let key = ShapeDDictTupleKey {
                            ints,
                            codes,
                            int_nulls,
                        };
                        let sh = ((hash_shape_d_dict_tuple(&key) >> 56) as usize) & SHARD_MASK;
                        *seg_shards[sh].entry(key).or_insert(0) += 1;
                        Ok(())
                    },
                )?;
            }
            Ok(local)
        })?;

    // Helper: borrow `&[u8]` directly from `views[sv].dict_entries()` (ZERO heap alloc!).
    let resolve_code_borrowed =
        |seg_pos: usize, si: usize, code: u32| -> Option<&'b [u8]> {
            match code {
                NULL_SENTINEL_CODE => None,
                ELSE_SENTINEL_CODE => match specs_ref[seg_pos].str_specs[si] {
                    DictStrSpec::CaseWhen { else_bytes, .. } => Some(else_bytes),
                    DictStrSpec::Bare(_) => None,
                },
                c => {
                    let sv = match specs_ref[seg_pos].str_specs[si] {
                        DictStrSpec::Bare(v) | DictStrSpec::CaseWhen { then_view: v, .. } => v,
                    };
                    let dict = segs[seg_pos].views[sv].dict_entries().unwrap();
                    Some(dict[c as usize])
                }
            }
        };

    // Fast Path A: Single active segment with exact dict-code bijectivity -> ZERO string hashing,
    // ZERO `Box<[u8]>`, resolve `dict[code]` ONLY for the final `<= K` winners!
    if num_segs == 1 && all_else_exact {
        let mut by_shard: Vec<Vec<CtFastHashMap<ShapeDDictTupleKey, u64>>> =
            (0..SHARDS).map(|_| Vec::with_capacity(workers)).collect();
        for mut w in worker_seg_shards {
            let mut seg0 = w.pop().unwrap();
            for (sh, m) in seg0.drain(..).enumerate() {
                if !m.is_empty() {
                    by_shard[sh].push(m);
                }
            }
        }

        if let Some((k_lim, single_count_ord)) = shape_d_count_desc_topk(top_k) {
            let order_by = &top_k.unwrap().order_by;
            let merge_w = ct_worker_count().clamp(1, SHARDS);
            let next_sh = AtomicUsize::new(0);
            let next_sh_ref = &next_sh;
            let by_shard_ref: Vec<Mutex<Vec<CtFastHashMap<ShapeDDictTupleKey, u64>>>> =
                by_shard.into_iter().map(Mutex::new).collect();
            let bs_ref = by_shard_ref.as_slice();
            let worker_tops: Vec<Vec<(ShapeDDictTupleKey, u64)>> =
                run_ct_workers(merge_w, |_| {
                    let mut top: Vec<(ShapeDDictTupleKey, u64)> =
                        Vec::with_capacity(k_lim.min(2048).saturating_mul(2));
                    let cmp = |a: &(ShapeDDictTupleKey, u64), b: &(ShapeDDictTupleKey, u64)| {
                        if single_count_ord {
                            b.1.cmp(&a.1)
                        } else {
                            let ra = (
                                a.0.ints,
                                a.0.int_nulls,
                                resolve_code_borrowed(0, 0, a.0.codes[0]),
                                if n_strs == 2 {
                                    resolve_code_borrowed(0, 1, a.0.codes[1])
                                } else {
                                    None
                                },
                                a.1,
                            );
                            let rb = (
                                b.0.ints,
                                b.0.int_nulls,
                                resolve_code_borrowed(0, 0, b.0.codes[0]),
                                if n_strs == 2 {
                                    resolve_code_borrowed(0, 1, b.0.codes[1])
                                } else {
                                    None
                                },
                                b.1,
                            );
                            cmp_shape_d_resolved_row(&ra, &rb, key_order, order_by)
                        }
                    };
                    loop {
                        let sh = next_sh_ref.fetch_add(1, AtomicOrdering::Relaxed);
                        if sh >= SHARDS {
                            break;
                        }
                        let mut maps = std::mem::take(&mut *bs_ref[sh].lock().unwrap());
                        if maps.is_empty() {
                            continue;
                        }
                        let best_idx = maps
                            .iter()
                            .enumerate()
                            .max_by_key(|(_, m)| m.len())
                            .map(|(i, _)| i)
                            .unwrap_or(0);
                        let mut merged = maps.swap_remove(best_idx);
                        for m in maps {
                            for (k, c) in m {
                                *merged.entry(k).or_insert(0) += c;
                            }
                        }
                        for (k, c) in merged {
                            if top.len() == k_lim
                                && can_skip_count_topk(c, top[k_lim - 1].1, true, single_count_ord)
                            {
                                continue;
                            }
                            push_topk_auto(&mut top, k_lim, (k, c), &cmp);
                        }
                    }
                    Ok(finish_topk_vec(top, k_lim, &cmp))
                })?;

            let mut all_top: Vec<(ShapeDDictTupleKey, u64)> =
                Vec::with_capacity(worker_tops.iter().map(Vec::len).sum());
            for wt in worker_tops {
                all_top.extend(wt);
            }
            let cmp = |a: &(ShapeDDictTupleKey, u64), b: &(ShapeDDictTupleKey, u64)| {
                if single_count_ord {
                    b.1.cmp(&a.1)
                } else {
                    let ra = (
                        a.0.ints,
                        a.0.int_nulls,
                        resolve_code_borrowed(0, 0, a.0.codes[0]),
                        if n_strs == 2 {
                            resolve_code_borrowed(0, 1, a.0.codes[1])
                        } else {
                            None
                        },
                        a.1,
                    );
                    let rb = (
                        b.0.ints,
                        b.0.int_nulls,
                        resolve_code_borrowed(0, 0, b.0.codes[0]),
                        if n_strs == 2 {
                            resolve_code_borrowed(0, 1, b.0.codes[1])
                        } else {
                            None
                        },
                        b.1,
                    );
                    cmp_shape_d_resolved_row(&ra, &rb, key_order, order_by)
                }
            };
            let winners = finish_topk_vec(all_top, k_lim, &cmp);
            let rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = winners
                .into_iter()
                .map(|(tk, cnt)| {
                    let s0 = resolve_code_borrowed(0, 0, tk.codes[0]);
                    let s1 = if n_strs == 2 {
                        resolve_code_borrowed(0, 1, tk.codes[1])
                    } else {
                        None
                    };
                    materialize_shape_d_row(tk.ints, tk.int_nulls, s0, s1, cnt, key_order)
                })
                .collect();
            return Ok(Some(rows));
        }

        // General single-segment finalization (no count-DESC top-K): merge shards and materialize.
        let mut rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = Vec::new();
        for mut maps in by_shard {
            if maps.is_empty() {
                continue;
            }
            let best_idx = maps
                .iter()
                .enumerate()
                .max_by_key(|(_, m)| m.len())
                .map(|(i, _)| i)
                .unwrap_or(0);
            let mut merged = maps.swap_remove(best_idx);
            for m in maps {
                for (k, c) in m {
                    *merged.entry(k).or_insert(0) += c;
                }
            }
            rows.reserve(merged.len());
            for (tk, cnt) in merged {
                let s0 = resolve_code_borrowed(0, 0, tk.codes[0]);
                let s1 = if n_strs == 2 {
                    resolve_code_borrowed(0, 1, tk.codes[1])
                } else {
                    None
                };
                rows.push(materialize_shape_d_row(
                    tk.ints,
                    tk.int_nulls,
                    s0,
                    s1,
                    cnt,
                    key_order,
                ));
            }
        }
        apply_final_rows_topk(&mut rows, top_k);
        return Ok(Some(rows));
    }

    // Fast Path B: Multi-segment (or non-exact-else single segment) zero-`Box<[u8]>` merge!
    // Step 1: Merge per-`(seg_pos, shard)` worker maps in parallel and scatter into `SHARDS`
    // zero-copy borrowed `&[u8]` cross-segment buckets!
    type BorrowedKey<'x> = ([i64; 3], u8, Option<&'x [u8]>, Option<&'x [u8]>);
    let total_tasks = num_segs * SHARDS;
    let mut task_maps: Vec<Mutex<Vec<CtFastHashMap<ShapeDDictTupleKey, u64>>>> = (0..total_tasks)
        .map(|_| Mutex::new(Vec::with_capacity(workers)))
        .collect();
    for w in worker_seg_shards.iter_mut() {
        for (seg_pos, seg_vec) in w.iter_mut().enumerate() {
            for (sh, m) in seg_vec.iter_mut().enumerate() {
                if !m.is_empty() {
                    task_maps[seg_pos * SHARDS + sh]
                        .get_mut()
                        .unwrap()
                        .push(std::mem::take(m));
                }
            }
        }
    }

    let merge_w = ct_worker_count().min(total_tasks).max(1);
    let next_task = AtomicUsize::new(0);
    let next_task_ref = &next_task;
    let tm_ref = task_maps.as_slice();
    let global_scatter: Vec<Vec<Vec<(BorrowedKey<'b>, u64)>>> = run_ct_workers(merge_w, |_| {
        let mut g_buckets: Vec<Vec<(BorrowedKey<'b>, u64)>> =
            (0..SHARDS).map(|_| Vec::new()).collect();
        loop {
            let tid = next_task_ref.fetch_add(1, AtomicOrdering::Relaxed);
            if tid >= total_tasks {
                break;
            }
            let seg_pos = tid / SHARDS;
            let mut maps = std::mem::take(&mut *tm_ref[tid].lock().unwrap());
            if maps.is_empty() {
                continue;
            }
            let best_idx = maps
                .iter()
                .enumerate()
                .max_by_key(|(_, m)| m.len())
                .map(|(i, _)| i)
                .unwrap_or(0);
            let mut seg_merged = maps.swap_remove(best_idx);
            for m in maps {
                for (k, c) in m {
                    *seg_merged.entry(k).or_insert(0) += c;
                }
            }
            for (tk, cnt) in seg_merged {
                let s0 = resolve_code_borrowed(seg_pos, 0, tk.codes[0]);
                let s1 = if n_strs == 2 {
                    resolve_code_borrowed(seg_pos, 1, tk.codes[1])
                } else {
                    None
                };
                let gh = hash_shape_d_borrowed_global(tk.ints, tk.int_nulls, s0, s1);
                let gsh = ((gh >> 56) as usize) & SHARD_MASK;
                g_buckets[gsh].push(((tk.ints, tk.int_nulls, s0, s1), cnt));
            }
        }
        Ok(g_buckets)
    })?;

    let mut by_gshard: Vec<Mutex<Vec<Vec<(BorrowedKey<'b>, u64)>>>> =
        (0..SHARDS).map(|_| Mutex::new(Vec::with_capacity(merge_w))).collect();
    for mut wb in global_scatter {
        for (gsh, v) in wb.drain(..).enumerate() {
            if !v.is_empty() {
                by_gshard[gsh].get_mut().unwrap().push(v);
            }
        }
    }

    // Step 2: Parallel cross-segment merge per global shard + pre-`JsonValue` Top-K extraction!
    let g_workers = ct_worker_count().clamp(1, SHARDS);
    let next_gsh = AtomicUsize::new(0);
    let next_gsh_ref = &next_gsh;
    let gsh_ref = by_gshard.as_slice();

    if let Some((k_lim, single_count_ord)) = shape_d_count_desc_topk(top_k) {
        let order_by = &top_k.unwrap().order_by;
        type TopCand<'x> = ([i64; 3], u8, Option<&'x [u8]>, Option<&'x [u8]>, u64);
        let worker_tops: Vec<Vec<TopCand<'b>>> = run_ct_workers(g_workers, |_| {
            let mut top: Vec<TopCand<'b>> = Vec::with_capacity(k_lim.min(2048).saturating_mul(2));
            let cmp = |a: &TopCand<'b>, b: &TopCand<'b>| {
                if single_count_ord {
                    b.4.cmp(&a.4)
                } else {
                    cmp_shape_d_resolved_row(a, b, key_order, order_by)
                }
            };
            loop {
                let gsh = next_gsh_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if gsh >= SHARDS {
                    break;
                }
                let chunks = std::mem::take(&mut *gsh_ref[gsh].lock().unwrap());
                if chunks.is_empty() {
                    continue;
                }
                let est: usize = chunks.iter().map(Vec::len).sum();
                let mut map: CtFastHashMap<BorrowedKey<'b>, u64> =
                    HashMap::with_capacity_and_hasher(est.min(65_536), CtBuildHasher::default());
                for chunk in chunks {
                    for (k, c) in chunk {
                        *map.entry(k).or_insert(0) += c;
                    }
                }
                for ((ints, int_nulls, s0, s1), cnt) in map {
                    if top.len() == k_lim
                        && can_skip_count_topk(cnt, top[k_lim - 1].4, true, single_count_ord)
                    {
                        continue;
                    }
                    push_topk_auto(&mut top, k_lim, (ints, int_nulls, s0, s1, cnt), &cmp);
                }
            }
            Ok(finish_topk_vec(top, k_lim, &cmp))
        })?;

        let mut all_top: Vec<TopCand<'b>> =
            Vec::with_capacity(worker_tops.iter().map(Vec::len).sum());
        for wt in worker_tops {
            all_top.extend(wt);
        }
        let cmp = |a: &TopCand<'b>, b: &TopCand<'b>| {
            if single_count_ord {
                b.4.cmp(&a.4)
            } else {
                cmp_shape_d_resolved_row(a, b, key_order, order_by)
            }
        };
        let winners = finish_topk_vec(all_top, k_lim, &cmp);
        let rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = winners
            .into_iter()
            .map(|(ints, int_nulls, s0, s1, cnt)| {
                materialize_shape_d_row(ints, int_nulls, s0, s1, cnt, key_order)
            })
            .collect();
        return Ok(Some(rows));
    }

    let per_w_rows: Vec<Vec<(Vec<JsonValue>, Vec<JsonValue>)>> = run_ct_workers(g_workers, |_| {
        let mut local_rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = Vec::new();
        loop {
            let gsh = next_gsh_ref.fetch_add(1, AtomicOrdering::Relaxed);
            if gsh >= SHARDS {
                break;
            }
            let chunks = std::mem::take(&mut *gsh_ref[gsh].lock().unwrap());
            if chunks.is_empty() {
                continue;
            }
            let est: usize = chunks.iter().map(Vec::len).sum();
            let mut map: CtFastHashMap<BorrowedKey<'b>, u64> =
                HashMap::with_capacity_and_hasher(est.min(65_536), CtBuildHasher::default());
            for chunk in chunks {
                for (k, c) in chunk {
                    *map.entry(k).or_insert(0) += c;
                }
            }
            local_rows.reserve(map.len());
            for ((ints, int_nulls, s0, s1), cnt) in map {
                local_rows.push(materialize_shape_d_row(
                    ints, int_nulls, s0, s1, cnt, key_order,
                ));
            }
        }
        Ok(local_rows)
    })?;

    let mut rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> =
        Vec::with_capacity(per_w_rows.iter().map(Vec::len).sum());
    for wr in per_w_rows {
        rows.extend(wr);
    }
    apply_final_rows_topk(&mut rows, top_k);
    Ok(Some(rows))
}

/// Multi-segment dict-code pre-aggregation for wide `active_segs.len() >= ct_worker_count()`
/// Shape D queries (`1..=3 Ints + 1..=2 DictStr/DictStrFdbp + COUNT(*)`).
/// Probes segment 0 first so mixed/non-dict tables bail in `< 1 ms` without scanning all segments!
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(super) fn try_execute_multi_seg_shape_d_dict_codes(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    pred_plan: &CompiledCtPlan<'_>,
    load_col_indices: &[usize],
    group_keys: &[CustomGroupKey],
    col_idx_by_low: &CtFastHashMap<String, usize>,
    n_ints: u8,
    n_strs: u8,
    key_order: &[(bool, u8)],
    top_k: Option<&CtAggTopK>,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<(Vec<(Vec<JsonValue>, Vec<JsonValue>)>, u64)>> {
    if ct_int_expr_legacy() {
        return Ok(None);
    }
    run_with_heavy_scan_gate_for_active_segs(active_segs, 128 * 1024 * 1024, || {
        try_execute_multi_seg_shape_d_dict_codes_inner(
            active_segs,
            schema,
            pred_plan,
            load_col_indices,
            group_keys,
            col_idx_by_low,
            n_ints,
            n_strs,
            key_order,
            top_k,
            key_ring,
            block_cache,
        )
    })
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn try_execute_multi_seg_shape_d_dict_codes_inner(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    pred_plan: &CompiledCtPlan<'_>,
    load_col_indices: &[usize],
    group_keys: &[CustomGroupKey],
    col_idx_by_low: &CtFastHashMap<String, usize>,
    n_ints: u8,
    n_strs: u8,
    key_order: &[(bool, u8)],
    top_k: Option<&CtAggTopK>,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<(Vec<(Vec<JsonValue>, Vec<JsonValue>)>, u64)>> {
    if !(1..=3).contains(&n_ints) || !(1..=2).contains(&n_strs) || active_segs.is_empty() {
        return Ok(None);
    }
    ct_query_check()?;
    let mut mem = CtMemGuard::current();
    mem.reserve(active_segs.len().saturating_mul(1024).max(4096))?;
    for gk in group_keys {
        if !matches!(
            gk,
            CustomGroupKey::Column(_) | CustomGroupKey::CaseWhenIntEqAnd { .. }
        ) {
            return Ok(None);
        }
    }

    const ELSE_SENTINEL_CODE: u32 = u32::MAX - 1;
    const NULL_SENTINEL_CODE: u32 = u32::MAX;

    let pgm_skipped = AtomicU64::new(0);
    let fallback = AtomicBool::new(false);
    let next_seg = AtomicUsize::new(0);
    let (seg_workers, per_seg_workers) = multi_seg_worker_plan(active_segs);

    type GlobalGroupKey = ([i64; 3], u8, Option<Box<[u8]>>, Option<Box<[u8]>>);
    let worker_maps: Vec<CtFastHashMap<GlobalGroupKey, u64>> = run_ct_workers(seg_workers, |_| {
        let mut global_local: CtFastHashMap<GlobalGroupKey, u64> =
            HashMap::with_capacity_and_hasher(1024, CtBuildHasher::default());
        let mut seg_map: CtFastHashMap<ShapeDDictTupleKey, u64> =
            HashMap::with_capacity_and_hasher(1024, CtBuildHasher::default());
        let mut local_sk = 0u64;

        loop {
            if fallback.load(AtomicOrdering::Relaxed) {
                break;
            }
            let idx = next_seg.fetch_add(1, AtomicOrdering::Relaxed);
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
                fallback.store(true, AtomicOrdering::Relaxed);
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
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            };
            let Some(bound_keys) = bind_custom_group_keys_on_views(
                group_keys,
                schema,
                col_idx_by_low,
                &col_idx_to_view,
                &views,
            ) else {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            };
            let Some((int_idxs, str_idxs, seg_order)) =
                classify_multi_int_str_bound_keys(&bound_keys, &views)
            else {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            };
            if seg_order != key_order {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            }

            let mut int_views = [0usize; 3];
            let mut all_ok = true;
            for (ii, &gi) in int_idxs.iter().enumerate() {
                if let BoundGroupKey::Column(v) = bound_keys[gi]
                    && views[v].is_int_col()
                {
                    int_views[ii] = v;
                } else {
                    all_ok = false;
                    break;
                }
            }
            enum DictStrSpec<'b> {
                Bare(usize),
                CaseWhen {
                    conds: &'b [(usize, i64)],
                    then_view: usize,
                    else_bytes: &'b [u8],
                },
            }
            let mut str_specs: Vec<DictStrSpec<'_>> = Vec::with_capacity(str_idxs.len());
            if all_ok {
                for &gi in &str_idxs {
                    match &bound_keys[gi] {
                        BoundGroupKey::Column(sv) if views[*sv].dict_entries().is_some() => {
                            str_specs.push(DictStrSpec::Bare(*sv));
                        }
                        BoundGroupKey::CaseWhenIntEqAnd {
                            conds,
                            then_view,
                            else_bytes,
                        } if views[*then_view].dict_entries().is_some()
                            && conds.iter().all(|&(cv, _)| views[cv].is_int_col()) =>
                        {
                            str_specs.push(DictStrSpec::CaseWhen {
                                conds: conds.as_slice(),
                                then_view: *then_view,
                                else_bytes: else_bytes.as_slice(),
                            });
                        }
                        _ => {
                            all_ok = false;
                            break;
                        }
                    }
                }
            }
            if !all_ok {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            }

            let bound_pred =
                BoundTilePlan::bind_for_seg_if_needed(phase1_sels.is_none(), pred_plan, &col_idx_to_view, &views, seg, schema);
            if bound_pred.always_false {
                continue;
            }
            let sels_ref = phase1_sels.as_deref();

            seg_map.clear();
            let mut mask_buf = Vec::new();
            let mut sel_buf = Vec::new();
            let mut i64_readers: Vec<CachedI64BlockReader> = (0..views.len())
                .map(|_| CachedI64BlockReader::new())
                .collect();
            let mut code_readers: Vec<CachedDictCodeBlockReader> = (0..views.len())
                .map(|_| CachedDictCodeBlockReader::new())
                .collect();
            let mut str_cursors: Vec<CtTileStrCursor<'_>> = (0..views.len())
                .map(|_| CtTileStrCursor::new_empty())
                .collect();

            for t in tile_start..tile_end {
                run_tile_rows_sels_or_window(
                    t,
                    CT_TILE_ROWS,
                    row_count,
                    pgm_row_window,
                    sels_ref,
                    &bound_pred,
                    &views,
                    &mut mask_buf,
                    &mut sel_buf,
                    &mut str_cursors,
                    |row, _| {
                        let mut ints = [0i64; 3];
                        let mut int_nulls = 0u8;
                        for ii in 0..(n_ints as usize) {
                            let v = int_views[ii];
                            match i64_readers[v].get(&views[v], row, row_count) {
                                Some(iv) => ints[ii] = iv,
                                None => int_nulls |= 1u8 << ii,
                            }
                        }
                        let mut codes = [NULL_SENTINEL_CODE; 2];
                        for (si, spec) in str_specs.iter().enumerate() {
                            codes[si] = match *spec {
                                DictStrSpec::Bare(sv) => {
                                    match code_readers[sv].get(&views[sv], row, row_count) {
                                        Some(c) => c as u32,
                                        None => NULL_SENTINEL_CODE,
                                    }
                                }
                                DictStrSpec::CaseWhen {
                                    conds, then_view, ..
                                } => {
                                    let mut cond_ok = true;
                                    for &(cv, target) in conds {
                                        if i64_readers[cv].get(&views[cv], row, row_count)
                                            != Some(target)
                                        {
                                            cond_ok = false;
                                            break;
                                        }
                                    }
                                    if cond_ok {
                                        match code_readers[then_view]
                                            .get(&views[then_view], row, row_count)
                                        {
                                            Some(c) => c as u32,
                                            None => NULL_SENTINEL_CODE,
                                        }
                                    } else {
                                        ELSE_SENTINEL_CODE
                                    }
                                }
                            };
                        }
                        let key = ShapeDDictTupleKey {
                            ints,
                            codes,
                            int_nulls,
                        };
                        *seg_map.entry(key).or_insert(0) += 1;
                        Ok(())
                    },
                )?;
            }

            let resolve_code = |spec: &DictStrSpec<'_>, code: u32| -> Option<Box<[u8]>> {
                match code {
                    NULL_SENTINEL_CODE => None,
                    ELSE_SENTINEL_CODE => match *spec {
                        DictStrSpec::CaseWhen { else_bytes, .. } => {
                            Some(else_bytes.to_vec().into_boxed_slice())
                        }
                        DictStrSpec::Bare(_) => None,
                    },
                    c => {
                        let sv = match *spec {
                            DictStrSpec::Bare(v) | DictStrSpec::CaseWhen { then_view: v, .. } => v,
                        };
                        let dict = views[sv].dict_entries().unwrap();
                        Some(dict[c as usize].to_vec().into_boxed_slice())
                    }
                }
            };

            for (tk, cnt) in seg_map.drain() {
                let s0 = resolve_code(&str_specs[0], tk.codes[0]);
                let s1 = if n_strs == 2 {
                    resolve_code(&str_specs[1], tk.codes[1])
                } else {
                    None
                };
                *global_local
                    .entry((tk.ints, tk.int_nulls, s0, s1))
                    .or_insert(0) += cnt;
            }
        }

        if local_sk > 0 {
            pgm_skipped.fetch_add(local_sk, AtomicOrdering::Relaxed);
        }
        Ok(global_local)
    })?;

    if fallback.load(AtomicOrdering::Relaxed) {
        return Ok(None);
    }
    let total_sk = pgm_skipped.load(AtomicOrdering::Relaxed);

    let mut iter = worker_maps.into_iter();
    let mut merged = iter
        .next()
        .unwrap_or_else(|| HashMap::with_hasher(CtBuildHasher::default()));
    for wm in iter {
        for (k, c) in wm {
            *merged.entry(k).or_insert(0) += c;
        }
    }

    if let Some((k_lim, single_count_ord)) = shape_d_count_desc_topk(top_k) {
        let order_by = &top_k.unwrap().order_by;
        let mut top: Vec<(GlobalGroupKey, u64)> =
            Vec::with_capacity(k_lim.min(2048).saturating_mul(2));
        let cmp = |a: &(GlobalGroupKey, u64), b: &(GlobalGroupKey, u64)| {
            if single_count_ord {
                b.1.cmp(&a.1)
            } else {
                let ra = (a.0.0, a.0.1, a.0.2.as_deref(), a.0.3.as_deref(), a.1);
                let rb = (b.0.0, b.0.1, b.0.2.as_deref(), b.0.3.as_deref(), b.1);
                cmp_shape_d_resolved_row(&ra, &rb, key_order, order_by)
            }
        };
        for (k, cnt) in merged {
            if top.len() == k_lim
                && can_skip_count_topk(cnt, top[k_lim - 1].1, true, single_count_ord)
            {
                continue;
            }
            push_topk_auto(&mut top, k_lim, (k, cnt), &cmp);
        }
        let winners = finish_topk_vec(top, k_lim, &cmp);
        let rows = winners
            .into_iter()
            .map(|((ints, int_nulls, s0, s1), cnt)| {
                materialize_shape_d_row(
                    ints,
                    int_nulls,
                    s0.as_deref(),
                    s1.as_deref(),
                    cnt,
                    key_order,
                )
            })
            .collect();
        return Ok(Some((rows, total_sk)));
    }

    let mut rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = Vec::with_capacity(merged.len());
    for ((ints, int_nulls, s0, s1), cnt) in merged {
        rows.push(materialize_shape_d_row(
            ints,
            int_nulls,
            s0.as_deref(),
            s1.as_deref(),
            cnt,
            key_order,
        ));
    }
    apply_final_rows_topk(&mut rows, top_k);
    Ok(Some((rows, total_sk)))
}

// =============================================================================
// 6. Comprehensive Unit & Multi-Segment Exactness Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sota_temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "trajectdb_sota_accel_{}_{}_{}",
            tag,
            std::process::id(),
            now_unix_nanos()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn make_hits_schema(name: &str) -> CustomTableSchema {
        let cols = vec![
            CustomColDef::new("RegionID", CustomColType::Int32),
            CustomColDef::new("UserID", CustomColType::Int64),
            CustomColDef::new("AdvEngineID", CustomColType::Int32),
            CustomColDef::new("ResolutionWidth", CustomColType::Int32),
            CustomColDef::new("SearchEngineID", CustomColType::Int32),
            CustomColDef::new("ClientIP", CustomColType::Int32),
            CustomColDef::new("EventTime", CustomColType::Int64),
            CustomColDef::new("SearchPhrase", CustomColType::String),
            CustomColDef::new("Title", CustomColType::String),
            CustomColDef::new("URL", CustomColType::String),
            CustomColDef::new("Referer", CustomColType::String),
            CustomColDef::new("CounterID", CustomColType::Int32),
            CustomColDef::new("TraficSourceID", CustomColType::Int32),
            CustomColDef::new("IsRefresh", CustomColType::Int32),
        ];
        CustomTableSchema::new(name, cols, CustomTableEngine::MergeTree, vec![])
    }

    fn row_map(pairs: &[(&str, JsonValue)]) -> CustomRow {
        let mut m = CustomRow::new();
        for (k, v) in pairs {
            m.insert((*k).to_string(), v.clone());
        }
        m
    }

    /// Unit test for `dict_fdbp_match_bitset` & `dict_fdbp_exact_matched_rows` testing BOTH
    /// fallback (`dict_entry_counts = None`, `trigram_candidate_chunk_mask = u64::MAX`) AND
    /// populated FDBP header metadata (`Some(counts)` & selective chunk bloom).
    #[test]
    fn test_dict_fdbp_trigram_bitset_and_cost_counts() {
        let dict_strs: Vec<&[u8]> = vec![
            b"",
            b"https://alpha.example.com/home",
            b"https://beta.example.com/search",
            b"https://docs.google.com/sheet",
            b"https://mail.google.com/inbox",
            b"https://news.example.org/google-review",
            b"https://shop.example.net/cart",
            b"https://www.Google.com/maps",
        ];
        let counts: Vec<u32> = vec![500, 100, 80, 12, 8, 5, 200, 3];
        let dummy_bp_bytes = encode_bp128_u64(&[0u64; 8]);
        let bp_view = Bp128View::from_bytes(&dummy_bp_bytes).unwrap();

        let base_parsed = ParsedDictStrFdbp {
            lex_sorted: true,
            null_bm: None,
            dict: dict_strs.clone(),
            raw_body: &[],
            dict_ranges: None,
            tile_minmax: Arc::new(vec![(0, 7)]),
            dict_counts: None,
            trigram_idx: None,
            ids: bp_view.clone(),
        };
        let accel_parsed = ParsedDictStrFdbp {
            lex_sorted: true,
            null_bm: None,
            dict: dict_strs.clone(),
            raw_body: &[],
            dict_ranges: None,
            tile_minmax: Arc::new(vec![(0, 7)]),
            dict_counts: Some(Arc::new(counts.clone())),
            trigram_idx: Some(Arc::new(FdbpTrigramIndex::from_dict_for_test(&dict_strs))),
            ids: bp_view,
        };

        // Positive LIKE '%google%' (case-sensitive)
        let like_cs = [CompiledPredOp::Like(CompiledLike::compile(
            "%google%", false, false,
        ))];
        let (b1, bnd1, _, e1) = dict_fdbp_match_bitset(&base_parsed, &like_cs, false);
        let (b2, bnd2, _, e2) = dict_fdbp_match_bitset(&accel_parsed, &like_cs, false);
        assert!(!e1);
        assert_eq!(e1, e2);
        assert_eq!(b1, b2);
        assert_eq!(bnd1, bnd2);
        let bits = b2.unwrap();
        assert!(dict_bitset_test(&bits, 3));
        assert!(dict_bitset_test(&bits, 4));
        assert!(dict_bitset_test(&bits, 5));
        assert!(!dict_bitset_test(&bits, 7)); // 'Google' != 'google' CS
        assert_eq!(dict_fdbp_exact_matched_rows(&base_parsed, &like_cs), None);
        assert_eq!(
            dict_fdbp_exact_matched_rows(&accel_parsed, &like_cs),
            Some(12 + 8 + 5)
        );

        // Negated NOT LIKE '%.google.%'
        let not_like = [CompiledPredOp::Like(CompiledLike::compile(
            "%.google.%",
            false,
            true,
        ))];
        let (nb1, _, _, ne1) = dict_fdbp_match_bitset(&base_parsed, &not_like, false);
        let (nb2, _, _, ne2) = dict_fdbp_match_bitset(&accel_parsed, &not_like, false);
        assert!(!ne1);
        assert!(!ne2);
        assert_eq!(nb1, nb2);
        let nbits = nb2.unwrap();
        assert!(dict_bitset_test(&nbits, 0));
        assert!(dict_bitset_test(&nbits, 5)); // '/google-review' has no '.google.'
        assert!(!dict_bitset_test(&nbits, 3)); // docs.google.com
        assert!(!dict_bitset_test(&nbits, 4)); // mail.google.com
        assert_eq!(
            dict_fdbp_exact_matched_rows(&accel_parsed, &not_like),
            Some(500 + 100 + 80 + 5 + 200 + 3)
        );

        // Impossible needle -> 0 candidate chunks -> immediate always_false!
        let miss = [CompiledPredOp::Like(CompiledLike::compile(
            "%zzzzz%", false, false,
        ))];
        let (_, _, _, miss_e) = dict_fdbp_match_bitset(&accel_parsed, &miss, false);
        assert!(miss_e);
        assert_eq!(dict_fdbp_exact_matched_rows(&accel_parsed, &miss), Some(0));
    }

    /// Multi-segment exactness test for Upper-Bound `COUNT(DISTINCT)` Top-K pruning (`Q08`,
    /// `Q09`, `Q13`), explicitly exercising:
    /// - High-frequency key with LOW distinct count (1 unique UserID repeated 100x)
    /// - Lower-frequency key with HIGH distinct count (must trigger multi-round expansion!)
    /// - Exact ties at rank `K` with deterministic tie-breaker!
    #[test]
    fn test_upper_bound_count_distinct_exact_multi_round_and_ties() {
        let dir = sota_temp_dir("hits_cd");
        let store = CustomTableStore::open(&dir).unwrap();
        store.create_table(make_hits_schema("hits_cd"), false).unwrap();

        // Build 4 segments (~1000 rows):
        // - Region 1 / "spam": 200 rows, ONLY 1 distinct UserID (high freq, tiny distinct!)
        // - Region 2 / "bot": 150 rows, ONLY 2 distinct UserIDs
        // - Regions 10..=59 / "k10".."k59": 50 groups with varying counts & distincts:
        //   - Region 55 / "k55": 14 rows, 14 distinct UserIDs (lower freq than 10..54, highest distinct!)
        //   - Region 56 / "k56": 12 rows, 12 distinct UserIDs (tie at K=3!)
        //   - Region 57 / "k57": 12 rows, 12 distinct UserIDs (tie at K=3!)
        //   - Region 58 / "k58": 13 rows, 13 distinct UserIDs
        //   - Regions 10..=54: 20 rows each, only 3 distinct UserIDs each!
        let mut all_rows: Vec<CustomRow> = Vec::new();
        for i in 0..200 {
            all_rows.push(row_map(&[
                ("RegionID", JsonValue::Int(1)),
                ("UserID", JsonValue::Int(9999)),
                ("AdvEngineID", JsonValue::Int(1)),
                ("ResolutionWidth", JsonValue::Int(1000)),
                ("SearchEngineID", JsonValue::Int(1)),
                ("ClientIP", JsonValue::Int(10)),
                ("EventTime", JsonValue::Int(1000 + i)),
                ("SearchPhrase", JsonValue::String("spam".into())),
                ("Title", JsonValue::String("t".into())),
                ("URL", JsonValue::String("u".into())),
                ("Referer", JsonValue::String("".into())),
                ("CounterID", JsonValue::Int(1)),
                ("TraficSourceID", JsonValue::Int(0)),
                ("IsRefresh", JsonValue::Int(0)),
            ]));
        }
        for i in 0..150 {
            all_rows.push(row_map(&[
                ("RegionID", JsonValue::Int(2)),
                ("UserID", JsonValue::Int(8000 + (i % 2))),
                ("AdvEngineID", JsonValue::Int(2)),
                ("ResolutionWidth", JsonValue::Int(1200)),
                ("SearchEngineID", JsonValue::Int(1)),
                ("ClientIP", JsonValue::Int(20)),
                ("EventTime", JsonValue::Int(2000 + i)),
                ("SearchPhrase", JsonValue::String("bot".into())),
                ("Title", JsonValue::String("t".into())),
                ("URL", JsonValue::String("u".into())),
                ("Referer", JsonValue::String("".into())),
                ("CounterID", JsonValue::Int(1)),
                ("TraficSourceID", JsonValue::Int(0)),
                ("IsRefresh", JsonValue::Int(0)),
            ]));
        }
        for g in 10..=54 {
            for j in 0..20 {
                all_rows.push(row_map(&[
                    ("RegionID", JsonValue::Int(g)),
                    ("UserID", JsonValue::Int(g * 100 + (j % 3))),
                    ("AdvEngineID", JsonValue::Int(1)),
                    ("ResolutionWidth", JsonValue::Int(800)),
                    ("SearchEngineID", JsonValue::Int(1)),
                    ("ClientIP", JsonValue::Int(30)),
                    ("EventTime", JsonValue::Int(3000 + j)),
                    ("SearchPhrase", JsonValue::String(format!("k{g}"))),
                    ("Title", JsonValue::String("t".into())),
                    ("URL", JsonValue::String("u".into())),
                    ("Referer", JsonValue::String("".into())),
                    ("CounterID", JsonValue::Int(1)),
                    ("TraficSourceID", JsonValue::Int(0)),
                    ("IsRefresh", JsonValue::Int(0)),
                ]));
            }
        }
        for &(g, distinct_n) in &[(55i64, 14i64), (56, 12), (57, 12), (58, 13)] {
            for j in 0..distinct_n {
                all_rows.push(row_map(&[
                    ("RegionID", JsonValue::Int(g)),
                    ("UserID", JsonValue::Int(50_000 + g * 100 + j)),
                    ("AdvEngineID", JsonValue::Int(3)),
                    ("ResolutionWidth", JsonValue::Int(1920)),
                    ("SearchEngineID", JsonValue::Int(1)),
                    ("ClientIP", JsonValue::Int(40)),
                    ("EventTime", JsonValue::Int(4000 + j)),
                    ("SearchPhrase", JsonValue::String(format!("k{g}"))),
                    ("Title", JsonValue::String("t".into())),
                    ("URL", JsonValue::String("u".into())),
                    ("Referer", JsonValue::String("".into())),
                    ("CounterID", JsonValue::Int(1)),
                    ("TraficSourceID", JsonValue::Int(0)),
                    ("IsRefresh", JsonValue::Int(0)),
                ]));
            }
        }
        // Add empty SearchPhrase rows to verify `WHERE SearchPhrase <> ''` exclusion in Q13.
        for j in 0..30 {
            all_rows.push(row_map(&[
                ("RegionID", JsonValue::Int(99)),
                ("UserID", JsonValue::Int(90_000 + j)),
                ("AdvEngineID", JsonValue::Int(0)),
                ("ResolutionWidth", JsonValue::Int(640)),
                ("SearchEngineID", JsonValue::Int(1)),
                ("ClientIP", JsonValue::Int(50)),
                ("EventTime", JsonValue::Int(5000 + j)),
                ("SearchPhrase", JsonValue::String(String::new())),
                ("Title", JsonValue::String("t".into())),
                ("URL", JsonValue::String("u".into())),
                ("Referer", JsonValue::String("".into())),
                ("CounterID", JsonValue::Int(1)),
                ("TraficSourceID", JsonValue::Int(0)),
                ("IsRefresh", JsonValue::Int(0)),
            ]));
        }

        // Insert in chunks to force multiple immutable `.ctseg` segments.
        for chunk in all_rows.chunks(256) {
            store.insert_rows("hits_cd", chunk.to_vec()).unwrap();
            store.flush_table("hits_cd").unwrap();
        }

        // Q08 shape: RegionID, COUNT(DISTINCT UserID) ORDER BY u DESC, RegionID ASC LIMIT 4
        let tk_q08 = CtAggTopK {
            limit: 4,
            order_by: vec![
                CtAggOrderKey {
                    is_group_key: false,
                    index: 0,
                    desc: true,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 0,
                    desc: false,
                },
            ],
        };
        let q08 = store
            .aggregate_columnar_fast_multi_topk(
                "hits_cd",
                false,
                &[],
                &["RegionID".to_string()],
                &[CustomFastAgg::CountDistinctCol("UserID".into())],
                Some(&tk_q08),
            )
            .unwrap()
            .unwrap();
        // Region 99 has 30 distinct, 55 has 14, 58 has 13, 56 & 57 tie at 12 (56 wins tie-break!).
        assert_eq!(
            q08,
            vec![
                (vec![JsonValue::Int(99)], vec![JsonValue::Int(30)]),
                (vec![JsonValue::Int(55)], vec![JsonValue::Int(14)]),
                (vec![JsonValue::Int(58)], vec![JsonValue::Int(13)]),
                (vec![JsonValue::Int(56)], vec![JsonValue::Int(12)]),
            ]
        );

        // Q09 shape: RegionID, SUM(AdvEngineID), COUNT(*), AVG(ResolutionWidth), COUNT(DISTINCT UserID)
        let tk_q09 = CtAggTopK {
            limit: 3,
            order_by: vec![
                CtAggOrderKey {
                    is_group_key: false,
                    index: 3,
                    desc: true,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 0,
                    desc: false,
                },
            ],
        };
        let q09 = store
            .aggregate_columnar_fast_multi_topk(
                "hits_cd",
                false,
                &[],
                &["RegionID".to_string()],
                &[
                    CustomFastAgg::SumCol("AdvEngineID".into()),
                    CustomFastAgg::CountStar,
                    CustomFastAgg::AvgCol("ResolutionWidth".into()),
                    CustomFastAgg::CountDistinctCol("UserID".into()),
                ],
                Some(&tk_q09),
            )
            .unwrap()
            .unwrap();
        assert_eq!(q09.len(), 3);
        assert_eq!(q09[0].0, vec![JsonValue::Int(99)]);
        assert_eq!(q09[0].1[1], JsonValue::Int(30));
        assert_eq!(q09[0].1[3], JsonValue::Int(30));
        assert_eq!(q09[1].0, vec![JsonValue::Int(55)]);
        assert_eq!(q09[1].1[0], JsonValue::Int(42));
        assert_eq!(q09[1].1[1], JsonValue::Int(14));
        assert_eq!(q09[1].1[3], JsonValue::Int(14));

        // Q13 shape: SearchPhrase, COUNT(DISTINCT UserID) WHERE SearchPhrase <> '' ORDER BY u DESC, SearchPhrase ASC LIMIT 4
        let tk_q13 = CtAggTopK {
            limit: 4,
            order_by: vec![
                CtAggOrderKey {
                    is_group_key: false,
                    index: 0,
                    desc: true,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 0,
                    desc: false,
                },
            ],
        };
        let q13 = store
            .aggregate_columnar_fast_multi_topk(
                "hits_cd",
                false,
                &[CtColPred::NotEqStr("SearchPhrase".into(), String::new())],
                &["SearchPhrase".to_string()],
                &[CustomFastAgg::CountDistinctCol("UserID".into())],
                Some(&tk_q13),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            q13,
            vec![
                (vec![JsonValue::String("k55".into())], vec![JsonValue::Int(14)]),
                (vec![JsonValue::String("k58".into())], vec![JsonValue::Int(13)]),
                (vec![JsonValue::String("k56".into())], vec![JsonValue::Int(12)]),
                (vec![JsonValue::String("k57".into())], vec![JsonValue::Int(12)]),
            ]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// Multi-segment exactness test for Zone-Map-Sorted Bounded-Wave Top-K (`Q23`, `Q24`),
    /// testing ASC & DESC, early segment pruning, LIKE on DictStrFdbp, and exact parity.
    #[test]
    fn test_zone_map_wave_topk_exact_asc_desc_and_pruning() {
        let dir = sota_temp_dir("hits_wave");
        let store = CustomTableStore::open(&dir).unwrap();
        store.create_table(make_hits_schema("hits_wave"), false).unwrap();

        // Create 10 segments with disjoint EventTime ranges [seg*1000 .. seg*1000 + 255]
        // so wave 0 establishes a tight cutoff and prunes later segments with 0 I/O!
        let mut expected_like: Vec<(i64, String)> = Vec::new();
        for seg_i in 0..10i64 {
            let mut batch = Vec::with_capacity(200);
            for j in 0..200i64 {
                let et = seg_i * 1000 + (199 - j); // descending inside segment
                let is_google = (j % 37) == 0;
                let url = if is_google {
                    format!("https://www.google.com/s?seg={seg_i}&j={j}")
                } else {
                    format!("https://example.org/p/{seg_i}/{j}")
                };
                if is_google {
                    expected_like.push((et, url.clone()));
                }
                let sp = if (j % 5) == 0 {
                    format!("phrase_{}", j % 7)
                } else {
                    String::new()
                };
                batch.push(row_map(&[
                    ("RegionID", JsonValue::Int(1)),
                    ("UserID", JsonValue::Int(seg_i * 1000 + j)),
                    ("AdvEngineID", JsonValue::Int(0)),
                    ("ResolutionWidth", JsonValue::Int(1920)),
                    ("SearchEngineID", JsonValue::Int(1)),
                    ("ClientIP", JsonValue::Int(100)),
                    ("EventTime", JsonValue::Int(et)),
                    ("SearchPhrase", JsonValue::String(sp)),
                    ("Title", JsonValue::String("page".into())),
                    ("URL", JsonValue::String(url)),
                    ("Referer", JsonValue::String("".into())),
                    ("CounterID", JsonValue::Int(62)),
                    ("TraficSourceID", JsonValue::Int(0)),
                    ("IsRefresh", JsonValue::Int(0)),
                ]));
            }
            store.insert_rows("hits_wave", batch).unwrap();
            store.flush_table("hits_wave").unwrap();
        }

        // ASC Top-5 WHERE URL LIKE '%google%' (Q23 shape)
        let asc_rows = store
            .read_rows_filtered_topk(
                "hits_wave",
                false,
                &[CtColPred::Like {
                    col: "URL".into(),
                    pattern: "%google%".into(),
                    case_insensitive: false,
                    negated: false,
                }],
                None,
                "EventTime",
                false,
                5,
            )
            .unwrap();
        expected_like.sort_by_key(|&(et, _)| et);
        assert_eq!(asc_rows.len(), 5);
        for (i, r) in asc_rows.iter().enumerate() {
            assert_eq!(r["EventTime"], JsonValue::Int(expected_like[i].0));
            assert_eq!(r["URL"], JsonValue::String(expected_like[i].1.clone()));
        }

        // DESC Top-5 WHERE URL LIKE '%google%'
        let desc_rows = store
            .read_rows_filtered_topk(
                "hits_wave",
                false,
                &[CtColPred::Like {
                    col: "URL".into(),
                    pattern: "%google%".into(),
                    case_insensitive: false,
                    negated: false,
                }],
                None,
                "EventTime",
                true,
                5,
            )
            .unwrap();
        expected_like.sort_by_key(|a| std::cmp::Reverse(a.0));
        assert_eq!(desc_rows.len(), 5);
        for (i, r) in desc_rows.iter().enumerate() {
            assert_eq!(r["EventTime"], JsonValue::Int(expected_like[i].0));
            assert_eq!(r["URL"], JsonValue::String(expected_like[i].1.clone()));
        }

        // Q24 shape: SearchPhrase WHERE SearchPhrase <> '' ORDER BY EventTime ASC LIMIT 5
        let q24 = store
            .read_rows_filtered_topk(
                "hits_wave",
                false,
                &[CtColPred::NotEqStr("SearchPhrase".into(), String::new())],
                Some(&["SearchPhrase".to_string(), "EventTime".to_string()]),
                "EventTime",
                false,
                5,
            )
            .unwrap();
        assert_eq!(q24.len(), 5);
        for r in &q24 {
            assert_ne!(r["SearchPhrase"], JsonValue::String(String::new()));
        }
        assert!(q24[0]["EventTime"].as_i64().unwrap() <= q24[4]["EventTime"].as_i64().unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    /// Multi-segment exactness test for Sorted-Run 1-Int Threshold Merge (`Q15`/`Q35`),
    /// `code != 0` Filtered `(Int, DictStr)` Top-K (`Q14`/`Q16`), `Q21`/`Q22` dict-code
    /// `LIKE`/`NOT LIKE`, and `Q39` dict-code multi-key `GROUP BY`.
    #[test]
    fn test_sorted_run_threshold_merge_and_filtered_dict_group_by_exact() {
        let dir = sota_temp_dir("hits_sr");
        let store = CustomTableStore::open(&dir).unwrap();
        store.create_table(make_hits_schema("hits_sr"), false).unwrap();

        let mut rows = Vec::new();
        for seg_i in 0..4i64 {
            // Heavy UserIDs with long sorted runs + many singletons!
            for _ in 0..40 {
                rows.push(row_map(&[
                    ("RegionID", JsonValue::Int(1)),
                    ("UserID", JsonValue::Int(777)),
                    ("AdvEngineID", JsonValue::Int(0)),
                    ("ResolutionWidth", JsonValue::Int(1920)),
                    ("SearchEngineID", JsonValue::Int(0)),
                    ("ClientIP", JsonValue::Int(111)),
                    ("EventTime", JsonValue::Int(1000 + seg_i)),
                    ("SearchPhrase", JsonValue::String("rust db".into())),
                    ("Title", JsonValue::String("Google News".into())),
                    ("URL", JsonValue::String("https://example.org/google".into())),
                    ("Referer", JsonValue::String("https://ref.example.com".into())),
                    ("CounterID", JsonValue::Int(62)),
                    ("TraficSourceID", JsonValue::Int(-1)),
                    ("IsRefresh", JsonValue::Int(0)),
                ]));
            }
            for _ in 0..25 {
                rows.push(row_map(&[
                    ("RegionID", JsonValue::Int(1)),
                    ("UserID", JsonValue::Int(888)),
                    ("AdvEngineID", JsonValue::Int(0)),
                    ("ResolutionWidth", JsonValue::Int(1280)),
                    ("SearchEngineID", JsonValue::Int(2)),
                    ("ClientIP", JsonValue::Int(222)),
                    ("EventTime", JsonValue::Int(2000 + seg_i)),
                    ("SearchPhrase", JsonValue::String("analytics".into())),
                    ("Title", JsonValue::String("Google Cloud".into())),
                    ("URL", JsonValue::String("https://docs.google.com/a".into())),
                    ("Referer", JsonValue::String("https://other.ref".into())),
                    ("CounterID", JsonValue::Int(62)),
                    ("TraficSourceID", JsonValue::Int(6)),
                    ("IsRefresh", JsonValue::Int(0)),
                ]));
            }
            // Many singleton UserIDs + empty SearchPhrases
            for j in 0..180i64 {
                rows.push(row_map(&[
                    ("RegionID", JsonValue::Int(2)),
                    ("UserID", JsonValue::Int(10_000 + seg_i * 1000 + j)),
                    ("AdvEngineID", JsonValue::Int(1)),
                    ("ResolutionWidth", JsonValue::Int(800)),
                    ("SearchEngineID", JsonValue::Int(3)),
                    ("ClientIP", JsonValue::Int(3000 + j)),
                    ("EventTime", JsonValue::Int(3000 + j)),
                    ("SearchPhrase", JsonValue::String(String::new())),
                    ("Title", JsonValue::String("Other".into())),
                    ("URL", JsonValue::String("https://plain.example.net".into())),
                    ("Referer", JsonValue::String("".into())),
                    ("CounterID", JsonValue::Int(99)),
                    ("TraficSourceID", JsonValue::Int(1)),
                    ("IsRefresh", JsonValue::Int(0)),
                ]));
            }
        }
        for chunk in rows.chunks(245) {
            store.insert_rows("hits_sr", chunk.to_vec()).unwrap();
            store.flush_table("hits_sr").unwrap();
        }

        // Q15 shape: UserID, COUNT(*) ORDER BY c DESC, UserID ASC LIMIT 3
        let tk_desc = CtAggTopK {
            limit: 3,
            order_by: vec![
                CtAggOrderKey {
                    is_group_key: false,
                    index: 0,
                    desc: true,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 0,
                    desc: false,
                },
            ],
        };
        let q15 = store
            .aggregate_columnar_fast_multi_topk(
                "hits_sr",
                false,
                &[],
                &["UserID".to_string()],
                &[CustomFastAgg::CountStar],
                Some(&tk_desc),
            )
            .unwrap()
            .unwrap();
        assert_eq!(q15[0], (vec![JsonValue::Int(777)], vec![JsonValue::Int(160)]));
        assert_eq!(q15[1], (vec![JsonValue::Int(888)], vec![JsonValue::Int(100)]));

        // Q16 shape: UserID, SearchPhrase, COUNT(*) WHERE SearchPhrase <> '' ORDER BY c DESC LIMIT 3
        let q16 = store
            .aggregate_columnar_fast_multi_topk(
                "hits_sr",
                false,
                &[CtColPred::NotEqStr("SearchPhrase".into(), String::new())],
                &["UserID".to_string(), "SearchPhrase".to_string()],
                &[CustomFastAgg::CountStar],
                Some(&tk_desc),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            q16,
            vec![
                (
                    vec![JsonValue::Int(777), JsonValue::String("rust db".into())],
                    vec![JsonValue::Int(160)]
                ),
                (
                    vec![JsonValue::Int(888), JsonValue::String("analytics".into())],
                    vec![JsonValue::Int(100)]
                ),
            ]
        );

        // Q22 shape: Title LIKE '%Google%' AND URL NOT LIKE '%.google.%' AND SearchPhrase <> ''
        let q22 = store
            .aggregate_columnar_fast_multi_topk(
                "hits_sr",
                false,
                &[
                    CtColPred::Like {
                        col: "Title".into(),
                        pattern: "%Google%".into(),
                        case_insensitive: false,
                        negated: false,
                    },
                    CtColPred::Like {
                        col: "URL".into(),
                        pattern: "%.google.%".into(),
                        case_insensitive: false,
                        negated: true,
                    },
                    CtColPred::NotEqStr("SearchPhrase".into(), String::new()),
                ],
                &["SearchPhrase".to_string()],
                &[
                    CustomFastAgg::MinCol("URL".into()),
                    CustomFastAgg::MinCol("Title".into()),
                    CustomFastAgg::CountStar,
                    CustomFastAgg::CountDistinctCol("UserID".into()),
                ],
                None,
            )
            .unwrap()
            .unwrap();
        assert_eq!(q22.len(), 1);
        assert_eq!(q22[0].0, vec![JsonValue::String("rust db".into())]);
        assert_eq!(q22[0].1[2], JsonValue::Int(160));
        assert_eq!(q22[0].1[3], JsonValue::Int(1));

        // Q39 shape: 3 ints + CaseWhenIntEqAnd + URL + COUNT(*) WHERE CounterID = 62
        let q39 = store
            .aggregate_columnar_fast_keys_topk(
                "hits_sr",
                false,
                &[
                    CtColPred::EqNum("CounterID".into(), 62.0),
                    CtColPred::EqNum("IsRefresh".into(), 0.0),
                ],
                &[
                    CustomGroupKey::Column("TraficSourceID".into()),
                    CustomGroupKey::Column("SearchEngineID".into()),
                    CustomGroupKey::Column("AdvEngineID".into()),
                    CustomGroupKey::CaseWhenIntEqAnd {
                        conds: vec![
                            ("SearchEngineID".into(), 0),
                            ("AdvEngineID".into(), 0),
                        ],
                        then_col: "Referer".into(),
                        else_val: String::new(),
                    },
                    CustomGroupKey::Column("URL".into()),
                ],
                &[CustomFastAgg::CountStar],
                Some(&tk_desc),
            )
            .unwrap()
            .unwrap();
        assert_eq!(q39.len(), 2);
        assert_eq!(
            q39[0],
            (
                vec![
                    JsonValue::Int(-1),
                    JsonValue::Int(0),
                    JsonValue::Int(0),
                    JsonValue::String("https://ref.example.com".into()),
                    JsonValue::String("https://example.org/google".into()),
                ],
                vec![JsonValue::Int(160)],
            )
        );
        assert_eq!(
            q39[1],
            (
                vec![
                    JsonValue::Int(6),
                    JsonValue::Int(2),
                    JsonValue::Int(0),
                    JsonValue::String(String::new()),
                    JsonValue::String("https://docs.google.com/a".into()),
                ],
                vec![JsonValue::Int(100)],
            )
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// Randomized multi-segment brute-force parity test covering ALL 4 accelerators
    /// (Upper-Bound COUNT(DISTINCT), Zone-Map Wave Top-K with overlapping ranges,
    /// Sorted-Run Threshold Merge with missing-segment finalist refinement, `code != 0`
    /// `Q30`/`Q31` late materialization, `Q21`/`Q22` dict LIKE/NOT LIKE, and `Q39` dict-code).
    #[test]
    fn test_randomized_multi_seg_brute_force_exact_parity() {
        let dir = sota_temp_dir("hits_rand_parity");
        let store = CustomTableStore::open(&dir).unwrap();
        store
            .create_table(make_hits_schema("hits_rand"), false)
            .unwrap();

        // Deterministic xorshift64 PRNG so tests are 100% reproducible.
        let mut rng: u64 = 0x5EED_C11C_B30C_A001;
        let mut next_u64 = || -> u64 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        let phrases = [
            "",
            "",
            "",
            "",
            "",
            "rust",
            "clickbench",
            "google",
            "analytics",
            "trajectdb",
            "vector",
            "sql",
        ];
        let titles = [
            "Home",
            "Google Search",
            "Google Maps",
            "Docs",
            "News",
            "Blog",
        ];
        let urls = [
            "https://example.org/home",
            "https://example.org/google-tips",
            "https://www.google.com/search",
            "https://docs.google.com/doc",
            "https://news.example.net/article",
            "https://shop.example.com/google",
        ];

        struct RawRec {
            region: i64,
            uid: i64,
            adv: i64,
            res_w: i64,
            se_id: i64,
            cip: i64,
            etime: i64,
            phrase: String,
            title: String,
            url: String,
            referer: String,
            counter: i64,
            tsrc: i64,
            is_ref: i64,
        }

        let mut all_recs: Vec<RawRec> = Vec::new();
        for seg_i in 0..6i64 {
            let mut seg_rows = Vec::with_capacity(320);
            for j in 0..320i64 {
                let r = next_u64();
                // Skewed RegionID & UserID with sorted runs + occasional rare-in-seg heavy key
                let region = if (r & 7) == 0 {
                    (r % 5) as i64
                } else {
                    (r % 80) as i64
                };
                let uid = if j < 30 && seg_i % 2 == 0 {
                    // Heavy key present heavily in even segments, absent/rare in odd segments -> exercises finalist refinement!
                    42
                } else if (r & 3) == 0 {
                    (r % 25) as i64
                } else {
                    1000 + (r % 500) as i64
                };
                let adv = (r % 4) as i64;
                let res_w = 800 + ((r % 5) as i64) * 200;
                let se_id = (r % 3) as i64;
                let cip = if j < 25 && seg_i < 3 {
                    999
                } else {
                    (r % 150) as i64
                };
                let etime = (seg_i * 500) + ((r % 1200) as i64); // overlapping EventTime!
                let phrase = phrases[(r as usize) % phrases.len()].to_string();
                let title = titles[((r >> 8) as usize) % titles.len()].to_string();
                let url = urls[((r >> 16) as usize) % urls.len()].to_string();
                let referer = if (r & 1) == 0 {
                    "https://ref.example.org".to_string()
                } else {
                    String::new()
                };
                let counter = if (r % 3) == 0 { 62 } else { 10 };
                let tsrc = ((r % 3) as i64) - 1;
                let is_ref = ((r >> 4) & 1) as i64;

                seg_rows.push(row_map(&[
                    ("RegionID", JsonValue::Int(region)),
                    ("UserID", JsonValue::Int(uid)),
                    ("AdvEngineID", JsonValue::Int(adv)),
                    ("ResolutionWidth", JsonValue::Int(res_w)),
                    ("SearchEngineID", JsonValue::Int(se_id)),
                    ("ClientIP", JsonValue::Int(cip)),
                    ("EventTime", JsonValue::Int(etime)),
                    ("SearchPhrase", JsonValue::String(phrase.clone())),
                    ("Title", JsonValue::String(title.clone())),
                    ("URL", JsonValue::String(url.clone())),
                    ("Referer", JsonValue::String(referer.clone())),
                    ("CounterID", JsonValue::Int(counter)),
                    ("TraficSourceID", JsonValue::Int(tsrc)),
                    ("IsRefresh", JsonValue::Int(is_ref)),
                ]));
                all_recs.push(RawRec {
                    region,
                    uid,
                    adv,
                    res_w,
                    se_id,
                    cip,
                    etime,
                    phrase,
                    title,
                    url,
                    referer,
                    counter,
                    tsrc,
                    is_ref,
                });
            }
            store.insert_rows("hits_rand", seg_rows).unwrap();
            store.flush_table("hits_rand").unwrap();
        }

        // 1. Q08 brute-force parity: RegionID, COUNT(DISTINCT UserID) ORDER BY u DESC, RegionID ASC LIMIT 7
        let mut bf_q08: HashMap<i64, HashSet<i64>> = HashMap::new();
        for rec in &all_recs {
            bf_q08.entry(rec.region).or_default().insert(rec.uid);
        }
        let mut exp_q08: Vec<(i64, i64)> = bf_q08
            .into_iter()
            .map(|(k, s)| (k, s.len() as i64))
            .collect();
        exp_q08.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        exp_q08.truncate(7);
        let tk7_desc_asc = CtAggTopK {
            limit: 7,
            order_by: vec![
                CtAggOrderKey {
                    is_group_key: false,
                    index: 0,
                    desc: true,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 0,
                    desc: false,
                },
            ],
        };
        let got_q08 = store
            .aggregate_columnar_fast_multi_topk(
                "hits_rand",
                false,
                &[],
                &["RegionID".into()],
                &[CustomFastAgg::CountDistinctCol("UserID".into())],
                Some(&tk7_desc_asc),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            got_q08,
            exp_q08
                .into_iter()
                .map(|(k, c)| (vec![JsonValue::Int(k)], vec![JsonValue::Int(c)]))
                .collect::<Vec<_>>()
        );

        // 2. Q13 brute-force parity: SearchPhrase, COUNT(DISTINCT UserID) WHERE SearchPhrase <> ''
        let mut bf_q13: HashMap<String, HashSet<i64>> = HashMap::new();
        for rec in &all_recs {
            if !rec.phrase.is_empty() {
                bf_q13
                    .entry(rec.phrase.clone())
                    .or_default()
                    .insert(rec.uid);
            }
        }
        let mut exp_q13: Vec<(String, i64)> = bf_q13
            .into_iter()
            .map(|(k, s)| (k, s.len() as i64))
            .collect();
        exp_q13.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        exp_q13.truncate(5);
        let tk5_desc_asc = CtAggTopK {
            limit: 5,
            order_by: vec![
                CtAggOrderKey {
                    is_group_key: false,
                    index: 0,
                    desc: true,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 0,
                    desc: false,
                },
            ],
        };
        let got_q13 = store
            .aggregate_columnar_fast_multi_topk(
                "hits_rand",
                false,
                &[CtColPred::NotEqStr("SearchPhrase".into(), String::new())],
                &["SearchPhrase".into()],
                &[CustomFastAgg::CountDistinctCol("UserID".into())],
                Some(&tk5_desc_asc),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            got_q13,
            exp_q13
                .into_iter()
                .map(|(k, c)| (vec![JsonValue::String(k)], vec![JsonValue::Int(c)]))
                .collect::<Vec<_>>()
        );

        // 3. Q15 brute-force parity: UserID, COUNT(*) ORDER BY c DESC, UserID ASC LIMIT 7
        let mut bf_q15: HashMap<i64, i64> = HashMap::new();
        for rec in &all_recs {
            *bf_q15.entry(rec.uid).or_insert(0) += 1;
        }
        let mut exp_q15: Vec<(i64, i64)> = bf_q15.into_iter().collect();
        exp_q15.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        exp_q15.truncate(7);
        let got_q15 = store
            .aggregate_columnar_fast_multi_topk(
                "hits_rand",
                false,
                &[],
                &["UserID".into()],
                &[CustomFastAgg::CountStar],
                Some(&tk7_desc_asc),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            got_q15,
            exp_q15
                .into_iter()
                .map(|(k, c)| (vec![JsonValue::Int(k)], vec![JsonValue::Int(c)]))
                .collect::<Vec<_>>()
        );

        // 4. Q23 brute-force parity: SELECT * WHERE URL LIKE '%google%' ORDER BY EventTime ASC LIMIT 8
        let mut exp_q23: Vec<i64> = all_recs
            .iter()
            .filter(|r| r.url.contains("google"))
            .map(|r| r.etime)
            .collect();
        exp_q23.sort_unstable();
        exp_q23.truncate(8);
        let got_q23 = store
            .read_rows_filtered_topk(
                "hits_rand",
                false,
                &[CtColPred::Like {
                    col: "URL".into(),
                    pattern: "%google%".into(),
                    case_insensitive: false,
                    negated: false,
                }],
                None,
                "EventTime",
                false,
                8,
            )
            .unwrap();
        assert_eq!(
            got_q23
                .iter()
                .map(|r| r["EventTime"].as_i64().unwrap())
                .collect::<Vec<_>>(),
            exp_q23
        );

        // 5. Q30 brute-force parity: SearchEngineID, ClientIP, COUNT(*), SUM(IsRefresh), AVG(ResolutionWidth)
        //    WHERE SearchPhrase <> '' ORDER BY c DESC, SearchEngineID ASC, ClientIP ASC LIMIT 6
        let mut bf_q30: HashMap<(i64, i64), (i64, i64, i64)> = HashMap::new();
        for rec in &all_recs {
            if !rec.phrase.is_empty() {
                let e = bf_q30.entry((rec.se_id, rec.cip)).or_insert((0, 0, 0));
                e.0 += 1;
                e.1 += rec.is_ref;
                e.2 += rec.res_w;
            }
        }
        let mut exp_q30: Vec<_> = bf_q30.into_iter().collect();
        exp_q30.sort_by(|a, b| {
            b.1.0
                .cmp(&a.1.0)
                .then_with(|| a.0.0.cmp(&b.0.0))
                .then_with(|| a.0.1.cmp(&b.0.1))
        });
        exp_q30.truncate(6);
        let tk6_q30 = CtAggTopK {
            limit: 6,
            order_by: vec![
                CtAggOrderKey {
                    is_group_key: false,
                    index: 0,
                    desc: true,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 0,
                    desc: false,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 1,
                    desc: false,
                },
            ],
        };
        let got_q30 = store
            .aggregate_columnar_fast_multi_topk(
                "hits_rand",
                false,
                &[CtColPred::NotEqStr("SearchPhrase".into(), String::new())],
                &["SearchEngineID".into(), "ClientIP".into()],
                &[
                    CustomFastAgg::CountStar,
                    CustomFastAgg::SumCol("IsRefresh".into()),
                    CustomFastAgg::AvgCol("ResolutionWidth".into()),
                ],
                Some(&tk6_q30),
            )
            .unwrap()
            .unwrap();
        assert_eq!(got_q30.len(), exp_q30.len());
        for (got, ((se, cip), (cnt, sref, sw))) in got_q30.iter().zip(exp_q30) {
            assert_eq!(got.0, vec![JsonValue::Int(se), JsonValue::Int(cip)]);
            assert_eq!(got.1[0], JsonValue::Int(cnt));
            assert_eq!(got.1[1], JsonValue::Int(sref));
            let got_avg = got.1[2].as_f64().unwrap();
            let exp_avg = (sw as f64) / (cnt as f64);
            assert!((got_avg - exp_avg).abs() < 1e-9);
        }

        // 6. Q22 brute-force parity: Title LIKE '%Google%' AND URL NOT LIKE '%.google.%' AND SearchPhrase <> ''
        let mut bf_q22: HashMap<String, (String, String, i64, HashSet<i64>)> = HashMap::new();
        for rec in &all_recs {
            if rec.title.contains("Google")
                && !rec.url.contains(".google.")
                && !rec.phrase.is_empty()
            {
                let e = bf_q22
                    .entry(rec.phrase.clone())
                    .or_insert_with(|| (rec.url.clone(), rec.title.clone(), 0, HashSet::new()));
                if rec.url < e.0 {
                    e.0 = rec.url.clone();
                }
                if rec.title < e.1 {
                    e.1 = rec.title.clone();
                }
                e.2 += 1;
                e.3.insert(rec.uid);
            }
        }
        let mut got_q22 = store
            .aggregate_columnar_fast_multi_topk(
                "hits_rand",
                false,
                &[
                    CtColPred::Like {
                        col: "Title".into(),
                        pattern: "%Google%".into(),
                        case_insensitive: false,
                        negated: false,
                    },
                    CtColPred::Like {
                        col: "URL".into(),
                        pattern: "%.google.%".into(),
                        case_insensitive: false,
                        negated: true,
                    },
                    CtColPred::NotEqStr("SearchPhrase".into(), String::new()),
                ],
                &["SearchPhrase".into()],
                &[
                    CustomFastAgg::MinCol("URL".into()),
                    CustomFastAgg::MinCol("Title".into()),
                    CustomFastAgg::CountStar,
                    CustomFastAgg::CountDistinctCol("UserID".into()),
                ],
                None,
            )
            .unwrap()
            .unwrap();
        got_q22.sort_by(|a, b| a.0[0].as_str().cmp(&b.0[0].as_str()));
        let mut exp_q22: Vec<_> = bf_q22.into_iter().collect();
        exp_q22.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(got_q22.len(), exp_q22.len());
        for (g, (sp, (mu, mt, c, u))) in got_q22.iter().zip(exp_q22) {
            assert_eq!(g.0, vec![JsonValue::String(sp)]);
            assert_eq!(
                g.1,
                vec![
                    JsonValue::String(mu),
                    JsonValue::String(mt),
                    JsonValue::Int(c),
                    JsonValue::Int(u.len() as i64),
                ]
            );
        }

        // 7. Q39 brute-force parity: 3 ints + CaseWhenIntEqAnd + URL WHERE CounterID = 62 AND IsRefresh = 0
        let mut bf_q39: HashMap<(i64, i64, i64, String, String), i64> = HashMap::new();
        for rec in &all_recs {
            if rec.counter == 62 && rec.is_ref == 0 {
                let src = if rec.se_id == 0 && rec.adv == 0 {
                    rec.referer.clone()
                } else {
                    String::new()
                };
                *bf_q39
                    .entry((rec.tsrc, rec.se_id, rec.adv, src, rec.url.clone()))
                    .or_insert(0) += 1;
            }
        }
        let got_q39 = store
            .aggregate_columnar_fast_keys_topk(
                "hits_rand",
                false,
                &[
                    CtColPred::EqNum("CounterID".into(), 62.0),
                    CtColPred::EqNum("IsRefresh".into(), 0.0),
                ],
                &[
                    CustomGroupKey::Column("TraficSourceID".into()),
                    CustomGroupKey::Column("SearchEngineID".into()),
                    CustomGroupKey::Column("AdvEngineID".into()),
                    CustomGroupKey::CaseWhenIntEqAnd {
                        conds: vec![
                            ("SearchEngineID".into(), 0),
                            ("AdvEngineID".into(), 0),
                        ],
                        then_col: "Referer".into(),
                        else_val: String::new(),
                    },
                    CustomGroupKey::Column("URL".into()),
                ],
                &[CustomFastAgg::CountStar],
                None,
            )
            .unwrap()
            .unwrap();
        assert_eq!(got_q39.len(), bf_q39.len());
        for (gk, av) in got_q39 {
            let key = (
                gk[0].as_i64().unwrap(),
                gk[1].as_i64().unwrap(),
                gk[2].as_i64().unwrap(),
                gk[3].as_str().unwrap().to_string(),
                gk[4].as_str().unwrap().to_string(),
            );
            assert_eq!(av[0], JsonValue::Int(bf_q39[&key]));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_sota_scaled_bp128_event_time_zone_map_wave_topk_and_q13_cold_header_only() {
        // Explicit correctness test for `INT64_BP128` GCD `scale = 1_000_000_000`
        // (nanosecond timestamps) inside `try_zone_map_wave_topk` (`Q23`/`Q24` ASC & DESC)
        // AND cold `read_dict_str_fdbp_header_only` Step 1 in `Q13`!
        let dir = sota_temp_dir("scaled_event_time_wave_topk");
        let store = CustomTableStore::open(&dir).unwrap();
        let schema = CustomTableSchema::new(
            "scaled_events",
            vec![
                CustomColDef::new("id", CustomColType::Int64),
                CustomColDef::new("event_time", CustomColType::DateTime(None)),
                CustomColDef::new("phrase", CustomColType::String),
                CustomColDef::new("uid", CustomColType::Int64),
            ],
            CustomTableEngine::MergeTree,
            vec!["id".into()],
        );
        store.create_table(schema, false).unwrap();

        let mut expected_all: Vec<(i64, i64, String, i64)> = Vec::new();
        // 4 segments with timestamps all exact multiples of 1_000_000_000 (1e9 ns -> GCD scale = 1e9!)
        for seg_i in 0..4usize {
            let mut batch = Vec::with_capacity(600);
            for j in 0..600usize {
                let id = (seg_i * 1000 + j) as i64;
                // Distinct nanosecond timestamps across segments with overlapping & monotonic ranges
                let ts_sec = 1_372_636_800i64 + (seg_i as i64) * 500 + (j as i64) * 3;
                let ts_ns = ts_sec * 1_000_000_000i64;
                let phrase = if j < 60 {
                    String::new()
                } else if j % 7 == 0 {
                    format!("hot-needle-{}", j % 5)
                } else {
                    format!("other-term-{}-{}", seg_i, j % 40)
                };
                let uid = ((seg_i * 100 + (j % 37)) as i64) * 1_000_000_000i64;
                expected_all.push((id, ts_ns, phrase.clone(), uid));
                let mut row = CustomRow::new();
                row.insert("id".into(), JsonValue::Int(id));
                row.insert("event_time".into(), JsonValue::Int(ts_ns));
                row.insert("phrase".into(), JsonValue::String(phrase));
                row.insert("uid".into(), JsonValue::Int(uid));
                batch.push(row);
            }
            store.insert_rows("scaled_events", batch).unwrap();
            store.flush_table("scaled_events").unwrap();
        }

        // Verify `event_time` actually encoded with `scale == 1_000_000_000` on disk!
        {
            let guard = store.tables.get("scaled_events").unwrap();
            let ts_cid = guard.schema.columns[1].col_id;
            let seg0 = &guard.segments[0];
            let mut rdr = seg0.open_reader().unwrap();
            let mut raw_map = HashMap::new();
            read_ctseg_raw_blocks_selective(
                &mut rdr,
                seg0,
                &[ts_cid],
                None,
                seg0.row_count as usize,
                &mut raw_map,
                &guard.schema,
                None,
                None,
            )
            .unwrap();
            let view = CtBlockView::parse(&raw_map[&ts_cid], seg0.row_count as usize)
                .unwrap()
                .unwrap();
            let CtBlockView::Int64Bp128(p) = view else {
                panic!("expected Int64Bp128 for event_time");
            };
            assert_eq!(
                p.scale, 1_000_000_000,
                "event_time must use 1e9 GCD scaling on disk"
            );
        }

        // 1. Test `try_zone_map_wave_topk` ASC and DESC with LIKE predicate on scaled `event_time`!
        let like_pred = [CtColPred::Like {
            col: "phrase".into(),
            pattern: "%hot-needle%".into(),
            case_insensitive: false,
            negated: false,
        }];
        let mut matching: Vec<(i64, i64, String, i64)> = expected_all
            .iter()
            .filter(|(_, _, s, _)| s.contains("hot-needle"))
            .cloned()
            .collect();

        // ASC LIMIT 10
        matching.sort_by_key(|r| (r.1, r.0));
        let asc_rows = store
            .read_rows_filtered_topk(
                "scaled_events",
                false,
                &like_pred,
                None,
                "event_time",
                false,
                10,
            )
            .unwrap();
        let asc_ts: Vec<i64> = asc_rows
            .iter()
            .map(|r| r.get("event_time").unwrap().as_i64().unwrap())
            .collect();
        let exp_asc_ts: Vec<i64> = matching.iter().take(10).map(|r| r.1).collect();
        assert_eq!(
            asc_ts, exp_asc_ts,
            "scaled event_time ASC wave Top-K mismatch"
        );

        // DESC LIMIT 10
        matching.sort_by_key(|r| (std::cmp::Reverse(r.1), std::cmp::Reverse(r.0)));
        let desc_rows = store
            .read_rows_filtered_topk(
                "scaled_events",
                false,
                &like_pred,
                None,
                "event_time",
                true,
                10,
            )
            .unwrap();
        let desc_ts: Vec<i64> = desc_rows
            .iter()
            .map(|r| r.get("event_time").unwrap().as_i64().unwrap())
            .collect();
        let exp_desc_ts: Vec<i64> = matching.iter().take(10).map(|r| r.1).collect();
        assert_eq!(
            desc_ts, exp_desc_ts,
            "scaled event_time DESC wave Top-K mismatch"
        );

        // 2. Test Q13 (`GROUP BY phrase COUNT(DISTINCT uid) ORDER BY COUNT(DISTINCT uid) DESC LIMIT 5`)
        //    with BOTH scaled `uid` (`1e9`) and Compact V2 `phrase` header-only Step 1!
        let mut bf_q13: HashMap<String, HashSet<i64>> = HashMap::new();
        for (_, _, p, u) in &expected_all {
            if !p.is_empty() {
                bf_q13.entry(p.clone()).or_default().insert(*u);
            }
        }
        let mut exp_q13: Vec<(String, i64)> = bf_q13
            .into_iter()
            .map(|(k, s)| (k, s.len() as i64))
            .collect();
        exp_q13.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        exp_q13.truncate(5);

        let tk_q13 = CtAggTopK {
            limit: 5,
            order_by: vec![
                CtAggOrderKey {
                    is_group_key: false,
                    index: 0,
                    desc: true,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 0,
                    desc: false,
                },
            ],
        };
        let got_q13 = store
            .aggregate_columnar_fast_multi_topk(
                "scaled_events",
                false,
                &[CtColPred::NotEqStr("phrase".into(), String::new())],
                &["phrase".into()],
                &[CustomFastAgg::CountDistinctCol("uid".into())],
                Some(&tk_q13),
            )
            .unwrap()
            .unwrap();
        let got_q13_pairs: Vec<(String, i64)> = got_q13
            .into_iter()
            .map(|(gk, av)| {
                (
                    gk[0].as_str().unwrap().to_string(),
                    av[0].as_i64().unwrap(),
                )
            })
            .collect();
        assert_eq!(got_q13_pairs, exp_q13, "Q13 scaled uid + V2 header mismatch");

        let _ = fs::remove_dir_all(&dir);
    }

    /// Parity test for (`Q39` parallel tiled zero-alloc dict-code `GROUP BY`):
    /// Exercises:
    /// 1. Single matching segment (`CounterID = 62`) -> Fast Path A zero-string-hashing Top-K over
    ///    `u32` dict codes, including `CaseWhenIntEqAnd` `else_bytes == ""` colliding with `dict[0] == ""`.
    /// 2. Two matching segments (`CounterID = 63`) -> Fast Path B zero-`Box<[u8]>` borrowed `&[u8]`
    ///    32-shard parallel merge + pre-`JsonValue` Top-K.
    /// 3. Mixed encoding (`CounterID = 64`: 1 `DICT_STR_FDBP` + 1 non-dict `STR_TILED_ZSTD`) ->
    ///    zero-duplicate-I/O fallback to `FlatMultiIntStrCountMap` with exact parity!
    #[test]
    fn test_sota_q39_parallel_tiled_dict_codes_single_multi_and_mixed_parity() {
        let dir = sota_temp_dir("shape_d_dict_codes_parity");
        let store = CustomTableStore::open(&dir).unwrap();
        store
            .create_table(make_hits_schema("hits_q39"), false)
            .unwrap();

        type Q39Rec = (i64, i64, i64, i64, i64, String, String);
        let mut all_recs: Vec<Q39Rec> = Vec::new();

        // Seg 0: CounterID = 62 (ONLY seg 0 has CounterID = 62 -> single matching segment!)
        let mut seg0 = Vec::new();
        for i in 0..320i64 {
            let tsrc = (i % 3) - 1;
            let seng = if i % 2 == 0 { 0 } else { 2 };
            let aeng = 0;
            let is_ref = if i % 10 == 0 { 1 } else { 0 };
            let referer = match i % 4 {
                0 => String::new(),
                1 => "https://ref-a.example.org".to_string(),
                2 => "https://ref-b.example.org".to_string(),
                _ => "https://ref-c.example.org".to_string(),
            };
            let url = format!("https://site.example.org/p/{}", i % 12);
            all_recs.push((62, is_ref, tsrc, seng, aeng, referer.clone(), url.clone()));
            seg0.push(row_map(&[
                ("RegionID", JsonValue::Int(1)),
                ("UserID", JsonValue::Int(i)),
                ("AdvEngineID", JsonValue::Int(aeng)),
                ("ResolutionWidth", JsonValue::Int(1920)),
                ("SearchEngineID", JsonValue::Int(seng)),
                ("ClientIP", JsonValue::Int(1)),
                ("EventTime", JsonValue::Int(1000 + i)),
                ("SearchPhrase", JsonValue::String(String::new())),
                ("Title", JsonValue::String("t".into())),
                ("URL", JsonValue::String(url)),
                ("Referer", JsonValue::String(referer)),
                ("CounterID", JsonValue::Int(62)),
                ("TraficSourceID", JsonValue::Int(tsrc)),
                ("IsRefresh", JsonValue::Int(is_ref)),
            ]));
        }
        store.insert_rows("hits_q39", seg0).unwrap();
        store.flush_table("hits_q39").unwrap();

        // Seg 1 & Seg 2: BOTH have CounterID = 63 (dict-encoded -> multi-seg Fast Path B!)
        for seg_k in 0..2i64 {
            let mut seg = Vec::new();
            for i in 0..240i64 {
                let tsrc = (i % 2) - 1;
                let seng = if i % 3 == 0 { 0 } else { 1 };
                let aeng = 0;
                let is_ref = if i % 8 == 0 { 1 } else { 0 };
                let referer = if i % 5 == 0 {
                    String::new()
                } else {
                    format!("https://multi-ref-{}.example.org", (i + seg_k) % 6)
                };
                let url = format!("https://multi.example.org/item/{}", i % 10);
                all_recs.push((63, is_ref, tsrc, seng, aeng, referer.clone(), url.clone()));
                seg.push(row_map(&[
                    ("RegionID", JsonValue::Int(2)),
                    ("UserID", JsonValue::Int(i)),
                    ("AdvEngineID", JsonValue::Int(aeng)),
                    ("ResolutionWidth", JsonValue::Int(1280)),
                    ("SearchEngineID", JsonValue::Int(seng)),
                    ("ClientIP", JsonValue::Int(2)),
                    ("EventTime", JsonValue::Int(2000 + i)),
                    ("SearchPhrase", JsonValue::String(String::new())),
                    ("Title", JsonValue::String("t".into())),
                    ("URL", JsonValue::String(url)),
                    ("Referer", JsonValue::String(referer)),
                    ("CounterID", JsonValue::Int(63)),
                    ("TraficSourceID", JsonValue::Int(tsrc)),
                    ("IsRefresh", JsonValue::Int(is_ref)),
                ]));
            }
            store.insert_rows("hits_q39", seg).unwrap();
            store.flush_table("hits_q39").unwrap();
        }

        // Seg 3 (dict) & Seg 4 (>80% unique URLs -> non-dict fallback): BOTH have CounterID = 64!
        for seg_k in 0..2i64 {
            let mut seg = Vec::new();
            for i in 0..220i64 {
                let tsrc = 1;
                let seng = 0;
                let aeng = 0;
                let is_ref = 0;
                let referer = if seg_k == 1 && i >= 40 {
                    format!("https://uniq-ref-{i}.example.net/path/{i}")
                } else {
                    "https://shared-ref.example.net".to_string()
                };
                let url = if seg_k == 1 && i >= 40 {
                    format!("https://uniq-url-{i}.example.net/item/{i}")
                } else {
                    format!("https://shared-url.example.net/p/{}", i % 5)
                };
                all_recs.push((64, is_ref, tsrc, seng, aeng, referer.clone(), url.clone()));
                seg.push(row_map(&[
                    ("RegionID", JsonValue::Int(3)),
                    ("UserID", JsonValue::Int(i)),
                    ("AdvEngineID", JsonValue::Int(aeng)),
                    ("ResolutionWidth", JsonValue::Int(1440)),
                    ("SearchEngineID", JsonValue::Int(seng)),
                    ("ClientIP", JsonValue::Int(3)),
                    ("EventTime", JsonValue::Int(3000 + i)),
                    ("SearchPhrase", JsonValue::String(String::new())),
                    ("Title", JsonValue::String("t".into())),
                    ("URL", JsonValue::String(url)),
                    ("Referer", JsonValue::String(referer)),
                    ("CounterID", JsonValue::Int(64)),
                    ("TraficSourceID", JsonValue::Int(tsrc)),
                    ("IsRefresh", JsonValue::Int(is_ref)),
                ]));
            }
            store.insert_rows("hits_q39", seg).unwrap();
            store.flush_table("hits_q39").unwrap();
        }

        let gkeys = [
            CustomGroupKey::Column("TraficSourceID".into()),
            CustomGroupKey::Column("SearchEngineID".into()),
            CustomGroupKey::Column("AdvEngineID".into()),
            CustomGroupKey::CaseWhenIntEqAnd {
                conds: vec![
                    ("SearchEngineID".into(), 0),
                    ("AdvEngineID".into(), 0),
                ],
                then_col: "Referer".into(),
                else_val: String::new(),
            },
            CustomGroupKey::Column("URL".into()),
        ];
        let tk = CtAggTopK {
            limit: 12,
            order_by: vec![
                CtAggOrderKey {
                    is_group_key: false,
                    index: 0,
                    desc: true,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 0,
                    desc: false,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 1,
                    desc: false,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 3,
                    desc: false,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 4,
                    desc: false,
                },
            ],
        };

        for cid in [62i64, 63i64, 64i64] {
            type Q39Key = (i64, i64, i64, String, String);
            let mut bf: HashMap<Q39Key, i64> = HashMap::new();
            for &(c, is_ref, tsrc, seng, aeng, ref r, ref u) in &all_recs {
                if c == cid && is_ref == 0 {
                    let src = if seng == 0 && aeng == 0 {
                        r.clone()
                    } else {
                        String::new()
                    };
                    *bf.entry((tsrc, seng, aeng, src, u.clone())).or_insert(0) += 1;
                }
            }
            let mut exp: Vec<(Q39Key, i64)> = bf.into_iter().collect();
            exp.sort_by(|a, b| {
                b.1.cmp(&a.1)
                    .then_with(|| a.0.0.cmp(&b.0.0))
                    .then_with(|| a.0.1.cmp(&b.0.1))
                    .then_with(|| a.0.3.cmp(&b.0.3))
                    .then_with(|| a.0.4.cmp(&b.0.4))
            });
            exp.truncate(12);

            let got = store
                .aggregate_columnar_fast_keys_topk(
                    "hits_q39",
                    false,
                    &[
                        CtColPred::EqNum("CounterID".into(), cid as f64),
                        CtColPred::EqNum("IsRefresh".into(), 0.0),
                    ],
                    &gkeys,
                    &[CustomFastAgg::CountStar],
                    Some(&tk),
                )
                .unwrap()
                .unwrap();

            let exp_rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = exp
                .into_iter()
                .map(|((tsrc, seng, aeng, src, dst), cnt)| {
                    (
                        vec![
                            JsonValue::Int(tsrc),
                            JsonValue::Int(seng),
                            JsonValue::Int(aeng),
                            JsonValue::String(src),
                            JsonValue::String(dst),
                        ],
                        vec![JsonValue::Int(cnt)],
                    )
                })
                .collect();
            assert_eq!(got, exp_rows, "Q39 parity mismatch for CounterID={cid}");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_1str_count_distinct_pigeonhole_step1_exact_skewed_spiky_and_flat() {
        let dir = sota_temp_dir("str_cd_ph");
        let store = CustomTableStore::open(&dir).unwrap();
        let schema = CustomTableSchema::new(
            "q13_ph",
            vec![
                CustomColDef::new("phrase", CustomColType::String),
                CustomColDef::new(
                    "uid",
                    CustomColType::Nullable(Box::new(CustomColType::Int64)),
                ),
            ],
            CustomTableEngine::MergeTree,
            vec![],
        );
        store.create_table(schema, false).unwrap();

        let mut bf: HashMap<String, HashSet<i64>> = HashMap::new();
        // 10 segments -> `L_k >= 100` in seg 0 => `tau = ceil(L_k / 10) >= 10`!
        for seg_i in 0..10usize {
            let mut phrases: Vec<String> = Vec::new();
            let mut uids: Vec<i64> = Vec::new();
            let mut uid_nulls: Vec<bool> = Vec::new();
            let mut push_row = |p: String, u: Option<i64>| {
                if !p.is_empty()
                    && let Some(uv) = u
                {
                    bf.entry(p.clone()).or_default().insert(uv);
                }
                phrases.push(p);
                match u {
                    Some(v) => {
                        uids.push(v);
                        uid_nulls.push(false);
                    }
                    None => {
                        uids.push(0);
                        uid_nulls.push(true);
                    }
                }
            };

            // 1. 12 skewed heavy hitters across all 10 segments (110..132 distinct users in seg 0!)
            for h in 0..12usize {
                let phrase = format!("heavy-{h:02}");
                let base_distinct = 110 + h * 2;
                for u in 0..base_distinct {
                    let uid = (seg_i as i64) * 10_000 + (u as i64);
                    push_row(phrase.clone(), Some(uid));
                    // Add duplicate rows to confirm distinct vs count(*) separation!
                    if u % 3 == 0 {
                        push_row(phrase.clone(), Some(uid));
                    }
                }
                // Add NULL uid rows (must NOT inflate COUNT(DISTINCT uid)!)
                push_row(phrase, None);
            }

            // 2. Adversarial SPIKY winner: `< tau` (only 2 rows) in 9 segments, `>= tau` (2500
            //    distinct users!) in segment 7 ONLY! Must enter candidate set `C` and rank #1!
            if seg_i == 7 {
                for u in 0..2500i64 {
                    push_row("spiky-winner".into(), Some(9_000_000 + u));
                }
            } else {
                for u in 0..2i64 {
                    push_row("spiky-winner".into(), Some(8_000_000 + (seg_i as i64) * 10 + u));
                }
            }

            // 3. Adversarial near-miss below `tau`: 40 phrases with `cnt = 8 < tau` in every segment
            for m in 0..40usize {
                let phrase = format!("near-miss-{m:02}");
                for u in 0..8i64 {
                    push_row(phrase.clone(), Some(5_000_000 + (seg_i as i64) * 100 + u));
                }
            }

            // 4. Long tail + empty strings (300 unique phrases per segment)
            for t in 0..300usize {
                let phrase = format!("tail-seg{seg_i}-{t:04}");
                push_row(phrase, Some(1_000_000 + (seg_i as i64) * 1000 + t as i64));
            }
            for _ in 0..500 {
                push_row(String::new(), Some(42));
            }

            let n = phrases.len();
            let mut uid_null_bm = vec![0u8; n.div_ceil(8)];
            for (r, &is_null) in uid_nulls.iter().enumerate() {
                if is_null {
                    uid_null_bm[r >> 3] |= 1u8 << (r & 7);
                }
            }
            store
                .ingest_columnar_segment_no_wal(
                    "q13_ph",
                    n,
                    vec![
                        (
                            "phrase".into(),
                            BulkColumnInput::Str {
                                values: phrases,
                                null_bm: None,
                            },
                        ),
                        (
                            "uid".into(),
                            BulkColumnInput::Int64 {
                                values: uids,
                                null_bm: Some(uid_null_bm),
                            },
                        ),
                    ],
                )
                .unwrap();
        }

        let mut exp: Vec<(String, i64)> = bf
            .into_iter()
            .map(|(k, s)| (k, s.len() as i64))
            .collect();
        exp.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        exp.truncate(10);
        assert_eq!(exp[0].0, "spiky-winner", "spiky-winner must be #1");

        let tk = CtAggTopK {
            limit: 10,
            order_by: vec![
                CtAggOrderKey {
                    is_group_key: false,
                    index: 0,
                    desc: true,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 0,
                    desc: false,
                },
            ],
        };
        let preds = [CtColPred::NotEqStr("phrase".into(), String::new())];

        let before = Q13_PIGEONHOLE_STEP1_EXECUTIONS.load(AtomicOrdering::Relaxed);
        let got = store
            .aggregate_columnar_fast_multi_topk(
                "q13_ph",
                false,
                &preds,
                &["phrase".to_string()],
                &[CustomFastAgg::CountDistinctCol("uid".into())],
                Some(&tk),
            )
            .unwrap()
            .expect("Q13 pigeonhole fast path must succeed");
        assert!(
            Q13_PIGEONHOLE_STEP1_EXECUTIONS.load(AtomicOrdering::Relaxed) > before,
            "Q13 Pigeonhole Step-1 pruning must fire on skewed 10-segment table"
        );
        let exp_rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = exp
            .into_iter()
            .map(|(k, u)| (vec![JsonValue::String(k)], vec![JsonValue::Int(u)]))
            .collect();
        assert_eq!(got, exp_rows, "Q13 Pigeonhole Top-10 exact parity mismatch");

        // Also test a flat low-frequency distribution (`L_k < S` -> falls back cleanly to full Step 1)
        let schema_flat = CustomTableSchema::new(
            "q13_flat",
            vec![
                CustomColDef::new("phrase", CustomColType::String),
                CustomColDef::new("uid", CustomColType::Int64),
            ],
            CustomTableEngine::MergeTree,
            vec![],
        );
        store.create_table(schema_flat, false).unwrap();
        let mut bf_flat: HashMap<String, HashSet<i64>> = HashMap::new();
        for seg_i in 0..5usize {
            let n = 60usize;
            let mut phrases = Vec::with_capacity(n);
            let mut uids = Vec::with_capacity(n);
            for r in 0..n {
                let p = format!("flat-{:02}", r % 30);
                let u = (seg_i * 100 + r) as i64;
                bf_flat.entry(p.clone()).or_default().insert(u);
                phrases.push(p);
                uids.push(u);
            }
            store
                .ingest_columnar_segment_no_wal(
                    "q13_flat",
                    n,
                    vec![
                        (
                            "phrase".into(),
                            BulkColumnInput::Str {
                                values: phrases,
                                null_bm: None,
                            },
                        ),
                        (
                            "uid".into(),
                            BulkColumnInput::Int64 {
                                values: uids,
                                null_bm: None,
                            },
                        ),
                    ],
                )
                .unwrap();
        }
        let mut exp_flat: Vec<(String, i64)> = bf_flat
            .into_iter()
            .map(|(k, s)| (k, s.len() as i64))
            .collect();
        exp_flat.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        exp_flat.truncate(10);
        let got_flat = store
            .aggregate_columnar_fast_multi_topk(
                "q13_flat",
                false,
                &preds,
                &["phrase".to_string()],
                &[CustomFastAgg::CountDistinctCol("uid".into())],
                Some(&tk),
            )
            .unwrap()
            .expect("Q13 flat fallback must succeed");
        let exp_flat_rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = exp_flat
            .into_iter()
            .map(|(k, u)| (vec![JsonValue::String(k)], vec![JsonValue::Int(u)]))
            .collect();
        assert_eq!(got_flat, exp_flat_rows, "Q13 flat distribution parity mismatch");

        let _ = fs::remove_dir_all(&dir);
    }
}
