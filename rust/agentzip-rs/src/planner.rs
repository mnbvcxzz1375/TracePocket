//! Scope- and Budget-Aware Cost-Model Query Planner (Improvement 1)
//! and Token-Native Exact Budget Enforcement (Improvement 2).
//!
//! Zero archive format changes: operates purely on existing O(1) header/directory metadata
//! (`dense_seg_len`, `dense_seg_block`, `blocks[b].payload.len()`, `resident_exact` posting headers)
//! and provably preserves 100% bit-for-bit identical `(selected_ids, selected_tokens)` delivery
//! across all candidate physical operators (`ZeroHitFastReject`, `ScopedBlockScan`,
//! `DirectExact`, `FPBMultiGranular`, `UnigramRarestAnchor`).

use crate::decode::{
    BudgetExactStats, BudgetSkipMode, decode_block_all_token_ids,
    decode_segments_tokens_with_stats, deliver_tokens_exact_tier_budgeted_scoped,
    scan_blocks_scoped_tokens,
};
use crate::format::{self, Bitstream};
use crate::resident_postings::BLOCK as POSTING_BLOCK;
use serde::Serialize;
use std::collections::HashMap;

#[inline]
fn contains_subseq(haystack: &[u32], needle: &[u32]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    let first = needle[0];
    let limit = haystack.len() - needle.len();
    let mut i = 0usize;
    while i <= limit {
        if haystack[i] == first && haystack[i..i + needle.len()] == *needle {
            return true;
        }
        i += 1;
    }
    false
}

#[inline]
fn needs_verification(bs: &Bitstream, query_token_ids: &[u32]) -> bool {
    let si = &bs.header.search_index;
    match query_token_ids.len() {
        0 | 1 => false,
        2 => !(bs.has_complete_exact_bigrams() || si.exact_has(query_token_ids)),
        3 => !(bs.has_complete_exact_trigrams() || si.exact_has(query_token_ids)),
        _ => true,
    }
}

#[inline]
fn block_compressed_bytes(bs: &Bitstream, bid: u32) -> usize {
    let idx = bid as usize;
    if idx < bs.blocks.len() && bs.blocks[idx].block_id == bid {
        bs.blocks[idx].payload.len()
    } else if let Some(&bi) = bs.block_index.get(&bid) {
        bs.blocks[bi].payload.len()
    } else {
        0
    }
}

/// Hardware-transparent analytical cost-model parameters (units: microseconds-equivalent work).
/// All operators are scored in the same physical units (compressed KiB decoded + posting ops).
#[derive(Debug, Clone, Copy, Serialize)]
pub struct CostModelParams {
    /// Microseconds per compressed KiB of Zstd payload decompression + token unpacking.
    pub us_per_comp_kib: f64,
    /// Microseconds per segment subsequence check during sequential scan / verification.
    pub us_per_seg_verify: f64,
    /// Fixed setup overhead (µs) for multi-list posting lookup + skip-block traversal.
    pub index_setup_us: f64,
    /// Microseconds per skip-block jump / binary-search probe.
    pub us_per_skip_probe: f64,
    /// Microseconds per posting ID decoded and merged.
    pub us_per_posting_id: f64,
}

impl Default for CostModelParams {
    fn default() -> Self {
        Self {
            // Calibrated to physical Zstd-3 cap=4096 block throughput (~115 MiB/s comp -> ~8.5 us/KiB)
            us_per_comp_kib: 8.5,
            us_per_seg_verify: 0.12,
            index_setup_us: 12.0,
            us_per_skip_probe: 0.35,
            us_per_posting_id: 0.008,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PlannedQueryStats {
    pub chosen_plan: String,
    pub scope_segments: usize,
    pub touched_blocks_est: usize,
    pub scan_comp_bytes_est: u64,
    pub driver_df: usize,
    pub min_unigram_df: usize,
    pub needs_verification: bool,
    pub est_cost_scan: f64,
    pub est_cost_fpb: f64,
    pub est_cost_unigram: f64,
    pub planner_overhead_us: u64,
    // Embedded execution telemetry from the chosen physical operator
    pub candidate_segments: usize,
    pub skipped_by_length: usize,
    pub verified_segments: usize,
    pub decoded_blocks: u32,
    pub compressed_bytes_decoded: u64,
    pub delivered_tokens: usize,
    pub ids_checked: usize,
    pub blocks_checked: usize,
    pub blocks_skipped: usize,
    pub early_stopped: bool,
    pub select_us: u64,
    pub decode_us: u64,
}

impl PlannedQueryStats {
    fn absorb_exec(&mut self, st: &BudgetExactStats) {
        self.candidate_segments = st.candidate_segments;
        self.skipped_by_length = st.skipped_by_length;
        self.verified_segments = st.verified_segments;
        self.decoded_blocks = st.decoded_blocks;
        self.compressed_bytes_decoded = st.compressed_bytes_decoded;
        self.delivered_tokens = st.delivered_tokens;
        self.ids_checked = st.ids_checked;
        self.blocks_checked = st.blocks_checked;
        self.blocks_skipped = st.blocks_skipped;
        self.early_stopped = st.early_stopped;
        self.select_us = st.select_us;
        self.decode_us = st.decode_us;
    }
}

/// Pure-Rust Rarest-Unigram Anchor operator under token budget and optional sorted scope.
/// Uses ONLY the single rarest unigram posting list with skip-block `partition_point` + `page_min`
/// pruning and block-coalesced contiguous subsequence verification.
/// Provably equivalent to `deliver_tokens_exact_tier_budgeted_scoped` & `scan_blocks_scoped_tokens`.
pub fn deliver_tokens_rarest_unigram_budgeted_scoped(
    bs: &Bitstream,
    query_token_ids: &[u32],
    token_budget: usize,
    allowed_ids: Option<&[u64]>,
    skip_mode: BudgetSkipMode,
) -> Result<(Vec<u64>, Vec<Vec<u32>>, BudgetExactStats), String> {
    let mut stats = BudgetExactStats::default();
    if query_token_ids.is_empty() || token_budget == 0 {
        return Ok((Vec::new(), Vec::new(), stats));
    }
    if bs.header.archive_mode != format::ArchiveMode::Searchable as u8 {
        return Err("token search is unsupported for non-searchable modes".into());
    }
    if !bs.has_exact_unigrams() {
        return deliver_tokens_exact_tier_budgeted_scoped(
            bs,
            query_token_ids,
            token_budget,
            allowed_ids,
            skip_mode,
        );
    }
    let Some(resident) = bs.header.search_index.resident_exact.as_ref() else {
        return deliver_tokens_exact_tier_budgeted_scoped(
            bs,
            query_token_ids,
            token_budget,
            allowed_ids,
            skip_mode,
        );
    };
    if query_token_ids.len() == 1 {
        return deliver_tokens_exact_tier_budgeted_scoped(
            bs,
            query_token_ids,
            token_budget,
            allowed_ids,
            skip_mode,
        );
    }

    let t_total = std::time::Instant::now();
    let qlen = query_token_ids.len();

    // Find rarest unigram across query_token_ids (zero-hit short-circuit if any missing)
    let mut rarest_list = None;
    let mut rarest_df = usize::MAX;
    for &tok in query_token_ids {
        let Some(lst) = resident.get(&[tok]) else {
            return Ok((Vec::new(), Vec::new(), stats));
        };
        let c = lst.count as usize;
        if c == 0 {
            return Ok((Vec::new(), Vec::new(), stats));
        }
        if c < rarest_df {
            rarest_df = c;
            rarest_list = Some(lst);
        }
    }
    let driver = rarest_list.unwrap();
    let driver_min = resident.list_min_len(driver) as usize;
    let stop_floor = if skip_mode == BudgetSkipMode::PageMin || skip_mode == BudgetSkipMode::ListMin {
        driver_min.max(qlen)
    } else {
        qlen
    };
    if token_budget < stop_floor {
        stats.early_stopped = true;
        return Ok((Vec::new(), Vec::new(), stats));
    }

    let owned_allowed: Vec<u64>;
    let allowed: Option<&[u64]> = match allowed_ids {
        None => None,
        Some(a) => {
            if a.is_empty() {
                return Ok((Vec::new(), Vec::new(), stats));
            }
            if a.windows(2).all(|w| w[0] < w[1]) {
                Some(a)
            } else {
                let mut v = a.to_vec();
                v.sort_unstable();
                v.dedup();
                owned_allowed = v;
                Some(&owned_allowed)
            }
        }
    };

    stats.candidate_segments = driver.count as usize;
    let mut remaining = token_budget;
    let mut selected_ids: Vec<u64> = Vec::new();
    let mut selected_tokens: Vec<Vec<u32>> = Vec::new();
    let mut cur_blk: Option<u32> = None;
    let mut cur_cands: Vec<u64> = Vec::new();

    let flush_block = |blk_id: u32,
                       cands: &mut Vec<u64>,
                       remaining: &mut usize,
                       selected_ids: &mut Vec<u64>,
                       selected_tokens: &mut Vec<Vec<u32>>,
                       stats: &mut BudgetExactStats|
     -> Result<bool, String> {
        if cands.is_empty() {
            return Ok(false);
        }
        // Re-check whether at least one candidate still fits remaining budget before Zstd decode
        let any_fits = cands
            .iter()
            .any(|&sid| bs.seg_len(sid).map(|l| (l as usize) <= *remaining).unwrap_or(false));
        if !any_fits {
            cands.clear();
            return Ok(false);
        }
        let t_dec = std::time::Instant::now();
        let (mut segs_in_blk, comp_bytes) = decode_block_all_token_ids(bs, blk_id)?;
        stats.decode_us += t_dec.elapsed().as_micros() as u64;
        stats.decoded_blocks += 1;
        stats.compressed_bytes_decoded += comp_bytes;
        segs_in_blk.sort_unstable_by_key(|(id, _)| *id);

        for &sid in cands.iter() {
            if *remaining < stop_floor {
                stats.early_stopped = true;
                cands.clear();
                return Ok(true);
            }
            if let Ok(pos) = segs_in_blk.binary_search_by_key(&sid, |(id, _)| *id) {
                let toks = &segs_in_blk[pos].1;
                let len = toks.len();
                if len > *remaining || len < qlen {
                    stats.skipped_by_length += 1;
                    continue;
                }
                stats.verified_segments += 1;
                if contains_subseq(toks, query_token_ids) {
                    selected_ids.push(sid);
                    selected_tokens.push(toks.clone());
                    *remaining -= len;
                    if *remaining < stop_floor {
                        stats.early_stopped = true;
                        cands.clear();
                        return Ok(true);
                    }
                }
            }
        }
        cands.clear();
        Ok(false)
    };

    let accept_sid = |sid: u64,
                          remaining: &mut usize,
                          cur_blk: &mut Option<u32>,
                          cur_cands: &mut Vec<u64>,
                          selected_ids: &mut Vec<u64>,
                          selected_tokens: &mut Vec<Vec<u32>>,
                          stats: &mut BudgetExactStats|
     -> Result<bool, String> {
        stats.ids_checked += 1;
        let Some((len, blk_id)) = bs.seg_len_and_block(sid) else {
            return Ok(false);
        };
        let len_us = len as usize;
        if len_us > *remaining || len_us < qlen {
            stats.skipped_by_length += 1;
            return Ok(false);
        }
        if let Some(prev) = *cur_blk {
            if prev != blk_id && !cur_cands.is_empty() {
                if flush_block(prev, cur_cands, remaining, selected_ids, selected_tokens, stats)? {
                    return Ok(true);
                }
                if len_us > *remaining {
                    stats.skipped_by_length += 1;
                    return Ok(false);
                }
            }
        }
        *cur_blk = Some(blk_id);
        cur_cands.push(sid);
        Ok(false)
    };

    let mut buf = [0u64; POSTING_BLOCK];
    let mut a_pos = 0usize;

    if driver.skip_count == 0 {
        stats.blocks_checked += 1;
        let n = resident.decode_into(driver.start as usize, driver.count as usize, &mut buf);
        for &sid in &buf[..n] {
            if let Some(al) = allowed {
                while a_pos < al.len() && al[a_pos] < sid {
                    a_pos += 1;
                }
                if a_pos >= al.len() {
                    break;
                }
                if al[a_pos] != sid {
                    continue;
                }
                a_pos += 1;
            }
            if accept_sid(
                sid,
                &mut remaining,
                &mut cur_blk,
                &mut cur_cands,
                &mut selected_ids,
                &mut selected_tokens,
                &mut stats,
            )? {
                break;
            }
        }
    } else {
        let skips = resident.skips_of(driver);
        let mut blk_idx = 0usize;
        'outer: while blk_idx < skips.len() {
            if let Some(al) = allowed {
                if a_pos >= al.len() {
                    break;
                }
                let target = al[a_pos];
                if skips[blk_idx].max < target {
                    let jump = skips[blk_idx..].partition_point(|b| b.max < target);
                    stats.blocks_skipped += jump;
                    blk_idx += jump;
                    if blk_idx >= skips.len() {
                        break;
                    }
                }
            }
            let block = &skips[blk_idx];
            stats.blocks_checked += 1;
            if skip_mode == BudgetSkipMode::PageMin && (block.min_len as usize) > remaining {
                stats.blocks_skipped += 1;
                if let Some(al) = allowed {
                    while a_pos < al.len() && al[a_pos] <= block.max {
                        a_pos += 1;
                    }
                }
                blk_idx += 1;
                continue;
            }
            let n = resident.decode_into(block.start as usize, block.count as usize, &mut buf);
            for &sid in &buf[..n] {
                if let Some(al) = allowed {
                    while a_pos < al.len() && al[a_pos] < sid {
                        a_pos += 1;
                    }
                    if a_pos >= al.len() {
                        break 'outer;
                    }
                    if al[a_pos] > block.max {
                        break;
                    }
                    if al[a_pos] != sid {
                        continue;
                    }
                    a_pos += 1;
                }
                if accept_sid(
                    sid,
                    &mut remaining,
                    &mut cur_blk,
                    &mut cur_cands,
                    &mut selected_ids,
                    &mut selected_tokens,
                    &mut stats,
                )? {
                    break 'outer;
                }
            }
            blk_idx += 1;
        }
    }

    if let Some(prev) = cur_blk {
        if !cur_cands.is_empty() && remaining >= stop_floor {
            flush_block(
                prev,
                &mut cur_cands,
                &mut remaining,
                &mut selected_ids,
                &mut selected_tokens,
                &mut stats,
            )?;
        }
    }

    stats.delivered_tokens = token_budget - remaining;
    stats.select_us = (t_total.elapsed().as_micros() as u64).saturating_sub(stats.decode_us);
    Ok((selected_ids, selected_tokens, stats))
}

/// Improvement 1: Scope- and Budget-Aware Cost-Model Query Planner.
/// Estimates physical work in O(min(|scope|, 32) + |q|) using zero-storage header metadata
/// and dispatches to the minimum-cost provably-equivalent exact operator.
pub fn deliver_tokens_planned_budgeted_scoped(
    bs: &Bitstream,
    query_token_ids: &[u32],
    token_budget: usize,
    allowed_ids: Option<&[u64]>,
    skip_mode: BudgetSkipMode,
    params: CostModelParams,
) -> Result<(Vec<u64>, Vec<Vec<u32>>, PlannedQueryStats), String> {
    let t_plan = std::time::Instant::now();
    let mut pstats = PlannedQueryStats::default();
    if query_token_ids.is_empty() || token_budget == 0 {
        pstats.chosen_plan = "ZeroHitFastReject".into();
        pstats.planner_overhead_us = t_plan.elapsed().as_micros() as u64;
        return Ok((Vec::new(), Vec::new(), pstats));
    }

    let total_segs = bs.segment_count() as usize;
    let total_blks = bs.blocks.len().max(1);
    // O(1) sampled average compressed block size (avoids O(num_blocks) scan on 100M archives)
    let sample_step = (total_blks / 32).max(1);
    let mut sample_bytes = 0u64;
    let mut sample_cnt = 0usize;
    let mut bi = 0usize;
    while bi < bs.blocks.len() && sample_cnt < 32 {
        sample_bytes += bs.blocks[bi].payload.len() as u64;
        sample_cnt += 1;
        bi += sample_step;
    }
    let avg_blk_bytes = if sample_cnt > 0 {
        (sample_bytes as f64) / (sample_cnt as f64)
    } else {
        4096.0
    };
    let total_comp_bytes: u64 = (avg_blk_bytes * (total_blks as f64)).round() as u64;
    let avg_blk_kib = avg_blk_bytes / 1024.0;
    let avg_seg_tok = ((bs.original_token_count() as f64) / (total_segs.max(1) as f64)).max(1.0);
    let budget_segs = ((token_budget as f64) / avg_seg_tok).max(1.0);

    // Normalize scope once if provided
    let owned_allowed: Vec<u64>;
    let sorted_allowed: Option<&[u64]> = match allowed_ids {
        None => None,
        Some(a) => {
            if a.is_empty() {
                pstats.chosen_plan = "ZeroHitFastReject".into();
                pstats.planner_overhead_us = t_plan.elapsed().as_micros() as u64;
                return Ok((Vec::new(), Vec::new(), pstats));
            }
            if a.windows(2).all(|w| w[0] < w[1]) {
                Some(a)
            } else {
                let mut v = a.to_vec();
                v.sort_unstable();
                v.dedup();
                owned_allowed = v;
                Some(&owned_allowed)
            }
        }
    };

    let scope_k = sorted_allowed.map(|a| a.len()).unwrap_or(total_segs);
    pstats.scope_segments = scope_k;

    // Non-searchable, index-less, or uncovered n-gram archive -> only ScopedBlockScan is available
    if !bs.has_search_index()
        || bs.header.archive_mode != format::ArchiveMode::Searchable as u8
        || bs.header.search_index.resident_exact.is_none()
        || !bs.can_cover_exact_token_query(query_token_ids)
    {
        pstats.chosen_plan = "ScopedBlockScan".into();
        pstats.planner_overhead_us = t_plan.elapsed().as_micros() as u64;
        let (ids, toks, st) = scan_blocks_scoped_tokens(bs, query_token_ids, token_budget, sorted_allowed)?;
        pstats.absorb_exec(&st);
        return Ok((ids, toks, pstats));
    }

    let resident = bs.header.search_index.resident_exact.as_ref().unwrap();
    let has_1g = bs.has_exact_unigrams();
    let has_c2 = bs.has_complete_exact_bigrams();
    let has_c3 = bs.has_complete_exact_trigrams();

    // 1. O(|q|) unigram existence & rarest-unigram DF probe (ONLY when 1-grams are complete!)
    let mut min_uni_df = usize::MAX;
    let mut min_uni_skips = 0usize;
    let mut min_uni_min_len = 0usize;
    if has_1g {
        for &tok in query_token_ids {
            let Some(lst) = resident.get(&[tok]) else {
                pstats.chosen_plan = "ZeroHitFastReject".into();
                pstats.planner_overhead_us = t_plan.elapsed().as_micros() as u64;
                return Ok((Vec::new(), Vec::new(), pstats));
            };
            let c = lst.count as usize;
            if c == 0 {
                pstats.chosen_plan = "ZeroHitFastReject".into();
                pstats.planner_overhead_us = t_plan.elapsed().as_micros() as u64;
                return Ok((Vec::new(), Vec::new(), pstats));
            }
            if c < min_uni_df {
                min_uni_df = c;
                min_uni_skips = lst.skip_count as usize;
                min_uni_min_len = resident.list_min_len(lst) as usize;
            }
        }
        pstats.min_unigram_df = min_uni_df;

        // Early budget reject if even the rarest unigram's shortest segment exceeds token_budget
        if (skip_mode == BudgetSkipMode::PageMin || skip_mode == BudgetSkipMode::ListMin)
            && token_budget < min_uni_min_len.max(query_token_ids.len())
        {
            pstats.chosen_plan = "ZeroHitFastReject".into();
            pstats.early_stopped = true;
            pstats.planner_overhead_us = t_plan.elapsed().as_micros() as u64;
            return Ok((Vec::new(), Vec::new(), pstats));
        }
    }

    let need_ver = needs_verification(bs, query_token_ids);
    pstats.needs_verification = need_ver;

    // 2. Exact direct-index / FPB driver metadata in O(|q|)
    let (driver_df, driver_skips, driver_n_lists) = if !need_ver {
        let Some(drv) = resident.get(query_token_ids) else {
            pstats.chosen_plan = "ZeroHitFastReject".into();
            pstats.planner_overhead_us = t_plan.elapsed().as_micros() as u64;
            return Ok((Vec::new(), Vec::new(), pstats));
        };
        if (skip_mode == BudgetSkipMode::PageMin || skip_mode == BudgetSkipMode::ListMin)
            && token_budget < (resident.list_min_len(drv) as usize).max(query_token_ids.len())
        {
            pstats.chosen_plan = "ZeroHitFastReject".into();
            pstats.early_stopped = true;
            pstats.planner_overhead_us = t_plan.elapsed().as_micros() as u64;
            return Ok((Vec::new(), Vec::new(), pstats));
        }
        (drv.count as usize, drv.skip_count as usize, 1usize)
    } else {
        // Inspect smallest indexed n-gram (3-gram, 2-gram, or 1-gram) in O(|q|) without allocating!
        let mut best_df = min_uni_df;
        let mut best_skips = min_uni_skips;
        let mut n_lists = usize::from(has_1g);
        if query_token_ids.len() >= 3 && (has_1g || has_c3 || has_c2) {
            for w in query_token_ids.windows(3) {
                if let Some(lst) = resident.get(w) {
                    n_lists += 1;
                    if (lst.count as usize) < best_df {
                        best_df = lst.count as usize;
                        best_skips = lst.skip_count as usize;
                    }
                } else if !has_1g && has_c3 {
                    pstats.chosen_plan = "ZeroHitFastReject".into();
                    pstats.planner_overhead_us = t_plan.elapsed().as_micros() as u64;
                    return Ok((Vec::new(), Vec::new(), pstats));
                }
            }
        }
        if query_token_ids.len() >= 2 {
            for w in query_token_ids.windows(2) {
                if let Some(lst) = resident.get(w) {
                    n_lists += 1;
                    if (lst.count as usize) < best_df {
                        best_df = lst.count as usize;
                        best_skips = lst.skip_count as usize;
                    }
                } else if !has_1g && !has_c3 && has_c2 {
                    pstats.chosen_plan = "ZeroHitFastReject".into();
                    pstats.planner_overhead_us = t_plan.elapsed().as_micros() as u64;
                    return Ok((Vec::new(), Vec::new(), pstats));
                }
            }
        }
        (best_df, best_skips, n_lists.max(1))
    };
    pstats.driver_df = driver_df;

    // 3. O(min(scope_k, 32 blocks)) touched-block & compressed-bytes estimator
    const BLK_PROBE_CAP: usize = 32;
    let (touched_blocks_est, scan_comp_bytes_est): (usize, u64) = match sorted_allowed {
        None => (total_blks, total_comp_bytes),
        Some(al) => {
            let mut distinct_blks = 0usize;
            let mut last_blk = u32::MAX;
            let mut comp_sum = 0u64;
            let mut examined = 0usize;
            for &sid in al {
                examined += 1;
                if let Some((_, bid)) = bs.seg_len_and_block(sid) {
                    if bid != last_blk {
                        last_blk = bid;
                        distinct_blks += 1;
                        comp_sum += block_compressed_bytes(bs, bid) as u64;
                        if distinct_blks >= BLK_PROBE_CAP {
                            break;
                        }
                    }
                }
            }
            if examined < al.len() && examined > 0 {
                // Linearly extrapolate touched blocks & bytes, capped at total archive blocks
                let scale = (al.len() as f64) / (examined as f64);
                let est_b = ((distinct_blks as f64) * scale).round() as usize;
                let est_b = est_b.min(total_blks);
                let est_bytes = (((comp_sum as f64) * scale).round() as u64).min(total_comp_bytes);
                (est_b, est_bytes)
            } else {
                (distinct_blks.max(1), comp_sum)
            }
        }
    };
    pstats.touched_blocks_est = touched_blocks_est;
    pstats.scan_comp_bytes_est = scan_comp_bytes_est;

    // 4. Analytical Physical Cost Evaluation (same µs units for all candidate plans)
    let scope_frac = (scope_k as f64) / (total_segs.max(1) as f64);
    let exp_driver_in_scope = (driver_df as f64) * scope_frac;
    let exp_uni_in_scope = (min_uni_df as f64) * scope_frac;

    // Expected fraction of touched blocks scanned before budget fills (conservative when sparse)
    let scan_fill_frac = if !need_ver && exp_driver_in_scope > budget_segs {
        (budget_segs / exp_driver_in_scope).clamp(0.15, 1.0)
    } else {
        1.0
    };
    let cost_scan = ((scan_comp_bytes_est as f64) / 1024.0) * params.us_per_comp_kib * scan_fill_frac
        + (scope_k as f64) * params.us_per_seg_verify * scan_fill_frac;

    // DirectExact or FPBMultiGranular cost (applying budget-fill early-stop symmetrically!)
    let idx_fill_frac = if !need_ver { scan_fill_frac } else { 1.0 };
    let fpb_skips_touched = (if sorted_allowed.is_some() {
        (driver_skips + 1).min(scope_k) as f64
    } else {
        (driver_skips + 1) as f64
    }) * idx_fill_frac;
    let fpb_ids_touched = (if sorted_allowed.is_some() {
        (driver_df as f64).min((scope_k as f64) * 128.0)
    } else {
        driver_df as f64
    }) * idx_fill_frac;
    let effective_lists = if need_ver {
        driver_n_lists.max(query_token_ids.len())
    } else {
        1
    };
    let fpb_posting_cost = params.index_setup_us
        + fpb_skips_touched * params.us_per_skip_probe * (1.0 + 0.15 * (effective_lists.saturating_sub(1) as f64))
        + fpb_ids_touched * params.us_per_posting_id;

    let fpb_exp_blks_decoded = if !need_ver {
        // Direct hit: ONLY decode true matching segments up to budget_segs!
        exp_driver_in_scope
            .min(budget_segs)
            .min(touched_blocks_est as f64)
    } else {
        // Verification needed: FPB multi-list intersection (all covering unigrams + bigrams/trigrams)
        // eliminates false-positive segments BEFORE Zstd block decompression!
        let intersect_shrink = if effective_lists >= 3 {
            0.25
        } else if effective_lists == 2 {
            0.45
        } else {
            1.0
        };
        (exp_driver_in_scope * intersect_shrink).min(touched_blocks_est as f64)
    };
    let cost_fpb = fpb_posting_cost + fpb_exp_blks_decoded * avg_blk_kib * params.us_per_comp_kib;

    // UnigramRarestAnchor cost (skips multi-list probing, but verifies all rarest-unigram candidates)
    let uni_skips_touched = if sorted_allowed.is_some() {
        (min_uni_skips + 1).min(scope_k) as f64
    } else {
        (min_uni_skips + 1) as f64
    };
    let uni_posting_cost = (params.index_setup_us * 0.5)
        + uni_skips_touched * params.us_per_skip_probe
        + (min_uni_df as f64).min((scope_k as f64) * 128.0) * params.us_per_posting_id;
    let uni_exp_blks_decoded = exp_uni_in_scope.min(touched_blocks_est as f64);
    let cost_uni = if has_1g && need_ver && query_token_ids.len() >= 2 {
        uni_posting_cost + uni_exp_blks_decoded * avg_blk_kib * params.us_per_comp_kib
    } else {
        f64::INFINITY
    };

    pstats.est_cost_scan = (cost_scan * 100.0).round() / 100.0;
    pstats.est_cost_fpb = (cost_fpb * 100.0).round() / 100.0;
    pstats.est_cost_unigram = if cost_uni.is_finite() {
        (cost_uni * 100.0).round() / 100.0
    } else {
        -1.0
    };

    // 5. Select minimum-cost physical operator
    let plan_name: &str = if cost_scan <= cost_fpb && cost_scan <= cost_uni {
        "ScopedBlockScan"
    } else if cost_uni < cost_fpb && min_uni_df <= driver_df && min_uni_df <= 2 {
        "UnigramRarestAnchor"
    } else if !need_ver {
        "DirectExact"
    } else {
        "FPBMultiGranular"
    };

    pstats.chosen_plan = plan_name.to_string();
    pstats.planner_overhead_us = t_plan.elapsed().as_micros() as u64;

    let (ids, toks, st) = match plan_name {
        "ScopedBlockScan" => {
            scan_blocks_scoped_tokens(bs, query_token_ids, token_budget, sorted_allowed)?
        }
        "UnigramRarestAnchor" => deliver_tokens_rarest_unigram_budgeted_scoped(
            bs,
            query_token_ids,
            token_budget,
            sorted_allowed,
            skip_mode,
        )?,
        _ => deliver_tokens_exact_tier_budgeted_scoped(
            bs,
            query_token_ids,
            token_budget,
            sorted_allowed,
            skip_mode,
        )?,
    };

    pstats.absorb_exec(&st);
    Ok((ids, toks, pstats))
}

// ============================================================================================
// Improvement 2: Token-Native Exact Budget Enforcement (Zero Re-Tokenization)
// ============================================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeBudgetMode {
    /// Whole-segment exact token budget: checks `dense_seg_len[sid] <= remaining` in O(1)
    /// BEFORE decompressing any Zstd block. Skips over-budget segments without decoding them.
    Atomic,
    /// Exact-token prefix truncation on boundary: accepts whole segments while `len <= remaining`,
    /// then slices the exact first `remaining` native tokens (`toks[..remaining]`) on the
    /// first over-budget segment, guaranteeing `total_tokens <= token_budget` with ZERO
    /// re-tokenization and ZERO mid-token splits.
    ExactTokenPrefix,
}

impl NativeBudgetMode {
    pub fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "atomic" => Ok(Self::Atomic),
            "exact_token_prefix" | "prefix" => Ok(Self::ExactTokenPrefix),
            other => Err(format!(
                "unsupported native budget mode '{}'; expected 'atomic' or 'exact_token_prefix'",
                other
            )),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct NativeBudgetStats {
    pub mode: String,
    pub token_budget: usize,
    pub requested_segments: usize,
    pub delivered_segments: usize,
    pub skipped_over_budget_segments: usize,
    pub truncated_last_segment: bool,
    pub exact_delivered_tokens: usize,
    pub blocks_decoded: u32,
    pub compressed_bytes_decoded: u64,
    pub retokenizations_performed: usize,
    pub elapsed_us: u64,
}

/// Improvement 2: Token-native exact-budget segment delivery directly from compressed token arrays.
/// Guarantees `stats.exact_delivered_tokens <= token_budget` with ZERO re-tokenization calls,
/// ZERO decompression of skipped over-budget segments (in `Atomic` mode), and exact token-boundary
/// truncation (in `ExactTokenPrefix` mode).
pub fn decode_segments_budgeted_exact(
    bs: &Bitstream,
    segment_ids: &[u64],
    token_budget: usize,
    mode: NativeBudgetMode,
) -> Result<(Vec<u64>, Vec<Vec<u32>>, NativeBudgetStats), String> {
    let t0 = std::time::Instant::now();
    let mut stats = NativeBudgetStats {
        mode: match mode {
            NativeBudgetMode::Atomic => "atomic".into(),
            NativeBudgetMode::ExactTokenPrefix => "exact_token_prefix".into(),
        },
        token_budget,
        requested_segments: segment_ids.len(),
        retokenizations_performed: 0,
        ..Default::default()
    };

    if segment_ids.is_empty() || token_budget == 0 {
        stats.elapsed_us = t0.elapsed().as_micros() as u64;
        return Ok((Vec::new(), Vec::new(), stats));
    }

    let mut remaining = token_budget;
    let mut plan_sids: Vec<(u64, Option<usize>)> = Vec::new(); // (sid, Some(prefix_len) if truncated)
    let mut unique_to_decode: Vec<u64> = Vec::new();

    for &sid in segment_ids {
        if remaining == 0 {
            stats.skipped_over_budget_segments += 1;
            continue;
        }
        let Some(slen_u32) = bs.seg_len(sid) else {
            return Err(format!("segment {} missing from directory", sid));
        };
        let slen = slen_u32 as usize;
        if slen <= remaining {
            plan_sids.push((sid, None));
            unique_to_decode.push(sid);
            remaining -= slen;
        } else {
            match mode {
                NativeBudgetMode::Atomic => {
                    stats.skipped_over_budget_segments += 1;
                }
                NativeBudgetMode::ExactTokenPrefix => {
                    plan_sids.push((sid, Some(remaining)));
                    unique_to_decode.push(sid);
                    stats.truncated_last_segment = true;
                    remaining = 0;
                    // Count remaining unconsumed requested segments as skipped
                    // (handled cleanly by loop continuing with remaining == 0)
                }
            }
        }
    }

    if plan_sids.is_empty() {
        stats.elapsed_us = t0.elapsed().as_micros() as u64;
        return Ok((Vec::new(), Vec::new(), stats));
    }

    // Deduplicate decode targets while preserving exact caller delivery order
    let mut dedup_sids = unique_to_decode.clone();
    dedup_sids.sort_unstable();
    dedup_sids.dedup();
    let (decoded_vec, comp_bytes, dec_blks) = decode_segments_tokens_with_stats(bs, &dedup_sids)?;
    let by_id: HashMap<u64, Vec<u32>> = dedup_sids.into_iter().zip(decoded_vec).collect();

    let mut out_ids = Vec::with_capacity(plan_sids.len());
    let mut out_toks = Vec::with_capacity(plan_sids.len());
    let mut delivered_tok = 0usize;

    for (sid, trunc_opt) in plan_sids {
        let full_toks = by_id
            .get(&sid)
            .ok_or_else(|| format!("decoded tokens missing for segment {}", sid))?;
        let slice = match trunc_opt {
            None => full_toks.clone(),
            Some(k) => full_toks[..k.min(full_toks.len())].to_vec(),
        };
        delivered_tok += slice.len();
        out_ids.push(sid);
        out_toks.push(slice);
    }

    debug_assert!(delivered_tok <= token_budget);
    stats.delivered_segments = out_ids.len();
    stats.exact_delivered_tokens = delivered_tok;
    stats.blocks_decoded = dec_blks;
    stats.compressed_bytes_decoded = comp_bytes;
    stats.elapsed_us = t0.elapsed().as_micros() as u64;
    Ok((out_ids, out_toks, stats))
}
