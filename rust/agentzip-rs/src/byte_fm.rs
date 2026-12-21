//! R5-P0-3: Exact Segment-Delimited Byte-Level UTF-8 FM-Index & Token-ID FM-Index.
//!
//! Implementation scope (explicitly bounded for fair reporting):
//!   - Linear-time SA-IS suffix array construction over `u32` alphabet (no external crates).
//!   - Uncompressed binary Wavelet Matrix (`512`-bit popcount rank blocks, `9` bits for UTF-8
//!     bytes + `SEP=256`, `ceil(log2(|V|+1))` bits for Token-ID + `SEP=u32::MAX`).
//!   - Uncompressed `u32` document array (`doc[row] = segment_index`) for O(1)/occ locate.
//!   - Segment-end separator row table (`seg_end_rows`) + exact per-segment lengths for
//!     self-contained LF-walk extraction (no suffix array retained at query time).
//!   - Strict segment boundaries enforced by `SEP` sentinel: matches can NEVER cross segment
//!     boundaries.
//!   - Separate 3-stage timing: Exact Match (`match_us`) -> Budgeted Selection (`select_us`)
//!     -> Verbatim Delivery (`deliver_us`), supporting both external Zstd-3 UTF-8 delivery and
//!     zero-external-payload LF-walk self-extraction.

use crate::p0_baselines::IndependentUtf8ZstdBloomStore;
use std::collections::HashMap;
use std::io::{Cursor, Read, Write};
use std::time::Instant;

const RANK_BLOCK_BITS: usize = 512;
const BYTE_SEP: u32 = 256;
const TOKEN_SEP: u32 = u32::MAX;

// ============================================================================
// Linear-time SA-IS Suffix Array Construction over &[u32]
// ============================================================================

/// Build the suffix array of `input` (length `n`, symbols strictly `< alphabet_size`),
/// ordering suffixes with an implicit smallest sentinel `$` at the end.
/// Complexity: O(n + alphabet_size) time and space.
pub fn build_suffix_array_sais(input: &[u32], alphabet_size: usize) -> Vec<u32> {
    let n = input.len();
    if n == 0 {
        return Vec::new();
    }
    if n == 1 {
        return vec![0];
    }
    // Shift all symbols by +1 and append unique smallest sentinel 0 at index n.
    let mut s = Vec::with_capacity(n + 1);
    for &v in input {
        s.push(v + 1);
    }
    s.push(0);
    let sa_full = sais_inner(&s, alphabet_size + 1);
    debug_assert_eq!(sa_full[0] as usize, n);
    sa_full[1..].to_vec()
}

fn induce_sort(
    s: &[u32],
    sa: &mut [u32],
    is_s: &[bool],
    bucket_sizes: &[usize],
    bkt_buf: &mut [usize],
) {
    let n = s.len();
    let k = bucket_sizes.len();
    // L-type pass: left to right, place into bucket heads.
    let mut sum = 0usize;
    for c in 0..k {
        bkt_buf[c] = sum;
        sum += bucket_sizes[c];
    }
    for i in 0..n {
        let idx = sa[i];
        if idx != u32::MAX && idx > 0 {
            let j = (idx - 1) as usize;
            if !is_s[j] {
                let c = s[j] as usize;
                let pos = bkt_buf[c];
                sa[pos] = j as u32;
                bkt_buf[c] = pos + 1;
            }
        }
    }
    // S-type pass: right to left, place into bucket tails.
    sum = 0;
    for c in 0..k {
        sum += bucket_sizes[c];
        bkt_buf[c] = sum;
    }
    for i in (0..n).rev() {
        let idx = sa[i];
        if idx != u32::MAX && idx > 0 {
            let j = (idx - 1) as usize;
            if is_s[j] {
                let c = s[j] as usize;
                let pos = bkt_buf[c] - 1;
                bkt_buf[c] = pos;
                sa[pos] = j as u32;
            }
        }
    }
}

fn sais_inner(s: &[u32], k: usize) -> Vec<u32> {
    let n = s.len();
    if n == 1 {
        return vec![0];
    }
    if n == 2 {
        return if s[0] < s[1] { vec![0, 1] } else { vec![1, 0] };
    }

    // 1. Classify S-type / L-type suffixes right-to-left.
    let mut is_s = vec![false; n];
    is_s[n - 1] = true;
    for i in (0..n - 1).rev() {
        is_s[i] = if s[i] < s[i + 1] {
            true
        } else if s[i] > s[i + 1] {
            false
        } else {
            is_s[i + 1]
        };
    }

    // 2. Bucket sizes.
    let mut bucket_sizes = vec![0usize; k];
    for &c in s {
        bucket_sizes[c as usize] += 1;
    }

    // 3. Collect LMS positions & place into S-bucket tails.
    let mut lms_positions: Vec<u32> = Vec::new();
    for i in 1..n {
        if is_s[i] && !is_s[i - 1] {
            lms_positions.push(i as u32);
        }
    }

    let mut sa = vec![u32::MAX; n];
    let mut bkt_buf = vec![0usize; k];
    let mut sum = 0usize;
    for c in 0..k {
        sum += bucket_sizes[c];
        bkt_buf[c] = sum;
    }
    for &pos in &lms_positions {
        let c = s[pos as usize] as usize;
        bkt_buf[c] -= 1;
        sa[bkt_buf[c]] = pos;
    }

    // 4. First induced sort to order all LMS substrings.
    induce_sort(s, &mut sa, &is_s, &bucket_sizes, &mut bkt_buf);

    // 5. Compact sorted LMS suffixes & assign names.
    let mut sorted_lms = Vec::with_capacity(lms_positions.len());
    for &p in &sa {
        let pu = p as usize;
        if pu > 0 && is_s[pu] && !is_s[pu - 1] {
            sorted_lms.push(p);
        }
    }

    let mut lms_names = vec![u32::MAX; n];
    let mut cur_name = 0u32;
    let mut prev_lms: Option<usize> = None;
    for &p in &sorted_lms {
        let pu = p as usize;
        if let Some(prev) = prev_lms {
            let mut diff = false;
            let mut d = 0usize;
            loop {
                if s[prev + d] != s[pu + d] || is_s[prev + d] != is_s[pu + d] {
                    diff = true;
                    break;
                }
                if d > 0 {
                    let prev_is_lms = prev + d > 0 && is_s[prev + d] && !is_s[prev + d - 1];
                    let cur_is_lms = pu + d > 0 && is_s[pu + d] && !is_s[pu + d - 1];
                    if prev_is_lms || cur_is_lms {
                        if prev_is_lms != cur_is_lms {
                            diff = true;
                        }
                        break;
                    }
                }
                d += 1;
                if prev + d >= n || pu + d >= n {
                    diff = true;
                    break;
                }
            }
            if diff {
                cur_name += 1;
            }
        }
        lms_names[pu] = cur_name;
        prev_lms = Some(pu);
    }

    let num_names = (cur_name as usize) + 1;
    let m = lms_positions.len();

    // 6. Order LMS suffixes (directly if all names unique, else recurse).
    let sa1: Vec<u32> = if num_names == m {
        let mut out = vec![0u32; m];
        for (i, &pos) in lms_positions.iter().enumerate() {
            out[lms_names[pos as usize] as usize] = i as u32;
        }
        out
    } else {
        let mut s1 = Vec::with_capacity(m);
        for &pos in &lms_positions {
            s1.push(lms_names[pos as usize]);
        }
        sais_inner(&s1, num_names)
    };

    // 7. Final induced sort placing sorted LMS suffixes at S-bucket tails in reverse order.
    sa.fill(u32::MAX);
    sum = 0;
    for c in 0..k {
        sum += bucket_sizes[c];
        bkt_buf[c] = sum;
    }
    for &idx1 in sa1.iter().rev() {
        let pos = lms_positions[idx1 as usize];
        let c = s[pos as usize] as usize;
        bkt_buf[c] -= 1;
        sa[bkt_buf[c]] = pos;
    }
    induce_sort(s, &mut sa, &is_s, &bucket_sizes, &mut bkt_buf);
    sa
}

// ============================================================================
// Wavelet Matrix with 512-bit Rank Blocks
// ============================================================================

#[derive(Clone)]
struct WmLevel {
    words: Vec<u64>,
    block_rank: Vec<u32>,
    zeros: usize,
}

#[derive(Clone)]
pub struct FmWaveletMatrix {
    levels: Vec<WmLevel>,
    bits: u32,
}

impl FmWaveletMatrix {
    fn build(seq: &[u32], bits: u32) -> Self {
        let mut levels = Vec::with_capacity(bits as usize);
        let mut cur: Vec<u32> = seq.to_vec();
        let n = cur.len();
        let nwords = n.div_ceil(64);
        let nblocks = n.div_ceil(RANK_BLOCK_BITS);

        for level in 0..bits as usize {
            let shift = bits as usize - 1 - level;
            let mut words = vec![0u64; nwords];
            let mut ones_cnt = 0usize;
            for (i, &v) in cur.iter().enumerate() {
                if ((v >> shift) & 1) == 1 {
                    words[i >> 6] |= 1u64 << (i & 63);
                    ones_cnt += 1;
                }
            }
            let zeros = n - ones_cnt;
            let mut block_rank = Vec::with_capacity(nblocks + 1);
            let mut acc = 0u32;
            block_rank.push(0);
            for b in 0..nblocks {
                let lo = b * (RANK_BLOCK_BITS / 64);
                let hi = ((b + 1) * (RANK_BLOCK_BITS / 64)).min(nwords);
                for &w in &words[lo..hi] {
                    acc += w.count_ones();
                }
                block_rank.push(acc);
            }
            if level + 1 < bits as usize {
                let mut next = vec![0u32; n];
                let mut z_i = 0usize;
                let mut o_i = zeros;
                for &v in &cur {
                    if ((v >> shift) & 1) == 0 {
                        next[z_i] = v;
                        z_i += 1;
                    } else {
                        next[o_i] = v;
                        o_i += 1;
                    }
                }
                cur = next;
            }
            levels.push(WmLevel {
                words,
                block_rank,
                zeros,
            });
        }
        Self { levels, bits }
    }

    #[inline]
    fn rank1(&self, level: usize, i: usize) -> usize {
        if i == 0 {
            return 0;
        }
        let lv = &self.levels[level];
        let block = i / RANK_BLOCK_BITS;
        let mut count = lv.block_rank[block] as usize;
        let mut w = block * (RANK_BLOCK_BITS / 64);
        let target_w = i >> 6;
        while w < target_w {
            count += lv.words[w].count_ones() as usize;
            w += 1;
        }
        let rem = i & 63;
        if rem > 0 {
            let mask = (1u64 << rem) - 1;
            count += (lv.words[w] & mask).count_ones() as usize;
        }
        count
    }

    /// Count occurrences of dense symbol `v` in `[0, i)`.
    #[inline]
    fn rank(&self, v: u32, i: usize) -> usize {
        let mut l = 0usize;
        let mut r = i;
        for level in 0..self.levels.len() {
            let shift = self.bits as usize - 1 - level;
            if ((v >> shift) & 1) == 0 {
                l -= self.rank1(level, l);
                r -= self.rank1(level, r);
            } else {
                let z = self.levels[level].zeros;
                l = z + self.rank1(level, l);
                r = z + self.rank1(level, r);
            }
            if l >= r {
                return 0;
            }
        }
        r - l
    }

    /// Access `(dense_symbol, rank(dense_symbol, pos))` in a single top-down traversal (for LF-walk).
    #[inline]
    fn access_and_rank(&self, mut pos: usize) -> (u32, usize) {
        let mut dense = 0u32;
        let mut lower = 0usize;
        for (level, lv) in self.levels.iter().enumerate() {
            let bit = ((lv.words[pos >> 6] >> (pos & 63)) & 1) as u32;
            let r_pos = self.rank1(level, pos);
            let r_low = self.rank1(level, lower);
            dense = (dense << 1) | bit;
            if bit == 0 {
                pos -= r_pos;
                lower -= r_low;
            } else {
                pos = lv.zeros + r_pos;
                lower = lv.zeros + r_low;
            }
        }
        (dense, pos - lower)
    }

    fn logical_bytes(&self) -> usize {
        self.levels
            .iter()
            .map(|lv| lv.words.len() * 8 + lv.block_rank.len() * 4 + 8)
            .sum()
    }
}

// ============================================================================
// Binary Serialization Helpers
// ============================================================================

fn write_u64(w: &mut impl Write, v: u64) -> std::io::Result<()> {
    w.write_all(&v.to_le_bytes())
}
fn write_u32_slice(w: &mut impl Write, s: &[u32]) -> std::io::Result<()> {
    write_u64(w, s.len() as u64)?;
    for &v in s {
        w.write_all(&v.to_le_bytes())?;
    }
    Ok(())
}
fn write_u64_slice(w: &mut impl Write, s: &[u64]) -> std::io::Result<()> {
    write_u64(w, s.len() as u64)?;
    for &v in s {
        w.write_all(&v.to_le_bytes())?;
    }
    Ok(())
}
fn read_u64(r: &mut impl Read) -> Result<u64, String> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b).map_err(|e| e.to_string())?;
    Ok(u64::from_le_bytes(b))
}
fn read_u32_vec(r: &mut impl Read) -> Result<Vec<u32>, String> {
    let n = read_u64(r)? as usize;
    let mut buf = vec![0u8; n * 4];
    r.read_exact(&mut buf).map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(n);
    for ch in buf.chunks_exact(4) {
        out.push(u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]));
    }
    Ok(out)
}
fn read_u64_vec(r: &mut impl Read) -> Result<Vec<u64>, String> {
    let n = read_u64(r)? as usize;
    let mut buf = vec![0u8; n * 8];
    r.read_exact(&mut buf).map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(n);
    for ch in buf.chunks_exact(8) {
        out.push(u64::from_le_bytes([
            ch[0], ch[1], ch[2], ch[3], ch[4], ch[5], ch[6], ch[7],
        ]));
    }
    Ok(out)
}

// ============================================================================
// 3-Stage Timing & Scope Filter
// ============================================================================

#[derive(Debug, Clone, Copy)]
pub enum FmScope<'a> {
    /// Entire archive (all segments).
    All,
    /// Only sorted segment IDs in `allowed` (e.g. same-task causal prefix).
    AllowedSorted(&'a [u64]),
    /// Full archive EXCEPT inclusive `[ex_lo, ex_hi]` (simulated cross-session excluding self+future).
    ExcludeRange(u64, u64),
}

#[derive(Debug, Clone, Default)]
pub struct FmThreeStageStats {
    pub occ_count: usize,
    pub matched_distinct_segs: usize,
    pub delivered_segs: usize,
    pub delivered_tokens: usize,
    pub delivered_bytes: usize,
    pub blocks_decoded: usize,
    pub compressed_bytes_decoded: u64,
    pub match_us: f64,
    pub select_us: f64,
    pub deliver_us: f64,
    pub total_us: f64,
}

/// Shared doc-interval -> sorted budgeted segment selection helper.
fn select_budgeted_from_interval(
    doc: &[u32],
    token_lens: &[u32],
    sp: usize,
    ep: usize,
    token_budget: usize,
    scope: FmScope<'_>,
) -> (Vec<u64>, usize, usize) {
    let n_segs = token_lens.len();
    if sp >= ep || token_budget == 0 || n_segs == 0 {
        return (Vec::new(), 0, 0);
    }

    let in_scope = |sid: u64| -> bool {
        match scope {
            FmScope::All => true,
            FmScope::ExcludeRange(lo, hi) => !(sid >= lo && sid <= hi),
            FmScope::AllowedSorted(sl) => sl.binary_search(&sid).is_ok(),
        }
    };

    // Fast path for scoped contiguous range (e.g. same-task causal prefix):
    let scope_range: Option<(u32, u32)> = match scope {
        FmScope::AllowedSorted(sl) if !sl.is_empty() => {
            let lo = sl[0] as u32;
            let hi = sl[sl.len() - 1] as u32;
            if (hi as usize - lo as usize + 1) == sl.len() {
                Some((lo, hi))
            } else {
                None
            }
        }
        _ => None,
    };

    let occ = ep - sp;
    let mut distinct_sids: Vec<u32> = Vec::new();
    if occ <= 256 {
        for &d in &doc[sp..ep] {
            let ok = if let Some((lo, hi)) = scope_range {
                d >= lo && d <= hi
            } else {
                in_scope(d as u64)
            };
            if ok {
                distinct_sids.push(d);
            }
        }
        distinct_sids.sort_unstable();
        distinct_sids.dedup();
    } else {
        // Dense bitset over all segments (~3.4 KiB for 27K segments -> L1 resident)
        let mut seen = vec![0u64; n_segs.div_ceil(64)];
        match scope {
            FmScope::All => {
                for &d in &doc[sp..ep] {
                    let du = d as usize;
                    seen[du >> 6] |= 1u64 << (du & 63);
                }
            }
            FmScope::ExcludeRange(lo, hi) => {
                let lo32 = lo as u32;
                let hi32 = hi as u32;
                for &d in &doc[sp..ep] {
                    if d < lo32 || d > hi32 {
                        let du = d as usize;
                        seen[du >> 6] |= 1u64 << (du & 63);
                    }
                }
            }
            FmScope::AllowedSorted(sl) => {
                if let Some((lo, hi)) = scope_range {
                    for &d in &doc[sp..ep] {
                        if d >= lo && d <= hi {
                            let du = d as usize;
                            seen[du >> 6] |= 1u64 << (du & 63);
                        }
                    }
                } else {
                    for &d in &doc[sp..ep] {
                        if sl.binary_search(&(d as u64)).is_ok() {
                            let du = d as usize;
                            seen[du >> 6] |= 1u64 << (du & 63);
                        }
                    }
                }
            }
        }
        for (wi, &word) in seen.iter().enumerate() {
            let mut w = word;
            while w != 0 {
                let b = w.trailing_zeros() as usize;
                distinct_sids.push((wi * 64 + b) as u32);
                w &= w - 1;
            }
        }
    }

    let matched_distinct = distinct_sids.len();
    let mut selected = Vec::new();
    let mut rem = token_budget;
    let mut deliv_toks = 0usize;
    for d in distinct_sids {
        let tl = token_lens[d as usize] as usize;
        if tl <= rem {
            selected.push(d as u64);
            rem -= tl;
            deliv_toks += tl;
            if rem == 0 {
                break;
            }
        }
    }
    (selected, matched_distinct, deliv_toks)
}

// ============================================================================
// Byte-Level UTF-8 FM-Index (Contract A)
// ============================================================================

pub struct ByteFmIndex {
    wm: FmWaveletMatrix,
    c_array: Vec<u32>,
    counts: Vec<u32>,
    /// Direct 257-entry lookup from byte/SEP (0..=256) -> dense symbol id (`u16::MAX` if absent).
    sym_to_dense: [u16; 257],
    /// Reverse dense -> raw symbol (`0..=256`).
    dense_to_sym: Vec<u16>,
    /// Document array: `doc[row]` = segment index in `0..num_segs`.
    doc: Vec<u32>,
    /// Unique separator SA row per segment (for LF-walk self-extraction).
    seg_end_rows: Vec<u32>,
    /// Exact UTF-8 byte length per segment (for LF-walk self-extraction).
    seg_byte_lens: Vec<u32>,
    /// Exact token length per segment (for identical whole-segment token budgeting).
    token_lens: Vec<u32>,
}

impl ByteFmIndex {
    pub fn build(segments_utf8: &[Vec<u8>], token_lens: Vec<u32>) -> Result<Self, String> {
        let m = segments_utf8.len();
        if m != token_lens.len() {
            return Err("ByteFmIndex: segments_utf8 and token_lens length mismatch".into());
        }
        let total_len: usize = segments_utf8.iter().map(|s| s.len() + 1).sum();
        if total_len >= (u32::MAX as usize) - 2 {
            return Err("ByteFmIndex: stream exceeds u32 capacity".into());
        }

        let mut stream: Vec<u32> = Vec::with_capacity(total_len);
        let mut seg_starts: Vec<usize> = Vec::with_capacity(m);
        let mut seg_byte_lens: Vec<u32> = Vec::with_capacity(m);
        let mut present = [false; 257];

        for seg in segments_utf8 {
            seg_starts.push(stream.len());
            seg_byte_lens.push(seg.len() as u32);
            for &b in seg {
                stream.push(b as u32);
                present[b as usize] = true;
            }
            stream.push(BYTE_SEP);
            present[BYTE_SEP as usize] = true;
        }

        let sa = build_suffix_array_sais(&stream, 257);

        let mut sym_to_dense = [u16::MAX; 257];
        let mut dense_to_sym: Vec<u16> = Vec::new();
        for sym in 0..257usize {
            if present[sym] {
                sym_to_dense[sym] = dense_to_sym.len() as u16;
                dense_to_sym.push(sym as u16);
            }
        }
        let sigma = dense_to_sym.len();
        let bits = (sigma as u32).next_power_of_two().trailing_zeros().max(1);

        let mut counts = vec![0u32; sigma];
        let mut bwt_dense: Vec<u32> = Vec::with_capacity(total_len);
        let mut doc: Vec<u32> = Vec::with_capacity(total_len);

        // Compute BWT + doc array in one pass
        for &p in &sa {
            let pu = p as usize;
            let prev_sym = if pu == 0 {
                stream[total_len - 1]
            } else {
                stream[pu - 1]
            };
            let d_sym = sym_to_dense[prev_sym as usize] as u32;
            counts[d_sym as usize] += 1;
            bwt_dense.push(d_sym);

            let seg_idx = match seg_starts.binary_search(&pu) {
                Ok(i) => i,
                Err(i) => i - 1,
            };
            doc.push(seg_idx as u32);
        }

        let mut c_array = Vec::with_capacity(sigma);
        let mut acc = 0u32;
        for &cnt in &counts {
            c_array.push(acc);
            acc += cnt;
        }

        let wm = FmWaveletMatrix::build(&bwt_dense, bits);
        drop(bwt_dense);
        drop(sa);
        drop(stream);

        // Build seg_end_rows from the SEP range in C/counts
        let sep_dense = sym_to_dense[BYTE_SEP as usize] as usize;
        let sep_start = c_array[sep_dense] as usize;
        let sep_cnt = counts[sep_dense] as usize;
        if sep_cnt != m {
            return Err(format!("ByteFmIndex: SEP count {} != num_segs {}", sep_cnt, m));
        }
        let mut seg_end_rows = vec![u32::MAX; m];
        for row in sep_start..sep_start + sep_cnt {
            let d = doc[row] as usize;
            seg_end_rows[d] = row as u32;
        }
        if seg_end_rows.contains(&u32::MAX) {
            return Err("ByteFmIndex: missing segment end row".into());
        }

        Ok(Self {
            wm,
            c_array,
            counts,
            sym_to_dense,
            dense_to_sym,
            doc,
            seg_end_rows,
            seg_byte_lens,
            token_lens,
        })
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        out.write_all(b"AZBFM001").map_err(|e| e.to_string())?;
        write_u64(&mut out, self.wm.bits as u64).map_err(|e| e.to_string())?;
        write_u64(&mut out, self.wm.levels.len() as u64).map_err(|e| e.to_string())?;
        for lv in &self.wm.levels {
            write_u64_slice(&mut out, &lv.words).map_err(|e| e.to_string())?;
            write_u32_slice(&mut out, &lv.block_rank).map_err(|e| e.to_string())?;
            write_u64(&mut out, lv.zeros as u64).map_err(|e| e.to_string())?;
        }
        write_u32_slice(&mut out, &self.c_array).map_err(|e| e.to_string())?;
        write_u32_slice(&mut out, &self.counts).map_err(|e| e.to_string())?;
        let d2s: Vec<u32> = self.dense_to_sym.iter().map(|&x| x as u32).collect();
        write_u32_slice(&mut out, &d2s).map_err(|e| e.to_string())?;
        write_u32_slice(&mut out, &self.doc).map_err(|e| e.to_string())?;
        write_u32_slice(&mut out, &self.seg_end_rows).map_err(|e| e.to_string())?;
        write_u32_slice(&mut out, &self.seg_byte_lens).map_err(|e| e.to_string())?;
        write_u32_slice(&mut out, &self.token_lens).map_err(|e| e.to_string())?;
        Ok(out)
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self, String> {
        let mut cur = Cursor::new(data);
        let mut magic = [0u8; 8];
        cur.read_exact(&mut magic).map_err(|e| e.to_string())?;
        if &magic != b"AZBFM001" {
            return Err("ByteFmIndex: magic mismatch".into());
        }
        let bits = read_u64(&mut cur)? as u32;
        let n_lv = read_u64(&mut cur)? as usize;
        let mut levels = Vec::with_capacity(n_lv);
        for _ in 0..n_lv {
            let words = read_u64_vec(&mut cur)?;
            let block_rank = read_u32_vec(&mut cur)?;
            let zeros = read_u64(&mut cur)? as usize;
            levels.push(WmLevel {
                words,
                block_rank,
                zeros,
            });
        }
        let c_array = read_u32_vec(&mut cur)?;
        let counts = read_u32_vec(&mut cur)?;
        let d2s_u32 = read_u32_vec(&mut cur)?;
        let mut sym_to_dense = [u16::MAX; 257];
        let mut dense_to_sym = Vec::with_capacity(d2s_u32.len());
        for (i, &sym) in d2s_u32.iter().enumerate() {
            if sym as usize >= 257 {
                return Err("ByteFmIndex: invalid symbol".into());
            }
            sym_to_dense[sym as usize] = i as u16;
            dense_to_sym.push(sym as u16);
        }
        let doc = read_u32_vec(&mut cur)?;
        let seg_end_rows = read_u32_vec(&mut cur)?;
        let seg_byte_lens = read_u32_vec(&mut cur)?;
        let token_lens = read_u32_vec(&mut cur)?;
        Ok(Self {
            wm: FmWaveletMatrix { levels, bits },
            c_array,
            counts,
            sym_to_dense,
            dense_to_sym,
            doc,
            seg_end_rows,
            seg_byte_lens,
            token_lens,
        })
    }

    pub fn logical_bytes(&self) -> usize {
        self.wm.logical_bytes()
            + self.c_array.len() * 4
            + self.counts.len() * 4
            + self.dense_to_sym.len() * 2
            + self.doc.len() * 4
            + self.seg_end_rows.len() * 4
            + self.seg_byte_lens.len() * 4
            + self.token_lens.len() * 4
    }

    /// Stage 1: Backward search over UTF-8 bytes; returns half-open SA interval `[sp, ep)`.
    #[inline]
    pub fn backward_search(&self, cue: &[u8]) -> Option<(usize, usize)> {
        if cue.is_empty() {
            return None;
        }
        let last_d = self.sym_to_dense[*cue.last().unwrap() as usize];
        if last_d == u16::MAX {
            return None;
        }
        let mut sp = self.c_array[last_d as usize] as usize;
        let mut ep = sp + self.counts[last_d as usize] as usize;
        for &b in cue[..cue.len() - 1].iter().rev() {
            let d = self.sym_to_dense[b as usize];
            if d == u16::MAX {
                return None;
            }
            let base = self.c_array[d as usize] as usize;
            sp = base + self.wm.rank(d as u32, sp);
            ep = base + self.wm.rank(d as u32, ep);
            if sp >= ep {
                return None;
            }
        }
        if sp < ep {
            Some((sp, ep))
        } else {
            None
        }
    }

    /// Self-extract exact UTF-8 bytes of segment `sid` via LF-walk from `seg_end_rows[sid]`.
    pub fn extract_segment_bytes(&self, sid: u64) -> Result<Vec<u8>, String> {
        let su = sid as usize;
        if su >= self.seg_end_rows.len() {
            return Err(format!("ByteFmIndex: sid {} out of range", sid));
        }
        let len = self.seg_byte_lens[su] as usize;
        let mut row = self.seg_end_rows[su] as usize;
        let mut out = vec![0u8; len];
        for pos in (0..len).rev() {
            let (dense, rank_at) = self.wm.access_and_rank(row);
            let sym = self.dense_to_sym[dense as usize];
            if sym as u32 == BYTE_SEP {
                return Err(format!("ByteFmIndex: LF-walk crossed SEP on sid {}", sid));
            }
            out[pos] = sym as u8;
            row = self.c_array[dense as usize] as usize + rank_at;
        }
        Ok(out)
    }

    /// Full 3-stage budgeted literal search + verbatim delivery (either Zstd-3 UTF-8 or LF self-extract).
    pub fn search_literal_budgeted_3stage(
        &self,
        cue: &[u8],
        token_budget: usize,
        scope: FmScope<'_>,
        zstd_payload: Option<&IndependentUtf8ZstdBloomStore>,
    ) -> Result<(Vec<u64>, Vec<Vec<u8>>, FmThreeStageStats), String> {
        let mut st = FmThreeStageStats::default();
        let t_total = Instant::now();

        // Stage 1: Exact Match (FM backward search)
        let t1 = Instant::now();
        let interval = self.backward_search(cue);
        st.match_us = t1.elapsed().as_secs_f64() * 1e6;

        let Some((sp, ep)) = interval else {
            st.total_us = t_total.elapsed().as_secs_f64() * 1e6;
            return Ok((Vec::new(), Vec::new(), st));
        };
        st.occ_count = ep - sp;

        // Stage 2: Budgeted Selection (doc enumeration + scope + ascending sid + token budget)
        let t2 = Instant::now();
        let (selected, matched_distinct, deliv_toks) =
            select_budgeted_from_interval(&self.doc, &self.token_lens, sp, ep, token_budget, scope);
        st.select_us = t2.elapsed().as_secs_f64() * 1e6;
        st.matched_distinct_segs = matched_distinct;
        st.delivered_segs = selected.len();
        st.delivered_tokens = deliv_toks;

        if selected.is_empty() {
            st.total_us = t_total.elapsed().as_secs_f64() * 1e6;
            return Ok((selected, Vec::new(), st));
        }

        // Stage 3: Verbatim Delivery
        let t3 = Instant::now();
        let texts = if let Some(store) = zstd_payload {
            let (txts, blks, cbytes) = store.deliver_by_sids(&selected)?;
            st.blocks_decoded = blks;
            st.compressed_bytes_decoded = cbytes;
            txts
        } else {
            let mut txts = Vec::with_capacity(selected.len());
            for &sid in &selected {
                txts.push(self.extract_segment_bytes(sid)?);
            }
            txts
        };
        st.deliver_us = t3.elapsed().as_secs_f64() * 1e6;
        st.delivered_bytes = texts.iter().map(|t| t.len()).sum();
        st.total_us = t_total.elapsed().as_secs_f64() * 1e6;
        Ok((selected, texts, st))
    }
}

// ============================================================================
// Token-ID FM-Index (Contract B)
// ============================================================================

pub struct TokenFmIndex {
    wm: FmWaveletMatrix,
    c_array: Vec<u32>,
    counts: Vec<u32>,
    symbols: Vec<u32>, // sorted distinct token_ids + TOKEN_SEP at the end
    doc: Vec<u32>,
    seg_end_rows: Vec<u32>,
    token_lens: Vec<u32>,
}

impl TokenFmIndex {
    pub fn build(segment_tokens: &[Vec<u32>]) -> Result<Self, String> {
        let m = segment_tokens.len();
        let total_len: usize = segment_tokens.iter().map(|s| s.len() + 1).sum();
        if total_len >= (u32::MAX as usize) - 2 {
            return Err("TokenFmIndex: stream exceeds u32 capacity".into());
        }

        // Collect distinct sorted symbols (dense remap so SA-IS alphabet is compact |V|+1!)
        let mut symbols: Vec<u32> = Vec::new();
        for seg in segment_tokens {
            symbols.extend_from_slice(seg);
        }
        symbols.push(TOKEN_SEP);
        symbols.sort_unstable();
        symbols.dedup();
        let sigma = symbols.len();
        let sym_map: HashMap<u32, u32> = symbols
            .iter()
            .enumerate()
            .map(|(i, &s)| (s, i as u32))
            .collect();
        let sep_dense = sym_map[&TOKEN_SEP];

        let mut dense_stream: Vec<u32> = Vec::with_capacity(total_len);
        let mut seg_starts: Vec<usize> = Vec::with_capacity(m);
        let mut token_lens: Vec<u32> = Vec::with_capacity(m);
        for seg in segment_tokens {
            seg_starts.push(dense_stream.len());
            token_lens.push(seg.len() as u32);
            for &t in seg {
                dense_stream.push(sym_map[&t]);
            }
            dense_stream.push(sep_dense);
        }

        let sa = build_suffix_array_sais(&dense_stream, sigma);
        let bits = (sigma as u32).next_power_of_two().trailing_zeros().max(1);

        let mut counts = vec![0u32; sigma];
        let mut bwt_dense: Vec<u32> = Vec::with_capacity(total_len);
        let mut doc: Vec<u32> = Vec::with_capacity(total_len);
        for &p in &sa {
            let pu = p as usize;
            let prev = if pu == 0 {
                dense_stream[total_len - 1]
            } else {
                dense_stream[pu - 1]
            };
            counts[prev as usize] += 1;
            bwt_dense.push(prev);

            let seg_idx = match seg_starts.binary_search(&pu) {
                Ok(i) => i,
                Err(i) => i - 1,
            };
            doc.push(seg_idx as u32);
        }

        let mut c_array = Vec::with_capacity(sigma);
        let mut acc = 0u32;
        for &cnt in &counts {
            c_array.push(acc);
            acc += cnt;
        }

        let wm = FmWaveletMatrix::build(&bwt_dense, bits);
        drop(bwt_dense);
        drop(sa);
        drop(dense_stream);

        let sep_start = c_array[sep_dense as usize] as usize;
        let sep_cnt = counts[sep_dense as usize] as usize;
        if sep_cnt != m {
            return Err(format!("TokenFmIndex: SEP count {} != num_segs {}", sep_cnt, m));
        }
        let mut seg_end_rows = vec![u32::MAX; m];
        for row in sep_start..sep_start + sep_cnt {
            let d = doc[row] as usize;
            seg_end_rows[d] = row as u32;
        }
        if seg_end_rows.contains(&u32::MAX) {
            return Err("TokenFmIndex: missing segment end row".into());
        }

        Ok(Self {
            wm,
            c_array,
            counts,
            symbols,
            doc,
            seg_end_rows,
            token_lens,
        })
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        out.write_all(b"AZTFM001").map_err(|e| e.to_string())?;
        write_u64(&mut out, self.wm.bits as u64).map_err(|e| e.to_string())?;
        write_u64(&mut out, self.wm.levels.len() as u64).map_err(|e| e.to_string())?;
        for lv in &self.wm.levels {
            write_u64_slice(&mut out, &lv.words).map_err(|e| e.to_string())?;
            write_u32_slice(&mut out, &lv.block_rank).map_err(|e| e.to_string())?;
            write_u64(&mut out, lv.zeros as u64).map_err(|e| e.to_string())?;
        }
        write_u32_slice(&mut out, &self.c_array).map_err(|e| e.to_string())?;
        write_u32_slice(&mut out, &self.counts).map_err(|e| e.to_string())?;
        write_u32_slice(&mut out, &self.symbols).map_err(|e| e.to_string())?;
        write_u32_slice(&mut out, &self.doc).map_err(|e| e.to_string())?;
        write_u32_slice(&mut out, &self.seg_end_rows).map_err(|e| e.to_string())?;
        write_u32_slice(&mut out, &self.token_lens).map_err(|e| e.to_string())?;
        Ok(out)
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self, String> {
        let mut cur = Cursor::new(data);
        let mut magic = [0u8; 8];
        cur.read_exact(&mut magic).map_err(|e| e.to_string())?;
        if &magic != b"AZTFM001" {
            return Err("TokenFmIndex: magic mismatch".into());
        }
        let bits = read_u64(&mut cur)? as u32;
        let n_lv = read_u64(&mut cur)? as usize;
        let mut levels = Vec::with_capacity(n_lv);
        for _ in 0..n_lv {
            let words = read_u64_vec(&mut cur)?;
            let block_rank = read_u32_vec(&mut cur)?;
            let zeros = read_u64(&mut cur)? as usize;
            levels.push(WmLevel {
                words,
                block_rank,
                zeros,
            });
        }
        let c_array = read_u32_vec(&mut cur)?;
        let counts = read_u32_vec(&mut cur)?;
        let symbols = read_u32_vec(&mut cur)?;
        let doc = read_u32_vec(&mut cur)?;
        let seg_end_rows = read_u32_vec(&mut cur)?;
        let token_lens = read_u32_vec(&mut cur)?;
        Ok(Self {
            wm: FmWaveletMatrix { levels, bits },
            c_array,
            counts,
            symbols,
            doc,
            seg_end_rows,
            token_lens,
        })
    }

    pub fn logical_bytes(&self) -> usize {
        self.wm.logical_bytes()
            + self.c_array.len() * 4
            + self.counts.len() * 4
            + self.symbols.len() * 4
            + self.doc.len() * 4
            + self.seg_end_rows.len() * 4
            + self.token_lens.len() * 4
    }

    #[inline]
    fn remap(&self, token: u32) -> Option<u32> {
        self.symbols.binary_search(&token).ok().map(|i| i as u32)
    }

    #[inline]
    pub fn backward_search(&self, query: &[u32]) -> Option<(usize, usize)> {
        let last = *query.last()?;
        let dense_last = self.remap(last)?;
        let mut sp = self.c_array[dense_last as usize] as usize;
        let mut ep = sp + self.counts[dense_last as usize] as usize;
        for &tok in query[..query.len() - 1].iter().rev() {
            let dense = self.remap(tok)?;
            let base = self.c_array[dense as usize] as usize;
            sp = base + self.wm.rank(dense, sp);
            ep = base + self.wm.rank(dense, ep);
            if sp >= ep {
                return None;
            }
        }
        if sp < ep {
            Some((sp, ep))
        } else {
            None
        }
    }

    pub fn extract_segment_tokens(&self, sid: u64) -> Result<Vec<u32>, String> {
        let su = sid as usize;
        if su >= self.seg_end_rows.len() {
            return Err(format!("TokenFmIndex: sid {} out of range", sid));
        }
        let len = self.token_lens[su] as usize;
        let mut row = self.seg_end_rows[su] as usize;
        let mut out = vec![0u32; len];
        for pos in (0..len).rev() {
            let (dense, rank_at) = self.wm.access_and_rank(row);
            let sym = self.symbols[dense as usize];
            if sym == TOKEN_SEP {
                return Err(format!("TokenFmIndex: LF-walk crossed SEP on sid {}", sid));
            }
            out[pos] = sym;
            row = self.c_array[dense as usize] as usize + rank_at;
        }
        Ok(out)
    }

    /// 3-stage budgeted Token-ID contiguous search + delivery:
    ///   - If `zstd_payload` is `Some`, delivers verbatim UTF-8 via external Zstd-3 UTF-8 store.
    ///   - Otherwise self-extracts exact `token_ids` via LF-walk (and optionally reconstructs UTF-8
    ///     if `id2bytes` + `residuals` are supplied).
    pub fn search_tokens_budgeted_3stage(
        &self,
        query: &[u32],
        token_budget: usize,
        scope: FmScope<'_>,
        zstd_payload: Option<&IndependentUtf8ZstdBloomStore>,
    ) -> Result<(Vec<u64>, Vec<Vec<u8>>, Vec<Vec<u32>>, FmThreeStageStats), String> {
        let mut st = FmThreeStageStats::default();
        let t_total = Instant::now();

        let t1 = Instant::now();
        let interval = self.backward_search(query);
        st.match_us = t1.elapsed().as_secs_f64() * 1e6;

        let Some((sp, ep)) = interval else {
            st.total_us = t_total.elapsed().as_secs_f64() * 1e6;
            return Ok((Vec::new(), Vec::new(), Vec::new(), st));
        };
        st.occ_count = ep - sp;

        let t2 = Instant::now();
        let (selected, matched_distinct, deliv_toks) =
            select_budgeted_from_interval(&self.doc, &self.token_lens, sp, ep, token_budget, scope);
        st.select_us = t2.elapsed().as_secs_f64() * 1e6;
        st.matched_distinct_segs = matched_distinct;
        st.delivered_segs = selected.len();
        st.delivered_tokens = deliv_toks;

        if selected.is_empty() {
            st.total_us = t_total.elapsed().as_secs_f64() * 1e6;
            return Ok((selected, Vec::new(), Vec::new(), st));
        }

        let t3 = Instant::now();
        let (texts, toks) = if let Some(store) = zstd_payload {
            let (txts, blks, cbytes) = store.deliver_by_sids(&selected)?;
            st.blocks_decoded = blks;
            st.compressed_bytes_decoded = cbytes;
            st.delivered_bytes = txts.iter().map(|t| t.len()).sum();
            (txts, Vec::new())
        } else {
            let mut tks = Vec::with_capacity(selected.len());
            for &sid in &selected {
                tks.push(self.extract_segment_tokens(sid)?);
            }
            (Vec::new(), tks)
        };
        st.deliver_us = t3.elapsed().as_secs_f64() * 1e6;
        st.total_us = t_total.elapsed().as_secs_f64() * 1e6;
        Ok((selected, texts, toks, st))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p0_baselines::RustContiguousPlaintextStore;

    fn naive_sa(s: &[u32]) -> Vec<u32> {
        let mut sa: Vec<u32> = (0..s.len() as u32).collect();
        sa.sort_by(|&a, &b| s[a as usize..].cmp(&s[b as usize..]));
        sa
    }

    #[test]
    fn test_sais_matches_naive_on_varied_alphabets() {
        let mut seed = 0x1234_5678_9abc_def0u64;
        for trial in 0..30 {
            let n = 5 + (trial * 17) % 120;
            let alpha = if trial % 3 == 0 {
                3
            } else if trial % 3 == 1 {
                16
            } else {
                257
            };
            let mut s = Vec::with_capacity(n);
            for _ in 0..n {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                s.push(((seed >> 32) as usize % alpha) as u32);
            }
            assert_eq!(build_suffix_array_sais(&s, alpha), naive_sa(&s));
        }
    }

    #[test]
    fn test_byte_fm_segment_boundary_and_self_extract() {
        let segs: Vec<Vec<u8>> = vec![
            b"hello world abc".to_vec(),
            b"def /models/v2 test".to_vec(),
            b"".to_vec(),
            "中文UTF8测试 /models/v3".as_bytes().to_vec(),
            b"abc".to_vec(),
        ];
        let lens = vec![4, 5, 0, 8, 1];
        let fm = ByteFmIndex::build(&segs, lens.clone()).unwrap();

        // Cross-segment substring "abcdef" MUST NOT match!
        let (ids, txts, st) = fm
            .search_literal_budgeted_3stage(b"abcdef", 100, FmScope::All, None)
            .unwrap();
        assert!(ids.is_empty());
        assert!(txts.is_empty());
        assert_eq!(st.occ_count, 0);

        // Sub-token boundary substring "model" MUST match segs 1 and 3 with exact bytes!
        let (ids, txts, _) = fm
            .search_literal_budgeted_3stage(b"model", 100, FmScope::All, None)
            .unwrap();
        assert_eq!(ids, vec![1, 3]);
        assert_eq!(txts[0], segs[1]);
        assert_eq!(txts[1], segs[3]);

        // Multibyte UTF-8 substring
        let (ids, txts, _) = fm
            .search_literal_budgeted_3stage("UTF8测试".as_bytes(), 100, FmScope::All, None)
            .unwrap();
        assert_eq!(ids, vec![3]);
        assert_eq!(txts[0], segs[3]);

        // Every segment roundtrips via LF-walk + serialization roundtrip
        let raw = fm.to_bytes().unwrap();
        let fm2 = ByteFmIndex::from_bytes(&raw).unwrap();
        for (i, s) in segs.iter().enumerate() {
            assert_eq!(fm2.extract_segment_bytes(i as u64).unwrap(), *s);
        }
    }

    #[test]
    fn test_byte_fm_parity_with_plaintext_budget_and_scope() {
        let segs: Vec<Vec<u8>> = vec![
            b"def compute_loss(x): return x + 1".to_vec(),
            b"def compute_metric(y): return y * 2".to_vec(),
            b"import os; x = compute_loss(3)".to_vec(),
            b"err: compute_loss failed on /models".to_vec(),
            b"ok compute_loss done".to_vec(),
        ];
        let lens = vec![10, 12, 8, 9, 5];
        let pt = RustContiguousPlaintextStore::new_with_lens(segs.clone(), None, lens.clone(), None)
            .unwrap();
        let zst = IndependentUtf8ZstdBloomStore::build(&segs, lens.clone(), 2, 100, 3, 0, 0, None)
            .unwrap();
        let fm = ByteFmIndex::build(&segs, lens).unwrap();

        for cue in [b"compute_loss".as_slice(), b"def ", b"model", b"absent", b"x"] {
            for bud in [6, 15, 25, 100] {
                let (ref_ids, ref_txts, _) = pt.search_literal_budgeted(cue, bud, None);
                let (ids_s, txts_s, _) = fm
                    .search_literal_budgeted_3stage(cue, bud, FmScope::All, None)
                    .unwrap();
                let (ids_z, txts_z, _) = fm
                    .search_literal_budgeted_3stage(cue, bud, FmScope::All, Some(&zst))
                    .unwrap();
                assert_eq!(ids_s, ref_ids);
                assert_eq!(txts_s, ref_txts);
                assert_eq!(ids_z, ref_ids);
                assert_eq!(txts_z, ref_txts);

                // Scoped causal prefix [0, 1, 2]
                let scope = [0u64, 1, 2];
                let (r_id, r_tx, _) = pt.search_literal_budgeted(cue, bud, Some(&scope));
                let (f_id, f_tx, _) = fm
                    .search_literal_budgeted_3stage(cue, bud, FmScope::AllowedSorted(&scope), Some(&zst))
                    .unwrap();
                assert_eq!(f_id, r_id);
                assert_eq!(f_tx, r_tx);

                // ExcludeRange [2, 3]
                let ex_scope = [0u64, 1, 4];
                let (e_id, e_tx, _) = pt.search_literal_budgeted(cue, bud, Some(&ex_scope));
                let (fe_id, fe_tx, _) = fm
                    .search_literal_budgeted_3stage(cue, bud, FmScope::ExcludeRange(2, 3), None)
                    .unwrap();
                assert_eq!(fe_id, e_id);
                assert_eq!(fe_tx, e_tx);
            }
        }
    }

    #[test]
    fn test_token_fm_boundary_budget_and_roundtrip() {
        let toks = vec![
            vec![10u32, 20, 30],
            vec![40, 50, 10, 20],
            vec![],
            vec![10, 20, 30, 40],
        ];
        let tfm = TokenFmIndex::build(&toks).unwrap();
        let raw = tfm.to_bytes().unwrap();
        let tfm2 = TokenFmIndex::from_bytes(&raw).unwrap();

        // Cross-segment [30, 40] MUST only match seg 3, NOT boundary between seg 0 and seg 1!
        let (ids, _, out_t, _) = tfm2
            .search_tokens_budgeted_3stage(&[30, 40], 100, FmScope::All, None)
            .unwrap();
        assert_eq!(ids, vec![3]);
        assert_eq!(out_t[0], toks[3]);

        // Budgeted [10, 20] with budget=6 -> seg 0 (len 3) fits, seg 1 (len 4) skipped, seg 3 (len 4) skipped
        let (ids, _, out_t, _) = tfm2
            .search_tokens_budgeted_3stage(&[10, 20], 6, FmScope::All, None)
            .unwrap();
        assert_eq!(ids, vec![0]);
        assert_eq!(out_t[0], toks[0]);

        for (i, t) in toks.iter().enumerate() {
            assert_eq!(tfm2.extract_segment_tokens(i as u64).unwrap(), *t);
        }
    }
}
