//! P0 Rust-Native Baselines & Precomputed Budget Catalogs (Milestone 1).
//!
//! Provides zero-Python-overhead, exact-parity native implementations for:
//!   - P0-1: `RustContiguousPlaintextStore` (0xFF / u32::MAX sentinel + boundary guard)
//!           and `RustSegmentedPlaintextStore`
//!   - P0-2: `PureBloomZstdArchive` (no SearchIndex, no 248K DAG vocab)
//!   - P0-5: `RustPlaintextBudgetCatalog` and `RustChunkedZstdBudgetStore` (g=64, T_cap=4096, Zstd-3)

use crate::byte_filter::{ByteFilterResult, MultiGranByteFilter, MultiGranByteFilterConfig};
use crate::decode;
use crate::format::Bitstream;
use crate::literal_search::{BlockTrigramFilter, LiteralIndex, LiteralSearchStats};
use crate::planner::{NativeBudgetMode, NativeBudgetStats};
use memchr::memmem;
use serde::Serialize;
use std::collections::HashMap;
use std::time::Instant;

#[derive(Debug, Clone, Default, Serialize)]
pub struct NativeBaselineStats {
    pub matched_segments: usize,
    pub delivered_tokens: usize,
    pub delivered_bytes: usize,
    pub segments_scanned: usize,
    pub segments_skipped_budget: usize,
    pub blocks_decoded: usize,
    pub compressed_bytes_decoded: u64,
    pub retokenizations_performed: usize,
    pub elapsed_us: u64,
}

#[inline]
fn contains_subseq_u32(haystack: &[u32], needle: &[u32]) -> bool {
    let nlen = needle.len();
    if nlen == 0 {
        return true;
    }
    if nlen > haystack.len() {
        return false;
    }
    let first = needle[0];
    if nlen == 1 {
        return haystack.contains(&first);
    }
    let rest = &needle[1..];
    let limit = haystack.len() - nlen;
    let mut i = 0usize;
    while i <= limit {
        if let Some(rel) = haystack[i..=limit].iter().position(|&x| x == first) {
            let idx = i + rel;
            if &haystack[idx + 1..idx + nlen] == rest {
                return true;
            }
            i = idx + 1;
        } else {
            break;
        }
    }
    false
}

fn normalize_sids(raw: &[u64]) -> Vec<u64> {
    let mut v = raw.to_vec();
    if !v.windows(2).all(|w| w[0] < w[1]) {
        v.sort_unstable();
        v.dedup();
    }
    v
}

/// Assemble a standard evidence packet from `(selected_ids, texts)`.
/// When `with_seg_header == true`, formats each entry as `[segment_id={sid}]\n` + bytes.
pub fn assemble_packet_bytes(
    ids: &[u64],
    texts: &[Vec<u8>],
    with_seg_header: bool,
    separator: &str,
) -> Vec<u8> {
    let sep = separator.as_bytes();
    let total_est: usize = texts.iter().map(|t| t.len() + 32).sum();
    let mut out = Vec::with_capacity(total_est);
    for (i, (&sid, txt)) in ids.iter().zip(texts.iter()).enumerate() {
        if i > 0 && !sep.is_empty() {
            out.extend_from_slice(sep);
        }
        if with_seg_header {
            out.extend_from_slice(format!("[segment_id={}]\n", sid).as_bytes());
        }
        out.extend_from_slice(txt);
    }
    out
}

/// Pure-Rust FIPS 180-4 SHA-256 hex digest (matches Python `hashlib.sha256().hexdigest()`).
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut hex = String::with_capacity(64);
    for word in h {
        hex.push_str(&format!("{:08x}", word));
    }
    hex
}

// ============================================================================
// P0-1: RustContiguousPlaintextStore & RustSegmentedPlaintextStore
// ============================================================================

/// Contiguous memory plaintext store with `0xFF` sentinel between UTF-8 segments
/// and `u32::MAX` sentinel between token segments.
pub struct RustContiguousPlaintextStore {
    data: Vec<u8>,
    offsets: Vec<(usize, usize)>,
    tokens: Vec<u32>,
    tok_offsets: Vec<(usize, usize)>,
    token_lens: Vec<u32>,
    agent_to_sids: HashMap<String, Vec<u64>>,
}

impl RustContiguousPlaintextStore {
    pub fn new(
        segments_utf8: Vec<Vec<u8>>,
        segment_tokens: Vec<Vec<u32>>,
        agent_ids: Option<Vec<String>>,
    ) -> Result<Self, String> {
        let token_lens: Vec<u32> = segment_tokens.iter().map(|t| t.len() as u32).collect();
        Self::new_with_lens(segments_utf8, Some(segment_tokens), token_lens, agent_ids)
    }

    pub fn new_with_lens(
        segments_utf8: Vec<Vec<u8>>,
        segment_tokens: Option<Vec<Vec<u32>>>,
        token_lens: Vec<u32>,
        agent_ids: Option<Vec<String>>,
    ) -> Result<Self, String> {
        let n = segments_utf8.len();
        if token_lens.len() != n {
            return Err(format!(
                "token_lens length {} != segments_utf8 length {}",
                token_lens.len(),
                n
            ));
        }
        if let Some(ref st) = segment_tokens {
            if st.len() != n {
                return Err(format!(
                    "segment_tokens length {} != segments_utf8 length {}",
                    st.len(),
                    n
                ));
            }
        }
        if let Some(ref ag) = agent_ids {
            if ag.len() != n {
                return Err(format!(
                    "agent_ids length {} != segments_utf8 length {}",
                    ag.len(),
                    n
                ));
            }
        }

        let total_bytes: usize = segments_utf8.iter().map(|s| s.len() + 1).sum();
        let mut data = Vec::with_capacity(total_bytes);
        let mut offsets = Vec::with_capacity(n);
        for (i, seg) in segments_utf8.iter().enumerate() {
            let start = data.len();
            data.extend_from_slice(seg);
            let end = data.len();
            offsets.push((start, end));
            if i + 1 < n {
                data.push(0xFF); // Invalid UTF-8 sentinel preventing cross-segment matches
            }
        }

        let mut tokens = Vec::new();
        let mut tok_offsets = Vec::new();
        if let Some(st) = segment_tokens {
            let total_toks: usize = st.iter().map(|s| s.len() + 1).sum();
            tokens.reserve(total_toks);
            tok_offsets.reserve(n);
            for (i, tvec) in st.iter().enumerate() {
                let start = tokens.len();
                tokens.extend_from_slice(tvec);
                let end = tokens.len();
                tok_offsets.push((start, end));
                if i + 1 < n {
                    tokens.push(u32::MAX);
                }
            }
        }

        let mut agent_to_sids: HashMap<String, Vec<u64>> = HashMap::new();
        if let Some(ag) = agent_ids {
            for (sid, name) in ag.into_iter().enumerate() {
                agent_to_sids.entry(name).or_default().push(sid as u64);
            }
        }

        Ok(Self {
            data,
            offsets,
            tokens,
            tok_offsets,
            token_lens,
            agent_to_sids,
        })
    }

    pub fn len(&self) -> usize {
        self.offsets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.offsets.is_empty()
    }

    pub fn data_bytes(&self) -> usize {
        self.data.len()
    }

    pub fn total_memory_bytes(&self) -> usize {
        self.data.len()
            + self.offsets.len() * std::mem::size_of::<(usize, usize)>()
            + self.tokens.len() * std::mem::size_of::<u32>()
            + self.tok_offsets.len() * std::mem::size_of::<(usize, usize)>()
            + self.token_lens.len() * std::mem::size_of::<u32>()
    }

    pub fn agent_segment_ids(&self, agent_id: &str) -> Vec<u64> {
        self.agent_to_sids.get(agent_id).cloned().unwrap_or_default()
    }

    pub fn search_literal_budgeted(
        &self,
        cue: &[u8],
        token_budget: usize,
        allowed_sids: Option<&[u64]>,
    ) -> (Vec<u64>, Vec<Vec<u8>>, NativeBaselineStats) {
        let t0 = Instant::now();
        let mut stats = NativeBaselineStats::default();
        let n = self.offsets.len();
        if cue.is_empty() || token_budget == 0 || n == 0 {
            stats.elapsed_us = t0.elapsed().as_micros() as u64;
            return (Vec::new(), Vec::new(), stats);
        }

        let finder = memmem::Finder::new(cue);
        let mut selected_ids = Vec::new();
        let mut delivered_texts = Vec::new();
        let mut rem = token_budget;

        if let Some(raw_sids) = allowed_sids {
            if raw_sids.is_empty() {
                stats.elapsed_us = t0.elapsed().as_micros() as u64;
                return (selected_ids, delivered_texts, stats);
            }
            let norm = normalize_sids(raw_sids);
            for &sid in &norm {
                if rem == 0 {
                    break;
                }
                let s = sid as usize;
                if s >= n {
                    continue;
                }
                let slen = self.token_lens[s] as usize;
                if slen > rem {
                    stats.segments_skipped_budget += 1;
                    continue;
                }
                stats.segments_scanned += 1;
                let (st, en) = self.offsets[s];
                let slice = &self.data[st..en];
                if finder.find(slice).is_some() {
                    selected_ids.push(sid);
                    delivered_texts.push(slice.to_vec());
                    stats.delivered_tokens += slen;
                    stats.delivered_bytes += slice.len();
                    rem -= slen;
                }
            }
        } else {
            let mut pos = 0usize;
            let mut cur_sid = 0usize;
            while pos < self.data.len() && rem > 0 && cur_sid < n {
                let Some(rel) = finder.find(&self.data[pos..]) else {
                    break;
                };
                let match_start = pos + rel;
                // Advance cur_sid to the segment whose end > match_start
                if self.offsets[cur_sid].1 <= match_start {
                    let jump = self.offsets[cur_sid..].partition_point(|&(_, end)| end <= match_start);
                    cur_sid += jump;
                    if cur_sid >= n {
                        break;
                    }
                }
                let (seg_start, seg_end) = self.offsets[cur_sid];
                // Explicit boundary guard: match must lie wholly inside [seg_start, seg_end]
                if match_start >= seg_start && match_start + cue.len() <= seg_end {
                    stats.segments_scanned += 1;
                    let slen = self.token_lens[cur_sid] as usize;
                    if slen <= rem {
                        selected_ids.push(cur_sid as u64);
                        let slice = &self.data[seg_start..seg_end];
                        delivered_texts.push(slice.to_vec());
                        stats.delivered_tokens += slen;
                        stats.delivered_bytes += slice.len();
                        rem -= slen;
                    } else {
                        stats.segments_skipped_budget += 1;
                    }
                }
                cur_sid += 1;
                pos = if cur_sid < n {
                    self.offsets[cur_sid].0
                } else {
                    self.data.len()
                };
            }
        }

        stats.matched_segments = selected_ids.len();
        stats.elapsed_us = t0.elapsed().as_micros() as u64;
        (selected_ids, delivered_texts, stats)
    }

    pub fn search_tokens_budgeted(
        &self,
        query_ids: &[u32],
        token_budget: usize,
        allowed_sids: Option<&[u64]>,
    ) -> (Vec<u64>, Vec<Vec<u32>>, NativeBaselineStats) {
        let t0 = Instant::now();
        let mut stats = NativeBaselineStats::default();
        let n = self.tok_offsets.len();
        if query_ids.is_empty() || token_budget == 0 || n == 0 {
            stats.elapsed_us = t0.elapsed().as_micros() as u64;
            return (Vec::new(), Vec::new(), stats);
        }

        let mut selected_ids = Vec::new();
        let mut delivered_toks = Vec::new();
        let mut rem = token_budget;

        if let Some(raw_sids) = allowed_sids {
            if raw_sids.is_empty() {
                stats.elapsed_us = t0.elapsed().as_micros() as u64;
                return (selected_ids, delivered_toks, stats);
            }
            let norm = normalize_sids(raw_sids);
            for &sid in &norm {
                if rem == 0 {
                    break;
                }
                let s = sid as usize;
                if s >= n {
                    continue;
                }
                let slen = self.token_lens[s] as usize;
                if slen > rem || slen < query_ids.len() {
                    stats.segments_skipped_budget += 1;
                    continue;
                }
                stats.segments_scanned += 1;
                let (st, en) = self.tok_offsets[s];
                let slice = &self.tokens[st..en];
                if contains_subseq_u32(slice, query_ids) {
                    selected_ids.push(sid);
                    delivered_toks.push(slice.to_vec());
                    stats.delivered_tokens += slen;
                    rem -= slen;
                }
            }
        } else {
            let qlen = query_ids.len();
            let first = query_ids[0];
            let rest = &query_ids[1..];
            let mut pos = 0usize;
            let mut cur_sid = 0usize;
            while pos + qlen <= self.tokens.len() && rem > 0 && cur_sid < n {
                let limit = self.tokens.len() - qlen;
                if pos > limit {
                    break;
                }
                let Some(rel) = self.tokens[pos..=limit].iter().position(|&x| x == first) else {
                    break;
                };
                let match_start = pos + rel;
                if qlen > 1 && &self.tokens[match_start + 1..match_start + qlen] != rest {
                    pos = match_start + 1;
                    continue;
                }
                if self.tok_offsets[cur_sid].1 <= match_start {
                    let jump =
                        self.tok_offsets[cur_sid..].partition_point(|&(_, end)| end <= match_start);
                    cur_sid += jump;
                    if cur_sid >= n {
                        break;
                    }
                }
                let (seg_start, seg_end) = self.tok_offsets[cur_sid];
                if match_start >= seg_start && match_start + qlen <= seg_end {
                    stats.segments_scanned += 1;
                    let slen = self.token_lens[cur_sid] as usize;
                    if slen <= rem {
                        selected_ids.push(cur_sid as u64);
                        delivered_toks.push(self.tokens[seg_start..seg_end].to_vec());
                        stats.delivered_tokens += slen;
                        rem -= slen;
                    } else {
                        stats.segments_skipped_budget += 1;
                    }
                    cur_sid += 1;
                    pos = if cur_sid < n {
                        self.tok_offsets[cur_sid].0
                    } else {
                        self.tokens.len()
                    };
                } else {
                    cur_sid += 1;
                    pos = if cur_sid < n {
                        self.tok_offsets[cur_sid].0
                    } else {
                        self.tokens.len()
                    };
                }
            }
        }

        stats.matched_segments = selected_ids.len();
        stats.elapsed_us = t0.elapsed().as_micros() as u64;
        (selected_ids, delivered_toks, stats)
    }
}

/// Segmented in-memory plaintext store (`Vec<Vec<u8>>`), stripping Python loop overhead
/// while preserving per-segment buffer layout.
pub struct RustSegmentedPlaintextStore {
    segments: Vec<Vec<u8>>,
    token_segments: Vec<Vec<u32>>,
    token_lens: Vec<u32>,
    agent_to_sids: HashMap<String, Vec<u64>>,
}

impl RustSegmentedPlaintextStore {
    pub fn new(
        segments_utf8: Vec<Vec<u8>>,
        segment_tokens: Vec<Vec<u32>>,
        agent_ids: Option<Vec<String>>,
    ) -> Result<Self, String> {
        let token_lens: Vec<u32> = segment_tokens.iter().map(|t| t.len() as u32).collect();
        Self::new_with_lens(segments_utf8, Some(segment_tokens), token_lens, agent_ids)
    }

    pub fn new_with_lens(
        segments_utf8: Vec<Vec<u8>>,
        segment_tokens: Option<Vec<Vec<u32>>>,
        token_lens: Vec<u32>,
        agent_ids: Option<Vec<String>>,
    ) -> Result<Self, String> {
        let n = segments_utf8.len();
        if token_lens.len() != n {
            return Err("token_lens length mismatch".into());
        }
        let tok_segs = segment_tokens.unwrap_or_default();
        if !tok_segs.is_empty() && tok_segs.len() != n {
            return Err("segment_tokens length mismatch".into());
        }
        let mut agent_to_sids: HashMap<String, Vec<u64>> = HashMap::new();
        if let Some(ag) = agent_ids {
            if ag.len() != n {
                return Err("agent_ids length mismatch".into());
            }
            for (sid, name) in ag.into_iter().enumerate() {
                agent_to_sids.entry(name).or_default().push(sid as u64);
            }
        }
        Ok(Self {
            segments: segments_utf8,
            token_segments: tok_segs,
            token_lens,
            agent_to_sids,
        })
    }

    pub fn len(&self) -> usize {
        self.segments.len()
    }

    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }

    pub fn total_memory_bytes(&self) -> usize {
        self.segments.iter().map(|v| v.len() + std::mem::size_of::<Vec<u8>>()).sum::<usize>()
            + self.token_segments.iter().map(|v| v.len() * std::mem::size_of::<u32>() + std::mem::size_of::<Vec<u32>>()).sum::<usize>()
            + self.token_lens.len() * std::mem::size_of::<u32>()
    }

    pub fn agent_segment_ids(&self, agent_id: &str) -> Vec<u64> {
        self.agent_to_sids.get(agent_id).cloned().unwrap_or_default()
    }

    pub fn search_literal_budgeted(
        &self,
        cue: &[u8],
        token_budget: usize,
        allowed_sids: Option<&[u64]>,
    ) -> (Vec<u64>, Vec<Vec<u8>>, NativeBaselineStats) {
        let t0 = Instant::now();
        let mut stats = NativeBaselineStats::default();
        let n = self.segments.len();
        if cue.is_empty() || token_budget == 0 || n == 0 {
            stats.elapsed_us = t0.elapsed().as_micros() as u64;
            return (Vec::new(), Vec::new(), stats);
        }

        let finder = memmem::Finder::new(cue);
        let mut selected_ids = Vec::new();
        let mut delivered_texts = Vec::new();
        let mut rem = token_budget;

        if let Some(raw_sids) = allowed_sids {
            if raw_sids.is_empty() {
                stats.elapsed_us = t0.elapsed().as_micros() as u64;
                return (selected_ids, delivered_texts, stats);
            }
            let norm = normalize_sids(raw_sids);
            for &sid in &norm {
                if rem == 0 {
                    break;
                }
                let s = sid as usize;
                if s >= n {
                    continue;
                }
                let slen = self.token_lens[s] as usize;
                if slen > rem {
                    stats.segments_skipped_budget += 1;
                    continue;
                }
                stats.segments_scanned += 1;
                let seg = &self.segments[s];
                if finder.find(seg).is_some() {
                    selected_ids.push(sid);
                    delivered_texts.push(seg.clone());
                    stats.delivered_tokens += slen;
                    stats.delivered_bytes += seg.len();
                    rem -= slen;
                }
            }
        } else {
            for s in 0..n {
                if rem == 0 {
                    break;
                }
                let slen = self.token_lens[s] as usize;
                if slen > rem {
                    stats.segments_skipped_budget += 1;
                    continue;
                }
                stats.segments_scanned += 1;
                let seg = &self.segments[s];
                if finder.find(seg).is_some() {
                    selected_ids.push(s as u64);
                    delivered_texts.push(seg.clone());
                    stats.delivered_tokens += slen;
                    stats.delivered_bytes += seg.len();
                    rem -= slen;
                }
            }
        }

        stats.matched_segments = selected_ids.len();
        stats.elapsed_us = t0.elapsed().as_micros() as u64;
        (selected_ids, delivered_texts, stats)
    }

    pub fn search_tokens_budgeted(
        &self,
        query_ids: &[u32],
        token_budget: usize,
        allowed_sids: Option<&[u64]>,
    ) -> (Vec<u64>, Vec<Vec<u32>>, NativeBaselineStats) {
        let t0 = Instant::now();
        let mut stats = NativeBaselineStats::default();
        let n = self.token_segments.len();
        if query_ids.is_empty() || token_budget == 0 || n == 0 {
            stats.elapsed_us = t0.elapsed().as_micros() as u64;
            return (Vec::new(), Vec::new(), stats);
        }

        let mut selected_ids = Vec::new();
        let mut delivered_toks = Vec::new();
        let mut rem = token_budget;

        if let Some(raw_sids) = allowed_sids {
            if raw_sids.is_empty() {
                stats.elapsed_us = t0.elapsed().as_micros() as u64;
                return (selected_ids, delivered_toks, stats);
            }
            let norm = normalize_sids(raw_sids);
            for &sid in &norm {
                if rem == 0 {
                    break;
                }
                let s = sid as usize;
                if s >= n {
                    continue;
                }
                let slen = self.token_lens[s] as usize;
                if slen > rem || slen < query_ids.len() {
                    stats.segments_skipped_budget += 1;
                    continue;
                }
                stats.segments_scanned += 1;
                let seg = &self.token_segments[s];
                if contains_subseq_u32(seg, query_ids) {
                    selected_ids.push(sid);
                    delivered_toks.push(seg.clone());
                    stats.delivered_tokens += slen;
                    rem -= slen;
                }
            }
        } else {
            for s in 0..n {
                if rem == 0 {
                    break;
                }
                let slen = self.token_lens[s] as usize;
                if slen > rem || slen < query_ids.len() {
                    stats.segments_skipped_budget += 1;
                    continue;
                }
                stats.segments_scanned += 1;
                let seg = &self.token_segments[s];
                if contains_subseq_u32(seg, query_ids) {
                    selected_ids.push(s as u64);
                    delivered_toks.push(seg.clone());
                    stats.delivered_tokens += slen;
                    rem -= slen;
                }
            }
        }

        stats.matched_segments = selected_ids.len();
        stats.elapsed_us = t0.elapsed().as_micros() as u64;
        (selected_ids, delivered_toks, stats)
    }
}

// ============================================================================
// P0-2: PureBloomZstdArchive (Zero SearchIndex, Zero 248K DAG)
// ============================================================================

/// Standalone lightweight view over a SearchIndex-free (`disable_search_index=true`)
/// or unigram-free archive. Never builds the 248K active-vocab DAG structures.
pub struct PureBloomZstdArchive {
    pub bs: Bitstream,
    pub li: LiteralIndex,
}

impl PureBloomZstdArchive {
    pub fn from_bytes(
        archive_bytes: &[u8],
        vocab_bytes: Vec<(u32, Vec<u8>)>,
        utf8_residuals: HashMap<u64, Vec<u8>>,
        bloom_filter_bytes: Option<&[u8]>,
    ) -> Result<Self, String> {
        let bs = Bitstream::from_bytes(archive_bytes)?;
        let mut li = LiteralIndex::new_bloom_only(&bs, vocab_bytes, utf8_residuals);
        if let Some(bf) = bloom_filter_bytes {
            li.load_block_trigram_filter(bf)?;
        }
        Ok(Self { bs, li })
    }

    pub fn search_literal_budgeted(
        &self,
        cue: &[u8],
        token_budget: usize,
        agent_scope: Option<&str>,
        allowed_sids: Option<&[u64]>,
    ) -> Result<(Vec<u64>, Vec<Vec<u8>>, LiteralSearchStats), String> {
        self.li.search_literal_planned_budgeted(
            &self.bs,
            cue,
            token_budget,
            agent_scope,
            allowed_sids,
            0.25,
            usize::MAX,
        )
    }

    pub fn search_tokens_budgeted(
        &self,
        query_token_ids: &[u32],
        token_budget: usize,
        allowed_sids: Option<&[u64]>,
    ) -> Result<(Vec<u64>, Vec<Vec<u32>>, decode::BudgetExactStats), String> {
        decode::scan_blocks_scoped_tokens(&self.bs, query_token_ids, token_budget, allowed_sids)
    }
}

// ============================================================================
// P0-5: RustPlaintextBudgetCatalog & RustChunkedZstdBudgetStore
// ============================================================================

/// Contiguous plaintext UTF-8 buffer + precomputed `token_lens` + offset catalog.
/// Performs zero-retokenization exact segment-budget slicing and packet assembly.
pub struct RustPlaintextBudgetCatalog {
    data: Vec<u8>,
    offsets: Vec<(usize, usize)>,
    token_lens: Vec<u32>,
}

impl RustPlaintextBudgetCatalog {
    pub fn new(segments_utf8: Vec<Vec<u8>>, token_lens: Vec<u32>) -> Result<Self, String> {
        if segments_utf8.len() != token_lens.len() {
            return Err("segments_utf8 and token_lens length mismatch".into());
        }
        let total_bytes: usize = segments_utf8.iter().map(|s| s.len()).sum();
        let mut data = Vec::with_capacity(total_bytes);
        let mut offsets = Vec::with_capacity(segments_utf8.len());
        for seg in segments_utf8 {
            let st = data.len();
            data.extend_from_slice(&seg);
            let en = data.len();
            offsets.push((st, en));
        }
        Ok(Self {
            data,
            offsets,
            token_lens,
        })
    }

    pub fn data_bytes(&self) -> usize {
        self.data.len()
    }

    pub fn catalog_bytes(&self) -> usize {
        self.offsets.len() * std::mem::size_of::<(usize, usize)>()
            + self.token_lens.len() * std::mem::size_of::<u32>()
    }

    pub fn deliver_budgeted(
        &self,
        req_sids: &[u64],
        token_budget: usize,
        mode: NativeBudgetMode,
    ) -> Result<(Vec<u64>, Vec<Vec<u8>>, NativeBudgetStats), String> {
        if mode != NativeBudgetMode::Atomic {
            return Err("RustPlaintextBudgetCatalog only supports 'atomic' mode (no token offsets)".into());
        }
        let t0 = Instant::now();
        let mut stats = NativeBudgetStats {
            mode: "atomic".into(),
            token_budget,
            requested_segments: req_sids.len(),
            retokenizations_performed: 0,
            ..Default::default()
        };
        if req_sids.is_empty() || token_budget == 0 {
            stats.elapsed_us = t0.elapsed().as_micros() as u64;
            return Ok((Vec::new(), Vec::new(), stats));
        }
        let n = self.offsets.len();
        let mut rem = token_budget;
        let mut out_ids = Vec::new();
        let mut out_texts = Vec::new();
        let mut delivered_toks = 0usize;
        for &sid in req_sids {
            let s = sid as usize;
            if s >= n {
                return Err(format!("segment {} out of range (n={})", sid, n));
            }
            if rem == 0 {
                stats.skipped_over_budget_segments += 1;
                continue;
            }
            let slen = self.token_lens[s] as usize;
            if slen <= rem {
                let (st, en) = self.offsets[s];
                out_ids.push(sid);
                out_texts.push(self.data[st..en].to_vec());
                rem -= slen;
                delivered_toks += slen;
            } else {
                stats.skipped_over_budget_segments += 1;
            }
        }
        stats.delivered_segments = out_ids.len();
        stats.exact_delivered_tokens = delivered_toks;
        stats.elapsed_us = t0.elapsed().as_micros() as u64;
        Ok((out_ids, out_texts, stats))
    }

    pub fn deliver_packet_budgeted(
        &self,
        req_sids: &[u64],
        token_budget: usize,
        mode: NativeBudgetMode,
        with_seg_header: bool,
        separator: &str,
    ) -> Result<(Vec<u64>, Vec<u8>, NativeBudgetStats), String> {
        let t0 = Instant::now();
        let (ids, texts, mut stats) = self.deliver_budgeted(req_sids, token_budget, mode)?;
        let packet = assemble_packet_bytes(&ids, &texts, with_seg_header, separator);
        stats.elapsed_us = t0.elapsed().as_micros() as u64;
        Ok((ids, packet, stats))
    }
}

/// Chunked Zstd-3 UTF-8 store (`g=64, T_cap=4096` partitioning) + precomputed `token_lens`
/// and segment-in-block offset catalog. Skips over-budget or unselected Zstd blocks BEFORE decompression.
pub struct RustChunkedZstdBudgetStore {
    blocks: Vec<Vec<u8>>,
    block_raw_sizes: Vec<usize>,
    seg_block: Vec<u32>,
    seg_in_blk: Vec<(u32, u32)>,
    token_lens: Vec<u32>,
}

impl RustChunkedZstdBudgetStore {
    pub fn build(
        segments_utf8: Vec<Vec<u8>>,
        token_lens: Vec<u32>,
        block_size: usize,
        max_block_tokens: usize,
        zstd_level: i32,
    ) -> Result<Self, String> {
        let n = segments_utf8.len();
        if n != token_lens.len() {
            return Err("segments_utf8 and token_lens length mismatch".into());
        }
        let max_segs = block_size.max(1);
        let mut ranges = Vec::new();
        let mut start = 0usize;
        while start < n {
            let mut end = start;
            let mut tok_sum = 0usize;
            while end < n && (end - start) < max_segs {
                let slen = token_lens[end] as usize;
                if max_block_tokens > 0 && end > start && tok_sum + slen > max_block_tokens {
                    break;
                }
                tok_sum += slen;
                end += 1;
            }
            ranges.push((start, end));
            start = end;
        }

        let mut cctx = zstd::bulk::Compressor::new(zstd_level)
            .map_err(|e| format!("zstd compressor init: {}", e))?;
        let mut blocks = Vec::with_capacity(ranges.len());
        let mut block_raw_sizes = Vec::with_capacity(ranges.len());
        let mut seg_block = vec![0u32; n];
        let mut seg_in_blk = vec![(0u32, 0u32); n];

        for (bid, &(s_start, s_end)) in ranges.iter().enumerate() {
            let raw_cap: usize = segments_utf8[s_start..s_end].iter().map(|s| s.len()).sum();
            let mut raw = Vec::with_capacity(raw_cap);
            for sid in s_start..s_end {
                let st = raw.len() as u32;
                raw.extend_from_slice(&segments_utf8[sid]);
                let en = raw.len() as u32;
                seg_block[sid] = bid as u32;
                seg_in_blk[sid] = (st, en);
            }
            let comp = cctx
                .compress(&raw)
                .map_err(|e| format!("zstd compress block {}: {}", bid, e))?;
            blocks.push(comp);
            block_raw_sizes.push(raw.len());
        }

        Ok(Self {
            blocks,
            block_raw_sizes,
            seg_block,
            seg_in_blk,
            token_lens,
        })
    }

    pub fn num_blocks(&self) -> usize {
        self.blocks.len()
    }

    pub fn total_compressed_bytes(&self) -> usize {
        self.blocks.iter().map(|b| b.len()).sum()
    }

    pub fn catalog_bytes(&self) -> usize {
        self.seg_block.len() * std::mem::size_of::<u32>()
            + self.seg_in_blk.len() * std::mem::size_of::<(u32, u32)>()
            + self.token_lens.len() * std::mem::size_of::<u32>()
            + self.block_raw_sizes.len() * std::mem::size_of::<usize>()
    }

    pub fn deliver_budgeted(
        &self,
        req_sids: &[u64],
        token_budget: usize,
        mode: NativeBudgetMode,
    ) -> Result<(Vec<u64>, Vec<Vec<u8>>, NativeBudgetStats), String> {
        if mode != NativeBudgetMode::Atomic {
            return Err("RustChunkedZstdBudgetStore only supports 'atomic' mode".into());
        }
        let t0 = Instant::now();
        let mut stats = NativeBudgetStats {
            mode: "atomic".into(),
            token_budget,
            requested_segments: req_sids.len(),
            retokenizations_performed: 0,
            ..Default::default()
        };
        if req_sids.is_empty() || token_budget == 0 {
            stats.elapsed_us = t0.elapsed().as_micros() as u64;
            return Ok((Vec::new(), Vec::new(), stats));
        }

        let n = self.token_lens.len();
        let mut rem = token_budget;
        let mut plan: Vec<u64> = Vec::new();
        let mut needed_blocks: Vec<u32> = Vec::new();
        let mut delivered_toks = 0usize;

        for &sid in req_sids {
            let s = sid as usize;
            if s >= n {
                return Err(format!("segment {} out of range (n={})", sid, n));
            }
            if rem == 0 {
                stats.skipped_over_budget_segments += 1;
                continue;
            }
            let slen = self.token_lens[s] as usize;
            if slen <= rem {
                plan.push(sid);
                needed_blocks.push(self.seg_block[s]);
                rem -= slen;
                delivered_toks += slen;
            } else {
                stats.skipped_over_budget_segments += 1;
            }
        }

        if plan.is_empty() {
            stats.elapsed_us = t0.elapsed().as_micros() as u64;
            return Ok((Vec::new(), Vec::new(), stats));
        }

        needed_blocks.sort_unstable();
        needed_blocks.dedup();
        let mut decoded_blocks: HashMap<u32, Vec<u8>> = HashMap::with_capacity(needed_blocks.len());
        let mut comp_bytes = 0u64;
        for bid in needed_blocks {
            let b_idx = bid as usize;
            let raw_cap = self.block_raw_sizes[b_idx].max(1);
            let comp = &self.blocks[b_idx];
            comp_bytes += comp.len() as u64;
            let raw = zstd::bulk::decompress(comp, raw_cap)
                .map_err(|e| format!("zstd decompress block {}: {}", bid, e))?;
            decoded_blocks.insert(bid, raw);
        }

        let mut out_texts = Vec::with_capacity(plan.len());
        for &sid in &plan {
            let s = sid as usize;
            let bid = self.seg_block[s];
            let (st, en) = self.seg_in_blk[s];
            let blk_raw = &decoded_blocks[&bid];
            out_texts.push(blk_raw[st as usize..en as usize].to_vec());
        }

        stats.delivered_segments = plan.len();
        stats.exact_delivered_tokens = delivered_toks;
        stats.blocks_decoded = decoded_blocks.len() as u32;
        stats.compressed_bytes_decoded = comp_bytes;
        stats.elapsed_us = t0.elapsed().as_micros() as u64;
        Ok((plan, out_texts, stats))
    }

    pub fn deliver_packet_budgeted(
        &self,
        req_sids: &[u64],
        token_budget: usize,
        mode: NativeBudgetMode,
        with_seg_header: bool,
        separator: &str,
    ) -> Result<(Vec<u64>, Vec<u8>, NativeBudgetStats), String> {
        let t0 = Instant::now();
        let (ids, texts, mut stats) = self.deliver_budgeted(req_sids, token_budget, mode)?;
        let packet = assemble_packet_bytes(&ids, &texts, with_seg_header, separator);
        stats.elapsed_us = t0.elapsed().as_micros() as u64;
        Ok((ids, packet, stats))
    }
}

/// Read Linux `/proc/self/status` `VmRSS` and `VmHWM` in MiB (returns `(0.0, 0.0)` on non-Linux).
pub fn read_linux_proc_mem_mib() -> (f64, f64) {
    let mut rss_kb = 0.0f64;
    let mut hwm_kb = 0.0f64;
    if let Ok(txt) = std::fs::read_to_string("/proc/self/status") {
        for line in txt.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                if let Some(tok) = rest.split_whitespace().next() {
                    rss_kb = tok.parse::<f64>().unwrap_or(0.0);
                }
            } else if let Some(rest) = line.strip_prefix("VmHWM:") {
                if let Some(tok) = rest.split_whitespace().next() {
                    hwm_kb = tok.parse::<f64>().unwrap_or(0.0);
                }
            }
        }
    }
    (rss_kb / 1024.0, hwm_kb / 1024.0)
}

/// R4 P0-2 / P0-6: Independent UTF-8 Chunked Zstd-3 + Optional Byte Filter Store.
/// Stores raw UTF-8 blocks compressed with Zstd-3 (`g=64, T_cap=4096`), precomputed `token_lens`,
/// and per-block byte filter (NO `id2bytes` vocab, NO `SearchIndex`).
pub struct IndependentUtf8ZstdBloomStore {
    blocks: Vec<Vec<u8>>,
    block_raw_sizes: Vec<usize>,
    block_seg_ranges: Vec<(usize, usize)>, // [start_sid, end_sid)
    block_min_len: Vec<u32>,
    seg_block: Vec<u32>,
    seg_in_blk: Vec<(u32, u32)>,
    token_lens: Vec<u32>,
    trigram_filter: Option<BlockTrigramFilter>,
    multi_gran_filter: Option<MultiGranByteFilter>,
}

impl IndependentUtf8ZstdBloomStore {
    pub fn build(
        segments_utf8: &[Vec<u8>],
        token_lens: Vec<u32>,
        block_size: usize,
        max_block_tokens: usize,
        zstd_level: i32,
        bloom_bits_per_block: usize,
        bloom_num_hashes: u8,
        mgbf_config: Option<MultiGranByteFilterConfig>,
    ) -> Result<Self, String> {
        let n = segments_utf8.len();
        if n != token_lens.len() {
            return Err("segments_utf8 and token_lens length mismatch".into());
        }
        let max_segs = block_size.max(1);
        let mut ranges = Vec::new();
        let mut start = 0usize;
        while start < n {
            let mut end = start;
            let mut tok_sum = 0usize;
            while end < n && (end - start) < max_segs {
                let slen = token_lens[end] as usize;
                if max_block_tokens > 0 && end > start && tok_sum + slen > max_block_tokens {
                    break;
                }
                tok_sum += slen;
                end += 1;
            }
            ranges.push((start, end));
            start = end;
        }

        let mut cctx = zstd::bulk::Compressor::new(zstd_level)
            .map_err(|e| format!("zstd compressor init: {}", e))?;
        let num_blocks = ranges.len();
        let mut blocks = Vec::with_capacity(num_blocks);
        let mut block_raw_sizes = Vec::with_capacity(num_blocks);
        let mut block_min_len = Vec::with_capacity(num_blocks);
        let mut seg_block = vec![0u32; n];
        let mut seg_in_blk = vec![(0u32, 0u32); n];
        let block_ids: Vec<u32> = (0..num_blocks as u32).collect();

        let mut trigram_filter = if mgbf_config.is_none() && bloom_bits_per_block > 0 {
            Some(BlockTrigramFilter::new_empty(
                &block_ids,
                bloom_bits_per_block,
                bloom_num_hashes.clamp(1, 2),
            )?)
        } else {
            None
        };
        let mut mgbf_block_texts: Vec<Vec<Vec<u8>>> = if mgbf_config.is_some() {
            Vec::with_capacity(num_blocks)
        } else {
            Vec::new()
        };

        for (bid, &(s_start, s_end)) in ranges.iter().enumerate() {
            let raw_cap: usize = segments_utf8[s_start..s_end].iter().map(|s| s.len()).sum();
            let mut raw = Vec::with_capacity(raw_cap);
            let mut min_l = u32::MAX;
            let mut b_texts = if mgbf_config.is_some() {
                Vec::with_capacity(s_end - s_start)
            } else {
                Vec::new()
            };
            for sid in s_start..s_end {
                let seg = &segments_utf8[sid];
                let st = raw.len() as u32;
                raw.extend_from_slice(seg);
                let en = raw.len() as u32;
                seg_block[sid] = bid as u32;
                seg_in_blk[sid] = (st, en);
                if token_lens[sid] < min_l {
                    min_l = token_lens[sid];
                }
                if let Some(ref mut tf) = trigram_filter {
                    tf.insert_bytes_public(bid, seg);
                }
                if mgbf_config.is_some() {
                    b_texts.push(seg.clone());
                }
            }
            if mgbf_config.is_some() {
                mgbf_block_texts.push(b_texts);
            }
            let comp = cctx
                .compress(&raw)
                .map_err(|e| format!("zstd compress block {}: {}", bid, e))?;
            blocks.push(comp);
            block_raw_sizes.push(raw.len());
            block_min_len.push(min_l);
        }

        let multi_gran_filter = if let Some(cfg) = mgbf_config {
            Some(MultiGranByteFilter::build_from_block_texts(
                cfg,
                &block_ids,
                &mgbf_block_texts,
            )?)
        } else {
            None
        };

        Ok(Self {
            blocks,
            block_raw_sizes,
            block_seg_ranges: ranges,
            block_min_len,
            seg_block,
            seg_in_blk,
            token_lens,
            trigram_filter,
            multi_gran_filter,
        })
    }

    pub fn load_precompressed(
        blocks: Vec<Vec<u8>>,
        block_raw_sizes: Vec<usize>,
        block_seg_ranges: Vec<(usize, usize)>,
        seg_block: Vec<u32>,
        seg_in_blk: Vec<(u32, u32)>,
        token_lens: Vec<u32>,
        trigram_filter_bytes: Option<&[u8]>,
        mgbf_bytes: Option<&[u8]>,
    ) -> Result<Self, String> {
        let mut block_min_len = Vec::with_capacity(block_seg_ranges.len());
        for &(st, en) in &block_seg_ranges {
            let mut ml = u32::MAX;
            for sid in st..en {
                if token_lens[sid] < ml {
                    ml = token_lens[sid];
                }
            }
            block_min_len.push(ml);
        }
        let trigram_filter = match trigram_filter_bytes {
            Some(b) => {
                let tf = BlockTrigramFilter::from_bytes(b)?;
                if tf.num_blocks != blocks.len() {
                    return Err(format!(
                        "BlockTrigramFilter block count mismatch: filter={} vs store={}",
                        tf.num_blocks,
                        blocks.len()
                    ));
                }
                Some(tf)
            }
            None => None,
        };
        let multi_gran_filter = match mgbf_bytes {
            Some(b) => {
                let mf = MultiGranByteFilter::from_bytes(b)?;
                if mf.num_blocks != blocks.len() {
                    return Err(format!(
                        "MultiGranByteFilter block count mismatch: filter={} vs store={}",
                        mf.num_blocks,
                        blocks.len()
                    ));
                }
                Some(mf)
            }
            None => None,
        };
        Ok(Self {
            blocks,
            block_raw_sizes,
            block_seg_ranges,
            block_min_len,
            seg_block,
            seg_in_blk,
            token_lens,
            trigram_filter,
            multi_gran_filter,
        })
    }

    pub fn num_blocks(&self) -> usize {
        self.blocks.len()
    }

    pub fn payload_compressed_bytes(&self) -> usize {
        self.blocks.iter().map(|b| b.len()).sum()
    }

    pub fn catalog_bytes(&self) -> usize {
        self.seg_block.len() * std::mem::size_of::<u32>()
            + self.seg_in_blk.len() * std::mem::size_of::<(u32, u32)>()
            + self.token_lens.len() * std::mem::size_of::<u32>()
            + self.block_raw_sizes.len() * std::mem::size_of::<usize>()
    }

    pub fn filter_raw_bytes(&self) -> usize {
        if let Some(ref m) = self.multi_gran_filter {
            m.stats().total_raw_bytes
        } else if let Some(ref t) = self.trigram_filter {
            t.raw_bytes_len()
        } else {
            0
        }
    }

    /// Direct block-cached UTF-8 extraction for an already-selected sorted list of segment IDs
    /// (used for Stage 3 verbatim delivery behind external indexes such as Byte-FM / Token-FM).
    pub fn deliver_by_sids(&self, sids: &[u64]) -> Result<(Vec<Vec<u8>>, usize, u64), String> {
        let mut texts = Vec::with_capacity(sids.len());
        let mut cached_blk: Option<(u32, Vec<u8>)> = None;
        let mut blocks_decoded = 0usize;
        let mut comp_bytes_decoded = 0u64;
        for &sid in sids {
            let su = sid as usize;
            if su >= self.seg_block.len() {
                return Err(format!("IndependentUtf8ZstdBloomStore: sid {} out of range", sid));
            }
            let bid = self.seg_block[su];
            if cached_blk.as_ref().map(|(b, _)| *b) != Some(bid) {
                let comp = &self.blocks[bid as usize];
                let raw = zstd::bulk::decompress(comp, self.block_raw_sizes[bid as usize].max(1))
                    .map_err(|e| format!("zstd decompress block {}: {}", bid, e))?;
                blocks_decoded += 1;
                comp_bytes_decoded += comp.len() as u64;
                cached_blk = Some((bid, raw));
            }
            let (_, ref raw) = cached_blk.as_ref().unwrap();
            let (st, en) = self.seg_in_blk[su];
            texts.push(raw[st as usize..en as usize].to_vec());
        }
        Ok((texts, blocks_decoded, comp_bytes_decoded))
    }

    pub fn search_literal_budgeted(
        &self,
        cue: &[u8],
        token_budget: usize,
        allowed_sids: Option<&[u64]>,
    ) -> Result<(Vec<u64>, Vec<Vec<u8>>, LiteralSearchStats), String> {
        let mut stats = LiteralSearchStats::default();
        if cue.is_empty() || token_budget == 0 || self.token_lens.is_empty() {
            stats.chosen_plan = "ZeroEmpty".into();
            stats.finalize_telemetry();
            return Ok((Vec::new(), Vec::new(), stats));
        }

        let owned_scope: Vec<u64>;
        let scope_slice: Option<&[u64]> = match allowed_sids {
            None => None,
            Some(s) => {
                if s.is_empty() {
                    stats.chosen_plan = "ZeroEmpty".into();
                    stats.finalize_telemetry();
                    return Ok((Vec::new(), Vec::new(), stats));
                }
                if s.windows(2).all(|w| w[0] < w[1]) {
                    Some(s)
                } else {
                    owned_scope = normalize_sids(s);
                    Some(&owned_scope)
                }
            }
        };
        stats.scope_segments = scope_slice.map(|s| s.len()).unwrap_or(self.token_lens.len());

        let finder = memmem::Finder::new(cue);
        let mut selected_ids = Vec::new();
        let mut delivered_texts = Vec::new();
        let mut rem = token_budget;

        // Resolve candidate block slots
        let num_blocks = self.blocks.len();
        if let Some(sc) = scope_slice {
            // Group scope into contiguous per-block runs
            let mut runs: Vec<(u32, usize, usize)> = Vec::new();
            let mut scope_slots: Vec<u32> = Vec::new();
            let mut idx = 0usize;
            while idx < sc.len() {
                let s0 = sc[idx] as usize;
                if s0 >= self.seg_block.len() {
                    idx += 1;
                    continue;
                }
                let bid = self.seg_block[s0];
                let mut end = idx + 1;
                while end < sc.len() {
                    let su = sc[end] as usize;
                    if su < self.seg_block.len() && self.seg_block[su] == bid {
                        end += 1;
                    } else {
                        break;
                    }
                }
                let any_fit = sc[idx..end]
                    .iter()
                    .any(|&sid| (self.token_lens[sid as usize] as usize) <= token_budget);
                if any_fit {
                    runs.push((bid, idx, end));
                    scope_slots.push(bid);
                }
                idx = end;
            }
            scope_slots.sort_unstable();
            scope_slots.dedup();
            if scope_slots.is_empty() {
                stats.chosen_plan = "ZeroBudgetReject".into();
                stats.finalize_telemetry();
                return Ok((selected_ids, delivered_texts, stats));
            }
            let mut mask = vec![1u8; num_blocks];
            if let Some(ref mgbf) = self.multi_gran_filter {
                match mgbf.filter_slots(cue, Some(&scope_slots)) {
                    ByteFilterResult::ZeroReject { reason } => {
                        stats.chosen_plan = reason.into();
                        stats.blocks_bloom_rejected = scope_slots.len();
                        stats.finalize_telemetry();
                        return Ok((selected_ids, delivered_texts, stats));
                    }
                    ByteFilterResult::Candidates { slots, .. } => {
                        mask.fill(0);
                        for &s in &slots {
                            mask[s as usize] = 1;
                        }
                        stats.blocks_bloom_rejected = scope_slots.len().saturating_sub(slots.len());
                        stats.bloom_surviving_blocks = slots.len();
                    }
                    ByteFilterResult::PassAll => {
                        stats.bloom_surviving_blocks = scope_slots.len();
                    }
                }
            } else if let Some(ref tf) = self.trigram_filter {
                let probes = tf.compile_probes(cue);
                if !probes.is_empty() {
                    mask.fill(0);
                    let mut surv = 0usize;
                    let mut rej = 0usize;
                    for &s in &scope_slots {
                        if tf.may_contain_slot(s as usize, &probes) {
                            mask[s as usize] = 1;
                            surv += 1;
                        } else {
                            rej += 1;
                        }
                    }
                    stats.blocks_bloom_rejected = rej;
                    stats.bloom_surviving_blocks = surv;
                    if surv == 0 {
                        stats.chosen_plan = "BloomZeroReject".into();
                        stats.finalize_telemetry();
                        return Ok((selected_ids, delivered_texts, stats));
                    }
                }
            }
            stats.chosen_plan = "IndependentUtf8ZstdBloom".into();
            for (bid, st_i, en_i) in runs {
                if rem == 0 {
                    break;
                }
                if mask[bid as usize] == 0 {
                    continue;
                }
                let any_fit = sc[st_i..en_i]
                    .iter()
                    .any(|&sid| (self.token_lens[sid as usize] as usize) <= rem);
                if !any_fit {
                    continue;
                }
                let comp = &self.blocks[bid as usize];
                let raw = zstd::bulk::decompress(comp, self.block_raw_sizes[bid as usize].max(1))
                    .map_err(|e| format!("zstd decompress block {}: {}", bid, e))?;
                stats.blocks_decoded += 1;
                stats.compressed_bytes_decoded += comp.len() as u64;
                let mut had_hit = false;
                for &sid in &sc[st_i..en_i] {
                    if rem == 0 {
                        break;
                    }
                    let su = sid as usize;
                    let slen = self.token_lens[su] as usize;
                    if slen > rem {
                        continue;
                    }
                    let (off_s, off_e) = self.seg_in_blk[su];
                    let txt = &raw[off_s as usize..off_e as usize];
                    stats.segments_verified += 1;
                    if finder.find(txt).is_some() {
                        had_hit = true;
                        selected_ids.push(sid);
                        delivered_texts.push(txt.to_vec());
                        stats.delivered_tokens += slen;
                        stats.delivered_bytes += txt.len();
                        rem -= slen;
                    }
                }
                if !had_hit {
                    stats.false_positive_blocks += 1;
                }
            }
        } else {
            let cand_blocks: Vec<u32> = if let Some(ref mgbf) = self.multi_gran_filter {
                match mgbf.filter_slots(cue, None) {
                    ByteFilterResult::ZeroReject { reason } => {
                        stats.chosen_plan = reason.into();
                        stats.blocks_bloom_rejected = num_blocks;
                        stats.finalize_telemetry();
                        return Ok((selected_ids, delivered_texts, stats));
                    }
                    ByteFilterResult::Candidates { slots, .. } => {
                        stats.blocks_bloom_rejected = num_blocks.saturating_sub(slots.len());
                        stats.bloom_surviving_blocks = slots.len();
                        slots
                    }
                    ByteFilterResult::PassAll => {
                        stats.bloom_surviving_blocks = num_blocks;
                        (0..num_blocks as u32).collect()
                    }
                }
            } else if let Some(ref tf) = self.trigram_filter {
                let probes = tf.compile_probes(cue);
                if probes.is_empty() {
                    stats.bloom_surviving_blocks = num_blocks;
                    (0..num_blocks as u32).collect()
                } else {
                    let mut v = Vec::new();
                    let mut rej = 0usize;
                    for b in 0..num_blocks {
                        if tf.may_contain_slot(b, &probes) {
                            v.push(b as u32);
                        } else {
                            rej += 1;
                        }
                    }
                    stats.blocks_bloom_rejected = rej;
                    stats.bloom_surviving_blocks = v.len();
                    if v.is_empty() {
                        stats.chosen_plan = "BloomZeroReject".into();
                        stats.finalize_telemetry();
                        return Ok((selected_ids, delivered_texts, stats));
                    }
                    v
                }
            } else {
                stats.bloom_surviving_blocks = num_blocks;
                (0..num_blocks as u32).collect()
            };

            stats.chosen_plan = "IndependentUtf8ZstdBloom".into();
            for bid in cand_blocks {
                if rem == 0 {
                    break;
                }
                let bi = bid as usize;
                if (self.block_min_len[bi] as usize) > rem {
                    continue;
                }
                let comp = &self.blocks[bi];
                let raw = zstd::bulk::decompress(comp, self.block_raw_sizes[bi].max(1))
                    .map_err(|e| format!("zstd decompress block {}: {}", bid, e))?;
                stats.blocks_decoded += 1;
                stats.compressed_bytes_decoded += comp.len() as u64;
                let (s_start, s_end) = self.block_seg_ranges[bi];
                let mut had_hit = false;
                for sid in s_start..s_end {
                    let slen = self.token_lens[sid] as usize;
                    if slen > rem {
                        continue;
                    }
                    let (off_s, off_e) = self.seg_in_blk[sid];
                    let txt = &raw[off_s as usize..off_e as usize];
                    stats.segments_verified += 1;
                    if finder.find(txt).is_some() {
                        had_hit = true;
                        selected_ids.push(sid as u64);
                        delivered_texts.push(txt.to_vec());
                        stats.delivered_tokens += slen;
                        stats.delivered_bytes += txt.len();
                        rem -= slen;
                        if rem == 0 {
                            break;
                        }
                    }
                }
                if !had_hit {
                    stats.false_positive_blocks += 1;
                }
            }
        }
        stats.matched_segments = selected_ids.len();
        stats.finalize_telemetry();
        Ok((selected_ids, delivered_texts, stats))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive_inspection_json;
    use crate::encode::{self, CodecConfig};
    use crate::format::Bitstream;
    use crate::literal_search::{LiteralCostParams, LiteralIndex};
    use crate::planner;
    use crate::segment::Segment;

    fn make_seg(id: u64, agent: &str, toks: Vec<u32>) -> Segment {
        Segment {
            segment_id: id,
            segment_type: "tool_result".to_string(),
            role: "tool".to_string(),
            agent_id: agent.to_string(),
            tool_name: Some("bash".to_string()),
            tokenizer_hash: "h".to_string(),
            timestamp: 1000 + id,
            token_ids: toks,
            dependency: Vec::new(),
        }
    }

    fn build_vocab_from_map(map: &[(u32, &[u8])]) -> Vec<(u32, Vec<u8>)> {
        map.iter().map(|&(t, b)| (t, b.to_vec())).collect()
    }

    #[test]
    fn sha256_hex_matches_known_fips_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn disable_search_index_zero_byte_search_region_and_inspection_accounting() {
        let vocab_spec: &[(u32, &[u8])] = &[
            (1, b"alpha "),
            (2, b"beta "),
            (3, b"gamma"),
            (4, b"err_"),
            (5, b"timeout"),
            (6, b"ok"),
        ];
        let vocab = build_vocab_from_map(vocab_spec);
        let texts = vec![
            b"alpha beta gamma".to_vec(),
            b"alpha err_timeout".to_vec(),
            b"beta ok".to_vec(),
            b"err_timeoutgamma".to_vec(),
        ];
        let toks = vec![
            vec![1, 2, 3],
            vec![1, 4, 5],
            vec![2, 6],
            vec![4, 5, 3],
        ];
        let segs: Vec<Segment> = toks
            .iter()
            .enumerate()
            .map(|(i, t)| make_seg(i as u64, if i % 2 == 0 { "a0" } else { "a1" }, t.clone()))
            .collect();
        let cfg = CodecConfig {
            block_size: 2,
            max_block_tokens: 4096,
            disable_search_index: true,
            enable_exact_tier: true,
            retain_legacy_search_index: false,
            ..Default::default()
        };
        let bytes = encode::encode_searchable(&segs, &cfg, ("tok", "h", 16)).expect("encode");
        let bs = Bitstream::from_bytes(&bytes).expect("parse");

        assert!(!bs.has_search_index());
        assert!(!bs.has_exact_unigrams());
        assert!(!bs.has_exact_bigrams());
        assert!(!bs.has_exact_trigrams());
        assert_eq!(
            bs.header.index_offset,
            bs.footer.segment_directory_offset as usize
        );

        let insp: serde_json::Value =
            serde_json::from_str(&archive_inspection_json(&bs)).expect("json");
        assert_eq!(insp["search_index_region_bytes"], 0);
        assert_eq!(insp["archive_accounting_residual_bytes"], 0);
        assert_eq!(insp["has_search_index"], false);
        assert_eq!(insp["exact_tier_enabled"], false);

        let mut li = LiteralIndex::new_bloom_only(&bs, vocab.clone(), HashMap::new());
        assert_eq!(li.active_vocab_size(), 0);
        let bf_bytes = li.build_block_trigram_filter(&bs, 512, 2).expect("bloom");
        assert!(bf_bytes > 0);
        let bf_raw = li.serialize_block_trigram_filter().unwrap();

        let pure = PureBloomZstdArchive::from_bytes(&bytes, vocab, HashMap::new(), Some(&bf_raw))
            .expect("pure bloom");
        assert_eq!(pure.li.active_vocab_size(), 0);

        let pt = RustContiguousPlaintextStore::new(texts, toks, None).expect("pt");
        for cue in [
            b"err_timeout".as_slice(),
            b"beta".as_slice(),
            b"ok".as_slice(),
            b"missing_xyz".as_slice(),
        ] {
            let (p_ids, p_txts, _) = pt.search_literal_budgeted(cue, 100, None);
            let (b_ids, b_txts, b_st) = pure
                .search_literal_budgeted(cue, 100, None, None)
                .expect("pure lit");
            assert_eq!(p_ids, b_ids);
            assert_eq!(p_txts, b_txts);
            if cue.len() >= 3 && cue == b"missing_xyz" {
                assert_eq!(b_st.chosen_plan, "BloomZeroReject");
            }
        }
        for tq in [vec![4u32, 5], vec![3u32], vec![1, 4, 5], vec![2, 3]] {
            let (p_ids, p_toks, _) = pt.search_tokens_budgeted(&tq, 100, None);
            let (b_ids, b_toks, _) = pure
                .search_tokens_budgeted(&tq, 100, None)
                .expect("pure tok");
            assert_eq!(p_ids, b_ids);
            assert_eq!(p_toks, b_toks);
        }
    }

    #[test]
    fn exact_unigram_min_df_zero_2g_bloom_all_lengths_and_parity() {
        let vocab = build_vocab_from_map(&[
            (1, b"fn "),
            (2, b"solve"),
            (3, b"_v2"),
            (4, b"()"),
            (5, b"err"),
        ]);
        let texts = vec![
            b"fn solve_v2()".to_vec(),
            b"errsolve_v2".to_vec(),
            b"fn err()".to_vec(),
            b"solve()".to_vec(),
        ];
        let toks = vec![
            vec![1, 2, 3, 4],
            vec![5, 2, 3],
            vec![1, 5, 4],
            vec![2, 4],
        ];
        let segs: Vec<Segment> = toks
            .iter()
            .enumerate()
            .map(|(i, t)| make_seg(i as u64, "ag", t.clone()))
            .collect();
        let cfg = CodecConfig {
            block_size: 2,
            enable_exact_tier: true,
            retain_legacy_search_index: false,
            exact_unigram_min_df: 0,
            exact_bigram_min_df: 1,
            exact_trigram_min_df: 0,
            ..Default::default()
        };
        let bytes = encode::encode_searchable(&segs, &cfg, ("tok", "h", 16)).expect("encode 2g");
        let bs = Bitstream::from_bytes(&bytes).expect("parse 2g");
        assert!(bs.has_search_index());
        assert!(!bs.has_exact_unigrams());
        assert!(bs.has_exact_bigrams());
        assert!(bs.has_complete_exact_bigrams());
        assert!(!bs.has_exact_trigrams());
        assert!(bs.header.search_index.resident_exact.is_none());

        let bs_res = Bitstream::from_bytes_with_resident_postings(&bytes, true).expect("resident");
        let pt = RustContiguousPlaintextStore::new(texts, toks, None).expect("pt");

        for q in [
            vec![1u32],          // len=1 -> fallback scan
            vec![5u32],          // len=1 -> fallback scan
            vec![99u32],         // len=1 miss
            vec![2u32, 3],       // len=2 hit
            vec![3u32, 1],       // len=2 miss
            vec![1u32, 2, 3],    // len=3 hit
            vec![1u32, 2, 3, 4], // len=4 hit
            vec![5u32, 2, 3, 4], // len=4 miss
        ] {
            for scope in [None, Some(vec![0u64, 1, 3])] {
                let (pt_ids, pt_toks, _) = pt.search_tokens_budgeted(&q, 10, scope.as_deref());
                let (pl_ids, pl_toks, _) = planner::deliver_tokens_planned_budgeted_scoped(
                    &bs_res,
                    &q,
                    10,
                    scope.as_deref(),
                    decode::BudgetSkipMode::PageMin,
                    planner::CostModelParams::default(),
                )
                .expect("planned");
                let (ex_ids, ex_toks, _) = decode::deliver_tokens_exact_tier_budgeted_scoped(
                    &bs_res,
                    &q,
                    10,
                    scope.as_deref(),
                    decode::BudgetSkipMode::PageMin,
                )
                .expect("exact scoped");
                let (ru_ids, ru_toks, _) = planner::deliver_tokens_rarest_unigram_budgeted_scoped(
                    &bs_res,
                    &q,
                    10,
                    scope.as_deref(),
                    decode::BudgetSkipMode::PageMin,
                )
                .expect("rarest");
                assert_eq!(pt_ids, pl_ids, "q={:?} scope={:?}", q, scope);
                assert_eq!(pt_toks, pl_toks);
                assert_eq!(pt_ids, ex_ids);
                assert_eq!(pt_toks, ex_toks);
                assert_eq!(pt_ids, ru_ids);
                assert_eq!(pt_toks, ru_toks);
            }
            let (pt_all, _, _) = pt.search_tokens_budgeted(&q, 1000, None);
            assert_eq!(
                pt_all,
                decode::search_tokens_exact_tier_selective(&bs_res, &q, usize::MAX).unwrap()
            );
            assert_eq!(
                pt_all,
                decode::search_tokens_adaptive_exact(&bs_res, &q, Default::default()).unwrap()
            );
        }

        // Literal path on 2g+Bloom must unconditionally skip DAG and return 100% parity
        let mut li = LiteralIndex::new(&bs_res, vocab, HashMap::new());
        assert_eq!(li.active_vocab_size(), 0);
        li.build_block_trigram_filter(&bs_res, 512, 2).unwrap();
        for cue in [b"fn".as_slice(), b"solve_v2".as_slice(), b"()".as_slice(), b"nope".as_slice()] {
            let (p_ids, p_txts, _) = pt.search_literal_budgeted(cue, 100, None);
            let (l_ids, l_txts, _) = li
                .search_literal_planned_budgeted(&bs_res, cue, 100, None, None, 0.25, 32)
                .unwrap();
            let (a_ids, a_txts, _) = li
                .search_literal_adaptive_budgeted(
                    &bs_res,
                    cue,
                    100,
                    None,
                    None,
                    0.25,
                    LiteralCostParams::default(),
                )
                .unwrap();
            assert_eq!(p_ids, l_ids);
            assert_eq!(p_txts, l_txts);
            assert_eq!(p_ids, a_ids);
            assert_eq!(p_txts, a_txts);
        }
    }

    #[test]
    fn exact_unigram_min_df_zero_3g_bloom_all_lengths_and_parity() {
        let toks = vec![
            vec![10u32, 20, 30, 40],
            vec![20u32, 30, 50],
            vec![10u32, 20],
            vec![60u32],
        ];
        let texts: Vec<Vec<u8>> = toks
            .iter()
            .map(|t| format!("{:?}", t).into_bytes())
            .collect();
        let segs: Vec<Segment> = toks
            .iter()
            .enumerate()
            .map(|(i, t)| make_seg(i as u64, "ag", t.clone()))
            .collect();
        let cfg = CodecConfig {
            block_size: 2,
            enable_exact_tier: true,
            retain_legacy_search_index: false,
            exact_unigram_min_df: 0,
            exact_bigram_min_df: 0,
            exact_trigram_min_df: 1,
            ..Default::default()
        };
        let bytes = encode::encode_searchable(&segs, &cfg, ("tok", "h", 100)).expect("encode 3g");
        let bs = Bitstream::from_bytes_with_resident_postings(&bytes, true).expect("resident 3g");
        assert!(!bs.has_exact_unigrams());
        assert!(!bs.has_exact_bigrams());
        assert!(bs.has_complete_exact_trigrams());

        let pt = RustContiguousPlaintextStore::new(texts, toks, None).expect("pt");
        for q in [
            vec![60u32],
            vec![10u32, 20],
            vec![20u32, 30],
            vec![10u32, 20, 30],
            vec![20u32, 30, 40],
            vec![10u32, 20, 30, 40],
            vec![10u32, 30, 40],
        ] {
            let (pt_ids, pt_toks, _) = pt.search_tokens_budgeted(&q, 100, None);
            let (pl_ids, pl_toks, _) = planner::deliver_tokens_planned_budgeted_scoped(
                &bs,
                &q,
                100,
                None,
                decode::BudgetSkipMode::PageMin,
                planner::CostModelParams::default(),
            )
            .unwrap();
            let (ex_ids, ex_toks, _) = decode::deliver_tokens_exact_tier_budgeted_scoped(
                &bs,
                &q,
                100,
                None,
                decode::BudgetSkipMode::PageMin,
            )
            .unwrap();
            assert_eq!(pt_ids, pl_ids, "q={:?}", q);
            assert_eq!(pt_toks, pl_toks);
            assert_eq!(pt_ids, ex_ids);
            assert_eq!(pt_toks, ex_toks);
        }
    }

    #[test]
    fn exact_unigram_min_df_gt1_never_treats_absent_unigram_as_df0() {
        let segs = vec![
            make_seg(0, "ag", vec![1, 2, 3]),
            make_seg(1, "ag", vec![1, 4]),
            make_seg(2, "ag", vec![1, 5]),
            make_seg(3, "ag", vec![99, 2]), // 99 has DF=1 < min_df=3
        ];
        let cfg = CodecConfig {
            block_size: 2,
            enable_exact_tier: true,
            retain_legacy_search_index: false,
            exact_unigram_min_df: 3,
            exact_bigram_min_df: 0,
            exact_trigram_min_df: 0,
            ..Default::default()
        };
        let bytes = encode::encode_searchable(&segs, &cfg, ("tok", "h", 128)).expect("encode");
        let bs = Bitstream::from_bytes_with_resident_postings(&bytes, true).expect("parse");
        assert!(!bs.has_exact_unigrams());

        let (ids1, _, _) = planner::deliver_tokens_planned_budgeted_scoped(
            &bs,
            &[99],
            100,
            None,
            decode::BudgetSkipMode::PageMin,
            Default::default(),
        )
        .unwrap();
        assert_eq!(ids1, vec![3]);
        let (ids2, _, _) = decode::deliver_tokens_exact_tier_budgeted_scoped(
            &bs,
            &[99, 2],
            100,
            None,
            decode::BudgetSkipMode::PageMin,
        )
        .unwrap();
        assert_eq!(ids2, vec![3]);
    }

    #[test]
    fn selective_2g_with_min_df_gt1_falls_back_safely() {
        let segs = vec![
            make_seg(0, "ag", vec![10, 20, 30]),
            make_seg(1, "ag", vec![40, 50]),
        ];
        let cfg = CodecConfig {
            block_size: 2,
            enable_exact_tier: true,
            retain_legacy_search_index: false,
            exact_unigram_min_df: 0,
            exact_bigram_min_df: 2,
            exact_trigram_min_df: 0,
            ..Default::default()
        };
        let bytes = encode::encode_searchable(&segs, &cfg, ("tok", "h", 64)).expect("encode");
        let bs = Bitstream::from_bytes_with_resident_postings(&bytes, true).expect("parse");
        assert!(bs.has_exact_bigrams());
        assert!(!bs.has_complete_exact_bigrams());
        let (ids, _, _) = planner::deliver_tokens_planned_budgeted_scoped(
            &bs,
            &[40, 50],
            100,
            None,
            decode::BudgetSkipMode::PageMin,
            Default::default(),
        )
        .unwrap();
        assert_eq!(ids, vec![1]);
    }

    #[test]
    fn contiguous_plaintext_cross_segment_0xff_boundary_guard() {
        let texts = vec![
            b"prefix_foo".to_vec(),
            b"bar_suffix".to_vec(),
            b"real_foobar_here".to_vec(),
        ];
        let toks = vec![vec![1, 2], vec![3, 4], vec![5, 6, 7]];
        let store = RustContiguousPlaintextStore::new(texts.clone(), toks, None).expect("store");

        // "foobar" must NOT match across seg 0 ("...foo") + 0xFF + seg 1 ("bar...")
        let (ids, txts, _) = store.search_literal_budgeted(b"foobar", 100, None);
        assert_eq!(ids, vec![2]);
        assert_eq!(txts, vec![b"real_foobar_here".to_vec()]);

        // Even with raw bytes containing 0xFF inside a cue, explicit offsets[sid].1 guard rejects cross-seg
        let (ids_ff, _, _) = store.search_literal_budgeted(b"foo\xffbar", 100, None);
        assert!(ids_ff.is_empty());

        // Token boundary u32::MAX guard: [2, 3] must NOT match across seg 0 [1,2] and seg 1 [3,4]
        let (t_ids, _, _) = store.search_tokens_budgeted(&[2, 3], 100, None);
        assert!(t_ids.is_empty());
    }

    #[test]
    fn contiguous_and_segmented_plaintext_scoped_and_budgeted_parity() {
        let texts = vec![
            b"hit_too_long_segment".to_vec(), // 6 tok
            b"hit_short".to_vec(),            // 2 tok
            b"no_match".to_vec(),             // 1 tok
            b"hit_fits".to_vec(),             // 3 tok
        ];
        let toks = vec![
            vec![1, 2, 3, 4, 5, 6],
            vec![1, 7],
            vec![8],
            vec![1, 9, 10],
        ];
        let ags = vec!["a0".into(), "a1".into(), "a0".into(), "a1".into()];
        let c_store =
            RustContiguousPlaintextStore::new(texts.clone(), toks.clone(), Some(ags.clone()))
                .expect("c");
        let s_store =
            RustSegmentedPlaintextStore::new(texts, toks, Some(ags)).expect("s");

        // Budget = 4: seg 0 (6 tok) skipped by budget, seg 1 (2 tok) accepted, seg 3 (3 tok > rem=2) skipped
        let (c_ids, c_txts, c_st) = c_store.search_literal_budgeted(b"hit", 4, None);
        let (s_ids, s_txts, s_st) = s_store.search_literal_budgeted(b"hit", 4, None);
        assert_eq!(c_ids, vec![1]);
        assert_eq!(c_ids, s_ids);
        assert_eq!(c_txts, s_txts);
        assert_eq!(c_st.segments_skipped_budget, 2);
        assert_eq!(s_st.segments_skipped_budget, 2);

        // Unsorted + duplicate scoped IDs
        let scope = vec![3u64, 0, 3, 1];
        let (sc_ids, sc_txts, sc_st) = c_store.search_literal_budgeted(b"hit", 5, Some(&scope));
        let (ss_ids, ss_txts, _) = s_store.search_literal_budgeted(b"hit", 5, Some(&scope));
        assert_eq!(sc_ids, vec![1, 3]);
        assert_eq!(sc_ids, ss_ids);
        assert_eq!(sc_txts, ss_txts);
        assert_eq!(sc_st.segments_scanned, 2); // seg 0 skipped before finder, seg 1 & 3 scanned
    }

    #[test]
    fn plaintext_budget_catalog_and_chunked_zstd_budget_store_atomic_parity() {
        let texts = vec![
            b"seg zero".to_vec(),             // 2 tok, blk 0
            b"seg one".to_vec(),              // 2 tok, blk 0
            b"seg two very big".to_vec(),     // 9 tok, blk 1 (over budget!)
            b"seg three also big".to_vec(),   // 9 tok, blk 1 (over budget!)
            b"seg four small".to_vec(),       // 3 tok, blk 2
        ];
        let lens = vec![2u32, 2, 9, 9, 3];
        let req = vec![0u64, 2, 3, 4];

        let pt_cat = RustPlaintextBudgetCatalog::new(texts.clone(), lens.clone()).expect("pt_cat");
        let z_store = RustChunkedZstdBudgetStore::build(texts.clone(), lens.clone(), 2, 4096, 3)
            .expect("z_store");
        assert_eq!(z_store.num_blocks(), 3);

        let (p_ids, p_txts, p_st) = pt_cat
            .deliver_budgeted(&req, 5, planner::NativeBudgetMode::Atomic)
            .expect("pt deliver");
        let (z_ids, z_txts, z_st) = z_store
            .deliver_budgeted(&req, 5, planner::NativeBudgetMode::Atomic)
            .expect("z deliver");
        assert_eq!(p_ids, vec![0, 4]);
        assert_eq!(p_ids, z_ids);
        assert_eq!(p_txts, z_txts);
        assert_eq!(p_st.exact_delivered_tokens, 5);
        assert_eq!(z_st.exact_delivered_tokens, 5);
        assert_eq!(z_st.retokenizations_performed, 0);
        // Block 1 (segs 2 & 3) MUST be skipped BEFORE decompression!
        assert_eq!(z_st.blocks_decoded, 2);
        assert_eq!(z_st.skipped_over_budget_segments, 2);

        // Compare SHA-256 packet parity with AgentZip-LS NativeBudget
        let (_, pt_pkt, _) = pt_cat
            .deliver_packet_budgeted(&req, 5, planner::NativeBudgetMode::Atomic, true, "\n\n---\n\n")
            .unwrap();
        let (_, z_pkt, _) = z_store
            .deliver_packet_budgeted(&req, 5, planner::NativeBudgetMode::Atomic, true, "\n\n---\n\n")
            .unwrap();
        assert_eq!(sha256_hex(&pt_pkt), sha256_hex(&z_pkt));
    }

    #[test]
    fn adaptive_literal_short_query_under_3_bytes_routes_to_dag_via_ceiling() {
        let vocab = build_vocab_from_map(&[(1, b"xy"), (2, b"ab"), (3, b"cd"), (4, b"ef")]);
        let mut segs = Vec::new();
        let mut texts = Vec::new();
        let mut toks = Vec::new();
        for i in 0..40u64 {
            let t = if i == 25 { vec![1, 2] } else { vec![3, 4] };
            let txt = if i == 25 {
                b"xyab".to_vec()
            } else {
                b"cdef".to_vec()
            };
            segs.push(make_seg(i, "ag", t.clone()));
            toks.push(t);
            texts.push(txt);
        }
        let cfg = CodecConfig {
            block_size: 1,
            enable_exact_tier: true,
            retain_legacy_search_index: false,
            ..Default::default()
        };
        let bytes = encode::encode_searchable(&segs, &cfg, ("tok", "h", 16)).expect("encode");
        let bs = Bitstream::from_bytes_with_resident_postings(&bytes, true).expect("parse");
        let mut li = LiteralIndex::new(&bs, vocab, HashMap::new());
        li.build_block_trigram_filter(&bs, 256, 1).unwrap();

        let pt = RustContiguousPlaintextStore::new(texts, toks, None).unwrap();
        let low_ceiling = LiteralCostParams {
            us_per_comp_kib: 50.0,
            dag_setup_base_us: 10.0,
            dag_setup_per_byte_us: 1.0,
            dag_setup_per_active_vocab_k_us: 0.0,
            ..Default::default()
        };

        // |q| = 2 < 3 -> zero Bloom probes -> ceiling short-circuits to ByteCoverDAG
        for cue in [b"xy".as_slice(), b"zz".as_slice()] {
            let (p_ids, p_txts, _) = pt.search_literal_budgeted(cue, 100, None);
            let (a_ids, a_txts, a_st) = li
                .search_literal_adaptive_budgeted(&bs, cue, 100, None, None, 0.25, low_ceiling)
                .unwrap();
            assert_eq!(p_ids, a_ids);
            assert_eq!(p_txts, a_txts);
            assert!(a_st.ceiling_short_circuited);
            assert!(a_st.route_taken.contains("ByteCoverDAG"));
        }
    }

    #[test]
    fn adaptive_literal_sparse_bloom_routes_direct_and_tracks_fp_blocks() {
        let vocab = build_vocab_from_map(&[(1, b"rare_needle"), (2, b"common_pad"), (3, b"other")]);
        let mut segs = Vec::new();
        let mut texts = Vec::new();
        let mut toks = Vec::new();
        for i in 0..20u64 {
            let t = if i == 7 { vec![1, 2] } else { vec![2, 3] };
            let txt = if i == 7 {
                b"rare_needlecommon_pad".to_vec()
            } else {
                b"common_padother".to_vec()
            };
            segs.push(make_seg(i, "ag", t.clone()));
            toks.push(t);
            texts.push(txt);
        }
        let cfg = CodecConfig {
            block_size: 2,
            enable_exact_tier: true,
            retain_legacy_search_index: false,
            ..Default::default()
        };
        let bytes = encode::encode_searchable(&segs, &cfg, ("tok", "h", 16)).expect("encode");
        let bs = Bitstream::from_bytes_with_resident_postings(&bytes, true).expect("parse");
        let mut li = LiteralIndex::new(&bs, vocab, HashMap::new());
        li.build_block_trigram_filter(&bs, 512, 2).unwrap();

        let (ids, txts, st) = li
            .search_literal_adaptive_budgeted(
                &bs,
                b"rare_needle",
                100,
                None,
                None,
                0.25,
                LiteralCostParams::default(),
            )
            .unwrap();
        assert_eq!(ids, vec![7]);
        assert_eq!(txts, vec![b"rare_needlecommon_pad".to_vec()]);
        assert_eq!(st.route_taken, "BloomDirectScan");
        assert!(st.rejected_blocks >= 8);
        assert_eq!(st.decompressed_blocks, st.surviving_blocks);
        assert_eq!(st.false_positive_blocks, 0);

        let (z_ids, _, z_st) = li
            .search_literal_adaptive_budgeted(
                &bs,
                b"nonexistent_xyz",
                100,
                None,
                None,
                0.25,
                LiteralCostParams::default(),
            )
            .unwrap();
        assert!(z_ids.is_empty());
        assert_eq!(z_st.route_taken, "BloomZeroReject");
        assert_eq!(z_st.decompressed_blocks, 0);
    }

    #[test]
    fn adaptive_literal_calibration_microprobe_zero_queries() {
        let raw = b"repeated log line for zstd calibration probe 1234567890\n".repeat(128);
        let comp = zstd::bulk::compress(&raw, 3).expect("compress");
        let payloads = vec![comp.as_slice(); 8];
        let params = LiteralCostParams::calibrate_from_zstd_probe(&payloads, raw.len() + 1024);
        assert!(params.us_per_comp_kib >= 1.0 && params.us_per_comp_kib <= 100.0);
    }

    #[test]
    fn literal_bloom_only_skips_dag_vocab_and_preserves_multibyte_residuals() {
        let vocab = build_vocab_from_map(&[(1, b"hello "), (2, b"world")]);
        let segs = vec![
            make_seg(0, "a0", vec![1, 2]),
            make_seg(1, "a0", vec![1, 2]), // residual segment with non-roundtrip UTF-8
        ];
        let cfg = CodecConfig {
            block_size: 1,
            disable_search_index: true,
            ..Default::default()
        };
        let bytes = encode::encode_searchable(&segs, &cfg, ("tok", "h", 16)).expect("encode");
        let bs = Bitstream::from_bytes(&bytes).expect("parse");
        let mut residuals = HashMap::new();
        residuals.insert(1u64, "你好世界-residual".as_bytes().to_vec());

        let mut li = LiteralIndex::new_bloom_only(&bs, vocab, residuals);
        assert_eq!(li.active_vocab_size(), 0);
        li.build_block_trigram_filter(&bs, 256, 1).unwrap();

        let (ids, txts, _) = li
            .search_literal_adaptive_budgeted(
                &bs,
                "你好世界".as_bytes(),
                100,
                None,
                None,
                0.25,
                LiteralCostParams::default(),
            )
            .unwrap();
        assert_eq!(ids, vec![1]);
        assert_eq!(txts, vec!["你好世界-residual".as_bytes().to_vec()]);
    }

    #[test]
    fn adaptive_literal_budget_filtering_of_blocks_before_cost() {
        let vocab = build_vocab_from_map(&[(1, b"k1"), (2, b"k2")]);
        let mut segs = Vec::new();
        for i in 0..30u64 {
            let t = if i == 15 {
                vec![1, 2] // 2 tokens <= budget 4
            } else {
                vec![2; 50] // 50 tokens > budget 4
            };
            segs.push(make_seg(i, "ag", t));
        }
        let cfg = CodecConfig {
            block_size: 1,
            enable_exact_tier: true,
            retain_legacy_search_index: false,
            ..Default::default()
        };
        let bytes = encode::encode_searchable(&segs, &cfg, ("tok", "h", 16)).expect("encode");
        let bs = Bitstream::from_bytes_with_resident_postings(&bytes, true).expect("parse");
        let mut li = LiteralIndex::new(&bs, vocab, HashMap::new());
        li.build_block_trigram_filter(&bs, 256, 1).unwrap();

        // |q| = 2 < 3 -> Bloom passes, but budget=4 filters out 29 of 30 blocks BEFORE cost!
        let (ids, txts, st) = li
            .search_literal_adaptive_budgeted(
                &bs,
                b"k1",
                4,
                None,
                None,
                0.25,
                LiteralCostParams::default(),
            )
            .unwrap();
        assert_eq!(ids, vec![15]);
        assert_eq!(txts, vec![b"k1k2".to_vec()]);
        assert_eq!(st.surviving_blocks, 1);
        assert!(!st.ceiling_short_circuited);
    }

    #[test]
    fn variants_union_cascade_profile_and_adaptive_respect_tier_flags() {
        let toks = vec![
            vec![10u32, 20, 30, 40],
            vec![20u32, 30, 50],
            vec![10u32, 20],
            vec![60u32, 70],
            vec![99u32], // DF=1 rare token for min_df>1 check
        ];
        let segs: Vec<Segment> = toks
            .iter()
            .enumerate()
            .map(|(i, t)| make_seg(i as u64, "ag", t.clone()))
            .collect();

        // 1. disable_search_index = true: exact-tier APIs reject without panic,
        // while planned & block-scan deliver 100% exact hits.
        let noidx_cfg = CodecConfig {
            block_size: 2,
            disable_search_index: true,
            ..Default::default()
        };
        let noidx_bytes =
            encode::encode_searchable(&segs, &noidx_cfg, ("tok", "h", 128)).expect("encode noidx");
        let noidx_bs = Bitstream::from_bytes(&noidx_bytes).expect("parse noidx");
        assert!(decode::search_tokens_variants_union(&noidx_bs, &[vec![60]]).is_err());
        assert!(decode::search_tokens_variants_cascade(&noidx_bs, &[vec![vec![60]]], 1).is_err());
        assert!(decode::search_tokens_exact_tier_profile(&noidx_bs, &[60]).is_err());
        assert!(decode::search_tokens_adaptive_exact(&noidx_bs, &[60], Default::default()).is_err());
        let (pl_noidx, _, _) = planner::deliver_tokens_planned_budgeted_scoped(
            &noidx_bs,
            &[99],
            100,
            None,
            decode::BudgetSkipMode::PageMin,
            Default::default(),
        )
        .unwrap();
        assert_eq!(pl_noidx, vec![4]);

        // Helper to verify all 4 functions on a given exact-tier config
        let check_all = |cfg: CodecConfig, label: &str| {
            let bytes = encode::encode_searchable(&segs, &cfg, ("tok", "h", 128)).expect(label);
            let bs = Bitstream::from_bytes_with_resident_postings(&bytes, true).expect(label);

            let permissive_sel = decode::AdaptiveExactConfig {
                min_query_len: 1,
                min_first_bigram_df: 0,
                max_full_candidate_segment_ratio: 1.0,
                selective_max_anchors: 1,
            };

            // Single queries across len 1, 2, 3, 4 + rare DF=1
            for (q, expected) in [
                (vec![60u32], vec![3u64]),
                (vec![99u32], vec![4u64]),
                (vec![10u32, 20], vec![0u64, 2]),
                (vec![10u32, 20, 30], vec![0u64]),
                (vec![10u32, 20, 30, 40], vec![0u64]),
                (vec![70u32, 60], vec![]),
            ] {
                let (prof_ids, _) =
                    decode::search_tokens_exact_tier_profile(&bs, &q).expect(label);
                assert_eq!(prof_ids, expected, "{} profile q={:?}", label, q);

                let adapt_ids =
                    decode::search_tokens_adaptive_exact(&bs, &q, permissive_sel).expect(label);
                assert_eq!(adapt_ids, expected, "{} adaptive q={:?}", label, q);
            }

            // Mixed uncovered + covered variants in union and cascade
            let variants = vec![vec![99u32], vec![10u32, 20, 30]];
            let union_ids =
                decode::search_tokens_variants_union(&bs, &variants).expect(label);
            assert_eq!(union_ids, vec![0, 4], "{} union", label);

            let batches = vec![vec![vec![99u32]], vec![vec![10u32, 20]]];
            let cas_all =
                decode::search_tokens_variants_cascade(&bs, &batches, usize::MAX).expect(label);
            assert_eq!(cas_all, vec![0, 2, 4], "{} cascade all", label);
            let cas_1 = decode::search_tokens_variants_cascade(&bs, &batches, 1).expect(label);
            assert_eq!(cas_1, vec![4], "{} cascade min_hits=1", label);
        };

        // 2. 2g+Bloom (exact_unigram_min_df = 0)
        check_all(
            CodecConfig {
                block_size: 2,
                enable_exact_tier: true,
                retain_legacy_search_index: false,
                exact_unigram_min_df: 0,
                exact_bigram_min_df: 1,
                exact_trigram_min_df: 0,
                ..Default::default()
            },
            "2g+Bloom",
        );

        // 3. 3g+Bloom (exact_unigram_min_df = 0)
        check_all(
            CodecConfig {
                block_size: 2,
                enable_exact_tier: true,
                retain_legacy_search_index: false,
                exact_unigram_min_df: 0,
                exact_bigram_min_df: 0,
                exact_trigram_min_df: 1,
                ..Default::default()
            },
            "3g+Bloom",
        );

        // 4. Selective 1g (exact_unigram_min_df = 2 -> DF=1 token [99] omitted from 1g!)
        check_all(
            CodecConfig {
                block_size: 2,
                enable_exact_tier: true,
                retain_legacy_search_index: false,
                exact_unigram_min_df: 2,
                exact_bigram_min_df: 1,
                exact_trigram_min_df: 1,
                ..Default::default()
            },
            "1g_min_df_2",
        );
    }

    #[test]
    fn r4_mgbf_all_families_all_lengths_residuals_and_roundtrip() {
        use crate::byte_filter::MultiGranByteFilterConfig;

        let vocab = build_vocab_from_map(&[
            (1, b"err_"),
            (2, b"42"),
            (3, b" /models/"),
            (4, b"v2.1"),
            (5, b" alpha "),
            (6, b"beta_"),
            (7, b"99"),
            (8, b"xy"),
            (9, b"z!"),
        ]);
        let toks = vec![
            vec![1, 2, 3, 4],       // "err_42 /models/v2.1"
            vec![5, 6, 7],          // " alpha beta_99"
            vec![8, 9, 5, 1, 2],    // "xyz! alpha err_42"
            vec![3, 4, 6, 7],       // " /models/v2.1beta_99"
            vec![5, 8, 9],          // overridden by non-roundtrip UTF-8 residual!
            vec![1, 6, 7, 2],       // "err_beta_9942"
        ];
        let mut texts: Vec<Vec<u8>> = toks
            .iter()
            .map(|tv| {
                let mut out = Vec::new();
                for &t in tv {
                    out.extend_from_slice(vocab.iter().find(|(id, _)| *id == t).unwrap().1.as_slice());
                }
                out
            })
            .collect();
        let residual_bytes = "中文残差_q9!xy".as_bytes().to_vec();
        texts[4] = residual_bytes.clone();
        let mut residuals: HashMap<u64, Vec<u8>> = HashMap::new();
        residuals.insert(4, residual_bytes);

        let segs: Vec<Segment> = toks
            .iter()
            .enumerate()
            .map(|(i, t)| make_seg(i as u64, if i % 2 == 0 { "s0" } else { "s1" }, t.clone()))
            .collect();
        let cfg = CodecConfig {
            block_size: 2,
            max_block_tokens: 4096,
            enable_exact_tier: true,
            retain_legacy_search_index: false,
            exact_unigram_min_df: 1,
            exact_bigram_min_df: 1,
            exact_trigram_min_df: 1,
            ..Default::default()
        };
        let bytes = encode::encode_searchable(&segs, &cfg, ("tok", "h", 32)).expect("encode");
        let bs = Bitstream::from_bytes_with_resident_postings(&bytes, true).expect("parse");
        let pt = RustContiguousPlaintextStore::new(texts.clone(), toks.clone(), None).expect("pt");

        let configs = vec![
            (
                "BigramBloomOnly",
                MultiGranByteFilterConfig {
                    trigram_bits_per_block: 512,
                    trigram_num_hashes: 2,
                    enable_block_unigram_bitmap: false,
                    enable_corpus_bigram_bitmap: false,
                    corpus_trigram_bloom_bytes: 0,
                    corpus_trigram_bloom_k: 6,
                    bigram_bits_per_block: 512,
                    bigram_num_hashes: 2,
                    selective_bigram_max_bf: 0,
                    enable_high_bf_bigram_bitsets: false,
                    selective_trigram_max_bf: 0,
                },
            ),
            (
                "SelectiveBigramPostings",
                MultiGranByteFilterConfig {
                    trigram_bits_per_block: 512,
                    trigram_num_hashes: 2,
                    enable_block_unigram_bitmap: false,
                    enable_corpus_bigram_bitmap: true,
                    corpus_trigram_bloom_bytes: 0,
                    corpus_trigram_bloom_k: 6,
                    bigram_bits_per_block: 0,
                    bigram_num_hashes: 2,
                    selective_bigram_max_bf: 1,
                    enable_high_bf_bigram_bitsets: true,
                    selective_trigram_max_bf: 0,
                },
            ),
            (
                "Hybrid_1B_2B_3B",
                MultiGranByteFilterConfig {
                    trigram_bits_per_block: 512,
                    trigram_num_hashes: 2,
                    enable_block_unigram_bitmap: true,
                    enable_corpus_bigram_bitmap: true,
                    corpus_trigram_bloom_bytes: 1024,
                    corpus_trigram_bloom_k: 6,
                    bigram_bits_per_block: 256,
                    bigram_num_hashes: 2,
                    selective_bigram_max_bf: 1,
                    enable_high_bf_bigram_bitsets: true,
                    selective_trigram_max_bf: 2,
                },
            ),
        ];

        let cues: Vec<&[u8]> = vec![
            b"!",
            b"Q",               // 1B miss
            b"xy",              // 2B hit (including residual seg 4!)
            b"42",              // 2B hit
            b"qq",              // 2B miss
            b"xyz",             // 3B hit
            b"err",             // 3B hit
            b"q9!",             // 3B hit inside residual seg 4!
            b"ab!",             // 3B miss
            b"model",           // 5B BPE cross-token hit ("/models/")
            b"v2.1beta",        // cross-token hit
            "中文".as_bytes(),  // multi-byte UTF-8 residual hit
            b"missing_xyz_999", // long miss
        ];

        for (label, fcfg) in configs {
            let mut li = LiteralIndex::new(&bs, vocab.clone(), residuals.clone());
            let st_build = li
                .build_multi_gran_byte_filter(&bs, fcfg)
                .expect("build mgbf");
            assert!(st_build.total_raw_bytes > 0, "{}", label);
            let ser = li
                .serialize_multi_gran_byte_filter()
                .expect("ser")
                .expect("some");
            let mut li2 = LiteralIndex::new(&bs, vocab.clone(), residuals.clone());
            let st_load = li2.load_multi_gran_byte_filter(&ser).expect("load mgbf");
            assert_eq!(st_build.total_raw_bytes, st_load.total_raw_bytes, "{}", label);

            let e2e_params = li2.calibrate_end_to_end_cost_params(&bs, 4);
            assert!(e2e_params.us_per_comp_kib >= 2.0);
            assert!(e2e_params.dag_setup_base_us >= 150.0);

            for &cue in &cues {
                for budget in [3usize, 8, 100] {
                    for scope in [None, Some(vec![0u64, 2, 4, 5])] {
                        let (p_ids, p_txts, _) =
                            pt.search_literal_budgeted(cue, budget, scope.as_deref());
                        for cap in [0usize, 1, 32] {
                            let (ids, txts, _) = li2
                                .search_literal_planned_budgeted(
                                    &bs,
                                    cue,
                                    budget,
                                    None,
                                    scope.as_deref(),
                                    0.25,
                                    cap,
                                )
                                .expect("planned");
                            assert_eq!(
                                p_ids, ids,
                                "planned mismatch cfg={} cap={} cue={:?} B={} scope={:?}",
                                label, cap, cue, budget, scope
                            );
                            assert_eq!(p_txts, txts);
                        }
                        let (a_ids, a_txts, _) = li2
                            .search_literal_adaptive_budgeted(
                                &bs,
                                cue,
                                budget,
                                None,
                                scope.as_deref(),
                                0.25,
                                e2e_params,
                            )
                            .expect("adaptive");
                        assert_eq!(p_ids, a_ids, "adaptive mismatch cfg={} cue={:?}", label, cue);
                        assert_eq!(p_txts, a_txts);

                        let (e_ids, e_txts, _) = li2
                            .search_literal_exact_budgeted(
                                &bs,
                                cue,
                                budget,
                                None,
                                scope.as_deref(),
                                0.25,
                            )
                            .expect("exact");
                        assert_eq!(p_ids, e_ids, "exact mismatch cfg={} cue={:?}", label, cue);
                        assert_eq!(p_txts, e_txts);
                    }
                }
            }
        }
    }

    #[test]
    fn r4_independent_utf8_zstd_bloom_store_exact_parity() {
        use crate::byte_filter::MultiGranByteFilterConfig;

        let texts = vec![
            b"alpha err_42 /models/v1".to_vec(),
            b"beta ok_99 xyz".to_vec(),
            b"gamma err_42 delta".to_vec(),
            "中文_q9!测试".as_bytes().to_vec(),
            b"final xy end".to_vec(),
        ];
        let lens = vec![4u32, 3, 4, 5, 3];
        let pt = RustContiguousPlaintextStore::new_with_lens(
            texts.clone(),
            None,
            lens.clone(),
            None,
        )
        .expect("pt");

        let store_tb = IndependentUtf8ZstdBloomStore::build(
            &texts, lens.clone(), 2, 4096, 3, 512, 2, None,
        )
        .expect("utf8_tb");
        let store_mg = IndependentUtf8ZstdBloomStore::build(
            &texts,
            lens,
            2,
            4096,
            3,
            0,
            0,
            Some(MultiGranByteFilterConfig {
                trigram_bits_per_block: 512,
                trigram_num_hashes: 2,
                enable_block_unigram_bitmap: true,
                enable_corpus_bigram_bitmap: true,
                corpus_trigram_bloom_bytes: 1024,
                corpus_trigram_bloom_k: 6,
                bigram_bits_per_block: 0,
                bigram_num_hashes: 2,
                selective_bigram_max_bf: 1,
                enable_high_bf_bigram_bitsets: true,
                selective_trigram_max_bf: 2,
            }),
        )
        .expect("utf8_mg");

        for cue in [
            b"err_42".as_slice(),
            b"xy",
            b"q9!",
            b"zzz_absent",
            b"model",
            "中文".as_bytes(),
        ] {
            for budget in [4usize, 10, 100] {
                for scope in [None, Some(vec![0u64, 2, 3, 4])] {
                    let (p_ids, p_txts, _) =
                        pt.search_literal_budgeted(cue, budget, scope.as_deref());
                    let (t_ids, t_txts, _) = store_tb
                        .search_literal_budgeted(cue, budget, scope.as_deref())
                        .expect("tb");
                    let (m_ids, m_txts, _) = store_mg
                        .search_literal_budgeted(cue, budget, scope.as_deref())
                        .expect("mg");
                    assert_eq!(p_ids, t_ids);
                    assert_eq!(p_txts, t_txts);
                    assert_eq!(p_ids, m_ids);
                    assert_eq!(p_txts, m_txts);
                }
            }
        }
    }

    #[test]
    fn r4_p0_3_same_threshold_1plus2g_fpb512_trigram_off() {
        let vocab = build_vocab_from_map(&[(1, b"a "), (2, b"b "), (3, b"c "), (4, b"d")]);
        let toks = vec![
            vec![1, 2, 3, 4],
            vec![1, 2, 4],
            vec![2, 3, 4],
            vec![1, 2, 3],
        ];
        let texts: Vec<Vec<u8>> = toks
            .iter()
            .map(|tv| {
                tv.iter()
                    .flat_map(|t| vocab.iter().find(|(id, _)| id == t).unwrap().1.iter().copied())
                    .collect()
            })
            .collect();
        let segs: Vec<Segment> = toks
            .iter()
            .enumerate()
            .map(|(i, t)| make_seg(i as u64, "ag", t.clone()))
            .collect();
        // Same FPB parent_min_df=2 (models 512 on small corpus), exact_trigram_min_df=0 (3g OFF!)
        let cfg = CodecConfig {
            block_size: 2,
            max_block_tokens: 4096,
            enable_exact_tier: true,
            retain_legacy_search_index: false,
            exact_unigram_min_df: 1,
            exact_bigram_min_df: 1,
            exact_bigram_parent_min_df: 2,
            exact_trigram_min_df: 0,
            exact_trigram_parent_min_df: 0,
            ..Default::default()
        };
        let bytes = encode::encode_searchable(&segs, &cfg, ("tok", "h", 16)).expect("encode");
        let bs = Bitstream::from_bytes_with_resident_postings(&bytes, true).expect("parse");
        assert!(bs.has_exact_unigrams());
        assert!(bs.has_exact_bigrams());
        assert!(!bs.has_exact_trigrams());
        let pt = RustContiguousPlaintextStore::new(texts, toks, None).expect("pt");
        for q in [vec![1u32], vec![1, 2], vec![1, 2, 3], vec![1, 2, 3, 4], vec![3, 1]] {
            let (p_ids, p_toks, _) = pt.search_tokens_budgeted(&q, 100, None);
            let (a_ids, a_toks, _) = planner::deliver_tokens_planned_budgeted_scoped(
                &bs,
                &q,
                100,
                None,
                decode::BudgetSkipMode::PageMin,
                planner::CostModelParams::default(),
            )
            .expect("tok");
            assert_eq!(p_ids, a_ids);
            assert_eq!(p_toks, a_toks);
        }
    }
}
