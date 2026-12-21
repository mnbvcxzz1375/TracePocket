//! Archive-Grounded Exact Byte-Cover Min-Cut Literal Search with Cost-Gated Fallback
//! and Native `agent_id` Scope Filtering.
//!
//! Completeness Theorem (Zero False Negatives for Arbitrary UTF-8 Byte Substrings):
//! Let `Q` (length `L >= 1`) be any non-empty UTF-8 byte sequence, and let `B(t)` be the
//! exact raw byte sequence of every token `t` in the tokenizer vocabulary. For any archived
//! segment `s` whose UTF-8 bytes equal `B(w_1) || ... || B(w_n)` (segments where roundtrip
//! fails are unconditionally unioned via `utf8_residuals`), any minimal contiguous token span
//! `[w_a, ..., w_b]` (`m = b - a + 1 >= 1`) covering `Q` satisfies exactly one of:
//!   - m = 1: `w_a` contains `Q` as a byte substring (`w_a in M_full(Q)`).
//!   - m = 2: split at `v in 1..L` with `w_a in M_left(v)` and `w_b in M_right(v)`.
//!   - m = 3: single interior token `w_{a+1} in M_mid(u, v)` (`0 < u < v < L`) flanked by
//!            `w_a in M_left(u)` and `w_b in M_right(v)`.
//!   - m >= 4: traces a source-to-sink path of consecutive interior exact-token bigrams
//!            `(t1, t2) in M_mid(u, v) x M_mid(v, w)` in the line-graph `H_{>=4}(Q)`; by
//!            Max-Flow Min-Cut, every such path crosses at least one saturated bigram node
//!            in the s-t Min-Cut.
//!
//! Under FPB (`exact_bigram_min_df == 1`, parent threshold `tau2 > 0`), any bigram `(t1, t2)`
//! absent from `exact_bigrams` with `min(df1(t1), df1(t2)) > tau2` has exact corpus DF = 0
//! and is safely pruned from `H_{>=4}(Q)` without losing completeness.
//! When the candidate upper bound exceeds `fallback_ratio * |allowed_scope|`, the engine
//! deterministically executes a compressed-block scan over `allowed_scope` (skipping blocks
//! whose min segment length exceeds remaining budget), preserving 100% completeness.

use crate::byte_filter::{
    ByteFilterResult, MultiGranByteFilter, MultiGranByteFilterConfig, MultiGranFilterStats,
};
use crate::decode;
use crate::format::Bitstream;
use memchr::memmem;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

#[derive(Debug, Clone, Default, Serialize)]
pub struct LiteralSearchStats {
    pub used_fallback: bool,
    pub scope_segments: usize,
    pub cover_candidates: usize,
    pub blocks_decoded: usize,
    pub compressed_bytes_decoded: u64,
    pub segments_verified: usize,
    pub matched_segments: usize,
    pub delivered_tokens: usize,
    pub delivered_bytes: usize,
    pub blocks_bloom_rejected: usize,
    pub bloom_surviving_blocks: usize,
    pub chosen_plan: String,
    // P0-2 / P0-4 adaptive & bucket telemetry
    pub surviving_blocks: usize,
    pub rejected_blocks: usize,
    pub decompressed_blocks: usize,
    pub decompressed_compressed_bytes: u64,
    pub route_taken: String,
    pub false_positive_blocks: usize,
    pub surviving_comp_bytes_est: u64,
    pub est_direct_us: f64,
    pub est_dag_us: f64,
    pub ceiling_short_circuited: bool,
}

impl LiteralSearchStats {
    #[inline]
    pub fn finalize_telemetry(&mut self) {
        self.surviving_blocks = self.bloom_surviving_blocks;
        self.rejected_blocks = self.blocks_bloom_rejected;
        self.decompressed_blocks = self.blocks_decoded;
        self.decompressed_compressed_bytes = self.compressed_bytes_decoded;
        if self.route_taken.is_empty() {
            self.route_taken = self.chosen_plan.clone();
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct LiteralCostParams {
    pub us_per_comp_kib: f64,
    pub us_per_seg_verify: f64,
    pub us_per_bloom_probe: f64,
    pub dag_setup_base_us: f64,
    pub dag_setup_per_byte_us: f64,
    pub dag_setup_per_active_vocab_k_us: f64,
}

impl Default for LiteralCostParams {
    fn default() -> Self {
        Self {
            us_per_comp_kib: 8.5,
            us_per_seg_verify: 0.25,
            us_per_bloom_probe: 0.005,
            dag_setup_base_us: 900.0,
            dag_setup_per_byte_us: 18.0,
            dag_setup_per_active_vocab_k_us: 1.2,
        }
    }
}

impl LiteralCostParams {
    /// Zero-query synthetic Zstd decompression micro-probe calibration.
    /// Measures actual Zstd decompression throughput (µs/KiB) on `sample_payloads`
    /// without touching any query set.
    pub fn calibrate_from_zstd_probe(
        sample_payloads: &[&[u8]],
        raw_cap_bytes: usize,
    ) -> Self {
        let mut params = Self::default();
        if sample_payloads.is_empty() {
            return params;
        }
        let mut total_comp = 0usize;
        let rounds = 4usize;
        let t0 = std::time::Instant::now();
        for _ in 0..rounds {
            for &p in sample_payloads {
                if zstd::bulk::decompress(p, raw_cap_bytes.max(65536)).is_ok() {
                    total_comp += p.len();
                }
            }
        }
        let elapsed_us = t0.elapsed().as_secs_f64() * 1e6;
        if total_comp > 0 && elapsed_us > 0.0 {
            let kib = (total_comp as f64) / 1024.0;
            // Include varint+UTF-8 reconstruction factor (~1.35x over raw Zstd decode)
            params.us_per_comp_kib = ((elapsed_us / kib) * 1.35).clamp(1.0, 100.0);
        }
        params
    }
}

/// Improvement 3: Per-Block Byte-Level 3-Gram Bloom Filter.
///
/// Zero-False-Negative Theorem:
/// For every compressed block `b`, `BlockTrigramFilter` inserts every 3-byte window
/// `s[i..i+3]` across the exact reconstructed UTF-8 bytes of every segment in block `b`
/// (including non-roundtrip `utf8_residuals`). Therefore, for ANY UTF-8 substring `Q` with
/// `|Q| >= 3`, if `Q` occurs in any segment of block `b`, every 3-byte window of `Q` MUST
/// have all its hash bits set in block `b`'s bitset. Any block failing even one bit probe
/// is mathematically guaranteed to contain ZERO matches and is skipped BEFORE Zstd decode.
#[derive(Debug, Clone)]
pub struct BlockTrigramFilter {
    pub bits_per_block: usize,
    pub words_per_block: usize,
    pub num_hashes: u8,
    pub num_blocks: usize,
    sequential_ids: bool,
    block_id_to_slot: HashMap<u32, usize>,
    bits: Vec<u64>,
}

#[inline]
fn trigram_h1(x: u32) -> u32 {
    let mut h = x.wrapping_mul(0x9E37_79B1u32);
    h ^= h >> 16;
    h = h.wrapping_mul(0x85EB_CA6Bu32);
    h ^= h >> 13;
    h
}

#[inline]
fn trigram_h2(x: u32) -> u32 {
    let mut h = (x ^ 0x5A5A_A5A5u32).wrapping_mul(0xC2B2_AE35u32);
    h ^= h >> 15;
    h = h.wrapping_mul(0x27D4_EB2Du32);
    h ^= h >> 16;
    h
}

impl BlockTrigramFilter {
    pub fn new_empty(
        block_ids: &[u32],
        bits_per_block: usize,
        num_hashes: u8,
    ) -> Result<Self, String> {
        if bits_per_block < 64 || !bits_per_block.is_power_of_two() {
            return Err(format!("invalid bits_per_block {}", bits_per_block));
        }
        if num_hashes == 0 || num_hashes > 2 {
            return Err(format!("invalid num_hashes {}", num_hashes));
        }
        let num_blocks = block_ids.len();
        let words_per_block = bits_per_block / 64;
        let sequential_ids = block_ids.iter().enumerate().all(|(i, &b)| b == i as u32);
        let mut block_id_to_slot = HashMap::new();
        if !sequential_ids {
            block_id_to_slot.reserve(num_blocks);
            for (i, &b) in block_ids.iter().enumerate() {
                block_id_to_slot.insert(b, i);
            }
        }
        Ok(Self {
            bits_per_block,
            words_per_block,
            num_hashes,
            num_blocks,
            sequential_ids,
            block_id_to_slot,
            bits: vec![0u64; num_blocks * words_per_block],
        })
    }

    pub fn raw_bytes_len(&self) -> usize {
        self.bits.len() * 8
    }

    #[inline]
    pub fn insert_bytes_public(&mut self, slot: usize, bytes: &[u8]) {
        self.insert_bytes(slot, bytes);
    }

    #[inline]
    pub fn may_contain_slot(&self, slot: usize, probes: &[(usize, u64)]) -> bool {
        if probes.is_empty() || slot >= self.num_blocks {
            return true;
        }
        let base = slot * self.words_per_block;
        for &(wi, req) in probes {
            if (self.bits[base + wi] & req) != req {
                return false;
            }
        }
        true
    }

    #[inline]
    fn slot_of(&self, bid: u32) -> Option<usize> {
        let u = bid as usize;
        if self.sequential_ids {
            if u < self.num_blocks { Some(u) } else { None }
        } else {
            self.block_id_to_slot.get(&bid).copied()
        }
    }

    #[inline]
    fn insert_bytes(&mut self, slot: usize, bytes: &[u8]) {
        if bytes.len() < 3 {
            return;
        }
        let mask = (self.bits_per_block - 1) as u32;
        let base = slot * self.words_per_block;
        let two = self.num_hashes >= 2;
        for w in bytes.windows(3) {
            let x = (w[0] as u32) | ((w[1] as u32) << 8) | ((w[2] as u32) << 16);
            let b1 = (trigram_h1(x) & mask) as usize;
            self.bits[base + (b1 >> 6)] |= 1u64 << (b1 & 63);
            if two {
                let b2 = (trigram_h2(x) & mask) as usize;
                self.bits[base + (b2 >> 6)] |= 1u64 << (b2 & 63);
            }
        }
    }

    /// Compile cue byte 3-grams into deduplicated `(word_offset, required_bitmask)` probes.
    /// Empty vector when `cue.len() < 3` (trivially passes all blocks -> zero false negatives).
    pub fn compile_probes(&self, cue: &[u8]) -> Vec<(usize, u64)> {
        if cue.len() < 3 || self.bits_per_block == 0 {
            return Vec::new();
        }
        let mask = (self.bits_per_block - 1) as u32;
        let two = self.num_hashes >= 2;
        let mut raw: Vec<(usize, u64)> = Vec::with_capacity((cue.len() - 2) * (self.num_hashes as usize));
        for w in cue.windows(3) {
            let x = (w[0] as u32) | ((w[1] as u32) << 8) | ((w[2] as u32) << 16);
            let b1 = (trigram_h1(x) & mask) as usize;
            raw.push((b1 >> 6, 1u64 << (b1 & 63)));
            if two {
                let b2 = (trigram_h2(x) & mask) as usize;
                raw.push((b2 >> 6, 1u64 << (b2 & 63)));
            }
        }
        raw.sort_unstable_by_key(|&(wi, _)| wi);
        let mut merged: Vec<(usize, u64)> = Vec::with_capacity(raw.len());
        for (wi, m) in raw {
            if let Some(last) = merged.last_mut() {
                if last.0 == wi {
                    last.1 |= m;
                    continue;
                }
            }
            merged.push((wi, m));
        }
        merged
    }

    #[inline]
    pub fn may_contain(&self, bid: u32, probes: &[(usize, u64)]) -> bool {
        if probes.is_empty() {
            return true;
        }
        let Some(slot) = self.slot_of(bid) else {
            return true;
        };
        let base = slot * self.words_per_block;
        for &(wi, req) in probes {
            if (self.bits[base + wi] & req) != req {
                return false;
            }
        }
        true
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(20 + self.bits.len() * 8 + if self.sequential_ids { 0 } else { self.num_blocks * 4 });
        out.extend_from_slice(b"AZBF");
        out.push(1u8); // version
        out.push(self.num_hashes);
        out.push(if self.sequential_ids { 1u8 } else { 0u8 });
        out.push(0u8);
        out.extend_from_slice(&(self.bits_per_block as u32).to_le_bytes());
        out.extend_from_slice(&(self.num_blocks as u32).to_le_bytes());
        if !self.sequential_ids {
            let mut slot_to_bid = vec![0u32; self.num_blocks];
            for (&bid, &slot) in &self.block_id_to_slot {
                slot_to_bid[slot] = bid;
            }
            for bid in slot_to_bid {
                out.extend_from_slice(&bid.to_le_bytes());
            }
        }
        for &w in &self.bits {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self, String> {
        if data.len() < 16 || &data[0..4] != b"AZBF" {
            return Err("invalid AZBF trigram filter header".into());
        }
        let ver = data[4];
        if ver != 1 {
            return Err(format!("unsupported AZBF version {}", ver));
        }
        let num_hashes = data[5];
        let sequential_ids = data[6] != 0;
        let bits_per_block = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
        let num_blocks = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
        if bits_per_block < 64 || !bits_per_block.is_power_of_two() {
            return Err(format!("invalid bits_per_block {}", bits_per_block));
        }
        let words_per_block = bits_per_block / 64;
        let mut pos = 16usize;
        let mut block_id_to_slot = HashMap::new();
        if !sequential_ids {
            if data.len() < pos + num_blocks * 4 {
                return Err("truncated AZBF block_id table".into());
            }
            for slot in 0..num_blocks {
                let bid = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
                block_id_to_slot.insert(bid, slot);
                pos += 4;
            }
        }
        let total_words = num_blocks
            .checked_mul(words_per_block)
            .ok_or_else(|| "AZBF size overflow".to_string())?;
        if data.len() != pos + total_words * 8 {
            return Err(format!(
                "AZBF payload length mismatch: got {}, expected {}",
                data.len(),
                pos + total_words * 8
            ));
        }
        let mut bits = Vec::with_capacity(total_words);
        for _ in 0..total_words {
            bits.push(u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap()));
            pos += 8;
        }
        Ok(Self {
            bits_per_block,
            words_per_block,
            num_hashes,
            num_blocks,
            sequential_ids,
            block_id_to_slot,
            bits,
        })
    }
}

struct ActiveToken {
    tid: u32,
    bytes: Vec<u8>,
    df: usize,
    mask: u128,
}

#[inline]
fn byte_presence_mask(bytes: &[u8]) -> u128 {
    let mut m: u128 = 0;
    for &b in bytes {
        m |= 1u128 << (b & 127);
    }
    m
}

pub struct LiteralIndex {
    /// Full vocab raw byte mapping indexed by token ID (for zero-FFI Rust text reconstruction).
    id2bytes: Vec<Vec<u8>>,
    /// Active tokens present in the archive (`df_1 > 0`).
    active: Vec<ActiveToken>,
    /// Exact byte slice -> active token IDs (supports duplicate-byte vocab entries without loss).
    exact_map: HashMap<Vec<u8>, Vec<u32>>,
    /// First byte -> indices into `active` (for `M_right(u)` `starts_with`).
    by_first: Vec<Vec<u32>>,
    /// Last byte -> indices into `active` (for `M_left(v)` `ends_with`).
    by_last: Vec<Vec<u32>>,
    /// Optional non-roundtrip UTF-8 byte overrides (`sid -> exact utf8 bytes`).
    utf8_residuals: HashMap<u64, Vec<u8>>,
    /// Sorted list of residual segment IDs.
    residual_sids: Vec<u64>,
    /// `agent_id` string -> sorted `segment_id`s from archive metadata directory.
    agent_to_sids: HashMap<String, Vec<u64>>,
    /// True iff the underlying legacy archive had a truncated u8 intern table.
    intern_table_incomplete: bool,
    /// Exact FPB bigram completeness threshold: if `Some(tau2)`, any bigram absent from
    /// `exact_bigrams` with `min(df1(a), df1(b)) > tau2` is guaranteed to have exact DF = 0.
    bigram_complete_above: Option<usize>,
    /// Total segment count.
    total_segments: usize,
    /// Blocks in ascending `first_segment_id` order (`(block_id, min_seg_len)`).
    blocks_ordered: Vec<(u32, u32)>,
    /// Blocks in ascending `first_segment_id` order with `(block_id, min_seg_len, comp_bytes, seg_count)`.
    blocks_ordered_meta: Vec<(u32, u32, u64, u16)>,
    /// Block ID -> compressed payload bytes.
    block_comp_bytes: HashMap<u32, u64>,
    /// True iff `blocks_ordered` partitions segment IDs into strictly increasing disjoint ranges.
    blocks_monotonic: bool,
    /// Whether the underlying archive contains a SearchIndex region.
    has_search_index: bool,
    /// Whether the underlying archive has complete 1-gram exact postings (required for DAG).
    has_exact_unigrams: bool,
    /// Optional Improvement 3 per-block byte-level 3-gram Bloom filter.
    trigram_filter: Option<BlockTrigramFilter>,
    /// Optional R4 P0-2 multi-granularity byte filter (1B/2B/3B corpus + selective block postings + Bloom).
    multi_gran_filter: Option<MultiGranByteFilter>,
}

impl LiteralIndex {
    /// Lightweight constructor for `PureBloomZstd` or unigram-free archives:
    /// skips building the 248K DAG maps (`active`/`exact_map`/`by_first`/`by_last`) completely,
    /// retaining only `id2bytes` + `utf8_residuals` + `agent_to_sids` + block metadata.
    pub fn new_bloom_only(
        bs: &Bitstream,
        vocab_bytes: Vec<(u32, Vec<u8>)>,
        utf8_residuals: HashMap<u64, Vec<u8>>,
    ) -> Self {
        Self::build_internal(bs, vocab_bytes, utf8_residuals, false)
    }

    pub fn new(
        bs: &Bitstream,
        vocab_bytes: Vec<(u32, Vec<u8>)>,
        utf8_residuals: HashMap<u64, Vec<u8>>,
    ) -> Self {
        let build_dag = bs.has_search_index() && bs.has_exact_unigrams();
        Self::build_internal(bs, vocab_bytes, utf8_residuals, build_dag)
    }

    fn build_internal(
        bs: &Bitstream,
        vocab_bytes: Vec<(u32, Vec<u8>)>,
        utf8_residuals: HashMap<u64, Vec<u8>>,
        build_dag: bool,
    ) -> Self {
        let max_tid = vocab_bytes
            .iter()
            .map(|(t, _)| *t as usize)
            .max()
            .unwrap_or(0);
        let mut id2bytes: Vec<Vec<u8>> = vec![Vec::new(); max_tid + 1];

        let mut active = Vec::new();
        let mut exact_map: HashMap<Vec<u8>, Vec<u32>> = HashMap::new();
        let mut by_first: Vec<Vec<u32>> = if build_dag {
            vec![Vec::new(); 256]
        } else {
            Vec::new()
        };
        let mut by_last: Vec<Vec<u32>> = if build_dag {
            vec![Vec::new(); 256]
        } else {
            Vec::new()
        };

        for (tid, bytes) in vocab_bytes {
            if build_dag {
                let df = unigram_df(bs, tid);
                if df > 0 && !bytes.is_empty() {
                    let idx = active.len() as u32;
                    let fb = bytes[0] as usize;
                    let lb = bytes[bytes.len() - 1] as usize;
                    let mask = byte_presence_mask(&bytes);
                    by_first[fb].push(idx);
                    by_last[lb].push(idx);
                    exact_map.entry(bytes.clone()).or_default().push(tid);
                    active.push(ActiveToken {
                        tid,
                        bytes: bytes.clone(),
                        df,
                        mask,
                    });
                }
            }
            if (tid as usize) < id2bytes.len() {
                id2bytes[tid as usize] = bytes;
            }
        }

        // Determine mathematically sound FPB zero-DF threshold from verified header ExactFpbMeta.
        // Legacy archives without FEATURE_EXACT_FPB_META always yield `None` (conservative fallback).
        let bigram_complete_above = bs.fpb_bigram_complete_above();

        // Build agent_id -> sorted segment_ids map from existing metadata_index.by_agent
        let mut agent_to_sids: HashMap<String, Vec<u64>> = HashMap::new();
        for (&agent_idx, sids) in &bs.header.metadata_index.by_agent {
            if let Some(name) = bs.header.intern_tables.decode_agent(agent_idx) {
                let mut v = sids.clone();
                v.sort_unstable();
                v.dedup();
                agent_to_sids.insert(name.to_string(), v);
            }
        }
        if agent_to_sids.is_empty() && !bs.header.segment_directory.is_empty() {
            for entry in &bs.header.segment_directory {
                if let Some(name) = bs.header.intern_tables.decode_agent(entry.agent_id_idx) {
                    agent_to_sids
                        .entry(name.to_string())
                        .or_default()
                        .push(entry.segment_id);
                }
            }
            for v in agent_to_sids.values_mut() {
                v.sort_unstable();
                v.dedup();
            }
        }

        let mut residual_sids: Vec<u64> = utf8_residuals.keys().copied().collect();
        residual_sids.sort_unstable();

        // Precompute per-block min/max segment ID, min segment length & monotonicity check
        let mut block_ranges: Vec<(u64, u64, u32, u32, u64, u16)> =
            Vec::with_capacity(bs.blocks.len());
        let mut block_comp_bytes: HashMap<u32, u64> = HashMap::with_capacity(bs.blocks.len());
        for blk in &bs.blocks {
            let mut min_l = u32::MAX;
            let mut min_sid = u64::MAX;
            let mut max_sid = 0u64;
            if let Some(indices) = bs.block_to_entries.get(&blk.block_id) {
                for &idx in indices {
                    let e = &bs.header.segment_directory[idx];
                    if e.segment_id < min_sid {
                        min_sid = e.segment_id;
                    }
                    if e.segment_id > max_sid {
                        max_sid = e.segment_id;
                    }
                    if e.length_in_tokens < min_l {
                        min_l = e.length_in_tokens;
                    }
                }
            } else {
                min_sid = blk.first_segment_id as u64;
                max_sid = min_sid.saturating_add(blk.segment_count.saturating_sub(1) as u64);
                min_l = 0;
            }
            let comp_b = blk.payload.len() as u64;
            block_comp_bytes.insert(blk.block_id, comp_b);
            block_ranges.push((min_sid, max_sid, blk.block_id, min_l, comp_b, blk.segment_count));
        }
        block_ranges.sort_unstable();
        let mut blocks_monotonic = true;
        for w in block_ranges.windows(2) {
            if w[0].1 >= w[1].0 {
                blocks_monotonic = false;
                break;
            }
        }
        let blocks_ordered: Vec<(u32, u32)> = block_ranges
            .iter()
            .map(|&(_, _, bid, min_l, _, _)| (bid, min_l))
            .collect();
        let blocks_ordered_meta: Vec<(u32, u32, u64, u16)> = block_ranges
            .into_iter()
            .map(|(_, _, bid, min_l, comp_b, seg_cnt)| (bid, min_l, comp_b, seg_cnt))
            .collect();

        let total_segments = if !bs.dense_seg_len.is_empty() {
            bs.dense_seg_len.len()
        } else {
            bs.header.segment_count as usize
        };

        Self {
            id2bytes,
            active,
            exact_map,
            by_first,
            by_last,
            utf8_residuals,
            residual_sids,
            agent_to_sids,
            intern_table_incomplete: bs.header.intern_table_incomplete,
            bigram_complete_above,
            total_segments,
            blocks_ordered,
            blocks_ordered_meta,
            block_comp_bytes,
            blocks_monotonic,
            has_search_index: bs.has_search_index(),
            has_exact_unigrams: bs.has_exact_unigrams(),
            trigram_filter: None,
            multi_gran_filter: None,
        }
    }

    /// Explicitly toggle FPB absent-bigram edge pruning in ByteCoverDAG (for R6-P0-1 ablations).
    pub fn set_bigram_complete_above(&mut self, tau2: Option<usize>) {
        self.bigram_complete_above = tau2;
    }

    pub fn bigram_complete_above(&self) -> Option<usize> {
        self.bigram_complete_above
    }

    pub fn intern_table_incomplete(&self) -> bool {
        self.intern_table_incomplete
    }

    pub fn active_vocab_size(&self) -> usize {
        self.active.len()
    }

    pub fn agent_segment_ids(&self, agent_id: &str) -> Vec<u64> {
        self.agent_to_sids.get(agent_id).cloned().unwrap_or_default()
    }

    /// Build (or disable when `bits_per_block == 0`) the Per-Block Byte 3-Gram Bloom Filter
    /// across all compressed blocks (covering exact reconstructed bytes + `utf8_residuals`).
    /// Returns exact raw filter byte size (`0` if disabled).
    pub fn build_block_trigram_filter(
        &mut self,
        bs: &Bitstream,
        bits_per_block: usize,
        num_hashes: u8,
    ) -> Result<usize, String> {
        if bits_per_block == 0 {
            self.trigram_filter = None;
            return Ok(0);
        }
        if bits_per_block < 64 || !bits_per_block.is_power_of_two() {
            return Err(format!(
                "bits_per_block must be 0 or a power of 2 >= 64 (got {})",
                bits_per_block
            ));
        }
        if num_hashes == 0 || num_hashes > 2 {
            return Err(format!("num_hashes must be 1 or 2 (got {})", num_hashes));
        }
        let num_blocks = bs.blocks.len();
        let words_per_block = bits_per_block / 64;
        let sequential_ids = bs
            .blocks
            .iter()
            .enumerate()
            .all(|(i, b)| b.block_id == i as u32);
        let mut block_id_to_slot = HashMap::new();
        if !sequential_ids {
            block_id_to_slot.reserve(num_blocks);
            for (i, b) in bs.blocks.iter().enumerate() {
                block_id_to_slot.insert(b.block_id, i);
            }
        }
        let mut filter = BlockTrigramFilter {
            bits_per_block,
            words_per_block,
            num_hashes,
            num_blocks,
            sequential_ids,
            block_id_to_slot,
            bits: vec![0u64; num_blocks * words_per_block],
        };
        let mut buf: Vec<u8> = Vec::new();
        for (slot, blk) in bs.blocks.iter().enumerate() {
            let (segs_in_blk, _comp_bytes) = decode::decode_block_all_token_ids(bs, blk.block_id)?;
            for (sid, tids) in segs_in_blk {
                self.reconstruct_bytes(sid, &tids, &mut buf);
                filter.insert_bytes(slot, &buf);
            }
        }
        let bytes_len = filter.raw_bytes_len();
        self.trigram_filter = Some(filter);
        Ok(bytes_len)
    }

    pub fn serialize_block_trigram_filter(&self) -> Option<Vec<u8>> {
        self.trigram_filter.as_ref().map(|f| f.to_bytes())
    }

    pub fn load_block_trigram_filter(&mut self, data: &[u8]) -> Result<usize, String> {
        let f = BlockTrigramFilter::from_bytes(data)?;
        let n = f.raw_bytes_len();
        self.trigram_filter = Some(f);
        Ok(n)
    }

    pub fn block_trigram_filter_bytes(&self) -> usize {
        self.trigram_filter
            .as_ref()
            .map(|f| f.raw_bytes_len())
            .unwrap_or(0)
    }

    /// R4 P0-2: Build Multi-Granularity Byte Filter aligned to `self.blocks_ordered` order
    /// (covering exact reconstructed UTF-8 bytes + `utf8_residuals`).
    pub fn build_multi_gran_byte_filter(
        &mut self,
        bs: &Bitstream,
        config: MultiGranByteFilterConfig,
    ) -> Result<MultiGranFilterStats, String> {
        let block_ids: Vec<u32> = self.blocks_ordered.iter().map(|&(bid, _)| bid).collect();
        let mut block_texts: Vec<Vec<Vec<u8>>> = Vec::with_capacity(block_ids.len());
        let mut buf: Vec<u8> = Vec::new();
        for &bid in &block_ids {
            let (segs_in_blk, _) = decode::decode_block_all_token_ids(bs, bid)?;
            let mut texts = Vec::with_capacity(segs_in_blk.len());
            for (sid, tids) in segs_in_blk {
                self.reconstruct_bytes(sid, &tids, &mut buf);
                texts.push(buf.clone());
            }
            block_texts.push(texts);
        }
        let mgbf = MultiGranByteFilter::build_from_block_texts(config, &block_ids, &block_texts)?;
        let st = mgbf.stats();
        self.multi_gran_filter = Some(mgbf);
        Ok(st)
    }

    pub fn serialize_multi_gran_byte_filter(&self) -> Result<Option<Vec<u8>>, String> {
        match self.multi_gran_filter.as_ref() {
            Some(f) => Ok(Some(f.to_bytes()?)),
            None => Ok(None),
        }
    }

    pub fn load_multi_gran_byte_filter(
        &mut self,
        data: &[u8],
    ) -> Result<MultiGranFilterStats, String> {
        let f = MultiGranByteFilter::from_bytes(data)?;
        let st = f.stats();
        self.multi_gran_filter = Some(f);
        Ok(st)
    }

    pub fn clear_multi_gran_byte_filter(&mut self) {
        self.multi_gran_filter = None;
    }

    pub fn multi_gran_byte_filter_stats(&self) -> Option<MultiGranFilterStats> {
        self.multi_gran_filter.as_ref().map(|f| f.stats())
    }

    /// R4 P0-4: Zero-query end-to-end physical cost calibration.
    /// Measures true full-pipeline direct block scan throughput (Zstd + Varint + id2bytes UTF-8
    /// reconstruction + SIMD `memmem`) on up to `sample_blocks` evenly-spaced blocks using a
    /// non-occurring synthetic probe, and measures synthetic Byte-Cover DAG vocab setup time
    /// across 4 synthetic lengths (4B/8B/16B/24B). Zero real queries are ever inspected.
    pub fn calibrate_end_to_end_cost_params(
        &self,
        bs: &Bitstream,
        sample_blocks: usize,
    ) -> LiteralCostParams {
        let mut params = LiteralCostParams::default();
        let n_blks = self.blocks_ordered_meta.len();
        if n_blks == 0 {
            return params;
        }
        let k = sample_blocks.clamp(1, n_blks);
        let step = (n_blks / k).max(1);
        let probe = b"\x01\x02\x03\x04\x05\x06\x07\x08";
        let finder = memmem::Finder::new(probe);
        let mut buf = Vec::new();

        // Warmup 2 blocks
        for i in (0..n_blks).step_by(step).take(2) {
            let bid = self.blocks_ordered_meta[i].0;
            if let Ok((segs, _)) = decode::decode_block_all_token_ids(bs, bid) {
                for (sid, tids) in &segs {
                    self.reconstruct_bytes(*sid, tids, &mut buf);
                    let _ = finder.find(&buf);
                }
            }
        }

        // Timed end-to-end direct block scan across `k` blocks x 3 rounds
        let rounds = 3usize;
        let mut total_comp = 0u64;
        let mut total_blocks = 0usize;
        let t0 = std::time::Instant::now();
        for _ in 0..rounds {
            for i in (0..n_blks).step_by(step).take(k) {
                let bid = self.blocks_ordered_meta[i].0;
                if let Ok((mut segs, comp_b)) = decode::decode_block_all_token_ids(bs, bid) {
                    segs.sort_unstable_by_key(|(id, _)| *id);
                    total_comp += comp_b;
                    total_blocks += 1;
                    for (sid, tids) in &segs {
                        self.reconstruct_bytes(*sid, tids, &mut buf);
                        let _ = finder.find(&buf);
                    }
                }
            }
        }
        let elapsed_us = t0.elapsed().as_secs_f64() * 1e6;
        let avg_blk_comp_kib = if total_blocks > 0 {
            (total_comp as f64 / total_blocks as f64) / 1024.0
        } else {
            3.5
        };
        if total_comp > 0 && elapsed_us > 0.0 {
            let kib = (total_comp as f64) / 1024.0;
            // Full end-to-end direct scan rate (Zstd + varint + UTF-8 rebuild + memmem already included!)
            params.us_per_comp_kib = (elapsed_us / kib).clamp(2.0, 200.0);
            // Per-segment cost already accounted in us_per_comp_kib -> set to 0 to avoid double-counting
            params.us_per_seg_verify = 0.0;
        }

        // Synthetic zero-query DAG setup calibration on `self.active` (4B vs 20B)
        if !self.active.is_empty() {
            let bench_dag_setup = |q: &[u8]| -> f64 {
                let l = q.len();
                let q_mask = byte_presence_mask(q);
                let q_finder = memmem::Finder::new(q);
                let mut acc = 0usize;
                let t_s = std::time::Instant::now();
                for _ in 0..3 {
                    for tok in &self.active {
                        if tok.bytes.len() >= l
                            && (tok.mask & q_mask) == q_mask
                            && q_finder.find(&tok.bytes).is_some()
                        {
                            acc += tok.df;
                        }
                    }
                    for v in 1..l {
                        let pat = &q[..v];
                        let lb = pat[v - 1] as usize;
                        for &idx in &self.by_last[lb] {
                            if self.active[idx as usize].bytes.ends_with(pat) {
                                acc += 1;
                            }
                        }
                    }
                    for u in 1..l {
                        let pat = &q[u..];
                        let fb = pat[0] as usize;
                        for &idx in &self.by_first[fb] {
                            if self.active[idx as usize].bytes.starts_with(pat) {
                                acc += 1;
                            }
                        }
                    }
                    for u in 1..l {
                        for v in (u + 1)..l {
                            if let Some(tids) = self.exact_map.get(&q[u..v]) {
                                acc += tids.len();
                            }
                        }
                    }
                }
                std::hint::black_box(acc);
                (t_s.elapsed().as_secs_f64() * 1e6) / 3.0
            };
            let _ = bench_dag_setup(b"a_1b"); // warmup
            let t4 = bench_dag_setup(b"a_1b");
            let t20 = bench_dag_setup(b"a_1b2c3d4e5f6g7h8i9j");
            let slope = ((t20 - t4) / 16.0).clamp(2.0, 120.0);
            let intercept = (t4 - 4.0 * slope).max(150.0);
            // Add minimal post-DAG expected verify floor (2 avg blocks + posting overhead)
            let verify_floor_us = 2.0 * avg_blk_comp_kib * params.us_per_comp_kib;
            params.dag_setup_base_us = intercept + verify_floor_us;
            params.dag_setup_per_byte_us = slope;
            params.dag_setup_per_active_vocab_k_us = 0.0;
        }
        params
    }

    /// Reconstruct exact UTF-8 bytes for Improvement 2 token-native delivery.
    /// When `truncated == false`, returns byte-exact segment UTF-8 (honoring `utf8_residuals`).
    /// When `truncated == true` (exact-token prefix slice), concatenates `id2bytes` for the
    /// exact token prefix and trims any trailing incomplete UTF-8 scalar bytes cleanly.
    pub fn reconstruct_tokens_utf8(&self, sid: u64, token_ids: &[u32], truncated: bool) -> Vec<u8> {
        let mut out = Vec::new();
        if !truncated {
            self.reconstruct_bytes(sid, token_ids, &mut out);
            return out;
        }
        out.reserve(token_ids.len() * 4);
        for &tid in token_ids {
            if let Some(b) = self.id2bytes.get(tid as usize) {
                out.extend_from_slice(b);
            }
        }
        // Trim any incomplete trailing multi-byte UTF-8 sequence so output is always valid UTF-8
        while !out.is_empty() && std::str::from_utf8(&out).is_err() {
            let err = std::str::from_utf8(&out).unwrap_err();
            if err.error_len().is_none() {
                out.truncate(err.valid_up_to());
                break;
            } else {
                break;
            }
        }
        out
    }

    /// Batch-reconstruct exact UTF-8 bytes for delivered segments reusing the single shared
    /// `id2bytes` vocabulary and `utf8_residuals` owned by `LiteralIndex` (zero duplicate vocab).
    pub fn reconstruct_segments_utf8(
        &self,
        sids: &[u64],
        seg_tokens: &[Vec<u32>],
    ) -> Vec<Vec<u8>> {
        let mut out = Vec::with_capacity(sids.len());
        for (&sid, tids) in sids.iter().zip(seg_tokens.iter()) {
            let mut buf = Vec::new();
            self.reconstruct_bytes(sid, tids, &mut buf);
            out.push(buf);
        }
        out
    }

    #[inline]
    fn reconstruct_bytes(&self, sid: u64, token_ids: &[u32], out: &mut Vec<u8>) {
        out.clear();
        if let Some(res) = self.utf8_residuals.get(&sid) {
            out.extend_from_slice(res);
            return;
        }
        out.reserve(token_ids.len() * 4);
        for &tid in token_ids {
            if let Some(b) = self.id2bytes.get(tid as usize) {
                out.extend_from_slice(b);
            }
        }
    }

    #[inline]
    fn seg_token_len(&self, bs: &Bitstream, sid: u64) -> Option<usize> {
        let s = sid as usize;
        if s < bs.dense_seg_len.len() {
            Some(bs.dense_seg_len[s] as usize)
        } else {
            bs.segment_to_dir_idx
                .get(&sid)
                .map(|&idx| bs.header.segment_directory[idx].length_in_tokens as usize)
        }
    }

    #[inline]
    fn seg_block_id(&self, bs: &Bitstream, sid: u64) -> Option<u32> {
        let s = sid as usize;
        if s < bs.dense_seg_block.len() {
            Some(bs.dense_seg_block[s])
        } else {
            bs.segment_to_dir_idx
                .get(&sid)
                .map(|&idx| bs.header.segment_directory[idx].block_id)
        }
    }

    fn bigram_ub(&self, bs: &Bitstream, t1: u32, t2: u32) -> usize {
        if let Some(df2) = bigram_df_if_indexed(bs, t1, t2) {
            return df2;
        }
        let d1 = unigram_df(bs, t1);
        let d2 = unigram_df(bs, t2);
        let m = d1.min(d2);
        if m == 0 {
            return 0;
        }
        if let Some(tau2) = self.bigram_complete_above {
            if m > tau2 {
                return 0;
            }
        }
        m
    }

    fn bigram_postings(&self, bs: &Bitstream, t1: u32, t2: u32) -> Vec<u64> {
        if let Some(list) = bigram_list_if_indexed(bs, t1, t2) {
            return list;
        }
        let d1 = unigram_df(bs, t1);
        let d2 = unigram_df(bs, t2);
        let m = d1.min(d2);
        if m == 0 {
            return Vec::new();
        }
        if let Some(tau2) = self.bigram_complete_above {
            if m > tau2 {
                return Vec::new();
            }
        }
        let p1 = unigram_list(bs, t1);
        let p2 = unigram_list(bs, t2);
        intersect_sorted(&p1, &p2)
    }

    /// Provably complete exact literal substring search under token budget and optional scope.
    pub fn search_literal_exact_budgeted(
        &self,
        bs: &Bitstream,
        cue: &[u8],
        token_budget: usize,
        agent_scope: Option<&str>,
        allowed_sids_override: Option<&[u64]>,
        fallback_ratio: f64,
    ) -> Result<(Vec<u64>, Vec<Vec<u8>>, LiteralSearchStats), String> {
        self.search_literal_exact_budgeted_with_mask(
            bs,
            cue,
            token_budget,
            agent_scope,
            allowed_sids_override,
            fallback_ratio,
            None,
        )
    }

    fn exec_direct_scan_unscoped_slots(
        &self,
        bs: &Bitstream,
        cue: &[u8],
        token_budget: usize,
        slots: &[u32],
        plan_name: &str,
        mut stats: LiteralSearchStats,
    ) -> Result<(Vec<u64>, Vec<Vec<u8>>, LiteralSearchStats), String> {
        stats.chosen_plan = plan_name.to_string();
        let full_finder = memmem::Finder::new(cue);
        let mut selected_ids = Vec::new();
        let mut delivered_texts = Vec::new();
        let mut rem = token_budget;
        let mut buf = Vec::new();

        for &slot in slots {
            if rem == 0 {
                break;
            }
            let su = slot as usize;
            if su >= self.blocks_ordered_meta.len() {
                continue;
            }
            let (bid, min_l, _, _) = self.blocks_ordered_meta[su];
            if (min_l as usize) > rem {
                continue;
            }
            let (mut segs_in_blk, comp_bytes) = decode::decode_block_all_token_ids(bs, bid)?;
            segs_in_blk.sort_unstable_by_key(|(id, _)| *id);
            stats.blocks_decoded += 1;
            stats.compressed_bytes_decoded += comp_bytes;
            let mut blk_had_hit = false;
            for (sid, tids) in segs_in_blk {
                let slen = tids.len();
                if slen > rem {
                    continue;
                }
                self.reconstruct_bytes(sid, &tids, &mut buf);
                stats.segments_verified += 1;
                if full_finder.find(&buf).is_some() {
                    blk_had_hit = true;
                    stats.delivered_tokens += slen;
                    stats.delivered_bytes += buf.len();
                    selected_ids.push(sid);
                    delivered_texts.push(buf.clone());
                    rem -= slen;
                    if rem == 0 {
                        break;
                    }
                }
            }
            if !blk_had_hit {
                stats.false_positive_blocks += 1;
            }
        }
        stats.matched_segments = selected_ids.len();
        stats.finalize_telemetry();
        Ok((selected_ids, delivered_texts, stats))
    }

    fn exec_direct_scan_scoped_runs(
        &self,
        bs: &Bitstream,
        cue: &[u8],
        token_budget: usize,
        sc: &[u64],
        runs: &[(u32, usize, usize)],
        plan_name: &str,
        mut stats: LiteralSearchStats,
    ) -> Result<(Vec<u64>, Vec<Vec<u8>>, LiteralSearchStats), String> {
        stats.chosen_plan = plan_name.to_string();
        let full_finder = memmem::Finder::new(cue);
        let mut selected_ids = Vec::new();
        let mut delivered_texts = Vec::new();
        let mut rem = token_budget;
        let mut buf = Vec::new();

        for &(bid, st_i, en_i) in runs {
            if rem == 0 {
                break;
            }
            let mut any_fit = false;
            for &sid in &sc[st_i..en_i] {
                if let Some(slen) = self.seg_token_len(bs, sid) {
                    if slen <= rem {
                        any_fit = true;
                        break;
                    }
                }
            }
            if !any_fit {
                continue;
            }
            let (mut segs_in_blk, comp_bytes) = decode::decode_block_all_token_ids(bs, bid)?;
            segs_in_blk.sort_unstable_by_key(|(id, _)| *id);
            stats.blocks_decoded += 1;
            stats.compressed_bytes_decoded += comp_bytes;
            let mut blk_had_hit = false;
            for &sid in &sc[st_i..en_i] {
                if rem == 0 {
                    break;
                }
                let Some(slen) = self.seg_token_len(bs, sid) else {
                    continue;
                };
                if slen > rem {
                    continue;
                }
                if let Ok(pos) = segs_in_blk.binary_search_by_key(&sid, |(id, _)| *id) {
                    let tids = &segs_in_blk[pos].1;
                    self.reconstruct_bytes(sid, tids, &mut buf);
                    stats.segments_verified += 1;
                    if full_finder.find(&buf).is_some() {
                        blk_had_hit = true;
                        stats.delivered_tokens += slen;
                        stats.delivered_bytes += buf.len();
                        selected_ids.push(sid);
                        delivered_texts.push(buf.clone());
                        rem -= slen;
                    }
                }
            }
            if !blk_had_hit {
                stats.false_positive_blocks += 1;
            }
        }
        stats.matched_segments = selected_ids.len();
        stats.finalize_telemetry();
        Ok((selected_ids, delivered_texts, stats))
    }

    fn collect_scoped_budget_runs(
        &self,
        bs: &Bitstream,
        sc: &[u64],
        token_budget: usize,
        mgbf: &MultiGranByteFilter,
    ) -> (Vec<(u32, usize, usize, usize)>, Vec<u32>) {
        let mut runs: Vec<(u32, usize, usize, usize)> = Vec::new();
        let mut scope_slots: Vec<u32> = Vec::new();
        let mut idx = 0usize;
        while idx < sc.len() {
            let Some(bid) = self.seg_block_id(bs, sc[idx]) else {
                idx += 1;
                continue;
            };
            let mut end = idx + 1;
            while end < sc.len() && self.seg_block_id(bs, sc[end]) == Some(bid) {
                end += 1;
            }
            let mut fit_cnt = 0usize;
            for &sid in &sc[idx..end] {
                if let Some(slen) = self.seg_token_len(bs, sid) {
                    if slen <= token_budget {
                        fit_cnt += 1;
                    }
                }
            }
            if fit_cnt > 0 {
                runs.push((bid, idx, end, fit_cnt));
                if let Some(sl) = mgbf.slot_of_bid(bid) {
                    scope_slots.push(sl);
                }
            }
            idx = end;
        }
        scope_slots.sort_unstable();
        scope_slots.dedup();
        (runs, scope_slots)
    }

    fn search_literal_exact_budgeted_with_mask(
        &self,
        bs: &Bitstream,
        cue: &[u8],
        token_budget: usize,
        agent_scope: Option<&str>,
        allowed_sids_override: Option<&[u64]>,
        fallback_ratio: f64,
        precomputed_slot_mask: Option<&[u8]>,
    ) -> Result<(Vec<u64>, Vec<Vec<u8>>, LiteralSearchStats), String> {
        let mut stats = LiteralSearchStats::default();
        if cue.is_empty() || token_budget == 0 || self.total_segments == 0 {
            return Ok((Vec::new(), Vec::new(), stats));
        }

        // 1. Resolve allowed segment scope
        let owned_scope: Vec<u64>;
        let scope_slice: Option<&[u64]> = if let Some(s) = allowed_sids_override {
            let mut v = s.to_vec();
            v.sort_unstable();
            v.dedup();
            owned_scope = v;
            if owned_scope.is_empty() {
                return Ok((Vec::new(), Vec::new(), stats));
            }
            Some(&owned_scope)
        } else if let Some(agent_name) = agent_scope {
            match self.agent_to_sids.get(agent_name) {
                Some(v) if !v.is_empty() => Some(v.as_slice()),
                _ => {
                    if self.intern_table_incomplete {
                        return Err(format!(
                            "cannot resolve agent_scope '{}': legacy archive intern table is truncated; rebuild archive in R6 format or pass explicit allowed_sids",
                            agent_name
                        ));
                    }
                    return Ok((Vec::new(), Vec::new(), stats));
                }
            }
        } else {
            None
        };

        let scope_count = scope_slice.map(|s| s.len()).unwrap_or(self.total_segments);
        stats.scope_segments = scope_count;

        if !self.has_search_index || !self.has_exact_unigrams {
            return self.search_literal_direct_scan_impl(bs, cue, token_budget, scope_slice, stats);
        }

        let dense_n = bs.dense_seg_len.len();
        let mut scope_bits: Vec<u8> = Vec::new();
        let mut scope_set_sparse: HashMap<u64, ()> = HashMap::new();
        if let Some(sc) = scope_slice {
            if dense_n > 0 {
                scope_bits = vec![0u8; dense_n];
                for &sid in sc {
                    if (sid as usize) < dense_n {
                        scope_bits[sid as usize] = 1;
                    }
                }
            } else {
                for &sid in sc {
                    scope_set_sparse.insert(sid, ());
                }
            }
        }
        let in_scope = |sid: u64| -> bool {
            if scope_slice.is_none() {
                return true;
            }
            if !scope_bits.is_empty() {
                let s = sid as usize;
                s < scope_bits.len() && scope_bits[s] != 0
            } else {
                scope_set_sparse.contains_key(&sid)
            }
        };

        // 2. Select anchor window `q` (<= 24 bytes for long queries; full `cue` is verified!)
        let q: &[u8] = if cue.len() <= 24 {
            cue
        } else {
            self.select_rarest_window(bs, cue, 24)
        };
        let l = q.len();

        let fb_limit = ((scope_count as f64) * fallback_ratio.clamp(0.05, 1.0)).ceil() as usize;
        let fb_limit = fb_limit.max(16);

        // 3. Build Archive-Grounded Byte-Cover DAG on `q`
        let q_mask = byte_presence_mask(q);
        let q_finder = memmem::Finder::new(q);

        // M_full(0 -> L)
        let mut m_full: Vec<usize> = Vec::new();
        let mut df_full: usize = 0;
        for (idx, tok) in self.active.iter().enumerate() {
            if tok.bytes.len() >= l
                && (tok.mask & q_mask) == q_mask
                && q_finder.find(&tok.bytes).is_some()
            {
                m_full.push(idx);
                df_full += tok.df;
            }
        }

        // M_left[v] (0 -> v, 1 <= v < L): tokens ending with q[..v]
        let mut m_left: Vec<Vec<usize>> = vec![Vec::new(); l];
        let mut df_left: Vec<usize> = vec![0; l];
        for v in 1..l {
            let pat = &q[..v];
            let lb = pat[v - 1] as usize;
            let mut sum = 0usize;
            for &idx in &self.by_last[lb] {
                let tok = &self.active[idx as usize];
                if tok.bytes.ends_with(pat) {
                    m_left[v].push(idx as usize);
                    sum += tok.df;
                }
            }
            df_left[v] = sum;
        }

        // M_right[u] (u -> L, 1 <= u < L): tokens starting with q[u..]
        let mut m_right: Vec<Vec<usize>> = vec![Vec::new(); l];
        let mut df_right: Vec<usize> = vec![0; l];
        for u in 1..l {
            let pat = &q[u..];
            let fb = pat[0] as usize;
            let mut sum = 0usize;
            for &idx in &self.by_first[fb] {
                let tok = &self.active[idx as usize];
                if tok.bytes.starts_with(pat) {
                    m_right[u].push(idx as usize);
                    sum += tok.df;
                }
            }
            df_right[u] = sum;
        }

        // M_mid[u][v] (0 < u < v < L): exact active token IDs (Vec for duplicate-byte safety)
        let mut m_mid: Vec<Vec<&[u32]>> = vec![vec![&[]; l]; l];
        for u in 1..l {
            for v in (u + 1)..l {
                if let Some(tids) = self.exact_map.get(&q[u..v]) {
                    m_mid[u][v] = tids.as_slice();
                }
            }
        }

        // 4. Compute Provably Complete Candidate Set across m = 1, 2, 3, >= 4
        let mut use_fallback = false;
        let mut cand_seen: Vec<u8> = if dense_n > 0 {
            vec![0u8; dense_n]
        } else {
            Vec::new()
        };
        let mut cands: Vec<u64> = Vec::new();
        let mut sparse_seen: HashMap<u64, ()> = HashMap::new();

        let mut stamp: Vec<u32> = if dense_n > 0 {
            vec![0u32; dense_n]
        } else {
            Vec::new()
        };
        let mut stamp_ver: u32 = 0;

        let mut cand_cnt: usize = 0;
        let mut add_cand = |sid: u64, cands_vec: &mut Vec<u64>, cnt: &mut usize| {
            if !in_scope(sid) {
                return;
            }
            if !cand_seen.is_empty() {
                let s = sid as usize;
                if s < cand_seen.len() && cand_seen[s] == 0 {
                    cand_seen[s] = 1;
                    cands_vec.push(sid);
                    *cnt += 1;
                }
            } else if sparse_seen.insert(sid, ()).is_none() {
                cands_vec.push(sid);
                *cnt += 1;
            }
        };

        let max_posting_work = if scope_slice.is_some() {
            (scope_count * 128).max(8192)
        } else {
            (self.total_segments * 4).max(32768)
        };
        let mut posting_work: usize = 0;

        // --- Layer m = 1 ---
        if scope_slice.is_none() && df_full > fb_limit * 2 {
            use_fallback = true;
        } else if posting_work + df_full > max_posting_work {
            use_fallback = true;
        } else {
            posting_work += df_full;
            for &idx in &m_full {
                for sid in unigram_list(bs, self.active[idx].tid) {
                    add_cand(sid, &mut cands, &mut cand_cnt);
                }
            }
            if cand_cnt > fb_limit {
                use_fallback = true;
            }
        }

        // --- Layer m = 2: splits v in 1..L ---
        if !use_fallback {
            for v in 1..l {
                if m_left[v].is_empty() || m_right[v].is_empty() {
                    continue;
                }
                let nl = m_left[v].len();
                let nr = m_right[v].len();
                if nl * nr <= 64 {
                    for &li in &m_left[v] {
                        let t1 = self.active[li].tid;
                        for &ri in &m_right[v] {
                            let t2 = self.active[ri].tid;
                            let ub = self.bigram_ub(bs, t1, t2);
                            if ub == 0 {
                                continue;
                            }
                            if posting_work + ub > max_posting_work {
                                use_fallback = true;
                                break;
                            }
                            posting_work += ub;
                            for sid in self.bigram_postings(bs, t1, t2) {
                                add_cand(sid, &mut cands, &mut cand_cnt);
                            }
                        }
                        if use_fallback {
                            break;
                        }
                    }
                } else {
                    let (small_idxs, small_df, big_idxs, big_df) = if df_left[v] <= df_right[v] {
                        (&m_left[v], df_left[v], &m_right[v], df_right[v])
                    } else {
                        (&m_right[v], df_right[v], &m_left[v], df_left[v])
                    };
                    if posting_work + small_df > max_posting_work {
                        use_fallback = true;
                        break;
                    }
                    posting_work += small_df;

                    if !stamp.is_empty() && big_df <= max_posting_work.saturating_sub(posting_work)
                    {
                        stamp_ver = stamp_ver.wrapping_add(1);
                        if stamp_ver == 0 {
                            stamp.fill(0);
                            stamp_ver = 1;
                        }
                        let mut small_cnt = 0usize;
                        for &si in small_idxs {
                            for sid in unigram_list(bs, self.active[si].tid) {
                                if in_scope(sid) {
                                    let s = sid as usize;
                                    if s < stamp.len() && stamp[s] != stamp_ver {
                                        stamp[s] = stamp_ver;
                                        small_cnt += 1;
                                    }
                                }
                            }
                        }
                        if small_cnt > 0 {
                            posting_work += big_df;
                            for &bi in big_idxs {
                                for sid in unigram_list(bs, self.active[bi].tid) {
                                    let s = sid as usize;
                                    if s < stamp.len() && stamp[s] == stamp_ver {
                                        add_cand(sid, &mut cands, &mut cand_cnt);
                                    }
                                }
                            }
                        }
                    } else {
                        for &si in small_idxs {
                            for sid in unigram_list(bs, self.active[si].tid) {
                                add_cand(sid, &mut cands, &mut cand_cnt);
                            }
                        }
                    }
                }
                if use_fallback || cand_cnt > fb_limit {
                    use_fallback = true;
                    break;
                }
            }
        }

        // --- Layer m = 3: single interior token t_mid in M_mid[u][v] (0 < u < v < L) ---
        if !use_fallback {
            for u in 1..l {
                if m_left[u].is_empty() {
                    continue;
                }
                for v in (u + 1)..l {
                    if m_right[v].is_empty() || m_mid[u][v].is_empty() {
                        continue;
                    }
                    for &t_mid in m_mid[u][v] {
                        let d_mid = unigram_df(bs, t_mid);
                        if d_mid == 0 {
                            continue;
                        }
                        let mut cur: Vec<u64> = if m_left[u].len() <= 32 {
                            let mut acc = Vec::new();
                            for &li in &m_left[u] {
                                let t1 = self.active[li].tid;
                                let ub = self.bigram_ub(bs, t1, t_mid);
                                if ub == 0 {
                                    continue;
                                }
                                if posting_work + ub > max_posting_work {
                                    use_fallback = true;
                                    break;
                                }
                                posting_work += ub;
                                acc.extend(self.bigram_postings(bs, t1, t_mid));
                            }
                            if use_fallback {
                                break;
                            }
                            acc.sort_unstable();
                            acc.dedup();
                            acc
                        } else if m_right[v].len() <= 32 {
                            let mut acc = Vec::new();
                            for &ri in &m_right[v] {
                                let t2 = self.active[ri].tid;
                                let ub = self.bigram_ub(bs, t_mid, t2);
                                if ub == 0 {
                                    continue;
                                }
                                if posting_work + ub > max_posting_work {
                                    use_fallback = true;
                                    break;
                                }
                                posting_work += ub;
                                acc.extend(self.bigram_postings(bs, t_mid, t2));
                            }
                            if use_fallback {
                                break;
                            }
                            acc.sort_unstable();
                            acc.dedup();
                            acc
                        } else {
                            if posting_work + d_mid > max_posting_work {
                                use_fallback = true;
                                break;
                            }
                            posting_work += d_mid;
                            unigram_list(bs, t_mid)
                        };

                        if cur.is_empty() {
                            continue;
                        }
                        if m_left[u].len() <= 32 && m_right[v].len() <= 32 {
                            let mut r_acc = Vec::new();
                            let mut r_complete = true;
                            for &ri in &m_right[v] {
                                let t2 = self.active[ri].tid;
                                let ub = self.bigram_ub(bs, t_mid, t2);
                                if ub == 0 {
                                    continue;
                                }
                                if posting_work + ub > max_posting_work {
                                    r_complete = false;
                                    break;
                                }
                                posting_work += ub;
                                r_acc.extend(self.bigram_postings(bs, t_mid, t2));
                            }
                            if r_complete {
                                r_acc.sort_unstable();
                                r_acc.dedup();
                                cur = intersect_sorted(&cur, &r_acc);
                            }
                        }

                        for sid in cur {
                            add_cand(sid, &mut cands, &mut cand_cnt);
                        }
                        if cand_cnt > fb_limit {
                            use_fallback = true;
                            break;
                        }
                    }
                    if use_fallback {
                        break;
                    }
                }
                if use_fallback {
                    break;
                }
            }
        }

        // --- Layer m >= 4: Exact Interior-Bigram Line-Graph Dinic Min-Cut ---
        if !use_fallback && l >= 4 {
            let mut nodes: Vec<(usize, usize, usize, u32, u32, usize, Option<Vec<u64>>)> = Vec::new();
            let mut pair_to_nodes: HashMap<(usize, usize, u32), Vec<usize>> = HashMap::new();
            for u in 1..l {
                for v in (u + 1)..l {
                    if m_mid[u][v].is_empty() {
                        continue;
                    }
                    for &t1 in m_mid[u][v] {
                        for w in (v + 1)..l {
                            if m_mid[v][w].is_empty() {
                                continue;
                            }
                            for &t2 in m_mid[v][w] {
                                let ub = self.bigram_ub(bs, t1, t2);
                                if ub == 0 {
                                    continue;
                                }
                                // When unindexed & compact (e.g. FPB-pruned min(df1) <= 512),
                                // compute exact P1(t1) ∩ P1(t2) (and scope-filter!) so phantom
                                // non-occurring splits vanish with weight 0 before Dinic runs!
                                let (exact_cap, cached_list) = if bigram_df_if_indexed(bs, t1, t2).is_none()
                                    && unigram_df(bs, t1) + unigram_df(bs, t2) <= 8192
                                {
                                    let mut lst = self.bigram_postings(bs, t1, t2);
                                    if scope_slice.is_some() {
                                        lst.retain(|&sid| in_scope(sid));
                                    }
                                    let c = lst.len();
                                    (c, Some(lst))
                                } else {
                                    (ub, None)
                                };
                                if exact_cap == 0 {
                                    continue;
                                }
                                let nid = nodes.len();
                                nodes.push((u, v, w, t1, t2, exact_cap, cached_list));
                                pair_to_nodes.entry((u, v, t1)).or_default().push(nid);
                            }
                        }
                    }
                }
            }

            if !nodes.is_empty() {
                let k = nodes.len();
                let src = 2 * k;
                let snk = 2 * k + 1;
                let inf = usize::MAX / 4;
                let mut dinic = Dinic::new(2 * k + 2);

                for (i, &(u, v, w, _t1, t2, cap, _)) in nodes.iter().enumerate() {
                    let n_in = 2 * i;
                    let n_out = 2 * i + 1;
                    dinic.add_edge(n_in, n_out, cap);
                    if !m_left[u].is_empty() {
                        dinic.add_edge(src, n_in, inf);
                    }
                    if !m_right[w].is_empty() {
                        dinic.add_edge(n_out, snk, inf);
                    }
                    if let Some(nexts) = pair_to_nodes.get(&(v, w, t2)) {
                        for &j in nexts {
                            dinic.add_edge(n_out, 2 * j, inf);
                        }
                    }
                }

                let flow = dinic.max_flow(src, snk);
                if flow > 0 {
                    if scope_slice.is_none() && flow > fb_limit * 2 {
                        use_fallback = true;
                    } else if posting_work + flow > max_posting_work {
                        use_fallback = true;
                    } else {
                        let reach = dinic.reachable_from(src);
                        for (i, &(_u, _v, _w, t1, t2, _cap, ref cached)) in nodes.iter().enumerate() {
                            if reach[2 * i] && !reach[2 * i + 1] {
                                if let Some(ref lst) = cached {
                                    for &sid in lst {
                                        add_cand(sid, &mut cands, &mut cand_cnt);
                                    }
                                } else {
                                    for sid in self.bigram_postings(bs, t1, t2) {
                                        add_cand(sid, &mut cands, &mut cand_cnt);
                                    }
                                }
                            }
                        }
                        if cand_cnt > fb_limit {
                            use_fallback = true;
                        }
                    }
                }
            }
        }

        // Always include non-roundtrip UTF-8 residual segments
        if !use_fallback && !self.residual_sids.is_empty() {
            for &sid in &self.residual_sids {
                add_cand(sid, &mut cands, &mut cand_cnt);
            }
        }

        // 5. Execute Budgeted Exact Literal Verification & Delivery (with MultiGranByteFilter or Per-Block 3-Gram Bloom)
        let owned_mgbf_mask: Vec<u8>;
        let active_slot_mask: Option<&[u8]> = if let Some(m) = precomputed_slot_mask {
            Some(m)
        } else if let Some(ref mgbf) = self.multi_gran_filter {
            match mgbf.filter_slots(cue, None) {
                ByteFilterResult::ZeroReject { reason } => {
                    stats.chosen_plan = reason.into();
                    stats.blocks_bloom_rejected = mgbf.num_blocks;
                    stats.finalize_telemetry();
                    return Ok((Vec::new(), Vec::new(), stats));
                }
                ByteFilterResult::Candidates { slots, .. } => {
                    let mut m = vec![0u8; mgbf.num_blocks];
                    for s in slots {
                        if (s as usize) < m.len() {
                            m[s as usize] = 1;
                        }
                    }
                    owned_mgbf_mask = m;
                    Some(&owned_mgbf_mask)
                }
                ByteFilterResult::PassAll => None,
            }
        } else {
            None
        };

        let full_finder = memmem::Finder::new(cue);
        let probes: Vec<(usize, u64)> = if active_slot_mask.is_none() {
            self.trigram_filter
                .as_ref()
                .map(|tf| tf.compile_probes(cue))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let has_bloom = active_slot_mask.is_some() || !probes.is_empty();
        let block_passes_filter = |bid: u32| -> bool {
            if let Some(mask) = active_slot_mask {
                if let Some(ref mgbf) = self.multi_gran_filter {
                    if let Some(sl) = mgbf.slot_of_bid(bid) {
                        return (sl as usize) < mask.len() && mask[sl as usize] != 0;
                    }
                }
            }
            if let Some(ref tf) = self.trigram_filter {
                if !probes.is_empty() && !tf.may_contain(bid, &probes) {
                    return false;
                }
            }
            true
        };
        let mut selected_ids: Vec<u64> = Vec::new();
        let mut delivered_texts: Vec<Vec<u8>> = Vec::new();
        let mut rem = token_budget;
        let mut buf: Vec<u8> = Vec::new();

        if use_fallback {
            stats.used_fallback = true;
            stats.cover_candidates = scope_count;
            stats.chosen_plan = if active_slot_mask.is_some() {
                "FallbackBlockScan+MGBF".into()
            } else if has_bloom {
                "FallbackBlockScan+Bloom".into()
            } else {
                "FallbackBlockScan".into()
            };

            if let Some(sc) = scope_slice {
                let mut cached_blk: Option<(u32, Vec<(u64, Vec<u32>)>)> = None;
                let mut last_rej_blk: Option<u32> = None;
                let mut blk_had_hit = false;
                for &sid in sc {
                    if rem == 0 {
                        break;
                    }
                    let Some(slen) = self.seg_token_len(bs, sid) else {
                        continue;
                    };
                    if slen > rem {
                        continue;
                    }
                    let Some(bid) = self.seg_block_id(bs, sid) else {
                        continue;
                    };
                    if last_rej_blk == Some(bid) {
                        continue;
                    }
                    if cached_blk.as_ref().map(|(b, _)| *b) != Some(bid) {
                        if !block_passes_filter(bid) {
                            stats.blocks_bloom_rejected += 1;
                            last_rej_blk = Some(bid);
                            continue;
                        }
                        if cached_blk.is_some() && !blk_had_hit {
                            stats.false_positive_blocks += 1;
                        }
                        let (mut segs_in_blk, comp_bytes) =
                            decode::decode_block_all_token_ids(bs, bid)?;
                        segs_in_blk.sort_unstable_by_key(|(id, _)| *id);
                        stats.blocks_decoded += 1;
                        stats.compressed_bytes_decoded += comp_bytes;
                        if has_bloom {
                            stats.bloom_surviving_blocks += 1;
                        }
                        cached_blk = Some((bid, segs_in_blk));
                        blk_had_hit = false;
                    }
                    if let Some((_, ref segs_in_blk)) = cached_blk {
                        if let Ok(pos) = segs_in_blk.binary_search_by_key(&sid, |(id, _)| *id) {
                            let tids = &segs_in_blk[pos].1;
                            self.reconstruct_bytes(sid, tids, &mut buf);
                            stats.segments_verified += 1;
                            if full_finder.find(&buf).is_some() {
                                blk_had_hit = true;
                                stats.delivered_tokens += slen;
                                stats.delivered_bytes += buf.len();
                                selected_ids.push(sid);
                                delivered_texts.push(buf.clone());
                                rem -= slen;
                            }
                        }
                    }
                }
                if cached_blk.is_some() && !blk_had_hit {
                    stats.false_positive_blocks += 1;
                }
            } else {
                for &(bid, min_l) in &self.blocks_ordered {
                    if rem == 0 {
                        break;
                    }
                    if min_l as usize > rem {
                        continue;
                    }
                    if !block_passes_filter(bid) {
                        stats.blocks_bloom_rejected += 1;
                        continue;
                    }
                    let (mut segs_in_blk, comp_bytes) =
                        decode::decode_block_all_token_ids(bs, bid)?;
                    segs_in_blk.sort_unstable_by_key(|(id, _)| *id);
                    stats.blocks_decoded += 1;
                    stats.compressed_bytes_decoded += comp_bytes;
                    if has_bloom {
                        stats.bloom_surviving_blocks += 1;
                    }
                    let mut blk_had_hit = false;
                    for (sid, tids) in segs_in_blk {
                        let slen = tids.len();
                        if slen > rem {
                            continue;
                        }
                        self.reconstruct_bytes(sid, &tids, &mut buf);
                        stats.segments_verified += 1;
                        if full_finder.find(&buf).is_some() {
                            blk_had_hit = true;
                            stats.delivered_tokens += slen;
                            stats.delivered_bytes += buf.len();
                            selected_ids.push(sid);
                            delivered_texts.push(buf.clone());
                            rem -= slen;
                            if rem == 0 {
                                break;
                            }
                        }
                    }
                    if !blk_had_hit {
                        stats.false_positive_blocks += 1;
                    }
                }
            }
        } else {
            cands.sort_unstable();
            stats.cover_candidates = cands.len();
            stats.chosen_plan = if active_slot_mask.is_some() {
                "ByteCoverDAG+MGBF".into()
            } else if has_bloom {
                "ByteCoverDAG+Bloom".into()
            } else {
                "ByteCoverDAG".into()
            };

            let mut cached_blk: Option<(u32, Vec<(u64, Vec<u32>)>)> = None;
            let mut last_rej_blk: Option<u32> = None;
            let mut blk_had_hit = false;
            for sid in cands {
                if rem == 0 {
                    break;
                }
                let Some(slen) = self.seg_token_len(bs, sid) else {
                    continue;
                };
                if slen > rem {
                    continue;
                }
                let Some(bid) = self.seg_block_id(bs, sid) else {
                    continue;
                };
                if last_rej_blk == Some(bid) {
                    continue;
                }
                if cached_blk.as_ref().map(|(b, _)| *b) != Some(bid) {
                    if !block_passes_filter(bid) {
                        stats.blocks_bloom_rejected += 1;
                        last_rej_blk = Some(bid);
                        continue;
                    }
                    if cached_blk.is_some() && !blk_had_hit {
                        stats.false_positive_blocks += 1;
                    }
                    let (mut segs_in_blk, comp_bytes) =
                        decode::decode_block_all_token_ids(bs, bid)?;
                    segs_in_blk.sort_unstable_by_key(|(id, _)| *id);
                    stats.blocks_decoded += 1;
                    stats.compressed_bytes_decoded += comp_bytes;
                    if has_bloom {
                        stats.bloom_surviving_blocks += 1;
                    }
                    cached_blk = Some((bid, segs_in_blk));
                    blk_had_hit = false;
                }
                if let Some((_, ref segs_in_blk)) = cached_blk {
                    if let Ok(pos) = segs_in_blk.binary_search_by_key(&sid, |(id, _)| *id) {
                        let tids = &segs_in_blk[pos].1;
                        self.reconstruct_bytes(sid, tids, &mut buf);
                        stats.segments_verified += 1;
                        if full_finder.find(&buf).is_some() {
                            blk_had_hit = true;
                            stats.delivered_tokens += slen;
                            stats.delivered_bytes += buf.len();
                            selected_ids.push(sid);
                            delivered_texts.push(buf.clone());
                            rem -= slen;
                        }
                    }
                }
            }
            if cached_blk.is_some() && !blk_had_hit {
                stats.false_positive_blocks += 1;
            }
        }

        stats.matched_segments = selected_ids.len();
        stats.finalize_telemetry();
        Ok((selected_ids, delivered_texts, stats))
    }

    /// Improvement 1 + 3 Coupled: Scope- and Bloom-Aware Planned Literal Search.
    /// Avoids paying the ~1.2 ms active-vocabulary Byte-Cover DAG setup cost whenever:
    ///   (a) The scope touches few blocks (`<= small_scope_blk_cap`, e.g., contiguous K=30..100), OR
    ///   (b) The per-block byte 3-gram Bloom filter leaves 0 surviving blocks (`BloomZeroReject`), OR
    ///   (c) The Bloom filter leaves `<= bloom_direct_blk_cap` surviving blocks (`BloomDirectScan`).
    /// Otherwise delegates to the provably complete Byte-Cover Min-Cut DAG + Bloom-filtered decode.
    /// Guarantees 100% bit-for-bit identical `(selected_ids, delivered_texts)` to plaintext `memmem`.
    pub fn search_literal_planned_budgeted(
        &self,
        bs: &Bitstream,
        cue: &[u8],
        token_budget: usize,
        agent_scope: Option<&str>,
        allowed_sids_override: Option<&[u64]>,
        fallback_ratio: f64,
        bloom_direct_blk_cap: usize,
    ) -> Result<(Vec<u64>, Vec<Vec<u8>>, LiteralSearchStats), String> {
        let mut stats = LiteralSearchStats::default();
        if cue.is_empty() || token_budget == 0 || self.total_segments == 0 {
            stats.chosen_plan = "ZeroEmpty".into();
            return Ok((Vec::new(), Vec::new(), stats));
        }

        // 1. Resolve normalized scope
        let owned_scope: Vec<u64>;
        let scope_slice: Option<&[u64]> = if let Some(s) = allowed_sids_override {
            if s.is_empty() {
                stats.chosen_plan = "ZeroEmpty".into();
                return Ok((Vec::new(), Vec::new(), stats));
            }
            if s.windows(2).all(|w| w[0] < w[1]) {
                Some(s)
            } else {
                let mut v = s.to_vec();
                v.sort_unstable();
                v.dedup();
                owned_scope = v;
                Some(&owned_scope)
            }
        } else if let Some(agent_name) = agent_scope {
            match self.agent_to_sids.get(agent_name) {
                Some(v) if !v.is_empty() => Some(v.as_slice()),
                _ => {
                    if self.intern_table_incomplete {
                        return Err(format!(
                            "cannot resolve agent_scope '{}': legacy archive intern table is truncated; rebuild archive in R6 format or pass explicit allowed_sids",
                            agent_name
                        ));
                    }
                    stats.chosen_plan = "ZeroEmpty".into();
                    return Ok((Vec::new(), Vec::new(), stats));
                }
            }
        } else {
            None
        };

        let scope_count = scope_slice.map(|s| s.len()).unwrap_or(self.total_segments);
        stats.scope_segments = scope_count;

        if !self.has_search_index || !self.has_exact_unigrams {
            return self.search_literal_direct_scan_impl(bs, cue, token_budget, scope_slice, stats);
        }

        // R4 P0-2 Fast Path when MultiGranByteFilter is attached
        if let Some(ref mgbf) = self.multi_gran_filter {
            if let Some(sc) = scope_slice {
                let (runs, scope_slots) = self.collect_scoped_budget_runs(bs, sc, token_budget, mgbf);
                if scope_slots.is_empty() {
                    stats.chosen_plan = "ZeroBudgetReject".into();
                    stats.finalize_telemetry();
                    return Ok((Vec::new(), Vec::new(), stats));
                }
                match mgbf.filter_slots(cue, Some(&scope_slots)) {
                    ByteFilterResult::ZeroReject { reason } => {
                        stats.chosen_plan = reason.into();
                        stats.blocks_bloom_rejected = scope_slots.len();
                        stats.finalize_telemetry();
                        return Ok((Vec::new(), Vec::new(), stats));
                    }
                    ByteFilterResult::Candidates {
                        slots,
                        is_exact_for_cue,
                        filter_mode,
                    } => {
                        let mut mask = vec![0u8; mgbf.num_blocks];
                        for &s in &slots {
                            if (s as usize) < mask.len() {
                                mask[s as usize] = 1;
                            }
                        }
                        let filt_runs: Vec<(u32, usize, usize)> = runs
                            .iter()
                            .filter_map(|&(bid, st_i, en_i, _)| {
                                mgbf.slot_of_bid(bid).and_then(|sl| {
                                    if (sl as usize) < mask.len() && mask[sl as usize] != 0 {
                                        Some((bid, st_i, en_i))
                                    } else {
                                        None
                                    }
                                })
                            })
                            .collect();
                        stats.bloom_surviving_blocks = filt_runs.len();
                        stats.blocks_bloom_rejected =
                            scope_slots.len().saturating_sub(slots.len());
                        if filt_runs.is_empty() {
                            stats.chosen_plan = "ZeroBudgetReject".into();
                            stats.finalize_telemetry();
                            return Ok((Vec::new(), Vec::new(), stats));
                        }
                        let force_exact_direct = is_exact_for_cue && bloom_direct_blk_cap > 0;
                        if force_exact_direct || filt_runs.len() <= bloom_direct_blk_cap {
                            let plan = if is_exact_for_cue {
                                format!("ExactDirect_{}", filter_mode)
                            } else {
                                format!("MGBFDirect_{}", filter_mode)
                            };
                            return self.exec_direct_scan_scoped_runs(
                                bs,
                                cue,
                                token_budget,
                                sc,
                                &filt_runs,
                                &plan,
                                stats,
                            );
                        }
                        return self.search_literal_exact_budgeted_with_mask(
                            bs,
                            cue,
                            token_budget,
                            agent_scope,
                            scope_slice,
                            fallback_ratio,
                            Some(&mask),
                        );
                    }
                    ByteFilterResult::PassAll => {
                        if runs.len() <= 10 && bloom_direct_blk_cap > 0 {
                            let plain_runs: Vec<(u32, usize, usize)> =
                                runs.into_iter().map(|(b, s, e, _)| (b, s, e)).collect();
                            stats.bloom_surviving_blocks = plain_runs.len();
                            return self.exec_direct_scan_scoped_runs(
                                bs,
                                cue,
                                token_budget,
                                sc,
                                &plain_runs,
                                "SmallScopeDirectScan",
                                stats,
                            );
                        }
                    }
                }
            } else if self.blocks_monotonic {
                match mgbf.filter_slots(cue, None) {
                    ByteFilterResult::ZeroReject { reason } => {
                        stats.chosen_plan = reason.into();
                        stats.blocks_bloom_rejected = mgbf.num_blocks;
                        stats.finalize_telemetry();
                        return Ok((Vec::new(), Vec::new(), stats));
                    }
                    ByteFilterResult::Candidates {
                        slots,
                        is_exact_for_cue,
                        filter_mode,
                    } => {
                        let eligible: Vec<u32> = slots
                            .into_iter()
                            .filter(|&s| {
                                (s as usize) < self.blocks_ordered_meta.len()
                                    && (self.blocks_ordered_meta[s as usize].1 as usize)
                                        <= token_budget
                            })
                            .collect();
                        stats.bloom_surviving_blocks = eligible.len();
                        stats.blocks_bloom_rejected =
                            mgbf.num_blocks.saturating_sub(eligible.len());
                        if eligible.is_empty() {
                            stats.chosen_plan = "ZeroBudgetReject".into();
                            stats.finalize_telemetry();
                            return Ok((Vec::new(), Vec::new(), stats));
                        }
                        let force_exact_direct = is_exact_for_cue && bloom_direct_blk_cap > 0;
                        if force_exact_direct || eligible.len() <= bloom_direct_blk_cap {
                            let plan = if is_exact_for_cue {
                                format!("ExactDirect_{}", filter_mode)
                            } else {
                                format!("MGBFDirect_{}", filter_mode)
                            };
                            return self.exec_direct_scan_unscoped_slots(
                                bs,
                                cue,
                                token_budget,
                                &eligible,
                                &plan,
                                stats,
                            );
                        }
                        let mut mask = vec![0u8; mgbf.num_blocks];
                        for &s in &eligible {
                            mask[s as usize] = 1;
                        }
                        return self.search_literal_exact_budgeted_with_mask(
                            bs,
                            cue,
                            token_budget,
                            agent_scope,
                            scope_slice,
                            fallback_ratio,
                            Some(&mask),
                        );
                    }
                    ByteFilterResult::PassAll => {}
                }
            }
            return self.search_literal_exact_budgeted_with_mask(
                bs,
                cue,
                token_budget,
                agent_scope,
                scope_slice,
                fallback_ratio,
                None,
            );
        }

        let probes: Vec<(usize, u64)> = self
            .trigram_filter
            .as_ref()
            .map(|tf| tf.compile_probes(cue))
            .unwrap_or_default();
        let tf_opt = if !probes.is_empty() {
            self.trigram_filter.as_ref()
        } else {
            None
        };

        let direct_cap = bloom_direct_blk_cap;

        // 2. Scoped Fast Path: single O(|scope|) pass checking touched blocks + Bloom filter
        if let Some(sc) = scope_slice {
            // Collect surviving (block_id, sid_range_in_sc) runs if total distinct surviving blocks <= direct_cap
            let mut runs: Vec<(u32, usize, usize)> = Vec::new();
            let mut total_touched_blks = 0usize;
            let mut surviving_blks = 0usize;
            let mut rejected_blks = 0usize;
            let mut exceeded_cap = false;

            let mut idx = 0usize;
            while idx < sc.len() {
                let Some(bid) = self.seg_block_id(bs, sc[idx]) else {
                    idx += 1;
                    continue;
                };
                let mut end = idx + 1;
                while end < sc.len() {
                    if self.seg_block_id(bs, sc[end]) == Some(bid) {
                        end += 1;
                    } else {
                        break;
                    }
                }
                total_touched_blks += 1;
                let may_hit = match tf_opt {
                    Some(tf) => tf.may_contain(bid, &probes),
                    None => true,
                };
                if !may_hit {
                    rejected_blks += 1;
                } else {
                    surviving_blks += 1;
                    if surviving_blks <= direct_cap {
                        runs.push((bid, idx, end));
                    } else {
                        exceeded_cap = true;
                        break;
                    }
                }
                idx = end;
            }

            if !exceeded_cap {
                stats.blocks_bloom_rejected = rejected_blks;
                stats.bloom_surviving_blocks = surviving_blks;
                if surviving_blks == 0 {
                    stats.chosen_plan = "BloomZeroReject".into();
                    stats.finalize_telemetry();
                    return Ok((Vec::new(), Vec::new(), stats));
                }
                let use_direct = if tf_opt.is_some() {
                    true
                } else {
                    // Without Bloom: only bypass DAG on genuinely small scopes (<= 10 touched blocks)
                    total_touched_blks <= 10
                };
                if use_direct {
                    stats.chosen_plan = if tf_opt.is_some() {
                        "BloomDirectScan".into()
                    } else {
                        "SmallScopeDirectScan".into()
                    };
                    let full_finder = memmem::Finder::new(cue);
                    let mut selected_ids = Vec::new();
                    let mut delivered_texts = Vec::new();
                    let mut rem = token_budget;
                    let mut buf = Vec::new();

                    for (bid, st_i, en_i) in runs {
                        if rem == 0 {
                            break;
                        }
                        // Check if any segment in this run fits remaining budget before Zstd decode
                        let mut any_fit = false;
                        for &sid in &sc[st_i..en_i] {
                            if let Some(slen) = self.seg_token_len(bs, sid) {
                                if slen <= rem {
                                    any_fit = true;
                                    break;
                                }
                            }
                        }
                        if !any_fit {
                            continue;
                        }
                        let (mut segs_in_blk, comp_bytes) =
                            decode::decode_block_all_token_ids(bs, bid)?;
                        segs_in_blk.sort_unstable_by_key(|(id, _)| *id);
                        stats.blocks_decoded += 1;
                        stats.compressed_bytes_decoded += comp_bytes;
                        let mut blk_had_hit = false;
                        for &sid in &sc[st_i..en_i] {
                            if rem == 0 {
                                break;
                            }
                            let Some(slen) = self.seg_token_len(bs, sid) else {
                                continue;
                            };
                            if slen > rem {
                                continue;
                            }
                            if let Ok(pos) = segs_in_blk.binary_search_by_key(&sid, |(id, _)| *id) {
                                let tids = &segs_in_blk[pos].1;
                                self.reconstruct_bytes(sid, tids, &mut buf);
                                stats.segments_verified += 1;
                                if full_finder.find(&buf).is_some() {
                                    blk_had_hit = true;
                                    stats.delivered_tokens += slen;
                                    stats.delivered_bytes += buf.len();
                                    selected_ids.push(sid);
                                    delivered_texts.push(buf.clone());
                                    rem -= slen;
                                }
                            }
                        }
                        if !blk_had_hit {
                            stats.false_positive_blocks += 1;
                        }
                    }
                    stats.matched_segments = selected_ids.len();
                    stats.finalize_telemetry();
                    return Ok((selected_ids, delivered_texts, stats));
                }
            }
        } else if let Some(tf) = tf_opt {
            // 3. Unscoped Fast Path with Bloom active (~14 us to probe all 2,763 blocks of 10M!)
            if self.blocks_monotonic {
                let mut surviving: Vec<(u32, u32)> = Vec::new();
                let mut rejected = 0usize;
                let mut exceeded_cap = false;
                for &(bid, min_l) in &self.blocks_ordered {
                    if !tf.may_contain(bid, &probes) {
                        rejected += 1;
                    } else if surviving.len() < direct_cap {
                        surviving.push((bid, min_l));
                    } else {
                        exceeded_cap = true;
                        break;
                    }
                }
                if !exceeded_cap {
                    stats.blocks_bloom_rejected = rejected;
                    stats.bloom_surviving_blocks = surviving.len();
                    if surviving.is_empty() {
                        stats.chosen_plan = "BloomZeroReject".into();
                        stats.finalize_telemetry();
                        return Ok((Vec::new(), Vec::new(), stats));
                    }
                    stats.chosen_plan = "BloomDirectScan".into();
                    let full_finder = memmem::Finder::new(cue);
                    let mut selected_ids = Vec::new();
                    let mut delivered_texts = Vec::new();
                    let mut rem = token_budget;
                    let mut buf = Vec::new();
                    for (bid, min_l) in surviving {
                        if rem == 0 {
                            break;
                        }
                        if (min_l as usize) > rem {
                            continue;
                        }
                        let (mut segs_in_blk, comp_bytes) =
                            decode::decode_block_all_token_ids(bs, bid)?;
                        segs_in_blk.sort_unstable_by_key(|(id, _)| *id);
                        stats.blocks_decoded += 1;
                        stats.compressed_bytes_decoded += comp_bytes;
                        let mut blk_had_hit = false;
                        for (sid, tids) in segs_in_blk {
                            let slen = tids.len();
                            if slen > rem {
                                continue;
                            }
                            self.reconstruct_bytes(sid, &tids, &mut buf);
                            stats.segments_verified += 1;
                            if full_finder.find(&buf).is_some() {
                                blk_had_hit = true;
                                stats.delivered_tokens += slen;
                                stats.delivered_bytes += buf.len();
                                selected_ids.push(sid);
                                delivered_texts.push(buf.clone());
                                rem -= slen;
                                if rem == 0 {
                                    break;
                                }
                            }
                        }
                        if !blk_had_hit {
                            stats.false_positive_blocks += 1;
                        }
                    }
                    stats.matched_segments = selected_ids.len();
                    stats.finalize_telemetry();
                    return Ok((selected_ids, delivered_texts, stats));
                }
            }
        }

        // 4. General Path: Provably Complete Byte-Cover Min-Cut DAG + Bloom-Filtered Block Decode
        self.search_literal_exact_budgeted(
            bs,
            cue,
            token_budget,
            agent_scope,
            scope_slice,
            fallback_ratio,
        )
    }

    /// Direct Bloom + Zstd block scan used unconditionally when `!has_search_index`
    /// or `!has_exact_unigrams` (or when `PureBloomZstd` mode is active).
    fn search_literal_direct_scan_impl(
        &self,
        bs: &Bitstream,
        cue: &[u8],
        token_budget: usize,
        scope_slice: Option<&[u64]>,
        mut stats: LiteralSearchStats,
    ) -> Result<(Vec<u64>, Vec<Vec<u8>>, LiteralSearchStats), String> {
        if let Some(ref mgbf) = self.multi_gran_filter {
            if let Some(sc) = scope_slice {
                let (runs, scope_slots) = self.collect_scoped_budget_runs(bs, sc, token_budget, mgbf);
                if scope_slots.is_empty() {
                    stats.chosen_plan = "ZeroBudgetReject".into();
                    stats.finalize_telemetry();
                    return Ok((Vec::new(), Vec::new(), stats));
                }
                match mgbf.filter_slots(cue, Some(&scope_slots)) {
                    ByteFilterResult::ZeroReject { reason } => {
                        stats.chosen_plan = reason.into();
                        stats.blocks_bloom_rejected = scope_slots.len();
                        stats.finalize_telemetry();
                        return Ok((Vec::new(), Vec::new(), stats));
                    }
                    ByteFilterResult::Candidates { slots, filter_mode, .. } => {
                        let mut mask = vec![0u8; mgbf.num_blocks];
                        for &s in &slots {
                            if (s as usize) < mask.len() {
                                mask[s as usize] = 1;
                            }
                        }
                        let filt_runs: Vec<(u32, usize, usize)> = runs
                            .iter()
                            .filter_map(|&(bid, st_i, en_i, _)| {
                                mgbf.slot_of_bid(bid).and_then(|sl| {
                                    if (sl as usize) < mask.len() && mask[sl as usize] != 0 {
                                        Some((bid, st_i, en_i))
                                    } else {
                                        None
                                    }
                                })
                            })
                            .collect();
                        stats.bloom_surviving_blocks = filt_runs.len();
                        stats.blocks_bloom_rejected = scope_slots.len().saturating_sub(slots.len());
                        return self.exec_direct_scan_scoped_runs(
                            bs,
                            cue,
                            token_budget,
                            sc,
                            &filt_runs,
                            &format!("DirectOnly_{}", filter_mode),
                            stats,
                        );
                    }
                    ByteFilterResult::PassAll => {
                        let plain_runs: Vec<(u32, usize, usize)> =
                            runs.into_iter().map(|(b, s, e, _)| (b, s, e)).collect();
                        stats.bloom_surviving_blocks = plain_runs.len();
                        return self.exec_direct_scan_scoped_runs(
                            bs,
                            cue,
                            token_budget,
                            sc,
                            &plain_runs,
                            "ScopedBlockScan",
                            stats,
                        );
                    }
                }
            } else if self.blocks_monotonic {
                match mgbf.filter_slots(cue, None) {
                    ByteFilterResult::ZeroReject { reason } => {
                        stats.chosen_plan = reason.into();
                        stats.blocks_bloom_rejected = mgbf.num_blocks;
                        stats.finalize_telemetry();
                        return Ok((Vec::new(), Vec::new(), stats));
                    }
                    ByteFilterResult::Candidates { slots, filter_mode, .. } => {
                        let eligible: Vec<u32> = slots
                            .into_iter()
                            .filter(|&s| {
                                (s as usize) < self.blocks_ordered_meta.len()
                                    && (self.blocks_ordered_meta[s as usize].1 as usize)
                                        <= token_budget
                            })
                            .collect();
                        stats.bloom_surviving_blocks = eligible.len();
                        stats.blocks_bloom_rejected = mgbf.num_blocks.saturating_sub(eligible.len());
                        return self.exec_direct_scan_unscoped_slots(
                            bs,
                            cue,
                            token_budget,
                            &eligible,
                            &format!("DirectOnly_{}", filter_mode),
                            stats,
                        );
                    }
                    ByteFilterResult::PassAll => {
                        let all_slots: Vec<u32> = (0..self.blocks_ordered_meta.len())
                            .filter(|&s| (self.blocks_ordered_meta[s].1 as usize) <= token_budget)
                            .map(|s| s as u32)
                            .collect();
                        stats.bloom_surviving_blocks = all_slots.len();
                        return self.exec_direct_scan_unscoped_slots(
                            bs,
                            cue,
                            token_budget,
                            &all_slots,
                            "ScopedBlockScan",
                            stats,
                        );
                    }
                }
            }
        }

        let probes: Vec<(usize, u64)> = self
            .trigram_filter
            .as_ref()
            .map(|tf| tf.compile_probes(cue))
            .unwrap_or_default();
        let tf_opt = if !probes.is_empty() {
            self.trigram_filter.as_ref()
        } else {
            None
        };
        let full_finder = memmem::Finder::new(cue);
        let mut selected_ids = Vec::new();
        let mut delivered_texts = Vec::new();
        let mut rem = token_budget;
        let mut buf = Vec::new();

        if let Some(sc) = scope_slice {
            let mut runs: Vec<(u32, usize, usize)> = Vec::new();
            let mut idx = 0usize;
            let mut rejected = 0usize;
            while idx < sc.len() {
                let Some(bid) = self.seg_block_id(bs, sc[idx]) else {
                    idx += 1;
                    continue;
                };
                let mut end = idx + 1;
                while end < sc.len() && self.seg_block_id(bs, sc[end]) == Some(bid) {
                    end += 1;
                }
                let mut any_fit = false;
                for &sid in &sc[idx..end] {
                    if let Some(slen) = self.seg_token_len(bs, sid) {
                        if slen <= token_budget {
                            any_fit = true;
                            break;
                        }
                    }
                }
                if any_fit {
                    if let Some(tf) = tf_opt {
                        if !tf.may_contain(bid, &probes) {
                            rejected += 1;
                            idx = end;
                            continue;
                        }
                    }
                    runs.push((bid, idx, end));
                }
                idx = end;
            }
            stats.blocks_bloom_rejected = rejected;
            stats.bloom_surviving_blocks = runs.len();
            if runs.is_empty() {
                stats.chosen_plan = if tf_opt.is_some() {
                    "BloomZeroReject".into()
                } else {
                    "ScopedBlockScan".into()
                };
                stats.finalize_telemetry();
                return Ok((selected_ids, delivered_texts, stats));
            }
            stats.chosen_plan = if tf_opt.is_some() {
                "BloomDirectScan".into()
            } else {
                "ScopedBlockScan".into()
            };
            for (bid, st_i, en_i) in runs {
                if rem == 0 {
                    break;
                }
                let mut any_fit = false;
                for &sid in &sc[st_i..en_i] {
                    if let Some(slen) = self.seg_token_len(bs, sid) {
                        if slen <= rem {
                            any_fit = true;
                            break;
                        }
                    }
                }
                if !any_fit {
                    continue;
                }
                let (mut segs_in_blk, comp_bytes) = decode::decode_block_all_token_ids(bs, bid)?;
                segs_in_blk.sort_unstable_by_key(|(id, _)| *id);
                stats.blocks_decoded += 1;
                stats.compressed_bytes_decoded += comp_bytes;
                let mut blk_had_hit = false;
                for &sid in &sc[st_i..en_i] {
                    if rem == 0 {
                        break;
                    }
                    let Some(slen) = self.seg_token_len(bs, sid) else {
                        continue;
                    };
                    if slen > rem {
                        continue;
                    }
                    if let Ok(pos) = segs_in_blk.binary_search_by_key(&sid, |(id, _)| *id) {
                        let tids = &segs_in_blk[pos].1;
                        self.reconstruct_bytes(sid, tids, &mut buf);
                        stats.segments_verified += 1;
                        if full_finder.find(&buf).is_some() {
                            blk_had_hit = true;
                            stats.delivered_tokens += slen;
                            stats.delivered_bytes += buf.len();
                            selected_ids.push(sid);
                            delivered_texts.push(buf.clone());
                            rem -= slen;
                        }
                    }
                }
                if !blk_had_hit {
                    stats.false_positive_blocks += 1;
                }
            }
        } else {
            let mut surviving: Vec<(u32, u32)> = Vec::new();
            let mut rejected = 0usize;
            for &(bid, min_l) in &self.blocks_ordered {
                if (min_l as usize) > token_budget {
                    continue;
                }
                if let Some(tf) = tf_opt {
                    if !tf.may_contain(bid, &probes) {
                        rejected += 1;
                        continue;
                    }
                }
                surviving.push((bid, min_l));
            }
            stats.blocks_bloom_rejected = rejected;
            stats.bloom_surviving_blocks = surviving.len();
            if surviving.is_empty() {
                stats.chosen_plan = if tf_opt.is_some() {
                    "BloomZeroReject".into()
                } else {
                    "ScopedBlockScan".into()
                };
                stats.finalize_telemetry();
                return Ok((selected_ids, delivered_texts, stats));
            }
            stats.chosen_plan = if tf_opt.is_some() {
                "BloomDirectScan".into()
            } else {
                "ScopedBlockScan".into()
            };
            for (bid, min_l) in surviving {
                if rem == 0 {
                    break;
                }
                if (min_l as usize) > rem {
                    continue;
                }
                let (mut segs_in_blk, comp_bytes) = decode::decode_block_all_token_ids(bs, bid)?;
                segs_in_blk.sort_unstable_by_key(|(id, _)| *id);
                stats.blocks_decoded += 1;
                stats.compressed_bytes_decoded += comp_bytes;
                let mut blk_had_hit = false;
                for (sid, tids) in segs_in_blk {
                    let slen = tids.len();
                    if slen > rem {
                        continue;
                    }
                    self.reconstruct_bytes(sid, &tids, &mut buf);
                    stats.segments_verified += 1;
                    if full_finder.find(&buf).is_some() {
                        blk_had_hit = true;
                        stats.delivered_tokens += slen;
                        stats.delivered_bytes += buf.len();
                        selected_ids.push(sid);
                        delivered_texts.push(buf.clone());
                        rem -= slen;
                        if rem == 0 {
                            break;
                        }
                    }
                }
                if !blk_had_hit {
                    stats.false_positive_blocks += 1;
                }
            }
        }
        stats.matched_segments = selected_ids.len();
        stats.finalize_telemetry();
        Ok((selected_ids, delivered_texts, stats))
    }

    /// P0-4: Physical Cost-Model Adaptive Literal Search with Conservative Worst-Case (0-Hit)
    /// Surviving Compressed Bytes `C_surv`, Query Length `|q|` Awareness, and Compressed-Byte
    /// Ceiling Short-Circuit.
    ///
    /// Guarantees 100% bit-for-bit identical `(selected_ids, delivered_texts)` to plaintext `memmem`.
    pub fn search_literal_adaptive_budgeted(
        &self,
        bs: &Bitstream,
        cue: &[u8],
        token_budget: usize,
        agent_scope: Option<&str>,
        allowed_sids_override: Option<&[u64]>,
        fallback_ratio: f64,
        cost_params: LiteralCostParams,
    ) -> Result<(Vec<u64>, Vec<Vec<u8>>, LiteralSearchStats), String> {
        let mut stats = LiteralSearchStats::default();
        if cue.is_empty() || token_budget == 0 || self.total_segments == 0 {
            stats.chosen_plan = "ZeroEmpty".into();
            stats.finalize_telemetry();
            return Ok((Vec::new(), Vec::new(), stats));
        }

        // 1. Resolve normalized scope
        let owned_scope: Vec<u64>;
        let scope_slice: Option<&[u64]> = if let Some(s) = allowed_sids_override {
            if s.is_empty() {
                stats.chosen_plan = "ZeroEmpty".into();
                stats.finalize_telemetry();
                return Ok((Vec::new(), Vec::new(), stats));
            }
            if s.windows(2).all(|w| w[0] < w[1]) {
                Some(s)
            } else {
                let mut v = s.to_vec();
                v.sort_unstable();
                v.dedup();
                owned_scope = v;
                Some(&owned_scope)
            }
        } else if let Some(agent_name) = agent_scope {
            match self.agent_to_sids.get(agent_name) {
                Some(v) if !v.is_empty() => Some(v.as_slice()),
                _ => {
                    if self.intern_table_incomplete {
                        return Err(format!(
                            "cannot resolve agent_scope '{}': legacy archive intern table is truncated; rebuild archive in R6 format or pass explicit allowed_sids",
                            agent_name
                        ));
                    }
                    stats.chosen_plan = "ZeroEmpty".into();
                    stats.finalize_telemetry();
                    return Ok((Vec::new(), Vec::new(), stats));
                }
            }
        } else {
            None
        };

        let scope_count = scope_slice.map(|s| s.len()).unwrap_or(self.total_segments);
        stats.scope_segments = scope_count;

        if !self.has_search_index || !self.has_exact_unigrams {
            return self.search_literal_direct_scan_impl(bs, cue, token_budget, scope_slice, stats);
        }

        let q_len_eff = cue.len().min(24) as f64;
        let est_dag_us = cost_params.dag_setup_base_us
            + cost_params.dag_setup_per_byte_us * q_len_eff
            + cost_params.dag_setup_per_active_vocab_k_us * (self.active.len() as f64 / 1000.0);
        let max_direct_comp_bytes_ceiling =
            ((est_dag_us / cost_params.us_per_comp_kib.max(0.01)) * 1024.0).round() as u64;
        stats.est_dag_us = est_dag_us;

        // R4 P0-2 + P0-4 Coupled Adaptive Cost-Model Path when MultiGranByteFilter is attached
        if let Some(ref mgbf) = self.multi_gran_filter {
            if let Some(sc) = scope_slice {
                let (runs, scope_slots) = self.collect_scoped_budget_runs(bs, sc, token_budget, mgbf);
                if scope_slots.is_empty() {
                    stats.chosen_plan = "ZeroBudgetReject".into();
                    stats.finalize_telemetry();
                    return Ok((Vec::new(), Vec::new(), stats));
                }
                match mgbf.filter_slots(cue, Some(&scope_slots)) {
                    ByteFilterResult::ZeroReject { reason } => {
                        stats.chosen_plan = reason.into();
                        stats.blocks_bloom_rejected = scope_slots.len();
                        stats.finalize_telemetry();
                        return Ok((Vec::new(), Vec::new(), stats));
                    }
                    ByteFilterResult::Candidates {
                        slots,
                        is_exact_for_cue,
                        filter_mode,
                    } => {
                        let mut mask = vec![0u8; mgbf.num_blocks];
                        for &s in &slots {
                            if (s as usize) < mask.len() {
                                mask[s as usize] = 1;
                            }
                        }
                        let mut filt_runs: Vec<(u32, usize, usize)> = Vec::new();
                        let mut surv_comp_bytes = 0u64;
                        let mut surv_segs = 0usize;
                        let mut exceeded_ceiling = false;
                        for &(bid, st_i, en_i, fit_cnt) in &runs {
                            if let Some(sl) = mgbf.slot_of_bid(bid) {
                                if (sl as usize) < mask.len() && mask[sl as usize] != 0 {
                                    filt_runs.push((bid, st_i, en_i));
                                    surv_comp_bytes +=
                                        self.block_comp_bytes.get(&bid).copied().unwrap_or(0);
                                    surv_segs += fit_cnt;
                                    if !is_exact_for_cue
                                        && cue.len() >= 3
                                        && surv_comp_bytes > max_direct_comp_bytes_ceiling
                                    {
                                        exceeded_ceiling = true;
                                        break;
                                    }
                                }
                            }
                        }
                        let est_direct_us = (scope_slots.len() as f64)
                            * cost_params.us_per_bloom_probe
                            + (surv_comp_bytes as f64 / 1024.0) * cost_params.us_per_comp_kib
                            + (surv_segs as f64) * cost_params.us_per_seg_verify;
                        stats.bloom_surviving_blocks = filt_runs.len();
                        stats.blocks_bloom_rejected =
                            scope_slots.len().saturating_sub(slots.len());
                        stats.surviving_comp_bytes_est = surv_comp_bytes;
                        stats.est_direct_us = est_direct_us;
                        stats.ceiling_short_circuited = exceeded_ceiling;
                        if filt_runs.is_empty() {
                            stats.chosen_plan = "ZeroBudgetReject".into();
                            stats.finalize_telemetry();
                            return Ok((Vec::new(), Vec::new(), stats));
                        }
                        if is_exact_for_cue
                            || (!exceeded_ceiling && (cue.len() <= 2 || est_direct_us <= est_dag_us))
                        {
                            let plan = if is_exact_for_cue {
                                format!("ExactDirect_{}", filter_mode)
                            } else {
                                format!("AdaptiveDirect_{}", filter_mode)
                            };
                            return self.exec_direct_scan_scoped_runs(
                                bs,
                                cue,
                                token_budget,
                                sc,
                                &filt_runs,
                                &plan,
                                stats,
                            );
                        }
                        let (ids, texts, mut dag_stats) = self
                            .search_literal_exact_budgeted_with_mask(
                                bs,
                                cue,
                                token_budget,
                                agent_scope,
                                scope_slice,
                                fallback_ratio,
                                Some(&mask),
                            )?;
                        dag_stats.surviving_comp_bytes_est = surv_comp_bytes;
                        dag_stats.est_direct_us = est_direct_us;
                        dag_stats.est_dag_us = est_dag_us;
                        dag_stats.ceiling_short_circuited = exceeded_ceiling;
                        if exceeded_ceiling {
                            dag_stats.route_taken =
                                format!("AdaptiveCeiling_{}", dag_stats.chosen_plan);
                        }
                        dag_stats.finalize_telemetry();
                        return Ok((ids, texts, dag_stats));
                    }
                    ByteFilterResult::PassAll => {}
                }
            } else if self.blocks_monotonic {
                match mgbf.filter_slots(cue, None) {
                    ByteFilterResult::ZeroReject { reason } => {
                        stats.chosen_plan = reason.into();
                        stats.blocks_bloom_rejected = mgbf.num_blocks;
                        stats.finalize_telemetry();
                        return Ok((Vec::new(), Vec::new(), stats));
                    }
                    ByteFilterResult::Candidates {
                        slots,
                        is_exact_for_cue,
                        filter_mode,
                    } => {
                        let mut eligible: Vec<u32> = Vec::with_capacity(slots.len());
                        let mut surv_comp_bytes = 0u64;
                        let mut surv_segs = 0usize;
                        let mut exceeded_ceiling = false;
                        for &s in &slots {
                            let su = s as usize;
                            if su >= self.blocks_ordered_meta.len() {
                                continue;
                            }
                            let (_bid, min_l, comp_b, seg_cnt) = self.blocks_ordered_meta[su];
                            if (min_l as usize) > token_budget {
                                continue;
                            }
                            eligible.push(s);
                            surv_comp_bytes += comp_b;
                            surv_segs += seg_cnt as usize;
                            if !is_exact_for_cue
                                && cue.len() >= 3
                                && surv_comp_bytes > max_direct_comp_bytes_ceiling
                            {
                                exceeded_ceiling = true;
                                break;
                            }
                        }
                        let est_direct_us = (eligible.len() as f64) * cost_params.us_per_bloom_probe
                            + (surv_comp_bytes as f64 / 1024.0) * cost_params.us_per_comp_kib
                            + (surv_segs as f64) * cost_params.us_per_seg_verify;
                        stats.bloom_surviving_blocks = eligible.len();
                        stats.blocks_bloom_rejected =
                            mgbf.num_blocks.saturating_sub(eligible.len());
                        stats.surviving_comp_bytes_est = surv_comp_bytes;
                        stats.est_direct_us = est_direct_us;
                        stats.ceiling_short_circuited = exceeded_ceiling;
                        if eligible.is_empty() {
                            stats.chosen_plan = "ZeroBudgetReject".into();
                            stats.finalize_telemetry();
                            return Ok((Vec::new(), Vec::new(), stats));
                        }
                        if is_exact_for_cue
                            || (!exceeded_ceiling && (cue.len() <= 2 || est_direct_us <= est_dag_us))
                        {
                            let plan = if is_exact_for_cue {
                                format!("ExactDirect_{}", filter_mode)
                            } else {
                                format!("AdaptiveDirect_{}", filter_mode)
                            };
                            return self.exec_direct_scan_unscoped_slots(
                                bs,
                                cue,
                                token_budget,
                                &eligible,
                                &plan,
                                stats,
                            );
                        }
                        // Build mask over ALL surviving `slots` (not truncated at ceiling!)
                        let mut mask = vec![0u8; mgbf.num_blocks];
                        for &s in &slots {
                            if (s as usize) < mask.len() {
                                mask[s as usize] = 1;
                            }
                        }
                        let (ids, texts, mut dag_stats) = self
                            .search_literal_exact_budgeted_with_mask(
                                bs,
                                cue,
                                token_budget,
                                agent_scope,
                                scope_slice,
                                fallback_ratio,
                                Some(&mask),
                            )?;
                        dag_stats.surviving_comp_bytes_est = surv_comp_bytes;
                        dag_stats.est_direct_us = est_direct_us;
                        dag_stats.est_dag_us = est_dag_us;
                        dag_stats.ceiling_short_circuited = exceeded_ceiling;
                        if exceeded_ceiling {
                            dag_stats.route_taken =
                                format!("AdaptiveCeiling_{}", dag_stats.chosen_plan);
                        }
                        dag_stats.finalize_telemetry();
                        return Ok((ids, texts, dag_stats));
                    }
                    ByteFilterResult::PassAll => {}
                }
            }
        }

        let probes: Vec<(usize, u64)> = self
            .trigram_filter
            .as_ref()
            .map(|tf| tf.compile_probes(cue))
            .unwrap_or_default();
        let tf_opt = if !probes.is_empty() {
            self.trigram_filter.as_ref()
        } else {
            None
        };

        // 2. Scoped path: collect budget-eligible surviving blocks up to ceiling
        if let Some(sc) = scope_slice {
            let mut runs: Vec<(u32, usize, usize)> = Vec::new();
            let mut total_touched_blks = 0usize;
            let mut surviving_blks = 0usize;
            let mut rejected_blks = 0usize;
            let mut surv_comp_bytes = 0u64;
            let mut surv_segs = 0usize;
            let mut exceeded_ceiling = false;

            let mut idx = 0usize;
            while idx < sc.len() {
                let Some(bid) = self.seg_block_id(bs, sc[idx]) else {
                    idx += 1;
                    continue;
                };
                let mut end = idx + 1;
                while end < sc.len() && self.seg_block_id(bs, sc[end]) == Some(bid) {
                    end += 1;
                }
                let mut fit_cnt = 0usize;
                for &sid in &sc[idx..end] {
                    if let Some(slen) = self.seg_token_len(bs, sid) {
                        if slen <= token_budget {
                            fit_cnt += 1;
                        }
                    }
                }
                if fit_cnt == 0 {
                    idx = end;
                    continue;
                }
                total_touched_blks += 1;
                let may_hit = match tf_opt {
                    Some(tf) => tf.may_contain(bid, &probes),
                    None => true,
                };
                if !may_hit {
                    rejected_blks += 1;
                } else {
                    surviving_blks += 1;
                    surv_comp_bytes += self.block_comp_bytes.get(&bid).copied().unwrap_or(0);
                    surv_segs += fit_cnt;
                    runs.push((bid, idx, end));
                    if surv_comp_bytes > max_direct_comp_bytes_ceiling {
                        exceeded_ceiling = true;
                        break;
                    }
                }
                idx = end;
            }

            let est_direct_us = (total_touched_blks as f64) * cost_params.us_per_bloom_probe
                + (surv_comp_bytes as f64 / 1024.0) * cost_params.us_per_comp_kib
                + (surv_segs as f64) * cost_params.us_per_seg_verify;
            stats.blocks_bloom_rejected = rejected_blks;
            stats.bloom_surviving_blocks = surviving_blks;
            stats.surviving_comp_bytes_est = surv_comp_bytes;
            stats.est_direct_us = est_direct_us;
            stats.ceiling_short_circuited = exceeded_ceiling;

            if !exceeded_ceiling {
                if surviving_blks == 0 {
                    stats.chosen_plan = if tf_opt.is_some() {
                        "BloomZeroReject".into()
                    } else {
                        "ZeroBudgetReject".into()
                    };
                    stats.finalize_telemetry();
                    return Ok((Vec::new(), Vec::new(), stats));
                }
                if est_direct_us <= est_dag_us {
                    stats.chosen_plan = if tf_opt.is_some() {
                        "BloomDirectScan".into()
                    } else {
                        "ScopedBlockScan".into()
                    };
                    let full_finder = memmem::Finder::new(cue);
                    let mut selected_ids = Vec::new();
                    let mut delivered_texts = Vec::new();
                    let mut rem = token_budget;
                    let mut buf = Vec::new();
                    for (bid, st_i, en_i) in runs {
                        if rem == 0 {
                            break;
                        }
                        let mut any_fit = false;
                        for &sid in &sc[st_i..en_i] {
                            if let Some(slen) = self.seg_token_len(bs, sid) {
                                if slen <= rem {
                                    any_fit = true;
                                    break;
                                }
                            }
                        }
                        if !any_fit {
                            continue;
                        }
                        let (mut segs_in_blk, comp_bytes) =
                            decode::decode_block_all_token_ids(bs, bid)?;
                        segs_in_blk.sort_unstable_by_key(|(id, _)| *id);
                        stats.blocks_decoded += 1;
                        stats.compressed_bytes_decoded += comp_bytes;
                        let mut blk_had_hit = false;
                        for &sid in &sc[st_i..en_i] {
                            if rem == 0 {
                                break;
                            }
                            let Some(slen) = self.seg_token_len(bs, sid) else {
                                continue;
                            };
                            if slen > rem {
                                continue;
                            }
                            if let Ok(pos) = segs_in_blk.binary_search_by_key(&sid, |(id, _)| *id)
                            {
                                let tids = &segs_in_blk[pos].1;
                                self.reconstruct_bytes(sid, tids, &mut buf);
                                stats.segments_verified += 1;
                                if full_finder.find(&buf).is_some() {
                                    blk_had_hit = true;
                                    stats.delivered_tokens += slen;
                                    stats.delivered_bytes += buf.len();
                                    selected_ids.push(sid);
                                    delivered_texts.push(buf.clone());
                                    rem -= slen;
                                }
                            }
                        }
                        if !blk_had_hit {
                            stats.false_positive_blocks += 1;
                        }
                    }
                    stats.matched_segments = selected_ids.len();
                    stats.finalize_telemetry();
                    return Ok((selected_ids, delivered_texts, stats));
                }
            }
            let (ids, texts, mut dag_stats) = self.search_literal_exact_budgeted(
                bs,
                cue,
                token_budget,
                agent_scope,
                scope_slice,
                fallback_ratio,
            )?;
            dag_stats.surviving_comp_bytes_est = surv_comp_bytes;
            dag_stats.est_direct_us = est_direct_us;
            dag_stats.est_dag_us = est_dag_us;
            dag_stats.ceiling_short_circuited = exceeded_ceiling;
            if exceeded_ceiling {
                dag_stats.route_taken = format!("AdaptiveCeiling_{}", dag_stats.chosen_plan);
            }
            dag_stats.finalize_telemetry();
            return Ok((ids, texts, dag_stats));
        }

        // 3. Unscoped path with Bloom + Compressed-Byte Ceiling Short-Circuit
        if self.blocks_monotonic {
            let mut surviving: Vec<(u32, u32)> = Vec::new();
            let mut rejected = 0usize;
            let mut surv_comp_bytes = 0u64;
            let mut surv_segs = 0usize;
            let mut exceeded_ceiling = false;

            for &(bid, min_l, comp_b, seg_cnt) in &self.blocks_ordered_meta {
                if (min_l as usize) > token_budget {
                    continue;
                }
                if let Some(tf) = tf_opt {
                    if !tf.may_contain(bid, &probes) {
                        rejected += 1;
                        continue;
                    }
                }
                surviving.push((bid, min_l));
                surv_comp_bytes += comp_b;
                surv_segs += seg_cnt as usize;
                if surv_comp_bytes > max_direct_comp_bytes_ceiling {
                    exceeded_ceiling = true;
                    break;
                }
            }

            let est_direct_us = (self.blocks_ordered_meta.len() as f64)
                * cost_params.us_per_bloom_probe
                + (surv_comp_bytes as f64 / 1024.0) * cost_params.us_per_comp_kib
                + (surv_segs as f64) * cost_params.us_per_seg_verify;
            stats.blocks_bloom_rejected = rejected;
            stats.bloom_surviving_blocks = surviving.len();
            stats.surviving_comp_bytes_est = surv_comp_bytes;
            stats.est_direct_us = est_direct_us;
            stats.ceiling_short_circuited = exceeded_ceiling;

            if !exceeded_ceiling {
                if surviving.is_empty() {
                    stats.chosen_plan = if tf_opt.is_some() {
                        "BloomZeroReject".into()
                    } else {
                        "ZeroBudgetReject".into()
                    };
                    stats.finalize_telemetry();
                    return Ok((Vec::new(), Vec::new(), stats));
                }
                if est_direct_us <= est_dag_us {
                    stats.chosen_plan = if tf_opt.is_some() {
                        "BloomDirectScan".into()
                    } else {
                        "ScopedBlockScan".into()
                    };
                    let full_finder = memmem::Finder::new(cue);
                    let mut selected_ids = Vec::new();
                    let mut delivered_texts = Vec::new();
                    let mut rem = token_budget;
                    let mut buf = Vec::new();
                    for (bid, min_l) in surviving {
                        if rem == 0 {
                            break;
                        }
                        if (min_l as usize) > rem {
                            continue;
                        }
                        let (mut segs_in_blk, comp_bytes) =
                            decode::decode_block_all_token_ids(bs, bid)?;
                        segs_in_blk.sort_unstable_by_key(|(id, _)| *id);
                        stats.blocks_decoded += 1;
                        stats.compressed_bytes_decoded += comp_bytes;
                        let mut blk_had_hit = false;
                        for (sid, tids) in segs_in_blk {
                            let slen = tids.len();
                            if slen > rem {
                                continue;
                            }
                            self.reconstruct_bytes(sid, &tids, &mut buf);
                            stats.segments_verified += 1;
                            if full_finder.find(&buf).is_some() {
                                blk_had_hit = true;
                                stats.delivered_tokens += slen;
                                stats.delivered_bytes += buf.len();
                                selected_ids.push(sid);
                                delivered_texts.push(buf.clone());
                                rem -= slen;
                                if rem == 0 {
                                    break;
                                }
                            }
                        }
                        if !blk_had_hit {
                            stats.false_positive_blocks += 1;
                        }
                    }
                    stats.matched_segments = selected_ids.len();
                    stats.finalize_telemetry();
                    return Ok((selected_ids, delivered_texts, stats));
                }
            }

            let (ids, texts, mut dag_stats) = self.search_literal_exact_budgeted(
                bs,
                cue,
                token_budget,
                agent_scope,
                scope_slice,
                fallback_ratio,
            )?;
            dag_stats.surviving_comp_bytes_est = surv_comp_bytes;
            dag_stats.est_direct_us = est_direct_us;
            dag_stats.est_dag_us = est_dag_us;
            dag_stats.ceiling_short_circuited = exceeded_ceiling;
            if exceeded_ceiling {
                dag_stats.route_taken = format!("AdaptiveCeiling_{}", dag_stats.chosen_plan);
            }
            dag_stats.finalize_telemetry();
            return Ok((ids, texts, dag_stats));
        }

        // 4. Fallback to Byte-Cover Min-Cut DAG
        self.search_literal_exact_budgeted(
            bs,
            cue,
            token_budget,
            agent_scope,
            scope_slice,
            fallback_ratio,
        )
    }

    fn select_rarest_window<'a>(&self, bs: &Bitstream, cue: &'a [u8], win: usize) -> &'a [u8] {
        let mut best_off = 0usize;
        let mut best_score = usize::MAX;
        let max_off = cue.len() - win;
        let mut offs: Vec<usize> = (0..=max_off).step_by(4).collect();
        if *offs.last().unwrap_or(&0) != max_off {
            offs.push(max_off);
        }
        for off in offs {
            let sub = &cue[off..off + win];
            let mut min_tok_df = usize::MAX;
            for i in 0..sub.len() {
                for len in (3..=8.min(sub.len() - i)).rev() {
                    if let Some(tids) = self.exact_map.get(&sub[i..i + len]) {
                        let d: usize = tids.iter().map(|&t| unigram_df(bs, t)).sum();
                        if d < min_tok_df {
                            min_tok_df = d;
                        }
                    }
                }
            }
            if min_tok_df < best_score {
                best_score = min_tok_df;
                best_off = off;
            }
        }
        &cue[best_off..best_off + win]
    }
}

#[inline]
fn unigram_df(bs: &Bitstream, tid: u32) -> usize {
    if let Some(ref res) = bs.header.search_index.resident_exact {
        res.count(&[tid])
    } else {
        bs.header
            .search_index
            .exact_by_token
            .get(&tid)
            .map(|v| v.len())
            .unwrap_or(0)
    }
}

#[inline]
fn unigram_list(bs: &Bitstream, tid: u32) -> Vec<u64> {
    if let Some(ref res) = bs.header.search_index.resident_exact {
        res.list(&[tid]).unwrap_or_default()
    } else {
        bs.header
            .search_index
            .exact_by_token
            .get(&tid)
            .cloned()
            .unwrap_or_default()
    }
}

#[inline]
fn bigram_df_if_indexed(bs: &Bitstream, t1: u32, t2: u32) -> Option<usize> {
    if let Some(ref res) = bs.header.search_index.resident_exact {
        let key = [t1, t2];
        if res.has(&key) {
            Some(res.count(&key))
        } else {
            None
        }
    } else {
        bs.header
            .search_index
            .exact_by_bigram
            .get(&(t1, t2))
            .map(|v| v.len())
    }
}

#[inline]
fn bigram_list_if_indexed(bs: &Bitstream, t1: u32, t2: u32) -> Option<Vec<u64>> {
    if let Some(ref res) = bs.header.search_index.resident_exact {
        let key = [t1, t2];
        if res.has(&key) {
            res.list(&key)
        } else {
            None
        }
    } else {
        bs.header
            .search_index
            .exact_by_bigram
            .get(&(t1, t2))
            .cloned()
    }
}

fn intersect_sorted(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut out = Vec::with_capacity(a.len().min(b.len()));
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        if a[i] == b[j] {
            out.push(a[i]);
            i += 1;
            j += 1;
        } else if a[i] < b[j] {
            i += 1;
        } else {
            j += 1;
        }
    }
    out
}

#[derive(Clone)]
struct Edge {
    to: usize,
    rev: usize,
    cap: usize,
}

struct Dinic {
    g: Vec<Vec<Edge>>,
    level: Vec<i32>,
    iter: Vec<usize>,
}

impl Dinic {
    fn new(n: usize) -> Self {
        Self {
            g: vec![Vec::new(); n],
            level: vec![-1; n],
            iter: vec![0; n],
        }
    }

    fn add_edge(&mut self, from: usize, to: usize, cap: usize) {
        let rev_to = self.g[to].len();
        let rev_from = self.g[from].len();
        self.g[from].push(Edge {
            to,
            rev: rev_to,
            cap,
        });
        self.g[to].push(Edge {
            to: from,
            rev: rev_from,
            cap: 0,
        });
    }

    fn bfs(&mut self, s: usize, t: usize) -> bool {
        self.level.fill(-1);
        let mut q = VecDeque::new();
        self.level[s] = 0;
        q.push_back(s);
        while let Some(v) = q.pop_front() {
            for e in &self.g[v] {
                if e.cap > 0 && self.level[e.to] < 0 {
                    self.level[e.to] = self.level[v] + 1;
                    q.push_back(e.to);
                }
            }
        }
        self.level[t] >= 0
    }

    fn dfs(&mut self, v: usize, t: usize, f: usize) -> usize {
        if v == t {
            return f;
        }
        while self.iter[v] < self.g[v].len() {
            let i = self.iter[v];
            let (to, cap, rev) = {
                let e = &self.g[v][i];
                (e.to, e.cap, e.rev)
            };
            if cap > 0 && self.level[v] < self.level[to] {
                let d = self.dfs(to, t, f.min(cap));
                if d > 0 {
                    self.g[v][i].cap -= d;
                    self.g[to][rev].cap += d;
                    return d;
                }
            }
            self.iter[v] += 1;
        }
        0
    }

    fn max_flow(&mut self, s: usize, t: usize) -> usize {
        let mut flow = 0usize;
        while self.bfs(s, t) {
            self.iter.fill(0);
            loop {
                let f = self.dfs(s, t, usize::MAX / 4);
                if f == 0 {
                    break;
                }
                flow = flow.saturating_add(f);
            }
        }
        flow
    }

    fn reachable_from(&self, s: usize) -> Vec<bool> {
        let mut vis = vec![false; self.g.len()];
        let mut q = VecDeque::new();
        vis[s] = true;
        q.push_back(s);
        while let Some(v) = q.pop_front() {
            for e in &self.g[v] {
                if e.cap > 0 && !vis[e.to] {
                    vis[e.to] = true;
                    q.push_back(e.to);
                }
            }
        }
        vis
    }
}
