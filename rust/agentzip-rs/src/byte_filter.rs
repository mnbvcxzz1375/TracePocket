//! Multi-Granularity Byte Filter (P0-2) for Short-Query Tail-Latency Elimination.
//!
//! Zero-False-Negative Theorem:
//! Built over the exact reconstructed UTF-8 bytes of every segment in every compressed block
//! (including non-roundtrip `utf8_residuals`). For any non-empty UTF-8 query `Q`:
//!   - Every block containing `Q` MUST contain every 1-byte, 2-byte, and 3-byte window of `Q`.
//!   - Corpus-level 2-byte exact bitmap (`8 KB`) and 3-byte Bloom filter reject globally absent
//!     queries in O(1) with zero block decompressions.
//!   - Selective 2-byte block-ID postings (delta-varint for `1 <= bf <= tau_2b`, optional exact
//!     block bitsets for `bf > tau_2b`) and optional per-block 2-byte Bloom filter eliminate 2B
//!     false-positive decompression and intersect adjacent 2B pairs for 3B/4B queries.
//!   - Selective low-BF 3-byte block-ID postings (`1 <= bf <= tau_3b`) jump directly to exact
//!     matching blocks for rare 3B/4B cues, breaking the single-trigram Bloom FPR lower bound.
//!   - Optional per-block 1-byte presence bitmap (`32 B/block`) provides exact filtering for `|Q| == 1`.

use crate::literal_search::BlockTrigramFilter;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiGranByteFilterConfig {
    /// Existing per-block 3-byte Bloom filter (`0` disables).
    #[serde(default = "default_3b_bits")]
    pub trigram_bits_per_block: usize,
    #[serde(default = "default_3b_k")]
    pub trigram_num_hashes: u8,
    /// Per-block 256-bit (32 B) exact 1-byte presence bitmap.
    #[serde(default)]
    pub enable_block_unigram_bitmap: bool,
    /// Corpus-level exact 65,536-bit (8 KB) 2-byte presence bitmap.
    #[serde(default)]
    pub enable_corpus_bigram_bitmap: bool,
    /// Corpus-level 3-byte Bloom filter size in bytes (must be 0 or power-of-two >= 64).
    #[serde(default)]
    pub corpus_trigram_bloom_bytes: usize,
    #[serde(default = "default_corpus_3b_k")]
    pub corpus_trigram_bloom_k: u8,
    /// Per-block 2-byte Bloom filter (`0` disables; power-of-two >= 64).
    #[serde(default)]
    pub bigram_bits_per_block: usize,
    #[serde(default = "default_2b_k")]
    pub bigram_num_hashes: u8,
    /// Selective 2-byte delta-varint block-ID postings for `1 <= bf <= selective_bigram_max_bf`.
    #[serde(default)]
    pub selective_bigram_max_bf: usize,
    /// If true, occurring 2-byte keys with `bf > selective_bigram_max_bf` are stored as exact
    /// `num_blocks`-bit bitsets (100% exact 2-byte block index!).
    #[serde(default)]
    pub enable_high_bf_bigram_bitsets: bool,
    /// Selective 3-byte delta-varint block-ID postings for `1 <= bf <= selective_trigram_max_bf`.
    #[serde(default)]
    pub selective_trigram_max_bf: usize,
}

fn default_3b_bits() -> usize {
    8192
}
fn default_3b_k() -> u8 {
    2
}
fn default_corpus_3b_k() -> u8 {
    6
}
fn default_2b_k() -> u8 {
    2
}

impl Default for MultiGranByteFilterConfig {
    fn default() -> Self {
        Self {
            trigram_bits_per_block: 8192,
            trigram_num_hashes: 2,
            enable_block_unigram_bitmap: false,
            enable_corpus_bigram_bitmap: true,
            corpus_trigram_bloom_bytes: 262_144,
            corpus_trigram_bloom_k: 6,
            bigram_bits_per_block: 0,
            bigram_num_hashes: 2,
            selective_bigram_max_bf: 384,
            enable_high_bf_bigram_bitsets: true,
            selective_trigram_max_bf: 4,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MultiGranFilterStats {
    pub num_blocks: usize,
    pub total_raw_bytes: usize,
    pub extra_over_trigram_raw_bytes: usize,
    pub trigram_bloom_bytes: usize,
    pub block_unigram_bitmap_bytes: usize,
    pub corpus_bigram_bitmap_bytes: usize,
    pub corpus_trigram_bloom_bytes: usize,
    pub block_bigram_bloom_bytes: usize,
    pub selective_bigram_dv_bytes: usize,
    pub selective_bigram_dv_keys: usize,
    pub high_bf_bigram_bitset_bytes: usize,
    pub high_bf_bigram_bitset_keys: usize,
    pub selective_trigram_dv_bytes: usize,
    pub selective_trigram_dv_keys: usize,
}

/// Result of querying `MultiGranByteFilter` for a UTF-8 cue.
#[derive(Debug, Clone)]
pub enum ByteFilterResult {
    /// Mathematically guaranteed zero matches in the archive / scope.
    ZeroReject { reason: &'static str },
    /// Exact or sound-superset sorted list of surviving block indices (in `0..num_blocks`,
    /// which correspond to `slot_to_bid[slot]`).
    /// `is_exact_for_cue == true` means EVERY returned block is guaranteed to contain `cue`
    /// (true for `|cue|==1` with 1B bitmap, `|cue|==2` with exact 2B list/bitset, and `|cue|==3`
    /// with exact selective 3B list).
    Candidates {
        slots: Vec<u32>,
        is_exact_for_cue: bool,
        filter_mode: &'static str,
    },
    /// Filter could not restrict blocks (e.g., `|cue|==1` without 1B bitmap, or `|cue|==2` without
    /// 2B index/Bloom). Caller must scan all budget-eligible blocks in scope.
    PassAll,
}

#[inline]
fn hash_mix_1(x: u32) -> u32 {
    let mut h = x.wrapping_mul(0x9E37_79B1u32);
    h ^= h >> 16;
    h = h.wrapping_mul(0x85EB_CA6Bu32);
    h ^= h >> 13;
    h
}

#[inline]
fn hash_mix_2(x: u32) -> u32 {
    let mut h = (x ^ 0x5A5A_A5A5u32).wrapping_mul(0xC2B2_AE35u32);
    h ^= h >> 15;
    h = h.wrapping_mul(0x27D4_EB2Du32);
    h ^= h >> 16;
    h
}

#[inline]
fn encode_delta_varint_u32(sorted_slots: &[u32], out: &mut Vec<u8>) {
    let mut prev = 0u32;
    for &s in sorted_slots {
        let mut d = s - prev;
        prev = s;
        while d >= 0x80 {
            out.push(((d as u8) & 0x7F) | 0x80);
            d >>= 7;
        }
        out.push(d as u8);
    }
}

#[inline]
fn decode_delta_varint_u32(slice: &[u8], count: usize, out: &mut Vec<u32>) {
    out.clear();
    out.reserve(count);
    let mut pos = 0usize;
    let mut acc = 0u32;
    for _ in 0..count {
        let mut shift = 0u32;
        let mut val = 0u32;
        while pos < slice.len() {
            let b = slice[pos];
            pos += 1;
            val |= ((b & 0x7F) as u32) << shift;
            if (b & 0x80) == 0 {
                break;
            }
            shift += 7;
        }
        acc = acc.wrapping_add(val);
        out.push(acc);
    }
}

#[inline]
fn intersect_sorted_u32(a: &[u32], b: &[u32]) -> Vec<u32> {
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

/// Encoding tag for each of the 65,536 2-byte pairs.
/// - `0`: absent (only authoritative when `enable_corpus_bigram_bitmap` or exact 2B built)
/// - `1`: delta-varint posting list in `bigram_dv_data[off..off+len]`
/// - `2`: exact `bitset_words_per_key` bitset in `bigram_bitset_data[idx*words..(idx+1)*words]`
/// - `3`: occurring high-BF pair not stored explicitly (must use Bloom or PassAll)
const BG_ABSENT: u8 = 0;
const BG_DV_LIST: u8 = 1;
const BG_BITSET: u8 = 2;
const BG_UNINDEXED_HIGH: u8 = 3;

#[derive(Debug, Clone)]
pub struct MultiGranByteFilter {
    pub config: MultiGranByteFilterConfig,
    pub num_blocks: usize,
    pub sequential_ids: bool,
    pub slot_to_bid: Vec<u32>,
    pub bid_to_slot: HashMap<u32, u32>,

    // Optional per-block 3-gram Bloom filter (reuses existing BlockTrigramFilter format/hashes)
    pub trigram_bloom: Option<BlockTrigramFilter>,

    // Optional per-block 256-bit (4 x u64) 1-byte exact presence bitmap
    pub block_unigram_bits: Vec<u64>,

    // Optional corpus-level 65,536-bit exact 2-byte presence bitmap (1024 x u64 = 8 KB)
    pub corpus_bigram_bits: Vec<u64>,

    // Optional corpus-level 3-byte Bloom filter
    pub corpus_trigram_bits: Vec<u64>,
    pub corpus_trigram_mask: u32,

    // Optional per-block 2-byte Bloom filter
    pub bigram_bloom_bits: Vec<u64>,
    pub bigram_bloom_words_per_block: usize,

    // Selective 2-byte exact block-ID postings + optional high-BF bitsets
    // Indexed directly by 16-bit pair `p = (b0 << 8) | b1` when non-empty (len == 65536).
    pub bigram_kind: Vec<u8>,
    pub bigram_meta: Vec<u32>, // for BG_DV_LIST: byte offset; for BG_BITSET: bitset index
    pub bigram_count: Vec<u16>, // for BG_DV_LIST: posting count
    pub bigram_dv_data: Vec<u8>,
    pub bigram_bitset_words_per_key: usize,
    pub bigram_bitset_data: Vec<u64>,

    // Selective low-BF 3-byte exact block-ID postings (sorted by 24-bit key)
    pub trigram_keys: Vec<u32>,
    pub trigram_offsets: Vec<u32>,
    pub trigram_counts: Vec<u16>,
    pub trigram_dv_data: Vec<u8>,
}

impl MultiGranByteFilter {
    pub fn build_from_block_texts(
        config: MultiGranByteFilterConfig,
        block_ids: &[u32],
        block_segment_texts: &[Vec<Vec<u8>>],
    ) -> Result<Self, String> {
        let num_blocks = block_ids.len();
        if num_blocks != block_segment_texts.len() {
            return Err("block_ids and block_segment_texts length mismatch".into());
        }
        if config.trigram_bits_per_block != 0
            && (config.trigram_bits_per_block < 64 || !config.trigram_bits_per_block.is_power_of_two())
        {
            return Err(format!(
                "invalid trigram_bits_per_block {}",
                config.trigram_bits_per_block
            ));
        }
        if config.bigram_bits_per_block != 0
            && (config.bigram_bits_per_block < 64 || !config.bigram_bits_per_block.is_power_of_two())
        {
            return Err(format!(
                "invalid bigram_bits_per_block {}",
                config.bigram_bits_per_block
            ));
        }
        if config.corpus_trigram_bloom_bytes != 0
            && (config.corpus_trigram_bloom_bytes < 64
                || !config.corpus_trigram_bloom_bytes.is_power_of_two())
        {
            return Err(format!(
                "invalid corpus_trigram_bloom_bytes {}",
                config.corpus_trigram_bloom_bytes
            ));
        }

        let sequential_ids = block_ids.iter().enumerate().all(|(i, &b)| b == i as u32);
        let slot_to_bid = block_ids.to_vec();
        let mut bid_to_slot = HashMap::new();
        if !sequential_ids {
            bid_to_slot.reserve(num_blocks);
            for (i, &b) in block_ids.iter().enumerate() {
                bid_to_slot.insert(b, i as u32);
            }
        }

        let need_1b = config.enable_block_unigram_bitmap;
        let need_corpus_2b = config.enable_corpus_bigram_bitmap;
        let need_corpus_3b = config.corpus_trigram_bloom_bytes > 0;
        let need_2b_bloom = config.bigram_bits_per_block > 0;
        let need_2b_postings = config.selective_bigram_max_bf > 0 || config.enable_high_bf_bigram_bitsets;
        let need_3b_postings = config.selective_trigram_max_bf > 0;
        let need_3b_bloom = config.trigram_bits_per_block > 0;

        let mut block_unigram_bits = if need_1b {
            vec![0u64; num_blocks * 4]
        } else {
            Vec::new()
        };
        let mut corpus_bigram_bits = if need_corpus_2b {
            vec![0u64; 1024]
        } else {
            Vec::new()
        };
        let (mut corpus_trigram_bits, corpus_trigram_mask) = if need_corpus_3b {
            let nbits = config.corpus_trigram_bloom_bytes * 8;
            (vec![0u64; nbits / 64], (nbits - 1) as u32)
        } else {
            (Vec::new(), 0u32)
        };
        let bigram_bloom_words_per_block = config.bigram_bits_per_block / 64;
        let mut bigram_bloom_bits = if need_2b_bloom {
            vec![0u64; num_blocks * bigram_bloom_words_per_block]
        } else {
            Vec::new()
        };

        let mut trigram_bloom = if need_3b_bloom {
            Some(BlockTrigramFilter::new_empty(
                block_ids,
                config.trigram_bits_per_block,
                config.trigram_num_hashes.clamp(1, 2),
            )?)
        } else {
            None
        };

        let mut bg_postings: Vec<Vec<u32>> = if need_2b_postings {
            vec![Vec::new(); 65536]
        } else {
            Vec::new()
        };
        let mut tg_postings: HashMap<u32, Vec<u32>> = if need_3b_postings {
            HashMap::with_capacity(131_072)
        } else {
            HashMap::new()
        };
        // Track overflowing 3-grams (bf > selective_trigram_max_bf) via empty sentinel vec so we stop pushing
        let mut tg_overflow: HashMap<u32, ()> = HashMap::new();

        // Reusable per-block dedup stamps for 2B (65,536 entries)
        let mut bg_stamp = if need_2b_postings || need_corpus_2b || need_2b_bloom {
            vec![0u32; 65536]
        } else {
            Vec::new()
        };
        let mut tg_block_seen: Vec<u32> = Vec::new();
        let mut cur_stamp = 0u32;
        let bg_mask = config.bigram_bits_per_block.saturating_sub(1) as u32;
        let bg_k = config.bigram_num_hashes.clamp(1, 4);
        let c3_k = config.corpus_trigram_bloom_k.clamp(1, 8);

        for (slot, segs) in block_segment_texts.iter().enumerate() {
            cur_stamp = cur_stamp.wrapping_add(1);
            if cur_stamp == 0 {
                bg_stamp.fill(0);
                cur_stamp = 1;
            }
            if need_3b_postings {
                tg_block_seen.clear();
            }
            let u1_base = slot * 4;
            let b2_base = slot * bigram_bloom_words_per_block;

            for text in segs {
                if need_1b {
                    for &b in text {
                        block_unigram_bits[u1_base + ((b as usize) >> 6)] |= 1u64 << (b & 63);
                    }
                }
                if (need_2b_postings || need_corpus_2b || need_2b_bloom) && text.len() >= 2 {
                    for w in text.windows(2) {
                        let p = ((w[0] as usize) << 8) | (w[1] as usize);
                        if bg_stamp[p] != cur_stamp {
                            bg_stamp[p] = cur_stamp;
                            if need_corpus_2b {
                                corpus_bigram_bits[p >> 6] |= 1u64 << (p & 63);
                            }
                            if need_2b_postings {
                                bg_postings[p].push(slot as u32);
                            }
                            if need_2b_bloom {
                                let x = p as u32;
                                let h1 = hash_mix_1(x);
                                let h2 = hash_mix_2(x);
                                for j in 0..bg_k {
                                    let bit = (h1.wrapping_add((j as u32).wrapping_mul(h2)) & bg_mask)
                                        as usize;
                                    bigram_bloom_bits[b2_base + (bit >> 6)] |= 1u64 << (bit & 63);
                                }
                            }
                        }
                    }
                }
                if text.len() >= 3 {
                    if let Some(ref mut tb) = trigram_bloom {
                        tb.insert_bytes_public(slot, text);
                    }
                    if need_corpus_3b || need_3b_postings {
                        for w in text.windows(3) {
                            let x = (w[0] as u32) | ((w[1] as u32) << 8) | ((w[2] as u32) << 16);
                            if need_corpus_3b {
                                let h1 = hash_mix_1(x);
                                let h2 = hash_mix_2(x);
                                for j in 0..c3_k {
                                    let bit = (h1.wrapping_add((j as u32).wrapping_mul(h2))
                                        & corpus_trigram_mask)
                                        as usize;
                                    corpus_trigram_bits[bit >> 6] |= 1u64 << (bit & 63);
                                }
                            }
                            if need_3b_postings && !tg_overflow.contains_key(&x) {
                                tg_block_seen.push(x);
                            }
                        }
                    }
                }
            }

            if need_3b_postings && !tg_block_seen.is_empty() {
                tg_block_seen.sort_unstable();
                tg_block_seen.dedup();
                for &x in &tg_block_seen {
                    if tg_overflow.contains_key(&x) {
                        continue;
                    }
                    let e = tg_postings.entry(x).or_default();
                    if e.len() >= config.selective_trigram_max_bf {
                        tg_postings.remove(&x);
                        tg_overflow.insert(x, ());
                    } else {
                        e.push(slot as u32);
                    }
                }
            }
        }

        // Pack selective 2-byte postings + optional high-BF bitsets
        let mut bigram_kind = Vec::new();
        let mut bigram_meta = Vec::new();
        let mut bigram_count = Vec::new();
        let mut bigram_dv_data = Vec::new();
        let bitset_words = (num_blocks + 63) / 64;
        let mut bigram_bitset_data = Vec::new();
        let mut bitset_keys = 0usize;

        if need_2b_postings {
            bigram_kind = vec![BG_ABSENT; 65536];
            bigram_meta = vec![0u32; 65536];
            bigram_count = vec![0u16; 65536];
            for (p, lst) in bg_postings.iter().enumerate() {
                let c = lst.len();
                if c == 0 {
                    bigram_kind[p] = BG_ABSENT;
                } else if c <= config.selective_bigram_max_bf && c <= u16::MAX as usize {
                    bigram_kind[p] = BG_DV_LIST;
                    bigram_meta[p] = bigram_dv_data.len() as u32;
                    bigram_count[p] = c as u16;
                    encode_delta_varint_u32(lst, &mut bigram_dv_data);
                } else if config.enable_high_bf_bigram_bitsets && bitset_words > 0 {
                    let b_idx = bitset_keys;
                    bitset_keys += 1;
                    bigram_kind[p] = BG_BITSET;
                    bigram_meta[p] = b_idx as u32;
                    bigram_count[p] = c.min(u16::MAX as usize) as u16;
                    let base = bigram_bitset_data.len();
                    bigram_bitset_data.resize(base + bitset_words, 0u64);
                    for &s in lst {
                        let su = s as usize;
                        bigram_bitset_data[base + (su >> 6)] |= 1u64 << (su & 63);
                    }
                } else {
                    bigram_kind[p] = BG_UNINDEXED_HIGH;
                    bigram_count[p] = c.min(u16::MAX as usize) as u16;
                }
            }
        }

        // Pack selective low-BF 3-byte postings sorted by key
        let mut trigram_keys = Vec::new();
        let mut trigram_offsets = Vec::new();
        let mut trigram_counts = Vec::new();
        let mut trigram_dv_data = Vec::new();
        if need_3b_postings && !tg_postings.is_empty() {
            let mut pairs: Vec<(u32, Vec<u32>)> = tg_postings.into_iter().collect();
            pairs.sort_unstable_by_key(|(k, _)| *k);
            trigram_keys.reserve(pairs.len());
            trigram_offsets.reserve(pairs.len());
            trigram_counts.reserve(pairs.len());
            for (k, lst) in pairs {
                trigram_keys.push(k);
                trigram_offsets.push(trigram_dv_data.len() as u32);
                trigram_counts.push(lst.len() as u16);
                encode_delta_varint_u32(&lst, &mut trigram_dv_data);
            }
        }

        Ok(Self {
            config,
            num_blocks,
            sequential_ids,
            slot_to_bid,
            bid_to_slot,
            trigram_bloom,
            block_unigram_bits,
            corpus_bigram_bits,
            corpus_trigram_bits,
            corpus_trigram_mask,
            bigram_bloom_bits,
            bigram_bloom_words_per_block,
            bigram_kind,
            bigram_meta,
            bigram_count,
            bigram_dv_data,
            bigram_bitset_words_per_key: if bitset_keys > 0 { bitset_words } else { 0 },
            bigram_bitset_data,
            trigram_keys,
            trigram_offsets,
            trigram_counts,
            trigram_dv_data,
        })
    }

    pub fn stats(&self) -> MultiGranFilterStats {
        let trigram_bloom_bytes = self
            .trigram_bloom
            .as_ref()
            .map(|t| t.raw_bytes_len())
            .unwrap_or(0);
        let block_unigram_bitmap_bytes = self.block_unigram_bits.len() * 8;
        let corpus_bigram_bitmap_bytes = self.corpus_bigram_bits.len() * 8;
        let corpus_trigram_bloom_bytes = self.corpus_trigram_bits.len() * 8;
        let block_bigram_bloom_bytes = self.bigram_bloom_bits.len() * 8;
        let selective_bigram_dv_keys = self.bigram_kind.iter().filter(|&&k| k == BG_DV_LIST).count();
        let high_bf_bigram_bitset_keys = self.bigram_kind.iter().filter(|&&k| k == BG_BITSET).count();
        // Compact serialized footprint for selective 2B DV: per-key 6B header (u16 key + u16 count + u32 off -> serialized as u16 key + u16 count) + dv_data
        let selective_bigram_dv_bytes = if selective_bigram_dv_keys > 0 {
            selective_bigram_dv_keys * 4 + self.bigram_dv_data.len()
        } else {
            0
        };
        let high_bf_bigram_bitset_bytes = if high_bf_bigram_bitset_keys > 0 {
            high_bf_bigram_bitset_keys * 2 + self.bigram_bitset_data.len() * 8
        } else {
            0
        };
        let selective_trigram_dv_keys = self.trigram_keys.len();
        // Compact serialized footprint for selective 3B DV: 3B key + 2B count + dv_data
        let selective_trigram_dv_bytes = if selective_trigram_dv_keys > 0 {
            selective_trigram_dv_keys * 5 + self.trigram_dv_data.len()
        } else {
            0
        };
        let extra = block_unigram_bitmap_bytes
            + corpus_bigram_bitmap_bytes
            + corpus_trigram_bloom_bytes
            + block_bigram_bloom_bytes
            + selective_bigram_dv_bytes
            + high_bf_bigram_bitset_bytes
            + selective_trigram_dv_bytes;
        MultiGranFilterStats {
            num_blocks: self.num_blocks,
            total_raw_bytes: trigram_bloom_bytes + extra,
            extra_over_trigram_raw_bytes: extra,
            trigram_bloom_bytes,
            block_unigram_bitmap_bytes,
            corpus_bigram_bitmap_bytes,
            corpus_trigram_bloom_bytes,
            block_bigram_bloom_bytes,
            selective_bigram_dv_bytes,
            selective_bigram_dv_keys,
            high_bf_bigram_bitset_bytes,
            high_bf_bigram_bitset_keys,
            selective_trigram_dv_bytes,
            selective_trigram_dv_keys,
        }
    }

    #[inline]
    pub fn slot_of_bid(&self, bid: u32) -> Option<u32> {
        if self.sequential_ids {
            if (bid as usize) < self.num_blocks {
                Some(bid)
            } else {
                None
            }
        } else {
            self.bid_to_slot.get(&bid).copied()
        }
    }

    #[inline]
    fn corpus_has_bigram(&self, p: usize) -> bool {
        if !self.corpus_bigram_bits.is_empty() {
            return (self.corpus_bigram_bits[p >> 6] & (1u64 << (p & 63))) != 0;
        }
        if !self.bigram_kind.is_empty() {
            return self.bigram_kind[p] != BG_ABSENT;
        }
        true
    }

    #[inline]
    fn corpus_may_have_trigram(&self, x: u32) -> bool {
        if self.corpus_trigram_bits.is_empty() {
            return true;
        }
        let c3_k = self.config.corpus_trigram_bloom_k.clamp(1, 8);
        let h1 = hash_mix_1(x);
        let h2 = hash_mix_2(x);
        for j in 0..c3_k {
            let bit = (h1.wrapping_add((j as u32).wrapping_mul(h2)) & self.corpus_trigram_mask)
                as usize;
            if (self.corpus_trigram_bits[bit >> 6] & (1u64 << (bit & 63))) == 0 {
                return false;
            }
        }
        true
    }

    fn compile_bigram_bloom_probes(&self, cue: &[u8]) -> Vec<(usize, u64)> {
        if self.bigram_bloom_bits.is_empty() || cue.len() < 2 {
            return Vec::new();
        }
        let mask = (self.config.bigram_bits_per_block - 1) as u32;
        let bg_k = self.config.bigram_num_hashes.clamp(1, 4);
        let mut raw: Vec<(usize, u64)> = Vec::with_capacity((cue.len() - 1) * (bg_k as usize));
        for w in cue.windows(2) {
            let x = (((w[0] as u32) << 8) | (w[1] as u32)) as u32;
            let h1 = hash_mix_1(x);
            let h2 = hash_mix_2(x);
            for j in 0..bg_k {
                let b = (h1.wrapping_add((j as u32).wrapping_mul(h2)) & mask) as usize;
                raw.push((b >> 6, 1u64 << (b & 63)));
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
    fn block_bigram_bloom_may_contain(&self, slot: usize, probes: &[(usize, u64)]) -> bool {
        if probes.is_empty() {
            return true;
        }
        let base = slot * self.bigram_bloom_words_per_block;
        for &(wi, req) in probes {
            if (self.bigram_bloom_bits[base + wi] & req) != req {
                return false;
            }
        }
        true
    }

    #[inline]
    fn block_unigram_has_all(&self, slot: usize, req_masks: &[u64; 4]) -> bool {
        let base = slot * 4;
        (self.block_unigram_bits[base] & req_masks[0]) == req_masks[0]
            && (self.block_unigram_bits[base + 1] & req_masks[1]) == req_masks[1]
            && (self.block_unigram_bits[base + 2] & req_masks[2]) == req_masks[2]
            && (self.block_unigram_bits[base + 3] & req_masks[3]) == req_masks[3]
    }

    #[inline]
    fn bitset_contains(&self, b_idx: usize, slot: usize) -> bool {
        let base = b_idx * self.bigram_bitset_words_per_key;
        (self.bigram_bitset_data[base + (slot >> 6)] & (1u64 << (slot & 63))) != 0
    }

    fn decode_bigram_dv(&self, p: usize, buf: &mut Vec<u32>) {
        let off = self.bigram_meta[p] as usize;
        let cnt = self.bigram_count[p] as usize;
        decode_delta_varint_u32(&self.bigram_dv_data[off..], cnt, buf);
    }

    fn lookup_trigram_dv(&self, x: u32, buf: &mut Vec<u32>) -> bool {
        if self.trigram_keys.is_empty() {
            return false;
        }
        if let Ok(idx) = self.trigram_keys.binary_search(&x) {
            let off = self.trigram_offsets[idx] as usize;
            let cnt = self.trigram_counts[idx] as usize;
            decode_delta_varint_u32(&self.trigram_dv_data[off..], cnt, buf);
            true
        } else {
            false
        }
    }

    /// Filter blocks for any non-empty UTF-8 `cue`, optionally restricted to sorted `scope_slots`.
    /// Provably zero false negatives across all query lengths `|cue| >= 1`.
    pub fn filter_slots(
        &self,
        cue: &[u8],
        scope_slots: Option<&[u32]>,
    ) -> ByteFilterResult {
        if cue.is_empty() || self.num_blocks == 0 {
            return ByteFilterResult::ZeroReject {
                reason: "EmptyInput",
            };
        }
        if let Some(sc) = scope_slots {
            if sc.is_empty() {
                return ByteFilterResult::ZeroReject {
                    reason: "EmptyScope",
                };
            }
        }

        // Stage 1: O(1) Corpus-Level Rejection (2B exact bitmap + 3B corpus Bloom)
        if cue.len() >= 2 && (!self.corpus_bigram_bits.is_empty() || !self.bigram_kind.is_empty()) {
            for w in cue.windows(2) {
                let p = ((w[0] as usize) << 8) | (w[1] as usize);
                if !self.corpus_has_bigram(p) {
                    return ByteFilterResult::ZeroReject {
                        reason: "Corpus2BZeroReject",
                    };
                }
            }
        }
        if cue.len() >= 3 && !self.corpus_trigram_bits.is_empty() {
            for w in cue.windows(3) {
                let x = (w[0] as u32) | ((w[1] as u32) << 8) | ((w[2] as u32) << 16);
                if !self.corpus_may_have_trigram(x) {
                    return ByteFilterResult::ZeroReject {
                        reason: "Corpus3BZeroReject",
                    };
                }
            }
        }

        // Stage 2: Exact 1-byte presence filter if |cue| == 1
        let has_1b = !self.block_unigram_bits.is_empty();
        let mut req_1b = [0u64; 4];
        if has_1b {
            for &b in cue {
                req_1b[(b as usize) >> 6] |= 1u64 << (b & 63);
            }
        }
        if cue.len() == 1 {
            if !has_1b {
                return ByteFilterResult::PassAll;
            }
            let mut out = Vec::new();
            match scope_slots {
                Some(sc) => {
                    for &s in sc {
                        if self.block_unigram_has_all(s as usize, &req_1b) {
                            out.push(s);
                        }
                    }
                }
                None => {
                    for s in 0..self.num_blocks {
                        if self.block_unigram_has_all(s, &req_1b) {
                            out.push(s as u32);
                        }
                    }
                }
            }
            if out.is_empty() {
                return ByteFilterResult::ZeroReject {
                    reason: "Block1BZeroReject",
                };
            }
            return ByteFilterResult::Candidates {
                slots: out,
                is_exact_for_cue: true,
                filter_mode: "Block1BExact",
            };
        }

        // Stage 3: Collect Exact Block-ID Postings (Selective 3B + Selective 2B DV + Exact 2B Bitsets)
        let mut exact_lists: Vec<Vec<u32>> = Vec::new();
        let mut exact_bitsets: Vec<usize> = Vec::new();
        let mut exact_3b_hit = false;
        let mut exact_2b_all = true;

        if cue.len() >= 3 && !self.trigram_keys.is_empty() {
            let mut tmp = Vec::new();
            for w in cue.windows(3) {
                let x = (w[0] as u32) | ((w[1] as u32) << 8) | ((w[2] as u32) << 16);
                if self.lookup_trigram_dv(x, &mut tmp) {
                    exact_3b_hit = true;
                    exact_lists.push(tmp.clone());
                }
            }
        }

        if !self.bigram_kind.is_empty() {
            let mut tmp = Vec::new();
            for w in cue.windows(2) {
                let p = ((w[0] as usize) << 8) | (w[1] as usize);
                match self.bigram_kind[p] {
                    BG_ABSENT => {
                        return ByteFilterResult::ZeroReject {
                            reason: "Exact2BZeroReject",
                        };
                    }
                    BG_DV_LIST => {
                        self.decode_bigram_dv(p, &mut tmp);
                        exact_lists.push(tmp.clone());
                    }
                    BG_BITSET => {
                        exact_bitsets.push(self.bigram_meta[p] as usize);
                    }
                    _ => {
                        exact_2b_all = false;
                    }
                }
            }
        } else {
            exact_2b_all = false;
        }

        // Deduplicate bitsets
        exact_bitsets.sort_unstable();
        exact_bitsets.dedup();

        // Prepare Bloom probes (3B Bloom + 2B Bloom)
        let tg_probes = if cue.len() >= 3 {
            self.trigram_bloom
                .as_ref()
                .map(|tb| tb.compile_probes(cue))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let bg_probes = if !exact_2b_all {
            self.compile_bigram_bloom_probes(cue)
        } else {
            Vec::new()
        };

        let is_exact_for_cue =
            (cue.len() == 2 && exact_2b_all) || (cue.len() == 3 && exact_3b_hit);

        let has_any_block_filter = !exact_lists.is_empty()
            || !exact_bitsets.is_empty()
            || !tg_probes.is_empty()
            || !bg_probes.is_empty()
            || has_1b;

        if !has_any_block_filter {
            return ByteFilterResult::PassAll;
        }

        // Stage 4: Fast Intersection Driven by Smallest Exact List, or Bitset/Bloom Sweep
        let mut cands: Vec<u32>;
        let filter_mode: &'static str;

        if !exact_lists.is_empty() {
            exact_lists.sort_unstable_by_key(|v| v.len());
            cands = exact_lists.remove(0);
            if let Some(sc) = scope_slots {
                cands = intersect_sorted_u32(&cands, sc);
            }
            for other in &exact_lists {
                if cands.is_empty() {
                    break;
                }
                cands = intersect_sorted_u32(&cands, other);
            }
            if !exact_bitsets.is_empty() && !cands.is_empty() {
                cands.retain(|&s| {
                    let su = s as usize;
                    exact_bitsets.iter().all(|&bi| self.bitset_contains(bi, su))
                });
            }
            if !bg_probes.is_empty() && !cands.is_empty() {
                cands.retain(|&s| self.block_bigram_bloom_may_contain(s as usize, &bg_probes));
            }
            if !tg_probes.is_empty() && !cands.is_empty() {
                if let Some(ref tb) = self.trigram_bloom {
                    cands.retain(|&s| tb.may_contain_slot(s as usize, &tg_probes));
                }
            }
            if has_1b && !cands.is_empty() {
                cands.retain(|&s| self.block_unigram_has_all(s as usize, &req_1b));
            }
            filter_mode = if exact_3b_hit {
                "Selective3BExact"
            } else if cue.len() == 2 {
                "Selective2BExact"
            } else {
                "Hybrid2B3B"
            };
        } else if !exact_bitsets.is_empty() {
            // Intersect 2B bitsets word-by-word! Super fast (~300 words for 10M!)
            let nwords = self.bigram_bitset_words_per_key;
            cands = Vec::new();
            if let Some(sc) = scope_slots {
                for &s in sc {
                    let su = s as usize;
                    if !exact_bitsets.iter().all(|&bi| self.bitset_contains(bi, su)) {
                        continue;
                    }
                    if !bg_probes.is_empty() && !self.block_bigram_bloom_may_contain(su, &bg_probes)
                    {
                        continue;
                    }
                    if !tg_probes.is_empty() {
                        if let Some(ref tb) = self.trigram_bloom {
                            if !tb.may_contain_slot(su, &tg_probes) {
                                continue;
                            }
                        }
                    }
                    if has_1b && !self.block_unigram_has_all(su, &req_1b) {
                        continue;
                    }
                    cands.push(s);
                }
            } else {
                for wi in 0..nwords {
                    let mut w = !0u64;
                    for &bi in &exact_bitsets {
                        w &= self.bigram_bitset_data[bi * nwords + wi];
                        if w == 0 {
                            break;
                        }
                    }
                    while w != 0 {
                        let tz = w.trailing_zeros() as usize;
                        let s = (wi << 6) + tz;
                        w &= w - 1;
                        if s >= self.num_blocks {
                            break;
                        }
                        if !bg_probes.is_empty()
                            && !self.block_bigram_bloom_may_contain(s, &bg_probes)
                        {
                            continue;
                        }
                        if !tg_probes.is_empty() {
                            if let Some(ref tb) = self.trigram_bloom {
                                if !tb.may_contain_slot(s, &tg_probes) {
                                    continue;
                                }
                            }
                        }
                        if has_1b && !self.block_unigram_has_all(s, &req_1b) {
                            continue;
                        }
                        cands.push(s as u32);
                    }
                }
            }
            filter_mode = if cue.len() == 2 {
                "Bitset2BExact"
            } else {
                "Bitset2B+3BBloom"
            };
        } else {
            // Bloom / 1B sweep over scope or all blocks
            cands = Vec::new();
            let check_slot = |s: usize| -> bool {
                if !tg_probes.is_empty() {
                    if let Some(ref tb) = self.trigram_bloom {
                        if !tb.may_contain_slot(s, &tg_probes) {
                            return false;
                        }
                    }
                }
                if !bg_probes.is_empty() && !self.block_bigram_bloom_may_contain(s, &bg_probes) {
                    return false;
                }
                if has_1b && !self.block_unigram_has_all(s, &req_1b) {
                    return false;
                }
                true
            };
            match scope_slots {
                Some(sc) => {
                    for &s in sc {
                        if check_slot(s as usize) {
                            cands.push(s);
                        }
                    }
                }
                None => {
                    for s in 0..self.num_blocks {
                        if check_slot(s) {
                            cands.push(s as u32);
                        }
                    }
                }
            }
            filter_mode = if !bg_probes.is_empty() && !tg_probes.is_empty() {
                "Bloom2B+3B"
            } else if !bg_probes.is_empty() {
                "Bloom2B"
            } else if !tg_probes.is_empty() {
                "Bloom3B"
            } else {
                "Block1B"
            };
        }

        if cands.is_empty() {
            return ByteFilterResult::ZeroReject {
                reason: "BlockFilterZeroReject",
            };
        }
        ByteFilterResult::Candidates {
            slots: cands,
            is_exact_for_cue,
            filter_mode,
        }
    }

    /// Serialize into compact binary `AZMF` v1 format.
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let cfg_json = serde_json::to_vec(&self.config).map_err(|e| e.to_string())?;
        let tb_bytes = self
            .trigram_bloom
            .as_ref()
            .map(|t| t.to_bytes())
            .unwrap_or_default();

        let mut out = Vec::with_capacity(self.stats().total_raw_bytes + 4096);
        out.extend_from_slice(b"AZMF");
        out.push(1u8); // version
        out.push(if self.sequential_ids { 1u8 } else { 0u8 });
        out.push(0u8);
        out.push(0u8);
        out.extend_from_slice(&(self.num_blocks as u32).to_le_bytes());
        out.extend_from_slice(&(cfg_json.len() as u32).to_le_bytes());
        out.extend_from_slice(&cfg_json);

        if !self.sequential_ids {
            for &bid in &self.slot_to_bid {
                out.extend_from_slice(&bid.to_le_bytes());
            }
        }

        // Section 1: trigram_bloom
        out.extend_from_slice(&(tb_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&tb_bytes);

        // Section 2: block_unigram_bits
        out.extend_from_slice(&(self.block_unigram_bits.len() as u32).to_le_bytes());
        for &w in &self.block_unigram_bits {
            out.extend_from_slice(&w.to_le_bytes());
        }

        // Section 3: corpus_bigram_bits
        out.extend_from_slice(&(self.corpus_bigram_bits.len() as u32).to_le_bytes());
        for &w in &self.corpus_bigram_bits {
            out.extend_from_slice(&w.to_le_bytes());
        }

        // Section 4: corpus_trigram_bits
        out.extend_from_slice(&(self.corpus_trigram_bits.len() as u32).to_le_bytes());
        for &w in &self.corpus_trigram_bits {
            out.extend_from_slice(&w.to_le_bytes());
        }

        // Section 5: bigram_bloom_bits
        out.extend_from_slice(&(self.bigram_bloom_bits.len() as u32).to_le_bytes());
        for &w in &self.bigram_bloom_bits {
            out.extend_from_slice(&w.to_le_bytes());
        }

        // Section 6: selective 2B DV + high-BF bitsets (compact sparse header!)
        let has_2b_table = !self.bigram_kind.is_empty();
        out.push(if has_2b_table { 1u8 } else { 0u8 });
        if has_2b_table {
            let dv_keys: Vec<u16> = self
                .bigram_kind
                .iter()
                .enumerate()
                .filter_map(|(p, &k)| if k == BG_DV_LIST { Some(p as u16) } else { None })
                .collect();
            let bs_keys: Vec<u16> = self
                .bigram_kind
                .iter()
                .enumerate()
                .filter_map(|(p, &k)| if k == BG_BITSET { Some(p as u16) } else { None })
                .collect();
            let un_keys: Vec<u16> = self
                .bigram_kind
                .iter()
                .enumerate()
                .filter_map(|(p, &k)| {
                    if k == BG_UNINDEXED_HIGH {
                        Some(p as u16)
                    } else {
                        None
                    }
                })
                .collect();

            out.extend_from_slice(&(dv_keys.len() as u32).to_le_bytes());
            out.extend_from_slice(&(self.bigram_dv_data.len() as u32).to_le_bytes());
            for p in dv_keys {
                out.extend_from_slice(&p.to_le_bytes());
                out.extend_from_slice(&self.bigram_count[p as usize].to_le_bytes());
                out.extend_from_slice(&self.bigram_meta[p as usize].to_le_bytes());
            }
            out.extend_from_slice(&self.bigram_dv_data);

            out.extend_from_slice(&(bs_keys.len() as u32).to_le_bytes());
            out.extend_from_slice(&(self.bigram_bitset_words_per_key as u32).to_le_bytes());
            for p in &bs_keys {
                out.extend_from_slice(&p.to_le_bytes());
                out.extend_from_slice(&self.bigram_meta[*p as usize].to_le_bytes());
            }
            for &w in &self.bigram_bitset_data {
                out.extend_from_slice(&w.to_le_bytes());
            }

            out.extend_from_slice(&(un_keys.len() as u32).to_le_bytes());
            for p in un_keys {
                out.extend_from_slice(&p.to_le_bytes());
            }
        }

        // Section 7: selective 3B DV
        out.extend_from_slice(&(self.trigram_keys.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.trigram_dv_data.len() as u32).to_le_bytes());
        for i in 0..self.trigram_keys.len() {
            let k = self.trigram_keys[i];
            out.push((k & 0xFF) as u8);
            out.push(((k >> 8) & 0xFF) as u8);
            out.push(((k >> 16) & 0xFF) as u8);
            out.extend_from_slice(&self.trigram_counts[i].to_le_bytes());
        }
        out.extend_from_slice(&self.trigram_dv_data);

        Ok(out)
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self, String> {
        let read_u8 = |p: &mut usize| -> Result<u8, String> {
            if *p >= data.len() {
                return Err("AZMF unexpected EOF".into());
            }
            let v = data[*p];
            *p += 1;
            Ok(v)
        };
        let read_u16 = |p: &mut usize| -> Result<u16, String> {
            if *p + 2 > data.len() {
                return Err("AZMF unexpected EOF (u16)".into());
            }
            let v = u16::from_le_bytes([data[*p], data[*p + 1]]);
            *p += 2;
            Ok(v)
        };
        let read_u32 = |p: &mut usize| -> Result<u32, String> {
            if *p + 4 > data.len() {
                return Err("AZMF unexpected EOF (u32)".into());
            }
            let v = u32::from_le_bytes([data[*p], data[*p + 1], data[*p + 2], data[*p + 3]]);
            *p += 4;
            Ok(v)
        };
        let read_u64_vec = |p: &mut usize, n: usize| -> Result<Vec<u64>, String> {
            let bytes_n = n.checked_mul(8).ok_or("AZMF u64 overflow")?;
            if *p + bytes_n > data.len() {
                return Err("AZMF unexpected EOF (u64 vec)".into());
            }
            let mut v = Vec::with_capacity(n);
            for _ in 0..n {
                v.push(u64::from_le_bytes(data[*p..*p + 8].try_into().unwrap()));
                *p += 8;
            }
            Ok(v)
        };

        if data.len() < 16 || &data[0..4] != b"AZMF" {
            return Err("invalid AZMF magic".into());
        }
        let mut pos = 4usize;
        let ver = read_u8(&mut pos)?;
        if ver != 1 {
            return Err(format!("unsupported AZMF version {}", ver));
        }
        let sequential_ids = read_u8(&mut pos)? != 0;
        let _r1 = read_u8(&mut pos)?;
        let _r2 = read_u8(&mut pos)?;
        let num_blocks = read_u32(&mut pos)? as usize;
        let cfg_len = read_u32(&mut pos)? as usize;
        if pos + cfg_len > data.len() {
            return Err("AZMF truncated config".into());
        }
        let config: MultiGranByteFilterConfig =
            serde_json::from_slice(&data[pos..pos + cfg_len]).map_err(|e| e.to_string())?;
        pos += cfg_len;

        let mut slot_to_bid = Vec::with_capacity(num_blocks);
        let mut bid_to_slot = HashMap::new();
        if sequential_ids {
            for i in 0..num_blocks {
                slot_to_bid.push(i as u32);
            }
        } else {
            bid_to_slot.reserve(num_blocks);
            for i in 0..num_blocks {
                let bid = read_u32(&mut pos)?;
                slot_to_bid.push(bid);
                bid_to_slot.insert(bid, i as u32);
            }
        }

        // Section 1: trigram_bloom
        let tb_len = read_u32(&mut pos)? as usize;
        if pos + tb_len > data.len() {
            return Err("AZMF truncated trigram_bloom".into());
        }
        let trigram_bloom = if tb_len > 0 {
            Some(BlockTrigramFilter::from_bytes(&data[pos..pos + tb_len])?)
        } else {
            None
        };
        pos += tb_len;

        // Section 2..5
        let n_u1 = read_u32(&mut pos)? as usize;
        let block_unigram_bits = read_u64_vec(&mut pos, n_u1)?;
        let n_c2 = read_u32(&mut pos)? as usize;
        let corpus_bigram_bits = read_u64_vec(&mut pos, n_c2)?;
        let n_c3 = read_u32(&mut pos)? as usize;
        let corpus_trigram_bits = read_u64_vec(&mut pos, n_c3)?;
        let corpus_trigram_mask = if !corpus_trigram_bits.is_empty() {
            ((corpus_trigram_bits.len() * 64) - 1) as u32
        } else {
            0u32
        };
        let n_b2 = read_u32(&mut pos)? as usize;
        let bigram_bloom_bits = read_u64_vec(&mut pos, n_b2)?;
        let bigram_bloom_words_per_block = config.bigram_bits_per_block / 64;

        // Section 6
        let has_2b_table = read_u8(&mut pos)? != 0;
        let mut bigram_kind = Vec::new();
        let mut bigram_meta = Vec::new();
        let mut bigram_count = Vec::new();
        let mut bigram_dv_data = Vec::new();
        let mut bigram_bitset_words_per_key = 0usize;
        let mut bigram_bitset_data = Vec::new();
        if has_2b_table {
            bigram_kind = vec![BG_ABSENT; 65536];
            bigram_meta = vec![0u32; 65536];
            bigram_count = vec![0u16; 65536];
            let dv_k = read_u32(&mut pos)? as usize;
            let dv_len = read_u32(&mut pos)? as usize;
            for _ in 0..dv_k {
                let p = read_u16(&mut pos)? as usize;
                let cnt = read_u16(&mut pos)?;
                let off = read_u32(&mut pos)?;
                bigram_kind[p] = BG_DV_LIST;
                bigram_count[p] = cnt;
                bigram_meta[p] = off;
            }
            if pos + dv_len > data.len() {
                return Err("AZMF truncated bigram_dv_data".into());
            }
            bigram_dv_data = data[pos..pos + dv_len].to_vec();
            pos += dv_len;

            let bs_k = read_u32(&mut pos)? as usize;
            bigram_bitset_words_per_key = read_u32(&mut pos)? as usize;
            for _ in 0..bs_k {
                let p = read_u16(&mut pos)? as usize;
                let idx = read_u32(&mut pos)?;
                bigram_kind[p] = BG_BITSET;
                bigram_meta[p] = idx;
            }
            bigram_bitset_data = read_u64_vec(&mut pos, bs_k * bigram_bitset_words_per_key)?;

            let un_k = read_u32(&mut pos)? as usize;
            for _ in 0..un_k {
                let p = read_u16(&mut pos)? as usize;
                bigram_kind[p] = BG_UNINDEXED_HIGH;
            }
        }

        // Section 7: selective 3B DV (reconstruct byte offsets cleanly from varint lengths)
        let t3_k = read_u32(&mut pos)? as usize;
        let t3_len = read_u32(&mut pos)? as usize;
        let mut trigram_keys = Vec::with_capacity(t3_k);
        let mut trigram_counts = Vec::with_capacity(t3_k);
        for _ in 0..t3_k {
            let b0 = read_u8(&mut pos)? as u32;
            let b1 = read_u8(&mut pos)? as u32;
            let b2 = read_u8(&mut pos)? as u32;
            let cnt = read_u16(&mut pos)?;
            trigram_keys.push(b0 | (b1 << 8) | (b2 << 16));
            trigram_counts.push(cnt);
        }
        if pos + t3_len > data.len() {
            return Err("AZMF truncated trigram_dv_data".into());
        }
        let trigram_dv_data = data[pos..pos + t3_len].to_vec();
        pos += t3_len;

        // Recompute trigram_offsets by scanning varints once (fast O(t3_len))
        let mut trigram_offsets = Vec::with_capacity(t3_k);
        let mut dv_pos = 0usize;
        for &cnt in &trigram_counts {
            trigram_offsets.push(dv_pos as u32);
            for _ in 0..cnt {
                while dv_pos < trigram_dv_data.len() {
                    let b = trigram_dv_data[dv_pos];
                    dv_pos += 1;
                    if (b & 0x80) == 0 {
                        break;
                    }
                }
            }
        }

        if pos != data.len() {
            return Err(format!("AZMF trailing bytes: {} vs {}", pos, data.len()));
        }

        Ok(Self {
            config,
            num_blocks,
            sequential_ids,
            slot_to_bid,
            bid_to_slot,
            trigram_bloom,
            block_unigram_bits,
            corpus_bigram_bits,
            corpus_trigram_bits,
            corpus_trigram_mask,
            bigram_bloom_bits,
            bigram_bloom_words_per_block,
            bigram_kind,
            bigram_meta,
            bigram_count,
            bigram_dv_data,
            bigram_bitset_words_per_key,
            bigram_bitset_data,
            trigram_keys,
            trigram_offsets,
            trigram_counts,
            trigram_dv_data,
        })
    }
}
