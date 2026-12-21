use crate::format;
use crate::segment::Segment;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Payload compression backend selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum PayloadBackend {
    Raw = 0,
    VarintZstd = 1,
}

impl Default for PayloadBackend {
    fn default() -> Self {
        PayloadBackend::VarintZstd
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodecConfig {
    #[serde(default = "default_block_size")]
    pub block_size: usize,
    #[serde(default = "default_search_bigram_max_df")]
    pub search_bigram_max_df: usize,
    #[serde(default = "default_true")]
    pub retain_legacy_search_index: bool,
    #[serde(default)]
    pub enable_exact_tier: bool,
    #[serde(default)]
    pub selective_witness_tokens: Vec<u32>,
    #[serde(default)]
    pub selective_witness_bigrams: Vec<[u32; 2]>,
    #[serde(default)]
    pub witness_max_df_ratio: f64,
    /// zstd compression level for block payloads (default 3).
    #[serde(default = "default_payload_zstd_level")]
    pub payload_zstd_level: i32,
    /// zstd compression level for side tables (segment directory, metadata index, etc.) (default 19).
    #[serde(default = "default_sidetable_zstd_level")]
    pub sidetable_zstd_level: i32,
    /// Threshold above which witness local sets are encoded as bitmaps instead of delta-varint (default 32).
    #[serde(default = "default_witness_bitmap_threshold")]
    pub witness_bitmap_threshold: usize,
    /// Whether to store side tables (segment directory, metadata index) separately from header (default true).
    #[serde(default = "default_true")]
    pub header_split: bool,
    /// Payload compression backend (default VarintZstd).
    #[serde(default)]
    pub payload_backend: PayloadBackend,
    /// Optional adaptive token cap per compressed block (0 = disabled, fixed block_size only).
    #[serde(default)]
    pub max_block_tokens: usize,
    /// Minimum DF to retain a 2-gram in exact tier (1 = keep all, 0 = drop all).
    #[serde(default = "default_one")]
    pub exact_bigram_min_df: usize,
    /// Minimum DF to retain a 3-gram in exact tier (1 = keep all, 0 = drop all).
    #[serde(default = "default_one")]
    pub exact_trigram_min_df: usize,
    /// False-Positive-Bounded (Parent-DF) threshold for 2-grams (0 = disabled; >0 keeps (a,b) iff min(df(a),df(b)) > tau2).
    #[serde(default)]
    pub exact_bigram_parent_min_df: usize,
    /// False-Positive-Bounded (Parent-DF) threshold for 3-grams (0 = disabled; >0 keeps (a,b,c) iff min(bound(a,b),bound(b,c)) > tau3).
    #[serde(default)]
    pub exact_trigram_parent_min_df: usize,
    /// Minimum DF to retain a 1-gram in exact tier (1 = keep all, 0 = drop all).
    #[serde(default = "default_one")]
    pub exact_unigram_min_df: usize,
    /// When true, `encode_searchable` skips building/writing SearchIndex completely (sets FEATURE_NO_SEARCH_INDEX).
    #[serde(default)]
    pub disable_search_index: bool,
}

fn default_block_size() -> usize {
    1024
}
fn default_search_bigram_max_df() -> usize {
    3
}
fn default_payload_zstd_level() -> i32 {
    3
}
fn default_sidetable_zstd_level() -> i32 {
    19
}
fn default_witness_bitmap_threshold() -> usize {
    32
}
fn default_true() -> bool {
    true
}
fn default_one() -> usize {
    1
}

/// Partition segments into contiguous blocks bounded by both `block_size` (max segments)
/// and optional `max_block_tokens` (0 = unlimited). A single segment exceeding
/// `max_block_tokens` occupies its own 1-segment block.
pub fn partition_segments(
    segments: &[Segment],
    block_size: usize,
    max_block_tokens: usize,
) -> Vec<(usize, usize)> {
    let max_segs = block_size.max(1);
    let mut ranges = Vec::new();
    let mut start = 0usize;
    let n = segments.len();
    while start < n {
        let mut end = start;
        let mut tok_sum = 0usize;
        while end < n && (end - start) < max_segs {
            let slen = segments[end].token_ids.len();
            if max_block_tokens > 0 && end > start && tok_sum + slen > max_block_tokens {
                break;
            }
            tok_sum += slen;
            end += 1;
        }
        ranges.push((start, end));
        start = end;
    }
    ranges
}

impl Default for CodecConfig {
    fn default() -> Self {
        CodecConfig {
            block_size: 1024,
            search_bigram_max_df: 3,
            retain_legacy_search_index: true,
            enable_exact_tier: false,
            selective_witness_tokens: Vec::new(),
            selective_witness_bigrams: Vec::new(),
            witness_max_df_ratio: 0.8,
            payload_zstd_level: 3,
            sidetable_zstd_level: 19,
            witness_bitmap_threshold: 32,
            header_split: true,
            payload_backend: PayloadBackend::VarintZstd,
            max_block_tokens: 0,
            exact_bigram_min_df: 1,
            exact_trigram_min_df: 1,
            exact_bigram_parent_min_df: 0,
            exact_trigram_parent_min_df: 0,
            exact_unigram_min_df: 1,
            disable_search_index: false,
        }
    }
}

impl CodecConfig {
    pub fn witness_bigram_pairs(&self) -> Vec<(u32, u32)> {
        self.selective_witness_bigrams
            .iter()
            .map(|pair| (pair[0], pair[1]))
            .collect()
    }
}

// --- Writer helpers ---
fn w8(buf: &mut Vec<u8>, v: u8) {
    buf.push(v);
}
fn w16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}
fn w32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}
fn w64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}
fn wvarint(buf: &mut Vec<u8>, value: u64) {
    let mut v = value;
    while v >= 0x80 {
        buf.push((v as u8 & 0x7F) | 0x80);
        v >>= 7;
    }
    buf.push(v as u8);
}

fn role_enum(s: &str) -> u8 {
    format::ROLE_ENUM
        .iter()
        .find(|(n, _)| *n == s)
        .map(|(_, v)| *v)
        .unwrap_or(255)
}
fn segtype_enum(s: &str) -> u8 {
    format::SEGTYPE_ENUM
        .iter()
        .find(|(n, _)| *n == s)
        .map(|(_, v)| *v)
        .unwrap_or(255)
}

fn build_intern_tables(segments: &[Segment]) -> format::InternTables {
    let mut agents = BTreeSet::new();
    let mut tools = BTreeSet::new();
    for s in segments {
        agents.insert(s.agent_id.clone());
        if let Some(ref t) = s.tool_name {
            tools.insert(t.clone());
        }
    }
    format::InternTables {
        agent_ids: agents.into_iter().collect(),
        tool_names: tools.into_iter().collect(),
    }
}

/// Default threshold for witness bitmap encoding. Used when config does not override.
/// If a pooled witness local set has more entries than this threshold,
/// encode as a fixed 256-bit bitmap instead of a delta-varint list.
/// Threshold 32 was chosen empirically: bitmap always costs 33 bytes
/// (1 tag + 32 bitmap), while delta-varint costs ~2 bytes/entry for
/// sparse sets, making bitmaps cheaper above ~16 entries but zstd
/// compression on sparse bitmaps moves the practical crossover to ~32 on
/// the current witness geometry.
#[allow(dead_code)]
const DEFAULT_WITNESS_BITMAP_THRESHOLD: usize = 32;

/// Encode a sorted local-set as a fixed 256-bit (32-byte) bitmap.
/// Bit i is set iff i appears in the set. local_ids must be sorted u16s.
fn encode_local_set_bitmap(local_ids: &[u16]) -> [u8; 32] {
    let mut bitmap = [0u8; 32];
    for &id in local_ids {
        let byte_idx = (id / 8) as usize;
        let bit_idx = id % 8;
        if byte_idx < 32 {
            bitmap[byte_idx] |= 1u8 << bit_idx;
        }
    }
    bitmap
}

fn encode_token_payload(token_ids: &[u32]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(token_ids.len() * 2);
    for &tid in token_ids {
        wvarint(&mut buf, tid as u64);
    }
    buf
}

// --- Indexed helpers ---
fn build_metadata_index(dir: &[format::SegmentDirectoryEntry]) -> format::MetadataIndex {
    let mut by_role: HashMap<u8, Vec<u64>> = HashMap::new();
    let mut by_type: HashMap<u8, Vec<u64>> = HashMap::new();
    let mut by_agent: HashMap<u16, Vec<u64>> = HashMap::new();
    let mut by_tool: HashMap<u16, Vec<u64>> = HashMap::new();
    for entry in dir {
        by_role
            .entry(entry.role)
            .or_default()
            .push(entry.segment_id);
        by_type
            .entry(entry.segment_type)
            .or_default()
            .push(entry.segment_id);
        by_agent
            .entry(entry.agent_id_idx)
            .or_default()
            .push(entry.segment_id);
        if entry.tool_name_idx != 0 {
            by_tool
                .entry(entry.tool_name_idx)
                .or_default()
                .push(entry.segment_id);
        }
    }
    for ids in by_role.values_mut() {
        ids.sort_unstable();
    }
    for ids in by_type.values_mut() {
        ids.sort_unstable();
    }
    for ids in by_agent.values_mut() {
        ids.sort_unstable();
    }
    for ids in by_tool.values_mut() {
        ids.sort_unstable();
    }
    format::MetadataIndex {
        by_role,
        by_type,
        by_agent,
        by_tool,
    }
}

fn build_search_index(
    segments: &[Segment],
    seg_block_ids: &[u32],
    search_bigram_max_df: usize,
    retain_legacy_search_index: bool,
    enable_exact_tier: bool,
    exact_unigram_min_df: usize,
    exact_bigram_min_df: usize,
    exact_trigram_min_df: usize,
    exact_bigram_parent_min_df: usize,
    exact_trigram_parent_min_df: usize,
) -> format::SearchIndex {
    let mut by_token: HashMap<u32, Vec<u64>> = HashMap::new();
    let mut by_bigram: HashMap<(u32, u32), Vec<u64>> = HashMap::new();
    let mut exact_by_token: HashMap<u32, Vec<u64>> = HashMap::new();
    let mut exact_by_bigram: HashMap<(u32, u32), Vec<u64>> = HashMap::new();
    let mut exact_by_trigram: HashMap<(u32, u32, u32), Vec<u64>> = HashMap::new();

    let use_parent_df = enable_exact_tier
        && (exact_bigram_parent_min_df > 0 || exact_trigram_parent_min_df > 0);
    let mut seen_tokens: HashSet<u32> = HashSet::new();
    let mut seen_bigrams: HashSet<(u32, u32)> = HashSet::new();
    let mut seen_trigrams: HashSet<(u32, u32, u32)> = HashSet::new();

    if use_parent_df {
        // Tier-staged False-Positive-Bounded (Parent-DF) construction:
        // Pass 1: 1-grams (+ legacy block index if retained)
        let mut uni_df_fallback: HashMap<u32, usize> = HashMap::new();
        for (seg_idx, seg) in segments.iter().enumerate() {
            let block_id = seg_block_ids[seg_idx] as u64;
            let segment_id = seg.segment_id;
            seen_tokens.clear();
            for &tid in &seg.token_ids {
                if seen_tokens.insert(tid) {
                    if retain_legacy_search_index {
                        by_token.entry(tid).or_default().push(block_id);
                    }
                    if exact_unigram_min_df >= 1 {
                        exact_by_token.entry(tid).or_default().push(segment_id);
                    } else {
                        *uni_df_fallback.entry(tid).or_insert(0) += 1;
                    }
                }
            }
            if retain_legacy_search_index {
                seen_bigrams.clear();
                for pair in seg.token_ids.windows(2) {
                    let key = (pair[0], pair[1]);
                    if seen_bigrams.insert(key) {
                        by_bigram.entry(key).or_default().push(block_id);
                    }
                }
            }
        }
        let uni_df_lookup = |tid: u32| -> usize {
            if exact_unigram_min_df >= 1 {
                exact_by_token.get(&tid).map_or(0, Vec::len)
            } else {
                uni_df_fallback.get(&tid).copied().unwrap_or(0)
            }
        };
        // Pass 2: 2-grams filtered by min(df1[a], df1[b]) > exact_bigram_parent_min_df
        if exact_bigram_min_df >= 1 {
            let tau2 = exact_bigram_parent_min_df;
            for seg in segments {
                let segment_id = seg.segment_id;
                seen_bigrams.clear();
                for pair in seg.token_ids.windows(2) {
                    let (a, b) = (pair[0], pair[1]);
                    if tau2 > 0 {
                        let dfa = uni_df_lookup(a);
                        if dfa <= tau2 {
                            continue;
                        }
                        let dfb = uni_df_lookup(b);
                        if dfb <= tau2 {
                            continue;
                        }
                    }
                    let key = (a, b);
                    if seen_bigrams.insert(key) {
                        exact_by_bigram.entry(key).or_default().push(segment_id);
                    }
                }
            }
            if exact_bigram_min_df > 1 {
                exact_by_bigram.retain(|_, v| v.len() >= exact_bigram_min_df);
            }
        }
        // Pass 3: 3-grams filtered by min(bound(a,b), bound(b,c)) > exact_trigram_parent_min_df
        // Sound upper bound: bound(x,y) = df2(x,y) if (x,y) indexed, else min(df1(x), df1(y)).
        if exact_trigram_min_df >= 1 {
            let tau3 = exact_trigram_parent_min_df;
            for seg in segments {
                let segment_id = seg.segment_id;
                seen_trigrams.clear();
                for tri in seg.token_ids.windows(3) {
                    let (a, b, c) = (tri[0], tri[1], tri[2]);
                    if tau3 > 0 {
                        let p_ab = exact_by_bigram
                            .get(&(a, b))
                            .map(Vec::len)
                            .unwrap_or_else(|| uni_df_lookup(a).min(uni_df_lookup(b)));
                        if p_ab <= tau3 {
                            continue;
                        }
                        let p_bc = exact_by_bigram
                            .get(&(b, c))
                            .map(Vec::len)
                            .unwrap_or_else(|| uni_df_lookup(b).min(uni_df_lookup(c)));
                        if p_bc <= tau3 {
                            continue;
                        }
                    }
                    let key = (a, b, c);
                    if seen_trigrams.insert(key) {
                        exact_by_trigram.entry(key).or_default().push(segment_id);
                    }
                }
            }
            if exact_trigram_min_df > 1 {
                exact_by_trigram.retain(|_, v| v.len() >= exact_trigram_min_df);
            }
        }
        if exact_unigram_min_df > 1 {
            exact_by_token.retain(|_, v| v.len() >= exact_unigram_min_df);
        }
    } else {
        let two_pass_bi = enable_exact_tier && exact_bigram_min_df > 1;
        let two_pass_tri = enable_exact_tier && exact_trigram_min_df > 1;
        let mut bi_counts: HashMap<(u32, u32), u32> = HashMap::new();
        let mut tri_counts: HashMap<(u32, u32, u32), u32> = HashMap::new();

        for (seg_idx, seg) in segments.iter().enumerate() {
            let block_id = seg_block_ids[seg_idx] as u64;
            let segment_id = seg.segment_id;

            seen_tokens.clear();
            for &tid in &seg.token_ids {
                if seen_tokens.insert(tid) {
                    if retain_legacy_search_index {
                        by_token.entry(tid).or_default().push(block_id);
                    }
                    if enable_exact_tier && exact_unigram_min_df >= 1 {
                        exact_by_token.entry(tid).or_default().push(segment_id);
                    }
                }
            }

            if retain_legacy_search_index || (enable_exact_tier && exact_bigram_min_df >= 1) {
                seen_bigrams.clear();
                for pair in seg.token_ids.windows(2) {
                    let key = (pair[0], pair[1]);
                    if seen_bigrams.insert(key) {
                        if retain_legacy_search_index {
                            by_bigram.entry(key).or_default().push(block_id);
                        }
                        if enable_exact_tier {
                            if exact_bigram_min_df == 1 {
                                exact_by_bigram.entry(key).or_default().push(segment_id);
                            } else if two_pass_bi {
                                *bi_counts.entry(key).or_insert(0) += 1;
                            }
                        }
                    }
                }
            }

            if enable_exact_tier && exact_trigram_min_df >= 1 {
                seen_trigrams.clear();
                for tri in seg.token_ids.windows(3) {
                    let key = (tri[0], tri[1], tri[2]);
                    if seen_trigrams.insert(key) {
                        if exact_trigram_min_df == 1 {
                            exact_by_trigram.entry(key).or_default().push(segment_id);
                        } else if two_pass_tri {
                            *tri_counts.entry(key).or_insert(0) += 1;
                        }
                    }
                }
            }
        }

        if enable_exact_tier && exact_unigram_min_df > 1 {
            exact_by_token.retain(|_, v| v.len() >= exact_unigram_min_df);
        }
        if two_pass_bi {
            bi_counts.retain(|_, c| (*c as usize) >= exact_bigram_min_df);
            exact_by_bigram.reserve(bi_counts.len());
            for (&k, &c) in &bi_counts {
                exact_by_bigram.insert(k, Vec::with_capacity(c as usize));
            }
            drop(bi_counts);
        }
        if two_pass_tri {
            tri_counts.retain(|_, c| (*c as usize) >= exact_trigram_min_df);
            exact_by_trigram.reserve(tri_counts.len());
            for (&k, &c) in &tri_counts {
                exact_by_trigram.insert(k, Vec::with_capacity(c as usize));
            }
            drop(tri_counts);
        }
        if (two_pass_bi && !exact_by_bigram.is_empty())
            || (two_pass_tri && !exact_by_trigram.is_empty())
        {
            for seg in segments {
                let segment_id = seg.segment_id;
                if two_pass_bi && !exact_by_bigram.is_empty() {
                    seen_bigrams.clear();
                    for pair in seg.token_ids.windows(2) {
                        let key = (pair[0], pair[1]);
                        if exact_by_bigram.contains_key(&key) && seen_bigrams.insert(key) {
                            exact_by_bigram.get_mut(&key).unwrap().push(segment_id);
                        }
                    }
                }
                if two_pass_tri && !exact_by_trigram.is_empty() {
                    seen_trigrams.clear();
                    for tri in seg.token_ids.windows(3) {
                        let key = (tri[0], tri[1], tri[2]);
                        if exact_by_trigram.contains_key(&key) && seen_trigrams.insert(key) {
                            exact_by_trigram.get_mut(&key).unwrap().push(segment_id);
                        }
                    }
                }
            }
        }
    }

    if retain_legacy_search_index {
        for ids in by_token.values_mut() {
            ids.sort_unstable();
            ids.dedup();
        }
        if search_bigram_max_df == 0 {
            by_bigram.clear();
        } else {
            by_bigram.retain(|_, ids| ids.len() <= search_bigram_max_df);
        }
        for ids in by_bigram.values_mut() {
            ids.sort_unstable();
            ids.dedup();
        }
    }
    if enable_exact_tier {
        for ids in exact_by_token.values_mut() {
            ids.sort_unstable();
            ids.dedup();
        }
        for ids in exact_by_bigram.values_mut() {
            ids.sort_unstable();
            ids.dedup();
        }
        for ids in exact_by_trigram.values_mut() {
            ids.sort_unstable();
            ids.dedup();
        }
    }
    format::SearchIndex {
        by_token,
        by_bigram,
        exact_by_token,
        exact_by_bigram,
        exact_by_trigram,
        resident_exact: None,
        witness_by_token: HashMap::new(),
        witness_by_bigram: HashMap::new(),
    }
}

fn build_selective_witness_index(
    segments: &[Segment],
    block_size: usize,
    witness_tokens: &[u32],
    witness_bigrams: &[(u32, u32)],
    witness_max_df_ratio: f64,
) -> (
    HashMap<u32, Vec<format::WitnessPosting>>,
    HashMap<(u32, u32), Vec<format::WitnessPosting>>,
) {
    let token_filter: HashSet<u32> = witness_tokens.iter().copied().collect();
    let bigram_filter: HashSet<(u32, u32)> = witness_bigrams.iter().copied().collect();
    let mut by_token: HashMap<u32, BTreeMap<u64, BTreeSet<u16>>> = HashMap::new();
    let mut by_bigram: HashMap<(u32, u32), BTreeMap<u64, BTreeSet<u16>>> = HashMap::new();

    for (seg_idx, seg) in segments.iter().enumerate() {
        let block_id = (seg_idx / block_size) as u64;
        let local_segment_id = (seg_idx % block_size) as u16;
        let token_set: HashSet<u32> = seg.token_ids.iter().copied().collect();
        for token in token_set {
            if token_filter.contains(&token) {
                by_token
                    .entry(token)
                    .or_default()
                    .entry(block_id)
                    .or_default()
                    .insert(local_segment_id);
            }
        }

        let bigram_set: HashSet<(u32, u32)> = seg
            .token_ids
            .windows(2)
            .map(|pair| (pair[0], pair[1]))
            .collect();
        for bigram in bigram_set {
            if bigram_filter.contains(&bigram) {
                by_bigram
                    .entry(bigram)
                    .or_default()
                    .entry(block_id)
                    .or_default()
                    .insert(local_segment_id);
            }
        }
    }

    // Dense-token pruning: remove postings for tokens/bigrams that appear
    // in >= witness_max_df_ratio of segments in a block. These dense features
    // carry minimal pruning signal yet consume significant posting bytes.
    // Implements the Phase 4.2 posting geometry optimization.
    // References: classic inverted-index pruning (Carmel et al., SIGIR 2001);
    // adapted for AgentZip-LS witness geometry.
    let num_blocks = (segments.len() + block_size - 1) / block_size;
    let mut block_seg_counts = vec![0u16; num_blocks];
    for (seg_idx, _seg) in segments.iter().enumerate() {
        let block_id = seg_idx / block_size;
        block_seg_counts[block_id] += 1;
    }

    let trim_map = |map: &mut BTreeMap<u64, BTreeSet<u16>>| {
        let mut to_remove: Vec<u64> = Vec::new();
        for (&block_id, locals) in map.iter() {
            if block_id as usize >= block_seg_counts.len() {
                continue;
            }
            let total_segs = block_seg_counts[block_id as usize];
            if total_segs == 0 {
                continue;
            }
            let coverage = locals.len() as f64 / total_segs as f64;
            if coverage >= witness_max_df_ratio {
                to_remove.push(block_id);
            }
        }
        for block_id in to_remove {
            map.remove(&block_id);
        }
    };

    for (_token, postings) in by_token.iter_mut() {
        trim_map(postings);
    }
    for (_bigram, postings) in by_bigram.iter_mut() {
        trim_map(postings);
    }

    let token_postings = by_token
        .into_iter()
        .filter_map(|(token, postings)| {
            if postings.is_empty() {
                return None;
            }
            let postings_vec = postings
                .into_iter()
                .map(|(block_id, locals)| format::WitnessPosting {
                    block_id,
                    segment_local_ids: locals.into_iter().collect(),
                })
                .collect();
            Some((token, postings_vec))
        })
        .collect();
    let bigram_postings = by_bigram
        .into_iter()
        .filter_map(|(bigram, postings)| {
            if postings.is_empty() {
                return None;
            }
            let postings_vec = postings
                .into_iter()
                .map(|(block_id, locals)| format::WitnessPosting {
                    block_id,
                    segment_local_ids: locals.into_iter().collect(),
                })
                .collect();
            Some((bigram, postings_vec))
        })
        .collect();
    (token_postings, bigram_postings)
}

fn build_witness_local_set_pool(
    index: &format::SearchIndex,
) -> (
    BTreeMap<u64, Vec<Vec<u16>>>,
    HashMap<(u64, Vec<u16>), usize>,
) {
    let mut per_block_sets: BTreeMap<u64, BTreeSet<Vec<u16>>> = BTreeMap::new();
    for postings in index.witness_by_token.values() {
        for posting in postings {
            per_block_sets
                .entry(posting.block_id)
                .or_default()
                .insert(posting.segment_local_ids.clone());
        }
    }
    for postings in index.witness_by_bigram.values() {
        for posting in postings {
            per_block_sets
                .entry(posting.block_id)
                .or_default()
                .insert(posting.segment_local_ids.clone());
        }
    }

    let mut pool = BTreeMap::new();
    let mut pool_index = HashMap::new();
    for (block_id, set_entries) in per_block_sets {
        let entries: Vec<Vec<u16>> = set_entries.into_iter().collect();
        for (set_idx, locals) in entries.iter().enumerate() {
            pool_index.insert((block_id, locals.clone()), set_idx);
        }
        pool.insert(block_id, entries);
    }
    (pool, pool_index)
}

fn encode_segment_directory(dir: &[format::SegmentDirectoryEntry]) -> Vec<u8> {
    let mut seg_id_col = Vec::new();
    let mut timestamp_col = Vec::new();
    let mut length_col = Vec::new();
    let mut dep_count_col = Vec::new();
    let mut deps_col = Vec::new();

    let mut prev_segment_id = 0u64;
    let mut prev_timestamp = 0u64;
    for entry in dir {
        wvarint(
            &mut seg_id_col,
            entry.segment_id.wrapping_sub(prev_segment_id),
        );
        prev_segment_id = entry.segment_id;
        wvarint(
            &mut timestamp_col,
            entry.timestamp.wrapping_sub(prev_timestamp),
        );
        prev_timestamp = entry.timestamp;
        wvarint(&mut length_col, entry.length_in_tokens as u64);
        wvarint(&mut dep_count_col, entry.dependency.len() as u64);
        let mut backward_distances: Vec<u64> = entry
            .dependency
            .iter()
            .filter_map(|&dep| entry.segment_id.checked_sub(dep))
            .collect();
        backward_distances.sort_unstable();
        let mut prev_dist = 0u64;
        for dist in backward_distances {
            wvarint(&mut deps_col, dist.wrapping_sub(prev_dist));
            prev_dist = dist;
        }
    }

    let mut buf = Vec::new();
    w32(&mut buf, dir.len() as u32);
    for col in [
        &seg_id_col,
        &timestamp_col,
        &length_col,
        &dep_count_col,
        &deps_col,
    ] {
        w32(&mut buf, col.len() as u32);
        buf.extend_from_slice(col);
    }
    buf
}

fn encode_metadata_index(index: &format::MetadataIndex) -> Vec<u8> {
    let mut buf = Vec::new();
    // by_role
    w32(&mut buf, index.by_role.len() as u32);
    let mut role_entries: Vec<_> = index.by_role.iter().collect();
    role_entries.sort_by_key(|(key, _)| **key);
    for (key, ids) in role_entries {
        w8(&mut buf, *key);
        wvarint(&mut buf, ids.len() as u64);
        let mut prev = 0u64;
        for id in ids {
            wvarint(&mut buf, id.wrapping_sub(prev));
            prev = *id;
        }
    }
    // by_type
    w32(&mut buf, index.by_type.len() as u32);
    let mut type_entries: Vec<_> = index.by_type.iter().collect();
    type_entries.sort_by_key(|(key, _)| **key);
    for (key, ids) in type_entries {
        w8(&mut buf, *key);
        wvarint(&mut buf, ids.len() as u64);
        let mut prev = 0u64;
        for id in ids {
            wvarint(&mut buf, id.wrapping_sub(prev));
            prev = *id;
        }
    }
    // by_agent
    w32(&mut buf, index.by_agent.len() as u32);
    let mut agent_entries: Vec<_> = index.by_agent.iter().collect();
    agent_entries.sort_by_key(|(key, _)| **key);
    for (key, ids) in agent_entries {
        wvarint(&mut buf, *key as u64);
        wvarint(&mut buf, ids.len() as u64);
        let mut prev = 0u64;
        for id in ids {
            wvarint(&mut buf, id.wrapping_sub(prev));
            prev = *id;
        }
    }
    // by_tool
    w32(&mut buf, index.by_tool.len() as u32);
    let mut tool_entries: Vec<_> = index.by_tool.iter().collect();
    tool_entries.sort_by_key(|(key, _)| **key);
    for (key, ids) in tool_entries {
        wvarint(&mut buf, *key as u64);
        wvarint(&mut buf, ids.len() as u64);
        let mut prev = 0u64;
        for id in ids {
            wvarint(&mut buf, id.wrapping_sub(prev));
            prev = *id;
        }
    }
    buf
}

fn encode_search_index(
    index: &format::SearchIndex,
    bitmap_threshold: usize,
    include_exact_tier: bool,
) -> Vec<u8> {
    let mut buf = Vec::new();
    w32(&mut buf, index.by_token.len() as u32);
    let mut token_entries: Vec<_> = index.by_token.iter().collect();
    token_entries.sort_by_key(|(token, _)| **token);
    for (token, ids) in token_entries {
        wvarint(&mut buf, *token as u64);
        wvarint(&mut buf, ids.len() as u64);
        let mut prev = 0u64;
        for id in ids {
            wvarint(&mut buf, id.wrapping_sub(prev));
            prev = *id;
        }
    }

    w32(&mut buf, index.by_bigram.len() as u32);
    let mut bigram_entries: Vec<_> = index.by_bigram.iter().collect();
    bigram_entries.sort_by_key(|((a, b), _)| (*a, *b));
    for ((a, b), ids) in bigram_entries {
        wvarint(&mut buf, *a as u64);
        wvarint(&mut buf, *b as u64);
        wvarint(&mut buf, ids.len() as u64);
        let mut prev = 0u64;
        for id in ids {
            wvarint(&mut buf, id.wrapping_sub(prev));
            prev = *id;
        }
    }

    if include_exact_tier {
        w32(&mut buf, index.exact_by_token.len() as u32);
        let mut exact_token_entries: Vec<_> = index.exact_by_token.iter().collect();
        exact_token_entries.sort_by_key(|(token, _)| **token);
        for (token, ids) in exact_token_entries {
            wvarint(&mut buf, *token as u64);
            wvarint(&mut buf, ids.len() as u64);
            let mut prev = 0u64;
            for id in ids {
                wvarint(&mut buf, id.wrapping_sub(prev));
                prev = *id;
            }
        }

        w32(&mut buf, index.exact_by_bigram.len() as u32);
        let mut exact_bigram_entries: Vec<_> = index.exact_by_bigram.iter().collect();
        exact_bigram_entries.sort_by_key(|((a, b), _)| (*a, *b));
        for ((a, b), ids) in exact_bigram_entries {
            wvarint(&mut buf, *a as u64);
            wvarint(&mut buf, *b as u64);
            wvarint(&mut buf, ids.len() as u64);
            let mut prev = 0u64;
            for id in ids {
                wvarint(&mut buf, id.wrapping_sub(prev));
                prev = *id;
            }
        }

        w32(&mut buf, index.exact_by_trigram.len() as u32);
        let mut exact_trigram_entries: Vec<_> = index.exact_by_trigram.iter().collect();
        exact_trigram_entries.sort_by_key(|((a, b, c), _)| (*a, *b, *c));
        for ((a, b, c), ids) in exact_trigram_entries {
            wvarint(&mut buf, *a as u64);
            wvarint(&mut buf, *b as u64);
            wvarint(&mut buf, *c as u64);
            wvarint(&mut buf, ids.len() as u64);
            let mut prev = 0u64;
            for id in ids {
                wvarint(&mut buf, id.wrapping_sub(prev));
                prev = *id;
            }
        }
    }

    let (witness_pool, witness_pool_index) = build_witness_local_set_pool(index);
    if witness_pool.is_empty() {
        // Keep the no-witness baseline compact: token_count=0, bigram_count=0.
        w32(&mut buf, 0);
        w32(&mut buf, 0);
        return buf;
    }
    // Pool format v1: u32::MAX marker, then 0xFFFFFFFE version tag,
    // then block_count as varint, then per-set tagged entries.
    w32(&mut buf, u32::MAX);
    w32(&mut buf, 0xFFFFFFFEu32); // pool version 1 marker
    wvarint(&mut buf, witness_pool.len() as u64);
    for (_block_id, local_sets) in &witness_pool {
        wvarint(&mut buf, local_sets.len() as u64);
        for locals in local_sets {
            if locals.len() > bitmap_threshold {
                // Tag 0x01 = bitmap representation (32 bytes fixed)
                buf.push(0x01);
                buf.extend_from_slice(&encode_local_set_bitmap(locals));
            } else {
                // Tag 0x00 = delta-varint list
                buf.push(0x00);
                wvarint(&mut buf, locals.len() as u64);
                let mut prev_local = 0u16;
                for (idx, local_id) in locals.iter().enumerate() {
                    let delta = if idx == 0 {
                        *local_id
                    } else {
                        *local_id - prev_local
                    };
                    wvarint(&mut buf, delta as u64);
                    prev_local = *local_id;
                }
            }
        }
    }
    w32(&mut buf, index.witness_by_token.len() as u32);
    let mut witness_token_entries: Vec<_> = index.witness_by_token.iter().collect();
    witness_token_entries.sort_by_key(|(token, _)| **token);
    for (token, postings) in witness_token_entries {
        wvarint(&mut buf, *token as u64);
        wvarint(&mut buf, postings.len() as u64);
        let mut prev_block_id = 0u64;
        for posting in postings {
            wvarint(&mut buf, posting.block_id.wrapping_sub(prev_block_id));
            prev_block_id = posting.block_id;
            let set_idx = witness_pool_index
                .get(&(posting.block_id, posting.segment_local_ids.clone()))
                .expect("missing witness token local-set pool entry");
            wvarint(&mut buf, *set_idx as u64);
        }
    }

    w32(&mut buf, index.witness_by_bigram.len() as u32);
    let mut witness_bigram_entries: Vec<_> = index.witness_by_bigram.iter().collect();
    witness_bigram_entries.sort_by_key(|((a, b), _)| (*a, *b));
    for ((a, b), postings) in witness_bigram_entries {
        wvarint(&mut buf, *a as u64);
        wvarint(&mut buf, *b as u64);
        wvarint(&mut buf, postings.len() as u64);
        let mut prev_block_id = 0u64;
        for posting in postings {
            wvarint(&mut buf, posting.block_id.wrapping_sub(prev_block_id));
            prev_block_id = posting.block_id;
            let set_idx = witness_pool_index
                .get(&(posting.block_id, posting.segment_local_ids.clone()))
                .expect("missing witness bigram local-set pool entry");
            wvarint(&mut buf, *set_idx as u64);
        }
    }
    buf
}

// --- Indexed Encode (v0.2) ---
// Format: header | intern tables | compressed blocks | block directory | segment directory | metadata index | footer
pub fn encode_compact(
    segments: &[Segment],
    config: &CodecConfig,
    tokenizer_info: (&str, &str, u32),
) -> Result<Vec<u8>, String> {
    let intern = build_intern_tables(segments);
    intern.validate_capacity()?;
    let mut out = Vec::new();

    out.extend_from_slice(format::MAGIC_HEADER);
    w16(&mut out, format::VERSION_MAJOR);
    w16(&mut out, format::COMPAT_VERSION_R6);
    w8(&mut out, 0);
    w8(&mut out, format::ArchiveMode::Compact as u8);
    let feature_flags = format::FEATURE_COMPRESSED_SIDE_TABLES
        | format::FEATURE_WIDE_INTERN_TABLES
        | if config.enable_exact_tier {
            format::FEATURE_EXACT_TIER
        } else {
            0
        };
    w32(&mut out, feature_flags);
    w32(&mut out, 0);
    let offset_base = out.len();
    out.extend_from_slice(&[0u8; 40]);

    let block_count_usize = (segments.len() + config.block_size - 1) / config.block_size;
    let block_count = u32::try_from(block_count_usize)
        .map_err(|_| format!("block_count {} exceeds u32", block_count_usize))?;
    w32(&mut out, block_count);
    w64(&mut out, segments.len() as u64);
    let total_tokens: u64 = segments.iter().map(|s| s.token_ids.len() as u64).sum();
    w64(&mut out, total_tokens);

    let (tok_name, tok_hash, vocab_size) = tokenizer_info;
    let tok_name_len = u16::try_from(tok_name.len())
        .map_err(|_| format!("tokenizer_name len {} exceeds u16", tok_name.len()))?;
    w16(&mut out, tok_name_len);
    out.extend_from_slice(tok_name.as_bytes());
    let mut hash_buf = [0u8; 32];
    let copy_len = tok_hash.as_bytes().len().min(32);
    hash_buf[..copy_len].copy_from_slice(&tok_hash.as_bytes()[..copy_len]);
    out.extend_from_slice(&hash_buf);
    w32(&mut out, vocab_size);

    let intern_bytes = intern.encode_to_bytes_wide()?;
    out.extend_from_slice(&intern_bytes);
    while out.len() < 256 {
        out.push(0);
    }
    let header_len = u32::try_from(out.len())
        .map_err(|_| format!("header_length {} exceeds u32", out.len()))?;
    out[18..22].copy_from_slice(&header_len.to_le_bytes());

    let payload_start_offset = out.len();
    out[offset_base + 16..offset_base + 24]
        .copy_from_slice(&(payload_start_offset as u64).to_le_bytes());

    let mut cctx = zstd::bulk::Compressor::new(config.payload_zstd_level)
        .map_err(|e| format!("zstd init: {}", e))?;

    for chunk in segments.chunks(config.block_size) {
        let mut block_raw = Vec::new();
        for seg in chunk {
            block_raw.extend_from_slice(&encode_token_payload(&seg.token_ids));
        }
        let compressed = cctx
            .compress(&block_raw)
            .map_err(|e| format!("zstd compress: {}", e))?;
        w32(&mut out, compressed.len() as u32);
        w16(&mut out, chunk.len() as u16);
        w32(
            &mut out,
            chunk.iter().map(|s| s.token_ids.len()).sum::<usize>() as u32,
        );
        out.extend_from_slice(&compressed);
    }

    let mut segment_directory = Vec::new();
    let mut current_block_idx = 0u32;
    let mut token_offset_in_block = 0u32;
    let mut seg_idx_in_block = 0usize;
    for seg in segments {
        if seg_idx_in_block >= config.block_size {
            current_block_idx += 1;
            token_offset_in_block = 0;
            seg_idx_in_block = 0;
        }
        segment_directory.push(format::SegmentDirectoryEntry {
            segment_id: seg.segment_id,
            segment_type: segtype_enum(&seg.segment_type),
            role: role_enum(&seg.role),
            agent_id_idx: intern.encode_agent(&seg.agent_id).unwrap_or(0),
            tool_name_idx: seg
                .tool_name
                .as_ref()
                .and_then(|t| intern.encode_tool(t))
                .unwrap_or(0),
            timestamp: seg.timestamp,
            block_id: current_block_idx,
            offset_in_block: token_offset_in_block,
            length_in_tokens: seg.token_ids.len() as u32,
            dependency: {
                let mut deps = seg.dependency.clone();
                deps.sort_unstable();
                deps
            },
        });
        token_offset_in_block += seg.token_ids.len() as u32;
        seg_idx_in_block += 1;
    }

    let metadata_index = build_metadata_index(&segment_directory);
    let seg_dir_bytes = encode_segment_directory(&segment_directory);
    let meta_idx_bytes = encode_metadata_index(&metadata_index);
    let compact_seg_dir_compressed =
        zstd::bulk::compress(&seg_dir_bytes, config.sidetable_zstd_level)
            .map_err(|e| format!("compress compact segment directory: {}", e))?;
    let compact_meta_idx_compressed =
        zstd::bulk::compress(&meta_idx_bytes, config.sidetable_zstd_level)
            .map_err(|e| format!("compress compact metadata index: {}", e))?;
    let seg_dir_offset = out.len();
    w32(&mut out, seg_dir_bytes.len() as u32);
    out.extend_from_slice(&compact_seg_dir_compressed);
    let meta_idx_offset = out.len();
    w32(&mut out, meta_idx_bytes.len() as u32);
    out.extend_from_slice(&compact_meta_idx_compressed);

    let footer_offset = out.len();
    w64(&mut out, seg_dir_offset as u64);
    w64(&mut out, meta_idx_offset as u64);
    w64(&mut out, 0);
    w64(&mut out, footer_offset as u64);

    Ok(out)
}

pub fn encode_indexed(
    segments: &[Segment],
    config: &CodecConfig,
    tokenizer_info: (&str, &str, u32),
) -> Result<Vec<u8>, String> {
    let intern = build_intern_tables(segments);
    intern.validate_capacity()?;
    let mut out = Vec::new();

    // 1. Header (84+ bytes, padded to at least 256)
    out.extend_from_slice(format::MAGIC_HEADER); // 0..8
    w16(&mut out, format::VERSION_MAJOR); // 8..10
    w16(&mut out, format::COMPAT_VERSION_R6); // 10..12
    w8(&mut out, 0); // 12: little-endian
    w8(&mut out, format::ArchiveMode::Indexed as u8); // 13
    w32(
        &mut out,
        format::FEATURE_COMPRESSED_SIDE_TABLES | format::FEATURE_WIDE_INTERN_TABLES,
    ); // 14..18: feature_flags
    w32(&mut out, 0); // 18..22: header_length placeholder
    let offset_base = out.len(); // = 22
    out.extend_from_slice(&[0u8; 40]); // 22..62: 5 x u64 offset placeholders

    let block_ranges = partition_segments(segments, config.block_size, config.max_block_tokens);
    let block_count = u32::try_from(block_ranges.len())
        .map_err(|_| format!("block_count {} exceeds u32", block_ranges.len()))?;
    w32(&mut out, block_count); // 62..66
    w64(&mut out, segments.len() as u64); // 66..74
    let total_tokens: u64 = segments.iter().map(|s| s.token_ids.len() as u64).sum();
    w64(&mut out, total_tokens); // 74..82

    let (tok_name, tok_hash, vocab_size) = tokenizer_info;
    let tok_name_len = u16::try_from(tok_name.len())
        .map_err(|_| format!("tokenizer_name len {} exceeds u16", tok_name.len()))?;
    w16(&mut out, tok_name_len); // 82..84
    out.extend_from_slice(tok_name.as_bytes());
    let mut hash_buf = [0u8; 32];
    let copy_len = tok_hash.as_bytes().len().min(32);
    hash_buf[..copy_len].copy_from_slice(&tok_hash.as_bytes()[..copy_len]);
    out.extend_from_slice(&hash_buf);
    w32(&mut out, vocab_size);

    // Wide intern tables
    let intern_bytes = intern.encode_to_bytes_wide()?;
    out.extend_from_slice(&intern_bytes);
    // Pad small headers to 256 bytes for alignment
    while out.len() < 256 {
        out.push(0);
    }
    // Patch header_length
    let header_len = u32::try_from(out.len())
        .map_err(|_| format!("header_length {} exceeds u32", out.len()))?;
    out[18..22].copy_from_slice(&header_len.to_le_bytes());

    // 2. Compressed Block Payload
    let mut blocks_meta: Vec<(u32, usize, usize, usize, usize, u32)> = Vec::new();
    let mut cctx = zstd::bulk::Compressor::new(config.payload_zstd_level)
        .map_err(|e| format!("zstd init: {}", e))?;

    for (block_idx, &(s_start, s_end)) in block_ranges.iter().enumerate() {
        let chunk = &segments[s_start..s_end];
        let block_id = block_idx as u32;
        let first_seg_id = chunk[0].segment_id as u32;
        let mut block_raw = Vec::new();

        // Block format: concatenated token varints only.
        for seg in chunk {
            let payload_bytes = encode_token_payload(&seg.token_ids);
            block_raw.extend_from_slice(&payload_bytes);
        }

        let compressed = cctx
            .compress(&block_raw)
            .map_err(|e| format!("zstd compress: {}", e))?;
        let start_offset = out.len();
        out.extend_from_slice(&compressed);
        let compressed_size = out.len() - start_offset;

        blocks_meta.push((
            block_id,
            start_offset,
            compressed_size,
            chunk.len(),
            chunk.iter().map(|s| s.token_ids.len()).sum::<usize>(),
            first_seg_id,
        ));
    }

    // 3. Block Directory
    let directory_offset = out.len();
    // Patch directory_offset in header (bytes 38..46)
    out[offset_base + 16..offset_base + 24]
        .copy_from_slice(&(directory_offset as u64).to_le_bytes());

    w32(&mut out, blocks_meta.len() as u32);
    for (block_id, start_offset, compressed_size, seg_count, tok_count, first_seg_id) in
        &blocks_meta
    {
        w32(&mut out, *block_id);
        w64(&mut out, *start_offset as u64);
        w32(&mut out, *compressed_size as u32);
        w16(&mut out, *seg_count as u16);
        w32(&mut out, *tok_count as u32);
        w8(&mut out, format::BlockCodec::Zstd as u8);
        w32(&mut out, *first_seg_id);
        out.extend_from_slice(&[0u8; 7]); // padding to 37 bytes per entry
    }

    // 4. Segment Directory & Metadata Index
    let mut segment_directory = Vec::with_capacity(segments.len());
    for (block_idx, &(s_start, s_end)) in block_ranges.iter().enumerate() {
        let current_block_idx = block_idx as u32;
        let mut token_offset_in_block = 0u32;
        for seg in &segments[s_start..s_end] {
            segment_directory.push(format::SegmentDirectoryEntry {
                segment_id: seg.segment_id,
                segment_type: segtype_enum(&seg.segment_type),
                role: role_enum(&seg.role),
                agent_id_idx: intern.encode_agent(&seg.agent_id).unwrap_or(0),
                tool_name_idx: seg
                    .tool_name
                    .as_ref()
                    .and_then(|t| intern.encode_tool(t))
                    .unwrap_or(0),
                timestamp: seg.timestamp,
                block_id: current_block_idx,
                offset_in_block: token_offset_in_block,
                length_in_tokens: seg.token_ids.len() as u32,
                dependency: {
                    let mut deps = seg.dependency.clone();
                    deps.sort_unstable();
                    deps
                },
            });
            token_offset_in_block += seg.token_ids.len() as u32;
        }
    }

    let metadata_index = build_metadata_index(&segment_directory);
    let seg_dir_bytes = encode_segment_directory(&segment_directory);
    let meta_idx_bytes = encode_metadata_index(&metadata_index);
    let seg_dir_compressed = zstd::bulk::compress(&seg_dir_bytes, config.sidetable_zstd_level)
        .map_err(|e| format!("compress segment directory: {}", e))?;
    let meta_idx_compressed = zstd::bulk::compress(&meta_idx_bytes, config.sidetable_zstd_level)
        .map_err(|e| format!("compress metadata index: {}", e))?;

    let seg_dir_offset = out.len();
    w32(&mut out, seg_dir_bytes.len() as u32);
    out.extend_from_slice(&seg_dir_compressed);
    let meta_idx_offset = out.len();
    w32(&mut out, meta_idx_bytes.len() as u32);
    out.extend_from_slice(&meta_idx_compressed);

    // 5. Footer (last 32 bytes)
    let footer_offset = out.len();
    w64(&mut out, seg_dir_offset as u64);
    w64(&mut out, meta_idx_offset as u64);
    w64(&mut out, 0); // intern_offset (unused in v0.2)
    w64(&mut out, footer_offset as u64);

    Ok(out)
}

pub fn encode_searchable(
    segments: &[Segment],
    config: &CodecConfig,
    tokenizer_info: (&str, &str, u32),
) -> Result<Vec<u8>, String> {
    let intern = build_intern_tables(segments);
    intern.validate_capacity()?;
    let mut out = Vec::new();

    out.extend_from_slice(format::MAGIC_HEADER);
    w16(&mut out, format::VERSION_MAJOR);
    w16(&mut out, format::COMPAT_VERSION_R6);
    w8(&mut out, 0);
    w8(&mut out, format::ArchiveMode::Searchable as u8);
    let selective_exact = !config.disable_search_index
        && config.enable_exact_tier
        && (config.exact_unigram_min_df != 1
            || config.exact_bigram_min_df != 1
            || config.exact_trigram_min_df != 1
            || config.exact_bigram_parent_min_df > 0
            || config.exact_trigram_parent_min_df > 0);
    let feature_flags = format::FEATURE_COMPRESSED_SIDE_TABLES
        | format::FEATURE_WIDE_INTERN_TABLES
        | format::FEATURE_EXACT_FPB_META
        | if config.disable_search_index {
            format::FEATURE_NO_SEARCH_INDEX
                | format::FEATURE_EXACT_NO_UNIGRAMS
                | format::FEATURE_EXACT_NO_BIGRAMS
                | format::FEATURE_EXACT_NO_TRIGRAMS
        } else {
            (if config.enable_exact_tier {
                format::FEATURE_EXACT_TIER
            } else {
                0
            }) | (if selective_exact {
                format::FEATURE_SELECTIVE_EXACT_TIER
            } else {
                0
            }) | (if !config.enable_exact_tier || config.exact_unigram_min_df != 1 {
                format::FEATURE_EXACT_NO_UNIGRAMS
            } else {
                0
            }) | (if !config.enable_exact_tier || config.exact_bigram_min_df == 0 {
                format::FEATURE_EXACT_NO_BIGRAMS
            } else {
                0
            }) | (if !config.enable_exact_tier || config.exact_trigram_min_df == 0 {
                format::FEATURE_EXACT_NO_TRIGRAMS
            } else {
                0
            }) | (if config.enable_exact_tier
                && (config.exact_bigram_min_df > 1 || config.exact_bigram_parent_min_df > 0)
            {
                format::FEATURE_EXACT_SELECTIVE_BIGRAMS
            } else {
                0
            }) | (if config.enable_exact_tier
                && (config.exact_trigram_min_df > 1 || config.exact_trigram_parent_min_df > 0)
            {
                format::FEATURE_EXACT_SELECTIVE_TRIGRAMS
            } else {
                0
            })
        };
    w32(&mut out, feature_flags);
    w32(&mut out, 0);
    let offset_base = out.len();
    out.extend_from_slice(&[0u8; 40]);

    let block_ranges = partition_segments(segments, config.block_size, config.max_block_tokens);
    let block_count = u32::try_from(block_ranges.len())
        .map_err(|_| format!("block_count {} exceeds u32", block_ranges.len()))?;
    w32(&mut out, block_count);
    w64(&mut out, segments.len() as u64);
    let total_tokens: u64 = segments.iter().map(|s| s.token_ids.len() as u64).sum();
    w64(&mut out, total_tokens);

    let (tok_name, tok_hash, vocab_size) = tokenizer_info;
    let tok_name_len = u16::try_from(tok_name.len())
        .map_err(|_| format!("tokenizer_name len {} exceeds u16", tok_name.len()))?;
    w16(&mut out, tok_name_len);
    out.extend_from_slice(tok_name.as_bytes());
    let mut hash_buf = [0u8; 32];
    let copy_len = tok_hash.as_bytes().len().min(32);
    hash_buf[..copy_len].copy_from_slice(&tok_hash.as_bytes()[..copy_len]);
    out.extend_from_slice(&hash_buf);
    w32(&mut out, vocab_size);

    let intern_bytes = intern.encode_to_bytes_wide()?;
    out.extend_from_slice(&intern_bytes);

    let fpb_meta_flags = (if config.disable_search_index {
        format::EXACT_FPB_META_FLAG_NO_SEARCH_INDEX
    } else {
        0
    }) | (if !config.disable_search_index && config.enable_exact_tier {
        format::EXACT_FPB_META_FLAG_EXACT_TIER
    } else {
        0
    }) | (if config.retain_legacy_search_index {
        format::EXACT_FPB_META_FLAG_LEGACY_SEARCH_INDEX
    } else {
        0
    }) | format::EXACT_FPB_META_FLAG_SINGLE_SHARD_GLOBAL_DF;

    let fpb_meta = format::ExactFpbMeta {
        meta_flags: fpb_meta_flags,
        exact_unigram_min_df: u32::try_from(config.exact_unigram_min_df)
            .map_err(|_| "exact_unigram_min_df exceeds u32".to_string())?,
        exact_bigram_min_df: u32::try_from(config.exact_bigram_min_df)
            .map_err(|_| "exact_bigram_min_df exceeds u32".to_string())?,
        exact_trigram_min_df: u32::try_from(config.exact_trigram_min_df)
            .map_err(|_| "exact_trigram_min_df exceeds u32".to_string())?,
        exact_bigram_parent_min_df: u32::try_from(config.exact_bigram_parent_min_df)
            .map_err(|_| "exact_bigram_parent_min_df exceeds u32".to_string())?,
        exact_trigram_parent_min_df: u32::try_from(config.exact_trigram_parent_min_df)
            .map_err(|_| "exact_trigram_parent_min_df exceeds u32".to_string())?,
    };
    fpb_meta.validate_against_feature_flags(feature_flags)?;
    out.extend_from_slice(&fpb_meta.encode_to_bytes());

    while out.len() < 256 {
        out.push(0);
    }
    let header_len = u32::try_from(out.len())
        .map_err(|_| format!("header_length {} exceeds u32", out.len()))?;
    out[18..22].copy_from_slice(&header_len.to_le_bytes());

    let mut blocks_meta: Vec<(u32, usize, usize, usize, usize, u32)> = Vec::new();
    let mut cctx = zstd::bulk::Compressor::new(config.payload_zstd_level)
        .map_err(|e| format!("zstd init: {}", e))?;

    for (block_idx, &(s_start, s_end)) in block_ranges.iter().enumerate() {
        let chunk = &segments[s_start..s_end];
        let block_id = block_idx as u32;
        let first_seg_id = chunk[0].segment_id as u32;
        let mut block_raw = Vec::new();
        for seg in chunk {
            block_raw.extend_from_slice(&encode_token_payload(&seg.token_ids));
        }
        let compressed = cctx
            .compress(&block_raw)
            .map_err(|e| format!("zstd compress: {}", e))?;
        let start_offset = out.len();
        out.extend_from_slice(&compressed);
        let compressed_size = out.len() - start_offset;
        blocks_meta.push((
            block_id,
            start_offset,
            compressed_size,
            chunk.len(),
            chunk.iter().map(|s| s.token_ids.len()).sum::<usize>(),
            first_seg_id,
        ));
    }

    let directory_offset = out.len();
    out[offset_base + 16..offset_base + 24]
        .copy_from_slice(&(directory_offset as u64).to_le_bytes());
    w32(&mut out, blocks_meta.len() as u32);
    for (block_id, start_offset, compressed_size, seg_count, tok_count, first_seg_id) in
        &blocks_meta
    {
        w32(&mut out, *block_id);
        w64(&mut out, *start_offset as u64);
        w32(&mut out, *compressed_size as u32);
        w16(&mut out, *seg_count as u16);
        w32(&mut out, *tok_count as u32);
        w8(&mut out, format::BlockCodec::Zstd as u8);
        w32(&mut out, *first_seg_id);
        out.extend_from_slice(&[0u8; 7]);
    }

    let mut segment_directory = Vec::with_capacity(segments.len());
    let mut seg_block_ids = Vec::with_capacity(segments.len());
    for (block_idx, &(s_start, s_end)) in block_ranges.iter().enumerate() {
        let current_block_idx = block_idx as u32;
        let mut token_offset_in_block = 0u32;
        for seg in &segments[s_start..s_end] {
            seg_block_ids.push(current_block_idx);
            segment_directory.push(format::SegmentDirectoryEntry {
                segment_id: seg.segment_id,
                segment_type: segtype_enum(&seg.segment_type),
                role: role_enum(&seg.role),
                agent_id_idx: intern.encode_agent(&seg.agent_id).unwrap_or(0),
                tool_name_idx: seg
                    .tool_name
                    .as_ref()
                    .and_then(|t| intern.encode_tool(t))
                    .unwrap_or(0),
                timestamp: seg.timestamp,
                block_id: current_block_idx,
                offset_in_block: token_offset_in_block,
                length_in_tokens: seg.token_ids.len() as u32,
                dependency: {
                    let mut deps = seg.dependency.clone();
                    deps.sort_unstable();
                    deps
                },
            });
            token_offset_in_block += seg.token_ids.len() as u32;
        }
    }

    let metadata_index = build_metadata_index(&segment_directory);
    if config.disable_search_index {
        let index_offset = out.len();
        out[offset_base + 24..offset_base + 32].copy_from_slice(&(index_offset as u64).to_le_bytes());
    } else {
        let mut search_index = build_search_index(
            segments,
            &seg_block_ids,
            config.search_bigram_max_df,
            config.retain_legacy_search_index,
            config.enable_exact_tier,
            config.exact_unigram_min_df,
            config.exact_bigram_min_df,
            config.exact_trigram_min_df,
            config.exact_bigram_parent_min_df,
            config.exact_trigram_parent_min_df,
        );
        let (witness_by_token, witness_by_bigram) = build_selective_witness_index(
            segments,
            config.block_size,
            &config.selective_witness_tokens,
            &config.witness_bigram_pairs(),
            config.witness_max_df_ratio,
        );
        search_index.witness_by_token = witness_by_token;
        search_index.witness_by_bigram = witness_by_bigram;
        let search_idx_bytes = encode_search_index(
            &search_index,
            config.witness_bitmap_threshold,
            config.enable_exact_tier,
        );
        let search_idx_compressed =
            zstd::bulk::compress(&search_idx_bytes, config.sidetable_zstd_level)
                .map_err(|e| format!("compress search index: {}", e))?;
        let index_offset = out.len();
        out[offset_base + 24..offset_base + 32].copy_from_slice(&(index_offset as u64).to_le_bytes());
        w32(&mut out, search_idx_bytes.len() as u32);
        out.extend_from_slice(&search_idx_compressed);
    }

    let seg_dir_bytes = encode_segment_directory(&segment_directory);
    let meta_idx_bytes = encode_metadata_index(&metadata_index);
    let seg_dir_compressed = zstd::bulk::compress(&seg_dir_bytes, config.sidetable_zstd_level)
        .map_err(|e| format!("compress segment directory: {}", e))?;
    let meta_idx_compressed = zstd::bulk::compress(&meta_idx_bytes, config.sidetable_zstd_level)
        .map_err(|e| format!("compress metadata index: {}", e))?;

    let seg_dir_offset = out.len();
    w32(&mut out, seg_dir_bytes.len() as u32);
    out.extend_from_slice(&seg_dir_compressed);
    let meta_idx_offset = out.len();
    w32(&mut out, meta_idx_bytes.len() as u32);
    out.extend_from_slice(&meta_idx_compressed);

    let footer_offset = out.len();
    w64(&mut out, seg_dir_offset as u64);
    w64(&mut out, meta_idx_offset as u64);
    w64(&mut out, 0);
    w64(&mut out, footer_offset as u64);
    Ok(out)
}

// Backward-compatible encode (delegates to encode_indexed)
pub fn encode(segments: &[Segment], config: &CodecConfig) -> Result<Vec<u8>, String> {
    encode_indexed(segments, config, ("unknown", "unknown", 0))
}
