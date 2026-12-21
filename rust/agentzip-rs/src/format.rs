use roaring::RoaringBitmap;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const MAGIC_HEADER: &[u8; 8] = b"AGENTZIP";
pub const FOOTER_MAGIC: &[u8; 8] = b"AGZIPEND";

pub const VERSION_MAJOR: u16 = 0;
pub const VERSION_MINOR: u16 = 3; // v0.3: Wide intern tables + versioned FPB header metadata
pub const COMPAT_VERSION: u16 = 2; // legacy v0.2 compat version
pub const COMPAT_VERSION_R6: u16 = 3; // R6 wide-intern + FPB-meta compat version
pub const FEATURE_COMPRESSED_SIDE_TABLES: u32 = 1 << 0;
pub const FEATURE_EXACT_TIER: u32 = 1 << 1;
pub const FEATURE_SELECTIVE_EXACT_TIER: u32 = 1 << 2;
pub const FEATURE_NO_SEARCH_INDEX: u32 = 1 << 7;
pub const FEATURE_EXACT_NO_UNIGRAMS: u32 = 1 << 8;
pub const FEATURE_EXACT_NO_BIGRAMS: u32 = 1 << 9;
pub const FEATURE_EXACT_NO_TRIGRAMS: u32 = 1 << 10;
pub const FEATURE_EXACT_SELECTIVE_BIGRAMS: u32 = 1 << 11;
pub const FEATURE_EXACT_SELECTIVE_TRIGRAMS: u32 = 1 << 12;
pub const FEATURE_WIDE_INTERN_TABLES: u32 = 1 << 13;
pub const FEATURE_EXACT_FPB_META: u32 = 1 << 14;

pub const KNOWN_FEATURE_FLAGS_MASK: u32 = FEATURE_COMPRESSED_SIDE_TABLES
    | FEATURE_EXACT_TIER
    | FEATURE_SELECTIVE_EXACT_TIER
    | FEATURE_NO_SEARCH_INDEX
    | FEATURE_EXACT_NO_UNIGRAMS
    | FEATURE_EXACT_NO_BIGRAMS
    | FEATURE_EXACT_NO_TRIGRAMS
    | FEATURE_EXACT_SELECTIVE_BIGRAMS
    | FEATURE_EXACT_SELECTIVE_TRIGRAMS
    | FEATURE_WIDE_INTERN_TABLES
    | FEATURE_EXACT_FPB_META;

pub const WIDE_INTERN_VERSION: u8 = 1;
/// Maximum number of distinct interned agents or tools representable by `u16` directory
/// indices with `0` reserved as the unset sentinel (`1..=65535`).
pub const MAX_INTERN_ENTRIES: usize = u16::MAX as usize;
pub const MAX_INTERN_STRING_BYTES: usize = 16 * 1024 * 1024;

pub const EXACT_FPB_META_MAGIC: &[u8; 4] = b"AZEM";
pub const EXACT_FPB_META_VERSION: u16 = 1;
pub const EXACT_FPB_META_PAYLOAD_LEN: u16 = 24;
pub const EXACT_FPB_META_FLAG_EXACT_TIER: u32 = 1 << 0;
pub const EXACT_FPB_META_FLAG_LEGACY_SEARCH_INDEX: u32 = 1 << 1;
pub const EXACT_FPB_META_FLAG_NO_SEARCH_INDEX: u32 = 1 << 2;
pub const EXACT_FPB_META_FLAG_SINGLE_SHARD_GLOBAL_DF: u32 = 1 << 3;

/// Versioned, length-prefixed exact-tier FPB metadata stored explicitly in the archive header
/// when `FEATURE_EXACT_FPB_META` is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExactFpbMeta {
    pub meta_flags: u32,
    pub exact_unigram_min_df: u32,
    pub exact_bigram_min_df: u32,
    pub exact_trigram_min_df: u32,
    pub exact_bigram_parent_min_df: u32,
    pub exact_trigram_parent_min_df: u32,
}

impl ExactFpbMeta {
    pub fn encode_to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(8 + EXACT_FPB_META_PAYLOAD_LEN as usize);
        buf.extend_from_slice(EXACT_FPB_META_MAGIC);
        buf.extend_from_slice(&EXACT_FPB_META_VERSION.to_le_bytes());
        buf.extend_from_slice(&EXACT_FPB_META_PAYLOAD_LEN.to_le_bytes());
        buf.extend_from_slice(&self.meta_flags.to_le_bytes());
        buf.extend_from_slice(&self.exact_unigram_min_df.to_le_bytes());
        buf.extend_from_slice(&self.exact_bigram_min_df.to_le_bytes());
        buf.extend_from_slice(&self.exact_trigram_min_df.to_le_bytes());
        buf.extend_from_slice(&self.exact_bigram_parent_min_df.to_le_bytes());
        buf.extend_from_slice(&self.exact_trigram_parent_min_df.to_le_bytes());
        buf
    }

    pub fn decode_from_bytes(data: &[u8], pos: &mut usize) -> Result<Self, String> {
        if *pos + 8 > data.len() {
            return Err("truncated ExactFpbMeta header".into());
        }
        let magic = &data[*pos..*pos + 4];
        if magic != EXACT_FPB_META_MAGIC {
            return Err(format!("bad ExactFpbMeta magic: {:?}", magic));
        }
        *pos += 4;
        let version = read_u16(data, pos)?;
        if version != EXACT_FPB_META_VERSION {
            return Err(format!("unsupported ExactFpbMeta version {}", version));
        }
        let payload_len = read_u16(data, pos)?;
        if payload_len != EXACT_FPB_META_PAYLOAD_LEN {
            return Err(format!(
                "unsupported ExactFpbMeta payload_len {} (expected {})",
                payload_len, EXACT_FPB_META_PAYLOAD_LEN
            ));
        }
        if *pos + payload_len as usize > data.len() {
            return Err("truncated ExactFpbMeta payload".into());
        }
        let meta_flags = read_u32(data, pos)?;
        let exact_unigram_min_df = read_u32(data, pos)?;
        let exact_bigram_min_df = read_u32(data, pos)?;
        let exact_trigram_min_df = read_u32(data, pos)?;
        let exact_bigram_parent_min_df = read_u32(data, pos)?;
        let exact_trigram_parent_min_df = read_u32(data, pos)?;
        Ok(ExactFpbMeta {
            meta_flags,
            exact_unigram_min_df,
            exact_bigram_min_df,
            exact_trigram_min_df,
            exact_bigram_parent_min_df,
            exact_trigram_parent_min_df,
        })
    }

    pub fn validate_against_feature_flags(&self, feature_flags: u32) -> Result<(), String> {
        let no_idx_flag = (feature_flags & FEATURE_NO_SEARCH_INDEX) != 0;
        let no_idx_meta = (self.meta_flags & EXACT_FPB_META_FLAG_NO_SEARCH_INDEX) != 0;
        if no_idx_flag != no_idx_meta {
            return Err("ExactFpbMeta NO_SEARCH_INDEX mismatch with feature_flags".into());
        }
        if no_idx_flag {
            if (feature_flags & FEATURE_EXACT_TIER) != 0 {
                return Err("inconsistent FEATURE_EXACT_TIER with FEATURE_NO_SEARCH_INDEX".into());
            }
            return Ok(());
        }
        let exact_flag = (feature_flags & FEATURE_EXACT_TIER) != 0;
        let exact_meta = (self.meta_flags & EXACT_FPB_META_FLAG_EXACT_TIER) != 0;
        if exact_flag != exact_meta {
            return Err("ExactFpbMeta EXACT_TIER mismatch with feature_flags".into());
        }
        if !exact_flag {
            return Ok(());
        }
        let no_1g_flag = (feature_flags & FEATURE_EXACT_NO_UNIGRAMS) != 0;
        let no_1g_meta = self.exact_unigram_min_df != 1;
        if no_1g_flag != no_1g_meta {
            return Err("ExactFpbMeta unigram_min_df mismatch with FEATURE_EXACT_NO_UNIGRAMS".into());
        }
        let no_2g_flag = (feature_flags & FEATURE_EXACT_NO_BIGRAMS) != 0;
        let no_2g_meta = self.exact_bigram_min_df == 0;
        if no_2g_flag != no_2g_meta {
            return Err("ExactFpbMeta bigram_min_df mismatch with FEATURE_EXACT_NO_BIGRAMS".into());
        }
        let no_3g_flag = (feature_flags & FEATURE_EXACT_NO_TRIGRAMS) != 0;
        let no_3g_meta = self.exact_trigram_min_df == 0;
        if no_3g_flag != no_3g_meta {
            return Err("ExactFpbMeta trigram_min_df mismatch with FEATURE_EXACT_NO_TRIGRAMS".into());
        }
        let sel_2g_flag = (feature_flags & FEATURE_EXACT_SELECTIVE_BIGRAMS) != 0;
        let sel_2g_meta = self.exact_bigram_min_df > 1 || self.exact_bigram_parent_min_df > 0;
        if sel_2g_flag != sel_2g_meta {
            return Err("ExactFpbMeta selective_bigrams mismatch with feature_flags".into());
        }
        let sel_3g_flag = (feature_flags & FEATURE_EXACT_SELECTIVE_TRIGRAMS) != 0;
        let sel_3g_meta = self.exact_trigram_min_df > 1 || self.exact_trigram_parent_min_df > 0;
        if sel_3g_flag != sel_3g_meta {
            return Err("ExactFpbMeta selective_trigrams mismatch with feature_flags".into());
        }
        let sel_any_flag = (feature_flags & FEATURE_SELECTIVE_EXACT_TIER) != 0;
        let sel_any_meta = self.exact_unigram_min_df != 1
            || self.exact_bigram_min_df != 1
            || self.exact_trigram_min_df != 1
            || self.exact_bigram_parent_min_df > 0
            || self.exact_trigram_parent_min_df > 0;
        if sel_any_flag != sel_any_meta {
            return Err("ExactFpbMeta selective_exact mismatch with FEATURE_SELECTIVE_EXACT_TIER".into());
        }
        Ok(())
    }
}

pub const DIR_ENTRY_SIZE: usize = 27;

pub const ROLE_ENUM: &[(&str, u8)] = &[("user", 0), ("assistant", 1), ("system", 2), ("tool", 3)];

pub const SEGTYPE_ENUM: &[(&str, u8)] = &[
    ("system", 0),
    ("user", 1),
    ("assistant", 2),
    ("tool_call", 3),
    ("tool_result", 4),
    ("code", 5),
    ("verifier", 6),
    ("planner", 7),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ArchiveMode {
    Compact = 0,
    Indexed = 1,
    Searchable = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum BlockCodec {
    Raw = 0,
    Varint = 1,
    Zstd = 2,
    AgentZip = 3,
    TokenVarintZstd = 4,
    RawTextZstd = 5,
}

#[derive(Debug, Clone)]
pub struct InternTables {
    pub agent_ids: Vec<String>,
    pub tool_names: Vec<String>,
}

impl InternTables {
    pub fn validate_capacity(&self) -> Result<(), String> {
        if self.agent_ids.len() > MAX_INTERN_ENTRIES {
            return Err(format!(
                "agent_ids count {} exceeds u16 directory capacity {}",
                self.agent_ids.len(),
                MAX_INTERN_ENTRIES
            ));
        }
        if self.tool_names.len() > MAX_INTERN_ENTRIES {
            return Err(format!(
                "tool_names count {} exceeds u16 directory capacity {}",
                self.tool_names.len(),
                MAX_INTERN_ENTRIES
            ));
        }
        for (i, a) in self.agent_ids.iter().enumerate() {
            if a.len() > MAX_INTERN_STRING_BYTES {
                return Err(format!(
                    "agent_id[{}] byte length {} exceeds max {}",
                    i,
                    a.len(),
                    MAX_INTERN_STRING_BYTES
                ));
            }
        }
        for (i, t) in self.tool_names.iter().enumerate() {
            if t.len() > MAX_INTERN_STRING_BYTES {
                return Err(format!(
                    "tool_name[{}] byte length {} exceeds max {}",
                    i,
                    t.len(),
                    MAX_INTERN_STRING_BYTES
                ));
            }
        }
        Ok(())
    }

    pub fn encode_agent(&self, name: &str) -> Option<u16> {
        self.agent_ids.iter().position(|x| x == name).and_then(|i| {
            let one_based = i.checked_add(1)?;
            u16::try_from(one_based).ok()
        })
    }
    pub fn decode_agent(&self, idx: u16) -> Option<&str> {
        if idx == 0 || idx as usize > self.agent_ids.len() {
            None
        } else {
            Some(&self.agent_ids[idx as usize - 1])
        }
    }
    pub fn encode_tool(&self, name: &str) -> Option<u16> {
        self.tool_names
            .iter()
            .position(|x| x == name)
            .and_then(|i| {
                let one_based = i.checked_add(1)?;
                u16::try_from(one_based).ok()
            })
    }
    pub fn decode_tool(&self, idx: u16) -> Option<&str> {
        if idx == 0 || idx as usize > self.tool_names.len() {
            None
        } else {
            Some(&self.tool_names[idx as usize - 1])
        }
    }

    /// Versioned R6 wide intern-table encoder (`u8 version=1`, `u32` counts and `u32` byte lengths).
    /// Supports up to `MAX_INTERN_ENTRIES` (`65535`) distinct agents/tools and arbitrary UTF-8 string lengths.
    pub fn encode_to_bytes_wide(&self) -> Result<Vec<u8>, String> {
        self.validate_capacity()?;
        let mut buf = Vec::new();
        buf.push(WIDE_INTERN_VERSION);
        buf.extend_from_slice(&(self.agent_ids.len() as u32).to_le_bytes());
        for a in &self.agent_ids {
            buf.extend_from_slice(&(a.len() as u32).to_le_bytes());
            buf.extend_from_slice(a.as_bytes());
        }
        buf.extend_from_slice(&(self.tool_names.len() as u32).to_le_bytes());
        for t in &self.tool_names {
            buf.extend_from_slice(&(t.len() as u32).to_le_bytes());
            buf.extend_from_slice(t.as_bytes());
        }
        Ok(buf)
    }

    /// Versioned R6 wide intern-table decoder with strict bounds and UTF-8 validation.
    pub fn decode_from_bytes_wide(data: &[u8], pos: &mut usize) -> Result<Self, String> {
        let ver = read_u8(data, pos)?;
        if ver != WIDE_INTERN_VERSION {
            return Err(format!("unsupported wide intern table version {}", ver));
        }
        let agent_count = read_u32(data, pos)? as usize;
        if agent_count > MAX_INTERN_ENTRIES {
            return Err(format!(
                "wide intern agent_count {} exceeds u16 capacity {}",
                agent_count, MAX_INTERN_ENTRIES
            ));
        }
        let mut agent_ids = Vec::with_capacity(agent_count.min(4096));
        for i in 0..agent_count {
            let len = read_u32(data, pos)? as usize;
            if len > MAX_INTERN_STRING_BYTES || *pos + len > data.len() {
                return Err(format!(
                    "wide intern agent_id[{}] length {} out of bounds (remaining={})",
                    i,
                    len,
                    data.len().saturating_sub(*pos)
                ));
            }
            let s = std::str::from_utf8(&data[*pos..*pos + len])
                .map_err(|e| format!("invalid UTF-8 in wide intern agent_id[{}]: {}", i, e))?;
            agent_ids.push(s.to_string());
            *pos += len;
        }
        let tool_count = read_u32(data, pos)? as usize;
        if tool_count > MAX_INTERN_ENTRIES {
            return Err(format!(
                "wide intern tool_count {} exceeds u16 capacity {}",
                tool_count, MAX_INTERN_ENTRIES
            ));
        }
        let mut tool_names = Vec::with_capacity(tool_count.min(4096));
        for i in 0..tool_count {
            let len = read_u32(data, pos)? as usize;
            if len > MAX_INTERN_STRING_BYTES || *pos + len > data.len() {
                return Err(format!(
                    "wide intern tool_name[{}] length {} out of bounds (remaining={})",
                    i,
                    len,
                    data.len().saturating_sub(*pos)
                ));
            }
            let s = std::str::from_utf8(&data[*pos..*pos + len])
                .map_err(|e| format!("invalid UTF-8 in wide intern tool_name[{}]: {}", i, e))?;
            tool_names.push(s.to_string());
            *pos += len;
        }
        Ok(InternTables {
            agent_ids,
            tool_names,
        })
    }

    /// Legacy v0.2 `u8`-prefixed intern-table encoder (retained solely for legacy compatibility tests).
    pub fn encode_to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.push(self.agent_ids.len() as u8);
        for a in &self.agent_ids {
            buf.push(a.len() as u8);
            buf.extend_from_slice(a.as_bytes());
        }
        buf.push(self.tool_names.len() as u8);
        for t in &self.tool_names {
            buf.push(t.len() as u8);
            buf.extend_from_slice(t.as_bytes());
        }
        buf
    }

    /// Bounds-checked legacy v0.2 `u8`-prefixed intern-table decoder (never panics on malformed input).
    pub fn decode_from_bytes(data: &[u8], pos: &mut usize) -> Result<Self, String> {
        let agent_count = read_u8(data, pos)? as usize;
        let mut agent_ids = Vec::with_capacity(agent_count);
        for i in 0..agent_count {
            let len = read_u8(data, pos)? as usize;
            if *pos + len > data.len() {
                return Err(format!(
                    "legacy intern agent_id[{}] length {} out of bounds",
                    i, len
                ));
            }
            agent_ids.push(String::from_utf8_lossy(&data[*pos..*pos + len]).to_string());
            *pos += len;
        }
        let tool_count = read_u8(data, pos)? as usize;
        let mut tool_names = Vec::with_capacity(tool_count);
        for i in 0..tool_count {
            let len = read_u8(data, pos)? as usize;
            if *pos + len > data.len() {
                return Err(format!(
                    "legacy intern tool_name[{}] length {} out of bounds",
                    i, len
                ));
            }
            tool_names.push(String::from_utf8_lossy(&data[*pos..*pos + len]).to_string());
            *pos += len;
        }
        Ok(InternTables {
            agent_ids,
            tool_names,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SegmentDirectoryEntry {
    pub segment_id: u64,
    pub segment_type: u8,
    pub role: u8,
    pub agent_id_idx: u16,
    pub tool_name_idx: u16,
    pub timestamp: u64,
    pub block_id: u32,
    pub offset_in_block: u32,
    pub length_in_tokens: u32,
    pub dependency: Vec<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MetadataIndex {
    pub by_role: HashMap<u8, Vec<u64>>,
    pub by_type: HashMap<u8, Vec<u64>>,
    pub by_agent: HashMap<u16, Vec<u64>>,
    pub by_tool: HashMap<u16, Vec<u64>>,
}

#[derive(Debug, Clone, Default)]
pub struct SearchIndex {
    // Block-level searchable postings used by the legacy integrated planner.
    pub by_token: HashMap<u32, Vec<u64>>,
    pub by_bigram: HashMap<(u32, u32), Vec<u64>>,
    // Optional exact-tier segment-level postings used by the integrated
    // exact-tier path when FEATURE_EXACT_TIER is enabled in the archive.
    pub exact_by_token: HashMap<u32, Vec<u64>>,
    pub exact_by_bigram: HashMap<(u32, u32), Vec<u64>>,
    pub exact_by_trigram: HashMap<(u32, u32, u32), Vec<u64>>,
    pub resident_exact: Option<crate::resident_postings::ResidentPostings>,
    pub witness_by_token: HashMap<u32, Vec<WitnessPosting>>,
    pub witness_by_bigram: HashMap<(u32, u32), Vec<WitnessPosting>>,
}

/// Phase 4: Block-level bitmap for high-DF tokens.
/// Maps token_id -> bitmap of block_ids that contain this token.
/// Built at from_bytes time from search_index.by_token postings.
#[derive(Debug, Clone, Default)]
pub struct HighDFBitmapIndex {
    pub by_token: HashMap<u32, RoaringBitmap>,
}

/// Phase 8: Block-max index for top-k pruning.
/// token_id -> Vec<(block_id, n_segments_with_token)> sorted by block_id.
/// Built at from_bytes time from by_token postings (which contain block IDs).
#[derive(Debug, Clone, Default)]
pub struct BlockMaxIndex {
    pub by_token: HashMap<u32, Vec<(u32, u32)>>, // (block_id, count_of_postings_for_this_block)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessPosting {
    pub block_id: u64,
    pub segment_local_ids: Vec<u16>,
}

#[derive(Debug, Clone)]
pub struct BitstreamHeader {
    pub archive_mode: u8,
    pub feature_flags: u32,
    pub header_length: u32,
    pub directory_offset: usize,
    pub index_offset: usize,
    pub block_count: u32,
    pub segment_count: u64,
    pub token_count: u64,
    pub tokenizer_name: String,
    pub tokenizer_hash: String,
    pub vocab_size: u32,
    pub codec_config_bytes: Vec<u8>,
    pub intern_tables: InternTables,
    pub intern_table_incomplete: bool,
    pub exact_fpb_meta: Option<ExactFpbMeta>,
    pub segment_directory: Vec<SegmentDirectoryEntry>,
    pub metadata_index: MetadataIndex,
    pub search_index: SearchIndex,
}

#[derive(Debug, Clone)]
pub struct Footer {
    pub segment_directory_offset: u64,
    pub metadata_index_offset: u64,
    pub intern_tables_offset: u64,
    pub footer_offset: u64,
}

#[derive(Debug, Clone)]
pub struct CompressedBlock {
    pub block_id: u32,
    pub codec_id: u8,
    pub segment_count: u16,
    pub token_count: u32,
    pub first_segment_id: u32,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct Bitstream {
    pub header: BitstreamHeader,
    pub blocks: Vec<CompressedBlock>,
    pub footer: Footer,
    pub compact_metadata: Option<Vec<SegmentDirectoryEntry>>,
    /// Phase 1: block_id -> indices into segment_directory (sorted by offset_in_block)
    pub block_to_entries: HashMap<u32, Vec<usize>>,
    /// Phase 1: segment_id -> index into segment_directory
    pub segment_to_dir_idx: HashMap<u64, usize>,
    /// Phase 1: block_id -> index into blocks Vec
    pub block_index: HashMap<u32, usize>,
    /// Phase 4: block-level bitmap for high-DF token pruning
    pub high_df_bitmap: HighDFBitmapIndex,
    /// Phase 8: block-max index for top-k pruning
    pub block_max_index: BlockMaxIndex,
    /// Dense O(1) segment length table when segment IDs are 0..N-1 (empty if sparse).
    pub dense_seg_len: Vec<u32>,
    /// Dense O(1) segment block_id table when segment IDs are 0..N-1 (empty if sparse).
    pub dense_seg_block: Vec<u32>,
    /// Minimum segment length in tokens across archive (u32::MAX if empty).
    pub global_min_seg_len: u32,
    raw_bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
struct BlockDirectoryEntryRaw {
    block_id: u32,
    start_offset: usize,
    compressed_size: usize,
    segment_count: u16,
    token_count: u32,
    codec_id: u8,
    first_segment_id: u32,
}

impl Bitstream {
    /// Test-only constructor used by cross-module unit tests that need a
    /// searchable bitstream without going through the full serializer.
    #[cfg(test)]
    pub fn for_tests(header: BitstreamHeader, blocks: Vec<CompressedBlock>) -> Self {
        Self {
            header,
            blocks,
            footer: Footer {
                segment_directory_offset: 0,
                metadata_index_offset: 0,
                intern_tables_offset: 0,
                footer_offset: 0,
            },
            compact_metadata: None,
            block_to_entries: HashMap::new(),
            segment_to_dir_idx: HashMap::new(),
            block_index: HashMap::new(),
            high_df_bitmap: HighDFBitmapIndex::default(),
            block_max_index: BlockMaxIndex::default(),
            dense_seg_len: Vec::new(),
            dense_seg_block: Vec::new(),
            global_min_seg_len: u32::MAX,
            raw_bytes: Vec::new(),
        }
    }

    pub fn tokenizer_hash(&self) -> &str {
        &self.header.tokenizer_hash
    }
    pub fn segment_count(&self) -> u64 {
        self.header.segment_count
    }
    pub fn original_token_count(&self) -> u64 {
        self.header.token_count
    }
    pub fn block_count(&self) -> u32 {
        self.header.block_count
    }
    pub fn compressed_bytes(&self) -> u64 {
        self.raw_bytes.len() as u64
    }
    pub fn raw_data(&self) -> &[u8] {
        &self.raw_bytes
    }

    #[inline]
    pub fn is_selective_exact(&self) -> bool {
        (self.header.feature_flags & FEATURE_SELECTIVE_EXACT_TIER) != 0
    }

    #[inline]
    pub fn has_search_index(&self) -> bool {
        self.header.archive_mode == ArchiveMode::Searchable as u8
            && (self.header.feature_flags & FEATURE_NO_SEARCH_INDEX) == 0
    }

    #[inline]
    pub fn has_exact_unigrams(&self) -> bool {
        self.has_search_index()
            && (self.header.feature_flags & FEATURE_EXACT_TIER) != 0
            && (self.header.feature_flags & FEATURE_EXACT_NO_UNIGRAMS) == 0
    }

    #[inline]
    pub fn has_exact_bigrams(&self) -> bool {
        self.has_search_index()
            && (self.header.feature_flags & FEATURE_EXACT_TIER) != 0
            && (self.header.feature_flags & FEATURE_EXACT_NO_BIGRAMS) == 0
    }

    #[inline]
    pub fn has_exact_trigrams(&self) -> bool {
        self.has_search_index()
            && (self.header.feature_flags & FEATURE_EXACT_TIER) != 0
            && (self.header.feature_flags & FEATURE_EXACT_NO_TRIGRAMS) == 0
    }

    #[inline]
    pub fn has_complete_exact_bigrams(&self) -> bool {
        if !self.has_exact_bigrams() {
            return false;
        }
        if (self.header.feature_flags & FEATURE_EXACT_SELECTIVE_BIGRAMS) != 0 {
            return false;
        }
        if (self.header.feature_flags & FEATURE_EXACT_NO_UNIGRAMS) == 0 && self.is_selective_exact() {
            return false;
        }
        true
    }

    #[inline]
    pub fn has_complete_exact_trigrams(&self) -> bool {
        if !self.has_exact_trigrams() {
            return false;
        }
        if (self.header.feature_flags & FEATURE_EXACT_SELECTIVE_TRIGRAMS) != 0 {
            return false;
        }
        if (self.header.feature_flags & FEATURE_EXACT_NO_UNIGRAMS) == 0 && self.is_selective_exact() {
            return false;
        }
        true
    }

    #[inline]
    pub fn can_cover_exact_token_query(&self, query_token_ids: &[u32]) -> bool {
        if !self.has_search_index() || (self.header.feature_flags & FEATURE_EXACT_TIER) == 0 {
            return false;
        }
        if self.has_exact_unigrams() {
            return true;
        }
        match query_token_ids.len() {
            0 => true,
            1 => false,
            2 => self.has_complete_exact_bigrams(),
            _ => self.has_complete_exact_trigrams() || self.has_complete_exact_bigrams(),
        }
    }

    /// Mathematically sound FPB bigram completeness threshold `Some(tau2)` iff the archive
    /// carries verified `ExactFpbMeta` proving that every occurring bigram `(a, b)` with
    /// `min(df1(a), df1(b)) > tau2` (strict `>`) is present in `exact_by_bigram` for this
    /// single-shard global-DF archive. Returns `None` on legacy or non-qualifying archives.
    #[inline]
    pub fn fpb_bigram_complete_above(&self) -> Option<usize> {
        if !self.has_search_index() || !self.has_exact_unigrams() || !self.has_exact_bigrams() {
            return None;
        }
        let meta = self.header.exact_fpb_meta?;
        if (meta.meta_flags & EXACT_FPB_META_FLAG_NO_SEARCH_INDEX) != 0
            || (meta.meta_flags & EXACT_FPB_META_FLAG_EXACT_TIER) == 0
            || (meta.meta_flags & EXACT_FPB_META_FLAG_SINGLE_SHARD_GLOBAL_DF) == 0
        {
            return None;
        }
        if meta.exact_unigram_min_df != 1 || meta.exact_bigram_min_df != 1 {
            return None;
        }
        if self.has_complete_exact_bigrams() {
            Some(0)
        } else if meta.exact_bigram_parent_min_df > 0 {
            Some(meta.exact_bigram_parent_min_df as usize)
        } else {
            None
        }
    }

    /// Mathematically sound FPB trigram completeness threshold `Some(tau3)` iff the archive
    /// carries verified `ExactFpbMeta` proving that every occurring trigram `(a, b, c)` whose
    /// encoder-identical parent bounds `p_ab > tau3 && p_bc > tau3` (strict `>`) is present in
    /// `exact_by_trigram` for this single-shard global-DF archive.
    #[inline]
    pub fn fpb_trigram_complete_above(&self) -> Option<usize> {
        if !self.has_search_index() || !self.has_exact_unigrams() || !self.has_exact_trigrams() {
            return None;
        }
        let meta = self.header.exact_fpb_meta?;
        if (meta.meta_flags & EXACT_FPB_META_FLAG_NO_SEARCH_INDEX) != 0
            || (meta.meta_flags & EXACT_FPB_META_FLAG_EXACT_TIER) == 0
            || (meta.meta_flags & EXACT_FPB_META_FLAG_SINGLE_SHARD_GLOBAL_DF) == 0
        {
            return None;
        }
        if meta.exact_unigram_min_df != 1 || meta.exact_trigram_min_df != 1 {
            return None;
        }
        if self.has_complete_exact_trigrams() {
            Some(0)
        } else if meta.exact_trigram_parent_min_df > 0 {
            Some(meta.exact_trigram_parent_min_df as usize)
        } else {
            None
        }
    }

    #[inline]
    pub fn seg_len(&self, seg_id: u64) -> Option<u32> {
        if !self.dense_seg_len.is_empty() {
            return self.dense_seg_len.get(seg_id as usize).copied();
        }
        self.segment_to_dir_idx
            .get(&seg_id)
            .map(|&idx| self.header.segment_directory[idx].length_in_tokens)
    }

    #[inline]
    pub fn seg_len_and_block(&self, seg_id: u64) -> Option<(u32, u32)> {
        if !self.dense_seg_len.is_empty() {
            let i = seg_id as usize;
            if i < self.dense_seg_len.len() {
                return Some((self.dense_seg_len[i], self.dense_seg_block[i]));
            }
            return None;
        }
        self.segment_to_dir_idx.get(&seg_id).map(|&idx| {
            let e = &self.header.segment_directory[idx];
            (e.length_in_tokens, e.block_id)
        })
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self, String> {
        Self::from_bytes_with_resident_postings(data, false)
    }

    pub fn from_bytes_with_resident_postings(data: &[u8], resident: bool) -> Result<Self, String> {
        // 1. Parse Footer (at the end of the file)
        if data.len() < 32 {
            return Err("bitstream too short for footer".into());
        }
        let footer_offset = data.len() - 32;
        let mut pos = footer_offset;
        let footer = Footer {
            segment_directory_offset: read_u64(data, &mut pos)?,
            metadata_index_offset: read_u64(data, &mut pos)?,
            intern_tables_offset: read_u64(data, &mut pos)?,
            footer_offset: footer_offset as u64,
        };

        // 2. Parse Header
        let header = parse_header(data)?;

        let block_headers = if header.archive_mode == ArchiveMode::Compact as u8 {
            read_compact_block_headers(
                data,
                header.directory_offset,
                footer.segment_directory_offset as usize,
                header.block_count,
            )?
        } else {
            read_block_directory_headers(data, header.directory_offset, header.block_count)?
        };

        if header.archive_mode == ArchiveMode::Compact as u8
            && footer.segment_directory_offset >= footer.footer_offset
        {
            let mut blocks = Vec::with_capacity(block_headers.len());
            for raw in block_headers {
                let start_offset = raw.start_offset;
                let compressed_size = raw.compressed_size;
                if start_offset + compressed_size > data.len() {
                    return Err(format!(
                        "block {} out of bounds: offset={} size={} datalen={}",
                        raw.block_id,
                        start_offset,
                        compressed_size,
                        data.len()
                    ));
                }
                let end = start_offset + compressed_size;
                blocks.push(CompressedBlock {
                    block_id: raw.block_id,
                    codec_id: raw.codec_id,
                    segment_count: raw.segment_count,
                    token_count: raw.token_count,
                    first_segment_id: raw.first_segment_id,
                    payload: data[start_offset..end].to_vec(),
                });
            }

            return Ok(Bitstream {
                header,
                blocks,
                footer,
                compact_metadata: None,
                block_to_entries: HashMap::new(),
                segment_to_dir_idx: HashMap::new(),
                block_index: HashMap::new(),
                high_df_bitmap: HighDFBitmapIndex::default(),
                block_max_index: BlockMaxIndex::default(),
                dense_seg_len: Vec::new(),
                dense_seg_block: Vec::new(),
                global_min_seg_len: u32::MAX,
                raw_bytes: data.to_vec(),
            });
        }

        if footer.segment_directory_offset >= footer.footer_offset {
            let mut blocks = Vec::with_capacity(block_headers.len());
            for raw in block_headers {
                let start_offset = raw.start_offset;
                let compressed_size = raw.compressed_size;
                if start_offset + compressed_size > data.len() {
                    return Err(format!(
                        "block {} out of bounds: offset={} size={} datalen={}",
                        raw.block_id,
                        start_offset,
                        compressed_size,
                        data.len()
                    ));
                }
                let end = start_offset + compressed_size;
                blocks.push(CompressedBlock {
                    block_id: raw.block_id,
                    codec_id: raw.codec_id,
                    segment_count: raw.segment_count,
                    token_count: raw.token_count,
                    first_segment_id: raw.first_segment_id,
                    payload: data[start_offset..end].to_vec(),
                });
            }

            return Ok(Bitstream {
                header,
                blocks,
                footer,
                compact_metadata: None,
                block_to_entries: HashMap::new(),
                segment_to_dir_idx: HashMap::new(),
                block_index: HashMap::new(),
                high_df_bitmap: HighDFBitmapIndex::default(),
                block_max_index: BlockMaxIndex::default(),
                dense_seg_len: Vec::new(),
                dense_seg_block: Vec::new(),
                global_min_seg_len: u32::MAX,
                raw_bytes: data.to_vec(),
            });
        }

        let seg_dir_buf = if header.feature_flags & FEATURE_COMPRESSED_SIDE_TABLES != 0 {
            let mut side_pos = footer.segment_directory_offset as usize;
            let raw_len = read_u32(data, &mut side_pos)? as usize;
            let compressed = &data[side_pos..footer.metadata_index_offset as usize];
            zstd::bulk::decompress(compressed, raw_len)
                .map_err(|e| format!("decompress segment directory: {}", e))?
        } else {
            data[footer.segment_directory_offset as usize..footer.metadata_index_offset as usize]
                .to_vec()
        };

        // 3. Parse Segment Directory (columnar side-table layout)
        pos = 0;
        let seg_dir_count = read_u32(&seg_dir_buf, &mut pos)? as usize;
        let read_col = |cursor: &mut usize| -> Result<&[u8], String> {
            let len = read_u32(&seg_dir_buf, cursor)? as usize;
            if *cursor + len > seg_dir_buf.len() {
                return Err("segment directory column out of bounds".into());
            }
            let slice = &seg_dir_buf[*cursor..*cursor + len];
            *cursor += len;
            Ok(slice)
        };
        let seg_id_col = read_col(&mut pos)?;
        let timestamp_col = read_col(&mut pos)?;
        let length_col = read_col(&mut pos)?;
        let dep_count_col = read_col(&mut pos)?;
        let deps_col = read_col(&mut pos)?;

        let mut segment_directory = Vec::with_capacity(seg_dir_count as usize);
        let mut prev_segment_id = 0u64;
        let mut prev_timestamp = 0u64;
        let mut current_block_idx = 0usize;
        let mut seg_idx_in_block = 0u16;
        let mut token_offset_in_block = 0u32;
        let mut seg_id_pos = 0usize;
        let mut ts_pos = 0usize;
        let mut len_pos = 0usize;
        let mut dep_count_pos = 0usize;
        let mut deps_pos = 0usize;
        for _ in 0..seg_dir_count {
            while current_block_idx < block_headers.len()
                && seg_idx_in_block >= block_headers[current_block_idx].segment_count
            {
                current_block_idx += 1;
                seg_idx_in_block = 0;
                token_offset_in_block = 0;
            }
            let segment_id =
                prev_segment_id.wrapping_add(varint_decode_u64(seg_id_col, &mut seg_id_pos)?);
            prev_segment_id = segment_id;
            let timestamp =
                prev_timestamp.wrapping_add(varint_decode_u64(timestamp_col, &mut ts_pos)?);
            prev_timestamp = timestamp;
            let length_in_tokens = varint_decode_u64(length_col, &mut len_pos)? as u32;
            let dep_count = varint_decode_u64(dep_count_col, &mut dep_count_pos)? as usize;
            segment_directory.push(SegmentDirectoryEntry {
                segment_id,
                segment_type: 0,
                role: 0,
                agent_id_idx: 0,
                tool_name_idx: 0,
                timestamp,
                block_id: block_headers
                    .get(current_block_idx)
                    .map(|b| b.block_id)
                    .unwrap_or(current_block_idx as u32),
                offset_in_block: token_offset_in_block,
                length_in_tokens,
                dependency: {
                    let mut dependency = Vec::with_capacity(dep_count);
                    let mut prev_dist = 0u64;
                    for _ in 0..dep_count {
                        prev_dist =
                            prev_dist.wrapping_add(varint_decode_u64(deps_col, &mut deps_pos)?);
                        if let Some(dep_id) = segment_id.checked_sub(prev_dist) {
                            dependency.push(dep_id);
                        }
                    }
                    dependency.sort_unstable();
                    dependency
                },
            });
            token_offset_in_block = token_offset_in_block.saturating_add(length_in_tokens);
            seg_idx_in_block = seg_idx_in_block.saturating_add(1);
        }

        let meta_idx_buf = if header.feature_flags & FEATURE_COMPRESSED_SIDE_TABLES != 0 {
            let mut side_pos = footer.metadata_index_offset as usize;
            let raw_len = read_u32(data, &mut side_pos)? as usize;
            let compressed = &data[side_pos..footer.footer_offset as usize];
            zstd::bulk::decompress(compressed, raw_len)
                .map_err(|e| format!("decompress metadata index: {}", e))?
        } else {
            data[footer.metadata_index_offset as usize..footer.footer_offset as usize].to_vec()
        };

        // 4. Parse Metadata Index
        pos = 0;
        let mut metadata_index = MetadataIndex::default();
        // by_role
        let role_count = read_u32(&meta_idx_buf, &mut pos)?;
        for _ in 0..role_count {
            let key = read_u8(&meta_idx_buf, &mut pos)?;
            let ids_count = varint_decode_u64(&meta_idx_buf, &mut pos)? as usize;
            let mut ids = Vec::with_capacity(ids_count as usize);
            let mut prev = 0u64;
            for _ in 0..ids_count {
                prev = prev.wrapping_add(varint_decode_u64(&meta_idx_buf, &mut pos)?);
                ids.push(prev);
            }
            metadata_index.by_role.insert(key, ids);
        }
        // by_type
        let type_count = read_u32(&meta_idx_buf, &mut pos)?;
        for _ in 0..type_count {
            let key = read_u8(&meta_idx_buf, &mut pos)?;
            let ids_count = varint_decode_u64(&meta_idx_buf, &mut pos)? as usize;
            let mut ids = Vec::with_capacity(ids_count as usize);
            let mut prev = 0u64;
            for _ in 0..ids_count {
                prev = prev.wrapping_add(varint_decode_u64(&meta_idx_buf, &mut pos)?);
                ids.push(prev);
            }
            metadata_index.by_type.insert(key, ids);
        }
        // by_agent
        let agent_count = read_u32(&meta_idx_buf, &mut pos)?;
        for _ in 0..agent_count {
            let key_u64 = varint_decode_u64(&meta_idx_buf, &mut pos)?;
            let key = u16::try_from(key_u64)
                .map_err(|_| format!("metadata by_agent key {} exceeds u16 capacity", key_u64))?;
            let ids_count = varint_decode_u64(&meta_idx_buf, &mut pos)? as usize;
            let mut ids = Vec::with_capacity(ids_count as usize);
            let mut prev = 0u64;
            for _ in 0..ids_count {
                prev = prev.wrapping_add(varint_decode_u64(&meta_idx_buf, &mut pos)?);
                ids.push(prev);
            }
            metadata_index.by_agent.insert(key, ids);
        }
        if pos < meta_idx_buf.len() {
            let tool_count = read_u32(&meta_idx_buf, &mut pos)?;
            for _ in 0..tool_count {
                let key_u64 = varint_decode_u64(&meta_idx_buf, &mut pos)?;
                let key = u16::try_from(key_u64)
                    .map_err(|_| format!("metadata by_tool key {} exceeds u16 capacity", key_u64))?;
                let ids_count = varint_decode_u64(&meta_idx_buf, &mut pos)? as usize;
                let mut ids = Vec::with_capacity(ids_count as usize);
                let mut prev = 0u64;
                for _ in 0..ids_count {
                    prev = prev.wrapping_add(varint_decode_u64(&meta_idx_buf, &mut pos)?);
                    ids.push(prev);
                }
                metadata_index.by_tool.insert(key, ids);
            }
        }

        let mut segid_to_idx = HashMap::with_capacity(segment_directory.len());
        for (idx, entry) in segment_directory.iter().enumerate() {
            segid_to_idx.insert(entry.segment_id, idx);
        }
        for (role, ids) in &metadata_index.by_role {
            for id in ids {
                if let Some(&idx) = segid_to_idx.get(id) {
                    segment_directory[idx].role = *role;
                }
            }
        }
        for (seg_type, ids) in &metadata_index.by_type {
            for id in ids {
                if let Some(&idx) = segid_to_idx.get(id) {
                    segment_directory[idx].segment_type = *seg_type;
                }
            }
        }
        for (agent, ids) in &metadata_index.by_agent {
            for id in ids {
                if let Some(&idx) = segid_to_idx.get(id) {
                    segment_directory[idx].agent_id_idx = *agent;
                }
            }
        }
        for (tool, ids) in &metadata_index.by_tool {
            for id in ids {
                if let Some(&idx) = segid_to_idx.get(id) {
                    segment_directory[idx].tool_name_idx = *tool;
                }
            }
        }

        // Build dense O(1) segment length & block lookup BEFORE parsing exact postings
        // so ResidentPostings computes 128-ID Skip.min_len in a single load pass.
        let is_dense = segment_directory
            .iter()
            .enumerate()
            .all(|(i, e)| e.segment_id == i as u64);
        let (dense_seg_len, dense_seg_block) = if is_dense && !segment_directory.is_empty() {
            let mut lens = Vec::with_capacity(segment_directory.len());
            let mut blks = Vec::with_capacity(segment_directory.len());
            for e in &segment_directory {
                lens.push(e.length_in_tokens);
                blks.push(e.block_id);
            }
            (lens, blks)
        } else {
            (Vec::new(), Vec::new())
        };
        let global_min_seg_len = segment_directory
            .iter()
            .map(|e| e.length_in_tokens)
            .min()
            .unwrap_or(u32::MAX);

        // Search index (searchable mode only, when FEATURE_NO_SEARCH_INDEX is unset)
        let mut search_index = SearchIndex::default();
        if header.archive_mode == ArchiveMode::Searchable as u8
            && (header.feature_flags & FEATURE_NO_SEARCH_INDEX) == 0
            && header.index_offset < footer.footer_offset as usize
            && header.index_offset < footer.segment_directory_offset as usize
        {
            let mut side_pos = header.index_offset;
            let raw_len = read_u32(data, &mut side_pos)? as usize;
            let compressed = &data[side_pos..footer.segment_directory_offset as usize];
            let search_idx_buf = zstd::bulk::decompress(compressed, raw_len)
                .map_err(|e| format!("decompress search index: {}", e))?;
            let mut search_pos = 0usize;

            let token_count = read_u32(&search_idx_buf, &mut search_pos)? as usize;
            for _ in 0..token_count {
                let token_id = varint_decode_u64(&search_idx_buf, &mut search_pos)? as u32;
                let ids_count = varint_decode_u64(&search_idx_buf, &mut search_pos)? as usize;
                let mut ids = Vec::with_capacity(ids_count);
                let mut prev = 0u64;
                for _ in 0..ids_count {
                    prev = prev.wrapping_add(varint_decode_u64(&search_idx_buf, &mut search_pos)?);
                    ids.push(prev);
                }
                search_index.by_token.insert(token_id, ids);
            }

            let bigram_count = read_u32(&search_idx_buf, &mut search_pos)? as usize;
            for _ in 0..bigram_count {
                let t1 = varint_decode_u64(&search_idx_buf, &mut search_pos)? as u32;
                let t2 = varint_decode_u64(&search_idx_buf, &mut search_pos)? as u32;
                let ids_count = varint_decode_u64(&search_idx_buf, &mut search_pos)? as usize;
                let mut ids = Vec::with_capacity(ids_count);
                let mut prev = 0u64;
                for _ in 0..ids_count {
                    prev = prev.wrapping_add(varint_decode_u64(&search_idx_buf, &mut search_pos)?);
                    ids.push(prev);
                }
                search_index.by_bigram.insert((t1, t2), ids);
            }

            if header.feature_flags & FEATURE_EXACT_TIER != 0 {
                if resident { search_index.resident_exact = Some(Default::default()); }
                let len_lookup = |sid: u64| -> u32 {
                    if !dense_seg_len.is_empty() {
                        dense_seg_len.get(sid as usize).copied().unwrap_or(0)
                    } else {
                        segid_to_idx
                            .get(&sid)
                            .map_or(0, |&idx| segment_directory[idx].length_in_tokens)
                    }
                };
                for width in 1..=3 {
                    read_exact_tier(&search_idx_buf, &mut search_pos, width, &mut search_index, &len_lookup)?;
                }
                if let Some(index) = search_index.resident_exact.as_mut() { index.finish()?; }
            }

            let mut witness_local_set_pool: HashMap<u64, Vec<Vec<u16>>> = HashMap::new();
            let witness_marker_or_count = read_u32(&search_idx_buf, &mut search_pos)?;
            let witness_token_count = if witness_marker_or_count == u32::MAX {
                // Pool format detected. Check for version marker (v1 with bitmap support).
                let next_u32 = read_u32(&search_idx_buf, &mut search_pos)?;
                if next_u32 == 0xFFFFFFFEu32 {
                    // Pool format v1: block_count as varint, per-set tagged entries.
                    let pool_block_count =
                        varint_decode_u64(&search_idx_buf, &mut search_pos)? as usize;
                    let mut block_seq = 0u64;
                    for _ in 0..pool_block_count {
                        let set_count =
                            varint_decode_u64(&search_idx_buf, &mut search_pos)? as usize;
                        let mut local_sets = Vec::with_capacity(set_count);
                        for _ in 0..set_count {
                            let tag = read_u8(&search_idx_buf, &mut search_pos)?;
                            let locals = if tag == 0x01 {
                                // Bitmap: 32 bytes, decode set bits to sorted u16 list
                                let mut bitmap = [0u8; 32];
                                for byte in bitmap.iter_mut() {
                                    *byte = read_u8(&search_idx_buf, &mut search_pos)?;
                                }
                                let mut decoded = Vec::new();
                                for (byte_idx, &b) in bitmap.iter().enumerate() {
                                    if b == 0 {
                                        continue;
                                    }
                                    for bit in 0..8u16 {
                                        if b & (1 << bit) != 0 {
                                            decoded.push(byte_idx as u16 * 8 + bit);
                                        }
                                    }
                                }
                                decoded
                            } else {
                                // Delta-varint list (tag 0x00)
                                let seg_count =
                                    varint_decode_u64(&search_idx_buf, &mut search_pos)? as usize;
                                let mut locals = Vec::with_capacity(seg_count);
                                let mut prev_local = 0u16;
                                for idx in 0..seg_count {
                                    let local =
                                        varint_decode_u64(&search_idx_buf, &mut search_pos)? as u16;
                                    let value = if idx == 0 {
                                        local
                                    } else {
                                        prev_local.wrapping_add(local)
                                    };
                                    prev_local = value;
                                    locals.push(value);
                                }
                                locals
                            };
                            local_sets.push(locals);
                        }
                        witness_local_set_pool.insert(block_seq, local_sets);
                        block_seq += 1;
                    }
                } else {
                    // Legacy pool format (v0): next_u32 is pool_block_count,
                    // then delta-varint block_ids, per-set seg_count + delta-varint locals.
                    let pool_block_count = next_u32 as usize;
                    let mut prev_block_id = 0u64;
                    for _ in 0..pool_block_count {
                        prev_block_id = prev_block_id
                            .wrapping_add(varint_decode_u64(&search_idx_buf, &mut search_pos)?);
                        let set_count =
                            varint_decode_u64(&search_idx_buf, &mut search_pos)? as usize;
                        let mut local_sets = Vec::with_capacity(set_count);
                        for _ in 0..set_count {
                            let seg_count =
                                varint_decode_u64(&search_idx_buf, &mut search_pos)? as usize;
                            let mut locals = Vec::with_capacity(seg_count);
                            let mut prev_local = 0u16;
                            for idx in 0..seg_count {
                                let local =
                                    varint_decode_u64(&search_idx_buf, &mut search_pos)? as u16;
                                let value = if idx == 0 {
                                    local
                                } else {
                                    prev_local.wrapping_add(local)
                                };
                                prev_local = value;
                                locals.push(value);
                            }
                            local_sets.push(locals);
                        }
                        witness_local_set_pool.insert(prev_block_id, local_sets);
                    }
                }
                read_u32(&search_idx_buf, &mut search_pos)? as usize
            } else {
                witness_marker_or_count as usize
            };
            for _ in 0..witness_token_count {
                let token_id = varint_decode_u64(&search_idx_buf, &mut search_pos)? as u32;
                let posting_count = varint_decode_u64(&search_idx_buf, &mut search_pos)? as usize;
                let mut postings = Vec::with_capacity(posting_count);
                let mut prev_block_id = 0u64;
                for _ in 0..posting_count {
                    prev_block_id = prev_block_id
                        .wrapping_add(varint_decode_u64(&search_idx_buf, &mut search_pos)?);
                    let locals = if witness_local_set_pool.is_empty() {
                        let seg_count =
                            varint_decode_u64(&search_idx_buf, &mut search_pos)? as usize;
                        let mut locals = Vec::with_capacity(seg_count);
                        let mut prev_local = 0u16;
                        for idx in 0..seg_count {
                            let local = varint_decode_u64(&search_idx_buf, &mut search_pos)? as u16;
                            let value = if idx == 0 {
                                local
                            } else {
                                prev_local.wrapping_add(local)
                            };
                            prev_local = value;
                            locals.push(value);
                        }
                        locals
                    } else {
                        let set_idx = varint_decode_u64(&search_idx_buf, &mut search_pos)? as usize;
                        witness_local_set_pool
                            .get(&prev_block_id)
                            .and_then(|sets| sets.get(set_idx))
                            .cloned()
                            .ok_or_else(|| {
                                format!(
                                    "missing pooled witness token local-set for block {} idx {}",
                                    prev_block_id, set_idx
                                )
                            })?
                    };
                    postings.push(WitnessPosting {
                        block_id: prev_block_id,
                        segment_local_ids: locals,
                    });
                }
                search_index.witness_by_token.insert(token_id, postings);
            }

            let witness_bigram_count = read_u32(&search_idx_buf, &mut search_pos)? as usize;
            for _ in 0..witness_bigram_count {
                let t1 = varint_decode_u64(&search_idx_buf, &mut search_pos)? as u32;
                let t2 = varint_decode_u64(&search_idx_buf, &mut search_pos)? as u32;
                let posting_count = varint_decode_u64(&search_idx_buf, &mut search_pos)? as usize;
                let mut postings = Vec::with_capacity(posting_count);
                let mut prev_block_id = 0u64;
                for _ in 0..posting_count {
                    prev_block_id = prev_block_id
                        .wrapping_add(varint_decode_u64(&search_idx_buf, &mut search_pos)?);
                    let locals = if witness_local_set_pool.is_empty() {
                        let seg_count =
                            varint_decode_u64(&search_idx_buf, &mut search_pos)? as usize;
                        let mut locals = Vec::with_capacity(seg_count);
                        let mut prev_local = 0u16;
                        for idx in 0..seg_count {
                            let local = varint_decode_u64(&search_idx_buf, &mut search_pos)? as u16;
                            let value = if idx == 0 {
                                local
                            } else {
                                prev_local.wrapping_add(local)
                            };
                            prev_local = value;
                            locals.push(value);
                        }
                        locals
                    } else {
                        let set_idx = varint_decode_u64(&search_idx_buf, &mut search_pos)? as usize;
                        witness_local_set_pool
                            .get(&prev_block_id)
                            .and_then(|sets| sets.get(set_idx))
                            .cloned()
                            .ok_or_else(|| {
                                format!(
                                    "missing pooled witness bigram local-set for block {} idx {}",
                                    prev_block_id, set_idx
                                )
                            })?
                    };
                    postings.push(WitnessPosting {
                        block_id: prev_block_id,
                        segment_local_ids: locals,
                    });
                }
                search_index.witness_by_bigram.insert((t1, t2), postings);
            }
        }

        // Assign parsed data back to header
        let mut header = header;
        header.segment_directory = segment_directory;
        header.metadata_index = metadata_index;
        header.search_index = search_index;

        // 5. Parse Block Directory (old logic, still needed for blocks)
        let mut blocks = Vec::with_capacity(block_headers.len());
        for raw in block_headers {
            let start_offset = raw.start_offset;
            let compressed_size = raw.compressed_size;
            if start_offset + compressed_size > data.len() {
                return Err(format!(
                    "block {} out of bounds: offset={} size={} datalen={}",
                    raw.block_id,
                    start_offset,
                    compressed_size,
                    data.len()
                ));
            }
            let end = start_offset + compressed_size;
            blocks.push(CompressedBlock {
                block_id: raw.block_id,
                codec_id: raw.codec_id,
                segment_count: raw.segment_count,
                token_count: raw.token_count,
                first_segment_id: raw.first_segment_id,
                payload: data[start_offset..end].to_vec(),
            });
        }

        // Phase 1: Build load-time indexes (O(N) one-time cost)
        let block_to_entries = {
            let mut m: HashMap<u32, Vec<usize>> = HashMap::new();
            for (idx, entry) in header.segment_directory.iter().enumerate() {
                m.entry(entry.block_id).or_default().push(idx);
            }
            // Pre-sort each entry's indices by offset_in_block
            for indices in m.values_mut() {
                indices.sort_by_key(|&i| header.segment_directory[i].offset_in_block);
            }
            m
        };
        let segment_to_dir_idx = header
            .segment_directory
            .iter()
            .enumerate()
            .map(|(idx, e)| (e.segment_id, idx))
            .collect();
        let block_index = blocks
            .iter()
            .enumerate()
            .map(|(i, b)| (b.block_id, i))
            .collect();

        // Phase 4: Build block-level bitmap from by_token postings
        // by_token postings contain block IDs (u64) — convert to RoaringBitmap
        let high_df_bitmap = {
            let mut m: HashMap<u32, RoaringBitmap> = HashMap::new();
            for (tok, postings) in &header.search_index.by_token {
                let mut bm = RoaringBitmap::new();
                for &block_id in postings {
                    bm.insert(block_id as u32);
                }
                m.insert(*tok, bm);
            }
            HighDFBitmapIndex { by_token: m }
        };

        // Phase 8: Build block-max index from by_token postings
        // by_token postings contain block IDs (u64) — count per block
        let block_max_index = {
            let mut by_token: HashMap<u32, Vec<(u32, u32)>> = HashMap::new();
            for (tok, postings) in &header.search_index.by_token {
                let mut block_counts: HashMap<u32, u32> = HashMap::new();
                for &block_id in postings {
                    *block_counts.entry(block_id as u32).or_insert(0) += 1;
                }
                let mut v: Vec<(u32, u32)> = block_counts.into_iter().collect();
                v.sort_by_key(|x| x.0);
                by_token.insert(*tok, v);
            }
            BlockMaxIndex { by_token }
        };

        Ok(Bitstream {
            header,
            blocks,
            footer,
            compact_metadata: None,
            block_to_entries,
            segment_to_dir_idx,
            block_index,
            high_df_bitmap,
            block_max_index,
            dense_seg_len,
            dense_seg_block,
            global_min_seg_len,
            raw_bytes: data.to_vec(),
        })
    }
}

fn read_block_directory_headers(
    data: &[u8],
    directory_offset: usize,
    block_count_hint: u32,
) -> Result<Vec<BlockDirectoryEntryRaw>, String> {
    let mut pos = directory_offset;
    let entry_count = read_u32(data, &mut pos)?;
    let block_count = block_count_hint.min(entry_count);
    let mut blocks = Vec::with_capacity(block_count as usize);

    for _ in 0..block_count {
        let block_id = read_u32(data, &mut pos)?;
        let start_offset = read_u64(data, &mut pos)? as usize;
        let compressed_size = read_u32(data, &mut pos)? as usize;
        let seg_cnt = read_u16(data, &mut pos)?;
        let tok_cnt = read_u32(data, &mut pos)?;
        let codec_id = read_u8(data, &mut pos)?;
        let first_seg_id = read_u32(data, &mut pos)?;
        pos += 7;
        blocks.push(BlockDirectoryEntryRaw {
            block_id,
            start_offset,
            compressed_size,
            segment_count: seg_cnt,
            token_count: tok_cnt,
            codec_id,
            first_segment_id: first_seg_id,
        });
    }

    Ok(blocks)
}

fn read_compact_block_headers(
    data: &[u8],
    payload_offset: usize,
    payload_end: usize,
    block_count: u32,
) -> Result<Vec<BlockDirectoryEntryRaw>, String> {
    let mut pos = payload_offset;
    let mut blocks = Vec::with_capacity(block_count as usize);
    for block_id in 0..block_count {
        if pos + 10 > payload_end {
            return Err("compact block header out of bounds".into());
        }
        let compressed_size = read_u32(data, &mut pos)? as usize;
        let seg_cnt = read_u16(data, &mut pos)?;
        let tok_cnt = read_u32(data, &mut pos)?;
        let start_offset = pos;
        if start_offset + compressed_size > payload_end {
            return Err("compact block payload out of bounds".into());
        }
        pos += compressed_size;
        blocks.push(BlockDirectoryEntryRaw {
            block_id,
            start_offset,
            compressed_size,
            segment_count: seg_cnt,
            token_count: tok_cnt,
            codec_id: BlockCodec::Zstd as u8,
            first_segment_id: 0,
        });
    }
    Ok(blocks)
}

fn parse_header(data: &[u8]) -> Result<BitstreamHeader, String> {
    if data.len() < 84 {
        return Err("bitstream too short for fixed header".into());
    }
    let mut pos = 0;

    let magic = &data[..8];
    if magic != MAGIC_HEADER {
        return Err(format!("bad magic: {:?}", magic));
    }
    pos += 8;

    let major = read_u16(data, &mut pos)?;
    let compat = read_u16(data, &mut pos)?;
    if major != VERSION_MAJOR {
        return Err(format!("unsupported version major {}", major));
    }
    if compat > COMPAT_VERSION_R6 {
        return Err(format!(
            "unsupported compat version {} (max supported {})",
            compat, COMPAT_VERSION_R6
        ));
    }

    let endianness = read_u8(data, &mut pos)?;
    if endianness != 0 {
        return Err("big-endian not yet supported".into());
    }

    let archive_mode = read_u8(data, &mut pos)?;
    if archive_mode != ArchiveMode::Compact as u8
        && archive_mode != ArchiveMode::Indexed as u8
        && archive_mode != ArchiveMode::Searchable as u8
    {
        return Err(format!("unsupported archive_mode {}", archive_mode));
    }
    let feature_flags = read_u32(data, &mut pos)?;
    if (feature_flags & !KNOWN_FEATURE_FLAGS_MASK) != 0 {
        return Err(format!(
            "unsupported unknown feature_flags bits: 0x{:08x}",
            feature_flags & !KNOWN_FEATURE_FLAGS_MASK
        ));
    }
    let header_length_u32 = read_u32(data, &mut pos)?;
    let header_length = header_length_u32 as usize;

    let _dict_offset = read_u64(data, &mut pos)?;
    let _type_table_offset = read_u64(data, &mut pos)?;
    let directory_offset = read_u64(data, &mut pos)? as usize;
    let index_offset = read_u64(data, &mut pos)? as usize;
    let _footer_offset = read_u64(data, &mut pos)?;

    let block_count = read_u32(data, &mut pos)?;
    let segment_count = read_u64(data, &mut pos)?;
    let token_count = read_u64(data, &mut pos)?;

    let name_len = read_u16(data, &mut pos)? as usize;
    if pos
        .checked_add(name_len)
        .and_then(|p| p.checked_add(36))
        .map_or(true, |end| end > data.len())
    {
        return Err("truncated fixed header tokenizer fields".into());
    }
    let tokenizer_name = String::from_utf8_lossy(&data[pos..pos + name_len]).to_string();
    pos += name_len;

    let tokenizer_hash = String::from_utf8_lossy(&data[pos..pos + 32])
        .trim_end_matches('\0')
        .to_string();
    pos += 32;

    let vocab_size = read_u32(data, &mut pos)?;

    if header_length < pos || header_length > directory_offset || directory_offset > data.len() {
        return Err(format!(
            "invalid header/directory bounds: header_payload_start={}, header_length={}, directory_offset={}, data_len={}",
            pos,
            header_length,
            directory_offset,
            data.len()
        ));
    }
    if archive_mode == ArchiveMode::Compact as u8 && header_length != directory_offset {
        return Err(format!(
            "compact mode header_length {} != directory_offset {}",
            header_length, directory_offset
        ));
    }

    // Slice ONLY the header payload (`[pos..header_length]`), never the compressed blocks!
    let codec_config_bytes = data[pos..header_length].to_vec();
    let mut cp = 0usize;
    let has_wide_intern = (feature_flags & FEATURE_WIDE_INTERN_TABLES) != 0;
    let has_fpb_meta = (feature_flags & FEATURE_EXACT_FPB_META) != 0;

    let (intern_tables, intern_table_incomplete, exact_fpb_meta) = if has_wide_intern {
        let intern = InternTables::decode_from_bytes_wide(&codec_config_bytes, &mut cp)?;
        let fpb_meta = if has_fpb_meta {
            let m = ExactFpbMeta::decode_from_bytes(&codec_config_bytes, &mut cp)?;
            m.validate_against_feature_flags(feature_flags)?;
            Some(m)
        } else {
            None
        };
        if codec_config_bytes[cp..].iter().any(|&b| b != 0) {
            return Err(format!(
                "corrupted non-zero trailing bytes in R6 header payload at offset {}",
                cp
            ));
        }
        (intern, false, fpb_meta)
    } else {
        if has_fpb_meta {
            return Err("FEATURE_EXACT_FPB_META requires FEATURE_WIDE_INTERN_TABLES".into());
        }
        let intern = if codec_config_bytes.len() >= 2 {
            InternTables::decode_from_bytes(&codec_config_bytes, &mut cp)?
        } else {
            InternTables {
                agent_ids: vec![],
                tool_names: vec![],
            }
        };
        // Legacy u8-encoded intern tables silently truncated >255 entries, leaving non-zero
        // unparsed agent/tool bytes before `header_length`. Detect and flag explicitly!
        let incomplete = codec_config_bytes[cp..].iter().any(|&b| b != 0);
        (intern, incomplete, None)
    };

    Ok(BitstreamHeader {
        archive_mode,
        feature_flags,
        header_length: header_length_u32,
        directory_offset,
        index_offset,
        block_count,
        segment_count,
        token_count,
        tokenizer_name,
        tokenizer_hash,
        vocab_size,
        codec_config_bytes,
        intern_tables,
        intern_table_incomplete,
        exact_fpb_meta,
        segment_directory: vec![],
        metadata_index: MetadataIndex::default(),
        search_index: SearchIndex::default(),
    })
}

// --- Primitive readers ---
pub fn read_u8(data: &[u8], pos: &mut usize) -> Result<u8, String> {
    if *pos >= data.len() {
        return Err("truncated u8".into());
    }
    let v = data[*pos];
    *pos += 1;
    Ok(v)
}
pub fn read_u16(data: &[u8], pos: &mut usize) -> Result<u16, String> {
    if *pos + 2 > data.len() {
        return Err("truncated u16".into());
    }
    let v = u16::from_le_bytes([data[*pos], data[*pos + 1]]);
    *pos += 2;
    Ok(v)
}
pub fn read_u32(data: &[u8], pos: &mut usize) -> Result<u32, String> {
    if *pos + 4 > data.len() {
        return Err("truncated u32".into());
    }
    let v = u32::from_le_bytes([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]]);
    *pos += 4;
    Ok(v)
}
pub fn read_u64(data: &[u8], pos: &mut usize) -> Result<u64, String> {
    if *pos + 8 > data.len() {
        return Err("truncated u64".into());
    }
    let v = u64::from_le_bytes([
        data[*pos],
        data[*pos + 1],
        data[*pos + 2],
        data[*pos + 3],
        data[*pos + 4],
        data[*pos + 5],
        data[*pos + 6],
        data[*pos + 7],
    ]);
    *pos += 8;
    Ok(v)
}

pub fn varint_decode(data: &[u8], pos: &mut usize) -> Result<u32, String> {
    let mut value: u32 = 0;
    let mut shift = 0;
    loop {
        if *pos >= data.len() {
            return Err("varint overflow".into());
        }
        let byte = data[*pos];
        *pos += 1;
        value |= ((byte & 0x7F) as u32) << shift;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift >= 35 {
            return Err("varint too large".into());
        }
    }
    Ok(value)
}

pub fn varint_decode_u64(data: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut value: u64 = 0;
    let mut shift = 0;
    loop {
        if *pos >= data.len() {
            return Err("varint overflow".into());
        }
        let byte = data[*pos];
        *pos += 1;
        value |= ((byte & 0x7F) as u64) << shift;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift >= 70 {
            return Err("varint too large".into());
        }
    }
    Ok(value)
}

fn read_exact_tier<F>(data: &[u8], pos: &mut usize, width: usize, index: &mut SearchIndex, seg_len: &F) -> Result<(), String>
where
    F: Fn(u64) -> u32,
{
    let count = read_u32(data, pos)? as usize;
    if let Some(resident) = index.resident_exact.as_mut() { resident.reserve_tier(width, count)?; }
    for _ in 0..count {
        let serialized_start = *pos;
        let mut tokens = [0; 3];
        for token in tokens.iter_mut().take(width) {
            *token = u32::try_from(varint_decode_u64(data, pos)?).map_err(|_| "token ID overflow")?;
        }
        let n = usize::try_from(varint_decode_u64(data, pos)?).map_err(|_| "posting size overflow")?;
        if let Some(resident) = index.resident_exact.as_mut() {
            resident.read_list_with_lengths(&tokens[..width], n, data, pos, serialized_start, seg_len)?;
        } else {
            let mut ids = Vec::with_capacity(n); let mut previous = 0u64;
            for _ in 0..n { previous = previous.wrapping_add(varint_decode_u64(data, pos)?); ids.push(previous); }
            match width { 1 => { index.exact_by_token.insert(tokens[0], ids); },
                2 => { index.exact_by_bigram.insert((tokens[0], tokens[1]), ids); },
                3 => { index.exact_by_trigram.insert((tokens[0], tokens[1], tokens[2]), ids); }, _ => unreachable!() }
        }
    } Ok(())
}

impl SearchIndex {
    pub fn exact_has(&self, q: &[u32]) -> bool {
        if let Some(r) = self.resident_exact.as_ref() { return r.has(q); }
        match q { [a] => self.exact_by_token.contains_key(a),
            [a,b] => self.exact_by_bigram.contains_key(&(*a,*b)),
            [a,b,c] => self.exact_by_trigram.contains_key(&(*a,*b,*c)), _ => false }
    }
    pub fn exact_count(&self, q: &[u32]) -> usize {
        if let Some(r) = self.resident_exact.as_ref() { return r.count(q); }
        match q { [a] => self.exact_by_token.get(a).map_or(0,Vec::len),
            [a,b] => self.exact_by_bigram.get(&(*a,*b)).map_or(0,Vec::len),
            [a,b,c] => self.exact_by_trigram.get(&(*a,*b,*c)).map_or(0,Vec::len), _ => 0 }
    }
}
