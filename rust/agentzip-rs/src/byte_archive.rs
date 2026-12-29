//! Tokenizer-free byte-native compressed archive (`.azb`), UTF-8-safe match-centered
//! slicing, MGBF-prefiltered literal & regex search, and session artifact store.
//!
//! Reuses v0.3's `zstd`, `blake3`, and `MultiGranByteFilter::build_from_block_texts`
//! directly on raw UTF-8 blocks with zero model-tokenizer dependency.

use crate::bm25::{
    bash_error_signature, bash_line_error_weight, is_bash_meta_focus_term, is_query_stopword,
    is_symbol_def_line, score_segments_bm25, score_segments_bm25_with_options,
    strip_iso_ts_prefix, strip_issue_template_noise, tokenize_code_terms,
};
use crate::byte_filter::{ByteFilterResult, MultiGranByteFilter, MultiGranByteFilterConfig};
use crate::sanitize::{sanitize_bash_output, sanitize_source_text};
use memchr::memmem;
use regex::bytes::RegexBuilder;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
mod coverage;
mod evidence_features;
mod intervals;

pub const AZB_MAGIC: &[u8; 8] = b"AGZIPBYT";
pub const AZB_VERSION: u16 = 1;
pub const TARGET_SEGMENT_BYTES: usize = 12 * 1024;
pub const TARGET_BLOCK_BYTES: usize = 64 * 1024;
pub const DEFAULT_PREVIEW_BYTES: usize = 12 * 1024;
pub const DEFAULT_GREP_WINDOW_BYTES: usize = 500;
const MGBF_MIN_BLOCKS: usize = 4;

/// Snap `idx` down to the nearest UTF-8 character boundary in `bytes`.
#[inline]
pub fn floor_utf8_boundary(bytes: &[u8], idx: usize) -> usize {
    let mut i = idx.min(bytes.len());
    while i > 0 && i < bytes.len() && (bytes[i] & 0xC0) == 0x80 {
        i -= 1;
    }
    i
}

/// Snap `idx` up to the nearest UTF-8 character boundary in `bytes`.
#[inline]
pub fn ceil_utf8_boundary(bytes: &[u8], idx: usize) -> usize {
    let mut i = idx.min(bytes.len());
    while i < bytes.len() && (bytes[i] & 0xC0) == 0x80 {
        i += 1;
    }
    i
}

/// Trim leading UTF-8 continuation bytes and any trailing incomplete multi-byte UTF-8 sequence
/// from an arbitrary byte slice so `&buf[start..end]` is guaranteed valid UTF-8 and `<= max_bytes`.
#[inline]
pub fn trim_valid_utf8_edges(buf: &[u8], max_bytes: usize) -> (usize, usize) {
    if buf.is_empty() || max_bytes == 0 {
        return (0, 0);
    }
    let start = ceil_utf8_boundary(buf, 0);
    if start >= buf.len() {
        return (0, 0);
    }
    let limit_end = buf.len().min(start.saturating_add(max_bytes));
    let end = floor_utf8_boundary(buf, limit_end);
    if end < start {
        return (start, start);
    }
    match std::str::from_utf8(&buf[start..end]) {
        Ok(_) => (start, end),
        Err(err) => (start, start + err.valid_up_to()),
    }
}

/// Truncate a UTF-8 string cleanly from the start so `out.len() <= max_bytes`.
#[inline]
pub fn truncate_utf8_head(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let end = floor_utf8_boundary(s.as_bytes(), max_bytes);
    &s[..end]
}

/// Truncate a UTF-8 string cleanly from the end so `out.len() <= max_bytes`.
#[inline]
pub fn truncate_utf8_tail(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let start = ceil_utf8_boundary(s.as_bytes(), s.len() - max_bytes);
    &s[start..]
}

/// Center a UTF-8-valid byte window of at most `window_bytes` around `[match_start, match_end)`.
///
/// Invariants:
/// - Never splits a UTF-8 codepoint or panics for any inputs.
/// - Guaranteed `end >= start`, `end - start <= window_bytes`, and `s.len() == end - start`.
/// - Whenever the aligned match span itself fits in `window_bytes`, the returned window
///   contains the entire match span.
pub fn slice_centered_utf8(
    raw: &[u8],
    match_start: usize,
    match_end: usize,
    window_bytes: usize,
) -> (usize, usize, String) {
    if raw.is_empty() || window_bytes == 0 {
        return (0, 0, String::new());
    }
    let m_start = floor_utf8_boundary(raw, match_start.min(raw.len()));
    let m_end = ceil_utf8_boundary(raw, match_end.max(m_start).min(raw.len()));
    let m_len = m_end.saturating_sub(m_start);

    if m_len >= window_bytes {
        let end = floor_utf8_boundary(raw, (m_start + window_bytes).min(raw.len()));
        if end < m_start {
            return (m_start, m_start, String::new());
        }
        let text = String::from_utf8_lossy(&raw[m_start..end]).into_owned();
        return (m_start, end, text);
    }

    let extra = window_bytes - m_len;
    let left_want = extra / 2;
    let right_want = extra - left_want;

    let mut start = m_start.saturating_sub(left_want);
    let left_used = m_start - start;
    let left_unused = left_want - left_used;

    let mut end = (m_end + right_want + left_unused).min(raw.len());
    let right_used = end - m_end;
    let right_unused = (right_want + left_unused).saturating_sub(right_used);

    start = start.saturating_sub(right_unused);

    // Snap inwards so [start..end] NEVER exceeds window_bytes and NEVER drops the match.
    start = ceil_utf8_boundary(raw, start).min(m_start);
    end = floor_utf8_boundary(raw, end).max(m_end).min(raw.len());

    // Final safety clamp in case snapping m_start/m_end grew by a few bytes.
    while end.saturating_sub(start) > window_bytes {
        if end > m_end {
            end = floor_utf8_boundary(raw, end.saturating_sub(1));
        } else if start < m_start {
            start = ceil_utf8_boundary(raw, start + 1);
        } else {
            end = floor_utf8_boundary(raw, start + window_bytes);
            break;
        }
    }
    if end < start {
        end = start;
    }

    let text = String::from_utf8_lossy(&raw[start..end]).into_owned();
    (start, end, text)
}

/// Render a single long `grep` line centered around one or more `(start, end)` byte submatches,
/// merging overlapping windows and staying strictly within `max_line_bytes`.
/// Returns `(rendered, first_byte_start, last_byte_end, was_truncated)`.
pub fn slice_merged_submatches_utf8(
    line: &[u8],
    submatches: &[(usize, usize)],
    window_bytes: usize,
    max_line_bytes: usize,
) -> (String, usize, usize, bool) {
    if line.len() <= max_line_bytes {
        return (
            String::from_utf8_lossy(line).into_owned(),
            0,
            line.len(),
            false,
        );
    }
    if max_line_bytes == 0 {
        return (String::new(), 0, 0, true);
    }

    let capped_subs: &[(usize, usize)] = &submatches[..submatches.len().min(8)];
    let k = capped_subs.len();
    let per_win = if k <= 1 {
        window_bytes.min(max_line_bytes).max(1)
    } else {
        // Divide budget across k submatches (reserving ~6 bytes per separator/ellipsis)
        // so distant submatches on the same minified line all get rendered instead of
        // letting submatch #1 consume the entire `max_line_bytes` budget.
        let sep_reserve = k.saturating_mul(6).saturating_add(4);
        let fair = max_line_bytes.saturating_sub(sep_reserve) / k;
        window_bytes.min(fair.max(48)).min(max_line_bytes).max(1)
    };
    let mut intervals: Vec<(usize, usize)> = if capped_subs.is_empty() {
        let end = floor_utf8_boundary(line, per_win);
        vec![(0, end)]
    } else {
        capped_subs
            .iter()
            .map(|&(ms, me)| {
                let (s, e, _) = slice_centered_utf8(line, ms, me, per_win);
                (s, e)
            })
            .collect()
    };

    intervals.sort_by_key(|&(s, e)| (s, e));
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (s, e) in intervals {
        if let Some(last) = merged.last_mut() {
            if s <= last.1.saturating_add(16) {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }

    // If multiple submatches merged into a single cluster, re-expand up to window_bytes.min(max_line_bytes).
    if k > 1 && merged.len() == 1 {
        let (ms, me) = merged[0];
        let full_win = window_bytes.min(max_line_bytes).max(1);
        if me.saturating_sub(ms) < full_win {
            let (s, e, _) = slice_centered_utf8(line, ms, me, full_win);
            merged[0] = (s, e);
        }
    }

    let mut out = String::new();
    let mut first_s = merged[0].0;
    let mut last_e = merged[0].0;

    for (idx, &(s, e)) in merged.iter().enumerate() {
        let sep = if idx == 0 {
            if s > 0 { "..." } else { "" }
        } else {
            " ... "
        };
        let trailing_reserve = if e < line.len() { 3 } else { 0 };
        let needed_overhead = sep.len() + trailing_reserve;
        if out.len() + needed_overhead >= max_line_bytes {
            break;
        }
        let avail = max_line_bytes - out.len() - needed_overhead;
        let take_end = if e - s <= avail {
            e
        } else {
            floor_utf8_boundary(line, s + avail)
        };
        if take_end <= s {
            break;
        }
        if idx == 0 {
            first_s = s;
        }
        out.push_str(sep);
        out.push_str(&String::from_utf8_lossy(&line[s..take_end]));
        last_e = take_end;
        if take_end < e {
            break;
        }
    }

    if last_e < line.len() && out.len() + 3 <= max_line_bytes {
        out.push_str("...");
    }

    // Hard safety cap
    if out.len() > max_line_bytes {
        out.truncate(floor_utf8_boundary(out.as_bytes(), max_line_bytes));
    }
    (out, first_s, last_e, true)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactMetadata {
    pub artifact_id: u32,
    pub tool_name: String,
    pub source_label: String,
    pub timestamp_ms: u64,
    pub raw_bytes: usize,
    pub total_lines: u32,
    pub redactions: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ByteSegmentEntry {
    pub seg_id: u32,
    pub block_id: u32,
    pub offset_in_block: u32,
    pub len_bytes: u32,
    pub byte_start: usize,
    pub byte_end: usize,
    pub line_start: u32,
    pub line_end: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SliceResult {
    pub artifact_id: u32,
    pub seg_id: u32,
    pub byte_start: usize,
    pub byte_end: usize,
    pub line_start: u32,
    pub line_end: u32,
    pub total_bytes: usize,
    pub truncated_left: bool,
    pub truncated_right: bool,
    pub text: String,
}

// Query ranges are half-open. A terminal LF belongs to the last displayed
// line and does not imply that the next line was displayed.
fn shown_line_delta(text: &str) -> u32 {
    text.strip_suffix('\n')
        .unwrap_or(text)
        .bytes()
        .filter(|&b| b == b'\n')
        .count() as u32
}

fn query_header(s: &SliceResult) -> String {
    format!(
        "--- [artifact_id={} seg={} lines={}-{} bytes={}..{}/{}] ---\n",
        s.artifact_id, s.seg_id, s.line_start, s.line_end, s.byte_start, s.byte_end, s.total_bytes
    )
}

// Only the last rendered window can pay for more headers than the search
// routine reserved. Keep its match when possible; charge the corrected label
// too (recentring may increase the number of digits in its start fields).
fn fit_query_window(
    s: &mut SliceResult,
    req: &QueryRequest,
    art: &ByteArtifact,
    room: usize,
    first: bool,
) -> Option<String> {
    let mut label = query_header(s);
    if label.len() + s.text.len() <= room {
        return Some(label);
    }
    let mut limit = room.checked_sub(label.len())?;
    let occurrence = match req.mode.as_str() {
        "literal" | "linked_literal" if !req.ignore_case => {
            s.text.find(&req.query).map(|i| (i, i + req.query.len()))
        }
        "literal" | "linked_literal" | "regex" => {
            let pattern = if req.mode == "regex" {
                req.query.clone()
            } else {
                regex::escape(&req.query)
            };
            RegexBuilder::new(&pattern)
                .case_insensitive(req.ignore_case)
                .multi_line(true)
                .build()
                .ok()?
                .find(s.text.as_bytes())
                .map(|m| (m.start(), m.end()))
        }
        _ => None,
    };
    let original = s.clone();
    while limit > 0 {
        let (left, text) = if let Some((a, b)) = occurrence {
            if b - a > limit && !first {
                return None;
            }
            let (offset, _, text) = slice_centered_utf8(original.text.as_bytes(), a, b, limit);
            (offset, text)
        } else {
            (0, truncate_utf8_head(&original.text, limit).to_owned())
        };
        if text.is_empty() {
            return None;
        }
        s.byte_start = original.byte_start + left;
        s.byte_end = s.byte_start + text.len();
        s.seg_id = ByteSessionStore::seg_id_for_byte_offset(art, s.byte_start);
        s.line_start = original.line_start + original.text[..left].matches('\n').count() as u32;
        s.line_end = s.line_start + shown_line_delta(&text);
        s.truncated_left = s.byte_start > 0;
        s.truncated_right = s.byte_end < s.total_bytes;
        s.text = text;
        label = query_header(s);
        if label.len() + s.text.len() <= room {
            return Some(label);
        }
        limit = room.checked_sub(label.len())?;
    }
    None
}

#[derive(Debug, Clone)]
pub struct ByteArtifact {
    pub meta: ArtifactMetadata,
    pub segments: Vec<ByteSegmentEntry>,
    pub compressed_blocks: Vec<Vec<u8>>,
    pub block_raw_lens: Vec<u32>,
    pub mgbf: Option<MultiGranByteFilter>,
    pub compressed_file_bytes: usize,
}

fn compact_mgbf_config() -> MultiGranByteFilterConfig {
    MultiGranByteFilterConfig {
        trigram_bits_per_block: 2048,
        trigram_num_hashes: 2,
        enable_block_unigram_bitmap: true,
        enable_corpus_bigram_bitmap: false,
        corpus_trigram_bloom_bytes: 0,
        corpus_trigram_bloom_k: 6,
        bigram_bits_per_block: 0,
        bigram_num_hashes: 2,
        selective_bigram_max_bf: 0,
        enable_high_bf_bigram_bitsets: false,
        selective_trigram_max_bf: 0,
    }
}

/// Split raw UTF-8 text into byte-contiguous segments of ~`TARGET_SEGMENT_BYTES`,
/// preserving exact newline boundaries whenever lines fit, and splitting giant single
/// lines cleanly on UTF-8 boundaries while keeping accurate 1-based line numbers.
fn chunk_utf8_text(text: &str) -> (Vec<(usize, usize, u32, u32)>, u32) {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return (Vec::new(), 0);
    }

    let mut chunks: Vec<(usize, usize, u32, u32)> = Vec::new();
    let mut seg_start = 0usize;
    let mut seg_line_start = 1u32;
    let mut cur_line = 1u32;
    let mut pos = 0usize;

    while pos < bytes.len() {
        let line_start_pos = pos;
        while pos < bytes.len() && bytes[pos] != b'\n' {
            pos += 1;
        }
        if pos < bytes.len() && bytes[pos] == b'\n' {
            pos += 1;
        }
        let line_end_pos = pos;
        let line_len = line_end_pos - line_start_pos;

        if line_len > TARGET_SEGMENT_BYTES {
            // Flush any accumulated lines before splitting the giant line.
            if line_start_pos > seg_start {
                chunks.push((
                    seg_start,
                    line_start_pos,
                    seg_line_start,
                    cur_line.saturating_sub(1).max(seg_line_start),
                ));
            }
            let mut g_pos = line_start_pos;
            while g_pos < line_end_pos {
                let target_end = (g_pos + TARGET_SEGMENT_BYTES).min(line_end_pos);
                let mut split_end = floor_utf8_boundary(bytes, target_end);
                if split_end <= g_pos {
                    split_end = ceil_utf8_boundary(bytes, g_pos + 1).min(line_end_pos);
                }
                chunks.push((g_pos, split_end, cur_line, cur_line));
                g_pos = split_end;
            }
            seg_start = line_end_pos;
            seg_line_start = cur_line + 1;
        } else {
            let new_seg_len = line_end_pos - seg_start;
            if new_seg_len > TARGET_SEGMENT_BYTES && line_start_pos > seg_start {
                chunks.push((
                    seg_start,
                    line_start_pos,
                    seg_line_start,
                    cur_line.saturating_sub(1).max(seg_line_start),
                ));
                seg_start = line_start_pos;
                seg_line_start = cur_line;
            }
        }

        if pos < bytes.len() {
            cur_line += 1;
        }
    }

    if seg_start < bytes.len() {
        chunks.push((seg_start, bytes.len(), seg_line_start, cur_line));
    }

    // Count total logical lines (matching Pi's splitLinesForCounting behavior).
    let mut total_lines = bytes.iter().filter(|&&b| b == b'\n').count() as u32;
    if !bytes.ends_with(b"\n") {
        total_lines += 1;
    }
    (chunks, total_lines)
}

impl ByteArtifact {
    pub fn build(
        artifact_id: u32,
        tool_name: &str,
        source_label: &str,
        text: &str,
        redactions: u32,
    ) -> Result<(Self, Vec<u8>), String> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let (chunk_spans, total_lines) = chunk_utf8_text(text);
        let raw_bytes = text.as_bytes();

        let mut segments: Vec<ByteSegmentEntry> = Vec::with_capacity(chunk_spans.len());
        let mut raw_blocks: Vec<Vec<u8>> = Vec::new();
        let mut cur_block: Vec<u8> = Vec::new();
        let mut cur_block_id = 0u32;

        for (seg_idx, (b_start, b_end, l_start, l_end)) in chunk_spans.into_iter().enumerate() {
            let slice = &raw_bytes[b_start..b_end];
            if !cur_block.is_empty() && cur_block.len() + slice.len() > TARGET_BLOCK_BYTES {
                raw_blocks.push(std::mem::take(&mut cur_block));
                cur_block_id += 1;
            }
            let offset_in_block = cur_block.len() as u32;
            cur_block.extend_from_slice(slice);
            segments.push(ByteSegmentEntry {
                seg_id: seg_idx as u32,
                block_id: cur_block_id,
                offset_in_block,
                len_bytes: slice.len() as u32,
                byte_start: b_start,
                byte_end: b_end,
                line_start: l_start,
                line_end: l_end,
            });
        }
        if !cur_block.is_empty() {
            raw_blocks.push(cur_block);
        }

        let mut compressed_blocks: Vec<Vec<u8>> = Vec::with_capacity(raw_blocks.len());
        let mut block_raw_lens: Vec<u32> = Vec::with_capacity(raw_blocks.len());
        for rb in &raw_blocks {
            block_raw_lens.push(rb.len() as u32);
            let comp = zstd::bulk::compress(rb, 3).map_err(|e| format!("zstd compress: {e}"))?;
            compressed_blocks.push(comp);
        }

        let mgbf = if raw_blocks.len() >= MGBF_MIN_BLOCKS {
            let bids: Vec<u32> = (0..raw_blocks.len() as u32).collect();
            // Index whole contiguous block bytes (not pre-split 12 KB segments) so
            // intra-block trigrams straddling a segment seam are NEVER missed by MGBF!
            let whole_block_texts: Vec<Vec<Vec<u8>>> =
                raw_blocks.iter().map(|rb| vec![rb.clone()]).collect();
            Some(MultiGranByteFilter::build_from_block_texts(
                compact_mgbf_config(),
                &bids,
                &whole_block_texts,
            )?)
        } else {
            None
        };

        let meta = ArtifactMetadata {
            artifact_id,
            tool_name: tool_name.to_string(),
            source_label: source_label.to_string(),
            timestamp_ms: now_ms,
            raw_bytes: raw_bytes.len(),
            total_lines,
            redactions,
        };

        let mut artifact = ByteArtifact {
            meta,
            segments,
            compressed_blocks,
            block_raw_lens,
            mgbf,
            compressed_file_bytes: 0,
        };
        let encoded = artifact.encode_to_bytes()?;
        artifact.compressed_file_bytes = encoded.len();
        Ok((artifact, encoded))
    }

    pub fn encode_to_bytes(&self) -> Result<Vec<u8>, String> {
        let meta_json = serde_json::to_vec(&self.meta).map_err(|e| e.to_string())?;
        let dir_json = serde_json::to_vec(&self.segments).map_err(|e| e.to_string())?;
        let dir_comp = zstd::bulk::compress(&dir_json, 3).map_err(|e| e.to_string())?;
        let mgbf_comp = if let Some(ref f) = self.mgbf {
            let raw = f.to_bytes()?;
            zstd::bulk::compress(&raw, 3).map_err(|e| e.to_string())?
        } else {
            Vec::new()
        };

        let mut out = Vec::with_capacity(
            64 + meta_json.len()
                + dir_comp.len()
                + mgbf_comp.len()
                + self
                    .compressed_blocks
                    .iter()
                    .map(|b| b.len() + 8)
                    .sum::<usize>(),
        );
        out.extend_from_slice(AZB_MAGIC);
        out.extend_from_slice(&AZB_VERSION.to_le_bytes());
        let flags: u16 = if !mgbf_comp.is_empty() { 1 } else { 0 };
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&(meta_json.len() as u32).to_le_bytes());
        out.extend_from_slice(&meta_json);
        out.extend_from_slice(&(dir_json.len() as u32).to_le_bytes());
        out.extend_from_slice(&(dir_comp.len() as u32).to_le_bytes());
        out.extend_from_slice(&dir_comp);
        out.extend_from_slice(&(self.compressed_blocks.len() as u32).to_le_bytes());
        for (raw_len, blk) in self
            .block_raw_lens
            .iter()
            .zip(self.compressed_blocks.iter())
        {
            out.extend_from_slice(&raw_len.to_le_bytes());
            out.extend_from_slice(&(blk.len() as u32).to_le_bytes());
            out.extend_from_slice(blk);
        }
        out.extend_from_slice(&(mgbf_comp.len() as u32).to_le_bytes());
        if !mgbf_comp.is_empty() {
            let mgbf_raw_len = self
                .mgbf
                .as_ref()
                .map(|f| f.to_bytes().map(|b| b.len() as u32))
                .transpose()?
                .unwrap_or(0);
            out.extend_from_slice(&mgbf_raw_len.to_le_bytes());
            out.extend_from_slice(&mgbf_comp);
        }

        let hash = blake3::hash(&out);
        out.extend_from_slice(hash.as_bytes());
        Ok(out)
    }

    pub fn decode_from_bytes(data: &[u8]) -> Result<Self, String> {
        if data.len() < 44 {
            return Err("azb archive too short".into());
        }
        let body_end = data.len() - 32;
        let expected_hash = blake3::hash(&data[..body_end]);
        if expected_hash.as_bytes() != &data[body_end..] {
            return Err("azb blake3 checksum mismatch".into());
        }
        if &data[0..8] != AZB_MAGIC {
            return Err("invalid azb magic".into());
        }
        let version = u16::from_le_bytes([data[8], data[9]]);
        if version != AZB_VERSION {
            return Err(format!("unsupported azb version: {version}"));
        }
        let _flags = u16::from_le_bytes([data[10], data[11]]);
        let mut pos = 12usize;

        let read_u32 = |p: &mut usize| -> Result<u32, String> {
            if *p + 4 > body_end {
                return Err("unexpected eof in azb header".into());
            }
            let v = u32::from_le_bytes([data[*p], data[*p + 1], data[*p + 2], data[*p + 3]]);
            *p += 4;
            Ok(v)
        };

        let meta_len = read_u32(&mut pos)? as usize;
        if pos + meta_len > body_end {
            return Err("truncated azb metadata".into());
        }
        let meta: ArtifactMetadata =
            serde_json::from_slice(&data[pos..pos + meta_len]).map_err(|e| e.to_string())?;
        pos += meta_len;

        let dir_raw_len = read_u32(&mut pos)? as usize;
        let dir_comp_len = read_u32(&mut pos)? as usize;
        if pos + dir_comp_len > body_end {
            return Err("truncated azb segment directory".into());
        }
        let dir_raw = zstd::bulk::decompress(&data[pos..pos + dir_comp_len], dir_raw_len.max(64))
            .map_err(|e| e.to_string())?;
        pos += dir_comp_len;
        let segments: Vec<ByteSegmentEntry> =
            serde_json::from_slice(&dir_raw).map_err(|e| e.to_string())?;

        let num_blocks = read_u32(&mut pos)? as usize;
        let mut block_raw_lens = Vec::with_capacity(num_blocks);
        let mut compressed_blocks = Vec::with_capacity(num_blocks);
        for _ in 0..num_blocks {
            let raw_len = read_u32(&mut pos)?;
            let comp_len = read_u32(&mut pos)? as usize;
            if pos + comp_len > body_end {
                return Err("truncated azb compressed block".into());
            }
            block_raw_lens.push(raw_len);
            compressed_blocks.push(data[pos..pos + comp_len].to_vec());
            pos += comp_len;
        }

        let mgbf_comp_len = read_u32(&mut pos)? as usize;
        let mgbf = if mgbf_comp_len > 0 {
            let mgbf_raw_len = read_u32(&mut pos)? as usize;
            if pos + mgbf_comp_len > body_end {
                return Err("truncated azb mgbf".into());
            }
            let mgbf_raw =
                zstd::bulk::decompress(&data[pos..pos + mgbf_comp_len], mgbf_raw_len.max(64))
                    .map_err(|e| e.to_string())?;
            Some(MultiGranByteFilter::from_bytes(&mgbf_raw)?)
        } else {
            None
        };

        Ok(ByteArtifact {
            meta,
            segments,
            compressed_blocks,
            block_raw_lens,
            mgbf,
            compressed_file_bytes: data.len(),
        })
    }

    pub fn decode_block(&self, block_id: u32) -> Result<Vec<u8>, String> {
        let bi = block_id as usize;
        if bi >= self.compressed_blocks.len() {
            return Err(format!("block_id {block_id} out of range"));
        }
        let raw_cap = (self.block_raw_lens[bi] as usize).max(64);
        zstd::bulk::decompress(&self.compressed_blocks[bi], raw_cap)
            .map_err(|e| format!("zstd decompress block {block_id}: {e}"))
    }

    pub fn reconstruct_segment(&self, seg_id: u32) -> Result<String, String> {
        let seg = self
            .segments
            .get(seg_id as usize)
            .ok_or_else(|| format!("seg_id {seg_id} out of range"))?;
        let block = self.decode_block(seg.block_id)?;
        let st = seg.offset_in_block as usize;
        let en = st + seg.len_bytes as usize;
        if en > block.len() {
            return Err("segment bounds exceed block".into());
        }
        Ok(String::from_utf8_lossy(&block[st..en]).into_owned())
    }

    pub fn reconstruct_all_segments(&self) -> Result<Vec<String>, String> {
        let mut out = vec![String::new(); self.segments.len()];
        let mut by_block: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
        for (i, seg) in self.segments.iter().enumerate() {
            by_block.entry(seg.block_id).or_default().push(i);
        }
        for (bid, seg_indices) in by_block {
            let block = self.decode_block(bid)?;
            for idx in seg_indices {
                let seg = &self.segments[idx];
                let st = seg.offset_in_block as usize;
                let en = st + seg.len_bytes as usize;
                out[idx] = String::from_utf8_lossy(&block[st..en]).into_owned();
            }
        }
        Ok(out)
    }

    /// Decode ONLY blocks overlapping `[byte_start, byte_end)` and return a UTF-8-safe
    /// verbatim slice strictly within `budget_bytes`.
    pub fn slice_by_bytes(
        &self,
        byte_start: usize,
        byte_end: usize,
        budget_bytes: usize,
    ) -> Result<SliceResult, String> {
        let total = self.meta.raw_bytes;
        if total == 0 || budget_bytes == 0 {
            return Ok(SliceResult {
                artifact_id: self.meta.artifact_id,
                seg_id: 0,
                byte_start: 0,
                byte_end: 0,
                line_start: 0,
                line_end: 0,
                total_bytes: total,
                truncated_left: false,
                truncated_right: false,
                text: String::new(),
            });
        }
        let req_start = byte_start.min(total);
        let req_end = byte_end
            .max(req_start)
            .min(total)
            .min(req_start.saturating_add(budget_bytes));

        let mut buf = Vec::with_capacity(req_end - req_start);
        let mut block_cache: HashMap<u32, Vec<u8>> = HashMap::new();

        for seg in &self.segments {
            if seg.byte_end <= req_start {
                continue;
            }
            if seg.byte_start >= req_end {
                break;
            }
            let blk = match block_cache.entry(seg.block_id) {
                std::collections::hash_map::Entry::Occupied(o) => o.into_mut(),
                std::collections::hash_map::Entry::Vacant(v) => {
                    v.insert(self.decode_block(seg.block_id)?)
                }
            };
            let overlap_s = req_start.max(seg.byte_start) - seg.byte_start;
            let overlap_e = req_end.min(seg.byte_end) - seg.byte_start;
            let base = seg.offset_in_block as usize;
            buf.extend_from_slice(&blk[base + overlap_s..base + overlap_e]);
        }

        // Trim both leading continuation bytes AND truncated trailing multi-byte UTF-8 sequences!
        let (trim_s, trim_e) = trim_valid_utf8_edges(&buf, budget_bytes);
        let clean = &buf[trim_s..trim_e];
        let actual_start = req_start + trim_s;
        let actual_end = actual_start + clean.len();
        let text = std::str::from_utf8(clean)
            .map(|s| s.to_string())
            .unwrap_or_else(|_| String::from_utf8_lossy(clean).into_owned());
        let first_seg_id = ByteSessionStore::seg_id_for_byte_offset(self, actual_start);
        let line_start = self.segments.get(first_seg_id as usize).map_or(1, |seg| {
            let base = seg.offset_in_block as usize;
            let skipped = actual_start.saturating_sub(seg.byte_start);
            let before = block_cache
                .get(&seg.block_id)
                .and_then(|b| b.get(base..base + skipped))
                .unwrap_or_default();
            seg.line_start + before.iter().filter(|&&b| b == b'\n').count() as u32
        });
        let line_end = line_start + shown_line_delta(&text);
        Ok(SliceResult {
            artifact_id: self.meta.artifact_id,
            seg_id: first_seg_id,
            byte_start: actual_start,
            byte_end: actual_end,
            line_start,
            line_end,
            total_bytes: total,
            truncated_left: actual_start > 0,
            truncated_right: actual_end < total,
            text,
        })
    }

    /// Decode ONLY blocks overlapping 1-indexed `[line_start..=line_end]` and return
    /// exact raw lines clamped to `budget_bytes`.
    pub fn slice_by_lines(
        &self,
        line_start: u32,
        line_end: u32,
        budget_bytes: usize,
    ) -> Result<SliceResult, String> {
        let total = self.meta.raw_bytes;
        if total == 0 || budget_bytes == 0 || self.segments.is_empty() {
            return self.slice_by_bytes(0, 0, budget_bytes);
        }
        let target_start = line_start.max(1);
        let target_end = line_end.max(target_start).min(self.meta.total_lines.max(1));

        let mut matched_segs: Vec<&ByteSegmentEntry> = self
            .segments
            .iter()
            .filter(|s| s.line_end >= target_start && s.line_start <= target_end)
            .collect();
        if matched_segs.is_empty() {
            return Ok(SliceResult {
                artifact_id: self.meta.artifact_id,
                seg_id: 0,
                byte_start: 0,
                byte_end: 0,
                line_start: target_start,
                line_end: target_start,
                total_bytes: total,
                truncated_left: false,
                truncated_right: false,
                text: String::new(),
            });
        }

        // Handle explicit single-line slice of a multi-segment giant line verbatim.
        if target_start == target_end
            && matched_segs[0].line_start == matched_segs[0].line_end
            && matched_segs[0].line_start == target_start
            && matched_segs.len() > 1
            && matched_segs[1].line_start == target_start
        {
            let bs = matched_segs[0].byte_start;
            return self.slice_by_bytes(bs, bs + budget_bytes, budget_bytes);
        }

        let mut block_cache: HashMap<u32, Vec<u8>> = HashMap::new();
        let mut combined = Vec::new();
        let base_byte = matched_segs[0].byte_start;
        let first_seg_id = matched_segs[0].seg_id;
        let base_line = matched_segs[0].line_start;

        // Avoid decoding unbounded megabytes when target_end is huge:
        // allow up to 8x budget (min 256 KB) when slicing multi-line ranges so a handful of
        // giant ~3.5 KB continuation lines cannot starve subsequent lines after per-line capping.
        let decode_cap = if target_end > target_start {
            budget_bytes.saturating_mul(8).max(256 * 1024)
        } else {
            budget_bytes.saturating_add(TARGET_SEGMENT_BYTES)
        };
        let mut accumulated_past_start = 0usize;
        let mut hit_decode_cap = false;
        for seg in matched_segs.drain(..) {
            let blk = match block_cache.entry(seg.block_id) {
                std::collections::hash_map::Entry::Occupied(o) => o.into_mut(),
                std::collections::hash_map::Entry::Vacant(v) => {
                    v.insert(self.decode_block(seg.block_id)?)
                }
            };
            let st = seg.offset_in_block as usize;
            let en = st + seg.len_bytes as usize;
            combined.extend_from_slice(&blk[st..en]);
            if seg.line_end >= target_start {
                accumulated_past_start += seg.len_bytes as usize;
            }
            if seg.line_end >= target_end {
                break;
            }
            if accumulated_past_start >= decode_cap {
                hit_decode_cap = true;
                break;
            }
        }

        // Walk lines inside `combined` starting from `base_line`.
        // On multi-line slice requests (`target_end > target_start`), cap individual giant lines
        // (> 512 B, dynamically bounded below `soft_cap` so the omission tag is never mid-tag chopped)
        // so 2 bloated lines cannot eat the entire 8 KB slice budget and silently starve the range.
        // Explicit single-line slices (`target_start == target_end`) remain 100% verbatim.
        const MAX_MULTILINE_SLICE_LINE_BYTES: usize = 512;
        let is_multiline_req = target_end > target_start;
        let cont_note_reserve = if is_multiline_req && budget_bytes >= 256 { 96 } else { 0 };
        let soft_cap = budget_bytes.saturating_sub(cont_note_reserve);
        let dynamic_line_cap = MAX_MULTILINE_SLICE_LINE_BYTES.min(soft_cap.saturating_sub(96));

        let mut cur_line = base_line;
        let mut pos = 0usize;
        let mut out_start = None;
        let mut out_end = 0usize;
        let mut actual_line_end = target_start;
        let mut out_text = String::new();
        let mut hit_budget = false;

        while pos < combined.len() && cur_line <= target_end {
            let ls = pos;
            while pos < combined.len() && combined[pos] != b'\n' {
                pos += 1;
            }
            if pos < combined.len() && combined[pos] == b'\n' {
                pos += 1;
            }
            let le = pos;
            if cur_line >= target_start {
                if out_start.is_none() {
                    out_start = Some(ls);
                }
                let raw_line = String::from_utf8_lossy(&combined[ls..le]);
                let has_nl = raw_line.ends_with('\n');
                let body = raw_line.trim_end_matches(&['\r', '\n'][..]);
                let use_capped_tag =
                    is_multiline_req && dynamic_line_cap >= 64 && body.len() > dynamic_line_cap;
                let piece: std::borrow::Cow<'_, str> = if use_capped_tag {
                    let head = truncate_utf8_head(body, dynamic_line_cap);
                    let omitted = body.len().saturating_sub(head.len());
                    let nl = if has_nl { "\n" } else { "" };
                    std::borrow::Cow::Owned(format!(
                        "{head} ... [+{omitted} B omitted on L{cur_line}; slice L{cur_line}-L{cur_line} for full line]{nl}"
                    ))
                } else {
                    raw_line
                };

                // Only reserve continuation-note space if the remaining raw range won't fit inside `budget_bytes`.
                let rest_fits_verbatim = !hit_decode_cap
                    && out_text.len() + piece.len() + combined.len().saturating_sub(le) <= budget_bytes;
                let line_cap = if cur_line == target_end || rest_fits_verbatim {
                    budget_bytes
                } else {
                    soft_cap
                };
                if out_text.len() + piece.len() > line_cap {
                    if out_text.is_empty() {
                        // First line alone exceeds cap: clip raw bytes cleanly (never chop mid-tag).
                        let raw_body = String::from_utf8_lossy(&combined[ls..le]);
                        let clipped = truncate_utf8_head(&raw_body, budget_bytes);
                        out_text.push_str(clipped);
                        out_end = floor_utf8_boundary(&combined, (ls + clipped.len()).min(le));
                        actual_line_end = cur_line;
                    }
                    hit_budget = true;
                    break;
                }
                out_text.push_str(&piece);
                out_end = le;
                actual_line_end = cur_line;
            }
            cur_line += 1;
        }

        if (hit_budget || hit_decode_cap) && actual_line_end < target_end && cont_note_reserve > 0 {
            let next_line = actual_line_end.saturating_add(1);
            let sep = if out_text.ends_with('\n') || out_text.is_empty() {
                ""
            } else {
                "\n"
            };
            let note = format!(
                "{sep}[... budget reached at L{actual_line_end}/{target_end}; slice L{next_line}-L{target_end} to continue]"
            );
            if out_text.len() + note.len() <= budget_bytes {
                out_text.push_str(&note);
            }
        }

        let s_idx = out_start.unwrap_or(0);
        let e_idx = out_end.max(s_idx);
        let abs_s = base_byte + s_idx;
        let abs_e = base_byte + e_idx;
        Ok(SliceResult {
            artifact_id: self.meta.artifact_id,
            seg_id: first_seg_id,
            byte_start: abs_s,
            byte_end: abs_e,
            line_start: target_start,
            line_end: actual_line_end,
            total_bytes: total,
            truncated_left: abs_s > 0,
            truncated_right: abs_e < total,
            text: out_text,
        })
    }

    fn candidate_blocks_for_literal(&self, query: &[u8], ignore_case: bool) -> (Vec<u32>, usize) {
        let total_blocks = self.compressed_blocks.len();
        if ignore_case || query.is_empty() {
            return ((0..total_blocks as u32).collect(), 0);
        }
        if let Some(ref f) = self.mgbf {
            match f.filter_slots(query, None) {
                ByteFilterResult::ZeroReject { .. } => return (Vec::new(), total_blocks),
                ByteFilterResult::Candidates { slots, .. } => {
                    let pruned = total_blocks.saturating_sub(slots.len());
                    return (slots, pruned);
                }
                ByteFilterResult::PassAll => {}
            }
        }
        ((0..total_blocks as u32).collect(), 0)
    }

    fn block_segments(&self, block_id: u32) -> Vec<&ByteSegmentEntry> {
        self.segments
            .iter()
            .filter(|s| s.block_id == block_id)
            .collect()
    }

    fn line_for_offset_in_block(
        segs_in_block: &[&ByteSegmentEntry],
        block_bytes: &[u8],
        local_offset: usize,
    ) -> (u32, u32) {
        for seg in segs_in_block {
            let st = seg.offset_in_block as usize;
            let en = st + seg.len_bytes as usize;
            if local_offset >= st && local_offset < en {
                let rel = &block_bytes[st..local_offset.min(en)];
                let nl = rel.iter().filter(|&&b| b == b'\n').count() as u32;
                let line = (seg.line_start + nl).min(seg.line_end);
                return (seg.seg_id, line);
            }
        }
        segs_in_block
            .last()
            .map(|s| (s.seg_id, s.line_end))
            .unwrap_or((0, 1))
    }

    /// Exact literal substring search (MGBF-prefiltered when case-sensitive and multi-block),
    /// returning match-centered UTF-8 slices strictly within `budget_bytes`.
    pub fn search_literal_centered(
        &self,
        query: &str,
        ignore_case: bool,
        window_bytes: usize,
        budget_bytes: usize,
    ) -> Result<(Vec<SliceResult>, usize, usize), String> {
        if query.is_empty() || budget_bytes == 0 || self.segments.is_empty() {
            return Ok((Vec::new(), 0, 0));
        }

        if ignore_case {
            let escaped = regex::escape(query);
            return self.search_regex_centered(&escaped, true, window_bytes, budget_bytes);
        }

        let qbytes = query.as_bytes();
        let (cand_blocks, blocks_pruned) = self.candidate_blocks_for_literal(qbytes, false);
        let finder = memmem::Finder::new(qbytes);

        let mut results = Vec::new();
        let mut rem_bytes = budget_bytes;
        let mut decoded_cache: HashMap<u32, Vec<u8>> = HashMap::new();

        for bid in cand_blocks {
            if rem_bytes == 0 {
                break;
            }
            let block = match decoded_cache.entry(bid) {
                std::collections::hash_map::Entry::Occupied(o) => o.into_mut(),
                std::collections::hash_map::Entry::Vacant(v) => v.insert(self.decode_block(bid)?),
            };
            let segs = self.block_segments(bid);
            if segs.is_empty() {
                continue;
            }
            let block_base_byte = segs[0].byte_start;

            let mut scan_pos = 0usize;
            while scan_pos < block.len() && rem_bytes > 0 {
                let Some(rel_idx) = finder.find(&block[scan_pos..]) else {
                    break;
                };
                let m_start = scan_pos + rel_idx;
                let m_end = m_start + qbytes.len();
                let win = window_bytes.min(rem_bytes);
                let (s, e, text) = slice_centered_utf8(block, m_start, m_end, win);
                if text.is_empty() {
                    break;
                }
                let (seg_id, l_start) = Self::line_for_offset_in_block(&segs, block, s);
                let (_, l_end) = Self::line_for_offset_in_block(&segs, block, e.saturating_sub(1));
                let abs_s = block_base_byte + s;
                let abs_e = block_base_byte + e;
                rem_bytes = rem_bytes.saturating_sub(text.len());
                results.push(SliceResult {
                    artifact_id: self.meta.artifact_id,
                    seg_id,
                    byte_start: abs_s,
                    byte_end: abs_e,
                    line_start: l_start,
                    line_end: l_end.max(l_start),
                    total_bytes: self.meta.raw_bytes,
                    truncated_left: abs_s > 0,
                    truncated_right: abs_e < self.meta.raw_bytes,
                    text,
                });
                scan_pos = e.max(m_end);
            }
        }

        // Cross-block seam check: sound for both giant single lines and multi-line queries.
        // Loops over ALL occurrences in seam so an earlier hit inside b_left never hides a seam hit,
        // and reuses decoded_cache so no block is decoded twice.
        if rem_bytes > 0 && self.compressed_blocks.len() > 1 && qbytes.len() > 1 {
            let need_multiline_seam = qbytes.contains(&b'\n');
            let seam_half = qbytes.len().saturating_sub(1).max(window_bytes / 2);
            for bid in 0..(self.compressed_blocks.len() as u32 - 1) {
                if rem_bytes == 0 {
                    break;
                }
                let left_segs = self.block_segments(bid);
                let right_segs = self.block_segments(bid + 1);
                if left_segs.is_empty() || right_segs.is_empty() {
                    continue;
                }
                let left_last = left_segs.last().unwrap();
                let right_first = right_segs[0];
                // For single-line queries, a match can only straddle two blocks when they share a line.
                if !need_multiline_seam && left_last.line_end != right_first.line_start {
                    continue;
                }
                if !decoded_cache.contains_key(&bid) {
                    decoded_cache.insert(bid, self.decode_block(bid)?);
                }
                if !decoded_cache.contains_key(&(bid + 1)) {
                    decoded_cache.insert(bid + 1, self.decode_block(bid + 1)?);
                }
                let b_left = &decoded_cache[&bid];
                let b_right = &decoded_cache[&(bid + 1)];
                let l_take_start = floor_utf8_boundary(
                    b_left,
                    b_left.len().saturating_sub(seam_half + qbytes.len()),
                );
                let r_take_end =
                    floor_utf8_boundary(b_right, (seam_half + qbytes.len()).min(b_right.len()));
                let split_at = b_left.len() - l_take_start;
                let mut seam = Vec::with_capacity(split_at + r_take_end);
                seam.extend_from_slice(&b_left[l_take_start..]);
                seam.extend_from_slice(&b_right[..r_take_end]);

                let mut seam_pos = 0usize;
                while seam_pos < split_at && rem_bytes > 0 {
                    let Some(rel) = finder.find(&seam[seam_pos..]) else {
                        break;
                    };
                    let m_start = seam_pos + rel;
                    let m_end = m_start + qbytes.len();
                    if m_start < split_at && m_end > split_at {
                        let win = window_bytes.min(rem_bytes);
                        let (s, e, text) = slice_centered_utf8(&seam, m_start, m_end, win);
                        if !text.is_empty() {
                            let seam_abs_base = left_segs[0].byte_start + l_take_start;
                            let abs_s = seam_abs_base + s;
                            let abs_e = seam_abs_base + e;
                            let (seg_id, line_start) = Self::line_for_offset_in_block(
                                &left_segs,
                                b_left,
                                l_take_start + s,
                            );
                            rem_bytes = rem_bytes.saturating_sub(text.len());
                            results.push(SliceResult {
                                artifact_id: self.meta.artifact_id,
                                seg_id,
                                byte_start: abs_s,
                                byte_end: abs_e,
                                line_start,
                                line_end: line_start + shown_line_delta(&text),
                                total_bytes: self.meta.raw_bytes,
                                truncated_left: abs_s > 0,
                                truncated_right: abs_e < self.meta.raw_bytes,
                                text,
                            });
                        }
                        seam_pos = e.max(m_end);
                    } else {
                        seam_pos = m_start + 1;
                    }
                }
            }
        }

        let blocks_decoded = decoded_cache.len();
        Ok((results, blocks_pruned, blocks_decoded))
    }

    /// Regex search over compressed blocks returning match-centered UTF-8 slices within `budget_bytes`,
    /// including cross-block seam matches across 64 KB block boundaries.
    pub fn search_regex_centered(
        &self,
        pattern: &str,
        ignore_case: bool,
        window_bytes: usize,
        budget_bytes: usize,
    ) -> Result<(Vec<SliceResult>, usize, usize), String> {
        if pattern.is_empty() || budget_bytes == 0 || self.segments.is_empty() {
            return Ok((Vec::new(), 0, 0));
        }
        let re = RegexBuilder::new(pattern)
            .case_insensitive(ignore_case)
            .multi_line(true)
            .build()
            .map_err(|e| format!("invalid regex: {e}"))?;

        let mut results = Vec::new();
        let mut rem_bytes = budget_bytes;
        let mut decoded_cache: HashMap<u32, Vec<u8>> = HashMap::new();

        for bid in 0..self.compressed_blocks.len() as u32 {
            if rem_bytes == 0 {
                break;
            }
            let block = match decoded_cache.entry(bid) {
                std::collections::hash_map::Entry::Occupied(o) => o.into_mut(),
                std::collections::hash_map::Entry::Vacant(v) => v.insert(self.decode_block(bid)?),
            };
            let segs = self.block_segments(bid);
            if segs.is_empty() {
                continue;
            }
            let block_base_byte = segs[0].byte_start;

            let mut scan_pos = 0usize;
            while scan_pos < block.len() && rem_bytes > 0 {
                let Some(m) = re.find_at(block, scan_pos) else {
                    break;
                };
                if m.start() == m.end() {
                    scan_pos = ceil_utf8_boundary(block, m.end() + 1);
                    continue;
                }
                let win = window_bytes.min(rem_bytes);
                let (s, e, text) = slice_centered_utf8(block, m.start(), m.end(), win);
                if text.is_empty() {
                    break;
                }
                let (seg_id, l_start) = Self::line_for_offset_in_block(&segs, block, s);
                let (_, l_end) = Self::line_for_offset_in_block(&segs, block, e.saturating_sub(1));
                let abs_s = block_base_byte + s;
                let abs_e = block_base_byte + e;
                rem_bytes = rem_bytes.saturating_sub(text.len());
                results.push(SliceResult {
                    artifact_id: self.meta.artifact_id,
                    seg_id,
                    byte_start: abs_s,
                    byte_end: abs_e,
                    line_start: l_start,
                    line_end: l_end.max(l_start),
                    total_bytes: self.meta.raw_bytes,
                    truncated_left: abs_s > 0,
                    truncated_right: abs_e < self.meta.raw_bytes,
                    text,
                });
                scan_pos = e.max(m.end());
            }
        }

        // Cross-block seam check for regex / case-insensitive literal matches straddling 64 KB edges.
        if rem_bytes > 0 && self.compressed_blocks.len() > 1 {
            let seam_half = 512usize.max(window_bytes / 2);
            for bid in 0..(self.compressed_blocks.len() as u32 - 1) {
                if rem_bytes == 0 {
                    break;
                }
                let left_segs = self.block_segments(bid);
                let right_segs = self.block_segments(bid + 1);
                if left_segs.is_empty() || right_segs.is_empty() {
                    continue;
                }
                if !decoded_cache.contains_key(&bid) {
                    decoded_cache.insert(bid, self.decode_block(bid)?);
                }
                if !decoded_cache.contains_key(&(bid + 1)) {
                    decoded_cache.insert(bid + 1, self.decode_block(bid + 1)?);
                }
                let b_left = &decoded_cache[&bid];
                let b_right = &decoded_cache[&(bid + 1)];
                let l_take_start = floor_utf8_boundary(b_left, b_left.len().saturating_sub(seam_half));
                let r_take_end = floor_utf8_boundary(b_right, seam_half.min(b_right.len()));
                let split_at = b_left.len() - l_take_start;
                let mut seam = Vec::with_capacity(split_at + r_take_end);
                seam.extend_from_slice(&b_left[l_take_start..]);
                seam.extend_from_slice(&b_right[..r_take_end]);

                let mut seam_pos = 0usize;
                while seam_pos < split_at && rem_bytes > 0 {
                    let Some(m) = re.find_at(&seam, seam_pos) else {
                        break;
                    };
                    if m.start() == m.end() {
                        seam_pos = ceil_utf8_boundary(&seam, m.end() + 1);
                        continue;
                    }
                    if m.start() < split_at && m.end() > split_at {
                        let win = window_bytes.min(rem_bytes);
                        let (s, e, text) = slice_centered_utf8(&seam, m.start(), m.end(), win);
                        if !text.is_empty() {
                            let seam_abs_base = left_segs[0].byte_start + l_take_start;
                            let abs_s = seam_abs_base + s;
                            let abs_e = seam_abs_base + e;
                            let (seg_id, line_start) = Self::line_for_offset_in_block(
                                &left_segs,
                                b_left,
                                l_take_start + s,
                            );
                            rem_bytes = rem_bytes.saturating_sub(text.len());
                            results.push(SliceResult {
                                artifact_id: self.meta.artifact_id,
                                seg_id,
                                byte_start: abs_s,
                                byte_end: abs_e,
                                line_start,
                                line_end: line_start + shown_line_delta(&text),
                                total_bytes: self.meta.raw_bytes,
                                truncated_left: abs_s > 0,
                                truncated_right: abs_e < self.meta.raw_bytes,
                                text,
                            });
                        }
                        seam_pos = e.max(m.end());
                    } else {
                        seam_pos = ceil_utf8_boundary(&seam, m.start() + 1);
                    }
                }
            }
        }

        let blocks_decoded = decoded_cache.len();
        Ok((results, 0, blocks_decoded))
    }
}

// ============================================================================
// Session Store & Formatting Helpers (Used by agentzip_pi_daemon)
// ============================================================================

#[derive(Debug, Clone, Deserialize)]
pub struct GrepMatchInput {
    pub file: String,
    pub line_number: u32,
    pub text: String,
    #[serde(default)]
    pub is_match: bool,
    #[serde(default)]
    pub submatches: Vec<(usize, usize)>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct IngestRequest {
    pub tool: String,
    pub source: String,
    pub raw_text: String,
    #[serde(default)]
    pub query: String,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default = "default_preview_bytes")]
    pub budget_bytes: usize,
    #[serde(default = "default_grep_win_bytes")]
    pub grep_window_bytes: usize,
    #[serde(default)]
    pub grep_matches: Vec<GrepMatchInput>,
    #[serde(default)]
    pub has_explicit_focus: bool,
    #[serde(default)]
    pub outline_bytes: usize,
}

fn default_mode() -> String {
    "bm25".to_string()
}
fn default_preview_bytes() -> usize {
    DEFAULT_PREVIEW_BYTES
}
fn default_grep_win_bytes() -> usize {
    DEFAULT_GREP_WINDOW_BYTES
}

#[derive(Debug, Clone, Serialize)]
pub struct IngestResponse {
    pub artifact_id: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector: Option<&'static str>,
    pub seg_count: usize,
    pub raw_bytes: usize,
    pub compressed_bytes: usize,
    pub total_lines: u32,
    pub redactions: u32,
    pub preview_text: String,
    pub preview_bytes: usize,
    pub slices: Vec<SliceResult>,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct QueryRequest {
    pub mode: String, // "literal" | "regex" | "bm25" | "slice"
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub artifact_id: Option<u32>,
    #[serde(default)]
    pub byte_start: Option<usize>,
    #[serde(default)]
    pub byte_end: Option<usize>,
    #[serde(default)]
    pub line_start: Option<u32>,
    #[serde(default)]
    pub line_end: Option<u32>,
    #[serde(default = "default_grep_win_bytes")]
    pub window_bytes: usize,
    #[serde(default = "default_query_budget")]
    pub budget_bytes: usize,
    #[serde(default)]
    pub ignore_case: bool,
}

fn default_query_budget() -> usize {
    8 * 1024
}

#[derive(Debug, Clone, Serialize)]
pub struct TestRecord {
    pub name: String,
    pub status: &'static str,
    pub identity: u32,
    pub verdict: u32,
    pub diagnostic: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticQuote {
    pub line: u32,
    pub byte_start: usize,
    pub byte_end: usize,
    pub clipped_left: bool,
    pub clipped_right: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureView {
    Examples,
    Index,
    Auto,
    Counts,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticExample {
    pub count: usize,
    pub verdict_line: u32,
    pub reason_line: u32,
    pub shown: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<DiagnosticQuote>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FailurePage {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub view: Option<&'static str>,
    pub artifact_id: u32,
    pub classified: usize,
    pub unresolved: usize,
    pub distinct: usize,
    pub offset: usize,
    pub next_offset: Option<usize>,
    pub examples: Vec<DiagnosticExample>,
    pub formatted_text: String,
    pub output_bytes: usize,
    pub blocks_decoded: usize,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TestDirectoryStats {
    pub pages: usize,
    pub pages_decoded: usize,
    pub stored_bytes: usize,
    /// Only present for a directory whose labels reference archive bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_reads: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_blocks: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct QueryResponse {
    pub formatted_text: String,
    pub output_bytes: usize,
    pub matches: Vec<SliceResult>,
    /// Only populated by scoped test_record lookups with intact source proof.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test: Option<TestRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test_directory: Option<TestDirectoryStats>,
    pub blocks_pruned: usize,
    pub blocks_decoded: usize,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChunkInfo {
    pub artifact_id: u32,
    pub seg_id: u32,
    pub byte_start: usize,
    pub byte_end: usize,
    pub line_start: u32,
    pub line_end: u32,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionStats {
    pub num_artifacts: usize,
    pub num_segments: usize,
    pub raw_bytes: usize,
    pub compressed_bytes: usize,
    pub compression_ratio: f64,
    pub redactions: u32,
    pub query_count: u64,
    pub archive_dir: String,
}

pub struct ByteSessionStore {
    archive_dir: PathBuf,
    artifacts: Vec<ByteArtifact>,
    test_indexes: BTreeMap<u32, coverage::TestIndex>,
    total_raw_bytes: usize,
    total_compressed_bytes: usize,
    total_redactions: u32,
    query_count: u64,
}

/// Strictly cap `text` + `footer` to `<= budget_bytes` on UTF-8 char boundaries.
fn join_with_strict_budget(body: &str, footer: &str, budget_bytes: usize) -> String {
    if budget_bytes == 0 {
        return String::new();
    }
    if footer.len() >= budget_bytes {
        return truncate_utf8_head(footer, budget_bytes).to_string();
    }
    let sep = if body.is_empty() || footer.is_empty() {
        ""
    } else {
        "\n\n"
    };
    let overhead = sep.len() + footer.len();
    if overhead >= budget_bytes {
        return truncate_utf8_head(footer, budget_bytes).to_string();
    }
    let max_body = budget_bytes - overhead;
    let clipped_body = truncate_utf8_head(body, max_body);
    let mut out = String::with_capacity(clipped_body.len() + overhead);
    out.push_str(clipped_body);
    out.push_str(sep);
    out.push_str(footer);
    debug_assert!(out.len() <= budget_bytes);
    out
}

impl ByteSessionStore {
    pub fn new(archive_dir: impl AsRef<Path>) -> Result<Self, String> {
        let dir = archive_dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir).map_err(|e| format!("create archive dir: {e}"))?;
        Ok(Self {
            archive_dir: dir,
            artifacts: Vec::new(),
            test_indexes: BTreeMap::new(),
            total_raw_bytes: 0,
            total_compressed_bytes: 0,
            total_redactions: 0,
            query_count: 0,
        })
    }

    pub fn stats(&self) -> SessionStats {
        let ratio = if self.total_compressed_bytes > 0 {
            self.total_raw_bytes as f64 / self.total_compressed_bytes as f64
        } else {
            1.0
        };
        SessionStats {
            num_artifacts: self.artifacts.len(),
            num_segments: self.artifacts.iter().map(|a| a.segments.len()).sum(),
            raw_bytes: self.total_raw_bytes,
            compressed_bytes: self.total_compressed_bytes,
            compression_ratio: (ratio * 100.0).round() / 100.0,
            redactions: self.total_redactions,
            query_count: self.query_count,
            archive_dir: self.archive_dir.to_string_lossy().into_owned(),
        }
    }

    pub fn ingest_and_select(&mut self, mut req: IngestRequest) -> Result<IngestResponse, String> {
        let t0 = Instant::now();
        let artifact_id = (self.artifacts.len() + 1) as u32;

        // Tool-aware sanitization before archival and preview:
        // For `grep`, sanitize EVERY match line against its actual file path (and search source)
        // so `--hidden` hits inside `.env`, `auth.json`, or `*.pem` are never archived/previewed unredacted!
        let (clean_text, redactions) = match req.tool.as_str() {
            "bash" => {
                let s = sanitize_bash_output(&req.raw_text);
                (s.text, s.redactions)
            }
            "grep" if !req.grep_matches.is_empty() => {
                let mut total_red = 0u32;
                let mut rebuilt_lines = Vec::with_capacity(req.grep_matches.len());
                let src_sensitive = crate::sanitize::is_sensitive_path(&req.source);
                for m in &mut req.grep_matches {
                    let s = if src_sensitive {
                        crate::sanitize::redact_secrets(&m.text)
                    } else {
                        sanitize_source_text(&m.file, &m.text)
                    };
                    if s.redactions > 0 {
                        total_red += s.redactions;
                        m.text = s.text;
                        // Redaction shifted lengths; clear stale byte submatches so slicing falls back cleanly.
                        m.submatches.clear();
                    }
                    let line = if m.is_match {
                        format!("{}:{}: {}", m.file, m.line_number, m.text)
                    } else {
                        format!("{}-{}- {}", m.file, m.line_number, m.text)
                    };
                    rebuilt_lines.push(line);
                }
                (rebuilt_lines.join("\n"), total_red)
            }
            _ => {
                let s = sanitize_source_text(&req.source, &req.raw_text);
                (s.text, s.redactions)
            }
        };

        let (artifact, encoded) = ByteArtifact::build(
            artifact_id,
            &req.tool,
            &req.source,
            &clean_text,
            redactions,
        )?;
        let file_path = self.archive_dir.join(format!("art_{artifact_id:04}.azb"));
        fs::write(&file_path, &encoded).map_err(|e| format!("write azb file: {e}"))?;

        let raw_bytes = artifact.meta.raw_bytes;
        let compressed_bytes = artifact.compressed_file_bytes;
        let total_lines = artifact.meta.total_lines;
        let seg_count = artifact.segments.len();

        let footer = format!(
            "[Archived full {} output: artifact_id={}, {} lines, {} bytes ({} bytes compressed). Use archive_query(artifact_id={}, mode='literal'|'regex'|'bm25'|'slice') to inspect more.]",
            req.tool, artifact_id, total_lines, raw_bytes, compressed_bytes, artifact_id
        );

        let (preview_text, slices) = match req.mode.as_str() {
            "archive_only" => (String::new(), Vec::new()),
            "naive" => self.build_naive_preview(&artifact, &clean_text, &req, &footer),
            _ => {
                if req.tool == "grep" && !req.grep_matches.is_empty() {
                    self.build_grep_centered_preview(&artifact, &req, &footer)
                } else {
                    self.build_bm25_preview(&artifact, &req, &footer, &clean_text)?
                }
            }
        };

        self.total_raw_bytes += raw_bytes;
        self.total_compressed_bytes += compressed_bytes;
        self.total_redactions += redactions;
        self.artifacts.push(artifact);

        let preview_bytes = preview_text.len();
        Ok(IngestResponse {
            artifact_id,
            selector: match (req.tool.as_str(), req.mode.as_str()) {
                ("bash", "evidence_guarded") => Some("evidence_guarded"),
                ("bash", "evidence_linked") => Some("evidence_linked"),
                ("bash", "evidence_ids") => Some("evidence_ids"),
                _ => None,
            },
            seg_count,
            raw_bytes,
            compressed_bytes,
            total_lines,
            redactions,
            preview_text,
            preview_bytes,
            slices,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        })
    }

    fn build_naive_preview(
        &self,
        artifact: &ByteArtifact,
        clean_text: &str,
        req: &IngestRequest,
        footer: &str,
    ) -> (String, Vec<SliceResult>) {
        let budget = req.budget_bytes.min(artifact.meta.raw_bytes.max(512));
        let reserve = footer.len() + 2;
        let body_budget = budget.saturating_sub(reserve);

        // Calibrated control on `grep`: apply stock Pi's 500-char per-line cap and 100-match cap
        // before head budget so `az_naive` matches stock Pi's naive truncation behavior.
        let owned_body: String;
        let body: &str = if req.tool == "grep" && !req.grep_matches.is_empty() {
            let mut lines = Vec::new();
            let mut used = 0usize;
            let mut match_emitted = 0usize;
            for m in &req.grep_matches {
                if m.is_match && match_emitted >= 100 {
                    break;
                }
                let clean_line = m.text.trim_end_matches(&['\r', '\n'][..]);
                let trunc_line = if clean_line.chars().count() > 500 {
                    let head: String = clean_line.chars().take(500).collect();
                    format!("{head}... [truncated]")
                } else {
                    clean_line.to_string()
                };
                let entry = if m.is_match {
                    format!("{}:{}: {trunc_line}", m.file, m.line_number)
                } else {
                    format!("{}-{}- {trunc_line}", m.file, m.line_number)
                };
                let add_len = entry.len() + if lines.is_empty() { 0 } else { 1 };
                if used + add_len > body_budget {
                    break;
                }
                if m.is_match {
                    match_emitted += 1;
                }
                used += add_len;
                lines.push(entry);
            }
            owned_body = lines.join("\n");
            &owned_body
        } else if req.tool == "bash" {
            truncate_utf8_tail(clean_text, body_budget)
        } else {
            truncate_utf8_head(clean_text, body_budget)
        };
        let (bs, be) = if req.tool == "bash" {
            (clean_text.len().saturating_sub(body.len()), clean_text.len())
        } else {
            (0, body.len())
        };
        let slice = SliceResult {
            artifact_id: artifact.meta.artifact_id,
            seg_id: 0,
            byte_start: bs,
            byte_end: be,
            line_start: 1,
            line_end: artifact.meta.total_lines.max(1),
            total_bytes: artifact.meta.raw_bytes,
            truncated_left: bs > 0,
            truncated_right: be < artifact.meta.raw_bytes,
            text: body.to_string(),
        };
        let formatted = join_with_strict_budget(body, footer, budget);
        (formatted, vec![slice])
    }

    fn build_grep_centered_preview(
        &self,
        artifact: &ByteArtifact,
        req: &IngestRequest,
        footer: &str,
    ) -> (String, Vec<SliceResult>) {
        // Never expand an archived grep preview beyond raw bytes (e.g. 24 KB budget on 22 KB >100-match grep).
        let budget = req.budget_bytes.min(artifact.meta.raw_bytes.max(512));
        let art_id = artifact.meta.artifact_id;

        // Count hits per file for compact overflow summary.
        let mut per_file_counts: BTreeMap<&str, usize> = BTreeMap::new();
        for m in &req.grep_matches {
            if m.is_match {
                *per_file_counts.entry(m.file.as_str()).or_insert(0) += 1;
            }
        }

        // Group contiguous same-file match+context lines (`-C`) so context lines never detach
        // from their match during BM25 ranking, WITHOUT gluing independent adjacent `is_match`
        // lines into one giant hunk. Keep trailing context lines attached to their match (cap 31)
        // so `-C` never produces orphaned context-only hunks.
        let mut hunks: Vec<Vec<usize>> = Vec::new();
        for (idx, m) in req.grep_matches.iter().enumerate() {
            let attach = hunks
                .last()
                .and_then(|g| {
                    if g.len() >= 31 && m.is_match {
                        return None;
                    }
                    g.last().map(|&prev_idx| {
                        let prev = &req.grep_matches[prev_idx];
                        prev.file == m.file
                            && m.line_number <= prev.line_number.saturating_add(1)
                            && (!prev.is_match || !m.is_match)
                    })
                })
                .unwrap_or(false);
            if attach {
                hunks.last_mut().unwrap().push(idx);
            } else {
                hunks.push(vec![idx]);
            }
        }

        let total_match_count = req.grep_matches.iter().filter(|m| m.is_match).count();
        let any_line_over_500 = req.grep_matches.iter().any(|m| m.text.len() > 500);
        let max_matches_cap: usize = if any_line_over_500 { usize::MAX } else { 100 };

        let selected_hunk_ids: Vec<usize> =
            if (hunks.len() > 25 || total_match_count > 25) && !req.query.trim().is_empty() {
                let hunk_texts: Vec<String> = hunks
                    .iter()
                    .map(|g| {
                        let file = &req.grep_matches[g[0]].file;
                        let joined: String = g
                            .iter()
                            .map(|&i| truncate_utf8_head(&req.grep_matches[i].text, 1024))
                            .collect::<Vec<_>>()
                            .join("\n");
                        format!("{file} {joined}")
                    })
                    .collect();
                let doc_refs: Vec<&str> = hunk_texts.iter().map(|s| s.as_str()).collect();
                let scored = score_segments_bm25_with_options(&req.query, &doc_refs, "grep", true);

                let top_score = scored.first().map(|x| x.1).unwrap_or(0.0);
                let mut pos_hunks: Vec<usize> = Vec::new();
                let mut zero_hunks: Vec<usize> = Vec::new();
                for (h_idx, score) in scored {
                    if score > 0.0 {
                        pos_hunks.push(h_idx);
                    } else {
                        zero_hunks.push(h_idx);
                    }
                }

                // Two-tier per-file diversity helper (up to `per_file_cap` per file first, then remainder).
                let diversify = |cands: &[usize], per_file_cap: usize| -> Vec<usize> {
                    let mut seen_files: HashMap<&str, usize> = HashMap::new();
                    let mut first_tier = Vec::with_capacity(cands.len());
                    let mut rest = Vec::new();
                    for &h_idx in cands {
                        let f = req.grep_matches[hunks[h_idx][0]].file.as_str();
                        let c = seen_files.entry(f).or_insert(0);
                        if *c < per_file_cap {
                            *c += 1;
                            first_tier.push(h_idx);
                        } else {
                            rest.push(h_idx);
                        }
                    }
                    first_tier.extend(rest);
                    first_tier
                };

                // Drop zero-score padding ONLY on sharp, high-confidence lexical locks (<= 10% of hunks
                // and <= 20 hunks scored positive with `top_score >= 4.5`). On broad or zero-signal queries,
                // keep `pos_hunks` followed by diversified `zero_hunks` (capped at `max_matches_cap` = 100)
                // so exact target lines with zero extra query overlap are never amputated.
                let sharp_focus = !pos_hunks.is_empty()
                    && pos_hunks.len() <= 20
                    && pos_hunks.len().saturating_mul(10) <= hunks.len()
                    && top_score >= 4.5;

                if sharp_focus {
                    let mut chosen = diversify(&pos_hunks, 3);
                    if chosen.len() < 5 && !zero_hunks.is_empty() {
                        let fallback = diversify(&zero_hunks, 1);
                        let need = 5 - chosen.len();
                        chosen.extend(fallback.into_iter().take(need));
                    }
                    chosen
                } else {
                    let mut chosen = diversify(&pos_hunks, 3);
                    chosen.extend(diversify(&zero_hunks, 3));
                    chosen
                }
            } else {
                (0..hunks.len()).collect()
            };

        // Reserve space for footer + compact per-file / showing-count summary.
        let mut pairs: Vec<(&str, usize)> = per_file_counts.into_iter().collect();
        pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        let multi_file_list = if pairs.len() > 1 {
            let mut s = String::new();
            for (i, (f, cnt)) in pairs.iter().take(12).enumerate() {
                if i > 0 {
                    s.push_str(", ");
                }
                s.push_str(&format!("{f}({cnt})"));
            }
            if pairs.len() > 12 {
                s.push_str(&format!(", +{} more files", pairs.len() - 12));
            }
            s
        } else {
            String::new()
        };

        // Reserve exact dynamic worst-case summary+footer bytes BEFORE emitting lines so body is
        // never mid-line chopped and `showing X/Y` counts remain 100% consistent with emitted lines.
        let count_digits = Self::usize_decimal_len(total_match_count.max(1));
        let summary_reserve = if !multi_file_list.is_empty() {
            "[Files matched (showing /): ]\n".len() + count_digits * 2 + multi_file_list.len()
        } else {
            "[Showing / matches; use archive_query for more]\n".len() + count_digits * 2
        };
        let summary_reserved = footer.len() + summary_reserve + 256 < budget;
        let footer_reserve = if summary_reserved {
            footer.len() + summary_reserve
        } else {
            footer.len()
        };
        let body_budget = budget.saturating_sub(footer_reserve + 2);

        let mut lines_out = Vec::new();
        let mut slices = Vec::new();
        let mut used = 0usize;
        let mut shown_match_count = 0usize;
        let win = req.grep_window_bytes.max(64);

        // Tier-preserving file grouping at HUNK granularity (preserves `-C` leading/trailing context
        // attached strictly to its own match, never leaking Hunk #4's leading context into flat top-3
        // or leaving orphan leading context past `max_matches_cap`).
        let use_file_grouping = !any_line_over_500 && pairs.len() > 1 && total_match_count > 25;
        let mut flat_indices: Vec<usize> = Vec::new();
        let mut rest_hunks: Vec<usize> = Vec::new();
        if use_file_grouping {
            let mut flat_matches = 0usize;
            for h_idx in selected_hunk_ids {
                let hunk = &hunks[h_idx];
                let h_matches = hunk.iter().filter(|&&i| req.grep_matches[i].is_match).count();
                if flat_matches < 3 {
                    flat_indices.extend(hunk.iter().copied());
                    flat_matches += h_matches;
                } else {
                    rest_hunks.push(h_idx);
                }
            }
            let rest_match_count: usize = rest_hunks
                .iter()
                .map(|&h_idx| {
                    hunks[h_idx]
                        .iter()
                        .filter(|&&i| req.grep_matches[i].is_match)
                        .count()
                })
                .sum();
            if rest_match_count < 12 {
                for h_idx in rest_hunks.drain(..) {
                    flat_indices.extend(hunks[h_idx].iter().copied());
                }
            }
        } else {
            for h_idx in selected_hunk_ids {
                flat_indices.extend(hunks[h_idx].iter().copied());
            }
        }

        let emit_flat_item = |idx: usize,
                              lines_out: &mut Vec<String>,
                              slices: &mut Vec<SliceResult>,
                              used: &mut usize,
                              shown_match_count: &mut usize|
         -> bool {
            let m = &req.grep_matches[idx];
            if m.is_match && *shown_match_count >= max_matches_cap {
                return false;
            }
            let clean_line = m.text.trim_end_matches(&['\r', '\n'][..]);
            let prefix = if m.is_match {
                format!("{}:{}: ", m.file, m.line_number)
            } else {
                format!("{}-{}- ", m.file, m.line_number)
            };
            let rem = body_budget.saturating_sub(*used + if lines_out.is_empty() { 0 } else { 1 });
            if rem <= prefix.len() + 32 {
                return false;
            }
            let sub_mult = m.submatches.len().clamp(1, 4);
            let max_snippet = (rem - prefix.len()).min((win.saturating_mul(sub_mult)).min(2000).max(500));
            let (snippet, b_s, b_e, was_trunc) = slice_merged_submatches_utf8(
                clean_line.as_bytes(),
                &m.submatches,
                win,
                max_snippet,
            );
            let suffix = if was_trunc {
                format!(" [centered bytes={}..{}/{}]", b_s, b_e, clean_line.len())
            } else {
                String::new()
            };
            let entry = if prefix.len() + snippet.len() + suffix.len() <= rem {
                format!("{prefix}{snippet}{suffix}")
            } else {
                let avail = rem.saturating_sub(prefix.len());
                format!("{prefix}{}", truncate_utf8_head(&snippet, avail))
            };
            *used += entry.len() + if lines_out.is_empty() { 0 } else { 1 };
            if m.is_match {
                *shown_match_count += 1;
            }
            lines_out.push(entry);
            slices.push(SliceResult {
                artifact_id: art_id,
                seg_id: 0,
                byte_start: b_s,
                byte_end: b_e,
                line_start: m.line_number,
                line_end: m.line_number,
                total_bytes: clean_line.len(),
                truncated_left: b_s > 0,
                truncated_right: b_e < clean_line.len(),
                text: snippet,
            });
            true
        };

        let mut stopped = false;
        for idx in flat_indices {
            if !emit_flat_item(idx, &mut lines_out, &mut slices, &mut used, &mut shown_match_count) {
                stopped = true;
                break;
            }
        }

        if !stopped && !rest_hunks.is_empty() && shown_match_count < max_matches_cap {
            // Cap remainder at hunk granularity so no orphan leading `-C` context lines leak past `max_matches_cap`.
            let mut file_order: Vec<&str> = Vec::new();
            let mut by_file: HashMap<&str, Vec<usize>> = HashMap::new();
            let mut planned_matches = shown_match_count;
            for h_idx in rest_hunks {
                let hunk = &hunks[h_idx];
                let h_matches = hunk.iter().filter(|&&i| req.grep_matches[i].is_match).count();
                if h_matches > 0 && planned_matches + h_matches > max_matches_cap {
                    continue;
                }
                let f = req.grep_matches[hunk[0]].file.as_str();
                if !by_file.contains_key(f) {
                    file_order.push(f);
                }
                by_file.entry(f).or_default().extend(hunk.iter().copied());
                planned_matches += h_matches;
                if planned_matches >= max_matches_cap {
                    break;
                }
            }
            'outer: for f in file_order {
                let idxs = match by_file.get(f) {
                    Some(v) => v,
                    None => continue,
                };
                if idxs.len() == 1 {
                    if !emit_flat_item(
                        idxs[0],
                        &mut lines_out,
                        &mut slices,
                        &mut used,
                        &mut shown_match_count,
                    ) {
                        break 'outer;
                    }
                    continue;
                }
                let header = format!("# {f}");
                let sep_h = if lines_out.is_empty() { 0 } else { 1 };
                // Require room for header + at least one match line.
                if used + sep_h + header.len() + 48 > body_budget {
                    break 'outer;
                }
                let mut group_lines: Vec<String> = Vec::new();
                let mut group_slices: Vec<SliceResult> = Vec::new();
                let mut group_used = sep_h + header.len();
                let mut group_matches = 0usize;
                for &idx in idxs {
                    let m = &req.grep_matches[idx];
                    if m.is_match && shown_match_count + group_matches >= max_matches_cap {
                        break;
                    }
                    let clean_line = m.text.trim_end_matches(&['\r', '\n'][..]);
                    let prefix = if m.is_match {
                        format!("  {}: ", m.line_number)
                    } else {
                        format!("  {}- ", m.line_number)
                    };
                    let rem = body_budget.saturating_sub(used + group_used + 1);
                    if rem <= prefix.len() + 24 {
                        break;
                    }
                    let sub_mult = m.submatches.len().clamp(1, 4);
                    let max_snippet = (rem - prefix.len()).min((win.saturating_mul(sub_mult)).min(2000).max(500));
                    let (snippet, b_s, b_e, was_trunc) = slice_merged_submatches_utf8(
                        clean_line.as_bytes(),
                        &m.submatches,
                        win,
                        max_snippet,
                    );
                    let suffix = if was_trunc {
                        format!(" [centered bytes={}..{}/{}]", b_s, b_e, clean_line.len())
                    } else {
                        String::new()
                    };
                    let entry = if prefix.len() + snippet.len() + suffix.len() <= rem {
                        format!("{prefix}{snippet}{suffix}")
                    } else {
                        let avail = rem.saturating_sub(prefix.len());
                        format!("{prefix}{}", truncate_utf8_head(&snippet, avail))
                    };
                    group_used += 1 + entry.len();
                    if m.is_match {
                        group_matches += 1;
                    }
                    group_lines.push(entry);
                    group_slices.push(SliceResult {
                        artifact_id: art_id,
                        seg_id: 0,
                        byte_start: b_s,
                        byte_end: b_e,
                        line_start: m.line_number,
                        line_end: m.line_number,
                        total_bytes: clean_line.len(),
                        truncated_left: b_s > 0,
                        truncated_right: b_e < clean_line.len(),
                        text: snippet,
                    });
                }
                // Never commit a `# <file>` group with only orphan context lines (`group_matches == 0`).
                if group_matches == 0 || group_lines.is_empty() {
                    break 'outer;
                }
                used += group_used;
                shown_match_count += group_matches;
                lines_out.push(header);
                lines_out.extend(group_lines);
                slices.extend(group_slices);
                if shown_match_count >= max_matches_cap {
                    break 'outer;
                }
            }
        }

        let summary_str = if !multi_file_list.is_empty() {
            if shown_match_count < total_match_count {
                format!(
                    "[Files matched (showing {shown_match_count}/{total_match_count}): {multi_file_list}]"
                )
            } else {
                format!("[Files matched: {multi_file_list}]")
            }
        } else if shown_match_count < total_match_count {
            format!(
                "[Showing {shown_match_count}/{total_match_count} matches; use archive_query for more]"
            )
        } else {
            String::new()
        };

        let full_footer = if summary_str.is_empty() {
            footer.to_string()
        } else {
            format!("{summary_str}\n{footer}")
        };
        let eff_footer = if summary_reserved && full_footer.len() + 256 < budget {
            full_footer
        } else {
            footer.to_string()
        };

        let body = lines_out.join("\n");
        let formatted = join_with_strict_budget(&body, &eff_footer, budget);
        (formatted, slices)
    }

    fn build_bm25_preview(
        &mut self,
        artifact: &ByteArtifact,
        req: &IngestRequest,
        footer: &str,
        sanitized: &str,
    ) -> Result<(String, Vec<SliceResult>), String> {
        let budget = req.budget_bytes;
        let body_budget = budget.saturating_sub(footer.len() + 2);
        if body_budget == 0 || artifact.segments.is_empty() {
            return Ok((join_with_strict_budget("", footer, budget), Vec::new()));
        }

        if req.tool == "bash" {
            self.build_bash_smart_preview(artifact, req, footer, body_budget, sanitized)
        } else {
            self.build_read_fine_bm25_preview(artifact, req, footer, body_budget)
        }
    }

    /// Collect exact `(start_byte, end_byte_excl_eol)` ranges for each logical line in `text`.
    /// Strips trailing `\r` from each line's end bound so single-line and span-end slices
    /// never end with a dangling bare `\r`, while multi-line spans (`ranges[s].0..ranges[e].1`)
    /// still preserve internal `\r\n` verbatim.
    /// Drops a single trailing empty element after a final `\n` so line count matches Pi's
    /// `splitLinesForCounting`.
    fn collect_line_byte_ranges(text: &str) -> Vec<(usize, usize)> {
        let bytes = text.as_bytes();
        if bytes.is_empty() {
            return Vec::new();
        }
        let mut ranges = Vec::new();
        let mut start = 0usize;
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'\n' {
                let end = if i > start && bytes[i - 1] == b'\r' {
                    i - 1
                } else {
                    i
                };
                ranges.push((start, end));
                i += 1;
                start = i;
            } else {
                i += 1;
            }
        }
        if start < bytes.len() {
            let end = if bytes[bytes.len() - 1] == b'\r' {
                bytes.len() - 1
            } else {
                bytes.len()
            };
            ranges.push((start, end));
        }
        ranges
    }

    #[inline]
    fn line_step_bytes(line_ranges: &[(usize, usize)], total_bytes: usize, idx: usize) -> usize {
        if idx + 1 < line_ranges.len() {
            line_ranges[idx + 1].0.saturating_sub(line_ranges[idx].0)
        } else {
            total_bytes
                .saturating_sub(line_ranges[idx].0)
                .max(line_ranges[idx].1.saturating_sub(line_ranges[idx].0) + 1)
        }
    }

    #[inline]
    fn line_num_for_byte_offset(line_ranges: &[(usize, usize)], byte_offset: usize) -> u32 {
        if line_ranges.is_empty() {
            return 1;
        }
        let idx = line_ranges
            .partition_point(|&(s, _)| s <= byte_offset)
            .saturating_sub(1)
            .min(line_ranges.len() - 1);
        (idx + 1) as u32
    }

    #[inline]
    fn usize_decimal_len(mut n: usize) -> usize {
        let mut d = 1usize;
        while n >= 10 {
            n /= 10;
            d += 1;
        }
        d
    }

    #[inline]
    fn span_header_len(
        artifact_id: u32,
        seg_id: u32,
        l_start: u32,
        l_end: u32,
        bs: usize,
        be: usize,
    ) -> usize {
        // Exact length of: "--- [artifact_id={} seg={} lines={}-{} bytes={}..{}] ---\n"
        45 + Self::usize_decimal_len(artifact_id as usize)
            + Self::usize_decimal_len(seg_id as usize)
            + Self::usize_decimal_len(l_start as usize)
            + Self::usize_decimal_len(l_end as usize)
            + Self::usize_decimal_len(bs)
            + Self::usize_decimal_len(be)
    }

    fn exact_spans_emitted_bytes(
        artifact: &ByteArtifact,
        line_ranges: &[(usize, usize)],
        spans: &[(usize, usize)],
    ) -> usize {
        let mut total = 0usize;
        for (idx, &(s, e)) in spans.iter().enumerate() {
            let bs = line_ranges[s].0;
            let be = line_ranges[e].1;
            let seg_id = Self::seg_id_for_byte_offset(artifact, bs);
            let hdr_len = Self::span_header_len(
                artifact.meta.artifact_id,
                seg_id,
                (s + 1) as u32,
                (e + 1) as u32,
                bs,
                be,
            );
            total += if idx == 0 { 0 } else { 2 } + hdr_len + be.saturating_sub(bs);
        }
        total
    }

    fn seg_id_for_byte_offset(artifact: &ByteArtifact, byte_offset: usize) -> u32 {
        if artifact.segments.is_empty() {
            return 0;
        }
        let idx = artifact
            .segments
            .partition_point(|s| s.byte_end <= byte_offset);
        artifact
            .segments
            .get(idx.min(artifact.segments.len() - 1))
            .map(|s| s.seg_id)
            .unwrap_or(0)
    }

    /// Merge sorted or unsorted inclusive `(start, end)` line-index spans that overlap or touch.
    fn merge_line_spans(mut spans: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
        if spans.is_empty() {
            return spans;
        }
        spans.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
        for (s, e) in spans {
            if let Some(last) = merged.last_mut() {
                if s <= last.1.saturating_add(1) {
                    last.1 = last.1.max(e);
                    continue;
                }
            }
            merged.push((s, e));
        }
        merged
    }

    /// Emit verbatim line-range slices with exact `--- [artifact_id=... seg=... lines=... bytes=...] ---` headers
    /// strictly within `budget_bytes`.
    fn emit_line_spans(
        artifact: &ByteArtifact,
        full_text: &str,
        line_ranges: &[(usize, usize)],
        spans: &[(usize, usize)],
        body_budget: usize,
    ) -> (String, Vec<SliceResult>) {
        let mut parts: Vec<String> = Vec::with_capacity(spans.len());
        let mut slices: Vec<SliceResult> = Vec::with_capacity(spans.len());
        let mut used = 0usize;

        for &(s_idx, e_idx) in spans {
            if s_idx >= line_ranges.len() || e_idx < s_idx {
                continue;
            }
            let e_clamped = e_idx.min(line_ranges.len() - 1);
            let bs = line_ranges[s_idx].0;
            let be = line_ranges[e_clamped].1;
            let raw_slice = &full_text[bs..be];
            let sep_len = if parts.is_empty() { 0 } else { 2 };
            let seg_id = Self::seg_id_for_byte_offset(artifact, bs);
            let l_start = (s_idx + 1) as u32;
            let l_end = (e_clamped + 1) as u32;
            let header = format!(
                "--- [artifact_id={} seg={} lines={}-{} bytes={}..{}] ---\n",
                artifact.meta.artifact_id, seg_id, l_start, l_end, bs, be
            );

            let piece_len = sep_len + header.len() + raw_slice.len();
            if used + piece_len <= body_budget {
                used += piece_len;
                parts.push(format!("{header}{raw_slice}"));
                slices.push(SliceResult {
                    artifact_id: artifact.meta.artifact_id,
                    seg_id,
                    byte_start: bs,
                    byte_end: be,
                    line_start: l_start,
                    line_end: l_end,
                    total_bytes: artifact.meta.raw_bytes,
                    truncated_left: bs > 0,
                    truncated_right: be < artifact.meta.raw_bytes,
                    text: raw_slice.to_string(),
                });
            } else {
                let avail = body_budget.saturating_sub(used + sep_len + header.len());
                if avail < 64 {
                    break;
                }
                let raw_clip = truncate_utf8_head(raw_slice, avail);
                let clipped = raw_clip
                    .rfind('\n')
                    .map(|p| raw_clip[..p].strip_suffix('\r').unwrap_or(&raw_clip[..p]))
                    .filter(|s| s.len() >= avail / 2)
                    .unwrap_or_else(|| raw_clip.strip_suffix('\r').unwrap_or(raw_clip));
                let clip_nl = clipped.as_bytes().iter().filter(|&&b| b == b'\n').count() as u32;
                let clip_l_end = (l_start + clip_nl).min(l_end);
                let clip_be = bs + clipped.len();
                let clip_header = format!(
                    "--- [artifact_id={} seg={} lines={}-{} bytes={}..{}] ---\n",
                    artifact.meta.artifact_id, seg_id, l_start, clip_l_end, bs, clip_be
                );
                if used + sep_len + clip_header.len() + clipped.len() <= body_budget {
                    parts.push(format!("{clip_header}{clipped}"));
                    slices.push(SliceResult {
                        artifact_id: artifact.meta.artifact_id,
                        seg_id,
                        byte_start: bs,
                        byte_end: clip_be,
                        line_start: l_start,
                        line_end: clip_l_end,
                        total_bytes: artifact.meta.raw_bytes,
                        truncated_left: bs > 0,
                        truncated_right: clip_be < artifact.meta.raw_bytes,
                        text: clipped.to_string(),
                    });
                }
                break;
            }
        }

        (parts.join("\n\n"), slices)
    }

    /// Compute compact error clusters across `all_err_lines` (sorted by line_idx) by merging
    /// consecutive error lines within `<= 25` lines AND capping cluster span to `<= 40` lines
    /// so long error storms cannot chain into a single giant cluster. Uses `>= 2.0` threshold
    /// when any medium/high error (including timeouts) exists, else falls back to all `> 0.0` lines.
    /// Find the effective tail end line (exclusive) before CI post-exit cleanup / debug dumps.
    /// The full log always stays 100% lossless in `.azb`; this only prevents post-exit boilerplate
    /// (`Post job cleanup.`, `cat *.log` TRACE dumps, git credential cleanup) from consuming the
    /// 50% preview tail budget when no severe error (`w >= 3.5` or `fatal:`/`OOM`/`Segfault`) or
    /// subsequent non-cleanup build step occurred after the exit marker.
    fn find_bash_semantic_tail_end(
        full_text: &str,
        line_ranges: &[(usize, usize)],
        all_err_lines: &[(usize, f64)],
    ) -> usize {
        let n_lines = line_ranges.len();
        if n_lines <= 2 {
            return n_lines;
        }
        let is_severe_post_err = |li: usize, w: f64| -> bool {
            if w >= 3.5 {
                return true;
            }
            if w >= 3.0 {
                let (s, e) = line_ranges[li];
                let low = full_text[s..e].to_ascii_lowercase();
                return low.contains("fatal:")
                    || low.contains("segmentation fault")
                    || low.contains("out of memory")
                    || low.contains("killed")
                    || low.contains("npm err!");
            }
            false
        };
        // 1. Prefer the last anchored GitHub Actions step-failure exit marker.
        for i in (0..n_lines).rev() {
            let (s, e) = line_ranges[i];
            let body = strip_iso_ts_prefix(&full_text[s..e]);
            if body.starts_with("##[error]Process completed with exit code") {
                if i + 1 < n_lines {
                    let has_post_severe = all_err_lines
                        .iter()
                        .any(|&(li, w)| li > i && is_severe_post_err(li, w));
                    // Abort anchoring if a non-cleanup build/test step starts after the exit marker
                    // (e.g., `continue-on-error` or `if: always()` running another real step),
                    // while allowing post-failure diagnostic dumps (`cat ...log`) and cleanup.
                    let has_post_work_step = ((i + 1)..n_lines).any(|j| {
                        let (js, je) = line_ranges[j];
                        let jb = strip_iso_ts_prefix(&full_text[js..je]);
                        if !jb.starts_with("##[group]Run ") {
                            return false;
                        }
                        let jl = jb.to_ascii_lowercase();
                        !(jl.contains("cat ") && jl.contains(".log")
                            || jl.contains("upload-artifact")
                            || jl.contains("post ")
                            || jl.contains("cleanup"))
                    });
                    if !has_post_severe && !has_post_work_step {
                        return i + 1;
                    }
                }
                break;
            }
        }
        // 2. Fallback: `Post job cleanup.` in the trailing 25% of lines if no >= 3.0 error follows it.
        let search_start = (n_lines * 3) / 4;
        for i in search_start..n_lines {
            let (s, e) = line_ranges[i];
            let body = strip_iso_ts_prefix(&full_text[s..e]);
            if body.starts_with("Post job cleanup.") && i > 0 {
                let has_post_err = all_err_lines.iter().any(|&(li, w)| li >= i && w >= 3.0);
                if !has_post_err {
                    return i;
                }
                break;
            }
        }
        n_lines
    }

    fn build_bash_error_clusters(
        full_text: &str,
        line_ranges: &[(usize, usize)],
        eff_err_lines: &[(usize, f64)],
    ) -> Vec<(usize, usize, f64, Vec<usize>, String)> {
        if eff_err_lines.is_empty() {
            return Vec::new();
        }
        let has_med = eff_err_lines.iter().any(|&(_, w)| w >= 2.0);
        let min_w = if has_med { 2.0 } else { 0.0001 };
        let mut clusters: Vec<(usize, usize, f64, Vec<usize>, String)> = Vec::new();
        for &(li, w) in eff_err_lines {
            if w < min_w {
                continue;
            }
            let (s, e) = line_ranges[li];
            let sig = bash_error_signature(&full_text[s..e]);
            if let Some(last) = clusters.last_mut() {
                if li <= last.1.saturating_add(25) && li.saturating_sub(last.0) <= 40 {
                    last.1 = li;
                    last.3.push(li);
                    if w > last.2 {
                        last.2 = w;
                        last.4 = sig;
                    }
                    continue;
                }
            }
            clusters.push((li, li, w, vec![li], sig));
        }
        clusters
    }

    /// Format a `<= 127`-byte single-line exhaustive error-cluster scan summary so the model knows
    /// immediately whether any genuinely novel omitted failure lines exist in the archived bash log.
    /// Uses multi-span error-line union coverage AND checks EVERY unshown error line's signature
    /// (never just `rep_sig`) so a partially-shown cluster with an unshown novel assertion/exception
    /// is NEVER misclassified as `repeated omitted`.
    fn format_bash_error_scan_line(
        clusters: &[(usize, usize, f64, Vec<usize>, String)],
        eff_err_lines: &[(usize, f64)],
        full_text: &str,
        line_ranges: &[(usize, usize)],
        shown_spans: &[(usize, usize)],
        giant_tail_prefix_clean: Option<bool>,
        eff_end: usize,
    ) -> String {
        if clusters.is_empty() {
            return String::new();
        }
        let is_line_shown = |el: usize| -> bool {
            if shown_spans.iter().any(|&(ps, pe)| el >= ps && el <= pe) {
                return true;
            }
            matches!(giant_tail_prefix_clean, Some(true)) && el + 1 == eff_end
        };

        let mut weight_by_line: HashMap<usize, f64> = HashMap::with_capacity(eff_err_lines.len());
        let mut shown_sigs: std::collections::HashSet<String> = std::collections::HashSet::new();
        for &(li, w) in eff_err_lines {
            weight_by_line.insert(li, w);
            if is_line_shown(li) {
                let (s, e) = line_ranges[li];
                shown_sigs.insert(bash_error_signature(&full_text[s..e]));
            }
        }

        let total = clusters.len();
        let mut novel_omitted: Vec<(usize, usize, f64)> = Vec::new();
        let mut dup_omitted_n: usize = 0;
        for (_cs, _ce, mw, cl_lines, _rep_sig) in clusters {
            let unshown: Vec<usize> = cl_lines
                .iter()
                .copied()
                .filter(|&el| !is_line_shown(el))
                .collect();
            if !unshown.is_empty() {
                let all_unshown_are_dups = unshown.iter().all(|&el| {
                    let (s, e) = line_ranges[el];
                    let sig = bash_error_signature(&full_text[s..e]);
                    !sig.is_empty() && shown_sigs.contains(&sig)
                });
                if all_unshown_are_dups {
                    dup_omitted_n += 1;
                } else {
                    let min_u = *unshown.first().unwrap();
                    let max_u = *unshown.last().unwrap();
                    let max_uw = unshown
                        .iter()
                        .map(|el| *weight_by_line.get(el).unwrap_or(mw))
                        .fold(0.0_f64, f64::max);
                    novel_omitted.push((min_u, max_u, max_uw));
                }
            }
        }
        let total_omitted = novel_omitted.len() + dup_omitted_n;
        let shown = total - total_omitted;
        if total_omitted == 0 {
            let s = format!(
                "[Error scan: all {total}/{total} error cluster(s) shown; 0 omitted.]"
            );
            if s.len() <= 127 {
                return s;
            }
            return format!("[Error scan: {total}/{total} error clusters shown; 0 omitted.]");
        }

        if novel_omitted.is_empty() {
            let s = format!(
                "[Error scan: all unique error types shown ({shown}/{total} clusters; {dup_omitted_n} repeated omitted).]"
            );
            if s.len() <= 127 {
                return s;
            }
            return format!(
                "[Error scan: all unique error types shown ({dup_omitted_n} repeated omitted).]"
            );
        }

        // Highest-severity novel omitted clusters first, ties by earliest line.
        novel_omitted.sort_by(|a, b| {
            b.2.partial_cmp(&a.2)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
        });
        let novel_n = novel_omitted.len();
        for take_k in [3usize, 2, 1, 0] {
            let candidate = if take_k == 0 {
                format!(
                    "[Error scan: {shown}/{total} clusters shown; {novel_n} novel omitted (use archive_query).]"
                )
            } else {
                let locs: Vec<String> = novel_omitted
                    .iter()
                    .take(take_k)
                    .map(|&(cs, ce, _)| {
                        if cs == ce {
                            format!("L{}", cs + 1)
                        } else {
                            format!("L{}-{}", cs + 1, ce + 1)
                        }
                    })
                    .collect();
                format!(
                    "[Error scan: {shown}/{total} clusters shown; {novel_n} novel at {} (use archive_query).]",
                    locs.join(", ")
                )
            };
            if candidate.len() <= 127 {
                return candidate;
            }
        }
        format!("[Error scan: {shown}/{total} clusters shown; {novel_n} novel omitted.]")
    }

    /// Redesigned `bash` selector 2.1 (Phase 1.9):
    /// 1. Scans all lines once with purified multi-language severity weights (suppressing passing/skipped
    ///    verdicts, low-level `TRACE`/`DEBUG`/`WARN`, GHA shell echoes, `[continuation]` file lists,
    ///    and filename-only `*Error.*` tokens) and finds a safe semantic tail anchor before post-exit cleanup.
    /// 2. Reserves `>= 50%` of `work_body_budget` unconditionally for the verbatim semantic tail.
    /// 3. Pass 1 (Breadth First): deduplicates pre-tail errors by structural `bash_error_signature`,
    ///    allocating `1024 B` windows across up to 6 distinct families so multi-family logs never starve.
    /// 4. Pass 2.5 (Depth Expansion): when leftover budget remains, expands high-severity Tier-1/2 windows
    ///    downward (up to `2048 B`, plus 1-2 line upward check for adjacent error headers) to capture full
    ///    stack traces BEFORE backfilling the semantic tail.
    /// 5. Emits a union-coverage, signature-aware `[Error scan:]` summary strictly inside `budget_bytes`.
    fn build_bash_smart_preview(
        &mut self,
        artifact: &ByteArtifact,
        req: &IngestRequest,
        footer: &str,
        body_budget: usize,
        full_text: &str,
    ) -> Result<(String, Vec<SliceResult>), String> {
        let budget = req.budget_bytes;
        // Ingest still owns precisely the sanitized bytes passed to ByteArtifact::build.
        // Do not decompress a second copy of the log just to select the first preview.
        let line_ranges = Self::collect_line_byte_ranges(full_text);
        if line_ranges.is_empty() {
            return Ok((join_with_strict_budget("", footer, budget), Vec::new()));
        }

        let n_lines = line_ranges.len();
        let total_len = full_text.len();
        let line_len_with_nl = |idx: usize| -> usize {
            Self::line_step_bytes(&line_ranges, total_len, idx)
        };

        // Single pass across the entire log to score error weights and find the semantic tail anchor.
        let mut all_err_lines: Vec<(usize, f64)> = Vec::new();
        let mut line_err_weights: Vec<f64> = vec![0.0; n_lines];
        for (i, &(s, e)) in line_ranges.iter().enumerate() {
            let w = bash_line_error_weight(&full_text[s..e]);
            if w > 0.0 {
                line_err_weights[i] = w;
                all_err_lines.push((i, w));
            }
        }
        let eff_end = Self::find_bash_semantic_tail_end(full_text, &line_ranges, &all_err_lines)
            .max(1)
            .min(n_lines);
        let eff_err_lines: Vec<(usize, f64)> = all_err_lines
            .iter()
            .copied()
            .filter(|&(li, _)| li < eff_end)
            .collect();
        let post_exit_note = if eff_end < n_lines {
            format!(
                "[Post-exit cleanup L{}-{n_lines} omitted from preview; archived in full.]",
                eff_end + 1
            )
        } else {
            String::new()
        };
        let post_exit_reserve = if !post_exit_note.is_empty() && budget >= footer.len() + 600 {
            post_exit_note.len() + 1
        } else {
            0
        };
        let plan = coverage::Plan::new(req, artifact, full_text, &line_ranges[..eff_end]);
        if matches!(req.mode.as_str(), "evidence_linked" | "evidence_ids") {
            let mut index = coverage::TestIndex::default();
            let candidate = plan.as_ref().and_then(|p| {
                p.linked(
                    &req.query,
                    &line_err_weights[..eff_end],
                    body_budget.saturating_sub(post_exit_reserve),
                    req.mode == "evidence_ids",
                    &mut index,
                )
            });
            if !index.is_empty() {
                self.test_indexes.insert(artifact.meta.artifact_id, index);
                if self.test_indexes.len() > 8 {
                    self.test_indexes.pop_first();
                }
            }
            if let Some((body, slices)) = candidate {
                let suffix = if post_exit_reserve > 0 {
                    format!("{post_exit_note}\n{footer}")
                } else {
                    footer.to_string()
                };
                return Ok((join_with_strict_budget(&body, &suffix, budget), slices));
            }
        }

        let error_clusters =
            Self::build_bash_error_clusters(full_text, &line_ranges, &eff_err_lines);
        let scan_reserve: usize =
            if !error_clusters.is_empty() && eff_end > 1 && budget >= footer.len() + post_exit_reserve + 450 {
                128
            } else {
                0
            };
        let work_body_budget = body_budget.saturating_sub(scan_reserve + post_exit_reserve);

        if let Some(p) = &plan {
            if work_body_budget < 160 {
                return Ok((join_with_strict_budget("", footer, budget), vec![]));
            }
            if let Some((body, slices)) = p.giant(work_body_budget) {
                return Ok((join_with_strict_budget(&body, footer, budget), slices));
            }
        }

        // 1. Reserve 50% of work_body_budget for verbatim line-aligned semantic tail (`..eff_end`).
        let header_est = 96usize;
        let tail_target = (work_body_budget / 2)
            .max(256)
            .min(work_body_budget.saturating_sub(header_est));
        let mut tail_start = eff_end;
        let mut tail_used = 0usize;
        while tail_start > 0 {
            let lb = line_len_with_nl(tail_start - 1);
            if tail_used + lb > tail_target {
                break;
            }
            tail_used += lb;
            tail_start -= 1;
        }

        // Handle degenerate giant final line at `eff_end - 1` (> tail_target):
        // - If single-line log: emit tail of that line cleanly.
        // - If multi-line log: reserve a tail slice of the last effective line ONLY and STILL scan `0..eff_end-1`!
        let mut giant_tail_slice: Option<(String, SliceResult)> = None;
        let (scan_end, effective_body_budget) = if tail_start == eff_end {
            let last_idx = eff_end - 1;
            let (last_s, last_e) = line_ranges[last_idx];
            let last_line_text = &full_text[last_s..last_e];
            if eff_end == 1 {
                let eff_f = if post_exit_reserve > 0 && !post_exit_note.is_empty() {
                    format!("{post_exit_note}\n{footer}")
                } else {
                    footer.to_string()
                };
                let eff_body_cap = budget.saturating_sub(eff_f.len() + 2);
                let last_slice =
                    truncate_utf8_tail(last_line_text, eff_body_cap.saturating_sub(header_est));
                let bs = last_e.saturating_sub(last_slice.len());
                let seg_id = Self::seg_id_for_byte_offset(artifact, bs);
                let hdr = format!(
                    "--- [artifact_id={} seg={} lines=1-1 bytes={}..{}] ---\n",
                    artifact.meta.artifact_id, seg_id, bs, last_e
                );
                let body = format!("{hdr}{last_slice}");
                let sl = SliceResult {
                    artifact_id: artifact.meta.artifact_id,
                    seg_id,
                    byte_start: bs,
                    byte_end: last_e,
                    line_start: 1,
                    line_end: 1,
                    total_bytes: artifact.meta.raw_bytes,
                    truncated_left: bs > 0,
                    truncated_right: last_e < artifact.meta.raw_bytes,
                    text: last_slice.to_string(),
                };
                return Ok((join_with_strict_budget(&body, &eff_f, budget), vec![sl]));
            } else {
                let cap = tail_target.saturating_sub(header_est).max(128);
                let last_slice = truncate_utf8_tail(last_line_text, cap);
                let bs = last_e.saturating_sub(last_slice.len());
                let seg_id = Self::seg_id_for_byte_offset(artifact, bs);
                let l_num = eff_end as u32;
                let hdr = format!(
                    "--- [artifact_id={} seg={} lines={}-{} bytes={}..{}] ---\n",
                    artifact.meta.artifact_id, seg_id, l_num, l_num, bs, last_e
                );
                let piece = format!("{hdr}{last_slice}");
                let piece_bytes = piece.len();
                let sl = SliceResult {
                    artifact_id: artifact.meta.artifact_id,
                    seg_id,
                    byte_start: bs,
                    byte_end: last_e,
                    line_start: l_num,
                    line_end: l_num,
                    total_bytes: artifact.meta.raw_bytes,
                    truncated_left: bs > 0,
                    truncated_right: last_e < artifact.meta.raw_bytes,
                    text: last_slice.to_string(),
                };
                giant_tail_slice = Some((piece, sl));
                (eff_end - 1, work_body_budget.saturating_sub(piece_bytes + 2))
            }
        } else {
            (tail_start, work_body_budget)
        };

        let win_bytes: usize = if work_body_budget >= 20 * 1024 { 2048 } else { 1024 };
        let max_windows: usize = 6;
        let has_regular_tail = giant_tail_slice.is_none();

        // 2. Partition error lines inside `0..eff_end` into pre-tail candidates and tail signatures.
        let any_error_in_log = !eff_err_lines.is_empty();
        let mut tail_sigs: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut pre_err_cands: Vec<(f64, usize, String)> = Vec::new();
        for &(i, w) in &eff_err_lines {
            let (s, e) = line_ranges[i];
            if i >= scan_end {
                // On a giant tail line, hash ONLY the actually shown tail slice (never omitted prefix bytes).
                let sig_src = if let Some((_, ref sl)) = giant_tail_slice {
                    if i + 1 == eff_end {
                        &full_text[sl.byte_start.max(s).min(e)..e]
                    } else {
                        &full_text[s..e]
                    }
                } else {
                    &full_text[s..e]
                };
                tail_sigs.insert(bash_error_signature(sig_src));
            } else {
                let sig = bash_error_signature(&full_text[s..e]);
                pre_err_cands.push((w, i, sig));
            }
        }

        // Group pre-tail error candidates by structural signature so repetitive error floods
        // cannot starve distinct root causes.
        struct SigGroup {
            max_w: f64,
            best_lines: Vec<usize>,
            total_count: usize,
            in_tail: bool,
        }
        let mut groups: HashMap<String, SigGroup> = HashMap::new();
        for &(w, i, ref sig) in &pre_err_cands {
            let entry = groups.entry(sig.clone()).or_insert_with(|| SigGroup {
                max_w: w,
                best_lines: Vec::new(),
                total_count: 0,
                in_tail: tail_sigs.contains(sig),
            });
            entry.total_count += 1;
            if w > entry.max_w + 0.01 {
                entry.max_w = w;
                entry.best_lines.clear();
                entry.best_lines.push(i);
            } else if (w - entry.max_w).abs() <= 0.01 {
                entry.best_lines.push(i);
            }
        }

        let severity_tier = |w: f64| -> u8 {
            if w >= 4.5 {
                0
            } else if w >= 3.0 {
                1
            } else {
                2
            }
        };
        let mut diverse_reps: Vec<(u8, bool, f64, usize)> = groups
            .into_values()
            .filter_map(|g| {
                let rep = if g.total_count >= 3 || g.in_tail {
                    *g.best_lines.first()?
                } else {
                    *g.best_lines.last()?
                };
                Some((severity_tier(g.max_w), g.in_tail, g.max_w, rep))
            })
            .collect();
        diverse_reps.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal))
                .then_with(|| if a.1 { a.3.cmp(&b.3) } else { b.3.cmp(&a.3) })
        });

        // Secondary pool for Pass 2 if fewer than `max_windows` distinct error families exist.
        pre_err_cands.sort_by(|a, b| {
            let a_tier = severity_tier(a.0);
            let b_tier = severity_tier(b.0);
            let a_in_tail = tail_sigs.contains(&a.2);
            let b_in_tail = tail_sigs.contains(&b.2);
            a_tier
                .cmp(&b_tier)
                .then_with(|| a_in_tail.cmp(&b_in_tail))
                .then_with(|| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal))
                .then_with(|| b.1.cmp(&a.1))
        });

        let mut picked: Vec<(usize, usize)> = Vec::new();
        let fits_with_tail = |cand_picked: &[(usize, usize)]| -> bool {
            let mut spans = cand_picked.to_vec();
            if has_regular_tail {
                spans.push((tail_start, eff_end - 1));
            }
            let merged = Self::merge_line_spans(spans);
            Self::exact_spans_emitted_bytes(artifact, &line_ranges, &merged) <= effective_body_budget
        };

        let pick_window_around = |picked: &mut Vec<(usize, usize)>, center: usize, cap_win: usize| -> bool {
            if picked.iter().any(|&(ps, pe)| center >= ps && center <= pe) {
                return false;
            }
            // Look back up to 2 short preceding lines (<= 200 B each, <= 400 B total) — or up to
            // 4 short lines when an adjacent `FAIL`/header line (`weight >= 2.5`) sits right above
            // the error detail — without starving downward traceback frames.
            let mut s = center;
            let mut lookback_bytes = 0usize;
            for step in 1..=4usize {
                if center < step {
                    break;
                }
                let prev = center - step;
                let lb = line_len_with_nl(prev);
                if lb > 200 || lookback_bytes + lb > 400 {
                    break;
                }
                if step >= 3 && line_err_weights[prev] < 2.5 {
                    break;
                }
                s = prev;
                lookback_bytes += lb;
            }
            let mut e = center;
            let mut wb: usize = (s..=center).map(&line_len_with_nl).sum();
            let ws = if wb > cap_win {
                wb = line_len_with_nl(center);
                if wb > cap_win {
                    return false;
                }
                center
            } else {
                s
            };
            while e + 1 < scan_end && wb + line_len_with_nl(e + 1) <= cap_win {
                e += 1;
                wb += line_len_with_nl(e);
            }
            let mut trial_e = e;
            loop {
                picked.push((ws, trial_e));
                if fits_with_tail(picked) {
                    *picked = Self::merge_line_spans(std::mem::take(picked));
                    return true;
                }
                picked.pop();
                if trial_e == center {
                    if ws < center {
                        picked.push((center, center));
                        if fits_with_tail(picked) {
                            *picked = Self::merge_line_spans(std::mem::take(picked));
                            return true;
                        }
                        picked.pop();
                    }
                    return false;
                }
                trial_e -= 1;
            }
        };

        // 3. Optional query windows:
        //    - If `has_explicit_focus`: filter out generic meta-focus terms (`failing`, `error`,
        //      `message`, `test`, ...) so generic cues never steal error slots; reserve up to 2 windows
        //      for genuine domain terms.
        //    - Else ONLY if `!any_error_in_log` (non-error bash output): surface top query-matching lines.
        let use_query_windows = req.has_explicit_focus || !any_error_in_log;
        if use_query_windows && !req.query.trim().is_empty() && scan_end > 0 {
            let source_terms: std::collections::HashSet<String> = if req.has_explicit_focus {
                std::collections::HashSet::new()
            } else {
                tokenize_code_terms(&req.source).into_iter().collect()
            };
            let raw_q = tokenize_code_terms(&req.query);
            let mut q_terms: Vec<String> = Vec::new();
            let mut seen_q = std::collections::HashSet::new();
            for t in &raw_q {
                let meta_skip = req.has_explicit_focus && is_bash_meta_focus_term(t);
                if t.len() >= 3
                    && !is_query_stopword(t)
                    && !meta_skip
                    && !source_terms.contains(t)
                    && seen_q.insert(t.clone())
                {
                    q_terms.push(t.clone());
                }
            }
            if q_terms.is_empty() && req.has_explicit_focus {
                seen_q.clear();
                for t in raw_q {
                    if !is_query_stopword(&t)
                        && !is_bash_meta_focus_term(&t)
                        && seen_q.insert(t.clone())
                    {
                        q_terms.push(t);
                    }
                }
            }
            if !q_terms.is_empty() {
                let mut term_lf: Vec<usize> = vec![0; q_terms.len()];
                let mut line_hits: Vec<(usize, Vec<usize>)> = Vec::new();
                for i in 0..scan_end {
                    let (s, e) = line_ranges[i];
                    let low = full_text[s..e].to_ascii_lowercase();
                    let mut matched_ids = Vec::new();
                    for (ti, qt) in q_terms.iter().enumerate() {
                        if low.contains(qt.as_str()) {
                            term_lf[ti] += 1;
                            matched_ids.push(ti);
                        }
                    }
                    if !matched_ids.is_empty() {
                        line_hits.push((i, matched_ids));
                    }
                }
                let n_f = (scan_end as f64).max(1.0);
                let mut q_cands: Vec<(f64, usize)> = line_hits
                    .into_iter()
                    .map(|(li, mids)| {
                        let score: f64 = mids
                            .iter()
                            .map(|&ti| ((n_f + 1.0) / (term_lf[ti] as f64 + 0.5)).ln() + 1.0)
                            .sum();
                        (score, li)
                    })
                    .collect();
                q_cands.sort_by(|a, b| {
                    b.0.partial_cmp(&a.0)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| b.1.cmp(&a.1))
                });
                let q_limit = if req.has_explicit_focus && any_error_in_log {
                    2
                } else {
                    max_windows
                };
                let mut added_q = 0usize;
                for (_, li) in q_cands {
                    if added_q >= q_limit || picked.len() >= max_windows {
                        break;
                    }
                    if pick_window_around(&mut picked, li, win_bytes) {
                        added_q += 1;
                    }
                }
            }
        }

        // Pass 1 (Breadth First Strict Diversity): at most one `win_bytes` window per distinct error signature family.
        for (_, _, _, li) in diverse_reps {
            if picked.len() >= max_windows {
                break;
            }
            pick_window_around(&mut picked, li, win_bytes);
        }

        // Pass 2: if fewer than `max_windows` distinct families filled, add distant (>= 20 lines apart)
        // high-severity occurrences so multi-site failures still get coverage.
        if picked.len() < max_windows {
            for (_, li, _) in pre_err_cands {
                if picked.len() >= max_windows {
                    break;
                }
                let near_existing = picked
                    .iter()
                    .any(|&(ps, pe)| li.saturating_add(20) >= ps && li <= pe.saturating_add(20));
                if near_existing {
                    continue;
                }
                pick_window_around(&mut picked, li, win_bytes);
            }
        }

        // Pass 2.5 (Depth Expansion BEFORE Tail Backfill):
        // When leftover budget remains after Pass 1+2 (e.g. only 2-4 distinct error families exist),
        // expand Tier-1/2 windows downward (up to 2048 B at 12 KB / 3072 B at >=20 KB) so stack traces
        // and final assertion/exception frames are not clipped, without ever starving multi-family logs.
        let expanded_cap: usize = if work_body_budget >= 20 * 1024 { 3072 } else { 2048 };
        if !picked.is_empty() && expanded_cap > win_bytes {
            let mut span_order: Vec<(usize, f64)> = picked
                .iter()
                .enumerate()
                .filter_map(|(idx, &(s, e))| {
                    let mw = (s..=e)
                        .map(|li| line_err_weights[li])
                        .fold(0.0_f64, f64::max);
                    if mw >= 3.0 {
                        Some((idx, mw))
                    } else {
                        None
                    }
                })
                .collect();
            span_order.sort_by(|a, b| {
                b.1.partial_cmp(&a.1)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| b.0.cmp(&a.0))
            });

            for (idx, _) in span_order {
                let (mut s, mut e) = picked[idx];
                let mut cur_bytes: usize = (s..=e).map(&line_len_with_nl).sum();
                // Allow up to 2 short preceding lines when an error/context line sits right above `s`.
                for _ in 0..2 {
                    if s == 0 {
                        break;
                    }
                    let prev = s - 1;
                    let lb = line_len_with_nl(prev);
                    if lb > 200 || cur_bytes + lb > expanded_cap {
                        break;
                    }
                    // Only expand upward if `prev` is an error line or short non-blank context right above an error.
                    let prev_is_blank = line_ranges[prev].0 == line_ranges[prev].1;
                    if prev_is_blank {
                        break;
                    }
                    picked[idx].0 = prev;
                    if fits_with_tail(&picked) {
                        s = prev;
                        cur_bytes += lb;
                    } else {
                        picked[idx].0 = s;
                        break;
                    }
                }
                // Expand downward through stack frames / diagnostics up to `expanded_cap`.
                while e + 1 < scan_end {
                    let next = e + 1;
                    let lb = line_len_with_nl(next);
                    if cur_bytes + lb > expanded_cap {
                        break;
                    }
                    picked[idx].1 = next;
                    if fits_with_tail(&picked) {
                        e = next;
                        cur_bytes += lb;
                    } else {
                        picked[idx].1 = e;
                        break;
                    }
                }
            }
            picked = Self::merge_line_spans(picked);
        }

        let build_eff_footer = |scan_line: &str| -> String {
            let mut parts: Vec<&str> = Vec::new();
            if post_exit_reserve > 0 && !post_exit_note.is_empty() {
                parts.push(post_exit_note.as_str());
            }
            if !scan_line.is_empty() {
                parts.push(scan_line);
            }
            parts.push(footer);
            parts.join("\n")
        };

        // 4. Pass 3: Backfill any remaining leftover budget into the semantic tail (`..eff_end`),
        //    seamlessly merging across adjacent picked error windows.
        if has_regular_tail {
            picked.push((tail_start, eff_end - 1));
            let mut cur_spans = Self::merge_line_spans(picked);
            while let Some(&(ts, _)) = cur_spans.last() {
                if ts == 0 {
                    break;
                }
                let prev = ts - 1;
                if cur_spans.len() >= 2 && prev <= cur_spans[cur_spans.len() - 2].1 {
                    let prev_start = cur_spans[cur_spans.len() - 2].0;
                    let end_line = cur_spans.last().unwrap().1;
                    cur_spans.pop();
                    cur_spans.last_mut().unwrap().0 = prev_start;
                    cur_spans.last_mut().unwrap().1 = end_line;
                    continue;
                }
                let saved = cur_spans.clone();
                cur_spans.last_mut().unwrap().0 = prev;
                if cur_spans.len() >= 2 && prev <= cur_spans[cur_spans.len() - 2].1 + 1 {
                    let prev_start = cur_spans[cur_spans.len() - 2].0;
                    let end_line = cur_spans.last().unwrap().1;
                    cur_spans.pop();
                    cur_spans.last_mut().unwrap().0 = prev_start;
                    cur_spans.last_mut().unwrap().1 = end_line;
                }
                if Self::exact_spans_emitted_bytes(artifact, &line_ranges, &cur_spans)
                    > effective_body_budget
                {
                    cur_spans = saved;
                    break;
                }
            }
            // Keep v3's proposed spans as a prior, then recompute the same
            // scan footer against exactly the intervals that will be emitted.
            if let Some(ref plan) = plan {
                if let Some(selected) = plan.intervals(
                    &line_err_weights[..eff_end], work_body_budget, &cur_spans,
                ) {
                    cur_spans = selected;
                }
            }
            let scan_line = if scan_reserve > 0 {
                Self::format_bash_error_scan_line(
                    &error_clusters,
                    &eff_err_lines,
                    full_text,
                    &line_ranges,
                    &cur_spans,
                    None,
                    eff_end,
                )
            } else {
                String::new()
            };
            let eff_footer = build_eff_footer(&scan_line);
            let emit_budget = budget.saturating_sub(eff_footer.len() + 2);
            let (body, slices) =
                Self::emit_line_spans(artifact, full_text, &line_ranges, &cur_spans, emit_budget);
            Ok((join_with_strict_budget(&body, &eff_footer, budget), slices))
        } else {
            let final_spans = Self::merge_line_spans(picked);
            let giant_prefix_clean = giant_tail_slice.as_ref().map(|(_, sl)| {
                let (last_s, _) = line_ranges[eff_end - 1];
                sl.byte_start <= last_s || bash_line_error_weight(&full_text[last_s..sl.byte_start]) == 0.0
            });
            let scan_line = if scan_reserve > 0 {
                Self::format_bash_error_scan_line(
                    &error_clusters,
                    &eff_err_lines,
                    full_text,
                    &line_ranges,
                    &final_spans,
                    giant_prefix_clean,
                    eff_end,
                )
            } else {
                String::new()
            };
            let eff_footer = build_eff_footer(&scan_line);
            let (mut body, mut slices) = Self::emit_line_spans(
                artifact,
                full_text,
                &line_ranges,
                &final_spans,
                effective_body_budget,
            );
            if let Some((tail_piece, tail_sl)) = giant_tail_slice {
                if !body.is_empty() {
                    body.push_str("\n\n");
                }
                body.push_str(&tail_piece);
                slices.push(tail_sl);
            }
            Ok((join_with_strict_budget(&body, &eff_footer, budget), slices))
        }
    }

    #[inline]
    fn leading_indent_cols(line: &str) -> usize {
        let mut cols = 0usize;
        for b in line.bytes() {
            match b {
                b' ' => cols += 1,
                b'\t' => cols += 4,
                _ => break,
            }
        }
        cols
    }

    #[inline]
    fn is_enclosing_container_def(line: &str) -> bool {
        let trimmed = line.trim_start();
        trimmed.starts_with("class ")
            || trimmed.starts_with("export class ")
            || trimmed.starts_with("struct ")
            || trimmed.starts_with("pub struct ")
            || trimmed.starts_with("impl ")
            || trimmed.starts_with("impl<")
            || trimmed.starts_with("trait ")
            || trimmed.starts_with("pub trait ")
            || trimmed.starts_with("interface ")
            || trimmed.starts_with("export interface ")
    }

    /// Track Python triple-quoted string state (`"""` / `'''`) across lines so column-0
    /// lines inside docstrings never falsely pop enclosing `class`/`def` scopes.
    /// Operates strictly on `&[u8]` (ASCII quotes/backslashes/hashes are never UTF-8 continuation
    /// bytes), so multi-byte UTF-8 characters can never trigger a char-boundary panic.
    fn update_triple_quote_state(line: &str, in_tq: &mut Option<&'static [u8]>) {
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if let Some(delim) = *in_tq {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i..].starts_with(delim) {
                    *in_tq = None;
                    i += 3;
                    continue;
                }
                i += 1;
            } else {
                if bytes[i] == b'#' {
                    break;
                }
                if bytes[i..].starts_with(b"\"\"\"") {
                    *in_tq = Some(b"\"\"\"");
                    i += 3;
                    continue;
                }
                if bytes[i..].starts_with(b"'''") {
                    *in_tq = Some(b"'''");
                    i += 3;
                    continue;
                }
                if bytes[i] == b'"' || bytes[i] == b'\'' {
                    let q = bytes[i];
                    i += 1;
                    while i < bytes.len() {
                        if bytes[i] == b'\\' {
                            i += 2;
                            continue;
                        }
                        if bytes[i] == q {
                            i += 1;
                            break;
                        }
                        i += 1;
                    }
                    continue;
                }
                i += 1;
            }
        }
    }

    #[inline]
    fn is_dedent_scope_boundary_line(trimmed: &str) -> bool {
        !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && !trimmed.starts_with("//")
            && !trimmed.starts_with("/*")
            && !trimmed.starts_with('*')
            && !trimmed.starts_with('@')
            && !trimmed.starts_with(')')
            && !trimmed.starts_with(']')
            && !trimmed.starts_with(',')
            && !trimmed.starts_with("\"\"\"")
            && !trimmed.starts_with("'''")
    }

    /// Build symbol-aware fine chunks (`<= max_b`, merging tiny `< min_b` chunks) on line indices.
    fn build_symbol_fine_chunks(
        full_text: &str,
        line_ranges: &[(usize, usize)],
        max_b: usize,
        min_b: usize,
    ) -> Vec<(usize, usize)> {
        let n = line_ranges.len();
        if n == 0 {
            return Vec::new();
        }
        let total_len = full_text.len();
        let line_len = |i: usize| Self::line_step_bytes(line_ranges, total_len, i);

        let mut starts = vec![0usize];
        for i in 1..n {
            let (s, e) = line_ranges[i];
            if is_symbol_def_line(&full_text[s..e]) {
                starts.push(i);
            }
        }

        let mut raw_spans: Vec<(usize, usize)> = Vec::new();
        for (k, &s) in starts.iter().enumerate() {
            let e = if k + 1 < starts.len() {
                starts[k + 1] - 1
            } else {
                n - 1
            };
            let mut cur_s = s;
            let mut cur_b = 0usize;
            for i in s..=e {
                let lb = line_len(i);
                if cur_b + lb > max_b && i > cur_s {
                    raw_spans.push((cur_s, i - 1));
                    cur_s = i;
                    cur_b = 0;
                }
                cur_b += lb;
            }
            raw_spans.push((cur_s, e));
        }

        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(raw_spans.len());
        for (s, e) in raw_spans {
            let b: usize = (s..=e).map(&line_len).sum();
            if let Some(last) = merged.last_mut() {
                let pb: usize = (last.0..=last.1).map(&line_len).sum();
                if b < min_b && pb + b <= max_b {
                    last.1 = e;
                    continue;
                }
            }
            merged.push((s, e));
        }
        merged
    }

    /// Locate the highest-specificity query anchor inside a giant single line (`> 8 KB`, e.g. minified JSON/JS):
    /// Priority 1: non-source compound / mixed-case / numeric identifier tokens ranked by **(lowest frequency, longest length)**
    ///   (frequency capped at 51) so rare targets like `gpt-4o` always beat ubiquitous camelCase schema keys like `contextWindow`.
    /// Priority 2: rarest (lowest frequency, capped at 51) non-source tokenized query term, tie-broken by longest length.
    fn find_giant_line_query_anchor(text: &str, query: &str, source: &str) -> Option<(usize, usize)> {
        let clean_q = strip_issue_template_noise(query);
        let src_low = source.to_ascii_lowercase();
        let src_base = src_low.rsplit(&['/', '\\'][..]).next().unwrap_or(src_low.as_str());
        let low_full = text.to_ascii_lowercase();
        let mut hit: Option<(usize, usize)> = None;

        // Priority 1: compound / identifier tokens (preserving `.`, `-`, `/`, `:`, `_`), IDF-ranked by (lowest freq, longest len)
        let mut seen_comp: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut best_comp_rank: Option<(usize, usize)> = None; // (freq, len)
        for raw_tok in clean_q.split_whitespace() {
            let tok = raw_tok.trim_matches(|c: char| {
                matches!(
                    c,
                    '`' | '\'' | '"' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '.' | '?' | '!' | ':'
                )
            });
            if tok.len() < 4 {
                continue;
            }
            let has_sep_or_id = tok.bytes().any(|b| matches!(b, b'.' | b'-' | b'/' | b':' | b'_' | b'0'..=b'9'))
                || (tok.bytes().any(|b| b.is_ascii_uppercase())
                    && tok.bytes().any(|b| b.is_ascii_lowercase()));
            if !has_sep_or_id {
                continue;
            }
            let t_low = tok.to_ascii_lowercase();
            if (!src_low.is_empty() && (t_low == src_low || src_low.contains(&t_low)))
                || (!src_base.is_empty() && (t_low == src_base || t_low.contains(src_base)))
            {
                continue;
            }
            if !seen_comp.insert(t_low.clone()) {
                continue;
            }
            let mut iter = low_full.match_indices(t_low.as_str());
            if let Some((first_p, _)) = iter.next() {
                let freq = 1 + iter.take(50).count();
                let replace = match best_comp_rank {
                    None => true,
                    Some((prev_freq, prev_len)) => {
                        freq < prev_freq || (freq == prev_freq && t_low.len() > prev_len)
                    }
                };
                if replace {
                    best_comp_rank = Some((freq, t_low.len()));
                    hit = Some((first_p, first_p + t_low.len()));
                }
            }
        }
        if hit.is_some() {
            return hit;
        }

        // Priority 2: rarest (lowest frequency, capped at 51) non-source tokenized term
        let q_terms = tokenize_code_terms(&clean_q);
        let src_terms: std::collections::HashSet<String> =
            tokenize_code_terms(source).into_iter().collect();
        let mut seen_qt: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut best_rank: Option<(bool, usize, usize)> = None; // (is_non_src, freq, len)
        for qt in q_terms.iter().filter(|t| t.len() >= 3 && !is_query_stopword(t)) {
            if !seen_qt.insert(qt.as_str()) {
                continue;
            }
            let is_non_src = !src_terms.contains(qt);
            let mut iter = low_full.match_indices(qt.as_str());
            if let Some((first_p, _)) = iter.next() {
                let freq = 1 + iter.take(50).count();
                let replace = match best_rank {
                    None => true,
                    Some((prev_non_src, prev_freq, prev_len)) => {
                        (is_non_src && !prev_non_src)
                            || (is_non_src == prev_non_src
                                && (freq < prev_freq
                                    || (freq == prev_freq && qt.len() > prev_len)))
                    }
                };
                if replace {
                    best_rank = Some((is_non_src, freq, qt.len()));
                    hit = Some((first_p, first_p + qt.len()));
                }
            }
        }
        hit
    }

    /// Redesigned `read` selector (Phase 1.6):
    /// 1. Splits reconstructed file on symbol (`def`/`class`/`fn`/`function`) boundaries into `<= 2 KB`
    ///    fine chunks (so a 12 KB preview packs head + top 5–6 distinct BM25 regions instead of 1 giant 12 KB slab).
    /// 2. Scores chunks with stopword-filtered code-aware BM25 (`bm25::score_segments_bm25_with_options`).
    /// 3. Keeps an ~800 B verbatim head anchor (or extends head if query is empty / yields leftover budget).
    /// 4. Optionally appends a compact symbol outline when `req.outline_bytes > 0`.
    fn build_read_fine_bm25_preview(
        &self,
        artifact: &ByteArtifact,
        req: &IngestRequest,
        footer: &str,
        body_budget: usize,
    ) -> Result<(String, Vec<SliceResult>), String> {
        let budget = req.budget_bytes;
        let seg_texts = artifact.reconstruct_all_segments()?;
        let full_text = seg_texts.concat();
        let line_ranges = Self::collect_line_byte_ranges(&full_text);
        if line_ranges.is_empty() {
            return Ok((join_with_strict_budget("", footer, budget), Vec::new()));
        }

        // Fast fallback for minified / single-giant-line files (e.g. a 100 KB JSON/JS line read via `read`):
        let max_single_line = line_ranges
            .iter()
            .map(|&(s, e)| e.saturating_sub(s))
            .max()
            .unwrap_or(0);
        if max_single_line > 8192 && line_ranges.len() <= 5 {
            let hit = Self::find_giant_line_query_anchor(&full_text, &req.query, &req.source);
            let cap = body_budget.saturating_sub(96);
            let (bs, be, slice_str) = if let Some((ms, me)) = hit {
                slice_centered_utf8(full_text.as_bytes(), ms, me, cap)
            } else {
                let h = truncate_utf8_head(&full_text, cap);
                (0, h.len(), h.to_string())
            };
            let seg_id = Self::seg_id_for_byte_offset(artifact, bs);
            let l_start = Self::line_num_for_byte_offset(&line_ranges, bs);
            let l_end = Self::line_num_for_byte_offset(&line_ranges, be.saturating_sub(1).max(bs));
            let hdr = format!(
                "--- [artifact_id={} seg={} lines={}-{} bytes={}..{}] ---\n",
                artifact.meta.artifact_id, seg_id, l_start, l_end, bs, be
            );
            let body = format!("{hdr}{slice_str}");
            let sl = SliceResult {
                artifact_id: artifact.meta.artifact_id,
                seg_id,
                byte_start: bs,
                byte_end: be,
                line_start: l_start,
                line_end: l_end,
                total_bytes: artifact.meta.raw_bytes,
                truncated_left: bs > 0,
                truncated_right: be < artifact.meta.raw_bytes,
                text: slice_str,
            };
            return Ok((join_with_strict_budget(&body, footer, budget), vec![sl]));
        }

        // Pre-scan symbol definitions so non-code files (JSON/YAML/logs) reserve 0 outline bytes,
        // and code files reserve at most `min(req.outline_bytes, body_budget / 3, all_defs_bytes)`.
        let all_def_lines: Vec<usize> = if req.outline_bytes > 0 {
            line_ranges
                .iter()
                .enumerate()
                .filter_map(|(i, &(s, e))| {
                    if is_symbol_def_line(&full_text[s..e]) {
                        Some(i)
                    } else {
                        None
                    }
                })
                .collect()
        } else {
            Vec::new()
        };
        let outline_budget = if req.outline_bytes > 0 && !all_def_lines.is_empty() {
            let cap = req.outline_bytes.min(body_budget / 3);
            let mut max_needed = "--- [Symbol Outline] ---\n".len();
            for &i in &all_def_lines {
                let (s, e) = line_ranges[i];
                let trimmed = truncate_utf8_head(full_text[s..e].trim(), 96);
                max_needed += Self::usize_decimal_len(i + 1) + 2 + trimmed.len() + 1;
                if max_needed >= cap {
                    max_needed = cap;
                    break;
                }
            }
            max_needed.min(cap)
        } else {
            0
        };
        let chunk_budget = body_budget.saturating_sub(outline_budget);

        let fine_spans = Self::build_symbol_fine_chunks(&full_text, &line_ranges, 2048, 300);
        // Fast path: when query is empty, skip scope tracking, String cloning, and BM25 entirely.
        let ranked: Vec<(usize, f64)> = if req.query.trim().is_empty() {
            (0..fine_spans.len()).map(|i| (i, 0.0)).collect()
        } else {
            // Carry over active enclosing class/def headers into continuation chunks for BM25F scoring ONLY
            // (emitted preview slices remain 100% verbatim file bytes).
            // Pops scopes on normal code dedents / closing braces while preserving scopes across
            // triple-quoted docstrings (`"""` / `'''`).
            let mut scope_stack: Vec<(usize, usize, bool)> = Vec::new();
            let mut in_tq: Option<&'static [u8]> = None;
            let mut scoring_texts: Vec<String> = Vec::with_capacity(fine_spans.len());
            let mut scan_line = 0usize;
            for &(s, e) in &fine_spans {
                while scan_line < s {
                    let (ls, le) = line_ranges[scan_line];
                    let line = &full_text[ls..le];
                    let was_in_tq = in_tq.is_some();
                    Self::update_triple_quote_state(line, &mut in_tq);
                    if !was_in_tq {
                        let trimmed = line.trim_start();
                        if is_symbol_def_line(line) {
                            let indent = Self::leading_indent_cols(line);
                            let is_container = Self::is_enclosing_container_def(line);
                            while scope_stack.last().map(|x| x.0 >= indent).unwrap_or(false) {
                                scope_stack.pop();
                            }
                            scope_stack.push((indent, scan_line, is_container));
                        } else if Self::is_dedent_scope_boundary_line(trimmed) {
                            let indent = Self::leading_indent_cols(line);
                            while scope_stack.last().map(|x| x.0 >= indent).unwrap_or(false) {
                                scope_stack.pop();
                            }
                        }
                    }
                    scan_line += 1;
                }
                let first_line = &full_text[line_ranges[s].0..line_ranges[s].1];
                let first_trimmed = first_line.trim_start();
                let first_is_def = is_symbol_def_line(first_line);
                let first_is_dedent_code =
                    in_tq.is_none() && (first_is_def || Self::is_dedent_scope_boundary_line(first_trimmed));
                let first_indent = Self::leading_indent_cols(first_line);
                let active_headers: Vec<usize> = scope_stack
                    .iter()
                    .filter(|&&(sc_indent, sc_line, is_container)| {
                        if first_is_dedent_code && sc_indent >= first_indent {
                            return false;
                        }
                        let dist = s.saturating_sub(sc_line);
                        let max_dist = if is_container { 1500 } else { 300 };
                        dist <= max_dist
                    })
                    .map(|&(_, sc_line, _)| sc_line)
                    .collect();
                let keep_from = active_headers.len().saturating_sub(2);
                let body_str = &full_text[line_ranges[s].0..line_ranges[e].1];
                if active_headers.is_empty() {
                    scoring_texts.push(body_str.to_string());
                } else {
                    let mut combined = String::with_capacity(body_str.len() + 192);
                    for &hl in &active_headers[keep_from..] {
                        let (hs, he) = line_ranges[hl];
                        combined.push_str(&full_text[hs..he]);
                        combined.push('\n');
                    }
                    combined.push_str(body_str);
                    scoring_texts.push(combined);
                }
            }
            let chunk_refs: Vec<&str> = scoring_texts.iter().map(|s| s.as_str()).collect();
            score_segments_bm25_with_options(&req.query, &chunk_refs, "read_fine", true)
        };

        let header_est = 96usize;
        let total_len = full_text.len();
        let line_len = |i: usize| Self::line_step_bytes(&line_ranges, total_len, i);
        let n_lines = line_ranges.len();

        // Precompute filtered query terms once (using cleaned query) for giant-line centering and outline priority.
        let filtered_q_terms: Vec<String> = {
            let clean_q = strip_issue_template_noise(&req.query);
            let raw_q = tokenize_code_terms(&clean_q);
            let filt: Vec<String> = raw_q
                .iter()
                .filter(|t| t.len() >= 3 && !is_query_stopword(t))
                .cloned()
                .collect();
            if filt.is_empty() { raw_q } else { filt }
        };

        // 1. Compact verbatim head anchor (~800 B at 12 KB, up to 1,200 B at >=24 KB).
        let head_target = (chunk_budget / 14)
            .clamp(600, 1200)
            .min(chunk_budget.saturating_sub(header_est));
        let mut head_end: Option<usize> = None;
        let mut used = 0usize;
        let mut chosen: Vec<(usize, usize)> = Vec::new();
        // Custom byte-range slices for oversized individual lines (e.g. minified line after license header,
        // or a giant line 0) so they never overflow or get skipped.
        let mut custom_slices: Vec<(usize, usize, usize)> = Vec::new();
        let mut line0_truncated = false;

        if line_len(0) > head_target.max(1024) {
            let (s0, e0) = line_ranges[0];
            let clipped = truncate_utf8_head(&full_text[s0..e0], head_target);
            if !clipped.is_empty() {
                custom_slices.push((0, s0, s0 + clipped.len()));
                used += clipped.len() + header_est + 2;
                head_end = Some(0);
                line0_truncated = s0 + clipped.len() < e0;
            }
        } else {
            let mut hb = 0usize;
            for i in 0..n_lines {
                let lb = line_len(i);
                if hb + lb > head_target && i > 0 {
                    break;
                }
                hb += lb;
                head_end = Some(i);
                if hb >= head_target {
                    break;
                }
            }
            if let Some(he) = head_end {
                chosen.push((0, he));
                used += hb + header_est + 2;
            }
        }

        // 2. Pack top-ranked `<= 2 KB` chunks while score > 0 and budget remains.
        for &(c_idx, score) in &ranked {
            if score <= 0.0 {
                break;
            }
            let (mut s, e) = fine_spans[c_idx];
            if let Some(he) = head_end {
                if e <= he && !(line0_truncated && s == 0 && e == 0) {
                    continue;
                }
                if s <= he && !(line0_truncated && s == 0 && e == 0) {
                    s = he + 1;
                }
            }
            let cb: usize = (s..=e).map(&line_len).sum();
            let rem = chunk_budget.saturating_sub(used);
            if rem < header_est + 256 {
                break;
            }
            if cb + header_est + 2 <= rem {
                chosen.push((s, e));
                used += cb + header_est + 2;
            } else {
                let room = rem.saturating_sub(header_est + 2);
                if room < 256 {
                    continue;
                }
                let mut ee = s;
                let mut bb = 0usize;
                while ee <= e && bb + line_len(ee) <= room {
                    bb += line_len(ee);
                    ee += 1;
                }
                if ee > s {
                    chosen.push((s, ee - 1));
                    used += bb + header_est + 2;
                } else if s == e {
                    // Single giant line (e.g., minified JS/JSON line after a multi-line license header):
                    // center-slice around the rarest compound/IDF query anchor within `room`.
                    let (ls, le) = line_ranges[s];
                    let line_str = &full_text[ls..le];
                    let best_hit = Self::find_giant_line_query_anchor(line_str, &req.query, &req.source);
                    let (rel_s, rel_e, _) = if let Some((ms, me)) = best_hit {
                        slice_centered_utf8(line_str.as_bytes(), ms, me, room)
                    } else {
                        let h = truncate_utf8_head(line_str, room);
                        (0, h.len(), h.to_string())
                    };
                    if rel_e > rel_s {
                        let abs_s = ls + rel_s;
                        let abs_e = ls + rel_e;
                        let already_covered = custom_slices
                            .iter()
                            .any(|&(li, cs, ce)| li == s && abs_s >= cs && abs_e <= ce);
                        if !already_covered {
                            custom_slices.push((s, abs_s, abs_e));
                            used += (abs_e - abs_s) + header_est + 2;
                        }
                    }
                }
            }
        }

        // 3. If query was empty or left unused budget, extend head anchor sequentially
        //    (stopping before any already-picked BM25 span or custom slice) so `empty` query degrades cleanly to head.
        let mut merged = Self::merge_line_spans(chosen);
        let rem_after = chunk_budget.saturating_sub(used);
        if line0_truncated && rem_after >= 512 && custom_slices.len() == 1 && merged.is_empty() {
            let (s0, e0) = line_ranges[0];
            let new_cap = chunk_budget.saturating_sub(header_est + 2);
            let expanded = truncate_utf8_head(&full_text[s0..e0], new_cap);
            if expanded.len() > custom_slices[0].2.saturating_sub(custom_slices[0].1) {
                custom_slices[0].2 = s0 + expanded.len();
            }
        } else if rem_after >= 256 && !merged.is_empty() && merged[0].0 == 0 {
            let next_span_line = merged.get(1).map(|&(ns, _)| ns).unwrap_or(n_lines);
            let next_custom_line = custom_slices
                .iter()
                .map(|&(li, _, _)| li)
                .filter(|&li| li > merged[0].1)
                .min()
                .unwrap_or(n_lines);
            let limit_line = next_span_line.min(next_custom_line);
            let mut cur_e = merged[0].1;
            let mut avail = rem_after;
            while cur_e + 1 < limit_line {
                let lb = line_len(cur_e + 1);
                if lb > avail {
                    break;
                }
                cur_e += 1;
                avail -= lb;
            }
            merged[0].1 = cur_e;
            // If the next line is a giant line (e.g. minified bundle after license header on empty query),
            // head-slice it into the remaining budget instead of leaving budget unused.
            if cur_e + 1 < limit_line && avail >= header_est + 512 {
                let next_i = cur_e + 1;
                let (ns, ne) = line_ranges[next_i];
                let slice_cap = avail.saturating_sub(header_est + 2);
                let clipped = truncate_utf8_head(&full_text[ns..ne], slice_cap);
                if !clipped.is_empty() {
                    custom_slices.push((next_i, ns, ns + clipped.len()));
                }
            }
        }

        let (mut body, slices) = if custom_slices.is_empty() {
            Self::emit_line_spans(artifact, &full_text, &line_ranges, &merged, chunk_budget)
        } else {
            // Merge normal line spans and custom byte-range slices in exact file byte order.
            #[derive(Clone, Copy)]
            enum EmitItem {
                Span(usize, usize),
                Byte(usize, usize, usize),
            }
            let mut items: Vec<(usize, EmitItem)> = Vec::new();
            for &(s, e) in &merged {
                items.push((line_ranges[s].0, EmitItem::Span(s, e)));
            }
            for (li, bs, be) in custom_slices {
                items.push((bs, EmitItem::Byte(li, bs, be)));
            }
            items.sort_by_key(|&(start_b, _)| start_b);

            let mut parts: Vec<String> = Vec::with_capacity(items.len());
            let mut out_slices: Vec<SliceResult> = Vec::with_capacity(items.len());
            let mut emitted_used = 0usize;
            for (_, item) in items {
                let (l_start, l_end, bs, be) = match item {
                    EmitItem::Span(s, e) => (
                        (s + 1) as u32,
                        (e + 1) as u32,
                        line_ranges[s].0,
                        line_ranges[e].1,
                    ),
                    EmitItem::Byte(li, bs, be) => ((li + 1) as u32, (li + 1) as u32, bs, be),
                };
                let raw_slice = &full_text[bs..be];
                let sep_len = if parts.is_empty() { 0 } else { 2 };
                let seg_id = Self::seg_id_for_byte_offset(artifact, bs);
                let header = format!(
                    "--- [artifact_id={} seg={} lines={}-{} bytes={}..{}] ---\n",
                    artifact.meta.artifact_id, seg_id, l_start, l_end, bs, be
                );
                let piece_len = sep_len + header.len() + raw_slice.len();
                if emitted_used + piece_len <= chunk_budget {
                    emitted_used += piece_len;
                    parts.push(format!("{header}{raw_slice}"));
                    out_slices.push(SliceResult {
                        artifact_id: artifact.meta.artifact_id,
                        seg_id,
                        byte_start: bs,
                        byte_end: be,
                        line_start: l_start,
                        line_end: l_end,
                        total_bytes: artifact.meta.raw_bytes,
                        truncated_left: bs > 0,
                        truncated_right: be < artifact.meta.raw_bytes,
                        text: raw_slice.to_string(),
                    });
                } else {
                    let avail = chunk_budget.saturating_sub(emitted_used + sep_len + header.len());
                    if avail < 64 {
                        break;
                    }
                    let clipped = truncate_utf8_head(raw_slice, avail);
                    let clipped = clipped.strip_suffix('\r').unwrap_or(clipped);
                    let clip_nl = clipped.as_bytes().iter().filter(|&&b| b == b'\n').count() as u32;
                    let clip_l_end = (l_start + clip_nl).min(l_end);
                    let clip_be = bs + clipped.len();
                    let clip_hdr = format!(
                        "--- [artifact_id={} seg={} lines={}-{} bytes={}..{}] ---\n",
                        artifact.meta.artifact_id, seg_id, l_start, clip_l_end, bs, clip_be
                    );
                    if emitted_used + sep_len + clip_hdr.len() + clipped.len() <= chunk_budget {
                        parts.push(format!("{clip_hdr}{clipped}"));
                        out_slices.push(SliceResult {
                            artifact_id: artifact.meta.artifact_id,
                            seg_id,
                            byte_start: bs,
                            byte_end: clip_be,
                            line_start: l_start,
                            line_end: clip_l_end,
                            total_bytes: artifact.meta.raw_bytes,
                            truncated_left: bs > 0,
                            truncated_right: clip_be < artifact.meta.raw_bytes,
                            text: clipped.to_string(),
                        });
                    }
                    break;
                }
            }
            (parts.join("\n\n"), out_slices)
        };

        // 4. Append deduplicated whole-file symbol outline:
        //    - Skip symbols already visible inside `slices` (and skip outline entirely if all defs are visible).
        //    - Prioritize query-matching defs first; cap container-only (`class`/`struct`) defs to <=50%
        //      of `eff_outline_cap` (with proportional whole-file sampling) so `def` methods are never
        //      starved on class-heavy files; sample remaining normal defs proportionally across the full file.
        if outline_budget > 0 && !all_def_lines.is_empty() {
            let unseen_defs: Vec<usize> = all_def_lines
                .iter()
                .copied()
                .filter(|&i| {
                    let ln1 = (i + 1) as u32;
                    !slices
                        .iter()
                        .any(|sl| ln1 >= sl.line_start && ln1 <= sl.line_end)
                })
                .collect();
            let hdr_str = "--- [Symbol Outline] ---\n";
            let eff_outline_cap = body_budget
                .saturating_sub(body.len() + 2)
                .min(req.outline_bytes.min(body_budget / 3));
            if !unseen_defs.is_empty() && eff_outline_cap > hdr_str.len() + 24 {
                let mut q_matched: Vec<usize> = Vec::new();
                let mut containers: Vec<usize> = Vec::new();
                let mut normal: Vec<usize> = Vec::new();
                for &i in &unseen_defs {
                    let (s, e) = line_ranges[i];
                    let ln = &full_text[s..e];
                    let low = ln.to_ascii_lowercase();
                    let matches_q = filtered_q_terms.iter().any(|qt| low.contains(qt.as_str()));
                    if matches_q {
                        q_matched.push(i);
                    } else if Self::is_enclosing_container_def(ln) {
                        containers.push(i);
                    } else {
                        normal.push(i);
                    }
                }
                let mut picked_defs: Vec<usize> = Vec::new();
                let mut ob = hdr_str.len();
                let entry_for = |i: usize| -> String {
                    let (s, e) = line_ranges[i];
                    let trimmed = truncate_utf8_head(full_text[s..e].trim(), 96);
                    format!("{}: {trimmed}\n", i + 1)
                };
                let pack_proportionally = |pool: &[usize],
                                           cap_limit: usize,
                                           ob: &mut usize,
                                           picked_defs: &mut Vec<usize>| {
                    if pool.is_empty() || *ob >= cap_limit {
                        return;
                    }
                    let total_b: usize = pool.iter().map(|&i| entry_for(i).len()).sum();
                    if *ob + total_b <= cap_limit {
                        for &i in pool {
                            let ent = entry_for(i);
                            if *ob + ent.len() <= cap_limit {
                                *ob += ent.len();
                                picked_defs.push(i);
                            }
                        }
                    } else {
                        let avg_b = (total_b / pool.len()).max(24);
                        let est_slots = ((cap_limit.saturating_sub(*ob)) / avg_b).max(1).min(pool.len());
                        let mut last_idx = usize::MAX;
                        for k in 0..est_slots {
                            let idx = (k * pool.len()) / est_slots;
                            if idx == last_idx || idx >= pool.len() {
                                continue;
                            }
                            last_idx = idx;
                            let i = pool[idx];
                            let ent = entry_for(i);
                            if *ob + ent.len() <= cap_limit {
                                *ob += ent.len();
                                picked_defs.push(i);
                            } else {
                                break;
                            }
                        }
                    }
                };
                // 4a. Query-matching unseen defs first (up to 70% of outline cap if very numerous).
                let q_cap = if normal.is_empty() && containers.is_empty() {
                    eff_outline_cap
                } else {
                    hdr_str.len() + ((eff_outline_cap.saturating_sub(hdr_str.len())) * 7) / 10
                };
                pack_proportionally(&q_matched, q_cap, &mut ob, &mut picked_defs);
                // 4b. Container-only defs capped at <=50% of remaining budget when `normal` defs exist.
                let cont_cap = if normal.is_empty() {
                    eff_outline_cap
                } else {
                    ob + (eff_outline_cap.saturating_sub(ob)) / 2
                };
                pack_proportionally(&containers, cont_cap, &mut ob, &mut picked_defs);
                // 4c. Remaining `normal` (`def`/`fn`) defs fill remaining budget proportionally across file.
                pack_proportionally(&normal, eff_outline_cap, &mut ob, &mut picked_defs);
                if !picked_defs.is_empty() {
                    picked_defs.sort_unstable();
                    let mut outline = String::from(hdr_str);
                    for i in picked_defs {
                        outline.push_str(&entry_for(i));
                    }
                    let outline_rendered = outline.trim_end_matches('\n');
                    if !body.is_empty() {
                        body.push_str("\n\n");
                    }
                    body.push_str(outline_rendered);
                }
            }
        }

        Ok((join_with_strict_budget(&body, footer, budget), slices))
    }

    /// Explicit summary of repeated diagnostics. Only handles recent indexed
    /// bash archives and never falls back to a different artifact.
    pub fn failure_groups(
        &mut self,
        aid: u32,
        offset: usize,
        budget: usize,
    ) -> Result<FailurePage, String> {
        self.diagnostic_page(aid, offset, budget, FailureView::Examples)
    }

    /// A short index is for navigation. Only the full view returns evidence bundles.
    pub fn failure_index(
        &mut self,
        aid: u32,
        offset: usize,
        budget: usize,
    ) -> Result<FailurePage, String> {
        self.diagnostic_page(aid, offset, budget, FailureView::Index)
    }

    pub fn diagnostic_page(
        &mut self,
        aid: u32,
        offset: usize,
        budget: usize,
        view: FailureView,
    ) -> Result<FailurePage, String> {
        if !(512..=16_384).contains(&budget) {
            return Err("failure_groups requires 512 to 16384 bytes".to_string());
        }
        let t0 = Instant::now();
        let index = self.test_indexes.get(&aid).ok_or_else(|| {
            "No complete recent test index for this artifact. Use archive_query.".to_string()
        })?;
        let art = self
            .artifacts
            .iter()
            .find(|a| a.meta.artifact_id == aid)
            .ok_or_else(|| "Archive no longer available".to_string())?;
        if art.meta.tool_name != "bash" || art.meta.raw_bytes > 10 * 1024 * 1024 {
            return Err("Grouping is limited to bash test runs of at most 10 MiB.".to_string());
        }
        self.query_count += 1;
        let mut page = index.failure_page(art, offset, budget, view)?;
        page.elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        Ok(page)
    }

    pub fn query(&mut self, mut req: QueryRequest) -> Result<QueryResponse, String> {
        let t0 = Instant::now();
        self.query_count += 1;

        let target_artifacts: Vec<&ByteArtifact> = match req.artifact_id {
            Some(aid) => self
                .artifacts
                .iter()
                .filter(|a| a.meta.artifact_id == aid)
                .collect(),
            None => self.artifacts.iter().rev().collect(), // newest-first
        };

        if target_artifacts.is_empty() {
            let msg = match req.artifact_id {
                Some(aid) => format!("No archived artifact with artifact_id={aid}."),
                None => "Session archive is empty.".to_string(),
            };
            let formatted = truncate_utf8_head(&msg, req.budget_bytes).to_string();
            return Ok(QueryResponse {
                output_bytes: formatted.len(),
                formatted_text: formatted,
                matches: Vec::new(),
                test: None,
                test_directory: None,
                blocks_pruned: 0,
                blocks_decoded: 0,
                elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
            });
        }

        let budget = req.budget_bytes;
        let mut all_slices: Vec<SliceResult> = Vec::new();
        let mut total_pruned = 0usize;
        let mut total_decoded = 0usize;
        let mut linked_context = 0;
        let mut directory = None;
        let mut loaded = None;
        let stored = req.artifact_id.and_then(|id| self.test_indexes.get(&id));
        // The title is only an alternate key. Resolve the unique occurrence
        // inside this artifact, then require the ordinary canonical record at
        // exactly those two source lines after fitting the output budget.
        let by_title = req.mode == "test_title";
        let mut title_line = None;
        if by_title {
            req.mode = "test_record".into();
            let text = std::mem::take(&mut req.query);
            if let Some(index) = stored.filter(|_| !req.ignore_case && budget>=512) {
                let (pair, decoded) = index.title_key(target_artifacts[0], &text)?;
                total_decoded += decoded;
                if let Some((id, n)) = pair {
                    req.query = id;
                    title_line = Some(n);
                }
            }
        }

        match req.mode.as_str() {
            "slice" => {
                let art = target_artifacts[0];
                let payload_cap = budget.saturating_sub(160).max(64).min(budget);
                let sl = if let (Some(ls), le_opt) = (req.line_start, req.line_end) {
                    let le = le_opt.unwrap_or_else(|| ls.saturating_add(120));
                    art.slice_by_lines(ls, le, payload_cap)?
                } else {
                    let bs = req.byte_start.unwrap_or(0);
                    let be = req.byte_end.unwrap_or_else(|| bs.saturating_add(payload_cap));
                    art.slice_by_bytes(bs, be, payload_cap)?
                };
                total_decoded += 1;
                all_slices.push(sl);
            }
            "literal" | "linked_literal" | "test_evidence" | "test_record" => {
                let mut rem = budget.saturating_sub(128);
                // Internal Pi request for exact, scoped test names. Include
                // the indexed verdict and its diagnostic first, then spend
                // the remainder on ordinary nonoverlapping literal windows.
                if req.mode != "literal" {
                    if let Some(index) = stored {
                        loaded = index.resolve(target_artifacts[0], &req, &mut directory);
                        total_decoded += directory.as_ref().and_then(|d| d.name_blocks).unwrap_or(0);
                        let index = loaded.as_ref().unwrap_or(index);
                        let (pieces, decoded) = index.fetch(target_artifacts[0], &req)?;
                        total_decoded += decoded;
                        for piece in pieces {
                            rem = rem.saturating_sub(piece.text.len() + 96);
                            all_slices.push(piece);
                        }
                    }
                }
                linked_context = all_slices.len();
                for art in &target_artifacts {
                    if rem < 64 || matches!(req.mode.as_str(), "test_evidence" | "test_record") {
                        break;
                    }
                    let (mut sls, pruned, dec) = art.search_literal_centered(
                        &req.query,
                        req.ignore_case,
                        req.window_bytes,
                        rem,
                    )?;
                    total_pruned += pruned;
                    total_decoded += dec;
                    for s in sls.drain(..) {
                        if all_slices[..linked_context].iter().any(|part| {
                            part.byte_start < s.byte_end && s.byte_start < part.byte_end
                        }) {
                            continue;
                        }
                        rem = rem.saturating_sub(s.text.len() + 80);
                        all_slices.push(s);
                        if rem < 64 {
                            break;
                        }
                    }
                }
            }
            "regex" => {
                let mut rem = budget.saturating_sub(128);
                for art in &target_artifacts {
                    if rem < 64 {
                        break;
                    }
                    let (mut sls, pruned, dec) = art.search_regex_centered(
                        &req.query,
                        req.ignore_case,
                        req.window_bytes,
                        rem,
                    )?;
                    total_pruned += pruned;
                    total_decoded += dec;
                    for s in sls.drain(..) {
                        rem = rem.saturating_sub(s.text.len() + 80);
                        all_slices.push(s);
                        if rem < 64 {
                            break;
                        }
                    }
                }
            }
            "bm25" => {
                // Score segments across target artifacts.
                let mut flat_docs: Vec<(usize, usize, String)> = Vec::new();
                for (ai, art) in target_artifacts.iter().enumerate() {
                    let segs = art.reconstruct_all_segments()?;
                    total_decoded += art.compressed_blocks.len();
                    for (si, txt) in segs.into_iter().enumerate() {
                        flat_docs.push((ai, si, txt));
                    }
                }
                let doc_refs: Vec<&str> = flat_docs.iter().map(|d| d.2.as_str()).collect();
                let ranked = score_segments_bm25(&req.query, &doc_refs, "query");
                let mut rem = budget.saturating_sub(128);
                for (flat_idx, score) in ranked {
                    if rem < 64 || (score <= 0.0 && !all_slices.is_empty()) {
                        break;
                    }
                    let (ai, si, ref full) = flat_docs[flat_idx];
                    let art = target_artifacts[ai];
                    let seg = &art.segments[si];
                    let cap = rem.saturating_sub(80).min(req.window_bytes.max(2048));
                    if cap < 32 {
                        break;
                    }
                    let slice_str = truncate_utf8_head(full, cap);
                    rem = rem.saturating_sub(slice_str.len() + 80);
                    all_slices.push(SliceResult {
                        artifact_id: art.meta.artifact_id,
                        seg_id: seg.seg_id,
                        byte_start: seg.byte_start,
                        byte_end: seg.byte_start + slice_str.len(),
                        line_start: seg.line_start,
                        line_end: seg.line_start + shown_line_delta(slice_str),
                        total_bytes: art.meta.raw_bytes,
                        truncated_left: seg.byte_start > 0,
                        truncated_right: seg.byte_start + slice_str.len() < art.meta.raw_bytes,
                        text: slice_str.to_string(),
                    });
                    if all_slices.len() >= 8 {
                        break;
                    }
                }
            }
            other => {
                return Err(format!(
                    "unsupported query mode '{other}': expected literal|regex|bm25|slice"
                ));
            }
        }

        let formatted_text = if all_slices.is_empty() {
            truncate_utf8_head("No matches found in session archive.", budget).to_string()
        } else {
            let mut out = String::new();
            let mut emitted = 0;
            for s in &mut all_slices {
                let sep = if out.is_empty() { "" } else { "\n\n" };
                let room = budget.saturating_sub(out.len() + sep.len());
                let art = &self.artifacts[s.artifact_id as usize - 1];
                let Some(label) = fit_query_window(s, &req, art, room, out.is_empty()) else {
                    break;
                };
                out.push_str(sep);
                out.push_str(&label);
                out.push_str(&s.text);
                emitted += 1;
            }
            all_slices.truncate(emitted);
            out
        };

        let output_bytes = formatted_text.len();
        if linked_context > 0 && req.mode == "linked_literal" {
            // Related source locations aid interpretation but are not
            // themselves literal matches. Keep Pi's match count honest.
            all_slices.retain(|s| s.text.contains(&req.query));
        }
        debug_assert!(output_bytes <= budget);
        // Grade delivery *after* fit_query_window. A clipped diagnostic must
        // never be used as authority to replace the original preview.
        let test = if req.mode == "test_record" {
            loaded.as_ref().or(stored)
                .and_then(|index| index.delivered(&req, &all_slices))
                .filter(|record| !by_title || (title_line == Some(record.verdict)
                    && record.identity.checked_add(1)==title_line))
        } else {
            None
        };
        Ok(QueryResponse {
            formatted_text,
            output_bytes,
            matches: all_slices,
            test,
            test_directory: directory,
            blocks_pruned: total_pruned,
            blocks_decoded: total_decoded,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        })
    }

    pub fn get_chunks(&self, artifact_id: u32, max_bytes: usize) -> Result<Vec<ChunkInfo>, String> {
        let art = self
            .artifacts
            .iter()
            .find(|a| a.meta.artifact_id == artifact_id)
            .ok_or_else(|| format!("artifact_id={artifact_id} not found"))?;
        let texts = art.reconstruct_all_segments()?;
        let mut out = Vec::new();
        let mut used = 0usize;
        for (seg, text) in art.segments.iter().zip(texts.into_iter()) {
            if used >= max_bytes && !out.is_empty() {
                break;
            }
            let take = truncate_utf8_head(&text, max_bytes.saturating_sub(used)).to_string();
            used += take.len();
            out.push(ChunkInfo {
                artifact_id,
                seg_id: seg.seg_id,
                byte_start: seg.byte_start,
                byte_end: seg.byte_start + take.len(),
                line_start: seg.line_start,
                line_end: seg.line_end,
                text: take,
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn centered_slice_finds_hit_at_col_50000_in_minified_line() {
        let mut line = "a=1;".repeat(15_000); // 60,000 bytes
        let needle = "TARGET_CONFIG_SECRET_KEY=42991";
        let pos = 50_000;
        line.replace_range(pos..pos + needle.len(), needle);
        let (s, e, text) = slice_centered_utf8(line.as_bytes(), pos, pos + needle.len(), 500);
        assert!(text.len() <= 500);
        assert!(text.contains(needle), "match must be visible in centered window");
        assert!(s < pos && e > pos + needle.len());
    }

    #[test]
    fn merged_submatches_handles_cjk_emoji_and_stays_under_budget() {
        let prefix = "中文测试😀".repeat(80);
        let mid = "FIND_ME_1";
        let gap = "padding_text_".repeat(50);
        let mid2 = "FIND_ME_2";
        let suffix = "结束🚀".repeat(80);
        let full = format!("{prefix}{mid}{gap}{mid2}{suffix}");
        let p1 = full.find(mid).unwrap();
        let p2 = full.find(mid2).unwrap();
        let (rendered, _, _, was_trunc) = slice_merged_submatches_utf8(
            full.as_bytes(),
            &[(p1, p1 + mid.len()), (p2, p2 + mid2.len())],
            120,
            300,
        );
        assert!(was_trunc);
        assert!(rendered.len() <= 300);
        assert!(rendered.contains(mid));
        assert!(std::str::from_utf8(rendered.as_bytes()).is_ok());
    }

    proptest! {
        #[test]
        fn prop_slice_centered_utf8_never_splits_codepoints_or_exceeds_budget(
            s in "[a-zA-Z0-9_ \n\u{4e2d}\u{6587}\u{1f600}\u{00e9}]{0,400}",
            raw_m_start in 0usize..500,
            raw_m_len in 0usize..80,
            win in 0usize..250,
        ) {
            let bytes = s.as_bytes();
            let ms = raw_m_start.min(bytes.len());
            let me = (ms + raw_m_len).min(bytes.len());
            let (st, en, out) = slice_centered_utf8(bytes, ms, me, win);
            prop_assert!(st <= en);
            prop_assert!(en <= bytes.len());
            prop_assert!(s.is_char_boundary(st));
            prop_assert!(s.is_char_boundary(en));
            prop_assert_eq!(out.as_bytes(), &bytes[st..en]);
            prop_assert!(out.len() <= win);

            let aligned_ms = floor_utf8_boundary(bytes, ms);
            let aligned_me = ceil_utf8_boundary(bytes, me.max(aligned_ms));
            if aligned_me - aligned_ms <= win && !bytes.is_empty() && win > 0 {
                prop_assert!(st <= aligned_ms && en >= aligned_me);
            }
        }
    }

    #[test]
    fn azb_roundtrip_mgbf_pruning_and_corruption_detection() {
        // Build a >260 KB text (>= 5 blocks) so MGBF activates!
        let mut text = String::new();
        for i in 0..4500 {
            if i == 2222 {
                text.push_str("line 2222: UNIQUE_XYZ_NEEDLE_778899 found here\n");
            } else {
                text.push_str(&format!(
                    "line {i:04}: standard diagnostic output payload padding abcdefghijklmnop\n"
                ));
            }
        }
        let (art, bytes) = ByteArtifact::build(1, "bash", "pytest", &text, 0).expect("build");
        assert!(art.mgbf.is_some(), "expected MGBF on multi-block artifact");
        assert!(
            bytes.len() < text.len() / 3,
            "expected >3x compression: raw={} comp={}",
            text.len(),
            bytes.len()
        );

        let decoded = ByteArtifact::decode_from_bytes(&bytes).expect("decode");
        assert_eq!(decoded.meta.raw_bytes, text.len());
        let (hits, pruned, blk_dec) = decoded
            .search_literal_centered("UNIQUE_XYZ_NEEDLE_778899", false, 200, 4096)
            .expect("literal search");
        assert_eq!(hits.len(), 1);
        assert!(hits[0].text.contains("UNIQUE_XYZ_NEEDLE_778899"));
        assert!(
            hits[0].line_start <= 2223 && hits[0].line_end >= 2223,
            "expected centered window covering line 2223, got {}-{}",
            hits[0].line_start,
            hits[0].line_end
        );
        assert!(pruned >= 3, "expected MGBF to prune most blocks, pruned={pruned}");
        assert!(blk_dec <= 2, "expected <=2 blocks decoded, got {blk_dec}");

        // Regex search finds the same line.
        let (rhits, _, _) = decoded
            .search_regex_centered(r"UNIQUE_XYZ_\w+_\d+", false, 200, 4096)
            .expect("regex search");
        assert_eq!(rhits.len(), 1);
        assert!(rhits[0].text.contains("UNIQUE_XYZ_NEEDLE_778899"));

        // Coordinate slice by line & byte returns exact verbatim content.
        let lslice = decoded.slice_by_lines(2223, 2223, 1024).expect("line slice");
        assert_eq!(
            lslice.text,
            "line 2222: UNIQUE_XYZ_NEEDLE_778899 found here\n"
        );
        let bslice = decoded
            .slice_by_bytes(lslice.byte_start, lslice.byte_end, 1024)
            .expect("byte slice");
        assert_eq!(bslice.text, lslice.text);

        // Corruption detection via Blake3.
        let mut bad = bytes.clone();
        bad[20] ^= 0xFF;
        assert!(ByteArtifact::decode_from_bytes(&bad).is_err());
    }

    #[test]
    fn session_store_enforces_strict_budget_under_200_file_grep_overflow() {
        let dir = std::env::temp_dir().join(format!(
            "azb_test_grep_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut store = ByteSessionStore::new(&dir).expect("store");

        let mut grep_matches = Vec::new();
        let mut raw = String::new();
        for i in 0..200 {
            let file = format!("packages/very/deeply/nested/module_{i:03}/component_{i:03}.ts");
            let line = format!("export const handler_{i} = () => {{ /* {} */ return {i}; }};", "x".repeat(800));
            let pos = line.find("handler_").unwrap();
            raw.push_str(&format!("{file}:10: {line}\n"));
            grep_matches.push(GrepMatchInput {
                file,
                line_number: 10,
                text: line,
                is_match: true,
                submatches: vec![(pos, pos + 11)],
            });
        }

        let budget = 2048;
        let resp = store
            .ingest_and_select(IngestRequest {
                tool: "grep".into(),
                source: "handler_".into(),
                raw_text: raw,
                query: "handler_150".into(),
                mode: "bm25".into(),
                budget_bytes: budget,
                grep_window_bytes: 200,
                grep_matches,
                has_explicit_focus: false,
                outline_bytes: 0,
            })
            .expect("ingest");

        assert!(
            resp.preview_text.len() <= budget,
            "preview exceeded budget: {} > {}",
            resp.preview_text.len(),
            budget
        );
        assert!(resp.compressed_bytes < resp.raw_bytes);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn slice_by_bytes_trims_truncated_trailing_multibyte_utf8_cleanly() {
        let text = "a中文测试😀xyz";
        let (art, _) = ByteArtifact::build(1, "read", "utf8.txt", text, 0).expect("build");
        // Byte 0='a', bytes 1..4='中'. budget=2 slices [0x61, 0xE4] -> must trim to "a" (1 byte, zero U+FFFD).
        let sl = art.slice_by_bytes(0, 100, 2).expect("slice");
        assert_eq!(sl.text, "a");
        assert!(sl.text.len() <= 2);
        assert!(!sl.text.contains('\u{FFFD}'));
        assert_eq!(sl.byte_end, sl.byte_start + sl.text.len());
    }

    #[test]
    fn mgbf_whole_block_and_64kb_seam_find_straddling_literal_regex_and_ignore_case() {
        // 300 KB single line (>4 blocks so MGBF is active).
        let mut s = "x".repeat(300_000);
        // Place a needle right across the 12 KB intra-block segment boundary (offset 12288).
        let intra = "INTRA_SEAM_NEEDLE_12K";
        let p12 = TARGET_SEGMENT_BYTES - 8;
        s.replace_range(p12..p12 + intra.len(), intra);

        // Place an earlier copy right before the 64 KB block seam AND a straddling copy right across 64 KB!
        // Note: each block holds 5 * 12 KB = 60 KB (61,440 bytes) for giant lines!
        let seam_needle = "CROSS_BLOCK_SEAM_64K";
        let blk_edge = 5 * TARGET_SEGMENT_BYTES; // 61,440 = exact block 0 -> block 1 seam!
        let pre_pos = blk_edge - 60;
        let straddle_pos = blk_edge - 8;
        s.replace_range(pre_pos..pre_pos + seam_needle.len(), seam_needle);
        s.replace_range(straddle_pos..straddle_pos + seam_needle.len(), seam_needle);

        let (art, _) = ByteArtifact::build(1, "read", "giant.min.js", &s, 0).expect("build");
        assert!(art.mgbf.is_some());

        // 1. Intra-block 12 KB seam must NOT be pruned by MGBF!
        let (hits_12k, _, _) = art
            .search_literal_centered(intra, false, 120, 2048)
            .expect("intra");
        assert!(
            hits_12k.iter().any(|h| h.text.contains(intra)),
            "MGBF falsely pruned intra-block 12 KB seam hit!"
        );

        // 2. Cross-block seam hit MUST be found even when an earlier hit sits 60 bytes before the edge!
        let (hits_64k, _, _) = art
            .search_literal_centered(seam_needle, false, 80, 4096)
            .expect("seam lit");
        assert!(
            hits_64k
                .iter()
                .any(|h| h.byte_start <= straddle_pos && h.byte_end >= straddle_pos + seam_needle.len()),
            "literal search missed 64K cross-block seam hit: {:?}",
            hits_64k
        );

        // 3. Regex AND ignore_case literal must ALSO find the straddling match!
        let (hits_re, _, _) = art
            .search_regex_centered(r"cross_block_seam_\d+k", true, 80, 4096)
            .expect("seam regex");
        assert!(
            hits_re
                .iter()
                .any(|h| h.byte_start <= straddle_pos && h.byte_end >= straddle_pos + seam_needle.len()),
            "regex search missed 64K cross-block seam hit: {:?}",
            hits_re
        );
    }

    #[test]
    fn grep_redacts_secrets_in_sensitive_files_and_naive_caps_lines_to_500() {
        let dir = std::env::temp_dir().join(format!("azb_test_sec_grep_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut store = ByteSessionStore::new(&dir).expect("store");

        let secret_line = format!(
            "OPENAI_API_KEY=real_live_secret_998877665544 {}",
            "z".repeat(800)
        );
        let resp = store
            .ingest_and_select(IngestRequest {
                tool: "grep".into(),
                source: "OPENAI_API_KEY".into(),
                raw_text: format!(".env:1: {secret_line}"),
                query: "OPENAI_API_KEY".into(),
                mode: "bm25".into(),
                budget_bytes: 2048,
                grep_window_bytes: 200,
                grep_matches: vec![GrepMatchInput {
                    file: ".env".into(),
                    line_number: 1,
                    text: secret_line.clone(),
                    is_match: true,
                    submatches: vec![(0, 14)],
                }],
                has_explicit_focus: false,
                outline_bytes: 0,
            })
            .expect("ingest grep env");
        assert!(resp.redactions >= 1);
        assert!(!resp.preview_text.contains("real_live_secret_998877665544"));
        let q = store
            .query(QueryRequest {
                mode: "literal".into(),
                query: "real_live_secret_998877665544".into(),
                artifact_id: Some(resp.artifact_id),
                byte_start: None,
                byte_end: None,
                line_start: None,
                line_end: None,
                window_bytes: 200,
                budget_bytes: 1024,
                ignore_case: false,
            })
            .expect("query");
        assert!(q.matches.is_empty(), "secret leaked into stored .azb!");

        // Calibrated az_naive grep caps a 2000-char line to 500 chars + suffix.
        let long_line = "a".repeat(2000);
        let naive = store
            .ingest_and_select(IngestRequest {
                tool: "grep".into(),
                source: "a".into(),
                raw_text: format!("bundle.js:1: {long_line}"),
                query: "a".into(),
                mode: "naive".into(),
                budget_bytes: 12288,
                grep_window_bytes: 500,
                grep_matches: vec![GrepMatchInput {
                    file: "bundle.js".into(),
                    line_number: 1,
                    text: long_line,
                    is_match: true,
                    submatches: vec![(1500, 1501)],
                }],
                has_explicit_focus: false,
                outline_bytes: 0,
            })
            .expect("naive grep");
        assert!(naive.preview_text.contains("... [truncated]"));
        assert!(naive.preview_text.len() < 1000, "naive grep should not dump 12 KB of line 1");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn slice_merged_submatches_renders_multiple_distant_hits_under_500b() {
        let mut line = "a".repeat(80);
        let pos1 = line.len();
        line.push_str("TARGET_SYM_ONE");
        line.push_str(&"b".repeat(1500));
        let pos2 = line.len();
        line.push_str("TARGET_SYM_TWO");
        line.push_str(&"c".repeat(400));

        let (rendered, _, _, trunc) = slice_merged_submatches_utf8(
            line.as_bytes(),
            &[(pos1, pos1 + 14), (pos2, pos2 + 14)],
            500,
            500,
        );
        assert!(trunc);
        assert!(rendered.len() <= 500);
        assert!(rendered.contains("TARGET_SYM_ONE"), "missed submatch #1: {rendered}");
        assert!(rendered.contains("TARGET_SYM_TWO"), "missed submatch #2: {rendered}");
    }

    #[test]
    fn bash_smart_preview_preserves_tail_and_errors_without_job_poisoning() {
        let dir = std::env::temp_dir().join(format!("azb_test_bash_p16_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut store = ByteSessionStore::new(&dir).expect("store");

        let mut log = String::new();
        // Segment 0: runner banner repeating job tokens heavily
        for i in 0..80 {
            log.push_str(&format!("setup cargo ubuntu-latest all-crates features step {i}\n"));
        }
        for i in 0..400 {
            log.push_str(&format!("info compiling crate_{i:04} ok {}\n", "x".repeat(60)));
        }
        // Mid-stream Rust compile error with caret-escaped ANSI
        log.push_str("^[[31merror[E0308]^[[0m: mismatched types in macros_type_mismatch.rs:5\n");
        log.push_str("  --> tests/fail/macros_type_mismatch.rs:5:12\n");
        for i in 0..400 {
            log.push_str(&format!("info running worker_{i:04} ok {}\n", "y".repeat(60)));
        }
        // Late failure summary 4 KB before EOF (would have been cut off by old 2.4 KB cap!)
        log.push_str("FAILED tests-build::macros compile_fail_full\n");
        for i in 0..55 {
            log.push_str(&format!("cleanup line {i:03} {}\n", "z".repeat(60)));
        }

        let resp = store
            .ingest_and_select(IngestRequest {
                tool: "bash".into(),
                source: "cargo test --all-features".into(),
                raw_text: log,
                query: "cargo ubuntu-latest all-crates features".into(),
                mode: "bm25".into(),
                budget_bytes: 12_288,
                grep_window_bytes: 500,
                grep_matches: vec![],
                has_explicit_focus: false,
                outline_bytes: 0,
            })
            .expect("ingest bash");
        assert!(resp.preview_bytes <= 12_288);
        assert!(resp.preview_text.contains("error[E0308]"), "mid-stream error missing");
        assert!(
            resp.preview_text.contains("FAILED tests-build::macros compile_fail_full"),
            "late error 4KB before EOF missing (tail starved!)"
        );
        assert!(resp.preview_bytes >= 9_000, "budget under-utilized: {}", resp.preview_bytes);

        // Non-error bash log with specific audit token still surfaces query match!
        let mut audit = String::new();
        for i in 0..300 {
            audit.push_str(&format!("heartbeat ok step={i:04} {}\n", "p".repeat(60)));
        }
        audit.push_str("EPHEMERAL_RUN_TOKEN=AUDIT_9402_ZETA\n");
        for i in 300..900 {
            audit.push_str(&format!("teardown ok step={i:04} {}\n", "q".repeat(60)));
        }
        let resp2 = store
            .ingest_and_select(IngestRequest {
                tool: "bash".into(),
                source: "python scripts/emit_audit.py --phase 1".into(),
                raw_text: audit,
                query: "find EPHEMERAL_RUN_TOKEN from emit_audit".into(),
                mode: "bm25".into(),
                budget_bytes: 12_288,
                grep_window_bytes: 500,
                grep_matches: vec![],
                has_explicit_focus: false,
                outline_bytes: 0,
            })
            .expect("ingest non-error bash");
        assert!(resp2.preview_text.contains("AUDIT_9402_ZETA"), "non-error query fallback missed");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_fine_bm25_packs_multiple_small_functions_and_optional_outline() {
        let dir = std::env::temp_dir().join(format!("azb_test_read_p16_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut store = ByteSessionStore::new(&dir).expect("store");

        let mut code = String::from("# Module header\nimport os\n\n");
        for i in 0..120 {
            code.push_str(&format!("def filler_func_{i:03}(x):\n"));
            for j in 0..12 {
                code.push_str(&format!("    v{j} = x + {i} + {j} # padding line here\n"));
            }
            code.push('\n');
        }
        // Put 3 separate candidate functions across the file
        code.push_str("def compute_invoice_discount(amount, tier):\n    return amount * 0.1 if tier == 'vip' else 0\n\n");
        for i in 120..200 {
            code.push_str(&format!("def filler_func_{i:03}(x):\n    return x * {i}\n\n"));
        }
        code.push_str("def apply_grace_penalty_ledger(days, tier):\n    GRACE_CODE = 'GC_777'\n    return days * 5\n\n");

        let resp = store
            .ingest_and_select(IngestRequest {
                tool: "read".into(),
                source: "src/billing.py".into(),
                raw_text: code,
                query: "The invoice discount and grace penalty ledger calculation has a bug".into(),
                mode: "bm25".into(),
                budget_bytes: 12_288,
                grep_window_bytes: 500,
                grep_matches: vec![],
                has_explicit_focus: false,
                outline_bytes: 2048,
            })
            .expect("ingest read");
        assert!(resp.preview_bytes <= 12_288);
        assert!(resp.preview_text.contains("compute_invoice_discount"));
        assert!(resp.preview_text.contains("apply_grace_penalty_ledger"));
        assert!(resp.preview_text.contains("--- [Symbol Outline] ---"));
        assert!(resp.slices.len() >= 3, "expected >=3 fine slices packed, got {}", resp.slices.len());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn span_header_len_matches_exact_formatted_header_len() {
        for &(aid, seg, ls, le, bs, be) in &[
            (1u32, 0u32, 1u32, 1u32, 0usize, 5usize),
            (42, 17, 123, 456, 98765, 10485760),
            (9999, 999, 100000, 100500, 12345678, 12349999),
        ] {
            let formatted = format!(
                "--- [artifact_id={aid} seg={seg} lines={ls}-{le} bytes={bs}..{be}] ---\n"
            );
            assert_eq!(
                ByteSessionStore::span_header_len(aid, seg, ls, le, bs, be),
                formatted.len()
            );
        }
    }

    #[test]
    fn crlf_read_preserves_internal_crlf_without_dangling_cr_at_span_boundaries() {
        let dir = std::env::temp_dir().join(format!("azb_test_crlf_p16_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut store = ByteSessionStore::new(&dir).expect("store");

        let mut code = String::from("# header\r\nimport os\r\n\r\n");
        for i in 0..160 {
            code.push_str(&format!(
                "def filler_crlf_{i:03}(x):\r\n    return x + {i} # padding padding padding\r\n\r\n"
            ));
        }
        code.push_str("def target_crlf_reconciler(val):\r\n    return val * 99\r\n\r\n");

        let resp = store
            .ingest_and_select(IngestRequest {
                tool: "read".into(),
                source: "src/win.py".into(),
                raw_text: code,
                query: "fix target_crlf_reconciler calculation".into(),
                mode: "bm25".into(),
                budget_bytes: 12_288,
                grep_window_bytes: 500,
                grep_matches: vec![],
                has_explicit_focus: false,
                outline_bytes: 0,
            })
            .expect("ingest crlf read");
        assert!(resp.preview_text.contains("target_crlf_reconciler"));
        for sl in &resp.slices {
            assert!(!sl.text.ends_with('\r'), "dangling bare CR at end of slice: {:?}", sl.text);
            if sl.line_end > sl.line_start {
                assert!(sl.text.contains("\r\n"), "internal CRLF must be preserved verbatim");
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_giant_minified_line_after_license_header_is_centered_and_bounded() {
        let dir = std::env::temp_dir().join(format!("azb_test_giant_after_hdr_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut store = ByteSessionStore::new(&dir).expect("store");

        let mut js = String::new();
        for i in 0..8 {
            js.push_str(&format!("// License header line {i}\n"));
        }
        js.push_str(&"a=1;".repeat(8000));
        js.push_str("function resolveQuantumVoucherChecksum(x){return x+42;}");
        js.push_str(&"b=2;".repeat(8000));
        js.push('\n');

        let resp = store
            .ingest_and_select(IngestRequest {
                tool: "read".into(),
                source: "dist/bundle.min.js".into(),
                raw_text: js,
                query: "inspect resolveQuantumVoucherChecksum".into(),
                mode: "bm25".into(),
                budget_bytes: 8_192,
                grep_window_bytes: 500,
                grep_matches: vec![],
                has_explicit_focus: false,
                outline_bytes: 0,
            })
            .expect("ingest giant after header");
        assert!(resp.preview_bytes <= 8_192);
        assert!(
            resp.preview_text.contains("resolveQuantumVoucherChecksum"),
            "giant minified line after 8-line header must be centered and surfaced"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bash_backfill_merges_across_adjacent_error_window_and_honors_short_explicit_focus() {
        let dir = std::env::temp_dir().join(format!("azb_test_bash_backfill_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut store = ByteSessionStore::new(&dir).expect("store");

        let mut log = String::new();
        for i in 0..600 {
            log.push_str(&format!("step {i:04} ok {}\n", "p".repeat(80)));
        }
        // Single error placed right above the 50% tail mark (~25 KB from EOF on 50 KB budget)
        log.push_str("error[E0599]: no method named `db_flush` found\n");
        for i in 0..270 {
            log.push_str(&format!("tail line {i:04} {}\n", "t".repeat(80)));
        }
        let resp = store
            .ingest_and_select(IngestRequest {
                tool: "bash".into(),
                source: "cargo test".into(),
                raw_text: log,
                query: "".into(),
                mode: "bm25".into(),
                budget_bytes: 51_200,
                grep_window_bytes: 500,
                grep_matches: vec![],
                has_explicit_focus: false,
                outline_bytes: 0,
            })
            .expect("ingest backfill");
        assert!(resp.preview_bytes <= 51_200);
        assert!(
            resp.preview_bytes >= 46_000,
            "backfill must merge across adjacent error window instead of wasting budget (got {} B)",
            resp.preview_bytes
        );

        // Explicit 2-char focus ("db") must not be silently dropped by len>=3 filter.
        let mut log2 = String::new();
        for i in 0..150 {
            log2.push_str(&format!("noise line {i:04} {}\n", "n".repeat(70)));
        }
        log2.push_str("MIGRATION_CHECK: db pool ready at port 5432\n");
        for i in 150..500 {
            log2.push_str(&format!("after line {i:04} {}\n", "m".repeat(70)));
        }
        log2.push_str("error: unrelated tail failure\n");
        let resp2 = store
            .ingest_and_select(IngestRequest {
                tool: "bash".into(),
                source: "run.sh".into(),
                raw_text: log2,
                query: "db".into(),
                mode: "bm25".into(),
                budget_bytes: 12_288,
                grep_window_bytes: 500,
                grep_matches: vec![],
                has_explicit_focus: true,
                outline_bytes: 0,
            })
            .expect("ingest explicit short focus");
        assert!(resp2.preview_text.contains("MIGRATION_CHECK: db pool ready"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bash_selector_v2_dedups_error_flood_filters_meta_focus_and_emits_error_scan() {
        let dir = std::env::temp_dir().join(format!("azb_test_bash_v2_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut store = ByteSessionStore::new(&dir).expect("store");

        let mut log = String::new();
        for i in 0..120 {
            log.push_str(&format!("build step {i:04} ok {}\n", "a".repeat(60)));
        }
        // Genuine root cause early in log
        log.push_str("WARNING: DATA RACE\n");
        log.push_str("Write at 0x00c000123456 by goroutine 42:\n");
        log.push_str("  pkg/sync/cache.go:88 +0x1a4\n");
        for i in 0..120 {
            log.push_str(&format!("mid step {i:04} ok {}\n", "b".repeat(60)));
        }
        // Flood of 40 repetitive tar errors (later in log AND continuing into tail)
        for i in 0..40 {
            log.push_str(&format!(
                "2025-05-01T12:00:{:02}Z ##[error]/usr/bin/tar: pkg/file_{i:03}.go: Cannot open: File exists\n",
                i % 60
            ));
            for j in 0..8 {
                log.push_str(&format!("unpack detail {i}_{j} {}\n", "c".repeat(55)));
            }
        }

        let resp = store
            .ingest_and_select(IngestRequest {
                tool: "bash".into(),
                source: "go test -race ./...".into(),
                raw_text: log,
                query: "failing test or error message".into(),
                mode: "bm25".into(),
                budget_bytes: 12_288,
                grep_window_bytes: 500,
                grep_matches: vec![],
                has_explicit_focus: true,
                outline_bytes: 0,
            })
            .expect("ingest bash v2");

        assert!(resp.preview_bytes <= 12_288, "budget overflow: {}", resp.preview_bytes);
        assert!(
            resp.preview_text.contains("WARNING: DATA RACE"),
            "distinct root cause must not be starved by 40 repetitive tar errors"
        );
        assert!(
            resp.preview_text.contains("pkg/sync/cache.go:88"),
            "root cause traceback line must survive"
        );
        assert!(
            resp.preview_text.contains("[Error scan:"),
            "exhaustive error scan footer must be present: {}",
            &resp.preview_text[resp.preview_text.len().saturating_sub(300)..]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bash_selector_v2_prefers_tier1_verdict_over_expected_timeout_noise() {
        let dir = std::env::temp_dir().join(format!("azb_test_bash_tier1_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut store = ByteSessionStore::new(&dir).expect("store");

        let mut log = String::new();
        for i in 0..100 {
            log.push_str(&format!("run {i:03} ok {}\n", "x".repeat(60)));
        }
        // Genuine Tier-1 Ginkgo failure early in log
        log.push_str("• [FAILED] [0.015 seconds]\n");
        log.push_str("PubSub reconnect drops subscriber_channel_991\n");
        log.push_str("FAIL! -- 1223 Passed | 1 Failed | 0 Pending\n");
        for i in 0..350 {
            if i % 15 == 0 {
                log.push_str("INFO: client timed out as expected: context deadline exceeded\n");
            } else if i % 23 == 0 {
                log.push_str("dial tcp 127.0.0.1:6379: context deadline exceeded\n");
            } else {
                log.push_str(&format!("passing test {i:03} ok {}\n", "y".repeat(65)));
            }
        }

        let resp = store
            .ingest_and_select(IngestRequest {
                tool: "bash".into(),
                source: "go test ./...".into(),
                raw_text: log,
                query: "".into(),
                mode: "bm25".into(),
                budget_bytes: 12_288,
                grep_window_bytes: 500,
                grep_matches: vec![],
                has_explicit_focus: false,
                outline_bytes: 0,
            })
            .expect("ingest tier1");

        assert!(resp.preview_bytes <= 12_288);
        assert!(
            resp.preview_text.contains("subscriber_channel_991"),
            "Tier-1 Ginkgo failure must beat trailing expected-timeout / deadline lines"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn grep_overflow_drops_zero_score_padding_and_reports_showing_counts() {
        let dir = std::env::temp_dir().join(format!("azb_test_grep_lean_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut store = ByteSessionStore::new(&dir).expect("store");

        let mut matches = Vec::new();
        let mut raw_lines = String::new();
        for i in 0..200usize {
            let file = format!("src/mod_{:02}.py", i % 10);
            let text = if i == 137 {
                "def calculate_tax_rate(request): return compute_vat(request)".to_string()
            } else if i == 172 {
                "tax_val = calculate_tax_rate(request) # billing hook".to_string()
            } else {
                format!("val_{i} = handle_generic(request, idx={i}) # unrelated boilerplate line")
            };
            let pos = text.find("request").unwrap();
            raw_lines.push_str(&format!("{file}:{}: {text}\n", i + 1));
            matches.push(GrepMatchInput {
                file,
                line_number: (i + 1) as u32,
                text,
                is_match: true,
                submatches: vec![(pos, pos + 7)],
            });
        }

        let resp = store
            .ingest_and_select(IngestRequest {
                tool: "grep".into(),
                source: ".".into(),
                raw_text: raw_lines,
                query: "Where is calculate_tax_rate called for request billing".into(),
                mode: "bm25".into(),
                budget_bytes: 12_288,
                grep_window_bytes: 500,
                grep_matches: matches,
                has_explicit_focus: false,
                outline_bytes: 0,
            })
            .expect("ingest grep lean");

        assert!(resp.preview_bytes <= 12_288);
        assert!(
            resp.preview_bytes < 2_500,
            "zero-score grep padding must be dropped instead of stuffing 12KB (got {} B)",
            resp.preview_bytes
        );
        assert!(resp.preview_text.contains("def calculate_tax_rate(request)"));
        assert!(resp.preview_text.contains("billing hook"));
        assert!(
            resp.preview_text.contains("(showing "),
            "multi-file summary should show retained/total match counts: {}",
            resp.preview_text
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_fine_bm25f_carries_enclosing_def_across_long_docstring_verbatim() {
        let dir = std::env::temp_dir().join(format!("azb_test_read_carry_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut store = ByteSessionStore::new(&dir).expect("store");

        let mut code = String::from("# Module header\nimport os\n\nclass SuperFrame:\n");
        for i in 0..80 {
            code.push_str(&format!(
                "    def decoy_{i:03}(self, x):\n        \"\"\"See also astype for unrelated helper {i}.\"\"\"\n        return x + {i}\n\n"
            ));
        }
        code.push_str("    def astype(self, dtype, copy=True):\n        \"\"\"\n");
        for j in 0..90 {
            code.push_str(&format!(
                "        Long documentation paragraph line {j:02} describing parameter details.\n"
            ));
        }
        let body_sentinel = "        return self._internal_cast_engine_991(dtype, copy=copy)";
        code.push_str("        \"\"\"\n");
        code.push_str(&format!("{body_sentinel}\n\n"));
        for i in 80..160 {
            code.push_str(&format!(
                "    def decoy_{i:03}(self, x):\n        return x * {i}\n\n"
            ));
        }

        let resp = store
            .ingest_and_select(IngestRequest {
                tool: "read".into(),
                source: "src/frame.py".into(),
                raw_text: code.clone(),
                query: "<!-- fill out template -->\n### System Info\nFix SuperFrame astype casting bug".into(),
                mode: "bm25".into(),
                budget_bytes: 12_288,
                grep_window_bytes: 500,
                grep_matches: vec![],
                has_explicit_focus: false,
                outline_bytes: 0,
            })
            .expect("ingest read carry");

        assert!(resp.preview_bytes <= 12_288);
        assert!(
            resp.preview_text.contains(body_sentinel),
            "continuation body chunk after long docstring must surface via carried-over def header"
        );
        // Every emitted slice MUST be 100% verbatim file bytes (no synthetic prepended headers in output!)
        for sl in &resp.slices {
            assert_eq!(
                &code[sl.byte_start..sl.byte_end],
                sl.text.as_str(),
                "emitted read slice must remain 100% verbatim source bytes"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bash_tier1_never_starved_by_tier3_noise_and_error_scan_reports_omitted_timeouts() {
        let dir = std::env::temp_dir().join(format!("azb_test_bash_p18_r1_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut store = ByteSessionStore::new(&dir).expect("store");

        let mut log = String::new();
        for i in 0..40 {
            log.push_str(&format!("init {i:03} {}\n", "a".repeat(60)));
        }
        // Tier-1 test failure early in log (same family as tail FAILED if signature collapsed, or distinct test)
        log.push_str("FAILED tests/core/test_auth.py::test_oauth_refresh\n");
        log.push_str("AssertionError: OAUTH_REFRESH_SENTINEL_771\n");
        // Medium timeout error early in log (weight 2.0)
        for i in 0..80 {
            log.push_str(&format!("mid {i:03} {}\n", "b".repeat(60)));
        }
        log.push_str("dial tcp 10.0.0.5:5432: context deadline exceeded\n");
        // 8 distinct Tier-3 weak `1.5` noise lines mid-log (not in tail!)
        for k in 0..8 {
            for j in 0..25 {
                log.push_str(&format!("noise_pad_{k}_{j} {}\n", "c".repeat(60)));
            }
            log.push_str(&format!("optional plugin_{k} cannot be loaded on this platform\n"));
        }
        // Tail has another FAILED test
        for i in 0..40 {
            log.push_str(&format!("tail {i:03} {}\n", "d".repeat(60)));
        }
        log.push_str("FAILED tests/ui/test_btn.py::test_click\n");

        let resp = store
            .ingest_and_select(IngestRequest {
                tool: "bash".into(),
                source: "pytest".into(),
                raw_text: log,
                query: "".into(),
                mode: "bm25".into(),
                budget_bytes: 12_288,
                grep_window_bytes: 500,
                grep_matches: vec![],
                has_explicit_focus: false,
                outline_bytes: 0,
            })
            .expect("ingest tier1 vs tier3");

        assert!(resp.preview_bytes <= 12_288);
        assert!(
            resp.preview_text.contains("OAUTH_REFRESH_SENTINEL_771"),
            "Tier-1 test failure must NEVER be starved by Tier-3 1.5-weight lines"
        );
        // Cluster builder must NOT drop 2.0 timeout when higher errors exist
        let mut t_text = String::new();
        for l in 0..2011 {
            if l == 50 {
                t_text.push_str("request timed out waiting for db\n");
            } else if l == 2000 {
                t_text.push_str("##[error]Process completed with exit code 1.\n");
            } else {
                t_text.push_str("ok\n");
            }
        }
        let t_ranges = ByteSessionStore::collect_line_byte_ranges(&t_text);
        let t_errs = vec![(50, 2.0), (2000, 4.0)];
        let clusters = ByteSessionStore::build_bash_error_clusters(&t_text, &t_ranges, &t_errs);
        assert_eq!(clusters.len(), 2, "2.0 timeout cluster must be tracked alongside 4.0 tail error");
        let scan = ByteSessionStore::format_bash_error_scan_line(
            &clusters,
            &t_errs,
            &t_text,
            &t_ranges,
            &[(1900, 2010)],
            None,
            2011,
        );
        assert!(
            !scan.contains("0 omitted"),
            "omitted 2.0 timeout must not claim 0 omitted: {scan}"
        );
        // Long error storm (L100..L300) must split into <=40-line clusters, not 1 giant cluster
        let mut storm_text = String::new();
        for l in 0..400 {
            if l >= 100 && l <= 300 && (l - 100) % 20 == 0 {
                storm_text.push_str(&format!("src/mod_{l}.rs:{l}: error: unique_err_{l}\n"));
            } else {
                storm_text.push_str("ok line\n");
            }
        }
        let storm_ranges = ByteSessionStore::collect_line_byte_ranges(&storm_text);
        let storm: Vec<(usize, f64)> = (0..11).map(|k| (100 + k * 20, 3.5)).collect();
        let storm_clusters =
            ByteSessionStore::build_bash_error_clusters(&storm_text, &storm_ranges, &storm);
        assert!(storm_clusters.len() >= 4, "200-line error storm must split into multiple clusters");
        let scan_storm = ByteSessionStore::format_bash_error_scan_line(
            &storm_clusters,
            &storm,
            &storm_text,
            &storm_ranges,
            &[(99, 110)],
            None,
            400,
        );
        assert!(
            !scan_storm.contains("0 omitted"),
            "1-line overlap on error storm must never report 0 omitted: {scan_storm}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn slice_by_lines_caps_giant_continuation_lines_on_multiline_range_only() {
        let dir = std::env::temp_dir().join(format!("azb_test_slice_giant_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut store = ByteSessionStore::new(&dir).expect("store");
        let mut raw = String::new();
        raw.push_str("L1 header\n");
        for i in 2..=6 {
            raw.push_str(&format!("  [continuation] {} FILE_END_{i}\n", "src/path/item.ts ".repeat(220)));
        }
        raw.push_str("L7 ACTUAL_ERROR: TS6196 unused variable\n");
        raw.push_str("L8 final stack frame\n");

        let resp = store
            .ingest_and_select(IngestRequest {
                tool: "bash".into(),
                source: "ci".into(),
                raw_text: raw,
                query: String::new(),
                mode: "bm25".into(),
                budget_bytes: 2048,
                grep_window_bytes: 500,
                grep_matches: vec![],
                has_explicit_focus: false,
                outline_bytes: 0,
            })
            .expect("ingest");

        // Multi-line slice across L2..L8 MUST reach L7-L8 in a single 8 KB call by capping giant L2..L6!
        let multi = store
            .query(QueryRequest {
                mode: "slice".into(),
                query: String::new(),
                artifact_id: Some(resp.artifact_id),
                byte_start: None,
                byte_end: None,
                line_start: Some(2),
                line_end: Some(8),
                window_bytes: 500,
                budget_bytes: 8192,
                ignore_case: false,
            })
            .expect("multi slice");
        assert!(multi.output_bytes <= 8192);
        assert!(
            multi.formatted_text.contains("L7 ACTUAL_ERROR: TS6196"),
            "multi-line slice must not stall on giant lines: {}",
            multi.formatted_text
        );
        assert!(multi.formatted_text.contains("slice L2-L2 for full line"));

        // Explicit single-line slice L2..L2 MUST stay verbatim and show FILE_END_2!
        let single = store
            .query(QueryRequest {
                mode: "slice".into(),
                query: String::new(),
                artifact_id: Some(resp.artifact_id),
                byte_start: None,
                byte_end: None,
                line_start: Some(2),
                line_end: Some(2),
                window_bytes: 500,
                budget_bytes: 8192,
                ignore_case: false,
            })
            .expect("single slice");
        assert!(single.formatted_text.contains("FILE_END_2"));
        assert!(!single.formatted_text.contains("omitted on L2"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bash_v21_semantic_tail_anchor_and_depth_expansion_preserve_root_stack() {
        let dir = std::env::temp_dir().join(format!("azb_test_bash_v21_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut store = ByteSessionStore::new(&dir).expect("store");
        let mut log = String::new();
        for i in 0..80 {
            log.push_str(&format!("2026-05-07T12:00:{:02}Z info build step {i}\n", i % 60));
        }
        // Unexecuted GHA shell echo (must be suppressed!)
        log.push_str("2026-05-07T12:01:00Z $(type -P py) || { echo \"::error ::py is required\"; }\n");
        // Real mid-log failure + 12-line stack trace (> 1024 B so Pass 2.5 depth expansion must catch frame 12!)
        log.push_str("2026-05-07T12:02:00Z Gradle Test Executor 1 > DbVersionTest > testCollection FAILED\n");
        log.push_str("2026-05-07T12:02:00Z     AssertionFailedError: owner version mismatch\n");
        for f in 1..=12 {
            log.push_str(&format!(
                "2026-05-07T12:02:00Z         at app//org.example.Frame{f:02}.run(LongSourceFileName{f:02}.java:{f}0) // padding padding padding\n"
            ));
        }
        for i in 0..120 {
            log.push_str(&format!("2026-05-07T12:03:{:02}Z Gradle Test Executor 2 > SomeExceptionTest{i} PASSED\n", i % 60));
        }
        log.push_str("2026-05-07T12:05:00Z SUMMARY_FAILURE_ANCHOR: 1 test failed in DbVersionTest\n");
        log.push_str("2026-05-07T12:05:01Z ##[error]Process completed with exit code 1.\n");
        // 8 KB of post-exit cleanup & TRACE dump that would have eaten the entire 50% tail!
        log.push_str("2026-05-07T12:05:02Z Post job cleanup.\n");
        for i in 0..120 {
            log.push_str(&format!(
                "2026-05-07T12:05:03Z TRACE run{{hook=clean}}: Executing git cleanup iteration {i} with extra padding text\n"
            ));
        }

        let resp = store
            .ingest_and_select(IngestRequest {
                tool: "bash".into(),
                source: "ci".into(),
                raw_text: log,
                query: String::new(),
                mode: "bm25".into(),
                budget_bytes: 12_288,
                grep_window_bytes: 500,
                grep_matches: vec![],
                has_explicit_focus: false,
                outline_bytes: 0,
            })
            .expect("ingest bash v21");
        assert!(resp.preview_bytes <= 12_288);
        assert!(resp.preview_text.contains("SUMMARY_FAILURE_ANCHOR"), "semantic tail must show pre-exit summary");
        assert!(resp.preview_text.contains("Frame12.run"), "Pass 2.5 depth expansion must capture deep stack frame");
        assert!(resp.preview_text.contains("Post-exit cleanup"), "must disclose omitted post-exit cleanup lines");
        assert!(resp.preview_text.contains("0 omitted"), "zero false clusters must yield 0 omitted: {}", resp.preview_text);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn grep_overflow_tier_preserving_file_grouping_saves_bytes_and_keeps_top3_flat() {
        let dir = std::env::temp_dir().join(format!("azb_test_grep_grp_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut store = ByteSessionStore::new(&dir).expect("store");
        let mut matches = Vec::new();
        let mut raw_lines = Vec::new();
        for f_idx in 0..5 {
            let file = format!("pkg/subpackage/deep/module_{f_idx}.py");
            for l in 1..=30 {
                let text = if f_idx == 3 && l == 17 {
                    "    raise ValueError(\"Log-y scales are not supported in area plot axis\")".to_string()
                } else if l <= 10 {
                    format!("    raise ValueError(\"invalid axis value {f_idx}_{l}\")")
                } else {
                    format!("    raise ValueError(\"generic error {f_idx}_{l}\")")
                };
                raw_lines.push(format!("{file}:{l}: {text}"));
                matches.push(GrepMatchInput {
                    file: file.clone(),
                    line_number: l,
                    text,
                    submatches: vec![(4, 20)],
                    is_match: true,
                });
            }
        }
        let resp = store
            .ingest_and_select(IngestRequest {
                tool: "grep".into(),
                source: ".".into(),
                raw_text: raw_lines.join("\n"),
                query: "area plot axis".into(),
                mode: "bm25".into(),
                budget_bytes: 12_288,
                grep_window_bytes: 500,
                grep_matches: matches,
                has_explicit_focus: false,
                outline_bytes: 0,
            })
            .expect("ingest grep grp");
        assert!(resp.preview_bytes <= 12_288);
        let first_line = resp.preview_text.lines().next().unwrap_or("");
        assert!(
            first_line.starts_with("pkg/subpackage/deep/module_3.py:17:"),
            "Rank #1 match must stay flat at the very top: {first_line}"
        );
        assert!(
            resp.preview_text.contains("\n# pkg/subpackage/deep/module_"),
            "Remainder multi-hit files must use `# <file>` grouping"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_dedup_outline_skips_non_code_and_covers_late_symbols() {
        let dir = std::env::temp_dir().join(format!("azb_test_read_outline_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut store = ByteSessionStore::new(&dir).expect("store");
        // Non-code JSON file: must reserve 0 outline bytes even when outline_bytes=1536!
        let mut big_json = String::from("{\n");
        for i in 0..800 {
            big_json.push_str(&format!("  \"key_{i:04}\": \"value_payload_{i:04}_padding_text\",\n"));
        }
        big_json.push_str("  \"target_rate_limit_policy\": \"strict_burst_42\"\n}\n");
        let r_json = store
            .ingest_and_select(IngestRequest {
                tool: "read".into(),
                source: "config.json".into(),
                raw_text: big_json,
                query: "Find target_rate_limit_policy".into(),
                mode: "bm25".into(),
                budget_bytes: 12_288,
                grep_window_bytes: 500,
                grep_matches: vec![],
                has_explicit_focus: false,
                outline_bytes: 1536,
            })
            .expect("ingest json");
        assert!(!r_json.preview_text.contains("[Symbol Outline]"));
        assert!(r_json.preview_text.contains("strict_burst_42"));

        // Giant Python file with 200 functions: late container/function must still appear via whole-file strided outline!
        let mut big_py = String::new();
        for i in 0..200 {
            big_py.push_str(&format!("def helper_func_{i:03}(x, y):\n    return x + y + {i}\n\n"));
        }
        big_py.push_str("class FinalLateProcessor:\n    def handle_late_special_case(self):\n        return 999\n");
        let r_py = store
            .ingest_and_select(IngestRequest {
                tool: "read".into(),
                source: "big.py".into(),
                raw_text: big_py,
                query: "unrelated semantic query".into(),
                mode: "bm25".into(),
                budget_bytes: 12_288,
                grep_window_bytes: 500,
                grep_matches: vec![],
                has_explicit_focus: false,
                outline_bytes: 1536,
            })
            .expect("ingest py");
        assert!(r_py.preview_bytes <= 12_288);
        assert!(
            r_py.preview_text.contains("class FinalLateProcessor:"),
            "whole-file outline must include late top-level class even in 200-function file"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_scope_stack_pops_on_dedent_and_ignores_docstring_col0_lines() {
        let dir = std::env::temp_dir().join(format!("azb_test_read_dedent_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut store = ByteSessionStore::new(&dir).expect("store");

        let mut code = String::from("class OuterExtractor:\n    def download_handle(self, url):\n");
        code.push_str("        \"\"\"Handle UTF-8 — 中文 docstring\nCol0 — 中文 inside docstring\n\"\"\"\n");
        code.push_str("        def nested_helper(html):\n            return html\n");
        // Dedented back into download_handle (indent 8) with long filler so a new chunk starts here
        for i in 0..80 {
            code.push_str(&format!("        step_{i:02} = process_item(url, idx={i}) # body line\n"));
        }
        code.push_str("        return FINAL_OUTER_TARGET_882\n\n");
        // Module-level table at indent 0 (OUTSIDE OuterExtractor and download_handle!)
        code.push_str("ROUTES_TABLE = {\n");
        for i in 0..120 {
            code.push_str(&format!("    'route_{i:03}': 'handler_{i:03}', # module table entry\n"));
        }
        code.push_str("}\n");

        let resp = store
            .ingest_and_select(IngestRequest {
                tool: "read".into(),
                source: "src/extractor.py".into(),
                raw_text: code,
                query: "Fix nested_helper bug".into(),
                mode: "bm25".into(),
                budget_bytes: 8_192,
                grep_window_bytes: 500,
                grep_matches: vec![],
                has_explicit_focus: false,
                outline_bytes: 0,
            })
            .expect("ingest dedent");
        assert!(resp.preview_bytes <= 8_192);
        // The nested_helper chunk itself should rank #1, and ROUTES_TABLE must NOT inherit nested_helper!
        assert!(resp.preview_text.contains("def nested_helper(html):"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn round1_audit_regressions_error_scan_tail_anchor_grep_context_slice_and_outline() {
        let dir = std::env::temp_dir().join(format!("azb_test_r1_audit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut store = ByteSessionStore::new(&dir).expect("store");

        // 1. Partial-cluster coverage: distinct unshown AssertionError in same cluster MUST NOT report `0 omitted`!
        let mut partial_log = String::new();
        for l in 0..50 {
            if l == 10 {
                partial_log.push_str("WARNING: network timeout retrying\n");
            } else if l == 18 {
                partial_log.push_str("AssertionError: CRITICAL_UNSHOWN_991\n");
            } else {
                partial_log.push_str("normal log line\n");
            }
        }
        let p_ranges = ByteSessionStore::collect_line_byte_ranges(&partial_log);
        let p_errs = vec![(10, 2.0), (18, 4.5)];
        let p_clusters = ByteSessionStore::build_bash_error_clusters(&partial_log, &p_ranges, &p_errs);
        assert_eq!(p_clusters.len(), 1);
        let p_scan = ByteSessionStore::format_bash_error_scan_line(
            &p_clusters,
            &p_errs,
            &partial_log,
            &p_ranges,
            &[(8, 12)],
            None,
            50,
        );
        assert!(
            !p_scan.contains("0 omitted") && p_scan.contains("L19"),
            "unshown distinct AssertionError in partially shown cluster must be reported: {p_scan}"
        );

        // 2. Post-exit cleanup anchor MUST NOT trim past a post-exit crash/AssertionError
        let mut post_crash = String::new();
        for i in 0..20 {
            post_crash.push_str(&format!("build line {i}\n"));
        }
        post_crash.push_str("##[error]Process completed with exit code 1.\n");
        post_crash.push_str("Post job cleanup.\n");
        post_crash.push_str("AssertionError: TEARDOWN_CRASH_SENTINEL\n");
        let pc_ranges = ByteSessionStore::collect_line_byte_ranges(&post_crash);
        let pc_errs: Vec<(usize, f64)> = (0..pc_ranges.len())
            .filter_map(|idx| {
                let (s, e) = pc_ranges[idx];
                let w = bash_line_error_weight(&post_crash[s..e]);
                if w > 0.0 { Some((idx, w)) } else { None }
            })
            .collect();
        let eff_end = ByteSessionStore::find_bash_semantic_tail_end(&post_crash, &pc_ranges, &pc_errs);
        assert_eq!(eff_end, pc_ranges.len(), "post-exit crash must prevent cleanup trimming");

        // 3. `-C 1` context lines stay attached to their hunk in grouped grep output & no orphan headers
        let mut g_matches = Vec::new();
        let mut g_raw = Vec::new();
        for f in 0..5 {
            let file = format!("pkg/sub/file_{f}.py");
            for blk in 0..8 {
                let base = blk * 10 + 5;
                let before = format!("    # ctx_before_{f}_{blk}");
                let hit = if f == 2 && blk == 3 {
                    "    raise ValueError('target_area_axis_boom')".to_string()
                } else {
                    format!("    raise ValueError('axis_error_{f}_{blk}')")
                };
                let after = format!("    # ctx_after_{f}_{blk}");
                g_raw.push(format!("{file}-{}- {before}", base - 1));
                g_raw.push(format!("{file}:{base}: {hit}"));
                g_raw.push(format!("{file}-{}- {after}", base + 1));
                g_matches.push(GrepMatchInput {
                    file: file.clone(),
                    line_number: base - 1,
                    text: before,
                    submatches: vec![],
                    is_match: false,
                });
                g_matches.push(GrepMatchInput {
                    file: file.clone(),
                    line_number: base,
                    text: hit,
                    submatches: vec![(4, 20)],
                    is_match: true,
                });
                g_matches.push(GrepMatchInput {
                    file: file.clone(),
                    line_number: base + 1,
                    text: after,
                    submatches: vec![],
                    is_match: false,
                });
            }
        }
        let g_resp = store
            .ingest_and_select(IngestRequest {
                tool: "grep".into(),
                source: ".".into(),
                raw_text: g_raw.join("\n"),
                query: "target_area_axis_boom axis_error".into(),
                mode: "bm25".into(),
                budget_bytes: 12_288,
                grep_window_bytes: 500,
                grep_matches: g_matches,
                has_explicit_focus: false,
                outline_bytes: 0,
            })
            .expect("grep ctx group");
        assert!(g_resp.preview_bytes <= 12_288);
        assert!(g_resp.preview_text.contains("ctx_before_2_3") && g_resp.preview_text.contains("ctx_after_2_3"));
        // Verify every `# pkg/sub/file_` header has at least one `: ` match line beneath it
        let mut cur_hdr: Option<&str> = None;
        let mut cur_has_match = false;
        for line in g_resp.preview_text.lines() {
            if line.starts_with("# pkg/sub/file_") {
                if let Some(prev) = cur_hdr {
                    assert!(cur_has_match, "orphan file header without any match: {prev}");
                }
                cur_hdr = Some(line);
                cur_has_match = false;
            } else if cur_hdr.is_some() && line.starts_with("  ") && line.contains(": ") {
                cur_has_match = true;
            }
        }
        if let Some(prev) = cur_hdr {
            assert!(cur_has_match, "trailing orphan file header without any match: {prev}");
        }

        // 4. `slice_by_lines` small budget (300 B) stays strictly <= 300 B with valid UTF-8
        let mut giant_lines = String::new();
        for i in 1..=6 {
            giant_lines.push_str(&format!("L{i} {}\n", "中文数据abc".repeat(120)));
        }
        let g_ing = store
            .ingest_and_select(IngestRequest {
                tool: "bash".into(),
                source: "giant".into(),
                raw_text: giant_lines,
                query: String::new(),
                mode: "bm25".into(),
                budget_bytes: 1024,
                grep_window_bytes: 500,
                grep_matches: vec![],
                has_explicit_focus: false,
                outline_bytes: 0,
            })
            .expect("ingest giant");
        let small_slice = store
            .query(QueryRequest {
                mode: "slice".into(),
                query: String::new(),
                artifact_id: Some(g_ing.artifact_id),
                byte_start: None,
                byte_end: None,
                line_start: Some(1),
                line_end: Some(6),
                window_bytes: 500,
                budget_bytes: 300,
                ignore_case: false,
            })
            .expect("small slice");
        assert!(small_slice.output_bytes <= 300, "small budget overflow: {}", small_slice.output_bytes);
        assert!(small_slice.formatted_text.contains("L1 "));

        // 5. Class-heavy Python file (60 classes + 10 late defs) caps containers <=50% so defs still appear in outline
        let mut cls_heavy = String::new();
        for i in 0..60 {
            cls_heavy.push_str(&format!("class HeavyNode_{i:02}(BaseNode):\n    pass\n\n"));
        }
        for i in 0..10 {
            cls_heavy.push_str(&format!("def late_utility_func_{i:02}(arg):\n    return arg + {i}\n\n"));
        }
        let r_cls = store
            .ingest_and_select(IngestRequest {
                tool: "read".into(),
                source: "heavy.py".into(),
                raw_text: cls_heavy,
                query: "unrelated query".into(),
                mode: "bm25".into(),
                budget_bytes: 6_144,
                grep_window_bytes: 500,
                grep_matches: vec![],
                has_explicit_focus: false,
                outline_bytes: 1536,
            })
            .expect("class heavy outline");
        assert!(r_cls.preview_bytes <= 6_144);
        assert!(
            r_cls.preview_text.contains("def late_utility_func_"),
            "class-heavy outline must reserve slots for non-container defs: {}",
            r_cls.preview_text
        );

        // 6. Single-giant-line JSON `read` must center on compound model ID (`qwen.qwen3-coder-30b-a3b-v1:0`)
        //    rather than frequent English word (`context` -> `"contextWindow"` at byte 100)!
        let mut giant_json = String::from("{\"models\":{");
        for i in 0..300 {
            giant_json.push_str(&format!(
                "\"chat:decoy-{i:03}\":{{\"id\":\"decoy-{i:03}\",\"contextWindow\":128000,\"cost\":{{\"input\":0.5}}}},"
            ));
        }
        giant_json.push_str("\"chat:qwen.qwen3-coder-30b-a3b-v1:0\":{\"id\":\"qwen.qwen3-coder-30b-a3b-v1:0\",\"contextWindow\":262144,\"maxTokens\":131072,\"cost\":{\"input\":0.15,\"output\":0.6}}}}");
        let r_sjson = store
            .ingest_and_select(IngestRequest {
                tool: "read".into(),
                source: "providers/amazon-bedrock.json".into(),
                raw_text: giant_json,
                query: "Read providers/amazon-bedrock.json to retrieve pricing and context limits for model `qwen.qwen3-coder-30b-a3b-v1:0`.".into(),
                mode: "bm25".into(),
                budget_bytes: 6_144,
                grep_window_bytes: 500,
                grep_matches: vec![],
                has_explicit_focus: false,
                outline_bytes: 1536,
            })
            .expect("single-line json read");
        assert!(r_sjson.preview_bytes <= 6_144);
        assert!(
            r_sjson.preview_text.contains("qwen.qwen3-coder-30b-a3b-v1:0")
                && r_sjson.preview_text.contains("262144"),
            "single-line JSON read must center on compound model ID instead of frequent 'context': {}",
            r_sjson.preview_text
        );

        // 7. Single-giant-line JSON `read` Priority 1 MUST rank compound tokens by lowest frequency (IDF),
        //    so rare shorter target `gpt-4o` beats ubiquitous longer camelCase key `contextWindow`!
        let mut giant_json2 = String::from("{\"models\":{");
        for i in 0..300 {
            giant_json2.push_str(&format!(
                "\"chat:decoy-{i:03}\":{{\"id\":\"decoy-{i:03}\",\"contextWindow\":128000,\"cost\":{{\"input\":0.5}}}},"
            ));
        }
        giant_json2.push_str("\"chat:gpt-4o\":{\"id\":\"gpt-4o\",\"contextWindow\":999999,\"cost\":{\"input\":2.5}}}}");
        let r_sjson2 = store
            .ingest_and_select(IngestRequest {
                tool: "read".into(),
                source: "providers/amazon-bedrock.json".into(),
                raw_text: giant_json2,
                query: "Read providers/amazon-bedrock.json and find contextWindow for model gpt-4o".into(),
                mode: "bm25".into(),
                budget_bytes: 6_144,
                grep_window_bytes: 500,
                grep_matches: vec![],
                has_explicit_focus: false,
                outline_bytes: 1536,
            })
            .expect("single-line json idf priority 1");
        assert!(r_sjson2.preview_bytes <= 6_144);
        assert!(
            r_sjson2.preview_text.contains("\"gpt-4o\"") && r_sjson2.preview_text.contains("999999"),
            "rare short compound target `gpt-4o` must beat ubiquitous `contextWindow`: {}",
            r_sjson2.preview_text
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
