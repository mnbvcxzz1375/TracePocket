use crate::format::{
    self, read_u16, read_u32, read_u8, varint_decode, varint_decode_u64, Bitstream, InternTables,
    MetadataIndex,
};
use crate::segment::Segment;
pub use crate::resident_postings::BudgetSkipMode;
use crate::resident_postings::BLOCK as POSTING_BLOCK;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// V3 access statistics, separated into search/witness and decode phases.
///
/// - `candidate_blocks`: number of candidate blocks examined during the
///   search/witness phase (token/bigram postings + witness lookup).
/// - `full_block_fallbacks`: how many times witness lookup missed and the
///   search fell back to scanning the entire block's segments.
/// - `decoded_blocks`: number of unique blocks actually decompressed.
/// - `compressed_bytes_decoded`: sum of `block.payload.len()` for decompressed
///   blocks (compressed bytes read from disk).
/// - `block_tokens_covered`: sum of `block.token_count` for decompressed blocks
///   (approximation of tokens covered; NOT the exact scanned-token count).
#[derive(Debug, Clone, Default)]
pub struct AccessStats {
    pub candidate_blocks: u32,
    pub full_block_fallbacks: u32,
    pub decoded_blocks: u32,
    pub compressed_bytes_decoded: u64,
    pub block_tokens_covered: u64,
}

fn role_from_enum(v: u8) -> String {
    format::ROLE_ENUM
        .iter()
        .find(|(_, id)| *id == v)
        .map(|(n, _)| n.to_string())
        .unwrap_or_else(|| format!("unknown_role_{}", v))
}

fn segtype_from_enum(v: u8) -> String {
    format::SEGTYPE_ENUM
        .iter()
        .find(|(_, id)| *id == v)
        .map(|(n, _)| n.to_string())
        .unwrap_or_else(|| format!("unknown_type_{}", v))
}

fn decode_meta(
    data: &[u8],
    pos: &mut usize,
    intern: &InternTables,
    prev_id: &mut u64,
    prev_ts: &mut u64,
    tokenizer_hash: &str,
) -> Result<Segment, String> {
    let role = role_from_enum(read_u8(data, pos)?);
    let segment_type = segtype_from_enum(read_u8(data, pos)?);

    let agent_idx = read_u16(data, pos)?;
    let agent_id = if agent_idx != 0 {
        intern
            .decode_agent(agent_idx)
            .unwrap_or("unknown")
            .to_string()
    } else {
        let len = read_u8(data, pos)? as usize;
        let name = String::from_utf8_lossy(&data[*pos..*pos + len]).to_string();
        *pos += len;
        name
    };

    let has_tool = read_u8(data, pos)?;
    let tool_name = if has_tool == 1 {
        let tool_idx = read_u16(data, pos)?;
        if tool_idx != 0 {
            intern.decode_tool(tool_idx).map(|s| s.to_string())
        } else {
            let len = read_u8(data, pos)? as usize;
            let name = String::from_utf8_lossy(&data[*pos..*pos + len]).to_string();
            *pos += len;
            Some(name)
        }
    } else {
        None
    };

    let id_delta = varint_decode_u64(data, pos)?;
    *prev_id = prev_id.wrapping_add(id_delta);
    let segment_id = *prev_id;

    let ts_delta = varint_decode_u64(data, pos)?;
    *prev_ts = prev_ts.wrapping_add(ts_delta);
    let timestamp = *prev_ts;

    let dep_count = read_u16(data, pos)? as usize;
    let mut dependency = Vec::with_capacity(dep_count);
    let mut last_dep: i64 = -1;
    for _ in 0..dep_count {
        let delta = varint_decode_u64(data, pos)? as i64;
        last_dep += delta;
        dependency.push(last_dep as u64);
    }

    Ok(Segment {
        segment_id,
        role,
        agent_id,
        segment_type,
        tool_name,
        tokenizer_hash: tokenizer_hash.to_string(),
        token_ids: vec![],
        timestamp,
        dependency,
    })
}

fn decode_token_payload(data: &[u8], pos: &mut usize) -> Result<Vec<u32>, String> {
    let count = read_u32(data, pos)? as usize;
    let mut ids = Vec::with_capacity(count);
    for _ in 0..count {
        ids.push(varint_decode(data, pos)?);
    }
    Ok(ids)
}

fn decode_fixed_token_count(
    data: &[u8],
    pos: &mut usize,
    count: usize,
) -> Result<Vec<u32>, String> {
    let mut ids = Vec::with_capacity(count);
    for _ in 0..count {
        ids.push(varint_decode(data, pos)?);
    }
    Ok(ids)
}

fn skip_fixed_token_count(data: &[u8], pos: &mut usize, count: usize) -> Result<(), String> {
    for _ in 0..count {
        let _ = varint_decode(data, pos)?;
    }
    Ok(())
}

fn segment_from_entry(
    entry: &format::SegmentDirectoryEntry,
    intern: &InternTables,
    tokenizer_hash: &str,
) -> Segment {
    Segment {
        segment_id: entry.segment_id,
        role: role_from_enum(entry.role),
        agent_id: intern
            .decode_agent(entry.agent_id_idx)
            .unwrap_or("unknown")
            .to_string(),
        segment_type: segtype_from_enum(entry.segment_type),
        tool_name: intern
            .decode_tool(entry.tool_name_idx)
            .map(|s| s.to_string()),
        tokenizer_hash: tokenizer_hash.to_string(),
        token_ids: vec![],
        timestamp: entry.timestamp,
        dependency: entry.dependency.clone(),
    }
}

/// Full decode: decompress all blocks, return all segments.
pub fn decode(bitstream: &Bitstream) -> Result<Vec<Segment>, String> {
    if let Some(entries) = bitstream.compact_metadata.as_ref() {
        let mut all_segments = Vec::new();
        let tokenizer_hash = &bitstream.header.tokenizer_hash;
        let intern = &bitstream.header.intern_tables;
        let mut entry_iter = entries.iter();

        for block in &bitstream.blocks {
            let decompressed = decompress_block(block)?;
            let mut pos = 0usize;
            for _ in 0..block.segment_count {
                let entry = entry_iter
                    .next()
                    .ok_or_else(|| "compact metadata shorter than block entries".to_string())?;
                let mut seg = segment_from_entry(entry, intern, tokenizer_hash);
                seg.token_ids = decode_fixed_token_count(
                    &decompressed,
                    &mut pos,
                    entry.length_in_tokens as usize,
                )?;
                all_segments.push(seg);
            }
        }

        return Ok(all_segments);
    }

    if bitstream.header.feature_flags & format::FEATURE_COMPRESSED_SIDE_TABLES != 0
        && !bitstream.header.segment_directory.is_empty()
    {
        let mut all_segments = Vec::new();
        let tokenizer_hash = &bitstream.header.tokenizer_hash;
        let intern = &bitstream.header.intern_tables;
        let mut block_entries: BTreeMap<u32, Vec<&format::SegmentDirectoryEntry>> = BTreeMap::new();
        for entry in &bitstream.header.segment_directory {
            block_entries.entry(entry.block_id).or_default().push(entry);
        }

        for block in &bitstream.blocks {
            let mut entries = block_entries.remove(&block.block_id).unwrap_or_default();
            entries.sort_by_key(|e| e.offset_in_block);
            let decompressed = decompress_block(block)?;
            let mut pos = 0usize;
            for entry in entries {
                let mut seg = segment_from_entry(entry, intern, tokenizer_hash);
                seg.token_ids = decode_fixed_token_count(
                    &decompressed,
                    &mut pos,
                    entry.length_in_tokens as usize,
                )?;
                all_segments.push(seg);
            }
        }

        return Ok(all_segments);
    }

    let mut all_segments = Vec::new();
    let tokenizer_hash = &bitstream.header.tokenizer_hash;
    let intern = &bitstream.header.intern_tables;

    for block in &bitstream.blocks {
        let decompressed = decompress_block(block)?;
        let data = &decompressed;
        let mut pos = 0usize;
        let seg_count = read_u16(data, &mut pos)? as usize;
        let mut prev_id = 0u64;
        let mut prev_ts = 0u64;

        for _ in 0..seg_count {
            let _meta_len = read_u16(data, &mut pos)? as usize;
            let mut seg = decode_meta(
                data,
                &mut pos,
                intern,
                &mut prev_id,
                &mut prev_ts,
                tokenizer_hash,
            )?;
            seg.token_ids = decode_token_payload(data, &mut pos)?;
            all_segments.push(seg);
        }
    }

    Ok(all_segments)
}

/// Partial decode: only decode segments with the given IDs.
/// Uses segment_directory to find which blocks to decompress.
pub fn decode_segments(bs: &Bitstream, target_ids: &[u64]) -> Result<Vec<Segment>, String> {
    if target_ids.is_empty() {
        return Ok(Vec::new());
    }
    if bs.header.feature_flags & format::FEATURE_COMPRESSED_SIDE_TABLES != 0
        && !bs.header.segment_directory.is_empty()
    {
        let targets: BTreeSet<u64> = target_ids.iter().copied().collect();
        let mut result = Vec::with_capacity(target_ids.len());
        // Phase 1: Use segment_to_dir_idx instead of scanning segment_directory
        let mut block_entries: BTreeMap<u32, Vec<&format::SegmentDirectoryEntry>> = BTreeMap::new();
        for &seg_id in &targets {
            if let Some(&idx) = bs.segment_to_dir_idx.get(&seg_id) {
                let entry = &bs.header.segment_directory[idx];
                block_entries.entry(entry.block_id).or_default().push(entry);
            }
        }

        for (block_id, wanted_entries) in block_entries {
            // Phase 1: Use block_index instead of linear bs.blocks.iter().find()
            let &block_idx = bs
                .block_index
                .get(&block_id)
                .ok_or_else(|| format!("block {} not found in bitstream", block_id))?;
            let block = &bs.blocks[block_idx];
            let decompressed = decompress_block(block)?;
            // Phase 1: Use pre-built block_to_entries index
            let all_block_entries = block_entries_sorted(bs, block_id);
            let wanted: BTreeSet<u64> = wanted_entries.iter().map(|e| e.segment_id).collect();

            let mut pos = 0usize;
            for entry in all_block_entries {
                if wanted.contains(&entry.segment_id) {
                    let mut seg = segment_from_entry(
                        entry,
                        &bs.header.intern_tables,
                        &bs.header.tokenizer_hash,
                    );
                    seg.token_ids = decode_fixed_token_count(
                        &decompressed,
                        &mut pos,
                        entry.length_in_tokens as usize,
                    )?;
                    result.push(seg);
                } else {
                    skip_fixed_token_count(
                        &decompressed,
                        &mut pos,
                        entry.length_in_tokens as usize,
                    )?;
                }
            }
        }

        return Ok(result);
    }

    let targets: BTreeSet<u64> = target_ids.iter().copied().collect();
    let intern = &bs.header.intern_tables;

    // Phase 1: Use segment_to_dir_idx instead of scanning segment_directory
    let mut blocks_needed: BTreeMap<u32, Vec<(u32, u64)>> = BTreeMap::new();
    for &seg_id in &targets {
        if let Some(&idx) = bs.segment_to_dir_idx.get(&seg_id) {
            let entry = &bs.header.segment_directory[idx];
            blocks_needed
                .entry(entry.block_id)
                .or_default()
                .push((entry.offset_in_block, entry.segment_id));
        }
    }

    let mut result = Vec::with_capacity(target_ids.len());

    for (_block_id, mut wanted) in blocks_needed {
        wanted.sort();
        // Phase 1: Use block_index instead of linear bs.blocks.iter().find()
        let &block_idx = bs
            .block_index
            .get(&_block_id)
            .ok_or_else(|| format!("block {} not found in bitstream", _block_id))?;
        let block = &bs.blocks[block_idx];

        let decompressed = decompress_block(block)?;
        let mut wanted_iter = wanted.into_iter().peekable();
        let mut pos = 0usize;
        let seg_count = read_u16(&decompressed, &mut pos)? as usize;
        let mut prev_id = 0u64;
        let mut prev_ts = 0u64;

        for _ in 0..seg_count {
            let _meta_len = read_u16(&decompressed, &mut pos)? as usize;
            let mut seg = decode_meta(
                &decompressed,
                &mut pos,
                intern,
                &mut prev_id,
                &mut prev_ts,
                &bs.header.tokenizer_hash,
            )?;
            let tokens = decode_token_payload(&decompressed, &mut pos)?;
            let seg_id = seg.segment_id;

            if let Some((_, wid)) = wanted_iter.peek() {
                if *wid == seg_id {
                    seg.token_ids = tokens;
                    result.push(seg);
                    wanted_iter.next();
                    if result.len() >= target_ids.len() {
                        return Ok(result);
                    }
                }
            }
        }
    }

    Ok(result)
}

/// Partial decode with V3 access stats.
///
/// Same semantics as `decode_segments`, but additionally returns `AccessStats`
/// describing the decode-phase cost. For decode-only calls (no search phase):
/// `candidate_blocks` is set equal to `decoded_blocks` and
/// `full_block_fallbacks` is always 0.
pub fn decode_segments_with_stats(
    bs: &Bitstream,
    target_ids: &[u64],
) -> Result<(Vec<Segment>, AccessStats), String> {
    let mut stats = AccessStats::default();

    if target_ids.is_empty() {
        return Ok((Vec::new(), stats));
    }
    if bs.header.feature_flags & format::FEATURE_COMPRESSED_SIDE_TABLES != 0
        && !bs.header.segment_directory.is_empty()
    {
        let targets: BTreeSet<u64> = target_ids.iter().copied().collect();
        let mut result = Vec::with_capacity(target_ids.len());
        // Phase 1: Use segment_to_dir_idx instead of scanning segment_directory
        let mut block_entries: BTreeMap<u32, Vec<&format::SegmentDirectoryEntry>> = BTreeMap::new();
        for &seg_id in &targets {
            if let Some(&idx) = bs.segment_to_dir_idx.get(&seg_id) {
                let entry = &bs.header.segment_directory[idx];
                block_entries.entry(entry.block_id).or_default().push(entry);
            }
        }

        for (block_id, wanted_entries) in block_entries {
            // Phase 1: Use block_index instead of linear bs.blocks.iter().find()
            let &block_idx = bs
                .block_index
                .get(&block_id)
                .ok_or_else(|| format!("block {} not found in bitstream", block_id))?;
            let block = &bs.blocks[block_idx];
            let decompressed = decompress_block(block)?;
            // V3: accumulate decode-phase stats
            stats.decoded_blocks += 1;
            stats.compressed_bytes_decoded += block.payload.len() as u64;
            stats.block_tokens_covered += block.token_count as u64;
            // Phase 1: Use pre-built block_to_entries index (already sorted)
            let all_block_entries = block_entries_sorted(bs, block_id);
            let wanted: BTreeSet<u64> = wanted_entries.iter().map(|e| e.segment_id).collect();

            let mut pos = 0usize;
            for entry in all_block_entries {
                if wanted.contains(&entry.segment_id) {
                    let mut seg = segment_from_entry(
                        entry,
                        &bs.header.intern_tables,
                        &bs.header.tokenizer_hash,
                    );
                    seg.token_ids = decode_fixed_token_count(
                        &decompressed,
                        &mut pos,
                        entry.length_in_tokens as usize,
                    )?;
                    result.push(seg);
                } else {
                    skip_fixed_token_count(
                        &decompressed,
                        &mut pos,
                        entry.length_in_tokens as usize,
                    )?;
                }
            }
        }

        // decode-only: candidate_blocks mirrors decoded_blocks, no fallbacks
        stats.candidate_blocks = stats.decoded_blocks;
        return Ok((result, stats));
    }

    let targets: BTreeSet<u64> = target_ids.iter().copied().collect();
    let intern = &bs.header.intern_tables;

    // Phase 1: Use segment_to_dir_idx instead of scanning segment_directory
    let mut blocks_needed: BTreeMap<u32, Vec<(u32, u64)>> = BTreeMap::new();
    for &seg_id in &targets {
        if let Some(&idx) = bs.segment_to_dir_idx.get(&seg_id) {
            let entry = &bs.header.segment_directory[idx];
            blocks_needed
                .entry(entry.block_id)
                .or_default()
                .push((entry.offset_in_block, entry.segment_id));
        }
    }

    let mut result = Vec::with_capacity(target_ids.len());

    for (_block_id, mut wanted) in blocks_needed {
        wanted.sort();
        // Phase 1: Use block_index instead of linear bs.blocks.iter().find()
        let &block_idx = bs
            .block_index
            .get(&_block_id)
            .ok_or_else(|| format!("block {} not found in bitstream", _block_id))?;
        let block = &bs.blocks[block_idx];

        let decompressed = decompress_block(block)?;
        // V3: accumulate decode-phase stats
        stats.decoded_blocks += 1;
        stats.compressed_bytes_decoded += block.payload.len() as u64;
        stats.block_tokens_covered += block.token_count as u64;
        let mut wanted_iter = wanted.into_iter().peekable();
        let mut pos = 0usize;
        let seg_count = read_u16(&decompressed, &mut pos)? as usize;
        let mut prev_id = 0u64;
        let mut prev_ts = 0u64;

        for _ in 0..seg_count {
            let _meta_len = read_u16(&decompressed, &mut pos)? as usize;
            let mut seg = decode_meta(
                &decompressed,
                &mut pos,
                intern,
                &mut prev_id,
                &mut prev_ts,
                &bs.header.tokenizer_hash,
            )?;
            let tokens = decode_token_payload(&decompressed, &mut pos)?;
            let seg_id = seg.segment_id;

            if let Some((_, wid)) = wanted_iter.peek() {
                if *wid == seg_id {
                    seg.token_ids = tokens;
                    result.push(seg);
                    wanted_iter.next();
                    if result.len() >= target_ids.len() {
                        // decode-only: candidate_blocks mirrors decoded_blocks, no fallbacks
                        stats.candidate_blocks = stats.decoded_blocks;
                        return Ok((result, stats));
                    }
                }
            }
        }
    }

    // decode-only: candidate_blocks mirrors decoded_blocks, no fallbacks
    stats.candidate_blocks = stats.decoded_blocks;
    Ok((result, stats))
}

/// Candidate verification needs token IDs, not reconstructed metadata strings.
/// Keep the full segment API for callers that require role/tool/dependency data.
pub fn decode_candidate_tokens_with_stats(
    bs: &Bitstream, target_ids: &[u64],
) -> Result<(Vec<(u64, Vec<u32>)>, AccessStats), String> {
    if bs.header.feature_flags & format::FEATURE_COMPRESSED_SIDE_TABLES == 0 || bs.header.segment_directory.is_empty() {
        let (segments, stats) = decode_segments_with_stats(bs, target_ids)?;
        return Ok((segments.into_iter().map(|s|(s.segment_id,s.token_ids)).collect(),stats));
    }
    let mut grouped = BTreeMap::<u32,BTreeSet<u64>>::new();
    for sid in target_ids {
        if let Some(&idx)=bs.segment_to_dir_idx.get(sid) {
            grouped.entry(bs.header.segment_directory[idx].block_id).or_default().insert(*sid);
        }
    }
    let mut result=Vec::new();let mut stats=AccessStats::default();
    for (block_id,wanted) in grouped {
        let block=&bs.blocks[*bs.block_index.get(&block_id).ok_or("missing block")?];
        let raw=decompress_block(block)?;
        stats.decoded_blocks+=1;stats.compressed_bytes_decoded+=block.payload.len() as u64;
        stats.block_tokens_covered+=block.token_count as u64;
        let mut remaining=wanted.len();let mut pos=0;
        for entry in block_entries_sorted(bs,block_id) {
            if wanted.contains(&entry.segment_id) {
                let tokens=decode_fixed_token_count(&raw,&mut pos,entry.length_in_tokens as usize)?;
                result.push((entry.segment_id,tokens));remaining-=1;
                if remaining==0 {break;}
            } else {
                // Skip values without constructing them; keep the u32 varint
                // bounds check used by the regular reader.
                for _ in 0..entry.length_in_tokens {
                    let mut bytes=0;
                    loop {
                        let b=*raw.get(pos).ok_or("varint overflow")?;pos+=1;bytes+=1;
                        if b & 0x80==0 {break;}
                        if bytes>=5 {return Err("varint too large".into());}
                    }
                }
            }
        }
        if remaining!=0 {return Err("candidate segment missing in block directory".into());}
    }
    stats.candidate_blocks=stats.decoded_blocks;
    Ok((result,stats))
}

/// Search metadata index by query type and value.
/// Returns list of matching segment IDs.
pub fn search_metadata(index: &MetadataIndex, query: &str, value: u64) -> Vec<u64> {
    match query {
        "role" | "by_role" => index
            .by_role
            .get(&(value as u8))
            .cloned()
            .unwrap_or_default(),
        "type" | "by_type" => index
            .by_type
            .get(&(value as u8))
            .cloned()
            .unwrap_or_default(),
        "agent_id" | "by_agent" => index
            .by_agent
            .get(&(value as u16))
            .cloned()
            .unwrap_or_default(),
        "tool_name" | "by_tool" => index
            .by_tool
            .get(&(value as u16))
            .cloned()
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

fn intersect_sorted(left: &[u64], right: &[u64]) -> Vec<u64> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut j = 0usize;
    while i < left.len() && j < right.len() {
        match left[i].cmp(&right[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                out.push(left[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out
}

fn exact_tier_window_postings_selective(
    search_index: &format::SearchIndex,
    query_token_ids: &[u32],
    selective: bool,
) -> Vec<Vec<u64>> {
    if let Some(resident) = search_index.resident_exact.as_ref() {
        if selective {
            for &t in query_token_ids {
                if !resident.has(&[t]) {
                    return Vec::new();
                }
            }
        }
        let mut lists: Vec<Vec<u64>> = query_token_ids
            .windows(2)
            .chain(query_token_ids.windows(3))
            .filter_map(|key| resident.list(key))
            .collect();
        if selective || lists.is_empty() {
            for &t in query_token_ids {
                if let Some(list) = resident.list(&[t]) {
                    lists.push(list);
                }
            }
        }
        return lists;
    }
    if selective {
        for &t in query_token_ids {
            if !search_index.exact_by_token.contains_key(&t) {
                return Vec::new();
            }
        }
    }
    let mut candidate_sets: Vec<Vec<u64>> = Vec::new();
    for pair in query_token_ids.windows(2) {
        if let Some(ids) = search_index.exact_by_bigram.get(&(pair[0], pair[1])) {
            candidate_sets.push(ids.clone());
        }
    }
    for tri in query_token_ids.windows(3) {
        if let Some(ids) = search_index.exact_by_trigram.get(&(tri[0], tri[1], tri[2])) {
            candidate_sets.push(ids.clone());
        }
    }
    if selective || candidate_sets.is_empty() {
        for &t in query_token_ids {
            if let Some(ids) = search_index.exact_by_token.get(&t) {
                candidate_sets.push(ids.clone());
            }
        }
    }
    candidate_sets
}

fn exact_tier_window_postings(
    search_index: &format::SearchIndex,
    query_token_ids: &[u32],
) -> Vec<Vec<u64>> {
    exact_tier_window_postings_selective(search_index, query_token_ids, false)
}

/// Return the segment candidates produced by an exact-tier plan before final
/// verification. Supports selective exact-tier archives where pruned 2/3-grams
/// cleanly fall back to complete 1-gram/sub-window intersections.
pub fn exact_tier_candidate_ids_selective(
    search_index: &format::SearchIndex,
    query_token_ids: &[u32],
    max_anchors: usize,
    selective: bool,
) -> Vec<u64> {
    if query_token_ids.is_empty() {
        return Vec::new();
    }
    if let Some(resident) = search_index.resident_exact.as_ref() {
        return resident.candidates_with_selective(query_token_ids, max_anchors, selective);
    }
    if query_token_ids.len() == 1 {
        return search_index
            .exact_by_token
            .get(&query_token_ids[0])
            .cloned()
            .unwrap_or_default();
    }
    if query_token_ids.len() == 2 {
        if let Some(ids) = search_index
            .exact_by_bigram
            .get(&(query_token_ids[0], query_token_ids[1]))
        {
            return ids.clone();
        }
        if !selective {
            return Vec::new();
        }
    }
    if query_token_ids.len() == 3 {
        if let Some(ids) = search_index.exact_by_trigram.get(&(
            query_token_ids[0],
            query_token_ids[1],
            query_token_ids[2],
        )) {
            return ids.clone();
        }
    }

    let mut candidate_sets =
        exact_tier_window_postings_selective(search_index, query_token_ids, selective);
    if candidate_sets.is_empty() {
        return Vec::new();
    }
    candidate_sets.sort_by_key(|ids| ids.len());
    if max_anchors > 0 && candidate_sets.len() > max_anchors {
        candidate_sets.truncate(max_anchors);
    }
    let mut candidates = candidate_sets[0].clone();
    for ids in candidate_sets.iter().skip(1) {
        candidates = intersect_sorted(&candidates, ids);
        if candidates.is_empty() {
            return Vec::new();
        }
    }
    candidates
}

pub fn exact_tier_candidate_ids(
    search_index: &format::SearchIndex,
    query_token_ids: &[u32],
    max_anchors: usize,
) -> Vec<u64> {
    exact_tier_candidate_ids_selective(search_index, query_token_ids, max_anchors, false)
}

/// Estimate the physical work of a candidate plan before verification.
/// Search postings are in memory, while candidate verification decompresses
/// whole compressed blocks. The latter is therefore counted over unique blocks
/// rather than over candidate segment IDs.
fn exact_tier_physical_cost(
    bs: &Bitstream,
    query_token_ids: &[u32],
    max_anchors: usize,
) -> (usize, usize, u64, usize) {
    let candidates =
        exact_tier_candidate_ids(&bs.header.search_index, query_token_ids, max_anchors);
    let selected_posting_entries = if query_token_ids.len() >= 4 {
        let mut postings = exact_tier_window_postings(&bs.header.search_index, query_token_ids);
        postings.sort_by_key(|ids| ids.len());
        if max_anchors > 0 && postings.len() > max_anchors {
            postings.truncate(max_anchors);
        }
        postings.iter().map(Vec::len).sum()
    } else {
        candidates.len()
    };

    let mut blocks = BTreeSet::new();
    for segment_id in &candidates {
        if let Some(&idx) = bs.segment_to_dir_idx.get(segment_id) {
            blocks.insert(bs.header.segment_directory[idx].block_id);
        }
    }
    let compressed_bytes = blocks
        .iter()
        .filter_map(|block_id| {
            bs.block_index
                .get(block_id)
                .map(|&idx| bs.blocks[idx].payload.len() as u64)
        })
        .sum();
    (
        candidates.len(),
        blocks.len(),
        compressed_bytes,
        selected_posting_entries,
    )
}

fn block_entries_sorted<'a>(
    bs: &'a Bitstream,
    block_id: u32,
) -> Vec<&'a format::SegmentDirectoryEntry> {
    // Phase 1: Use pre-built block_to_entries index (O(1) lookup + pre-sorted)
    bs.block_to_entries
        .get(&block_id)
        .map(|indices| {
            indices
                .iter()
                .map(|&i| &bs.header.segment_directory[i])
                .collect()
        })
        .unwrap_or_default()
}

fn witness_locals_for_block(
    bs: &Bitstream,
    block_id: u64,
    query_token_ids: &[u32],
) -> Option<BTreeSet<u16>> {
    let mut selected: Option<BTreeSet<u16>> = None;
    let mut used_witness = false;

    for token in query_token_ids.iter().copied().collect::<BTreeSet<_>>() {
        if let Some(postings) = bs.header.search_index.witness_by_token.get(&token) {
            if let Some(posting) = postings.iter().find(|posting| posting.block_id == block_id) {
                let locals: BTreeSet<u16> = posting.segment_local_ids.iter().copied().collect();
                selected = Some(match selected {
                    Some(prev) => prev.intersection(&locals).copied().collect(),
                    None => locals,
                });
                used_witness = true;
            } else {
                selected = Some(BTreeSet::new());
                used_witness = true;
            }
        }
    }

    for pair in query_token_ids.windows(2) {
        let key = (pair[0], pair[1]);
        if let Some(postings) = bs.header.search_index.witness_by_bigram.get(&key) {
            if let Some(posting) = postings.iter().find(|posting| posting.block_id == block_id) {
                let locals: BTreeSet<u16> = posting.segment_local_ids.iter().copied().collect();
                selected = Some(match selected {
                    Some(prev) => prev.intersection(&locals).copied().collect(),
                    None => locals,
                });
                used_witness = true;
            } else {
                selected = Some(BTreeSet::new());
                used_witness = true;
            }
        }
    }

    if used_witness {
        selected
    } else {
        None
    }
}

pub(crate) fn candidate_segment_ids_for_query(
    bs: &Bitstream,
    query_token_ids: &[u32],
) -> Result<Vec<u64>, String> {
    if query_token_ids.is_empty() {
        return Ok(Vec::new());
    }

    let mut candidate_blocks = if query_token_ids.len() == 1 {
        bs.header
            .search_index
            .by_token
            .get(&query_token_ids[0])
            .cloned()
            .unwrap_or_default()
    } else {
        let indexed_pairs: Vec<Vec<u64>> = query_token_ids
            .windows(2)
            .filter_map(|pair| {
                bs.header
                    .search_index
                    .by_bigram
                    .get(&(pair[0], pair[1]))
                    .cloned()
            })
            .collect();
        if indexed_pairs.is_empty() {
            bs.header
                .search_index
                .by_token
                .get(&query_token_ids[0])
                .cloned()
                .unwrap_or_default()
        } else {
            let mut acc = indexed_pairs[0].clone();
            for postings in indexed_pairs.iter().skip(1) {
                acc = intersect_sorted(&acc, postings);
                if acc.is_empty() {
                    break;
                }
            }
            acc
        }
    };

    candidate_blocks.sort_unstable();
    candidate_blocks.dedup();
    if candidate_blocks.is_empty() {
        return Ok(Vec::new());
    }

    let mut candidate_segment_ids = Vec::new();
    for block_id in candidate_blocks {
        let entries = block_entries_sorted(bs, block_id as u32);
        if entries.is_empty() {
            continue;
        }

        match witness_locals_for_block(bs, block_id, query_token_ids) {
            Some(selected_locals) => {
                for (local_idx, entry) in entries.iter().enumerate() {
                    if selected_locals.contains(&(local_idx as u16)) {
                        candidate_segment_ids.push(entry.segment_id);
                    }
                }
            }
            None => {
                for entry in entries {
                    candidate_segment_ids.push(entry.segment_id);
                }
            }
        }
    }

    candidate_segment_ids.sort_unstable();
    candidate_segment_ids.dedup();
    Ok(candidate_segment_ids)
}

fn contains_subsequence(tokens: &[u32], query: &[u32]) -> bool {
    if query.is_empty() {
        return true;
    }
    if query.len() > tokens.len() {
        return false;
    }
    tokens.windows(query.len()).any(|window| window == query)
}

/// Transparent trigger for the adaptive exact path. The policy is deliberately
/// restricted to the exact-only archive state: it never consults legacy
/// postings, answer cardinalities, or a learned oracle.
#[derive(Debug, Clone, Copy)]
pub struct AdaptiveExactConfig {
    pub min_query_len: usize,
    pub selective_max_anchors: usize,
    pub max_full_candidate_segment_ratio: f64,
    pub min_first_bigram_df: usize,
}

impl Default for AdaptiveExactConfig {
    fn default() -> Self {
        Self {
            min_query_len: 4,
            selective_max_anchors: 4,
            max_full_candidate_segment_ratio: 0.01,
            min_first_bigram_df: 1024,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdaptiveExactPath {
    Full,
    Selective,
}

impl AdaptiveExactPath {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full_exact_tier",
            Self::Selective => "selective_exact_tier",
        }
    }
}

struct AdaptiveExactPlan {
    path: AdaptiveExactPath,
    candidates: Vec<u64>,
    needs_verification: bool,
    full_candidate_segments: usize,
}

fn exact_tier_needs_verification_for_bs(bs: &Bitstream, query_token_ids: &[u32]) -> bool {
    let si = &bs.header.search_index;
    match query_token_ids.len() {
        0 | 1 => false,
        2 => !(bs.has_complete_exact_bigrams() || si.exact_has(query_token_ids)),
        3 => !(bs.has_complete_exact_trigrams() || si.exact_has(query_token_ids)),
        _ => true,
    }
}

/// Controls mathematically sound absent-key FPB short-circuiting for Token-ID queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FpbZeroPruneMode {
    /// Legacy behavior: never short-circuit absent selective bigrams/trigrams.
    Disabled,
    /// Sound 2-gram absent-key zero-match short-circuit strictly above `tau2`.
    BigramOnly,
    /// Sound 2-gram (`> tau2`) + 3-gram (`p_ab > tau3 && p_bc > tau3`) short-circuit.
    BigramAndTrigram,
}

impl Default for FpbZeroPruneMode {
    fn default() -> Self {
        FpbZeroPruneMode::BigramAndTrigram
    }
}

#[inline]
fn global_exact_unigram_df(bs: &Bitstream, tid: u32) -> usize {
    let si = &bs.header.search_index;
    if let Some(resident) = si.resident_exact.as_ref() {
        resident.get(&[tid]).map_or(0, |l| l.count as usize)
    } else {
        si.exact_by_token.get(&tid).map_or(0, Vec::len)
    }
}

#[inline]
fn global_exact_bigram_df_if_indexed(bs: &Bitstream, a: u32, b: u32) -> Option<usize> {
    let si = &bs.header.search_index;
    if let Some(resident) = si.resident_exact.as_ref() {
        resident.get(&[a, b]).map(|l| l.count as usize)
    } else {
        si.exact_by_bigram.get(&(a, b)).map(Vec::len)
    }
}

#[inline]
fn global_exact_trigram_indexed(bs: &Bitstream, a: u32, b: u32, c: u32) -> bool {
    let si = &bs.header.search_index;
    if let Some(resident) = si.resident_exact.as_ref() {
        resident.has(&[a, b, c])
    } else {
        si.exact_by_trigram.contains_key(&(a, b, c))
    }
}

/// Returns:
/// - `2` iff some contiguous bigram window `(a, b)` in `query_token_ids` is absent from
///   `exact_by_bigram` while both parents satisfy `df1(a) > tau2 && df1(b) > tau2` (strict `>`)
///   under verified single-shard global-DF `ExactFpbMeta` (`exact_unigram_min_df == 1`,
///   `exact_bigram_min_df == 1`), proving global corpus DF == 0.
/// - `3` iff `mode == BigramAndTrigram` and some contiguous trigram window `(a, b, c)` is absent
///   from `exact_by_trigram` while encoder-identical parent bounds satisfy
///   `p_ab > tau3 && p_bc > tau3` (strict `>`) under verified `ExactFpbMeta`
///   (`exact_unigram_min_df == 1`, `exact_trigram_min_df == 1`), proving global corpus DF == 0.
/// - `0` otherwise (must proceed with normal posting intersection / verification).
pub fn fpb_absent_zero_prune(
    bs: &Bitstream,
    query_token_ids: &[u32],
    mode: FpbZeroPruneMode,
) -> u8 {
    if mode == FpbZeroPruneMode::Disabled || query_token_ids.len() < 2 {
        return 0;
    }
    if let Some(tau2) = bs.fpb_bigram_complete_above() {
        for pair in query_token_ids.windows(2) {
            let (a, b) = (pair[0], pair[1]);
            if global_exact_bigram_df_if_indexed(bs, a, b).is_none() {
                let dfa = global_exact_unigram_df(bs, a);
                if dfa <= tau2 {
                    continue;
                }
                let dfb = global_exact_unigram_df(bs, b);
                if dfb <= tau2 {
                    continue;
                }
                return 2;
            }
        }
    }
    if mode == FpbZeroPruneMode::BigramAndTrigram && query_token_ids.len() >= 3 {
        if let Some(tau3) = bs.fpb_trigram_complete_above() {
            for tri in query_token_ids.windows(3) {
                let (a, b, c) = (tri[0], tri[1], tri[2]);
                if !global_exact_trigram_indexed(bs, a, b, c) {
                    let p_ab = global_exact_bigram_df_if_indexed(bs, a, b)
                        .unwrap_or_else(|| {
                            global_exact_unigram_df(bs, a).min(global_exact_unigram_df(bs, b))
                        });
                    if p_ab <= tau3 {
                        continue;
                    }
                    let p_bc = global_exact_bigram_df_if_indexed(bs, b, c)
                        .unwrap_or_else(|| {
                            global_exact_unigram_df(bs, b).min(global_exact_unigram_df(bs, c))
                        });
                    if p_bc <= tau3 {
                        continue;
                    }
                    return 3;
                }
            }
        }
    }
    0
}

fn exact_tier_candidate_ids_for_bs(
    bs: &Bitstream,
    query_token_ids: &[u32],
    max_anchors: usize,
) -> Option<Vec<u64>> {
    exact_tier_candidate_ids_for_bs_with_fpb(
        bs,
        query_token_ids,
        max_anchors,
        FpbZeroPruneMode::BigramAndTrigram,
    )
}

fn exact_tier_candidate_ids_for_bs_with_fpb(
    bs: &Bitstream,
    query_token_ids: &[u32],
    max_anchors: usize,
    fpb_mode: FpbZeroPruneMode,
) -> Option<Vec<u64>> {
    if query_token_ids.is_empty() {
        return Some(Vec::new());
    }
    if !bs.can_cover_exact_token_query(query_token_ids) {
        return None;
    }
    if fpb_absent_zero_prune(bs, query_token_ids, fpb_mode) != 0 {
        return Some(Vec::new());
    }
    let search_index = &bs.header.search_index;
    let selective = bs.is_selective_exact();
    let has_1g = bs.has_exact_unigrams();
    let has_c2 = bs.has_complete_exact_bigrams();
    let has_c3 = bs.has_complete_exact_trigrams();
    if let Some(resident) = search_index.resident_exact.as_ref() {
        return resident.candidates_with_tiers(
            query_token_ids,
            max_anchors,
            has_1g,
            has_c2,
            has_c3,
            selective,
        );
    }
    if query_token_ids.len() == 1 {
        return if has_1g {
            Some(
                search_index
                    .exact_by_token
                    .get(&query_token_ids[0])
                    .cloned()
                    .unwrap_or_default(),
            )
        } else {
            None
        };
    }
    if query_token_ids.len() == 2 {
        if let Some(ids) = search_index
            .exact_by_bigram
            .get(&(query_token_ids[0], query_token_ids[1]))
        {
            return Some(ids.clone());
        }
        if has_c2 {
            return Some(Vec::new());
        }
        if !has_1g {
            return None;
        }
    }
    if query_token_ids.len() == 3 {
        if let Some(ids) = search_index.exact_by_trigram.get(&(
            query_token_ids[0],
            query_token_ids[1],
            query_token_ids[2],
        )) {
            return Some(ids.clone());
        }
        if has_c3 {
            return Some(Vec::new());
        }
    }
    if has_1g {
        return Some(exact_tier_candidate_ids_selective(
            search_index,
            query_token_ids,
            max_anchors,
            selective,
        ));
    }
    let mut candidate_sets: Vec<Vec<u64>> = Vec::new();
    if query_token_ids.len() >= 3 && has_c3 {
        for tri in query_token_ids.windows(3) {
            let Some(ids) = search_index
                .exact_by_trigram
                .get(&(tri[0], tri[1], tri[2]))
            else {
                return Some(Vec::new());
            };
            candidate_sets.push(ids.clone());
        }
    } else if query_token_ids.len() >= 2 && has_c2 {
        for pair in query_token_ids.windows(2) {
            let Some(ids) = search_index.exact_by_bigram.get(&(pair[0], pair[1])) else {
                return Some(Vec::new());
            };
            candidate_sets.push(ids.clone());
        }
    } else {
        return None;
    }
    if candidate_sets.is_empty() {
        return Some(Vec::new());
    }
    candidate_sets.sort_by_key(|ids| ids.len());
    if max_anchors > 0 && candidate_sets.len() > max_anchors {
        candidate_sets.truncate(max_anchors);
    }
    let mut candidates = candidate_sets[0].clone();
    for ids in candidate_sets.iter().skip(1) {
        candidates = intersect_sorted(&candidates, ids);
        if candidates.is_empty() {
            return Some(Vec::new());
        }
    }
    Some(candidates)
}

fn scan_blocks_budgeted_opts(
    bs: &Bitstream,
    query_token_ids: &[u32],
    token_budget: usize,
    descending: bool,
    max_segment_id: Option<u64>,
    deliver_tokens: bool,
) -> Result<(Vec<u64>, Vec<Vec<u32>>, BudgetExactStats), String> {
    if !descending && max_segment_id.is_none() && deliver_tokens {
        return scan_blocks_scoped_tokens(bs, query_token_ids, token_budget, None);
    }
    let mut stats = BudgetExactStats::default();
    if query_token_ids.is_empty() || token_budget == 0 {
        return Ok((Vec::new(), Vec::new(), stats));
    }
    let t_total = std::time::Instant::now();
    let qlen = query_token_ids.len();
    let mut sids: Vec<u64> = bs
        .header
        .segment_directory
        .iter()
        .map(|e| e.segment_id)
        .filter(|&sid| max_segment_id.is_none_or(|cap| sid <= cap))
        .collect();
    sids.sort_unstable();
    if descending {
        sids.reverse();
    }
    stats.candidate_segments = sids.len();
    let mut remaining = token_budget;
    let mut selected_ids = Vec::new();
    let mut selected_tokens = Vec::new();
    let mut idx = 0usize;
    while idx < sids.len() && remaining >= qlen {
        let Some((_, blk0)) = bs.seg_len_and_block(sids[idx]) else {
            idx += 1;
            continue;
        };
        let mut end = idx + 1;
        while end < sids.len() {
            match bs.seg_len_and_block(sids[end]) {
                Some((_, b)) if b == blk0 => end += 1,
                _ => break,
            }
        }
        let mut eligible = Vec::new();
        for &sid in &sids[idx..end] {
            stats.ids_checked += 1;
            if let Some(len) = bs.seg_len(sid) {
                let len_us = len as usize;
                if len_us <= remaining && len_us >= qlen {
                    eligible.push(sid);
                } else {
                    stats.skipped_by_length += 1;
                }
            }
        }
        if !eligible.is_empty() {
            verify_and_collect_block(
                bs,
                query_token_ids,
                &eligible,
                descending,
                &mut remaining,
                deliver_tokens,
                &mut selected_ids,
                &mut selected_tokens,
                &mut stats,
            )?;
        }
        idx = end;
    }
    stats.delivered_tokens = token_budget - remaining;
    stats.select_us = (t_total.elapsed().as_micros() as u64).saturating_sub(stats.decode_us);
    Ok((selected_ids, selected_tokens, stats))
}

fn verify_exact_tier_candidates(
    bs: &Bitstream,
    query_token_ids: &[u32],
    candidates: &[u64],
) -> Result<Vec<u64>, String> {
    let (decoded, _) = decode_candidate_tokens_with_stats(bs, candidates)?;
    let mut matches = Vec::new();
    for (segment_id, tokens) in decoded {
        if contains_subsequence(&tokens, query_token_ids) {
            matches.push(segment_id);
        }
    }
    matches.sort_unstable();
    Ok(matches)
}

fn adaptive_exact_plan(
    bs: &Bitstream,
    query_token_ids: &[u32],
    config: AdaptiveExactConfig,
) -> AdaptiveExactPlan {
    let search_index = &bs.header.search_index;
    let full_candidates = exact_tier_candidate_ids_for_bs(bs, query_token_ids, usize::MAX)
        .unwrap_or_else(|| {
            bs.header
                .segment_directory
                .iter()
                .map(|e| e.segment_id)
                .collect()
        });
    let needs_verification = !bs.can_cover_exact_token_query(query_token_ids)
        || exact_tier_needs_verification_for_bs(bs, query_token_ids);
    let full_candidate_segments = full_candidates.len();

    if !bs.can_cover_exact_token_query(query_token_ids)
        || query_token_ids.len() < config.min_query_len
        || config.selective_max_anchors == 0
        || full_candidates.is_empty()
    {
        return AdaptiveExactPlan {
            path: AdaptiveExactPath::Full,
            candidates: full_candidates,
            needs_verification,
            full_candidate_segments,
        };
    }

    let first_bigram_df = query_token_ids
        .windows(2)
        .next()
        .map_or(0, |pair| search_index.exact_count(pair));
    let full_candidate_ratio = if bs.header.segment_count > 0 {
        full_candidate_segments as f64 / bs.header.segment_count as f64
    } else {
        0.0
    };
    let window_count = if bs.has_exact_unigrams() {
        exact_tier_window_postings_selective(search_index, query_token_ids, bs.is_selective_exact())
            .len()
    } else if query_token_ids.len() >= 3 && bs.has_complete_exact_trigrams() {
        query_token_ids.windows(3).len()
    } else if query_token_ids.len() >= 2 && bs.has_complete_exact_bigrams() {
        query_token_ids.windows(2).len()
    } else {
        0
    };

    if first_bigram_df < config.min_first_bigram_df
        || full_candidate_ratio > config.max_full_candidate_segment_ratio
        || config.selective_max_anchors >= window_count
    {
        return AdaptiveExactPlan {
            path: AdaptiveExactPath::Full,
            candidates: full_candidates,
            needs_verification,
            full_candidate_segments,
        };
    }

    let selective_cands =
        exact_tier_candidate_ids_for_bs(bs, query_token_ids, config.selective_max_anchors)
            .unwrap_or_else(|| full_candidates.clone());
    AdaptiveExactPlan {
        path: AdaptiveExactPath::Selective,
        candidates: selective_cands,
        needs_verification,
        full_candidate_segments,
    }
}

/// Return the adaptive decision without executing payload verification.
pub fn choose_adaptive_exact_path(
    bs: &Bitstream,
    query_token_ids: &[u32],
    config: AdaptiveExactConfig,
) -> Result<AdaptiveExactPath, String> {
    if bs.header.archive_mode != format::ArchiveMode::Searchable as u8 {
        return Err("token search is unsupported for non-searchable modes".into());
    }
    if bs.header.feature_flags & format::FEATURE_EXACT_TIER == 0 {
        return Err(
            "exact-tier search is unavailable: archive was not encoded with FEATURE_EXACT_TIER"
                .into(),
        );
    }
    if query_token_ids.is_empty() {
        return Ok(AdaptiveExactPath::Full);
    }
    Ok(adaptive_exact_plan(bs, query_token_ids, config).path)
}

pub fn search_tokens_exact_tier(
    bs: &Bitstream,
    query_token_ids: &[u32],
) -> Result<Vec<u64>, String> {
    search_tokens_exact_tier_selective(bs, query_token_ids, usize::MAX)
}

/// Return exactly the segments selected by full exact search followed by an
/// ascending-ID, whole-segment token-budget scan. The full-answer API remains
/// unchanged. Candidate lengths come from the archive's segment directory, so
/// blocks containing only candidates that cannot fit need not be decompressed.
#[derive(Debug, Clone, Default)]
pub struct BudgetExactStats {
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
    /// Non-zero when FPB absent-key zero-match short-circuit rejected the query with 0 decodes
    /// (`2` = high-DF bigram absent, `3` = high-DF trigram absent).
    pub fpb_pruned_tier: u8,
    pub select_us: u64,
    pub decode_us: u64,
}

fn verify_and_collect_block(
    bs: &Bitstream,
    query_token_ids: &[u32],
    block_cands: &[u64],
    descending: bool,
    remaining: &mut usize,
    deliver_tokens: bool,
    selected_ids: &mut Vec<u64>,
    selected_tokens: &mut Vec<Vec<u32>>,
    stats: &mut BudgetExactStats,
) -> Result<(), String> {
    let mut eligible = Vec::new();
    for &cid in block_cands {
        let len = bs
            .seg_len(cid)
            .ok_or_else(|| format!("segment {} missing from directory", cid))? as usize;
        if len <= *remaining && len >= query_token_ids.len() {
            eligible.push(cid);
        } else {
            stats.skipped_by_length += 1;
        }
    }
    if eligible.is_empty() {
        return Ok(());
    }
    let t_blk = std::time::Instant::now();
    let (mut decoded, access) = decode_candidate_tokens_with_stats(bs, &eligible)?;
    stats.decode_us += t_blk.elapsed().as_micros() as u64;
    stats.decoded_blocks += access.decoded_blocks;
    stats.compressed_bytes_decoded += access.compressed_bytes_decoded;
    if !descending {
        decoded.sort_unstable_by_key(|(sid, _)| *sid);
    } else {
        decoded.sort_unstable_by(|(a, _), (b, _)| b.cmp(a));
    }
    for (sid, tokens) in decoded {
        stats.verified_segments += 1;
        let len = tokens.len();
        if len <= *remaining && contains_subsequence(&tokens, query_token_ids) {
            selected_ids.push(sid);
            if deliver_tokens {
                selected_tokens.push(tokens);
            }
            *remaining -= len;
            if *remaining == 0 {
                break;
            }
        }
    }
    Ok(())
}

/// Core single-pass budget-aware exact search (and optional token delivery) with configurable
/// scan ordering (`descending`), temporal prefix cutoff (`max_segment_id`), and `BudgetSkipMode`.
///
/// When `deliver_tokens == true`, every touched compressed block is decompressed AT MOST ONCE
/// across candidate verification and token recovery (zero double-decode).
pub fn execute_exact_tier_budgeted(
    bs: &Bitstream,
    query_token_ids: &[u32],
    token_budget: usize,
    descending: bool,
    max_segment_id: Option<u64>,
    skip_mode: BudgetSkipMode,
    deliver_tokens: bool,
) -> Result<(Vec<u64>, Vec<Vec<u32>>, BudgetExactStats), String> {
    execute_exact_tier_budgeted_with_fpb_mode(
        bs,
        query_token_ids,
        token_budget,
        descending,
        max_segment_id,
        skip_mode,
        deliver_tokens,
        FpbZeroPruneMode::BigramAndTrigram,
    )
}

pub fn execute_exact_tier_budgeted_with_fpb_mode(
    bs: &Bitstream,
    query_token_ids: &[u32],
    token_budget: usize,
    descending: bool,
    max_segment_id: Option<u64>,
    skip_mode: BudgetSkipMode,
    deliver_tokens: bool,
    fpb_mode: FpbZeroPruneMode,
) -> Result<(Vec<u64>, Vec<Vec<u32>>, BudgetExactStats), String> {
    if bs.header.archive_mode != format::ArchiveMode::Searchable as u8 {
        return Err("token search is unsupported for non-searchable modes".into());
    }
    if bs.header.feature_flags & format::FEATURE_EXACT_TIER == 0 {
        return Err("exact-tier search is unavailable: archive lacks FEATURE_EXACT_TIER".into());
    }
    let mut stats = BudgetExactStats::default();
    if query_token_ids.is_empty() || token_budget == 0 {
        return Ok((Vec::new(), Vec::new(), stats));
    }

    if !bs.can_cover_exact_token_query(query_token_ids) {
        return scan_blocks_budgeted_opts(
            bs,
            query_token_ids,
            token_budget,
            descending,
            max_segment_id,
            deliver_tokens,
        );
    }
    let selective = bs.is_selective_exact();
    let needs_verification = exact_tier_needs_verification_for_bs(bs, query_token_ids);

    // ------------------------------------------------------------------
    // Path 1: Direct exact posting list (qlen=1, indexed qlen=2, indexed qlen=3)
    // ------------------------------------------------------------------
    let t_total = std::time::Instant::now();
    if !needs_verification {
        let t_sel = std::time::Instant::now();
        let selected_ids: Vec<u64>;
        if let Some(resident) = bs.header.search_index.resident_exact.as_ref() {
            let (sel, cand_n, deliv_tok, tel) = resident.select_direct_budgeted(
                query_token_ids,
                token_budget,
                descending,
                max_segment_id,
                bs.global_min_seg_len,
                skip_mode,
                |sid| bs.seg_len(sid).unwrap_or(0),
            );
            selected_ids = sel;
            stats.candidate_segments = cand_n;
            stats.delivered_tokens = deliv_tok;
            stats.ids_checked = tel.ids_checked;
            stats.blocks_checked = tel.blocks_checked;
            stats.blocks_skipped = tel.blocks_skipped;
            stats.early_stopped = tel.early_stopped;
            stats.skipped_by_length = tel.ids_checked.saturating_sub(selected_ids.len());
        } else {
            // Expanded posting path (zero-clone slice reference!)
            let slice: &[u64] = match query_token_ids {
                [a] => bs
                    .header
                    .search_index
                    .exact_by_token
                    .get(a)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]),
                [a, b] => bs
                    .header
                    .search_index
                    .exact_by_bigram
                    .get(&(*a, *b))
                    .map(Vec::as_slice)
                    .unwrap_or(&[]),
                [a, b, c] => bs
                    .header
                    .search_index
                    .exact_by_trigram
                    .get(&(*a, *b, *c))
                    .map(Vec::as_slice)
                    .unwrap_or(&[]),
                _ => &[],
            };
            stats.candidate_segments = slice.len();
            let mut remaining = token_budget;
            let mut sel = Vec::new();
            let stop_floor: usize = match skip_mode {
                BudgetSkipMode::Sequential => 0,
                BudgetSkipMode::GlobalMin => {
                    if bs.global_min_seg_len == u32::MAX {
                        0
                    } else {
                        bs.global_min_seg_len as usize
                    }
                }
                BudgetSkipMode::ListMin | BudgetSkipMode::PageMin => 0,
            };
            let end_idx = if let Some(cap) = max_segment_id {
                slice.partition_point(|&id| id <= cap)
            } else {
                slice.len()
            };
            let active = &slice[..end_idx];
            if !descending {
                for &sid in active {
                    if stop_floor > 0 && remaining < stop_floor {
                        stats.early_stopped = true;
                        break;
                    }
                    stats.ids_checked += 1;
                    let len = bs
                        .seg_len(sid)
                        .ok_or_else(|| format!("segment {} missing from directory", sid))?
                        as usize;
                    if len <= remaining {
                        sel.push(sid);
                        remaining -= len;
                        if remaining == 0 {
                            stats.early_stopped = true;
                            break;
                        }
                    } else {
                        stats.skipped_by_length += 1;
                    }
                }
            } else {
                for &sid in active.iter().rev() {
                    if stop_floor > 0 && remaining < stop_floor {
                        stats.early_stopped = true;
                        break;
                    }
                    stats.ids_checked += 1;
                    let len = bs
                        .seg_len(sid)
                        .ok_or_else(|| format!("segment {} missing from directory", sid))?
                        as usize;
                    if len <= remaining {
                        sel.push(sid);
                        remaining -= len;
                        if remaining == 0 {
                            stats.early_stopped = true;
                            break;
                        }
                    } else {
                        stats.skipped_by_length += 1;
                    }
                }
            }
            stats.delivered_tokens = token_budget - remaining;
            selected_ids = sel;
        }

        stats.select_us = t_sel.elapsed().as_micros() as u64;
        if !deliver_tokens || selected_ids.is_empty() {
            return Ok((selected_ids, Vec::new(), stats));
        }

        // Single-pass token decode for selected IDs only, preserving selection order!
        let t_dec = std::time::Instant::now();
        let (decoded, access) = decode_candidate_tokens_with_stats(bs, &selected_ids)?;
        stats.decoded_blocks += access.decoded_blocks;
        stats.compressed_bytes_decoded += access.compressed_bytes_decoded;
        let mut by_id: HashMap<u64, Vec<u32>> = decoded.into_iter().collect();
        let mut selected_tokens = Vec::with_capacity(selected_ids.len());
        for &sid in &selected_ids {
            let toks = by_id
                .remove(&sid)
                .ok_or_else(|| format!("decoded tokens missing for segment {}", sid))?;
            selected_tokens.push(toks);
        }
        stats.decode_us = t_dec.elapsed().as_micros() as u64;
        return Ok((selected_ids, selected_tokens, stats));
    }

    // ------------------------------------------------------------------
    // Path 2: Verification required (qlen>=4 or pruned qlen=2/3)
    // Sound FPB absent-key short-circuit BEFORE posting intersection!
    // ------------------------------------------------------------------
    let mut remaining = token_budget;
    let mut selected_ids = Vec::new();
    let mut selected_tokens = Vec::new();

    let pruned_tier = fpb_absent_zero_prune(bs, query_token_ids, fpb_mode);
    if pruned_tier != 0 {
        stats.fpb_pruned_tier = pruned_tier;
        stats.early_stopped = true;
        stats.select_us = t_total.elapsed().as_micros() as u64;
        return Ok((selected_ids, selected_tokens, stats));
    }

    if let Some(resident) = bs.header.search_index.resident_exact.as_ref() {
        if skip_mode == BudgetSkipMode::PageMin || skip_mode == BudgetSkipMode::ListMin {
            let lists = match resident.collect_query_lists_with_tiers(
                query_token_ids,
                usize::MAX,
                bs.has_exact_unigrams(),
                bs.has_complete_exact_bigrams(),
                bs.has_complete_exact_trigrams(),
                selective,
            ) {
                crate::resident_postings::QueryListsResult::Empty => {
                    return Ok((selected_ids, selected_tokens, stats));
                }
                crate::resident_postings::QueryListsResult::FallbackScan => {
                    return scan_blocks_budgeted_opts(
                        bs,
                        query_token_ids,
                        token_budget,
                        descending,
                        max_segment_id,
                        deliver_tokens,
                    );
                }
                crate::resident_postings::QueryListsResult::Lists(v) => v,
            };
            let driver = lists[0];
            let others = &lists[1..];
            let mut caches: Vec<Option<(usize, [u64; POSTING_BLOCK], usize)>> =
                vec![None; others.len()];
            let driver_min = resident.list_min_len(driver) as usize;
            let qlen = query_token_ids.len();
            let stop_floor = driver_min.max(qlen);
            if remaining < stop_floor {
                stats.early_stopped = true;
                return Ok((selected_ids, selected_tokens, stats));
            }
            stats.candidate_segments = driver.count as usize;
            let mut cur_block_id: Option<u32> = None;
            let mut cur_block_cands: Vec<u64> = Vec::new();
            let mut buf = [0u64; POSTING_BLOCK];

            let mut process_id = |sid: u64,
                                  remaining: &mut usize,
                                  cur_block_id: &mut Option<u32>,
                                  cur_block_cands: &mut Vec<u64>,
                                  selected_ids: &mut Vec<u64>,
                                  selected_tokens: &mut Vec<Vec<u32>>,
                                  stats: &mut BudgetExactStats|
             -> Result<bool, String> {
                stats.ids_checked += 1;
                let (len, blk_id) = bs
                    .seg_len_and_block(sid)
                    .ok_or_else(|| format!("segment {} missing from directory", sid))?;
                let len_us = len as usize;
                if len_us > *remaining || len_us < qlen {
                    stats.skipped_by_length += 1;
                    return Ok(false);
                }
                for (other, cache) in others.iter().zip(caches.iter_mut()) {
                    if !resident.contains(other, sid, cache) {
                        return Ok(false);
                    }
                }
                if let Some(prev_blk) = *cur_block_id {
                    if prev_blk != blk_id && !cur_block_cands.is_empty() {
                        verify_and_collect_block(
                            bs,
                            query_token_ids,
                            cur_block_cands,
                            descending,
                            remaining,
                            deliver_tokens,
                            selected_ids,
                            selected_tokens,
                            stats,
                        )?;
                        cur_block_cands.clear();
                        if *remaining < stop_floor {
                            stats.early_stopped = true;
                            return Ok(true);
                        }
                    }
                }
                *cur_block_id = Some(blk_id);
                if len_us <= *remaining {
                    cur_block_cands.push(sid);
                } else {
                    stats.skipped_by_length += 1;
                }
                Ok(false)
            };

            if driver.skip_count == 0 {
                stats.blocks_checked += 1;
                let n = resident.decode_into(driver.start as usize, driver.count as usize, &mut buf);
                if !descending {
                    for &sid in &buf[..n] {
                        if let Some(cap) = max_segment_id {
                            if sid > cap {
                                break;
                            }
                        }
                        if process_id(
                            sid,
                            &mut remaining,
                            &mut cur_block_id,
                            &mut cur_block_cands,
                            &mut selected_ids,
                            &mut selected_tokens,
                            &mut stats,
                        )? {
                            break;
                        }
                    }
                } else {
                    for &sid in buf[..n].iter().rev() {
                        if let Some(cap) = max_segment_id {
                            if sid > cap {
                                continue;
                            }
                        }
                        if process_id(
                            sid,
                            &mut remaining,
                            &mut cur_block_id,
                            &mut cur_block_cands,
                            &mut selected_ids,
                            &mut selected_tokens,
                            &mut stats,
                        )? {
                            break;
                        }
                    }
                }
            } else {
                let skips = resident.skips_of(driver);
                if !descending {
                    'outer_asc: for block in skips {
                        stats.blocks_checked += 1;
                        if skip_mode == BudgetSkipMode::PageMin
                            && (block.min_len as usize) > remaining
                        {
                            stats.blocks_skipped += 1;
                            continue;
                        }
                        let n =
                            resident.decode_into(block.start as usize, block.count as usize, &mut buf);
                        if let Some(cap) = max_segment_id {
                            if n > 0 && buf[0] > cap {
                                break;
                            }
                        }
                        for &sid in &buf[..n] {
                            if let Some(cap) = max_segment_id {
                                if sid > cap {
                                    break 'outer_asc;
                                }
                            }
                            if process_id(
                                sid,
                                &mut remaining,
                                &mut cur_block_id,
                                &mut cur_block_cands,
                                &mut selected_ids,
                                &mut selected_tokens,
                                &mut stats,
                            )? {
                                break 'outer_asc;
                            }
                        }
                    }
                } else {
                    let last_blk_idx = if let Some(cap) = max_segment_id {
                        let p = skips.partition_point(|b| b.max < cap);
                        if p < skips.len() { p } else { skips.len() - 1 }
                    } else {
                        skips.len() - 1
                    };
                    'outer_desc: for block in skips[..=last_blk_idx].iter().rev() {
                        stats.blocks_checked += 1;
                        if skip_mode == BudgetSkipMode::PageMin
                            && (block.min_len as usize) > remaining
                        {
                            stats.blocks_skipped += 1;
                            continue;
                        }
                        let n =
                            resident.decode_into(block.start as usize, block.count as usize, &mut buf);
                        for &sid in buf[..n].iter().rev() {
                            if let Some(cap) = max_segment_id {
                                if sid > cap {
                                    continue;
                                }
                            }
                            if process_id(
                                sid,
                                &mut remaining,
                                &mut cur_block_id,
                                &mut cur_block_cands,
                                &mut selected_ids,
                                &mut selected_tokens,
                                &mut stats,
                            )? {
                                break 'outer_desc;
                            }
                        }
                    }
                }
            }
            if !cur_block_cands.is_empty() && remaining >= stop_floor {
                verify_and_collect_block(
                    bs,
                    query_token_ids,
                    &cur_block_cands,
                    descending,
                    &mut remaining,
                    deliver_tokens,
                    &mut selected_ids,
                    &mut selected_tokens,
                    &mut stats,
                )?;
            }
            stats.delivered_tokens = token_budget - remaining;
            stats.select_us = (t_total.elapsed().as_micros() as u64).saturating_sub(stats.decode_us);
            return Ok((selected_ids, selected_tokens, stats));
        }
    }

    // Fallback / Sequential / Expanded verification path (still single-pass & zero HashMap!)
    let Some(mut candidates) =
        exact_tier_candidate_ids_for_bs_with_fpb(bs, query_token_ids, usize::MAX, fpb_mode)
    else {
        return scan_blocks_budgeted_opts(
            bs,
            query_token_ids,
            token_budget,
            descending,
            max_segment_id,
            deliver_tokens,
        );
    };
    if let Some(cap) = max_segment_id {
        let end = candidates.partition_point(|&id| id <= cap);
        candidates.truncate(end);
    }
    if descending {
        candidates.reverse();
    }
    stats.candidate_segments = candidates.len();
    let stop_floor: usize = match skip_mode {
        BudgetSkipMode::Sequential => 0,
        BudgetSkipMode::GlobalMin => {
            if bs.global_min_seg_len == u32::MAX {
                0
            } else {
                bs.global_min_seg_len as usize
            }
        }
        BudgetSkipMode::ListMin | BudgetSkipMode::PageMin => query_token_ids.len(),
    };
    let mut index = 0;
    while index < candidates.len() && remaining > 0 {
        if stop_floor > 0 && remaining < stop_floor {
            stats.early_stopped = true;
            break;
        }
        let (_, block_id) = bs
            .seg_len_and_block(candidates[index])
            .ok_or_else(|| format!("segment {} missing from directory", candidates[index]))?;
        let mut end = index + 1;
        while end < candidates.len() {
            let (_, next_blk) = bs
                .seg_len_and_block(candidates[end])
                .ok_or_else(|| format!("segment {} missing from directory", candidates[end]))?;
            if next_blk != block_id {
                break;
            }
            end += 1;
        }
        stats.ids_checked += end - index;
        verify_and_collect_block(
            bs,
            query_token_ids,
            &candidates[index..end],
            descending,
            &mut remaining,
            deliver_tokens,
            &mut selected_ids,
            &mut selected_tokens,
            &mut stats,
        )?;
        index = end;
    }
    stats.delivered_tokens = token_budget - remaining;
    stats.select_us = (t_total.elapsed().as_micros() as u64).saturating_sub(stats.decode_us);
    Ok((selected_ids, selected_tokens, stats))
}

pub fn search_tokens_exact_tier_budgeted_opts(
    bs: &Bitstream,
    query_token_ids: &[u32],
    token_budget: usize,
    descending: bool,
    max_segment_id: Option<u64>,
    skip_mode: BudgetSkipMode,
) -> Result<(Vec<u64>, BudgetExactStats), String> {
    let (ids, _, stats) = execute_exact_tier_budgeted(
        bs,
        query_token_ids,
        token_budget,
        descending,
        max_segment_id,
        skip_mode,
        false,
    )?;
    Ok((ids, stats))
}

pub fn deliver_tokens_exact_tier_budgeted_opts(
    bs: &Bitstream,
    query_token_ids: &[u32],
    token_budget: usize,
    descending: bool,
    max_segment_id: Option<u64>,
    skip_mode: BudgetSkipMode,
) -> Result<(Vec<u64>, Vec<Vec<u32>>, BudgetExactStats), String> {
    execute_exact_tier_budgeted_with_fpb_mode(
        bs,
        query_token_ids,
        token_budget,
        descending,
        max_segment_id,
        skip_mode,
        true,
        FpbZeroPruneMode::BigramAndTrigram,
    )
}

pub fn deliver_tokens_exact_tier_budgeted_opts_with_fpb_mode(
    bs: &Bitstream,
    query_token_ids: &[u32],
    token_budget: usize,
    descending: bool,
    max_segment_id: Option<u64>,
    skip_mode: BudgetSkipMode,
    fpb_mode: FpbZeroPruneMode,
) -> Result<(Vec<u64>, Vec<Vec<u32>>, BudgetExactStats), String> {
    execute_exact_tier_budgeted_with_fpb_mode(
        bs,
        query_token_ids,
        token_budget,
        descending,
        max_segment_id,
        skip_mode,
        true,
        fpb_mode,
    )
}

pub fn search_tokens_exact_tier_budgeted(
    bs: &Bitstream,
    query_token_ids: &[u32],
    token_budget: usize,
) -> Result<(Vec<u64>, BudgetExactStats), String> {
    search_tokens_exact_tier_budgeted_opts(
        bs,
        query_token_ids,
        token_budget,
        false,
        None,
        BudgetSkipMode::PageMin,
    )
}

pub fn search_tokens_exact_tier_selective(
    bs: &Bitstream,
    query_token_ids: &[u32],
    max_anchors: usize,
) -> Result<Vec<u64>, String> {
    if bs.header.archive_mode != format::ArchiveMode::Searchable as u8 {
        return Err("token search is unsupported for non-searchable modes".into());
    }
    if bs.header.feature_flags & format::FEATURE_EXACT_TIER == 0 {
        return Err(
            "exact-tier search is unavailable: archive was not encoded with FEATURE_EXACT_TIER"
                .into(),
        );
    }
    if query_token_ids.is_empty() {
        return Ok(Vec::new());
    }

    let Some(candidates) = exact_tier_candidate_ids_for_bs(bs, query_token_ids, max_anchors) else {
        let (ids, _, _) = scan_blocks_scoped_tokens(bs, query_token_ids, usize::MAX, None)?;
        return Ok(ids);
    };
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    if !exact_tier_needs_verification_for_bs(bs, query_token_ids) {
        return Ok(candidates);
    }
    verify_exact_tier_candidates(bs, query_token_ids, &candidates)
}

/// Cost-aware but exact query execution over the integrated exact tier.
///
/// The decision uses only archive-visible query features. Both branches retain
/// final contiguous-token verification, so the selected path cannot change the
/// segment-level answer contract.
pub fn search_tokens_adaptive_exact(
    bs: &Bitstream,
    query_token_ids: &[u32],
    config: AdaptiveExactConfig,
) -> Result<Vec<u64>, String> {
    if bs.header.archive_mode != format::ArchiveMode::Searchable as u8 {
        return Err("token search is unsupported for non-searchable modes".into());
    }
    if bs.header.feature_flags & format::FEATURE_EXACT_TIER == 0 {
        return Err(
            "exact-tier search is unavailable: archive was not encoded with FEATURE_EXACT_TIER"
                .into(),
        );
    }
    if query_token_ids.is_empty() {
        return Ok(Vec::new());
    }

    let plan = adaptive_exact_plan(bs, query_token_ids, config);
    if plan.candidates.is_empty() {
        return Ok(Vec::new());
    }
    if !plan.needs_verification {
        return Ok(plan.candidates);
    }
    verify_exact_tier_candidates(bs, query_token_ids, &plan.candidates)
}

/// Profile the paper-facing exact tier without changing its candidate or
/// verification semantics. Short exact postings are segment-complete and need
/// no payload decode; longer phrases are verified after window intersection.
pub fn search_tokens_exact_tier_profile(
    bs: &Bitstream,
    query_token_ids: &[u32],
) -> Result<(Vec<u64>, SearchProfile), String> {
    let mut profile = SearchProfile::default();
    let total_start = std::time::Instant::now();

    if bs.header.archive_mode != format::ArchiveMode::Searchable as u8 {
        return Err("token search is unsupported for non-searchable modes".into());
    }
    if bs.header.feature_flags & format::FEATURE_EXACT_TIER == 0 {
        return Err(
            "exact-tier search is unavailable: archive was not encoded with FEATURE_EXACT_TIER"
                .into(),
        );
    }
    if query_token_ids.is_empty() {
        profile.t_total_us = total_start.elapsed().as_micros() as u64;
        return Ok((Vec::new(), profile));
    }

    if !bs.can_cover_exact_token_query(query_token_ids) {
        let (matches, _, st) = scan_blocks_scoped_tokens(bs, query_token_ids, usize::MAX, None)?;
        profile.candidate_segments = st.candidate_segments as u32;
        profile.candidate_blocks = st.decoded_blocks;
        profile.decoded_segments = st.verified_segments as u32;
        profile.decoded_blocks = st.decoded_blocks;
        profile.compressed_bytes_decoded = st.compressed_bytes_decoded;
        profile.t_decode_segments_us = st.decode_us;
        profile.t_verify_us = st.select_us;
        profile.match_count = matches.len() as u32;
        profile.t_total_us = total_start.elapsed().as_micros() as u64;
        return Ok((matches, profile));
    }

    let posting_start = std::time::Instant::now();
    let (candidates, needs_verification) =
        match exact_tier_candidate_ids_for_bs(bs, query_token_ids, usize::MAX) {
            Some(cands) => (cands, exact_tier_needs_verification_for_bs(bs, query_token_ids)),
            None => {
                let (matches, _, st) =
                    scan_blocks_scoped_tokens(bs, query_token_ids, usize::MAX, None)?;
                profile.candidate_segments = st.candidate_segments as u32;
                profile.candidate_blocks = st.decoded_blocks;
                profile.decoded_segments = st.verified_segments as u32;
                profile.decoded_blocks = st.decoded_blocks;
                profile.compressed_bytes_decoded = st.compressed_bytes_decoded;
                profile.t_decode_segments_us = st.decode_us;
                profile.t_verify_us = st.select_us;
                profile.match_count = matches.len() as u32;
                profile.t_total_us = total_start.elapsed().as_micros() as u64;
                return Ok((matches, profile));
            }
        };
    profile.t_posting_lookup_us = posting_start.elapsed().as_micros() as u64;
    profile.candidate_segments = candidates.len() as u32;

    let block_lookup_start = std::time::Instant::now();
    let candidate_blocks: BTreeSet<u32> = candidates
        .iter()
        .filter_map(|segment_id| {
            bs.segment_to_dir_idx
                .get(segment_id)
                .map(|idx| bs.header.segment_directory[*idx].block_id)
        })
        .collect();
    profile.candidate_blocks = candidate_blocks.len() as u32;
    profile.t_block_entries_sorted_us = block_lookup_start.elapsed().as_micros() as u64;
    profile.t_candidate_discovery_us =
        profile.t_posting_lookup_us + profile.t_block_entries_sorted_us;

    if candidates.is_empty() {
        profile.t_total_us = total_start.elapsed().as_micros() as u64;
        return Ok((Vec::new(), profile));
    }
    if !needs_verification {
        profile.match_count = candidates.len() as u32;
        profile.t_total_us = total_start.elapsed().as_micros() as u64;
        return Ok((candidates, profile));
    }

    let decode_start = std::time::Instant::now();
    let (decoded, stats) = decode_segments_with_stats(bs, &candidates)?;
    profile.t_decode_segments_us = decode_start.elapsed().as_micros() as u64;
    profile.decoded_segments = decoded.len() as u32;
    profile.decoded_blocks = stats.decoded_blocks;
    profile.compressed_bytes_decoded = stats.compressed_bytes_decoded;
    profile.block_tokens_covered = stats.block_tokens_covered;

    let verify_start = std::time::Instant::now();
    let mut matches = Vec::new();
    for seg in decoded {
        if contains_subsequence(&seg.token_ids, query_token_ids) {
            matches.push(seg.segment_id);
        }
    }
    matches.sort_unstable();
    profile.t_verify_us = verify_start.elapsed().as_micros() as u64;
    profile.match_count = matches.len() as u32;
    profile.t_total_us = total_start.elapsed().as_micros() as u64;
    Ok((matches, profile))
}

/// Surface-robust exact search over a set of variant token queries.
///
/// A caller that holds a *surface string* rather than a token sequence cannot
/// know which BPE merge boundaries the archived segments used to realize that
/// surface, so it must query several plausible tokenizations.  Running each
/// variant through [`search_tokens_exact_tier`] re-decodes the same compressed
/// blocks once per variant, which makes robustness look far more expensive
/// than the underlying work.
///
/// This entry point keeps the exact answer contract but restructures the work:
/// every variant's candidate set is computed from postings alone, the union is
/// decoded exactly once, and each decoded segment is accepted when *any*
/// variant occurs in it as a subsequence.  Verification therefore stays exact
/// while decompression cost stops scaling with the number of variants.
pub fn search_tokens_variants_union(
    bs: &Bitstream,
    variants: &[Vec<u32>],
) -> Result<Vec<u64>, String> {
    if bs.header.archive_mode != format::ArchiveMode::Searchable as u8 {
        return Err("token search is unsupported for non-searchable modes".into());
    }
    if bs.header.feature_flags & format::FEATURE_EXACT_TIER == 0 {
        return Err(
            "exact-tier search is unavailable: archive was not encoded with FEATURE_EXACT_TIER"
                .into(),
        );
    }

    // Variants whose posting lists are segment-complete need no verification:
    // their candidate set already is their answer set, so those ids are
    // collected directly.  Longer phrases, and three-token phrases whose
    // trigram is not indexed, still need contiguous-token verification after
    // decompression.  The split mirrors `exact_tier_needs_verification` so the
    // union path returns exactly what querying each variant separately would.
    let mut short_answers: Vec<u64> = Vec::new();
    let mut long_candidates: Vec<u64> = Vec::new();
    let mut verifying: Vec<&Vec<u32>> = Vec::new();
    let mut has_uncovered = false;

    for variant in variants {
        if variant.is_empty() {
            continue;
        }
        match exact_tier_candidate_ids_for_bs(bs, variant, usize::MAX) {
            None => {
                has_uncovered = true;
                verifying.push(variant);
            }
            Some(candidates) => {
                if exact_tier_needs_verification_for_bs(bs, variant) {
                    long_candidates.extend(candidates);
                    verifying.push(variant);
                } else {
                    short_answers.extend(candidates);
                }
            }
        }
    }
    short_answers.sort_unstable();
    short_answers.dedup();
    if has_uncovered {
        long_candidates = bs
            .header
            .segment_directory
            .iter()
            .map(|e| e.segment_id)
            .filter(|sid| short_answers.binary_search(sid).is_err())
            .collect();
    }
    long_candidates.sort_unstable();
    long_candidates.dedup();

    if long_candidates.is_empty() || verifying.is_empty() {
        return Ok(short_answers);
    }

    // One decompression pass over the verifying union; a segment is an answer
    // when any verifying variant occurs in it as a contiguous token
    // subsequence.
    let decoded = decode_segments(bs, &long_candidates)?;
    let mut matches = short_answers;
    for seg in decoded {
        for variant in &verifying {
            if contains_subsequence(&seg.token_ids, variant) {
                matches.push(seg.segment_id);
                break;
            }
        }
    }
    matches.sort_unstable();
    matches.dedup();
    Ok(matches)
}

/// Cost-ordered cascade over variant token queries.
///
/// [`search_tokens_variants_union`] answers every variant in one decode pass,
/// but when the variant family is large the cheapest variants are also the
/// least selective: single-token merge variants produce unigram posting lists
/// whose union dominates the decode cost.  Measurement on the frozen 60-query
/// deep-archive set shows the two-variant *minimal* family already recovers
/// most answers in ~2 ms, while the *full* family recovers the rest at ~670 ms.
///
/// A caller that only needs the first ``min_hits`` verified answers therefore
/// should not pay for the whole family.  This entry point processes variant
/// batches in cost order, accumulating candidates, and stops as soon as
/// ``min_hits`` verified segments are known.  Every returned id is still
/// verified exactly -- a batch's short variants are posting-complete by
/// construction and its long variants are decoded and subsequence-checked -- so
/// early exit trades only *completeness*, never correctness.  Callers that need
/// the full answer set pass ``min_hits = usize::MAX`` and recover the union.
pub fn search_tokens_variants_cascade(
    bs: &Bitstream,
    batches: &[Vec<Vec<u32>>],
    min_hits: usize,
) -> Result<Vec<u64>, String> {
    if bs.header.archive_mode != format::ArchiveMode::Searchable as u8 {
        return Err("token search is unsupported for non-searchable modes".into());
    }
    if bs.header.feature_flags & format::FEATURE_EXACT_TIER == 0 {
        return Err(
            "exact-tier search is unavailable: archive was not encoded with FEATURE_EXACT_TIER"
                .into(),
        );
    }

    let mut short_answers: Vec<u64> = Vec::new();
    let mut long_candidates: Vec<u64> = Vec::new();
    let mut long_variants: Vec<&Vec<u32>> = Vec::new();
    let mut has_uncovered = false;

    for batch in batches {
        for variant in batch {
            if variant.is_empty() {
                continue;
            }
            match exact_tier_candidate_ids_for_bs(bs, variant, usize::MAX) {
                None => {
                    has_uncovered = true;
                    long_variants.push(variant);
                }
                Some(candidates) => {
                    if exact_tier_needs_verification_for_bs(bs, variant) {
                        long_candidates.extend(candidates);
                        long_variants.push(variant);
                    } else {
                        short_answers.extend(candidates);
                    }
                }
            }
        }
        short_answers.sort_unstable();
        short_answers.dedup();
        long_candidates.sort_unstable();
        long_candidates.dedup();

        // Verified answers known so far.  The long side needs a decode pass, but
        // only when the posting-complete short side cannot already satisfy the
        // request -- otherwise the batch is answered from postings alone.
        let mut matches = short_answers.clone();
        if (!long_candidates.is_empty() || has_uncovered)
            && !long_variants.is_empty()
            && (min_hits == usize::MAX || matches.len() < min_hits)
        {
            let decode_targets: Vec<u64> = if has_uncovered {
                let mut all: Vec<u64> = bs
                    .header
                    .segment_directory
                    .iter()
                    .map(|e| e.segment_id)
                    .filter(|sid| short_answers.binary_search(sid).is_err())
                    .collect();
                all.sort_unstable();
                all.dedup();
                all
            } else {
                long_candidates.clone()
            };
            if !decode_targets.is_empty() {
                let decoded = decode_segments(bs, &decode_targets)?;
                for seg in decoded {
                    for variant in &long_variants {
                        if contains_subsequence(&seg.token_ids, variant) {
                            matches.push(seg.segment_id);
                            break;
                        }
                    }
                }
            }
        }
        matches.sort_unstable();
        matches.dedup();
        if min_hits != usize::MAX && matches.len() >= min_hits {
            return Ok(matches);
        }
    }

    let mut matches = short_answers;
    if (!long_candidates.is_empty() || has_uncovered) && !long_variants.is_empty() {
        let decode_targets: Vec<u64> = if has_uncovered {
            let mut all: Vec<u64> = bs
                .header
                .segment_directory
                .iter()
                .map(|e| e.segment_id)
                .filter(|sid| matches.binary_search(sid).is_err())
                .collect();
            all.sort_unstable();
            all.dedup();
            all
        } else {
            long_candidates
        };
        if !decode_targets.is_empty() {
            let decoded = decode_segments(bs, &decode_targets)?;
            for seg in decoded {
                for variant in &long_variants {
                    if contains_subsequence(&seg.token_ids, variant) {
                        matches.push(seg.segment_id);
                        break;
                    }
                }
            }
        }
    }
    matches.sort_unstable();
    matches.dedup();
    Ok(matches)
}

pub fn search_tokens(bs: &Bitstream, query_token_ids: &[u32]) -> Result<Vec<u64>, String> {
    if bs.header.archive_mode != format::ArchiveMode::Searchable as u8 {
        return Err("token search is unsupported for non-searchable modes".into());
    }
    if query_token_ids.is_empty() {
        return Ok(Vec::new());
    }

    let candidate_segment_ids = candidate_segment_ids_for_query(bs, query_token_ids)?;
    if candidate_segment_ids.is_empty() {
        return Ok(Vec::new());
    }

    let decoded = decode_segments(bs, &candidate_segment_ids)?;
    let mut matches = Vec::new();
    for seg in decoded {
        if contains_subsequence(&seg.token_ids, query_token_ids) {
            matches.push(seg.segment_id);
        }
    }
    matches.sort_unstable();
    Ok(matches)
}

/// Phase 3: Lookup-only search — returns candidate segment IDs without decoding.
/// Skips decode_segments + verification. Useful when caller only needs "which segments match"
/// and can tolerate false positives from witness narrowing.
pub fn search_tokens_lookup_only(
    bs: &Bitstream,
    query_token_ids: &[u32],
) -> Result<Vec<u64>, String> {
    if bs.header.archive_mode != format::ArchiveMode::Searchable as u8 {
        return Err("token search is unsupported for non-searchable modes".into());
    }
    if query_token_ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut candidates = candidate_segment_ids_for_query(bs, query_token_ids)?;
    candidates.sort_unstable();
    Ok(candidates)
}

/// Phase 5: Rarest-anchor search — order query tokens by DF ascending,
/// use the rarest token as the anchor for initial candidate set.
/// For multi-token queries, this can significantly reduce the candidate set
/// by starting from the most selective token.
pub fn search_tokens_rarest_anchor(
    bs: &Bitstream,
    query_token_ids: &[u32],
) -> Result<Vec<u64>, String> {
    if bs.header.archive_mode != format::ArchiveMode::Searchable as u8 {
        return Err("token search is unsupported for non-searchable modes".into());
    }
    if query_token_ids.is_empty() {
        return Ok(Vec::new());
    }

    // 1. Estimate DF for each query token (from by_token posting length)
    let mut token_dfs: Vec<(u32, usize)> = query_token_ids
        .iter()
        .map(|&tok| {
            let df = bs
                .header
                .search_index
                .by_token
                .get(&tok)
                .map(|p| p.len())
                .unwrap_or(0);
            (tok, df)
        })
        .collect();

    // 2. Sort by DF ascending (rarest first)
    token_dfs.sort_by_key(|x| x.1);

    // 3. Use the rarest token's posting as initial candidate blocks
    let rarest = &token_dfs[0];
    if rarest.1 == 0 {
        return Ok(Vec::new()); // rarest token not in index → no matches
    }

    // 4. Intersect candidate blocks across all query tokens
    let mut candidate_blocks: Option<BTreeSet<u32>> = None;
    for &(tok, _) in &token_dfs {
        if let Some(posting) = bs.header.search_index.by_token.get(&tok) {
            let blocks: BTreeSet<u32> = posting.iter().map(|&v| v as u32).collect();
            candidate_blocks = Some(match candidate_blocks {
                Some(prev) => prev.intersection(&blocks).copied().collect(),
                None => blocks,
            });
        }
    }
    let candidate_blocks = candidate_blocks.unwrap_or_default();

    if candidate_blocks.is_empty() {
        return Ok(Vec::new());
    }

    // 5. For each candidate block, get entries (skip witness — rarest anchor is the selectivity)
    let mut candidate_segment_ids: Vec<u64> = Vec::new();
    for block_id in candidate_blocks {
        let entries = block_entries_sorted(bs, block_id);
        for entry in entries {
            candidate_segment_ids.push(entry.segment_id);
        }
    }
    candidate_segment_ids.sort_unstable();
    candidate_segment_ids.dedup();

    if candidate_segment_ids.is_empty() {
        return Ok(Vec::new());
    }

    // 6. Decode + verify only the narrowed candidate set
    let decoded = decode_segments(bs, &candidate_segment_ids)?;
    let mut matches = Vec::new();
    for seg in decoded {
        if contains_subsequence(&seg.token_ids, query_token_ids) {
            matches.push(seg.segment_id);
        }
    }
    matches.sort_unstable();
    Ok(matches)
}

/// Phase 6: Optimized sequential scan for low-selectivity queries.
/// When candidate_blocks ≈ total blocks, skip per-segment dispatch overhead
/// and do a single-pass scan over all decompressed blocks.
pub fn search_tokens_seqscan(bs: &Bitstream, query_token_ids: &[u32]) -> Result<Vec<u64>, String> {
    if bs.header.archive_mode != format::ArchiveMode::Searchable as u8 {
        return Err("token search is unsupported for non-searchable modes".into());
    }
    if query_token_ids.is_empty() {
        return Ok(Vec::new());
    }

    let mut matches = Vec::new();

    // Single-pass: decompress each block, scan all segments for subsequence match
    for block in &bs.blocks {
        let decompressed = decompress_block(block)?;

        // Use segment_directory to get entries for this block
        let entries = block_entries_sorted(bs, block.block_id);
        if entries.is_empty() {
            continue;
        }

        let mut pos = 0usize;
        for entry in entries {
            // Skip to the right position in the decompressed data
            let token_count = entry.length_in_tokens as usize;
            // Extract tokens for this segment
            let seg_tokens: Vec<u32> = (0..token_count)
                .map(|_| varint_decode(&decompressed, &mut pos).unwrap_or(0))
                .collect();

            if contains_subsequence(&seg_tokens, query_token_ids) {
                matches.push(entry.segment_id);
            }
        }
    }

    matches.sort_unstable();
    Ok(matches)
}

/// Planner thresholds calibrated by oracle-regret grid search on 11M real_traces.
/// See: results/planner_threshold_best.json
/// Score function: p50 + 2*p95 + 0.5*mean_regret + 100000*FN
/// Test results: p50=83.7ms (V0=103.6), worst_regret=3.86 (V0=71.09), FN=0
const TAU_BIGRAM: f64 = 0.10; // bigram-first guard: if min_bigram_block_ratio <= this, default wins
const GAMMA_ANCHOR: f64 = 0.50; // rarest_anchor must reduce blocks to <= this fraction of default
const TAU_ANCHOR_MAX: f64 = 0.50; // AND rarest_anchor_block_ratio must be <= this
const TAU_SCAN_BLOCKS: f64 = 0.50; // seqscan threshold: if default_candidate_block_ratio >= this, seqscan

/// Phase 7: Selectivity-aware planner — chooses search path based on query stats.
/// Calibrated by oracle-regret grid search (see results/planner_threshold_best.json).
///
/// Rules (in order):
/// 1. Bigram-first guard: if query has a selective bigram posting, default path
///    already leverages bigram witness — do not override with rarest_anchor.
/// 2. Single-token: bitmap has no improvement over default (Phase 4), so just
///    choose between default (low DF) and seqscan (high DF).
/// 3. Rarest-anchor guard: only choose rarest_anchor if it significantly reduces
///    candidate blocks vs default (anchor_reduction <= GAMMA_ANCHOR AND
///    rarest_anchor_block_ratio <= TAU_ANCHOR_MAX).
/// 4. Seqscan guard: if default candidate_block_ratio >= TAU_SCAN_BLOCKS,
///    seqscan is cheaper than dispatch overhead.
/// 5. Fallback: default.
pub fn search_tokens_planned(bs: &Bitstream, query_token_ids: &[u32]) -> Result<Vec<u64>, String> {
    if bs.header.archive_mode != format::ArchiveMode::Searchable as u8 {
        return Err("token search is unsupported for non-searchable modes".into());
    }
    if query_token_ids.is_empty() {
        return Ok(Vec::new());
    }

    let est = query_estimate(bs, query_token_ids)?;

    // Rule 1: bigram-first guard
    if est.has_bigram_posting && est.min_bigram_block_ratio <= TAU_BIGRAM {
        return search_tokens(bs, query_token_ids);
    }

    // Rule 2: single-token (bitmap has no improvement, so just default vs seqscan)
    if est.query_len == 1 {
        if est.default_candidate_block_ratio >= TAU_SCAN_BLOCKS {
            return search_tokens_seqscan(bs, query_token_ids);
        }
        return search_tokens(bs, query_token_ids);
    }

    // Rule 3: rarest-anchor must prove itself better
    if est.anchor_reduction_ratio <= GAMMA_ANCHOR && est.rarest_anchor_block_ratio <= TAU_ANCHOR_MAX
    {
        return search_tokens_rarest_anchor(bs, query_token_ids);
    }

    // Rule 4: seqscan for high-touch queries
    if est.default_candidate_block_ratio >= TAU_SCAN_BLOCKS {
        return search_tokens_seqscan(bs, query_token_ids);
    }

    // Fallback
    search_tokens(bs, query_token_ids)
}

/// Phase 4: Bitmap-accelerated search for high-DF tokens.
/// Uses block-level RoaringBitmap intersection to prune candidate blocks,
/// then decodes only the intersected block set.
pub fn search_tokens_bitmap(bs: &Bitstream, query_token_ids: &[u32]) -> Result<Vec<u64>, String> {
    if bs.header.archive_mode != format::ArchiveMode::Searchable as u8 {
        return Err("token search is unsupported for non-searchable modes".into());
    }
    if query_token_ids.is_empty() {
        return Ok(Vec::new());
    }

    // 1. Intersect block bitmaps across all query tokens
    let mut candidate_blocks: Option<roaring::RoaringBitmap> = None;
    for &tok in query_token_ids {
        if let Some(bm) = bs.high_df_bitmap.by_token.get(&tok) {
            candidate_blocks = Some(match candidate_blocks {
                Some(prev) => prev & bm,
                None => bm.clone(),
            });
        } else {
            return Ok(Vec::new()); // token not in index → no matches
        }
    }
    let candidate_blocks = candidate_blocks.unwrap_or_default();
    if candidate_blocks.is_empty() {
        return Ok(Vec::new());
    }

    // 2. Get all segment IDs from candidate blocks
    let mut candidate_segment_ids: Vec<u64> = Vec::new();
    for block_id in candidate_blocks.iter() {
        let entries = block_entries_sorted(bs, block_id);
        for entry in entries {
            candidate_segment_ids.push(entry.segment_id);
        }
    }
    candidate_segment_ids.sort_unstable();
    candidate_segment_ids.dedup();

    if candidate_segment_ids.is_empty() {
        return Ok(Vec::new());
    }

    // 3. Decode + verify
    let decoded = decode_segments(bs, &candidate_segment_ids)?;
    let mut matches = Vec::new();
    for seg in decoded {
        if contains_subsequence(&seg.token_ids, query_token_ids) {
            matches.push(seg.segment_id);
        }
    }
    matches.sort_unstable();
    Ok(matches)
}

/// Phase 8: Top-k block pruning — approximate mode with block-max scoring.
/// Scores each candidate block by sum of max_n_occurrences across query tokens,
/// then decodes only the top-k blocks. Returns verified matches (may have recall < 1.0).
pub fn search_tokens_topk(
    bs: &Bitstream,
    query_token_ids: &[u32],
    k: usize,
) -> Result<Vec<u64>, String> {
    if bs.header.archive_mode != format::ArchiveMode::Searchable as u8 {
        return Err("token search is unsupported for non-searchable modes".into());
    }
    if query_token_ids.is_empty() || k == 0 {
        return Ok(Vec::new());
    }

    // 1. Collect candidate blocks and their upper-bound scores
    //    score(block) = sum over query tokens of (n_postings_for_this_block)
    let mut block_scores: HashMap<u32, u32> = HashMap::new();
    for &tok in query_token_ids {
        if let Some(entries) = bs.block_max_index.by_token.get(&tok) {
            for &(block_id, count) in entries {
                *block_scores.entry(block_id).or_insert(0) += count;
            }
        } else {
            // Token not in index — no matches possible
            return Ok(Vec::new());
        }
    }

    // 2. Sort blocks by score descending, take top-k
    let mut scored: Vec<(u32, u32)> = block_scores.into_iter().collect();
    scored.sort_by(|a, b| b.1.cmp(&a.1));
    let topk_blocks: Vec<u32> = scored.iter().take(k).map(|(b, _)| *b).collect();

    if topk_blocks.is_empty() {
        return Ok(Vec::new());
    }

    // 3. Get all segment IDs from top-k blocks
    let mut candidate_segment_ids: Vec<u64> = Vec::new();
    for block_id in &topk_blocks {
        let entries = block_entries_sorted(bs, *block_id);
        for entry in entries {
            candidate_segment_ids.push(entry.segment_id);
        }
    }
    candidate_segment_ids.sort_unstable();
    candidate_segment_ids.dedup();

    if candidate_segment_ids.is_empty() {
        return Ok(Vec::new());
    }

    // 4. Decode + verify only top-k blocks' segments
    let decoded = decode_segments(bs, &candidate_segment_ids)?;
    let mut matches = Vec::new();
    for seg in decoded {
        if contains_subsequence(&seg.token_ids, query_token_ids) {
            matches.push(seg.segment_id);
        }
    }
    matches.sort_unstable();
    Ok(matches)
}

/// Token search with V3 access stats (search + decode phases).
///
/// Returns the exact matching segment IDs plus an `AccessStats` that records:
/// - search phase: `candidate_blocks` (unique candidate blocks from postings),
///   `full_block_fallbacks` (witness misses that fell back to full-block scan)
/// - decode phase: `decoded_blocks`, `compressed_bytes_decoded`,
///   `block_tokens_covered` (from `decode_segments_with_stats`)
pub fn search_tokens_with_stats(
    bs: &Bitstream,
    query_token_ids: &[u32],
) -> Result<(Vec<u64>, AccessStats), String> {
    let mut stats = AccessStats::default();

    if bs.header.archive_mode != format::ArchiveMode::Searchable as u8 {
        return Err("token search is unsupported for non-searchable modes".into());
    }
    if query_token_ids.is_empty() {
        return Ok((Vec::new(), stats));
    }

    // --- search/witness phase (mirrors candidate_segment_ids_for_query) ---
    let mut candidate_blocks = if query_token_ids.len() == 1 {
        bs.header
            .search_index
            .by_token
            .get(&query_token_ids[0])
            .cloned()
            .unwrap_or_default()
    } else {
        let indexed_pairs: Vec<Vec<u64>> = query_token_ids
            .windows(2)
            .filter_map(|pair| {
                bs.header
                    .search_index
                    .by_bigram
                    .get(&(pair[0], pair[1]))
                    .cloned()
            })
            .collect();
        if indexed_pairs.is_empty() {
            bs.header
                .search_index
                .by_token
                .get(&query_token_ids[0])
                .cloned()
                .unwrap_or_default()
        } else {
            let mut acc = indexed_pairs[0].clone();
            for postings in indexed_pairs.iter().skip(1) {
                acc = intersect_sorted(&acc, postings);
                if acc.is_empty() {
                    break;
                }
            }
            acc
        }
    };

    candidate_blocks.sort_unstable();
    candidate_blocks.dedup();
    if candidate_blocks.is_empty() {
        return Ok((Vec::new(), stats));
    }

    // V3: record search-phase candidate block count
    stats.candidate_blocks = candidate_blocks.len() as u32;

    let mut candidate_segment_ids = Vec::new();
    for block_id in candidate_blocks {
        let entries = block_entries_sorted(bs, block_id as u32);
        if entries.is_empty() {
            continue;
        }

        match witness_locals_for_block(bs, block_id, query_token_ids) {
            Some(selected_locals) => {
                for (local_idx, entry) in entries.iter().enumerate() {
                    if selected_locals.contains(&(local_idx as u16)) {
                        candidate_segment_ids.push(entry.segment_id);
                    }
                }
            }
            None => {
                // V3: witness miss -> full-block fallback
                stats.full_block_fallbacks += 1;
                for entry in entries {
                    candidate_segment_ids.push(entry.segment_id);
                }
            }
        }
    }

    candidate_segment_ids.sort_unstable();
    candidate_segment_ids.dedup();
    if candidate_segment_ids.is_empty() {
        return Ok((Vec::new(), stats));
    }

    // --- decode phase (with stats) ---
    let (decoded, decode_stats) = decode_segments_with_stats(bs, &candidate_segment_ids)?;
    // merge decode-phase stats into the combined stats
    stats.decoded_blocks = decode_stats.decoded_blocks;
    stats.compressed_bytes_decoded = decode_stats.compressed_bytes_decoded;
    stats.block_tokens_covered = decode_stats.block_tokens_covered;

    let mut matches = Vec::new();
    for seg in decoded {
        if contains_subsequence(&seg.token_ids, query_token_ids) {
            matches.push(seg.segment_id);
        }
    }
    matches.sort_unstable();
    Ok((matches, stats))
}

/// Decompress a single block payload. v0.2 uses zstd.
fn decompress_block(block: &format::CompressedBlock) -> Result<Vec<u8>, String> {
    const MAX_DECOMPRESSED_SIZE: usize = 64 * 1024 * 1024; // 64MB safety limit
    match block.codec_id {
        0 => Ok(block.payload.clone()), // Raw
        2 | 4 => {
            // Zstd / TokenVarintZstd
            // bulk::decompress allocates the supplied capacity unless the
            // experimental upper-bound feature is enabled. Use the encoded
            // frame size for known-size frames, retaining the same hard cap.
            let capacity = match zstd::zstd_safe::get_frame_content_size(&block.payload) {
                Ok(Some(size)) if size <= MAX_DECOMPRESSED_SIZE as u64 => size as usize,
                Ok(Some(_)) => return Err(format!("block {} exceeds decompressed size limit", block.block_id)),
                _ => MAX_DECOMPRESSED_SIZE,
            };
            zstd::bulk::decompress(&block.payload, capacity)
                .map_err(|e| format!("zstd decompress block {}: {}", block.block_id, e))
        }
        _ => Err(format!(
            "unsupported codec {} in block {}",
            block.codec_id, block.block_id
        )),
    }
}

#[cfg(test)]
mod bounded_buffer_tests {
    use super::*;
    fn block(payload: Vec<u8>) -> format::CompressedBlock {
        format::CompressedBlock {block_id:0,codec_id:4,segment_count:1,token_count:256,first_segment_id:0,payload}
    }
    #[test]
    fn known_frame_uses_encoded_size_and_preserves_bytes() {
        let raw=vec![23u8;8192];
        let decoded=decompress_block(&block(zstd::bulk::compress(&raw,3).unwrap())).unwrap();
        assert_eq!(decoded,raw);assert_eq!(decoded.capacity(),raw.len());
    }
    #[test]
    fn unknown_frame_size_retains_compatible_fallback() {
        let raw=vec![37u8;1234];
        let encoded=zstd::stream::encode_all(&raw[..],3).unwrap();
        assert_eq!(zstd::zstd_safe::get_frame_content_size(&encoded).unwrap(),None);
        assert_eq!(decompress_block(&block(encoded)).unwrap(),raw);
    }
    #[test]
    fn frame_above_limit_is_rejected() {
        let encoded=zstd::bulk::compress(&vec![0;64*1024*1024+1],1).unwrap();
        assert!(decompress_block(&block(encoded)).unwrap_err().contains("size limit"));
    }
    #[test]
    fn token_only_matches_full_decoder_for_sparse_and_duplicate_targets() {
        let segments: Vec<Segment>=(0..19).map(|i|Segment {
            segment_id: i*3, role:"assistant".into(),agent_id:"a".into(),segment_type:"assistant".into(),
            tool_name:Some("shell".into()),tokenizer_hash:"t".into(),
            token_ids:(0..(i as usize%7)).map(|j|[0,127,128,16384,u32::MAX][j%5]).collect(),
            timestamp:i,dependency:vec![],
        }).collect();
        let cfg=crate::encode::CodecConfig {block_size:4,enable_exact_tier:true,retain_legacy_search_index:false,..Default::default()};
        let bytes=crate::encode::encode_searchable(&segments,&cfg,("t","t",u32::MAX)).unwrap();
        let bs=Bitstream::from_bytes(&bytes).unwrap();
        for target in [vec![],vec![0],vec![3,3,12,99999],vec![54,0,21],(0..19).map(|i|i*3).collect()] {
            let (full,a)=decode_segments_with_stats(&bs,&target).unwrap();
            let (mut tokens,b)=decode_candidate_tokens_with_stats(&bs,&target).unwrap();
            let mut reference:Vec<_>=full.into_iter().map(|s|(s.segment_id,s.token_ids)).collect();
            reference.sort();tokens.sort();assert_eq!(tokens,reference);
            assert_eq!(a.compressed_bytes_decoded,b.compressed_bytes_decoded);assert_eq!(a.decoded_blocks,b.decoded_blocks);
        }
    }
}

// ============================================================================
// Phase 0: Profiling instrumentation
// ============================================================================

/// Latency profile for a single search_tokens call.
/// All times are in microseconds (us).
#[derive(Debug, Clone, Default)]
pub struct SearchProfile {
    /// PyO3 layer: Bitstream::from_bytes (set by lib.rs wrapper)
    pub t_from_bytes_us: u64,
    /// candidate_segment_ids_for_query total
    pub t_candidate_discovery_us: u64,
    /// Sub-timing: block_entries_sorted calls (inside candidate discovery)
    pub t_block_entries_sorted_us: u64,
    /// Sub-timing: witness_locals_for_block calls (inside candidate discovery)
    pub t_witness_lookup_us: u64,
    /// Sub-timing: by_token/by_bigram HashMap lookup + intersection
    pub t_posting_lookup_us: u64,
    /// decode_segments total
    pub t_decode_segments_us: u64,
    /// contains_subsequence verification loop
    pub t_verify_us: u64,
    /// Total search_tokens time (excluding from_bytes)
    pub t_total_us: u64,
    /// Number of candidate blocks from postings
    pub candidate_blocks: u32,
    /// Number of candidate segments after witness pruning
    pub candidate_segments: u32,
    /// Number of blocks where witness missed and fell back to full-block scan
    pub full_block_fallbacks: u32,
    /// Number of segments decoded
    pub decoded_segments: u32,
    /// Number of matching segments (final result)
    pub match_count: u32,
    /// Unique payload blocks actually decompressed during verification.
    pub decoded_blocks: u32,
    /// Actual compressed bytes supplied to the decompressor for those blocks.
    pub compressed_bytes_decoded: u64,
    /// Token capacity of the decoded blocks, measured from block headers.
    pub block_tokens_covered: u64,
}

#[derive(Debug, Clone)]
pub struct AdaptiveExactProfile {
    pub path: AdaptiveExactPath,
    pub full_candidate_segments: u32,
    pub search: SearchProfile,
}

/// Profile the adaptive exact path. The selected path and its unbounded full
/// candidate count are reported alongside the ordinary exact-tier timing and
/// materialization statistics so experiments can distinguish routing overhead
/// from payload verification work.
pub fn search_tokens_adaptive_exact_profile(
    bs: &Bitstream,
    query_token_ids: &[u32],
    config: AdaptiveExactConfig,
) -> Result<(Vec<u64>, AdaptiveExactProfile), String> {
    let total_start = std::time::Instant::now();
    if bs.header.archive_mode != format::ArchiveMode::Searchable as u8 {
        return Err("token search is unsupported for non-searchable modes".into());
    }
    if bs.header.feature_flags & format::FEATURE_EXACT_TIER == 0 {
        return Err(
            "exact-tier search is unavailable: archive was not encoded with FEATURE_EXACT_TIER"
                .into(),
        );
    }

    let mut search = SearchProfile::default();
    if query_token_ids.is_empty() {
        search.t_total_us = total_start.elapsed().as_micros() as u64;
        return Ok((
            Vec::new(),
            AdaptiveExactProfile {
                path: AdaptiveExactPath::Full,
                full_candidate_segments: 0,
                search,
            },
        ));
    }

    let plan_start = std::time::Instant::now();
    let plan = adaptive_exact_plan(bs, query_token_ids, config);
    search.t_posting_lookup_us = plan_start.elapsed().as_micros() as u64;
    search.candidate_segments = plan.candidates.len() as u32;

    let block_lookup_start = std::time::Instant::now();
    let candidate_blocks: BTreeSet<u32> = plan
        .candidates
        .iter()
        .filter_map(|segment_id| {
            bs.segment_to_dir_idx
                .get(segment_id)
                .map(|idx| bs.header.segment_directory[*idx].block_id)
        })
        .collect();
    search.candidate_blocks = candidate_blocks.len() as u32;
    search.t_block_entries_sorted_us = block_lookup_start.elapsed().as_micros() as u64;
    search.t_candidate_discovery_us = search.t_posting_lookup_us + search.t_block_entries_sorted_us;

    if plan.candidates.is_empty() {
        search.t_total_us = total_start.elapsed().as_micros() as u64;
        return Ok((
            Vec::new(),
            AdaptiveExactProfile {
                path: plan.path,
                full_candidate_segments: plan.full_candidate_segments as u32,
                search,
            },
        ));
    }
    if !plan.needs_verification {
        search.match_count = plan.candidates.len() as u32;
        search.t_total_us = total_start.elapsed().as_micros() as u64;
        return Ok((
            plan.candidates,
            AdaptiveExactProfile {
                path: plan.path,
                full_candidate_segments: plan.full_candidate_segments as u32,
                search,
            },
        ));
    }

    let decode_start = std::time::Instant::now();
    let (decoded, stats) = decode_segments_with_stats(bs, &plan.candidates)?;
    search.t_decode_segments_us = decode_start.elapsed().as_micros() as u64;
    search.decoded_segments = decoded.len() as u32;
    search.decoded_blocks = stats.decoded_blocks;
    search.compressed_bytes_decoded = stats.compressed_bytes_decoded;
    search.block_tokens_covered = stats.block_tokens_covered;

    let verify_start = std::time::Instant::now();
    let mut matches = Vec::new();
    for seg in decoded {
        if contains_subsequence(&seg.token_ids, query_token_ids) {
            matches.push(seg.segment_id);
        }
    }
    matches.sort_unstable();
    search.t_verify_us = verify_start.elapsed().as_micros() as u64;
    search.match_count = matches.len() as u32;
    search.t_total_us = total_start.elapsed().as_micros() as u64;
    Ok((
        matches,
        AdaptiveExactProfile {
            path: plan.path,
            full_candidate_segments: plan.full_candidate_segments as u32,
            search,
        },
    ))
}

/// Profiled version of search_tokens. Returns matching segment IDs + timing profile.
/// Mirrors the logic of search_tokens but with std::time::Instant timers at each phase.
pub fn search_tokens_profile(
    bs: &Bitstream,
    query_token_ids: &[u32],
) -> Result<(Vec<u64>, SearchProfile), String> {
    let mut profile = SearchProfile::default();
    let t_total_start = std::time::Instant::now();

    if bs.header.archive_mode != format::ArchiveMode::Searchable as u8 {
        return Err("token search is unsupported for non-searchable modes".into());
    }
    if query_token_ids.is_empty() {
        profile.t_total_us = t_total_start.elapsed().as_micros() as u64;
        return Ok((Vec::new(), profile));
    }

    // --- candidate discovery phase ---
    let t_cand_start = std::time::Instant::now();

    let t_posting_start = std::time::Instant::now();
    let mut candidate_blocks = if query_token_ids.len() == 1 {
        bs.header
            .search_index
            .by_token
            .get(&query_token_ids[0])
            .cloned()
            .unwrap_or_default()
    } else {
        let indexed_pairs: Vec<Vec<u64>> = query_token_ids
            .windows(2)
            .filter_map(|pair| {
                bs.header
                    .search_index
                    .by_bigram
                    .get(&(pair[0], pair[1]))
                    .cloned()
            })
            .collect();
        if indexed_pairs.is_empty() {
            bs.header
                .search_index
                .by_token
                .get(&query_token_ids[0])
                .cloned()
                .unwrap_or_default()
        } else {
            let mut acc = indexed_pairs[0].clone();
            for postings in indexed_pairs.iter().skip(1) {
                acc = intersect_sorted(&acc, postings);
                if acc.is_empty() {
                    break;
                }
            }
            acc
        }
    };
    candidate_blocks.sort_unstable();
    candidate_blocks.dedup();
    profile.t_posting_lookup_us = t_posting_start.elapsed().as_micros() as u64;
    profile.candidate_blocks = candidate_blocks.len() as u32;

    if candidate_blocks.is_empty() {
        profile.t_candidate_discovery_us = t_cand_start.elapsed().as_micros() as u64;
        profile.t_total_us = t_total_start.elapsed().as_micros() as u64;
        return Ok((Vec::new(), profile));
    }

    let mut candidate_segment_ids = Vec::new();
    for block_id in &candidate_blocks {
        let t_be_start = std::time::Instant::now();
        let entries = block_entries_sorted(bs, *block_id as u32);
        profile.t_block_entries_sorted_us += t_be_start.elapsed().as_micros() as u64;

        if entries.is_empty() {
            continue;
        }

        let t_wit_start = std::time::Instant::now();
        let witness_result = witness_locals_for_block(bs, *block_id, query_token_ids);
        profile.t_witness_lookup_us += t_wit_start.elapsed().as_micros() as u64;

        match witness_result {
            Some(selected_locals) => {
                for (local_idx, entry) in entries.iter().enumerate() {
                    if selected_locals.contains(&(local_idx as u16)) {
                        candidate_segment_ids.push(entry.segment_id);
                    }
                }
            }
            None => {
                profile.full_block_fallbacks += 1;
                for entry in entries {
                    candidate_segment_ids.push(entry.segment_id);
                }
            }
        }
    }

    candidate_segment_ids.sort_unstable();
    candidate_segment_ids.dedup();
    profile.t_candidate_discovery_us = t_cand_start.elapsed().as_micros() as u64;
    profile.candidate_segments = candidate_segment_ids.len() as u32;

    if candidate_segment_ids.is_empty() {
        profile.t_total_us = t_total_start.elapsed().as_micros() as u64;
        return Ok((Vec::new(), profile));
    }

    // --- decode phase ---
    let t_dec_start = std::time::Instant::now();
    let decoded = decode_segments(bs, &candidate_segment_ids)?;
    profile.t_decode_segments_us = t_dec_start.elapsed().as_micros() as u64;
    profile.decoded_segments = decoded.len() as u32;

    // --- verify phase ---
    let t_ver_start = std::time::Instant::now();
    let mut matches = Vec::new();
    for seg in &decoded {
        if contains_subsequence(&seg.token_ids, query_token_ids) {
            matches.push(seg.segment_id);
        }
    }
    profile.t_verify_us = t_ver_start.elapsed().as_micros() as u64;
    matches.sort_unstable();
    profile.match_count = matches.len() as u32;
    profile.t_total_us = t_total_start.elapsed().as_micros() as u64;

    Ok((matches, profile))
}

/// Planner calibration: per-query feature estimate for threshold grid search.
/// Read-only — does not execute any search path. Exposed via Archive.query_estimate().
#[derive(Debug, Clone, serde::Serialize)]
pub struct QueryEstimate {
    pub query_len: usize,
    pub total_blocks: u32,
    pub total_segments: u64,
    pub total_tokens: u64,
    pub token_dfs: Vec<usize>,
    pub token_block_counts: Vec<usize>,
    pub min_token_df: usize,
    pub max_token_df: usize,
    pub mean_token_df: f64,
    pub first_token_df: usize,
    pub default_candidate_blocks: usize,
    pub default_candidate_block_ratio: f64,
    pub bigram_dfs: Vec<usize>,
    pub bigram_block_counts: Vec<usize>,
    pub min_bigram_block_count: usize,
    pub min_bigram_block_ratio: f64,
    pub has_bigram_posting: bool,
    pub exact_window_dfs: Vec<usize>,
    pub exact_window_count: usize,
    pub exact_min_window_df: usize,
    pub exact_max_window_df: usize,
    pub exact_window_df_skew: f64,
    pub exact_full_candidate_segments: usize,
    pub exact_full_candidate_segment_ratio: f64,
    pub exact_full_candidate_blocks: usize,
    pub exact_full_candidate_block_ratio: f64,
    pub exact_full_candidate_compressed_bytes: u64,
    pub exact_full_candidate_compressed_byte_ratio: f64,
    pub exact_full_posting_entries: usize,
    pub exact_selective4_candidate_segments: usize,
    pub exact_selective4_candidate_segment_ratio: f64,
    pub exact_selective4_candidate_blocks: usize,
    pub exact_selective4_candidate_block_ratio: f64,
    pub exact_selective4_candidate_compressed_bytes: u64,
    pub exact_selective4_candidate_compressed_byte_ratio: f64,
    pub exact_selective4_posting_entries: usize,
    pub exact_selective4_expansion_ratio: f64,
    pub rarest_token: u32,
    pub rarest_token_df: usize,
    pub rarest_anchor_candidate_blocks: usize,
    pub rarest_anchor_block_ratio: f64,
    pub anchor_reduction_ratio: f64,
    pub witness_hit: bool,
    pub estimated_decoded_tokens: u64,
    pub estimated_token_ratio: f64,
}

pub fn query_estimate(bs: &Bitstream, query_token_ids: &[u32]) -> Result<QueryEstimate, String> {
    let total_blocks = bs.blocks.len() as u32;
    let total_segments = bs.header.segment_count;
    let total_tokens = bs.header.token_count;

    if query_token_ids.is_empty() {
        return Ok(QueryEstimate {
            query_len: 0,
            total_blocks,
            total_segments,
            total_tokens,
            token_dfs: vec![],
            token_block_counts: vec![],
            min_token_df: 0,
            max_token_df: 0,
            mean_token_df: 0.0,
            first_token_df: 0,
            default_candidate_blocks: 0,
            default_candidate_block_ratio: 0.0,
            bigram_dfs: vec![],
            bigram_block_counts: vec![],
            min_bigram_block_count: 0,
            min_bigram_block_ratio: 0.0,
            has_bigram_posting: false,
            exact_window_dfs: vec![],
            exact_window_count: 0,
            exact_min_window_df: 0,
            exact_max_window_df: 0,
            exact_window_df_skew: 0.0,
            exact_full_candidate_segments: 0,
            exact_full_candidate_segment_ratio: 0.0,
            exact_full_candidate_blocks: 0,
            exact_full_candidate_block_ratio: 0.0,
            exact_full_candidate_compressed_bytes: 0,
            exact_full_candidate_compressed_byte_ratio: 0.0,
            exact_full_posting_entries: 0,
            exact_selective4_candidate_segments: 0,
            exact_selective4_candidate_segment_ratio: 0.0,
            exact_selective4_candidate_blocks: 0,
            exact_selective4_candidate_block_ratio: 0.0,
            exact_selective4_candidate_compressed_bytes: 0,
            exact_selective4_candidate_compressed_byte_ratio: 0.0,
            exact_selective4_posting_entries: 0,
            exact_selective4_expansion_ratio: 0.0,
            rarest_token: 0,
            rarest_token_df: 0,
            rarest_anchor_candidate_blocks: 0,
            rarest_anchor_block_ratio: 0.0,
            anchor_reduction_ratio: 0.0,
            witness_hit: false,
            estimated_decoded_tokens: 0,
            estimated_token_ratio: 0.0,
        });
    }

    // Per-token DF and block counts
    let mut token_dfs: Vec<usize> = Vec::with_capacity(query_token_ids.len());
    let mut token_block_counts: Vec<usize> = Vec::with_capacity(query_token_ids.len());
    let mut all_candidate_blocks: BTreeSet<u32> = BTreeSet::new();
    let mut all_tokens_in_index = true;
    let mut witness_hit = true;

    for &tok in query_token_ids {
        let (df, blocks): (usize, Vec<u32>) =
            if let Some(posting) = bs.header.search_index.by_token.get(&tok) {
                let df = posting.len();
                let blocks: Vec<u32> = posting.iter().map(|&b| b as u32).collect();
                (df, blocks)
            } else {
                all_tokens_in_index = false;
                (0, vec![])
            };
        token_dfs.push(df);
        token_block_counts.push(blocks.len());
        for b in &blocks {
            all_candidate_blocks.insert(*b);
        }
        if bs
            .header
            .search_index
            .witness_by_token
            .get(&tok)
            .map(|p| p.is_empty())
            .unwrap_or(true)
        {
            witness_hit = false;
        }
    }

    let default_candidate_blocks = all_candidate_blocks.len();
    let default_candidate_block_ratio = if total_blocks > 0 {
        default_candidate_blocks as f64 / total_blocks as f64
    } else {
        1.0
    };

    // Adjacent bigram DFs and block counts
    let mut bigram_dfs: Vec<usize> = Vec::new();
    let mut bigram_block_counts: Vec<usize> = Vec::new();
    for pair in query_token_ids.windows(2) {
        let key = (pair[0], pair[1]);
        if let Some(posting) = bs.header.search_index.by_bigram.get(&key) {
            bigram_dfs.push(posting.len());
            let distinct_blocks: BTreeSet<u32> = posting.iter().map(|&b| b as u32).collect();
            bigram_block_counts.push(distinct_blocks.len());
        } else {
            bigram_dfs.push(0);
            bigram_block_counts.push(0);
        }
    }
    let has_bigram_posting = !bigram_dfs.is_empty() && bigram_dfs.iter().any(|&d| d > 0);
    let min_bigram_block_count = bigram_block_counts
        .iter()
        .copied()
        .filter(|&c| c > 0)
        .min()
        .unwrap_or(0);
    let min_bigram_block_ratio = if total_blocks > 0 {
        min_bigram_block_count as f64 / total_blocks as f64
    } else {
        0.0
    };

    let exact_window_postings =
        exact_tier_window_postings(&bs.header.search_index, query_token_ids);
    let exact_window_dfs: Vec<usize> = exact_window_postings.iter().map(|ids| ids.len()).collect();
    let exact_window_count = exact_window_dfs.len();
    let exact_min_window_df = exact_window_dfs
        .iter()
        .copied()
        .filter(|&d| d > 0)
        .min()
        .unwrap_or(0);
    let exact_max_window_df = exact_window_dfs.iter().copied().max().unwrap_or(0);
    let exact_window_df_skew = if exact_min_window_df > 0 {
        exact_max_window_df as f64 / exact_min_window_df as f64
    } else {
        0.0
    };
    let (
        exact_full_candidate_segments,
        exact_full_candidate_blocks,
        exact_full_candidate_compressed_bytes,
        exact_full_posting_entries,
    ) = exact_tier_physical_cost(bs, query_token_ids, usize::MAX);
    let exact_full_candidate_segment_ratio = if total_segments > 0 {
        exact_full_candidate_segments as f64 / total_segments as f64
    } else {
        0.0
    };
    let exact_full_candidate_block_ratio = if total_blocks > 0 {
        exact_full_candidate_blocks as f64 / total_blocks as f64
    } else {
        0.0
    };
    let total_compressed_bytes: u64 = bs
        .blocks
        .iter()
        .map(|block| block.payload.len() as u64)
        .sum();
    let exact_full_candidate_compressed_byte_ratio = if total_compressed_bytes > 0 {
        exact_full_candidate_compressed_bytes as f64 / total_compressed_bytes as f64
    } else {
        0.0
    };
    let (
        exact_selective4_candidate_segments,
        exact_selective4_candidate_blocks,
        exact_selective4_candidate_compressed_bytes,
        exact_selective4_posting_entries,
    ) = exact_tier_physical_cost(bs, query_token_ids, 4);
    let exact_selective4_candidate_segment_ratio = if total_segments > 0 {
        exact_selective4_candidate_segments as f64 / total_segments as f64
    } else {
        0.0
    };
    let exact_selective4_candidate_block_ratio = if total_blocks > 0 {
        exact_selective4_candidate_blocks as f64 / total_blocks as f64
    } else {
        0.0
    };
    let exact_selective4_candidate_compressed_byte_ratio = if total_compressed_bytes > 0 {
        exact_selective4_candidate_compressed_bytes as f64 / total_compressed_bytes as f64
    } else {
        0.0
    };
    let exact_selective4_expansion_ratio = if exact_full_candidate_segments > 0 {
        exact_selective4_candidate_segments as f64 / exact_full_candidate_segments as f64
    } else if exact_selective4_candidate_segments == 0 {
        1.0
    } else {
        1_000_000_000.0
    };

    // Rarest token (min DF among tokens that exist in index)
    let mut rarest_token: u32 = query_token_ids[0];
    let mut rarest_token_df: usize = usize::MAX;
    for (i, &tok) in query_token_ids.iter().enumerate() {
        if token_dfs[i] > 0 && token_dfs[i] < rarest_token_df {
            rarest_token_df = token_dfs[i];
            rarest_token = tok;
        }
    }
    if rarest_token_df == usize::MAX {
        rarest_token_df = 0;
    }

    let rarest_anchor_candidate_blocks = if all_tokens_in_index {
        bs.header
            .search_index
            .by_token
            .get(&rarest_token)
            .map(|p| {
                let s: BTreeSet<u32> = p.iter().map(|&b| b as u32).collect();
                s.len()
            })
            .unwrap_or(0)
    } else {
        0
    };
    let rarest_anchor_block_ratio = if total_blocks > 0 {
        rarest_anchor_candidate_blocks as f64 / total_blocks as f64
    } else {
        0.0
    };
    let anchor_reduction_ratio = if default_candidate_blocks > 0 {
        rarest_anchor_candidate_blocks as f64 / default_candidate_blocks as f64
    } else {
        1.0
    };

    // estimated_decoded_tokens = sum of block.token_count for candidate blocks
    let estimated_decoded_tokens: u64 = all_candidate_blocks
        .iter()
        .filter_map(|&block_id| {
            bs.block_index
                .get(&block_id)
                .map(|&idx| bs.blocks[idx].token_count as u64)
        })
        .sum();
    let estimated_token_ratio = if total_tokens > 0 {
        estimated_decoded_tokens as f64 / total_tokens as f64
    } else {
        0.0
    };

    let min_token_df = token_dfs.iter().copied().min().unwrap_or(0);
    let max_token_df = token_dfs.iter().copied().max().unwrap_or(0);
    let mean_token_df = if token_dfs.is_empty() {
        0.0
    } else {
        token_dfs.iter().sum::<usize>() as f64 / token_dfs.len() as f64
    };
    let first_token_df = token_dfs.first().copied().unwrap_or(0);

    Ok(QueryEstimate {
        query_len: query_token_ids.len(),
        total_blocks,
        total_segments,
        total_tokens,
        token_dfs,
        token_block_counts,
        min_token_df,
        max_token_df,
        mean_token_df,
        first_token_df,
        default_candidate_blocks,
        default_candidate_block_ratio,
        bigram_dfs,
        bigram_block_counts,
        min_bigram_block_count,
        min_bigram_block_ratio,
        has_bigram_posting,
        exact_window_dfs,
        exact_window_count,
        exact_min_window_df,
        exact_max_window_df,
        exact_window_df_skew,
        exact_full_candidate_segments,
        exact_full_candidate_segment_ratio,
        exact_full_candidate_blocks,
        exact_full_candidate_block_ratio,
        exact_full_candidate_compressed_bytes,
        exact_full_candidate_compressed_byte_ratio,
        exact_full_posting_entries,
        exact_selective4_candidate_segments,
        exact_selective4_candidate_segment_ratio,
        exact_selective4_candidate_blocks,
        exact_selective4_candidate_block_ratio,
        exact_selective4_candidate_compressed_bytes,
        exact_selective4_candidate_compressed_byte_ratio,
        exact_selective4_posting_entries,
        exact_selective4_expansion_ratio,
        rarest_token,
        rarest_token_df,
        rarest_anchor_candidate_blocks,
        rarest_anchor_block_ratio,
        anchor_reduction_ratio,
        witness_hit,
        estimated_decoded_tokens,
        estimated_token_ratio,
    })
}

#[cfg(test)]
mod variants_cascade_tests {
    use super::search_tokens_variants_cascade;
    use crate::format::{ArchiveMode, Bitstream};
    use crate::segment::Segment;

    fn build(segments: &[Segment]) -> Bitstream {
        let mut config = crate::encode::CodecConfig::default();
        config.enable_exact_tier = true;
        config.retain_legacy_search_index = false;
        config.search_bigram_max_df = usize::MAX;
        let bytes = crate::encode::encode_searchable(
            segments,
            &config,
            ("unknown", "unknown", 0),
        )
        .expect("encode_searchable");
        crate::format::Bitstream::from_bytes(&bytes).expect("from_bytes")
    }

    fn seg(id: u64, tokens: &[u32]) -> Segment {
        Segment {
            segment_id: id,
            role: "assistant".into(),
            agent_id: "a".into(),
            segment_type: "assistant".into(),
            tool_name: None,
            tokenizer_hash: "t".into(),
            token_ids: tokens.to_vec(),
            timestamp: id,
            dependency: vec![],
        }
    }

    #[test]
    fn cascade_reaches_the_union_when_no_batch_saturates() {
        // Batch 1 answers segment 1, batch 2 answers segment 2: neither batch
        // alone reaches min_hits = 2, so both are paid for and the cascade
        // returns the same set as the full union.
        let bs = build(&[
            seg(1, &[10, 20, 30, 40]),
            seg(2, &[10, 21, 22, 40]),
            seg(3, &[7, 8, 9, 11]),
        ]);
        let batches = vec![vec![vec![30]], vec![vec![21, 22]]];
        assert_eq!(
            search_tokens_variants_cascade(&bs, &batches, 2),
            Ok(vec![1, 2])
        );
    }

    #[test]
    fn cascade_stops_after_the_first_saturating_batch() {
        // Batch 1 alone yields two verified answers, so batch 2 -- which would
        // match segment 3 -- is never consulted.
        let bs = build(&[
            seg(1, &[10, 20, 30, 40]),
            seg(2, &[11, 20, 30, 41]),
            seg(3, &[10, 21, 22, 40]),
        ]);
        let batches = vec![vec![vec![20, 30]], vec![vec![21, 22]]];
        assert_eq!(
            search_tokens_variants_cascade(&bs, &batches, 2),
            Ok(vec![1, 2])
        );
    }

    #[test]
    fn cascade_short_circuits_before_the_decode_pass() {
        // A posting-complete variant in batch 1 already yields two answers, so
        // min_hits = 1 is met from postings alone and the long variant that
        // would have added segment 3 is never decoded.  The union over both
        // batches would return [1, 2, 3]; the cascade returns [1, 2].
        let bs = build(&[
            seg(1, &[40, 40]),
            seg(2, &[41, 40]),
            seg(3, &[5, 10, 20, 7]),
        ]);
        // [40] is one token -> posting-complete; [5, 10, 20, 7] is four tokens
        // -> must be verified after decompression.
        let batches = vec![vec![vec![40], vec![5, 10, 20, 7]]];
        assert_eq!(
            search_tokens_variants_cascade(&bs, &batches, 1),
            Ok(vec![1, 2])
        );
        // The same batches with an unbounded request pay for every batch.
        assert_eq!(
            search_tokens_variants_cascade(&bs, &batches, usize::MAX),
            Ok(vec![1, 2, 3])
        );
    }

    #[test]
    fn cascade_never_returns_unverified_long_variants() {
        let bs = build(&[
            seg(1, &[50, 51, 52, 53]),
            seg(4, &[50, 51, 99, 52, 53]),
        ]);
        let batches = vec![vec![vec![50, 51, 52, 53]]];
        assert_eq!(search_tokens_variants_cascade(&bs, &batches, 1), Ok(vec![1]));
    }

    #[test]
    fn cascade_rejects_non_searchable_archive() {
        let mut bs = build(&[seg(1, &[1, 2, 3])]);
        bs.header.archive_mode = ArchiveMode::Compact as u8;
        assert!(search_tokens_variants_cascade(&bs, &[vec![vec![1]]], 1).is_err());
    }

    #[test]
    fn cascade_rejects_archive_without_exact_tier() {
        let mut bs = build(&[seg(1, &[1, 2, 3])]);
        bs.header.feature_flags = 0;
        assert!(search_tokens_variants_cascade(&bs, &[vec![vec![1]]], 1).is_err());
    }

    #[test]
    fn cascade_skips_empty_variants_and_empty_batches() {
        let bs = build(&[seg(1, &[1, 2, 3])]);
        assert_eq!(
            search_tokens_variants_cascade(&bs, &[vec![], vec![vec![], vec![1]]], 1),
            Ok(vec![1])
        );
    }
}

#[cfg(test)]
mod variants_union_tests {
    use super::search_tokens_variants_union;
    use crate::format::{ArchiveMode, Bitstream};
    use crate::segment::Segment;

    fn build(segments: &[Segment]) -> Bitstream {
        // Build through the real serializer so the decode path sees the same
        // directory, intern tables and payload layout as a shipped archive.
        let mut config = crate::encode::CodecConfig::default();
        config.enable_exact_tier = true;
        config.retain_legacy_search_index = false;
        config.search_bigram_max_df = usize::MAX;
        let bytes = crate::encode::encode_searchable(
            segments,
            &config,
            ("unknown", "unknown", 0),
        )
        .expect("encode_searchable");
        crate::format::Bitstream::from_bytes(&bytes).expect("from_bytes")
    }

    fn seg(id: u64, tokens: &[u32]) -> Segment {
        Segment {
            segment_id: id,
            role: "assistant".into(),
            agent_id: "a".into(),
            segment_type: "assistant".into(),
            tool_name: None,
            tokenizer_hash: "t".into(),
            token_ids: tokens.to_vec(),
            timestamp: id,
            dependency: vec![],
        }
    }

    #[test]
    fn union_matches_one_variant_and_unions_two() {
        // Segment 1 realizes "HTTPError" as a single token; segment 2 splits
        // it across a merge boundary.  A caller holding only the surface must
        // query both readings; the union returns both segments.
        let bs = build(&[
            seg(1, &[10, 20, 30, 40]),
            seg(2, &[10, 21, 22, 40]),
            seg(3, &[7, 8, 9, 11]),
        ]);
        let single = vec![30];
        let split = vec![21, 22];
        assert_eq!(
            search_tokens_variants_union(&bs, &[single.clone()]),
            Ok(vec![1])
        );
        assert_eq!(
            search_tokens_variants_union(&bs, &[split.clone()]),
            Ok(vec![2])
        );
        assert_eq!(
            search_tokens_variants_union(&bs, &[single, split]),
            Ok(vec![1, 2])
        );
    }

    #[test]
    fn union_never_returns_unverified_long_variants() {
        // A four-token variant must be verified: candidate 4 shares a bigram
        // with the query but is not a contiguous subsequence, so it must not
        // appear in the answer.
        let bs = build(&[
            seg(1, &[50, 51, 52, 53]),
            seg(4, &[50, 51, 99, 52, 53]),
        ]);
        let query = vec![50, 51, 52, 53];
        assert_eq!(search_tokens_variants_union(&bs, &[query]), Ok(vec![1]));
    }

    #[test]
    fn union_rejects_non_searchable_archive() {
        let mut bs = build(&[seg(1, &[1, 2, 3])]);
        bs.header.archive_mode = ArchiveMode::Compact as u8;
        assert!(search_tokens_variants_union(&bs, &[vec![1]]).is_err());
    }

    #[test]
    fn union_rejects_archive_without_exact_tier() {
        let mut bs = build(&[seg(1, &[1, 2, 3])]);
        bs.header.feature_flags = 0;
        assert!(search_tokens_variants_union(&bs, &[vec![1]]).is_err());
    }

    #[test]
    fn union_skips_empty_variants() {
        let bs = build(&[seg(1, &[1, 2, 3])]);
        assert_eq!(
            search_tokens_variants_union(&bs, &[vec![], vec![1]]),
            Ok(vec![1])
        );
    }
}


pub fn decode_block_all_token_ids(
    bs: &Bitstream,
    block_id: u32,
) -> Result<(Vec<(u64, Vec<u32>)>, u64), String> {
    let &block_idx = bs
        .block_index
        .get(&block_id)
        .ok_or_else(|| format!("block {} not found in bitstream", block_id))?;
    let block = &bs.blocks[block_idx];
    let comp_bytes = block.payload.len() as u64;
    let decompressed = decompress_block(block)?;
    let mut out: Vec<(u64, Vec<u32>)> = Vec::with_capacity(block.segment_count as usize);

    if bs.header.feature_flags & format::FEATURE_COMPRESSED_SIDE_TABLES != 0
        && !bs.header.segment_directory.is_empty()
    {
        let entries = block_entries_sorted(bs, block_id);
        let mut pos = 0usize;
        for entry in entries {
            let tids = decode_fixed_token_count(
                &decompressed,
                &mut pos,
                entry.length_in_tokens as usize,
            )?;
            out.push((entry.segment_id, tids));
        }
    } else {
        let mut pos = 0usize;
        let mut prev_id = 0u64;
        let mut prev_ts = 0u64;
        for _ in 0..block.segment_count {
            let seg = decode_meta(
                &decompressed,
                &mut pos,
                &bs.header.intern_tables,
                &mut prev_id,
                &mut prev_ts,
                &bs.header.tokenizer_hash,
            )?;
            let tids = decode_token_payload(&decompressed, &mut pos)?;
            out.push((seg.segment_id, tids));
        }
    }
    Ok((out, comp_bytes))
}


/// Decode exact token lists for a given ordered slice of segment IDs, returning
/// `(tokens_in_requested_order, compressed_bytes_decoded, decoded_blocks)`.
/// Works on both `Indexed` (stripped payload-only) and `Searchable` archives.
pub fn decode_segments_tokens_with_stats(
    bs: &Bitstream,
    segment_ids: &[u64],
) -> Result<(Vec<Vec<u32>>, u64, u32), String> {
    if segment_ids.is_empty() {
        return Ok((Vec::new(), 0, 0));
    }
    let (decoded, access) = decode_candidate_tokens_with_stats(bs, segment_ids)?;
    let mut by_id: HashMap<u64, Vec<u32>> = decoded.into_iter().collect();
    let mut out = Vec::with_capacity(segment_ids.len());
    for &sid in segment_ids {
        let toks = by_id
            .remove(&sid)
            .ok_or_else(|| format!("decoded tokens missing for segment {}", sid))?;
        out.push(toks);
    }
    Ok((out, access.compressed_bytes_decoded, access.decoded_blocks))
}

/// Pure-Rust scoped compressed-block scan baseline (works on both `Indexed` and `Searchable`
/// archives). Decompresses ONLY compressed blocks containing at least one eligible allowed
/// segment (`len <= remaining && len >= qlen`), verifies contiguous token subsequence, and
/// enforces `token_budget` in ascending segment-ID order.
pub fn scan_blocks_scoped_tokens(
    bs: &Bitstream,
    query_token_ids: &[u32],
    token_budget: usize,
    allowed_ids: Option<&[u64]>,
) -> Result<(Vec<u64>, Vec<Vec<u32>>, BudgetExactStats), String> {
    let mut stats = BudgetExactStats::default();
    if query_token_ids.is_empty() || token_budget == 0 {
        return Ok((Vec::new(), Vec::new(), stats));
    }
    let t_total = std::time::Instant::now();
    let qlen = query_token_ids.len();

    let owned_allowed: Vec<u64>;
    let sorted_allowed: &[u64] = match allowed_ids {
        Some(a) => {
            if a.is_empty() {
                return Ok((Vec::new(), Vec::new(), stats));
            }
            if a.windows(2).all(|w| w[0] < w[1]) {
                a
            } else {
                let mut v = a.to_vec();
                v.sort_unstable();
                v.dedup();
                owned_allowed = v;
                &owned_allowed
            }
        }
        None => {
            let mut v: Vec<u64> = bs
                .header
                .segment_directory
                .iter()
                .map(|e| e.segment_id)
                .collect();
            v.sort_unstable();
            owned_allowed = v;
            &owned_allowed
        }
    };

    stats.candidate_segments = sorted_allowed.len();
    let mut remaining = token_budget;
    let mut selected_ids = Vec::new();
    let mut selected_tokens = Vec::new();

    let mut idx = 0usize;
    while idx < sorted_allowed.len() && remaining >= qlen {
        let sid0 = sorted_allowed[idx];
        let Some((_, blk0)) = bs.seg_len_and_block(sid0) else {
            idx += 1;
            continue;
        };
        let mut end = idx + 1;
        while end < sorted_allowed.len() {
            match bs.seg_len_and_block(sorted_allowed[end]) {
                Some((_, b)) if b == blk0 => end += 1,
                _ => break,
            }
        }
        let mut eligible_in_blk: Vec<u64> = Vec::new();
        for &sid in &sorted_allowed[idx..end] {
            stats.ids_checked += 1;
            if let Some(len) = bs.seg_len(sid) {
                let len_us = len as usize;
                if len_us <= remaining && len_us >= qlen {
                    eligible_in_blk.push(sid);
                } else {
                    stats.skipped_by_length += 1;
                }
            }
        }
        if !eligible_in_blk.is_empty() {
            let t_dec = std::time::Instant::now();
            let (blk_segs, comp_bytes) = decode_block_all_token_ids(bs, blk0)?;
            stats.decode_us += t_dec.elapsed().as_micros() as u64;
            stats.decoded_blocks += 1;
            stats.compressed_bytes_decoded += comp_bytes as u64;

            let mut e_pos = 0usize;
            for (sid, toks) in blk_segs {
                while e_pos < eligible_in_blk.len() && eligible_in_blk[e_pos] < sid {
                    e_pos += 1;
                }
                if e_pos >= eligible_in_blk.len() {
                    break;
                }
                if eligible_in_blk[e_pos] != sid {
                    continue;
                }
                e_pos += 1;
                stats.verified_segments += 1;
                let len_us = toks.len();
                if len_us <= remaining && contains_subsequence(&toks, query_token_ids) {
                    selected_ids.push(sid);
                    selected_tokens.push(toks);
                    remaining -= len_us;
                    if remaining < qlen {
                        stats.early_stopped = true;
                        break;
                    }
                }
            }
        }
        idx = end;
    }

    stats.delivered_tokens = token_budget - remaining;
    stats.select_us = (t_total.elapsed().as_micros() as u64).saturating_sub(stats.decode_us);
    Ok((selected_ids, selected_tokens, stats))
}

/// Exact-tier budgeted token delivery restricted to an optional sorted `allowed_ids` scope.
/// Uses skip-block `partition_point` range jumping + `page_min` pruning + two-pointer merge.
pub fn deliver_tokens_exact_tier_budgeted_scoped(
    bs: &Bitstream,
    query_token_ids: &[u32],
    token_budget: usize,
    allowed_ids: Option<&[u64]>,
    skip_mode: BudgetSkipMode,
) -> Result<(Vec<u64>, Vec<Vec<u32>>, BudgetExactStats), String> {
    deliver_tokens_exact_tier_budgeted_scoped_with_fpb_mode(
        bs,
        query_token_ids,
        token_budget,
        allowed_ids,
        skip_mode,
        FpbZeroPruneMode::BigramAndTrigram,
    )
}

pub fn deliver_tokens_exact_tier_budgeted_scoped_with_fpb_mode(
    bs: &Bitstream,
    query_token_ids: &[u32],
    token_budget: usize,
    allowed_ids: Option<&[u64]>,
    skip_mode: BudgetSkipMode,
    fpb_mode: FpbZeroPruneMode,
) -> Result<(Vec<u64>, Vec<Vec<u32>>, BudgetExactStats), String> {
    let Some(raw_allowed) = allowed_ids else {
        return deliver_tokens_exact_tier_budgeted_opts_with_fpb_mode(
            bs,
            query_token_ids,
            token_budget,
            false,
            None,
            skip_mode,
            fpb_mode,
        );
    };
    if bs.header.archive_mode != format::ArchiveMode::Searchable as u8 {
        return Err("token search is unsupported for non-searchable modes".into());
    }
    if bs.header.feature_flags & format::FEATURE_EXACT_TIER == 0 {
        return Err("exact-tier search is unavailable: archive lacks FEATURE_EXACT_TIER".into());
    }
    let mut stats = BudgetExactStats::default();
    if query_token_ids.is_empty() || token_budget == 0 || raw_allowed.is_empty() {
        return Ok((Vec::new(), Vec::new(), stats));
    }

    let owned_allowed: Vec<u64>;
    let allowed: &[u64] = if raw_allowed.windows(2).all(|w| w[0] < w[1]) {
        raw_allowed
    } else {
        let mut v = raw_allowed.to_vec();
        v.sort_unstable();
        v.dedup();
        owned_allowed = v;
        &owned_allowed
    };

    if !bs.can_cover_exact_token_query(query_token_ids) {
        return scan_blocks_scoped_tokens(bs, query_token_ids, token_budget, Some(allowed));
    }
    let t_total = std::time::Instant::now();
    let qlen = query_token_ids.len();
    let selective = bs.is_selective_exact();
    let needs_verification = exact_tier_needs_verification_for_bs(bs, query_token_ids);

    if let Some(resident) = bs.header.search_index.resident_exact.as_ref() {
        if !needs_verification {
            let Some(driver) = resident.get(query_token_ids) else {
                return Ok((Vec::new(), Vec::new(), stats));
            };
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
            stats.candidate_segments = driver.count as usize;
            let mut remaining = token_budget;
            let mut selected_ids: Vec<u64> = Vec::new();
            let mut a_pos = 0usize;
            let mut buf = [0u64; POSTING_BLOCK];

            if driver.skip_count == 0 {
                stats.blocks_checked += 1;
                let n = resident.decode_into(driver.start as usize, driver.count as usize, &mut buf);
                for &sid in &buf[..n] {
                    while a_pos < allowed.len() && allowed[a_pos] < sid {
                        a_pos += 1;
                    }
                    if a_pos >= allowed.len() {
                        break;
                    }
                    if allowed[a_pos] != sid {
                        continue;
                    }
                    a_pos += 1;
                    stats.ids_checked += 1;
                    let len = bs.seg_len(sid).unwrap_or(0) as usize;
                    if len <= remaining {
                        selected_ids.push(sid);
                        remaining -= len;
                        if remaining < stop_floor {
                            stats.early_stopped = true;
                            break;
                        }
                    } else {
                        stats.skipped_by_length += 1;
                    }
                }
            } else {
                let skips = resident.skips_of(driver);
                let mut blk_idx = 0usize;
                'direct_outer: while blk_idx < skips.len() && a_pos < allowed.len() {
                    let target = allowed[a_pos];
                    if skips[blk_idx].max < target {
                        let jump = skips[blk_idx..].partition_point(|b| b.max < target);
                        stats.blocks_skipped += jump;
                        blk_idx += jump;
                        if blk_idx >= skips.len() {
                            break;
                        }
                    }
                    let block = &skips[blk_idx];
                    stats.blocks_checked += 1;
                    if skip_mode == BudgetSkipMode::PageMin && (block.min_len as usize) > remaining {
                        stats.blocks_skipped += 1;
                        while a_pos < allowed.len() && allowed[a_pos] <= block.max {
                            a_pos += 1;
                        }
                        blk_idx += 1;
                        continue;
                    }
                    let n = resident.decode_into(block.start as usize, block.count as usize, &mut buf);
                    for &sid in &buf[..n] {
                        while a_pos < allowed.len() && allowed[a_pos] < sid {
                            a_pos += 1;
                        }
                        if a_pos >= allowed.len() {
                            break 'direct_outer;
                        }
                        if allowed[a_pos] > block.max {
                            break;
                        }
                        if allowed[a_pos] != sid {
                            continue;
                        }
                        a_pos += 1;
                        stats.ids_checked += 1;
                        let len = bs.seg_len(sid).unwrap_or(0) as usize;
                        if len <= remaining {
                            selected_ids.push(sid);
                            remaining -= len;
                            if remaining < stop_floor {
                                stats.early_stopped = true;
                                break 'direct_outer;
                            }
                        } else {
                            stats.skipped_by_length += 1;
                        }
                    }
                    blk_idx += 1;
                }
            }

            stats.delivered_tokens = token_budget - remaining;
            if selected_ids.is_empty() {
                stats.select_us = t_total.elapsed().as_micros() as u64;
                return Ok((selected_ids, Vec::new(), stats));
            }
            let t_dec = std::time::Instant::now();
            let (selected_tokens, comp_bytes, dec_blks) =
                decode_segments_tokens_with_stats(bs, &selected_ids)?;
            stats.decode_us = t_dec.elapsed().as_micros() as u64;
            stats.compressed_bytes_decoded = comp_bytes;
            stats.decoded_blocks = dec_blks;
            stats.select_us = (t_total.elapsed().as_micros() as u64).saturating_sub(stats.decode_us);
            return Ok((selected_ids, selected_tokens, stats));
        }

        // Path 2: Verification required (qlen >= 4 or pruned qlen = 2/3)
        // Sound global-DF FPB absent-key short-circuit (global DF==0 => subset DF==0)
        let pruned_tier = fpb_absent_zero_prune(bs, query_token_ids, fpb_mode);
        if pruned_tier != 0 {
            stats.fpb_pruned_tier = pruned_tier;
            stats.early_stopped = true;
            stats.select_us = t_total.elapsed().as_micros() as u64;
            return Ok((Vec::new(), Vec::new(), stats));
        }
        let lists = match resident.collect_query_lists_with_tiers(
            query_token_ids,
            usize::MAX,
            bs.has_exact_unigrams(),
            bs.has_complete_exact_bigrams(),
            bs.has_complete_exact_trigrams(),
            selective,
        ) {
            crate::resident_postings::QueryListsResult::Empty => {
                return Ok((Vec::new(), Vec::new(), stats));
            }
            crate::resident_postings::QueryListsResult::FallbackScan => {
                return scan_blocks_scoped_tokens(bs, query_token_ids, token_budget, Some(allowed));
            }
            crate::resident_postings::QueryListsResult::Lists(v) => v,
        };
        let driver = lists[0];
        let others = &lists[1..];
        let mut caches: Vec<Option<(usize, [u64; POSTING_BLOCK], usize)>> = vec![None; others.len()];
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
        stats.candidate_segments = driver.count as usize;
        let mut remaining = token_budget;
        let mut selected_ids = Vec::new();
        let mut selected_tokens = Vec::new();
        let mut cur_block_id: Option<u32> = None;
        let mut cur_block_cands: Vec<u64> = Vec::new();
        let mut a_pos = 0usize;
        let mut buf = [0u64; POSTING_BLOCK];

        let mut process_scoped_id = |sid: u64,
                                     remaining: &mut usize,
                                     cur_block_id: &mut Option<u32>,
                                     cur_block_cands: &mut Vec<u64>,
                                     selected_ids: &mut Vec<u64>,
                                     selected_tokens: &mut Vec<Vec<u32>>,
                                     stats: &mut BudgetExactStats|
         -> Result<bool, String> {
            stats.ids_checked += 1;
            let (len, blk_id) = bs
                .seg_len_and_block(sid)
                .ok_or_else(|| format!("segment {} missing from directory", sid))?;
            let len_us = len as usize;
            if len_us > *remaining || len_us < qlen {
                stats.skipped_by_length += 1;
                return Ok(false);
            }
            for (other, cache) in others.iter().zip(caches.iter_mut()) {
                if !resident.contains(other, sid, cache) {
                    return Ok(false);
                }
            }
            if let Some(prev_blk) = *cur_block_id {
                if prev_blk != blk_id && !cur_block_cands.is_empty() {
                    verify_and_collect_block(
                        bs,
                        query_token_ids,
                        cur_block_cands,
                        false,
                        remaining,
                        true,
                        selected_ids,
                        selected_tokens,
                        stats,
                    )?;
                    cur_block_cands.clear();
                    if *remaining < stop_floor {
                        stats.early_stopped = true;
                        return Ok(true);
                    }
                }
            }
            *cur_block_id = Some(blk_id);
            if len_us <= *remaining {
                cur_block_cands.push(sid);
            } else {
                stats.skipped_by_length += 1;
            }
            Ok(false)
        };

        if driver.skip_count == 0 {
            stats.blocks_checked += 1;
            let n = resident.decode_into(driver.start as usize, driver.count as usize, &mut buf);
            for &sid in &buf[..n] {
                while a_pos < allowed.len() && allowed[a_pos] < sid {
                    a_pos += 1;
                }
                if a_pos >= allowed.len() {
                    break;
                }
                if allowed[a_pos] != sid {
                    continue;
                }
                a_pos += 1;
                if process_scoped_id(
                    sid,
                    &mut remaining,
                    &mut cur_block_id,
                    &mut cur_block_cands,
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
            'ver_outer: while blk_idx < skips.len() && a_pos < allowed.len() {
                let target = allowed[a_pos];
                if skips[blk_idx].max < target {
                    let jump = skips[blk_idx..].partition_point(|b| b.max < target);
                    stats.blocks_skipped += jump;
                    blk_idx += jump;
                    if blk_idx >= skips.len() {
                        break;
                    }
                }
                let block = &skips[blk_idx];
                stats.blocks_checked += 1;
                if skip_mode == BudgetSkipMode::PageMin && (block.min_len as usize) > remaining {
                    stats.blocks_skipped += 1;
                    while a_pos < allowed.len() && allowed[a_pos] <= block.max {
                        a_pos += 1;
                    }
                    blk_idx += 1;
                    continue;
                }
                let n = resident.decode_into(block.start as usize, block.count as usize, &mut buf);
                for &sid in &buf[..n] {
                    while a_pos < allowed.len() && allowed[a_pos] < sid {
                        a_pos += 1;
                    }
                    if a_pos >= allowed.len() {
                        break 'ver_outer;
                    }
                    if allowed[a_pos] > block.max {
                        break;
                    }
                    if allowed[a_pos] != sid {
                        continue;
                    }
                    a_pos += 1;
                    if process_scoped_id(
                        sid,
                        &mut remaining,
                        &mut cur_block_id,
                        &mut cur_block_cands,
                        &mut selected_ids,
                        &mut selected_tokens,
                        &mut stats,
                    )? {
                        break 'ver_outer;
                    }
                }
                blk_idx += 1;
            }
        }
        if !cur_block_cands.is_empty() && remaining >= stop_floor {
            verify_and_collect_block(
                bs,
                query_token_ids,
                &cur_block_cands,
                false,
                &mut remaining,
                true,
                &mut selected_ids,
                &mut selected_tokens,
                &mut stats,
            )?;
        }
        stats.delivered_tokens = token_budget - remaining;
        stats.select_us = (t_total.elapsed().as_micros() as u64).saturating_sub(stats.decode_us);
        return Ok((selected_ids, selected_tokens, stats));
    }

    // Expanded fallback path
    let Some(raw_cands) = exact_tier_candidate_ids_for_bs(bs, query_token_ids, usize::MAX) else {
        return scan_blocks_scoped_tokens(bs, query_token_ids, token_budget, Some(allowed));
    };
    let mut cands = Vec::new();
    let mut a_pos = 0usize;
    for sid in raw_cands {
        while a_pos < allowed.len() && allowed[a_pos] < sid {
            a_pos += 1;
        }
        if a_pos >= allowed.len() {
            break;
        }
        if allowed[a_pos] == sid {
            cands.push(sid);
            a_pos += 1;
        }
    }
    stats.candidate_segments = cands.len();
    let mut remaining = token_budget;
    let mut selected_ids = Vec::new();
    let mut selected_tokens = Vec::new();
    let mut idx = 0usize;
    while idx < cands.len() && remaining >= qlen {
        let (_, blk0) = bs
            .seg_len_and_block(cands[idx])
            .ok_or_else(|| format!("segment {} missing from directory", cands[idx]))?;
        let mut end = idx + 1;
        while end < cands.len() {
            let (_, nb) = bs
                .seg_len_and_block(cands[end])
                .ok_or_else(|| format!("segment {} missing from directory", cands[end]))?;
            if nb != blk0 {
                break;
            }
            end += 1;
        }
        stats.ids_checked += end - idx;
        verify_and_collect_block(
            bs,
            query_token_ids,
            &cands[idx..end],
            false,
            &mut remaining,
            true,
            &mut selected_ids,
            &mut selected_tokens,
            &mut stats,
        )?;
        idx = end;
    }
    stats.delivered_tokens = token_budget - remaining;
    stats.select_us = (t_total.elapsed().as_micros() as u64).saturating_sub(stats.decode_us);
    Ok((selected_ids, selected_tokens, stats))
}
