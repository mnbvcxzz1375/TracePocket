use pyo3::prelude::*;
use pyo3::types::PyBytes;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader};

#[pymodule]
fn agentzip_rs(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<segment::PySegment>()?;
    m.add_class::<Archive>()?;
    m.add_class::<PyRustContiguousPlaintextStore>()?;
    m.add_class::<PyRustSegmentedPlaintextStore>()?;
    m.add_class::<PyRustPlaintextBudgetCatalog>()?;
    m.add_class::<PyRustChunkedZstdBudgetStore>()?;
    m.add_class::<PyPureBloomZstdArchive>()?;
    m.add_class::<PyIndependentUtf8ZstdBloomStore>()?;
    m.add_function(wrap_pyfunction!(build_postings_py, m)?)?;
    m.add_function(wrap_pyfunction!(build_postings_jsonl_py, m)?)?;
    m.add_function(wrap_pyfunction!(encode_stream, m)?)?;
    m.add_function(wrap_pyfunction!(decode_stream, m)?)?;
    m.add_function(wrap_pyfunction!(decode_segments_py, m)?)?;
    m.add_function(wrap_pyfunction!(decode_segments_with_stats_py, m)?)?;
    m.add_function(wrap_pyfunction!(search_metadata_py, m)?)?;
    m.add_function(wrap_pyfunction!(search_tokens_py, m)?)?;
    m.add_function(wrap_pyfunction!(search_tokens_lookup_only_py, m)?)?;
    m.add_function(wrap_pyfunction!(search_tokens_rarest_anchor_py, m)?)?;
    m.add_function(wrap_pyfunction!(search_tokens_seqscan_py, m)?)?;
    m.add_function(wrap_pyfunction!(search_tokens_planned_py, m)?)?;
    m.add_function(wrap_pyfunction!(search_tokens_exact_tier_py, m)?)?;
    m.add_function(wrap_pyfunction!(search_tokens_exact_tier_profile_py, m)?)?;
    m.add_function(wrap_pyfunction!(search_tokens_exact_tier_selective_py, m)?)?;
    m.add_function(wrap_pyfunction!(search_tokens_adaptive_exact_py, m)?)?;
    m.add_function(wrap_pyfunction!(
        search_tokens_adaptive_exact_profile_py,
        m
    )?)?;
    m.add_function(wrap_pyfunction!(search_tokens_bitmap_py, m)?)?;
    m.add_function(wrap_pyfunction!(search_tokens_topk_py, m)?)?;
    m.add_function(wrap_pyfunction!(search_tokens_with_stats_py, m)?)?;
    m.add_function(wrap_pyfunction!(search_tokens_profile_py, m)?)?;
    m.add_function(wrap_pyfunction!(inspect, m)?)?;
    m.add_function(wrap_pyfunction!(assemble_packet_bytes_py, m)?)?;
    m.add_function(wrap_pyfunction!(sha256_hex_py, m)?)?;
    Ok(())
}

/// Build unigram and bigram postings without holding the Python GIL during the
/// expensive set construction.  The returned lists are sorted segment IDs;
/// Python callers may convert them to sets when preserving legacy interfaces.
#[pyfunction]
fn build_postings_py(
    py_segments: Vec<segment::PySegment>,
) -> PyResult<(
    HashMap<u32, Vec<u64>>,
    HashMap<(u32, u32), Vec<u64>>,
)> {
    Ok(segment::build_postings_py_segments(&py_segments))
}

#[derive(serde::Deserialize)]
struct PostingJsonlRow {
    segment_id: u64,
    token_ids: Vec<u32>,
}

/// Build postings by streaming a JSONL trace directly in Rust.  This avoids
/// constructing hundreds of thousands of Python objects for large baselines.
#[pyfunction]
fn build_postings_jsonl_py(
    path: String,
) -> PyResult<(
    HashMap<u32, Vec<u64>>,
    HashMap<(u32, u32), Vec<u64>>,
)> {
    let file = File::open(&path).map_err(|e| {
        pyo3::exceptions::PyOSError::new_err(format!("cannot open postings JSONL {path}: {e}"))
    })?;
    let reader = BufReader::new(file);
    let mut rows: Vec<(u64, Vec<u32>)> = Vec::new();
    for (line_no, line) in reader.lines().enumerate() {
        let line = line.map_err(|e| {
            pyo3::exceptions::PyValueError::new_err(format!("cannot read postings JSONL line {}: {e}", line_no + 1))
        })?;
        if line.trim().is_empty() {
            continue;
        }
        let row: PostingJsonlRow = serde_json::from_str(&line).map_err(|e| {
            pyo3::exceptions::PyValueError::new_err(format!("invalid postings JSONL line {}: {e}", line_no + 1))
        })?;
        rows.push((row.segment_id, row.token_ids));
    }
    Ok(segment::build_postings_iter_owned(rows))
}

#[pyfunction]
#[pyo3(signature = (segments, config_json=None, tokenizer_name="unknown", tokenizer_hash="unknown", vocab_size=0, mode="indexed"))]
fn encode_stream(
    py: Python<'_>,
    segments: Vec<segment::PySegment>,
    config_json: Option<String>,
    tokenizer_name: &str,
    tokenizer_hash: &str,
    vocab_size: u32,
    mode: &str,
) -> PyResult<PyObject> {
    let config = if let Some(json) = config_json {
        serde_json::from_str(&json).map_err(|e| {
            pyo3::exceptions::PyValueError::new_err(format!("invalid CodecConfig JSON: {e}"))
        })?
    } else {
        encode::CodecConfig::default()
    };
    let native: Vec<segment::Segment> = segments.iter().map(|s| s.to_native()).collect();
    let resolved_tokenizer_name = if tokenizer_name == "unknown" {
        "unknown"
    } else {
        tokenizer_name
    };
    let resolved_tokenizer_hash = if tokenizer_hash == "unknown" {
        native
            .first()
            .map(|s| s.tokenizer_hash.as_str())
            .unwrap_or("unknown")
    } else {
        tokenizer_hash
    };

    let tokenizer_info = (resolved_tokenizer_name, resolved_tokenizer_hash, vocab_size);
    let bits = match mode {
        "compact" => encode::encode_compact(&native, &config, tokenizer_info),
        "indexed" => encode::encode_indexed(&native, &config, tokenizer_info),
        "searchable" => encode::encode_searchable(&native, &config, tokenizer_info),
        other => Err(format!("unsupported mode: {}", other)),
    }
    .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(py, &bits).into())
}

#[pyfunction]
fn decode_stream(_py: Python<'_>, data: Vec<u8>) -> PyResult<Vec<segment::PySegment>> {
    let bs = format::Bitstream::from_bytes(&data)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    let segs =
        decode::decode(&bs).map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    Ok(segs
        .iter()
        .map(|s| segment::PySegment::from_native(s))
        .collect())
}

#[pyfunction]
fn search_metadata_py(
    _py: Python<'_>,
    data: Vec<u8>,
    query: String,
    value: u64,
) -> PyResult<Vec<u64>> {
    let bs = format::Bitstream::from_bytes(&data)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    if bs.header.archive_mode == format::ArchiveMode::Compact as u8 {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "metadata search is unsupported for compact mode",
        ));
    }
    Ok(decode::search_metadata(
        &bs.header.metadata_index,
        &query,
        value,
    ))
}

#[pyfunction]
fn search_tokens_py(
    _py: Python<'_>,
    data: Vec<u8>,
    query_token_ids: Vec<u32>,
) -> PyResult<Vec<u64>> {
    let bs = format::Bitstream::from_bytes(&data)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    decode::search_tokens(&bs, &query_token_ids)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
}

/// Phase 3: Lookup-only search 鈥?returns candidate segment IDs without decoding.
#[pyfunction]
fn search_tokens_lookup_only_py(
    _py: Python<'_>,
    data: Vec<u8>,
    query_token_ids: Vec<u32>,
) -> PyResult<Vec<u64>> {
    let bs = format::Bitstream::from_bytes(&data)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    decode::search_tokens_lookup_only(&bs, &query_token_ids)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
}

/// Phase 5: Rarest-anchor search 鈥?start from the rarest query token.
#[pyfunction]
fn search_tokens_rarest_anchor_py(
    _py: Python<'_>,
    data: Vec<u8>,
    query_token_ids: Vec<u32>,
) -> PyResult<Vec<u64>> {
    let bs = format::Bitstream::from_bytes(&data)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    decode::search_tokens_rarest_anchor(&bs, &query_token_ids)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
}

/// Phase 6: Sequential scan 鈥?single-pass scan over all blocks.
#[pyfunction]
fn search_tokens_seqscan_py(
    _py: Python<'_>,
    data: Vec<u8>,
    query_token_ids: Vec<u32>,
) -> PyResult<Vec<u64>> {
    let bs = format::Bitstream::from_bytes(&data)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    decode::search_tokens_seqscan(&bs, &query_token_ids)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
}

/// Phase 7: Selectivity-aware planner 鈥?chooses search path based on query stats.
#[pyfunction]
fn search_tokens_planned_py(
    _py: Python<'_>,
    data: Vec<u8>,
    query_token_ids: Vec<u32>,
) -> PyResult<Vec<u64>> {
    let bs = format::Bitstream::from_bytes(&data)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    decode::search_tokens_planned(&bs, &query_token_ids)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
}

#[pyfunction]
fn search_tokens_exact_tier_py(
    _py: Python<'_>,
    data: Vec<u8>,
    query_token_ids: Vec<u32>,
) -> PyResult<Vec<u64>> {
    let bs = format::Bitstream::from_bytes(&data)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    decode::search_tokens_exact_tier(&bs, &query_token_ids)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
}

#[pyfunction]
fn search_tokens_exact_tier_profile_py(
    _py: Python<'_>,
    data: Vec<u8>,
    query_token_ids: Vec<u32>,
) -> PyResult<(Vec<u64>, String)> {
    let from_bytes_start = std::time::Instant::now();
    let bs = format::Bitstream::from_bytes(&data)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    let from_bytes_us = from_bytes_start.elapsed().as_micros() as u64;
    let (matches, profile) = decode::search_tokens_exact_tier_profile(&bs, &query_token_ids)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    Ok((matches, exact_tier_profile_json(&profile, from_bytes_us)))
}

#[pyfunction]
fn search_tokens_exact_tier_selective_py(
    _py: Python<'_>,
    data: Vec<u8>,
    query_token_ids: Vec<u32>,
    max_anchors: usize,
) -> PyResult<Vec<u64>> {
    let bs = format::Bitstream::from_bytes(&data)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    decode::search_tokens_exact_tier_selective(&bs, &query_token_ids, max_anchors)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
}

fn adaptive_exact_config(
    min_query_len: usize,
    max_anchors: usize,
    max_full_candidate_segment_ratio: f64,
    min_first_bigram_df: usize,
) -> decode::AdaptiveExactConfig {
    decode::AdaptiveExactConfig {
        min_query_len,
        selective_max_anchors: max_anchors,
        max_full_candidate_segment_ratio,
        min_first_bigram_df,
    }
}

/// Integrated cost-aware exact path. It selects either the complete exact
/// window intersection or a bounded rare-window intersection, then applies the
/// same contiguous-token verifier in both cases.
#[pyfunction]
#[pyo3(signature = (data, query_token_ids, min_query_len=4, max_anchors=4, max_full_candidate_segment_ratio=0.01, min_first_bigram_df=1024))]
fn search_tokens_adaptive_exact_py(
    _py: Python<'_>,
    data: Vec<u8>,
    query_token_ids: Vec<u32>,
    min_query_len: usize,
    max_anchors: usize,
    max_full_candidate_segment_ratio: f64,
    min_first_bigram_df: usize,
) -> PyResult<Vec<u64>> {
    let bs = format::Bitstream::from_bytes(&data)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    decode::search_tokens_adaptive_exact(
        &bs,
        &query_token_ids,
        adaptive_exact_config(
            min_query_len,
            max_anchors,
            max_full_candidate_segment_ratio,
            min_first_bigram_df,
        ),
    )
    .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(signature = (data, query_token_ids, min_query_len=4, max_anchors=4, max_full_candidate_segment_ratio=0.01, min_first_bigram_df=1024))]
fn search_tokens_adaptive_exact_profile_py(
    _py: Python<'_>,
    data: Vec<u8>,
    query_token_ids: Vec<u32>,
    min_query_len: usize,
    max_anchors: usize,
    max_full_candidate_segment_ratio: f64,
    min_first_bigram_df: usize,
) -> PyResult<(Vec<u64>, String)> {
    let from_bytes_start = std::time::Instant::now();
    let bs = format::Bitstream::from_bytes(&data)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    let from_bytes_us = from_bytes_start.elapsed().as_micros() as u64;
    let (matches, profile) = decode::search_tokens_adaptive_exact_profile(
        &bs,
        &query_token_ids,
        adaptive_exact_config(
            min_query_len,
            max_anchors,
            max_full_candidate_segment_ratio,
            min_first_bigram_df,
        ),
    )
    .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    Ok((
        matches,
        adaptive_exact_profile_json(&profile, from_bytes_us),
    ))
}

/// Phase 4: Bitmap-accelerated search for high-DF tokens.
#[pyfunction]
fn search_tokens_bitmap_py(
    _py: Python<'_>,
    data: Vec<u8>,
    query_token_ids: Vec<u32>,
) -> PyResult<Vec<u64>> {
    let bs = format::Bitstream::from_bytes(&data)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    decode::search_tokens_bitmap(&bs, &query_token_ids)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
}

/// Phase 8: Top-k block pruning 鈥?approximate mode.
#[pyfunction]
fn search_tokens_topk_py(
    _py: Python<'_>,
    data: Vec<u8>,
    query_token_ids: Vec<u32>,
    k: usize,
) -> PyResult<Vec<u64>> {
    let bs = format::Bitstream::from_bytes(&data)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    decode::search_tokens_topk(&bs, &query_token_ids, k)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
}

#[pyfunction]
fn decode_segments_py(
    _py: Python<'_>,
    data: Vec<u8>,
    segment_ids: Vec<u64>,
) -> PyResult<Vec<segment::PySegment>> {
    let bs = format::Bitstream::from_bytes(&data)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    let segs = decode::decode_segments(&bs, &segment_ids)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    Ok(segs
        .iter()
        .map(|s| segment::PySegment::from_native(s))
        .collect())
}

/// Partial decode with V3 access stats.
/// Returns (segments, stats_json) where stats_json is a JSON string
/// with keys: candidate_blocks, full_block_fallbacks, decoded_blocks,
/// compressed_bytes_decoded, block_tokens_covered.
#[pyfunction]
fn decode_segments_with_stats_py(
    _py: Python<'_>,
    data: Vec<u8>,
    segment_ids: Vec<u64>,
) -> PyResult<(Vec<segment::PySegment>, String)> {
    let bs = format::Bitstream::from_bytes(&data)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    let (segs, stats) = decode::decode_segments_with_stats(&bs, &segment_ids)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    let py_segs: Vec<segment::PySegment> = segs
        .iter()
        .map(|s| segment::PySegment::from_native(s))
        .collect();
    let stats_json = serde_json::json!({
        "candidate_blocks": stats.candidate_blocks,
        "full_block_fallbacks": stats.full_block_fallbacks,
        "decoded_blocks": stats.decoded_blocks,
        "compressed_bytes_decoded": stats.compressed_bytes_decoded,
        "block_tokens_covered": stats.block_tokens_covered,
    });
    Ok((py_segs, serde_json::to_string(&stats_json).unwrap()))
}

/// Token search with V3 access stats.
/// Returns (matching_segment_ids, stats_json) where stats_json is a JSON
/// string with the same keys as decode_segments_with_stats_py.
#[pyfunction]
fn search_tokens_with_stats_py(
    _py: Python<'_>,
    data: Vec<u8>,
    query_token_ids: Vec<u32>,
) -> PyResult<(Vec<u64>, String)> {
    let bs = format::Bitstream::from_bytes(&data)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    let (matches, stats) = decode::search_tokens_with_stats(&bs, &query_token_ids)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    let stats_json = serde_json::json!({
        "candidate_blocks": stats.candidate_blocks,
        "full_block_fallbacks": stats.full_block_fallbacks,
        "decoded_blocks": stats.decoded_blocks,
        "compressed_bytes_decoded": stats.compressed_bytes_decoded,
        "block_tokens_covered": stats.block_tokens_covered,
    });
    Ok((matches, serde_json::to_string(&stats_json).unwrap()))
}

/// Phase 0: Profiled token search with fine-grained timing breakdown.
/// Returns (matching_segment_ids, profile_json) where profile_json contains
/// timing in microseconds for each phase: from_bytes, candidate_discovery,
/// block_entries_sorted, witness_lookup, posting_lookup, decode_segments,
/// verify, total 鈥?plus candidate/fallback/match counts.
#[pyfunction]
fn search_tokens_profile_py(
    _py: Python<'_>,
    data: Vec<u8>,
    query_token_ids: Vec<u32>,
) -> PyResult<(Vec<u64>, String)> {
    let t_fb_start = std::time::Instant::now();
    let bs = format::Bitstream::from_bytes(&data)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    let t_from_bytes_us = t_fb_start.elapsed().as_micros() as u64;

    let (matches, mut profile) = decode::search_tokens_profile(&bs, &query_token_ids)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    profile.t_from_bytes_us = t_from_bytes_us;

    let profile_json = serde_json::json!({
        "t_from_bytes_us": profile.t_from_bytes_us,
        "t_candidate_discovery_us": profile.t_candidate_discovery_us,
        "t_block_entries_sorted_us": profile.t_block_entries_sorted_us,
        "t_witness_lookup_us": profile.t_witness_lookup_us,
        "t_posting_lookup_us": profile.t_posting_lookup_us,
        "t_decode_segments_us": profile.t_decode_segments_us,
        "t_verify_us": profile.t_verify_us,
        "t_total_us": profile.t_total_us,
        "t_total_with_from_bytes_us": profile.t_from_bytes_us + profile.t_total_us,
        "candidate_blocks": profile.candidate_blocks,
        "candidate_segments": profile.candidate_segments,
        "full_block_fallbacks": profile.full_block_fallbacks,
        "decoded_segments": profile.decoded_segments,
        "match_count": profile.match_count,
    });
    Ok((matches, serde_json::to_string(&profile_json).unwrap()))
}

#[pyfunction]
fn inspect(py: Python<'_>, data: Vec<u8>) -> PyResult<PyObject> {
    let bs = format::Bitstream::from_bytes(&data)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    Ok(archive_inspection_json(&bs).into_pyobject(py)?.into())
}

/// Return archive-level accounting based on byte regions actually present in
/// the bitstream.  The n-gram tiers share one zstd-compressed region, so their
/// individual posting counts are reported separately without pretending that
/// their compressed byte contributions are additive.

fn exact_tier_profile_json(profile: &decode::SearchProfile, from_bytes_us: u64) -> String {
    serde_json::to_string(&serde_json::json!({
        "t_from_bytes_us": from_bytes_us,
        "t_posting_lookup_us": profile.t_posting_lookup_us,
        "t_block_lookup_us": profile.t_block_entries_sorted_us,
        "t_candidate_discovery_us": profile.t_candidate_discovery_us,
        "t_decode_segments_us": profile.t_decode_segments_us,
        "t_verify_us": profile.t_verify_us,
        "t_total_us": profile.t_total_us,
        "t_total_with_from_bytes_us": from_bytes_us + profile.t_total_us,
        "candidate_blocks": profile.candidate_blocks,
        "candidate_segments": profile.candidate_segments,
        "decoded_segments": profile.decoded_segments,
        "decoded_blocks": profile.decoded_blocks,
        "compressed_bytes_decoded": profile.compressed_bytes_decoded,
        "block_tokens_covered": profile.block_tokens_covered,
        "match_count": profile.match_count,
    }))
    .unwrap()
}

fn adaptive_exact_profile_json(
    profile: &decode::AdaptiveExactProfile,
    from_bytes_us: u64,
) -> String {
    let search = &profile.search;
    serde_json::to_string(&serde_json::json!({
        "path": profile.path.as_str(),
        "full_candidate_segments": profile.full_candidate_segments,
        "t_from_bytes_us": from_bytes_us,
        "t_posting_lookup_us": search.t_posting_lookup_us,
        "t_block_lookup_us": search.t_block_entries_sorted_us,
        "t_candidate_discovery_us": search.t_candidate_discovery_us,
        "t_decode_segments_us": search.t_decode_segments_us,
        "t_verify_us": search.t_verify_us,
        "t_total_us": search.t_total_us,
        "t_total_with_from_bytes_us": from_bytes_us + search.t_total_us,
        "candidate_blocks": search.candidate_blocks,
        "candidate_segments": search.candidate_segments,
        "decoded_segments": search.decoded_segments,
        "decoded_blocks": search.decoded_blocks,
        "compressed_bytes_decoded": search.compressed_bytes_decoded,
        "block_tokens_covered": search.block_tokens_covered,
        "match_count": search.match_count,
    }))
    .unwrap()
}


#[pyclass]
struct Archive {
    bs: format::Bitstream,
    literal_index: Option<literal_search::LiteralIndex>,
}

#[pymethods]
impl Archive {
    #[new]
    #[pyo3(signature = (data, resident_postings=true))]
    fn new(data: Vec<u8>, resident_postings: bool) -> PyResult<Self> {
        let bs = format::Bitstream::from_bytes_with_resident_postings(&data, resident_postings)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Ok(Archive { bs, literal_index: None })
    }

    fn search_tokens(&self, query_token_ids: Vec<u32>) -> PyResult<Vec<u64>> {
        decode::search_tokens(&self.bs, &query_token_ids)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    /// Phase 3: Lookup-only 鈥?returns candidate segment IDs without decoding.
    fn search_tokens_lookup_only(&self, query_token_ids: Vec<u32>) -> PyResult<Vec<u64>> {
        decode::search_tokens_lookup_only(&self.bs, &query_token_ids)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    /// Phase 5: Rarest-anchor search.
    fn search_tokens_rarest_anchor(&self, query_token_ids: Vec<u32>) -> PyResult<Vec<u64>> {
        decode::search_tokens_rarest_anchor(&self.bs, &query_token_ids)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    /// Phase 6: Sequential scan.
    fn search_tokens_seqscan(&self, query_token_ids: Vec<u32>) -> PyResult<Vec<u64>> {
        decode::search_tokens_seqscan(&self.bs, &query_token_ids)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    /// Phase 7: Selectivity-aware planner.
    fn search_tokens_planned(&self, query_token_ids: Vec<u32>) -> PyResult<Vec<u64>> {
        decode::search_tokens_planned(&self.bs, &query_token_ids)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    /// Integrated exact-tier path: token/bigram/trigram segment postings with
    /// final exact verification for longer phrases.
    fn search_tokens_exact_tier(&self, query_token_ids: Vec<u32>) -> PyResult<Vec<u64>> {
        decode::search_tokens_exact_tier(&self.bs, &query_token_ids)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    fn search_tokens_exact_tier_budgeted(
        &self,
        query_token_ids: Vec<u32>,
        token_budget: usize,
    ) -> PyResult<(Vec<u64>, String)> {
        self.search_tokens_exact_tier_budgeted_opts(
            query_token_ids,
            token_budget,
            false,
            None,
            "page_min",
        )
    }

    #[pyo3(signature = (query_token_ids, token_budget, descending=false, max_segment_id=None, skip_mode="page_min"))]
    fn search_tokens_exact_tier_budgeted_opts(
        &self,
        query_token_ids: Vec<u32>,
        token_budget: usize,
        descending: bool,
        max_segment_id: Option<u64>,
        skip_mode: &str,
    ) -> PyResult<(Vec<u64>, String)> {
        let mode = decode::BudgetSkipMode::from_str(skip_mode)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let (selected, stats) = decode::search_tokens_exact_tier_budgeted_opts(
            &self.bs,
            &query_token_ids,
            token_budget,
            descending,
            max_segment_id,
            mode,
        )
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let profile = serde_json::json!({
            "candidate_segments": stats.candidate_segments,
            "skipped_by_length": stats.skipped_by_length,
            "verified_segments": stats.verified_segments,
            "decoded_blocks": stats.decoded_blocks,
            "compressed_bytes_decoded": stats.compressed_bytes_decoded,
            "delivered_tokens": stats.delivered_tokens,
            "ids_checked": stats.ids_checked,
            "blocks_checked": stats.blocks_checked,
            "blocks_skipped": stats.blocks_skipped,
            "early_stopped": stats.early_stopped,
            "select_us": stats.select_us,
            "decode_us": stats.decode_us,
        });
        Ok((selected, profile.to_string()))
    }

    #[pyo3(signature = (query_token_ids, token_budget, descending=false, max_segment_id=None, skip_mode="page_min"))]
    fn deliver_tokens_exact_tier_budgeted(
        &self,
        query_token_ids: Vec<u32>,
        token_budget: usize,
        descending: bool,
        max_segment_id: Option<u64>,
        skip_mode: &str,
    ) -> PyResult<(Vec<u64>, Vec<Vec<u32>>, String)> {
        let mode = decode::BudgetSkipMode::from_str(skip_mode)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let (selected, tokens, stats) = decode::deliver_tokens_exact_tier_budgeted_opts(
            &self.bs,
            &query_token_ids,
            token_budget,
            descending,
            max_segment_id,
            mode,
        )
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let profile = serde_json::json!({
            "candidate_segments": stats.candidate_segments,
            "skipped_by_length": stats.skipped_by_length,
            "verified_segments": stats.verified_segments,
            "decoded_blocks": stats.decoded_blocks,
            "compressed_bytes_decoded": stats.compressed_bytes_decoded,
            "delivered_tokens": stats.delivered_tokens,
            "ids_checked": stats.ids_checked,
            "blocks_checked": stats.blocks_checked,
            "blocks_skipped": stats.blocks_skipped,
            "early_stopped": stats.early_stopped,
            "select_us": stats.select_us,
            "decode_us": stats.decode_us,
        });
        Ok((selected, tokens, profile.to_string()))
    }

    fn search_tokens_exact_tier_profile(
        &self,
        query_token_ids: Vec<u32>,
    ) -> PyResult<(Vec<u64>, String)> {
        let (matches, profile) =
            decode::search_tokens_exact_tier_profile(&self.bs, &query_token_ids)
                .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Ok((matches, exact_tier_profile_json(&profile, 0)))
    }

    /// Bounded-anchor exact-tier path: for longer phrases, intersect only the
    /// most selective bigram/trigram postings, then exact-verify.
    fn search_tokens_exact_tier_selective(
        &self,
        query_token_ids: Vec<u32>,
        max_anchors: usize,
    ) -> PyResult<Vec<u64>> {
        decode::search_tokens_exact_tier_selective(&self.bs, &query_token_ids, max_anchors)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    /// Surface-robust exact search over variant token queries.
    ///
    /// A caller holding a surface string cannot know which merge boundaries
    /// the archived segments used, so it queries several plausible
    /// tokenizations at once.  Candidates from all variants are unioned from
    /// postings and decompressed in a single pass; the answer contract is the
    /// same as `search_tokens_exact_tier`.
    fn search_variants_union(&self, variants: Vec<Vec<u32>>) -> PyResult<Vec<u64>> {
        decode::search_tokens_variants_union(&self.bs, &variants)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    /// Cost-ordered cascade over variant token queries.
    ///
    /// Batches are tried in cost order (cheapest and most selective first) and
    /// the search stops as soon as ``min_hits`` verified segments are known, so
    /// a caller that only needs a top-k answer does not pay for the whole
    /// variant family.  Pass ``min_hits = 0`` (or a very large value) to force
    /// every batch and recover the full union.
    #[pyo3(signature = (batches, min_hits))]
    fn search_variants_cascade(
        &self,
        batches: Vec<Vec<Vec<u32>>>,
        min_hits: usize,
    ) -> PyResult<Vec<u64>> {
        let limit = if min_hits == 0 { usize::MAX } else { min_hits };
        decode::search_tokens_variants_cascade(&self.bs, &batches, limit)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    /// Cost-aware exact path over the integrated exact-only archive state.
    #[pyo3(signature = (query_token_ids, min_query_len=4, max_anchors=4, max_full_candidate_segment_ratio=0.01, min_first_bigram_df=1024))]
    fn search_tokens_adaptive_exact(
        &self,
        query_token_ids: Vec<u32>,
        min_query_len: usize,
        max_anchors: usize,
        max_full_candidate_segment_ratio: f64,
        min_first_bigram_df: usize,
    ) -> PyResult<Vec<u64>> {
        decode::search_tokens_adaptive_exact(
            &self.bs,
            &query_token_ids,
            adaptive_exact_config(
                min_query_len,
                max_anchors,
                max_full_candidate_segment_ratio,
                min_first_bigram_df,
            ),
        )
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    #[pyo3(signature = (query_token_ids, min_query_len=4, max_anchors=4, max_full_candidate_segment_ratio=0.01, min_first_bigram_df=1024))]
    fn search_tokens_adaptive_exact_profile(
        &self,
        query_token_ids: Vec<u32>,
        min_query_len: usize,
        max_anchors: usize,
        max_full_candidate_segment_ratio: f64,
        min_first_bigram_df: usize,
    ) -> PyResult<(Vec<u64>, String)> {
        let (matches, profile) = decode::search_tokens_adaptive_exact_profile(
            &self.bs,
            &query_token_ids,
            adaptive_exact_config(
                min_query_len,
                max_anchors,
                max_full_candidate_segment_ratio,
                min_first_bigram_df,
            ),
        )
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Ok((matches, adaptive_exact_profile_json(&profile, 0)))
    }

    /// Phase 4: Bitmap-accelerated search.
    fn search_tokens_bitmap(&self, query_token_ids: Vec<u32>) -> PyResult<Vec<u64>> {
        decode::search_tokens_bitmap(&self.bs, &query_token_ids)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    /// Phase 8: Top-k block pruning 鈥?approximate mode.
    fn search_tokens_topk(&self, query_token_ids: Vec<u32>, k: usize) -> PyResult<Vec<u64>> {
        decode::search_tokens_topk(&self.bs, &query_token_ids, k)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    fn search_tokens_profile(&self, query_token_ids: Vec<u32>) -> PyResult<(Vec<u64>, String)> {
        let (matches, profile) = decode::search_tokens_profile(&self.bs, &query_token_ids)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        let profile_json = serde_json::json!({
            "t_from_bytes_us": 0u64,
            "t_candidate_discovery_us": profile.t_candidate_discovery_us,
            "t_block_entries_sorted_us": profile.t_block_entries_sorted_us,
            "t_witness_lookup_us": profile.t_witness_lookup_us,
            "t_posting_lookup_us": profile.t_posting_lookup_us,
            "t_decode_segments_us": profile.t_decode_segments_us,
            "t_verify_us": profile.t_verify_us,
            "t_total_us": profile.t_total_us,
            "t_total_with_from_bytes_us": profile.t_total_us,
            "candidate_blocks": profile.candidate_blocks,
            "candidate_segments": profile.candidate_segments,
            "full_block_fallbacks": profile.full_block_fallbacks,
            "decoded_segments": profile.decoded_segments,
            "match_count": profile.match_count,
        });
        Ok((matches, serde_json::to_string(&profile_json).unwrap()))
    }

    fn search_tokens_with_stats(&self, query_token_ids: Vec<u32>) -> PyResult<(Vec<u64>, String)> {
        let (matches, stats) = decode::search_tokens_with_stats(&self.bs, &query_token_ids)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        let stats_json = serde_json::json!({
            "candidate_blocks": stats.candidate_blocks,
            "full_block_fallbacks": stats.full_block_fallbacks,
            "decoded_blocks": stats.decoded_blocks,
            "compressed_bytes_decoded": stats.compressed_bytes_decoded,
            "block_tokens_covered": stats.block_tokens_covered,
        });
        Ok((matches, serde_json::to_string(&stats_json).unwrap()))
    }

    /// Planner calibration: per-query feature estimate (read-only).
    fn query_estimate(&self, query_token_ids: Vec<u32>) -> PyResult<String> {
        let est = decode::query_estimate(&self.bs, &query_token_ids)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Ok(serde_json::to_string(&est).unwrap())
    }

    fn decode_segments(&self, segment_ids: Vec<u64>) -> PyResult<Vec<segment::PySegment>> {
        let segs = decode::decode_segments(&self.bs, &segment_ids)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Ok(segs
            .iter()
            .map(|s| segment::PySegment::from_native(s))
            .collect())
    }

    fn search_metadata(&self, query: String, value: u64) -> PyResult<Vec<u64>> {
        if self.bs.header.archive_mode == format::ArchiveMode::Compact as u8 {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "metadata search is unsupported for compact mode",
            ));
        }
        Ok(decode::search_metadata(
            &self.bs.header.metadata_index,
            &query,
            value,
        ))
    }

    fn resident_postings_stats(&self) -> PyResult<String> {
        let stats = self.bs.header.search_index.resident_exact.as_ref().map(|r| r.stats())
            .unwrap_or_else(||serde_json::json!({"representation":"expanded-u64"}));
        Ok(stats.to_string())
    }

    fn inspect(&self) -> PyResult<String> {
        Ok(archive_inspection_json(&self.bs))
    }

    #[pyo3(signature = (vocab_bytes, utf8_residuals=None))]
    fn attach_literal_vocab(
        &mut self,
        vocab_bytes: Vec<(u32, Vec<u8>)>,
        utf8_residuals: Option<HashMap<u64, Vec<u8>>>,
    ) -> PyResult<usize> {
        let li = literal_search::LiteralIndex::new(
            &self.bs,
            vocab_bytes,
            utf8_residuals.unwrap_or_default(),
        );
        let active_n = li.active_vocab_size();
        self.literal_index = Some(li);
        Ok(active_n)
    }

    fn agent_segment_ids(&self, agent_id: String) -> PyResult<Vec<u64>> {
        if let Some(ref li) = self.literal_index {
            return Ok(li.agent_segment_ids(&agent_id));
        }
        if let Some(idx) = self.bs.header.intern_tables.encode_agent(&agent_id) {
            let mut v = self
                .bs
                .header
                .metadata_index
                .by_agent
                .get(&idx)
                .cloned()
                .unwrap_or_default();
            v.sort_unstable();
            v.dedup();
            return Ok(v);
        }
        Ok(Vec::new())
    }

    #[pyo3(signature = (cue_bytes, token_budget, agent_scope=None, allowed_sids=None, fallback_ratio=0.25))]
    fn search_literal_exact_budgeted(
        &self,
        py: Python<'_>,
        cue_bytes: Vec<u8>,
        token_budget: usize,
        agent_scope: Option<String>,
        allowed_sids: Option<Vec<u64>>,
        fallback_ratio: f64,
    ) -> PyResult<(Vec<u64>, Vec<Py<PyBytes>>, String)> {
        let li = self.literal_index.as_ref().ok_or_else(|| {
            pyo3::exceptions::PyRuntimeError::new_err(
                "literal vocab not attached; call attach_literal_vocab() first",
            )
        })?;
        let (ids, texts, stats) = li
            .search_literal_exact_budgeted(
                &self.bs,
                &cue_bytes,
                token_budget,
                agent_scope.as_deref(),
                allowed_sids.as_deref(),
                fallback_ratio,
            )
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let py_texts: Vec<Py<PyBytes>> = texts
            .into_iter()
            .map(|b| PyBytes::new(py, &b).unbind())
            .collect();
        let stats_json = serde_json::to_string(&stats)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Ok((ids, py_texts, stats_json))
    }

    #[pyo3(signature = (query_token_ids, token_budget, allowed_sids=None, skip_mode="page_min"))]
    fn deliver_tokens_exact_tier_budgeted_scoped(
        &self,
        query_token_ids: Vec<u32>,
        token_budget: usize,
        allowed_sids: Option<Vec<u64>>,
        skip_mode: &str,
    ) -> PyResult<(Vec<u64>, Vec<Vec<u32>>, String)> {
        let mode = decode::BudgetSkipMode::from_str(skip_mode)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let (selected, tokens, stats) = decode::deliver_tokens_exact_tier_budgeted_scoped(
            &self.bs,
            &query_token_ids,
            token_budget,
            allowed_sids.as_deref(),
            mode,
        )
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let profile = serde_json::json!({
            "candidate_segments": stats.candidate_segments,
            "skipped_by_length": stats.skipped_by_length,
            "verified_segments": stats.verified_segments,
            "decoded_blocks": stats.decoded_blocks,
            "compressed_bytes_decoded": stats.compressed_bytes_decoded,
            "delivered_tokens": stats.delivered_tokens,
            "ids_checked": stats.ids_checked,
            "blocks_checked": stats.blocks_checked,
            "blocks_skipped": stats.blocks_skipped,
            "early_stopped": stats.early_stopped,
            "select_us": stats.select_us,
            "decode_us": stats.decode_us,
        });
        Ok((selected, tokens, profile.to_string()))
    }

    #[pyo3(signature = (query_token_ids, token_budget, allowed_sids=None))]
    fn scan_blocks_scoped_tokens(
        &self,
        query_token_ids: Vec<u32>,
        token_budget: usize,
        allowed_sids: Option<Vec<u64>>,
    ) -> PyResult<(Vec<u64>, Vec<Vec<u32>>, String)> {
        let (selected, tokens, stats) = decode::scan_blocks_scoped_tokens(
            &self.bs,
            &query_token_ids,
            token_budget,
            allowed_sids.as_deref(),
        )
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let profile = serde_json::json!({
            "candidate_segments": stats.candidate_segments,
            "skipped_by_length": stats.skipped_by_length,
            "verified_segments": stats.verified_segments,
            "decoded_blocks": stats.decoded_blocks,
            "compressed_bytes_decoded": stats.compressed_bytes_decoded,
            "delivered_tokens": stats.delivered_tokens,
            "ids_checked": stats.ids_checked,
            "blocks_checked": stats.blocks_checked,
            "blocks_skipped": stats.blocks_skipped,
            "early_stopped": stats.early_stopped,
            "select_us": stats.select_us,
            "decode_us": stats.decode_us,
        });
        Ok((selected, tokens, profile.to_string()))
    }

    fn decode_segments_tokens_with_stats(
        &self,
        segment_ids: Vec<u64>,
    ) -> PyResult<(Vec<Vec<u32>>, u64, u32)> {
        decode::decode_segments_tokens_with_stats(&self.bs, &segment_ids)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))
    }

    // --- Improvement 1: Scope- & Budget-Aware Cost-Model Query Planner ---

    #[pyo3(signature = (query_token_ids, token_budget, allowed_sids=None, skip_mode="page_min"))]
    fn deliver_tokens_planned_budgeted_scoped(
        &self,
        query_token_ids: Vec<u32>,
        token_budget: usize,
        allowed_sids: Option<Vec<u64>>,
        skip_mode: &str,
    ) -> PyResult<(Vec<u64>, Vec<Vec<u32>>, String)> {
        let mode = decode::BudgetSkipMode::from_str(skip_mode)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let (selected, tokens, stats) = planner::deliver_tokens_planned_budgeted_scoped(
            &self.bs,
            &query_token_ids,
            token_budget,
            allowed_sids.as_deref(),
            mode,
            planner::CostModelParams::default(),
        )
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let s = serde_json::to_string(&stats)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Ok((selected, tokens, s))
    }

    #[pyo3(signature = (query_token_ids, token_budget, allowed_sids=None, skip_mode="page_min"))]
    fn deliver_tokens_rarest_unigram_budgeted_scoped(
        &self,
        query_token_ids: Vec<u32>,
        token_budget: usize,
        allowed_sids: Option<Vec<u64>>,
        skip_mode: &str,
    ) -> PyResult<(Vec<u64>, Vec<Vec<u32>>, String)> {
        let mode = decode::BudgetSkipMode::from_str(skip_mode)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let (selected, tokens, stats) = planner::deliver_tokens_rarest_unigram_budgeted_scoped(
            &self.bs,
            &query_token_ids,
            token_budget,
            allowed_sids.as_deref(),
            mode,
        )
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let profile = serde_json::json!({
            "candidate_segments": stats.candidate_segments,
            "skipped_by_length": stats.skipped_by_length,
            "verified_segments": stats.verified_segments,
            "decoded_blocks": stats.decoded_blocks,
            "compressed_bytes_decoded": stats.compressed_bytes_decoded,
            "delivered_tokens": stats.delivered_tokens,
            "ids_checked": stats.ids_checked,
            "blocks_checked": stats.blocks_checked,
            "blocks_skipped": stats.blocks_skipped,
            "early_stopped": stats.early_stopped,
            "select_us": stats.select_us,
            "decode_us": stats.decode_us,
        });
        Ok((selected, tokens, profile.to_string()))
    }

    // --- Improvement 2: Token-Native Exact Budget Enforcement ---

    #[pyo3(signature = (segment_ids, token_budget, mode="atomic"))]
    fn decode_segments_budgeted_exact(
        &self,
        segment_ids: Vec<u64>,
        token_budget: usize,
        mode: &str,
    ) -> PyResult<(Vec<u64>, Vec<Vec<u32>>, String)> {
        let bmode = planner::NativeBudgetMode::from_str(mode)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let (ids, toks, stats) =
            planner::decode_segments_budgeted_exact(&self.bs, &segment_ids, token_budget, bmode)
                .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let s = serde_json::to_string(&stats)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Ok((ids, toks, s))
    }

    #[pyo3(signature = (segment_ids, token_budget, mode="atomic"))]
    fn decode_segments_budgeted_exact_utf8(
        &self,
        py: Python<'_>,
        segment_ids: Vec<u64>,
        token_budget: usize,
        mode: &str,
    ) -> PyResult<(Vec<u64>, Vec<Py<PyBytes>>, Vec<usize>, String)> {
        let li = self.literal_index.as_ref().ok_or_else(|| {
            pyo3::exceptions::PyRuntimeError::new_err(
                "literal vocab not attached; call attach_literal_vocab() first",
            )
        })?;
        let bmode = planner::NativeBudgetMode::from_str(mode)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let (ids, toks, stats) =
            planner::decode_segments_budgeted_exact(&self.bs, &segment_ids, token_budget, bmode)
                .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let mut py_texts = Vec::with_capacity(ids.len());
        let mut tok_counts = Vec::with_capacity(ids.len());
        let last_idx = ids.len().saturating_sub(1);
        for (i, (&sid, tvec)) in ids.iter().zip(toks.iter()).enumerate() {
            let is_trunc = stats.truncated_last_segment && i == last_idx;
            let bytes = li.reconstruct_tokens_utf8(sid, tvec, is_trunc);
            py_texts.push(PyBytes::new(py, &bytes).unbind());
            tok_counts.push(tvec.len());
        }
        let s = serde_json::to_string(&stats)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Ok((ids, py_texts, tok_counts, s))
    }

    // --- Improvement 3: Per-Block Byte 3-Gram Bloom Filter + Bloom-Aware Literal Planner ---

    #[pyo3(signature = (bits_per_block=4096, num_hashes=1))]
    fn build_block_trigram_filter(
        &mut self,
        bits_per_block: usize,
        num_hashes: u8,
    ) -> PyResult<usize> {
        let li = self.literal_index.as_mut().ok_or_else(|| {
            pyo3::exceptions::PyRuntimeError::new_err(
                "literal vocab not attached; call attach_literal_vocab() first",
            )
        })?;
        li.build_block_trigram_filter(&self.bs, bits_per_block, num_hashes)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))
    }

    fn serialize_block_trigram_filter(&self, py: Python<'_>) -> PyResult<Option<Py<PyBytes>>> {
        let li = self.literal_index.as_ref().ok_or_else(|| {
            pyo3::exceptions::PyRuntimeError::new_err(
                "literal vocab not attached; call attach_literal_vocab() first",
            )
        })?;
        Ok(li
            .serialize_block_trigram_filter()
            .map(|b| PyBytes::new(py, &b).unbind()))
    }

    fn load_block_trigram_filter(&mut self, data: Vec<u8>) -> PyResult<usize> {
        let li = self.literal_index.as_mut().ok_or_else(|| {
            pyo3::exceptions::PyRuntimeError::new_err(
                "literal vocab not attached; call attach_literal_vocab() first",
            )
        })?;
        li.load_block_trigram_filter(&data)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))
    }

    fn block_trigram_filter_bytes(&self) -> PyResult<usize> {
        Ok(self
            .literal_index
            .as_ref()
            .map(|li| li.block_trigram_filter_bytes())
            .unwrap_or(0))
    }

    #[pyo3(signature = (cue_bytes, token_budget, agent_scope=None, allowed_sids=None, fallback_ratio=0.25, bloom_direct_blk_cap=32))]
    fn search_literal_planned_budgeted(
        &self,
        py: Python<'_>,
        cue_bytes: Vec<u8>,
        token_budget: usize,
        agent_scope: Option<String>,
        allowed_sids: Option<Vec<u64>>,
        fallback_ratio: f64,
        bloom_direct_blk_cap: usize,
    ) -> PyResult<(Vec<u64>, Vec<Py<PyBytes>>, String)> {
        let li = self.literal_index.as_ref().ok_or_else(|| {
            pyo3::exceptions::PyRuntimeError::new_err(
                "literal vocab not attached; call attach_literal_vocab() first",
            )
        })?;
        let (ids, texts, stats) = li
            .search_literal_planned_budgeted(
                &self.bs,
                &cue_bytes,
                token_budget,
                agent_scope.as_deref(),
                allowed_sids.as_deref(),
                fallback_ratio,
                bloom_direct_blk_cap,
            )
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let py_texts: Vec<Py<PyBytes>> = texts
            .into_iter()
            .map(|b| PyBytes::new(py, &b).unbind())
            .collect();
        let stats_json = serde_json::to_string(&stats)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Ok((ids, py_texts, stats_json))
    }

    // --- P0 Milestone 1 Extensions: Bloom-Only Vocab, Tier Accessors, Adaptive Cost Search ---

    #[pyo3(signature = (vocab_bytes, utf8_residuals=None))]
    fn attach_literal_vocab_bloom_only(
        &mut self,
        vocab_bytes: Vec<(u32, Vec<u8>)>,
        utf8_residuals: Option<HashMap<u64, Vec<u8>>>,
    ) -> PyResult<usize> {
        let li = literal_search::LiteralIndex::new_bloom_only(
            &self.bs,
            vocab_bytes,
            utf8_residuals.unwrap_or_default(),
        );
        let active_n = li.active_vocab_size();
        self.literal_index = Some(li);
        Ok(active_n)
    }

    fn has_search_index(&self) -> bool {
        self.bs.has_search_index()
    }

    fn has_exact_unigrams(&self) -> bool {
        self.bs.has_exact_unigrams()
    }

    fn has_exact_bigrams(&self) -> bool {
        self.bs.has_exact_bigrams()
    }

    fn has_exact_trigrams(&self) -> bool {
        self.bs.has_exact_trigrams()
    }

    fn active_literal_vocab_size(&self) -> usize {
        self.literal_index
            .as_ref()
            .map(|li| li.active_vocab_size())
            .unwrap_or(0)
    }

    #[pyo3(signature = (max_blocks=32))]
    fn calibrate_literal_cost_params(&self, max_blocks: usize) -> PyResult<String> {
        let step = (self.bs.blocks.len() / max_blocks.max(1)).max(1);
        let mut payloads: Vec<&[u8]> = Vec::new();
        let mut i = 0usize;
        while i < self.bs.blocks.len() && payloads.len() < max_blocks {
            payloads.push(&self.bs.blocks[i].payload);
            i += step;
        }
        let params =
            literal_search::LiteralCostParams::calibrate_from_zstd_probe(&payloads, 262144);
        serde_json::to_string(&params)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    #[pyo3(signature = (max_blocks=64))]
    fn calibrate_literal_cost_params_e2e(&self, max_blocks: usize) -> PyResult<String> {
        let li = self.literal_index.as_ref().ok_or_else(|| {
            pyo3::exceptions::PyRuntimeError::new_err(
                "literal vocab not attached; call attach_literal_vocab() first",
            )
        })?;
        let params = li.calibrate_end_to_end_cost_params(&self.bs, max_blocks);
        serde_json::to_string(&params)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    fn build_multi_gran_byte_filter(&mut self, config_json: String) -> PyResult<String> {
        let cfg: byte_filter::MultiGranByteFilterConfig = serde_json::from_str(&config_json)
            .map_err(|e| {
                pyo3::exceptions::PyValueError::new_err(format!(
                    "invalid MultiGranByteFilterConfig JSON: {e}"
                ))
            })?;
        let li = self.literal_index.as_mut().ok_or_else(|| {
            pyo3::exceptions::PyRuntimeError::new_err(
                "literal vocab not attached; call attach_literal_vocab() first",
            )
        })?;
        let stats = li
            .build_multi_gran_byte_filter(&self.bs, cfg)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        serde_json::to_string(&stats)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    fn serialize_multi_gran_byte_filter(&self, py: Python<'_>) -> PyResult<Option<Py<PyBytes>>> {
        let li = self.literal_index.as_ref().ok_or_else(|| {
            pyo3::exceptions::PyRuntimeError::new_err(
                "literal vocab not attached; call attach_literal_vocab() first",
            )
        })?;
        let opt = li
            .serialize_multi_gran_byte_filter()
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        Ok(opt.map(|b| PyBytes::new(py, &b).unbind()))
    }

    fn load_multi_gran_byte_filter(&mut self, data: Vec<u8>) -> PyResult<String> {
        let li = self.literal_index.as_mut().ok_or_else(|| {
            pyo3::exceptions::PyRuntimeError::new_err(
                "literal vocab not attached; call attach_literal_vocab() first",
            )
        })?;
        let stats = li
            .load_multi_gran_byte_filter(&data)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        serde_json::to_string(&stats)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    fn clear_multi_gran_byte_filter(&mut self) -> PyResult<()> {
        if let Some(ref mut li) = self.literal_index {
            li.clear_multi_gran_byte_filter();
        }
        Ok(())
    }

    fn multi_gran_byte_filter_stats(&self) -> PyResult<Option<String>> {
        let li = self.literal_index.as_ref().ok_or_else(|| {
            pyo3::exceptions::PyRuntimeError::new_err(
                "literal vocab not attached; call attach_literal_vocab() first",
            )
        })?;
        match li.multi_gran_byte_filter_stats() {
            Some(st) => Ok(Some(
                serde_json::to_string(&st)
                    .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    #[pyo3(signature = (cue_bytes, token_budget, agent_scope=None, allowed_sids=None, fallback_ratio=0.25, cost_params_json=None))]
    fn search_literal_adaptive_budgeted(
        &self,
        py: Python<'_>,
        cue_bytes: Vec<u8>,
        token_budget: usize,
        agent_scope: Option<String>,
        allowed_sids: Option<Vec<u64>>,
        fallback_ratio: f64,
        cost_params_json: Option<String>,
    ) -> PyResult<(Vec<u64>, Vec<Py<PyBytes>>, String)> {
        let li = self.literal_index.as_ref().ok_or_else(|| {
            pyo3::exceptions::PyRuntimeError::new_err(
                "literal vocab not attached; call attach_literal_vocab() first",
            )
        })?;
        let params: literal_search::LiteralCostParams = match cost_params_json {
            Some(j) => serde_json::from_str(&j).map_err(|e| {
                pyo3::exceptions::PyValueError::new_err(format!("invalid LiteralCostParams JSON: {e}"))
            })?,
            None => literal_search::LiteralCostParams::default(),
        };
        let (ids, texts, stats) = li
            .search_literal_adaptive_budgeted(
                &self.bs,
                &cue_bytes,
                token_budget,
                agent_scope.as_deref(),
                allowed_sids.as_deref(),
                fallback_ratio,
                params,
            )
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let py_texts: Vec<Py<PyBytes>> = texts
            .into_iter()
            .map(|b| PyBytes::new(py, &b).unbind())
            .collect();
        let stats_json = serde_json::to_string(&stats)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Ok((ids, py_texts, stats_json))
    }
}

#[pyclass(name = "IndependentUtf8ZstdBloomStore")]
struct PyIndependentUtf8ZstdBloomStore {
    inner: p0_baselines::IndependentUtf8ZstdBloomStore,
}

#[pymethods]
impl PyIndependentUtf8ZstdBloomStore {
    #[new]
    #[pyo3(signature = (segments_utf8, token_lens, block_size=64, max_block_tokens=4096, zstd_level=3, bloom_bits_per_block=8192, bloom_num_hashes=2, mgbf_config_json=None))]
    fn new(
        segments_utf8: Vec<Vec<u8>>,
        token_lens: Vec<u32>,
        block_size: usize,
        max_block_tokens: usize,
        zstd_level: i32,
        bloom_bits_per_block: usize,
        bloom_num_hashes: u8,
        mgbf_config_json: Option<String>,
    ) -> PyResult<Self> {
        let mgbf_cfg = match mgbf_config_json {
            Some(j) => Some(serde_json::from_str(&j).map_err(|e| {
                pyo3::exceptions::PyValueError::new_err(format!("invalid mgbf config JSON: {e}"))
            })?),
            None => None,
        };
        let inner = p0_baselines::IndependentUtf8ZstdBloomStore::build(
            &segments_utf8,
            token_lens,
            block_size,
            max_block_tokens,
            zstd_level,
            bloom_bits_per_block,
            bloom_num_hashes,
            mgbf_cfg,
        )
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        Ok(Self { inner })
    }

    fn num_blocks(&self) -> usize {
        self.inner.num_blocks()
    }

    fn payload_compressed_bytes(&self) -> usize {
        self.inner.payload_compressed_bytes()
    }

    fn catalog_bytes(&self) -> usize {
        self.inner.catalog_bytes()
    }

    fn filter_raw_bytes(&self) -> usize {
        self.inner.filter_raw_bytes()
    }

    #[pyo3(signature = (cue_bytes, token_budget, allowed_sids=None))]
    fn search_literal_budgeted(
        &self,
        py: Python<'_>,
        cue_bytes: Vec<u8>,
        token_budget: usize,
        allowed_sids: Option<Vec<u64>>,
    ) -> PyResult<(Vec<u64>, Vec<Py<PyBytes>>, String)> {
        let (ids, texts, stats) = self
            .inner
            .search_literal_budgeted(&cue_bytes, token_budget, allowed_sids.as_deref())
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let py_texts: Vec<Py<PyBytes>> = texts
            .into_iter()
            .map(|b| PyBytes::new(py, &b).unbind())
            .collect();
        let s = serde_json::to_string(&stats)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Ok((ids, py_texts, s))
    }
}

// ============================================================================
// P0 Milestone 1 PyO3 Baselines & Precomputed Budget Classes
// ============================================================================

#[pyfunction]
#[pyo3(signature = (ids, texts, with_seg_header=true, separator="

"))]
fn assemble_packet_bytes_py(
    py: Python<'_>,
    ids: Vec<u64>,
    texts: Vec<Vec<u8>>,
    with_seg_header: bool,
    separator: &str,
) -> Py<PyBytes> {
    let bytes = p0_baselines::assemble_packet_bytes(&ids, &texts, with_seg_header, separator);
    PyBytes::new(py, &bytes).unbind()
}

#[pyfunction]
fn sha256_hex_py(data: Vec<u8>) -> String {
    p0_baselines::sha256_hex(&data)
}

#[pyclass(name = "RustContiguousPlaintextStore")]
struct PyRustContiguousPlaintextStore {
    inner: p0_baselines::RustContiguousPlaintextStore,
}

#[pymethods]
impl PyRustContiguousPlaintextStore {
    #[new]
    #[pyo3(signature = (segments_utf8, token_lens, segment_tokens=None, agent_ids=None))]
    fn new(
        segments_utf8: Vec<Vec<u8>>,
        token_lens: Vec<u32>,
        segment_tokens: Option<Vec<Vec<u32>>>,
        agent_ids: Option<Vec<String>>,
    ) -> PyResult<Self> {
        let inner = p0_baselines::RustContiguousPlaintextStore::new_with_lens(
            segments_utf8,
            segment_tokens,
            token_lens,
            agent_ids,
        )
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        Ok(Self { inner })
    }

    fn __len__(&self) -> usize {
        self.inner.len()
    }

    fn data_bytes(&self) -> usize {
        self.inner.data_bytes()
    }

    fn total_memory_bytes(&self) -> usize {
        self.inner.total_memory_bytes()
    }

    fn agent_segment_ids(&self, agent_id: String) -> Vec<u64> {
        self.inner.agent_segment_ids(&agent_id)
    }

    #[pyo3(signature = (cue_bytes, token_budget, allowed_sids=None))]
    fn search_literal_budgeted(
        &self,
        py: Python<'_>,
        cue_bytes: Vec<u8>,
        token_budget: usize,
        allowed_sids: Option<Vec<u64>>,
    ) -> PyResult<(Vec<u64>, Vec<Py<PyBytes>>, String)> {
        let (ids, texts, stats) = self.inner.search_literal_budgeted(
            &cue_bytes,
            token_budget,
            allowed_sids.as_deref(),
        );
        let py_texts: Vec<Py<PyBytes>> = texts
            .into_iter()
            .map(|b| PyBytes::new(py, &b).unbind())
            .collect();
        let stats_json = serde_json::to_string(&stats)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Ok((ids, py_texts, stats_json))
    }

    #[pyo3(signature = (query_token_ids, token_budget, allowed_sids=None))]
    fn search_tokens_budgeted(
        &self,
        query_token_ids: Vec<u32>,
        token_budget: usize,
        allowed_sids: Option<Vec<u64>>,
    ) -> PyResult<(Vec<u64>, Vec<Vec<u32>>, String)> {
        let (ids, toks, stats) = self.inner.search_tokens_budgeted(
            &query_token_ids,
            token_budget,
            allowed_sids.as_deref(),
        );
        let stats_json = serde_json::to_string(&stats)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Ok((ids, toks, stats_json))
    }
}

#[pyclass(name = "RustSegmentedPlaintextStore")]
struct PyRustSegmentedPlaintextStore {
    inner: p0_baselines::RustSegmentedPlaintextStore,
}

#[pymethods]
impl PyRustSegmentedPlaintextStore {
    #[new]
    #[pyo3(signature = (segments_utf8, token_lens, segment_tokens=None, agent_ids=None))]
    fn new(
        segments_utf8: Vec<Vec<u8>>,
        token_lens: Vec<u32>,
        segment_tokens: Option<Vec<Vec<u32>>>,
        agent_ids: Option<Vec<String>>,
    ) -> PyResult<Self> {
        let inner = p0_baselines::RustSegmentedPlaintextStore::new_with_lens(
            segments_utf8,
            segment_tokens,
            token_lens,
            agent_ids,
        )
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        Ok(Self { inner })
    }

    fn __len__(&self) -> usize {
        self.inner.len()
    }

    fn agent_segment_ids(&self, agent_id: String) -> Vec<u64> {
        self.inner.agent_segment_ids(&agent_id)
    }

    #[pyo3(signature = (cue_bytes, token_budget, allowed_sids=None))]
    fn search_literal_budgeted(
        &self,
        py: Python<'_>,
        cue_bytes: Vec<u8>,
        token_budget: usize,
        allowed_sids: Option<Vec<u64>>,
    ) -> PyResult<(Vec<u64>, Vec<Py<PyBytes>>, String)> {
        let (ids, texts, stats) = self.inner.search_literal_budgeted(
            &cue_bytes,
            token_budget,
            allowed_sids.as_deref(),
        );
        let py_texts: Vec<Py<PyBytes>> = texts
            .into_iter()
            .map(|b| PyBytes::new(py, &b).unbind())
            .collect();
        let stats_json = serde_json::to_string(&stats)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Ok((ids, py_texts, stats_json))
    }

    #[pyo3(signature = (query_token_ids, token_budget, allowed_sids=None))]
    fn search_tokens_budgeted(
        &self,
        query_token_ids: Vec<u32>,
        token_budget: usize,
        allowed_sids: Option<Vec<u64>>,
    ) -> PyResult<(Vec<u64>, Vec<Vec<u32>>, String)> {
        let (ids, toks, stats) = self.inner.search_tokens_budgeted(
            &query_token_ids,
            token_budget,
            allowed_sids.as_deref(),
        );
        let stats_json = serde_json::to_string(&stats)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Ok((ids, toks, stats_json))
    }
}

#[pyclass(name = "RustPlaintextBudgetCatalog")]
struct PyRustPlaintextBudgetCatalog {
    inner: p0_baselines::RustPlaintextBudgetCatalog,
}

#[pymethods]
impl PyRustPlaintextBudgetCatalog {
    #[new]
    fn new(segments_utf8: Vec<Vec<u8>>, token_lens: Vec<u32>) -> PyResult<Self> {
        let inner = p0_baselines::RustPlaintextBudgetCatalog::new(segments_utf8, token_lens)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        Ok(Self { inner })
    }

    fn data_bytes(&self) -> usize {
        self.inner.data_bytes()
    }

    fn catalog_bytes(&self) -> usize {
        self.inner.catalog_bytes()
    }

    #[pyo3(signature = (segment_ids, token_budget, mode="atomic"))]
    fn deliver_budgeted(
        &self,
        py: Python<'_>,
        segment_ids: Vec<u64>,
        token_budget: usize,
        mode: &str,
    ) -> PyResult<(Vec<u64>, Vec<Py<PyBytes>>, String)> {
        let bmode = planner::NativeBudgetMode::from_str(mode)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let (ids, texts, stats) = self
            .inner
            .deliver_budgeted(&segment_ids, token_budget, bmode)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let py_texts: Vec<Py<PyBytes>> = texts
            .into_iter()
            .map(|b| PyBytes::new(py, &b).unbind())
            .collect();
        let s = serde_json::to_string(&stats)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Ok((ids, py_texts, s))
    }

    #[pyo3(signature = (segment_ids, token_budget, mode="atomic", with_seg_header=true, separator="

"))]
    fn deliver_packet_budgeted(
        &self,
        py: Python<'_>,
        segment_ids: Vec<u64>,
        token_budget: usize,
        mode: &str,
        with_seg_header: bool,
        separator: &str,
    ) -> PyResult<(Vec<u64>, Py<PyBytes>, String)> {
        let bmode = planner::NativeBudgetMode::from_str(mode)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let (ids, pkt, stats) = self
            .inner
            .deliver_packet_budgeted(&segment_ids, token_budget, bmode, with_seg_header, separator)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let s = serde_json::to_string(&stats)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Ok((ids, PyBytes::new(py, &pkt).unbind(), s))
    }
}

#[pyclass(name = "RustChunkedZstdBudgetStore")]
struct PyRustChunkedZstdBudgetStore {
    inner: p0_baselines::RustChunkedZstdBudgetStore,
}

#[pymethods]
impl PyRustChunkedZstdBudgetStore {
    #[new]
    #[pyo3(signature = (segments_utf8, token_lens, block_size=64, max_block_tokens=4096, zstd_level=3))]
    fn new(
        segments_utf8: Vec<Vec<u8>>,
        token_lens: Vec<u32>,
        block_size: usize,
        max_block_tokens: usize,
        zstd_level: i32,
    ) -> PyResult<Self> {
        let inner = p0_baselines::RustChunkedZstdBudgetStore::build(
            segments_utf8,
            token_lens,
            block_size,
            max_block_tokens,
            zstd_level,
        )
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        Ok(Self { inner })
    }

    fn num_blocks(&self) -> usize {
        self.inner.num_blocks()
    }

    fn total_compressed_bytes(&self) -> usize {
        self.inner.total_compressed_bytes()
    }

    fn catalog_bytes(&self) -> usize {
        self.inner.catalog_bytes()
    }

    #[pyo3(signature = (segment_ids, token_budget, mode="atomic"))]
    fn deliver_budgeted(
        &self,
        py: Python<'_>,
        segment_ids: Vec<u64>,
        token_budget: usize,
        mode: &str,
    ) -> PyResult<(Vec<u64>, Vec<Py<PyBytes>>, String)> {
        let bmode = planner::NativeBudgetMode::from_str(mode)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let (ids, texts, stats) = self
            .inner
            .deliver_budgeted(&segment_ids, token_budget, bmode)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let py_texts: Vec<Py<PyBytes>> = texts
            .into_iter()
            .map(|b| PyBytes::new(py, &b).unbind())
            .collect();
        let s = serde_json::to_string(&stats)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Ok((ids, py_texts, s))
    }

    #[pyo3(signature = (segment_ids, token_budget, mode="atomic", with_seg_header=true, separator="

"))]
    fn deliver_packet_budgeted(
        &self,
        py: Python<'_>,
        segment_ids: Vec<u64>,
        token_budget: usize,
        mode: &str,
        with_seg_header: bool,
        separator: &str,
    ) -> PyResult<(Vec<u64>, Py<PyBytes>, String)> {
        let bmode = planner::NativeBudgetMode::from_str(mode)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let (ids, pkt, stats) = self
            .inner
            .deliver_packet_budgeted(&segment_ids, token_budget, bmode, with_seg_header, separator)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let s = serde_json::to_string(&stats)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Ok((ids, PyBytes::new(py, &pkt).unbind(), s))
    }
}

#[pyclass(name = "PureBloomZstdArchive")]
struct PyPureBloomZstdArchive {
    inner: p0_baselines::PureBloomZstdArchive,
}

#[pymethods]
impl PyPureBloomZstdArchive {
    #[new]
    #[pyo3(signature = (archive_bytes, vocab_bytes, utf8_residuals=None, bloom_filter_bytes=None))]
    fn new(
        archive_bytes: Vec<u8>,
        vocab_bytes: Vec<(u32, Vec<u8>)>,
        utf8_residuals: Option<HashMap<u64, Vec<u8>>>,
        bloom_filter_bytes: Option<Vec<u8>>,
    ) -> PyResult<Self> {
        let inner = p0_baselines::PureBloomZstdArchive::from_bytes(
            &archive_bytes,
            vocab_bytes,
            utf8_residuals.unwrap_or_default(),
            bloom_filter_bytes.as_deref(),
        )
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        Ok(Self { inner })
    }

    fn active_vocab_size(&self) -> usize {
        self.inner.li.active_vocab_size()
    }

    fn block_trigram_filter_bytes(&self) -> usize {
        self.inner.li.block_trigram_filter_bytes()
    }

    fn inspect(&self) -> String {
        archive_inspection_json(&self.inner.bs)
    }

    #[pyo3(signature = (cue_bytes, token_budget, agent_scope=None, allowed_sids=None))]
    fn search_literal_budgeted(
        &self,
        py: Python<'_>,
        cue_bytes: Vec<u8>,
        token_budget: usize,
        agent_scope: Option<String>,
        allowed_sids: Option<Vec<u64>>,
    ) -> PyResult<(Vec<u64>, Vec<Py<PyBytes>>, String)> {
        let (ids, texts, stats) = self
            .inner
            .search_literal_budgeted(
                &cue_bytes,
                token_budget,
                agent_scope.as_deref(),
                allowed_sids.as_deref(),
            )
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let py_texts: Vec<Py<PyBytes>> = texts
            .into_iter()
            .map(|b| PyBytes::new(py, &b).unbind())
            .collect();
        let s = serde_json::to_string(&stats)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Ok((ids, py_texts, s))
    }

    #[pyo3(signature = (query_token_ids, token_budget, allowed_sids=None))]
    fn search_tokens_budgeted(
        &self,
        query_token_ids: Vec<u32>,
        token_budget: usize,
        allowed_sids: Option<Vec<u64>>,
    ) -> PyResult<(Vec<u64>, Vec<Vec<u32>>, String)> {
        let (ids, toks, stats) = self
            .inner
            .search_tokens_budgeted(&query_token_ids, token_budget, allowed_sids.as_deref())
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
        let profile = serde_json::json!({
            "candidate_segments": stats.candidate_segments,
            "skipped_by_length": stats.skipped_by_length,
            "verified_segments": stats.verified_segments,
            "decoded_blocks": stats.decoded_blocks,
            "compressed_bytes_decoded": stats.compressed_bytes_decoded,
            "delivered_tokens": stats.delivered_tokens,
            "ids_checked": stats.ids_checked,
            "blocks_checked": stats.blocks_checked,
            "blocks_skipped": stats.blocks_skipped,
            "early_stopped": stats.early_stopped,
            "select_us": stats.select_us,
            "decode_us": stats.decode_us,
        });
        Ok((ids, toks, profile.to_string()))
    }
}

