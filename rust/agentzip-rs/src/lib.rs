pub mod bm25;
pub mod byte_archive;
pub mod byte_filter;
pub mod byte_fm;
pub mod checksum;
pub mod decode;
pub mod encode;
pub mod format;
pub mod literal_search;
pub mod p0_baselines;
pub mod planner;
pub mod sanitize;
pub mod segment;


#[cfg(feature = "python")]
include!("py_bindings.rs");

#[allow(dead_code)]
fn archive_inspection_json(bs: &format::Bitstream) -> String {
    let search_index = &bs.header.search_index;
    let legacy_token_postings_total: usize =
        search_index.by_token.values().map(|ids| ids.len()).sum();
    let legacy_bigram_postings_total: usize =
        search_index.by_bigram.values().map(|ids| ids.len()).sum();
    let mut exact_token_postings_total: usize = search_index
        .exact_by_token
        .values()
        .map(|ids| ids.len())
        .sum();
    let mut exact_bigram_postings_total: usize = search_index
        .exact_by_bigram
        .values()
        .map(|ids| ids.len())
        .sum();
    let mut exact_trigram_postings_total: usize = search_index
        .exact_by_trigram
        .values()
        .map(|ids| ids.len())
        .sum();
    let mut exact_keys = [search_index.exact_by_token.len(),search_index.exact_by_bigram.len(),search_index.exact_by_trigram.len()];
    if let Some(resident) = search_index.resident_exact.as_ref() {
        exact_keys = resident.tier_keys;
        exact_token_postings_total = resident.tier_postings[0];
        exact_bigram_postings_total = resident.tier_postings[1];
        exact_trigram_postings_total = resident.tier_postings[2];
    }
    let exact_token_posting_serialized_bytes = exact_token_posting_bytes(search_index);
    let exact_bigram_posting_serialized_bytes = exact_bigram_posting_bytes(search_index);
    let exact_trigram_posting_serialized_bytes = exact_trigram_posting_bytes(search_index);
    let archive_bytes = bs.compressed_bytes();
    let raw = bs.raw_data();
    let header_region_bytes = if raw.len() >= 22 {
        u32::from_le_bytes([raw[18], raw[19], raw[20], raw[21]]) as u64
    } else {
        0
    };
    let payload_region_bytes = if bs.header.archive_mode == format::ArchiveMode::Searchable as u8 {
        bs.header
            .directory_offset
            .saturating_sub(header_region_bytes as usize) as u64
    } else {
        0
    };
    let payload_bytes_from_blocks: u64 = bs
        .blocks
        .iter()
        .map(|block| block.payload.len() as u64)
        .sum();
    let block_directory_region_bytes = if bs.header.archive_mode
        == format::ArchiveMode::Searchable as u8
        && bs.header.index_offset >= bs.header.directory_offset
    {
        bs.header
            .index_offset
            .saturating_sub(bs.header.directory_offset) as u64
    } else {
        0
    };
    let search_index_region_bytes = if bs.header.archive_mode
        == format::ArchiveMode::Searchable as u8
        && (bs.header.feature_flags & format::FEATURE_NO_SEARCH_INDEX) == 0
        && bs.header.index_offset < bs.footer.segment_directory_offset as usize
    {
        (bs.footer.segment_directory_offset as usize).saturating_sub(bs.header.index_offset) as u64
    } else {
        0
    };
    let segment_directory_region_bytes = (bs.footer.metadata_index_offset as usize)
        .saturating_sub(bs.footer.segment_directory_offset as usize)
        as u64;
    let metadata_region_bytes = (bs.footer.footer_offset as usize)
        .saturating_sub(bs.footer.metadata_index_offset as usize)
        as u64;
    let footer_region_bytes = archive_bytes.saturating_sub(bs.footer.footer_offset);
    let accounted_archive_bytes = header_region_bytes
        + payload_region_bytes
        + block_directory_region_bytes
        + search_index_region_bytes
        + segment_directory_region_bytes
        + metadata_region_bytes
        + footer_region_bytes;
    let s = serde_json::json!({
        "mode": bs.header.archive_mode,
        "feature_flags": bs.header.feature_flags,
        "exact_tier_enabled": (bs.header.feature_flags & format::FEATURE_EXACT_TIER) != 0,
        "has_search_index": bs.has_search_index(),
        "has_exact_unigrams": bs.has_exact_unigrams(),
        "has_exact_bigrams": bs.has_exact_bigrams(),
        "has_exact_trigrams": bs.has_exact_trigrams(),
        "tokenizer_hash": bs.header.tokenizer_hash,
        "segment_count": bs.header.segment_count,
        "token_count": bs.header.token_count,
        "block_count": bs.header.block_count,
        "blocks_parsed": bs.blocks.len(),
        "compressed_bytes": archive_bytes,
        "archive_bytes": archive_bytes,
        "header_region_bytes": header_region_bytes,
        "payload_region_bytes": payload_region_bytes,
        "payload_bytes_from_blocks": payload_bytes_from_blocks,
        "block_directory_region_bytes": block_directory_region_bytes,
        "search_index_region_bytes": search_index_region_bytes,
        "segment_directory_region_bytes": segment_directory_region_bytes,
        "metadata_region_bytes": metadata_region_bytes,
        "footer_region_bytes": footer_region_bytes,
        "accounted_archive_bytes": accounted_archive_bytes,
        "archive_accounting_residual_bytes": archive_bytes as i128 - accounted_archive_bytes as i128,
        "ngram_compression_note": "token, bigram, and trigram postings share search_index_region_bytes; per-tier compressed sizes are not additive",
        "legacy_token_entry_count": search_index.by_token.len(),
        "legacy_bigram_entry_count": search_index.by_bigram.len(),
        "legacy_token_postings_total": legacy_token_postings_total,
        "legacy_bigram_postings_total": legacy_bigram_postings_total,
        "exact_token_entry_count": exact_keys[0],
        "exact_bigram_entry_count": exact_keys[1],
        "exact_trigram_entry_count": exact_keys[2],
        "exact_token_postings_total": exact_token_postings_total,
        "exact_bigram_postings_total": exact_bigram_postings_total,
        "exact_trigram_postings_total": exact_trigram_postings_total,
        "exact_token_posting_serialized_bytes": exact_token_posting_serialized_bytes,
        "exact_bigram_posting_serialized_bytes": exact_bigram_posting_serialized_bytes,
        "exact_trigram_posting_serialized_bytes": exact_trigram_posting_serialized_bytes,
        "exact_ngram_posting_serialized_bytes": exact_token_posting_serialized_bytes
            + exact_bigram_posting_serialized_bytes
            + exact_trigram_posting_serialized_bytes,
        "ngram_serialized_size_note": "uncompressed delta-varint serialization sizes; these components share one compressed search-index region",
        "checksum_valid": checksum::verify_global(&bs),
    });
    serde_json::to_string(&s).unwrap()
}

fn varint_size(mut value: u64) -> u64 {
    let mut bytes = 1;
    while value >= 0x80 {
        value >>= 7;
        bytes += 1;
    }
    bytes
}

fn posting_list_serialized_bytes(ids: &[u64]) -> u64 {
    let mut bytes = varint_size(ids.len() as u64);
    let mut previous = 0u64;
    for id in ids {
        bytes += varint_size(id.wrapping_sub(previous));
        previous = *id;
    }
    bytes
}

fn exact_token_posting_bytes(index: &format::SearchIndex) -> u64 {
    if let Some(r) = index.resident_exact.as_ref() { return r.tier_serialized_bytes[0]; }
    // A u32 key count precedes every exact n-gram tier in encode_search_index.
    4 + index
        .exact_by_token
        .iter()
        .map(|(token, ids)| varint_size(*token as u64) + posting_list_serialized_bytes(ids))
        .sum::<u64>()
}

fn exact_bigram_posting_bytes(index: &format::SearchIndex) -> u64 {
    if let Some(r) = index.resident_exact.as_ref() { return r.tier_serialized_bytes[1]; }
    4 + index
        .exact_by_bigram
        .iter()
        .map(|((left, right), ids)| {
            varint_size(*left as u64)
                + varint_size(*right as u64)
                + posting_list_serialized_bytes(ids)
        })
        .sum::<u64>()
}

fn exact_trigram_posting_bytes(index: &format::SearchIndex) -> u64 {
    if let Some(r) = index.resident_exact.as_ref() { return r.tier_serialized_bytes[2]; }
    4 + index
        .exact_by_trigram
        .iter()
        .map(|((first, second, third), ids)| {
            varint_size(*first as u64)
                + varint_size(*second as u64)
                + varint_size(*third as u64)
                + posting_list_serialized_bytes(ids)
        })
        .sum::<u64>()
}


// ============================================================================
#[cfg(test)]
mod resident_integration_tests;
pub mod resident_postings;
#[cfg(test)]
mod v2_tests;

// Phase 2: Cached Archive reader (avoids per-query Bitstream::from_bytes)
// ============================================================================


#[cfg(test)]
mod tests {
    use crate::archive_inspection_json;
    use crate::decode;
    use crate::encode::{self, CodecConfig};
    use crate::format;
    use crate::segment::Segment;

    #[test]
    fn roundtrip_single() {
        let segs = vec![Segment {
            segment_id: 0,
            role: "system".into(),
            agent_id: "sys".into(),
            segment_type: "system".into(),
            tool_name: None,
            tokenizer_hash: "hash1".into(),
            token_ids: vec![1, 2, 3],
            timestamp: 1,
            dependency: vec![],
        }];
        let bits = encode::encode(&segs, &CodecConfig::default()).expect("encode");
        let bs = format::Bitstream::from_bytes(&bits).expect("parse");
        assert_eq!(
            bs.blocks.len(),
            1,
            "expected 1 block, got {}",
            bs.blocks.len()
        );
        let decoded = decode::decode(&bs).expect("decode");
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].token_ids, vec![1, 2, 3]);
    }

    #[test]
    fn inspection_accounts_for_every_searchable_archive_byte() {
        let segs = vec![Segment {
            segment_id: 0,
            role: "assistant".into(),
            agent_id: "agent".into(),
            segment_type: "assistant".into(),
            tool_name: None,
            tokenizer_hash: "hash1".into(),
            token_ids: vec![7, 8, 9, 10],
            timestamp: 1,
            dependency: vec![],
        }];
        let cfg = CodecConfig {
            enable_exact_tier: true,
            retain_legacy_search_index: false,
            ..CodecConfig::default()
        };
        let bits = encode::encode_searchable(&segs, &cfg, ("tok", "hash1", 4096))
            .expect("encode searchable archive");
        let bs = format::Bitstream::from_bytes(&bits).expect("parse searchable archive");
        let inspection: serde_json::Value =
            serde_json::from_str(&archive_inspection_json(&bs)).expect("parse inspection JSON");

        assert_eq!(inspection["archive_bytes"], bits.len() as u64);
        assert_eq!(inspection["accounted_archive_bytes"], bits.len() as u64);
        assert_eq!(inspection["archive_accounting_residual_bytes"], 0);
        assert!(
            inspection["payload_bytes_from_blocks"]
                .as_u64()
                .unwrap_or(0)
                > 0
        );
        assert!(
            inspection["exact_token_posting_serialized_bytes"]
                .as_u64()
                .unwrap_or(0)
                > 4
        );
    }

    #[test]
    fn codec_config_parses_witness_max_df_ratio_from_json() {
        let cfg: CodecConfig = serde_json::from_str(
            r#"{
                "block_size": 256,
                "search_bigram_max_df": 3,
                "witness_max_df_ratio": 0.25
            }"#,
        )
        .expect("parse codec config json");

        assert_eq!(cfg.block_size, 256);
        assert_eq!(cfg.search_bigram_max_df, 3);
        assert!((cfg.witness_max_df_ratio - 0.25).abs() < 1e-9);
    }

    #[test]
    fn selective_witness_pruning_drops_dense_features_without_leaving_empty_keys() {
        let segs: Vec<Segment> = (0..4)
            .map(|i| Segment {
                segment_id: i,
                role: "assistant".into(),
                agent_id: "agent".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![42, 100 + i as u32],
                timestamp: i as u64,
                dependency: vec![],
            })
            .collect();

        let keep_cfg = CodecConfig {
            block_size: 4,
            search_bigram_max_df: 0,
            selective_witness_tokens: vec![42],
            selective_witness_bigrams: vec![],
            witness_max_df_ratio: 2.0,
            ..Default::default()
        };
        let prune_cfg = CodecConfig {
            block_size: 4,
            search_bigram_max_df: 0,
            selective_witness_tokens: vec![42],
            selective_witness_bigrams: vec![],
            witness_max_df_ratio: 0.0,
            ..Default::default()
        };

        let keep_bits = encode::encode_searchable(&segs, &keep_cfg, ("tok", "hash1", 4096))
            .expect("encode keep searchable");
        let prune_bits = encode::encode_searchable(&segs, &prune_cfg, ("tok", "hash1", 4096))
            .expect("encode prune searchable");

        let keep_bs = format::Bitstream::from_bytes(&keep_bits).expect("parse keep bitstream");
        let prune_bs = format::Bitstream::from_bytes(&prune_bits).expect("parse prune bitstream");

        assert!(
            keep_bs
                .header
                .search_index
                .witness_by_token
                .contains_key(&42),
            "dense token should remain when ratio is above coverage",
        );
        assert!(
            !prune_bs
                .header
                .search_index
                .witness_by_token
                .contains_key(&42),
            "dense token should disappear entirely when ratio prunes all postings",
        );
    }

    #[test]
    fn indexed_archive_compresses_side_tables_and_keeps_search_working() {
        let segs: Vec<Segment> = (0..64)
            .map(|i| Segment {
                segment_id: i,
                role: if i % 2 == 0 {
                    "system".into()
                } else {
                    "user".into()
                },
                agent_id: format!("agent_{}", i % 4),
                segment_type: if i % 3 == 0 {
                    "tool_result".into()
                } else {
                    "assistant".into()
                },
                tool_name: if i % 3 == 0 {
                    Some("python_exec".into())
                } else {
                    None
                },
                tokenizer_hash: "hash1".into(),
                token_ids: vec![1, 2, 3, 4, 5, i as u32],
                timestamp: i * 10,
                dependency: if i > 0 { vec![i - 1] } else { vec![] },
            })
            .collect();

        let bits = encode::encode_indexed(&segs, &CodecConfig::default(), ("tok", "hash1", 1000))
            .expect("encode indexed");
        let bs = format::Bitstream::from_bytes(&bits).expect("parse");

        assert_ne!(
            bs.header.feature_flags & 0x1,
            0,
            "side-table compression flag should be set"
        );

        let decoded = decode::decode(&bs).expect("decode");
        assert_eq!(decoded.len(), segs.len());

        let tool_results = decode::search_metadata(&bs.header.metadata_index, "by_type", 4);
        assert_eq!(
            tool_results.len(),
            segs.iter()
                .filter(|s| s.segment_type == "tool_result")
                .count()
        );
        let python_exec_results = decode::search_metadata(&bs.header.metadata_index, "by_tool", 1);
        assert_eq!(
            python_exec_results.len(),
            segs.iter()
                .filter(|s| s.tool_name.as_deref() == Some("python_exec"))
                .count()
        );
        assert!(
            python_exec_results.windows(2).all(|w| w[0] <= w[1]),
            "tool postings should be sorted"
        );
    }

    #[test]
    fn indexed_payload_stays_close_to_tokens_only_block_zstd() {
        let segs: Vec<Segment> = (0..1024)
            .map(|i| Segment {
                segment_id: i,
                role: ["system", "user", "assistant", "tool"][(i % 4) as usize].into(),
                agent_id: format!("agent_{}", i % 64),
                segment_type: if i % 5 == 0 {
                    "tool_result".into()
                } else {
                    "assistant".into()
                },
                tool_name: if i % 5 == 0 {
                    Some(format!("tool_{}", i % 32))
                } else {
                    None
                },
                tokenizer_hash: "hash1".into(),
                token_ids: (0..48)
                    .map(|j| ((i * 131 + j * 17) % 8192) as u32)
                    .collect(),
                timestamp: i * 100,
                dependency: if i > 3 {
                    vec![i - 1, i - 2, i - 4]
                } else {
                    vec![]
                },
            })
            .collect();

        let bits = encode::encode_indexed(&segs, &CodecConfig::default(), ("tok", "hash1", 4096))
            .expect("encode indexed");

        let dir_off =
            u64::from_le_bytes(bits[38..46].try_into().expect("dir offset bytes")) as usize;
        let seg_dir_off = u64::from_le_bytes(
            bits[bits.len() - 32..bits.len() - 24]
                .try_into()
                .expect("seg dir offset bytes"),
        ) as usize;
        let block_count = u32::from_le_bytes(
            bits[dir_off..dir_off + 4]
                .try_into()
                .expect("block count bytes"),
        ) as usize;

        let mut payload_bytes = 0usize;
        let mut pos = dir_off + 4;
        for _ in 0..block_count {
            payload_bytes += u32::from_le_bytes(
                bits[pos + 12..pos + 16]
                    .try_into()
                    .expect("payload size bytes"),
            ) as usize;
            pos += 34;
        }

        let mut raw_tokens = Vec::new();
        for seg in &segs {
            for &tid in &seg.token_ids {
                let mut v = tid as u64;
                while v >= 0x80 {
                    raw_tokens.push((v as u8 & 0x7F) | 0x80);
                    v >>= 7;
                }
                raw_tokens.push(v as u8);
            }
        }
        let token_only = zstd::bulk::compress(&raw_tokens, 3).expect("token-only zstd");

        assert!(
            payload_bytes <= ((token_only.len() as f64) * 1.05) as usize,
            "payload too far from token-only baseline: payload_bytes={} token_only={}",
            payload_bytes,
            token_only.len()
        );

        let seg_dir_section_bytes = seg_dir_off.saturating_sub(dir_off);
        assert!(seg_dir_section_bytes > 0);
    }

    #[test]
    fn indexed_segment_directory_stays_under_size_budget() {
        let segs: Vec<Segment> = (0..1024)
            .map(|i| Segment {
                segment_id: i,
                role: ["system", "user", "assistant", "tool"][(i % 4) as usize].into(),
                agent_id: format!("agent_{}", i % 64),
                segment_type: if i % 5 == 0 {
                    "tool_result".into()
                } else {
                    "assistant".into()
                },
                tool_name: if i % 5 == 0 {
                    Some(format!("tool_{}", i % 32))
                } else {
                    None
                },
                tokenizer_hash: "hash1".into(),
                token_ids: (0..48)
                    .map(|j| ((i * 131 + j * 17) % 8192) as u32)
                    .collect(),
                timestamp: i * 100,
                dependency: if i > 3 {
                    vec![i - 1, i - 2, i - 4]
                } else {
                    vec![]
                },
            })
            .collect();

        let bits = encode::encode_indexed(&segs, &CodecConfig::default(), ("tok", "hash1", 4096))
            .expect("encode indexed");
        let footer_offset = bits.len() - 32;
        let seg_dir_offset = u64::from_le_bytes(
            bits[footer_offset..footer_offset + 8]
                .try_into()
                .expect("seg_dir offset bytes"),
        ) as usize;
        let meta_idx_offset = u64::from_le_bytes(
            bits[footer_offset + 8..footer_offset + 16]
                .try_into()
                .expect("meta_idx offset bytes"),
        ) as usize;
        let seg_dir_section_bytes = meta_idx_offset.saturating_sub(seg_dir_offset);

        assert!(
            seg_dir_section_bytes < 2200,
            "segment directory section still too large: {} bytes",
            seg_dir_section_bytes
        );
    }

    #[test]
    fn indexed_segment_directory_dependency_column_stays_compact() {
        let segs: Vec<Segment> = (0..1024)
            .map(|i| Segment {
                segment_id: i,
                role: ["system", "user", "assistant", "tool"][(i % 4) as usize].into(),
                agent_id: format!("agent_{}", i % 64),
                segment_type: if i % 5 == 0 {
                    "tool_result".into()
                } else {
                    "assistant".into()
                },
                tool_name: if i % 5 == 0 {
                    Some(format!("tool_{}", i % 32))
                } else {
                    None
                },
                tokenizer_hash: "hash1".into(),
                token_ids: (0..48)
                    .map(|j| ((i * 131 + j * 17) % 8192) as u32)
                    .collect(),
                timestamp: i * 100,
                dependency: if i > 3 {
                    vec![i - 1, i - 2, i - 4]
                } else {
                    vec![]
                },
            })
            .collect();

        let bits = encode::encode_indexed(&segs, &CodecConfig::default(), ("tok", "hash1", 4096))
            .expect("encode indexed");
        let footer_offset = bits.len() - 32;
        let seg_dir_offset = u64::from_le_bytes(
            bits[footer_offset..footer_offset + 8]
                .try_into()
                .expect("seg_dir offset bytes"),
        ) as usize;
        let meta_idx_offset = u64::from_le_bytes(
            bits[footer_offset + 8..footer_offset + 16]
                .try_into()
                .expect("meta_idx offset bytes"),
        ) as usize;
        let seg_dir_section_bytes = meta_idx_offset.saturating_sub(seg_dir_offset);

        assert!(
            seg_dir_section_bytes < 1800,
            "dependency-aware segment directory still too large: {} bytes",
            seg_dir_section_bytes
        );
    }

    #[test]
    fn compact_mode_roundtrips_and_is_marked_compact() {
        let segs: Vec<Segment> = (0..32)
            .map(|i| Segment {
                segment_id: i,
                role: ["system", "user", "assistant", "tool"][(i % 4) as usize].into(),
                agent_id: format!("agent_{}", i % 4),
                segment_type: if i % 3 == 0 {
                    "tool_result".into()
                } else {
                    "assistant".into()
                },
                tool_name: if i % 3 == 0 {
                    Some(format!("tool_{}", i % 2))
                } else {
                    None
                },
                tokenizer_hash: "hash1".into(),
                token_ids: (0..24).map(|j| ((i * 17 + j) % 1024) as u32).collect(),
                timestamp: i * 10,
                dependency: if i > 1 { vec![i - 1] } else { vec![] },
            })
            .collect();

        let bits = encode::encode_compact(&segs, &CodecConfig::default(), ("tok", "hash1", 1024))
            .expect("encode compact");
        let bs = format::Bitstream::from_bytes(&bits).expect("parse compact");
        assert_eq!(bs.header.archive_mode, format::ArchiveMode::Compact as u8);

        let decoded = decode::decode(&bs).expect("decode compact");
        assert_eq!(decoded.len(), segs.len());
        for (orig, dec) in segs.iter().zip(decoded.iter()) {
            assert_eq!(orig.segment_id, dec.segment_id);
            assert_eq!(orig.role, dec.role);
            assert_eq!(orig.agent_id, dec.agent_id);
            assert_eq!(orig.segment_type, dec.segment_type);
            assert_eq!(orig.tool_name, dec.tool_name);
            assert_eq!(orig.token_ids, dec.token_ids);
            assert_eq!(orig.timestamp, dec.timestamp);
            assert_eq!(orig.dependency, dec.dependency);
        }
    }

    #[test]
    fn compact_mode_is_not_larger_than_indexed_on_same_input() {
        let segs: Vec<Segment> = (0..256)
            .map(|i| Segment {
                segment_id: i,
                role: ["system", "user", "assistant", "tool"][(i % 4) as usize].into(),
                agent_id: format!("agent_{}", i % 8),
                segment_type: if i % 5 == 0 {
                    "tool_result".into()
                } else {
                    "assistant".into()
                },
                tool_name: if i % 5 == 0 {
                    Some(format!("tool_{}", i % 4))
                } else {
                    None
                },
                tokenizer_hash: "hash1".into(),
                token_ids: (0..48)
                    .map(|j| ((i * 131 + j * 17) % 4096) as u32)
                    .collect(),
                timestamp: i * 100,
                dependency: if i > 3 {
                    vec![i - 1, i - 2, i - 4]
                } else {
                    vec![]
                },
            })
            .collect();

        let compact =
            encode::encode_compact(&segs, &CodecConfig::default(), ("tok", "hash1", 4096))
                .expect("encode compact");
        let indexed =
            encode::encode_indexed(&segs, &CodecConfig::default(), ("tok", "hash1", 4096))
                .expect("encode indexed");

        assert!(
            compact.len() <= indexed.len(),
            "compact archive should not exceed indexed on same input: compact={} indexed={}",
            compact.len(),
            indexed.len()
        );
    }

    #[test]
    fn searchable_mode_roundtrips_and_finds_exact_token_queries() {
        let segs = vec![
            Segment {
                segment_id: 0,
                role: "system".into(),
                agent_id: "planner".into(),
                segment_type: "system".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![10, 11, 12, 13],
                timestamp: 1,
                dependency: vec![],
            },
            Segment {
                segment_id: 1,
                role: "assistant".into(),
                agent_id: "planner".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![20, 21, 22, 23, 24],
                timestamp: 2,
                dependency: vec![0],
            },
            Segment {
                segment_id: 2,
                role: "tool".into(),
                agent_id: "executor".into(),
                segment_type: "tool_result".into(),
                tool_name: Some("python_exec".into()),
                tokenizer_hash: "hash1".into(),
                token_ids: vec![30, 31, 32, 33, 34, 35],
                timestamp: 3,
                dependency: vec![1],
            },
        ];

        let bits =
            encode::encode_searchable(&segs, &CodecConfig::default(), ("tok", "hash1", 4096))
                .expect("encode searchable");
        let bs = format::Bitstream::from_bytes(&bits).expect("parse searchable");
        assert_eq!(
            bs.header.archive_mode,
            format::ArchiveMode::Searchable as u8
        );

        let decoded = decode::decode(&bs).expect("decode searchable");
        assert_eq!(decoded.len(), segs.len());
        assert_eq!(decoded[1].token_ids, segs[1].token_ids);

        let exact_single = decode::search_tokens(&bs, &[31]).expect("search unigram");
        assert_eq!(exact_single, vec![2]);

        let exact_bigram = decode::search_tokens(&bs, &[21, 22, 23]).expect("search ngram");
        assert_eq!(exact_bigram, vec![1]);

        let missing = decode::search_tokens(&bs, &[99, 100]).expect("search missing");
        assert!(missing.is_empty());
    }

    #[test]
    fn searchable_bigram_df_threshold_changes_archive_size_without_breaking_exact_search() {
        let segs: Vec<Segment> = (0..256)
            .map(|i| Segment {
                segment_id: i,
                role: ["system", "user", "assistant", "tool"][(i % 4) as usize].into(),
                agent_id: format!("agent_{}", i % 8),
                segment_type: if i % 5 == 0 {
                    "tool_result".into()
                } else {
                    "assistant".into()
                },
                tool_name: if i % 5 == 0 {
                    Some(format!("tool_{}", i % 4))
                } else {
                    None
                },
                tokenizer_hash: "hash1".into(),
                token_ids: (0..48)
                    .map(|j| ((i * 131 + j * 17) % 4096) as u32)
                    .collect(),
                timestamp: i * 100,
                dependency: if i > 3 {
                    vec![i - 1, i - 2, i - 4]
                } else {
                    vec![]
                },
            })
            .collect();

        let mut cfg_none = CodecConfig::default();
        cfg_none.search_bigram_max_df = 0;
        let mut cfg_more = CodecConfig::default();
        cfg_more.search_bigram_max_df = 5;

        let bits_none = encode::encode_searchable(&segs, &cfg_none, ("tok", "hash1", 4096))
            .expect("encode searchable no bigrams");
        let bits_more = encode::encode_searchable(&segs, &cfg_more, ("tok", "hash1", 4096))
            .expect("encode searchable more bigrams");

        assert!(
            bits_none.len() <= bits_more.len(),
            "more permissive bigram indexing should not shrink the archive: none={} more={}",
            bits_none.len(),
            bits_more.len()
        );

        let bs_none =
            format::Bitstream::from_bytes(&bits_none).expect("parse searchable no bigrams");
        let bs_more =
            format::Bitstream::from_bytes(&bits_more).expect("parse searchable more bigrams");

        let q = vec![1489, 1506, 1523];
        let r1 = decode::search_tokens(&bs_none, &q).expect("search no bigrams");
        let r2 = decode::search_tokens(&bs_more, &q).expect("search more bigrams");
        assert_eq!(
            r1, r2,
            "selective indexing should preserve exact token search results"
        );
    }

    #[test]
    fn searchable_exact_tier_builds_segment_postings_for_token_bigram_and_trigram() {
        let segs = vec![
            Segment {
                segment_id: 10,
                role: "assistant".into(),
                agent_id: "planner".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![1, 2, 3, 4, 5],
                timestamp: 1,
                dependency: vec![],
            },
            Segment {
                segment_id: 11,
                role: "assistant".into(),
                agent_id: "planner".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![1, 2, 9, 4, 5],
                timestamp: 2,
                dependency: vec![],
            },
            Segment {
                segment_id: 12,
                role: "assistant".into(),
                agent_id: "planner".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![7, 8, 3, 4, 5],
                timestamp: 3,
                dependency: vec![],
            },
        ];

        let cfg = CodecConfig {
            block_size: 2,
            search_bigram_max_df: 3,
            enable_exact_tier: true,
            ..Default::default()
        };
        let bits = encode::encode_searchable(&segs, &cfg, ("tok", "hash1", 4096))
            .expect("encode searchable exact tier");
        let bs = format::Bitstream::from_bytes(&bits).expect("parse searchable exact tier");

        assert!(bs.header.feature_flags & format::FEATURE_EXACT_TIER != 0);
        assert!(bs.header.search_index.exact_by_token.contains_key(&1));
        assert!(bs.header.search_index.exact_by_bigram.contains_key(&(1, 2)));
        assert!(bs
            .header
            .search_index
            .exact_by_trigram
            .contains_key(&(1, 2, 3)));

        let unigram = decode::search_tokens_exact_tier(&bs, &[1]).expect("exact unigram");
        assert_eq!(unigram, vec![10, 11]);

        let bigram = decode::search_tokens_exact_tier(&bs, &[1, 2]).expect("exact bigram");
        assert_eq!(bigram, vec![10, 11]);

        let trigram = decode::search_tokens_exact_tier(&bs, &[1, 2, 3]).expect("exact trigram");
        assert_eq!(trigram, vec![10]);
    }

    #[test]
    fn searchable_exact_tier_verifies_long_phrases_after_posting_intersection() {
        let segs = vec![
            Segment {
                segment_id: 20,
                role: "assistant".into(),
                agent_id: "planner".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![1, 2, 3, 4, 5, 6],
                timestamp: 1,
                dependency: vec![],
            },
            Segment {
                segment_id: 21,
                role: "assistant".into(),
                agent_id: "planner".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![1, 2, 3, 9, 5, 6],
                timestamp: 2,
                dependency: vec![],
            },
        ];

        let cfg = CodecConfig {
            block_size: 2,
            search_bigram_max_df: 3,
            enable_exact_tier: true,
            ..Default::default()
        };
        let bits = encode::encode_searchable(&segs, &cfg, ("tok", "hash1", 4096))
            .expect("encode searchable exact tier");
        let bs = format::Bitstream::from_bytes(&bits).expect("parse searchable exact tier");

        let exact =
            decode::search_tokens_exact_tier(&bs, &[1, 2, 3, 4]).expect("long phrase exact tier");
        assert_eq!(exact, vec![20]);

        let miss =
            decode::search_tokens_exact_tier(&bs, &[1, 2, 3, 4, 7]).expect("long phrase miss");
        assert!(miss.is_empty());
    }

    #[test]
    fn searchable_exact_tier_selective_preserves_long_phrase_exactness() {
        let segs = vec![
            Segment {
                segment_id: 30,
                role: "assistant".into(),
                agent_id: "planner".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![1, 2, 3, 4, 5, 6, 7],
                timestamp: 1,
                dependency: vec![],
            },
            Segment {
                segment_id: 31,
                role: "assistant".into(),
                agent_id: "planner".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![1, 2, 3, 9, 5, 6, 7],
                timestamp: 2,
                dependency: vec![],
            },
            Segment {
                segment_id: 32,
                role: "assistant".into(),
                agent_id: "planner".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![8, 1, 2, 3, 4, 5, 0],
                timestamp: 3,
                dependency: vec![],
            },
        ];

        let cfg = CodecConfig {
            block_size: 2,
            search_bigram_max_df: 8,
            enable_exact_tier: true,
            ..Default::default()
        };
        let bits = encode::encode_searchable(&segs, &cfg, ("tok", "hash1", 4096))
            .expect("encode searchable exact tier selective");
        let bs =
            format::Bitstream::from_bytes(&bits).expect("parse searchable exact tier selective");

        let query = [1, 2, 3, 4, 5];
        let full = decode::search_tokens_exact_tier(&bs, &query).expect("full exact-tier");
        let selective_1 = decode::search_tokens_exact_tier_selective(&bs, &query, 1)
            .expect("selective exact-tier 1");
        let selective_2 = decode::search_tokens_exact_tier_selective(&bs, &query, 2)
            .expect("selective exact-tier 2");
        assert_eq!(full, vec![30, 32]);
        assert_eq!(selective_1, full);
        assert_eq!(selective_2, full);

        let estimate = decode::query_estimate(&bs, &query).expect("exact-tier physical estimate");
        assert!(estimate.exact_full_posting_entries > 0);
        assert!(estimate.exact_full_candidate_blocks > 0);
        assert!(estimate.exact_full_candidate_compressed_bytes > 0);
        assert!(estimate.exact_selective4_posting_entries > 0);
        assert!(estimate.exact_selective4_candidate_compressed_bytes > 0);

        let miss_query = [1, 2, 3, 4, 7];
        let full_miss =
            decode::search_tokens_exact_tier(&bs, &miss_query).expect("full exact-tier miss");
        let selective_miss = decode::search_tokens_exact_tier_selective(&bs, &miss_query, 1)
            .expect("selective exact-tier miss");
        assert_eq!(full_miss, selective_miss);
        assert!(selective_miss.is_empty());
    }

    #[test]
    fn adaptive_exact_path_preserves_answers_on_exact_only_archives() {
        let segs: Vec<Segment> = (0..16)
            .map(|i| Segment {
                segment_id: i,
                role: "assistant".into(),
                agent_id: "planner".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: if i == 0 {
                    vec![1, 2, 3, 4, 5, 6]
                } else {
                    vec![1, 2, 3, 100 + i as u32, 5, 6]
                },
                timestamp: i,
                dependency: vec![],
            })
            .collect();
        let cfg = CodecConfig {
            block_size: 4,
            retain_legacy_search_index: false,
            enable_exact_tier: true,
            ..Default::default()
        };
        let bits = encode::encode_searchable(&segs, &cfg, ("tok", "hash1", 4096))
            .expect("encode exact-only searchable archive");
        let bs = format::Bitstream::from_bytes(&bits).expect("parse exact-only searchable archive");
        assert!(bs.header.search_index.by_token.is_empty());
        assert!(bs.header.search_index.by_bigram.is_empty());

        let adaptive_cfg = decode::AdaptiveExactConfig {
            min_query_len: 4,
            selective_max_anchors: 1,
            max_full_candidate_segment_ratio: 0.10,
            min_first_bigram_df: 4,
        };
        let queries = [
            vec![1],
            vec![1, 2],
            vec![1, 2, 3],
            vec![1, 2, 3, 4, 5, 6],
            vec![1, 2, 3, 4, 5, 7],
        ];
        for query in queries {
            let full = decode::search_tokens_exact_tier(&bs, &query).expect("full exact result");
            let adaptive = decode::search_tokens_adaptive_exact(&bs, &query, adaptive_cfg)
                .expect("adaptive exact result");
            assert_eq!(
                adaptive, full,
                "adaptive result changed exact answer for {query:?}"
            );
        }

        assert_eq!(
            decode::choose_adaptive_exact_path(&bs, &[1, 2, 3, 4, 5, 6], adaptive_cfg)
                .expect("adaptive decision"),
            decode::AdaptiveExactPath::Selective,
        );
        assert_eq!(
            decode::choose_adaptive_exact_path(&bs, &[1, 2], adaptive_cfg)
                .expect("short-query decision"),
            decode::AdaptiveExactPath::Full,
        );

        let (matches, profile) =
            decode::search_tokens_adaptive_exact_profile(&bs, &[1, 2, 3, 4, 5, 6], adaptive_cfg)
                .expect("adaptive profile");
        assert_eq!(matches, vec![0]);
        assert_eq!(profile.path, decode::AdaptiveExactPath::Selective);
        assert_eq!(profile.full_candidate_segments, 1);
        assert!(profile.search.decoded_blocks > 0);
    }

    #[test]
    fn searchable_exact_tier_can_drop_legacy_block_postings() {
        let segs: Vec<Segment> = (0..32)
            .map(|i| Segment {
                segment_id: i,
                role: "assistant".into(),
                agent_id: "agent".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![1, 2, 3, (10 + i) as u32],
                timestamp: i as u64,
                dependency: vec![],
            })
            .collect();

        let legacy_cfg = CodecConfig {
            block_size: 8,
            search_bigram_max_df: 3,
            enable_exact_tier: true,
            retain_legacy_search_index: true,
            ..Default::default()
        };
        let exact_only_cfg = CodecConfig {
            block_size: 8,
            search_bigram_max_df: 3,
            enable_exact_tier: true,
            retain_legacy_search_index: false,
            ..Default::default()
        };

        let legacy_bits = encode::encode_searchable(&segs, &legacy_cfg, ("tok", "hash1", 4096))
            .expect("encode legacy+exact");
        let exact_only_bits =
            encode::encode_searchable(&segs, &exact_only_cfg, ("tok", "hash1", 4096))
                .expect("encode exact-only");

        let legacy_bs = format::Bitstream::from_bytes(&legacy_bits).expect("parse legacy+exact");
        let exact_only_bs =
            format::Bitstream::from_bytes(&exact_only_bits).expect("parse exact-only");

        assert!(!legacy_bs.header.search_index.by_token.is_empty());
        assert!(exact_only_bs.header.search_index.by_token.is_empty());
        assert!(exact_only_bs.header.search_index.by_bigram.is_empty());
        assert!(!exact_only_bs
            .header
            .search_index
            .exact_by_trigram
            .is_empty());

        let q = vec![1, 2, 3];
        let legacy_hits =
            decode::search_tokens_exact_tier(&legacy_bs, &q).expect("legacy exact-tier");
        let exact_only_hits =
            decode::search_tokens_exact_tier(&exact_only_bs, &q).expect("exact-only exact-tier");
        assert_eq!(legacy_hits, exact_only_hits);
        assert!(
            exact_only_bits.len() < legacy_bits.len(),
            "exact-tier-only archive should be smaller than legacy+exact archive"
        );
    }

    #[test]
    fn searchable_selective_witness_preserves_exact_search_and_reduces_candidate_segments() {
        let segs = vec![
            Segment {
                segment_id: 0,
                role: "assistant".into(),
                agent_id: "planner".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![10, 11, 12],
                timestamp: 1,
                dependency: vec![],
            },
            Segment {
                segment_id: 1,
                role: "assistant".into(),
                agent_id: "planner".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![10, 99, 100],
                timestamp: 2,
                dependency: vec![],
            },
            Segment {
                segment_id: 2,
                role: "assistant".into(),
                agent_id: "planner".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![10, 11, 99],
                timestamp: 3,
                dependency: vec![],
            },
            Segment {
                segment_id: 3,
                role: "assistant".into(),
                agent_id: "planner".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![50, 51, 52],
                timestamp: 4,
                dependency: vec![],
            },
        ];

        let cfg = CodecConfig {
            block_size: 4,
            search_bigram_max_df: 3,
            selective_witness_tokens: vec![10, 11],
            selective_witness_bigrams: vec![[10, 11]],
            witness_max_df_ratio: 0.8,
            ..Default::default()
        };
        let bits = encode::encode_searchable(&segs, &cfg, ("tok", "hash1", 4096))
            .expect("encode searchable with witness");
        let bs = format::Bitstream::from_bytes(&bits).expect("parse searchable with witness");

        let exact = decode::search_tokens(&bs, &[10, 11, 12]).expect("exact search with witness");
        assert_eq!(exact, vec![0]);

        let candidate_segments = decode::candidate_segment_ids_for_query(&bs, &[10, 11, 12])
            .expect("candidate segments with witness");
        assert_eq!(candidate_segments, vec![0, 2]);
    }

    #[test]
    fn searchable_selective_witness_falls_back_to_full_block_when_query_is_uncovered() {
        let segs = vec![
            Segment {
                segment_id: 0,
                role: "assistant".into(),
                agent_id: "planner".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![10, 11, 12],
                timestamp: 1,
                dependency: vec![],
            },
            Segment {
                segment_id: 1,
                role: "assistant".into(),
                agent_id: "planner".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![20, 21, 22],
                timestamp: 2,
                dependency: vec![],
            },
        ];

        let cfg = CodecConfig {
            block_size: 4,
            search_bigram_max_df: 3,
            selective_witness_tokens: vec![10, 11],
            selective_witness_bigrams: vec![[10, 11]],
            witness_max_df_ratio: 0.8,
            ..Default::default()
        };
        let bits = encode::encode_searchable(&segs, &cfg, ("tok", "hash1", 4096))
            .expect("encode searchable with selective witness");
        let bs =
            format::Bitstream::from_bytes(&bits).expect("parse searchable with selective witness");

        let candidate_segments = decode::candidate_segment_ids_for_query(&bs, &[20])
            .expect("fallback candidate segments");
        assert_eq!(candidate_segments, vec![0, 1]);
    }

    #[test]
    fn searchable_selective_witness_increases_raw_search_index_size() {
        let segs: Vec<Segment> = (0..64)
            .map(|i| Segment {
                segment_id: i,
                role: "assistant".into(),
                agent_id: "agent".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![10, 11, 12, (i % 32) as u32 + 100],
                timestamp: i as u64,
                dependency: vec![],
            })
            .collect();

        let base_cfg = CodecConfig {
            block_size: 32,
            search_bigram_max_df: 3,
            selective_witness_tokens: vec![],
            selective_witness_bigrams: vec![],
            witness_max_df_ratio: 0.8,
            ..Default::default()
        };
        let sel_cfg = CodecConfig {
            block_size: 32,
            search_bigram_max_df: 3,
            selective_witness_tokens: vec![10, 11],
            selective_witness_bigrams: vec![[10, 11]],
            witness_max_df_ratio: 2.0,
            ..Default::default()
        };

        let base_bits = encode::encode_searchable(&segs, &base_cfg, ("tok", "hash1", 4096))
            .expect("encode base searchable");
        let sel_bits = encode::encode_searchable(&segs, &sel_cfg, ("tok", "hash1", 4096))
            .expect("encode selective searchable");

        // The raw (pre-zstd) search index buffer must be larger when witness data is included.
        // We read the raw_len field at index_offset (first 4 bytes of the search section).
        let base_idx_off =
            u64::from_le_bytes(base_bits[46..54].try_into().expect("index offset")) as usize;
        let sel_idx_off =
            u64::from_le_bytes(sel_bits[46..54].try_into().expect("index offset")) as usize;

        let base_raw = u32::from_le_bytes(
            base_bits[base_idx_off..base_idx_off + 4]
                .try_into()
                .expect("base raw len"),
        ) as usize;
        let sel_raw = u32::from_le_bytes(
            sel_bits[sel_idx_off..sel_idx_off + 4]
                .try_into()
                .expect("sel raw len"),
        ) as usize;

        assert!(
            sel_raw > base_raw,
            "selective witness raw search index should be larger: base_raw={} sel_raw={}",
            base_raw,
            sel_raw
        );
    }

    #[test]
    fn searchable_selective_witness_reuses_repeated_local_sets_in_raw_index() {
        fn build_segments_from_feature_sets(feature_sets: &[Vec<usize>]) -> Vec<Segment> {
            let mut per_segment_tokens: Vec<Vec<u32>> =
                (0..8).map(|idx| vec![10_000 + idx as u32]).collect();

            for (feature_idx, locals) in feature_sets.iter().enumerate() {
                let feature_token = 20_000 + feature_idx as u32;
                for &local_idx in locals {
                    per_segment_tokens[local_idx].push(feature_token);
                }
            }

            per_segment_tokens
                .into_iter()
                .enumerate()
                .map(|(idx, token_ids)| Segment {
                    segment_id: idx as u64,
                    role: "assistant".into(),
                    agent_id: "agent".into(),
                    segment_type: "assistant".into(),
                    tool_name: None,
                    tokenizer_hash: "hash1".into(),
                    token_ids,
                    timestamp: idx as u64,
                    dependency: vec![],
                })
                .collect()
        }

        let repeated_sets: Vec<Vec<usize>> = (0..16).map(|_| vec![0, 1, 2, 3]).collect();
        let unique_sets: Vec<Vec<usize>> = vec![
            vec![0, 1, 2, 3],
            vec![0, 1, 2, 4],
            vec![0, 1, 2, 5],
            vec![0, 1, 2, 6],
            vec![0, 1, 2, 7],
            vec![0, 1, 3, 4],
            vec![0, 1, 3, 5],
            vec![0, 1, 3, 6],
            vec![0, 1, 3, 7],
            vec![0, 1, 4, 5],
            vec![0, 1, 4, 6],
            vec![0, 1, 4, 7],
            vec![0, 1, 5, 6],
            vec![0, 1, 5, 7],
            vec![0, 1, 6, 7],
            vec![0, 2, 3, 4],
        ];

        let repeated = build_segments_from_feature_sets(&repeated_sets);
        let unique = build_segments_from_feature_sets(&unique_sets);
        let witness_tokens: Vec<u32> = (0..16).map(|idx| 20_000 + idx as u32).collect();
        let cfg = CodecConfig {
            block_size: 8,
            search_bigram_max_df: 0,
            selective_witness_tokens: witness_tokens,
            selective_witness_bigrams: vec![],
            witness_max_df_ratio: 0.8,
            ..Default::default()
        };

        let repeated_bits = encode::encode_searchable(&repeated, &cfg, ("tok", "hash1", 4096))
            .expect("encode repeated witness sets");
        let unique_bits = encode::encode_searchable(&unique, &cfg, ("tok", "hash1", 4096))
            .expect("encode unique witness sets");

        let repeated_idx_off = u64::from_le_bytes(
            repeated_bits[46..54]
                .try_into()
                .expect("repeated index offset"),
        ) as usize;
        let unique_idx_off =
            u64::from_le_bytes(unique_bits[46..54].try_into().expect("unique index offset"))
                as usize;

        let repeated_raw = u32::from_le_bytes(
            repeated_bits[repeated_idx_off..repeated_idx_off + 4]
                .try_into()
                .expect("repeated raw len"),
        ) as usize;
        let unique_raw = u32::from_le_bytes(
            unique_bits[unique_idx_off..unique_idx_off + 4]
                .try_into()
                .expect("unique raw len"),
        ) as usize;

        assert!(
            repeated_raw < unique_raw,
            "pooled repeated witness local sets should encode smaller than unique sets: repeated_raw={} unique_raw={}",
            repeated_raw,
            unique_raw
        );
    }

    #[test]
    fn witness_local_set_bitmap_encoding_roundtrips_for_large_sets() {
        // 48 segments in block_size=64: local-set size = 48 > threshold (32).
        // Token 999 appears in all 48 segments, forcing bitmap encoding.
        let segs: Vec<Segment> = (0..48)
            .map(|i| Segment {
                segment_id: i,
                role: "assistant".into(),
                agent_id: "agent".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![999, 1000 + i as u32],
                timestamp: i as u64,
                dependency: vec![],
            })
            .collect();

        let cfg = CodecConfig {
            block_size: 64,
            search_bigram_max_df: 3,
            selective_witness_tokens: vec![999],
            selective_witness_bigrams: vec![],
            witness_max_df_ratio: 2.0, // keep all postings
            ..Default::default()
        };
        let bits = encode::encode_searchable(&segs, &cfg, ("tok", "hash1", 4096))
            .expect("encode with bitmap witness");
        let bs = format::Bitstream::from_bytes(&bits).expect("parse bitmap witness archive");

        // Verify witness data is present and decodes correctly
        let postings = bs
            .header
            .search_index
            .witness_by_token
            .get(&999)
            .expect("witness_by_token should contain token 999");
        assert_eq!(postings.len(), 1, "expected 1 posting (single block)");
        assert_eq!(
            postings[0].segment_local_ids.len(),
            48,
            "all 48 segments should be in the local set"
        );

        // Verify exact search still works
        let exact = decode::search_tokens(&bs, &[999, 1001]).expect("search with bitmap witness");
        assert_eq!(exact, vec![1], "exact search should find segment 1");

        // Verify full decode roundtrip
        let decoded = decode::decode(&bs).expect("decode bitmap witness archive");
        assert_eq!(decoded.len(), 48);
        for (orig, dec) in segs.iter().zip(decoded.iter()) {
            assert_eq!(orig.token_ids, dec.token_ids);
        }
    }

    #[test]
    fn witness_local_set_delta_varint_encoding_roundtrips_for_small_sets() {
        // 4 segments in block_size=8: local-set size = 4 <= threshold (32).
        // Uses delta-varint encoding.
        let segs: Vec<Segment> = (0..4)
            .map(|i| Segment {
                segment_id: i,
                role: "assistant".into(),
                agent_id: "agent".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![500, 600 + i as u32],
                timestamp: i as u64,
                dependency: vec![],
            })
            .collect();

        let cfg = CodecConfig {
            block_size: 8,
            search_bigram_max_df: 3,
            selective_witness_tokens: vec![500],
            selective_witness_bigrams: vec![],
            witness_max_df_ratio: 2.0,
            ..Default::default()
        };
        let bits = encode::encode_searchable(&segs, &cfg, ("tok", "hash1", 4096))
            .expect("encode with delta-varint witness");
        let bs = format::Bitstream::from_bytes(&bits).expect("parse delta-varint witness archive");

        let postings = bs
            .header
            .search_index
            .witness_by_token
            .get(&500)
            .expect("witness_by_token should contain token 500");
        assert_eq!(postings.len(), 1);
        assert_eq!(
            postings[0].segment_local_ids.len(),
            4,
            "all 4 segments in the local set"
        );

        // Verify exact search
        let exact =
            decode::search_tokens(&bs, &[500, 602]).expect("search with delta-varint witness");
        assert_eq!(exact, vec![2]);

        // Verify full decode roundtrip
        let decoded = decode::decode(&bs).expect("decode delta-varint witness archive");
        assert_eq!(decoded.len(), 4);
        for (orig, dec) in segs.iter().zip(decoded.iter()) {
            assert_eq!(orig.token_ids, dec.token_ids);
        }
    }

    #[test]
    fn witness_adaptive_encoding_mixed_sets_with_bitmap_and_delta() {
        // Two blocks: one with large local sets (bitmap) and one with small (delta).
        // Block 0: 33 witness segments, block_size=40 鈫?local-set size 33 > 32 鈫?bitmap
        // Block 1: 4 witness segments, block_size=40 鈫?local-set size 4 <= 32 鈫?delta-varint
        let mut segs: Vec<Segment> = Vec::new();
        // Block 0: 33 segments, each containing token 777
        for i in 0..33 {
            segs.push(Segment {
                segment_id: i,
                role: "assistant".into(),
                agent_id: "agent".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![777, 100 + i as u32],
                timestamp: i as u64,
                dependency: vec![],
            });
        }
        // Pad the rest of block 0 with non-witness segments so the next 4 land in block 1.
        for i in 0..7 {
            segs.push(Segment {
                segment_id: 33 + i,
                role: "assistant".into(),
                agent_id: "agent".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![9000 + i as u32],
                timestamp: (33 + i) as u64,
                dependency: vec![],
            });
        }
        // Block 1: 4 segments, each containing token 777
        for i in 0..4 {
            segs.push(Segment {
                segment_id: 40 + i,
                role: "assistant".into(),
                agent_id: "agent".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![777, 200 + i as u32],
                timestamp: (40 + i) as u64,
                dependency: vec![],
            });
        }

        let cfg = CodecConfig {
            block_size: 40,
            search_bigram_max_df: 3,
            selective_witness_tokens: vec![777],
            selective_witness_bigrams: vec![],
            witness_max_df_ratio: 2.0,
            ..Default::default()
        };
        let bits = encode::encode_searchable(&segs, &cfg, ("tok", "hash1", 4096))
            .expect("encode mixed witness");
        let bs = format::Bitstream::from_bytes(&bits).expect("parse mixed witness archive");

        let postings = bs
            .header
            .search_index
            .witness_by_token
            .get(&777)
            .expect("witness_by_token should contain token 777");
        assert_eq!(postings.len(), 2, "expected postings in both blocks");

        // Block 0: bitmap-encoded, 33 entries
        let p0 = postings
            .iter()
            .find(|p| p.block_id == 0)
            .expect("posting for block 0");
        assert_eq!(p0.segment_local_ids.len(), 33);
        // Block 1: delta-varint encoded, 4 entries
        let p1 = postings
            .iter()
            .find(|p| p.block_id == 1)
            .expect("posting for block 1");
        assert_eq!(p1.segment_local_ids.len(), 4);

        // Verify exact search across both blocks
        let exact = decode::search_tokens(&bs, &[777, 201]).expect("search mixed witness");
        assert_eq!(exact, vec![41]);

        // Full roundtrip
        let decoded = decode::decode(&bs).expect("decode mixed witness archive");
        assert_eq!(decoded.len(), 44);
    }

    #[test]
    fn witness_mixed_pool_bitmap_and_delta_varint_coexist() {
        // Three encoding variants in one pool:
        // Block 0 (segs 0-63):  40 segs with token 100 鈫?bitmap (40 > 32)
        // Block 1 (segs 64-127): 15 segs with token 200, deltas=1 鈫?nibble-delta
        // Block 2 (segs 128-191): bigram (300,301) with first delta=20 鈫?delta-varint
        let mut segs: Vec<Segment> = Vec::new();
        // Block 0: 40 segments with token 100
        for i in 0..40 {
            segs.push(Segment {
                segment_id: i,
                role: "assistant".into(),
                agent_id: "agent".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![100, 500 + i as u32],
                timestamp: i as u64,
                dependency: vec![],
            });
        }
        // Block 0 filler (segs 40-63)
        for i in 0..24 {
            segs.push(Segment {
                segment_id: 40 + i,
                role: "user".into(),
                agent_id: "agent".into(),
                segment_type: "user".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![5000 + i as u32],
                timestamp: (40 + i) as u64,
                dependency: vec![],
            });
        }
        // Block 1: 15 segments with token 200 (deltas=1, triggers nibble-delta)
        for i in 0..15 {
            segs.push(Segment {
                segment_id: 64 + i,
                role: "assistant".into(),
                agent_id: "agent".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![200, 600 + i as u32],
                timestamp: (64 + i) as u64,
                dependency: vec![],
            });
        }
        // Block 1 filler (segs 79-127)
        for i in 0..49 {
            segs.push(Segment {
                segment_id: 79 + i,
                role: "user".into(),
                agent_id: "agent".into(),
                segment_type: "user".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![6000 + i as u32],
                timestamp: (79 + i) as u64,
                dependency: vec![],
            });
        }
        // Block 2: 15 segments with bigram (300,301) 鈥?first local id=20 鈫?delta 20 鈮?16 鈫?delta-varint
        for i in 0..49 {
            let local_id = i;
            let second_tok = if local_id >= 20 && local_id < 35 {
                301
            } else {
                7000 + i as u32
            };
            segs.push(Segment {
                segment_id: 128 + i,
                role: "assistant".into(),
                agent_id: "agent".into(),
                segment_type: "assistant".into(),
                tool_name: None,
                tokenizer_hash: "hash1".into(),
                token_ids: vec![300, second_tok],
                timestamp: (128 + i) as u64,
                dependency: vec![],
            });
        }

        let cfg = CodecConfig {
            block_size: 64,
            search_bigram_max_df: 3,
            selective_witness_tokens: vec![100, 200],
            selective_witness_bigrams: vec![[300, 301]],
            witness_max_df_ratio: 2.0,
            ..Default::default()
        };
        let bits = encode::encode_searchable(&segs, &cfg, ("tok", "hash1", 4096))
            .expect("encode mixed-format pool");
        let bs = format::Bitstream::from_bytes(&bits).expect("parse mixed-format pool");

        // Verify bitmap-encoded posting (token 100, block 0)
        let t100 = bs
            .header
            .search_index
            .witness_by_token
            .get(&100)
            .expect("token 100 witness");
        assert_eq!(t100.len(), 1);
        assert_eq!(t100[0].segment_local_ids.len(), 40, "bitmap: 40 entries");

        // Verify delta-varint posting (token 200, block 1)
        let t200 = bs
            .header
            .search_index
            .witness_by_token
            .get(&200)
            .expect("token 200 witness");
        assert_eq!(t200.len(), 1);
        assert_eq!(
            t200[0].segment_local_ids,
            (0..15).collect::<Vec<u16>>(),
            "varint: 0..15"
        );

        // Verify delta-varint posting (bigram 300,301, block 2)
        let bg = bs
            .header
            .search_index
            .witness_by_bigram
            .get(&(300, 301))
            .expect("bigram (300,301) witness");
        assert_eq!(bg.len(), 1);
        assert_eq!(
            bg[0].segment_local_ids,
            (20..35).collect::<Vec<u16>>(),
            "varint: 20..35"
        );

        // Exact search across all three encoding variants
        let exact1 = decode::search_tokens(&bs, &[100, 510]).expect("search bitmap");
        assert_eq!(exact1, vec![10]);
        let exact2 = decode::search_tokens(&bs, &[200, 607]).expect("search varint token");
        assert_eq!(exact2, vec![71]);
        let exact3 = decode::search_tokens(&bs, &[300, 301]).expect("search varint");
        // Segment local 22 = segment_id 150, local 23 = 151, ... local 34 = 162
        // The bigram [300, 301] appears in segment 150 (token_ids = [300, 301])
        assert!(exact3.contains(&150), "bigram search finds segment 150");

        // Full roundtrip
        let decoded = decode::decode(&bs).expect("decode mixed-format pool");
        assert_eq!(decoded.len(), 177); // 40 + 24 + 15 + 49 + 49
    }
}
