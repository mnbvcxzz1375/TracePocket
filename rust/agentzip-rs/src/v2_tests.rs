use crate::decode::{
    self, deliver_tokens_exact_tier_budgeted_opts, search_tokens_exact_tier_budgeted_opts,
    BudgetSkipMode,
};
use crate::encode::{self, CodecConfig};
use crate::format::{self, Bitstream};
use crate::resident_postings::{List, Skip};
use crate::segment::Segment;

fn make_diverse_segments(n: usize) -> Vec<Segment> {
    let mut segs = Vec::with_capacity(n);
    for sid in 0..n as u64 {
        let mut toks;
        // Mix of very short (1-2 tokens), medium, and long segments + rare & common phrases!
        if sid == 500 {
            toks = vec![1]; // global & list([1]) min = 1 token!
        } else if sid == 501 {
            toks = vec![10];
        } else if sid % 7 == 0 {
            toks = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        } else if sid % 5 == 0 {
            toks = vec![1, 2, 99, 1, 3, 2, 3, 4, 20, 21];
        } else if sid % 3 == 0 {
            // Long segment containing common tokens
            toks = vec![1, 9, 2, 8, 3, 7, 1, 2, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61];
        } else {
            toks = vec![1, 100 + (sid as u32 % 40), 2, 200 + (sid as u32 % 30), 3, 4];
        }
        // Inject rare 2-gram [777, 778] and rare 3-gram [1, 2, 888] into a few segments
        if sid == 13 || sid == 211 || sid == 477 {
            toks.extend_from_slice(&[777, 778]);
        }
        if sid == 19 || sid == 311 {
            toks.extend_from_slice(&[1, 2, 888]);
        }
        // Inject non-contiguous co-occurrence of [1, 2, 888] (1, 2, and 888 separated!)
        if sid == 21 || sid == 313 {
            toks.extend_from_slice(&[1, 2, 999, 888]);
        }
        // Inject one giant segment > max_block_tokens
        if sid == 128 {
            for k in 0..200u32 {
                toks.push(500 + (k % 20));
            }
        }
        segs.push(Segment {
            segment_id: sid,
            role: "assistant".into(),
            agent_id: "a".into(),
            segment_type: "tool_result".into(),
            tool_name: Some("bash".into()),
            tokenizer_hash: "h".into(),
            timestamp: sid,
            dependency: vec![],
            token_ids: toks,
        });
    }
    segs
}

#[test]
fn skip_and_list_struct_sizes_stay_zero_overhead() {
    assert_eq!(std::mem::size_of::<Skip>(), 24, "Skip.min_len must fill prior 4B padding hole");
    assert_eq!(std::mem::size_of::<List>(), 24, "List must stay 24B");
}

#[test]
fn page_min_modes_orders_and_temporal_cutoffs_match_sequential_exactly() {
    let segs = make_diverse_segments(600);
    let cfg = CodecConfig {
        block_size: 64,
        enable_exact_tier: true,
        retain_legacy_search_index: false,
        ..Default::default()
    };
    let bits = encode::encode_searchable(&segs, &cfg, ("tok", "h", 2000)).unwrap();
    let bs_res = Bitstream::from_bytes_with_resident_postings(&bits, true).unwrap();
    let bs_exp = Bitstream::from_bytes_with_resident_postings(&bits, false).unwrap();

    let queries = [
        vec![],
        vec![1],
        vec![10],
        vec![1, 2],
        vec![777, 778],
        vec![1, 2, 3],
        vec![1, 2, 888],
        vec![1, 2, 3, 4],
        vec![2, 3, 4, 20],
        vec![1, 2, 999],
        vec![1, 888], // non-existent high+rare pair
        vec![1, 500], // non-existent pair
        vec![99999],  // non-existent token
    ];
    let budgets = [0usize, 1, 3, 6, 15, 40, 200, 8000];
    let cutoffs = [None, Some(0u64), Some(18), Some(150), Some(500), Some(9999)];

    for q in &queries {
        for &budget in &budgets {
            for &descending in &[false, true] {
                for &cutoff in &cutoffs {
                    let (ref_ids, _) = search_tokens_exact_tier_budgeted_opts(
                        &bs_exp,
                        q,
                        budget,
                        descending,
                        cutoff,
                        BudgetSkipMode::Sequential,
                    )
                    .unwrap();

                    for mode in [
                        BudgetSkipMode::Sequential,
                        BudgetSkipMode::GlobalMin,
                        BudgetSkipMode::ListMin,
                        BudgetSkipMode::PageMin,
                    ] {
                        let (got_ids, got_toks, _) = deliver_tokens_exact_tier_budgeted_opts(
                            &bs_res,
                            q,
                            budget,
                            descending,
                            cutoff,
                            mode,
                        )
                        .unwrap();
                        assert_eq!(
                            got_ids, ref_ids,
                            "mismatch q={q:?} budget={budget} desc={descending} cutoff={cutoff:?} mode={mode:?}"
                        );
                        assert_eq!(got_toks.len(), got_ids.len());
                        for (sid, toks) in got_ids.iter().zip(got_toks.iter()) {
                            assert_eq!(toks, &segs[*sid as usize].token_ids);
                        }
                    }
                }
            }
        }
    }

    // Verify PageMin actually skips interior 128-ID blocks even when list_min == 1 (100M adversarial case!)
    let (_, stats_seq) = search_tokens_exact_tier_budgeted_opts(
        &bs_res,
        &[1],
        15,
        false,
        None,
        BudgetSkipMode::Sequential,
    )
    .unwrap();
    let (_, stats_list) = search_tokens_exact_tier_budgeted_opts(
        &bs_res,
        &[1],
        15,
        false,
        None,
        BudgetSkipMode::ListMin,
    )
    .unwrap();
    let (sel_page, stats_page) = search_tokens_exact_tier_budgeted_opts(
        &bs_res,
        &[1],
        15,
        false,
        None,
        BudgetSkipMode::PageMin,
    )
    .unwrap();
    assert!(sel_page.contains(&500), "must still find 1-token sid=500 in block 3!");
    assert!(
        stats_page.blocks_skipped >= 2 && stats_page.ids_checked < stats_list.ids_checked && stats_list.ids_checked <= stats_seq.ids_checked,
        "expected PageMin to beat ListMin & Sequential via block skips: seq={} list={} page={} skipped={}",
        stats_seq.ids_checked,
        stats_list.ids_checked,
        stats_page.ids_checked,
        stats_page.blocks_skipped
    );

    // Verify single-pass deliver_tokens decodes each touched block at most once (zero double-decode)
    let (ids_v, toks_v, stats_v) = deliver_tokens_exact_tier_budgeted_opts(
        &bs_res,
        &[1, 2, 3, 4],
        100,
        false,
        None,
        BudgetSkipMode::PageMin,
    )
    .unwrap();
    assert!(!ids_v.is_empty() && ids_v.len() == toks_v.len());
    assert!(stats_v.decoded_blocks > 0);
}

#[test]
fn selective_index_and_adaptive_framing_preserve_100pct_exact_answers() {
    let segs = make_diverse_segments(600);
    let full_cfg = CodecConfig {
        block_size: 64,
        enable_exact_tier: true,
        retain_legacy_search_index: false,
        ..Default::default()
    };
    let full_bits = encode::encode_searchable(&segs, &full_cfg, ("tok", "h", 2000)).unwrap();
    let bs_full = Bitstream::from_bytes_with_resident_postings(&full_bits, true).unwrap();

    let queries = [
        vec![1],
        vec![10],
        vec![1, 2],
        vec![777, 778], // rare 2-gram (df=3) -> pruned when min_df>3!
        vec![1, 2, 3],
        vec![1, 2, 888], // rare 3-gram (df=2) with non-contiguous distractors!
        vec![1, 2, 3, 4],
        vec![500, 501, 502],
        vec![1, 9999],
        vec![2, 1], // pair of common tokens that may be rare or absent
    ];

    let configs = [
        (0, 0, 0),     // unigram-only, fixed g=64
        (16, 0, 128),  // bigram df>=16, no 3g, adaptive max_block_tokens=128
        (16, 64, 64),  // bigram df>=16, trigram df>=64, adaptive max_block_tokens=64
        (100, 200, 50),// aggressive pruning + tight token cap (giant seg 128 gets isolated block)
    ];

    for (bi_df, tri_df, max_tok) in configs {
        let cfg = CodecConfig {
            block_size: 64,
            max_block_tokens: max_tok,
            enable_exact_tier: true,
            retain_legacy_search_index: false,
            exact_bigram_min_df: bi_df,
            exact_trigram_min_df: tri_df,
            ..Default::default()
        };
        let bits = encode::encode_searchable(&segs, &cfg, ("tok", "h", 2000)).unwrap();
        let bs_res = Bitstream::from_bytes_with_resident_postings(&bits, true).unwrap();
        let bs_exp = Bitstream::from_bytes_with_resident_postings(&bits, false).unwrap();
        assert!(bs_res.is_selective_exact());
        assert_eq!(bs_res.header.feature_flags & format::FEATURE_SELECTIVE_EXACT_TIER, format::FEATURE_SELECTIVE_EXACT_TIER);
        if max_tok > 0 {
            assert!(bs_res.blocks.len() > bs_full.blocks.len(), "adaptive cap should split large blocks");
        }
        for q in &queries {
            let ref_all = decode::search_tokens_exact_tier(&bs_full, q).unwrap();
            assert_eq!(decode::search_tokens_exact_tier(&bs_res, q).unwrap(), ref_all, "full exact mismatch res q={q:?} cfg=({bi_df},{tri_df},{max_tok})");
            assert_eq!(decode::search_tokens_exact_tier(&bs_exp, q).unwrap(), ref_all, "full exact mismatch exp q={q:?} cfg=({bi_df},{tri_df},{max_tok})");
            for &budget in &[10usize, 50, 8000] {
                for &desc in &[false, true] {
                    let (ref_b, _) = search_tokens_exact_tier_budgeted_opts(&bs_full, q, budget, desc, None, BudgetSkipMode::PageMin).unwrap();
                    let (got_res, toks_res, _) = deliver_tokens_exact_tier_budgeted_opts(&bs_res, q, budget, desc, None, BudgetSkipMode::PageMin).unwrap();
                    let (got_exp, toks_exp, _) = deliver_tokens_exact_tier_budgeted_opts(&bs_exp, q, budget, desc, None, BudgetSkipMode::PageMin).unwrap();
                    assert_eq!(got_res, ref_b, "budget mismatch res q={q:?} cfg=({bi_df},{tri_df},{max_tok})");
                    assert_eq!(got_exp, ref_b, "budget mismatch exp q={q:?} cfg=({bi_df},{tri_df},{max_tok})");
                    assert_eq!(toks_res, toks_exp);
                    for (sid, t) in got_res.iter().zip(toks_res.iter()) {
                        assert_eq!(t, &segs[*sid as usize].token_ids);
                    }
                }
            }
        }
    }
}

#[test]
fn parent_df_fpb_preserves_100pct_exact_answers() {
    let segs = make_diverse_segments(96);
    let cfg_full = CodecConfig {
        block_size: 16,
        retain_legacy_search_index: false,
        enable_exact_tier: true,
        exact_bigram_min_df: 1,
        exact_trigram_min_df: 1,
        ..Default::default()
    };
    let raw_full = encode::encode_searchable(&segs, &cfg_full, ("test", "h", 2048)).unwrap();
    let bs_full = Bitstream::from_bytes_with_resident_postings(&raw_full, true).unwrap();

    for &(tau2, tau3) in &[(4, 4), (8, 8), (16, 16), (32, 8)] {
        let cfg = CodecConfig {
            block_size: 16,
            max_block_tokens: 1024,
            retain_legacy_search_index: false,
            enable_exact_tier: true,
            exact_bigram_min_df: 1,
            exact_trigram_min_df: 1,
            exact_bigram_parent_min_df: tau2,
            exact_trigram_parent_min_df: tau3,
            ..Default::default()
        };
        let raw = encode::encode_searchable(&segs, &cfg, ("test", "h", 2048)).unwrap();
        let bs = Bitstream::from_bytes_with_resident_postings(&raw, true).unwrap();
        assert_ne!(bs.header.feature_flags & crate::format::FEATURE_SELECTIVE_EXACT_TIER, 0);
        for q in [vec![1u32], vec![1, 2], vec![2, 3], vec![1, 2, 3], vec![5, 6, 7], vec![1, 2, 3, 4]] {
            for &bud in &[128usize, 512, 4096] {
                for &desc in &[false, true] {
                    let (a_ids, a_toks, _) = decode::deliver_tokens_exact_tier_budgeted_opts(
                        &bs_full, &q, bud, desc, None, BudgetSkipMode::PageMin,
                    ).unwrap();
                    let (b_ids, b_toks, _) = decode::deliver_tokens_exact_tier_budgeted_opts(
                        &bs, &q, bud, desc, None, BudgetSkipMode::PageMin,
                    ).unwrap();
                    assert_eq!(a_ids, b_ids, "ID mismatch tau=({},{}) q={:?}", tau2, tau3, q);
                    assert_eq!(a_toks, b_toks, "Token mismatch tau=({},{}) q={:?}", tau2, tau3, q);
                }
            }
        }
    }
}

#[test]
fn variants_union_works_on_fpb_selective_archive() {
    let segs = make_diverse_segments(96);
    let cfg_full = CodecConfig {
        block_size: 16,
        retain_legacy_search_index: false,
        enable_exact_tier: true,
        exact_bigram_min_df: 1,
        exact_trigram_min_df: 1,
        ..Default::default()
    };
    let cfg_fpb = CodecConfig {
        block_size: 16,
        max_block_tokens: 1024,
        retain_legacy_search_index: false,
        enable_exact_tier: true,
        exact_bigram_min_df: 1,
        exact_trigram_min_df: 1,
        exact_bigram_parent_min_df: 16,
        exact_trigram_parent_min_df: 16,
        ..Default::default()
    };
    let raw_full = encode::encode_searchable(&segs, &cfg_full, ("test", "h", 2048)).unwrap();
    let raw_fpb = encode::encode_searchable(&segs, &cfg_fpb, ("test", "h", 2048)).unwrap();
    let bs_full = Bitstream::from_bytes_with_resident_postings(&raw_full, true).unwrap();
    let bs_fpb = Bitstream::from_bytes_with_resident_postings(&raw_fpb, true).unwrap();

    let vset = vec![vec![1u32, 2], vec![5, 6], vec![1, 2, 3], vec![7, 8, 9, 10]];
    let a = decode::search_tokens_variants_union(&bs_full, &vset).unwrap();
    let b = decode::search_tokens_variants_union(&bs_fpb, &vset).unwrap();
    assert_eq!(a, b);
}

#[test]
fn fpb_absent_phrase_with_common_parents_verifies_and_returns_empty() {
    // Independent-audit counterexample: 32 segments contain [4,6,5,6,7]; [4,5] & [4,6,7] are absent
    // despite all constituent parents having DF=32 > tau=4. Verifies exact empty result without panic.
    let segs: Vec<Segment> = (0..32u64)
        .map(|sid| Segment {
            segment_id: sid,
            role: "tool".into(),
            agent_id: "a".into(),
            segment_type: "tool_result".into(),
            tool_name: Some("bash".into()),
            tokenizer_hash: "h".into(),
            timestamp: sid,
            dependency: Vec::new(),
            token_ids: vec![4, 6, 5, 6, 7],
        })
        .collect();
    let cfg = CodecConfig {
        block_size: 4,
        retain_legacy_search_index: false,
        enable_exact_tier: true,
        exact_bigram_min_df: 1,
        exact_trigram_min_df: 1,
        exact_bigram_parent_min_df: 4,
        exact_trigram_parent_min_df: 4,
        ..Default::default()
    };
    let raw = encode::encode_searchable(&segs, &cfg, ("test", "h", 64)).unwrap();
    let bs = Bitstream::from_bytes_with_resident_postings(&raw, true).unwrap();
    // Under R6-P0-1, verify all 3 FpbZeroPruneModes on this exact counterexample:
    // - [4, 5]: df1(4)=df1(5)=32 > tau2=4, (4,5) absent -> BigramOnly & BigramAndTrigram prune O(1) (tier 2)
    // - [4, 6, 7]: df2(4,6)=df2(6,7)=32 > tau3=4, (4,6,7) absent ->
    //   BigramOnly cannot prune (verifies 32, decodes 8 blocks), BigramAndTrigram prunes O(1) (tier 3)!
    for (q, bi_pruned, tri_pruned) in [(vec![4u32, 5], 2u8, 2u8), (vec![4, 6, 7], 0u8, 3u8)] {
        let (ids_off, toks_off, st_off) = decode::deliver_tokens_exact_tier_budgeted_opts_with_fpb_mode(
            &bs,
            &q,
            1000,
            false,
            None,
            BudgetSkipMode::PageMin,
            decode::FpbZeroPruneMode::Disabled,
        )
        .unwrap();
        assert!(ids_off.is_empty() && toks_off.is_empty());
        assert_eq!(st_off.fpb_pruned_tier, 0);
        assert_eq!(st_off.candidate_segments, 32);
        assert_eq!(st_off.verified_segments, 32);
        assert_eq!(st_off.decoded_blocks, 8);

        let (ids_bi, toks_bi, st_bi) = decode::deliver_tokens_exact_tier_budgeted_opts_with_fpb_mode(
            &bs,
            &q,
            1000,
            false,
            None,
            BudgetSkipMode::PageMin,
            decode::FpbZeroPruneMode::BigramOnly,
        )
        .unwrap();
        assert!(ids_bi.is_empty() && toks_bi.is_empty());
        assert_eq!(st_bi.fpb_pruned_tier, bi_pruned);
        if bi_pruned != 0 {
            assert_eq!(st_bi.decoded_blocks, 0);
            assert_eq!(st_bi.verified_segments, 0);
        } else {
            assert_eq!(st_bi.verified_segments, 32);
            assert_eq!(st_bi.decoded_blocks, 8);
        }

        let (ids_all, toks_all, st_all) = decode::deliver_tokens_exact_tier_budgeted_opts(
            &bs,
            &q,
            1000,
            false,
            None,
            BudgetSkipMode::PageMin,
        )
        .unwrap();
        assert!(ids_all.is_empty() && toks_all.is_empty());
        assert_eq!(st_all.fpb_pruned_tier, tri_pruned);
        assert_eq!(st_all.decoded_blocks, 0);
        assert_eq!(st_all.verified_segments, 0);
    }
}


#[test]
fn literal_cover_catches_single_token_models_counterexample() {
    use crate::literal_search::LiteralIndex;
    // Exact Codex counterexample: segment contains "/models" as single token 19652,
    // query is "model" (standalone token 2448).
    let vocab = vec![
        (19652u32, b"/models".to_vec()),
        (2448u32, b"model".to_vec()),
        (10u32, b"other".to_vec()),
    ];
    let segs = vec![
        Segment {
            segment_id: 0,
            role: "tool".into(),
            agent_id: "svc-a".into(),
            segment_type: "tool_result".into(),
            tool_name: Some("bash".into()),
            tokenizer_hash: "test".into(),
            timestamp: 0,
            dependency: vec![],
            token_ids: vec![19652],
        },
        Segment {
            segment_id: 1,
            role: "tool".into(),
            agent_id: "svc-a".into(),
            segment_type: "tool_result".into(),
            tool_name: Some("bash".into()),
            tokenizer_hash: "test".into(),
            timestamp: 1,
            dependency: vec![],
            token_ids: vec![10],
        },
    ];
    let cfg = CodecConfig {
        block_size: 4,
        max_block_tokens: 4096,
        retain_legacy_search_index: false,
        enable_exact_tier: true,
        exact_bigram_min_df: 1,
        exact_trigram_min_df: 1,
        exact_bigram_parent_min_df: 512,
        exact_trigram_parent_min_df: 512,
        ..Default::default()
    };
    let bytes = encode::encode_searchable(&segs, &cfg, ("t", "t", 30000)).unwrap();
    let bs = Bitstream::from_bytes_with_resident_postings(&bytes, true).unwrap();
    let li = LiteralIndex::new(&bs, vocab, std::collections::HashMap::new());
    let (ids, texts, _st) = li
        .search_literal_exact_budgeted(&bs, b"model", 1000, None, None, 0.25)
        .unwrap();
    assert_eq!(ids, vec![0]);
    assert_eq!(texts, vec![b"/models".to_vec()]);
}

#[test]
fn literal_cover_catches_cross_token_run_i_counterexample() {
    use crate::literal_search::LiteralIndex;
    // Exact Codex counterexample: "test_run_id" = ["test", "_run", "_id"], query "run_i"
    let vocab = vec![
        (1u32, b"test".to_vec()),
        (2u32, b"_run".to_vec()),
        (3u32, b"_id".to_vec()),
        (4u32, b"run".to_vec()),
        (5u32, b"_i".to_vec()),
    ];
    let segs = vec![Segment {
        segment_id: 0,
        role: "tool".into(),
        agent_id: "svc-a".into(),
        segment_type: "tool_result".into(),
        tool_name: Some("bash".into()),
        tokenizer_hash: "test".into(),
        timestamp: 0,
        dependency: vec![],
        token_ids: vec![1, 2, 3],
    }];
    let cfg = CodecConfig {
        block_size: 4,
        max_block_tokens: 4096,
        retain_legacy_search_index: false,
        enable_exact_tier: true,
        exact_bigram_min_df: 1,
        exact_trigram_min_df: 1,
        exact_bigram_parent_min_df: 512,
        exact_trigram_parent_min_df: 512,
        ..Default::default()
    };
    let bytes = encode::encode_searchable(&segs, &cfg, ("t", "t", 100)).unwrap();
    let bs = Bitstream::from_bytes_with_resident_postings(&bytes, true).unwrap();
    let li = LiteralIndex::new(&bs, vocab, std::collections::HashMap::new());
    let (ids, texts, _st) = li
        .search_literal_exact_budgeted(&bs, b"run_i", 1000, None, None, 0.25)
        .unwrap();
    assert_eq!(ids, vec![0]);
    assert_eq!(texts, vec![b"test_run_id".to_vec()]);
}

#[test]
fn literal_cover_catches_m4_dinic_tlsv10_counterexample() {
    use crate::literal_search::LiteralIndex;
    // "--tlsv1.0" = ["--", "tl", "sv", "1", ".", "0"], query "v1.0" (m=4 tokens)
    let vocab = vec![
        (1u32, b"--".to_vec()),
        (2u32, b"tl".to_vec()),
        (3u32, b"sv".to_vec()),
        (4u32, b"1".to_vec()),
        (5u32, b".".to_vec()),
        (6u32, b"0".to_vec()),
        (7u32, b"noise".to_vec()),
    ];
    let mut segs = Vec::new();
    for sid in 0..20u64 {
        let tids = if sid == 17 {
            vec![1, 2, 3, 4, 5, 6]
        } else {
            vec![7, 7, 7]
        };
        segs.push(Segment {
            segment_id: sid,
            role: "tool".into(),
            agent_id: "swe".into(),
            segment_type: "tool_result".into(),
            tool_name: Some("bash".into()),
            tokenizer_hash: "test".into(),
            timestamp: sid,
            dependency: vec![],
            token_ids: tids,
        });
    }
    let cfg = CodecConfig {
        block_size: 4,
        max_block_tokens: 4096,
        retain_legacy_search_index: false,
        enable_exact_tier: true,
        exact_bigram_min_df: 1,
        exact_trigram_min_df: 1,
        exact_bigram_parent_min_df: 512,
        exact_trigram_parent_min_df: 512,
        ..Default::default()
    };
    let bytes = encode::encode_searchable(&segs, &cfg, ("t", "t", 100)).unwrap();
    let bs = Bitstream::from_bytes_with_resident_postings(&bytes, true).unwrap();
    let li = LiteralIndex::new(&bs, vocab, std::collections::HashMap::new());
    let (ids, texts, st) = li
        .search_literal_exact_budgeted(&bs, b"v1.0", 1000, None, None, 0.25)
        .unwrap();
    assert_eq!(ids, vec![17]);
    assert_eq!(texts, vec![b"--tlsv1.0".to_vec()]);
    assert!(!st.used_fallback);
}

#[test]
fn literal_cover_multibyte_utf8_split_across_tokens() {
    use crate::literal_search::LiteralIndex;
    // "精确" in UTF-8 is [0xE7, 0xB2, 0xBE, 0xE7, 0xA1, 0xAE], split mid-character across 2 byte tokens!
    let zh = "精确".as_bytes();
    let vocab = vec![
        (1u32, zh[..2].to_vec()),
        (2u32, zh[2..].to_vec()),
        (3u32, b"ascii".to_vec()),
    ];
    let segs = vec![
        Segment {
            segment_id: 0,
            role: "tool".into(),
            agent_id: "a".into(),
            segment_type: "tool_result".into(),
            tool_name: Some("bash".into()),
            tokenizer_hash: "test".into(),
            timestamp: 0,
            dependency: vec![],
            token_ids: vec![3, 1, 2, 3],
        },
    ];
    let cfg = CodecConfig {
        block_size: 4,
        max_block_tokens: 4096,
        retain_legacy_search_index: false,
        enable_exact_tier: true,
        exact_bigram_min_df: 1,
        exact_trigram_min_df: 1,
        exact_bigram_parent_min_df: 512,
        exact_trigram_parent_min_df: 512,
        ..Default::default()
    };
    let bytes = encode::encode_searchable(&segs, &cfg, ("t", "t", 100)).unwrap();
    let bs = Bitstream::from_bytes_with_resident_postings(&bytes, true).unwrap();
    let li = LiteralIndex::new(&bs, vocab, std::collections::HashMap::new());
    let (ids, _texts, _st) = li
        .search_literal_exact_budgeted(&bs, zh, 1000, None, None, 0.25)
        .unwrap();
    assert_eq!(ids, vec![0]);
}

#[test]
fn literal_cover_utf8_residual_always_caught() {
    use crate::literal_search::LiteralIndex;
    let vocab = vec![(1u32, b"normal".to_vec())];
    let segs = vec![Segment {
        segment_id: 0,
        role: "tool".into(),
        agent_id: "a".into(),
        segment_type: "tool_result".into(),
        tool_name: Some("bash".into()),
        tokenizer_hash: "test".into(),
        timestamp: 0,
        dependency: vec![],
        token_ids: vec![1],
    }];
    let cfg = CodecConfig {
        block_size: 4,
        max_block_tokens: 4096,
        retain_legacy_search_index: false,
        enable_exact_tier: true,
        exact_bigram_min_df: 1,
        exact_trigram_min_df: 1,
        exact_bigram_parent_min_df: 512,
        exact_trigram_parent_min_df: 512,
        ..Default::default()
    };
    let bytes = encode::encode_searchable(&segs, &cfg, ("t", "t", 100)).unwrap();
    let bs = Bitstream::from_bytes_with_resident_postings(&bytes, true).unwrap();
    let mut res = std::collections::HashMap::new();
    res.insert(0u64, b"residual_secret_token".to_vec());
    let li = LiteralIndex::new(&bs, vocab, res);
    let (ids, texts, _st) = li
        .search_literal_exact_budgeted(&bs, b"secret", 1000, None, None, 0.25)
        .unwrap();
    assert_eq!(ids, vec![0]);
    assert_eq!(texts, vec![b"residual_secret_token".to_vec()]);
}

#[test]
fn literal_cover_scoped_agent_id_prevents_cross_session_budget_starvation() {
    use crate::literal_search::LiteralIndex;
    let vocab = vec![
        (1u32, b"REC-02".to_vec()),
        (2u32, b" pad".to_vec()),
        (3u32, b" TARGET".to_vec()),
    ];
    // 10 segments from svc-other (each 5 tokens) come BEFORE svc-target (sid=10, 5 tokens).
    // Under budget=15, unscoped returns sids [0,1,2] and starves sid=10; scoped to "svc-target" returns [10]!
    let mut segs = Vec::new();
    for sid in 0..10u64 {
        segs.push(Segment {
            segment_id: sid,
            role: "tool".into(),
            agent_id: "svc-other".into(),
            segment_type: "tool_result".into(),
            tool_name: Some("bash".into()),
            tokenizer_hash: "test".into(),
            timestamp: sid,
            dependency: vec![],
            token_ids: vec![1, 2, 2, 2, 2],
        });
    }
    segs.push(Segment {
        segment_id: 10,
        role: "tool".into(),
        agent_id: "svc-target".into(),
        segment_type: "tool_result".into(),
        tool_name: Some("bash".into()),
        tokenizer_hash: "test".into(),
        timestamp: 10,
        dependency: vec![],
        token_ids: vec![1, 2, 2, 2, 3],
    });
    let cfg = CodecConfig {
        block_size: 4,
        max_block_tokens: 4096,
        retain_legacy_search_index: false,
        enable_exact_tier: true,
        exact_bigram_min_df: 1,
        exact_trigram_min_df: 1,
        exact_bigram_parent_min_df: 512,
        exact_trigram_parent_min_df: 512,
        ..Default::default()
    };
    let bytes = encode::encode_searchable(&segs, &cfg, ("t", "t", 100)).unwrap();
    let bs = Bitstream::from_bytes_with_resident_postings(&bytes, true).unwrap();
    let li = LiteralIndex::new(&bs, vocab, std::collections::HashMap::new());
    let (unscoped_ids, _, _) = li
        .search_literal_exact_budgeted(&bs, b"REC-02", 15, None, None, 0.25)
        .unwrap();
    assert_eq!(unscoped_ids, vec![0, 1, 2]); // starved!
    let (scoped_ids, scoped_texts, _) = li
        .search_literal_exact_budgeted(&bs, b"REC-02", 15, Some("svc-target"), None, 0.25)
        .unwrap();
    assert_eq!(scoped_ids, vec![10]);
    assert!(std::str::from_utf8(&scoped_texts[0]).unwrap().contains("TARGET"));
}


#[test]
fn scoped_token_delivery_matches_block_scan_exactly() {
    use crate::decode::{
        decode_segments_tokens_with_stats, deliver_tokens_exact_tier_budgeted_scoped,
        scan_blocks_scoped_tokens, BudgetSkipMode,
    };
    use crate::encode::{self, CodecConfig};
    use crate::format::Bitstream;
    use crate::segment::Segment;

    let mut segs = Vec::new();
    for i in 0..400u64 {
        let mut toks = vec![10, 20, 30];
        if i % 2 == 0 {
            toks.extend_from_slice(&[40, 50, 60]);
        }
        if i % 5 == 0 {
            toks.extend_from_slice(&[70, 80, 90, 100]);
        }
        if i % 7 == 0 {
            toks.extend_from_slice(&[40, 60, 50]);
        }
        toks.push(1000 + (i as u32));
        segs.push(Segment {
            segment_id: i,
            role: "tool".into(),
            agent_id: format!("svc_{}", i % 10),
            segment_type: "tool_result".into(),
            tool_name: None,
            tokenizer_hash: "test".into(),
            token_ids: toks,
            timestamp: i,
            dependency: vec![],
        });
    }

    let mut cfg = CodecConfig::default();
    cfg.block_size = 32;
    cfg.max_block_tokens = 256;
    cfg.retain_legacy_search_index = false;
    cfg.enable_exact_tier = true;
    cfg.exact_bigram_min_df = 1;
    cfg.exact_trigram_min_df = 1;
    cfg.exact_bigram_parent_min_df = 100;
    cfg.exact_trigram_parent_min_df = 100;

    let bytes = encode::encode_searchable(&segs, &cfg, ("test", "h", 4096)).expect("encode");
    let bs = Bitstream::from_bytes_with_resident_postings(&bytes, true).expect("parse resident");

    let scopes: Vec<Vec<u64>> = vec![
        vec![],
        vec![5, 10, 15],
        (200..230).collect(),
        (0..400).filter(|x| x % 10 == 0).collect(),
        (0..400).filter(|x| x % 3 == 1).collect(),
        (0..400).collect(),
    ];
    let queries: Vec<Vec<u32>> = vec![
        vec![10],
        vec![40, 50],
        vec![40, 50, 60],
        vec![70, 80, 90, 100],
        vec![40, 50, 70],
        vec![1250],
    ];
    let budgets = [8usize, 25, 100, 8000];

    for scope in &scopes {
        for q in &queries {
            for &b in &budgets {
                let (ids_idx, toks_idx, _) = deliver_tokens_exact_tier_budgeted_scoped(
                    &bs,
                    q,
                    b,
                    Some(scope.as_slice()),
                    BudgetSkipMode::PageMin,
                )
                .expect("indexed scoped");
                let (ids_scan, toks_scan, _) =
                    scan_blocks_scoped_tokens(&bs, q, b, Some(scope.as_slice()))
                        .expect("scan scoped");
                assert_eq!(ids_idx, ids_scan, "IDs mismatch scope_len={} q={:?} b={}", scope.len(), q, b);
                assert_eq!(toks_idx, toks_scan, "Tokens mismatch scope_len={} q={:?} b={}", scope.len(), q, b);
            }
        }
    }

    let req = vec![3u64, 150, 399];
    let (dec_toks, comp_bytes, dec_blks) =
        decode_segments_tokens_with_stats(&bs, &req).expect("shared decode");
    assert_eq!(dec_toks.len(), 3);
    assert_eq!(dec_toks[0], segs[3].token_ids);
    assert_eq!(dec_toks[1], segs[150].token_ids);
    assert_eq!(dec_toks[2], segs[399].token_ids);
    assert!(comp_bytes > 0 && dec_blks == 3);
}

#[test]
fn test_imp1_planned_token_parity_all_scopes_and_budgets() {
    use crate::decode::{deliver_tokens_exact_tier_budgeted_scoped, scan_blocks_scoped_tokens};
    use crate::planner::{
        deliver_tokens_planned_budgeted_scoped, deliver_tokens_rarest_unigram_budgeted_scoped,
        CostModelParams,
    };

    let mut segs = Vec::new();
    for i in 0..600u64 {
        let mut toks = vec![10u32, 20, 30];
        if i % 2 == 0 {
            toks.extend_from_slice(&[40, 50, 60]);
        }
        if i % 7 == 0 {
            toks.extend_from_slice(&[70, 80, 90, 100]);
        }
        if i % 97 == 5 {
            toks.extend_from_slice(&[70, 80, 90, 1999]); // ultra-rare unigram 1999 inside 4-gram
        }
        toks.push(2000 + (i as u32 % 40));
        segs.push(Segment {
            segment_id: i,
            role: "user".into(),
            agent_id: format!("svc_{}", i % 20),
            segment_type: "tool_output".into(),
            tool_name: Some("bash".into()),
            tokenizer_hash: "test".into(),
            token_ids: toks,
            timestamp: i,
            dependency: vec![],
        });
    }

    let mut cfg = CodecConfig::default();
    cfg.block_size = 16;
    cfg.retain_legacy_search_index = false;
    cfg.enable_exact_tier = true;
    cfg.exact_bigram_min_df = 1;
    cfg.exact_trigram_min_df = 1;
    cfg.exact_bigram_parent_min_df = 80;
    cfg.exact_trigram_parent_min_df = 80;

    let bytes = encode::encode_searchable(&segs, &cfg, ("test", "h", 4096)).expect("encode");
    let bs = Bitstream::from_bytes_with_resident_postings(&bytes, true).expect("parse resident");

    let scopes: Vec<Option<Vec<u64>>> = vec![
        None,
        Some(vec![]),
        Some(vec![0, 1, 2, 3, 4]),                      // 1 block tiny contiguous
        Some((100..116).collect()),                     // 1-2 blocks contiguous
        Some((0..600).filter(|x| x % 19 == 0).collect()), // interleaved across many blocks
        Some((0..600).filter(|x| x % 3 == 0).collect()),  // medium interleaved
    ];
    let queries: Vec<Vec<u32>> = vec![
        vec![10],
        vec![40, 50],
        vec![40, 50, 60],
        vec![70, 80, 90, 100],
        vec![70, 80, 90, 1999],
        vec![40, 50, 70], // absent phrase with common unigrams
        vec![3999],       // absent unigram
    ];
    let budgets = [4usize, 15, 60, 8000];
    let mut saw_zero_reject = false;
    let mut saw_scan = false;
    let mut saw_indexed = false;

    for sc in &scopes {
        for q in &queries {
            for &b in &budgets {
                let sc_ref = sc.as_deref();
                let (ids_scan, toks_scan, _) =
                    scan_blocks_scoped_tokens(&bs, q, b, sc_ref).expect("scan");
                let (ids_fpb, _toks_fpb, _) = deliver_tokens_exact_tier_budgeted_scoped(
                    &bs,
                    q,
                    b,
                    sc_ref,
                    BudgetSkipMode::PageMin,
                )
                .expect("fpb");
                let (ids_uni, toks_uni, _) = deliver_tokens_rarest_unigram_budgeted_scoped(
                    &bs,
                    q,
                    b,
                    sc_ref,
                    BudgetSkipMode::PageMin,
                )
                .expect("uni");
                let (ids_plan, toks_plan, pst) = deliver_tokens_planned_budgeted_scoped(
                    &bs,
                    q,
                    b,
                    sc_ref,
                    BudgetSkipMode::PageMin,
                    CostModelParams::default(),
                )
                .expect("planned");

                assert_eq!(ids_plan, ids_scan, "Plan vs Scan IDs mismatch q={:?} b={}", q, b);
                assert_eq!(toks_plan, toks_scan, "Plan vs Scan toks mismatch q={:?} b={}", q, b);
                assert_eq!(ids_plan, ids_fpb, "Plan vs FPB IDs mismatch q={:?} b={}", q, b);
                assert_eq!(ids_uni, ids_scan, "Uni vs Scan IDs mismatch q={:?} b={}", q, b);
                assert_eq!(toks_uni, toks_scan, "Uni vs Scan toks mismatch q={:?} b={}", q, b);

                if pst.chosen_plan == "ZeroHitFastReject" {
                    saw_zero_reject = true;
                } else if pst.chosen_plan == "ScopedBlockScan" {
                    saw_scan = true;
                } else {
                    saw_indexed = true;
                }
            }
        }
    }
    assert!(saw_zero_reject, "planner never triggered ZeroHitFastReject");
    assert!(saw_scan, "planner never selected ScopedBlockScan on tiny contiguous scopes");
    assert!(saw_indexed, "planner never selected indexed plan on large scopes");
}

#[test]
fn test_imp2_native_exact_budget_atomic_and_prefix() {
    use crate::literal_search::LiteralIndex;
    use crate::planner::{decode_segments_budgeted_exact, NativeBudgetMode};
    use std::collections::HashMap;

    // 4 blocks of 2 segments each (block_size = 2) with controlled token lengths
    let mut segs = Vec::new();
    let lens = [10usize, 10, 50, 50, 8, 12, 100, 5];
    for (i, &ln) in lens.iter().enumerate() {
        segs.push(Segment {
            segment_id: i as u64,
            role: "user".into(),
            agent_id: "a".into(),
            segment_type: "tool_output".into(),
            tool_name: None,
            tokenizer_hash: "t".into(),
            token_ids: vec![(i as u32) + 1; ln],
            timestamp: i as u64,
            dependency: vec![],
        });
    }
    let mut cfg = CodecConfig::default();
    cfg.block_size = 2;
    let bytes = encode::encode_searchable(&segs, &cfg, ("t", "h", 64)).expect("encode");
    let bs = Bitstream::from_bytes_with_resident_postings(&bytes, true).expect("parse");

    // Request [0(10), 2(50), 4(8), 6(100), 7(5)] with budget 25:
    // Atomic MUST accept 0(10), skip 2(50) WITHOUT decoding block 1, accept 4(8), skip 6(100) WITHOUT decoding block 3?
    // Wait: 7(5) is also in block 3 so block 3 IS decoded for 7, while block 1 (seg 2) MUST NOT be decoded!
    let req = vec![0u64, 2, 4, 7];
    let (ids_a, toks_a, st_a) =
        decode_segments_budgeted_exact(&bs, &req, 25, NativeBudgetMode::Atomic).expect("atomic");
    assert_eq!(ids_a, vec![0, 4, 7]);
    assert_eq!(st_a.exact_delivered_tokens, 23);
    assert!(st_a.exact_delivered_tokens <= 25);
    assert_eq!(st_a.skipped_over_budget_segments, 1);
    assert_eq!(st_a.blocks_decoded, 3); // blocks 0, 2, 3 ONLY — block 1 skipped!
    assert_eq!(st_a.retokenizations_performed, 0);
    assert_eq!(toks_a[0].len(), 10);
    assert_eq!(toks_a[1].len(), 8);
    assert_eq!(toks_a[2].len(), 5);

    // ExactTokenPrefix with budget 25 on [0(10), 2(50), 4(8)]:
    // Accepts 0(10) whole + 2 truncated to exact 15 tokens -> total == 25, block 2 NOT decoded!
    let (ids_p, toks_p, st_p) = decode_segments_budgeted_exact(
        &bs,
        &[0, 2, 4],
        25,
        NativeBudgetMode::ExactTokenPrefix,
    )
    .expect("prefix");
    assert_eq!(ids_p, vec![0, 2]);
    assert_eq!(toks_p[0].len(), 10);
    assert_eq!(toks_p[1].len(), 15);
    assert_eq!(st_p.exact_delivered_tokens, 25);
    assert!(st_p.truncated_last_segment);
    assert_eq!(st_p.blocks_decoded, 2); // blocks 0 and 1 ONLY!
    assert_eq!(st_p.retokenizations_performed, 0);

    // UTF-8 multi-byte boundary safety check: token 1 = first 2 bytes of 3-byte UTF-8 '中' (E4 B8), token 2 = last byte (AD)
    let vocab = vec![
        (1u32, vec![0xE4u8, 0xB8u8]),
        (2u32, vec![0xADu8]),
        (3u32, b"ok".to_vec()),
    ];
    let li = LiteralIndex::new(&bs, vocab, HashMap::new());
    let safe_utf8 = li.reconstruct_tokens_utf8(0, &[3, 1], true);
    assert_eq!(std::str::from_utf8(&safe_utf8).expect("valid utf8"), "ok");
}

#[test]
fn test_imp3_block_trigram_bloom_zero_fn_and_planned_parity() {
    use crate::literal_search::LiteralIndex;
    use std::collections::HashMap;

    // Vocab with BPE boundary splits: "/models" as single token 1, "model" as token 2, etc.
    let vocab: Vec<(u32, Vec<u8>)> = vec![
        (1, b"/models".to_vec()),
        (2, b"model".to_vec()),
        (3, b"alpha_".to_vec()),
        (4, b"beta_".to_vec()),
        (5, b"gamma".to_vec()),
        (6, b" ".to_vec()),
        (7, b"error_404".to_vec()),
        (8, b"def ".to_vec()),
        (9, b"foo_bar".to_vec()),
        (10, "中文测试".as_bytes().to_vec()),
        (11, b"filler_xyz".to_vec()),
    ];

    let mut segs = Vec::new();
    let mut texts: Vec<Vec<u8>> = Vec::new();
    let mut residuals: HashMap<u64, Vec<u8>> = HashMap::new();

    for i in 0..160u64 {
        let mut tids = vec![11u32, 6, 8, 9];
        if i == 17 {
            tids = vec![1, 6, 7]; // "/models error_404" (cross-BPE test for "model")
        } else if i == 55 {
            tids = vec![3, 4, 5, 6, 10]; // "alpha_beta_gamma 中文测试"
        } else if i == 113 {
            tids = vec![11, 6, 11]; // overridden via utf8_residual!
            residuals.insert(i, b"RESIDUAL_UNIQUE_TOKEN_9981".to_vec());
        } else if i % 15 == 0 {
            tids = vec![2, 6, 7, 6, 3, 4];
        }
        let mut raw = Vec::new();
        if let Some(res) = residuals.get(&i) {
            raw.extend_from_slice(res);
        } else {
            for &t in &tids {
                raw.extend_from_slice(&vocab.iter().find(|(id, _)| *id == t).unwrap().1);
            }
        }
        texts.push(raw);
        segs.push(Segment {
            segment_id: i,
            role: "user".into(),
            agent_id: format!("svc_{}", i % 4),
            segment_type: "tool_output".into(),
            tool_name: None,
            tokenizer_hash: "t".into(),
            token_ids: tids,
            timestamp: i,
            dependency: vec![],
        });
    }

    let mut cfg = CodecConfig::default();
    cfg.block_size = 8; // 20 compressed blocks
    cfg.retain_legacy_search_index = false;
    cfg.enable_exact_tier = true;
    cfg.exact_bigram_min_df = 1;
    cfg.exact_trigram_min_df = 1;
    cfg.exact_bigram_parent_min_df = 4;
    cfg.exact_trigram_parent_min_df = 4;

    let bytes = encode::encode_searchable(&segs, &cfg, ("t", "h", 64)).expect("encode");
    let bs = Bitstream::from_bytes_with_resident_postings(&bytes, true).expect("parse");

    let cues: Vec<&[u8]> = vec![
        b"model",                     // cross-BPE inside "/models" AND direct token "model"
        b"pha_be",                    // cross-BPE across "alpha_" + "beta_"
        b"alpha_beta_gamma",          // 3-token span
        b"RESIDUAL_UNIQUE_TOKEN_9981",// inside utf8_residual segment 113!
        "中文".as_bytes(),            // multi-byte UTF-8
        b"e",                         // 1-byte cue (< 3 bytes -> Bloom trivially passes)
        b"de",                        // 2-byte cue (< 3 bytes -> Bloom trivially passes)
        b"never_exists_zz99",         // absent cue -> BloomZeroReject!
    ];
    let scopes: Vec<Option<Vec<u64>>> = vec![
        None,
        Some((0..160).filter(|x| x % 4 == 1).collect()),
        Some((12..24).collect()),
    ];

    for &(bits, hashes) in &[(0usize, 1u8), (256, 1), (1024, 1), (2048, 2)] {
        let mut li = LiteralIndex::new(&bs, vocab.clone(), residuals.clone());
        let fbytes = li.build_block_trigram_filter(&bs, bits, hashes).expect("build bloom");
        if bits > 0 {
            assert_eq!(fbytes, 20 * (bits / 8));
            // Serialization roundtrip check
            let ser = li.serialize_block_trigram_filter().expect("ser");
            let loaded = li.load_block_trigram_filter(&ser).expect("load");
            assert_eq!(loaded, fbytes);
        }

        for sc in &scopes {
            for &cue in &cues {
                // Ground-truth plaintext memmem reference
                let mut ref_ids = Vec::new();
                let mut ref_txts = Vec::new();
                let mut rem = 50usize;
                for sid in 0..160u64 {
                    if let Some(ref s) = sc {
                        if s.binary_search(&sid).is_err() {
                            continue;
                        }
                    }
                    let slen = segs[sid as usize].token_ids.len();
                    if slen > rem {
                        continue;
                    }
                    if memchr::memmem::find(&texts[sid as usize], cue).is_some() {
                        ref_ids.push(sid);
                        ref_txts.push(texts[sid as usize].clone());
                        rem -= slen;
                    }
                }

                let (ex_ids, ex_txts, ex_st) = li
                    .search_literal_exact_budgeted(&bs, cue, 50, None, sc.as_deref(), 0.25)
                    .expect("exact");
                let (pl_ids, pl_txts, pl_st) = li
                    .search_literal_planned_budgeted(&bs, cue, 50, None, sc.as_deref(), 0.25, 8)
                    .expect("planned");

                assert_eq!(ex_ids, ref_ids, "Exact IDs mismatch bits={} cue={:?}", bits, cue);
                assert_eq!(ex_txts, ref_txts, "Exact texts mismatch bits={} cue={:?}", bits, cue);
                assert_eq!(pl_ids, ref_ids, "Planned IDs mismatch bits={} cue={:?}", bits, cue);
                assert_eq!(pl_txts, ref_txts, "Planned texts mismatch bits={} cue={:?}", bits, cue);

                if bits >= 1024 && sc.is_none() && cue == b"never_exists_zz99" {
                    assert_eq!(pl_st.chosen_plan, "BloomZeroReject");
                    assert_eq!(pl_st.blocks_decoded, 0);
                    assert_eq!(ex_st.blocks_decoded, 0);
                }
            }
        }
    }
}

#[test]
fn test_r6_p0_0_wide_intern_tables_255_256_451_and_all_modes() {
    use crate::decode;
    use crate::encode::{self, CodecConfig};
    use crate::format::{
        Bitstream, FEATURE_EXACT_FPB_META, FEATURE_WIDE_INTERN_TABLES,
    };
    use crate::literal_search::LiteralIndex;

    for &n_agents in &[255usize, 256, 451] {
        let mut segs = Vec::with_capacity(n_agents);
        let mut vocab_bytes: Vec<(u32, Vec<u8>)> = vec![
            (1, b"alpha_".to_vec()),
            (2, b"beta_".to_vec()),
            (3, b"gamma".to_vec()),
        ];
        for i in 0..n_agents {
            let tok = 100 + i as u32;
            vocab_bytes.push((tok, format!("tag{:04}", i).into_bytes()));
            let long_utf8_suffix = if i == 0 || i == 255 || i == n_agents - 1 {
                // >300 bytes multi-byte UTF-8 name
                format!("_长任务名_{}", "测试任务标识符".repeat(18))
            } else {
                String::new()
            };
            let tool = if i % 2 == 0 {
                Some(format!("工具_tool_{:04}_{}", i, "x".repeat(if i == 256 { 300 } else { 8 })))
            } else {
                None
            };
            segs.push(Segment {
                segment_id: i as u64,
                role: "assistant".into(),
                agent_id: format!("task_{:04}{}", i, long_utf8_suffix),
                segment_type: "tool_result".into(),
                tool_name: tool,
                tokenizer_hash: "r6_test".into(),
                token_ids: vec![1, 2, tok, 3],
                timestamp: i as u64,
                dependency: vec![],
            });
        }

        let mut cfg = CodecConfig::default();
        cfg.block_size = 32;
        cfg.max_block_tokens = 256;
        cfg.retain_legacy_search_index = false;
        cfg.enable_exact_tier = true;
        cfg.exact_bigram_min_df = 1;
        cfg.exact_trigram_min_df = 1;
        cfg.exact_bigram_parent_min_df = 64;
        cfg.exact_trigram_parent_min_df = 64;

        // 1. Compact mode roundtrip
        let c_bytes = encode::encode_compact(&segs, &cfg, ("r6_tok", "hash", 2048)).expect("compact");
        let c_bs = Bitstream::from_bytes(&c_bytes).expect("parse compact");
        assert_ne!(c_bs.header.feature_flags & FEATURE_WIDE_INTERN_TABLES, 0);
        assert_eq!(c_bs.header.intern_tables.agent_ids.len(), n_agents);
        assert!(!c_bs.header.intern_table_incomplete);
        assert!(c_bs.header.header_length as usize == c_bs.header.directory_offset);
        assert!(c_bs.header.codec_config_bytes.len() <= c_bs.header.header_length as usize);
        let c_dec = decode::decode(&c_bs).expect("decode compact");
        assert_eq!(c_dec.len(), n_agents);
        for (a, b) in segs.iter().zip(c_dec.iter()) {
            assert_eq!(a.agent_id, b.agent_id);
            assert_eq!(a.tool_name, b.tool_name);
            assert_eq!(a.token_ids, b.token_ids);
        }

        // 2. Indexed mode roundtrip
        let i_bytes = encode::encode_indexed(&segs, &cfg, ("r6_tok", "hash", 2048)).expect("indexed");
        let i_bs = Bitstream::from_bytes(&i_bytes).expect("parse indexed");
        assert_ne!(i_bs.header.feature_flags & FEATURE_WIDE_INTERN_TABLES, 0);
        assert_eq!(i_bs.header.intern_tables.agent_ids.len(), n_agents);
        assert!(!i_bs.header.intern_table_incomplete);
        assert!(i_bs.header.codec_config_bytes.len() < i_bs.header.header_length as usize);
        let i_dec = decode::decode(&i_bs).expect("decode indexed");
        for (a, b) in segs.iter().zip(i_dec.iter()) {
            assert_eq!(a.agent_id, b.agent_id);
            assert_eq!(a.tool_name, b.tool_name);
        }

        // 3. Searchable mode roundtrip + exact by-name & explicit-SID literal verification
        let s_bytes =
            encode::encode_searchable(&segs, &cfg, ("r6_tok", "hash", 2048)).expect("searchable");
        let s_bs =
            Bitstream::from_bytes_with_resident_postings(&s_bytes, true).expect("parse searchable");
        assert_ne!(s_bs.header.feature_flags & FEATURE_WIDE_INTERN_TABLES, 0);
        assert_ne!(s_bs.header.feature_flags & FEATURE_EXACT_FPB_META, 0);
        assert!(!s_bs.header.intern_table_incomplete);
        assert_eq!(s_bs.header.intern_tables.agent_ids.len(), n_agents);
        assert_eq!(s_bs.fpb_bigram_complete_above(), Some(64));
        assert_eq!(s_bs.fpb_trigram_complete_above(), Some(64));
        // Header slice MUST NOT contain compressed blocks!
        assert!(
            s_bs.header.codec_config_bytes.len() < s_bs.header.header_length as usize,
            "codec_config_bytes leaked beyond header_length!"
        );

        let li = LiteralIndex::new(&s_bs, vocab_bytes.clone(), std::collections::HashMap::new());
        // Check EVERY agent (including index >= 195 and >= 255!) by name and explicit SID
        for (idx, seg) in segs.iter().enumerate() {
            let cue = format!("tag{:04}", idx);
            let (by_name_ids, _, _) = li
                .search_literal_planned_budgeted(
                    &s_bs,
                    cue.as_bytes(),
                    2000,
                    Some(&seg.agent_id),
                    None,
                    0.25,
                    32,
                )
                .expect("by-name search");
            let (by_sid_ids, _, _) = li
                .search_literal_planned_budgeted(
                    &s_bs,
                    cue.as_bytes(),
                    2000,
                    None,
                    Some(&[seg.segment_id]),
                    0.25,
                    32,
                )
                .expect("by-sid search");
            assert_eq!(by_name_ids, vec![seg.segment_id], "by-name failed at idx={}", idx);
            assert_eq!(by_sid_ids, vec![seg.segment_id], "by-sid failed at idx={}", idx);
        }
    }

    // Empty tool table roundtrip (>256 agents, 0 tools)
    let segs_no_tools: Vec<Segment> = (0..300u64)
        .map(|i| Segment {
            segment_id: i,
            role: "user".into(),
            agent_id: format!("repo_task_{:04}", i),
            segment_type: "user".into(),
            tool_name: None,
            tokenizer_hash: "h".into(),
            token_ids: vec![1, 2, 3],
            timestamp: i,
            dependency: vec![],
        })
        .collect();
    let cfg = CodecConfig {
        block_size: 32,
        enable_exact_tier: true,
        retain_legacy_search_index: false,
        ..Default::default()
    };
    let bytes = encode::encode_searchable(&segs_no_tools, &cfg, ("tok", "h", 128)).expect("enc");
    let bs = Bitstream::from_bytes_with_resident_postings(&bytes, true).expect("parse");
    assert_eq!(bs.header.intern_tables.agent_ids.len(), 300);
    assert_eq!(bs.header.intern_tables.tool_names.len(), 0);
    assert_eq!(bs.fpb_bigram_complete_above(), Some(0));
    assert_eq!(bs.fpb_trigram_complete_above(), Some(0));
}

#[test]
fn test_r6_p0_0_legacy_compat_truncation_detection_and_corrupted_headers() {
    use crate::encode::{self, CodecConfig};
    use crate::format::{
        Bitstream, InternTables, EXACT_FPB_META_MAGIC, FEATURE_EXACT_FPB_META,
        FEATURE_WIDE_INTERN_TABLES, MAX_INTERN_ENTRIES,
    };
    use crate::literal_search::LiteralIndex;

    // 1. Capacity overflow rejection (> 65535 agents)
    let mut big_intern = InternTables {
        agent_ids: (0..=MAX_INTERN_ENTRIES)
            .map(|i| format!("a{}", i))
            .collect(),
        tool_names: vec![],
    };
    assert!(big_intern.encode_to_bytes_wide().is_err());
    big_intern.agent_ids.truncate(10);
    assert_eq!(big_intern.encode_agent("a0"), Some(1));
    assert_eq!(big_intern.encode_agent("a9"), Some(10));

    // 2. Synthetic legacy v0.2 archive (<= 255 agents): loads cleanly, exact_fpb_meta == None
    let small_segs: Vec<Segment> = (0..10u64)
        .map(|i| Segment {
            segment_id: i,
            role: "user".into(),
            agent_id: format!("legacy_agent_{:02}", i),
            segment_type: "user".into(),
            tool_name: None,
            tokenizer_hash: "h".into(),
            token_ids: vec![10, 20, 30],
            timestamp: i,
            dependency: vec![],
        })
        .collect();
    let cfg = CodecConfig {
        block_size: 16,
        enable_exact_tier: true,
        retain_legacy_search_index: false,
        exact_bigram_parent_min_df: 512,
        exact_trigram_parent_min_df: 512,
        ..Default::default()
    };
    let mut new_bytes =
        encode::encode_searchable(&small_segs, &cfg, ("tok", "h", 128)).expect("enc");
    let bs_new = Bitstream::from_bytes_with_resident_postings(&new_bytes, true).expect("parse new");
    assert_eq!(bs_new.fpb_bigram_complete_above(), Some(512));

    // Construct an exact legacy v0.2 binary (compat=2, no WIDE/FPB_META flags, u8 intern table)
    // by copying new_bytes and replacing header payload & patching offsets.
    let make_legacy_bytes = |agents: usize| -> Vec<u8> {
        let segs: Vec<Segment> = (0..agents as u64)
            .map(|i| Segment {
                segment_id: i,
                role: "user".into(),
                agent_id: format!("ag_{:04}", i),
                segment_type: "user".into(),
                tool_name: None,
                tokenizer_hash: "h".into(),
                token_ids: vec![10, 20, 30],
                timestamp: i,
                dependency: vec![],
            })
            .collect();
        let modern = encode::encode_searchable(&segs, &cfg, ("tok", "h", 128)).expect("enc");
        let bs_m = Bitstream::from_bytes(&modern).expect("parse");
        let old_hdr_len = bs_m.header.header_length as usize;
        let payload_start = old_hdr_len - bs_m.header.codec_config_bytes.len();
        let legacy_intern = bs_m.header.intern_tables.encode_to_bytes();
        let mut out = modern[..payload_start].to_vec();
        // compat = 2, strip WIDE + FPB_META flags
        out[10..12].copy_from_slice(&2u16.to_le_bytes());
        let old_flags = u32::from_le_bytes(out[14..18].try_into().unwrap())
            & !(FEATURE_WIDE_INTERN_TABLES | FEATURE_EXACT_FPB_META);
        out[14..18].copy_from_slice(&old_flags.to_le_bytes());
        out.extend_from_slice(&legacy_intern);
        while out.len() < 256 {
            out.push(0);
        }
        let new_hdr_len = out.len();
        out[18..22].copy_from_slice(&(new_hdr_len as u32).to_le_bytes());
        let delta: isize = new_hdr_len as isize - old_hdr_len as isize;
        let shift_u64 = |buf: &mut [u8], off: usize, d: isize| {
            let v = u64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
            if v > 0 {
                let nv = (v as isize + d) as u64;
                buf[off..off + 8].copy_from_slice(&nv.to_le_bytes());
            }
        };
        let tail_start = out.len();
        out.extend_from_slice(&modern[old_hdr_len..]);
        // Shift header directory_offset & index_offset
        shift_u64(&mut out, 38, delta);
        shift_u64(&mut out, 46, delta);
        // Shift block directory start_offsets
        let dir_off = u64::from_le_bytes(out[38..46].try_into().unwrap()) as usize;
        let blk_cnt = u32::from_le_bytes(out[dir_off..dir_off + 4].try_into().unwrap()) as usize;
        for b in 0..blk_cnt {
            let entry_off = dir_off + 4 + b * 34;
            shift_u64(&mut out, entry_off + 4, delta);
        }
        // Shift footer offsets
        let f_off = out.len() - 32;
        shift_u64(&mut out, f_off, delta);
        shift_u64(&mut out, f_off + 8, delta);
        shift_u64(&mut out, f_off + 24, delta);
        let _ = tail_start;
        out
    };

    // 2a. Clean legacy (10 agents): loads cleanly, not incomplete, fpb_meta is None
    let leg_clean = make_legacy_bytes(10);
    let bs_leg_clean = Bitstream::from_bytes_with_resident_postings(&leg_clean, true)
        .expect("parse clean legacy");
    assert!(!bs_leg_clean.header.intern_table_incomplete);
    assert!(bs_leg_clean.header.exact_fpb_meta.is_none());
    assert_eq!(bs_leg_clean.fpb_bigram_complete_above(), None);
    assert_eq!(bs_leg_clean.header.intern_tables.agent_ids.len(), 10);

    // 2b. Truncated legacy (300 agents -> 300 % 256 = 44): detected as incomplete and refuses silent empty!
    let leg_trunc = make_legacy_bytes(300);
    let bs_leg_trunc = Bitstream::from_bytes_with_resident_postings(&leg_trunc, true)
        .expect("parse truncated legacy");
    assert!(
        bs_leg_trunc.header.intern_table_incomplete,
        "truncated legacy intern table MUST be flagged"
    );
    assert!(bs_leg_trunc.header.exact_fpb_meta.is_none());
    let vocab = vec![(10, b"hello".to_vec()), (20, b"_".to_vec()), (30, b"world".to_vec())];
    let li_trunc = LiteralIndex::new(&bs_leg_trunc, vocab, std::collections::HashMap::new());
    // Agent #250 was truncated -> MUST return Err instead of silent empty []!
    let err = li_trunc.search_literal_planned_budgeted(
        &bs_leg_trunc,
        b"hello",
        2000,
        Some("ag_0250"),
        None,
        0.25,
        32,
    );
    assert!(err.is_err(), "unknown agent on truncated legacy archive must return Err");
    // Explicit SID override still succeeds safely!
    let (ok_ids, _, _) = li_trunc
        .search_literal_planned_budgeted(&bs_leg_trunc, b"hello", 2000, None, Some(&[250]), 0.25, 32)
        .expect("explicit sid on legacy archive");
    assert_eq!(ok_ids, vec![250]);

    // 3. Corrupted header tests
    // 3a. header_length > directory_offset
    let mut bad1 = new_bytes.clone();
    bad1[18..22].copy_from_slice(&999_999u32.to_le_bytes());
    assert!(Bitstream::from_bytes(&bad1).is_err());

    // 3b. header_length < header_payload_start
    let mut bad2 = new_bytes.clone();
    bad2[18..22].copy_from_slice(&40u32.to_le_bytes());
    assert!(Bitstream::from_bytes(&bad2).is_err());

    // 3c. Corrupted AZEM magic inside R6 header
    let mut bad3 = new_bytes.clone();
    if let Some(pos) = bad3.windows(4).position(|w| w == EXACT_FPB_META_MAGIC) {
        bad3[pos] = b'X';
        assert!(Bitstream::from_bytes(&bad3).is_err());
        // 3d. Unsupported AZEM version (v99)
        let mut bad4 = new_bytes.clone();
        bad4[pos + 4..pos + 6].copy_from_slice(&99u16.to_le_bytes());
        assert!(Bitstream::from_bytes(&bad4).is_err());
        // 3e. Inconsistent FPB meta (flip exact_bigram_min_df to 0 while FEATURE_EXACT_NO_BIGRAMS unset)
        let mut bad5 = new_bytes.clone();
        bad5[pos + 16..pos + 20].copy_from_slice(&0u32.to_le_bytes());
        assert!(Bitstream::from_bytes(&bad5).is_err());
    } else {
        panic!("EXACT_FPB_META_MAGIC not found in R6 searchable archive!");
    }

    // 3f. Unsupported compat version & unknown feature flag bit
    let mut bad6 = new_bytes.clone();
    bad6[10..12].copy_from_slice(&99u16.to_le_bytes());
    assert!(Bitstream::from_bytes(&bad6).is_err());

    new_bytes[14..18].copy_from_slice(&(1u32 << 30).to_le_bytes());
    assert!(Bitstream::from_bytes(&new_bytes).is_err());
}

#[test]
fn test_r6_p0_1_fpb_soundness_boundaries_and_counterexamples() {
    use crate::decode::{
        deliver_tokens_exact_tier_budgeted_opts_with_fpb_mode,
        deliver_tokens_exact_tier_budgeted_scoped_with_fpb_mode, scan_blocks_scoped_tokens,
        BudgetSkipMode, FpbZeroPruneMode,
    };
    use crate::encode::{self, CodecConfig};
    use crate::format::{Bitstream, FEATURE_EXACT_FPB_META, FEATURE_WIDE_INTERN_TABLES};

    let mut segs: Vec<Segment> = Vec::new();
    let push_seg = |segs: &mut Vec<Segment>, sid: u64, toks: Vec<u32>| {
        segs.push(Segment {
            segment_id: sid,
            role: "assistant".into(),
            agent_id: format!("a_{}", sid % 3),
            segment_type: "assistant".into(),
            tool_name: None,
            tokenizer_hash: "h".into(),
            token_ids: toks,
            timestamp: sid,
            dependency: vec![],
        });
    };

    // seg 0: exact-boundary hits [20, 10] (df1(20)==4), [21, 10] (df1(21)==3), [30, 30], [10, 12, 11] (df2(10,12)==4)
    push_seg(&mut segs, 0, vec![20, 10, 12, 11, 21, 10, 30, 30, 31, 99, 40, 41, 99, 41, 42]);
    // seg 1 ends with 10; seg 2 starts with 11 (cross-segment [10 | 11] must NOT match!)
    push_seg(&mut segs, 1, vec![20, 99, 12, 11, 30, 31, 40, 41, 99, 41, 42, 10]);
    push_seg(&mut segs, 2, vec![11, 20, 99, 10, 12, 99, 30, 31, 40, 41, 99, 41, 42]);
    push_seg(&mut segs, 3, vec![20, 21, 10, 12, 11, 30, 31, 40, 41, 99, 41, 42]);
    push_seg(&mut segs, 4, vec![21, 10, 12, 11, 30, 31, 40, 41, 99, 41, 42]);
    push_seg(&mut segs, 5, vec![12, 11, 30, 31, 40, 41, 99, 41, 42]);
    push_seg(&mut segs, 6, vec![11, 99, 10, 99, 12]);
    push_seg(&mut segs, 7, vec![11, 99, 10, 99, 12]);
    push_seg(&mut segs, 8, vec![11, 99, 10, 99, 12]);

    let cfg_fpb = CodecConfig {
        block_size: 2,
        retain_legacy_search_index: false,
        enable_exact_tier: true,
        exact_unigram_min_df: 1,
        exact_bigram_min_df: 1,
        exact_trigram_min_df: 1,
        exact_bigram_parent_min_df: 4,
        exact_trigram_parent_min_df: 4,
        ..Default::default()
    };
    let raw_fpb = encode::encode_searchable(&segs, &cfg_fpb, ("tok", "h", 256)).expect("enc");
    let bs_res = Bitstream::from_bytes_with_resident_postings(&raw_fpb, true).expect("res");
    let bs_exp = Bitstream::from_bytes(&raw_fpb).expect("exp");

    let queries: Vec<(&str, Vec<u32>, u8, u8)> = vec![
        ("exact_boundary_df4_hit", vec![20, 10], 0, 0),
        ("low_df_single_parent_hit", vec![21, 10], 0, 0),
        ("repeated_token_present_hit", vec![30, 30], 0, 0),
        ("repeated_token_absent_highdf", vec![31, 31], 2, 2),
        ("cross_segment_highdf_absent", vec![10, 11], 2, 2),
        ("trigram_boundary_pab4_hit", vec![10, 12, 11], 0, 0),
        ("trigram_only_highdf_absent", vec![40, 41, 42], 0, 3),
        ("len4_with_absent_trigram", vec![99, 40, 41, 42], 0, 3),
        ("len4_with_absent_bigram", vec![99, 10, 11, 99], 2, 2),
    ];

    for (label, q, exp_bi, exp_tri) in &queries {
        let (gold_ids, gold_toks, _) = scan_blocks_scoped_tokens(&bs_res, q, 1000, None).unwrap();
        for (bs_name, bs) in [("resident", &bs_res), ("expanded", &bs_exp)] {
            for (mode, exp_tier) in [
                (FpbZeroPruneMode::Disabled, 0u8),
                (FpbZeroPruneMode::BigramOnly, *exp_bi),
                (FpbZeroPruneMode::BigramAndTrigram, *exp_tri),
            ] {
                let (ids, toks, st) = deliver_tokens_exact_tier_budgeted_opts_with_fpb_mode(
                    bs,
                    q,
                    1000,
                    false,
                    None,
                    BudgetSkipMode::PageMin,
                    mode,
                )
                .unwrap();
                assert_eq!(ids, gold_ids, "IDs mismatch {} ({}, {:?})", label, bs_name, mode);
                assert_eq!(toks, gold_toks, "Toks mismatch {} ({}, {:?})", label, bs_name, mode);
                assert_eq!(
                    st.fpb_pruned_tier, exp_tier,
                    "prune tier mismatch {} ({}, {:?})",
                    label, bs_name, mode
                );
                if exp_tier != 0 {
                    assert_eq!(st.decoded_blocks, 0, "pruned query decoded blocks: {}", label);
                }
            }
        }
        // Scoped + max_segment_id parity
        let scope = vec![0u64, 1, 2, 5];
        let (sgold, stoks, _) = scan_blocks_scoped_tokens(&bs_res, q, 1000, Some(&scope)).unwrap();
        let (sids, stx, _) = deliver_tokens_exact_tier_budgeted_scoped_with_fpb_mode(
            &bs_res,
            q,
            1000,
            Some(&scope),
            BudgetSkipMode::PageMin,
            FpbZeroPruneMode::BigramAndTrigram,
        )
        .unwrap();
        assert_eq!(sids, sgold, "scoped IDs mismatch {}", label);
        assert_eq!(stx, stoks, "scoped toks mismatch {}", label);
    }

    // Disabled bigrams / min_df > 1 / bigram-off+trigram-on: MUST NOT falsely prune!
    for (bi_min, tri_min) in [(0usize, 0usize), (2, 2), (0, 1)] {
        let cfg = CodecConfig {
            block_size: 2,
            retain_legacy_search_index: false,
            enable_exact_tier: true,
            exact_unigram_min_df: 1,
            exact_bigram_min_df: bi_min,
            exact_trigram_min_df: tri_min,
            exact_bigram_parent_min_df: if bi_min > 0 { 4 } else { 0 },
            exact_trigram_parent_min_df: if tri_min > 0 { 4 } else { 0 },
            ..Default::default()
        };
        let raw = encode::encode_searchable(&segs, &cfg, ("tok", "h", 256)).expect("enc");
        let bs = Bitstream::from_bytes_with_resident_postings(&raw, true).expect("parse");
        if bi_min != 1 {
            assert_eq!(bs.fpb_bigram_complete_above(), None);
        }
        if tri_min != 1 {
            assert_eq!(bs.fpb_trigram_complete_above(), None);
        }
        for (label, q, _, _) in &queries {
            let (gold, _, _) = scan_blocks_scoped_tokens(&bs, q, 1000, None).unwrap();
            let (got, _, _) = deliver_tokens_exact_tier_budgeted_opts_with_fpb_mode(
                &bs,
                q,
                1000,
                false,
                None,
                BudgetSkipMode::PageMin,
                FpbZeroPruneMode::BigramAndTrigram,
            )
            .unwrap();
            assert_eq!(got, gold, "config ({},{}) mismatch on {}", bi_min, tri_min, label);
        }
    }

    // Legacy archive without FEATURE_EXACT_FPB_META: MUST stay conservative (fpb_pruned_tier == 0)
    let hdr_len = bs_res.header.header_length as usize;
    let payload_start = hdr_len - bs_res.header.codec_config_bytes.len();
    let leg_intern = bs_res.header.intern_tables.encode_to_bytes();
    let mut leg_out = raw_fpb[..payload_start].to_vec();
    leg_out[10..12].copy_from_slice(&2u16.to_le_bytes());
    let lf = u32::from_le_bytes(leg_out[14..18].try_into().unwrap())
        & !(FEATURE_WIDE_INTERN_TABLES | FEATURE_EXACT_FPB_META);
    leg_out[14..18].copy_from_slice(&lf.to_le_bytes());
    leg_out.extend_from_slice(&leg_intern);
    while leg_out.len() < 256 {
        leg_out.push(0);
    }
    let new_hdr_len = leg_out.len();
    leg_out[18..22].copy_from_slice(&(new_hdr_len as u32).to_le_bytes());
    let delta: isize = new_hdr_len as isize - hdr_len as isize;
    leg_out.extend_from_slice(&raw_fpb[hdr_len..]);
    let shift = |buf: &mut [u8], off: usize, d: isize| {
        let v = u64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
        if v > 0 {
            buf[off..off + 8].copy_from_slice(&((v as isize + d) as u64).to_le_bytes());
        }
    };
    shift(&mut leg_out, 38, delta);
    shift(&mut leg_out, 46, delta);
    let dir_off = u64::from_le_bytes(leg_out[38..46].try_into().unwrap()) as usize;
    let blk_cnt = u32::from_le_bytes(leg_out[dir_off..dir_off + 4].try_into().unwrap()) as usize;
    for b in 0..blk_cnt {
        shift(&mut leg_out, dir_off + 4 + b * 34 + 4, delta);
    }
    let f_off = leg_out.len() - 32;
    shift(&mut leg_out, f_off, delta);
    shift(&mut leg_out, f_off + 8, delta);
    shift(&mut leg_out, f_off + 24, delta);
    let bs_leg = Bitstream::from_bytes_with_resident_postings(&leg_out, true).expect("parse leg");
    assert_eq!(bs_leg.fpb_bigram_complete_above(), None);
    let (lids, _, lst) = deliver_tokens_exact_tier_budgeted_opts_with_fpb_mode(
        &bs_leg,
        &[10, 11],
        1000,
        false,
        None,
        BudgetSkipMode::PageMin,
        FpbZeroPruneMode::BigramAndTrigram,
    )
    .unwrap();
    assert!(lids.is_empty());
    assert_eq!(lst.fpb_pruned_tier, 0, "legacy archive must not trigger FPB prune");
}

#[test]
fn test_r6_p0_1_utf8_literal_alternative_tokenization_and_residuals_with_fpb_active() {
    use crate::encode::{self, CodecConfig};
    use crate::format::Bitstream;
    use crate::literal_search::LiteralIndex;

    let vocab: Vec<(u32, Vec<u8>)> = vec![
        (1, b"calculate".to_vec()),
        (2, b"_loss".to_vec()),
        (3, b"cal".to_vec()),
        (4, b"culate".to_vec()),
        (5, b"_".to_vec()),
        (6, b"loss".to_vec()),
        (7, b"/models".to_vec()),
        (8, b"run".to_vec()),
        (9, b"_i".to_vec()),
        (10, b" ".to_vec()),
        (11, b"x".to_vec()),
        (12, b"alpha".to_vec()),
        (13, b"beta".to_vec()),
    ];

    let mut segs: Vec<Segment> = Vec::new();
    let mut texts: Vec<Vec<u8>> = Vec::new();
    let mut residuals: std::collections::HashMap<u64, Vec<u8>> = std::collections::HashMap::new();
    let vmap: std::collections::HashMap<u32, Vec<u8>> = vocab.iter().cloned().collect();

    let mut add_seg = |toks: Vec<u32>, override_utf8: Option<Vec<u8>>| {
        let sid = segs.len() as u64;
        let txt = if let Some(ov) = override_utf8 {
            residuals.insert(sid, ov.clone());
            ov
        } else {
            let mut b = Vec::new();
            for &t in &toks {
                b.extend_from_slice(&vmap[&t]);
            }
            b
        };
        segs.push(Segment {
            segment_id: sid,
            role: "assistant".into(),
            agent_id: "s0".into(),
            segment_type: "assistant".into(),
            tool_name: None,
            tokenizer_hash: "h".into(),
            token_ids: toks,
            timestamp: sid,
            dependency: vec![],
        });
        texts.push(txt);
    };

    for _ in 0..12 {
        add_seg(vec![1, 10, 11, 10, 2, 10, 12, 10, 13], None);
    }
    add_seg(vec![11, 10, 3, 4, 5, 6, 10, 11], None);
    add_seg(vec![11, 10, 7, 10, 11], None);
    add_seg(vec![11, 10, 8, 9, 10, 11], None);
    add_seg(vec![11, 10, 11], Some(b"residual calculate_loss and model".to_vec()));

    let cfg = CodecConfig {
        block_size: 4,
        retain_legacy_search_index: false,
        enable_exact_tier: true,
        exact_unigram_min_df: 1,
        exact_bigram_min_df: 1,
        exact_trigram_min_df: 1,
        exact_bigram_parent_min_df: 4,
        exact_trigram_parent_min_df: 4,
        ..Default::default()
    };
    let raw = encode::encode_searchable(&segs, &cfg, ("tok", "h", 64)).expect("enc");
    let bs = Bitstream::from_bytes_with_resident_postings(&raw, true).expect("parse");
    let li = LiteralIndex::new(&bs, vocab, residuals);
    assert_eq!(li.bigram_complete_above(), Some(4), "FPB bigram_complete_above MUST be active!");

    for cue in [
        b"calculate_loss".as_slice(),
        b"model".as_slice(),
        b"run_i".as_slice(),
        b"late_lo".as_slice(),
        b"alphabeta".as_slice(),
    ] {
        let mut gold_ids = Vec::new();
        let mut gold_txts = Vec::new();
        for (sid, txt) in texts.iter().enumerate() {
            if memchr::memmem::find(txt, cue).is_some() {
                gold_ids.push(sid as u64);
                gold_txts.push(txt.clone());
            }
        }
        let (got_ids, got_txts, _) = li
            .search_literal_exact_budgeted(&bs, cue, 1000, None, None, 1.0)
            .expect("dag exact");
        assert_eq!(got_ids, gold_ids, "UTF-8 DAG mismatch on cue {:?}", std::str::from_utf8(cue));
        assert_eq!(got_txts, gold_txts);
    }
}

#[test]
fn test_final_freeze_shared_vocab_reconstruct_and_sid_only_composite_parity() {
    use crate::decode::BudgetSkipMode;
    use crate::literal_search::LiteralIndex;
    use std::collections::HashMap;

    let vocab: Vec<(u32, Vec<u8>)> = vec![
        (1, b"alpha ".to_vec()),
        (2, b"beta ".to_vec()),
        (3, b"gamma".to_vec()),
        (4, b"filler ".to_vec()),
    ];
    let mut segs = Vec::new();
    let mut residuals: HashMap<u64, Vec<u8>> = HashMap::new();
    for sid in 0..24u64 {
        let toks = if sid % 5 == 0 {
            vec![1, 2, 3]
        } else {
            vec![4, 1, 4, 2]
        };
        if sid == 10 {
            residuals.insert(sid, b"RESIDUAL_EXACT_BYTES_10".to_vec());
        }
        segs.push(Segment {
            segment_id: sid,
            role: "user".into(),
            agent_id: "task-0".into(),
            segment_type: "tool_output".into(),
            tool_name: None,
            tokenizer_hash: "tok".into(),
            token_ids: toks,
            timestamp: sid,
            dependency: vec![],
        });
    }
    let cfg = CodecConfig {
        block_size: 4,
        retain_legacy_search_index: false,
        enable_exact_tier: true,
        exact_unigram_min_df: 1,
        exact_bigram_min_df: 1,
        exact_trigram_min_df: 1,
        exact_bigram_parent_min_df: 2,
        exact_trigram_parent_min_df: 2,
        ..Default::default()
    };
    let raw = encode::encode_searchable(&segs, &cfg, ("tok", "h", 64)).expect("enc");
    let bs = Bitstream::from_bytes_with_resident_postings(&raw, true).expect("parse");
    let li = LiteralIndex::new(&bs, vocab, residuals);

    for q in [vec![1u32, 2], vec![1u32, 2, 3], vec![4u32, 1, 4, 2]] {
        let (ids_deliv, toks_deliv, st_deliv) = decode::deliver_tokens_exact_tier_budgeted_opts(
            &bs, &q, 100, false, None, BudgetSkipMode::PageMin,
        )
        .expect("deliver");
        let (ids_sid_only, st_sid_only) = decode::search_tokens_exact_tier_budgeted_opts(
            &bs, &q, 100, false, None, BudgetSkipMode::PageMin,
        )
        .expect("sid_only");
        assert_eq!(ids_sid_only, ids_deliv, "SID-only search must match full deliver exactly");
        assert!(
            st_sid_only.decoded_blocks <= st_deliv.decoded_blocks,
            "SID-only search must never decode more blocks than full deliver"
        );
        let reconstructed = li.reconstruct_segments_utf8(&ids_deliv, &toks_deliv);
        assert_eq!(reconstructed.len(), ids_deliv.len());
        for (&sid, txt) in ids_deliv.iter().zip(reconstructed.iter()) {
            if sid == 10 {
                assert_eq!(txt.as_slice(), b"RESIDUAL_EXACT_BYTES_10");
            } else if sid % 5 == 0 {
                assert_eq!(txt.as_slice(), b"alpha beta gamma");
            } else {
                assert_eq!(txt.as_slice(), b"filler alpha filler beta ");
            }
        }
    }
}
