use crate::{decode,encode,format,segment::Segment};
fn archive(block_size:usize)->Vec<u8>{
    let rows:Vec<Segment>=(0..360u64).map(|sid|Segment{segment_id:sid,role:"assistant".into(),
        agent_id:"a".into(),segment_type:"observation".into(),tool_name:None,tokenizer_hash:"h".into(),
        timestamp:sid,dependency:vec![],token_ids:if sid%3==0{vec![1,2,3,4,1,2,3,4]}
            else if sid%3==1{vec![1,2,3,9,2,3,4]}else{vec![2,3,4,8,1,2,5]}}).collect();
    let cfg=encode::CodecConfig{block_size,enable_exact_tier:true,
        retain_legacy_search_index:false,..Default::default()};
    encode::encode_searchable(&rows,&cfg,("tok","h",20)).unwrap()
}
#[test]
fn resident_reader_does_not_keep_expanded_exact_postings(){
    let bits=archive(16);let bs=format::Bitstream::from_bytes_with_resident_postings(&bits,true).unwrap();
    assert!(bs.header.search_index.exact_by_token.is_empty(),"resident reader still retains full token arrays");
    assert!(bs.header.search_index.exact_by_bigram.is_empty());
    assert!(bs.header.search_index.exact_by_trigram.is_empty());
    assert_eq!(decode::search_tokens_exact_tier(&bs,&[1,2,3,4]).unwrap(),(0..360).step_by(3).collect::<Vec<_>>());
}
#[test]
fn resident_final_answers_budget_and_original_tokens_match_expanded(){
    for block in [2,16,64,256]{
        let bits=archive(block);let old=format::Bitstream::from_bytes(&bits).unwrap();
        let new=format::Bitstream::from_bytes_with_resident_postings(&bits,true).unwrap();
        for q in [vec![],vec![1],vec![1,2],vec![1,2,3],vec![1,2,3,4],vec![9,2,3,4],vec![2,5,6],vec![99]]{
            assert_eq!(decode::search_tokens_exact_tier(&new,&q).unwrap(),decode::search_tokens_exact_tier(&old,&q).unwrap(),"q {q:?}");
            for anchors in [0,1,4,usize::MAX]{
                assert_eq!(decode::search_tokens_exact_tier_selective(&new,&q,anchors).unwrap(),decode::search_tokens_exact_tier_selective(&old,&q,anchors).unwrap());
            }
            for budget in [0,1,7,8,16,8000]{
                let (a,_)=decode::search_tokens_exact_tier_budgeted(&new,&q,budget).unwrap();
                let (b,_)=decode::search_tokens_exact_tier_budgeted(&old,&q,budget).unwrap();assert_eq!(a,b);
                let left=decode::decode_segments(&new,&a).unwrap();let right=decode::decode_segments(&old,&b).unwrap();
                assert_eq!(left.iter().map(|s|(s.segment_id,&s.token_ids)).collect::<Vec<_>>(),right.iter().map(|s|(s.segment_id,&s.token_ids)).collect::<Vec<_>>());
            }
        }
        assert_eq!(new.raw_data(),old.raw_data());
        let old_inspect:serde_json::Value=serde_json::from_str(&crate::archive_inspection_json(&old)).unwrap();
        let new_inspect:serde_json::Value=serde_json::from_str(&crate::archive_inspection_json(&new)).unwrap();
        assert_eq!(old_inspect,new_inspect,"archive accounting must not change");
    }
}
