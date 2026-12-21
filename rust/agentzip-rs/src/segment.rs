#[cfg(feature = "python")]
use pyo3::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Segment {
    pub segment_id: u64,
    pub role: String,
    pub agent_id: String,
    pub segment_type: String,
    pub tool_name: Option<String>,
    pub tokenizer_hash: String,
    pub token_ids: Vec<u32>,
    pub timestamp: u64,
    pub dependency: Vec<u64>,
}

#[cfg(feature = "python")]
#[pyclass(name = "Segment")]
#[derive(Debug, Clone)]
pub struct PySegment {
    #[pyo3(get)]
    pub segment_id: u64,
    #[pyo3(get)]
    pub role: String,
    #[pyo3(get)]
    pub agent_id: String,
    #[pyo3(get)]
    pub segment_type: String,
    #[pyo3(get)]
    pub tool_name: Option<String>,
    #[pyo3(get)]
    pub tokenizer_hash: String,
    #[pyo3(get)]
    pub token_ids: Vec<u32>,
    #[pyo3(get)]
    pub timestamp: u64,
    #[pyo3(get)]
    pub dependency: Vec<u64>,
}

#[cfg(feature = "python")]
#[pymethods]
impl PySegment {
    #[new]
    #[pyo3(signature = (segment_id, role, agent_id, segment_type, tokenizer_hash, token_ids, timestamp, tool_name=None, dependency=vec![]))]
    pub fn new(
        segment_id: u64,
        role: String,
        agent_id: String,
        segment_type: String,
        tokenizer_hash: String,
        token_ids: Vec<u32>,
        timestamp: u64,
        tool_name: Option<String>,
        dependency: Vec<u64>,
    ) -> Self {
        PySegment {
            segment_id,
            role,
            agent_id,
            segment_type,
            tool_name,
            tokenizer_hash,
            token_ids,
            timestamp,
            dependency,
        }
    }
}

/// Build conservative unigram and bigram postings in native Rust.
///
/// Each segment contributes at most one posting per token/bigram, matching the
/// Python baseline's set-based semantics.  Posting lists are returned sorted so
/// callers can convert them to sets or use them directly for intersections.
pub fn build_postings_native(
    segments: &[Segment],
) -> (
    HashMap<u32, Vec<u64>>,
    HashMap<(u32, u32), Vec<u64>>,
) {
    build_postings_iter(
        segments
            .iter()
            .map(|segment| (segment.segment_id, segment.token_ids.as_slice())),
    )
}

/// Borrowed-field variant used by the Python binding to avoid cloning all
/// token vectors before entering the native postings loop.
#[cfg(feature = "python")]
pub fn build_postings_py_segments(
    segments: &[PySegment],
) -> (
    HashMap<u32, Vec<u64>>,
    HashMap<(u32, u32), Vec<u64>>,
) {
    build_postings_iter(
        segments
            .iter()
            .map(|segment| (segment.segment_id, segment.token_ids.as_slice())),
    )
}

/// Owned-row adapter for streaming JSONL callers.
pub fn build_postings_iter_owned(
    rows: Vec<(u64, Vec<u32>)>,
) -> (
    HashMap<u32, Vec<u64>>,
    HashMap<(u32, u32), Vec<u64>>,
) {
    let requested_threads = std::env::var("AGENTZIP_POSTINGS_THREADS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|&value| value > 0)
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|value| value.get())
                .unwrap_or(1)
        });
    let workers = requested_threads.min(rows.len().max(1));
    if workers <= 1 || rows.len() < 8_192 {
        return build_postings_iter(
            rows.iter()
                .map(|(segment_id, token_ids)| (*segment_id, token_ids.as_slice())),
        );
    }

    let chunk_size = rows.len().div_ceil(workers);
    let mut partials = std::thread::scope(|scope| {
        let handles: Vec<_> = rows
            .chunks(chunk_size)
            .map(|chunk| {
                scope.spawn(move || {
                    build_postings_iter(
                        chunk
                            .iter()
                            .map(|(segment_id, token_ids)| (*segment_id, token_ids.as_slice())),
                    )
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("postings worker panicked"))
            .collect::<Vec<_>>()
    });

    let mut token_postings: HashMap<u32, Vec<u64>> = HashMap::new();
    let mut bigram_postings: HashMap<(u32, u32), Vec<u64>> = HashMap::new();
    for (tokens, bigrams) in partials.drain(..) {
        for (token, mut ids) in tokens {
            token_postings.entry(token).or_default().append(&mut ids);
        }
        for (bigram, mut ids) in bigrams {
            bigram_postings.entry(bigram).or_default().append(&mut ids);
        }
    }
    for ids in token_postings.values_mut() {
        ids.sort_unstable();
        ids.dedup();
    }
    for ids in bigram_postings.values_mut() {
        ids.sort_unstable();
        ids.dedup();
    }
    (token_postings, bigram_postings)
}

fn build_postings_iter<'a, I>(
    segments: I,
) -> (
    HashMap<u32, Vec<u64>>,
    HashMap<(u32, u32), Vec<u64>>,
)
where
    I: Iterator<Item = (u64, &'a [u32])>,
{
    let mut token_postings: HashMap<u32, Vec<u64>> = HashMap::new();
    let mut bigram_postings: HashMap<(u32, u32), Vec<u64>> = HashMap::new();
    let mut seen_tokens: HashSet<u32> = HashSet::new();
    let mut seen_bigrams: HashSet<(u32, u32)> = HashSet::new();

    for (segment_id, token_ids) in segments {
        seen_tokens.clear();
        for &token in token_ids {
            if !seen_tokens.insert(token) {
                continue;
            }
            token_postings
                .entry(token)
                .or_default()
                .push(segment_id);
        }

        seen_bigrams.clear();
        for window in token_ids.windows(2) {
            let bigram = (window[0], window[1]);
            if !seen_bigrams.insert(bigram) {
                continue;
            }
            bigram_postings
                .entry(bigram)
                .or_default()
                .push(segment_id);
        }
    }

    for values in token_postings.values_mut() {
        values.sort_unstable();
        values.dedup();
    }
    for values in bigram_postings.values_mut() {
        values.sort_unstable();
        values.dedup();
    }
    (token_postings, bigram_postings)
}

#[cfg(test)]
mod tests {
    use super::{build_postings_native, Segment};

    fn segment(id: u64, token_ids: Vec<u32>) -> Segment {
        Segment {
            segment_id: id,
            role: "assistant".into(),
            agent_id: "agent".into(),
            segment_type: "assistant".into(),
            tool_name: None,
            tokenizer_hash: "test".into(),
            token_ids,
            timestamp: id,
            dependency: vec![],
        }
    }

    #[test]
    fn postings_deduplicate_within_segment_and_sort_ids() {
        let segments = vec![segment(4, vec![7, 8, 7, 8]), segment(2, vec![8, 7])];
        let (tokens, bigrams) = build_postings_native(&segments);
        assert_eq!(tokens.get(&7), Some(&vec![2, 4]));
        assert_eq!(tokens.get(&8), Some(&vec![2, 4]));
        assert_eq!(bigrams.get(&(7, 8)), Some(&vec![4]));
        assert_eq!(bigrams.get(&(8, 7)), Some(&vec![2, 4]));
    }
}

#[cfg(feature = "python")]
impl PySegment {
    pub fn to_native(&self) -> Segment {
        Segment {
            segment_id: self.segment_id,
            role: self.role.clone(),
            agent_id: self.agent_id.clone(),
            segment_type: self.segment_type.clone(),
            tool_name: self.tool_name.clone(),
            tokenizer_hash: self.tokenizer_hash.clone(),
            token_ids: self.token_ids.clone(),
            timestamp: self.timestamp,
            dependency: self.dependency.clone(),
        }
    }

    pub fn from_native(s: &Segment) -> Self {
        PySegment {
            segment_id: s.segment_id,
            role: s.role.clone(),
            agent_id: s.agent_id.clone(),
            segment_type: s.segment_type.clone(),
            tool_name: s.tool_name.clone(),
            tokenizer_hash: s.tokenizer_hash.clone(),
            token_ids: s.token_ids.clone(),
            timestamp: s.timestamp,
            dependency: s.dependency.clone(),
        }
    }
}
