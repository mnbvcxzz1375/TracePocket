//! Maximize structural evidence under a byte budget. A span has a fixed
//! opening cost (including its header) and a cheaper continuation cost.
//! At a fixed byte price the best chain is computed in O(number of lines).
use super::{ByteArtifact, ByteSessionStore};
use std::sync::OnceLock;

type RawTree = Vec<(i16, u16, usize, f64)>;
type Span = (usize, usize);

/// Compact 16-byte contiguous node (4 nodes per 64-byte cache line) for fast
/// zero-indirection tree scoring across tens of thousands of lines.
#[repr(C)]
#[derive(Clone, Copy)]
struct FlatNode {
    leaf: f64,
    right: u32,
    col: i16,
    cut: u16,
}

struct FlatForest {
    nodes: Vec<FlatNode>,
    starts: Vec<usize>,
}

impl FlatForest {
    fn from_raw(trees: Vec<RawTree>) -> Self {
        let total: usize = trees.iter().map(Vec::len).sum();
        let mut nodes = Vec::with_capacity(total);
        let mut starts = Vec::with_capacity(trees.len());
        for tree in trees {
            let base = nodes.len();
            starts.push(base);
            for (col, cut, right, leaf) in tree {
                nodes.push(FlatNode {
                    leaf,
                    right: (base + right) as u32,
                    col,
                    cut,
                });
            }
        }
        Self { nodes, starts }
    }

    #[inline]
    fn score_logit(&self, features: &[u16]) -> f64 {
        let mut logit = 0.0;
        let nodes = self.nodes.as_slice();
        for &start in &self.starts {
            let mut idx = start;
            loop {
                let n = nodes[idx];
                if n.col < 0 {
                    logit += n.leaf;
                    break;
                }
                idx = if features[n.col as usize] <= n.cut {
                    idx + 1
                } else {
                    n.right as usize
                };
            }
        }
        logit
    }
}

fn forest() -> &'static FlatForest {
    static MODEL: OnceLock<FlatForest> = OnceLock::new();
    MODEL.get_or_init(|| {
        let raw: Vec<RawTree> = serde_json::from_str(include_str!("evidence_model.json"))
            .expect("embedded evidence trees");
        FlatForest::from_raw(raw)
    })
}

/// For a fixed forest, feature values between consecutive split thresholds
/// are decision-equivalent. Encode those bins without any hashing loss.
/// Larger future models that need more than 128 bits use the direct scorer.
struct SplitKey {
    fields: Vec<(usize, Vec<u128>)>,
}

impl SplitKey {
    fn new(f: &FlatForest) -> Option<Self> {
        let mut cuts = std::collections::BTreeMap::<usize, Vec<u16>>::new();
        for n in &f.nodes {
            if n.col >= 0 {
                cuts.entry(n.col as usize).or_default().push(n.cut);
            }
        }
        let mut shift = 0u32;
        let mut fields = Vec::new();
        for (col, mut c) in cuts {
            c.sort_unstable();
            c.dedup();
            let width = usize::BITS - c.len().leading_zeros();
            let max = *c.last()? as usize;
            if shift + width > 128 || max > 4096 {
                return None;
            }
            let table = (0..=max + 1)
                .map(|x| {
                    let bin = c.partition_point(|&threshold| (threshold as usize) < x);
                    (bin as u128) << shift
                })
                .collect();
            fields.push((col, table));
            shift += width;
        }
        Some(Self { fields })
    }

    #[inline]
    fn key(&self, row: &[u16]) -> u128 {
        let mut key = 0;
        for (col, table) in &self.fields {
            key |= table[(row[*col] as usize).min(table.len() - 1)];
        }
        key
    }
}

pub(super) fn relevance_all<const D: usize>(rows: &[[u16; D]]) -> Vec<f64> {
    let f = forest();
    let direct = |row: &[u16; D]| 1.0 / (1.0 + (-f.score_logit(row)).exp());
    if rows.len() < 256 {
        return rows.iter().map(direct).collect();
    }
    static KEYS: OnceLock<Option<SplitKey>> = OnceLock::new();
    let Some(index) = KEYS.get_or_init(|| SplitKey::new(f)).as_ref() else {
        return rows.iter().map(direct).collect();
    };
    // Direct-mapped, local to this log. A collision costs one forest walk,
    // never a wrong prediction. Use a negative probability for an empty slot.
    let mut cache = vec![(0u128, -1.0f64); 1024];
    rows.iter()
        .map(|row| {
            let k = index.key(row);
            let mixed = ((k >> 64) as u64 ^ k as u64).wrapping_mul(0x9e3779b97f4a7c15);
            let bucket = &mut cache[(mixed >> 54) as usize];
            if bucket.0 != k || bucket.1 < 0.0 {
                *bucket = (k, direct(row));
            }
            bucket.1
        })
        .collect()
}

#[test]
fn binned_scores_are_bit_exact_at_every_cut_and_on_cache_collisions() {
    let f = forest();
    let index = SplitKey::new(f).expect("the current forest fits");
    let mut rows = vec![[0u16; super::evidence_features::DIM]];
    for n in f.nodes.iter().filter(|n| n.col >= 0) {
        let mut x = rows[0];
        x[n.col as usize] = n.cut;
        let k = index.key(&x);
        rows.push(x);
        x[n.col as usize] += 1;
        assert_ne!(k, index.key(&x));
        rows.push(x);
    }
    let mut state = 7u32;
    for _ in 0..4096 {
        let row = std::array::from_fn(|i| {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            (state >> 16) as u16 % [2, 10, 150, u16::MAX][i % 4]
        });
        rows.push(row);
        rows.push(row);
    }
    for (row, got) in rows.iter().zip(relevance_all(&rows)) {
        let expected = 1.0 / (1.0 + (-f.score_logit(row)).exp());
        assert_eq!(got.to_bits(), expected.to_bits());
    }
}

struct Cost {
    open: usize,
    extend: usize,
    header: usize,
}

fn costs(art: &ByteArtifact, ranges: &[Span]) -> Vec<Cost> {
    let mut prev_end = 0;
    let mut prev_digits = 0;
    let mut segment = 0;
    ranges
        .iter()
        .enumerate()
        .map(|(i, &(s, e))| {
            let line = (i + 1) as u32;
            while segment + 1 < art.segments.len() && art.segments[segment].byte_end <= s {
                segment += 1;
            }
            let header = ByteSessionStore::span_header_len(
                art.meta.artifact_id,
                segment as u32,
                line,
                line,
                s,
                e,
            );
            let end_digits =
                ByteSessionStore::usize_decimal_len(i + 1) + ByteSessionStore::usize_decimal_len(e);
            let extend = e - prev_end + end_digits - prev_digits;
            prev_end = e;
            prev_digits = end_digits;
            // Count two separators at every opening and refund the first two
            // bytes once in the budget. Extending changes only the two end fields.
            Cost {
                open: e - s + header + 2,
                extend,
                header: header + 2,
            }
        })
        .collect()
}

#[derive(Clone, Copy, Default)]
struct State {
    score: f64,
    used: usize,
}

impl State {
    #[inline]
    fn with(self, gain: f64, price: f64, bytes: usize) -> Self {
        Self {
            score: self.score + gain - price * bytes as f64,
            used: self.used + bytes,
        }
    }
}

fn penalized(
    values: &[f64],
    costs: &[Cost],
    price: f64,
    min_header_price: f64,
    path: &mut [usize],
) -> State {
    let header_extra = (min_header_price - price).max(0.0);
    let mut best = State::default();
    let mut open = State {
        score: f64::NEG_INFINITY,
        used: 0,
    };
    let mut start = 0;
    for (i, ((&gain, cost), link)) in values.iter().zip(costs).zip(path).enumerate() {
        let mut fresh = best.with(gain, price, cost.open);
        if header_extra > 0.0 {
            fresh.score -= header_extra * cost.header as f64;
        }
        let grow = open.with(gain, price, cost.extend);
        if fresh.score > grow.score {
            open = fresh;
            start = i;
        } else {
            open = grow;
        }
        *link = if open.score > best.score {
            best = open;
            start
        } else {
            usize::MAX
        };
    }
    best
}

/// Exact emitted byte count of a single inclusive line span `(s, e)` excluding inter-span `\n\n`.
#[inline]
fn single_span_bytes(art: &ByteArtifact, ranges: &[Span], s: usize, e: usize) -> usize {
    let bs = ranges[s].0;
    let be = ranges[e].1;
    let seg_id = ByteSessionStore::seg_id_for_byte_offset(art, bs);
    let hdr = ByteSessionStore::span_header_len(
        art.meta.artifact_id,
        seg_id,
        (s + 1) as u32,
        (e + 1) as u32,
        bs,
        be,
    );
    hdr + be.saturating_sub(bs)
}

/// Residual gap-bridging and zero-header boundary extension (looking ahead over
/// up to 2 blank separator lines) to recover bytes left unused by Lagrangian
/// relaxation duality gaps. Uses O(1) incremental byte accounting (zero cloning).
fn residual_pack(
    art: &ByteArtifact,
    ranges: &[Span],
    gains: &[f64],
    spans: &mut Vec<Span>,
    budget: usize,
    low_price: f64,
) {
    if spans.is_empty() {
        return;
    }
    let n = ranges.len();
    let mut span_sz: Vec<usize> = spans
        .iter()
        .map(|&(s, e)| single_span_bytes(art, ranges, s, e))
        .collect();
    let mut used: usize = span_sz.iter().sum::<usize>() + 2 * spans.len().saturating_sub(1);
    debug_assert_eq!(
        used,
        ByteSessionStore::exact_spans_emitted_bytes(art, ranges, spans)
    );

    // Pass 1: Bridge high-value or net-free gaps between adjacent spans.
    // Merging two spans eliminates a ~90B header + 2B separator, so short gaps can have <=0 net cost.
    while spans.len() >= 2 {
        let mut best_idx: Option<(usize, f64, usize, usize)> = None;
        for k in 0..(spans.len() - 1) {
            let gap_start = spans[k].1 + 1;
            let gap_end = spans[k + 1].0;
            if gap_end <= gap_start || gap_end - gap_start > 80 {
                continue;
            }
            let gap_gain: f64 = gains[gap_start..gap_end].iter().sum();
            let merged_sz = single_span_bytes(art, ranges, spans[k].0, spans[k + 1].1);
            let new_size = used + merged_sz - span_sz[k] - span_sz[k + 1] - 2;
            if new_size > budget {
                continue;
            }
            let net_cost = new_size as isize - used as isize;
            let density = if net_cost <= 0 {
                if gap_gain > 0.0 {
                    f64::INFINITY
                } else {
                    1e9
                }
            } else {
                gap_gain / net_cost as f64
            };
            if net_cost <= 0 || (gap_gain > 0.0 && density >= low_price * 0.25) {
                if best_idx.is_none_or(|(_, best_d, _, _)| density > best_d) {
                    best_idx = Some((k, density, new_size, merged_sz));
                }
            }
        }
        let Some((k, _, new_size, merged_sz)) = best_idx else {
            break;
        };
        spans[k].1 = spans[k + 1].1;
        spans.remove(k + 1);
        span_sz[k] = merged_sz;
        span_sz.remove(k + 1);
        used = new_size;
    }

    // Pass 2: Zero-header boundary extension into remaining unused budget.
    // Look ahead across up to 2 blank separator lines (bytes == 0, costing only
    // 1-2 EOL bytes) so empty lines at span boundaries never deadlock expansion.
    let mut steps = 0usize;
    while used < budget && steps < 256 {
        steps += 1;
        // (span_idx, go_left, new_bound, merge_neighbor, density, new_size, new_span_sz)
        let mut best_move: Option<(usize, bool, usize, bool, f64, usize, usize)> = None;
        for (idx, &(s, e)) in spans.iter().enumerate() {
            let prev_end = if idx > 0 { Some(spans[idx - 1].1) } else { None };
            if s > 0 {
                let mut cand = s - 1;
                let mut skipped_blank = 0usize;
                while skipped_blank < 2
                    && ranges[cand].0 == ranges[cand].1
                    && cand > 0
                    && prev_end.is_none_or(|pe| cand - 1 > pe)
                {
                    cand -= 1;
                    skipped_blank += 1;
                }
                let ok_bound = prev_end.is_none_or(|pe| cand > pe);
                if ok_bound && gains[cand] > 0.0 {
                    let g: f64 = gains[cand..s].iter().sum();
                    let merges_left = prev_end.is_some_and(|pe| cand == pe + 1);
                    let (new_span_sz, new_size) = if merges_left {
                        let msz = single_span_bytes(art, ranges, spans[idx - 1].0, e);
                        (msz, used + msz - span_sz[idx - 1] - span_sz[idx] - 2)
                    } else {
                        let nsz = single_span_bytes(art, ranges, cand, e);
                        (nsz, used + nsz - span_sz[idx])
                    };
                    if new_size <= budget {
                        let delta = (new_size as isize - used as isize).max(1) as f64;
                        let score = g / delta;
                        if best_move.is_none_or(|(_, _, _, _, bd, _, _)| score > bd) {
                            best_move = Some((idx, true, cand, merges_left, score, new_size, new_span_sz));
                        }
                    }
                }
            }
            let next_start = if idx + 1 < spans.len() {
                Some(spans[idx + 1].0)
            } else {
                None
            };
            if e + 1 < n {
                let mut cand = e + 1;
                let mut skipped_blank = 0usize;
                while skipped_blank < 2
                    && ranges[cand].0 == ranges[cand].1
                    && cand + 1 < n
                    && next_start.is_none_or(|ns| cand + 1 < ns)
                {
                    cand += 1;
                    skipped_blank += 1;
                }
                let ok_bound = next_start.is_none_or(|ns| cand < ns);
                if ok_bound && gains[cand] > 0.0 {
                    let g: f64 = gains[(e + 1)..=cand].iter().sum();
                    let merges_right = next_start.is_some_and(|ns| cand + 1 == ns);
                    let (new_span_sz, new_size) = if merges_right {
                        let msz = single_span_bytes(art, ranges, s, spans[idx + 1].1);
                        (msz, used + msz - span_sz[idx] - span_sz[idx + 1] - 2)
                    } else {
                        let nsz = single_span_bytes(art, ranges, s, cand);
                        (nsz, used + nsz - span_sz[idx])
                    };
                    if new_size <= budget {
                        let delta = (new_size as isize - used as isize).max(1) as f64;
                        let score = g / delta;
                        if best_move.is_none_or(|(_, _, _, _, bd, _, _)| score > bd) {
                            best_move = Some((idx, false, cand, merges_right, score, new_size, new_span_sz));
                        }
                    }
                }
            }
        }
        let Some((idx, go_left, bound, merges, _, new_size, new_span_sz)) = best_move else {
            break;
        };
        if go_left {
            if merges {
                spans[idx - 1].1 = spans[idx].1;
                spans.remove(idx);
                span_sz[idx - 1] = new_span_sz;
                span_sz.remove(idx);
            } else {
                spans[idx].0 = bound;
                span_sz[idx] = new_span_sz;
            }
        } else if merges {
            spans[idx].1 = spans[idx + 1].1;
            spans.remove(idx + 1);
            span_sz[idx] = new_span_sz;
            span_sz.remove(idx + 1);
        } else {
            spans[idx].1 = bound;
            span_sz[idx] = new_span_sz;
        }
        used = new_size;
    }
    debug_assert_eq!(
        used,
        ByteSessionStore::exact_spans_emitted_bytes(art, ranges, spans)
    );
}

fn run_lagrangian(
    art: &ByteArtifact,
    ranges: &[Span],
    gains: &[f64],
    costs: &[Cost],
    budget: usize,
    min_header_price: f64,
) -> (Vec<Span>, f64) {
    let mut path = vec![0; gains.len()];
    let mut best_path = vec![usize::MAX; gains.len()];
    let mut low = 0.0;
    let mut high = gains
        .iter()
        .zip(costs)
        .map(|(&u, c)| u / c.open.min(c.extend).max(1) as f64)
        .fold(0.0, f64::max);
    for _ in 0..22 {
        let price = (low + high) * 0.5;
        let best = penalized(gains, costs, price, min_header_price, &mut path);
        if best.used <= budget + 2 {
            high = price;
            std::mem::swap(&mut best_path, &mut path);
            if best.used + 8 >= budget + 2 {
                break;
            }
        } else {
            low = price;
        }
    }
    let mut spans = Vec::new();
    let mut pos = best_path.len();
    while pos > 0 {
        let start = best_path[pos - 1];
        if start == usize::MAX {
            pos -= 1;
        } else {
            spans.push((start, pos - 1));
            pos = start;
        }
    }
    spans.reverse();
    residual_pack(art, ranges, gains, &mut spans, budget, high);
    (spans, high)
}

/// Binary search the byte price, retaining a feasible solution, then run
/// residual gap bridging and boundary extension to recover duality-gap slack.
/// If a nonzero header price floor leaves >15% of the budget stranded (e.g.,
/// when a giant line blocks extension), relax the floor to 0 and compare gain.
pub(super) fn choose(
    art: &ByteArtifact,
    ranges: &[Span],
    gains: &[f64],
    budget: usize,
) -> Vec<Span> {
    let costs = costs(art, ranges);
    let min_header_price = ((budget.saturating_sub(4096)) as f64 / 8192.0).min(1.0) * 0.012;
    let (mut spans, _) = run_lagrangian(art, ranges, gains, &costs, budget, min_header_price);
    if min_header_price > 0.0 {
        let used = ByteSessionStore::exact_spans_emitted_bytes(art, ranges, &spans);
        if used < (budget * 85) / 100 {
            let (relaxed, _) = run_lagrangian(art, ranges, gains, &costs, budget, 0.0);
            let gain_of = |ss: &[Span]| -> f64 {
                ss.iter().map(|&(s, e)| gains[s..=e].iter().sum::<f64>()).sum()
            };
            if gain_of(&relaxed) > gain_of(&spans) {
                spans = relaxed;
            }
        }
    }
    debug_assert!(ByteSessionStore::exact_spans_emitted_bytes(art, ranges, &spans) <= budget);
    spans
}

/// Ablation with identical line values. Rank lines independently by value
/// per standalone byte, then charge the exact cost of their merged intervals.
pub(super) fn greedy(
    art: &ByteArtifact,
    ranges: &[Span],
    gains: &[f64],
    budget: usize,
) -> Vec<Span> {
    let costs = costs(art, ranges);
    let mut order: Vec<_> = gains
        .iter()
        .enumerate()
        .filter(|(_, v)| **v > 0.0)
        .map(|(i, g)| (i, *g / costs[i].open as f64))
        .collect();
    order.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut spans = vec![];
    let mut used = 0;
    for (i, _) in order {
        if used + 1 >= budget {
            break;
        }
        if costs[i].open + used > budget + 2
            && !spans.iter().any(|&(s, e)| s == i + 1 || e + 1 == i)
        {
            continue;
        }
        let mut next = spans.clone();
        next.push((i, i));
        let next = ByteSessionStore::merge_line_spans(next);
        let size = ByteSessionStore::exact_spans_emitted_bytes(art, ranges, &next);
        if size <= budget {
            used = size;
            spans = next;
        }
    }
    spans
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_cost_and_best_penalized_path_match_exhaustive_subsets() {
        let log = "A\r\n🙂\r\n中\r\n\r\nxyz\nQ\nT\nend\nx\nzero\n";
        let (art, _) = ByteArtifact::build(12, "bash", "test", log, 0).unwrap();
        let ranges = ByteSessionStore::collect_line_byte_ranges(log);
        let costs = costs(&art, &ranges);
        let gains = [1., 2., 0., 0., 0., 0., 0., 0., 0., 4.];
        for price in [0., 0.01, 0.04, 0.1, 1.] {
            let mut expected = 0f64;
            for mask in 1..(1 << ranges.len()) {
                let mut computed = 0;
                let mut value = 0.0;
                let mut selected = vec![];
                for i in 0..ranges.len() {
                    if mask & (1 << i) == 0 {
                        continue;
                    }
                    computed += if i > 0 && mask & (1 << (i - 1)) != 0 {
                        costs[i].extend
                    } else {
                        costs[i].open
                    };
                    value += gains[i];
                    selected.push((i, i));
                }
                let merged = ByteSessionStore::merge_line_spans(selected);
                let exact = ByteSessionStore::exact_spans_emitted_bytes(&art, &ranges, &merged);
                assert_eq!(computed, exact + 2);
                expected = expected.max(value - price * computed as f64);
            }
            let actual = penalized(&gains, &costs, price, 0.0, &mut vec![0; ranges.len()]);
            assert!((actual.score - expected).abs() < 1e-9);
        }
    }

    #[test]
    fn residual_pack_bridges_gap_and_respects_hard_budget() {
        let mut lines = Vec::new();
        for i in 0..60 {
            lines.push(format!("line_{i:02}: diagnostic payload value={i}"));
        }
        let log = lines.join("\n") + "\n";
        let (art, _) = ByteArtifact::build(1, "bash", "test", &log, 0).unwrap();
        let ranges = ByteSessionStore::collect_line_byte_ranges(&log);
        let mut gains = vec![0.1; ranges.len()];
        // Two high-value islands separated by a medium-value gap
        for g in &mut gains[10..18] {
            *g = 5.0;
        }
        for g in &mut gains[18..24] {
            *g = 1.2;
        }
        for g in &mut gains[24..32] {
            *g = 5.0;
        }
        let mut spans = vec![(10, 17), (24, 31)];
        let budget = ByteSessionStore::exact_spans_emitted_bytes(&art, &ranges, &[(10, 31)]) + 20;
        residual_pack(&art, &ranges, &gains, &mut spans, budget, 0.01);
        assert_eq!(spans, vec![(10, 31)], "adjacent spans should bridge when gap fits budget");
        assert!(ByteSessionStore::exact_spans_emitted_bytes(&art, &ranges, &spans) <= budget);
    }

    #[test]
    fn residual_pack_crosses_blank_separator_line_and_choose_relaxes_header_floor() {
        let mut lines = Vec::new();
        for i in 0..30 {
            if i == 12 || i == 13 {
                lines.push(String::new()); // two consecutive blank separator lines
            } else {
                lines.push(format!("diag_line_{i:02}: payload value={i}"));
            }
        }
        let log = lines.join("\n") + "\n";
        let (art, _) = ByteArtifact::build(1, "bash", "test", &log, 0).unwrap();
        let ranges = ByteSessionStore::collect_line_byte_ranges(&log);
        let mut gains = vec![0.0; ranges.len()];
        for i in 0..ranges.len() {
            if ranges[i].0 < ranges[i].1 {
                gains[i] = if (14..=18).contains(&i) {
                    4.0
                } else if i <= 11 {
                    1.0
                } else {
                    0.0
                };
            }
        }
        let mut spans = vec![(14, 18)];
        let budget = 500;
        residual_pack(&art, &ranges, &gains, &mut spans, budget, 0.01);
        assert!(
            spans[0].0 <= 11,
            "Pass 2 must cross <=2 blank separator lines to extend into L11; got {:?}",
            spans
        );
        assert!(ByteSessionStore::exact_spans_emitted_bytes(&art, &ranges, &spans) <= budget);
    }
}
