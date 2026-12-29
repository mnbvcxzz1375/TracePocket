//! Budgeted evidence selection for a *new* bash observation. No history rewrite.
//! Candidate windows compete on their marginal cost after adjacent ranges merge.
use super::*;
use std::collections::HashSet;
mod linked;
pub(super) use linked::TestIndex;

type Span = (usize, usize);

#[derive(PartialEq, Eq)]
enum Variant {
    Guarded,
    NoModel,
    NoPrior,
    NoPool,
    NoQuery,
    Greedy,
}

#[derive(Clone, Copy)]
struct Hit {
    line: usize,
    start: usize,
    end: usize,
    weight: f64,
}

fn is_generic_exception_or_noise_term(low: &str) -> bool {
    matches!(
        low,
        "valueerror"
            | "typeerror"
            | "attributeerror"
            | "keyerror"
            | "indexerror"
            | "syntaxerror"
            | "runtimeerror"
            | "nameerror"
            | "assertionerror"
            | "notimplementederror"
            | "importerror"
            | "oserror"
            | "ioerror"
            | "recursionerror"
            | "memoryerror"
            | "zerodivisionerror"
            | "nullpointerexception"
            | "illegalargumentexception"
            | "referenceerror"
            | "rangeerror"
    )
}

fn looks_like_failure_verdict(line: &str) -> bool {
    let t = strip_iso_ts_prefix(line).trim();
    t.starts_with("FAILED ")
        || t.starts_with("FAIL ")
        || t.starts_with("FAIL\t")
        || t.starts_with("FAIL:")
        || t.starts_with("--- FAIL:")
        || t.starts_with("=== FAIL")
        || t.starts_with("ERROR ")
        || t.starts_with("ERROR:")
        || t.starts_with("E   ")
        || t.ends_with(" F")
        || t.ends_with(" E")
        || t.ends_with(" FAIL")
        || t.ends_with(" ERROR")
        || t.ends_with(" FAILED")
        || t.contains("AssertionError")
        || t.contains("<<< FAILURE")
        || t.contains("<<< ERROR")
}

/// Strip unquoted `http://`, `https://`, and `www.` URLs before delimiter-splitting
/// so hostnames (`github.com`) and commit SHAs inside URLs cannot pollute `named_hits`.
fn strip_urls_for_named_hits(query: &str) -> String {
    let mut out = String::with_capacity(query.len());
    for token in query.split_whitespace() {
        let trimmed = token.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | '<' | '>' | '"' | '\'' | '`' | ',' | ';'));
        let low = trimmed.to_ascii_lowercase();
        if low.starts_with("http://")
            || low.starts_with("https://")
            || low.starts_with("www.")
            || low.contains("://")
        {
            out.push(' ');
        } else {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(token);
        }
    }
    out
}

// Query words such as "error" are priors on the task, not a reason to reserve
// space. Only a rare, named identifier can compete with the log's own evidence.
fn named_hits(text: &str, ranges: &[Span], query: &str) -> Vec<Hit> {
    let mut seen = HashSet::new();
    // An identifier need not have whitespace around it in Chinese prompts.
    // Retain the original token as well for mixed-script names (e.g. foo_用户).
    let han = |c: char| matches!(c, '\u{3400}'..='\u{9fff}' | '\u{20000}'..='\u{323af}');
    let delimiter = |c: char| !c.is_alphanumeric() && !matches!(c, '_' | '-' | '.');
    let is_url = |low: &str| {
        low.starts_with("http://")
            || low.starts_with("https://")
            || low.starts_with("www.")
            || low.contains("://")
    };
    let stripped_urls = strip_urls_for_named_hits(query);
    let mut terms: Vec<(&str, bool)> = Vec::new();
    for (open, close) in [
        ('「', '」'),
        ('“', '”'),
        ('《', '》'),
        ('\x60', '\x60'),
        ('"', '"'),
    ] {
        let mut rest = query;
        while let Some((_, tail)) = rest.split_once(open) {
            let Some((phrase, after)) = tail.split_once(close) else {
                break;
            };
            let phrase = phrase.trim();
            let low = phrase.to_ascii_lowercase();
            let word_cnt = phrase.split_whitespace().count();
            let has_code_cue = phrase.contains(['_', ':', '/', '.', '('])
                || phrase
                    .as_bytes()
                    .windows(2)
                    .any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase());
            if (4..=96).contains(&phrase.len())
                && !phrase.contains(['\r', '\n'])
                && !is_url(&low)
                && (word_cnt <= 3 || has_code_cue)
                && phrase.chars().any(char::is_alphabetic)
                && !is_bash_meta_focus_term(&low)
                && !is_query_stopword(&low)
                && !is_generic_exception_or_noise_term(&low)
                && seen.insert(low)
            {
                terms.push((phrase, true));
            }
            rest = after;
        }
    }
    for s in stripped_urls
        .split(delimiter)
        .chain(stripped_urls.split(|c: char| delimiter(c) || han(c)))
        .map(|s| s.trim_matches(['.', '-', '_']))
    {
        let low = s.to_ascii_lowercase();
        if s.len() >= 4
            && s.len() <= 96
            && !is_url(&low)
            && s.chars().any(char::is_alphabetic)
            && (s.contains(['_', '-', '.'])
                || s.bytes().any(|c| c.is_ascii_digit())
                || s.as_bytes()
                    .windows(2)
                    .any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase()))
            && !is_bash_meta_focus_term(&low)
            && !is_query_stopword(&low)
            && !is_generic_exception_or_noise_term(&low)
            && seen.insert(low)
        {
            terms.push((s, false));
        }
    }
    if terms.is_empty() {
        return vec![];
    }
    // Rank by identifier specificity tier (test names & code symbols ahead of long prose/flags)
    // instead of raw string length alone.
    let priority = |s: &str, quoted: bool| -> (u8, usize, usize) {
        let low = s.to_ascii_lowercase();
        let is_test = low.starts_with("test_")
            || s.starts_with("Test")
            || low.contains("::test")
            || low.ends_with("_test")
            || low.ends_with("test.py")
            || low.ends_with(".spec.ts")
            || low.ends_with(".test.ts");
        let has_code_punct = s.contains(['_', ':', '/'])
            || (s.contains('.') && !s.starts_with('.') && !s.ends_with('.'));
        let has_camel = s
            .as_bytes()
            .windows(2)
            .any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase());
        let tier = if is_test {
            4
        } else if quoted && (has_code_punct || has_camel) {
            3
        } else if has_code_punct || has_camel || s.bytes().any(|c| c.is_ascii_digit()) {
            2
        } else {
            1
        };
        (tier, s.len().min(48), s.len())
    };
    terms.sort_by(|&(a, qa), &(b, qb)| priority(b, qb).cmp(&priority(a, qa)));
    let lower = text.to_ascii_lowercase();
    let max_end = ranges.last().map_or(0, |r| r.1);
    let mut hits = Vec::new();
    for (term, quoted) in terms.into_iter().take(12) {
        let (tier, _, _) = priority(term, quoted);
        let needle = term.to_ascii_lowercase();
        let mut occurrences = vec![];
        let ident = |c: char| c == '_' || (c.is_alphanumeric() && !han(c));
        for (start, _) in lower[..max_end].match_indices(needle.as_str()) {
            let end = start + needle.len();
            if lower[..start].chars().next_back().is_some_and(ident)
                || lower[end..].chars().next().is_some_and(ident)
            {
                continue;
            }
            let line = ranges.partition_point(|&(_, b)| b < start);
            if line < ranges.len() && occurrences.last().is_none_or(|&(idx, _)| idx != line) {
                occurrences.push((line, start));
                if occurrences.len() > 64 {
                    break;
                }
            }
        }
        if occurrences.is_empty() || occurrences.len() > 64 {
            continue;
        }
        if occurrences.len() <= 8 {
            let base_weight = 7.0 / (occurrences.len() as f64).sqrt();
            for (line, start) in occurrences {
                let (ls, le) = ranges[line];
                let line_txt = &text[ls..le];
                let is_err = bash_line_error_weight(line_txt) > 0.0
                    || looks_like_failure_verdict(line_txt);
                let weight = if is_err { base_weight * 1.25 } else { base_weight };
                hits.push(Hit {
                    line,
                    start,
                    end: start + needle.len(),
                    weight,
                });
            }
        } else if tier >= 4 || (term.len() >= 16 && term.contains('_')) {
            // High-frequency specific test/symbol identifier (9..=64 lines, e.g. noisy test
            // with dozens of warnings + 1 FAILED summary line): keep ONLY hard failure verdict
            // lines (never weak warnings or generic nouns) so the exact failure is pinpointed.
            let mut verdict_occ: Vec<(usize, usize, f64)> = occurrences
                .into_iter()
                .filter_map(|(line, start)| {
                    let (ls, le) = ranges[line];
                    let line_txt = &text[ls..le];
                    if !looks_like_failure_verdict(line_txt) {
                        return None;
                    }
                    let ew = bash_line_error_weight(line_txt);
                    Some((line, start, ew + 4.0))
                })
                .collect();
            if !verdict_occ.is_empty() && verdict_occ.len() <= 8 {
                verdict_occ.sort_by(|a, b| b.2.total_cmp(&a.2).then_with(|| b.0.cmp(&a.0)));
                let kept = verdict_occ.len().min(3);
                for (rank, (line, start, _)) in verdict_occ.into_iter().take(kept).enumerate() {
                    let weight = if rank == 0 {
                        9.5
                    } else {
                        6.5 / ((rank + 1) as f64).sqrt()
                    };
                    hits.push(Hit {
                        line,
                        start,
                        end: start + needle.len(),
                        weight,
                    });
                }
            }
        }
    }
    hits.sort_by(|a, b| {
        b.weight
            .total_cmp(&a.weight)
            .then_with(|| a.start.cmp(&b.start))
    });
    hits
}

fn contains(spans: &[Span], line: usize) -> bool {
    spans.iter().any(|&(a, b)| line >= a && line <= b)
}

/// Suppress clear passing-test and optional-dependency info lines when v3's
/// error matcher already gave `weights[i] == 0.0`, so structural features like
/// `colon_digit` or `indent` do not promote them above real diagnostics.
fn is_suppressed_pass_or_info(line: &str) -> bool {
    let body = strip_iso_ts_prefix(line).trim();
    if body.is_empty() {
        return false;
    }
    if body.starts_with("--- PASS:")
        || body.starts_with("PASS\t")
        || body.starts_with("PASS ")
        || body.starts_with("ok  \t")
        || body.starts_with("✓ ")
        || body.starts_with("✔ ")
    {
        return true;
    }
    // 1-byte fast guard avoids allocating `to_ascii_lowercase()` on ~98% of lines.
    if !matches!(body.as_bytes()[0], b'i' | b'I' | b'[') {
        return false;
    }
    let low = body.to_ascii_lowercase();
    (low.starts_with("info ")
        && (low.contains("optional dependency")
            || low.contains("incompatible with this module")
            || low.contains("excluding it")))
        || (low.starts_with("[info] - ") && !low.contains("failed") && !low.contains("error:"))
}

/// Preserve distinct package-qualified test names (e.g., Go `pkg/path.TestFoo`,
/// Python `path::test_bar`) when clustering error signatures so distinct failing
/// tests in different packages do not collapse onto one family.
fn error_family_signature(line: &str) -> String {
    let mut sig = bash_error_signature(line);
    if sig.is_empty() {
        return sig;
    }
    let body = strip_iso_ts_prefix(line).trim();
    let head_end = body.floor_char_boundary(body.len().min(384));
    for tok in body[..head_end].split_whitespace() {
        let t = tok.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | ',' | ';' | ':'));
        if let Some((_, suffix)) = t.rsplit_once('.') {
            if suffix.starts_with("Test") && suffix.len() >= 6 && suffix.len() <= 80 {
                sig.push('|');
                sig.push_str(&suffix.to_ascii_lowercase());
                break;
            }
        }
    }
    sig
}

/// Lightweight structural prefix hash (full first 2 word-tokens + punctuation
/// skeleton), matching `evidence_features.rs` so distinct words do not collide
/// on their initial letters.
fn line_template_key(line: &str) -> u64 {
    let body = strip_iso_ts_prefix(line).trim();
    let bytes = &body.as_bytes()[..body.len().min(128)];
    let mut h = 1469598103934665603u64;
    let mut last = 0u8;
    let mut words = 0usize;
    for &b in bytes {
        let class = match b {
            b'A'..=b'Z' | b'a'..=b'z' | 128..=255 => b'a',
            b'0'..=b'9' => b'9',
            b' ' | b'\t' => b' ',
            _ => b,
        };
        if class != last {
            if class == b'a' {
                words += 1;
            }
            if words > 2 {
                h = h.wrapping_mul(1099511628211).wrapping_add(class as u64);
            }
            last = class;
        }
        if words <= 2 {
            let tag = if class == b'a' {
                b.to_ascii_lowercase()
            } else {
                class
            };
            h = h.wrapping_mul(1099511628211).wrapping_add(tag as u64);
        }
    }
    h
}

pub(super) struct Plan<'a> {
    text: &'a str,
    ranges: &'a [Span],
    art: &'a ByteArtifact,
    hits: Vec<Hit>,
    variant: Variant,
}

impl<'a> Plan<'a> {
    pub(super) fn new(
        req: &IngestRequest,
        art: &'a ByteArtifact,
        text: &'a str,
        ranges: &'a [Span],
    ) -> Option<Self> {
        let variant = match req.mode.as_str() {
            "evidence_guarded" | "evidence_linked" | "evidence_ids" => Variant::Guarded,
            "evidence_no_model" => Variant::NoModel,
            "evidence_no_prior" => Variant::NoPrior,
            "evidence_no_pool" => Variant::NoPool,
            "evidence_no_query" => Variant::NoQuery,
            "evidence_greedy" => Variant::Greedy,
            _ => return None,
        };
        let hits = if variant == Variant::NoQuery {
            vec![]
        } else {
            named_hits(text, ranges, &req.query)
        };
        Some(Self {
            text,
            art,
            ranges,
            hits,
            variant,
        })
    }

    fn line(&self, i: usize) -> &str {
        let (a, b) = self.ranges[i];
        &self.text[a..b]
    }

    fn suffix(&self, bytes: usize) -> Span {
        let b = self.ranges.len() - 1;
        let start = self.ranges[b].1.saturating_sub(bytes);
        (self.ranges.partition_point(|&(s, _)| s < start).min(b), b)
    }

    // The line-based objective cannot select a record larger than the whole
    // budget. A rare named hit has an exact byte position even in a one-line dump,
    // but never let a single oversized line inside a normal multi-hundred-line log
    // hijack the entire preview away from line-level evidence selection.
    pub(super) fn giant(&self, budget: usize) -> Option<(String, Vec<SliceResult>)> {
        let h = self.hits.first()?;
        let line_len = self.line(h.line).len();
        if line_len <= budget || budget < 512 {
            return None;
        }
        let giant_dominated = line_len.saturating_mul(2) >= self.text.len()
            || (self.ranges.len() <= 16
                && self.hits.iter().all(|hit| self.line(hit.line).len() > budget));
        if !giant_dominated {
            return None;
        }
        let mut slices = vec![];
        let mut body = String::new();
        let art = self.art;
        let text = self.text;
        let mut emit = |a: usize, b: usize, line: usize| {
            let seg_id = ByteSessionStore::seg_id_for_byte_offset(art, a);
            let l = (line + 1) as u32;
            if !body.is_empty() {
                body.push_str("\n\n");
            }
            body.push_str(&format!(
                "--- [artifact_id={} seg={seg_id} lines={l}-{l} bytes={a}..{b}] ---\n",
                art.meta.artifact_id
            ));
            body.push_str(&text[a..b]);
            slices.push(SliceResult {
                artifact_id: art.meta.artifact_id,
                seg_id,
                byte_start: a,
                byte_end: b,
                line_start: l,
                line_end: l,
                total_bytes: text.len(),
                truncated_left: a > 0,
                truncated_right: b < text.len(),
                text: text[a..b].to_string(),
            });
        };
        let (ls, le) = self.ranges[h.line];
        let room = budget - 194;
        let (a, b, _) = slice_centered_utf8(
            &text.as_bytes()[ls..le],
            h.start - ls,
            h.end - ls,
            room * 2 / 3,
        );
        emit(ls + a, ls + b, h.line);
        let (s, e) = *self.ranges.last()?;
        let tail = truncate_utf8_tail(&text[s..e], room / 3);
        if e - tail.len() >= ls + b && !tail.is_empty() {
            emit(e - tail.len(), e, self.ranges.len() - 1);
        }
        (body.len() <= budget).then_some((body, slices))
    }

    pub(super) fn intervals(
        &self,
        weights: &[f64],
        budget: usize,
        reference: &[Span],
    ) -> Option<Vec<Span>> {
        let n = self.ranges.len();
        if n > 180_000 || (self.hits.is_empty() && weights.iter().all(|&w| w == 0.0)) {
            return None;
        }
        let max_line_allow = budget.saturating_sub(100);
        let core_bytes = (budget / 5).min(1024);
        let (core_tail, _) = self.suffix(core_bytes);
        let ext_tail = if budget > 4096 {
            let ext_bytes = (((budget - 4096) * 45) / 100 + 1024).min((budget * 38) / 100);
            self.suffix(ext_bytes).0
        } else {
            core_tail
        };
        let tail_line_cap = (budget * 2 / 5).min(max_line_allow);
        let tree_scores = (self.variant != Variant::NoModel).then(|| {
            let feats = evidence_features::extract(self.text, self.ranges, weights);
            intervals::relevance_all(&feats)
        });
        let mut utility = vec![0.0; n];
        let mut exact_freq: HashMap<&str, u32> = HashMap::new();
        // Pre-pass: intern normalized error-family signatures to u32 IDs, group
        // distant occurrences (gap > 15 lines), and rank clusters by (priority,
        // line_end) so the canonical failure instance keeps full depth while
        // redundant flood copies decay submodularly.
        let mut sig_intern: HashMap<String, u32> = HashMap::new();
        let mut sig_clusters_all: Vec<Vec<(usize, f64)>> = Vec::new();
        let mut line_sig_cid: Vec<Option<(u32, u32)>> = vec![None; n];
        for i in 0..n {
            if weights[i] <= 0.0 {
                continue;
            }
            let line = self.line(i);
            if line.len() > max_line_allow || line.trim().is_empty() {
                continue;
            }
            let sig = error_family_signature(line);
            if sig.is_empty() {
                continue;
            }
            let sid = if let Some(&id) = sig_intern.get(&sig) {
                id
            } else {
                let id = sig_clusters_all.len() as u32;
                sig_intern.insert(sig, id);
                sig_clusters_all.push(Vec::new());
                id
            };
            let in_ref = self.variant != Variant::NoPrior && contains(reference, i);
            let pri = weights[i] + if in_ref { 2.0 } else { 0.0 };
            let clusters = &mut sig_clusters_all[sid as usize];
            if let Some(last) = clusters.last_mut() {
                if i <= last.0.saturating_add(15) {
                    last.0 = i;
                    if pri > last.1 {
                        last.1 = pri;
                    }
                    line_sig_cid[i] = Some((sid, (clusters.len() - 1) as u32));
                    continue;
                }
            }
            let cid = clusters.len() as u32;
            clusters.push((i, pri));
            line_sig_cid[i] = Some((sid, cid));
        }
        // Rank each signature's clusters by (priority desc, line_end desc) -> 1-based rank.
        let mut sig_cluster_rank: Vec<Vec<u32>> = vec![Vec::new(); sig_clusters_all.len()];
        for (sid, clusters) in sig_clusters_all.iter().enumerate() {
            if clusters.len() <= 1 {
                continue;
            }
            let mut order: Vec<(usize, f64, usize)> = clusters
                .iter()
                .enumerate()
                .map(|(cid, &(end, pri))| (cid, pri, end))
                .collect();
            order.sort_by(|a, b| {
                b.1.partial_cmp(&a.1)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| b.2.cmp(&a.2))
            });
            let mut ranks = vec![1u32; clusters.len()];
            for (rank, (cid, _, _)) in order.into_iter().enumerate() {
                ranks[cid] = (rank + 1) as u32;
            }
            sig_cluster_rank[sid] = ranks;
        }
        // Track distant template clusters for non-error lines so repeated boilerplate
        // blocks cannot fragment large budgets into 15-27 micro-spans.
        let mut tpl_clusters: HashMap<u64, (usize, u32)> = HashMap::new();
        // Per-canonical-cluster exact_freq so a later rank-1 canonical error cluster
        // is never double-decayed by earlier duplicate copies.
        let mut canon_freq: HashMap<(u32, &str), u32> = HashMap::new();
        for i in 0..n {
            let line = self.line(i);
            let trimmed = line.trim();
            if line.len() > max_line_allow || trimmed.is_empty() {
                continue;
            }
            let mut tree = tree_scores.as_ref().map_or(0.0, |s| s[i]);
            if weights[i] == 0.0 && is_suppressed_pass_or_info(line) {
                tree *= 0.25;
            }
            let severity = weights[i] / 4.0;
            let mut score = tree + 0.5 * severity.powi(2);
            // The original v3 selector proposes evidence. Give the proposal a
            // soft prior, strongest at high-confidence exception lines.
            let in_ref = self.variant != Variant::NoPrior && contains(reference, i);
            if in_ref {
                score += 0.16 + 1.8 * severity.powi(3);
            }
            let exact_key = strip_iso_ts_prefix(line).trim();
            let (is_canon_err, cluster_rank) = if let Some((sid, cid)) = line_sig_cid[i] {
                let ranks = &sig_cluster_rank[sid as usize];
                let r = if ranks.is_empty() {
                    1
                } else {
                    ranks[cid as usize]
                };
                (r == 1, Some((sid, r)))
            } else {
                (false, None)
            };
            let count = if is_canon_err {
                let sid = cluster_rank.unwrap().0;
                let c = canon_freq.entry((sid, exact_key)).or_insert(0u32);
                *c += 1;
                *c
            } else {
                let c = exact_freq.entry(exact_key).or_insert(0u32);
                *c += 1;
                *c
            };
            let mut decay = (count as f64).sqrt();
            if let Some((_, rank)) = cluster_rank {
                if rank == 2 {
                    decay *= if in_ref { 1.35 } else { 1.55 };
                } else if rank >= 3 {
                    let c_decay = (rank as f64).powf(1.25);
                    decay *= if in_ref { c_decay.min(2.0) } else { c_decay };
                }
            } else if weights[i] == 0.0 && i < ext_tail {
                let tpl = line_template_key(line);
                let entry = tpl_clusters.entry(tpl).or_insert((i, 1));
                if i > entry.0.saturating_add(15) {
                    entry.1 += 1;
                }
                entry.0 = i;
                if entry.1 > 2 {
                    decay *= 1.0 + 0.35 * (entry.1 - 2) as f64;
                }
            }
            utility[i] = score / decay;
        }
        if self.variant != Variant::NoPool {
            self.pool_frames(&mut utility);
        }
        for h in self.hits.iter().take(3) {
            utility[h.line] += h.weight;
        }
        // Preserve the terminal verdict without reserving an arbitrary
        // fraction of the entire budget for trailing lines.
        if self.line(n - 1).len() <= tail_line_cap {
            utility[n - 1] += 4.0;
        }
        let mut gains = vec![0.0; n];
        for (i, &w) in utility.iter().enumerate() {
            if w <= 0.0 {
                continue;
            }
            gains[i] += w;
            for j in 1..=4 {
                let hint = w * 0.50f64.powi(j as i32);
                if i >= j {
                    gains[i - j] += 0.70 * hint;
                }
                if i + j < n {
                    gains[i + j] += hint;
                }
            }
        }
        for (i, g) in gains.iter_mut().enumerate() {
            let bytes = self.line(i).len();
            if bytes > max_line_allow || bytes == 0 {
                *g = 0.0;
            } else {
                // Continuous length scaling:
                // - <16 B ramps linearly so 2-byte junk ("nl") cannot get 20x gain/byte density.
                // - 16..=240 B preserves sqrt(bytes/64).
                // - >240 B extends smoothly ONLY on diagnostic/tail lines so long Composer/JSON
                //   errors survive while 600B compiler command lines stay capped at 240B.
                let allow_long = weights[i] > 0.0 || i >= core_tail || utility[i] >= 0.9;
                let len_factor = if bytes < 16 {
                    bytes as f64 / 32.0
                } else if bytes <= 240 || !allow_long {
                    (bytes.min(240) as f64 / 64.0).sqrt()
                } else {
                    let cap = (budget / 2).max(240).min(max_line_allow);
                    (240.0_f64 / 64.0).sqrt() * (bytes.min(cap) as f64 / 240.0).powf(0.75)
                };
                *g *= len_factor;
            }
        }
        {
            // Core terminal protection (same tight cap at 2-4 KiB so tight budgets stay nimble),
            // plus budget-adaptive extended semantic tail protection at >4 KiB so 8-12 KiB
            // previews do not let mediocre early micro-spans starve the 1-4.5 KB tail.
            for i in core_tail..n {
                let blen = self.line(i).len();
                if blen > 0 && blen <= tail_line_cap {
                    gains[i] += 0.04 * blen as f64;
                }
            }
            if ext_tail < core_tail {
                let span_len = (core_tail - ext_tail) as f64;
                for i in ext_tail..core_tail {
                    let blen = self.line(i).len();
                    if blen > 0 && blen <= tail_line_cap {
                        let recency = 0.35 + 0.65 * ((i - ext_tail) as f64 / span_len);
                        let mut bonus = 0.015 * blen as f64 * recency;
                        if self.variant != Variant::NoPrior && contains(reference, i) {
                            bonus += 0.008 * blen as f64;
                        }
                        gains[i] += bonus;
                    }
                }
            }
        }
        let spans = if self.variant == Variant::Greedy {
            intervals::greedy(self.art, self.ranges, &gains, budget)
        } else {
            intervals::choose(self.art, self.ranges, &gains, budget)
        };
        (!spans.is_empty()).then_some(spans)
    }

    /// A long stack is one event. Repeated frames should make the triggering
    /// condition easier to see, not turn the last fifty frames into fifty votes.
    fn pool_frames(&self, values: &mut [f64]) {
        // Numbered build steps and compiler progress also start with "#".
        // Pool only consecutively numbered frames with an address or source
        // location, starting at the trace origin. Leave ambiguous runs alone.
        let frame = |i| -> Option<usize> {
            let line = strip_iso_ts_prefix(self.line(i).trim_start())
                .trim_start_matches([' ', '\t', '|', '>', '=']);
            let (index, rest) = line.strip_prefix('#')?.split_once(char::is_whitespace)?;
            let rest = rest.trim_start();
            let address = rest
                .strip_prefix("0x")
                .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_hexdigit()));
            let location = rest
                .as_bytes()
                .windows(2)
                .any(|w| w[0] == b':' && w[1].is_ascii_digit());
            if !address && !location {
                return None;
            }
            index.parse().ok()
        };
        let mut at = 0;
        while at < values.len() {
            let Some(first @ (0 | 1)) = frame(at) else {
                at += 1;
                continue;
            };
            let start = at;
            at += 1;
            while at < values.len() && frame(at) == Some(first + (at - start)) {
                at += 1;
            }
            if at - start < 3 {
                continue;
            }
            let mass: f64 = values[start..at].iter().sum();
            // Preserve discriminative lines, but discount repetition. Bound the
            // gain at both ends so one recursive trace cannot starve other jobs.
            for (rank, v) in values[start..at].iter_mut().enumerate() {
                *v /= (1.0 + rank as f64).sqrt();
            }
            let credit = (1.0 + mass.ln_1p()).min(4.0);
            for i in start.saturating_sub(3)..(start + 3).min(at) {
                values[i] += credit / (1.0 + 0.5 * i.abs_diff(start) as f64);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_template_key_hashes_full_first_two_words_not_initials() {
        assert_ne!(
            line_template_key("foo bar: 123"),
            line_template_key("fatal bug: 456"),
            "distinct first two words sharing initials must not collide"
        );
        assert_eq!(
            line_template_key("info worker: 123"),
            line_template_key("info worker: 999"),
            "identical first two words with different numbers should share template"
        );
    }

    #[test]
    fn error_family_signature_preserves_distinct_package_test_names() {
        let a = error_family_signature("FAIL cmd/argocd/commands.TestWaitOnApplicationStatus (0.03s)");
        let b = error_family_signature("FAIL util/db.TestClusterRaceCondition (22.37s)");
        assert_ne!(a, b, "distinct package-qualified Go test failures must stay separate");
    }
}
