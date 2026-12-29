//! One short, verbatim navigation hint per diagnostic. The selector sees
//! only distinct messages; neither a repeated test ID nor a nearby log line
//! can vote for a snippet. Never join detached bytes into one quotation.
use super::{ByteArtifact, DiagnosticExample, FailurePage, Group};
use crate::byte_archive::DiagnosticQuote;
use std::collections::HashMap;

const WIDTH: usize = 96;
const FOOTER: usize = 48;

fn snippet<'a>(text: &'a str, q: &DiagnosticQuote) -> &'a str {
    &text[q.byte_start..q.byte_end]
}

// In sorted order a string shares its longest common prefix with a neighbor.
// Propose a centered window near the first distinguishing byte as well as
// head and tail. A prefix or a clipped fragment need not be globally unique.
fn pivots(texts: &[&str]) -> Vec<usize> {
    let mut order = (0..texts.len()).collect::<Vec<_>>();
    order.sort_unstable_by_key(|&i| texts[i]);
    let mut at = vec![0usize; texts.len()];
    for pair in order.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        let n = texts[a]
            .bytes()
            .zip(texts[b].bytes())
            .take_while(|(x, y)| x == y)
            .count();
        at[a] = at[a].max(n);
        at[b] = at[b].max(n);
    }
    at
}

fn windows(message: &str, pivot: usize, g: &Group) -> Vec<DiagnosticQuote> {
    let mut result = Vec::new();
    let mut base = 0;
    for (index, row) in message.split('\n').enumerate() {
        let trimmed = row.trim();
        let lo = base;
        let start = base + row.len() - row.trim_start().len();
        base += row.len() + 1;
        if trimmed.is_empty() {
            continue;
        }
        // Never build a potentially quadratic set of candidate strings
        // from a long pytest diff. Keep the first lines, the first
        // distinguishing row, and the last row.
        if index >= 4 && !(lo..base).contains(&pivot) && base <= message.len() {
            continue;
        }
        let last = trimmed.len().saturating_sub(WIDTH);
        let center = pivot
            .saturating_sub(start)
            .saturating_sub(WIDTH / 2)
            .min(last);
        let mut previous = None;
        for desired in [0, center, last] {
            let left = trimmed.ceil_char_boundary(desired);
            if previous == Some(left) {
                continue;
            }
            previous = Some(left);
            let right = trimmed.floor_char_boundary((left + WIDTH).min(trimmed.len()));
            if right <= left {
                continue;
            }
            result.push(DiagnosticQuote {
                line: g.diagnostic + index as u32,
                byte_start: g.message.0 + start + left,
                byte_end: g.message.0 + start + right,
                clipped_left: left > 0,
                clipped_right: right < trimmed.len(),
            });
        }
    }
    result
}

fn select(raw: &str, groups: &[Group]) -> Result<Vec<DiagnosticQuote>, String> {
    let messages = groups
        .iter()
        .map(|g| {
            raw.get(g.message.0..g.message.1)
                .ok_or("Invalid diagnostic text")
        })
        .collect::<Result<Vec<_>, _>>()?;
    let anchors = pivots(&messages);
    let mut candidates = Vec::with_capacity(groups.len());
    let mut frequencies = HashMap::<&str, usize>::new();
    for (i, g) in groups.iter().enumerate() {
        let choices = windows(messages[i], anchors[i], g);
        for (j, c) in choices.iter().enumerate() {
            let text = snippet(raw, c);
            if !choices[..j].iter().any(|p| snippet(raw, p) == text) {
                *frequencies.entry(text).or_default() += 1;
            }
        }
        candidates.push(choices);
    }
    candidates
        .into_iter()
        .map(|choices| {
            choices
                .into_iter()
                .min_by_key(|q| {
                    let text = snippet(raw, q);
                    // A thread location includes an arbitrary worker number; when
                    // informative, prefer an actual assertion or panic message.
                    let location = text.starts_with("thread '") && text.contains(" panicked at ");
                    (
                        frequencies[text],
                        location,
                        q.clipped_left || q.clipped_right,
                    )
                })
                .ok_or_else(|| "No diagnostic snippet".to_string())
        })
        .collect()
}

pub(super) fn render(
    art: &ByteArtifact,
    raw: &str,
    offset: usize,
    budget: usize,
    groups: &[Group],
    classified: usize,
    unresolved: usize,
) -> Result<FailurePage, String> {
    let mut text=format!(
        "[Archive artifact_id={}. {classified} test IDs, {unresolved} unresolved. {} groups. Index only. Offset xCount V=verdict D=diagnostic L=untrusted excerpt. Open examples at offset.]",
        art.meta.artifact_id,groups.len());
    let chosen = select(raw, groups)?;
    let mut examples = vec![];
    for (i, q) in chosen.into_iter().enumerate().skip(offset) {
        let g = &groups[i];
        let left = if q.clipped_left { "…" } else { "" };
        let right = if q.clipped_right { "…" } else { "" };
        let row = format!(
            "\n{i} x{} V{} D{} L{} {left}{}{right}",
            g.count,
            g.verdict,
            g.diagnostic,
            q.line,
            snippet(raw, &q)
        );
        if text.len() + row.len() + FOOTER > budget {
            if examples.is_empty() {
                return Err("Increase budget for the directory".into());
            }
            break;
        }
        text.push_str(&row);
        examples.push(DiagnosticExample {
            count: g.count,
            verdict_line: g.verdict,
            reason_line: g.diagnostic,
            shown: false,
            excerpt: Some(q),
        });
    }
    let next = offset + examples.len();
    let next_offset = (next < groups.len()).then_some(next);
    if let Some(n) = next_offset {
        text.push_str(&format!("\n[More groups: offset={n}]"));
    }
    if text.len() > budget {
        return Err("Directory budget exceeded".into());
    }
    Ok(FailurePage {
        view: Some("index"),
        artifact_id: art.meta.artifact_id,
        classified,
        unresolved,
        distinct: groups.len(),
        offset,
        next_offset,
        examples,
        output_bytes: text.len(),
        formatted_text: text,
        blocks_decoded: art.compressed_blocks.len(),
        elapsed_ms: 0.0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn repeated_unicode_context_does_not_hide_a_single_differing_value() {
        let mut raw = String::new();
        let mut groups = Vec::new();
        for k in 0..100 {
            let start = raw.len();
            raw.push_str(&format!(
                "shared failure\n{} case-{k:03} {}",
                "雨".repeat(75),
                "𠮷".repeat(70)
            ));
            groups.push(Group {
                count: 1,
                verdict: 3,
                diagnostic: 8,
                cost: 0,
                example: vec![],
                message: (start, raw.len()),
            });
        }
        let result = select(&raw, &groups).unwrap();
        assert_eq!(result.len(), 100);
        for (k, q) in result.iter().enumerate() {
            assert_eq!(q.line, 9);
            let t = snippet(&raw, q);
            assert!(q.clipped_left && q.clipped_right && t.len() <= WIDTH);
            assert!(t.contains(&format!("case-{k:03}")));
        }
    }
}
