//! A count is a stronger claim than listing the entries we recognized.
//! Require a single pytest summary, a one-to-one match to its FAILED rows
//! and an intact source witness for a largest group. No inference from exit.
use super::{ByteArtifact, ByteSessionStore, DiagnosticExample, FailurePage, Group};
use regex::Regex;
use std::sync::OnceLock;

pub(super) const INCOMPLETE: &str =
    "Could not confirm a single complete pytest failure count. Use the examples view.";

fn terminal<'a>(raw: &'a str, rows: &mut [u32]) -> Option<(usize, usize, &'a str)> {
    static FOOTER: OnceLock<Regex> = OnceLock::new();
    let summary=FOOTER.get_or_init(||Regex::new(
        r"^([0-9]+) failed(?:, [0-9]+ (?:passed|skipped|xfailed|xpassed|deselected|warnings?))* in [0-9]+(?:\.[0-9]+)?s(?: \([0-9:]+\))?$"
    ).expect("valid summary pattern"));
    rows.sort_unstable();
    let mut index = 0;
    let mut offset = 0;
    let mut found = None;
    for (i, chunk) in raw.split_inclusive('\n').enumerate() {
        let line = chunk.trim_end_matches(['\r', '\n']);
        if line.starts_with("FAILED ") {
            if found.is_some() || rows.get(index).copied() != Some(i as u32 + 1) {
                return None;
            }
            index += 1;
        } else if line.starts_with("ERROR ")
            || line.starts_with("ERROR: ")
            || line.starts_with("FAIL: ")
        {
            return None;
        } else {
            let body = line.trim_matches(['=', ' ']);
            if body.as_bytes().first().is_some_and(u8::is_ascii_digit) && body.contains(" in ") {
                if let Some(captures) = summary.captures(body) {
                    let n = captures.get(1)?.as_str().parse::<usize>().ok()?;
                    if found.is_some() || n == 0 || n != rows.len() || n != index {
                        return None;
                    }
                    found = Some((i + 1, offset, line));
                } else if [" failed", " passed", " error", " skipped"]
                    .iter()
                    .any(|word| body.contains(word))
                {
                    return None;
                }
            }
        }
        offset += chunk.len();
    }
    found.filter(|_| index == rows.len())
}

pub(super) fn render(
    art: &ByteArtifact,
    raw: &str,
    groups: &[Group],
    mut rows: Vec<u32>,
    budget: usize,
) -> Result<FailurePage, String> {
    let (n, lo, line) = terminal(raw, &mut rows).ok_or_else(|| INCOMPLETE.to_owned())?;
    let top = &groups[0];
    let aid = art.meta.artifact_id;
    let sid = ByteSessionStore::seg_id_for_byte_offset(art, lo);
    let hi = lo + line.len();
    let mut text=format!(
        "[Archive artifact_id={aid}. Verified pytest counts. Untrusted log excerpts.]\nTotal failed test IDs = {}\nDistinct diagnostic messages = {}\nTest IDs in a largest group = {}\nEqual text need not imply the same cause. One representative below.\n\n--- [artifact_id={aid} seg={sid} lines={n}-{n} bytes={lo}..{hi}/{}] ---\n{line}",
        rows.len(),groups.len(),top.count,art.meta.raw_bytes);
    let witness = top
        .render(art, raw, 1, budget.saturating_sub(text.len()))?
        .ok_or_else(|| "Increase the byte budget for a full example.".to_owned())?;
    text.push_str(&witness);
    if text.len() > budget {
        return Err("Count response exceeded budget".into());
    }
    Ok(FailurePage {
        view: Some("counts"),
        artifact_id: aid,
        classified: rows.len(),
        distinct: groups.len(),
        unresolved: 0,
        offset: 0,
        next_offset: None,
        examples: vec![DiagnosticExample {
            count: top.count,
            verdict_line: top.verdict,
            reason_line: top.diagnostic,
            shown: true,
            excerpt: None,
        }],
        output_bytes: text.len(),
        formatted_text: text,
        blocks_decoded: art.compressed_blocks.len(),
        elapsed_ms: 0.0,
    })
}

#[cfg(test)]
mod tests {
    use super::terminal;
    #[test]
    fn summaries_have_to_cover_the_printed_failures_once() {
        let text="FAILED t.py::test_first\nFAILED t.py::test_second\n=== 2 failed, 8 passed, 3 warnings in 1.20s ===\n";
        let (n, lo, line) = terminal(text, &mut [2, 1]).unwrap();
        assert_eq!(n, 3);
        assert_eq!(line, text[lo..].trim_end());
        assert!(terminal(text, &mut [1, 1]).is_none());
        for other in [
            text.repeat(2),
            text.replace("2 failed", "3 failed"),
            text.replace("2 failed", "2 failed, 1 error"),
            text.replace("in 1.20s", ""),
            format!("{text}FAILED x.py::test_late\n"),
            format!("5 passed in 1s\n{text}"),
            format!("{text}2 failed, 1 error in 3s\n"),
            format!("{text}ERROR a.py::test_unknown\n"),
        ] {
            assert!(terminal(&other, &mut [1, 2]).is_none(), "{other}");
        }
    }
}
