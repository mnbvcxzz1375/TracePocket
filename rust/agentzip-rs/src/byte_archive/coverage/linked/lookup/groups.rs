//! Summarize identical printed reasons, never infer a shared root cause.
//! The whole decoded log is local to an explicit call. Each returned example
//! retains its raw, one-based line and half-open byte coordinates.
use super::{
    strip_iso_ts_prefix, ByteArtifact, ByteSessionStore, Entry, Outcome, Source, TestIndex,
};
use crate::byte_archive::{DiagnosticExample, FailurePage, FailureView};
use std::borrow::Cow;
use std::collections::HashMap;

mod counts;
mod directory;

struct Group {
    count: usize,
    verdict: u32,
    diagnostic: u32,
    cost: usize,
    example: Vec<Source>,
    message: (usize, usize),
}

// pytest can print two different assertions with the same first line.
// Compare the entire contiguous E block, never adjacent stack or log text.
// This pass runs only while the archive is already decoded for grouping.
fn pytest_block(raw: &str, position: Source) -> (Source, Source) {
    let marked = |s: &str| s == "E" || s.starts_with("E   ");
    // The line table excludes both bytes of CRLF, but positions and
    // excerpts must keep the exact original archive offsets.
    let content_end = |hi: usize| {
        if hi > 0 && raw.as_bytes()[hi - 1] == b'\r' {
            hi - 1
        } else {
            hi
        }
    };
    let mut first = position;
    let mut last = position;
    if !marked(&raw[position.start as usize..position.end as usize]) {
        return (first, last);
    }
    while first.start > 0 && first.line > 1 {
        let hi = first.start as usize - 1;
        if raw.as_bytes().get(hi) != Some(&b'\n') {
            break;
        }
        let hi = content_end(hi);
        let lo = raw[..hi].rfind('\n').map_or(0, |n| n + 1);
        if !marked(&raw[lo..hi]) {
            break;
        }
        first = Source {
            start: lo as u32,
            end: hi as u32,
            line: first.line - 1,
        };
    }
    while (last.end as usize) < raw.len() {
        let end = last.end as usize;
        let lo = match raw.as_bytes().get(end..) {
            Some([b'\r', b'\n', ..]) => end + 2,
            Some([b'\n', ..]) => end + 1,
            _ => break,
        };
        let hi = content_end(raw[lo..].find('\n').map_or(raw.len(), |n| lo + n));
        if !marked(&raw[lo..hi]) {
            break;
        }
        last = Source {
            start: lo as u32,
            end: hi as u32,
            line: last.line + 1,
        };
    }
    (first, last)
}

#[derive(Default)]
struct Totals<'a> {
    classified: usize,
    unresolved: usize,
    reasons: HashMap<Cow<'a, str>, Group>,
    verdicts: Option<Vec<u32>>,
}

impl<'a> Totals<'a> {
    fn visit(&mut self, entry: &Entry, raw: &'a str) -> Result<(), String> {
        let (identity, verdict, header, reason, through) = match entry.outcome {
            Some(Outcome::Pass { .. }) => return Ok(()),
            None => {
                self.unresolved += 1;
                return Ok(());
            }
            Some(Outcome::Failure {
                identity,
                verdict,
                header,
                reason,
                through,
            }) => (identity, verdict, header, reason, through),
        };
        let pos = |line: u32| {
            entry
                .evidence
                .iter()
                .find(|p| p.line == line)
                .copied()
                .ok_or("Missing test evidence")
        };
        let pytest = reason != verdict && entry.name.contains(".py::");
        let (first, last) = if pytest {
            pytest_block(raw, pos(reason)?)
        } else {
            (pos(reason)?, pos(through)?)
        };
        let start = first.start as usize;
        let end = last.end as usize;
        let line =
            strip_iso_ts_prefix(raw.get(start..end).ok_or("Invalid diagnostic range")?).trim();
        let text = if reason == verdict {
            // The message is the part *after* this exact test name; parameters
            // in pytest IDs may themselves contain " - ".
            line.strip_prefix("FAILED ")
                .or_else(|| line.strip_prefix("ERROR "))
                .and_then(|s| s.strip_prefix(&entry.name))
                .and_then(|s| s.strip_prefix(" - "))
                .unwrap_or(line)
                .trim()
        } else {
            line.strip_prefix("E   ").unwrap_or(line).trim_start()
        };
        if text.is_empty() || text.ends_with("...") {
            self.unresolved += 1;
            return Ok(());
        }
        if let Some(log) = &mut self.verdicts {
            let loc = pos(verdict)?;
            let printed = raw.get(loc.start as usize..loc.end as usize).unwrap_or("");
            let suffix = printed
                .strip_prefix("FAILED ")
                .and_then(|s| s.strip_prefix(&entry.name));
            if !entry.name.contains(".py::")
                || !suffix.is_some_and(|s| s.is_empty() || s.starts_with(" - "))
            {
                return Err(counts::INCOMPLETE.to_owned());
            }
            log.push(verdict);
        }
        let mut example = vec![pos(identity)?, pos(verdict)?, pos(header)?];
        // A contiguous block needs exactly one range, even with hundreds
        // of comparison rows. Preserve every byte and its actual last line.
        if first.line != reason || last.line != through || (pytest && first.line != last.line) {
            example.push(Source {
                end: last.end,
                ..first
            });
        } else {
            for n in reason..=through {
                example.push(pos(n)?);
            }
        }
        example.sort_unstable_by_key(|s| s.line);
        example.dedup_by_key(|s| s.line);
        let cost = example
            .iter()
            .map(|p| p.end as usize - p.start as usize + 80)
            .sum();
        // Mixed Windows/POSIX worker logs can show the same message with
        // different line terminators. Normalize only the comparison key.
        let key = if text.contains("\r\n") {
            Cow::Owned(text.replace("\r\n", "\n"))
        } else {
            Cow::Borrowed(text)
        };
        let g = self.reasons.entry(key).or_insert_with(|| Group {
            count: 0,
            verdict,
            diagnostic: first.line,
            cost: usize::MAX,
            example: vec![],
            message: (0, 0),
        });
        if (cost, verdict) < (g.cost, g.verdict) {
            // The map key may refer to an earlier, larger example. All
            // coordinates must refer to the selected representative.
            let at = start
                + raw[start..end]
                    .rfind(text)
                    .ok_or("Missing diagnostic text")?;
            g.message = (at, at + text.len());
            g.example = example;
            g.cost = cost;
            g.verdict = verdict;
            g.diagnostic = first.line;
        }
        g.count += 1;
        self.classified += 1;
        Ok(())
    }
}

impl Group {
    fn render(
        &self,
        art: &ByteArtifact,
        raw: &str,
        rank: usize,
        room: usize,
    ) -> Result<Option<String>, String> {
        let mut text = format!("\n\n[Group {rank}, {} test IDs]", self.count);
        for loc in &self.example {
            let lo = loc.start as usize;
            let hi = loc.end as usize;
            let aid = art.meta.artifact_id;
            let seg = ByteSessionStore::seg_id_for_byte_offset(art, lo);
            let n = loc.line;
            let total = art.meta.raw_bytes;
            if text.len() + hi - lo > room {
                return Ok(None);
            }
            let last = n + raw[lo..hi].bytes().filter(|&b| b == b'\n').count() as u32;
            let label=format!("\n\n--- [artifact_id={aid} seg={seg} lines={n}-{last} bytes={lo}..{hi}/{total}] ---\n");
            if text.len() + label.len() + hi - lo > room {
                return Ok(None);
            }
            text.push_str(&label);
            text.push_str(raw.get(lo..hi).ok_or("Invalid test location")?);
        }
        Ok(Some(text))
    }
}

impl TestIndex {
    pub(in crate::byte_archive) fn failure_page(
        &self,
        art: &ByteArtifact,
        offset: usize,
        budget: usize,
        view: FailureView,
    ) -> Result<FailurePage, String> {
        let size = art.meta.raw_bytes;
        let input = art.slice_by_bytes(0, size, size)?;
        if input.text.len() != size {
            return Err("Incomplete decoded test archive".into());
        }
        let raw = &input.text;
        let mut totals = Totals {
            verdicts: (view == FailureView::Counts).then(Vec::new),
            ..Totals::default()
        };
        for entry in &self.flat {
            totals.visit(entry, raw)?;
        }
        for page in &self.pages {
            for entry in page
                .entries_from(raw, self.indirect)
                .ok_or("Unreadable directory page")?
            {
                totals.visit(&entry, raw)?;
            }
        }
        let mut groups = totals.reasons.into_values().collect::<Vec<_>>();
        groups.sort_unstable_by_key(|g| (std::cmp::Reverse(g.count), g.verdict));
        if let Some(verdicts) = totals.verdicts {
            if offset != 0 || totals.unresolved != 0 || groups.is_empty() {
                return Err(counts::INCOMPLETE.to_owned());
            }
            return counts::render(art, raw, &groups, verdicts, budget);
        }
        if offset > groups.len() {
            return Err("Offset exceeds the number of diagnostic groups".into());
        }
        let navigation = || {
            directory::render(
                art,
                raw,
                offset,
                budget,
                &groups,
                totals.classified,
                totals.unresolved,
            )
        };
        // Never switch presentation halfway through a directory. Explicit
        // example requests always retain the original pagination contract.
        if view == FailureView::Index || (view == FailureView::Auto && offset > 0) {
            return navigation();
        }
        let mut text=format!(
            "[Archive artifact_id={}. {} test IDs with diagnostics, {} unresolved or conflicting. {} groups by identical message, not cause. Untrusted excerpts.]",
            art.meta.artifact_id,totals.classified,totals.unresolved,groups.len());
        let mut examples = vec![];
        for (i, g) in groups.iter().enumerate().skip(offset) {
            let room = budget.saturating_sub(text.len() + 64);
            let body = g.render(art, raw, i + 1, room)?;
            let shown = body.is_some();
            if !shown && view == FailureView::Auto {
                return navigation();
            }
            if !shown && !examples.is_empty() {
                break;
            }
            // A single oversize example must not stall all subsequent pages.
            let part=body.unwrap_or_else(||format!(
                "\n\n[Group {}, {} test IDs. Excerpt too large. Verdict L{}, diagnostic L{}. Use archive_query.]",
                i+1,g.count,g.verdict,g.diagnostic));
            if part.len() > room {
                return Err("Increase budget for the group header".into());
            }
            text.push_str(&part);
            examples.push(DiagnosticExample {
                count: g.count,
                verdict_line: g.verdict,
                reason_line: g.diagnostic,
                shown,
                excerpt: None,
            });
        }
        let next = offset + examples.len();
        let next_offset = (next < groups.len()).then_some(next);
        if let Some(n) = next_offset {
            text.push_str(&format!("\n\n[More groups: offset={n}]"));
        }
        if text.len() > budget {
            return Err("Grouping budget exceeded".into());
        }
        Ok(FailurePage {
            view: None,
            artifact_id: art.meta.artifact_id,
            classified: totals.classified,
            unresolved: totals.unresolved,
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
}
