//! Short-lived index over the *sanitized* archive. No log text is retained,
//! only names and line coordinates. An ambiguous alias is a normal search.
use super::{family, leaf, strip_iso_ts_prefix, Failure, Plan};
use crate::byte_archive::{
    ByteArtifact, ByteSessionStore, QueryRequest, SliceResult, TestDirectoryStats, TestRecord,
};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy)]
struct Source {
    line: u32,
    start: u32,
    end: u32,
}

struct Entry {
    name: String,
    evidence: Vec<Source>,
    // Unlike manual retrieval, narrowing the model's view requires a
    // non-conflicting verdict and, for failures, a complete diagnostic.
    outcome: Option<Outcome>,
}

enum Outcome {
    Pass {
        identity: u32,
        verdict: u32,
    },
    Failure {
        identity: u32,
        verdict: u32,
        header: u32,
        reason: u32,
        through: u32,
    },
}

mod groups;
mod pages;

#[derive(Default)]
pub(in crate::byte_archive) struct TestIndex {
    flat: Vec<Entry>,
    pages: Box<[pages::Page]>,
    indirect: bool,
}

fn short_name(name: &str) -> &str {
    leaf(name.split_once(" (").map_or(name, |s| s.0))
}

impl Entry {
    fn matches(&self, query: &str) -> bool {
        let short = short_name(&self.name);
        query == self.name
            || query == short
            || query == family(short)
            || (family(query).contains("::")
                && self
                    .name
                    .strip_suffix(query)
                    .is_some_and(|prefix| prefix.ends_with("::") && !prefix.contains('[')))
    }
}

impl TestIndex {
    pub(super) fn build(p: &Plan, failures: &[Failure], passes: &HashMap<&str, usize>) -> Self {
        // Reject a whole oversized index. Dropping only some rows could
        // silently turn an ambiguous name into an apparent unique match.
        if p.text.len() > u32::MAX as usize || failures.len() + passes.len() > 65_536 {
            return Self::default();
        }
        let source = |i: usize| Source {
            line: i as u32 + 1,
            start: p.ranges[i].0 as u32,
            end: p.ranges[i].1 as u32,
        };
        let mut records = Vec::new();
        let mut seen = HashSet::new();
        let mut name_bytes = 0;
        for f in failures {
            let mut lines = Vec::new();
            for i in [
                f.passed_later,
                Some(f.identity),
                Some(f.verdict),
                f.header,
                f.reason,
                f.frame,
            ]
            .into_iter()
            .flatten()
            {
                if !lines.contains(&i) {
                    lines.push(i);
                }
            }
            if f.ambiguous {
                lines.clear();
            }
            name_bytes += f.id.len();
            let number = |i: usize| i as u32 + 1;
            let outcome = if f.ambiguous || f.after_pass.is_some() || f.passed_later.is_some() {
                None
            } else {
                let inline = f.inline && !p.line(f.verdict).trim_end().ends_with("...");
                let pair = f
                    .header
                    .zip(f.reason)
                    .filter(|&(_, r)| {
                        super::events::stated_reason(p.line(r))
                            || (f.id.contains(".py::") && super::events::corroborated_class(p, r))
                    })
                    .or_else(|| inline.then_some((f.verdict, f.verdict)));
                pair.and_then(|(h, r)| {
                    // A panic location alone does not explain a failure.
                    // Include its actual message and both assertion operands,
                    // or leave the broad view intact if they do not fit.
                    let line = |i: usize| {
                        (i < p.ranges.len()).then(|| strip_iso_ts_prefix(p.line(i)).trim())
                    };
                    let mut through = r;
                    let label = line(r)?;
                    if line(h)?.starts_with("---- ") && line(h)?.ends_with(" stdout ----") {
                        // A different worker can panic inside a test or print
                        // its own diagnostic. A named record requires the
                        // runner's exact owner, even when the test name is long.
                        let (owner, suffix) = label.strip_prefix("thread '")?.split_once('\'')?;
                        if owner != f.id
                            || !(suffix.starts_with(" panicked at ")
                                || suffix
                                    .strip_prefix(" (")
                                    .and_then(|s| s.split_once(") panicked at "))
                                    .is_some_and(|(n, _)| n.parse::<u64>().is_ok()))
                        {
                            return None;
                        }
                    }
                    if line(f.verdict)?.starts_with("--- FAIL: ") {
                        through = super::events::golang::through(r, p.ranges.len(), line)?;
                    } else if f.id.contains(".py::")
                        && label
                            .strip_prefix("E   ")
                            .and_then(|s| s.trim_start().strip_suffix(':'))
                            .is_some_and(|s| !s.contains(char::is_whitespace))
                    {
                        // A bare "ValueError:" can introduce a short, multi-line
                        // diagnostic. Preserve the class as the cited reason.
                        let marked = |s: &str| s == "E" || s.starts_with("E   ");
                        let mut first_text = None;
                        while through - r < 3 && line(through + 1).is_some_and(marked) {
                            through += 1;
                            if first_text.is_none() && line(through)? != "E" {
                                first_text = Some(through);
                            }
                        }
                        // Long tables can consume the entire small named view.
                        // Keep the first explanatory row. Group comparison still
                        // reads the whole block from its archive coordinates.
                        if line(through + 1).is_some_and(marked) {
                            through = first_text?;
                        }
                    } else if label.contains(" panicked at ") && label.ends_with(':') {
                        let next = line(r + 1)?;
                        if next.is_empty() || next.starts_with("note:") || next.starts_with("----")
                        {
                            return None;
                        }
                        through += 1;
                        if next.starts_with("assertion ")
                            && next.contains("failed")
                            && (next.contains(" == ")
                                || next.contains(" != ")
                                || line(r + 2).is_some_and(|s| s.starts_with("left:")))
                        {
                            if !line(r + 2)?.starts_with("left:")
                                || !line(r + 3)?.starts_with("right:")
                            {
                                return None;
                            }
                            through += 2;
                        }
                    } else if label.starts_with("Error:")
                        && line(r + 1).is_some_and(|s| s.starts_with("expected:"))
                    {
                        if !line(r + 2)?.starts_with("actual:") {
                            return None;
                        }
                        through += 2;
                    }
                    // An assertion can quote the exception it received on
                    // the next E row. Prefer that detail to a bare filename,
                    // but do not let it replace or disqualify the primary row.
                    let pytest = f.id.contains(".py::");
                    let quoted = pytest
                        && through == r
                        && label.starts_with("E   ")
                        && line(r + 1).is_some_and(|next| {
                            next.len() <= 384
                                && next
                                    .strip_prefix("E   ")
                                    .map(str::trim_start)
                                    .is_some_and(super::events::diagnostic_class)
                        });
                    let preferred = through + usize::from(quoted);
                    let optional_frame = if preferred > r && pytest {
                        f.frame
                            .filter(|&i| i != h && i != f.verdict && i != f.identity && i != r)
                    } else {
                        None
                    };
                    if let Some(i) = optional_frame {
                        lines.retain(|&n| n != i);
                    }
                    for i in r + 1..=preferred {
                        if !lines.contains(&i) {
                            lines.push(i);
                        }
                    }
                    if let Some(i) = optional_frame.filter(|i| !lines.contains(i)) {
                        lines.push(i);
                    }
                    Some(Outcome::Failure {
                        identity: number(f.identity),
                        verdict: number(f.verdict),
                        header: number(h),
                        reason: number(r),
                        through: number(through),
                    })
                })
            };
            records.push(Entry {
                name: f.id.into(),
                evidence: lines.into_iter().map(source).collect(),
                outcome,
            });
            seen.insert(f.id);
        }
        for (&name, &i) in passes {
            if !seen.contains(name) {
                name_bytes += name.len();
                let split = i > 0
                    && strip_iso_ts_prefix(p.line(i - 1)).trim() == name
                    && !strip_iso_ts_prefix(p.line(i)).trim().starts_with(name);
                let first = i - usize::from(split);
                records.push(Entry {
                    name: name.into(),
                    evidence: (first..=i).map(source).collect(),
                    outcome: Some(Outcome::Pass {
                        identity: first as u32 + 1,
                        verdict: i as u32 + 1,
                    }),
                });
            }
        }
        if records.len() > 4096 || name_bytes > 256 * 1024 {
            // Oversize directories are optional. Never retain an incomplete
            // directory: a missing page could turn an alias into a false hit.
            Self::pack(&records, None)
                .or_else(|| {
                    if p.text.len() > 10 * 1024 * 1024 {
                        return None;
                    }
                    let mut labels = HashMap::new();
                    for f in failures {
                        labels.insert(f.id, f.identity);
                    }
                    for (&name, &line) in passes {
                        // A unittest description can be on its own line.
                        let prior = line > 0
                            && strip_iso_ts_prefix(p.line(line - 1)).trim() == name
                            && !strip_iso_ts_prefix(p.line(line)).trim().starts_with(name);
                        labels.entry(name).or_insert(line - usize::from(prior));
                    }
                    let at = |name: &str| {
                        let row = *labels.get(name)?;
                        let local = p.line(row).find(name)?;
                        let start = p.ranges[row].0.checked_add(local)?;
                        if p.text.get(start..start.checked_add(name.len())?)? != name {
                            return None;
                        }
                        u32::try_from(start).ok()
                    };
                    Self::pack(&records, Some(&at))
                })
                .unwrap_or_default()
        } else {
            Self {
                flat: records,
                ..Self::default()
            }
        }
    }

    pub(in crate::byte_archive) fn is_empty(&self) -> bool {
        self.flat.is_empty() && self.pages.is_empty()
    }

    fn find(&self, query: &str) -> Option<&Entry> {
        if !(4..=768).contains(&query.len()) {
            return None;
        }
        let mut matches = self.flat.iter().filter(|r| r.matches(query));
        let first = matches.next()?;
        matches.next().is_none().then_some(first)
    }

    // unittest verbose output can put a human-readable description on the
    // verdict line below the method ID. A title must match the entire field.
    // Do not index free text or silently accept the first of multiple hits.
    pub(in crate::byte_archive) fn title_key(
        &self,
        art: &ByteArtifact,
        title: &str,
    ) -> Result<(Option<(String, u32)>, usize), String> {
        if art.meta.tool_name != "bash"
            || art.meta.raw_bytes > 10 * 1024 * 1024
            || !(8..=384).contains(&title.len())
            || title.trim() != title
            || !title.contains(' ')
            || title.contains(" ... ")
            || title.chars().any(char::is_control)
        {
            return Ok((None, 0));
        }
        let size = art.meta.raw_bytes;
        let raw = art.slice_by_bytes(0, size, size)?;
        if raw.text.len() != size {
            return Err("Incomplete test output".into());
        }
        let blocks = art.compressed_blocks.len();
        let mut previous = "";
        let mut hit = None;
        for (i, row) in raw.text.split('\n').enumerate() {
            let line = row.trim_end_matches('\r');
            if let Some(status) = line
                .strip_prefix(title)
                .and_then(|s| s.strip_prefix(" ... "))
            {
                if hit.is_some()
                    || !matches!(status, "ok" | "FAIL" | "ERROR")
                    || !previous.starts_with("test_")
                    || !previous.ends_with(')')
                    || previous.len() > 768
                {
                    return Ok((None, blocks));
                }
                let Some((method, class)) =
                    previous.strip_suffix(')').and_then(|s| s.split_once(" ("))
                else {
                    return Ok((None, blocks));
                };
                if !std::iter::once(method).chain(class.split('.')).all(|part| {
                    !part.is_empty() && part.chars().all(|c| c.is_alphanumeric() || c == '_')
                }) {
                    return Ok((None, blocks));
                }
                hit = Some((previous.to_string(), i as u32 + 1));
            }
            previous = line;
        }
        Ok((hit, blocks))
    }

    // Only called for an explicit artifact and an exact case-sensitive name.
    // Cap all excerpts (even giant assertion dumps) at the tool's window.
    pub(in crate::byte_archive) fn fetch(
        &self,
        art: &ByteArtifact,
        req: &QueryRequest,
    ) -> Result<(Vec<SliceResult>, usize), String> {
        let mut excerpts = Vec::new();
        let mut blocks = HashMap::new();
        if req.ignore_case || req.budget_bytes < 512 {
            return Ok((excerpts, 0));
        }
        let Some(entry) = self.find(&req.query) else {
            return Ok((excerpts, 0));
        };
        let mut remaining = req.budget_bytes;
        for item in &entry.evidence {
            let start = item.start as usize;
            let end = (item.end as usize).min(start.saturating_add(req.window_bytes));
            let sid = ByteSessionStore::seg_id_for_byte_offset(art, start);
            let charge = ByteSessionStore::span_header_len(
                art.meta.artifact_id,
                sid,
                item.line,
                item.line,
                start,
                end,
            ) + 1
                + ByteSessionStore::usize_decimal_len(art.meta.raw_bytes)
                + if excerpts.is_empty() { 0 } else { 2 };
            if charge + end - start > remaining || end == start {
                if excerpts.is_empty() {
                    return Ok((excerpts, 0));
                }
                continue;
            }
            let mut data = Vec::with_capacity(end - start);
            for seg in &art.segments[sid as usize..] {
                if seg.byte_start >= end {
                    break;
                }
                let block = match blocks.entry(seg.block_id) {
                    std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                    std::collections::hash_map::Entry::Vacant(e) => {
                        e.insert(art.decode_block(seg.block_id)?)
                    }
                };
                let local = seg.offset_in_block as usize;
                let from = local + start.saturating_sub(seg.byte_start);
                let to = local + end.min(seg.byte_end) - seg.byte_start;
                data.extend_from_slice(&block[from..to]);
            }
            let mut valid = data.len();
            if let Err(err) = std::str::from_utf8(&data) {
                valid = err.valid_up_to();
            }
            data.truncate(valid);
            let text = String::from_utf8(data).map_err(|e| e.to_string())?;
            if excerpts.is_empty() && !text.contains(&req.query) {
                return Ok((excerpts, blocks.len()));
            }
            remaining -= charge + text.len();
            excerpts.push(SliceResult {
                artifact_id: art.meta.artifact_id,
                seg_id: sid,
                byte_start: start,
                byte_end: start + text.len(),
                line_start: item.line,
                line_end: item.line,
                total_bytes: art.meta.raw_bytes,
                truncated_left: start > 0,
                truncated_right: start + text.len() < art.meta.raw_bytes,
                text,
            });
        }
        excerpts.sort_by_key(|s| s.byte_start);
        Ok((excerpts, blocks.len()))
    }

    pub(in crate::byte_archive) fn delivered(
        &self,
        req: &QueryRequest,
        slices: &[SliceResult],
    ) -> Option<TestRecord> {
        let entry = self.find(&req.query)?;
        let complete = |line: u32| {
            let pos = entry.evidence.iter().find(|pos| pos.line == line)?;
            slices.iter().find(|s| {
                Some(s.artifact_id) == req.artifact_id
                    && s.line_start == line
                    && s.line_end == line
                    && s.byte_start == pos.start as usize
                    && s.byte_end == pos.end as usize
                    && !s.text.is_empty()
            })
        };
        let (status, identity, verdict, diagnostic) = match *entry.outcome.as_ref()? {
            Outcome::Pass { identity, verdict } => ("passed", identity, verdict, None),
            Outcome::Failure {
                identity,
                verdict,
                header,
                reason,
                through,
            } => {
                complete(header)?;
                for required in reason..=through {
                    complete(required)?;
                }
                ("failed", identity, verdict, Some(reason))
            }
        };
        let name = &entry.name;
        if !complete(identity)?.text.contains(name) {
            return None;
        }
        complete(verdict)?;
        Some(TestRecord {
            name: name.clone(),
            status,
            identity,
            verdict,
            diagnostic,
        })
    }
}
