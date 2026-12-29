//! Evidence for *distinct* failed checks, then the traceback belonging to each.
//! IDs and traceback headers are sparse anchors, often thousands of lines apart.
//! Keep exact spans in source order. A link is a selection constraint, never a
//! generated diagnosis. Logs without a strong anchor retain the general ranker.

use super::{
    strip_iso_ts_prefix, ByteArtifact, ByteSessionStore, HashMap, HashSet, Plan, SliceResult, Span,
};
use crate::byte_archive::{bash_error_signature, slice_centered_utf8};
mod lookup;
pub(in crate::byte_archive) use lookup::TestIndex;

mod events;
mod unittest;
use events::{detail_end, detail_header, failures, family, leaf, pass_id, verdict, Failure};

// Inclusive line intervals. Only clipped rows have a different byte extent;
// keep those as singletons so a merge can never reintroduce their hidden bytes.
#[derive(Clone)]
struct Pack<'a> {
    art: &'a ByteArtifact,
    ranges: &'a [Span],
    clipped: &'a HashSet<usize>,
    spans: Vec<Span>,
    budget: usize,
    used: usize,
}

impl Pack<'_> {
    fn contains(&self, line: usize) -> bool {
        let i = self.spans.partition_point(|&(_, b)| b < line);
        self.spans.get(i).is_some_and(|&(a, _)| a <= line)
    }

    // Charge a bundle only after merging it with everything already selected.
    // A rejected bundle leaves no orphan exception behind.
    fn accept(&mut self, lines: &[usize]) -> bool {
        if lines.iter().all(|&i| self.contains(i)) {
            return true;
        }
        let mut spans = self.spans.clone();
        for &i in lines {
            let at = spans.partition_point(|&(_, b)| b < i);
            if spans.get(at).is_some_and(|&(s, _)| s <= i) {
                continue;
            }
            let join = |a: usize, b: usize| {
                !self.clipped.contains(&a)
                    && !self.clipped.contains(&b)
                    && (a + 1 == b || self.ranges[b].0.saturating_sub(self.ranges[a].1) <= 44)
            };
            let left = at > 0 && join(spans[at - 1].1, i);
            let right = at < spans.len() && join(i, spans[at].0);
            match (left, right) {
                (true, true) => {
                    spans[at - 1].1 = spans[at].1;
                    spans.remove(at);
                }
                (true, false) => spans[at - 1].1 = i,
                (false, true) => spans[at].0 = i,
                (false, false) => spans.insert(at, (i, i)),
            }
        }
        let used = ByteSessionStore::exact_spans_emitted_bytes(self.art, self.ranges, &spans);
        if used > self.budget {
            return false;
        }
        self.spans = spans;
        self.used = used;
        true
    }

    fn include_reason(&mut self, f: &Failure) {
        if let (Some(h), Some(r)) = (f.header, f.reason) {
            self.accept(&[f.identity, f.verdict, h, r]);
        }
    }

    fn extend_evidence(&mut self, f: &Failure, depth: usize) {
        let (Some(h), Some(r)) = (f.header, f.reason) else {
            return;
        };
        if !self.contains(h) || !self.contains(r) {
            return;
        }
        // Compact blocks with several actual/expected fields are one
        // explanation. Prefer their interior to detached nearby error lines.
        if h + depth < r {
            self.accept(&[h + depth]);
            if r - depth > h {
                self.accept(&[r - depth]);
            }
        }
    }
}

impl Plan<'_> {
    pub(in crate::byte_archive) fn linked(
        &self,
        query: &str,
        weights: &[f64],
        budget: usize,
        ids_only: bool,
        index: &mut TestIndex,
    ) -> Option<(String, Vec<SliceResult>)> {
        if budget < 512 || self.ranges.len() > 180_000 {
            return None;
        }
        let mut passes = HashMap::new();
        let mut rows = failures(self, query, &mut passes);
        if !ids_only {
            *index = TestIndex::build(self, &rows, &passes);
        }
        let focused_pass = self
            .hits
            .iter()
            .map(|hit| hit.line)
            .find(|&i| pass_id(strip_iso_ts_prefix(self.line(i)).trim()).is_some());
        let large = self
            .hits
            .iter()
            .find(|h| self.line(h.line).len() > budget / 2);
        if rows.is_empty() && large.is_none_or(|h| self.line(h.line).len() >= self.text.len() / 2) {
            return None;
        }
        // If strong verdicts already start their own short contiguous error
        // blocks, there is no cross-section discovery problem. Let v2 retain
        // depth (including additional assertions in the same test).
        if !rows.is_empty()
            && large.is_none()
            && rows.iter().all(|f| {
                let go_suite = strip_iso_ts_prefix(self.line(f.verdict))
                    .trim_start()
                    .starts_with("--- FAIL: ");
                let compact = f.header == Some(f.verdict)
                    && f.reason.is_some_and(|r| {
                        r.saturating_sub(f.verdict) <= 12 && self.line(r).len() < budget / 2
                    });
                !f.focused
                    && f.passed_later.is_none()
                    && !f.inline
                    && weights[f.verdict] >= 3.0
                    && (compact || (go_suite && (f.header.is_none() || self.text.len() <= budget)))
            })
        {
            return None;
        }
        if ids_only {
            for f in &mut rows {
                f.header = None;
                f.reason = None;
                f.frame = None;
            }
        }
        let text = self.text;
        let mut ranges = self.ranges.to_vec();
        let mut clipped = HashSet::new();
        for h in self.hits.iter().take(4).chain(large) {
            let (a, b) = self.ranges[h.line];
            if b - a > budget / 2 && clipped.insert(h.line) {
                let (s, e, _) = slice_centered_utf8(
                    &text.as_bytes()[a..b],
                    h.start - a,
                    h.end - a,
                    (budget / 4).clamp(160, 1024),
                );
                ranges[h.line] = (a + s, a + e);
            }
        }
        // An oversized comparison dump may still start with an informative
        // exception type. Preserve a UTF-8 prefix and its true byte range.
        for i in rows.iter().filter_map(|f| f.reason) {
            let (a, b) = self.ranges[i];
            if b - a > budget.saturating_sub(384) && clipped.insert(i) {
                ranges[i].1 = text.floor_char_boundary(a + (budget / 4).clamp(128, 1024));
            }
        }
        let n = ranges.len();
        let mut pack = Pack {
            art: self.art,
            ranges: &ranges,
            clipped: &clipped,
            spans: vec![],
            budget: budget - 128,
            used: 0,
        };
        // An explicitly named failure and a different-family witness have
        // priority over a large batch of parameterized variants.
        if let Some(i) = focused_pass {
            pack.accept(&[i]);
        }
        for f in rows.iter().filter(|f| f.passed_later.is_some()).take(128) {
            if let Some(passed) = f.passed_later {
                pack.accept(&[f.identity, f.verdict, passed]);
            }
        }
        if let Some(f) = rows.first().filter(|f| f.focused) {
            pack.accept(&[f.identity, f.verdict]);
            pack.include_reason(f);
        }
        if let Some(h) = large {
            pack.accept(&[h.line]);
        }
        if self.line(n - 1).len() < budget / 8 && !self.line(n - 1).trim().is_empty() {
            pack.accept(&[n - 1]);
        }
        let aggregate = self.protect_collection(&mut pack, budget);
        self.reserve_witnesses(&mut pack, &rows, aggregate);
        self.expand_diagnostics(&mut pack, &rows, weights, budget);
        self.add_context(&mut pack, weights);
        if !ids_only && self.text.contains("Ran ") && self.text.contains("FAILED (") {
            if let Some((a, b)) = unittest::terminal(n, |i| self.line(i)) {
                unittest::retain_pair(self, &mut pack, [a, b], budget);
            }
        }
        self.render_linked(&pack, &rows, budget)
    }

    fn protect_collection(&self, pack: &mut Pack, budget: usize) -> Option<usize> {
        let n = self.ranges.len();
        // A failing command can finish with many cleanup steps or a checkout.
        // Protect the most recent aggregate outcome as well as the final line.
        let aggregate = (n.saturating_sub(100)..n).rev().find(|&i| {
            let t = strip_iso_ts_prefix(self.line(i)).trim();
            t.len() < budget / 8
                && (t.starts_with("FAILED (")
                    || t.starts_with("test result:")
                    || t.starts_with("tests finished:")
                    || (t.contains(" passed") && (t.contains(" failed") || t.contains(" error"))))
        });
        // An import/collection error prevents a test from running and may
        // not have a result row. Preserve one compact chain of source sites
        // and its exception even when the short report alone fills the budget.
        if let Some(i) = (0..n).find(|&i| {
            let t = strip_iso_ts_prefix(self.line(i)).trim();
            t.starts_with("___") && t.contains("ERROR collecting ")
        }) {
            let start = if i > 0
                && strip_iso_ts_prefix(self.line(i - 1))
                    .trim()
                    .starts_with("===")
            {
                i - 1
            } else {
                i
            };
            let mut group = vec![start, i];
            for j in i + 1..n.min(i + 33) {
                let t = strip_iso_ts_prefix(self.line(j)).trim_start();
                if detail_end(t) {
                    if events::indented_source(self.line(j)) {
                        continue;
                    }
                    break;
                }
                if t.starts_with("E   ") {
                    group.push(j);
                    break;
                }
                if t.contains(".py:") || t.starts_with("File \"") {
                    group.push(j);
                }
            }
            let limit = pack.budget;
            pack.budget = (limit / 2).max(pack.used);
            if !pack.accept(&group) {
                pack.accept(&[i, *group.last()?]);
            }
            pack.budget = limit;
            if let Some(i) = aggregate {
                pack.accept(&[i]);
            }
        }
        aggregate
    }

    fn reserve_witnesses(&self, pack: &mut Pack, rows: &[Failure], aggregate: Option<usize>) {
        // Reserve a bounded part of a flood for a few distinct diagnoses.
        // The other classes and parameters still compete for ID coverage.
        let full_budget = pack.budget;
        pack.budget = (full_budget / 3).max(pack.used);
        for f in rows
            .iter()
            .filter(|f| !f.inline && f.reason.is_some())
            .take(3)
        {
            pack.include_reason(f);
        }
        pack.budget = full_budget;
        // Grow the witness set in stages. Admitting a costly early traceback
        // at a larger budget must not evict cheaper proofs from the prior pass.
        let mut stage = 1536usize;
        loop {
            pack.budget = full_budget.min(stage.max(pack.used));
            for f in rows.iter().take(2048) {
                if pack.used + 8 >= pack.budget {
                    break;
                }
                pack.accept(&[f.identity, f.verdict]);
            }
            for f in rows.iter().take(2048) {
                if pack.contains(f.verdict) && !f.inline {
                    pack.include_reason(f);
                }
            }
            if pack.budget == full_budget {
                break;
            }
            stage = stage.saturating_mul(2);
        }
        for h in self.hits.iter().take(4) {
            pack.accept(&[h.line]);
        }
        // When the primary traceback fits, keep its setup and failing source
        // statement together before appending lower-priority frame snippets.
        if let Some((h, r)) = rows
            .iter()
            .filter(|f| pack.contains(f.verdict))
            .filter_map(|f| f.header.zip(f.reason))
            .find(|&(h, r)| {
                pack.contains(h)
                    && pack.contains(r)
                    && self.ranges[r].1 - self.ranges[h].0 <= full_budget / 4
            })
        {
            pack.accept(&(h..=r).collect::<Vec<_>>());
        }
        if let Some(i) = aggregate {
            pack.accept(&[i]);
        }
    }

    fn expand_diagnostics(
        &self,
        pack: &mut Pack,
        rows: &[Failure],
        weights: &[f64],
        budget: usize,
    ) {
        let n = self.ranges.len();
        // A frame can be expensive and ambiguous in isolation. Only add
        // frames/secondary traces after their anchoring test IDs are visible.
        for f in rows.iter().take(2048) {
            if !pack.contains(f.verdict) {
                continue;
            }
            if f.inline {
                pack.include_reason(f);
            }
            if let (Some(h), Some(r), Some(frame)) = (f.header, f.reason, f.frame) {
                pack.accept(&[h, r, frame]);
            }
        }

        // Script failures can wrap the real diagnosis in captured output.
        // Attach the command and its first failing stderr line as a unit.
        for f in rows.iter().take(32) {
            let Some(reason) = f.reason.filter(|&i| pack.contains(i)) else {
                continue;
            };
            let mut command = None;
            for (j, &weight) in weights
                .iter()
                .enumerate()
                .take(reason + 49)
                .skip(reason + 1)
            {
                let t = strip_iso_ts_prefix(self.line(j)).trim();
                if t.starts_with("===") || detail_header(t).is_some() || verdict(t).is_some() {
                    break;
                }
                if t.starts_with("Script result: ")
                    || t.starts_with("Command: ")
                    || t.starts_with("$ ")
                {
                    command = Some(j);
                } else if let Some(cmd) = command {
                    if weight >= 3.0 {
                        pack.accept(&[cmd, j]);
                        break;
                    }
                }
            }
        }

        for depth in 1..=8 {
            for f in rows.iter().take(256) {
                pack.extend_evidence(f, depth);
            }
        }
        // Retain the terminal outcome and the nearest context of a source
        // location. In particular, do not truncate a Go Error Trace mid-group.
        for i in (n.saturating_sub(5)..n).rev() {
            if self.line(i).len() < budget / 8 {
                pack.accept(&[i]);
            }
        }
        for f in rows.iter().take(256) {
            if !pack.contains(f.verdict) {
                continue;
            }
            if let Some(h) = f.header.filter(|&i| pack.contains(i)) {
                if strip_iso_ts_prefix(self.line(h))
                    .trim_start()
                    .starts_with("--- FAIL: ")
                {
                    for i in h + 1..n.min(h + 25) {
                        if (!self.line(i).starts_with([' ', '\t']) && !self.line(i).is_empty())
                            || self.line(i).len() > budget / 8
                            || !pack.accept(&[i])
                        {
                            break;
                        }
                    }
                }
            }
        }
    }

    fn add_context(&self, pack: &mut Pack, weights: &[f64]) {
        let n = self.ranges.len();
        let mut errors = Vec::new();
        let mut seen = HashSet::new();
        for (i, &w) in weights.iter().enumerate() {
            if w < 2.0 || pack.contains(i) || self.line(i).len() > pack.budget {
                continue;
            }
            if seen.insert(bash_error_signature(self.line(i))) {
                errors.push((i, w));
            }
        }
        errors.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        for &(i, _) in errors.iter().take(6) {
            pack.accept(&[i]);
        }
        // Expand by radius rather than letting one traceback consume the rest.
        let anchors = pack.spans.clone();
        for radius in 1..=6 {
            for &(s, e) in &anchors {
                if s >= radius {
                    pack.accept(&[s - radius]);
                }
                if e + radius < n {
                    pack.accept(&[e + radius]);
                }
            }
        }
    }

    fn render_linked(
        &self,
        pack: &Pack,
        rows: &[Failure],
        budget: usize,
    ) -> Option<(String, Vec<SliceResult>)> {
        if pack.spans.is_empty() {
            return None;
        }
        let (mut body, slices) = ByteSessionStore::emit_line_spans(
            self.art,
            self.text,
            pack.ranges,
            &pack.spans,
            pack.budget,
        );
        debug_assert_eq!(body.len(), pack.used);
        if !rows.is_empty() {
            let visible = |f: &Failure| {
                (pack.contains(f.identity)
                    && pack.contains(f.verdict)
                    && !pack.clipped.contains(&f.verdict)
                    && !pack.clipped.contains(&f.identity))
                    || f.header.is_some_and(|i| {
                        pack.contains(i)
                            && !pack.clipped.contains(&i)
                            && self.line(i).contains(f.id)
                            && verdict(strip_iso_ts_prefix(self.line(i)).trim()).is_some()
                    })
            };
            let shown = rows.iter().filter(|f| visible(f)).count();
            let mut note = format!("\n\n[Parsed failing test IDs shown: {shown}/{}", rows.len());
            if let Some(f) = rows.iter().find(|f| !visible(f)) {
                note.push_str(&format!("; more at L{}", f.identity + 1));
            }
            for f in rows.iter().filter(|f| visible(f) && !f.inline) {
                let (Some(h), Some(r)) = (f.header, f.reason) else {
                    continue;
                };
                if pack.contains(h) && pack.contains(r) {
                    continue;
                }
                let hint = format!("; L{} details L{}-{}", f.verdict + 1, h + 1, r + 1);
                if note.len() + hint.len() + 2 > 128.min(budget.saturating_sub(body.len())) {
                    break;
                }
                note.push_str(&hint);
            }
            note.push_str(".]");
            if body.len() + note.len() <= budget {
                body.push_str(&note);
            }
        }
        Some((body, slices))
    }
}
