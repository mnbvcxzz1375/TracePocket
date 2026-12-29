//! Conservative associations between native runner output, failure
//! summaries, reruns, and detailed diagnostics in one sanitized observation.
use super::{strip_iso_ts_prefix, HashMap, HashSet, Plan};
pub(super) mod golang;

#[derive(Clone, Copy, Debug)]
pub(super) struct Failure<'a> {
    pub(super) id: &'a str,
    pub(super) verdict: usize,
    // A unittest docstring can carry "... FAIL" one line after the test name.
    pub(super) identity: usize,
    pub(super) inline: bool,
    pub(super) header: Option<usize>,
    pub(super) reason: Option<usize>,
    pub(super) frame: Option<usize>,
    pub(super) passed_later: Option<usize>,
    pub(super) after_pass: Option<usize>,
    pub(super) ambiguous: bool,
    pub(super) family_rank: usize,
    pub(super) focused: bool,
}

pub(super) fn family(id: &str) -> &str {
    id.split('[').next().unwrap_or(id)
}

pub(super) fn leaf(id: &str) -> &str {
    let name = family(id);
    let head = name.rsplit([':', '.']).next().unwrap_or(name);
    // Keep [parameters] verbatim. Dots and colons inside parameters are data.
    &id[name.len() - head.len()..]
}

fn test_id(id: &str) -> bool {
    let base = family(id);
    (base.starts_with("test_") || base.starts_with("Test") || base.contains("::"))
        && !base.contains(['\'', '"', ';', '='])
        && id.len() <= 768
}

fn informative(summary: &str) -> bool {
    // Pytest shortens long summaries to prefixes like "Asser..." or
    // "Ty...". Such a verdict still needs its detailed traceback.
    let s = summary.trim();
    !s.is_empty() && (!s.ends_with("...") || s.contains(": ") || s.starts_with("assert "))
}

// pytest -vv aligns progress on the right. Trim only a numeric percentage
// following a runner status, never brackets belonging to a parameter ID.
fn without_progress(t: &str) -> &str {
    if let Some((head, pct)) = t.strip_suffix("%]").and_then(|s| s.rsplit_once('[')) {
        let head = head.trim_end();
        if (head.ends_with(" PASSED") || head.ends_with(" FAILED") || head.ends_with(" ERROR"))
            && head.contains(".py::")
            && pct.trim().parse::<u8>().is_ok_and(|n| n <= 100)
        {
            return head;
        }
    }
    t
}

// In "FAILED ...test[a - b] - message", the first delimiter is data.
fn summary_parts(s: &str) -> (&str, &str) {
    let mut level = 0usize;
    for (i, b) in s.bytes().enumerate() {
        match b {
            b'[' => level += 1,
            b']' => level = level.saturating_sub(1),
            b' ' if level == 0 && s[i..].starts_with(" - ") => return (&s[..i], &s[i + 3..]),
            _ => {}
        }
    }
    (s, "")
}

pub(super) fn pass_id(t: &str) -> Option<&str> {
    let t = without_progress(t);
    if let Some(id) = t
        .strip_prefix("test ")
        .and_then(|s| s.strip_suffix(" ... ok"))
    {
        return (!id.is_empty() && id.len() <= 768 && !id.contains(' ')).then_some(id);
    }
    let id = if let Some(rest) = t.strip_prefix("PASSED ") {
        rest
    } else if let Some(rest) = t.strip_prefix("--- PASS: ") {
        rest.split_whitespace().next()?
    } else if let Some(rest) = t.strip_suffix(" ... ok").or_else(|| t.strip_suffix(" ok")) {
        rest.strip_prefix("test ").unwrap_or(rest)
    } else {
        t.strip_suffix(" PASSED")?
    };
    (test_id(id) && (!family(id).contains(' ') || (id.contains(" (") && id.ends_with(')'))))
        .then_some(id)
}

// (full identity, diagnostic on this line, starts its own traceback).
// No searching for "FAIL" in arbitrary prose, command echoes, or stack frames.
pub(super) fn verdict(t: &str) -> Option<(&str, bool, bool)> {
    let t = without_progress(t);
    if let Some(s) = t
        .strip_prefix("FAILED ")
        .or_else(|| t.strip_prefix("ERROR "))
    {
        let (id, why) = summary_parts(s);
        if test_id(id) && id.contains("::") && !family(id).contains(' ') {
            return Some((id, informative(why), false));
        }
    }
    if let Some(id) = t
        .strip_prefix("FAIL: ")
        .or_else(|| t.strip_prefix("ERROR: "))
    {
        if test_id(id) && (id.ends_with(')') || !id.contains(' ')) {
            return Some((id, false, true));
        }
    }
    if let Some(s) = t.strip_prefix("--- FAIL: ") {
        let id = s.split_whitespace().next()?;
        return (test_id(id) && s.ends_with(')')).then_some((id, false, true));
    }
    if let Some(s) = t
        .strip_suffix(" ... FAILED")
        .and_then(|s| s.strip_prefix("test "))
    {
        return (!s.is_empty() && !s.contains(' ')).then_some((s, false, false));
    }
    if t.starts_with("test")
        || t.starts_with("Test")
        || t.ends_with(" FAILED")
        || t.ends_with(" ERROR")
    {
        let (raw, status) = t.rsplit_once(' ')?;
        if !matches!(status, "F" | "E" | "FAIL" | "ERROR" | "FAILED") {
            return None;
        }
        let id = raw
            .trim_end()
            .strip_suffix(" ...")
            .unwrap_or(raw.trim_end());
        if test_id(id) && (!family(id).contains(' ') || (id.contains(" (") && id.ends_with(')'))) {
            return Some((id, false, false));
        }
    }
    None
}

pub(super) fn detail_header(t: &str) -> Option<&str> {
    // pytest reduces both margins to one or two underscores for long IDs.
    // A spaced "_ _ _" stack separator is not a new test.
    let narrow = t.starts_with('_')
        && t.ends_with('_')
        && t.trim_start_matches('_').starts_with(' ')
        && t.trim_end_matches('_').ends_with(' ');
    if narrow || (t.starts_with("___") && t.ends_with("___")) {
        let name = t.trim_matches('_').trim();
        if name.chars().any(char::is_alphanumeric) {
            return Some(
                name.strip_prefix("ERROR at setup of ")
                    .or_else(|| name.strip_prefix("ERROR at teardown of "))
                    .unwrap_or(name),
            );
        }
    }
    t.strip_prefix("---- ")?.strip_suffix(" stdout ----")
}

pub(super) fn detail_end(t: &str) -> bool {
    t.starts_with("===")
        || t.starts_with("Ran ")
        || t.starts_with("tests finished:")
        || t.starts_with("failures:")
        || t.starts_with("test result:")
        || t.starts_with("!!! Recursion error detected")
        || t.starts_with("--- PASS:")
        || t.starts_with("##[group]")
        || t.starts_with("+ ")
}

// At the margin, "+ " may be a shell command and "===" a new report
// section. In an indented source listing these also occur in continued
// expressions and plain-text table literals.
pub(super) fn indented_source(line: &str) -> bool {
    let body = strip_iso_ts_prefix(line);
    let t = body.trim_start();
    if !(t.starts_with("+ ") || t.starts_with("===")) {
        return false;
    }
    let prefix = &line[..line.len() - t.len()];
    if body.len() == line.len() {
        !prefix.is_empty()
    } else {
        prefix.ends_with("  ") || prefix.ends_with('\t')
    }
}

fn is_exception(t: &str) -> bool {
    let name = t.split([':', ' ', '(']).next().unwrap_or_default();
    name.ends_with("Error")
        || name.ends_with("Exception")
        || name.ends_with("Failure")
        || name.ends_with("Interrupt")
        || name.ends_with("Warning")
        || matches!(name, "SystemExit" | "Failed" | "error")
}

// A line in the body of a traceback may mention an exception without
// being its diagnostic (e.g. a warning object, or "Error in ...").
// Recognize only bare or colon-terminated dotted class names here.
pub(super) fn diagnostic_class(t: &str) -> bool {
    let label = t.split_once(':').map_or(t, |(name, _)| name);
    is_exception(label) && dotted_name(label)
}

fn dotted_name(label: &str) -> bool {
    label.split('.').all(|part| {
        let mut chars = part.chars();
        chars.next().is_some_and(|c| c == '_' || c.is_alphabetic())
            && chars.all(|c| c == '_' || c.is_alphanumeric())
    })
}

// Some exceptions have no conventional Error or Warning suffix. Require an
// independent pytest source location that repeats the class, immediately
// after this complete E block. Do not search other frames or test sections.
pub(super) fn corroborated_class(p: &Plan, row: usize) -> bool {
    let line = |i: usize| (i < p.ranges.len()).then(|| strip_iso_ts_prefix(p.line(i)).trim_end());
    let marked = |s: &str| s == "E" || s.starts_with("E   ");
    let Some(message) = line(row).and_then(|s| s.strip_prefix("E   ")) else {
        return false;
    };
    let label = message.trim_start().split(':').next().unwrap_or_default();
    let short = label.rsplit('.').next().unwrap_or_default();
    if !short.starts_with(char::is_uppercase)
        || !dotted_name(label)
        || (row > 0 && line(row - 1).is_some_and(marked))
    {
        return false;
    }
    let mut i = row + 1;
    while line(i).is_some_and(marked) {
        i += 1;
    }
    if line(i) == Some("") {
        i += 1;
    }
    let Some((location, class)) = line(i).and_then(|s| s.rsplit_once(": ")) else {
        return false;
    };
    let Some((path, n)) = location.rsplit_once(':') else {
        return false;
    };
    class == short
        && !path.starts_with(char::is_whitespace)
        && [".py", ".pyx", ".pxi"]
            .iter()
            .any(|ext| path.ends_with(ext))
        && n.bytes().all(|b| b.is_ascii_digit())
        && n.parse::<u32>().is_ok_and(|n| n > 0)
}

pub(super) fn stated_reason(t: &str) -> bool {
    let t = strip_iso_ts_prefix(t).trim();
    let marked = t.strip_prefix("E   ").map(str::trim_start);
    diagnostic_class(marked.unwrap_or(t))
        || marked.is_some_and(|s| s.starts_with("assert "))
        || t.contains(" panicked at ")
        || golang::possible(t)
        || t.starts_with("Messages:")
}

fn link_detail(f: &mut Failure, p: &Plan, header: usize, end: usize) {
    let pytest = f.id.contains(".py::");
    let mut frame = None;
    let mut reason = None;
    let mut rank = 0;
    let mut last_marker = None;
    let mut had_example = false;
    // Header intervals are disjoint. Scan to the actual boundary, including
    // exceptions raised while handling an earlier exception in a deep trace.
    for i in header + 1..end {
        let body = strip_iso_ts_prefix(p.line(i)).trim_end();
        let t = body.trim_start();
        if detail_end(t) {
            if pytest && indented_source(p.line(i)) {
                continue;
            }
            break;
        }
        if t.starts_with("Captured ") || t.contains(" Captured ") {
            break;
        }
        if pytest
            && (body.starts_with("Falsifying example:")
                || body.starts_with("Falsifying explicit example:"))
        {
            if had_example {
                f.ambiguous = true;
                f.reason = None;
                f.header = None;
                f.frame = None;
                return;
            }
            had_example = true;
        }
        // A spaced underline links successive frames of one traceback.
        // It does not end the test or begin a new independent example.
        if pytest && body.starts_with("_ _ _") && body.bytes().all(|c| matches!(c, b'_' | b' ')) {
            last_marker = None;
            continue;
        }
        // The preceding traceback is the cause, not the final failure.
        // Never carry its score forward if the final traceback is clipped.
        if pytest
            && matches!(
                body,
                "The above exception was the direct cause of the following exception:"
                    | "During handling of the above exception, another exception occurred:"
            )
        {
            rank = 0;
            frame = None;
            reason = None;
            last_marker = None;
            continue;
        }
        // Adjacent E rows form a single message, even if the text quotes
        // another exception class. Unconnected blocks (for example several
        // independent falsifying inputs) cannot establish one named cause.
        if pytest && (body.starts_with("E   ") || (body == "E" && last_marker == Some(i - 1))) {
            let previous = last_marker.replace(i);
            if let Some(at) = previous {
                if at + 1 == i {
                    continue;
                }
                f.ambiguous = true;
                f.reason = None;
                f.header = None;
                f.frame = None;
                return;
            }
        }
        let e = t.strip_prefix("E   ").unwrap_or(t).trim_start();
        if t.starts_with("File \"") && t.contains(", line ")
            || t.contains(".py:") && t.contains(": ")
        {
            frame = Some(i);
        }
        let marked = t.starts_with("E   ");
        let score = if marked && (diagnostic_class(e) || (pytest && corroborated_class(p, i))) {
            6
        } else if t.starts_with("Error:") || t.starts_with("Messages:") {
            // A Go assertion often has multiple Error Trace / Error /
            // Messages groups. Keep the first complete group together.
            if reason.is_some_and(|prev| i > prev + 1) && rank >= 5 {
                break;
            }
            5
        } else if diagnostic_class(e) {
            5
        } else if t.contains(" panicked at ")
            || t.contains("_test.go:")
            || (marked && e.starts_with("assert "))
        {
            4
        } else if marked || t.starts_with("assert ") || t.starts_with("left:") {
            2
        } else {
            0
        };
        if score > rank || (score >= 5 && rank == score) {
            reason = Some(i);
            rank = score;
        }
    }
    if reason.is_some() {
        f.header = Some(header);
        f.reason = reason;
        f.frame = frame;
    }
}

// Pytest qualifiers are part of the identity. Convert separators only
// before a parameter list (periods, paths and "::" inside it are data).
fn pytest_title(id: &str) -> Option<String> {
    let (file, case) = id.split_once("::")?;
    let prefix = family(case);
    if !file.ends_with(".py") || !prefix.contains("::") {
        return None;
    }
    let mut qualified = prefix.replace("::", ".");
    qualified.push_str(&case[prefix.len()..]);
    Some(qualified)
}

pub(super) fn failures<'a>(
    p: &'a Plan,
    query: &str,
    passes: &mut HashMap<&'a str, usize>,
) -> Vec<Failure<'a>> {
    let mut lookup = HashMap::new();
    let mut by_leaf: HashMap<&str, Option<usize>> = HashMap::new();
    let mut by_suite: HashMap<String, Option<usize>> = HashMap::new();
    let mut rows = Vec::<Failure>::new();
    let mut headers = Vec::new();
    let mut families = HashMap::<&str, usize>::new();
    let clean_query = super::super::strip_urls_for_named_hits(query);
    let query_names: HashSet<_> = clean_query
        .split(|c: char| {
            !c.is_ascii_alphanumeric() && !matches!(c, '_' | '.' | '-' | '[' | ']' | '/')
        })
        .filter(|s| s.len() >= 4)
        .collect();
    for i in 0..p.ranges.len() {
        let t = strip_iso_ts_prefix(p.line(i)).trim();
        let two_line = if i > 0
            && (t.ends_with(" ... FAIL") || t.ends_with(" ... ERROR") || t.ends_with(" ... ok"))
        {
            let prev = strip_iso_ts_prefix(p.line(i - 1)).trim();
            (prev.starts_with("test_")
                && prev.contains(" (")
                && prev.ends_with(')')
                && !prev.contains(" ... ")
                && prev.len() <= 768)
                .then_some(prev)
        } else {
            None
        };
        if let Some(id) = two_line.filter(|_| t.ends_with(" ... ok")) {
            passes.insert(id, i);
            continue;
        }
        if let Some((id, inline, traceback)) =
            two_line.map(|id| (id, false, false)).or_else(|| verdict(t))
        {
            let ix = *lookup.entry(id).or_insert_with(|| {
                let ix = rows.len();
                let short = leaf(id);
                let name = id.split_whitespace().next().unwrap_or(id);
                let focused = query_names.contains(id)
                    || query_names.contains(short)
                    || query_names.contains(name)
                    || query_names.contains(family(short));
                let count = families.entry(family(id)).or_default();
                rows.push(Failure {
                    id,
                    verdict: i,
                    identity: i - usize::from(two_line.is_some()),
                    inline,
                    header: None,
                    reason: None,
                    frame: None,
                    passed_later: None,
                    after_pass: None,
                    ambiguous: false,
                    focused,
                    family_rank: *count,
                });
                *count += 1;
                if let Some(key) = pytest_title(id) {
                    by_suite
                        .entry(key)
                        .and_modify(|at| *at = None)
                        .or_insert(Some(ix));
                }
                by_leaf
                    .entry(short)
                    .and_modify(|bound| *bound = None)
                    .or_insert(Some(ix));
                ix
            });
            if let Some(at) = passes.remove(id) {
                rows[ix].after_pass = Some(at);
            }
            if inline
                && rows[ix].inline
                && i != rows[ix].verdict
                && strip_iso_ts_prefix(p.line(rows[ix].verdict)).trim() != t
            {
                // Two different summaries with the same ID cannot establish
                // which run produced a distant traceback.
                rows[ix].ambiguous = true;
            }
            if rows[ix].after_pass.is_some_and(|l| l > rows[ix].verdict)
                || (inline && !rows[ix].inline)
            {
                rows[ix].verdict = i;
                rows[ix].identity = i - usize::from(two_line.is_some());
                rows[ix].inline = inline;
            }
            headers.push((i, traceback.then_some(id)));
        } else if let Some(key) = golang::owner(t) {
            headers.push((i, Some(key)));
        } else if let Some(key) = detail_header(t) {
            headers.push((i, Some(key)));
        } else if let Some(id) = pass_id(t) {
            passes.insert(id, i);
        }
    }
    if rows.is_empty() {
        return rows;
    }
    for (pos, &(header, name)) in headers.iter().enumerate() {
        let Some(name) = name else { continue };
        // A bare alias is legal only if unique among the full IDs.
        let Some(ix) = lookup
            .get(name)
            .copied()
            .or_else(|| by_suite.get(name).copied().flatten())
            .or_else(|| {
                let short = leaf(name);
                let ix = by_leaf.get(short).copied().flatten()?;
                let id = rows[ix].id;
                // Do not link two different suites merely because both end
                // with the same method. SymPy emits file.py:test_name.
                let suffix = family(name);
                let mut qualified = suffix.replace('.', "::");
                qualified.push_str(&name[suffix.len()..]);
                (name == short
                    || id == short && name.contains(".py:")
                    || id
                        .strip_suffix(&qualified)
                        .is_some_and(|prefix| prefix.ends_with("::")))
                .then_some(ix)
            })
        else {
            continue;
        };
        let f = &mut rows[ix];
        if f.ambiguous || f.after_pass.is_some_and(|at| header < at) {
            continue;
        }
        let end = headers.get(pos + 1).map_or(p.ranges.len(), |r| r.0);
        let previous = f.header;
        let marker = strip_iso_ts_prefix(p.line(header)).trim();
        if marker.starts_with("--- FAIL: ") || golang::owner(marker).is_some() {
            // Never use a leaf alias for ownership of a parallel Go event.
            // In particular, do not reattach a nested result to its parent.
            if name != f.id
                || !strip_iso_ts_prefix(p.line(f.verdict))
                    .trim()
                    .starts_with("--- FAIL: ")
                || (header > f.verdict && !marker.starts_with("--- FAIL: "))
            {
                continue;
            }
            golang::link(f, p, header, end);
        } else {
            link_detail(f, p, header, end);
        }
        // Repeated stages / reruns: never attach the second traceback to
        // the first result just because the test has the same name.
        if previous.is_some() && f.header != previous {
            f.ambiguous = true;
            f.header = None;
            f.frame = None;
            f.reason = None;
        }
    }
    for f in &mut rows {
        f.passed_later = passes.get(f.id).copied().filter(|&i| i > f.verdict);
    }
    // Interleave failure types before adding more cases of the same type.
    // For example a single assertion failure may sit below 100 setup errors.
    // Treat an incomplete inline diagnostic as its own class, and preserve
    // the exact case ID even when its family has thousands of parameters.
    rows.sort_by_key(|f| (!f.focused, f.family_rank, f.verdict));
    let mut count = HashMap::new();
    let mut order = vec![0usize; p.ranges.len()];
    for f in &rows {
        let line = strip_iso_ts_prefix(p.line(f.verdict)).trim();
        let error = line.starts_with("ERROR") || line.ends_with(" ERROR") || line.ends_with(" E");
        let kind = line
            .split_once(" - ")
            .and_then(|(_, t)| t.split([':', ' ']).next())
            .filter(|kind| is_exception(kind) || *kind == "assert")
            .or_else(|| {
                f.reason.and_then(|i| {
                    let t = strip_iso_ts_prefix(p.line(i)).trim();
                    let e = t.strip_prefix("E   ").unwrap_or(t).trim_start();
                    is_exception(e).then(|| e.split([':', ' ']).next().unwrap_or_default())
                })
            })
            .unwrap_or_default();
        let rank = count.entry((error, f.inline, kind)).or_insert(0usize);
        order[f.verdict] = *rank;
        *rank += 1;
    }
    rows.sort_by_key(|f| (!f.focused, f.family_rank, order[f.verdict], f.verdict));
    rows
}
