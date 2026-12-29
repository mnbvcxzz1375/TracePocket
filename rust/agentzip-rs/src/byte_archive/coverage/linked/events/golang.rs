//! Go's verbose runner prints the diagnostic *before* the final status.
//! In ordinary output the same text follows a "--- FAIL:" line. Never
//! extend an interval through a change of owner or a paused subtest.
use super::{strip_iso_ts_prefix, Failure, Plan};

pub(super) fn owner(t: &str) -> Option<&str> {
    let rest = t.strip_prefix("=== ")?;
    let (op, name) = rest.split_once(char::is_whitespace)?;
    let id = name.trim();
    (matches!(op, "RUN" | "CONT" | "NAME")
        && id.starts_with("Test")
        && !id.contains(char::is_whitespace))
    .then_some(id)
}

fn text(t: &str) -> Option<&str> {
    let (base, after) = t.split_once(".go:")?;
    if !base.ends_with("test") || base.contains(char::is_whitespace) {
        return None;
    }
    let (line, body) = after.split_once(':')?;
    if line.parse::<u32>().ok()? == 0 {
        return None;
    }
    let body = body.trim();
    if body.is_empty()
        || body.ends_with("...")
        || ["warning:", "warn:", "info:", "debug:", "trace:"]
            .iter()
            .any(|s| {
                body.get(..s.len())
                    .is_some_and(|q| q.eq_ignore_ascii_case(s))
            })
    {
        return None;
    }
    Some(body)
}

pub(in crate::byte_archive::coverage::linked) fn possible(t: &str) -> bool {
    text(t).is_some()
        || t.strip_prefix("panic: ")
            .is_some_and(|s| !s.trim().is_empty())
}

fn field<'a>(line: &'a str, label: &str) -> Option<&'a str> {
    line.strip_prefix(label)?
        .trim_start()
        .strip_prefix(':')
        .map(str::trim)
}

fn stop(t: &str) -> bool {
    t.starts_with("===")
        || t.starts_with("--- ")
        || t.starts_with("ok\t")
        || t.starts_with("FAIL\t")
        || t.starts_with("PASS\t")
        || matches!(t, "FAIL" | "PASS" | "SKIP")
        || t.starts_with("+ ")
}

// Keep testify's expected and actual values together. A lone "Not equal:"
// or "Received unexpected error:" is not enough to authorize narrowing.
pub(in crate::byte_archive::coverage::linked) fn through<'a>(
    r: usize,
    end: usize,
    line: impl Fn(usize) -> Option<&'a str>,
) -> Option<usize> {
    let t = line(r)?;
    let Some(message) = field(t, "Error") else {
        return possible(t).then_some(r);
    };
    if message.is_empty() {
        return None;
    }
    let next = line(r + 1).filter(|_| r + 1 < end);
    if message.starts_with("Not equal") || next.is_some_and(|v| field(v, "expected").is_some()) {
        if r + 2 >= end
            || field(next?, "expected")?.is_empty()
            || field(line(r + 2)?, "actual")?.is_empty()
        {
            return None;
        }
        return Some(r + 2);
    }
    if message.ends_with(':') {
        let value = next?;
        if value.is_empty()
            || stop(value)
            || field(value, "Test").is_some()
            || value.starts_with("Messages:")
        {
            return None;
        }
        return Some(r + 1);
    }
    Some(r)
}

pub(super) fn link(f: &mut Failure, p: &Plan, header: usize, limit: usize) {
    let line = |i: usize| (i < p.ranges.len()).then(|| strip_iso_ts_prefix(p.line(i)).trim());
    let mut end = limit;
    let mut site = None;
    let mut assertion = None;
    let mut frame = None;
    for i in header + 1..limit {
        let t = line(i).unwrap();
        // An indented "+ ..." in a diff is part of test output. A shell
        // trace at column zero is a boundary even with a later source line.
        if stop(t) && (!t.starts_with("+ ") || strip_iso_ts_prefix(p.line(i)).starts_with("+ ")) {
            end = i;
            break;
        }
        if let Some(name) = field(t, "Test") {
            if name != f.id {
                return;
            }
        }
        if field(t, "Error").is_some() {
            if assertion.is_some() {
                end = i;
                break;
            }
            assertion = Some(i);
        } else if t.starts_with("panic: ") && i == header + 1 {
            assertion = Some(i);
        } else if t.contains("test.go:") && !t.starts_with("Error Trace:") && assertion.is_none() {
            if text(t).is_some() {
                // Ordinary log messages may be written with t.Log. Prefer a
                // specific failing assertion over neighboring informational lines.
                if site.is_none() || t.contains("failed to ") {
                    site = Some(i);
                }
            } else if t.ends_with(':') {
                frame = Some(i);
            }
        }
    }
    let Some(r) = assertion.or(site) else {
        return;
    };
    if through(r, end, line).is_none() {
        return;
    }
    f.header = Some(header);
    f.reason = Some(r);
    f.frame = frame;
}
