//! Preserve the population of a failed unittest run as well as its failure
//! summary. Both rows are exact source. Do not infer passed tests by subtraction.
use super::{ByteSessionStore, HashSet, Pack, Plan};
use regex::Regex;
use std::sync::OnceLock;

pub(super) fn terminal<'a>(rows: usize, line: impl Fn(usize) -> &'a str) -> Option<(usize, usize)> {
    static RAN: OnceLock<Regex> = OnceLock::new();
    static FAILED: OnceLock<Regex> = OnceLock::new();
    let ran = RAN.get_or_init(|| {
        Regex::new(r"^Ran [0-9]+ tests?(?: in [0-9]+(?:\.[0-9]+)?s)?$")
            .expect("valid unittest duration")
    });
    let failed = FAILED.get_or_init(|| Regex::new(
        r"^FAILED \((?:failures|errors|skipped|expected failures|unexpected successes)=[0-9]+(?:, (?:failures|errors|skipped|expected failures|unexpected successes)=[0-9]+)*\)$"
    ).expect("valid unittest summary"));
    let mut start = None;
    let mut end = None;
    for i in 0..rows {
        let s = line(i).trim_end();
        let entry = if s.starts_with("Ran ") && ran.is_match(s) {
            &mut start
        } else if s.starts_with("FAILED (") && failed.is_match(s) {
            &mut end
        } else {
            continue;
        };
        if entry.replace(i).is_some() {
            return None;
        }
    }
    let (a, b) = (start?, end?);
    (b == a + 2 && line(a + 1).trim().is_empty()).then_some((a, b))
}

fn separator(s: &str) -> bool {
    s.is_empty()
        || (s.len() >= 12 && (s.bytes().all(|c| c == b'=') || s.bytes().all(|c| c == b'-')))
}

// Never drop a selected source statement or a search hit to make space.
// Try the optional annotation bytes first. Only then trim blank rows and
// standalone dividers from the edges of excerpts. If the pair still does
// not fit, leave the original pack intact.
pub(super) fn retain_pair(plan: &Plan, pack: &mut Pack, lines: [usize; 2], limit: usize) {
    if lines.iter().any(|i| pack.clipped.contains(i)) || lines.iter().all(|&i| pack.contains(i)) {
        return;
    }
    let mut trial = pack.clone();
    trial.budget = usize::MAX;
    trial.accept(&lines);
    if trial.used > limit {
        let hits = plan.hits.iter().map(|hit| hit.line).collect::<HashSet<_>>();
        let can_skip =
            |i: usize| !pack.clipped.contains(&i) && !hits.contains(&i) && separator(plan.line(i));
        let cost =
            |span| ByteSessionStore::exact_spans_emitted_bytes(pack.art, pack.ranges, &[span]);
        for span in trial.spans.iter_mut().rev() {
            if trial.used <= limit {
                break;
            }
            let before = cost(*span);
            while span.0 < span.1 && can_skip(span.1) {
                span.1 -= 1;
            }
            while span.0 < span.1 && can_skip(span.0) {
                span.0 += 1;
            }
            trial.used = trial.used - before + cost(*span);
        }
        trial.spans.retain(|&(a, b)| a != b || !can_skip(a));
        trial.used =
            ByteSessionStore::exact_spans_emitted_bytes(pack.art, pack.ranges, &trial.spans);
    }
    if trial.used <= limit {
        trial.budget = limit;
        *pack = trial;
    }
}

#[cfg(test)]
mod tests {
    use super::{separator, terminal};

    #[test]
    fn optional_rows_do_not_include_indented_code_or_text() {
        for row in ["", "=================", "--------------------"] {
            assert!(separator(row));
        }
        for row in [
            "---",
            "==== FAILURES ====",
            "  ====================",
            "-------------------- note",
            "====== ========",
            "用户日志",
        ] {
            assert!(!separator(row));
        }
    }

    #[test]
    fn require_one_adjacent_unittest_summary() {
        let read = |rows: &[&str]| terminal(rows.len(), |i| rows[i]);
        let ran = "Ran 1501 tests in 0.003s";
        let failed = "FAILED (failures=4, errors=2, skipped=3, expected failures=5)";
        assert_eq!(read(&["noise", ran, "", failed, "cleanup"]), Some((1, 3)));
        assert_eq!(
            read(&["Ran 1 test in 2s", "", "FAILED (unexpected successes=1)"]),
            Some((0, 2))
        );
        assert_eq!(read(&[ran, "", "FAILED (errors=4)"]), Some((0, 2)));
        assert_eq!(
            read(&["Ran 129 tests", "", "FAILED (errors=4)"]),
            Some((0, 2))
        );
        assert_eq!(read(&[ran, "", "FAILED (failures=1", failed]), None);
        assert_eq!(read(&[ran, "", "FAILED (failures=unknown)"]), None);
        assert_eq!(read(&[ran, "", "FAILED (failures=1)", "", ran]), None);
        assert_eq!(read(&[ran, "", failed, failed]), None);
        assert_eq!(read(&[ran, "start of another test", failed]), None);
        assert_eq!(read(&["  Ran 7 tests in 2s", "", failed]), None);
        assert_eq!(read(&[failed, "", ran]), None);
    }
}
