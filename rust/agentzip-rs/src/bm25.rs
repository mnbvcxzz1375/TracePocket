//! Pure-Rust code-aware Okapi BM25 scorer with tool-aware structural priors.
//!
//! Operates directly on UTF-8 text chunks with zero model-tokenizer dependency:
//! - Preserves full identifiers (`parse_auth_timeout`, `parseAuthTimeout`) while also
//!   indexing split camelCase / snake_case / path subterms so partial lexical cues match.
//! - Indexes CJK characters + bigrams so Chinese prompts/docs match reliably.
//! - Applies mild tool-specific structural priors (`bash` error/traceback boost + tail anchor;
//!   `read` head/outline anchor).

use regex::{Regex, RegexSet};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

/// Sorted lowercase English & generic issue stopwords filtered from `read` BM25 queries.
const QUERY_STOPWORDS: &[&str] = &[
    "about", "above", "actual", "after", "again", "all", "also", "and", "any", "are", "aren",
    "because", "been", "before", "behavior", "being", "below", "between", "both", "bug", "but",
    "can", "code", "could", "couldn", "current", "did", "didn", "does", "doesn", "doing", "don",
    "done", "down", "during", "each", "else", "error", "etc", "example", "expected", "few",
    "following", "for", "from", "further", "get", "got", "had", "has", "have", "having", "hello",
    "here", "how", "into", "isn", "issue", "its", "just", "like", "made", "make", "may", "might",
    "more", "most", "must", "need", "new", "not", "now", "off", "once", "one", "only", "other",
    "our", "out", "over", "own", "please", "problem", "python", "same", "see", "seem", "seems",
    "shall", "she", "should", "shouldn", "some", "such", "than", "thank", "thanks", "that", "the",
    "their", "them", "then", "there", "these", "they", "this", "those", "through", "too", "two",
    "under", "until", "use", "used", "using", "version", "very", "want", "was", "wasn", "way",
    "were", "weren", "what", "when", "where", "which", "while", "who", "whom", "whose", "why",
    "will", "with", "won", "would", "wouldn", "you", "your",
];

#[inline]
pub fn is_query_stopword(term: &str) -> bool {
    QUERY_STOPWORDS.binary_search(&term).is_ok()
}

#[inline]
fn take_ident(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return None;
    }
    let mut end = 1usize;
    while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
    }
    Some(&s[..end])
}

/// Extract the primary declared symbol identifier from a syntax-verified symbol definition line
/// (Python `def`/`class`, Rust `fn`/`struct`/`enum`/`trait`/`impl`, JS/TS `function`/`class`/`interface`/`type`,
/// Go `func`/`type`). Returns `None` for non-definition lines (e.g. Python `type = ...` or docstring prose
/// like `"function should accept ..."`).
pub fn extract_symbol_def_name(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() {
        return None;
    }

    // Function / method declarations requiring an identifier + `(` on the line.
    const FN_PREFIXES: &[&str] = &[
        "async def ",
        "def ",
        "pub async fn ",
        "pub(crate) async fn ",
        "pub(super) async fn ",
        "pub(crate) fn ",
        "pub(super) fn ",
        "pub fn ",
        "async fn ",
        "fn ",
        "export default async function ",
        "export default function ",
        "export async function ",
        "export function ",
        "async function ",
        "function ",
    ];
    for p in FN_PREFIXES {
        if let Some(rest) = trimmed.strip_prefix(p) {
            let rest = rest.trim_start();
            let name = take_ident(rest)?;
            let after = rest[name.len()..].trim_start();
            if after.starts_with('(') || after.starts_with('<') {
                return Some(name);
            }
            return None;
        }
    }

    // Go `func Name(...)` or `func (recv *Type) Name(...)`
    if let Some(rest) = trimmed.strip_prefix("func ") {
        let mut r = rest.trim_start();
        if r.starts_with('(') {
            let close = r.find(')')?;
            r = r[close + 1..].trim_start();
        }
        let name = take_ident(r)?;
        let after = r[name.len()..].trim_start();
        if after.starts_with('(') || after.starts_with('[') {
            return Some(name);
        }
        return None;
    }

    // Class / struct / enum / trait / interface declarations requiring structural punctuation after name.
    const TYPE_PREFIXES: &[&str] = &[
        "export default class ",
        "export class ",
        "class ",
        "pub(crate) struct ",
        "pub(super) struct ",
        "pub struct ",
        "struct ",
        "pub(crate) enum ",
        "pub(super) enum ",
        "pub enum ",
        "enum ",
        "pub(crate) trait ",
        "pub(super) trait ",
        "pub trait ",
        "trait ",
        "export interface ",
        "interface ",
    ];
    for p in TYPE_PREFIXES {
        if let Some(rest) = trimmed.strip_prefix(p) {
            let rest = rest.trim_start();
            let name = take_ident(rest)?;
            let after = rest[name.len()..].trim_start();
            let valid = after.starts_with(':')
                || after.starts_with('(')
                || after.starts_with('{')
                || after.starts_with('<')
                || after.starts_with(';')
                || after.starts_with("extends ")
                || after.starts_with("implements ")
                || after.starts_with("where ");
            if valid {
                return Some(name);
            }
            return None;
        }
    }

    // Rust `impl` blocks: `impl Foo {`, `impl<T> Trait for Foo<T> {`
    if trimmed.starts_with("impl ") || trimmed.starts_with("impl<") {
        if !trimmed.contains('{') && !trimmed.contains(" for ") {
            return None;
        }
        let mut r = trimmed.strip_prefix("impl")?.trim_start();
        if r.starts_with('<') {
            let close = r.find('>')?;
            r = r[close + 1..].trim_start();
        }
        if let Some(pos) = r.find(" for ") {
            let target = r[pos + 5..].trim_start();
            if let Some(name) = take_ident(target) {
                return Some(name);
            }
        }
        return take_ident(r);
    }

    // Go / TS `type` declarations: require `export type <Ident>` or `type <UpperIdent> (struct|interface|=|<|func|{)`
    // so Python assignments (`type = ...`) and docstring prose (`type of the returned...`) never misfire.
    if let Some(rest) = trimmed.strip_prefix("export type ") {
        let rest = rest.trim_start();
        let name = take_ident(rest)?;
        let after = rest[name.len()..].trim_start();
        if after.starts_with('=') || after.starts_with('<') {
            return Some(name);
        }
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("type ") {
        let rest = rest.trim_start();
        let name = take_ident(rest)?;
        let first_upper = name.as_bytes().first().map(|b| b.is_ascii_uppercase()).unwrap_or(false);
        let after = rest[name.len()..].trim_start();
        if first_upper
            && (after.starts_with("struct")
                || after.starts_with("interface")
                || after.starts_with('=')
                || after.starts_with('<')
                || after.starts_with("func("))
        {
            return Some(name);
        }
        return None;
    }

    None
}

/// Syntax-verified check for top-level / nested symbol definitions across Python, Rust, JS/TS, Go.
/// Rejects prose lines (`"function should accept..."`, `"type of ..."`) and Python assignments (`type = ...`).
pub fn is_symbol_def_line(line: &str) -> bool {
    extract_symbol_def_name(line).is_some()
}

#[inline]
fn is_generic_dunder_symbol(name: &str) -> bool {
    matches!(
        name,
        "__init__"
            | "__new__"
            | "__str__"
            | "__repr__"
            | "__eq__"
            | "__ne__"
            | "__lt__"
            | "__le__"
            | "__gt__"
            | "__ge__"
            | "__hash__"
            | "__len__"
            | "__iter__"
            | "__next__"
            | "__call__"
            | "__getitem__"
            | "__setitem__"
            | "__delitem__"
            | "__contains__"
            | "__enter__"
            | "__exit__"
            | "__bool__"
            | "__getattr__"
            | "__setattr__"
    )
}

/// Sorted lowercase generic meta-focus words for `bash` that describe "find the error"
/// rather than a specific symbol/component, and must not hijack error-window slots.
const BASH_META_FOCUS_TERMS: &[&str] = &[
    "cause", "check", "error", "errors", "exception", "fail", "failed", "failing", "failure",
    "failures", "issue", "issues", "log", "logs", "message", "messages", "output", "outputs",
    "reason", "result", "results", "root", "stack", "status", "summary", "test", "tests",
    "trace", "traceback",
];

#[inline]
pub fn is_bash_meta_focus_term(term: &str) -> bool {
    BASH_META_FOCUS_TERMS.binary_search(&term).is_ok()
}

/// Strip complete GitHub issue template HTML comments (`<!-- ... -->`), template section headings,
/// checked confirmation boilerplate checkboxes (`- [x] I have searched...`), and structured
/// output-schema prompt blocks (`Write \`result.json\` ... keys:` followed by `- "key": ...` bullets,
/// and repo-level `Do not modify any source files` constraints).
/// Deliberately preserves unclosed `<!--` literals, unchecked `- [ ]` user task checklists, real JSON
/// repro snippets, and engineering constraints (`Do not modify input DataFrame...`).
pub fn strip_issue_template_noise(query: &str) -> String {
    static HTML_COMMENT_RE: OnceLock<Regex> = OnceLock::new();
    static TEMPLATE_LINE_RE: OnceLock<Regex> = OnceLock::new();
    static OUTPUT_DIRECTIVE_RE: OnceLock<Regex> = OnceLock::new();
    static OUTPUT_KEY_BULLET_RE: OnceLock<Regex> = OnceLock::new();
    static READONLY_GUARD_RE: OnceLock<Regex> = OnceLock::new();

    let comment_re = HTML_COMMENT_RE.get_or_init(|| {
        // Only strip complete closed `<!-- ... -->` blocks; never wipe text after an unclosed `<!--`.
        Regex::new(r"(?s)<!--.*?-->").expect("valid html comment regex")
    });
    let line_re = TEMPLATE_LINE_RE.get_or_init(|| {
        Regex::new(
            r"(?i)^\s*(?:[-*]\s*\[[xX]\]\s+(?:i\s+(?:have|confirm|checked|searched|verified|agree|am|read)|this\s+is\s+|yes\b|checked\b).*|#+\s*(?:system info|environment|checklist|versions?|prerequisites|describe the bug|bug description|bug report|reproduction|to reproduce|steps to reproduce|expected behavior|actual behavior|additional context|installed versions|complete verbose output|provide a description[^\r\n]*|do not remove[^\r\n]*)(?:\s*:)?\s*|_no response_\s*)$",
        )
        .expect("valid template line regex")
    });
    let directive_re = OUTPUT_DIRECTIVE_RE.get_or_init(|| {
        Regex::new(
            r"(?i)^\s*(?:write|output|save|create|return)\s+(?:`[A-Za-z0-9_./-]+\.json`|[A-Za-z0-9_./-]+\.json)(?:\s|$).*\b(?:exact\s+)?(?:json\s+)?(?:keys?|fields?|schema)\b.*$",
        )
        .expect("valid output directive regex")
    });
    let key_bullet_re = OUTPUT_KEY_BULLET_RE.get_or_init(|| {
        Regex::new(r#"^\s*[-*]\s*"[A-Za-z0-9_-]{1,40}"\s*:"#)
            .expect("valid output key bullet regex")
    });
    let readonly_re = READONLY_GUARD_RE.get_or_init(|| {
        Regex::new(
            r"(?i)^\s*do\s+not\s+modify\s+(?:(?:any|the)\s+)?(?:(?:source|existing)\s+)?(?:files?|code|repo|repository|`[^`]+`)\s*\.?\s*$",
        )
        .expect("valid readonly guard regex")
    });

    let no_comments = comment_re.replace_all(query, "");
    let mut kept: Vec<&str> = Vec::new();
    let mut in_output_spec_block = false;
    for line in no_comments.lines() {
        if directive_re.is_match(line) {
            in_output_spec_block = true;
            continue;
        }
        if in_output_spec_block {
            if key_bullet_re.is_match(line) {
                continue;
            }
            if !line.trim().is_empty() {
                in_output_spec_block = false;
            }
        }
        if line_re.is_match(line) || readonly_re.is_match(line) {
            continue;
        }
        // Drop lines that became blank only if the preceding kept line is already blank.
        if line.trim().is_empty() && kept.last().map(|l| l.trim().is_empty()).unwrap_or(true) {
            continue;
        }
        kept.push(line);
    }
    let cleaned = kept.join("\n").trim().to_string();
    if cleaned.is_empty() {
        query.to_string()
    } else {
        cleaned
    }
}

/// Zero-allocation helper to strip leading ISO-8601 timestamps (`YYYY-MM-DDT...Z ` or `YYYY-MM-DD HH:MM:SS... `).
pub fn strip_iso_ts_prefix(line: &str) -> &str {
    let mut s = line;
    loop {
        let b = s.as_bytes();
        if b.len() >= 20
            && b[0].is_ascii_digit()
            && b[1].is_ascii_digit()
            && b[2].is_ascii_digit()
            && b[3].is_ascii_digit()
            && b[4] == b'-'
            && b[5].is_ascii_digit()
            && b[6].is_ascii_digit()
            && b[7] == b'-'
            && b[8].is_ascii_digit()
            && b[9].is_ascii_digit()
            && (b[10] == b'T' || b[10] == b' ')
            && b[11].is_ascii_digit()
            && b[12].is_ascii_digit()
            && b[13] == b':'
            && b[14].is_ascii_digit()
            && b[15].is_ascii_digit()
            && b[16] == b':'
            && b[17].is_ascii_digit()
            && b[18].is_ascii_digit()
        {
            if let Some(rel_sp) = b[19..].iter().position(|&c| c == b' ') {
                s = s[19 + rel_sp + 1..].trim_start_matches(' ');
                continue;
            }
        }
        break;
    }
    s
}

struct BashErrorMatcher {
    set: RegexSet,
    weights: [f64; 15],
    tier1_boost_re: Regex,
    pass_verdict_re: Regex,
    hard_fail_re: Regex,
    trace_debug_re: Regex,
    warn_prefix_re: Regex,
    severe_warn_exempt_re: Regex,
    shell_echo_re: Regex,
    cont_line_re: Regex,
    path_tok_re: Regex,
    noise_re: Regex,
    warning_re: Regex,
    nonzero_re: Regex,
    expected_strict_re: Regex,
    expected_soft_re: Regex,
    negation_or_mismatch_re: Regex,
}

fn bash_error_matcher() -> &'static BashErrorMatcher {
    static MATCHER: OnceLock<BashErrorMatcher> = OnceLock::new();
    MATCHER.get_or_init(|| {
        let patterns = [
            // Tier 1 (5.0 / 4.5): unambiguous crash roots, compiler error codes, test-runner verdicts, races, error counts
            r"(?i)traceback \(most recent call last\)",
            r"(?i)\bpanicked at\b",
            r"(?i)\berror\[e[0-9]{3,5}\]",
            r"(?i)\bfatal python error\b",
            r"(?i)(?:---\s*fail:|fail!\s*--|•\s*\[failed\]|===\s*failed\b|\bfailed\s+\S+::\S+|\btest\s+\S+\s+\.\.\.\s+failed\b|\bfound\s+[1-9][0-9]*\s+errors?\b|\bwarning:\s*data race\b|\brace detected during execution\b|\.{4,}\s*failed\s*$|##\[group\]fail\s+\S+|\berror\s+collecting\s+\S+|\[\s*fail\s*\]\s+\S+)",
            // Tier 2 (4.0 / 3.5 / 3.0): CI error annotations, assertions, compiler/HTTP errors, failures, exit codes, fatal/OOM
            r"(?i)##\[error\]",
            r"(?i)\b(?:assertion ?error|assert(?:ion)? failed)\b",
            r"(?i)(?:^|[\s\]:>])error(?:\s+(?:ts)?[0-9]+)?\s*[:!]",
            r"(?i)(?:^|[\s\[\]:>])(?:fail|failed|failure)(?:\b|!)",
            r"(?i)\b(?:exit(?:ed)?(?:\s+with)?|completed with exit|non-zero exit)\s+(?:code|status)\s*[:=]?\s*[1-9][0-9]*",
            r"(?i)(?:\bnpm err!|\bfatal:|\b(?:segmentation fault|data race|killed|out of memory|oom)\b)",
            // Tier 3 (2.5 / 2.0 / 1.5): generic exception types, pytest detail lines, timeouts, missing files
            r"\b[A-Za-z0-9_]+(?:Error|Exception)\b",
            r"(?:^|\dZ\s+)\s*E\s{2,}\S",
            r"(?i)\b(?:timed out|timeout exceeded|deadline exceeded)\b",
            r"(?i)\b(?:not found|no such file|permission denied|could not|cannot|unable to)\b",
        ];
        BashErrorMatcher {
            set: RegexSet::new(patterns).expect("valid bash error regex set"),
            weights: [
                5.0, 5.0, 5.0, 5.0, 4.5, // Tier 1
                4.0, 4.0, 3.5, 3.0, 3.0, 3.0, // Tier 2
                2.5, 2.5, 2.0, 1.5, // Tier 3
            ],
            // Checked ONLY on the <2% of lines that already matched a Tier-2 `fail`/`failed` rule,
            // avoiding `.*` / `\.{4,}` DFA blowup on the 95% fast-reject path.
            tier1_boost_re: Regex::new(
                r"(?i)(?:>\s*task\s+\S+.*\bfailed\b|(?:^|\s)>\s+\S+.*(?-i:\bFAILED\s*$))",
            )
            .expect("valid bash tier1 boost regex"),
            // Strictly case-sensitive for runner tokens (`PASSED`, `SKIPPED`, `PASS `, Go `ok pkg 0.1s/(cached)`),
            // scoping `(?i)` solely to explicit dot/ellipsis runner verdicts (`... ok`, `....Passed`).
            pass_verdict_re: Regex::new(
                r"(?:\b(?:PASSED|SKIPPED)\s*$|^\s*PASS\s+\S+|^\s*ok\s+\S+\s+(?:\d|\(cached\))|(?i:\.\.\.\s*(?:ok|ignored|skipped)\s*$|\.{3,}\s*(?:Passed|Skipped)\s*$))",
            )
            .expect("valid bash pass verdict regex"),
            hard_fail_re: Regex::new(
                r"(?i)(?:##\[error\]|traceback \(most recent call last\)|\bpanicked at\b|\berror\[e[0-9]{3,5}\]|\bassertion ?error\b|\bfatal:|---\s*fail:|(?-i:\bFAILED\b)|(?:^|[\s\]:>])error\s*:)",
            )
            .expect("valid bash hard fail regex"),
            trace_debug_re: Regex::new(r"^\s*(?:TRACE|DEBUG)\s+")
                .expect("valid bash trace/debug regex"),
            warn_prefix_re: Regex::new(r"^\s*WARN\s+")
                .expect("valid bash warn prefix regex"),
            severe_warn_exempt_re: Regex::new(
                r"(?i)(?:##\[error\]|\bassertion ?error\b|\bfatal:|\b(?:segmentation fault|data race|killed|out of memory|oom)\b)",
            )
            .expect("valid bash severe warn exempt regex"),
            shell_echo_re: Regex::new(
                r#"(?i)(?:^##\[group\]Run\s+|^\s*echo\s+['"]|\|\|\s*\{\s*echo\s+['"])"#,
            )
            .expect("valid bash shell echo regex"),
            cont_line_re: Regex::new(r"^\s*\[continuation\]\s+")
                .expect("valid bash continuation regex"),
            // Exclude delimiters (`:`, `=`, `;`, `,`, `<`, `>`) so `ERROR:file.py:42:`, `FAIL:a.go`,
            // `fatal:cfg.yaml:`, and `FileNotFoundError:a.json` NEVER get swallowed into `FILE`!
            path_tok_re: Regex::new(
                r#"[^\s'"()\[\]:=;,<>]+\.(?:tsx?|jsx?|py|java|kt|go|rs|rb|json|ya?ml|md|cs|cpp|h)\b"#,
            )
            .expect("valid bash path token regex"),
            noise_re: Regex::new(
                r"(?i)(?:--fail-fast|\bfail-on-[a-z0-9_-]+\s*[:=]|\b(?:0 failed|failed\s*[:=]\s*0|0 failures?|0 errors?|errors?\s*[:=]\s*0)\b)",
            )
            .expect("valid bash noise regex"),
            warning_re: Regex::new(r"(?i)\bwarning\b").expect("valid bash warning regex"),
            nonzero_re: Regex::new(
                r"(?i)(?:\b[1-9][0-9]*\s+(?:failed|failures?|errors?)\b|\b(?:failed|failures?|errors?)\s*[:=]\s*[1-9][0-9]*\b)",
            )
            .expect("valid nonzero failure regex"),
            expected_strict_re: Regex::new(
                r"(?i)\b(?:as expected|completed successfully|recovered (?:expected )?panic)\b",
            )
            .expect("valid expected strict noise regex"),
            expected_soft_re: Regex::new(
                r"(?i)\bexpected (?:panic|error|timeout|failure)\b",
            )
            .expect("valid expected soft noise regex"),
            negation_or_mismatch_re: Regex::new(
                r"(?i)(?:\bnot\s+as\s+expected\b|\bdid\s+not\b|\bdidn't\b|\bnever\b|\bfailed\s+to\b|\breceived\b|\bactual\b|\bgot\s+|\bbut\s+|\binstead\b)",
            )
            .expect("valid negation/mismatch regex"),
        }
    })
}

// Unicode word boundaries in the exact matcher can force a much slower engine
// even on a long UTF-8 line containing no signal. Dropping these zero-width
// assertions only *widens* the language of the current positive patterns.
// A hit always goes through the original matcher, with Unicode rules intact.
fn unicode_error_candidates() -> &'static RegexSet {
    static RELAXED: OnceLock<RegexSet> = OnceLock::new();
    RELAXED.get_or_init(|| {
        let exact = &bash_error_matcher().set;
        RegexSet::new(exact.patterns().iter().map(|s| s.replace(r"\b", "")))
            .expect("valid boundary-free candidate regex set")
    })
}

/// Multi-language, fast-reject line-level error weight for `bash` logs.
/// Zero-allocation fast path rejects ~95%+ of non-error lines in a single DFA pass.
/// Suppresses passing/skipped runner verdicts (case-sensitively, never overriding hard failures),
/// `TRACE`/`DEBUG` lines (unless Tier-1 crash/race), low-severity `WARN` lines (preserving `error:`/`fatal:`/`OOM`),
/// GHA shell-script `echo` definitions (unless hard-failure prefixed), `[continuation]` file lists,
/// filename-only `*Error.*` tokens (delimiter-safe), zero-error summaries, CLI/YAML flags, and
/// passing-test expected-error logs.
pub fn bash_line_error_weight(line: &str) -> f64 {
    if line.is_empty() {
        return 0.0;
    }
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
    if trimmed.is_empty() {
        return 0.0;
    }
    let m = bash_error_matcher();
    let body = strip_iso_ts_prefix(trimmed);
    if !body.is_ascii() && !unicode_error_candidates().is_match(body) {
        return 0.0;
    }

    // Zero-allocation fast reject: ~95%+ of log lines never match any error pattern.
    // (`path_tok_re` only replaces filename tokens with `FILE`, which cannot turn a non-match into a match.)
    let raw_matches = m.set.matches(body);
    if !raw_matches.matched_any() {
        return 0.0;
    }

    if m.cont_line_re.is_match(body) {
        return 0.0;
    }
    let is_hard_fail = m.hard_fail_re.is_match(body);
    // Suppress GHA shell script definitions (`##[group]Run ...`, `echo "..."`, `|| { echo ...`)
    // unless the line itself carries a hard failure prefix (`##[error]`, `FAIL:`, `Traceback`, etc.).
    if m.shell_echo_re.is_match(body)
        && (!is_hard_fail
            || body.starts_with("##[group]Run ")
            || body.trim_start().starts_with("echo ")
            || body.contains("|| { echo "))
    {
        // Guard: if a real failure line quotes `|| { echo` after `##[error]`/`FAIL:`/`AssertionError`, keep it!
        let starts_with_real_err = body.starts_with("##[error]")
            || body.starts_with("FAIL:")
            || body.starts_with("FAIL ")
            || body.starts_with("ERROR:")
            || body.contains("AssertionError")
            || body.contains("Traceback (most recent call last)");
        if !starts_with_real_err {
            return 0.0;
        }
    }
    if m.pass_verdict_re.is_match(body) && !is_hard_fail && !m.nonzero_re.is_match(body) {
        return 0.0;
    }

    // Mask source-file paths (`ApiError.ts`, `FailedLogs.tsx`) to `FILE` ONLY on the small subset
    // of lines that matched `m.set` and contain `.`.
    let masked_cow = if body.contains('.') {
        m.path_tok_re.replace_all(body, "FILE")
    } else {
        std::borrow::Cow::Borrowed(body)
    };
    let masked = masked_cow.as_ref();

    let matches = if matches!(masked_cow, std::borrow::Cow::Owned(_)) {
        let re_matches = m.set.matches(masked);
        if !re_matches.matched_any() {
            return 0.0;
        }
        re_matches
    } else {
        raw_matches
    };

    if m.noise_re.is_match(masked) && !m.nonzero_re.is_match(masked) {
        return 0.0;
    }
    let mut best = 0.0_f64;
    for idx in matches.iter() {
        if m.weights[idx] > best {
            best = m.weights[idx];
        }
    }
    // Suppress structured `TRACE`/`DEBUG` lines BEFORE Tier-1 verdict boosting so a `TRACE`/`DEBUG`
    // line mentioning `> foo FAILED` cannot bypass trace suppression (while true Tier-1 crashes/races
    // like `Traceback`, `panicked at`, `WARNING: DATA RACE`, `error[E...]` still surface).
    if best < 4.5 && m.trace_debug_re.is_match(body) {
        return 0.0;
    }
    if best >= 3.0 && best < 4.5 && m.tier1_boost_re.is_match(masked) {
        best = 4.5;
    }
    // Suppress low-severity structured `WARN` lines (`best < 3.5`), preserving `error:`, `AssertionError`,
    // `##[error]`, `fatal:`, `OOM`, `Segmentation fault`, and `DATA RACE`.
    if best < 3.5 && m.warn_prefix_re.is_match(body) && !m.severe_warn_exempt_re.is_match(masked) {
        return 0.0;
    }
    // Suppress passing-test expected-error logs ONLY on low-severity lines (`best < 3.0`,
    // never `ERROR:` / `FAIL` / `FAILED` / `AssertionError` / Tier-1 verdicts) and NEVER
    // when negated or reporting a mismatch (`not as expected`, `did not`, `received`, `got`).
    if best < 3.0
        && !m.negation_or_mismatch_re.is_match(masked)
        && (m.expected_strict_re.is_match(masked) || m.expected_soft_re.is_match(masked))
    {
        return 0.0;
    }
    // Suppress low-severity compiler/linter warning lines (`warning: cannot find ...`),
    // while keeping high-severity signals (`WARNING: DATA RACE`, `WARNING ... fatal:`, `error:`).
    if best < 3.0 && m.warning_re.is_match(masked) {
        return 0.0;
    }
    best
}

struct SignatureNormalizer {
    ts_prefix_re: Regex,
    quoted_re: Regex,
    hex_uuid_num_re: Regex,
}

fn signature_normalizer() -> &'static SignatureNormalizer {
    static NORM: OnceLock<SignatureNormalizer> = OnceLock::new();
    NORM.get_or_init(|| SignatureNormalizer {
        ts_prefix_re: Regex::new(
            r"^(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\s+|\[?\d{2}:\d{2}:\d{2}(?:\.\d+)?\]?\s+)+",
        )
        .expect("valid ts prefix regex"),
        quoted_re: Regex::new(r#""[^"\n]{0,120}"|'[^'\n]{0,120}'|`[^`\n]{0,120}`"#)
            .expect("valid quoted regex"),
        hex_uuid_num_re: Regex::new(
            r"\b(?:0x[0-9a-f]+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\d+(?:\.\d+)?(?:ms|ns|us|µs|s|m|h|kb|mb|gb|b|%)?)\b",
        )
        .expect("valid num regex"),
    })
}

/// Normalize a `bash` error line into a compact structural family signature (<= 64 ASCII bytes)
/// so duplicate error floods (e.g. 50 repeated tar/typecheck/retry lines) collapse to one family
/// during diversity selection while distinct failure modes (and distinct failing test symbols
/// after `::` or Go `TestFoo/Sub`) stay separate.
pub fn bash_error_signature(line: &str) -> String {
    let norm = signature_normalizer();
    let trimmed = line.trim();
    // Bound input slice to <= 512 UTF-8 bytes so giant single-line errors never cause allocation churn.
    let head_end = if trimmed.len() <= 512 {
        trimmed.len()
    } else {
        let mut idx = 512;
        while idx > 0 && !trimmed.is_char_boundary(idx) {
            idx -= 1;
        }
        idx
    };
    let head = &trimmed[..head_end];
    let no_ts = norm.ts_prefix_re.replace(head, "");
    let lowered = no_ts.to_ascii_lowercase();
    let no_quotes = norm.quoted_re.replace_all(&lowered, " <q> ");

    // Replace file paths / `file:line:col` tokens before collapsing punctuation,
    // while preserving trailing test function names (`path::test_foo` -> `<p>::test_foo`,
    // `testauth/subcase` -> `testauth/subcase`).
    let mut tok_buf: Vec<String> = Vec::new();
    for raw_tok in no_quotes.split_whitespace() {
        let t = raw_tok
            .trim_start_matches("##[error]")
            .trim_start_matches("##[group]")
            .trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | ',' | ';'));
        if t.is_empty() {
            continue;
        }
        if let Some((_, test_sym)) = t.rsplit_once("::") {
            let sym_clean = test_sym.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
            if !sym_clean.is_empty() {
                tok_buf.push(format!("<p> {sym_clean}"));
                continue;
            }
        }
        // Preserve Go subtest names (`TestAuth/Token`) while normalizing regular file paths.
        if t.starts_with("test") && t.contains('/') && !t.contains('.') && !t.starts_with("test/") && !t.starts_with("tests/") {
            tok_buf.push(t.to_string());
            continue;
        }
        let is_path_or_loc = t.contains('/')
            || t.contains('\\')
            || (t.contains(':')
                && t.rsplit_once(':')
                    .map(|(_, tail)| {
                        !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit() || c == ':')
                    })
                    .unwrap_or(false));
        if is_path_or_loc {
            tok_buf.push("<p>".to_string());
        } else {
            tok_buf.push(t.to_string());
        }
    }
    let joined = tok_buf.join(" ");
    let no_nums = norm.hex_uuid_num_re.replace_all(&joined, "<n>");

    let mut out = String::with_capacity(64);
    let mut prev_space = true;
    for ch in no_nums.chars() {
        if ch.is_ascii_alphanumeric() || ch == '<' || ch == '>' {
            if out.len() >= 64 {
                break;
            }
            out.push(ch);
            prev_space = false;
        } else if !prev_space {
            if out.len() >= 64 {
                break;
            }
            out.push(' ');
            prev_space = true;
        }
    }
    let final_sig = out.trim();
    if final_sig.is_empty() {
        "_other".to_string()
    } else {
        final_sig.to_string()
    }
}

/// Extract lowercased code-aware terms (identifiers, camelCase/snake_case subterms,
/// numbers, and CJK unigrams/bigrams).
pub fn tokenize_code_terms(text: &str) -> Vec<String> {
    let mut terms = Vec::new();
    let mut ident_buf = String::new();
    let mut cjk_run: Vec<char> = Vec::new();

    let flush_ident = |buf: &mut String, out: &mut Vec<String>| {
        if buf.is_empty() {
            return;
        }
        let lower = buf.to_ascii_lowercase();
        if lower.len() >= 2 {
            out.push(lower.clone());
        }
        // Split on '_' and camelCase boundaries so `getSessionTimeout` yields
        // `get`, `session`, `timeout` in addition to `getsessiontimeout`.
        let mut sub_parts: Vec<String> = Vec::new();
        for under_part in buf.split('_') {
            if under_part.is_empty() {
                continue;
            }
            let chars: Vec<char> = under_part.chars().collect();
            let mut start = 0usize;
            for idx in 1..chars.len() {
                let prev = chars[idx - 1];
                let curr = chars[idx];
                let next_is_lower = idx + 1 < chars.len() && chars[idx + 1].is_ascii_lowercase();
                let split_camel = (prev.is_ascii_lowercase() && curr.is_ascii_uppercase())
                    || (prev.is_ascii_uppercase() && curr.is_ascii_uppercase() && next_is_lower)
                    || (prev.is_ascii_alphabetic() && curr.is_ascii_digit())
                    || (prev.is_ascii_digit() && curr.is_ascii_alphabetic());
                if split_camel {
                    let piece: String = chars[start..idx].iter().collect();
                    sub_parts.push(piece.to_ascii_lowercase());
                    start = idx;
                }
            }
            if start < chars.len() {
                let piece: String = chars[start..].iter().collect();
                sub_parts.push(piece.to_ascii_lowercase());
            }
        }
        if sub_parts.len() > 1 {
            for p in sub_parts {
                if p.len() >= 2 && p != lower {
                    out.push(p);
                }
            }
        }
        buf.clear();
    };

    let flush_cjk = |run: &mut Vec<char>, out: &mut Vec<String>| {
        if run.is_empty() {
            return;
        }
        for &c in run.iter() {
            out.push(c.to_string());
        }
        for w in run.windows(2) {
            let mut bi = String::with_capacity(8);
            bi.push(w[0]);
            bi.push(w[1]);
            out.push(bi);
        }
        run.clear();
    };

    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            flush_cjk(&mut cjk_run, &mut terms);
            ident_buf.push(ch);
        } else if is_cjk(ch) {
            flush_ident(&mut ident_buf, &mut terms);
            cjk_run.push(ch);
        } else {
            flush_ident(&mut ident_buf, &mut terms);
            flush_cjk(&mut cjk_run, &mut terms);
        }
    }
    flush_ident(&mut ident_buf, &mut terms);
    flush_cjk(&mut cjk_run, &mut terms);

    terms
}

#[inline]
fn is_cjk(ch: char) -> bool {
    let u = ch as u32;
    (0x4E00..=0x9FFF).contains(&u)
        || (0x3400..=0x4DBF).contains(&u)
        || (0xF900..=0xFAFF).contains(&u)
}

/// Tool-aware structural prior score added to BM25 for first-call overflow previews.
pub fn structural_prior(doc: &str, tool: &str, doc_idx: usize, total_docs: usize) -> f64 {
    match tool {
        "bash" => {
            let mut boost = 0.0;
            let markers: &[(&str, f64)] = &[
                ("Traceback (most recent call last)", 4.5),
                ("AssertionError", 3.5),
                ("panicked at", 4.0),
                ("error[E", 3.5),
                ("FAILED", 2.8),
                ("FAIL:", 2.5),
                ("ERROR", 2.0),
                ("Exception", 2.2),
                ("SyntaxError", 3.0),
                ("TypeError", 2.5),
                ("ValueError", 2.5),
                ("RuntimeError", 2.5),
                ("Segmentation fault", 4.0),
                ("fatal:", 2.5),
                ("exit code", 1.2),
            ];
            for &(pat, weight) in markers {
                if doc.contains(pat) {
                    boost += weight;
                }
            }
            // Cap structural boost so a spammy tail of repeated "ERROR" cannot drown out
            // exact query matches while still ensuring root-cause tracebacks surface.
            boost = boost.min(9.0);
            if total_docs > 1 && doc_idx + 1 == total_docs {
                boost += 1.0;
            }
            boost
        }
        "read" => {
            if doc_idx == 0 {
                0.75
            } else {
                0.0
            }
        }
        _ => 0.0,
    }
}

/// Score `docs` against `query` using Okapi BM25 (`k1 = 1.2, b = 0.75`) plus optional
/// tool-aware structural priors. Returns `(doc_idx, score)` sorted descending by score
/// (ties broken by ascending `doc_idx`).
pub fn score_segments_bm25(query: &str, docs: &[&str], tool: &str) -> Vec<(usize, f64)> {
    score_segments_bm25_with_options(query, docs, tool, false)
}

/// Variant of [`score_segments_bm25`] that optionally filters common English/issue stopwords
/// and short (`< 3` byte) noise terms from the query (with automatic fallback if all query
/// terms would be removed).
pub fn score_segments_bm25_with_options(
    query: &str,
    docs: &[&str],
    tool: &str,
    filter_query_stopwords: bool,
) -> Vec<(usize, f64)> {
    let n = docs.len();
    if n == 0 {
        return Vec::new();
    }

    let clean_query_owned;
    let effective_query = if filter_query_stopwords {
        clean_query_owned = strip_issue_template_noise(query);
        clean_query_owned.as_str()
    } else {
        query
    };
    let raw_q_terms = tokenize_code_terms(effective_query);
    let q_terms_vec: Vec<String> = if filter_query_stopwords {
        let filtered: Vec<String> = raw_q_terms
            .iter()
            .filter(|t| t.len() >= 3 && !is_query_stopword(t.as_str()))
            .cloned()
            .collect();
        if filtered.is_empty() {
            raw_q_terms
        } else {
            filtered
        }
    } else {
        raw_q_terms
    };
    let mut q_tf: HashMap<String, usize> = HashMap::new();
    for t in q_terms_vec {
        *q_tf.entry(t).or_insert(0) += 1;
    }

    // Fast path: when query has zero terms and tool has no structural prior (`read_fine`, `grep`, etc.),
    // skip all chunk tokenization and HashMap allocations.
    if q_tf.is_empty() && tool != "bash" && tool != "read" {
        return (0..n).map(|i| (i, 0.0)).collect();
    }

    let mut doc_tfs: Vec<HashMap<String, usize>> = Vec::with_capacity(n);
    let mut doc_lens: Vec<usize> = Vec::with_capacity(n);
    let mut df: HashMap<String, usize> = HashMap::new();
    let apply_def_field = tool == "read_fine";
    let mut def_tfs: Vec<HashMap<String, usize>> = if apply_def_field {
        Vec::with_capacity(n)
    } else {
        Vec::new()
    };
    let mut def_df: HashMap<String, usize> = HashMap::new();

    for &doc in docs {
        let terms = tokenize_code_terms(doc);
        doc_lens.push(terms.len());
        let mut tf: HashMap<String, usize> = HashMap::new();
        let mut seen: HashSet<&str> = HashSet::new();
        for t in &terms {
            *tf.entry(t.clone()).or_insert(0) += 1;
        }
        for k in tf.keys() {
            if seen.insert(k.as_str()) {
                *df.entry(k.clone()).or_insert(0) += 1;
            }
        }
        doc_tfs.push(tf);

        // Two-field BM25F for `read_fine`: index ONLY the declared symbol identifier (never
        // parameter types or keywords like `def`/`self`/`int`/`float` or generic dunders `__init__`)
        // with its own DF/IDF and zero body-length penalty.
        if apply_def_field {
            let mut dtf: HashMap<String, usize> = HashMap::new();
            for line in doc.lines() {
                if let Some(sym_name) = extract_symbol_def_name(line) {
                    if !is_generic_dunder_symbol(sym_name) {
                        for t in tokenize_code_terms(sym_name) {
                            *dtf.entry(t).or_insert(0) += 1;
                        }
                    }
                }
            }
            for k in dtf.keys() {
                *def_df.entry(k.clone()).or_insert(0) += 1;
            }
            def_tfs.push(dtf);
        }
    }

    let avg_dl = (doc_lens.iter().sum::<usize>() as f64 / n as f64).max(1.0);
    let k1 = 1.2_f64;
    let b = 0.75_f64;
    let def_field_weight = 1.5_f64;
    let suppress_ubiquitous_grep = tool == "grep" && n >= 10;

    let mut scored: Vec<(usize, f64)> = Vec::with_capacity(n);
    for (idx, doc) in docs.iter().enumerate() {
        let dl = doc_lens[idx] as f64;
        let tf_map = &doc_tfs[idx];
        let mut bm25 = 0.0_f64;

        for (qt, &q_weight) in &q_tf {
            let q_mult = 1.0 + (q_weight.saturating_sub(1) as f64) * 0.25;
            if let Some(&freq) = tf_map.get(qt) {
                let doc_freq = *df.get(qt).unwrap_or(&0) as f64;
                // On overflowed `grep`, terms present in >=80% of hunks (e.g. the grep pattern itself)
                // carry zero discriminative signal and must not create fake non-zero scores.
                if suppress_ubiquitous_grep && doc_freq >= 0.80 * (n as f64) {
                    continue;
                }
                let idf = (((n as f64) - doc_freq + 0.5) / (doc_freq + 0.5) + 1.0).ln();
                let f = freq as f64;
                let denom = f + k1 * (1.0 - b + b * (dl / avg_dl));
                bm25 += idf * (f * (k1 + 1.0) / denom) * q_mult;
            }
            if apply_def_field {
                if let Some(&dfreq) = def_tfs[idx].get(qt) {
                    let d_df = *def_df.get(qt).unwrap_or(&0) as f64;
                    let d_idf = (((n as f64) - d_df + 0.5) / (d_df + 0.5) + 1.0).ln();
                    let df_val = dfreq as f64;
                    let d_tf_norm = (df_val * (k1 + 1.0)) / (df_val + k1);
                    bm25 += def_field_weight * d_idf * d_tf_norm * q_mult;
                }
            }
        }

        let prior = structural_prior(doc, tool, idx, n);
        scored.push((idx, bm25 + prior));
    }

    scored.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
    });
    scored
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_tokenizer_splits_camel_and_snake_and_cjk() {
        let terms = tokenize_code_terms("parseAuthTimeout user_session_ttl 超时配置");
        assert!(terms.contains(&"parseauthtimeout".to_string()));
        assert!(terms.contains(&"parse".to_string()));
        assert!(terms.contains(&"auth".to_string()));
        assert!(terms.contains(&"timeout".to_string()));
        assert!(terms.contains(&"user_session_ttl".to_string()));
        assert!(terms.contains(&"session".to_string()));
        assert!(terms.contains(&"超时".to_string()));
    }

    #[test]
    fn read_bm25_ranks_middle_target_function_first() {
        let docs = vec![
            "import os\nimport sys\n# module header\n",
            "def compute_metrics(xs):\n    return sum(xs)\n",
            "def resolve_retry_backoff_ms(attempt):\n    return min(30000, 250 * (2 ** attempt))\n",
            "def format_report(rows):\n    return '\\n'.join(rows)\n",
        ];
        let ranked = score_segments_bm25("find retry backoff calculation", &docs, "read");
        assert_eq!(ranked[0].0, 2);
    }

    #[test]
    fn bash_prior_surfaces_midstream_traceback_over_noise() {
        let docs = vec![
            "collecting tests...\ncollected 120 items\n",
            "test_a PASSED\ntest_b PASSED\ntest_c PASSED\n",
            "Traceback (most recent call last):\n  File \"auth.py\", line 88\nAssertionError: token_expiry mismatch\n",
            "summary line 1\nsummary line 2\nsummary line 3\n",
            "119 passed, 1 failed in 12.4s\n",
        ];
        let ranked = score_segments_bm25("pytest auth tests", &docs, "bash");
        assert_eq!(ranked[0].0, 2, "traceback chunk must rank #1: {:?}", ranked);
    }

    #[test]
    fn unicode_candidates_never_replace_the_exact_verdict() {
        let exact = &bash_error_matcher().set;
        let relaxed = unicode_error_candidates();
        // If patterns evolve, do not erase an escaped literal or character
        // class instead of a positive boundary assertion.
        assert!(exact.patterns().iter().all(|p| !p.contains(r"\\b")));
        for context in ["🌏", "用户", "é", "\u{2003}", " /", "‐"] {
            for clue in [
                "error[E123]",
                "FAIL:",
                "panicKed at",
                "ValueError",
                "out of memory",
                "E   assert x",
                "aſſertion error",
                "• [failed]",
                "failed test::x",
                "npm ERR!",
                "race detected during execution",
                "exit status 2",
                "not found",
            ] {
                for line in [
                    format!("{context}{clue}"),
                    format!("{clue}{context}"),
                    format!("{context} {clue} "),
                ] {
                    let hits = relaxed.matches(&line);
                    assert!(
                        exact.matches(&line).iter().all(|i| hits.matched(i)),
                        "{line}"
                    );
                }
            }
        }
        assert_eq!(bash_line_error_weight("🧪 timeout exceeded中文"), 0.0);
        assert!(bash_line_error_weight("中文： ValueError: 溢出") > 0.0);
    }

    #[test]
    fn bash_line_error_weight_handles_multilang_and_suppresses_zero_error_noise() {
        assert!(bash_line_error_weight("error[E0308]: mismatched types") >= 5.0);
        assert!(bash_line_error_weight("src/app.ts:12:4 - error TS2322: Type string") >= 3.5);
        assert!(bash_line_error_weight("##[error]Process completed with exit code 1.") >= 4.0);
        assert!(bash_line_error_weight("  FAIL cmd/argocd/commands.TestWait (0.03s)") >= 3.0);
        assert!(bash_line_error_weight("2026-05-08T03:31:35Z ##[group]FAIL [It] should work") >= 3.0);
        assert!(bash_line_error_weight("npm ERR! code ERESOLVE") >= 3.0);
        assert!(bash_line_error_weight("fatal: repository 'origin' does not exist") >= 3.0);
        assert!(bash_line_error_weight("WARNING: DATA RACE") >= 3.0);
        assert!(bash_line_error_weight("WARNING failed to clone: Git error: fatal: auth") >= 3.0);
        assert!(bash_line_error_weight("Process exited with exit code: 1") >= 3.0);
        assert!(bash_line_error_weight("Command returned non-zero exit status 2.") >= 3.0);
        assert!(bash_line_error_weight("    E       AssertionError: bad quote") >= 2.5);
        assert!(bash_line_error_weight("2025-02-01T12:00:00.1234567Z     E       assert 1 == 2") >= 2.5);
        assert_eq!(bash_line_error_weight("Tests: 120 passed, 0 failed, 0 errors"), 0.0);
        assert_eq!(bash_line_error_weight("stage1 failed: 0, worker2 errors: 0"), 0.0);
        assert_eq!(bash_line_error_weight("pytest --fail-fast tests/"), 0.0);
        assert_eq!(bash_line_error_weight("warning: unused variable x"), 0.0);
        assert_eq!(bash_line_error_weight("src/a.rs:12: warning: cannot find optional macro"), 0.0);
        assert!(bash_line_error_weight("396 tests run: 395 passed, 1 failed, 0 errors") > 0.0);
        assert!(bash_line_error_weight("Summary: failed: 2, errors: 0") > 0.0);
    }

    #[test]
    fn query_stopword_filter_and_symbol_def_detection_work() {
        assert!(is_query_stopword("the"));
        assert!(is_query_stopword("python"));
        assert!(!is_query_stopword("calculate_grace_penalty"));
        assert!(is_symbol_def_line("    def calculate_grace_penalty(x):"));
        assert!(is_symbol_def_line("pub async fn handle_request() {"));
        assert!(is_symbol_def_line("export class LedgerEngine {"));
        assert!(is_symbol_def_line("func (s *Server) HandleAuth(w http.ResponseWriter) {"));
        assert!(is_symbol_def_line("type Config struct {"));
        assert_eq!(extract_symbol_def_name("    def astype(self, dtype: float) -> int:"), Some("astype"));
        assert_eq!(extract_symbol_def_name("func (s *Server) HandleAuth(w Writer)"), Some("HandleAuth"));
        // Must reject docstring prose and Python `type = ...` / `func = ...` assignments!
        assert!(!is_symbol_def_line("    return def_value"));
        assert!(!is_symbol_def_line("        type of the returned DataFrame"));
        assert!(!is_symbol_def_line("    type = self.add_proj_dialog()"));
        assert!(!is_symbol_def_line("        function should accept three arguments"));
        assert!(!is_symbol_def_line("    func = get_handler()"));
    }

    #[test]
    fn bash_tier1_verdicts_and_expected_error_suppression() {
        assert!(bash_line_error_weight("--- FAIL: TestSuite (12.40s)") >= 4.5);
        assert!(bash_line_error_weight("FAIL! -- 1223 Passed | 1 Failed | 0 Pending") >= 4.5);
        assert!(bash_line_error_weight("• [FAILED] [0.012 seconds]") >= 4.5);
        assert!(bash_line_error_weight("> Task :module-core:test FAILED") >= 4.5);
        assert!(bash_line_error_weight("Found 279 errors in 31 files (checked 1200 source files)") >= 4.5);
        assert!(bash_line_error_weight("WARNING: DATA RACE") >= 4.5);
        assert!(bash_line_error_weight("ERROR 502: Bad Gateway.") >= 3.5);
        // Passing-test expected-error lines suppressed ONLY on low-severity lines without negation/mismatch
        assert_eq!(
            bash_line_error_weight("timed out as expected: context deadline exceeded"),
            0.0
        );
        assert_eq!(
            bash_line_error_weight("INFO: expected timeout during reconnect probe"),
            0.0
        );
        // Real failures / negations / Jest `received:` MUST NEVER be suppressed!
        assert!(bash_line_error_weight("ERROR: config did not load as expected") >= 3.5);
        assert!(bash_line_error_weight("FAILED: test did not panic as expected") >= 3.0);
        assert!(bash_line_error_weight("ValueError: output not as expected") >= 2.5);
        assert!(
            bash_line_error_weight("FAIL src/auth.test.ts: expected error to match /invalid/, received: undefined") >= 3.0
        );
        assert!(
            bash_line_error_weight("    E       Failed: DID NOT RAISE — expected error on invalid token") >= 3.0
        );
        assert!(bash_line_error_weight("AssertionError: expected error to be nil, got EOF") >= 4.0);
        // Demoted timeouts rank strictly below Tier-1 test verdicts
        let timeout_w = bash_line_error_weight("dial tcp 127.0.0.1:8080: context deadline exceeded");
        let verdict_w = bash_line_error_weight("• [FAILED] [0.015 seconds]");
        assert!(timeout_w > 0.0 && timeout_w < verdict_w);
    }

    #[test]
    fn bash_error_signature_dedups_floods_and_separates_distinct_families() {
        let s1 = bash_error_signature("2025-05-01T12:00:01Z ##[error]/usr/bin/tar: src/a.go: Cannot open: File exists");
        let s2 = bash_error_signature("2025-05-01T12:00:02Z ##[error]/usr/bin/tar: pkg/b/c.go: Cannot open: File exists");
        assert_eq!(s1, s2, "repeated tar errors must share one signature");

        let m1 = bash_error_signature("pandas/core/frame.py:4150: error: Module \"numpy\" has no attribute \"foo\"");
        let m2 = bash_error_signature("pandas/io/json.py:912: error: Module \"ujson\" has no attribute \"bar\"");
        assert_eq!(m1, m2, "repeated mypy attribute errors must share one signature");

        // Distinct failing pytest / cargo / Go subtest symbols MUST remain distinct!
        let t1 = bash_error_signature("FAILED tests/auth/test_login.py::test_token_expiry");
        let t2 = bash_error_signature("FAILED tests/billing/test_tax.py::test_vat_rounding");
        assert_ne!(t1, t2, "distinct pytest test names must not collapse");
        let g1 = bash_error_signature("--- FAIL: TestAuth/Token (0.01s)");
        let g2 = bash_error_signature("--- FAIL: TestBilling/Tax (0.02s)");
        assert_ne!(g1, g2, "distinct Go subtests must not collapse");

        let s_summary = bash_error_signature("Found 279 errors in 31 files (checked 1200 source files)");
        let s_race = bash_error_signature("WARNING: DATA RACE");
        let s_http = bash_error_signature("2025-05-01T00:01:00Z ERROR 502: Bad Gateway.");
        assert_ne!(s1, s_race);
        assert_ne!(m1, s_summary);
        assert_ne!(s_http, s_race);
    }

    #[test]
    fn read_fine_bm25f_boosts_symbol_def_over_docstring_and_preserves_task_checklists() {
        let docs = vec![
            "    \"\"\"\n    See also astype for casting behavior and details.\n    \"\"\"\n    return x\n",
            "    def astype(self, dtype, copy=True):\n        return self._cast(dtype, copy)\n",
        ];
        let query = "<!-- Please fill out this template -->\n### System Info\n- [x] I searched issues\nBug in astype casting";
        let ranked = score_segments_bm25_with_options(query, &docs, "read_fine", true);
        assert_eq!(ranked[0].0, 1, "def astype chunk must beat docstring mention: {:?}", ranked);
        let stripped = strip_issue_template_noise(query);
        assert!(!stripped.contains("Please fill out"));
        assert!(!stripped.contains("System Info"));
        assert!(stripped.contains("Bug in astype casting"));

        // Must preserve user `- [ ]` task checklists AND unclosed `<!--` bug descriptions!
        let user_todo = "Please implement:\n- [ ] Fix calculate_grace_penalty\n- [ ] Update invoice_tax_calculator";
        let stripped_todo = strip_issue_template_noise(user_todo);
        assert!(stripped_todo.contains("calculate_grace_penalty"));
        assert!(stripped_todo.contains("invoice_tax_calculator"));

        let html_bug = "Fix HTML parser hang on unclosed <!-- tag in parse_html_tokens";
        let stripped_html = strip_issue_template_noise(html_bug);
        assert!(stripped_html.contains("parse_html_tokens"));

        // Parameter types (`int`, `float`, `bool`) on unrelated `__init__` must NOT get def_field boost!
        let type_docs = vec![
            "    def __init__(self, a: int, b: float, c: bool):\n        pass\n",
            "    def compute_embedding(self, x):\n        # handle int float bool docstring conversion\n        return x\n",
        ];
        let r2 = score_segments_bm25_with_options("int float bool docstring conversion", &type_docs, "read_fine", true);
        assert_eq!(r2[0].0, 1, "parameter type annotations on __init__ must not outrank body match: {:?}", r2);
    }

    #[test]
    fn grep_bm25_suppresses_ubiquitous_pattern_term() {
        let mut docs: Vec<String> = (0..15)
            .map(|i| format!("src/mod_{i}.py:10: def helper_{i}(request): return request"))
            .collect();
        docs[7] = "src/auth.py:88: def validate_oauth_token(request): return check(request)".to_string();
        let refs: Vec<&str> = docs.iter().map(|s| s.as_str()).collect();
        let ranked = score_segments_bm25_with_options("request validate_oauth_token", &refs, "grep", true);
        assert_eq!(ranked[0].0, 7);
        assert!(ranked[0].1 > 0.0);
        // All other 14 docs only contain ubiquitous `request` (df=15/15 >= 80%) so score must be 0.0
        assert_eq!(ranked[1].1, 0.0, "ubiquitous grep term must yield 0.0: {:?}", ranked[1]);
    }

    #[test]
    fn bash_error_weight_v21_suppresses_noise_and_promotes_cross_lang_verdicts() {
        // Passing/skipped verdicts must score 0.0
        assert_eq!(bash_line_error_weight("Gradle Test Executor 25 > QuerySyntaxExceptionTest > testParse PASSED"), 0.0);
        assert_eq!(bash_line_error_weight("test error_handling::test_timeout ... ok"), 0.0);
        assert_eq!(bash_line_error_weight("Check no new raise AirflowException usages................Passed"), 0.0);
        assert_eq!(bash_line_error_weight("PASS tests/format/js/_errors_/import/format.test.js"), 0.0);
        // Mixed summary with non-zero failure count MUST NOT be suppressed
        assert!(bash_line_error_weight("16923 tests completed, 1 failed, 2596 skipped") >= 3.0);

        // Low-level structured logs (TRACE/DEBUG/WARN) suppressed unless Tier-1 crash/race
        assert_eq!(bash_line_error_weight("2026-05-07T12:14:29Z TRACE run{hook=codespell}: Executing echo failure is an error"), 0.0);
        assert_eq!(bash_line_error_weight("2026-05-07T12:12:27Z WARN run{hook=mock}: Failed to get container mounts"), 0.0);
        assert!(bash_line_error_weight("WARNING: DATA RACE") >= 4.5);

        // GHA shell echoes, [continuation] file lists, YAML fail-on-* flags, and path-only *Error.* tokens suppressed
        assert_eq!(bash_line_error_weight("$(type -P $cmd) || { echo \"::error ::$cmd is required\"; }"), 0.0);
        assert_eq!(bash_line_error_weight("##[group]Run type -P python3 || { echo \"::error ::python3 required\"; }"), 0.0);
        assert_eq!(bash_line_error_weight("  echo \"Cache tarball extraction failed — treating as cache miss\""), 0.0);
        assert_eq!(bash_line_error_weight("  [continuation] src/ApiError.ts src/FailedLogs.tsx"), 0.0);
        assert_eq!(bash_line_error_weight("  fail-on-cache-miss: false"), 0.0);
        assert_eq!(bash_line_error_weight("modified: src/pages/Dag/Overview/FailedLogs.tsx src/ApiError.ts"), 0.0);

        // Cross-language Tier-1 verdicts MUST score >= 4.5 even with path masking!
        assert!(bash_line_error_weight("Compile / format / lint UI................................Failed") >= 4.5);
        assert!(bash_line_error_weight("##[group]FAIL cmd/argocd/commands.TestWaitOnApplicationStatus (0.03s)") >= 4.5);
        assert!(bash_line_error_weight("_________ ERROR collecting pandas/tests/arrays/masked/test_indexing.py _________") >= 4.5);
        assert!(bash_line_error_weight("Gradle Test Executor 25 > DbVersionTest > testCollectionVersion FAILED") >= 4.5);
        assert!(bash_line_error_weight("  [FAIL] PubSub [It] should ChannelMessage") >= 4.5);
        assert!(bash_line_error_weight("src/layouts/Nav/UserSettingsButton.tsx:55:6 - error TS6196: unused") >= 3.5);
    }

    #[test]
    fn strip_issue_template_noise_strips_output_spec_but_preserves_real_json() {
        let prompt = concat!(
            "Search the codebase for `raise ValueError` statements to find area plot log-y checks.\n",
            "Write `result.json` in the workspace root with exact JSON keys:\n",
            "- \"file\": exact relative file path (e.g. \"pkg/mod.py\")\n",
            "- \"line\": 1-indexed line number integer\n",
            "Do not modify any source files.\n"
        );
        let cleaned = strip_issue_template_noise(prompt);
        assert!(cleaned.contains("area plot log-y checks"));
        assert!(!cleaned.contains("result.json"));
        assert!(!cleaned.contains("integer"));
        assert!(!cleaned.contains("Do not modify"));

        // Must preserve real JSON repro snippets in GitHub issues!
        let real_issue = "Bug parsing JSON payload:\n- \"timeout\": 500\n{\"file\": \"foo.py\", \"line\": 42}";
        let cleaned_real = strip_issue_template_noise(real_issue);
        assert!(cleaned_real.contains("\"timeout\": 500"));
        assert!(cleaned_real.contains("\"file\": \"foo.py\""));

        // Must preserve legitimate coding instructions creating config files (include a preceding task
        // sentence so `cleaned.is_empty()` fallback can never mask an over-broad directive regex!)
        let config_task = "Fix the TypeScript build.\nCreate tsconfig.json in the workspace root with:\n- \"strict\": true\n- \"target\": \"ES2022\"";
        let cleaned_cfg = strip_issue_template_noise(config_task);
        assert!(cleaned_cfg.contains("Fix the TypeScript build."));
        assert!(cleaned_cfg.contains("tsconfig.json"), "must not strip legitimate config task: {cleaned_cfg}");
        assert!(cleaned_cfg.contains("\"strict\": true"));
        assert!(cleaned_cfg.contains("\"target\": \"ES2022\""));
    }

    #[test]
    fn bash_error_weight_v21_audit_regressions_preserve_real_errors() {
        // Real error messages ending in lowercase `passed`/`skipped` MUST NOT be zeroed!
        assert!(bash_line_error_weight("ValueError: invalid argument passed") >= 2.5);
        assert!(bash_line_error_weight("AssertionError: hook skipped") >= 4.0);
        assert!(bash_line_error_weight("TypeError: null value was passed") >= 2.5);
        assert!(bash_line_error_weight("ERROR: step failed because token was skipped") >= 3.5);
        // Delimiter-safe path masking MUST NOT swallow ERROR:/FAIL: prefixes!
        assert!(bash_line_error_weight("ERROR:tests/test_api.py:42: assertion failed") >= 3.5);
        assert!(bash_line_error_weight("FAIL:pkg/foo.go") >= 3.0);
        // WARN containing fatal/OOM/segfault MUST NOT be suppressed!
        assert!(bash_line_error_weight("WARN fatal: out of memory") >= 3.0);
        assert!(bash_line_error_weight("2026-05-07 12:14:29.123 WARN Segmentation fault in worker") >= 3.0);
        // Space-separated ISO timestamps on TRACE/DEBUG MUST be suppressed, and TRACE/DEBUG must stay suppressed even with `> ... FAILED`!
        assert_eq!(bash_line_error_weight("2026-05-07 12:14:29.123 TRACE run: echo error occurred"), 0.0);
        assert_eq!(bash_line_error_weight("2026-05-07 12:14:29 DEBUG hook -> cache lookup failed"), 0.0);
        assert_eq!(bash_line_error_weight("2026-05-07T12:14:29Z TRACE worker > step FAILED"), 0.0);
        assert_eq!(bash_line_error_weight("2026-05-07T12:14:29Z DEBUG > Task :foo:bar failed"), 0.0);
        // Echoing shell commands inside non-GHA log messages with real errors must NOT be blanked unless command-like
        assert!(bash_line_error_weight("AssertionError: expected echo \"foo\" to print bar") >= 4.0);
    }
}
