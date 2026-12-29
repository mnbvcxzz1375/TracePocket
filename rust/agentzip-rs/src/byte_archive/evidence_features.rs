//! Structural features shared between the offline training example and the
//! native selector. No repository, command, label or vocabulary ID is a feature.
//! Start-of-log index x[17] is capped at 512 so boot banners are recognized
//! without memorizing repository-specific log lengths.
use super::strip_iso_ts_prefix;
use regex::bytes::{RegexSet, SetMatches};
use std::collections::HashMap;
use std::sync::LazyLock;

pub const DIM: usize = 44;
pub type Row = [u16; DIM];

const EARLY_LINE_CAP: usize = 512;

#[inline]
fn small(n: usize) -> u16 {
    n.min(u16::MAX as usize) as u16
}

#[inline]
fn length(n: usize) -> u16 {
    // Distances and small counts repeat across rows. Use exactly the same
    // floating-point quantizer for table entries and large values.
    static SHORT: LazyLock<[u16; 4096]> = LazyLock::new(|| std::array::from_fn(quantize));
    SHORT.get(n).copied().unwrap_or_else(|| quantize(n))
}

#[inline]
fn quantize(n: usize) -> u16 {
    ((n as f64 + 1.0).log2() * 16.0).round() as u16
}

#[inline]
fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    memchr::memchr_iter(needle[0], haystack).any(|pos| haystack[pos..].starts_with(needle))
}

#[inline]
fn starts_with_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && &haystack[..needle.len()] == needle
}

/// Universal stack-frame and source-location structural cue (0..=3).
fn stack_frame_cue(clean: &str, body: &str, low: &[u8], indent: usize, has_colon_digit: bool) -> u16 {
    let raw_bytes = clean.as_bytes();
    let b = body.as_bytes();
    let is_tab_at = raw_bytes.starts_with(b"\tat ");
    let is_indented_at = indent >= 2
        && starts_with_bytes(low, b"at ")
        && (b.contains(&b'(') || has_colon_digit || b.contains(&b'.'));
    let is_python_frame = starts_with_bytes(b, b"File \"") && contains_bytes(low, b", line ");
    let is_rust_ptr = starts_with_bytes(b, b"--> ") && has_colon_digit;
    let is_gdb_frame = (starts_with_bytes(b, b"#0 ")
        || starts_with_bytes(b, b"#1 ")
        || starts_with_bytes(b, b"#2 ")
        || starts_with_bytes(low, b"frame #"))
        && (contains_bytes(low, b"0x") || has_colon_digit);
    if is_tab_at || is_indented_at || is_python_frame || is_rust_ptr || is_gdb_frame {
        return 3;
    }
    if indent >= 2 && has_colon_digit && (b.contains(&b'/') || b.contains(&b'\\') || b.contains(&b'('))
    {
        return 2;
    }
    if has_colon_digit && (b.contains(&b'/') || b.contains(&b'\\')) {
        return 1;
    }
    0
}

/// Harmless passing-test, zero-exit, or benign info/download noise cue (0..=2).
fn pass_or_info_cue(body: &str, low: &[u8], cues: &SetMatches) -> u16 {
    if body.is_empty() {
        return 0;
    }
    if body.starts_with("--- PASS:")
        || body.starts_with("PASS\t")
        || body.starts_with("PASS ")
        || body.starts_with("ok  \t")
        || body.starts_with("✓ ")
        || body.starts_with("✔ ")
        || starts_with_bytes(low, b"ok ")
        || cues.matched(0)
    {
        return 2;
    }
    if (starts_with_bytes(low, b"info ")
        && (contains_bytes(low, b"optional dependency")
            || contains_bytes(low, b"incompatible with this module")
            || contains_bytes(low, b"excluding it")))
        || (starts_with_bytes(low, b"[info] - ")
            && !contains_bytes(low, b"failed")
            && !contains_bytes(low, b"error:"))
        || starts_with_bytes(low, b"fetched ")
        || starts_with_bytes(low, b"downloading ")
        || starts_with_bytes(low, b"unpacking ")
        || starts_with_bytes(low, b"selecting previously unselected ")
    {
        return 1;
    }
    0
}

/// Universal assertion, failure-verdict, and diff detail cue (0..=2).
fn assertion_or_diff_cue(body: &str, cues: &SetMatches) -> u16 {
    if body.is_empty() {
        return 0;
    }
    let b = body.as_bytes();
    if starts_with_bytes(b, b"E   ")
        || starts_with_bytes(b, b">   ")
        || starts_with_bytes(b, b"FAIL ")
        || starts_with_bytes(b, b"FAIL\t")
        || starts_with_bytes(b, b"FAILED ")
        || starts_with_bytes(b, b"--- FAIL:")
        || starts_with_bytes(b, b"=== FAIL")
        || cues.matched(1)
    {
        return 2;
    }
    if starts_with_bytes(b, b"@@ ")
        || starts_with_bytes(b, b"--- ")
        || starts_with_bytes(b, b"+++ ")
        || cues.matched(2)
    {
        return 1;
    }
    0
}

// Coalesce names and numbers. The hashes are used for *counts within one
// observation* only. The scorer never sees a hash or a literal token.
fn describe(line: &str) -> (Row, u64, u64, usize) {
    let mut x = [0u16; DIM];
    let clean = strip_iso_ts_prefix(line);
    let trimmed_start = clean.trim_start();
    let indent = clean.len() - trimmed_start.len();
    let body = trimmed_start.trim_end();
    x[0] = length(body.len());
    x[1] = small(indent);
    let prefix = &body.as_bytes()[..body.len().min(512)];
    let low_len = prefix.len().min(256);
    let mut low_buf = [0u8; 256];
    for (dst, &src) in low_buf[..low_len].iter_mut().zip(&prefix[..low_len]) {
        *dst = src.to_ascii_lowercase();
    }
    let low = &low_buf[..low_len];

    let mut shape = 1u64;
    let mut head = 1u64;
    let mut last = 0u8;
    let mut words = 0usize;
    let mut upper = 0usize;
    let mut digits = 0usize;
    let mut alpha = 0usize;
    let mut punct = 0usize;
    let mut has_colon = false;
    let mut has_slash = false;
    let mut has_colon_digit = false;
    let mut prev_b = 0u8;
    for &b in prefix {
        if b == b':' {
            has_colon = true;
        } else if b == b'/' || b == b'\\' {
            has_slash = true;
        }
        if prev_b == b':' && b.is_ascii_digit() {
            has_colon_digit = true;
        }
        prev_b = b;
        let class = match b {
            b'A'..=b'Z' => {
                upper += 1;
                alpha += 1;
                b'a'
            }
            b'a'..=b'z' | 128..=255 => {
                alpha += 1;
                b'a'
            }
            b'0'..=b'9' => {
                digits += 1;
                b'9'
            }
            b' ' | b'\t' => b' ',
            _ => {
                punct += 1;
                b
            }
        };
        if class != last {
            shape = shape.wrapping_mul(257).wrapping_add(class as u64);
            if class == b'a' {
                words += 1;
            }
        }
        if words <= 2 {
            let tag = if class == b'a' {
                b.to_ascii_lowercase()
            } else {
                class
            };
            head = head.wrapping_mul(257).wrapping_add(tag as u64);
        }
        last = class;
    }
    let n = prefix.len().max(1);
    x[2] = small(words);
    x[3] = small(upper * 100 / alpha.max(1));
    x[4] = small(digits * 100 / n);
    x[5] = small(punct * 100 / n);
    x[6] = prefix.first().is_some_and(u8::is_ascii_uppercase) as u16;
    x[7] = has_colon as u16;
    x[8] = has_slash as u16;
    x[9] = has_colon_digit as u16;
    x[10] = body.starts_with(['+', '-', '>', '<', '^', '=']) as u16;
    x[11] = (body.ends_with(':') || body.ends_with('!')) as u16;
    x[12] = (clean.len() != line.len()) as u16;
    x[40] = stack_frame_cue(clean, body, low, indent, has_colon_digit);
    // Scan the same lowercased byte prefix once for three independent cue
    // families. They can overlap, e.g. "0 failed" matches families 0 and 2.
    static CUES: LazyLock<RegexSet> = LazyLock::new(|| {
        RegexSet::new([
        r"exited with 0|0 failed|0 errors",
        r"assertionerror|traceback \(most recent|caused by:|<<< failure|<<< error|panic:|fatal:|exception:|assert ",
        r"expected|actual|received| != | == |error:|failed",
    ]).expect("fixed evidence cues")
    });
    let cues = CUES.matches(low);
    x[41] = pass_or_info_cue(body, low, &cues);
    x[42] = assertion_or_diff_cue(body, &cues);
    (x, shape, head, indent)
}

pub fn extract(text: &str, ranges: &[(usize, usize)], weights: &[f64]) -> Vec<Row> {
    let n = ranges.len();
    if n == 0 {
        return vec![];
    }
    let cap = (n / 8).clamp(64, 16_384);
    let mut rows = Vec::with_capacity(n);
    let mut keys = Vec::with_capacity(n);
    let mut shapes = HashMap::<u64, usize>::with_capacity(cap);
    let mut heads = HashMap::<u64, usize>::with_capacity(cap);
    let mut seen = HashMap::<u64, usize>::with_capacity(cap);
    let mut signals = vec![0u32; n + 1];
    let total_end = ranges[n - 1].1;
    let mut prev_nonempty_indent = 0usize;

    for (i, &(s, e)) in ranges.iter().enumerate() {
        let line = &text[s..e];
        let (mut x, shape, head, indent) = describe(line);
        *shapes.entry(shape).or_default() += 1;
        *heads.entry(head).or_default() += 1;
        x[13] = (weights[i] * 2.0) as u16;
        x[14] = length(n - 1 - i);
        x[15] = length(total_end.saturating_sub(e));
        x[16] = small(i * 1000 / n);
        // Cap start-of-log index at 512: separates early CI boot banners without memorizing log length.
        x[17] = length(i.min(EARLY_LINE_CAP));
        x[18] = length(seen.insert(shape, i).map_or(n, |prev| i - prev));
        let delta = (indent as isize - prev_nonempty_indent as isize).clamp(-32, 32);
        x[43] = (delta + 32) as u16;
        if s < e && !line.trim().is_empty() {
            prev_nonempty_indent = indent;
        }
        if weights[i] > 0.0 {
            x[41] = 0;
        }
        signals[i + 1] = signals[i] + u32::from(weights[i] > 0.0);
        keys.push((shape, head));
        rows.push(x);
    }

    let mut prev = None;
    let mut next = None;
    seen.clear();
    for i in 0..n {
        let j = n - 1 - i;
        let (shape, head) = keys[i];
        let x = &mut rows[i];
        x[19] = length(shapes[&shape]);
        x[20] = length(heads[&head]);
        x[21] =
            (i > 0 && keys[i - 1].0 == shape) as u16 + (i + 1 < n && keys[i + 1].0 == shape) as u16;
        x[22] =
            (i > 0 && keys[i - 1].1 == head) as u16 + (i + 1 < n && keys[i + 1].1 == head) as u16;
        let l = i.saturating_sub(5);
        let r = (i + 6).min(n);
        let mut s_win = 0usize;
        let mut h_win = 0usize;
        for &(ks, kh) in &keys[l..r] {
            if ks == shape {
                s_win += 1;
            }
            if kh == head {
                h_win += 1;
            }
        }
        x[23] = small(s_win);
        x[24] = small(h_win);
        x[25] = small((signals[r] - signals[l]) as usize);
        x[26] = small((signals[(i + 33).min(n)] - signals[i.saturating_sub(32)]) as usize);
        x[27] = length((signals[n] - signals[i + 1]) as usize);
        x[28] = length(signals[i] as usize);
        let mut max_before = 0.0f64;
        for &w in &weights[l..i] {
            if w > max_before {
                max_before = w;
            }
        }
        let mut max_after = 0.0f64;
        for &w in &weights[i + 1..r] {
            if w > max_after {
                max_after = w;
            }
        }
        x[29] = (2.0 * max_before) as u16;
        x[30] = (2.0 * max_after) as u16;
        x[31] = length(prev.map_or(n, |p: usize| i - p));
        x[32] = prev.map_or(0, |p: usize| (weights[p] * 2.0) as u16);
        x[33] = (i > 0 && ranges[i - 1].0 == ranges[i - 1].1) as u16;
        x[34] = (i + 1 < n && ranges[i + 1].0 == ranges[i + 1].1) as u16;
        let l16 = i.saturating_sub(15);
        let h_left = keys[l16..=i].iter().filter(|k| k.1 == head).count();
        let r16 = (i + 16).min(n);
        let h_right = keys[i..r16].iter().filter(|k| k.1 == head).count();
        x[35] = length((i + 1 - l16).saturating_sub(h_left));
        x[36] = length((r16 - i).saturating_sub(h_right));
        if weights[i] > 0.0 {
            prev = Some(i);
        }
        rows[j][37] = length(next.map_or(n, |p: usize| p - j));
        rows[j][38] = next.map_or(0, |p: usize| (weights[p] * 2.0) as u16);
        rows[j][39] = length(seen.insert(keys[j].0, j).map_or(n, |p| p - j));
        if weights[j] > 0.0 {
            next = Some(j);
        }
    }
    rows
}
