//! Tool-aware write-side sanitization for byte-native AgentZip archives.
//!
//! Policy:
//! - `bash`: strip ANSI escape codes, collapse bare `\r` progress-bar overwrites
//!   (while strictly preserving Windows `\r\n` newlines), and redact high-confidence credentials.
//! - `read` / `grep` source files: preserve exact bytes on normal files so `rg` offsets
//!   and Pi `edit.oldText` exact-matching never break; redact credentials on sensitive paths
//!   (`.env*`, `*.pem`, `*.key`, `*secret*`, `*credential*`, `auth.json`).

use regex::{Captures, Regex};
use std::path::Path;
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizeResult {
    pub text: String,
    pub redactions: u32,
}

/// Returns true if a file path (or any parent directory segment) looks like a
/// secret/credential location that must never be persisted or read unredacted.
pub fn is_sensitive_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/").to_ascii_lowercase();
    for seg in normalized.split('/') {
        if matches!(
            seg,
            "secrets"
                | ".secrets"
                | "credentials"
                | ".credentials"
                | ".ssh"
                | ".aws"
                | ".gnupg"
        ) {
            return true;
        }
    }
    let file_name = Path::new(&normalized)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&normalized);

    if file_name == ".env"
        || file_name.starts_with(".env.")
        || file_name.ends_with(".pem")
        || file_name.ends_with(".key")
        || file_name.ends_with(".p12")
        || file_name.ends_with(".pfx")
        || file_name == "id_rsa"
        || file_name == "id_ed25519"
        || file_name == "auth.json"
        || file_name == "credentials.json"
    {
        return true;
    }

    file_name.contains("secret") || file_name.contains("credential")
}

fn ansi_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // Matches real ESC CSI (\x1b[...), OSC (\x1b]...BEL/ST), 2-byte ESC sequences,
        // AND literal caret-escaped CSI SGR/erase/cursor sequences (^[[31m, ^[[0K) emitted by CI logs
        // without stripping literal regex character classes such as `^[[a-z]`.
        Regex::new(
            r"(?:\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])|\^\[\[[0-9;?]*[mKHJfsulhABCD])",
        )
        .expect("valid ansi regex")
    })
}

/// Strip ANSI escape sequences and collapse bare `\r` progress-bar overwrites
/// while preserving `\r\n` line endings and `\t` / `\n`.
pub fn strip_ansi_and_collapse_cr(input: &str) -> String {
    let no_ansi = ansi_regex().replace_all(input, "");
    let mut out = String::with_capacity(no_ansi.len());

    // Walk line-by-line preserving exact `\r\n` vs `\n` terminators.
    let bytes = no_ansi.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let line_start = i;
        while i < bytes.len() && bytes[i] != b'\n' {
            i += 1;
        }
        let has_lf = i < bytes.len() && bytes[i] == b'\n';
        let has_crlf = has_lf && i > line_start && bytes[i - 1] == b'\r';
        let body_end = if has_crlf { i - 1 } else { i };
        let body = &no_ansi[line_start..body_end];

        if body.contains('\r') {
            // Bare CR inside a line: emulate terminal progress overwrite by selecting
            // the last non-empty frame (or empty if all frames are empty).
            let mut chosen = "";
            for seg in body.split('\r') {
                if !seg.trim().is_empty() {
                    chosen = seg;
                }
            }
            push_filtered_controls(&mut out, chosen);
        } else {
            push_filtered_controls(&mut out, body);
        }

        if has_crlf {
            out.push_str("\r\n");
            i += 1;
        } else if has_lf {
            out.push('\n');
            i += 1;
        }
    }
    out
}

#[inline]
fn push_filtered_controls(out: &mut String, s: &str) {
    for ch in s.chars() {
        if ch == '\t' || !ch.is_control() {
            out.push(ch);
        }
    }
}

struct RedactRule {
    kind: &'static str,
    re: Regex,
    keep_groups: bool,
}

fn redact_rules() -> &'static [RedactRule] {
    static RULES: OnceLock<Vec<RedactRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            RedactRule {
                kind: "PEM_KEY",
                re: Regex::new(
                    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                )
                .unwrap(),
                keep_groups: false,
            },
            RedactRule {
                kind: "OPENAI_KEY",
                re: Regex::new(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_\-]{20,}\b").unwrap(),
                keep_groups: false,
            },
            RedactRule {
                kind: "GITHUB_TOKEN",
                re: Regex::new(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b")
                    .unwrap(),
                keep_groups: false,
            },
            RedactRule {
                kind: "AWS_KEY",
                re: Regex::new(r"\bAKIA[0-9A-Z]{16}\b").unwrap(),
                keep_groups: false,
            },
            RedactRule {
                kind: "GOOGLE_API_KEY",
                re: Regex::new(r"\bAIza[0-9A-Za-z_\-]{30,}\b").unwrap(),
                keep_groups: false,
            },
            RedactRule {
                kind: "BEARER",
                re: Regex::new(r"(?i)\b(Bearer\s+)([A-Za-z0-9._\-+/=]{16,})()").unwrap(),
                keep_groups: true,
            },
            RedactRule {
                kind: "SECRET",
                re: Regex::new(
                    r#"(?i)((?:^|[^A-Za-z0-9])[A-Za-z0-9_-]*(?:api[_-]?key|access[_-]?token|secret[_-]?key|auth[_-]?token|client[_-]?secret|password)\s*[:=]\s*["']?)([A-Za-z0-9._\-+/=]{12,})(["']?)"#,
                )
                .unwrap(),
                keep_groups: true,
            },
        ]
    })
}

/// Redact high-confidence secrets in-place, returning the redacted text and replacement count.
pub fn redact_secrets(input: &str) -> SanitizeResult {
    let mut current = input.to_string();
    let mut redactions = 0u32;

    for rule in redact_rules() {
        let mut count = 0u32;
        let replaced = if rule.keep_groups {
            rule.re.replace_all(&current, |caps: &Captures| {
                let val = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                if val.starts_with("[REDACTED:") {
                    return caps.get(0).map(|m| m.as_str()).unwrap_or("").to_string();
                }
                count += 1;
                let prefix = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                let suffix = caps.get(3).map(|m| m.as_str()).unwrap_or("");
                format!("{prefix}[REDACTED:{}]{suffix}", rule.kind)
            })
        } else {
            rule.re.replace_all(&current, |_caps: &Captures| {
                count += 1;
                format!("[REDACTED:{}]", rule.kind)
            })
        };
        if count > 0 {
            redactions += count;
            current = replaced.into_owned();
        }
    }

    SanitizeResult {
        text: current,
        redactions,
    }
}

/// Full sanitization for `bash` command stdout/stderr.
pub fn sanitize_bash_output(input: &str) -> SanitizeResult {
    let cleaned = strip_ansi_and_collapse_cr(input);
    redact_secrets(&cleaned)
}

/// Byte-exact preservation for normal `read`/`grep` source files; credential redaction
/// only for sensitive paths.
pub fn sanitize_source_text(path: &str, input: &str) -> SanitizeResult {
    if is_sensitive_path(path) {
        redact_secrets(input)
    } else {
        SanitizeResult {
            text: input.to_string(),
            redactions: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bash_strips_ansi_and_collapses_bare_cr_while_preserving_crlf() {
        let raw = "\x1b[32mBuilding...\x1b[0m\r\nProgress 10%\rProgress 50%\rDone!\r\nSecond line\n";
        let res = sanitize_bash_output(raw);
        assert_eq!(res.redactions, 0);
        assert_eq!(res.text, "Building...\r\nDone!\r\nSecond line\n");
    }

    #[test]
    fn bash_strips_caret_escaped_ansi_from_ci_logs() {
        let raw = "2026-05-08T03:31:35Z ##[group]^[[31mFAIL^[[0m ^[[38;5;9m^[[1m[It] should work^[[0m pattern=^[[a-z]+\n";
        let res = sanitize_bash_output(raw);
        assert_eq!(res.redactions, 0);
        assert_eq!(
            res.text,
            "2026-05-08T03:31:35Z ##[group]FAIL [It] should work pattern=^[[a-z]+\n"
        );
    }

    #[test]
    fn bash_keeps_last_nonempty_frame_before_trailing_cr() {
        let raw = "Downloading 10%\rDownloading 100%\r\nAll complete\n";
        let res = sanitize_bash_output(raw);
        assert_eq!(res.text, "Downloading 100%\r\nAll complete\n");

        let bare_trailing = "Downloading 10%\rDownloading 100%\r";
        assert_eq!(sanitize_bash_output(bare_trailing).text, "Downloading 100%");
    }

    #[test]
    fn bash_redacts_common_credentials() {
        let raw = concat!(
            "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc\n",
            "OPENAI=sk-proj-1234567890abcdefghij123456\n",
            "GH=ghp_abcdefghijklmnopqrstuvwxyz123456\n",
            "AWS=AKIAIOSFODNN7EXAMPLE\n",
            "api_key=\"supersecretvalue12345\"\n",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAn\n-----END RSA PRIVATE KEY-----\n",
        );
        let res = sanitize_bash_output(raw);
        assert!(res.redactions >= 6, "expected >=6 redactions, got {}", res.redactions);
        assert!(!res.text.contains("sk-proj-"));
        assert!(!res.text.contains("ghp_"));
        assert!(!res.text.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!res.text.contains("supersecretvalue12345"));
        assert!(!res.text.contains("MIIEpAIBAAKCAQEAn"));
        assert!(res.text.contains("[REDACTED:BEARER]"));
        assert!(res.text.contains("[REDACTED:PEM_KEY]"));
    }

    #[test]
    fn normal_source_file_preserves_ansi_and_cr_byte_identically() {
        let code = "const RED = \"\\x1b[31m\" + \"\x1b[31merr\x1b[0m\";\r\nconst cr = \"a\rb\";\n";
        let res = sanitize_source_text("src/logger.ts", code);
        assert_eq!(res.redactions, 0);
        assert_eq!(res.text, code);
    }

    #[test]
    fn sensitive_path_redacts_secrets_without_stripping_crlf() {
        assert!(is_sensitive_path(".env"));
        assert!(is_sensitive_path("config/.env.production"));
        assert!(is_sensitive_path("C:\\keys\\server.pem"));
        assert!(is_sensitive_path("/home/user/.pi/agent/auth.json"));
        assert!(!is_sensitive_path("src/auth_handler.ts"));

        let env_content = concat!(
            "API_KEY=mySuperSecretToken987654\r\n",
            "OPENAI_API_KEY=custom_key_value_99887766\r\n",
            "GEMINI_API_KEY=gemini_secret_token_112233\r\n",
            "DB_PASSWORD=\"prod_db_password_554433\"\r\n",
            "HOST=localhost\r\n",
        );
        let res = sanitize_source_text("config/.env.local", env_content);
        assert_eq!(res.redactions, 4);
        assert!(!res.text.contains("mySuperSecretToken987654"));
        assert!(!res.text.contains("custom_key_value_99887766"));
        assert!(!res.text.contains("gemini_secret_token_112233"));
        assert!(!res.text.contains("prod_db_password_554433"));
        assert!(res.text.contains("OPENAI_API_KEY=[REDACTED:SECRET]\r\n"));
        assert!(res.text.contains("DB_PASSWORD=\"[REDACTED:SECRET]\"\r\n"));
        assert!(res.text.contains("HOST=localhost\r\n"));
    }
}
