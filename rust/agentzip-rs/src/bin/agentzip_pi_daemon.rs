//! Standalone pure-Rust JSONL stdio daemon for Pi truncation archiving.
//!
//! Zero Python, zero PyO3, zero tokenizer dependency.
//! Reads LF-delimited JSON requests from stdin, writes LF-delimited JSON responses
//! to stdout, and logs diagnostics only to stderr. Exits cleanly on `shutdown` or EOF.

use agentzip_rs::byte_archive::{ByteSessionStore, IngestRequest, QueryRequest};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

fn parse_archive_dir() -> PathBuf {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--archive-dir" {
            if let Some(dir) = args.next() {
                return PathBuf::from(dir);
            }
        }
    }
    if let Ok(env_dir) = std::env::var("AGENTZIP_ARCHIVE_DIR") {
        if !env_dir.trim().is_empty() {
            return PathBuf::from(env_dir);
        }
    }
    std::env::temp_dir().join(format!("azpi-daemon-{}", std::process::id()))
}

fn handle_request(store: &mut ByteSessionStore, val: Value) -> (Value, bool) {
    let op = val.get("op").and_then(|v| v.as_str()).unwrap_or("");
    match op {
        "ping" => (
            json!({
                "ok": true,
                "version": env!("CARGO_PKG_VERSION"),
                "pid": std::process::id(),
                "mode": "byte_native"
            }),
            false,
        ),
        "ingest_and_select" => match serde_json::from_value::<IngestRequest>(val) {
            Ok(req) => match store.ingest_and_select(req) {
                Ok(resp) => (json!({ "ok": true, "result": resp }), false),
                Err(e) => (json!({ "ok": false, "error": e }), false),
            },
            Err(e) => (
                json!({ "ok": false, "error": format!("invalid ingest_and_select params: {e}") }),
                false,
            ),
        },
        "failure_groups" => {
            let id = val
                .get("artifact_id")
                .and_then(|v| v.as_u64())
                .and_then(|v| u32::try_from(v).ok());
            let number = |key: &str, default: usize| match val.get(key) {
                None => Some(default),
                Some(v) => v.as_u64().and_then(|n| usize::try_from(n).ok()),
            };
            match (id, number("offset", 0), number("budget_bytes", 2048)) {
                (Some(aid), Some(offset), Some(bytes)) => {
                    let page = match val.get("view") {
                        None => store.failure_groups(aid, offset, bytes),
                        Some(v) if v == "examples" => store.failure_groups(aid, offset, bytes),
                        Some(v) if v == "index" => store.failure_index(aid, offset, bytes),
                        Some(v) if v == "auto" => store.diagnostic_page(
                            aid,
                            offset,
                            bytes,
                            agentzip_rs::byte_archive::FailureView::Auto,
                        ),
                        Some(v) if v == "counts" => store.diagnostic_page(
                            aid,
                            offset,
                            bytes,
                            agentzip_rs::byte_archive::FailureView::Counts,
                        ),
                        _ => Err("Unknown failure group view".to_string()),
                    };
                    match page {
                        Ok(r) => (json!({"ok":true,"result":r}), false),
                        Err(e) => (json!({"ok":false,"error":e}), false),
                    }
                }
                _ => (
                    json!({"ok":false,"error":"Expected an explicit artifact_id and nonnegative integer offset and budget"}),
                    false,
                ),
            }
        }
        "query" => match serde_json::from_value::<QueryRequest>(val) {
            Ok(req) => match store.query(req) {
                Ok(resp) => (json!({ "ok": true, "result": resp }), false),
                Err(e) => (json!({ "ok": false, "error": e }), false),
            },
            Err(e) => (
                json!({ "ok": false, "error": format!("invalid query params: {e}") }),
                false,
            ),
        },
        "get_chunks" => {
            let aid = val
                .get("artifact_id")
                .and_then(|v| v.as_u64())
                .map(|v| v as u32);
            let max_bytes = val
                .get("max_bytes")
                .and_then(|v| v.as_u64())
                .unwrap_or(204_800) as usize;
            match aid {
                Some(id) => match store.get_chunks(id, max_bytes) {
                    Ok(chunks) => (json!({ "ok": true, "result": { "chunks": chunks } }), false),
                    Err(e) => (json!({ "ok": false, "error": e }), false),
                },
                None => (
                    json!({ "ok": false, "error": "get_chunks requires artifact_id" }),
                    false,
                ),
            }
        }
        "stats" => (json!({ "ok": true, "result": store.stats() }), false),
        "shutdown" => (
            json!({ "ok": true, "result": store.stats(), "shutdown": true }),
            true,
        ),
        other => (
            json!({ "ok": false, "error": format!("unknown op: '{other}'") }),
            false,
        ),
    }
}

fn main() {
    let archive_dir = parse_archive_dir();
    let mut store = match ByteSessionStore::new(&archive_dir) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("agentzip_pi_daemon init error: {e}");
            std::process::exit(1);
        }
    };

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut writer = io::BufWriter::new(stdout.lock());
    let mut line_buf = Vec::with_capacity(8192);

    loop {
        line_buf.clear();
        let n = match reader.read_until(b'\n', &mut line_buf) {
            Ok(0) => break, // Clean EOF exit
            Ok(n) => n,
            Err(e) => {
                eprintln!("agentzip_pi_daemon stdin read error: {e}");
                break;
            }
        };
        if n == 0 {
            break;
        }
        // Strip trailing LF and optional CR.
        if line_buf.ends_with(b"\n") {
            line_buf.pop();
        }
        if line_buf.ends_with(b"\r") {
            line_buf.pop();
        }
        if line_buf.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }

        let (resp, should_exit) = match serde_json::from_slice::<Value>(&line_buf) {
            Ok(val) => {
                let req_id = val.get("id").cloned();
                let (mut body, exit_flag) = handle_request(&mut store, val);
                if let Some(id) = req_id {
                    if let Some(obj) = body.as_object_mut() {
                        obj.insert("id".to_string(), id);
                    }
                }
                (body, exit_flag)
            }
            Err(e) => (
                json!({ "ok": false, "error": format!("malformed json: {e}") }),
                false,
            ),
        };

        if let Err(e) = serde_json::to_writer(&mut writer, &resp)
            .and_then(|_| writer.write_all(b"\n").map_err(serde_json::Error::io))
            .and_then(|_| writer.flush().map_err(serde_json::Error::io))
        {
            eprintln!("agentzip_pi_daemon stdout write error: {e}");
            break;
        }
        if should_exit {
            break;
        }
    }
}
