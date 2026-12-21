use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn daemon_bin() -> &'static str {
    env!("CARGO_BIN_EXE_agentzip_pi_daemon")
}

fn send_req(
    stdin: &mut impl Write,
    reader: &mut BufReader<impl std::io::Read>,
    payload: &Value,
) -> Value {
    let line = serde_json::to_string(payload).unwrap();
    stdin.write_all(line.as_bytes()).unwrap();
    stdin.write_all(b"\n").unwrap();
    stdin.flush().unwrap();
    let mut resp_line = String::new();
    let n = reader.read_line(&mut resp_line).unwrap();
    assert!(n > 0, "daemon closed stdout unexpectedly");
    serde_json::from_str(&resp_line).expect("valid json response")
}

#[test]
fn daemon_end_to_end_ingest_query_budget_and_clean_shutdown() {
    let dir = std::env::temp_dir().join(format!("azpi_daemon_it_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let mut child = Command::new(daemon_bin())
        .arg("--archive-dir")
        .arg(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn daemon");

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    // 1. Ping
    let ping = send_req(&mut stdin, &mut reader, &json!({"id": 1, "op": "ping"}));
    assert_eq!(ping["ok"], true);
    assert_eq!(ping["id"], 1);
    assert_eq!(ping["mode"], "byte_native");

    // 2. Malformed JSON does not crash daemon
    stdin.write_all(b"{not valid json\n").unwrap();
    stdin.flush().unwrap();
    let mut bad_line = String::new();
    reader.read_line(&mut bad_line).unwrap();
    let bad_resp: Value = serde_json::from_str(&bad_line).unwrap();
    assert_eq!(bad_resp["ok"], false);

    // 3. Ingest a large bash output with ANSI + \r progress bar + secret + mid-stream traceback
    let mut bash_log = String::new();
    bash_log.push_str("\x1b[33mInstalling...\x1b[0m\n");
    bash_log.push_str("Progress 10%\rProgress 50%\rProgress 100%\n");
    bash_log.push_str("Exported key: sk-proj-1234567890abcdefghijklmnop\n");
    for i in 0..800 {
        bash_log.push_str(&format!("test_ok_{i:04} PASSED in 0.01s\n"));
    }
    bash_log.push_str(
        "Traceback (most recent call last):\n  File \"billing.py\", line 412, in settle\nAssertionError: invoice_checksum_7741 != expected\n",
    );
    for i in 0..1200 {
        bash_log.push_str(&format!("cascade_noise_line_{i:04} waiting for worker pool...\n"));
    }

    let ingest = send_req(
        &mut stdin,
        &mut reader,
        &json!({
            "id": 2,
            "op": "ingest_and_select",
            "tool": "bash",
            "source": "pytest tests/test_billing.py",
            "raw_text": bash_log,
            "query": "fix billing test failure",
            "mode": "bm25",
            "budget_bytes": 4096
        }),
    );
    assert_eq!(ingest["ok"], true);
    let r = &ingest["result"];
    let preview = r["preview_text"].as_str().unwrap();
    assert!(preview.len() <= 4096, "budget violated: {}", preview.len());
    assert!(
        preview.contains("invoice_checksum_7741"),
        "BM25 + error prior should surface midstream traceback on 1st call: {preview}"
    );
    assert!(!preview.contains("sk-proj-1234567890"), "secret leaked!");
    assert!(!preview.contains("\x1b["), "ANSI leaked!");
    assert_eq!(r["redactions"].as_u64().unwrap(), 1);
    assert!(r["compressed_bytes"].as_u64().unwrap() < r["raw_bytes"].as_u64().unwrap() / 2);

    // 4. Query literal + regex + slice
    let art_id = r["artifact_id"].as_u64().unwrap();
    let q_lit = send_req(
        &mut stdin,
        &mut reader,
        &json!({
            "id": 3,
            "op": "query",
            "mode": "literal",
            "artifact_id": art_id,
            "query": "invoice_checksum_7741",
            "window_bytes": 200,
            "budget_bytes": 1024
        }),
    );
    assert_eq!(q_lit["ok"], true);
    assert!(q_lit["result"]["output_bytes"].as_u64().unwrap() <= 1024);
    assert!(q_lit["result"]["formatted_text"]
        .as_str()
        .unwrap()
        .contains("invoice_checksum_7741"));

    let q_reg = send_req(
        &mut stdin,
        &mut reader,
        &json!({
            "id": 4,
            "op": "query",
            "mode": "regex",
            "artifact_id": art_id,
            "query": r"invoice_checksum_\d+",
            "window_bytes": 200,
            "budget_bytes": 1024
        }),
    );
    assert_eq!(q_reg["ok"], true);
    assert!(q_reg["result"]["formatted_text"]
        .as_str()
        .unwrap()
        .contains("invoice_checksum_7741"));

    let q_slice = send_req(
        &mut stdin,
        &mut reader,
        &json!({
            "id": 5,
            "op": "query",
            "mode": "slice",
            "artifact_id": art_id,
            "line_start": 1,
            "line_end": 5,
            "budget_bytes": 1024
        }),
    );
    assert_eq!(q_slice["ok"], true);
    let slice_txt = q_slice["result"]["formatted_text"].as_str().unwrap();
    assert!(slice_txt.contains("Progress 100%"));
    assert!(!slice_txt.contains("Progress 10%"));
    assert!(slice_txt.contains("[REDACTED:OPENAI_KEY]"));

    // 5. Stats
    let st = send_req(&mut stdin, &mut reader, &json!({"id": 6, "op": "stats"}));
    assert_eq!(st["ok"], true);
    assert_eq!(st["result"]["num_artifacts"], 1);
    assert!(st["result"]["compression_ratio"].as_f64().unwrap() > 2.0);

    // 6. Clean shutdown within 500 ms
    let t0 = Instant::now();
    let sd = send_req(&mut stdin, &mut reader, &json!({"id": 7, "op": "shutdown"}));
    assert_eq!(sd["ok"], true);
    assert_eq!(sd["shutdown"], true);
    drop(stdin);
    let status = child.wait().expect("wait");
    assert!(status.success());
    assert!(t0.elapsed() < Duration::from_millis(500));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn daemon_exits_cleanly_on_stdin_eof() {
    let dir = std::env::temp_dir().join(format!("azpi_daemon_eof_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let mut child = Command::new(daemon_bin())
        .arg("--archive-dir")
        .arg(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn daemon");

    let t0 = Instant::now();
    drop(child.stdin.take());
    let status = child.wait().expect("wait");
    assert!(status.success());
    assert!(t0.elapsed() < Duration::from_millis(500));

    let _ = std::fs::remove_dir_all(&dir);
}
