use agentzip_rs::byte_archive::{ByteSessionStore, QueryResponse};
use serde_json::json;

fn probe(text: &str, name: &str, window: usize) -> QueryResponse {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp = std::env::temp_dir().join(format!(
        "az-test-record-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir(&tmp).unwrap();
    let mut store = ByteSessionStore::new(&tmp).unwrap();
    let log = "ordinary output\n".repeat(5000) + text;
    let ing = store
        .ingest_and_select(
            serde_json::from_value(
                json!({"mode":"evidence_linked","tool":"bash","source":"suite",
            "raw_text":log, "budget_bytes":4096}),
            )
            .unwrap(),
        )
        .unwrap();
    let mut get = |mode: &str, aid: Option<u32>| {
        store.query(serde_json::from_value(json!({
            "mode":mode,"artifact_id":aid,"query":name,"window_bytes":window,"budget_bytes":960
        })).unwrap()).unwrap()
    };
    let id = Some(ing.artifact_id);
    let r = get("test_record", id);
    assert_eq!(r.formatted_text, get("test_evidence", id).formatted_text);
    assert!(get("test_evidence", id).test.is_none());
    assert!(get("test_record", None).test.is_none());
    assert!(get("test_record", Some(80)).test.is_none());
    assert!(r.output_bytes <= 960);
    for s in &r.matches {
        assert_eq!(s.text, log[s.byte_start..s.byte_end]);
    }
    drop(store);
    std::fs::remove_dir_all(tmp).unwrap();
    r
}

#[test]
fn random_parameter_text_uses_source_offsets_without_hiding_ambiguous_or_split_rows() {
    let tmp = std::env::temp_dir().join(format!("az-reference-{}", std::process::id()));
    std::fs::create_dir(&tmp).unwrap();
    let mut store = ByteSessionStore::new(&tmp).unwrap();
    let mut log = String::new();
    let mut picked = Vec::new();
    let mut state = 107u64;
    for i in 0..8400 {
        let mut token = String::new();
        for j in 0..132 {
            if j % 11 == 0 {
                token.push('-');
            }
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            token.push((b'a' + ((state >> 32) % 26) as u8) as char);
        }
        let id = format!("t.py::test_data[字𠮷{token}]");
        if i % 2000 == 0 || i == 8399 {
            picked.push((i + 1, id.clone()));
        }
        log.push_str(&format!("PASSED {id}\n"));
    }
    log.push_str("test_wide (suite.Class.test_wide)\na long description ... ok\n");
    log.push_str("____ test_isolate ____\nE   IndexError: off by one\n===== end =====\nFAILED suite.py::test_isolate\n");
    log.push_str("FAILED x.py::A::test_shared - ValueError: A\nPASSED x.py::B::test_shared\n");
    log.push_str(
        "FAILED t.py::test_twice - ValueError: A\nFAILED t.py::test_twice - ValueError: B\n",
    );
    let response=store.ingest_and_select(serde_json::from_value(json!({
        "mode":"evidence_linked","tool":"bash","source":"suite","raw_text":log,"budget_bytes":4096
    })).unwrap()).unwrap();
    let aid = response.artifact_id;
    let mut get = |name: &str| {
        store.query(serde_json::from_value(json!({
        "mode":"test_record","artifact_id":aid,"query":name,"window_bytes":384,"budget_bytes":960
    })).unwrap()).unwrap()
    };
    for (line, name) in picked {
        let page = get(&name);
        let stats = page.test_directory.unwrap();
        assert!(stats.stored_bytes <= 512 * 1024 && stats.pages_decoded <= 4);
        assert!((1..=48).contains(&stats.name_reads.unwrap()));
        assert!((1..=32).contains(&stats.name_blocks.unwrap()));
        let test = page.test.unwrap();
        assert_eq!((test.name, test.verdict), (name, line));
        for s in page.matches {
            assert_eq!(s.text, log[s.byte_start..s.byte_end]);
        }
    }
    let description = get("test_wide").test.unwrap();
    assert_eq!((description.identity, description.verdict), (8401, 8402));
    assert_eq!(get("test_isolate").test.unwrap().diagnostic, Some(8404));
    assert!(get("test_twice").test.is_none());
    assert!(get("test_data").test.is_none());
    assert!(get("test_shared").test.is_none());
    assert_eq!(get("A::test_shared").test.unwrap().status, "failed");
    assert_eq!(get("B::test_shared").test.unwrap().status, "passed");
    let page = store.failure_index(aid, 0, 1024).unwrap();
    assert_eq!((page.classified, page.unresolved), (2, 1));
    assert!(page.formatted_text.contains("off by one"));
    drop(store);
    std::fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn go_diff_prefix_is_not_a_new_shell_command() {
    for (prefix, expected) in [
        (" + patched field", true),
        ("+ invoke other_command", false),
    ] {
        let s=format!("=== RUN   TestPort\n{prefix}\n    proxy_test.go:8: failed to process input\n--- FAIL: TestPort (0.0s)\n");
        assert_eq!(probe(&s, "TestPort", 384).test.is_some(), expected);
    }
}

#[test]
fn rust_boolean_panics_require_a_matching_worker_and_the_message() {
    let log = "test accounts::it_works ... FAILED\nfailures:\n---- accounts::it_works stdout ----\nthread 'accounts::it_works' (177) panicked at app.rs:2:2:\nassertion failed: ready\n";
    assert!(probe(log, "accounts::it_works", 384).test.is_some());
    let wrong = log.replace("'accounts::it_works'", "'accounts::another_worker'");
    assert!(probe(&wrong, "accounts::it_works", 384).test.is_none());
}

#[test]
fn go_verbose_and_compact_boundaries_cover_both_output_orders() {
    let log="=== RUN   TestAmount\n    invoice_test.go:41:\n        Error Trace: invoice_test.go:41\n        Error: Not equal:\n           expected: 7000\n           actual  : 42\n        Test: TestAmount\n--- FAIL: TestAmount (0.00s)\n=== RUN   TestNext\n   next_test.go:5: unrelated details\n--- PASS: TestNext (0.10s)\n";
    let r = probe(log, "TestAmount", 384);
    assert_eq!(r.test.unwrap().diagnostic, Some(5004));
    assert!(
        r.formatted_text.contains("actual  : 42") && r.formatted_text.contains("expected: 7000")
    );
    assert!(!r.formatted_text.contains("unrelated"));
    for bad in [
        log.replace("actual  : 42", "..."),
        log.replace("Test: TestAmount", "Test: TestOther"),
    ] {
        assert!(probe(&bad, "TestAmount", 384).test.is_none());
    }
    let simple="=== RUN   TestPort\n    proxy_test.go:20: warning: retry\n    proxy_test.go:21: want 8, got 9\n--- FAIL: TestPort (0.00s)\n";
    assert_eq!(
        probe(simple, "TestPort", 384).test.unwrap().diagnostic,
        Some(5003)
    );
    let panic =
        "=== RUN   TestPort\n--- FAIL: TestPort (0.00s)\npanic: index out of range [recovered]\n";
    assert_eq!(
        probe(panic, "TestPort", 384).test.unwrap().diagnostic,
        Some(5003)
    );
    let fail = "--- FAIL: TestPort (0.00s)\n    proxy_test.go:21: want 8, got 9\nFAIL\n";
    assert_eq!(
        probe(fail, "TestPort", 384).test.unwrap().diagnostic,
        Some(5002)
    );
}

#[test]
fn go_subtest_ownership_and_repeated_conflicts_do_not_leak() {
    let text="=== RUN   TestPort\n=== RUN   TestPort/alpha\n=== PAUSE TestPort/alpha\n=== RUN   TestPort/beta\n    proxy_test.go:9: expected beta\n=== CONT  TestPort/alpha\n    proxy_test.go:5: expected alpha\n--- FAIL: TestPort (0.00s)\n    --- FAIL: TestPort/beta (0.00s)\n    --- FAIL: TestPort/alpha (0.00s)\n";
    assert!(probe(text, "TestPort", 384).test.is_none());
    let beta = probe(text, "TestPort/beta", 384);
    assert!(
        beta.test.is_some()
            && beta.formatted_text.contains("expected beta")
            && !beta.formatted_text.contains("alpha")
    );
    let alpha = probe(text, "TestPort/alpha", 384);
    assert_eq!(alpha.test.unwrap().diagnostic, Some(5007));
    assert!(!alpha.formatted_text.contains("beta"));
    let conflict = text.to_owned() + "--- PASS: TestPort/alpha (0.00s)\n";
    assert!(probe(&conflict, "TestPort/alpha", 384).test.is_none());
    for bad in [
        "=== RUN   TestA\n=== PAUSE TestA\nx_test.go:5: bad\n--- FAIL: TestA (0.00s)\n",
        "=== RUN   TestA\nx_test.go:5: warning: noise\n--- FAIL: TestA (0.00s)\n",
        "=== RUN   TestA\nx_test.go:5:\n--- FAIL: TestA (0.00s)\n",
        "--- FAIL: TestA (0.0s)\n=== RUN   TestB\nx_test.go:3: want 7\n--- PASS: TestB (0.0s)\n",
    ] {
        assert!(probe(bad, "TestA", 384).test.is_none());
    }
}

#[test]
fn diagnostic_groups_count_exact_unique_failures_without_fabricating_causes() {
    let tmp = std::env::temp_dir().join(format!("az-cause-groups-{}", std::process::id()));
    std::fs::create_dir(&tmp).unwrap();
    let mut store = ByteSessionStore::new(&tmp).unwrap();
    let mut log = "neutral\n".repeat(8000);
    for i in 0..4200 {
        log.push_str(&format!("PASSED ok.py::test_green_{i}\n"));
    }
    for i in 0..16 {
        log.push_str(&format!(
            "FAILED a.py::test_bad_{i} - ValueError: 蓝莓{}\n",
            if i < 11 { 2 } else { 3 }
        ));
    }
    // Rerun and missing details are unresolved, not proof of a current failure.
    log.push_str("FAILED a.py::test_retry - ValueError: 蓝莓2\nPASSED a.py::test_retry\nFAILED a.py::test_unknown\n");
    log.push_str(&format!(
        "FAILED a.py::test_wide - TypeError: {}\n",
        "长".repeat(1900)
    ));
    let response=store.ingest_and_select(serde_json::from_value(json!({
        "mode":"evidence_linked","tool":"bash","source":"suite","raw_text":log,"budget_bytes":4096
    })).unwrap()).unwrap();
    let id = response.artifact_id;
    assert!(store.failure_groups(id, 0, 511).is_err());
    assert!(store.failure_groups(id, 0, 16385).is_err());
    assert!(store.failure_groups(id, usize::MAX, 1024).is_err());
    assert!(store.failure_groups(0, 0, 1024).is_err());
    assert!(store.failure_index(id, 1, 511).is_err());
    assert!(store.failure_index(id, 4, 2048).is_err());
    let nav = store.failure_index(id, 0, 512).unwrap();
    use agentzip_rs::byte_archive::FailureView;
    let auto = store
        .diagnostic_page(id, 0, 512, FailureView::Auto)
        .unwrap();
    assert_eq!(auto.formatted_text, nav.formatted_text);
    let full = store
        .diagnostic_page(id, 0, 8192, FailureView::Auto)
        .unwrap();
    assert_eq!(
        full.formatted_text,
        store.failure_groups(id, 0, 8192).unwrap().formatted_text
    );
    let more = store
        .diagnostic_page(id, 1, 8192, FailureView::Auto)
        .unwrap();
    assert_eq!(more.view, Some("index"));
    assert_eq!(nav.view, Some("index"));
    assert_eq!((nav.distinct, nav.classified, nav.unresolved), (3, 17, 2));
    assert_eq!(
        nav.examples.iter().map(|g| g.count).collect::<Vec<_>>(),
        vec![11, 5, 1]
    );
    assert!(nav.output_bytes <= 512 && nav.formatted_text.contains("Index only"));
    for (i, item) in nav.examples.iter().enumerate() {
        assert!(!item.shown);
        let s = item.excerpt.as_ref().unwrap();
        let actual = &log[s.byte_start..s.byte_end];
        assert!(nav.formatted_text.contains(actual));
        assert_eq!(log[..s.byte_start].lines().count(), s.line as usize);
        assert!(actual.len() <= 96);
        let full = store.failure_groups(id, i, 8192).unwrap();
        let first = full.examples.first().unwrap();
        assert_eq!(
            (item.verdict_line, item.reason_line),
            (first.verdict_line, first.reason_line)
        );
        assert!(first.shown && first.excerpt.is_none());
    }
    for b in [512, 900, 2048, 8192] {
        let mut offset = 0;
        let mut counts = vec![];
        let mut missing = 0;
        loop {
            let r = store.failure_groups(id, offset, b).unwrap();
            assert_eq!(r.formatted_text.len(), r.output_bytes);
            assert!(r.output_bytes <= b);
            assert_eq!((r.distinct, r.classified, r.unresolved), (3, 17, 2));
            assert!(!r.formatted_text.contains('\u{fffd}'));
            assert!(!r.formatted_text.contains("test_retry"));
            for v in r.examples {
                counts.push(v.count);
                if !v.shown {
                    missing += 1;
                }
            }
            match r.next_offset {
                Some(n) => {
                    assert!(n > offset);
                    offset = n;
                }
                None => break,
            }
        }
        assert_eq!(counts, vec![11, 5, 1]);
        assert_eq!(missing, usize::from(b < 8192));
    }
    drop(store);
    std::fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn narrow_headings_isolate_long_tests_but_not_interframe_rules() {
    for margin in ["_", "__", "___"] {
        let log=format!(
            "___ test_first ___\nE   LookupError: early\n{}\n_ _ _ _ _ _\nE   AssertionError: final\n\
             {margin} test_second[a very very long parameter] {margin}\nE   RuntimeError: adjacent\n\
             ======= summary =======\nFAILED a.py::test_first\nFAILED a.py::test_second[a very very long parameter]\n",
            "  called from a.py:15\n".repeat(640)
        );
        let view = probe(&log, "test_first", 384);
        assert!(view.test.is_some());
        assert!(view.formatted_text.contains("AssertionError: final"));
        assert!(!view.formatted_text.contains("adjacent"));
        let next = probe(&log, "test_second[a very very long parameter]", 384);
        assert!(next.test.is_some() && next.formatted_text.contains("RuntimeError: adjacent"));
    }
}

#[test]
fn pytest_secondary_failure_rendering_a_recursive_stack_is_not_the_test_exception() {
    let text="___ test_tree ___\nE   RecursionError: maximum recursion depth exceeded\n!!! Recursion error detected, but an error occurred locating the origin of recursion.\n  ValueError: failed while formatting\n=== summary ===\nFAILED test_nodes.py::test_tree\n";
    let answer = probe(text, "test_tree", 384);
    assert_eq!(answer.test.unwrap().diagnostic, Some(5002));
}

#[test]
fn match_verbosity_without_conflating_test_source_with_output() {
    // The unmarked assertion is a successful earlier statement in the test.
    let text = "test_pkg.py::test_abc[x - y] FAILED     [ 50%]\ntest_pkg.py::test_ok PASSED [100%]\n\
                ____ test_abc[x - y] ____\n    assert 1 == 1\n>   assert value == 2\nE       assert 4 == 2\n\
                ==== short test summary ====\nFAILED test_pkg.py::test_abc[x - y] - assert 4 == 2\n";
    let checked = probe(text, "test_abc[x - y]", 384);
    assert!(checked.formatted_text.contains("E       assert 4 == 2"));
    assert!(!checked.formatted_text.contains("assert 1 == 1"));
    assert_eq!(checked.test.unwrap().diagnostic, Some(5006));
    assert_eq!(probe(text, "test_ok", 384).test.unwrap().status, "passed");
    let mixed="test_pkg.py::Green::test_mix PASSED [ 50%]\nFAILED test_pkg.py::Red::test_mix - ValueError: wrong\n";
    assert!(probe(mixed, "test_mix", 384).test.is_none());
    assert_eq!(
        probe(mixed, "Red::test_mix", 384).test.unwrap().status,
        "failed"
    );
}

#[test]
fn fragments_after_a_real_exception_do_not_replace_it() {
    let text="________ test_parse ________\nE       package.DefinitionError: missing declaration\nE                 Error in source\nE                 UserWarning('ignored')\n===== finished =====\nFAILED f.py::test_parse\n";
    assert_eq!(
        probe(text, "test_parse", 384).test.unwrap().diagnostic,
        Some(5002)
    );
    let source_only =
        "____ test_frag ____\n    assert 4 == 4\n==== finished ====\nFAILED f.py::test_frag\n";
    assert!(probe(source_only, "test_frag", 384).test.is_none());
    let ambiguous = "FAILED x.py::test_one - KeyError: x\nFAILED x.py::test_one - IndexError: y\n";
    assert!(probe(ambiguous, "test_one", 384).test.is_none());
}

#[test]
fn grouped_results_require_both_the_name_and_conclusion() {
    let unittest = "test_named (suite.Unit.test_named)\nshort description ... ok\n";
    let r = probe(unittest, "test_named", 384);
    let t = r.test.unwrap();
    assert_eq!((t.identity, t.verdict), (5001, 5002));
    assert!(r.formatted_text.contains("short description ... ok"));
    let rust="test test_size ... FAILED\nfailures:\n---- test_size stdout ----\nthread 'test_size' panicked at pkg.rs:8:3:\nassertion 'left == right' failed\n  left: 77\n right: 9\n";
    let r = probe(rust, "test_size", 384);
    assert!(r.test.is_some());
    assert!(r.formatted_text.contains("left: 77") && r.formatted_text.contains("right: 9"));
    assert!(
        probe(rust.split(" right:").next().unwrap(), "test_size", 384)
            .test
            .is_none()
    );
    let go = "--- FAIL: TestSize (0.00s)\nError: Not equal\nexpected: 8\nactual: 2\n";
    let r = probe(go, "TestSize", 384);
    assert!(r.test.is_some() && r.formatted_text.contains("actual: 2"));
}

#[test]
fn overflow_aliases_on_page_boundaries_cannot_create_false_unique_matches() {
    let log = (0..5000)
        .map(|i| match i {
            255 => "PASSED suite.py::A::test_repeat_0255\n".to_owned(),
            256 => "FAILED suite.py::B::test_repeat_0255 - AssertionError: 2 != 4\n".to_owned(),
            _ => format!("PASSED suite.py::test_repeat_{i:04}\n"),
        })
        .collect::<String>();
    let r = probe(&log, "test_repeat_0255", 384);
    assert!(r.test.is_none());
    let info = r.test_directory.unwrap();
    assert!(info.pages_decoded >= 2 && info.pages_decoded <= 4);
    assert!(info.stored_bytes <= 512 * 1024);
    for (key, status) in [
        ("A::test_repeat_0255", "passed"),
        ("B::test_repeat_0255", "failed"),
    ] {
        assert_eq!(probe(&log, key, 384).test.unwrap().status, status);
    }
}

#[test]
fn overflow_reorders_names_not_source_regions() {
    let mut log = String::new();
    for i in (0..5000).rev() {
        log.push_str(&format!(
            "test_room_{i:04} (suite.test_room_{i:04}) ... ok\n"
        ));
    }
    log.push_str("test_bad (suite.test_bad) ... FAIL\nFAIL: test_bad (suite.test_bad)\n  File \"room.py\", line 8, in example\nAssertionError: 蓝莓 != 0\n");
    let r = probe(&log, "test_bad", 384);
    assert!(r.test.is_some() && r.formatted_text.contains("蓝莓"));
    assert!(r.test_directory.is_some());
    assert_eq!(
        probe(&log, "test_room_0826", 384).test.unwrap().verdict,
        5000 + 5000 - 826
    );
}

#[test]
fn named_record_requires_the_actual_verdict_and_its_own_reason() {
    let log = "test_aa (a.Check.test_aa) ... FAIL\nFAIL: test_aa (a.Check.test_aa)\n  File \"a.py\", line 20\nAssertionError: 3 != 10\n";
    let r = probe(log, "test_aa", 384);
    let value = r.test.unwrap();
    assert_eq!(value.status, "failed");
    assert_eq!(value.verdict, 5001);
    assert_eq!(value.diagnostic, Some(5004));
    assert_eq!(value.name, "test_aa (a.Check.test_aa)");
    let pass = probe(
        "PASSED suite/test_file.py::TestCase::test_true[3]\n",
        "test_true[3]",
        384,
    );
    assert_eq!(pass.test.unwrap().status, "passed");
    let inline = probe(
        "FAILED t.py::test_inline - AssertionError: wrong\n",
        "test_inline",
        384,
    );
    assert_eq!(inline.test.unwrap().diagnostic, Some(5001));
}

#[test]
fn windows_and_mixed_line_endings_preserve_the_entire_exception_and_raw_coordinates() {
    use agentzip_rs::byte_archive::FailureView;
    let root = std::env::temp_dir().join(format!("az-crlf-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let mut store = ByteSessionStore::new(&root).unwrap();
    let re = regex::Regex::new(r"lines=(\d+)-(\d+) bytes=(\d+)\.\.(\d+)/\d+\] ---\n").unwrap();
    for eol in ["\r\n", "\n"] {
        let mut log = "ordinary log\r\n".repeat(5400);
        for (i, k) in ["csv", "json", "csv"].iter().enumerate() {
            let newline = if i == 2 { eol } else { "\r\n" };
            log.push_str(&format!(
                "___ test_kind[{i}] ___\r\nE   ValueError: disabled{newline}E   格式 {k}\r\n"
            ));
        }
        for i in 0..3 {
            log.push_str(&format!(
                "FAILED t.py::test_kind[{i}] - ValueError: disabled\r\n"
            ));
        }
        log.push_str("3 failed, 2 passed in 0.02s\r\n");
        let item=store.ingest_and_select(serde_json::from_value(json!({
            "mode":"evidence_linked","tool":"bash","source":"crlf","raw_text":log,"budget_bytes":4096
        })).unwrap()).unwrap();
        let page = store
            .diagnostic_page(item.artifact_id, 0, 2048, FailureView::Counts)
            .unwrap();
        assert_eq!(
            (page.classified, page.distinct, page.examples[0].count),
            (3, 2, 2)
        );
        let mut found = false;
        for m in re.captures_iter(&page.formatted_text) {
            let range = &log[m[3].parse::<usize>().unwrap()..m[4].parse::<usize>().unwrap()];
            assert!(page.formatted_text[m.get(0).unwrap().end()..].starts_with(range));
            if m[1] != m[2] {
                found = true;
                assert!(range.contains("格式 csv"));
            }
        }
        assert!(found);
    }
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn exact_message_counts_include_continuation_rows_and_reject_oversize_witnesses() {
    use agentzip_rs::byte_archive::FailureView;
    let root = std::env::temp_dir().join(format!("az-complete-blocks-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let mut store = ByteSessionStore::new(&root).unwrap();
    for long in [false, true] {
        let mut text = "padding\n".repeat(7800);
        for (n, value) in ["同一", "不同", "同一"].iter().enumerate() {
            text.push_str(&format!("____ test_pair_{n} ____\nE   assert False\n"));
            if long {
                text.push_str(&"E   repeated line\n".repeat(360));
            }
            text.push_str(&format!(
                "E     + where actual = {value}\n    unrelated frame {n}\n"
            ));
        }
        for n in 0..3 {
            text.push_str(&format!("FAILED t.py::test_pair_{n} - assert False\n"));
        }
        text.push_str("=== 3 failed in 2.35s ===\n");
        let item=store.ingest_and_select(serde_json::from_value(json!({
          "mode":"evidence_linked","tool":"bash","source":"blocks","raw_text":text,"budget_bytes":4096
        })).unwrap()).unwrap();
        let aid = item.artifact_id;
        let page = store.failure_groups(aid, 0, 2048).unwrap();
        assert_eq!((page.classified, page.distinct, page.unresolved), (3, 2, 0));
        assert_eq!(page.examples[0].count, 2);
        assert_eq!(page.examples[0].shown, !long);
        let counts = store.diagnostic_page(aid, 0, 2048, FailureView::Counts);
        if long {
            assert!(counts.is_err());
            let expanded = store
                .diagnostic_page(aid, 0, 16384, FailureView::Counts)
                .unwrap();
            assert_eq!(
                expanded
                    .formatted_text
                    .matches("E   repeated line\n")
                    .count(),
                360
            );
            assert!(expanded.formatted_text.contains("lines=7802-8163 "));
            assert!(expanded
                .formatted_text
                .contains("E     + where actual = 同一"));
            let index = store.failure_index(aid, 0, 2048).unwrap();
            assert_eq!(index.distinct, 2);
            assert!(index.formatted_text.contains("不同"));
        } else {
            let complete = counts.unwrap();
            assert!(complete
                .formatted_text
                .contains("E     + where actual = 同一"));
            assert!(!complete.formatted_text.contains("unrelated frame"));
            assert!(page.formatted_text.contains("E     + where actual = 不同"));
        }
    }
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn title_resolution_requires_a_unique_adjacent_unittest_result() {
    let dir = std::env::temp_dir().join(format!("az-test-title-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let mut store = ByteSessionStore::new(&dir).unwrap();
    let name = "test_models (app.tests.Collections)";
    let title = "Removing a model preserves its neighbours";
    let sample = format!("{name}\n{title} ... ok\n");
    for (log, expected) in [
        (sample.clone(), true),
        (
            format!("{name}\n{title} ... FAIL\nFAIL: {name}\nAssertionError: wrong key\n"),
            true,
        ),
        (format!("{sample}test_b (s.T)\n{title} ... ok\n"), false),
        (format!("{sample}{sample}"), false),
        (format!("{sample}{name}\n{title} ... skipped 'CI'\n"), false),
        (
            format!("{sample}{name} ... FAIL\nFAIL: {name}\nValueError: failed later\n"),
            false,
        ),
        (format!("{title} ... ok\n"), false),
        (format!("test_exp (suite)\n{title} longer ... ok\n"), false),
        (format!("{name}\nextra line\n{title} ... ok\n"), false),
    ] {
        let ing = store
            .ingest_and_select(
                serde_json::from_value(json!({
                    "mode":"evidence_linked","tool":"bash","source":"title test",
                    "raw_text": "filler\n".repeat(8000)+&log, "budget_bytes":4096
                }))
                .unwrap(),
            )
            .unwrap();
        let mut fetch = |artifact: Option<u32>, q: &str, win: usize| {
            store
                .query(
                    serde_json::from_value(json!({"mode":"test_title","artifact_id":artifact,
                "query":q,"window_bytes":win,"budget_bytes":960}))
                    .unwrap(),
                )
                .unwrap()
        };
        let aid = Some(ing.artifact_id);
        let r = fetch(aid, title, 384);
        assert_eq!(r.test.is_some(), expected, "{log}");
        if let Some(t) = r.test {
            assert_eq!(t.name, name);
            assert_eq!(t.verdict, t.identity + 1);
            assert!(r.formatted_text.contains(title));
        }
        assert!(fetch(aid, "Removing a model", 384).test.is_none());
        assert!(fetch(aid, title, 18).test.is_none());
        assert!(fetch(None, title, 384).test.is_none());
    }
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn python_continuation_keeps_the_error_but_a_new_command_ends_the_trace() {
    for prefix in ["", "2026-12-27T02:15:00Z "] {
        let log = format!(
            "____ test_build ____\n    value = (head\n{prefix}        + tail)\n>   warn(value)\nE   FutureWarning: changed\n==== end ====\nFAILED a.py::test_build - Fut...\n"
        );
        let record = probe(&log, "test_build", 384);
        assert!(record.test.is_some(), "{log}");
        assert!(record.formatted_text.contains("FutureWarning: changed"));
        for boundary in [
            "+ python other.py",
            "    --- Captured stdout ---",
            "==== summary ====",
        ] {
            let unrelated = log.replace("        + tail)", boundary);
            assert!(
                probe(&unrelated, "test_build", 384).test.is_none(),
                "{unrelated}"
            );
        }
    }
}

#[test]
fn refuse_narrowing_on_ambiguity_missing_reason_reruns_or_clipping() {
    let needle = "test_x";
    for log in [
        "FAILED a.py::test_x - ValueError: first\nPASSED a.py::test_x\n",
        "PASSED a.py::test_x\nFAILED a.py::test_x - TypeError: last\n",
        "FAILED a.py::test_x - ValueError: first\nPASSED b.py::test_x\n",
        "PASSED a.py::test_x[1]\nPASSED a.py::test_x[2]\n",
        "FAILED a.py::test_x\nFAILED a.py::test_y - KeyError: elsewhere\n",
        "FAILED a.py::test_x - Ass...\n",
        "echo PASSED test_x\n",
        "test_x (pkg.Test) ... FAIL\nFAIL: test_x (pkg.Test)\n",
    ] {
        assert!(probe(log, needle, 384).test.is_none(), "{log}");
    }
    let log = format!("FAIL: test_x (a.B)\nAssertionError: {}\n", "蓝".repeat(300));
    assert!(probe(&log, needle, 128).test.is_none());
}

#[test]
fn pytest_exception_chain_requires_a_terminal_diagnostic() {
    let trace = "____ test_convert ____\nE   OverflowError: intermediate\n\nsrc.py:5: OverflowError\n\nThe above exception was the direct cause of the following exception:\n\n";
    let tail = "\n=== short test summary info ===\nFAILED suite.py::test_convert - ...\n";
    for final_block in [
        "E   clocks.range.MissingTicks: cannot map -77\n\nlib/tick.pyx:71: MissingTicks",
        "E   WorkerHalted: cannot map -77\nE   The map was empty.\nC:\\repo\\worker.py:42: WorkerHalted",
        "E   assert False\nE    +  where False = -77\n\nlib/tick.py:71: AssertionError",
        "E   ValueError: cannot map -77",
    ] {
        for marker in [
            "The above exception was the direct cause of the following exception:",
            "During handling of the above exception, another exception occurred:",
        ] {
            let prefix = trace.replace(
                "The above exception was the direct cause of the following exception:",
                marker,
            );
            let response = probe(&format!("{prefix}{final_block}{tail}"), "test_convert", 384);
            assert!(response.test.is_some(), "{final_block}");
            assert!(response.formatted_text.contains("-77") || response.formatted_text.contains("assert False"));
            assert!(!response.formatted_text.contains("OverflowError"));
        }
    }
    for incomplete in [
        "",
        "E   clocks.range.MissingTicks: unfinished",
        "E   clocks.range.MissingTicks: unfinished\nother.py:8: OtherProblem",
        "E   clocks.range.MissingTicks: unfinished\nother.py:abc: MissingTicks",
        "E   clocks.range.MissingTicks: unfinished\n--- Captured stderr ---\nother.py:8: MissingTicks",
        "E   clocks.range.MissingTicks: interrupted\n=== PASSES ===\nother.py:8: MissingTicks",
        "E   clocks.range.MissingTicks: interrupted\n___ test_different ___\nother.py:8: MissingTicks",
        "E   Not a type: unfinished\nother.py:9: Not a type",
    ] {
        let q = probe(&format!("{trace}{incomplete}{tail}"), "test_convert",384);
        assert!(q.test.is_none(),"unexpected evidence in {incomplete:?}");
    }
}

#[test]
fn unlinked_pytest_examples_do_not_imply_one_verified_message() {
    let one = "_____ test_range _____\nFalsifying example: test_range(n=8)\nE   ValueError: too large\n\nrange.py:42: ValueError\n";
    let two = "Falsifying example: test_range(n=-1)\nE   ValueError: too small\n\nrange.py:42: ValueError\n";
    let final_line = "==== short test summary info ====\nFAILED x.py::test_range - ValueError\n";
    let single = probe(&format!("{one}{final_line}"), "test_range", 384);
    assert!(single.test.is_some());
    let separated = format!("{one}_ _ _ _ _\n{two}{final_line}");
    assert!(probe(&separated, "test_range", 384).test.is_none());
    let unlinked = format!("____ test_range ____\nE   TypeError: first\n\nother trace\nE   ValueError: second\n{final_line}");
    assert!(probe(&unlinked, "test_range", 384).test.is_none());
    for linebreak in ["\n", "\r\n"] {
        let text = format!("{one}{two}{final_line}").replace('\n', linebreak);
        let result = probe(&text, "test_range", 384);
        assert!(
            result.test.is_none(),
            "two independent blocks are not one cause"
        );
    }
    let contiguous="_____ test_range _____\nE   ValueError: bad range\nE\nE   Expected an interval\n\nrange.py:42: ValueError\n";
    let result = probe(&format!("{contiguous}{final_line}"), "test_range", 384);
    assert!(result.test.is_some());
}

#[test]
fn pytest_nested_class_names_are_message_text_not_the_primary_exception() {
    let prefix = "____ test_render ____\n";
    let end = "\n=== short test summary info ===\nFAILED suite.py::test_render - ...\n";
    let label = "E   AssertionError: output mismatch\nE   --- Expected (regex):";
    let short = probe(&format!("{prefix}{label}{end}"), "test_render", 384);
    assert!(!short.formatted_text.contains("--- Expected (regex):"));
    for message in [
        "E   AssertionError: received a different exception\nE   ValueError: nested",
        "E   ValueError:\nE       {foo}\nE       ^\nE   ParseFailure: unknown token",
    ] {
        let proof = probe(&format!("{prefix}{message}{end}"), "test_render", 384);
        let record = proof.test.unwrap();
        assert_eq!(record.diagnostic, Some(5002));
        assert!(proof
            .formatted_text
            .contains(message.lines().next().unwrap()));
        if message.starts_with("E   AssertionError:") {
            assert!(proof.formatted_text.contains("ValueError: nested"));
        }
        if message.starts_with("E   ValueError:") {
            assert!(proof.formatted_text.contains("ParseFailure: unknown token"));
        }
    }
}

#[test]
fn pytest_multiline_named_record_does_not_spend_its_budget_on_a_long_table() {
    let text = format!(
        "____ test_table ____\nE   TableError:\nE   no supported input format\n{}\nreader.py:51: TableError\n=== summary ===\nFAILED app.py::test_table\n",
        format!("E   Reader: {}\n", "value ".repeat(58)).repeat(18)
    );
    let answer = probe(&text, "test_table", 384);
    assert_eq!(answer.test.unwrap().diagnostic, Some(5002));
    assert!(answer.formatted_text.contains("no supported input format"));
    assert!(!answer.formatted_text.contains("Reader: "));
}

#[test]
fn linked_preview_preserves_the_suite_population_in_a_failure_flood() {
    let tmp = std::env::temp_dir().join(format!("az-ran-{}", std::process::id()));
    std::fs::create_dir(&tmp).unwrap();
    let mut store = ByteSessionStore::new(&tmp).unwrap();
    let mut log = String::new();
    for k in 0..26 {
        log.push_str(&format!(
            "test_row_{k:02} (check.Data.test_row_{k:02}) ... FAIL\n"
        ));
    }
    for k in 0..1783 {
        log.push_str(&format!(
            "test_good_{k:04} (check.Data.test_good_{k:04}) ... ok\n"
        ));
    }
    for k in 0..26 {
        log.push_str(&format!("==========================\nFAIL: test_row_{k:02} (check.Data.test_row_{k:02})\n--------------------------\nAssertionError: expected two, got one\n\n"));
    }
    let summary = "Ran 1809 tests in 0.13s\n\nFAILED (failures=26)";
    log.push_str(summary);
    log.push('\n');
    for b in [2048, 4096, 8192] {
        let ing = store
            .ingest_and_select(
                serde_json::from_value(json!({
                    "mode":"evidence_linked", "tool":"bash","source":"suite",
                    "raw_text":log, "budget_bytes":b
                }))
                .unwrap(),
            )
            .unwrap();
        assert!(ing.preview_text.len() <= b);
        assert!(ing.preview_text.contains(summary));
        assert!(ing.preview_text.contains("test_row_"));
        for part in ing.slices {
            assert_eq!(part.text, log[part.byte_start..part.byte_end]);
        }
    }
    drop(store);
    std::fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn indented_table_rules_are_not_pytest_section_boundaries() {
    let detail = "_____ test_doc _____\n    table = \"\"\"\n    ======= ===========\n    samples\n    ======= ===========\n    \"\"\"\nE   IndexError: column is empty\n\nreader.py:18: IndexError\n";
    let footer = "=== short test summary info ===\nFAILED table.py::test_doc\n";
    let pass = probe(&format!("{detail}{footer}"), "test_doc", 384);
    assert!(pass.formatted_text.contains("IndexError: column is empty"));
    for prefix in [
        "=== PASSES ===",
        "==== warnings summary ====",
        "+ echo OK",
        "--- Captured stdout call ---",
    ] {
        let wrong = format!(
            "____ test_doc ____\n{prefix}\nE   IndexError: belongs to a different item\n{footer}"
        );
        assert!(probe(&wrong, "test_doc", 384).test.is_none());
    }
}
