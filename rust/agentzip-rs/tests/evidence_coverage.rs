use agentzip_rs::byte_archive::{ByteSessionStore, IngestRequest, IngestResponse};
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};

fn preview(log: &str, prompt: &str, mode: &str, budget: usize) -> IngestResponse {
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "az-evidence-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&dir).unwrap();
    let mut store = ByteSessionStore::new(&dir).unwrap();
    let req: IngestRequest = serde_json::from_value(json!({
        "tool": "bash", "raw_text": log, "query": prompt, "source": "run checks",
        "mode": mode, "budget_bytes": budget
    }))
    .unwrap();
    let r = store.ingest_and_select(req).unwrap();
    let stored: String = store
        .get_chunks(r.artifact_id, r.raw_bytes)
        .unwrap()
        .iter()
        .map(|c| c.text.as_str())
        .collect();
    assert_eq!(r.preview_bytes, r.preview_text.len());
    assert!(r.preview_bytes <= budget);
    for s in &r.slices {
        assert_eq!(&stored[s.byte_start..s.byte_end], s.text);
        assert!(r.preview_text.contains(&s.text));
        assert_eq!(
            stored[..s.byte_start].matches('\n').count() + 1,
            s.line_start as usize
        );
        assert_eq!(
            s.line_start as usize + s.text.matches('\n').count(),
            s.line_end as usize
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
    r
}

fn padding() -> String {
    "running the next check in a pool of busy workers\n".repeat(210)
}

#[test]
fn linked_qualified_duplicate_names_and_dotted_parameters_are_unambiguous() {
    let log = format!(
        "{}___ TestA.test_same[img.png] ___\nE   TypeError: broken type\n{}\
         ___ TestB.test_same[img.png] ___\nE   KeyError: missing name\n{}\
         FAILED a.py::TestA::test_same[img.png] - Typ...\n\
         FAILED b.py::TestB::test_same[img.png] - Key...\n{}",
        padding(),
        padding(),
        padding(),
        padding()
    );
    let dir = std::env::temp_dir().join(format!("az-class-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let mut store = ByteSessionStore::new(&dir).unwrap();
    for (i, raw) in [log.clone(), log.replace("TestB", "TestA")]
        .iter()
        .enumerate()
    {
        store
            .ingest_and_select(
                serde_json::from_value(json!({"tool":"bash", "source":"test",
            "raw_text":raw, "mode":"evidence_linked","budget_bytes":2048}))
                .unwrap(),
            )
            .unwrap();
        for name in [
            "test_same[img.png]",
            "TestA::test_same[img.png]",
            "a.py::TestA::test_same[img.png]",
        ] {
            let query = serde_json::from_value(json!({"op":"query","mode":"test_evidence",
                "artifact_id":i+1, "query":name, "budget_bytes":1024}))
            .unwrap();
            let r = store.query(query).unwrap();
            if i == 0 && name.contains("TestA") {
                assert!(r.formatted_text.contains("TypeError: broken type"));
                assert!(!r.formatted_text.contains("KeyError: missing name"));
            } else {
                assert!(!r.formatted_text.contains("TypeError: broken type"));
                assert!(!r.formatted_text.contains("KeyError: missing name"));
            }
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn linked_lookup_prioritizes_exact_scoped_result_and_falls_back_on_ambiguity() {
    let dir = std::env::temp_dir().join(format!("az-linked-test-query-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let mut store = ByteSessionStore::new(&dir).unwrap();
    let log = format!(
        "{}{}test_named (pkg.Unit) ... FAIL\n{}\
         FAIL: test_named (pkg.Unit)\n{}AssertionError: 输入不匹配{}\n{}\
         PASSED lib.py::A::test_shared\nFAILED lib.py::B::test_shared - IndexError: invalid row\n",
        "echo test_named is going to be executed later\n".repeat(45),
        padding().repeat(8),
        padding().repeat(8),
        "  File \"lib.py\", line 11, in test_named\n".repeat(22),
        "甲".repeat(1000),
        padding().repeat(5)
    );
    let insert = |store: &mut ByteSessionStore| {
        store.ingest_and_select(serde_json::from_value(json!({
            "tool":"bash", "source":"run suite", "raw_text":log, "mode":"evidence_linked", "budget_bytes":2048
        })).unwrap()).unwrap();
    };
    insert(&mut store);
    let get =
        |store: &mut ByteSessionStore, mode: &str, query: &str, id: Option<u32>, budget: usize| {
            let r = store.query(serde_json::from_value(json!({
            "mode":mode, "query":query, "artifact_id":id, "budget_bytes":budget, "window_bytes":240
        })).unwrap()).unwrap();
            assert!(r.output_bytes <= budget);
            assert_eq!(r.output_bytes, r.formatted_text.len());
            for s in r.matches {
                assert!(s.text.contains(query));
                assert_eq!(&log[s.byte_start..s.byte_end], s.text);
            }
            r.formatted_text
        };
    let ordinary = get(&mut store, "literal", "test_named", Some(1), 1024);
    assert!(!ordinary.contains("输入不匹配"));
    let answer = get(&mut store, "linked_literal", "test_named", Some(1), 1024);
    assert!(answer.contains("test_named (pkg.Unit) ... FAIL"));
    assert!(answer.contains("AssertionError: 输入不匹配"));
    assert!(!answer.contains('\u{fffd}'));
    let header = regex::Regex::new(
        r"--- \[artifact_id=\d+ seg=\d+ lines=(\d+)-\d+ bytes=(\d+)\.\.(\d+)/\d+\] ---\n",
    )
    .unwrap();
    for m in header.captures_iter(&answer) {
        let (start, end) = (
            m[2].parse::<usize>().unwrap(),
            m[3].parse::<usize>().unwrap(),
        );
        assert!(answer[m.get(0).unwrap().end()..].starts_with(&log[start..end]));
        assert_eq!(
            log[..start].matches('\n').count() + 1,
            m[1].parse::<usize>().unwrap()
        );
    }
    for (q, id, b) in [
        ("test_shared", Some(1), 2048),
        ("test_named", None, 1024),
        ("test_named", Some(1), 256),
        ("test_na", Some(1), 1024),
    ] {
        assert_eq!(
            get(&mut store, "literal", q, id, b),
            get(&mut store, "linked_literal", q, id, b)
        );
    }
    for _ in 0..8 {
        insert(&mut store);
    }
    assert_eq!(
        ordinary,
        get(&mut store, "linked_literal", "test_named", Some(1), 1024)
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn linked_query_headers_and_returned_matches_cover_only_rendered_bytes() {
    use agentzip_rs::byte_archive::{ByteArtifact, TARGET_SEGMENT_BYTES};
    let dir =
        std::env::temp_dir().join(format!("az-linked-coordinate-test-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let mut store = ByteSessionStore::new(&dir).unwrap();
    let needle = "target_check_测试";
    let mut log = String::new();
    for i in 1..=8 {
        log += &format!("{}{}\n", "🐧abc🤚\r\n".repeat(75 + i), needle);
    }
    store
        .ingest_and_select(
            serde_json::from_value(json!({
                "tool":"bash", "source":"check", "raw_text":log, "mode":"archive_only"
            }))
            .unwrap(),
        )
        .unwrap();
    for mode in ["literal", "linked_literal", "regex"] {
        for budget in [256, 512, 736, 1024, 2000, 4096] {
            let r = store.query(serde_json::from_value(json!({
                "artifact_id":1, "mode":mode, "query":needle, "budget_bytes":budget, "window_bytes":500
            })).unwrap()).unwrap();
            assert!(r.output_bytes <= budget);
            assert!(!r.matches.is_empty());
            for s in r.matches {
                assert_eq!(s.text, log[s.byte_start..s.byte_end]);
                assert!(s.text.contains(needle));
                assert_eq!(
                    log[..s.byte_start].matches('\n').count() + 1,
                    s.line_start as usize
                );
                assert_eq!(
                    log.as_bytes()[..s.byte_end - 1]
                        .iter()
                        .filter(|&&b| b == b'\n')
                        .count()
                        + 1,
                    s.line_end as usize
                );
                let exact = format!(
                    "--- [artifact_id=1 seg={} lines={}-{} bytes={}..{}/{}] ---\n{}",
                    s.seg_id,
                    s.line_start,
                    s.line_end,
                    s.byte_start,
                    s.byte_end,
                    s.total_bytes,
                    s.text
                );
                assert!(r.formatted_text.contains(&exact));
            }
        }
    }
    let (art, _) = ByteArtifact::build(1, "bash", "x", &log, 0).unwrap();
    for offset in [19, 21, 240, 1275, 2354, 5218] {
        let s = art.slice_by_bytes(offset, offset + 171, 160).unwrap();
        assert_eq!(s.text, log[s.byte_start..s.byte_end]);
        assert_eq!(
            log[..s.byte_start].matches('\n').count() + 1,
            s.line_start as usize
        );
        assert_eq!(
            log.as_bytes()[..s.byte_end - 1]
                .iter()
                .filter(|&&b| b == b'\n')
                .count()
                + 1,
            s.line_end as usize
        );
    }
    // Multi-line seam crossing: the start of the window can be dozens of
    // lines before the final line of the previous compressed block.
    let mut seam = "abcdefghijk\n".repeat(5 * TARGET_SEGMENT_BYTES / 12);
    seam += "EDGEabcdefg\n";
    seam += &"abcdefghijk\n".repeat(600);
    let (art, _) = ByteArtifact::build(1, "bash", "x", &seam, 0).unwrap();
    for hits in [
        art.search_literal_centered("ijk\nEDGE", false, 400, 2048)
            .unwrap()
            .0,
        art.search_regex_centered(r"ijk\nEDGE", false, 400, 2048)
            .unwrap()
            .0,
    ] {
        assert_eq!(hits.len(), 1);
        let s = &hits[0];
        assert_eq!(
            seam[..s.byte_start].matches('\n').count() + 1,
            s.line_start as usize
        );
        assert_eq!(
            seam[..s.byte_end - 1].matches('\n').count() + 1,
            s.line_end as usize
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn linked_short_verdict_and_its_distant_exception_survive_noise() {
    let log = format!(
        "{}test_rotate ok\ntest_merge F\ntest_mirror ok\n{}\
         _______ lib/test_rules.py:test_merge _______\n\
           File \"lib/test_rules.py\", line 19, in test_merge\n\
           assert merge(3) == 9\nAssertionError: expected 9, got 7\n{}\
         tests finished: 20 passed, 1 failed\n",
        padding(),
        padding(),
        "build error: aborting unrelated child\n".repeat(500)
    );
    let r = preview(&log, "", "evidence_linked", 2048);
    assert!(r.preview_text.contains("test_merge F"));
    assert!(r.preview_text.contains("AssertionError: expected 9, got 7"));
    assert!(r.preview_text.contains("line 19, in test_merge"));
    assert!(r.preview_text.contains("20 passed, 1 failed"));
    assert_eq!(r.selector, Some("evidence_linked"));
}

#[test]
fn linked_covers_distinct_ids_before_repeating_verbose_traces() {
    let mut log = padding();
    for i in 0..12 {
        log += &format!("test_case_{i} (pkg.tests.Unit) ... FAIL\n");
    }
    for i in 0..12 {
        log += &format!(
            "FAIL: test_case_{i} (pkg.tests.Unit)\n-----------\nTraceback (most recent call last):\n\
             {}AssertionError: wrong answer {i}\n\n",
            "  File \"framework.py\", line 32, in dispatch\n".repeat(42)
        );
    }
    log += "FAILED (failures=12)\n";
    let r = preview(&log, "why did test_case_9 fail?", "evidence_linked", 2048);
    for i in 0..12 {
        assert!(
            r.preview_text
                .contains(&format!("test_case_{i} (pkg.tests.Unit)")),
            "{i}"
        );
    }
    assert!(r.preview_text.contains("AssertionError: wrong answer 9"));
}

#[test]
fn linked_balances_parameter_families_and_keeps_a_named_parameter() {
    let mut log = padding();
    for i in 0..1500 {
        log += &format!("FAILED test_math.py::test_dot[{i}] - AssertionError: bad output\n");
    }
    log += "FAILED test_ops.py::test_quota - ValueError: exhausted\n";
    log += &padding();
    let r = preview(&log, "check test_dot[649]", "evidence_linked", 2048);
    assert!(r.preview_text.contains("test_dot[649] - AssertionError"));
    assert!(r.preview_text.contains("test_quota - ValueError"));
}

#[test]
fn linked_mixed_giant_record_reserves_an_exact_window_and_other_errors() {
    let log = format!(
        "{}{} \"cache_slot_π42\": \"缺失🍊\" {}\r\n{}fatal: inconsistent table size\r\n{}exit 1\r\n",
        padding().repeat(3), "前".repeat(4100), "后".repeat(3900), padding(), padding().repeat(3)
    );
    let r = preview(&log, "请检查 cache_slot_π42", "evidence_linked", 2048);
    assert!(r.preview_text.contains("\"cache_slot_π42\": \"缺失🍊\""));
    assert!(r.preview_text.contains("fatal: inconsistent table size"));
    assert!(r.preview_text.contains("exit 1"));
    assert!(r
        .slices
        .windows(2)
        .all(|w| w[0].byte_end <= w[1].byte_start));
}

#[test]
fn linked_does_not_confuse_another_suites_detail_for_the_named_test() {
    let log = format!(
        "{}____ AnotherSuite.test_store ____\nE   TypeError: wrong fixture\n{}\
         FAILED app.py::MySuite::test_store - Typ...\n{}",
        padding(),
        padding(),
        padding()
    );
    let r = preview(&log, "test_store", "evidence_linked", 1024);
    assert!(r.preview_text.contains("MySuite::test_store"));
    assert!(!r.preview_text.contains(" details L"));
}

#[test]
fn linked_keeps_two_line_status_and_partial_giant_exception_without_inventing_a_line() {
    let log = format!(
        "{}test_check (test_pkg.Example)\r\nThe given value is validated ... FAIL\r\n{}\
         FAIL: test_check (test_pkg.Example)\r\nTraceback (most recent call last):\r\n\
         AssertionError: 未找到 🐧 {}END-DUMP\r\n{}",
        padding(),
        padding(),
        "条目".repeat(9000),
        padding()
    );
    for budget in [1536, 2048, 4096, 8192] {
        let r = preview(&log, "", "evidence_linked", budget);
        assert!(r
            .preview_text
            .contains("test_check (test_pkg.Example)\r\nThe given value is validated ... FAIL"));
        assert!(r.preview_text.contains("AssertionError: 未找到 🐧"));
        assert!(!r.preview_text.contains("END-DUMP"));
        assert!(r
            .slices
            .iter()
            .any(|s| s.text.starts_with("AssertionError: ") && s.line_start == s.line_end));
    }
}

#[test]
fn linked_covers_setup_and_failure_classes_before_an_error_flood() {
    let mut log = padding();
    for i in 0..160 {
        log += &format!("ERROR suite.py::TestThing::test_case_{i}\n");
    }
    log += "FAILED suite.py::TestElse::test_one - index too large\n";
    log += &padding();
    let r = preview(&log, "", "evidence_linked", 2048);
    assert!(r.preview_text.contains("test_case_0"));
    assert!(r.preview_text.contains("test_one - index too large"));
}

#[test]
fn linked_prioritizes_the_real_error_under_an_ambiguous_summary() {
    let log = format!(
        "{}________ ERROR at setup of Suite.test_one ________\n{}\
         E     IndexError: 38 is outside the valid range\n{}\
         ERROR suite.py::Suite::test_one - Ind...\n{}",
        padding(),
        "    ... intermediate ...\n".repeat(20),
        padding(),
        padding()
    );
    let r = preview(&log, "test_one", "evidence_linked", 2048);
    assert!(r.preview_text.contains("Suite::test_one - Ind..."));
    assert!(r.preview_text.contains("setup of Suite.test_one"));
    assert!(r.preview_text.contains("IndexError: 38 is outside"));
}

#[test]
fn linked_keeps_named_pass_and_rerun_before_unrelated_failure_floods() {
    let mut log = padding();
    log += "PASSED lib/test_io.py::test_named_success\n";
    log += "FAILED lib/test_io.py::test_retry - TimeoutError: transient\n";
    log += &padding();
    log += "PASSED lib/test_io.py::test_retry\n";
    log += &padding();
    for i in 0..300 {
        log += &format!("FAILED tmp.py::test_other_{i} - ValueError: invalid queue\n");
    }
    let r = preview(
        &log,
        "Check test_named_success and test_retry",
        "evidence_linked",
        2048,
    );
    for required in [
        "PASSED lib/test_io.py::test_named_success",
        "PASSED lib/test_io.py::test_retry",
        "test_retry - TimeoutError: transient",
        "test_other_0",
    ] {
        assert!(r.preview_text.contains(required), "{required}");
    }
}

#[test]
fn linked_keeps_independent_collection_error_and_summary_before_a_flood() {
    let mut log = padding();
    log += "===== ERRORS =====\n____ ERROR collecting lib/test_early.py ____\n\
            setup.py:20: in <module>\nE   ImportError: load failed\n";
    log += &padding();
    for i in 0..80 {
        log += &format!("FAILED tmp.py::test_other_{i} - ValueError: invalid queue\n");
    }
    log += "==== 80 failed, 2 passed, 1 error ====\npost step\n";
    let r = preview(&log, "", "evidence_linked", 4096);
    for required in [
        "ERROR collecting lib/test_early.py",
        "setup.py:20:",
        "ImportError: load failed",
        "80 failed, 2 passed, 1 error",
        "test_other_0",
    ] {
        assert!(r.preview_text.contains(required), "{required}");
    }
}

#[test]
fn linked_ignores_pass_only_and_quoted_verdict_noise() {
    let text = format!(
        "{}$ echo 'FAILED test_decoy.py::test_impostor'\n\
         test_actual (pkg.Real) ... ok\nPASS test_ok\nwarning: option F\n{}",
        padding(),
        padding()
    );
    let reference = preview(&text, "", "evidence_guarded", 4096);
    let candidate = preview(&text, "", "evidence_linked", 4096);
    assert_eq!(reference.preview_text, candidate.preview_text);
}

#[test]
fn coverage_spends_on_separate_failures_before_growing_nearby_padding() {
    let modules = [
        "parsing",
        "storage",
        "transport",
        "rendering",
        "analytics",
        "scheduler",
    ];
    let mut log = String::new();
    for m in modules {
        log += &padding();
        log += &format!("FAIL: {m} regression\nactual: {m}_invalid\n");
    }
    log += &padding();
    log += "Command exited with code 1\n";
    let r = preview(&log, "", "evidence_guarded", 4096);
    for m in modules {
        assert!(r.preview_text.contains(&format!("{m}_invalid")), "{m}");
    }
    assert!(r.preview_text.contains("exited with code 1"));
}

#[test]
fn a_specific_question_can_retrieve_its_witness_despite_other_errors() {
    let mut log = padding();
    log += "resolveInvoicePolicy returned stale-version-9\n";
    log += &padding();
    log += "ERROR: unrelated downstream failure\n";
    log += &padding();
    let r = preview(
        &log,
        "Why did resolveInvoicePolicy fail?",
        "evidence_guarded",
        4096,
    );
    assert!(r.preview_text.contains("stale-version-9"));
    assert!(r.preview_text.contains("unrelated downstream failure"));
    let unrelated = preview(&log, "unknownSymbolNoSuchThing", "evidence_guarded", 4096);
    let empty = preview(&log, "", "evidence_guarded", 4096);
    assert_eq!(unrelated.preview_text, empty.preview_text);
}

#[test]
fn query_in_the_middle_of_a_giant_record_has_verbatim_utf8_coordinates() {
    let text = format!(
        "{} \"cache_slot_π42\": \"缺失🍊\" {} END",
        "前".repeat(18000),
        "后".repeat(20000)
    );
    let r = preview(&text, "请检查 cache_slot_π42", "evidence_guarded", 2048);
    assert!(r.preview_text.contains("\"cache_slot_π42\": \"缺失🍊\""));
    assert!(r.preview_text.contains(" END"));
}

#[test]
fn progress_noise_and_one_repeated_error_must_not_crowd_out_a_distinct_cause() {
    let log = format!(
        "{}error: verification failed: cannot open input\n{}{}{}",
        padding(),
        "compiler error: missing downstream artifact\n".repeat(1500),
        padding(),
        "##[error]Process completed with exit code 1\n"
    );
    let r = preview(&log, "diagnose the failure", "evidence_guarded", 2048);
    assert!(r.preview_text.contains("cannot open input"));
    assert!(r.preview_text.contains("exit code 1"));
}

#[test]
fn tiny_and_multibyte_budgets_are_hard_bounds_including_the_footer() {
    let log = format!(
        "{}\r\nERROR: 網路壞了 🧩\r\n{}",
        "汉字🧩\r\n".repeat(1800),
        padding()
    );
    for budget in [0, 15, 128, 256, 512, 1024, 2048, 4096, 8192, 12288] {
        let r = preview(&log, "", "evidence_guarded", budget);
        if budget >= 1024 {
            assert!(r.preview_text.contains("網路壞了"));
        }
    }
}

#[test]
fn budgeted_intervals_preserve_separated_explanations_with_uninformative_suffix() {
    let names = ["accounts", "inventory", "policy", "routing", "settlement"];
    let mut log = String::new();
    for name in names {
        log += &padding();
        log += &format!("AssertionError: {name}: incorrect count\n");
        log += &format!("expected {name}_expected\nobserved {name}_observed\n");
        log += &format!("    at {name}.ts:32:17\n");
    }
    log += &padding();
    log += "##[error]Process completed with exit code 1\n";
    let r = preview(&log, "", "evidence_guarded", 3072);
    for name in names {
        assert!(
            r.preview_text.contains(&format!("{name}_expected")),
            "{name}"
        );
        assert!(
            r.preview_text.contains(&format!("{name}_observed")),
            "{name}"
        );
    }
    assert!(r.preview_text.contains("exit code 1"));
}

#[test]
fn stack_frames_cannot_outvote_the_condition_that_started_the_stack() {
    let mut log = padding();
    log += "================\n==405==ERROR: Runtime: write outside the allocator\n";
    log += "the signal was raised while writing a header\n";
    for i in 0..140 {
        log += &format!("=    #{i} 0x12345 in invoke_{i} /tmp/build/worker/allocator.cc:{i}:42\n");
    }
    log += &padding();
    for name in ["package", "report", "upload", "cleanup", "notification"] {
        log += &format!("FAIL: {name} step returned a non-zero exit status\n");
        log += &padding();
    }
    log += "Command exited with code 1\n";
    let r = preview(&log, "", "evidence_guarded", 4096);
    assert!(r.preview_text.contains("write outside the allocator"));
    assert!(r.preview_text.contains("#0 0x12345 in invoke_0"));
    assert!(r.preview_text.contains("Command exited with code 1"));
}

#[test]
fn parallel_build_step_numbers_are_not_stack_frames() {
    let mut log = padding();
    for i in 1..=100 {
        log += &format!("#{i} [stage] resolving layer {i}\n");
        log += &format!("#{i} loaded layer successfully\n");
        log += &format!("#{i} DONE\n");
    }
    log += &padding();
    log += "error: compile failed due to missing header\n";
    log += &padding();
    log += "exited with code 1\n";
    let plain = preview(&log, "", "evidence_no_pool", 4096);
    let grouped = preview(&log, "", "evidence_guarded", 4096);
    assert_eq!(plain.preview_text, grouped.preview_text);
}

#[test]
fn two_questions_about_the_same_log_preserve_the_corresponding_witness() {
    let mut log = padding();
    log += "applyRefundPolicy -> VERSION_GOLD\n";
    log += &padding();
    log += "订单同步 -> VERSION_BLUE\n";
    log += &padding();
    for component in ["catalog", "printer", "network", "queue", "retry"] {
        log += &format!("ERROR: {component} crashed\n");
        log += &padding();
    }
    let arm = "evidence_guarded";
    let a = preview(&log, "查一下applyRefundPolicy拿到了什么版本", arm, 2048);
    let b = preview(&log, "请核对「订单同步」模块的版本", arm, 2048);
    assert!(a.preview_text.contains("VERSION_GOLD"));
    assert!(b.preview_text.contains("VERSION_BLUE"));
    assert!(!a.preview_text.contains("VERSION_BLUE"));
    assert!(!b.preview_text.contains("VERSION_GOLD"));
}

#[test]
fn tiny_two_byte_lines_cannot_outbid_real_errors_and_long_tail_diagnostic_survives() {
    let mut log = padding();
    for _ in 0..80 {
        log += "nl\nnl\nnl\nstep ok\n";
    }
    log += &padding();
    log += "Problem 1\n";
    let long_err = format!(
        "    - The requested package pkg/bridge 4.4@dev exists as [{}] but these are rejected by your constraint.\n",
        (0..140).map(|i| format!("2.{i}.x-dev")).collect::<Vec<_>>().join(", ")
    );
    assert!(long_err.len() > 1400 && long_err.len() < 2600);
    log += &long_err;
    let r = preview(&log, "", "evidence_guarded", 8192);
    assert!(
        r.preview_text.contains("rejected by your constraint"),
        "long terminal diagnostic line must not be starved"
    );
    assert!(
        r.slices.len() <= 8,
        "tiny junk lines must not fragment output into many micro-spans: got {}",
        r.slices.len()
    );
}

#[test]
fn repeated_error_family_flood_keeps_first_stack_depth_over_fragmented_copies() {
    let mut log = padding();
    for i in 0..10 {
        log +=
            &format!("testCase_{i}(ConverterFactoryTest)  Time elapsed: 0.0{i} sec <<< ERROR!\n");
        log += "java.lang.NoSuchMethodError: okio.BufferedSource.getBuffer()\n";
        log += "\tat com.example.Reader.init(Reader.java:97)\n";
        log += "\tat com.example.Converter.convert(Converter.java:27)\n";
        log += "\tat com.example.Call.execute(Call.java:188)\n";
        log += &"running unrelated suite output line in between tests\n".repeat(40);
    }
    log += "BUILD FAILURE\n";
    let r = preview(&log, "", "evidence_guarded", 4096);
    assert!(
        r.preview_text
            .contains("Converter.convert(Converter.java:27)"),
        "first failure cluster should retain inner application stack frame"
    );
    assert!(r.preview_text.contains("BUILD FAILURE"));
}

#[test]
fn named_hit_with_over_eight_occurrences_pinpoints_failure_verdict() {
    let mut log = padding();
    for i in 0..26 {
        log += &format!("verbose trace [{i:02}] executing test_numfig_warn_check fixture setup\n");
    }
    log += &padding();
    log += "FAILED tests/test_build_html.py::test_numfig_warn_check - AssertionError: missing table ref\n";
    log += &padding();
    for i in 0..12 {
        log += &format!("ERROR: unrelated_suite_{i} failed in teardown\n");
        log += &"unrelated teardown line padding for budget pressure\n".repeat(25);
    }
    log += "131 failed, 385 passed in 36.8s\n";
    let r = preview(
        &log,
        "Check the result of test_numfig_warn_check.",
        "evidence_guarded",
        4096,
    );
    assert!(
        r.preview_text
            .contains("FAILED tests/test_build_html.py::test_numfig_warn_check"),
        "named symbol occurring >8 times must still pinpoint its FAILED verdict line"
    );
}

#[test]
fn named_hits_ignores_long_urls_and_prioritizes_code_identifiers() {
    let mut log = padding();
    log += "calculate_invoice_delta: SENTINEL_URL_PRIORITY_991\n";
    log += &padding();
    for i in 0..8 {
        log += &format!("ERROR: unrelated_worker_{i} timed out\n");
        log += &padding();
    }
    let urls = (0..14)
        .map(|i| {
            format!(
                "https://docs.sub-{i:02}.example-{i:02}.org/org/repo/commit/deadbeef{i:02}abcdef{i:02}0123456789abcdef"
            )
        })
        .collect::<Vec<_>>()
        .join(" ");
    let query = format!("See references {urls} and inspect calc_inv_v2.");
    let log = log.replace("calculate_invoice_delta", "calc_inv_v2");
    let r = preview(&log, &query, "evidence_guarded", 2048);
    assert!(
        r.preview_text.contains("SENTINEL_URL_PRIORITY_991"),
        "distinct unquoted URL hostnames and commit SHAs must not crowd out shorter code identifiers"
    );
}
