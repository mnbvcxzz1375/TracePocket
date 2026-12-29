import test from "node:test";
import assert from "node:assert/strict";
import { asksForSuite, suiteRange, suiteProof, UnittestFocus } from "../unittest-focus.ts";
import { loadConfig } from "../index.ts";

const pre = "测试🌲\n------------------------------\n";
const summary = "Ran 108 tests in 2.138s\n\nFAILED (failures=2, errors=3, skipped=1, expected failures=1)\n";
const raw = pre + summary + "teardown\n";
const question = "请核对刚才 unittest 报告的实际运行总数、failures 和 errors。逐字引用。";
const range = suiteRange(raw);

function slice(body = summary, id = 3, source = pre) {
    const a = Buffer.byteLength(source),
        b = a + Buffer.byteLength(body),
        total = b + 9;
    const text = `--- [artifact_id=${id} seg=0 lines=3-5 bytes=${a}..${b}/${total}] ---\n${body}`;
    return {
        formatted_text: text,
        output_bytes: Buffer.byteLength(text),
        matches: [
            {
                artifact_id: id,
                line_start: 3,
                line_end: 5,
                byte_start: a,
                byte_end: b,
                total_bytes: total,
                seg_id: 0,
                text: body,
            },
        ],
    };
}

test("unittest focus is opt-in", () => {
    const prior = process.env.AGENTZIP_UNITTEST_FOCUS;
    try {
        delete process.env.AGENTZIP_UNITTEST_FOCUS;
        assert.equal(loadConfig().unittestFocus, false);
        process.env.AGENTZIP_UNITTEST_FOCUS = "true";
        assert.equal(loadConfig().unittestFocus, true);
    } finally {
        if (prior === undefined) delete process.env.AGENTZIP_UNITTEST_FOCUS;
        else process.env.AGENTZIP_UNITTEST_FOCUS = prior;
    }
});

test("source coordinates include multibyte prefixes and the original line ending", () => {
    assert.equal(range.start, 3);
    assert.equal(range.end, 5);
    assert.equal(suiteRange("Applying a migration...\n OK\n" + raw).start, 5);
    assert.equal(suiteRange(" Ran 99 tests\n\n OK\n" + raw), undefined);
    for (const line of [
        summary,
        summary.trimEnd(),
        summary.replaceAll("\n", "\r\n"),
        "Ran 1 test\n\nOK\n",
        "Ran 10 tests in 0s\n\nOK (expected failures=1, skipped=2)\n",
        "Ran 1 test in 0.003s\n\nFAILED (unexpected successes=1)\n",
    ]) {
        const expected = suiteRange(pre + line);
        assert.ok(expected, line);
        assert.equal(suiteProof(slice(line), expected, 3), slice(line).formatted_text);
    }
    assert.equal(suiteProof(slice(), range, 3, 50), undefined);
});

test("conflicting runs, embedded code and malformed counts are not projected", () => {
    for (const bad of [
        raw + raw,
        "  Ran 1 test\n" + raw,
        raw + "OK\n",
        raw + "FAILED (errors=not-available)\n",
        raw + "====== 2 failed in 1s ======\n",
        raw + "test result: ok. 4 passed\n",
        "note\n" + summary,
        pre + "  " + summary,
        raw.replace("tests", "test cases"),
        raw.replace("errors=3", "errors=3, errors=4"),
        raw.replace("errors=3", "unknown=2"),
        raw.replace("FAILED (", "OK ("),
        pre + "Ran 1 test\n\nFAILED (skipped=1)\n",
        raw.replace("\n\n", "\nWARNING\n"),
        raw.replace("skipped=1", "skipped=1) read file"),
        "x".repeat(10 * 1024 * 1024) + raw,
    ])
        assert.equal(suiteRange(bad), undefined);
});

test("a mismatched client response cannot become evidence", () => {
    const sample = slice();
    for (const k of ["line_start", "line_end", "byte_end", "byte_start", "artifact_id", "total_bytes", "seg_id"]) {
        const r = structuredClone(sample);
        r.matches[0][k]++;
        assert.equal(suiteProof(r, range, 3), undefined);
    }
    for (const r of [
        slice(summary.replace("108", "104")),
        slice(summary, 4),
        { ...sample, formatted_text: sample.formatted_text + "unexpected" },
        { ...sample, output_bytes: 1 },
        { ...sample, matches: [...sample.matches, ...sample.matches] },
    ]) {
        assert.equal(suiteProof(r, range, 3), undefined);
    }
});

test("only requests for aggregate results qualify", () => {
    for (const s of [
        question,
        question + "未列出的字段按零计算。",
        "How many tests ran and how many errors in that unittest summary?",
        "这次单元测试一共运行了几项，失败几项？",
        "artifact_id=3 unittest failures total",
    ]) {
        assert.equal(asksForSuite(s, 3), true, s);
    }
    for (const s of [
        "unittest",
        "unittest failures",
        question + " 对比上一次",
        question + " 还要修复代码",
        question + " 查看 test_hello",
        question + " 列出名字",
        question + " 另一个 artifact_id=4",
        question + " artifact_id=4",
        question + " how many passed?",
        question + " # compare",
        question + " 看堆栈",
        question + " https://example.org",
        question + " @verify",
        question + " 查看失败原因",
        question + "\nmore",
        question + " 也要解释为什么失败",
        "pytest summary errors",
        "test total failures",
        question + " 看每一个错误",
    ]) {
        assert.equal(asksForSuite(s, 3), false, s);
    }
});

function harness(answer = async () => slice()) {
    const hooks = new Map(),
        notes = [];
    const state = { session: "s", rows: 0 };
    const api = {
        on(k, v) {
            hooks.set(k, v);
        },
        registerCommand(key, v) {
            assert.equal(key, "az-unittest");
            state.command = v.handler;
        },
    };
    const messages = [
        { role: "user", content: "Read the test suite.", timestamp: 1 },
        {
            role: "toolResult",
            toolName: "bash",
            toolCallId: "c",
            details: { agentzip: { arm: "az_linked", artifact_id: 3 } },
            content: [{ type: "text", text: "wide" }],
        },
        { role: "assistant", content: [{ type: "text", text: "OK." }] },
        { role: "user", content: question, timestamp: 4 },
    ];
    const branch = messages.map((message, i) => ({ id: "e" + i, type: "message", message }));
    const ctx = {
        sessionManager: { getSessionId: () => state.session, getBranch: () => branch },
        ui: { notify: (...args) => notes.push(args) },
    };
    const focus = new UnittestFocus();
    focus.install(api, 4096);
    const client = {
        async query(args) {
            assert.deepEqual(args, {
                mode: "slice",
                artifact_id: 3,
                line_start: 3,
                line_end: 5,
                query: "",
                budget_bytes: 768,
                window_bytes: 512,
            });
            state.rows++;
            return answer();
        },
    };
    focus.remember("s", "c", 3, raw, client, 1);
    return {
        ctx,
        state,
        notes,
        client,
        focus,
        hooks,
        branch,
        messages,
        run: () => hooks.get("context_with_system")({ messages }, ctx),
    };
}

test("request-local copy keeps original history, only reads once, and checks branch entry", async () => {
    const { state, hooks, branch, messages, run } = harness();
    const before = structuredClone(messages);
    const [a, b] = await Promise.all([run(), run()]);
    assert.equal(state.rows, 1);
    assert.deepEqual(a, b);
    assert.deepEqual(messages, before);
    assert.match(a.messages[1].content[0].text, /Shell exit 1/);
    assert.match(a.messages[1].content[0].text, /Ran 108 tests/);
    assert.equal(a.messages[2], messages[2]);
    branch[3].id = "e5";
    assert.equal(await run(), undefined);
    hooks.get("agent_end")();
    assert.ok(await run());
    assert.equal(state.rows, 2);
});

test("invalidated answers cannot leak across sessions, compaction or user turns", async () => {
    for (const invalidate of [
        (h) => (h.state.session = "other"),
        (h) => h.branch.splice(1, 1),
        (h) => h.hooks.get("agent_end")(),
        (h) => h.hooks.get("session_compact")(),
        (h) => h.hooks.get("session_tree")(),
        (h) => h.hooks.get("session_shutdown")(),
        (h) => h.hooks.get("before_agent_start")(),
        (h) => (h.branch.at(-1).id = "new"),
        (h) => h.focus.remember("s", "new", 3, raw, h.client),
        (h) => h.branch.push({ type: "message", message: { role: "toolResult", toolName: "write" } }),
    ]) {
        let resume;
        const h = harness(
            () =>
                new Promise((resolve) => {
                    resume = resolve;
                }),
        );
        const result = h.run();
        invalidate(h);
        resume(slice());
        assert.equal(await result, undefined);
    }
});

test("explicit command needs a recent matching branch and cannot initiate inference", async () => {
    const h = harness();
    await h.state.command("", h.ctx);
    assert.deepEqual(h.notes[0], [slice().formatted_text, "info"]);
    h.branch.push({ type: "message", message: { role: "toolResult", toolName: "bash", toolCallId: "other" } });
    await h.state.command("", h.ctx);
    assert.equal(h.notes[1][1], "warning");
    assert.equal(h.state.rows, 1);
    h.branch.pop();
    await h.state.command("123", h.ctx);
    assert.equal(h.notes[2][1], "warning");
    const bad = harness(() => {
        throw new Error("gone");
    });
    assert.equal(await bad.run(), undefined);
    await bad.state.command("", bad.ctx);
    assert.equal(bad.notes.at(-1)[1], "warning");
});
