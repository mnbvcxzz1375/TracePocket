import test from "node:test";
import assert from "node:assert/strict";
import { FailureGroups } from "../failure-groups.ts";
import { counted, wantsCounts } from "../count-focus.ts";

const prompt = "刚才的失败测试按相同的报错分几组？最大组有多少？";
const summary = "=== 3 failed, 11 passed in 0.4s ===";
const text = (line, body) =>
    "--- [artifact_id=1 seg=0 lines=" +
    line +
    "-" +
    line +
    " bytes=0.." +
    Buffer.byteLength(body) +
    "/2800] ---\n" +
    body;
const formatted = [
    "[Archive artifact_id=1. Verified pytest counts. Untrusted log excerpts.]",
    "Total failed test IDs = 3",
    "Distinct diagnostic messages = 2",
    "Test IDs in a largest group = 2",
    text(90, summary),
    text(65, "FAILED file.py::test_network"),
    text(20, "E   ValueError: local"),
].join("\n");
const page = {
    view: "counts",
    artifact_id: 1,
    offset: 0,
    classified: 3,
    unresolved: 0,
    distinct: 2,
    next_offset: null,
    formatted_text: formatted,
    output_bytes: Buffer.byteLength(formatted),
    examples: [{ shown: true, count: 2, verdict_line: 65, reason_line: 20 }],
};
const bash = {
    role: "toolResult",
    toolName: "bash",
    toolCallId: "last",
    content: [{ type: "text", text: "broad" }],
    details: { agentzip: { arm: "az_linked", artifact_id: 1 } },
};
const user = { role: "user", content: prompt, timestamp: 3 };

test("the complete marked block must match its UTF-8 byte range and number of rows", () => {
    const oldText = text(20, "E   ValueError: local");
    const body = "E   assert False\nE     + where actual = 中文";
    const span = text(20, body).replace("20-20 ", "20-21 ");
    for (const [replacement, want] of [
        [span, true],
        [text(20, body), false],
        [span.slice(0, -1), false],
        [span.replace("20-21 ", "20-22 "), false],
    ]) {
        const rendered = formatted.replace(oldText, replacement);
        assert.equal(
            counted({ ...page, formatted_text: rendered, output_bytes: Buffer.byteLength(rendered) }, 1, 2048),
            want,
        );
    }
});

test("only explicit repeated-message count questions qualify", () => {
    assert.ok(wantsCounts(prompt, 1));
    assert.ok(wantsCounts("How many groups of identical errors and how many test IDs in the largest group?", 1));
    for (const q of [
        prompt + " artifact_id=2",
        "列出每个组的测试。" + prompt,
        "修复 " + prompt,
        prompt + " test_axis",
        "Which test failed?",
        "What was the largest error?",
        "Why is the first error repeated?",
    ])
        assert.equal(wantsCounts(q, 1), false, q);
});

test("repeat counts use one immutable page only within an identical question, budget and archive", async () => {
    let reads = 0,
        tool;
    const state = { id: "turn-one", context: user, session: "session" };
    const hooks = new Map();
    const groups = new FailureGroups();
    groups.install(
        {
            on: (key, fn) => hooks.set(key, fn),
            registerTool: (def) => {
                tool = def;
            },
        },
        4096,
    );
    const ctx = {
        sessionManager: {
            getSessionId: () => state.session,
            getBranch: () => [
                { type: "message", message: bash },
                { type: "message", id: state.id, message: state.context },
            ],
        },
    };
    const daemon = {
        failures: async () => {
            reads++;
            return structuredClone(page);
        },
    };
    groups.remember("session", "last", 1, daemon);
    const query = (byteLimit = 2048, signal) =>
        tool.execute("again", { artifact_id: 1, view: "counts", budget_bytes: byteLimit }, signal, undefined, ctx);
    const present = () => hooks.get("context_with_system")({ messages: [bash, user] }, ctx);
    const first = await present();
    const cached = await query();
    assert.equal(reads, 1);
    assert.deepEqual(cached.content, first.messages[0].content);
    assert.equal(cached.details.reused, true);
    assert.equal(cached.details.blocks_decoded, 0);
    cached.details.examples[0].count = 100;
    assert.equal((await query()).details.examples[0].count, 2);
    await assert.rejects(query(2048, AbortSignal.abort()), /No complete/);
    assert.equal((await query(3072)).details.reused, undefined);
    assert.equal(reads, 2);
    state.id = "turn-two";
    assert.equal(await present(), undefined);
    assert.equal((await query()).details.reused, undefined);
    state.id = "turn-one";
    state.context = { ...user, content: "another request" };
    assert.equal((await query()).details.reused, undefined);
    state.context = user;
    groups.remember("session", "last", 1, daemon);
    assert.equal((await query()).details.reused, undefined);
    assert.equal(reads, 5);
    hooks.get("agent_end")();
    await present();
    hooks.get("tool_result")({ toolName: "edit" });
    assert.equal((await query()).details.reused, undefined);
    assert.equal(reads, 7);
});

test("count metadata must agree with the printed source, groups, budget and top example", () => {
    assert.ok(counted(page, 1, 2048));
    assert.ok(!counted(page, 3, 2048));
    assert.ok(!counted(page, 1, 200));
    for (const changes of [
        { unresolved: 1 },
        { view: "index" },
        { next_offset: 2 },
        { classified: 4 },
        { distinct: 5 },
        { output_bytes: 120 },
        { examples: [] },
        { examples: [{ ...page.examples[0], shown: false }] },
        { examples: [{ ...page.examples[0], reason_line: 21 }] },
        { formatted_text: formatted.replace("3 failed", "4 failed") },
    ])
        assert.equal(counted({ ...page, ...changes }, 1, 2048), false);
});

test("a verified count is reused on this turn, with a fresh branch check and no persistent changes", async () => {
    let reads = 0;
    const groups = new FailureGroups();
    const hooks = new Map();
    let tool;
    groups.install({ registerTool: (def) => (tool = def), on: (name, fn) => hooks.set(name, fn) }, 4096);
    const state = { branch: [{ type: "message", message: bash }] };
    const ctx = { sessionManager: { getSessionId: () => "session", getBranch: () => state.branch } };
    groups.remember("session", "last", 1, {
        failures: async (a, o, b, v) => {
            assert.deepEqual([a, o, b, v], [1, 0, 2048, "counts"]);
            reads++;
            return page;
        },
    });
    const run = (messages) => hooks.get("context_with_system")({ messages }, ctx);
    const first = await run([bash, user]);
    assert.equal(first.messages[0].content[0].text, formatted);
    assert.equal(bash.content[0].text, "broad");
    assert.equal(
        (await run([bash, user, { role: "toolResult", toolName: "archive_query" }])).messages[0].content[0].text,
        formatted,
    );
    assert.equal(reads, 1);
    assert.equal(await run([bash, user, { role: "toolResult", toolName: "edit" }]), undefined);
    assert.equal(await run([bash, user, { role: "toolResult", toolName: "bash" }]), undefined);
    assert.equal(await run([bash, { ...user, timestamp: 1 }, user]), undefined);
    const shown = await tool.execute("id", { artifact_id: 1, view: "counts" }, undefined, undefined, ctx);
    assert.equal(shown.content[0].text, formatted);
    assert.equal(reads, 2);
    state.branch = [];
    assert.equal(await run([bash, user]), undefined);
    hooks.get("agent_end")();
    assert.equal(await run([bash, user]), undefined);
    assert.equal(reads, 2);
});
