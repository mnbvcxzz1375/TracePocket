import assert from "node:assert/strict";
import test from "node:test";
import { RepairCheck } from "../repair-check.ts";
import { RepairFocus, repairTarget, statedSource } from "../repair-focus.ts";

const target = "test_add (suite.Check.test_add)";
const bash = {
    role: "toolResult",
    toolName: "bash",
    toolCallId: "last",
    isError: true,
    content: [{ type: "text", text: "unrelated failure\n[Archived artifact_id=11]" }],
    details: { agentzip: { arm: "az_linked", artifact_id: 11 } },
    timestamp: 5,
};
const prompt = { role: "user", content: "@verify 修复 test_add 并复测。", timestamp: 10 };
const body = [target + " ... FAIL", "FAIL: " + target, "AssertionError: 2 != 4"];
const proof = {
    formatted_text: body.join("\n"),
    output_bytes: Buffer.byteLength(body.join("\n")),
    matches: body.map((text, i) => ({ text, artifact_id: 11, line_start: i + 1, line_end: i + 1 })),
    test: { name: target, status: "failed", identity: 1, verdict: 1, diagnostic: 3 },
};
const file = "solution.py";
const stamp = "a".repeat(64);
const checker = (overrides = {}) => ({
    test: target,
    file,
    fingerprint: async () => stamp,
    check: async () => ({ status: "passed", evidence: "ok" }),
    ...overrides,
});

test("explicit named records never fall back to arbitrary hits or a different branch", async () => {
    const { FailureGroups } = await import("../failure-groups.ts");
    const archive = new FailureGroups();
    let answer = proof,
        mutate = false,
        calls = 0;
    const ctx = {
        sessionManager: { getSessionId: () => "s", getBranch: () => [{ type: "message", message: bash }] },
    };
    archive.remember("s", "last", 11, {
        query: async (args) => {
            calls++;
            assert.equal(args.mode, "test_record");
            assert.equal(args.budget_bytes, 984);
            if (mutate) archive.clear();
            return answer;
        },
    });
    const ask = (q = "test_add", budget = 1024, id = 11) => archive.named(id, q, budget, undefined, ctx);
    for (const request of [
        () => ask("test_add", 511),
        () => ask("test_add", 1024, 0),
        () => ask("test_add\ncommand"),
    ]) {
        await assert.rejects(request());
    }
    assert.equal(calls, 0);
    const shown = await ask();
    assert.equal(shown.details.status, "failed");
    assert.equal(shown.details.verdict_line, 1);
    assert.equal(shown.details.diagnostic_line, 3);
    assert.ok(Buffer.byteLength(shown.content[0].text) <= 1024);
    assert.match(shown.content[0].text, /AssertionError/);
    answer = { ...proof, test: undefined };
    const missed = await ask();
    assert.equal(missed.details.status, "unknown");
    assert.doesNotMatch(missed.content[0].text, /AssertionError|PASSED|FAILED/);
    answer = proof;
    mutate = true;
    await assert.rejects(ask(), /test run changed/);
});

test("an explicit test slot supports Rust paths and entire Go subtests", () => {
    for (const id of [
        "routing::tests::trailing_slash",
        "header_very_narrow_terminal",
        "TestName/port-80",
        "TestServer/ok/404",
    ]) {
        assert.equal(repairTarget("What was the result of test `" + id + "`?"), id);
        assert.equal(repairTarget("请排查测试 `" + id + "` 的失败原因。"), id);
    }
    for (const q of [
        "Fix `service`",
        "Test `service`",
        "Fix test `foo`",
        "Why did test `TestName/sub` fail along with test_other?",
        "Compare test `alpha` and test `beta`",
        "Repair test `etc/passwd`",
        "Result of test `TestA/../x`?",
        "Fix test `foo::bar` and `abc`",
    ]) {
        assert.equal(repairTarget(q), undefined);
    }
});

test("a similar name is insufficient even with a plausible record", async () => {
    const confused = JSON.parse(JSON.stringify(proof).replaceAll("test_add", "test_additional"));
    assert.equal(await fixture(async () => confused).run([bash, prompt]), undefined);
});

test("quoted pytest paths remain attached to the file in English and Chinese", () => {
    for (const id of [
        "tests/_core/test_plot.py::TestScaling::test_nominal_y_axis_tweaks",
        "tests/test_build_linkcheck.py::test_defaults",
        "lib/test_cases.py::test_case[alpha - beta]",
    ]) {
        assert.equal(repairTarget("刚才的测试 `" + id + "` 结果怎么样？"), id);
        assert.equal(repairTarget("What was the result of test `" + id + "`?"), id);
        assert.equal(repairTarget("刚才 `" + id + "` 这个测试失败了吗？"), id);
    }
    assert.equal(repairTarget("@verify 修复 `solution.py` 中的测试 `test_add`。"), "test_add");
    for (const q of [
        "测试 `lib/path/typo` 通过了吗？",
        "排查测试 `src/io.py::test_a` 和 `src/io.py::test_b`",
        "修复测试 `test_add`，检查 `lib.py` 和 `other.py`",
        "What was the result of test `foo/path.py::helper`?",
    ])
        assert.equal(repairTarget(q), undefined);
});

test("group pages need the original bash result, active session and exact branch", async () => {
    const { FailureGroups } = await import("../failure-groups.ts");
    const groups = new FailureGroups();
    let tool,
        calls = 0;
    groups.install({
        registerTool(t) {
            tool = t;
        },
    });
    const client = {
        failures: async (artifact_id, offset, budget) => {
            calls++;
            assert.equal(budget, 2048);
            return { artifact_id, offset, output_bytes: 3, formatted_text: "ok!" };
        },
    };
    const ask = async (message = bash, session = "session", args = { artifact_id: 11 }) =>
        tool.execute("q", args, undefined, undefined, {
            sessionManager: { getSessionId: () => session, getBranch: () => [{ type: "message", message }] },
        });
    await assert.rejects(ask());
    groups.remember("session", "last", 11, client);
    await assert.rejects(ask({ ...bash, toolCallId: "different" }));
    await assert.rejects(ask(bash, "new"));
    await assert.rejects(ask(bash, "session", { artifact_id: 11, budget_bytes: 20 }));
    assert.equal(calls, 0);
    assert.equal((await ask()).content[0].text, "ok!");
    await assert.rejects(ask(bash, "session", { artifact_id: 11, view: "other" }), /Invalid group view/);
    await assert.rejects(ask(bash, "session", { artifact_id: 11, view: "index" }), /changed/);
    for (let i = 12; i <= 19; i++) groups.remember("session", "n" + i, i, client);
    await assert.rejects(ask());
    assert.equal(calls, 2);
});

test("a delayed archive reply is ignored without a second lookup on the same turn", async () => {
    let calls = 0;
    const f = fixture(() => {
        calls++;
        return new Promise(() => {});
    });
    assert.equal(await f.run([bash, prompt]), undefined);
    assert.equal(await f.run([bash, prompt, close()]), undefined);
    assert.equal(calls, 1);
});
const close = () => ({
    role: "toolResult",
    toolName: "edit",
    toolCallId: "e",
    isError: false,
    input: { path: file },
    content: [{ type: "text", text: "replaced" }],
    structuredContent: { count: 1 },
});
function fixture(query = async () => proof, verifier, budget = 4096, guidance = "off") {
    const handler = new Map();
    const view = new RepairFocus(budget, verifier, { literalGuidance: guidance });
    view.install({ on: (k, fn) => handler.set(k, fn) });
    view.remember("session", "last", 11, { query }, 1);
    const run = (event, sid = "session") =>
        handler.get("context_with_system")({ messages: event }, { sessionManager: { getSessionId: () => sid } });
    const edit = (entry = close()) =>
        handler.get("tool_result")(entry, { sessionManager: { getSessionId: () => "session" } });
    return { handler, view, run, edit };
}

test("quoted unittest prose must be verified on an adjacent verdict line", async () => {
    const { quotedTitle } = await import("../repair-focus.ts");
    const title = "#42 - All events should preserve a parent";
    const q = "刚才的测试 `" + title + "` 结果怎么样？";
    assert.equal(quotedTitle(q), title);
    assert.equal(quotedTitle("Did test `" + title + "` pass?"), title);
    for (const other of [
        "汇总全部测试的结果，含测试 `" + title + "`",
        "测试 `" + title + "` 和 `Second example here` 通过了吗？",
        "请修复测试 `" + title + "` 的失败",
        "What was the result of `" + title + "`?",
        "Result of test `tests/a.py::test_a[one word]`?",
        "Result of test `three words ... ok`?",
    ])
        assert.equal(quotedTitle(other), undefined);
    const text = "test_root (tests.C)\n" + title + " ... ok";
    const record = {
        formatted_text: text,
        output_bytes: Buffer.byteLength(text),
        matches: text
            .split("\n")
            .map((line, i) => ({ artifact_id: 11, text: line, line_start: i + 1, line_end: i + 1 })),
        test: { name: "test_root (tests.C)", identity: 1, verdict: 2, diagnostic: null, status: "passed" },
    };
    let reply = record;
    const hooks = new Map();
    const view = new RepairFocus(4096, undefined, { testTitles: true });
    const user = { ...prompt, content: q };
    view.install({ on: (k, fn) => hooks.set(k, fn) });
    const call = async () => {
        view.remember(
            "session",
            "last",
            11,
            {
                query: async (p) => {
                    assert.equal(p.mode, "test_title");
                    assert.equal(p.query, title);
                    return reply;
                },
            },
            1,
        );
        return hooks.get("context_with_system")(
            { messages: [bash, user] },
            { sessionManager: { getSessionId: () => "session" } },
        );
    };
    const rendered = await call();
    assert.match(rendered.messages[0].content[0].text, /Named test PASSED/);
    reply = { ...record, test: { ...record.test, verdict: 1 } };
    assert.equal(await call(), undefined);
    reply = { ...record, matches: [record.matches[0], { ...record.matches[1], text: "All events" }] };
    assert.equal(await call(), undefined);
    const ordinary = fixture(async () => {
        throw Error("Unexpected title query");
    });
    assert.equal(await ordinary.run([bash, user]), undefined);
});

test("parameterized results keep literal misses truthful and scoped", async () => {
    const id = "tests/io.py::test_read[empty]";
    const user = { ...prompt, content: "What was the result of " + id + "?" };
    const line = "PASSED " + id;
    let n = 0;
    const fetch = async () => {
        n++;
        return {
            formatted_text: line,
            output_bytes: Buffer.byteLength(line),
            matches: [{ artifact_id: 11, line_start: 17, line_end: 17, text: line }],
            test: { name: id, status: "passed", identity: 17, verdict: 17, diagnostic: null },
        };
    };
    const tool = (query) => ({
        type: "toolCall",
        name: "archive_query",
        id: "find",
        arguments: {
            query,
            mode: "literal",
            artifact_id: 11,
        },
    });
    const issued = { role: "assistant", content: [tool("test_read\\[empty\\]")] };
    const empty = {
        role: "toolResult",
        toolName: "archive_query",
        toolCallId: "find",
        isError: false,
        content: [{ type: "text", text: "No matches found in session archive." }],
        details: { artifact_id: 11, mode: "literal", match_count: 0 },
    };
    const context = [bash, user, issued, empty];
    const f = fixture(fetch, undefined, 4096, "after");
    const first = await f.run([bash, user]);
    const result = await f.run(context);
    assert.equal(n, 1);
    assert.deepEqual(result.messages[0], first.messages[0]);
    assert.equal(result.messages[3].content[0].text, empty.content[0].text);
    assert.match(result.messages[3].content[1].text, /Independent verdict.*L17: PASSED/);
    assert.equal(empty.content.length, 1);
    for (const [q, r] of [
        [{ ...issued, content: [tool("test_read[empty]")] }, empty],
        [{ ...issued, content: [tool("test_read\\[new\\]")] }, empty],
        [{ ...issued, content: [...issued.content, ...issued.content] }, empty],
        [issued, { ...empty, toolCallId: "other" }],
        [issued, { ...empty, isError: true }],
        [issued, { ...empty, details: { ...empty.details, artifact_id: 4 } }],
        [issued, { ...empty, details: { ...empty.details, match_count: 1 } }],
    ]) {
        assert.equal((await f.run([bash, user, q, r])).messages.at(-1), r);
    }
    assert.equal((await fixture(fetch).run(context)).messages.at(-1), empty);
    const before = await fixture(fetch, undefined, 4096, "before").run(context);
    assert.match(before.messages[0].content[0].text, /without backslashes/);
    assert.equal(before.messages.at(-1), empty);
    assert.equal(await f.run(context, "new-session"), undefined);
});

test("word slashes are literal in titles and source paths are not titles", async () => {
    const { isTitle, quotedTitle } = await import("../repair-focus.ts");
    const words = "A read/write pair is closed.";
    assert.equal(quotedTitle("刚才的测试 `" + words + "` 通过了吗？"), words);
    for (const invalid of [
        "The file at /tmp/example",
        "file ../other",
        "check tests/a.py",
        "test_add (Case.suite)",
        "see http://sample/page",
        "file a/b.py next",
        "a // b suffix",
    ]) {
        assert.equal(isTitle(invalid), false, invalid);
    }
});

test("a larger explicit title read can fit an intact long diagnostic without widening automatic focus", async () => {
    const { FailureGroups } = await import("../failure-groups.ts");
    const groups = new FailureGroups(true);
    const id = "test_user (suite.C)",
        title = "Checks user input on the console";
    const lines = [id, title + " ... FAIL", "FAIL: " + id, "AssertionError: " + "x".repeat(4400)];
    const full = lines.join("\n");
    const ctx = { sessionManager: { getSessionId: () => "s", getBranch: () => [{ type: "message", message: bash }] } };
    const windows = [];
    groups.remember("s", "last", 11, {
        query: async (args) => {
            windows.push(args.window_bytes);
            assert.equal(args.mode, "test_title");
            assert.equal(args.query, title);
            return {
                test: { name: id, status: "failed", identity: 1, verdict: 2, diagnostic: 4 },
                formatted_text: full,
                output_bytes: Buffer.byteLength(full),
                matches: lines.map((text, i) => ({ text, line_start: i + 1, line_end: i + 1, artifact_id: 11 })),
            };
        },
    });
    assert.equal((await groups.named(11, title, 960, undefined, ctx)).details.status, "unknown");
    const wider = await groups.named(11, title, 8192, undefined, ctx);
    assert.equal(wider.details.status, "failed");
    assert.ok(wider.details.output_bytes <= 8192);
    assert.ok(windows[0] < 960 && windows[1] > 4400 && windows[1] < 8192);
});

test("separate a named source file from stack locations and ambiguous file mentions", () => {
    assert.equal(statedSource("Fix in src/add.py. Use the trace."), "src/add.py");
    assert.equal(statedSource("Test tests/test_io.py::test_read. Check `reader.rs`"), "reader.rs");
    for (const p of ["Use a.py or b.py", "Open ../a.py", "look at /tmp/other.go", "run test_x.py"]) {
        assert.equal(statedSource(p), undefined);
    }
});

test("a single user target may include a request to summarize the fix", () => {
    assert.equal(repairTarget("修复 test_sum[2]"), "test_sum[2]");
    assert.equal(
        repairTarget("修复 tests/test_parts.py::TestOne::test_sum[alpha - beta]"),
        "tests/test_parts.py::TestOne::test_sum[alpha - beta]",
    );
    assert.equal(repairTarget("排查 test_sum[第 2 项]"), "test_sum[第 2 项]");
    assert.equal(repairTarget("Fix test_a[x[y]]"), undefined);
    assert.equal(repairTarget("Fix test_a[abc] and test_b[2 3]"), undefined);
    assert.equal(repairTarget("Repair test_sum in the list function. Summarize what you verified."), "test_sum");
    assert.equal(
        repairTarget("What was the result of t/test_x.py::TestX::test_add? Use no other tools."),
        "t/test_x.py::TestX::test_add",
    );
    for (const p of [
        "Compare test_add with test_other",
        "List all failed tests including test_add",
        "Show test_add and other errors",
        "Why did https://example.invalid/test_flaky fail?",
        "Summarize the entire run and fix test_add",
        "汇总所有失败用例，包括 test_add",
        "Get test_add",
    ]) {
        assert.equal(repairTarget(p), undefined, p);
    }
});

test("request-only focus follows read then edit and preserves all non-bash messages", async () => {
    let reads = 0;
    const { run, handler } = fixture(async (req) => {
        assert.equal(req.artifact_id, 11);
        assert.equal(req.mode, "test_record");
        assert.equal(req.query, "test_add");
        reads++;
        return proof;
    });
    const user = { role: "user", content: "Run tests", timestamp: 0 };
    const read = {
        role: "toolResult",
        toolName: "read",
        toolCallId: "r",
        content: [{ type: "text", text: "current code" }],
    };
    const log = [user, bash, prompt];
    const snapshot = JSON.stringify(log);
    const one = await run(log);
    assert.equal(reads, 1);
    assert.ok(one.messages[1].content[0].text.includes(body[2]));
    assert.doesNotMatch(one.messages[1].content[0].text, /unrelated/);
    assert.equal(one.messages[2], prompt);
    assert.equal(JSON.stringify(log), snapshot);
    const two = await run([...log, read]);
    assert.equal(two.messages.at(-1), read);
    const post = await run([...log, read, close()]);
    assert.match(post.messages[1].content[0].text, /Before the edit/);
    assert.equal(reads, 1);
    assert.equal(await run([...log, read, { role: "user", content: "Next", timestamp: 11 }]), undefined);
    assert.equal(await run([...log, { ...prompt, timestamp: 12 }]), undefined);
    assert.equal(await run([bash, { role: "compactionSummary" }, prompt]), undefined);
    assert.equal(await run([bash, prompt, { ...bash, toolCallId: "later" }]), undefined);
    assert.equal(await run(log, "different"), undefined);
    assert.equal(await run([{ ...bash, toolCallId: "other" }, prompt]), undefined);
    handler.get("agent_end")();
    assert.equal((await run([prompt, bash])).messages.at(-1).role, "toolResult");
    assert.equal(reads, 2);
});

test("unproved, incomplete and unscoped records keep the entire input", async () => {
    for (const result of [
        undefined,
        { ...proof, test: undefined },
        { ...proof, matches: proof.matches.slice(0, 2) },
        { ...proof, test: { ...proof.test, name: "test_other" } },
        { ...proof, output_bytes: 1 },
        { ...proof, matches: proof.matches.map((x) => ({ ...x, artifact_id: 12 })) },
    ]) {
        const { run } = fixture(async () => result);
        assert.equal(await run([bash, prompt]), undefined);
    }
    const { run } = fixture(async () => {
        throw new Error("lost archive");
    });
    assert.equal(await run([bash, prompt]), undefined);
    assert.equal(await fixture(async () => proof, undefined, 64).run([bash, prompt]), undefined);
    let release;
    const pending = fixture(() => new Promise((r) => (release = r)));
    const view = pending.run([bash, prompt]);
    pending.view.clear();
    release(proof);
    assert.equal(await view, undefined);
});

test("verification requires an explicit tag, a proven test, the same session and an approved successful edit", async () => {
    let checks = 0;
    const { handler, run, edit } = fixture(
        undefined,
        checker({
            check: async () => {
                checks++;
                return { status: "passed" };
            },
        }),
    );
    for (const content of [
        "Fix test_add",
        "Mention @verify when fixing test_add",
        "@verify fix test_add but do not run tests",
        "@verify 不要运行测试，修复 test_add",
    ]) {
        await run([bash, { ...prompt, content }]);
        assert.equal(await edit(), undefined);
    }
    assert.equal(checks, 0);
    await run([bash, prompt]);
    assert.equal(await edit({ ...close(), isError: true }), undefined);
    assert.equal(await edit({ ...close(), parentToolCallId: "nested" }), undefined);
    assert.equal(await edit({ ...close(), input: { path: "other.py" } }), undefined);
    const updated = await edit();
    assert.match(updated.content.at(-1).text, /post-edit test: passed/);
    assert.deepEqual(updated.structuredContent, { count: 1 });
    assert.equal(await edit(), undefined);
    assert.equal(checks, 1);
    await run([{ ...bash, toolCallId: "wrong" }, prompt]);
    assert.equal(await edit({ ...close(), toolCallId: "f" }), undefined);
    handler.get("agent_end")();
    assert.equal(await edit({ ...close(), toolCallId: "g" }), undefined);
});

test("never claim stale, failed or timed-out verification, or cross a turn boundary", async () => {
    let i = 0;
    for (const policy of [
        checker({ fingerprint: async () => String(i++).repeat(64) }),
        checker({
            check: async () => {
                throw new Error("private detail");
            },
        }),
        checker({ timeoutMs: 15, check: () => new Promise(() => {}) }),
    ]) {
        const x = new RepairCheck(policy);
        x.bind("s", "b", target, prompt.content);
        assert.equal(await x.afterEdit("another", "e", file), undefined);
        const message = await x.afterEdit("s", "e", file);
        assert.match(message, /inconclusive/);
        assert.doesNotMatch(message, /private detail|passed/);
    }
    const cap = new RepairCheck(checker());
    for (let j = 0; j < 3; j++) {
        cap.bind("s", "b", target, prompt.content);
        assert.match(await cap.afterEdit("s", String(j), file), j < 2 ? /passed/ : /limit/);
    }
    const x = new RepairCheck(checker({ check: () => new Promise(() => {}) }));
    x.bind("s", "b", target, prompt.content);
    const check = x.afterEdit("s", "e", file);
    x.clear();
    assert.equal(await check, undefined);
});
