import test from "node:test";
import assert from "node:assert/strict";
import { installTrialEdit } from "../trial-edit.ts";

const original = "def add(a, b):\n    return a - b\n";
const goal = "@verify Repair test_add in solution.py if it fails.";
const good = original.replace("a - b", "a + b");

function mount(overrides = {}, options = {}) {
    const hooks = new Map();
    const state = { text: original, rev: 1, writes: 0, probes: [], prompt: goal, session: "s", userId: "user-1" };
    const ctx = {
        cwd: process.cwd(),
        sessionManager: {
            getSessionId: () => state.session,
            getBranch: () => [
                { id: state.userId, type: "message", message: { role: "user", content: state.prompt } },
            ],
        },
    };
    let edit;
    const host = {
        cwd: ctx.cwd,
        file: "solution.py",
        test: "test_add",
        async read() {
            return { text: state.text, revision: String(state.rev), deterministicInputs: state.scope };
        },
        async probe(text) {
            state.probes.push(text);
            return { status: text === good ? "passed" : "failed", evidence: "test evidence" };
        },
        async commitIfCurrent(before, value) {
            if (before.revision !== String(state.rev) || before.text !== state.text) return false;
            state.text = value;
            state.rev++;
            state.writes++;
            return true;
        },
        ...overrides,
    };
    const receipts = installTrialEdit(
        {
            on: (name, fn) => hooks.set(name, fn),
            registerTool: (def) => {
                edit = def;
            },
        },
        host,
        options,
    );
    const start = (prompt = goal, kind = "user") => {
        state.prompt = prompt;
        hooks.get("before_agent_start")({ messageType: kind, prompt }, ctx);
    };
    start();
    const run = (value = "a + b", id = "one", path = host.file, signal = undefined) =>
        edit.execute(id, { path, edits: [{ oldText: "a - b", newText: value }] }, signal, undefined, ctx);
    return { run, start, hooks, state, edit, ctx, receipts, host };
}

test("only an identical deterministic candidate can reuse a rejection", async () => {
    const { state, run } = mount();
    state.scope = "fixed";
    await assert.rejects(run("a * b"), /did not pass/);
    await assert.rejects(run("a * b", "two"), /already failed.*No new test/);
    assert.equal(state.probes.length, 2);
    assert.equal(state.writes, 0);
    for (const change of ["rev", "scope", "text", "unstable"]) {
        const f = mount();
        if (change !== "unstable") f.state.scope = "fixed";
        await assert.rejects(f.run("a * b"), /did not pass/);
        if (change === "rev") f.state.rev++;
        if (change === "scope") f.state.scope = "other";
        if (change === "text") f.state.text += "# new\n";
        await assert.rejects(f.run("a * b", "two"), /did not pass/);
        assert.equal(f.state.probes.length, 4);
    }
});

test("reports a host-confirmed write once, outside the assistant history", async () => {
    const seen = [];
    const f = mount({}, { onOutcome: (r) => seen.push(r) });
    const messages = f.ctx.sessionManager.getBranch();
    await f.run();
    const reads = f.state.probes.length;
    f.hooks.get("agent_end")({ messages: [{ role: "assistant", content: "I did not change anything." }] }, f.ctx);
    f.hooks.get("agent_end")({}, f.ctx);
    assert.deepEqual(seen, [{ status: "confirmed", attempts: 1 }]);
    assert.ok(Object.isFrozen(seen[0]));
    assert.equal(f.state.probes.length, reads);
    assert.deepEqual(f.ctx.sessionManager.getBranch(), messages);
    await assert.rejects(f.run("a + b", "later"), /Use @verify/);
});

test("reply-only, rejected proposal, passing source and lost acknowledgements remain distinguishable", async () => {
    for (const [kind, host, target, expected] of [
        ["no proposal", {}, undefined, "no_edit"],
        ["failed check", {}, "a * b", "not_applied"],
        ["already passing", { probe: async () => ({status:"passed"}) }, "a + b", "already_passing"],
        ["declined", { commitIfCurrent: async () => false }, "a + b", "not_applied"],
        ["throw", { commitIfCurrent: async () => { throw new Error("lost"); } }, "a + b", "unconfirmed"],
        ["no visible write", { commitIfCurrent: async () => true }, "a + b", "unconfirmed"],
    ]) {
        const seen = [];
        const f = mount(host, { onOutcome(r) { seen.push(r); } });
        const body = { tools: [{type:"function",function:{name:"edit"}}] };
        assert.equal(f.hooks.get("before_provider_request")({payload:body},f.ctx), undefined);
        assert.equal(f.hooks.get("tool_call")({toolName:"read"},f.ctx),undefined);
        if (target) await assert.rejects(f.run(target));
        f.hooks.get("agent_end")({ messages: [{role:"assistant",content:"I fixed the file."}] }, f.ctx);
        assert.deepEqual(seen, [{status:expected, attempts:target ? 1 : 0}],kind);
    }
});

test("a successful-looking write without a new revision is unconfirmed", async () => {
    const seen = [];
    const f = mount({ commitIfCurrent: async (_old, text) => {
        f.state.text=text;
        return true;
    } }, {onOutcome: r => seen.push(r)});
    await assert.rejects(f.run(), /could not be confirmed/);
    f.hooks.get("agent_end")({},f.ctx);
    assert.deepEqual(seen,[{status:"unconfirmed",attempts:1}]);
    assert.equal(f.state.text,good);
});

test("a report is bound to a single original request, even when its text is repeated", async () => {
    for (const reason of ["id","session","question","cancel","new","branch","file","no binding"]) {
        const seen = [];
        const f = mount({}, { limitIssued:true, onOutcome:r=>seen.push(r) });
        if (reason !== "no binding") f.hooks.get("before_provider_request")({payload:{}},f.ctx);
        if (reason==="id") f.state.userId="other";
        if (reason==="session") f.state.session="other";
        if (reason==="question") f.state.prompt+=" more";
        if (reason==="cancel") f.hooks.get("session_shutdown")();
        if (reason==="new") f.start("@verify Just read solution.py to explain test_add.");
        if (reason==="branch") f.hooks.get("session_tree")();
        if (reason==="file") f.host.file="other.py";
        f.hooks.get("agent_end")({},f.ctx);
        assert.deepEqual(seen,[],reason);
    }
});

test("a faulty outcome consumer cannot reopen a lease or change a verified edit",async()=>{
    for (const observer of [()=>{throw new Error("display")},async()=>{throw new Error("display")}]) {
        const f=mount({},{onOutcome:observer});
        await assert.rejects(f.run("a * b"));
        await f.run("a + b","second");
        f.hooks.get("agent_end")({},f.ctx);
        assert.equal(f.state.text,good);
        await assert.rejects(f.run("a + b","third"),/Use @verify/);
    }
});

test("a receipt requires a confirmed write, a stable test version and a fresh matching snapshot", async () => {
    const f = mount();
    f.state.scope = "v2";
    const ask = async (options) => f.receipts.previousPass(f.ctx, await f.host.read(), options);
    assert.equal(await ask(), undefined);
    await f.run();
    assert.deepEqual(await ask(), { status: "passed", reused: true, file: "solution.py", test: "test_add" });
    assert.equal(await ask({ force: true }), undefined);
    assert.equal(await ask({ signal: AbortSignal.abort() }), undefined);
    for (const key of ["text", "rev", "scope", "userId", "session", "prompt"]) {
        const old = f.state[key];
        f.state[key] = "other";
        assert.equal(await ask(), undefined);
        f.state[key] = old;
    }
    f.hooks.get("agent_end")();
    assert.equal(await ask(), undefined);
    const normal = mount();
    await normal.run();
    assert.equal(normal.receipts.previousPass(normal.ctx, await normal.host.read()), undefined);
});

test("an inconclusive result or lost acknowledgement is never reusable", async () => {
    let calls = 0;
    const ambiguous = mount({ probe: async () => ({ status: ++calls === 1 ? "failed" : "inconclusive" }) });
    ambiguous.state.scope = "known";
    await assert.rejects(ambiguous.run(), /did not pass/);
    await assert.rejects(ambiguous.run("a + b", "two"), /did not pass/);
    assert.equal(calls, 3);
    const lost = mount({ commitIfCurrent: async () => true });
    lost.state.scope = "known";
    await assert.rejects(lost.run(), /could not be confirmed/);
    assert.equal(lost.receipts.previousPass(lost.ctx, await lost.host.read()), undefined);
});

test("a failed candidate never reaches the file; retry from the original text succeeds once", async () => {
    const { run, state } = mount();
    await assert.rejects(run("a * b"), /did not pass/);
    assert.equal(state.text, original);
    assert.equal(state.writes, 0);
    const applied = await run("a + b", "two");
    assert.match(applied.content.at(-1).text, /Change applied/);
    assert.equal(state.text, good);
    assert.equal(state.probes.length, 4);
    assert.equal(state.writes, 1);
    await assert.rejects(run("a + b", "three"), /limit/);
    assert.equal(state.writes, 1);
});

test("two scalar fields cannot expand write scope or bypass the native matcher", async () => {
    const { edit, state, ctx } = mount({}, { replacementInput: true });
    assert.deepEqual(Object.keys(edit.parameters.properties), ["oldText", "newText"]);
    const run = (id, input) => edit.execute(id, input, undefined, undefined, ctx);
    const exact = { oldText: "a - b", newText: "a + b" };
    for (const x of [
        { ...exact, path: "solution.py" },
        { ...exact, path: "elsewhere.py" },
        { oldText: " ", newText: "a+b" },
    ]) {
        await assert.rejects(run("invalid", x), /single nonempty/);
    }
    assert.equal(state.probes.length, 0);
    await assert.rejects(run("first", { oldText: "absent", newText: "a+b" }), /exact text|not match/i);
    assert.equal(state.writes, 0);
    await run("second", exact);
    assert.equal(state.writes, 1);
    assert.equal(state.text, good);
});

test("unversioned test results cannot authorize a later candidate", async () => {
    let currentChecks = 0;
    const f = mount({
        async probe(text) {
            if (text === original) return { status: ++currentChecks === 1 ? "failed" : "passed" };
            return { status: text === good ? "passed" : "failed" };
        },
    });
    await assert.rejects(f.run("a * b"), /did not pass/);
    await assert.rejects(f.run("a + b", "new"), /already passes/);
    assert.equal(currentChecks, 2);
    assert.equal(f.state.writes, 0);
    assert.equal(f.state.text, original);
});

test("a single read reminder is scoped to the provider copy and cannot authorize an edit", async () => {
    const { hooks, state, ctx, start } = mount({}, { remindAfterRead: true });
    const note = hooks.get("context_with_system");
    const mark = hooks.get("tool_result");
    const user = { role: "user", content: goal };
    const output = {
        role: "toolResult",
        toolName: "read",
        toolCallId: "read-0",
        content: [{ type: "text", text: original }],
    };
    const turn = { messages: [user, output] };
    const read = { ...output, input: { path: "solution.py" } };
    for (const variation of [{ input: { path: "elsewhere" } }, { parentToolCallId: "parent" }, { isError: true }]) {
        mark({ ...read, ...variation }, ctx);
        assert.equal(note(turn, ctx), undefined);
    }
    mark(read, ctx);
    assert.match(note(turn, ctx).messages.at(-1).content.at(-1).text, /Source read/);
    assert.equal(output.content.length, 1);
    assert.equal(note({ messages: [...turn.messages, { ...output, toolCallId: "read-2" }] }, ctx), undefined);
    assert.equal(note({ messages: [{ ...user, content: "read" }, output] }, ctx), undefined);
    state.session = "s2";
    assert.equal(note(turn, ctx), undefined);
    start("Please read solution.py");
    mark(read, ctx);
    assert.equal(note(turn, ctx), undefined);
    assert.equal(state.writes, 0);
    assert.equal(state.probes.length, 0);
});

test("a passing file, unknown status and a conflicting revision all prevent mutation", async () => {
    const ok = mount();
    ok.state.text = good;
    await assert.rejects(ok.run(), /already passes/);
    assert.equal(ok.state.writes, 0);
    const unknown = mount({ probe: async () => ({ status: "inconclusive" }) });
    await assert.rejects(unknown.run(), /could not be confirmed/);
    let rev = 0;
    const changed = mount({ read: async () => ({ text: original, revision: String(++rev) }) });
    await assert.rejects(changed.run(), /changed during/);
    assert.equal(changed.state.writes, 0);
    const rejected = mount({ commitIfCurrent: async () => false });
    await assert.rejects(rejected.run(), /host declined/);
    assert.equal(rejected.state.writes, 0);
    const unconfirmed = mount({ commitIfCurrent: async () => true });
    await assert.rejects(unconfirmed.run(), /could not be confirmed/);
});

test("a trusted bound host cannot be armed by an unrelated request or branch", async () => {
    const { run, start, state, hooks } = mount();
    for (const prompt of [
        "Repair test_add",
        "@verify fix test_other",
        "@verify fix test_add but do not run tests",
        "@verify compare test_add and test_new",
        "Mention @verify and fix test_add",
        "@verify fix test_add in other.py",
        "@verify fix test_add in solution.py and other.py",
        "@verify fix test_add",
        "@verify status of test_add in solution.py",
        "@verify do not fix test_add in solution.py",
        "@verify 只读，请勿修复 solution.py 的 test_add",
        "@verify 请解释 solution.py 中 test_add 的修复方案，先别动文件。",
        "@verify 给我看 test_add 的修复方案，暂时不要改 solution.py。",
        "@verify 仅分析如何修复 solution.py 里的 test_add。",
        "@verify 修复 test_add 前先给出建议，未经确认不要写 solution.py。",
        "@verify How would you fix test_add in solution.py?",
        "@verify Suggest a fix for test_add in solution.py. No edits.",
        "@verify Show a patch for solution.py and test_add without touching the file.",
        "@verify Fix test_add in solution.py, dry run only.",
    ]) {
        start(prompt);
        await assert.rejects(run(), /host-approved/);
    }
    assert.equal(state.probes.length, 0);
    assert.equal(state.writes, 0);
    start(goal, "custom");
    await assert.rejects(run(), /host-approved/);
    start();
    await assert.rejects(run("a + b", "a", "../other.py"), /host-approved/);
    state.prompt = "different";
    await assert.rejects(run(), /request changed/);
    state.prompt = goal;
    state.session = "s2";
    await assert.rejects(run(), /host-approved/);
    start();
    hooks.get("agent_end")();
    await assert.rejects(run(), /host-approved/);
    assert.equal(state.writes, 0);
    assert.deepEqual(state.probes, []);
});

test("a second identical prompt, branch switch or missing write acknowledgement revokes the write", async () => {
    const same = mount();
    await assert.rejects(same.run("a * b"), /did not pass/);
    same.state.userId = "new";
    await assert.rejects(same.run("a + b", "two"), /entry changed/);
    assert.equal(same.state.writes, 0);
    const changed = mount();
    changed.hooks.get("session_tree")();
    await assert.rejects(changed.run(), /host-approved/);
    let called = 0;
    const uncertain = mount({
        commitIfCurrent: async () => {
            called++;
            throw Error("private");
        },
    });
    await assert.rejects(uncertain.run(), /Unable to confirm/);
    await assert.rejects(uncertain.run("a + b", "two"), /closed/);
    assert.equal(called, 1);
});

test("an explicit Chinese request uses the same bounded trial path", async () => {
    const chinese = mount();
    chinese.start("@verify 请修复 solution.py 中导致 test_add 失败的问题。");
    await chinese.run();
    assert.equal(chinese.state.writes, 1);
});

test("provider timeout, cancellation and duplicate calls cannot publish unverified contents", async () => {
    const stalled = mount({ timeoutMs: 75, probe: async () => new Promise(() => {}) });
    const initial = stalled.run();
    await assert.rejects(stalled.run(), /repeated/);
    await assert.rejects(initial, /did not complete/);
    await assert.rejects(stalled.run(), /repeated/);
    assert.equal(stalled.state.writes, 0);
    const abort = mount();
    await assert.rejects(abort.run("a + b", "a", "solution.py", AbortSignal.abort()), /expired/);
    assert.equal(abort.state.writes, 0);
    const thrown = mount({
        probe: async () => {
            throw new Error("private path");
        },
    });
    await assert.rejects(thrown.run(), (e) => !e.message.includes("private") && /did not complete/.test(e.message));
    assert.equal(thrown.state.writes, 0);
});

test("issued edit results count even when execution never reached the extension", async () => {
    const trial = mount({}, { limitIssued: true });
    const { hooks, ctx, state } = trial;
    const batch = { messageEntryId: "b1", toolResults: [{ toolName: "edit", isError: true }] };
    const payload = {
        tools: [
            { type: "function", function: { name: "edit" } },
            { type: "function", name: "read" },
            { name: "unrelated" },
        ],
        tool_choice: { type: "function", function: { name: "edit" } },
    };
    const view = () => hooks.get("before_provider_request")({ payload }, ctx);
    hooks.get("turn_end")(batch, ctx);
    hooks.get("turn_end")(batch, ctx);
    assert.equal(view(), undefined);
    hooks.get("turn_end")({ ...batch, messageEntryId: "b2" }, ctx);
    assert.deepEqual(view(), { tools: payload.tools.slice(1) });
    assert.equal(hooks.get("tool_call")({ toolName: "edit" }, ctx).block, true);
    await assert.rejects(trial.run(), /action is closed/);
    assert.deepEqual(state.probes, []);
    assert.equal(payload.tools.length, 3);
    hooks.get("turn_end")({ messageEntryId: "b3", toolResults: Array(4).fill({ toolName: "read" }) }, ctx);
    assert.deepEqual(view(), { tools: [payload.tools[2]] });
    assert.equal(hooks.get("tool_call")({ toolName: "unrelated" }, ctx), undefined);
    assert.equal(hooks.get("before_provider_request")({ payload: { tools: {} } }, ctx), undefined);
    state.userId = "other";
    assert.equal(view(), undefined);
    hooks.get("session_tree")();
    state.userId = "user-1";
    assert.equal(view(), undefined);
    trial.start();
    await trial.run();
    assert.equal(state.writes, 1);
    assert.deepEqual(view(), { tools: payload.tools.slice(1) });
});

test("a confirmed passing current version closes just this request's editor", async () => {
    const trial = mount({ probe: async () => ({ status: "passed" }) }, { limitIssued: true });
    const payload = { tools: [{ name: "edit" }], tool_choice: "required", keep: 1 };
    const view = () => trial.hooks.get("before_provider_request")({ payload }, trial.ctx);
    await assert.rejects(trial.run(), /already passes/);
    assert.deepEqual(view(), { keep: 1 });
    await assert.rejects(trial.run("a + b", "two"), /closed/);
    assert.equal(trial.state.writes, 0);
    trial.start();
    assert.equal(view(), undefined);
    const plain = mount();
    assert.equal(plain.hooks.has("before_provider_request"), false);
});
