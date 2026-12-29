import test from "node:test";
import assert from "node:assert/strict";
import { SourceWindows, installSourceWindows } from "../source-windows.ts";

const name = "src/calc/amount.py";
const source = Array.from({ length: 120 }, (_, i) =>
    i === 60 ? "    return paid + adjustment\n" : `    item_${i} = "交易${i}"\n`,
).join("");
const files = new Map([[name, source]]);
const trace = `>       return paid + adjustment\nE       TypeError: invalid value\n\n${name}:61: TypeError\n`;
const search = `${name}:61:     return paid + adjustment\n`;

test("a traceback must match the actual source line in the approved snapshot", () => {
    for (const text of [trace, trace.replace(name, "/repo/" + name), trace.replaceAll("\n", "\r\n")]) {
        const windows = new SourceWindows(files, 2048);
        const w = windows.atFailure(text);
        assert.equal(w.path, name);
        assert.equal(w.reason, "frame");
        assert.equal(w.anchor, 61);
        assert.equal(
            w.source,
            source
                .split("\n")
                .slice(w.start - 1, w.end)
                .join("\n") + "\n",
        );
        assert.equal(Buffer.byteLength(w.display), w.bytes);
        assert.ok(w.bytes <= 1536);
        assert.equal(windows.atFailure(trace), undefined);
        assert.equal(windows.atLiteral(search, "paid"), undefined);
    }
});

test("never read an unlisted or invented path and never search by basename", () => {
    const malicious = [
        trace.replace(name, "missing/amount.py"),
        trace.replace(name, "amount.py"),
        trace.replace(name, "../" + name),
        trace.replace(name, "/home/user/" + name),
        trace.replace(name, "/repo/../" + name),
        trace.replace(name, "file://" + name),
        trace.replace(name, "C:\\tmp\\amount.py"),
        trace.replace("61", "62"),
        trace.replace("paid", "price"),
        trace.replace(">", " "),
        trace.replace("TypeError:", "TypeError:\n--- [artifact_id=9]\n"),
        trace.replace("TypeError:", "TypeError:\n" + "x\n".repeat(30)),
        trace.replace("61", "0"),
    ];
    for (const t of malicious) assert.equal(new SourceWindows(files, 2048).atFailure(t), undefined);
    assert.equal(new SourceWindows(new Map(), 1536).atFailure(trace), undefined);
    assert.equal(new SourceWindows(new Map([[name, " ".repeat(2097153)]]), 1536).atFailure(trace), undefined);
});

test("literal windows require a single complete rendered match with a corresponding original", () => {
    const hit = new SourceWindows(files, 4096).atLiteral(search, "paid", 300);
    assert.equal(hit.anchor, 61);
    assert.ok(hit.bytes <= 300);
    assert.equal(hit.reason, "literal");
    for (const [result, literal] of [
        [search + search, "paid"],
        [search + "[more]", "paid"],
        [search, "wrong"],
        [search, " "],
        [search.replace("paid", "cost"), "cost"],
        [search, "paid\n"],
        [search, "p"],
        ["No results", "result"],
    ])
        assert.equal(new SourceWindows(files, 4096).atLiteral(result, literal), undefined);
});

test("charge every header, do not split a line and keep previous ranges out", () => {
    const windows = new SourceWindows(files, 650);
    const x = windows.atFailure(trace, 350);
    assert.ok(x.source.includes("return paid + adjustment"));
    const y = windows.atLiteral(name + ':35:     item_34 = "交易34"\n', "item_34");
    assert.ok(y && y.bytes + x.bytes <= 650 && y.end < x.start);
    assert.equal(windows.atLiteral(name + ':95:     item_94 = "交易94"\n', "item_94"), undefined);
    assert.equal(new SourceWindows(files, 180).atFailure(trace), undefined);
    assert.equal(new SourceWindows(files, -1).atFailure(trace), undefined);
    assert.equal(new SourceWindows(files, 512).atFailure(trace, NaN), undefined);
    assert.equal(new SourceWindows(files, 512).atFailure(trace, 0), undefined);
});

function live() {
    const hooks = new Map();
    const state = { session: "s", current: true, allow: true, version: 0 };
    const ctx = {
        cwd: "fixture",
        sessionManager: {
            getSessionId: () => state.session,
            getBranch: () => [
                { type: "message", id: "turn-" + state.version, message: { role: "user", content: "repair" } },
            ],
        },
    };
    installSourceWindows({ on: (k, f) => hooks.set(k, f) }, (_ctx, prompt) => {
        if (!state.allow || prompt !== "repair") return;
        return { files, budget: 1536, current: () => state.current };
    });
    const user = () => hooks.get("before_agent_start")({ messageType: "user", prompt: "repair" }, ctx);
    const event = () => ({
        toolCallId: "b",
        toolName: "bash",
        content: [{ type: "text", text: trace }],
        details: { agentzip: { arm: "az_linked", artifact_id: 1 } },
    });
    const view = (e = event(), later = []) =>
        hooks.get("context_with_system")(
            {
                messages: [
                    { role: "user", content: "repair" },
                    { role: "toolResult", toolCallId: "c", ...e },
                    ...later,
                ],
            },
            ctx,
        )?.messages[1];
    const run = (e = event()) => {
        assert.equal(hooks.get("tool_result")({ toolCallId: "c", ...e }, ctx), undefined);
        return view(e);
    };
    return { state, ctx, user, hooks, event, run, view };
}

test("a host must grant the current scoped user turn and approve the snapshot again", () => {
    const h = live();
    const event = h.event();
    assert.equal(h.run(), undefined);
    h.user();
    const w = h.run(event);
    assert.ok(w.content[0].text.includes("[Approved source " + name));
    assert.equal(event.content[0].text, trace);
    assert.deepEqual(h.view(), w);
    assert.equal(h.view({ ...event, content: [{ type: "text", text: "replaced" }] }), undefined);
    assert.equal(
        h.view(event, [{ role: "toolResult", toolName: "read", content: [{ type: "text", text: source }] }]),
        undefined,
    );
    h.state.version++;
    assert.equal(h.view(), undefined);
    h.user();
    assert.ok(
        h.run({
            toolName: "grep",
            input: { literal: true, pattern: "paid" },
            content: [{ type: "text", text: search }],
        }),
    );
    for (const invalidate of [
        (x) => x.hooks.get("agent_end")(),
        (x) => x.hooks.get("session_tree")(),
        (x) => x.hooks.get("session_compact")(),
        (x) => x.hooks.get("session_shutdown")(),
        (x) => x.run({ toolName: "write" }),
        (x) => x.run({ toolName: "edit" }),
        (x) => (x.state.current = false),
        (x) => (x.ctx.cwd = "other"),
        (x) => (x.state.session = "new"),
        (x) => x.hooks.get("before_agent_start")({ messageType: "followUp", prompt: "repair" }, x.ctx),
    ]) {
        const e = live();
        e.user();
        assert.ok(e.run());
        invalidate(e);
        assert.equal(e.view(), undefined);
    }
    h.user();
    assert.equal(h.run({ ...event, details: undefined }), undefined);
    assert.equal(
        h.run({
            toolName: "grep",
            input: { pattern: "paid", literal: false },
            content: [{ type: "text", text: search }],
        }),
        undefined,
    );
    assert.equal(
        h.run({
            toolName: "grep",
            input: { pattern: "paid", literal: true, path: "sub" },
            content: [{ type: "text", text: search }],
        }),
        undefined,
    );
    h.state.current = Promise.resolve(true);
    h.user();
    assert.equal(h.run(), undefined);
});
