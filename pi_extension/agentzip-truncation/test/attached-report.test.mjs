import test from "node:test";
import assert from "node:assert/strict";
import { prepareUnittestQuestion } from "../attached-report.ts";

const question = "刚才的 unittest 运行总数、失败和错误分别是多少？请逐字引用。";
const lead = "unrelated text must stay in the archive\n-----------------------\n";
const body = "Ran 200 tests in 1.200s\n\nFAILED (failures=2, errors=3)\n";
const raw = lead + body;
const digest = `--- [artifact_id=1 seg=0 lines=3-5 bytes=${lead.length}..${raw.length}/${raw.length}] ---\n${body}`;
function capture() {
    const state = { reads: 0, current: true };
    const result = {
        matches: [
            {
                artifact_id: 1,
                seg_id: 0,
                line_start: 3,
                line_end: 5,
                byte_start: lead.length,
                byte_end: raw.length,
                total_bytes: raw.length,
                text: body,
            },
        ],
        formatted_text: digest,
        output_bytes: digest.length,
        blocks_decoded: 1,
        elapsed_ms: 0,
        blocks_pruned: 0,
    };
    const report = {
        raw,
        complete: true,
        artifactId: 1,
        client: {
            async query(a) {
                state.reads++;
                state.request = a;
                return result;
            },
        },
        isCurrent: () => state.current,
    };
    return { state, report, result };
}
test("only the verified source is attached, with the exact user question last", async () => {
    const { state, report } = capture();
    const input = await prepareUnittestQuestion(report, question, { lookup: "archive_lookup" });
    assert.equal(state.reads, 1);
    assert.equal(state.request.mode, "slice");
    assert.deepEqual([state.request.line_start, state.request.line_end], [3, 5]);
    assert.equal(input.proof, digest);
    assert.ok(input.message.endsWith(digest + question));
    assert.equal(input.message.split(question).length, 2);
    assert.ok(input.message.includes("逐字核验") && input.message.includes("archive_lookup"));
    assert.ok(!input.message.includes("unrelated text") && input.excerptBytes <= 768);
    const noTool = await prepareUnittestQuestion(report, "How many unittest failures in total?", { provenance: false });
    assert.ok(noTool.message.endsWith(digest + "How many unittest failures in total?"));
    assert.ok(!noTool.message.includes("archive_lookup") && !noTool.message.includes("archive_query"));
    assert.equal(Object.isFrozen(input), true);
});
test("stale, incomplete and mixed requests leave existing context untouched", async () => {
    for (const modify of [
        (r) => (r.complete = false),
        (r) => (r.raw += raw),
        (r) => (r.artifactId = -1),
        (r) => (r.isCurrent = () => false),
        (r) => (r.isCurrent = () => Promise.resolve(true)),
    ]) {
        const { report, state } = capture();
        modify(report);
        assert.equal(await prepareUnittestQuestion(report, question), undefined);
        assert.equal(state.reads, 0);
    }
    const { report, state } = capture();
    for (const q of [question + "分析 traceback", question + " artifact_id=2", "unittest why?", "修复 test_something"])
        assert.equal(await prepareUnittestQuestion(report, q), undefined);
    assert.equal(await prepareUnittestQuestion(report, question, { lookup: "unregistered" }), undefined);
    assert.equal(state.reads, 0);
});
test("invalid return, expired branch and cancellation cannot produce a receipt", async () => {
    for (const modify of [
        (x) => (x.result.matches[0].text = body.replace("200", "100")),
        (x) => (x.result.formatted_text += "not verified"),
        (x) => (x.report.artifactId = 2),
        (x) => (x.state.current = false),
        (x) => (x.report.complete = false),
        (x) => (x.report.raw = raw + "altered"),
    ]) {
        const x = capture();
        const pending = prepareUnittestQuestion(x.report, question);
        modify(x);
        assert.equal(await pending, undefined);
    }
    const x = capture(),
        abort = new AbortController();
    x.report.client.query = () => new Promise(() => {});
    const pending = prepareUnittestQuestion(x.report, question, { signal: abort.signal });
    abort.abort();
    assert.equal(await pending, undefined);
});
