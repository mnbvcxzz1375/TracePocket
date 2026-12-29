import test from "node:test";
import assert from "node:assert/strict";
import { lookupProjectTest, printedNode } from "../pytest-paths.ts";
const logical = "tests/test_calc.py::TestAmounts::test_add[a/b]";
const label = "../../repo/" + logical;
const row = "PASSED " + label;
function fixture() {
    const state = { valid: true, requests: 0 };
    const report = {
        raw: "rootdir: /repo\n" + row + "\n",
        complete: true,
        projectRoot: "/repo",
        invocationDir: "/tmp/suite",
        artifactId: 4,
        isCurrent: () => state.valid,
        client: {
            async query(q) {
                state.requests++;
                assert.equal(q.mode, "test_record");
                assert.equal(q.query, label);
                return {
                    test: { name: label, status: "passed", identity: 2, verdict: 2, diagnostic: null },
                    matches: [{ artifact_id: 4, line_start: 2, line_end: 2, text: row }],
                    output_bytes: Buffer.byteLength(row),
                    formatted_text: row,
                };
            },
        },
    };
    return { state, report };
}

test("pure pytest labels align both runner platforms and preserve the parameter", () => {
    assert.equal(printedNode("/repo", "/tmp/suite", logical), label);
    assert.equal(printedNode("/repo", "/repo", logical), logical);
    assert.equal(printedNode("/repo", "/repo/tests", logical), "test_calc.py::TestAmounts::test_add[a/b]");
    assert.equal(printedNode("D:\\repo", "D:\\tmp\\suite", logical), label);
    assert.equal(printedNode("D:\\repo", "C:\\tmp\\suite", logical), undefined);
    assert.equal(printedNode("repo", "/tmp", logical), undefined);
    for (const n of [
        "../" + logical,
        "/" + logical,
        "tests/../file.py::x",
        "c:foo.py::id",
        "item.py::",
        "test_a",
        logical + "\n",
    ]) {
        assert.equal(printedNode("/repo", "/tmp", n), undefined);
    }
});

test("recovery requires one printed verdict in the exact archive", async () => {
    const { state, report } = fixture();
    const value = await lookupProjectTest(report, logical);
    assert.equal(value.requested, logical);
    assert.equal(value.printed, label);
    assert.equal(value.status, "passed");
    assert.equal(value.line, 2);
    assert.equal(state.requests, 1);
});

test("do not reuse another invocation, a partial record or an ambiguous spelling", async () => {
    for (const change of [
        (r) => (r.raw += "FAILED " + logical),
        (r) => (r.raw += row),
        (r) => (r.raw += "rootdir: /repo"),
        (r) => (r.raw = r.raw.replace("PASSED", "SKIPPED")),
        (r) => (r.projectRoot = "/other"),
        (r) => (r.complete = false),
        (r) => (r.isCurrent = () => false),
        (r) => (r.invocationDir = "/tmp/different/sub"),
    ]) {
        const { state, report } = fixture();
        change(report);
        assert.equal(await lookupProjectTest(report, logical), undefined);
        assert.equal(state.requests, 0);
    }
    const { state, report } = fixture();
    const answer = lookupProjectTest(report, logical);
    state.valid = false;
    assert.equal(await answer, undefined);
});

test("reject disagreements with the printed label, line or status", async () => {
    for (const field of [{ name: logical }, { verdict: 3 }, { status: "failed" }]) {
        const { report } = fixture();
        const run = report.client.query;
        report.client.query = async (q) => {
            const v = await run(q);
            Object.assign(v.test, field);
            return v;
        };
        assert.equal(await lookupProjectTest(report, logical), undefined);
    }
});
