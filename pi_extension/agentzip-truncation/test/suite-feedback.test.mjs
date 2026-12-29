import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { withSuiteVerification } from "../suite-verification.ts";
import { suiteReceipt } from "../suite-console.ts";

const prior = [
    ["hidden-value-013", "failed"], ["target-id", "failed"], ["old-test", "passed"],
    ["old-skip", "skipped"], ["another-test", "failed"], ["fixed-id", "failed"],
];
const current = [
    ["old-skip", "failed"], ["target-id", "failed"], ["hidden-value-013", "failed"],
    ["another-test", "skipped"], ["old-test", "skipped"], ["fixed-id", "passed"],
];
const labels = [
    ["another-test", "extra"], ["target-id", "requested"], ["fixed-id", "fixed"],
    ["old-test", "must_keep"], ["old-skip", "optional"],
];

function trial(publicLabels, after = current) {
    const seen = [];
    let writes = 0;
    const signal = new AbortController().signal;
    const snapshot = { text: "original", revision: "1" };
    const host = {
        cwd: process.cwd(), file: "file.py", test: "test_case",
        plan: { ids: prior.map(x => x[0]), target: "target-id", inputs: "suite", publicLabels },
        async read() { return { ...snapshot }; },
        async runSuite(text) {
            const outcomes = text === snapshot.text ? prior : after;
            return {
                sourceSha256: createHash("sha256").update(text).digest("hex"), inputs: "suite",
                complete: true, outcomes, exitCode: Number(outcomes.some(x => x[1] === "failed")),
            };
        },
        async commitIfCurrent() { writes++; return true; },
    };
    const guard = withSuiteVerification(host, event => seen.push(event));
    return async () => {
        assert.equal((await guard.probe("original", signal)).status, "failed");
        const result = await guard.probe("candidate", signal);
        const applied = await guard.commitIfCurrent(snapshot, "candidate", signal);
        assert.equal(writes, Number(applied));
        return { result, applied, seen };
    };
}

test("only approved witnesses can name a test, and no label can change an edit decision", async () => {
    const empty = await trial(undefined)();
    const none = await trial([])();
    const solvedOnly = await trial([["fixed-id", "only_success"]])();
    assert.deepEqual(empty, none);
    assert.deepEqual(none, solvedOnly);
    assert.equal(empty.seen[0].examples, undefined);
    const settings = structuredClone(labels);
    const run = trial(settings);
    settings[0][1] = "later";
    settings.length = 0;
    const {result, applied, seen} = await run();
    assert.equal(result.status, "failed");
    assert.equal(applied, false);
    assert.equal(seen.length, 1);
    assert.deepEqual(seen[0].examples, [
        {label: "must_keep", before: "passed", after: "skipped"},
        {label: "requested", before: "failed", after: "failed"},
        {label: "optional", before: "skipped", after: "failed"},
    ]);
    assert.ok(Object.isFrozen(seen[0].examples));
    assert.ok(seen[0].examples.every(Object.isFrozen));
    assert.doesNotMatch(JSON.stringify({result, seen}), /hidden-value|old-test|old-skip|another-test|target-id|later/);
    assert.equal(result.evidence.split(" Examples:")[0], empty.result.evidence);
    assert.match(result.evidence, /must_keep \(passed -> skipped\), requested \(failed -> failed\)/);
    const notice = suiteReceipt({status: "not_applied", attempts: 1}, seen[0]);
    assert.match(notice, /没有写入.*must_keep（通过→跳过）.*requested（失败→失败）.*optional（跳过→失败）/);
    assert.deepEqual(await trial(labels, [...current].reverse())(), { result, applied, seen });
});

test("missing, duplicate and malformed results cannot supply examples, or authorize a write", async () => {
    for (const bad of [current.slice(1), [...current.slice(1),current[1]], [...current.slice(1),["other","failed"]]]) {
        const run = await trial(labels, bad)();
        assert.deepEqual(run, {result: {status:"inconclusive"}, seen:[], applied:false});
    }
    const ok = prior.map(([id]) => [id, "passed"]);
    const success = await trial(labels, ok)();
    assert.equal(success.applied, true);
    assert.equal(success.seen[0].examples, undefined);
    assert.deepEqual(success, await trial(undefined, ok)());
});

test("registration rejects ambiguity, unapproved IDs and non-displayable aliases", () => {
    for (const pairs of [
        null, {}, [["bad", "outside"]], [["old-test", "x"], ["old-test", "y"]],
        [["old-test", "x"], ["target-id", "x"]], [["old-test", "two", "extra"]],
        ...["", "word message", "x\n", "case\u202e", "line:>x", "/root", "a".repeat(97), 1]
            .map(label => [["old-test", label]]),
    ]) assert.throws(() => trial(pairs), /suite label/i);
});

test("three maximum-length labels fit the editor boundary and competing unmet tests use fixed order", async () => {
    const allowed = prior.map(([id], i) => [id, "a".repeat(95) + i]);
    const value = await trial(allowed, prior)();
    assert.ok(Buffer.byteLength(value.result.evidence) <= 640);
    assert.deepEqual(value.seen[0].examples.map(x => x.label), [allowed[1][1], allowed[0][1], allowed[4][1]]);
});
