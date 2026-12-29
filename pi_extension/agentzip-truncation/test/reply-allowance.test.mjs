import {test} from "node:test";
import assert from "node:assert/strict";
import {createReplyAllowance} from "../reply-allowance.ts";

test("all 512 read and retry patterns respect both host caps", () => {
    for (let pattern = 0; pattern < 512; pattern++) {
        const plan = createReplyAllowance({ nominal: 2048, requests: 9, maximum: 4096 });
        let total = 0;
        for (let i=0; i<9; i++) {
            const inspected = !!(pattern & (1<<i));
            const cap = plan.take(inspected);
            assert.ok(Number.isSafeInteger(cap) && cap >= 1024 && cap <= 4096);
            if (!inspected && i < 8) assert.equal(cap,1024);
            if (i === 8) assert.ok(cap <= 2048);
            total += cap;
            assert.equal(plan.remainingCalls,8-i);
            assert.equal(plan.remainingTokens,18432-total);
        }
        assert.ok(total <= 18432);
        assert.throws(() => plan.take(true),/limit/);
    }
});
test("only the host's true inspection flag unlocks extra generation", () => {
    const spec = { requests: 9, nominal: 2048, maximum: 4096 };
    const a = createReplyAllowance(spec);
    const b = createReplyAllowance(spec);
    spec.maximum = 100000;
    assert.equal(a.take(false),1024);
    assert.equal(a.take("true"),1024);
    assert.equal(a.take(false),1024);
    assert.equal(a.take(true),2867);
    assert.equal(b.take(false),1024);
    assert.equal(b.remainingCalls,8);
});
test("invalid authorizations and unsafe totals fail closed", () => {
    for (const x of [{requests:1},{requests:2.5},{maximum:1},{maximum:NaN},
                      {nominal:0},{requests:Number.MAX_SAFE_INTEGER}]) {
        assert.throws(() => createReplyAllowance({requests:9, nominal:2048, maximum:4096,...x}),RangeError);
    }
});
