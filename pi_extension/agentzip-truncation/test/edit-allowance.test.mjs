import {test} from "node:test";
import assert from "node:assert/strict";
import {createEditBudgetNotice} from "../edit-allowance.ts";

const state = {sourceBytesLeft:300, proposalsLeft:2, accepted:false};
test("host supplies at most two notices, no later than the last editing opportunity",()=>{
    const add=createEditBudgetNotice(9);
    for(let setup=1;setup<6;setup++)assert.equal(add({...state,setup}),undefined);
    assert.match(add({...state,setup:6}),/2 further tool-using steps.*300 source bytes and 2 proposal attempts/);
    assert.equal(add({...state,setup:6}),undefined);
    assert.match(add({...state,setup:7,sourceBytesLeft:0,proposalsLeft:1}),/1 further tool-using step before.*0 source bytes and 1 proposal/);
    assert.equal(add({...state,setup:6}),undefined);
    assert.equal(add({...state,setup:8}),undefined);
});
test("accepted changes, incomplete state and exhausted proposals cannot trigger a suggestion",()=>{
    for(const invalid of [{accepted:true},{accepted:undefined},{setup:0},{setup:6.5},{sourceBytesLeft:"9"},{sourceBytesLeft:-1},{proposalsLeft:0},{proposalsLeft:NaN}])
        assert.equal(createEditBudgetNotice(9)({...state,setup:6,...invalid}),undefined);
    const add=createEditBudgetNotice(9);
    add({...state,setup:4,accepted:true});
    assert.equal(add({...state,setup:6}),undefined);
    assert.throws(()=>createEditBudgetNotice(0));
});
