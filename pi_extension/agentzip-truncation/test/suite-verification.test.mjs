import test from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {withSuiteVerification} from "../suite-verification.ts";

const digest=s=>createHash("sha256").update(s).digest("hex");
const baseline=[["A","failed"],["B","passed"],["C","skipped"]];
const corrected=[["C","skipped"],["A","passed"],["B","passed"]];
function init() {
    const s={source:"bad",revision:"r1",checks:0,commits:0,
        run:(text)=>({outcomes:text==="bad"?baseline:corrected,exitCode:text==="bad"?1:0})};
    const read=async()=>({text:s.source,revision:s.revision});
    const backend={
        cwd:process.cwd(),file:"a.py",test:"test_a",
        plan:{target:"A",ids:["A","B","C"],inputs:"suite-1"},
        read,
        async runSuite(text,signal) {
            s.checks++;
            return {sourceSha256:digest(text),inputs:"suite-1",complete:true, ...await s.run(text,signal)};
        },
        async commitIfCurrent(before,text,signal){
            if (signal.aborted||before.revision!==s.revision||before.text!==s.source) return false;
            if(s.lost)throw new Error("lost acknowledgment");
            s.commits++; s.source=text;s.revision="r2";
            return true;
        }
    };
    return Object.assign(s,{backend,api:withSuiteVerification(backend),signal:new AbortController().signal});
}
test("only a verified candidate for the same failed revision can use the writer once",async()=>{
    const f=init(),api=f.api;
    const old=await api.read(f.signal);
    assert.equal((await api.probe("fixed",f.signal)).status,"inconclusive");
    assert.equal(f.checks,0);
    assert.equal((await api.probe("bad",f.signal)).status,"failed");
    assert.equal((await api.probe("fixed",f.signal)).status,"passed");
    assert.equal(await api.commitIfCurrent(old,"fixed",f.signal),true);
    assert.equal(await api.commitIfCurrent(old,"fixed",f.signal),false);
    assert.equal(f.commits,1);assert.equal(f.checks,2);
});
test("new failures, unresolved targets and a skipped former pass prevent edits",async()=>{
    for(const [a,b,c,code] of [
        ["passed","failed","skipped",1],
        ["passed","skipped","skipped",0],
        ["skipped","passed","skipped",0],
        ["failed","passed","skipped",1],
        ["passed","passed","failed",1]
    ]){
        const f=init(),old=await f.api.read(f.signal);
        await f.api.probe("bad",f.signal);
        f.run=()=>({exitCode:code,outcomes:[["A",a],["B",b],["C",c]]});
        assert.equal((await f.api.probe("patch",f.signal)).status,"failed");
        assert.equal(await f.api.commitIfCurrent(old,"patch",f.signal),false);
        assert.equal(f.commits,0);
    }
});
test("partial, duplicate or stale reports do not give a verdict",async()=>{
    for (const bad of [
        {complete:false},{exitCode:4},{inputs:"other"},{sourceSha256:digest("other")},
        {outcomes:corrected.slice(0,2)}, {outcomes:[...corrected,["D","passed"]]},
        {outcomes:[["A","passed"],["B","passed"],["B","passed"]]},
        {outcomes:[["other","passed"],["A","passed"],["B","passed"]]},
        {outcomes:[["C","xfailed"],["A","passed"],["B","passed"]]},
        {exitCode:0,outcomes:baseline}
    ]){
        const f=init(),old=await f.api.read(f.signal);
        await f.api.probe("bad",f.signal);
        f.run=()=>({outcomes:corrected,exitCode:0,...bad});
        assert.equal((await f.api.probe("patch",f.signal)).status,"inconclusive");
        assert.equal(await f.api.commitIfCurrent(old,"patch",f.signal),false);
    }
});
test("a malformed initial report or unrelated failure cannot authorize a candidate",async()=>{
    const f=init();
    f.run=()=>({outcomes:[["A","passed"],["B","failed"],["C","skipped"]],exitCode:1});
    assert.equal((await f.api.probe("bad",f.signal)).status,"passed");
    assert.equal((await f.api.probe("new",f.signal)).status,"inconclusive");
    f.run=()=>({outcomes:[["A","skipped"],["B","failed"],["C","passed"]],exitCode:1});
    assert.equal((await f.api.probe("bad",f.signal)).status,"inconclusive");
    for(const ids of [["A","A"],["B"],[],new Array(2),["A","B\nC"]])
        assert.throws(()=>withSuiteVerification({...f.backend,plan:{...f.backend.plan,ids}}));
});
test("stale source or inputs, changed proposals and a reused authorization never reach the writer",async()=>{
    for(const swap of ["edit","revision","proposal","abort"]){
        const f=init(),old=await f.api.read(f.signal);
        await f.api.probe("bad",f.signal);
        await f.api.probe("fixed",f.signal);
        if(swap==="edit")f.source="user content";
        if(swap==="revision")f.revision="r3";
        const signal=swap==="abort"?AbortSignal.abort():f.signal;
        assert.equal(await f.api.commitIfCurrent(old,swap==="proposal"?"different":"fixed",signal),false);
        assert.equal(await f.api.commitIfCurrent(old,"fixed",f.signal),false);
        assert.equal(f.commits,0);
    }
});
test("changed revision during testing, concurrent probe and lost commit receipt",async()=>{
    const f=init(),old=await f.api.read(f.signal),run=f.run;
    await f.api.probe("bad",f.signal);
    f.run=async(text)=>{
        assert.equal((await f.api.probe("other",f.signal)).status,"inconclusive");
        f.revision="new";return run(text);
    };
    assert.equal((await f.api.probe("fixed",f.signal)).status,"inconclusive");
    f.revision="r1"; f.run=run;
    await f.api.probe("bad",f.signal);
    await f.api.probe("fixed",f.signal);
    f.lost=true;
    await assert.rejects(f.api.commitIfCurrent(old,"fixed",f.signal),/lost acknowledgment/);
    assert.equal(await f.api.commitIfCurrent(old,"fixed",f.signal),false);
});
