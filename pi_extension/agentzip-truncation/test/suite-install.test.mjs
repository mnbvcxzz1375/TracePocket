import assert from "node:assert/strict";
import {test} from "node:test";
import {createHash} from "node:crypto";
import {installTrialEdit} from "../trial-edit.ts";
import {withSuiteVerification} from "../suite-verification.ts";

test("the Pi editor can revise a partial repair, with one atomic write after all checks",async()=>{
    const hooks=new Map(), receipts=[];
    const prompt="@verify Repair test_add in solution.py if it fails.";
    const ctx={cwd:process.cwd(),sessionManager:{
        getSessionId:()=>"current",
        getBranch:()=>[{type:"message",id:"user",message:{role:"user",content:prompt}}],
    }};
    let edit, code="def add(a,b):\n    return a-b\n",revision=1;
    const host=withSuiteVerification({
        cwd:ctx.cwd,file:"solution.py",test:"test_add",
        plan:{target:"a",ids:["a","b"],inputs:"two"},
        async read(){return {text:code,revision:String(revision),deterministicInputs:"two"};},
        async runSuite(s){
            const both=s.includes("return a+b");
            const anchor=both||s.includes("return 3");
            const sibling=both||s.includes("return a-b");
            return {complete:true,exitCode:anchor&&sibling?0:1,sourceSha256:createHash("sha256").update(s).digest("hex"),
                inputs:"two",outcomes:[["a",anchor?"passed":"failed"],["b",sibling?"passed":"failed"]]};
        },
        async commitIfCurrent(before,value,signal){
            assert.equal(signal.aborted,false);
            assert.equal(before.text,code);assert.equal(before.revision,String(revision));
            code=value;revision++;return true;
        }
    });
    installTrialEdit({on:(key,fn)=>hooks.set(key,fn),registerTool:t=>{edit=t;}},host,{onOutcome:r=>receipts.push(r)});
    hooks.get("before_agent_start")({messageType:"user",prompt},ctx);
    const run=(tag,patch)=>edit.execute(tag,{path:"solution.py",edits:[{oldText:"a-b",newText:patch}]},undefined,undefined,ctx);
    await assert.rejects(run("partial","3"),/Lost 1 previous pass/);
    assert.equal(revision,1);
    await run("correct","a+b");
    hooks.get("agent_end")({messages:[]},ctx);
    assert.equal(revision,2);
    assert.match(code,/return a\+b/);
    assert.deepEqual(receipts,[{status:"confirmed",attempts:2}]);
});
