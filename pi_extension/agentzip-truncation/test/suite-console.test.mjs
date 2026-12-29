import assert from "node:assert/strict";
import {test} from "node:test";
import {createHash} from "node:crypto";
import {installSuiteEdit,suiteReceipt} from "../suite-console.ts";
import {withSuiteVerification} from "../suite-verification.ts";

const prompt="@verify Repair test_value in source.py if it fails.";
const digest=s=>createHash("sha256").update(s).digest("hex");
function setup(){
    const state={source:"value = 1\n",rev:"1",hooks:new Map(),notices:[],outcomes:[],id:"turn1",writes:0};
    const ctx={
        cwd:process.cwd(),
        ui:{notify:(text,kind)=>state.notices.push({text,kind})},
        sessionManager:{getSessionId:()=>"one",getBranch:()=>[
            {id:state.id,type:"message",message:{role:"user",content:prompt}},
        ]},
    };
    const host={
        cwd:ctx.cwd,file:"source.py",test:"test_value",
        plan:{target:"case",inputs:"fixed",ids:["case","prior"]},
        async read(){return {text:state.source,revision:state.rev};},
        async runSuite(text){
            const original=text===state.source;
            const correct=text.includes("= 3");
            const outcomes=[["case",original?"failed":"passed"],["prior",correct||original?"passed":"failed"]];
            return {exitCode:correct?0:1,complete:true,sourceSha256:digest(text),inputs:"fixed",outcomes};
        },
        async commitIfCurrent(before,text,signal){
            assert.deepEqual(before,await this.read());
            if(signal.aborted)return false;
            state.writes++;state.source=text;state.rev="2";return true;
        },
    };
    const pi={
        registerTool:t=>{state.editor=t;},
        on:(k,fn)=>{const list=state.hooks.get(k)??[];list.push(fn);state.hooks.set(k,list);}
    };
    const fire=async(k,body={})=>{for(const f of state.hooks.get(k)??[])await f(body,ctx);};
    installSuiteEdit(pi,host,{onOutcome:r=>state.outcomes.push(r)});
    return Object.assign(state,{
        ctx,host,fire,
        start:()=>fire("before_agent_start",{messageType:"user",prompt}),
        edit:n=>state.editor.execute(String(n),{path:host.file,edits:[{oldText:"value = 1",newText:"value = "+n}]},undefined,undefined,ctx),
    });
}
test("a rejected change does not inherit a success claim or leak to a later request",async()=>{
    const s=setup();
    await s.start();await assert.rejects(s.edit(2),/Lost 1 previous pass/);
    await s.fire("agent_end",{messages:[{role:"assistant",content:"I have fixed the issue."}]});
    assert.equal(s.notices[0].kind,"warning");
    assert.match(s.notices[0].text,/没有写入.*指定测试通过.*有 1 个不再通过/);
    assert.equal(s.writes,0);
    s.id="turn2";await s.start();await s.fire("before_provider_request",{payload:{tools:[]}});
    await s.fire("agent_end");
    assert.equal(s.outcomes[1].status,"no_edit");
    assert.doesNotMatch(s.notices[1].text,/候选复测/);
    assert.doesNotMatch(suiteReceipt({status:"unconfirmed",attempts:1}),/已确认写入/);
});
test("only the latest checked candidate is mentioned after the host confirms it",async()=>{
    const s=setup();
    await s.start();await assert.rejects(s.edit(2));await s.edit(3);
    await s.fire("agent_end",{messages:[{role:"assistant",content:"Nothing changed."}]});
    assert.equal(s.writes,1);
    assert.deepEqual(s.outcomes,[{status:"confirmed",attempts:2}]);
    assert.match(s.notices[0].text,/已确认写入.*指定测试通过/);
    assert.doesNotMatch(s.notices[0].text,/不再通过/);
});
test("turn changes suppress late UI and observer exceptions cannot grant or block a write",async()=>{
    const s=setup();
    await s.start();await assert.rejects(s.edit(2));
    s.id="later";await s.fire("agent_end");
    assert.deepEqual(s.notices,[]);
    const events=[];
    const wrapped=withSuiteVerification(s.host,v=>{events.push(v);throw Error("observer");});
    const signal=new AbortController().signal;
    await wrapped.probe(s.source,signal);
    assert.equal((await wrapped.probe("value = 2\n",signal)).status,"failed");
    assert.equal((await wrapped.probe("value = 3\n",signal)).status,"passed");
    assert.equal(events.length,2);
    assert.ok(events.every(Object.isFrozen));
    assert.equal(await wrapped.commitIfCurrent(await s.host.read(),"value = 3\n",signal),true);
});
