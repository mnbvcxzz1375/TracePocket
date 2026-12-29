import {test} from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import register,{waitRequest} from "../wait-receipt.ts";

const dir=new URL("./",import.meta.url);
const requests=JSON.parse(fs.readFileSync(new URL("requests.json",dir),"utf8"));
const pressed="Read the test report and wait for my follow-up.";
function state(prompt=pressed) {
    const messages=[
        {role:"user",content:prompt,timestamp:605},
        {role:"assistant",content:[{type:"toolCall",id:"q",name:"bash",arguments:{command:"pytest -q"}}]},
        {role:"toolResult",toolName:"bash",toolCallId:"q",content:[{type:"text",text:"[Archived]"}],
            details:{agentzip:{artifact_id:1,arm:"az_linked"}}}
    ];
    const branch=structuredClone(messages).map((message,i)=>({type:"message",id:String(i),message}));
    return {messages,branch};
}
function apply(data) {
    let callback;
    register({on:(key,fn)=>{assert.equal(key,"context_with_system");callback=fn;}});
    const snapshot=structuredClone(data);
    const amended=callback({messages:data.messages},{sessionManager:{getSessionId:()=>"case",getBranch:()=>data.branch}});
    assert.deepEqual(data,snapshot);
    return amended?.messages;
}
test("explicit English and Chinese waiting only, matching a real command",()=>{
    const kind=text=>waitRequest(text,text.startsWith("cat report.log")?"cat report.log":"pytest -q");
    assert.deepEqual(requests.read.filter(x=>!kind(x)),[]);
    assert.deepEqual(requests.avoid.filter(kind),[]);
    assert.equal(waitRequest("Run tests.\n"+pressed,"pytest -q && echo surprise"),undefined);
    assert.equal(waitRequest(pressed+" Then fix it.","pytest -q"),undefined);
    assert.equal(waitRequest("Read the log and wait for my follow-up.\nWhat did it cost?","pytest"),undefined);
});
test("a reminder changes only one temporary copy and never the model's reply",()=>{
    const x=state();
    const amended=apply(x);
    assert.equal(amended[0],x.messages[0]);
    assert.equal(amended[1],x.messages[1]);
    assert.equal(amended[2].content[0].text,'[Archived]\n[The user asked you to wait. Reply only "I have the command output and will wait for your follow-up."]');
    assert.equal(apply({...x,messages:amended}),undefined);
    assert.match(apply(state("只读测试报告，等我追问。"))[2].content[0].text,/只回复“已收到命令输出/);
});
test("a concurrent branch, another command, altered output or mixed request gets no receipt",()=>{
    for(const adapt of [
        x=>x.branch[1].message.content[0].arguments.command="another command",
        x=>x.branch[2].message.content[0].text="different",
        x=>x.messages[2].details.agentzip.artifact_id=222,
        x=>x.messages[2].toolCallId="other",
        x=>x.messages[1].content.push(x.messages[1].content[0]),
        x=>x.branch.push({type:"compaction"}),
        x=>x.branch.splice(1,0,{type:"message",id:"other",message:{role:"assistant"}}),
        x=>x.branch.push({type:"message",message:{role:"user",content:"new request"}})
    ]){const x=state();adapt(x);assert.equal(apply(x),undefined);}
});
