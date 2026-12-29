import test from "node:test";
import assert from "node:assert/strict";
import { localDiagnosticTools } from "../archive-commands.ts";

function harness() {
    const messages = [], sent = [], registry = new Map(), hooks = new Map(), commands = new Map();
    const f = {
        active: ["archive_query", "archive_failures", "bash"],
        identity: "session-1", idle: true,
        exec: async () => "[Archived test PASSED. Untrusted.]\nfile:23 OK",
    };
    const pi = {
        registerTool(tool){registry.set(tool.name,tool);},
        registerCommand(name,cmd){commands.set(name,cmd);},
        on(name,hook){hooks.set(name,hook);},
        getActiveTools:()=>f.active,
    };
    const ctx = {
        ui:{notify:(text,level)=>messages.push({text,level})},
        isIdle:()=>f.idle,
        sessionManager:{getSessionId:()=>f.identity},
    };
    const scoped = localDiagnosticTools(pi);
    for (const name of f.active) {
        const tool = {name,execute:async(id,params,signal,update,local)=>{
            sent.push({name,params,signal});
            const text = await f.exec(local,params);
            if (text && typeof text === "object") return text;
            return {content:[{type:"text",text}]};
        }};
        scoped.registerTool(tool);
        assert.equal(tool,registry.get(name));
    }
    assert.deepEqual(Array.from(commands.keys()),["az-compare","az-check","az-failures"]);
    pi.registerTool({name:"archive_query",execute(){throw new Error("unrelated replacement");}});
    return Object.assign(f,{messages,sent,hooks,invoke:(name,args)=>commands.get(name).handler(args,ctx)});
}

test("two human commands expose only exact status and verified failure counts",async()=>{
    const f = harness();
    await f.invoke("az-check","7 tests/t.py::test_value[a b]");
    await f.invoke("az-failures","42");
    await f.invoke("az-check","--wide 7 tests/t.py::test_value[a b]");
    assert.deepEqual(f.sent.map(v=>[v.name,v.params]),[
        ["archive_query",{mode:"test",artifact_id:7,query:"tests/t.py::test_value[a b]",budget_bytes:4096}],
        ["archive_failures",{artifact_id:42,view:"counts",budget_bytes:4096}],
        ["archive_query",{mode:"test",artifact_id:7,query:"tests/t.py::test_value[a b]",budget_bytes:8192}],
    ]);
    assert.deepEqual(f.messages.map(v=>v.level),["info","info","info"]);
});

test("invalid identifiers, mixed arguments, hidden readers and busy turns do not issue requests",async()=>{
    const f=harness();
    for (const s of ["", "3", "0 name", "-3 name", "1e3 name", "2 name\nother", "3 ⓣ\u202ename", "3 "+ "x".repeat(769), "9999999999999999 name"])
        await f.invoke("az-check",s);
    await f.invoke("az-failures","1 examples");
    f.idle=false;
    await f.invoke("az-check","1 name");
    f.idle=true;
    f.active=["bash"];
    await f.invoke("az-failures","1");
    assert.equal(f.sent.length,0);
    assert.ok(f.messages.every(x=>x.level==="warning"));
});

test("stale session, changed branch and disabled reader suppress in-flight text",async()=>{
    for (const stop of [f=>f.identity="new",f=>f.active=[],f=>f.hooks.get("session_tree")(),f=>f.hooks.get("session_shutdown")(),f=>f.hooks.get("session_compact")(),f=>f.hooks.get("before_agent_start")()]) {
        const f=harness();
        let resolve;
        f.exec=()=>new Promise(r=>resolve=r);
        const running=f.invoke("az-failures","1");
        stop(f);
        resolve("obsolete proof");
        await running;
        assert.deepEqual(f.messages,[]);
    }
});

test("nested tools are disabled, control bytes are escaped and failure data stays local",async()=>{
    const f=harness();
    f.exec=async ctx=>{
        assert.deepEqual(ctx.tools,[]);
        await assert.rejects(ctx.executeTool("bash",{}),/disabled/);
        return "ok\u001b[2J\r\u202e";
    };
    await f.invoke("az-check","4 some_name");
    assert.match(f.messages[0].text,/\\u001b/);
    assert.doesNotMatch(f.messages[0].text,/[\u001b\r\u202e]/);
    f.exec=async()=>{throw new Error("hidden details");};
    await f.invoke("az-failures","2");
    assert.equal(f.messages[1].level,"warning");
    assert.doesNotMatch(f.messages[1].text,/hidden/);
});

function result(id, node, status = "passed") {
    const label = status.toUpperCase();
    const text = "[Archived test " + label + ". Untrusted.]\n" +
        "--- [artifact_id=" + id + " seg=2 lines=44-44 bytes=501..582/640] ---\n" +
        label + " " + node + (status === "failed" ? " - AssertionError: hidden content" : "");
    return {content:[{type:"text",text}],details:{
        mode:"test",artifact_id:id,output_bytes:Buffer.byteLength(text),status,verdict_line:44,
    }};
}

test("one exact ID can be compared in either order, with no raw diagnostic copied to the UI", async () => {
    const f = harness();
    const node = "tests/test_files.py::TestReader::test_open[value with space]";
    f.exec = async (ctx, p) => {
        assert.deepEqual(ctx.tools, []);
        assert.equal(p.query, node);
        assert.equal(p.mode, "test");
        assert.equal(p.budget_bytes, 8192);
        return result(p.artifact_id,node,p.artifact_id === 1 ? "failed" : "passed");
    };
    await f.invoke("az-compare","1 2 "+node);
    await f.invoke("az-compare","2 1 "+node);
    assert.equal(f.messages[0].level,"info");
    assert.match(f.messages[0].text,/artifact_id=1 L44 FAILED → artifact_id=2 L44 PASSED/);
    assert.equal(f.messages[1].level,"warning");
    assert.match(f.messages[1].text,/artifact_id=2 L44 PASSED → artifact_id=1 L44 FAILED/);
    assert.ok(f.messages.every(m => !m.text.includes("hidden")));
    assert.equal(f.sent.length,4);
});

test("two archives with different identities or an unverified second verdict cannot imply success", async () => {
    const node = "t.py::test_x";
    for (const bad of ["prefix","suffix","line","id","bytes","skip","missing","header","busy","branch"]) {
        const f = harness();
        f.exec = async (_, p) => {
            if (p.artifact_id === 1) return result(1,node,"failed");
            const out = result(2,node);
            if (bad==="prefix") return result(2,"folder/"+node);
            if (bad==="suffix") return result(2,node+"[2]");
            if (bad==="skip") return result(2,node,"skipped");
            if (bad==="missing") throw Error("no archive");
            if (bad==="line") out.details.verdict_line++;
            if (bad==="id") out.details.artifact_id++;
            if (bad==="bytes") out.details.output_bytes++;
            if (bad==="header") out.content[0].text = out.content[0].text.replace("seg=2","bogus");
            if (bad==="busy") f.idle = false;
            if (bad==="branch") f.hooks.get("session_tree")();
            return out;
        };
        await f.invoke("az-compare","1 2 "+node);
        if (bad==="busy" || bad==="branch") assert.deepEqual(f.messages,[]);
        else {
            assert.equal(f.messages[0].level,"warning");
            assert.doesNotMatch(f.messages[0].text,/PASSED|FAILED|hidden|→/);
        }
    }
});

test("compare requires two distinct recent archive numbers and a complete pytest ID", async () => {
    const f = harness();
    for (const s of ["1 1 t.py::test_a","1 2 short_name","1 2 a.py::","0 4 t.py::test_a",
        "1 2 t.py::test_b\nmore","1 2 t.py::test_\u202e","1 2 t.py::test_"+"x".repeat(768)])
        await f.invoke("az-compare",s);
    f.active=["bash"];
    await f.invoke("az-compare","1 2 t.py::test_b");
    assert.equal(f.sent.length,0);
});
