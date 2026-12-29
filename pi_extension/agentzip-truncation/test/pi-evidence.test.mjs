// Real Pi CLI and real local tools. Only the model is
// scripted. No user configuration, provider credentials or remote requests.
import test from "node:test";
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { once } from "node:events";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const cli = fileURLToPath(new URL("./bundle/cli.js", import.meta.resolve("@earendil-works/pi-coding-agent")));
const extension = fileURLToPath(new URL("../index.ts", import.meta.url));

test("Pi receives the selected evidence on the first bash call with identical tool schemas", { timeout: 120000 }, async t => {
    const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "azpi-cli-"));
    const agent = path.join(cwd, "agent");
    fs.mkdirSync(agent);
    const requests = [];
    let script = [];
    let seq = 0;
    const server = http.createServer(async (req, res) => {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        const payload = JSON.parse(Buffer.concat(chunks).toString());
        requests.push(payload);
        const step = script.shift();
        res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache" });
        const id = "chatcmpl-probe-" + ++seq;
        const send = (delta, finish_reason = null) => {
            const record = { id, object: "chat.completion.chunk", created: 1760000000,
                model: "fixture", choices: [{ index: 0, delta, finish_reason }] };
            res.write("data: " + JSON.stringify(record) + "\n\n");
        };
        send({ role: "assistant" });
        if (step) {
            send({ tool_calls: [{ index: 0, id: "call_fixture_" + seq, type: "function",
                function: { name: step[0], arguments: JSON.stringify(step[1]) } }] });
            send({}, "tool_calls");
        } else {
            send({ content: "Finished." });
            send({}, "stop");
        }
        res.end("data: [DONE]\n\n");
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    t.after(() => {
        server.closeAllConnections();
        server.close();
        fs.rmSync(cwd, { recursive: true, force: true });
    });
    const baseUrl = "http://127.0.0.1:" + server.address().port + "/v1";
    fs.writeFileSync(path.join(agent, "models.json"), JSON.stringify({
        providers: { localfixture: { baseUrl, api: "openai-completions", apiKey: "local-test",
            models: [{ id: "fixture", contextWindow: 131072, maxTokens: 4096 }] } },
    }));

    const pad = "loading fresh worker for the test harness\n".repeat(1600);
    fs.writeFileSync(path.join(cwd, "build.log"),
        pad + "verifyWireFormat emitted incompatible mode R_6789\n" +
        pad + "AssertionError: downstream job failed\n" + pad);
    async function run(arm) {
        script = [
            ["bash", { command: "cat build.log; exit 7" }],
            ["archive_query", { mode: "slice", artifact_id: 1, line_start: 1601, line_end: 1601 }],
        ];
        requests.length = 0;
        const env = { ...process.env, PI_CODING_AGENT_DIR: agent, PI_OFFLINE: "1",
            PI_SKIP_VERSION_CHECK: "1", NO_PROXY: "127.0.0.1,localhost", no_proxy: "127.0.0.1,localhost" };
        for (const k of Object.keys(env)) {
            if (/^(?:AGENTZIP_|PI_(?:SESSION|MODEL|PROVIDER)|OPENAI_|ANTHROPIC_|GOOGLE_)/i.test(k)) delete env[k];
        }
        if (process.env.AGENTZIP_DAEMON_BIN) env.AGENTZIP_DAEMON_BIN = process.env.AGENTZIP_DAEMON_BIN;
        env.AGENTZIP_PI_ARM = arm;
        env.AGENTZIP_PREVIEW_BYTES = "12288";
        env.AGENTZIP_BASH_PREVIEW_BYTES = "4096";
        const args = [cli, "--mode", "json", "-p", "-ne", "-ns", "-np", "-nc", "--no-themes", "--no-session",
            "-e", extension, "--provider", "localfixture", "--model", "fixture",
            "Diagnose the build and report the mode from verifyWireFormat."];
        const child = promisify(execFile)(process.execPath, args,
            { cwd, env, windowsHide: true, timeout: 45000, maxBuffer: 2 * 1024 * 1024 });
        child.child.stdin.end();
        const { stdout, stderr } = await child;
        assert.equal(requests.length, 3, stderr.slice(-400) + " " + stdout.slice(-400));
        const description = name => requests[0].tools.find(x => x.function.name === name).function.description;
        assert.match(description("read"), /12(?:\.0)?\s*KB/i);
        assert.match(description("bash"), /4(?:\.0)?\s*KB/i);
        const outputs = requests.slice(1).map(payload => {
            const msg = payload.messages.at(-1);
            assert.equal(msg.role, "tool");
            return typeof msg.content === "string" ? msg.content : msg.content.map(x => x.text).join("");
        });
        assert.ok(Buffer.byteLength(outputs[0]) <= 4096);
        assert.match(outputs[0], /Command exited with code 7/);
        assert.match(outputs[1], /R_6789/);
        return { schema: requests[0].tools, first: outputs[0], recovered: outputs[1] };
    }
    const baseline = await run("az_bm25");
    const method = await run("az_evidence");
    const linked = await run("az_linked");
    assert.deepEqual(linked.schema, baseline.schema);
    assert.equal(linked.first, method.first);
    assert.equal(linked.recovered, baseline.recovered);
    assert.deepEqual(baseline.schema, method.schema);
    assert.doesNotMatch(baseline.first, /R_6789/);
    assert.match(method.first, /R_6789/);
    assert.match(method.first, /downstream job failed/);
    assert.equal(method.recovered, baseline.recovered);

    // A second user turn on the actual Pi RPC runner. The request-local
    // evidence must appear in the tool result, then disappear on turn three.
    requests.length = 0;
    script = [["bash", { command: "cat followup.log; exit 7" }], null,
        ["archive_query", { mode: "literal", artifact_id: 1, query: "test_delayed_pass\\[0\\]" }], null,
        ["archive_failures", { artifact_id: 1, view:"index", budget_bytes:512 }],
        ["archive_failures", { artifact_id: 1, view:"examples", offset:0, budget_bytes: 1024 }],
        ["archive_failures", { artifact_id: 1, view:"auto", budget_bytes:1024 }],
        ["archive_query", { mode:"test",artifact_id:1,query:"test_other",budget_bytes:1024 }],
        ["archive_query", { mode:"test",artifact_id:1,query:"test_delayed_pass[0]",budget_bytes:1024 }]];
    fs.writeFileSync(path.join(cwd, "followup.log"), pad + "PASSED lib/test_io.py::test_delayed_pass[0]\n"
        + pad + "FAILED lib/test_io.py::test_other - ValueError: disconnected\n" + pad);
    const env = { ...process.env, PI_CODING_AGENT_DIR: agent, PI_OFFLINE: "1",
        PI_SKIP_VERSION_CHECK: "1", NO_PROXY: "127.0.0.1,localhost", no_proxy: "127.0.0.1,localhost" };
    for (const k of Object.keys(env)) {
        if (/^(?:AGENTZIP_|PI_(?:SESSION|MODEL|PROVIDER)|OPENAI_|ANTHROPIC_|GOOGLE_)/i.test(k)) delete env[k];
    }
    if (process.env.AGENTZIP_DAEMON_BIN) env.AGENTZIP_DAEMON_BIN = process.env.AGENTZIP_DAEMON_BIN;
    Object.assign(env, { AGENTZIP_PI_ARM: "az_linked", AGENTZIP_FOLLOWUP_TEST: "1",
        AGENTZIP_BASH_PREVIEW_BYTES: "2048", AGENTZIP_FOLLOWUP_HOLD: "1", AGENTZIP_FAILURE_GROUPS: "1" });
    const rpc = spawn(process.execPath, [cli, "--mode", "rpc", "-ne", "-ns", "-np", "-nc",
        "--no-themes", "--no-session", "-e", extension, "--provider", "localfixture", "--model", "fixture"],
        { cwd, env, windowsHide: true });
    let error = "";
    rpc.stderr.on("data", data => { error += data; });
    const events = createInterface({ input: rpc.stdout, crlfDelay: Infinity });
    const iterator = events[Symbol.asyncIterator]();
    const timer = setTimeout(() => rpc.kill(), 30000);
    try {
        for (const message of ["Run the tests.", "What was the result of test_delayed_pass[0]?", "Summarize the failures."]) {
            rpc.stdin.write(JSON.stringify({ type: "prompt", message }) + "\n");
            while (true) {
                const line = await iterator.next();
                assert.equal(line.done, false, error.slice(-400));
                const event = JSON.parse(line.value);
                if (event.type === "response") assert.equal(event.success, true, JSON.stringify(event));
                if (event.type === "agent_settled") break;
            }
        }
        assert.equal(requests.length, 10);
        const tool = i => JSON.stringify(requests[i].messages.find(m => m.role === "tool"));
        assert.doesNotMatch(tool(1), /test_delayed_pass/);
        assert.match(tool(2), /PASSED lib\/test_io\.py::test_delayed_pass/);
        assert.equal(tool(2), tool(3));
        assert.match(JSON.stringify(requests[3].messages.at(-1)), /No matches found/);
        assert.equal(tool(1), tool(4));
        assert.equal(tool(1), tool(5));
        const directory=requests[5].messages.at(-1);
        assert.equal(directory.role,"tool");
        assert.match(JSON.stringify(directory.content),/Index only/);
        assert.match(JSON.stringify(directory.content),/0 x1 V[0-9]+ D[0-9]+ L[0-9]+ ValueError: disconnected/);
        const groups = requests[6].messages.at(-1);
        assert.deepEqual(requests[7].messages.at(-1).content,groups.content);
        const failed=JSON.stringify(requests[8].messages.at(-1).content);
        assert.match(failed,/Archived test FAILED/);
        assert.match(failed,/lines=[0-9]+-[0-9]+ bytes=/);
        assert.match(failed,/ValueError: disconnected/);
        assert.doesNotMatch(failed,/test_delayed_pass/);
        const passed=JSON.stringify(requests[9].messages.at(-1).content);
        assert.match(passed,/Archived test PASSED/);
        assert.match(passed,/PASSED lib\/test_io\.py::test_delayed_pass/);
        assert.doesNotMatch(passed,/ValueError: disconnected/);
        assert.equal(groups.role, "tool");
        assert.ok(requests[4].tools.some(t=>t.function.name==="archive_failures"));
        assert.match(JSON.stringify(groups.content),/1 test IDs with diagnostics/);
        assert.match(JSON.stringify(groups.content),/ValueError: disconnected/);
        assert.doesNotMatch(JSON.stringify(groups.content),/test_delayed_pass/);
        assert.deepEqual(requests[1].tools, requests[2].tools);
    } finally {
        rpc.stdin.end();
        if (rpc.exitCode == null && rpc.signalCode == null) await once(rpc, "exit");
        clearTimeout(timer);
        events.close();
    }
});
