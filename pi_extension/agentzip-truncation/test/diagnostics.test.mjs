import { test } from "node:test";
import assert from "node:assert/strict";
import diagnostics from "../diagnostics.ts";

test("the opt-in diagnostics preset loads one set of tools and has no edit host", () => {
    const tools = new Map();
    const commands = new Map();
    const hooks = [];
    const config = process.env.AGENTZIP_PI_ARM;
    diagnostics({
        registerTool(tool) {
            assert.equal(tools.has(tool.name), false);
            tools.set(tool.name, tool);
        },
        registerCommand(key, command) {
            assert.equal(commands.has(key), false);
            commands.set(key, command);
        },
        on(kind) {
            hooks.push(kind);
        },
    });
    assert.equal(process.env.AGENTZIP_PI_ARM, config);
    assert.equal(tools.has("edit"), false);
    assert.equal(tools.has("write"), false);
    assert.ok(tools.has("archive_query") && tools.has("archive_failures") && tools.has("bash"));
    assert.equal(commands.has("az-unittest"), true);
    assert.ok(hooks.includes("context_with_system"));
});
