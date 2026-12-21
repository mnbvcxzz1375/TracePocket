#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const directory = path.dirname(fileURLToPath(import.meta.url));
const pi = process.env.AGENTZIP_PI_EXECUTABLE || "pi";
const fail = (msg) => { console.error("TracePocket preview: " + msg); process.exit(2); };
if (process.platform !== "linux" || process.arch !== "x64") fail("binary preview supports Linux x86-64 only");
const opts = new Set(["--provider","--model","--mode","--tools","--thinking"]);
const toggles = new Set(["--print","-p"]);
const given = process.argv.slice(2);
let positionals = 0;
for (let n=0;n<given.length;n++) {
    const arg=given[n];
    if (opts.has(arg)) {
        if (!given[n+1] || given[n+1].startsWith("-")) fail("missing value for " + arg);
        if (arg === "--mode" && !["json","text"].includes(given[n+1])) fail("only json/text mode is supported");
        ++n;
    } else if (!toggles.has(arg)) {
        if (arg.startsWith("-")) fail("unsupported flag " + arg + " (resume, forks and external extensions are disabled)");
        if (++positionals > 1) fail("pass one prompt argument");
    }
}
const report = spawnSync(pi, ["--version"], { encoding:"utf8" });
if (report.error || report.status !== 0 || report.stdout.trim() !== "1.10.0") fail("Pi 1.10.0 is required; set AGENTZIP_PI_EXECUTABLE if it is not on PATH");
const binary=path.join(directory,"bin","linux-x64","agentzip_pi_daemon");
const expected=readFileSync(path.join(directory,"bin","SHA256SUMS"),"utf8").split(/\s+/)[0];
const actual=createHash("sha256").update(readFileSync(binary)).digest("hex");
if (actual !== expected) fail("daemon SHA-256 mismatch");
const env={...process.env,AGENTZIP_DAEMON_BIN:binary,AGENTZIP_PREVIEW_EPHEMERAL:"1",AGENTZIP_PI_ARM:"az_bm25"};
delete env.AGENTZIP_ARCHIVE_DIR;
delete env.AGENTZIP_TELEMETRY_LOG;
const run=spawnSync(pi,["--no-session","--no-extensions","--no-mcp","-e",path.join(directory,"extension.ts"), ...given],{env,stdio:"inherit"});
if(run.error) fail(run.error.message);
process.exit(run.status ?? (run.signal==="SIGINT" ? 130 : 1));
