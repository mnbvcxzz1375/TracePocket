import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { AgentZipDaemonClient } from "../daemon-client.ts";
import { extractActiveQuery, extractBashCommandTargets, extractCodeIdentifiers } from "../intent.ts";
import { createAgentZipTruncationExtension, loadConfig } from "../index.ts";

function makeMockPi() {
    const tools = new Map();
    const handlers = new Map();
    const pi = {
        registerTool(def) {
            tools.set(def.name, def);
        },
        on(event, fn) {
            if (!handlers.has(event)) handlers.set(event, []);
            handlers.get(event).push(fn);
        },
    };
    return { pi, tools, handlers };
}

function makeCtx(cwd, userPrompt) {
    return {
        cwd,
        sessionManager: {
            getSessionId: () => "test-session",
            getSessionFile: () => undefined,
            getBranch: () => [
                {
                    type: "message",
                    message: {
                        role: "user",
                        content: userPrompt,
                    },
                },
            ],
        },
    };
}

test("extractActiveQuery pulls focus, toolHint, strips issue template noise, and preserves task checklists", () => {
    const commentPad = `<!-- ${"fill out this template ".repeat(35)} -->\n### System Info\n- [x] I searched issues\n`;
    const ctx = makeCtx(process.cwd(), `${commentPad}Fix calculate_grace_penalty in src/ledger_engine.py`);
    const q = extractActiveQuery(ctx, "grace penalty", "src/ledger_engine.py");
    assert.match(q, /grace penalty/);
    assert.match(q, /calculate_grace_penalty/);
    assert.ok(!q.includes("fill out this template"), "HTML template comment must be stripped before 600-char slice");
    assert.ok(!q.includes("System Info"), "template heading must be stripped");

    // Must preserve user `- [ ]` task lists and unclosed `<!--` bug prompts!
    const todoCtx = makeCtx(process.cwd(), "Please implement:\n- [ ] Fix calculate_grace_penalty\n- [ ] Update invoice_tax_calculator");
    const qTodo = extractActiveQuery(todoCtx);
    assert.ok(qTodo.includes("calculate_grace_penalty"), "unchecked user checklist item must be preserved");
    assert.ok(qTodo.includes("invoice_tax_calculator"), "unchecked user checklist item must be preserved");

    const htmlCtx = makeCtx(process.cwd(), "Fix HTML parser hang on unclosed <!-- tag in parse_html_tokens");
    const qHtml = extractActiveQuery(htmlCtx);
    assert.ok(qHtml.includes("parse_html_tokens"), "unclosed <!-- must not wipe prompt");
});

test("non-truncated read and grep pass through without spawning daemon", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "azpi-ext-small-"));
    try {
        const sample = path.join(tmp, "small.py");
        fs.writeFileSync(sample, "def hello():\n    return 'world'\n", "utf8");

        const client = new AgentZipDaemonClient({ sessionId: "small" });
        const { pi, tools, handlers } = makeMockPi();
        createAgentZipTruncationExtension(client, {
            arm: "az_bm25",
            previewBytes: 4096,
            grepWindowBytes: 300,
            grepArchiveCapBytes: 512 * 1024,
            readArchiveCapBytes: 1024 * 1024,
            bashArchiveCapBytes: 1024 * 1024,
        })(pi);

        // Verify grep defaultActive is false (tool-set parity with stock Pi)
        assert.equal(tools.get("grep").defaultActive, false);
        assert.equal(tools.get("archive_query").defaultActive, true);

        const ctx = makeCtx(tmp, "read small.py");
        const r = await tools.get("read").execute("c1", { path: "small.py" }, undefined, undefined, ctx);
        assert.equal(r.content[0].text, "def hello():\n    return 'world'\n");
        assert.equal(client.isRunning(), false, "daemon must stay lazy on non-truncated read");

        const g = await tools.get("grep").execute("c2", { pattern: "hello", path: "." }, undefined, undefined, ctx);
        assert.match(g.content[0].text, /small\.py:1: def hello\(\):/);
        assert.equal(client.isRunning(), false, "daemon must stay lazy on non-truncated grep");

        for (const h of handlers.get("session_shutdown") || []) await h({}, ctx);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test("long-line grep centers around match past col 50000 on 1st call and archives full line", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "azpi-ext-grep-"));
    try {
        const prefix = "var a=1;".repeat(7000); // 56,000 bytes
        const target = 'function computeBillingTax_v9(x){const TAX_TAG="TAX_V9_4419";return x*0.18;}';
        const suffix = "var b=2;".repeat(4000);
        const minPath = path.join(tmp, "bundle.min.js");
        fs.writeFileSync(minPath, `${prefix}${target}${suffix}\n`, "utf8");

        const telemetry = path.join(tmp, "telemetry.jsonl");
        const client = new AgentZipDaemonClient({ sessionId: "grep-long", telemetryPath: telemetry });
        const { pi, tools, handlers } = makeMockPi();
        createAgentZipTruncationExtension(client, {
            arm: "az_bm25",
            previewBytes: 4096,
            grepWindowBytes: 300,
            grepArchiveCapBytes: 512 * 1024,
            readArchiveCapBytes: 1024 * 1024,
            bashArchiveCapBytes: 1024 * 1024,
        })(pi);

        const ctx = makeCtx(tmp, "Find computeBillingTax_v9 and TAX_TAG");
        const g = await tools.get("grep").execute("g1", { pattern: "computeBillingTax_v9", path: "." }, undefined, undefined, ctx);
        const text = g.content[0].text;
        assert.ok(Buffer.byteLength(text, "utf8") <= 4096, `exceeded budget: ${Buffer.byteLength(text, "utf8")}`);
        assert.ok(text.includes("computeBillingTax_v9"), "match must appear in 1st grep call");
        assert.ok(text.includes("TAX_V9_4419"), "surrounding context must appear in 1st grep call");
        assert.match(text, /artifact_id=1/);

        // Archive query can expand verbatim around the match
        const q = await tools.get("archive_query").execute(
            "q1",
            { mode: "literal", artifact_id: 1, query: "TAX_V9_4419", window_bytes: 200, budget_bytes: 1024 },
            undefined,
            undefined,
            ctx,
        );
        assert.ok(Buffer.byteLength(q.content[0].text, "utf8") <= 1024);
        assert.ok(q.content[0].text.includes("computeBillingTax_v9"));

        for (const h of handlers.get("session_shutdown") || []) await h({}, ctx);
        assert.equal(client.isRunning(), false);
        assert.ok(fs.existsSync(telemetry));
        const telLines = fs.readFileSync(telemetry, "utf8").trim().split(/\r?\n/).map((l) => JSON.parse(l));
        assert.ok(telLines.some((e) => e.event === "session_stats"), "shutdown must emit session_stats telemetry");
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test("large read surfaces BM25 target with verbatim edit-safe body and preserves ANSI literals", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "azpi-ext-read-"));
    try {
        const lines = ["# module header", "import sys"];
        for (let i = 0; i < 1500; i++) {
            lines.push(`def helper_${i}(x):\n    return x + ${i}`);
        }
        const targetBlock = [
            "def calculate_grace_penalty(days_overdue, tier):",
            '    ansi_code = "\\x1b[31m" + "\x1b[31mWARN\x1b[0m"',
            '    GRACE_CAP_CODE = "GC_8821"',
            '    return days_overdue * 15 if tier == "gold" else days_overdue * 2',
        ].join("\n");
        lines.push(targetBlock);
        for (let i = 1500; i < 3000; i++) {
            lines.push(`def helper_${i}(x):\n    return x * ${i}`);
        }
        const bigPath = path.join(tmp, "ledger.py");
        fs.writeFileSync(bigPath, `${lines.join("\n")}\n`, "utf8");

        const client = new AgentZipDaemonClient({ sessionId: "read-big" });
        const { pi, tools, handlers } = makeMockPi();
        createAgentZipTruncationExtension(client, {
            arm: "az_bm25",
            previewBytes: 8192,
            grepWindowBytes: 300,
            grepArchiveCapBytes: 512 * 1024,
            readArchiveCapBytes: 1024 * 1024,
            bashArchiveCapBytes: 1024 * 1024,
        })(pi);

        const ctx = makeCtx(tmp, "Fix calculate_grace_penalty for gold tier and report GRACE_CAP_CODE");
        const res = await tools.get("read").execute("r1", { path: "ledger.py" }, undefined, undefined, ctx);
        const text = res.content[0].text;
        assert.ok(Buffer.byteLength(text, "utf8") <= 8192);
        // Exact verbatim block (edit.oldText compatible, including literal ANSI!)
        assert.ok(text.includes(targetBlock), "expected verbatim edit-safe targetBlock in 1st read");

        // Explicit offset/limit passes through verbatim without invoking BM25
        const paged = await tools.get("read").execute("r2", { path: "ledger.py", offset: 1, limit: 3 }, undefined, undefined, ctx);
        assert.ok(paged.content[0].text.startsWith("# module header\nimport sys"));

        for (const h of handlers.get("session_shutdown") || []) await h({}, ctx);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test("az_naive vs az_bm25 on large bash output with traceback, ANSI, CR, and secret", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "azpi-ext-bash-"));
    try {
        const script = path.join(tmp, "noisy.py");
        fs.writeFileSync(
            script,
            [
                "import sys",
                "print('\\x1b[32mStarting suite\\x1b[0m')",
                "print('Progress 10%\\rProgress 100%')",
                "print('token=sk-proj-1234567890abcdefghijklmnop')",
                "for i in range(600): print(f'ok_{i:04d} ' + 'a'*40)",
                "print('Traceback (most recent call last):')",
                "print('  File \"parser.py\", line 42')",
                "print('AssertionError: ERROR_SENTINEL_7319 csv_v2 quote mismatch')",
                "for i in range(1800): print(f'worker_teardown_{i:04d} ' + 'z'*45)",
                "sys.exit(1)",
            ].join("\n"),
            "utf8",
        );

        // Run az_bm25
        const clientBm25 = new AgentZipDaemonClient({ sessionId: "bash-bm25" });
        const m1 = makeMockPi();
        createAgentZipTruncationExtension(clientBm25, {
            arm: "az_bm25",
            previewBytes: 6144,
            grepWindowBytes: 300,
            grepArchiveCapBytes: 512 * 1024,
            readArchiveCapBytes: 1024 * 1024,
            bashArchiveCapBytes: 1024 * 1024,
        })(m1.pi);

        const ctx = makeCtx(tmp, "Run noisy.py and find the parser error");
        const streamedUpdates = [];
        const b1 = await m1.tools.get("bash").execute(
            "b1",
            { command: "python noisy.py" },
            undefined,
            (u) => streamedUpdates.push(u),
            ctx,
        );
        const t1 = b1.content[0].text;
        assert.equal(b1.isError, true);
        assert.ok(Buffer.byteLength(t1, "utf8") <= 6144);
        assert.ok(t1.includes("ERROR_SENTINEL_7319"), "az_bm25 must surface mid-stream traceback on 1st call");
        assert.ok(!t1.includes("sk-proj-1234567890"), "secret must be redacted in content");
        assert.ok(!JSON.stringify(b1.structuredContent ?? "").includes("sk-proj-1234567890"), "secret must not leak in structuredContent");
        assert.ok(!JSON.stringify(b1.details ?? "").includes("sk-proj-1234567890"), "secret must not leak in details");
        assert.ok(!JSON.stringify(streamedUpdates).includes("sk-proj-1234567890"), "secret must not leak via streaming onUpdate");
        assert.ok(!JSON.stringify(streamedUpdates).includes("fullOutputPath"), "raw temp fullOutputPath must not leak via streaming onUpdate");
        assert.equal(b1.details?.truncation?.content, undefined, "details.truncation.content must be stripped");
        assert.equal("focus" in m1.tools.get("grep").parameters.properties, false, "az_bm25 must not expose focus parameter (S2a schema trim)");
        assert.equal("focus" in m1.tools.get("read").parameters.properties, false, "az_bm25 must not expose focus parameter (S2a schema trim)");
        assert.equal("focus" in m1.tools.get("bash").parameters.properties, false, "az_bm25 must not expose focus parameter (S2a schema trim)");
        assert.ok(t1.includes("[Error scan:"), "az_bm25 bash preview must include exhaustive error-scan footer");
        assert.ok(t1.includes("Command exited with code 1"));
        for (const h of m1.handlers.get("session_shutdown") || []) await h({}, ctx);

        // Run az_naive (tail only + handle)
        const clientNaive = new AgentZipDaemonClient({ sessionId: "bash-naive" });
        const m2 = makeMockPi();
        createAgentZipTruncationExtension(clientNaive, {
            arm: "az_naive",
            previewBytes: 6144,
            grepWindowBytes: 300,
            grepArchiveCapBytes: 512 * 1024,
            readArchiveCapBytes: 1024 * 1024,
            bashArchiveCapBytes: 1024 * 1024,
        })(m2.pi);

        const b2 = await m2.tools.get("bash").execute("b2", { command: "python noisy.py" }, undefined, undefined, ctx);
        const t2 = b2.content[0].text;
        assert.equal(b2.isError, true);
        assert.ok(Buffer.byteLength(t2, "utf8") <= 6144);
        assert.ok(!t2.includes("ERROR_SENTINEL_7319"), "az_naive keeps only tail so mid-stream traceback stays in archive");
        assert.match(t2, /artifact_id=1/);
        // Recoverable via archive_query!
        const rec = await m2.tools.get("archive_query").execute(
            "q2",
            { mode: "literal", artifact_id: 1, query: "ERROR_SENTINEL_7319", budget_bytes: 1024 },
            undefined,
            undefined,
            ctx,
        );
        assert.ok(rec.content[0].text.includes("ERROR_SENTINEL_7319"));
        assert.equal("focus" in m2.tools.get("grep").parameters.properties, false, "az_naive must not expose focus parameter");
        assert.equal("focus" in m2.tools.get("read").parameters.properties, false, "az_naive must not expose focus parameter");
        assert.equal("focus" in m2.tools.get("bash").parameters.properties, false, "az_naive must not expose focus parameter");
        for (const h of m2.handlers.get("session_shutdown") || []) await h({}, ctx);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test("sensitive .env redaction holds across truncated read and grep (preview, details, and archive)", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "azpi-ext-sec-"));
    try {
        const padding = "DUMMY_PAD_KEY=0123456789abcdef\n".repeat(2200);
        const envText = `${padding}OPENAI_API_KEY=sk-proj-SUPERSECRETVALUE9988776655\nGEMINI_API_KEY=AIzaSySecretTokenValue1234567890\nLONG_SECRET_LINE=${"x".repeat(600)}OPENAI_API_KEY=sk-proj-LONGSECRET1122334455\n`;
        fs.writeFileSync(path.join(tmp, ".env"), envText, "utf8");

        const archiveDir = path.join(tmp, "archive");
        const client = new AgentZipDaemonClient({ sessionId: "sec-test", archiveDir });
        const { pi, tools, handlers } = makeMockPi();
        createAgentZipTruncationExtension(client, {
            arm: "az_bm25",
            previewBytes: 6144,
            grepWindowBytes: 300,
            grepArchiveCapBytes: 512 * 1024,
            readArchiveCapBytes: 1024 * 1024,
            bashArchiveCapBytes: 1024 * 1024,
        })(pi);

        const ctx = makeCtx(tmp, "Inspect OPENAI_API_KEY in .env");
        const r = await tools.get("read").execute("sec-r1", { path: ".env" }, undefined, undefined, ctx);
        assert.ok(!JSON.stringify(r).includes("SUPERSECRETVALUE"), "read must redact .env across content/details/structuredContent");
        assert.ok(!JSON.stringify(r).includes("AIzaSySecretToken"), "read must redact GEMINI_API_KEY");
        assert.equal(r.details?.truncation?.content, undefined);

        const g = await tools.get("grep").execute("sec-g1", { pattern: "OPENAI_API_KEY", path: "." }, undefined, undefined, ctx);
        assert.ok(!JSON.stringify(g).includes("LONGSECRET1122334455"), "grep must redact .env matches");
        assert.equal(g.details?.truncation?.truncated, true);
        assert.equal(g.details?.truncation?.content, undefined);

        // Verify archived bytes also contain zero raw secret values
        const q = await tools.get("archive_query").execute(
            "sec-q1",
            { mode: "literal", query: "LONGSECRET1122334455", budget_bytes: 1024 },
            undefined,
            undefined,
            ctx,
        );
        assert.ok(!q.content[0].text.includes("LONGSECRET1122334455"), "secret must not exist in .azb archive");

        for (const h of handlers.get("session_shutdown") || []) await h({}, ctx);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test("az_naive on long-line grep caps lines to 500 chars like stock Pi while archiving full line", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "azpi-ext-naive-grep-"));
    try {
        const prefix = "var a=1;".repeat(4000); // 32,000 bytes
        const target = 'function deepSymbol(){return "DEEP_42";}';
        fs.writeFileSync(path.join(tmp, "bundle.min.js"), `${prefix}${target}\n`, "utf8");

        const client = new AgentZipDaemonClient({ sessionId: "naive-grep" });
        const { pi, tools, handlers } = makeMockPi();
        createAgentZipTruncationExtension(client, {
            arm: "az_naive",
            previewBytes: 4096,
            grepWindowBytes: 300,
            grepArchiveCapBytes: 512 * 1024,
            readArchiveCapBytes: 1024 * 1024,
            bashArchiveCapBytes: 1024 * 1024,
        })(pi);

        const ctx = makeCtx(tmp, "Find deepSymbol");
        const g = await tools.get("grep").execute("ng1", { pattern: "deepSymbol", path: "." }, undefined, undefined, ctx);
        const text = g.content[0].text;
        assert.ok(text.includes("... [truncated]"), "az_naive must apply 500-char line head truncation on grep");
        assert.ok(!text.includes("DEEP_42"), "az_naive head truncation should not expose col 32000 target on 1st call");
        assert.match(text, /artifact_id=1/);

        // Still recoverable via archive_query!
        const q = await tools.get("archive_query").execute(
            "ng-q1",
            { mode: "literal", artifact_id: 1, query: "deepSymbol", budget_bytes: 1024 },
            undefined,
            undefined,
            ctx,
        );
        assert.ok(q.content[0].text.includes("DEEP_42"));
        for (const h of handlers.get("session_shutdown") || []) await h({}, ctx);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test("bash log exceeding bashArchiveCapBytes preserves head+tail instead of dropping late failure", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "azpi-ext-bigbash-"));
    try {
        const script = path.join(tmp, "huge_ci.py");
        fs.writeFileSync(
            script,
            [
                "import sys",
                "print('HEAD_BANNER_MARKER_001')",
                "for i in range(2500): print(f'worker_ok_{i:04d} ' + 'x'*50)",
                "print('^[[31mFAIL^[[0m late_ci_check: LATE_TAIL_FAILURE_9991')",
                "sys.exit(1)",
            ].join("\n"),
            "utf8",
        );

        const client = new AgentZipDaemonClient({ sessionId: "big-bash-cap" });
        const { pi, tools, handlers } = makeMockPi();
        createAgentZipTruncationExtension(client, {
            arm: "az_bm25",
            previewBytes: 6144,
            grepWindowBytes: 300,
            grepArchiveCapBytes: 512 * 1024,
            readArchiveCapBytes: 1024 * 1024,
            bashArchiveCapBytes: 64 * 1024, // smaller than ~150KB output!
        })(pi);

        const ctx = makeCtx(tmp, "Run huge_ci.py");
        const res = await tools.get("bash").execute("bb1", { command: "python huge_ci.py" }, undefined, undefined, ctx);
        const txt = res.content[0].text;
        assert.equal(res.isError, true);
        assert.ok(Buffer.byteLength(txt, "utf8") <= 6144);
        assert.ok(txt.includes("LATE_TAIL_FAILURE_9991"), "late failure past bashArchiveCapBytes must survive via head+tail cap");
        assert.ok(!txt.includes("^[[31m"), "caret-escaped ANSI must be stripped");

        // Head banner must ALSO be archived in .azb!
        const q = await tools.get("archive_query").execute(
            "bb-q1",
            { mode: "literal", artifact_id: 1, query: "HEAD_BANNER_MARKER_001", budget_bytes: 1024 },
            undefined,
            undefined,
            ctx,
        );
        assert.ok(q.content[0].text.includes("HEAD_BANNER_MARKER_001"), "head banner must survive head+tail cap");
        for (const h of handlers.get("session_shutdown") || []) await h({}, ctx);

        // Regression: tiny bashArchiveCapBytes (< 4096) must never throw RangeError
        const clientSmall = new AgentZipDaemonClient({ sessionId: "tiny-bash-cap" });
        const { pi: pi2, tools: tools2, handlers: handlers2 } = makeMockPi();
        createAgentZipTruncationExtension(clientSmall, {
            arm: "az_bm25",
            previewBytes: 2048,
            grepWindowBytes: 300,
            grepArchiveCapBytes: 512 * 1024,
            readArchiveCapBytes: 1024 * 1024,
            bashArchiveCapBytes: 2048,
        })(pi2);
        const resSmall = await tools2.get("bash").execute("bb2", { command: "python huge_ci.py" }, undefined, undefined, ctx);
        assert.equal(resSmall.isError, true);
        assert.ok(resSmall.content[0].text.includes("LATE_TAIL_FAILURE_9991"));
        for (const h of handlers2.get("session_shutdown") || []) await h({}, ctx);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test("grep overflow drops zero-score padding, attaches +-2 auto-context, and skips sensitive .env context", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "azpi-ext-grep-ov-"));
    const client = new AgentZipDaemonClient({ sessionId: "grep-ov-ctx" });
    const { pi, tools, handlers } = makeMockPi();
    const ctx = makeCtx(tmp, "Find where invoice_tax_calculator is passed to dispatch_request");
    try {
        // Create 150 matches across several files + one target with surrounding lines
        for (let f = 0; f < 6; f++) {
            const lines = [];
            for (let i = 0; i < 30; i++) {
                lines.push(`val_${f}_${i} = dispatch_request(ctx, idx=${i})`);
            }
            fs.writeFileSync(path.join(tmp, `mod_${f}.py`), `${lines.join("\n")}\n`, "utf8");
        }
        fs.writeFileSync(
            path.join(tmp, "billing.py"),
            [
                "def compute_invoice_total(amount):",
                "    # CONTEXT_BEFORE_SENTINEL_112",
                "    tax = dispatch_request(invoice_tax_calculator, amount)",
                "    # CONTEXT_AFTER_SENTINEL_223",
                "    return amount + tax",
            ].join("\n") + "\n",
            "utf8",
        );

        createAgentZipTruncationExtension(client, {
            arm: "az_bm25",
            previewBytes: 12 * 1024,
            grepWindowBytes: 500,
            grepArchiveCapBytes: 512 * 1024,
            readArchiveCapBytes: 1024 * 1024,
            bashArchiveCapBytes: 1024 * 1024,
        })(pi);

        const g = await tools.get("grep").execute("gov1", { pattern: "dispatch_request", path: "." }, undefined, undefined, ctx);
        const txt = g.content[0].text;
        assert.ok(Buffer.byteLength(txt, "utf8") <= 12 * 1024);
        assert.ok(Buffer.byteLength(txt, "utf8") < 3000, `expected lean grep overflow preview (<3KB), got ${Buffer.byteLength(txt, "utf8")} B`);
        assert.ok(txt.includes("invoice_tax_calculator"), "target match must rank #1");
        assert.ok(txt.includes("CONTEXT_BEFORE_SENTINEL_112"), "auto -2 context line must be attached");
        assert.ok(txt.includes("CONTEXT_AFTER_SENTINEL_223"), "auto +2 context line must be attached");
        assert.equal(g.details?.truncation?.outputBytes, Buffer.byteLength(txt, "utf8"));

        // Sensitive .env overflow must NEVER read unredacted neighbor lines from disk!
        const envLines = [];
        for (let i = 0; i < 120; i++) {
            envLines.push(`ROW_${i}=dispatch_request_val_${i}`);
        }
        envLines.push("NEIGHBOR_BEFORE=sk-proj-NEVERLEAKNEIGHBOR1122334455");
        envLines.push("TARGET_ENV=dispatch_request_invoice_tax_calculator");
        envLines.push("NEIGHBOR_AFTER=AIzaSyNeverLeakAfterNeighbor99887766");
        fs.writeFileSync(path.join(tmp, ".env"), `${envLines.join("\n")}\n`, "utf8");

        const gEnv = await tools.get("grep").execute("gov2", { pattern: "dispatch_request", path: ".env" }, undefined, undefined, ctx);
        assert.ok(!JSON.stringify(gEnv).includes("NEVERLEAKNEIGHBOR1122334455"), "sensitive .env neighbor must never leak via auto-context");
        assert.ok(!JSON.stringify(gEnv).includes("NeverLeakAfterNeighbor99887766"), "sensitive .env neighbor must never leak via auto-context");

        // Sensitive directory (`secrets/prod.yaml`) MUST ALSO redact and skip auto-context!
        const secDir = path.join(tmp, "secrets");
        fs.mkdirSync(secDir, { recursive: true });
        const secLines = [];
        for (let i = 0; i < 120; i++) {
            secLines.push(`ROW_${i}=dispatch_request_sec_${i}`);
        }
        secLines.push("TARGET_HOST=dispatch_request_invoice_tax_calculator");
        secLines.push("OPENAI_API_KEY=sk-proj-SECRETSDIRLEAK9988776655443322");
        fs.writeFileSync(path.join(secDir, "prod.yaml"), `${secLines.join("\n")}\n`, "utf8");

        const gSecDir = await tools.get("grep").execute("gov3", { pattern: "dispatch_request", path: "secrets" }, undefined, undefined, ctx);
        assert.ok(!JSON.stringify(gSecDir).includes("SECRETSDIRLEAK9988776655443322"), "secrets/ directory grep must never leak neighbor secret");

        const gRootWithSec = await tools.get("grep").execute("gov4", { pattern: "dispatch_request", path: "." }, undefined, undefined, ctx);
        assert.ok(!JSON.stringify(gRootWithSec).includes("SECRETSDIRLEAK9988776655443322"), "root directory grep must never leak secrets/prod.yaml neighbor");
        assert.ok(!JSON.stringify(gRootWithSec).includes("NEVERLEAKNEIGHBOR1122334455"), "root directory grep must never leak .env neighbor");

        // Adjacent same-file matches must NEVER invert line order (e.g. L13 printed before L12)!
        fs.writeFileSync(
            path.join(tmp, "adj.py"),
            [
                "def adjacent_invoice_handler(a, b):",
                "    # ADJ_BEFORE_LINE",
                "    x = dispatch_request(invoice_tax_calculator, a)",
                "    y = dispatch_request(invoice_tax_calculator, b)",
                "    # ADJ_AFTER_LINE",
                "    return x + y",
            ].join("\n") + "\n",
            "utf8",
        );
        const adjCtx = makeCtx(tmp, "Inspect adjacent_invoice_handler invoice_tax_calculator in adj.py");
        const gAdj = await tools.get("grep").execute("gov5", { pattern: "dispatch_request", path: "." }, undefined, undefined, adjCtx);
        const adjTxt = gAdj.content[0].text;
        const posL3 = adjTxt.indexOf("adj.py:3:");
        const posL4 = adjTxt.indexOf("adj.py:4:");
        const posL5 = adjTxt.indexOf("adj.py-5-");
        if (posL3 !== -1 && posL4 !== -1 && posL5 !== -1) {
            assert.ok(posL3 < posL4 && posL4 < posL5, `adjacent match line order inverted:\n${adjTxt}`);
        }

        // Enclosing class/def signature header MUST be attached on top-3 grep overflow hits even when >3 lines above!
        fs.writeFileSync(
            path.join(tmp, "nested_scope.py"),
            [
                "class AreaPlotSpecial:",
                "    def __init__(self, data):",
                "        self.a = 1",
                "        self.b = 2",
                "        self.c = 3",
                "        self.d = 4",
                "        if self.logy:",
                "            dispatch_request(unique_enclosing_probe_771)",
                "        return None",
            ].join("\n") + "\n",
            "utf8",
        );
        const encCtx = makeCtx(
            tmp,
            "Find where AreaPlotSpecial calls unique_enclosing_probe_771\nWrite `result.json` with exact JSON keys:\n- \"file\": exact relative file path\nDo not modify any source files.",
        );
        const gEnc = await tools.get("grep").execute("gov6", { pattern: "dispatch_request", path: "." }, undefined, undefined, encCtx);
        const encTxt = gEnc.content[0].text;
        assert.ok(encTxt.includes("nested_scope.py:8:"), `target match must be surfaced:\n${encTxt}`);
        assert.ok(
            encTxt.includes("nested_scope.py-2-     def __init__(self, data):") &&
                encTxt.includes("nested_scope.py-1- class AreaPlotSpecial:"),
            `top-3 auto-context must attach enclosing def & class headers:\n${encTxt}`,
        );

        // Multiline Python def signature (`):` at same indent) must NOT stop enclosing-header lookup!
        fs.writeFileSync(
            path.join(tmp, "multiline_sig.py"),
            [
                "class MultilinePlot:",
                "    def configure_axis(",
                "        self,",
                "        scale: str,",
                "        bounds: tuple,",
                "    ) -> None:",
                "        a = 1",
                "        b = 2",
                "        c = 3",
                "        d = 4",
                "        dispatch_request(unique_multiline_sig_probe_882)",
                "        return None",
            ].join("\n") + "\n",
            "utf8",
        );
        const mlCtx = makeCtx(tmp, "Inspect MultilinePlot configure_axis unique_multiline_sig_probe_882");
        const gMl = await tools.get("grep").execute("gov7", { pattern: "dispatch_request", path: "." }, undefined, undefined, mlCtx);
        const mlTxt = gMl.content[0].text;
        assert.ok(mlTxt.includes("multiline_sig.py:11:"), `multiline target must surface:\n${mlTxt}`);
        assert.ok(
            mlTxt.includes("multiline_sig.py-2-     def configure_axis(") &&
                mlTxt.includes("multiline_sig.py-1- class MultilinePlot:"),
            `multiline signature def & class headers must be attached:\n${mlTxt}`,
        );
    } finally {
        for (const h of handlers.get("session_shutdown") || []) await h({}, ctx);
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test("az_evidence gives the first bash observation a query-specific witness without changing archive bytes", async t => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "azpi-evidence-"));
    const before = process.env.AGENTZIP_PI_ARM;
    t.after(() => {
        if (before === undefined) delete process.env.AGENTZIP_PI_ARM;
        else process.env.AGENTZIP_PI_ARM = before;
        fs.rmSync(tmp, { recursive: true, force: true });
    });
    const pad = "normal build output and scheduling information\n".repeat(800);
    fs.writeFileSync(path.join(tmp, "test.log"),
        pad + "applyRefundPolicy: observed code F_07291\n" + pad + "ERROR: failed to finalize\n" + pad);
    async function run(arm) {
        process.env.AGENTZIP_PI_ARM = arm;
        const { pi, tools, handlers } = makeMockPi();
        const client = new AgentZipDaemonClient({ archiveDir: path.join(tmp, arm) });
        createAgentZipTruncationExtension(client, { ...loadConfig(), previewBytes: 4096 })(pi);
        const ctx = makeCtx(tmp, "What happened in applyRefundPolicy?");
        try {
            const r = await tools.get("bash").execute("b", { command: "cat test.log; exit 3" }, undefined, undefined, ctx);
            const q = await tools.get("archive_query").execute("q", {
                mode: "slice", artifact_id: 1, line_start: 801, line_end: 801,
            }, undefined, undefined, ctx);
            assert.ok(r.isError);
            assert.ok(Buffer.byteLength(r.content[0].text) <= 4096);
            assert.match(r.content[0].text, /Command exited with code 3/);
            assert.match(q.content[0].text, /F_07291/);
            return { preview: r.content[0].text, archived: q.content[0].text, bytes: r.details.agentzip.raw_bytes };
        } finally {
            for (const h of handlers.get("session_shutdown")) await h({}, ctx);
        }
    }
    const control = await run("az_bm25");
    const candidate = await run("az_evidence");
    assert.doesNotMatch(control.preview, /F_07291/);
    assert.match(candidate.preview, /F_07291/);
    assert.match(candidate.preview, /failed to finalize/);
    assert.equal(candidate.archived, control.archived);
    assert.equal(candidate.bytes, control.bytes);
});

test("az_linked pairs a short verdict with a distant traceback and preserves actual Pi archive lookup", async t => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "azpi-linked-"));
    const previous = process.env.AGENTZIP_PI_ARM;
    t.after(() => {
        if (previous === undefined) delete process.env.AGENTZIP_PI_ARM;
        else process.env.AGENTZIP_PI_ARM = previous;
        fs.rmSync(root, { recursive: true, force: true });
    });
    const pad = "running next job in clean workspace\n".repeat(1200);
    const text = pad + "test_calc F\n" + pad + "______ lib/test_cost.py:test_calc ______\n" +
        "  File \"lib/test_cost.py\", line 14, in test_calc\nAssertionError: quoted 42, got 37\n" + pad;
    fs.writeFileSync(path.join(root, "check.log"), text);
    fs.writeFileSync(path.join(root, "ok.log"), "1 passed\n");
    process.env.AGENTZIP_PI_ARM = "az_linked";
    assert.equal(loadConfig().arm, "az_linked");
    const { pi, tools } = makeMockPi();
    const client = new AgentZipDaemonClient({ archiveDir: path.join(root, "store") });
    const ctx = makeCtx(root, "What caused this test failure?");
    createAgentZipTruncationExtension(client, { ...loadConfig(), bashPreviewBytes: 2048 })(pi);
    try {
        const run = cmd => tools.get("bash").execute("b", { command: cmd }, undefined, undefined, ctx);
        const small = await run("cat ok.log");
        assert.equal(small.content[0].text.trim(), "1 passed");
        assert.equal(small.details?.agentzip, undefined);
        const r = await run("cat check.log; exit 9");
        assert.equal(r.structuredContent.exit_code, 9);
        assert.equal(r.details.agentzip.arm, "az_linked");
        assert.ok(Buffer.byteLength(r.content[0].text) <= 2048);
        assert.match(r.content[0].text, /test_calc F/);
        assert.match(r.content[0].text, /AssertionError: quoted 42, got 37/);
        assert.match(r.content[0].text, /Command exited with code 9$/);
        const q = await tools.get("archive_query").execute("q", {
            mode: "slice", artifact_id: r.details.agentzip.artifact_id, line_start: 2404, line_end: 2404,
        }, undefined, undefined, ctx);
        assert.match(q.content[0].text, /AssertionError: quoted 42, got 37/);
    } finally {
        await client.shutdown();
    }
});

test("explicit follow-up is bound to one turn, branch, session, tool ID and archive", async () => {
    const { FollowupView, followupTestName } = await import("../followup.ts");
    assert.equal(followupTestName("上次 test_alpha 为什么失败？"), "test_alpha");
    assert.equal(followupTestName("Result of a/test_file.py::TestBox::test_sum[2]?"), "a/test_file.py::TestBox::test_sum[2]");
    assert.equal(followupTestName("Did test_a (pkg.TestThing) pass?"), "test_a (pkg.TestThing)");
    for (const prompt of ["Find test_alpha", "Why did test_one and test_two fail?",
        "Why did https://example.invalid/test_x fail?", "结果 test_a\n多行", "Why did tests/test_file.py fail?"]) {
        assert.equal(followupTestName(prompt), undefined, prompt);
    }
    const { pi, handlers } = makeMockPi();
    const v = new FollowupView();
    v.install(pi);
    const prompt = { role: "user", content: "What was the result of test_alpha?", timestamp: 100 };
    const last = { role: "toolResult", toolName: "bash", toolCallId: "a",
        details: { agentzip: { arm: "az_linked", artifact_id: 7 } },
        content: [{type: "text", text: "PASSED lib::test_alpha_beta\nFAILED lib::test_x - TypeError: test_alpha"}] };
    let requests = 0;
    const client = { query: async params => {
        requests++;
        assert.equal(params.artifact_id, 7);
        assert.equal(params.query, "test_alpha");
        assert.equal(params.mode, "test_evidence");
        return { matches: [{text: "PASSED lib::test_alpha"}], formatted_text: "PASSED lib::test_alpha" };
    }};
    const run = (messages, sid = "test-session") =>
        handlers.get("context_with_system")[0]({messages}, { sessionManager: {getSessionId: () => sid} });
    v.remember("test-session", "a", 7, client);
    for (const msgs of [[prompt], [last, prompt, prompt], [last, prompt, {role:"assistant"}],
        [{...last, toolCallId:"b"}, prompt],
        [{...last, details:{agentzip:{arm:"az_linked", artifact_id:8}}},prompt],
        [last, {...last, toolCallId:"new"}, prompt], [last, {role:"compactionSummary"}, prompt],
        [{...last, content:[{type:"text",text:"PASSED lib::test_alpha"}]},prompt],
        [{...last, content:[{type:"text",text:"FAILED lib::test_alpha - KeyError: absent"}]},prompt]]) {
        assert.equal(await run(msgs), undefined);
    }
    assert.equal(await run([last, prompt], "new-session"), undefined);
    assert.equal(requests, 0);
    const answer = await run([last,prompt]);
    assert.equal(requests, 1);
    assert.equal(last.content.length, 1);
    assert.equal(answer.messages[0].content.length, 2);
    v.clear();
    assert.equal(await run([last, prompt]), undefined);
});

test("one empty scoped read may reuse only the same turn's supplement, without another lookup", async () => {
    const { FollowupView } = await import("../followup.ts");
    const prior = { role: "toolResult", toolName: "bash", toolCallId: "b",
        details: { agentzip: { arm: "az_linked", artifact_id: 7 } },
        content: [{type:"text", text:"FAILED suite::test_other - IOError: down"}] };
    const user = {role: "user", timestamp: 8, content: "上轮 suite::test_alpha[0] 结果如何？"};
    const call = {type:"toolCall", id:"q", name:"archive_query", arguments:{query:"test_alpha\\[0\\]"}};
    const step = {role:"assistant", content:[call]};
    const read = {role:"toolResult", toolName:"archive_query", toolCallId:"q", isError:false,
        details:{mode:"literal", artifact_id:7, match_count:0}, content:[{type:"text", text:"No matches found"}]};
    const event = [prior, user, step, read];
    const before = JSON.stringify(event);
    let queries = 0;
    for (const hold of [false, true]) {
        const v = new FollowupView(hold);
        const { pi, handlers } = makeMockPi();
        v.install(pi);
        v.remember("test", "b", 7, {query: async () => {
            queries++;
            return {matches:[{text:"PASSED suite::test_alpha[0]"}], formatted_text:"PASSED suite::test_alpha[0]"};
        }});
        const run = (messages,sid="test") =>
            handlers.get("context_with_system")[0]({messages},{sessionManager:{getSessionId:()=>sid}});
        const prime = async () => {
            const view = await run([prior,user]);
            assert.equal(view.messages[0].content.length,2);
            return view.messages[0];
        };
        const initial = await prime();
        const count = queries;
        const retained = await run(event);
        if (hold) {
            assert.deepEqual(retained.messages[0],initial);
            assert.equal(retained.messages.at(-1),read);
        } else assert.equal(retained,undefined);
        assert.equal(await run(event),undefined);
        assert.equal(queries,count);
        if (!hold) continue;
        for (const changed of [
            [prior,user,step,{...read, details:{...read.details,match_count:1}}],
            [prior,user,step,{...read, details:{...read.details,mode:"slice"}}],
            [prior,user,step,{...read, details:{...read.details,artifact_id:9}}],
            [prior,user,step,{...read, isError:true}],
            [prior,user,step,{...read, toolCallId:"x"}],
            [prior,user,step,{...read, toolName:"read"}],
            [prior,user,{...step,content:[call,call]},read],
            [prior,user,{...step,content:[{...call,arguments:{query:"test_alpha[1]"}}]},read],
            [prior,user,{...step,content:[{...call,arguments:{query:"test_b"}}]},read],
            [prior,{...user,timestamp:9},step,read],
            [prior,{role:"compactionSummary"},user,step,read],
            [{...prior,toolCallId:"branch"},user,step,read],
            [prior,user,step,read,step,read],
        ]) {
            await prime();
            const n = queries;
            assert.equal(await run(changed),undefined);
            assert.equal(await run(event),undefined);
            assert.equal(queries,n);
        }
        await prime();
        assert.equal(await run(event,"other"),undefined);
        for (const hook of ["before_agent_start","agent_end"]) {
            await prime();
            handlers.get(hook)[0]();
            assert.equal(await run(event),undefined);
        }
    }
    assert.equal(JSON.stringify(event),before);
});

test("Track A compaction budget calibration: long bash, minified read, parallel tools, and reversible kill-switch", async () => {
    const { calibrateCompactionPreparation } = await import("../compaction-calibration.ts");
    const makeMsg = (id, parentId, message) => ({
        type: "message",
        id,
        parentId,
        timestamp: new Date().toISOString(),
        message,
    });

    // 0. Reversible switch check (`AGENTZIP_CALIBRATED_COMPACTION=0` disables hook; schema stays identical)
    const capTools = (m) =>
        JSON.stringify(
            [...m.tools.values()].map((t) => ({
                name: t.name,
                label: t.label,
                defaultActive: t.defaultActive,
                description: t.description,
                promptSnippet: t.promptSnippet,
                promptGuidelines: t.promptGuidelines,
                parameters: t.parameters,
            })),
        );
    const mOn = makeMockPi();
    createAgentZipTruncationExtension(undefined, {
        arm: "az_bm25",
        previewBytes: 12288,
        grepWindowBytes: 500,
        grepArchiveCapBytes: 2 * 1024 * 1024,
        readArchiveCapBytes: 10 * 1024 * 1024,
        bashArchiveCapBytes: 10 * 1024 * 1024,
        calibratedCompactionBudget: true,
    })(mOn.pi);
    assert.equal((mOn.handlers.get("session_before_compact") || []).length, 1, "enabled flag registers session_before_compact");

    const mOff = makeMockPi();
    createAgentZipTruncationExtension(undefined, {
        arm: "az_bm25",
        previewBytes: 12288,
        grepWindowBytes: 500,
        grepArchiveCapBytes: 2 * 1024 * 1024,
        readArchiveCapBytes: 10 * 1024 * 1024,
        bashArchiveCapBytes: 10 * 1024 * 1024,
        calibratedCompactionBudget: false,
    })(mOff.pi);
    assert.equal((mOff.handlers.get("session_before_compact") || []).length, 0, "reversible kill-switch disables session_before_compact");
    assert.equal(capTools(mOn), capTools(mOff), "calibratedCompactionBudget toggle must not alter tool schemas");
    assert.equal(Buffer.byteLength(capTools(mOn), "utf8"), 3611, "tool schema bytes must remain 3,611 B");

    // 1. Long bash regression: two 12KB dense bash previews (~6,500 real tok each) -> drops stale bash1, retains active bash2 & recent read
    const bashEntries = [
        makeMsg("b1", null, { role: "user", content: "Fix all CI stages." }),
        makeMsg("b2", "b1", { role: "assistant", content: [{ type: "toolCall", id: "bc1", name: "bash", arguments: { command: "python run_ci.py" } }], usage: { input: 2000, cacheRead: 0, output: 120, totalTokens: 2120 }, stopReason: "toolUse" }),
        makeMsg("b3", "b2", { role: "toolResult", toolCallId: "bc1", toolName: "bash", content: [{ type: "text", text: "ERR_STAGE1 " + "x".repeat(12200) }] }),
        makeMsg("b4", "b3", { role: "assistant", content: [{ type: "toolCall", id: "bc2", name: "edit", arguments: { path: "app.py" } }], usage: { input: 6620, cacheRead: 2000, output: 150, totalTokens: 8770 }, stopReason: "toolUse" }),
        makeMsg("b5", "b4", { role: "toolResult", toolCallId: "bc2", toolName: "edit", content: [{ type: "text", text: "edited" }] }),
        makeMsg("b6", "b5", { role: "assistant", content: [{ type: "toolCall", id: "bc3", name: "bash", arguments: { command: "python run_ci.py" } }], usage: { input: 180, cacheRead: 8620, output: 140, totalTokens: 8940 }, stopReason: "toolUse" }),
        makeMsg("b7", "b6", { role: "toolResult", toolCallId: "bc3", toolName: "bash", content: [{ type: "text", text: "ERR_STAGE2 " + "y".repeat(12200) }] }),
        makeMsg("b8", "b7", { role: "assistant", content: [{ type: "toolCall", id: "bc4", name: "read", arguments: { path: "app.py" } }], usage: { input: 6640, cacheRead: 8800, output: 120, totalTokens: 15560 }, stopReason: "toolUse" }),
        makeMsg("b9", "b8", { role: "toolResult", toolCallId: "bc4", toolName: "read", content: [{ type: "text", text: "def fix(): pass\n".repeat(40) }] }),
    ];
    const prepBash = {
        firstKeptEntryId: "b2",
        messagesToSummarize: [],
        turnPrefixMessages: [bashEntries[0].message],
        isSplitTurn: true,
        tokensBefore: 24500,
        previousSummary: undefined,
        fileOps: { read: new Set(), written: new Set(), edited: new Set() },
        settings: { enabled: true, reserveTokens: 8000, keepRecentTokens: 8000 },
    };
    const resBash = calibrateCompactionPreparation(prepBash, bashEntries, true);
    assert.equal(resBash.applied, true);
    assert.equal(resBash.origKeptBigBash, 2);
    assert.equal(resBash.newKeptBigBash, 1, "must retain active newest bash while summarizing stale bash1");
    assert.equal(prepBash.firstKeptEntryId, "b4");
    assert.ok(resBash.newKeptRealTokens <= 8000 && resBash.newKeptRealTokens >= 6500);

    // 2. Minified read regression: dense 12KB single-line minified JS read (~7,300 real tok) at latest turn must NOT be sliced away!
    const minReadEntries = [
        makeMsg("r1", null, { role: "user", content: "Inspect minified vendor bundle and patch auth." }),
        makeMsg("r2", "r1", { role: "assistant", content: [{ type: "toolCall", id: "rc1", name: "bash", arguments: { command: "node run_ci.js" } }], usage: { input: 2000, cacheRead: 0, output: 100, totalTokens: 2100 }, stopReason: "toolUse" }),
        makeMsg("r3", "r2", { role: "toolResult", toolCallId: "rc1", toolName: "bash", content: [{ type: "text", text: "ERR_AUTH " + "a".repeat(12200) }] }),
        makeMsg("r4", "r3", { role: "assistant", content: [{ type: "toolCall", id: "rc2", name: "read", arguments: { path: "vendor/policy.min.js" } }], usage: { input: 6600, cacheRead: 2000, output: 110, totalTokens: 8710 }, stopReason: "toolUse" }),
        makeMsg("r5", "r4", { role: "toolResult", toolCallId: "rc2", toolName: "read", content: [{ type: "text", text: "var p='AZ-SIG-V4:';" + "q=1;".repeat(3050) }] }),
        makeMsg("r6", "r5", { role: "assistant", content: [{ type: "toolCall", id: "rc3", name: "edit", arguments: { path: "src/auth.js" } }], usage: { input: 7410, cacheRead: 8600, output: 120, totalTokens: 16130 }, stopReason: "toolUse" }),
        makeMsg("r7", "r6", { role: "toolResult", toolCallId: "rc3", toolName: "edit", content: [{ type: "text", text: "ok" }] }),
    ];
    const prepMin = {
        firstKeptEntryId: "r2",
        messagesToSummarize: [],
        turnPrefixMessages: [minReadEntries[0].message],
        isSplitTurn: true,
        tokensBefore: 24200,
        previousSummary: undefined,
        fileOps: { read: new Set(), written: new Set(), edited: new Set() },
        settings: { enabled: true, reserveTokens: 8000, keepRecentTokens: 8000 },
    };
    const resMin = calibrateCompactionPreparation(prepMin, minReadEntries, true);
    assert.equal(resMin.applied, true);
    assert.equal(prepMin.firstKeptEntryId, "r4", "must keep recent minified read (r4+r5) and recent edit (r6+r7) while summarizing older bash (r2+r3)");
    assert.ok(resMin.newKeptRealTokens <= 8000 && resMin.newKeptRealTokens >= 7300);

    // 3. Parallel tool calls regression: 2 parallel toolResults in the latest turn exceeding 8K must stay intact with their owning assistant call!
    const parEntries = [
        makeMsg("p1", null, { role: "user", content: "Compare two logs in parallel." }),
        makeMsg("p2", "p1", { role: "assistant", content: [{ type: "toolCall", id: "pc1", name: "bash", arguments: { command: "python old.py" } }], usage: { input: 2000, cacheRead: 0, output: 100, totalTokens: 2100 }, stopReason: "toolUse" }),
        makeMsg("p3", "p2", { role: "toolResult", toolCallId: "pc1", toolName: "bash", content: [{ type: "text", text: "OLD " + "z".repeat(12000) }] }),
        makeMsg("p4", "p3", { role: "assistant", content: [
            { type: "toolCall", id: "pc2", name: "read", arguments: { path: "a.py" } },
            { type: "toolCall", id: "pc3", name: "read", arguments: { path: "b.py" } },
        ], usage: { input: 6500, cacheRead: 2000, output: 120, totalTokens: 8620 }, stopReason: "toolUse" }),
        makeMsg("p5", "p4", { role: "toolResult", toolCallId: "pc2", toolName: "read", content: [{ type: "text", text: "A".repeat(4000) }] }),
        makeMsg("p6", "p5", { role: "toolResult", toolCallId: "pc3", toolName: "read", content: [{ type: "text", text: "B".repeat(2000) }] }),
        makeMsg("p7", "p6", { role: "assistant", content: [
            { type: "toolCall", id: "pc4", name: "bash", arguments: { command: "python run_a.py" } },
            { type: "toolCall", id: "pc5", name: "read", arguments: { path: "c.py" } },
        ], usage: { input: 2520, cacheRead: 8500, output: 150, totalTokens: 11170 }, stopReason: "toolUse" }),
        makeMsg("p8", "p7", { role: "toolResult", toolCallId: "pc4", toolName: "bash", content: [{ type: "text", text: "LATEST_BASH " + "w".repeat(12000) }] }),
        makeMsg("p9", "p8", { role: "toolResult", toolCallId: "pc5", toolName: "read", content: [{ type: "text", text: "LATEST_READ " + "v".repeat(6000) }] }),
    ];
    const prepPar = {
        firstKeptEntryId: "p2",
        messagesToSummarize: [],
        turnPrefixMessages: [parEntries[0].message],
        isSplitTurn: true,
        tokensBefore: 24800,
        previousSummary: undefined,
        fileOps: { read: new Set(), written: new Set(), edited: new Set() },
        settings: { enabled: true, reserveTokens: 8000, keepRecentTokens: 8000 },
    };
    const resPar = calibrateCompactionPreparation(prepPar, parEntries, true);
    assert.equal(resPar.applied, true);
    // Latest turn (p7 + p8 + p9) exceeds 8K by itself (~6,400 + ~2,400 = ~8,800), so forward-cut must land cleanly at p7
    // keeping BOTH parallel toolResults p8 and p9 attached to p7 (never splitting p7 from p8/p9)!
    assert.equal(prepPar.firstKeptEntryId, "p7", "parallel tool turn exceeding 8K must stay intact with its owning assistant call p7");
    assert.ok(prepPar.fileOps.read.has("a.py") && prepPar.fileOps.read.has("b.py"), "summarized parallel reads must preserve fileOps");
    assert.ok(!prepPar.turnPrefixMessages.some((m) => m.toolCallId === "pc4" || m.toolCallId === "pc5"), "latest parallel results must not be summarized away");

    // 4. Env kill-switch (`loadConfig()`) + Anthropic `cacheWrite` portability + >8K single latest minified read
    const prevEnv = process.env.AGENTZIP_CALIBRATED_COMPACTION;
    try {
        delete process.env.AGENTZIP_CALIBRATED_COMPACTION;
        assert.equal(loadConfig().calibratedCompactionBudget, true, "unset env must default to true");
        for (const offVal of ["0", "false", "off", "no"]) {
            process.env.AGENTZIP_CALIBRATED_COMPACTION = offVal;
            assert.equal(loadConfig().calibratedCompactionBudget, false, `env=${offVal} must disable calibration`);
        }
        process.env.AGENTZIP_CALIBRATED_COMPACTION = "1";
        assert.equal(loadConfig().calibratedCompactionBudget, true);
    } finally {
        if (prevEnv === undefined) delete process.env.AGENTZIP_CALIBRATED_COMPACTION;
        else process.env.AGENTZIP_CALIBRATED_COMPACTION = prevEnv;
    }

    // Anthropic cacheWrite + >8K latest minified read: must account for cacheWrite in usage delta and keep latest read intact
    const cacheWriteEntries = [
        makeMsg("cw1", null, { role: "user", content: "Inspect giant minified bundle." }),
        makeMsg("cw2", "cw1", { role: "assistant", content: [{ type: "toolCall", id: "cwc1", name: "bash", arguments: { command: "node run_ci.js" } }], usage: { input: 500, cacheRead: 0, cacheWrite: 1500, output: 100 }, stopReason: "toolUse" }),
        makeMsg("cw3", "cw2", { role: "toolResult", toolCallId: "cwc1", toolName: "bash", content: [{ type: "text", text: "ERR_CW " + "x".repeat(12000) }] }),
        makeMsg("cw4", "cw3", { role: "assistant", content: [{ type: "toolCall", id: "cwc2", name: "read", arguments: { path: "vendor/giant.min.js" } }], usage: { input: 200, cacheRead: 2000, cacheWrite: 6400, output: 120 }, stopReason: "toolUse" }),
        makeMsg("cw5", "cw4", { role: "toolResult", toolCallId: "cwc2", toolName: "read", content: [{ type: "text", text: "var z='MIN';" + "a=1;".repeat(4200) }] }),
    ];
    const prepCW = {
        firstKeptEntryId: "cw2",
        messagesToSummarize: [],
        turnPrefixMessages: [cacheWriteEntries[0].message],
        isSplitTurn: true,
        tokensBefore: 24500,
        previousSummary: undefined,
        fileOps: { read: new Set(), written: new Set(), edited: new Set() },
        settings: { enabled: true, reserveTokens: 8000, keepRecentTokens: 8000 },
    };
    const resCW = calibrateCompactionPreparation(prepCW, cacheWriteEntries, true);
    assert.equal(resCW.applied, true);
    assert.equal(prepCW.firstKeptEntryId, "cw4", "latest >8K minified read (cw4+cw5) must remain intact while cacheWrite-measured bash (cw2+cw3) is summarized");
    assert.ok(resCW.bashDensity > 0.5, `cacheWrite must populate bashDensity (got ${resCW.bashDensity})`);
});

test("Step B intent extraction preserves code identifiers past 600 chars, edited filenames, and bash test targets", () => {
    const longProse = "We noticed a subtle regression in the build pipeline. ".repeat(15); // >780 chars
    const fullIssue = `${longProse}\nLater repro calls \`compute_late_checksum\` in src/billing/reconciler.py and raises ChecksumMismatchError.\nSee https://github.com/example/repo/issues/99999999999999999`;
    const ctx = {
        cwd: process.cwd(),
        sessionManager: {
            getSessionId: () => "stepb-intent",
            getBranch: () => [
                { type: "message", message: { role: "user", content: fullIssue } },
                {
                    type: "message",
                    message: {
                        role: "assistant",
                        content: [
                            { type: "toolCall", id: "e1", name: "edit", arguments: { path: "src/billing/reconciler.py" } },
                            { type: "toolCall", id: "e2", name: "write", arguments: { path: "secrets/.env.prod" } },
                            { type: "toolCall", id: "e2b", name: "edit", arguments: { path: ".secrets/config.py" } },
                            { type: "toolCall", id: "e2c", name: "edit", arguments: { path: ".credentials/tokens.json" } },
                            { type: "toolCall", id: "e2d", name: "edit", arguments: { path: "config/my_secrets.json" } },
                            { type: "toolCall", id: "e2e", name: "edit", arguments: { path: "app/api_secret_key.ts" } },
                            { type: "toolCall", id: "e3", name: "edit", arguments: { path: "tests/test_reconciler.py" } },
                        ],
                    },
                },
            ],
        },
    };
    const q = extractActiveQuery(ctx);
    assert.ok(q.includes("compute_late_checksum"), `must preserve identifier past char 600: ${q}`);
    assert.ok(q.includes("reconciler.py"), `must preserve edited filename: ${q}`);
    assert.ok(q.includes("test_reconciler.py"), `must preserve second edited filename: ${q}`);
    assert.ok(!q.includes(".env.prod"), `must skip sensitive paths from edited files: ${q}`);
    assert.ok(!q.includes("config.py") && !q.includes("tokens.json") && !q.includes("my_secrets.json") && !q.includes("api_secret_key.ts"), `must align with isSensitivePath and skip all sensitive edited paths: ${q}`);
    assert.ok(!extractCodeIdentifiers(fullIssue).includes("https://"), "must exclude URLs");

    // Bash command target extraction + P1 sensitive-path & secret-flag screening
    assert.match(
        extractBashCommandTargets("PYTHONPATH=. pytest -q tests/test_billing.py::TestLedger::test_grace_cap"),
        /test_grace_cap.*test_billing\.py|test_billing\.py.*test_grace_cap/,
    );
    assert.match(extractBashCommandTargets("go test ./... -run TestClusterRaceCondition"), /TestClusterRaceCondition/);
    assert.match(extractBashCommandTargets("cargo test --manifest-path rust/Cargo.toml residual_pack_bridges"), /residual_pack_bridges/);
    assert.equal(extractBashCommandTargets("pytest secrets/test_auth.py::test_login"), "", "must screen sensitive dir before stripping path");
    assert.equal(extractBashCommandTargets("pytest .ssh/test_keys.py"), "", "must screen .ssh dir before stripping path");
    assert.equal(
        extractBashCommandTargets("pytest --api-key sk-proj-1234567890abcdefghijklmnop tests/test_x.py"),
        "test_x.py",
        "must never leak secret token passed to unknown flag",
    );
    assert.equal(extractBashCommandTargets("cat build.log; exit 7"), "", "generic cat/exit must yield empty bash target hint");
    assert.equal(extractBashCommandTargets("set -o pipefail && python run_ci.py"), "", "generic python script without test runner must yield empty hint");
});
