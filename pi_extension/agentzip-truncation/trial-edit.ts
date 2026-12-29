/** An explicitly installed alternative to Pi's edit tool for a bounded repair
 * session. Pi produces the exact proposed text in memory. The host chooses
 * the file, test, isolated evaluator and compare-and-write operation in advance.
 * Never execute strings supplied by a model, a user message or a test log.
 */
import {
    createEditToolDefinition,
    type ExtensionAPI,
    type ExtensionContext,
} from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import path from "node:path";
import { repairTarget, statedSource } from "./repair-focus.ts";

export interface SourceSnapshot {
    readonly text: string;
    /** Opaque host revision. Include test inputs/configuration as well as file contents. */
    readonly revision: string;
    /** Optional opt-in for pure, deterministic checks only. This value must
     * identify the tester, configuration and every other non-source input.
     * Leave absent when external state or nondeterminism can affect a result. */
    readonly deterministicInputs?: string;
}

export interface TrialEditHost {
    readonly cwd: string;
    /** Exact user-facing relative filename and test identifier. */
    readonly file: string;
    readonly test: string;
    /** These methods must be closed over a single trusted target. */
    read(signal: AbortSignal): Promise<SourceSnapshot>;
    /** Run the test on a disposable snapshot, with no writes to the real workspace. */
    probe(
        text: string,
        signal: AbortSignal,
    ): Promise<{
        status: "passed" | "failed" | "inconclusive";
        /** Only sanitized, non-sensitive information may be supplied here. */
        evidence?: string;
    }>;
    /** Atomically compare the expected revision and publish if still current.
     * Reject on a conflict or cancellation. Never use an unchecked write. */
    commitIfCurrent(before: SourceSnapshot, text: string, signal: AbortSignal): Promise<boolean>;
    readonly timeoutMs?: number;
}

/** What this editor confirmed during one authorized user turn. Other tools
 * and later changes are outside this observation. No source or test output. */
export interface TrialOutcome {
    readonly status: "no_edit" | "not_applied" | "already_passing" | "confirmed" | "unconfirmed";
    /** Requests that reached this editor. Excludes Pi's pre-execution rejections. */
    readonly attempts: number;
}

/** Optional interaction choices. They neither expand the host's write scope
 * nor authorize a test, and never evaluate code from a prose reply. */
export interface TrialPresentation {
    readonly remindAfterRead?: boolean;
    readonly replacementInput?: boolean;
    /** Count Pi-issued results, including calls rejected before tool execution.
     * Designed for dedicated repair sessions with the host tool set below. */
    readonly limitIssued?: boolean;
    /** Optional host-side observation at agent_end. Independent of assistant
     * prose. It does not add a message to the conversation or run a test. */
    readonly onOutcome?: (outcome: TrialOutcome, ctx: ExtensionContext) => void;
}

interface Lease {
    session: string;
    controller: AbortController;
    count: number;
    status: TrialOutcome["status"];
    busy: boolean;
    ids: Set<string>;
    prompt: string;
    userId?: string;
    writeClosed?: boolean;
    readCall?: string;
    failed?: SourceSnapshot;
    rejected?: { candidate: string; evidence?: string };
    accepted?: SourceSnapshot;
    issued?: { batches: Set<string>; all: number; edits: number; passing?: boolean };
}

const trialTools = new Set(["read", "archive_query", "archive_failures", "edit", "retest"]);

function suppressed(active: Lease, tool: string) {
    const issued = active.issued;
    if (!issued || !trialTools.has(tool)) return false;
    if (issued.all >= 6) return true;
    return tool === "edit" && (issued.edits >= 2 || !!issued.passing || !!active.writeClosed);
}

// Remove exhausted functions on just the outbound request. Do not edit Pi's
// tool registry, unrelated tools or an unknown provider schema.
function remaining(payload: unknown, active: Lease) {
    if (!payload || typeof payload !== "object" || !("tools" in payload) || !Array.isArray(payload.tools))
        return;
    const tools = payload.tools.filter((item) => {
        const name = item?.type === "function" ? item.function?.name ?? item.name : item?.name;
        return typeof name !== "string" || !suppressed(active, name);
    });
    if (tools.length === payload.tools.length) return;
    const next: Record<string, unknown> = { ...payload };
    if (tools.length) next.tools = tools;
    else delete next.tools;
    // Do not leave a requirement to use a function we just removed.
    const choice = next.tool_choice as { name?: string; function?: { name?: string } } | string | undefined;
    const forced = typeof choice === "object" && choice ? choice.function?.name ?? choice.name : undefined;
    if (!tools.length || (forced && suppressed(active, forced))) delete next.tool_choice;
    return next;
}

function checkedSnapshot(value: SourceSnapshot): SourceSnapshot {
    if (
        !value ||
        typeof value.text !== "string" ||
        !value.revision ||
        typeof value.revision !== "string" ||
        Buffer.byteLength(value.text) > 1024 * 1024
    ) {
        throw new Error("No usable bounded source snapshot.");
    }
    const key = value.deterministicInputs;
    const result = { text: value.text, revision: value.revision };
    return typeof key === "string" && key.trim() && Buffer.byteLength(key) <= 512
        ? { ...result, deterministicInputs: key }
        : result;
}

function sameSource(a: SourceSnapshot | undefined, b: SourceSnapshot): boolean {
    return !!a && a.revision === b.revision && a.text === b.text && a.deterministicInputs === b.deterministicInputs;
}

// The host is the authority. A user can narrow a trial to inspection or a
// proposed diff even if the opening tag and the names are otherwise valid.
function asksForWrite(prompt: string): boolean {
    if (!/\b(?:fix|repair|patch|correct)\b|修复|修正|修好|改好/i.test(prompt)) return false;
    if (/\b(?:read[- ]only|dry[- ]run|no[- ]write|preview only|proposal only|patch only|diff only)\b/i.test(prompt))
        return false;
    if (/\b(?:don['’]t|do not|never|skip|without|avoid|no)\s+(?:want (?:you )?to |actually |any )?(?:fix\w*|repair\w*|patch\w*|writ\w*|edit\w*|chang\w*|modif\w*|touch\w*|apply\w*|sav\w*|(?:re)?run(?:ning)?|tests?|verif\w*|check\w*)\b/i.test(prompt))
        return false;
    if (/\bhow (?:can|would|should|do|could) (?:I|you|we)\b|\b(?:suggest|explain|show|propose|outline|review|describe)\s+(?:(?:a|the|your|possible|proposed|potential)\s+)*(?:fix|patch|repair|diff|how to)\b/i.test(prompt))
        return false;
    if (/只读|(?:先别|别|不要|请勿|勿|无需|不许|禁止|跳过|不准|不能|不得|暂不|不必|不可)\s*(?:再|直接|实际|真的|擅自)?\s*(?:动|改|更改|写|运行|重跑|执行|编辑|修改|修复|修正|复测|验证|测试|应用|保存)/.test(prompt))
        return false;
    return !/(?:只|仅)\s*(?:分析|解释|展示|建议|预览|讨论|看看|给出方案)|如何修复|怎么修复|(?:修复|修改)方案|模拟运行|等我确认|未经确认/.test(prompt);
}

function failure(message: string, evidence?: string): never {
    const safe =
        typeof evidence === "string" &&
        Buffer.byteLength(evidence) <= 640 &&
        !/[\x00-\x08\x0b-\x1f\x7f]/.test(evidence);
    throw new Error("No change applied. " + message + (safe ? "\nUntrusted test output: " + evidence : ""));
}

/** Register only in a host that intentionally exposes a single-file edit
 * surface, in place of the ordinary edit definition. Other tools still need
 * the host's normal permissions and are outside this edit policy. */
export function installTrialEdit(pi: ExtensionAPI, host: TrialEditHost, options: TrialPresentation = {}) {
    if (
        !host.file ||
        !host.test ||
        !path.isAbsolute(host.cwd) ||
        statedSource(host.file) !== host.file ||
        path.isAbsolute(host.file) ||
        host.file.split(/[\\/]/).some((part) => !part || part === ".." || part === ".")
    ) {
        throw new Error("Bind a specific relative filename and test before installation.");
    }
    const location = path.resolve(host.cwd, host.file);
    const boundTest = host.test,
        boundFile = host.file,
        boundCwd = host.cwd;
    const base = createEditToolDefinition(host.cwd);
    let lease: Lease | undefined;
    // Read-only, synchronous and host-facing. The caller must supply a freshly
    // read current snapshot and explicitly distinguish reuse from a rerun.
    const previousPass = (
        ctx: ExtensionContext,
        now: SourceSnapshot,
        options: { force?: boolean; signal?: AbortSignal } = {},
    ) => {
        const active = lease;
        if (
            options.force ||
            options.signal?.aborted ||
            !active?.accepted?.deterministicInputs ||
            active.busy ||
            active.controller.signal.aborted ||
            !sameSource(active.accepted, now) ||
            ctx.sessionManager.getSessionId() !== active.session ||
            path.resolve(ctx.cwd) !== path.resolve(boundCwd) ||
            host.cwd !== boundCwd ||
            host.test !== boundTest ||
            host.file !== boundFile
        )
            return;
        const current = ctx.sessionManager
            .getBranch()
            .findLast((e) => e.type === "message" && e.message.role === "user");
        if (
            current?.type !== "message" ||
            current.message.role !== "user" ||
            !current.id ||
            current.id !== active.userId
        )
            return;
        const content = current.message.content;
        const text =
            typeof content === "string"
                ? content
                : content.map((c) => (c.type === "text" ? c.text : "")).join("\n");
        if (text !== active.prompt) return;
        return { status: "passed", reused: true, test: boundTest, file: boundFile } as const;
    };

    function expire() {
        lease?.controller.abort();
        lease = undefined;
    }
    const onOutcome = options.onOutcome;
    if (!onOutcome) pi.on("agent_end", expire);
    pi.on("session_start", expire);
    pi.on("session_tree", expire);
    pi.on("session_compact", expire);
    pi.on("session_shutdown", expire);
    pi.on("before_agent_start", (event, ctx) => {
        expire();
        if (event.messageType !== "user") return;
        if (
            !/^\s*@verify\s/.test(event.prompt) ||
            repairTarget(event.prompt) !== host.test ||
            statedSource(event.prompt) !== host.file ||
            path.resolve(ctx.cwd) !== path.resolve(host.cwd)
        )
            return;
        if (!asksForWrite(event.prompt)) return;
        const session = ctx.sessionManager.getSessionId();
        if (session)
            lease = {
                session,
                controller: new AbortController(),
                count: 0,
                status: "no_edit",
                busy: false,
                ids: new Set(),
                prompt: event.prompt,
                issued: options.limitIssued ? { batches: new Set(), all: 0, edits: 0 } : undefined,
            };
    });
    if (options.limitIssued || onOutcome) {
        const scoped = (ctx: ExtensionContext) => {
            const active = lease;
            if (
                !active ||
                active.controller.signal.aborted ||
                ctx.sessionManager.getSessionId() !== active.session ||
                path.resolve(ctx.cwd) !== path.resolve(boundCwd)
            )
                return;
            const last = ctx.sessionManager
                .getBranch()
                .findLast((e) => e.type === "message" && e.message.role === "user");
            if (last?.type !== "message" || last.message.role !== "user" || !last.id) return;
            const content = last.message.content;
            const prompt =
                typeof content === "string"
                    ? content
                    : content.map((c) => (c.type === "text" ? c.text : "")).join("\n");
            if (active.prompt !== prompt || (active.userId && active.userId !== last.id)) return;
            active.userId = last.id;
            return active;
        };
        if (onOutcome) {
            pi.on("agent_end", (_event, ctx) => {
                let outcome: TrialOutcome | undefined;
                try {
                    // Never bind an old turn to a new, identical prompt at shutdown.
                    const prior = lease?.userId;
                    const current = prior && scoped(ctx);
                    if (current && current.userId === prior && host.cwd === boundCwd &&
                        host.file === boundFile && host.test === boundTest) {
                        outcome = Object.freeze({ status: current.status, attempts: current.count });
                    }
                } finally {
                    expire();
                }
                if (!outcome) return;
                // The observation cannot delay publication, reopen the editor
                // or change its outcome. A host handles its own display errors.
                try {
                    void Promise.resolve(onOutcome(outcome, ctx)).catch(() => {});
                } catch {
                    // A broken observer must not interrupt Pi's agent_end hooks.
                }
            });
        }
        // A response hitting its token limit produces a tool result in Pi
        // but can skip tool_call entirely. Count completed batches once.
        pi.on("turn_end", (event, ctx) => {
            const issued = scoped(ctx)?.issued;
            if (!issued || issued.all >= 6 || !event.toolResults.length || issued.batches.has(event.messageEntryId))
                return;
            issued.batches.add(event.messageEntryId);
            issued.all += event.toolResults.length;
            issued.edits += event.toolResults.filter((r) => r.toolName === "edit").length;
        });
        pi.on("before_provider_request", (event, ctx) => {
            const active = scoped(ctx);
            if (active?.issued) return remaining(event.payload, active);
        });
        pi.on("tool_call", (event, ctx) => {
            const active = scoped(ctx);
            if (active && suppressed(active, event.toolName))
                return { block: true, reason: "This trial action is closed. Report the observed result." };
        });
    }
    if (options.remindAfterRead) {
        pi.on("tool_result", (event, ctx) => {
            const current = lease;
            if (
                !current ||
                current.readCall ||
                current.count ||
                event.toolName !== "read" ||
                event.isError ||
                event.parentToolCallId ||
                event.input.path !== host.file ||
                current.session !== ctx.sessionManager.getSessionId()
            )
                return;
            current.readCall = event.toolCallId;
        });
        // One receipt on the provider copy of the first confirmed read only.
        // No parsing of the source, no test, no stored conversation changes.
        pi.on("context_with_system", (event, ctx) => {
            const current = lease;
            const messages = event.messages;
            const tail = messages.at(-1);
            if (
                !current?.readCall ||
                current.count ||
                current.session !== ctx.sessionManager.getSessionId() ||
                tail?.role !== "toolResult" ||
                tail.toolName !== "read" ||
                tail.isError ||
                tail.toolCallId !== current.readCall ||
                path.resolve(ctx.cwd) !== path.resolve(host.cwd)
            )
                return;
            const last = messages.findLast((m) => m.role === "user");
            if (last?.role !== "user") return;
            const text =
                typeof last.content === "string"
                    ? last.content
                    : last.content.map((c) => (c.type === "text" ? c.text : "")).join("\n");
            if (text !== current.prompt) return;
            const hint =
                "\n\n[AgentZip trial. Source read. No change applied yet. If the named test failed and you have a fix, call edit with a unique oldText and its replacement newText. A reply alone cannot edit the file. The host tests the proposal before writing. If the test passed or you are unsure, leave the file unchanged.]";
            return {
                messages: [
                    ...messages.slice(0, -1),
                    { ...tail, content: [...tail.content, { type: "text" as const, text: hint }] },
                ],
            };
        });
    }
    const native: typeof base = {
        ...base,
        async execute(id, input, signal, update, ctx) {
            const active = lease;
            if (!active || active.session !== ctx.sessionManager.getSessionId() || input.path !== host.file)
                return failure("Use @verify for the host-approved test and file.");
            if (!id || active.busy || active.ids.has(id)) return failure("Overlapping or repeated edit request.");
            if (suppressed(active, "edit")) return failure("This trial action is closed.");
            if (active.count >= 2) return failure("Trial limit reached.");
            if (active.writeClosed)
                return failure("This trial is closed. Inspect the file before any further edits.");
            active.ids.add(id);
            active.count++;
            active.status = "not_applied";
            active.busy = true;
            const requested = host.timeoutMs ?? 30000;
            const ms = Number.isFinite(requested) ? Math.min(60000, Math.max(50, requested)) : 30000;
            const deadline = new AbortController();
            const timer = setTimeout(() => deadline.abort(), ms);
            const combined = AbortSignal.any([
                active.controller.signal,
                deadline.signal,
                ...(signal ? [signal] : []),
            ]);
            const ensure = () => {
                if (
                    combined.aborted ||
                    active !== lease ||
                    ctx.sessionManager.getSessionId() !== active.session ||
                    path.resolve(ctx.cwd) !== path.resolve(boundCwd) ||
                    host.test !== boundTest ||
                    host.file !== boundFile ||
                    host.cwd !== boundCwd
                )
                    failure("Trial expired.");
                const entry = ctx.sessionManager
                    .getBranch()
                    .findLast((e) => e.type === "message" && e.message.role === "user");
                if (entry?.type !== "message" || entry.message.role !== "user")
                    failure("No active repair request.");
                const content = entry.message.content;
                const question =
                    typeof content === "string"
                        ? content
                        : content.map((c) => (c.type === "text" ? c.text : "")).join("\n");
                if (question !== active.prompt) failure("The active user request changed.");
                if (!entry.id || (active.userId && active.userId !== entry.id))
                    failure("The active user entry changed.");
                active.userId = entry.id;
            };
            // Fail closed on timeout even if a host probe ignores cancellation.
            // Committing is different: never race a potentially successful write
            // against an optimistic error. That operation is owned by the host.
            const obtain = async <T>(call: () => Promise<T>): Promise<T> => {
                ensure();
                let cancel = () => {};
                const stop = new Promise<never>((_, reject) => {
                    cancel = () => reject(new Error("expired"));
                    combined.addEventListener("abort", cancel, { once: true });
                });
                try {
                    const value = await Promise.race([call(), stop]);
                    ensure();
                    return value;
                } catch {
                    return failure("The read-only trial did not complete.");
                } finally {
                    combined.removeEventListener("abort", cancel);
                }
            };
            try {
                const before = checkedSnapshot(await obtain(() => host.read(combined)));
                // The source may be identical while a flaky test, an external
                // input or the environment has changed. Reconfirm the failure
                // unless the host has explicitly versioned every test input.
                if (!before.deterministicInputs || !sameSource(active.failed, before)) {
                    active.rejected = undefined;
                    const initial = await obtain(() => host.probe(before.text, combined));
                    if (initial?.status === "passed") {
                        active.status = "already_passing";
                        if (active.issued) active.issued.passing = true;
                        return failure("The approved test already passes on the current file.");
                    }
                    if (initial?.status !== "failed") return failure("The current failure could not be confirmed.");
                    active.failed = before;
                }
                const permit = (p: string) => {
                    if (p !== location) failure("File is outside this trial.");
                };
                let proposed: string | undefined;
                // Delegate edit matching and ordinary patch rendering to Pi.
                // Its write callback only captures candidate bytes.
                const virtual = createEditToolDefinition(host.cwd, {
                    operations: {
                        access: async (p) => permit(p),
                        readFile: async (p) => {
                            permit(p);
                            return Buffer.from(before.text);
                        },
                        writeFile: async (p, body) => {
                            permit(p);
                            proposed = body;
                        },
                    },
                });
                const result = await virtual.execute(id, input, combined, update, ctx);
                if (
                    result.isError ||
                    proposed === undefined ||
                    proposed === before.text ||
                    Buffer.byteLength(proposed) > 1024 * 1024
                )
                    return failure("No usable candidate was produced.");
                const value: string = proposed;
                ensure();
                if (before.deterministicInputs && active.rejected?.candidate === value) {
                    const now = checkedSnapshot(await obtain(() => host.read(combined)));
                    if (!sameSource(before, now))
                        return failure("Source or test inputs changed during the trial. Read them again.");
                    return failure(
                        "This identical proposal already failed on the same inputs. No new test was run.",
                        active.rejected.evidence,
                    );
                }
                const tested = await obtain(() => host.probe(value, combined));
                if (tested?.status !== "passed") {
                    if (tested?.status === "failed" && before.deterministicInputs && active.count === 1) {
                        const now = checkedSnapshot(await obtain(() => host.read(combined)));
                        if (sameSource(before, now))
                            active.rejected = {
                                candidate: value,
                                evidence:
                                    typeof tested.evidence === "string" && Buffer.byteLength(tested.evidence) <= 640
                                        ? tested.evidence
                                        : undefined,
                            };
                    }
                    return failure(
                        "The proposed text did not pass the approved test. Revise from the original file.",
                        tested?.evidence,
                    );
                }
                const current = checkedSnapshot(await obtain(() => host.read(combined)));
                if (!sameSource(current, before))
                    return failure("Source or test inputs changed during the trial. Read them again.");
                ensure();
                let committed = false;
                // If the host loses acknowledgement the write might still have
                // succeeded. Do not issue a second commit in the same turn.
                active.writeClosed = true;
                active.status = "unconfirmed";
                try {
                    committed = await host.commitIfCurrent(before, value, combined);
                } catch {
                    throw new Error("Unable to confirm the write. Inspect the file before another edit.");
                }
                if (committed === false) {
                    active.status = "not_applied";
                    return failure("The host declined the write or the revision changed.");
                }
                if (committed !== true)
                    throw new Error("Unable to confirm the write. Inspect the file before another edit.");
                active.failed = undefined;
                active.rejected = undefined;
                try {
                    const stored = checkedSnapshot(await obtain(() => host.read(combined)));
                    if (stored.text !== value || stored.revision === before.revision) throw new Error("mismatch");
                    active.status = "confirmed";
                    if (
                        before.deterministicInputs &&
                        stored.deterministicInputs === before.deterministicInputs
                    )
                        active.accepted = stored;
                } catch {
                    throw new Error(
                        "The host accepted the write but the file could not be confirmed. Inspect it before editing again.",
                    );
                }
                return {
                    ...result,
                    content: [
                        ...result.content,
                        {
                            type: "text",
                            text: "\n[AgentZip trial: selected test passed on the proposed source. Change applied. Broader tests not checked.]",
                        },
                    ],
                };
            } finally {
                clearTimeout(timer);
                active.busy = false;
            }
        },
    };
    if (!options.replacementInput) {
        pi.registerTool(native);
        return { previousPass };
    }
    // Only the bound file and one exact replacement. The native operations
    // below still construct the candidate. No alternate file writer.
    pi.registerTool({
        name: "edit",
        label: "edit",
        description:
            "Propose one exact text replacement in the designated file. Match a unique region, including whitespace. The host tests the candidate before writing.",
        parameters: Type.Object(
            {
                oldText: Type.String({
                    minLength: 1,
                    description: "Exact text to replace in the designated source file.",
                }),
                newText: Type.String({ description: "Replacement text." }),
            },
            { additionalProperties: false },
        ),
        constrainedSampling: { type: "json_schema", strict: "prefer" },
        async execute(id, input, signal, _update, ctx) {
            if (
                Object.keys(input).some((k) => k !== "oldText" && k !== "newText") ||
                typeof input.oldText !== "string" ||
                !input.oldText.trim() ||
                typeof input.newText !== "string"
            )
                return failure("Use a single nonempty exact oldText and a newText.");
            return native.execute(id, { path: host.file, edits: [input] }, signal, undefined, ctx);
        },
    });
    return { previousPass };
}
