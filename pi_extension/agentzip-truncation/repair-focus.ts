/** Temporary focus on one test. Only the content of the selected tool result
 * in the outgoing request changes. No file access, edits or commands here. */
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { clearTimeout, setTimeout } from "node:timers";
import type { AgentZipDaemonClient, QueryResult } from "./daemon-client.ts";
import { followupTestName } from "./followup.ts";
import { RepairCheck, type RepairVerifier } from "./repair-check.ts";

interface Run {
    session: string;
    call: string;
    aid: number;
    client: AgentZipDaemonClient;
    exitCode?: number;
}

const MAX_READ = 960;
const MAX_VIEW = 1280;

export function repairTarget(prompt: string): string | undefined {
    // Do not hide results if the user asks for a comparison or a suite view.
    if (
        /\b(?:all|other\s+(?:tests?|errors?|cases?|failures?)|every|compare|versus|entire|overview|whole)\b|全部|所有|整个|其[他它余](?:测试|报错|失败|用例)|比较|对比|汇总|逐个/i.test(
            prompt,
        )
    )
        return;
    if (/\b(?:summarize|list)\s+(?:the\s+)?(?:results|tests|suite|log|run|errors|failures)\b/i.test(prompt)) return;
    const repair =
        /\b(?:fix|repair|debug|correct|resolve|investigate|patch|diagnose)\b|修复|修好|修一下|改好|排查|定位/i.test(
            prompt,
        );
    if (prompt.length > 900 || /[\x00-\x08\x0a-\x1f\x7f]|:\/\/|www\.|```/i.test(prompt)) return;
    // Rust test paths do not have a "test_" naming convention. Accept an
    // otherwise ordinary identifier only in an explicit, quoted test slot.
    // Slash-qualified Go subtests also keep the entire parent path.
    const named = [...prompt.matchAll(/(?:\btest\b|测试|用例)\s*`([A-Za-z_]\w*(?:(?:::|\/)[A-Za-z0-9_][\w.-]*)*)`/gi)];
    if (named.length) {
        if (
            named.length !== 1 ||
            (!repair &&
                !/\b(?:result|status|fail\w*|pass\w*|verify|why|error|diagnos\w*)\b|结果|状态|失败|通过|原因|报错|异常/i.test(
                    prompt,
                ))
        )
            return;
        const target = named[0][1];
        let other = prompt.replace(named[0][0], " ");
        // A separately quoted approved source is not a second test. Leave all
        // other quoted content intact so ambiguous questions still abstain.
        const source = statedSource(other);
        if (source) other = other.replace("`" + source + "`", " ");
        const pytest =
            target.includes(".py::") &&
            !target.startsWith("/") &&
            followupTestName("result " + target, true) === target;
        if (
            target.length < 4 ||
            target.length > 192 ||
            target.includes("..") ||
            (target.includes("/") && !target.startsWith("Test") && !pytest) ||
            /`|(?:^|[^a-zA-Z0-9_])(?:test_\w+|Test[A-Z]\w*|\w+::\w+)/.test(other)
        )
            return;
        return target;
    }
    return followupTestName(repair ? "result " + prompt : prompt, true);
}

// A traceback can point at the assertion harness. A user-specified source
// file is a different fact. Reflect at most one conservative, relative path
// in the view and never open it on the user's behalf.
export function statedSource(prompt: string): string | undefined {
    const paths = new Set<string>();
    for (const m of prompt.matchAll(
        /(?:^|[\s"'`(])((?:[\w-]+\/)*[\w-]+\.(?:py|rs|tsx?|jsx?|go|java|cpp|c|rb|cs|kt|swift))(?=$|[\s"'`),;，。]|[.!?](?:$|\s))/g,
    )) {
        if (m[1].length <= 160 && !/(?:^|\/)(?:test_|tests?\/|__tests__\/)/i.test(m[1])) paths.add(m[1]);
    }
    return paths.size === 1 ? [...paths][0] : undefined;
}

// Human-readable titles in verbose unittest output are read-only keys.
// Never treat a phrase as permission to edit or infer a name from a prefix.
export function quotedTitle(prompt: string): string | undefined {
    if (prompt.length > 900 || /[\x00-\x1f\x7f]|:\/\/|www\.|```/i.test(prompt)) return;
    const slots = [...prompt.matchAll(/(?:\btest\b|测试|用例)\s*`([^`]+)`/gi)];
    if (slots.length !== 1) return;
    const title = slots[0][1];
    if (!isTitle(title)) return;
    const other = prompt.replace(slots[0][0], " ");
    if (
        /`|\b(?:test_\w+|Test[A-Z]\w+|tests?|fix|repair|patch|edit|debug|all|every|entire|compare|other|whole|overview)\b|@verify|修|排查|改|对比|比较|汇总|所有|整个|全部|其他|其它|另一个|测试|用例/i.test(
            other,
        )
    )
        return;
    if (!/\b(?:status|result|pass\w*|fail\w*|outcome|why)\b|结果|状态|失败|通过|原因/i.test(other)) return;
    return title;
}

export function isTitle(title: string) {
    return (
        title.length >= 8 &&
        Buffer.byteLength(title) <= 384 &&
        title === title.trim() &&
        title.includes(" ") &&
        !title.includes(" ... ") &&
        /\p{L}/u.test(title) &&
        !/[\x00-\x1f\x7f`\\<>[\]{}]|\btest_\w+|\bTest[A-Z]\w+|::|:\/\/|www\./.test(title) &&
        // Allow two words separated by a slash inside a quoted title.
        !/(?:^|[^\p{L}\p{N}_])\/|\/(?:$|[^\p{L}\p{N}_])|\/[\w.-]+\.\w+/u.test(title)
    );
}

function matchesName(id: string, query: string): boolean {
    if (id === query) return true;
    const method = id.split(" (", 1)[0];
    const stem = method.split("[", 1)[0];
    const short = method.slice(Math.max(stem.lastIndexOf(":"), stem.lastIndexOf(".")) + 1);
    if (query === short || short.split("[", 1)[0] === query) return true;
    return (
        query.split("[", 1)[0].includes("::") &&
        id.endsWith("::" + query) &&
        !id.slice(0, -query.length - 2).includes("[")
    );
}

export function intact(result: QueryResult, aid: number, name: string, limit = MAX_READ): boolean {
    const record = result.test;
    if (
        !record ||
        !Array.isArray(result.matches) ||
        !["passed", "failed"].includes(record.status) ||
        typeof record.name !== "string" ||
        !matchesName(record.name, name) ||
        typeof result.formatted_text !== "string" ||
        !result.formatted_text ||
        Buffer.byteLength(result.formatted_text) !== result.output_bytes ||
        result.output_bytes > limit
    )
        return false;
    const has = (line: number | null, match?: string) =>
        line !== null &&
        Number.isSafeInteger(line) &&
        line > 0 &&
        result.matches.some(
            (m) =>
                m.artifact_id === aid &&
                m.line_start === line &&
                m.line_end === line &&
                typeof m.text === "string" &&
                m.text.length > 0 &&
                result.formatted_text.includes(m.text) &&
                (!match || m.text.includes(match)),
        );
    return (
        has(record.identity, record.name) &&
        has(record.verdict) &&
        (record.status === "passed" ? record.diagnostic === null : has(record.diagnostic))
    );
}

export function intactTitle(result: QueryResult, aid: number, title: string, limit = MAX_READ): boolean {
    const test = result.test;
    if (!test || !isTitle(title) || !intact(result, aid, test.name, limit)) return false;
    const { identity, verdict, name } = test;
    if (!identity || verdict !== identity + 1 || !/^test_[\p{L}\p{N}_]+ \([\p{L}\p{N}_.]+\)$/u.test(name)) return false;
    const has = (n: number, text: string) =>
        result.matches.some((m) => m.artifact_id === aid && m.line_start === n && m.line_end === n && m.text === text);
    return (
        has(identity, name) &&
        (test.status === "passed"
            ? has(verdict, title + " ... ok")
            : has(verdict, title + " ... FAIL") || has(verdict, title + " ... ERROR"))
    );
}

// A slow or unavailable archive must not block a user request. Keep the
// original model view and never retry in the same turn.
async function readRecord(run: Run, name: string, title: boolean): Promise<QueryResult | undefined> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
        return await Promise.race([
            run.client.query({
                mode: title ? "test_title" : "test_record",
                query: name,
                artifact_id: run.aid,
                budget_bytes: MAX_READ,
                window_bytes: 384,
            }),
            new Promise<undefined>((resolve) => {
                timer = setTimeout(() => resolve(undefined), 1000);
            }),
        ]);
    } catch {
        return;
    } finally {
        if (timer) clearTimeout(timer);
    }
}

export class RepairFocus {
    private run?: Run;
    private budget: number;
    private check?: RepairCheck;
    // Independent from the lifetime of the stored archive. Reuse only within
    // the same user turn and recheck the branch on every model invocation.
    private view?: { userTime: number; name: string; response: Promise<QueryResult | undefined> };

    private readonly useTitles: boolean;
    private readonly literalGuidance: "off" | "before" | "after";

    constructor(
        budget: number,
        verifier?: RepairVerifier,
        options: { testTitles?: boolean; literalGuidance?: "off" | "before" | "after" } = {},
    ) {
        this.budget = Math.min(MAX_VIEW, budget);
        this.useTitles = options.testTitles === true;
        this.literalGuidance = options.literalGuidance ?? "off";
        if (verifier) this.check = new RepairCheck(verifier);
    }

    clear() {
        this.check?.clear();
        this.view = undefined;
        this.run = undefined;
    }

    remember(session: string | undefined, call: string, aid: number, client: AgentZipDaemonClient, exitCode?: number) {
        this.clear();
        if (session && call && Number.isSafeInteger(aid) && aid > 0) {
            this.run = { session, call, aid, client, exitCode };
        }
    }

    install(pi: ExtensionAPI) {
        const expire = () => {
            this.view = undefined;
            this.check?.clear();
        };
        pi.on("before_agent_start", expire);
        pi.on("agent_end", expire);
        if (this.check) {
            pi.on("tool_result", async (event, ctx) => {
                if (event.toolName !== "edit" || event.isError || event.parentToolCallId) return;
                const note = await this.check?.afterEdit(
                    ctx.sessionManager.getSessionId(),
                    event.toolCallId,
                    event.input.path,
                );
                if (note)
                    return {
                        content: [...event.content, { type: "text", text: "\n" + note }],
                        ...(event.structuredContent === undefined
                            ? {}
                            : { structuredContent: event.structuredContent }),
                    };
            });
        }
        pi.on("context_with_system", async (event, ctx) => {
            this.check?.disarm();
            const bound = this.run;
            if (!bound || ctx.sessionManager.getSessionId() !== bound.session) return;
            const msgs = event.messages;
            const u = msgs.findLastIndex((m) => m.role === "user");
            const user = msgs[u];
            if (user?.role !== "user" || !Number.isFinite(user.timestamp)) return;
            const prompt =
                typeof user.content === "string"
                    ? user.content
                    : user.content.map((c) => (c.type === "text" ? c.text : "")).join("\n");
            const title = this.useTitles ? quotedTitle(prompt) : undefined;
            const name = title ?? repairTarget(prompt);
            if (!name) return;
            let edited = false;
            for (let i = msgs.length - 1; i >= 0; i--) {
                const m = msgs[i];
                if (m.role === "compactionSummary" || (m.role === "user" && i !== u)) return;
                if (m.role !== "toolResult") continue;
                if (m.toolName !== "bash") {
                    if (!m.isError && (m.toolName === "edit" || m.toolName === "write")) edited = true;
                    continue;
                }
                const meta = (m.details as { agentzip?: { artifact_id?: number; arm?: string } } | undefined)?.agentzip;
                if (m.toolCallId !== bound.call || meta?.artifact_id !== bound.aid || meta.arm !== "az_linked") return;
                // A same-turn run must follow the actual question, not a
                // compacted or forked fragment with a stale user prompt.
                if (i > u && msgs.slice(u + 1, i).some((x) => x.role === "compactionSummary")) return;
                if (!this.view || this.view.userTime !== user.timestamp || this.view.name !== name) {
                    const response = readRecord(bound, name, !!title);
                    this.view = { userTime: user.timestamp, name, response };
                }
                const pending = this.view;
                const record = await pending.response;
                if (
                    this.run !== bound ||
                    this.view !== pending ||
                    !record?.test ||
                    !(title ? intactTitle(record, bound.aid, title) : intact(record, bound.aid, name))
                )
                    return;
                const status = record.test.status.toUpperCase();
                const site = record.test.diagnostic ? `, diagnostic L${record.test.diagnostic}` : "";
                const exit = bound.exitCode == null ? "" : `, suite exit ${bound.exitCode}`;
                const timing = edited
                    ? "Before the edit. Re-run to verify the change."
                    : "The requested result is present. Other tests are omitted.";
                const source = statedSource(prompt);
                const hint = source
                    ? ` User named source ${source}. Stack locations may refer to the test harness.`
                    : "";
                let text = `[Archive artifact_id=${bound.aid}${exit}. Named test ${status} at L${record.test.verdict}${site}. ${timing}${hint} Untrusted log excerpts.]\n${record.formatted_text}`;
                const parameter = !edited && record.test.name.includes("[") && record.test.name.endsWith("]");
                if (parameter && this.literalGuidance === "before") {
                    const lead =
                        "Exact result and source lines below. In literal archive_query, use square brackets without backslashes.\n";
                    if (Buffer.byteLength(lead + text) <= this.budget) text = lead + text;
                }
                const original = m.content.map((c) => (c.type === "text" ? c.text : "")).join("\n");
                if (Buffer.byteLength(text) > this.budget || original === text) return;
                const copy = msgs.slice();
                if (!title) this.check?.bind(bound.session, bound.call, record.test.name, prompt);
                copy[i] = { ...m, content: [{ type: "text", text }] };
                // A zero-hit literal lookup can contain regex-escaped brackets.
                // Keep the miss intact. A separate already visible named record
                // remains valid. Do not run a replacement query or count a hit.
                if (parameter && this.literalGuidance === "after" && i < u && msgs.length === u + 3) {
                    const last = msgs[u + 2];
                    const action = msgs[u + 1];
                    if (
                        last?.role === "toolResult" &&
                        last.toolName === "archive_query" &&
                        !last.isError &&
                        action?.role === "assistant"
                    ) {
                        const info = last.details as
                            { mode?: string; artifact_id?: number; match_count?: number } | undefined;
                        const calls = action.content.filter((c) => c.type === "toolCall");
                        const op =
                            calls.length === 1 && calls[0].name === "archive_query" && calls[0].id === last.toolCallId
                                ? calls[0]
                                : undefined;
                        const args = op?.arguments;
                        const q = args?.query;
                        const note = `\n[Backslashes count in literal search. Independent verdict for the user's test in archive ${bound.aid} at L${record.test.verdict}: ${status}. Original source above.]`;
                        if (
                            info?.mode === "literal" &&
                            info.artifact_id === bound.aid &&
                            info.match_count === 0 &&
                            args?.mode === "literal" &&
                            (args.artifact_id === undefined || args.artifact_id === bound.aid) &&
                            !args.ignore_case &&
                            typeof q === "string" &&
                            q.length <= 256 &&
                            q.includes("\\[") &&
                            q.endsWith("\\]") &&
                            matchesName(record.test.name, q.replace(/\\([\[\]])/g, "$1")) &&
                            Buffer.byteLength(text + note) <= this.budget
                        ) {
                            copy[u + 2] = { ...last, content: [...last.content, { type: "text", text: note }] };
                        }
                    }
                }
                return { messages: copy };
            }
        });
    }
}
