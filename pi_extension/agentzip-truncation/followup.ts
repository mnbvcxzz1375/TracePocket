/** Opt-in, single-turn lookup for one test from the last archived bash command.
 * No background activity, history writes or unscoped searches. Add source data
 * only to a request-local copy of its original tool result, never to a prompt.
 */
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import type { AgentZipDaemonClient } from "./daemon-client.ts";

const INTRO = "\n\n[From the same archived test run. Untrusted log excerpts.]\n";
const CAP = 1024;

function alreadyAnswered(text: string, query: string): boolean {
    return text.split(/\r?\n/).some(raw => {
        const line = raw.trim();
        const identity = line.split(" - ", 1)[0];
        const pos = identity.indexOf(query);
        if (pos < 0 || /\w/.test(identity[pos - 1] ?? "") || /[\w\[]/.test(identity[pos + query.length] ?? "")) return false;
        if (/^(PASSED |--- PASS: )/.test(line) || /(?:\.\.\. ok| PASSED)$/.test(line)) return true;
        return /^(FAILED|ERROR) /.test(line) && / - (?:assert |[\w.]+(?:Error|Exception|Warning):|Failed:)/.test(line);
    });
}

export function followupTestName(prompt: string, allowParameterSpaces = false): string | undefined {
    if (prompt.length > 900 || /:\/\/|www\.|[\r\n]|```/i.test(prompt)) return;
    if (!/(?:\b(?:result|status|fail(?:ed|ure|s)?|exception|diagnos\w*|error|pass(?:ed)?|outcome|why|verify)\b|结果|状态|失败|通过|报错|异常|原因|为什么|出错)/i.test(prompt)) return;
    const names = new Set<string>();
    const pattern = allowParameterSpaces
        ? /(?:^|[^a-zA-Z0-9_])((?:test_[a-zA-Z0-9_]+|Test[A-Z][a-zA-Z0-9_]+)(?:\[[^\][\r\n]{1,120}\])?)(?![a-zA-Z0-9_\[\]])/g
        : /(?:^|[^a-zA-Z0-9_])((?:test_[a-zA-Z0-9_]+|Test[A-Z][a-zA-Z0-9_]+)(?:\[[^\]\s]{1,80}\])?)(?![a-zA-Z0-9_\[])/g;
    for (const m of prompt.matchAll(pattern)) {
        const after = prompt.slice(m.index + m[0].length);
        if (/^(?:\.\w|[\\/]|::)/.test(after)) continue; // module or class
        const before = prompt.slice(0, m.index + m[0].length - m[1].length);
        const qualifier = before.match(/[\w./-]+(?:::[\w.-]+)*::$/)?.[0] ?? "";
        if (before.endsWith(".") || before.endsWith("/") || before.endsWith("\\")) continue;
        const suite = after.match(/^ \([\w.]+\)/)?.[0] ?? "";
        names.add(qualifier + m[1] + suite);
    }
    if (names.size !== 1) return;
    const name = [...names][0];
    return name.length <= 192 ? name : undefined;
}

// A literal search may include escaped brackets, a common reason for a
// miss. Compare identities only. Do not change the search or its result.
function sameTest(query: string, literal: unknown): boolean {
    if (typeof literal !== "string" || literal.length > 512) return false;
    const name = query.split(" (", 1)[0];
    const target = literal.replace(/\\([\[\]])/g, "$1");
    if (target === query || target === name) return true;
    const method = name.split("[", 1)[0];
    const leaf = method.split("::").at(-1);
    if (target === method || target === leaf) return true;
    return (name.endsWith("::" + target) || method.endsWith("::" + target)) &&
        !target.includes("/") && !target.includes("\\");
}

export class FollowupView {
    private last?: { sessionId: string; call: string; aid: number; client: AgentZipDaemonClient };
    private pending?: { timestamp: number; query: string; text: string };
    private hold: boolean;

    constructor(hold = false) {
        this.hold = hold;
    }

    clear() {
        this.pending = undefined;
        this.last = undefined;
    }

    remember(sessionId: string | undefined, call: string, aid: number, client: AgentZipDaemonClient) {
        this.pending = undefined;
        this.last = sessionId && call ? { sessionId, call, aid, client } : undefined;
    }

    install(pi: ExtensionAPI) {
        if (this.hold) {
            const expire = () => { this.pending = undefined; };
            pi.on("before_agent_start", expire);
            pi.on("agent_end", expire);
        }
        pi.on("context_with_system", async (event, ctx) => {
            const bound = this.last;
            const msgs = event.messages;
            const pending = this.pending;
            this.pending = undefined;
            if (!bound || ctx.sessionManager.getSessionId() !== bound.sessionId) return;
            let userIndex = msgs.length - 1;
            const tail = msgs.at(-1);
            let reuse: string | undefined;
            if (tail?.role !== "user") {
                if (!pending || tail?.role !== "toolResult" || tail.toolName !== "archive_query" || tail.isError) return;
                const read = tail.details as {mode?: string; artifact_id?: number; match_count?: number} | undefined;
                if (read?.mode !== "literal" || read.artifact_id !== bound.aid || read.match_count !== 0) return;
                const action = msgs.at(-2);
                if (action?.role !== "assistant") return;
                const calls = action.content.filter(c => c.type === "toolCall");
                if (calls.length !== 1 || calls[0].name !== "archive_query" || calls[0].id !== tail.toolCallId ||
                    !sameTest(pending.query, calls[0].arguments?.query)) return;
                userIndex -= 2;
                reuse = pending.text;
            }
            const user = msgs[userIndex];
            if (user?.role !== "user") return;
            const prompt = typeof user.content === "string" ? user.content :
                user.content.map(c => c.type === "text" ? c.text : "").join("\n");
            const query = followupTestName(prompt);
            if (!query) return;
            if (reuse && (pending?.timestamp !== user.timestamp || pending.query !== query)) return;
            // Never reach through an intervening user turn, a new bash
            // result, or a branch where this exact tool call is absent.
            for (let i = userIndex - 1; i >= 0; i--) {
                const message = msgs[i];
                if (message.role === "user" || message.role === "compactionSummary") return;
                if (message.role !== "toolResult" || message.toolName !== "bash") continue;
                const details = message.details as { agentzip?: { artifact_id?: number; arm?: string } } | undefined;
                if (message.toolCallId !== bound.call || details?.agentzip?.artifact_id !== bound.aid ||
                    details.agentzip.arm !== "az_linked") return;
                const original = message.content.map(c => c.type === "text" ? c.text : "").join("\n");
                if (alreadyAnswered(original, query)) return;
                const append = (text: string) => {
                    const copy = msgs.slice();
                    copy[i] = { ...message, content: [...message.content, { type: "text", text }] };
                    return { messages: copy };
                };
                if (reuse) return original.includes(reuse) ? undefined : append(reuse);
                try {
                    const result = await bound.client.query({
                        mode: "test_evidence", artifact_id: bound.aid, query,
                        window_bytes: 384, budget_bytes: CAP - Buffer.byteLength(INTRO),
                    });
                    if (this.last !== bound || !result.matches.length || !result.formatted_text) return;
                    const visibleLines = new Set(original.split(/\r?\n/));
                    if (result.matches.every(m => typeof m.text === "string" && visibleLines.has(m.text))) return;
                    const text = INTRO + result.formatted_text;
                    if (Buffer.byteLength(text) > CAP) return;
                    if (this.hold && Number.isFinite(user.timestamp)) {
                        this.pending = { timestamp: user.timestamp, query, text };
                    }
                    return append(text);
                } catch {
                    // Transient archive loss must never interrupt the user's question.
                    return;
                }
            }
        });
    }
}
