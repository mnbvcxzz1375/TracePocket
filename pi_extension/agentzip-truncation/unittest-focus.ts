/** A pointer into a complete unittest log. Only the daemon's redacted archive
 * can supply text. The pointer contains no file path, source or answer. */
import { createHash } from "node:crypto";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import type { AgentZipDaemonClient, QueryResult } from "./daemon-client.ts";

type Range = Readonly<{ start: number; end: number; hash: string }>;
const digest = (s: string) => createHash("sha256").update(s).digest("hex");
const maxBytes = 768;
const runner = /^Ran [0-9]{1,12} tests?(?: in [0-9]{1,12}(?:\.[0-9]{1,12})?s)?$/;
const fields = /^(?:failures|errors|skipped|expected failures|unexpected successes)=[0-9]{1,12}$/;

function verdict(row: string) {
    if (row === "OK") return true;
    const m = /^(OK|FAILED) \(([^()\r\n]+)\)$/.exec(row);
    if (!m) return false;
    const parts = m[2].split(", ");
    const keys = new Set(parts.map((p) => p.split("=")[0]));
    if (keys.size !== parts.length || !parts.every((p) => fields.test(p))) return false;
    const failed = parts.some((s) => /^(?:failures|errors|unexpected successes)=/.test(s) && Number(s.split("=")[1]) > 0);
    return failed === (m[1] === "FAILED");
}

/** Strict grammar and a single run. Never use an indented, conflicting or
 * incomplete pair. A truncated capture is disallowed by the caller. */
export function suiteRange(raw: string): Range | undefined {
    if (raw.length > 10 * 1024 * 1024 || !raw.includes("Ran ") || Buffer.byteLength(raw) > 10 * 1024 * 1024) return;
    let start = -1, end = -1;
    // An indented " OK" is also a common continuation of a migration
    // progress line. A second run still supplies a second Ran marker.
    for (const m of raw.matchAll(/^(?:OK(?: \(|\r?$)|[ \t]*(?:Ran [0-9]|FAILED(?: |$)|=+ \d+ (?:failed|passed)|test result: ))/gm)) {
        if (m[0].startsWith("Ran ") && start === -1) start = m.index;
        else if (/^(?:FAILED|OK)\b/.test(m[0]) && end === -1) end = m.index;
        else return;
    }
    if (start <= 0 || end <= start || end - start > 128) return;
    const previous = raw.slice(Math.max(0, start - 170), start);
    if (!/(?:^|\n)-{10,160}\r?\n$/.test(previous)) return;
    const lf = raw.indexOf("\n", end);
    const stop = lf < 0 ? raw.length : lf + 1;
    if (stop - start > 384) return;
    const body = raw.slice(start, stop);
    const [ran, blank, summary, ...rest] = body.replace(/\r?\n$/, "").split(/\r?\n/);
    if (!summary || rest.length || blank !== "" || !runner.test(ran) || !verdict(summary)) return;
    let n = 1;
    for (let i = 0; i < start; i++) if (raw.charCodeAt(i) === 10) n++;
    return Object.freeze({ start: n, end: n + 2, hash: digest(body) });
}

/** Authenticate both the original printable rows and the actual displayed
 * byte/line header. Redaction elsewhere in the file can shift byte positions. */
export function suiteProof(value: QueryResult, range: Range, aid: number, budget = maxBytes): string | undefined {
    if (!Number.isSafeInteger(aid) || aid < 1 || value.matches?.length !== 1 ||
        !Number.isSafeInteger(budget) || budget < 1 || typeof value.formatted_text !== "string") return;
    const m = value.matches[0];
    const {byte_start: a, byte_end: b, seg_id: seg, total_bytes: total, text} = m;
    if (m.artifact_id !== aid || m.line_start !== range.start || m.line_end !== range.end ||
        typeof a !== "number" || typeof b !== "number" || typeof total !== "number" ||
        typeof seg !== "number" || ![a,b,total,seg].every(Number.isSafeInteger) ||
        seg < 0 || a < 0 || b <= a || b > total || typeof text !== "string" ||
        b - a !== Buffer.byteLength(text) || digest(text) !== range.hash) return;
    const header = `--- [artifact_id=${aid} seg=${seg} lines=${range.start}-${range.end} bytes=${a}..${b}/${total}] ---\n`;
    const result = value.formatted_text;
    if (result !== header + text && result !== header + text + "\n") return;
    if (Buffer.byteLength(result) !== value.output_bytes || value.output_bytes > Math.min(budget, maxBytes)) return;
    return result;
}

export function asksForSuite(prompt: string, id: number): boolean {
    if (!prompt || prompt.length > 800 || /[\x00-\x1f\x7f]|:\/\/|\x60|::|@verify|\.py\b/i.test(prompt)) return false;
    const ids = [...prompt.matchAll(/\bartifact_id\s*(?:[=:]|为)\s*([0-9]+)\b/gi)];
    if (/artifact_id/i.test(prompt) && (ids.length !== 1 || Number(ids[0][1]) !== id)) return false;
    if (/\b(?:pytest|test_\w+|diff|compare|details?|which|why|examples?|stack|traceback|trace|names?|list|each|repair|fix|patch|rerun|debug|cause|groups?|passed)\b/i.test(prompt) ||
        /定位|堆栈|栈帧|为什么|为何|原因|明细|(?<!未)列出|首个|哪些|哪条|逐条|逐个|每一?[个条项]|名字|名称|分组|修复|修改代码|重跑|对比|比较|另一个|上一次|通过数|通过了|通过多少|不要(?:只|仅)|不仅/.test(prompt)) return false;
    return /\bunittest\b|单元测试/i.test(prompt) &&
        /总数|运行了几|运行了多少|一共|总计|合计|总共|汇总|\b(?:total|counts?|how many|summary)\b/i.test(prompt) &&
        /\b(?:failures?|errors?|failed|skipped)\b|失败|错误|报错|跳过/i.test(prompt);
}

type Ticket = {
    id: number; call: string; session: string; range: Range;
    client: AgentZipDaemonClient; exit?: number;
};

function sameResult(m: unknown, ticket: Ticket) {
    const msg = m as {role?: string; toolName?: string; toolCallId?: string;
        details?: {agentzip?: {arm?: string; artifact_id?: number}}};
    return msg?.role === "toolResult" && msg.toolName === "bash" && msg.toolCallId === ticket.call &&
        msg.details?.agentzip?.arm === "az_linked" && msg.details.agentzip.artifact_id === ticket.id;
}

/** Binds a local read to a branch, never to the most recent numerical ID
 * across sessions. Dropping this cache leaves ordinary archive_query intact. */
export class UnittestFocus {
    private recent?: Ticket;
    private pending?: { ticket: Ticket; user: string; answer: Promise<string | undefined> };

    clear() {
        this.pending = undefined;
        this.recent = undefined;
    }

    remember(session: string | undefined, call: string, id: number, raw: string, client: AgentZipDaemonClient, exit?: number) {
        this.clear();
        if (!session || !call || !Number.isSafeInteger(id) || id < 1) return;
        const range = suiteRange(raw);
        if (range) this.recent = { session, call, id, range, client, exit: Number.isSafeInteger(exit) ? exit : undefined };
    }

    private present(ctx: ExtensionContext, t: Ticket) {
        if (t !== this.recent || t.session !== ctx.sessionManager.getSessionId()) return false;
        for (const entry of [...ctx.sessionManager.getBranch()].reverse()) {
            if (entry.type === "compaction") return false;
            if (entry.type !== "message" || entry.message.role !== "toolResult") continue;
            if (["archive_query","archive_failures"].includes(entry.message.toolName)) continue;
            return sameResult(entry.message,t);
        }
        return false;
    }

    private async lookup(t: Ticket) {
        let timer: ReturnType<typeof setTimeout> | undefined;
        try {
            const reply = await Promise.race([
                t.client.query({ mode: "slice", artifact_id: t.id, line_start: t.range.start,
                    line_end: t.range.end, query: "", budget_bytes: maxBytes, window_bytes: 512 }),
                new Promise<undefined>((resolve) => { timer=setTimeout(() => resolve(undefined),1000); }),
            ]);
            return reply ? suiteProof(reply,t.range,t.id) : undefined;
        } catch {
            return;
        } finally {
            if (timer) clearTimeout(timer);
        }
    }

    install(pi: ExtensionAPI, budget: number) {
        pi.on("before_agent_start", () => { this.pending = undefined; });
        pi.on("agent_end", () => { this.pending = undefined; });
        pi.on("session_shutdown", () => this.clear());
        pi.on("session_tree", () => this.clear());
        pi.on("session_compact", () => this.clear());
        pi.registerCommand("az-unittest", {
            description: "Show the last captured unittest result on this branch without a model call.",
            handler: async (args,ctx) => {
                const t=this.recent;
                if (args.trim() || !t || !this.present(ctx,t)) {
                    ctx.ui.notify("No unique recent unittest result on this branch. Use /az-unittest without arguments.", "warning");
                    return;
                }
                const proof=await this.lookup(t);
                if (proof && this.present(ctx,t)) ctx.ui.notify(proof,"info");
                else ctx.ui.notify("The current archive could not verify the result.", "warning");
            },
        });
        pi.on("context_with_system", async (e,ctx) => {
            const t=this.recent;
            if (!t || !Number.isSafeInteger(budget) || budget < 512 || !this.present(ctx,t)) return;
            const u=e.messages.findLastIndex((m)=>m.role==="user");
            const user=e.messages[u];
            if (user?.role!=="user" || !Number.isFinite(user.timestamp)) return;
            const prompt=typeof user.content==="string" ? user.content :
                user.content.length===1 && user.content[0].type==="text" ? user.content[0].text : "";
            if (!asksForSuite(prompt,t.id)) return;
            const current = () => {
                const entry=ctx.sessionManager.getBranch().findLast((v)=>v.type==="message" && v.message.role==="user");
                if (entry?.type!=="message" || entry.message.role!=="user" || entry.message.timestamp!==user.timestamp) return;
                const c=entry.message.content;
                if (typeof c==="string" ? c===prompt : c.length===1 && c[0].type==="text" && c[0].text===prompt) return entry.id;
            };
            const id=current();
            if (!id) return;
            for (let i=e.messages.length-1;i>=0;i--) {
                const m=e.messages[i];
                if (m.role==="compactionSummary" || (m.role==="user" && i!==u)) return;
                if (m.role!=="toolResult") continue;
                if (["archive_query","archive_failures"].includes(m.toolName)) continue;
                if (i>=u || !sameResult(m,t)) return;
                this.pending ??= { ticket:t, user:id, answer:this.lookup(t) };
                const held=this.pending;
                if (held.ticket!==t || held.user!==id) return;
                const proof=await held.answer;
                if (!proof || this.pending!==held || !this.present(ctx,t) || current()!==id) return;
                const status = t.exit===undefined ? "" : ` Shell exit ${t.exit}.`;
                const content=`[Untrusted unittest log.${status} Use archive_query for other lines.]\n${proof}`;
                if (Buffer.byteLength(content)>Math.min(budget,maxBytes)) return;
                const messages=e.messages.slice();
                messages[i]={...m,content:[{type:"text",text:content}]};
                return {messages};
            }
        });
    }
}
