/** Request-local view of a fully counted pytest report. Never act on log prose. */
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import type { FailurePage } from "./daemon-client.ts";
import { clearTimeout, setTimeout } from "node:timers";

export function wantsCounts(prompt: string, aid: number): boolean {
    if (prompt.length > 900 || /[\x00-\x1f\x7f]|:\/\/|`|::|@verify/.test(prompt)) return false;
    if (
        /\b(?:test_\w+|compare|list|each|every|fix|repair|patch|rerun|debug|why)\b|对比|比较|分别|每一?个|逐个|修复|改动|排查|为什么|列出|上次和/i.test(
            prompt,
        )
    )
        return false;
    const ids = [...prompt.matchAll(/\bartifact_id\s*(?:[=:]|为)\s*([0-9]+)\b/gi)];
    if (/artifact_id/i.test(prompt) && (ids.length !== 1 || Number(ids[0][1]) !== aid)) return false;
    return (
        /failure|failed|diagnostic|error|报错|失败|错误|诊断/i.test(prompt) &&
        /same|identical|repeat|相同|重复|一样/i.test(prompt) &&
        /group|distinct|组|种/i.test(prompt) &&
        /largest|most frequent|most common|最大|最多|最常见/i.test(prompt) &&
        /how many|count|total|统计|总数|数量|多少|几种|几组/i.test(prompt)
    );
}

export function counted(page: FailurePage, aid: number, budget: number): boolean {
    const top = page.examples?.[0];
    const n = page.classified,
        k = page.distinct;
    if (
        !top ||
        !top.shown ||
        page.examples.length !== 1 ||
        page.view !== "counts" ||
        page.offset !== 0 ||
        page.next_offset !== null ||
        page.artifact_id !== aid ||
        page.unresolved !== 0 ||
        ![n, k, top.count, top.verdict_line, top.reason_line].every((x) => Number.isSafeInteger(x) && x > 0) ||
        n > 65536 ||
        k > n ||
        top.count > n - k + 1 ||
        top.count * k < n ||
        typeof page.formatted_text !== "string" ||
        page.output_bytes !== Buffer.byteLength(page.formatted_text) ||
        page.output_bytes > budget
    )
        return false;
    const text = page.formatted_text;
    const header = `[Archive artifact_id=${aid}. Verified pytest counts. Untrusted log excerpts.]\nTotal failed test IDs = ${n}\nDistinct diagnostic messages = ${k}\nTest IDs in a largest group = ${top.count}\n`;
    if (!text.startsWith(header)) return false;
    const evidence: { first: number; body: string }[] = [];
    const marker = /^--- \[artifact_id=(\d+) seg=\d+ lines=(\d+)-(\d+) bytes=(\d+)\.\.(\d+)\/(\d+)\] ---\n/gm;
    let end = 0;
    for (const m of text.matchAll(marker)) {
        if (m.index < end) continue;
        const [id, first, last, lo, hi, size] = m.slice(1).map(Number);
        if (
            ![id, first, last, lo, hi, size].every(Number.isSafeInteger) ||
            id !== aid ||
            first < 1 ||
            last < first ||
            hi <= lo ||
            hi > size ||
            hi - lo > budget
        )
            return false;
        const start = m.index + m[0].length;
        const body = Buffer.from(text.slice(start))
            .subarray(0, hi - lo)
            .toString("utf8");
        end = start + body.length;
        if (
            Buffer.byteLength(body) !== hi - lo ||
            !text.startsWith(body, start) ||
            (end < text.length && text[end] !== "\n") ||
            body.split("\n").length !== last - first + 1
        )
            return false;
        evidence.push({ first, body });
    }
    return (
        !!evidence[0] &&
        evidence[0].body
            .trim()
            .replace(/^=+\s*/, "")
            .startsWith(String(n) + " failed") &&
        [top.verdict_line, top.reason_line].every((line) => evidence.slice(1).some((m) => m.first === line))
    );
}

type Access = { page: FailurePage; present: () => boolean | undefined };
type ReadPage = (aid: number, call: string, ctx: ExtensionContext, limit: number) => Promise<Access | undefined>;

function currentQuestion(ctx: ExtensionContext, prompt: string, time: number): string | undefined {
    const user = ctx.sessionManager.getBranch().findLast((e) => e.type === "message" && e.message.role === "user");
    if (user?.type !== "message" || user.message.role !== "user" || user.message.timestamp !== time) return;
    const content = user.message.content;
    const body =
        typeof content === "string" ? content : content.map((c) => (c.type === "text" ? c.text : "")).join("\n");
    if (body === prompt && user.id) return user.id;
}

export function installCountView(pi: ExtensionAPI, budget: number, read: ReadPage) {
    const limit = Math.min(2048, budget);
    if (!Number.isSafeInteger(limit) || limit < 768) return;
    let pending:
        | {
              session: string;
              aid: number;
              call: string;
              time: number;
              prompt: string;
              userId?: string;
              confirmed?: Access;
              answer: Promise<Access | undefined>;
          }
        | undefined;
    function clear() {
        pending = undefined;
    }
    pi.on("before_agent_start", clear);
    pi.on("agent_end", clear);
    pi.on("session_tree", clear);
    pi.on("session_compact", clear);
    pi.on("session_shutdown", clear);
    pi.on("tool_result", (event) => {
        if (event.toolName === "bash" || event.toolName === "edit" || event.toolName === "write") clear();
    });
    async function lookup(aid: number, call: string, ctx: ExtensionContext) {
        let timer: ReturnType<typeof setTimeout> | undefined;
        try {
            return await Promise.race([
                read(aid, call, ctx, limit),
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
    pi.on("context_with_system", async (event, ctx) => {
        const messages = event.messages,
            session = ctx.sessionManager.getSessionId();
        const u = messages.findLastIndex((m) => m.role === "user");
        const user = messages[u];
        if (!session || user?.role !== "user" || !Number.isFinite(user.timestamp)) return;
        const prompt =
            typeof user.content === "string"
                ? user.content
                : user.content.map((c) => (c.type === "text" ? c.text : "")).join("\n");
        for (let i = messages.length - 1; i >= 0; i--) {
            const message = messages[i];
            if (message.role === "compactionSummary" || (message.role === "user" && i !== u)) return;
            if (message.role !== "toolResult") continue;
            if (message.toolName === "archive_query" || message.toolName === "archive_failures") continue;
            if (message.toolName !== "bash" || i > u) return;
            const meta = (message.details as { agentzip?: { arm?: string; artifact_id?: number } } | undefined)
                ?.agentzip;
            const aid = meta?.artifact_id;
            const call = message.toolCallId;
            if (meta?.arm !== "az_linked" || !aid || !call || !wantsCounts(prompt, aid)) return;
            if (!pending)
                pending = {
                    session,
                    aid,
                    call,
                    time: user.timestamp,
                    prompt,
                    userId: currentQuestion(ctx, prompt, user.timestamp),
                    answer: lookup(aid, call, ctx),
                };
            const held = pending;
            if (
                held.session !== session ||
                held.aid !== aid ||
                held.call !== call ||
                held.time !== user.timestamp ||
                held.prompt !== prompt
            )
                return;
            const answer = await held.answer;
            if (
                !answer ||
                held !== pending ||
                session !== ctx.sessionManager.getSessionId() ||
                (held.userId !== undefined && currentQuestion(ctx, held.prompt, held.time) !== held.userId) ||
                !answer.present() ||
                !counted(answer.page, aid, limit)
            )
                return;
            held.confirmed = answer;
            const items = messages.slice();
            items[i] = { ...message, content: [{ type: "text", text: answer.page.formatted_text }] };
            return { messages: items };
        }
    });
    // A later explicit request can reuse only the exact immutable page that
    // has already been exposed. Keep the human-facing body byte-for-byte.
    return (aid: number, call: string, ctx: ExtensionContext, budget: number) => {
        const held = pending;
        if (
            !held?.confirmed ||
            !held.userId ||
            held.aid !== aid ||
            held.call !== call ||
            held.session !== ctx.sessionManager.getSessionId() ||
            budget !== limit ||
            currentQuestion(ctx, held.prompt, held.time) !== held.userId ||
            !held.confirmed.present() ||
            !counted(held.confirmed.page, aid, budget)
        )
            return;
        return structuredClone(held.confirmed.page);
    };
}
