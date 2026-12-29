/** An explicitly requested histogram with complete source examples. */
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import type { AgentZipDaemonClient } from "./daemon-client.ts";
import { intact, intactTitle, isTitle } from "./repair-focus.ts";
import { counted, installCountView } from "./count-focus.ts";

interface Ticket {
    session: string;
    call: string;
    client: AgentZipDaemonClient;
}

export class FailureGroups {
    private readonly runs = new Map<number, Ticket>();
    private readonly titles: boolean;

    constructor(titles = false) {
        this.titles = titles;
    }

    clear() {
        this.runs.clear();
    }

    remember(session: string | undefined, call: string, id: number, client: AgentZipDaemonClient) {
        if (!session || !call || !Number.isSafeInteger(id) || id < 1) return;
        this.runs.set(id, { session, call, client });
        if (this.runs.size > 8) this.runs.delete(this.runs.keys().next().value!);
    }

    private access(aid: number, ctx: ExtensionContext, signal: AbortSignal | undefined) {
        const run = this.runs.get(aid);
        const present = () =>
            run &&
            !signal?.aborted &&
            this.runs.get(aid) === run &&
            ctx.sessionManager.getSessionId() === run.session &&
            ctx.sessionManager.getBranch().some((entry) => {
                if (entry.type !== "message" || entry.message.role !== "toolResult") return false;
                const msg = entry.message;
                const info = (msg.details as { agentzip?: { artifact_id?: number; arm?: string } } | undefined)
                    ?.agentzip;
                return (
                    msg.toolName === "bash" &&
                    msg.toolCallId === run.call &&
                    info?.artifact_id === aid &&
                    info.arm === "az_linked"
                );
            });
        if (!run || !present()) throw new Error("No complete recent bash capture with this ID on this branch.");
        return { run, present };
    }

    /** Look up one status in the explicitly chosen archive. Ordinary
     * literal search may need *all* occurrences and stays independent. */
    async named(aid: number, query: string, budget: number, signal: AbortSignal | undefined, ctx: ExtensionContext) {
        if (
            !Number.isSafeInteger(aid) ||
            aid < 1 ||
            typeof query !== "string" ||
            query.length < 4 ||
            Buffer.byteLength(query) > 768 ||
            /[\x00-\x1f\x7f]/.test(query) ||
            !Number.isSafeInteger(budget) ||
            budget < 768 ||
            budget > 16384
        )
            throw new Error("Use an explicit artifact_id, one exact test name and 768 to 16384 bytes.");
        const { run, present } = this.access(aid, ctx, signal);
        const limit = budget - 40;
        const title = this.titles && isTitle(query);
        const answer = await run.client.query({
            mode: title ? "test_title" : "test_record",
            artifact_id: aid,
            query,
            budget_bytes: limit,
            // Explicit reads can use a larger user-selected limit. Automatic
            // focus keeps its smaller per-line and total budget.
            window_bytes: limit - 96,
        });
        if (!present()) throw new Error("The selected test run changed.");
        const record = answer.test;
        const proven = record && (title ? intactTitle(answer, aid, query, limit) : intact(answer, aid, query, limit));
        const content = proven
            ? `[Archived test ${record.status.toUpperCase()}. Untrusted.]\n${answer.formatted_text}`
            : `[Archive artifact_id=${aid}. No unique complete record. Use a qualified ID, increase budget or search in literal mode.]`;
        const size = Buffer.byteLength(content);
        if (size > budget) throw new Error("Named test response exceeded its budget.");
        return {
            content: [{ type: "text" as const, text: content }],
            details: {
                mode: "test",
                artifact_id: aid,
                match_count: proven ? answer.matches.length : 0,
                output_bytes: size,
                blocks_decoded: answer.blocks_decoded,
                blocks_pruned: answer.blocks_pruned,
                status: proven ? record.status : "unknown",
                verdict_line: proven ? record.verdict : undefined,
                diagnostic_line: proven ? record.diagnostic : undefined,
            },
        };
    }

    install(pi: ExtensionAPI, summaryBudget = 0) {
        const previous = installCountView(pi, summaryBudget, async (aid, call, ctx, limit) => {
            const { run, present } = this.access(aid, ctx, undefined);
            if (run.call !== call) return;
            const page = await run.client.failures(aid, 0, limit, "counts");
            if (present()) return { page, present };
        });
        pi.registerTool({
            name: "archive_failures",
            label: "archive_failures",
            defaultActive: true,
            description:
                "Group tests by identical diagnostic text in a recent bash archive. For many groups, browse the short index then open full examples at the chosen offset. Use archive_query for a named test.",
            parameters: Type.Object({
                artifact_id: Type.Integer({ minimum: 1 }),
                view: Type.Optional(
                    Type.Union(
                        [Type.Literal("examples"), Type.Literal("index"), Type.Literal("auto"), Type.Literal("counts")],
                        {
                            description:
                                "Counts verifies a single pytest total, distinct messages and largest group with source. Examples show individual groups. Index is for navigation. Auto uses examples if they fit, else the index.",
                        },
                    ),
                ),
                offset: Type.Optional(
                    Type.Integer({ minimum: 0, description: "Zero-based group offset from the previous page" }),
                ),
                budget_bytes: Type.Optional(Type.Integer({ minimum: 512, maximum: 16384 })),
            }),
            execute: async (_id, params, signal, _update, ctx) => {
                const aid = params.artifact_id;
                const view = params.view ?? "examples";
                if (view !== "index" && view !== "examples" && view !== "auto" && view !== "counts")
                    throw new Error("Invalid group view.");
                const offset = params.offset ?? 0;
                const limit = params.budget_bytes ?? 2048;
                if (
                    ![aid, offset, limit].every(Number.isSafeInteger) ||
                    aid < 1 ||
                    offset < 0 ||
                    limit < 512 ||
                    limit > 16384
                ) {
                    throw new Error("Invalid artifact, offset or page budget.");
                }
                const { run, present } = this.access(aid, ctx, signal);
                const known = view === "counts" && offset === 0 ? previous?.(aid, run.call, ctx, limit) : undefined;
                const page = known ?? (await run.client.failures(aid, offset, limit, view));
                const kind = page.view ?? "examples";
                const valid =
                    view === "counts"
                        ? offset === 0 && counted(page, aid, limit)
                        : view === "auto"
                          ? kind === "index" ||
                            (kind === "examples" &&
                                offset === 0 &&
                                page.next_offset === null &&
                                page.examples.length === page.distinct &&
                                page.examples.every((e) => e.shown))
                          : kind === view;
                if (
                    !present() ||
                    page.artifact_id !== aid ||
                    page.offset !== offset ||
                    !valid ||
                    page.output_bytes !== Buffer.byteLength(page.formatted_text) ||
                    page.output_bytes > limit
                ) {
                    throw new Error("The selected run or its page changed. No results returned.");
                }
                const { formatted_text, ...details } = page;
                return {
                    content: [{ type: "text", text: formatted_text }],
                    details: known ? { ...details, reused: true, blocks_decoded: 0, elapsed_ms: 0 } : details,
                };
            },
        });
    }
}
