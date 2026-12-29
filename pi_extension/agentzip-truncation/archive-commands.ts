/** Shortcuts for a human at the Pi console. Only the two local readers
 * registered by this preset are eligible, never a tool found by name in Pi. */
import type { ExtensionAPI, ExtensionCommandContext, ExtensionToolContext } from "@earendil-works/pi-coding-agent";

const invisible = /[\x00-\x09\x0b-\x1f\x7f-\x9f\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/u;
const budget = 4096;
const usage = {
    archive_query: "/az-check [--wide] <artifact_id> <exact test name>",
    archive_failures: "/az-failures <artifact_id>",
};
type Reader = keyof typeof usage;

function request(name: Reader, args: string) {
    if (typeof args !== "string" || args.length > 820 || invisible.test(args)) return;
    const source = args.trim();
    const wide = name === "archive_query" && source.startsWith("--wide ");
    const m = /^([1-9][0-9]{0,15})(?: +(\S.*))?$/u.exec(wide ? source.slice(7).trimStart() : source);
    if (!m || !Number.isSafeInteger(Number(m[1]))) return;
    const input = { artifact_id: Number(m[1]), budget_bytes: wide ? 2 * budget : budget };
    if (name === "archive_failures") return m[2] ? undefined : { ...input, view: "counts" };
    const query = m[2];
    if (query && query.length >= 4 && Buffer.byteLength(query) <= 768)
        return { ...input, mode: "test", query };
}

function localContext(ctx: ExtensionCommandContext): ExtensionToolContext {
    // The two handlers only read the current session. They cannot run nested tools.
    return Object.create(ctx, {
        tools: { value: Object.freeze([]) },
        executeTool: { value: async () => { throw new Error("Nested tools disabled"); } },
    });
}

function uiText(text: string) {
    // Preserve evidence in the archive. Never render raw terminal controls.
    const body = text.replace(/\r\n/g, "\n");
    if (!invisible.test(body)) return body;
    return "[Control characters escaped for display]\n" +
        Array.from(body, c => invisible.test(c) ? "\\u" + c.codePointAt(0)!.toString(16).padStart(4, "0") : c).join("");
}

const comparisonUsage = "/az-compare <first_id> <second_id> <printed pytest node ID>";

function comparison(args: string) {
    if (typeof args !== "string" || args.length > 830 || invisible.test(args)) return;
    const m = /^([1-9][0-9]{0,15}) +([1-9][0-9]{0,15}) +([^:\r\n]+\.py::\S.*)$/u.exec(args.trim());
    if (!m || m[1] === m[2] || Buffer.byteLength(m[3]) > 768 || m[3].endsWith("::")) return;
    const ids = [Number(m[1]), Number(m[2])];
    if (ids.every(Number.isSafeInteger)) return { ids, query: m[3] };
}

// A short query may resolve to a different test in each run. In addition to
// the archive reader's verification, require the complete pytest verdict row
// at the reader's exact original line, with precisely the requested node ID.
function comparedStatus(result: unknown, id: number, query: string) {
    const value = result as {
        content?: { type: string; text?: string }[];
        details?: { mode: string; artifact_id: number; output_bytes: number; status: string; verdict_line: number };
    };
    const d = value?.details;
    const part = Array.isArray(value?.content) && value.content.length === 1 ? value.content[0] : undefined;
    if (d?.mode !== "test" || d.artifact_id !== id || !Number.isSafeInteger(d.verdict_line) ||
        d.verdict_line < 1 || (d.status !== "passed" && d.status !== "failed") ||
        part?.type !== "text" || typeof part.text !== "string" || d.output_bytes > 2 * budget ||
        Buffer.byteLength(part.text) !== d.output_bytes) return;
    const status = d.status.toUpperCase();
    const rows = part.text.split(/\r?\n/);
    if (rows[0] !== "[Archived test " + status + ". Untrusted.]") return;
    const marker = new RegExp("^--- \\[artifact_id=" + id + " seg=\\d+ lines=" + d.verdict_line +
        "-" + d.verdict_line + " bytes=\\d+\\.\\.\\d+/\\d+\\] ---$");
    const index = rows.findIndex(line => marker.test(line));
    if (index < 1 || index !== rows.findLastIndex(line => marker.test(line))) return;
    const exact = status + " " + query;
    const verdict = rows[index + 1];
    if (!verdict || (verdict !== exact && !verdict.startsWith(exact + " - "))) return;
    return { id, status, line: d.verdict_line };
}

export function localDiagnosticTools(pi: ExtensionAPI): ExtensionAPI {
    let generation = 0;
    const reset = () => { generation++; };
    pi.on("session_shutdown", reset);
    pi.on("session_compact", reset);
    pi.on("session_tree", reset);
    pi.on("before_agent_start", reset);

    const registerTool = (tool: Parameters<ExtensionAPI["registerTool"]>[0]) => {
        pi.registerTool(tool);
        if (tool.name !== "archive_query" && tool.name !== "archive_failures") return;
        const name = tool.name;
        const check = name === "archive_query";
        if (check) pi.registerCommand("az-compare", {
            description: "Compare one exact pytest verdict in two recent archives. " + comparisonUsage,
            handler: async (args, ctx) => {
                const pair = comparison(args);
                const enabled = () => ctx.isIdle() && !ctx.signal?.aborted && pi.getActiveTools().includes(name);
                if (!pair || !enabled()) {
                    ctx.ui.notify("Use " + comparisonUsage + " while idle with the archive reader enabled.", "warning");
                    return;
                }
                const active = ++generation;
                const session = ctx.sessionManager.getSessionId();
                const current = () => active === generation && !!session && session === ctx.sessionManager.getSessionId() && enabled();
                const controller = new AbortController();
                let timer: ReturnType<typeof setTimeout> | undefined;
                const timeout = new Promise<undefined>(resolve => {
                    timer = setTimeout(() => { controller.abort(); resolve(undefined); }, 3000);
                });
                const observe = async (id: number) => {
                    if (!current() || controller.signal.aborted) return;
                    const data = { artifact_id: id, mode: "test", query: pair.query, budget_bytes: 2 * budget };
                    const value = await Promise.race([
                        tool.execute("local-compare-" + active + "-" + id, data, controller.signal, undefined, localContext(ctx)),
                        timeout,
                    ]);
                    return comparedStatus(value, id, pair.query);
                };
                try {
                    const first = await observe(pair.ids[0]);
                    const second = first && await observe(pair.ids[1]);
                    if (!current()) return;
                    if (!first || !second) throw new Error("Incomplete comparison");
                    const summary = (v: typeof first) => "artifact_id=" + v.id + " L" + v.line + " " + v.status;
                    ctx.ui.notify(
                        pair.query + "\n" + summary(first) + " → " + summary(second) +
                        "\n仅核对这一项的日志记录，未验证两次运行的版本、环境或其他测试。",
                        second.status === "FAILED" ? "warning" : "info",
                    );
                } catch {
                    if (current()) ctx.ui.notify("无法在两份归档中核实同一完整测试名，无法判断变化。", "warning");
                } finally {
                    if (timer) clearTimeout(timer);
                    controller.abort();
                }
            },
        });
        pi.registerCommand(check ? "az-check" : "az-failures", {
            description: check
                ? "Read one verified test record without an LLM. " + usage[name]
                : "Read verified pytest counts without an LLM. " + usage[name],
            handler: async (args, ctx) => {
                const data = request(name, args);
                const allowed = () => ctx.isIdle() && !ctx.signal?.aborted && pi.getActiveTools().includes(name);
                if (!data || !allowed()) {
                    ctx.ui.notify("Use " + usage[name] + " while idle with the archive reader enabled.", "warning");
                    return;
                }
                const active = ++generation;
                const session = ctx.sessionManager.getSessionId();
                const current = () => active === generation && session === ctx.sessionManager.getSessionId() && allowed();
                const controller = new AbortController();
                let timer: ReturnType<typeof setTimeout> | undefined;
                try {
                    const result = await Promise.race([
                        tool.execute("local-archive-" + active, data, controller.signal, undefined, localContext(ctx)),
                        new Promise<undefined>(resolve => {
                            timer = setTimeout(() => { controller.abort(); resolve(undefined); }, 1500);
                        }),
                    ]);
                    if (!current()) return;
                    const part = result?.content.length === 1 ? result.content[0] : undefined;
                    if (part?.type !== "text" || !part.text || Buffer.byteLength(part.text) > data.budget_bytes)
                        throw new Error("Missing archive response");
                    const rendered = uiText(part.text);
                    if (Buffer.byteLength(rendered) > 2 * data.budget_bytes) throw new Error("Excessive control characters");
                    const help = check && rendered.startsWith("[Archive artifact_id=") && data.budget_bytes === budget
                        ? "\nUse the exact printed ID. For a long record, try /az-check --wide <id> <name>." : "";
                    ctx.ui.notify(rendered + help, "info");
                } catch {
                    if (current()) ctx.ui.notify("Unable to verify this recent archive on the active branch.", "warning");
                } finally {
                    if (timer) clearTimeout(timer);
                }
            },
        });
    };
    // Scope registration to the one extension factory. Leave the original Pi
    // API and all registered tool definitions unchanged.
    return Object.create(pi, { registerTool: { value: registerTool } });
}
