/** Resolve pytest's *printed* node IDs when invocation and project roots differ.
 * The host knows both directories. No filesystem lookup, process cwd, shell
 * expansion, basename match or inference of a root from a model is allowed. */
import path from "node:path";
import type { CurrentReport } from "./attached-report.ts";
import { intact } from "./repair-focus.ts";

export interface PytestCapture extends CurrentReport {
    /** Absolute paths on the system on which pytest ran, supplied by the runner. */
    readonly projectRoot: string;
    readonly invocationDir: string;
}

export function printedNode(project: string, cwd: string, node: string): string | undefined {
    if (
        ![project, cwd, node].every(
            (x) => typeof x === "string" && x.length > 0 && x.length <= 768 && !/[\0-\x1f\x7f]/.test(x),
        )
    )
        return;
    const index = node.indexOf("::");
    if (index < 1 || index + 2 === node.length || node.endsWith("::")) return;
    const file = node.slice(0, index);
    if (
        !file.endsWith(".py") ||
        file.includes("\\") ||
        file.includes(":") ||
        file.split("/").some((k) => !k || k === "." || k === "..")
    )
        return;
    const windows = /^[a-z]:[\\/]/i.test(project);
    const p = windows ? path.win32 : path.posix;
    if (!p.isAbsolute(project) || !p.isAbsolute(cwd)) return;
    if (windows) {
        if (!/^[a-z]:[\\/]/i.test(cwd) || project[0].toLowerCase() !== cwd[0].toLowerCase()) return;
    } else if (project.includes("\\") || cwd.includes("\\") || project.startsWith("//") || cwd.startsWith("//")) return;
    if ([project, cwd].some((x) => x.split(/[\\/]/).some((k) => k === "." || k === ".."))) return;
    const relative = p.relative(cwd, p.join(project, file));
    if (!relative || p.isAbsolute(relative)) return;
    const label = relative.split(p.sep).join("/") + node.slice(index);
    return Buffer.byteLength(label) <= 768 ? label : undefined;
}

/** Query a specific, proven summary label. Unknown and skipped produce no verdict.
 * No new inference or command, at most one local exact lookup. */
export async function lookupProjectTest(record: PytestCapture, node: string, limit = 2048, signal?: AbortSignal) {
    const { artifactId: aid, client, raw, projectRoot: root, invocationDir: cwd } = record;
    if (
        !Number.isSafeInteger(aid) ||
        aid < 1 ||
        !Number.isSafeInteger(limit) ||
        limit < 768 ||
        limit > 16384 ||
        !record.complete ||
        typeof raw !== "string" ||
        raw.length > 10 * 1024 * 1024 ||
        Buffer.byteLength(raw) > 10 * 1024 * 1024
    )
        return;
    const label = printedNode(root, cwd, node);
    if (!label) return;
    const current = () =>
        !signal?.aborted &&
        record.complete === true &&
        record.client === client &&
        record.projectRoot === root &&
        record.invocationDir === cwd &&
        record.raw === raw &&
        record.artifactId === aid &&
        record.isCurrent() === true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let cancel: (() => void) | undefined;
    try {
        if (!current()) return;
        const roots = raw.match(/^rootdir: [^\r\n]+/gm);
        if (roots?.length !== 1 || roots[0] !== "rootdir: " + root) return;
        let selected: { line: number; status: string; row: string } | undefined;
        const identifies = (s: string, name: string) => s === name || s.startsWith(name + " - ");
        for (const m of raw.matchAll(/^(PASSED|FAILED|SKIPPED|ERROR|XFAIL|XPASS) ([^\r\n]+)/gm)) {
            if (label !== node && identifies(m[2], node)) return;
            if (!identifies(m[2], label)) continue;
            if (selected || (m[1] !== "PASSED" && m[1] !== "FAILED")) return;
            let line = 1;
            for (let j = 0; j < m.index; j++) if (raw.charCodeAt(j) === 10) line++;
            selected = { line, status: m[1].toLowerCase(), row: m[0] };
        }
        if (!selected) return;
        const expired = new Promise<undefined>((resolve) => {
            cancel = () => resolve(undefined);
            signal?.addEventListener("abort", cancel, { once: true });
            timer = setTimeout(cancel, 1000);
        });
        const q = await Promise.race([
            client.query({
                mode: "test_record",
                artifact_id: aid,
                query: label,
                budget_bytes: limit,
                window_bytes: limit - 96,
            }),
            expired,
        ]);
        if (
            !q ||
            !current() ||
            !intact(q, aid, label, limit) ||
            q.test?.name !== label ||
            q.test.status !== selected.status ||
            q.test.verdict !== selected.line
        )
            return;
        const verdict = q.matches.find((m) => m.line_start === selected?.line && m.line_end === selected?.line);
        if (!verdict || typeof verdict.text !== "string" || verdict.text.replace(/\r?\n$/, "") !== selected.row) return;
        return Object.freeze({
            requested: node,
            printed: label,
            status: q.test.status,
            artifactId: aid,
            line: selected.line,
            proof: q.formatted_text,
            bytes: q.output_bytes,
        });
    } catch {
        return;
    } finally {
        if (timer) clearTimeout(timer);
        if (cancel) signal?.removeEventListener("abort", cancel);
    }
}
