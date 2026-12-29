/** A strict collection check for a host that already owns an isolated test
 * runner and a transactional writer. This module never executes project code. */
import { createHash } from "node:crypto";
import type { SourceSnapshot, TrialEditHost } from "./trial-edit.ts";

type Status = "passed" | "failed" | "skipped";
export interface SuiteRun {
    /** Digest of the bytes actually tested, reported by the trusted runner. */
    readonly sourceSha256: string;
    /** Identifies the approved tests, environment and runner configuration. */
    readonly inputs: string;
    readonly complete: boolean;
    readonly exitCode: number;
    /** One final outcome per collected ID. Do not collapse duplicate IDs. */
    readonly outcomes: readonly (readonly [string, Status])[];
}

/** A host-approved, non-sensitive label and its checked transition. */
export interface SuiteExample {
    readonly label: string;
    readonly before: Status;
    readonly after: Status;
}

/** Facts from one fully collected candidate. Never an acknowledgement of a write. */
export interface SuiteAssessment {
    readonly failedBefore: number;
    readonly recovered: number;
    readonly previousPassesLost: number;
    readonly newlyFailed: number;
    readonly targetPassed: boolean;
    readonly examples?: readonly SuiteExample[];
}

export interface SuiteHost extends Omit<TrialEditHost, "probe"> {
    readonly plan: {
        readonly inputs: string;
        /** Exact runner ID corresponding to the host's user-facing test. */
        readonly target: string;
        /** Frozen independently before the model session. */
        readonly ids: readonly string[];
        /** Optional exact ID to public alias pairs. Only the aliases can leave
         * the runner. Do not grant visibility to hidden or sensitive checks. */
        readonly publicLabels?: readonly (readonly [string, string])[];
    };
    runSuite(text: string, signal: AbortSignal): Promise<SuiteRun>;
}

type Snapshot = { source: SourceSnapshot; states: ReadonlyMap<string,Status> };
type Probe = Awaited<ReturnType<TrialEditHost["probe"]>>;
const unknown: Probe = Object.freeze({status:"inconclusive"});
const validId = (id: string) => typeof id === "string" && id.length <= 4096 && !!id.trim() && !/[\x00-\x1f\x7f]/.test(id);
const equal = (a: SourceSnapshot,b: SourceSnapshot) =>
    a.text === b.text && a.revision === b.revision && a.deterministicInputs === b.deterministicInputs;

function verify(run: SuiteRun, ids: ReadonlySet<string>, source: string, inputs: string) {
    if (!run || run.complete !== true || run.inputs !== inputs ||
        run.sourceSha256 !== createHash("sha256").update(source,"utf8").digest("hex") ||
        !Array.isArray(run.outcomes) || run.outcomes.length !== ids.size) return;
    const result = new Map<string,Status>();
    let failures = 0;
    for (const item of run.outcomes) {
        if (!Array.isArray(item) || item.length !== 2) return;
        const [key, state] = item;
        if (typeof key !== "string" || !ids.has(key) || result.has(key) || (state !== "passed" && state !== "failed" && state !== "skipped")) return;
        result.set(key,state);
        failures += Number(state === "failed");
    }
    return run.exitCode === (failures ? 1 : 0) ? result : undefined;
}

function approvedLabels(pairs: SuiteHost["plan"]["publicLabels"], ids: ReadonlySet<string>) {
    if (pairs === undefined) return;
    if (!Array.isArray(pairs) || pairs.length > ids.size) throw new Error("Invalid suite labels");
    const labels = new Map<string, string>();
    const used = new Set<string>();
    for (const pair of pairs) {
        if (!Array.isArray(pair) || pair.length !== 2) throw new Error("Invalid suite label");
        const [id, label] = pair;
        if (!ids.has(id) || labels.has(id) || typeof label !== "string" ||
            !/^[a-zA-Z0-9_][a-zA-Z0-9_.:-]{0,95}$/.test(label) || used.has(label)) {
            throw new Error("Invalid or ambiguous suite label");
        }
        labels.set(id, label);
        used.add(label);
    }
    return labels.size ? labels : undefined;
}

// Prefer an example from each kind of failure. Select the named target first
// within its class, then use registration order, independent of runner order.
function examples(
    labels: ReadonlyMap<string, string> | undefined,
    target: string,
    before: ReadonlyMap<string, Status>,
    after: ReadonlyMap<string, Status>,
): readonly SuiteExample[] {
    if (!labels) return [];
    const groups: Record<Status, SuiteExample[]> = {passed: [], failed: [], skipped: []};
    function add(id: string, label: string) {
        const old = before.get(id)!;
        const now = after.get(id)!;
        if (now === "passed" || (old === "skipped" && now === "skipped") || groups[old].length >= 3) return;
        groups[old].push(Object.freeze({label, before: old, after: now}));
    }
    if (labels.has(target)) add(target, labels.get(target)!);
    for (const [id, label] of labels) if (id !== target) add(id, label);
    const selected: SuiteExample[] = [];
    for (let i = 0; i < 3; i++) {
        for (const group of [groups.passed, groups.failed, groups.skipped]) {
            if (group[i]) selected.push(group[i]);
            if (selected.length === 3) return Object.freeze(selected);
        }
    }
    return Object.freeze(selected);
}

/** Bind exactly one trusted target. Only counts are shared by default. Failure,
 * cancellation, changed inputs and unavailable results never authorize a write. */
export function withSuiteVerification(
    host: SuiteHost,
    onCandidate?: (report: SuiteAssessment) => void,
): TrialEditHost {
    const {inputs, target, ids: expected} = host.plan;
    if (!validId(inputs) || !Array.isArray(expected) || !expected.length || expected.length > 65536 ||
        Array.from(expected).some(id => !validId(id))) throw new Error("Invalid suite registration");
    const ids = new Set<string>(expected);
    if (ids.size !== expected.length || !ids.has(target)) throw new Error("Missing target or duplicate suite ID");
    const labels = approvedLabels(host.plan.publicLabels, ids);

    const read = host.read.bind(host);
    const evaluate = host.runSuite.bind(host);
    const commit = host.commitIfCurrent.bind(host);
    let baseline: Snapshot | undefined;
    let approved: { before: SourceSnapshot; candidate: string; signal: AbortSignal } | undefined;
    let busy = false;
    return {
        cwd: host.cwd, file: host.file, test: host.test, timeoutMs: host.timeoutMs,
        read,
        async probe(text, signal) {
            if (busy || signal.aborted) return unknown;
            busy = true;
            approved = undefined;
            try {
                if (typeof text !== "string" || Buffer.byteLength(text) > 1024 * 1024 ||
                    Buffer.from(text).toString("utf8") !== text) return unknown;
                const source = { ...await read(signal) };
                if (signal.aborted || !source.revision || typeof source.revision !== "string") return unknown;
                const original = text === source.text;
                if (original) baseline = undefined;
                else if (!baseline || !equal(baseline.source,source)) return unknown;
                const run = await evaluate(text,signal);
                if (signal.aborted) return unknown;
                const states = verify(run, ids, text, inputs);
                if (!states || !equal(source, await read(signal)) || signal.aborted) return unknown;

                if (original) {
                    const status = states.get(target);
                    if (!status || status === "skipped") return unknown;
                    if (status === "failed") baseline = {source,states};
                    return {status};
                }
                if (!baseline) return unknown;
                let failed = 0, recovered = 0, regressed = 0, newlyFailed = 0;
                for (const [id, old] of baseline.states) {
                    const now = states.get(id);
                    if (old === "failed") {
                        failed++;
                        if (now === "passed") recovered++;
                    } else if (old === "passed" && now !== "passed") regressed++;
                    else if (old === "skipped" && now === "failed") newlyFailed++;
                }
                const details = examples(labels, target, baseline.states, states);
                if (onCandidate) {
                    const assessment = Object.freeze({
                        failedBefore: failed, recovered, previousPassesLost: regressed,
                        newlyFailed, targetPassed: states.get(target) === "passed",
                        ...(details.length ? { examples: details } : {}),
                    });
                    try {
                        void Promise.resolve(onCandidate(assessment)).catch(() => {});
                    } catch { /* A local observer has no authority to approve a file. */ }
                    if (signal.aborted) return unknown;
                }
                if (!failed || failed !== recovered || regressed || newlyFailed) {
                    const summary = `${recovered}/${failed} failing tests now pass. Lost ${regressed} previous pass${regressed === 1 ? "" : "es"}. Formerly skipped tests now failing = ${newlyFailed}.`;
                    // Three ASCII aliases of at most 96 bytes keep the entire
                    // detail below the editor's 640-byte evidence ceiling.
                    const visible = details.map(e => `${e.label} (${e.before} -> ${e.after})`);
                    return {
                        status: "failed",
                        evidence: visible.length ? summary + " Examples: " + visible.join(", ") + "." : summary,
                    };
                }
                approved = {before:source,candidate:text,signal};
                return {status:"passed", evidence:`Checked ${ids.size} test IDs. Fixed ${recovered} failures and preserved every previous pass.`};
            } catch {
                return unknown;
            } finally { busy = false; }
        },
        async commitIfCurrent(before,text,signal) {
            if (busy) return false;
            const grant = approved;
            approved = undefined;
            baseline = undefined;
            if (!grant || signal.aborted || grant.signal !== signal || text !== grant.candidate || !equal(before,grant.before)) return false;
            busy = true;
            try {
                // The host owns the atomic comparison. Never emulate it with read()/write().
                // Let a lost acknowledgment reach the editor as an uncertain write.
                return await commit(grant.before,grant.candidate,signal);
            } finally { busy = false; }
        },
    };
}
