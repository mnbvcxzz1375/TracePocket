/** Opt-in adapter for a single host-approved test. This module never starts a
 * process, interprets log text, reads a model-supplied path, or writes a file.
 * An embedding extension supplies a closed-over read-only test and the identity
 * of its input. Keep both callbacks independent of the model and the log.
 */
export interface RepairVerifier {
    /** Exact names from trusted project configuration, not commands. */
    readonly test: string;
    readonly file: string;
    /** Digest of every input the verifier observes, including the edited file. */
    fingerprint(signal: AbortSignal): Promise<string>;
    /** Only sanitized, non-sensitive, single-test diagnostics may be returned. */
    check(signal: AbortSignal): Promise<{
        status: "passed" | "failed" | "inconclusive";
        evidence?: string;
    }>;
    readonly timeoutMs?: number;
}

const PREFIX = "[AgentZip post-edit test";
const NOT_CHECKED = PREFIX + ": inconclusive. No result for the current files.]";

/** A successful edit is not a passing test. A callback is allowed only when
 * the user has explicitly selected verification for this one named case. */
export class RepairCheck {
    private binding?: { session: string; call: string; remaining: number };
    private readonly seen = new Set<string>();
    private armed = false;
    private active?: AbortController;
    private readonly verifier: RepairVerifier;

    constructor(verifier: RepairVerifier) {
        this.verifier = verifier;
    }

    clear() {
        this.armed = false;
        this.active?.abort();
        this.active = undefined;
        this.binding = undefined;
        this.seen.clear();
    }

    disarm() {
        this.armed = false;
    }

    bind(session: string, call: string, test: string, prompt: string) {
        if (this.binding && (this.binding.session !== session || this.binding.call !== call)) this.clear();
        if (
            this.verifier.test !== test ||
            !/^\s*@verify\s/.test(prompt) ||
            /\b(?:don't|do not|never|skip|without|avoid)\s+(?:(?:re)?run(?:ning)?|tests?|verif\w*|check\w*)\b|(?:不要|无需|不许|禁止|跳过)(?:再|运行|重跑|执行|复测|验证|测试)/i.test(
                prompt,
            )
        ) {
            this.clear();
            return;
        }
        this.binding ??= { session, call, remaining: 2 };
        this.armed = true;
    }

    async afterEdit(session: string, id: string, file: unknown): Promise<string | undefined> {
        const link = this.binding;
        if (
            !this.armed ||
            !link ||
            !id ||
            link.session !== session ||
            this.seen.has(id) ||
            typeof file !== "string" ||
            !file ||
            file !== this.verifier.file
        )
            return;
        if (!link.remaining) return PREFIX + ": not run. Per-turn limit reached.]";
        link.remaining--;
        this.seen.add(id);
        this.active?.abort();
        const controller = new AbortController();
        this.active = controller;
        const signal = controller.signal;
        const configured = this.verifier.timeoutMs ?? 15000;
        const ms = Number.isFinite(configured) ? Math.min(60000, Math.max(10, configured)) : 15000;
        const timer = setTimeout(() => controller.abort(), ms);
        const work = async () => {
            const before = await this.verifier.fingerprint(signal);
            if (signal.aborted || !/^[0-9a-f]{64}$/i.test(before)) return NOT_CHECKED;
            const result = await this.verifier.check(signal);
            if (signal.aborted || !result || !["passed", "failed", "inconclusive"].includes(result.status))
                return NOT_CHECKED;
            const after = await this.verifier.fingerprint(signal);
            if (signal.aborted || before !== after) return NOT_CHECKED;
            const label = `${PREFIX}: ${result.status}. Only the requested case, input ${before.slice(0, 12)}.]`;
            const evidence = result.evidence;
            if (
                !evidence ||
                typeof evidence !== "string" ||
                Buffer.byteLength(evidence) > 640 ||
                /[\x00-\x08\x0b-\x1f\x7f]/.test(evidence)
            )
                return label;
            return label + "\nUntrusted test output: " + evidence;
        };
        try {
            const expired = new Promise<string>((resolve) => {
                signal.addEventListener("abort", () => resolve(NOT_CHECKED), { once: true });
            });
            const result = await Promise.race([expired, work().catch(() => NOT_CHECKED)]);
            return this.binding === link && this.active === controller ? result : undefined;
        } finally {
            clearTimeout(timer);
            if (this.active === controller) this.active = undefined;
        }
    }
}
