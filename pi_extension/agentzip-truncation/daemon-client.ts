import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { StringDecoder } from "node:string_decoder";
import { fileURLToPath } from "node:url";

export interface DaemonResponse<T = any> {
    ok: boolean;
    id?: number;
    result?: T;
    error?: string;
    shutdown?: boolean;
}

export interface GrepMatchPayload {
    file: string;
    line_number: number;
    text: string;
    is_match: boolean;
    submatches: [number, number][];
}

export interface IngestAndSelectParams {
    tool: "read" | "grep" | "bash";
    source: string;
    raw_text: string;
    query: string;
    mode: "naive" | "bm25" | "archive_only" | "evidence_guarded" | "evidence_linked";
    budget_bytes: number;
    grep_window_bytes?: number;
    grep_matches?: GrepMatchPayload[];
    has_explicit_focus?: boolean;
    outline_bytes?: number;
}

export interface IngestResult {
    artifact_id: number;
    selector?: string;
    seg_count: number;
    raw_bytes: number;
    compressed_bytes: number;
    total_lines: number;
    redactions: number;
    preview_text: string;
    preview_bytes: number;
    slices: Array<Record<string, unknown>>;
    elapsed_ms: number;
}

export interface QueryParams {
    mode: "literal" | "linked_literal" | "test_evidence" | "test_record" | "test_title" | "regex" | "bm25" | "slice";
    query?: string;
    artifact_id?: number;
    byte_start?: number;
    byte_end?: number;
    line_start?: number;
    line_end?: number;
    window_bytes?: number;
    budget_bytes?: number;
    ignore_case?: boolean;
}

export interface QueryResult {
    test?: {
        name: string;
        status: "passed" | "failed";
        identity: number;
        verdict: number;
        diagnostic: number | null;
    };
    formatted_text: string;
    output_bytes: number;
    matches: Array<Record<string, unknown>>;
    blocks_pruned: number;
    blocks_decoded: number;
    elapsed_ms: number;
}

export interface FailurePage {
    view?: "index" | "counts";
    artifact_id: number;
    classified: number;
    unresolved: number;
    distinct: number;
    offset: number;
    next_offset: number | null;
    examples: Array<{
        count: number;
        verdict_line: number;
        reason_line: number;
        shown: boolean;
        excerpt?: { line:number; byte_start:number; byte_end:number; clipped_left:boolean; clipped_right:boolean };
    }>;
    formatted_text: string;
    output_bytes: number;
    blocks_decoded: number;
    elapsed_ms: number;
}

export interface SessionStatsResult {
    num_artifacts: number;
    num_segments: number;
    raw_bytes: number;
    compressed_bytes: number;
    compression_ratio: number;
    redactions: number;
    query_count: number;
    archive_dir: string;
}

interface PendingReq {
    id: number;
    resolve: (value: DaemonResponse) => void;
    reject: (err: Error) => void;
}

const REDACT_TELEMETRY_PATTERNS: RegExp[] = [
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b/g,
    /\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b/g,
    /\bAKIA[0-9A-Z]{16}\b/g,
    /\bAIza[0-9A-Za-z_-]{30,}\b/g,
    /(Bearer\s+)[A-Za-z0-9._\-+/=]{16,}/gi,
    /([A-Za-z0-9_-]*(?:api[_-]?key|access[_-]?token|secret[_-]?key|auth[_-]?token|client[_-]?secret|password)\s*[:=]\s*["']?)([A-Za-z0-9._\-+/=]{12,})/gi,
];

export function redactTelemetryText(input: string): string {
    let s = input;
    for (const re of REDACT_TELEMETRY_PATTERNS) {
        s = s.replace(re, (m, g1) => (typeof g1 === "string" ? `${g1}[REDACTED]` : "[REDACTED]"));
    }
    return s;
}

export function resolveDaemonBinary(): string {
    if (process.env.AGENTZIP_DAEMON_BIN && fs.existsSync(process.env.AGENTZIP_DAEMON_BIN)) {
        return process.env.AGENTZIP_DAEMON_BIN;
    }
    const here = path.dirname(fileURLToPath(import.meta.url));
    const exe = process.platform === "win32" ? "agentzip_pi_daemon.exe" : "agentzip_pi_daemon";
    const candidates = [
        path.resolve(here, "../../bin", exe),
        path.resolve(here, "../../rust/agentzip-rs/target/release", exe),
        path.resolve(here, "../../rust/agentzip-rs/target/debug", exe),
    ];
    for (const c of candidates) {
        if (fs.existsSync(c)) {
            return c;
        }
    }
    // Git installs have neither a packaged bin/ nor a local Cargo build.
    const platform = `${process.platform}-${process.arch}`;
    const native = path.resolve(here, "../../native");
    const file = path.join(native, platform, exe);
    const manifest = path.join(native, "sha256.json");
    if (fs.existsSync(manifest)) {
        const expected = JSON.parse(fs.readFileSync(manifest, "utf8"))[platform];
        if (typeof expected !== "string") {
            throw new Error(`No prebuilt TracePocket daemon for ${platform}. Build locally with npm run build.`);
        }
        const hash = crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
        if (hash !== expected) throw new Error(`TracePocket daemon checksum mismatch for ${platform}.`);
        fs.accessSync(file, fs.constants.X_OK);
        return file;
    }
    throw new Error(
        `agentzip_pi_daemon binary not found. Checked: ${candidates.join(", ")}. Build with: cargo build --release --no-default-features --manifest-path rust/agentzip-rs/Cargo.toml --bin agentzip_pi_daemon`,
    );
}

export class AgentZipDaemonClient {
    private child: ChildProcessWithoutNullStreams | null = null;
    private nextId = 1;
    private pending: PendingReq[] = [];
    private buffer = "";
    private decoder = new StringDecoder("utf8");
    private archiveDir: string;
    private ephemeralDir: boolean;
    private telemetryPath: string | undefined;
    private closed = false;
    private shuttingDown = false;
    private exitCleanupRegistered = false;
    private exitCleanupFn: (() => void) | null = null;
    private lastStderr = "";

    constructor(options?: { archiveDir?: string; telemetryPath?: string; sessionId?: string; isolated?: boolean }) {
        const envArchive = options?.isolated ? undefined : options?.archiveDir ?? process.env.AGENTZIP_ARCHIVE_DIR;
        if (envArchive && envArchive.trim()) {
            this.archiveDir = envArchive.trim();
            this.ephemeralDir = false;
        } else {
            const tag = crypto.randomBytes(16).toString("hex");
            this.archiveDir = path.join(os.tmpdir(), `azpi-${tag}-${process.pid}`);
            this.ephemeralDir = true;
        }
        this.telemetryPath = options?.isolated ? undefined : options?.telemetryPath ?? process.env.AGENTZIP_TELEMETRY_LOG;
    }

    public getArchiveDir(): string {
        return this.archiveDir;
    }

    public isRunning(): boolean {
        return this.child !== null && !this.child.killed && this.child.exitCode === null;
    }

    public logTelemetry(event: Record<string, unknown>): void {
        if (!this.telemetryPath) return;
        try {
            const dir = path.dirname(this.telemetryPath);
            if (dir) fs.mkdirSync(dir, { recursive: true });
            const line = redactTelemetryText(JSON.stringify({ ts_ms: Date.now(), ...event }));
            fs.appendFileSync(this.telemetryPath, `${line}\n`, "utf8");
        } catch {
            // Telemetry errors must never break tool execution.
        }
    }

    private ensureStarted(): void {
        if (this.closed) {
            throw new Error("AgentZipDaemonClient already shut down");
        }
        if (this.isRunning()) {
            return;
        }
        const bin = resolveDaemonBinary();
        fs.mkdirSync(this.archiveDir, { recursive: true, mode: 0o700 });
        if (this.ephemeralDir && !this.exitCleanupRegistered) {
            this.exitCleanupRegistered = true;
            this.exitCleanupFn = () => {
                try {
                    fs.rmSync(this.archiveDir, { recursive: true, force: true });
                } catch {
                    // Best effort cleanup on process exit
                }
            };
            process.once("exit", this.exitCleanupFn);
        }
        const proc = spawn(bin, ["--archive-dir", this.archiveDir], {
            stdio: ["pipe", "pipe", "pipe"],
            windowsHide: true,
        });
        this.child = proc;
        this.buffer = "";
        this.lastStderr = "";
        this.decoder = new StringDecoder("utf8");

        // Drain stderr continuously (bounded to last 4 KB) so child can never deadlock on pipe full.
        proc.stderr.on("data", (chunk: Buffer) => {
            this.lastStderr = (this.lastStderr + chunk.toString("utf8")).slice(-4096);
        });

        // Strict LF framing (never Node readline, which splits on U+2028/U+2029).
        proc.stdout.on("data", (chunk: Buffer) => {
            this.buffer += this.decoder.write(chunk);
            let nl = this.buffer.indexOf("\n");
            while (nl !== -1) {
                let rawLine = this.buffer.slice(0, nl);
                this.buffer = this.buffer.slice(nl + 1);
                if (rawLine.endsWith("\r")) {
                    rawLine = rawLine.slice(0, -1);
                }
                if (rawLine.trim().length > 0) {
                    this.handleLine(rawLine);
                }
                nl = this.buffer.indexOf("\n");
            }
        });

        // Reject pending requests on `close` (after stdout drains) rather than `exit` to avoid races.
        proc.on("close", (code, signal) => {
            const tail = this.decoder.end();
            if (tail) this.buffer += tail;
            if (this.buffer.trim().length > 0) {
                this.handleLine(this.buffer.replace(/\r$/, ""));
                this.buffer = "";
            }
            this.child = null;
            const err = new Error(
                `agentzip_pi_daemon closed unexpectedly (code=${code}, signal=${signal})${this.lastStderr ? `: ${this.lastStderr.trim()}` : ""}`,
            );
            while (this.pending.length > 0) {
                const p = this.pending.shift()!;
                p.reject(err);
            }
        });

        proc.on("error", (err) => {
            this.child = null;
            while (this.pending.length > 0) {
                const p = this.pending.shift()!;
                p.reject(err);
            }
        });
    }

    private handleLine(rawLine: string): void {
        let parsed: DaemonResponse;
        try {
            parsed = JSON.parse(rawLine) as DaemonResponse;
        } catch (err) {
            const p = this.pending.shift();
            if (p) p.reject(new Error(`Invalid JSON from daemon: ${(err as Error).message}`));
            return;
        }
        const idx =
            typeof parsed.id === "number"
                ? this.pending.findIndex((item) => item.id === parsed.id)
                : 0;
        const targetIdx = idx >= 0 ? idx : 0;
        const [req] = this.pending.splice(targetIdx, 1);
        if (req) {
            req.resolve(parsed);
        }
    }

    public async call<T = any>(payload: Record<string, unknown>, allowDuringShutdown = false): Promise<T> {
        if (this.shuttingDown && !allowDuringShutdown) {
            throw new Error("AgentZipDaemonClient is shutting down");
        }
        this.ensureStarted();
        const id = this.nextId++;
        const wire = `${JSON.stringify({ id, ...payload })}\n`;
        return new Promise<T>((resolve, reject) => {
            this.pending.push({
                id,
                resolve: (resp) => {
                    if (resp.ok) {
                        resolve((resp.result ?? resp) as T);
                    } else {
                        reject(new Error(resp.error || "Unknown daemon error"));
                    }
                },
                reject,
            });
            try {
                this.child!.stdin.write(wire, "utf8");
            } catch (err) {
                const idx = this.pending.findIndex((p) => p.id === id);
                if (idx >= 0) this.pending.splice(idx, 1);
                reject(err as Error);
            }
        });
    }

    public async ping(): Promise<Record<string, unknown>> {
        return this.call({ op: "ping" });
    }

    public async ingestAndSelect(params: IngestAndSelectParams): Promise<IngestResult> {
        return this.call<IngestResult>({ op: "ingest_and_select", ...params });
    }

    public async query(params: QueryParams): Promise<QueryResult> {
        return this.call<QueryResult>({ op: "query", ...params });
    }

    public async failures(artifactId: number, offset: number, budget: number, view: "examples" | "index" | "auto" | "counts" = "examples"): Promise<FailurePage> {
        return this.call<FailurePage>({
            op: "failure_groups", artifact_id: artifactId, offset, budget_bytes: budget, view,
        });
    }

    public async stats(): Promise<SessionStatsResult> {
        return this.call<SessionStatsResult>({ op: "stats" });
    }

    public async shutdown(): Promise<void> {
        if (this.closed || this.shuttingDown) return;
        this.shuttingDown = true;
        const proc = this.child;
        if (proc && !proc.killed && proc.exitCode === null) {
            let rpcTimer: NodeJS.Timeout | undefined;
            try {
                const finalStats = await Promise.race([
                    this.call<SessionStatsResult>({ op: "shutdown" }, true),
                    new Promise<null>((resolve) => {
                        rpcTimer = setTimeout(() => resolve(null), 400);
                        rpcTimer.unref();
                    }),
                ]);
                if (finalStats) {
                    this.logTelemetry({ event: "session_stats", ...finalStats });
                }
            } catch {
                // Ignore shutdown race errors.
            } finally {
                if (rpcTimer) clearTimeout(rpcTimer);
            }
            try {
                proc.stdin.end();
            } catch {
                // Ignore
            }
            await new Promise<void>((resolve) => {
                if (proc.exitCode !== null || proc.killed) {
                    resolve();
                    return;
                }
                const timer = setTimeout(() => {
                    try {
                        proc.kill();
                    } catch {
                        // Ignore
                    }
                    resolve();
                }, 400);
                timer.unref();
                proc.once("close", () => {
                    clearTimeout(timer);
                    resolve();
                });
            });
        }
        this.closed = true;
        this.child = null;
        if (this.exitCleanupFn) {
            process.removeListener("exit", this.exitCleanupFn);
            this.exitCleanupFn = null;
            this.exitCleanupRegistered = false;
        }
        if (this.ephemeralDir) {
            try {
                fs.rmSync(this.archiveDir, { recursive: true, force: true });
            } catch {
                // Best effort cleanup
            }
        }
    }
}
