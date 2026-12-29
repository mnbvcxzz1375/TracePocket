import { spawn } from "node:child_process";
import fs from "node:fs";
import { open as fsOpen, stat as fsStat, unlink as fsUnlink } from "node:fs/promises";
import path from "node:path";
import { StringDecoder } from "node:string_decoder";
import {
    createBashToolDefinition,
    createGrepToolDefinition,
    createReadToolDefinition,
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_LINES,
    formatSize,
    getAgentDir,
    truncateLine,
    type ExtensionAPI,
} from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { AgentZipDaemonClient, type GrepMatchPayload } from "./daemon-client.ts";
import { calibrateCompactionPreparation } from "./compaction-calibration.ts";
import { FollowupView } from "./followup.ts";
import { RepairFocus } from "./repair-focus.ts";
import { FailureGroups } from "./failure-groups.ts";
import { UnittestFocus } from "./unittest-focus.ts";
import type { RepairVerifier } from "./repair-check.ts";
export type { RepairVerifier } from "./repair-check.ts";
export { installTrialEdit, type SourceSnapshot, type TrialEditHost, type TrialOutcome, type TrialPresentation } from "./trial-edit.ts";
import { extractActiveQuery, extractBashCommandTargets } from "./intent.ts";

const GREP_MAX_LINE_LENGTH = 500;
const DEFAULT_GREP_LIMIT = 100;

export interface ExtensionConfig {
    arm: "baseline" | "az_naive" | "az_bm25" | "az_evidence" | "az_linked";
    previewBytes: number;
    /** Run small-budget bash comparisons without also shrinking read/grep. */
    bashPreviewBytes?: number;
    /** For az_linked only: prioritize an exact test verdict on a scoped literal read. */
    linkedLookup?: boolean;
    /** Experimental exact-name readback on the immediately following user turn. */
    followupTest?: boolean;
    /** Keep that excerpt for one matching empty literal read in the same turn. */
    followupHold?: boolean;
    /** Narrow only a provable named test in a request-local tool copy. */
    repairFocus?: boolean;
    literalGuidance?: "off" | "before" | "after";
    testTitles?: boolean;
    /** Expose an explicit paged overview of distinct repeated test messages. */
    failureGroups?: boolean;
    /** A one-turn, counts-only view for an explicit aggregate question. */
    countFocus?: boolean;
    /** Verify a single unittest footer in the complete recent bash archive. */
    unittestFocus?: boolean;
    grepWindowBytes: number;
    grepArchiveCapBytes: number;
    readArchiveCapBytes: number;
    bashArchiveCapBytes: number;
    readOutlineBytes?: number;
    /** Default candidate: calibrate Pi compaction retention cut point with observed API usage deltas. Reversible via AGENTZIP_CALIBRATED_COMPACTION=0. */
    calibratedCompactionBudget?: boolean;
}

export function loadConfig(): ExtensionConfig {
    const rawArm = (process.env.AGENTZIP_PI_ARM || "az_bm25").trim().toLowerCase();
    const arm: ExtensionConfig["arm"] =
        rawArm === "baseline" || rawArm === "az_naive" || rawArm === "az_bm25" ||
        rawArm === "az_evidence" || rawArm === "az_linked"
            ? rawArm
            : "az_bm25";
    const intEnv = (name: string, fallback: number, minVal: number) => {
        const v = Number.parseInt(process.env[name] || "", 10);
        return Number.isFinite(v) && v >= minVal ? v : fallback;
    };
    const boolEnv = (name: string, fallback: boolean) => {
        const raw = process.env[name];
        if (raw === undefined || raw.trim() === "") return fallback;
        const s = raw.trim().toLowerCase();
        if (s === "0" || s === "false" || s === "off" || s === "no") return false;
        if (s === "1" || s === "true" || s === "on" || s === "yes") return true;
        return fallback;
    };
    return {
        arm,
        previewBytes: intEnv("AGENTZIP_PREVIEW_BYTES", 12 * 1024, 512),
        bashPreviewBytes: intEnv("AGENTZIP_BASH_PREVIEW_BYTES", 0, 512) || undefined,
        linkedLookup: boolEnv("AGENTZIP_LINKED_LOOKUP", true),
        followupTest: boolEnv("AGENTZIP_FOLLOWUP_TEST", false),
        followupHold: boolEnv("AGENTZIP_FOLLOWUP_HOLD", false),
        repairFocus: boolEnv("AGENTZIP_REPAIR_FOCUS", false),
        literalGuidance: process.env.AGENTZIP_LITERAL_GUIDANCE === "before" ? "before" :
            process.env.AGENTZIP_LITERAL_GUIDANCE === "after" ? "after" : "off",
        testTitles: boolEnv("AGENTZIP_TEST_TITLES", false),
        failureGroups: boolEnv("AGENTZIP_FAILURE_GROUPS", false),
        countFocus: boolEnv("AGENTZIP_COUNT_FOCUS", false),
        unittestFocus: boolEnv("AGENTZIP_UNITTEST_FOCUS", false),
        grepWindowBytes: intEnv("AGENTZIP_GREP_WINDOW_BYTES", 500, 64),
        grepArchiveCapBytes: intEnv("AGENTZIP_GREP_ARCHIVE_CAP_BYTES", 2 * 1024 * 1024, 64 * 1024),
        readArchiveCapBytes: intEnv("AGENTZIP_READ_ARCHIVE_CAP_BYTES", 10 * 1024 * 1024, 64 * 1024),
        bashArchiveCapBytes: intEnv("AGENTZIP_BASH_ARCHIVE_CAP_BYTES", 10 * 1024 * 1024, 64 * 1024),
        readOutlineBytes: intEnv("AGENTZIP_READ_OUTLINE_BYTES", 0, 0),
        calibratedCompactionBudget: boolEnv("AGENTZIP_CALIBRATED_COMPACTION", true),
    };
}

function resolveRgBinary(): string {
    if (process.env.AGENTZIP_RG_BIN && fs.existsSync(process.env.AGENTZIP_RG_BIN)) {
        return process.env.AGENTZIP_RG_BIN;
    }
    const exe = process.platform === "win32" ? "rg.exe" : "rg";
    try {
        const piRg = path.join(getAgentDir(), "bin", exe);
        if (fs.existsSync(piRg)) return piRg;
    } catch {
        // Fall back to PATH
    }
    return exe;
}

function resolvePathAgainstCwd(target: string, cwd: string): string {
    const cleaned = target.startsWith("@") ? target.slice(1) : target;
    return path.isAbsolute(cleaned) ? cleaned : path.resolve(cwd, cleaned);
}

function decodeRgText(data: any): string {
    if (typeof data?.text === "string") return data.text;
    if (typeof data?.bytes === "string") return Buffer.from(data.bytes, "base64").toString("utf8");
    return "";
}

function clipUtf8ToBytes(text: string, maxBytes: number): string {
    const buf = Buffer.from(text, "utf8");
    if (buf.length <= maxBytes) return text;
    let end = maxBytes;
    while (end > 0 && (buf[end] & 0xc0) === 0x80) {
        end--;
    }
    return buf.subarray(0, end).toString("utf8");
}

function trimTrailingIncompleteUtf8(buf: Buffer): Buffer {
    if (buf.length === 0) return buf;
    let i = buf.length - 1;
    let cont = 0;
    while (i >= 0 && cont < 3 && (buf[i] & 0xc0) === 0x80) {
        i--;
        cont++;
    }
    if (i < 0) return buf.subarray(0, 0);
    const lead = buf[i];
    let expectedLen = 1;
    if ((lead & 0x80) === 0x00) expectedLen = 1;
    else if ((lead & 0xe0) === 0xc0) expectedLen = 2;
    else if ((lead & 0xf0) === 0xe0) expectedLen = 3;
    else if ((lead & 0xf8) === 0xf0) expectedLen = 4;
    else return buf.subarray(0, i);
    const actualLen = buf.length - i;
    return actualLen < expectedLen ? buf.subarray(0, i) : buf;
}

function trimLeadingIncompleteUtf8(buf: Buffer): Buffer {
    let i = 0;
    while (i < buf.length && i < 3 && (buf[i] & 0xc0) === 0x80) {
        i++;
    }
    return buf.subarray(i);
}

/**
 * Read a bash temp log for archiving: if `st.size <= maxBytes`, reads the whole file;
 * if `st.size > maxBytes`, preserves head (10%) + tail (90%) instead of head-only so
 * end-of-log failures on >10MB CI logs are never silently discarded.
 */
async function readBashLogHeadTailForArchive(
    absolutePath: string,
    maxBytes: number,
): Promise<{ text: string; capHit: boolean }> {
    const handle = await fsOpen(absolutePath, "r");
    try {
        const st = await handle.stat();
        if (st.size <= maxBytes) {
            const buf = Buffer.allocUnsafe(st.size);
            let filled = 0;
            while (filled < st.size) {
                const { bytesRead } = await handle.read(buf, filled, st.size - filled, filled);
                if (bytesRead <= 0) break;
                filled += bytesRead;
            }
            return { text: buf.subarray(0, filled).toString("utf8"), capHit: false };
        }

        const markerReserve = 128;
        const usable = Math.max(0, maxBytes - markerReserve);
        const headLen = Math.min(
            st.size,
            Math.max(Math.min(4096, Math.floor(usable / 2)), Math.floor(usable * 0.1)),
        );
        const tailLen = Math.max(0, usable - headLen);
        const tailOffset = Math.min(st.size, Math.max(headLen, st.size - tailLen));
        const actualTailLen = Math.max(0, st.size - tailOffset);

        const headBuf = Buffer.allocUnsafe(headLen);
        let hFilled = 0;
        while (hFilled < headLen) {
            const { bytesRead } = await handle.read(headBuf, hFilled, headLen - hFilled, hFilled);
            if (bytesRead <= 0) break;
            hFilled += bytesRead;
        }
        const tailBuf = Buffer.allocUnsafe(actualTailLen);
        let tFilled = 0;
        while (tFilled < actualTailLen) {
            const { bytesRead } = await handle.read(
                tailBuf,
                tFilled,
                actualTailLen - tFilled,
                tailOffset + tFilled,
            );
            if (bytesRead <= 0) break;
            tFilled += bytesRead;
        }
        const headTrimmed = trimTrailingIncompleteUtf8(headBuf.subarray(0, hFilled));
        const tailTrimmed = trimLeadingIncompleteUtf8(tailBuf.subarray(0, tFilled));
        const omitted = Math.max(0, st.size - headTrimmed.length - tailTrimmed.length);
        const headText = headTrimmed.toString("utf8");
        const tailText = tailTrimmed.toString("utf8");
        return {
            text: `${headText}\n\n... [omitted ${omitted} bytes in middle of ${st.size}-byte bash log] ...\n\n${tailText}`,
            capHit: true,
        };
    } finally {
        await handle.close();
    }
}

function sanitizeTruncationMeta(trunc: any): Record<string, unknown> | undefined {
    if (!trunc || typeof trunc !== "object") return undefined;
    const { content: _dropped, ...rest } = trunc;
    return rest;
}

async function readFileSliceForArchive(
    absolutePath: string,
    maxBytes: number,
    offset?: number,
    limit?: number,
): Promise<{ text: string; capHit: boolean }> {
    const handle = await fsOpen(absolutePath, "r");
    try {
        const st = await handle.stat();
        const readLen = Math.min(st.size, maxBytes);
        const buf = Buffer.allocUnsafe(readLen);
        let filled = 0;
        while (filled < readLen) {
            const { bytesRead } = await handle.read(buf, filled, readLen - filled, filled);
            if (bytesRead <= 0) break;
            filled += bytesRead;
        }
        const capHit = st.size > maxBytes;
        const sliceBuf = capHit ? trimTrailingIncompleteUtf8(buf.subarray(0, filled)) : buf.subarray(0, filled);
        let text = sliceBuf.toString("utf8");
        if (offset !== undefined || limit !== undefined) {
            const lines = text.split("\n");
            const start = offset ? Math.max(0, Math.floor(offset) - 1) : 0;
            const end = limit !== undefined ? Math.min(lines.length, start + Math.max(0, Math.floor(limit))) : lines.length;
            text = lines.slice(start, end).join("\n");
        }
        return { text, capHit };
    } finally {
        await handle.close();
    }
}

const SENSITIVE_DIR_SEGMENTS = new Set([
    "secrets",
    ".secrets",
    "credentials",
    ".credentials",
    ".ssh",
    ".aws",
    ".gnupg",
]);

const CONTEXT_SECRET_LINE_RE =
    /(?:\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_\-]{20,}\b|\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b|\bAKIA[0-9A-Z]{16}\b|\bAIza[0-9A-Za-z_\-]{30,}\b|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|\bBearer\s+[A-Za-z0-9._\-+/=]{16,}|(?:api[_-]?key|access[_-]?token|secret[_-]?key|auth[_-]?token|client[_-]?secret|password)\s*[:=]\s*["']?[A-Za-z0-9._\-+/=]{12,})/i;

function isSensitivePath(filePath: string): boolean {
    const normalized = filePath.replace(/\\/g, "/").toLowerCase();
    for (const seg of normalized.split("/")) {
        if (SENSITIVE_DIR_SEGMENTS.has(seg)) {
            return true;
        }
    }
    const fileName = path.posix.basename(normalized);
    if (
        fileName === ".env" ||
        fileName.startsWith(".env.") ||
        fileName.endsWith(".pem") ||
        fileName.endsWith(".key") ||
        fileName.endsWith(".p12") ||
        fileName.endsWith(".pfx") ||
        fileName === "id_rsa" ||
        fileName === "id_ed25519" ||
        fileName === "auth.json" ||
        fileName === "credentials.json"
    ) {
        return true;
    }
    return fileName.includes("secret") || fileName.includes("credential");
}

function matchPreviewGrepLine(
    raw: string,
    validMatchKeys: Set<string>,
): { file: string; lineNo: number } | null {
    // Scan every `:<digits>: ` candidate so filenames containing colons still resolve cleanly.
    const re = /:(\d+): /g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(raw)) !== null) {
        const file = raw.slice(0, m.index);
        const lineStr = m[1];
        if (file && validMatchKeys.has(`${file}:${lineStr}`)) {
            return { file, lineNo: Number.parseInt(lineStr, 10) };
        }
    }
    return null;
}

const ENCLOSING_SYMBOL_DEF_RE =
    /^\s*(?:(?:async\s+)?def\s+[A-Za-z_]\w*\s*\(|(?:export\s+(?:default\s+)?)?class\s+[A-Za-z_]\w*|(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+[A-Za-z_]\w*|(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait)\s+[A-Za-z_]\w*|impl(?:<[^>]*>)?\s+\S+|func\s+(?:\([^)]*\)\s*)?[A-Za-z_]\w*\s*\(|(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+[A-Za-z_]\w*\s*\(|(?:export\s+)?interface\s+[A-Za-z_]\w*)/;

function leadingIndentCols(line: string): number {
    let cols = 0;
    for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if (ch === " ") cols += 1;
        else if (ch === "\t") cols += 4;
        else break;
    }
    return cols;
}

/**
 * Best-effort ±3 line auto-context + up to 2 enclosing `class`/`def` headers around the top 3
 * matched lines on `grep` match-count overflow when the caller left `context=0` and no line
 * exceeded 500 chars.
 * Security & performance invariants:
 * - Unconditionally skips sensitive `searchPath` (including directories like `secrets/`),
 *   sensitive file paths, and symlinks resolving outside `searchPath` or into sensitive paths.
 * - Defense-in-depth: skips any neighbor/header line matching high-confidence secret patterns.
 * - Preserves line order across adjacent/nearby same-file matches (never prints `L+2` before `L+1`)
 *   and tracks both flat (`file:line: `) and file-grouped (`# file` + `  line: `) keys.
 * - Bounds disk I/O (early exit when `<48 B` remain, max 6 unique files / 6 match attempts).
 * - Strictly enforces `Buffer.byteLength(out, "utf8") <= maxBytes`.
 */
async function enrichGrepOverflowWithContext(
    previewText: string,
    matches: GrepMatchPayload[],
    searchPath: string,
    isDirectory: boolean,
    maxBytes: number,
    maxTargets: number = 3,
    contextRadius: number = 3,
): Promise<string> {
    if (isSensitivePath(searchPath)) {
        return previewText;
    }
    let realSearchPath: string;
    try {
        realSearchPath = await fs.promises.realpath(searchPath);
    } catch {
        return previewText;
    }
    if (isSensitivePath(realSearchPath)) {
        return previewText;
    }

    const currentByteLen = Buffer.byteLength(previewText, "utf8");
    if (maxBytes - currentByteLen < 48) {
        return previewText;
    }

    const markers = ["\n\n[Files matched", "\n\n[Showing ", "\n\n[Archived "];
    let splitIdx = -1;
    for (const mk of markers) {
        const idx = previewText.lastIndexOf(mk);
        if (idx !== -1 && (splitIdx === -1 || idx < splitIdx)) {
            splitIdx = idx;
        }
    }
    if (splitIdx === -1) return previewText;

    const bodyPart = previewText.slice(0, splitIdx);
    const footerPart = previewText.slice(splitIdx);
    const bodyLines = bodyPart.split("\n");
    const validMatchKeys = new Set<string>();
    for (const m of matches) {
        if (m.is_match) {
            validMatchKeys.add(`${m.file}:${m.line_number}`);
        }
    }

    // Track all (file, lineNo) already shown in the preview (flat OR `# <file>` grouped) to
    // prevent duplicate lines or order inversion.
    const existingKeys = new Set<string>();
    const validFiles = new Set<string>(matches.map((m) => m.file));
    const parsedLines: Array<{ raw: string; file?: string; lineNo?: number; isMatch?: boolean }> = [];
    let currentGroupFile: string | undefined;
    for (const raw of bodyLines) {
        if (raw.startsWith("# ")) {
            const gf = raw.slice(2);
            if (validFiles.has(gf)) {
                currentGroupFile = gf;
                parsedLines.push({ raw });
                continue;
            }
        }
        const hit = matchPreviewGrepLine(raw, validMatchKeys);
        if (hit) {
            currentGroupFile = undefined;
            existingKeys.add(`${hit.file}:${hit.lineNo}`);
            parsedLines.push({ raw, file: hit.file, lineNo: hit.lineNo, isMatch: true });
        } else if (currentGroupFile) {
            const gm = /^  (\d+): /.exec(raw);
            if (gm && validMatchKeys.has(`${currentGroupFile}:${gm[1]}`)) {
                existingKeys.add(`${currentGroupFile}:${gm[1]}`);
            }
            parsedLines.push({ raw });
        } else {
            parsedLines.push({ raw });
        }
    }

    const fileCache = new Map<string, string[] | null>();
    let filesReadFromDisk = 0;
    const maxFilesToRead = 6;
    const loadFileLines = async (relFile: string): Promise<string[] | null> => {
        if (fileCache.has(relFile)) return fileCache.get(relFile) ?? null;
        if (filesReadFromDisk >= maxFilesToRead || isSensitivePath(relFile)) {
            fileCache.set(relFile, null);
            return null;
        }
        const absFile = isDirectory ? path.resolve(searchPath, relFile) : searchPath;
        if (isSensitivePath(absFile)) {
            fileCache.set(relFile, null);
            return null;
        }
        try {
            const realFile = await fs.promises.realpath(absFile);
            if (isSensitivePath(realFile)) {
                fileCache.set(relFile, null);
                return null;
            }
            if (isDirectory) {
                const rel = path.relative(realSearchPath, realFile);
                if (rel.startsWith("..") || path.isAbsolute(rel)) {
                    fileCache.set(relFile, null);
                    return null;
                }
            } else if (realFile !== realSearchPath) {
                fileCache.set(relFile, null);
                return null;
            }
            const st = await fsStat(realFile);
            if (!st.isFile() || st.size > 2 * 1024 * 1024) {
                fileCache.set(relFile, null);
                return null;
            }
            filesReadFromDisk++;
            const raw = await fs.promises.readFile(realFile, "utf8");
            const lines = raw.split(/\r?\n/);
            if (lines.length > 1 && lines[lines.length - 1] === "") {
                lines.pop();
            }
            fileCache.set(relFile, lines);
            return lines;
        } catch {
            fileCache.set(relFile, null);
            return null;
        }
    };

    let usedBytes = currentByteLen;
    const outLines: string[] = [];
    let enrichedTargets = 0;
    let attempts = 0;
    const maxAttempts = maxTargets * 2;

    for (const entry of parsedLines) {
        if (
            enrichedTargets >= maxTargets ||
            attempts >= maxAttempts ||
            maxBytes - usedBytes < 48 ||
            !entry.isMatch ||
            !entry.file ||
            !entry.lineNo
        ) {
            outLines.push(entry.raw);
            continue;
        }
        attempts++;
        const fileLines = await loadFileLines(entry.file);
        if (!fileLines || entry.lineNo < 1 || entry.lineNo > fileLines.length) {
            outLines.push(entry.raw);
            continue;
        }
        const before: string[] = [];
        const after: string[] = [];
        const newKeys: string[] = [];

        // Walk outward from `entry.lineNo` and STOP immediately upon encountering any line
        // already in `existingKeys` so adjacent/nearby same-file matches NEVER invert order.
        const minLn = Math.max(1, entry.lineNo - contextRadius);
        let earliestIncludedLn = entry.lineNo;
        let hitExistingBefore = false;
        for (let ln = entry.lineNo - 1; ln >= minLn; ln--) {
            const key = `${entry.file}:${ln}`;
            if (existingKeys.has(key)) {
                hitExistingBefore = true;
                break;
            }
            const text = fileLines[ln - 1];
            if (text.length > 300 || CONTEXT_SECRET_LINE_RE.test(text)) continue;
            before.unshift(`${entry.file}-${ln}- ${text}`);
            newKeys.push(key);
            earliestIncludedLn = ln;
        }
        // Attach up to 2 nested enclosing `class`/`def` headers (within 80 lines above `earliestIncludedLn`)
        // when not already shown in `before` or `existingKeys`, so top hits are self-verifying on Turn 1.
        if (!hitExistingBefore && earliestIncludedLn > 1) {
            const enclosing: string[] = [];
            let minIndent = leadingIndentCols(fileLines[entry.lineNo - 1]);
            const isNonScopeNoise = (t: string): boolean =>
                !t ||
                t.startsWith("#") ||
                t.startsWith("//") ||
                t.startsWith("/*") ||
                t.startsWith("*") ||
                t.startsWith("@") ||
                t.startsWith(")") ||
                t.startsWith("]") ||
                t.startsWith(",") ||
                t.startsWith('"""') ||
                t.startsWith("'''");
            // Track smallest code indentation already seen inside `before` so we only emit strictly enclosing scopes.
            for (let ln = entry.lineNo - 1; ln >= earliestIncludedLn; ln--) {
                const t = fileLines[ln - 1].trim();
                if (isNonScopeNoise(t)) continue;
                const ind = leadingIndentCols(fileLines[ln - 1]);
                if (ind < minIndent) minIndent = ind;
            }
            const scanMin = Math.max(1, entry.lineNo - 80);
            for (let ln = earliestIncludedLn - 1; ln >= scanMin && enclosing.length < 2; ln--) {
                const key = `${entry.file}:${ln}`;
                if (existingKeys.has(key)) break;
                const lineText = fileLines[ln - 1];
                const trimmed = lineText.trim();
                if (isNonScopeNoise(trimmed)) continue;
                const ind = leadingIndentCols(lineText);
                if (ind < minIndent) {
                    minIndent = ind;
                    if (
                        lineText.length <= 200 &&
                        ENCLOSING_SYMBOL_DEF_RE.test(lineText) &&
                        !CONTEXT_SECRET_LINE_RE.test(lineText)
                    ) {
                        enclosing.unshift(`${entry.file}-${ln}- ${lineText}`);
                        newKeys.push(key);
                    }
                    if (minIndent === 0) break;
                }
            }
            if (enclosing.length > 0) {
                before.unshift(...enclosing);
            }
        }
        const maxLn = Math.min(fileLines.length, entry.lineNo + contextRadius);
        for (let ln = entry.lineNo + 1; ln <= maxLn; ln++) {
            const key = `${entry.file}:${ln}`;
            if (existingKeys.has(key)) break;
            const text = fileLines[ln - 1];
            if (text.length > 300 || CONTEXT_SECRET_LINE_RE.test(text)) continue;
            after.push(`${entry.file}-${ln}- ${text}`);
            newKeys.push(key);
        }

        const addedCount = before.length + after.length;
        if (addedCount === 0) {
            outLines.push(entry.raw);
            continue;
        }
        let addedBytes = 0;
        for (const l of before) addedBytes += Buffer.byteLength(l, "utf8") + 1;
        for (const l of after) addedBytes += Buffer.byteLength(l, "utf8") + 1;
        if (usedBytes + addedBytes <= maxBytes) {
            for (const l of before) outLines.push(l);
            outLines.push(entry.raw);
            for (const l of after) outLines.push(l);
            for (const k of newKeys) existingKeys.add(k);
            usedBytes += addedBytes;
            enrichedTargets++;
        } else {
            outLines.push(entry.raw);
        }
    }

    const candidate = `${outLines.join("\n")}${footerPart}`;
    return Buffer.byteLength(candidate, "utf8") <= maxBytes ? candidate : previewText;
}

const grepParamsSchemaBase = Type.Object({
    pattern: Type.String({ description: "Search pattern (regex or literal string)" }),
    path: Type.Optional(Type.String({ description: "Directory or file to search (default: current directory)" })),
    glob: Type.Optional(
        Type.String({
            description:
                "Filter files by glob pattern, relative to path, e.g. '*.ts', 'src/**/*.ts' or '**/*.spec.ts'. A pattern without '/' matches file names at any depth",
        }),
    ),
    ignoreCase: Type.Optional(Type.Boolean({ description: "Case-insensitive search (default: false)" })),
    literal: Type.Optional(Type.Boolean({ description: "Treat pattern as literal string instead of regex (default: false)" })),
    context: Type.Optional(Type.Number({ description: "Number of lines to show before and after each match (default: 0)" })),
    limit: Type.Optional(Type.Number({ description: "Maximum number of matches to return (default: 100)" })),
});

const readParamsSchemaBase = Type.Object({
    path: Type.String({ description: "Path to the file to read (relative or absolute)" }),
    offset: Type.Optional(Type.Number({ description: "Line number to start reading from (1-indexed)" })),
    limit: Type.Optional(Type.Number({ description: "Maximum number of lines to read" })),
});

const bashParamsSchemaBase = Type.Object({
    command: Type.String({ description: "Shell command to execute" }),
    timeout: Type.Optional(Type.Number({ description: "Timeout in seconds (optional, no default timeout)" })),
});

const baseModes = [Type.Literal("literal"), Type.Literal("regex"), Type.Literal("bm25"), Type.Literal("slice")] as const;
const archiveQuerySchema = (tests: boolean) => Type.Object({
    mode: tests
        ? Type.Union([...baseModes, Type.Literal("test")], {
            description: "test for one exact test name with artifact_id | literal | regex | bm25 | slice",
        })
        : Type.Union([...baseModes], { description: "literal | regex | bm25 | slice" }),
    query: Type.Optional(Type.String({ description: tests ? "Exact test name or search pattern" : "Pattern for literal/regex/bm25" })),
    artifact_id: Type.Optional(Type.Number({ description: "Archived artifact_id" })),
    byte_start: Type.Optional(Type.Number({ description: "0-indexed start byte (slice)" })),
    byte_end: Type.Optional(Type.Number({ description: "0-indexed end byte (slice)" })),
    line_start: Type.Optional(Type.Number({ description: "1-indexed start line (slice)" })),
    line_end: Type.Optional(Type.Number({ description: "1-indexed end line (slice)" })),
    window_bytes: Type.Optional(Type.Number({ description: "Window bytes per match (default 500)" })),
    budget_bytes: Type.Optional(Type.Number({ description: "Max UTF-8 bytes (default 8192, max 16384)" })),
    ignore_case: Type.Optional(Type.Boolean({ description: "Case-insensitive search" })),
});

export function createAgentZipTruncationExtension(
    customClient?: AgentZipDaemonClient,
    customConfig?: ExtensionConfig,
    verifier?: RepairVerifier,
) {
    return function agentZipTruncationExtension(pi: ExtensionAPI) {
        const cfg = customConfig ?? loadConfig();
        const bashBudget = cfg.bashPreviewBytes ?? cfg.previewBytes;
        const focus = cfg.arm === "az_linked" && cfg.repairFocus
            ? new RepairFocus(bashBudget, verifier, {
                testTitles: cfg.testTitles,
                literalGuidance: cfg.literalGuidance,
            })
            : undefined;
        focus?.install(pi);
        const groups = cfg.arm === "az_linked" && cfg.failureGroups ? new FailureGroups(cfg.testTitles) : undefined;
        groups?.install(pi, cfg.countFocus ? bashBudget : 0);
        const followup = !focus && cfg.arm === "az_linked" && cfg.followupTest
            ? new FollowupView(cfg.followupHold === true) : undefined;
        followup?.install(pi);
        const unittest = cfg.arm === "az_linked" && cfg.unittestFocus ? new UnittestFocus() : undefined;
        unittest?.install(pi, bashBudget);
        let client: AgentZipDaemonClient | null = customClient ?? null;

        const getClient = (ctx?: any): AgentZipDaemonClient => {
            if (!client) {
                const sid = ctx?.sessionManager?.getSessionId?.() || undefined;
                client = new AgentZipDaemonClient({ sessionId: sid });
            }
            return client;
        };

        pi.on("session_shutdown", async () => {
            focus?.clear();
            followup?.clear();
            groups?.clear();
            if (client) {
                await client.shutdown();
                if (!customClient) {
                    client = null;
                }
            }
        });

        const baseRead = createReadToolDefinition(process.cwd());
        const baseBash = createBashToolDefinition(process.cwd());
        const baseGrep = createGrepToolDefinition(process.cwd());

        // 1. Override grep (defaultActive: false to match stock Pi tool-set parity!)
        pi.registerTool({
            name: "grep",
            label: "grep",
            defaultActive: false,
            description:
                cfg.arm === "baseline"
                    ? baseGrep.description
                    : `Search file contents with ripgrep (respects .gitignore). Prefer specific patterns (truncated at ${DEFAULT_GREP_LIMIT} matches or ${formatSize(cfg.previewBytes)}; archived on overflow).`,
            promptSnippet: "Search file contents for patterns (respects .gitignore)",
            parameters: grepParamsSchemaBase,
            async execute(toolCallId, params: any, signal, onUpdate, ctx) {
                if (cfg.arm === "baseline") {
                    return baseGrep.execute(toolCallId, params, signal, onUpdate, ctx);
                }

                const t0 = performance.now();
                const cwd = ctx?.cwd || process.cwd();
                const searchPath = resolvePathAgainstCwd(params.path || ".", cwd);
                let isDirectory = false;
                try {
                    isDirectory = (await fsStat(searchPath)).isDirectory();
                } catch {
                    throw new Error(`Path not found: ${searchPath}`);
                }

                const contextValue =
                    params.context && params.context > 0
                        ? Math.min(Math.floor(params.context), Number.MAX_SAFE_INTEGER)
                        : 0;
                const effectiveLimit = Math.max(1, Math.floor(params.limit ?? DEFAULT_GREP_LIMIT));
                const formatPath = (filePath: string) => {
                    if (isDirectory) {
                        const rel = path.relative(searchPath, path.resolve(searchPath, filePath));
                        if (rel && !rel.startsWith("..")) {
                            return rel.replace(/\\/g, "/");
                        }
                    }
                    return path.basename(filePath);
                };

                const args = ["--no-config", "--json", "--line-number", "--color=never", "--hidden"];
                if (params.ignoreCase) args.push("--ignore-case");
                if (params.literal) args.push("--fixed-strings");
                if (params.glob) args.push("--glob", params.glob.replace(/^(!?)(?:\.\/)+/, "$1"));
                if (contextValue > 0) args.push("--context", String(contextValue));
                args.push("--", params.pattern, isDirectory ? "." : searchPath);

                const rgBin = resolveRgBinary();
                const rgOutcome = await new Promise<{
                    matches: GrepMatchPayload[];
                    matchCount: number;
                    anyLineOver500: boolean;
                    stockBytes: number;
                    rawBytes: number;
                    capHit: boolean;
                    stderr: string;
                    code: number | null;
                    killedForCap: boolean;
                }>((resolve, reject) => {
                    if (signal?.aborted) {
                        reject(new Error("Operation aborted"));
                        return;
                    }
                    const child = spawn(rgBin, args, {
                        cwd: isDirectory ? searchPath : undefined,
                        stdio: ["ignore", "pipe", "pipe"],
                        windowsHide: true,
                    });
                    const decoder = new StringDecoder("utf8");
                    let buf = "";
                    let stderr = "";
                    let matchCount = 0;
                    let anyLineOver500 = false;
                    let stockBytes = 0;
                    let rawBytes = 0;
                    let capHit = false;
                    let killedForCap = false;
                    let aborted = false;
                    const matches: GrepMatchPayload[] = [];

                    const onAbort = () => {
                        aborted = true;
                        if (!child.killed) child.kill();
                    };
                    signal?.addEventListener("abort", onAbort, { once: true });
                    child.stderr.on("data", (chunk: Buffer) => {
                        stderr += chunk.toString("utf8");
                    });

                    const processJsonLine = (rawLine: string) => {
                        if (capHit || !rawLine.trim()) return;
                        let ev: any;
                        try {
                            ev = JSON.parse(rawLine);
                        } catch {
                            return;
                        }
                        const isMatch = ev.type === "match";
                        if (!isMatch && ev.type !== "context") return;
                        const filePath = decodeRgText(ev.data?.path);
                        const lineNumber = ev.data?.line_number;
                        if (!filePath || typeof lineNumber !== "number") return;
                        const lineText = decodeRgText(ev.data?.lines).replace(/\r?\n?$/, "");
                        const relPath = formatPath(filePath);
                        const subs: [number, number][] = Array.isArray(ev.data?.submatches)
                            ? ev.data.submatches
                                  .filter((s: any) => typeof s?.start === "number" && typeof s?.end === "number")
                                  .map((s: any) => [s.start as number, s.end as number])
                            : [];
                        if (lineText.length > GREP_MAX_LINE_LENGTH) {
                            anyLineOver500 = true;
                        }
                        if (isMatch) matchCount++;

                        const lineByteLen = Buffer.byteLength(relPath, "utf8") + 12 + Buffer.byteLength(lineText, "utf8");
                        if (rawBytes + lineByteLen > cfg.grepArchiveCapBytes && matches.length > 0) {
                            capHit = true;
                            killedForCap = true;
                            if (!child.killed) child.kill();
                            return;
                        }
                        rawBytes += lineByteLen;
                        const stockLine = truncateLine(lineText, GREP_MAX_LINE_LENGTH).text;
                        stockBytes += Buffer.byteLength(`${relPath}:${lineNumber}: ${stockLine}\n`, "utf8");

                        matches.push({
                            file: relPath,
                            line_number: lineNumber,
                            text: lineText,
                            is_match: isMatch,
                            submatches: subs,
                        });
                    };

                    child.stdout.on("data", (chunk: Buffer) => {
                        buf += decoder.write(chunk);
                        let nl = buf.indexOf("\n");
                        while (nl !== -1) {
                            let line = buf.slice(0, nl);
                            buf = buf.slice(nl + 1);
                            if (line.endsWith("\r")) line = line.slice(0, -1);
                            processJsonLine(line);
                            nl = buf.indexOf("\n");
                        }
                    });

                    child.on("error", (err) => {
                        signal?.removeEventListener("abort", onAbort);
                        reject(new Error(`Failed to run ripgrep: ${err.message}`));
                    });

                    child.on("close", (code) => {
                        signal?.removeEventListener("abort", onAbort);
                        if (aborted) {
                            reject(new Error("Operation aborted"));
                            return;
                        }
                        if (buf.trim().length > 0) {
                            processJsonLine(buf.replace(/\r$/, ""));
                        }
                        resolve({
                            matches,
                            matchCount,
                            anyLineOver500,
                            stockBytes,
                            rawBytes,
                            capHit,
                            stderr,
                            code,
                            killedForCap,
                        });
                    });
                });

                const rgMs = performance.now() - t0;
                if (!rgOutcome.killedForCap && rgOutcome.code !== 0 && rgOutcome.code !== 1) {
                    throw new Error(rgOutcome.stderr.trim() || `ripgrep exited with code ${rgOutcome.code}`);
                }
                if (rgOutcome.matchCount === 0) {
                    return { content: [{ type: "text", text: "No matches found" }], details: undefined };
                }

                const triggered =
                    rgOutcome.anyLineOver500 ||
                    rgOutcome.matchCount > effectiveLimit ||
                    rgOutcome.stockBytes > DEFAULT_MAX_BYTES;

                // Fast path: non-truncated grep returns verbatim stock output without spawning daemon!
                if (!triggered) {
                    const out = rgOutcome.matches
                        .map((m) =>
                            m.is_match
                                ? `${m.file}:${m.line_number}: ${m.text}`
                                : `${m.file}-${m.line_number}- ${m.text}`,
                        )
                        .join("\n");
                    return { content: [{ type: "text", text: out }], details: undefined };
                }

                const rawLines = rgOutcome.matches
                    .map((m) =>
                        m.is_match
                            ? `${m.file}:${m.line_number}: ${m.text}`
                            : `${m.file}-${m.line_number}- ${m.text}`,
                    )
                    .join("\n");

                const pathHint = params.path && params.path !== "." ? params.path : undefined;
                const query = extractActiveQuery(ctx, undefined, pathHint);
                const daemon = getClient(ctx);
                const ingest = await daemon.ingestAndSelect({
                    tool: "grep",
                    source: params.path || ".",
                    raw_text: rawLines,
                    query,
                    mode: cfg.arm === "az_naive" ? "naive" : "bm25",
                    budget_bytes: cfg.previewBytes,
                    grep_window_bytes: cfg.grepWindowBytes,
                    grep_matches: rgOutcome.matches,
                });

                let finalPreview = ingest.preview_text;
                if (cfg.arm !== "az_naive" && !rgOutcome.anyLineOver500 && contextValue === 0) {
                    finalPreview = await enrichGrepOverflowWithContext(
                        finalPreview,
                        rgOutcome.matches,
                        searchPath,
                        isDirectory,
                        cfg.previewBytes,
                    );
                }
                const finalPreviewBytes = Buffer.byteLength(finalPreview, "utf8");

                daemon.logTelemetry({
                    event: "tool_truncated",
                    arm: cfg.arm,
                    tool: "grep",
                    target: params.path || ".",
                    pattern: params.pattern,
                    artifact_id: ingest.artifact_id,
                    raw_bytes: ingest.raw_bytes,
                    compressed_bytes: ingest.compressed_bytes,
                    preview_bytes: finalPreviewBytes,
                    budget_bytes: cfg.previewBytes,
                    rg_ms: Math.round(rgMs * 100) / 100,
                    daemon_ms: Math.round(ingest.elapsed_ms * 100) / 100,
                    match_count: rgOutcome.matchCount,
                    any_line_over_500: rgOutcome.anyLineOver500,
                    cap_hit: rgOutcome.capHit,
                });

                return {
                    content: [{ type: "text", text: finalPreview }],
                    details: {
                        linesTruncated: rgOutcome.anyLineOver500 || undefined,
                        matchLimitReached: rgOutcome.matchCount > effectiveLimit ? effectiveLimit : undefined,
                        truncation: {
                            truncated: true,
                            truncatedBy: rgOutcome.anyLineOver500 ? "line_length" : "bytes",
                            totalBytes: ingest.raw_bytes,
                            outputBytes: finalPreviewBytes,
                            totalLines: rgOutcome.matches.length,
                        },
                        agentzip: {
                            artifact_id: ingest.artifact_id,
                            raw_bytes: ingest.raw_bytes,
                            compressed_bytes: ingest.compressed_bytes,
                            redactions: ingest.redactions,
                            arm: cfg.arm,
                        },
                    } as any,
                };
            },
        });

        // 2. Override read (inherits built-in renderer)
        pi.registerTool({
            name: "read",
            label: "read",
            description:
                cfg.arm === "baseline"
                    ? baseRead.description
                    : `Read file contents. Oversized text files (>${DEFAULT_MAX_LINES} lines or >${DEFAULT_MAX_BYTES / 1024}KB) are archived and previewed within ${formatSize(cfg.previewBytes)} (use archive_query).`,
            promptSnippet: "Read file contents",
            promptGuidelines: ["Use read to examine files instead of cat or sed."],
            parameters: readParamsSchemaBase,
            async execute(toolCallId, params: any, signal, onUpdate, ctx) {
                const stockRes = await baseRead.execute(
                    toolCallId,
                    { path: params.path, offset: params.offset, limit: params.limit },
                    signal,
                    onUpdate,
                    ctx,
                );
                if (cfg.arm === "baseline") {
                    return stockRes;
                }
                const trunc = (stockRes.details as any)?.truncation;
                if (!trunc?.truncated) {
                    return stockRes;
                }

                const cwd = ctx?.cwd || process.cwd();
                const absPath = resolvePathAgainstCwd(params.path, cwd);
                const { text: rawText, capHit } = await readFileSliceForArchive(
                    absPath,
                    cfg.readArchiveCapBytes,
                    params.offset,
                    params.limit,
                );
                const query = extractActiveQuery(ctx, undefined, params.path);
                const daemon = getClient(ctx);
                const ingest = await daemon.ingestAndSelect({
                    tool: "read",
                    source: params.path,
                    raw_text: rawText,
                    query,
                    mode: cfg.arm === "az_naive" ? "naive" : "bm25",
                    budget_bytes: cfg.previewBytes,
                    has_explicit_focus: false,
                    outline_bytes: cfg.arm !== "az_naive" ? (cfg.readOutlineBytes ?? 0) : 0,
                });

                daemon.logTelemetry({
                    event: "tool_truncated",
                    arm: cfg.arm,
                    tool: "read",
                    target: params.path,
                    artifact_id: ingest.artifact_id,
                    raw_bytes: ingest.raw_bytes,
                    compressed_bytes: ingest.compressed_bytes,
                    preview_bytes: ingest.preview_bytes,
                    budget_bytes: cfg.previewBytes,
                    daemon_ms: Math.round(ingest.elapsed_ms * 100) / 100,
                    first_line_exceeds_limit: Boolean(trunc.firstLineExceedsLimit),
                    cap_hit: capHit,
                });

                return {
                    content: [{ type: "text", text: ingest.preview_text }],
                    details: {
                        truncation: sanitizeTruncationMeta(trunc),
                        agentzip: {
                            artifact_id: ingest.artifact_id,
                            raw_bytes: ingest.raw_bytes,
                            compressed_bytes: ingest.compressed_bytes,
                            redactions: ingest.redactions,
                            arm: cfg.arm,
                        },
                    } as any,
                    structuredContent: ingest.preview_text,
                };
            },
        });

        // 3. Override bash (inherits built-in renderer)
        pi.registerTool({
            name: "bash",
            label: "bash",
            description:
                cfg.arm === "baseline"
                    ? baseBash.description
                    : `Execute a bash command in cwd. Oversized outputs (>${DEFAULT_MAX_LINES} lines or >${DEFAULT_MAX_BYTES / 1024}KB) are sanitized, archived, and previewed within ${formatSize(bashBudget)} (use archive_query).`,
            promptSnippet: "Execute bash commands (ls, grep, find, etc.)",
            promptGuidelines: [
                "You can inspect PI_* environment variables for current model and session details.",
            ],
            parameters: bashParamsSchemaBase,
            async execute(toolCallId, params: any, signal, onUpdate, ctx) {
                followup?.clear();
                focus?.clear();
                unittest?.clear();
                // Do not pass raw `onUpdate` to `baseBash` on non-baseline arms: `baseBash`
                // streams raw unsanitized 50KB stdout and raw OS temp paths (`fullOutputPath`)
                // before daemon redaction/archiving executes.
                const stockRes = await baseBash.execute(
                    toolCallId,
                    { command: params.command, timeout: params.timeout },
                    signal,
                    cfg.arm === "baseline" ? onUpdate : undefined,
                    ctx,
                );
                if (cfg.arm === "baseline") {
                    return stockRes;
                }
                const details = stockRes.details as any;
                if (!details?.truncation?.truncated) {
                    return stockRes;
                }

                const fullPath: string | undefined = details.fullOutputPath;
                let rawText = "";
                let capHit = false;
                let unlinkAfterIngest = false;
                if (fullPath && fs.existsSync(fullPath)) {
                    const res = await readBashLogHeadTailForArchive(fullPath, cfg.bashArchiveCapBytes);
                    rawText = res.text;
                    capHit = res.capHit;
                    unlinkAfterIngest = true;
                } else {
                    rawText = stockRes.content.find((b) => b.type === "text")?.text ?? "";
                }

                const structured = stockRes.structuredContent;
                const exitCode = structured && typeof structured === "object" && "exit_code" in structured &&
                    typeof structured.exit_code === "number" ? structured.exit_code : undefined;
                const statusSuffix =
                    stockRes.isError && typeof exitCode === "number"
                        ? `\n\nCommand exited with code ${exitCode}`
                        : "";
                const ingestBudget = Math.max(256, bashBudget - Buffer.byteLength(statusSuffix, "utf8"));
                // Keep prompt and explicit runner hints identical across the two research arms.
                const mode = cfg.arm === "az_naive" ? "naive" :
                    cfg.arm === "az_linked" ? "evidence_linked" :
                    cfg.arm === "az_evidence" ? "evidence_guarded" : "bm25";
                const experimental = mode === "evidence_guarded" || mode === "evidence_linked";
                const bashHint = experimental ? extractBashCommandTargets(params.command) : "";
                const query = extractActiveQuery(ctx, undefined, bashHint || undefined);
                const daemon = getClient(ctx);
                const ingest = await daemon.ingestAndSelect({
                    tool: "bash",
                    source: params.command,
                    raw_text: rawText,
                    query,
                    mode,
                    budget_bytes: ingestBudget,
                    has_explicit_focus: false,
                });
                if (experimental && ingest.selector !== mode) {
                    throw new Error(cfg.arm + " requires the updated AgentZip daemon. Rebuild before running this arm.");
                }

                // Only remove uncompressed /tmp/pi-bash-*.log AFTER archive ingest succeeds!
                if (unlinkAfterIngest && fullPath) {
                    try {
                        await fsUnlink(fullPath);
                    } catch {
                        // Best effort
                    }
                }

                const finalText = clipUtf8ToBytes(`${ingest.preview_text}${statusSuffix}`, bashBudget);
                followup?.remember(ctx.sessionManager.getSessionId(), toolCallId, ingest.artifact_id, daemon);
                if (focus && !capHit) {
                    focus.remember(ctx.sessionManager.getSessionId(), toolCallId, ingest.artifact_id, daemon, exitCode);
                }
                if (groups && !capHit) {
                    groups.remember(ctx.sessionManager.getSessionId(), toolCallId, ingest.artifact_id, daemon);
                }
                if (unittest && unlinkAfterIngest && !capHit) {
                    unittest.remember(ctx.sessionManager.getSessionId(), toolCallId, ingest.artifact_id, rawText, daemon, exitCode);
                }

                daemon.logTelemetry({
                    event: "tool_truncated",
                    arm: cfg.arm,
                    tool: "bash",
                    target: params.command.slice(0, 120),
                    artifact_id: ingest.artifact_id,
                    raw_bytes: ingest.raw_bytes,
                    compressed_bytes: ingest.compressed_bytes,
                    preview_bytes: Buffer.byteLength(finalText, "utf8"),
                    budget_bytes: bashBudget,
                    redactions: ingest.redactions,
                    daemon_ms: Math.round(ingest.elapsed_ms * 100) / 100,
                    exit_code: exitCode ?? 0,
                    cap_hit: capHit,
                });

                // Programmatic consumers get exactly the same evidence as the
                // model. Never copy full_output_path or a second raw output.
                const sanitizedStructured = {
                    output: finalText,
                    exit_code: exitCode ?? 0,
                    truncated: true,
                    ...(structured && typeof structured === "object" && "wall_time_seconds" in structured &&
                        typeof structured.wall_time_seconds === "number"
                        ? { wall_time_seconds: structured.wall_time_seconds } : {}),
                };

                return {
                    content: [{ type: "text", text: finalText }],
                    details: {
                        truncation: sanitizeTruncationMeta(details.truncation),
                        agentzip: {
                            artifact_id: ingest.artifact_id,
                            raw_bytes: ingest.raw_bytes,
                            compressed_bytes: ingest.compressed_bytes,
                            redactions: ingest.redactions,
                            arm: cfg.arm,
                        },
                    } as any,
                    structuredContent: sanitizedStructured,
                    isError: stockRes.isError,
                };
            },
        });

        // 4. Register unified archive_query tool
        pi.registerTool({
            name: "archive_query",
            label: "archive_query",
            defaultActive: cfg.arm !== "baseline",
            description: "Search or slice archived tool outputs ([Archived ... artifact_id=N]).",
            promptSnippet: "Query or slice archived tool outputs",
            promptGuidelines: [
                "Use archive_query to inspect [Archived ... artifact_id=N] handles instead of re-running commands.",
            ],
            parameters: archiveQuerySchema(!!groups),
            async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
                if (params.mode === "test") {
                    if (!groups || params.ignore_case || params.window_bytes !== undefined ||
                        params.line_start !== undefined || params.line_end !== undefined ||
                        params.byte_start !== undefined || params.byte_end !== undefined)
                        throw new Error("Test mode requires an explicit case-sensitive name and artifact_id.");
                    return groups.named(params.artifact_id ?? 0, params.query ?? "", params.budget_bytes ?? 1280, _signal, ctx);
                }
                const daemon = getClient(ctx);
                const budget = Math.min(16 * 1024, Math.max(256, Math.floor(params.budget_bytes ?? 8192)));
                const win = Math.min(4096, Math.max(64, Math.floor(params.window_bytes ?? cfg.grepWindowBytes)));
                const preferVerdict = cfg.arm === "az_linked" && cfg.linkedLookup !== false &&
                    params.mode === "literal" && params.artifact_id !== undefined &&
                    params.window_bytes === undefined && !params.ignore_case;
                const res = await daemon.query({
                    mode: preferVerdict ? "linked_literal" : params.mode,
                    query: params.query ?? "",
                    artifact_id: params.artifact_id,
                    byte_start: params.byte_start,
                    byte_end: params.byte_end,
                    line_start: params.line_start,
                    line_end: params.line_end,
                    window_bytes: win,
                    budget_bytes: budget,
                    ignore_case: Boolean(params.ignore_case),
                });

                daemon.logTelemetry({
                    event: "archive_query",
                    arm: cfg.arm,
                    mode: params.mode,
                    artifact_id: params.artifact_id ?? null,
                    output_bytes: res.output_bytes,
                    budget_bytes: budget,
                    blocks_pruned: res.blocks_pruned,
                    blocks_decoded: res.blocks_decoded,
                    daemon_ms: Math.round(res.elapsed_ms * 100) / 100,
                });

                return {
                    content: [{ type: "text", text: res.formatted_text }],
                    details: {
                        mode: params.mode,
                        artifact_id: params.artifact_id,
                        output_bytes: res.output_bytes,
                        match_count: res.matches.length,
                        blocks_pruned: res.blocks_pruned,
                        blocks_decoded: res.blocks_decoded,
                    },
                };
            },
        });
        // 5. Calibrated compaction retention budget (reversible default candidate; Track A)
        if (cfg.arm !== "baseline" && cfg.calibratedCompactionBudget !== false) {
            pi.on("session_before_compact", async (event) => {
                const res = calibrateCompactionPreparation(event.preparation, event.branchEntries, true);
                if (client) {
                    client.logTelemetry({
                        event: "compaction_budget_calibrated",
                        arm: cfg.arm,
                        reason: event.reason,
                        applied: res.applied,
                        orig_first_kept: res.origFirstKeptEntryId,
                        new_first_kept: res.newFirstKeptEntryId,
                        orig_kept_real_tok: res.origKeptRealTokens,
                        new_kept_real_tok: res.newKeptRealTokens,
                        orig_kept_big_bash: res.origKeptBigBash,
                        new_kept_big_bash: res.newKeptBigBash,
                        bash_density: res.bashDensity,
                        global_density: res.globalDensity,
                    });
                }
                return undefined;
            });
        }
    };
}

export default createAgentZipTruncationExtension();
