/**
 * Real-token compaction retention budget calibration for AgentZip Pi extension.
 *
 * Pi's built-in `findProjectedCutPoint` estimates message token sizes with `ceil(chars / 4)`
 * (`0.25 tok/char`), whereas dense CI logs and minified files commonly tokenize at `~0.45-0.60
 * tok/char` (~2x denser). When `keepRecentTokens = 8,000`, `chars/4` undercounting causes Pi
 * to retain ~15K-18K real tokens across compaction and trigger repeated saw-tooth compactions.
 *
 * This module hooks `session_before_compact` to recompute the compaction cut point using
 * actual provider `usage` (`input + cacheRead`, `output`) deltas observed in `branchEntries`,
 * falling back to online per-tool / global observed `tok/char` density for trailing unmeasured
 * tool results.
 *
 * Important calibration boundaries:
 *   - Multi-tool parallel turns allocate their single API `usage` delta proportionally by
 *     character length across sibling `toolResult`s.
 *   - Therefore `keepRecentTokens` is a calibrated real-token estimate (not exact per-message
 *     tokenizer counting and not a hard request ceiling).
 *   - Reversible via `AGENTZIP_CALIBRATED_COMPACTION=0` (or `false` / `off`).
 */
import {
    buildSessionProjection,
    estimateTokens,
    sessionEntryToContextMessages,
    type SessionEntry,
} from "@earendil-works/pi-coding-agent";

function messageChars(msg: any): number {
    if (!msg || typeof msg !== "object") return 0;
    const c = msg.content;
    if (typeof c === "string") return c.length;
    if (Array.isArray(c)) {
        let tot = 0;
        for (const blk of c) {
            if (!blk || typeof blk !== "object") continue;
            if (blk.type === "text" && typeof blk.text === "string") tot += blk.text.length;
            else if (blk.type === "thinking" && typeof blk.thinking === "string") tot += blk.thinking.length;
            else if (blk.type === "image") tot += 4800; // mirrors Pi compaction.js 1,200-token image heuristic
            else if (blk.type === "toolCall") {
                tot += String(blk.name || "").length + JSON.stringify(blk.arguments || {}).length;
            }
        }
        return tot;
    }
    if (typeof msg.summary === "string") return msg.summary.length;
    if (typeof msg.command === "string" || typeof msg.output === "string") {
        return String(msg.command || "").length + String(msg.output || "").length;
    }
    return 0;
}

function isCutPointMessage(msg: any): boolean {
    if (!msg || typeof msg !== "object") return false;
    switch (msg.role) {
        case "user":
        case "assistant":
        case "bashExecution":
        case "custom":
        case "branchSummary":
        case "compactionSummary":
            return true;
        default:
            return false;
    }
}

function isTurnStartMessage(msg: any): boolean {
    if (!msg || typeof msg !== "object") return false;
    switch (msg.role) {
        case "user":
        case "bashExecution":
        case "custom":
        case "branchSummary":
        case "compactionSummary":
            return true;
        default:
            return false;
    }
}

function getCompactionMessagesFromProjectedEntry(entry: { sourceEntry: any; messages: any[] }): any[] {
    if (entry.sourceEntry?.type === "compaction") return [];
    return entry.messages.filter((m: any) => m && m.role !== "system");
}

function addFileOpFromCall(
    toolName: string,
    args: any,
    fileOps: { read: Set<string>; written: Set<string>; edited: Set<string> },
): void {
    const p = typeof args?.path === "string" ? args.path : undefined;
    if (!p) return;
    if (toolName === "read") fileOps.read.add(p);
    else if (toolName === "write") fileOps.written.add(p);
    else if (toolName === "edit") fileOps.edited.add(p);
}

function extractFileOpsFromMsg(
    msg: any,
    fileOps: { read: Set<string>; written: Set<string>; edited: Set<string> },
): void {
    if (!msg || typeof msg !== "object") return;
    if (msg.role === "toolResult") {
        for (const call of msg.nestedCalls?.calls ?? []) {
            addFileOpFromCall(call.name, call.arguments, fileOps);
        }
        return;
    }
    if (msg.role !== "assistant" || !Array.isArray(msg.content)) return;
    for (const blk of msg.content) {
        if (blk && typeof blk === "object" && blk.type === "toolCall" && typeof blk.name === "string") {
            addFileOpFromCall(blk.name, blk.arguments, fileOps);
        }
    }
}

export interface RealTokenLedger {
    realTokByEntryId: Map<string, number>;
    rawCharsByEntryId: Map<string, number>;
    perToolObs: Map<string, { chars: number; tok: number }>;
    globalObs: { chars: number; tok: number };
}

/**
 * Derive calibrated per-entry token estimates directly from `branchEntries` assistant `usage`
 * deltas. Parallel tool results in the same turn share the measured delta proportionally by
 * character count.
 */
export function buildRealTokenLedger(branchEntries: readonly SessionEntry[]): RealTokenLedger {
    const realTokByEntryId = new Map<string, number>();
    const rawCharsByEntryId = new Map<string, number>();
    const perToolObs = new Map<string, { chars: number; tok: number }>();
    const globalObs = { chars: 0, tok: 0 };

    let prevAssistantCtx: number | null = null;
    let prevAssistantOut = 0;
    let pendingTools: Array<{ id: string; toolName: string; chars: number }> = [];

    for (const entry of branchEntries as any[]) {
        if (!entry || typeof entry !== "object") continue;
        if (entry.type === "compaction" || entry.type === "context_edit") {
            prevAssistantCtx = null;
            prevAssistantOut = 0;
            pendingTools = [];
            continue;
        }
        if (entry.type !== "message" || !entry.message) continue;
        const msg = entry.message;
        const chars = messageChars(msg);
        if (entry.id) rawCharsByEntryId.set(entry.id, chars);

        if (msg.role === "assistant") {
            if (msg.stopReason === "aborted" || msg.stopReason === "error") continue;
            const u = msg.usage || {};
            // Include cacheWrite (Anthropic prompt-cache creation tokens; 0 on Gemini) to match Pi compaction.js:66.
            const ctx = Number(u.input || 0) + Number(u.cacheRead || 0) + Number(u.cacheWrite || 0);
            const out = Number(u.output || 0);
            if (entry.id) {
                realTokByEntryId.set(entry.id, out > 0 ? out : estimateTokens(msg));
            }
            if (ctx > 0) {
                if (prevAssistantCtx !== null && pendingTools.length > 0) {
                    const toolsReal = Math.max(0, ctx - prevAssistantCtx - prevAssistantOut);
                    const totalChars = pendingTools.reduce((s, t) => s + Math.max(1, t.chars), 0);
                    let rem = toolsReal;
                    for (let i = 0; i < pendingTools.length; i++) {
                        const pt = pendingTools[i];
                        const share =
                            i === pendingTools.length - 1
                                ? Math.max(0, rem)
                                : Math.min(rem, Math.max(0, Math.round((toolsReal * Math.max(1, pt.chars)) / totalChars)));
                        rem = Math.max(0, rem - share);
                        realTokByEntryId.set(pt.id, share);
                        if (pt.chars >= 100 && share > 0) {
                            const prev = perToolObs.get(pt.toolName) || { chars: 0, tok: 0 };
                            prev.chars += pt.chars;
                            prev.tok += share;
                            perToolObs.set(pt.toolName, prev);
                            globalObs.chars += pt.chars;
                            globalObs.tok += share;
                        }
                    }
                }
                prevAssistantCtx = ctx;
                prevAssistantOut = out;
                pendingTools = [];
            }
        } else if (msg.role === "toolResult" && entry.id) {
            pendingTools.push({
                id: String(entry.id),
                toolName: String(msg.toolName || ""),
                chars,
            });
        }
    }

    return { realTokByEntryId, rawCharsByEntryId, perToolObs, globalObs };
}

function calibratedDensity(ledger: RealTokenLedger, toolName?: string): number {
    if (toolName) {
        const obs = ledger.perToolObs.get(toolName);
        if (obs && obs.chars >= 400) {
            return Math.min(0.85, Math.max(0.25, obs.tok / obs.chars));
        }
    }
    if (ledger.globalObs.chars >= 800) {
        return Math.min(0.85, Math.max(0.25, ledger.globalObs.tok / ledger.globalObs.chars));
    }
    return 0.375;
}

export function estimateEntryRealTokens(
    projectedEntry: { sourceEntry: any; messages: any[] },
    ledger: RealTokenLedger,
): number {
    const msgs = projectedEntry.messages;
    if (!msgs || msgs.length === 0) return 0;
    const src = projectedEntry.sourceEntry;
    const srcId = src?.id ? String(src.id) : "";
    const projChars = msgs.reduce((s, m) => s + messageChars(m), 0);
    const rawChars = srcId ? ledger.rawCharsByEntryId.get(srcId) : undefined;
    const wasContextEdited =
        rawChars !== undefined && Math.abs(projChars - rawChars) > Math.max(32, rawChars * 0.05);

    if (srcId && !wasContextEdited && ledger.realTokByEntryId.has(srcId)) {
        return ledger.realTokByEntryId.get(srcId)!;
    }

    let total = 0;
    for (const m of msgs) {
        const c = messageChars(m);
        if (c <= 0) continue;
        if (m.role === "toolResult") {
            const dens = calibratedDensity(ledger, String(m.toolName || ""));
            total += Math.ceil(c * dens);
        } else if (m.role === "assistant" || m.role === "user" || m.role === "compactionSummary") {
            const dens = Math.min(0.55, Math.max(0.25, calibratedDensity(ledger)));
            total += Math.ceil(c * dens);
        } else {
            total += estimateTokens(m);
        }
    }
    return total;
}

export interface CalibratedCutResult {
    applied: boolean;
    origFirstKeptEntryId: string;
    newFirstKeptEntryId: string;
    origKeptEntries: number;
    newKeptEntries: number;
    origKeptRealTokens: number;
    newKeptRealTokens: number;
    origKeptBigBash: number;
    newKeptBigBash: number;
    bashDensity: number;
    globalDensity: number;
    keepRecentBudget: number;
}

/**
 * Recompute `preparation` cut point using calibrated real-token estimates against
 * `preparation.settings.keepRecentTokens`. Mutates `preparation` in place when
 * `mutatePreparation` is true so Pi's native `_runDefaultCompaction` executes with
 * identical summarization prompt, auth, retry, and usage accounting.
 */
export function calibrateCompactionPreparation(
    preparation: any,
    branchEntries: readonly SessionEntry[],
    mutatePreparation: boolean,
): CalibratedCutResult {
    const projection = buildSessionProjection(branchEntries as SessionEntry[]);
    const projectedEntries = projection.entries as Array<{ sourceEntry: any; messages: any[] }>;
    const prevCompactionIndex = projectedEntries.findIndex(
        (e) => e.sourceEntry?.type === "compaction" && e.messages.length > 0,
    );
    const boundaryStart = prevCompactionIndex >= 0 ? prevCompactionIndex + 1 : 0;
    const boundaryEnd = projectedEntries.length;
    const keepRecentTokens = Number(preparation?.settings?.keepRecentTokens ?? 8000);
    const ledger = buildRealTokenLedger(branchEntries);

    const entryRealToks = projectedEntries.map((e) => estimateEntryRealTokens(e, ledger));
    const cutPoints: number[] = [];
    for (let i = boundaryStart; i < boundaryEnd; i++) {
        const e = projectedEntries[i];
        if (e.sourceEntry?.type !== "compaction" && e.messages.some(isCutPointMessage)) {
            cutPoints.push(i);
        }
    }

    const origId = String(preparation?.firstKeptEntryId || "");
    const origIdx = Math.max(
        boundaryStart,
        projectedEntries.findIndex((e, idx) => idx >= boundaryStart && String(e.sourceEntry?.id || "") === origId),
    );

    const countBigBash = (fromIdx: number) => {
        let n = 0;
        for (let i = fromIdx; i < boundaryEnd; i++) {
            for (const m of projectedEntries[i].messages) {
                if (m?.role === "toolResult" && m.toolName === "bash" && messageChars(m) > 4000) n++;
            }
        }
        return n;
    };
    const sumRealTok = (fromIdx: number) => {
        let s = 0;
        for (let i = fromIdx; i < boundaryEnd; i++) s += entryRealToks[i];
        return s;
    };

    const origKeptRealTokens = sumRealTok(origIdx);
    const origKeptBigBash = countBigBash(origIdx);
    const bashObs = ledger.perToolObs.get("bash");
    const bashDensity = bashObs && bashObs.chars > 0 ? Number((bashObs.tok / bashObs.chars).toFixed(4)) : 0;
    const globalDensity =
        ledger.globalObs.chars > 0 ? Number((ledger.globalObs.tok / ledger.globalObs.chars).toFixed(4)) : 0;

    if (cutPoints.length === 0) {
        return {
            applied: false,
            origFirstKeptEntryId: origId,
            newFirstKeptEntryId: origId,
            origKeptEntries: boundaryEnd - origIdx,
            newKeptEntries: boundaryEnd - origIdx,
            origKeptRealTokens,
            newKeptRealTokens: origKeptRealTokens,
            origKeptBigBash,
            newKeptBigBash: origKeptBigBash,
            bashDensity,
            globalDensity,
            keepRecentBudget: keepRecentTokens,
        };
    }

    // Mirror Pi's `findProjectedCutPoint` (`compaction.js:565-607`) using calibrated entry tokens.
    let accumulatedTokens = 0;
    let exceededBudget = false;
    let cutIndex = cutPoints[0];
    for (let i = boundaryEnd - 1; i >= boundaryStart; i--) {
        const tok = entryRealToks[i];
        if (tok === 0) continue;
        accumulatedTokens += tok;
        if (accumulatedTokens >= keepRecentTokens) {
            exceededBudget = true;
            cutIndex = cutPoints.find((candidate) => candidate >= i) ?? cutPoints[cutPoints.length - 1];
            break;
        }
    }

    const suffix = projectedEntries.slice(cutIndex + 1, boundaryEnd);
    const isIntrinsicallyVisible = (e: { sourceEntry: any; messages: any[] }) =>
        e.sourceEntry?.type !== "context_edit" && sessionEntryToContextMessages(e.sourceEntry).length > 0;
    const isOmitted = (e: { sourceEntry: any; messages: any[] }) => isIntrinsicallyVisible(e) && e.messages.length === 0;
    const omittedSuffixIds = new Set(suffix.filter(isOmitted).map((e) => e.sourceEntry?.id));
    const hasExternalReplacement = suffix.some(
        (e) =>
            e.sourceEntry?.type === "context_edit" &&
            e.sourceEntry?.replacement !== null &&
            !omittedSuffixIds.has(e.sourceEntry?.targetId),
    );
    const isRecoveryOmissionSuffix =
        exceededBudget &&
        !hasExternalReplacement &&
        suffix.some((e) => e.sourceEntry?.type === "message" && e.sourceEntry?.message?.role === "assistant" && isOmitted(e)) &&
        suffix.every((e) => e.sourceEntry?.type !== "compaction" && (!isIntrinsicallyVisible(e) || isOmitted(e)));
    if (isRecoveryOmissionSuffix && cutIndex + 1 < boundaryEnd) {
        cutIndex++;
    }

    while (cutIndex > boundaryStart) {
        const previous = projectedEntries[cutIndex - 1];
        if (previous.sourceEntry?.type === "compaction" || previous.messages.length > 0) break;
        cutIndex--;
    }

    const firstKeptEntry = projectedEntries[cutIndex]?.sourceEntry;
    const newId = String(firstKeptEntry?.id || origId);
    const startsTurn =
        projectedEntries[cutIndex]?.sourceEntry?.type !== "compaction" &&
        projectedEntries[cutIndex]?.messages.some(isTurnStartMessage);
    let turnStartIndex = -1;
    if (!startsTurn) {
        for (let i = cutIndex; i >= boundaryStart; i--) {
            if (
                projectedEntries[i]?.sourceEntry?.type !== "compaction" &&
                projectedEntries[i]?.messages.some(isTurnStartMessage)
            ) {
                turnStartIndex = i;
                break;
            }
        }
    }
    const isSplitTurn = !startsTurn && turnStartIndex !== -1;
    const historyEnd = isSplitTurn ? turnStartIndex : cutIndex;
    const messagesToSummarize = projectedEntries
        .slice(boundaryStart, historyEnd)
        .flatMap(getCompactionMessagesFromProjectedEntry);
    const turnPrefixMessages = isSplitTurn
        ? projectedEntries.slice(turnStartIndex, cutIndex).flatMap(getCompactionMessagesFromProjectedEntry)
        : [];

    let applied = false;
    if (mutatePreparation && newId && (messagesToSummarize.length > 0 || turnPrefixMessages.length > 0)) {
        const fileOps = {
            read: new Set<string>(),
            written: new Set<string>(),
            edited: new Set<string>(),
        };
        if (prevCompactionIndex >= 0) {
            const prevSrc = projectedEntries[prevCompactionIndex]?.sourceEntry;
            const prevDetails = !prevSrc?.fromHook
                ? (prevSrc?.details as { readFiles?: string[]; modifiedFiles?: string[] } | undefined)
                : undefined;
            if (Array.isArray(prevDetails?.readFiles)) {
                for (const f of prevDetails.readFiles) fileOps.read.add(f);
            }
            if (Array.isArray(prevDetails?.modifiedFiles)) {
                for (const f of prevDetails.modifiedFiles) fileOps.edited.add(f);
            }
        }
        for (const m of messagesToSummarize) extractFileOpsFromMsg(m, fileOps);
        for (const m of turnPrefixMessages) extractFileOpsFromMsg(m, fileOps);

        preparation.firstKeptEntryId = newId;
        preparation.messagesToSummarize = messagesToSummarize;
        preparation.turnPrefixMessages = turnPrefixMessages;
        preparation.isSplitTurn = isSplitTurn;
        preparation.fileOps = fileOps;
        applied = true;
    }

    return {
        applied,
        origFirstKeptEntryId: origId,
        newFirstKeptEntryId: applied ? newId : origId,
        origKeptEntries: boundaryEnd - origIdx,
        newKeptEntries: applied ? boundaryEnd - cutIndex : boundaryEnd - origIdx,
        origKeptRealTokens,
        newKeptRealTokens: applied ? sumRealTok(cutIndex) : origKeptRealTokens,
        origKeptBigBash,
        newKeptBigBash: applied ? countBigBash(cutIndex) : origKeptBigBash,
        bashDensity,
        globalDensity,
        keepRecentBudget: keepRecentTokens,
    };
}
