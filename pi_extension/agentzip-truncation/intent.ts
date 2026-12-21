/**
 * Extract active task query intent from Pi's session branch + current tool arguments.
 */

function extractTextFromContent(content: unknown): string {
    if (typeof content === "string") {
        return content;
    }
    if (!Array.isArray(content)) {
        return "";
    }
    const parts: string[] = [];
    for (const block of content) {
        if (!block || typeof block !== "object") continue;
        const rec = block as Record<string, unknown>;
        if (rec.type === "text" && typeof rec.text === "string") {
            parts.push(rec.text);
        } else if (rec.type === "thinking" && typeof rec.thinking === "string") {
            parts.push(rec.thinking);
        }
    }
    return parts.join("\n");
}

const ISSUE_TEMPLATE_LINE_RE =
    /^\s*(?:[-*]\s*\[[xX]\]\s+(?:i\s+(?:have|confirm|checked|searched|verified|agree|am|read)|this\s+is\s+|yes\b|checked\b).*|#+\s*(?:system info|environment|checklist|versions?|prerequisites|describe the bug|bug description|bug report|reproduction|to reproduce|steps to reproduce|expected behavior|actual behavior|additional context|installed versions|complete verbose output|provide a description[^\r\n]*|do not remove[^\r\n]*)(?:\s*:)?\s*|_no response_\s*)$/i;

const OUTPUT_DIRECTIVE_RE =
    /^\s*(?:write|output|save|create|return)\s+(?:`[A-Za-z0-9_./-]+\.json`|[A-Za-z0-9_./-]+\.json)(?:\s|$).*\b(?:exact\s+)?(?:json\s+)?(?:keys?|fields?|schema)\b.*$/i;
const OUTPUT_KEY_BULLET_RE = /^\s*[-*]\s*"[A-Za-z0-9_-]{1,40}"\s*:/;
const READONLY_GUARD_RE =
    /^\s*do\s+not\s+modify\s+(?:(?:any|the)\s+)?(?:(?:source|existing)\s+)?(?:files?|code|repo|repository|`[^`]+`)\s*\.?\s*$/i;

export function stripIssueTemplateNoise(text: string): string {
    // Strip ONLY complete closed HTML comments; never wipe text after an unclosed `<!--`.
    const noComments = text.replace(/<!--[\s\S]*?-->/g, "");
    const kept: string[] = [];
    let inOutputSpecBlock = false;
    for (const line of noComments.split(/\r?\n/)) {
        if (OUTPUT_DIRECTIVE_RE.test(line)) {
            inOutputSpecBlock = true;
            continue;
        }
        if (inOutputSpecBlock) {
            if (OUTPUT_KEY_BULLET_RE.test(line)) continue;
            if (line.trim()) inOutputSpecBlock = false;
        }
        if (ISSUE_TEMPLATE_LINE_RE.test(line) || READONLY_GUARD_RE.test(line)) continue;
        if (!line.trim() && (kept.length === 0 || !kept[kept.length - 1].trim())) continue;
        kept.push(line);
    }
    const cleaned = kept.join("\n").trim();
    return cleaned || text.trim();
}

export function extractActiveQuery(
    ctx: any,
    explicitFocus?: string,
    toolHint?: string,
): string {
    const pieces: string[] = [];
    if (explicitFocus && explicitFocus.trim()) {
        pieces.push(explicitFocus.trim());
    }
    if (toolHint && toolHint.trim()) {
        pieces.push(toolHint.trim().slice(0, 240));
    }

    try {
        const branch: any[] = ctx?.sessionManager?.getBranch?.() ?? [];
        let latestUser = "";
        let latestAssistant = "";

        for (let i = branch.length - 1; i >= 0; i--) {
            const entry = branch[i];
            if (!entry || entry.type !== "message" || !entry.message) continue;
            const role = entry.message.role;
            if (!latestUser && role === "user") {
                latestUser = extractTextFromContent(entry.message.content).trim();
            } else if (!latestAssistant && role === "assistant") {
                latestAssistant = extractTextFromContent(entry.message.content).trim();
            }
            if (latestUser && latestAssistant) break;
        }

        if (latestUser) {
            pieces.push(stripIssueTemplateNoise(latestUser).slice(0, 600));
        }
        if (latestAssistant) {
            const tail =
                latestAssistant.length > 250
                    ? latestAssistant.slice(latestAssistant.length - 250)
                    : latestAssistant;
            pieces.push(tail);
        }
    } catch {
        // Session inspection is best-effort.
    }

    return pieces.join(" ").replace(/\s+/g, " ").trim().slice(0, 1200);
}
