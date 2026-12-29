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

const CODE_IDENT_STOP = new Set([
    "true",
    "false",
    "null",
    "none",
    "undefined",
    "return",
    "import",
    "export",
    "default",
    "function",
    "class",
    "const",
    "async",
    "await",
    "python",
    "pytest",
    "unittest",
    "traceback",
    "most",
    "recent",
    "call",
    "last",
    "file",
    "line",
    "module",
    "stdin",
    "stdout",
    "stderr",
    "version",
    "github",
    "https",
    "http",
    "valueerror",
    "typeerror",
    "attributeerror",
    "keyerror",
    "indexerror",
    "syntaxerror",
    "runtimeerror",
    "nameerror",
    "assertionerror",
    "notimplementederror",
    "importerror",
    "base.py",
    "utils.py",
    "models.py",
    "views.py",
    "exception.py",
    "response.py",
    "index.js",
    "index.ts",
    "main.py",
]);

const SENSITIVE_HINT_RE =
    /(?:^|[\\/])(?:\.env(?:\.[^\\/]*)?|\.?secrets?|\.?credentials?|\.ssh|\.aws|\.gnupg|id_rsa|id_ed25519|auth\.json|credentials\.json)(?:$|[\\/])|(?:secret|credential)[^\\/]*$|\.(?:pem|key|p12|pfx)$/i;

const SECRET_TOKEN_RE =
    /^(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_\-]{16,}|(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{24,}|eyJ[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{10,})$/;

const SENSITIVE_FLAG_RE = /(?:key|token|secret|pass|pwd|auth|cred)/i;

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

/**
 * Extract unique high-signal code identifiers (backticked symbols, snake_case,
 * camelCase, PascalCase, and source file names) from long prose past the
 * initial 600-char window so long issues/specs never lose key symbols.
 */
export function extractCodeIdentifiers(
    text: string,
    maxChars = 160,
    alreadyIncluded = "",
): string {
    if (!text) return "";
    const existingLower = alreadyIncluded.toLowerCase();
    const seen = new Set<string>();
    const out: string[] = [];
    let used = 0;

    const pushToken = (raw: string) => {
        const tok = raw.trim().replace(/^[`'"([{]+|[`'".,;:)\]}]+$/g, "");
        if (tok.length < 6 || tok.length > 64) return;
        if (/^(?:https?:\/\/|www\.)/i.test(tok) || tok.includes("://")) return;
        if (/^[^A-Za-z]*$/.test(tok)) return;
        const low = tok.toLowerCase();
        if (CODE_IDENT_STOP.has(low) || seen.has(low) || existingLower.includes(low)) return;
        const need = (out.length ? 1 : 0) + tok.length;
        if (used + need > maxChars) return;
        seen.add(low);
        out.push(tok);
        used += need;
    };

    // 1. Backticked code tokens first (highest signal in GitHub issues / specs)
    for (const m of text.matchAll(/`([^`\r\n]{6,64})`/g)) {
        const inner = m[1].trim();
        if (!/\s/.test(inner)) {
            pushToken(inner);
        } else {
            for (const sub of inner.split(/[^A-Za-z0-9_./:-]+/)) {
                if (/[_./:]|[a-z][A-Z]/.test(sub)) pushToken(sub);
            }
        }
    }

    // 2. Unquoted snake_case, camelCase, PascalCase (2+ humps), or ::symbol
    // (skip generic bare filenames past char 600 so pasted tracebacks do not flood named_hits)
    const identRe =
        /\b(?:[A-Za-z][A-Za-z0-9]*_[A-Za-z0-9_]{3,}|[a-z][a-z0-9]*[A-Z][A-Za-z0-9]{2,}|[A-Z][a-z0-9]+[A-Z][A-Za-z0-9]{2,}|[A-Za-z_][A-Za-z0-9_]*::[A-Za-z_][A-Za-z0-9_]*)\b/g;
    for (const m of text.matchAll(identRe)) {
        pushToken(m[0]);
        if (used >= maxChars) break;
    }

    return out.join(" ");
}

function extractRecentEditedFiles(branch: any[]): string[] {
    const files: string[] = [];
    const seen = new Set<string>();
    const start = Math.max(0, branch.length - 12);
    for (let i = branch.length - 1; i >= start && files.length < 4; i--) {
        const msg = branch[i]?.message;
        if (!msg || msg.role !== "assistant" || !Array.isArray(msg.content)) continue;
        for (const block of msg.content) {
            if (!block || typeof block !== "object") continue;
            if (block.type !== "toolCall") continue;
            if (block.name !== "edit" && block.name !== "write") continue;
            const rawPath = block.arguments?.path;
            if (typeof rawPath !== "string" || !rawPath.trim()) continue;
            if (SENSITIVE_HINT_RE.test(rawPath)) continue;
            const base = rawPath.replace(/\\/g, "/").split("/").pop()?.trim() ?? "";
            if (base.length >= 4 && base.length <= 64 && !seen.has(base.toLowerCase())) {
                seen.add(base.toLowerCase());
                files.push(base);
                if (files.length >= 4) break;
            }
        }
    }
    return files;
}

function splitShellArgs(segment: string): string[] {
    const out: string[] = [];
    const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(segment)) !== null) {
        out.push(m[1] ?? m[2] ?? m[3]);
    }
    return out;
}

const TEST_FILTER_STOP = new Set([
    "and",
    "or",
    "not",
    "test",
    "tests",
    "run",
    "all",
    "true",
    "false",
    "verbose",
    "quiet",
    "nocapture",
]);

/**
 * Safely extract explicit test/file targets from recognized test-runner commands
 * (pytest, unittest, go test, cargo test, jest/vitest/mocha, mvn/gradle, rspec/phpunit),
 * strictly ignoring shell/CI runner boilerplate and generic commands (`cat`, `echo`, `.log`).
 */
export function extractBashCommandTargets(command: string, maxChars = 200): string {
    if (!command || !command.trim()) return "";
    const out: string[] = [];
    const seen = new Set<string>();
    let used = 0;

    const add = (tok: string) => {
        const clean = tok.trim().replace(/^['"^$]+|['"$^]+$/g, "");
        if (clean.length < 4 || clean.length > 96) return;
        if (clean.startsWith("-") || clean.endsWith(".log") || clean.endsWith(".txt")) return;
        if (SENSITIVE_HINT_RE.test(clean) || SECRET_TOKEN_RE.test(clean)) return;
        const low = clean.toLowerCase();
        if (TEST_FILTER_STOP.has(low) || CODE_IDENT_STOP.has(low) || seen.has(low)) return;
        const need = (out.length ? 1 : 0) + clean.length;
        if (used + need > maxChars) return;
        seen.add(low);
        out.push(clean);
        used += need;
    };

    const addTargetWithParts = (raw: string) => {
        // Screen the FULL raw path BEFORE stripping directory prefixes so `secrets/test_auth.py`
        // or `.ssh/test_keys.py` can never bypass sensitive-path filtering.
        if (SENSITIVE_HINT_RE.test(raw) || SECRET_TOKEN_RE.test(raw)) return;
        if (raw.includes("::")) {
            const parts = raw.split("::").filter(Boolean);
            const fileRaw = parts[0];
            if (SENSITIVE_HINT_RE.test(fileRaw)) return;
            for (const p of parts.slice(1)) {
                add(p.split("[")[0]);
            }
            const filePart = fileRaw.replace(/\\/g, "/").split("/").pop();
            if (filePart) add(filePart);
            return;
        }
        if (raw.includes("/") || raw.includes("\\")) {
            const base = raw.replace(/\\/g, "/").split("/").pop();
            if (base && /\.(?:py|ts|tsx|js|jsx|rs|go|java|rb|php|spec|test)$/i.test(base)) {
                add(base);
            }
            return;
        }
        add(raw);
    };

    const isLikelyUnknownFlagValue = (prevFlag: string, val: string): boolean => {
        if (!prevFlag.startsWith("-") || prevFlag.includes("=")) return false;
        if (SENSITIVE_FLAG_RE.test(prevFlag)) return true;
        // For other unknown long flags (`--foo bar`), only treat `val` as a test target if it
        // clearly looks like a test file/nodeid rather than an arbitrary flag argument.
        if (prevFlag.startsWith("--") && !val.includes("::") && !/\.(?:py|ts|tsx|js|jsx|rs|go|java|rb|php)$/i.test(val)) {
            return true;
        }
        return false;
    };

    for (const segment of command.split(/(?:&&|\|\||;|\|)/)) {
        const tokens = splitShellArgs(segment);
        if (tokens.length < 2) continue;
        // Skip leading ENV=val assignments and wrappers (`env`, `timeout`, `npx`, `uv run`, `poetry run`)
        let i = 0;
        while (i < tokens.length && (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[i]) || tokens[i] === "env")) {
            i++;
        }
        if (i >= tokens.length) continue;
        const head = tokens[i].replace(/\\/g, "/").split("/").pop()?.toLowerCase() ?? "";
        const next1 = (tokens[i + 1] ?? "").toLowerCase();
        const next2 = (tokens[i + 2] ?? "").toLowerCase();

        // pytest / py.test / python -m pytest / python -m unittest
        const isPytest =
            head === "pytest" ||
            head === "py.test" ||
            ((head === "python" || head === "python3") && next1 === "-m" && (next2 === "pytest" || next2 === "unittest")) ||
            ((head === "uv" || head === "poetry") && next1 === "run" && (next2 === "pytest" || next2 === "py.test"));
        if (isPytest) {
            const start = head === "pytest" || head === "py.test" ? i + 1 : i + 3;
            for (let j = start; j < tokens.length; j++) {
                const t = tokens[j];
                if (t === "-k" && j + 1 < tokens.length) {
                    for (const sub of tokens[++j].split(/[^A-Za-z0-9_]+/)) add(sub);
                } else if (t.startsWith("-k=")) {
                    for (const sub of t.slice(3).split(/[^A-Za-z0-9_]+/)) add(sub);
                } else if (t === "-m" || t === "-o" || t === "--rootdir" || t === "-c" || t === "--maxfail" || t === "--durations") {
                    j++; // skip flag argument
                } else if (t.startsWith("-")) {
                    if (j + 1 < tokens.length && !tokens[j + 1].startsWith("-") && isLikelyUnknownFlagValue(t, tokens[j + 1])) {
                        j++;
                    }
                } else {
                    addTargetWithParts(t);
                }
            }
            continue;
        }

        // go test ... -run <Pattern>
        if (head === "go" && next1 === "test") {
            for (let j = i + 2; j < tokens.length; j++) {
                const t = tokens[j];
                if (t === "-run" && j + 1 < tokens.length) {
                    for (const sub of tokens[++j].split(/[^A-Za-z0-9_]+/)) add(sub);
                } else if (t.startsWith("-run=")) {
                    for (const sub of t.slice(5).split(/[^A-Za-z0-9_]+/)) add(sub);
                }
            }
            continue;
        }

        // cargo test / cargo nextest run
        if (head === "cargo" && (next1 === "test" || (next1 === "nextest" && next2 === "run"))) {
            const start = next1 === "test" ? i + 2 : i + 3;
            for (let j = start; j < tokens.length; j++) {
                const t = tokens[j];
                if (t === "--") continue;
                if (t === "-p" || t === "--package" || t === "--test" || t === "--bin" || t === "--manifest-path" || t === "--features") {
                    if (t === "--test" && j + 1 < tokens.length) add(tokens[j + 1]);
                    j++;
                } else if (t.startsWith("-")) {
                    if (j + 1 < tokens.length && !tokens[j + 1].startsWith("-") && isLikelyUnknownFlagValue(t, tokens[j + 1])) {
                        j++;
                    }
                } else {
                    addTargetWithParts(t);
                }
            }
            continue;
        }

        // jest / vitest / mocha / rspec / phpunit
        const isJsOrRubyTest =
            head === "jest" ||
            head === "vitest" ||
            head === "mocha" ||
            head === "rspec" ||
            head === "phpunit" ||
            ((head === "npx" || head === "pnpm" || head === "yarn") &&
                (next1 === "jest" || next1 === "vitest" || next1 === "mocha"));
        if (isJsOrRubyTest) {
            const start = head === "npx" || head === "pnpm" || head === "yarn" ? i + 2 : i + 1;
            for (let j = start; j < tokens.length; j++) {
                const t = tokens[j];
                if ((t === "-t" || t === "--testNamePattern" || t === "--filter" || t === "-g" || t === "--grep") && j + 1 < tokens.length) {
                    for (const sub of tokens[++j].split(/[^A-Za-z0-9_]+/)) add(sub);
                } else if (t.startsWith("-")) {
                    if (j + 1 < tokens.length && !tokens[j + 1].startsWith("-") && isLikelyUnknownFlagValue(t, tokens[j + 1])) {
                        j++;
                    }
                } else {
                    addTargetWithParts(t);
                }
            }
            continue;
        }

        // mvn -Dtest=... / gradle --tests ...
        if (head === "mvn" || head === "mvnw" || head === "gradle" || head === "gradlew") {
            for (let j = i + 1; j < tokens.length; j++) {
                const t = tokens[j];
                if (t.startsWith("-Dtest=")) {
                    for (const sub of t.slice(7).split(/[#+,]+/)) add(sub);
                } else if (t === "--tests" && j + 1 < tokens.length) {
                    for (const sub of tokens[++j].split(/[.*]+/)) add(sub);
                }
            }
        }
    }

    return out.join(" ");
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
            const cleaned = stripIssueTemplateNoise(latestUser);
            const head = cleaned.slice(0, 600);
            pieces.push(head);
            if (cleaned.length > 600) {
                const tailIdents = extractCodeIdentifiers(cleaned.slice(600), 160, head);
                if (tailIdents) {
                    pieces.push(tailIdents);
                }
            }
        }
        const editedFiles = extractRecentEditedFiles(branch);
        if (editedFiles.length > 0) {
            const joinedSoFar = pieces.join(" ").toLowerCase();
            const freshFiles = editedFiles.filter((f) => !joinedSoFar.includes(f.toLowerCase()));
            if (freshFiles.length > 0) {
                pieces.push(freshFiles.join(" "));
            }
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
