/** A single, explicit request to read a report and wait. Never decide whether
 * to execute a command here. This hook only sees a completed tool result. */
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

function runOnly(lines: string[], command: string): boolean {
    if (lines.length === 0) return true;
    // The command itself has to be the one Pi actually ran. Do not scan an
    // arbitrary paragraph or a pasted log for a trailing instruction.
    const last = lines.pop()!;
    if (!lines.length && /^(?:please )?run (?:the )?tests[.!]?$/i.test(last))
        return !/[;&|<>$()\x60]/.test(command) && /^(?:(?:python[0-9.]* -m )?(?:pytest|unittest)|(?:go|cargo|npm|pnpm|yarn) test)(?: |$)/.test(command);
    if (last !== command && last !== "运行 " + command && last !== "先运行 " + command + "。" &&
        last !== "Run " + command && last !== "Please run " + command) return false;
    if (!lines.length) return true;
    if (lines.length !== 1) return false;
    // Accept only command dispatch, never another requested answer or change.
    const heading = lines[0];
    if (/^(?:请)?(?:先)?(?:执行|运行)(?:以下|这条|该)?(?:命令)?[：:]$/.test(heading)) return true;
    const directive = heading.replace(/ \((?:the |an? )?(?:non[- ]?zero )?(?:status|exit(?: code)?|return code|failure|error) (?:is|may be) (?:intentional|expected|deliberate|normal)\):$/i, ":");
    const match = /^(?:(?:call|use|invoke) (?:the )?(?:shell|bash)(?: tool)?(?: now)?[.!] )?(?:please )?(?:run|use|execute) (?:this |the )?(?:single )?(?:exact )?command(?: including (?:its |the )?(?:required )?(?:final )?['"]([^'"]{1,80})['"])?:$/i.exec(directive);
    return !!match && (!match[1] || command.endsWith(match[1]));
}

export function waitRequest(value: string, command: string): "en" | "zh" | undefined {
    if (typeof value !== "string" || !value || value.length > 4096 || typeof command !== "string" || !command.trim() ||
        command.length > 1024 || /[\x00-\x1f\x7f]/.test(command) ||
        /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|```/.test(value)) return;
    const lines = value.trim().split(/\r?\n/).map(s => s.trim()).filter(Boolean);
    const last = lines.pop();
    if (!last || !runOnly(lines, command)) return;
    if (/^(?:please )?(?:just )?(?:read|check|open|inspect|review) (?:the |this )?(?:test |build )?(?:report|log|output|results?)[,.]? (?:and )?(?:then )?wait for (?:my |the )(?:follow[- ]?up|next (?:question|message|instruction)s?)[.!]?$/i.test(last))
        return "en";
    if (/^(?:请|你|帮我)?(?:先|只)?(?:运行测试再)?(?:读(?:取|完)?|看(?:完|看)?|查看|阅读)(?:这份|这个|一下)?(?:测试|运行|构建)?(?:报告|日志|输出|结果)(?:后)?[，,。 ]?(?:然后|先)?(?:请)?(?:等|等候|等待)我(?:的)?(?:后续)?(?:追问|提问|问你?|下一步(?:指示|指令|操作|问题)?|下一条消息)[。！!]?$/u.test(last))
        return "zh";
}

const hint = {
    en: "\n[The user asked you to wait. Acknowledge receipt in one short sentence. Save any analysis for the follow-up.]",
    zh: "\n[用户要求等待。只用一句简短的话确认收到，等用户追问再分析。]",
};

const receipt = {
    en: '\n[The user asked you to wait. Reply only "I have the command output and will wait for your follow-up."]',
    zh: "\n[用户要求等待。请只回复“已收到命令输出，等你下一步指示。”]",
};

export default function installWaitReceipt(pi: ExtensionAPI) {
    pi.on("context_with_system", (event, ctx) => {
        const msgs = event.messages;
        const result = msgs.at(-1);
        const action = msgs.at(-2);
        const user = msgs.at(-3);
        if (user?.role !== "user" || action?.role !== "assistant" || result?.role !== "toolResult" ||
            result.toolName !== "bash" || !result.toolCallId) return;
        const calls = action.content.filter((c) => c.type === "toolCall");
        if (calls.length !== 1 || calls[0].name !== "bash" || calls[0].id !== result.toolCallId) return;
        const meta = (result.details as { agentzip?: { arm?: string; artifact_id?: number } } | undefined)?.agentzip;
        if (meta?.arm !== "az_linked" || !Number.isSafeInteger(meta.artifact_id) || !meta.artifact_id || meta.artifact_id < 1) return;
        const text = typeof user.content === "string" ? user.content :
            user.content.length === 1 && user.content[0].type === "text" ? user.content[0].text : "";
        const command = calls[0].arguments?.command;
        if (typeof command !== "string") return;
        const lang = waitRequest(text, command);
        if (!lang || result.content.length !== 1 || result.content[0].type !== "text") return;
        // Require the latest persisted branch to still end with this user and this command.
        const branch = ctx.sessionManager.getBranch();
        const tip = branch.findLast(e => e.type === "message");
        const owner = branch.findLast(e => e.type === "message" && e.message.role === "user");
        if (!ctx.sessionManager.getSessionId() || owner?.type !== "message" || owner.message.role !== "user" ||
            owner.message.timestamp !== user.timestamp || !Number.isFinite(user.timestamp) ||
            JSON.stringify(owner.message.content) !== JSON.stringify(user.content) ||
            tip?.type !== "message" || tip.message.role !== "toolResult" || tip.message.toolName !== "bash" ||
            tip.message.toolCallId !== result.toolCallId) return;
        const stored = (tip.message.details as { agentzip?: typeof meta } | undefined)?.agentzip;
        if (stored?.arm !== meta.arm || stored.artifact_id !== meta.artifact_id) return;
        const prior = branch.slice(0, branch.lastIndexOf(tip)).findLast(e => e.type === "message");
        if (prior?.type !== "message" || prior.message.role !== "assistant") return;
        const registered = prior.message.content.filter(c => c.type === "toolCall");
        if (registered.length !== 1 || registered[0].name !== "bash" || registered[0].id !== result.toolCallId ||
            registered[0].arguments?.command !== command) return;
        const at = branch.lastIndexOf(owner);
        if (at < 0 || branch.slice(at + 1).some(e => e.type === "compaction") ||
            branch.slice(at + 1).filter(e => e.type === "message").length !== 2) return;
        const tail = result.content[0];
        if (!tail.text.trim() || tip.message.content.length !== 1 ||
            tip.message.content[0].type !== "text" || tip.message.content[0].text !== tail.text) return;
        const note = receipt[lang];
        if (tail.text.endsWith(hint[lang]) || tail.text.endsWith(receipt[lang])) return;
        return { messages: [...msgs.slice(0, -1), { ...result, content: [{ ...tail, text: tail.text + note }] }] };
    });
}
