/** One opt-in editor plus a human-visible end-of-turn receipt. Never infer a
 * write from a test result or from what the assistant says. */
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { installTrialEdit, type TrialOutcome, type TrialPresentation } from "./trial-edit.ts";
import { withSuiteVerification, type SuiteAssessment, type SuiteHost } from "./suite-verification.ts";

export function suiteReceipt(outcome: TrialOutcome, observed?: SuiteAssessment) {
    const status = {
        no_edit: "编辑器未收到可执行的修改。",
        not_applied: "编辑器没有写入修改。",
        already_passing: "原文件的指定测试已通过，没有改动。",
        confirmed: "宿主已确认写入本次修改。",
        unconfirmed: "写入状态未确认，需要核对实际文件。",
    }[outcome.status];
    const message = ["[AgentZip] " + status];
    if (observed && outcome.attempts && outcome.status !== "no_edit" && outcome.status !== "already_passing") {
        const target = observed.targetPassed ? "指定测试通过" : "指定测试未通过";
        message.push(
            `本轮最近一次完整的候选复测中，原有 ${observed.failedBefore} 个失败项恢复了 ${observed.recovered} 个，${target}。`,
        );
        if (observed.previousPassesLost || observed.newlyFailed) {
            message.push(
                `原通过项中有 ${observed.previousPassesLost} 个不再通过，原跳过项中有 ${observed.newlyFailed} 个失败。`,
            );
        }
        if (observed.examples?.length && outcome.status === "not_applied") {
            const state = {passed: "通过", failed: "失败", skipped: "跳过"};
            message.push(observed.examples.map(e => `${e.label}（${state[e.before]}→${state[e.after]}）`).join("、") + "。");
        }
    }
    return message.join("");
}

export function installSuiteEdit(pi: ExtensionAPI, host: SuiteHost, options: TrialPresentation = {}) {
    let last: SuiteAssessment | undefined;
    const reset = () => { last = undefined; };
    pi.on("session_start", reset);
    pi.on("session_tree", reset);
    pi.on("session_compact", reset);
    pi.on("session_shutdown", reset);
    pi.on("before_agent_start", reset);

    const checked = withSuiteVerification(host, report => { last = report; });
    const next = options.onOutcome;
    return installTrialEdit(pi, checked, {
        ...options,
        onOutcome(outcome, ctx) {
            const message = suiteReceipt(outcome, last);
            reset();
            const warning = outcome.status === "unconfirmed" || outcome.status === "not_applied";
            try {
                ctx.ui.notify(message, warning ? "warning" : "info");
            } catch { /* A failed UI does not cancel the host observer. */ }
            return next?.(outcome, ctx);
        },
    });
}
