/** Host-only API. Importing this module registers no tools, starts no clients
 * and grants no read or write permissions. */
export { AgentZipDaemonClient } from "./daemon-client.ts";
export { installSuiteEdit, suiteReceipt } from "./suite-console.ts";
export { withSuiteVerification, type SuiteRun, type SuiteHost, type SuiteAssessment, type SuiteExample } from "./suite-verification.ts";
export { createEditBudgetNotice, type EditAllowance } from "./edit-allowance.ts";
export { createReplyAllowance, type ReplyPlan } from "./reply-allowance.ts";
export { prepareUnittestQuestion, type CurrentReport, type ReportQuestionOptions } from "./attached-report.ts";
export { lookupProjectTest, printedNode, type PytestCapture } from "./pytest-paths.ts";
export { installSourceWindows, SourceWindows, type ApprovedSources, type SourceWindow } from "./source-windows.ts";
export {
    installTrialEdit,
    type TrialEditHost,
    type TrialPresentation,
    type TrialOutcome,
    type SourceSnapshot,
} from "./trial-edit.ts";
