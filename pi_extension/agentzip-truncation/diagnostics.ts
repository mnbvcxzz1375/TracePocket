/** Explicit opt-in entry point. Load this file instead of index.ts.
 * Uses Pi's existing permissions. No test command, source registry, editor
 * replacement or wait prompt is installed by the preset. */
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { createAgentZipTruncationExtension, loadConfig } from "./index.ts";
import { localDiagnosticTools } from "./archive-commands.ts";

export default function diagnostics(pi: ExtensionAPI) {
    const config = loadConfig();
    createAgentZipTruncationExtension(undefined, {
        ...config,
        arm: "az_linked",
        bashPreviewBytes: config.bashPreviewBytes ?? 4096,
        repairFocus: true,
        literalGuidance: "after",
        testTitles: true,
        failureGroups: true,
        countFocus: true,
        unittestFocus: true,
    })(localDiagnosticTools(pi));
}
