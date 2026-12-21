// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2026 TracePocket contributors
import { accessSync, constants } from "node:fs";
import { isAbsolute } from "node:path";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import registerTracePocket from "../pi-preview/index.ts";

export default function nativePi(pi: ExtensionAPI) {
    // Installing the package alone must not replace stock tools.
    if (process.env.TRACEPOCKET_ENABLE !== "1") return;

    pi.on("session_start", async (event, ctx) => {
        // Reload, resume, fork and session replacement must not reuse old archive IDs.
        if (event.reason !== "startup" || ctx.sessionManager.getSessionFile() !== undefined) {
            if (ctx.hasUI) ctx.ui.notify("TracePocket is inactive: start a fresh Pi with --no-session.", "warning");
            return;
        }
        if (process.platform !== "linux" || process.arch !== "x64") {
            if (ctx.hasUI) ctx.ui.notify("TracePocket native preview was scoped to Linux x86-64.", "warning");
            return;
        }
        const daemon = process.env.AGENTZIP_DAEMON_BIN;
        if (!daemon || !isAbsolute(daemon) || process.env.AGENTZIP_ARCHIVE_DIR || process.env.AGENTZIP_TELEMETRY_LOG) {
            if (ctx.hasUI) ctx.ui.notify("TracePocket needs an explicit daemon path and an ephemeral archive.", "warning");
            return;
        }
        try { accessSync(daemon, constants.X_OK); }
        catch {
            if (ctx.hasUI) ctx.ui.notify("TracePocket daemon is not executable; using stock Pi.", "warning");
            return;
        }
        registerTracePocket(pi);
    });
}
