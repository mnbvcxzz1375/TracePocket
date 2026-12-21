import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import extension from "./index.ts";
// The launcher forces ephemeral Pi sessions and owns the native binary selection.
export default function activate(pi: ExtensionAPI) {
    if (process.env.AGENTZIP_PREVIEW_EPHEMERAL !== "1") return;
    extension(pi);
}
