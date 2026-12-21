import { registerHooks } from "node:module";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { pathToFileURL } from "node:url";

function findPiNodeModules() {
    if (process.env.PI_NODE_MODULES && fs.existsSync(process.env.PI_NODE_MODULES)) {
        return process.env.PI_NODE_MODULES;
    }
    try {
        const root =
            process.platform === "win32"
                ? execFileSync("cmd.exe", ["/c", "npm", "root", "-g"], { encoding: "utf8" }).trim()
                : execFileSync("npm", ["root", "-g"], { encoding: "utf8" }).trim();
        if (root && fs.existsSync(path.join(root, "@earendil-works", "pi-coding-agent"))) {
            return root;
        }
    } catch {
        // Fallback below
    }
    throw new Error("Could not locate global @earendil-works/pi-coding-agent node_modules");
}

const globalRoot = findPiNodeModules();
const piPkgDir = path.join(globalRoot, "@earendil-works", "pi-coding-agent");
const piEntry = pathToFileURL(path.join(piPkgDir, "dist", "index.js")).href;
const typeboxCandidates = [
    path.join(piPkgDir, "node_modules", "typebox", "build", "index.mjs"),
    path.join(piPkgDir, "node_modules", "typebox", "build", "esm", "index.mjs"),
    path.join(piPkgDir, "node_modules", "typebox", "index.js"),
    path.join(globalRoot, "typebox", "build", "index.mjs"),
];
const typeboxPath = typeboxCandidates.find((p) => fs.existsSync(p));
const typeboxEntry = typeboxPath ? pathToFileURL(typeboxPath).href : null;

registerHooks({
    resolve(specifier, context, nextResolve) {
        if (specifier === "@earendil-works/pi-coding-agent") {
            return { url: piEntry, shortCircuit: true };
        }
        if (specifier === "typebox" && typeboxEntry) {
            return { url: typeboxEntry, shortCircuit: true };
        }
        return nextResolve(specifier, context);
    },
});
