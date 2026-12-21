// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2026 TracePocket contributors
import { defineTool } from "@deepseek-ai/dsh-tools";
import { randomUUID } from "node:crypto";
import { accessSync, constants } from "node:fs";
import { isAbsolute } from "node:path";
import { AgentZipDaemonClient } from "./daemon-client.ts";

export const name = "tracepocket-dsh";
export const inject = ["tools"];
export function apply(ctx) {
  const bin = process.env.AGENTZIP_DAEMON_BIN;
  if (process.env.TRACEPOCKET_ENABLE !== "1" || process.platform !== "linux" ||
      process.arch !== "x64" || !bin || !isAbsolute(bin) ||
      process.env.AGENTZIP_ARCHIVE_DIR || process.env.AGENTZIP_TELEMETRY_LOG) return;
  try { accessSync(bin, constants.X_OK); } catch { return; }
  const daemon = new AgentZipDaemonClient({ sessionId: "dsh-" + randomUUID() });
  const records = new Map();
  let admitted = 0;
  const owner = (exec) => exec.agent?.session?.header?.id;
  // Do not replace the Bash tool or its sandbox, and do not read arbitrary spill paths.
  ctx.on("tools/post-execute", async (exec, result, next) => {
    const decision = await next();
    if (result.isError || exec.name !== "bash" || exec.parent || exec.host ||
        exec.signal.aborted || !owner(exec) || decision.kind !== "accept" ||
        Object.hasOwn(decision, "value") || decision.content || admitted >= 12) return decision;
    if (!result.content.every((b) => b.type === "text")) return decision;
    const raw = result.content.map((b) => b.text).join("");
    const size = Buffer.byteLength(raw, "utf8");
    if (size < 8192 || size > 65536 ||
        /\[output truncated;|\[still running|\[sandbox:|\[timed out/.test(raw)) return decision;
    admitted++;
    try {
      const artifact = await daemon.ingestAndSelect({tool:"bash",source:"dsh:bash",
        raw_text:raw,query:"",mode:"naive",budget_bytes:2304});
      if (exec.signal.aborted || !Number.isInteger(artifact.artifact_id) ||
          typeof artifact.preview_text !== "string" || !artifact.preview_text) return decision;
      const id = randomUUID();
      records.set(id,{owner:owner(exec), artifact:artifact.artifact_id});
      const exit = raw.match(/\[exit code: (?:-?\d+|null)\]\s*$/)?.[0]?.trim();
      const note = "\n[TracePocket archive_handle=" + id + " · current session only. Use tracepocket_archive_query; do not rerun Bash.]";
      return {...decision, content:[{type:"text",text:artifact.preview_text + (exit ? "\n"+exit : "") + note}]};
    } catch { return decision; }
  });
  ctx.tools.register(defineTool({
    name:"tracepocket_archive_query",
    description:"Find exact text in a TracePocket Bash archive from the current DSH session. Pass the reported archive_handle and a literal search string.",
    parameters:{
      archive_handle:{type:"string",required:true},
      query:{type:"string",required:true}
    },
    output:{schema:{type:"string"},render:(_args,value)=>[{type:"text",text:value}]},
    async execute(args,exec) {
      const record=records.get(args.archive_handle);
      if (!record || !owner(exec) || owner(exec)!==record.owner || exec.signal.aborted) {
        throw new Error("Archive unavailable for this session");
      }
      if (!args.query.trim() || Buffer.byteLength(args.query,"utf8")>256) {
        throw new Error("Provide a literal query of 1–256 UTF-8 bytes");
      }
      const hit=await daemon.query({mode:"literal",query:args.query,artifact_id:record.artifact,budget_bytes:2048,window_bytes:300});
      return hit.formatted_text;
    }
  }));
  ctx.effect(() => async () => { records.clear(); await daemon.shutdown(); }, "tracepocket-dsh.archive");
}
