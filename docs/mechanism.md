<!-- SPDX-License-Identifier: LicenseRef-MITNC-1.0; Copyright (c) 2026 TracePocket contributors -->

# Tool output, preview, and readback / 技术链路

1. **Capture and branch.** The Pi extension wraps Bash, read, and grep. Small results use the native tool path. Large ones get a bounded preview; the local Rust daemon stores an archive of the retained text after applicable redaction and size limits, and the preview exposes a session-scoped `artifact_id`. This is a preview of retained evidence, not a global cap on context.
2. **Pull evidence only when it is needed.** `archive_query` supports literal, regex, BM25, or a byte/line slice. Select the correct artifact instead of searching a newer copy of the file. Byte offsets are zero-based, and line numbers are one-based. Query output defaults to 8 KiB and is capped at 16 KiB. Example tool arguments for a synthetic log:

   ```json
   {"mode":"literal","artifact_id":17,"query":"ERROR build_target=example","budget_bytes":8192}
   ```

3. **Failure preserves the native path.** If a Bash archive write fails, return native Pi output without rerunning the command. Treat each handle as local to the active session. Redaction is not a security boundary. Retention calibration is separate from archive readback.

Pi 小结果沿用原路径。长结果向模型返回短预览和归档 ID。模型可以按编号搜索或根据行号、字节范围切片。单次返回默认 8 KiB，最多 16 KiB。归档失败不重跑 Bash，不支持跨会话使用编号。

## DeepSeek Harness

The DSH bundle hooks `tools/post-execute`. It first awaits the downstream decision, then changes only eligible model-visible text. Tool values, blocked calls, failures and replacements by other policies are left intact. The model can search by literal with `tracepocket_read`. Each live agent gets an isolated local archive. This is a different integration from Pi's tool wrappers.

DSH 只对符合条件的工具执行结果缩短模型可见文本。它保留原执行值、失败、拦截和其他策略替换，不在工具执行前获取文件或执行命令。
