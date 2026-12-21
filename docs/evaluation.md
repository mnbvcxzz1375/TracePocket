# Evaluation / 实验口径

**Preview only.** Same Pi 1.10.0 runtime, Linux x86-64, bounded synthetic tasks; stock Pi compared with the complete plugin (preview + archive + calibrated retention), not an archive-only ablation. The 16K and 32K figures denote configured Pi windows, not provider context limits. Input totals include all provider-reported requests in the relevant cells, including compaction summaries when present. Benchmark observations are not billed totals.

| Scenario | Independent scenarios | Matched runs | Strict answer + execution | Total input: stock → preview |
|---|---:|---:|---:|---:|
| One-shot synthetic CI at 32K, Gemini 4 Hydrogen and Neon | 1 | 2 | 2/2 → 2/2 | 104,077 → 28,278 (−72.8%) |
| Short, non-truncated logs at 16K, same two model variants | 1 | 2 | 2/2 → 2/2 | 6,376 → 7,399 (+16.0%) |

The long CI rows were Hydrogen 41,692 → 14,031 and Neon 62,385 → 14,247. Short rows were 3,183 → 3,635 and 3,193 → 3,764. On one separate live synthetic task, the model retrieved an exact line omitted from the preview; Bash executed only once. An offline scripted-model run checks integration only.

External checks to date are small: the adapted ContextBench pilot had just three paired tasks, no archive queries, and higher peak input for the plugin in all three. The adapted LogChunks pilot reduced requests, but the strict successes already had both evidence spans in the initial preview. These do not establish the isolated value of archive retrieval on real tasks. No DSH benchmark is reported. No generalized speed, cost, accuracy or hard-cap claim is made.

中文：只报告有明确对照的受控结果。32K 的两条记录是同一道题用两个模型变体重复，不是两个独立任务；短日志有开销。真实任务中短预览和精确回读的独立收益尚未分离。
