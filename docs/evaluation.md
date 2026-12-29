# Evidence and cost / 证据与计价

[English](../README.md) · [中文](../README.zh-CN.md) · [130 per-task records](pairs.csv) · [Recalculate](../scripts/totals.py)

## What counted

We asked for tests run, failures and errors in real Django execution logs from [SWE-bench experiments](https://github.com/SWE-bench/experiments). A success requires the correct counts in the requested format **and** both original summary lines visible to the model and quoted verbatim. These are custom report questions. They do not measure issue resolution. Each row sums all attempts in that condition. Input includes repeated history. One model step counts as one call.

原始日志来自公开 Django 测试运行。题目要求按格式报告运行总数、失败数和错误数，并逐字引用模型实际看到的两行原文。相同日志可以出现在多个客户端对照中，不能相加成独立题数。这里没有 DSH 任务成功率数据。

## Native Pi 1.5.1 · Qwen3.5-27B-AWQ-4bit

| Preview | Correct | Calls | Uncached input | Cache reads | Output |
|---|---:|---:|---:|---:|---:|
| Stock Pi | 17/17 | 51 | 419,147 | 0 | 5,974 |
| TracePocket | 17/17 | 53 | 75,175 | 0 | 4,585 |

All 17 logs whose native tail fit a 12,500-token admission limit were included out of 63 candidates. Context window 16,384. Prefix caching and thinking disabled. A stock preview keeps at most 50 KiB or 2,000 lines. TracePocket previews at most 4 KiB, with one optional 2 KiB lookup and a focused local summary for the follow-up. Tool menus differ. The 82.1% reduction is a system comparison under these limits. There is no per-token bill for the local model in this experiment.

63 份候选中，原版尾部预览不超过 12,500 token 的 17 份全部入选。原版和插件预算、工具表不同。关闭缓存后，累计输入少 343,972 个 token，但调用增加 2 次。不能把这个比例当作价格降幅。

## Matched 4 KiB selector test · OpenCode 1.19.6

The OpenCode research adapter invokes the same Rust selector with a single optional 2 KiB readback. It does not load Pi or DSH. The baseline is byte-level BM25. The current selector prioritizes the paired unittest count and verdict. Same 24 identities per model, temperature zero, at most five steps, 1,536 output tokens per step. Qwen is local. Flash used the observed alias `opencodego/deepseek-v4.1-flash`.

| Model | Method | Correct | Calls | Uncached | Cache read | Total input | Output | Reasoning |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Qwen 27B | BM25 | 23/24 | 74 | 256,329 | 0 | 256,329 | 2,660 | 0 |
| Qwen 27B | TracePocket | 23/24 | 70 | 245,223 | 0 | 245,223 | 2,670 | 0 |
| Flash | BM25 | 23/24 | 53 | 50,371 | 119,168 | 169,539 | 1,632 | 7,344 |
| Flash | TracePocket | 22/24 | 49 | 45,992 | 107,136 | 153,128 | 1,475 | 5,079 |

Cache writes were zero. On the same 23 successful Qwen cases, calls fell 69 → 65 and input fell 236,412 → 224,454. Flash gained one and lost two. Its 21 common successes used 45 → 43 calls and 142,213 → 134,961 input tokens. Conditional subsets cannot establish equivalent accuracy.

同预算下，27B 成功集合相同，全部 24 题调用减少 5.4%，累计输入减少 4.3%。Flash 总输入减少 9.7%，其中未缓存部分减少 8.7%，但少答对一题。表中推理量与普通生成量分开统计，缓存写入为零。

## Price scenario / 价格情景

Illustrative USD per million tokens from the [OpenCode model catalogue](https://opencode.ai/docs/console/models/) on 2026-12-29 for the listed Flash discount. Assume $0.12 for uncached input, $0.0024 for cache reads and $0.48 for both normal and reasoning output. Calculate `(0.12 × uncached + 0.0024 × cache_read + 0.48 × (output + reasoning)) / 1,000,000`. The two 24-task totals are **$0.010639 → $0.008922** (−16.1%). This is a price scenario applied to observed counts. The [Go plan](https://opencode.ai/docs/console/go/) uses allowances. We did not measure charges, cache reuse on another provider, latency or local compute cost.

按以上固定单价折算，24 题合计约 1.06 美分与 0.89 美分。实际使用的是 Go 订阅，订阅费不会因此自动减少。缓存命中远比未命中便宜，不能拿总输入直接乘未缓存单价。只核对到客户端模型标识，未把目录中的日期写成实际权重版本。

## Provenance

Exported from completed paired ledgers. SHA-256 prefixes of the graded summaries are `3644cb5ea30d5b` (Pi), `16e8647add3a60` (OpenCode Qwen) and `12d9a51d78f32f` (OpenCode Flash). Only public task IDs and scalar measurements are included. Run `python scripts/totals.py` to recompute the rows without credentials or a provider.
