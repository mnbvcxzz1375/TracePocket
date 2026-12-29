# 安装与验收

[English](guide.md) · [构建和测试](source.md)

在目标机器准备 Node 24.22.3+、npm、Rust、Cargo 和 C 工具链。Windows 用 MSVC Build Tools。在可信仓库根目录依次执行 `npm ci --ignore-scripts` 和 `npm run pack:plugins`。两个插件包与校验和生成在 dist 下。构建产物分系统和架构，不能直接跨平台复制。

## Pi

验证版本为 1.5.1，需要 Bash 和 ripgrep。临时运行 `pi -ne -e ./pi_extension/agentzip-truncation/diagnostics.ts`。长期使用时，进入自己的项目，执行 `pi install -l /绝对路径/TracePocket` 后重启 Pi。保留源码目录。卸载用 `pi remove -l /绝对路径/TracePocket`。一次只加载一份插件。若使用 Pi 压缩包，解包后把 package 目录作为安装路径。

请在同一会话中运行批准的长测试命令，pytest 可用 `-rA` 输出明细。编号来自真实预览。用 `/az-failures 1` 看失败分组，`/az-check 1 test_api.py::test_login` 核对单项。记录过长可在编号前加 `--wide`。用 `/az-compare 1 2 test_api.py::test_logout` 核对同一个完整测试名的两次判定。仅当前分支最近的合格归档可用，跳过、缺失或不唯一均无法确认通过。用 `/az-unittest` 看最近一次可验证汇总。模型也可调用 `archive_query` 搜索或取回原文。

## DeepSeek Harness

使用 DSH 0.4.0-rc.1、Node ^24.22.3 或 >=26.13.1 和 pnpm。执行 `dsh plugin --profile demo add ./dist/dsh-tracepocket-0.2.0.tgz`，再用 `dsh --profile demo --dump-config` 确认新增的 tracepocket 层并重启对应配置。卸载用 `dsh plugin --profile demo remove dsh-tracepocket`。

本地直接调用 bash、read 或 grep 成功后，单块纯文本超过 8 KiB 且不大于 10 MiB 时，向模型提供 4 KiB 预览。用 `tracepocket_read` 传入 `{"artifact_id":1,"query":"AssertionError"}` 回查。不同 Agent 的归档隔离，空闲 30 分钟过期。最多同时服务六个 Agent，每个最多 32 MiB 或 256 条。保留原执行值，遇到其他策略替换时让行。上游已经裁掉的内容无法恢复。

插件运行本机程序，避免用于含有秘密的数据。归档失效时不会自行重跑命令。
