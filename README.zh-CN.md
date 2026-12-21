# TracePocket

[English](README.md) · [安装与验收](docs/guide.zh-CN.md) · [实验口径](docs/evaluation.md)

**工具输出很长，不必整段塞给模型；需要哪一行，就回读哪一段。**

![TracePocket：工具输出生成短预览，原文存于本地归档，Pi 可按需回读证据窗口](assets/overview-detail.zh-CN.svg)

TracePocket 是 AgentZip-LS 可回读工具输出插件的发布名。Pi 遇到过长的 Bash、read 或 grep 输出时，只把短预览交给模型。需要精确证据时，用 `archive_query` 从本地归档取回匹配的片段。短输出走 Pi 原路径。归档有大小上限和脱敏规则，不等于任意输出的逐字备份。

| 运行环境 | 当前状态 |
|---|---|
| Linux x86-64，Pi 1.10.0 | 单次会话预览版 |
| DeepSeek Harness（DSH） | 本版未提供 |
| macOS / Windows 的 Pi 启动器 | 本版不支持 |

查询字段、字节预算和失败回退见[机制说明](docs/mechanism.md)。

## 快速上手

从 [Releases](https://github.com/mnbvcxzz1375/TracePocket/releases) 下载压缩包和校验文件，需要 Pi **1.10.0**、Node **22.19+**、Bash 和 ripgrep。

```sh
sha256sum -c SHA256SUMS
tar -xzf tracepocket-pi-0.1.0-preview.1-linux-x64.tar.gz
node tracepocket-pi/run-preview.mjs
```

## 适合什么时候用？

长程代码任务、CI 故障定位、编译与测试日志、一次性诊断输出。尤其适合日志很长、后续还要核对原始证据、但不想再执行同一命令的情况。建议先在 Linux x86-64、Pi 1.10.0、单次会话中用非机密日志试用。

## 有哪些实测结果？

- **32K、同一道合成 CI 任务、两个模型变体**：原生和插件都答对，服务端回报的累计输入由 **104,077 降到 28,278 tokens（−72.8%）**。
- 单次在线验收中，Bash 只跑一次，模型通过 `archive_query` 找回首屏没有的原始证据行。

这些结果不代表普遍提速、降低账单或提升准确率。完整口径见[实验说明](docs/evaluation.md)。单次会话结束后不支持按旧 ID 回读；请先用不含机密的日志验证。

## 许可

原有 MIT 源码和已发布的 Pi 启动器保留原许可，第三方声明也不变。新增原创文件中，明确标注的原生适配器入口、包与插件清单以及部分文档和图稿，单独适用源码可见的 MITNC-1.0 许可。详见[逐文件许可范围](LICENSING.md)。
