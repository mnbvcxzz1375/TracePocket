# TracePocket

[English](README.md) · [安装与卸载](docs/guide.zh-CN.md) · [实验数据与计价](docs/evaluation.md)

**测试失败总数没变，失败的用例却换了。** TracePocket 把长输出留在本地，给模型一份短预览。想复核时，用测试名找到原行，或者对照两次运行。

![原来登录失败，改动后变成退出登录失败](assets/overview-detail.zh-CN.svg)

[观看 47 秒竖屏演示](assets/demo/TracePocket-Douyin.mp4) · [中文字幕](assets/demo/TracePocket-zh.srt) · [双端验收](docs/validation.md)

## 试一次

使用 Node 24.22.3+、Rust、Cargo、C 工具链及 Git。Pi 需要 Bash 和 ripgrep。先在仓库根目录构建，安装代码不会替你下载可执行文件。

```sh
git clone https://github.com/mnbvcxzz1375/TracePocket.git
cd TracePocket
npm ci --ignore-scripts
npm run pack:plugins
```

- **Pi**　运行 `pi -ne -e ./pi_extension/agentzip-truncation/diagnostics.ts` 试用，或 `pi install -l ./` 注册到当前项目。诊断入口选择关联预览。原始 `index.ts` 的默认选择器仍为 BM25。
- **DeepSeek Harness**　运行 `dsh plugin --profile demo add ./dist/dsh-tracepocket-0.2.0.tgz`，重启该配置。用 `tracepocket_read` 回查保留的文本。DSH 没有 Pi 的斜杠命令。

## 在 Pi 里找到那一行

运行你批准的长测试命令，记下返回里的归档编号。示例取自实际运行的演示夹具。

```text
/az-check 1 test_api.py::test_login
/az-compare 1 2 test_api.py::test_logout

artifact_id=1 L46 PASSED → artifact_id=2 L2647 FAILED
```

控制台直接查归档，不调用模型，也不重跑测试。还可用 `/az-failures 1` 汇总 pytest 失败，或用 `/az-unittest` 查看最近一份可核验的 unittest 汇总。短日志通常不生成归档。

## 输入量能省多少

![17 份日志，原版与插件均答对，累计输入少 82.1%](assets/overview.zh-CN.svg)

在能放入原版上下文的 17 份 Django 日志上，Qwen3.5-27B 的累计输入由 419,147 降至 75,175，调用由 51 增至 53。原版和插件的预览预算不同。前缀缓存已关闭。

另用 OpenCode 适配器对照同为 4 KiB 的 BM25 与新版汇总选段。27B 都答对 23/24，调用 74→70。DeepSeek Flash 的缓存读取和未缓存输入都下降，但答对数从 23 降至 22。按示例单价折算，两组约 0.01064 与 0.00892 美元。此为情景估算，不能视为实付金额或等质量降价。详见[每次实验的缓存、生成和推理分量](docs/evaluation.md)。

## 适用范围

归档有容量与生命周期限制。脱敏是尽力而为，请避免处理机密。两端都不会替你自动修复文件。写入前验证需另接有权限的隔离运行器。[原理](docs/mechanism.md) · [许可范围](LICENSING.md)
