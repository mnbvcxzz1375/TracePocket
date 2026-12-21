<!-- SPDX-License-Identifier: LicenseRef-MITNC-1.0 -->
# Native plugin preview / 原生插件预览

These are source installs for **Linux x86-64**, validated on a cloud VM with Pi 1.10.0, DSH 0.3.0-rc.4, and Node 24.24.0. No new GitHub Release or npm package is required. The earlier Pi launcher remains a separate preview.

两个插件均可直接从源码安装，无需新的 Release 或 npm 发布。本次验收环境为 Linux x86-64、Pi 1.10.0、DSH 0.3.0-rc.4、Node 24.24.0；旧版 Pi 启动器仍可独立使用。

## Installation / 安装

Clone this preview branch. Download and verify the existing [Linux x86-64 daemon archive and SHA256SUMS](https://github.com/mnbvcxzz1375/TracePocket/releases/tag/v0.1.0-preview.1), then extract it. Set `AGENTZIP_DAEMON_BIN` to the **absolute** executable path of `bin/linux-x64/agentzip_pi_daemon`. Opt in per command; installing either package does not change output handling on its own.

克隆预览分支，下载并校验上面已有发布中的 Linux 后端压缩包。解压后将 `AGENTZIP_DAEMON_BIN` 指向后端可执行文件的绝对路径。安装本身不会启用日志处理；只在指定命令中启用。

From the checkout / 在项目目录：

```sh
pi install .
TRACEPOCKET_ENABLE=1 AGENTZIP_DAEMON_BIN=/absolute/path/to/agentzip_pi_daemon pi --no-session
pi remove .
```

Use a fresh, non-persistent Pi session. Look up an `artifact_id` using `archive_query`.

Pi 仅在新的 `--no-session` 会话使用；回读时把预览中的 `artifact_id` 传给 `archive_query`。

For DSH, create a **new** profile (do not overwrite an existing profile) and add the plugin directory:

```sh
dsh --profile tracepocket-preview --from-default-profile headless --dump-config
dsh plugin --profile tracepocket-preview add ./dsh
TRACEPOCKET_ENABLE=1 AGENTZIP_DAEMON_BIN=/absolute/path/to/agentzip_pi_daemon \
  dsh --profile tracepocket-preview "Run the local build and recover the original diagnostic line"
dsh plugin --profile tracepocket-preview remove tracepocket-dsh
```

Configure your usual provider in that profile before running. DSH uses `tracepocket_archive_query` with the returned `archive_handle` and a literal clue. This adapter does not change DSH's Bash sandbox. It only archives eligible local text returned by Bash (8–64 KiB, up to 12 artifacts per process); it skips output already replaced or truncated by the harness. It does not promise readback after process exit. Stock DSH already supports spilling long output to a file; this preview adds literal lookup and bounded excerpts, not the ability to save a log for the first time.

DSH 请使用新建的专用 profile，先配置已有的模型供应商。回读时把 `archive_handle` 和逐字线索传给 `tracepocket_archive_query`。仅处理符合条件的本地 Bash 文本（8–64 KiB，每进程至多 12 份），不改 Bash 沙箱，跳过已截断或被宿主替换的输出。退出进程后不保证能用旧句柄回读。DSH 自带长输出落盘，这里增加的是逐字定位和有上限的原文回填。

## Verified / 已验收

Both native CLIs installed, executed Bash once, retrieved a random line absent from the first preview, then uninstalled. A local scripted API drove three model requests per harness. The fixture's temporary archive was gone after each normal exit. This verifies integration, not whether a live model chooses the tool on its own, performance improvements, or comparative accuracy. DSH stores its own session records outside the TracePocket archive.

两套真实 CLI 均通过安装、一次 Bash 执行、回读首次预览没有的随机原文、卸载；正常退出后，测试用临时归档已清除。每套由本地脚本模拟 API 驱动三次请求，不能据此声称真实模型会主动回读、节省调用或提高准确率。DSH 自己的会话记录不属于 TracePocket 归档。

Reproduce with `python3 native/verify-pi.py . /path/to/pi /path/to/daemon` or `python3 native/verify-dsh.py . /path/to/dsh /path/to/daemon`. The DSH fixture uses an isolated profile and installs its local dependency links.
