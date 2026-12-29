# Package checks / 双端验收

Date: 2026-12-29. Source snapshot: `c023b66`. These checks validate package installation and tool behavior. The paired model measurements are [separate](evaluation.md).

| Host | Independent Debian 13 x64 VM, Node 24.24.0 | Windows x64 |
|---|---|---|
| Pi 1.5.1 | Packed Bash fixture returned 4,087 bytes. Literal readback passed. CLI installation and RPC command discovery found all four commands. | Packed fixture and command registration passed. |
| DSH 0.4.0-rc.1 | Packed native registry returned 3,853 bytes. Readback and cross-agent isolation passed. CLI add and configuration dump succeeded. | Native registry, agent isolation, package installation and configuration dump passed. |

Both Linux packages were retested in a fresh temporary directory after correcting the Pi host peer declarations. All four checksum entries passed. Pi emitted no dependency warning. No daemon or temporary archive remained after normal shutdown. The DSH registry test uses a fixture tool. It does not call a model or exercise a complete interactive agent loop. The VM used isolated working directories and profiles. A separate network namespace was unavailable.

The Linux tarball hashes for this run identify the tested builds. Native rebuilds may differ.

```text
1b80e7b8dbb8fb69d0c8dbebff00291616fb85388bb641aebb7955e3705aeb00  tracepocket-pi-0.2.0.tgz
336e9d7079910a433b3007160a65cab07284973dc3649578b2384d72c69678c1  dsh-tracepocket-0.2.0.tgz
```

独立 Debian 虚拟机验证了两份最终包。Pi 返回 4,087 字节预览，实际 CLI 识别四条命令。DSH 返回 3,853 字节预览，跨 Agent 回查隔离、安装与配置发现通过。复验时 Pi 的 TypeBox 警告已消失。这里没有调用模型，没有验证 DSH 的完整交互式对话，也没有把安装验收作为任务成功率。

## Repeat the smoke tests

Build the packages first. From the repo root, copy the two tarballs and the two smoke scripts to a fresh folder, then run the commands below there. In the DSH script switch the source import `../dsh/index.mjs` to `dsh-tracepocket` for the packed build. Use Node 24.22.3 or a newer 24.x.

```sh
npm init -y
npm install --ignore-scripts --no-audit --no-fund ./tracepocket-pi-0.2.0.tgz ./dsh-tracepocket-0.2.0.tgz @earendil-works/pi-coding-agent@1.5.1 @deepseek-ai/dsh-tools@0.4.0-rc.1 @deepseek-ai/dsh-tool-registry-native@0.4.0-rc.1 @deepseek-ai/cordis@~4.3.0
node packed-pi.mjs
node --test dsh.test.mjs
```

The two scripts are [packed-pi.mjs](../test/packed-pi.mjs) and [dsh.test.mjs](../test/dsh.test.mjs). Use disposable profiles for discovery checks. No model credentials are required.

## Git install checks / GitHub 直装验收

On Windows x64, fresh Pi and DSH profiles installed Git revision `6c53892`. Pi 1.5.1 discovered four commands via RPC. The installed extension returned a 4,087-byte preview and retrieved the requested literal. The DSH 0.4.0-rc.1 CLI and the `pnpm dsh` form in a project with the CLI available both added the bundle to separate `web` profiles. Both configuration dumps showed the layer. The installed DSH entry passed the native registry fixture and cross-agent isolation check. Removing the plugin preserved the base and web layers. Node 24.22.3 ran the plugin checks. The Pi install's npm subprocess used Node 24.17.0 and emitted an engine warning.

Windows x64 已完成两端 GitHub 直装验收。Linux x64 随仓库提供的程序与上面 Debian 虚拟机验收包内的程序逐字节相同，本轮未在 Linux 上复测 Git 直装。尚未验证完整 DSH 模型对话。
