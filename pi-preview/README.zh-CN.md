# 安装、验收与退出

1. 使用 Linux x86-64（验收机为 Debian 13 / glibc 2.41），准备 Bash、ripgrep、Node 22.19+ 和 Pi 1.10.0。可在隔离目录执行 `npm install --ignore-scripts @earendil-works/pi-coding-agent@1.10.0`。不要把模型密钥写入插件目录。
2. 校验 Release 压缩包，解压后在测试项目中运行 `node /绝对路径/tracepocket-pi/run-preview.mjs`。若 Pi 不在 PATH，把 `AGENTZIP_PI_EXECUTABLE` 指向其可执行文件的绝对路径。
3. 先用合成长日志：让 Pi 调用 Bash/read/grep，再追问一条首屏没显示的精确证据。使用同一会话中的归档 ID 调用 `archive_query`。
4. 离线验证：`python3 /绝对路径/tracepocket-pi/verify-offline-task.py /绝对路径/tracepocket-pi /绝对路径/pi`。测试用隔离配置和脚本控制的本地模型，无需 API 密钥，不代表模型推理能力。
5. 要恢复原生行为，退出启动器后直接使用 `pi`，不需要卸载全局扩展。不能 resume/fork；意外退出可能残留临时归档。Bash 归档失败时保留原输出，不会重跑命令。

可用 `AGENTZIP_CALIBRATED_COMPACTION=0` 关闭压缩保留校准，不影响查档功能。该预览版不提供硬上下文上限，也不是安全边界。
