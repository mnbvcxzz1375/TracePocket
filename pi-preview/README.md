# Install, verify, and revert

1. Use Linux x86-64 (tested on Debian 13 / glibc 2.41); install Bash, ripgrep, and Node 22.19 or later. Use Pi 1.10.0. An isolated npm install is optional: in a separate test directory run `npm install --ignore-scripts @earendil-works/pi-coding-agent@1.10.0`. Do not copy provider keys or config into the tarball.
2. Verify the tarball with the release checksum and extract it. From a trusted test workspace run `node /absolute/path/tracepocket-pi/run-preview.mjs`. Set `AGENTZIP_PI_EXECUTABLE` to the absolute `node_modules/.bin/pi` path if needed.
3. On a synthetic long log, let Pi use Bash/read/grep and ask for the exact line containing a marker that was omitted from the preview. Use the returned artifact ID with `archive_query` in this same session. Inspect output in context; do not trust a model quote solely because it found a match.
4. Run the no-API smoke test: `python3 /absolute/path/tracepocket-pi/verify-offline-task.py /absolute/path/tracepocket-pi /absolute/path/to/pi`. It uses isolated config and a scripted localhost model to test plumbing, not model reasoning.
5. Stop the wrapper and use normal `pi` to revert. No global extension is required. Do not use resume or fork. Normal exit cleans the temporary archive; a crash or kill may leave files. A failure to archive Bash returns the Pi result without repeating the command.

Calibration is separate from archive readback. Set `AGENTZIP_CALIBRATED_COMPACTION=0` to disable it. This does not set a hard context limit. Guard all logs, including Pi-native fallback output, according to your policy. This preview is not a security boundary.
