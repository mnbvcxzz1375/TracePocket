# Install and verify

[中文](guide.zh-CN.md) · [Build and tests](source.md)

## Direct Git install

[Choose the command for your host](../README.md#install-from-github). Use `dsh` in an ordinary terminal. Use `pnpm dsh` in a pnpm project that provides that command, such as the [Harness source checkout](https://deepseek-harness.github.io/deepseek-harness/en/develop/basic/publish). The pnpm form requires a project manifest. Use the same profile for install, verification and removal. The examples use `web`.

- [Pi](https://pi.dev/docs/latest/packages) installs for the user by default. For a trusted project only, use `pi install -l git:github.com/mnbvcxzz1375/TracePocket`. Restart or run `/reload`. Remove with `pi remove git:github.com/mnbvcxzz1375/TracePocket`, adding `-l` for a project install.
- DSH requires `0.4.0-rc.1`, Node `^24.22.3 || >=26.13.1` and pnpm. Remove with `dsh plugin --profile web remove dsh-tracepocket`. Restart the affected profile after changes.
- Direct installs use prebuilt Windows x64 or Linux x64 (glibc 2.30+) programs. The launcher checks SHA-256 against the bundled manifest before starting a prebuild. This checks file integrity. You still need to trust the source. Remove older copies before switching install methods.
- To pin the tested revision, append `@6c53892445a9deb971309c42205d94e2691e370a` to the Pi source or `#6c53892445a9deb971309c42205d94e2691e370a` to the DSH source.

## Build from source

For other architectures or local builds, clone the repository and enter its directory. You can also use this path to produce platform-specific offline packages.

```sh
git clone https://github.com/mnbvcxzz1375/TracePocket.git
cd TracePocket
```

From a trusted checkout on the intended machine, install Node 24.22.3+, npm, Rust stable, Cargo and a C toolchain. On Windows use MSVC Build Tools. Run `npm ci --ignore-scripts` then `npm run pack:plugins`. No release download is needed. The two packages are built for the local OS and CPU. Check the hashes in `dist/SHA256SUMS`.

## Pi

Tested against Pi 1.5.1. Install Bash and ripgrep. For one session run `pi -ne -e ./pi_extension/agentzip-truncation/diagnostics.ts`. To use the package from a different project, change to that project and run `pi install -l /absolute/path/to/TracePocket`. Keep the checkout in place. Restart Pi. Remove with `pi remove -l /absolute/path/to/TracePocket`. Do not load two copies at once. For a packed build, unpack the Pi tgz and point Pi at that folder.

Run an approved long pytest suite with `-rA`. Use the actual archive ID and complete printed name. `/az-failures 1` groups failures. `/az-check 1 test_api.py::test_login` checks a verdict. Add `--wide` before the ID for 8 KiB. `/az-compare 1 2 test_api.py::test_logout` checks both verdict lines. Only recent captures in this branch qualify. Missing, ambiguous, or skipped results cannot establish a pass. `/az-unittest` checks one current summary. The model can also call `archive_query` for literal lookup and ranges. Keep all commands in one session.

## DeepSeek Harness

Use DSH 0.4.0-rc.1 with Node ^24.22.3 or >=26.13.1 and pnpm. Run `dsh plugin --profile demo add ./dist/dsh-tracepocket-0.2.0.tgz`, then `dsh --profile demo --dump-config` and check for the tracepocket layer. Restart your chosen profile. To remove, run `dsh plugin --profile demo remove dsh-tracepocket`.

Eligible local, direct, successful single-text results from bash, read or grep above 8 KiB and up to 10 MiB get a 4 KiB model preview. Use `tracepocket_read` with `{"artifact_id":1,"query":"AssertionError"}`. Each agent has separate storage, expiring after 30 idle minutes. Six active agents, 32 MiB or 256 records per agent. Ineligible results and earlier policy replacements pass through. The original execution value is unchanged. This adapter only sees the content DSH provides, so it cannot recover upstream omissions.

Both plugins run local native code. Do not use them on secrets. Missing archives are never permission to repeat a command.
