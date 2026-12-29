# TracePocket

[简体中文](README.zh-CN.md) · [Install and remove](docs/guide.md) · [Measurements and pricing](docs/evaluation.md)

**One failure before the patch. One after. Did the same test fail?** TracePocket keeps long tool output locally and sends a short preview to the model. Look up the exact line or compare a named test across runs.

![Pi shows that login recovered while logout broke](assets/overview-detail.svg)

[Watch the 51-second demo on context usage](assets/demo/TracePocket-YouTube.mp4) · [Captions](assets/demo/TracePocket-en.srt) · [Package checks](docs/validation.md)

## Install from GitHub

Choose one command for your client. TracePocket includes native programs for Windows x64 and Linux x64 (glibc 2.30+). Review the source before installing. No local Rust build is needed on these platforms.

Tested with Pi 1.5.1 and DSH 0.4.0-rc.1. Use Node 24.22.3 or later in the 24.x line. [Versions, source builds and removal](docs/guide.md)

**Pi** (requires Git, npm, Bash and ripgrep)

```sh
pi install git:github.com/mnbvcxzz1375/TracePocket
```

**DeepSeek Harness** (requires pnpm, replace `web` with your active profile)

```sh
dsh plugin --profile web add github:mnbvcxzz1375/TracePocket
```

If you launch Harness with `pnpm dsh` from its source checkout, use this form instead.

```sh
pnpm dsh plugin --profile web add github:mnbvcxzz1375/TracePocket
```

Restart the client or profile. Check `pi list` for the Git source or `dsh --profile web --dump-config` for the `dsh-tracepocket` layer. DSH uses `tracepocket_read`. The slash commands below are specific to Pi.

## Find the line in Pi

Run an approved test suite. Use the archive IDs printed in its previews. Here is an excerpt from two runs of a small demo fixture.

```text
/az-check 1 test_api.py::test_login
/az-compare 1 2 test_api.py::test_logout

artifact_id=1 L46 PASSED → artifact_id=2 L2647 FAILED
```

These local commands make no extra model calls and never rerun the suite. Try `/az-failures 1` for pytest groups or `/az-unittest` for the latest verifiable unittest summary. Short outputs usually have no archive.

## How much input did it save?

![17 correct answers each, 82.1 percent less input with prefix caching off](assets/overview.svg)

On 17 Django logs that fit the stock context budget, Qwen3.5-27B input fell from 419,147 to 75,175 tokens. Calls rose from 51 to 53. The preview budgets differed and prefix caching was off.

A separate OpenCode adapter compared BM25 and the current summary selector at the same 4 KiB limit. Qwen scored 23/24 in both arms with 74 → 70 calls. On DeepSeek Flash, both cached and uncached input fell, but the score slipped from 23 to 22. Illustrative token costs were $0.01064 and $0.00892 across 24 tasks. This is neither a measured bill nor an equal-quality discount. [Inspect the cache, output and reasoning breakdown](docs/evaluation.md).

## Scope

Archives have size and lifetime limits. Redaction is best effort. Keep confidential material out. Neither entry point automatically edits your project. Pre-write verification requires a separately authorized host with an isolated runner. [How it works](docs/mechanism.md) · [Licensing scope](LICENSING.md)
