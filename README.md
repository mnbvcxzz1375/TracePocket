# TracePocket

[简体中文](README.zh-CN.md) · [Install and verify](docs/guide.md) · [Evaluation](docs/evaluation.md)

**Keep long tool output out of the prompt without losing the lines you need.**

![TracePocket: tool output becomes a short preview; a local archive can return an exact window to Pi](assets/overview-detail.svg)

TracePocket is the release name for the reversible tool-output preview from AgentZip-LS. In Pi, it intercepts large Bash, read, and grep results, shows a bounded preview, and exposes `archive_query` for precise, in-session readback. Short output uses the normal Pi path. The local archive is size-limited and applies redaction rules, so this is not a byte-for-byte backup of arbitrary output.

| Integration | Status |
|---|---|
| Pi 1.10.0 on Linux x86-64 | Preview; one ephemeral session |
| DeepSeek Harness (DSH) | Not available in this release |
| macOS / Windows Pi launcher | Not supported in this release |

For the query fields, budgets, and fallback behavior, see [How it works](docs/mechanism.md).

## Quick start

Download the Linux x86-64 tarball and checksum from [Releases](https://github.com/mnbvcxzz1375/TracePocket/releases). Verify the checksum, extract it, and run:

```sh
sha256sum -c SHA256SUMS
tar -xzf tracepocket-pi-0.1.0-preview.1-linux-x64.tar.gz
node tracepocket-pi/run-preview.mjs
```

Requires an existing Pi **1.10.0**, Node **22.19+**, Bash, and ripgrep. See the [guide](docs/guide.md) for a local install, path override, offline smoke test, and removal.

## Where it fits

Use it in long-running coding sessions with large CI, build, test, or diagnostic output, especially when later steps need an exact line without rerunning the command. Start with non-confidential logs on Linux x86-64, Pi 1.10.0 and a single ephemeral session.

## What we measured

- In two matched, synthetic one-shot CI runs at **32K**, both stock Pi and the preview got the exact evidence right. Combined provider-reported input was **104,077 → 28,278 tokens (−72.8%)**. The same scenario was repeated with two model variants; this is not a general benchmark.
- The Linux preview passed one live synthetic check in which Bash ran once and the model recovered a line missing from the preview through `archive_query`.

See the [protocol and limitations](docs/evaluation.md). Do not use the preview with confidential logs until you independently validate its redaction and retention behavior.

## License

The existing MIT source and published Pi launcher keep their original licenses, including third-party notices. New original files marked MITNC-1.0, including the native adapter entry points, package and bundle manifests, and selected docs and artwork, are separately source-available under MITNC-1.0. See the [per-file licensing scope](LICENSING.md).
