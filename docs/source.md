# Source and build

The plugin code comes from the isolated Pi workstream of AgentZip-LS. The package includes the byte-native Rust engine, TypeScript extension and DSH adapter. Build with `npm ci --ignore-scripts` and `npm run pack:plugins`. No Python runtime is needed by either plugin. Do not copy a native binary across operating systems or architectures. On Linux, use a compatible libc.

- `cargo test --locked --no-default-features --manifest-path rust/agentzip-rs/Cargo.toml`
- `npm test` after building, for the real DSH native tool registry with a fixture tool.
- `node --import ./pi_extension/agentzip-truncation/test/register-pi-resolver.mjs --test ./pi_extension/agentzip-truncation/test/*.test.mjs` with Pi installed globally and ripgrep on PATH.
- `python scripts/totals.py` for the paired measurements.

The packaging step writes both platform-specific archives and SHA256SUMS under dist. The compiled entry points use ESM and the bundled daemon. No install hook, registry publication, API key or account configuration is required for the build.

## Maintaining direct Git installs

The root package exposes Pi's `diagnostics.ts` and a DSH bundle under the single package name `dsh-tracepocket`. The two optional offline packages retain their separate names. The Git install has no lifecycle hooks. A local Cargo build or an explicitly configured daemon takes precedence over the Git prebuild.

After changing the daemon or its dependencies, build the locked Rust binary on each target with `npm run build`. Copy it from `rust/agentzip-rs/target/release/` into `native/<platform>-<arch>/`. Remap local build paths with Rust's `--remap-path-prefix` before compiling. Check the provenance of both binaries and mark the Linux binary executable in Git. Run `npm run build:git` to regenerate the DSH entry and SHA-256 manifest. Run `npm run check:git` and `npm test`, then verify both hosts from a fresh checkout without a Cargo target directory. The integrity check does not prove which source produced a binary.
