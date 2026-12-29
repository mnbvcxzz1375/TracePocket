# Source and build

The plugin code comes from the isolated Pi workstream of AgentZip-LS. The package includes the byte-native Rust engine, TypeScript extension and DSH adapter. Build with `npm ci --ignore-scripts` and `npm run pack:plugins`. No Python runtime is needed by either plugin. Do not copy a native binary across operating systems or architectures. On Linux, use a compatible libc.

- `cargo test --locked --no-default-features --manifest-path rust/agentzip-rs/Cargo.toml`
- `npm test` after building, for the real DSH native tool registry with a fixture tool.
- `node --import ./pi_extension/agentzip-truncation/test/register-pi-resolver.mjs --test ./pi_extension/agentzip-truncation/test/*.test.mjs` with Pi installed globally and ripgrep on PATH.
- `python scripts/totals.py` for the paired measurements.

The packaging step writes both platform-specific archives and SHA256SUMS under dist. The compiled entry points use ESM and the bundled daemon. No install hook, registry publication, API key or account configuration is required for the build.
