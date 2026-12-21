# Source and reproducibility

The scoped source export originates in AgentZip-LS. The preview TypeScript and tests are based on evaluation commit `5c9166de` and Track A commit `90aa7ae3`, with the previously tested fail-open Bash and daemon recovery changes applied. The launcher binds the real Pi executable and bundled daemon, verifies its SHA-256, enforces an ephemeral single session, and refuses unsupported options. It does not install itself into the user's global Pi configuration.

Build the daemon from the included Rust source with:

```sh
cargo build --locked --release --no-default-features --manifest-path rust/agentzip-rs/Cargo.toml --bin agentzip_pi_daemon
cargo test --locked --no-default-features --manifest-path rust/agentzip-rs/Cargo.toml
```

The binary preview was built from the Rust implementation at `d7291725`. A clean source export excludes paper materials, original logs, provider settings, credentials, and unrelated experiments.
