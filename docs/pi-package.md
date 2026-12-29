# TracePocket for Pi

Local native build. Use Node 24.22.3+ and Pi 1.5.1. Pi supplies its runtime and TypeBox. Run `pi -ne -e ./runtime/core/index.mjs` for one session. Or install this directory with `pi install -l ./`. The package contains a platform-specific executable. Use only on a trusted machine.

Use `/az-failures 1`, `/az-check 1 tests/t.py::test_x`, `/az-compare 1 2 tests/t.py::test_x` and `/az-unittest` with actual archived IDs. The extension wraps bash, read and grep and uses temporary local storage. Redaction is best effort. Keep confidential logs out. No model account is included.
