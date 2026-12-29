# TracePocket for DeepSeek Harness

Native bundle for DSH 0.4.0-rc.1. Run `dsh plugin --profile demo add ./dsh-tracepocket-0.2.0.tgz` and restart the profile. Remove via `dsh plugin --profile demo remove dsh-tracepocket`.

The post-execution hook shortens eligible local, direct, single-text bash, read and grep successes. Use `tracepocket_read` with the returned artifact_id and query. Archives are isolated per live agent. Calls without agent identity, remote and nested operations, errors, multipart content and other plugins' replacement decisions pass through. No global settings change. Redaction is best effort. Do not process secrets.
