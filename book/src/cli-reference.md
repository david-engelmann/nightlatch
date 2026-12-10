# CLI Reference

Global flags `--headless`, `--format text|json`, `--state PATH`, and `--route keychain|passphrase` are accepted before any subcommand. Inspection and CI commands such as `doctor`, `explain`, `exec`, `mcp`, `mcp-config`, and `completions` run directly at top level.

## Global flags

| Flag | Values | Purpose |
| --- | --- | --- |
| `--state PATH` | File path | Vault envelope or active GitHub run ledger path |
| `--route ROUTE` | `keychain`, `passphrase` | Custody route when creating or adopting a store |
| `--headless` | Flag | Disable TTY prompts and refuse keychain custody (`exit 3` if interaction is needed) |
| `--format FMT` | `text`, `json` | Emit human-readable stderr lines (`text`) or `{"error":{"code":...,"message":...}}` envelopes (`json`) |

## Subcommands

| Subcommand | Purpose | Secret exposure | Typical exit codes |
| --- | --- | --- | --- |
| `enroll` | Register a named credential from `--value-file` | None | `0`, `1`, `2`, `3` |
| `status` | Non-secret store route and credential metadata | None | `0`, `1`, `2`, `3` |
| `grant` | Mint a short-lived scoped bearer token | Token once to caller | `0`, `1`, `2`, `3` |
| `redeem` | Verify scope and TTL to emit secret for wrapper use | Secret on stdout only | `0`, `1`, `2`, `3` |
| `exec` | Retrieve or mint a scoped secret into child env and run command | Child env var only (`PR_SET_DUMPABLE=0` on Linux) | `0`..`7` or child exit |
| `revoke` | End a single grant by identifier | None | `0`, `1`, `2`, `3` |
| `cutoff` | End all active vault grants and GitHub App run tokens for a run ID | None | `0`..`5`, `7` |
| `rotate` | Replace a credential under a new identifier | None | `0`, `1`, `2`, `3` |
| `replace` | Update secret and scopes under existing name | None | `0`, `1`, `2`, `3` |
| `retire` | Remove a credential from future grants | None | `0`, `1`, `2`, `3` |
| `rekey` | Rotate key custody route or passphrase | None | `0`, `1`, `2`, `3` |
| `audit` | Print non-secret append-only audit events | None | `0`, `1`, `2`, `3` |
| `doctor` | Inspect file permissions, format, route, and counts | None | `0`, `1`, `2` |
| `explain` | Dry-run token hash and scope verdict report | None | `0`, `1`, `2`, `3` |
| `mcp` | Serve non-secret JSON-RPC 2.0 MCP tools on stdio | None | `0`, `2` |
| `mcp-config` | Emit client MCP JSON for `claude-code`, `codex`, `cursor` | None | `0`, `2` |
| `completions` | Emit shell completions for `bash`, `zsh`, `fish`, `powershell` | None | `0`, `2` |

## Documented exit codes and JSON error codes

| Exit code | JSON `error.code` | Condition |
| --- | --- | --- |
| `0` | None | Command succeeded (or child process exited `0` under `exec`) |
| `1` | `refusal`, `redeem_refused`, `corrupt`, `permission_denied` | Broker refusal, bad state permissions, corrupt store, or upstream `404` |
| `2` | `caller_error`, `io_error` | Invalid flags, bad `--value-file`, invalid URL, or local filesystem failure |
| `3` | `interaction_required` | `--headless` met keychain custody or unset `NIGHTLATCH_PASSPHRASE` |
| `4` | `upstream_unavailable` | Doppler or GitHub API unreachable, timed out, or returned `5xx` |
| `5` | `upstream_auth_failed` | Upstream Doppler token, GitHub App JWT, or KMS signer rejected (`401`/`403`) |
| `6` | `scope_denied` | Missing or invalid `--repo` / `--permission` narrowing, or upstream `403`/`422` scope refusal |
| `7` | `feature_unavailable` | HTTPS request or `--source github-app` invoked on a build without feature `rs256` |

Pre-built release archives enable `rs256` for HTTPS Doppler and GitHub App endpoints. Default source builds omit TLS and asymmetric crates unless compiled with `--features rs256`.

## Usage examples

```sh
nightlatch --version
nightlatch doctor --state vault.json
nightlatch explain --state vault.json --token "$TOKEN" --scope artifacts:read --pretty
nightlatch --headless --format json exec --source doppler --doppler-token-file /run/secrets/doppler --project app --config ci --secret API_KEY --env API_KEY -- ./run-step
nightlatch mcp-config claude-code
nightlatch completions zsh
```
