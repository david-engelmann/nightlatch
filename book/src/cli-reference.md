# CLI Reference

Global options such as `--state` and `--route` are accepted before the subcommand, while `doctor`, `explain`, `mcp`, `mcp-config`, and `completions` can also be invoked directly at top level.

## Subcommands

| Subcommand | Purpose | Secret exposure | Typical exit codes |
| --- | --- | --- | --- |
| `enroll` | Register a named credential from `--value-file` | None | `0`, `1` |
| `status` | Non-secret store route and credential metadata | None | `0`, `1` |
| `grant` | Mint a short-lived scoped bearer token | Token once to caller | `0`, `1` |
| `redeem` | Verify scope and TTL to emit secret for wrapper use | Secret on stdout only | `0`, `1` |
| `revoke` | End a single grant by identifier | None | `0`, `1` |
| `cutoff` | End all active grants for a run identifier | None | `0`, `1` |
| `rotate` | Replace a credential under a new identifier | None | `0`, `1` |
| `replace` | Update secret and scopes under existing name | None | `0`, `1` |
| `retire` | Remove a credential from future grants | None | `0`, `1` |
| `rekey` | Rotate key custody route or passphrase | None | `0`, `1` |
| `audit` | Print non-secret append-only audit events | None | `0`, `1` |
| `doctor` | Inspect file permissions, format, route, and counts | None | `0`, `1` |
| `explain` | Dry-run token hash and scope verdict report | None | `0`, `1`, `2` |
| `mcp` | Serve non-secret JSON-RPC 2.0 MCP tools on stdio | None | `0`, `2` |
| `mcp-config` | Emit client MCP JSON for `claude-code`, `codex`, `cursor` | None | `0`, `2` |
| `completions` | Emit shell completions for `bash`, `zsh`, `fish`, `powershell` | None | `0`, `2` |

## Usage examples

```sh
nightlatch --version
nightlatch doctor --state vault.json
nightlatch explain --state vault.json --token "$TOKEN" --scope artifacts:read --pretty
nightlatch mcp-config claude-code
nightlatch completions zsh
```
