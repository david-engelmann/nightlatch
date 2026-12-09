# MCP Server and AI Client Plugins

Nightlatch `v0.4.0` ships a local stdio Model Context Protocol (`nightlatch mcp`) server plus native manifests for Claude Code, OpenAI Codex, and Cursor.

## Strictly non-secret MCP tool surface

Every tool served by `nightlatch mcp` inspects health, status, grants, dry-run verdicts, or invokes emergency run cutoff. The server explicitly omits credential value enrollment and redemption so raw secrets never traverse JSON-RPC messages or LLM context windows.

| Tool name | Action | Mutable | Returns secret |
| --- | --- | --- | --- |
| `nightlatch_doctor` | Inspect state permissions, header format, route, KDF | No | Never |
| `nightlatch_status` | Summarize registered credentials and grant counts | No | Never |
| `nightlatch_list_grants` | List active and ended grant summaries without exposing secret values or token hashes | No | Never |
| `nightlatch_explain` | Evaluate `grant_id`, revocation, and scope without token input | No | Never |
| `nightlatch_cutoff` | Revoke every active grant associated with one run ID | Revocation only | Never |

## Client setup and plugin manifests

Print ready-to-paste client configuration JSON directly from the CLI.

```sh
nightlatch mcp-config claude-code
nightlatch mcp-config codex
nightlatch mcp-config cursor
```

Repository plugin manifests live at `.claude-plugin/plugin.json`, `.codex-plugin/plugin.json`, and `.cursor-plugin/plugin.json`, paired with `skills/nightlatch/SKILL.md` for agent operational playbooks and `examples/hooks/claude-pre-tool-use.py` plus `examples/hooks/shell-wrapper.sh` for hook enforcement.
