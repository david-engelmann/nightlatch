# Wire Formats and CLI Reference

## Permanent wire format tags

Nightlatch uses `"nightlatch-envelope/1"` for the outer AEAD envelope, `"nightlatch-state/1"` for the sealed inner state document, `"nightlatch-doctor/1"` for non-secret health inspection output, and `"nightlatch-explain/1"` for dry-run token and grant eligibility reports.

## CLI subcommands

```sh
nightlatch --version
nightlatch doctor --state <path>
nightlatch explain --state <path> (--token <hex> | --grant-id <id>) [--scope <res:act>] [--pretty]
nightlatch mcp
nightlatch mcp-config <claude-code|codex|cursor>
nightlatch completions <bash|zsh|fish|powershell>
nightlatch --state <path> [--route keychain|passphrase] enroll --name <id> --value-file <file> --scope <res:act> [...]
nightlatch --state <path> grant --credential <id> --scope <res:act> --ttl <1..86400> [--run <run-id>]
nightlatch --state <path> redeem --token <hex> --scope <res:act>
nightlatch --state <path> revoke --grant <grant-id>
nightlatch --state <path> cutoff --run <run-id>
nightlatch --state <path> rotate --name <id> --new-name <id2> --value-file <file> --scope <res:act> [...]
nightlatch --state <path> replace --name <id> --value-file <file> --scope <res:act> [...]
nightlatch --state <path> retire --name <id>
nightlatch --state <path> status
nightlatch --state <path> rekey --to-route <keychain|passphrase>
nightlatch --state <path> audit
```
