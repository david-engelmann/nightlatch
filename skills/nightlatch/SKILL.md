---
name: nightlatch
description: Inspect encrypted nightlatch-envelope/1 capability vaults, diagnose Unix 0600 and keychain readiness, explain grant eligibility without exposing secrets, and cut off compromised agent runs. Use when auditing grant state, validating store permissions, or terminating active tokens for a run.
---

# nightlatch

`nightlatch` is a local capability secrets broker sealed inside `nightlatch-envelope/1` envelopes (`XChaCha20-Poly1305` under OS Keychain or `Argon2id` passphrase custody). All diagnostic commands and MCP tools keep credential plaintext, raw tokens, and token hashes out of output.

## Requirements

Check that the `nightlatch` binary is on `PATH`.

```sh
nightlatch --version
```

If missing, install from Crates.io (`cargo install nightlatch --locked`).

## Verify runtime custody and vault permissions

Run `doctor` to inspect platform keychain reachability, whether `NIGHTLATCH_PASSPHRASE` stands set, and Unix `0600` owner-only permissions plus `nightlatch-envelope/1` header metadata without decrypting secrets.

```sh
nightlatch doctor --state vault.json --json
```

## Explain grant and token eligibility read-only

Run `explain` to inspect why a grant id or capability token is `live`, `expired`, `revoked`, `scope mismatch`, or `unknown token` without modifying disk state or printing any secret value or token hash.

```sh
nightlatch explain --state vault.json --grant-id GRANT_ID --scope bucket:read --pretty
```

## MCP tools

When running through `nightlatch mcp`, five strictly non-secret tools are exposed over JSON-RPC 2.0 stdio (`redeem` and plaintext `enroll` are intentionally absent).

- `nightlatch_doctor` checks keychain availability, `0600` permissions, and `nightlatch-envelope/1` header fields.
- `nightlatch_status` returns the non-secret `StoreStatus` summary of credentials, grants, and audit count.
- `nightlatch_list_grants` lists grant metadata filtered by optional `run_id` and `status`.
- `nightlatch_explain` evaluates `grant_id` and `scope` eligibility without echoing secrets or token hashes (`--token` remains local CLI only).
- `nightlatch_cutoff` ends every live grant tagged with `run_id`.
