# Nightlatch Operator Handbook

Nightlatch (`v0.5.0`) is an encrypted local capability secrets broker for autonomous agents, shipped as a standalone Rust library and single-binary CLI.

Operators enroll credentials once from files into a `nightlatch-envelope/1` store sealed with `XChaCha20-Poly1305` under OS Keychain or `Argon2id` passphrase custody, mint short-lived scoped capability tokens (`1..86400` seconds), inspect stores and grants without leaking secrets via `doctor` and `explain`, expose non-secret metadata over `nightlatch mcp`, and revoke an active agent run in one command.

## Install in one command

```sh
cargo install nightlatch
cargo binstall nightlatch
curl -fsSL https://raw.githubusercontent.com/david-engelmann/nightlatch/v0.5.0/install.sh | sh
```

Windows PowerShell

```powershell
powershell -ExecutionPolicy Bypass -Command "irm https://raw.githubusercontent.com/david-engelmann/nightlatch/v0.5.0/install.ps1 | iex"
```

## Quick links

- [Quickstart and Installation](./quickstart.md) for platform installers, Homebrew, Windows PowerShell, and first vault setup.
- [Operator Guide](./guide.md) for custody routes, scope design, `redeem_wrapper.py`, rotation, rekey, and run cutoff.
- [Architecture and Guarantees](./architecture.md) for AEAD header authentication, Unix `0600` enforcement, memory zeroization, and route-bound key custody.
- [Custody and Envelope Encryption](./custody-and-envelope.md) for `Keychain` versus `Argon2id` parameters and atomic `rekey`.
- [Wire Formats and Schemas](./formats.md) for `nightlatch-envelope/1` and `nightlatch-state/1`.
- [CLI Reference](./cli-reference.md) for every subcommand including `exec`, `--headless`, `--format`, `doctor`, `explain`, `mcp`, `mcp-config`, and `completions` alongside exit codes `0` through `7`.
- [MCP Server and AI Client Plugins](./mcp-and-plugins.md) for non-secret MCP JSON-RPC tools, Claude Code, Codex, Cursor, and hook examples.
- [Shell Completions and Agent Integration](./integration.md) for shell completions and wrapper scripts.
- [Composing with the Defense Stack](./compose.md) for pairing `nightlatch` with `ironpost`, `arvin`, and `mayflybox`.
- [Benchmarks and Performance](./benchmarks.md) for release-build timings and measurement methodology.
- [Security Model and Verification](./security.md) for threat boundaries, archive verification, and vulnerability reporting.
