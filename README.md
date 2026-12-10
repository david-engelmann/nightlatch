<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/nightlatch-lockup-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/media/nightlatch-lockup-light.svg">
  <img alt="nightlatch sealed credential broker for autonomous agents" src="docs/media/nightlatch-lockup-dark.svg" width="100%">
</picture>

<br/>

[![CI](https://github.com/david-engelmann/nightlatch/actions/workflows/ci.yml/badge.svg)](https://github.com/david-engelmann/nightlatch/actions/workflows/ci.yml)
[![Portability](https://github.com/david-engelmann/nightlatch/actions/workflows/portability.yml/badge.svg)](https://github.com/david-engelmann/nightlatch/actions/workflows/portability.yml)
[![Crates.io](https://img.shields.io/crates/v/nightlatch)](https://crates.io/crates/nightlatch)
[![Docs.rs](https://img.shields.io/docsrs/nightlatch)](https://docs.rs/nightlatch)
[![Handbook](https://img.shields.io/badge/handbook-mdBook-blue)](https://david-engelmann.github.io/nightlatch/)
[![Release v0.5.0](https://img.shields.io/github/v/release/david-engelmann/nightlatch)](https://github.com/david-engelmann/nightlatch/releases/tag/v0.5.0)
[![Rust 1.91+](https://img.shields.io/badge/rust-1.91%2B-orange.svg)](https://www.rust-lang.org)
[![License MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Credentials stay sealed in OS Keychain or `Argon2id` storage, never enter the prompt or stdout logs, and sever in one `cutoff` command.**

[Install](#install) · [Quickstart](#quickstart) · [Architecture](#architecture) · [Live Demo](#live-demo) · [MCP and Plugins](#mcp-server-and-ai-client-plugins) · [Usage](#usage) · [Guides and examples](#guides-and-examples) · [Operator Guide](docs/GUIDE.md) · [Contributing](CONTRIBUTING.md) · [Contract](CONTRACT.md)

<br/>

![nightlatch overview](docs/assets/hero.svg)

</div>

---

An agent session can run a remote command without ever seeing the raw API token that unlocks it.

Nightlatch is a standalone Rust capability secrets broker. Credentials enroll once from disk into a `nightlatch-envelope/1` vault encrypted with `XChaCha20-Poly1305` under either your operating system keychain or a memory-hard `Argon2id` passphrase (`64 MiB`, `t=3`, `p=1`). Every agent run receives a short-lived, single-scope bearer token (`1` to `86400` seconds) that records only its `SHA-256` digest inside the vault. At invocation time `examples/redeem_wrapper.py` (or a child wrapper) checks the exact scope, injects the decrypted secret straight into the child process environment, scrubs all `NIGHTLATCH_*` broker variables, and keeps secrets out of wrapper stdout and process arguments while the child command handles its own output. One `nightlatch cutoff --run <run-id>` immediately invalidates every active token belonging to a misbehaving run.

## Live Demo

![nightlatch CLI live demo](docs/media/demo.gif)

Measured against a release build with `cargo run --release --locked --example bench` using runtime ephemeral keys generated via `getrandom`.

| Operation | Median latency | Throughput | Notes |
| --- | --- | --- | --- |
| `envelope parse + open` | `1.9 us/op` | `527,828 ops/s` | Parse header, verify AAD, unseal `XChaCha20-Poly1305` |
| `envelope seal` | `2.6 us/op` | `383,608 ops/s` | Seal `nightlatch-envelope/1` with 24-byte random nonce |
| `vault status` | `42.7 us/op` | `23,395 ops/s` | In-memory keychain custody inspection |
| `vault redeem` | `11.5 ms/op` | `86.7 ops/s` | Scoped grant validation, unseal, and atomic log append |
| `argon2id derive_key` | `85.0 ms/op` | `11.8 ops/s` | `64 MiB` memory, `t=3`, one cost per passphrase unlock |

## Why nightlatch exists

| Property | Nightlatch guarantee | Verification evidence |
| --- | --- | --- |
| Secret isolation | Raw secret values and tokens never enter status JSON, `audit`, `doctor`, `explain`, or `mcp` output | Tested across `DK-1` to `DK-39` |
| Tamper detection | Envelope header binds `payload`, `route`, `store`, and `kdf` as `XChaCha20-Poly1305` AAD | Bit-flip and swap pins |
| Permission gate | Refuses any existing Unix state file with group or world access (`mode & 0o077 != 0`) | `0o644` refusal pins |
| Instant run kill | `cutoff --run <id>` terminates every live token tagged to a run under exclusive flock | Concurrency and post-cutoff pins |
| Zero runtime vendor lock | Core crate requires zero cloud accounts, network sockets, or sibling binaries | `cargo deny` clean |
| Post-quantum cryptography | Symmetric-only design with zero Shor-vulnerable asymmetric keys, using 256-bit XChaCha20-Poly1305 keys, 192-bit nonces, Argon2id 256-bit KDF, and 256-bit CSPRNG capability tokens | Verified in src/custody.rs, src/envelope.rs, and src/lib.rs |

## Quickstart

Install the binary or build from crates.io, enroll a synthetic credential from a temporary file, check store health with `doctor`, mint one scoped bearer token, run dry-run inspection with `explain`, and execute one wrapped child command before terminating the run.

```sh
cargo install nightlatch
```

```sh
export NIGHTLATCH_PASSPHRASE='SYNTHETIC-TEST-VALUE-passphrase'
STATE="$PWD/demo.json"
printf 'SYNTHETIC-TEST-VALUE-api-key\n' > api-key.txt

nightlatch --state "$STATE" --route passphrase enroll \
  --name api-key --value-file api-key.txt --scope bucket:read
rm api-key.txt

nightlatch doctor --state "$STATE"

TOKEN=$(nightlatch --state "$STATE" grant \
  --credential api-key --scope bucket:read --ttl 300 --run run-1 \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')

nightlatch explain --state "$STATE" --token "$TOKEN" --scope bucket:read --pretty

git clone https://github.com/david-engelmann/nightlatch.git && cd nightlatch
NIGHTLATCH_TOKEN="$TOKEN" python3 examples/redeem_wrapper.py \
  --state "$STATE" --scope bucket:read --env-var DEMO_API_KEY \
  -- /bin/sh -c 'test -n "$DEMO_API_KEY"'

nightlatch --state "$STATE" cutoff --run run-1
```

Expect enrolled confirmation for `api-key`, a clean `doctor` health summary, a `live` verdict in `explain`, clean child execution with `NIGHTLATCH_*` variables scrubbed, and one ended grant reported by `cutoff`.

## Install

Nightlatch ships on Crates.io, GitHub Releases with SLSA provenance and SHA-256 checksums across Linux, macOS Apple Silicon, macOS Intel, and Windows, plus Homebrew tap packaging.

```sh
cargo install nightlatch
cargo binstall nightlatch
```

macOS and Linux SHA-256 verified release binary installer

```sh
curl -fsSL https://raw.githubusercontent.com/david-engelmann/nightlatch/v0.5.0/install.sh | sh
```

Windows PowerShell

```powershell
powershell -ExecutionPolicy Bypass -Command "irm https://raw.githubusercontent.com/david-engelmann/nightlatch/v0.5.0/install.ps1 | iex"
```

Homebrew tap

```sh
brew install david-engelmann/tap/nightlatch
```

Build directly from source in a local checkout

```sh
cargo install --path .
```

Prebuilt release tarballs, Windows zip archives, and `SHA256SUMS.txt` live on [the v0.5.0 GitHub Release](https://github.com/david-engelmann/nightlatch/releases/tag/v0.5.0).

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/how-it-works-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/media/how-it-works-light.svg">
  <img alt="nightlatch five-stage custody and grant pipeline" src="docs/media/how-it-works-dark.svg" width="100%">
</picture>

<br/>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/custody-envelope-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/media/custody-envelope-light.svg">
  <img alt="nightlatch sealed envelope and custody isolation" src="docs/media/custody-envelope-dark.svg" width="100%">
</picture>

![nightlatch architecture](docs/assets/architecture.svg)

Every `nightlatch-envelope/1` file stores its key custody route (`keychain` or `passphrase`), 32-byte random `store` identifier, and optional `Argon2id` parameters in a plaintext JSON header whose exact bytes authenticate the encrypted `XChaCha20-Poly1305` `nightlatch-state/1` ciphertext. Mutations acquire an exclusive `flock`, verify `0600` Unix permissions on existing files, write ciphertext to a temporary sibling file with `sync_all`, and atomically rename into place. Capability tokens never sit inside the vault file in plaintext. Only their `SHA-256` digests are stored.

## MCP Server and AI Client Plugins

Nightlatch `v0.5.0` includes a strict non-secret local stdio MCP server (`nightlatch mcp`), client setup generators, multi-client AI plugin manifests, an operator skill, pre-tool hook recipes, and non-interactive CI secret execution (`--headless`, `--format json`, `exec --source vault|doppler|github-app`). Pre-built release binaries enable feature `rs256` for HTTPS Doppler and GitHub App endpoints, while default `cargo build` and `cargo install` keep TLS and asymmetric crates out unless `--features rs256` is passed. Raw credential values can never be enrolled, read, or redeemed over MCP.

```text
/plugin install nightlatch --marketplace david-engelmann/nightlatch
```

| Surface | Path or command | Purpose | Secret exposure |
| --- | --- | --- | --- |
| Stdio MCP server | `nightlatch mcp` | Exposes `nightlatch_doctor`, `nightlatch_status`, `nightlatch_list_grants`, `nightlatch_explain`, `nightlatch_cutoff` | None |
| MCP config emitter | `nightlatch mcp-config claude-code` | Prints client config JSON for `claude-code`, `codex`, or `cursor` | None |
| Client manifests | `.claude-plugin/plugin.json` | Registers server cleanly across Claude Code, Codex, and Cursor | None |
| Agent skill | [skills/nightlatch/SKILL.md](skills/nightlatch/SKILL.md) | Teaches agents vault hygiene, `explain`, and safe wrapper use | None |
| Claude hook | [examples/hooks/claude-pre-tool-use.py](examples/hooks/claude-pre-tool-use.py) | Blocks shell access to raw vault files and inline token strings | None |
| Shell wrapper hook | [examples/hooks/shell-wrapper.sh](examples/hooks/shell-wrapper.sh) | Executes wrapped child commands through `redeem_wrapper.py` | Child env only |

## Usage

The CLI supports enrolling from `--value-file`, `status`, scoped `grant` minting (`--ttl 1..86400`), `redeem`, `exec`, `doctor`, `explain`, `revoke`, `cutoff --run`, `rotate`, `replace`, `retire`, `rekey`, and `audit` alongside global `--headless` and `--format json` flags. Every worked flow below runs cleanly against synthetic credentials with `NIGHTLATCH_PASSPHRASE` set in the environment.

### Enrolling, granting, explaining, and cutting off a run

```sh
export NIGHTLATCH_PASSPHRASE='SYNTHETIC-TEST-VALUE-passphrase'
printf 'SYNTHETIC-TEST-VALUE-api-key\n' > api-key.txt
nightlatch --state usage.json --route passphrase enroll --name api-key --value-file api-key.txt --scope bucket:read
nightlatch doctor --state usage.json
```

Mint a run-tagged token, explain why it is live without touching its secret value, test scope mismatch rejection, and end all active grants for that run with `cutoff`.

```sh
TOKEN=$(nightlatch --state usage.json grant --credential api-key --scope bucket:read --ttl 600 --run demo-run | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
nightlatch explain --state usage.json --token "$TOKEN" --scope bucket:read --pretty
nightlatch explain --state usage.json --token "$TOKEN" --scope bucket:write
nightlatch --state usage.json cutoff --run demo-run
nightlatch explain --state usage.json --token "$TOKEN" --scope bucket:read
```

```json
{
  "format": "nightlatch-explain/1",
  "verdict": "live",
  "scope_matches": true,
  "exit_advisory": 0
}
```

```json
{"verdict":"revoked","scope_matches":true,"exit_advisory":1}
```

### Rotating credentials, replacing values, and switching custody routes

`rotate` replaces a credential under a new identifier and atomically ends all active grants bound to the predecessor. `replace` swaps the secret under the existing identifier and ends live tokens tied to the prior incarnation. `retire` removes a credential from future grants, and `rekey --to-route keychain` or `rekey --to-route passphrase` migrates key custody under exclusive flock while preserving credential and grant history.

```sh
printf 'SYNTHETIC-TEST-VALUE-v2\n' > key-v2.txt
nightlatch --state usage.json rotate --name api-key --new-name api-key-2026 --value-file key-v2.txt --scope bucket:read --scope bucket:write
NIGHTLATCH_NEW_PASSPHRASE='SYNTHETIC-TEST-VALUE-passphrase-v2' nightlatch --state usage.json rekey --to-route passphrase
nightlatch --state usage.json audit
```

### Shell completions

Generate native completions for `bash`, `zsh`, `fish`, or `powershell` directly from the binary.

```sh
nightlatch completions zsh > _nightlatch
```

### Optional composition

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/safety-stack-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/media/safety-stack-light.svg">
  <img alt="nightlatch standalone defense stack" src="docs/media/safety-stack-dark.svg" width="100%">
</picture>

![nightlatch safety stack](docs/assets/safety-stack.svg)

Nightlatch runs standalone with zero dependencies on sibling tools. In hosts combining the full four-tool suite, `arvin` tracks run liveness across `warn` to `kill` stages, `ironpost` filters proposed shell and file and network calls, `nightlatch` releases one short-TTL secret only to admitted invocations (and triggers `cutoff --run` on escalation), and `mayflybox` isolates child execution inside an ephemeral sandbox. See [Four-Tool Suite Composition](https://david-engelmann.github.io/mayflybox/suite-composition.html), [book/src/compose.md](book/src/compose.md), and [`examples/suite-composition/run.py`](https://github.com/david-engelmann/mayflybox/blob/main/examples/suite-composition/run.py) for the runnable end-to-end suite composition recipe.

## Guides and examples

Read [docs/GUIDE.md](docs/GUIDE.md) or the [12-chapter Operator Handbook](https://david-engelmann.github.io/nightlatch/) for custody route selection, scope granularity, `doctor` and `explain`, MCP server integration, rotation, rekey, and emergency run cutoff. Review [CONTRACT.md](CONTRACT.md) for the specification, [CONTRIBUTING.md](CONTRIBUTING.md) for local and archive verification gates, and [SECURITY.md](SECURITY.md) for security boundaries and reporting. Browse [examples/README.md](examples/README.md) and run [examples/quickstart.rs](examples/quickstart.rs), [examples/broker_walkthrough.py](examples/broker_walkthrough.py), [examples/redeem_wrapper.py](examples/redeem_wrapper.py), or [examples/bench.rs](examples/bench.rs).

```sh
cargo build --bin nightlatch
cargo run --example quickstart
python3 examples/broker_walkthrough.py
cargo run --release --locked --example bench
```

## Status

The broker, custody seam, `XChaCha20-Poly1305` envelope encryption, `doctor` inspection, dry-run `explain`, non-secret `mcp` stdio server, multi-platform installers, and audit log work today in library code and on the command line. Every enrollment, grant, redemption, revocation, cutoff, rotation, replace, retire, rekey, status summary, and audit inspection returns structured non-secret output including grant receipts, and secrets reach stdout only through explicit `redeem` calls scoped to live grants.

Nightlatch executes no agent tool calls itself. Callers and wrapper scripts such as `examples/redeem_wrapper.py` present scoped bearer tokens, inject redeemed secrets into child process environments, scrub broker variables before execution, and call `cutoff` when stopping a run.

The contract lives in [CONTRACT.md](CONTRACT.md), where obligations DK-1 to DK-39 state the custody model, authenticated envelope format, atomic rekey, operator guide, runnable examples, adaptive visual assets, supply-chain and cross-platform distribution, `doctor` and `explain`, non-secret MCP server and multi-client plugins, brand media and terminal demo capture, twelve-chapter operator handbook, Doppler and feature-gated GitHub App token minting, headless CI mode, and structured JSON error codes. Full worktree checks, cold `git archive` extraction verification, `cargo deny`, and codepoint typography scans run before release.

The remote seed was verified on 2026-11-02 against the staged seed, and its commit is `08a05b881350c6ca5eb8a42af28d25f194c6d039`, a parentless commit holding exactly `README.md` and `LICENSE` and `.gitignore`.

## License

MIT. See [LICENSE](LICENSE).
