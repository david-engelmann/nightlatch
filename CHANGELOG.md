# Changelog

All notable changes to nightlatch are recorded in this file.

## 0.5.0 on 2026-12-10

- Added non-interactive `nightlatch exec` supporting `vault`, `doppler` (`DK-36`, `--doppler-token-file`, `--doppler-token-fd`, or `DOPPLER_TOKEN`, zero disk writes), and feature-gated `rs256` `github-app` (`DK-38`, narrowed `repositories` and `permissions` via `aws-lc-rs` RS256 JWT or `--kms-signer-cmd`, `rustls` preferring `X25519MLKEM768`, Linux `PR_SET_DUMPABLE=0`, automatic child-exit and `cutoff --run` revocation). Pre-built release binaries ship with `rs256` enabled while default source builds omit TLS and asymmetric crates unless `--features rs256` is passed.
- Added global `--headless` CI mode (`DK-37`) refusing keychain custody or missing env passphrases at exit `3` (`interaction_required`), and enabled `vendored` Linux Secret Service transport so Linux binaries run with stdin closed and zero host `libdbus-1.so.3`.
- Added global `--format json|text` structured stderr error envelopes (`DK-39`) and documented exit codes `0` through `7` (`refusal`, `caller_error`, `interaction_required`, `upstream_unavailable`, `upstream_auth_failed`, `scope_denied`, `feature_unavailable`), updated `packaging/homebrew/render-formula.sh` for strict Homebrew audits, and bumped version parity to `0.5.0`.

## 0.4.1 on 2026-12-10

- Published the Homebrew formula tap under `david-engelmann/homebrew-tap` and added `.github/workflows/homebrew-tap.yml` to open a `Formula/nightlatch.rb` update PR when run via `workflow_dispatch` with the release tag and `HOMEBREW_TAP_TOKEN` secret.
- Updated `README.md` and `book/src/quickstart.md` so the quickstart preserves `STATE` across directory changes (`p0_3_quickstart_state_path_works_across_cd`), added `.claude-plugin/marketplace.json` passing `claude plugin validate .` cleanly, switched Linux release binaries to `cargo-zigbuild` targeting GNU libc `2.28`, updated `nightlatch mcp` to negotiate protocol `2025-06-18` with `readOnlyHint` and `destructiveHint` tool annotations, and added handbook OpenGraph metadata plus the Secret Service plain-session transport note in `SECURITY.md`.

## 0.4.0 on 2026-12-09

- Supply-chain and CI hardening via `deny.toml`, Node-24 SHA-pinned GitHub Actions, SLSA release build provenance attestations, Windows `install.ps1` SHA-256 installer, Homebrew formula `packaging/homebrew/nightlatch.rb`, macOS `x86_64-apple-darwin` release archives alongside `aarch64-apple-darwin`, and cryptographic benchmark `examples/bench.rs` (`DK-33`).
- Zero-secret operational diagnostics (`nightlatch doctor` and `nightlatch explain`), strictly non-secret JSON-RPC 2.0 MCP server (`nightlatch mcp` and `nightlatch mcp-config`), multi-client plugin manifests, agent skill guide, and child wrapper hook recipes (`DK-34`).
- Deterministic brand visuals and real-output terminal walkthrough (`scripts/media/render_assets.py` and `docs/media/demo.gif`), twelve-chapter `mdBook` operator handbook, storefront README overhaul, and full `0.4.0` version parity (`DK-35`).

## 0.3.0 on 2026-12-03

- The project is renamed to nightlatch throughout, covering the crate, the binary, the environment variables, the keychain service name, and the state and envelope format tags. Stores written under the earlier format tags or keychain service name do not open with this build, and no fallback reads them. This is deliberate, and no compatibility path is kept. The release entries below are written with the current names, and the releases they describe shipped the identifiers that were current when they were cut.
- Isolated the internal Unicode scanner into unpublished workspace crate `crates/codepoint_scan` so bare `cargo install nightlatch` and `cargo install --path .` install the single `nightlatch` binary (`DK-32`).
- Added top-level `nightlatch completions {bash,zsh,fish,powershell}`, `cargo-binstall` metadata, and a checksum-verifying POSIX `install.sh` paired with `SHA256SUMS.txt` release aggregation and Crates.io OIDC trusted publishing (`DK-32`).
- Shipped adaptive light/dark SVGs (`hero.svg`, `architecture.svg`, `safety-stack.svg`, `social-card.svg`), a searchable `mdBook` operator handbook (`book/` + `.github/workflows/docs.yml`), and browseable `docs/README.md` and `examples/README.md` indexes (`DK-32`).

## 0.2.1 on 2026-12-02

- Operator guide at `docs/GUIDE.md`, runnable Rust and Python quickstarters (`examples/quickstart.rs` and `examples/broker_walkthrough.py`), visual SVG hero and architecture diagrams, `CONTRIBUTING.md`, GitHub issue forms, and crate-level rustdoc and README first-run and scope documentation landed under `DK-30` and `DK-31`.
- Hardened `Broker::audit` instant validation, raw operating-system byte handling on passphrase custody, value-file read error classification, named command-line option diagnostics, leading-plus `grant --ttl` parsing, distinct `DerivationError` variants, streaming envelope probing, and the `DK-A38` live keychain scope amendment.
- Extended the README `Status` closing statement through `DK-31`, restated the keychain verification sentence in full, and drained twenty three queued perfection findings across `setup`, `nightlatch`, and `envelope`.
- Moved every living version seat to `0.2.1` under the `CONTRACT.md` version parity patch note.

## 0.2.0 on 2026-11-26

- Non-secret `status` operation (`StoreStatus`, `CredentialSummary`, `GrantSummary`, `GrantStatus`) added across library and command line without modifying sealed stores or exposing credential values, grant tokens, or token hashes under `DK-28`.
- Atomic `rekey` operation added across all four custody route pairs (`keychain` and `passphrase`) with in-memory adoption proof verification, rollback cleanup, `NIGHTLATCH_NEW_PASSPHRASE` support, and symlink-alias keychain preservation under `DK-28`.
- Top-level `-h`, `--help`, `-V`, and `--version` command line flags and standalone child-process secret injection wrapper `examples/redeem_wrapper.py` added under `DK-28`.
- Cross-platform lock identity, macOS and Windows portability CI, auxiliary Linux Secret Service D-Bus session verification, and automated `v0.2.0` release workflows added under `DK-29`.

## 0.1.0 on 2026-11-15

- Scoped capability-token secrets broker over `nightlatch-state/1` with `enroll`, `grant`, `redeem`, `revoke`, `cutoff`, `retire`, and gapless `audit` logging (`DK-1` through `DK-14`).
- At-rest XChaCha20-Poly1305 `nightlatch-envelope/1` encryption under OS keychain custody (`macOS`, `Windows`, `Linux Secret Service`) and Argon2id passphrase fallback, plaintext adoption proofs, credential rotation (`DK-25`), and same-name incarnation replacement (`DK-27`).
