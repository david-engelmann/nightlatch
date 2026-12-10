# Security Policy

## Supported Versions

Security fixes land on the `0.5.x` release line. Versions prior to `0.5.0` do not receive security patches.

## Security Model

Nightlatch seals credentials, scoped grants, and the audit trail inside an XChaCha20-Poly1305 `nightlatch-envelope/1` envelope on disk under an exclusive advisory lock, gated by owner-only `0600` file permissions on Unix. Unlock keys live in the operating system keychain or derive per invocation from Argon2id in zeroizing memory, and grant tokens stand on disk only as SHA-256 digests. Nightlatch ships zero Python binding and zero network daemon so raw credential material stays isolated from in-process agent runtimes. On Linux hosts configured for OS keychain custody, the Secret Service client communicates with the local user session daemon over the plain session D-Bus transport provided by the desktop keyring service, while default builds avoid dynamic `libdbus-1.so.3` dependencies and keep optional asymmetric `rs256` / `rustls` (`X25519MLKEM768` + `aws-lc-rs`) transport strictly isolated behind the `rs256` feature with `PR_SET_DUMPABLE=0` child-process isolation on Linux.

## Reporting a Vulnerability

Do not open a public issue for a suspected security vulnerability. Report vulnerabilities privately through [GitHub Security Advisories](https://github.com/david-engelmann/nightlatch/security/advisories/new) with synthetic test values only, the affected version, and the contract obligation involved. Every report receives an initial review within seven days, and confirmed fixes ship with a regression pin in the test suite before public disclosure.
