# Custody and Envelope Encryption

Every `nightlatch` state file on disk is a UTF-8 JSON document carrying the permanent format tag `nightlatch-envelope/1`.

## Envelope header and authenticated data

The envelope header records `payload`, `route`, `store`, and optional `kdf` parameters. Those serialized header bytes are passed as Additional Authenticated Data (AAD) into `XChaCha20-Poly1305` so changing the route tag, store identifier, or KDF settings invalidates decryption before any JSON state is decoded.

| Custody route | Master key storage | Parameters | Best fit |
| --- | --- | --- | --- |
| `keychain` | OS keychain entry scoped to `store` | 256-bit random key | Interactive macOS or workstation sessions |
| `passphrase` | Derived from operator passphrase | `Argon2id` 64 MiB `t=3` `p=1` | Headless CI, containers, ephemeral sandboxes |

## Permissions and atomic updates

Before opening an existing state file on Unix, `nightlatch` inspects file permissions and fails closed if group or world permission bits (`mode & 0o077 != 0`) are set. Every mutation holds an exclusive file lock alongside the state file, seals the updated document with a fresh 24-byte random nonce, writes to a sibling temporary file at mode `0600`, calls `sync_all`, and atomically renames over the target path.

## Switching custody with rekey

Operators can rotate between `keychain` and `passphrase` routes or roll an `Argon2id` passphrase onto a fresh salt without losing registered credentials or grant history.

```sh
NIGHTLATCH_PASSPHRASE='SYNTHETIC-TEST-VALUE-old' \
NIGHTLATCH_NEW_PASSPHRASE='SYNTHETIC-TEST-VALUE-new' \
  nightlatch --state vault.json rekey --to-route passphrase
```

All sensitive byte buffers inside the Rust library are wrapped in zeroizing containers cleared on drop.
