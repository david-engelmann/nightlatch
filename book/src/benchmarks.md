# Benchmarks and Performance

Cryptographic envelope operations stay in the single-digit microsecond range while `Argon2id` key derivation intentionally preserves memory-hard work against offline cracking.

## Measured throughput

Measured on a release build using `cargo run --release --locked --example bench` (`examples/bench.rs`) with synthetic ephemeral keys generated at runtime.

| Operation | Latency per op | Throughput | Notes |
| --- | --- | --- | --- |
| `argon2id derive_key` | `85.0 ms/op` | `11.8 ops/s` | `64 MiB` memory, `t=3`, passphrase route unlock |
| `envelope seal` | `2.6 us/op` | `383,608 ops/s` | `XChaCha20-Poly1305` seal with authenticated header |
| `envelope parse + open` | `1.9 us/op` | `527,828 ops/s` | Parse JSON header, verify AAD tag, decrypt payload |
| `vault status` | `42.7 us/op` | `23,395 ops/s` | In-memory keychain custody status check |
| `vault redeem` | `11.5 ms/op` | `86.7 ops/s` | Full redeem cycle updating state and audit trail |

## Reproduce locally

```sh
cargo run --release --locked --example bench
```

Passphrase-route unlocks only pay the `Argon2id` cost once per unlock invocation (`85.0 ms`), whereas per-call grant verification and AEAD unsealing on keychain-backed vaults complete in microseconds.
