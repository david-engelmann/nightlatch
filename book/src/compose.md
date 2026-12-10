# Composing with the Defense Stack

Nightlatch has zero runtime dependency on sibling tools and protects credential custody standalone whenever software uses local files or OS keychains. When paired with the broader workstation enforcement stack, each layer answers one distinct question before a secret reaches a child process.

| Layer | Repository | Responsibility | Failure posture |
| --- | --- | --- | --- |
| `ironpost` | Pre-call firewall | Evaluates shell, file, and network tool requests before execution | Deny-first rules and System One audit |
| `nightlatch` | Secrets broker | Holds credentials encrypted and injects scoped short-TTL secrets | Fails closed on bad perm, scope, or cutoff |
| `arvin` | Staged kill switch | Tracks worker proof freshness and drives warn-to-kill escalation | Deterministic escalation and `cutoff` trigger |
| `mayflybox` | Disposable sandbox | Isolates child execution inside one-shot ephemeral boxes | Destroys ephemeral overlay and reports resources |

## Cutoff integration pattern

When `arvin` transitions a misbehaving run to `kill`, or when a `PreToolUse` hook rejects an unauthorized secret access pattern, calling `nightlatch cutoff --run <run-id>` immediately marks all active grants for that run ended and revokes any active tracked GitHub App installation tokens so subsequent redemptions fail closed before touching decrypted bytes. For the full CI-verified walkthrough uniting `arvin`, `ironpost`, `nightlatch`, and `mayflybox`, see [Four-Tool Suite Composition](https://david-engelmann.github.io/mayflybox/suite-composition.html) and [`examples/suite-composition/run.py`](https://github.com/david-engelmann/mayflybox/blob/main/examples/suite-composition/run.py).
