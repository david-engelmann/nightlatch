# Nightlatch Documentation Index

This directory holds the operator and credential custody guide and adaptive SVG visual diagrams for `nightlatch`.

## Documents and references

- [GUIDE.md](GUIDE.md), the single-page operator and custody guide covering `XChaCha20-Poly1305` envelope sealing, OS Keychain versus `Argon2id` passphrase custody, scoped TTL tokens, zero-leak child injection, rotation, rekey, and emergency run cutoff.
- [Operator Handbook](../book/src/SUMMARY.md), the multi-chapter `mdBook` manual published at [david-engelmann.github.io/nightlatch](https://david-engelmann.github.io/nightlatch/).
- [CONTRACT.md](../CONTRACT.md), the complete obligation specification from `DK-1` through `DK-35`.
- [examples/README.md](../examples/README.md), runnable Rust and Python walkthroughs, hook integrations, benchmarks, and `redeem_wrapper.py`.

## Visual assets

- [media/nightlatch-lockup-dark.svg](media/nightlatch-lockup-dark.svg) and [media/nightlatch-lockup-light.svg](media/nightlatch-lockup-light.svg), adaptive `v0.4.1` header lockup rendered by [scripts/media/render_assets.py](../scripts/media/render_assets.py).
- [media/how-it-works-dark.svg](media/how-it-works-dark.svg) and [media/how-it-works-light.svg](media/how-it-works-light.svg), five-stage vault and grant flow diagrams.
- [media/custody-envelope-dark.svg](media/custody-envelope-dark.svg) and [media/custody-envelope-light.svg](media/custody-envelope-light.svg), envelope isolation and child environment scrubbing diagrams.
- [media/safety-stack-dark.svg](media/safety-stack-dark.svg) and [media/safety-stack-light.svg](media/safety-stack-light.svg), standalone broker and optional suite stack cards.
- [media/demo.gif](media/demo.gif) and [media/demo-poster.png](media/demo-poster.png), real-output CLI capture and static poster frame.
- [assets/hero.svg](assets/hero.svg), adaptive light and dark overview card (with explicit [assets/hero-dark.svg](assets/hero-dark.svg) and [assets/hero-light.svg](assets/hero-light.svg) variants).
- [assets/architecture.svg](assets/architecture.svg), adaptive custody seam, authenticated envelope, and grant lifecycle diagram.
- [assets/safety-stack.svg](assets/safety-stack.svg), adaptive four-tool composition diagram alongside `arvin`, `ironpost`, and `mayflybox`.
- [media/icon.png](media/icon.png), [media/social-card-dark.png](media/social-card-dark.png), [assets/social-card.svg](assets/social-card.svg), and [assets/social-card.png](assets/social-card.png), `256x256` icon and `1280x640` social preview card.
