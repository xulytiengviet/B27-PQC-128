# B27-PQC-128
**v0.3.0 — Experimental SDK | Immutable core + flexible shell**
Giao thức xác thực hậu lượng tử kết hợp B27, Base27/Trit và chữ ký kép.
Không phải ví Bitcoin, không phải thuật toán NIST mới, chưa kiểm toán.
## Core
- Reuses b27-primitives 0.6.0-rc.3 at upstream commit f2aa2474dfdd962ccc8841c488ec2a643bc20398.
- B27N exact-byte mode 0, canonical versioned transcript, bounded payload.
- ML-DSA-65 (FIPS 204) AND SLH-DSA-SHA2-128s (FIPS 205).
- Trusted public key import/export, display-only B27 fingerprint, balanced trits.
- Reject unknown versions, invalid lengths, context/sequence mismatch and either invalid signature.
- No private key files, no network calls at runtime, no transaction broadcasting.
## Run
Install current stable Rust, then:
```sh
cargo test --release --all-targets
cargo run --release --example demo
```
The demo measures actual local signing and verification time; no preset benchmark claims.
## Design
See [SPEC](SPEC.md) and [SECURITY](SECURITY.md).
Inspired by Espresso's hash-based authorization and crypto-agility reasoning,
not an implementation of its Bitcoin introspection construction. SLH-DSA
uses hash-based signatures internally without requiring callers to manage
one-time signing state. ML-DSA provides a separate mathematical family.
The 128 suffix is a target label, not a proof or certification.
## References
- Espresso Systems. (2026). [The first practical path to quantum-safe Bitcoin](https://medium.com/@espressosys/the-first-practical-path-to-quantum-safe-bitcoin-1b07632c5bbc).
- [PQSB technical discussion](https://delvingbitcoin.org/t/practical-quantum-safe-bitcoin/3228).
- [B27 upstream](https://github.com/xulytiengviet/B27/tree/f2aa2474dfdd962ccc8841c488ec2a643bc20398).
- NIST. (2024). [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204); [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205).
- [RustCrypto ML-DSA](https://docs.rs/ml-dsa/0.1.2/ml_dsa/), [SLH-DSA](https://docs.rs/slh-dsa/0.1.0/slh_dsa/).
## Roadmap
v0.2: reproducible lockfile, ACVP/KAT vectors, fuzzing, key lifecycle.
v0.3: intent SDK, signed policy, persistent replay state, evidence. ML-KEM + AEAD remains a future separate protocol.
v0.4: Bitcoin regtest-only integration study with independent review.

## Assurance
[Traceability and release gates](docs/ASSURANCE.md) · [Independent assessment plan](docs/PENTEST.md) · [Lean policy model](formal/Policy.lean). CI includes three OS builds, adversarial regressions, pinned public ACVP sigVer samples, abstract Lean policy check and dependency audit. No green status or certification is implied until evidence exists.

## SDK trial
```sh
cargo run --release --example sdk_demo
cargo test --release --all-targets
```
[SDK contract](docs/SDK.md) · [SDK threat model](docs/SDK-THREAT-MODEL.md). Default SDK includes SQLite for public replay/policy state; raw Rust crypto core is unchanged and available with --no-default-features. The facade is the recommended trial entry point; raw API bypasses SDK controls. Source-only Git dependency (not published to crates.io). No FIPS certification, release signature, HSM, encrypted file backend or confidentiality.

## Quantum Defense Lab
[Website](https://xulytiengviet.github.io/B27-PQC-128/) · [Lab documentation](docs/LAB.md). Interactive theoretical RSA/Shor and SHA/Grover models, browser WebCrypto and optional Noble PQC batch tests, Rust native report import, local source inventory and external TLS testing links. Research only. Known v0.3 dependency audit blocker remains open.
