# B27-PQC-128 SDK v0.3 — experimental
Use Rust SDK `b27_pqc_128::sdk`; raw v1 API remains available for compatibility
and is NOT subject to SDK policy or replay protection. No algorithm selection
in the intent facade. Build raw pure Rust core with --no-default-features;
default SDK uses SQLite (bundled C dependency) only for public state.
## Quick start
cargo test --release --all-targets
cargo run --release --example sdk_demo
The demo creates a unique temporary database, volatile keys and a signed
policy. Never use its ephemeral authority as a production trust root.
## Security contract
- PolicyAuthority issues exact serde JSON bytes inside the existing dual-signed
  envelope using a dedicated policy context; schema v1, revision, deployment,
  max payload, identities, key IDs, full public keys and allowed intents.
- The operator pins authority public key, deployment, and minimum revision
  out of band. Unknown fields, duplicate identities/key IDs/full keys, invalid
  intent, noncanonical JSON, rollback and same-revision equivocation are rejected.
- Both intents use the existing ML-DSA-65 AND SLH-DSA-SHA2-128s suite.
  No automatic fallback or downgrade. Policy changes permissions, NOT algorithms.
  Intent, canonical policy digest and identity are bound into signature context.
- SQLite BEGIN IMMEDIATE transactions store per-identity/intent send and
  receive high-water marks. A valid incoming sequence must strictly increase.
  Gaps permitted, out-of-order delivery rejected. Failed verification does not
  consume a sequence. Failed signing can burn a sequence. State spans rotations.
  Use one sender sequence authority and one receiver state authority per scope;
  a lost/stale/copied DB, separate receivers or malicious local admin can replay.
- Explicit initialize never overwrites an existing DB; open never creates one.
  Protect DB, journal, directory and backup against modification or rollback.
  A higher external revision floor is necessary when restoring or provisioning.
- Durable at-most-once admission is not atomic execution: a crash after commit
  but before application action can lose an action. Integrate an idempotent
  transactional outbox/application transaction for business side effects.
- KeyBackend is a trusted adapter. Returned envelopes are checked against
  authorized full public key and exact data. MemoryBackend generates volatile
  keys, never exports secret material, removes handles; secure erasure,
  RNG failure handling, HSM isolation, constant-time and no-heap behavior
  have NOT been established. Restart loses local signing keys; verifier can
  reopen state with a signed policy and no secret keys. Rotation/revocation
  through a newly signed higher policy revision; old policy messages rejected.
## Scope
Document and firmware authentication only (no confidentiality, secure boot
or anti-rollback of device firmware version guaranteed). ML-KEM, AEAD, TLS,
legacy, X25519, ML-DSA-87, ECDSA-P384, encrypted file keys, PKCS#11, Vault, FFI
and WASM are not implemented. No stub pretending to provide encryption.
External backend implementation must explicitly support the exact v1
transcript and both signatures. Most HSMs do not support this pair by default.
## NIST mapping
FIPS 204/205 primitive implementations; public sigVer ACVP subset passed on
v0.2 only. SP 800-57 key lifecycle design partial; SP 800-218 evidence pipeline
partial. FIPS 140-3 CMVP certification, independent assessment, full ACVP,
entropy and side-channel evaluation are open. No deployment for real assets.
