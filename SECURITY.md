# Security status
Experimental, unaudited, not for real funds, critical infrastructure or production.
Both selected RustCrypto implementations explicitly warn of missing independent
audits. No FIPS 140 validation, no proof of 128 quantum bits, no post-AI guarantee.
The suffix 128 denotes a research target aligned with the NIST category-1
baseline of SLH-DSA, not a measured attack cost or certification.
Threats in scope: tampering, wrong context, wrong key, signature stripping,
unknown suite/version, malformed length. Assumes authentic public key provisioning,
secure OS randomness, and at least one unforgeable component with correctly
bound keys/transcripts. No confidentiality, KEM, HSM, side-channel assurance,
secret erasure guarantee, persistent key store, revocation, or replay database.
No Bitcoin consensus integration, Bitcoin Script interpreter, PQSB distance
puzzle or real transaction generation. Do not send coins to this prototype.
Before production: independent protocol proof, ACVP/KAT interoperability,
fuzzing, dependency lock and provenance, security audit, resource/side-channel
measurements, operational key lifecycle and migration design.
Report vulnerabilities privately to the repository owner.

## SDK v0.3
See docs/SDK.md and docs/SDK-THREAT-MODEL.md. The SDK adds signed policy, trusted identity binding and local transactional replay admission. The raw API retains its stateless behavior. Local DB anti-rollback, production key storage, zeroization and side-channel assurances remain open. No FIPS 140 validation.
