# Security assurance and NIST traceability
Status: research preview, pending CI evidence. No production approval.
| Requirement | Evidence | Boundary |
|---|---|---|
| FIPS 204 | ML-DSA-65 implementation and public sigVer vectors | keyGen and sigGen ACVP not complete |
| FIPS 205 | SLH-DSA-SHA2-128s implementation and public sigVer vectors | keyGen and sigGen ACVP not complete |
| FIPS 180-4, FIPS 202 | SHA-256, underlying SHAKE | not separately CAVP validated |
| SP 800-57 | no private key export; documented external trust and replay | persistent key management, revocation, destruction outstanding |
| SP 800-90 series | OS entropy delegated | no entropy validation, no approved DRBG module claim |
| SP 800-218 | CI, adversarial tests, dependency audit | independent review, supply-chain and reproducibility outstanding |
| Formal verification | Lean abstract accept policy | not a proof of Rust implementation or signature security |
| FIPS 140-3 | validation planning | no certificate, no independent lab |
Public vector source: usnistgov/ACVP-Server commit c719d09ba78c58c8a2083f0967c23fafb2e088bc.
Tests deliberately fail if no positive and negative pure external sigVer cases match.
A public sample test is not a CAVP validation; full keyGen/sigGen, negative cases,
algorithm prerequisites and accredited laboratory testing are distinct.
The lockfile is generated in CI and uploaded; it must be reviewed and committed
before release. Transitive dependencies and compiler reproducibility remain open.
Release gate: all CI jobs green on the exact release commit, committed lockfile,
full relevant ACVP scope, independent security report with remediation, key lifecycle,
side-channel review and reviewed protocol proof. A FIPS 140-3 claim additionally
requires official CMVP validation of the defined module/environment.
No automatic fallback, no real-money Bitcoin integration.
References: https://csrc.nist.gov/pubs/fips/204/final
https://csrc.nist.gov/pubs/fips/205/final
https://pages.nist.gov/ACVP/
https://csrc.nist.gov/projects/cryptographic-module-validation-program
