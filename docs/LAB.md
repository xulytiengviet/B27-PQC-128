# Quantum Defense Lab
Static GitHub Pages website at repository root; no server or API key required for core functionality.
The nuclear-control-room design is metaphorical. RSA scenarios are published estimates, not
an attack or forecast. ML-KEM has no comparable credible break-time figure. Grover bars show
ideal generic preimage query exponents, collision mode shows ideal generic quantum collision
queries with resource assumptions. No real target keys are attacked.
Browser benchmark: actual WebCrypto RSA-PSS/SHA and optional Noble JS 0.7.1 from esm.sh.
Third-party module delivery is opt-in via selected checkboxes; CDN and transitive dependency
provenance are not independently validated. For sensitive testing use a reviewed locally bundled
SDK instead. Web demo only, synthetic data. JS timings vary by machine, browser and JIT.
KEM compares shared secret and altered ciphertext (implicit rejection); signature verifies
valid and altered message. Smoke tests, not ACVP. Rust native report uses existing core and
no-default-features; this does NOT benchmark SQLite/policy facade. Imported JSON is unverified.
Source scanner is heuristic local regex, not AST or proof; no content transmitted by scanner.
TLS scan uses external links or user-run OpenSSL command on authorized endpoints. Browser
cannot observe raw TLS groups/certificate algorithms reliably. No automatic scan requests.
CI checks JS syntax/models and native benchmark JSON, not browser UI or CDN availability.
Current v0.3 known blocker: Cargo Audit flagged libsqlite3-sys 0.30.1; this website-only change
does not remediate the dependency. Historical CI evidence is explicitly versioned on site.
References: https://arxiv.org/abs/2505.15917 ; https://csrc.nist.gov/pubs/fips/203/final ;
https://www.rfc-editor.org/rfc/rfc9958.html ; https://github.com/paulmillr/noble-post-quantum ;
https://github.com/postquantdev/postquant ; https://www.immuniweb.com/ssl/
