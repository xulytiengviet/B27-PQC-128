# Experimental SDK threat model
Assets: signing secrets, trusted authority key, policy, identity bindings,
public replay state, application payload integrity. Trust boundaries: operator
provisioning; signed policy; backend; SQLite; untrusted envelope; caller's
business logic. Assume protected local machine and authenticated authority
distribution. Remote attackers may alter, replay or substitute envelopes.
Policy authority compromise, local DB rollback, host compromise, malicious
backend and side-channel attack are not solved by this SDK.
Security acceptance:
- valid authorized intent succeeds; cross-intent and wrong identity fail;
- modified policy, wrong authority, old and same-revision differing policy fail;
- duplicate envelope fails across restart and concurrent verifier connections;
- rotating a key does not reset identity/intent high-water counters;
- stale SDK instances cannot admit data after policy update;
- no runtime network or automatic fallback in intent facade.
Tests in tests/sdk.rs are regression evidence, not a pentest or Rust proof.
Existing Lean model covers only raw v1 Boolean policy.
