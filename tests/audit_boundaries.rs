//! Regression evidence of the v1 trust/replay boundary. These are limitations,
 //! not a claim that the stateless API prevents replays.
use b27_pqc_128::{SigningKeys, PublicKeys};
#[test]
fn stateless_open_accepts_repeat_documented_boundary() {
    let signer = SigningKeys::generate();
    let public = signer.public_keys();
    let wire = signer.seal(b"audit/replay", 1, b"synthetic payment").unwrap();
    assert!(public.open(b"audit/replay", 1, &wire).is_ok());
    assert!(public.open(b"audit/replay", 1, &wire).is_ok());
    assert!(public.open(b"audit/replay", 2, &wire).is_err());
}
#[test]
fn untrusted_key_import_is_not_identity_authentication() {
    let intended = SigningKeys::generate();
    let other = SigningKeys::generate();
    let wire = other.seal(b"audit/identity", 1, b"synthetic document").unwrap();
    assert!(intended.public_keys().open(b"audit/identity", 1, &wire).is_err());
    let untrusted = PublicKeys::decode(&other.public_keys().encode()).unwrap();
    assert!(untrusted.open(b"audit/identity", 1, &wire).is_ok());
}
#[test]
fn same_sequence_is_not_unique_at_signer() {
    let signer = SigningKeys::generate();
    let p = signer.public_keys();
    for msg in [b"first".as_slice(), b"second"] {
        let w = signer.seal(b"audit/sequence", 7, msg).unwrap();
        assert_eq!(p.open(b"audit/sequence", 7, &w).unwrap(), msg);
    }
}
