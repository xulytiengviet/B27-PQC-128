use b27_pqc_128::{PublicKeys, SigningKeys};
fn main() {
    let keys = SigningKeys::generate();
    let public = PublicKeys::decode(&keys.public_keys().encode()).expect("public key");
    let ctx = b"demo/document/v1";
    let input = "CVNSS4.0 — Bảo vệ dữ liệu tiếng Việt".as_bytes();
    let start = std::time::Instant::now();
    let wire = keys.seal(ctx, 1, input).expect("sign");
    let sign = start.elapsed();
    let start = std::time::Instant::now();
    let verified = public.open(ctx, 1, &wire).expect("verify");
    println!("Verified: {}", String::from_utf8_lossy(&verified));
    println!("Envelope: {} bytes; sign: {:?}; verify: {:?}", wire.len(), sign, start.elapsed());
    println!("B27 fingerprint (spaces significant): {:?}", public.base27_fingerprint());
}
